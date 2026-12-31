// The listener's certificate. The operator's own files are re-read when they change, so a
// renewal (certbot and the like) takes effect on the next handshake without dropping anything.
// Without files a self-signed one is made, kept across restarts and replaced before it expires.
package main

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	wsCertLife    = 90 * 24 * time.Hour // what public certificates last; ten years stands out
	wsCertRenew   = 30 * 24 * time.Hour // replace a self-signed one this long before it expires
	wsCertRecheck = 30 * time.Second
)

// wsCertDir is where the self-signed certificate is kept. /etc is read-only for the service
// (ProtectSystem=full), /var/lib is not. A variable for the tests.
var wsCertDir = "/var/lib/aestun"

type wsCertSource struct {
	mu                sync.Mutex
	certFile, keyFile string // the operator's; empty for self-signed
	name              string
	cert              *tls.Certificate
	stamp             time.Time // newest mtime of the operator's files
	checked           time.Time
	now               func() time.Time
}

func newWSCertSource(certFile, keyFile, name string) (*wsCertSource, error) {
	s := &wsCertSource{certFile: certFile, keyFile: keyFile, name: name, now: time.Now}
	if certFile != "" || keyFile != "" {
		c, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		s.cert, s.stamp, s.checked = &c, s.mtime(), s.now()
		return s, nil
	}
	if c, ok := s.loadSelfSigned(); ok {
		s.cert = c
		return s, nil
	}
	return s, s.makeSelfSigned()
}

func (s *wsCertSource) mtime() (t time.Time) {
	for _, f := range []string{s.certFile, s.keyFile} {
		if st, err := os.Stat(f); err == nil && st.ModTime().After(t) {
			t = st.ModTime()
		}
	}
	return t
}

func (s *wsCertSource) path() string {
	safe := strings.Map(func(r rune) rune {
		if r == '.' || r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return '_'
	}, s.name)
	return filepath.Join(wsCertDir, "ws-selfsigned-"+safe+".pem")
}

func (s *wsCertSource) fresh(c *tls.Certificate) bool {
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	return err == nil && leaf.NotAfter.Sub(s.now()) > wsCertRenew
}

func (s *wsCertSource) loadSelfSigned() (*tls.Certificate, bool) {
	b, err := os.ReadFile(s.path())
	if err != nil {
		return nil, false
	}
	c, err := tls.X509KeyPair(b, b) // both blocks are in the one file
	if err != nil || !s.fresh(&c) {
		return nil, false
	}
	return &c, true
}

func (s *wsCertSource) makeSelfSigned() error {
	c, err := wsSelfSigned(s.name)
	if err != nil {
		return err
	}
	s.cert = &c
	key, err := x509.MarshalECPrivateKey(c.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		return err
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]})
	b = append(b, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key})...)
	// Keeping it is a convenience: without it the certificate is only new after a restart.
	tmp := s.path() + ".tmp"
	if err = os.MkdirAll(wsCertDir, 0o700); err == nil {
		if err = os.WriteFile(tmp, b, 0o600); err == nil {
			err = os.Rename(tmp, s.path())
		}
	}
	if err != nil {
		log.Printf("ws: the certificate could not be kept (%v); a new one is made at the next start", err)
	}
	return nil
}

// get is tls.Config.GetCertificate.
func (s *wsCertSource) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.now().Sub(s.checked) < wsCertRecheck {
		return s.cert, nil
	}
	s.checked = s.now()
	if s.certFile == "" {
		if !s.fresh(s.cert) {
			if err := s.makeSelfSigned(); err != nil {
				log.Printf("ws: renewing the certificate failed: %v", err)
			} else {
				log.Printf("ws: self-signed certificate renewed")
			}
		}
	} else if t := s.mtime(); t.After(s.stamp) {
		c, err := tls.LoadX509KeyPair(s.certFile, s.keyFile)
		if err != nil {
			// Half-written during a renewal: keep the old one and look again later.
			log.Printf("ws: the certificate changed but does not load yet: %v", err)
		} else {
			s.cert, s.stamp = &c, t
			log.Printf("ws: certificate reloaded")
		}
	}
	return s.cert, nil
}
