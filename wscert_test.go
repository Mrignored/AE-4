package main

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"testing"
	"time"
)

func leafOf(t *testing.T, s *wsCertSource) *x509.Certificate {
	t.Helper()
	c, err := s.get(nil)
	if err != nil {
		t.Fatal(err)
	}
	l, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestWSCertKeptAndRenewed(t *testing.T) {
	old := wsCertDir
	wsCertDir = t.TempDir()
	defer func() { wsCertDir = old }()

	a, err := newWSCertSource("", "", "example.org")
	if err != nil {
		t.Fatal(err)
	}
	first := leafOf(t, a)
	b, err := newWSCertSource("", "", "example.org")
	if err != nil {
		t.Fatal(err)
	}
	if leafOf(t, b).SerialNumber.Cmp(first.SerialNumber) != 0 {
		t.Fatal("the certificate changed across a restart")
	}
	if st, err := os.Stat(b.path()); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("certificate file: %v", err)
	}
	b.now = func() time.Time { return time.Now().Add(70 * 24 * time.Hour) }
	if leafOf(t, b).SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Fatal("not renewed 20 days before expiry")
	}
}

func TestWSCertOperatorFilesReloaded(t *testing.T) {
	old := wsCertDir
	wsCertDir = t.TempDir()
	defer func() { wsCertDir = old }()

	gen := func(name string) *wsCertSource {
		s, err := newWSCertSource("", "", name)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	one, two := gen("one.example"), gen("two.example")
	live := wsCertDir + "/live.pem"
	copyTo := func(from string, at time.Time) {
		b, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(live, b, 0o600); err != nil {
			t.Fatal(err)
		}
		os.Chtimes(live, at, at)
	}
	copyTo(one.path(), time.Now().Add(-time.Hour))
	s, err := newWSCertSource(live, live, "x")
	if err != nil {
		t.Fatal(err)
	}
	copyTo(two.path(), time.Now())
	s.now = func() time.Time { return time.Now().Add(time.Minute) }
	if got := leafOf(t, s).Subject.CommonName; got != "two.example" {
		t.Fatalf("still serving %s after the files changed", got)
	}
}

// A real TLS stack must accept the tcp carrier's opening as a browser's.
func TestTCPClientHelloIsABrowsers(t *testing.T) {
	rec := buildTLSClientHelloRecord("www.example.org")
	if len(rec) < 200 {
		t.Fatalf("no ClientHello (%d bytes)", len(rec))
	}
	cli, srv := net.Pipe()
	defer cli.Close()
	seen := make(chan *tls.ClientHelloInfo, 1)
	go func() {
		tls.Server(srv, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			seen <- h
			return nil, net.ErrClosed
		}}).Handshake()
		srv.Close()
	}()
	go func() {
		cli.Write(rec)
		buf := make([]byte, 64)
		cli.Read(buf) // the alert
	}()
	select {
	case h := <-seen:
		if h.ServerName != "www.example.org" || len(h.CipherSuites) < 10 {
			t.Fatalf("name %q, %d suites", h.ServerName, len(h.CipherSuites))
		}
		for _, p := range h.SupportedProtos {
			if p == "h3" {
				t.Fatal("offers h3 over TCP")
			}
		}
		for _, e := range h.Extensions {
			if e == 0x39 {
				t.Fatal("carries QUIC transport parameters over TCP")
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("not parsed as a ClientHello")
	}
	sid := helloSessionID(rec[tlsRecordHeaderLen:])
	flight := buildTLSServerFlight(rec[tlsRecordHeaderLen:])
	if len(sid) != 32 || string(flight[5+4+2+32+1:5+4+2+32+1+32]) != string(sid) {
		t.Fatal("ServerHello does not echo the session id")
	}
}
