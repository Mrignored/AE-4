package main

import (
	"crypto/tls"
	"net"
	"slices"
	"testing"
)

// The hello on the wire is a browser's: it carries GREASE values and offers only http/1.1.
func TestWSChromeHello(t *testing.T) {
	cert, err := wsSelfSigned("example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, fp := range []string{"", wsFingerprintChrome, wsFingerprintGo} {
		c, s := net.Pipe()
		var seen *tls.ClientHelloInfo
		done := make(chan error, 1)
		go func() {
			done <- tls.Server(s, &tls.Config{
				Certificates: []tls.Certificate{cert},
				NextProtos:   []string{"http/1.1"},
				GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
					seen = h
					return nil, nil
				},
			}).Handshake()
		}()
		conn, _, err := wsClientTLS(c, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true}, fp)
		if err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		grease := slices.ContainsFunc(seen.CipherSuites, func(v uint16) bool { return v&0x0f0f == 0x0a0a })
		if grease != (fp != wsFingerprintGo) {
			t.Fatalf("fingerprint %q: grease=%v", fp, grease)
		}
		if !slices.Equal(seen.SupportedProtos, []string{"http/1.1"}) && fp != wsFingerprintGo {
			t.Fatalf("fingerprint %q: alpn %v", fp, seen.SupportedProtos)
		}
		_ = conn
		c.Close()
		s.Close()
	}
}
