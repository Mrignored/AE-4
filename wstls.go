// TLS for the WebSocket dialer. By default the ClientHello is Chrome's: Go's own is easy to
// tell apart from any browser's, and this connection's whole disguise is to look like one.
package main

import (
	"crypto/tls"
	"fmt"
	"net"

	utls "github.com/refraction-networking/utls"
)

const (
	wsFingerprintChrome = "chrome"
	wsFingerprintGo     = "go" // the standard library's ClientHello
)

// chromeHello is Chrome's ClientHello as it sends it for a WebSocket: ALPN offers http/1.1
// only, and the HTTP/2 settings extension that only accompanies h2 is left out.
func chromeHello() (utls.ClientHelloSpec, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		return spec, err
	}
	ext := spec.Extensions[:0]
	for _, e := range spec.Extensions {
		switch x := e.(type) {
		case *utls.ALPNExtension:
			x.AlpnProtocols = []string{"http/1.1"}
		case *utls.ApplicationSettingsExtension, *utls.ApplicationSettingsExtensionNew:
			continue
		}
		ext = append(ext, e)
	}
	spec.Extensions = ext
	return spec, nil
}

// wsClientTLS runs the TLS handshake and describes the result for ws-check.
func wsClientTLS(raw net.Conn, cfg *tls.Config, fingerprint string) (net.Conn, string, error) {
	if fingerprint == wsFingerprintGo {
		tc := tls.Client(raw, cfg)
		if err := tc.Handshake(); err != nil {
			return nil, "", err
		}
		st := tc.ConnectionState()
		cert := "-"
		if len(st.PeerCertificates) > 0 {
			c := st.PeerCertificates[0]
			cert = fmt.Sprintf("%q issued by %q", c.Subject.CommonName, c.Issuer.CommonName)
		}
		return tc, fmt.Sprintf("tls %s, alpn %q, certificate %s", tls.VersionName(st.Version), st.NegotiatedProtocol, cert), nil
	}
	spec, err := chromeHello()
	if err != nil {
		return nil, "", err
	}
	uc := utls.UClient(raw, &utls.Config{
		ServerName:         cfg.ServerName,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
		MinVersion:         cfg.MinVersion,
	}, utls.HelloCustom)
	if err := uc.ApplyPreset(&spec); err != nil {
		return nil, "", err
	}
	if err := uc.Handshake(); err != nil {
		return nil, "", err
	}
	st := uc.ConnectionState()
	cert := "-"
	if len(st.PeerCertificates) > 0 {
		c := st.PeerCertificates[0]
		cert = fmt.Sprintf("%q issued by %q", c.Subject.CommonName, c.Issuer.CommonName)
	}
	return uc, fmt.Sprintf("tls %s (chrome hello), alpn %q, certificate %s", tls.VersionName(st.Version), st.NegotiatedProtocol, cert), nil
}
