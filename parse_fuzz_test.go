package main

// Fuzz targets for everything that reads bytes a stranger can send to this server.
// Run one with: go test -run XXX -fuzz FuzzQUIC .

import (
	"bufio"
	"bytes"
	"testing"
)

func FuzzQUIC(f *testing.F) {
	// Initial keys derive from the packet itself, so anybody can send a validly encrypted
	// one: the frame and ClientHello walkers are reachable and are fuzzed directly.
	f.Add(buildClientHello("www.cloudflare.com"))
	f.Add([]byte{0x06, 0x00, 0x40, 0x10, 0x01, 0x00, 0x00, 0x0c})
	f.Add([]byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x00, 0x00, 0x44, 0xb0})
	f.Fuzz(func(t *testing.T, b []byte) {
		sniFromFrames(b)
		sniFromClientHello(b)
		quicPeekInitialSNI(append([]byte(nil), b...))
		quicParseLongCIDs(b)
		if quicIsLongHeader(b) {
			quicLongVersion(b)
			serverInitialFor(append([]byte(nil), b...))
		}
		dtlsIsCover(b)
	})
}

func FuzzWS(f *testing.F) {
	f.Add([]byte("GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
	f.Add([]byte{0x82, 0x7e, 0x01, 0x00, 1, 2, 3})
	f.Add([]byte{0x02, 0x81, 0, 0, 0, 0, 9, 0x80, 0xff, 0x80, 0, 0, 0, 0})
	s := &wsServer{path: "/ws"}
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := readWSRequest(bufio.NewReader(bytes.NewReader(b))); err == nil {
			s.upgradeKey(r)
		}
		rd := &wsReader{br: bufio.NewReader(bytes.NewReader(b))}
		for i := 0; i < 64; i++ {
			if _, _, err := rd.next(); err != nil {
				break
			}
		}
	})
}

func FuzzICMPParse(f *testing.F) {
	f.Add(append([]byte{0x45, 0, 0, 40, 0, 0, 0, 0, 64, 1, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 8, 0, 0, 0, 0, 0, 0, 1}, make([]byte, 20)...), true)
	f.Fuzz(func(t *testing.T, b []byte, mimic bool) {
		c := &icmpCarrier{mimic: mimic, ids: []uint16{0}}
		c.parse(b, len(b))
		parseTTL(b)
		parseGROSegment(b)
	})
}

func FuzzOpen(f *testing.F) {
	f.Add(make([]byte, 64))
	f.Add([]byte{0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31})
	var tunnels []*Tunnel
	for _, obfs := range []string{obfsNone, obfsQUIC, obfsQUICv2, obfsDTLS} {
		_, tn := tunPair(f, cipherAESGCM, obfs, 0)
		tunnels = append(tunnels, tn)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, tn := range tunnels {
			tn.openSeq(newOpener(), append([]byte(nil), b...))
		}
	})
}
