//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func udpSumOK(ip []byte) bool {
	u := ip[20:]
	var pseudo [12]byte
	copy(pseudo[:8], ip[12:20])
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:], uint16(len(u)))
	return inetChecksum(pseudo[:], u) == 0
}

func TestDesyncFakeAndFragments(t *testing.T) {
	tun := &Tunnel{}
	tun.setPeer(netip.MustParseAddrPort("192.0.2.9:443"))
	a := &desyncAgent{t: tun, src: netip.MustParseAddr("192.0.2.1"), srcPort: 51820}
	for _, n := range []int{1200, 1201, 57} {
		payload := bytes.Repeat([]byte{0xa7, 0x13, 0x01}, 500)[:n]
		pkt := a.buildRawFake(payload, 7, false)
		if len(pkt) != 28+n || inetChecksum(pkt[:20]) != 0 || !udpSumOK(pkt) || pkt[8] != 7 {
			t.Fatalf("fake of %d bytes is malformed", n)
		}
		if udpSumOK(a.buildRawFake(payload, 7, true)) {
			t.Fatal("badsum fake has a good checksum")
		}
		f1, f2, ok := fragmentIPv4(pkt, 24)
		if !ok || inetChecksum(f1[:20]) != 0 || inetChecksum(f2[:20]) != 0 {
			t.Fatal("fragmenting failed")
		}
		if got := append(bytes.Clone(f1[20:]), f2[20:]...); !bytes.Equal(got, pkt[20:]) {
			t.Fatal("fragments do not reassemble")
		}
		if binary.BigEndian.Uint16(f1[6:8]) != 0x2000 || binary.BigEndian.Uint16(f2[6:8]) != 3 {
			t.Fatal("wrong fragment offsets")
		}
	}
}

// A fake must never be given a TTL that reaches the peer by way of the learned hop count.
func TestDesyncTTL(t *testing.T) {
	for ttl := 0; ttl < 256; ttl++ {
		hop := hopCountGuess(uint8(ttl))
		if got := clampTTL(hop, -1, 3, 20); hop != 0 && got != 0 && got >= hop {
			t.Fatalf("ttl %d: hop %d gives fake ttl %d", ttl, hop, got)
		}
	}
}

// The peer can change address family by roaming; the IPv4-only injector must sit that out.
func TestDesyncIPv6PeerDoesNotPanic(t *testing.T) {
	tun := &Tunnel{}
	tun.setPeer(netip.MustParseAddrPort("[2001:db8::1]:443"))
	cfg := DesyncConfig{}
	cfg.applyDefaults()
	*cfg.AutoTTL = false
	a := &desyncAgent{t: tun, cfg: cfg, src: netip.MustParseAddr("192.0.2.1"), fd: 0}
	a.sendBurst()
}
