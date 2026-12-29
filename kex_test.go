package main

import (
	"bytes"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"
)

// link is a pair of tunnels joined by channels, with the receive path of the real loops.
type link struct {
	to   chan []byte
	drop *bool
}

func (l link) Send(p []byte) error {
	if l.drop != nil && *l.drop {
		return nil
	}
	l.to <- append([]byte(nil), p...)
	return nil
}

type end struct {
	t    *Tunnel
	out  link
	in   chan []byte
	data chan []byte
	stop chan struct{}
}

func (e *end) recv() {
	op := newOpener()
	for {
		select {
		case <-e.stop:
			return
		case pkt := <-e.in:
			plain, _, ok := e.t.openSeq(op, pkt)
			if !ok {
				e.t.handleStaleSession(op, netip.AddrPort{})
				continue
			}
			if len(plain) == 0 || e.t.handleSession(plain) {
				continue
			}
			e.data <- append([]byte(nil), plain...)
		}
	}
}

func testCfg(role, obfs string, mtu int) *Config {
	c := &Config{Role: role, Obfs: obfs, MTU: mtu, RekeyInterval: 3600}
	c.applyDefaults()
	return c
}

func startEnd(cfg *Config, psk []byte, in, out chan []byte, hello bool) *end {
	t := newTunnel(cfg, psk)
	e := &end{t: t, out: link{to: out}, in: in, data: make(chan []byte, 64), stop: make(chan struct{})}
	if hello {
		t.setPeer(mustAddr("192.0.2.1:1"))
	}
	go e.recv()
	go t.runSessions(e.out, hello)
	return e
}

func (e *end) deliver(t *testing.T, to *end, msg string) {
	t.Helper()
	if err := e.out.Send(e.t.sealInto(newSealer(), []byte(msg))); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-to.data:
		if !bytes.Equal(got, []byte(msg)) {
			t.Fatalf("got %q want %q", got, msg)
		}
	case <-time.After(time.Second):
		t.Fatalf("%q was not delivered", msg)
	}
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func established(a, b *end) func() bool {
	return func() bool {
		x, y := a.t.sess.send.Load(), b.t.sess.send.Load()
		if x == nil || y == nil {
			return false
		}
		msg := []byte("probe")
		s := newSealer()
		p, _, ok := b.t.openSeq(newOpener(), a.t.sealInto(s, msg))
		return ok && bytes.Equal(p, msg)
	}
}

func TestSessionEstablishAndRestart(t *testing.T) {
	for _, tc := range []struct {
		obfs string
		mtu  int
		pq   bool
	}{{"none", 1300, true}, {"quic2", 1300, true}, {"dtls", 1200, false}} {
		psk := make([]byte, 32)
		rand.Read(psk)
		ab, ba := make(chan []byte, 256), make(chan []byte, 256)
		a := startEnd(testCfg("a", tc.obfs, tc.mtu), psk, ba, ab, false)
		b := startEnd(testCfg("b", tc.obfs, tc.mtu), psk, ab, ba, true)
		waitFor(t, "session", established(a, b))
		if got := a.t.sess.send.Load().pq; got != tc.pq {
			t.Fatalf("%s: pq=%v want %v", tc.obfs, got, tc.pq)
		}
		a.deliver(t, b, "a to b")
		b.deliver(t, a, "b to a")

		// Traffic under the session key cannot be read with the pre-shared key alone.
		pkt := append([]byte(nil), a.t.sealInto(newSealer(), []byte("secret"))...)
		if _, _, ok := newTunnel(testCfg("b", tc.obfs, tc.mtu), psk).openSeq(newOpener(), pkt); ok {
			t.Fatal("session traffic opened with the pre-shared key only")
		}

		// The responder restarts: its HELLO brings new keys at once, with no silent period.
		close(b.stop)
		b = startEnd(testCfg("b", tc.obfs, tc.mtu), psk, ab, ba, true)
		waitFor(t, "session after responder restart", established(a, b))
		a.deliver(t, b, "after responder restart")
		b.deliver(t, a, "and back")

		// The initiator restarts: its data is readable immediately, before any handshake.
		close(a.stop)
		a = startEnd(testCfg("a", tc.obfs, tc.mtu), psk, ba, ab, false)
		a.deliver(t, b, "straight after initiator restart")
		waitFor(t, "session after initiator restart", established(a, b))
		b.deliver(t, a, "reply")
		close(a.stop)
		close(b.stop)
	}
}

// A peer that never answers (an older build) leaves the link on the pre-shared key.
func TestSessionPeerWithoutSupport(t *testing.T) {
	psk := make([]byte, 32)
	ab, ba := make(chan []byte, 256), make(chan []byte, 256)
	a := startEnd(testCfg("a", "none", 1300), psk, ba, ab, false)
	off := testCfg("b", "none", 1300)
	no := false
	off.Session.Enabled = &no
	b := startEnd(off, psk, ab, ba, false)
	defer close(a.stop)
	defer close(b.stop)
	a.deliver(t, b, "still works")
	b.deliver(t, a, "both ways")
	if a.t.sess.send.Load() != nil {
		t.Fatal("session appeared with no answer")
	}
}

// A sender whose clock went backwards still gets a session, and then its data is accepted.
func TestSessionAfterClockStepBack(t *testing.T) {
	psk := make([]byte, 32)
	ab, ba := make(chan []byte, 256), make(chan []byte, 256)
	b := startEnd(testCfg("b", "none", 1300), psk, ab, ba, true)
	a := startEnd(testCfg("a", "none", 1300), psk, ba, ab, false)
	waitFor(t, "session", established(a, b))
	a.deliver(t, b, "one")
	b.t.replay.check(^uint64(0) >> 2) // the window now believes the peer is far ahead
	close(a.stop)
	a = startEnd(testCfg("a", "none", 1300), psk, ba, ab, false)
	a.t.setPeer(mustAddr("192.0.2.2:1"))
	waitFor(t, "session despite stale numbering", func() bool { return a.t.sess.send.Load() != nil })
	a.deliver(t, b, "two")
	close(a.stop)
	close(b.stop)
}
func mustAddr(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }
