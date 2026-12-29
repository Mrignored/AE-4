package main

import (
	"math/rand/v2"
	"testing"
	"time"
)

// A peer restarted with its clock set back counts from a lower sequence number. The loss
// meter must follow it down, or "auto" FEC never hears a loss report again.
func TestFECLossMeterFollowsPeerBackwards(t *testing.T) {
	f := &fecState{}
	for s := uint64(5_000_000_000); s < 5_000_000_100; s++ {
		f.noteRx(s)
	}
	f.noteRx(1_000_000_000)
	if got := f.rxMax.Load(); got != 1_000_000_000 {
		t.Fatalf("rxMax = %d after the peer moved back, want 1000000000", got)
	}
	f.noteRx(999_999_990) // ordinary reordering must not pull it back
	if got := f.rxMax.Load(); got != 1_000_000_000 {
		t.Fatalf("rxMax = %d after reordering", got)
	}
}

// Whatever a parity frame says, the decoder must not panic or index out of range.
func FuzzFECCtrl(fz *testing.F) {
	gfInit()
	fz.Add([]byte{0, ctrlFECParity, fecVersion, 3, 2, 1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 1, 0, 2, 0, 4, 0x45, 0})
	fz.Add([]byte{0, ctrlFECReport, fecVersion, 0, 0, 0, 1, 0, 0, 0, 0, 100, 0, 0, 0, 120, 0, 0, 3, 232, 0, 0, 0, 0})
	tun := &Tunnel{sess: newSessions(&Config{}), replay: newReplayWindow(4096)}
	f := &fecState{t: tun, auto: true, maxK: 20, maxM: 4, target: 0.0001}
	f.dec.f = f
	f.dec.wake = make(chan struct{}, 1)
	f.dec.slotCap = 1600
	fz.Fuzz(func(t *testing.T, p []byte) {
		f.handleCtrl(p)
		if f.dec.active.Load() {
			pkt := make([]byte, 1+rand.IntN(1599))
			pkt[0] = 0x45
			f.store(uint64(rand.IntN(64)), pkt)
		}
		f.dec.mu.Lock()
		for _, g := range f.dec.pending {
			g.queued = g.queued.Add(-fecWait * 2)
		}
		f.dec.processLocked(timeNowPlus())
		f.dec.nout = 0
		f.dec.sweepLocked(timeNowPlus(), 0)
		f.dec.mu.Unlock()
	})
}

func timeNowPlus() time.Time { return time.Now().Add(time.Second) }
