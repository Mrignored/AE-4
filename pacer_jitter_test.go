package main

import "testing"

func TestPacerRateJitterClampsAndStaysInsideBand(t *testing.T) {
	p := newPacer(80, 120) // the public config value is capped at 90%.
	if p == nil || p.jitterPct != 90 {
		t.Fatalf("jitter should clamp to 90%%, got %#v", p)
	}

	base := 80e6 / 8
	for i := 0; i < 100; i++ {
		p.mu.Lock()
		p.rollRate()
		rate := p.bytesPerSec
		p.mu.Unlock()
		if rate < base*0.1 || rate > base*1.9 {
			t.Fatalf("rolled rate %v is outside the clamped ±90%% band", rate)
		}
	}
}

func TestPacerRateJitterInvalidAndDisabledValues(t *testing.T) {
	if newPacer(0, 25) != nil || newPacer(-1, 25) != nil {
		t.Fatal("non-positive rate must disable the pacer")
	}
	p := newPacer(25, -5)
	if p == nil || p.jitterPct != 0 || p.bytesPerSec != 25e6/8 {
		t.Fatalf("negative jitter should clamp to a fixed rate, got %#v", p)
	}
}
