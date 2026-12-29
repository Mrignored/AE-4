// Carrier rate limiting.
//
// This exists because of a measurement, not a theory. Sweeping offered UDP rate against
// delivered rate on this project's own link produced a cliff rather than a curve:
//
//	offered      delivered     loss
//	185 Mbit/s   183 Mbit/s      0%
//	210 Mbit/s   210 Mbit/s      0%
//	220 Mbit/s   145 Mbit/s     34%
//	260 Mbit/s   155 Mbit/s     40%
//
// That is a policer. Below its threshold the path is perfect; a few percent above it, a
// third of the traffic is discarded and *delivered* throughput falls by a quarter. Pushing
// harder makes the link slower.
//
// TCP cannot see this. Congestion control probes upward until it loses packets, so it sits
// permanently on the wrong side of the cliff: measured here, BBR offered 232 Mbit/s to
// deliver 194, retransmitting 18% — while a paced 190 Mbit/s delivered 188 with no loss at
// all. Nearly the same goodput for 20% less traffic on the wire, and without the retransmit
// storm that adds latency and jitter to every other connection sharing the tunnel.
//
// So: shape here, below the policer, and the policer never engages. Shaping and policing
// are not the same thing. A policer drops what exceeds the rate; this delays it, which
// backs pressure up through the TUN queue to the inner TCP senders, and they slow down on
// their own — which is what congestion control is for.
//
// Off by default. It has to be set from a measurement of your own path; a wrong value is
// just a speed limit.
//
// rate_jitter_pct (optional) makes the target rate wander within ±pct of the base every
// few tens of seconds. A perfectly flat rate over hours is itself a behavioural signature;
// the jitter costs nothing measurable and breaks that signature without changing the
// long-term average volume.
package main

import (
	"math/rand"
	"sync"
	"time"
)

// pacer is a token bucket over carrier bytes. The keepalive and probe frames deliberately
// bypass it — a handful of small packets a minute is not what a rate limit is for, and
// delaying a keepalive could make an idle tunnel look dead.
//
// The UDP and TCP carriers run one pump per TUN queue and every pump shares the carrier's
// pacer, so wait takes a lock. It is held across the sleep on purpose: the point of the
// bucket is that the pumps together never exceed the rate, and a pump that finds the bucket
// empty has nothing useful to do until it refills anyway.
type pacer struct {
	mu          sync.Mutex
	bytesPerSec float64 // current effective rate (may wander when jitter is on)
	baseBPS     float64 // original rate from config; 0 when no jitter
	jitterPct   float64 // 0..100; 0 disables wandering
	burst       float64
	tokens      float64
	last        time.Time
	nextJitter  time.Time
}

// newPacer returns nil when rate is 0, which callers treat as "no limit".
// jitterPct is the ± percentage band the rate may wander in (0 = fixed rate).
func newPacer(mbps float64, jitterValues ...float64) *pacer {
	jitterPct := 0.0
	if len(jitterValues) > 0 {
		jitterPct = jitterValues[0]
	}
	if mbps <= 0 {
		return nil
	}
	if jitterPct < 0 {
		jitterPct = 0
	}
	if jitterPct > 90 {
		jitterPct = 90 // hard ceiling so the floor never collapses to near-zero
	}
	bps := mbps * 1e6 / 8
	p := &pacer{
		bytesPerSec: bps,
		baseBPS:     bps,
		jitterPct:   jitterPct,
		// A tenth of a second of burst. Large enough that a full send batch never has to
		// wait on an idle link, small enough that the queue it can build stays far below
		// anything a user would notice.
		burst:  bps * 0.1,
		tokens: bps * 0.1,
		last:   time.Now(),
	}
	if jitterPct > 0 {
		p.rollRate()
	}
	return p
}

// minPacerSleep is the shortest sleep worth asking for. Below roughly this, the scheduler's
// own granularity dominates and the call costs more than the delay it is trying to create;
// the shortfall is carried as debt instead and settled by the next call.
const minPacerSleep = 200 * time.Microsecond

// jitterInterval is how often the effective rate is re-rolled when jitter is enabled.
// Long enough that short flows still see a stable rate, short enough that a multi-hour
// observer sees several distinct plateaus rather than one flat line.
const jitterInterval = 45 * time.Second

// rollRate picks a new effective rate uniformly inside [base*(1-j), base*(1+j)] and
// rescales the burst bucket to match. Must be called with the lock held (or during init).
func (p *pacer) rollRate() {
	if p.jitterPct <= 0 || p.baseBPS <= 0 {
		return
	}
	frac := (rand.Float64()*2 - 1) * (p.jitterPct / 100) // [-j .. +j]
	p.bytesPerSec = p.baseBPS * (1 + frac)
	p.burst = p.bytesPerSec * 0.1
	// Do not reset tokens — keep whatever credit/debt we have so the transition is smooth.
	p.nextJitter = time.Now().Add(jitterInterval + time.Duration(rand.Int63n(int64(15*time.Second))))
}

// accrue credits the tokens earned since the last call. It must be the *only* place the
// clock is read, because the credit has to be computed from the time that actually passed.
// Crediting the time we asked to sleep for, rather than the time we really slept, silently
// throws away the scheduler's overshoot — which on a millisecond-granularity timer against
// a sub-millisecond request meant discarding most of every interval, and shaped a nominal
// 100 Mbit/s down to 22.
func (p *pacer) accrue() {
	now := time.Now()
	if p.jitterPct > 0 && !p.nextJitter.IsZero() && now.After(p.nextJitter) {
		p.rollRate()
	}
	if elapsed := now.Sub(p.last).Seconds(); elapsed > 0 {
		p.tokens += elapsed * p.bytesPerSec
		if p.tokens > p.burst {
			p.tokens = p.burst
		}
		p.last = now
	}
}

// wait blocks until n bytes may be sent.
func (p *pacer) wait(n int) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.accrue()
	need := float64(n)
	if p.tokens < need {
		deficit := need - p.tokens
		if d := time.Duration(deficit / p.bytesPerSec * float64(time.Second)); d > minPacerSleep {
			time.Sleep(d)
			p.accrue()
		}
	}
	// Tokens may go negative. That is deliberate: a batch larger than the bucket still
	// goes out in one piece, and the debt simply delays the next one.
	p.tokens -= need
}
