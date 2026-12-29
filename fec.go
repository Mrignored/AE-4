// Forward error correction for the datagram carriers (udp, hopping udp, icmp).
//
// Why this exists. The reference path loses 0.5-2.7 % of Exit->Iran datagrams at ANY rate
// (a raw-UDP sweep shows the same loss at 5 Mbit/s as at 100), while Iran->Exit loses
// nothing. That is not congestion the tunnel could back off from; it is a property of the
// path. Every inner TCP flow pays for it as if it were congestion: a loss-based sender at
// 125 ms RTT and 1 % loss is held to a few Mbit/s by its own arithmetic (Mathis: rate ~
// MSS / (RTT * sqrt(p))), and the end user's phone or laptop runs exactly such a sender —
// the servers' BBR setting never reaches it. Retransmission costs at least one full round
// trip per lost packet; parity sent alongside the data repairs the hole a few milliseconds
// later, below the inner TCP, which then never sees the loss at all.
//
// How it works.
//
//   - The sender groups up to k consecutive data packets of one TUN pump and, when the group
//     fills (or flush_ms passes), emits m parity frames: a systematic Reed-Solomon code over
//     GF(2^8) built from a Cauchy matrix, so ANY k of the k+m frames rebuild the group. The
//     first parity row is all ones, so the common m=1 case is plain XOR at memory speed.
//
//   - Data packets go out exactly as before — no header, no delay, no extra byte. A parity
//     frame is an ordinary sealed tunnel packet whose inner payload is a control frame
//     (first byte 0x00, which no IP packet can start with), so on the wire it is the same
//     high-entropy datagram as everything else, and a peer running an older build simply
//     drops it (probe.go explains why that is safe).
//
//   - The receiver keeps the last fecRingSize authenticated packets by sequence number. A
//     parity frame names the sequence numbers it covers; if some are missing and enough
//     parity has arrived, the missing packets are rebuilt and written to the TUN at once.
//     Nothing waits for anything: data is delivered the moment it arrives, recovery only
//     ever adds packets.
//
//   - Adaptive by default ("auto"). Each receiver measures the loss of the direction it
//     receives from the gaps in the authenticated sequence numbers and reports it to the
//     sender about once a second while traffic flows. The sender picks the cheapest (k, m)
//     that holds residual loss below target_loss, and sends NO parity at all while the
//     reported loss is negligible. A peer on an older build never reports, so the sender
//     never adds parity for it — "auto" is safe to have on everywhere.
//
//   - Path loss, not congestion loss. Measured live, a saturating flow on the reference path
//     loses ~3 % in bursts at a rate limiter, with no loss at all below it. Parity cannot fix
//     that — the bursts are longer than any group can cover — and the extra traffic only
//     feeds the limiter: auto mode sized to that figure cost a third of the throughput. The
//     two kinds differ in one way that can be measured: path loss is there at every rate,
//     congestion loss only at the top of it. So the estimate that sizes the parity is built
//     only from windows received at a moderate rate (below half the recent peak, or below
//     fecLowRatePPS), and loss seen while the link runs flat out never raises it.
//
// Wire formats of the inner control frames (all inside the AEAD):
//
//	parity: [0]=0x00 [1]=3 [2]=ver [3]=n data [4]=m parity [5]=j index
//	        [6:14]=seq of data 0  [14:14+2(n-1)]=signed 16-bit seq offsets of data 1..n-1
//	        [..]=shard
//	report: [0]=0x00 [1]=4 [2]=ver [3]=0 [4:8]=loss ppm [8:12]=received [12:16]=expected
//	        [16:20]=window ms [20:24]=zero (keeps the frame >= ctrlFrameLen, so an old
//	        build's probe handler swallows it instead of writing it to the TUN)
//
// A shard is the 2-byte big-endian packet length followed by the packet, zero-padded to the
// group's longest member, so a rebuilt packet comes back at exactly its original length.
package main

import (
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math"
	mrand "math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ctrlFECParity = 3
	ctrlFECReport = 4

	fecVersion   = 1
	fecMaxData   = 32 // k ceiling: the deltas fit a frame and the matrix stays tiny
	fecMaxParity = 8  // m ceiling
	fecHdrLen    = 14 // magic, type, version, n, m, j, base seq

	fecReportLen = 24

	// The receive ring. 4096 matches the replay window: a packet the ring has forgotten is
	// one the replay window would refuse to deliver anyway.
	fecRingSize = 4096

	fecGroupTTL    = 2 * time.Second  // an incomplete group is given up after this
	fecMaxGroups   = 4096             // pressure valve on the open-group map
	fecActiveFor   = 10 * time.Second // the ring stores packets only while parity is arriving
	fecReportStale = 60 * time.Second // no report for this long: the sender stops adding parity
	fecMinReport   = 20               // packets a window needs before its loss figure means anything

	// Below this the parity costs more than the loss: one lost packet in 5000.
	fecMinLoss = 0.0002

	// The path-loss estimate (see the package comment). A window counts toward it when its
	// receive rate is below this many packets a second (~25 Mbit/s of full-size packets) or
	// below half the recent peak, and it carried at least fecMinWindow expected packets. The
	// estimate is the MEDIAN loss of the last fecSamples such windows (at least fecMinSamples
	// of them, none older than fecSampleAge). A median, because a rate threshold alone was
	// fooled live: the ramp of a saturating flow (slow-start overshoot) and its tail both run
	// below half the peak and lose heavily, and one such window in a decayed sum lifted a
	// clean path's estimate to 1.4 % and put 25 % parity on it. Path loss shows up in nearly
	// every window; a transient burst in one or two, which the median ignores.
	fecLowRatePPS = 2500
	fecMinWindow  = 200
	fecSamples    = 15
	fecMinSamples = 6
	fecSampleAge  = 10 * time.Minute
)

type fecSample struct {
	loss float64
	at   int64 // unix nanos
}

// FECConfig is the "fec" block.
type FECConfig struct {
	Mode    string  `json:"mode"`        // "auto" (default), "on" (fixed k+m) or "off"
	Data    int     `json:"data"`        // data packets per group: fixed in "on", ceiling in "auto"; default 20
	Parity  int     `json:"parity"`      // parity per group: fixed in "on" (default 2), ceiling in "auto" (default 4)
	FlushMs int     `json:"flush_ms"`    // close a group that has not filled after this many ms; default 6
	Target  float64 `json:"target_loss"` // "auto": residual loss to aim for, as a fraction; default 0.0001
}

func (c *FECConfig) applyDefaults() {
	switch c.Mode {
	case "", "auto":
		c.Mode = "auto"
	}
	if c.Data <= 0 {
		c.Data = 20
	}
	if c.Data < 2 {
		c.Data = 2
	}
	if c.Data > fecMaxData {
		c.Data = fecMaxData
	}
	if c.Parity <= 0 {
		c.Parity = 4
		if c.Mode == "on" {
			c.Parity = 2
		}
	}
	if c.Parity > fecMaxParity {
		c.Parity = fecMaxParity
	}
	if c.FlushMs <= 0 {
		c.FlushMs = 6
	}
	if c.FlushMs > 200 {
		c.FlushMs = 200
	}
	if c.Target <= 0 || c.Target >= 0.1 {
		c.Target = 0.0001
	}
}

func fecModeKnown(m string) bool { return m == "auto" || m == "on" || m == "off" }

// ---------------------------------------------------------------------------
// GF(2^8) arithmetic (polynomial 0x11d) and the coding matrix
// ---------------------------------------------------------------------------

var (
	gfExp    [512]byte
	gfLog    [256]byte
	gfMulTab *[256][256]byte
	gfOnce   sync.Once

	// fecCoef[j][i] multiplies data shard i into parity j. A Cauchy matrix
	// 1/(x_j + y_i) with x_j = 128+j, y_i = i, each column scaled so row 0 is all ones.
	// Scaling columns by non-zero constants keeps every square submatrix non-singular, which
	// is the property decoding needs: any e missing data shards can be solved from any e
	// parity rows.
	fecCoef [fecMaxParity][fecMaxData]byte
)

func gfInit() {
	gfOnce.Do(func() {
		x := 1
		for i := 0; i < 255; i++ {
			gfExp[i] = byte(x)
			gfLog[x] = byte(i)
			x <<= 1
			if x&0x100 != 0 {
				x ^= 0x11d
			}
		}
		for i := 255; i < 512; i++ {
			gfExp[i] = gfExp[i-255]
		}
		t := new([256][256]byte)
		for a := 1; a < 256; a++ {
			for b := 1; b < 256; b++ {
				t[a][b] = gfExp[int(gfLog[a])+int(gfLog[b])]
			}
		}
		gfMulTab = t
		for j := 0; j < fecMaxParity; j++ {
			for i := 0; i < fecMaxData; i++ {
				c := gfInv(byte(128+j) ^ byte(i))
				fecCoef[j][i] = gfMul(c, byte(128)^byte(i)) // times 1/C[0][i]
			}
		}
	})
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func gfInv(a byte) byte { return gfExp[255-int(gfLog[a])] } // a != 0

// gfMulAdd does dst ^= c*src over len(src) bytes.
func gfMulAdd(dst, src []byte, c byte) {
	switch c {
	case 0:
		return
	case 1:
		subtle.XORBytes(dst[:len(src)], dst[:len(src)], src)
		return
	}
	row := &gfMulTab[c]
	dst = dst[:len(src)]
	for i, b := range src {
		dst[i] ^= row[b]
	}
}

// gfMulAddShard adds c*shard(pkt) into dst, where shard = 2-byte length || pkt.
func gfMulAddShard(dst, pkt []byte, c byte) {
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(pkt)))
	gfMulAdd(dst[:2], l[:], c)
	gfMulAdd(dst[2:], pkt, c)
}

// gfInvertMatrix inverts the r x r matrix in a, in place. False if it is singular, which a
// Cauchy submatrix never is; the check is for a corrupted frame, not for the maths.
func gfInvertMatrix(a *[fecMaxParity][fecMaxParity]byte, r int) bool {
	var inv [fecMaxParity][fecMaxParity]byte
	for i := 0; i < r; i++ {
		inv[i][i] = 1
	}
	for col := 0; col < r; col++ {
		p := -1
		for row := col; row < r; row++ {
			if a[row][col] != 0 {
				p = row
				break
			}
		}
		if p < 0 {
			return false
		}
		a[p], a[col] = a[col], a[p]
		inv[p], inv[col] = inv[col], inv[p]
		c := gfInv(a[col][col])
		for k := 0; k < r; k++ {
			a[col][k] = gfMul(a[col][k], c)
			inv[col][k] = gfMul(inv[col][k], c)
		}
		for row := 0; row < r; row++ {
			if row == col || a[row][col] == 0 {
				continue
			}
			f := a[row][col]
			for k := 0; k < r; k++ {
				a[row][k] ^= gfMul(f, a[col][k])
				inv[row][k] ^= gfMul(f, inv[col][k])
			}
		}
	}
	*a = inv
	return true
}

// ---------------------------------------------------------------------------
// parameter choice
// ---------------------------------------------------------------------------

// fecResidual is the probability that a data packet is lost AND cannot be rebuilt: it is
// lost and at least m of the other k+m-1 frames of its group are lost too. Independent
// loss is assumed; a bursty path does worse, which is what the target's margin is for.
func fecResidual(p float64, k, m int) float64 {
	n := k + m - 1
	cdf, term := 0.0, math.Pow(1-p, float64(n))
	for i := 0; i < m; i++ {
		cdf += term
		term *= float64(n-i) / float64(i+1) * p / (1 - p)
	}
	tail := 1 - cdf
	if tail < 0 {
		tail = 0
	}
	return p * tail
}

// fecMaxOverhead caps parity at a quarter of the data. Loss heavy enough to need more is not
// what FEC is for — it is usually a policer or congestion, and more parity would only feed it.
const fecMaxOverhead = 0.25

// fecChoose picks the cheapest group shape (lowest m/k, within fecMaxOverhead) that meets the
// target, or, when none does, the shape with the lowest residual loss inside the cap.
// m == 0 means "send no parity".
func fecChoose(p float64, maxK, maxM int, target float64) (k, m int) {
	if p < fecMinLoss || maxM <= 0 {
		return maxK, 0
	}
	if p > 0.5 {
		p = 0.5
	}
	bestOH, bestRes := math.Inf(1), math.Inf(1)
	fk, fm := 0, 0 // fallback: lowest residual within the cap
	for mm := 1; mm <= maxM; mm++ {
		for kk := maxK; kk >= 2; kk-- {
			oh := float64(mm) / float64(kk)
			if oh > fecMaxOverhead+1e-9 {
				break // smaller k only costs more
			}
			res := fecResidual(p, kk, mm)
			if res < bestRes {
				fk, fm, bestRes = kk, mm, res
			}
			if res <= target {
				if oh < bestOH-1e-12 {
					k, m, bestOH = kk, mm, oh
				}
				break
			}
		}
	}
	if m == 0 {
		k, m = fk, fm
	}
	if m == 0 { // maxK too small for even one parity inside the cap
		k, m = maxK, 1
	}
	return k, m
}

// ---------------------------------------------------------------------------
// shared state
// ---------------------------------------------------------------------------

type fecState struct {
	t        *Tunnel
	mode     string
	auto     bool
	sending  bool // this end adds parity (mode on/auto)
	maxK     int
	maxM     int
	flush    time.Duration
	target   float64
	shardCap int // longest shard (2 + packet) that may join a group

	curK atomic.Int32
	curM atomic.Int32

	// The path-loss estimate, guarded by estMu: the loss of the last moderate-rate windows,
	// and the recent peak receive rate that defines "moderate".
	estMu      sync.Mutex
	samples    [fecSamples]fecSample
	nsamp      int // filled entries
	isamp      int // next to overwrite
	peakPPS    float64
	prevPPS    float64 // the previous window's rate, for the steadiness test
	loggedOH   float64
	lastReport atomic.Int64 // unix nanos of the last report from the peer
	peerPPM    atomic.Uint32
	basePPM    atomic.Uint32 // the estimate in force, for the stats file

	// One encoder per carrier, shared by every TUN pump: a pump each would split the traffic
	// four ways and close most groups on the timer, half full, at twice the overhead.
	encOnce sync.Once
	enc     *fecEncoder

	// receive-side loss meter
	rxCount atomic.Uint64
	rxMax   atomic.Uint64
	rxPPM   atomic.Uint32

	dec fecDecoder

	cParityTx  atomic.Uint64
	cParityRx  atomic.Uint64
	cRecovered atomic.Uint64
	cFailed    atomic.Uint64
	cLateDup   atomic.Uint64
	cReportsTx atomic.Uint64
	cReportsRx atomic.Uint64
	cSkipped   atomic.Uint64 // packets too large to join a group
}

// newFEC returns nil for the stream carriers, which never lose a datagram.
func newFEC(cfg *Config, t *Tunnel) *fecState {
	if cfg.Transport == "tcp" || cfg.Transport == "ws" {
		return nil
	}
	gfInit()
	fc := &cfg.FEC
	f := &fecState{
		t:       t,
		mode:    fc.Mode,
		auto:    fc.Mode == "auto",
		sending: fc.Mode != "off",
		maxK:    fc.Data,
		maxM:    fc.Parity,
		flush:   time.Duration(fc.FlushMs) * time.Millisecond,
		target:  fc.Target,
	}
	// A parity frame is its longest member plus the shard length and the frame header, so
	// it is the largest datagram the tunnel sends. Keep it inside a 1500-byte path (1472 of
	// UDP payload; the ICMP carrier spends 16 more on its header and mimicry) so it never
	// fragments; a packet too large for that rides without protection rather than forcing
	// every parity frame of its group into two IP fragments.
	limit := 1472
	if cfg.Transport == "icmp" {
		limit = 1472 - 16 - 16 // ICMP header over UDP's, plus the optional ping(8) timeval
	}
	frameRoom := limit - (obfsHeaderLen + innerHeaderLen + aeadOverhead) - fecHdrLen - 2*(f.maxK-1)
	f.shardCap = frameRoom
	if need := cfg.MTU + 2; f.shardCap > need {
		f.shardCap = need
	}
	if f.sending && cfg.MTU+2 > f.shardCap {
		log.Printf("fec: mtu %d leaves no room for parity on a 1500-byte path; packets over %d bytes "+
			"ride without protection (lower mtu to %d or below to protect everything)",
			cfg.MTU, f.shardCap-2, f.shardCap-2)
	}
	f.dec.f = f
	f.dec.wake = make(chan struct{}, 1)
	f.dec.slotCap = cfg.MTU + 64
	if f.dec.slotCap < 1600 {
		f.dec.slotCap = 1600
	}
	f.curK.Store(int32(f.maxK))
	if fc.Mode == "on" {
		f.curM.Store(int32(f.maxM))
	}
	return f
}

func (f *fecState) describe() string {
	if f == nil {
		return "fec=n/a"
	}
	switch f.mode {
	case "on":
		return fmt.Sprintf("fec=on(%d+%d)", f.maxK, f.maxM)
	case "auto":
		return fmt.Sprintf("fec=auto(k<=%d m<=%d target=%g)", f.maxK, f.maxM, f.target)
	}
	return "fec=off"
}

// noteRx feeds the loss meter; every authenticated packet passes through it.
func (f *fecState) noteRx(seq uint64) {
	if f == nil {
		return
	}
	f.rxCount.Add(1)
	for {
		cur := f.rxMax.Load()
		// Far below the maximum is not reordering: the peer restarted with its clock set
		// back. Follow it down, or the meter stops and "auto" parity never comes back.
		if seq <= cur && cur-seq <= seqRebaseGap {
			return
		}
		if f.rxMax.CompareAndSwap(cur, seq) {
			return
		}
	}
}

// onReport takes the peer's loss figure for the direction this end sends in.
func (f *fecState) onReport(fr []byte) {
	if len(fr) < 20 || fr[2] != fecVersion {
		return
	}
	ppm := binary.BigEndian.Uint32(fr[4:8])
	got := float64(binary.BigEndian.Uint32(fr[8:12]))
	exp := float64(binary.BigEndian.Uint32(fr[12:16]))
	ms := float64(binary.BigEndian.Uint32(fr[16:20]))
	if ppm > 1_000_000 || exp <= 0 || ms <= 0 {
		return
	}
	f.cReportsRx.Add(1)
	now := time.Now().UnixNano()
	prev := f.lastReport.Swap(now)
	f.peerPPM.Store(ppm)
	if !f.auto {
		return
	}
	pps := got * 1000 / ms

	f.estMu.Lock()
	if prev == 0 || now-prev > int64(fecReportStale) {
		f.nsamp, f.isamp, f.peakPPS = 0, 0, 0
	}
	if now-prev > int64(3*time.Second) {
		f.prevPPS = 0 // a gap in the reports: the next window starts a new flow, not a steady one
	}
	// The recent peak fades about 1 % a window, so one old burst stops defining "fast".
	f.peakPPS *= 0.99
	if pps > f.peakPPS {
		f.peakPPS = pps
	}
	// Only a window received at a moderate AND steady rate says anything about the path
	// itself. One received flat out mostly measures the limiter it is running into; one whose
	// rate jumped from the window before is the ramp or the tail of a flow — slow-start
	// overshoot and the last burst before a flow stops — and live, those carried 2-7 % loss on
	// a path that lost nothing at a steady rate. A flow held back by real path loss runs
	// steadily, so this costs the estimate nothing it needs.
	steady := f.prevPPS > 0 && pps >= 0.7*f.prevPPS && pps <= f.prevPPS/0.7
	f.prevPPS = pps
	if steady && exp >= fecMinWindow && (pps < fecLowRatePPS || pps < 0.5*f.peakPPS) {
		loss := (exp - got) / exp
		if loss < 0 {
			loss = 0 // reordering across the window edge
		}
		f.samples[f.isamp] = fecSample{loss: loss, at: now}
		f.isamp = (f.isamp + 1) % fecSamples
		if f.nsamp < fecSamples {
			f.nsamp++
		}
	}
	est := f.medianLocked(now)
	f.basePPM.Store(uint32(est * 1e6))
	k, m := fecChoose(est, f.maxK, f.maxM, f.target)
	oldM := f.curM.Load()
	f.curK.Store(int32(k))
	f.curM.Store(int32(m))
	// Log a change of shape, not every report: k drifts by one or two as the estimate
	// decays, which would otherwise be a line a second for as long as the loss lasts.
	oh := float64(m) / float64(k)
	logIt := int32(m) != oldM || math.Abs(oh-f.loggedOH) >= 0.05
	if logIt {
		f.loggedOH = oh
	}
	f.estMu.Unlock()
	if logIt {
		if m == 0 {
			log.Printf("fec: peer reports %.2f%% loss, path loss estimate %.3f%% - parity off", float64(ppm)/1e4, est*100)
		} else {
			log.Printf("fec: peer reports %.2f%% loss, path loss estimate %.3f%% - %d parity per %d packets (+%.0f%%)",
				float64(ppm)/1e4, est*100, m, k, 100*oh)
		}
	}
}

// medianLocked is the path-loss estimate: the median of the recent moderate-rate windows, or
// 0 while there are too few of them to say anything. estMu held.
func (f *fecState) medianLocked(now int64) float64 {
	var v [fecSamples]float64
	n := 0
	for i := 0; i < f.nsamp; i++ {
		if s := f.samples[i]; now-s.at <= int64(fecSampleAge) {
			v[n] = s.loss
			n++
		}
	}
	if n < fecMinSamples {
		return 0
	}
	vs := v[:n]
	slices.Sort(vs)
	if n%2 == 1 {
		return vs[n/2]
	}
	return (vs[n/2-1] + vs[n/2]) / 2
}

// handleCtrl consumes FEC control frames; the recovery worker writes whatever parity rebuilds.
// Returns false for anything that is not an FEC frame.
func (f *fecState) handleCtrl(p []byte) bool {
	if f == nil || len(p) < 3 || p[0] != ctrlMagic {
		return false
	}
	switch p[1] {
	case ctrlFECParity:
		f.cParityRx.Add(1)
		f.dec.handleParity(p)
		return true
	case ctrlFECReport:
		f.onReport(p)
		return true
	}
	return false
}

// store remembers an authenticated IP packet in case a parity frame later needs it.
func (f *fecState) store(seq uint64, p []byte) {
	if f == nil || !f.dec.active.Load() || len(p) == 0 {
		return
	}
	if v := p[0] >> 4; v != 4 && v != 6 {
		return
	}
	f.dec.store(seq, p, false)
}

// wasRecovered reports whether seq is a packet FEC already rebuilt and delivered, so the
// original turning up late is a duplicate, not a replay attack worth logging.
func (f *fecState) wasRecovered(seq uint64) bool {
	if f == nil || !f.dec.active.Load() {
		return false
	}
	if f.dec.recovered(seq) {
		f.cLateDup.Add(1)
		return true
	}
	return false
}

// fecSender is the one carrier method FEC needs; kept as its own interface so this file stays
// part of the OS-independent core.
type fecSender interface{ Send(pkt []byte) error }

// run starts the recovery worker (rebuilt packets go to tun) and then does the once-a-second
// housekeeping: measure and report the receive loss, expire stale groups, and stop adding
// parity when the peer has gone quiet about its loss.
func (f *fecState) run(c fecSender, tun io.Writer) {
	if f == nil {
		return
	}
	go f.dec.worker(tun)
	s := newSealer()
	frame := make([]byte, fecReportLen)
	var lastCnt, lastMax uint64
	lastT := time.Now()
	for {
		// 0.8-1.2 s: the reports ride inside the traffic, but a fixed period is still a clock.
		time.Sleep(time.Duration(800+mrand.IntN(400)) * time.Millisecond)
		now := time.Now()
		winMs := now.Sub(lastT).Milliseconds()
		lastT = now
		f.dec.housekeep(now)
		if f.auto && f.curM.Load() > 0 && now.UnixNano()-f.lastReport.Load() > int64(fecReportStale) {
			f.curM.Store(0)
			log.Printf("fec: no loss report from the peer for %s - parity off", fecReportStale)
		}

		cnt, mx := f.rxCount.Load(), f.rxMax.Load()
		got, exp := cnt-lastCnt, mx-lastMax
		rebase := lastMax == 0 || mx < lastMax || exp > seqRebaseGap
		lastCnt, lastMax = cnt, mx
		if rebase || got < fecMinReport || exp == 0 {
			continue
		}
		var ppm uint64
		if exp > got {
			ppm = (exp - got) * 1_000_000 / exp
		}
		f.rxPPM.Store(uint32(ppm))
		if !f.sending {
			continue // "off" on this end: the peer gets no reports and so adds no parity
		}
		clear(frame)
		frame[0], frame[1], frame[2] = ctrlMagic, ctrlFECReport, fecVersion
		binary.BigEndian.PutUint32(frame[4:8], uint32(ppm))
		binary.BigEndian.PutUint32(frame[8:12], uint32(min(got, math.MaxUint32)))
		binary.BigEndian.PutUint32(frame[12:16], uint32(min(exp, math.MaxUint32)))
		binary.BigEndian.PutUint32(frame[16:20], uint32(max(winMs, 1)))
		if err := c.Send(f.t.sealInto(s, frame)); err == nil {
			f.cReportsTx.Add(1)
		}
	}
}

func (f *fecState) addStats(s map[string]any) {
	if f == nil {
		return
	}
	s["fec_mode"] = f.mode
	s["fec_k"] = f.curK.Load()
	s["fec_m"] = f.curM.Load()
	s["fec_parity_tx"] = f.cParityTx.Load()
	s["fec_parity_rx"] = f.cParityRx.Load()
	s["fec_recovered"] = f.cRecovered.Load()
	s["fec_unrecovered"] = f.cFailed.Load()
	s["fec_late_dups"] = f.cLateDup.Load()
	s["fec_reports_tx"] = f.cReportsTx.Load()
	s["fec_reports_rx"] = f.cReportsRx.Load()
	s["fec_skipped"] = f.cSkipped.Load()
	s["fec_peer_loss_pct"] = round2(float64(f.peerPPM.Load()) / 1e4)
	s["fec_path_loss_pct"] = round2(float64(f.basePPM.Load()) / 1e4) // the moderate-rate estimate parity is sized to
	s["rx_loss_pct"] = round2(float64(f.rxPPM.Load()) / 1e4)
}

// ---------------------------------------------------------------------------
// encoder — one per carrier, shared by its TUN pumps
// ---------------------------------------------------------------------------

type fecEncoder struct {
	f    *fecState
	c    fecSender
	pace *pacer
	seal *sealer

	mu      sync.Mutex
	open    bool
	started time.Time
	n, k, m int
	base    uint64
	// Signed offsets from base: with several pumps sealing in parallel, a packet sealed a
	// moment before the group's first can still be added after it.
	deltas [fecMaxData]int16
	maxLen int
	par    [fecMaxParity][]byte
	timer  *time.Timer

	pending [][]byte
	free    [][]byte
	npend   atomic.Int32
	// Mirrors open, so add can skip the lock entirely while no group is open and no parity is
	// wanted - the steady state on a clean path, where every packet of every pump passes here.
	openA atomic.Bool
}

// newEncoder returns the carrier's encoder (every pump gets the same one), or nil when this
// end sends no parity; every method is nil-safe.
func (f *fecState) newEncoder(c fecSender, pace *pacer) *fecEncoder {
	if f == nil || !f.sending {
		return nil
	}
	f.encOnce.Do(func() {
		e := &fecEncoder{f: f, c: c, pace: pace, seal: newSealer()}
		// Parity is never padded: it is already the largest datagram on the link, and its
		// size follows the data it protects, which is padded.
		e.seal.noPad = true
		for j := range e.par {
			e.par[j] = make([]byte, f.shardCap)
		}
		e.timer = time.AfterFunc(time.Hour, e.expire)
		e.timer.Stop()
		f.enc = e
	})
	return f.enc
}

// add folds one just-sealed data packet into the open group.
func (e *fecEncoder) add(seq uint64, pkt []byte) {
	if e == nil || len(pkt) == 0 {
		return
	}
	if len(pkt)+2 > e.f.shardCap {
		if e.f.curM.Load() > 0 {
			e.f.cSkipped.Add(1)
		}
		return
	}
	if e.f.curM.Load() == 0 && !e.openA.Load() {
		return
	}
	e.mu.Lock()
	if d := int64(seq - e.base); e.open && (d == 0 || d < -32767 || d > 32767) {
		e.closeGroup()
	}
	if !e.open {
		m := int(e.f.curM.Load())
		if m == 0 {
			e.mu.Unlock()
			return
		}
		e.k, e.m = int(e.f.curK.Load()), m
		e.n, e.maxLen, e.base = 0, 0, seq
		e.open = true
		e.openA.Store(true)
		e.started = time.Now()
		e.timer.Reset(e.f.flush)
	}
	i := e.n
	e.deltas[i] = int16(int64(seq - e.base))
	for j := 0; j < e.m; j++ {
		gfMulAddShard(e.par[j], pkt, fecCoef[j][i])
	}
	if len(pkt) > e.maxLen {
		e.maxLen = len(pkt)
	}
	e.n++
	if e.n >= e.k {
		e.closeGroup()
	}
	e.mu.Unlock()
}

// closeGroup turns the accumulated parity into frames waiting to be sent. Lock held.
func (e *fecEncoder) closeGroup() {
	if !e.open {
		return
	}
	e.open = false
	e.openA.Store(false)
	e.timer.Stop()
	L := 2 + e.maxLen
	hdr := fecHdrLen + 2*(e.n-1)
	for j := 0; j < e.m; j++ {
		fr := e.getBuf(hdr + L)
		fr[0], fr[1], fr[2] = ctrlMagic, ctrlFECParity, fecVersion
		fr[3], fr[4], fr[5] = byte(e.n), byte(e.m), byte(j)
		binary.BigEndian.PutUint64(fr[6:14], e.base)
		for i := 1; i < e.n; i++ {
			binary.BigEndian.PutUint16(fr[fecHdrLen+2*(i-1):], uint16(e.deltas[i]))
		}
		copy(fr[hdr:], e.par[j][:L])
		clear(e.par[j][:L])
		e.pending = append(e.pending, fr)
	}
	e.npend.Store(int32(len(e.pending)))
}

func (e *fecEncoder) getBuf(n int) []byte {
	if k := len(e.free); k > 0 {
		b := e.free[k-1]
		e.free = e.free[:k-1]
		if cap(b) >= n {
			return b[:n]
		}
	}
	return make([]byte, n, e.f.shardCap+fecHdrLen+2*fecMaxData)
}

// drain sends the parity of every group closed since the last call. The pump calls it right
// after flushing its own batch, so parity always follows the data it covers onto the wire.
func (e *fecEncoder) drain() {
	if e == nil || e.npend.Load() == 0 {
		return
	}
	e.mu.Lock()
	e.sendPending()
	e.mu.Unlock()
}

func (e *fecEncoder) sendPending() {
	for _, fr := range e.pending {
		pkt := e.f.t.sealInto(e.seal, fr)
		e.pace.wait(len(pkt))
		if err := e.c.Send(pkt); err == nil {
			e.f.cParityTx.Add(1)
		}
		e.free = append(e.free, fr)
	}
	clear(e.pending)
	e.pending = e.pending[:0]
	e.npend.Store(0)
}

// expire closes a group that did not fill in time — the tail of a burst, which is exactly
// where a lost packet costs the inner TCP a whole retransmission timeout.
func (e *fecEncoder) expire() {
	e.mu.Lock()
	defer e.mu.Unlock()
	// The timer can fire for a group that has since filled and been replaced; only a group
	// that has really been open for the whole interval is closed early.
	if e.open && time.Since(e.started) >= e.f.flush*9/10 {
		e.closeGroup()
	}
	e.sendPending()
}

// ---------------------------------------------------------------------------
// decoder — one per tunnel, shared by the receive goroutines
// ---------------------------------------------------------------------------
//
// Why recovery is decided by a worker and not on the spot. The receive path runs several
// goroutines on one socket, and with GRO one of them can be several dozen datagrams into a
// coalesced batch — decrypting and writing each — while another has already read the parity
// frame that followed that batch on the wire. Judged at that instant, packets that are merely
// still being processed look lost: measured live, that made a 0.2 %-loss link report millions
// of "unrecoverable" packets and rebuild packets that then arrived anyway. So a parity frame
// only queues its group, and the worker looks at it fecSettle later, when every goroutine has
// stored what it had already read. The cost is those milliseconds on a packet that really
// was lost — against at least a full round trip for the retransmission it replaces.

const (
	// Measured: writing one GRO batch to the TUN can take a receive goroutine past 3 ms (the
	// originals of ~1 % of rebuilt packets still turned up after that), so 12 ms. fecWait stays
	// well inside the ring, which holds ~80 ms of traffic at 50k packets a second.
	fecSettle = 12 * time.Millisecond // how long a group waits before it is judged
	fecWait   = 40 * time.Millisecond // how long it may wait for more parity before it is given up
)

type fecSlot struct {
	seq uint64
	n   int
	rec bool
	buf []byte
}

type fecGroup struct {
	born    time.Time
	queued  time.Time
	n, m    int
	L       int
	seqs    [fecMaxData]uint64
	par     [fecMaxParity][]byte
	have    int
	done    bool
	inQueue bool
}

type fecDecoder struct {
	f       *fecState
	slotCap int
	active  atomic.Bool
	wake    chan struct{}

	mu         sync.Mutex
	slots      []fecSlot
	groups     map[uint64]*fecGroup
	pending    []*fecGroup
	lastParity time.Time
	// When the ring last started storing. Groups whose data went by before that were never
	// in the ring, so their "missing" packets are not losses and are not counted as such.
	activatedAt time.Time
	free        [][]byte
	syn         [fecMaxParity][]byte
	rec         [fecMaxParity][]byte

	// Rebuilt packets of one worker pass. Only the worker fills and reads them, so it may
	// write them out after dropping the lock.
	out  [][]byte
	nout int
}

func (d *fecDecoder) initLocked() {
	if d.slots != nil {
		return
	}
	d.slots = make([]fecSlot, fecRingSize)
	arena := make([]byte, fecRingSize*d.slotCap)
	for i := range d.slots {
		d.slots[i].buf = arena[i*d.slotCap : (i+1)*d.slotCap : (i+1)*d.slotCap]
	}
	d.groups = make(map[uint64]*fecGroup)
	for j := range d.syn {
		d.syn[j] = make([]byte, d.slotCap+2)
		d.rec[j] = make([]byte, d.slotCap+2)
	}
}

func (d *fecDecoder) store(seq uint64, p []byte, rec bool) {
	if len(p) > d.slotCap {
		return
	}
	d.mu.Lock()
	if d.slots != nil {
		d.storeLocked(seq, p, rec)
	}
	d.mu.Unlock()
}

func (d *fecDecoder) storeLocked(seq uint64, p []byte, rec bool) {
	s := &d.slots[seq%fecRingSize]
	s.seq, s.n, s.rec = seq, len(p), rec
	copy(s.buf, p)
}

func (d *fecDecoder) recovered(seq uint64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.slots == nil {
		return false
	}
	s := &d.slots[seq%fecRingSize]
	return s.seq == seq && s.rec
}

// have returns the stored packet for seq, or nil. Lock held.
func (d *fecDecoder) have(seq uint64) []byte {
	s := &d.slots[seq%fecRingSize]
	if s.seq != seq {
		return nil
	}
	return s.buf[:s.n]
}

func (d *fecDecoder) getBuf(n int) []byte {
	if k := len(d.free); k > 0 {
		b := d.free[k-1]
		d.free = d.free[:k-1]
		if cap(b) >= n {
			return b[:n]
		}
	}
	return make([]byte, n, d.slotCap+2)
}

func (d *fecDecoder) release(g *fecGroup) {
	for j := range g.par {
		if g.par[j] != nil {
			d.free = append(d.free, g.par[j])
			g.par[j] = nil
		}
	}
}

// missingLocked lists the data indices of g not in the ring. Lock held.
func (d *fecDecoder) missingLocked(g *fecGroup, out *[fecMaxData]int) int {
	nm := 0
	for i := 0; i < g.n; i++ {
		if d.have(g.seqs[i]) == nil {
			out[nm] = i
			nm++
		}
	}
	return nm
}

// handleParity files one parity frame with its group and queues the group for the worker.
func (d *fecDecoder) handleParity(fr []byte) {
	if len(fr) < fecHdrLen+2 || fr[2] != fecVersion {
		return
	}
	n, m, j := int(fr[3]), int(fr[4]), int(fr[5])
	if n < 1 || n > fecMaxData || m < 1 || m > fecMaxParity || j >= m {
		return
	}
	hdr := fecHdrLen + 2*(n-1)
	if len(fr) < hdr+2 {
		return
	}
	body := fr[hdr:]
	L := len(body)
	if L-2 > d.slotCap {
		return // a packet this end's ring cannot hold; the mtu differs between the ends
	}
	base := binary.BigEndian.Uint64(fr[6:14])
	now := time.Now()

	d.mu.Lock()
	d.initLocked()
	d.lastParity = now
	if !d.active.Load() {
		d.activatedAt = now
		d.active.Store(true)
	}
	g := d.groups[base]
	if g == nil {
		if len(d.groups) >= fecMaxGroups {
			d.sweepLocked(now, 200*time.Millisecond)
		}
		g = &fecGroup{born: now, n: n, m: m, L: L}
		g.seqs[0] = base
		for i := 1; i < n; i++ {
			g.seqs[i] = base + uint64(int64(int16(binary.BigEndian.Uint16(fr[fecHdrLen+2*(i-1):]))))
		}
		d.groups[base] = g
	} else if g.n != n || g.m != m || g.L != L {
		d.mu.Unlock()
		return
	}
	if g.done || g.par[j] != nil {
		d.mu.Unlock()
		return
	}
	// Nothing missing even now (a race can only make data look missing, never present):
	// the common case on a clean stretch, settled without involving the worker.
	var miss [fecMaxData]int
	if d.missingLocked(g, &miss) == 0 {
		g.done = true
		d.release(g)
		d.mu.Unlock()
		return
	}
	g.par[j] = d.getBuf(L)
	copy(g.par[j], body)
	g.have++
	if !g.inQueue {
		g.inQueue, g.queued = true, now
		d.pending = append(d.pending, g)
	}
	d.mu.Unlock()
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// worker judges queued groups once they have settled and writes what it rebuilds to tun.
func (d *fecDecoder) worker(tun io.Writer) {
	for range d.wake {
		for {
			time.Sleep(fecSettle)
			d.mu.Lock()
			more := d.processLocked(time.Now())
			outs := d.out[:d.nout]
			d.nout = 0
			d.mu.Unlock()
			for _, p := range outs {
				if _, err := tun.Write(p); err != nil {
					log.Printf("fec: writing a recovered packet to the TUN: %v", err)
				}
			}
			if !more {
				break
			}
		}
	}
}

// processLocked decides every settled group; true if some are still waiting. Lock held.
func (d *fecDecoder) processLocked(now time.Time) bool {
	keep := d.pending[:0]
	var miss [fecMaxData]int
	for _, g := range d.pending {
		if g.done {
			g.inQueue = false
			continue
		}
		age := now.Sub(g.queued)
		if age < fecSettle {
			keep = append(keep, g)
			continue
		}
		nm := d.missingLocked(g, &miss)
		switch {
		case nm == 0:
			// Everything turned up after all: it was reordering, not loss.
		case nm <= g.have && nm <= fecMaxParity:
			d.recoverLocked(g, miss[:nm])
		case age < fecWait:
			keep = append(keep, g) // more parity may still be on its way
			continue
		default:
			// Given up: more of the group was lost than its parity can cover. This is the one
			// place a loss is final, so it is counted here and only here.
			if g.born.Sub(d.activatedAt) > 100*time.Millisecond {
				d.f.cFailed.Add(uint64(nm))
			}
		}
		g.done, g.inQueue = true, false
		d.release(g)
	}
	for i := len(keep); i < len(d.pending); i++ {
		d.pending[i] = nil
	}
	d.pending = keep
	return len(keep) > 0
}

// recoverLocked rebuilds the missing data shards of g into d.out. Lock held.
func (d *fecDecoder) recoverLocked(g *fecGroup, missing []int) {
	r := len(missing)
	var rows [fecMaxParity]int
	nr := 0
	for j := 0; j < g.m && nr < r; j++ {
		if g.par[j] != nil {
			rows[nr] = j
			nr++
		}
	}
	L := g.L
	var isMissing [fecMaxData]bool
	for _, x := range missing {
		isMissing[x] = true
	}
	// Syndromes: each chosen parity row minus the contribution of the data we do have.
	for a := 0; a < r; a++ {
		syn := d.syn[a][:L]
		copy(syn, g.par[rows[a]][:L])
		for i := 0; i < g.n; i++ {
			if !isMissing[i] {
				gfMulAddShard(syn, d.have(g.seqs[i]), fecCoef[rows[a]][i])
			}
		}
	}
	var A [fecMaxParity][fecMaxParity]byte
	for a := 0; a < r; a++ {
		for b := 0; b < r; b++ {
			A[a][b] = fecCoef[rows[a]][missing[b]]
		}
	}
	if !gfInvertMatrix(&A, r) {
		d.f.cFailed.Add(uint64(r))
		return
	}
	for b := 0; b < r; b++ {
		rec := d.rec[b][:L]
		clear(rec)
		for a := 0; a < r; a++ {
			gfMulAdd(rec, d.syn[a][:L], A[b][a])
		}
		plen := int(binary.BigEndian.Uint16(rec[0:2]))
		if plen < 1 || plen > L-2 {
			d.f.cFailed.Add(1)
			continue
		}
		pkt := rec[2 : 2+plen]
		if v := pkt[0] >> 4; v != 4 && v != 6 {
			d.f.cFailed.Add(1)
			continue
		}
		seq := g.seqs[missing[b]]
		// The replay window decides, exactly as for a packet off the wire: if the original
		// has meanwhile arrived (it was late, not lost), this copy is dropped here.
		if !d.f.t.replayCheck(seq) {
			continue
		}
		d.storeLocked(seq, pkt, true)
		d.f.cRecovered.Add(1)
		if d.nout == len(d.out) {
			d.out = append(d.out, make([]byte, 0, d.slotCap))
		}
		d.out[d.nout] = append(d.out[d.nout][:0], pkt...)
		d.nout++
	}
}

// housekeep frees old groups and lets the ring go idle once parity stops arriving.
func (d *fecDecoder) housekeep(now time.Time) {
	if !d.active.Load() {
		return
	}
	d.mu.Lock()
	d.sweepLocked(now, fecGroupTTL)
	if now.Sub(d.lastParity) > fecActiveFor {
		d.active.Store(false)
	}
	d.mu.Unlock()
}

// sweepLocked forgets groups older than age. Counting is the worker's job; by the time a
// group is this old the ring has long since been reused, so it could not be judged here.
func (d *fecDecoder) sweepLocked(now time.Time, age time.Duration) {
	for base, g := range d.groups {
		if now.Sub(g.born) < age || g.inQueue {
			continue
		}
		d.release(g)
		delete(d.groups, base)
	}
}
