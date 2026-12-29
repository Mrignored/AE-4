// Session keys with forward secrecy, negotiated inside the tunnel.
//
// The pre-shared key only bootstraps: the two ends run an ephemeral X25519 exchange (plus
// ML-KEM-768 when the MTU has room, so recorded traffic stays safe against a future quantum
// computer) and move data onto keys that exist only in memory. Nothing about this is visible on
// the wire: the two messages are ordinary sealed datagrams carrying a control frame.
//
// It never stalls traffic. Data keeps flowing on the previous keys until the new ones are
// confirmed, and a peer that never answers (an older build) just stays on the pre-shared key.
//
//	initiator (the dialing end)                 responder
//	INIT  id, x25519, [ml-kem key]   ------>    derives keys, can now RECEIVE on them
//	                                 <------    RESP id, x25519, [ml-kem ciphertext]
//	derives keys, SENDS on them      ------>    first packet confirms: responder sends on them too
//
// HELLO is sent by a responder that has just started, so the initiator renegotiates at once
// instead of sending on keys the restarted process no longer has.
package main

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"log"
	mrand "math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ctrlKexInit  = 5
	ctrlKexResp  = 6
	ctrlKexHello = 7

	kexVersion  = 1
	kexFlagPQ   = 1
	kexHdr      = 12 // magic, type, version, flags, 8-byte id
	kexInitLen  = kexHdr + 32
	kexRespLen  = kexHdr + 32
	kexHelloLen = ctrlFrameLen
	// The INIT with an ML-KEM key is 1228 bytes; it must fit in one inner packet.
	kexPQMinMTU = 1260
)

// SessionConfig controls the session-key layer. It is safe to leave at its defaults, and the
// two ends need not be upgraded at the same moment.
type SessionConfig struct {
	Enabled     *bool `json:"enabled"`      // default true
	RekeySec    int   `json:"rekey_sec"`    // fresh keys about this often; default 600
	PostQuantum *bool `json:"post_quantum"` // default true; used only when the MTU has room
}

type session struct {
	send, recv cipher.AEAD
	replay     *replayWindow
	pq         bool
	born       time.Time
}

// sessionSet is what the receive path tries, in order. It is replaced as a whole.
type sessionSet struct{ cur, prev, next *session }

type sessions struct {
	enabled, initiator, pq bool
	rekey                  time.Duration

	send atomic.Pointer[session] // nil: send on the pre-shared key
	recv atomic.Pointer[sessionSet]
	mu   sync.Mutex // serialises replacement of recv and send

	in   chan []byte
	kick chan struct{}

	established atomic.Uint64
}

func newSessions(cfg *Config) *sessions {
	rekey := cfg.Session.RekeySec
	if rekey <= 0 {
		rekey = 600
	} else if rekey < 30 {
		rekey = 30
	}
	return &sessions{
		enabled:   derefOr2(cfg.Session.Enabled, true),
		initiator: cfg.dials(),
		pq:        derefOr2(cfg.Session.PostQuantum, true) && cfg.MTU >= kexPQMinMTU,
		rekey:     time.Duration(rekey) * time.Second,
		in:        make(chan []byte, 16),
		kick:      make(chan struct{}, 1),
	}
}

func isSessionFrame(p []byte) bool {
	return len(p) >= ctrlFrameLen && p[0] == ctrlMagic && p[1] >= ctrlKexInit && p[1] <= ctrlKexHello
}

// handleSession takes session control frames off the receive path. It never blocks: the work
// is done by the session goroutine.
func (t *Tunnel) handleSession(p []byte) bool {
	if !isSessionFrame(p) {
		return false
	}
	if t.sess.enabled {
		select {
		case t.sess.in <- append([]byte(nil), p...):
		default: // flooded; the sender retries
		}
	}
	return true
}

// handleStaleSession accepts a session frame that the replay window called old. A peer that
// restarted with its clock set back numbers its packets below what it sent before, and could
// otherwise never renegotiate. It is only taken from the current peer's address.
func (t *Tunnel) handleStaleSession(o *opener, src netip.AddrPort) bool {
	p := o.stale
	if p == nil {
		return false
	}
	o.stale = nil
	if src.IsValid() {
		if cur, ok := t.getPeer(); !ok || cur.Addr() != src.Addr() {
			return false
		}
	}
	return t.handleSession(p)
}

// kickSession asks the initiator to renegotiate now (a stream carrier just reconnected).
func (t *Tunnel) kickSession() {
	select {
	case t.sess.kick <- struct{}{}:
	default:
	}
}

// promote makes the pending session current: the peer has just proved it holds those keys.
func (s *sessions) promote(n *session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	set := s.recv.Load()
	if set == nil || set.next != n {
		return
	}
	s.switchTo(n, set.cur)
}

// switchTo installs n for both directions. mu held.
func (s *sessions) switchTo(n, prev *session) {
	n.born = time.Now()
	s.recv.Store(&sessionSet{cur: n, prev: prev})
	s.send.Store(n)
	s.established.Add(1)
}

// dropPrev forgets the previous keys once nothing can still be in flight under them.
func (s *sessions) dropPrev(after time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if set := s.recv.Load(); set != nil && set.prev != nil && set.cur != nil && time.Since(set.cur.born) > after {
		s.recv.Store(&sessionSet{cur: set.cur, next: set.next})
	}
}

// replayCheck records seq in the window of the keys data is currently arriving on.
func (t *Tunnel) replayCheck(seq uint64) bool {
	if set := t.sess.recv.Load(); set != nil && set.cur != nil {
		return set.cur.replay.check(seq)
	}
	return t.replay.check(seq)
}

func (t *Tunnel) newSession(secret, init, resp []byte, initiator, pq bool) (*session, error) {
	h := sha256.New()
	h.Write(init)
	h.Write(resp)
	keys := hkdf(secret, t.psk, h.Sum([]byte("aestun-v2 session ")), 64)
	i2r, err := newAEAD(t.suite, keys[:32])
	if err != nil {
		return nil, err
	}
	r2i, err := newAEAD(t.suite, keys[32:])
	if err != nil {
		return nil, err
	}
	s := &session{send: i2r, recv: r2i, replay: newReplayWindow(4096), pq: pq, born: time.Now()}
	if !initiator {
		s.send, s.recv = r2i, i2r
	}
	return s, nil
}

// kexPending is the initiator's outstanding offer.
type kexPending struct {
	frame []byte
	x     *ecdh.PrivateKey
	kem   *mlkem.DecapsulationKey768
}

func kexHeader(typ, flags byte, id []byte) []byte {
	b := []byte{ctrlMagic, typ, kexVersion, flags}
	return append(b, id...)
}

func (t *Tunnel) newOffer(pq bool) (*kexPending, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	p := &kexPending{x: x}
	var flags byte
	if pq {
		if p.kem, err = mlkem.GenerateKey768(); err != nil {
			return nil, err
		}
		flags = kexFlagPQ
	}
	p.frame = append(kexHeader(ctrlKexInit, flags, id), x.PublicKey().Bytes()...)
	if pq {
		p.frame = append(p.frame, p.kem.EncapsulationKey().Bytes()...)
	}
	return p, nil
}

// answerOffer is the responder's half: it returns the reply and the session it implies.
func (t *Tunnel) answerOffer(init []byte) ([]byte, *session, bool) {
	if len(init) < kexInitLen || init[2] != kexVersion {
		return nil, nil, false
	}
	pq := init[3]&kexFlagPQ != 0
	want := kexInitLen
	if pq {
		want += mlkem.EncapsulationKeySize768
	}
	if len(init) != want {
		return nil, nil, false
	}
	theirs, err := ecdh.X25519().NewPublicKey(init[kexHdr:kexInitLen])
	if err != nil {
		return nil, nil, false
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, false
	}
	secret, err := x.ECDH(theirs)
	if err != nil {
		return nil, nil, false
	}
	resp := append(kexHeader(ctrlKexResp, init[3]&kexFlagPQ, init[4:kexHdr]), x.PublicKey().Bytes()...)
	if pq {
		ek, err := mlkem.NewEncapsulationKey768(init[kexInitLen:])
		if err != nil {
			return nil, nil, false
		}
		ss, ct := ek.Encapsulate()
		secret = append(secret, ss...)
		resp = append(resp, ct...)
	}
	s, err := t.newSession(secret, init, resp, false, pq)
	if err != nil {
		return nil, nil, false
	}
	return resp, s, true
}

// finishOffer is the initiator's second half.
func (t *Tunnel) finishOffer(p *kexPending, resp []byte) (*session, bool) {
	if len(resp) < kexRespLen || resp[2] != kexVersion || resp[3] != p.frame[3] ||
		string(resp[4:kexHdr]) != string(p.frame[4:kexHdr]) {
		return nil, false
	}
	theirs, err := ecdh.X25519().NewPublicKey(resp[kexHdr:kexRespLen])
	if err != nil {
		return nil, false
	}
	secret, err := p.x.ECDH(theirs)
	if err != nil {
		return nil, false
	}
	if p.kem != nil {
		ss, err := p.kem.Decapsulate(resp[kexRespLen:])
		if err != nil {
			return nil, false
		}
		secret = append(secret, ss...)
	} else if len(resp) != kexRespLen {
		return nil, false
	}
	s, err := t.newSession(secret, p.frame, resp, true, p.kem != nil)
	if err != nil {
		return nil, false
	}
	return s, true
}

func jittered(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.7 + 0.6*mrand.Float64()))
}

const (
	kexSilence     = 5 * time.Second  // sending, hearing nothing: ask for fresh keys
	kexGiveUp      = 15 * time.Second // still nothing: go back to the pre-shared key
	kexRetryMax    = 60 * time.Second
	kexPrevTimeout = time.Minute
)

// runSessions drives the handshake for the life of the process. hello is set for the
// responder on a datagram carrier that knows where its peer is.
func (t *Tunnel) runSessions(c fecSender, hello bool) {
	s := t.sess
	if !s.enabled {
		return
	}
	seal := newSealer()
	seal.boot = true // handshake messages must be readable by a peer with no session
	confirm := newSealer()
	sendFrame := func(f []byte) {
		if err := c.Send(t.sealInto(seal, f)); err != nil {
			log.Printf("session: send failed: %v", err)
		}
	}

	var bootID [8]byte
	rand.Read(bootID[:])
	helloFrame := make([]byte, kexHelloLen)
	copy(helloFrame, kexHeader(ctrlKexHello, 0, bootID[:]))

	var (
		pend              *kexPending
		retryAt           time.Time
		retry             = time.Second
		nextRekey         time.Time
		silentSince       time.Time
		lastSilentKick    time.Time
		lastRx            int64
		txAtRx            uint64
		peerBoot, lastID  string
		lastResp          []byte
		lastHelloAct      time.Time
		heardInit         bool
		helloWait         = time.Second
		helloAt           = time.Now()
		logged, loggedOff bool
	)
	offer := func() {
		p, err := t.newOffer(s.pq)
		if err != nil {
			log.Printf("session: %v", err)
			return
		}
		pend, retry = p, time.Second
		retryAt = time.Now().Add(retry)
		sendFrame(p.frame)
	}
	if s.initiator {
		offer()
	}
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()

	for {
		select {
		case f := <-s.in:
			switch {
			case f[1] == ctrlKexInit && !s.initiator && len(f) >= kexHdr:
				heardInit = true
				if id := string(f[4:kexHdr]); id == lastID {
					sendFrame(lastResp) // our reply was lost
				} else if resp, n, ok := t.answerOffer(f); ok {
					lastID, lastResp = id, resp
					s.mu.Lock()
					set := sessionSet{}
					if old := s.recv.Load(); old != nil {
						set = *old
					}
					set.next = n
					s.recv.Store(&set)
					s.mu.Unlock()
					sendFrame(resp)
				}
			case f[1] == ctrlKexResp && s.initiator && pend != nil:
				n, ok := t.finishOffer(pend, f)
				if !ok {
					continue
				}
				pend = nil
				s.mu.Lock()
				var prev *session
				if old := s.recv.Load(); old != nil {
					prev = old.cur
				}
				s.switchTo(n, prev)
				s.mu.Unlock()
				nextRekey = time.Now().Add(jittered(s.rekey))
				silentSince = time.Time{}
				if err := c.Send(t.sealInto(confirm, nil)); err != nil {
					log.Printf("session: send failed: %v", err)
				}
				if !logged {
					logged, loggedOff = true, false
					log.Printf("session: forward-secret keys established (%s), renewed every ~%s", kexName(n.pq), s.rekey)
				}
			case f[1] == ctrlKexHello && s.initiator && len(f) >= kexHdr:
				id := string(f[4:kexHdr])
				if id == peerBoot || time.Since(lastHelloAct) < 2*time.Second {
					continue
				}
				peerBoot, lastHelloAct = id, time.Now()
				// The peer is a new process: whatever we negotiated is gone over there.
				s.send.Store(nil)
				logged = false
				offer()
			}
		case <-s.kick:
			if s.initiator {
				offer()
			}
		case now := <-tick.C:
			s.dropPrev(kexPrevTimeout)
			if !s.initiator {
				if hello && !heardInit && now.After(helloAt) {
					if _, ok := t.getPeer(); ok {
						sendFrame(helloFrame)
					}
					helloAt = now.Add(helloWait)
					if helloWait = helloWait * 2; helloWait > kexRetryMax {
						helloWait = kexRetryMax
					}
				}
				continue
			}
			if rx := atomic.LoadInt64(&t.lastRxUnix); rx != lastRx {
				lastRx, txAtRx, silentSince = rx, atomic.LoadUint64(&t.txPackets), time.Time{}
			} else if s.send.Load() != nil && atomic.LoadUint64(&t.txPackets)-txAtRx > 8 {
				if silentSince.IsZero() {
					silentSince = now
				}
				switch quiet := now.Sub(silentSince); {
				case quiet > kexGiveUp:
					s.send.Store(nil)
					silentSince = time.Time{}
					if !loggedOff {
						loggedOff, logged = true, false
						log.Printf("session: peer stopped answering on the session keys; back on the pre-shared key until it renegotiates")
					}
				case quiet > kexSilence && pend == nil && now.Sub(lastSilentKick) > 30*time.Second:
					lastSilentKick = now
					offer()
				}
			}
			switch {
			case pend != nil && now.After(retryAt):
				if retry *= 2; retry > kexRetryMax {
					retry = kexRetryMax
				}
				retryAt = now.Add(jittered(retry))
				sendFrame(pend.frame)
			case pend == nil && !nextRekey.IsZero() && now.After(nextRekey):
				nextRekey = now.Add(jittered(s.rekey))
				offer()
			}
		}
	}
}

func kexName(pq bool) string {
	if pq {
		return "X25519+ML-KEM-768"
	}
	return "X25519"
}

func (s *sessions) addStats(m map[string]any) {
	m["session"] = "psk"
	if n := s.send.Load(); n != nil {
		m["session"] = kexName(n.pq)
		m["session_age_sec"] = int64(time.Since(n.born).Seconds())
	}
	m["sessions_established"] = s.established.Load()
}
