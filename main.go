//go:build linux

// aestun — entry point and Linux-specific part (TUN creation, interface config, main loop).
// The protocol and crypto core lives in tunnel.go (OS-independent and testable), the
// QUIC-shaped wire obfuscation in obfs.go, and the DPI/probe observability in dpilog.go.
package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// ---------------------------------------------------------------------------
// TUN (Linux) — no external dependency. The device is opened and attached in
// offload.go, which has to control the exact order of attach vs. poll registration.
// ---------------------------------------------------------------------------

type ifReq struct {
	Name  [16]byte
	Flags uint16
	_     [22]byte
}

const (
	iffTun    = 0x0001
	iffNoPI   = 0x1000
	tunSetIff = 0x400454ca
	devNetTun = "/dev/net/tun"
)

// Read-loop resilience: a transient read error must not tear the tunnel down.
// We log and continue on errors, backing off briefly, and only exit if they
// persist (a permanent condition such as a closed device/socket), letting
// systemd restart us cleanly.
const (
	maxReadErrors  = 32
	readErrBackoff = 50 * time.Millisecond
)

// ---------------------------------------------------------------------------
// Interface configuration via the ip command
// ---------------------------------------------------------------------------

func runCmd(args ...string) error {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// streamTxQueueMax bounds the tunnel device's queue on the stream carriers. When the one
// connection is full, everything waits in this queue: at 1000 packets a download added about
// half a second to the ping on a 20 Mbit/s path, at 200 about half that, at the same speed.
const streamTxQueueMax = 200

func txQueueLen(cfg *Config) int {
	if (cfg.Transport == "tcp" || cfg.Transport == "ws") && cfg.TxQueueLen > streamTxQueueMax {
		return streamTxQueueMax
	}
	return cfg.TxQueueLen
}

func configureIface(cfg *Config, ifname string) {
	if err := runCmd("ip", "link", "set", "dev", ifname, "mtu", strconv.Itoa(cfg.MTU)); err != nil {
		log.Printf("warning: setting MTU failed: %v", err)
	}
	if q := txQueueLen(cfg); q > 0 {
		if err := runCmd("ip", "link", "set", "dev", ifname, "txqueuelen", strconv.Itoa(q)); err != nil {
			log.Printf("warning: setting txqueuelen failed: %v", err)
		}
	}
	if cfg.LocalIP != "" {
		if err := runCmd("ip", "addr", "add", cfg.LocalIP, "dev", ifname); err != nil {
			log.Printf("warning: adding address failed (may already exist): %v", err)
		}
	}
	if err := runCmd("ip", "link", "set", "dev", ifname, "up"); err != nil {
		log.Fatalf("bringing interface up failed: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Carrier — the transport under the tunnel. UDP and TCP differ only in how a
// sealed datagram gets to the peer, so both TUN pump loops are written once.
// ---------------------------------------------------------------------------

type carrier interface {
	// Send delivers one sealed datagram to the peer.
	Send(pkt []byte) error
	// Recv returns the next sealed datagram from the peer, blocking until one arrives,
	// along with the source address and the IP TTL of the datagram that carried it.
	// src is the zero value and ttl is 0 for transports that cannot supply them.
	Recv() (pkt []byte, src netip.AddrPort, ttl uint8, err error)
	Close() error
}

// --- UDP -------------------------------------------------------------------

type udpCarrier struct {
	// onRotate starts readers for a replacement socket; set before the rotator runs.
	onRotate func(*net.UDPConn)

	// The socket, behind an atomic so udp_rotate can swap it without a lock on the packet
	// path: this is loaded once per send and once per receive, and written once per interval.
	conn atomic.Pointer[net.UDPConn]
	t    *Tunnel

	// Segmented sends. Atomic because it can be switched off at run time: a kernel that
	// accepts UDP_SEGMENT on the socket still answers EIO when the outgoing device cannot
	// checksum the segments — measured on a virtio_net guest with tx-checksumming off, where
	// every batched send failed and the carrier lost everything but its single-datagram sends.
	gso    atomic.Bool
	gsoOff sync.Once

	// Everything rotate() needs to build a replacement socket exactly like the first one.
	cfg *Config
	// Shapes bulk traffic only; keepalives and probes go out through Send untouched.
	pacer *pacer

	// The reader used by the carrier-interface Recv, for the single-reader callers. The
	// data path gives every receive goroutine its own, because the scratch below cannot
	// be shared.
	rd *udpReader
}

// udpReader is one receive goroutine's private scratch. recvmsg on a shared UDP socket is
// atomic per datagram, so several goroutines may read the same socket at once as long as each
// brings its own buffers — which is what lets the receive path use more than one core.
type udpReader struct {
	buf []byte
	oob []byte

	// When the kernel coalesces several datagrams into one recvmsg, the surplus waits
	// here and the next call hands it out a segment at a time. Keeping the split inside the
	// reader means the loop above is identical whether GRO is on or off.
	pend    []byte
	pendSeg int
	pendSrc netip.AddrPort
	pendTTL uint8
	// sock, when set, pins this reader to one socket: after a rotation the loop on the
	// retired socket keeps draining it instead of jumping to the new one.
	sock *net.UDPConn
}

func newUDPReader() *udpReader {
	return &udpReader{buf: make([]byte, maxPktSize), oob: make([]byte, 256)}
}

// sock is the socket in force right now. One atomic load; the rotator swaps underneath.
func (u *udpCarrier) sock() *net.UDPConn { return u.conn.Load() }

func (u *udpCarrier) Send(pkt []byte) error {
	peer, ok := u.t.getPeer()
	if !ok {
		return nil // peer address not known yet; nothing to do but drop
	}
	// The AddrPort form, so the send path does not build a *net.UDPAddr per datagram.
	_, err := u.conn.Load().WriteToUDPAddrPort(pkt, peer)
	return err
}

func (u *udpCarrier) Recv() ([]byte, netip.AddrPort, uint8, error) { return u.recvInto(u.rd) }

// recvInto is Recv against a caller-owned reader, so N goroutines can share the socket.
func (u *udpCarrier) recvInto(r *udpReader) ([]byte, netip.AddrPort, uint8, error) {
	// Anything the kernel coalesced on the previous call is handed out first, one
	// datagram at a time, before the socket is touched again.
	if len(r.pend) > 0 {
		n := r.pendSeg
		if n > len(r.pend) {
			n = len(r.pend) // the trailing segment may be shorter
		}
		pkt := r.pend[:n]
		r.pend = r.pend[n:]
		return pkt, r.pendSrc, r.pendTTL, nil
	}
	// ReadMsgUDPAddrPort rather than ReadFromUDP, for two reasons. It is the same recvmsg
	// syscall underneath but also returns the ancillary data carrying the datagram's IP
	// TTL — the one byte that lets the observer tell a packet the peer actually sent from
	// one a middlebox forged with the peer's address on it. And the AddrPort form returns
	// the source by value, where the *net.UDPAddr forms allocate a fresh address, with a
	// heap-allocated IP slice inside it, for every datagram received.
	conn := r.sock
	if conn == nil {
		conn = u.conn.Load()
	}
	n, oobn, _, src, err := conn.ReadMsgUDPAddrPort(r.buf, r.oob)
	if err != nil {
		// A rotation retires the socket and closes it after the grace period. That is not a
		// failure: the replacement has its own readers, so this one is done.
		if u.conn.Load() != conn {
			return nil, netip.AddrPort{}, 0, errRotated
		}
		return nil, netip.AddrPort{}, 0, err
	}
	oob := r.oob[:oobn]
	addr, ttl := normAddr(src), parseTTL(oob)
	// A segment size smaller than what arrived means the kernel merged several datagrams.
	if seg := parseGROSegment(oob); seg > 0 && seg < n {
		r.pend, r.pendSeg, r.pendSrc, r.pendTTL = r.buf[seg:n], seg, addr, ttl
		return r.buf[:seg], addr, ttl, nil
	}
	return r.buf[:n], addr, ttl, nil
}

// sendBatch delivers a run of equally sized datagrams in one syscall, letting the kernel
// split them apart again below IP. Falls back to a plain send for a batch of one, which is
// what a quiet link produces.
func (u *udpCarrier) sendBatch(b *txBatch) error {
	if b.count == 0 {
		return nil
	}
	peer, ok := u.t.getPeer()
	if !ok {
		b.reset()
		return nil
	}
	var err error
	if b.count == 1 || !u.gso.Load() {
		// Not a run: send each datagram on its own. Without GSO the batch never holds
		// more than one, so this is also the whole fallback path.
		err = u.sendEach(b, peer)
	} else {
		oob := gsoControl(b.oob, uint16(b.segSize))
		_, _, err = u.conn.Load().WriteMsgUDPAddrPort(b.buf[:b.n], oob, peer)
		if err != nil && errors.Is(err, unix.EIO) {
			// The device cannot take segmented sends. Nothing of this batch left, so it
			// goes out again one datagram at a time, and so does everything after it.
			u.disableGSO(err)
			err = u.sendEach(b, peer)
		}
	}
	b.reset()
	return err
}

// sendEach sends the batch's datagrams one per syscall.
func (u *udpCarrier) sendEach(b *txBatch, peer netip.AddrPort) error {
	var err error
	for off := 0; off < b.n; off += b.segSize {
		end := off + b.segSize
		if end > b.n {
			end = b.n
		}
		if _, e := u.conn.Load().WriteToUDPAddrPort(b.buf[off:end], peer); e != nil && err == nil {
			err = e
		}
	}
	return err
}

// disableGSO turns segmented sends off for the life of the process, once, with the reason.
func (u *udpCarrier) disableGSO(cause error) {
	u.gso.Store(false)
	u.gsoOff.Do(func() {
		log.Printf("kernel offload: segmented UDP sends rejected (%v) — the outgoing device cannot "+
			"checksum them (e.g. virtio with tx-checksumming off); sending one datagram per syscall "+
			"from now on. The wire is unchanged; it costs CPU", cause)
	})
}

// normAddr puts an address into one canonical form.
//
// A wildcard listen address makes Go open a dual-stack IPv6 socket, and such a socket
// reports IPv4 senders in the v4-mapped form (::ffff:1.2.3.4). A peer parsed from the
// config is a plain IPv4 address. The two are *not* equal as netip values, so without
// this every genuine peer packet would compare as coming from a stranger: the tunnel
// would still work, because roaming overwrites the peer after the first authenticated
// packet, but it would log a spurious roam on every start and mis-file the packets
// before it. Normalising once, here, keeps every consumer downstream comparing like
// with like — and keeps ::ffff: prefixes out of the log.
func normAddr(a netip.AddrPort) netip.AddrPort {
	if !a.IsValid() {
		return a
	}
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

func (u *udpCarrier) Close() error { return u.conn.Load().Close() }

// errRotated means the read was interrupted because udp_rotate swapped the socket. The
// receive loop treats it as "try again", not as an error worth counting or logging.
var errRotated = fmt.Errorf("carrier socket rotated")

// parseTTL digs the hop count out of the recvmsg control messages. Returns 0 when the
// kernel did not supply one, which the callers treat as "unknown" rather than an anomaly.
func parseTTL(oob []byte) uint8 {
	if len(oob) == 0 {
		return 0
	}
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for _, m := range msgs {
		switch {
		case m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_TTL && len(m.Data) >= 1:
			return m.Data[0]
		case m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_HOPLIMIT && len(m.Data) >= 4:
			return uint8(binary.LittleEndian.Uint32(m.Data[:4]))
		}
	}
	return 0
}

// enableTTLInfo asks the kernel to attach the hop count to every datagram it delivers.
// Both address families are requested and both failures are ignored: on a v4-only socket
// the v6 option simply does not apply, and on a kernel that refuses either one the observer
// degrades to "TTL unknown" rather than failing to start.
func enableTTLInfo(conn *net.UDPConn) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return
	}
	rc.Control(func(fd uintptr) {
		unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVTTL, 1)
		unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVHOPLIMIT, 1)
	})
}

// --- TCP -------------------------------------------------------------------

// TCP is a stream, so datagram boundaries have to be restored explicitly:
// each sealed datagram goes out as a 2-byte big-endian length followed by the bytes.
type tcpCarrier struct {
	mu   sync.Mutex
	conn net.Conn
	// Closed when the connection it belongs to is retired, so the dialer can wait for
	// its own connection to end without racing against a replacement.
	done chan struct{}

	// tlsShape wraps each datagram in a TLS application-data record instead of the bare
	// 2-byte length prefix, and makes Recv skip the synthetic handshake records (tls.go).
	tlsShape bool

	// ws signals that this carrier uses WebSocket framing (wscarrier.go).
	// wsClient is true on the dialing end, which must mask every frame per RFC 6455.
	// wrng provides the masking key entropy.
	ws       bool
	wsClient bool
	wrng     *csprng

	// Shapes bulk traffic only, and is owned by the TUN pump — keepalives and probes go out
	// through Send untouched. nil when rate_mbps is 0.
	pacer *pacer

	hdr  [2]byte // length prefix, plain framing
	rhdr [5]byte // record header, TLS framing
	// failed is the connection the last Recv error came from; the receive goroutine owns it.
	failed net.Conn
	buf    []byte
	wbuf   []byte // send scratch: header+payload assembled for a single Write
}

// errTLSDesync means the record framing read a length that cannot be right, so the stream is
// out of sync and the only safe recovery is to drop the connection and start a fresh one.
var errTLSDesync = fmt.Errorf("tls framing desynchronised")

// carrierNotSentLowat is how much unsent data a carrier socket may hold.
const carrierNotSentLowat = 128 << 10

// carrierCC is the congestion control applied to carrier sockets; set once from config.
var (
	carrierCC string
	ccLogOnce sync.Once
)

func setTCPOpts(c net.Conn) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	// Nagle would coalesce small tunnel datagrams and add latency to every inner
	// connection's ACKs; keepalive lets a silently dropped path surface as an error
	// instead of a stall that never ends.
	tc.SetNoDelay(true)
	tc.SetKeepAlive(true)
	tc.SetKeepAlivePeriod(30 * time.Second)

	// Without a limit the socket swallows megabytes it cannot send yet, and every packet behind
	// them waits: a full download then adds hundreds of milliseconds to the tunnel's ping. With
	// it the backlog stays in the tunnel device's queue, where fq_codel can keep it short.
	if rc, err := tc.SyscallConn(); err == nil {
		rc.Control(func(fd uintptr) {
			unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, carrierNotSentLowat)
		})
	}

	if carrierCC == "" {
		return
	}
	if rc, err := tc.SyscallConn(); err == nil {
		rc.Control(func(fd uintptr) {
			err := unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, carrierCC)
			ccLogOnce.Do(func() {
				if err != nil {
					log.Printf("tcp carrier: congestion control %q unavailable (%v); the kernel default stays — "+
						"throughput over a lossy long path will suffer (try: modprobe tcp_bbr)", carrierCC, err)
				} else {
					log.Printf("tcp carrier: congestion control %s", carrierCC)
				}
			})
		})
	}
}

// set installs conn as the active connection (nil to clear) and returns the channel that
// closes when *this* connection is retired.
func (c *tcpCarrier) set(conn net.Conn) chan struct{} {
	c.mu.Lock()
	old, oldDone := c.conn, c.done
	c.conn = conn
	if conn != nil {
		c.done = make(chan struct{})
	} else {
		c.done = nil
	}
	newDone := c.done
	c.mu.Unlock()

	if oldDone != nil {
		close(oldDone)
	}
	if old != nil && old != conn {
		old.Close()
	}
	return newDone
}

// drop retires conn only if it is still the active connection, so an error on an old one
// cannot take down its replacement.
func (c *tcpCarrier) drop(conn net.Conn) {
	c.mu.Lock()
	if conn == nil || c.conn != conn {
		c.mu.Unlock()
		return
	}
	done := c.done
	c.conn, c.done = nil, nil
	c.mu.Unlock()
	if done != nil {
		close(done)
	}
	conn.Close()
}

// write sends b on the active connection with a deadline. A path that swallows a connection
// would otherwise block here, holding the lock that reconnecting needs. mu held.
func (c *tcpCarrier) write(b []byte) error {
	c.conn.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
	_, err := c.conn.Write(b)
	if err != nil {
		c.conn.Close() // a partial frame cannot be resumed; the reader sees this and reconnects
	}
	return err
}

const streamWriteTimeout = 15 * time.Second

func (c *tcpCarrier) current() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn
}

// rotatedOut reports whether conn has been superseded by a newer active connection — a
// rotation or a reconnect installed a replacement. A read error on a rotated-out connection is
// expected (the old socket was closed on purpose) and must not tear the carrier down; the
// reader just moves on to the new connection.
func (c *tcpCarrier) rotatedOut(conn net.Conn) bool {
	cur := c.current()
	return cur != nil && cur != conn
}

func (c *tcpCarrier) Send(pkt []byte) error {
	conn := c.current()
	if conn == nil {
		return nil // not connected yet; the inner protocols will retransmit
	}
	if len(pkt) > 65535 {
		return fmt.Errorf("datagram too large for framing: %d", len(pkt))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != conn {
		return nil // replaced under us; drop rather than write to a dead socket
	}
	// Header and payload go out in ONE write. Two writes on a TCP_NODELAY socket produce
	// two segments per datagram, and the first is a lone 2- or 5-byte payload — which is
	// both twice the packet rate on the wire and a signature no real TLS peer produces
	// (a genuine implementation emits each record as one contiguous buffer). The scratch
	// buffer is owned by the carrier and only touched under this mutex.
	if c.ws {
		// One binary message per datagram. The dialing end masks (RFC 6455 §5.3, and a CDN in
		// the middle may enforce it); wrng is only ever used under this mutex.
		c.wbuf = wsAppendFrame(c.wbuf[:0], wsOpBinary, pkt, c.maskRNG(c.wrng))
		return c.write(c.wbuf)
	}
	var hdrLen int
	if c.tlsShape {
		// TLS application-data record header: type 0x17, version 0x0303, 2-byte length.
		hdrLen = tlsRecordHeaderLen
		c.wbuf = grow(c.wbuf, hdrLen+len(pkt))
		c.wbuf[0], c.wbuf[1], c.wbuf[2] = tlsRecAppData, 0x03, 0x03
		binary.BigEndian.PutUint16(c.wbuf[3:5], uint16(len(pkt)))
	} else {
		hdrLen = 2
		c.wbuf = grow(c.wbuf, hdrLen+len(pkt))
		binary.BigEndian.PutUint16(c.wbuf[:2], uint16(len(pkt)))
	}
	copy(c.wbuf[hdrLen:], pkt)
	return c.write(c.wbuf[:hdrLen+len(pkt)])
}

// maskRNG returns the masking-key source a frame needs: rng on the dialing end of a WebSocket
// carrier, nil (send unmasked) everywhere else.
func (c *tcpCarrier) maskRNG(rng *csprng) *csprng {
	if c.ws && c.wsClient {
		return rng
	}
	return nil
}

// frameInto appends one framed datagram to dst, using whichever framing this carrier speaks.
// Split out from Send so the pump can build a run of them and pay for one write, not N. Several
// pumps call it at once, outside the carrier's lock, so each brings its own rng for the masks.
func (c *tcpCarrier) frameInto(dst []byte, pkt []byte, rng *csprng) []byte {
	if c.ws {
		return wsAppendFrame(dst, wsOpBinary, pkt, c.maskRNG(rng))
	}
	if c.tlsShape {
		var h [tlsRecordHeaderLen]byte
		h[0], h[1], h[2] = tlsRecAppData, 0x03, 0x03
		binary.BigEndian.PutUint16(h[3:5], uint16(len(pkt)))
		dst = append(dst, h[:]...)
	} else {
		var h [2]byte
		binary.BigEndian.PutUint16(h[:], uint16(len(pkt)))
		dst = append(dst, h[:]...)
	}
	return append(dst, pkt...)
}

// sendFramed writes an already-framed run of datagrams in a single Write.
//
// This is where the TCP carrier's throughput was. The path carries TCP at 1.8 Gbit/s and UDP
// at a hard ~30,500 packets/second, so TCP is the one carrier with real headroom — and the
// pump was spending it one write syscall per datagram. Concatenating a run costs nothing on
// the wire (a stream has no datagram boundaries to preserve; the length prefixes already
// carry them) and divides the syscall across the whole batch.
func (c *tcpCarrier) sendFramed(buf []byte) error {
	if len(buf) == 0 {
		return nil
	}
	conn := c.current()
	if conn == nil {
		return nil // not connected yet; the inner protocols will retransmit
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != conn {
		return nil // replaced under us; drop rather than write to a dead socket
	}
	return c.write(buf)
}

// grow returns b resized to n, reallocating only when the capacity is short.
func grow(b []byte, n int) []byte {
	if cap(b) < n {
		return make([]byte, n)
	}
	return b[:n]
}

func (c *tcpCarrier) Recv() ([]byte, netip.AddrPort, uint8, error) {
	if c.ws {
		return c.recvWS()
	}
	if c.tlsShape {
		return c.recvTLS()
	}
	for {
		conn := c.current()
		if conn == nil {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		if _, err := io.ReadFull(conn, c.hdr[:]); err != nil {
			if c.rotatedOut(conn) {
				continue
			}
			c.failed = conn
			return nil, netip.AddrPort{}, 0, err
		}
		n := int(binary.BigEndian.Uint16(c.hdr[:]))
		if n == 0 {
			continue
		}
		if cap(c.buf) < n {
			c.buf = make([]byte, n)
		}
		if _, err := io.ReadFull(conn, c.buf[:n]); err != nil {
			if c.rotatedOut(conn) {
				continue
			}
			c.failed = conn
			return nil, netip.AddrPort{}, 0, err
		}
		return c.buf[:n], netip.AddrPort{}, 0, nil
	}
}

// recvTLS reads TLS records, returning the payload of the next application-data record and
// silently consuming the synthetic handshake records (ClientHello/ServerHello/ChangeCipherSpec)
// the peer sends to open the connection.
func (c *tcpCarrier) recvTLS() ([]byte, netip.AddrPort, uint8, error) {
	for {
		conn := c.current()
		if conn == nil {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		if _, err := io.ReadFull(conn, c.rhdr[:]); err != nil {
			if c.rotatedOut(conn) {
				continue
			}
			c.failed = conn
			return nil, netip.AddrPort{}, 0, err
		}
		n := int(binary.BigEndian.Uint16(c.rhdr[3:5]))
		// A length no real TLS record can carry means the framing has slipped; there is no
		// resynchronising a byte stream, so surface it and let the loop drop the connection.
		if n > tlsRecordReadCeiling {
			c.failed = conn
			return nil, netip.AddrPort{}, 0, errTLSDesync
		}
		if n == 0 {
			continue
		}
		if cap(c.buf) < n {
			c.buf = make([]byte, n)
		}
		if _, err := io.ReadFull(conn, c.buf[:n]); err != nil {
			if c.rotatedOut(conn) {
				continue
			}
			c.failed = conn
			return nil, netip.AddrPort{}, 0, err
		}
		if c.rhdr[0] == tlsRecAppData {
			return c.buf[:n], netip.AddrPort{}, 0, nil
		}
		// Handshake, ChangeCipherSpec or Alert: cover records, not tunnel data — skip.
	}
}

// recvWS returns the payload of the next binary message on the WebSocket carrier, answering
// pings and closes on the way the RFC requires. The message admission read is not handed on: it
// has already been opened, counted and entered in the replay window, so delivering it a second
// time could only register as a replay (the dialer makes it an empty keepalive for that reason).
func (c *tcpCarrier) recvWS() ([]byte, netip.AddrPort, uint8, error) {
	for {
		conn := c.current()
		if conn == nil {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		w, ok := conn.(*wsConn)
		if !ok {
			c.failed = conn
			return nil, netip.AddrPort{}, 0, errWSProtocol
		}
		w.takeFirst()
		op, p, err := w.rd.next()
		if err != nil {
			if c.rotatedOut(conn) {
				continue
			}
			c.failed = conn
			return nil, netip.AddrPort{}, 0, err
		}
		switch op {
		case wsOpBinary:
			return p, netip.AddrPort{}, 0, nil
		case wsOpPing:
			c.sendControl(w, wsOpPong, p)
		case wsOpClose:
			c.sendControl(w, wsOpClose, p) // echo the status code, as a closing endpoint does
			if c.rotatedOut(conn) {
				continue
			}
			c.failed = conn
			return nil, netip.AddrPort{}, 0, errWSClosed
		}
		// Text messages and pongs carry nothing for the tunnel.
	}
}

// sendControl writes one control frame on w, if w is still the active connection.
func (c *tcpCarrier) sendControl(w *wsConn, op byte, payload []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != net.Conn(w) {
		return
	}
	c.write(wsAppendFrame(nil, op, payload, c.maskRNG(c.wrng)))
}

func (c *tcpCarrier) Close() error {
	if conn := c.current(); conn != nil {
		return conn.Close()
	}
	return nil
}

// ---------------------------------------------------------------------------
// Keepalive
// ---------------------------------------------------------------------------

// jitter returns d scaled by a random factor in [0.6, 1.4]. A keepalive that fires on
// an exact period is a clean clock signature in a flow that is otherwise shapeless —
// the interval itself identifies the tunnel regardless of what the packets contain.
func jitter(d time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(800))
	if err != nil {
		return d
	}
	return time.Duration(float64(d) * (0.6 + float64(n.Int64())/1000.0))
}

func keepaliveLoop(c carrier, t *Tunnel, seconds int) {
	base := time.Duration(seconds) * time.Second
	s := newSealer()
	for {
		time.Sleep(jitter(base))
		if err := c.Send(t.sealInto(s, nil)); err != nil {
			log.Printf("keepalive send failed: %v", err)
		}
	}
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("[aestun] ")

	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "test":
			os.Exit(runTest(os.Args[2:]))
		case "keygen":
			k := make([]byte, 32)
			if _, err := rand.Read(k); err != nil {
				log.Fatalf("rand: %v", err)
			}
			fmt.Println(base64.StdEncoding.EncodeToString(k))
			return
		case "quic-initial":
			// Used by kernel.sh: a real QUIC v1 Initial for the given server name, printed
			// as the signature packet the kernel tunnel sends before each handshake.
			sni := "www.google.com"
			if len(os.Args) > 2 {
				sni = os.Args[2]
			}
			ids := make([]byte, 16)
			if _, err := rand.Read(ids); err != nil {
				log.Fatalf("rand: %v", err)
			}
			pkt, err := buildInitial(quicV1, ids[:8], ids[:8], ids[8:], buildClientHello(sni), true)
			if err != nil || pkt == nil {
				log.Fatalf("quic-initial: %v", err)
			}
			fmt.Printf("<b 0x%x>\n", pkt)
			return
		case "cipherinfo":
			// Used by the installer to pick a suite without the operator having to know
			// what AES-NI is. Prints the recommendation on its own line so a shell can
			// read it with a single command substitution.
			fmt.Printf("aes_hardware=%v\n", hasAESAccel())
			fmt.Printf("cpu=%s\n", cpuModel())
			fmt.Println(recommendedCipher())
			return
		case "probe":
			// Send the carrier port the kind of traffic a censor's active prober or a
			// scanner would, so the DPI observer on the far end can be checked against
			// real packets rather than trusted. It is a diagnostic for your own tunnel;
			// point it anywhere else and all you are doing is sending stray UDP.
			fs := flag.NewFlagSet("probe", flag.ExitOnError)
			target := fs.String("target", "", "carrier address to probe, host:port")
			sni := fs.String("sni", "www.google.com", "server name to put in the QUIC ClientHello")
			mode := fs.String("mode", "quic", "quic (QUIC v1 Initial), quic2 (QUIC v2 Initial), dtls (DTLS ClientHello) or junk (random datagrams)")
			count := fs.Int("count", 1, "how many datagrams to send")
			size := fs.Int("size", 64, "datagram size for junk mode")
			fs.Parse(os.Args[2:])
			if *target == "" {
				log.Fatalf("probe: -target is required")
			}
			conn, err := net.Dial("udp", *target)
			if err != nil {
				log.Fatalf("probe: %v", err)
			}
			defer conn.Close()
			for i := 0; i < *count; i++ {
				var pkt []byte
				switch *mode {
				case obfsQUIC, obfsQUICv2:
					dcid := make([]byte, 8)
					scid := make([]byte, 8)
					rand.Read(dcid)
					rand.Read(scid)
					pkt, err = buildInitial(quicVerFor(*mode), dcid, dcid, scid, buildClientHello(*sni), true)
					if err != nil || pkt == nil {
						log.Fatalf("probe: building the Initial failed: %v", err)
					}
				case obfsDTLS:
					body := buildDTLSClientHello(*sni)
					if body == nil {
						log.Fatalf("probe: building the ClientHello failed")
					}
					var s [4]byte
					rand.Read(s[:])
					pkt = dtlsHandshakeRecord(1, 0, 0, uint64(binary.BigEndian.Uint32(s[:])), body)
				case "junk":
					pkt = make([]byte, *size)
					rand.Read(pkt)
				default:
					log.Fatalf("probe: -mode must be quic, quic2, dtls or junk")
				}
				if _, err := conn.Write(pkt); err != nil {
					log.Fatalf("probe: %v", err)
				}
			}
			fmt.Printf("sent %d %s datagram(s) to %s\n", *count, *mode, *target)
			return
		case "dpi-report":
			fs := flag.NewFlagSet("dpi-report", flag.ExitOnError)
			path := fs.String("log", "", "DPI log path (default: read it from the config)")
			cfgp := fs.String("config", "/etc/aestun/config.json", "config file, used to locate the log")
			hours := fs.Int("hours", 24, "how far back to summarise")
			fs.Parse(os.Args[2:])
			p := *path
			if p == "" {
				var c Config
				if raw, err := os.ReadFile(*cfgp); err == nil {
					json.Unmarshal(raw, &c)
				}
				c.DPILog.applyDefaults()
				p = c.DPILog.Path
			}
			if err := dpiReport(p, time.Duration(*hours)*time.Hour); err != nil {
				log.Fatalf("%v", err)
			}
			return
		case "ws-check":
			// The dialing end's view of dialer -> CDN -> origin, step by step, without a tunnel
			// and without displacing a running one (it closes before sending any data). On the
			// listening end it checks the local listener over loopback instead.
			fs := flag.NewFlagSet("ws-check", flag.ExitOnError)
			cfgp := fs.String("config", "/etc/aestun/config.json", "config file whose key and ws block are used")
			urlOver := fs.String("url", "", "dial this ws:// or wss:// URL instead of ws.url")
			fs.Parse(os.Args[2:])
			raw, err := os.ReadFile(*cfgp)
			if err != nil {
				log.Fatalf("reading config: %v", err)
			}
			var c Config
			if err := json.Unmarshal(raw, &c); err != nil {
				log.Fatalf("invalid config: %v", err)
			}
			c.applyDefaults()
			psk, err := base64.StdEncoding.DecodeString(strings.TrimSpace(c.Key))
			if err != nil || len(psk) != 32 {
				log.Fatalf("key must be base64 of exactly 32 bytes")
			}
			wc := c.WS
			// Resolve the path from the configured block first, so replacing the URL below
			// cannot drop a path that only the configured URL carried.
			wc.Path = wsPath(&c.WS, psk)
			switch {
			case *urlOver != "":
				wc.URL = *urlOver
			case !c.dials():
				// The listener speaks plain HTTP and TLS on one port; plain loopback needs no
				// certificate and exercises the same path and admission code.
				_, port, err := net.SplitHostPort(c.Listen)
				if err != nil {
					log.Fatalf("listen %q: %v", c.Listen, err)
				}
				wc.URL, wc.Connect = "ws://127.0.0.1:"+port, ""
				if wc.Host == "" {
					wc.Host = wsCertName(&c.WS)
				}
			}
			if err := wsCheck(&wc, psk, os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "FAILED: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}

	cfgPath := flag.String("config", "/etc/aestun/config.json", "path to the JSON config file")
	flag.Parse()

	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("reading config: %v", err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatalf("invalid config: %v", err)
	}
	cfg.applyDefaults()
	carrierCC = cfg.TCPCC

	if cfg.Role != "a" && cfg.Role != "b" {
		log.Fatalf("role must be \"a\" or \"b\" (different on the two servers)")
	}
	if cfg.Transport != "udp" && cfg.Transport != "tcp" && cfg.Transport != "icmp" && cfg.Transport != "ws" {
		log.Fatalf("transport must be \"udp\", \"tcp\", \"icmp\" or \"ws\"")
	}
	// The ICMP carrier is a ping payload, not a datagram protocol with a handshake to
	// imitate. A QUIC or DTLS header inside an echo request is not cover — no real ping
	// carries one — so it would be the one anomalous thing about an otherwise ordinary
	// packet. Reject it rather than silently ignoring a configured obfs.
	if cfg.Transport == "icmp" && cfg.Obfs != obfsNone {
		log.Fatalf("transport \"icmp\" carries the tunnel in ping payloads and takes no obfs; "+
			"set \"obfs\": %q on BOTH servers", obfsNone)
	}
	if cfg.Transport == "icmp" && cfg.Hop.on() {
		log.Fatalf("transport \"icmp\" has no ports, so port hopping cannot apply; " +
			"set \"hop\".\"enabled\" to false on BOTH servers")
	}
	if !obfsKnown(cfg.Obfs) {
		log.Fatalf("obfs must be %q, %q, %q or %q (and must match on both servers)",
			obfsNone, obfsQUIC, obfsQUICv2, obfsDTLS)
	}
	if cfg.Obfs == obfsDTLS && cfg.Transport == "tcp" {
		log.Fatalf("obfs %q is a UDP record format; over TCP use obfs %q, which shapes as TLS", obfsDTLS, obfsQUIC)
	}
	if cfg.Cipher != cipherAESGCM && cfg.Cipher != cipherChaCha {
		log.Fatalf("cipher must be %q or %q (and must match on both servers)", cipherAESGCM, cipherChaCha)
	}
	if !fecModeKnown(cfg.FEC.Mode) {
		log.Fatalf("fec.mode must be \"auto\", \"on\" or \"off\" (got %q)", cfg.FEC.Mode)
	}
	if err := checkWS(&cfg); err != nil {
		log.Fatalf("%v", err)
	}
	if err := checkReverse(&cfg); err != nil {
		log.Fatalf("%v", err)
	}
	psk, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cfg.Key))
	if err != nil || len(psk) != 32 {
		log.Fatalf("key must be base64 of exactly 32 bytes (get one from `aestun keygen`)")
	}

	tuneRuntime(&cfg)

	// TUN
	// How many TUN queues to open. This is not a free dial: the kernel hashes outbound
	// packets across every attached queue, so a queue nobody reads is a blackhole for
	// whatever hashes onto it. The count must therefore match the number of goroutines that
	// will actually drain it, which depends on the carrier.
	queues := 1
	switch cfg.Transport {
	case "udp":
		// One pump and one receive loop per queue.
		queues = cfg.TunQueues
		if queues <= 0 {
			queues = runtime.GOMAXPROCS(0)
			if queues > 4 {
				queues = 4 // past this the socket and the link, not the TUN device, are the limit
			}
		}
	case "icmp":
		// The ICMP carrier's readers are spread over the queues; it uses one pump, so a
		// second queue would only be drained on the receive side. Keep it at one.
		queues = 1
	case "tcp", "ws":
		// The stream is read back by one goroutine (a byte stream has to be), but the
		// send side is N pumps feeding one connection: each flushes a whole framed run
		// under the carrier's mutex, so the framing stays intact and the TUN read — which
		// is what actually capped this carrier — spreads across cores. Worth doing here
		// precisely because TCP is the transport with headroom: the path carries it at
		// 1.8 Gbit/s while rate-limiting UDP to ~30,500 packets/second.
		queues = cfg.TunQueues
		if queues <= 0 {
			queues = runtime.GOMAXPROCS(0)
			if queues > 4 {
				queues = 4
			}
		}
	}
	if cfg.Hop.on() {
		queues = 1 // the hopping carrier funnels every socket through one channel
	}
	tuns, ifname, err := openTUNMultiQueue(cfg.TunName, queues)
	if err != nil {
		log.Fatalf("%v", err)
	}
	defer func() {
		for _, f := range tuns {
			f.Close()
		}
	}()
	log.Printf("interface %s created (%d queue(s))", ifname, len(tuns))

	if *cfg.ManageIP {
		configureIface(&cfg, ifname)
	}

	configureSpoof(&cfg, ifname)

	t := newTunnel(&cfg, psk)
	t.ifname = ifname
	go t.writeStats(cfg.StatsPath)
	t.dpi.run(t)

	log.Printf("%s", t.describe(&cfg))
	if cfg.Cipher == cipherAESGCM && !hasAESAccel() {
		log.Printf("warning: this CPU has no AES-NI, so AES-256-GCM runs in software and will "+
			"dominate CPU use at any real packet rate. Set \"cipher\": %q on BOTH servers.", cipherChaCha)
	}

	switch cfg.Transport {
	case "tcp":
		runTCP(&cfg, t, tuns)
	case "ws":
		runWS(&cfg, t, tuns)
	case "icmp":
		runICMP(&cfg, t, tuns)
	default:
		runUDP(&cfg, t, tuns)
	}
}

// tuneRuntime trims the Go runtime down to what a packet forwarder actually needs. With the
// packet path allocating nothing, the collector has almost no work to do, and the default
// settings mostly cost wakeups: a higher GC target keeps it from running on the little
// garbage that remains, and an explicit memory limit is what actually bounds RSS.
func tuneRuntime(cfg *Config) {
	// applyDefaults has already resolved this; the fallback only covers a caller that skipped
	// it, and matches the documented default rather than an older, larger one.
	if p := derefOr(cfg.GCPercent, 100); p > 0 {
		debug.SetGCPercent(p)
	}
	if cfg.MemLimit > 0 {
		debug.SetMemoryLimit(cfg.MemLimit)
	}
	if cfg.MaxProcs > 0 {
		runtime.GOMAXPROCS(cfg.MaxProcs)
	}
	startPprof(cfg.PprofAddr)
}

func cpuModel() string {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return runtime.GOARCH
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "model name") {
			if i := strings.Index(line, ":"); i >= 0 {
				return strings.TrimSpace(line[i+1:])
			}
		}
	}
	return runtime.GOARCH
}

// ---------------------------------------------------------------------------
// runUDP / runTCP
// ---------------------------------------------------------------------------

// setPeerFromConfig parses cfg.Peer (if set) and installs it as the tunnel peer, unmapped so a
// v4 peer compares equal to the v4-mapped form a dual-stack socket reports.
func setPeerFromConfig(cfg *Config, t *Tunnel) {
	if cfg.Peer == "" {
		t.peerConfigured.Store(false)
		return
	}
	paddr, err := net.ResolveUDPAddr("udp", cfg.Peer)
	if err != nil {
		log.Fatalf("invalid peer: %v", err)
	}
	ap, ok := netip.AddrFromSlice(paddr.IP)
	if !ok {
		log.Fatalf("invalid peer address: %s", cfg.Peer)
	}
	t.setPeer(netip.AddrPortFrom(ap.Unmap(), uint16(paddr.Port)))
	t.peerConfigured.Store(true)
}

// startDesync launches the native fake injector once the peer address is known (role b may
// learn it from the first authenticated packet rather than from config). It never blocks the
// data path — the whole thing runs in its own goroutine and disables itself on any problem.
func startDesync(cfg *Config, t *Tunnel) {
	if !cfg.Desync.on() {
		return
	}
	// This injector builds a UDP datagram sharing the carrier's 5-tuple. The ICMP carrier
	// has no such tuple, so it has an injector of its own (startICMPDesync in icmp.go) that
	// runICMP calls instead — same config block, decoy pings rather than fake QUIC Initials.
	// Reaching here on that transport would mean Initials addressed to UDP port 0.
	if cfg.Transport == "icmp" {
		return
	}
	go func() {
		for i := 0; i < 60; i++ {
			if _, ok := t.getPeer(); ok {
				break
			}
			time.Sleep(time.Second)
		}
		if a := newDesyncAgent(t, cfg); a != nil {
			defer a.close()
			a.run()
		}
	}()
}

// startJunk sends flow-start cover traffic once the carrier can actually reach the peer, in its
// own goroutine so a jittered burst never delays bringing the tunnel up. "Can reach" differs by
// transport: UDP needs the peer address known; TCP needs a live connection (it never populates
// the peer address, so waiting on that would stall the burst for the whole timeout).
func startJunk(cfg *Config, t *Tunnel, c carrier) {
	if !cfg.Junk.on() {
		return
	}
	ready := func() bool {
		if tc, ok := c.(*tcpCarrier); ok {
			return tc.current() != nil
		}
		_, ok := t.getPeer()
		return ok
	}
	go func() {
		for i := 0; i < 60; i++ {
			if ready() {
				break
			}
			time.Sleep(time.Second)
		}
		junkBurst(t, c, &cfg.Junk)
	}()
}

// newUDPCarrier builds the ordinary single-socket carrier with its buffers, offload and pacer.
// setupUDPSocket applies every option the carrier's socket needs. Factored out because
// udp_rotate builds replacement sockets that must be configured identically to the first
// one — a replacement missing GSO or the enlarged buffers would quietly halve throughput
// after the first rotation, which is exactly the kind of drift that is never noticed.
func setupUDPSocket(conn *net.UDPConn, cfg *Config, t *Tunnel, quiet bool) (gso bool) {
	// Enlarge the socket buffers so traffic bursts are absorbed instead of dropped
	// (kernel UDP RcvbufErrors). The kernel caps these at net.core.rmem_max / wmem_max.
	if err := conn.SetReadBuffer(cfg.RcvBuf); err != nil && !quiet {
		log.Printf("warning: SetReadBuffer(%d) failed: %v", cfg.RcvBuf, err)
	}
	if err := conn.SetWriteBuffer(cfg.SndBuf); err != nil && !quiet {
		log.Printf("warning: SetWriteBuffer(%d) failed: %v", cfg.SndBuf, err)
	}
	if t.dpi.enabled() {
		enableTTLInfo(conn)
	}
	if *cfg.Offload {
		gso = enableGSO(conn)
		gro := enableGRO(conn)
		if !quiet {
			log.Printf("kernel offload: udp_gso=%v udp_gro=%v", gso, gro)
		}
	}
	return gso
}

func newUDPCarrier(cfg *Config, t *Tunnel) *udpCarrier {
	laddr, err := net.ResolveUDPAddr("udp", cfg.Listen)
	if err != nil {
		log.Fatalf("invalid listen: %v", err)
	}
	conn, err := net.ListenUDP("udp", laddr)
	if err != nil {
		log.Fatalf("UDP listen failed: %v", err)
	}

	c := &udpCarrier{t: t, cfg: cfg, rd: newUDPReader()}
	c.conn.Store(conn)
	c.gso.Store(setupUDPSocket(conn, cfg, t, false))
	if cfg.RateMbps > 0 {
		c.pacer = newPacer(cfg.RateMbps, cfg.RateJitterPct)
		if cfg.RateJitterPct > 0 {
			log.Printf("carrier shaped to %.0f Mbit/s ±%.0f%%", cfg.RateMbps, cfg.RateJitterPct)
		} else {
			log.Printf("carrier shaped to %.0f Mbit/s", cfg.RateMbps)
		}
	}
	return c
}

// rotateOnce moves the carrier to a freshly bound source port, make-before-break.
//
// The destination is untouched — only our own source port moves — so the peer's firewall,
// its config and its listen socket all stay exactly as they were. The peer follows because
// maybeRoam already updates the stored address from any authenticated packet, which is why
// this needs no negotiation and is safe against a peer running an older build.
func (u *udpCarrier) rotateOnce() error {
	old := u.conn.Load()
	// Bind on the same local address, port 0: the kernel picks an unused one.
	host, _, err := net.SplitHostPort(u.cfg.Listen)
	if err != nil {
		return err
	}
	laddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, "0"))
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", laddr)
	if err != nil {
		return err
	}
	// Configure it before it carries anything, or the first packets out of the new socket
	// go without offload and with default buffers.
	setupUDPSocket(conn, u.cfg, u.t, true)
	u.conn.Store(conn)
	if u.onRotate != nil {
		u.onRotate(conn) // start the readers of the new socket
	}

	// The old socket stays open, and its readers keep reading it, for a grace period: the peer
	// goes on sending to the old port until our first packet from the new one reaches it, a
	// whole round trip during which everything it sent would otherwise be lost.
	go func() {
		time.Sleep(udpRotateGrace)
		old.Close()
	}()
	return nil
}

// udpRotateGrace is how long the retired socket is still read for in-flight datagrams.
// Longer than one keepalive interval, so the peer has certainly roamed before it goes.
const udpRotateGrace = 40 * time.Second

// udpStallAfter is how long the dialling end may hear nothing authenticated before it treats
// its 5-tuple as blocked and moves to a fresh one: the peer's longest keepalive gap (keepalive
// +40 % jitter) plus a margin — 45 s with the default 25 s. Without keepalives a quiet link is
// indistinguishable from a blocked one, so the check is off.
func udpStallAfter(cfg *Config) time.Duration {
	ka := derefOr(cfg.Keepalive, 25)
	if ka <= 0 {
		return 0
	}
	return time.Duration(float64(ka)*1.4*float64(time.Second)) + 10*time.Second
}

// udpStallMax caps the back-off between stall rotations while the path stays dead.
const udpStallMax = 5 * time.Minute

// udpRotateLoop moves the dialling end's source port: on a jittered timer, and at once when the
// current 5-tuple goes silent. Only the dialling end runs it (role a, or role b under reverse):
// the other end is the fixed point it is addressed at, and two ends moving at once could lose
// each other.
//
// The stall trigger is what makes rotation a recovery and not just a precaution. Measured on an
// Iran pair on 2026-11-10: a UDP flow the inside server opened was cut after its first ~30
// packets, and a 5-tuple that had been cut stayed blocked — later flows on the same port pair
// failed too, while a fresh pair worked at once. On such a path a blocked tuple left alone is a
// dead tunnel until the next scheduled rotation, up to interval_sec away.
func udpRotateLoop(cfg *Config, t *Tunnel, c *udpCarrier) {
	base := time.Duration(cfg.UDPRotate.IntervalSec) * time.Second
	stall := udpStallAfter(cfg)
	s := newSealer()
	next := time.Now().Add(jitter(base))
	lastRot := time.Now() // the socket opened at start-up counts as fresh
	wait := stall         // grows while stall rotations do not help
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for range tick.C {
		if _, ok := t.getPeer(); !ok {
			continue // nothing to announce ourselves to yet
		}
		now := time.Now()
		heard := time.Unix(atomic.LoadInt64(&t.lastRxUnix), 0)
		if heard.Before(lastRot) {
			heard = lastRot // silence is counted on the current socket only
		}
		quiet := now.Sub(heard)
		if stall > 0 && quiet < stall {
			wait = stall // traffic is flowing again: the back-off starts over
		}
		var why string
		switch {
		case !now.Before(next):
			why = "scheduled"
		case stall > 0 && quiet >= wait:
			why = fmt.Sprintf("nothing authenticated for %s — the 5-tuple looks blocked", quiet.Truncate(time.Second))
		default:
			continue
		}
		if err := c.rotateOnce(); err != nil {
			log.Printf("udp_rotate: could not bind a replacement socket: %v", err)
			continue
		}
		lastRot = now
		if why == "scheduled" {
			next = now.Add(jitter(base))
		} else if wait *= 2; wait > udpStallMax {
			wait = udpStallMax
		}
		// Announce the new source port immediately so the peer roams within one round trip
		// instead of waiting for the next keepalive.
		if err := c.Send(t.sealInto(s, nil)); err != nil {
			log.Printf("udp_rotate: announce failed: %v", err)
		}
		if a, ok := c.conn.Load().LocalAddr().(*net.UDPAddr); ok {
			log.Printf("udp_rotate: carrier source port moved to %d (%s)", a.Port, why)
		}
	}
}

func runUDP(cfg *Config, t *Tunnel, tuns []*os.File) {
	// The peer is needed by every carrier (hopping sends to peer.IP:hop_port, the single
	// socket sends to the whole AddrPort), so install it before either is built. A reverse
	// listener never installs it: its peer is whoever first authenticates, and until then every
	// send is dropped because there is nobody to send to — which is the passive guarantee.
	if t.passive {
		if cfg.Peer != "" {
			log.Printf("reverse: \"peer\" %s is not dialled from this end; the peer is learned from its first authenticated packet", cfg.Peer)
		}
	} else {
		setPeerFromConfig(cfg, t)
	}

	// Carrier selection: keyed port hopping when configured, otherwise the single socket.
	// Port hopping trades the segmentation offload for the ability to move off a blocked
	// 5-tuple automatically, so it is opt-in.
	var c carrier
	if cfg.Hop.on() {
		hc, err := newHopCarrier(cfg, t, cfg.RcvBuf, cfg.SndBuf, t.dpi.enabled())
		if err != nil {
			// Do NOT fall back to a single socket. If this end quietly reverts to one port
			// while the peer keeps hopping, the peer sends to ports this end is not listening
			// on and the tunnel silently carries nothing while both services look "active" —
			// the worst possible failure. A clean fatal is diagnosable; the operator frees the
			// port (or drops it from hop.ports) and systemd restarts. The port set must be
			// bindable and identical on both ends.
			log.Fatalf("port hopping is enabled but a port could not be bound: %v\n"+
				"free that port (something else is using it) or remove it from hop.ports on BOTH servers.", err)
		}
		c = hc
	}
	if c == nil {
		c = newUDPCarrier(cfg, t)
	}
	defer c.Close()

	log.Printf("tunnel up - traffic ready to flow.")

	// The dialing end (role a, or role b under reverse) opens the flow, so it plays the client
	// half of the synthetic handshake; the other end answers it (see the receive loop below).
	switch {
	case t.passive:
		log.Printf("reverse: this end listens and sends nothing to an address that has not authenticated")
	case t.reverse:
		log.Printf("reverse: this end dials — it opens the carrier flow toward the inside server")
	}
	if t.obfs != nil && cfg.dials() {
		switch {
		case t.obfs.wire == wireDTLS:
			if err := sendDTLSClientHello(c, cfg.SNI); err != nil {
				log.Printf("warning: synthetic handshake failed: %v", err)
			} else {
				log.Printf("sent synthetic DTLS ClientHello (sni=%s)", cfg.SNI)
			}
		default:
			if _, err := sendClientInitial(c, cfg.SNI, t.coverVer); err != nil {
				log.Printf("warning: synthetic handshake failed: %v", err)
			} else {
				log.Printf("sent synthetic QUIC Initial (version=0x%08x sni=%s)", t.coverVer.version, cfg.SNI)
			}
		}
	}

	// A reverse listener says nothing until it hears from the dialer, so the dialer announces
	// itself straight behind the hello instead of leaving it to the first keepalive.
	if t.reverse && cfg.dials() {
		go announce(c, t)
	}

	// Anti-DPI extensions (all no-ops unless configured on).
	startDesync(cfg, t)
	startJunk(cfg, t, c)

	if *cfg.Keepalive > 0 {
		go keepaliveLoop(c, t, *cfg.Keepalive)
	}
	go t.fec.run(c, tuns[0]) // rebuilt packets may enter by any queue
	go t.runSessions(c, !cfg.dials())

	var probe *probeAgent
	if t.dpi.enabled() && t.dpi.cfg.Probe != nil && *t.dpi.cfg.Probe {
		probe = newProbeAgent(t, c, time.Duration(t.dpi.cfg.ProbeSec)*time.Second)
		go probe.run()
	}

	// One pump and one receive loop per TUN queue. A single goroutine doing
	// read -> seal -> send is one core's worth of work however many cores the box has, and
	// that was the carrier's real ceiling; the same is true of recv -> open -> write coming
	// back. Everything they touch is either goroutine-owned (buffers, sealer, opener, reader)
	// or internally synchronised (the replay window, the counters, the socket).
	for i := range tuns {
		go pumpTUNToCarrier(c, t, tuns[i])
	}

	// The reverse listener's hello gate, shared by every receive goroutine: the hello and the
	// packet that vouches for it may arrive on different ones.
	var gate *helloGate
	if t.passive {
		gate = newHelloGate(helloHold,
			func(h heldHello) { t.dpi.observeStranger(h.class, h.src, h.pkt, h.ttl, h.sni) },
			func(h heldHello) error {
				b, err := t.helloAnswer(h)
				if err != nil || b == nil {
					return err
				}
				// Straight to the address that sent the hello and has just authenticated, not
				// to whatever the peer pointer says by the time this runs.
				if uc, ok := c.(*udpCarrier); ok {
					_, err = uc.sock().WriteToUDPAddrPort(b, h.src)
					return err
				}
				return c.Send(b)
			})
	}

	var wg sync.WaitGroup
	// readers starts one receive goroutine per TUN queue on sock (nil: whatever c reads).
	readers := func(sock *net.UDPConn) {
		for i := range tuns {
			wg.Add(1)
			go func(tun *os.File) {
				defer wg.Done()
				udpReceiveLoop(cfg, t, c, tun, probe, gate, sock)
			}(tuns[i])
		}
	}
	uc, single := c.(*udpCarrier)
	if !single {
		readers(nil)
	} else {
		readers(uc.sock())
		uc.onRotate = readers
	}

	// Source-port rotation, so no single 5-tuple lives long enough to be blocked for what it
	// has carried. The dialing end only — the other is the fixed point it is addressed at —
	// and not under port hopping, which already moves the tuple.
	if single && cfg.UDPRotate.on() && cfg.dials() && !cfg.Hop.on() {
		stallNote := ""
		if st := udpStallAfter(cfg); st > 0 {
			stallNote = fmt.Sprintf(", and at once after %s with nothing authenticated", st)
		}
		log.Printf("udp_rotate on: a fresh carrier source port every ~%ds%s (the destination port never moves)",
			cfg.UDPRotate.IntervalSec, stallNote)
		go udpRotateLoop(cfg, t, uc)
	}

	wg.Wait()
}

// udpReceiveLoop is one receive goroutine: take a datagram off the carrier, authenticate it,
// and write it to a TUN queue. Several run at once, each with its own reader and opener.
// gate is non-nil only on a reverse listener (see reverse.go).
func udpReceiveLoop(cfg *Config, t *Tunnel, c carrier, tun *os.File, probe *probeAgent, gate *helloGate, sock *net.UDPConn) {
	// The end that answers the handshake cover: role b normally; under reverse the listener,
	// which answers only through the gate.
	answers := !cfg.dials()
	op := newOpener()
	// The single-socket carrier can be read by several goroutines at once, each with its own
	// scratch. The hopping carrier already funnels every socket through one channel, so it
	// keeps the plain Recv.
	uc, _ := c.(*udpCarrier)
	var rd *udpReader
	if uc != nil {
		rd = newUDPReader()
		rd.sock = sock
	}
	recv := func() ([]byte, netip.AddrPort, uint8, error) {
		if uc != nil {
			return uc.recvInto(rd)
		}
		return c.Recv()
	}
	errs := 0
	var lastInitialReply time.Time
	for {
		pkt, src, ttl, err := recv()
		if err == errRotated {
			return // this socket was retired and its grace period is over
		}
		if err != nil {
			errs++
			if errs >= maxReadErrors {
				log.Fatalf("UDP read failing persistently: %v", err)
			}
			log.Printf("UDP read error (%d/%d): %v", errs, maxReadErrors, err)
			time.Sleep(readErrBackoff)
			continue
		}
		errs = 0

		fromPeer := t.samePeer(src)

		// Handshake cover only ever appears with obfs on; without it the first byte is
		// random nonce material and this test would discard half of all real traffic.
		if t.obfs != nil && t.obfs.wire == wireDTLS && dtlsIsCover(pkt) {
			// The DTLS disguise's cover flight. Same shape of exchange as the QUIC one:
			// the answering end replies at most occasionally, so an unauthenticated packet
			// cannot turn this port into an amplifier.
			if gate != nil {
				// A reverse listener holds it until its sender authenticates (reverse.go).
				if src.IsValid() {
					offerHello(gate, t, src, pkt, ttl, evProbeQUIC, "")
				}
				continue
			}
			if !fromPeer && src.IsValid() {
				t.dpi.observeStranger(evProbeQUIC, src, pkt, ttl, "")
			}
			if answers && t.fromPeerIP(src) && time.Since(lastInitialReply) > 30*time.Second {
				lastInitialReply = time.Now()
				if err := replyDTLSHelloVerify(c); err != nil {
					log.Printf("warning: handshake reply failed: %v", err)
				}
			}
			continue
		}
		if t.obfs != nil && t.obfs.wire == wireQUIC && quicIsLongHeader(pkt) {
			v, _ := quicLongVersion(pkt)
			realQUIC := quicKnownVersion(v)
			if gate != nil {
				// A reverse listener answers nobody it has not heard authenticate, and takes no
				// connection ID from an unauthenticated packet: the gate adopts it on confirm.
				switch {
				case fromPeer && !realQUIC:
					t.dpi.observeStranger(evInjectSpoof, src, pkt, ttl, "")
				case realQUIC && src.IsValid():
					offerHello(gate, t, src, pkt, ttl, evProbeQUIC, quicPeekInitialSNI(pkt))
				case src.IsValid():
					t.dpi.observeStranger(evScanUnauth, src, pkt, ttl, "")
				}
				continue
			}
			switch {
			case !fromPeer && src.IsValid():
				// Nobody but the peer has any reason to send this port a QUIC handshake.
				// Whoever did is checking what this port really is, so record who, and
				// what host they claimed to be reaching for. Random junk that merely
				// happens to have the form bit set is filed as scanning instead, so the
				// probe class keeps its meaning.
				class, sni := evScanUnauth, ""
				if realQUIC {
					class, sni = evProbeQUIC, quicPeekInitialSNI(pkt)
				}
				t.dpi.observeStranger(class, src, pkt, ttl, sni)
			case fromPeer && !realQUIC:
				// Wearing the peer's address, but carrying a version the peer would never
				// send — this side only ever emits version 1. Forged traffic that happened
				// to land on the form bit used to be discarded here without a word, which
				// hid roughly half of any injection attempt from the log.
				t.dpi.observeStranger(evInjectSpoof, src, pkt, ttl, "")
			}
			// Continue under the connection ID the peer named (session traffic only, see
			// adoptPeerCID), so the 1-RTT packets belong to the handshake.
			if _, scid, ok := quicParseLongCIDs(pkt); ok && t.fromPeerIP(src) {
				t.obfs.adoptPeerCID(scid)
			}
			// Answer at most occasionally: an unauthenticated packet triggers this, so an
			// unthrottled reply would make the port an amplification source for anyone
			// willing to spray long-header datagrams at it.
			if answers && t.fromPeerIP(src) && time.Since(lastInitialReply) > 30*time.Second {
				lastInitialReply = time.Now()
				if err := replyServerInitial(c, pkt); err != nil {
					log.Printf("warning: handshake reply failed: %v", err)
				}
			}
			continue
		}

		plain, seq, ok := t.openSeq(op, pkt)
		if !ok {
			if t.handleStaleSession(op, src) {
				continue
			}
			// Everything that failed to authenticate is interesting to somebody. Tell
			// apart the three cases that mean different things: a replay (someone sent
			// our own captured traffic back), a forgery wearing the peer's address, and
			// ordinary background noise from a stranger.
			if src.IsValid() {
				switch {
				case seq != 0 && t.fec.wasRecovered(seq):
					// The late original of a packet FEC already rebuilt and delivered.
				case seq != 0:
					// It decrypted, so it was genuinely ours — and it was rejected only
					// by the replay window. From anyone at all, that is a recording being
					// played back at us.
					t.dpi.observeStranger(evProbeReplay, src, pkt, ttl, "")
				case fromPeer:
					t.dpi.observeStranger(evInjectSpoof, src, pkt, ttl, "")
				default:
					t.dpi.observeStranger(evScanUnauth, src, pkt, ttl, "")
				}
			}
			continue
		}

		// Only now, after the packet has authenticated, is the source trusted enough
		// to move the tunnel to it — and, on a reverse listener, to have its hello answered.
		if src.IsValid() {
			t.maybeRoam(src)
			if gate != nil {
				confirmHello(gate, src)
			}
		}
		t.dpi.observePeerPacket(seq, ttl)
		t.fec.noteRx(seq)

		if len(plain) == 0 {
			continue // keepalive packet — not written to TUN
		}
		if t.handleSession(plain) {
			continue
		}
		if t.fec.handleCtrl(plain) {
			continue // FEC parity or loss report; rebuilt packets are written by the FEC worker
		}
		if probe != nil && probe.handle(plain) {
			continue // in-tunnel measurement frame, not traffic
		}
		t.fec.store(seq, plain)
		if _, err := tun.Write(plain); err != nil {
			log.Printf("writing to TUN: %v", err)
		}
	}
}

func runTCP(cfg *Config, t *Tunnel, tuns []*os.File) {
	c := &tcpCarrier{buf: make([]byte, maxPktSize), tlsShape: t.tlsShape}
	if t.tlsShape {
		log.Printf("tcp carrier shaped as TLS (records + synthetic handshake, sni=%s)", cfg.SNI)
	}
	if cfg.RateMbps > 0 {
		c.pacer = newPacer(cfg.RateMbps, cfg.RateJitterPct)
		if cfg.RateJitterPct > 0 {
			log.Printf("carrier shaped to %.0f Mbit/s ±%.0f%%", cfg.RateMbps, cfg.RateJitterPct)
		} else {
			log.Printf("carrier shaped to %.0f Mbit/s", cfg.RateMbps)
		}
	}
	// Role a dials cfg.Peer forever; an empty one is a config error that would otherwise
	// present as a dial failure every three seconds and a tunnel that never comes up.
	if cfg.Role == "a" && cfg.Peer == "" {
		log.Fatalf("transport \"tcp\" with role \"a\" dials the peer, so \"peer\" must be set to the " +
			"other server's host:port (role \"b\" is the side that listens)")
	}

	// Role a dials out, role b accepts. Whoever is behind the more restrictive network
	// should be the dialer; role a (the inside server) is that side by construction. The dial
	// loop optionally rotates the connection to dodge volumetric throttling (tcprotate.go).
	if cfg.Role == "a" {
		go tcpDialLoop(cfg, t, c)
	} else {
		ln, err := net.Listen("tcp", cfg.Listen)
		if err != nil {
			log.Fatalf("TCP listen failed: %v", err)
		}
		go tcpAcceptLoop(ln, t, c)
	}

	runStream(cfg, t, c, tuns)
}

// runStream is the common stream-carrier pump shared by the TCP and WebSocket carriers.
// The caller sets up the dial/accept loop independently; runStream drives keepalives,
// the junk layer, the probeAgent, and the TUN↔carrier packet loops.
func runStream(cfg *Config, t *Tunnel, c *tcpCarrier, tuns []*os.File) {
	// The receive side reads one connection, so it writes into one queue; the send side gets
	// a pump per queue, serialised by the carrier's own mutex at flush time.
	tun := tuns[0]
	log.Printf("tunnel up - traffic ready to flow.")
	startJunk(cfg, t, c)
	if *cfg.Keepalive > 0 {
		go keepaliveLoop(c, t, *cfg.Keepalive)
	}

	var probe *probeAgent
	if t.dpi.enabled() && t.dpi.cfg.Probe != nil && *t.dpi.cfg.Probe {
		probe = newProbeAgent(t, c, time.Duration(t.dpi.cfg.ProbeSec)*time.Second)
		go probe.run()
	}

	go t.runSessions(c, false)

	for i := range tuns {
		go pumpTUNToCarrier(c, t, tuns[i])
	}

	op := newOpener()
	for {
		pkt, _, _, err := c.Recv()
		if err != nil {
			c.drop(c.failed)
			time.Sleep(readErrBackoff)
			continue
		}
		if t.obfs != nil && quicIsLongHeader(pkt) {
			continue
		}
		plain, seq, ok := t.openSeq(op, pkt)
		if !ok {
			t.handleStaleSession(op, netip.AddrPort{})
			continue
		}
		t.dpi.observePeerPacket(seq, 0)
		if len(plain) == 0 {
			continue
		}
		if t.handleSession(plain) {
			continue
		}
		if probe != nil && probe.handle(plain) {
			continue
		}
		if _, err := tun.Write(plain); err != nil {
			log.Printf("writing to TUN: %v", err)
		}
	}
}

// pumpTUNToCarrier moves outbound IP packets from the TUN device onto the carrier, picking
// the batching strategy the carrier can actually use: segmentation offload for UDP,
// sendmmsg for the raw ICMP socket, and one write per packet for the TCP stream, which has
// its own framing and nothing to offload.
func pumpTUNToCarrier(c carrier, t *Tunnel, tun *os.File) {
	switch bc := c.(type) {
	case *udpCarrier:
		pumpUDP(bc, t, tun)
	case *tcpCarrier:
		pumpTCP(bc, t, tun)
	case *icmpCarrier:
		if bc.batch > 1 {
			pumpICMPBatched(bc, t, tun)
			return
		}
		pumpUnbatched(c, t, tun)
	default:
		pumpUnbatched(c, t, tun)
	}
}

// pumpUnbatched is the plain one-packet-per-send path.
//
// It paces here rather than inside the carrier because this is the only place that knows the
// traffic is bulk: keepalives and probes call Send directly and must not be delayed. The
// carriers that reach this path (TCP, port-hopping UDP, and the ICMP fallback when batching
// is off) have nowhere else to apply rate_mbps, so without this the option parsed cleanly,
// logged nothing, and did nothing at all on three of the four carriers.
func pumpUnbatched(c carrier, t *Tunnel, tun *os.File) {
	buf := make([]byte, maxPktSize)
	s := newSealer()
	pace := carrierPacer(c)
	// The ICMP carrier paces inside its own Send, so its parity must not be paced twice.
	fecPace := pace
	if _, ok := c.(*icmpCarrier); ok {
		fecPace = nil
	}
	fe := t.fec.newEncoder(c, fecPace)
	errs := 0
	for {
		n, err := tun.Read(buf)
		if err != nil {
			errs++
			if errs >= maxReadErrors {
				log.Fatalf("TUN read failing persistently: %v", err)
			}
			log.Printf("TUN read error (%d/%d): %v", errs, maxReadErrors, err)
			time.Sleep(readErrBackoff)
			continue
		}
		errs = 0
		if n == 0 {
			continue
		}
		pkt := t.sealInto(s, buf[:n])
		fe.add(s.lastSeq, buf[:n])
		pace.wait(len(pkt))
		if err := c.Send(pkt); err != nil {
			log.Printf("carrier send failed: %v", err)
		}
		fe.drain()
	}
}

// carrierPacer returns the bulk-traffic shaper for a carrier, or nil when the carrier has
// none (pacer.wait is nil-safe). The ICMP carrier does its own locking around a shared pacer
// because several goroutines send on it, so it is deliberately not handed out here.
func carrierPacer(c carrier) *pacer {
	switch bc := c.(type) {
	case *udpCarrier:
		return bc.pacer
	case *hopCarrier:
		return bc.pacer
	case *tcpCarrier:
		return bc.pacer
	}
	return nil
}

// pumpTCP is the TCP carrier's pump: the same blocking-read-then-drain shape as pumpUDP, but
// the batch is a run of framed datagrams concatenated into one buffer and written once.
//
// A stream has no datagram boundaries of its own — the length prefixes carry them — so this
// changes nothing the peer sees while turning N write syscalls into one. It also stops the
// carrier emitting a separate TCP segment per tunnel datagram, which was both twice the packet
// rate on the wire and unlike anything a real TLS peer produces.
func pumpTCP(bc *tcpCarrier, t *Tunnel, tun *os.File) {
	buf := make([]byte, maxPktSize)
	s := newSealer()
	tr := newTunReader(tun)
	pace := bc.pacer
	rng := newCSPRNG() // this pump's WebSocket masking keys; unused on the other framings
	// Bounded so one flush stays a sane write and the latency of the first packet in a batch
	// is never held up for long.
	const maxBatchBytes = 256 << 10
	batch := make([]byte, 0, maxBatchBytes+maxPktSize)
	errs := 0

	flush := func() {
		if len(batch) == 0 {
			return
		}
		pace.wait(len(batch))
		if err := bc.sendFramed(batch); err != nil {
			log.Printf("carrier send failed: %v", err)
		}
		batch = batch[:0]
	}
	for {
		n, err := tr.read(buf)
		if err != nil {
			errs++
			if errs >= maxReadErrors {
				log.Fatalf("TUN read failing persistently: %v", err)
			}
			log.Printf("TUN read error (%d/%d): %v", errs, maxReadErrors, err)
			time.Sleep(readErrBackoff)
			continue
		}
		errs = 0
		if n == 0 {
			continue
		}
		batch = bc.frameInto(batch, t.sealInto(s, buf[:n]), rng)
		// Drain whatever else is already queued, but never wait for it: on a quiet link the
		// first attempt returns nothing and the packet goes out on its own.
		for len(batch) < maxBatchBytes {
			m, err := tr.tryRead(buf)
			if err != nil || m == 0 {
				break
			}
			batch = bc.frameInto(batch, t.sealInto(s, buf[:m]), rng)
		}
		flush()
	}
}

// pumpUDP is the segmentation-offload path.
//
// One blocking read, then a non-blocking drain of whatever else the device already has
// queued, then one send for the whole run. When the link is busy the drain fills a batch
// and the syscall cost is divided across it; when the link is quiet the first drain
// attempt returns nothing and the packet goes out immediately, so batching never adds
// latency to a lone packet.
func pumpUDP(bc *udpCarrier, t *Tunnel, tun *os.File) {
	buf := make([]byte, maxPktSize)
	s := newSealer()
	errs := 0

	tr := newTunReader(tun)
	batch := newTxBatch(bc.gso.Load())
	pace := bc.pacer
	fe := t.fec.newEncoder(bc, pace)
	flush := func() {
		// Shape before the syscall, on the byte count that actually goes on the wire.
		pace.wait(batch.n)
		if err := bc.sendBatch(batch); err != nil {
			log.Printf("carrier send failed: %v", err)
		}
		// Segmented sends may have just been switched off; stop building runs for them.
		batch.gso = bc.gso.Load()
		// Parity of any group the batch completed goes out right behind it.
		fe.drain()
	}
	for {
		n, err := tr.read(buf)
		if err != nil {
			errs++
			if errs >= maxReadErrors {
				log.Fatalf("TUN read failing persistently: %v", err)
			}
			log.Printf("TUN read error (%d/%d): %v", errs, maxReadErrors, err)
			time.Sleep(readErrBackoff)
			continue
		}
		errs = 0
		if n == 0 {
			continue
		}
		pkt := t.sealInto(s, buf[:n])
		if !batch.wants(pkt) {
			flush()
		}
		full := batch.add(pkt)
		// After the packet is in the batch, so a group it completes can only be sent once
		// the packet itself has been.
		fe.add(s.lastSeq, buf[:n])
		if full {
			flush()
			continue
		}
		// Drain whatever else is already waiting, but never wait for it.
		for {
			m, err := tr.tryRead(buf)
			if err != nil || m == 0 {
				break
			}
			pkt = t.sealInto(s, buf[:m])
			if !batch.wants(pkt) {
				flush()
			}
			full := batch.add(pkt)
			fe.add(s.lastSeq, buf[:m])
			if full {
				break
			}
		}
		flush()
	}
}
