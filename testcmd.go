// "aestun test": measure every way of tunnelling between two servers, on chosen addresses,
// before building anything. The outside server answers ("aestun test server"), the inside one
// drives ("aestun test TOKEN"). No SSH: everything both ends must agree on is in the token, and
// every measurement runs inside the tunnel being measured.
//
// It stays away from a tunnel already in service: its own interfaces (aet*, aek*), its own
// subnets (10.213.x, 10.214.0), its own ports and keys, no systemd units and no sysctls, and
// everything it adds is removed when it exits.
package main

import (
	"bufio"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	testSpeedPort  = 47900
	testRuleTag    = "aestun-test"
	testMark       = 0x7e57
	testTable      = "30077"
	testKernelSrv  = "aek0"
	testKernelCli  = "aek1"
	testKernelIPA  = "10.214.0.1"
	testKernelIPB  = "10.214.0.2"
	testMaxAddrs   = 4
	testTokenLead  = "aet1."
	testDefaultSet = "udp,dtls,ws,kernel"
)

type testMethod struct {
	name, transport, obfs string
	port                  int
	note                  string
}

var testMethods = []testMethod{
	{"udp", "udp", "quic2", 47801, "UDP, QUIC v2 disguise (default tunnel)"},
	{"quic", "udp", "quic", 47802, "UDP, QUIC v1 disguise"},
	{"dtls", "udp", "dtls", 47803, "UDP, DTLS disguise"},
	{"plain", "udp", "none", 47804, "UDP, no disguise"},
	{"ws", "ws", "none", 2053, "WebSocket over TLS"},
	{"kernel", "kernel", "", 2096, "in-kernel AmneziaWG (UDP)"},
	{"tcp", "tcp", "quic2", 2083, "TCP, TLS look only - easy to probe"},
	{"icmp", "icmp", "none", 0, "ICMP ping - easy to notice by volume"},
}

func methodByName(n string) (testMethod, bool) {
	for _, m := range testMethods {
		if m.name == n {
			return m, true
		}
	}
	return testMethod{}, false
}

// testInstance is one listener on the outside server.
type testInstance struct {
	M    string `json:"m"`
	Port int    `json:"p,omitempty"`
	To   string `json:"t"`           // the outside server's address, as the inside one dials it
	From string `json:"f,omitempty"` // ICMP only: the inside address this listener answers
	Slot int    `json:"s"`           // picks the interface name and the subnet inside the tunnel

	local string // address to bind; differs from To behind 1:1 NAT
}

type testToken struct {
	Key    string         `json:"k"`
	Cipher string         `json:"c"`
	SNI    string         `json:"n"`
	List   []testInstance `json:"i"`
}

func (t testToken) String() string {
	b, _ := json.Marshal(t)
	return testTokenLead + base64.RawURLEncoding.EncodeToString(b)
}

func parseTestToken(s string) (testToken, error) {
	var t testToken
	s = strings.Trim(strings.TrimSpace(s), "'\"")
	if !strings.HasPrefix(s, testTokenLead) {
		return t, errors.New("a test token starts with " + testTokenLead + " (it is printed by \"aestun test server\")")
	}
	b, err := base64.RawURLEncoding.DecodeString(s[len(testTokenLead):])
	if err == nil {
		err = json.Unmarshal(b, &t)
	}
	if err != nil {
		return t, errors.New("the token is damaged - copy the whole line again")
	}
	k, err := base64.StdEncoding.DecodeString(t.Key)
	if err != nil || len(k) != 32 || len(t.List) == 0 {
		return t, errors.New("the token is incomplete - copy the whole line again")
	}
	if t.Cipher != cipherAESGCM && t.Cipher != cipherChaCha {
		return t, errors.New("the token names an unknown cipher - update aestun on both servers")
	}
	for _, in := range t.List {
		if _, ok := methodByName(in.M); !ok || net.ParseIP(in.To).To4() == nil ||
			(in.From != "" && net.ParseIP(in.From).To4() == nil) ||
			in.Slot < 0 || in.Slot > 250 || in.Port < 0 || in.Port > 65535 {
			return t, errors.New("the token holds an entry this version does not understand - update aestun on both servers")
		}
	}
	return t, nil
}

// derive gives each listener its own secret, so one can never answer for another.
func (t testToken) derive(in testInstance, label string) []byte {
	k, _ := base64.StdEncoding.DecodeString(t.Key)
	h := hmac.New(sha256.New, k)
	fmt.Fprintf(h, "aestun-test|%s|%s|%s|%s", label, in.M, in.To, in.From)
	return h.Sum(nil)
}

func slotIP(slot, host int) string { return fmt.Sprintf("10.213.%d.%d", slot, host) }

// config is the tunnel config of one end of one listener, matching what the installer would
// write for that method, so that what is measured is what will be built.
func (t testToken) config(in testInstance, server bool, from, stats string) map[string]any {
	m, _ := methodByName(in.M)
	port := strconv.Itoa(in.Port)
	c := map[string]any{
		"key": base64.StdEncoding.EncodeToString(t.derive(in, "psk")), "cipher": t.Cipher,
		"transport": m.transport, "obfs": m.obfs, "sni": t.SNI, "tun_name": "aet" + strconv.Itoa(in.Slot),
		"mtu": 1300, "stats_path": stats, "dpi_log": map[string]any{"enabled": false},
	}
	if server {
		c["role"], c["listen"] = "b", net.JoinHostPort(in.local, port)
		c["local_ip"], c["peer_ip"] = slotIP(in.Slot, 2)+"/30", slotIP(in.Slot, 1)
	} else {
		c["role"], c["listen"], c["peer"] = "a", net.JoinHostPort(from, "0"), net.JoinHostPort(in.To, port)
		c["local_ip"], c["peer_ip"] = slotIP(in.Slot, 1)+"/30", slotIP(in.Slot, 2)
	}
	switch m.transport {
	case "ws":
		ws := map[string]any{"sni": t.SNI}
		if !server {
			ws["url"], ws["insecure"] = "wss://"+net.JoinHostPort(in.To, port), true
		}
		c["ws"] = ws
	case "icmp":
		c["mtu"], c["txqueuelen"], c["pad_max"], c["keepalive"] = 1200, 2000, 96, 40
		c["rcvbuf"], c["sndbuf"] = 4<<20, 4<<20
		c["rate_mbps"], c["rate_jitter_pct"] = 25, 25
		c["icmp"] = map[string]any{"id_pool": 8, "id_rotate_sec": 90, "mimic_ping": true, "batch": 32,
			"kernel_filter": true, "suppress_replies": true}
		c["listen"] = net.JoinHostPort(from, "0")
		c["peer"] = in.To
		if server {
			c["listen"], c["peer"] = net.JoinHostPort(in.local, "0"), in.From
		}
	}
	return c
}

// ---------------------------------------------------------------- environment

type testEnv struct {
	dir    string
	procs  []*testProc
	undo   []func()
	mu     sync.Mutex // procs and closed: a signal may close the environment at any moment
	closed bool
	once   sync.Once
	lock   *os.File
}

type testProc struct {
	cmd  *exec.Cmd
	log  string
	done chan struct{}
}

func newTestEnv(side string) (*testEnv, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("run it as root")
	}
	// Pdeathsig follows the thread that started the child: keep them all on this one.
	runtime.LockOSThread()
	os.MkdirAll("/run/aestun", 0o755)
	lock, err := os.OpenFile("/run/aestun/test-"+side+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("another test of this kind is already running on this server")
	}
	dir, err := os.MkdirTemp("", "aestun-test-")
	if err != nil {
		return nil, err
	}
	e := &testEnv{dir: dir, lock: lock}
	removeKernelEnd(side == "server") // the lock is ours, so whatever is there is a leftover
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		<-sig
		e.close()
		os.Exit(130)
	}()
	return e, nil
}

// cleanup registers f to run when the environment closes; if it is closing already, f runs now.
func (e *testEnv) cleanup(f func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		f()
		return
	}
	e.undo = append(e.undo, f)
}

// removeKernelEnd deletes one end of the kernel method, and the routing that went with the
// inside end. Also run at start-up: an interface left by a killed run still holds its port.
func removeKernelEnd(server bool) {
	if server {
		exec.Command("ip", "link", "del", testKernelSrv).Run()
		return
	}
	exec.Command("ip", "link", "del", testKernelCli).Run()
	for i := 0; i < 8; i++ {
		if exec.Command("ip", "rule", "del", "fwmark", strconv.Itoa(testMark), "lookup", testTable).Run() != nil {
			break
		}
	}
	exec.Command("ip", "route", "flush", "table", testTable).Run()
}

func (e *testEnv) close() {
	e.once.Do(func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.closed = true
		for _, p := range e.procs {
			p.stop()
		}
		for i := len(e.undo) - 1; i >= 0; i-- {
			e.undo[i]()
		}
		os.RemoveAll(e.dir)
		e.lock.Close()
	})
}

// start runs one tunnel end as a child of this process.
func (e *testEnv) start(name string, cfg map[string]any) (*testProc, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(cfg)
	path := filepath.Join(e.dir, name+".json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return nil, err
	}
	p := &testProc{log: filepath.Join(e.dir, name+".log"), done: make(chan struct{})}
	out, err := os.Create(p.log)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		out.Close()
		return nil, errors.New("the test is shutting down")
	}
	p.cmd = exec.Command(self, "-config", path)
	p.cmd.Stdout, p.cmd.Stderr = out, out
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM, Setpgid: true}
	if err := p.cmd.Start(); err != nil {
		out.Close()
		return nil, err
	}
	go func() {
		p.cmd.Wait()
		out.Close()
		close(p.done)
	}()
	e.procs = append(e.procs, p)
	return p, nil
}

func (p *testProc) stop() {
	p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		p.cmd.Process.Kill()
		<-p.done
	}
}

func (p *testProc) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

var logStamp = regexp.MustCompile(`^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d (\[aestun\] )?`)

// why picks the line of a child's log that best explains a failure.
func (p *testProc) why() string {
	b, _ := os.ReadFile(p.log)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	bad := regexp.MustCompile(`(?i)fail|error|refused|denied|in use|timeout|invalid|cannot|unreachable|reset`)
	for i := len(lines) - 1; i >= 0; i-- {
		if bad.MatchString(lines[i]) {
			return logStamp.ReplaceAllString(lines[i], "")
		}
	}
	return ""
}

func run(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// purgeRules removes every rule an earlier run added: a killed one leaves them behind, and this
// run may not use the same ports.
func purgeRules() {
	out, err := run("iptables", "-w", "-S", "INPUT")
	if err != nil {
		return
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) > 2 && f[0] == "-A" && slices.Contains(f, testRuleTag) {
			f[0] = "-D"
			run("iptables", append([]string{"-w"}, f...)...)
		}
	}
}

// allow opens the host firewall for the test and closes it again when the environment closes.
func (e *testEnv) allow(match ...string) {
	if _, err := exec.LookPath("iptables"); err != nil {
		return
	}
	spec := append(append([]string{}, match...), "-m", "comment", "--comment", testRuleTag, "-j", "ACCEPT")
	del := func() { run("iptables", append([]string{"-w", "-D", "INPUT"}, spec...)...) }
	if _, err := run("iptables", append([]string{"-w", "-I", "INPUT"}, spec...)...); err == nil {
		e.cleanup(del)
	}
}

func portFree(network, addr string) error {
	if network == "udp" {
		c, err := net.ListenPacket("udp4", addr)
		if err != nil {
			return err
		}
		return c.Close()
	}
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		return err
	}
	return l.Close()
}

// localIPv4 lists the addresses a tunnel could live on: global ones on real interfaces.
func localIPv4() []string {
	var out []string
	ifs, _ := net.Interfaces()
	skip := regexp.MustCompile(`^(lo|tun|tap|aet|aek|ae-|awg|wg|docker|br-|veth|virbr|tailscale|zt)`)
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || skip.MatchString(i.Name) {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
				out = append(out, n.IP.String())
			}
		}
	}
	return out
}

// ---------------------------------------------------------------- kernel method

// kernelReady makes sure the AmneziaWG module and its tool exist, building them if not.
func kernelReady() (string, error) {
	tool := "/usr/local/bin/aewg"
	if v := os.Getenv("KT_WG"); v != "" {
		tool = v
	}
	have := func() bool {
		if _, err := os.Stat(tool); err != nil {
			return false
		}
		out, _ := run("modinfo", "-F", "version", "amneziawg")
		if !strings.HasPrefix(out, "3.") {
			return false
		}
		_, err := run("modprobe", "amneziawg")
		return err == nil
	}
	if have() {
		return tool, nil
	}
	self, _ := os.Executable()
	for _, s := range []string{"/opt/aestun/kernel.sh", filepath.Join(filepath.Dir(self), "kernel.sh")} {
		if _, err := os.Stat(s); err != nil {
			continue
		}
		fmt.Println("  The kernel method needs its module; building it now (a few minutes, once)...")
		c := exec.Command("bash", s, "prepare")
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		if err := c.Run(); err == nil && have() {
			return tool, nil
		}
		return "", errors.New("the kernel module could not be built (see above)")
	}
	return "", errors.New("kernel.sh not found - install the whole project first")
}

// wgKeys derives a key pair from the token, so both ends know both halves.
func wgKeys(seed []byte) (priv, pub string, err error) {
	k, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(seed), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// wgConfig is kernel.sh's write_config with the random values taken from the token.
func (t testToken) wgConfig(in testInstance, server bool) (string, error) {
	in.To, in.From = "", "" // one kernel listener serves every address
	aPriv, aPub, err := wgKeys(t.derive(in, "wg-a"))
	if err != nil {
		return "", err
	}
	bPriv, bPub, err := wgKeys(t.derive(in, "wg-b"))
	if err != nil {
		return "", err
	}
	r := t.derive(in, "wg-params")
	n := func(i int, lo, hi uint32) uint32 { return lo + binary.BigEndian.Uint32(r[i*4:])%(hi-lo+1) }
	s1, s2 := n(0, 32, 110), n(1, 32, 110)
	if s1+148 == s2+92 {
		s2 ^= 1
	}
	var b strings.Builder
	priv, peer, allowed := aPriv, bPub, testKernelIPB
	if server {
		priv, peer, allowed = bPriv, aPub, testKernelIPA
	}
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\n", priv)
	if server {
		fmt.Fprintf(&b, "ListenPort = %d\n", in.Port)
	}
	fmt.Fprintf(&b, "Jc = 4\nJmin = 64\nJmax = 256\nS1 = %d\nS2 = %d\nS3 = %d\nS4 = %d\n", s1, s2, n(2, 16, 48), n(3, 16, 24))
	fmt.Fprintf(&b, "H1 = %d\nH2 = %d\nH3 = %d\nH4 = %d\n",
		n(4, 5, 500000000), n(5, 500000001, 1000000000), n(6, 1000000001, 1500000000), n(7, 1500000001, 2147483000))
	fmt.Fprintf(&b, "HeaderProtectionKey = %s\nContentPaddingAddition = 0-48\nRandomTrailers = on\n",
		base64.StdEncoding.EncodeToString(t.derive(in, "wg-hpk")))
	fmt.Fprintf(&b, "[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s/32\n",
		peer, base64.StdEncoding.EncodeToString(t.derive(in, "wg-psk")), allowed)
	return b.String(), nil
}

// kernelUp brings one end of the kernel method up and returns how to remove it.
func (e *testEnv) kernelUp(tool string, t testToken, in testInstance, server bool, from string) (func(), error) {
	name, addr := testKernelCli, testKernelIPA
	conf, err := t.wgConfig(in, server)
	if err != nil {
		return nil, err
	}
	if server {
		name, addr = testKernelSrv, testKernelIPB
	} else {
		conf += fmt.Sprintf("Endpoint = %s:%d\nPersistentKeepalive = 25\n", in.To, in.Port)
	}
	down := func() { removeKernelEnd(server) }
	down()
	// Registered before anything is created, so an interrupt at any step still removes it.
	e.cleanup(down)
	path := filepath.Join(e.dir, name+".conf")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		return nil, err
	}
	steps := [][]string{{"ip", "link", "add", name, "type", "amneziawg"}, {tool, "setconf", name, path}}
	if !server {
		// The socket is the kernel's, so the source address is chosen by routing its marked
		// packets rather than by binding.
		out, err := run("ip", "-4", "route", "get", in.To, "from", from)
		if err != nil {
			return nil, err
		}
		dev := regexp.MustCompile(` dev (\S+)`).FindStringSubmatch(out)
		if dev == nil {
			return nil, fmt.Errorf("no route from %s to %s", from, in.To)
		}
		route := []string{"ip", "route", "replace", "default"}
		if via := regexp.MustCompile(` via (\S+)`).FindStringSubmatch(out); via != nil {
			route = append(route, "via", via[1])
		}
		route = append(route, "dev", dev[1], "src", from, "table", testTable)
		steps = append(steps, route,
			[]string{"ip", "rule", "add", "fwmark", strconv.Itoa(testMark), "lookup", testTable},
			[]string{tool, "set", name, "fwmark", strconv.Itoa(testMark)})
	}
	steps = append(steps, []string{"ip", "addr", "add", addr + "/30", "dev", name},
		[]string{"ip", "link", "set", name, "mtu", "1300", "txqueuelen", "1000", "up"})
	for _, s := range steps {
		if _, err := run(s[0], s[1:]...); err != nil {
			down()
			return nil, err
		}
	}
	return down, nil
}

// ---------------------------------------------------------------- measuring service

// serveMeasure answers latency probes and speed requests on an address inside one tunnel.
func serveMeasure(ip string) (io.Closer, error) {
	addr := net.JoinHostPort(ip, strconv.Itoa(testSpeedPort))
	var l net.Listener
	var err error
	for i := 0; i < 100; i++ { // the child creates the interface a moment after it starts
		if l, err = net.Listen("tcp4", addr); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}
	u, err := net.ListenPacket("udp4", addr)
	if err != nil {
		l.Close()
		return nil, err
	}
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			u.WriteTo(b[:n], from)
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serveSpeed(c)
		}
	}()
	return closers{l, u}, nil
}

type closers []io.Closer

func (c closers) Close() error {
	for _, x := range c {
		x.Close()
	}
	return nil
}

type speedSample struct {
	Bytes int64   `json:"b"`
	Per   []int64 `json:"p"` // bytes in each whole second since the first one arrived
}

func (s *speedSample) add(n int, since time.Duration) {
	s.Bytes += int64(n)
	i := int(since / time.Second)
	for len(s.Per) <= i && len(s.Per) < 120 {
		s.Per = append(s.Per, 0)
	}
	if i < len(s.Per) {
		s.Per[i] += int64(n)
	}
}

// receive counts what arrives until the sender finishes or the time runs out.
func receive(r io.Reader) speedSample {
	var s speedSample
	var start time.Time
	b := make([]byte, 64<<10)
	for {
		n, err := r.Read(b)
		if n > 0 {
			if start.IsZero() {
				start = time.Now()
			}
			s.add(n, time.Since(start))
		}
		if err != nil {
			return s
		}
	}
}

func sendFor(c net.Conn, d time.Duration) {
	b := make([]byte, 32<<10)
	rand.Read(b)
	end := time.Now().Add(d)
	c.SetWriteDeadline(end)
	for time.Now().Before(end) {
		if _, err := c.Write(b); err != nil {
			return
		}
	}
}

func serveSpeed(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(90 * time.Second))
	// A short send queue keeps the queue in the tunnel, where the ping under load can see it.
	setNotSentLowat(c)
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil {
		return
	}
	var verb string
	var secs int
	if _, err := fmt.Sscanf(line, "%s %d", &verb, &secs); err != nil || secs < 1 || secs > 60 {
		return
	}
	switch verb {
	case "DOWN":
		sendFor(c, time.Duration(secs)*time.Second)
	case "UP":
		c.SetReadDeadline(time.Now().Add(time.Duration(secs+12) * time.Second))
		s := receive(r)
		c.SetWriteDeadline(time.Now().Add(20 * time.Second))
		json.NewEncoder(c).Encode(s)
	}
}

func setNotSentLowat(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		if raw, err := tc.SyscallConn(); err == nil {
			raw.Control(func(fd uintptr) {
				unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, 128<<10)
			})
		}
	}
}

// speed runs one direction for secs seconds through the tunnel.
func speed(ip, verb string, secs int) (speedSample, error) {
	var s speedSample
	c, err := net.DialTimeout("tcp4", net.JoinHostPort(ip, strconv.Itoa(testSpeedPort)), 10*time.Second)
	if err != nil {
		return s, err
	}
	defer c.Close()
	setNotSentLowat(c)
	c.SetDeadline(time.Now().Add(time.Duration(secs+25) * time.Second))
	if _, err := fmt.Fprintf(c, "%s %d\n", verb, secs); err != nil {
		return s, err
	}
	if verb == "DOWN" {
		c.SetReadDeadline(time.Now().Add(time.Duration(secs+6) * time.Second))
		s = receive(c)
	} else {
		sendFor(c, time.Duration(secs)*time.Second)
		c.(*net.TCPConn).CloseWrite()
		c.SetReadDeadline(time.Now().Add(25 * time.Second))
		if err := json.NewDecoder(c).Decode(&s); err != nil {
			return s, errors.New("the upload stalled: no result came back")
		}
	}
	if s.Bytes == 0 {
		return s, errors.New("no data got through")
	}
	return s, nil
}

// rate is the speed over the seconds after the first (TCP is still starting then), counting
// silent seconds as silent. slowed reports a link that fell to under half its early speed.
func rate(s speedSample, secs int) (mbit float64, slowed bool) {
	per := make([]int64, secs)
	copy(per, s.Per)
	if secs > 2 {
		per = per[1:]
	}
	avg := func(v []int64) float64 {
		var sum int64
		for _, x := range v {
			sum += x
		}
		return float64(sum) * 8 / 1e6 / float64(len(v))
	}
	if n := len(per) / 3; n >= 2 {
		slowed = avg(per[len(per)-n:]) < 0.5*avg(per[:n])
	}
	return avg(per), slowed
}

type latency struct {
	sent, got     int
	min, avg, max float64 // milliseconds
}

func (l latency) loss() float64 {
	if l.sent == 0 {
		return 100
	}
	return 100 * float64(l.sent-l.got) / float64(l.sent)
}

// probeLatency sends count small datagrams through the tunnel, or keeps sending until stop.
func probeLatency(ip string, count int, gap time.Duration, stop <-chan struct{}) latency {
	var l latency
	c, err := net.Dial("udp4", net.JoinHostPort(ip, strconv.Itoa(testSpeedPort)))
	if err != nil {
		return l
	}
	defer c.Close()
	var mu sync.Mutex
	var sum float64
	sentAt := map[uint32]time.Time{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		b := make([]byte, 64)
		for {
			n, err := c.Read(b)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					return
				}
				if errors.Is(err, net.ErrClosed) {
					return
				}
				time.Sleep(20 * time.Millisecond) // an ICMP error from a tunnel not up yet
				continue
			}
			if n < 4 {
				continue
			}
			id := binary.BigEndian.Uint32(b)
			mu.Lock()
			if at, ok := sentAt[id]; ok {
				delete(sentAt, id)
				ms := float64(time.Since(at).Microseconds()) / 1000
				sum += ms
				if l.got == 0 || ms < l.min {
					l.min = ms
				}
				if ms > l.max {
					l.max = ms
				}
				l.got++
			}
			mu.Unlock()
		}
	}()
	b := make([]byte, 64)
send:
	for i := 0; count == 0 || i < count; i++ {
		binary.BigEndian.PutUint32(b, uint32(i))
		mu.Lock()
		sentAt[uint32(i)] = time.Now()
		l.sent++
		mu.Unlock()
		c.Write(b)
		select {
		case <-stop:
			break send
		case <-time.After(gap):
		}
	}
	c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	<-done
	if l.got > 0 {
		l.avg = sum / float64(l.got)
	}
	return l
}

// waitUp probes until the far end answers through the tunnel.
func waitUp(ip string, p *testProc, within time.Duration) bool {
	end := time.Now().Add(within)
	for time.Now().Before(end) {
		if probeLatency(ip, 3, 100*time.Millisecond, nil).got > 0 {
			return true
		}
		if p != nil && p.exited() {
			return false
		}
	}
	return false
}

// ---------------------------------------------------------------- command line

var testIn = bufio.NewReader(os.Stdin)

func isTTY() bool {
	_, err := unix.IoctlGetTermios(int(os.Stdin.Fd()), unix.TCGETS)
	return err == nil
}

func askLine(q, def string) string {
	if !isTTY() {
		return def
	}
	fmt.Printf("%s [%s]: ", q, def)
	s, _ := testIn.ReadString('\n')
	if s = strings.TrimSpace(s); s == "" {
		return def
	}
	return s
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
}

// chooseFrom asks which of several addresses to use; Enter takes them all.
func chooseFrom(title string, all []string, preset string) ([]string, error) {
	if preset == "" {
		if len(all) > 1 && isTTY() {
			fmt.Println(title)
			for i, a := range all {
				fmt.Printf("  %d) %s\n", i+1, a)
			}
			preset = askLine("Numbers or addresses, several allowed", "all")
		} else {
			preset = "all"
		}
	}
	if preset == "all" {
		return all, nil
	}
	var out []string
	seen := map[string]bool{}
	for _, f := range splitList(preset) {
		if n, err := strconv.Atoi(f); err == nil && n >= 1 && n <= len(all) {
			f = all[n-1]
		}
		ok := false
		for _, a := range all {
			ok = ok || a == f
		}
		if !ok {
			return nil, fmt.Errorf("%q is not one of: %s", f, strings.Join(all, " "))
		}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("nothing chosen")
	}
	return out, nil
}

// parseMethods reads "udp,ws:2087,kernel" into methods with their ports.
func parseMethods(s string) ([]testMethod, error) {
	if s == "all" {
		s = "udp,quic,dtls,plain,ws,kernel,tcp,icmp"
	}
	var out []testMethod
	seen := map[string]bool{}
	for _, f := range splitList(s) {
		name, port, has := strings.Cut(f, ":")
		m, ok := methodByName(name)
		if !ok {
			return nil, fmt.Errorf("unknown method %q (udp quic dtls plain ws kernel tcp icmp, or all)", name)
		}
		if has {
			p, err := strconv.Atoi(port)
			if err != nil || p < 1 || p > 65535 || p == testSpeedPort || m.transport == "icmp" {
				return nil, fmt.Errorf("bad port in %q", f)
			}
			m.port = p
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no method chosen")
	}
	return out, nil
}

const testUsage = `aestun test - measure the tunnel methods between two servers before building one

  aestun test server            on the OUTSIDE server; prints a token and waits
    --ips A,B                   addresses to test (default: all of this server's; behind NAT: PUBLIC=LOCAL)
    --peers C,D                 the Iran server's address(es); needed only for icmp
    --methods udp,dtls,ws,kernel  also: quic plain tcp icmp, or all; NAME:PORT sets a port
    --sni NAME   --cipher C   --minutes 60

  aestun test 'aet1....'        on the IRAN server
    --from C,D   --to A,B       which addresses (default: asked, Enter = all)
    --methods LIST              a subset of what the server offers
    --seconds 8                 length of each download and each upload (3-60)
`

func runTest(args []string) int {
	err := func() error {
		if len(args) == 0 {
			if !isTTY() {
				fmt.Print(testUsage)
				return nil
			}
			fmt.Println("Test between two servers, before building a tunnel.\n  1) this is the OUTSIDE server: start answering\n  2) this is the IRAN server: run the test (needs the token from 1)")
			switch askLine("Choose", "") {
			case "1":
				return testServer(nil)
			case "2":
				return testClient([]string{askLine("Paste the token", "")})
			}
			return nil
		}
		switch args[0] {
		case "server":
			return testServer(args[1:])
		case "-h", "--help", "help":
			fmt.Print(testUsage)
			return nil
		}
		return testClient(args)
	}()
	if err != nil {
		fmt.Fprintln(os.Stderr, "[X]", err)
		return 1
	}
	return 0
}

func testFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.Usage = func() { fmt.Print(testUsage) }
	return fs
}

func testServer(args []string) error {
	fs := testFlags("test server")
	ipsF := fs.String("ips", "", "")
	peersF := fs.String("peers", "", "")
	methodsF := fs.String("methods", "", "")
	sni := fs.String("sni", "www.cloudflare.com", "")
	cipher := fs.String("cipher", recommendedCipher(), "")
	minutes := fs.Int("minutes", 60, "")
	if err := fs.Parse(args); err != nil {
		return nil
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected %q", fs.Arg(0))
	}
	if *cipher != cipherAESGCM && *cipher != cipherChaCha {
		return errors.New("--cipher is aes-gcm or chacha20-poly1305")
	}
	if !regexp.MustCompile(`^[A-Za-z0-9.-]{1,100}$`).MatchString(*sni) {
		return errors.New("bad --sni")
	}

	local := localIPv4()
	type addr struct{ pub, local string }
	var addrs []addr
	list := *ipsF
	if list == "" {
		if len(local) == 0 {
			return errors.New("no IPv4 address found; give it with --ips")
		}
		fmt.Println("Addresses on this server:", strings.Join(local, "  "))
		list = askLine("Which to test (comma separated; behind NAT write PUBLIC=LOCAL)", strings.Join(local, ","))
	}
	for _, f := range splitList(list) {
		pub, loc, nat := strings.Cut(f, "=")
		if !nat {
			loc = pub
		}
		if net.ParseIP(pub).To4() == nil || net.ParseIP(loc).To4() == nil {
			return fmt.Errorf("%q is not an IPv4 address", f)
		}
		mine := false
		for _, a := range local {
			mine = mine || a == loc
		}
		if !mine {
			return fmt.Errorf("%s is not an address of this server (behind NAT write PUBLIC=LOCAL)", loc)
		}
		if net.ParseIP(pub).IsPrivate() && *ipsF == "" {
			fmt.Printf("  note: %s is a private address; Iran must reach it by the public one (write PUBLIC=%s)\n", pub, loc)
		}
		addrs = append(addrs, addr{pub, loc})
	}
	peersIn := *peersF
	if peersIn == "" && isTTY() {
		peersIn = askLine("Iran server address(es) (only needed to test icmp; Enter to skip)", "-")
	}
	var peers []string
	for _, p := range splitList(peersIn) {
		if p == "-" {
			continue
		}
		if net.ParseIP(p).To4() == nil {
			return fmt.Errorf("%q is not an IPv4 address", p)
		}
		peers = append(peers, p)
	}
	ms := *methodsF
	if ms == "" {
		ms = askLine("Methods (udp quic dtls plain ws kernel tcp icmp, or all; NAME:PORT sets a port)", testDefaultSet)
	}
	methods, err := parseMethods(ms)
	if err != nil {
		return err
	}
	if len(addrs) == 0 || len(addrs) > testMaxAddrs || len(peers) > testMaxAddrs {
		return fmt.Errorf("give 1 to %d addresses on each side", testMaxAddrs)
	}

	env, err := newTestEnv("server")
	if err != nil {
		return err
	}
	defer env.close()
	purgeRules()
	env.allow("-i", "aet+")
	env.allow("-i", testKernelSrv)

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	tok := testToken{Key: base64.StdEncoding.EncodeToString(key), Cipher: *cipher, SNI: *sni}
	skipped := func(what string, why any) { fmt.Printf("  [!] %-28s skipped: %v\n", what, why) }
	slot := 0
	for _, m := range methods {
		switch {
		case m.transport == "kernel":
			tool, err := kernelReady()
			if err != nil {
				skipped(m.name, err)
				continue
			}
			in := testInstance{M: m.name, Port: m.port}
			if err := portFree("udp", fmt.Sprintf(":%d", m.port)); err != nil {
				skipped(m.name, fmt.Sprintf("udp port %d is busy (use kernel:PORT)", m.port))
				continue
			}
			env.allow("-p", "udp", "--dport", strconv.Itoa(m.port))
			if _, err := env.kernelUp(tool, tok, in, true, ""); err != nil {
				skipped(m.name, err)
				continue
			}
			if _, err := serveMeasure(testKernelIPB); err != nil {
				skipped(m.name, err)
				continue
			}
			for _, a := range addrs {
				in.To = a.pub
				tok.List = append(tok.List, in)
			}
			fmt.Printf("  [OK] %-28s ready (udp %d)\n", m.name, m.port)
		default:
			froms := []string{""}
			if m.transport == "icmp" {
				if froms = peers; len(peers) == 0 {
					skipped(m.name, "it needs the Iran address (--peers)")
					continue
				}
			}
			for _, a := range addrs {
				for _, from := range froms {
					what := m.name + " " + a.pub
					in := testInstance{M: m.name, Port: m.port, To: a.pub, From: from, Slot: slot, local: a.local}
					slot++
					network := "udp"
					if m.transport == "ws" || m.transport == "tcp" {
						network = "tcp"
					}
					if m.transport == "icmp" {
						env.allow("-p", "icmp", "-s", from)
					} else {
						if err := portFree(network, net.JoinHostPort(a.local, strconv.Itoa(m.port))); err != nil {
							skipped(what, fmt.Sprintf("%s port %d is busy (use %s:PORT)", network, m.port, m.name))
							continue
						}
						env.allow("-p", network, "--dport", strconv.Itoa(m.port))
					}
					p, err := env.start(fmt.Sprintf("s%d", in.Slot), tok.config(in, true, "", filepath.Join(env.dir, fmt.Sprintf("s%d.stats", in.Slot))))
					if err != nil {
						skipped(what, err)
						continue
					}
					_, err = serveMeasure(slotIP(in.Slot, 2))
					time.Sleep(300 * time.Millisecond) // a child that cannot listen dies right after its interface appears
					if err != nil || p.exited() {
						skipped(what, p.why())
						p.stop()
						continue
					}
					tok.List = append(tok.List, in)
					if m.transport == "icmp" {
						fmt.Printf("  [OK] %-28s ready (ping from %s)\n", what, from)
					} else {
						fmt.Printf("  [OK] %-28s ready (%s %d)\n", what, network, m.port)
					}
				}
			}
		}
	}
	if len(tok.List) == 0 {
		return errors.New("nothing could be started")
	}
	fmt.Printf("\nOpen those ports in the provider's firewall panel, then run this on the IRAN server:\n\n  aestun test '%s'\n\n", tok)
	fmt.Printf("Keep this window open. Ctrl-C ends the test (it also ends by itself after %d minutes).\n", *minutes)
	time.Sleep(time.Duration(*minutes) * time.Minute)
	return nil
}

type testRow struct {
	from, to string
	method   testMethod
	port     int
	ok       bool
	why      string
	ping     latency
	loaded   latency
	down, up float64
	downSlow bool
	upSlow   bool
	upErr    string
	downErr  string
}

func pingDirect(from, to string) string {
	out, _ := exec.Command("ping", "-n", "-q", "-c", "10", "-i", "0.2", "-W", "2", "-I", from, to).CombinedOutput()
	loss := regexp.MustCompile(`([\d.]+)% packet loss`).FindSubmatch(out)
	if loss == nil {
		return "could not run ping"
	}
	rtt := regexp.MustCompile(`= ([\d.]+)/([\d.]+)/([\d.]+)`).FindSubmatch(out)
	if rtt == nil {
		return "no reply (ICMP blocked, or the address is unreachable)"
	}
	return fmt.Sprintf("%s ms (min %s, max %s), loss %s%%", rtt[2], rtt[1], rtt[3], loss[1])
}

func testClient(args []string) error {
	// The token may come before or after the flags.
	var raw string
	var rest []string
	for _, a := range args {
		if strings.HasPrefix(strings.Trim(a, "'\""), testTokenLead) {
			raw = a
		} else {
			rest = append(rest, a)
		}
	}
	if raw == "" {
		return errors.New("give the token printed by \"aestun test server\" (see aestun test --help)")
	}
	fs := testFlags("test")
	fromF := fs.String("from", "", "")
	toF := fs.String("to", "", "")
	methodsF := fs.String("methods", "", "")
	secs := fs.Int("seconds", 0, "")
	if err := fs.Parse(rest); err != nil {
		return nil
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected %q", fs.Arg(0))
	}
	tok, err := parseTestToken(raw)
	if err != nil {
		return err
	}
	var tos, names []string
	seen := map[string]bool{}
	for _, in := range tok.List {
		if !seen["t"+in.To] {
			seen["t"+in.To] = true
			tos = append(tos, in.To)
		}
		if !seen["m"+in.M] {
			seen["m"+in.M] = true
			names = append(names, in.M)
		}
	}
	local := localIPv4()
	if len(local) == 0 {
		return errors.New("no IPv4 address found on this server")
	}
	froms, err := chooseFrom("Which address of THIS server to test from?", local, *fromF)
	if err != nil {
		return err
	}
	if tos, err = chooseFrom("Which address of the OUTSIDE server to test to?", tos, *toF); err != nil {
		return err
	}
	ms := *methodsF
	if ms == "" {
		ms = askLine("Methods to test (offered: "+strings.Join(names, " ")+")", strings.Join(names, ","))
	}
	want, err := chooseFrom("", names, strings.Join(splitList(ms), ","))
	if err != nil {
		return err
	}
	if *secs == 0 {
		*secs, _ = strconv.Atoi(askLine("Seconds for each download and upload", "8"))
	}
	if *secs < 3 || *secs > 60 {
		return errors.New("--seconds is 3 to 60")
	}
	if tok.Cipher == cipherAESGCM && !hasAESAccel() {
		fmt.Println("[!] This CPU has no AES hardware, so speeds here are CPU-bound. Restart the server side with --cipher chacha20-poly1305.")
	}

	env, err := newTestEnv("client")
	if err != nil {
		return err
	}
	defer env.close()

	var tool string
	for _, n := range want {
		if n == "kernel" {
			if tool, err = kernelReady(); err != nil {
				fmt.Println("[!] kernel:", err)
			}
		}
	}

	var rows []testRow
	var used int64
	for _, from := range froms {
		for _, to := range tos {
			fmt.Printf("\n== %s  ->  %s\n   direct ping: %s\n", from, to, pingDirect(from, to))
			for _, name := range want {
				var in *testInstance
				for i := range tok.List {
					x := &tok.List[i]
					// Behind 1:1 NAT this server only knows its private address, while
					// the token names the public one.
					nat := net.ParseIP(from).IsPrivate() && !slices.Contains(local, x.From)
					if x.M == name && x.To == to && (x.From == "" || x.From == from || nat) {
						in = x
					}
				}
				m, _ := methodByName(name)
				row := testRow{from: from, to: to, method: m}
				fmt.Printf("   %-7s ", name)
				if in == nil {
					row.why = "the server did not start it for this address"
					if name == "icmp" {
						row.why = "the server was not told this Iran address (--peers)"
					}
					fmt.Println("skipped:", row.why)
					rows = append(rows, row)
					continue
				}
				row.port = in.Port
				var p *testProc
				var down func()
				far := slotIP(in.Slot, 2)
				if name == "kernel" {
					far = testKernelIPB
					if tool == "" {
						row.why = "kernel module not available on this server"
					} else if down, err = env.kernelUp(tool, tok, *in, false, from); err != nil {
						row.why = err.Error()
					}
				} else if p, err = env.start(fmt.Sprintf("c%d", in.Slot), tok.config(*in, false, from, filepath.Join(env.dir, "c.stats"))); err != nil {
					row.why = err.Error()
				}
				if row.why == "" {
					if !waitUp(far, p, 15*time.Second) {
						row.why = "no connection: the path or the provider's firewall blocks it"
						if p != nil && p.why() != "" {
							row.why = p.why()
						}
					} else {
						row.ok = true
						measure(&row, far, *secs, &used)
					}
				}
				if p != nil {
					p.stop()
				}
				if down != nil {
					down()
				}
				if row.ok {
					fmt.Printf("ping %.0f ms, loss %.0f%%, down %s, up %s, ping under load %s\n", row.ping.avg, row.ping.loss(),
						mbitText(row.down, row.downErr, row.downSlow), mbitText(row.up, row.upErr, row.upSlow), msText(row.loaded))
				} else {
					fmt.Println("FAILED:", row.why)
				}
				rows = append(rows, row)
			}
		}
	}
	report := testReport(rows, froms, used)
	fmt.Print(report)
	if err := os.MkdirAll("/var/log/aestun", 0o755); err == nil {
		path := "/var/log/aestun/test-" + time.Now().Format("20060102-150405") + ".txt"
		if os.WriteFile(path, []byte(report), 0o600) == nil {
			fmt.Println("\nSaved:", path)
		}
	}
	return nil
}

func measure(row *testRow, far string, secs int, used *int64) {
	row.ping = probeLatency(far, 30, 100*time.Millisecond, nil)
	stop, got := make(chan struct{}), make(chan latency, 1)
	go func() { got <- probeLatency(far, 0, 200*time.Millisecond, stop) }()
	d, err := speed(far, "DOWN", secs)
	close(stop)
	row.loaded = <-got
	*used += d.Bytes
	if err != nil {
		row.downErr = err.Error()
	} else {
		row.down, row.downSlow = rate(d, secs)
	}
	u, err := speed(far, "UP", secs)
	*used += u.Bytes
	if err != nil {
		row.upErr = err.Error()
	} else {
		row.up, row.upSlow = rate(u, secs)
	}
}

func mbitText(v float64, errText string, slowed bool) string {
	if errText != "" {
		return "FAILED"
	}
	s := fmt.Sprintf("%.1f Mbit/s", v)
	if slowed {
		s += " (slowed down!)"
	}
	return s
}

func msText(l latency) string {
	if l.got == 0 {
		return "no reply"
	}
	return fmt.Sprintf("%.0f ms", l.avg)
}

// testReport is the summary: one line per combination, and what to type next.
func testReport(rows []testRow, froms []string, used int64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n%-15s %-15s %-7s %7s %5s %9s %9s %9s\n", "from", "to", "method", "ping", "loss", "download", "upload", "loaded")
	best, lowest := -1, -1
	for i, r := range rows {
		if !r.ok {
			fmt.Fprintf(&b, "%-15s %-15s %-7s %s\n", r.from, r.to, r.method.name, "failed: "+r.why)
			continue
		}
		mark := func(e string, v float64, slowed bool) string {
			if e != "" {
				return "failed"
			}
			s := fmt.Sprintf("%.1f", v)
			if slowed {
				s += "*"
			}
			return s
		}
		fmt.Fprintf(&b, "%-15s %-15s %-7s %5.0fms %4.0f%% %9s %9s %9s\n", r.from, r.to, r.method.name,
			r.ping.avg, r.ping.loss(), mark(r.downErr, r.down, r.downSlow), mark(r.upErr, r.up, r.upSlow), msText(r.loaded))
		if r.downErr == "" && (best < 0 || r.down > rows[best].down) {
			best = i
		}
		if lowest < 0 || r.ping.loss() < rows[lowest].ping.loss() ||
			(r.ping.loss() == rows[lowest].ping.loss() && r.ping.avg < rows[lowest].ping.avg) {
			lowest = i
		}
	}
	fmt.Fprintf(&b, "speeds in Mbit/s; * = fell to under half during the run (throttling); data used: %.0f MB\n", float64(used)/1e6)
	if best < 0 {
		b.WriteString("\nNothing worked. Check that the server side is still running and that its ports are open.\n")
		return b.String()
	}
	describe := func(title string, r testRow) {
		fmt.Fprintf(&b, "\n%s: %s  %s -> %s (%s)\n", title, r.method.name, r.from, r.to, r.method.note)
		if r.method.transport == "kernel" {
			fmt.Fprintf(&b, "  aestun kernel setup            (on one server; then run the join command on the other)\n")
			if len(froms) > 1 || len(localIPv4()) > 1 {
				fmt.Fprintf(&b, "  aestun kernel src %s   (on the Iran server)\n", r.from)
			}
			return
		}
		cmd := fmt.Sprintf("aestun install --role iran --peer %s --local-ip %s --transport %s", r.to, r.from, r.method.transport)
		if r.method.transport == "udp" || r.method.transport == "tcp" {
			cmd += " --obfs " + r.method.obfs
		}
		if r.method.transport != "icmp" {
			cmd += fmt.Sprintf(" --port %d", r.port)
		}
		fmt.Fprintf(&b, "  on Iran:  %s\n  then run the printed --token command on the outside server\n", cmd)
	}
	describe("Fastest download", rows[best])
	if lowest >= 0 && lowest != best {
		describe("Lowest ping and loss", rows[lowest])
	}
	return b.String()
}
