//go:build linux

// IP-spoofing / auto-NAT layer for aestun.
//
// # What this does
//
// Two distinct jobs under one "spoof" config key:
//
//  1. Auto-NAT for tunnel clients (always, when spoof.enabled = true)
//     Installs iptables MASQUERADE / FORWARD rules so traffic from tunnel
//     clients (10.8.x.x) exits through the real WAN interface.  This is the
//     standard "VPN exit-node" setup that you would otherwise run by hand.
//     Needs CAP_NET_ADMIN.
//
//  2. Carrier source-IP rotation (when spoof.source_ips is non-empty)
//     Installs round-robin SNAT rules that cycle the OUTBOUND carrier
//     packets (the aestun TCP/UDP connection itself) through a pool of IPs.
//     From DPI's point of view each new carrier connection appears to come
//     from a different address — a CDN edge, a cloud prefix, or simply a
//     block of IPs assigned to the host — making fingerprinting harder.
//
//     Only the end that dials (role a) does this; role b ignores source_ips. The rules are
//     scoped to the carrier — its protocol, the peer port and, with hop on, the whole hop set —
//     so nothing else this host sends to the peer (SSH, ping) is rewritten.
//
//     NOTE: for TCP this only rotates the outbound SYN; return traffic
//     follows the conntrack SNAT entry, so responses still reach this host
//     correctly as long as all IPs in the pool are routable back here
//     (secondary IPs on the same interface, or cloud elastic-IP aliases).
//     If you use public CDN IPs that are NOT assigned to your host, the SYN
//     will get a reply from the peer but that reply goes to the CDN, not
//     you — the tunnel breaks.  Use only IPs that you own or alias.
//
//  3. Fake-packet source-IP rotation (extends desync.go)
//     When spoof.fake_ips is set, the in-process fake-QUIC injector cycles
//     through those IPs as the source of its decoy packets instead of using
//     the host's real outbound address.  Those fakes never reach the peer
//     (that is their whole point), so return routing is irrelevant.  CDN
//     ranges work perfectly here.
//
// # Quick start (config.json)
//
//	"spoof": {
//	  "enabled": true,
//	  "auto_snat":   true,
//	  "source_ips":  [],
//	  "fake_ips":    ["1.1.1.1","1.0.0.1","104.16.0.1","104.17.0.1"],
//	  "out_iface":   ""
//	}
package main

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ─── startup entry point ─────────────────────────────────────────────────────

// configureSpoof is called once after the TUN interface is up and the IP is
// assigned.  It is a no-op when spoof.enabled is false.
func configureSpoof(cfg *Config, tunIface string) {
	if !cfg.Spoof.on() {
		return
	}
	spoofTag = "aestun-spoof-" + tunIface

	log.Printf("spoof: initialising (auto_snat=%v source_pool=%d fake_pool=%d)",
		cfg.Spoof.doSNAT(), len(cfg.Spoof.SourceIPs), len(cfg.Spoof.FakeIPs))

	// Always enable kernel IP forwarding — traffic through a VPN exit node
	// cannot flow without it.
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0644); err != nil {
		log.Printf("spoof: warning: ip_forward: %v", err)
	} else {
		log.Printf("spoof: ip_forward enabled")
	}

	if !cfg.Spoof.doSNAT() {
		log.Printf("spoof: auto_snat disabled — skipping iptables")
		return
	}

	// Resolve the WAN interface.
	wan := cfg.Spoof.OutIface
	if wan != "" {
		// A typo here installs rules for an interface that does not exist: they match nothing, the
		// tunnel looks healthy, and every client simply has no internet. Say so and use the route.
		if _, err := net.InterfaceByName(wan); err != nil {
			log.Printf("spoof: out_iface %q does not exist on this host — falling back to the default-route interface", wan)
			wan = ""
		}
	}
	if wan == "" {
		wan = spoofDetectWAN()
	}
	log.Printf("spoof: WAN interface: %s", wan)

	subnet := spoofSubnet(cfg.LocalIP)
	log.Printf("spoof: tunnel subnet: %s", subnet)

	// ── 1. Tunnel-client NAT (MASQUERADE) ─────────────────────────────────
	// Traffic originating from tunnel clients (src=subnet) going out through
	// the WAN interface exits with the host's real WAN IP.
	tag := []string{"-m", "comment", "--comment", spoofTag}
	iptEnsure(append([]string{"-t", "nat", "-A", "POSTROUTING", "-s", subnet, "-o", wan},
		append(tag, "-j", "MASQUERADE")...)...)
	iptEnsure(append([]string{"-A", "FORWARD", "-i", tunIface, "-o", wan},
		append(tag, "-j", "ACCEPT")...)...)
	iptEnsure(append([]string{"-A", "FORWARD", "-i", wan, "-o", tunIface,
		"-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED"},
		append(tag, "-j", "ACCEPT")...)...)
	log.Printf("spoof: tunnel-client MASQUERADE installed (subnet=%s via %s)", subnet, wan)
	spoofRulesInstalled.Store(true)
	spoofCleanupOnSignal()

	// ── 2. Carrier source-IP rotation (optional) ──────────────────────────
	if len(cfg.Spoof.SourceIPs) > 0 {
		if err := spoofInstallCarrierSNAT(cfg, wan); err != nil {
			log.Printf("spoof: carrier SNAT: %v", err)
		}
	}
}

// spoofInstallCarrierSNAT adds round-robin SNAT rules that cycle the outbound
// carrier (aestun TCP/UDP packets destined for the peer) through the IP pool.
func spoofInstallCarrierSNAT(cfg *Config, wan string) error {
	peer := cfg.Peer
	if peer == "" {
		return fmt.Errorf("peer not set in config — cannot install carrier SNAT")
	}

	host, port, err := net.SplitHostPort(peer)
	if err != nil {
		// peer might be just a host, tolerate it
		host = peer
		port = ""
	}

	var pool []string
	for _, raw := range cfg.Spoof.SourceIPs {
		ip := strings.TrimSpace(raw)
		if p := net.ParseIP(ip); p == nil || p.To4() == nil {
			log.Printf("spoof: invalid IPv4 %q in source pool, skipping", ip)
			continue
		}
		pool = append(pool, ip)
	}
	if len(pool) == 0 {
		return fmt.Errorf("no valid IPs in source pool")
	}

	// Only the end that dials chooses the source address of the carrier. The accepting end (role b)
	// answers the address it was addressed at: a different source on TCP replies is a connection
	// the dialler's kernel never opened, and the dialler's rules above would not match its packets
	// anyway (their destination port is the dialler's, not the configured one).
	if !cfg.dials() {
		return fmt.Errorf("source_ips only applies to the dialling end (role a, or role b under reverse); ignored here")
	}
	if cfg.Transport == "ws" {
		// The ws carrier dials the CDN edge named by ws.url / ws.connect, not "peer", so a rule
		// keyed on the peer would match nothing — and the edge sees the source anyway.
		return fmt.Errorf("source_ips does not apply to transport \"ws\": the carrier dials the CDN edge, not the peer")
	}

	// Rules from an earlier run (possibly with a different pool) must not linger.
	spoofClearRules(true)

	// Every destination port the carrier can use: the peer's, plus the whole hop set when keyed
	// hopping is on. Without the hop ports the SNAT would match one port in the set and leave the
	// packets of every other epoch on the real address.
	dports := []string{}
	if port != "" {
		dports = append(dports, port)
	}
	if cfg.Transport == "udp" && cfg.Hop.on() {
		for _, p := range cfg.Hop.Ports {
			if s := strconv.Itoa(p); p > 0 && p < 65536 && !containsStr(dports, s) {
				dports = append(dports, s)
			}
		}
		if len(dports) > 15 { // xt_multiport takes at most 15
			dports = dports[:15]
		}
	}

	for k, ip := range pool {
		// Match outbound packets destined for the peer host, and only those of the carrier: its
		// protocol and port(s). Without the protocol the rule rewrote EVERYTHING this host sends to
		// the peer (on the icmp carrier there is no port to narrow it by at all).
		args := []string{"-t", "nat", "-A", "POSTROUTING", "-o", wan, "-d", host}
		switch cfg.Transport {
		case "tcp", "udp":
			args = append(args, "-p", cfg.Transport)
			if len(dports) == 1 {
				args = append(args, "--dport", dports[0])
			} else if len(dports) > 1 {
				args = append(args, "-m", "multiport", "--dports", strings.Join(dports, ","))
			}
		case "icmp":
			args = append(args, "-p", "icmp")
		}
		// SNAT is a terminating target, so each rule only ever sees what the previous ones let
		// through. Uniform round-robin therefore needs a falling divisor — 1/N, then 1/(N-1) of the
		// rest, … and an unconditional last rule — not N rules that all count modulo N.
		if remaining := len(pool) - k; remaining > 1 {
			args = append(args, "-m", "statistic", "--mode", "nth",
				"--every", strconv.Itoa(remaining), "--packet", "0")
		}
		args = append(args, "-m", "comment", "--comment", spoofTag, "-j", "SNAT", "--to-source", ip)
		iptEnsure(args...)
	}
	log.Printf("spoof: carrier SNAT installed — rotating through %d IPs toward %s", len(pool), host)
	return nil
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// spoofTag marks every rule this process installs so they can be found and removed again. It
// carries the tunnel interface ("aestun-spoof-tun0") because several locations can run on one
// host, and stopping one must not take the others' NAT rules with it. Set by configureSpoof.
var spoofTag = "aestun-spoof"

var spoofSigOnce sync.Once

// spoofCleanupOnSignal removes every rule this file installed when the service is stopped. The
// carrier SNAT rules rewrite the source of packets to the peer, so left behind they would break
// this host's own access to it; the NAT rules are pointless once the tunnel interface is gone.
func spoofCleanupOnSignal() {
	spoofSigOnce.Do(func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
		go func() {
			s := <-ch
			log.Printf("spoof: received %v, removing the rules it installed", s)
			spoofShutdown()
			time.Sleep(300 * time.Millisecond) // lets another shutdown hook (icmp) finish first
			os.Exit(0)
		}()
	})
}

// spoofRulesInstalled is set once configureSpoof has put its rules in place; spoofShutdown only
// acts when it is, so a tunnel with spoof off never runs iptables on the way out.
var spoofRulesInstalled atomic.Bool
var spoofClearOnce sync.Once

// spoofShutdown removes the rules, synchronously and at most once. Every component that handles
// SIGTERM and then calls os.Exit has to call this first: whichever handler runs os.Exit first wins
// the race, and the ICMP carrier's handler used to — leaving the NAT rules behind on every stop.
func spoofShutdown() {
	if !spoofRulesInstalled.Load() {
		return
	}
	spoofClearOnce.Do(func() { spoofClearRules(false) })
}

// spoofClearRules deletes the rules carrying spoofTag: only the carrier SNAT ones when snatOnly,
// otherwise the MASQUERADE and FORWARD rules too.
func spoofClearRules(snatOnly bool) {
	// More than one pass, and the xtables lock waited for: a single "iptables -D" that loses the
	// lock (or an nft transaction) to another iptables run fails without a word, and this runs once,
	// at shutdown, with nobody left to notice. Measured: after a burst of connections a stop once
	// left the whole rule set behind. Stop when a pass finds nothing it could not delete.
	for pass := 0; pass < 5; pass++ {
		if spoofClearPass(snatOnly) == 0 {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	log.Printf("spoof: some rules tagged %q could not be removed; 'aestun.sh uninstall' sweeps them", spoofTag)
}

// spoofClearPass makes one attempt at deleting every tagged rule and returns how many it could not.
func spoofClearPass(snatOnly bool) (failed int) {
	type chain struct{ table, name string }
	chains := []chain{{"nat", "POSTROUTING"}}
	if !snatOnly {
		chains = append(chains, chain{"filter", "FORWARD"})
	}
	for _, c := range chains {
		out, err := exec.Command("iptables", "-w", "5", "-t", c.table, "-S", c.name).Output()
		if err != nil {
			failed++ // could not even list: try again rather than assume there is nothing to do
			continue
		}
		for _, line := range strings.Split(string(out), "\n") {
			// "--comment TAG " with the trailing space: tun1 must not match tun10's rules.
			if !strings.Contains(line, "--comment "+spoofTag+" ") || !strings.HasPrefix(line, "-A ") {
				continue
			}
			if snatOnly && !strings.Contains(line, "-j SNAT") {
				continue
			}
			f := strings.Fields(line)
			f[0] = "-D"
			if exec.Command("iptables", append([]string{"-w", "5", "-t", c.table}, f...)...).Run() != nil {
				failed++
			}
		}
	}
	return failed
}

// ─── fake-packet IP pool (used by desync.go) ─────────────────────────────────

// pickFakeSourceIP returns a source IP for the in-process fake-QUIC injector.
// It rotates through spoof.fake_ips in a random order; if the pool is empty it
// returns the host's real outbound address unchanged (backward-compatible).
func pickFakeSourceIP(spoof *SpoofConfig, realSrc [4]byte) [4]byte {
	if spoof == nil || !spoof.on() {
		return realSrc
	}
	pool := spoof.FakeIPs
	if len(pool) == 0 {
		return realSrc
	}

	// Pick a random entry from the pool.
	idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(pool))))
	var i int
	if err != nil {
		// Fallback: deterministic rotation using the real source IP as seed
		i = int(binary.BigEndian.Uint32(realSrc[:])) % len(pool)
	} else {
		i = int(idx.Int64())
	}

	ip := net.ParseIP(strings.TrimSpace(pool[i])).To4()
	if ip == nil {
		return realSrc
	}
	var out [4]byte
	copy(out[:], ip)
	return out
}

// ─── helpers ─────────────────────────────────────────────────────────────────

// iptEnsure runs "iptables -A ..." only if the rule is not already present.
// It converts the -A to -C for the existence check.  Errors are logged but
// not fatal — the tunnel keeps running even if one rule could not be installed.
func iptEnsure(args ...string) {
	check := make([]string, len(args))
	copy(check, args)
	for i, a := range check {
		if a == "-A" {
			check[i] = "-C"
			break
		}
	}
	if exec.Command("iptables", append([]string{"-w", "5"}, check...)...).Run() == nil {
		return // rule already present
	}
	out, err := exec.Command("iptables", append([]string{"-w", "5"}, args...)...).CombinedOutput()
	if err != nil {
		log.Printf("spoof: iptables %s: %v (%s)",
			strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
}

// spoofDetectWAN reads /proc/net/route and returns the interface attached to
// the default route (destination 0.0.0.0, mask 0.0.0.0).
func spoofDetectWAN() string {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return "eth0"
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		// Fields: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
		if len(f) >= 8 && f[1] == "00000000" && f[7] == "00000000" {
			return f[0]
		}
	}
	return "eth0"
}

// spoofSubnet converts a host-CIDR like "10.8.0.1/24" to its network "10.8.0.0/24".
func spoofSubnet(localIP string) string {
	_, ipnet, err := net.ParseCIDR(localIP)
	if err != nil {
		return "10.8.0.0/24"
	}
	return ipnet.String()
}
