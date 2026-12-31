#!/usr/bin/env bash
# End-to-end test of kernel.sh: an "Iran" and a "Germany" namespace with a router between
# them, firewalls that drop everything unexpected, and 40 ms of delay each way.
# Needs root and a disposable machine (a CI runner or a VM): it builds and installs the
# kernel module, and removes it again at the end.
set -u
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-}"
W="$(mktemp -d /var/tmp/kt.XXXXXX)"
FAILED=0
ok()    { printf '  ok    %s\n' "$*"; }
bad()   { printf '  FAIL  %s\n' "$*"; FAILED=1; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }

mkdir -p "$W/stub"
cat > "$W/stub/systemctl" <<'EOF'
#!/bin/bash
# Stands in for systemd: runs "kernel.sh run" in the caller's namespace.
pid="$KT_RUN.pid"
stop() {
  if [[ -f $pid ]]; then
    local p; p=$(cat "$pid"); kill "$p" 2>/dev/null
    while kill -0 "$p" 2>/dev/null; do sleep 0.2; done
    rm -f "$pid"
  fi
  bash "$KERNEL" down
}
case "$1" in
  restart) stop; setsid bash "$KERNEL" run >>"$KT_LOG" 2>&1 </dev/null & echo $! > "$pid" ;;
  stop|disable) stop ;;
esac
exit 0
EOF
chmod +x "$W/stub/systemctl"
[[ -z "$BIN" ]] || install -m 0755 "$BIN" /usr/local/bin/aestun

export KERNEL="$ROOT/kernel.sh"
on() { # NS command...
  local s=$1; shift
  ip netns exec "kt$s" env PATH="$W/stub:$PATH" KERNEL="$KERNEL" KT_DIR="$W/$s" KT_RUN="$W/run-$s" \
    KT_UNIT="$W/unit-$s" KT_LOG="$W/log-$s" ${TIMERS:-} "$@"
}
kt() { local s=$1; shift; on "$s" bash "$KERNEL" "$@"; }

cleanup() {
  local s
  for s in a b; do [[ -f "$W/run-$s.pid" ]] && kill "$(cat "$W/run-$s.pid")" 2>/dev/null; done
  for s in a b r; do ip netns pids "kt$s" 2>/dev/null | xargs -r kill -9 2>/dev/null; ip netns del "kt$s" 2>/dev/null; done
  wait 2>/dev/null
}
trap cleanup EXIT
cleanup

for s in a b r; do ip netns add "kt$s"; ip -n "kt$s" link set lo up; done
ip link add ea netns kta type veth peer name ra netns ktr
ip link add eb netns ktb type veth peer name rb netns ktr
ip -n kta addr add 192.0.2.1/24 dev ea;  ip -n ktr addr add 192.0.2.254/24 dev ra
ip -n ktb addr add 203.0.113.2/24 dev eb; ip -n ktr addr add 203.0.113.254/24 dev rb
ip -n kta link set ea up; ip -n ktr link set ra up; ip -n ktb link set eb up; ip -n ktr link set rb up
ip -n kta route add default via 192.0.2.254; ip -n ktb route add default via 203.0.113.254
ip netns exec ktr sysctl -qw net.ipv4.ip_forward=1
# Real checksums on the wire, so a broken one is seen.
ip netns exec kta ethtool -K ea tx off >/dev/null 2>&1; ip netns exec ktb ethtool -K eb tx off >/dev/null 2>&1
for d in ra rb; do ip netns exec ktr tc qdisc add dev $d root netem delay 40ms limit 100000 2>/dev/null || echo "  note  no netem: no added delay"; done
for s in a b; do
  ip netns exec "kt$s" iptables -P INPUT DROP
  ip netns exec "kt$s" iptables -A INPUT -i lo -j ACCEPT
  ip netns exec "kt$s" iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
done

loss() { on a ping -q -c "${1:-20}" -i 0.2 -W 2 10.9.0.2 2>/dev/null | sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p'; }
wait_up() { local i; for ((i = 0; i < ${1:-60}; i++)); do on a ping -c1 -W1 10.9.0.2 >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
cur_port() { cat "$W/run-a/port" 2>/dev/null; }
capture() { ip netns exec ktr tcpdump -i rb -nn -U -w "$W/$1.pcap" udp port 2087 >/dev/null 2>&1 & CAP=$!; sleep 1.5; }
capture_end() { sleep 1; kill -INT "$CAP" 2>/dev/null; wait "$CAP" 2>/dev/null; }

echo "== setup"
kt b new b 203.0.113.2 2087 > "$W/new.out" 2>&1 || { cat "$W/new.out" "$W/log-b"; bad "create on the outside server"; exit 1; }
TOKEN="$(cat "$W/b/peer.token")"
kt a join "$TOKEN" > "$W/join.out" 2>&1 || { cat "$W/join.out" "$W/log-a"; bad "join on the inside server"; exit 1; }
check "module built and loaded" test -d /sys/module/amneziawg
capture shape
check "handshake across the tunnel" wait_up 60
check "steady traffic, no loss" test "$(loss 50)" = 0
big() { on a ping -q -c 5 -i 0.2 -s 1272 -M "do" 10.9.0.2 >/dev/null; }
check "full-size packets (MTU 1300)" big
capture_end
check "secrets are not world readable" test "$(stat -c %a "$W/a/awg.conf" "$W/a/env" "$W/b/peer.token" | sort -u)" = 600

cat > "$W/shape.py" <<'EOF'
import struct, sys
def udp_payloads(path):
    d = open(path, "rb").read(); off = 24
    while off + 16 <= len(d):
        n = struct.unpack("<I", d[off+8:off+12])[0]; p = d[off+16:off+16+n]; off += 16 + n
        ip = p[14:]
        if len(ip) < 28 or ip[9] != 17: continue
        ihl = (ip[0] & 15) * 4
        yield ip[ihl+8:struct.unpack("!H", ip[2:4])[0]], struct.unpack("!H", ip[6:8])[0] & 0x3fff, ip[1]
P = list(udp_payloads(sys.argv[1]))
wg = [p for p, _, _ in P if len(p) >= 4 and p[:4] in (b"\1\0\0\0", b"\2\0\0\0", b"\3\0\0\0", b"\4\0\0\0")]
frag = [1 for _, f, _ in P if f]
tos = [1 for _, _, t in P if t]
print(len(P), len(wg), len(frag), len({p[0] for p, _, _ in P if p}), len({len(p) for p, _, _ in P}), len(tos))
EOF
read -r total plainwg frags firstbytes sizes marked < <(python3 "$W/shape.py" "$W/shape.pcap")
echo "  note  $total packets: $plainwg look like plain WireGuard, $firstbytes different first bytes, $sizes different sizes"
check "no packet looks like plain WireGuard" test "$total" -gt 50 -a "$plainwg" = 0
check "headers and sizes vary" test "$firstbytes" -gt 30 -a "$sizes" -gt 15
check "no fragmented packets" test "$frags" = 0
check "no DSCP/ECN marks that give WireGuard away" test "$marked" = 0

cat > "$W/flow.py" <<'EOF'
import socket, struct, sys, threading, time
if sys.argv[1] == "echo":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[2], int(sys.argv[3])))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    while True:
        d, a = s.recvfrom(2000); s.sendto(d, a)
dst, secs, pps = (sys.argv[1], int(sys.argv[2])), float(sys.argv[3]), int(sys.argv[4])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
got = set()
def rx():
    try:
        while True: got.add(struct.unpack("!I", s.recv(2000)[:4])[0])
    except OSError: pass
t = threading.Thread(target=rx); t.start()
n, t0 = 0, time.time()
while time.time() - t0 < secs:
    while n < (time.time() - t0) * pps:
        s.sendto(struct.pack("!I", n) + b"x" * 600, dst); n += 1
    time.sleep(0.002)
t.join()
print(n, n - len(got))
EOF
on b python3 "$W/flow.py" echo 10.9.0.2 7000 & sleep 1

echo "== source port changes under traffic"
TIMERS="KT_ROTATE_SEC=4 KT_TICK=1" on a systemctl restart aestun-kernel
check "up again" wait_up 60
capture rotate
read -r sent lost < <(on a python3 "$W/flow.py" 10.9.0.2 7000 30 300)
capture_end
ports=$(ip netns exec ktr tcpdump -nn -r "$W/rotate.pcap" 'dst host 203.0.113.2' 2>/dev/null | sed -n 's/.* 192\.0\.2\.1\.\([0-9]*\) > .*/\1/p' | sort -u | wc -l)
echo "  note  $sent packets, $lost lost, $ports source ports seen"
check "the port did move" test "$ports" -ge 4
check "nothing lost across the port changes" test "$lost" = 0
badsum=$(ip netns exec ktr tcpdump -nn -vv -r "$W/rotate.pcap" 2>/dev/null | grep -c "bad udp cksum")
check "rewritten packets have correct checksums" test "$badsum" = 0

echo "== the current port pair gets blocked"
TIMERS="KT_ROTATE_SEC=3600 KT_STALL=35 KT_TICK=1" on a systemctl restart aestun-kernel
check "up again" wait_up 60
p=$(cur_port)
ip netns exec ktr nft -f - <<EOF
table ip block {
  chain f {
    type filter hook forward priority 0;
    udp sport $p drop
    udp dport $p drop
  }
}
EOF
check "that pair really is blocked" test "$(loss 3)" != 0
t0=$(date +%s)
check "recovered on another port" wait_up 120
echo "  note  recovery took $(( $(date +%s) - t0 ))s (with the 35 s test timer; 60 s in real use)"
ip netns exec ktr nft delete table ip block

echo "== restarts"
kt b down; kill "$(cat "$W/run-b.pid")" 2>/dev/null; sleep 2
on b systemctl restart aestun-kernel
check "after the outside server restarts" wait_up 90
on a systemctl restart aestun-kernel
check "after the inside server restarts" wait_up 90

echo "== next to the aestun tunnel"
for s in a b; do ip -n "kt$s" link add fake type dummy; ip -n "kt$s" link set fake up; done
ip -n kta addr add 10.8.0.1/24 dev fake; ip -n ktb addr add 10.8.0.2/32 dev fake
cat > "$W/svc.py" <<'EOF'
import socket, threading
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(("10.8.0.2", 5555)); t.listen()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("10.8.0.2", 5555))
def udp():
    while True:
        d, a = u.recvfrom(2000); u.sendto(d, a)
threading.Thread(target=udp, daemon=True).start()
while True:
    c, _ = t.accept(); c.sendall(c.recv(100)); c.close()
EOF
on b python3 "$W/svc.py" &
sleep 7
reach() { # HOST
  on a python3 -c 'import socket,sys
h = sys.argv[1]
try:
    c = socket.create_connection((h, 5555), timeout=4); c.sendall(b"hi"); assert c.recv(10) == b"hi"
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(4); u.connect((h, 5555)); u.send(b"yo"); assert u.recv(10) == b"yo"
except Exception:
    sys.exit(1)' "$1"
}
check "a service on 10.8.0.2 also answers on 10.9.0.2 (tcp+udp)" reach 10.9.0.2
if reach 10.8.0.2; then bad "10.8.0.2 reachable before switching"; else ok "10.8.0.2 untouched before switching"; fi
kt a switch >/dev/null
check "after switch, forwards to 10.8.0.2 use the kernel tunnel" reach 10.8.0.2
TIMERS="KT_FAILBACK=40 KT_TICK=1" on a systemctl restart aestun-kernel
check "up again" wait_up 60
switched() { ip netns exec kta nft list table ip aestun_k | grep -q 'chain sw_out'; }
check "switch survives a restart" switched
ip netns exec ktr nft add table ip block
ip netns exec ktr nft 'add chain ip block f { type filter hook forward priority 0; }'
ip netns exec ktr nft add rule ip block f ip daddr 203.0.113.2 drop
sleep 55
if switched; then bad "forwards stayed on a dead kernel path"; else ok "dead kernel path: forwards fall back to aestun"; fi
ip netns exec ktr nft delete table ip block
check "path answers again" wait_up 90
sleep 35
check "forwards return to the kernel tunnel" switched
ip netns exec kta nft flush ruleset; sleep 4
check "rules come back after a firewall flush" switched
ip netns exec kta iptables -P INPUT DROP
ip netns exec kta iptables -A INPUT -i lo -j ACCEPT
ip netns exec kta iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
kt a back >/dev/null
if reach 10.8.0.2; then bad "still redirected after back"; else ok "back restores the old route"; fi

echo "== QUIC disguise"
if [[ -x /usr/local/bin/aestun ]]; then
  kt a disguise quic www.bing.com >/dev/null
  capture quic
  on a systemctl restart aestun-kernel
  check "up with the QUIC signature" wait_up 60
  capture_end
  n=$(ip netns exec ktr tcpdump -nn -r "$W/quic.pcap" 'udp[8] & 0xf0 = 0xc0 and udp[9:4] = 1' 2>/dev/null | wc -l)
  check "a QUIC Initial precedes the handshake" test "$n" -ge 1
  kt a disguise random >/dev/null
  check "back to random" wait_up 60
else
  echo "  note  skipped (no aestun binary given)"
fi

echo "== choosing the source address"
ip -n kta addr add 192.0.2.11/24 dev ea
srcs() { capture src; on a ping -q -c 10 -i 0.2 10.9.0.2 >/dev/null 2>&1; capture_end
  ip netns exec ktr tcpdump -nn -r "$W/src.pcap" 'dst host 203.0.113.2' 2>/dev/null | awk '{print $3}' | cut -d. -f1-4 | sort -u | paste -sd,; }
check "choose the second address" kt a src 192.0.2.11
check "up again" wait_up 60
check "packets leave from the chosen address" test "$(srcs)" = 192.0.2.11
refused() { ! kt a src 198.51.100.9 >/dev/null 2>&1; }
check "a foreign address is refused" refused
check "back to the default" kt a src off
check "up again" wait_up 60
check "packets leave from the default address" test "$(srcs)" = 192.0.2.1
ip -n kta addr del 192.0.2.11/24 dev ea
echo "== through the questions, starting from the inside server"
printf 'y\n\n1\n203.0.113.2\n2087\n' | kt a setup > "$W/wiz-a.out" 2>&1
TOKEN="$(cat "$W/a/peer.token" 2>/dev/null)"
printf 'y\n%s\n' "$TOKEN" | kt b setup > "$W/wiz-b.out" 2>&1
check "set up again through the questions" wait_up 90
refused() { ! printf 'y\naek1.AAAA\n' | kt b setup >/dev/null 2>&1; }
check "a damaged token is refused" refused
status_ok() { kt a status >/dev/null; }
check "status runs" status_ok
menu_ok() { printf '0\n' | kt a menu >/dev/null 2>&1; }
check "menu opens and closes" menu_ok

echo "== removal"
kt a uninstall -y >/dev/null 2>&1
check "interface and config are gone" bash -c "! ip -n kta link show ae-k0 >/dev/null 2>&1 && [[ ! -e '$W/a' ]]"
check "rules are gone" bash -c "[[ -z \$(ip netns exec kta nft list tables | grep aestun_k) && -z \$(ip netns exec kta iptables -S INPUT | grep ae-k0) ]]"

if (( FAILED )); then for s in a b; do echo "--- log $s"; tail -20 "$W/log-$s" 2>/dev/null; done; fi
exit $FAILED
