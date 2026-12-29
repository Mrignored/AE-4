#!/usr/bin/env bash
# End-to-end test: two servers as network namespaces on one machine, the real binary on both.
#   sudo test/netns.sh ./aestun            every carrier, restarts, rotation, a port scanner
#   sudo test/netns.sh ./aestun ./old      also both mixed-version pairs (rolling upgrade)
set -u
BIN="$(readlink -f "${1:?usage: netns.sh AESTUN [OLD_AESTUN]}")"
OLD="${2:+$(readlink -f "$2")}"
ONLY="${ONLY:-}"
W="$(mktemp -d)" || exit 1; FAILED=0
A=aet-a; B=aet-b
cleanup() { pkill -f "config $W/" 2>/dev/null; ip netns del $A 2>/dev/null; ip netns del $B 2>/dev/null; }
trap 'cleanup; rm -rf "$W"' EXIT

net_up() {
  cleanup; sleep 0.3
  ip netns add $A; ip netns add $B
  ip -n $A link set lo up; ip -n $B link set lo up
  ip link add aet0 netns $A type veth peer name aet1 netns $B
  ip -n $A addr add 192.0.2.1/24 dev aet0; ip -n $A link set aet0 up
  ip -n $B addr add 192.0.2.2/24 dev aet1; ip -n $B link set aet1 up
}
KEY="$("$BIN" keygen)"
conf() { # conf ROLE TRANSPORT OBFS EXTRA_JSON
  local me=1 other=2 ip=10.8.0.1
  [[ $1 == b ]] && { me=2; other=1; ip=10.8.0.2; }
  printf '{"role":"%s","key":"%s","transport":"%s","obfs":"%s","listen":"0.0.0.0:4433","peer":"192.0.2.%s:4433","local_ip":"%s/24","keepalive":5,"rekey_interval":3600,"stats_path":"%s/%s.stats","dpi_log":{"enabled":false}%s}' \
    "$1" "$KEY" "$2" "$3" "$other" "$ip" "$W" "$1" "$4" > "$W/$1.json"
}
start() { local ns=$A; [[ $1 == b ]] && ns=$B; ip netns exec $ns "$2" -config "$W/$1.json" >>"$W/$1.log" 2>&1 & }
stop() { pkill -f "config $W/$1.json"; local i; for i in $(seq 50); do pgrep -f "config $W/$1.json" >/dev/null || break; sleep 0.1; done; sleep 0.3; }
loss() { ip netns exec $A ping -c "${1:-20}" -i 0.2 -W 1 -q 10.8.0.2 2>/dev/null | grep -o '[0-9.]*% packet loss' | cut -d% -f1; }
wait_up() { local i; for i in $(seq 1 ${1:-20}); do ip netns exec $A ping -c1 -W1 10.8.0.2 >/dev/null 2>&1 && return 0; sleep 0.5; done; return 1; }
check() { # check NAME LOSS MAX
  if [[ -n "$2" ]] && (( ${2%.*} <= $3 )); then printf '  ok    %-52s loss %s%%\n' "$1" "$2"
  else printf '  FAIL  %-52s loss %s%%\n' "$1" "${2:-100}"; FAILED=1; tail -n 15 "$W"/a.log "$W"/b.log; fi
}
session_of() { sed -n 's/.*"session": "\([^"]*\)".*/\1/p' "$W/$1.stats" 2>/dev/null; }

carrier() { # carrier NAME TRANSPORT OBFS EXTRA_A EXTRA_B
  [[ -z "$ONLY" || "$1" == *$ONLY* ]] || return 0
  echo "== $1"
  net_up; rm -f "$W"/*.log "$W"/*.stats
  conf a "$2" "$3" "$4"; conf b "$2" "$3" "$5"
  start b "$BIN"; sleep 0.5; start a "$BIN"
  wait_up 30 || { check "comes up" 100 0; return; }
  sleep 3
  check "steady" "$(loss 25)" 0
  if [[ "$(session_of a)" == X25519* && "$(session_of b)" == X25519* ]]; then echo "  ok    session keys: $(session_of a)"
  else echo "  FAIL  no session keys: a=$(session_of a) b=$(session_of b)"; FAILED=1; fi
  stop b; start b "$BIN"; wait_up 40; check "after the outside server restarts" "$(loss 20)" 5
  stop a; start a "$BIN"; wait_up 40; check "after the inside server restarts" "$(loss 20)" 5
}

carrier "udp quic2"     udp  quic2 "" ""
carrier "udp dtls"      udp  dtls  "" ""
carrier "udp plain"     udp  none  "" ""
carrier "udp reverse"   udp  quic2 ',"reverse":true' ',"reverse":true'
carrier "udp no peer on the outside server" udp quic2 "" ',"peer":""'
carrier "tcp tls-shaped" tcp quic  "" ""
carrier "tcp rotating"  tcp  quic  ',"tcp_rotate":{"enabled":true,"interval_sec":5}' ""
carrier "websocket tls" ws   none  ',"ws":{"url":"wss://192.0.2.2:4433","insecure":true}' ""
carrier "websocket rotating" ws none ',"ws":{"url":"wss://192.0.2.2:4433","insecure":true,"rotate_sec":5}' ""
carrier "icmp"          icmp none  "" ""

if [[ -z "$ONLY" || "scan" == *$ONLY* ]]; then
  echo "== a stranger hammering the TCP port"
  net_up; rm -f "$W"/*.log; conf a tcp quic ""; conf b tcp quic ""
  start b "$BIN"; sleep 0.5; start a "$BIN"; wait_up 30; sleep 1
  ( for _ in $(seq 1 30); do ip netns exec $A timeout 1 bash -c 'exec 3<>/dev/tcp/192.0.2.2/4433; echo junkjunkjunk >&3; sleep 0.3'; done ) 2>/dev/null &
  S=$!; check "traffic during the scan" "$(loss 40)" 0; wait $S
fi

if [[ -z "$ONLY" || "rotate" == *$ONLY* ]]; then
  echo "== udp_rotate (about 100 s)"
  net_up; rm -f "$W"/*.log; rot=',"udp_rotate":{"interval_sec":60}'; conf a udp quic2 "$rot"; conf b udp quic2 ""
  start b "$BIN"; sleep 0.5; start a "$BIN"; wait_up 30
  check "100 s across a source port change" "$(ip netns exec $A ping -c 500 -i 0.2 -W 1 -q 10.8.0.2 | grep -o '[0-9.]*% packet loss' | cut -d% -f1)" 1
  grep -q "source port moved" "$W/a.log" && echo "  ok    the port did move" || { echo "  FAIL  the port never moved"; FAILED=1; }
fi

if [[ -n "$OLD" && ( -z "$ONLY" || "mixed" == *$ONLY* ) ]]; then
  for t in "udp quic2" "tcp quic"; do
    for pair in "a-old" "b-old"; do
      echo "== mixed versions, $t, ${pair%-old} still on the old build"
      net_up; rm -f "$W"/*.log; conf a $t ""; conf b $t ""
      ab="$BIN"; bb="$BIN"; [[ $pair == a-old ]] && ab="$OLD" || bb="$OLD"
      start b "$bb"; sleep 0.5; start a "$ab"; wait_up 80; sleep 2
      check "traffic" "$(loss 25)" 0
    done
  done
fi
exit $FAILED
