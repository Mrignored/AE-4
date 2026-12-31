#!/usr/bin/env bash
# =============================================================================
#  kernel.sh — layered in-kernel tunnel (AmneziaWG) for aestun
#
#  Layers, all inside the kernel:
#    1. WireGuard encryption (Curve25519, ChaCha20-Poly1305) plus a preshared key
#    2. AmneziaWG disguise: encrypted headers, random padding on every packet,
#       junk packets before a handshake, optionally a real QUIC Initial
#    3. nftables: the Iran server moves its source port without losing a packet
#
#  It runs on its own interface and subnet (ae-k0, 10.9.0.0/24), so it can sit
#  next to the aestun tunnel while you compare the two.
# =============================================================================
set -uo pipefail

DIR="${KT_DIR:-/etc/aestun-kernel}"
ENV_FILE="$DIR/env"
CONF="$DIR/awg.conf"
RUN="${KT_RUN:-/run/aestun-kernel}"
IFACE="ae-k0"
TABLE="aestun_k"
UNIT="${KT_UNIT:-/etc/systemd/system/aestun-kernel.service}"
WG="${KT_WG:-/usr/local/bin/aewg}"
MODVER="3.1.20261113"
IP_A="10.9.0.1"
IP_B="10.9.0.2"
# Addresses of the aestun tunnel (single and multipath) that port forwards may point at.
OLD_PEERS="10.8.0.2, 10.10.0.2"

SELF="$(readlink -f "${BASH_SOURCE[0]}")"
HERE="$(dirname "$SELF")"
ARCHIVE="$HERE/third_party/amneziawg.tar.xz"

if [[ -t 1 ]]; then R=$'\e[31m' G=$'\e[32m' Y=$'\e[33m' C=$'\e[36m' B=$'\e[1m' N=$'\e[0m'
else R='' G='' Y='' C='' B='' N=''; fi
msg()  { printf '%s[OK]%s %s\n' "$G" "$N" "$*"; }
warn() { printf '%s[!]%s %s\n' "$Y" "$N" "$*"; }
err()  { printf '%s[X]%s %s\n' "$R" "$N" "$*" >&2; }
ask()  { local a; printf '%s%s: ' "$1" "${2:+ [$2]}" >&2; read -r a || return 1; printf '%s' "${a:-${2:-}}"; }
rand() { local n; n=$(od -An -N4 -tu4 /dev/urandom); echo $(( $1 + n % ($2 - $1 + 1) )); }
need_root() { [[ $EUID -eq 0 ]] || { err "Please run as root (sudo)."; exit 1; }; }

is_ip4() { local IFS=. o; [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1; for o in $1; do (( 10#$o <= 255 )) || return 1; done; }
is_port() { [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
is_sni()  { [[ "$1" =~ ^[A-Za-z0-9.-]{1,100}$ ]]; }

# udp_busy PORT — some other socket already holds this UDP port.
udp_busy() { [[ -n "$(ss -Hlnu "sport = :$1" 2>/dev/null)" ]]; }
free_port() { local p; while :; do p=$(rand 20000 60000); udp_busy "$p" || { echo "$p"; return; }; done; }

public_ip() {
  local ip
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)"
  case "$ip" in ""|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*)
    ip="$(curl -4 -fsS -m 6 https://api.ipify.org 2>/dev/null)" ;;
  esac
  is_ip4 "$ip" && echo "$ip"
}

# ---------------------------------------------------------------- module ----

module_ok() { [[ "$(modinfo -F version amneziawg 2>/dev/null)" == 3.* ]]; }

pkg_install() {
  if command -v apt-get >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y "$@"
  elif command -v dnf >/dev/null; then dnf install -y "$@"
  else return 1; fi
}

install_build_deps() {
  local k; k="$(uname -r)"
  [[ -e "/lib/modules/$k/build/Makefile" ]] && command -v dkms >/dev/null &&
    command -v gcc >/dev/null && command -v make >/dev/null && return 0
  echo "Installing the build tools and kernel headers (a few minutes)..."
  if command -v apt-get >/dev/null; then
    apt-get -o DPkg::Lock::Timeout=300 update >/dev/null 2>&1 || warn "apt update failed; trying the cached lists"
    pkg_install dkms build-essential "linux-headers-$k" || return 1
    # Headers for future kernels, so DKMS can rebuild after an upgrade. Best effort.
    pkg_install "linux-headers-generic" >/dev/null 2>&1 ||
      pkg_install "linux-headers-$(dpkg --print-architecture)" >/dev/null 2>&1 || true
  else
    pkg_install dkms gcc make "kernel-devel-$k" || return 1
  fi
}

# build_stack compiles the wg tool and the module from the vendored sources.
build_stack() {
  [[ -x "$WG" ]] && module_ok && return 0
  [[ -f "$ARCHIVE" ]] || { err "missing $ARCHIVE — download the whole project again."; return 1; }
  if [[ "$(systemd-detect-virt -c 2>/dev/null)" =~ ^(openvz|lxc|lxc-libvirt)$ ]]; then
    err "This server is a container (OpenVZ/LXC): it cannot load kernel modules. Use the aestun tunnel."
    return 1
  fi
  install_build_deps || { err "Could not install dkms/gcc/kernel headers for $(uname -r)."; return 1; }
  local tmp; tmp="$(mktemp -d)" || return 1
  tar -xJf "$ARCHIVE" -C "$tmp" || { rm -rf "${tmp:?}"; err "damaged archive"; return 1; }

  echo "Building the control tool..."
  make -C "$tmp/tools" -j"$(nproc)" wg >"$tmp/tools.log" 2>&1 && install -m 0755 "$tmp/tools/wg" "$WG" ||
    { tail -15 "$tmp/tools.log" >&2; rm -rf "${tmp:?}"; err "the control tool did not build"; return 1; }

  if ! module_ok; then
    echo "Building the kernel module..."
    local src="/usr/src/amneziawg-$MODVER"
    dkms remove -m amneziawg -v "$MODVER" --all >/dev/null 2>&1 || true
    rm -rf "${src:?}"; mkdir -p "$src"
    cp -a "$tmp/module/." "$src/"
    sed -i "s/^PACKAGE_VERSION=.*/PACKAGE_VERSION=\"$MODVER\"/" "$src/dkms.conf"
    if ! { dkms add -m amneziawg -v "$MODVER" && dkms build -m amneziawg -v "$MODVER" &&
           dkms install -m amneziawg -v "$MODVER" --force; } >"$tmp/dkms.log" 2>&1; then
      tail -25 "$tmp/dkms.log" >&2
      cp "$tmp/dkms.log" /tmp/aestun-kernel-build.log
      rm -rf "${tmp:?}"
      err "the kernel module did not build (full log: /tmp/aestun-kernel-build.log)"
      return 1
    fi
  fi
  rm -rf "${tmp:?}"
  load_module || { err "the module was built but will not load (Secure Boot? see: dmesg | tail)"; return 1; }
  msg "Kernel module ready ($(modinfo -F version amneziawg 2>/dev/null))."
}

load_module() {
  # An older module that is already loaded would answer with the wrong protocol.
  local have; have="$(cat /sys/module/amneziawg/version 2>/dev/null || true)"
  if [[ -n "$have" && "$have" != 3.* ]]; then
    modprobe -r amneziawg 2>/dev/null || { err "an older amneziawg ($have) is in use; reboot first"; return 1; }
  fi
  modprobe amneziawg 2>/dev/null
}

# ------------------------------------------------------- keys and config ----

# gen_params prints the disguise values both ends must share.
gen_params() {
  local s1 s2
  s1=$(rand 32 110)
  while s2=$(rand 32 110); (( s1 + 148 == s2 + 92 )); do :; done
  printf 'S1=%s\nS2=%s\nS3=%s\nS4=%s\n' "$s1" "$s2" "$(rand 16 48)" "$(rand 16 24)"
  # One value per message type, each from its own quarter, in random order. Single values
  # (not ranges) keep a data packet from ever being mistaken for a handshake.
  local -a v=("$(rand 5 500000000)" "$(rand 500000001 1000000000)" "$(rand 1000000001 1500000000)" "$(rand 1500000001 2147483000)")
  local i j t; for i in 3 2 1; do j=$(rand 0 "$i"); t=${v[i]}; v[i]=${v[j]}; v[j]=$t; done
  printf 'H1=%s\nH2=%s\nH3=%s\nH4=%s\n' "${v[@]}"
  printf 'HPK=%s\n' "$(head -c32 /dev/urandom | base64)"
}

# write_config writes env and awg.conf from the KT_* variables.
write_config() {
  umask 077
  mkdir -p "$DIR" || return 1
  cat > "$ENV_FILE" <<EOF
ROLE=$KT_ROLE
PORT=$KT_PORT
LPORT=$KT_LPORT
PEER_HOST=$KT_PEER_HOST
MTU=${KT_MTU:-1300}
ROTATE_MIN=${KT_ROTATE_MIN:-15}
DISGUISE=${KT_DISGUISE:-random}
SNI=${KT_SNI:-www.bing.com}
SWITCH=0
EOF
  {
    echo "[Interface]"
    echo "PrivateKey = $KT_PRIV"
    echo "ListenPort = $([[ $KT_ROLE == a ]] && echo "$KT_LPORT" || echo "$KT_PORT")"
    echo "Jc = $(rand 3 5)"
    echo "Jmin = 64"
    echo "Jmax = 256"
    local k; for k in S1 S2 S3 S4 H1 H2 H3 H4; do local n="KT_$k"; echo "$k = ${!n}"; done
    echo "HeaderProtectionKey = $KT_HPK"
    echo "ContentPaddingAddition = 0-48"
    echo "RandomTrailers = on"
    echo "RekeyAfterTime = 100-140"
    echo "KeepaliveTimeout = 8-12"
    echo
    echo "[Peer]"
    echo "PublicKey = $KT_PEER_PUB"
    echo "PresharedKey = $KT_PSK"
    echo "PersistentKeepalive = 20-30"
    if [[ $KT_ROLE == a ]]; then
      echo "Endpoint = $KT_PEER_HOST:$KT_PORT"
      echo "AllowedIPs = $IP_B/32"
    else
      echo "AllowedIPs = $IP_A/32"
    fi
  } > "$CONF"
}

# The token carries everything the second server needs, including its private key.
make_token() { # ROLE PRIV PEER_PUB PSK PORT PEER_HOST
  {
    printf 'ROLE=%s\nPRIV=%s\nPEER_PUB=%s\nPSK=%s\nPORT=%s\nPEER_HOST=%s\n' "$@"
    local k; for k in S1 S2 S3 S4 H1 H2 H3 H4 HPK; do local n="KT_$k"; printf '%s=%s\n' "$k" "${!n}"; done
  } | base64 -w0 | sed 's/^/aek1./'
}

# read_token TOKEN — sets the KT_* variables. Nothing is evaluated: every line is matched.
read_token() {
  local body line k v seen=" "
  [[ "$1" == aek1.* ]] || { err "That is not a kernel tunnel token (it starts with aek1.)."; return 1; }
  body="$(printf '%s' "${1#aek1.}" | base64 -d 2>/dev/null)" || { err "the token is damaged"; return 1; }
  while read -r line; do
    k="${line%%=*}"; v="${line#*=}"
    case "$k" in
      ROLE) [[ "$v" =~ ^[ab]$ ]] ;;
      PRIV|PEER_PUB|PSK|HPK) [[ "$v" =~ ^[A-Za-z0-9+/]{43}=$ ]] ;;
      PORT) is_port "$v" ;;
      PEER_HOST) [[ -z "$v" ]] || is_ip4 "$v" ;;
      S1|S2|S3|S4|H1|H2|H3|H4) [[ "$v" =~ ^[0-9]{1,10}$ ]] ;;
      *) false ;;
    esac || { err "the token is damaged"; return 1; }
    printf -v "KT_$k" '%s' "$v"
    seen+="$k "
  done <<< "$body"
  for k in ROLE PRIV PEER_PUB PSK PORT PEER_HOST HPK S1 S2 S3 S4 H1 H2 H3 H4; do
    [[ "$seen" == *" $k "* ]] || { err "the token is incomplete — copy the whole line"; return 1; }
  done
}

# ----------------------------------------------------------------- setup ----

setup_new() { # ROLE PEER_OR_OWN_IP PORT — prints the token for the other server
  local role="$1" host="$2" port="$3" priv pub oprv opub psk line
  build_stack || return 1
  priv="$("$WG" genkey)"; pub="$(printf '%s' "$priv" | "$WG" pubkey)"
  oprv="$("$WG" genkey)"; opub="$(printf '%s' "$oprv" | "$WG" pubkey)"
  psk="$("$WG" genpsk)"
  # Split at the first "=" only: "read" with IFS== would drop the "=" that ends a base64 key.
  while read -r line; do printf -v "KT_${line%%=*}" '%s' "${line#*=}"; done <<< "$(gen_params)"

  local other peer_host="" other_peer_host=""
  if [[ $role == a ]]; then other=b; peer_host="$host"; else other=a; other_peer_host="$host"; fi
  KT_ROLE=$role KT_PORT=$port KT_PRIV=$priv KT_PEER_PUB=$opub KT_PSK=$psk
  KT_PEER_HOST=$peer_host
  KT_LPORT=$port; [[ $role == a ]] && KT_LPORT=$(free_port)
  write_config || return 1
  make_token "$other" "$oprv" "$pub" "$psk" "$port" "$other_peer_host" > "$DIR/peer.token"
  start_service || return 1
  echo
  printf '%sRun this on the OTHER server%s (the token is a secret; do not post it):\n\n' "$B" "$N"
  printf '  aestun kernel join %s\n\n' "$(cat "$DIR/peer.token")"
}

setup_join() { # TOKEN
  read_token "$1" || return 1
  if [[ $KT_ROLE == b ]] && udp_busy "$KT_PORT" && ! ip link show "$IFACE" >/dev/null 2>&1; then
    err "UDP port $KT_PORT is already used on this server. Make a new token with another port."
    return 1
  fi
  [[ $KT_ROLE == a && -z "$KT_PEER_HOST" ]] && { err "the token has no server address"; return 1; }
  build_stack || return 1
  KT_LPORT=$KT_PORT; [[ $KT_ROLE == a ]] && KT_LPORT=$(free_port)
  write_config || return 1
  rm -f "$DIR/peer.token"
  start_service || return 1
  msg "This server is set up. Check with: aestun kernel test"
}

wizard() {
  if [[ -f "$ENV_FILE" ]]; then
    warn "A kernel tunnel is already set up; continuing replaces it (both servers need the new token)."
    [[ "$(ask 'Continue? (y/N)')" =~ ^[yY]$ ]] || return 0
  fi
  local tok; tok="$(ask 'Paste the token from the other server, or press Enter to create one')" || return 1
  if [[ -n "$tok" ]]; then setup_join "${tok##* }"; return; fi

  printf '\n  1) This is the Iran server\n  2) This is the outside (Germany) server\n'
  local c role host port def
  c="$(ask 'Choose' '1')" || return 1
  [[ $c == 2 ]] && role=b || role=a
  if [[ $role == a ]]; then host="$(ask 'Public IPv4 of the Germany server')" || return 1
  else def="$(public_ip)"; host="$(ask 'Public IPv4 of THIS server' "$def")" || return 1; fi
  is_ip4 "$host" || { err "an IPv4 address is needed"; return 1; }
  while :; do
    port="$(ask 'UDP port on the Germany server' '2087')" || return 1
    is_port "$port" || { warn "1-65535"; continue; }
    if [[ $role == b ]] && udp_busy "$port" && ! ip link show "$IFACE" >/dev/null 2>&1; then
      warn "UDP port $port is already used on this server."; continue
    fi
    break
  done
  setup_new "$role" "$host" "$port"
}

start_service() {
  cat > "$UNIT" <<EOF
[Unit]
Description=aestun in-kernel tunnel (AmneziaWG)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/env bash $SELF run
ExecStopPost=/usr/bin/env bash $SELF down
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable aestun-kernel >/dev/null 2>&1
  systemctl restart aestun-kernel || { err "the service did not start: journalctl -u aestun-kernel -n 30"; return 1; }
  local i; for i in 1 2 3 4 5 6 7 8 9 10; do ip link show "$IFACE" >/dev/null 2>&1 && break; sleep 0.5; done
  ip link show "$IFACE" >/dev/null 2>&1 || { err "the interface did not come up: journalctl -u aestun-kernel -n 30"; return 1; }
  msg "Kernel tunnel is running on $IFACE."
}

# --------------------------------------------------------------- runtime ----

load_env() { [[ -f "$ENV_FILE" ]] || { err "not set up yet"; return 1; }; . "$ENV_FILE"; }
set_env() { sed -i "s|^$1=.*|$1=$2|" "$ENV_FILE"; }

# old_listeners prints "tcp PORT ADDR" for services bound to an aestun tunnel address that
# still exists, so the same service also answers on this tunnel's address.
old_listeners() {
  local addr
  for addr in 10.8.0.2 10.10.0.2; do
    [[ -n "$(ip -4 -o addr show to "$addr/32" 2>/dev/null)" ]] || continue
    ss -Hlnt "src $addr" 2>/dev/null | awk -v a="$addr" '{n=split($4,p,":"); print "tcp", p[n], a}'
    ss -Hlnu "src $addr" 2>/dev/null | awk -v a="$addr" '{n=split($4,p,":"); print "udp", p[n], a}'
  done
}

# ruleset writes the whole nftables table; loading it is atomic.
ruleset() {
  local cur ports=""
  echo "table ip $TABLE"
  echo "delete table ip $TABLE"
  echo "table ip $TABLE {"
  # WireGuard marks its handshakes DSCP AF41 (and junk packets get random bits): a tell-tale
  # that survives the disguise. Send everything with a plain TOS byte.
  echo "  chain plain { type filter hook output priority mangle; policy accept;"
  if [[ $ROLE == a ]]; then
    echo "    ip daddr $PEER_HOST udp dport $PORT ip dscp set cs0 ip ecn set not-ect; }"
  else
    echo "    udp sport $PORT ip dscp set cs0 ip ecn set not-ect; }"
  fi
  if [[ $ROLE == a ]]; then
    cur="$(cat "$RUN/port" 2>/dev/null || echo "$LPORT")"
    ports="$(awk '{print $1}' "$RUN/old" 2>/dev/null | tr '\n' ' ')$cur"
    ports="$(printf '%s\n' $ports | sort -un | paste -sd, -)"
    if [[ "$cur" != "$LPORT" ]]; then
      echo "  chain rot_out { type filter hook output priority raw; policy accept;"
      echo "    ip daddr $PEER_HOST udp dport $PORT udp sport $LPORT udp sport set $cur; }"
    fi
    # After conntrack has matched the reply, hand it to the real socket. The UDP checksum is
    # cleared (0 = none in IPv4): kernel 7.0 rejected the rewritten packets for a bad one, and
    # WireGuard authenticates every packet itself.
    echo "  chain rot_in { type filter hook prerouting priority mangle; policy accept;"
    echo "    ip saddr $PEER_HOST udp sport $PORT udp dport { $ports } udp dport set $LPORT udp checksum set 0; }"
    if [[ $SWITCH == 1 && ${PATH_DOWN:-0} == 0 ]]; then
      echo "  chain sw_out { type nat hook output priority -100; policy accept;"
      echo "    ip daddr { $OLD_PEERS } meta l4proto { tcp, udp } dnat to $IP_B; }"
      echo "  chain sw_post { type nat hook postrouting priority srcnat; policy accept;"
      echo "    oifname \"$IFACE\" ip saddr != $IP_A snat to $IP_A; }"
    fi
  else
    echo "  chain also_in { type nat hook prerouting priority dstnat; policy accept;"
    local proto port addr
    while read -r proto port addr; do
      is_port "$port" && echo "    iifname \"$IFACE\" ip daddr $IP_B $proto dport $port dnat to $addr;"
    done <<< "$(old_listeners | sort -u)"
    echo "  }"
  fi
  echo "}"
}

apply_rules() {
  local new rc=0
  # The service and a menu command may both get here: one at a time, on the settings as
  # they are now, so that an older copy can never overwrite a newer one.
  exec 9>"$RUN/lock" && flock -w 15 9 || return 1
  [[ -f "$ENV_FILE" ]] && . "$ENV_FILE"
  new="$(ruleset)"
  if [[ "${1:-}" == force || "$new" != "$(cat "$RUN/rules" 2>/dev/null)" ]]; then
    printf '%s\n' "$new" > "$RUN/rules.new"
    if nft -f "$RUN/rules.new"; then mv "$RUN/rules.new" "$RUN/rules"
    else err "nftables rules did not load"; rc=1; fi
  fi
  exec 9>&-
  return $rc
}

# old_tunnel_present — this server still has a route into the aestun tunnel.
old_tunnel_present() { ip -4 route show 2>/dev/null | grep -qE '^10\.(8|10)\.0\.'; }

fw() { # add|del — accept the tunnel in the host firewall
  command -v iptables >/dev/null || return 0
  local -a rules=("-i $IFACE -j ACCEPT")
  [[ $ROLE == b ]] && rules+=("-p udp --dport $PORT -j ACCEPT")
  local r
  for r in "${rules[@]}"; do
    # shellcheck disable=SC2086
    while iptables -w -D INPUT $r 2>/dev/null; do :; done
    # shellcheck disable=SC2086
    [[ $1 == add ]] && iptables -w -I INPUT $r
  done
}

signature() { # sets or clears the QUIC Initial sent before each handshake (Iran side)
  [[ $ROLE == a && $DISGUISE == quic ]] || return 0
  local bin pkt=""
  for bin in /usr/local/bin/aestun "$HERE/aestun-linux-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"; do
    # An older binary would treat the unknown word as "start the tunnel": look first.
    [[ -x "$bin" ]] && grep -qa 'quic-initial' "$bin" || continue
    pkt="$(timeout 5 "$bin" quic-initial "$SNI" 2>/dev/null)"
    [[ "$pkt" == "<b 0x"* ]] && break
  done
  if [[ "$pkt" == "<b 0x"* ]]; then "$WG" set "$IFACE" i1 "$pkt"
  else warn "quic disguise needs the current aestun binary; running without it"; fi
}

up() {
  load_env || return 1
  mkdir -p "$RUN"; rm -f "$RUN/port" "$RUN/old" "$RUN/rules"
  load_module || { err "cannot load the amneziawg module (after a kernel upgrade: dkms autoinstall)"; return 1; }
  ip link del "$IFACE" 2>/dev/null || true
  ip link add "$IFACE" type amneziawg || return 1
  "$WG" setconf "$IFACE" "$CONF" || { ip link del "$IFACE"; return 1; }
  ip addr add "$([[ $ROLE == a ]] && echo $IP_A || echo $IP_B)/24" dev "$IFACE"
  # Signature and rules first: the first handshake leaves the moment the link comes up.
  source_on
  signature
  fw add
  [[ $ROLE == a && $ROTATE_MIN != 0 ]] && free_port > "$RUN/port"
  apply_rules force || return 1
  ip link set "$IFACE" mtu "$MTU" txqueuelen 1000 up
}

down() {
  [[ -f "$ENV_FILE" ]] && . "$ENV_FILE" && fw del
  source_off
  nft delete table ip "$TABLE" 2>/dev/null
  ip link del "$IFACE" 2>/dev/null
  rm -rf "${RUN:?}"
  return 0
}

# The Iran server may have several addresses: SRC says which one the tunnel leaves from. The
# socket is the kernel's, so it is chosen by marking its packets and routing the mark.
SRC_MARK=0x7e58
SRC_TABLE=30078
source_off() {
  ip rule del fwmark "$SRC_MARK" lookup "$SRC_TABLE" 2>/dev/null
  ip route flush table "$SRC_TABLE" 2>/dev/null
}
source_on() {
  source_off
  [[ $ROLE == a && -n "${SRC:-}" ]] || return 0
  local to r dev via
  to="$(getent ahostsv4 "$PEER_HOST" | awk '{print $1; exit}')"
  r="$(ip -4 route get "$to" from "$SRC" 2>/dev/null)"
  dev="$(sed -n 's/.* dev \([^ ]*\).*/\1/p' <<< "$r" | head -1)"
  via="$(sed -n 's/.* via \([^ ]*\).*/\1/p' <<< "$r" | head -1)"
  [[ -n "$dev" ]] || { warn "no route from $SRC: using the default address"; return 0; }
  ip route replace default ${via:+via "$via"} dev "$dev" src "$SRC" table "$SRC_TABLE" &&
    ip rule add fwmark "$SRC_MARK" lookup "$SRC_TABLE" &&
    "$WG" set "$IFACE" fwmark "$SRC_MARK" || { source_off; warn "could not select $SRC: using the default address"; }
}

set_src() { # IP | off
  load_env || return 1
  [[ $ROLE == a ]] || { err "run this on the Iran server (it is the side that dials)"; return 1; }
  local v="${1:-}"
  if [[ "$v" == off ]]; then v=""
  elif ! is_ip4 "$v" || ! ip -4 -o addr show | grep -qF " $v/"; then
    err "use: src IP (one of this server's addresses) | off"; return 1
  fi
  if grep -q '^SRC=' "$ENV_FILE"; then set_env SRC "$v"; else echo "SRC=$v" >> "$ENV_FILE"; fi
  systemctl restart aestun-kernel && msg "Source address: ${v:-default}"
}

# rotate moves to a new source port. The old one stays accepted until the other server has
# followed (one round trip), so nothing is lost.
rotate() {
  local now old; now=$(date +%s)
  old="$(cat "$RUN/port" 2>/dev/null || echo "$LPORT")"
  { awk -v t="$now" '$2 > t' "$RUN/old" 2>/dev/null; echo "$old $((now + 120))"; } > "$RUN/old.new"
  mv "$RUN/old.new" "$RUN/old"
  free_port > "$RUN/port"
  apply_rules || return 1
  signature
  ping -c1 -W1 "$IP_B" >/dev/null 2>&1 &   # tell the other end about the new port at once
}

received() { "$WG" show "$IFACE" transfer 2>/dev/null | awk '{print $2; exit}'; }

# repair puts back what a firewall reload may have flushed.
repair() {
  nft list table ip "$TABLE" >/dev/null 2>&1 || apply_rules force
  command -v iptables >/dev/null && ! iptables -w -C INPUT -i "$IFACE" -j ACCEPT 2>/dev/null && fw add
  return 0
}

run() {
  up || exit 1
  trap 'exit 0' TERM INT
  # KT_TICK, KT_ROTATE_SEC and KT_STALL only shorten the timers for the tests.
  local now next last_rx rx last_change last_heard base=${KT_STALL:-60} stall period
  # Forwards can only be switched after a ping got through, so with SWITCH=1 pings do work.
  local probe_at=0 pings_work=${SWITCH:-0} alive
  stall=$base; PATH_DOWN=0
  now=$(date +%s); last_change=$now; last_heard=$now; last_rx=$(received)
  period=${KT_ROTATE_SEC:-$(( ${ROTATE_MIN:-15} * 60 ))}
  next=$(( now + period * $(rand 70 130) / 100 ))
  while :; do
    sleep "${KT_TICK:-5}" & wait $!
    . "$ENV_FILE"
    ip link show "$IFACE" >/dev/null 2>&1 || { err "interface disappeared; restarting"; exit 1; }
    now=$(date +%s)
    if [[ $ROLE == a ]]; then
      # A ping through the tunnel proves both directions; counting received bytes alone
      # would miss a path that is blocked only from here to the other server.
      alive=0
      if (( now >= probe_at )); then
        if ping -c1 -W3 "$IP_B" >/dev/null 2>&1; then alive=1; pings_work=1; fi
        probe_at=$(( now + $(rand 10 20) ))
        now=$(date +%s)
      fi
      # If the other server never answers pings (they are switched off there), count bytes.
      rx=$(received)
      if (( pings_work == 0 )) && [[ "$rx" != "$last_rx" ]]; then alive=1; fi
      last_rx=$rx
      if (( alive )); then
        last_change=$now; last_heard=$now; stall=$base
        [[ $PATH_DOWN == 1 ]] && echo "the kernel path answers again"
        PATH_DOWN=0
      elif [[ $SWITCH == 1 && $PATH_DOWN == 0 ]] && (( now - last_heard >= ${KT_FAILBACK:-90} )) && old_tunnel_present; then
        echo "kernel path silent for $((now - last_heard))s — port forwards go back to aestun until it answers"
        PATH_DOWN=1
      fi
    fi
    if [[ $ROLE == a && $ROTATE_MIN != 0 ]]; then
      if (( now >= next )); then
        rotate; next=$(( now + period * $(rand 70 130) / 100 ))
      elif (( now - last_change >= stall )); then
        # Nothing has arrived: this address/port pair may be blocked. Try another one.
        echo "nothing received for $((now - last_change))s — changing the source port"
        rotate; last_change=$now; stall=$(( stall * 2 > 300 ? 300 : stall * 2 ))
      fi
    fi
    apply_rules
    repair
  done
}

# --------------------------------------------------------------- commands ----

status() {
  load_env || return 1
  if ! ip link show "$IFACE" >/dev/null 2>&1; then warn "not running (systemctl status aestun-kernel)"; return 1; fi
  local hs now; hs="$("$WG" show "$IFACE" latest-handshakes | awk '{print $2; exit}')"; now=$(date +%s)
  if [[ "${hs:-0}" == 0 ]]; then warn "no handshake yet with the other server"
  elif (( now - hs > 200 )); then warn "last handshake $((now - hs))s ago — the path looks blocked"
  else msg "connected (handshake $((now - hs))s ago)"; fi
  "$WG" show "$IFACE" transfer | awk '{printf "  received %.1f MB, sent %.1f MB\n", $2/1048576, $3/1048576}'
  if [[ $ROLE == a ]]; then
    echo "  Iran side $IP_A -> $PEER_HOST:$PORT/udp   source port now: $(cat "$RUN/port" 2>/dev/null || echo "$LPORT")"
    echo "  disguise: $DISGUISE$([[ $DISGUISE == quic ]] && echo " ($SNI)")   port change: every ${ROTATE_MIN} min (0 = off)"
    local via=no
    if [[ $SWITCH == 1 ]]; then
      via="yes"; nft list chain ip "$TABLE" sw_out >/dev/null 2>&1 || via="yes, but back on aestun for now (kernel path is silent)"
    fi
    echo "  existing port forwards use this tunnel: $via"
  else
    echo "  outside side $IP_B, listening on $PORT/udp"
  fi
}

test_tunnel() {
  load_env || return 1
  local peer; [[ $ROLE == a ]] && peer=$IP_B || peer=$IP_A
  ping -c 10 -i 0.3 -W 2 "$peer"
  status
}

set_switch() { # 0|1
  load_env || return 1
  [[ $ROLE == a ]] || { err "run this on the Iran server"; return 1; }
  if [[ $1 == 1 ]] && ! ping -c3 -W2 "$IP_B" >/dev/null 2>&1; then
    err "the kernel tunnel does not answer yet; port forwards stay where they are."; return 1
  fi
  set_env SWITCH "$1"; SWITCH=$1
  apply_rules force || return 1
  if [[ $1 == 1 ]]; then msg "New connections of your port forwards now go through the kernel tunnel."
  else msg "Port forwards are back on the aestun tunnel."; fi
}

set_disguise() { # random | quic [SNI]
  load_env || return 1
  [[ $ROLE == a ]] || { err "run this on the Iran server (it is the side that speaks first)"; return 1; }
  case "${1:-}" in
    random) set_env DISGUISE random ;;
    quic) local s="${2:-$SNI}"; is_sni "$s" || { err "bad server name"; return 1; }
          set_env DISGUISE quic; set_env SNI "$s" ;;
    *) err "use: random | quic [server-name]"; return 1 ;;
  esac
  systemctl restart aestun-kernel && msg "Disguise is now: $1"
}

set_rotate() {
  load_env || return 1
  [[ $ROLE == a ]] || { err "run this on the Iran server"; return 1; }
  [[ "${1:-}" =~ ^[0-9]{1,4}$ ]] || { err "minutes, 0 to switch off"; return 1; }
  set_env ROTATE_MIN "$1"
  systemctl restart aestun-kernel && msg "Port change: every $1 minutes (0 = off)."
}

uninstall() {
  [[ "${1:-}" == -y || "$(ask 'Remove the kernel tunnel? (y/N)')" =~ ^[yY]$ ]] || return 0
  systemctl disable --now aestun-kernel >/dev/null 2>&1
  down
  rm -f "$UNIT"; rm -rf "${DIR:?}"
  systemctl daemon-reload
  dkms remove -m amneziawg -v "$MODVER" --all >/dev/null 2>&1
  modprobe -r amneziawg 2>/dev/null
  rm -rf "/usr/src/amneziawg-$MODVER" "$WG"
  msg "Kernel tunnel removed. The aestun tunnel was not touched."
}

menu() {
  while :; do
    printf '\n%s== Kernel tunnel (AmneziaWG, layered) ==%s\n' "$B$C" "$N"
    [[ -f "$ENV_FILE" ]] && status
    cat <<EOF

  1) Set up (create a token, or paste one)
  2) Test (ping the other server)
  3) Use it for the existing port forwards   (Iran)
  4) Put port forwards back on aestun        (Iran)
  5) Disguise: random or QUIC                (Iran)
  6) Source port change interval             (Iran)
  7) Show the token for the other server
  8) Restart
  9) Log
  u) Uninstall
  0) Back
EOF
    local c; c="$(ask 'Choose')" || return 0
    case "$c" in
      1) wizard ;;
      2) test_tunnel ;;
      3) set_switch 1 ;;
      4) set_switch 0 ;;
      5) c="$(ask 'random or quic' 'random')"
         if [[ $c == quic ]]; then set_disguise quic "$(ask 'Server name to show' 'www.bing.com')"
         else set_disguise "$c"; fi ;;
      6) set_rotate "$(ask 'Minutes (0 = off)' '15')" ;;
      7) if [[ -f "$DIR/peer.token" ]]; then echo "aestun kernel join $(cat "$DIR/peer.token")"
         else warn "no token here: it is shown on the server where the tunnel was created"; fi ;;
      8) systemctl restart aestun-kernel && msg restarted ;;
      9) journalctl -u aestun-kernel -n 40 --no-pager ;;
      u) uninstall ;;
      0) return 0 ;;
    esac
  done
}

main() {
  need_root
  case "${1:-menu}" in
    menu) menu ;;
    setup) wizard ;;
    prepare) build_stack ;; # build and load the module only ("aestun test")
    src) set_src "${2:-}" ;;
    new) # new a|b IP PORT — without questions
      [[ "${2:-}" =~ ^[ab]$ ]] && is_ip4 "${3:-}" && is_port "${4:-}" || { err "use: kernel new a|b IP PORT"; return 1; }
      setup_new "$2" "$3" "$4" ;;
    join) setup_join "${2:-}" ;;
    status) status ;;
    test) test_tunnel ;;
    switch) set_switch 1 ;;
    back) set_switch 0 ;;
    disguise) set_disguise "${2:-}" "${3:-}" ;;
    rotate) set_rotate "${2:-}" ;;
    uninstall) uninstall "${2:-}" ;;
    run) run ;;
    up) up ;;
    down) down ;;
    *) err "use: setup | join TOKEN | status | test | switch | back | disguise | rotate | src | uninstall" ; return 1 ;;
  esac
}

main "$@"
