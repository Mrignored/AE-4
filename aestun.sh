#!/usr/bin/env bash
# =============================================================================
#  aestun.sh — one file: installer + manager + live monitor + zapret + build.
#
#    sudo ./aestun.sh              # management menu (default)
#    sudo ./aestun.sh install      # interactive installer (run on each server)
#    ./aestun.sh build [amd64|arm64]   # cross-compile a static binary (dev machine)
#    ./aestun.sh zap-rule {add|del|rearm} [NAME]   # NFQUEUE helper, invoked by systemd
#    sudo ./aestun.sh peer ...      # multi-location: one foreign <-> many Iran servers
#
#  Replaces the former install.sh / menu.sh / lib.sh / build.sh / zapret-rules.sh.
# =============================================================================
set -uo pipefail

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SELF="${LIB_DIR}/$(basename "${BASH_SOURCE[0]}")"
MGR_DST="/usr/local/sbin/aestun-mgr"   # where install copies this script so systemd can call it
# ----------------------------------------------------------------- paths / consts
BIN_DST="/usr/local/bin/aestun"
CONF_DIR="/etc/aestun"
CONF="${CONF_DIR}/config.json"
SERVICE="/etc/systemd/system/aestun.service"
STATS="/run/aestun/stats.json"
DPI_LOG="/var/log/aestun/dpi.jsonl"
SYSCTL_FILE="/etc/sysctl.d/99-aestun.conf"
BBR_MODCONF="/etc/modules-load.d/aestun-bbr.conf"
ZAPRET_DIR="/opt/zapret"
ZAP_BIN="${ZAPRET_DIR}/nfq/nfqws"   # built from source (upstream ships no prebuilt binaries)
ZAP_SERVICE="/etc/systemd/system/aestun-zapret.service"
ZAP_RULES="/etc/aestun/zapret-rules.sh"

# ------------------------------------------------------------------------- colors
if [[ -t 1 ]]; then
  R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; B=$'\e[34m'; C=$'\e[36m'; W=$'\e[97m'; D=$'\e[2m'; BOLD=$'\e[1m'; N=$'\e[0m'
else
  R=""; G=""; Y=""; B=""; C=""; W=""; D=""; BOLD=""; N=""
fi

msg()  { printf '%s\n' "${G}[OK]${N} $*"; }
warn() { printf '%s\n' "${Y}[!]${N} $*"; }
err()  { printf '%s\n' "${R}[X]${N} $*" >&2; }
hdr()  { printf '\n%s\n' "${BOLD}${C}== $* ==${N}"; }
pause(){ printf '\n%s' "${D}Press Enter to continue...${N}"; read -r _; }

# ------------------------------------------------------------- shell commands
# "aestun" and "dokodemo" from anywhere. The project is copied to APP_DIR, so the commands keep
# working after the downloaded folder is deleted.
APP_DIR="/opt/aestun"
CMD_DIR="/usr/local/sbin"   # searched before /usr/local/bin, where the "aestun" binary lives

install_shortcuts() {
  [[ $EUID -eq 0 ]] || return 0
  # Refresh the copy only from a real project folder, and only the project's own files: the
  # script may have been run from a directory that holds other things too.
  if grep -qx 'module aestun' "${LIB_DIR}/go.mod" 2>/dev/null && [[ ! "$LIB_DIR" -ef "$APP_DIR" ]]; then
    local new="${APP_DIR}.new" old="${APP_DIR}.old" f
    rm -rf "${new:?}" "${old:?}"
    mkdir -p "$new" || return 1
    for f in "$LIB_DIR"/*.go "$LIB_DIR"/go.mod "$LIB_DIR"/go.sum "$LIB_DIR"/vendor "$LIB_DIR"/test \
             "$LIB_DIR"/aestun.sh "$LIB_DIR"/aestun-mp.sh "$LIB_DIR"/aestun-watch.sh \
             "$LIB_DIR"/dokodemo.sh "$LIB_DIR"/ss2022.sh "$LIB_DIR"/aestun.service \
             "$LIB_DIR"/kernel.sh "$LIB_DIR"/third_party \
             "$LIB_DIR"/config.*.json "$LIB_DIR"/*.md "$LIB_DIR"/SHA256SUMS "$LIB_DIR"/aestun-linux-*; do
      [[ -e "$f" ]] || continue
      cp -a "$f" "$new/" || { warn "could not copy the project to ${APP_DIR}"; rm -rf "${new:?}"; return 1; }
    done
    [[ ! -d "$APP_DIR" ]] || mv "$APP_DIR" "$old" || return 1
    mv "$new" "$APP_DIR" || return 1
    rm -rf "${old:?}"
  fi
  [[ -f "${APP_DIR}/aestun.sh" ]] || return 0
  mkdir -p "$CMD_DIR"
  cat > "${CMD_DIR}/aestun" <<EOF
#!/bin/sh
# Written by aestun.sh. Bare or with a menu command it is the manager; anything else
# (-config, keygen, dpi-report, ...) goes to the tunnel binary.
case "\${1-}" in
  kernel) shift; exec bash ${APP_DIR}/kernel.sh "\$@" ;;
  ""|menu|test|install|token|status|uninstall|upgrade|peer|ws|reverse|zapret-strategy|build|help|-h|--help)
    exec bash ${APP_DIR}/aestun.sh "\$@" ;;
esac
exec ${BIN_DST} "\$@"
EOF
  cat > "${CMD_DIR}/dokodemo" <<EOF
#!/bin/sh
# Written by aestun.sh.
exec bash ${APP_DIR}/dokodemo.sh "\$@"
EOF
  chmod 755 "${CMD_DIR}/aestun" "${CMD_DIR}/dokodemo"
}

confirm() { local a; [[ "${AESTUN_YES:-0}" == 1 ]] && return 0; printf '%s [y/N]: ' "$1"; read -r a; [[ "$a" =~ ^[yY]$ ]]; }

need_root() { if [[ $EUID -ne 0 ]]; then err "Please run as root (sudo)."; exit 1; fi; }

# svc_active UNIT -> single-word state (active/inactive/failed/...). Avoids the
# double-print you get from `systemctl is-active X || echo Y` when a unit is down.
svc_active() { local s; s="$(systemctl is-active "$1" 2>/dev/null | head -1)"; printf '%s' "${s:-unknown}"; }

# ask "prompt" "default"  -> echoes the entered value (or default). Prompt goes to stderr.
# Returns non-zero on EOF (no TTY / closed stdin) so callers can stop instead of spinning.
ask() {
  local p="$1" d="${2-}" a
  if [[ -n "$d" ]]; then printf '%s%s%s [%s%s%s]: ' "$W" "$p" "$N" "$C" "$d" "$N" >&2
  else printf '%s%s%s: ' "$W" "$p" "$N" >&2; fi
  if ! read -r a; then printf '%s' "$d"; return 1; fi
  printf '%s' "${a:-$d}"
}

# ask_req "prompt" "default"  -> like ask but loops until non-empty.
# Returns non-zero on EOF. NOTE: this runs inside $(...) at call sites, so it can only
# signal via its return code — callers MUST use `x="$(ask_req ...)" || return 1` to abort.
ask_req() {
  local v
  while true; do
    if ! v="$(ask "$1" "${2-}")"; then
      err "No input (EOF/non-interactive stdin)."
      return 1
    fi
    [[ -n "$v" ]] && { printf '%s' "$v"; return 0; }
    err "Value required."
  done
}

# ask_yn "prompt" "Y|N (default)"  -> return 0 for yes.
ask_yn() {
  local p="$1" d="${2:-N}" a hint
  [[ "$d" == Y ]] && hint="Y/n" || hint="y/N"
  printf '%s%s%s [%s]: ' "$W" "$p" "$N" "$hint" >&2; read -r a; a="${a:-$d}"
  [[ "$a" =~ ^[yY]$ ]]
}

# port_owner udp|tcp PORT — the program already listening there, unless it is aestun itself.
port_owner() {
  local f=-Hlnpu; [[ "$1" == tcp ]] && f=-Hlnpt
  ss "$f" "sport = :$2" 2>/dev/null | grep -v '"aestun' | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | head -n 1
}
# busy_ports udp|tcp "P1,P2 ..." — warns about each port another program holds; fails if any.
busy_ports() {
  local p o rc=0
  for p in ${2//,/ }; do
    o="$(port_owner "$1" "$p")"
    [[ -n "$o" ]] || continue
    warn "${1^^} port ${p} is already used by '${o}' on this server: the tunnel cannot start on it."
    rc=1
  done
  return $rc
}
is_port() { [[ "$1" =~ ^[0-9]+$ ]] && (( $1 >= 1 && $1 <= 65535 )); }
is_uint() { [[ "$1" =~ ^[0-9]+$ ]]; }

# ask_int "prompt" "default" -> a non-negative integer; falls back to default on non-numeric input.
ask_int() {
  local p="$1" d="$2" v
  v="$(ask "$p" "$d")" || v="$d"
  if is_uint "$v"; then printf '%s' "$v"; else printf '%s\n' "${Y}  (not a number — using ${d})${N}" >&2; printf '%s' "$d"; fi
}

# ------------------------------------------------------------------- architecture
arch_tag() {
  case "$(uname -m)" in
    x86_64|amd64)  echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *)             echo unknown ;;
  esac
}
zapret_platform() {
  case "$(uname -m)" in
    x86_64|amd64)  echo linux-x86_64 ;;
    aarch64|arm64) echo linux-arm64 ;;
    *)             echo "" ;;
  esac
}

# ----------------------------------------------------------------- read JSON safely
# carrier_endpoint — split the configured peer into host and port, and say whether this
# carrier has a port at all.  Prints:  HOST|PORT|TRANSPORT   (PORT empty for icmp)
#
# The separator is "|" rather than a tab on purpose: a tab is IFS whitespace, so `read`
# collapses a run of them and the empty PORT field of an ICMP peer would silently shift
# TRANSPORT into PORT.
#
# This exists because "${peer##*:}" is wrong on two of the three carriers. On the ICMP
# carrier the peer is a bare address with no colon in it, so that expansion returns the whole
# address — and every caller then went on to build "--dport 91.107.160.35", which iptables
# rejects and nfqws silently mis-parses. An IPv6 peer in bracket form has the same problem in
# reverse. Parse it once, here, and let the callers ask whether there is a port.
carrier_endpoint() {
  local peer transport host port
  peer="$(json_get "$CONF" peer)"
  transport="$(json_get "$CONF" transport)"; transport="${transport:-udp}"
  if [[ "$transport" == "ws" ]]; then
    # The WebSocket carrier is TCP, and "peer" is not what it talks to: the dialling end opens
    # ws.url (or the first ws.connect address — the CDN edge), the listening end only knows its
    # own port. With several connect addresses only the first is matched by host.
    python3 - "$CONF" <<'PY' 2>/dev/null
import json, sys
from urllib.parse import urlparse
c = json.load(open(sys.argv[1])); w = c.get("ws") or {}
host = port = ""
if (c.get("role") == "a") != bool(c.get("reverse")):
    u = urlparse(w.get("url") or "")
    host, port = u.hostname or "", str(u.port or (443 if u.scheme == "wss" else 80))
    conn = str(w.get("connect") or "").replace(",", " ").split()
    if conn:
        a = conn[0]
        if a.startswith("["):
            host, rest = a[1:a.find("]")], a[a.find("]") + 1:]
            port = rest[1:] if rest.startswith(":") else port
        elif a.count(":") == 1:
            host, port = a.split(":")
        else:
            host = a
else:
    port = str(c.get("listen", "")).rsplit(":", 1)[-1]
print("%s|%s|ws" % (host, port if port.isdigit() else ""))
PY
    return 0
  fi
  if [[ "$transport" == "icmp" ]]; then
    # ICMP has no ports. Accept the host:port form anyway, because operators copy the peer
    # line across from a UDP config, and just drop the port.
    host="${peer%%:*}"; [[ "$peer" == \[*\]* ]] && host="${peer#\[}" && host="${host%%\]*}"
    printf '%s||%s\n' "$host" "$transport"; return 0
  fi
  if [[ "$peer" == \[*\]:* ]]; then          # [2001:db8::1]:443
    host="${peer#\[}"; host="${host%%\]*}"; port="${peer##*:}"
  elif [[ "$peer" == *:* ]]; then            # 1.2.3.4:443
    host="${peer%:*}"; port="${peer##*:}"
  else                                       # no port given: fall back to the listen port
    host="$peer"; port="$(json_get "$CONF" listen)"; port="${port##*:}"
  fi
  [[ "$port" =~ ^[0-9]+$ ]] || port=""
  printf '%s|%s|%s\n' "$host" "$port" "$transport"
}

# zap_ports — every port the carrier can put on a packet to or from the peer, comma-separated: the
# peer port, our listen port and, with keyed hopping on, the whole hop set. The NFQUEUE rules match
# on these; with only the peer port a hopping or rotating tunnel slipped past them.
zap_ports() {
  python3 - "$CONF" <<'PY' 2>/dev/null
import json, sys
try:
    c = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
ports = []
def add(v):
    try:
        p = int(str(v).rsplit(":", 1)[-1])
    except ValueError:
        return
    if 0 < p < 65536 and p not in ports:
        ports.append(p)
if c.get("transport") == "ws":
    # The dialler's carrier port is the URL's (or a connect address's), not the peer's.
    from urllib.parse import urlparse
    w = c.get("ws") or {}
    if w.get("url"):
        u = urlparse(w["url"])
        add(u.port or (443 if u.scheme == "wss" else 80))
    for a in str(w.get("connect") or "").replace(",", " ").split():
        if a.count(":") == 1 or "]:" in a:   # host:port or [v6]:port; a bare host takes the URL's
            add(a)
elif ":" in str(c.get("peer", "")):
    add(c["peer"])
add(c.get("listen", ""))
h = c.get("hop") or {}
if h.get("enabled") and c.get("transport", "udp") == "udp":
    for p in h.get("ports") or []:
        add(p)
print(",".join(map(str, ports[:15])))     # xt_multiport takes at most 15
PY
}

json_get() { # json_get FILE KEY
  local f="$1" k="$2"
  [[ -f "$f" ]] || { echo ""; return; }
  if command -v jq >/dev/null 2>&1; then
    jq -r --arg k "$k" '.[$k] // empty' "$f" 2>/dev/null
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "$f" "$k" <<'PY' 2>/dev/null
import json,sys
try:
    d=json.load(open(sys.argv[1]))
    v=d.get(sys.argv[2],"")
    print("" if v is None else v)
except Exception:
    pass
PY
  else
    # anchored key removal so values containing ":" (host:port) survive
    grep -oE "\"$k\"[[:space:]]*:[[:space:]]*(\"[^\"]*\"|[0-9]+|true|false)" "$f" \
      | head -1 | sed -E "s/^\"$k\"[[:space:]]*:[[:space:]]*//; s/^\"//; s/\"\$//"
  fi
}

human() { # human BYTES -> e.g. 12.34 MB
  awk -v b="${1:-0}" 'BEGIN{
    split("B KB MB GB TB PB",u," "); i=1;
    while(b>=1024 && i<6){b/=1024;i++}
    printf (i==1?"%d %s":"%.2f %s"), b, u[i]
  }'
}
fmt_dur() { # SECONDS -> Xd Yh Zm
  local s=${1:-0} d h m
  d=$(( s/86400 )); s=$(( s%86400 )); h=$(( s/3600 )); s=$(( s%3600 )); m=$(( s/60 ))
  local out=""; (( d>0 )) && out+="${d}d "; (( h>0 )) && out+="${h}h "; out+="${m}m"; echo "$out"
}

# --------------------------------------------------------------------- dependencies
# apt_install LOG PKG... — apt that survives the usual failures on a fresh server: the lock
# held by automatic updates (waited for), a mirror hiccup, an interrupted dpkg.
apt_install() {
  local log="$1" try; shift
  : >"$log"
  for try in 1 2 3; do
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=3 update >>"$log" 2>&1
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=3 \
      install -y "$@" >>"$log" 2>&1 && return 0
    (( try < 3 )) || break
    warn "apt attempt ${try}/3 failed; retrying..."
    DEBIAN_FRONTEND=noninteractive dpkg --configure -a >>"$log" 2>&1
    sleep $((try * 5))
  done
  return 1
}

ensure_deps() {
  local miss=()
  command -v ip >/dev/null 2>&1 || miss+=(iproute2)
  command -v ping >/dev/null 2>&1 || miss+=(iputils-ping)
  if ((${#miss[@]})); then
    warn "Installing prerequisites: ${miss[*]}"
    apt_install /tmp/aestun-apt.log "${miss[@]}" || warn "Auto-install failed; install manually: ${miss[*]}"
  fi
  # jq is optional (nicer JSON parsing); install quietly if possible, ignore failure
  command -v jq >/dev/null 2>&1 || apt-get install -y jq >/dev/null 2>&1 || true
}

# check_build_deps — a source build needs either the vendored deps (offline) or network access
# to fetch them.
check_build_deps() {
  if [[ ! -d "${LIB_DIR}/vendor" ]]; then
    warn "vendor/ is absent — the build will fetch golang.org/x/crypto and golang.org/x/sys from"
    warn "the Go module proxy (needs internet; go.sum verifies them). To build fully offline,"
    warn "restore the vendor tree once with:  ( cd '${LIB_DIR}' && go mod vendor )"
  fi
}

# ensure_go — put a Go toolchain on PATH, installing one if the box has none.
#
# Building from source is the *preferred* path even though prebuilt binaries ship alongside
# these sources, and the order matters. Nothing ties a checked-in binary to the source next to
# it: the one previously in this tree predated the ICMP carrier, so an install that preferred
# it put an older program on disk than the sources the operator was reading, with no warning.
# Compiling first means "update both servers" means the same thing on both; the prebuilts are
# the fallback for a box with no toolchain and no way to fetch one.
GO_VERSION="1.26.5"
ensure_go() {
  command -v go >/dev/null 2>&1 && return 0
  [[ -x /usr/local/go/bin/go ]] && { export PATH="/usr/local/go/bin:$PATH"; return 0; }
  local tag; tag="$(arch_tag)"
  local tarball="go${GO_VERSION}.linux-${tag}.tar.gz"
  warn "Go is not installed; fetching ${tarball} to build aestun from source..."
  local url ok=1
  for url in "https://go.dev/dl/${tarball}" \
             "https://dl.google.com/go/${tarball}" \
             "https://mirrors.aliyun.com/golang/${tarball}"; do
    if curl -fsSL --connect-timeout 15 -o "/tmp/${tarball}" "$url" \
       && tar -tzf "/tmp/${tarball}" >/dev/null 2>&1; then ok=0; break; fi
  done
  if (( ok != 0 )); then
    rm -f "/tmp/${tarball}"
    err "Could not download a Go toolchain. Install one manually (apt install golang-go, or"
    err "https://go.dev/dl/) and re-run, or build elsewhere with:  ./aestun.sh build ${tag}"
    return 1
  fi
  rm -rf /usr/local/go && tar -C /usr/local -xzf "/tmp/${tarball}" && rm -f "/tmp/${tarball}"
  export PATH="/usr/local/go/bin:$PATH"
  command -v go >/dev/null 2>&1 || { err "Go install failed."; return 1; }
  msg "Go $(go version | awk '{print $3}') installed in /usr/local/go."
}

# ---------------------------------------------------------------------- install bin
#
# Source build first, prebuilt binary second. Both are supported; the order is what keeps the
# installed program honest. A prebuilt that is older than the sources beside it is the failure
# mode worth designing against — it produces a box running code nobody is looking at — so the
# fallback path says loudly when it is taken and checks the binary against SHA256SUMS.
ensure_binary() {
  local tag; tag="$(arch_tag)"
  local pre="${LIB_DIR}/aestun-linux-${tag}"

  if [[ -f "${LIB_DIR}/main.go" ]] && ensure_go; then
    check_build_deps
    msg "Building aestun from the sources in ${LIB_DIR} ..."
    if ( cd "$LIB_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$tag" go build -trimpath -ldflags "-s -w" -o "${BIN_DST}.new" . ); then
      # Replace by rename, so a running service is never left pointing at a half-written file.
      install -m 0755 "${BIN_DST}.new" "$BIN_DST" && rm -f "${BIN_DST}.new"
      msg "Built and installed from source: $BIN_DST (${tag})"
      return 0
    fi
    rm -f "${BIN_DST}.new"
    err "Build failed — falling back to the prebuilt binary if one is present."
  fi

  if [[ -f "$pre" ]]; then
    warn "Using the PREBUILT binary ${pre##*/} — it was not compiled from the sources in this"
    warn "directory just now, so it matches them only if nobody has edited them since."
    # SHA256SUMS records what the shipped binaries hashed to when they were built. A mismatch
    # means the binary was replaced or the file is damaged; either way, say so.
    if [[ -f "${LIB_DIR}/SHA256SUMS" ]]; then
      if ( cd "$LIB_DIR" && grep -q "  aestun-linux-${tag}\$" SHA256SUMS \
           && sha256sum -c --ignore-missing --status SHA256SUMS 2>/dev/null ); then
        msg "  checksum verified against SHA256SUMS."
      else
        err "  checksum does NOT match SHA256SUMS — this binary is not the one that was shipped."
        confirm "  Install it anyway" || return 1
      fi
    fi
    install -m 0755 "$pre" "$BIN_DST"
    msg "Installed prebuilt binary: $BIN_DST (${tag})"
    printf '   %sTo be certain it matches the sources, rebuild:  ./aestun.sh build %s%s\n' "$D" "$tag" "$N"
    return 0
  fi

  err "No Go toolchain could be obtained and no prebuilt aestun-linux-${tag} is present."
  err "On a machine with Go run:  ./aestun.sh build ${tag}   then copy the output here."
  return 1
}

# ------------------------------------------------------------------ systemd service
write_service() {
  cat > "$SERVICE" <<EOF
[Unit]
Description=aestun - AES-256-GCM obfuscated server-to-server tunnel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_DST} -config ${CONF}
Restart=always
RestartSec=2
LimitNOFILE=1048576
# CAP_NET_RAW is required by transport "icmp" and by the optional native desync module;
# harmless to grant when neither is in use. CAP_NET_ADMIN also enables SO_RCVBUFFORCE.
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
RuntimeDirectory=aestun
# The location units (aestun@NAME) write their stats under this same directory. Without
# Preserve, systemd deletes /run/aestun whenever THIS unit stops, and every location's stats
# file goes with it — the dashboard of a perfectly healthy location goes blank.
RuntimeDirectoryPreserve=yes
# Gives the DPI observer a place to write that survives ProtectSystem=full, created with
# the right ownership before the daemon starts.
LogsDirectory=aestun
ProtectSystem=full
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF
}

# ------------------------------------------------------------------- write config
# Expects globals: CFG_ROLE CFG_KEY CFG_LISTEN_PORT CFG_PEER CFG_TUN CFG_LOCAL_IP
#                  CFG_PEER_IP CFG_MTU CFG_TXQ CFG_PAD CFG_REKEY CFG_KA CFG_TRANSPORT CFG_BUF
write_config() {
  mkdir -p "$CONF_DIR"
  # The foreign (exit) end is the one that forwards tunnel clients to the internet, so it gets
  # the built-in auto-NAT (spoof.enabled: ip_forward + MASQUERADE + FORWARD rules) by default.
  local spoof_def=false; [[ "${CFG_ROLE:-}" == b ]] && spoof_def=true
  cat > "$CONF" <<EOF
{
  "role": "${CFG_ROLE}",
  "key": "${CFG_KEY}",
  "cipher": "${CFG_CIPHER:-aes-gcm}",
  "listen": "${CFG_LISTEN_IP:-0.0.0.0}:${CFG_LISTEN_PORT}",
  "peer": "${CFG_PEER}",
  "transport": "${CFG_TRANSPORT:-udp}",
  "obfs": "${CFG_OBFS:-none}",
  "sni": "${CFG_SNI:-www.cloudflare.com}",
  "tun_name": "${CFG_TUN}",
  "local_ip": "${CFG_LOCAL_IP}",
  "peer_ip": "${CFG_PEER_IP}",
  "mtu": ${CFG_MTU},
  "txqueuelen": ${CFG_TXQ},
  "rcvbuf": ${CFG_BUF:-2097152},
  "sndbuf": ${CFG_BUF:-2097152},
  "rate_mbps": ${CFG_RATE:-0},
  "rate_jitter_pct": ${CFG_RATE_JITTER:-0},
  "pad_max": ${CFG_PAD},
  "rekey_interval": ${CFG_REKEY},
  "keepalive": ${CFG_KA},
  "manage_ip": true,
  "stats_path": "${STATS}",
  "tcp_cc": "${CFG_TCP_CC:-bbr}",
  "spoof": { "enabled": ${CFG_SPOOF:-$spoof_def}, "auto_snat": true },
  "dpi_log": {
    "enabled": ${CFG_DPI:-true},
    "path": "${DPI_LOG}",
    "probe": ${CFG_DPI_PROBE:-true}
  },

  "desync": { "enabled": ${CFG_DESYNC:-false}, "repeats": ${CFG_DESYNC_REP:-4}, "autottl": true, "delta": -1, "badsum": ${CFG_DESYNC_BADSUM:-false} },
  "junk":   { "enabled": ${CFG_JUNK:-false}, "count": ${CFG_JUNK_COUNT:-8}, "min_ms": 5, "max_ms": 50 },
  "hop":    { "enabled": ${CFG_HOP:-false}, "ports": [${CFG_HOP_PORTS:-443, 8443, 2053, 2083, 2087, 2096}], "interval": ${CFG_HOP_INT:-30} },
  "split":  { "enabled": ${CFG_SPLIT:-false}, "frag_pos": 24 },
  "tcp_rotate": { "enabled": ${CFG_TCPROT:-false}, "interval_sec": ${CFG_TCPROT_INT:-15} },

  "icmp": {
    "readers": ${CFG_ICMP_READERS:-0},
    "batch": ${CFG_ICMP_BATCH:-32},
    "kernel_filter": true,
    "suppress_replies": true,
    "id": 0,
    "id_pool": ${CFG_ICMP_POOL:-8},
    "id_rotate_sec": ${CFG_ICMP_ROT:-90},
    "mimic_ping": ${CFG_ICMP_MIMIC:-true}
  }
}
EOF
  chmod 600 "$CONF"
  msg "Config written: $CONF"
}

open_firewall() { # open_firewall PORT [udp|tcp]
  local port="$1" proto="${2:-udp}"
  [[ "$proto" == icmp ]] && return 0   # no port to open; open_firewall_icmp handles that carrier
  # -w: "Status: inactive" contains "active" too, and matching it reported a rule that did nothing.
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qiw active; then
    ufw allow "${port}/${proto}" >/dev/null 2>&1 && msg "UFW rule added for ${port}/${proto}."
  fi
}
# open_firewall_icmp — the ICMP carrier has no port to open, only a message type. Many cloud
# images ship a UFW policy that drops inbound ICMP echo, which makes the tunnel look blocked
# by the ISP when it is being blocked by the host itself.
open_firewall_icmp() {
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qiw active; then
    ufw allow proto icmp >/dev/null 2>&1 && msg "UFW rule added for ICMP." \
      || warn "Could not add a UFW ICMP rule; allow ICMP echo manually or the carrier will not receive."
  fi
  printf '  %sAlso allow ICMP echo (type 8) inbound in the CLOUD firewall on both servers —\n' "$Y"
  printf '  a provider security group that only opens TCP/UDP silently drops this carrier.%s\n' "$N"
}

close_firewall() { # close_firewall PORT
  local port="$1" proto
  for proto in udp tcp; do
    command -v ufw >/dev/null 2>&1 && ufw delete allow "${port}/${proto}" >/dev/null 2>&1 || true
  done
}

# =============================================================================
#  Network optimization (Ubuntu sysctl tuning for the tunnel)
# =============================================================================
# apply_network_opt CC BUFMAX FORWARD(0|1)
apply_network_opt() {
  local cc="${1:-bbr}" buf="${2:-16777216}" fwd="${3:-1}"

  if [[ "$cc" == "bbr" ]]; then
    modprobe tcp_bbr 2>/dev/null || true
    echo tcp_bbr > "$BBR_MODCONF"
  fi

  cat > "$SYSCTL_FILE" <<EOF
# Managed by aestun installer — network optimization for the tunnel.
# Congestion control & queueing discipline
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = ${cc}

# Socket buffer ceilings (bytes)
net.core.rmem_max = ${buf}
net.core.wmem_max = ${buf}
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
net.core.optmem_max = 65536
net.core.netdev_max_backlog = 250000
net.core.somaxconn = 4096

# TCP tuning (for connections traversing the tunnel)
net.ipv4.tcp_rmem = 4096 1048576 ${buf}
net.ipv4.tcp_wmem = 4096 65536 ${buf}
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_keepalive_time = 300
net.ipv4.tcp_max_syn_backlog = 8192
net.ipv4.tcp_syncookies = 1

# UDP buffers (the tunnel carrier is UDP)
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384

# IP forwarding
net.ipv4.ip_forward = ${fwd}
net.ipv6.conf.all.forwarding = ${fwd}

# Larger connection-tracking table (best-effort; ignored if module absent)
net.netfilter.nf_conntrack_max = 262144
EOF

  sysctl --system >/dev/null 2>&1 || true
  local active; active="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)"
  if [[ "$active" == "$cc" ]]; then
    msg "Network optimization applied (congestion=${active}, buf=$(human "$buf"))."
  else
    warn "Optimization applied, but congestion control is '${active}' (requested '${cc}'). Kernel may lack ${cc}."
  fi
}

remove_network_opt() {
  rm -f "$SYSCTL_FILE" "$BBR_MODCONF"
  sysctl --system >/dev/null 2>&1 || true
  msg "Network optimization removed (defaults restored on next boot; qdisc/cc reset now)."
}

show_network_opt() {
  hdr "Current network settings"
  local keys=(net.ipv4.tcp_congestion_control net.core.default_qdisc net.core.rmem_max net.core.wmem_max \
              net.ipv4.tcp_mtu_probing net.ipv4.tcp_fastopen net.ipv4.ip_forward)
  local k v
  for k in "${keys[@]}"; do
    v="$(sysctl -n "$k" 2>/dev/null || echo '-')"
    printf '  %-38s = %s%s%s\n' "$k" "$W" "$v" "$N"
  done
  printf '  available congestion controls        = %s\n' "$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || echo '-')"
  if [[ -f "$SYSCTL_FILE" ]]; then msg "aestun tuning file present: $SYSCTL_FILE"; else warn "aestun tuning not installed."; fi
}

# =============================================================================
#  Interactive setup — prompts every value; used on BOTH the Iran and foreign server
# =============================================================================
# icmp_setup_questions — the ICMP carrier's own knobs, asked only when that carrier is chosen.
#
# Split deliberately into two halves. The performance knobs are local to this host and can
# differ between the two servers; the wire knobs are not negotiated (there is no handshake to
# negotiate in) and a mismatch means every packet fails to authenticate, so they are asked
# with that said out loud and default to the interoperable choice.
icmp_setup_questions() {
  printf '\n%sICMP carrier settings%s\n' "$BOLD" "$N"
  printf '  %sThe defaults are right for a busy link; the first two are local to this host.%s\n' "$D" "$N"
  CFG_ICMP_READERS="$(ask_int "Receive goroutines (0 = one per core, capped at 8)" "0")"
  CFG_ICMP_BATCH="$(ask_int "Messages per sendmmsg/recvmmsg (1 disables batching)" "32")"

  printf '\n  %sThe next two change the packets on the wire, so they must be IDENTICAL on\n' "$Y"
  printf '  both servers — there is no negotiation, and a mismatch is a dead tunnel.%s\n' "$N"
  printf '  %sIdentifier rotation%s: port hopping'"'"'s idea applied to the one field an ICMP\n' "$C" "$N"
  printf '    flow has to key on. A middlebox that learns to drop "the ping with identifier\n'
  printf '    0x8D94" has to learn the whole set, and by then the schedule has moved.\n'
  CFG_ICMP_POOL="$(ask_int "  identifiers to rotate through (1 = no rotation, max 8)" "8")"
  if [[ "$CFG_ICMP_POOL" -gt 1 ]]; then
    CFG_ICMP_ROT="$(ask_int "  seconds per identifier" "90")"
  fi
  printf '  %sPing mimicry%s: prepend the 16-byte timeval ping(8) puts at the start of its\n' "$C" "$N"
  printf '    payload, so a dissector renders the flow as ordinary pings with a plausible\n'
  printf '    round-trip time. Costs 16 bytes per packet.\n'
  ask_yn "  enable ping mimicry" "Y" && CFG_ICMP_MIMIC=true

  printf '\n  %sThis host must allow ICMP echo in and out in the cloud firewall, and the\n' "$Y"
  printf '  service needs CAP_NET_RAW (the unit already grants it).%s\n' "$N"
  command -v iptables >/dev/null 2>&1 || command -v nft >/dev/null 2>&1 || \
    warn "  neither iptables nor nft is present: the kernel will answer the peer's data pings"
}

interactive_setup() {
  hdr "aestun tunnel setup"
  CFG_LISTEN_IP=""
  ensure_deps
  ensure_binary || { pause; return 1; }

  # --- role: which side is this server? ---
  printf '\n%sWhich side is THIS server?%s\n' "$BOLD" "$N"
  printf '  %s1%s) Iran server    (inside / behind DPI)  -> role a, tunnel IP 10.8.0.1\n' "$C" "$N"
  printf '  %s2%s) Foreign server (outside / exit)       -> role b, tunnel IP 10.8.0.2\n' "$C" "$N"
  local sel; sel="$(ask "Choose" "1")"
  local def_local def_peer
  if [[ "$sel" == "2" ]]; then
    CFG_ROLE="b"; def_local="10.8.0.2/24"; def_peer="10.8.0.1"
  else
    CFG_ROLE="a"; def_local="10.8.0.1/24"; def_peer="10.8.0.2"
  fi

  # --- key ---
  local existing=""; [[ -f "$CONF" ]] && existing="$(json_get "$CONF" key)"
  printf '\n%sShared key%s (base64 of 32 bytes) — must be IDENTICAL on both servers.\n' "$BOLD" "$N"
  if [[ -n "$existing" ]] && ask_yn "Keep the existing key" "Y"; then
    CFG_KEY="$existing"
  elif ask_yn "Generate a new random key" "Y"; then
    CFG_KEY="$("$BIN_DST" keygen)"
    printf '  %sGenerated key (use the SAME on the other server):%s\n  %s%s%s\n' "$Y" "$N" "$BOLD" "$CFG_KEY" "$N"
  else
    CFG_KEY="$(ask_req "Paste the base64 key")" || return 1
  fi

  # --- cipher suite ---
  # This matters far more than it looks. Go only has a fast AES-GCM when the CPU exposes
  # AES-NI *and* PCLMULQDQ; without them it falls back to a constant-time software
  # implementation, and on a virtualised CPU that hides those flags the difference measured
  # on this project's own foreign endpoint was 41 MB/s versus 234 MB/s. Both ends must agree,
  # and a link is only as fast as its slower side, so if EITHER server lacks the instructions,
  # both should be set to chacha20-poly1305.
  local rec_cipher hw cpuname
  rec_cipher="$("$BIN_DST" cipherinfo 2>/dev/null | tail -1)"
  hw="$("$BIN_DST" cipherinfo 2>/dev/null | sed -n 's/^aes_hardware=//p')"
  cpuname="$("$BIN_DST" cipherinfo 2>/dev/null | sed -n 's/^cpu=//p')"
  [[ -n "$rec_cipher" ]] || rec_cipher="aes-gcm"
  printf '\n%sCipher suite%s — must be IDENTICAL on both servers.\n' "$BOLD" "$N"
  printf '  this CPU: %s%s%s\n' "$W" "${cpuname:-unknown}" "$N"
  if [[ "$hw" == "true" ]]; then
    printf '  AES hardware acceleration: %syes%s\n' "$G" "$N"
  else
    printf '  AES hardware acceleration: %sno%s — AES-GCM would run in software here and\n' "$R" "$N"
    printf '     will dominate CPU use at any real packet rate.\n'
  fi
  printf '  %saes-gcm%s            : fastest where AES-NI exists\n' "$C" "$N"
  printf '  %schacha20-poly1305%s  : fast everywhere, no special instructions needed\n' "$C" "$N"
  printf '  %sThe wire format is byte-identical either way, so the choice is invisible to DPI.%s\n' "$D" "$N"
  printf '  %sIf the OTHER server lacks AES-NI, choose chacha20-poly1305 on BOTH.%s\n' "$D" "$N"
  CFG_CIPHER="$(ask "Cipher (aes-gcm/chacha20-poly1305)" "$rec_cipher")"
  [[ "$CFG_CIPHER" == "aes-gcm" || "$CFG_CIPHER" == "chacha20-poly1305" ]] || {
    warn "Unknown cipher '$CFG_CIPHER' — using $rec_cipher."; CFG_CIPHER="$rec_cipher"; }

  # --- carrier transport ---
  # UDP is the default for a reason: the carrier multiplexes every inner connection.
  # Over TCP, one lost carrier segment head-of-line-blocks *all* of them at once
  # (and inner TCP retransmits on top of outer TCP), which shows up as every user
  # stalling in lockstep. Only pick TCP if UDP is blocked on your path.
  printf '\n%sCarrier transport%s — udp is the default; icmp is for paths that punish UDP.\n' "$BOLD" "$N"
  printf '  %sudp%s : a lost packet affects only the connection it carried\n' "$C" "$N"
  printf '  %stcp%s : survives UDP-blocking networks, but one loss stalls every connection\n' "$C" "$N"
  printf '  %sicmp%s: the tunnel rides in ping payloads. On the reference Iran<->EU link UDP\n' "$C" "$N"
  printf '        lost ~42%% of everything offered, in ~94 ms blackouts every ~345 ms, at any\n'
  printf '        rate — and ICMP echo crossed the same path at the same moment at 30 Mbit/s\n'
  printf '        with 0.4%% loss. Needs CAP_NET_RAW and takes no obfs and no port hopping.\n'
  printf '  %sws%s  : WebSocket over TLS (looks like HTTPS), direct or through a CDN. A stream like\n' "$C" "$N"
  printf '        tcp. Needs NO certificate from you: the listening end makes a self-signed one.\n'
  printf '  Against active probing: ws is the better of the two (real TLS); tcp only looks like TLS\n'
  printf '  to a passive filter. Hardest to tell apart: ws with your own domain and real certificate.\n'
  CFG_TRANSPORT="$(ask "Transport (udp/tcp/icmp/ws)" "udp")"
  case "$CFG_TRANSPORT" in
    udp|tcp|icmp|ws) ;;
    *) warn "Unknown transport '$CFG_TRANSPORT' — using udp."; CFG_TRANSPORT="udp" ;;
  esac

  # --- wire obfuscation ---
  # The payload is already indistinguishable from random, which is the problem: nothing
  # else on the wire looks like that. "quic" gives each datagram a QUIC short header and
  # opens the flow with a real Initial packet, so it reads as an ordinary QUIC connection.
  if [[ "$CFG_TRANSPORT" == "icmp" ]]; then
    # An echo request is not a datagram protocol with a handshake to imitate. A QUIC or DTLS
    # header inside a ping is not cover — no real ping carries one — so it would be the single
    # anomalous thing about an otherwise ordinary packet. The binary refuses the combination.
    CFG_OBFS="none"
    printf '\n%sWire obfuscation%s: not applicable to the ICMP carrier — the cover *is* the ping.\n' "$BOLD" "$N"
  elif [[ "$CFG_TRANSPORT" == "ws" ]]; then
    CFG_OBFS="none"   # the WebSocket/TLS framing is the disguise
    printf '\n%sServer name (SNI)%s shown in the TLS handshake — the SAME on both servers.\n' "$BOLD" "$N"
    CFG_SNI="$(ask "Server name to present in the handshake" "www.cloudflare.com")"
    [[ "$CFG_SNI" =~ ^[A-Za-z0-9.-]+$ ]] || { warn "Invalid server name, using www.cloudflare.com."; CFG_SNI="www.cloudflare.com"; }
  else
  printf '\n%sWire obfuscation%s — must match on BOTH servers.\n' "$BOLD" "$N"
  printf '  %snone%s : raw high-entropy datagrams (compatible with older builds)\n' "$C" "$N"
  printf '  %squic%s : shapes the carrier as its natural TLS-family form — QUIC over UDP,\n' "$C" "$N"
  printf '         TLS (records + synthetic handshake) over TCP\n'
  printf '  %squic2%s: same as quic, but the handshake cover claims QUIC v2 (RFC 9369).\n' "$C" "$N"
  printf '         Iranian carriers were measured dropping every QUIC %sv1%s long-header\n' "$Y" "$N"
  printf '         packet, which silently discards the quic cover; v2 passes. %sDefault.%s\n' "$G" "$N"
  printf '  %sdtls%s : shapes the carrier as DTLS 1.2 records with a ClientHello cover —\n' "$C" "$N"
  printf '         for links where QUIC itself is what draws attention (UDP only)\n'
  CFG_OBFS="$(ask "Obfuscation (none/quic/quic2/dtls)" "quic2")"
  case "$CFG_OBFS" in
    none|quic|quic2|dtls) ;;
    *) warn "Unknown obfs '$CFG_OBFS' — using none."; CFG_OBFS="none" ;;
  esac
  if [[ "$CFG_OBFS" == "dtls" && "$CFG_TRANSPORT" == "tcp" ]]; then
    warn "dtls is a UDP record format; over TCP the coherent disguise is TLS — using quic2."
    CFG_OBFS="quic2"
  fi
  if [[ "$CFG_OBFS" != "none" ]]; then
    CFG_SNI="$(ask "Server name to present in the handshake" "www.cloudflare.com")"
  fi
  fi

  # --- network endpoints ---
  printf '\n'
  local phost wsdomain=""
  if [[ "$CFG_TRANSPORT" == "ws" ]]; then
    printf '  %sOne TCP port: the foreign server (b) listens on it and the Iran server (a) dials it.\n' "$D"
    printf '  Enter the same number on both. Behind Cloudflare use 443 2053 2083 2087 2096 or 8443.%s\n' "$N"
    CFG_LISTEN_PORT="$(ask "WebSocket TCP port" "8443")"
    is_port "$CFG_LISTEN_PORT" || { CFG_LISTEN_PORT=8443; warn "Invalid port, using 8443."; }
    phost="$(ask_req "Public IP/host of the OTHER server")" || return 1
    CFG_PEER="${phost}:${CFG_LISTEN_PORT}"
    [[ "$CFG_ROLE" == a ]] || busy_ports tcp "$CFG_LISTEN_PORT" || warn "Free that port before the tunnel can listen on it."
    if [[ "$CFG_ROLE" == a ]]; then
      wsdomain="$(ask "Domain proxied by a CDN to the other server (- = connect directly)" "-")"
      [[ "$wsdomain" == - ]] && wsdomain=""
      if [[ -n "$wsdomain" && ! "$wsdomain" =~ ^[A-Za-z0-9.-]+$ ]]; then
        warn "Not a domain name; connecting directly."; wsdomain=""
      fi
    fi
  elif [[ "$CFG_TRANSPORT" == "icmp" ]]; then
    # ICMP has no ports. listen is still written (the config schema is shared) but nothing
    # binds it, and the peer is an address on its own.
    CFG_LISTEN_PORT=51820
    phost="$(ask_req "Public IPv4 of the OTHER server")" || return 1
    CFG_PEER="${phost}"
    printf '  %sThe ICMP carrier is IPv4-only and needs the peer address on BOTH ends.%s\n' "$D" "$N"
  else
    while true; do
      CFG_LISTEN_PORT="$(ask "${CFG_TRANSPORT^^} listen port on THIS server" "51820")" || break
      is_port "$CFG_LISTEN_PORT" || { CFG_LISTEN_PORT=51820; warn "Invalid port, using 51820."; }
      # A tcp dialler binds nothing, so only what really listens is checked.
      [[ "$CFG_TRANSPORT" == tcp && "$CFG_ROLE" == a ]] && break
      busy_ports "$CFG_TRANSPORT" "$CFG_LISTEN_PORT" && break
      ask_yn "Use it anyway (you will free it first)" "N" && break
    done
    local pport
    phost="$(ask_req "Public IP/host of the OTHER server")" || return 1
    pport="$(ask "${CFG_TRANSPORT^^} port of the OTHER server" "$CFG_LISTEN_PORT")"
    is_port "$pport" || pport="$CFG_LISTEN_PORT"
    CFG_PEER="${phost}:${pport}"
  fi

  # --- tunnel interface / local IPs ---
  printf '\n'
  CFG_TUN="$(ask "Tunnel interface name" "tun0")"
  CFG_LOCAL_IP="$(ask "Local tunnel IP of THIS server (CIDR)" "$def_local")"
  CFG_PEER_IP="$(ask "Tunnel IP of the OTHER server" "$def_peer")"

  # --- tunnel tunables ---
  printf '\n'
  # Preserve AE-2's tested ICMP profile; use the upstream defaults for UDP/TCP.
  if [[ "$CFG_TRANSPORT" == "icmp" ]]; then
    def_mtu=1200; def_pad=96; def_ka=40; def_rate=25; def_txq=2000; def_buf=4194304
    printf '%sICMP longevity defaults%s — rate-limited, quieter keepalive, more padding\n' "$BOLD" "$N"
    printf 'tuned for 50-200 concurrent users through x-ui while slowing behavioural IP blacklisting.\n'
  else
    def_mtu=1300; def_pad=64; def_ka=25; def_rate=0; def_txq=1000; def_buf=2097152
  fi
  CFG_MTU="$(ask_int "MTU" "$def_mtu")"
  CFG_TXQ="$(ask_int "Interface tx queue length" "$def_txq")"
  CFG_PAD="$(ask_int "Max random padding per packet (0=off, anti-DPI)" "$def_pad")"
  CFG_REKEY="$(ask_int "Key rotation interval seconds (0=static)" "3600")"
  CFG_KA="$(ask_int "Keepalive interval seconds (0=off)" "$def_ka")"
  printf '\n%sRate shaping%s — hard-limit the carrier (Mbit/s). 0 = unlimited.\n' "$BOLD" "$N"
  CFG_RATE="$(ask "Rate limit in Mbit/s (0=unlimited)" "$def_rate")"
  if ! [[ "$CFG_RATE" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
    warn "Rate is not numeric; using $def_rate."
    CFG_RATE="$def_rate"
  fi
  CFG_RATE_JITTER=0
  if [[ "$CFG_RATE" != "0" ]]; then
    local _lo _hi
    _lo=$(awk -v r="$CFG_RATE" 'BEGIN{printf "%.1f", r*0.75}')
    _hi=$(awk -v r="$CFG_RATE" 'BEGIN{printf "%.1f", r*1.25}')
    printf '  Example: ±25%% makes the rate wander between ~%s and ~%s Mbit/s.\n' "$_lo" "$_hi"
    CFG_RATE_JITTER="$(ask "Rate jitter percent (0=fixed, suggested 20-30)" "25")"
    if ! [[ "$CFG_RATE_JITTER" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
      warn "Jitter is not numeric; using 0."
      CFG_RATE_JITTER=0
    fi
  fi
  # Kernel clamps this to net.core.rmem_max/wmem_max, so the network optimization
  # below has to raise those or the request is silently cut to the ~200 KB default.
  #
  # 2 MiB, not 8. This buffer *is* a queue, and on a fast link an oversized one is pure
  # bufferbloat: measured on the reference 650 Mbit/s link, 8 MiB held ~62 ms of backlog,
  # so latency under load went 80 ms -> 142 ms and jitter to 35 ms. Dropping to 2 MiB cut
  # that to ~19 ms of backlog (loaded latency ~99 ms, jitter ~10 ms) for about 4% of
  # throughput. Raise it only if you are shifting bulk data and do not care about latency.
  printf '\n%sSocket buffer%s — this is a queue: too small caps throughput, too large is\n' "$BOLD" "$N"
  if [[ "$CFG_TRANSPORT" == "icmp" ]]; then
    printf 'Multi-user ICMP: 4 MiB recommended (many concurrent flows).\n'
  else
    printf 'bufferbloat. 2 MiB is the measured sweet spot on a ~650 Mbit/s link.\n'
  fi
  CFG_BUF="$(ask_int "Socket buffer per direction in bytes" "$def_buf")"

  # --- DPI / probe observability ---
  printf '\n%sDPI and probe logging%s — records what reaches the carrier port from outside the\n' "$BOLD" "$N"
  printf 'tunnel-to-tunnel conversation (scans, active probes, replays, injected packets) and\n'
  printf 'what the path does to the packets in flight (loss, blocking, throttling, latency).\n'
  if ask_yn "Enable DPI/probe logging" "Y"; then CFG_DPI=true; else CFG_DPI=false; fi
  CFG_DPI_PROBE=true
  if [[ "$CFG_DPI" == true ]] && ! ask_yn "Send in-tunnel round-trip probes (needed for latency findings)" "Y"; then
    CFG_DPI_PROBE=false
  fi

  # --- Anti-DPI hardening (optional; all OFF by default) ---
  # These layer on top of the tunnel. Enable only what your path needs — a wrong option is at
  # best wasted packets. Full explanation in README section 15. They can also be toggled later
  # from the management menu (option x) without re-running this wizard.
  CFG_DESYNC=false; CFG_DESYNC_BADSUM=false; CFG_JUNK=false; CFG_HOP=false; CFG_SPLIT=false
  CFG_HOP_PORTS="443, 8443, 2053, 2083, 2087, 2096"
  CFG_ICMP_POOL=8; CFG_ICMP_ROT=90; CFG_ICMP_MIMIC=true; CFG_ICMP_READERS=0; CFG_ICMP_BATCH=32
  if [[ "$CFG_TRANSPORT" == "icmp" ]]; then
    icmp_setup_questions
  elif [[ "$CFG_TRANSPORT" != "ws" ]]; then
  printf '\n%sAnti-DPI hardening%s — optional, all off by default (README §15).\n' "$BOLD" "$N"
  if ask_yn "Native desync (in-process fake QUIC injector, replaces the zapret module)" "N"; then
    CFG_DESYNC=true
    ask_yn "  also corrupt the fakes' checksum (badsum: peer kernel drops them)" "N" && CFG_DESYNC_BADSUM=true
    ask_yn "  also IP-fragment the fakes (split)" "N" && CFG_SPLIT=true
  fi
  ask_yn "Flow-start cover traffic (junk: a burst of cover packets when the flow opens)" "N" && CFG_JUNK=true
  if ask_yn "Keyed port hopping (rotate the UDP port; defeats 5-tuple blocks; needs the ports open on BOTH ends; disables offload)" "N"; then
    CFG_HOP=true
    local hp
    while true; do
      hp="$(ask "  port set — comma separated, IDENTICAL and in the same order on both servers" "443,8443,2053,2083,2087,2096")" || break
      busy_ports udp "$hp" && break
      printf '  %sEnter a set without those ports (and use the same set on the other server).%s\n' "$D" "$N"
    done
    CFG_HOP_PORTS="$(printf '%s' "$hp" | tr -d ' ' | sed 's/,/, /g')"
    printf '  %sRemember to open these ports in the cloud/OS firewall on BOTH servers.%s\n' "$Y" "$N"
  fi
  fi

  write_config
  if [[ "$CFG_TRANSPORT" == ws ]]; then
    if [[ "$CFG_ROLE" != a ]]; then
      write_ws_block "" "" 0 "$CFG_SNI"       # listener: the self-signed certificate carries this name
    elif [[ -n "$wsdomain" ]]; then
      write_ws_block "wss://${wsdomain}:${CFG_LISTEN_PORT}" "" 0 ""
    else
      # Direct to the other server: it presents its self-signed certificate. The tunnel itself
      # authenticates and encrypts end to end underneath TLS.
      local wshost="${CFG_PEER%:*}"; [[ "$wshost" == *:* && "$wshost" != \[* ]] && wshost="[$wshost]"
      write_ws_block "wss://${wshost}:${CFG_LISTEN_PORT}" "" 1 "$CFG_SNI"
    fi || { err "Could not write the ws settings."; return 1; }
  fi
  [[ -z "$PEER" ]] && write_service   # a location runs from the aestun@ template
  systemctl daemon-reload
  # enable --now leaves an already-running service on its OLD config; a reconfigure must restart.
  systemctl enable "$UNIT" >/dev/null 2>&1
  systemctl restart "$UNIT" >/dev/null 2>&1 && msg "Service enabled and (re)started with the new config."
  if [[ "$CFG_TRANSPORT" == "icmp" ]]; then
    open_firewall_icmp
  elif [[ "$CFG_TRANSPORT" == "ws" ]]; then
    open_firewall "$CFG_LISTEN_PORT" tcp
  else
    open_firewall "$CFG_LISTEN_PORT" "$CFG_TRANSPORT"
    if [[ "$CFG_HOP" == true ]]; then
      local p
      for p in ${CFG_HOP_PORTS//,/ }; do open_firewall "$p"; done
    fi
  fi

  # --- zapret (DPI desync on the carrier) ---
  #
  # On by default, and asked after the service is already up so a zapret failure can never
  # stop the tunnel from being installed. It is ordering-only in systemd (Before=aestun,
  # never Requires), and the NFQUEUE rule carries --queue-bypass, so even a wedged nfqws
  # passes traffic through untouched rather than blackholing the carrier.
  printf '\n'
  if [[ "$CFG_TRANSPORT" == "icmp" ]]; then
    printf '%szapret%s: skipped — nfqws desyncs TCP and UDP flows and has no ICMP mode, so\n' "$BOLD" "$N"
    printf '  arming it here would install rules that never match while systemd reports it\n'
    printf '  active. The equivalent for this carrier is built into the binary and is what\n'
    printf '  the "desync" block now means on ICMP: a burst of ordinary 64-byte decoy pings\n'
    printf '  carrying the tunnel'"'"'s own identifier, at a TTL that expires before the peer, so\n'
    printf '  a classifier watching from the first packet sees an ordinary ping session.\n'
    if ask_yn "Enable the native ICMP desync (decoy pings) on the carrier" "Y"; then
      CFG_DESYNC=true
      python3 - "$CONF" <<'PY'
import json,sys
p=sys.argv[1]; c=json.load(open(p))
d=c.setdefault("desync",{}); d["enabled"]=True
d.setdefault("repeats",4); d.setdefault("autottl",True); d.setdefault("delta",-1)
d.setdefault("min_ttl",3); d.setdefault("max_ttl",20); d.setdefault("badsum",False)
json.dump(c,open(p,"w"),indent=2)
PY
      chmod 600 "$CONF"
      systemctl restart "$UNIT" >/dev/null 2>&1 && msg "native ICMP desync enabled."
    fi
  else
    printf '%sDPI desync (zapret/nfqws) on the carrier port%s — optional, off by default.\n' "$BOLD" "$N"
    printf '  Builds nfqws from source and desyncs the first few packets of the carrier flow.\n'
    printf '  On some paths it helps, on others the fakes themselves get the flow dropped: try\n'
    printf '  the tunnel without it first, and add it from menu z if the carrier does not pass.\n'
    if ask_yn "Install and enable zapret on ${CFG_TRANSPORT}/${CFG_LISTEN_PORT}" "N"; then
      if zap_install quiet; then
        zap_enable quiet || warn "zapret built but could not be armed; enable it later from menu 'z'."
      else
        warn "zapret could not be built on this server. The tunnel is unaffected; retry from menu 'z'."
      fi
    fi
  fi

  # --- network optimization ---
  printf '\n'
  if ask_yn "Apply Ubuntu network optimization now (BBR, buffers, MTU probing, forwarding)" "Y"; then
    local cc buf fwd
    cc="$(ask "Congestion control (bbr/cubic)" "bbr")"
    [[ "$cc" == "bbr" || "$cc" == "cubic" ]] || { warn "Unknown congestion control '$cc' — using bbr."; cc="bbr"; }
    buf="$(ask_int "Max socket buffer size in bytes" "16777216")"
    if ask_yn "Enable IP forwarding" "Y"; then fwd=1; else fwd=0; fi
    apply_network_opt "$cc" "$buf" "$fwd"
  fi

  printf '\n'
  msg "Done on the ${CFG_ROLE^^} side."
  printf '%sNow run the SAME installer on the other server with:%s\n' "$D" "$N"
  printf '   - the %ssame key%s\n   - the opposite role (%s)\n   - peer = THIS server public IP\n' \
    "$BOLD" "$N" "$([[ $CFG_ROLE == a ]] && echo 'Foreign / b' || echo 'Iran / a')"
  return 0
}
# ------------------------------------------------------------------ service control
svc() { systemctl "$1" "$UNIT" && msg "service: $1 done." || err "operation '$1' failed."; }

service_menu() {
  while true; do
    local st; st="$(svc_active aestun)"
    hdr "Service management (current: ${st})"
    cat <<EOF
  ${C}1${N}) start
  ${C}2${N}) stop
  ${C}3${N}) restart
  ${C}4${N}) enable at boot
  ${C}5${N}) disable at boot
  ${C}6${N}) full status
  ${C}0${N}) back
EOF
    local __c; __c="$(ask 'Choose' '')" || { clear; exit 0; }
    case "$__c" in
      1) svc start ;;
      2) svc stop ;;
      3) svc restart ;;
      4) svc enable ;;
      5) svc disable ;;
      6) systemctl --no-pager status "$UNIT" | head -n 20 ;;
      0) return ;;
      *) warn "invalid option" ;;
    esac
    pause
  done
}

# =============================================================================
#  Monitoring plumbing — fork-free stats reading
# =============================================================================
#  The tunnel is one process per tunnel: aestun.service writing $STATS, or, inside a
#  location, aestun@NAME writing that location's file (use_peer points STATS at it).

# js_load — read a whole stats file into the associative array J, in one pass.
#
# The obvious shape for this is a js_get FILE KEY helper, and it is the wrong one: even
# with a fork-free body, every `$(js_get ...)` at the call site is a command substitution,
# which is a fork, twice a second for every key on the dashboard. Loading once into J and
# indexing it costs nothing, because a function call and an array subscript are both builtins.
declare -A J
js_load() { # js_load FILE  -> fills J with every scalar field
  J=()
  local line
  [[ -r "$1" ]] || return 1
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" =~ \"([A-Za-z_][A-Za-z0-9_]*)\"[[:space:]]*:[[:space:]]*(\"([^\"]*)\"|-?[0-9]+(\.[0-9]+)?|true|false) ]]; then
      if [[ "${BASH_REMATCH[2]}" == \"* ]]; then
        J["${BASH_REMATCH[1]}"]="${BASH_REMATCH[3]}"
      else
        J["${BASH_REMATCH[1]}"]="${BASH_REMATCH[2]}"
      fi
    fi
  done < "$1"
  return 0
}

# jnorm — force the counter fields to integers straight after a load, so the arithmetic
# below can index J directly. Reading them through a helper would mean $(helper), and a
# command substitution is a fork however cheap the helper's body is — which is the whole
# thing this is avoiding. A missing or damaged field becomes 0 rather than a shell error.
JINTS=(tx_bytes rx_bytes tx_packets rx_packets auth_fail replay_drop
       uptime_seconds last_rx_unix now_unix rekey_interval
       dpi_probes dpi_scans dpi_injections dpi_replays dpi_ttl_anomalies
       fec_k fec_m fec_parity_tx fec_parity_rx fec_recovered fec_unrecovered fec_late_dups)
jnorm() {
  local k
  for k in "${JINTS[@]}"; do
    [[ "${J[$k]-}" =~ ^[0-9]+$ ]] || J[$k]=0
  done
}

# f100 — fixed-point for the two fields that are floats (loss_pct, rtt_ms), so "worst of"
# can be compared without forking to awk. Sets _F; "-", empty and junk become -1.
_F=0
f100() {
  local x="${1-}" i f
  if [[ -z "$x" || "$x" == "-" ]]; then _F=-1; return; fi
  i="${x%%.*}"; [[ "$i" =~ ^[0-9]+$ ]] || { _F=-1; return; }
  if [[ "$x" == *.* ]]; then f="${x#*.}00"; f="${f:0:2}"; else f="00"; fi
  [[ "$f" =~ ^[0-9]+$ ]] || f="00"
  _F=$(( 10#$i * 100 + 10#$f ))
}

# stats_files — all multipath carrier stats, or this selected single/location tunnel.
# Prints "name:path" per line. A location's STATS path remains authoritative.
stats_files() {
  local f n found=0
  if [[ -n "$PEER" ]]; then
    [[ -r "$STATS" ]] && printf 'single:%s\n' "$STATS"
    return
  fi
  for f in /run/aestun/stats-*.json; do
    [[ -r "$f" ]] || continue
    n="${f##*/stats-}"; n="${n%.json}"
    printf '%s:%s\n' "$n" "$f"; found=1
  done
  (( found )) && return 0
  [[ -r "$STATS" ]] && printf 'single:%s\n' "$STATS"
}

# aestun_units — the systemd units that are the tunnel on this host right now.
aestun_units() {
  local u out=0
  # Inside a location only that location's process is "the tunnel".
  [[ -n "$PEER" ]] && { printf '%s.service\n' "$UNIT"; return; }
  while read -r u; do
    [[ -z "$u" || "$u" == aestun-mp-sink.service ]] && continue
    printf '%s\n' "$u"; out=1
  done < <(systemctl list-units 'aestun*.service' --state=active --no-legend --plain 2>/dev/null | awk '{print $1}')
  (( out )) || printf 'aestun.service\n'
}

# read_stats — load the tunnel's counters into S_* globals in one pass. Written as a fold
# (sum what adds up, worst of what does not) so it reads any number of stats files alike.
read_stats() {
  S_TXB=0; S_RXB=0; S_TXP=0; S_RXP=0; S_AF=0; S_RD=0; S_UP=0; S_LASTRX=0; S_NOW=0
  S_PROBES=0; S_SCANS=0; S_INJ=0; S_REPL=0; S_TTLA=0; S_BH=""; S_DPI=""
  S_PEER=""; S_CIPHER=""; S_REKEY=0; S_LOSS="-"; S_RTT="-"
  S_FEC=""; S_FEC_K=0; S_FEC_M=0; S_FEC_PTX=0; S_FEC_PRX=0; S_FEC_REC=0; S_FEC_FAIL=0
  S_RXLOSS="-"; S_PEERLOSS="-"; S_PATHLOSS="-"
  S_NAMES=(); S_CARRIERS=(); S_REV=""; S_TR=""
  local entry name f v worst
  while IFS= read -r entry; do
    [[ -z "$entry" ]] && continue
    name="${entry%%:*}"; f="${entry#*:}"
    js_load "$f" || continue
    jnorm
    S_NAMES+=("$name")
    S_CARRIERS+=("$name|${J[rx_bytes]:-0}|${J[tx_bytes]:-0}|${J[auth_fail]:-0}|${J[loss_pct]:--}|${J[rtt_ms]:--}")
    S_TXB=$((     S_TXB    + J[tx_bytes] ));         S_RXB=$((   S_RXB   + J[rx_bytes] ))
    S_TXP=$((     S_TXP    + J[tx_packets] ));       S_RXP=$((   S_RXP   + J[rx_packets] ))
    S_AF=$((      S_AF     + J[auth_fail] ));        S_RD=$((    S_RD    + J[replay_drop] ))
    S_PROBES=$((  S_PROBES + J[dpi_probes] ));       S_SCANS=$(( S_SCANS + J[dpi_scans] ))
    S_INJ=$((     S_INJ    + J[dpi_injections] ));   S_REPL=$((  S_REPL  + J[dpi_replays] ))
    S_TTLA=$((    S_TTLA   + J[dpi_ttl_anomalies] ))
    v=${J[uptime_seconds]}; (( v > S_UP ))     && S_UP=$v
    v=${J[last_rx_unix]};   (( v > S_LASTRX )) && S_LASTRX=$v
    v=${J[now_unix]};       (( v > S_NOW ))    && S_NOW=$v
    v=${J[rekey_interval]}; (( v > S_REKEY ))  && S_REKEY=$v
    [[ -z "$S_PEER"   ]] && S_PEER="${J[peer]-}"
    [[ -z "$S_CIPHER" ]] && S_CIPHER="${J[cipher]-}"
    [[ "${J[dpi_enabled]-}"        == true ]] && S_DPI=true
    [[ "${J[dpi_blackholed_now]-}" == true ]] && S_BH=true
    if [[ -n "${J[fec_mode]-}" ]]; then
      [[ -z "$S_FEC" ]] && S_FEC="${J[fec_mode]}"
      S_FEC_PTX=$(( S_FEC_PTX + J[fec_parity_tx] )); S_FEC_PRX=$(( S_FEC_PRX + J[fec_parity_rx] ))
      S_FEC_REC=$(( S_FEC_REC + J[fec_recovered] )); S_FEC_FAIL=$(( S_FEC_FAIL + J[fec_unrecovered] ))
      (( J[fec_m] > S_FEC_M )) && { S_FEC_M=${J[fec_m]}; S_FEC_K=${J[fec_k]}; }
      f100 "$S_RXLOSS";   worst=$_F; f100 "${J[rx_loss_pct]-}";       (( _F > worst )) && S_RXLOSS="${J[rx_loss_pct]}"
      f100 "$S_PEERLOSS"; worst=$_F; f100 "${J[fec_peer_loss_pct]-}"; (( _F > worst )) && S_PEERLOSS="${J[fec_peer_loss_pct]}"
      f100 "$S_PATHLOSS"; worst=$_F; f100 "${J[fec_path_loss_pct]-}"; (( _F > worst )) && S_PATHLOSS="${J[fec_path_loss_pct]}"
    fi
    [[ -z "$S_TR"  ]] && S_TR="${J[transport]-}"
    [[ -z "$S_REV" ]] && S_REV="${J[reverse]-}"
    # Worst loss and worst RTT is what an operator needs to see.
    f100 "$S_LOSS"; worst=$_F; f100 "${J[loss_pct]-}"; (( _F > worst )) && S_LOSS="${J[loss_pct]}"
    f100 "$S_RTT";  worst=$_F; f100 "${J[rtt_ms]-}";   (( _F > worst )) && S_RTT="${J[rtt_ms]}"
  done < <(stats_files)
  (( ${#S_NAMES[@]} > 0 ))
}

# =============================================================================
#  Live log — follow the tunnel processes themselves
# =============================================================================
#  "Live from the tunnel process" is the point: this is the journal of whichever
#  aestun units are actually running (the main tunnel and any locations), merged.
#  The DPI observer already writes its non-routine
#  findings to stdout, so those arrive on this stream too and no second source is
#  needed.
#
#  Ctrl+C returns to the menu instead of killing the manager: `trap ':' INT` makes
#  the interrupt tear down the foreground pipeline and leave this shell running.
LIVE_DIR="/var/log/aestun"

# colourise_log — highlight the lines that mean something. Line-buffered via fflush,
# or the follow would arrive in 4 KiB lumps and stop being live.
colourise_log() {
  awk -v R="$R" -v Y="$Y" -v G="$G" -v C="$C" -v D="$D" -v N="$N" '
    { l=$0
      if (l ~ /\[dpi\] high|blackhole|inject|replay|FATAL|fatal|panic/)        printf "%s%s%s\n", R, l, N
      else if (l ~ /\[dpi\] warn|warning|throttle|loss_burst|rtt_spike|error/) printf "%s%s%s\n", Y, l, N
      else if (l ~ /recovered|tunnel up|carrier up|traffic ready|Started/)     printf "%s%s%s\n", G, l, N
      else if (l ~ /\[dpi\]/)                                                  printf "%s%s%s\n", C, l, N
      else                                                                     print l
      fflush() }'
}

live_log() {
  local -a units sel=()
  mapfile -t units < <(aestun_units)
  local u; for u in "${units[@]}"; do sel+=(-u "$u"); done
  clear; hdr "Live tunnel log — following the tunnel processes"
  printf '%s\n' "${D}  units: ${units[*]}${N}"
  printf '%s\n' "${D}  red = high severity / blackhole / injection   yellow = warn / throttle / loss${N}"
  printf '%s\n\n' "${D}  Ctrl+C returns to the menu.${N}"
  trap ':' INT
  journalctl "${sel[@]}" -f -n 40 --no-hostname -o short-iso 2>/dev/null | colourise_log
  trap - INT
  printf '\n'; msg "stopped following."
  pause
}

# record_log — the same live stream, captured to a file.
#
# Separate from the viewer on purpose: watching and keeping are different jobs. This
# one is what you run before reproducing a problem, so there is something to read
# afterwards and something to send to somebody else.
record_log() {
  mkdir -p "$LIVE_DIR"
  local -a units sel=()
  mapfile -t units < <(aestun_units)
  local u; for u in "${units[@]}"; do sel+=(-u "$u"); done

  local dur; dur="$(ask_int 'Record for how many seconds (0 = until Ctrl+C)' '0')"
  local out="${LIVE_DIR}/live-$(date +%Y%m%d-%H%M%S).log"
  clear; hdr "Recording the live tunnel log"
  printf '%s\n'   "${D}  units : ${units[*]}${N}"
  printf '%s\n'   "  file  : ${W}${out}${N}"
  [[ "$dur" == 0 ]] && printf '%s\n\n' "${D}  Ctrl+C to stop.${N}" \
                    || printf '%s\n\n' "${D}  stopping automatically after ${dur}s (Ctrl+C to stop sooner).${N}"

  # A header in the file itself, so a capture is self-describing when it is read back
  # somewhere else with no idea what produced it.
  {
    printf '# aestun live capture\n# host    : %s\n# started : %s\n# units   : %s\n' \
      "$(hostname)" "$(date -Is)" "${units[*]}"
    printf '# wire    : %s+%s  peer %s\n#\n' \
      "$(json_get "$CONF" transport)" "$(json_get "$CONF" obfs)" "$(json_get "$CONF" peer)"
  } > "$out"

  trap ':' INT
  if (( dur > 0 )); then
    timeout "$dur" journalctl "${sel[@]}" -f -n 0 --no-hostname -o short-iso 2>/dev/null \
      | tee -a "$out" | colourise_log
  else
    journalctl "${sel[@]}" -f -n 0 --no-hostname -o short-iso 2>/dev/null \
      | tee -a "$out" | colourise_log
  fi
  trap - INT

  # grep -c prints the count and still exits 1 when that count is zero, so the usual
  # `|| echo 0` idiom appends a second zero and the summary reads "0 0".
  local lines size hi wa
  lines="$(grep -vc '^#' "$out" 2>/dev/null)"; : "${lines:=0}"
  size="$(human "$(stat -c%s "$out" 2>/dev/null || echo 0)")"
  printf '\n'
  msg "capture saved: ${out}  (${lines} lines, ${size})"
  # A capture nobody reads is wasted; say what is in it up front.
  hi="$(grep -ci 'high\|blackhole\|inject\|replay\|fatal\|panic' "$out" 2>/dev/null)"; : "${hi:=0}"
  wa="$(grep -ci 'warn\|throttle\|loss_burst\|rtt_spike' "$out" 2>/dev/null)"; : "${wa:=0}"
  printf '  %shigh-severity lines: %s%s%s%s   warnings: %s%s%s\n' \
    "$D" "$R" "$hi" "$N" "$D" "$Y" "$wa" "$N"
  printf '  %sread it with:  less -R %s%s\n' "$D" "$out" "$N"
  pause
}

# --------------------------------------------------------------------- live monitor
monitor() {
  [[ -f "$CONF" ]] || { err "Set up the tunnel first."; pause; return; }
  local iface; iface="$(json_get "$CONF" tun_name)"; iface="${iface:-tun0}"
  local prev_tx=0 prev_rx=0 first=1 prev_epoch
  prev_epoch="$(date +%s)"
  while true; do
    if ! read_stats; then
      clear; err "The tunnel is not publishing stats yet."
      printf '%s\n' "${D}  Nothing is writing ${STATS}. Start the tunnel (menu 3).${N}"
      printf '%s\n' "${D}press q to quit, any other key to retry${N}"
      read -r -t 2 -n 1 key || true; [[ "${key:-}" == "q" ]] && break
      continue
    fi

    local now_epoch el dtx=0 drx=0
    now_epoch="$(date +%s)"; el=$(( now_epoch - prev_epoch )); (( el < 1 )) && el=1
    if [[ $first -eq 0 ]]; then dtx=$(( (S_TXB - prev_tx) / el )); drx=$(( (S_RXB - prev_rx) / el )); fi
    (( dtx < 0 )) && dtx=0; (( drx < 0 )) && drx=0
    prev_tx=$S_TXB; prev_rx=$S_RXB; prev_epoch=$now_epoch; first=0

    local svc_state svc_c="$R" mode="${S_TR:-udp}" live=0 total=${#S_NAMES[@]}
    local i n
    declare -A MP_UP=()
    if [[ -n "${S_NAMES[0]:-}" && "${S_NAMES[0]}" != single ]]; then
      mode="multipath"
      local -a want=() states=()
      for n in "${S_NAMES[@]}"; do want+=("aestun-path@${n}.service"); done
      mapfile -t states < <(systemctl is-active "${want[@]}" 2>/dev/null)
      for i in "${!S_NAMES[@]}"; do
        MP_UP["${S_NAMES[$i]}"]="${states[$i]:-unknown}"
        [[ "${states[$i]:-}" == active ]] && live=$((live + 1))
      done
      svc_state="${live}/${total} carriers up"
      (( live == total )) && svc_c="$G" || { (( live > 0 )) && svc_c="$Y"; }
    else
      svc_state="$(svc_active "${UNIT:-aestun}")"; [[ "$svc_state" == active ]] && svc_c="$G"
      [[ -n "$S_REV" && "$S_REV" != off ]] && mode="${mode}, reverse:${S_REV}"
    fi

    local link="down" link_c="$R"
    if [[ -d "/sys/class/net/$iface" ]]; then
      local op; read -r op < "/sys/class/net/$iface/operstate" 2>/dev/null || op=""
      [[ "$op" == up || "$op" == unknown ]] && { link="up"; link_c="$G"; }
    fi

    local age="-" age_c="$Y"
    if (( S_LASTRX > 0 && S_NOW > 0 )); then
      age=$(( S_NOW - S_LASTRX )); (( age <= 15 )) && age_c="$G"; age="${age}s"
    fi
    local rk="static"; (( S_REKEY > 0 )) && rk="every ${S_REKEY}s"

    clear
    printf '%s\n' "${BOLD}${C}+-- aestun live monitor -------------------------------+${N}"
    printf '  mode     : %-20s %s%s%s\n' "$mode" "$svc_c" "$svc_state" "$N"
    printf '  uptime   : %-12s last RX: %s%s%s ago   iface %s: %s%s%s\n' \
      "$(fmt_dur "$S_UP")" "$age_c" "$age" "$N" "$iface" "$link_c" "$link" "$N"
    printf '  peer     : %s%s%s\n' "$W" "${S_PEER:-–}" "$N"
    printf '%s\n' "${C}+-- traffic ------------------------------------------+${N}"
    printf '  TX : %s%12s%s  (%s%s%s/s)  packets: %s\n' "$W" "$(human "$S_TXB")" "$N" "$G" "$(human "$dtx")" "$N" "$S_TXP"
    printf '  RX : %s%12s%s  (%s%s%s/s)  packets: %s\n' "$W" "$(human "$S_RXB")" "$N" "$G" "$(human "$drx")" "$N" "$S_RXP"

    if [[ "$mode" == multipath ]]; then
      printf '%s\n' "${C}+-- per carrier ---------------------------------------+${N}"
      printf '  %-8s %10s %10s %8s %7s %8s\n' "NAME" "RX" "TX" "AUTHFAIL" "LOSS%" "RTT_ms"
      local row nm rxb txb afl lsp rtm cc
      for row in "${S_CARRIERS[@]}"; do
        IFS='|' read -r nm rxb txb afl lsp rtm <<<"$row"
        cc="$G"; [[ "${MP_UP[$nm]-}" == active ]] || cc="$R"
        (( afl > 0 )) && cc="$Y"
        printf '  %b%-8s%b %10s %10s %8s %7s %8s\n' "$cc" "$nm" "$N" \
          "$(human "$rxb")" "$(human "$txb")" "$afl" "$lsp" "$rtm"
      done
    fi

    printf '%s\n' "${C}+-- security ------------------------------------------+${N}"
    printf '  auth failures (auth_fail) : %s%s%s\n' "$Y" "$S_AF" "$N"
    printf '  replay drops              : %s%s%s\n' "$Y" "$S_RD" "$N"
    printf '  key rotation              : %s\n' "$rk"

    if [[ -n "$S_FEC" ]]; then
      # Loss of the path in each direction, and what FEC did about it. "peer sees" is the loss
      # of what THIS end sends, as reported back by the other end.
      local fc="$G" fs="no parity (path clean)"
      (( S_FEC_M > 0 )) && fs="${S_FEC_M} parity per ${S_FEC_K} packets (+$(( 100 * S_FEC_M / (S_FEC_K > 0 ? S_FEC_K : 1) ))%)"
      [[ "$S_FEC" == off ]] && { fs="off"; fc="$D"; }
      (( S_FEC_FAIL > 0 )) && fc="$Y"
      printf '%s\n' "${C}+-- path loss & FEC -----------------------------------+${N}"
      printf '  loss here / at peer       : %s%%  /  %s%%\n' "$S_RXLOSS" "$S_PEERLOSS"
      # The figure parity is sized to: peer loss at moderate rates only, so a flow running into
      # a rate limiter (congestion loss, which parity cannot fix) does not inflate it.
      printf '  path loss estimate        : %s%%\n' "$S_PATHLOSS"
      printf '  fec sending (%-4s)        : %s%s%s\n' "$S_FEC" "$fc" "$fs" "$N"
      printf '  parity sent / received    : %s / %s\n' "$S_FEC_PTX" "$S_FEC_PRX"
      printf '  repaired / unrepairable   : %s%s%s / %s\n' "$G" "$S_FEC_REC" "$N" "$S_FEC_FAIL"
    fi

    if [[ "$S_DPI" == true ]]; then
      # Anything non-zero in the first row is somebody paying attention to this port.
      local pc="$G"; (( S_PROBES > 0 || S_REPL > 0 || S_INJ > 0 || S_TTLA > 0 )) && pc="$R"
      printf '%s\n' "${C}+-- DPI observer --------------------------------------+${N}"
      printf '  active probes / replays   : %s%s%s / %s%s%s\n' "$pc" "$S_PROBES" "$N" "$pc" "$S_REPL" "$N"
      printf '  injections / TTL anomalies: %s%s%s / %s%s%s\n' "$pc" "$S_INJ" "$N" "$pc" "$S_TTLA" "$N"
      printf '  background scanning       : %s\n' "$S_SCANS"
      printf '  worst loss / RTT          : %s%%  /  %s ms\n' "$S_LOSS" "$S_RTT"
      [[ "$S_BH" == true ]] && printf '  %scarrier looks BLOCKED — sending, nothing coming back%s\n' "$R" "$N"
    fi
    [[ -n "$S_CIPHER" ]] && printf '%s\n' "${D}  cipher: ${S_CIPHER}${N}"
    printf '%s\n' "${C}+-----------------------------------------------------+${N}"
    printf '%s\n' "${D}refresh every 2s — press l for the live log, r to record it, q to quit${N}"

    read -r -t 2 -n 1 key || true
    case "${key:-}" in
      q) break ;;
      l|L) live_log ;;
      r|R) record_log ;;
    esac
  done
}

# ------------------------------------------------------------------- connectivity
test_conn() {
  [[ -f "$CONF" ]] || { err "Set up the tunnel first."; pause; return; }
  local peer_ip; peer_ip="$(json_get "$CONF" peer_ip)"
  hdr "Connectivity test over the tunnel"
  [[ -z "$peer_ip" ]] && { err "peer_ip not set in config."; pause; return; }
  printf 'Pinging %s%s%s (peer tunnel IP)...\n\n' "$W" "$peer_ip" "$N"
  if ping -c 4 -W 2 "$peer_ip"; then
    printf '\n'; msg "Tunnel link is healthy."
  else
    printf '\n'
    if [[ "$(json_get "$CONF" transport)" == "icmp" ]]; then
      err "No reply. Check: both services active, ICMP echo allowed in BOTH cloud firewalls,"
      err "the same key/roles, and the same icmp.id_pool / icmp.mimic_ping on both servers."
    else
      err "No reply. Check: both services active, carrier port open, key/roles correct."
    fi
  fi
  pause
}

show_logs() {
  # Follows whatever is actually running: the main tunnel and every active location.
  local -a units sel=()
  mapfile -t units < <(aestun_units)
  local u; for u in "${units[@]}"; do sel+=(-u "$u"); done
  hdr "Live logs (Ctrl+C to exit)"
  printf '%s\n\n' "${D}units: ${units[*]}${N}"
  trap ':' INT
  journalctl "${sel[@]}" -f -n 50 --no-hostname 2>/dev/null || journalctl "${sel[@]}" -n 50 --no-pager
  trap - INT
}

edit_config() {
  [[ -f "$CONF" ]] || { err "No config present."; pause; return; }
  local ed="${EDITOR:-}"
  if [[ -z "$ed" ]]; then
    for ed in nano vim vi editor; do command -v "$ed" >/dev/null 2>&1 && break; ed=""; done
  fi
  [[ -n "$ed" ]] || { err "No editor found — set EDITOR, or install nano."; pause; return; }
  "$ed" "$CONF"
  if confirm "Restart the service to apply changes?"; then systemctl restart "$UNIT" && msg "restarted."; fi
  pause
}

do_keygen() {
  ensure_binary || { pause; return; }
  hdr "New key"
  local k; k="$("$BIN_DST" keygen)"
  printf 'Shared key (use the SAME on both servers):\n\n   %s%s%s\n\n' "$BOLD" "$k" "$N"
  pause
}

show_config() {
  hdr "Current config"
  if [[ -f "$CONF" ]]; then
    sed -E 's/("key"[[:space:]]*:[[:space:]]*")[^"]+(")/\1********\2/' "$CONF"
  else
    warn "Not configured yet."
  fi
  pause
}

# ----------------------------------------------------------- network optimization
netopt_menu() {
  while true; do
    hdr "Network optimization"
    cat <<EOF
  ${C}1${N}) show current settings
  ${C}2${N}) apply / re-apply tuning
  ${C}3${N}) remove tuning
  ${C}0${N}) back
EOF
    local __c; __c="$(ask 'Choose' '')" || { clear; exit 0; }
    case "$__c" in
      1) show_network_opt; pause ;;
      2)
        local cc buf fwd
        cc="$(ask 'Congestion control (bbr/cubic)' 'bbr')"
        buf="$(ask 'Max socket buffer size in bytes' '16777216')"
        if ask_yn 'Enable IP forwarding' 'Y'; then fwd=1; else fwd=0; fi
        apply_network_opt "$cc" "$buf" "$fwd"; pause ;;
      3) remove_network_opt; pause ;;
      0) return ;;
      *) warn "invalid option"; sleep 1 ;;
    esac
  done
}

# =============================================================================
#  zapret module (DPI desync on the tunnel carrier packets)
# =============================================================================
zap_installed() { [[ -x "$ZAP_BIN" ]]; }

# --- desync strategies -------------------------------------------------------------------
# One TCP profile and one UDP profile, chosen independently and kept in ZAP_PROFILE
# ("tcp=NAME" / "udp=NAME"). Every strategy here leaves the tunnel's bytes intact at the
# peer — the split/disorder ones only change segmentation, the fake ones send decoys the peer
# discards (bad TCP sequence / bad UDP checksum), and ipfrag2 is IP fragmentation the peer's
# kernel reassembles. udplen and tamper are deliberately absent: they alter the payload and
# would fail the AEAD on every packet they touch.
ZAP_PROFILE="/etc/aestun/zapret.profile"
ZAP_TCP_NAMES="multisplit multidisorder fake-multisplit fakedsplit fakeddisorder"
ZAP_UDP_NAMES="fake ipfrag2 fake-ipfrag2 none"

zap_tcp_args() {
  case "$1" in
    multisplit)      printf '%s' "--dpi-desync=multisplit --dpi-desync-split-pos=1,4,8" ;;
    multidisorder)   printf '%s' "--dpi-desync=multidisorder --dpi-desync-split-pos=1,4,8" ;;
    fake-multisplit) printf '%s' "--dpi-desync=fake,multisplit --dpi-desync-split-pos=1,4,8 --dpi-desync-fooling=badseq --dpi-desync-repeats=2" ;;
    fakedsplit)      printf '%s' "--dpi-desync=fakedsplit --dpi-desync-split-pos=4 --dpi-desync-fooling=badseq" ;;
    fakeddisorder)   printf '%s' "--dpi-desync=fakeddisorder --dpi-desync-split-pos=4 --dpi-desync-fooling=badseq" ;;
    *) return 1 ;;
  esac
}

zap_udp_args() {
  case "$1" in
    fake)         printf '%s' "--dpi-desync=fake --dpi-desync-repeats=2 --dpi-desync-fooling=badsum" ;;
    ipfrag2)      printf '%s' "--dpi-desync=ipfrag2 --dpi-desync-ipfrag-pos-udp=8" ;;
    fake-ipfrag2) printf '%s' "--dpi-desync=fake,ipfrag2 --dpi-desync-ipfrag-pos-udp=8 --dpi-desync-repeats=2 --dpi-desync-fooling=badsum" ;;
    none)         printf '' ;;
    *) return 1 ;;
  esac
}

# zap_profile — prints "TCP UDP", the saved choice or the defaults.
zap_profile() {
  local t="multisplit" u="fake" k v
  if [[ -r "$ZAP_PROFILE" ]]; then
    while IFS='=' read -r k v; do
      case "$k" in
        tcp) zap_tcp_args "$v" >/dev/null && t="$v" ;;
        udp) zap_udp_args "$v" >/dev/null && u="$v" ;;
      esac
    done < "$ZAP_PROFILE"
  fi
  printf '%s %s\n' "$t" "$u"
}

# zap_desync_args — the full nfqws profile list for the saved strategy.
zap_desync_args() {
  local t u a
  read -r t u < <(zap_profile)
  # The filter matches any port: only carrier packets ever reach this queue (zap_rule), and the
  # accepting end's packets go to the dialler's ephemeral port, not the carrier port.
  a="--filter-tcp=1-65535 $(zap_tcp_args "$t") --dpi-desync-any-protocol=1 --dpi-desync-cutoff=n8"
  [[ "$u" != none ]] && a+=" --new $(zap_udp_args "$u") --dpi-desync-any-protocol=1 --dpi-desync-cutoff=n8"
  printf '%s' "$a"
}

# zap_set_strategy TCP UDP — validate, save, and re-arm a running zapret with it.
zap_set_strategy() {
  local t="${1:-}" u="${2:-}"
  zap_tcp_args "$t" >/dev/null 2>&1 || { err "unknown TCP strategy '${t}' (one of: ${ZAP_TCP_NAMES})"; return 1; }
  zap_udp_args "$u" >/dev/null 2>&1 || { err "unknown UDP strategy '${u}' (one of: ${ZAP_UDP_NAMES})"; return 1; }
  mkdir -p "${ZAP_PROFILE%/*}"
  printf 'tcp=%s\nudp=%s\n' "$t" "$u" > "$ZAP_PROFILE"
  msg "zapret strategy: tcp=${t} udp=${u}"
  if [[ -f "$ZAP_SERVICE" ]] && systemctl is-enabled -q aestun-zapret 2>/dev/null; then
    zap_enable quiet
  else
    msg "saved; it takes effect when zapret is enabled (menu z -> 2)."
  fi
}

zap_strategy_menu() {
  local t u
  read -r t u < <(zap_profile)
  hdr "zapret desync strategy (current: tcp=${t} udp=${u})"
  cat <<EOF
  ${BOLD}TCP carrier${N} (acts on the end that dials — role a; nfqws leaves the accepting end's replies whole)
    ${C}multisplit${N}       split the first data segment at 1,4,8 (default)
    ${C}multidisorder${N}    the same pieces, sent last-first
    ${C}fake-multisplit${N}  2 decoys with a wrong sequence number, then multisplit
    ${C}fakedsplit${N}       split at 4 with a decoy around each piece
    ${C}fakeddisorder${N}    fakedsplit, pieces sent last-first
  ${BOLD}UDP carrier${N} (both directions; first 8 packets of every flow)
    ${C}fake${N}             2 decoys with a bad UDP checksum before the real datagram (default)
    ${C}ipfrag2${N}          the real datagram as two IP fragments (the peer reassembles)
    ${C}fake-ipfrag2${N}     both
    ${C}none${N}             no UDP desync (TCP profile only)
EOF
  local nt nu
  nt="$(ask "TCP strategy" "$t")" || return
  nu="$(ask "UDP strategy" "$u")" || return
  zap_set_strategy "$nt" "$nu"
  pause
}

ZAP_REPO="https://github.com/bol-van/zapret"

# zap_fetch — put the zapret sources in ZAPRET_DIR. Downloads aside and moves into place, so a
# dropped connection never leaves half a tree that every later run would trip over. Uses git,
# and the tarball when git cannot get through; three rounds.
zap_fetch() {
  if [[ -f "${ZAPRET_DIR}/nfq/Makefile" ]]; then
    if [[ -d "${ZAPRET_DIR}/.git" ]]; then
      warn "Repo present; updating..."
      GIT_TERMINAL_PROMPT=0 timeout --foreground 120 git -C "$ZAPRET_DIR" pull --ff-only >/dev/null 2>&1 \
        || warn "could not update; using the copy already here."
    fi
    return 0
  fi
  local tmp="${ZAPRET_DIR}.download" log=/tmp/zapret-download.log try
  : >"$log"
  for try in 1 2 3; do
    rm -rf "${tmp:?}"; mkdir -p "$tmp" || return 1
    msg "Downloading zapret (attempt ${try}/3)..."
    if ! GIT_TERMINAL_PROMPT=0 timeout --foreground 300 git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=30 \
         clone --depth 1 "$ZAP_REPO" "$tmp/src" >>"$log" 2>&1; then
      rm -rf "${tmp:?}/src"; mkdir -p "$tmp/src"
      curl -fsSL --connect-timeout 20 --max-time 300 -o "$tmp/zapret.tar.gz" \
           "${ZAP_REPO}/archive/refs/heads/master.tar.gz" >>"$log" 2>&1 \
        && tar -xzf "$tmp/zapret.tar.gz" -C "$tmp/src" --strip-components=1 >>"$log" 2>&1
    fi
    [[ -f "$tmp/src/nfq/Makefile" ]] && break
    (( try < 3 )) && sleep $((try * 5))
  done
  if [[ ! -f "$tmp/src/nfq/Makefile" ]]; then
    tail -n 5 "$log"; rm -rf "${tmp:?}"; return 1
  fi
  # Whatever is there without sources is a broken earlier attempt: keep it aside, do not delete.
  [[ ! -e "$ZAPRET_DIR" ]] || mv "$ZAPRET_DIR" "${ZAPRET_DIR}.broken.$(date +%s)" || return 1
  mv "$tmp/src" "$ZAPRET_DIR" || return 1
  rm -rf "${tmp:?}"
}

# zap_install [quiet] — build nfqws from source. With "quiet" it never pauses and returns a
# status instead, so the installer can run it as one step of the wizard.
zap_install() {
  local quiet="${1:-}"
  local _p=pause; [[ "$quiet" == quiet ]] && _p=:
  zap_installed && { msg "zapret already built: ${ZAP_BIN}"; return 0; }
  hdr "Install zapret (builds nfqws from source)"
  # Upstream zapret ships NO prebuilt binaries in the git tree, so we build nfqws.
  ensure_deps
  msg "Installing build dependencies (waits if another apt is running)..."
  # A failure here is not final: what is needed may already be present, so still try to build.
  apt_install /tmp/zapret-apt.log git curl iptables build-essential zlib1g-dev \
      libnetfilter-queue-dev libnfnetlink-dev libmnl-dev libcap-dev \
    || warn "apt could not install every build dependency (details: /tmp/zapret-apt.log)."

  zap_fetch || { err "Could not download zapret (no route to GitHub from this server?). Retry from menu 'z'."; $_p; return 1; }

  msg "Building nfqws..."
  local rc=0
  if make -C "$ZAPRET_DIR/nfq" nfqws >/tmp/nfqws-build.log 2>&1 && zap_installed; then
    msg "zapret ready: ${ZAP_BIN}"
    "$ZAP_BIN" --version 2>/dev/null | head -1 || true
  else
    err "Build failed. Last lines of /tmp/nfqws-build.log:"; tail -8 /tmp/nfqws-build.log
    rc=1
  fi
  $_p
  return $rc
}

# zap_enable [quiet] — arm nfqws on the carrier. With "quiet" it never pauses, so the
# installer can turn it on without interrupting the wizard.
zap_enable() {
  local quiet="${1:-}"
  local _p=pause; [[ "$quiet" == quiet ]] && _p=:
  hdr "Enable zapret on the tunnel carrier"
  zap_installed || { err "Install zapret first (option 1)."; $_p; return 1; }
  [[ -f "$CONF" ]] || { err "Set up the tunnel first."; $_p; return 1; }

  local host port qnum=200 transport desync
  IFS='|' read -r host port transport < <(carrier_endpoint)
  if [[ "$transport" == "icmp" ]]; then
    # Stated plainly rather than half-applied. zapret's nfqws desyncs TCP and UDP flows via
    # NFQUEUE; it has no ICMP mode, and the carrier here is echo-request payloads. Arming it
    # would install rules that match nothing and report "active" while doing nothing at all,
    # which is worse than not running it. The ICMP carrier's own anti-DPI work is in the
    # binary instead: identifier rotation, ping mimicry and rate shaping (menu 'i').
    err "The carrier transport is \"icmp\". zapret/nfqws desyncs TCP and UDP only — it has no"
    err "ICMP mode, so enabling it here would arm rules that never match."
    warn "Use the ICMP carrier's own anti-DPI settings instead: menu 'i' (id rotation, ping"
    warn "mimicry) and \"rate_mbps\" in the config, which is what actually limits volumetric"
    warn "exposure on a ping carrier."
    # If zapret was armed while the carrier was still udp/tcp it would otherwise stay "active"
    # with rules for a flow that no longer exists — the misleading state described above.
    if systemctl is-active -q aestun-zapret 2>/dev/null || systemctl is-enabled -q aestun-zapret 2>/dev/null; then
      warn "zapret was still armed from a udp/tcp setup; disarming it."
      systemctl disable --now aestun-zapret >/dev/null 2>&1 || true
      zap_rule del 2>/dev/null || true
    fi
    $_p; return 1
  fi
  [[ -n "$port" ]] || { err "Could not read a carrier port from config."; $_p; return 1; }
  # A listening end (role b, or role a under reverse) may have no peer configured — it learns the
  # peer from the first packet. It can still be armed: the rules then match on its own listen port
  # alone (see zap_rule).
  if [[ -z "$host" ]] && cfg_dials; then
    err "Could not read the peer host from config."; $_p; return 1
  fi

  # Cover ALL protocols in one nfqws using two profiles (matched first-to-last):
  #   1) TCP on the carrier port -> multisplit (fragments the TLS-record stream; the peer
  #      reassembles transparently so the tunnel is never corrupted, on-path DPI sees a split).
  #   2) everything else (the UDP carrier, and any other protocol) -> fake injection with
  #      --dpi-desync-any-protocol so it acts on the carrier's opaque payload regardless of L7.
  # The NFQUEUE rule (zap_rule) queues both tcp and udp, so whichever transport the tunnel
  # uses is desynced — and it keeps working if you switch transport later.
  # nfqws matches --filter-tcp against a packet's DESTINATION port. The accepting end's replies go
  # to the dialler's ephemeral port, so a filter on the carrier port alone would leave them to the
  # second profile. Only carrier packets ever reach this queue (zap_rule), so match any port.
  # --dpi-desync-any-protocol: without it nfqws only touches payloads it recognises (a TLS
  # ClientHello), so a carrier with no TLS mimicry (obfs none) went out whole. Measured on the wire
  # (first data segments): obfs none unsplit before, "1 3 4 148" after. Note nfqws desyncs only the
  # direction that opened the flow: the accepting end's TCP replies are queued but, by nfqws's own
  # design, left whole (measured: nothing injected there). UDP fakes work in both directions.
  # The strategies themselves (and why each is safe for the tunnel) are in zap_tcp_args /
  # zap_udp_args; menu z -> 6 or `aestun.sh zapret-strategy TCP UDP` picks them.
  desync="$(zap_desync_args)"
  local _zt _zu; read -r _zt _zu < <(zap_profile)
  printf 'Carrier = %s%s / %s:%s%s — desync covers TCP (%s) + UDP/any (%s)\n' "$W" "$transport" "${host:-any peer}" "$port" "$N" "$_zt" "$_zu"

  command -v conntrack >/dev/null 2>&1 || apt_install /tmp/zapret-apt.log conntrack || \
    warn "conntrack not installed — zapret will arm but never fire (see the 'rearm' step)."

  # Remove any previous rule (e.g. from an earlier port/proto) before regenerating.
  zap_rule del 2>/dev/null || true

  # Install this script where systemd can call it; the rule logic (zap-rule) reads
  # peer/port/transport from the config itself, so it is identical on both ends.
  install -m 0755 "$SELF" "$MGR_DST" || { err "could not install manager to ${MGR_DST}."; pause; return; }

  cat > "$ZAP_SERVICE" <<EOF
[Unit]
Description=aestun-zapret - DPI desync (nfqws) for the tunnel carrier
After=network-online.target
Wants=network-online.target
# Ordering only, never a requirement: if zapret fails, aestun must still come up.
# It has to precede aestun so the NFQUEUE rule is in place when the carrier flow
# opens — started afterwards, the flow is already past the connbytes window.
Before=aestun.service

[Service]
Type=simple
ExecStartPre=${MGR_DST} zap-rule add
# --dpi-desync-cutoff=n8 : hard stop after 8 packets, enforced inside nfqws.
#   Without it nfqws desyncs every packet, blocks on the raw-socket send buffer
#   (sock_alloc_send_pskb) and wedges — systemd still reports "active" while the
#   queue stops draining entirely. Second line of defence behind the connbytes match.
# --dpi-desync-repeats=2 : 6 multiplied outbound packets enough to congest the
#   uplink; measured tunnel loss went 1.7% -> 7.8%.
# --dpi-desync-fooling=badsum : fakes carry a bad checksum so the peer's kernel drops
#   them before aestun sees them. Without it they cross the whole path only to be
#   rejected by AEAD auth, wasting bandwidth and inflating auth_fail.
ExecStart=${ZAP_BIN} --qnum=${qnum} ${desync}
ExecStartPost=${MGR_DST} zap-rule rearm
ExecStopPost=${MGR_DST} zap-rule del
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable aestun-zapret >/dev/null 2>&1
  # restart (not just start) so ExecStopPost/ExecStartPre re-run and pick up the current port
  if ! systemctl restart aestun-zapret >/dev/null 2>&1; then
    err "aestun-zapret did not start:"
    journalctl -u aestun-zapret -n 8 --no-pager 2>/dev/null
    $_p; return 1
  fi
  msg "zapret enabled (${transport}/${port} desync via nfqws)."
  # The locations' rule units are bound to this shared nfqws, so every stop of it takes their rules
  # away with it and nothing brings them back. Re-arm each location that is marked as armed
  # (a location's own config is read by 'zap-rule', so this stock tunnel's port is not used for it).
  if [[ -z "$PEER" ]]; then
    local _f _pn
    for _f in "$PEER_DIR"/*.zapret; do
      [[ -e "$_f" ]] || continue
      _pn="${_f##*/}"; _pn="${_pn%.zapret}"
      systemctl restart "aestun-zapret@${_pn}" >/dev/null 2>&1 && msg "re-armed zapret for location '${_pn}'."
    done
  fi
  # An idle tunnel sends nothing for up to a keepalive interval, so judging the queue right away
  # blames zapret for silence that is just the tunnel being quiet. Send a few pings through it
  # first; they are carrier packets in a fresh conntrack flow, which is what the rule queues.
  local pip; pip="$(json_get "$CONF" peer_ip)"
  [[ -n "$pip" ]] && ping -c 3 -i 0.4 -W 1 "$pip" >/dev/null 2>&1
  sleep 2
  local fired; fired="$(awk -v q="$qnum" '$1==q {print $8}' /proc/net/netfilter/nfnetlink_queue 2>/dev/null)"
  if [[ -n "$fired" && "$fired" -gt 0 ]]; then
    msg "Desync fired on ${fired} carrier packet(s), then stopped — this is the expected steady state."
  else
    warn "Queue saw no packets. zapret is armed but did nothing; check that conntrack is installed."
  fi
  warn "If traffic breaks, disable this module. Tune the desync mode with zapret's blockcheck.sh."
  $_p
}

zap_disable() {
  systemctl disable --now aestun-zapret >/dev/null 2>&1 || true
  zap_rule del 2>/dev/null || true
  msg "zapret disabled."; pause
}

zap_status() {
  hdr "zapret status"
  if zap_installed; then msg "installed: yes (${ZAPRET_DIR})"; else warn "installed: no"; fi
  systemctl --no-pager status aestun-zapret 2>/dev/null | head -n 12 || warn "zapret service not active."
  printf '\niptables rules (mangle/OUTPUT):\n'
  iptables -t mangle -S OUTPUT 2>/dev/null | grep NFQUEUE || printf '  (none)\n'

  # systemd reporting "active" is not enough. nfqws can block on its raw-socket send
  # buffer and stop reading the queue entirely while the unit still looks healthy, so
  # check the kernel's own counters and where the process is parked.
  printf '\nqueue health:\n'
  local line pid qtotal qdrop udrop seq
  line="$(awk 'NR==1{print}' /proc/net/netfilter/nfnetlink_queue 2>/dev/null)"
  if [[ -z "$line" ]]; then
    warn "  no queue registered (nfqws not bound)"
  else
    read -r _ pid qtotal _ _ qdrop udrop seq _ <<<"$line"
    printf '  backlog=%s  queue_dropped=%s  user_dropped=%s  packets_seen=%s\n' \
           "$qtotal" "$qdrop" "$udrop" "$seq"
    local wchan; wchan="$(cat "/proc/${pid}/wchan" 2>/dev/null)"
    printf '  nfqws parked in: %s\n' "${wchan:-?}"
    if [[ "$wchan" == sock_alloc_send_pskb* ]]; then
      err "  WEDGED — blocked sending fakes, queue is not draining. Re-enable (option 2) to reset."
    elif (( qtotal > 100 )); then
      warn "  backlog is high; nfqws is not keeping up with the carrier."
    else
      msg "  healthy — desync fired on ${seq} packet(s) then went idle."
    fi
  fi
  pause
}

zap_remove() {
  zap_disable
  rm -f "$ZAP_SERVICE" "$ZAP_RULES"; systemctl daemon-reload
  confirm "Also delete the ${ZAPRET_DIR} directory?" && rm -rf "$ZAPRET_DIR"
  msg "zapret removed."; pause
}

zapret_menu() {
  while true; do
    local ins="no"; zap_installed && ins="yes"
    local act; act="$(svc_active aestun-zapret)"
    hdr "zapret — DPI bypass (installed: ${ins} | service: ${act})"
    if [[ -f "$CONF" && "$(json_get "$CONF" transport)" == "icmp" ]]; then
      # Said here as well as in zap_enable, because "active" on this menu with an ICMP
      # carrier is exactly the misleading state this module can get into.
      printf '  %sCarrier is ICMP: nfqws desyncs TCP and UDP only and cannot act on this\n' "$Y"
      printf '  carrier. Its equivalent is the native decoy-ping injector — menu x.%s\n' "$N"
    fi
    cat <<EOF
  ${C}1${N}) install / update zapret
  ${C}2${N}) enable on the tunnel port
  ${C}3${N}) disable
  ${C}4${N}) status
  ${C}5${N}) remove completely
  ${C}6${N}) desync strategy (now: $(zap_profile | sed 's/^/tcp=/; s/ / udp=/'))
  ${C}0${N}) back
EOF
    local __c; __c="$(ask 'Choose' '')" || { clear; exit 0; }
    case "$__c" in
      1) zap_install ;;
      2) zap_enable ;;
      3) zap_disable ;;
      4) zap_status ;;
      5) zap_remove ;;
      6) zap_strategy_menu ;;
      0) return ;;
      *) warn "invalid option"; sleep 1 ;;
    esac
  done
}

# --------------------------------------------------------------------- uninstall
uninstall_all() {
  hdr "Uninstall tunnel"
  confirm "Are you sure? service, binary and config will be removed" || return
  local port; port="$(json_get "$CONF" listen)"; port="${port##*:}"
  local iface; iface="$(json_get "$CONF" tun_name)"; iface="${iface:-tun0}"
  systemctl disable --now aestun >/dev/null 2>&1 || true
  local pn
  while read -r pn; do
    [[ -n "$pn" ]] || continue
    systemctl disable --now "$(peer_unit "$pn")" "aestun-zapret@$pn" >/dev/null 2>&1 || true
    use_peer "$pn"; zap_rule del 2>/dev/null || true; use_peer ""
    ip link del "$(json_get "$(peer_conf "$pn")" tun_name)" 2>/dev/null || true
  done < <(peer_names)
  rm -f "$PEER_UNIT_TMPL" "$PEER_ZAP_TMPL"
  zap_rule del 2>/dev/null || true
  systemctl disable --now aestun-zapret >/dev/null 2>&1 || true
  rm -f "$SERVICE" "$ZAP_SERVICE" "$ZAP_RULES" "$BIN_DST"
  systemctl daemon-reload
  ip link del "$iface" 2>/dev/null || true
  # The ICMP carrier installs echo-reply DROP rules that outlive the process. The binary
  # removes them on SIGTERM, but a rule left by an older build (or a hard kill) would stay
  # for ever and silently break ordinary ping to the peer, so sweep them by their comment.
  local r
  while read -r r; do
    [[ -n "$r" ]] && eval "iptables -w -D OUTPUT ${r#-A OUTPUT }" 2>/dev/null || true
  done < <(iptables -S OUTPUT 2>/dev/null | grep -- '--comment "aestun icmp carrier"' | sed 's/--comment "aestun icmp carrier"/--comment "aestun icmp carrier"/')
  nft delete table ip aestun 2>/dev/null || true
  # The daemon's own NAT / carrier-SNAT rules (spoof) are tagged "aestun-spoof" and removed when
  # it is stopped cleanly; sweep any that a hard kill left behind.
  local tc
  for tc in "nat POSTROUTING" "filter FORWARD"; do
    set -- $tc
    while read -r r; do
      [[ -n "$r" ]] && iptables -w -t "$1" ${r/-A /-D } 2>/dev/null || true
    done < <(iptables -t "$1" -S "$2" 2>/dev/null | grep -- '--comment aestun-spoof')
  done
  [[ -n "$port" ]] && close_firewall "$port"
  confirm "Remove network optimization (sysctl tuning) too?" && remove_network_opt
  if [[ "${AESTUN_KEEP_CONF:-0}" == 1 ]]; then
    msg "Config directory kept: ${CONF_DIR}"
  else
    confirm "Delete config directory ${CONF_DIR}?" && rm -rf "$CONF_DIR"
  fi
  confirm "Delete zapret directory ${ZAPRET_DIR}?" && rm -rf "$ZAPRET_DIR"
  if [[ -f "${CMD_DIR}/aestun" ]] && confirm "Remove the 'aestun' and 'dokodemo' commands and ${APP_DIR}?"; then
    rm -f "${CMD_DIR}/aestun" "${CMD_DIR}/dokodemo"
    rm -rf "${APP_DIR:?}"
  fi
  msg "Everything removed."
  [[ "${AESTUN_YES:-0}" == 1 ]] || pause
}

# ----------------------------------------------------------------- main menu
# =============================================================================
#  DPI / probe log
# =============================================================================
dpi_enabled_in_cfg() {
  [[ -f "$CONF" ]] || return 1
  # A config written before this feature existed has no dpi_log block at all; the daemon
  # defaults it on, so "absent" reads as enabled here too. It has to be read as JSON: every
  # config the installer writes also carries desync/junk/hop/split blocks with
  # "enabled": false, which a grep over the whole file mistook for the DPI switch — so the
  # menu always said "off" and its toggle ran the wrong way.
  python3 - "$CONF" <<'PY' 2>/dev/null
import json, sys
d = json.load(open(sys.argv[1])).get("dpi_log")
sys.exit(0 if (not isinstance(d, dict) or d.get("enabled", True)) else 1)
PY
}

dpi_log_path() {
  local p
  p="$(sed -n 's/.*"path"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$CONF" 2>/dev/null | tail -1)"
  printf '%s' "${p:-$DPI_LOG}"
}

# dpi_set_enabled true|false — rewrite the dpi_log block in place.
dpi_set_enabled() {
  local want="$1" lp
  [[ -f "$CONF" ]] || { err "Set up the tunnel first."; return 1; }
  lp="$(dpi_log_path)"
  if grep -q '"dpi_log"' "$CONF"; then
    python3 - "$CONF" "$want" <<'PY'
import json,sys
p,want=sys.argv[1],sys.argv[2]=="true"
c=json.load(open(p))
c.setdefault("dpi_log",{})["enabled"]=want
json.dump(c,open(p,"w"),indent=2)
PY
  else
    python3 - "$CONF" "$want" "$lp" <<'PY'
import json,sys
p,want,lp=sys.argv[1],sys.argv[2]=="true",sys.argv[3]
c=json.load(open(p))
c["dpi_log"]={"enabled":want,"path":lp,"probe":True}
json.dump(c,open(p,"w"),indent=2)
PY
  fi
  chmod 600 "$CONF"
  msg "dpi_log.enabled = $want"
  if ask_yn "Restart aestun now to apply" "Y"; then systemctl restart "$UNIT" && msg "restarted."; fi
}

dpi_menu() {
  while true; do
    clear
    local state="off" sc="$R" lp sz
    dpi_enabled_in_cfg && { state="on"; sc="$G"; }
    lp="$(dpi_log_path)"
    sz="-"; [[ -f "$lp" ]] && sz="$(du -h "$lp" 2>/dev/null | cut -f1)"
    printf '%s\n' "${BOLD}${C}+-- DPI / probe log -----------------------------------+${N}"
    printf '  state: %s%s%s    log: %s (%s)\n\n' "$sc" "$state" "$N" "$lp" "$sz"
    printf '%s\n' "${D}  Records who talks to the carrier port from outside the tunnel-to-tunnel${N}"
    printf '%s\n' "${D}  conversation, and what the path does to the packets in flight.${N}"
    cat <<EOF

  ${C}1${N}) Report — last 24 hours
  ${C}2${N}) Report — last 7 days
  ${C}3${N}) Live tail (high/warn findings)
  ${C}4${N}) Raw log tail
  ${C}5${N}) Self-test: send probe traffic at THIS server and see it logged
  ${C}6${N}) Enable / disable
  ${C}7${N}) Clear the log
  ${C}0${N}) Back
EOF
    local c; c="$(ask 'Choose' '')" || return
    case "$c" in
      1) clear; "$BIN_DST" dpi-report -log "$lp" -hours 24 2>&1 | ${PAGER:-less} -R ;;
      2) clear; "$BIN_DST" dpi-report -log "$lp" -hours 168 2>&1 | ${PAGER:-less} -R ;;
      3) clear
         printf '%s\n' "${D}streaming findings — Ctrl-C to stop${N}"
         # journalctl carries the same lines because the daemon mirrors non-info events there.
         # The trap keeps Ctrl-C from ending the whole menu, as show_logs already does.
         trap ':' INT
         journalctl -u "$UNIT" -f -o cat 2>/dev/null | grep --line-buffered '\[dpi\]'
         trap - INT ;;
      4) clear; trap ':' INT; tail -f "$lp"; trap - INT ;;
      5) dpi_selftest ;;
      6) if dpi_enabled_in_cfg; then dpi_set_enabled false; else dpi_set_enabled true; fi; pause ;;
      7) if confirm "Empty $lp and delete its rotated copies?"; then
           # Truncate, never delete: the daemon holds the file open, and writes to an unlinked
           # file go nowhere — the observer would log nothing until its next restart.
           rm -f "$lp".[0-9]; : > "$lp"; msg "cleared."
         fi; pause ;;
      0) return ;;
      *) warn "invalid option"; sleep 1 ;;
    esac
  done
}

# dpi_selftest — send this server's own carrier port the traffic a prober would, then show
# what the observer made of it. The point is that you can confirm the detector works on your
# own box instead of waiting to find out during a real incident.
dpi_selftest() {
  clear
  [[ -f "$CONF" ]] || { err "Set up the tunnel first."; pause; return; }
  if [[ "$(json_get "$CONF" transport)" == "icmp" ]]; then
    # The self-test sends UDP at the carrier's listen port. On the ICMP carrier nothing binds
    # a port, so every probe would land on a closed port and the observer would record
    # nothing — a green "no findings" that means only that the test missed.
    err "The carrier is ICMP, which binds no port — this self-test sends UDP probes and would"
    err "measure nothing at all."
    warn "The observer is still live on this carrier: it classifies stray echo requests that"
    warn "carry this tunnel's identifier but fail to authenticate, and reports the raw socket's"
    warn "own drop counter. Use option 1 (report) to read what it has actually seen."
    pause; return
  fi
  local port lp
  port="$(json_get "$CONF" listen)"; port="${port##*:}"
  lp="$(dpi_log_path)"
  hdr "DPI observer self-test"
  printf 'Sending probe traffic to 127.0.0.1:%s — the same port the tunnel listens on.\n' "$port"
  printf '%sThis is local traffic only; nothing leaves the machine.%s\n\n' "$D" "$N"

  # Probe in the handshake format this tunnel actually speaks, so the self-test exercises
  # the code path in use rather than one the config never reaches. obfs=none has no
  # handshake cover of its own, so it falls back to a QUIC Initial — which is exactly what
  # an unsolicited prober would send at it.
  local pmode; pmode="$(json_get "$CONF" obfs 2>/dev/null)"
  case "$pmode" in quic|quic2|dtls) ;; *) pmode="quic" ;; esac
  printf '  1/2  %s handshake (what an active prober sends)...\n' "$pmode"
  "$BIN_DST" probe -target "127.0.0.1:${port}" -mode "$pmode" -sni www.google.com -count 3 || true
  printf '  2/2  random datagrams (what a port scanner sends)...\n'
  "$BIN_DST" probe -target "127.0.0.1:${port}" -mode junk -count 25 -size 200 || true

  local flush=65
  printf '\nThe observer aggregates per source and flushes every %ss, so nothing appears\n' "$flush"
  printf 'instantly — that is what keeps a scan from writing one line per packet.\n'
  printf 'Waiting %ss' "$flush"
  for _ in $(seq 1 $flush); do printf '.'; sleep 1; done
  printf '\n\n'
  "$BIN_DST" dpi-report -log "$lp" -hours 1
  pause
}

# =============================================================================
#  Anti-DPI hardening menu (desync / junk / port-hop / split)
# =============================================================================
antidpi_state() { # prints e.g. "desync=on junk=off hop=off split=off"
  [[ -f "$CONF" ]] || { printf 'no-config'; return; }
  python3 - "$CONF" 2>/dev/null <<'PY' || printf 'parse-error'
import json,sys
c=json.load(open(sys.argv[1]))
def st(k):
    v=c.get(k,{})
    return "on" if isinstance(v,dict) and v.get("enabled") else "off"
f=c.get("fec",{}) if isinstance(c.get("fec"),dict) else {}
fm=f.get("mode") or "auto"
if fm=="on": fm="on(%s+%s)"%(f.get("data",20),f.get("parity",2))
print("obfs=%s desync=%s junk=%s hop=%s split=%s spoof=%s fec=%s"%(c.get("obfs","none"),st("desync"),st("junk"),st("hop"),st("split"),st("spoof"),fm))
PY
}

# antidpi_set_fec — forward error correction (fec.go). Unlike the wire settings this does NOT
# have to match the peer: each end's mode decides only what IT sends (parity) and whether it
# reports its receive loss, and every build that knows FEC decodes parity whatever its own mode.
antidpi_set_fec() {
  [[ -f "$CONF" ]] || { err "Set up the tunnel first."; return 1; }
  if [[ "$(json_get "$CONF" transport)" == "tcp" ]]; then
    warn "The tcp carrier never loses a datagram, so FEC does not apply to it (setting kept for later)."
  fi
  printf '\n%sForward error correction%s (Reed-Solomon parity inside the encryption)\n' "$BOLD" "$N"
  printf '  %sauto%s  default. The peer reports its loss; parity is added only while it is\n' "$C" "$N"
  printf '        non-trivial, sized to it (0%% overhead on a clean path, ~10-20%% at 0.5-3%% loss)\n'
  printf '  %son%s    fixed parity: N data + M parity per group, whatever the loss\n' "$C" "$N"
  printf '  %soff%s   send no parity and no loss reports (still decodes the peer'"'"'s parity)\n' "$C" "$N"
  printf '%s\n' "${D}  Does not have to match the other server. Repairs loss a few ms after it happens,${N}"
  printf '%s\n' "${D}  below the inner TCP, instead of a full round-trip retransmission.${N}"
  local cur; cur="$(python3 -c 'import json,sys;print((json.load(open(sys.argv[1])).get("fec") or {}).get("mode") or "auto")' "$CONF" 2>/dev/null)"
  local m; m="$(ask 'Mode (auto/on/off)' "${cur:-auto}")" || return 1
  local k=0 p=0
  case "$m" in
    auto) ;;
    on)  k="$(ask_int 'Data packets per group (2-32)' '20')"
         p="$(ask_int 'Parity packets per group (1-8)' '2')" ;;
    off) ;;
    *) warn "Unknown mode '$m' — unchanged."; return 1 ;;
  esac
  python3 - "$CONF" "$m" "$k" "$p" <<'PY'
import json,sys
path,mode,k,p=sys.argv[1],sys.argv[2],int(sys.argv[3]),int(sys.argv[4])
c=json.load(open(path))
f=c.get("fec") if isinstance(c.get("fec"),dict) else {}
f["mode"]=mode
if mode=="on":
    f["data"]=max(2,min(32,k or 20)); f["parity"]=max(1,min(8,p or 2))
else:
    f.pop("data",None); f.pop("parity",None)
c["fec"]=f
json.dump(c,open(path,"w"),indent=2)
PY
  chmod 600 "$CONF"
  msg "fec mode set to '${m}'. Restart this server to apply (the other one does not need it)."
}

# antidpi_set_obfs — change the wire disguise in place. Must be changed on BOTH servers:
# the two formats are not negotiated, so a mismatch means every packet fails to open.
antidpi_set_obfs() {
  [[ -f "$CONF" ]] || { err "No config."; return 1; }
  printf '\n%sWire disguise%s (must match on BOTH servers)\n' "$BOLD" "$N"
  printf '  %snone%s  raw high-entropy datagrams\n' "$C" "$N"
  printf '  %squic%s  QUIC v1 cover — note: Iranian carriers were measured dropping every\n' "$C" "$N"
  printf '        v1 long-header packet, so the cover never arrives (tunnel still runs)\n'
  printf '  %squic2%s QUIC v2 cover (RFC 9369) — passes where v1 is dropped\n' "$C" "$N"
  printf '  %sdtls%s  DTLS 1.2 records + ClientHello cover (UDP only)\n' "$C" "$N"
  local m; m="$(ask 'Mode (none/quic/quic2/dtls)' "$(json_get "$CONF" obfs)")" || return 1
  case "$m" in
    none|quic|quic2|dtls) ;;
    *) warn "Unknown mode '$m' — unchanged."; return 1 ;;
  esac
  python3 - "$CONF" "$m" <<'PY'
import json,sys
p=sys.argv[1]
c=json.load(open(p))
c["obfs"]=sys.argv[2]
if sys.argv[2]=="dtls" and c.get("transport")=="tcp":
    print("dtls is UDP-only; leaving transport tcp would fail to start — switching to udp.")
    c["transport"]="udp"
json.dump(c,open(p,"w"),indent=2)
PY
  chmod 600 "$CONF"
  msg "obfs set to '$m'. Set the SAME value on the other server, then restart both."
}

antidpi_set() { # antidpi_set MODULE true|false
  [[ -f "$CONF" ]] || { err "Set up the tunnel first."; return 1; }
  python3 - "$CONF" "$1" "$2" <<'PY'
import json,sys
p,mod,want=sys.argv[1],sys.argv[2],sys.argv[3]=="true"
c=json.load(open(p))
c.setdefault(mod,{})["enabled"]=want
# fill sane defaults if the block was absent, so a first enable is complete
d=c[mod]
if mod=="desync": d.setdefault("repeats",4); d.setdefault("autottl",True); d.setdefault("delta",-1); d.setdefault("badsum",False)
if mod=="junk":   d.setdefault("count",8); d.setdefault("min_ms",5); d.setdefault("max_ms",50)
if mod=="hop":    d.setdefault("ports",[443,8443,2053,2083,2087,2096]); d.setdefault("interval",30)
if mod=="split":  d.setdefault("frag_pos",24)
json.dump(c,open(p,"w"),indent=2)
PY
  chmod 600 "$CONF"
}

antidpi_set_hop_ports() {
  local hp
  while true; do
    hp="$(ask "Port set (comma separated, IDENTICAL and same order on BOTH servers)" "443,8443,2053,2083,2087,2096")" || break
    busy_ports udp "$hp" && break
    warn "Enter a set without those ports, identical on both servers."
  done
  hp="$(printf '%s' "$hp" | tr -d ' ')"
  python3 - "$CONF" "$hp" <<'PY'
import json,sys
p,ports=sys.argv[1],[int(x) for x in sys.argv[2].split(',') if x.strip().isdigit()]
c=json.load(open(p))
c.setdefault("hop",{})["ports"]=ports or [443,8443,2053,2083,2087,2096]
json.dump(c,open(p,"w"),indent=2)
PY
  chmod 600 "$CONF"
  local p
  for p in ${hp//,/ }; do open_firewall "$p"; done
  msg "hop ports set. Open them in the cloud firewall on BOTH servers."
}

# icmp_menu — the ICMP carrier's settings, live. Same split as the wizard: the top group is
# local to this host, the bottom group changes the wire and has to be mirrored on the peer.
icmp_menu() {
  [[ -f "$CONF" ]] || { err "Set up the tunnel first."; pause; return; }
  if [[ "$(json_get "$CONF" transport)" != "icmp" ]]; then
    warn "The carrier transport is not 'icmp' — these settings are ignored until it is."
    confirm "Show them anyway" || return
  fi
  while true; do
    clear
    local cur
    cur="$(python3 - "$CONF" 2>/dev/null <<'PY'
import json,sys
c=json.load(open(sys.argv[1])).get("icmp",{})
print("readers=%s batch=%s filter=%s suppress=%s id_pool=%s rotate=%ss mimic=%s" % (
  c.get("readers",0), c.get("batch",32), c.get("kernel_filter",True),
  c.get("suppress_replies",True), c.get("id_pool",1), c.get("id_rotate_sec",60),
  c.get("mimic_ping",False)))
PY
)"
    printf '%s\n' "${BOLD}${C}+-- ICMP carrier ------------------------------------+${N}"
    printf '  current: %s%s%s\n\n' "$W" "${cur:-unreadable}" "$N"
    printf '%s\n' "${D}  1-3 are local to this host and may differ between the two servers.${N}"
    printf '%s\n' "${D}  4-6 change the wire and MUST be identical on BOTH servers.${N}"
    printf '%s\n' "${D}  8 controls the AE-2 rate shaper; keep its values aligned on both ends.${N}"
    cat <<EOF

  ${C}1${N}) receive goroutines      (0 = one per core, capped at 8)
  ${C}2${N}) messages per syscall    (sendmmsg/recvmmsg batch; 1 = off)
  ${C}3${N}) toggle kernel packet filter (BPF on the raw socket)
  ${C}4${N}) identifier pool size    (1 = no rotation, max 8)
  ${C}5${N}) identifier rotation interval
  ${C}6${N}) toggle ping mimicry     (16-byte timeval prefix)
  ${C}7${N}) toggle echo-reply suppression (firewall rule)
  ${C}8${N}) rate limit + jitter (base Mbit/s, then ±%)
  ${C}0${N}) back (restart to apply)
EOF
    local c; c="$(ask 'Choose' '')" || return
    case "$c" in
      1) icmp_set readers "$(ask_int 'Receive goroutines' '0')" ;;
      2) icmp_set batch "$(ask_int 'Messages per syscall' '32')" ;;
      3) icmp_toggle kernel_filter ;;
      4) icmp_set id_pool "$(ask_int 'Identifiers in the set (1-8)' '1')"
         warn "Set the SAME id_pool on the other server, then restart both." ;;
      5) icmp_set id_rotate_sec "$(ask_int 'Seconds per identifier' '60')"
         warn "Set the SAME interval on the other server, then restart both." ;;
      6) icmp_toggle mimic_ping
         warn "Ping mimicry must match on BOTH servers, or every packet fails to authenticate." ;;
      7) icmp_toggle suppress_replies ;;
      8)
        local rv jv
        rv="$(ask 'Base rate in Mbit/s (0=unlimited)' "$(json_get "$CONF" rate_mbps)")"
        [[ -n "$rv" ]] || rv=0
        if ! [[ "$rv" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
          warn "Rate is not numeric — unchanged."
        else
          jv=0
          if [[ "$rv" != 0 ]]; then
            jv="$(ask 'Jitter percent (0=fixed, typical 20-30)' "$(json_get "$CONF" rate_jitter_pct)")"
            [[ -n "$jv" ]] || jv=0
            if ! [[ "$jv" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
              warn "Jitter is not numeric — using 0."; jv=0
            fi
          fi
          python3 - "$CONF" "$rv" "$jv" <<'PYRATE'
import json,sys
p,rate,jit=sys.argv[1],float(sys.argv[2]),float(sys.argv[3])
c=json.load(open(p)); c['rate_mbps']=rate; c['rate_jitter_pct']=jit
json.dump(c,open(p,'w'),indent=2)
PYRATE
          chmod 600 "$CONF"
          msg "rate set to ${rv} Mbit/s ±${jv}% (restart both peers to apply)."
        fi
        ;;
      0) if confirm "Restart aestun now to apply changes?"; then systemctl restart "$UNIT" && msg "restarted."; fi
         return ;;
      *) warn "invalid option"; sleep 1 ;;
    esac
  done
}

icmp_set() { # icmp_set KEY INT
  python3 - "$CONF" "$1" "$2" <<'PY'
import json,sys
p,k,v=sys.argv[1],sys.argv[2],int(sys.argv[3])
c=json.load(open(p)); c.setdefault("icmp",{})[k]=v
json.dump(c,open(p,"w"),indent=2)
PY
  chmod 600 "$CONF"
}

# antidpi_set_spoof_ips KEY — KEY is fake_ips (decoy sources for desync) or source_ips
# (carrier SNAT pool). Validated as IPv4 before anything is written.
antidpi_set_spoof_ips() {
  local key="$1" cur ips
  [[ -f "$CONF" ]] || { err "Set up the tunnel first."; return 1; }
  cur="$(python3 -c 'import json,sys;print(",".join(json.load(open(sys.argv[1])).get("spoof",{}).get(sys.argv[2],[])))' "$CONF" "$key" 2>/dev/null)"
  ips="$(ask "IPv4 addresses, comma separated (Enter keeps the current list, '-' clears it)" "$cur")" || return 1
  ips="$(printf '%s' "$ips" | tr -d ' ')"
  [[ "$ips" == "-" || "$ips" == none ]] && ips=""
  if ! python3 - "$CONF" "$key" "$ips" <<'PY'
import json,sys,ipaddress
p,k,raw=sys.argv[1],sys.argv[2],sys.argv[3]
ips=[x for x in raw.split(',') if x]
for x in ips: ipaddress.IPv4Address(x)   # raises on anything that is not an IPv4 address
c=json.load(open(p)); c.setdefault("spoof",{})[k]=ips
json.dump(c,open(p,"w"),indent=2)
PY
  then
    err "Not a list of IPv4 addresses — nothing changed."; return 1
  fi
  chmod 600 "$CONF"
  msg "spoof.${key} = ${ips:-<none>}. Restart to apply."
  if [[ "$key" == source_ips ]]; then
    warn "Use only addresses assigned to THIS host: replies to any other address never come back."
  fi
}

icmp_toggle() { # icmp_toggle KEY
  python3 - "$CONF" "$1" <<'PY'
import json,sys
p,k=sys.argv[1],sys.argv[2]
c=json.load(open(p)); d=c.setdefault("icmp",{})
d[k]=not d.get(k, k in ("kernel_filter","suppress_replies"))
json.dump(c,open(p,"w"),indent=2)
print("%s is now %s"%(k,d[k]))
PY
  chmod 600 "$CONF"
}

antidpi_menu() {
  if [[ -f "$CONF" && "$(json_get "$CONF" transport)" == "icmp" ]]; then
    # On a ping carrier obfs is refused by the binary and port hopping has no ports to hop.
    # desync and junk do apply — the binary dispatches "desync" to the ICMP injector (decoy
    # pings) rather than the QUIC one — so offer exactly those two.
    while true; do
      clear
      local st; st="$(antidpi_state)"
      printf '%s\n' "${BOLD}${C}+-- Anti-DPI hardening (ICMP carrier) ---------------+${N}"
      printf '  current: %s%s%s\n\n' "$W" "$st" "$N"
      printf '%s\n' "${D}  desync = a burst of ordinary 64-byte decoy pings carrying this tunnel's${N}"
      printf '%s\n' "${D}           identifier, at a TTL that expires before the peer${N}"
      printf '%s\n' "${D}  junk   = flow-start cover traffic${N}"
      printf '%s\n' "${D}  fec    = Reed-Solomon parity against path loss (auto by default)${N}"
      printf '%s\n' "${D}  obfs and port hopping do not apply on this carrier; identifier rotation${N}"
      printf '%s\n' "${D}  and ping mimicry live in menu 'i'.${N}"
      cat <<EOF

  ${C}1${N}) toggle desync (decoy pings)
  ${C}2${N}) toggle junk
  ${C}f${N}) forward error correction (auto/on/off)
  ${C}0${N}) back (restart to apply)
EOF
      local ic; ic="$(ask 'Choose' '')" || return
      case "$ic" in
        1) if [[ "$st" == *desync=on* ]]; then antidpi_set desync false; else antidpi_set desync true; fi ;;
        2) if [[ "$st" == *junk=on* ]]; then antidpi_set junk false; else antidpi_set junk true; fi ;;
        f|F) antidpi_set_fec; pause ;;
        0) if confirm "Restart aestun now to apply changes?"; then systemctl restart "$UNIT" && msg "restarted."; fi
           return ;;
        *) warn "invalid option"; sleep 1 ;;
      esac
    done
  fi
  while true; do
    clear
    local state; state="$(antidpi_state)"
    printf '%s\n' "${BOLD}${C}+-- Anti-DPI hardening --------------------------------+${N}"
    printf '  current: %s%s%s\n\n' "$W" "$state" "$N"
    printf '%s\n' "${D}  All off by default. Enable only what your path needs (README §15).${N}"
    printf '%s\n' "${D}  desync = in-process fake QUIC injector (replaces zapret)${N}"
    printf '%s\n' "${D}  junk   = flow-start cover traffic${N}"
    printf '%s\n' "${D}  hop    = keyed UDP port hopping (open ports on BOTH ends; disables offload)${N}"
    printf '%s\n' "${D}  split  = IP-fragment the desync fakes${N}"
    printf '%s\n' "${D}  fec    = Reed-Solomon parity against path loss (auto by default; udp/icmp)${N}"
    cat <<EOF

  ${C}1${N}) toggle desync
  ${C}2${N}) toggle junk
  ${C}3${N}) toggle port hopping
  ${C}4${N}) toggle split
  ${C}5${N}) set port-hopping ports
  ${C}6${N}) change wire disguise (none/quic/quic2/dtls)
  ${C}7${N}) toggle spoof (auto-NAT for tunnel clients: ip_forward + MASQUERADE)
  ${C}8${N}) spoof: decoy source-IP pool for desync (fake_ips)
  ${C}9${N}) spoof: carrier source-IP pool, round-robin SNAT (source_ips; IPs you own only)
  ${C}f${N}) forward error correction (auto/on/off)
  ${C}0${N}) back (restart to apply)
EOF
    local c; c="$(ask 'Choose' '')" || return
    case "$c" in
      f|F) antidpi_set_fec; pause ;;
      7) if [[ "$state" == *spoof=on* ]]; then antidpi_set spoof false; else antidpi_set spoof true; fi ;;
      8) antidpi_set_spoof_ips fake_ips; pause ;;
      9) antidpi_set_spoof_ips source_ips; pause ;;
      1) if [[ "$state" == *desync=on* ]]; then antidpi_set desync false; else antidpi_set desync true; fi ;;
      2) if [[ "$state" == *junk=on* ]]; then antidpi_set junk false; else antidpi_set junk true; fi ;;
      3) if [[ "$state" == *hop=on* ]]; then antidpi_set hop false; else
           antidpi_set hop true
           warn "Port hopping needs the whole port set open on BOTH servers, and disables kernel offload."
           antidpi_set_hop_ports
         fi ;;
      4) if [[ "$state" == *split=on* ]]; then antidpi_set split false; else antidpi_set split true; fi ;;
      5) antidpi_set_hop_ports ;;
      6) antidpi_set_obfs; pause ;;
      0) if confirm "Restart aestun now to apply changes?"; then restart_check; fi
         return ;;
      *) warn "invalid option"; sleep 1 ;;
    esac
  done
}

# =============================================================================
#  Auto-test — sweep every method/protocol on the LIVE tunnel, measure each, pick the
#  best, and apply it. Reconfigures BOTH ends, so it needs SSH to the foreign server;
#  the password is asked once, held in a 0600 temp file for sshpass, and shredded after.
# =============================================================================
autotest() {
  clear; hdr "Auto-test: sweep methods & protocols, apply the best"
  [[ -f "$CONF" ]] || { err "Set up the tunnel first."; pause; return; }
  local role; role="$(json_get "$CONF" role)"
  [[ "$role" == "a" ]] || { err "Run auto-test from the role 'a' (Iran/inside) server — it drives the sweep."; pause; return; }
  command -v jq >/dev/null 2>&1 || { err "jq is required."; pause; return; }
  command -v python3 >/dev/null 2>&1 || { err "python3 is required."; pause; return; }
  command -v sshpass >/dev/null 2>&1 || apt-get install -y sshpass >/dev/null 2>&1
  command -v sshpass >/dev/null 2>&1 || { err "sshpass is required (apt-get install sshpass)."; pause; return; }

  local peer host peerip; peer="$(json_get "$CONF" peer)"; host="${peer%:*}"
  printf '\n%sThis reconfigures BOTH servers repeatedly and briefly interrupts the tunnel\n' "$Y"
  printf '(~70s per variant, ~6 min total — the window is long ON PURPOSE so a delayed\n'
  printf 'volumetric throttle shows up and a doomed variant is not picked). Maintenance\n'
  printf 'window only, not peak hours.%s\n\n' "$N"
  local fuser fhost fpass
  fhost="$(ask 'Foreign (role b) SSH host' "$host")"
  fuser="$(ask 'Foreign SSH user' 'root')"
  printf '%sForeign SSH password%s (hidden): ' "$W" "$N"; read -rs fpass; printf '\n'
  [[ -n "$fpass" ]] || { err "No password."; pause; return; }

  local pwf; pwf="$(mktemp)"; chmod 600 "$pwf"; printf '%s' "$fpass" > "$pwf"; unset fpass
  # ssh reads stdin, and the sweep runs dozens of ssh commands: with piped answers (or keys typed
  # during the ~11-minute run) they swallow the rest of the input, including the answer to
  # "Apply?", which then falls back to its default. Park the real stdin on fd 3, give the sweep
  # /dev/null, and hand it back before the next prompt.
  exec 3<&0 0</dev/null
  local RSSH="sshpass -f $pwf ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 $fuser@$fhost"
  local RSCP="sshpass -f $pwf scp -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10"
  if ! $RSSH 'echo ok' >/dev/null 2>&1; then
    err "SSH to foreign failed."; shred -u "$pwf" 2>/dev/null||rm -f "$pwf"
    { exec 0<&3 3<&-; } 2>/dev/null; pause; return
  fi
  msg "SSH to foreign OK."
  [[ -n "$PEER" ]] && ! $RSSH "test -f $RCONF" >/dev/null 2>&1 && RCONF="/etc/aestun/config.json"

  # --- throughput measurement: make sure it can actually run -------------------------------
  # The Mbit/s column is produced by iperf3 running ACROSS the tunnel (client here, server on
  # the foreign end). iperf3 is not part of the install, so on a fresh pair of servers it is
  # missing and the sweep used to skip the measurement in silence — every variant reported a
  # bare "-" and the ranking collapsed to loss-only, because a missing rate scores as 0 for
  # every variant. Install it on BOTH ends up front, and if that is impossible say so once
  # here instead of leaving an unexplained empty column.
  local IPERF_OK=1
  if ! command -v iperf3 >/dev/null 2>&1; then
    msg "Installing iperf3 locally (needed for the Mbit/s column)..."
    DEBIAN_FRONTEND=noninteractive apt-get install -y iperf3 >/dev/null 2>&1 \
      || { apt-get update -qq >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y iperf3 >/dev/null 2>&1; }
  fi
  command -v iperf3 >/dev/null 2>&1 || IPERF_OK=0
  if ! $RSSH 'command -v iperf3 >/dev/null 2>&1'; then
    msg "Installing iperf3 on the foreign server..."
    $RSSH 'DEBIAN_FRONTEND=noninteractive apt-get install -y iperf3 >/dev/null 2>&1 || { apt-get update -qq >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y iperf3 >/dev/null 2>&1; }' >/dev/null 2>&1
    $RSSH 'command -v iperf3 >/dev/null 2>&1' || IPERF_OK=0
  fi
  if [[ "$IPERF_OK" == 1 ]]; then
    msg "Throughput per variant: iperf3 across the tunnel (60 Mbit cap, 24s, 2 slices)."
  else
    warn "iperf3 is not available on both ends — falling back to a timed SSH bulk transfer"
    warn "over the tunnel for the Mbit/s column (approximate: ssh does its own crypto, so it"
    warn "under-reports on a fast link, but it is the same path for every variant)."
  fi

  # remote config path (assume the same /etc/aestun/config.json)
  # The far end mirrors this host's layout: a location lives at the same peers/NAME.json there —
  # unless the far end runs it as its stock single tunnel (an Iran server with one foreign
  # peer usually does), in which case config.json is the one facing us.
  local RCONF="$CONF"
  # back up both configs
  cp -a "$CONF" "${CONF}.autotest.bak"
  $RSSH "cp -a $RCONF ${RCONF}.autotest.bak" >/dev/null 2>&1
  # From here both ends are being rewritten. If the sweep is interrupted (Ctrl-C, dropped SSH,
  # terminal closed) the last variant would stay live on a production tunnel and the temp file
  # holding the SSH password would stay on disk, so undo both on the way out.
  _at_abort() {
    warn "Interrupted — restoring the pre-test config on both ends."
    cp -a "${CONF}.autotest.bak" "$CONF" 2>/dev/null
    $RSSH "cp -a ${RCONF}.autotest.bak $RCONF; pkill -x iperf3; systemctl restart $UNIT" >/dev/null 2>&1
    systemctl restart "$UNIT" >/dev/null 2>&1
    shred -u "$pwf" 2>/dev/null || rm -f "$pwf"
    rm -f "${CONF}.try" "${CONF}.best" "${RESULTFILE:-}"
    { exec 0<&3 3<&-; } 2>/dev/null
    trap - INT TERM HUP
  }
  trap '_at_abort; return 1' INT TERM HUP
  local peer_ip; peer_ip="$(json_get "$CONF" peer_ip)"; peer_ip="${peer_ip:-10.8.0.2}"

  # variant table: name|overrides(JSON merged onto BOTH ends)
  # The wire-format variants come first and are worth the time even on a link that already
  # works: a disguise whose handshake cover the network silently drops still carries traffic,
  # so a passing tunnel is not evidence that its cover is intact. Measured on two Iranian
  # carriers, quic (v1) is exactly that case — the tunnel runs, the cover does not arrive.
  local variants=(
    "baseline|{}"
    "quic-v1|{\"transport\":\"udp\",\"obfs\":\"quic\"}"
    "dtls|{\"transport\":\"udp\",\"obfs\":\"dtls\"}"
    "desync+split+junk|{\"transport\":\"udp\",\"obfs\":\"quic2\",\"desync\":{\"enabled\":true,\"repeats\":6},\"split\":{\"enabled\":true},\"junk\":{\"enabled\":true}}"
    "port-hop|{\"transport\":\"udp\",\"obfs\":\"quic2\",\"hop\":{\"enabled\":true,\"ports\":[443,2053,2083,2087,2096],\"interval\":20}}"
    "tcp+tls|{\"transport\":\"tcp\",\"obfs\":\"quic\",\"junk\":{\"enabled\":true}}"
    "tcp+tls+rotate|{\"transport\":\"tcp\",\"obfs\":\"quic\",\"junk\":{\"enabled\":true},\"tcp_rotate\":{\"enabled\":true,\"interval_sec\":15}}"
    # The ICMP carrier has to be in the sweep, because on the link this was built for it is
    # the method that wins outright: UDP lost ~42% at every offered rate in ~94 ms blackouts
    # and TCP was throttled to a blackhole within seconds, while ICMP echo crossed the same
    # path at the same moment at full rate. A sweep that cannot select it cannot find that.
    # It takes no obfs and no port hopping; "desync" here means the native decoy-ping
    # injector, which is the ICMP equivalent of a fake burst.
    "icmp|{\"transport\":\"icmp\",\"obfs\":\"none\",\"hop\":{\"enabled\":false}}"
    "icmp+desync|{\"transport\":\"icmp\",\"obfs\":\"none\",\"hop\":{\"enabled\":false},\"desync\":{\"enabled\":true,\"repeats\":4}}"
  )

  local best_name="" best_loss=100 best_rate="-" best_score=-1000000 best_over="{}"
  local SSH_FB_OK=1   # the no-iperf3 throughput fallback is still worth trying
  local RESULTFILE; RESULTFILE="$(mktemp)"
  printf '%-18s %6s %8s %9s %-7s %s\n' "VARIANT" "LOSS%" "PING_ms" "Mbit/s" "VIA" "NOTE" | tee "$RESULTFILE"
  printf '%s\n' "----------------------------------------------------------------------" | tee -a "$RESULTFILE"

  local v name over
  for v in "${variants[@]}"; do
    name="${v%%|*}"; over="${v#*|}"
    # build + push configs (merge onto each end's OWN base backup, preserving role/ip/peer)
    python3 - "$CONF" "$over" > "${CONF}.try" <<'PY'
import json,sys
c=json.load(open(sys.argv[1])); o=json.loads(sys.argv[2])
def m(a,b):
    for k,v in b.items():
        a[k]=m(a[k],v) if isinstance(v,dict) and isinstance(a.get(k),dict) else v
    return a
# reset the four method blocks to off first, so each variant is clean
for blk in ("desync","junk","hop","split","tcp_rotate"):
    c.setdefault(blk,{})["enabled"]=False
c["transport"]="udp"; c["obfs"]="quic2"
m(c,o)
# reverse runs on udp without hopping only; a variant outside that would not start.
if c.get("transport")!="udp" or (c.get("hop") or {}).get("enabled"): c.pop("reverse",None)
json.dump(c,sys.stdout)
PY
    cp "${CONF}.try" "$CONF"
    # foreign: same merge onto its own config
    $RSSH "python3 - $RCONF '$over' > ${RCONF}.try" <<'PY' 2>/dev/null
import json,sys
c=json.load(open(sys.argv[1])); o=json.loads(sys.argv[2])
def m(a,b):
    for k,v in b.items():
        a[k]=m(a[k],v) if isinstance(v,dict) and isinstance(a.get(k),dict) else v
    return a
for blk in ("desync","junk","hop","split","tcp_rotate"):
    c.setdefault(blk,{})["enabled"]=False
c["transport"]="udp"; c["obfs"]="quic2"
m(c,o)
# reverse runs on udp without hopping only; a variant outside that would not start.
if c.get("transport")!="udp" or (c.get("hop") or {}).get("enabled"): c.pop("reverse",None)
json.dump(c,sys.stdout)
PY
    $RSSH "cp ${RCONF}.try $RCONF" >/dev/null 2>&1
    printf '%s testing %-20s%s ' "$D" "$name" "$N"
    $RSSH "systemctl restart $UNIT" >/dev/null 2>&1
    systemctl restart "$UNIT" >/dev/null 2>&1
    # Wait up to ~20s for the carrier to answer. This used to wait for rx_packets to climb, but
    # an idle tunnel sends nothing real after a restart until the next keepalive (up to ~35s
    # away), so every healthy variant looked dead ("no-carrier") whenever no user traffic was
    # flowing — exactly the maintenance-window case this test is meant to run in. A ping of the
    # peer's tunnel address both provokes the traffic and proves the path end to end.
    local up=0 i
    for i in $(seq 1 10); do
      if ping -c1 -W2 "$peer_ip" >/dev/null 2>&1; then up=1; break; fi
      sleep 1
    done
    local loss pingms rate transport throttled=0
    local rate_via="-" rate_why=""
    transport="$(json_get "$CONF" transport)"; transport="${transport:-udp}"
    if [[ "$up" == 1 ]]; then
      # SUSTAINED measurement, not a quick burst. A volumetric throttle (the kind that kills a
      # long-lived TCP+TLS flow) only engages after ~30s, so a short test would rank a
      # doomed variant as "best" — which is exactly the trap that must be avoided. Measure
      # over a 45s window in 15s slices and treat a flow that STARTS fast then COLLAPSES as
      # throttled (disqualified), and rank on the SUSTAINED (last-slice) rate, not the peak.
      rate="-"; local r_start="-" r_end="-"
      if [[ "$IPERF_OK" == 1 ]]; then
        # Restart the receiver for THIS variant and VERIFY it came up. The tunnel was just
        # restarted, so an iperf3 left over from the previous variant is still bound to an
        # address on an interface that has since been torn down and re-created: it accepts
        # nothing, the client fails, and the rate silently goes missing. If binding the tunnel
        # IP fails (tun not up yet on the far end), fall back to binding every address —
        # the client still connects over the tunnel because peer_ip routes through it.
        $RSSH "pkill -x iperf3 >/dev/null 2>&1; sleep 1; iperf3 -s -B $peer_ip -D >/dev/null 2>&1; sleep 1; pgrep -x iperf3 >/dev/null 2>&1 || iperf3 -s -D >/dev/null 2>&1" >/dev/null 2>&1
        sleep 1
        # Rate-limited (60 Mbit) and shorter, so the sweep does NOT hammer the link at line
        # rate — sustained max-rate testing is exactly what trips an ISP volumetric block, and
        # the UDP preference in the scoring is the real safeguard against picking a TCP variant.
        # Two 12s slices are still enough to catch a gross throttle-collapse.
        #
        # Read the numbers from -J (JSON), not the human table. The table parse was wrong in
        # two ways: it took the value in front of ANY "bits/sec" token, so a slow variant
        # reporting "Kbits/sec" was recorded as if it were Mbit/s (and a plain "bits/sec" the
        # same), and the "(omitted)" warm-up line produced by -O 1 became r_start, which is
        # what the start-fast/collapse check compares against. The timeout is a backstop for a
        # variant whose path blackholes mid-transfer, so one bad variant cannot hang the sweep.
        local jf; jf="$(mktemp)"
        timeout 60 iperf3 -c "$peer_ip" -b 60M -t 24 -i 12 -O 1 -J >"$jf" 2>/dev/null
        local parsed; parsed="$(python3 - "$jf" <<'PY' 2>/dev/null
import json,sys
def out(a,b): print(a,b); sys.exit(0)
try:
    d=json.load(open(sys.argv[1]))
except Exception:
    out("-","-")
if d.get("error"): out("-","-")
r=[s["bits_per_second"]/1e6 for s in (i.get("sum",{}) for i in d.get("intervals",[]))
   if not s.get("omitted") and isinstance(s.get("bits_per_second"),(int,float))]
if not r:
    e=d.get("end",{}); s=e.get("sum_received") or e.get("sum_sent") or e.get("sum") or {}
    if isinstance(s.get("bits_per_second"),(int,float)): r=[s["bits_per_second"]/1e6]
if not r: out("-","-")
out("%.1f"%r[0], "%.1f"%r[-1])
PY
)"
        rm -f "$jf"
        read -r r_start r_end <<<"${parsed:-- -}"
        if [[ "$r_end" =~ ^[0-9.]+$ ]]; then
          rate="$r_end"; rate_via="iperf3"
        else
          rate_why="iperf3-failed"
        fi
        if [[ "$r_start" =~ ^[0-9.]+$ && "$r_end" =~ ^[0-9.]+$ ]]; then
          awk "BEGIN{exit !($r_start>20 && $r_end < $r_start*0.5)}" && throttled=1
        fi
      else
        rate_why="no-iperf3"
      fi
      if [[ ! "$rate" =~ ^[0-9.]+$ && "$SSH_FB_OK" == 1 ]]; then
        # Fallback so the column is never empty: push a fixed block of zeros to the peer's
        # TUNNEL IP over SSH and time it. It needs nothing installed (sshpass is already a
        # requirement) and it crosses the same carrier, which is all the ranking needs. The
        # cost of the SSH handshake is measured separately and subtracted, otherwise a fast
        # link would be dominated by connection setup rather than transfer.
        local SSHOPT="-o StrictHostKeyChecking=accept-new -o ConnectTimeout=8"
        local SZ=26214400 t0 t1 b0 b1 base_ns el_ns
        b0="$(date +%s%N)"
        sshpass -f "$pwf" ssh $SSHOPT "$fuser@$peer_ip" true >/dev/null 2>&1
        b1="$(date +%s%N)"; base_ns=$(( b1 - b0 )); (( base_ns < 0 )) && base_ns=0
        t0="$(date +%s%N)"
        # Feed the zeros in by redirection rather than a pipe: `set -o pipefail` is in effect
        # for this script, and in a pipe a SIGPIPE on head would mark a completed transfer as
        # a failure. This way the status is ssh's (or timeout's) alone.
        if timeout 90 sshpass -f "$pwf" ssh $SSHOPT "$fuser@$peer_ip" 'cat >/dev/null' \
             < <(head -c "$SZ" /dev/zero) 2>/dev/null; then
          t1="$(date +%s%N)"; el_ns=$(( t1 - t0 - base_ns )); (( el_ns < 1000000 )) && el_ns=1000000
          rate="$(awk -v n="$el_ns" -v sz="$SZ" 'BEGIN{printf "%.1f", sz*8/(n/1e9)/1e6}')"
          rate_via="ssh~"; rate_why=""
        else
          # sshd is not reachable on the tunnel IP. Do not retry it on the remaining variants:
          # each attempt burns two connect timeouts and the answer will not change.
          SSH_FB_OK=0
          rate_why="${rate_why:+$rate_why/}ssh-failed"
        fi
      fi
      # loss + latency from a 20s ping (also catches a blackhole the throttle causes)
      local pout; pout="$(ping -c 40 -i 0.5 -W 2 "$peer_ip" 2>/dev/null)"
      loss="$(printf '%s' "$pout" | sed -nE 's/.* ([0-9.]+)% packet loss.*/\1/p' | head -1)"
      pingms="$(printf '%s' "$pout" | sed -nE 's#.*= [0-9.]+/([0-9.]+)/.*#\1#p' | head -1)"
      # high sustained loss is itself a throttle/blackhole signature
      awk "BEGIN{exit !(${loss:-0} >= 25)}" && throttled=1
    else
      loss="100"; pingms="-"; rate="0"; rate_via="-"; rate_why="no-carrier"; throttled=1
    fi
    : "${loss:=100}" "${pingms:=-}" "${rate:=-}"
    local tag=""; [[ "$throttled" == 1 ]] && tag="THROTTLED"
    # Say WHY a rate is missing instead of printing a bare "-": an unmeasured variant scores as
    # 0 Mbit/s, so the operator has to be able to tell "this link is slow" from "nothing measured".
    [[ -n "$rate_why" ]] && tag="${tag:+$tag }${rate_why}"
    printf '%-18s %6s %8s %9s %-7s %s\n' "$name" "$loss" "$pingms" "$rate" "$rate_via" "$tag" | tee -a "$RESULTFILE"
    # Scoring: a throttled variant is disqualified outright. Otherwise rank on sustained
    # throughput, penalise loss hard, and give the datagram carriers a bonus — neither risks
    # the volumetric TCP throttle, and both report honest latency (the TCP path can report a
    # bogus sub-RTT ping). ICMP gets the same bonus as UDP rather than none: it is a datagram
    # carrier with the same properties, and on the link this was written for it is the only
    # one that survives the path at all. Leaving it unbonused would have the sweep pick a UDP
    # variant losing 42% over an ICMP one losing 0.4%.
    local score
    if [[ "$throttled" == 1 ]]; then
      score=-100000
    else
      score="$(awk -v r="$rate" -v l="$loss" -v t="$transport" 'BEGIN{
        rr=(r ~ /^[0-9.]+$/)?r:0; ll=(l ~ /^[0-9.]+$/)?l:100;
        printf "%.2f", rr - ll*5 + ((t=="udp"||t=="icmp")?40:0)}')"
    fi
    awk "BEGIN{exit !($score > $best_score)}" && {
      best_score="$score"; best_name="$name"; best_loss="$loss"; best_rate="$rate"; best_over="$over"
    }
  done

  $RSSH 'pkill -x iperf3 2>/dev/null' >/dev/null 2>&1
  { exec 0<&3 3<&-; } 2>/dev/null   # the sweep is over: prompts read the real stdin again
  echo
  hdr "Auto-test result"
  cat "$RESULTFILE"
  echo
  if [[ -n "$best_name" ]]; then
    local rate_txt="throughput not measured"
    [[ "$best_rate" =~ ^[0-9.]+$ ]] && rate_txt="~${best_rate} Mbit/s"
    msg "Best variant: ${BOLD}${best_name}${N} (loss ${best_loss}%, ${rate_txt})"
    if ask_yn "Apply '${best_name}' to BOTH servers now" "Y"; then
      # Apply the winning OVERRIDES onto EACH end's own pre-test base — never copy one end's
      # whole config to the other, which would clobber the role/listen/peer/IPs and blackhole
      # the tunnel. This is the same per-end merge the sweep used.
      autotest_merge "${CONF}.autotest.bak" "$best_over" "$CONF"
      $RSSH "$(autotest_merge_remote_cmd "${RCONF}.autotest.bak" "$best_over" "$RCONF")" >/dev/null 2>&1
      chmod 600 "$CONF"; $RSSH "chmod 600 $RCONF" >/dev/null 2>&1
      $RSSH "systemctl restart $UNIT" >/dev/null 2>&1; systemctl restart "$UNIT" >/dev/null 2>&1
      msg "Applied. The tunnel is now running: ${best_name}."
      echo "Enabled: $(jq -c '{transport,obfs,desync:.desync.enabled,split:.split.enabled,junk:.junk.enabled,hop:.hop.enabled,tcp_rotate:.tcp_rotate.enabled}' "$CONF")"
    else
      cp "${CONF}.autotest.bak" "$CONF"; $RSSH "cp ${RCONF}.autotest.bak $RCONF" >/dev/null 2>&1
      $RSSH "systemctl restart $UNIT" >/dev/null 2>&1; systemctl restart "$UNIT" >/dev/null 2>&1
      warn "Reverted to the pre-test config on both ends."
    fi
  else
    err "No variant came up cleanly; reverting."
    cp "${CONF}.autotest.bak" "$CONF"; $RSSH "cp ${RCONF}.autotest.bak $RCONF" >/dev/null 2>&1
    $RSSH "systemctl restart $UNIT" >/dev/null 2>&1; systemctl restart "$UNIT" >/dev/null 2>&1
  fi
  trap - INT TERM HUP
  shred -u "$pwf" 2>/dev/null || rm -f "$pwf"
  rm -f "${CONF}.try" "${CONF}.best" "$RESULTFILE"
  pause
}

# autotest_merge BASE OVERRIDES OUT — merge the variant overrides onto BASE (an end's own
# config, so role/listen/peer are preserved), resetting the method blocks first. Used at apply.
autotest_merge() {
  python3 - "$1" "$2" > "$3" <<'PY'
import json,sys
c=json.load(open(sys.argv[1])); o=json.loads(sys.argv[2])
def m(a,b):
    for k,v in b.items():
        a[k]=m(a[k],v) if isinstance(v,dict) and isinstance(a.get(k),dict) else v
    return a
for blk in ("desync","junk","hop","split","tcp_rotate"):
    c.setdefault(blk,{})["enabled"]=False
c["transport"]="udp"; c["obfs"]="quic2"
m(c,o)
# reverse runs on udp without hopping only; a variant outside that would not start.
if c.get("transport")!="udp" or (c.get("hop") or {}).get("enabled"): c.pop("reverse",None)
json.dump(c,sys.stdout)
PY
}

# autotest_merge_remote_cmd BASE OVERRIDES OUT — echoes a self-contained remote command that
# performs the same per-end merge on the foreign server (base64-packed so quoting is safe).
autotest_merge_remote_cmd() {
  local py; py=$(cat <<'PY'
import json,sys,base64
base,ovr,out=sys.argv[1],base64.b64decode(sys.argv[2]).decode(),sys.argv[3]
c=json.load(open(base)); o=json.loads(ovr)
def m(a,b):
    for k,v in b.items():
        a[k]=m(a[k],v) if isinstance(v,dict) and isinstance(a.get(k),dict) else v
    return a
for blk in ("desync","junk","hop","split","tcp_rotate"):
    c.setdefault(blk,{})["enabled"]=False
c["transport"]="udp"; c["obfs"]="quic2"
m(c,o)
if c.get("transport")!="udp" or (c.get("hop") or {}).get("enabled"): c.pop("reverse",None)
json.dump(c,open(out,"w"))
PY
)
  local ovr_b64; ovr_b64="$(printf '%s' "$2" | base64 -w0)"
  printf "python3 -c %q %q %q %q" "$py" "$1" "$ovr_b64" "$3"
}

status_line() {
  local st ins peer tr ob
  st="$(svc_active "$UNIT")"
  if [[ -z "$PEER" ]] && systemctl is-active --quiet aestun-mp.service 2>/dev/null; then
    st="multipath active"
  fi
  ins="not configured"; [[ -f "$CONF" ]] && ins="configured"
  [[ -n "$PEER" ]] && ins="location: ${BOLD}${PEER}${N}${D} (${UNIT}.service)"
  local st_c="$R"; [[ "$st" == active || "$st" == "multipath active" ]] && st_c="$G"
  peer="$(json_get "$CONF" peer 2>/dev/null)"
  # The wire format is the thing most likely to be wrong (it has to match on both ends and
  # there are now four of them), so it belongs on the status line rather than three menus in.
  tr="$(json_get "$CONF" transport 2>/dev/null)"; ob="$(json_get "$CONF" obfs 2>/dev/null)"
  local rv=""; [[ "$(json_get "$CONF" reverse 2>/dev/null)" =~ ^[Tt]rue$ ]] && rv="+reverse"
  printf '%s\n' "${D}status: ${st_c}${st}${N}${D} | ${ins} | peer: ${peer:-–} | wire: ${tr:-udp}+${ob:-none}${rv} | arch: $(arch_tag)${N}"
}

# =============================================================================
#  WebSocket / CDN carrier and reverse direction (ws.go, wscarrier.go, reverse.go)
# =============================================================================
#  ws      : the tunnel as binary WebSocket messages over TLS (or plain HTTP), so it can ride
#            a CDN: the dialling server talks to the CDN edge and never to the far server's
#            own address. The listener answers nginx's 404 to anything but the tunnel's
#            upgrade, and admits a connection only once its first message authenticates.
#  reverse : the OUTSIDE server (role b) opens the carrier flow and the inside server only
#            answers — it sends nothing to an address that has not authenticated. udp and ws
#            only, never with port hopping. Like key/cipher/obfs it is not negotiated: set it
#            on BOTH servers.
WS_PREV="${CONF_DIR}/config.pre-ws.json"   # the carrier settings 'ws off' goes back to

# cfg_dials — does this end open the carrier flow? role a, or role b under reverse.
cfg_dials() {
  python3 - "$CONF" <<'PY' 2>/dev/null
import json, sys
c = json.load(open(sys.argv[1]))
sys.exit(0 if (c.get("role") == "a") != bool(c.get("reverse")) else 1)
PY
}

# ws_state — one line: carrier, direction, and the ws block as this end uses it.
ws_state() {
  python3 - "$CONF" <<'PY' 2>/dev/null
import json, sys
c = json.load(open(sys.argv[1])); w = c.get("ws") or {}
dials = (c.get("role") == "a") != bool(c.get("reverse"))
tr = c.get("transport", "udp")
s = "transport=%s  reverse=%s  this end %s" % (tr, "on" if c.get("reverse") else "off",
                                               "DIALS" if dials else "LISTENS")
if tr == "ws":
    if dials:
        s += "  url=" + (w.get("url") or "-")
        if w.get("connect"): s += " via " + w["connect"]
        if w.get("insecure"): s += " (certificate not verified)"
    else:
        s += "  listen=%s  cert=%s" % (c.get("listen", "-"), w.get("cert") or "self-signed")
    if w.get("rotate_sec"): s += "  rotate=%ss" % w["rotate_sec"]
elif tr == "udp" and dials and c.get("reverse"):
    s += "  dials " + (c.get("peer") or "-")
print(s)
PY
}

# restart_check — restart the tunnel unit and say whether it stayed up.
restart_check() {
  systemctl restart "${UNIT:-aestun}" || { err "restart failed — journalctl -u ${UNIT:-aestun} -n 50"; return 1; }
  sleep 2
  if systemctl is-active --quiet "${UNIT:-aestun}"; then msg "${UNIT:-aestun} restarted and active."
  else err "${UNIT:-aestun} is not active: journalctl -u ${UNIT:-aestun} -n 50"; return 1; fi
  # zapret's NFQUEUE rules are derived from the carrier (port, transport); re-arm them.
  if [[ -f "$ZAP_SERVICE" ]] && systemctl is-enabled -q aestun-zapret 2>/dev/null && [[ -z "$PEER" ]]; then
    zap_enable quiet >/dev/null 2>&1 && msg "zapret re-armed for the new carrier."
  fi
}

# ws_apply dial URL [CONNECT] [insecure]  |  ws_apply listen PORT [CERT KEY]  |  ws_apply off
ws_apply() {
  local mode="${1:-}"; shift || true
  [[ -f "$CONF" ]] || { err "Set up the tunnel first."; return 1; }
  case "$mode" in
    dial)
      cfg_dials || { err "This end listens (role b without reverse): use 'ws listen PORT' here, 'ws dial URL' on the other server."; return 1; }
      [[ "${1:-}" =~ ^wss?://[^/:]+ ]] || { err "URL must look like wss://host[:port][/path] or ws://host[:port]"; return 1; } ;;
    listen)
      cfg_dials && { err "This end dials (role a, or role b under reverse): use 'ws dial URL' here."; return 1; }
      is_port "${1:-}" || { err "usage: ws listen PORT [CERT KEY]"; return 1; }
      if [[ -n "${2:-}" ]]; then [[ -r "$2" && -r "${3:-}" ]] || { err "certificate/key not readable: $2 ${3:-}"; return 1; }; fi ;;
    off)
      [[ -f "$WS_PREV" ]] || { err "No saved pre-ws carrier ($WS_PREV); set transport by hand (menu 7)."; return 1; } ;;
    *) err "usage: ws dial URL [CONNECT] [insecure] | ws listen PORT [CERT KEY] | ws off"; return 1 ;;
  esac
  local cur; cur="$(json_get "$CONF" transport)"
  # Remember the carrier this end had before its first switch to ws, so 'off' can go back.
  [[ "$mode" != off && "${cur:-udp}" != ws ]] && cp -a "$CONF" "$WS_PREV"
  python3 - "$CONF" "$WS_PREV" "$mode" "${1:-}" "${2:-}" "${3:-}" <<'PY' || { err "config update failed"; return 1; }
import json, sys
path, prev, mode, a1, a2, a3 = sys.argv[1:7]
c = json.load(open(path))
if mode == "off":
    p = json.load(open(prev))
    for k in ("transport", "obfs", "listen", "peer", "hop"):
        if k in p: c[k] = p[k]
        else: c.pop(k, None)
else:
    w = c.setdefault("ws", {})
    c["transport"] = "ws"
    c["obfs"] = "none"                     # the WebSocket/TLS framing is the disguise
    c.setdefault("hop", {})["enabled"] = False
    if mode == "dial":
        w["url"] = a1
        if a2 and a2 != "-": w["connect"] = a2
        else: w.pop("connect", None)
        w["insecure"] = a3 in ("1", "insecure", "yes", "true")
    else:
        host = str(c.get("listen", "0.0.0.0:51820")).rsplit(":", 1)[0] or "0.0.0.0"
        c["listen"] = "%s:%s" % (host, a1)
        if a2: w["cert"], w["cert_key"] = a2, a3
json.dump(c, open(path, "w"), indent=2)
PY
  chmod 600 "$CONF"
  if [[ "$mode" == listen ]]; then open_firewall "$1" tcp; fi
  if [[ "$mode" == off ]]; then
    local lp; lp="$(json_get "$CONF" listen)"; lp="${lp##*:}"
    [[ -n "$lp" ]] && open_firewall "$lp" "$(json_get "$CONF" transport)"
  fi
  msg "carrier: $(ws_state)"
  restart_check
  printf '  %sThe OTHER server must use transport ws too (the listener with "ws listen", the\n' "$D"
  printf '  dialler with "ws dial"), with the same key — the path is derived from it.%s\n' "$N"
}

# reverse_apply on|off [INSIDE_HOST:PORT]
reverse_apply() {
  local v="${1:-}" tr role hop
  [[ -f "$CONF" ]] || { err "Set up the tunnel first."; return 1; }
  [[ "$v" == on || "$v" == off ]] || { err "usage: reverse on|off [INSIDE_HOST:PORT]"; return 1; }
  tr="$(json_get "$CONF" transport)"; tr="${tr:-udp}"; role="$(json_get "$CONF" role)"
  hop="$(python3 -c 'import json,sys; print(bool((json.load(open(sys.argv[1])).get("hop") or {}).get("enabled")))' "$CONF" 2>/dev/null)"
  if [[ "$v" == on ]]; then
    [[ "$tr" == udp || "$tr" == ws ]] || { err "reverse works on transport udp and ws, not $tr."; return 1; }
    [[ "$hop" == True ]] && { err "reverse cannot run with port hopping: turn hopping off first (menu x)."; return 1; }
    if [[ "$role" == b && "$tr" == udp ]]; then
      local p="${2:-$(json_get "$CONF" peer)}"
      [[ "$p" =~ ^[^:]+:[0-9]+$ ]] || { err "role b dials under reverse: give the inside server's public HOST:PORT."; return 1; }
      python3 - "$CONF" "$p" <<'PY' || return 1
import json, sys
c = json.load(open(sys.argv[1])); c["peer"] = sys.argv[2]; json.dump(c, open(sys.argv[1], "w"), indent=2)
PY
    fi
  fi
  python3 - "$CONF" "$v" <<'PY' || { err "config update failed"; return 1; }
import json, sys
c = json.load(open(sys.argv[1]))
if sys.argv[2] == "on": c["reverse"] = True
else: c.pop("reverse", None)
json.dump(c, open(sys.argv[1], "w"), indent=2)
PY
  chmod 600 "$CONF"
  # The listening end needs its carrier port open inbound; under reverse that is role a.
  if [[ "$v" == on && "$role" == a ]]; then
    local lp; lp="$(json_get "$CONF" listen)"; lp="${lp##*:}"
    [[ -n "$lp" ]] && open_firewall "$lp" "$([[ "$tr" == ws ]] && echo tcp || echo udp)"
  fi
  if [[ "$tr" == ws ]]; then
    # Who dials changed, so the ws block has to change sides with it.
    warn "transport is ws: the dialling end changed. Run 'ws listen PORT' on the end that now listens"
    warn "and 'ws dial URL' on the end that now dials, or this end will not start."
  fi
  msg "reverse=${v}: $(ws_state)"
  restart_check
  printf '  %sSet reverse=%s on the OTHER server too: it is not negotiated.%s\n' "$D" "$v" "$N"
}

ws_menu() {
  while true; do
    clear; hdr "WebSocket / CDN carrier and reverse direction"
    [[ -f "$CONF" ]] || { err "Set up the tunnel first."; pause; return; }
    printf '  %s%s%s\n' "$W" "$(ws_state)" "$N"
    cat <<EOF
${D}
  ws      : the tunnel as WebSocket messages over TLS, so it can ride a CDN (Cloudflare
            proxies WebSocket on every plan). The inside server talks to the CDN edge, an
            address shared with much of the web, never to the foreign server's own address.
            A stream carrier: use it where nothing addressed to the peer gets through.
  reverse : the OUTSIDE server opens the flow and the inside server only answers, so no
            flow on the wire is one opened from inside. udp and ws only, no port hopping.
  Both settings must match on BOTH servers.${N}

  ${C}1${N}) Use the WebSocket carrier on THIS server
  ${C}2${N}) ws-check: test dialler -> CDN -> origin, step by step, without the tunnel
  ${C}3${N}) Reverse direction on/off
  ${C}4${N}) Back to the carrier this server had before ws
  ${C}0${N}) Back
EOF
    local c; c="$(ask 'Choose' '')" || return
    case "$c" in
      1) if cfg_dials; then
           local ph u cn ins=0 def
           ph="$(json_get "$CONF" peer)"; ph="${ph%:*}"
           def="wss://${ph:-tunnel.example.com}:8443"
           printf '  %sThrough Cloudflare: wss://YOUR-DOMAIN:PORT on a proxied record, PORT one of\n' "$D"
           printf '  443 2053 2083 2087 2096 8443 (TLS) or 80 8080 8880 2052 2082 2086 2095 (plain).\n'
           printf '  Directly to the origin: wss://ORIGIN-IP:PORT and skip certificate checks.%s\n' "$N"
           u="$(ask 'URL to dial' "$def")" || continue
           cn="$(ask 'Edge addresses to dial instead of the URL host (comma list, - = none)' '-')" || continue
           [[ "$u" =~ ^wss?://[0-9.]+(:|/|$) ]] && def=Y || def=N
           ask_yn "Skip certificate verification (self-signed origin, no CDN)" "$def" && ins=1
           ws_apply dial "$u" "$cn" "$ins"
         else
           local pt crt="" key=""
           printf '  %sListen on a port the CDN forwards (Cloudflare: 443 2053 2083 2087 2096 8443 for\n' "$D"
           printf '  Full/strict, 80 8080 8880 2052 2082 2086 2095 for Flexible). TLS and plain HTTP\n'
           printf '  are both answered on it; with no certificate a self-signed one is made.%s\n' "$N"
           pt="$(ask 'TCP listen port' '8443')" || continue
           if ask_yn "Use your own certificate (e.g. a Cloudflare Origin CA one)" "N"; then
             crt="$(ask_req 'Certificate file')" || continue; key="$(ask_req 'Private key file')" || continue
           fi
           ws_apply listen "$pt" "$crt" "$key"
         fi
         pause ;;
      2) "$BIN_DST" ws-check -config "$CONF"; pause ;;
      3) local v p=""; v="$(ask 'reverse on/off' 'on')" || continue
         if [[ "$v" == on && "$(json_get "$CONF" role)" == b && "$(json_get "$CONF" transport)" != ws ]]; then
           p="$(ask_req "Inside server's public HOST:PORT (this end will dial it)" "$(json_get "$CONF" peer)")" || continue
         fi
         reverse_apply "$v" $p; pause ;;
      4) ws_apply off; pause ;;
      0|"") return ;;
      *) ;;
    esac
  done
}

# =============================================================================
#  Multi-protocol carrier menu — front end for aestun-mp.sh
# =============================================================================
#  The supervisor itself is a separate script because it also runs unattended as
#  aestun-mp.service; this menu is only the operator's view of it.
MP="${MP_BIN:-/usr/local/sbin/aestun-mp.sh}"
mp_have() {
  # The copy next to this script wins: it is the newer one after an update, and its
  # "setup" refreshes the installed copy that the units run.
  local here="${BASH_SOURCE[0]%/*}/aestun-mp.sh"
  [[ -z "${MP_BIN:-}" && -x "$here" ]] && { MP="$here"; return 0; }
  [[ -x "$MP" ]]
}

multipath_menu() {
  while true; do
    clear; hdr "Multi-protocol tunnel (failover + multipath)"
    if ! mp_have; then
      err "aestun-mp.sh not found (expected $MP or next to this script)."; pause; return
    fi
    printf '%s\n' "${D}  Runs udp/quic2, udp/dtls, ws, tcp/tls and icmp as five independent carriers at"
    printf '%s\n' "  once. Applications address one stable overlay IP; the supervisor decides"
    printf '%s\n' "  which protocol carries each packet and reroutes within seconds when one is"
    printf '%s\n' "  blocked. Run 'setup' on BOTH servers before 'start'.${N}"
    cat <<EOF

  ${C}1${N}) Status (carriers, health, current route)
  ${C}2${N}) Probe every protocol now
  ${C}3${N}) Send test data over each protocol
  ${C}4${N}) Setup   (generate a config per protocol — run on BOTH servers)
  ${C}5${N}) Start   (stand down single-path service, bring all carriers up)
  ${C}6${N}) Mode -> multipath   (all healthy protocols at once)
  ${C}7${N}) Mode -> failover    (first responsive protocol only)
  ${C}8${N}) Stop multipath
  ${C}9${N}) Revert to the single-path tunnel
  ${C}0${N}) Back
EOF
    local c; c="$(ask 'Choose' '')" || return
    case "$c" in
      1) "$MP" status; pause ;;
      2) "$MP" probe; pause ;;
      3) local sz; sz="$(ask 'MiB per protocol' '8')"; "$MP" bench "$sz"; pause ;;
      4) "$MP" setup; warn "Run the same option on the OTHER server too."; pause ;;
      5) ask_yn "Stop the single-path service and start all carriers" "Y" && { "$MP" start; }; pause ;;
      6) "$MP" mode multipath; pause ;;
      7) "$MP" mode failover; pause ;;
      8) ask_yn "Stop multipath" "N" && "$MP" stop; pause ;;
      9) ask_yn "Revert to the stock single-path tunnel" "N" && "$MP" revert; pause ;;
      0|"") return ;;
      *) ;;
    esac
  done
}


main_menu() {
  while true; do
    clear
    printf '%s\n' "${BOLD}${C}+==================================================+${N}"
    printf '%s\n' "${BOLD}${C}|   aestun — anti-DPI server-to-server tunnel      |${N}"
    printf '%s\n' "${BOLD}${C}+==================================================+${N}"
    status_line
    cat <<EOF

  ${C}b${N}) Test BEFORE building       <- ping/speed of each method between chosen IPs, no SSH
  ${C}1${N}) Setup / reconfigure tunnel (quick, or advanced wizard)
  ${C}2${N}) Live monitoring dashboard
  ${C}3${N}) Service management (start/stop/restart/...)
  ${C}4${N}) Connectivity test (ping through tunnel)
  ${C}5${N}) Live logs
  ${C}l${N}) Live tunnel log            <- follow the tunnel processes themselves
  ${C}r${N}) Record live log to file    <- capture that stream for later / to send on
  ${C}6${N}) Show config
  ${C}7${N}) Edit config
  ${C}8${N}) Generate new key
  ${C}9${N}) Network optimization
  ${C}d${N}) DPI / probe log            <- who is probing, what the path is doing
  ${C}x${N}) Anti-DPI hardening         <- desync / junk / port-hop / split (native, §15)
  ${C}i${N}) ICMP carrier settings      <- readers / batching / id rotation / ping mimicry
  ${C}t${N}) Auto-test methods          <- sweep every method/protocol, apply the best (§16)
  ${C}w${N}) WebSocket/CDN + reverse    <- ride a CDN, or let the outside server dial (§7)
  ${C}m${N}) Multi-protocol tunnel      <- run 5 carriers at once: failover + multipath (§18)
  ${C}k${N}) Kernel tunnel (layered)    <- AmneziaWG inside the kernel: low CPU, disguised (§19)
  ${C}p${N}) Locations (multi-peer)     <- one foreign server to many Iran servers, or the reverse
  ${C}z${N}) zapret module (DPI bypass)
  ${C}u${N}) Uninstall tunnel
  ${C}0${N}) Exit
EOF
    local __c; __c="$(ask 'Choose' '')" || { [[ -n "$PEER" ]] && return; clear; exit 0; }
    case "$__c" in
      b|B) run_test; pause ;;
      1) setup_choice; pause ;;
      2) monitor ;;
      3) service_menu ;;
      4) test_conn ;;
      5) show_logs ;;
      l|L) live_log ;;
      r|R) record_log ;;
      6) show_config ;;
      7) edit_config ;;
      8) do_keygen ;;
      9) netopt_menu ;;
      d|D) dpi_menu ;;
      x|X) antidpi_menu ;;
      i|I) icmp_menu ;;
      t|T) autotest ;;
      w|W) ws_menu ;;
      m|M) multipath_menu ;;
      k|K) bash "${LIB_DIR}/kernel.sh" menu ;;
      p|P) if [[ -n "$PEER" ]]; then warn "already inside location '$PEER'"; sleep 1; else peers_menu; fi ;;
      z|Z) zapret_menu ;;
      u|U) uninstall_all ;;
      0) [[ -n "$PEER" ]] && return; clear; exit 0 ;;
      *) warn "invalid option"; sleep 1 ;;
    esac
  done
}


# =============================================================================
#  zap-rule — NFQUEUE plumbing for the tunnel carrier (invoked by systemd).
#  Self-configuring: peer host/port and transport come from the aestun config,
#  so it is identical on both ends. Was the standalone zapret-rules.sh.
# =============================================================================
# zap_sweep TAG [HOST [PORT]] — delete this module's NFQUEUE rules for one tunnel. Every rule carries
# a comment naming the tunnel ("aestun-zapret-main", "aestun-zapret-<location>"), and that is what
# is swept — not what the config says now. The config may have changed since 'add' (another port, a
# different hop set, the carrier switched to icmp, the peer edited), and a rule that no longer
# matches the current config would otherwise stay behind for ever, queueing a port nothing uses.
# Rules an earlier version installed carry no comment; those are found by host and port instead.
zap_sweep() {
  local tag="$1" host="${2:-}" port="${3:-}" line pl qnum=200
  while read -r line; do
    [[ "$line" == "-A OUTPUT "* && "$line" == *"-j NFQUEUE"* && "$line" == *"--queue-num ${qnum} "* ]] || continue
    if [[ "$line" == *"--comment ${tag} "* || "$line" == *"--comment \"${tag}\" "* ]]; then
      :
    elif [[ "$line" != *"--comment "* && -n "$host" && -n "$port" && "$line" == *" -d ${host}/32 "* ]]; then
      [[ "$line" =~ --[ds]ports?\ ([0-9,:]+) ]] || continue
      pl=",${BASH_REMATCH[1]},"
      [[ "$pl" == *",${port},"* ]] || continue
    else
      continue
    fi
    # shellcheck disable=SC2086
    eval "iptables -w -t mangle -D OUTPUT ${line#-A OUTPUT }" 2>/dev/null || true
  done < <(iptables -w -t mangle -S OUTPUT 2>/dev/null)
}

zap_rule() {
  local host port transport qnum=200 tag="aestun-zapret-${PEER:-main}"
  IFS='|' read -r host port transport < <(carrier_endpoint)

  # 'del' works from what is installed, whatever the config says now (see zap_sweep). It has to be
  # handled before the icmp early-out: rules armed while the carrier was still udp/tcp are not
  # removed by the udp/tcp path any more once the config says icmp.
  if [[ "${1:-}" == del ]]; then zap_sweep "$tag" "$host" "$port"; return 0; fi

  if [[ "$transport" == "icmp" ]]; then
    # nfqws filters on TCP and UDP; there is no ICMP mode, and an NFQUEUE rule on -p icmp
    # would round-trip the whole carrier through a userspace process that then does nothing
    # with it. Succeed quietly so the unit's ExecStartPre does not fail the service —
    # zap_enable is what refuses loudly.
    echo "zap-rule: carrier is ICMP; nfqws has no ICMP desync, nothing to arm" >&2
    return 0
  fi
  # A listening end with no peer configured (role b learns its peer from the first packet) has
  # no host to match, but it still knows its own listen port: queue what leaves from that port.
  # The listening end is role b normally and role a under reverse (cfg_dials).
  [[ -n "$port" ]] || { echo "zap-rule: cannot read the carrier port from $CONF" >&2; return 1; }
  [[ -n "$host" ]] || ! cfg_dials || { echo "zap-rule: cannot read the peer host from $CONF" >&2; return 1; }

  # Cover BOTH transports on the carrier port. The tunnel uses one at a time, but queuing tcp
  # AND udp means the desync applies whatever the carrier is (and keeps working if you switch
  # transport) — and with --dpi-desync-any-protocol nfqws acts on the carrier's opaque payload
  # regardless of the L7 protocol. connbytes keeps nfqws on the opening packets only (DPI
  # classifies a flow at its start; round-tripping a multi-hundred-Mbit carrier through
  # userspace per packet costs real CPU). --queue-bypass lets a dead/wedged nfqws pass traffic
  # untouched rather than dropping every packet on an unread queue.
  #
  # BOTH directions are queued. A packet we send toward the peer has the peer's port as its
  # destination port when we dialled (role a), but the PEER'S ephemeral port as destination and
  # OUR listen port as source when we are the one being dialled (role b). Matching only the
  # destination port therefore left the accepting end armed but never firing — and the dialler's
  # own source port moves by default (udp_rotate), which breaks it for role a too. So match
  # "dport in P" for the first case and "sport in P" for the second, where P is every port the
  # carrier can use: the peer port, the listen port and, with hop on, the whole hop set.
  local ports; ports="$(zap_ports)"
  [[ -n "$ports" ]] || ports="$port"
  local dst=() dirs=(dport sport)
  if [[ -n "$host" ]]; then dst=(-d "$host"); else dirs=(sport); fi
  local target=(-j NFQUEUE --queue-num "$qnum" --queue-bypass)
  _zap_match() { # _zap_match PROTO dport|sport PORTS -> echoes the iptables match args
    printf '%s ' ${dst[@]+"${dst[@]}"} -p "$1" -m multiport "--${2}s" "$3" \
      -m connbytes --connbytes-dir both --connbytes-mode packets --connbytes 1:8 \
      -m comment --comment "$tag"
  }

  local pr dir
  case "${1:-}" in
    add)
      # Drop what an earlier 'add' left (another port, an edited peer, the pre-comment rule form)
      # so a changed config replaces the rules instead of piling new ones on top of them.
      zap_sweep "$tag" "$host" "$port"
      for pr in tcp udp; do
        for dir in "${dirs[@]}"; do
          # shellcheck disable=SC2046
          iptables -w -t mangle -C OUTPUT $(_zap_match "$pr" "$dir" "$ports") "${target[@]}" 2>/dev/null \
            || iptables -w -t mangle -A OUTPUT $(_zap_match "$pr" "$dir" "$ports") "${target[@]}"
        done
      done ;;
    rearm)
      # The carrier is one permanently-active fixed-5-tuple flow, so its conntrack entry
      # is refreshed forever and its packet counter never returns to the 1:8 window --
      # adding the rule to a running tunnel matches nothing. Dropping the entry makes the
      # next packets open a fresh flow that does pass through the rule. Wait for nfqws to
      # bind the queue first, or those opening packets sail through undesynced.
      command -v conntrack >/dev/null 2>&1 || return 0
      local i
      for i in $(seq 1 50); do
        awk -v q="$qnum" '$1==q {f=1} END{exit !f}' /proc/net/netfilter/nfnetlink_queue 2>/dev/null && break
        sleep 0.1
      done
      local p
      for pr in tcp udp; do
        for p in ${ports//,/ }; do
          if [[ -n "$host" ]]; then
            conntrack -D -p "$pr" --src "$host" --dport "$p" >/dev/null 2>&1   # we are the dialled end
            conntrack -D -p "$pr" --dst "$host" --dport "$p" >/dev/null 2>&1   # we dialled
          else
            conntrack -D -p "$pr" --dport "$p" >/dev/null 2>&1                 # listening, peer unknown
          fi
        done
      done
      return 0 ;;
    *) echo "usage: $0 zap-rule {add|del|rearm}" >&2; return 1 ;;
  esac
}

# =============================================================================
#  build — cross-compile a static Linux binary (dev machine with Go).
#    ./aestun.sh build [arch] [obfuscate]
#
#  "obfuscate" builds with garble (github.com/burrowers/garble): renamed symbols,
#  encrypted string literals, stripped build info, control-flow scrambling. This
#  raises the cost of reverse-engineering the binary. It is NOT "uncrackable" — any
#  binary that runs can be run under a debugger, and root on the box sees everything.
#  It buys time against casual analysis, nothing more; do not treat it as a secret store.
# =============================================================================
do_build() {
  local arch="${1:-amd64}" mode="${2:-plain}"
  command -v go >/dev/null 2>&1 || { err "Go is not installed."; return 1; }
  check_build_deps
  local out="aestun-linux-${arch}"

  if [[ "$mode" == "obfuscate" || "$mode" == "garble" ]]; then
    if ! command -v garble >/dev/null 2>&1; then
      warn "garble not found; installing (needs network + Go)..."
      go install mvdan.cc/garble@latest >/dev/null 2>&1 || go install github.com/burrowers/garble@latest >/dev/null 2>&1
      command -v garble >/dev/null 2>&1 || export PATH="$PATH:$(go env GOPATH)/bin"
    fi
    if command -v garble >/dev/null 2>&1; then
      out="aestun-linux-${arch}-obf"
      ( cd "$LIB_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
          garble -tiny -literals build -trimpath -o "$out" . ) \
        && msg "built (obfuscated): ${out}" \
        && printf '   %sreminder:%s obfuscation slows analysis, it does not make the binary uncrackable.\n' "$Y" "$N" \
        && return 0
      err "garble build failed; falling back to a plain build."
    else
      err "could not obtain garble; doing a plain build instead."
    fi
  fi

  local tags=()
  if [[ "$mode" == "pprof" ]]; then
    # Profiling pulls net/http in and roughly doubles the binary, so it is opt-in.
    tags=(-tags pprof); out="${out}-pprof"
  fi
  ( cd "$LIB_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build "${tags[@]}" -trimpath -ldflags "-s -w" -o "$out" . ) \
    || return 1
  msg "built: ${out}"
  # SHA256SUMS calls ./aestun "the core build for this host (run it directly)", so when the
  # build was for this host's own architecture that file has to move too. Without this, a
  # build refreshed the cross binary and left ./aestun as the previous program — the exact
  # stale-binary trap the header warns about, produced by the command meant to prevent it.
  if [[ "$mode" == "plain" && "$arch" == "$(arch_tag)" ]]; then
    ( cd "$LIB_DIR" && install -m 0755 "$out" aestun ) && msg "refreshed ./aestun (this host's arch)."
  fi
  printf '   copy to a server:  scp %s root@SERVER:/usr/local/bin/aestun\n' "$out"
  zap_refresh_sums "$out"
}

# zap_refresh_sums — keep SHA256SUMS in step with a binary that was just rebuilt.
#
# A checksum file that is not regenerated is worse than none: it certifies the previous
# binary, so the fallback path in ensure_binary would report a mismatch on a perfectly good
# build and an operator would learn to ignore it. Only the plain (untagged) builds are
# recorded — a pprof or garble build is a one-off, not something to ship.
zap_refresh_sums() {
  local out="$1"
  [[ "$out" =~ ^aestun-linux-(amd64|arm64)$ ]] || return 0
  command -v go >/dev/null 2>&1 || return 0
  ( cd "$LIB_DIR" || return 0
    {
      echo "# Prebuilt aestun binaries — built from the sources in this directory."
      echo "#"
      echo "# Go:      $(go version | awk '{print $3}')"
      echo "# Built:   $(date -u +%Y-%m-%dT%H:%M:%SZ)"
      echo "# Flags:   CGO_ENABLED=0 go build -trimpath -ldflags \"-s -w\""
      echo "#"
      echo "# The build is reproducible: -trimpath and CGO_ENABLED=0 mean the same Go version"
      echo "# over the same sources produces byte-identical output, so you can verify these"
      echo "# rather than trust them:"
      echo "#"
      echo "#   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags \"-s -w\" -o /tmp/v ."
      echo "#   sha256sum /tmp/v aestun-linux-amd64      # the two hashes must match"
      echo "#"
      echo "# aestun.sh compiles from source whenever a Go toolchain is available or can be"
      echo "# fetched; these are the fallback for a box that has neither."
      echo ""
      local f
      # "aestun" is the host build of the same program — on an amd64 box it is byte-identical
      # to aestun-linux-amd64, and it is the one to run straight out of the directory.
      for f in aestun aestun-linux-amd64 aestun-linux-arm64; do
        [[ -f "$f" ]] && sha256sum "$f"
      done
      echo ""
      echo "# source fingerprint at build time:"
      sha256sum ./*.go go.mod go.sum 2>/dev/null | sha256sum | sed 's/^/# sources: /'
    } > SHA256SUMS
  ) && msg "SHA256SUMS refreshed."
}

# =============================================================================
#  upgrade — move an existing install onto a new binary and new config fields
#  without making the operator re-answer the whole wizard.
# =============================================================================
do_upgrade() {
  need_root
  [[ -f "$CONF" ]] || { err "Nothing to upgrade: $CONF does not exist. Run 'install' first."; exit 1; }
  hdr "aestun upgrade"

  local stamp bak
  stamp="$(date +%Y%m%d-%H%M%S)"
  bak="/root/aestun-upgrade-${stamp}"
  mkdir -p "$bak"
  cp -a "$CONF" "$bak/config.json"
  [[ -f "$BIN_DST" ]] && cp -a "$BIN_DST" "$bak/aestun.bin"
  msg "Rolled-back copies saved in $bak"

  ensure_binary || { err "no binary available"; return 1; }

  # --- cipher ---
  local cur rec hw cpuname
  cur="$(json_get "$CONF" cipher)"; cur="${cur:-aes-gcm}"
  rec="$("$BIN_DST" cipherinfo 2>/dev/null | tail -1)"; rec="${rec:-aes-gcm}"
  hw="$("$BIN_DST" cipherinfo 2>/dev/null | sed -n 's/^aes_hardware=//p')"
  cpuname="$("$BIN_DST" cipherinfo 2>/dev/null | sed -n 's/^cpu=//p')"
  printf '\n%sCipher%s  current: %s%s%s\n' "$BOLD" "$N" "$W" "$cur" "$N"
  printf '  this CPU: %s  (AES hardware: %s)\n' "${cpuname:-unknown}" "${hw:-unknown}"
  if [[ "$hw" != "true" ]]; then
    printf '  %sThis CPU has no AES-NI. AES-GCM runs in software here and will dominate CPU use.%s\n' "$Y" "$N"
  fi
  printf '  %sBoth servers must use the same value, and the link is only as fast as its slower\n' "$D"
  printf '  end — so if EITHER side lacks AES-NI, set chacha20-poly1305 on BOTH.%s\n' "$N"
  local newc; newc="$(ask "Cipher (aes-gcm/chacha20-poly1305)" "$cur")"
  [[ "$newc" == "aes-gcm" || "$newc" == "chacha20-poly1305" ]] || {
    warn "Unknown cipher '$newc' — keeping $cur."; newc="$cur"; }

  # --- wire disguise ---
  # Existing installs are the ones most likely to be sitting on obfs=quic, which on Iranian
  # carriers has its handshake cover dropped outright: the tunnel keeps working, so nothing
  # looks wrong, while the disguise it was configured for is simply not happening.
  local curo newo curtr
  curo="$(json_get "$CONF" obfs)"; curo="${curo:-none}"
  curtr="$(json_get "$CONF" transport)"; curtr="${curtr:-udp}"
  if [[ "$curtr" == "icmp" || "$curtr" == "ws" ]]; then
    # The binary refuses obfs on these carriers, so offering it here would only produce a
    # config that fails to start.
    newo="none"
    printf '\n%sWire disguise%s: not applicable — the %s carrier is its own cover.\n' "$BOLD" "$N" "$curtr"
  else
  printf '\n%sWire disguise%s  current: %s%s%s\n' "$BOLD" "$N" "$W" "$curo" "$N"
  if [[ "$curo" == "quic" && "$(json_get "$CONF" transport)" != "tcp" ]]; then
    printf '  %squic2 is recommended over quic on Iranian links:%s every QUIC v1 long-header\n' "$Y" "$N"
    printf '  packet was measured dropped on AS25184 and AS34918, so the synthetic handshake\n'
    printf '  never arrives and the flow reads as 1-RTT packets with no handshake in front.\n'
    printf '  Same wire format for data, so throughput is unchanged. (README §10.2)\n'
  fi
  printf '  %snone%s / %squic%s / %squic2%s / %sdtls%s — must match on BOTH servers.\n' "$C" "$N" "$C" "$N" "$C" "$N" "$C" "$N"
  local defo="$curo"; [[ "$curo" == "quic" && "$(json_get "$CONF" transport)" != "tcp" ]] && defo="quic2"
  newo="$(ask "Obfuscation" "$defo")"
  case "$newo" in none|quic|quic2|dtls) ;; *) warn "Unknown obfs '$newo' — keeping $curo."; newo="$curo" ;; esac
  fi

  # --- socket buffers ---
  # 8/16 MiB was the old default and is pure bufferbloat on a fast link; see the note in
  # tunnel.go applyDefaults for the measurement behind 2 MiB.
  local curbuf newbuf
  curbuf="$(json_get "$CONF" rcvbuf)"; curbuf="${curbuf:-0}"
  newbuf="$curbuf"
  if [[ "$curbuf" =~ ^[0-9]+$ && "$curbuf" -gt 4194304 ]]; then
    printf '\n%sSocket buffers%s  current: %s bytes per direction\n' "$BOLD" "$N" "$curbuf"
    printf '  That buffer is a queue. Measured on a 650 Mbit/s link, 8 MiB held ~62 ms of\n'
    printf '  backlog (latency under load 80 -> 142 ms, jitter 35 ms); 2 MiB cut it to ~19 ms\n'
    printf '  (loaded latency ~99 ms, jitter ~10 ms) for about 4%% of throughput.\n'
    ask_yn "Reduce to 2 MiB (better latency, slightly lower peak throughput)" "Y" && newbuf=2097152
  fi

  # --- dpi log ---
  local dpion=true
  ask_yn "Enable DPI/probe logging" "Y" || dpion=false

  python3 - "$CONF" "$newc" "$dpion" "$DPI_LOG" "$newo" "$newbuf" <<'PY'
import json,sys
path,cipher,dpion,logpath=sys.argv[1],sys.argv[2],sys.argv[3]=="true",sys.argv[4]
obfs,buf=sys.argv[5],int(sys.argv[6])
c=json.load(open(path))
c["cipher"]=cipher
c["obfs"]=obfs
if buf:
    c["rcvbuf"]=buf
    c["sndbuf"]=buf
# Older configs predate these blocks entirely; add them disabled so every knob the menus
# offer is present in the file rather than silently defaulted inside the binary.
c.setdefault("tcp_rotate",{"enabled":False,"interval_sec":15})
c.setdefault("split",{"enabled":False,"frag_pos":24})
# New blocks, added in their no-change state: tcp_cc is the binary's own default, and spoof
# (auto-NAT / source-IP rotation) stays OFF so an upgrade never starts touching iptables.
c.setdefault("tcp_cc","bbr")
c.setdefault("spoof",{"enabled":False,"auto_snat":True})
# The ICMP carrier's block. Every value here is the binary's own default, so adding it to an
# existing config changes nothing about how the tunnel behaves — it just makes the knobs
# visible to the menus and to anyone reading the file.
i=c.setdefault("icmp",{})
for k,v in (("readers",0),("batch",32),("kernel_filter",True),("suppress_replies",True),
            ("id",0),("id_pool",1),("id_rotate_sec",60),("mimic_ping",False)):
    i.setdefault(k,v)
d=c.setdefault("dpi_log",{})
d["enabled"]=dpion
d.setdefault("path",logpath)
d.setdefault("probe",True)
json.dump(c,open(path,"w"),indent=2)
PY
  chmod 600 "$CONF"
  msg "Config updated (cipher=$newc, obfs=$newo, buffers=${newbuf}, dpi_log.enabled=$dpion)."
  if [[ "$newo" != "$curo" ]]; then
    printf '\n%sThe wire disguise changed. Set obfs=%s on the OTHER server too — the formats are\n' "$Y" "$newo"
    printf 'not negotiated, so a mismatch means every packet fails to authenticate.%s\n' "$N"
  fi

  if [[ "$newc" != "$cur" ]]; then
    printf '\n%sThe cipher changed. The two ends will not talk until the OTHER server is set to\n' "$Y"
    printf '%s as well — expect the tunnel to be down until you do that.%s\n' "$newc" "$N"
    confirm "Restart aestun now anyway" || { warn "Not restarting. Run: systemctl restart aestun"; return 0; }
  fi
  systemctl restart aestun && msg "aestun restarted." || err "restart failed — see: journalctl -u aestun -n 50"
  # Locations run the same binary; refresh their templates and roll them too.
  local pn
  if [[ -n "$(peer_names)" ]]; then
    write_peer_units
    while read -r pn; do [[ -n "$pn" ]] && { systemctl restart "$(peer_unit "$pn")" && msg "location '$pn' restarted." || err "location '$pn' failed to restart"; }; done < <(peer_names)
  fi
  sleep 2
  systemctl is-active --quiet aestun && msg "service is active." || {
    err "service is not active. Roll back with:"
    printf '   cp %s/config.json %s && cp %s/aestun.bin %s && systemctl restart aestun\n' "$bak" "$CONF" "$bak" "$BIN_DST"
  }
}

# =============================================================================
#  installer entry (was install.sh)
# =============================================================================
# ---------------------------------------------------------------------------
#  Quick install — the default. Two answers, or one token.
#
#  Most of the old wizard's forty questions had one sensible answer, and the few that do not
#  (key, cipher, transport, obfs, SNI, port) must be IDENTICAL on both servers, which is exactly
#  what people got wrong by typing them twice. So the first server creates them and prints a
#  join token; the second pastes it and is configured to match, role and peer included:
#
#    sudo ./aestun.sh install --role a --peer <foreign-ip>     # server 1: creates key + token
#    sudo ./aestun.sh install --token 'aestun1:...'            # server 2: that is all
#
#  Every question has a flag, so the whole thing also runs unattended (no TTY / --yes).
#  The old wizard is still there: `install --advanced`, or menu 1 -> 2.
# ---------------------------------------------------------------------------
QI_ROLE=""; QI_PEER=""; QI_PORT=""; QI_TRANSPORT=""; QI_OBFS=""; QI_SNI=""; QI_CIPHER=""; QI_LOCALIP=""; CFG_LISTEN_IP=""
QI_KEY=""; QI_TOKEN=""; QI_PUBIP=""; QI_MTU=""; QI_OPT=1; QI_YES=0; QI_ADV=0
QI_URL=""; QI_CONNECT=""; QI_INSECURE=0

qi_reset() {
  QI_ROLE=""; QI_PEER=""; QI_PORT=""; QI_TRANSPORT=""; QI_OBFS=""; QI_SNI=""; QI_CIPHER=""; QI_LOCALIP=""; CFG_LISTEN_IP=""
  QI_KEY=""; QI_TOKEN=""; QI_PUBIP=""; QI_MTU=""; QI_OPT=1; QI_YES=0; QI_ADV=0
  QI_URL=""; QI_CONNECT=""; QI_INSECURE=0
}

qi_usage() {
  cat <<'USAGE'
usage: aestun.sh install [options]

  Server 1 (creates the tunnel):   install --role iran|foreign --peer <other-server-ip>
  Server 2 (joins it):             install --token 'aestun1:...'

  --role a|b|iran|foreign   which side this server is (a = inside/Iran, b = outside/exit)
  --peer HOST               public IP of the OTHER server
  --token TOKEN             join token printed by the first server (sets everything below)
  --transport udp|tcp|icmp|ws
                            carrier (default udp; tcp or ws only if UDP is blocked;
                            ws = WebSocket over TLS, direct or through a CDN)
  --obfs none|quic|quic2|dtls   wire disguise (default quic2; dtls is UDP only)
  --sni NAME                server name shown in the handshake cover (default www.cloudflare.com)
  --port N                  carrier port (default 51820 udp, 443 tcp, 8443 ws)
  --url wss://HOST[:PORT]   ws only: the address side A dials (default wss://<side-B-ip>:PORT)
  --connect HOST:PORT       ws only, side A: dial this address instead (a clean CDN edge IP)
  --insecure                ws only, side A: do not verify the TLS certificate (automatic
                            when the URL is an IP address)
  --cipher aes-gcm|chacha20-poly1305   (default: chosen from this CPU)
  --key BASE64              reuse an existing 32-byte key instead of generating one
  --mtu N                   tunnel MTU (default 1300)
  --public-ip IP            this server's address as the other one sees it (for the token)
  --no-optimize             skip the BBR/sysctl network tuning
  -y, --yes                 never prompt (implied when there is no terminal)
  --advanced                the full wizard with every option
USAGE
}

qi_parse() {
  while (( $# )); do
    case "$1" in
      --role|--peer|--token|--transport|--obfs|--sni|--port|--cipher|--key|--mtu|--public-ip|--local-ip|--url|--connect)
        (( $# >= 2 )) || { err "$1 needs a value"; return 1; }
        case "$1" in
          --role) QI_ROLE="$2" ;; --peer) QI_PEER="$2" ;; --token) QI_TOKEN="$2" ;;
          --transport) QI_TRANSPORT="$2" ;; --obfs) QI_OBFS="$2" ;; --sni) QI_SNI="$2" ;;
          --port) QI_PORT="$2" ;; --cipher) QI_CIPHER="$2" ;; --key) QI_KEY="$2" ;;
          --mtu) QI_MTU="$2" ;; --public-ip) QI_PUBIP="$2" ;;
          --url) QI_URL="$2" ;; --connect) QI_CONNECT="$2" ;;
          --local-ip) QI_LOCALIP="$2" ;;
        esac
        shift 2 ;;
      --insecure)    QI_INSECURE=1; shift ;;
      --no-optimize) QI_OPT=0; shift ;;
      -y|--yes)      QI_YES=1; shift ;;
      --advanced)    QI_ADV=1; shift ;;
      -h|--help)     qi_usage; exit 0 ;;
      *) err "unknown install option: $1"; qi_usage >&2; return 1 ;;
    esac
  done
}

qi_role() { case "${1,,}" in a|iran|inside|1) echo a ;; b|foreign|exit|outside|2) echo b ;; *) echo "" ;; esac; }

qi_valid_key() { [[ "$(printf '%s' "$1" | base64 -d 2>/dev/null | wc -c)" == 32 ]]; }

# The address the OTHER server must use to reach this one. The routing source address is right
# on a plain VPS; behind 1:1 NAT it is private, and only then is the outside view asked for.
detect_public_ip() {
  local src u ip
  src="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
  if [[ -z "$src" || "$src" =~ ^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.) ]]; then
    for u in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
      ip="$(curl -fsS -m 4 "$u" 2>/dev/null | tr -d '[:space:]')"
      [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] && { printf '%s' "$ip"; return 0; }
    done
  fi
  printf '%s' "$src"
}

# The addresses this server could put a tunnel on.
global_ips() { ip -4 -o addr show scope global 2>/dev/null | awk '$2 !~ /^(tun|aet|ae-|wg|awg|docker|br-|veth)/ {sub(/\/.*/,"",$4); print $4}'; }
has_ip() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] && global_ips | grep -qxF "$1"; }
is_public_ip() { case "$1" in 10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 1 ;; esac; }

# token_encode / token_decode — "aestun1:" + url-safe base64 of a small flat JSON object.
token_encode() { printf 'aestun1:%s' "$(printf '%s' "$1" | base64 -w0 | tr '+/' '-_' | tr -d '=')"; }
token_decode() {
  [[ "$1" == aestun1:* ]] || return 1
  local t="${1#aestun1:}"
  t="$(printf '%s' "$t" | tr -- '-_' '+/')"
  while (( ${#t} % 4 )); do t+="="; done
  printf '%s' "$t" | base64 -d 2>/dev/null
}

# token_make ROLE IP PORT KEY CIPHER TRANSPORT OBFS SNI MTU [WS_URL] — the creator's view of the tunnel.
token_make() {
  local extra=""
  [[ -n "${10:-}" ]] && extra=",\"url\":\"${10}\""
  [[ -n "${11:-}" ]] && extra+=",\"you\":\"${11}\""
  token_encode "$(printf '{"v":1,"role":"%s","ip":"%s","port":%s,"key":"%s","cipher":"%s","transport":"%s","obfs":"%s","sni":"%s","mtu":%s%s}' "${@:1:9}" "$extra")"
}

# qi_valid_url — a ws:// or wss:// URL with nothing in it that needs quoting.
qi_valid_url() {
  local re='^wss?://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?(/[A-Za-z0-9._~%/-]*)?$'
  [[ "$1" =~ $re ]]
}
qi_url_host() {
  local u="${1#*://}"; u="${u%%/*}"
  if [[ "$u" == \[* ]]; then u="${u#\[}"; printf '%s' "${u%%\]*}"; else printf '%s' "${u%%:*}"; fi
}
qi_url_port() {
  local u="${1#*://}"; u="${u%%/*}"; u="${u##*\]}"
  if [[ "$u" == *:* ]]; then printf '%s' "${u##*:}"; elif [[ "$1" == wss://* ]]; then printf 443; else printf 80; fi
}
qi_is_ip() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || "$1" == *:* ]]; }

# write_ws_block URL CONNECT INSECURE(0|1) SNI — adds the "ws" block write_config does not carry.
write_ws_block() {
  python3 - "$CONF" "$@" <<'PY'
import json, sys
path, url, connect, insecure, sni = sys.argv[1:6]
c = json.load(open(path))
w = {}
if url: w["url"] = url
if connect: w["connect"] = connect
if insecure == "1": w["insecure"] = True
if sni: w["sni"] = sni
c["ws"] = w
json.dump(c, open(path, "w"), indent=2)
PY
}

# wait_tunnel_up IP SECONDS — true as soon as the peer's tunnel address answers.
wait_tunnel_up() {
  local i
  for ((i = 0; i < ${2:-20}; i++)); do
    ping -c1 -W1 "$1" >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}

quick_install() {
  hdr "aestun quick install"
  local interactive=0
  if (( QI_YES == 0 )) && [[ -t 0 ]]; then interactive=1; fi

  # --- join token: it carries every setting that has to match on both ends ---
  if [[ -n "$QI_TOKEN" ]]; then
    local tj; tj="$(mktemp)"
    if ! token_decode "$QI_TOKEN" > "$tj" || [[ "$(json_get "$tj" v)" != 1 ]]; then
      rm -f "$tj"; err "That is not a valid aestun join token (it starts with 'aestun1:')."; return 1
    fi
    local t_role; t_role="$(json_get "$tj" role)"
    local want; want=$([[ "$t_role" == a ]] && echo b || echo a)
    if [[ -n "$QI_ROLE" && "$(qi_role "$QI_ROLE")" != "$want" ]]; then
      rm -f "$tj"; err "The token was made by the '${t_role}' side, so this server must be '${want}'."; return 1
    fi
    QI_ROLE="$want"
    [[ -n "$QI_PEER"      ]] || QI_PEER="$(json_get "$tj" ip)"
    [[ -n "$QI_PORT"      ]] || QI_PORT="$(json_get "$tj" port)"
    [[ -n "$QI_KEY"       ]] || QI_KEY="$(json_get "$tj" key)"
    [[ -n "$QI_CIPHER"    ]] || QI_CIPHER="$(json_get "$tj" cipher)"
    [[ -n "$QI_TRANSPORT" ]] || QI_TRANSPORT="$(json_get "$tj" transport)"
    [[ -n "$QI_OBFS"      ]] || QI_OBFS="$(json_get "$tj" obfs)"
    [[ -n "$QI_SNI"       ]] || QI_SNI="$(json_get "$tj" sni)"
    [[ -n "$QI_MTU"       ]] || QI_MTU="$(json_get "$tj" mtu)"
    [[ -n "$QI_URL"       ]] || QI_URL="$(json_get "$tj" url)"
    # The address the first server dials this one at. With several addresses here the tunnel
    # must answer from exactly that one, so listen on it.
    local t_you; t_you="$(json_get "$tj" you)"
    if [[ -z "$QI_LOCALIP" && -n "$t_you" ]] && has_ip "$t_you" && (( $(global_ips | wc -l) > 1 )); then
      QI_LOCALIP="$t_you"
    fi
    rm -f "$tj"
    msg "Join token accepted — this server becomes side '${QI_ROLE}'."
  fi

  # --- the two answers ---
  if [[ -z "$QI_ROLE" ]]; then
    (( interactive )) || { err "--role (a|b) is required when there is no terminal (or use --token)."; return 1; }
    printf '\n%sWhich side is THIS server?%s\n' "$BOLD" "$N"
    printf '  %s1%s) Iran server    (inside / behind DPI)\n  %s2%s) Foreign server (outside / exit)\n' "$C" "$N" "$C" "$N"
    QI_ROLE="$(ask "Choose" "1")" || return 1
  fi
  CFG_ROLE="$(qi_role "$QI_ROLE")"
  [[ -n "$CFG_ROLE" ]] || { err "Unknown role '${QI_ROLE}' (use a|b|iran|foreign)."; return 1; }

  if [[ -z "$QI_PEER" ]]; then
    (( interactive )) || { err "--peer HOST is required when there is no terminal (or use --token)."; return 1; }
    QI_PEER="$(ask_req "Public IP of the OTHER server")" || return 1
  fi
  [[ "$QI_PEER" =~ ^[A-Za-z0-9.:_-]+$ ]] || { err "Invalid peer address '${QI_PEER}'."; return 1; }

  # --- measured defaults ---
  ensure_deps
  ensure_binary || return 1

  # A token or --transport has already decided; otherwise ask, with the usual default.
  if (( interactive )) && [[ -z "$QI_TRANSPORT$QI_TOKEN$QI_URL" ]]; then
    printf '  %sCarrier: udp (default, fastest); ws (looks like HTTPS, for when UDP is filtered;\n' "$D"
    printf '  needs no certificate from you); tcp; icmp. The SAME on both servers.%s\n' "$N"
    QI_TRANSPORT="$(ask "Transport (udp/tcp/icmp/ws)" "udp")" || return 1
  fi
  CFG_TRANSPORT="${QI_TRANSPORT:-udp}"
  case "$CFG_TRANSPORT" in udp|tcp|icmp|ws) ;; *) err "Unknown transport '${CFG_TRANSPORT}' (udp|tcp|icmp|ws)."; return 1 ;; esac
  if [[ "$CFG_TRANSPORT" != ws && -n "${QI_URL}${QI_CONNECT}" ]]; then
    err "--url and --connect belong to --transport ws."; return 1
  fi
  CFG_OBFS="${QI_OBFS:-quic2}"
  case "$CFG_OBFS" in none|quic|quic2|dtls) ;; *) err "Unknown obfs '${CFG_OBFS}' (none|quic|quic2|dtls)."; return 1 ;; esac
  # icmp and ws are their own disguise; the binary refuses an obfs on either.
  if [[ "$CFG_TRANSPORT" == icmp || "$CFG_TRANSPORT" == ws ]]; then CFG_OBFS=none; fi
  if [[ "$CFG_TRANSPORT" == tcp && "$CFG_OBFS" == dtls ]]; then
    warn "dtls is a UDP record format; over TCP the disguise is TLS — using quic2."; CFG_OBFS=quic2
  fi
  CFG_SNI="${QI_SNI:-www.cloudflare.com}"
  [[ "$CFG_SNI" =~ ^[A-Za-z0-9.-]+$ ]] || { err "Invalid SNI '${CFG_SNI}'."; return 1; }

  local defport=51820; [[ "$CFG_TRANSPORT" == tcp ]] && defport=443
  [[ "$CFG_TRANSPORT" == ws ]] && defport=8443
  if [[ -n "$QI_URL" ]]; then
    qi_valid_url "$QI_URL" || { err "--url must look like wss://host[:port][/path]."; return 1; }
    [[ -n "$QI_PORT" ]] || defport="$(qi_url_port "$QI_URL")"
  fi
  local connect_re='^[]A-Za-z0-9.:_,[-]+$'
  [[ -z "$QI_CONNECT" || "$QI_CONNECT" =~ $connect_re ]] || { err "Invalid --connect '${QI_CONNECT}'."; return 1; }
  CFG_LISTEN_IP=""
  if [[ -n "$QI_LOCALIP" ]]; then
    has_ip "$QI_LOCALIP" || { err "--local-ip ${QI_LOCALIP} is not an IPv4 address of this server ($(global_ips | paste -sd' '))."; return 1; }
    CFG_LISTEN_IP="$QI_LOCALIP"
  fi
  CFG_LISTEN_PORT="${QI_PORT:-$defport}"
  is_port "$CFG_LISTEN_PORT" || { err "Invalid port '${CFG_LISTEN_PORT}'."; return 1; }
  case "$CFG_TRANSPORT" in
    udp) busy_ports udp "$CFG_LISTEN_PORT" || warn "Free that port, or install again with --port." ;;
    tcp|ws) [[ "$CFG_ROLE" == a ]] || busy_ports tcp "$CFG_LISTEN_PORT" || warn "Free that port, or install again with --port." ;;
  esac

  if [[ -n "$QI_KEY" ]]; then
    qi_valid_key "$QI_KEY" || { err "That key is not base64 of exactly 32 bytes."; return 1; }
    CFG_KEY="$QI_KEY"
  else
    CFG_KEY="$("$BIN_DST" keygen)"
  fi

  local rec hw
  rec="$("$BIN_DST" cipherinfo 2>/dev/null | tail -1)"; [[ -n "$rec" ]] || rec="aes-gcm"
  hw="$("$BIN_DST" cipherinfo 2>/dev/null | sed -n 's/^aes_hardware=//p')"
  CFG_CIPHER="${QI_CIPHER:-$rec}"
  case "$CFG_CIPHER" in aes-gcm|chacha20-poly1305) ;; *) err "Unknown cipher '${CFG_CIPHER}'."; return 1 ;; esac
  if [[ "$CFG_CIPHER" == aes-gcm && "$hw" != true ]]; then
    warn "This CPU has no AES hardware: AES-GCM will be slow here. For both servers use --cipher chacha20-poly1305."
  fi

  if [[ "$CFG_TRANSPORT" == icmp ]]; then CFG_PEER="$QI_PEER"; else CFG_PEER="${QI_PEER}:${CFG_LISTEN_PORT}"; fi
  CFG_TUN="tun0"
  if [[ "$CFG_ROLE" == a ]]; then CFG_LOCAL_IP="10.8.0.1/24"; CFG_PEER_IP="10.8.0.2"
  else                            CFG_LOCAL_IP="10.8.0.2/24"; CFG_PEER_IP="10.8.0.1"; fi
  if [[ "$CFG_TRANSPORT" == "icmp" ]]; then
    CFG_MTU="${QI_MTU:-1200}"; CFG_TXQ=2000; CFG_PAD=96; CFG_REKEY=3600; CFG_KA=40; CFG_BUF=4194304
    CFG_RATE=25; CFG_RATE_JITTER=25
  else
    CFG_MTU="${QI_MTU:-1300}"; CFG_TXQ=1000; CFG_PAD=64; CFG_REKEY=3600; CFG_KA=25; CFG_BUF=2097152
    CFG_RATE=0; CFG_RATE_JITTER=0
  fi
  CFG_DPI=true; CFG_DPI_PROBE=true
  CFG_DESYNC=false; CFG_DESYNC_BADSUM=false; CFG_JUNK=false; CFG_HOP=false; CFG_SPLIT=false
  CFG_ICMP_POOL=8; CFG_ICMP_ROT=90; CFG_ICMP_MIMIC=true; CFG_ICMP_READERS=0; CFG_ICMP_BATCH=32

  if [[ -f "$CONF" ]]; then
    cp -a "$CONF" "${CONF}.bak-$(date +%Y%m%d-%H%M%S)" && msg "Existing config backed up next to it."
  fi
  write_config
  if [[ "$CFG_TRANSPORT" == ws ]]; then
    local ws_url="$QI_URL" ws_insec="$QI_INSECURE" ws_sni="" ws_connect="$QI_CONNECT"
    if [[ "$CFG_ROLE" == a ]]; then
      # Side A dials. A bare IP can only present the self-signed certificate side B makes; the
      # tunnel authenticates and encrypts end to end underneath TLS either way.
      if [[ -z "$ws_url" ]]; then
        local h="$QI_PEER"; [[ "$h" == *:* ]] && h="[$h]"
        ws_url="wss://${h}:${CFG_LISTEN_PORT}"
      fi
      if qi_is_ip "$(qi_url_host "$ws_url")"; then ws_insec=1; ws_sni="$CFG_SNI"; fi
    else
      # Side B listens; the URL, when given, only names the certificate and the path. Without
      # one, the self-signed certificate carries the SNI the dialler sends, not "localhost".
      ws_insec=0; ws_connect=""; ws_sni="$CFG_SNI"
    fi
    write_ws_block "$ws_url" "$ws_connect" "$ws_insec" "$ws_sni" || { err "Could not write the ws settings."; return 1; }
  fi
  write_service
  systemctl daemon-reload
  systemctl enable aestun >/dev/null 2>&1
  systemctl restart aestun && msg "Service started."
  if [[ "$CFG_TRANSPORT" == icmp ]]; then open_firewall_icmp
  elif [[ "$CFG_TRANSPORT" == ws ]]; then open_firewall "$CFG_LISTEN_PORT" tcp
  else open_firewall "$CFG_LISTEN_PORT" "$CFG_TRANSPORT"; fi
  if (( QI_OPT )); then apply_network_opt bbr 16777216 1; fi

  # --- join token for the other server ---
  local pub="$QI_PUBIP"
  [[ -n "$pub" ]] || { [[ -n "$CFG_LISTEN_IP" ]] && is_public_ip "$CFG_LISTEN_IP" && pub="$CFG_LISTEN_IP"; }
  [[ -n "$pub" ]] || pub="$(detect_public_ip)"
  if (( interactive )) && [[ -z "$QI_PUBIP" ]]; then
    pub="$(ask "This server's address as the OTHER server reaches it" "$pub")"
  fi
  local tok; tok="$(token_make "$CFG_ROLE" "$pub" "$CFG_LISTEN_PORT" "$CFG_KEY" "$CFG_CIPHER" "$CFG_TRANSPORT" "$CFG_OBFS" "$CFG_SNI" "$CFG_MTU" "$QI_URL" "$QI_PEER")"

  printf '\n  %swire%s   %s/%s   %scipher%s %s   %sport%s %s   %ssni%s %s\n' \
    "$D" "$N" "$CFG_TRANSPORT" "$CFG_OBFS" "$D" "$N" "$CFG_CIPHER" "$D" "$N" "$CFG_LISTEN_PORT" "$D" "$N" "$CFG_SNI"
  printf '  %sThis server (%s) is configured. On the OTHER server run:%s\n\n' "$D" "${CFG_ROLE^^}" "$N"
  printf '    %ssudo ./aestun.sh install --token%s %s%s%s\n\n' "$BOLD" "$N" "$C" "'$tok'" "$N"

  printf '  Waiting for the tunnel (%s)... ' "$CFG_PEER_IP"
  if wait_tunnel_up "$CFG_PEER_IP" 20; then
    printf '%sUP%s — %s\n' "$G" "$N" "$(ping -c1 -W2 "$CFG_PEER_IP" 2>/dev/null | sed -n 's/.*time=\(.*\)/rtt \1/p' | head -1)"
  else
    printf '%snot answering yet%s\n' "$Y" "$N"
    printf '  %sExpected until the other server has been set up; check with: aestun.sh status%s\n' "$D" "$N"
  fi
  return 0
}

# do_token — print the join token for the tunnel already configured on this server.
do_token() {
  [[ -f "$CONF" ]] || { err "No config at $CONF — run install first."; return 1; }
  local role key cipher transport obfs sni mtu port pub
  role="$(json_get "$CONF" role)"; key="$(json_get "$CONF" key)"; cipher="$(json_get "$CONF" cipher)"
  transport="$(json_get "$CONF" transport)"; obfs="$(json_get "$CONF" obfs)"; sni="$(json_get "$CONF" sni)"
  mtu="$(json_get "$CONF" mtu)"; port="$(json_get "$CONF" listen)"
  local lip="${port%:*}" you; you="$(json_get "$CONF" peer)"; you="${you%:*}"
  port="${port##*:}"
  pub="$QI_PUBIP"
  [[ -n "$pub" ]] || { has_ip "$lip" && is_public_ip "$lip" && pub="$lip"; }
  [[ -n "$pub" ]] || pub="$(detect_public_ip)"
  local url=""
  if [[ "$transport" == ws ]]; then
    url="$(python3 -c 'import json,sys; print((json.load(open(sys.argv[1])).get("ws") or {}).get("url") or "")' "$CONF" 2>/dev/null)"
    # The automatic wss://<ip>:port form is rebuilt by the joining side; only a chosen one travels.
    local rest="${url#*://}"
    if [[ -n "$url" && "$rest" != */* ]] && qi_is_ip "$(qi_url_host "$url")"; then url=""; fi
  fi
  token_make "${role:-a}" "$pub" "${port:-51820}" "$key" "${cipher:-aes-gcm}" "${transport:-udp}" "${obfs:-none}" \
    "${sni:-www.cloudflare.com}" "${mtu:-1300}" "$url" "$you"
  printf '\n'
}

# do_status — one screen: is it running, what wire, is the far end answering, how much moved.
do_status() {
  local st role tr ob pip rtt
  st="$(svc_active aestun)"
  role="$(json_get "$CONF" role)"; tr="$(json_get "$CONF" transport)"; ob="$(json_get "$CONF" obfs)"
  pip="$(json_get "$CONF" peer_ip)"
  local st_c="$R"; [[ "$st" == active ]] && st_c="$G"
  printf 'service  %s%s%s\n' "$st_c" "$st" "$N"
  local rv=""; [[ "$(json_get "$CONF" reverse)" =~ ^[Tt]rue$ ]] && rv=" +reverse"
  printf 'role     %s   wire %s/%s%s   cipher %s   peer %s\n' "${role:--}" "${tr:-udp}" "${ob:-none}" "$rv" \
    "$(json_get "$CONF" cipher)" "$(json_get "$CONF" peer)"
  [[ "$tr" == ws ]] && printf 'ws       %s\n' "$(ws_state)"
  if [[ -n "$pip" ]]; then
    rtt="$(ping -c3 -W2 "$pip" 2>/dev/null | sed -n 's/.*= *[0-9.]*\/\([0-9.]*\)\/.*/\1/p')"
    if [[ -n "$rtt" ]]; then printf 'tunnel   %sUP%s  %s answers, avg rtt %s ms\n' "$G" "$N" "$pip" "$rtt"
    else printf 'tunnel   %sDOWN%s  %s does not answer\n' "$R" "$N" "$pip"; fi
  fi
  if [[ -f "$STATS" ]]; then
    printf 'traffic  tx %s   rx %s   auth_fail %s   uptime %s\n' \
      "$(human "$(json_get "$STATS" tx_bytes)")" "$(human "$(json_get "$STATS" rx_bytes)")" \
      "$(json_get "$STATS" auth_fail)" "$(fmt_dur "$(json_get "$STATS" uptime_seconds)")"
    local fm; fm="$(json_get "$STATS" fec_mode)"
    if [[ -n "$fm" ]]; then
      local fk fmm; fk="$(json_get "$STATS" fec_k)"; fmm="$(json_get "$STATS" fec_m)"
      printf 'loss     here %s%%  at peer %s%%   fec %s %s   repaired %s\n' \
        "$(json_get "$STATS" rx_loss_pct)" "$(json_get "$STATS" fec_peer_loss_pct)" "$fm" \
        "$([[ "${fmm:-0}" != 0 ]] && printf '%s+%s' "$fk" "$fmm" || printf 'idle')" \
        "$(json_get "$STATS" fec_recovered)"
    fi
  fi
  [[ "$st" == active && -z "${rtt:-}" ]] && return 1
  [[ "$st" == active ]]
}

# setup_choice — menu 1: quick by default, the full wizard on request.
setup_choice() {
  printf '\n  %s1%s) Quick setup (recommended: a few answers; a join token: aestun install --token ...)\n' "$C" "$N"
  printf '  %s2%s) Advanced wizard (every option)\n' "$C" "$N"
  printf '  %s3%s) Kernel tunnel (AmneziaWG, a separate tunnel next to this one)\n' "$C" "$N"
  local c; c="$(ask "Choose" "1")" || return 1
  if [[ "$c" == 3 ]]; then bash "${LIB_DIR}/kernel.sh" setup
  elif [[ "$c" == 2 ]]; then interactive_setup
  else qi_reset; quick_install; fi
}

do_install() {
  need_root
  qi_reset
  qi_parse "$@" || exit 1
  printf '%s\n' "${BOLD}${C}"
  cat <<'BANNER'
   +---------------------------------------------+
   |   aestun — AES-256-GCM anti-DPI tunnel      |
   |   server-to-server installer                |
   +---------------------------------------------+
BANNER
  printf '%s\n' "${N}"
  if (( QI_ADV )); then
    interactive_setup || { err "Setup aborted (no input / cancelled). Nothing was changed."; exit 1; }
  else
    quick_install || { err "Install did not complete."; exit 1; }
  fi
  # Make this script callable by systemd for the zapret rule helper.
  install -m 0755 "$SELF" "$MGR_DST" 2>/dev/null || true
  printf '\n%sNext:%s\n' "$BOLD" "$N"
  printf '   %s status            %s(is it up? how much moved?)%s\n' "$SELF" "$D" "$N"
  printf '   %s token             %s(print the join token again)%s\n' "$SELF" "$D" "$N"
  printf '   %s                   %s(management menu + live monitor)%s\n' "$SELF" "$D" "$N"
}

# =============================================================================
#  Multi-location peers — one foreign server to several Iran servers (or the reverse)
# =============================================================================
#  The daemon is deliberately one process per peer: each location gets its own key, TUN
#  device, subnet, stats file and DPI log, and one location breaking or being throttled
#  cannot touch the others. What was missing was the management layer, so a second
#  location used to be a hand-written unit next to the stock one. This section gives every
#  extra location a NAME and drives it through systemd templates:
#
#    config   /etc/aestun/peers/NAME.json          (same schema as config.json)
#    unit     aestun@NAME.service                   (one template, N instances)
#    stats    /run/aestun/peers/NAME/stats.json
#    dpi log  /var/log/aestun/peers/NAME/dpi.jsonl
#    zapret   aestun-zapret@NAME.service            (queues the peer's flow into the shared
#                                                    nfqws; armed by the NAME.zapret marker)
#    shaping  /etc/aestun/peers/NAME.shape          (Mbit/s; cake on the peer's TUN — see
#                                                    'peer shape', measured with 'peer sweep')
#
#  The stock single tunnel (config.json / aestun.service) is untouched and keeps working as
#  the "default" location, so existing installs migrate nothing. Every menu that acts on
#  "the tunnel" (monitor, DPI log, anti-DPI, zapret, auto-test, service) can be pointed at a
#  peer with use_peer, which re-targets the handful of globals they read.
#
#  Naming rule: a location has the SAME name on both ends. 'peer push' relies on it to find
#  the far end's config, and it keeps "which tunnel is this" unambiguous in every log.
PEER_DIR="${CONF_DIR}/peers"
PEER_UNIT_TMPL="/etc/systemd/system/aestun@.service"
PEER_ZAP_TMPL="/etc/systemd/system/aestun-zapret@.service"
PEER=""                      # empty = the stock single tunnel
UNIT="aestun"                # systemd unit the menus act on; use_peer swaps it

peer_conf()  { printf '%s/%s.json' "$PEER_DIR" "$1"; }
peer_unit()  { printf 'aestun@%s' "$1"; }
peer_stats() { printf '/run/aestun/peers/%s/stats.json' "$1"; }
peer_dpilog(){ printf '/var/log/aestun/peers/%s/dpi.jsonl' "$1"; }
peer_valid_name() { [[ "$1" =~ ^[a-z0-9][a-z0-9-]{0,30}$ ]]; }
peer_exists() { [[ -f "$(peer_conf "$1")" ]]; }

# peer_names — every configured location, sorted.
peer_names() {
  local f
  for f in "$PEER_DIR"/*.json; do
    [[ -f "$f" ]] || continue
    f="${f##*/}"; printf '%s\n' "${f%.json}"
  done
}

# use_peer NAME — point the manager's globals at one location. With an empty NAME it goes
# back to the stock tunnel. Everything downstream (monitor, dpi_menu, antidpi_menu,
# zap_rule, autotest, service_menu) reads these and needs no other change.
use_peer() {
  PEER="${1:-}"
  if [[ -z "$PEER" ]]; then
    CONF="${CONF_DIR}/config.json"; UNIT="aestun"
    STATS="/run/aestun/stats.json"; DPI_LOG="/var/log/aestun/dpi.jsonl"
  else
    CONF="$(peer_conf "$PEER")"; UNIT="$(peer_unit "$PEER")"
    STATS="$(peer_stats "$PEER")"; DPI_LOG="$(peer_dpilog "$PEER")"
  fi
}

# write_peer_units — the two templates. Idempotent; called by peer add/import and upgrade.
write_peer_units() {
  cat > "$PEER_UNIT_TMPL" <<EOF
[Unit]
Description=aestun location %i - obfuscated server-to-server tunnel
After=network-online.target
Wants=network-online.target
# Optional per-location zapret rules; the instance is skipped unless its marker exists.
Wants=aestun-zapret@%i.service
After=aestun-zapret@%i.service

[Service]
Type=simple
ExecStart=${BIN_DST} -config ${PEER_DIR}/%i.json
# Shaping for this location, if /etc/aestun/peers/%i.shape exists (see 'peer shape').
ExecStartPost=${MGR_DST} peer-qdisc %i
Restart=always
RestartSec=2
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
RuntimeDirectory=aestun/peers/%i
RuntimeDirectoryPreserve=yes
LogsDirectory=aestun/peers/%i
ProtectSystem=full
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF
  cat > "$PEER_ZAP_TMPL" <<EOF
[Unit]
Description=aestun-zapret rules for location %i (queues its carrier into the shared nfqws)
# The shared nfqws (aestun-zapret.service) is started by 'zapret enable' on the stock
# tunnel; its second profile (--dpi-desync-any-protocol) covers every carrier port.
After=aestun-zapret.service
BindsTo=aestun-zapret.service
# A restart of the shared nfqws (menu z -> 2) restarts this unit too, so the rules are re-added.
PartOf=aestun-zapret.service
Before=aestun@%i.service
ConditionPathExists=${PEER_DIR}/%i.zapret
ConditionPathExists=${ZAP_SERVICE}

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${MGR_DST} zap-rule add %i
ExecStartPost=${MGR_DST} zap-rule rearm %i
ExecStop=${MGR_DST} zap-rule del %i

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
}

# peer_qdisc NAME — systemd path (ExecStartPost). Applies cake on the location's TUN when
# a .shape file names a rate; a no-op otherwise so the unit never fails because of it.
peer_qdisc() {
  local name="$1" f dev mbit i
  f="$PEER_DIR/$name.shape"
  [[ -s "$f" ]] || return 0
  read -r mbit < "$f"; [[ "$mbit" =~ ^[0-9]+$ && "$mbit" -gt 0 ]] || return 0
  dev="$(json_get "$(peer_conf "$name")" tun_name)"; [[ -n "$dev" ]] || return 0
  # The daemon creates the device a moment after it starts; wait for it.
  for i in $(seq 1 50); do ip link show "$dev" >/dev/null 2>&1 && break; sleep 0.2; done
  ip link show "$dev" >/dev/null 2>&1 || return 0
  # overhead 40: what the carrier adds to each inner packet on the wire (outer IP/UDP +
  # obfs header + sequence + AEAD tag), measured at 1339 bytes for a 1300-byte TUN packet.
  # 'flows' shares the rate per inner connection, so one download cannot starve the rest.
  tc qdisc replace dev "$dev" root cake bandwidth "${mbit}mbit" diffserv3 flows nonat overhead 40 mpu 64 rtt 100ms 2>/dev/null \
    || tc qdisc replace dev "$dev" root tbf rate "${mbit}mbit" burst 64k latency 50ms 2>/dev/null || true
  # A long device queue in front of the shaper is pure latency; 300 packets is ~25 ms at 135 Mbit/s.
  ip link set dev "$dev" txqueuelen 300 2>/dev/null || true
  return 0
}

# ------------------------------------------------------------------ allocation
# The next free UDP port / subnet / TUN device across the stock config and every peer, so
# adding a location never collides with one that exists.
_peer_all_confs() { [[ -f "${CONF_DIR}/config.json" ]] && printf '%s\n' "${CONF_DIR}/config.json"; local f; for f in "$PEER_DIR"/*.json; do [[ -f "$f" ]] && printf '%s\n' "$f"; done; }
_peer_used() { # _peer_used KEY -> values of KEY across all configs
  local f; while read -r f; do json_get "$f" "$1"; done < <(_peer_all_confs)
}
peer_next_port() {
  local used p; used="$(_peer_used listen | sed 's/.*://'; _peer_used peer | sed 's/.*://')"
  for p in $(seq 9091 9199); do grep -qx "$p" <<<"$used" || { printf '%s' "$p"; return; }; done
  printf '9091'
}
peer_next_subnet() { # -> third octet N of 10.8.N.0/24
  local used n; used="$(_peer_used local_ip | awk -F. '{print $3}')"
  for n in $(seq 1 250); do grep -qx "$n" <<<"$used" || { printf '%s' "$n"; return; }; done
  printf '1'
}
peer_next_tun() {
  local used n; used="$(_peer_used tun_name)"
  for n in $(seq 1 99); do grep -qx "tun$n" <<<"$used" && continue; ip link show "tun$n" >/dev/null 2>&1 && continue; printf 'tun%s' "$n"; return; done
  printf 'tun1'
}
# The address this host is reached at, offered as the default for the far end's "peer".
peer_my_ip() {
  local ip; ip="$(curl -4 -s -m 4 https://ifconfig.me 2>/dev/null || true)"
  [[ "$ip" =~ ^[0-9.]+$ ]] || ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -1)"
  printf '%s' "$ip"
}

# peer_write_config NAME ROLE KEY PORT PEERHOSTPORT TUN LOCALIP PEERIP TEMPLATE
# The wire settings (cipher, obfs, sni, mtu, pad, keepalive, anti-DPI modules...) are
# copied from TEMPLATE (normally this host's stock config, so a new location behaves like
# the one already proven to work) and the identity fields are replaced.
peer_write_config() {
  local name="$1" role="$2" key="$3" port="$4" peer="$5" tun="$6" lip="$7" pip="$8" tmpl="$9"
  mkdir -p "$PEER_DIR"
  python3 - "$tmpl" "$(peer_conf "$name")" "$role" "$key" "$port" "$peer" "$tun" "$lip" "$pip" "$(peer_stats "$name")" "$(peer_dpilog "$name")" <<'PY'
import json, sys
tmpl, out, role, key, port, peer, tun, lip, pip, stats, dlog = sys.argv[1:12]
try:
    c = json.load(open(tmpl))
except Exception:
    c = {"cipher": "chacha20-poly1305", "transport": "udp", "obfs": "quic2", "sni": "www.cloudflare.com",
         "mtu": 1300, "txqueuelen": 1000, "rcvbuf": 8388608, "sndbuf": 8388608, "pad_max": 64,
         "rekey_interval": 3600, "keepalive": 25, "dpi_log": {"enabled": True, "probe": True}}
c.update({"role": role, "key": key, "listen": "0.0.0.0:%s" % port, "peer": peer, "tun_name": tun,
          "local_ip": lip, "peer_ip": pip, "manage_ip": True, "stats_path": stats})
c.setdefault("dpi_log", {})["path"] = dlog
c.pop("rate_mbps", None)   # shaping is per location; set it with 'peer shape'
json.dump(c, open(out, "w"), indent=2); open(out, "a").write("\n")
PY
  chmod 600 "$(peer_conf "$name")"
}

# peer_mirror NAME OUT MYIP — the far end's config for this location: roles and tunnel
# addresses swapped, "peer" pointing back at this host, same key/port/wire settings.
peer_mirror() {
  local name="$1" out="$2" myip="$3"
  python3 - "$(peer_conf "$name")" "$out" "$myip" "$(peer_stats "$name")" "$(peer_dpilog "$name")" <<'PY'
import json, sys
src, out, myip, stats, dlog = sys.argv[1:6]
c = json.load(open(src))
port = c["listen"].rsplit(":", 1)[1]
c["role"] = "a" if c["role"] == "b" else "b"
c["local_ip"], c["peer_ip"] = c["peer_ip"] + "/" + c["local_ip"].split("/")[1], c["local_ip"].split("/")[0]
c["peer"] = "%s:%s" % (myip, port)
c["stats_path"] = stats
c.setdefault("dpi_log", {})["path"] = dlog
c.pop("rate_mbps", None)
json.dump(c, open(out, "w"), indent=2); open(out, "a").write("\n")
PY
}

# ------------------------------------------------------------------ commands
peer_add() {
  need_root
  # An installed binary is all a new location needs; only build/fetch one when there is none.
  [[ -x "$BIN_DST" ]] || ensure_binary || return 1
  install -m 0755 "$SELF" "$MGR_DST" 2>/dev/null || true
  hdr "Add a location"
  local name="${1:-}"
  while :; do
    [[ -n "$name" ]] || name="$(ask 'Location name (same on both ends, e.g. ir2, tehran, de1)' '')" || return 1
    peer_valid_name "$name" || { err "name: lowercase letters, digits, dashes"; name=""; continue; }
    peer_exists "$name" && { err "location '$name' already exists"; name=""; continue; }
    break
  done
  local drole="b" tmpl="${CONF_DIR}/config.json"
  [[ -f "$tmpl" ]] && drole="$(json_get "$tmpl" role)"; drole="${drole:-b}"
  local role; role="$(ask "This server's role for '$name' (a = Iran/inside, b = foreign/outside)" "$drole")"
  [[ "$role" == a || "$role" == b ]] || { err "role must be a or b"; return 1; }
  local host; host="$(ask_req 'Far end public IP / host')" || return 1
  local port; port="$(ask 'UDP port (same on both ends)' "$(peer_next_port)")"; is_port "$port" || { err "bad port"; return 1; }
  local n; n="$(peer_next_subnet)"
  local sub; sub="$(ask 'Tunnel subnet (/24)' "10.8.${n}.0/24")"
  local base="${sub%.*}"; [[ "$sub" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.0/24$ ]] || { err "subnet must look like 10.8.${n}.0/24"; return 1; }
  local lip pip
  if [[ "$role" == a ]]; then lip="${base}.1/24"; pip="${base}.2"; else lip="${base}.2/24"; pip="${base}.1"; fi
  local tun; tun="$(ask 'TUN device' "$(peer_next_tun)")"
  local key; key="$(ask 'Shared key (Enter = generate; paste the far end'"'"'s if it was made there)' '')"
  [[ -n "$key" ]] || key="$("$BIN_DST" keygen)"
  [[ -f "$tmpl" ]] && msg "wire settings (cipher/obfs/sni/mtu/anti-DPI) copied from ${tmpl}"
  peer_write_config "$name" "$role" "$key" "$port" "${host}:${port}" "$tun" "$lip" "$pip" "$tmpl"
  write_peer_units
  open_firewall "$port" "$(json_get "$(peer_conf "$name")" transport)"
  # Inherit the stock tunnel's zapret choice: if it is armed there, arm it here too.
  systemctl is-enabled -q aestun-zapret 2>/dev/null && : > "$PEER_DIR/$name.zapret"
  systemctl enable --now "$(peer_unit "$name")" >/dev/null 2>&1 && msg "location '$name' started: $(peer_unit "$name").service" \
    || { err "failed to start $(peer_unit "$name") — journalctl -u $(peer_unit "$name") -n 30"; return 1; }
  printf '\n  key for the far end:  %s%s%s\n' "$BOLD" "$key" "$N"
  printf '  far end config:       peer %s:%s  role %s  local_ip %s  peer_ip %s  tun %s\n\n' "$(peer_my_ip)" "$port" "$([[ $role == a ]] && echo b || echo a)" "${pip}/24" "${lip%/*}" "$tun"
  if ask_yn "Configure the far end over SSH now (copies binary + config, starts it)" "Y"; then
    peer_push "$name" "$host"
  else
    warn "Run on the far end:  aestun.sh peer import $name <config.json>   (or add it there with the values above)"
  fi
}

# peer_push NAME [HOST] — install this location on the far end over SSH, mirrored.
peer_push() {
  need_root
  local name="$1"; peer_exists "$name" || { err "no location '$name'"; return 1; }
  ensure_deps >/dev/null 2>&1 || true
  command -v sshpass >/dev/null 2>&1 || { err "sshpass is required (apt-get install sshpass)"; return 1; }
  local dhost="${2:-}"; [[ -n "$dhost" ]] || { dhost="$(json_get "$(peer_conf "$name")" peer)"; dhost="${dhost%:*}"; }
  local fhost fuser fpass myip
  fhost="$(ask 'Far end SSH host' "$dhost")"; fuser="$(ask 'SSH user' 'root')"
  printf '%sSSH password%s (hidden): ' "$W" "$N"; read -rs fpass; printf '\n'
  myip="$(ask 'This host'"'"'s public IP as seen from the far end' "$(peer_my_ip)")"
  local pwf; pwf="$(mktemp)"; chmod 600 "$pwf"; printf '%s\n' "$fpass" > "$pwf"
  local SSH="sshpass -f $pwf ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=12 $fuser@$fhost"
  local SCP="sshpass -f $pwf scp -q -o StrictHostKeyChecking=accept-new -o ConnectTimeout=12"
  local rc=1 mir; mir="$(mktemp)"
  if ! $SSH 'echo ok' >/dev/null 2>&1; then err "SSH to $fhost failed."; else
    peer_mirror "$name" "$mir" "$myip"
    msg "SSH ok; copying binary, manager and config..."
    $SCP "$BIN_DST" "$fuser@$fhost:/tmp/aestun.bin" && $SCP "$SELF" "$fuser@$fhost:/tmp/aestun-mgr" \
      && $SCP "$mir" "$fuser@$fhost:/tmp/aestun-peer-$name.json" \
      && $SSH "install -m 0755 /tmp/aestun-mgr $MGR_DST && ( [ -x $BIN_DST ] || install -m 0755 /tmp/aestun.bin $BIN_DST ) && rm -f /tmp/aestun-mgr /tmp/aestun.bin && $MGR_DST peer import $name /tmp/aestun-peer-$name.json && rm -f /tmp/aestun-peer-$name.json" \
      && rc=0
    if (( rc == 0 )); then
      msg "far end configured and started."
      sleep 3; local pip; pip="$(json_get "$(peer_conf "$name")" peer_ip)"
      if ping -c 3 -W 2 "$pip" >/dev/null 2>&1; then msg "tunnel '$name' is up: $pip answers through it."; else warn "no answer from $pip yet — check both firewalls for udp/$(json_get "$(peer_conf "$name")" listen | sed 's/.*://')"; fi
    else err "remote install failed."; fi
  fi
  shred -u "$pwf" 2>/dev/null || rm -f "$pwf"; rm -f "$mir"
  return $rc
}

# peer_import NAME FILE — install a ready config (from 'peer push' or by hand) as a location.
peer_import() {
  need_root
  local name="$1" src="$2"
  peer_valid_name "$name" || { err "bad location name '$name'"; return 1; }
  [[ -f "$src" ]] || { err "no such file: $src"; return 1; }
  [[ -x "$BIN_DST" ]] || ensure_binary || { err "aestun binary missing at $BIN_DST"; return 1; }
  install -m 0755 "$SELF" "$MGR_DST" 2>/dev/null || true
  mkdir -p "$PEER_DIR"
  python3 - "$src" "$(peer_conf "$name")" "$(peer_stats "$name")" "$(peer_dpilog "$name")" <<'PY' || { err "config is not valid JSON"; return 1; }
import json, sys
src, out, stats, dlog = sys.argv[1:5]
c = json.load(open(src))
c["stats_path"] = stats; c.setdefault("dpi_log", {})["path"] = dlog; c["manage_ip"] = True
json.dump(c, open(out, "w"), indent=2); open(out, "a").write("\n")
PY
  chmod 600 "$(peer_conf "$name")"
  write_peer_units
  local port; port="$(json_get "$(peer_conf "$name")" listen)"; port="${port##*:}"; [[ -n "$port" ]] && open_firewall "$port" "$(json_get "$(peer_conf "$name")" transport)"
  systemctl is-enabled -q aestun-zapret 2>/dev/null && : > "$PEER_DIR/$name.zapret"
  systemctl enable --now "$(peer_unit "$name")" >/dev/null 2>&1 && msg "location '$name' started." || { err "failed to start $(peer_unit "$name")"; return 1; }
}

peer_del() {
  need_root
  local name="$1"; peer_exists "$name" || { err "no location '$name'"; return 1; }
  confirm "Remove location '$name' (service, config, rules; the far end is not touched)" || return 1
  local port tun; port="$(json_get "$(peer_conf "$name")" listen)"; port="${port##*:}"; tun="$(json_get "$(peer_conf "$name")" tun_name)"
  systemctl disable --now "$(peer_unit "$name")" "aestun-zapret@$name" >/dev/null 2>&1 || true
  use_peer "$name"; zap_rule del >/dev/null 2>&1 || true; use_peer ""
  rm -f "$(peer_conf "$name")" "$PEER_DIR/$name.zapret" "$PEER_DIR/$name.shape"
  [[ -n "$tun" ]] && ip link del "$tun" 2>/dev/null || true
  [[ -n "$port" ]] && close_firewall "$port"
  systemctl daemon-reload
  msg "location '$name' removed."
}

# peer_shape NAME MBIT|off — cake on the location's TUN, applied now and on every start.
# The number comes from 'peer sweep': the rate just under where the path starts losing.
peer_shape() {
  need_root
  local name="$1" v="${2:-}"; peer_exists "$name" || { err "no location '$name'"; return 1; }
  local dev; dev="$(json_get "$(peer_conf "$name")" tun_name)"
  if [[ "$v" == off || "$v" == 0 ]]; then
    rm -f "$PEER_DIR/$name.shape"; tc qdisc del dev "$dev" root 2>/dev/null || true
    msg "shaping off for '$name'."; return 0
  fi
  [[ "$v" =~ ^[0-9]+$ && "$v" -gt 0 ]] || { err "usage: peer shape NAME <Mbit/s|off>"; return 1; }
  printf '%s\n' "$v" > "$PEER_DIR/$name.shape"
  peer_qdisc "$name" && msg "'$name' shaped to ${v} Mbit/s on $dev (cake, per-flow fair)."
  tc qdisc show dev "$dev" | head -1
}

# peer_zapret NAME on|off — arm/disarm the per-location NFQUEUE rules.
peer_zapret() {
  need_root
  local name="$1" v="${2:-on}"; peer_exists "$name" || { err "no location '$name'"; return 1; }
  if [[ "$v" == on ]]; then
    [[ -f "$ZAP_SERVICE" ]] || { err "enable zapret on the stock tunnel first (menu z) — it runs the shared nfqws"; return 1; }
    : > "$PEER_DIR/$name.zapret"; write_peer_units
    systemctl enable --now "aestun-zapret@$name" >/dev/null 2>&1 && msg "zapret armed for '$name'." || err "could not start aestun-zapret@$name"
  else
    systemctl disable --now "aestun-zapret@$name" >/dev/null 2>&1 || true
    rm -f "$PEER_DIR/$name.zapret"; msg "zapret disarmed for '$name'."
  fi
}

# peer_sweep NAME — find the loss cliff toward the far end: UDP through the tunnel at
# rising rates via iperf3 (started on the far end over SSH). Prints delivered/loss per step
# and suggests a 'peer shape' value. This is how the 150 Mbit/s policer on one Iran path
# was found; TCP alone never shows it.
peer_sweep() {
  need_root
  local name="${1:-}"; local conf="$CONF"
  [[ -n "$name" ]] && { peer_exists "$name" || { err "no location '$name'"; return 1; }; conf="$(peer_conf "$name")"; }
  command -v iperf3 >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iperf3 >/dev/null 2>&1
  command -v iperf3 >/dev/null 2>&1 || { err "iperf3 is needed here"; return 1; }
  local pip lip host; pip="$(json_get "$conf" peer_ip)"; lip="$(json_get "$conf" local_ip)"; lip="${lip%/*}"
  host="$(json_get "$conf" peer)"; host="${host%:*}"
  local fhost fuser fpass; fhost="$(ask 'Far end SSH host' "$host")"; fuser="$(ask 'SSH user' 'root')"
  printf '%sSSH password%s (hidden): ' "$W" "$N"; read -rs fpass; printf '\n'
  local pwf; pwf="$(mktemp)"; chmod 600 "$pwf"; printf '%s\n' "$fpass" > "$pwf"
  local SSH="sshpass -f $pwf ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=12 $fuser@$fhost"
  $SSH "command -v iperf3 >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iperf3 >/dev/null 2>&1; pkill -x iperf3; sleep 0.3; iperf3 -s -B $pip -D" >/dev/null 2>&1 \
    || { err "could not start iperf3 on the far end"; shred -u "$pwf" 2>/dev/null; return 1; }
  hdr "UDP sweep $lip -> $pip (5 s per step; live traffic adds to these numbers)"
  local r best=0
  for r in 60 90 120 150 180 220 280; do
    printf '  offered %4d Mbit/s: ' "$r"
    iperf3 -c "$pip" -B "$lip" -u -b "${r}M" -l 1200 -t 5 -i 0 --json 2>/dev/null | python3 -c '
import json,sys
try:
    s=json.load(sys.stdin)["end"]["sum"]; d=s["bits_per_second"]/1e6*(1-s["lost_percent"]/100); l=s["lost_percent"]
    print(f"delivered {d:5.0f} Mbit/s  loss {l:5.1f}%"); sys.exit(0 if l < 2 else 1)
except Exception: print("no result"); sys.exit(2)' && best=$r || { (( $? == 2 )) || break; }
    sleep 2
  done
  $SSH 'pkill -x iperf3' >/dev/null 2>&1; shred -u "$pwf" 2>/dev/null || rm -f "$pwf"
  if (( best > 0 )); then
    local sug=$(( best * 90 / 100 ))
    printf '\n  clean up to %s Mbit/s. Suggested: %speer shape %s %s%s   (10%% under the last clean step)\n' "$best" "$BOLD" "${name:-<name>}" "$sug" "$N"
  else warn "every step lost packets; the path may be congested right now — try again later."; fi
}

peer_list() {
  hdr "Locations on this host"
  printf '%-10s %-4s %-6s %-22s %-6s %-14s %-8s %7s %8s %s\n' NAME ROLE PORT PEER TUN LOCAL STATE LOSS% RTT SHAPE
  local n st loss rtt shape c role port peer tun lip
  _peer_row() { # _peer_row NAME CONF UNIT STATS SHAPEFILE
    c="$2"; [[ -f "$c" ]] || return
    role="$(json_get "$c" role)"; port="$(json_get "$c" listen)"; port="${port##*:}"; peer="$(json_get "$c" peer)"
    tun="$(json_get "$c" tun_name)"; lip="$(json_get "$c" local_ip)"
    st="$(svc_active "$3")"; loss="-"; rtt="-"
    if js_load "$4" 2>/dev/null; then loss="${J[loss_pct]:--}"; rtt="${J[rtt_ms]:--}"; fi
    shape="-"; [[ -s "$5" ]] && read -r shape < "$5" && shape="${shape}M"
    local sc="$R"; [[ "$st" == active ]] && sc="$G"
    printf '%-10s %-4s %-6s %-22s %-6s %-14s %s%-8s%s %7s %8s %s\n' "$1" "$role" "$port" "$peer" "$tun" "$lip" "$sc" "$st" "$N" "$loss" "$rtt" "$shape"
  }
  _peer_row default "${CONF_DIR}/config.json" aestun /run/aestun/stats.json /dev/null
  while read -r n; do [[ -n "$n" ]] && _peer_row "$n" "$(peer_conf "$n")" "$(peer_unit "$n")" "$(peer_stats "$n")" "$PEER_DIR/$n.shape"; done < <(peer_names)
  printf '\n'
}

peer_cmd() {
  local verb="${1:-list}"; shift || true
  case "$verb" in
    list|ls)  peer_list ;;
    add)      peer_add "$@" ;;
    del|rm)   [[ -n "${1:-}" ]] || { err "usage: peer del NAME"; return 1; }; peer_del "$1" ;;
    push)     [[ -n "${1:-}" ]] || { err "usage: peer push NAME [HOST]"; return 1; }; peer_push "$@" ;;
    import)   [[ -n "${2:-}" ]] || { err "usage: peer import NAME FILE"; return 1; }; peer_import "$1" "$2" ;;
    shape)    [[ -n "${2:-}" ]] || { err "usage: peer shape NAME <Mbit/s|off>"; return 1; }; peer_shape "$1" "$2" ;;
    zapret)   [[ -n "${1:-}" ]] || { err "usage: peer zapret NAME on|off"; return 1; }; peer_zapret "$1" "${2:-on}" ;;
    sweep)    peer_sweep "${1:-}" ;;
    start|stop|restart|status)
              [[ -n "${1:-}" ]] || { err "usage: peer $verb NAME"; return 1; }; peer_exists "$1" || { err "no location '$1'"; return 1; }
              systemctl --no-pager "$verb" "$(peer_unit "$1")" ;;
    log)      [[ -n "${1:-}" ]] || { err "usage: peer log NAME"; return 1; }; journalctl -u "$(peer_unit "$1")" -n 50 -f ;;
    menu)     [[ -n "${1:-}" ]] || { err "usage: peer menu NAME"; return 1; }; peer_exists "$1" || { err "no location '$1'"; return 1; }
              use_peer "$1"; main_menu ;;
    *) cat <<'USAGE'
aestun.sh peer <verb> ...      multi-location: one foreign server <-> many Iran servers (or the reverse)

  peer list                      every location on this host with state / loss / RTT / shaping
  peer add [NAME]                wizard: new location (port, subnet, TUN and key chosen for you),
                                 then optionally installs the mirrored config on the far end over SSH
  peer push NAME [HOST]          (re)install this location on the far end over SSH
  peer import NAME FILE          install a config file as location NAME (what 'push' runs remotely)
  peer del NAME                  remove a location from this host
  peer sweep [NAME]              find the path's loss cliff with a UDP sweep; suggests a shape value
  peer shape NAME <Mbit|off>     cake shaping on that location's TUN (fair per flow, low latency)
  peer zapret NAME on|off        per-location NFQUEUE rules into the shared nfqws
  peer start|stop|restart|status|log NAME
  peer menu NAME                 open the full management menu (monitor, DPI, anti-DPI, auto-test)
                                 pointed at that location
USAGE
       return 1 ;;
  esac
}

peers_menu() {
  while true; do
    clear; peer_list
    cat <<EOF
  ${C}1${N}) Add a location (wizard, optional SSH install of the far end)
  ${C}2${N}) Open the management menu for a location
  ${C}3${N}) Sweep a location's path and set shaping
  ${C}4${N}) Restart a location
  ${C}5${N}) zapret on/off for a location
  ${C}6${N}) Remove a location
  ${C}0${N}) Back
EOF
    local c n; c="$(ask 'Choose' '')" || return
    case "$c" in
      1) peer_add; pause ;;
      2) n="$(ask 'Location name' '')" || continue; peer_exists "$n" || { err "no such location"; sleep 1; continue; }
         use_peer "$n"; main_menu; use_peer "" ;;
      3) n="$(ask 'Location name' '')" || continue; peer_sweep "$n"
         local v; v="$(ask 'Shape to (Mbit/s, empty = leave as is)' '')"; [[ -n "$v" ]] && peer_shape "$n" "$v"; pause ;;
      4) n="$(ask 'Location name' '')" || continue; peer_cmd restart "$n"; pause ;;
      5) n="$(ask 'Location name' '')" || continue; v="$(ask 'on/off' 'on')"; peer_zapret "$n" "$v"; pause ;;
      6) n="$(ask 'Location name' '')" || continue; peer_del "$n"; pause ;;
      0|"") return ;;
    esac
  done
}

# run_test ARGS — "aestun test" in the binary. A binary from before the command existed would
# take the word for nothing and start a tunnel, so it is looked at first.
run_test() {
  need_root
  if ! { [[ -x "$BIN_DST" ]] && grep -qa 'aestun test server' "$BIN_DST"; }; then
    ensure_deps
    ensure_binary || return 1
  fi
  "$BIN_DST" test "$@"
}

# =============================================================================
#  dispatcher
# =============================================================================
case "${1:-menu}" in
  zap-rule) shift; [[ -n "${2:-}" ]] && use_peer "$2"; zap_rule "${1:-}"; exit $? ;;   # systemd path — no menu, no root prompt
  peer-qdisc) shift; peer_qdisc "${1:-}"; exit $? ;;                                 # systemd path (aestun@ ExecStartPost)
  zapret-strategy) shift; need_root
            if [[ $# -eq 0 ]]; then zap_profile; exit 0; fi
            zap_set_strategy "${1:-}" "${2:-fake}"; exit $? ;;
  peer)     shift; need_root; peer_cmd "$@"; exit $? ;;
  ws)       shift; need_root
            if [[ $# -eq 0 ]]; then ws_state; exit 0; fi
            ws_apply "$@"; exit $? ;;
  ws-check) shift; "$BIN_DST" ws-check -config "$CONF" "$@"; exit $? ;;
  reverse)  shift; need_root
            if [[ $# -eq 0 ]]; then ws_state; exit 0; fi
            reverse_apply "$@"; exit $? ;;
  build)    shift; do_build "$@"; exit $? ;;
  dpi-report) shift; "$BIN_DST" dpi-report -config "$CONF" "$@"; exit $? ;;
  install)  shift; install_shortcuts; do_install "$@"; exit $? ;;
  shortcuts) need_root; install_shortcuts || exit 1
            msg "Commands ready:  aestun (tunnel menu)   dokodemo (port forward)"; exit 0 ;;
  token)    shift; need_root; qi_reset; qi_parse "$@" || exit 1; do_token; exit $? ;;
  status)   do_status; exit $? ;;
  test)     shift; run_test "$@"; exit $? ;;
  uninstall) shift; need_root
            for _a in "$@"; do
              case "$_a" in
                -y|--yes)      AESTUN_YES=1 ;;
                --keep-config) AESTUN_KEEP_CONF=1 ;;
                *) err "unknown uninstall option: $_a  (use -y, --keep-config)"; exit 1 ;;
              esac
            done
            uninstall_all; exit $? ;;
  upgrade)  install_shortcuts; do_upgrade; exit $? ;;
  menu|"")  need_root; install -m 0755 "$SELF" "$MGR_DST" 2>/dev/null || true; install_shortcuts; main_menu ;;
  -h|--help|help)
    cat <<'USAGE'
aestun.sh — one file: installer + manager + monitor + zapret + build

  sudo ./aestun.sh              management menu (default)
  sudo ./aestun.sh install      quick installer: server 1 `install --role iran --peer <ip>`,
                                server 2 `install --token '<printed by server 1>'`
                                (`install --help` lists every flag; --advanced = full wizard)
  aestun test                   BEFORE building: ping/speed of every method between chosen
                                addresses of the two servers (no SSH; `aestun test --help`)
  sudo ./aestun.sh status       is it up, which wire, is the far end answering, traffic
  sudo ./aestun.sh shortcuts    (re)create the "aestun" and "dokodemo" commands
  sudo ./aestun.sh token        print the join token for this server's tunnel again
  sudo ./aestun.sh uninstall    remove service, binary, rules (-y: no prompts, --keep-config: keep /etc/aestun)
  sudo ./aestun.sh upgrade      move an existing install to a new binary/config
  ./aestun.sh build [arch] [pprof|obfuscate]
                                cross-compile a static binary (dev machine)
  ./aestun.sh dpi-report        summarise the DPI/probe log
  ./aestun.sh zap-rule VERB [NAME]  NFQUEUE helper {add|del|rearm}, invoked by systemd
  sudo ./aestun.sh zapret-strategy [TCP UDP]
                                show / set the nfqws desync strategy and re-arm zapret
                                TCP: multisplit multidisorder fake-multisplit fakedsplit fakeddisorder
                                UDP: fake ipfrag2 fake-ipfrag2 none
  sudo ./aestun.sh peer ...     multi-location (one foreign <-> many Iran servers); 'peer help'
  sudo ./aestun.sh ws [dial URL [CONNECT] [insecure] | listen PORT [CERT KEY] | off]
                                WebSocket/CDN carrier on THIS server (no args: show it)
  sudo ./aestun.sh ws-check [-url URL]
                                test dialler -> CDN -> origin step by step, without the tunnel
  sudo ./aestun.sh reverse [on [INSIDE_HOST:PORT] | off]
                                the outside server dials, the inside one only answers (udp/ws)
USAGE
    exit 0 ;;
  *) err "unknown command: $1  (try: install | status | token | uninstall | menu | peer | ws | reverse | zap-rule | build)"; exit 1 ;;
esac
