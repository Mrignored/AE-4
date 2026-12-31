#!/usr/bin/env bash
# =============================================================================
# ss2022.sh — optional Shadowsocks-2022 inbound on the OUTSIDE (exit) server,
# listening on the tunnel address only.
#
#   client ──> Iran server (dokodemo-door :PORT) ──> aestun ──> this inbound
#
#   sudo ./ss2022.sh install [--port 2522] [--listen 10.8.0.2] [--iran-ip A.B.C.D] [--new-key]
#   sudo ./ss2022.sh show    [--iran-ip A.B.C.D]
#   sudo ./ss2022.sh remove
#
# It adds ONE inbound to the existing Xray config and leaves everything else in it
# alone. The new config is validated before it replaces the old one.
# =============================================================================
set -uo pipefail

CONF_DIR="${XRAY_CONF_DIR:-/usr/local/etc/xray}"
CONF="${CONF_DIR}/config.json"
XRAY_BIN="${XRAY_BIN:-/usr/local/bin/xray}"
DROPIN_DIR="${XRAY_DROPIN_DIR:-/etc/systemd/system/xray.service.d}"
DROPIN="${DROPIN_DIR}/30-aestun-ss2022.conf"
INSTALL_URL="https://github.com/XTLS/Xray-install/raw/main/install-release.sh"
LOG_DIR="${XRAY_LOG_DIR:-/var/log/xray}"
TAG="aestun-ss2022"
METHOD="2022-blake3-aes-128-gcm"

PORT=2522
LISTEN=10.8.0.2
# With multipath on, listen on the overlay address: it stays up whichever carrier is in use.
systemctl is-enabled --quiet aestun-mp 2>/dev/null && LISTEN=10.10.0.2
[[ ! -f /etc/aestun/config.json && -f /etc/aestun-kernel/env ]] && LISTEN=10.9.0.2
IRAN_IP=""
NEW_KEY=0

msg()  { printf '[OK] %s\n' "$*"; }
warn() { printf '[!] %s\n' "$*"; }
err()  { printf '[X] %s\n' "$*" >&2; }

# edit_config add|remove IN OUT — writes the changed config to OUT, never touching IN.
edit_config() {
    python3 -I - "$1" "$2" "$3" "$TAG" "$METHOD" "$PORT" "$LISTEN" "$NEW_KEY" <<'PY'
import base64, json, os, sys
mode, src, dst, tag, method, port, listen, new_key = sys.argv[1:9]
out_tag = tag + "-direct"
text = open(src).read() if os.path.exists(src) else ""
c = json.loads(text) if text.strip() else {}
if not isinstance(c, dict):
    raise SystemExit("config is not a JSON object")

inbounds = c.get("inbounds") or []
old = next((i for i in inbounds if i.get("tag") == tag), None)
inbounds = [i for i in inbounds if i.get("tag") != tag]
outbounds = [o for o in c.get("outbounds") or [] if o.get("tag") != out_tag]
routing = c.get("routing") or {}
rules = [r for r in routing.get("rules") or [] if tag not in (r.get("inboundTag") or [])]

if mode == "add":
    for i in inbounds:
        if str(i.get("port")) == port and i.get("listen") in (None, "", "0.0.0.0", "::", listen):
            raise SystemExit("port %s is already used by inbound %r" % (port, i.get("tag")))
    password = None
    if old and new_key != "1":
        password = (old.get("settings") or {}).get("password")
    if not password:
        password = base64.b64encode(os.urandom(16)).decode()
    inbounds.append({
        "tag": tag, "listen": listen, "port": int(port), "protocol": "shadowsocks",
        "settings": {"method": method, "password": password, "network": "tcp,udp"},
        "streamSettings": {"sockopt": {"tcpNoDelay": True, "tcpKeepAliveIdle": 60,
                                       "tcpKeepAliveInterval": 15, "tcpcongestion": "bbr"}},
        "sniffing": {"enabled": False},
    })
    if not outbounds:
        outbounds.append({"protocol": "freedom", "tag": "direct"})
    # Clients must not reach this server's own services or the tunnel through the proxy.
    # Current Xray already refuses that for Shadowsocks inbounds; the explicit rule keeps it so.
    private = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
               "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"]
    outbounds.append({"protocol": "freedom", "tag": out_tag,
                      "settings": {"firewall": [{"action": "block", "ip": private}]}})
    rules = [{"type": "field", "inboundTag": [tag], "outboundTag": out_tag}] + rules

c["inbounds"], c["outbounds"] = inbounds, outbounds
if rules or routing:
    routing["rules"] = rules
    c["routing"] = routing
fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
with os.fdopen(fd, "w") as f:
    json.dump(c, f, indent=2)
    f.write("\n")
PY
}

# Xray's installer runs the service as its own user ("xray"; older ones "nobody"), but
# "xray run -test" is run here as root and creates any log file the config names, root-owned
# and mode 0600, which the service then cannot open ("error.log: permission denied"). Hand the
# log directory back to the service user and make sure it can read the config.
fix_xray_perms() {
    local u g
    u="$(systemctl show -p User --value xray 2>/dev/null)"
    [[ -n "$u" && "$u" != root ]] || return 0
    g="$(id -gn "$u" 2>/dev/null)" || return 0
    [[ ! -d "$LOG_DIR" ]] || chown -hR "$u:$g" "$LOG_DIR" 2>/dev/null
    if [[ -f "$CONF" ]] && command -v setpriv >/dev/null 2>&1; then
        setpriv --reuid="$u" --regid="$g" --clear-groups test -r "$CONF" 2>/dev/null || chmod 644 "$CONF"
    fi
}

# The installer and the release it fetches both come from GitHub, which does not answer
# reliably from everywhere: try a few times before giving up.
run_xray_installer() {
    local script try
    script="$(curl -fsSL --connect-timeout 20 --max-time 120 --retry 3 "$INSTALL_URL")" || script=""
    for try in 1 2 3; do
        [[ -n "$script" ]] && bash -c "$script" @ install && return 0
        (( try < 3 )) || break
        warn "Xray install attempt ${try}/3 failed; retrying..."
        sleep $((try * 5))
        script="$(curl -fsSL --connect-timeout 20 --max-time 120 --retry 3 "$INSTALL_URL")" || script=""
    done
    return 1
}

# tunnel_holds PORT — "udp", "tcp" or nothing: the protocol the tunnel on THIS server binds
# on PORT (its carrier, hop set or multipath carriers). Xray listens on both, so a clash would
# leave one of the two unable to start.
tunnel_holds() {
    python3 - "${AESTUN_DIR:-/etc/aestun}" "$1" <<'PY' 2>/dev/null
import glob, json, sys
base, port = sys.argv[1], int(sys.argv[2])
hit = set()
for f in [base + "/config.json"] + glob.glob(base + "/paths/*.json") + glob.glob(base + "/peers/*.json"):
    try:
        c = json.load(open(f))
        listen = int(str(c.get("listen", "")).rsplit(":", 1)[-1] or 0)
    except (OSError, ValueError, AttributeError):
        continue
    tr = c.get("transport") or "udp"
    if tr == "udp":
        hop = c.get("hop") or {}
        if port in ((hop.get("ports") or []) if hop.get("enabled") else [listen]):
            hit.add("udp")
    elif tr in ("tcp", "ws"):
        dials = (c.get("role") == "a") != bool(c.get("reverse"))
        if not dials and listen == port:
            hit.add("tcp")
try:
    env = dict(l.strip().split("=", 1) for l in open(base + "-kernel/env") if "=" in l)
    if str(port) == env.get("PORT" if env.get("ROLE") == "b" else "LPORT"):
        hit.add("udp")
except (OSError, ValueError):
    pass
print("tcp" if "tcp" in hit else "udp" if "udp" in hit else "")
PY
}

# apply_config add|remove — edit into a temp file, validate, back up, then swap in.
apply_config() {
    local tmp="${CONF_DIR}/.config.new.json"
    mkdir -p "$CONF_DIR"
    edit_config "$1" "$CONF" "$tmp" || { rm -f "$tmp"; err "Could not edit ${CONF} (left unchanged)."; return 1; }
    if ! "$XRAY_BIN" run -test -config "$tmp" >/dev/null 2>&1; then
        "$XRAY_BIN" run -test -config "$tmp" 2>&1 | tail -5
        rm -f "$tmp"; fix_xray_perms; err "Xray rejects the new config — ${CONF} left unchanged."; return 1
    fi
    [[ -f "$CONF" ]] && cp -a "$CONF" "${CONF}.bak.$(date +%Y%m%d-%H%M%S)"
    # Xray runs as an unprivileged user: the file has to stay readable by it.
    mv -f "$tmp" "$CONF" && chmod 644 "$CONF" || return 1
    fix_xray_perms
}

write_dropin() {
    mkdir -p "$DROPIN_DIR"
    cat > "$DROPIN" <<EOF
# Managed by ss2022.sh — the inbound binds the tunnel address, so wait for the tunnel.
[Unit]
# Ordering only: "Wants=" would start the single-path tunnel again under multipath.
After=aestun.service aestun-mp.service
StartLimitIntervalSec=0

[Service]
ExecStartPre=/bin/sh -c 'for i in \$\$(seq 1 60); do ip -o addr show | grep -qF " ${LISTEN}/" && exit 0; sleep 0.5; done; exit 0'
Restart=always
RestartSec=2
EOF
}

show() {
    python3 -I - "$CONF" "$TAG" "$IRAN_IP" <<'PY'
import json, sys
from urllib.parse import quote
conf, tag, iran = sys.argv[1:4]
i = next((i for i in json.load(open(conf)).get("inbounds", []) if i.get("tag") == tag), None)
if not i:
    raise SystemExit("not installed")
m, p, port = i["settings"]["method"], i["settings"]["password"], i["port"]
print("  method   : %s\n  password : %s\n  port     : %s (tcp+udp) on %s" % (m, p, port, i["listen"]))
print("  client   : ss://%s:%s@%s:%s#aestun" % (m, quote(p, safe=""), iran or "IRAN_SERVER_IP", port))
PY
}

main() {
    local cmd="${1:-}"; shift || true
    while (($#)); do
        case "$1" in
            --port|--listen|--iran-ip)
                (($# >= 2)) || { err "$1 needs a value"; return 1; }
                case "$1" in --port) PORT="$2" ;; --listen) LISTEN="$2" ;; --iran-ip) IRAN_IP="$2" ;; esac
                shift 2 ;;
            --new-key) NEW_KEY=1; shift ;;
            *) err "unknown option: $1"; return 1 ;;
        esac
    done
    [[ "$PORT" =~ ^[0-9]+$ ]] && ((PORT >= 1 && PORT <= 65535)) || { err "bad port: $PORT"; return 1; }
    [[ "$LISTEN" =~ ^[0-9a-fA-F:.]+$ ]] || { err "bad listen address: $LISTEN"; return 1; }

    case "$cmd" in
        install)
            [[ $EUID -eq 0 || -n "${XRAY_CONF_DIR:-}" ]] || { err "Run as root (sudo)."; return 1; }
            command -v python3 >/dev/null || { err "python3 is required."; return 1; }
            if [[ ! -x "$XRAY_BIN" ]]; then
                msg "Installing Xray core (official script)..."
                run_xray_installer || { err "Xray install failed (could not download from GitHub?). Run this again."; return 1; }
            fi
            if [[ -n "$(tunnel_holds "$PORT")" ]]; then
                err "Port ${PORT} is used by the tunnel itself on this server; pick another with --port."
                return 1
            fi
            apply_config add || return 1
            write_dropin
            systemctl daemon-reload
            systemctl enable xray >/dev/null 2>&1
            systemctl restart xray || { err "xray did not restart: journalctl -u xray -n 20"; return 1; }
            sleep 1
            systemctl is-active --quiet xray || { err "xray is not running: journalctl -u xray -n 20"; return 1; }
            msg "Shadowsocks-2022 is listening on ${LISTEN}:${PORT}."
            show
            if command -v timedatectl >/dev/null && [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" == no ]]; then
                warn "This clock is not NTP-synchronised. Shadowsocks-2022 refuses clients more than 30 s off."
            fi
            printf '\n  On the IRAN server:  sudo ./dokodemo.sh install %s %s %s\n' "$PORT" "$PORT" "$LISTEN" ;;
        show)
            show ;;
        remove)
            [[ -f "$CONF" ]] || { err "no Xray config"; return 1; }
            apply_config remove || return 1
            rm -f "$DROPIN"
            systemctl daemon-reload
            systemctl restart xray || warn "xray did not restart: journalctl -u xray -n 20"
            msg "Shadowsocks-2022 inbound removed; everything else was kept." ;;
        *)
            sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
            return 1 ;;
    esac
}

main "$@"
