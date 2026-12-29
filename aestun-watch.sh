#!/usr/bin/env bash
# =============================================================================
# aestun-watch.sh — tells you on Telegram when the tunnel goes down (or starts
# losing packets) and when it is back. It only watches: it never restarts anything (the tunnel reconnects by
# itself, and restarting a working service is how drops are made).
#
# Install it on the OUTSIDE server (Telegram is reachable from there):
#
#   sudo ./aestun-watch.sh install --token 123:ABC --chat 456789 [--target 10.8.0.1]
#   sudo ./aestun-watch.sh test       # send a test message
#   sudo ./aestun-watch.sh remove
#
# Token and chat id may be omitted; they are then asked for.
# =============================================================================
set -uo pipefail

CONF="${WATCH_CONF:-/etc/aestun/watch.conf}"
STATE="${WATCH_STATE:-/run/aestun-watch.state}"
DST="${WATCH_DST:-/usr/local/sbin/aestun-watch}"
UNIT_DIR="${WATCH_UNIT_DIR:-/etc/systemd/system}"
AESTUN_CONF="${AESTUN_CONF:-/etc/aestun/config.json}"
API="${TELEGRAM_API:-https://api.telegram.org}"

err() { printf '[X] %s\n' "$*" >&2; }

send() { # send TEXT — the token goes through stdin so it never shows in the process list
    printf 'url = "%s/bot%s/sendMessage"\n' "$API" "$TG_TOKEN" |
        curl -fsS -m 15 -o /dev/null -K - \
            --data-urlencode "chat_id=${TG_CHAT}" \
            --data-urlencode "text=$1"
}

load() {
    [[ -r "$CONF" ]] || { err "no ${CONF}; run: $0 install"; return 1; }
    # shellcheck disable=SC1090
    . "$CONF"
    FAILS="${FAILS:-3}" LOSS="${LOSS:-20}"
}

# run_once — one check, called by the timer. DOWN, or loss of LOSS percent and more, is
# reported after FAILS checks in a row; a loss alert clears only after FAILS clean checks, so a
# wavering path cannot flood the chat. A message that could not be sent is retried next time.
run_once() {
    load || return 1
    local fails=0 down_since=0 told=0 lossy=0 clean=0 loss_told=0
    [[ -r "$STATE" ]] && read -r fails down_since told lossy clean loss_told < "$STATE"
    local host loss
    host="$(hostname)"
    loss="$(ping -c 10 -i 0.2 -W 2 -q "$TARGET" 2>/dev/null | grep -o '[0-9.]*% packet loss' | cut -d% -f1)"
    loss="${loss%.*}"
    loss="${loss:-100}"
    if ((loss < 100)); then
        if ((told)); then
            send "✅ aestun on ${host}: tunnel is back (down about $((($(date +%s) - down_since) / 60)) min)." && told=0
        fi
        ((told)) || fails=0 down_since=0
        if ((loss >= LOSS)); then
            clean=0
            ((lossy < FAILS)) && lossy=$((lossy + 1))
            if ((lossy >= FAILS && !loss_told)); then
                send "⚠️ aestun on ${host}: ${loss}% packet loss to ${TARGET}." && loss_told=1
            fi
        else
            lossy=0
            if ((loss_told)); then
                clean=$((clean + 1))
                if ((clean >= FAILS)); then
                    send "✅ aestun on ${host}: packet loss is back to ${loss}%." && loss_told=0 clean=0
                fi
            fi
        fi
    else
        ((fails == 0)) && down_since="$(date +%s)"
        ((fails < FAILS)) && fails=$((fails + 1))
        if ((fails >= FAILS && !told)); then
            local svc
            svc="$(systemctl is-active aestun 2>/dev/null)"
            if systemctl is-enabled --quiet aestun-mp 2>/dev/null; then
                svc="multipath supervisor $(systemctl is-active aestun-mp 2>/dev/null)"
            fi
            send "🔴 aestun on ${host}: ${TARGET} does not answer (service: ${svc:-unknown})." && told=1
        fi
    fi
    printf '%s %s %s %s %s %s\n' "$fails" "$down_since" "$told" "$lossy" "$clean" "$loss_told" > "$STATE"
}

install_watch() {
    local token="" chat="" target=""
    while (($#)); do
        case "$1" in
            --token|--chat|--target)
                (($# >= 2)) || { err "$1 needs a value"; return 1; }
                case "$1" in --token) token="$2" ;; --chat) chat="$2" ;; --target) target="$2" ;; esac
                shift 2 ;;
            *) err "unknown option: $1"; return 1 ;;
        esac
    done
    # Under multipath one blocked carrier is not an outage: watch the overlay address.
    if [[ -z "$target" && -r "$AESTUN_CONF" ]] && systemctl is-enabled --quiet aestun-mp 2>/dev/null; then
        case "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("role",""))' "$AESTUN_CONF" 2>/dev/null)" in
            a) target=10.10.0.2 ;;
            b) target=10.10.0.1 ;;
        esac
    fi
    [[ -n "$token" ]] || { read -r -p "Telegram bot token (from @BotFather): " token || return 1; }
    [[ -n "$chat" ]] || { read -r -p "Telegram chat id: " chat || return 1; }
    if [[ -z "$target" && -r "$AESTUN_CONF" ]]; then
        target="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("peer_ip",""))' "$AESTUN_CONF" 2>/dev/null)"
    fi
    [[ "$token" =~ ^[0-9]+:[A-Za-z0-9_-]+$ ]] || { err "that does not look like a bot token"; return 1; }
    [[ "$chat" =~ ^-?[0-9]+$|^@[A-Za-z0-9_]+$ ]] || { err "bad chat id"; return 1; }
    [[ "$target" =~ ^[0-9a-fA-F:.]+$ ]] || { err "give the other end's tunnel address with --target"; return 1; }

    mkdir -p "$(dirname "$CONF")" "$UNIT_DIR"
    ( umask 077; printf 'TG_TOKEN=%s\nTG_CHAT=%s\nTARGET=%s\nFAILS=3\nLOSS=20\n' "$token" "$chat" "$target" > "$CONF" )
    chmod 600 "$CONF"
    install -m 0755 "$0" "$DST"
    cat > "${UNIT_DIR}/aestun-watch.service" <<EOF
[Unit]
Description=aestun tunnel check

[Service]
Type=oneshot
ExecStart=${DST} run
EOF
    cat > "${UNIT_DIR}/aestun-watch.timer" <<'EOF'
[Unit]
Description=aestun tunnel check every 30 s

[Timer]
OnBootSec=60
OnUnitActiveSec=30
AccuracySec=5

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now aestun-watch.timer >/dev/null 2>&1 || { err "could not enable the timer"; return 1; }
    load
    if send "aestun-watch installed on $(hostname): watching ${target}."; then
        printf '[OK] installed; a test message was sent.\n'
    else
        err "installed, but Telegram did not accept the test message — check token and chat id (send your bot one message first)."
        return 1
    fi
}

case "${1:-}" in
    install) shift; install_watch "$@" ;;
    run)     run_once ;;
    test)    load && send "aestun-watch test from $(hostname)" && echo "[OK] sent" ;;
    remove)
        systemctl disable --now aestun-watch.timer >/dev/null 2>&1
        rm -f "${UNIT_DIR}/aestun-watch.service" "${UNIT_DIR}/aestun-watch.timer" "$DST" "$CONF" "$STATE"
        systemctl daemon-reload
        echo "[OK] removed" ;;
    *) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
