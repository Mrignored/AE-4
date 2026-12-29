#!/usr/bin/env bash
# One-line installer:
#
#   bash <(wget -qO- https://raw.githubusercontent.com/Mrignored/AE-4/main/install.sh)
#
# Downloads the project, creates the "aestun" and "dokodemo" commands and opens the menu.
# Arguments are passed on to aestun.sh, e.g.  ...install.sh) install --token '...'
# (with "shortcuts" it only downloads and creates the commands).

# Everything is inside main() so that a half-downloaded script runs nothing.
main() {
    set -euo pipefail
    local repo="${AESTUN_REPO:-Mrignored/AE-4}" branch="${AESTUN_BRANCH:-main}"
    local url="${AESTUN_URL:-https://github.com/${repo}/archive/refs/heads/${branch}.tar.gz}"
    local tmp src

    [[ $EUID -eq 0 ]] || { echo "[X] Run as root (sudo -i)." >&2; return 1; }
    tmp="$(mktemp -d)" || return 1
    trap "rm -rf '${tmp}'" EXIT

    echo "[..] Downloading ${repo} (${branch}) ..."
    if command -v wget >/dev/null 2>&1; then
        wget -q -O "$tmp/src.tar.gz" "$url" || { echo "[X] Download failed: $url" >&2; return 1; }
    elif command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$tmp/src.tar.gz" "$url" || { echo "[X] Download failed: $url" >&2; return 1; }
    else
        echo "[X] wget or curl is required." >&2; return 1
    fi
    tar -xzf "$tmp/src.tar.gz" -C "$tmp" || { echo "[X] The download is damaged." >&2; return 1; }
    src=("$tmp"/*/aestun.sh)
    [[ -f "${src[0]}" ]] || { echo "[X] aestun.sh not found in the download." >&2; return 1; }
    src="$(dirname "${src[0]}")"
    ( cd "$src" && sha256sum -c SHA256SUMS >/dev/null ) || { echo "[X] Checksum mismatch." >&2; return 1; }

    bash "$src/aestun.sh" shortcuts
    rm -rf "$tmp"; trap - EXIT
    [[ "${1-}" != shortcuts ]] || return 0

    # "wget ... | bash" leaves the script on stdin; the menu needs the keyboard.
    if [[ ! -t 0 ]] && { : </dev/tty; } 2>/dev/null; then exec </dev/tty; fi
    exec /usr/local/sbin/aestun "$@"
}

main "$@"
