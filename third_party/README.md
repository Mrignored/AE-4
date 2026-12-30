# Vendored AmneziaWG (GPL-2.0)

`amneziawg.tar.xz` holds the unmodified `src/` trees, with their `COPYING`, of:

| Part | Upstream | Commit |
|---|---|---|
| kernel module | https://github.com/amnezia-vpn/amneziawg-linux-kernel-module (v3.1.20261113-02) | 63ed35de3d3f135b17e8eae0b84949e7700303be |
| `wg` tool | https://github.com/amnezia-vpn/amneziawg-tools (v3.1.20260812) | ee0f0a9aa34ff0a0da4b3433b9512781cfe02843 |

`kernel.sh` builds both on the server. It is vendored so that both ends run the same
protocol version and no third download is needed at install time.
