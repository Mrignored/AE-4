# aestun — an anti-DPI tunnel between two servers

`Linux` · `AES-256-GCM / ChaCha20-Poly1305` · `QUIC / TLS / DTLS wire disguise` · `single static Go binary` · `built-in DPI observer` · `allocation-free packet path`

aestun joins two servers with an encrypted IP tunnel and shapes the traffic between them so
that a Deep Packet Inspection box cannot classify it. It was built for, and is measured on, an
Iran ↔ Europe link.

It is one static binary with no runtime dependencies and one shell script that installs and
manages it.

> The main guide (Persian) is **[README.md](../README.md)**. This file is the technical reference.

---

> **This release** adds forward-secret session keys, a one-command WebSocket install with a
> Chrome TLS fingerprint, and fixes several disconnect bugs. Upgrade notes (Persian):
> [CHANGES.fa.md](../CHANGES.fa.md).

## Quick install

As `root`, run this one line on each server. It downloads the project and opens the install menu:

```bash
bash <(wget -qO- https://raw.githubusercontent.com/Mrignored/AE-4/main/install.sh)
```

From then on, from any directory:

| Command | What it opens |
|---|---|
| `aestun` | the tunnel menu |
| `dokodemo` | the port-forward menu (on the Iran server) |

### Manual method

```bash
wget -O AE-4.zip https://github.com/Mrignored/AE-4/archive/refs/heads/main.zip
unzip AE-4.zip
cd AE-4-main
bash aestun.sh          # tunnel
bash dokodemo.sh        # port forward, on the Iran server
```

The first run of `aestun.sh` creates the `aestun` and `dokodemo` commands here too.

---

## Table of contents

1. [What it is](#1-what-it-is)
2. [How it works](#2-how-it-works)
3. [Installation](#3-installation)
4. [Configuration reference](#4-configuration-reference)
5. [Wire disguises (`obfs`)](#5-wire-disguises-obfs)
6. [Carriers (`transport`)](#6-carriers-transport)
7. [WebSocket / CDN carrier and reverse direction](#7-websocket--cdn-carrier-and-reverse-direction)
8. [Anti-DPI modules](#8-anti-dpi-modules)
9. [Monitoring and observability](#9-monitoring-and-observability)
10. [Performance and tuning](#10-performance-and-tuning)
11. [Management menu](#11-management-menu)
12. [Troubleshooting](#12-troubleshooting)
13. [Building and testing](#13-building-and-testing)
14. [Security model and honest limits](#14-security-model-and-honest-limits)
15. [Measurement appendix](#15-measurement-appendix)
16. [File map](#16-file-map)
17. [Multi-location — one foreign server, many Iran servers](#17-multi-location--one-foreign-server-many-iran-servers)
18. [AE-2 multi-protocol failover and multipath](#18-ae-2-multi-protocol-failover-and-multipath)
19. [Kernel tunnel (layered, AmneziaWG)](#19-kernel-tunnel-layered-amneziawg)

---

## 1. What it is

Two servers, one encrypted tunnel. Each end gets a TUN interface with a private address, and
anything routed at the peer's address crosses the tunnel. From the operating system's point of
view the two machines share a small LAN.

```
   users  ──▶  server A (Iran)  ══ encrypted carrier ══▶  server B (abroad)  ──▶  internet
                role "a"           looks like QUIC             role "b"
              10.8.0.1/24                                    10.8.0.2/24
```

The design goal is not only confidentiality — that part is easy — but that the *shape* of the
traffic gives nothing away. Three things get tunnels classified in practice, and each has an
answer here:

| What a classifier notices | What aestun does |
|---|---|
| High entropy from byte 0, which no real protocol produces | Wraps every datagram in a header a QUIC, DTLS or TLS parser accepts (§5) |
| A bimodal size distribution — full-MTU bulk plus a cluster of tiny ACKs | Pads small datagrams onto size buckets, inside the encryption (§5) |
| A perfectly periodic keepalive, which is a clean clock signature | Jitters the keepalive by ±40 % |

Three values **must be identical on both servers**: `key`, `cipher`, and `obfs`. There is no
handshake to negotiate them in — that is deliberate, because a handshake is a signature.
Everything else is per-server.

### Recommended defaults

| Question | Answer | Why |
|---|---|---|
| `transport` | `udp` | ~3× faster than TCP on the reference link and far better latency (§6) |
| `obfs` | `quic2` | Same wire format as `quic`, but its handshake cover actually survives Iranian carriers (§5.2) |
| `cipher` | `aes-gcm` if **both** CPUs have AES-NI, else `chacha20-poly1305` | Without AES-NI, AES-GCM runs in software at ~1/6 the speed (§10.1) |
| socket buffers | leave at the default | A buffer is a queue; oversizing it trades latency for throughput you may not need (§10.3) |
| anti-DPI modules | leave the defaults | All off except `udp_rotate`, which is on because it prevents an observed production failure (§8.5). Turn the rest on against a problem you have actually seen, not pre-emptively (§8) |

---

## 2. How it works

### The packet path

```
tun0 ──read──▶ seal (AEAD + padding + disguise header) ──▶ carrier socket ──▶ network
network ──▶ carrier socket ──▶ open (unmask, decrypt, replay-check) ──write──▶ tun0
```

Both directions are written so the steady state **allocates nothing**. Each goroutine owns a
`sealer` or `opener` holding its scratch buffers and a buffered CSPRNG; the AEAD for the
current key epoch is reached through a lock-free atomic; randomness is drawn a page at a time
instead of one `getrandom` syscall per packet. On a link doing thousands of packets a second
those three things cost more than the cipher itself.

### Wire format

Without a disguise (`obfs: none`) the datagram is a bare random nonce and ciphertext:

```
[ 12-byte random nonce ][ ciphertext ][ 16-byte AEAD tag ]

plaintext sealed inside:
[ 8-byte sequence ][ 2-byte pad length ][ inner IP packet ][ random padding ]
```

With a disguise the 13-byte header *is* the nonce rather than being prepended to one, so the
whole disguise costs a single byte over the bare format:

| Mode | Header (13 bytes) | Nonce built from |
|---|---|---|
| `quic` / `quic2` | `[flags][8-byte connection ID][4-byte packet number]` | connection ID ‖ packet number |
| `dtls` | `[0x17][0xfefd][2-byte epoch][6-byte sequence][2-byte length]` | 4-byte derived salt ‖ epoch ‖ sequence |

The sequence number (for anti-replay) and the padding live *inside* the encryption, so neither
appears on the wire and size correlation is broken. There is no handshake and no key exchange:
keys come from a pre-shared secret.

### Keys

HKDF-SHA256 splits the pre-shared key into a separate key per direction, so the two directions
can never reuse a nonce against each other. With `rekey_interval` set, both ends additionally
derive an epoch key from the wall clock — no exchange, no handshake, and a receiver tries the
current, previous and next epoch so clock skew of up to one interval is tolerated.

### Session keys (forward secrecy)

On top of the pre-shared key the two ends run an authenticated key exchange inside the tunnel:
X25519 combined with ML-KEM-768 (X25519 alone when the MTU is below 1260), repeated about every
10 minutes and after any restart, without interrupting traffic. Once it completes, data is sealed
under keys that are never written anywhere, so a PSK leaked later does not open recorded
sessions, and packets recorded before a restart are not accepted after it. Data sent in the short
window before the first exchange completes is protected by the PSK only. A peer running an older
build is detected by its silence and the tunnel stays on the PSK. Settings:

```json
"session": { "enabled": true, "rekey_sec": 600, "post_quantum": true }
```

### Anti-replay

A 4096-entry sliding window over the inner sequence number. The sequence starts from the
current time in microseconds rather than zero, so a restart cannot collide with the window the
peer still holds.

---

## 3. Installation

Copy the directory to **each** server and make the script executable (`chmod +x aestun.sh`).
Then it is two commands, one per server:

```bash
# server 1 — creates the tunnel (answer: which side this is, and the OTHER server's IP)
sudo ./aestun.sh install --role iran --peer <foreign-server-ip>
#   ...prints a join token:  sudo ./aestun.sh install --token 'aestun1:...'

# server 2 — paste the token; it takes the opposite role and every setting that has to match
sudo ./aestun.sh install --token 'aestun1:...'
```

Everything that must be identical on both ends — key, cipher, transport, obfs, SNI, port — is
generated once by server 1 and carried in the token, so it cannot be typed differently twice.
The defaults are the measured ones: `udp` + `quic2` + SNI `www.cloudflare.com`, cipher chosen
from the CPU, BBR network tuning, and (on the foreign end) automatic NAT for the tunnel clients.
Run `./aestun.sh install` with no flags for the same thing as a two-question prompt, and
`./aestun.sh install --help` for every flag (`--transport`, `--obfs`, `--sni`, `--port`,
`--cipher`, `--key`, `--mtu`, `--no-optimize`, `-y`). Without a terminal it never prompts.

Afterwards `./aestun.sh status` shows service, wire, whether the far end answers and the
traffic counters, and `./aestun.sh token` prints the join token again. The previous
fully-interactive wizard (every option) is `./aestun.sh install --advanced`, or menu `1` → `2`.

This bundle includes static Linux binaries for AMD64 and ARM64 plus `SHA256SUMS`. The installer
prefers building from this source tree when a compatible Go toolchain is available; if that
fails, it can fall back to the matching bundled binary and verify its checksum. The source
requires Go 1.25 or newer (`go.mod`). See `BUILD_INFO.fa.md` for the exact build provenance and
important validation limitations of the included compatibility binaries. For a fresh build,
run `./aestun.sh build amd64` or `./aestun.sh build arm64` on a machine with the required Go
version and dependencies.

Verify with `sudo ./aestun.sh` → *4) Connectivity test*.

Where nothing addressed to the foreign server gets through at all, or where the inside server
must never be the one that opens a flow, see §7 (WebSocket through a CDN, and `reverse`).

---

## 4. Configuration reference

`/etc/aestun/config.json`, mode `0600`. Every field is optional except `role` and `key`.

### Core

| Field | Default | Meaning |
|---|---|---|
| `role` | — | `a` or `b`; **must differ** on the two servers |
| `key` | — | base64 of 32 bytes; **identical** on both (`aestun keygen`) |
| `cipher` | `aes-gcm` | `aes-gcm` or `chacha20-poly1305`; **identical** on both (§10.1) |
| `transport` | `udp` | `udp`, `tcp`, `icmp` (§6) or `ws` (§7) |
| `reverse` | `false` | the outside server (role b) dials and the inside one only answers; `udp`/`ws`, no hopping; **identical** on both (§7.2) |
| `ws` | — | WebSocket carrier block: `url`, `connect`, `insecure`, `path`, `host`, `sni`, `cert`, `cert_key`, `user_agent`, `rotate_sec`, `idle_sec` (§7.1) |
| `obfs` | `none` | `none`, `quic`, `quic2` or `dtls`; **identical** on both (§5) |
| `listen` | `0.0.0.0:51820` | local carrier address |
| `peer` | — | the other server's `host:port`; learned from traffic if empty |
| `sni` | `www.cloudflare.com` | server name inside the synthetic handshake (the installer defaults to `www.cloudflare.com`) |
| `shape` | `true` | quantise datagram sizes onto buckets (only with a disguise) |
| `tcp_cc` | `bbr` | congestion control on TCP carrier sockets; `"default"` = kernel's (§6.2) |
| `spoof` | off | `{enabled, auto_snat, source_ips, fake_ips, out_iface}` — auto-NAT and source-IP rotation (§8.7) |

### Interface

| Field | Default | Meaning |
|---|---|---|
| `tun_name` | `tun0` | interface name |
| `local_ip` | — | this server's tunnel address as CIDR, e.g. `10.8.0.1/24` |
| `peer_ip` | — | the peer's tunnel address (used by the ping test) |
| `mtu` | `1300` | clamped to 576…65279; keep it identical on both servers |
| `txqueuelen` | `1000` | negative leaves the kernel default alone |
| `manage_ip` | `true` | let the daemon run the `ip` commands itself |

### Crypto and framing

| Field | Default | Meaning |
|---|---|---|
| `pad_max` | `64` | max random padding bytes per packet; explicit `0` disables |
| `rekey_interval` | `0` | key-rotation seconds; `0` = static key |
| `keepalive` | `25` | keepalive seconds, jittered ±40 %; explicit `0` disables |

### Performance

| Field | Default | Meaning |
|---|---|---|
| `rcvbuf` | `2097152` | carrier receive buffer. A queue — see §10.3 before raising it |
| `sndbuf` | `2097152` | carrier send buffer. Oversizing this is pure bufferbloat |
| `offload` | `true` | kernel UDP segmentation (GSO) and coalescing (GRO) |
| `rate_mbps` | `0` | shape the carrier to this rate; `0` = unlimited (§10.4) |
| `rate_jitter_pct` | `0` | let the shaped rate vary randomly within ±this percentage; `0` = fixed rate (§10.4) |
| `gc_percent` | `100` | Go GC target; the packet path allocates nothing, so raising it only inflates RSS |
| `mem_limit` | `67108864` | soft heap ceiling in bytes |
| `max_procs` | `0` | `GOMAXPROCS` override; `0` leaves it to the runtime |
| `pprof_addr` | — | e.g. `127.0.0.1:6060`; only in a binary built with `-tags pprof` |
| `stats_path` | `/run/aestun/stats.json` | JSON stats for the dashboard; empty disables |

### `dpi_log` — the DPI observer (§9)

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `true` | master switch |
| `path` | `/var/log/aestun/dpi.jsonl` | JSONL output |
| `max_size_mb` / `keep` | `16` / `2` | rotation size and generations |
| `max_per_min` | `240` | event rate limit, so a probe flood cannot fill the disk |
| `flush_sec` | `60` | how often per-source aggregates are emitted |
| `health_sec` | `300` | flow-health heartbeat; negative disables |
| `probe` / `probe_sec` | `true` / `20` | in-tunnel round-trip probes |
| `silence_sec` | `60` | silence before a blackhole is declared |
| `max_sources` | `2048` | per-source table cap |
| `sample_bytes` | `16` | header bytes recorded from a stranger |
| `stdout` | `true` | also write non-routine events to the journal |

Every numeric field here is clamped to a sane value on load. A negative one used to be fatal:
`flush_sec` and `probe_sec` become `time.NewTicker` arguments, which panics on a non-positive
duration, and `sample_bytes` becomes a slice bound on the receive path — reachable from an
unauthenticated packet.

### Anti-DPI module blocks (§8)

`desync`, `junk`, `hop`, `split`, `tcp_rotate` — all `{"enabled": false}` by default.
`udp_rotate` is the exception: `{"enabled": true, "interval_sec": 900}`, because it prevents a
failure that was observed in production rather than one that might occur (§8.5).

`fec` — forward error correction on the udp / hop / icmp carriers (§8.9):
`{"mode": "auto", "data": 20, "parity": 4, "flush_ms": 6, "target_loss": 0.0001}`. `auto` adds
parity only while the peer reports loss, so it costs nothing on a clean path and nothing against
an older peer. Unlike the wire settings it does **not** have to match on both servers.

### `icmp` — the ICMP carrier (§6.3)

Read this block in two halves. `readers`, `batch` and `kernel_filter` are local performance
choices that change nothing on the wire, so the two ends may differ. `id`, `id_pool`,
`id_rotate_sec` and `mimic_ping` change what the packets look like and are **not negotiated** —
they must be identical on both servers or every packet fails to authenticate.

| Field | Default | Meaning |
|---|---|---|
| `readers` | `0` | receive goroutines; `0` = one per core, capped at 8 |
| `batch` | `32` | messages per `sendmmsg`/`recvmmsg`; `1` disables batching |
| `kernel_filter` | `true` | attach the BPF filter to the raw socket |
| `suppress_replies` | `true` | install the echo-reply drop rule |
| `id` | `0` | fixed echo identifier; `0` derives it from the key |
| `id_pool` | `1` | identifiers to rotate through, max 8 |
| `id_rotate_sec` | `60` | seconds per identifier epoch |
| `mimic_ping` | `false` | prepend the 16-byte timeval `ping(8)` sends |

---

## 5. Wire disguises (`obfs`)

The payload is already AEAD ciphertext, so there is nothing to gain against *content*
inspection — uniform random is the optimum and no new framing improves on it. What is still
visible is the datagram's shape, and that is what these modes address.

| Mode | Carrier | What it looks like |
|---|---|---|
| `none` | any | high-entropy datagrams with no structure |
| `quic` | UDP | QUIC v1 short-header packets, opened by a real QUIC v1 Initial |
| `quic2` | UDP | identical wire format for data; the handshake cover claims **QUIC v2** |
| `dtls` | UDP | DTLS 1.2 application-data records, opened by a plaintext ClientHello |
| `quic` | TCP | **TLS** — records plus a synthetic ClientHello/ServerHello (§6.2) |

### 5.1 What the QUIC disguise actually does

* A QUIC v1 short header: form bit clear, fixed bit set, a stable 8-byte connection ID and a
  4-byte packet number.
* **Header protection exactly as RFC 9001 defines it** — a sample of the ciphertext encrypted
  under a derived key, masking the packet number and the low bits of the first byte. Without
  it, an exposed monotonic counter would be a louder fingerprint than the random payload.
* A **spin bit** that flips about once per round trip, because a bit that never moves — or one
  that flips every packet — is itself distinguishable from a real connection.
* A **synthetic handshake** at flow start: a genuine, correctly protected Initial packet
  carrying a structurally valid TLS ClientHello with an SNI and an h3 ALPN. It is encrypted
  with the standard Initial keys, which are derived from the public connection ID, so any
  observer can decrypt it — that is the point. A DPI that looks inside finds an ordinary
  ClientHello for an ordinary host. The far end answers, and adopts the connection ID the peer
  advertised, so the 1-RTT packets belong to the handshake rather than looking unrelated to it.
* **Size shaping** onto buckets of 128/256/512/768/1024/1280 bytes. Small datagrams are padded
  up so the tiny-packet cluster stops forming its own mode in the size histogram; large ones
  are left alone, which is where nearly all the bytes are.

### 5.2 Why `quic2` rather than `quic`

Measurement on two independent Iranian carriers (AS25184 Afranet, AS34918 Pishgaman) found
QUIC **v1 long-header** packets dropped outright in both directions — the same national rule on
both networks. Worse, one dropped v1 Initial blackholed the whole 5-tuple, so the short-header
traffic that followed died with it.

200 cover packets of each kind, sent and counted on arrival:

| Cover | Delivered |
|---|---|
| QUIC v1 Initial (`obfs: quic`) | **0 / 200** |
| QUIC v2 Initial (`obfs: quic2`) | 200 / 200 |
| DTLS ClientHello (`obfs: dtls`) | 200 / 200 |
| random datagrams (control) | 200 / 200 |

`quic` and `quic2` carry data identically, so this costs nothing. On `obfs: quic` over such a
link **the tunnel works and its disguise does not** — which is the worst of both worlds,
because you believe you are hidden.

### 5.3 `dtls` — a disguise that is not QUIC at all

A censor that already maintains a QUIC version blocklist can extend it. `quic2` sidesteps
today's list; a disguise that is not QUIC is what survives the list growing. DTLS is the
natural second choice and the same measurement backs it: DTLS-shaped datagrams sustained the
full offered rate on both carriers. It is also what a censor can least afford to block
wholesale — every WebRTC call, and OpenVPN in its UDP mode, is DTLS.

Unlike QUIC there is no header protection to imitate: a real DTLS record header is plaintext,
so masking it would be the one thing that makes the record fail to parse.

---

## 6. Carriers (`transport`)

### 6.1 `udp` — the default

One socket, kernel segmentation offload on both sides. Consecutive equally sized datagrams are
concatenated and handed to the kernel in a single `sendmsg` carrying a `UDP_SEGMENT` control
message, so one syscall and one pass down the output path cover up to 64 datagrams. Inbound,
`UDP_GRO` lets one `recvmsg` return several. None of this changes a byte on the wire —
segmentation happens below IP.

A device that cannot checksum the segments makes the kernel answer a segmented send with `EIO`
even though the socket accepted `UDP_SEGMENT` (measured on a `virtio_net` guest with
`tx-checksumming: off`: every batched send failed, so only single datagrams — keepalives —
ever left). The carrier then turns segmentation off by itself, resends that batch one datagram
at a time, and logs it once (`kernel offload: segmented UDP sends rejected …`).

The TUN pump does one blocking read and then drains whatever else is already queued with
non-blocking reads. Under load that fills a batch; when the link is quiet the drain returns
immediately and a single packet goes out on its own, so batching never adds latency.

### 6.2 `tcp` — only where UDP is blocked

The carrier multiplexes **every** inner connection, so one lost carrier segment
head-of-line-blocks all of them at once, and the inner TCP retransmits on top of the outer one.
Measured on a real link: 4.7 % carrier retransmission, a permanently backed-up send queue, and
every user stalling in lockstep.

If you must use it, set `obfs: quic` on both ends. Over TCP that selects the **TLS** disguise,
not QUIC: each datagram becomes a TLS application-data record and the connection opens with a
synthetic ClientHello/ServerHello flight. TLS application data is encrypted, so a high-entropy
payload is exactly what an inspector expects there.

Role `a` dials and role `b` listens. `tcp_rotate` (§8.5) periodically moves the connection to a
fresh 5-tuple, make-before-break, to dodge volumetric throttling.

**Congestion control (`tcp_cc`, default `bbr`).** The carrier socket's loss-based default
(`cubic`) is what makes TCP-over-TCP collapse on a long lossy path, so the daemon sets `bbr` on
every carrier socket itself — per socket, no sysctl needed, silently skipped if the kernel lacks
it. Measured on a 125 ms Iran↔EU path in the same run, `tcp_cc: "default"` gave 2.0 / 0.8 Mbit/s
(up / down) against 18–33 / 19–33 Mbit/s with the default. `"default"` leaves the kernel's choice.

### 6.3 `icmp` — when UDP is not blocked but is broken

This exists because of a measurement. On the reference link the path does something a policer
does not:

| protocol | offered | delivered | loss | outages |
|---|---|---|---|---|
| TCP (any port) | — | 0.07–1.3 Mbit/s | — | 500+ retransmits / 15 s |
| UDP (any port) | 0.5 Mbit/s | 0.30 Mbit/s | 40.8 % | ~94 ms every ~345 ms |
| UDP (any port) | 40 Mbit/s | 23.2 Mbit/s | 42.5 % | ~94 ms every ~345 ms |
| **ICMP echo** | 30 Mbit/s | **30.4 Mbit/s** | **0.4 %** | none |

The UDP loss is flat across two orders of magnitude of offered rate, so it is not congestion and
not a policer — there is no threshold to stay under. It arrives as blackouts: the path swallows
everything for ~94 ms, then passes everything for ~250 ms. Sampled across four flows on four
different port pairs, those dead windows coincide with Jaccard 0.96–0.97, so the blackout
belongs to the path, not the flow. Port hopping and 5-tuple rotation all move traffic from one
blocked window into the same blocked window. ICMP crosses the same path at the same moment with
no blackout at all.

Three details make it work rather than merely look like it should:

* **Echo requests both ways, never replies.** An unsolicited echo reply is dropped somewhere on
  this path (measured: 100 % of 37500) because a stateful middlebox has no request to match it
  to. A request is not a response to anything.
* **The peer's kernel must be stopped from answering.** Otherwise every data packet draws an
  echo reply carrying a copy of the payload back the way it came. `suppress_replies` installs
  one firewall rule matched on the ICMP identifier, so only this tunnel's pings go unanswered
  and ordinary `ping` to the peer keeps working.
* **A raw socket is not a UDP socket.** It has no GSO/GRO and sees every ICMP message the host
  receives. A classic BPF filter attached to the socket makes the kernel queue only this
  tunnel's echo requests; `sendmmsg`/`recvmmsg` amortise the syscall; and several receive
  goroutines cut the time between reads. A single unbatched reader at 400 Mbit/s lost 22829
  packets to receive-buffer overflow while the network delivered 99.5 % of them.

`obfs` must be `none` on this carrier: no real ping carries a QUIC header, so it would be the
one anomalous thing about an otherwise ordinary packet. Port hopping does not apply either.

**`mimic_ping` must match on both ends.** It prepends a `ping(8)`-style timeval to the
plaintext, so if one end mimics and the other does not, every packet crosses the network intact
and *then* fails AEAD: the carrier logs "tunnel up" and passes zero traffic. Set the whole
`icmp` block identically on both servers.

---

## 7. WebSocket / CDN carrier and reverse direction

Two answers to two different problems, which can be combined.

* **`transport: "ws"`** is for a path where *nothing addressed to the foreign server gets
  through*. Measured on the reference path on 2026-10-05: every flow the inside server opened
  toward the foreign server — UDP, ICMP or TCP, on any port — was cut after its first ~6 packets
  or 8688 bytes. No disguise changes the destination address. A CDN does.
* **`reverse: true`** is for a censor that treats the two directions differently: a flow opened
  from inside toward a foreign address is the kind that gets flagged, while a foreign host
  reaching a server inside looks like a visitor reaching a domestic service. Under `reverse` the
  outside server opens every flow and the inside server only ever answers.

### 7.1 `ws` — the tunnel as WebSocket messages

```
inside server (dialler) ──TLS, SNI = your domain──▶ CDN edge ──HTTP or HTTPS, same port──▶ foreign server (origin)
```

What crosses the censored link is an ordinary TLS connection to a CDN address carrying an
HTTP/1.1 upgrade to WebSocket, then binary messages — one sealed tunnel datagram per message,
unchanged. The tunnel's own AEAD still protects every byte end to end; TLS is cover and
transport, not the security boundary, so the edge that terminates it learns nothing it can use.
Cloudflare proxies WebSocket on every plan.

**Admission.** The request path is derived from the key (or set with `ws.path`), but the path is
not what admits a connection. The listener answers the upgrade, then waits for the first message;
only if that message opens under the tunnel key, fresh and not a replay, does the connection
replace the carrier's current one. Anything else gets **nginx's own 404 page**, byte for byte
apart from the date, and goes to the DPI observer (`probe.http` for a request on another path,
`probe.websocket` for an upgrade on the right path that does not authenticate). The listener
speaks TLS and plain HTTP on the same port, told apart by the first byte, so it works behind every
Cloudflare SSL mode: Flexible (plain HTTP to the origin), Full (any certificate — a self-signed
one is made, kept in /var/lib/aestun and renewed) and Full (strict) (`ws.cert` / `ws.cert_key`, e.g. a Cloudflare
Origin CA certificate).

**The dialler** sends its announcement — an empty keepalive — on a new connection *before*
installing it, so the message admission opens is always that one and never a data packet (which
admission enters in the replay window and would otherwise be lost as a replay). Then:

| Field | Default | Meaning |
|---|---|---|
| `ws.url` | — (dialler: required) | `wss://domain:port[/path]` or `ws://…`. Cloudflare TLS ports: 443 2053 2083 2087 2096 8443; plain: 80 8080 8880 2052 2082 2086 2095 |
| `ws.connect` | — | comma list of edge addresses to dial instead of the URL's host, tried in turn from the last one that worked (one Cloudflare range can pass where another does not) |
| `ws.insecure` | `false` | skip certificate checks — only for dialling a self-signed origin directly, without a CDN |
| `ws.sni` / `ws.host` | URL host | TLS server name / HTTP `Host` header overrides |
| `ws.path` | derived from the key | request path; a path in `ws.url` wins |
| `ws.user_agent` | a current desktop Chrome | the upgrade copies a browser's header set and order |
| `ws.rotate_sec` | `0` | replace the connection every ~N s, make-before-break |
| `ws.idle_sec` | 3 × keepalive + 15 (90 s) | replace a connection that brings nothing authenticated for this long (a CDN can keep its leg open after the origin leg died); `<0` = off |
| `ws.cert` / `ws.cert_key` | self-signed | listener certificate |

FEC does not apply (a stream never loses a datagram). `obfs` must be `none` — the WebSocket/TLS
framing *is* the disguise — and port hopping does not apply. `tcp_cc` (BBR) is set on the
carrier sockets as on the TCP carrier, plus `TCP_USER_TIMEOUT` of 30 s so a connection silently
swallowed mid-flow is dropped and redialled instead of hanging for the kernel's ~15 minutes.

**Setting it up through Cloudflare:** a proxied (orange-cloud) DNS record for your domain
pointing at the foreign server; WebSockets enabled for the zone (Network → WebSockets); the
origin listening on one of the ports above. Then:

```bash
# foreign server (listener; role b)
sudo ./aestun.sh ws listen 8443                       # optional: CERT KEY
# inside server (dialler; role a)
sudo ./aestun.sh ws dial wss://tunnel.example.com:8443
sudo ./aestun.sh ws-check                             # every step: tcp, tls (cert, alpn), upgrade
sudo ./aestun.sh ws off                               # back to the carrier this server had before
```

or menu `w`. `ws-check` dials exactly as the carrier would and then closes without sending
anything, so it never displaces a running tunnel; when the upgrade is refused it names the
failing leg from the status code (404 = path/key mismatch, 521/522 = the CDN cannot reach the
origin, 525/526 = origin TLS, 301/302 = plain HTTP on a TLS-only port…). On the listener it
checks the local listener over loopback. zapret's NFQUEUE rules follow the carrier: switching
re-arms them on the new port (measured: they moved to 8443), so its TCP strategy (§8.8) applies to
the TLS connection to the edge.

**Honest limits.** The TLS ClientHello is Chrome's (`"fingerprint": "go"` selects the standard
library's). The CDN sees the WebSocket, its timing and volume,
though not the content. It is a stream carrier with the TCP carrier's costs: one lost segment
stalls every inner connection until it is retransmitted — use it where UDP does not get through,
not instead of UDP where it does.

**Quick install.** `sudo ./aestun.sh install --role iran --peer <ip> --transport ws` sets up both
the config and the join token. Add `--url wss://name:8443` to go through a CDN and
`--connect IP:PORT` to choose the edge address. With a bare IP the listener's certificate is
self-signed and not verified; the tunnel's own encryption still authenticates both ends.

### 7.2 `reverse` — the outside server dials

Roles keep everything they meant before — key directions, tunnel addresses, the scripts — so the
inside server is still role a and 10.8.0.1. Only who speaks first changes:

* **role b (outside) dials.** It sends the client hello of the handshake cover, announces itself
  with 2-4 sealed keepalives straight behind it (count and spacing randomised), keeps the flow
  alive, and is the end `udp_rotate` moves (and the end `spoof.source_ips` applies to).
* **role a (inside) listens and is passive.** It sends nothing — no keepalive, no probe, no FEC
  report, no handshake reply, no tunnel traffic — to any address that has not first sent it an
  authenticated packet. Its `peer` is never dialled; the peer is learned from the first
  authenticated packet, by the same roaming that follows a moving source port.

The one new mechanism is the **hello gate**. A client Initial that is never answered is exactly
the "unknown QUIC connection" a stateful classifier keys on, so the listener must answer the
cover — but it arrives before the dialler has authenticated, from an address as anonymous as a
prober's. The listener therefore holds the hello (one slot, 40 s) and answers it only when an
authenticated packet arrives from that exact address, which the announcement guarantees within a
round trip. It takes the connection ID from the hello only then, so a prober cannot choose the ID
the tunnel's traffic carries. A hello nobody vouches for is filed with the DPI observer as the
probe it was. On `ws` no gate is needed: the listener admits a connection only on its first
authenticated message, so it is passive by construction.

`reverse` works on `udp` and `ws`, never with port hopping (both ends move on a shared schedule,
so neither is a fixed point to dial). TCP and ICMP refuse it at start-up. Like key, cipher and
obfs it is not negotiated: set it on **both** servers.

```bash
sudo ./aestun.sh reverse on                           # inside server (role a): now the listener
sudo ./aestun.sh reverse on <INSIDE_PUBLIC_IP>:51820  # outside server (role b): dials the inside one
sudo ./aestun.sh reverse off                          # on both, to go back
```

The inside server's carrier port must be open **inbound** (the script opens it in UFW; a cloud
security group is yours to open).

### 7.3 Measured on the reference pair

Iran (role a) ↔ EU (role b), 2026-11-10, iperf3 15 s with inner BBR, `up` = Iran → EU.

| Carrier | up | down | ping RTT | auth_fail / replay |
|---|---|---|---|---|
| `ws` plain HTTP, direct to origin | 401 Mbit/s | 252 Mbit/s | 111 ms | 0 / 0 |
| `ws` TLS (self-signed, `insecure`), zapret multisplit on | 419 Mbit/s | 233 Mbit/s | 76 ms | 0 / 0 |
| `ws` TLS, `rotate_sec: 20` | — | — | 0 % ping loss over 60 s and 2 replacements | 0 / 0 |
| `udp` + `quic2`, `reverse` | 619 Mbit/s | 379 Mbit/s | 82 ms | 0 / 0 |
| `ws` TLS with `reverse` (Iran listens, EU dials) | 348 Mbit/s | 220 Mbit/s | 85 ms | 0 / 0 |
| `udp` + `quic2`, `reverse`, `udp_rotate` every 60 s on the dialler | — | — | Iran followed the new source port; 1 of 300 pings lost across the move | 0 / 0 |

Checked on the wire with `tcpdump` on the inside server under `reverse`: it emitted **zero**
packets on the carrier port before the outside server started; the first packet of the flow was
the outside server's 1206-byte Initial, then its announcement, and only then the inside server's
answer. Three QUIC v2 Initials and three junk datagrams sent to it from other source ports got
**nothing** back (0 packets to those ports); the gate filed the Initial as `probe.quic_initial`
once its 40 s hold ran out, and the junk as `scan.unauth`. A stranger's `GET /` and an upgrade on a wrong path both got nginx's 404; a
`ws-check` from either end left the running tunnel untouched (0 % ping loss).

**A second Iran pair (2026-11-10), where `reverse` is the difference between up and down.** Raw
traffic first, no tunnel: any UDP flow the inside server opened toward the foreign one was cut
after its first ~27–32 packets (at any size, rate or port), TCP it dialled after ~37 KB — while
the same inside→outside traffic sent as a *reply* to a datagram from the foreign server passed
200/200, and ICMP passed both ways. Every carrier then brought up one by one, each on a fresh
port pair (iperf3 10 s, inner BBR, Mbit/s):

| Carrier | result | up | down |
|---|---|---|---|
| `udp` + `dtls`, `reverse` | up | 197 | 370 |
| `udp` + `quic2`, `reverse` | up | 177 | 367 |
| `ws` TLS, `reverse` | up | 164 | 337 |
| `icmp` | up | 267 | 353 |
| `udp` (quic2 / dtls / none), `tcp` (tls / none), `ws`, `wss` — inside server dials | the first pings pass, then the flow is cut | — | — |
| `udp` + `quic` (v1) | never up | — | — |

A port pair an inside-opened flow had been cut on stayed blocked afterwards even under
`reverse`; a fresh pair worked at once. With the cut simulated on the live `reverse` tunnel
(the Iran side's packets on the current tuple dropped), the dialler's stall rotation (§8.5)
moved to a fresh source port after 45 s and the tunnel was back after 48.8 s, untouched by hand.

---

## 8. Anti-DPI modules

All off by default. Each raises the cost of classification; none is a proof of anything. Turn
them on against an observed problem.

### 8.1 `desync` — native fake injector

The `nfqws` idea, in-process. zapret is built for the hard case — the far end is a website you
do not control, so every fake must be crafted so the real server ignores it — and that
constraint forces it through NFQUEUE, a userspace round trip per carrier packet, and an
iptables rule kept in sync with the listen port.

aestun owns *both* ends. It already knows the carrier 5-tuple because it opened it, it already
learned the peer's hop count from the TTL of the peer's own packets, and the peer's receive path
already discards stray long-header datagrams safely. So the injector needs none of that
machinery: one raw socket, and at flow start a handful of genuine-looking QUIC Initials sharing
the carrier's exact 5-tuple, at a TTL tuned to die a hop or two before the peer.

| Field | Default | Meaning |
|---|---|---|
| `repeats` | `4` | fakes per burst |
| `autottl` / `delta` | `true` / `-1` | derive TTL from the learned hop count, dying one hop early |
| `min_ttl` / `max_ttl` | `3` / `20` | clamp |
| `ttl` | `0` | fixed TTL when `autottl` is off |
| `badsum` | `false` | corrupt the fake's checksum so the peer's kernel drops it |
| `every_sec` | `0` | periodic re-burst; `0` = only at flow start |

IPv4 only, needs `CAP_NET_RAW`. On the ICMP carrier there is no UDP 5-tuple to ride, so the
equivalent injector sends **decoy pings** instead — the exact 56-byte `iputils` payload, wearing
the carrier's own identifier, so a stateful classifier sees an ordinary ping session that later
grows rather than one born at hundreds of megabits.

### 8.2 `junk` — flow-start cover traffic

A tunnel that opens with the same number of packets, at the same sizes, in the same rhythm,
every time has a start-of-flow fingerprint even when every byte is encrypted. This sends a burst
of `count` packets with a random gap between each.

The packets are **real sealed keepalives**, not random bytes. Literal junk would fail
authentication at the peer and be filed by the observer as a scan — turning our own cover
traffic into noise in our own DPI log. These authenticate cleanly, decrypt to an empty payload
the receive loop already discards, and with a disguise on they even parse as QUIC.

### 8.3 `hop` — keyed synchronised port hopping

The reference deployment hit a block on the precise source/destination port *pair*, while the
same random UDP from any other port went through untouched. Both ends derive the same port from
the pre-shared key and the wall clock — the mechanism the tunnel already uses for epoch keys —
and step through an agreed set on a timer.

Every port in the set is bound for the whole life of the process on both ends, so a packet that
arrives a little early or late still lands on a bound socket. There is no rebind, so no handover
gap and no race. Peers are matched by IP alone while hopping, so the rotation does not trip the
roam detector.

**Cost, stated plainly:** one socket per port and one datagram per syscall — this mode forgoes
send-side segmentation offload, and measured **−38 %** throughput. It is insurance against
blocking, not a throughput feature.

### 8.4 `split` — IP-fragment the fakes

zapret's most effective trick against websites is cutting a plaintext ClientHello across
segments so the DPI cannot reassemble the SNI. That works because the DPI can see the plaintext
it wants. Here it cannot: the carrier payload is uniform random from the first byte. Splitting
*real* traffic would mean inventing a reassembly protocol and adding head-of-line risk to
scramble bytes a DPI already cannot read.

So this module deliberately does not touch real traffic. It fragments only the disposable
desync fakes, which are throwaway by construction. A DPI that does not reassemble sees a
truncated first fragment of the cover handshake; one that does sees the same legitimate Initial
as before. Either way the real flow is untouched.

### 8.5 `udp_rotate` — keep the 5-tuple moving (on by default)

**This one is on by default**, because the failure it prevents is one that actually happened
on the reference pair rather than one that might.

The quic carrier ran on a fixed pair of ports and carried ~33 GB over it. That exact 5-tuple
then stopped passing **in both directions, permanently** — while the *same destination port
from any other source port* kept working, and the other three carriers were untouched.
Measured in a single window with `tcpdump` running on both servers:

| flow | delivered |
|---|---|
| `A:1376 → B:1376` (the carrier's own pair) | **0 packets** |
| `A:40606 → B:1376` | 18 packets |
| `B:48584 → A:1376` | 15 packets |

The block keys on the tuple and is triggered by what that tuple accumulates. The port is fine;
the *pair* is burned. The carrier went silent at the same instant on both ends and stayed dead
for over an hour, with `auth_fail` at zero the whole time — nothing was wrong with the tunnel.

`udp_rotate` binds a fresh source port on a jittered timer and switches onto it,
make-before-break, so no tuple lives long enough to be worth blocking. It works because of a
property the protocol already had: the peer learns our address from any authenticated packet
(roaming). So:

* **nothing is negotiated** — a peer on an older build follows automatically;
* **the destination port never moves** — no firewall on either end has to be touched;
* **only the dialling end rotates** — role `a`, or role `b` under `reverse` (§7.2). The other
  end is the fixed point both are addressed at, and two ends moving at once could lose each
  other. Same rule as `tcp_rotate`, where only the dialer rotates.
* **a silent tuple is replaced at once**, not at the next timer: when nothing authenticated has
  arrived for the peer's longest keepalive gap plus 10 s (45 s with the default 25 s keepalive),
  the dialler moves to a fresh source port immediately, backing off ×2 per attempt up to 5 min
  while the path stays dead. Measured on a second Iran pair: a UDP flow the inside server opened
  was cut after ~30 packets and its port pair then stayed blocked even for flows the outside
  server opened, while a fresh pair worked at once — so waiting out a 900 s timer meant up to
  15 minutes of dead tunnel.

Unlike `hop` it keeps one socket at a time, so segmentation offload is preserved and there is
no throughput cost — `hop` measured −38 % for the same idea because it binds a whole port set
and sends one datagram per syscall. The retired socket stays open and keeps being read for 40 s: closing
it at once would make the kernel answer in-flight datagrams with ICMP port-unreachable, which
is a loud signal on a link where the point is to emit none.

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `true` | set `false` if a stateful middlebox on your path pins the source port |
| `interval_sec` | `900` | seconds between rotations, jittered ±40 %; floored at 60 |

A rotation loses nothing: what the peer sends to the old port during the round trip before it
follows is still received. The new socket sends a keepalive immediately so the peer roams within that RTT.
It is skipped under `hop`, which already moves the tuple, and does not apply to `tcp` or `icmp`.

If a tuple gets blocked anyway despite rotation, `hop` (§8.3) is the stronger answer — it moves
both ends' ports on a keyed schedule, at the cost of offload.

### 8.6 `tcp_rotate` — dodge volumetric throttling

The field test found a TCP+TLS carrier, however perfectly it parsed as HTTPS, throttled to a
blackhole within ~30 s: a single long-lived, high-rate TLS connection is anomalous on rate and
lifetime alone, and no disguise changes its rate. This attacks the *lifetime* instead — the
dialer opens a fresh connection on a jittered timer and switches onto it before retiring the old
one, so no single flow lives long enough to cross the threshold. A few in-flight bytes are lost
per rotation and the inner TCP retransmits them; a blip every 15 s beats a blackhole.

### 8.7 `spoof` — automatic NAT and source-IP rotation (Linux, needs `CAP_NET_ADMIN`)

```json
"spoof": { "enabled": true, "auto_snat": true, "source_ips": [], "fake_ips": ["1.1.1.1", "104.16.0.1"], "out_iface": "" }
```

Three independent jobs under one switch, all done by the daemon at start-up, idempotently, and
undone when it is stopped (`SIGTERM`) — every rule it adds carries the comment
`aestun-spoof-<tun>` (one tag per tunnel interface, so stopping one location never removes
another's rules), and `aestun.sh uninstall` sweeps any that a hard kill left behind:

1. **Exit-node NAT** (`auto_snat`, default on): enables `ip_forward` and installs `MASQUERADE` +
   `FORWARD` rules for the tunnel subnet, so tunnel clients leave through the foreign server's
   real address. The installer turns it on for the foreign (role `b`) end by default. `out_iface`
   empty = the default-route interface; a name that does not exist on the host is reported and
   replaced by that default rather than installing rules that match nothing. All rules are
   removed on `SIGTERM` for every carrier, including ICMP (whose own shutdown handler used to exit
   before spoof's and leave the NAT rules behind).
2. **Carrier source rotation** (`source_ips`): round-robin `SNAT` of the *carrier's own* packets
   across a pool, so each new carrier connection appears to come from a different address. Rules
   use a falling divisor (1/N, 1/(N-1) of the rest …) for an even spread — the pick is made once
   per new carrier connection (netfilter NAT decides on a flow's first packet), so it moves on
   every `udp_rotate` / `tcp_rotate` / hop epoch, not per packet. **Use only addresses you own or
   alias on this host**: replies to anything else go to its real owner and the tunnel breaks. The
   rules match only the carrier — its protocol and the peer port (the whole port set under `hop`;
   `-p icmp` for the ICMP carrier) — so nothing else this host sends to the peer is rewritten.
   Only the dialling end (role `a`) does this; on role `b` the key is ignored with a log line.
   *Measured on the test pair:* the provider dropped every packet that left with a source address
   it does not own (0 of the ~160 spoofed-source packets reached the peer, against ~1/3 of the
   probes — those with the real address), so on such a network this only helps with addresses
   really routed to the host.
3. **Fake-packet source rotation** (`fake_ips`): the native `desync` injector (§8.1, UDP carrier)
   draws each decoy's source address from this pool instead of the host's real one. The decoys
   are built to die before the peer, so return routing is irrelevant and CDN ranges are fine.
   Providers that apply source-address validation will simply drop them, which is harmless.

### 8.8 `zapret` — external DPI desync on the carrier (menu `z`, Linux)

The external twin of §8.1: zapret's `nfqws` desyncs the opening packets of the carrier flow through
`NFQUEUE`. Menu `z`: 1 build `nfqws` from source, 2 enable, 3 disable, 4 status (queue health,
wedge detection), 5 remove. Per location: `aestun.sh peer zapret NAME on|off`.

* **Rules** (`mangle/OUTPUT`, one set per tunnel, tagged `aestun-zapret-main` / `aestun-zapret-<NAME>`):
  TCP and UDP, both directions — destination port in *P* (we dialled) and source port in *P* (we were
  dialled) — where *P* is the peer port, our listen port and, with `hop`, the whole hop set. Only the
  first 8 packets of a flow are queued (`connbytes 1:8`), and `--queue-bypass` lets traffic pass if
  `nfqws` dies. A listening end with no `peer` configured is armed on its listen port alone.
  Removal sweeps by tag, so a changed port or hop set never leaves old rules behind.
* **Profiles:** TCP — `multisplit` at 1,4,8 on any payload (measured on the wire, first data
  segments `1 3 4 148 …` on `obfs none` as well as under the TLS shape); UDP / anything else —
  `fake` ×2 with a bad checksum, cut off after 8 packets. `nfqws` only desyncs the direction that
  opened a TCP flow, so the accepting end's TCP replies are queued but left whole; UDP fakes work both ways.
* **Strategies** (menu `z` → `6`, or `aestun.sh zapret-strategy TCP UDP`; saved in
  `/etc/aestun/zapret.profile`, re-arms a running zapret at once; each end chooses its own):

  | TCP | what goes on the wire | UDP | what goes on the wire |
  |---|---|---|---|
  | `multisplit` (default) | first data segment split at 1,4,8 | `fake` (default) | 2 decoys with a bad UDP checksum, then the datagram |
  | `multidisorder` | the same pieces, sent last-first | `ipfrag2` | the datagram as two IP fragments (the peer's kernel reassembles) |
  | `fake-multisplit` | 2 decoys with a wrong TCP sequence number, then multisplit | `fake-ipfrag2` | both |
  | `fakedsplit` | split at 4, a decoy around each piece | `none` | no UDP profile |
  | `fakeddisorder` | fakedsplit, pieces last-first | | |

  Every one leaves the tunnel's bytes intact at the peer: split/disorder only change
  segmentation, decoys are discarded by the peer's kernel (wrong sequence / bad checksum), and
  fragments are reassembled. `udplen` and `tamper` are deliberately not offered: they change the
  payload and would fail the AEAD on every packet they touch.

  Live-tested on the Iran/Exit pair, zapret armed on both ends with each strategy in turn: all
  ten combinations (4 UDP on udp/quic2, 5 TCP on the TLS shape, plus `fakeddisorder` on
  `obfs none`) came up with 0 % loss and `auth_fail` 0 on both ends, at 392-478 Mbit/s up and
  178-439 down (in line with the zapret-off baseline). On the wire, first data segments leaving
  the dialler (seq:len): `multisplit` `0:1 1:4 4:8 8:166…`; `multidisorder` `8:166 4:8 1:4 0:1`;
  `fake-multisplit` two decoys at seq −10000 plus the pieces; `fakedsplit`/`fakeddisorder` a
  wrong-sequence decoy beside every real piece. `ipfrag2` / `fake-ipfrag2`: the fragments
  really arrive at the peer (12 / 6 seen in `tcpdump` there) and are reassembled — this path does
  not drop IP fragments. `none` injects nothing on UDP, as it should.
* **ICMP:** refused (nfqws has no ICMP mode). Enabling it with an ICMP carrier also disarms a
  leftover udp/tcp setup instead of leaving a unit that is "active" and matches nothing.
* **Locations:** their units are `PartOf` the shared `nfqws`, and enabling zapret again re-arms every
  armed location, so a restart of the shared service no longer silently drops their rules.

Live-tested on the Iran/Exit pair with zapret armed on both ends: UDP `none` / `quic2` / `dtls`, TCP
`quic` (TLS shape) / `none`, `hop`, `udp_rotate` (the queue fires again after every rotation, both
ends), `tcp_rotate`, `junk`, native `desync` and `desync+split` together with zapret, ChaCha20,
`rate_mbps`, no-offload, `spoof`, ICMP (refused) and a second location pushed over SSH — all with
0 % loss and `auth_fail` 0 (throughput within the noise of the zapret-off baseline: ~560 / 460 Mbit/s
UDP). Two combinations do not come up, and neither is zapret's doing: QUIC v1 (`obfs quic` on UDP) is
blackholed on this path with zapret off as well, and `obfs dtls` over TCP is rejected by the binary.

### 8.9 `fec` — forward error correction (udp, hop, icmp; on by default as `auto`)

The reference path loses datagrams Exit→Iran at a rate that does not depend on how fast you send
(a raw-UDP sweep showed the same 0.5–2.7 % at 5 Mbit/s as at 100). The tunnel cannot back off
from that, but every inner TCP flow pays for it as if it were congestion — and the end user's own
device runs a loss-based sender that the servers' BBR never reaches (Mathis: rate ≈ MSS / (RTT·√p),
a few Mbit/s at 125 ms and 1 %). Parity sent alongside the data repairs the hole a few
milliseconds later, below the inner TCP, instead of a full round-trip retransmission.

* **Code:** systematic Reed-Solomon over GF(2^8) from a Cauchy matrix — any *k* of the *k+m*
  frames rebuild the group. The first parity row is all ones, so *m = 1* is plain XOR. Encoding
  runs at ~3.4 GB/s per core (k=20, m=2).
* **Wire:** data packets are untouched (no header, no delay). Parity is an ordinary sealed tunnel
  packet whose inner payload is a control frame (first byte `0x00`, which no IP packet starts
  with), so it is the same high-entropy datagram as everything else; an older peer drops it.
  Parity is never padded and stays under a 1500-byte path (packets too large for that ride
  unprotected — with the default `mtu` 1300 every packet fits).
* **Receive:** the last 4096 authenticated packets are kept by sequence number. A parity frame
  queues its group; a worker judges it 12 ms later (once the parallel receive goroutines have
  stored what they already read — judged on the spot, packets still being processed looked lost:
  the first live version reported millions of "unrecoverable" packets on a clean link) and writes
  rebuilt packets straight to the TUN. The replay window decides as for any packet, so a late
  original is dropped, not delivered twice.
* **`auto` (default):** each end measures the loss of the direction it receives from the gaps in
  the authenticated sequence numbers and reports it about once a second while traffic flows. The
  sender picks the cheapest *(k, m)* that keeps residual loss under `target_loss` (1e-4), capped at
  25 % overhead, and sends **no parity at all** below 0.02 % loss. A peer that never reports (an
  older build, or `mode: off`) never gets parity. Typical shapes: 0.05 % → 1 per 20 (+5 %),
  0.5 % → 2 per 20 (+10 %), 1 % → 2 per 14, 2 % → 3 per 15 (+20 %), 2.7 % → 4 per 20 (+20 %).
* **Path loss, not congestion loss.** A flow running flat out on this path loses ~3 % in bursts
  at a rate limiter and nothing below it. Parity cannot repair bursts longer than a group, and
  the extra traffic only feeds the limiter — the first live version, sized to that figure, cost a
  third of the throughput. Path loss is there at every rate; congestion loss only at the top. So
  the estimate parity is sized to (`fec_path_loss_pct`) is the **median** loss of the last 15
  windows that were received at a *moderate* rate (below half the recent peak, or below
  ~25 Mbit/s) *and* a *steady* one (within ±30 % of the window before), each ≥ 200 packets,
  at least 6 of them, none older than 10 min. Loss while the link runs flat out never raises it,
  and the ramp and tail of a saturating flow (slow-start overshoot, the last burst before it
  stops — measured at 2-7 % on a path that lost nothing at a steady rate) never count: in a plain
  average they had lifted a clean path to 1.4 % and 25 % parity. A flow held back by real path
  loss runs steadily, so it is measured.
* **One encoder per carrier**, shared by the TUN pumps (a pump each split the traffic four ways and
  closed most groups half full on the timer — measured 22 % overhead for a nominal 10 %).
* **`on`:** fixed `data` + `parity` per group whatever the loss. **`off`:** no parity, no reports
  (parity from the peer is still decoded). Groups that do not fill close after `flush_ms` (6 ms),
  so the tail of a burst — where a loss costs a whole retransmission timeout — is covered too.
* **Menu:** `x` → `f`. **Monitor:** a *path loss & FEC* panel — loss here / at the peer, current
  shape, parity sent/received, repaired / unrepairable; `aestun.sh status` prints one line.
  Stats keys: `rx_loss_pct`, `fec_peer_loss_pct`, `fec_path_loss_pct`, `fec_k`, `fec_m`, `fec_parity_tx`,
  `fec_parity_rx`, `fec_recovered`, `fec_unrecovered`, `fec_late_dups`.

**Measured** on the Iran/Exit pair, same binary, only Exit's `fec.mode` changed between rounds
(iperf3 across the tunnel, Exit → Iran, 20 s per test, alternating rounds). Loss was emulated with
a random iptables DROP of Exit's carrier datagrams, with Exit's GSO off in both arms so the drop
hits single datagrams and not whole 64-datagram GSO batches (with GSO on it is burst loss — cubic
still went 1.9 → 12.8 Mbit/s, but bursts that long are beyond any group):

| path (Exit → Iran) | metric | `off` | `auto` |
|---|---|---|---|
| clean (3 rounds each) | cubic / bbr | 472 / 478 Mbit/s | 476 / 480 Mbit/s — **no parity sent** |
| 1 % random loss | cubic | 1.3 Mbit/s | **66 Mbit/s** (≈ 50×) |
| | bbr | 203 Mbit/s | 277 Mbit/s |
| | inner UDP loss | 1.9 % | **0.004 %** (parity +14.5 %, k=14 m=2) |
| 2.5 % random loss | cubic | 0.7 Mbit/s | **57 Mbit/s** (≈ 80×) |
| | bbr | 146 Mbit/s | 278 Mbit/s (≈ 1.9×) |
| | inner UDP loss | 2.5 % | **0.006 %** (parity +19.7 %, k=20 m=4) |

`auth_fail` stayed 0 in every round; late duplicates 0-2 per round. The "unrecovered" counter is
not zero during the saturating BBR tests: that is the congestion loss described above, which
parity is deliberately not sized for.

---

## 9. Monitoring and observability

### 9.1 The live dashboard (menu `2`)

Reads the stats file the tunnel publishes (`/run/aestun/stats.json`, or the location's own file
inside a location) and refreshes every 2 s. The first line names the carrier and, when `reverse`
is on, which end this one is:

```
+-- aestun live monitor -------------------------------+
  carrier  : udp, reverse:listen   active
  uptime   : 4h 48m       last RX: 0s ago   iface tun0: up
  peer     : 194.29.79.166:51820
+-- traffic ------------------------------------------+
  TX :      4.36 GB  (0 B/s)  packets: 6154870
  RX :      7.18 GB  (0 B/s)  packets: 8128375
+-- security ------------------------------------------+
  auth failures (auth_fail) : 0
  replay drops              : 0
  key rotation              : every 3600s
+-- DPI observer --------------------------------------+
  active probes / replays   : 0 / 0
  injections / TTL anomalies: 0 / 0
  background scanning       : 0
  worst loss / RTT          : 2.67%  /  67.25 ms
+-----------------------------------------------------+
```

`auth_fail` is the field to watch. It should be **0**. Anything else means the two ends disagree
about the wire — key, cipher, `obfs`, or `mimic_ping`.

### 9.2 Live tunnel log (menu `l`) and recording it (menu `r`)

Both follow the journal of whichever aestun units are actually running (the main tunnel and any
locations), merged. The DPI observer already writes its
non-routine findings to stdout, so those arrive on the same stream. Lines are coloured by
severity: red for high/blackhole/injection, yellow for warn/throttle/loss.

`r` captures that stream to `/var/log/aestun/live-<timestamp>.log`, takes an optional duration,
writes a self-describing header (host, units, wire format, peer) so the file makes sense when
read somewhere else, and prints a high-severity and warning count when it stops. Ctrl+C returns
to the menu.

### 9.3 The DPI observer (`dpi_log`)

Two distinct questions, answered separately.

**"Who is talking to this port that is not the peer?"** Every datagram that is not authenticated
peer traffic is classified and aggregated per source address, so a port scan collapses into one
record. The interesting cases are the ones that are not scans:

| Event | What it means |
|---|---|
| `probe.quic_initial` | a stranger sent a QUIC handshake — someone is checking whether this port really speaks QUIC |
| `probe.replay` | a third party replayed our own captured packets back at us — the classic way a censor confirms what a suspicious flow is |
| `inject.spoofed_peer` | unauthenticated datagrams wearing the peer's source address — on-path injection |
| `anomaly.ttl` | an authenticated packet from the peer with a different hop count — usually a route change or load balancing between the two servers; logged at most once a minute |
| `scan.unauth` | ordinary background noise |

**"Is the path mistreating our packets?"** The inner sequence numbers measure loss and
reordering for free. On top of that: `path.blackhole` (still sending, nothing coming back),
`path.throttle` (throughput collapsed against the flow's own recent baseline), `path.loss_burst`,
`path.rtt_spike`, and `kernel.udp_errors` — because forged and desynced packets die in the
kernel and are otherwise invisible.

Cost is close to nothing when nothing is happening: authenticated packets touch only a handful
of atomics. Events reach the writer through a buffered channel with a non-blocking send, so a
flood of probes can never slow the packet loops — it just increments a dropped counter.

`aestun.sh dpi-report` (or menu `d`) summarises the log.

### 9.4 In-tunnel probes

Loss and reordering come free from the sequence numbers, but latency does not — nothing in the
protocol asks the peer to answer. So one small frame every `probe_sec` travels *inside* the
tunnel encryption, in the slot where an inner IP packet normally goes. Anything there is already
indistinguishable from the rest of the traffic, which is why the measurement is not built into
the carrier layer. Only the real peer can answer, so the RTT it reports is genuine.

---

## 10. Performance and tuning

### 10.1 Cipher — check this before anything else

AES-256-GCM is right **when the CPU has AES-NI**. Without it, Go falls back to a constant-time
software AES plus a generic GHASH, and the cost is not a detail:

| Suite | With AES-NI | Without (QEMU virtual CPU) |
|---|---|---|
| AES-256-GCM | fast | **41 MB/s** |
| ChaCha20-Poly1305 | slightly slower | **234 MB/s** |

That is 5.7×, or 26 µs saved on every 1300-byte packet. ChaCha20 needs nothing but 32-bit adds,
xors and rotates, so it does not care that the CPU is a stripped-down virtual model.

Both AEADs take a 12-byte nonce and add a 16-byte tag, so the choice is **invisible on the
wire** — same layout, same sizes. A link is only as fast as its slower end, so if *either* box
lacks AES-NI, set both to `chacha20-poly1305`.

```bash
aestun cipherinfo      # prints aes_hardware, the CPU model, and the recommendation
```

### 10.2 Throughput, measured

Reference link (Pishgaman AS34918 ↔ Leaseweb Germany, ~79 ms, both ends `chacha20-poly1305`),
`iperf3` with 4 streams each direction, buffers at 2 MiB:

| Variant | ↓ down | ↑ up | RTT | jitter | loss |
|---|---|---|---|---|---|
| `udp` + `dtls` | **661** Mbit/s | 704 | 79.7 ms | 1.8 ms | 0 % |
| `udp` + `quic2` | **649** Mbit/s | 691 | 79.6 ms | 1.5 ms | 0 % |
| `udp` + `quic` | 620 Mbit/s | 675 | 79.8 ms | 1.9 ms | 0 % |
| `udp` + `none` | 358 Mbit/s | 488 | 79.8 ms | 1.8 ms | 0 % |
| `tcp` + `quic` (TLS) | 205 Mbit/s | 259 | 83.3 ms | 6.0 ms | 0 % |
| `tcp` + `none` | 197 Mbit/s | 227 | 76.0 ms | 2.3 ms | 0 % |

Two things worth noticing. **UDP is ~3× faster than TCP**, and **`obfs: none` is the slowest UDP
option, not the fastest** — the disguise is not costing you speed, so there is no throughput
argument for running without one.

Module cost on top of `udp` + `quic2`: `desync` ~4 %, `junk` negligible, `desync`+`split`+`junk`
about 2 % combined. `hop` costs **38 %** because it forgoes offload.

### 10.3 Socket buffers are a queue

Sizing a buffer for peak throughput sizes it for latency too. Measured on the 650 Mbit/s link,
saturated, pinging across the tunnel:

| Buffer | Throughput | Added queueing delay | Jitter |
|---|---|---|---|
| 16 MiB both ways | 669 Mbit/s | **+109 ms** | 55 ms |
| 2 MiB both ways | 611 Mbit/s | **+22 ms** | 11 ms |

The old 16 MiB default bought 9 % more peak throughput and paid five times the delay for it.
Hence the 2 MiB default.

The exception is a host that runs several tunnels at once (locations, §17) whose bursts arrive
together: there the drops are on receive, so raise `rcvbuf` (4 MiB was the measured optimum for
four carriers on a 2-core receiver) and leave `sndbuf` alone. Watch for it with
`grep Udp: /proc/net/snmp`; a rising `RcvbufErrors` means the buffer is too small *or*
`net.core.rmem_max` is below it, since the kernel clamps the request.

### 10.4 Rate shaping (`rate_mbps`)

Sweeping offered rate against delivered rate on the reference link produced a cliff rather than
a curve:

| offered | delivered | loss |
|---|---|---|
| 185 Mbit/s | 183 | 0 % |
| 210 Mbit/s | 210 | 0 % |
| 220 Mbit/s | 145 | **34 %** |
| 260 Mbit/s | 155 | **40 %** |

That is a policer. A few percent above its threshold, a third of the traffic is discarded and
*delivered* throughput falls by a quarter — pushing harder makes the link slower. TCP cannot see
this, because congestion control probes upward until it loses packets and therefore sits
permanently on the wrong side of the cliff: BBR offered 232 Mbit/s to deliver 194, retransmitting
18 %, while a paced 190 Mbit/s delivered 188 with no loss at all.

Shaping and policing are not the same thing. A policer drops what exceeds the rate; this delays
it, which backs pressure up through the TUN queue to the inner TCP senders, and they slow down
on their own. Off by default — it has to be set from a measurement of your own path, and a wrong
value is just a speed limit.

AE-2 also retains `rate_jitter_pct`: when it is above zero, the pacer re-rolls its target within
± that percentage of `rate_mbps` every roughly 45–60 seconds. This is optional rate variation,
not extra bandwidth; `0` keeps a fixed rate. The implementation clamps the configured band to
90 % so its lower bound cannot collapse toward zero. It applies to the UDP, TCP, ICMP, hop and
WebSocket carrier send paths.

### 10.5 What the dashboard costs

A shell loop that forks is expensive, and a fork-free helper is still a fork when it is called
as `$(helper)`. The dashboard loads the stats file once per refresh into an associative array
with bash's own regex and indexes it; that took a refresh from 311 ms to 31 ms.

---

## 11. Management menu

```
sudo ./aestun.sh
```

```
1) Setup / reconfigure tunnel (wizard)
2) Live monitoring dashboard      <- carrier, traffic, security, path loss & FEC, DPI (§9.1)
3) Service management             <- start/stop/restart/enable/disable/status
4) Connectivity test              <- ping the peer's tunnel IP
5) Live logs                      <- follows whichever units are running
l) Live tunnel log                <- follow the tunnel processes, coloured by severity (§9.2)
r) Record live log to file        <- capture that stream for later / to send on (§9.2)
6) Show config                    <- key masked
7) Edit config                    <- then optionally restart
8) Generate new key
9) Network optimization           <- show / apply / remove sysctl tuning
d) DPI / probe log                <- who is probing, what the path is doing (§9.3)
x) Anti-DPI hardening             <- desync / junk / port-hop / split / spoof / fec (§8)
i) ICMP carrier settings          <- readers / batching / id rotation / ping mimicry (§6.3)
t) Auto-test methods              <- sweep every method/protocol, apply the best
w) WebSocket/CDN + reverse        <- ride a CDN, or let the outside server dial; ws-check (§7)
m) Multi-protocol tunnel             <- five carriers at once: failover + multipath (§18)
k) Kernel tunnel (layered)        <- AmneziaWG inside the kernel (§19)
p) Locations (multi-peer)         <- one foreign server to many Iran servers, or the reverse (§17)
z) zapret module                  <- optional external DPI desync layer (6 = strategy)
u) Uninstall
```

`l` and `r` are also reachable directly from the dashboard without leaving it.

---

## 12. Troubleshooting

| Symptom | Where to look |
|---|---|
| Ping test fails | Both services active? Carrier port open in the **cloud** firewall as well as the host one? `role` different on the two servers? |
| `auth_fail` climbing | The two ends disagree on the wire: `key`, `cipher`, `obfs`, `reverse`, or `icmp.mimic_ping`. Not a network problem. |
| Tunnel "up" but no traffic on the ICMP carrier | `mimic_ping` mismatch (§6.3). Also check ICMP echo is allowed inbound in the cloud firewall. |
| `ws` dialler logs "the upgrade was answered …" | The status code names the failing leg; the message carries the hint (404 = path/key mismatch, 521/522 = CDN cannot reach the origin, 525/526 = origin TLS). Run `aestun.sh ws-check` (§7.1). |
| `reverse` on, tunnel never comes up | Only one end has it, or the inside server's carrier port is not open **inbound** (it is the listener now), or role b's `peer` is not the inside server's public `host:port`. |
| Works, then dies after ~30 s on TCP | Volumetric throttling. Switch to UDP, or enable `tcp_rotate` (§8.5). |
| Good throughput, bad ping under load | Buffers are too large — see §10.3. |
| Rising `RcvbufErrors` | Buffer too small, or `net.core.rmem_max` below it. Run the network optimization (menu `9`). |
| Nothing in the dashboard | Nothing is writing `/run/aestun/stats.json`. Start the tunnel (menu `3`). |
| Port 443 is slow | Measured on the reference link: `:443` rides a DPI inspection detour worth ~64 ms. Moving to `:2087` cut tunnel RTT from ~82 ms to ~18 ms. Do not run the carrier on 443 just because it "looks like HTTPS". |

---

## 13. Building and testing

```bash
go build -o aestun .                         # plain build
./aestun.sh build amd64                      # cross-build + refresh SHA256SUMS
./aestun.sh build arm64
```

> Note: `go build ./...` writes its output to `./aestun`. Use `go build -o <path> .` when you
> want to keep the build output separate. The module declares Go 1.25.0; use Go 1.25 or newer.

Dependencies are vendored (`vendor/`), so a build needs no module proxy.

```bash
go vet ./... && go test -race -count=1 .     # unit and protocol tests
sudo test/netns.sh ./aestun                  # end to end: every carrier, restarts, rotation
sudo test/netns.sh ./aestun ./old-aestun     # also mixed-version pairs
```

Builds are reproducible (`CGO_ENABLED=0`, `-trimpath`), so you can check rather than trust:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o /tmp/v .
sha256sum /tmp/v                     # record/compare the built artifact hash
```

`./aestun.sh build <arch>` regenerates `SHA256SUMS` and, when building for the host's own
architecture, refreshes `./aestun` too — so the checksum file cannot certify a binary that no
longer exists, and the "run it directly" binary cannot silently be the previous program.

---

## 14. Security model and honest limits

**What it gives you.** Confidentiality and integrity from an AEAD (tampered packets are
dropped), separate keys per direction so the two can never reuse a nonce against each other,
anti-replay over a 4096-packet window, optional epoch key rotation with no handshake, and a wire
image with no fixed bytes for a classifier to match.

**What it does not.** Authentication rests on the **pre-shared key**: whoever holds it can
impersonate either end. With session keys on (the default, both ends current) a leaked PSK does
**not** decrypt recorded traffic of completed sessions; an active attacker holding the PSK can
still sit in the middle. Keep the config `0600`.

**On the disguises.** They remove cheap signatures. They are not a proof of undetectability. A
classifier that actively completes a TLS or QUIC handshake would find that ours does not go
anywhere; a classifier with enough traffic analysis can work on timing and volume regardless of
framing. Every module here raises the cost of classification — that is the claim, and it is the
only one worth making.

**Capabilities.** The service needs `CAP_NET_ADMIN` (TUN device, `ip` commands, `SO_RCVBUFFORCE`)
and `CAP_NET_BIND_SERVICE`. `CAP_NET_RAW` is required by the ICMP carrier and by `desync`, and
is harmless when neither is in use.

---

## 15. Measurement appendix

Every figure in this document was measured on the reference deployment — Iran (role `a`) ↔
Europe (role `b`) — under real load, not synthesised. The most consequential results, collected:

* **QUIC v1 cover is deleted in transit** on two Iranian carriers: 0/200 delivered, while v2 and
  DTLS both delivered 200/200. Use `quic2` or `dtls`. (§5.2)
* **UDP is ~3× faster than TCP** here, and TCP+TLS is volumetrically throttled to a blackhole
  within ~30 s however well it is disguised. (§6.2, §10.2)
* **The UDP path has correlated blackouts** — ~94 ms dead every ~345 ms, identical across four
  independent flows — that no amount of port hopping can dodge, while ICMP crosses cleanly.
  (§6.3)
* **Port 443 rides a DPI inspection detour** worth ~64 ms; moving to an unwatched high port cut
  tunnel RTT from ~82 ms to ~18 ms. (§12)
* **Oversized socket buffers cost five times the latency** for 9 % throughput on a single
  carrier; with several tunnels on one host, undersized receive buffers cost 6 % of all packets
  to host-side overflow. (§10.3)
* **Per-carrier cost** under load, sender side: ~0.65 of a core for 290–410 Mbit/s on the UDP and
  TCP carriers; ICMP is the most expensive at ~0.96 of a core for 275 Mbit/s, having no GSO/GRO
  to fall back on.

---

## 16. File map

| File | Purpose |
|---|---|
| `tunnel.go` | protocol and crypto core, OS-independent and unit-tested |
| `cipher.go` | suite selection and CPU capability detection |
| `csprng.go` | buffered randomness, so the packet path never calls `crypto/rand` |
| `hkdf.go` | HKDF-SHA256 (RFC 5869) |
| `obfs.go` | QUIC-shaped wire obfuscation — headers, header protection, size shaping |
| `quicinit.go` | synthetic QUIC handshake (RFC 9001 Initials, TLS ClientHello, SNI reader) |
| `dtlsobfs.go` | DTLS 1.2 record disguise and its handshake cover |
| `tls.go` | TLS record shaping for the TCP carrier |
| `kex.go` | session keys: hybrid X25519 + ML-KEM-768 exchange, rekey, fallback |
| `tcpaccept.go` | TCP carrier admission: a connection replaces the carrier only once it authenticates |
| `wstls.go` | Chrome TLS ClientHello for the WebSocket dialler |
| `ss2022.sh` | optional Shadowsocks-2022 inbound on the exit server, tunnel address only |
| `aestun-watch.sh` | optional Telegram alert when the tunnel goes down and recovers |
| `test/netns.sh` | end-to-end test in two network namespaces |
| `main.go` | TUN device, UDP/TCP/WebSocket stream carriers, main loops, subcommands (Linux) |
| `offload.go` | UDP GSO/GRO, batched TUN reads, TUN attach ordering |
| `mmsg.go` | `sendmmsg`/`recvmmsg` plumbing for the ICMP carrier |
| `icmp.go` | the ICMP carrier: ping-payload transport, BPF filter, identifier rotation, decoy-ping desync |
| `pacer.go` | optional carrier rate shaping |
| `probe.go` | in-tunnel round-trip probes |
| `fec.go` | forward error correction: Reed-Solomon parity, loss reports, adaptive sizing (§8.9) |
| `dpilog.go` | DPI and probe observability, reporting |
| `desync.go` | native in-process fake injector |
| `junk.go` | flow-start cover traffic |
| `hop.go` | keyed synchronised port hopping |
| `split.go` | IP-fragmentation of the disposable fakes |
| `tcprotate.go` | TCP carrier connection rotation |
| `ws.go` | WebSocket carrier protocol: RFC 6455 framing, dialler, origin listener, admission, `ws-check` (§7.1) |
| `wscarrier.go` | WebSocket carrier runtime: dial loop (announce, rotation, idle), accept loop (§7.1) |
| `reverse.go` | reverse direction: who dials, the listener's hello gate, the dialler's announcement (§7.2) |
| `spoof.go` / `spoof_stub.go` | auto-NAT and carrier source-IP rotation (§8.7) |
| `pprof_on.go` / `pprof_off.go` | profiling endpoints, behind the `pprof` build tag |
| `aestun.sh` | installer, management TUI, live monitor, zapret, tuning, build, NFQUEUE helper |
| `aestun-mp.sh` | AE-2 multi-protocol failover / multipath supervisor |
| `dokodemo.sh` | AE-2 port-forwarding manager, retained from the baseline branch |
| `kernel.sh` | the layered in-kernel tunnel: installer, menu and service (§19) |
| `third_party/` | vendored AmneziaWG sources (GPL-2.0) that `kernel.sh` builds |
| `test/kernel.sh` | end-to-end test of the kernel tunnel (needs a disposable machine) |
| `config.server-a.json` / `config.server-b.json` / `config.icmp.json` | example configs |

Static `aestun-linux-amd64` / `aestun-linux-arm64` binaries and their `SHA256SUMS` are included
for hosts without a Go toolchain.

---

## 17. Multi-location — one foreign server, many Iran servers

One `aestun` process is one tunnel between two servers. A foreign server that serves several
Iran servers (or an Iran server with several foreign exits) simply runs several processes,
and that is the right shape: every location has its own key, TUN device, subnet, stats file
and DPI log, so a location that is throttled or blocked cannot touch the others. What this
section adds is the management layer, so a second location is no longer a hand-written
systemd unit next to the stock one.

```
                         ┌──────────────┐
   Iran server A  ◀──────┤              │        location "default"  tun0  10.8.0.0/24   :9090
                         │   foreign    │
   Iran server B  ◀──────┤   server     │        location "ir2"      tun1  10.8.10.0/24  :9091
                         │              │
   Iran server C  ◀──────┤              │        location "ir3"      tun2  10.8.1.0/24   :9092
                         └──────────────┘
```

The stock tunnel (`config.json` / `aestun.service`) is the location named **default** and is
not changed by any of this. Every additional location has a **name** and lives in:

| what | where |
|---|---|
| config | `/etc/aestun/peers/NAME.json` — same schema as `config.json` |
| service | `aestun@NAME.service` — one systemd template, N instances |
| stats | `/run/aestun/peers/NAME/stats.json` |
| DPI log | `/var/log/aestun/peers/NAME/dpi.jsonl` |
| zapret | `aestun-zapret@NAME.service`, armed by the marker `peers/NAME.zapret`; queues that location's carrier into the shared `nfqws` started by the stock tunnel's zapret module |
| shaping | `peers/NAME.shape` — a rate in Mbit/s, applied as `cake` on that location's TUN on every start |

A location has the **same name on both ends**. On an Iran server that has one foreign exit,
the far side of a location is usually its stock tunnel (`config.json`); the tools accept
that and fall back to it when `peers/NAME.json` does not exist there.

### 17.1 Commands

```
sudo ./aestun.sh peer list                  every location: state, loss, RTT, shaping
sudo ./aestun.sh peer add [NAME]            wizard — port, subnet, TUN and key are chosen for
                                            you; wire settings are copied from config.json;
                                            then optionally installs the far end over SSH
sudo ./aestun.sh peer push NAME [HOST]      (re)install this location on the far end over SSH:
                                            copies the binary + manager, writes the mirrored
                                            config (roles and tunnel addresses swapped), starts it
sudo ./aestun.sh peer import NAME FILE      what push runs on the far end; also for by-hand setups
sudo ./aestun.sh peer del NAME              remove a location from this host (far end untouched)
sudo ./aestun.sh peer sweep [NAME]          UDP sweep through the tunnel to find the path's loss
                                            cliff (§17.2); suggests a shape value
sudo ./aestun.sh peer shape NAME <Mbit|off> cake shaping on that location's TUN
sudo ./aestun.sh peer zapret NAME on|off    per-location NFQUEUE rules
sudo ./aestun.sh peer start|stop|restart|status|log NAME
sudo ./aestun.sh peer menu NAME             the whole management menu (dashboard, DPI log,
                                            anti-DPI, auto-test, service) pointed at that location
```

`p` in the menu opens the same thing interactively. Adding a location from the foreign
server end to end is one command:

```
sudo ./aestun.sh peer add ir3
  This server's role for 'ir3' (a = Iran/inside, b = foreign/outside) [b]:
  Far end public IP / host: <FAR_END_PUBLIC_IP>
  UDP port (same on both ends) [9092]:
  Tunnel subnet (/24) [10.8.1.0/24]:
  TUN device [tun2]:
  Shared key (Enter = generate):
  [OK] location 'ir3' started: aestun@ir3.service
  Configure the far end over SSH now (copies binary + config, starts it) [Y/n]: y
  ...
  [OK] tunnel 'ir3' is up: 10.8.1.1 answers through it.
```

The reverse topology — several Iran servers into one foreign server, or one Iran server with
several foreign exits — is the same thing seen from the other side: each pair is a location on
both hosts. Run `peer add` from whichever end has SSH access to the other.

### 17.2 Per-location shaping — why it exists

Paths into Iran differ per datacentre. Measured on this project's own servers on the same
night: one Iran path carried 400 Mbit/s with no loss, the other had a **policer at ~150
Mbit/s** — 160 Mbit/s offered delivered 127 with 20 % loss, 220 delivered 170 with 23 %.
TCP cannot see a policer; it probes until it loses packets and then sits permanently on the
wrong side of the cliff, so every user on that location saw loss and retransmits whenever
one of them started a download. `peer sweep` finds the cliff (UDP at rising rates through the
tunnel, iperf3 on both ends), and `peer shape` puts a `cake` qdisc on that location's TUN just
under it: `flows` shares the rate fairly per inner connection, and its AQM keeps the queue
short. On the policed path this went from 79 Mbit/s with 19 785 retransmits and 325 ms ping
under load to 96 Mbit/s, 1 retransmit and 82 ms. The `rate_mbps` pacer in the daemon (§10)
does the same thing one layer lower, without the per-flow fairness; with both set, keep the
cake rate a few Mbit/s below `rate_mbps` so the pacer never has to drop at the TUN ring.

### 17.3 What `upgrade` and `uninstall` do with locations

`upgrade` refreshes the two templates and restarts every location after the stock tunnel.
`uninstall` stops and removes every location (units, rules, TUN devices) together with the
stock tunnel. The far ends are never touched by either.

---

## 18. AE-2 multi-protocol failover and multipath

A single `aestun` picks one carrier at startup and keeps it. `aestun-mp.sh` runs five
instances — each on its own TUN device, port and `/30` — and bonds them at the routing layer:

```
application  ──▶  10.10.0.x            ← stable overlay address, never changes
                      │
        ┌─────────────┬─────────────┼─────────────┬─────────────┐
    udp/quic2     udp/dtls         ws          tcp/tls        icmp     ← five independent carriers
      tun0         mpdtls         mpws          mptls        mpicmp
        └─────────────┴─────────────┼─────────────┴─────────────┘
                      │
                  peer server
```

Applications only ever address the overlay IP. Which protocol carries a given packet is the
supervisor's decision and can change at any moment without the application noticing. A separate
`/32` on `lo` is the only address that survives a carrier switch — each carrier's own `/30`
dies with it.

### 18.1 Modes

| Mode | Behaviour |
|---|---|
| `failover` | One carrier at a time, in table order. The first responsive protocol takes everything; when it stops answering the next takes over. |
| `multipath` | Every healthy carrier at once, as a weighted ECMP route. Weight follows RTT and loss, clamped to 1…16. |

Linux hashes ECMP **per flow**, not per packet: one TCP connection stays on one protocol for
its whole life while concurrent connections spread across all of them. That is the honest
description — multipath raises aggregate capacity and survivability; it does not accelerate a
single connection. `setup` sets `net.ipv4.fib_multipath_hash_policy=1`, without which the kernel
hashes on addresses alone and — since every overlay flow shares one address pair — *every* flow
lands on the same carrier.

The ports are udp 19387 and 1378, tcp 2083 (`ws`, self-signed, direct) and 1377, plus ICMP;
open them in the provider firewall on both servers. After updating the script, run `setup` again
on both servers so the `ws` carrier gets its config.

**Lossy carriers.** A throttled carrier usually keeps answering while dropping a large share. One
whose smoothed probe loss reaches 30% (`AESTUN_MP_LOSSY`) is benched for 300 s
(`AESTUN_MP_BENCH`) and used only if nothing cleaner is up. The long bench prevents flapping.

### 18.2 Health checking

The supervisor probes all five carriers concurrently every 2 s, using two independent signals,
because either alone lies:

* a ping across the carrier's own `/30` — the end-to-end truth, but it cannot say *why* a dead
  carrier is dead;
* the instance's own `auth_fail` counter — rising `auth_fail` with traffic flowing means the two
  ends disagree on the wire format, which no amount of failover will fix and which otherwise
  looks exactly like network loss.

Hysteresis is asymmetric on purpose: two consecutive failures drop a carrier, three consecutive
successes re-admit it, so a flapping link does not drag traffic back every few seconds. When
every carrier is down the last route is deliberately left in place — tearing it down would turn
a transient blip into a hard failure for every established connection.

### 18.3 Commands

```bash
aestun-mp.sh setup            # generate a config per protocol — run on BOTH servers
aestun-mp.sh start            # stand down the single-path service, bring all carriers up
aestun-mp.sh mode multipath   # or: failover
aestun-mp.sh status           # carriers, health, per-device counters, current route
aestun-mp.sh probe            # probe every protocol once
aestun-mp.sh send tls 32      # push 32 MiB over ONE named protocol and time it
aestun-mp.sh bench 16         # the same over every protocol in turn
aestun-mp.sh revert           # back to the stock single-path tunnel
```

`setup` is deterministic: it derives every port, device and address from the role in
`/etc/aestun/config.json`, so running it on both servers produces matching configs with no
cross-server push. Menu option `m` in `aestun.sh` is a front end for the same script.

### 18.4 Two failure modes worth knowing

* **`mimic_ping` must match on both ends.** It prepends a `ping(8)`-style timeval to the
  plaintext, so if one end mimics and the other does not, every packet crosses the network
  intact and *then* fails AEAD. The carrier logs "tunnel up" and passes zero traffic. This was
  live on the reference pair and is why its ICMP carrier had never worked; `setup` now pins the
  whole `icmp` block on both sides.
* **MTU must be identical across carriers.** Under ECMP the kernel picks a nexthop with no idea
  the carriers differ, so a smaller MTU on one path blackholes exactly the flows hashed onto it
  — a bug that only appears under load. `setup` forces one MTU for all four.
* **Point applications at the overlay address.** Only `10.10.0.x` fails over; `10.8.0.x` is the
  `quic` carrier alone. `dokodemo.sh` and `ss2022.sh` default to the overlay once multipath is
  started; re-run their `add` / `install` if they were set up before.

---

## 19. Kernel tunnel (layered, AmneziaWG)

A second, independent tunnel for people who want low CPU use and latency: the whole data path is
in the kernel. It uses its own interface and subnet (`ae-k0`, `10.9.0.0/24`), so it runs next to
the aestun tunnel and you can compare the two before moving anything.

```
aestun kernel            # or menu k; on the first server create a token, on the other paste it
```

### 19.1 The layers

| Layer | What it does |
|---|---|
| WireGuard (kernel) | Curve25519 + ChaCha20-Poly1305, rekeyed every 100–140 s, plus a preshared key |
| AmneziaWG 3.1 disguise | encrypted headers, random padding on every packet, junk packets before a handshake, randomised timers |
| nftables | plain TOS byte (WireGuard's DSCP mark is a tell-tale); the Iran side changes its source port without losing packets |
| optional | a real QUIC Initial with a server name of your choice before each handshake |

It answers nothing that does not carry the right keys, so an active prober gets silence.

### 19.2 How it compares

| | aestun (§1–§18) | kernel tunnel |
|---|---|---|
| Runs in | userspace | kernel |
| Shapes | TLS-like, QUIC, WebSocket, ICMP, TCP | UDP only (random-looking, or QUIC first packet) |
| If UDP is blocked or throttled | switch to `tcp` / `ws` | **does not work** |

The kernel tunnel is cheaper on CPU; it is **not** harder to detect than every aestun mode, and
no disguise is permanent. Unrecognised random UDP can be throttled as such. Keep the aestun
tunnel installed as the fallback.

### 19.3 Using it for your port forwards

On the Iran server:

```
aestun kernel switch     # existing forwards to 10.8.0.2 now go through the kernel tunnel
aestun kernel back       # and back
```

No Xray configuration changes. While switched, if the kernel path is silent for 90 s and the
aestun tunnel is there, forwards return to aestun until the path answers again. Only new
connections move. On the outside server, services listening on `10.8.0.2` also answer on
`10.9.0.2`. If you later remove aestun, run `ss2022.sh install --listen 10.9.0.2` and point
forwards at `10.9.0.2`.

### 19.4 Other commands

| Command | |
|---|---|
| `aestun kernel status` / `test` | handshake age, traffic, ping through the tunnel |
| `aestun kernel disguise quic www.bing.com` / `disguise random` | Iran side |
| `aestun kernel rotate 15` | minutes between source port changes, `0` = off (Iran side) |
| `aestun kernel uninstall` | removes it; aestun is not touched |

### 19.5 Requirements and what was tested

Needs a real kernel that can load modules (KVM or bare metal, **not** OpenVZ/LXC), `apt` or `dnf`,
and the headers for the running kernel; the module is built with DKMS. With Secure Boot on, an
unsigned module will not load.

Tested with `test/kernel.sh` on an Ubuntu 6.8 kernel in a virtual machine, with 40 ms delay each
way and drop-by-default firewalls; the module also compiles against Ubuntu 22.04's 5.15 headers.
Not tested: other distributions, throughput, and any real censored path.

### Detectability: what was checked, and what it cannot promise

No disguise is guaranteed against filtering. What a prober connecting to the server gets:

| Transport | Answer to a stranger | Weak point |
|---|---|---|
| `ws` | real TLS 1.3, then nginx's `404` / `400` | the TLS stack is Go's, not nginx's; a self-signed certificate is visible to anyone who asks for it |
| `tcp` | a ServerHello, then nothing | **fails an active probe**: no certificate, the handshake never completes |
| `udp`, kernel tunnel | silence | unrecognised UDP can be throttled as such |
| `icmp` | ordinary echo behaviour | easy to spot by volume |

The safest setup of the ones here: `ws` with your own domain and a real certificate
(`ws.cert` / `ws.cert_key`; renewed files are picked up without a restart), ideally behind a CDN.
Avoid presenting a large company's name (such as the default `www.cloudflare.com`) from an
address that is not theirs.

