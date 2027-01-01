# dnc

A pure-C multi-resolver DNS tunnel (~200 KB binaries, zero external dependencies).

> **Heads up.** This README was written with AI assistance (and AI tools also
> helped out in some parts of the codebase). If you want the exact details, read the
> source code directly and dont rely on the README alone.

## How it works

Run `dnc-server` as the authoritative nameserver for a delegated subdomain (e.g. `t.example.com`). Run `dnc-client` locally and point your apps at it as a SOCKS5 or HTTP proxy. Every packet is encrypted (Elligator-2 X25519 + ChaCha20-Poly1305 with masked routing headers — no plaintext prefixes) and striped across as many recursive resolvers as you give it or let it discover.

```
[device] ──SOCKS5/HTTP──▶ [dnc-client] ──encrypted DNS──▶ [resolver swarm] ──▶ [dnc-server] ──▶ [internet]

        │
        ├── -r <list>       ──▶ stripe across multiple recursive resolvers (8.8.8.8, 1.1.1.1, …)
        ├── --hunt / --scan ──▶ stateless ZMap-style resolver discovery + egress-cluster dedup
        ├── --tcp-resolver  ──▶ pipelined RFC 7766 TCP/53 (up to 8 KB replies)
        └── --direct        ──▶ straight UDP/53 to your server when direct port 53 isn't throttled
```

## Features

- Multi-resolver bandwidth aggregation (IPv4 & IPv6) with server-assisted `/24` & `/48` egress-cluster deduplication
- Warm Bench failover and broken-resolver quarantine
- Stateless resolver hunter (`--hunt`, `--scan <cidr>`, `--cache`)
- Per-path QUIC-style fast retransmit + adaptive $\text{GF}(2^8)$ RLNC fountain coding
- Zero-plaintext wire format (ChaCha20-masked session/path headers, Elligator-2 handshakes, RFC 8020 `NOERROR`+`SOA`)
- Unified SOCKS5 + HTTP `CONNECT` listener on one port, raw TCP `--forward`, and local Fake-IP DNS (`--fake-dns`)
- Lock-free `SO_REUSEPORT` multi-core server (`--workers N`) on Linux (`epoll` + `recvmmsg`/`sendmmsg`), `kqueue` on macOS, `WSAPoll` on Windows

## Cautions

- **Use multiple independent resolvers.** Public resolvers rate-limit single domains under heavy sustained traffic — spreading queries across different providers (`8.8.8.8`, `1.1.1.1`, `9.9.9.9`, `208.67.222.222`, `94.140.14.14`, `4.2.2.1`, or local ISP resolvers) multiplies speed and avoids single-provider throttling.
- **Direct UDP/53 and TCP/53 are often policed.** Many ISPs drop or rate-limit direct port 53 traffic to foreign IPs; if `--direct` or `--tcp-resolver` stalls, use recursive resolvers (`-r` / `--hunt`).
- **Keep `--pps` sane when scanning.** `--scan <cidr>` sends UDP/53 probes at `--pps` (default `300`); don't set it aggressively on networks that trigger abuse alerts.
- **Port 53 on Linux.** `systemd-resolved` often occupies port 53 on Ubuntu/Debian — either bind `-l <PUBLIC_IP>:53` or disable the stub listener first.

## Setup

### 1. DNS records (required)

At your DNS provider (DNS-only, no proxy/orange cloud):

- **A record**: `ns1.example.com` → `<SERVER_IP>`
- **NS record**: `t.example.com` → `ns1.example.com`

Verify delegation: `dig +short NS t.example.com` → `ns1.example.com.`

### 2. Server

Generate a keypair once and start `dnc-server` on UDP/TCP 53:

```bash
./dnc-server --keygen
# server_sk=<64hex>  (keep secret on server)
# server_pk=<64hex>  (pass to client via -p)

sudo ./dnc-server -l 0.0.0.0:53 --tcp 0.0.0.0:53 --workers 4 -d t.example.com -k <SERVER_SK>
```

### 3. Client

**Multi-resolver swarm:**
```bash
./dnc-client \
  -d t.example.com \
  -p <SERVER_PK> \
  -r 8.8.8.8:53,1.1.1.1:53,9.9.9.9:53,208.67.222.222:53,94.140.14.14:53,4.2.2.1:53 \
  -s 127.0.0.1:1080 \
  --tui
```

**Autonomous resolver discovery (zero manual resolver list):**
```bash
./dnc-client -d t.example.com -p <SERVER_PK> --hunt --cache ~/.dnc.cache -s 127.0.0.1:1080 --tui
```

Point any app at `127.0.0.1:1080` as a SOCKS5 (`socks5h://`) or HTTP proxy. Omit `--tui` when running in the background.

## Options

### `dnc-server`

| Flag | Default | Description |
|---|---|---|
| `--keygen` | — | Generate a new keypair and exit |
| `-l <ip:port>` | `0.0.0.0:5353` | UDP listen address |
| `-d <zone[,...]>` | *(required)* | Delegated tunnel domain(s) |
| `-k <64hex>` | *(required)* | Server private key |
| `--psk <64hex>` | — | Optional 32-byte pre-shared access key |
| `--tcp <ip:port>` | — | Also listen on pipelined TCP/53 |
| `--forward <ip:port>` | — | Forward all streams to a fixed TCP target |
| `--fallback <ip:port>` | — | Relay non-DNS UDP packets to a fallback address |
| `--workers <N>` | `1` | `SO_REUSEPORT` worker threads (`1..16`, Linux/macOS) |
| `--full-tag` | off | Use 16-byte AEAD tags instead of 8-byte |

### `dnc-client`

| Flag | Default | Description |
|---|---|---|
| `-d <zone[,...]>` | *(required)* | Delegated tunnel domain(s) |
| `-p <64hex>` | *(required)* | Server public key |
| `-r <ip:port[,...]>` | — | Recursive DNS resolver(s) (IPv4 or `[IPv6]:port`) |
| `--direct <ip:port>` | — | Direct authoritative server UDP address |
| `--tcp-resolver <ip:p>` | — | Pipelined RFC 7766 TCP/53 resolver or server |
| `--hunt` / `--scan <cidr>` | off | Stateless resolver discovery (`/etc/resolv.conf`, seeds, CIDRs) |
| `--cache <file>` / `--pps <N>` | `300` | Resolver cache path / probe rate limit |
| `--carrier <type>` | `txt` | Downstream RR carrier (`txt`, `txt-ascii`, `aaaa`, `a`) |
| `-s <ip:port>` | `127.0.0.1:1080` | Unified SOCKS5 + HTTP `CONNECT` listener |
| `--fake-dns <ip:port>` | — | Local Fake-IP DNS server (`198.18.0.0/15`) |
| `--forward <host:port>` | — | Raw TCP port-forward mode on `-s` |
| `--psk` / `--stealth` / `--full-tag` | off | Pre-shared key / variable-length labels / 16-byte AEAD tags |
| `--tui` | off | Live 1-second status line on `stderr` |

## Troubleshooting

| Symptom | What's happening |
|---|---|
| `dnc-server` fails to bind `:53` | `systemd-resolved` or another DNS daemon holds port 53; check `ss -ulnp \| grep :53` |
| Never prints `connected` | NS delegation hasn't propagated, UDP/53 is blocked on VPS firewall, or `-p`/`-k`/`--psk`/`--full-tag` mismatch |
| `SERVFAIL` on public resolvers | Verify `dig +short NS t.example.com` points to your `A` record and `dnc-server` `-d` matches the zone |
| `--direct` or `--tcp-resolver` stalls | ISP or VPS firewall is policing direct port 53; switch to `-r` or `--hunt` |
| High loss on a single resolver | Resolver hit RRL; pass multiple independent providers to `-r` or use `--hunt` |

## Building from source

Pre-built binaries for Linux (`amd64`/`arm64`), macOS (`arm64`/`amd64`), and Windows (`amd64`) are on the **Releases** page. To build from source (needs only a C11 compiler and `make`):

```bash
git clone <repo>
cd dnc
make all
```
