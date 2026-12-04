# xRouter

xRouter is an intelligent HTTP / SOCKS5 / Mixed / TPROXY routing proxy server built in Rust. It automatically detects unreachable or disrupted direct connections and dynamically routes only affected traffic through upstream proxies, paired with custom rulesets and an embedded Web diagnostics dashboard.

Current version: V1.0 (`1.0.0`)

## Features

- **HTTP proxy mode** — standard HTTP proxy listener with built-in `/pac` auto-configuration endpoint
- **SOCKS5 listener mode** — native SOCKS5 server supporting TCP `CONNECT` and UDP `UDP ASSOCIATE` (QUIC/HTTP3 & generic UDP relay), authentication, port allowlists, and post-connect retry
- **Mixed listener mode** — auto-detects HTTP Proxy (including `/pac`) and SOCKS5 on a single port
- **Linux TPROXY mode** — native Linux `IP_TRANSPARENT` TCP + UDP transparent proxy with shared upstream `UDP ASSOCIATE` session pooling, built-in TLS SNI / HTTP Host / QUIC Initial SNI sniffing, and `SO_MARK` loop prevention
- **SOCKS5 / HTTP CONNECT upstreams** — supports both SOCKS5 and lightweight HTTP CONNECT parent proxies (with optional username/password auth), automatic failover, and per-ruleset named nodes (`proxy` / `proxy1` / `proxy2`)
- **Adaptive smart routing** — learns domain reachability automatically, switches dynamically between direct and upstream routes, and supports staggered `raceDelay` connection racing and live timeout calibration
- **PAC auto-generation** — domains verified as reachable directly are automatically added to PAC output
- **Built-in domain lists** — pre-populated local/regional direct domain lists
- **Client authentication** — IPv4/IPv6 CIDR allowlists and Basic/Digest username/password auth across HTTP and SOCKS5
- **Custom ruleset engine** — supports local and remote sing-box JSON and SRS binary rulesets (`direct` / `proxy` / `proxy1..N` / `block`) with non-blocking reload
- **Embedded Web Dashboard** — compiled directly into the single `xrouter` binary with zero external assets, providing live traffic & ruleset counters, runtime health metrics, persistent fault summaries (`faults.json`), read-only route diagnosis, live event logs, and 1-click rule overrides

## Evolution from cow

xRouter grew out of a modernized fork of [cyfdecyf/cow](https://github.com/cyfdecyf/cow) and is now rewritten end-to-end in **Rust (V1.0)**:

| Change | Detail |
|--------|--------|
| **Full Rust rewrite** | Built on Tokio + Axum as a single standalone binary |
| **Unified inbound suite** | HTTP/PAC, SOCKS5 (TCP+UDP), Mixed, and Linux TPROXY (TCP+UDP) |
| **Focused parent transports** | SOCKS5 & HTTP CONNECT upstreams, named rule nodes, and connection pooling |
| **Rulesets & packet sniffing** | sing-box JSON/SRS parsing, TLS/HTTP/QUIC Initial SNI sniffing, TLS anomaly detection |
| **Diagnostics CLI** | Built-in `xrouter check` offline validator and `xrouter doctor` system probe |

The historical Go source archive is kept in [`legacy-go/`](legacy-go/) for reference.

## Quickstart

### Build

```bash
# Build release binary (output: target/release/xrouter)
cargo build --release

# Run unit & integration tests
cargo test
```

### Configuration

Config file path: `~/.xrouter/rc` on Unix, `rc.txt` alongside the executable on Windows.

```ini
# Mixed listener (HTTP + SOCKS5 + PAC on a single port)
# listen = mixed://127.0.0.1:7777

# Linux TPROXY transparent listener (TCP + UDP)
# listen = tproxy://0.0.0.0:7893
# tproxyMark = 255
# tproxySniff = true
# tproxySniffTimeout = 150ms

# HTTP proxy listener
listen = http://127.0.0.1:7777

# SOCKS5 listener mode
# listen = socks5://127.0.0.1:1080

# Parent proxy (SOCKS5 or HTTP CONNECT, optional user:pass@)
proxy = socks5://127.0.0.1:1080
# proxy = socks5://user:pass@127.0.0.1:1080
# proxy1 = http://user:pass@192.168.1.100:8080

# Multiple parent proxies: tried in order with automatic failover
# proxy = socks5://192.168.1.100:1080
```

### Run

```bash
./target/release/xrouter &
```

PAC URL: `http://<listen address>/pac`

### CLI options & diagnostics

```bash
xrouter -h                         # show all options
xrouter -debug                     # enable debug logging
xrouter -rc /path/to/rc            # specify config file path
xrouter -version                   # print version
xrouter check [-rc ...] [-json]    # offline config, ruleset, and named proxy validation
xrouter doctor [-rc ...] [-json]   # check permissions, FD limit, TPROXY, SO_MARK, DNS, and upstreams
```

## Configuration options

| Option | Description | Example |
|--------|-------------|---------|
| `listen` | Local listen address | `listen = mixed://127.0.0.1:7777`, `tproxy://0.0.0.0:7893`, `http://...`, or `socks5://...` |
| `tproxyMark` | Linux TPROXY outbound socket `SO_MARK` value | `tproxyMark = 255` |
| `tproxySniff` | Sniff TLS SNI / HTTP Host / QUIC Initial SNI on TPROXY connections | `tproxySniff = true` |
| `tproxySniffTimeout` | TPROXY initial packet sniff timeout | `tproxySniffTimeout = 150ms` |
| `proxy` | SOCKS5 / HTTP CONNECT parent proxy | `proxy = socks5://127.0.0.1:1080` or `proxy = http://user:pass@host:port` |
| `socksParent` | Legacy alias for SOCKS5 parent proxy | `socksParent = 127.0.0.1:1080` |
| `alwaysProxy` | Always route through default parent proxy | `alwaysProxy = true` |
| `ruleSet` | Custom routing ruleset (`direct`/`proxy`/`proxyN`/`block`, local or remote JSON/SRS) | `ruleSet = block https://example.com/ads.srs` |
| `ruleUpdateInterval` | Remote ruleset background update interval (`0` disables) | `ruleUpdateInterval = 24h` |
| `ruleCacheDir` | Local cache directory for remote rulesets | `ruleCacheDir = ~/.xrouter/rules` |
| `userPasswd` | Client auth (HTTP & SOCKS5) | `userPasswd = user:pass` |
| `allowedClient` | Allowed client IP/CIDR list | `allowedClient = 127.0.0.1, 192.168.1.0/24, ::1` |
| `tunnelAllowedPort` | Allowed TCP tunnel target ports (HTTP CONNECT / SOCKS5 CONNECT) | `tunnelAllowedPort = 80, 443` |
| `udpAllowedPort` | Allowed SOCKS5 UDP target ports (unrestricted by default; supports ranges and `all`) | `udpAllowedPort = 53, 443, 10000-20000` |
| `dialTimeout` | Dial timeout | `dialTimeout = 5s` |
| `readTimeout` | Read timeout | `readTimeout = 10s` |
| `raceDelay` | Staggered racing delay (`0` disables) | `raceDelay = 500ms` |
| `logFile` | Log file path | `logFile = /var/log/xrouter.log` |
| `detectSSLErr` | Detect direct TLS handshake anomalies & certificate alerts (default on) | `detectSSLErr = true` |
| `estimateTarget` | Timeout estimation target | `estimateTarget = connect.rom.miui.com/generate_204` |
| `webAddr` | Embedded Web dashboard address | `webAddr = 0.0.0.0:7778` |
| `webAuth` | Web dashboard Basic auth | `webAuth = admin:secret` |

### Remote Deployment (Single Binary)

The Web UI is embedded directly into the single `xrouter` binary with zero external dependencies:

1. **Direct launch** (Linux server, router, macOS, Windows):
   ```bash
   ./xrouter -rc ~/.xrouter/rc -web 0.0.0.0:7778 -webAuth admin:yourpassword
   ```
   Open `http://<remote-host-ip>:7778` in any browser to inspect live routing decisions and override domain policies.

2. **One-command Linux systemd install** (using [install-service.sh](script/install-service.sh) and [xrouter.service](doc/systemd/xrouter.service)):
   ```bash
   sudo ./script/install-service.sh --binary ./target/release/xrouter --proxy socks5://127.0.0.1:1080
   ```
   This installs `/usr/local/bin/xrouter`, initializes `/etc/xrouter/rc` with a generated `webAuth` password, and enables `xrouter.service` (`systemctl reload xrouter` reloads rules via `SIGHUP` without dropping connections).

## Manual direct/force-proxy lists

Place `direct` and `blocked` files in the config directory (auto-reloaded every 5s and on Unix `SIGHUP`). On Windows, use `direct.txt` and `blocked.txt`.

One domain per line:

- `example.com` matches `*.example.com`
- `com.hk`, `edu.cn` are handled as registered second-level domains
- `sub.example.com` matches exact subdomain

## How it works

1. Client request arrives at xRouter
2. xRouter checks manual overrides, custom rulesets, global policy, and learned statistics
3. Known reachable directly → connect straight to the target
4. Known unreachable directly → route through upstream parent proxy
5. Unknown → probe direct first (or race via `raceDelay`), falling back to parent proxy on failure and recording temporary status
6. Consistent direct successes → add domain to PAC
7. Repeated direct failures → route via parent proxy (with periodic low-frequency direct checks for recovery)

xRouter treats connection resets, connection timeouts, first-byte read timeouts, and direct TLS handshake anomalies as indicators of direct-path disruption.

## Tech stack

- **Language**: Rust (Edition 2021)
- **Runtime & Web**: Tokio, Axum 0.8, Reqwest 0.12, Socket2
- **Protocols**: HTTP Proxy, SOCKS5 (RFC 1928 TCP + UDP), Mixed, Linux TPROXY
- **Tests**: `cargo test`

## Limitations

- No HTTP response caching
- No HTTP pipelining

## Credits

xRouter evolved from [cow](https://github.com/cyfdecyf/cow) created by [@cyfdecyf](https://github.com/cyfdecyf). Deep appreciation to the original author and all contributors for their foundational design and work.
