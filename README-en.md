# xRouter

xRouter is an intelligent HTTP / SOCKS5 / Mixed / TPROXY routing proxy server built in Rust. It automatically detects unreachable or disrupted direct connections and dynamically routes only affected traffic through upstream proxies, paired with custom rulesets and an embedded Web diagnostics dashboard.

Current version: V1.3 (`1.3.10`)

## Features

- **HTTP proxy mode** — standard HTTP proxy listener with built-in `/pac` auto-configuration endpoint
- **SOCKS5 listener mode** — native SOCKS5 server supporting TCP `CONNECT` and UDP `UDP ASSOCIATE` (QUIC/HTTP3 & generic UDP relay), authentication, port allowlists, and post-connect retry
- **Mixed listener mode** — auto-detects HTTP Proxy (including `/pac`) and SOCKS5 on a single port
- **Linux TPROXY mode** — native Linux `IP_TRANSPARENT` TCP + UDP transparent proxy with shared upstream `UDP ASSOCIATE` session pooling, built-in TLS SNI / HTTP Host / QUIC Initial SNI sniffing, and `SO_MARK` loop prevention
- **SOCKS5 / HTTP CONNECT upstreams** — supports both SOCKS5 and lightweight HTTP CONNECT parent proxies (with optional username/password auth), automatic failover, and per-ruleset named nodes (`proxy` / `proxy1` / `proxy2`)
- **Adaptive smart routing** — learns domain reachability automatically, switches dynamically between direct and upstream routes, and supports staggered `raceDelay` connection racing and live timeout calibration
- **PAC auto-generation** — domains verified as reachable directly are automatically added to PAC output
- **Built-in private network bypasses** — built-in direct shortcuts for private/loopback IPs and `.local`/`.lan` local hostnames, with all public rules controlled by `config.json` and `*.sites`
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

## Quickstart

### Build

```bash
# Build release binary (output: target/release/xrouter)
cargo build --release

# Run unit & integration tests
cargo test
```

### Configuration (Modular JSON Recommended)

On Unix, xRouter looks for `~/.xrouter/config.json` first and falls back to `~/.xrouter/rc` (on Windows, `config.json` alongside the binary then `rc.txt`). Standard JSON as well as JSONC (`//` and `/* ... */` comments + trailing commas) are supported alongside full backward compatibility with legacy `rc`.

```jsonc
{
  "inbounds": [
    { "type": "mixed", "listen": "127.0.0.1:7777" }
    // { "type": "tproxy", "listen": "0.0.0.0:7893" }
  ],
  "outbounds": {
    "default": ["socks5://127.0.0.1:1080"],
    "named": {
      // "proxy1": "http://user:pass@192.168.1.100:8080"
    }
  },
  "routing": {
    "quicPolicy": "allow",
    "alwaysProxy": false,
    "raceDelay": "500ms",
    "dialTimeout": "5s",
    "readTimeout": "5s",
    "ruleSets": [
      // { "name": "geosite-cn", "action": "direct", "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs" }
    ]
  },
  "tproxy": { "mark": 255, "sniff": true, "sniffTimeout": "150ms" },
  "web": { "listen": "127.0.0.1:7778", "auth": "admin:yourpassword", "sessionTtl": "7d" }
}
```

See [doc/sample-config/config.json](doc/sample-config/config.json) for a complete 8-module template. To migrate an existing `rc` file:

```bash
xrouter migrate -c ~/.xrouter/rc -out ~/.xrouter/config.json
```

### Run

```bash
./target/release/xrouter &
```

PAC URL: `http://<listen address>/pac`

### CLI options & diagnostics

```bash
xrouter -h                                  # show all options
xrouter -debug                              # enable debug logging
xrouter -c /path/to/config.json             # specify config file path (-rc / --config also accepted)
xrouter -version                            # print version
xrouter check [-c ...] [-json]              # offline config, ruleset, and named proxy validation
xrouter doctor [-c ...] [-json]             # check permissions, FD limit, TPROXY, SO_MARK, DNS, and upstreams
xrouter migrate [-c ...] [-out ...] [-force] # convert legacy rc into modular config.json
```

## Configuration options

| Option | Description | Example |
|--------|-------------|---------|
| `listen` | Local listen address | `listen = mixed://127.0.0.1:7777`, `tproxy://0.0.0.0:7893`, `http://...`, or `socks5://...` |
| `tproxyMark` | Linux TPROXY outbound socket `SO_MARK` value | `tproxyMark = 255` |
| `tproxySniff` | Sniff TLS SNI / HTTP Host / QUIC Initial SNI on TPROXY connections | `tproxySniff = true` |
| `routing.quicPolicy` / `quicPolicy` | UDP inbound QUIC policy (default `allow`) | `allow` / `block-proxy` / `block-all` |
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
| `web.listen` / `webAddr` | Embedded Web dashboard address | `"127.0.0.1:7778"` |
| `web.auth` / `webAuth` | Web dashboard login credentials (supports 7-day WebUI cookie login and HTTP Basic Auth) | `"admin:secret"` |
| `web.sessionTtl` / `webSessionTtl` | WebUI session cookie lifetime (`d`/`h`/`m`/`s`, default `7d`) | `"7d"` |

### Remote Deployment (Single Binary)

The Web UI is embedded directly into the single `xrouter` binary with zero external dependencies:

1. **Direct launch** (Linux server, router, macOS, Windows):
   ```bash
   ./xrouter -c ~/.xrouter/config.json -web 0.0.0.0:7778 -webAuth admin:yourpassword
   ```
   Open `http://<remote-host-ip>:7778` in any browser (sign in once for 7 days by default) to inspect live routing decisions and override domain policies.

2. **One-command Linux systemd install** (using [install-service.sh](script/install-service.sh) and [xrouter.service](doc/systemd/xrouter.service)):
   ```bash
   sudo ./script/install-service.sh --binary ./target/release/xrouter --proxy socks5://127.0.0.1:1080
   ```
   This installs `/usr/local/bin/xrouter`, initializes `/etc/xrouter/rc` with a generated `webAuth` password, and enables `xrouter.service` (`systemctl reload xrouter` reloads rules via `SIGHUP` without dropping connections).

### TPROXY UDP associations and counters

Starting with 1.3.6, each flow stays on a shared or dedicated SOCKS5 UDP association for each proxy route. Sniffed domain names use dedicated associations. IP destinations may share an association with exact IP and port matching. Retired destinations remain reserved on that pool so delayed replies cannot reach a new client. New flows use dedicated associations for conflicts or when the pool reaches 256 destinations. After control connection loss, subsequent traffic triggers reconnection. Dedicated associations may increase TCP control connection and UDP socket usage.

The dashboard separates rule blocks, port and loop prevention, QUIC policy drops, UDP errors and reply failures. For compatibility, `runtime.udpDroppedPackets` remains the sum of `udpRuleBlockedPackets`, `udpPolicyRejectedPackets`, `udpLimitRejected` and `udpErrorPackets`. It excludes QUIC policy drops and reply send failures. Unmatched TPROXY replies count as errors under `udpDropsByReason.tproxyUnmatched`.

### Rule updates and recovery in 1.3.10

Existing configurations work without changes. Remote updates require a complete HTTP 200 response and reject HTTPS redirects to HTTP. Downloads are limited to 32 MiB and decompressed SRS data to 64 MiB. Empty rule sets, sets without usable conditions and corrupt SRS streams are rejected. To disable a set, remove it from the configuration and restart.

A timeout during preparation discards the pending batch. Publication is independent per set. Failed updates retain the previous rules while other sets can succeed. When caching is enabled, new content must reach disk before activation. Without a usable initial file, the set remains unloaded. Identical remote content reuses compiled rules and preserves the DNS cache. The manual update endpoint `/api/rulesets/update` reports the failure count in `failed` and details in `ruleSets[].lastError`.

If the primary file is missing or invalid, remote caches, site statistics and fault summaries can recover from a validated sibling `.bak` file. Recovery does not overwrite manually maintained local rules. Writes use same-directory temporary files and atomic replacement per file. Unix files are created with mode `0600` and existing destinations must be regular files. Allow disk space for backups and temporary files. Failed fault writes are retried on the next flush.

### Process monitoring in 1.3.9

With the dashboard enabled, all viewers share one process sample every two seconds. External monitors should read `runtime.resources` from `/api/status`. The legacy coroutine, heap and GC fields have been removed. No configuration changes are required.

- `cpuPercent` uses 100% per fully occupied logical CPU and can exceed 100%. The first CPU reading and unavailable values return `null` and display as “—”. The dashboard flags a delay when `sampleAgeMs` exceeds 6000.
- On Linux and macOS, `rssBytes` and `peakRssBytes` report current and peak resident memory, displayed in MiB. Linux reads memory and OS thread counts from `/proc/self/status`.
- The dashboard compares `openFds` with the soft limit `fdLimit` and highlights usage in amber at 80% and red at 90%.
- `threads` counts OS threads. Each status request reads `tokioWorkers` and `tokioTasks` from Tokio for the worker count and live task count.

The DNS panel shows `dns.idleConnections`. The reuse rate divides `reusedStreamResponses` by the sum of that counter and `freshStreamResponses`. Only validated TCP, DoT and DoH replies count.

### Concurrency limits in 1.3.8

The optional top-level `limits` object sits alongside `routing` and `dns`. These are the defaults. Each field accepts integers from 1 to 65535. Legacy rc files accept the same individual names, for example `maxTcpConnections = 4096`. Restart after editing.

```json
{
  "limits": {
    "maxTcpConnections": 4096,
    "maxTcpConnectionsPerClient": 512,
    "maxPendingHandshakes": 256,
    "maxPendingHandshakesPerClient": 64,
    "maxUdpFlows": 512,
    "maxUdpFlowsPerClient": 256,
    "maxDnsQueries": 512
  }
}
```

- HTTP, Mixed, SOCKS5 and TPROXY share TCP and pending handshake quotas. Handshakes include waiting for the Mixed first byte, initial HTTP headers, SOCKS5 negotiation and address parsing, and TPROXY sniffing. After the handshake only the TCP slot remains. Excess new connections are closed.
- Each TPROXY UDP flow and each SOCKS5/Mixed UDP association occupies one UDP slot. The control connection also occupies a TCP slot. New flows are rejected at capacity. Existing flows remain active until closed or expired.
- Both global and per-IP limits apply. IPv4 and IPv4-mapped IPv6 sources share quotas. Clients behind NAT or a forwarding proxy may share one visible IP.
- `maxDnsQueries` caps concurrent foreground queries across UDP and TCP. The per-IP rate limit remains `dns.maxQueriesPerSecond`. Separate caps of 256 DNS TCP connections and 16 background refreshes still apply. Web management and upstream connections do not count against proxy ingress limits.
- The dashboard shows usage, global limits and rejection reasons. `runtime.udpLimitRejected` counts rejected packets for new TPROXY flows and rejected SOCKS5 association attempts. Resetting counters preserves active reservations.

### UDP inbound QUIC policy

Starting with 1.3.5, the default is `allow` on both direct and proxy routes. Explicit settings remain in effect. `block-proxy` drops recognized QUIC on forced, named and learned proxy routes, including routes with direct fallback. `block-all` also drops recognized QUIC on direct routes. Explicit block rules take precedence. Restart after changing the setting.

Detection uses QUIC v1/v2 Initial packets with CRYPTO data, regardless of port. With sniffing disabled, routing uses the original IP. Flows without a recognizable Initial may pass. Drops are silent and counted in `runtime.quicBlockedPackets`. Clients may take time to retry over TCP or fail without fallback. SOCKS5 and Mixed UDP ASSOCIATE use the requested domain or IP and drop only recognized QUIC Initial packets. HTTP CONNECT uses TCP only. Built-in DNS is unaffected. Legacy `tproxy.quicPolicy` and rc `tproxyQuicPolicy` apply to all these UDP inbounds.

## Manual direct / proxy / block site lists (`.sites`)

Place `direct.sites`, `proxy.sites`, and `block.sites` files in the config directory (auto-reloaded every 5s and on Unix `SIGHUP`).

One entry per line (domain, IP, or IPv4/IPv6 CIDR):

- `example.com` matches `*.example.com`
- `com.hk`, `edu.cn` are handled as registered second-level domains
- `sub.example.com` or exact IP matches exact entry
- CIDR ranges such as `10.20.0.0/16` or `2408:8000::/20` match any IP in range

## How it works

1. Client request arrives at xRouter
2. xRouter checks manual overrides (`block.sites`/`direct.sites`/`proxy.sites`), custom rulesets in `config.json`, built-in private IP & `.local`/`.lan` direct shortcuts, `alwaysProxy`, and learned statistics (no hardcoded public domain lists in binary)
3. Known reachable directly → connect straight to the target
4. Known unreachable directly → route through upstream parent proxy
5. Unknown → probe direct first (or race via `raceDelay`), falling back to parent proxy on failure and recording temporary status
6. Consistent direct successes → add domain to PAC
7. Repeated direct failures → route via parent proxy (with periodic low-frequency direct checks for recovery)

xRouter treats connection resets, connection timeouts, first-byte read timeouts, and direct TLS handshake anomalies as indicators of direct-path disruption.

## Built-in Anti-Leak Routing DNS (`dns` module)

Enable the `"dns"` module in `config.json` to run a dual-protocol (**UDP + TCP**) local DNS server supporting `127.0.0.1`, `0.0.0.0`, `::`, and custom ports:

```json
"dns": {
  "enabled": true,
  "listen": "0.0.0.0",
  "port": 53,
  "protocols": ["udp", "tcp"],
  "timeout": "3s",
  "blockResponse": "nxdomain",
  "bootstrap": "223.5.5.5:53",
  "servers": {
    "direct": [
      { "address": "https://dns.alidns.com/dns-query", "detour": "direct", "strategy": "prefer_ipv4" }
    ],
    "proxy": [
      { "address": "https://dns.google/dns-query", "detour": "proxy", "strategy": "ipv4_only" },
      { "address": "tls://1.1.1.1:853", "sni": "cloudflare-dns.com", "detour": "proxy", "strategy": "ipv4_only" }
    ],
    "default": [
      { "address": "https://dns.alidns.com/dns-query", "detour": "direct", "strategy": "prefer_ipv4" }
    ]
  },
  "cache": {
    "enabled": true,
    "capacity": 4096,
    "minTtl": "10s",
    "maxTtl": "3600s",
    "negativeTtl": "60s",
    "serveStale": true
  }
}
```

- **Upstream protocols, per-server `detour`, and query strategy**: Supports `https://` (DoH), `tls://` (DoT), `tcp://`, and `udp://` with optional `sni`/`serverName`, `bootstrap` resolvers, per-server `detour` (`"direct"`, `"proxy"`, a named proxy such as `"proxy1"`, or `"follow"` to follow the matched rule's named proxy), and per-server IP family `strategy` (`"ipv4_only"`, `"ipv6_only"`, `"prefer_ipv4"`, `"prefer_ipv6"`, or top-level `dns.strategy` default).
- **Strict anti-DNS-leak routing**: Shares routing evaluation (`direct`, `proxy`, `block`, `ruleSet`, private/local bypass, `alwaysProxy`) with the proxy core. Proxied domains only query `servers.proxy` -> `servers.default`, **never fall back to `servers.direct` or `/etc/resolv.conf`**, strip EDNS Client Subnet (ECS) on proxy queries, and return `SERVFAIL` on upstream failure.
- **DNS cache**: Built-in LRU cache with Singleflight request coalescing, automatic remaining-TTL rewrite, positive/negative caching, `serveStale`, and automatic invalidation on rule reloads or Web UI overrides.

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

### DNS request validation

The built-in DNS service validates UDP and TCP requests before routing. It supports standard single-question IN queries with an optional EDNS(0) OPT record. Malformed, URL-shaped or unsupported requests are silently dropped over UDP or disconnected over TCP and counted separately in `dns.rejectedQueries`. Valid .lan and DNS-SD queries still follow routing rules.

For direct and default routes, names ending in `.lan` (including service discovery and search suffix queries) use only direct resolvers configured by local or private IP in the selected group. To resolve names such as `printer.lan`, configure your LAN resolver in `servers.direct`. Without an eligible resolver, xRouter immediately returns NOERROR with an empty answer. Explicit proxy and block routes are unchanged.

### DNS access and cache protection in 1.3.7

The DNS listener defaults to loopback, private IPv4, IPv6 ULA and link-local clients. `dns.allowedClients` accepts IP addresses and CIDRs independently of proxy authentication. An explicit list replaces the defaults and an empty list denies everyone. Include the actual IPv6 prefix or VPN subnet when needed. A forwarder counts as a single source. Merge the following example into the existing DNS object and restart.

```json
{
  "allowedClients": ["127.0.0.1", "::1", "192.168.1.0/24"],
  "maxQueriesPerSecond": 300
}
```

UDP and TCP share the default limit of 300 queries per source IP per second. Each fixed one-second window tracks up to 4096 addresses and rejects new sources when full. Set the limit to 0 to disable rate limiting while keeping the allowlist. Rejections drop UDP datagrams or close TCP sessions. The dashboard reports access denials, rate limits, overload, invalid replies and background refreshes.

Upstream validation checks transaction IDs, flags, question names, types, classes and record boundaries. Truncated UDP answers trigger TCP retry on the same route. SOCKS5 checks the relay and the encapsulated endpoint. For named resolvers the relay can return a resolved IP without a local DNS lookup. DNSSEC signature verification is outside these checks.

Queries with EDNS options bypass shared caching and request coalescing. Zero-TTL answers and messages above 16 KiB bypass cache storage. With `serveStale`, at most 16 background refreshes run concurrently and each entry starts at most one every five seconds. Cache invalidation prevents earlier lookups from repopulating it.

### DNS connection reuse

DoH (HTTP/1.1 keep-alive), DoT, and TCP DNS automatically reuse connections, isolated by DNS endpoint, TLS identity, and effective outbound route. Each connection serves one outstanding query. The pool retains up to 8 idle connections per key and 64 globally, expiring after 30 seconds of inactivity. Ordinary DNS queries retry once over a fresh connection on the same route if a reused connection fails. Rule reloads, network resets, and preferred-proxy changes invalidate pooled connections. No additional configuration is required.
