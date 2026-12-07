# xRouter V1.0 Architecture & Design

xRouter is a Rust rewrite inspired by the original `cow` architecture designed by [@cyfdecyf](https://github.com/cyfdecyf).

## Async Request & Response Model

xRouter runs on Tokio's multi-threaded async runtime (`core` worker threads):

- For each accepted inbound client connection (HTTP, SOCKS5, Mixed, or TPROXY), a lightweight Tokio task handles protocol detection, client authentication, and routing decisions.
- For HTTP persistent connections, request parsing validates `Content-Length` / `Transfer-Encoding` boundaries strictly (rejecting conflicting headers or smuggling shapes), checks connection pool eligibility (`ConnPool`), and enables safe idle connection reuse across clients.
- For tunnelled streams (HTTP `CONNECT`, SOCKS5 `CONNECT`, TPROXY TCP), symmetric bidirectional relay (`tokio::io::copy_bidirectional`) bridges client and upstream sockets.

## Adaptive Routing & Safe Retry

- **Routing Priority**: Manual `block.sites` / `direct.sites` / `proxy.sites` overrides (supporting domains, IPs, and IPv4/IPv6 CIDRs) > ordered `ruleSet` rules (sing-box JSON / SRS) > built-in private IP & `.local`/`.lan` local-domain direct shortcuts > `alwaysProxy` > `SiteStat` learned history. No public domain lists are hardcoded in binary.
- **Direct Disruption & Replay**: For idempotent HTTP methods (`GET`/`HEAD`/`OPTIONS`, or `POST`/`PUT` before response bytes start when safe) and TLS ClientHello tunnels (excluding 0-RTT early data), connection resets, timeouts, plaintext injection on TLS ports, or suspicious TLS alerts trigger fallback to the upstream parent proxy without requiring the client to refresh.
- **Staggered Connection Racing (`raceDelay`)**: Unknown domains attempt direct connection first and start a parallel upstream dial if the direct attempt has not completed within `raceDelay`.

## Packet Sniffing & Rulesets

- **Zero-Dependency Sniffing**: Extracts hostnames from TLS ClientHello SNI, HTTP `Host` headers, and QUIC v1/v2 Initial packets (performing RFC 9001 HKDF-SHA256 + AES-128-GCM header/payload decryption purely in memory).
- **Atomic Rulesets**: Compiled Succinct Domain Tries and binary-searched IPv4/IPv6 CIDR tables are swapped atomically via `arc_swap::ArcSwap` on hot-reload or remote refresh, without blocking active connections.
