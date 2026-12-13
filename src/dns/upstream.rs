use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use crate::config::{parse_dns_server_address, DnsProto, DnsServerConfig, DnsStrategy};
use crate::dns::cache::{CacheLookup, DnsCacheKey};
use crate::dns::router::{select_servers_for_plan, DnsRoutePlan, DnsUpstreamGroup};
use crate::dns::wire::{
    build_nodata_response, extract_response_meta, response_has_answer_type,
    strip_edns_client_subnet, validate_response, DnsQuestion,
};
use crate::error::{CowError, Result};
use crate::inbound::socks5_udp::{encode_socks_udp_packet, parse_socks_udp_packet, unmap_sockaddr};
use crate::state::AppState;
use crate::upstream::socket::{
    build_dns_query, connect_tcp_with_mark, listen_outbound_udp, parse_dns_ips,
    resolve_outbound_udp_addr,
};
use crate::upstream::AsyncStream;
use crate::url::{join_host_port, Url};

const MAX_DNS_MSG_LEN: usize = 65535;
const MAX_DOH_HTTP_HDR_BYTES: usize = 16 * 1024;
const MAX_DOH_BODY_BYTES: usize = 65535;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectiveDetour {
    Direct,
    DefaultProxy,
    NamedProxy(String),
}

impl EffectiveDetour {
    pub fn label(&self) -> String {
        match self {
            EffectiveDetour::Direct => "direct".into(),
            EffectiveDetour::DefaultProxy => "proxy".into(),
            EffectiveDetour::NamedProxy(n) => n.clone(),
        }
    }
}

#[allow(deprecated)]
pub fn build_dns_tls_connector() -> Arc<TlsConnector> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("rustls default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(TlsConnector::from(Arc::new(cfg)))
}

pub fn resolve_effective_detour(
    server: &DnsServerConfig,
    group: DnsUpstreamGroup,
    rule_proxy_name: &str,
    always_proxy: bool,
    has_default_parent: bool,
) -> EffectiveDetour {
    match server.detour.as_str() {
        "direct" => EffectiveDetour::Direct,
        "proxy" => EffectiveDetour::DefaultProxy,
        "follow" => {
            if !rule_proxy_name.is_empty() {
                EffectiveDetour::NamedProxy(rule_proxy_name.to_string())
            } else {
                EffectiveDetour::DefaultProxy
            }
        }
        "" => match group {
            DnsUpstreamGroup::Direct => EffectiveDetour::Direct,
            DnsUpstreamGroup::Proxy => EffectiveDetour::DefaultProxy,
            DnsUpstreamGroup::Default => {
                if always_proxy && has_default_parent {
                    EffectiveDetour::DefaultProxy
                } else {
                    EffectiveDetour::Direct
                }
            }
            DnsUpstreamGroup::Block => EffectiveDetour::Direct,
        },
        other => EffectiveDetour::NamedProxy(other.to_string()),
    }
}

fn bootstrap_qtypes(strategy: DnsStrategy) -> &'static [u16] {
    match strategy {
        DnsStrategy::Ipv4Only => &[1],
        DnsStrategy::Ipv6Only => &[28],
        DnsStrategy::PreferIpv6 => &[28, 1],
        DnsStrategy::Default | DnsStrategy::PreferIpv4 => &[1, 28],
    }
}

async fn resolve_via_bootstrap(
    host: &str,
    bootstrap: &str,
    strategy: DnsStrategy,
    timeout: Duration,
    tproxy_mark: i32,
) -> Result<IpAddr> {
    let (proto, bs_host, bs_port, _) = parse_dns_server_address(bootstrap)?;
    let bs_ip: IpAddr = bs_host
        .parse()
        .map_err(|_| CowError::Message(format!("dns.bootstrap must be IP, got {bs_host:?}")))?;
    let bs_addr = SocketAddr::new(bs_ip, bs_port);

    for &qtype in bootstrap_qtypes(strategy) {
        let query = build_dns_query(host, qtype);
        let resp = match proto {
            DnsProto::Udp => query_udp_direct_raw(bs_addr, &query, timeout, tproxy_mark, None).await,
            DnsProto::Tcp => {
                let mut stream = connect_tcp_with_mark(&bs_addr.to_string(), timeout, tproxy_mark)
                    .await
                    .map_err(CowError::Io)?;
                exchange_dns_tcp(&mut stream, &query, timeout).await
            }
            _ => {
                return Err(CowError::Message(
                    "dns.bootstrap only supports udp:// or tcp://".into(),
                ))
            }
        };
        if let Ok(wire) = resp {
            if !validate_response(&query, &wire).is_ok_and(|m| !m.tc && m.rcode == 0) {
                continue;
            }
            let mut ips = Vec::new();
            parse_dns_ips(&wire, &mut ips);
            if let Some(ip) = ips.into_iter().next() {
                return Ok(ip);
            }
        }
    }

    Err(CowError::Message(format!(
        "bootstrap DNS failed to resolve {host:?}"
    )))
}

async fn resolve_direct_dns_host(
    host: &str,
    bootstrap: &str,
    strategy: DnsStrategy,
    timeout: Duration,
    tproxy_mark: i32,
) -> Result<IpAddr> {
    let clean = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(ip);
    }
    if !bootstrap.is_empty() {
        return resolve_via_bootstrap(clean, bootstrap, strategy, timeout, tproxy_mark).await;
    }
    let sa = tokio::time::timeout(timeout, resolve_outbound_udp_addr(clean, 0, tproxy_mark))
        .await
        .map_err(|_| CowError::Message(format!("DNS resolve timeout for {clean}")))?
        .map_err(CowError::Io)?;
    Ok(sa.ip())
}

async fn open_dns_tcp_stream(
    state: &AppState,
    server: &DnsServerConfig,
    detour: &EffectiveDetour,
    timeout: Duration,
) -> Result<Box<dyn AsyncStream>> {
    match detour {
        EffectiveDetour::Direct => {
            let ip = resolve_direct_dns_host(
                &server.host,
                &state.config.dns.bootstrap,
                server.effective_strategy(state.config.dns.strategy),
                timeout,
                state.config.tproxy_mark,
            )
            .await?;
            let addr = join_host_port(&ip.to_string(), &server.port.to_string());
            let s = connect_tcp_with_mark(&addr, timeout, state.config.tproxy_mark)
                .await
                .map_err(CowError::Io)?;
            Ok(Box::new(s))
        }
        EffectiveDetour::DefaultProxy => {
            let mut url = Url::default();
            url.parse_host_port(&join_host_port(&server.host, &server.port.to_string()));
            let (stream, _) = state
                .parents
                .connect(
                    &url,
                    state.config.tproxy_mark,
                    &state.timeouts,
                    &state.faults,
                )
                .await?;
            Ok(stream)
        }
        EffectiveDetour::NamedProxy(name) => {
            let mut url = Url::default();
            url.parse_host_port(&join_host_port(&server.host, &server.port.to_string()));
            let (stream, _) = state
                .parents
                .connect_rule_proxy(
                    name,
                    &url,
                    state.config.tproxy_mark,
                    &state.timeouts,
                    &state.faults,
                )
                .await?;
            Ok(stream)
        }
    }
}

fn matches_resolver(server: &DnsServerConfig, host: &str, port: u16) -> bool {
    if server.port != port { return false; }
    match (server.host.parse::<IpAddr>(), host.parse::<IpAddr>()) {
        (Ok(expected), Ok(actual)) => expected.to_canonical() == actual.to_canonical(),
        (Ok(_), Err(_)) => false,
        // A named destination is resolved by the remote SOCKS server. Its
        // dedicated association may return an IP instead of the original name.
        (Err(_), Ok(_)) => true,
        (Err(_), Err(_)) => server.host.trim_end_matches('.').eq_ignore_ascii_case(host.trim_end_matches('.')),
    }
}

fn invalid_reply(stats: Option<&super::DnsStats>) {
    if let Some(stats) = stats {
        stats.invalid_responses.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

pub(crate) async fn query_udp_direct_raw(
    dst: SocketAddr,
    query: &[u8],
    timeout: Duration,
    tproxy_mark: i32,
    stats: Option<&super::DnsStats>,
) -> Result<Vec<u8>> {
    let bind_addr = if dst.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let udp = listen_outbound_udp(bind_addr, tproxy_mark)
        .await
        .map_err(CowError::Io)?;
    udp.send_to(query, dst).await.map_err(CowError::Io)?;
    let expected_dst = unmap_sockaddr(dst);
    let mut buf = vec![0u8; MAX_DNS_MSG_LEN];

    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(CowError::Message("dns udp query timeout".into()));
        }
        let (n, from) = tokio::time::timeout(rem, udp.recv_from(&mut buf))
            .await
            .map_err(|_| CowError::Message("dns udp query timeout".into()))?
            .map_err(CowError::Io)?;
        if unmap_sockaddr(from) != expected_dst || validate_response(query, &buf[..n]).is_err() {
            invalid_reply(stats);
            continue;
        }
        if buf[2] & 2 != 0 {
            let mut stream = crate::upstream::socket::connect_resolved([dst], timeout, tproxy_mark)
                .await.map_err(CowError::Io)?;
            let full = exchange_dns_tcp(&mut stream, query, timeout).await?;
            if !validate_response(query, &full).is_ok_and(|m| !m.tc) {
                invalid_reply(stats);
                return Err(CowError::Message("invalid DNS TCP fallback response".into()));
            }
            return Ok(full);
        }
        return Ok(buf[..n].to_vec());
    }
}

async fn query_udp_via_proxy(
    state: &AppState,
    server: &DnsServerConfig,
    detour: &EffectiveDetour,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let assoc = match detour {
        EffectiveDetour::DefaultProxy => {
            state
                .parents
                .associate_udp(state.config.tproxy_mark, &state.timeouts, &state.faults)
                .await?
        }
        EffectiveDetour::NamedProxy(name) => {
            state
                .parents
                .associate_rule_proxy_udp(
                    name,
                    state.config.tproxy_mark,
                    &state.timeouts,
                    &state.faults,
                )
                .await?
        }
        EffectiveDetour::Direct => unreachable!(),
    };

    let bind_addr = if assoc.relay_addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let udp = listen_outbound_udp(bind_addr, state.config.tproxy_mark)
        .await
        .map_err(CowError::Io)?;
    let pkt = encode_socks_udp_packet(&server.host, server.port, query)?;
    udp.send_to(&pkt, assoc.relay_addr)
        .await
        .map_err(CowError::Io)?;

    let exp_relay = unmap_sockaddr(assoc.relay_addr);
    let mut buf = vec![0u8; MAX_DNS_MSG_LEN];
    let deadline = tokio::time::Instant::now() + timeout;

    let _keep_ctrl_alive = &assoc.ctrl_conn;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(CowError::Message("dns socks5 udp query timeout".into()));
        }
        let (n, from) = tokio::time::timeout(rem, udp.recv_from(&mut buf))
            .await
            .map_err(|_| CowError::Message("dns socks5 udp query timeout".into()))?
            .map_err(CowError::Io)?;
        if unmap_sockaddr(from) != exp_relay {
            invalid_reply(Some(&state.dns.stats));
            continue;
        }
        let Ok((host, port, payload)) = parse_socks_udp_packet(&buf[..n]) else {
            invalid_reply(Some(&state.dns.stats));
            continue;
        };
        if !matches_resolver(server, &host, port) || validate_response(query, payload).is_err() {
            invalid_reply(Some(&state.dns.stats));
            continue;
        }
        return Ok(payload.to_vec());
    }
}

async fn exchange_dns_tcp<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    if query.len() > MAX_DNS_MSG_LEN {
        return Err(CowError::Message("dns query too large for TCP".into()));
    }
    let len_hdr = (query.len() as u16).to_be_bytes();
    tokio::time::timeout(timeout, async {
        stream.write_all(&len_hdr).await?;
        stream.write_all(query).await?;
        stream.flush().await?;

        let mut rlen_buf = [0u8; 2];
        stream.read_exact(&mut rlen_buf).await?;
        let rlen = u16::from_be_bytes(rlen_buf) as usize;
        if rlen < 12 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "dns tcp reply shorter than 12 bytes",
            ));
        }
        let mut resp = vec![0u8; rlen];
        stream.read_exact(&mut resp).await?;
        Ok(resp)
    })
    .await
    .map_err(|_| CowError::Message("dns tcp exchange timeout".into()))?
    .map_err(CowError::Io)
}

async fn exchange_doh_http<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    server: &DnsServerConfig,
    query: &[u8],
    timeout: Duration,
) -> Result<(Vec<u8>, bool)> {
    let host_hdr = if server.port == 443 {
        if server.host.contains(':') {
            format!("[{}]", server.host)
        } else {
            server.host.clone()
        }
    } else {
        join_host_port(&server.host, &server.port.to_string())
    };
    let req_head = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         Content-Type: application/dns-message\r\n\
         Accept: application/dns-message\r\n\
         Content-Length: {}\r\n\
         Connection: keep-alive\r\n\r\n",
        server.path,
        query.len()
    );

    tokio::time::timeout(timeout, async {
        stream.write_all(req_head.as_bytes()).await?;
        stream.write_all(query).await?;
        stream.flush().await?;

        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let hdr_end = loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(CowError::Message(
                    "unexpected EOF reading DoH response".into(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = find_double_crlf(&buf) {
                break pos;
            }
            if buf.len() > MAX_DOH_HTTP_HDR_BYTES {
                return Err(CowError::Message("DoH response headers too large".into()));
            }
        };

        let mut hdrs = [httparse::EMPTY_HEADER; 32];
        let mut resp = httparse::Response::new(&mut hdrs);
        match resp.parse(&buf[..hdr_end]) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => return Err(CowError::Message("malformed DoH HTTP response".into())),
        }
        let code = resp.code.unwrap_or(0);
        if code != 200 {
            return Err(CowError::Message(format!("DoH HTTP status {code}")));
        }

        let mut reusable = resp.version == Some(1);
        let mut content_len: Option<usize> = None;
        let mut chunked = false;
        for h in resp.headers.iter() {
            let val = String::from_utf8_lossy(h.value);
            if h.name.eq_ignore_ascii_case("content-length") {
                let len = val
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| CowError::Message("invalid DoH Content-Length".into()))?;
                if content_len.is_some_and(|old| old != len) {
                    return Err(CowError::Message("conflicting DoH Content-Length".into()));
                }
                content_len = Some(len);
            } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                if !val.trim().eq_ignore_ascii_case("chunked") || chunked {
                    return Err(CowError::Message(
                        "unsupported DoH Transfer-Encoding".into(),
                    ));
                }
                chunked = true;
            } else if h.name.eq_ignore_ascii_case("connection")
                && val
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("close"))
            {
                reusable = false;
            }
        }

        if chunked && content_len.is_some() {
            return Err(CowError::Message("ambiguous DoH response framing".into()));
        }
        let mut body = buf[hdr_end..].to_vec();
        if chunked {
            loop {
                if let Some((decoded, consumed)) = try_decode_chunked(&body)? {
                    return Ok((decoded, reusable && consumed == body.len()));
                }
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Err(CowError::Message(
                        "unexpected EOF in chunked DoH body".into(),
                    ));
                }
                body.extend_from_slice(&tmp[..n]);
                if body.len() > MAX_DOH_BODY_BYTES + 4096 {
                    return Err(CowError::Message("DoH chunked body too large".into()));
                }
            }
        } else if let Some(cl) = content_len {
            if cl > MAX_DOH_BODY_BYTES {
                return Err(CowError::Message("DoH Content-Length exceeds limit".into()));
            }
            while body.len() < cl {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Err(CowError::Message("truncated DoH response body".into()));
                }
                body.extend_from_slice(&tmp[..n]);
            }
            reusable &= body.len() == cl;
            body.truncate(cl);
            Ok((body, reusable))
        } else {
            loop {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
                if body.len() > MAX_DOH_BODY_BYTES {
                    return Err(CowError::Message("DoH body too large".into()));
                }
            }
            Ok((body, false))
        }
    })
    .await
    .map_err(|_| CowError::Message("DoH request timeout".into()))?
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn try_decode_chunked(raw: &[u8]) -> Result<Option<(Vec<u8>, usize)>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    loop {
        let Some(crlf_rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let line = std::str::from_utf8(&raw[pos..pos + crlf_rel])
            .map_err(|_| CowError::Message("invalid chunk header".into()))?;
        let hex_part = line.split(';').next().unwrap_or("").trim();
        let sz = usize::from_str_radix(hex_part, 16)
            .map_err(|_| CowError::Message("invalid chunk size".into()))?;
        pos += crlf_rel + 2;
        if sz == 0 {
            // Consume all trailers and the final empty line before reusing the stream.
            loop {
                let Some(end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
                    return Ok(None);
                };
                pos += end + 2;
                if end == 0 {
                    return Ok(Some((out, pos)));
                }
            }
        }
        if sz > MAX_DOH_BODY_BYTES.saturating_sub(out.len()) {
            return Err(CowError::Message("DoH decoded body too large".into()));
        }
        if raw.len() < pos + sz + 2 {
            return Ok(None);
        }
        if &raw[pos + sz..pos + sz + 2] != b"\r\n" {
            return Err(CowError::Message("invalid DoH chunk terminator".into()));
        }
        out.extend_from_slice(&raw[pos..pos + sz]);
        if out.len() > MAX_DOH_BODY_BYTES {
            return Err(CowError::Message("DoH decoded body too large".into()));
        }
        pos += sz + 2;
    }
}

async fn query_single_server(
    state: &AppState,
    tls: &TlsConnector,
    server: &DnsServerConfig,
    detour: &EffectiveDetour,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    match server.proto {
        DnsProto::Udp => match detour {
            EffectiveDetour::Direct => {
                let ip = resolve_direct_dns_host(
                    &server.host,
                    &state.config.dns.bootstrap,
                    server.effective_strategy(state.config.dns.strategy),
                    timeout,
                    state.config.tproxy_mark,
                )
                .await?;
                let dst = SocketAddr::new(ip, server.port);
                query_udp_direct_raw(dst, query, timeout, state.config.tproxy_mark, Some(&state.dns.stats)).await
            }
            EffectiveDetour::DefaultProxy | EffectiveDetour::NamedProxy(_) => {
                let wire = query_udp_via_proxy(state, server, detour, query, timeout).await?;
                if wire[2] & 2 == 0 { return Ok(wire); }
                let mut tcp = server.clone();
                tcp.proto = DnsProto::Tcp;
                query_pooled_stream(state, tls, &tcp, detour, query, timeout).await
            }
        },
        DnsProto::Tcp | DnsProto::Tls | DnsProto::Https => {
            query_pooled_stream(state, tls, server, detour, query, timeout).await
        }
    }
}

// Include TLS identity and effective route, so direct and named proxies never share streams.
fn connection_key(server: &DnsServerConfig, detour: &EffectiveDetour) -> String {
    format!(
        "{:?}|{:?}|{}|{:?}|{:?}|{:?}",
        server.proto, server.host, server.port, server.path, server.server_name, detour
    )
}

async fn query_pooled_stream(
    state: &AppState,
    tls: &TlsConnector,
    server: &DnsServerConfig,
    detour: &EffectiveDetour,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let key = connection_key(server, detour);
    let pool = &state.dns.connections;
    let (generation, mut cached) = pool.take(&key);
    let reused = cached.is_some();
    for attempt in 0..2 {
        let mut stream = if let Some(stream) = cached.take() {
            stream
        } else {
            let stream = open_dns_tcp_stream(state, server, detour, timeout).await?;
            if server.proto == DnsProto::Tcp {
                stream
            } else {
                let name = if server.server_name.is_empty() {
                    &server.host
                } else {
                    &server.server_name
                };
                let sni = ServerName::try_from(name.clone())
                    .map_err(|_| CowError::Message(format!("invalid TLS serverName {name:?}")))?;
                let stream = tokio::time::timeout(timeout, tls.connect(sni, stream))
                    .await
                    .map_err(|_| CowError::Message("DNS TLS handshake timeout".into()))?
                    .map_err(CowError::Io)?;
                Box::new(stream) as Box<dyn AsyncStream>
            }
        };
        let result = if server.proto == DnsProto::Https {
            exchange_doh_http(&mut stream, server, query, timeout).await
        } else {
            exchange_dns_tcp(&mut stream, query, timeout)
                .await
                .map(|r| (r, true))
        };
        match result {
            Ok((response, reusable)) => {
                if !validate_response(query, &response).is_ok_and(|meta| !meta.tc) {
                    invalid_reply(Some(&state.dns.stats));
                    return Err(CowError::Message("invalid DNS upstream response".into()));
                }
                // Only count validated replies. A stale socket that needed
                // a fresh retry did not actually serve the query.
                let counter = if reused && attempt == 0 {
                    &state.dns.stats.reused_stream_responses
                } else {
                    &state.dns.stats.fresh_stream_responses
                };
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if reusable {
                    pool.put(key, generation, stream);
                }
                return Ok(response);
            }
            // An idle peer may have closed the connection. Retry once on a fresh
            // connection via the same route; never return a partial stream to the pool.
            Err(_)
                if reused
                    && attempt == 0
                    && query.get(2).is_some_and(|flags| flags & 0x78 == 0) =>
            {
                continue
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

#[allow(clippy::too_many_arguments)]
async fn query_with_strategy(
    state: &AppState,
    tls: &TlsConnector,
    plan: &DnsRoutePlan,
    srv: &DnsServerConfig,
    detour: &EffectiveDetour,
    eff_strategy: DnsStrategy,
    q: &DnsQuestion,
    raw_query: &[u8],
    wire_query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    if q.qclass == 1 && (q.qtype == 1 || q.qtype == 28) {
        match eff_strategy {
            DnsStrategy::Ipv4Only if q.qtype == 28 => {
                return Ok(build_nodata_response(raw_query, q));
            }
            DnsStrategy::Ipv6Only if q.qtype == 1 => {
                return Ok(build_nodata_response(raw_query, q));
            }
            DnsStrategy::PreferIpv4 if q.qtype == 28 => {
                return query_prefer_family(
                    state, tls, plan, srv, detour, q, raw_query, wire_query, 1, timeout,
                )
                .await;
            }
            DnsStrategy::PreferIpv6 if q.qtype == 1 => {
                return query_prefer_family(
                    state, tls, plan, srv, detour, q, raw_query, wire_query, 28, timeout,
                )
                .await;
            }
            _ => {}
        }
    }
    query_single_server(state, tls, srv, detour, wire_query, timeout).await
}

#[allow(clippy::too_many_arguments)]
async fn query_prefer_family(
    state: &AppState,
    tls: &TlsConnector,
    plan: &DnsRoutePlan,
    srv: &DnsServerConfig,
    detour: &EffectiveDetour,
    q: &DnsQuestion,
    raw_query: &[u8],
    wire_query: &[u8],
    preferred_qtype: u16,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let pref_key = DnsCacheKey {
        qname: q.qname.clone(),
        qtype: preferred_qtype,
        qclass: q.qclass,
        route_key: plan.route_cache_key.clone(),
    };
    if let CacheLookup::Fresh { wire, .. } = state.dns.cache.get(&pref_key, Instant::now()) {
        if response_has_answer_type(&wire, preferred_qtype) {
            return Ok(build_nodata_response(raw_query, q));
        }
        return query_single_server(state, tls, srv, detour, wire_query, timeout).await;
    }

    let pref_query = build_dns_query(&q.qname, preferred_qtype);
    let (main_res, pref_res) = tokio::join!(
        query_single_server(state, tls, srv, detour, wire_query, timeout),
        query_single_server(state, tls, srv, detour, &pref_query, timeout)
    );
    if let Ok(pref_wire) = pref_res {
        if let Ok(meta) = extract_response_meta(&pref_wire) {
            state
                .dns
                .cache
                .put_if_current(pref_key, pref_wire.clone(), &meta, Instant::now(), plan.cache_generation);
        }
        if response_has_answer_type(&pref_wire, preferred_qtype) {
            return Ok(build_nodata_response(raw_query, q));
        }
    }
    main_res
}

pub async fn query_upstream_group(
    state: &AppState,
    tls: &TlsConnector,
    plan: &DnsRoutePlan,
    q: &DnsQuestion,
    raw_query: &[u8],
) -> Result<Vec<u8>> {
    let dns_cfg = &state.config.dns;
    let (servers, group_label) = select_servers_for_plan(dns_cfg, plan, state.config.always_proxy);
    // The wire parser normalizes case and drops the trailing root dot.
    // Keep explicit proxy routes intact, including their no-direct-fallback policy.
    let local_only = matches!(plan.group, DnsUpstreamGroup::Direct | DnsUpstreamGroup::Default)
        && q.qname.ends_with(".lan");
    if servers.is_empty() && !local_only {
        return Err(CowError::Message(format!(
            "no dns upstream server configured for group {group_label}"
        )));
    }

    let stripped = if plan.group == DnsUpstreamGroup::Proxy {
        strip_edns_client_subnet(raw_query)
    } else {
        None
    };
    let wire_query = stripped.as_deref().unwrap_or(raw_query);

    let has_default_parent = !state.parents.empty();
    let timeout = dns_cfg.timeout;
    let mut last_err: Option<CowError> = None;

    for srv in servers {
        let detour = resolve_effective_detour(
            srv,
            plan.group,
            &plan.rule_proxy_name,
            state.config.always_proxy,
            has_default_parent,
        );
        if local_only
            && (detour != EffectiveDetour::Direct || !crate::url::host_is_ip(&srv.host).1)
        {
            continue;
        }
        let eff_strategy = srv.effective_strategy(dns_cfg.strategy);
        match query_with_strategy(
            state,
            tls,
            plan,
            srv,
            &detour,
            eff_strategy,
            q,
            raw_query,
            wire_query,
            timeout,
        )
        .await
        {
            Ok(resp) => return Ok(resp),
            Err(e) => {
                state.faults.record(
                    "dns",
                    &q.qname,
                    &format!("{} ({})", srv.raw_address, detour.label()),
                    &e.to_string(),
                );
                last_err = Some(e);
            }
        }
    }

    // No local resolver configured. Answer immediately without claiming the
    // name does not exist. Preserve errors from actual LAN resolver attempts.
    if local_only && last_err.is_none() {
        return Ok(build_nodata_response(raw_query, q));
    }
    Err(last_err.unwrap_or_else(|| CowError::Message("all dns upstream servers failed".into())))
}

#[cfg(test)]
#[path = "upstream_tests.rs"]
mod tests;
