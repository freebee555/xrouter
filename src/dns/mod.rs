mod access;
pub mod cache;
pub mod pool;
pub mod router;
pub mod upstream;
pub mod wire;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};
use tokio_rustls::TlsConnector;

use crate::config::DnsConfig;
use crate::dns::cache::{CacheLookup, DnsCache, DnsCacheKey, Singleflight, SingleflightRole};
use crate::dns::router::{decide_dns_route, DnsRoutePlan, DnsUpstreamGroup};
use crate::dns::upstream::{build_dns_tls_connector, query_upstream_group};
use crate::dns::wire::{
    build_blocked_response, build_error_response, extract_response_meta, parse_dns_question,
    rewrite_response_id_and_ttl, truncate_udp_response_if_needed, DnsQuestion,
};
use crate::state::AppState;

const MAX_ACTIVE_DNS_TCP: usize = 256;
const DNS_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Default)]
pub struct DnsStats {
    pub access_denied: AtomicI64,
    pub rate_limited: AtomicI64,
    pub invalid_responses: AtomicI64,
    pub refresh_skipped: AtomicI64,
    pub refresh_failed: AtomicI64,
    pub overloaded: AtomicI64,
    pub rejected_queries: AtomicI64,
    pub total_queries: AtomicI64,
    pub cache_hits: AtomicI64,
    pub cache_misses: AtomicI64,
    pub stale_hits: AtomicI64,
    pub direct_queries: AtomicI64,
    pub proxy_queries: AtomicI64,
    pub default_queries: AtomicI64,
    pub blocked_queries: AtomicI64,
    pub failed_queries: AtomicI64,
    pub fresh_stream_responses: AtomicI64,
    pub reused_stream_responses: AtomicI64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsStatsSnapshot {
    pub enabled: bool,
    pub listen: String,
    pub protocols: Vec<String>,
    pub access_denied: i64,
    pub rate_limited: i64,
    pub invalid_responses: i64,
    pub refresh_skipped: i64,
    pub refresh_failed: i64,
    pub overloaded: i64,
    pub active_queries: usize,
    pub idle_connections: usize,
    pub fresh_stream_responses: i64,
    pub reused_stream_responses: i64,
    pub rejected_queries: i64,
    pub total_queries: i64,
    pub cache_hits: i64,
    pub cache_misses: i64,
    pub stale_hits: i64,
    pub cache_entries: usize,
    pub direct_queries: i64,
    pub proxy_queries: i64,
    pub default_queries: i64,
    pub blocked_queries: i64,
    pub failed_queries: i64,
}

pub struct DnsService {
    query_limit: usize,
    query_slots: Arc<Semaphore>,
    rate: access::RateLimit,
    refresh_slots: Arc<Semaphore>,
    pub cache: Arc<DnsCache>,
    pub inflight: Arc<Singleflight>,
    pub stats: Arc<DnsStats>,
    pub tls: Arc<TlsConnector>,
    pub connections: pool::DnsConnectionPool,
}

impl DnsService {
    pub fn new(cfg: &DnsConfig) -> Self {
        Self::with_limit(cfg, crate::config::Limits::default().max_dns_queries)
    }

    pub(crate) fn with_limit(cfg: &DnsConfig, limit: u16) -> Self {
        Self {
            query_limit: limit.into(),
            query_slots: Arc::new(Semaphore::new(limit.into())),
            rate: access::RateLimit::default(),
            refresh_slots: Arc::new(Semaphore::new(16)),
            cache: Arc::new(DnsCache::new(cfg.cache.clone())),
            inflight: Arc::new(Singleflight::new()),
            stats: Arc::new(DnsStats::default()),
            tls: build_dns_tls_connector(),
            connections: pool::DnsConnectionPool::default(),
        }
    }

    pub fn clear_cache(&self) {
        self.cache.clear();
        self.connections.clear();
    }

    pub fn remove_domain(&self, domain: &str) {
        self.cache.remove_domain(domain);
    }

    pub fn snapshot(&self, cfg: &DnsConfig) -> DnsStatsSnapshot {
        let mut protocols = Vec::new();
        if cfg.enable_udp {
            protocols.push("udp".to_string());
        }
        if cfg.enable_tcp {
            protocols.push("tcp".to_string());
        }
        DnsStatsSnapshot {
            enabled: cfg.enabled,
            listen: if cfg.enabled {
                cfg.listen_label()
            } else {
                String::new()
            },
            protocols,
            access_denied: self.stats.access_denied.load(Ordering::Relaxed),
            rate_limited: self.stats.rate_limited.load(Ordering::Relaxed),
            invalid_responses: self.stats.invalid_responses.load(Ordering::Relaxed),
            refresh_skipped: self.stats.refresh_skipped.load(Ordering::Relaxed),
            refresh_failed: self.stats.refresh_failed.load(Ordering::Relaxed),
            idle_connections: self.connections.idle_count(),
            fresh_stream_responses: self.stats.fresh_stream_responses.load(Ordering::Relaxed),
            reused_stream_responses: self.stats.reused_stream_responses.load(Ordering::Relaxed),
            active_queries: self.query_limit - self.query_slots.available_permits(),
            overloaded: self.stats.overloaded.load(Ordering::Relaxed),
            rejected_queries: self.stats.rejected_queries.load(Ordering::Relaxed),
            total_queries: self.stats.total_queries.load(Ordering::Relaxed),
            cache_hits: self.stats.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.stats.cache_misses.load(Ordering::Relaxed),
            stale_hits: self.stats.stale_hits.load(Ordering::Relaxed),
            cache_entries: self.cache.len(),
            direct_queries: self.stats.direct_queries.load(Ordering::Relaxed),
            proxy_queries: self.stats.proxy_queries.load(Ordering::Relaxed),
            default_queries: self.stats.default_queries.load(Ordering::Relaxed),
            blocked_queries: self.stats.blocked_queries.load(Ordering::Relaxed),
            failed_queries: self.stats.failed_queries.load(Ordering::Relaxed),
        }
    }

    fn record_group(&self, group: DnsUpstreamGroup) {
        match group {
            DnsUpstreamGroup::Direct => {
                self.stats.direct_queries.fetch_add(1, Ordering::Relaxed);
            }
            DnsUpstreamGroup::Proxy => {
                self.stats.proxy_queries.fetch_add(1, Ordering::Relaxed);
            }
            DnsUpstreamGroup::Default => {
                self.stats.default_queries.fetch_add(1, Ordering::Relaxed);
            }
            DnsUpstreamGroup::Block => {
                self.stats.blocked_queries.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub async fn handle_query(
        &self,
        state: &Arc<AppState>,
        raw_query: &[u8],
        is_tcp: bool,
    ) -> Option<Vec<u8>> {
        let q = self.validate_query(raw_query)?;
        self.handle_valid_query(state, raw_query, is_tcp, q).await
    }

    fn allow_peer(&self, cfg: &DnsConfig, peer: SocketAddr) -> bool {
        let allowed = access::allowed(cfg, peer.ip());
        if !allowed {
            self.stats.access_denied.fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }

    fn admit_query(&self, cfg: &DnsConfig, peer: SocketAddr) -> bool {
        let allowed = self.rate.admit(peer.ip(), cfg.max_queries_per_second, Instant::now());
        if !allowed {
            self.stats.rate_limited.fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }

    fn validate_query(&self, raw: &[u8]) -> Option<DnsQuestion> {
        match parse_dns_question(raw) {
            Ok(q) => Some(q),
            Err(_) => {
                self.stats.rejected_queries.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    async fn handle_valid_query(
        &self,
        state: &Arc<AppState>,
        raw_query: &[u8],
        is_tcp: bool,
        q: DnsQuestion,
    ) -> Option<Vec<u8>> {
        self.stats.total_queries.fetch_add(1, Ordering::Relaxed);

        let plan = decide_dns_route(state, &q.qname);
        self.record_group(plan.group);

        if plan.group == DnsUpstreamGroup::Block {
            let mut resp =
                build_blocked_response(raw_query, &q, state.config.dns.block_response, 60);
            if !is_tcp {
                resp = truncate_udp_response_if_needed(&resp, q.edns_udp_size);
            }
            return Some(resp);
        }

        // EDNS options may carry client-specific data (ECS, cookies). Do
        // not share those answers or coalesce them across clients.
        let options = &raw_query[q.question_end..];
        let unshared = options.len() > 11;
        let route_key = if options.is_empty() && raw_query[2..4] == [1, 0] {
            plan.route_cache_key.clone()
        } else {
            format!("{}|{:02x?}|{:02x?}", plan.route_cache_key, &raw_query[2..4], &options[..options.len().min(11)])
        };
        let cache_key = DnsCacheKey {
            qname: q.qname.clone(),
            qtype: q.qtype,
            qclass: q.qclass,
            route_key,
        };

        let now = Instant::now();
        match if unshared { CacheLookup::Miss } else { self.cache.get(&cache_key, now) } {
            CacheLookup::Fresh { wire, elapsed_secs } => {
                self.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
                let mut resp = rewrite_response_id_and_ttl(&wire, q.id, elapsed_secs, None);
                if !is_tcp {
                    resp = truncate_udp_response_if_needed(&resp, q.edns_udp_size);
                }
                return Some(resp);
            }
            CacheLookup::Stale { wire } => {
                self.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
                self.stats.stale_hits.fetch_add(1, Ordering::Relaxed);
                self.spawn_background_refresh(
                    Arc::clone(state),
                    cache_key,
                    plan,
                    q.clone(),
                    raw_query,
                );
                let mut resp = rewrite_response_id_and_ttl(&wire, q.id, 0, Some(5));
                if !is_tcp {
                    resp = truncate_udp_response_if_needed(&resp, q.edns_udp_size);
                }
                return Some(resp);
            }
            CacheLookup::Miss => {}
        }

        self.stats.cache_misses.fetch_add(1, Ordering::Relaxed);
        let res = if unshared {
            query_upstream_group(state, &self.tls, &plan, &q, raw_query)
                .await.map_err(|e| e.to_string())
        } else {
            match self.inflight.acquire(&cache_key, plan.cache_generation) {
                SingleflightRole::Leader(guard) => {
                    let result = self.resolve_and_cache(state, cache_key, &plan, &q, raw_query).await;
                    guard.complete(result.clone());
                    result
                }
                SingleflightRole::Follower(mut rx) => rx.recv().await
                    .unwrap_or_else(|_| Err("DNS lookup cancelled".into())),
            }
        };

        match res {
            Ok(wire) => {
                let mut resp = rewrite_response_id_and_ttl(&wire, q.id, 0, None);
                if !is_tcp {
                    resp = truncate_udp_response_if_needed(&resp, q.edns_udp_size);
                }
                Some(resp)
            }
            Err(_) => {
                self.stats.failed_queries.fetch_add(1, Ordering::Relaxed);
                Some(build_error_response(raw_query, &q, 2)) // SERVFAIL; NEVER leak!
            }
        }
    }

    async fn resolve_and_cache(
        &self,
        state: &AppState,
        cache_key: DnsCacheKey,
        plan: &DnsRoutePlan,
        q: &DnsQuestion,
        raw_query: &[u8],
    ) -> cache::SharedDnsResult {
        let wire = query_upstream_group(state, &self.tls, plan, q, raw_query)
            .await.map_err(|e| e.to_string())?;
        let meta = extract_response_meta(&wire).map_err(|e| e.to_string())?;
        self.cache.put_if_current(cache_key, wire.clone(), &meta, Instant::now(), plan.cache_generation);
        Ok(wire)
    }

    fn spawn_background_refresh(
        &self,
        state: Arc<AppState>,
        cache_key: DnsCacheKey,
        plan: DnsRoutePlan,
        q: DnsQuestion,
        raw_query: &[u8],
    ) {
        let Ok(permit) = Arc::clone(&self.refresh_slots).try_acquire_owned() else {
            self.stats.refresh_skipped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if !self.cache.reserve_refresh(&cache_key, Instant::now(), plan.cache_generation) {
            self.stats.refresh_skipped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let SingleflightRole::Leader(guard) = self.inflight.acquire(&cache_key, plan.cache_generation) else {
            self.stats.refresh_skipped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let query = raw_query.to_vec();
        tokio::spawn(async move {
            let _permit = permit;
            let result = state.dns.resolve_and_cache(&state, cache_key, &plan, &q, &query).await;
            if !matches!(&result, Ok(wire) if matches!(wire[3] & 15, 0 | 3)) {
                state.dns.stats.refresh_failed.fetch_add(1, Ordering::Relaxed);
            }
            guard.complete(result);
        });
    }
}

fn bind_dns_udp_socket(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let _ = sock.set_only_v6(false);
    }
    sock.bind(&addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_udp)
}

fn bind_dns_tcp_listener(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let _ = sock.set_only_v6(false);
    }
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    let std_tcp: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_tcp)
}

async fn handle_dns_tcp_conn(state: Arc<AppState>, mut stream: TcpStream, peer: SocketAddr) {
    let mut len_buf = [0u8; 2];
    loop {
        let read_len = tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, stream.read_exact(&mut len_buf)).await;
        match read_len {
            Ok(Ok(_)) => {}
            _ => break,
        }
        if !state.dns.admit_query(&state.config.dns, peer) { break; }
        let qlen = u16::from_be_bytes(len_buf) as usize;
        if qlen < 12 {
            state.dns.stats.rejected_queries.fetch_add(1, Ordering::Relaxed);
            break;
        }
        let mut qbuf = vec![0u8; qlen];
        if !matches!(
            tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, stream.read_exact(&mut qbuf)).await,
            Ok(Ok(_))
        ) {
            state.dns.stats.rejected_queries.fetch_add(1, Ordering::Relaxed);
            break;
        }
        let Ok(permit) = state.dns.query_slots.try_acquire() else {
            state.dns.stats.overloaded.fetch_add(1, Ordering::Relaxed);
            break;
        };
        let Some(resp) = state.dns.handle_query(&state, &qbuf, true).await else {
            break;
        };
        drop(permit);
        if resp.len() > u16::MAX as usize {
            break;
        }
        let rlen = (resp.len() as u16).to_be_bytes();
        let write = async {
            stream.write_all(&rlen).await?;
            stream.write_all(&resp).await?;
            stream.flush().await
        };
        if !matches!(tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, write).await, Ok(Ok(()))) {
            break;
        }
    }
}

pub async fn serve_dns_server(state: Arc<AppState>, shutdown: watch::Receiver<bool>) {
    let addr = match state.config.dns.listen_addr() {
        Ok(sa) => sa,
        Err(e) => {
            tracing::error!("invalid dns listen address: {e}");
            return;
        }
    };

    let mut handles = Vec::new();
    let mut protos = Vec::new();

    if state.config.dns.enable_udp {
        match bind_dns_udp_socket(addr) {
            Ok(sock) => {
                protos.push("udp");
                let udp = Arc::new(sock);
                let st = Arc::clone(&state);
                let mut sd = shutdown.clone();
                handles.push(tokio::spawn(async move {
                    let sem = Arc::clone(&st.dns.query_slots);
                    let mut buf = vec![0u8; u16::MAX as usize];
                    loop {
                        tokio::select! {
                            _ = sd.changed() => {
                                if *sd.borrow() {
                                    break;
                                }
                            }
                            res = udp.recv_from(&mut buf) => {
                                match res {
                                    Ok((n, peer)) => {
                                        if !st.dns.allow_peer(&st.config.dns, peer)
                                            || !st.dns.admit_query(&st.config.dns, peer) {
                                            continue;
                                        }
                                        let Some(q) = st.dns.validate_query(&buf[..n]) else {
                                            continue;
                                        };
                                        if let Ok(permit) = Arc::clone(&sem).try_acquire_owned() {
                                            let pkt = buf[..n].to_vec();
                                            let st_q = Arc::clone(&st);
                                            let udp_q = Arc::clone(&udp);
                                            tokio::spawn(async move {
                                                let _permit = permit;
                                                if let Some(resp) = st_q.dns.handle_valid_query(&st_q, &pkt, false, q).await {
                                                    let _ = udp_q.send_to(&resp, peer).await;
                                                }
                                            });
                                        } else {
                                            st.dns.stats.overloaded.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                    Err(e) => {
                                        tracing::error!("dns udp recv error on {addr}: {e}");
                                        tokio::time::sleep(Duration::from_millis(20)).await;
                                    }
                                }
                            }
                        }
                    }
                }));
            }
            Err(e) => {
                tracing::error!("dns udp bind {addr} failed: {e}");
            }
        }
    }

    if state.config.dns.enable_tcp {
        match bind_dns_tcp_listener(addr) {
            Ok(ln) => {
                protos.push("tcp");
                let st = Arc::clone(&state);
                let mut sd = shutdown.clone();
                handles.push(tokio::spawn(async move {
                    let sem = Arc::new(Semaphore::new(MAX_ACTIVE_DNS_TCP));
                    loop {
                        tokio::select! {
                            _ = sd.changed() => {
                                if *sd.borrow() {
                                    break;
                                }
                            }
                            res = ln.accept() => {
                                match res {
                                    Ok((stream, peer)) => {
                                        if !st.dns.allow_peer(&st.config.dns, peer) {
                                            continue;
                                        }
                                        if let Ok(permit) = Arc::clone(&sem).try_acquire_owned() {
                                            let st_c = Arc::clone(&st);
                                            tokio::spawn(async move {
                                                let _permit = permit;
                                                handle_dns_tcp_conn(st_c, stream, peer).await;
                                            });
                                        } else {
                                            st.dns.stats.overloaded.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                    Err(e) => {
                                        tracing::error!("dns tcp accept error on {addr}: {e}");
                                        tokio::time::sleep(Duration::from_millis(20)).await;
                                    }
                                }
                            }
                        }
                    }
                }));
            }
            Err(e) => {
                tracing::error!("dns tcp bind {addr} failed: {e}");
            }
        }
    }

    if !protos.is_empty() {
        tracing::info!(
            "xRouter {} listen dns ({}) {} [direct={}, proxy={}, default={}]",
            crate::VERSION,
            protos.join("+"),
            addr,
            state.config.dns.servers.direct.len(),
            state.config.dns.servers.proxy.len(),
            state.config.dns.servers.default.len(),
        );
    }

    for h in handles {
        let _ = h.await;
    }
}

#[cfg(test)]
mod protection_tests;
