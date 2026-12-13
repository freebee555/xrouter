use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::io::AsyncReadExt;
use tokio::net::UdpSocket;

use crate::config::{QuicPolicy, DEFAULT_TPROXY_SNIFF_TIMEOUT};
use crate::error::{CowError, Result};
use crate::inbound::socks5_udp::{
    encode_socks_udp_packet, parse_socks_udp_packet, unmap_sockaddr,
    DEFAULT_SOCKS_UDP_UPSTREAM_RETRY_BASE, DEFAULT_SOCKS_UDP_UPSTREAM_RETRY_MAX,
    DENIED_UDP_LOG_INTERVAL, MAX_SOCKS_UDP_LOGGED_DST, MAX_SOCKS_UDP_PACKET_SIZE,
};
use crate::inbound::tproxy::is_tproxy_self_target;
use crate::observability::events::RouteEvent;
use crate::route::decision::{decide_initial_route, RouteMode};
use crate::sniff::quic::{QuicInitialReassembler, QuicSniffResult};
use crate::observability::health::UdpDropReason;
use crate::state::AppState;
use crate::upstream::socket::listen_outbound_udp;
use crate::upstream::socks5::SocksUdpAssoc;
use crate::url::{host_to_domain, join_host_port, Url};

pub const DEFAULT_MAX_TPROXY_UDP_FLOWS: usize = 256;
pub const DEFAULT_TPROXY_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(2 * 60);
pub const DEFAULT_TPROXY_UDP_DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_QUIC_SNIFF_PACKETS: usize = 8;
const MAX_QUIC_SNIFF_BYTES: usize = 16 * 1024;

/// Decodes Linux `sockaddr_in` (16B) or `sockaddr_in6` (28B) from `IP_ORIGDSTADDR` / `IPV6_ORIGDSTADDR`.
pub fn parse_orig_dst_sockaddr(is_ipv6: bool, data: &[u8]) -> Option<SocketAddr> {
    if !is_ipv6 {
        if data.len() < 8 {
            return None;
        }
        let port = u16::from_be_bytes([data[2], data[3]]);
        if port == 0 {
            return None;
        }
        let oct: [u8; 4] = data[4..8].try_into().ok()?;
        return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(oct)), port));
    }
    if data.len() < 24 {
        return None;
    }
    let port = u16::from_be_bytes([data[2], data[3]]);
    if port == 0 {
        return None;
    }
    let oct: [u8; 16] = data[8..24].try_into().ok()?;
    let ip = Ipv6Addr::from(oct);
    Some(unmap_sockaddr(SocketAddr::new(IpAddr::V6(ip), port)))
}

pub trait TProxyReplyWriter: Send + Sync {
    fn send_reply<'a>(
        &'a self,
        orig_dst: SocketAddr,
        client_addr: SocketAddr,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + 'a>>;

    fn close(&self) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TProxyUdpFlowKey {
    pub client: SocketAddr,
    pub orig_dst: SocketAddr,
}

fn now_epoch_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub struct TProxyUdpManager {
    pub state: Arc<AppState>,
    pub listen_addr: String,
    pub reply_writer: Arc<dyn TProxyReplyWriter>,
    pub max_flows: usize,
    pub idle_timeout: Duration,
    pub dns_timeout: Duration,

    flows: Mutex<HashMap<TProxyUdpFlowKey, Arc<TProxyUdpFlow>>>,
    closed: AtomicBool,
    shared_upstreams: Mutex<HashMap<String, Arc<TProxySharedUpstream>>>,
    reaper_abort: Mutex<Option<tokio::task::AbortHandle>>,
}

impl TProxyUdpManager {
    pub fn new(
        state: Arc<AppState>,
        listen_addr: String,
        reply_writer: Arc<dyn TProxyReplyWriter>,
    ) -> Arc<Self> {
        let mgr = Arc::new(Self {
            state,
            listen_addr,
            reply_writer,
            max_flows: DEFAULT_MAX_TPROXY_UDP_FLOWS,
            idle_timeout: DEFAULT_TPROXY_UDP_IDLE_TIMEOUT,
            dns_timeout: DEFAULT_TPROXY_UDP_DNS_IDLE_TIMEOUT,
            flows: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
            shared_upstreams: Mutex::new(HashMap::new()),
            reaper_abort: Mutex::new(None),
        });
        mgr.start_reaper();
        mgr
    }

    fn start_reaper(self: &Arc<Self>) {
        let interval = (self.dns_timeout / 2).clamp(Duration::from_millis(50), Duration::from_secs(10));
        let mgr_weak = Arc::downgrade(self);
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                let Some(mgr) = mgr_weak.upgrade() else {
                    break;
                };
                if mgr.closed.load(Ordering::Acquire) {
                    break;
                }
                mgr.reap_expired().await;
            }
        });
        *self.reaper_abort.lock() = Some(handle.abort_handle());
    }

    pub async fn reap_expired(&self) {
        let now_ms = now_epoch_ms();
        let expired: Vec<Arc<TProxyUdpFlow>> = {
            let mut map = self.flows.lock();
            let mut list = Vec::new();
            map.retain(|_, f| {
                let last = f.last_activity_ms.load(Ordering::Relaxed);
                if now_ms.saturating_sub(last) >= f.idle_to.as_millis() as i64 {
                    list.push(Arc::clone(f));
                    false
                } else {
                    true
                }
            });
            list
        };
        for f in expired {
            f.close().await;
        }

        let idle_ms = self.idle_timeout.as_millis() as i64;
        let expired_shared: Vec<Arc<TProxySharedUpstream>> = {
            let mut map = self.shared_upstreams.lock();
            let mut list = Vec::new();
            map.retain(|_, su| {
                if su.is_idle_and_unused(now_ms, idle_ms) {
                    list.push(Arc::clone(su));
                    false
                } else {
                    true
                }
            });
            list
        };
        for su in expired_shared {
            su.close().await;
        }
    }

    pub async fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(ab) = self.reaper_abort.lock().take() {
            ab.abort();
        }
        let all_flows: Vec<Arc<TProxyUdpFlow>> = {
            let mut map = self.flows.lock();
            map.drain().map(|(_, v)| v).collect()
        };
        for f in all_flows {
            f.close().await;
        }
        let all_shared: Vec<Arc<TProxySharedUpstream>> = {
            let mut map = self.shared_upstreams.lock();
            map.drain().map(|(_, v)| v).collect()
        };
        for su in all_shared {
            su.close().await;
        }
        self.reply_writer.close();
    }

    pub fn flow_count(&self) -> usize {
        self.flows.lock().len()
    }

    pub fn shared_upstream_count(&self) -> usize {
        self.shared_upstreams.lock().len()
    }

    fn get_or_create_shared_upstream(self: &Arc<Self>, proxy_name: &str) -> Option<Arc<TProxySharedUpstream>> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let mut map = self.shared_upstreams.lock();
        if let Some(su) = map.get(proxy_name) {
            if !su.closed.load(Ordering::Acquire) {
                su.touch();
                return Some(Arc::clone(su));
            }
        }
        let su = Arc::new(TProxySharedUpstream::new(Arc::clone(self), proxy_name.to_string()));
        map.insert(proxy_name.to_string(), Arc::clone(&su));
        self.state.health.inc_tproxy_shared();
        Some(su)
    }

    fn get_or_create_flow(
        self: &Arc<Self>,
        client_addr: SocketAddr,
        orig_dst: SocketAddr,
    ) -> Option<Arc<TProxyUdpFlow>> {
        let key = TProxyUdpFlowKey {
            client: client_addr,
            orig_dst,
        };
        let (flow, evicted) = {
            let mut map = self.flows.lock();
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            if let Some(f) = map.get(&key) {
                f.touch();
                return Some(Arc::clone(f));
            }
            let mut evicted = None;
            if self.max_flows > 0 && map.len() >= self.max_flows {
                if let Some(oldest_k) = map
                    .iter()
                    .min_by_key(|(_, f)| f.last_activity_ms.load(Ordering::Relaxed))
                    .map(|(k, _)| *k)
                {
                    evicted = map.remove(&oldest_k);
                }
            }
            let mut idle_to = self.idle_timeout;
            if orig_dst.port() == 53 && self.dns_timeout < idle_to {
                idle_to = self.dns_timeout;
            }
            let f = Arc::new(TProxyUdpFlow {
                mgr: Arc::clone(self),
                client_addr,
                orig_dst,
                idle_to,
                sniff_state: Mutex::new(UdpSniffState::default()),
                direct_udp: tokio::sync::Mutex::new(None),
                direct_pump_abort: Mutex::new(None),
                upstream: tokio::sync::Mutex::new(None),
                upstream_backoff: Mutex::new((Duration::ZERO, None)),
                named_upstreams: tokio::sync::Mutex::new(HashMap::new()),
                named_backoffs: Mutex::new(HashMap::new()),
                next_conn_id: AtomicU64::new(1),
                attached_shared: Mutex::new(Vec::new()),
                logged_dst: Mutex::new(HashSet::new()),
                last_denied_log: Mutex::new(None),
                last_activity_ms: AtomicI64::new(now_epoch_ms()),
                closed: AtomicBool::new(false),
            });
            map.insert(key, Arc::clone(&f));
            self.state.health.inc_tproxy_flow();
            (f, evicted)
        };

        if let Some(ev) = evicted {
            tokio::spawn(async move {
                ev.close().await;
            });
        }
        Some(flow)
    }

    pub async fn handle_packet(
        self: &Arc<Self>,
        client_addr: SocketAddr,
        orig_dst: SocketAddr,
        payload: &[u8],
    ) {
        let client_addr = unmap_sockaddr(client_addr);
        let orig_dst = unmap_sockaddr(orig_dst);
        if client_addr.port() == 0 || orig_dst.port() == 0 {
            self.state.health.inc_udp_drop(UdpDropReason::TproxyInvalidPort);
            return;
        }
        if is_tproxy_self_target(orig_dst, &self.listen_addr) {
            self.state.health.inc_udp_drop(UdpDropReason::TproxySelf);
            return;
        }
        if !self.state.config.is_udp_port_allowed(orig_dst.port()) {
            self.state.health.inc_udp_drop(UdpDropReason::TproxyPortDenied);
            self.state.events.record(RouteEvent {
                protocol: "TPROXY-UDP".to_string(),
                host: orig_dst.ip().to_string(),
                host_port: orig_dst.to_string(),
                client: client_addr.ip().to_string(),
                action: "failed".to_string(),
                reason: "udp-port-denied".to_string(),
                error: "port not allowed by udpAllowedPort".to_string(),
                ..Default::default()
            });
            return;
        }

        let Some(flow) = self.get_or_create_flow(client_addr, orig_dst) else {
            self.state.health.inc_udp_drop(UdpDropReason::TproxyClosed);
            return;
        };
        flow.handle_packet(payload).await;
    }
}

#[derive(Debug)]
struct FlowUpstreamConn {
    conn_id: u64,
    udp: Arc<UdpSocket>,
    relay_addr: SocketAddr,
    srv_label: String,
    ctrl_abort: tokio::task::AbortHandle,
    pump_abort: tokio::task::AbortHandle,
}

impl Drop for FlowUpstreamConn {
    fn drop(&mut self) {
        self.ctrl_abort.abort();
        self.pump_abort.abort();
    }
}

#[derive(Default)]
struct UdpSniffState {
    done: bool,
    is_quic: bool,
    host: String,
    quic: Option<QuicInitialReassembler>,
    pending: Vec<Vec<u8>>,
    pending_bytes: usize,
    timer_abort: Option<tokio::task::AbortHandle>,
}

pub struct TProxyUdpFlow {
    mgr: Arc<TProxyUdpManager>,
    pub client_addr: SocketAddr,
    pub orig_dst: SocketAddr,
    idle_to: Duration,
    sniff_state: Mutex<UdpSniffState>,

    direct_udp: tokio::sync::Mutex<Option<Arc<UdpSocket>>>,
    direct_pump_abort: Mutex<Option<tokio::task::AbortHandle>>,

    upstream: tokio::sync::Mutex<Option<Arc<FlowUpstreamConn>>>,
    upstream_backoff: Mutex<(Duration, Option<Instant>)>,
    named_upstreams: tokio::sync::Mutex<HashMap<String, Arc<FlowUpstreamConn>>>,
    named_backoffs: Mutex<HashMap<String, (Duration, Option<Instant>)>>,
    next_conn_id: AtomicU64,

    attached_shared: Mutex<Vec<Arc<TProxySharedUpstream>>>,

    logged_dst: Mutex<HashSet<String>>,
    last_denied_log: Mutex<Option<Instant>>,
    last_activity_ms: AtomicI64,
    closed: AtomicBool,
}

impl TProxyUdpFlow {
    fn touch(&self) {
        self.last_activity_ms
            .store(now_epoch_ms(), Ordering::Relaxed);
    }

    fn flow_ptr_id(&self) -> usize {
        self as *const Self as usize
    }

    pub async fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.mgr.state.health.dec_tproxy_flow();
        {
            let mut st = self.sniff_state.lock();
            st.done = true;
            st.quic = None;
            st.pending.clear();
            st.pending_bytes = 0;
            if let Some(ab) = st.timer_abort.take() {
                ab.abort();
            }
        }
        self.direct_udp.lock().await.take();
        if let Some(ab) = self.direct_pump_abort.lock().take() {
            ab.abort();
        }
        self.upstream.lock().await.take();
        self.named_upstreams.lock().await.clear();

        let shared_list: Vec<Arc<TProxySharedUpstream>> =
            std::mem::take(&mut *self.attached_shared.lock());
        for su in shared_list {
            su.detach_flow(self);
        }
    }

    async fn flush_sniff_timeout(self: &Arc<Self>) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let (batch, is_quic) = {
            let mut st = self.sniff_state.lock();
            if st.done {
                return;
            }
            st.done = true;
            st.quic = None;
            st.timer_abort = None;
            st.pending_bytes = 0;
            (std::mem::take(&mut st.pending), st.is_quic)
        };
        for pkt in batch {
            if self.closed.load(Ordering::Acquire) {
                break;
            }
            self.forward_packet("", is_quic, &pkt).await;
        }
    }

    async fn handle_packet(self: &Arc<Self>, payload: &[u8]) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        self.touch();

        enum SniffDecision {
            ForwardNow { host: String, batch: Vec<Vec<u8>> },
            Buffered,
        }

        let (decision, is_quic) = {
            let mut st = self.sniff_state.lock();
            let cfg = &self.mgr.state.config;
            // A reordered non-Initial packet may arrive before the first Initial.
            if st.done && !st.is_quic && cfg.quic_policy != QuicPolicy::Allow
                && payload.first().is_some_and(|b| b & 0xc0 == 0xc0)
            {
                st.done = false;
            }
            let decision = if st.done {
                SniffDecision::ForwardNow {
                    host: st.host.clone(),
                    batch: Vec::new(),
                }
            } else if !cfg.tproxy_sniff || self.orig_dst.port() == 53 {
                if cfg.quic_policy != QuicPolicy::Allow {
                    st.is_quic = crate::sniff::quic::is_quic_initial(payload);
                }
                st.done = true;
                SniffDecision::ForwardNow {
                    host: String::new(),
                    batch: Vec::new(),
                }
            } else {
                let parser = st.quic.get_or_insert_with(QuicInitialReassembler::default);
                let res = parser.feed(payload);
                st.is_quic = parser.recognized();
                match res {
                    QuicSniffResult::Found(h) => {
                        st.host = h.clone();
                        st.done = true;
                        st.quic = None;
                        st.pending_bytes = 0;
                        if let Some(ab) = st.timer_abort.take() {
                            ab.abort();
                        }
                        let batch = std::mem::take(&mut st.pending);
                        SniffDecision::ForwardNow { host: h, batch }
                    }
                    QuicSniffResult::NeedMore
                        if st.pending.len() + 1 < MAX_QUIC_SNIFF_PACKETS
                            && st.pending_bytes + payload.len() <= MAX_QUIC_SNIFF_BYTES =>
                    {
                        st.pending_bytes += payload.len();
                        st.pending.push(payload.to_vec());
                        if st.timer_abort.is_none() {
                            let timeout = if self.mgr.state.config.tproxy_sniff_timeout.is_zero() {
                                DEFAULT_TPROXY_SNIFF_TIMEOUT
                            } else {
                                self.mgr.state.config.tproxy_sniff_timeout
                            };
                            let flow_clone = Arc::clone(self);
                            let h = tokio::spawn(async move {
                                tokio::time::sleep(timeout).await;
                                flow_clone.flush_sniff_timeout().await;
                            });
                            st.timer_abort = Some(h.abort_handle());
                        }
                        SniffDecision::Buffered
                    }
                    QuicSniffResult::NeedMore | QuicSniffResult::NotFound => {
                        st.done = true;
                        st.quic = None;
                        st.pending_bytes = 0;
                        if let Some(ab) = st.timer_abort.take() {
                            ab.abort();
                        }
                        let batch = std::mem::take(&mut st.pending);
                        SniffDecision::ForwardNow {
                            host: String::new(),
                            batch,
                        }
                    }
                }
            };
            (decision, st.is_quic)
        };

        match decision {
            SniffDecision::Buffered => {}
            SniffDecision::ForwardNow { host, batch } => {
                for pkt in batch {
                    if self.closed.load(Ordering::Acquire) {
                        return;
                    }
                    self.forward_packet(&host, is_quic, &pkt).await;
                }
                self.forward_packet(&host, is_quic, payload).await;
            }
        }
    }

    fn record_event_once(&self, url: &Url, action: &str, reason: &str, upstream: &str) {
        let key = format!("{}|{action}", url.host_port);
        {
            let mut logged = self.logged_dst.lock();
            if logged.contains(&key) || logged.len() >= MAX_SOCKS_UDP_LOGGED_DST {
                return;
            }
            logged.insert(key);
        }
        self.mgr.state.events.record(RouteEvent {
            protocol: "TPROXY-UDP".to_string(),
            host: url.host.clone(),
            host_port: url.host_port.clone(),
            domain: url.domain.clone(),
            client: self.client_addr.ip().to_string(),
            action: action.to_string(),
            reason: reason.to_string(),
            upstream: upstream.to_string(),
            ..Default::default()
        });
    }

    fn record_rate_limited_event(&self, dst_host: &str, action: &str, reason: &str, err_msg: &str) {
        let now = Instant::now();
        {
            let mut last = self.last_denied_log.lock();
            if let Some(t) = *last {
                if now.saturating_duration_since(t) < DENIED_UDP_LOG_INTERVAL {
                    return;
                }
            }
            *last = Some(now);
        }
        self.mgr.state.events.record(RouteEvent {
            protocol: "TPROXY-UDP".to_string(),
            host: dst_host.to_string(),
            host_port: join_host_port(dst_host, &self.orig_dst.port().to_string()),
            domain: host_to_domain(dst_host),
            client: self.client_addr.ip().to_string(),
            action: action.to_string(),
            reason: reason.to_string(),
            error: err_msg.to_string(),
            ..Default::default()
        });
    }

    async fn forward_packet(self: &Arc<Self>, sniffed_host: &str, is_quic: bool, payload: &[u8]) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        self.touch();

        let dst_host = if !sniffed_host.is_empty() {
            sniffed_host.to_string()
        } else {
            self.orig_dst.ip().to_string()
        };
        let dst_port = self.orig_dst.port();
        let mut url = Url::default();
        url.parse_host_port(&join_host_port(&dst_host, &dst_port.to_string()));
        let has_parent = !self.mgr.state.parents.empty();
        let site_info = self.mgr.state.site_stat.get_visit_cnt(&url, has_parent);

        let decision = decide_initial_route(
            Some(&url),
            Some(&site_info),
            &self.mgr.state.site_stat,
            &self.mgr.state.rules,
            self.mgr.state.config.always_proxy,
            has_parent,
            "udp",
            false,
        );

        if decision.mode == RouteMode::Block {
            self.mgr.state.health.inc_udp_drop(UdpDropReason::TproxyRule);
            self.mgr.state.traffic.inc_blocked();
            self.record_rate_limited_event(&dst_host, "block", &decision.reason, "");
            return;
        }

        if is_quic {
            if let Some(reason) = super::quic_block_reason(self.mgr.state.config.quic_policy, decision.mode) {
                self.mgr.state.health.inc_quic_block();
                self.record_event_once(&url, "block", reason, "");
                return;
            }
        }

        let mut fallback_from_proxy = false;
        if decision.mode == RouteMode::ProxyOnly && !decision.proxy_name.is_empty() {
            let Ok(pkt) = encode_socks_udp_packet(&dst_host, dst_port, payload) else {
                self.mgr.state.health.inc_udp_drop(UdpDropReason::TproxyEncode);
                return;
            };
            match self
                .send_via_proxy_pool(&decision.proxy_name, &dst_host, &pkt, payload.len())
                .await
            {
                Ok(srv_label) => {
                    self.record_event_once(&url, "proxy", &decision.reason, &srv_label);
                }
                Err(e) => {
                    self.mgr.state.health.inc_udp_drop(UdpDropReason::TproxyUpstream);
                    self.mgr.state.faults.record(
                        "tproxy-udp",
                        &url.host_port,
                        &decision.proxy_name,
                        &e.to_string(),
                    );
                    self.record_rate_limited_event(
                        &dst_host,
                        "failed",
                        &decision.reason,
                        &e.to_string(),
                    );
                }
            }
            return;
        }

        if decision.mode == RouteMode::ProxyOnly || decision.mode == RouteMode::ProxyWithDirectFallback {
            if has_parent {
                let Ok(pkt) = encode_socks_udp_packet(&dst_host, dst_port, payload) else {
                    self.mgr.state.health.inc_udp_drop(UdpDropReason::TproxyEncode);
                    return;
                };
                match self.send_via_proxy_pool("", &dst_host, &pkt, payload.len()).await {
                    Ok(srv_label) => {
                        self.record_event_once(&url, "proxy", &decision.reason, &srv_label);
                        return;
                    }
                    Err(e) if decision.mode == RouteMode::ProxyOnly => {
                        self.mgr.state.health.inc_udp_drop(UdpDropReason::TproxyUpstream);
                        self.mgr.state.faults.record(
                            "tproxy-udp",
                            &url.host_port,
                            "proxy",
                            &e.to_string(),
                        );
                        self.record_rate_limited_event(
                            &dst_host,
                            "failed",
                            &decision.reason,
                            &e.to_string(),
                        );
                        return;
                    }
                    Err(_) => {
                        fallback_from_proxy = true;
                    }
                }
            } else if decision.mode == RouteMode::ProxyOnly {
                self.mgr.state.health.inc_udp_drop(UdpDropReason::TproxyNoParent);
                self.record_rate_limited_event(&dst_host, "failed", &decision.reason, "no parent proxy");
                return;
            }
        }

        if let Err(e) = self.send_via_direct(payload).await {
            self.mgr.state.health.inc_udp_drop(UdpDropReason::TproxyDirect);
            self.mgr
                .state
                .faults
                .record("tproxy-udp", &url.host_port, "direct", &e.to_string());
            self.record_rate_limited_event(
                &dst_host,
                "failed",
                "direct-write-failed",
                &e.to_string(),
            );
            return;
        }
        self.mgr.state.traffic.add("direct", true, payload.len() as i64, 0);
        let reason = if fallback_from_proxy {
            "proxy-fallback-direct"
        } else if decision.reason.is_empty() {
            "direct"
        } else {
            &decision.reason
        };
        self.record_event_once(&url, "direct", reason, "direct");
    }

    async fn get_or_init_direct(self: &Arc<Self>) -> Result<Arc<UdpSocket>> {
        let mut guard = self.direct_udp.lock().await;
        if let Some(ref s) = *guard {
            return Ok(Arc::clone(s));
        }
        let bind_addr = if self.orig_dst.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let sock = Arc::new(listen_outbound_udp(bind_addr, self.mgr.state.config.tproxy_mark).await?);
        let f_clone = Arc::clone(self);
        let s_clone = Arc::clone(&sock);
        let handle = tokio::spawn(async move {
            f_clone.pump_direct_replies(s_clone).await;
        });
        *self.direct_pump_abort.lock() = Some(handle.abort_handle());
        *guard = Some(Arc::clone(&sock));
        Ok(sock)
    }

    async fn send_via_direct(self: &Arc<Self>, payload: &[u8]) -> Result<()> {
        let sock = self.get_or_init_direct().await?;
        sock.send_to(payload, self.orig_dst)
            .await
            .map_err(CowError::Io)?;
        Ok(())
    }

    async fn pump_direct_replies(self: Arc<Self>, sock: Arc<UdpSocket>) {
        let mut buf = vec![0u8; MAX_SOCKS_UDP_PACKET_SIZE];
        loop {
            let Ok((n, remote)) = sock.recv_from(&mut buf).await else {
                break;
            };
            if unmap_sockaddr(remote) != self.orig_dst {
                continue;
            }
            self.mgr.state.traffic.add("direct", true, 0, n as i64);
            self.touch();
            if let Err(e) = self
                .mgr
                .reply_writer
                .send_reply(self.orig_dst, self.client_addr, &buf[..n])
                .await
            {
                self.mgr.state.health.inc_udp_reply_fail();
                self.mgr.state.faults.record(
                    "tproxy-udp",
                    &self.orig_dst.to_string(),
                    "direct",
                    &e.to_string(),
                );
            }
        }
    }

    async fn send_via_proxy_pool(
        self: &Arc<Self>,
        proxy_name: &str,
        dst_host: &str,
        pkt: &[u8],
        payload_len: usize,
    ) -> Result<String> {
        if let Some(su) = self.mgr.get_or_create_shared_upstream(proxy_name) {
            if su.try_attach_flow(self, dst_host) {
                {
                    let mut list = self.attached_shared.lock();
                    if !list.iter().any(|x| Arc::ptr_eq(x, &su)) {
                        list.push(Arc::clone(&su));
                    }
                }
                let srv = su.send(pkt).await?;
                self.mgr.state.traffic.add(&srv, false, payload_len as i64, 0);
                return Ok(srv);
            }
            if su.in_cooldown(Instant::now()) {
                return Err(CowError::Message(
                    "tproxy shared udp upstream in cooldown".into(),
                ));
            }
        }
        // Fallback: per-flow dedicated upstream socket
        let srv = self.send_via_dedicated_upstream(proxy_name, pkt).await?;
        self.mgr.state.traffic.add(&srv, false, payload_len as i64, 0);
        Ok(srv)
    }

    fn in_dedicated_cooldown(&self, proxy_name: &str, now: Instant) -> bool {
        if proxy_name.is_empty() {
            self.upstream_backoff
                .lock()
                .1
                .is_some_and(|ra| now < ra)
        } else {
            self.named_backoffs
                .lock()
                .get(proxy_name)
                .and_then(|(_, ra)| *ra)
                .is_some_and(|ra| now < ra)
        }
    }

    fn note_dedicated_failure(&self, proxy_name: &str) {
        let next_dur = |cur: Duration| -> Duration {
            if cur.is_zero() {
                DEFAULT_SOCKS_UDP_UPSTREAM_RETRY_BASE
            } else {
                (cur * 2).min(DEFAULT_SOCKS_UDP_UPSTREAM_RETRY_MAX)
            }
        };
        if proxy_name.is_empty() {
            let mut bo = self.upstream_backoff.lock();
            bo.0 = next_dur(bo.0);
            bo.1 = Some(Instant::now() + bo.0);
        } else {
            let mut map = self.named_backoffs.lock();
            let entry = map
                .entry(proxy_name.to_string())
                .or_insert((Duration::ZERO, None));
            entry.0 = next_dur(entry.0);
            entry.1 = Some(Instant::now() + entry.0);
        }
    }

    fn reset_dedicated_backoff(&self, proxy_name: &str) {
        if proxy_name.is_empty() {
            *self.upstream_backoff.lock() = (Duration::ZERO, None);
        } else {
            self.named_backoffs.lock().remove(proxy_name);
        }
    }

    async fn reset_dedicated_upstream(&self, proxy_name: &str, conn_id: u64) {
        if proxy_name.is_empty() {
            let mut g = self.upstream.lock().await;
            if g.as_ref().is_some_and(|c| c.conn_id == conn_id) {
                g.take();
            }
        } else {
            let mut g = self.named_upstreams.lock().await;
            if g.get(proxy_name).is_some_and(|c| c.conn_id == conn_id) {
                g.remove(proxy_name);
            }
        }
    }

    async fn send_via_dedicated_upstream(
        self: &Arc<Self>,
        proxy_name: &str,
        pkt: &[u8],
    ) -> Result<String> {
        let conn = self.get_or_init_dedicated_upstream(proxy_name).await?;
        match conn.udp.send_to(pkt, conn.relay_addr).await {
            Ok(_) => {
                self.reset_dedicated_backoff(proxy_name);
                Ok(conn.srv_label.clone())
            }
            Err(e) => {
                self.reset_dedicated_upstream(proxy_name, conn.conn_id).await;
                self.note_dedicated_failure(proxy_name);
                Err(CowError::Io(e))
            }
        }
    }

    async fn get_or_init_dedicated_upstream(
        self: &Arc<Self>,
        proxy_name: &str,
    ) -> Result<Arc<FlowUpstreamConn>> {
        if proxy_name.is_empty() {
            let mut g = self.upstream.lock().await;
            if self.closed.load(Ordering::Acquire) {
                return Err(CowError::Message("tproxy udp flow closed".into()));
            }
            if let Some(ref c) = *g {
                return Ok(Arc::clone(c));
            }
            if self.in_dedicated_cooldown("", Instant::now()) {
                return Err(CowError::Message("tproxy udp upstream in cooldown".into()));
            }
            let assoc = match self
                .mgr
                .state
                .parents
                .associate_udp(
                    self.mgr.state.config.tproxy_mark,
                    &self.mgr.state.timeouts,
                    &self.mgr.state.faults,
                )
                .await
            {
                Ok(a) => a,
                Err(e) => {
                    self.note_dedicated_failure("");
                    return Err(e);
                }
            };
            let c = self.build_dedicated_conn(assoc, "").await?;
            *g = Some(Arc::clone(&c));
            Ok(c)
        } else {
            let mut g = self.named_upstreams.lock().await;
            if self.closed.load(Ordering::Acquire) {
                return Err(CowError::Message("tproxy udp flow closed".into()));
            }
            if let Some(c) = g.get(proxy_name) {
                return Ok(Arc::clone(c));
            }
            if self.in_dedicated_cooldown(proxy_name, Instant::now()) {
                return Err(CowError::Message(format!(
                    "tproxy udp upstream ({proxy_name}) in cooldown"
                )));
            }
            let assoc = match self
                .mgr
                .state
                .parents
                .associate_rule_proxy_udp(
                    proxy_name,
                    self.mgr.state.config.tproxy_mark,
                    &self.mgr.state.timeouts,
                    &self.mgr.state.faults,
                )
                .await
            {
                Ok(a) => a,
                Err(e) => {
                    self.note_dedicated_failure(proxy_name);
                    return Err(e);
                }
            };
            let c = self.build_dedicated_conn(assoc, proxy_name).await?;
            g.insert(proxy_name.to_string(), Arc::clone(&c));
            Ok(c)
        }
    }

    async fn build_dedicated_conn(
        self: &Arc<Self>,
        assoc: SocksUdpAssoc,
        proxy_name: &str,
    ) -> Result<Arc<FlowUpstreamConn>> {
        let bind_addr = if assoc.relay_addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let udp = Arc::new(listen_outbound_udp(bind_addr, self.mgr.state.config.tproxy_mark).await?);
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let srv_label = assoc.parent.label();
        let relay_addr = assoc.relay_addr;
        let mut ctrl = assoc.ctrl_conn;

        let f_ctrl = Arc::clone(self);
        let pname_ctrl = proxy_name.to_string();
        let ctrl_h = tokio::spawn(async move {
            let mut b = [0u8; 64];
            loop {
                match ctrl.read(&mut b).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            f_ctrl.reset_dedicated_upstream(&pname_ctrl, conn_id).await;
        });

        let f_clone = Arc::clone(self);
        let u_clone = Arc::clone(&udp);
        let srv_clone = srv_label.clone();
        let pname_pump = proxy_name.to_string();
        let pump_h = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_SOCKS_UDP_PACKET_SIZE];
            let exp = unmap_sockaddr(relay_addr);
            while let Ok((n, from)) = u_clone.recv_from(&mut buf).await {
                if unmap_sockaddr(from) != exp {
                    continue;
                }
                if let Ok((_, _, reply_payload)) = parse_socks_udp_packet(&buf[..n]) {
                    f_clone
                        .mgr
                        .state
                        .traffic
                        .add(&srv_clone, false, 0, reply_payload.len() as i64);
                    f_clone.touch();
                    if let Err(e) = f_clone
                        .mgr
                        .reply_writer
                        .send_reply(f_clone.orig_dst, f_clone.client_addr, reply_payload)
                        .await
                    {
                        f_clone.mgr.state.health.inc_udp_reply_fail();
                        f_clone.mgr.state.faults.record(
                            "tproxy-udp",
                            &f_clone.orig_dst.to_string(),
                            &srv_clone,
                            &e.to_string(),
                        );
                    }
                }
            }
            f_clone.reset_dedicated_upstream(&pname_pump, conn_id).await;
        });

        Ok(Arc::new(FlowUpstreamConn {
            conn_id,
            udp,
            relay_addr,
            srv_label,
            ctrl_abort: ctrl_h.abort_handle(),
            pump_abort: pump_h.abort_handle(),
        }))
    }
}

struct SharedUpstreamRouteTable {
    by_orig_dst: HashMap<SocketAddr, Arc<TProxyUdpFlow>>,
    by_domain_port: HashMap<String, Arc<TProxyUdpFlow>>,
    sni_flows_by_port: HashMap<u16, HashMap<usize, Arc<TProxyUdpFlow>>>,
}

struct SharedUpstreamInner {
    udp: Arc<UdpSocket>,
    relay_addr: SocketAddr,
    srv_label: String,
    ctrl_abort: tokio::task::AbortHandle,
    pump_abort: tokio::task::AbortHandle,
}

impl Drop for SharedUpstreamInner {
    fn drop(&mut self) {
        self.ctrl_abort.abort();
        self.pump_abort.abort();
    }
}

pub struct TProxySharedUpstream {
    mgr: Arc<TProxyUdpManager>,
    proxy_name: String,
    conn: tokio::sync::Mutex<Option<Arc<SharedUpstreamInner>>>,
    backoff: Mutex<(Duration, Option<Instant>)>,
    routes: Mutex<SharedUpstreamRouteTable>,
    last_used_ms: AtomicI64,
    closed: AtomicBool,
}

impl TProxySharedUpstream {
    fn new(mgr: Arc<TProxyUdpManager>, proxy_name: String) -> Self {
        Self {
            mgr,
            proxy_name,
            conn: tokio::sync::Mutex::new(None),
            backoff: Mutex::new((Duration::ZERO, None)),
            routes: Mutex::new(SharedUpstreamRouteTable {
                by_orig_dst: HashMap::new(),
                by_domain_port: HashMap::new(),
                sni_flows_by_port: HashMap::new(),
            }),
            last_used_ms: AtomicI64::new(now_epoch_ms()),
            closed: AtomicBool::new(false),
        }
    }

    fn touch(&self) {
        self.last_used_ms.store(now_epoch_ms(), Ordering::Relaxed);
    }

    fn is_idle_and_unused(&self, now_ms: i64, idle_ms: i64) -> bool {
        if !self.routes.lock().by_orig_dst.is_empty() {
            return false;
        }
        now_ms.saturating_sub(self.last_used_ms.load(Ordering::Relaxed)) >= idle_ms
    }

    fn try_attach_flow(&self, flow: &Arc<TProxyUdpFlow>, dst_host: &str) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let mut rt = self.routes.lock();
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        if let Some(existing) = rt.by_orig_dst.get(&flow.orig_dst) {
            if !Arc::ptr_eq(existing, flow) {
                return false;
            }
        }
        let orig_ip_str = flow.orig_dst.ip().to_string();
        let is_sni = !dst_host.is_empty() && dst_host != orig_ip_str;
        let port = flow.orig_dst.port();
        if is_sni {
            if let Some(peers) = rt.sni_flows_by_port.get(&port) {
                if peers.keys().any(|&id| id != flow.flow_ptr_id()) {
                    return false;
                }
            }
        }
        rt.by_orig_dst.insert(flow.orig_dst, Arc::clone(flow));
        if is_sni {
            let dom_key = format!(
                "{}:{}",
                dst_host.trim_end_matches('.').to_ascii_lowercase(),
                port
            );
            rt.by_domain_port.insert(dom_key, Arc::clone(flow));
            rt.sni_flows_by_port
                .entry(port)
                .or_default()
                .insert(flow.flow_ptr_id(), Arc::clone(flow));
        }
        self.touch();
        true
    }

    fn detach_flow(&self, flow: &TProxyUdpFlow) {
        let mut rt = self.routes.lock();
        if rt
            .by_orig_dst
            .get(&flow.orig_dst)
            .is_some_and(|f| f.flow_ptr_id() == flow.flow_ptr_id())
        {
            rt.by_orig_dst.remove(&flow.orig_dst);
        }
        rt.by_domain_port
            .retain(|_, f| f.flow_ptr_id() != flow.flow_ptr_id());
        let port = flow.orig_dst.port();
        if let Some(peers) = rt.sni_flows_by_port.get_mut(&port) {
            peers.remove(&flow.flow_ptr_id());
            if peers.is_empty() {
                rt.sni_flows_by_port.remove(&port);
            }
        }
    }

    fn lookup_flow(&self, reply_host: &str, reply_port: u16) -> Option<Arc<TProxyUdpFlow>> {
        let rt = self.routes.lock();
        let clean = reply_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if let Some(f) = rt.by_domain_port.get(&format!("{clean}:{reply_port}")) {
            return Some(Arc::clone(f));
        }
        if let Ok(ip) = clean.parse::<IpAddr>() {
            let sa = unmap_sockaddr(SocketAddr::new(ip, reply_port));
            if let Some(f) = rt.by_orig_dst.get(&sa) {
                return Some(Arc::clone(f));
            }
        }
        if let Some(peers) = rt.sni_flows_by_port.get(&reply_port) {
            if peers.len() == 1 {
                return peers.values().next().cloned();
            }
        }
        None
    }

    async fn get_or_init(self: &Arc<Self>) -> Result<Arc<SharedUpstreamInner>> {
        let mut g = self.conn.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(CowError::Message("tproxy shared upstream closed".into()));
        }
        if let Some(ref c) = *g {
            return Ok(Arc::clone(c));
        }
        let now = Instant::now();
        if let (_, Some(ra)) = *self.backoff.lock() {
            if now < ra {
                return Err(CowError::Message("tproxy shared udp upstream in cooldown".into()));
            }
        }
        let assoc_res = if self.proxy_name.is_empty() {
            self.mgr
                .state
                .parents
                .associate_udp(
                    self.mgr.state.config.tproxy_mark,
                    &self.mgr.state.timeouts,
                    &self.mgr.state.faults,
                )
                .await
        } else {
            self.mgr
                .state
                .parents
                .associate_rule_proxy_udp(
                    &self.proxy_name,
                    self.mgr.state.config.tproxy_mark,
                    &self.mgr.state.timeouts,
                    &self.mgr.state.faults,
                )
                .await
        };
        let assoc = match assoc_res {
            Ok(a) => a,
            Err(e) => {
                self.note_failure();
                return Err(e);
            }
        };

        let bind_addr = if assoc.relay_addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let udp = Arc::new(listen_outbound_udp(bind_addr, self.mgr.state.config.tproxy_mark).await?);
        let srv_label = assoc.parent.label();
        let relay_addr = assoc.relay_addr;
        let mut ctrl = assoc.ctrl_conn;

        let su1 = Arc::clone(self);
        let ctrl_h = tokio::spawn(async move {
            let mut b = [0u8; 64];
            while let Ok(n) = ctrl.read(&mut b).await {
                if n == 0 {
                    break;
                }
            }
            su1.conn.lock().await.take();
        });

        let su2 = Arc::clone(self);
        let u_clone = Arc::clone(&udp);
        let srv_clone = srv_label.clone();
        let pump_h = tokio::spawn(async move {
            su2.pump_replies(u_clone, relay_addr, &srv_clone).await;
        });

        let inner = Arc::new(SharedUpstreamInner {
            udp,
            relay_addr,
            srv_label,
            ctrl_abort: ctrl_h.abort_handle(),
            pump_abort: pump_h.abort_handle(),
        });
        *g = Some(Arc::clone(&inner));
        Ok(inner)
    }

    fn in_cooldown(&self, now: Instant) -> bool {
        self.backoff.lock().1.is_some_and(|ra| now < ra)
    }

    fn note_failure(&self) {
        let mut bo = self.backoff.lock();
        bo.0 = if bo.0.is_zero() {
            DEFAULT_SOCKS_UDP_UPSTREAM_RETRY_BASE
        } else {
            (bo.0 * 2).min(DEFAULT_SOCKS_UDP_UPSTREAM_RETRY_MAX)
        };
        bo.1 = Some(Instant::now() + bo.0);
    }

    async fn send(self: &Arc<Self>, pkt: &[u8]) -> Result<String> {
        for attempt in 0..2 {
            let inner = self.get_or_init().await?;
            match inner.udp.send_to(pkt, inner.relay_addr).await {
                Ok(_) => {
                    *self.backoff.lock() = (Duration::ZERO, None);
                    self.touch();
                    return Ok(inner.srv_label.clone());
                }
                Err(e) => {
                    self.conn.lock().await.take();
                    if attempt == 1 || self.closed.load(Ordering::Acquire) {
                        self.note_failure();
                        return Err(CowError::Io(e));
                    }
                }
            }
        }
        Err(CowError::Message("tproxy shared udp upstream write failed".into()))
    }

    async fn pump_replies(
        self: Arc<Self>,
        udp: Arc<UdpSocket>,
        expected_relay: SocketAddr,
        upstream_label: &str,
    ) {
        let mut buf = vec![0u8; MAX_SOCKS_UDP_PACKET_SIZE];
        let exp = unmap_sockaddr(expected_relay);
        while let Ok((n, from_addr)) = udp.recv_from(&mut buf).await {
            if unmap_sockaddr(from_addr) != exp {
                continue;
            }
            let Ok((reply_host, reply_port, reply_payload)) = parse_socks_udp_packet(&buf[..n])
            else {
                continue;
            };
            let Some(flow) = self.lookup_flow(&reply_host, reply_port) else {
                continue;
            };
            if flow.closed.load(Ordering::Acquire) {
                continue;
            }
            self.mgr
                .state
                .traffic
                .add(upstream_label, false, 0, reply_payload.len() as i64);
            self.touch();
            flow.touch();
            if let Err(e) = self
                .mgr
                .reply_writer
                .send_reply(flow.orig_dst, flow.client_addr, reply_payload)
                .await
            {
                self.mgr.state.health.inc_udp_reply_fail();
                self.mgr.state.faults.record(
                    "tproxy-udp",
                    &flow.orig_dst.to_string(),
                    upstream_label,
                    &e.to_string(),
                );
            }
        }
        self.conn.lock().await.take();
    }

    async fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.mgr.state.health.dec_tproxy_shared();
        self.conn.lock().await.take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn test_parse_orig_dst_sockaddr() {
        let mut v4 = [0u8; 16];
        v4[0..2].copy_from_slice(&(2u16).to_ne_bytes());
        v4[2..4].copy_from_slice(&443u16.to_be_bytes());
        v4[4..8].copy_from_slice(&[93, 184, 216, 34]);
        let sa4 = parse_orig_dst_sockaddr(false, &v4).unwrap();
        assert_eq!(sa4, "93.184.216.34:443".parse::<SocketAddr>().unwrap());

        let mut v6 = [0u8; 28];
        v6[2..4].copy_from_slice(&8443u16.to_be_bytes());
        v6[8..24].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        let sa6 = parse_orig_dst_sockaddr(true, &v6).unwrap();
        assert_eq!(sa6, "[2001:db8::1]:8443".parse::<SocketAddr>().unwrap());
    }

    struct MockReplyWriter {
        replies: Mutex<Vec<(SocketAddr, SocketAddr, Vec<u8>)>>,
    }

    impl TProxyReplyWriter for MockReplyWriter {
        fn send_reply<'a>(
            &'a self,
            orig_dst: SocketAddr,
            client_addr: SocketAddr,
            payload: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + 'a>> {
            self.replies
                .lock()
                .push((orig_dst, client_addr, payload.to_vec()));
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn test_tproxy_udp_manager_self_guard_and_port_policy() {
        let mut cfg = Config::default();
        cfg.stat_file.clear();
        cfg.direct_file.clear();
        cfg.proxy_file.clear();
        cfg.block_file.clear();
        cfg.fault_file.clear();
        cfg.udp_allowed_port.restrict = true;
        cfg.udp_allowed_port.ports.insert(443);
        let state = AppState::build(cfg).unwrap();

        let rw = Arc::new(MockReplyWriter {
            replies: Mutex::new(Vec::new()),
        });
        let mgr = TProxyUdpManager::new(Arc::clone(&state), "0.0.0.0:7893".into(), rw);

        // Self target dropped
        mgr.handle_packet(
            "192.168.1.5:50000".parse().unwrap(),
            "127.0.0.1:7893".parse().unwrap(),
            b"hi",
        )
        .await;
        assert_eq!(mgr.flow_count(), 0);

        // Disallowed UDP port dropped
        mgr.handle_packet(
            "192.168.1.5:50000".parse().unwrap(),
            "8.8.8.8:53".parse().unwrap(),
            b"dns",
        )
        .await;
        assert_eq!(mgr.flow_count(), 0);
        let snapshot = state.health.snapshot(0);
        let json = serde_json::to_value(snapshot).unwrap();
        assert_eq!(json["udpDroppedPackets"], 2);
        assert_eq!(json["udpDropsByReason"]["tproxySelf"], 1);
        assert_eq!(json["udpDropsByReason"]["tproxyPortDenied"], 1);
        state.health.reset_counters();
        assert!(state.health.snapshot(0).udp_drops_by_reason.is_empty());
        assert_eq!(state.health.snapshot(0).udp_dropped_packets, 0);

        mgr.close().await;
    }

    #[tokio::test]
    async fn test_tproxy_udp_named_backoff_and_dedicated_reset() {
        let mut cfg = Config::default();
        cfg.stat_file.clear();
        cfg.direct_file.clear();
        cfg.proxy_file.clear();
        cfg.block_file.clear();
        cfg.fault_file.clear();
        let state = AppState::build(cfg).unwrap();

        let rw = Arc::new(MockReplyWriter {
            replies: Mutex::new(Vec::new()),
        });
        let mgr = TProxyUdpManager::new(Arc::clone(&state), "0.0.0.0:7893".into(), rw);

        let su = mgr.get_or_create_shared_upstream("proxy2").unwrap();
        assert!(!su.in_cooldown(Instant::now()));
        su.note_failure();
        assert!(su.in_cooldown(Instant::now()));

        let flow = mgr
            .get_or_create_flow(
                "192.168.1.5:50000".parse().unwrap(),
                "8.8.4.4:443".parse().unwrap(),
            )
            .unwrap();

        // First call fails because proxy2 is not configured, and records named backoff.
        let err1 = flow
            .get_or_init_dedicated_upstream("proxy2")
            .await
            .unwrap_err();
        assert!(!err1.to_string().contains("in cooldown"));

        // Immediate second call must short-circuit with cooldown.
        let err2 = flow
            .get_or_init_dedicated_upstream("proxy2")
            .await
            .unwrap_err();
        assert!(
            err2.to_string().contains("in cooldown"),
            "unexpected err2: {err2}"
        );

        // Resetting backoff allows retrying immediately.
        flow.reset_dedicated_backoff("proxy2");
        assert!(!flow.in_dedicated_cooldown("proxy2", Instant::now()));

        mgr.close().await;
    }

    #[tokio::test]
    async fn test_tproxy_udp_quic_fragmented_sni_reassembly_and_timeout() {
        let dir = std::env::temp_dir().join(format!("xrouter_tproxy_quic_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let block_file = dir.join("block.sites");
        std::fs::write(&block_file, "www.google.com\n").unwrap();

        let mut cfg = Config::default();
        cfg.stat_file.clear();
        cfg.direct_file.clear();
        cfg.proxy_file.clear();
        cfg.block_file = block_file.to_string_lossy().into_owned();
        cfg.fault_file.clear();
        cfg.tproxy_sniff = true;
        cfg.tproxy_sniff_timeout = Duration::from_millis(45);
        cfg.udp_allowed_port.allow_all = true;
        let state = AppState::build(cfg).unwrap();

        let rw = Arc::new(MockReplyWriter {
            replies: Mutex::new(Vec::new()),
        });
        let rw_dyn: Arc<dyn TProxyReplyWriter> = Arc::clone(&rw) as Arc<dyn TProxyReplyWriter>;
        let mgr = TProxyUdpManager::new(Arc::clone(&state), "0.0.0.0:7893".into(), rw_dyn);

        let dcid = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02];
        let frags = crate::sniff::quic::build_test_quic_fragmented_packets(
            0x0000_0001,
            &dcid,
            Some("www.google.com"),
            1250,
            1100,
        );
        assert_eq!(frags.len(), 2);

        // 1. In-order fragmented QUIC Initial packets: first held cleanly, second flushes both under www.google.com
        let cli1: SocketAddr = "192.168.1.50:51001".parse().unwrap();
        let dst1: SocketAddr = "142.250.190.4:443".parse().unwrap();
        mgr.handle_packet(cli1, dst1, &frags[0]).await;
        assert_eq!(state.traffic.snapshot().blocked_requests, 0);
        assert!(state.events.list("", "").is_empty());

        mgr.handle_packet(cli1, dst1, &frags[1]).await;
        assert_eq!(state.traffic.snapshot().blocked_requests, 2);
        let evs = state.events.list("www.google.com", "block");
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].reason, "user-block");

        // 2. Out-of-order fragmented QUIC Initial packets (pkt1 then pkt0)
        let cli2: SocketAddr = "192.168.1.50:51002".parse().unwrap();
        mgr.handle_packet(cli2, dst1, &frags[1]).await;
        assert_eq!(state.traffic.snapshot().blocked_requests, 2);
        mgr.handle_packet(cli2, dst1, &frags[0]).await;
        assert_eq!(state.traffic.snapshot().blocked_requests, 4);
        assert_eq!(state.health.snapshot(0).udp_drops_by_reason[&UdpDropReason::TproxyRule], 4);

        // 3. Timeout fallback: incomplete fragment flushes cleanly after tproxy_sniff_timeout
        let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_sock.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((n, peer)) = echo_sock.recv_from(&mut buf).await {
                let _ = echo_sock.send_to(&buf[..n], peer).await;
            }
        });
        let cli3: SocketAddr = "192.168.1.50:51003".parse().unwrap();
        mgr.handle_packet(cli3, echo_addr, &frags[0]).await;
        assert!(rw.replies.lock().is_empty(), "must buffer briefly until sniff timeout");

        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(rw.replies.lock().len(), 1, "incomplete fragment must flush after sniff timeout");

        echo_task.abort();
        mgr.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn quic_policy_respects_routes_and_counts_only_policy_drops() {
        use crate::sniff::quic::build_test_quic_initial_packet;
        let dcid = [1, 2, 3, 4, 5, 6, 7, 8];
        let client = "192.168.1.10:50101".parse().unwrap();
        let dst = "203.0.113.1:443".parse().unwrap();
        for (policy, sniff, expected) in [
            (QuicPolicy::BlockProxy, true, 2),
            (QuicPolicy::BlockProxy, false, 2),
            (QuicPolicy::Allow, true, 0),
        ] {
            let cfg = Config {
                quic_policy: policy, always_proxy: true, tproxy_sniff: sniff,
                stat_file: String::new(), direct_file: String::new(),
                block_file: String::new(), proxy_file: String::new(), fault_file: String::new(),
                ..Config::default()
            };
            let state = AppState::build(cfg).unwrap();
            let mgr = TProxyUdpManager::new(state.clone(), "0.0.0.0:7893".into(),
                Arc::new(MockReplyWriter { replies: Mutex::new(Vec::new()) }));
            let pkt = build_test_quic_initial_packet(1, &dcid, "test.example.org");
            mgr.handle_packet(client, dst, &pkt).await;
            mgr.handle_packet(client, dst, &[0x41; 32]).await;
            let metrics = state.health.snapshot(0);
            assert_eq!(metrics.quic_blocked_packets, expected);
            // Unblocked traffic reaches the original no-parent failure path.
            assert_eq!(metrics.udp_dropped_packets, 2 - expected);
            if expected > 0 {
                assert_eq!(state.events.list("", "block")[0].reason, "quic-block-proxy");
            }
            state.health.reset_counters();
            assert_eq!(state.health.snapshot(0).quic_blocked_packets, 0);
            mgr.close().await;
        }
    }

    #[tokio::test]
    async fn quic_direct_and_non_quic_udp_are_distinct() {
        use crate::sniff::quic::build_test_quic_initial_packet;
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = echo.local_addr().unwrap();
        let pkt = build_test_quic_initial_packet(0x6b3343cf, &[4; 8], "test.local");
        for policy in [QuicPolicy::BlockProxy, QuicPolicy::BlockAll] {
            let cfg = Config {
                quic_policy: policy, stat_file: String::new(), direct_file: String::new(),
                block_file: String::new(), proxy_file: String::new(), fault_file: String::new(),
                ..Config::default()
            };
            let state = AppState::build(cfg).unwrap();
            let mgr = TProxyUdpManager::new(state.clone(), "0.0.0.0:7893".into(),
                Arc::new(MockReplyWriter { replies: Mutex::new(Vec::new()) }));
            mgr.handle_packet("192.168.1.1:50100".parse().unwrap(), dst, &pkt).await;
            mgr.handle_packet("192.168.1.1:50101".parse().unwrap(), dst, b"ordinary udp").await;
            let mut buf = [0; 2048];
            let mut expected: Vec<&[u8]> = vec![b"ordinary udp"];
            if policy == QuicPolicy::BlockProxy { expected.insert(0, &pkt); }
            for data in expected {
                let (n, _) = tokio::time::timeout(Duration::from_secs(1), echo.recv_from(&mut buf)).await.unwrap().unwrap();
                assert_eq!(&buf[..n], data);
            }
            assert_eq!(state.health.snapshot(0).quic_blocked_packets, i64::from(policy == QuicPolicy::BlockAll));
            assert_eq!(state.health.snapshot(0).udp_dropped_packets, 0);
            mgr.close().await;
        }
    }
}
