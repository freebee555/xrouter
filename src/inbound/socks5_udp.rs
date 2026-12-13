use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Notify;

use crate::error::{CowError, Result};
use crate::inbound::socks5::{read_socks_addr, send_socks_reply};
use crate::observability::events::RouteEvent;
use crate::route::decision::{decide_initial_route, RouteMode};
use crate::observability::health::UdpDropReason;
use crate::state::AppState;
use crate::upstream::socket::{listen_outbound_udp, resolve_outbound_udp_addr};
use crate::upstream::socks5::SocksUdpAssoc;
use crate::url::{host_to_domain, join_host_port, split_host_port, Url};

pub const MAX_SOCKS_UDP_PACKET_SIZE: usize = 65535;
pub const DEFAULT_MAX_SOCKS_UDP_SESSIONS: i64 = 256;
pub const DEFAULT_SOCKS_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
pub const DEFAULT_SOCKS_UDP_TARGET_TTL: Duration = Duration::from_secs(3 * 60);
pub const MAX_SOCKS_UDP_TARGETS: usize = 512;
pub const MAX_SOCKS_UDP_LOGGED_DST: usize = 256;
pub const DENIED_UDP_LOG_INTERVAL: Duration = Duration::from_secs(5);
pub const DEFAULT_SOCKS_UDP_UPSTREAM_RETRY_BASE: Duration = Duration::from_millis(500);
pub const DEFAULT_SOCKS_UDP_UPSTREAM_RETRY_MAX: Duration = Duration::from_secs(15);

pub fn unmap_sockaddr(sa: SocketAddr) -> SocketAddr {
    match sa {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Parses an RFC 1928 §7 UDP datagram:
/// `RSV(2) + FRAG(1) + ATYP(1) + DST.ADDR + DST.PORT(2) + DATA`.
pub fn parse_socks_udp_packet(pkt: &[u8]) -> Result<(String, u16, &[u8])> {
    if pkt.len() < 4 {
        return Err(CowError::Message("socks5 udp: packet too short".into()));
    }
    if pkt[0] != 0x00 || pkt[1] != 0x00 {
        return Err(CowError::Message("socks5 udp: invalid reserved bytes".into()));
    }
    if pkt[2] != 0x00 {
        return Err(CowError::Message(
            "socks5 udp: fragmented datagrams not supported".into(),
        ));
    }

    let (dst_host, dst_port, payload) = match pkt[3] {
        0x01 => {
            if pkt.len() < 10 {
                return Err(CowError::Message(
                    "socks5 udp: truncated IPv4 header".into(),
                ));
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            (ip.to_string(), port, &pkt[10..])
        }
        0x03 => {
            if pkt.len() < 5 {
                return Err(CowError::Message(
                    "socks5 udp: truncated domain length".into(),
                ));
            }
            let dlen = pkt[4] as usize;
            if dlen == 0 || pkt.len() < 5 + dlen + 2 {
                return Err(CowError::Message(
                    "socks5 udp: invalid domain header".into(),
                ));
            }
            let host = String::from_utf8_lossy(&pkt[5..5 + dlen]).into_owned();
            let port = u16::from_be_bytes([pkt[5 + dlen], pkt[5 + dlen + 1]]);
            (host, port, &pkt[5 + dlen + 2..])
        }
        0x04 => {
            if pkt.len() < 22 {
                return Err(CowError::Message(
                    "socks5 udp: truncated IPv6 header".into(),
                ));
            }
            let oct: [u8; 16] = pkt[4..20].try_into().unwrap();
            let ip = Ipv6Addr::from(oct);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            (ip.to_string(), port, &pkt[22..])
        }
        other => {
            return Err(CowError::Message(format!(
                "socks5 udp: unsupported ATYP 0x{other:02x}"
            )));
        }
    };

    if dst_port == 0 {
        return Err(CowError::Message(
            "socks5 udp: destination port is 0".into(),
        ));
    }
    Ok((dst_host, dst_port, payload))
}

pub fn encode_socks_udp_packet(dst_host: &str, dst_port: u16, payload: &[u8]) -> Result<Vec<u8>> {
    let trimmed = dst_host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                let mut pkt = vec![0u8; 10 + payload.len()];
                pkt[3] = 0x01;
                pkt[4..8].copy_from_slice(&v4.octets());
                pkt[8..10].copy_from_slice(&dst_port.to_be_bytes());
                pkt[10..].copy_from_slice(payload);
                return Ok(pkt);
            }
            IpAddr::V6(v6) => {
                let mut pkt = vec![0u8; 22 + payload.len()];
                pkt[3] = 0x04;
                pkt[4..20].copy_from_slice(&v6.octets());
                pkt[20..22].copy_from_slice(&dst_port.to_be_bytes());
                pkt[22..].copy_from_slice(payload);
                return Ok(pkt);
            }
        }
    }

    if dst_host.is_empty() || dst_host.len() > 255 {
        return Err(CowError::Message(format!(
            "socks5 udp: host length {} out of range",
            dst_host.len()
        )));
    }
    let mut pkt = vec![0u8; 5 + dst_host.len() + 2 + payload.len()];
    pkt[3] = 0x03;
    pkt[4] = dst_host.len() as u8;
    pkt[5..5 + dst_host.len()].copy_from_slice(dst_host.as_bytes());
    pkt[5 + dst_host.len()..5 + dst_host.len() + 2].copy_from_slice(&dst_port.to_be_bytes());
    pkt[5 + dst_host.len() + 2..].copy_from_slice(payload);
    Ok(pkt)
}

pub async fn send_socks_addr_reply<S: AsyncWrite + Unpin>(
    conn: &mut S,
    rep: u8,
    ip: Option<IpAddr>,
    port: u16,
) -> std::io::Result<()> {
    match ip {
        Some(IpAddr::V4(v4)) => {
            let oct = v4.octets();
            let pb = port.to_be_bytes();
            conn.write_all(&[0x05, rep, 0x00, 0x01, oct[0], oct[1], oct[2], oct[3], pb[0], pb[1]])
                .await
        }
        Some(IpAddr::V6(v6)) => {
            let mut buf = [0u8; 22];
            buf[0] = 0x05;
            buf[1] = rep;
            buf[3] = 0x04;
            buf[4..20].copy_from_slice(&v6.octets());
            buf[20..22].copy_from_slice(&port.to_be_bytes());
            conn.write_all(&buf).await
        }
        None => {
            let pb = port.to_be_bytes();
            conn.write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, pb[0], pb[1]])
                .await
        }
    }
}

#[derive(Debug)]
pub struct UdpTargetSet {
    entries: Mutex<HashMap<SocketAddr, Instant>>,
    ttl: Duration,
    max_entries: usize,
}

impl UdpTargetSet {
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            ttl,
            max_entries,
        }
    }

    pub fn record(&self, addr: SocketAddr, now: Instant) {
        let ap = unmap_sockaddr(addr);
        let mut map = self.entries.lock();
        if !map.contains_key(&ap) && self.max_entries > 0 && map.len() >= self.max_entries {
            if !self.ttl.is_zero() {
                map.retain(|_, t| now.saturating_duration_since(*t) <= self.ttl);
            }
            if map.len() >= self.max_entries {
                if let Some(oldest) = map.iter().min_by_key(|(_, t)| *t).map(|(k, _)| *k) {
                    map.remove(&oldest);
                }
            }
        }
        map.insert(ap, now);
    }

    pub fn contains(&self, addr: SocketAddr, now: Instant) -> bool {
        let ap = unmap_sockaddr(addr);
        let mut map = self.entries.lock();
        let Some(&t) = map.get(&ap) else {
            return false;
        };
        if !self.ttl.is_zero() && now.saturating_duration_since(t) > self.ttl {
            map.remove(&ap);
            return false;
        }
        map.insert(ap, now);
        true
    }
}

struct UpstreamSlot {
    udp: Arc<UdpSocket>,
    relay_addr: SocketAddr,
    srv_label: String,
    ctrl_abort: tokio::task::AbortHandle,
    pump_abort: tokio::task::AbortHandle,
    assoc_id: u64,
}

impl Drop for UpstreamSlot {
    fn drop(&mut self) {
        self.ctrl_abort.abort();
        self.pump_abort.abort();
    }
}

#[derive(Default)]
struct BackoffState {
    backoff: Duration,
    retry_after: Option<Instant>,
}

impl BackoffState {
    fn in_cooldown(&self, now: Instant) -> Option<Duration> {
        self.retry_after.and_then(|ra| {
            if now < ra {
                Some(ra - now)
            } else {
                None
            }
        })
    }

    fn note_failure(&mut self, now: Instant) {
        if self.backoff.is_zero() {
            self.backoff = DEFAULT_SOCKS_UDP_UPSTREAM_RETRY_BASE;
        } else {
            self.backoff = (self.backoff * 2).min(DEFAULT_SOCKS_UDP_UPSTREAM_RETRY_MAX);
        }
        self.retry_after = Some(now + self.backoff);
    }

    fn reset(&mut self) {
        self.backoff = Duration::ZERO;
        self.retry_after = None;
    }
}

pub async fn handle_socks_udp_associate<S>(
    state: Arc<AppState>,
    mut client_conn: S,
    atyp: u8,
    remote_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(Some((_, req_port))) = read_socks_addr(&mut client_conn, atyp, true).await else {
        let _ = send_socks_reply(&mut client_conn, 0x08).await;
        return;
    };

    let client_ip_str = remote_addr.map(|a| a.ip().to_string()).unwrap_or_default();
    if !state
        .health
        .try_acquire_socks_udp_slot(DEFAULT_MAX_SOCKS_UDP_SESSIONS)
    {
        state.health.inc_udp_drop(UdpDropReason::SocksSessionLimit);
        state.faults.record(
            "socks-udp",
            &client_ip_str,
            "",
            &format!("active sessions reached limit ({DEFAULT_MAX_SOCKS_UDP_SESSIONS})"),
        );
        tracing::error!(
            "socks5 udp associate rejected: active sessions reached limit ({DEFAULT_MAX_SOCKS_UDP_SESSIONS})"
        );
        let _ = send_socks_reply(&mut client_conn, 0x01).await;
        return;
    }

    struct SlotGuard(Arc<AppState>);
    impl Drop for SlotGuard {
        fn drop(&mut self) {
            self.0.health.dec_socks_udp();
        }
    }
    let _slot_guard = SlotGuard(Arc::clone(&state));

    let local_ip = local_addr.map(|a| a.ip());
    let bind_addr = match local_ip {
        Some(ip) if !ip.is_unspecified() => SocketAddr::new(ip, 0),
        _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    };

    let client_udp = match UdpSocket::bind(bind_addr).await {
        Ok(u) => Arc::new(u),
        Err(e) => {
            tracing::error!("socks5 udp listen failed on {bind_addr}: {e}");
            let _ = send_socks_reply(&mut client_conn, 0x01).await;
            return;
        }
    };

    let bound_local = client_udp.local_addr().ok();
    let mut reply_ip = bound_local.map(|a| a.ip());
    if reply_ip.is_none_or(|ip| ip.is_unspecified()) {
        reply_ip = local_ip;
    }
    let reply_port = bound_local.map(|a| a.port()).unwrap_or(0);

    if send_socks_addr_reply(&mut client_conn, 0x00, reply_ip, reply_port)
        .await
        .is_err()
    {
        return;
    }

    let expected_client_ip = remote_addr.map(|a| match a.ip() {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    });

    let sess = Arc::new(SocksUdpSession {
        state,
        client_udp,
        client_ip_str,
        expected_client_ip,
        expected_client_port: req_port,
        pinned_client_addr: Mutex::new(None),
        direct_targets: UdpTargetSet::new(DEFAULT_SOCKS_UDP_TARGET_TTL, MAX_SOCKS_UDP_TARGETS),
        direct_udp: tokio::sync::Mutex::new(None),
        direct_pump_abort: Mutex::new(None),
        default_upstream: tokio::sync::Mutex::new(None),
        default_backoff: Mutex::new(BackoffState::default()),
        named_upstreams: tokio::sync::Mutex::new(HashMap::new()),
        named_backoffs: Mutex::new(HashMap::new()),
        next_assoc_id: AtomicI64::new(1),
        logged_dst: Mutex::new(HashMap::new()),
        last_denied_log: Mutex::new(None),
        last_activity_ms: AtomicI64::new(now_epoch_ms()),
        close_notify: Notify::new(),
    });

    sess.run(client_conn).await;
}

fn now_epoch_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

struct SocksUdpSession {
    state: Arc<AppState>,
    client_udp: Arc<UdpSocket>,
    client_ip_str: String,
    expected_client_ip: Option<IpAddr>,
    expected_client_port: u16,

    pinned_client_addr: Mutex<Option<SocketAddr>>,
    direct_targets: UdpTargetSet,
    direct_udp: tokio::sync::Mutex<Option<Arc<UdpSocket>>>,
    direct_pump_abort: Mutex<Option<tokio::task::AbortHandle>>,

    default_upstream: tokio::sync::Mutex<Option<Arc<UpstreamSlot>>>,
    default_backoff: Mutex<BackoffState>,
    named_upstreams: tokio::sync::Mutex<HashMap<String, Arc<UpstreamSlot>>>,
    named_backoffs: Mutex<HashMap<String, BackoffState>>,
    next_assoc_id: AtomicI64,

    logged_dst: Mutex<HashMap<String, ()>>,
    last_denied_log: Mutex<Option<Instant>>,
    last_activity_ms: AtomicI64,
    close_notify: Notify,
}

impl SocksUdpSession {
    fn touch(&self) {
        self.last_activity_ms
            .store(now_epoch_ms(), Ordering::Relaxed);
    }

    fn is_allowed_client_source(&self, src: SocketAddr) -> bool {
        let src = unmap_sockaddr(src);
        if src.port() == 0 {
            return false;
        }
        if let Some(exp_ip) = self.expected_client_ip {
            if src.ip() != exp_ip {
                return false;
            }
        }
        if self.expected_client_port != 0 && src.port() != self.expected_client_port {
            return false;
        }
        let pinned = *self.pinned_client_addr.lock();
        if let Some(p) = pinned {
            return unmap_sockaddr(p) == src;
        }
        true
    }

    fn pin_client_addr(&self, src: SocketAddr) -> bool {
        let src = unmap_sockaddr(src);
        if src.port() == 0 {
            return false;
        }
        let mut guard = self.pinned_client_addr.lock();
        match *guard {
            None => {
                *guard = Some(src);
                true
            }
            Some(p) => unmap_sockaddr(p) == src,
        }
    }

    fn record_event_once(&self, url: &Url, action: &str, reason: &str, upstream: &str) {
        let key = format!("{}|{action}", url.host_port);
        {
            let mut logged = self.logged_dst.lock();
            if logged.contains_key(&key) || logged.len() >= MAX_SOCKS_UDP_LOGGED_DST {
                return;
            }
            logged.insert(key, ());
        }
        self.state.events.record(RouteEvent {
            protocol: "SOCKS5-UDP".to_string(),
            host: url.host.clone(),
            host_port: url.host_port.clone(),
            domain: url.domain.clone(),
            client: self.client_ip_str.clone(),
            action: action.to_string(),
            reason: reason.to_string(),
            upstream: upstream.to_string(),
            ..Default::default()
        });
    }

    fn record_rate_limited_event(
        &self,
        dst_host: &str,
        dst_port: u16,
        action: &str,
        reason: &str,
        err_msg: &str,
    ) {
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
        self.state.events.record(RouteEvent {
            protocol: "SOCKS5-UDP".to_string(),
            host: dst_host.to_string(),
            host_port: join_host_port(dst_host, &dst_port.to_string()),
            domain: host_to_domain(dst_host),
            client: self.client_ip_str.clone(),
            action: action.to_string(),
            reason: reason.to_string(),
            error: err_msg.to_string(),
            ..Default::default()
        });
    }

    async fn get_or_init_direct(self: &Arc<Self>) -> Result<Arc<UdpSocket>> {
        let mut guard = self.direct_udp.lock().await;
        if let Some(ref sock) = *guard {
            return Ok(Arc::clone(sock));
        }
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let sock = Arc::new(listen_outbound_udp(bind_addr, self.state.config.tproxy_mark).await?);
        let sess = Arc::clone(self);
        let s_clone = Arc::clone(&sock);
        let handle = tokio::spawn(async move {
            sess.pump_direct_replies(s_clone).await;
        });
        *self.direct_pump_abort.lock() = Some(handle.abort_handle());
        *guard = Some(Arc::clone(&sock));
        Ok(sock)
    }

    async fn reset_direct(&self, target: Option<&Arc<UdpSocket>>) {
        let mut guard = self.direct_udp.lock().await;
        if let (Some(cur), Some(t)) = (guard.as_ref(), target) {
            if !Arc::ptr_eq(cur, t) {
                return;
            }
        }
        if guard.take().is_some() {
            if let Some(ab) = self.direct_pump_abort.lock().take() {
                ab.abort();
            }
        }
    }

    async fn send_via_direct(self: &Arc<Self>, payload: &[u8], dst_addr: SocketAddr) -> Result<()> {
        let mut last_err = None;
        for _ in 0..2 {
            let sock = self.get_or_init_direct().await?;
            self.direct_targets.record(dst_addr, Instant::now());
            match sock.send_to(payload, dst_addr).await {
                Ok(_) => return Ok(()),
                Err(e) => {
                    last_err = Some(e);
                    self.reset_direct(Some(&sock)).await;
                }
            }
        }
        Err(CowError::Io(last_err.unwrap_or_else(|| {
            std::io::Error::other("direct udp write failed")
        })))
    }

    async fn pump_direct_replies(self: Arc<Self>, sock: Arc<UdpSocket>) {
        let mut buf = vec![0u8; MAX_SOCKS_UDP_PACKET_SIZE];
        loop {
            let Ok((n, remote_addr)) = sock.recv_from(&mut buf).await else {
                break;
            };
            if !self.direct_targets.contains(remote_addr, Instant::now()) {
                continue;
            }
            let Some(cli_addr) = *self.pinned_client_addr.lock() else {
                continue;
            };
            let remote = unmap_sockaddr(remote_addr);
            let Ok(pkt) = encode_socks_udp_packet(&remote.ip().to_string(), remote.port(), &buf[..n])
            else {
                continue;
            };
            self.state.traffic.add("direct", true, 0, n as i64);
            self.touch();
            if let Err(e) = self.client_udp.send_to(&pkt, cli_addr).await {
                self.state.health.inc_udp_reply_fail();
                self.state
                    .faults
                    .record("socks-udp", &remote.to_string(), "direct", &e.to_string());
            }
        }
        self.reset_direct(Some(&sock)).await;
    }

    async fn get_or_init_upstream(self: &Arc<Self>, proxy_name: &str) -> Result<Arc<UpstreamSlot>> {
        let now = Instant::now();
        if proxy_name.is_empty() {
            let mut guard = self.default_upstream.lock().await;
            if let Some(ref slot) = *guard {
                return Ok(Arc::clone(slot));
            }
            if let Some(wait) = self.default_backoff.lock().in_cooldown(now) {
                return Err(CowError::Message(format!(
                    "socks5 udp upstream in reconnect cooldown ({}ms remaining)",
                    wait.as_millis()
                )));
            }
            let assoc = match self
                .state
                .parents
                .associate_udp(
                    self.state.config.tproxy_mark,
                    &self.state.timeouts,
                    &self.state.faults,
                )
                .await
            {
                Ok(a) => a,
                Err(e) => {
                    self.default_backoff.lock().note_failure(Instant::now());
                    return Err(e);
                }
            };
            let slot = self.build_upstream_slot(assoc, "").await?;
            *guard = Some(Arc::clone(&slot));
            Ok(slot)
        } else {
            let mut guard = self.named_upstreams.lock().await;
            if let Some(slot) = guard.get(proxy_name) {
                return Ok(Arc::clone(slot));
            }
            if let Some(wait) = self
                .named_backoffs
                .lock()
                .get(proxy_name)
                .and_then(|b| b.in_cooldown(now))
            {
                return Err(CowError::Message(format!(
                    "socks5 udp upstream ({proxy_name}) in reconnect cooldown ({}ms remaining)",
                    wait.as_millis()
                )));
            }
            let assoc = match self
                .state
                .parents
                .associate_rule_proxy_udp(
                    proxy_name,
                    self.state.config.tproxy_mark,
                    &self.state.timeouts,
                    &self.state.faults,
                )
                .await
            {
                Ok(a) => a,
                Err(e) => {
                    self.named_backoffs
                        .lock()
                        .entry(proxy_name.to_string())
                        .or_default()
                        .note_failure(Instant::now());
                    return Err(e);
                }
            };
            let slot = self.build_upstream_slot(assoc, proxy_name).await?;
            guard.insert(proxy_name.to_string(), Arc::clone(&slot));
            Ok(slot)
        }
    }

    async fn build_upstream_slot(
        self: &Arc<Self>,
        assoc: SocksUdpAssoc,
        proxy_name: &str,
    ) -> Result<Arc<UpstreamSlot>> {
        let bind_addr = if assoc.relay_addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let udp = Arc::new(
            listen_outbound_udp(bind_addr, self.state.config.tproxy_mark)
                .await
                .map_err(CowError::Io)?,
        );
        let assoc_id = self.next_assoc_id.fetch_add(1, Ordering::Relaxed) as u64;
        let srv_label = assoc.parent.label();
        let relay_addr = assoc.relay_addr;
        let mut ctrl_conn: TcpStream = assoc.ctrl_conn;

        let sess1 = Arc::clone(self);
        let p_name1 = proxy_name.to_string();
        let ctrl_handle = tokio::spawn(async move {
            let mut b = [0u8; 64];
            loop {
                match ctrl_conn.read(&mut b).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            sess1.reset_upstream(&p_name1, assoc_id).await;
        });

        let sess2 = Arc::clone(self);
        let u_clone = Arc::clone(&udp);
        let srv_clone = srv_label.clone();
        let p_name2 = proxy_name.to_string();
        let pump_handle = tokio::spawn(async move {
            sess2
                .pump_upstream_replies(u_clone, relay_addr, &srv_clone, &p_name2, assoc_id)
                .await;
        });

        Ok(Arc::new(UpstreamSlot {
            udp,
            relay_addr,
            srv_label,
            ctrl_abort: ctrl_handle.abort_handle(),
            pump_abort: pump_handle.abort_handle(),
            assoc_id,
        }))
    }

    async fn reset_upstream(&self, proxy_name: &str, assoc_id: u64) {
        if proxy_name.is_empty() {
            let mut guard = self.default_upstream.lock().await;
            if guard.as_ref().is_some_and(|s| s.assoc_id == assoc_id) {
                guard.take();
            }
        } else {
            let mut guard = self.named_upstreams.lock().await;
            if guard.get(proxy_name).is_some_and(|s| s.assoc_id == assoc_id) {
                guard.remove(proxy_name);
            }
        }
    }

    async fn pump_upstream_replies(
        self: Arc<Self>,
        udp: Arc<UdpSocket>,
        expected_relay: SocketAddr,
        upstream_label: &str,
        proxy_name: &str,
        assoc_id: u64,
    ) {
        let mut buf = vec![0u8; MAX_SOCKS_UDP_PACKET_SIZE];
        let exp = unmap_sockaddr(expected_relay);
        loop {
            let Ok((n, from_addr)) = udp.recv_from(&mut buf).await else {
                break;
            };
            let from = unmap_sockaddr(from_addr);
            if from != exp {
                continue;
            }
            let Some(cli_addr) = *self.pinned_client_addr.lock() else {
                continue;
            };
            let Ok((_, _, reply_payload)) = parse_socks_udp_packet(&buf[..n]) else {
                continue;
            };
            self.state
                .traffic
                .add(upstream_label, false, 0, reply_payload.len() as i64);
            self.touch();
            if let Err(e) = self.client_udp.send_to(&buf[..n], cli_addr).await {
                self.state.health.inc_udp_reply_fail();
                self.state.faults.record(
                    "socks-udp",
                    &cli_addr.to_string(),
                    upstream_label,
                    &e.to_string(),
                );
            }
        }
        self.reset_upstream(proxy_name, assoc_id).await;
    }

    async fn send_via_upstream(self: &Arc<Self>, proxy_name: &str, pkt: &[u8]) -> Result<String> {
        let mut last_err = None;
        for _ in 0..2 {
            let slot = self.get_or_init_upstream(proxy_name).await?;
            match slot.udp.send_to(pkt, slot.relay_addr).await {
                Ok(_) => {
                    if proxy_name.is_empty() {
                        self.default_backoff.lock().reset();
                    } else if let Some(b) = self.named_backoffs.lock().get_mut(proxy_name) {
                        b.reset();
                    }
                    return Ok(slot.srv_label.clone());
                }
                Err(e) => {
                    last_err = Some(CowError::Io(e));
                    self.reset_upstream(proxy_name, slot.assoc_id).await;
                }
            }
        }
        let now = Instant::now();
        if proxy_name.is_empty() {
            self.default_backoff.lock().note_failure(now);
        } else {
            self.named_backoffs
                .lock()
                .entry(proxy_name.to_string())
                .or_default()
                .note_failure(now);
        }
        Err(last_err.unwrap_or_else(|| CowError::Message("socks5 udp upstream relay failed".into())))
    }

    async fn run<S: AsyncRead + Unpin + Send + 'static>(self: Arc<Self>, mut client_conn: S) {
        let sess_ctrl = Arc::clone(&self);
        let ctrl_task = tokio::spawn(async move {
            let mut b = [0u8; 64];
            loop {
                match client_conn.read(&mut b).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            sess_ctrl.close_notify.notify_waiters();
        });

        let mut buf = vec![0u8; MAX_SOCKS_UDP_PACKET_SIZE];
        let mut idle_tick = tokio::time::interval(Duration::from_secs(30));
        idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = self.close_notify.notified() => {
                    break;
                }
                _ = idle_tick.tick() => {
                    let last = self.last_activity_ms.load(Ordering::Relaxed);
                    if now_epoch_ms().saturating_sub(last) >= DEFAULT_SOCKS_UDP_IDLE_TIMEOUT.as_millis() as i64 {
                        break;
                    }
                }
                recv_res = self.client_udp.recv_from(&mut buf) => {
                    let Ok((n, src_addr)) = recv_res else {
                        break;
                    };
                    if !self.is_allowed_client_source(src_addr) {
                        self.state.health.inc_udp_drop(UdpDropReason::SocksSource);
                        continue;
                    }
                    let Ok((dst_host, dst_port, payload)) = parse_socks_udp_packet(&buf[..n]) else {
                        self.state.health.inc_udp_drop(UdpDropReason::SocksMalformed);
                        continue;
                    };
                    let payload_len = payload.len();
                    if !self.pin_client_addr(src_addr) {
                        self.state.health.inc_udp_drop(UdpDropReason::SocksSource);
                        continue;
                    }
                    if !self.state.config.is_udp_port_allowed(dst_port) {
                        self.state.health.inc_udp_drop(UdpDropReason::SocksPortDenied);
                        self.record_rate_limited_event(
                            &dst_host,
                            dst_port,
                            "failed",
                            "udp-port-denied",
                            "port not allowed by udpAllowedPort",
                        );
                        continue;
                    }
                    self.touch();

                    let mut url = Url::default();
                    url.parse_host_port(&join_host_port(&dst_host, &dst_port.to_string()));
                    let site_info = self.state.site_stat.get_visit_cnt(&url, !self.state.parents.empty());
                    let has_parent = !self.state.parents.empty();
                    let decision = decide_initial_route(
                        Some(&url),
                        Some(&site_info),
                        &self.state.site_stat,
                        &self.state.rules,
                        self.state.config.always_proxy,
                        has_parent,
                        "udp",
                        false,
                    );

                    if decision.mode == RouteMode::Block {
                        self.state.health.inc_udp_drop(UdpDropReason::SocksRule);
                        self.state.traffic.inc_blocked();
                        self.record_rate_limited_event(&dst_host, dst_port, "block", &decision.reason, "");
                        continue;
                    }

                    // One association can carry unrelated datagrams. Match the
                    // inner QUIC Initial, never block the entire association.
                    if let Some(reason) = super::quic_block_reason(self.state.config.quic_policy, decision.mode) {
                        if crate::sniff::quic::is_quic_initial(payload) {
                            self.state.health.inc_quic_block();
                            self.record_event_once(&url, "block", reason, "");
                            continue;
                        }
                    }

                    let mut fallback_from_proxy = false;
                    if decision.mode == RouteMode::ProxyOnly && !decision.proxy_name.is_empty() {
                        match self.send_via_upstream(&decision.proxy_name, &buf[..n]).await {
                            Ok(srv_label) => {
                                self.state.traffic.add(&srv_label, false, payload_len as i64, 0);
                                self.record_event_once(&url, "proxy", &decision.reason, &srv_label);
                            }
                            Err(e) => {
                                self.state.health.inc_udp_drop(UdpDropReason::SocksUpstream);
                                self.state.faults.record("socks-udp", &url.host_port, &decision.proxy_name, &e.to_string());
                                self.record_rate_limited_event(&dst_host, dst_port, "failed", &decision.reason, &e.to_string());
                            }
                        }
                        continue;
                    }

                    if decision.mode == RouteMode::ProxyOnly || decision.mode == RouteMode::ProxyWithDirectFallback {
                        if has_parent {
                            match self.send_via_upstream("", &buf[..n]).await {
                                Ok(srv_label) => {
                                    self.state.traffic.add(&srv_label, false, payload_len as i64, 0);
                                    self.record_event_once(&url, "proxy", &decision.reason, &srv_label);
                                    continue;
                                }
                                Err(e) if decision.mode == RouteMode::ProxyOnly => {
                                    self.state.health.inc_udp_drop(UdpDropReason::SocksUpstream);
                                    self.state.faults.record("socks-udp", &url.host_port, "proxy", &e.to_string());
                                    self.record_rate_limited_event(&dst_host, dst_port, "failed", &decision.reason, &e.to_string());
                                    continue;
                                }
                                Err(_) => {
                                    fallback_from_proxy = true;
                                }
                            }
                        } else if decision.mode == RouteMode::ProxyOnly {
                            self.state.health.inc_udp_drop(UdpDropReason::SocksNoParent);
                            self.record_rate_limited_event(&dst_host, dst_port, "failed", &decision.reason, "no parent proxy");
                            continue;
                        }
                    }

                    let dst_addr = match resolve_outbound_udp_addr(&dst_host, dst_port, self.state.config.tproxy_mark).await {
                        Ok(a) => a,
                        Err(e) => {
                            self.state.health.inc_udp_drop(UdpDropReason::SocksResolve);
                            self.state.faults.record("socks-udp", &url.host_port, "direct", &e.to_string());
                            self.record_rate_limited_event(&dst_host, dst_port, "failed", "direct-resolve-failed", &e.to_string());
                            continue;
                        }
                    };
                    if let Err(e) = self.send_via_direct(payload, dst_addr).await {
                        self.state.health.inc_udp_drop(UdpDropReason::SocksDirect);
                        self.state.faults.record("socks-udp", &url.host_port, "direct", &e.to_string());
                        self.record_rate_limited_event(&dst_host, dst_port, "failed", "direct-write-failed", &e.to_string());
                        continue;
                    }
                    self.state.traffic.add("direct", true, payload_len as i64, 0);
                    let reason = if fallback_from_proxy {
                        "proxy-fallback-direct"
                    } else if decision.reason.is_empty() {
                        "direct"
                    } else {
                        &decision.reason
                    };
                    self.record_event_once(&url, "direct", reason, "direct");
                }
            }
        }

        ctrl_task.abort();
        self.reset_direct(None).await;
        self.default_upstream.lock().await.take();
        self.named_upstreams.lock().await.clear();
    }
}

pub fn format_host_port_clean(host_port: &str) -> Option<(String, u16)> {
    let (h, p_str) = split_host_port(host_port)?;
    let port: u16 = p_str.parse().ok()?;
    Some((h, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_socks_udp_packet_roundtrip() {
        let p4 = encode_socks_udp_packet("1.2.3.4", 443, b"hello").unwrap();
        let (h, port, data) = parse_socks_udp_packet(&p4).unwrap();
        assert_eq!(h, "1.2.3.4");
        assert_eq!(port, 443);
        assert_eq!(data, b"hello");

        let pd = encode_socks_udp_packet("dns.google", 53, b"\x01\x02").unwrap();
        let (hd, portd, datad) = parse_socks_udp_packet(&pd).unwrap();
        assert_eq!(hd, "dns.google");
        assert_eq!(portd, 53);
        assert_eq!(datad, b"\x01\x02");

        let p6 = encode_socks_udp_packet("2001:db8::1", 8443, b"quic").unwrap();
        let (h6, port6, data6) = parse_socks_udp_packet(&p6).unwrap();
        assert_eq!(h6, "2001:db8::1");
        assert_eq!(port6, 8443);
        assert_eq!(data6, b"quic");

        // Reject fragmented or non-zero RSV
        let mut bad = p4.clone();
        bad[2] = 0x01;
        assert!(parse_socks_udp_packet(&bad).is_err());
    }

    #[tokio::test]
    async fn quic_policy_on_socks_and_mixed_keeps_other_udp_working() {
        use crate::config::{Config, QuicPolicy};
        use crate::inbound::mixed::handle_mixed_connection;
        use crate::inbound::http::HttpListenerMeta;
        use crate::inbound::socks5::handle_socks_connection;
        use crate::sniff::quic::build_test_quic_initial_packet;
        use tokio::net::TcpListener;

        for mixed in [false, true] {
            for policy in [QuicPolicy::Allow, QuicPolicy::BlockProxy, QuicPolicy::BlockAll] {
                let cfg = Config {
                    quic_policy: policy, always_proxy: true,
                    stat_file: String::new(), direct_file: String::new(),
                    block_file: String::new(), proxy_file: String::new(), fault_file: String::new(),
                    ..Config::default()
                };
                let state = AppState::build(cfg).unwrap();
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let st = state.clone();
                let task = tokio::spawn(async move {
                    let (tcp, peer) = listener.accept().await.unwrap();
                    if mixed {
                        let meta = Arc::new(HttpListenerMeta::new(addr.to_string(), String::new(), true));
                        handle_mixed_connection(st, tcp, Some(peer), Some(addr), meta).await;
                    } else {
                        handle_socks_connection(st, tcp, Some(peer), Some(addr)).await;
                    }
                });
                let mut ctrl = TcpStream::connect(addr).await.unwrap();
                ctrl.write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                let mut reply = [0; 12];
                tokio::time::timeout(Duration::from_secs(2), ctrl.read_exact(&mut reply)).await.unwrap().unwrap();
                assert_eq!(&reply[..6], &[5, 0, 5, 0, 0, 1]);
                let relay = SocketAddr::new(addr.ip(), u16::from_be_bytes([reply[10], reply[11]]));
                let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let port = target.local_addr().unwrap().port();
                let initial = build_test_quic_initial_packet(1, &[7; 8], "test.example.org");
                for (host, dst_port, payload) in [
                    ("test.example.org", 443, initial.as_slice()),
                    ("127.0.0.1", port, initial.as_slice()),
                    ("127.0.0.1", port, b"normal".as_slice()),
                ] {
                    let packet = encode_socks_udp_packet(host, dst_port, payload).unwrap();
                    client.send_to(&packet, relay).await.unwrap();
                }
                let mut buf = [0; 2048];
                let mut expected = vec![b"normal".as_slice()];
                if policy != QuicPolicy::BlockAll { expected.insert(0, initial.as_slice()); }
                for data in expected {
                    let n = tokio::time::timeout(Duration::from_secs(2), target.recv(&mut buf)).await.unwrap().unwrap();
                    assert_eq!(&buf[..n], data);
                }
                let metrics = state.health.snapshot(0);
                assert_eq!(metrics.quic_blocked_packets, match policy {
                    QuicPolicy::Allow => 0, QuicPolicy::BlockProxy => 1, QuicPolicy::BlockAll => 2,
                });
                assert_eq!(metrics.udp_dropped_packets, i64::from(policy == QuicPolicy::Allow));
                assert_eq!(metrics.udp_drops_by_reason.get(&UdpDropReason::SocksNoParent)
                    .copied().unwrap_or(0), metrics.udp_dropped_packets);
                task.abort();
            }
        }
    }
}
