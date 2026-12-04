pub mod conn_pool;
pub mod http_connect;
pub mod socket;
pub mod socks5;

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::config::{parse_proxy_name, Config, ParentKind, ParentProxyConfig, RuleAction};
use crate::error::{CowError, Result};
use crate::observability::faults::FaultStore;
use crate::observability::traffic::TrafficStats;
use crate::route::sitestat::VisitCnt;
use crate::route::timeout::TimeoutEstimator;
use crate::upstream::http_connect::HttpParent;
use crate::upstream::socket::PrefixStream;
use crate::upstream::socks5::{SocksParent, SocksUdpAssoc};
use crate::url::Url;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub const SV_CONNECTED: u8 = 0;
pub const SV_SEND_RECV_RESPONSE: u8 = 1;
pub const SV_STOPPED: u8 = 2;

pub struct UpstreamConn {
    pub stream: Box<dyn AsyncStream>,
    pub host_port: String,
    pub pool_key: String,
    pub upstream_key: String,
    pub direct: bool,
    pub state: AtomicU8,
    pub will_close_on: Option<Instant>,
    pub site_info: Arc<VisitCnt>,
    pub visited: AtomicBool,
    pub client_sent_tls: AtomicBool,
    pub tls_cert_checked: AtomicBool,
    pub buffered_bytes: Vec<u8>, // leftover bytes for HTTP response reader across pooled reuse
    pub traffic: Option<Arc<TrafficStats>>,
}

impl std::fmt::Debug for UpstreamConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamConn")
            .field("host_port", &self.host_port)
            .field("upstream_key", &self.upstream_key)
            .field("direct", &self.direct)
            .finish()
    }
}

impl UpstreamConn {
    pub fn new(
        stream: Box<dyn AsyncStream>,
        host_port: String,
        upstream_key: String,
        direct: bool,
        site_info: Arc<VisitCnt>,
        traffic: Option<Arc<TrafficStats>>,
    ) -> Self {
        let pool_key = if direct {
            format!("{host_port}|direct")
        } else {
            host_port.clone()
        };
        if let Some(ref ts) = traffic {
            ts.inc_conn(&upstream_key, direct);
        }
        Self {
            stream,
            host_port,
            pool_key,
            upstream_key,
            direct,
            state: AtomicU8::new(SV_CONNECTED),
            will_close_on: None,
            site_info,
            visited: AtomicBool::new(false),
            client_sent_tls: AtomicBool::new(false),
            tls_cert_checked: AtomicBool::new(false),
            buffered_bytes: Vec::new(),
            traffic,
        }
    }

    pub fn get_state(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    pub fn set_state(&self, s: u8) {
        self.state.store(s, Ordering::Release);
    }

    pub fn maybe_fake(&self) -> bool {
        self.get_state() == SV_CONNECTED && self.direct && !self.site_info.always_direct()
    }

    pub fn may_be_closed(&self, now: Instant) -> bool {
        self.will_close_on.is_some_and(|t| now >= t)
    }

    pub fn update_visit(&self, network_bad: bool) {
        if self.visited.swap(true, Ordering::AcqRel) {
            return;
        }
        if self.direct {
            self.site_info.direct_visit(network_bad);
        } else {
            self.site_info.blocked_visit(network_bad);
        }
    }

    pub fn description(&self) -> String {
        if self.direct {
            "direct connection".to_string()
        } else {
            self.upstream_key.clone()
        }
    }
}

impl AsyncRead for UpstreamConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.buffered_bytes.is_empty() {
            let n = self.buffered_bytes.len().min(buf.remaining());
            buf.put_slice(&self.buffered_bytes[..n]);
            self.buffered_bytes.drain(..n);
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut *self.stream).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let n = buf.filled().len() - before;
            if n > 0 {
                if let Some(ref ts) = self.traffic {
                    ts.add(&self.upstream_key, self.direct, 0, n as i64);
                }
            }
        }
        res
    }
}

impl AsyncWrite for UpstreamConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut *self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                if let Some(ref ts) = self.traffic {
                    ts.add(&self.upstream_key, self.direct, *n as i64, 0);
                }
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParentStatus {
    pub index: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    #[serde(rename = "type")]
    pub kind: String,
    pub server: String,
    #[serde(rename = "failCount")]
    pub fail_count: i32,
    pub preferred: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub named: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone)]
pub enum ParentProxyImpl {
    Socks5(Arc<SocksParent>),
    Http(Arc<HttpParent>),
}

impl ParentProxyImpl {
    pub fn kind_str(&self) -> &'static str {
        match self {
            ParentProxyImpl::Socks5(_) => "socks5",
            ParentProxyImpl::Http(_) => "http",
        }
    }

    pub fn server(&self) -> &str {
        match self {
            ParentProxyImpl::Socks5(s) => &s.server,
            ParentProxyImpl::Http(h) => &h.server,
        }
    }

    pub fn label(&self) -> String {
        match self {
            ParentProxyImpl::Socks5(s) => s.label(),
            ParentProxyImpl::Http(h) => h.label(),
        }
    }

    pub fn diagnosis_label(&self) -> String {
        match self {
            ParentProxyImpl::Socks5(s) => format!("socks5://{}", s.server),
            ParentProxyImpl::Http(h) => format!("http://{}", h.server),
        }
    }

    pub async fn connect(
        &self,
        url: &Url,
        tproxy_mark: i32,
        timeouts: &TimeoutEstimator,
        faults: &FaultStore,
    ) -> Result<(Box<dyn AsyncStream>, String)> {
        match self {
            ParentProxyImpl::Socks5(s) => {
                let stream: TcpStream = s.connect(url, tproxy_mark, timeouts, faults).await?;
                Ok((Box::new(stream), s.label()))
            }
            ParentProxyImpl::Http(h) => {
                let stream: PrefixStream<TcpStream> =
                    h.connect(url, tproxy_mark, timeouts, faults).await?;
                Ok((Box::new(stream), h.label()))
            }
        }
    }
}

#[derive(Debug)]
pub struct ParentWithFail {
    pub proxy: ParentProxyImpl,
    pub fail: AtomicI32,
}

impl ParentWithFail {
    pub fn new(proxy: ParentProxyImpl) -> Arc<Self> {
        Arc::new(Self {
            proxy,
            fail: AtomicI32::new(0),
        })
    }

    pub fn record_failure(&self, network_bad: bool) {
        const MAX_FAIL_CNT: i32 = 30;
        if network_bad {
            return;
        }
        loop {
            let cur = self.fail.load(Ordering::Acquire);
            if cur >= MAX_FAIL_CNT
                || self
                    .fail
                    .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                break;
            }
        }
    }
}

#[derive(Debug)]
struct NamedParentEntry {
    name: String,
    order: usize,
    parent: Arc<ParentWithFail>,
}

#[derive(Debug)]
pub struct ParentManager {
    pool: Vec<Arc<ParentWithFail>>,
    preferred: AtomicI32,
    named_by_name: RwLock<HashMap<String, Arc<ParentWithFail>>>,
    named_ordered: RwLock<Vec<NamedParentEntry>>,
}

impl Default for ParentManager {
    fn default() -> Self {
        Self::from_config(&Config::default())
    }
}

impl ParentManager {
    pub fn from_config(cfg: &Config) -> Self {
        let make_impl = |pc: &ParentProxyConfig| -> ParentProxyImpl {
            match pc.kind {
                ParentKind::Socks5 => ParentProxyImpl::Socks5(Arc::new(SocksParent {
                    name: pc.name.clone(),
                    server: pc.server.clone(),
                    user: pc.user.clone(),
                    passwd: pc.passwd.clone(),
                })),
                ParentKind::Http => ParentProxyImpl::Http(Arc::new(HttpParent {
                    name: pc.name.clone(),
                    server: pc.server.clone(),
                    user: pc.user.clone(),
                    passwd: pc.passwd.clone(),
                })),
            }
        };

        let pool = cfg
            .parents
            .iter()
            .map(|p| ParentWithFail::new(make_impl(p)))
            .collect();

        let mut by_name = HashMap::new();
        let mut ordered = Vec::new();
        for np in &cfg.named_parents {
            let pwf = ParentWithFail::new(make_impl(np));
            by_name.insert(np.name.clone(), Arc::clone(&pwf));
            ordered.push(NamedParentEntry {
                name: np.name.clone(),
                order: np.order,
                parent: pwf,
            });
        }
        ordered.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.name.cmp(&b.name)));

        Self {
            pool,
            preferred: AtomicI32::new(0),
            named_by_name: RwLock::new(by_name),
            named_ordered: RwLock::new(ordered),
        }
    }

    pub fn empty(&self) -> bool {
        self.pool.is_empty()
    }

    pub fn all_empty(&self) -> bool {
        self.pool.is_empty() && self.named_ordered.read().is_empty()
    }

    pub fn resolve_rule_proxy(&self, proxy_name: &str) -> Result<Arc<ParentWithFail>> {
        let target = if proxy_name.is_empty() {
            RuleAction::PROXY
        } else {
            proxy_name
        };
        let Some((norm_name, idx)) = parse_proxy_name(target) else {
            return Err(CowError::Message(format!("invalid proxy name {proxy_name:?}")));
        };
        if idx == 0 {
            return self
                .pool
                .first()
                .cloned()
                .ok_or_else(|| CowError::Message("no parent proxy".into()));
        }
        if let Some(p) = self.named_by_name.read().get(&norm_name) {
            return Ok(Arc::clone(p));
        }
        if idx < self.pool.len() {
            return Ok(Arc::clone(&self.pool[idx]));
        }
        Err(CowError::Message(format!(
            "parent proxy {norm_name} not configured"
        )))
    }

    pub fn set_preferred(&self, idx: i32) -> Result<()> {
        if idx < 0 || (idx as usize) >= self.pool.len() {
            return Err(CowError::Message(format!(
                "parent proxy index {idx} out of range [0, {})",
                self.pool.len()
            )));
        }
        self.pool[idx as usize].fail.store(0, Ordering::Release);
        self.preferred.store(idx, Ordering::Release);
        Ok(())
    }

    pub fn reset_failures(&self) {
        for p in &self.pool {
            p.fail.store(0, Ordering::Release);
        }
        for e in self.named_ordered.read().iter() {
            e.parent.fail.store(0, Ordering::Release);
        }
    }

    pub fn statuses(&self) -> Vec<ParentStatus> {
        let pref = self.preferred.load(Ordering::Relaxed);
        let mut out = Vec::with_capacity(self.pool.len());
        for (i, p) in self.pool.iter().enumerate() {
            let name = if i == 0 {
                "proxy".to_string()
            } else {
                format!("proxy{i}")
            };
            out.push(ParentStatus {
                index: i as i32,
                name,
                kind: p.proxy.kind_str().to_string(),
                server: p.proxy.server().to_string(),
                fail_count: p.fail.load(Ordering::Relaxed),
                preferred: (i as i32) == pref,
                named: false,
            });
        }
        for e in self.named_ordered.read().iter() {
            out.push(ParentStatus {
                index: -1,
                name: e.name.clone(),
                kind: e.parent.proxy.kind_str().to_string(),
                server: e.parent.proxy.server().to_string(),
                fail_count: e.parent.fail.load(Ordering::Relaxed),
                preferred: false,
                named: true,
            });
        }
        out
    }

    pub fn default_diagnosis_upstream(&self) -> String {
        if self.pool.is_empty() {
            return "no parent proxy configured".to_string();
        }
        let mut idx = self.preferred.load(Ordering::Relaxed);
        if idx < 0 || (idx as usize) >= self.pool.len() {
            idx = 0;
        }
        self.pool[idx as usize].proxy.diagnosis_label()
    }

    pub fn has_rule_proxy(&self, name: &str) -> bool {
        self.resolve_rule_proxy(name).is_ok()
    }

    pub fn all_parents_labeled(&self) -> Vec<(String, Arc<ParentWithFail>)> {
        let mut out = Vec::with_capacity(self.pool.len());
        for (i, p) in self.pool.iter().enumerate() {
            out.push((format!("default#{}", i + 1), Arc::clone(p)));
        }
        for e in self.named_ordered.read().iter() {
            out.push((e.name.clone(), Arc::clone(&e.parent)));
        }
        out
    }

    pub async fn connect_rule_proxy(
        &self,
        proxy_name: &str,
        url: &Url,
        tproxy_mark: i32,
        timeouts: &TimeoutEstimator,
        faults: &FaultStore,
    ) -> Result<(Box<dyn AsyncStream>, String)> {
        let pwf = self.resolve_rule_proxy(proxy_name)?;
        match pwf.proxy.connect(url, tproxy_mark, timeouts, faults).await {
            Ok(res) => {
                pwf.fail.store(0, Ordering::Release);
                Ok(res)
            }
            Err(e) => {
                pwf.record_failure(timeouts.network_bad());
                Err(e)
            }
        }
    }

    pub async fn connect(
        &self,
        url: &Url,
        tproxy_mark: i32,
        timeouts: &TimeoutEstimator,
        faults: &FaultStore,
    ) -> Result<(Box<dyn AsyncStream>, String)> {
        const BASE_FAIL_CNT: i32 = 9;
        let n = self.pool.len();
        if n == 0 {
            return Err(CowError::Message("no parent proxy".into()));
        }
        let mut start = self.preferred.load(Ordering::Relaxed);
        if start < 0 || (start as usize) >= n {
            start = 0;
        }
        let start = start as usize;
        let mut skipped = Vec::new();
        let mut last_err = None;

        for i in 0..n {
            let pid = (start + i) % n;
            let parent = &self.pool[pid];
            let fail_cnt = parent.fail.load(Ordering::Relaxed);
            if fail_cnt > 0 && rand::thread_rng().gen_range(0..(fail_cnt + BASE_FAIL_CNT)) != 0 {
                skipped.push(pid);
                continue;
            }
            match parent.proxy.connect(url, tproxy_mark, timeouts, faults).await {
                Ok(res) => {
                    parent.fail.store(0, Ordering::Release);
                    return Ok(res);
                }
                Err(e) => {
                    parent.record_failure(timeouts.network_bad());
                    last_err = Some(e);
                }
            }
        }

        for pid in skipped {
            let parent = &self.pool[pid];
            match parent.proxy.connect(url, tproxy_mark, timeouts, faults).await {
                Ok(res) => {
                    parent.fail.store(0, Ordering::Release);
                    return Ok(res);
                }
                Err(e) => {
                    parent.record_failure(timeouts.network_bad());
                    last_err = Some(e);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| CowError::Message("all parent proxies failed".into())))
    }

    pub async fn associate_udp(
        &self,
        tproxy_mark: i32,
        timeouts: &TimeoutEstimator,
        faults: &FaultStore,
    ) -> Result<SocksUdpAssoc> {
        const BASE_FAIL_CNT: i32 = 9;
        let n = self.pool.len();
        if n == 0 {
            return Err(CowError::Message("no parent proxy".into()));
        }
        let mut start = self.preferred.load(Ordering::Relaxed);
        if start < 0 || (start as usize) >= n {
            start = 0;
        }
        let start = start as usize;
        let mut skipped = Vec::new();
        let mut last_err = None;

        for i in 0..n {
            let pid = (start + i) % n;
            let parent = &self.pool[pid];
            let fail_cnt = parent.fail.load(Ordering::Relaxed);
            if fail_cnt > 0 && rand::thread_rng().gen_range(0..(fail_cnt + BASE_FAIL_CNT)) != 0 {
                skipped.push(pid);
                continue;
            }
            let ParentProxyImpl::Socks5(ref sp) = parent.proxy else {
                continue;
            };
            match sp.associate_udp(tproxy_mark, timeouts, faults).await {
                Ok(assoc) => {
                    parent.fail.store(0, Ordering::Release);
                    return Ok(assoc);
                }
                Err(e) => {
                    parent.record_failure(timeouts.network_bad());
                    last_err = Some(e);
                }
            }
        }

        for pid in skipped {
            let parent = &self.pool[pid];
            let ParentProxyImpl::Socks5(ref sp) = parent.proxy else {
                continue;
            };
            match sp.associate_udp(tproxy_mark, timeouts, faults).await {
                Ok(assoc) => {
                    parent.fail.store(0, Ordering::Release);
                    return Ok(assoc);
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            CowError::Message("no socks5 parent proxy available for UDP associate".into())
        }))
    }

    pub async fn associate_rule_proxy_udp(
        &self,
        proxy_name: &str,
        tproxy_mark: i32,
        timeouts: &TimeoutEstimator,
        faults: &FaultStore,
    ) -> Result<SocksUdpAssoc> {
        let pwf = self.resolve_rule_proxy(proxy_name)?;
        let ParentProxyImpl::Socks5(ref sp) = pwf.proxy else {
            return Err(CowError::Message(format!(
                "parent proxy {proxy_name} does not support UDP associate"
            )));
        };
        match sp.associate_udp(tproxy_mark, timeouts, faults).await {
            Ok(assoc) => {
                pwf.fail.store(0, Ordering::Release);
                Ok(assoc)
            }
            Err(e) => {
                pwf.record_failure(timeouts.network_bad());
                Err(e)
            }
        }
    }
}

pub fn default_socks_timeout_fallback() -> Duration {
    Duration::from_secs(5)
}
