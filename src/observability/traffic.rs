use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::Instant;

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

pub const MAX_TRAFFIC_BUCKETS: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficBucketSnapshot {
    pub upstream: String,
    pub direct: bool,
    #[serde(rename = "txBytes")]
    pub tx_bytes: i64,
    #[serde(rename = "rxBytes")]
    pub rx_bytes: i64,
    pub connections: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrafficSnapshot {
    #[serde(rename = "totalTxBytes")]
    pub total_tx_bytes: i64,
    #[serde(rename = "totalRxBytes")]
    pub total_rx_bytes: i64,
    #[serde(rename = "directTxBytes")]
    pub direct_tx_bytes: i64,
    #[serde(rename = "directRxBytes")]
    pub direct_rx_bytes: i64,
    #[serde(rename = "proxyTxBytes")]
    pub proxy_tx_bytes: i64,
    #[serde(rename = "proxyRxBytes")]
    pub proxy_rx_bytes: i64,
    #[serde(rename = "txBytesPerSec")]
    pub tx_bytes_per_sec: f64,
    #[serde(rename = "rxBytesPerSec")]
    pub rx_bytes_per_sec: f64,
    #[serde(rename = "totalConnections")]
    pub total_connections: i64,
    #[serde(rename = "directConnections")]
    pub direct_connections: i64,
    #[serde(rename = "proxyConnections")]
    pub proxy_connections: i64,
    #[serde(rename = "blockedRequests")]
    pub blocked_requests: i64,
    #[serde(rename = "byUpstream")]
    pub by_upstream: Vec<TrafficBucketSnapshot>,
}

#[derive(Debug)]
struct TrafficBucket {
    upstream: String,
    direct: bool,
    tx_bytes: AtomicI64,
    rx_bytes: AtomicI64,
    conns: AtomicI64,
}

#[derive(Debug)]
struct RateState {
    last_sample_at: Instant,
    last_sample_tx: i64,
    last_sample_rx: i64,
    last_tx_per_sec: f64,
    last_rx_per_sec: f64,
}

#[derive(Debug)]
pub struct TrafficStats {
    total_tx: AtomicI64,
    total_rx: AtomicI64,
    direct_tx: AtomicI64,
    direct_rx: AtomicI64,
    proxy_tx: AtomicI64,
    proxy_rx: AtomicI64,
    total_conns: AtomicI64,
    dir_conns: AtomicI64,
    proxy_conns: AtomicI64,
    blocked_req: AtomicI64,
    by_upstream: RwLock<HashMap<String, Arc<TrafficBucket>>>,
    rate_state: Mutex<RateState>,
}

impl Default for TrafficStats {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficStats {
    pub fn new() -> Self {
        Self {
            total_tx: AtomicI64::new(0),
            total_rx: AtomicI64::new(0),
            direct_tx: AtomicI64::new(0),
            direct_rx: AtomicI64::new(0),
            proxy_tx: AtomicI64::new(0),
            proxy_rx: AtomicI64::new(0),
            total_conns: AtomicI64::new(0),
            dir_conns: AtomicI64::new(0),
            proxy_conns: AtomicI64::new(0),
            blocked_req: AtomicI64::new(0),
            by_upstream: RwLock::new(HashMap::new()),
            rate_state: Mutex::new(RateState {
                last_sample_at: Instant::now(),
                last_sample_tx: 0,
                last_sample_rx: 0,
                last_tx_per_sec: 0.0,
                last_rx_per_sec: 0.0,
            }),
        }
    }

    fn get_or_create_bucket(&self, upstream: &str, direct: bool) -> Option<Arc<TrafficBucket>> {
        let (key, up_label) = if direct {
            ("direct".to_string(), "direct".to_string())
        } else if upstream.is_empty() {
            ("proxy".to_string(), "proxy".to_string())
        } else {
            (upstream.to_string(), upstream.to_string())
        };

        if let Some(b) = self.by_upstream.read().get(&key) {
            return Some(Arc::clone(b));
        }
        let mut map = self.by_upstream.write();
        if let Some(b) = map.get(&key) {
            return Some(Arc::clone(b));
        }
        if map.len() >= MAX_TRAFFIC_BUCKETS {
            return None;
        }
        let b = Arc::new(TrafficBucket {
            upstream: up_label,
            direct,
            tx_bytes: AtomicI64::new(0),
            rx_bytes: AtomicI64::new(0),
            conns: AtomicI64::new(0),
        });
        map.insert(key, Arc::clone(&b));
        Some(b)
    }

    pub fn add(&self, upstream: &str, direct: bool, tx: i64, rx: i64) {
        if tx <= 0 && rx <= 0 {
            return;
        }
        if tx > 0 {
            self.total_tx.fetch_add(tx, AtomicOrdering::Relaxed);
            if direct {
                self.direct_tx.fetch_add(tx, AtomicOrdering::Relaxed);
            } else {
                self.proxy_tx.fetch_add(tx, AtomicOrdering::Relaxed);
            }
        }
        if rx > 0 {
            self.total_rx.fetch_add(rx, AtomicOrdering::Relaxed);
            if direct {
                self.direct_rx.fetch_add(rx, AtomicOrdering::Relaxed);
            } else {
                self.proxy_rx.fetch_add(rx, AtomicOrdering::Relaxed);
            }
        }
        if let Some(b) = self.get_or_create_bucket(upstream, direct) {
            if tx > 0 {
                b.tx_bytes.fetch_add(tx, AtomicOrdering::Relaxed);
            }
            if rx > 0 {
                b.rx_bytes.fetch_add(rx, AtomicOrdering::Relaxed);
            }
        }
    }

    pub fn inc_conn(&self, upstream: &str, direct: bool) {
        self.total_conns.fetch_add(1, AtomicOrdering::Relaxed);
        if direct {
            self.dir_conns.fetch_add(1, AtomicOrdering::Relaxed);
        } else {
            self.proxy_conns.fetch_add(1, AtomicOrdering::Relaxed);
        }
        if let Some(b) = self.get_or_create_bucket(upstream, direct) {
            b.conns.fetch_add(1, AtomicOrdering::Relaxed);
        }
    }

    pub fn inc_blocked(&self) {
        self.blocked_req.fetch_add(1, AtomicOrdering::Relaxed);
    }

    pub fn reset(&self) {
        self.total_tx.store(0, AtomicOrdering::Relaxed);
        self.total_rx.store(0, AtomicOrdering::Relaxed);
        self.direct_tx.store(0, AtomicOrdering::Relaxed);
        self.direct_rx.store(0, AtomicOrdering::Relaxed);
        self.proxy_tx.store(0, AtomicOrdering::Relaxed);
        self.proxy_rx.store(0, AtomicOrdering::Relaxed);
        self.total_conns.store(0, AtomicOrdering::Relaxed);
        self.dir_conns.store(0, AtomicOrdering::Relaxed);
        self.proxy_conns.store(0, AtomicOrdering::Relaxed);
        self.blocked_req.store(0, AtomicOrdering::Relaxed);

        self.by_upstream.write().clear();
        let mut rate = self.rate_state.lock();
        rate.last_sample_at = Instant::now();
        rate.last_sample_tx = 0;
        rate.last_sample_rx = 0;
        rate.last_tx_per_sec = 0.0;
        rate.last_rx_per_sec = 0.0;
    }

    pub fn snapshot(&self) -> TrafficSnapshot {
        let tot_tx = self.total_tx.load(AtomicOrdering::Relaxed);
        let tot_rx = self.total_rx.load(AtomicOrdering::Relaxed);

        let now = Instant::now();
        let (tx_per_sec, rx_per_sec) = {
            let mut rate = self.rate_state.lock();
            let elapsed = now.saturating_duration_since(rate.last_sample_at);
            if elapsed.as_millis() >= 500 {
                let sec = elapsed.as_secs_f64();
                let d_tx = (tot_tx - rate.last_sample_tx).max(0);
                let d_rx = (tot_rx - rate.last_sample_rx).max(0);
                rate.last_tx_per_sec = (d_tx as f64) / sec;
                rate.last_rx_per_sec = (d_rx as f64) / sec;
                rate.last_sample_at = now;
                rate.last_sample_tx = tot_tx;
                rate.last_sample_rx = tot_rx;
            }
            (rate.last_tx_per_sec, rate.last_rx_per_sec)
        };

        let mut buckets: Vec<TrafficBucketSnapshot> = self
            .by_upstream
            .read()
            .values()
            .map(|b| TrafficBucketSnapshot {
                upstream: b.upstream.clone(),
                direct: b.direct,
                tx_bytes: b.tx_bytes.load(AtomicOrdering::Relaxed),
                rx_bytes: b.rx_bytes.load(AtomicOrdering::Relaxed),
                connections: b.conns.load(AtomicOrdering::Relaxed),
            })
            .collect();

        buckets.sort_by(|a, b| {
            let ti = a.tx_bytes + a.rx_bytes;
            let tj = b.tx_bytes + b.rx_bytes;
            match tj.cmp(&ti) {
                Ordering::Equal => a.upstream.cmp(&b.upstream),
                other => other,
            }
        });

        TrafficSnapshot {
            total_tx_bytes: tot_tx,
            total_rx_bytes: tot_rx,
            direct_tx_bytes: self.direct_tx.load(AtomicOrdering::Relaxed),
            direct_rx_bytes: self.direct_rx.load(AtomicOrdering::Relaxed),
            proxy_tx_bytes: self.proxy_tx.load(AtomicOrdering::Relaxed),
            proxy_rx_bytes: self.proxy_rx.load(AtomicOrdering::Relaxed),
            tx_bytes_per_sec: tx_per_sec,
            rx_bytes_per_sec: rx_per_sec,
            total_connections: self.total_conns.load(AtomicOrdering::Relaxed),
            direct_connections: self.dir_conns.load(AtomicOrdering::Relaxed),
            proxy_connections: self.proxy_conns.load(AtomicOrdering::Relaxed),
            blocked_requests: self.blocked_req.load(AtomicOrdering::Relaxed),
            by_upstream: buckets,
        }
    }
}
