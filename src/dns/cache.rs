use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::broadcast;

use crate::config::DnsCacheConfig;
use crate::dns::wire::DnsResponseMeta;

const STALE_SERVE_GRACE: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct DnsCacheKey {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub route_key: String,
}

#[derive(Debug, Clone)]
pub enum CacheLookup {
    Fresh { wire: Vec<u8>, elapsed_secs: u32 },
    Stale { wire: Vec<u8> },
    Miss,
}

#[derive(Debug, Clone)]
struct CachedEntry {
    wire: Vec<u8>,
    stored_at: Instant,
    expires_at: Instant,
    stale_until: Instant,
    last_access: u64,
    refresh_after: Instant,
}

#[derive(Debug)]
struct DnsCacheInner {
    entries: HashMap<DnsCacheKey, CachedEntry>,
    seq: u64,
    generation: u64,
}

#[derive(Debug)]
pub struct DnsCache {
    cfg: DnsCacheConfig,
    inner: Mutex<DnsCacheInner>,
}

impl DnsCache {
    pub fn new(cfg: DnsCacheConfig) -> Self {
        Self {
            cfg,
            inner: Mutex::new(DnsCacheInner {
                entries: HashMap::new(),
                seq: 0,
                generation: 0,
            }),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.cfg.enabled && self.cfg.capacity > 0
    }

    pub fn len(&self) -> usize {
        self.inner.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        let mut g = self.inner.lock();
        g.generation = g.generation.wrapping_add(1);
        g.entries.clear();
    }

    pub fn generation(&self) -> u64 {
        self.inner.lock().generation
    }

    pub fn reserve_refresh(&self, key: &DnsCacheKey, now: Instant, generation: u64) -> bool {
        let mut g = self.inner.lock();
        if g.generation != generation { return false; }
        let Some(entry) = g.entries.get_mut(key) else { return false; };
        if now < entry.refresh_after || now >= entry.stale_until { return false; }
        entry.refresh_after = now + Duration::from_secs(5);
        true
    }

    pub fn remove_domain(&self, domain: &str) {
        let norm = domain
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if norm.is_empty() {
            return;
        }
        let suffix = format!(".{norm}");
        let mut g = self.inner.lock();
        g.generation = g.generation.wrapping_add(1);
        g.entries
            .retain(|k, _| k.qname != norm && !k.qname.ends_with(&suffix));
    }

    pub fn get(&self, key: &DnsCacheKey, now: Instant) -> CacheLookup {
        if !self.is_enabled() {
            return CacheLookup::Miss;
        }
        let mut g = self.inner.lock();
        g.seq = g.seq.wrapping_add(1);
        let seq = g.seq;
        let Some(entry) = g.entries.get_mut(key) else {
            return CacheLookup::Miss;
        };
        if now < entry.expires_at {
            entry.last_access = seq;
            let elapsed_secs = now.saturating_duration_since(entry.stored_at).as_secs() as u32;
            return CacheLookup::Fresh {
                wire: entry.wire.clone(),
                elapsed_secs,
            };
        }
        if self.cfg.serve_stale && now < entry.stale_until {
            entry.last_access = seq;
            return CacheLookup::Stale {
                wire: entry.wire.clone(),
            };
        }
        g.entries.remove(key);
        CacheLookup::Miss
    }

    pub fn put(
        &self,
        key: DnsCacheKey,
        wire: Vec<u8>,
        meta: &DnsResponseMeta,
        now: Instant,
    ) {
        self.put_if_current(key, wire, meta, now, self.generation());
    }

    pub fn put_if_current(
        &self,
        key: DnsCacheKey,
        wire: Vec<u8>,
        meta: &DnsResponseMeta,
        now: Instant,
        generation: u64,
    ) {
        // Bound the wire data retained per entry, even for large TCP replies.
        if !self.is_enabled() || meta.tc || meta.min_ttl == Some(0) || wire.len() > 16 * 1024 {
            return;
        }
        // Only cache NOERROR (0) and NXDOMAIN (3); never cache SERVFAIL/REFUSED/etc.
        if meta.rcode != 0 && meta.rcode != 3 {
            return;
        }

        let is_negative = meta.rcode == 3 || meta.ancount == 0;
        let ttl = if is_negative {
            if self.cfg.negative_ttl.is_zero() {
                return;
            }
            if let Some(m) = meta.min_ttl {
                Duration::from_secs(u64::from(m)).min(self.cfg.negative_ttl)
            } else {
                self.cfg.negative_ttl
            }
        } else {
            let raw = Duration::from_secs(u64::from(meta.min_ttl.unwrap_or(60)));
            raw.clamp(self.cfg.min_ttl, self.cfg.max_ttl)
        };
        if ttl.is_zero() {
            return;
        }

        let mut g = self.inner.lock();
        if g.generation != generation { return; }
        if !g.entries.contains_key(&key) && g.entries.len() >= self.cfg.capacity {
            g.entries.retain(|_, e| now < e.stale_until);
            while g.entries.len() >= self.cfg.capacity {
                if let Some(oldest_k) = g
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.last_access)
                    .map(|(k, _)| k.clone())
                {
                    g.entries.remove(&oldest_k);
                } else {
                    break;
                }
            }
        }
        g.seq = g.seq.wrapping_add(1);
        let seq = g.seq;
        let Some(expires_at) = now.checked_add(ttl) else { return; };
        let stale_until = if self.cfg.serve_stale {
            expires_at.checked_add(STALE_SERVE_GRACE).unwrap_or(expires_at)
        } else {
            expires_at
        };
        g.entries.insert(
            key,
            CachedEntry {
                wire,
                stored_at: now,
                refresh_after: expires_at,
                expires_at,
                stale_until,
                last_access: seq,
            },
        );
    }
}

pub type SharedDnsResult = std::result::Result<Vec<u8>, String>;

type Flights = Arc<Mutex<HashMap<(u64, DnsCacheKey), broadcast::Sender<SharedDnsResult>>>>;
pub struct Singleflight {
    inflight: Flights,
}

impl Default for Singleflight {
    fn default() -> Self {
        Self::new()
    }
}

impl Singleflight {
    pub fn new() -> Self {
        Self {
            inflight: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn acquire(&self, key: &DnsCacheKey, generation: u64) -> SingleflightRole {
        let key = (generation, key.clone());
        let mut map = self.inflight.lock();
        if let Some(tx) = map.get(&key) {
            return SingleflightRole::Follower(tx.subscribe());
        }
        let (tx, _) = broadcast::channel(4);
        map.insert(key.clone(), tx.clone());
        SingleflightRole::Leader(SingleflightGuard {
            inflight: Arc::clone(&self.inflight),
            key,
            tx,
            completed: false,
        })
    }
}

pub enum SingleflightRole {
    Leader(SingleflightGuard),
    Follower(broadcast::Receiver<SharedDnsResult>),
}

pub struct SingleflightGuard {
    inflight: Flights,
    key: (u64, DnsCacheKey),
    tx: broadcast::Sender<SharedDnsResult>,
    completed: bool,
}

impl SingleflightGuard {
    pub fn complete(mut self, res: SharedDnsResult) {
        self.completed = true;
        self.inflight.lock().remove(&self.key);
        let _ = self.tx.send(res);
    }
}

impl Drop for SingleflightGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.inflight.lock().remove(&self.key);
            let _ = self.tx.send(Err("dns singleflight leader cancelled".into()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta(rcode: u8, ancount: u16, ttl: u32) -> DnsResponseMeta {
        DnsResponseMeta {
            id: 1,
            rcode,
            ancount,
            nscount: 0,
            arcount: 0,
            tc: false,
            min_ttl: Some(ttl),
        }
    }

    #[test]
    fn test_dns_cache_fresh_stale_negative_and_evict() {
        let cfg = DnsCacheConfig {
            enabled: true,
            capacity: 2,
            min_ttl: Duration::from_secs(30),
            max_ttl: Duration::from_secs(300),
            negative_ttl: Duration::from_secs(20),
            serve_stale: true,
        };
        let cache = DnsCache::new(cfg);
        let t0 = Instant::now();
        let k1 = DnsCacheKey {
            qname: "a.example.com".into(),
            qtype: 1,
            qclass: 1,
            route_key: "direct".into(),
        };

        // Clamps low TTL (5s) up to min_ttl (30s)
        cache.put(k1.clone(), vec![1, 2, 3], &sample_meta(0, 1, 5), t0);
        match cache.get(&k1, t0 + Duration::from_secs(10)) {
            CacheLookup::Fresh { elapsed_secs, .. } => assert_eq!(elapsed_secs, 10),
            _ => panic!("expected Fresh hit"),
        }
        // Expired at +35s -> Stale hit when serve_stale=true
        assert!(matches!(
            cache.get(&k1, t0 + Duration::from_secs(35)),
            CacheLookup::Stale { .. }
        ));

        // SERVFAIL (rcode 2) must not be cached
        let k_sf = DnsCacheKey {
            qname: "err.example.com".into(),
            qtype: 1,
            qclass: 1,
            route_key: "proxy".into(),
        };
        cache.put(k_sf.clone(), vec![9], &sample_meta(2, 0, 60), t0);
        assert!(matches!(cache.get(&k_sf, t0), CacheLookup::Miss));

        // Capacity eviction + domain removal
        let k2 = DnsCacheKey {
            qname: "b.example.org".into(),
            qtype: 1,
            qclass: 1,
            route_key: "proxy".into(),
        };
        let k3 = DnsCacheKey {
            qname: "c.example.org".into(),
            qtype: 1,
            qclass: 1,
            route_key: "proxy".into(),
        };
        cache.put(k2.clone(), vec![2], &sample_meta(0, 1, 100), t0);
        cache.put(k3.clone(), vec![3], &sample_meta(0, 1, 100), t0);
        assert_eq!(cache.len(), 2);

        cache.remove_domain("example.org");
        assert_eq!(cache.len(), 0);
    }
}
