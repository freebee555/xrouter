pub mod compiled;
pub mod domain_trie;
pub mod fetcher;
pub mod json;
pub mod srs;

use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use chrono::{DateTime, Local, SecondsFormat};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::config::{RuleAction, RuleSetConfig};
use crate::error::{CowError, Result};
use crate::observability::faults::FaultStore;
use crate::ruleset::compiled::{unmap_ip, CompiledRule};
use crate::ruleset::json::parse_json_ruleset;
use crate::ruleset::srs::parse_srs_ruleset;

pub const MAX_RULESET_DOWNLOAD_BYTES: usize = 32 << 20;
pub const RULESET_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(45);
pub const RULESET_DIRECT_FAST_TIMEOUT: Duration = Duration::from_secs(5);
pub const RULESET_ITEM_TIMEOUT: Duration = Duration::from_secs(120);
pub const RULESET_UPDATE_CONCURRENCY: usize = 4;
pub const RULESET_FETCH_MAX_ATTEMPTS: usize = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSetStatus {
    pub name: String,
    pub action: RuleAction,
    pub format: String,
    pub source: String,
    pub remote: bool,
    #[serde(rename = "ruleCount")]
    pub rule_count: usize,
    #[serde(rename = "hitCount")]
    pub hit_count: i64,
    pub loaded: bool,
    #[serde(rename = "lastUpdated", skip_serializing_if = "String::is_empty")]
    pub last_updated: String,
    #[serde(rename = "lastError", skip_serializing_if = "String::is_empty")]
    pub last_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSetMatchDetail {
    pub name: String,
    pub action: RuleAction,
    pub winner: bool,
}

#[derive(Debug)]
pub struct CompiledRuleSet {
    pub cfg: RuleSetConfig,
    pub actual_fmt: String,
    pub rules: Arc<Vec<CompiledRule>>,
    pub loaded: bool,
    pub last_updated: Option<SystemTime>,
    pub last_error: String,
    pub hits: AtomicI64,
}

impl CompiledRuleSet {
    pub fn entry_count(&self) -> usize {
        self.rules.iter().map(CompiledRule::entry_count).sum()
    }

    pub fn matches(&self, domain: &str, ip: Option<IpAddr>, port: u16, network: &str) -> bool {
        if !self.loaded {
            return false;
        }
        self.rules
            .iter()
            .any(|r| r.matches(domain, ip, port, network))
    }

    pub fn status(&self) -> RuleSetStatus {
        let fmt_name = if !self.actual_fmt.is_empty() {
            self.actual_fmt.clone()
        } else if !self.cfg.format.is_empty() {
            self.cfg.format.clone()
        } else {
            "auto".to_string()
        };
        let last_updated = self
            .last_updated
            .map(|st| {
                let dt: DateTime<Local> = st.into();
                dt.to_rfc3339_opts(SecondsFormat::Secs, false)
            })
            .unwrap_or_default();
        RuleSetStatus {
            name: self.cfg.name.clone(),
            action: self.cfg.action.clone(),
            format: fmt_name,
            source: self.cfg.source.clone(),
            remote: self.cfg.remote,
            rule_count: self.entry_count(),
            hit_count: self.hits.load(Ordering::Relaxed),
            loaded: self.loaded,
            last_updated,
            last_error: self.last_error.clone(),
        }
    }

    fn clone_preserving_rules(existing: &Self, new_error: String) -> Self {
        Self {
            cfg: existing.cfg.clone(),
            actual_fmt: existing.actual_fmt.clone(),
            rules: Arc::clone(&existing.rules),
            loaded: existing.loaded,
            last_updated: existing.last_updated,
            last_error: new_error,
            hits: AtomicI64::new(existing.hits.load(Ordering::Relaxed)),
        }
    }
}

pub fn parse_ruleset_bytes(data: &[u8], format_hint: &str) -> Result<(Vec<CompiledRule>, String)> {
    if data.is_empty() {
        return Err(CowError::Config("empty ruleSet payload".into()));
    }
    let mut fmt_used = format_hint.trim().to_ascii_lowercase();
    if fmt_used.is_empty() {
        if data.len() >= 4 && &data[..3] == b"SRS" {
            fmt_used = "srs".to_string();
        } else {
            fmt_used = "json".to_string();
        }
    }
    match fmt_used.as_str() {
        "srs" => Ok((parse_srs_ruleset(data)?, "srs".to_string())),
        "json" => Ok((parse_json_ruleset(data)?, "json".to_string())),
        _ => Err(CowError::Config(format!(
            "unsupported ruleSet format {fmt_used:?}"
        ))),
    }
}

pub fn normalize_target_host(host: &str) -> (String, Option<IpAddr>) {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.is_empty() {
        return (String::new(), None);
    }
    if let Ok(addr) = h.parse::<IpAddr>() {
        return (String::new(), Some(unmap_ip(addr)));
    }
    let dom = h.to_ascii_lowercase();
    let dom = dom.strip_suffix('.').unwrap_or(&dom).to_string();
    (dom, None)
}

pub fn rule_cache_file_path(cache_dir: &str, cfg: &RuleSetConfig) -> String {
    if cache_dir.is_empty() {
        return String::new();
    }
    let sum = Sha256::digest(cfg.source.as_bytes());
    let short_hash = hex::encode(&sum[..4]);
    let safe_name: String = cfg
        .name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let safe_name = if safe_name.is_empty() {
        "ruleset".to_string()
    } else {
        safe_name
    };
    Path::new(cache_dir)
        .join(format!("{safe_name}-{short_hash}.cache"))
        .to_string_lossy()
        .into_owned()
}

pub fn read_file_limited(path: &str, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > max_bytes as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("ruleSet file exceeds max allowed size ({max_bytes} bytes)"),
        ));
    }
    let data = std::fs::read(path)?;
    if data.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("ruleSet file exceeds max allowed size ({max_bytes} bytes)"),
        ));
    }
    Ok(data)
}

pub fn write_rule_cache_atomic(path: &str, data: &[u8]) -> std::io::Result<()> {
    if path.is_empty() {
        return Ok(());
    }
    if let Some(parent) = Path::new(path).parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(tmp, path)
}

pub type RemoteFetchFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>>> + Send + 'a>>;
pub type RemoteFetchFn = Arc<dyn for<'a> Fn(&'a str) -> RemoteFetchFuture<'a> + Send + Sync>;

pub struct RuleManager {
    snapshot: ArcSwap<Vec<Arc<CompiledRuleSet>>>,
    update_mu: Mutex<()>,
    snap_mu: parking_lot::Mutex<()>,
    cache_dir: parking_lot::Mutex<String>,
    fetcher: parking_lot::Mutex<Option<RemoteFetchFn>>,
    faults: parking_lot::Mutex<Option<Arc<FaultStore>>>,
}

impl Default for RuleManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleManager {
    pub fn new() -> Self {
        Self {
            snapshot: ArcSwap::from_pointee(Vec::new()),
            update_mu: Mutex::new(()),
            snap_mu: parking_lot::Mutex::new(()),
            cache_dir: parking_lot::Mutex::new(String::new()),
            fetcher: parking_lot::Mutex::new(None),
            faults: parking_lot::Mutex::new(None),
        }
    }

    pub fn set_fetcher(&self, f: RemoteFetchFn) {
        *self.fetcher.lock() = Some(f);
    }

    pub fn set_fault_store(&self, fs: Arc<FaultStore>) {
        *self.faults.lock() = Some(fs);
    }

    fn match_internal(
        &self,
        host: &str,
        port: u16,
        network: &str,
        count_hit: bool,
    ) -> Option<(RuleAction, String)> {
        let sets = self.snapshot.load();
        if sets.is_empty() {
            return None;
        }
        let (domain, ip) = normalize_target_host(host);
        let net_lower = network.to_ascii_lowercase();
        for set in sets.iter() {
            if set.matches(&domain, ip, port, &net_lower) {
                if count_hit {
                    set.hits.fetch_add(1, Ordering::Relaxed);
                }
                return Some((set.cfg.action.clone(), set.cfg.name.clone()));
            }
        }
        None
    }

    pub fn match_target(&self, host: &str, port: u16, network: &str) -> Option<(RuleAction, String)> {
        self.match_internal(host, port, network, true)
    }

    pub fn match_read_only(
        &self,
        host: &str,
        port: u16,
        network: &str,
    ) -> Option<(RuleAction, String)> {
        self.match_internal(host, port, network, false)
    }

    pub fn match_all(&self, host: &str, port: u16, network: &str) -> Vec<RuleSetMatchDetail> {
        let sets = self.snapshot.load();
        if sets.is_empty() {
            return Vec::new();
        }
        let (domain, ip) = normalize_target_host(host);
        let net_lower = network.to_ascii_lowercase();
        let mut out = Vec::new();
        for set in sets.iter() {
            if set.matches(&domain, ip, port, &net_lower) {
                let winner = out.is_empty();
                out.push(RuleSetMatchDetail {
                    name: set.cfg.name.clone(),
                    action: set.cfg.action.clone(),
                    winner,
                });
            }
        }
        out
    }

    pub fn statuses(&self) -> Vec<RuleSetStatus> {
        self.snapshot.load().iter().map(|s| s.status()).collect()
    }

    pub fn has_remote(&self) -> bool {
        self.snapshot.load().iter().any(|s| s.cfg.remote)
    }

    pub fn count(&self) -> usize {
        self.snapshot.load().len()
    }

    pub fn load_initial(&self, cfgs: &[RuleSetConfig], cache_dir: &str) {
        let _s = self.snap_mu.lock();
        *self.cache_dir.lock() = cache_dir.to_string();

        let mut sets = Vec::with_capacity(cfgs.len());
        for cfg in cfgs {
            let mut cs = CompiledRuleSet {
                cfg: cfg.clone(),
                actual_fmt: String::new(),
                rules: Arc::new(Vec::new()),
                loaded: false,
                last_updated: None,
                last_error: String::new(),
                hits: AtomicI64::new(0),
            };
            let path = if cfg.remote {
                rule_cache_file_path(cache_dir, cfg)
            } else {
                cfg.source.clone()
            };
            if !path.is_empty() {
                match read_file_limited(&path, MAX_RULESET_DOWNLOAD_BYTES) {
                    Ok(data) => match parse_ruleset_bytes(&data, &cfg.format) {
                        Ok((rules, actual_fmt)) => {
                            cs.rules = Arc::new(rules);
                            cs.actual_fmt = actual_fmt;
                            cs.loaded = true;
                            if let Ok(meta) = std::fs::metadata(&path) {
                                cs.last_updated = meta.modified().ok();
                            }
                            tracing::info!(
                                "loaded ruleSet {:?} ({}, {}, {} entries)",
                                cfg.name,
                                cfg.action.as_str(),
                                cs.actual_fmt,
                                cs.entry_count()
                            );
                        }
                        Err(e) => {
                            cs.last_error = e.to_string();
                            tracing::error!(
                                "failed to parse ruleSet {:?} from {}: {}",
                                cfg.name,
                                path,
                                e
                            );
                        }
                    },
                    Err(e) => {
                        if !cfg.remote || e.kind() != std::io::ErrorKind::NotFound {
                            cs.last_error = e.to_string();
                            tracing::error!("failed to read ruleSet {:?} ({}): {}", cfg.name, path, e);
                        }
                    }
                }
            }
            sets.push(Arc::new(cs));
        }
        self.snapshot.store(Arc::new(sets));
    }

    pub fn reload_local(&self) -> bool {
        let _s = self.snap_mu.lock();
        let cur = self.snapshot.load();
        if cur.is_empty() {
            return false;
        }
        let mut next_sets = Vec::with_capacity(cur.len());
        let mut changed = false;
        for existing in cur.iter() {
            if existing.cfg.remote {
                next_sets.push(Arc::clone(existing));
                continue;
            }
            changed = true;
            match read_file_limited(&existing.cfg.source, MAX_RULESET_DOWNLOAD_BYTES)
                .map_err(CowError::Io)
                .and_then(|data| parse_ruleset_bytes(&data, &existing.cfg.format))
            {
                Ok((rules, actual_fmt)) => {
                    next_sets.push(Arc::new(CompiledRuleSet {
                        cfg: existing.cfg.clone(),
                        actual_fmt,
                        rules: Arc::new(rules),
                        loaded: true,
                        last_updated: Some(SystemTime::now()),
                        last_error: String::new(),
                        hits: AtomicI64::new(existing.hits.load(Ordering::Relaxed)),
                    }));
                }
                Err(e) => {
                    let msg = e.to_string();
                    if let Some(fs) = self.faults.lock().as_ref() {
                        fs.record("ruleset", &existing.cfg.name, &existing.cfg.source, &msg);
                    }
                    tracing::error!(
                        "failed to reload local ruleSet {:?}: {}",
                        existing.cfg.name,
                        msg
                    );
                    next_sets.push(Arc::new(CompiledRuleSet::clone_preserving_rules(existing, msg)));
                }
            }
        }
        if changed {
            self.snapshot.store(Arc::new(next_sets));
        }
        changed
    }

    pub async fn try_update_all(&self, include_remote: bool) -> (Vec<RuleSetStatus>, bool) {
        let Ok(_guard) = self.update_mu.try_lock() else {
            return (self.statuses(), false);
        };
        let statuses = self.update_all_locked(include_remote).await;
        (statuses, true)
    }

    pub async fn update_all(&self, include_remote: bool) -> Vec<RuleSetStatus> {
        let _guard = self.update_mu.lock().await;
        self.update_all_locked(include_remote).await
    }

    async fn update_all_locked(&self, include_remote: bool) -> Vec<RuleSetStatus> {
        let cur = self.snapshot.load_full();
        if cur.is_empty() {
            return Vec::new();
        }
        let cache_dir = self.cache_dir.lock().clone();
        let fetcher = self.fetcher.lock().clone();

        let mut updated_entries: Vec<Option<Arc<CompiledRuleSet>>> = vec![None; cur.len()];
        let sem = Arc::new(tokio::sync::Semaphore::new(RULESET_UPDATE_CONCURRENCY));
        let mut handles = Vec::new();

        for (idx, existing) in cur.iter().enumerate() {
            if existing.cfg.remote != include_remote {
                continue;
            }
            let existing = Arc::clone(existing);
            let cache_dir = cache_dir.clone();
            let fetcher = fetcher.clone();
            let faults = self.faults.lock().clone();
            let sem = Arc::clone(&sem);

            handles.push(tokio::spawn(async move {
                let _permit = sem.acquire().await;
                let res = Self::fetch_and_compile_one(&existing, &cache_dir, fetcher, faults).await;
                (idx, res)
            }));
        }

        for h in handles {
            if let Ok((idx, entry)) = h.await {
                updated_entries[idx] = Some(entry);
            }
        }

        let _s = self.snap_mu.lock();
        let latest = self.snapshot.load();
        let mut merged = Vec::with_capacity(cur.len());
        for i in 0..cur.len() {
            if let Some(upd) = updated_entries[i].take() {
                if let Some(lat) = latest.get(i) {
                    let lh = lat.hits.load(Ordering::Relaxed);
                    if lh > upd.hits.load(Ordering::Relaxed) {
                        upd.hits.store(lh, Ordering::Relaxed);
                    }
                }
                merged.push(upd);
            } else if let Some(lat) = latest.get(i) {
                merged.push(Arc::clone(lat));
            } else {
                merged.push(Arc::clone(&cur[i]));
            }
        }
        let out: Vec<RuleSetStatus> = merged.iter().map(|s| s.status()).collect();
        self.snapshot.store(Arc::new(merged));
        out
    }

    async fn fetch_and_compile_one(
        existing: &CompiledRuleSet,
        cache_dir: &str,
        fetcher: Option<RemoteFetchFn>,
        faults: Option<Arc<FaultStore>>,
    ) -> Arc<CompiledRuleSet> {
        let data_res: Result<Vec<u8>> = if existing.cfg.remote {
            match fetcher {
                Some(f) => tokio::time::timeout(RULESET_ITEM_TIMEOUT, f(&existing.cfg.source))
                    .await
                    .map_err(|_| CowError::Message("ruleSet fetch timeout".into()))
                    .and_then(|r| r),
                None => Err(CowError::Message("no remote fetcher configured".into())),
            }
        } else {
            read_file_limited(&existing.cfg.source, MAX_RULESET_DOWNLOAD_BYTES).map_err(CowError::Io)
        };

        let data = match data_res {
            Ok(d) => d,
            Err(e) => {
                let msg = e.to_string();
                if let Some(fs) = faults.as_ref() {
                    fs.record("ruleset", &existing.cfg.name, &existing.cfg.source, &msg);
                }
                tracing::error!("failed to update ruleSet {:?}: {}", existing.cfg.name, msg);
                return Arc::new(CompiledRuleSet::clone_preserving_rules(existing, msg));
            }
        };

        match parse_ruleset_bytes(&data, &existing.cfg.format) {
            Ok((rules, actual_fmt)) => {
                if existing.cfg.remote && !cache_dir.is_empty() {
                    let cache_path = rule_cache_file_path(cache_dir, &existing.cfg);
                    if let Err(e) = write_rule_cache_atomic(&cache_path, &data) {
                        tracing::warn!(
                            "failed to cache ruleSet {:?}: {}",
                            existing.cfg.name,
                            e
                        );
                    }
                }
                Arc::new(CompiledRuleSet {
                    cfg: existing.cfg.clone(),
                    actual_fmt,
                    rules: Arc::new(rules),
                    loaded: true,
                    last_updated: Some(SystemTime::now()),
                    last_error: String::new(),
                    hits: AtomicI64::new(existing.hits.load(Ordering::Relaxed)),
                })
            }
            Err(e) => {
                let msg = e.to_string();
                if let Some(fs) = faults.as_ref() {
                    fs.record("ruleset", &existing.cfg.name, &existing.cfg.source, &msg);
                }
                tracing::error!(
                    "failed to parse updated ruleSet {:?}: {}",
                    existing.cfg.name,
                    msg
                );
                Arc::new(CompiledRuleSet::clone_preserving_rules(existing, msg))
            }
        }
    }
}

pub fn ruleset_batch_timeout(count: usize) -> Duration {
    if count == 0 {
        return Duration::from_secs(300);
    }
    let d = Duration::from_secs((count as u64).saturating_mul(20));
    d.clamp(Duration::from_secs(300), Duration::from_secs(900))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ruleset::srs::encode_test_srs;

    #[test]
    fn test_json_ruleset_logical_and_ip_no_dns() {
        let json_payload = br#"{
            "version": 2,
            "rules": [
                {
                    "type": "logical",
                    "mode": "and",
                    "rules": [
                        { "domain_suffix": "example.com" },
                        { "port": [443, 8443] },
                        { "network": "tcp" }
                    ]
                },
                {
                    "ip_cidr": ["192.0.2.0/24", "2001:db8::/32"]
                }
            ]
        }"#;
        let dir = std::env::temp_dir().join(format!("cow_rs_json_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("test.json");
        std::fs::write(&p, json_payload).unwrap();

        let rm = RuleManager::new();
        rm.load_initial(
            &[RuleSetConfig {
                name: "test".into(),
                action: RuleAction::proxy(),
                format: "json".into(),
                source: p.to_string_lossy().into_owned(),
                remote: false,
            }],
            "",
        );

        assert!(rm.match_target("sub.example.com", 443, "tcp").is_some());
        assert!(rm.match_target("sub.example.com", 80, "tcp").is_none());
        assert!(rm.match_target("sub.example.com", 443, "udp").is_none());
        assert!(rm.match_target("192.0.2.42", 80, "tcp").is_some());
        assert!(rm.match_target("2001:db8::1", 443, "udp").is_some());
        assert!(rm.match_target("198.51.100.1", 443, "tcp").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_srs_roundtrip_and_unsupported_safety() {
        let srs = encode_test_srs(
            &["only.example.org".into()],
            &["cn".into()],
            &["10.20.0.0/16"],
            &[53],
        );
        let rules = parse_srs_ruleset(&srs).unwrap();
        assert_eq!(rules.len(), 1);
        // Same rule requires domain AND ip AND port (since all present in default rule)
        // Wait: in sing-box default rule, domain AND ip_cidr cannot both match a single target because target is either domain or IP!
        // Let's test separate rules:
        let srs_dom = encode_test_srs(&["only.example.org".into()], &["cn".into()], &[], &[]);
        let dom_rules = parse_srs_ruleset(&srs_dom).unwrap();
        assert!(dom_rules[0].matches("www.baidu.cn", None, 443, "tcp"));
        assert!(dom_rules[0].matches("only.example.org", None, 443, "tcp"));
        assert!(!dom_rules[0].matches("sub.only.example.org", None, 443, "tcp"));

        let srs_ip = encode_test_srs(&[], &[], &["10.20.0.0/16"], &[53]);
        let ip_rules = parse_srs_ruleset(&srs_ip).unwrap();
        assert!(ip_rules[0].matches("", Some("10.20.1.5".parse().unwrap()), 53, "udp"));
        assert!(!ip_rules[0].matches("", Some("10.20.1.5".parse().unwrap()), 443, "udp"));
    }
}
