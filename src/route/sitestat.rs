use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{Local, NaiveDate};
use parking_lot::{Mutex, RwLock};
use rand::Rng;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::config::{Config, NEW_LINE};
use crate::error::{CowError, Result};
use crate::ruleset::compiled::{ip_ranges_contain, normalize_ip_ranges, parse_cidr_to_range, IpAddrRange};
use crate::url::{host_is_ip, host_to_domain, is_file_exists, is_local_or_private_domain, split_host_port, Url};

pub const DIRECT_DELTA: i8 = 5;
pub const PROXY_DELTA: i8 = 5;
pub const MAX_CNT: i8 = 100;
pub const USER_CNT: i8 = -1;

pub const SITE_STALE_THRESHOLD: Duration = Duration::from_secs(10 * 24 * 3600);
pub const TMP_PROXY_TIMEOUT: Duration = Duration::from_secs(2 * 60);
pub const EMPTY_SITE_ENTRY_TTL: Duration = Duration::from_secs(10 * 60);
pub const DEFAULT_MAX_DYNAMIC_SITE_STAT_ENTRIES: usize = 50_000;

const DATE_LAYOUT: &str = "%Y-%m-%d";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatDate(pub NaiveDate);

impl Default for StatDate {
    fn default() -> Self {
        Self(NaiveDate::from_ymd_opt(1970, 1, 1).unwrap())
    }
}

impl StatDate {
    pub fn today() -> Self {
        Self(Local::now().date_naive())
    }

    pub fn is_zero(&self) -> bool {
        self.0 == NaiveDate::from_ymd_opt(1970, 1, 1).unwrap()
    }

    pub fn is_stale(&self) -> bool {
        let today = Local::now().date_naive();
        let diff_days = today.signed_duration_since(self.0).num_days();
        diff_days > 10
    }
}

impl Serialize for StatDate {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.format(DATE_LAYOUT).to_string())
    }
}

impl<'de> Deserialize<'de> for StatDate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        let d = NaiveDate::parse_from_str(&s, DATE_LAYOUT).map_err(serde::de::Error::custom)?;
        Ok(StatDate(d))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisitCntData {
    pub direct: i8,
    #[serde(default)]
    pub proxy: i8,
    pub recent: StatDate,
}

#[derive(Debug)]
struct VisitCntInner {
    direct: i8,
    proxy: i8,
    user_block: bool,
    recent: StatDate,
    r_updated: bool,
    temp_proxy_on: Option<Instant>,
}

#[derive(Debug)]
pub struct VisitCnt {
    inner: RwLock<VisitCntInner>,
}

impl VisitCnt {
    pub fn new(direct: i8, proxy: i8) -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(VisitCntInner {
                direct,
                proxy,
                user_block: false,
                recent: StatDate::today(),
                r_updated: true,
                temp_proxy_on: None,
            }),
        })
    }

    pub fn new_user_block() -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(VisitCntInner {
                direct: 0,
                proxy: 0,
                user_block: true,
                recent: StatDate::default(),
                r_updated: true,
                temp_proxy_on: None,
            }),
        })
    }

    pub fn with_date(direct: i8, proxy: i8, date: StatDate) -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(VisitCntInner {
                direct,
                proxy,
                user_block: false,
                recent: date,
                r_updated: true,
                temp_proxy_on: None,
            }),
        })
    }

    pub fn from_data(d: VisitCntData) -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(VisitCntInner {
                direct: d.direct,
                proxy: d.proxy,
                user_block: false,
                recent: d.recent,
                r_updated: false,
                temp_proxy_on: None,
            }),
        })
    }

    pub fn snapshot(&self) -> VisitCntData {
        let g = self.inner.read();
        VisitCntData {
            direct: g.direct,
            proxy: g.proxy,
            recent: g.recent,
        }
    }

    pub fn user_specified(&self) -> bool {
        let g = self.inner.read();
        g.user_block || g.proxy == USER_CNT || g.direct == USER_CNT
    }

    pub fn always_block(&self) -> bool {
        self.inner.read().user_block
    }

    pub fn is_stale(&self) -> bool {
        self.inner.read().recent.is_stale()
    }

    pub fn should_not_save(&self) -> bool {
        let g = self.inner.read();
        g.user_block
            || g.proxy == USER_CNT
            || g.direct == USER_CNT
            || g.recent.is_stale()
            || (g.proxy == 0 && g.direct == 0)
    }

    pub fn should_evict_from_mem(&self, now: Instant) -> bool {
        let g = self.inner.read();
        if g.user_block || g.proxy == USER_CNT || g.direct == USER_CNT {
            return false;
        }
        if let Some(tp) = g.temp_proxy_on {
            if now.saturating_duration_since(tp) < TMP_PROXY_TIMEOUT {
                return false;
            }
        }
        if g.recent.is_stale() {
            return true;
        }
        // Note: empty entries older than emptySiteEntryTTL
        g.proxy == 0 && g.direct == 0 && !g.r_updated
    }

    pub fn as_temp_proxy(&self) -> bool {
        let g = self.inner.read();
        if g.user_block {
            return false;
        }
        match g.temp_proxy_on {
            Some(tp) => tp.elapsed() < TMP_PROXY_TIMEOUT,
            None => false,
        }
    }

    pub fn as_direct(&self) -> bool {
        let g = self.inner.read();
        if g.user_block {
            return false;
        }
        g.proxy == 0 || (g.direct - g.proxy >= DIRECT_DELTA) || g.direct == USER_CNT
    }

    pub fn is_confirmed_direct(&self) -> bool {
        let g = self.inner.read();
        !g.user_block && (g.direct == USER_CNT || (g.proxy == 0 && g.direct >= DIRECT_DELTA))
    }

    pub fn as_proxy(&self) -> bool {
        let g = self.inner.read();
        if g.user_block {
            return false;
        }
        if g.proxy == USER_CNT {
            return true;
        }
        if let Some(tp) = g.temp_proxy_on {
            if tp.elapsed() < TMP_PROXY_TIMEOUT {
                return true;
            }
        }
        let delta = g.proxy.saturating_sub(g.direct);
        delta >= PROXY_DELTA && rand::thread_rng().gen_range(0..delta) != 0
    }

    pub fn always_direct(&self) -> bool {
        let g = self.inner.read();
        !g.user_block && g.direct == USER_CNT
    }

    pub fn always_proxy(&self) -> bool {
        let g = self.inner.read();
        !g.user_block && g.proxy == USER_CNT
    }

    pub fn once_proxy(&self) -> bool {
        let g = self.inner.read();
        if g.user_block {
            return false;
        }
        if g.proxy > 0 || g.proxy == USER_CNT {
            return true;
        }
        g.temp_proxy_on
            .map(|tp| tp.elapsed() < TMP_PROXY_TIMEOUT)
            .unwrap_or(false)
    }

    pub fn mark_temp_proxy(&self) {
        self.inner.write().temp_proxy_on = Some(Instant::now());
    }

    pub fn clear_temp_proxy(&self) {
        self.inner.write().temp_proxy_on = None;
    }

    pub fn direct_visit(&self, network_bad: bool) {
        if network_bad {
            return;
        }
        let mut g = self.inner.write();
        if g.user_block || g.proxy == USER_CNT || g.direct == USER_CNT {
            return;
        }
        if g.direct < MAX_CNT {
            g.direct = g.direct.saturating_add(1).min(MAX_CNT);
        }
        if !g.r_updated {
            g.r_updated = true;
            g.recent = StatDate::today();
        }
        g.proxy = 0;
    }

    pub fn proxy_visit(&self, network_bad: bool) {
        if network_bad {
            return;
        }
        let mut g = self.inner.write();
        if g.user_block || g.proxy == USER_CNT || g.direct == USER_CNT {
            return;
        }
        if g.proxy < MAX_CNT {
            g.proxy = g.proxy.saturating_add(1).min(MAX_CNT);
        }
        if !g.r_updated {
            g.r_updated = true;
            g.recent = StatDate::today();
        }
        g.direct = 0;
    }

    pub fn counts(&self) -> (i8, i8, Option<Instant>) {
        let g = self.inner.read();
        (g.direct, g.proxy, g.temp_proxy_on)
    }

    pub fn set_direct_for_test(&self, val: i8) {
        self.inner.write().direct = val;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteStatFile {
    pub update: StatDate,
    pub site_info: HashMap<String, VisitCntData>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TempProxyEntry {
    pub host: String,
    pub domain: String,
    #[serde(rename = "remainingSec")]
    pub remaining_sec: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatsSummary {
    #[serde(rename = "totalHosts")]
    pub total_hosts: usize,
    #[serde(rename = "userDirect")]
    pub user_direct: usize,
    #[serde(rename = "userProxy")]
    pub user_proxy: usize,
    #[serde(rename = "userBlock")]
    pub user_block: usize,
    #[serde(rename = "learnedDirect")]
    pub learned_direct: usize,
    #[serde(rename = "learnedProxy")]
    pub learned_proxy: usize,
    #[serde(rename = "tempProxy")]
    pub temp_proxy: usize,
}

pub struct SiteStat {
    update: Mutex<StatDate>,
    vcnt: RwLock<HashMap<String, Arc<VisitCnt>>>,
    has_proxy_host: RwLock<HashSet<String>>,
    user_direct_cidrs: RwLock<(Vec<IpAddrRange>, usize)>,
    user_proxy_cidrs: RwLock<(Vec<IpAddrRange>, usize)>,
    user_block_cidrs: RwLock<(Vec<IpAddrRange>, usize)>,
    always_direct_vc: Arc<VisitCnt>,
    user_direct_vc: Arc<VisitCnt>,
    user_proxy_vc: Arc<VisitCnt>,
    user_block_vc: Arc<VisitCnt>,
    store_lock: Mutex<()>,
    rule_file_mu: Mutex<()>,
    fini: AtomicBool,
    max_dynamic_entries: usize,
}

impl Default for SiteStat {
    fn default() -> Self {
        Self::new()
    }
}

impl SiteStat {
    pub fn new() -> Self {
        Self {
            update: Mutex::new(StatDate::default()),
            vcnt: RwLock::new(HashMap::new()),
            has_proxy_host: RwLock::new(HashSet::new()),
            user_direct_cidrs: RwLock::new((Vec::new(), 0)),
            user_proxy_cidrs: RwLock::new((Vec::new(), 0)),
            user_block_cidrs: RwLock::new((Vec::new(), 0)),
            always_direct_vc: VisitCnt::new(USER_CNT, 0),
            user_direct_vc: VisitCnt::new(USER_CNT, 0),
            user_proxy_vc: VisitCnt::new(0, USER_CNT),
            user_block_vc: VisitCnt::new_user_block(),
            store_lock: Mutex::new(()),
            rule_file_mu: Mutex::new(()),
            fini: AtomicBool::new(false),
            max_dynamic_entries: DEFAULT_MAX_DYNAMIC_SITE_STAT_ENTRIES,
        }
    }

    pub fn always_direct_visit_cnt(&self) -> Arc<VisitCnt> {
        Arc::clone(&self.always_direct_vc)
    }

    pub fn is_always_direct_sentinel(&self, vc: &Arc<VisitCnt>) -> bool {
        Arc::ptr_eq(vc, &self.always_direct_vc)
    }

    pub fn get(&self, host: &str) -> Option<Arc<VisitCnt>> {
        self.vcnt.read().get(host).cloned()
    }

    fn get_host_case_insensitive(&self, host: &str) -> Option<Arc<VisitCnt>> {
        let map = self.vcnt.read();
        if let Some(vc) = map.get(host) {
            return Some(Arc::clone(vc));
        }
        let lower = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
        let lower = lower.trim_end_matches('.');
        if lower != host {
            if let Some(vc) = map.get(lower) {
                return Some(Arc::clone(vc));
            }
        }
        None
    }

    fn lookup_user_cidr(&self, host: &str, has_parent: bool) -> Option<Arc<VisitCnt>> {
        let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
        let ip = clean.parse::<IpAddr>().ok()?;
        if ip_ranges_contain(&self.user_block_cidrs.read().0, ip) {
            return Some(Arc::clone(&self.user_block_vc));
        }
        if has_parent && ip_ranges_contain(&self.user_proxy_cidrs.read().0, ip) {
            return Some(Arc::clone(&self.user_proxy_vc));
        }
        if ip_ranges_contain(&self.user_direct_cidrs.read().0, ip) {
            return Some(Arc::clone(&self.user_direct_vc));
        }
        None
    }

    fn create(&self, host: &str) -> Arc<VisitCnt> {
        let mut map = self.vcnt.write();
        if let Some(existing) = map.get(host) {
            return Arc::clone(existing);
        }
        let vc = VisitCnt::new(0, 0);
        map.insert(host.to_string(), Arc::clone(&vc));
        vc
    }

    pub fn get_visit_cnt(&self, url: &Url, has_parent: bool) -> Arc<VisitCnt> {
        if url.host.is_empty() {
            return Arc::clone(&self.always_direct_vc);
        }
        if let Some(vc) = self.get_host_case_insensitive(&url.host) {
            if vc.always_block() || vc.always_direct() || (has_parent && vc.user_specified()) {
                return vc;
            }
            if has_parent
                && !vc.user_specified()
                && !host_is_ip(&url.host).1
                && !is_local_or_private_domain(&url.host)
                && !url.domain.is_empty()
            {
                return vc;
            }
        }
        if !url.domain.is_empty() && url.domain.len() != url.host.len() {
            if let Some(dm) = self.get_host_case_insensitive(&url.domain) {
                if dm.always_block() || dm.always_direct() || (has_parent && dm.user_specified()) {
                    return dm;
                }
            }
        }
        if let Some(cidr_vc) = self.lookup_user_cidr(&url.host, has_parent) {
            return cidr_vc;
        }
        if !has_parent
            || host_is_ip(&url.host).1
            || is_local_or_private_domain(&url.host)
            || url.domain.is_empty()
        {
            return Arc::clone(&self.always_direct_vc);
        }
        self.create(&url.host)
    }

    pub fn peek_visit_cnt(&self, url: Option<&Url>, has_parent: bool) -> Arc<VisitCnt> {
        let Some(url) = url else {
            return Arc::clone(&self.always_direct_vc);
        };
        if url.host.is_empty() {
            return Arc::clone(&self.always_direct_vc);
        }
        if let Some(vc) = self.get_host_case_insensitive(&url.host) {
            if vc.always_block() || vc.always_direct() || (has_parent && vc.user_specified()) {
                return vc;
            }
            if has_parent
                && !vc.user_specified()
                && !host_is_ip(&url.host).1
                && !is_local_or_private_domain(&url.host)
                && !url.domain.is_empty()
            {
                return vc;
            }
        }
        if !url.domain.is_empty() && url.domain.len() != url.host.len() {
            if let Some(dm) = self.get_host_case_insensitive(&url.domain) {
                if dm.always_block() || dm.always_direct() || (has_parent && dm.user_specified()) {
                    return dm;
                }
            }
        }
        if let Some(cidr_vc) = self.lookup_user_cidr(&url.host, has_parent) {
            return cidr_vc;
        }
        if !has_parent
            || host_is_ip(&url.host).1
            || is_local_or_private_domain(&url.host)
            || url.domain.is_empty()
        {
            return Arc::clone(&self.always_direct_vc);
        }
        VisitCnt::new(0, 0)
    }

    pub fn mark_temp_proxy(&self, url: &Url, has_parent: bool) {
        let vc = self
            .get(&url.host)
            .unwrap_or_else(|| self.get_visit_cnt(url, has_parent));
        if vc.always_direct() || vc.always_block() {
            return;
        }
        vc.mark_temp_proxy();
        if !url.domain.is_empty() {
            let need_insert = !self.has_proxy_host.read().contains(&url.domain);
            if need_insert {
                self.has_proxy_host.write().insert(url.domain.clone());
            }
        }
    }

    pub fn describe_visit_cnt(&self, vc: &Arc<VisitCnt>, has_parent: bool) -> String {
        if self.is_always_direct_sentinel(vc) {
            if !has_parent {
                return "no-parent (always-direct)".to_string();
            }
            return "always-direct".to_string();
        }
        if vc.always_block() {
            return "user-block".to_string();
        }
        let (d, p, temp_proxy_on) = vc.counts();
        if d == USER_CNT {
            return "user-direct".to_string();
        }
        if p == USER_CNT {
            return "user-proxy".to_string();
        }
        if let Some(tp) = temp_proxy_on {
            let elapsed = tp.elapsed();
            if elapsed < TMP_PROXY_TIMEOUT {
                let rem = TMP_PROXY_TIMEOUT - elapsed;
                return format!("temp-proxy ({}s remaining)", rem.as_secs() + 1);
            }
        }
        if d == 0 && p == 0 {
            return "unknown (no history)".to_string();
        }
        if d >= p {
            format!("learned-direct (direct={d}, proxy={p})")
        } else {
            format!("learned-proxy (direct={d}, proxy={p})")
        }
    }

    fn load_user_list_into(
        map: &mut HashMap<String, Arc<VisitCnt>>,
        list: &[String],
        direct: i8,
        proxy: i8,
        user_block: bool,
    ) -> (Vec<IpAddrRange>, usize) {
        let mut raw_cidrs = Vec::new();
        let mut cidr_cnt = 0usize;
        for d in list {
            let trimmed = d.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains('/') {
                match parse_site_cidr(trimmed) {
                    Some(range) => {
                        raw_cidrs.push(range);
                        cidr_cnt += 1;
                    }
                    None => {
                        tracing::warn!("ignoring invalid CIDR entry {:?} in site list", trimmed);
                    }
                }
                continue;
            }
            let host = normalize_host_entry(trimmed);
            if host.is_empty() {
                continue;
            }
            let vc = if user_block {
                VisitCnt::new_user_block()
            } else {
                VisitCnt::with_date(direct, proxy, StatDate::default())
            };
            map.insert(host, vc);
        }
        (normalize_ip_ranges(raw_cidrs), cidr_cnt)
    }

    fn apply_user_lists_locked(
        &self,
        direct_list: &[String],
        proxy_list: &[String],
        block_list: &[String],
    ) {
        let (d_cidrs, p_cidrs, b_cidrs) = {
            let mut map = self.vcnt.write();
            map.retain(|_, vc| !vc.user_specified());
            let d_c = Self::load_user_list_into(&mut map, direct_list, USER_CNT, 0, false);
            let p_c = Self::load_user_list_into(&mut map, proxy_list, 0, USER_CNT, false);
            let b_c = Self::load_user_list_into(&mut map, block_list, 0, 0, true);
            (d_c, p_c, b_c)
        };
        *self.user_direct_cidrs.write() = d_cidrs;
        *self.user_proxy_cidrs.write() = p_cidrs;
        *self.user_block_cidrs.write() = b_cidrs;
    }

    fn rebuild_has_proxy_host(&self) {
        let map = self.vcnt.read();
        let mut hph = self.has_proxy_host.write();
        hph.clear();
        for (host, vc) in map.iter() {
            if vc.once_proxy() {
                hph.insert(host_to_domain(host));
            }
        }
    }

    fn filter_sites(&self) {
        let mut to_remove = Vec::new();
        {
            let map = self.vcnt.read();
            for (site, vc) in map.iter() {
                if vc.user_specified() {
                    continue;
                }
                if vc.is_stale() {
                    to_remove.push(site.clone());
                    continue;
                }
                let domain = host_to_domain(site);
                if domain != *site {
                    if let Some(dm) = map.get(&domain) {
                        if dm.user_specified() {
                            to_remove.push(site.clone());
                        }
                    }
                }
            }
        }
        if !to_remove.is_empty() {
            let mut map = self.vcnt.write();
            for s in to_remove {
                map.remove(&s);
            }
        }
    }

    pub fn load(
        &self,
        stat_file: &str,
        direct_file: &str,
        proxy_file: &str,
        block_file: &str,
    ) -> Result<()> {
        let mut load_err: Option<CowError> = None;
        if !stat_file.is_empty() {
            match is_file_exists(stat_file) {
                Ok(()) => match std::fs::read(stat_file) {
                    Ok(bytes) => match serde_json::from_slice::<SiteStatFile>(&bytes) {
                        Ok(parsed) => {
                            *self.update.lock() = parsed.update;
                            let mut map = self.vcnt.write();
                            for (k, v) in parsed.site_info {
                                map.insert(k, VisitCnt::from_data(v));
                            }
                        }
                        Err(e) => load_err = Some(CowError::Message(format!("decode stat: {e}"))),
                    },
                    Err(e) => load_err = Some(CowError::Io(e)),
                },
                Err(e) => {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        load_err = Some(CowError::Io(e));
                    }
                }
            }
        }

        let d_list = load_site_list(direct_file).unwrap_or_default();
        let p_list = load_site_list(proxy_file).unwrap_or_default();
        let b_list = load_site_list(block_file).unwrap_or_default();
        {
            let (d_cidrs, p_cidrs, b_cidrs) = {
                let mut map = self.vcnt.write();
                let d_c = Self::load_user_list_into(&mut map, &d_list, USER_CNT, 0, false);
                let p_c = Self::load_user_list_into(&mut map, &p_list, 0, USER_CNT, false);
                let b_c = Self::load_user_list_into(&mut map, &b_list, 0, 0, true);
                (d_c, p_c, b_c)
            };
            *self.user_direct_cidrs.write() = d_cidrs;
            *self.user_proxy_cidrs.write() = p_cidrs;
            *self.user_block_cidrs.write() = b_cidrs;
        }
        self.filter_sites();
        self.rebuild_has_proxy_host();

        if let Some(e) = load_err {
            return Err(e);
        }
        Ok(())
    }

    pub fn load_with_backup(&self, cfg: &Config) {
        if self
            .load(
                &cfg.stat_file,
                &cfg.direct_file,
                &cfg.proxy_file,
                &cfg.block_file,
            )
            .is_err()
        {
            self.vcnt.write().clear();
            let bak = format!("{}.bak", cfg.stat_file);
            if self
                .load(&bak, &cfg.direct_file, &cfg.proxy_file, &cfg.block_file)
                .is_err()
            {
                self.vcnt.write().clear();
                let _ = self.load("", &cfg.direct_file, &cfg.proxy_file, &cfg.block_file);
            }
        }
    }

    pub fn store(&self, stat_path: &str) -> Result<()> {
        if stat_path.is_empty() {
            return Ok(());
        }
        let now = Instant::now();
        let today = StatDate::today();

        let (save_update, saved_info) = {
            let mut upd = self.update.lock();
            if upd.is_zero() {
                *upd = today;
            }
            let keep_stale = upd.is_stale();
            let next_upd = today;
            *upd = next_upd;

            let map = self.vcnt.read();
            let mut saved = HashMap::new();
            for (site, vc) in map.iter() {
                if !keep_stale && vc.should_not_save() {
                    continue;
                }
                saved.insert(site.clone(), vc.snapshot());
            }
            (next_upd, saved)
        };

        self.prune_memory(now);

        let file_obj = SiteStatFile {
            update: save_update,
            site_info: saved_info,
        };
        let data = serde_json::to_vec_pretty(&file_obj)
            .map_err(|e| CowError::Message(format!("marshal site stat: {e}")))?;

        write_file_bytes_atomic(stat_path, &data)?;
        Ok(())
    }

    pub fn store_on_tick(&self, cfg: &Config, is_exit: bool) {
        let _guard = self.store_lock.lock();
        if self.fini.load(Ordering::SeqCst) {
            return;
        }
        let _ = self.store(&cfg.stat_file);
        if is_exit {
            self.fini.store(true, Ordering::SeqCst);
        }
    }

    pub fn prune_memory(&self, now: Instant) {
        let mut removed = false;
        {
            let mut map = self.vcnt.write();
            let mut dynamic: Vec<(String, NaiveDate)> = Vec::new();
            let mut to_evict = Vec::new();
            for (site, vc) in map.iter() {
                if vc.should_evict_from_mem(now) {
                    to_evict.push(site.clone());
                    continue;
                }
                if !vc.user_specified() && !vc.as_temp_proxy() {
                    dynamic.push((site.clone(), vc.snapshot().recent.0));
                }
            }
            for s in to_evict {
                map.remove(&s);
                removed = true;
            }
            let limit = self.max_dynamic_entries;
            if limit > 0 && dynamic.len() > limit {
                dynamic.sort_by_key(|a| a.1);
                let excess = dynamic.len() - limit;
                for (s, _) in dynamic.into_iter().take(excess) {
                    map.remove(&s);
                    removed = true;
                }
            }
        }
        if removed {
            self.rebuild_has_proxy_host();
        }
    }

    pub fn get_direct_list(&self) -> Vec<String> {
        let map = self.vcnt.read();
        let hph = self.has_proxy_host.read();
        let mut lst = Vec::new();
        for (site, vc) in map.iter() {
            if hph.contains(&host_to_domain(site)) {
                continue;
            }
            if vc.as_direct() {
                lst.push(site.clone());
            }
        }
        lst
    }

    pub fn reload_user_lists(
        &self,
        direct_file: &str,
        proxy_file: &str,
        block_file: &str,
    ) -> Result<()> {
        let (direct_list, proxy_list, block_list) =
            read_user_site_lists(direct_file, proxy_file, block_file)?;
        self.apply_user_lists_locked(&direct_list, &proxy_list, &block_list);
        self.filter_sites();
        self.rebuild_has_proxy_host();
        Ok(())
    }

    pub fn get_temp_proxy_list(&self) -> Vec<TempProxyEntry> {
        let map = self.vcnt.read();
        let mut res = Vec::new();
        for (host, vc) in map.iter() {
            let (_, _, tp_on) = vc.counts();
            if let Some(tp) = tp_on {
                let elapsed = tp.elapsed();
                if elapsed < TMP_PROXY_TIMEOUT {
                    let rem = TMP_PROXY_TIMEOUT - elapsed;
                    res.push(TempProxyEntry {
                        host: host.clone(),
                        domain: host_to_domain(host),
                        remaining_sec: (rem.as_secs() as i64) + 1,
                    });
                }
            }
        }
        res.sort_by(|a, b| a.host.cmp(&b.host));
        res
    }

    pub fn clear_temp_proxy(&self, host: &str) {
        {
            let map = self.vcnt.read();
            if !host.is_empty() {
                if let Some(vc) = map.get(host) {
                    vc.clear_temp_proxy();
                }
            } else {
                for vc in map.values() {
                    vc.clear_temp_proxy();
                }
            }
        }
        self.rebuild_has_proxy_host();
    }

    pub fn get_stats_summary(&self) -> StatsSummary {
        let map = self.vcnt.read();
        let d_cidrs = self.user_direct_cidrs.read().1;
        let p_cidrs = self.user_proxy_cidrs.read().1;
        let b_cidrs = self.user_block_cidrs.read().1;
        let mut s = StatsSummary {
            total_hosts: map.len() + d_cidrs + p_cidrs + b_cidrs,
            user_direct: d_cidrs,
            user_proxy: p_cidrs,
            user_block: b_cidrs,
            ..Default::default()
        };
        for vc in map.values() {
            if vc.always_block() {
                s.user_block += 1;
                continue;
            }
            let (d, p, tp_on) = vc.counts();
            if d == USER_CNT {
                s.user_direct += 1;
            } else if p == USER_CNT {
                s.user_proxy += 1;
            } else if d > p {
                s.learned_direct += 1;
            } else if p > 0 {
                s.learned_proxy += 1;
            }
            if let Some(tp) = tp_on {
                if tp.elapsed() < TMP_PROXY_TIMEOUT {
                    s.temp_proxy += 1;
                }
            }
        }
        s
    }

    pub fn set_site_rule(
        &self,
        raw_site: &str,
        action: &str,
        direct_file: &str,
        proxy_file: &str,
        block_file: &str,
    ) -> Result<String> {
        let site = normalize_rule_site(raw_site)?;
        match action {
            "direct" | "proxy" | "block" | "reset" => {}
            _ => return Err(CowError::Message(format!("invalid rule action {action:?}"))),
        }

        let _guard = self.rule_file_mu.lock();

        let direct_snap = snapshot_rule_file(direct_file)?;
        let proxy_snap = snapshot_rule_file(proxy_file)?;
        let block_snap = snapshot_rule_file(block_file)?;

        update_rule_file(direct_file, &site, action == "direct")?;
        if let Err(e) = update_rule_file(proxy_file, &site, action == "proxy") {
            restore_rule_file(direct_file, direct_snap);
            return Err(e);
        }
        if let Err(e) = update_rule_file(block_file, &site, action == "block") {
            restore_rule_file(direct_file, direct_snap);
            restore_rule_file(proxy_file, proxy_snap);
            return Err(e);
        }

        if action == "reset" {
            self.vcnt.write().remove(&site);
        }
        if let Err(e) = self.reload_user_lists(direct_file, proxy_file, block_file) {
            restore_rule_file(direct_file, direct_snap);
            restore_rule_file(proxy_file, proxy_snap);
            restore_rule_file(block_file, block_snap);
            return Err(e);
        }
        Ok(site)
    }

    pub fn get_user_rule_lists(
        &self,
        direct_file: &str,
        proxy_file: &str,
        block_file: &str,
    ) -> (Vec<String>, Vec<String>, Vec<String>) {
        let _guard = self.rule_file_mu.lock();
        let d = load_site_list(direct_file).unwrap_or_default();
        let p = load_site_list(proxy_file).unwrap_or_default();
        let b = load_site_list(block_file).unwrap_or_default();
        (d, p, b)
    }
}

pub fn normalize_host_entry(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string()
}

pub fn parse_site_cidr(raw: &str) -> Option<IpAddrRange> {
    let s = raw.trim();
    if !s.contains('/') {
        return None;
    }
    parse_cidr_to_range(s).ok()
}

fn snapshot_rule_file(fpath: &str) -> Result<Option<Vec<u8>>> {
    if fpath.is_empty() {
        return Ok(None);
    }
    match std::fs::read(fpath) {
        Ok(data) => Ok(Some(data)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CowError::Io(e)),
    }
}

fn restore_rule_file(fpath: &str, snap: Option<Vec<u8>>) {
    if fpath.is_empty() {
        return;
    }
    match snap {
        Some(orig) => {
            let _ = write_file_bytes_atomic(fpath, &orig);
        }
        None => {
            let _ = std::fs::remove_file(fpath);
        }
    }
}

pub fn load_site_list(fpath: &str) -> std::io::Result<Vec<String>> {
    if fpath.is_empty() {
        return Ok(Vec::new());
    }
    is_file_exists(fpath)?;
    let content = std::fs::read_to_string(fpath)?;
    let mut lst = Vec::new();
    for line in content.lines() {
        let site = line.trim();
        if site.is_empty() || site.starts_with('#') {
            continue;
        }
        lst.push(site.to_string());
    }
    Ok(lst)
}

fn load_site_list_optional(fpath: &str) -> Result<Vec<String>> {
    match load_site_list(fpath) {
        Ok(v) => Ok(v),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(CowError::Io(e)),
    }
}

pub fn read_user_site_lists(
    direct_file: &str,
    proxy_file: &str,
    block_file: &str,
) -> Result<(Vec<String>, Vec<String>, Vec<String>)> {
    let direct = load_site_list_optional(direct_file)?;
    let proxy = load_site_list_optional(proxy_file)?;
    let block = load_site_list_optional(block_file)?;
    Ok((direct, proxy, block))
}

pub fn normalize_rule_site(raw: &str) -> Result<String> {
    let mut s = raw.trim().to_string();
    if s.is_empty() {
        return Err(CowError::Message("empty domain or host".into()));
    }
    if !s.contains("://") && !s.contains(['?', '#']) && !s.starts_with('/') {
        if let Some((ip_part, bits_part)) = s.split_once('/') {
            let ip_clean = ip_part.trim().trim_start_matches('[').trim_end_matches(']');
            let bits_clean = bits_part.trim();
            if parse_cidr_to_range(&format!("{ip_clean}/{bits_clean}")).is_ok() {
                let ip: IpAddr = ip_clean
                    .parse()
                    .map_err(|_| CowError::Message(format!("invalid CIDR {raw:?}")))?;
                let bits: u8 = bits_clean
                    .parse()
                    .map_err(|_| CowError::Message(format!("invalid CIDR {raw:?}")))?;
                return Ok(format!("{ip}/{bits}"));
            }
            let looks_like_ip_cidr = ip_clean.parse::<IpAddr>().is_ok()
                || (!ip_clean.is_empty()
                    && !bits_clean.is_empty()
                    && bits_clean.chars().all(|c| c.is_ascii_digit())
                    && ip_clean
                        .chars()
                        .all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':'));
            if looks_like_ip_cidr {
                return Err(CowError::Message(format!("invalid CIDR {raw:?}")));
            }
        }
    }
    if let Some(idx) = s.find("://") {
        s = s[idx + 3..].to_string();
    }
    if let Some(idx) = s.find(['/', '?', '#']) {
        s.truncate(idx);
    }
    if let Some((host, _)) = split_host_port(&s) {
        s = host;
    }
    s = normalize_host_entry(&s);
    if s.is_empty() || s.contains([' ', '\t', '\r', '\n']) || s.starts_with('#') {
        return Err(CowError::Message(format!("invalid domain or host {raw:?}")));
    }
    Ok(s)
}

fn read_file_lines(fpath: &str) -> Result<(Vec<String>, bool)> {
    if fpath.is_empty() {
        return Ok((Vec::new(), false));
    }
    match std::fs::read_to_string(fpath) {
        Ok(content) => {
            let normalized = content.replace("\r\n", "\n");
            let trimmed = normalized.strip_suffix('\n').unwrap_or(&normalized);
            if trimmed.is_empty() {
                Ok((Vec::new(), true))
            } else {
                Ok((trimmed.split('\n').map(String::from).collect(), true))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((Vec::new(), false)),
        Err(e) => Err(CowError::Io(e)),
    }
}

pub fn write_file_bytes_atomic(fpath: &str, data: &[u8]) -> Result<()> {
    if fpath.is_empty() {
        return Ok(());
    }
    let path = Path::new(fpath);
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;

    let pid = std::process::id();
    let rnd: u32 = rand::thread_rng().gen();
    let tmp_path = dir.join(format!(".xroutertmp-{pid}-{rnd}"));
    std::fs::write(&tmp_path, data)?;

    let bak_path = format!("{fpath}.bak");
    let _ = std::fs::remove_file(&bak_path);
    let had_orig = path.exists();
    if had_orig {
        if let Err(e) = std::fs::rename(path, &bak_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(CowError::Io(e));
        }
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        if had_orig {
            let _ = std::fs::rename(&bak_path, path);
        }
        return Err(CowError::Io(e));
    }
    Ok(())
}

fn update_rule_file(fpath: &str, site: &str, add: bool) -> Result<()> {
    if fpath.is_empty() {
        return Ok(());
    }
    let (lines, existed) = read_file_lines(fpath)?;
    let mut filtered = Vec::with_capacity(lines.len() + 1);
    let mut changed = false;
    for line in lines {
        if line.trim().eq_ignore_ascii_case(site) {
            changed = true;
            continue;
        }
        filtered.push(line);
    }
    if add {
        filtered.push(site.to_string());
        changed = true;
    }
    if !changed && !existed {
        return Ok(());
    }
    let mut out = String::new();
    for line in filtered {
        out.push_str(&line);
        out.push_str(NEW_LINE);
    }
    write_file_bytes_atomic(fpath, out.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::url::parse_request_uri;

    #[test]
    fn test_date_json() {
        let d = StatDate(NaiveDate::from_ymd_opt(2013, 2, 4).unwrap());
        let s = serde_json::to_string(&d).unwrap();
        assert_eq!(s, "\"2013-02-04\"");
        let d2: StatDate = serde_json::from_str("\"2013-01-01\"").unwrap();
        assert_eq!(d2.0, NaiveDate::from_ymd_opt(2013, 1, 1).unwrap());
    }

    #[test]
    fn test_sitestat_load_store_and_rules() {
        let dir = std::env::temp_dir().join(format!("cow_ss_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let stat_file = dir.join("stat");
        let direct_file = dir.join("direct.sites");
        let proxy_file = dir.join("proxy.sites");
        let block_file = dir.join("block.sites");
        let df = direct_file.to_str().unwrap();
        let pf = proxy_file.to_str().unwrap();
        let bf = block_file.to_str().unwrap();

        let ss = SiteStat::new();
        ss.load("", "", "", "").unwrap();
        assert!(ss.get_direct_list().is_empty());

        let u1 = parse_request_uri("www.foobar.com").unwrap();
        let vc1 = ss.get_visit_cnt(&u1, true);
        vc1.direct_visit(false);
        vc1.direct_visit(false);
        vc1.direct_visit(false);

        let pu1 = parse_request_uri("proxy-learned.com").unwrap();
        ss.get_visit_cnt(&pu1, true).proxy_visit(false);

        ss.store(stat_file.to_str().unwrap()).unwrap();

        let ld = SiteStat::new();
        ld.load(stat_file.to_str().unwrap(), "", "", "").unwrap();
        assert_eq!(ld.get("www.foobar.com").unwrap().counts().0, 3);
        assert!(ld.get("proxy-learned.com").is_some());

        // Built-in private IPs & local domains are always direct, no public built-in lists
        let ap = parse_request_uri("apple.com").unwrap();
        assert!(!ld.get_visit_cnt(&ap, true).always_direct());
        let yt = parse_request_uri("youtube.com").unwrap();
        assert!(!ld.get_visit_cnt(&yt, true).always_proxy());
        let lan = parse_request_uri("192.168.1.1").unwrap();
        assert!(ld.get_visit_cnt(&lan, true).always_direct());
        assert!(ld.get("192.168.1.1").is_none());
        let local_dom = parse_request_uri("printer.local").unwrap();
        assert!(ld.get_visit_cnt(&local_dom, true).always_direct());

        // Legacy "blocked" action must be rejected
        assert!(ld.set_site_rule("example.com", "blocked", df, pf, bf).is_err());

        // SetSiteRule direct -> proxy -> block -> reset
        let site = ld
            .set_site_rule("https://Example.COM/foo", "direct", df, pf, bf)
            .unwrap();
        assert_eq!(site, "example.com");
        assert!(ld.get("example.com").unwrap().always_direct());

        ld.set_site_rule("example.com", "proxy", df, pf, bf).unwrap();
        assert!(ld.get("example.com").unwrap().always_proxy());

        ld.set_site_rule("example.com", "block", df, pf, bf).unwrap();
        let blk_vc = ld.get("example.com").unwrap();
        assert!(blk_vc.always_block());
        assert!(!blk_vc.as_direct());
        assert!(!blk_vc.always_direct());
        assert!(!blk_vc.always_proxy());
        assert!(!ld.get_direct_list().contains(&"example.com".to_string()));
        assert!(!std::fs::read_to_string(&proxy_file)
            .unwrap_or_default()
            .contains("example.com"));
        assert!(std::fs::read_to_string(&block_file)
            .unwrap_or_default()
            .contains("example.com"));

        ld.set_site_rule("example.com", "reset", df, pf, bf).unwrap();
        assert!(ld.get("example.com").is_none());

        // CIDR support across direct.sites, proxy.sites, block.sites
        assert!(ld.set_site_rule("10.20.0.0/33", "block", df, pf, bf).is_err());
        assert!(ld.set_site_rule("999.1.1.1/24", "block", df, pf, bf).is_err());
        assert_eq!(
            ld.set_site_rule("10.20.0.0/16", "proxy", df, pf, bf).unwrap(),
            "10.20.0.0/16"
        );
        assert_eq!(
            ld.set_site_rule("203.0.113.0/24", "block", df, pf, bf).unwrap(),
            "203.0.113.0/24"
        );
        assert_eq!(
            ld.set_site_rule("198.51.100.0/24", "direct", df, pf, bf).unwrap(),
            "198.51.100.0/24"
        );
        // Exact IP overrides broader CIDR
        ld.set_site_rule("203.0.113.5", "direct", df, pf, bf).unwrap();

        let u_proxy_cidr = parse_request_uri("10.20.5.9").unwrap();
        assert!(ld.get_visit_cnt(&u_proxy_cidr, true).always_proxy());
        let u_blk_cidr = parse_request_uri("203.0.113.42").unwrap();
        assert!(ld.get_visit_cnt(&u_blk_cidr, true).always_block());
        let u_blk_exact_override = parse_request_uri("203.0.113.5").unwrap();
        assert!(ld.get_visit_cnt(&u_blk_exact_override, true).always_direct());
        let u_dir_cidr = parse_request_uri("198.51.100.77").unwrap();
        assert!(ld.get_visit_cnt(&u_dir_cidr, true).always_direct());
        let u_outside = parse_request_uri("203.0.114.1").unwrap();
        assert!(!ld.peek_visit_cnt(Some(&u_outside), true).user_specified());

        let sum = ld.get_stats_summary();
        assert_eq!(sum.user_proxy, 1);
        assert_eq!(sum.user_block, 1);
        assert_eq!(sum.user_direct, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
