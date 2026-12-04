use std::collections::{HashMap, HashSet};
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
use crate::route::builtin_sites::{BLOCKED_DOMAIN_LIST, DIRECT_DOMAIN_LIST};
use crate::url::{host_to_domain, is_file_exists, split_host_port, Url};

pub const DIRECT_DELTA: i8 = 5;
pub const BLOCKED_DELTA: i8 = 5;
pub const MAX_CNT: i8 = 100;
pub const USER_CNT: i8 = -1;

pub const SITE_STALE_THRESHOLD: Duration = Duration::from_secs(10 * 24 * 3600);
pub const TMP_BLOCKED_TIMEOUT: Duration = Duration::from_secs(2 * 60);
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
    pub block: i8,
    pub recent: StatDate,
}

#[derive(Debug)]
struct VisitCntInner {
    direct: i8,
    blocked: i8,
    recent: StatDate,
    r_updated: bool,
    blocked_on: Option<Instant>,
}

#[derive(Debug)]
pub struct VisitCnt {
    inner: RwLock<VisitCntInner>,
}

impl VisitCnt {
    pub fn new(direct: i8, blocked: i8) -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(VisitCntInner {
                direct,
                blocked,
                recent: StatDate::today(),
                r_updated: true,
                blocked_on: None,
            }),
        })
    }

    pub fn with_date(direct: i8, blocked: i8, date: StatDate) -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(VisitCntInner {
                direct,
                blocked,
                recent: date,
                r_updated: true,
                blocked_on: None,
            }),
        })
    }

    pub fn from_data(d: VisitCntData) -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(VisitCntInner {
                direct: d.direct,
                blocked: d.block,
                recent: d.recent,
                r_updated: false,
                blocked_on: None,
            }),
        })
    }

    pub fn snapshot(&self) -> VisitCntData {
        let g = self.inner.read();
        VisitCntData {
            direct: g.direct,
            block: g.blocked,
            recent: g.recent,
        }
    }

    pub fn user_specified(&self) -> bool {
        let g = self.inner.read();
        g.blocked == USER_CNT || g.direct == USER_CNT
    }

    pub fn is_stale(&self) -> bool {
        self.inner.read().recent.is_stale()
    }

    pub fn should_not_save(&self) -> bool {
        let g = self.inner.read();
        g.blocked == USER_CNT
            || g.direct == USER_CNT
            || g.recent.is_stale()
            || (g.blocked == 0 && g.direct == 0)
    }

    pub fn should_evict_from_mem(&self, now: Instant) -> bool {
        let g = self.inner.read();
        if g.blocked == USER_CNT || g.direct == USER_CNT {
            return false;
        }
        if let Some(bo) = g.blocked_on {
            if now.saturating_duration_since(bo) < TMP_BLOCKED_TIMEOUT {
                return false;
            }
        }
        if g.recent.is_stale() {
            return true;
        }
        // Note: empty entries older than emptySiteEntryTTL
        g.blocked == 0 && g.direct == 0 && !g.r_updated
    }

    pub fn as_temp_blocked(&self) -> bool {
        let g = self.inner.read();
        match g.blocked_on {
            Some(bo) => bo.elapsed() < TMP_BLOCKED_TIMEOUT,
            None => false,
        }
    }

    pub fn as_direct(&self) -> bool {
        let g = self.inner.read();
        g.blocked == 0 || (g.direct - g.blocked >= DIRECT_DELTA) || g.direct == USER_CNT
    }

    pub fn is_confirmed_direct(&self) -> bool {
        let g = self.inner.read();
        g.direct == USER_CNT || (g.blocked == 0 && g.direct >= DIRECT_DELTA)
    }

    pub fn as_blocked(&self) -> bool {
        let g = self.inner.read();
        if g.blocked == USER_CNT {
            return true;
        }
        if let Some(bo) = g.blocked_on {
            if bo.elapsed() < TMP_BLOCKED_TIMEOUT {
                return true;
            }
        }
        let delta = g.blocked.saturating_sub(g.direct);
        delta >= BLOCKED_DELTA && rand::thread_rng().gen_range(0..delta) != 0
    }

    pub fn always_direct(&self) -> bool {
        self.inner.read().direct == USER_CNT
    }

    pub fn always_blocked(&self) -> bool {
        self.inner.read().blocked == USER_CNT
    }

    pub fn once_blocked(&self) -> bool {
        let g = self.inner.read();
        if g.blocked > 0 || g.blocked == USER_CNT {
            return true;
        }
        g.blocked_on
            .map(|bo| bo.elapsed() < TMP_BLOCKED_TIMEOUT)
            .unwrap_or(false)
    }

    pub fn temp_blocked(&self) {
        self.inner.write().blocked_on = Some(Instant::now());
    }

    pub fn clear_temp_blocked(&self) {
        self.inner.write().blocked_on = None;
    }

    pub fn direct_visit(&self, network_bad: bool) {
        if network_bad {
            return;
        }
        let mut g = self.inner.write();
        if g.blocked == USER_CNT || g.direct == USER_CNT {
            return;
        }
        if g.direct < MAX_CNT {
            g.direct = g.direct.saturating_add(1).min(MAX_CNT);
        }
        if !g.r_updated {
            g.r_updated = true;
            g.recent = StatDate::today();
        }
        g.blocked = 0;
    }

    pub fn blocked_visit(&self, network_bad: bool) {
        if network_bad {
            return;
        }
        let mut g = self.inner.write();
        if g.blocked == USER_CNT || g.direct == USER_CNT {
            return;
        }
        if g.blocked < MAX_CNT {
            g.blocked = g.blocked.saturating_add(1).min(MAX_CNT);
        }
        if !g.r_updated {
            g.r_updated = true;
            g.recent = StatDate::today();
        }
        g.direct = 0;
    }

    pub fn counts(&self) -> (i8, i8, Option<Instant>) {
        let g = self.inner.read();
        (g.direct, g.blocked, g.blocked_on)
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
pub struct TempBlockedEntry {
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
    #[serde(rename = "userBlocked")]
    pub user_blocked: usize,
    #[serde(rename = "learnedDirect")]
    pub learned_direct: usize,
    #[serde(rename = "learnedBlocked")]
    pub learned_blocked: usize,
    #[serde(rename = "tempBlocked")]
    pub temp_blocked: usize,
}

pub struct SiteStat {
    update: Mutex<StatDate>,
    vcnt: RwLock<HashMap<String, Arc<VisitCnt>>>,
    has_blocked_host: RwLock<HashSet<String>>,
    always_direct_vc: Arc<VisitCnt>,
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
            has_blocked_host: RwLock::new(HashSet::new()),
            always_direct_vc: VisitCnt::new(USER_CNT, 0),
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
        if !has_parent || url.domain.is_empty() {
            return Arc::clone(&self.always_direct_vc);
        }
        if let Some(vc) = self.get(&url.host) {
            return vc;
        }
        if url.domain.len() != url.host.len() {
            if let Some(dm) = self.get(&url.domain) {
                if dm.user_specified() {
                    return dm;
                }
            }
        }
        self.create(&url.host)
    }

    pub fn peek_visit_cnt(&self, url: Option<&Url>, has_parent: bool) -> Arc<VisitCnt> {
        let Some(url) = url else {
            return Arc::clone(&self.always_direct_vc);
        };
        if !has_parent || url.domain.is_empty() {
            return Arc::clone(&self.always_direct_vc);
        }
        if let Some(vc) = self.get(&url.host) {
            return vc;
        }
        if url.domain.len() != url.host.len() {
            if let Some(dm) = self.get(&url.domain) {
                if dm.user_specified() {
                    return dm;
                }
            }
        }
        VisitCnt::new(0, 0)
    }

    pub fn temp_blocked(&self, url: &Url, has_parent: bool) {
        let vc = self.get(&url.host).unwrap_or_else(|| self.get_visit_cnt(url, has_parent));
        if vc.always_direct() {
            return;
        }
        vc.temp_blocked();
        if !url.domain.is_empty() {
            let need_insert = !self.has_blocked_host.read().contains(&url.domain);
            if need_insert {
                self.has_blocked_host.write().insert(url.domain.clone());
            }
        }
    }

    pub fn describe_visit_cnt(&self, vc: &Arc<VisitCnt>, has_parent: bool) -> String {
        if self.is_always_direct_sentinel(vc) {
            if !has_parent {
                return "no-parent (always-direct)".to_string();
            }
            return "local/direct (always-direct)".to_string();
        }
        let (d, b, blocked_on) = vc.counts();
        if d == USER_CNT {
            return "user-direct".to_string();
        }
        if b == USER_CNT {
            return "user-blocked".to_string();
        }
        if let Some(bo) = blocked_on {
            let elapsed = bo.elapsed();
            if elapsed < TMP_BLOCKED_TIMEOUT {
                let rem = TMP_BLOCKED_TIMEOUT - elapsed;
                return format!("temp-blocked ({}s remaining)", rem.as_secs() + 1);
            }
        }
        if d == 0 && b == 0 {
            return "unknown (no history)".to_string();
        }
        if d >= b {
            format!("learned-direct (direct={d}, blocked={b})")
        } else {
            format!("learned-blocked (direct={d}, blocked={b})")
        }
    }

    fn load_list_into(map: &mut HashMap<String, Arc<VisitCnt>>, list: &[&str], direct: i8, blocked: i8) {
        for d in list {
            map.insert((*d).to_string(), VisitCnt::with_date(direct, blocked, StatDate::default()));
        }
    }

    fn load_vec_into(map: &mut HashMap<String, Arc<VisitCnt>>, list: &[String], direct: i8, blocked: i8) {
        for d in list {
            map.insert(d.clone(), VisitCnt::with_date(direct, blocked, StatDate::default()));
        }
    }

    fn rebuild_has_blocked_host(&self) {
        let map = self.vcnt.read();
        let mut hbh = self.has_blocked_host.write();
        hbh.clear();
        for (host, vc) in map.iter() {
            if vc.once_blocked() {
                hbh.insert(host_to_domain(host));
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

    pub fn load(&self, stat_file: &str, direct_file: &str, blocked_file: &str) -> Result<()> {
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

        {
            let mut map = self.vcnt.write();
            Self::load_list_into(&mut map, BLOCKED_DOMAIN_LIST, 0, USER_CNT);
            Self::load_list_into(&mut map, DIRECT_DOMAIN_LIST, USER_CNT, 0);
            if let Ok(lst) = load_site_list(direct_file) {
                Self::load_vec_into(&mut map, &lst, USER_CNT, 0);
            }
            if let Ok(lst) = load_site_list(blocked_file) {
                Self::load_vec_into(&mut map, &lst, 0, USER_CNT);
            }
        }
        self.filter_sites();
        self.rebuild_has_blocked_host();

        if let Some(e) = load_err {
            return Err(e);
        }
        Ok(())
    }

    pub fn load_with_backup(&self, cfg: &Config) {
        if self
            .load(&cfg.stat_file, &cfg.direct_file, &cfg.blocked_file)
            .is_err()
        {
            self.vcnt.write().clear();
            let bak = format!("{}.bak", cfg.stat_file);
            if self.load(&bak, &cfg.direct_file, &cfg.blocked_file).is_err() {
                self.vcnt.write().clear();
                let _ = self.load("", &cfg.direct_file, &cfg.blocked_file);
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
                if !vc.user_specified() && !vc.as_temp_blocked() {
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
            self.rebuild_has_blocked_host();
        }
    }

    pub fn get_direct_list(&self) -> Vec<String> {
        let map = self.vcnt.read();
        let hbh = self.has_blocked_host.read();
        let mut lst = Vec::new();
        for (site, vc) in map.iter() {
            if hbh.contains(&host_to_domain(site)) {
                continue;
            }
            if vc.as_direct() {
                lst.push(site.clone());
            }
        }
        lst
    }

    pub fn reload_user_lists(&self, direct_file: &str, blocked_file: &str) -> Result<()> {
        let (direct_list, blocked_list) = read_user_site_lists(direct_file, blocked_file)?;
        {
            let mut map = self.vcnt.write();
            map.retain(|_, vc| !vc.user_specified());
            Self::load_list_into(&mut map, BLOCKED_DOMAIN_LIST, 0, USER_CNT);
            Self::load_list_into(&mut map, DIRECT_DOMAIN_LIST, USER_CNT, 0);
            Self::load_vec_into(&mut map, &direct_list, USER_CNT, 0);
            Self::load_vec_into(&mut map, &blocked_list, 0, USER_CNT);
        }
        self.filter_sites();
        self.rebuild_has_blocked_host();
        Ok(())
    }

    pub fn get_temp_blocked_list(&self) -> Vec<TempBlockedEntry> {
        let map = self.vcnt.read();
        let mut res = Vec::new();
        for (host, vc) in map.iter() {
            let (_, _, bo) = vc.counts();
            if let Some(bo) = bo {
                let elapsed = bo.elapsed();
                if elapsed < TMP_BLOCKED_TIMEOUT {
                    let rem = TMP_BLOCKED_TIMEOUT - elapsed;
                    res.push(TempBlockedEntry {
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

    pub fn clear_temp_blocked(&self, host: &str) {
        {
            let map = self.vcnt.read();
            if !host.is_empty() {
                if let Some(vc) = map.get(host) {
                    vc.clear_temp_blocked();
                }
            } else {
                for vc in map.values() {
                    vc.clear_temp_blocked();
                }
            }
        }
        self.rebuild_has_blocked_host();
    }

    pub fn get_stats_summary(&self) -> StatsSummary {
        let map = self.vcnt.read();
        let mut s = StatsSummary {
            total_hosts: map.len(),
            ..Default::default()
        };
        for vc in map.values() {
            let (d, b, bo) = vc.counts();
            if d == USER_CNT {
                s.user_direct += 1;
            } else if b == USER_CNT {
                s.user_blocked += 1;
            } else if d > b {
                s.learned_direct += 1;
            } else if b > 0 {
                s.learned_blocked += 1;
            }
            if let Some(bo) = bo {
                if bo.elapsed() < TMP_BLOCKED_TIMEOUT {
                    s.temp_blocked += 1;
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
        blocked_file: &str,
    ) -> Result<String> {
        let site = normalize_rule_site(raw_site)?;
        match action {
            "direct" | "blocked" | "reset" => {}
            _ => return Err(CowError::Message(format!("invalid rule action {action:?}"))),
        }

        let _guard = self.rule_file_mu.lock();

        let (direct_orig, direct_existed) = if !direct_file.is_empty() {
            match std::fs::read(direct_file) {
                Ok(data) => (Some(data), true),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, false),
                Err(e) => return Err(CowError::Io(e)),
            }
        } else {
            (None, false)
        };

        update_rule_file(direct_file, &site, action == "direct")?;
        if let Err(e) = update_rule_file(blocked_file, &site, action == "blocked") {
            if !direct_file.is_empty() {
                if direct_existed {
                    if let Some(orig) = direct_orig {
                        let _ = write_file_bytes_atomic(direct_file, &orig);
                    }
                } else {
                    let _ = std::fs::remove_file(direct_file);
                }
            }
            return Err(e);
        }

        if action == "reset" {
            self.vcnt.write().remove(&site);
        }
        self.reload_user_lists(direct_file, blocked_file)?;
        Ok(site)
    }

    pub fn get_user_rule_lists(&self, direct_file: &str, blocked_file: &str) -> (Vec<String>, Vec<String>) {
        let _guard = self.rule_file_mu.lock();
        let d = load_site_list(direct_file).unwrap_or_default();
        let b = load_site_list(blocked_file).unwrap_or_default();
        (d, b)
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

pub fn read_user_site_lists(
    direct_file: &str,
    blocked_file: &str,
) -> Result<(Vec<String>, Vec<String>)> {
    let direct = match load_site_list(direct_file) {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(CowError::Io(e)),
    };
    let blocked = match load_site_list(blocked_file) {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(CowError::Io(e)),
    };
    Ok((direct, blocked))
}

pub fn normalize_rule_site(raw: &str) -> Result<String> {
    let mut s = raw.trim().to_string();
    if s.is_empty() {
        return Err(CowError::Message("empty domain or host".into()));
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
    s = s
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string();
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
        let direct_file = dir.join("direct");
        let blocked_file = dir.join("blocked");

        let ss = SiteStat::new();
        ss.load("", "", "").unwrap();
        assert!(!ss.get_direct_list().is_empty());

        let u1 = parse_request_uri("www.foobar.com").unwrap();
        let vc1 = ss.get_visit_cnt(&u1, true);
        vc1.direct_visit(false);
        vc1.direct_visit(false);
        vc1.direct_visit(false);

        let bu1 = parse_request_uri("blocked.com").unwrap();
        ss.get_visit_cnt(&bu1, true).blocked_visit(false);

        ss.store(stat_file.to_str().unwrap()).unwrap();

        let ld = SiteStat::new();
        ld.load(stat_file.to_str().unwrap(), "", "").unwrap();
        assert_eq!(ld.get("www.foobar.com").unwrap().counts().0, 3);
        assert!(ld.get("blocked.com").is_some());

        let ap = parse_request_uri("apple.com").unwrap();
        assert!(ld.get_visit_cnt(&ap, true).always_direct());

        // SetSiteRule direct -> blocked -> reset
        let site = ld
            .set_site_rule(
                "https://Example.COM/foo",
                "direct",
                direct_file.to_str().unwrap(),
                blocked_file.to_str().unwrap(),
            )
            .unwrap();
        assert_eq!(site, "example.com");
        assert!(ld.get("example.com").unwrap().always_direct());

        ld.set_site_rule(
            "example.com",
            "blocked",
            direct_file.to_str().unwrap(),
            blocked_file.to_str().unwrap(),
        )
        .unwrap();
        assert!(ld.get("example.com").unwrap().always_blocked());

        ld.set_site_rule(
            "example.com",
            "reset",
            direct_file.to_str().unwrap(),
            blocked_file.to_str().unwrap(),
        )
        .unwrap();
        assert!(ld.get("example.com").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
