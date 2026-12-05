use std::collections::VecDeque;
use std::time::Duration;

use chrono::{DateTime, Local, SecondsFormat, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::route::sitestat::write_file_bytes_atomic;
use crate::ruleset::read_file_limited;

pub const DEFAULT_MAX_FAULT_ENTRIES: usize = 100;
pub const FAULT_DEDUP_WINDOW: Duration = Duration::from_secs(60);
pub const FAULT_FLUSH_INTERVAL: Duration = Duration::from_secs(5);
pub const MAX_FAULT_MSG_LEN: usize = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaultEntry {
    pub id: u64,
    pub category: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream: String,
    pub message: String,
    pub count: i64,
    #[serde(rename = "firstSeen")]
    pub first_seen: String,
    #[serde(rename = "lastSeen")]
    pub last_seen: String,

    #[serde(skip)]
    last_at: Option<DateTime<Utc>>,
}

#[derive(Debug)]
struct FaultStoreInner {
    max_entries: usize,
    next_id: u64,
    entries: VecDeque<FaultEntry>,
    path: String,
    dirty: bool,
}

#[derive(Debug)]
pub struct FaultStore {
    inner: Mutex<FaultStoreInner>,
    persist_mu: Mutex<()>,
}

impl Default for FaultStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_FAULT_ENTRIES)
    }
}

impl FaultStore {
    pub fn new(max_entries: usize) -> Self {
        let cap = if max_entries == 0 {
            DEFAULT_MAX_FAULT_ENTRIES
        } else {
            max_entries
        };
        Self {
            inner: Mutex::new(FaultStoreInner {
                max_entries: cap,
                next_id: 0,
                entries: VecDeque::with_capacity(cap),
                path: String::new(),
                dirty: false,
            }),
            persist_mu: Mutex::new(()),
        }
    }

    pub fn record(&self, category: &str, target: &str, upstream: &str, message: &str) {
        let msg = truncate_fault_msg(message);
        if msg.is_empty() {
            return;
        }
        let cat = {
            let t = category.trim();
            if t.is_empty() {
                "general".to_string()
            } else {
                t.to_string()
            }
        };
        let tgt = target.trim().to_string();
        let up = upstream.trim().to_string();

        let now_local = Local::now();
        let now = now_local.with_timezone(&Utc);
        let now_str = now_local.to_rfc3339_opts(SecondsFormat::Secs, false);

        let mut g = self.inner.lock();
        let mut matched_idx = None;
        for (i, e) in g.entries.iter().enumerate() {
            if e.category == cat && e.target == tgt && e.upstream == up && e.message == msg {
                let last = e.last_at.or_else(|| {
                    DateTime::parse_from_rfc3339(&e.last_seen)
                        .ok()
                        .map(|d| d.with_timezone(&Utc))
                });
                if let Some(l) = last {
                    let diff = now.signed_duration_since(l);
                    if diff.num_seconds() >= 0
                        && diff.num_milliseconds() <= FAULT_DEDUP_WINDOW.as_millis() as i64
                    {
                        matched_idx = Some(i);
                    }
                }
                break;
            }
        }

        if let Some(idx) = matched_idx {
            if let Some(mut entry) = g.entries.remove(idx) {
                entry.count += 1;
                entry.last_seen = now_str;
                entry.last_at = Some(now);
                g.entries.push_front(entry);
            }
        } else {
            g.next_id += 1;
            let entry = FaultEntry {
                id: g.next_id,
                category: cat,
                target: tgt,
                upstream: up,
                message: msg,
                count: 1,
                first_seen: now_str.clone(),
                last_seen: now_str,
                last_at: Some(now),
            };
            g.entries.push_front(entry);
            while g.entries.len() > g.max_entries {
                g.entries.pop_back();
            }
        }
        g.dirty = true;
    }

    pub fn load(&self, path: &str) -> Result<()> {
        {
            let mut g = self.inner.lock();
            g.path = path.to_string();
        }
        if path.is_empty() {
            return Ok(());
        }
        let data = match read_file_limited(path, 2 << 20) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let text = String::from_utf8_lossy(&data);
        if text.trim().is_empty() {
            return Ok(());
        }
        let mut loaded: Vec<FaultEntry> = serde_json::from_slice(&data)
            .map_err(|e| crate::error::CowError::Message(format!("decode faults file {path}: {e}")))?;
        let mut g = self.inner.lock();
        if loaded.len() > g.max_entries {
            loaded.truncate(g.max_entries);
        }
        let mut max_id = 0u64;
        for e in &mut loaded {
            max_id = max_id.max(e.id);
            if !e.last_seen.is_empty() {
                if let Ok(dt) = DateTime::parse_from_rfc3339(&e.last_seen) {
                    e.last_at = Some(dt.with_timezone(&Utc));
                }
            }
        }
        g.entries = VecDeque::from(loaded);
        if max_id > g.next_id {
            g.next_id = max_id;
        }
        g.dirty = false;
        Ok(())
    }

    pub fn flush(&self) -> Result<()> {
        let (path, snapshot) = {
            let mut g = self.inner.lock();
            if g.path.is_empty() || !g.dirty {
                g.dirty = false;
                return Ok(());
            }
            let snap: Vec<FaultEntry> = g.entries.iter().cloned().collect();
            g.dirty = false;
            (g.path.clone(), snap)
        };
        let data = serde_json::to_vec_pretty(&snapshot)
            .map_err(|e| crate::error::CowError::Message(format!("marshal faults: {e}")))?;
        let _p = self.persist_mu.lock();
        write_file_bytes_atomic(&path, &data)
    }

    pub fn count(&self) -> usize {
        self.inner.lock().entries.len()
    }

    pub fn list(&self, category: &str) -> Vec<FaultEntry> {
        let cat = category.trim().to_ascii_lowercase();
        let g = self.inner.lock();
        g.entries
            .iter()
            .filter(|e| cat.is_empty() || e.category.to_ascii_lowercase() == cat)
            .cloned()
            .collect()
    }

    pub fn clear(&self) -> Result<()> {
        {
            let mut g = self.inner.lock();
            g.entries.clear();
            g.dirty = true;
        }
        self.flush()
    }
}

fn truncate_fault_msg(msg: &str) -> String {
    let s = msg.trim();
    if s.len() <= MAX_FAULT_MSG_LEN {
        return s.to_string();
    }
    let mut end = MAX_FAULT_MSG_LEN - 3;
    while !s.is_char_boundary(end) && end > 0 {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fault_store_dedup_and_persist() {
        let dir = std::env::temp_dir().join(format!("cow_fault_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let fp = dir.join("faults.json");

        let fs = FaultStore::new(10);
        fs.load(fp.to_str().unwrap()).unwrap();
        fs.record("upstream", "example.com:443", "proxy1", "connection refused");
        fs.record("upstream", "example.com:443", "proxy1", "connection refused");
        assert_eq!(fs.count(), 1);
        let entry = &fs.list("")[0];
        assert_eq!(entry.count, 2);
        assert!(
            !entry.last_seen.contains('.'),
            "expected second-precision timestamp without subsecond digits: {}",
            entry.last_seen
        );
        assert!(DateTime::parse_from_rfc3339(&entry.last_seen).is_ok());

        fs.flush().unwrap();

        let fs2 = FaultStore::new(10);
        fs2.load(fp.to_str().unwrap()).unwrap();
        assert_eq!(fs2.count(), 1);
        assert_eq!(fs2.list("upstream")[0].count, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
