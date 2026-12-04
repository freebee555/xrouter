use std::collections::VecDeque;

use chrono::Local;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteEvent {
    #[serde(default)]
    pub id: u64,
    #[serde(default)]
    pub time: String,
    #[serde(default, rename = "ts")]
    pub timestamp: i64,
    pub protocol: String,
    pub host: String,
    #[serde(rename = "hostPort")]
    pub host_port: String,
    pub domain: String,
    pub client: String,
    pub action: String,
    pub reason: String,
    pub upstream: String,
    #[serde(rename = "durationMs")]
    pub duration_ms: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug)]
struct EventRingInner {
    buf: VecDeque<RouteEvent>,
    cap: usize,
    next_id: u64,
}

#[derive(Debug)]
pub struct EventRing {
    inner: Mutex<EventRingInner>,
}

impl Default for EventRing {
    fn default() -> Self {
        Self::new(200)
    }
}

impl EventRing {
    pub fn new(capacity: usize) -> Self {
        let cap = if capacity == 0 { 200 } else { capacity };
        Self {
            inner: Mutex::new(EventRingInner {
                buf: VecDeque::with_capacity(cap),
                cap,
                next_id: 0,
            }),
        }
    }

    pub fn record(&self, mut ev: RouteEvent) {
        let now = Local::now();
        if ev.timestamp == 0 {
            ev.timestamp = now.timestamp_millis();
        }
        if ev.time.is_empty() {
            ev.time = now.format("%H:%M:%S").to_string();
        }

        let mut g = self.inner.lock();
        g.next_id += 1;
        ev.id = g.next_id;
        if g.buf.len() >= g.cap {
            g.buf.pop_front();
        }
        g.buf.push_back(ev);
    }

    pub fn list(&self, query: &str, action: &str) -> Vec<RouteEvent> {
        let q = query.trim().to_ascii_lowercase();
        let act = action.trim();

        let g = self.inner.lock();
        let mut res = Vec::with_capacity(g.buf.len());
        for ev in g.buf.iter().rev() {
            if !act.is_empty() && ev.action != act {
                continue;
            }
            if !q.is_empty() {
                let matched = ev.host.to_ascii_lowercase().contains(&q)
                    || ev.domain.to_ascii_lowercase().contains(&q)
                    || ev.client.to_ascii_lowercase().contains(&q)
                    || ev.reason.to_ascii_lowercase().contains(&q)
                    || ev.upstream.to_ascii_lowercase().contains(&q);
                if !matched {
                    continue;
                }
            }
            res.push(ev.clone());
        }
        res
    }

    pub fn clear(&self) {
        self.inner.lock().buf.clear();
    }
}
