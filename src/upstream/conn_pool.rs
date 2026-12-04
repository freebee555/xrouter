use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use parking_lot::Mutex;

use crate::upstream::UpstreamConn;

pub const MAX_SERVER_CONN_CNT: usize = 5;

#[derive(Debug, Default)]
pub struct ConnPool {
    idle: Mutex<HashMap<String, VecDeque<UpstreamConn>>>,
}

impl ConnPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, pool_key: &str) -> Option<UpstreamConn> {
        let mut map = self.idle.lock();
        let queue = map.get_mut(pool_key)?;
        let now = Instant::now();
        while let Some(conn) = queue.pop_front() {
            if conn.may_be_closed(now) {
                continue;
            }
            return Some(conn);
        }
        if queue.is_empty() {
            map.remove(pool_key);
        }
        None
    }

    pub fn put(&self, conn: UpstreamConn) {
        let key = if conn.pool_key.is_empty() {
            conn.host_port.clone()
        } else {
            conn.pool_key.clone()
        };
        let mut map = self.idle.lock();
        let queue = map.entry(key).or_default();
        if queue.len() < MAX_SERVER_CONN_CNT {
            queue.push_back(conn);
        }
    }

    pub fn reap_stale(&self) {
        let now = Instant::now();
        let mut map = self.idle.lock();
        map.retain(|_, queue| {
            queue.retain(|c| !c.may_be_closed(now));
            !queue.is_empty()
        });
    }

    pub fn close_all(&self) {
        self.idle.lock().clear();
    }
}
