//! Exclusive checkout: a stream carries only one outstanding DNS query.
use crate::upstream::AsyncStream;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_IDLE_PER_KEY: usize = 8;
const MAX_IDLE_TOTAL: usize = 64;

struct IdleStream {
    stream: Box<dyn AsyncStream>,
    since: Instant,
}

#[derive(Default)]
struct Inner {
    generation: u64,
    idle: HashMap<String, Vec<IdleStream>>,
}

#[derive(Default)]
pub struct DnsConnectionPool {
    inner: Mutex<Inner>,
}

impl DnsConnectionPool {
    pub fn take(&self, key: &str) -> (u64, Option<Box<dyn AsyncStream>>) {
        let mut inner = self.inner.lock();
        Self::reap(&mut inner);
        let stream = inner
            .idle
            .get_mut(key)
            .and_then(|q| q.pop())
            .map(|c| c.stream);
        inner.idle.retain(|_, q| !q.is_empty());
        (inner.generation, stream)
    }

    pub fn put(&self, key: String, generation: u64, stream: Box<dyn AsyncStream>) {
        let mut inner = self.inner.lock();
        Self::reap(&mut inner);
        if generation != inner.generation
            || inner.idle.values().map(Vec::len).sum::<usize>() >= MAX_IDLE_TOTAL
        {
            return;
        }
        let queue = inner.idle.entry(key).or_default();
        if queue.len() < MAX_IDLE_PER_KEY {
            queue.push(IdleStream {
                stream,
                since: Instant::now(),
            });
        }
    }

    fn reap(inner: &mut Inner) {
        inner.idle.retain(|_, q| {
            q.retain(|c| c.since.elapsed() < IDLE_TIMEOUT);
            !q.is_empty()
        });
    }

    pub fn idle_count(&self) -> usize {
        self.inner.lock().idle.values().map(Vec::len).sum()
    }

    pub fn reap_stale(&self) {
        Self::reap(&mut self.inner.lock());
    }

    pub fn clear(&self) {
        let mut inner = self.inner.lock();
        inner.generation = inner.generation.wrapping_add(1);
        inner.idle.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn stream() -> Box<dyn AsyncStream> {
        Box::new(tokio::io::duplex(16).0)
    }

    #[test]
    fn idle_limits_expiry_and_clear_generation() {
        let pool = DnsConnectionPool::default();
        let (generation, _) = pool.take("a");
        for _ in 0..20 {
            pool.put("a".into(), generation, stream());
        }
        assert_eq!(pool.inner.lock().idle["a"].len(), MAX_IDLE_PER_KEY);
        for n in 0..100 {
            pool.put(n.to_string(), generation, stream());
        }
        assert_eq!(
            pool.inner.lock().idle.values().map(Vec::len).sum::<usize>(),
            MAX_IDLE_TOTAL
        );
        pool.inner
            .lock()
            .idle
            .get_mut("a")
            .unwrap()
            .iter_mut()
            .for_each(|c| c.since = Instant::now() - IDLE_TIMEOUT);
        pool.reap_stale();
        assert!(pool.take("a").1.is_none());
        pool.clear();
        pool.put("a".into(), generation, stream());
        assert!(
            pool.take("a").1.is_none(),
            "inflight connection must not undo clear"
        );
    }
}
