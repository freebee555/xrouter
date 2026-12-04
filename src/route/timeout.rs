use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub use crate::config::{Config, DEFAULT_DIAL_TIMEOUT, DEFAULT_READ_TIMEOUT};
use crate::upstream::socket::connect_tcp_with_mark;
use crate::url::join_host_port;

pub const MIN_DIAL_TIMEOUT: Duration = Duration::from_secs(3);
pub const MIN_READ_TIMEOUT: Duration = Duration::from_secs(4);
pub const MAX_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug)]
pub struct TimeoutEstimator {
    dial_timeout_ns: AtomicU64,
    read_timeout_ns: AtomicU64,
    fail_cnt: AtomicI32,
    base_dial_timeout: Duration,
    base_read_timeout: Duration,
}

impl Default for TimeoutEstimator {
    fn default() -> Self {
        Self::new(DEFAULT_DIAL_TIMEOUT, DEFAULT_READ_TIMEOUT)
    }
}

impl TimeoutEstimator {
    pub fn new(base_dial: Duration, base_read: Duration) -> Self {
        Self {
            dial_timeout_ns: AtomicU64::new(base_dial.as_nanos() as u64),
            read_timeout_ns: AtomicU64::new(base_read.as_nanos() as u64),
            fail_cnt: AtomicI32::new(0),
            base_dial_timeout: base_dial,
            base_read_timeout: base_read,
        }
    }

    pub fn from_config(cfg: &Config) -> Self {
        Self::new(cfg.dial_timeout, cfg.read_timeout)
    }

    pub fn dial_timeout(&self) -> Duration {
        Duration::from_nanos(self.dial_timeout_ns.load(Ordering::Relaxed))
    }

    pub fn read_timeout(&self) -> Duration {
        Duration::from_nanos(self.read_timeout_ns.load(Ordering::Relaxed))
    }

    pub fn fail_count(&self) -> i32 {
        self.fail_cnt.load(Ordering::Relaxed)
    }

    pub fn network_bad(&self) -> bool {
        self.fail_cnt.load(Ordering::Relaxed) >= 2
    }

    pub fn parse_estimate_target(target: &str) -> (&str, &str) {
        if let Some(idx) = target.find('/') {
            (&target[..idx], &target[idx..])
        } else {
            (target, "/")
        }
    }

    pub fn build_estimate_req(target: &str) -> Vec<u8> {
        let (host, req_path) = Self::parse_estimate_target(target);
        format!(
            "GET {req_path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10.8; rv:11.0) Gecko/20100101 Firefox/11.0\r\n\
             Accept: */*\r\n\
             Accept-Language: en-us,en;q=0.5\r\n\
             Accept-Encoding: gzip, deflate\r\n\
             Connection: close\r\n\r\n"
        )
        .into_bytes()
    }

    pub async fn probe_once(&self, target: &str, tproxy_mark: i32) {
        let (host, _) = Self::parse_estimate_target(target);
        let addr = if crate::url::split_host_port(host).is_some() {
            host.to_string()
        } else {
            join_host_port(host, "80")
        };
        let payload = Self::build_estimate_req(target);

        let start = Instant::now();
        let Ok(Ok(mut stream)) = tokio::time::timeout(
            MAX_TIMEOUT,
            connect_tcp_with_mark(&addr, MAX_TIMEOUT, tproxy_mark),
        )
        .await
        else {
            self.on_err();
            return;
        };

        let est_dial = (start.elapsed() * 5).min(MAX_TIMEOUT);
        if est_dial > self.base_dial_timeout {
            self.dial_timeout_ns
                .store(est_dial.as_nanos() as u64, Ordering::Relaxed);
        } else if self.dial_timeout() != self.base_dial_timeout {
            self.dial_timeout_ns
                .store(self.base_dial_timeout.as_nanos() as u64, Ordering::Relaxed);
        }

        let start_read = Instant::now();
        let rw_res = tokio::time::timeout(MAX_TIMEOUT, async {
            stream.write_all(&payload).await?;
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
            }
            Ok::<_, std::io::Error>(())
        })
        .await;

        match rw_res {
            Ok(Ok(())) => {
                let est_read = (start_read.elapsed() * 10).min(MAX_TIMEOUT);
                if est_read > self.base_read_timeout {
                    self.read_timeout_ns
                        .store(est_read.as_nanos() as u64, Ordering::Relaxed);
                } else if self.read_timeout() != self.base_read_timeout {
                    self.read_timeout_ns
                        .store(self.base_read_timeout.as_nanos() as u64, Ordering::Relaxed);
                }
                self.fail_cnt.store(0, Ordering::Relaxed);
            }
            _ => self.on_err(),
        }
    }

    fn on_err(&self) {
        self.fail_cnt.fetch_add(1, Ordering::Relaxed);
        self.dial_timeout_ns
            .store(MAX_TIMEOUT.as_nanos() as u64, Ordering::Relaxed);
        self.read_timeout_ns
            .store(MAX_TIMEOUT.as_nanos() as u64, Ordering::Relaxed);
    }
}
