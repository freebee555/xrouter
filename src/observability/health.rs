use std::sync::atomic::{AtomicI32, AtomicI64, Ordering};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuntimeMetricsSnapshot {
    #[serde(rename = "activeTcpConns")]
    pub active_tcp_conns: i32,
    #[serde(rename = "activeUdpFlows")]
    pub active_udp_flows: i64,
    #[serde(rename = "activeSocksUdpSessions")]
    pub active_socks_udp_sessions: i64,
    #[serde(rename = "activeTproxyUdpFlows")]
    pub active_tproxy_udp_flows: i64,
    #[serde(rename = "activeTproxySharedUpstreams")]
    pub active_tproxy_shared_upstreams: i64,
    pub goroutines: usize,
    #[serde(rename = "memAllocBytes")]
    pub mem_alloc_bytes: u64,
    #[serde(rename = "memSysBytes")]
    pub mem_sys_bytes: u64,
    #[serde(rename = "memHeapInuseBytes")]
    pub mem_heap_inuse_bytes: u64,
    #[serde(rename = "memNumGC")]
    pub mem_num_gc: u32,
    #[serde(rename = "udpDroppedPackets")]
    pub udp_dropped_packets: i64,
    #[serde(default, rename = "quicBlockedPackets")]
    pub quic_blocked_packets: i64,
    #[serde(rename = "udpReplyFailures")]
    pub udp_reply_failures: i64,
    #[serde(rename = "tcpAcceptErrors")]
    pub tcp_accept_errors: i64,
    #[serde(rename = "tcpRejectedClients")]
    pub tcp_rejected_clients: i64,
    #[serde(rename = "faultCount")]
    pub fault_count: usize,
}

#[derive(Debug, Default)]
pub struct RuntimeHealth {
    active_clients: AtomicI32,
    active_socks_udp_sessions: AtomicI64,
    active_tproxy_udp_flows: AtomicI64,
    active_tproxy_shared_upstreams: AtomicI64,
    active_tasks: AtomicI64,
    quic_blocked_packets: AtomicI64,
    udp_dropped_packets: AtomicI64,
    udp_reply_failures: AtomicI64,
    tcp_accept_errors: AtomicI64,
    tcp_rejected_clients: AtomicI64,
}

impl RuntimeHealth {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_cli(&self) -> i32 {
        self.active_clients.fetch_add(1, Ordering::Relaxed) + 1
    }
    pub fn dec_cli(&self) -> i32 {
        self.active_clients.fetch_sub(1, Ordering::Relaxed) - 1
    }
    pub fn active_cli(&self) -> i32 {
        self.active_clients.load(Ordering::Relaxed).max(0)
    }

    pub fn inc_socks_udp(&self) -> i64 {
        self.active_socks_udp_sessions.fetch_add(1, Ordering::Relaxed) + 1
    }
    pub fn dec_socks_udp(&self) -> i64 {
        self.active_socks_udp_sessions.fetch_sub(1, Ordering::Relaxed) - 1
    }
    pub fn try_acquire_socks_udp_slot(&self, max_sessions: i64) -> bool {
        loop {
            let cur = self.active_socks_udp_sessions.load(Ordering::Acquire);
            if max_sessions > 0 && cur >= max_sessions {
                return false;
            }
            if self
                .active_socks_udp_sessions
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }

    pub fn inc_tproxy_flow(&self) -> i64 {
        self.active_tproxy_udp_flows.fetch_add(1, Ordering::Relaxed) + 1
    }
    pub fn dec_tproxy_flow(&self) -> i64 {
        self.active_tproxy_udp_flows.fetch_sub(1, Ordering::Relaxed) - 1
    }
    pub fn inc_tproxy_shared(&self) -> i64 {
        self.active_tproxy_shared_upstreams.fetch_add(1, Ordering::Relaxed) + 1
    }
    pub fn dec_tproxy_shared(&self) -> i64 {
        self.active_tproxy_shared_upstreams.fetch_sub(1, Ordering::Relaxed) - 1
    }

    pub fn inc_task(&self) -> i64 {
        self.active_tasks.fetch_add(1, Ordering::Relaxed) + 1
    }
    pub fn dec_task(&self) -> i64 {
        self.active_tasks.fetch_sub(1, Ordering::Relaxed) - 1
    }

    pub fn inc_quic_block(&self) {
        self.quic_blocked_packets.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_udp_drop(&self) -> i64 {
        self.udp_dropped_packets.fetch_add(1, Ordering::Relaxed) + 1
    }
    pub fn inc_udp_reply_fail(&self) -> i64 {
        self.udp_reply_failures.fetch_add(1, Ordering::Relaxed) + 1
    }
    pub fn inc_tcp_accept_err(&self) -> i64 {
        self.tcp_accept_errors.fetch_add(1, Ordering::Relaxed) + 1
    }
    pub fn inc_tcp_reject(&self) -> i64 {
        self.tcp_rejected_clients.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn reset_counters(&self) {
        self.quic_blocked_packets.store(0, Ordering::Relaxed);
        self.udp_dropped_packets.store(0, Ordering::Relaxed);
        self.udp_reply_failures.store(0, Ordering::Relaxed);
        self.tcp_accept_errors.store(0, Ordering::Relaxed);
        self.tcp_rejected_clients.store(0, Ordering::Relaxed);
    }

    pub fn snapshot(&self, fault_count: usize) -> RuntimeMetricsSnapshot {
        let socks_udp = self.active_socks_udp_sessions.load(Ordering::Relaxed).max(0);
        let tproxy_flows = self.active_tproxy_udp_flows.load(Ordering::Relaxed).max(0);
        let tproxy_shared = self
            .active_tproxy_shared_upstreams
            .load(Ordering::Relaxed)
            .max(0);
        let tcp_conns = self.active_cli();
        let rss = process_rss_bytes();
        let tasks = self.active_tasks.load(Ordering::Relaxed).max(0) as usize;
        let goroutines = tasks.max((tcp_conns as usize) + (socks_udp as usize) + (tproxy_flows as usize));

        RuntimeMetricsSnapshot {
            active_tcp_conns: tcp_conns,
            active_udp_flows: socks_udp + tproxy_flows,
            active_socks_udp_sessions: socks_udp,
            active_tproxy_udp_flows: tproxy_flows,
            active_tproxy_shared_upstreams: tproxy_shared,
            goroutines,
            mem_alloc_bytes: rss,
            mem_sys_bytes: rss,
            mem_heap_inuse_bytes: rss,
            mem_num_gc: 0,
            quic_blocked_packets: self.quic_blocked_packets.load(Ordering::Relaxed),
            udp_dropped_packets: self.udp_dropped_packets.load(Ordering::Relaxed),
            udp_reply_failures: self.udp_reply_failures.load(Ordering::Relaxed),
            tcp_accept_errors: self.tcp_accept_errors.load(Ordering::Relaxed),
            tcp_rejected_clients: self.tcp_rejected_clients.load(Ordering::Relaxed),
            fault_count,
        }
    }
}

fn process_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = std::fs::read_to_string("/proc/self/statm") {
            let mut parts = s.split_whitespace();
            let _total = parts.next();
            if let Some(res_pages) = parts.next().and_then(|v| v.parse::<u64>().ok()) {
                return res_pages.saturating_mul(4096);
            }
        }
        0
    }
    #[cfg(target_os = "macos")]
    {
        // Best-effort getrusage maxrss on macOS (bytes)
        unsafe {
            let mut ru: libc::rusage = std::mem::zeroed();
            if libc::getrusage(libc::RUSAGE_SELF, &mut ru) == 0 && ru.ru_maxrss > 0 {
                return ru.ru_maxrss as u64;
            }
        }
        0
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0
    }
}
