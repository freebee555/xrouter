use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};

use serde::{Deserialize, Serialize};

// Keep the hot path allocation-free. Derive totals from the same snapshot as the breakdown.
macro_rules! udp_drop_reasons {
    ($($reason:ident),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase")]
        pub enum UdpDropReason { $($reason),+ }

        const DROP_REASONS: &[UdpDropReason] = &[$(UdpDropReason::$reason),+];
    };
}

udp_drop_reasons!(
    TproxyBusy, TproxyReceive, TproxyInvalidPort, TproxySelf, TproxyPortDenied,
    TproxyClosed, TproxyRule, TproxyEncode, TproxyUpstream, TproxyNoParent, TproxyDirect,
    SocksSessionLimit, SocksSource, SocksMalformed, SocksPortDenied, SocksRule,
    SocksUpstream, SocksNoParent, SocksResolve, SocksDirect, TproxyUnmatched,
    TproxyFlowLimit, TproxyClientLimit, SocksClientLimit,
);

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpRejections {
    pub global: i64,
    pub client: i64,
    pub handshake: i64,
    pub client_handshake: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuntimeMetricsSnapshot {
    #[serde(rename = "activeTcpConns")]
    pub active_tcp_conns: i32,
    #[serde(default, rename = "pendingHandshakes")]
    pub pending_handshakes: u32,
    #[serde(default, rename = "tcpRejections")]
    pub tcp_rejections: TcpRejections,
    #[serde(default, rename = "udpLimitRejected")]
    pub udp_limit_rejected: i64,
    #[serde(rename = "activeUdpFlows")]
    pub active_udp_flows: i64,
    #[serde(rename = "activeSocksUdpSessions")]
    pub active_socks_udp_sessions: i64,
    #[serde(rename = "activeTproxyUdpFlows")]
    pub active_tproxy_udp_flows: i64,
    #[serde(rename = "activeTproxySharedUpstreams")]
    pub active_tproxy_shared_upstreams: i64,
    #[serde(default, rename = "activeTproxyDedicatedUpstreams")]
    pub active_tproxy_dedicated_upstreams: i64,
    pub resources: super::resources::Resources,
    #[serde(rename = "udpDroppedPackets")]
    pub udp_dropped_packets: i64,
    #[serde(default, rename = "udpRuleBlockedPackets")]
    pub udp_rule_blocked_packets: i64,
    #[serde(default, rename = "udpPolicyRejectedPackets")]
    pub udp_policy_rejected_packets: i64,
    #[serde(default, rename = "udpErrorPackets")]
    pub udp_error_packets: i64,
    #[serde(default, rename = "udpDropsByReason")]
    pub udp_drops_by_reason: BTreeMap<UdpDropReason, i64>,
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
    pub(crate) usage: parking_lot::Mutex<crate::inbound::limits::Usage>,
    active_tproxy_shared_upstreams: AtomicI64,
    active_tproxy_dedicated_upstreams: AtomicI64,
    pub(crate) monitor: super::resources::Monitor,
    quic_blocked_packets: AtomicI64,
    udp_drops: [AtomicI64; DROP_REASONS.len()],
    udp_reply_failures: AtomicI64,
    tcp_accept_errors: AtomicI64,
}

impl RuntimeHealth {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_cli(&self) -> i32 {
        self.usage.lock().total.tcp as i32
    }

    pub fn inc_tproxy_shared(&self) -> i64 {
        self.active_tproxy_shared_upstreams.fetch_add(1, Ordering::Relaxed) + 1
    }
    pub fn dec_tproxy_shared(&self) -> i64 {
        self.active_tproxy_shared_upstreams.fetch_sub(1, Ordering::Relaxed) - 1
    }

    pub fn inc_tproxy_dedicated(&self) {
        self.active_tproxy_dedicated_upstreams.fetch_add(1, Ordering::Relaxed);
    }
    pub fn dec_tproxy_dedicated(&self) {
        self.active_tproxy_dedicated_upstreams.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn inc_quic_block(&self) {
        self.quic_blocked_packets.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_udp_drop(&self, reason: UdpDropReason) {
        self.udp_drops[reason as usize].fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_udp_reply_fail(&self) -> i64 {
        self.udp_reply_failures.fetch_add(1, Ordering::Relaxed) + 1
    }
    pub fn inc_tcp_accept_err(&self) -> i64 {
        self.tcp_accept_errors.fetch_add(1, Ordering::Relaxed) + 1
    }
    pub fn reset_counters(&self) {
        self.quic_blocked_packets.store(0, Ordering::Relaxed);
        for counter in &self.udp_drops {
            counter.store(0, Ordering::Relaxed);
        }
        self.udp_reply_failures.store(0, Ordering::Relaxed);
        self.tcp_accept_errors.store(0, Ordering::Relaxed);
        self.usage.lock().rejections = TcpRejections::default();
    }

    pub fn snapshot(&self, fault_count: usize) -> RuntimeMetricsSnapshot {
        let (counts, rejected) = {
            let usage = self.usage.lock();
            (usage.total, usage.rejections)
        };
        let socks_udp = i64::from(counts.socks);
        let tproxy_flows = i64::from(counts.tproxy);
        let tproxy_shared = self
            .active_tproxy_shared_upstreams
            .load(Ordering::Relaxed)
            .max(0);
        let tcp_conns = counts.tcp as i32;
        let udp_drops_by_reason: BTreeMap<_, _> = DROP_REASONS
            .iter()
            .map(|&reason| (reason, self.udp_drops[reason as usize].load(Ordering::Relaxed)))
            .filter(|(_, n)| *n > 0)
            .collect();
        // Preserve the pre-1.3.6 aggregate for existing API consumers.
        let (mut rules, mut policy, mut errors, mut limits) = (0, 0, 0, 0);
        for (reason, count) in &udp_drops_by_reason {
            use UdpDropReason::*;
            match reason {
                TproxyRule | SocksRule => rules += count,
                TproxySelf | TproxyPortDenied | SocksPortDenied => policy += count,
                TproxyFlowLimit | TproxyClientLimit | SocksSessionLimit | SocksClientLimit => limits += count,
                _ => errors += count,
            }
        }
        RuntimeMetricsSnapshot {
            active_tcp_conns: tcp_conns,
            active_udp_flows: socks_udp + tproxy_flows,
            active_socks_udp_sessions: socks_udp,
            active_tproxy_udp_flows: tproxy_flows,
            active_tproxy_shared_upstreams: tproxy_shared,
            active_tproxy_dedicated_upstreams: self.active_tproxy_dedicated_upstreams.load(Ordering::Relaxed),
            resources: self.monitor.snapshot(),
            quic_blocked_packets: self.quic_blocked_packets.load(Ordering::Relaxed),
            udp_dropped_packets: rules + policy + errors + limits,
            udp_limit_rejected: limits,
            udp_rule_blocked_packets: rules,
            udp_policy_rejected_packets: policy,
            udp_error_packets: errors,
            udp_drops_by_reason,
            udp_reply_failures: self.udp_reply_failures.load(Ordering::Relaxed),
            tcp_accept_errors: self.tcp_accept_errors.load(Ordering::Relaxed),
            tcp_rejected_clients: rejected.global + rejected.client + rejected.handshake + rejected.client_handshake,
            tcp_rejections: rejected,
            pending_handshakes: counts.pending,
            fault_count,
        }
    }
}
