//! All proxy listeners share the same admission state. No lock is held over I/O.
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use crate::observability::health::{RuntimeHealth, UdpDropReason};
use crate::state::AppState;

#[derive(Default, Debug, Clone, Copy)]
pub(crate) struct Counts {
    pub tcp: u32,
    pub pending: u32,
    pub socks: u32,
    pub tproxy: u32,
}

impl Counts {
    fn udp(&self) -> u32 {
        self.socks + self.tproxy
    }
}

#[derive(Default, Debug)]
pub(crate) struct Usage {
    pub total: Counts,
    pub rejections: crate::observability::health::TcpRejections,
    clients: HashMap<IpAddr, Counts>,
}

#[derive(Clone, Copy)]
enum Kind {
    Handshake,
    Tcp,
    Socks,
    Tproxy,
}

pub(crate) struct Permit {
    health: Arc<RuntimeHealth>,
    ip: IpAddr,
    kind: Kind,
}

impl AppState {
    pub(crate) fn admit_tcp(&self, remote: Option<SocketAddr>) -> Option<Permit> {
        let ip = remote.map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |a| a.ip().to_canonical());
        let cfg = &self.config.limits;
        let mut usage = self.health.usage.lock();
        let client = usage.clients.get(&ip).copied().unwrap_or_default();
        let reason = if usage.total.tcp >= cfg.max_tcp_connections.into() {
            Some(&mut usage.rejections.global)
        } else if client.tcp >= cfg.max_tcp_connections_per_client.into() {
            Some(&mut usage.rejections.client)
        } else if usage.total.pending >= cfg.max_pending_handshakes.into() {
            Some(&mut usage.rejections.handshake)
        } else if client.pending >= cfg.max_pending_handshakes_per_client.into() {
            Some(&mut usage.rejections.client_handshake)
        } else {
            None
        };
        if let Some(counter) = reason {
            *counter += 1;
            return None;
        }
        usage.total.tcp += 1;
        usage.total.pending += 1;
        let counts = usage.clients.entry(ip).or_default();
        counts.tcp += 1;
        counts.pending += 1;
        Some(Permit {
            health: self.health.clone(),
            ip,
            kind: Kind::Handshake,
        })
    }

    pub(crate) fn admit_udp(&self, ip: IpAddr, socks: bool) -> Option<Permit> {
        let ip = ip.to_canonical();
        let cfg = &self.config.limits;
        let mut usage = self.health.usage.lock();
        let client = usage.clients.get(&ip).copied().unwrap_or_default();
        if usage.total.udp() >= cfg.max_udp_flows.into() {
            self.health.inc_udp_drop(if socks {
                UdpDropReason::SocksSessionLimit
            } else {
                UdpDropReason::TproxyFlowLimit
            });
            return None;
        }
        if client.udp() >= cfg.max_udp_flows_per_client.into() {
            self.health.inc_udp_drop(if socks {
                UdpDropReason::SocksClientLimit
            } else {
                UdpDropReason::TproxyClientLimit
            });
            return None;
        }
        let kind = if socks {
            usage.total.socks += 1;
            usage.clients.entry(ip).or_default().socks += 1;
            Kind::Socks
        } else {
            usage.total.tproxy += 1;
            usage.clients.entry(ip).or_default().tproxy += 1;
            Kind::Tproxy
        };
        Some(Permit {
            health: self.health.clone(),
            ip,
            kind,
        })
    }
}

impl Permit {
    pub(crate) fn ready(&mut self) {
        if matches!(self.kind, Kind::Handshake) {
            let mut usage = self.health.usage.lock();
            usage.total.pending -= 1;
            usage.clients.get_mut(&self.ip).unwrap().pending -= 1;
            self.kind = Kind::Tcp;
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut usage = self.health.usage.lock();
        let release = |counts: &mut Counts| match self.kind {
            Kind::Handshake => {
                counts.pending -= 1;
                counts.tcp -= 1;
            }
            Kind::Tcp => counts.tcp -= 1,
            Kind::Socks => counts.socks -= 1,
            Kind::Tproxy => counts.tproxy -= 1,
        };
        release(&mut usage.total);
        let client = usage.clients.get_mut(&self.ip).unwrap();
        release(client);
        if client.tcp == 0 && client.udp() == 0 {
            usage.clients.remove(&self.ip);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        json::{config_to_json_string, parse_json_config_str},
        Config, Limits,
    };
    use crate::inbound::{http::HttpListenerMeta, mixed::handle_mixed_connection};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn state(limits: Limits) -> Arc<AppState> {
        AppState::build(Config {
            limits,
            stat_file: String::new(),
            fault_file: String::new(),
            direct_file: String::new(),
            proxy_file: String::new(),
            block_file: String::new(),
            ..Config::default()
        })
        .unwrap()
    }

    #[test]
    fn limits_json_defaults_validation_and_roundtrip() {
        let mut cfg = Config::default();
        parse_json_config_str(
            r#"{"limits":{"maxTcpConnections":7,"maxDnsQueries":2}}"#,
            &mut cfg,
            false,
        )
        .unwrap();
        assert_eq!(cfg.limits.max_tcp_connections, 7);
        assert_eq!(cfg.limits.max_dns_queries, 2);
        assert_eq!(cfg.limits.max_udp_flows, 512);
        let mut copy = Config::default();
        parse_json_config_str(&config_to_json_string(&cfg).unwrap(), &mut copy, false).unwrap();
        assert_eq!(copy.limits, cfg.limits);
        for bad in [
            r#"{"maxUdpFlows":0}"#,
            r#"{"maxPendingHandshakes":65536}"#,
            r#"{"maxTcpConnection":4}"#,
        ] {
            assert!(
                parse_json_config_str(&format!(r#"{{"limits":{bad}}}"#), &mut cfg, false).is_err()
            );
        }
    }

    #[test]
    fn quotas_release_without_resetting_live_counts() {
        let st = state(Limits {
            max_tcp_connections: 3,
            max_tcp_connections_per_client: 2,
            max_pending_handshakes: 2,
            max_pending_handshakes_per_client: 1,
            ..Limits::default()
        });
        let a = Some("192.0.2.1:9010".parse().unwrap());
        let mapped = Some("[::ffff:192.0.2.1]:1000".parse().unwrap());
        let b = Some("[2001:db8::2]:9011".parse().unwrap());
        let c = Some("192.0.2.3:9012".parse().unwrap());
        let mut first = st.admit_tcp(a).unwrap();
        assert!(st.admit_tcp(mapped).is_none());
        let second = st.admit_tcp(b).unwrap();
        assert!(st.admit_tcp(c).is_none());
        first.ready();
        first.ready();
        let third = st.admit_tcp(mapped).unwrap();
        assert!(st.admit_tcp(c).is_none());
        drop(second);
        assert!(st.admit_tcp(a).is_none());
        let snap = st.health.snapshot(0);
        let r = snap.tcp_rejections;
        assert_eq!(
            (r.global, r.client, r.handshake, r.client_handshake),
            (1, 1, 1, 1)
        );
        st.health.reset_counters();
        let snap = st.health.snapshot(0);
        assert_eq!(
            (
                snap.active_tcp_conns,
                snap.pending_handshakes,
                snap.tcp_rejected_clients
            ),
            (2, 1, 0)
        );
        drop((first, third));
        assert!(st.health.usage.lock().clients.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_admission_never_exceeds_capacity() {
        let st = state(Limits {
            max_tcp_connections: 8,
            max_udp_flows: 5,
            ..Limits::default()
        });
        let mut tasks = tokio::task::JoinSet::new();
        for i in 1..=100 {
            let st = st.clone();
            tasks.spawn(async move {
                let addr = SocketAddr::from(([192, 0, 2, i], 5555));
                (
                    st.admit_tcp(Some(addr)),
                    st.admit_udp(addr.ip(), i % 2 == 0),
                )
            });
        }
        let mut held = Vec::new();
        while let Some(r) = tasks.join_next().await {
            held.push(r.unwrap());
        }
        let snap = st.health.snapshot(0);
        assert_eq!((snap.active_tcp_conns, snap.active_udp_flows), (8, 5));
        assert_eq!(
            (
                snap.tcp_rejected_clients,
                snap.udp_limit_rejected,
                snap.udp_error_packets
            ),
            (92, 95, 0)
        );
        drop(held);
        assert!(st.health.usage.lock().clients.is_empty());
    }

    #[tokio::test]
    async fn mixed_handshake_and_socks_control_share_one_tcp_slot() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let st = state(Limits {
                max_tcp_connections: 1,
                max_pending_handshakes: 1,
                ..Limits::default()
            });
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let local = ln.local_addr().unwrap();
            let meta = Arc::new(HttpListenerMeta::new(
                local.to_string(),
                String::new(),
                true,
            ));
            let mut client = TcpStream::connect(local).await.unwrap();
            let (stream, peer) = ln.accept().await.unwrap();
            let task = tokio::spawn(handle_mixed_connection(
                st.clone(),
                stream,
                Some(peer),
                Some(local),
                meta,
            ));
            while st.health.snapshot(0).pending_handshakes != 1 {
                tokio::task::yield_now().await;
            }
            assert!(st.admit_tcp(Some(peer)).is_none());
            client
                .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut reply = [0; 12];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply[..4], &[5, 0, 5, 0]);
            let s = st.health.snapshot(0);
            assert_eq!(
                (
                    s.pending_handshakes,
                    s.active_tcp_conns,
                    s.active_socks_udp_sessions
                ),
                (0, 1, 1)
            );
            drop(client);
            task.await.unwrap();
            assert!(st.health.usage.lock().clients.is_empty());
            let (client, stream) = tokio::io::duplex(128);
            let hanging = tokio::spawn(crate::inbound::socks5::handle_socks_connection(
                st.clone(),
                stream,
                Some(peer),
                Some(local),
            ));
            while st.health.active_cli() == 0 {
                tokio::task::yield_now().await;
            }
            hanging.abort();
            let _ = hanging.await;
            drop(client);
            assert!(st.health.usage.lock().clients.is_empty());
        })
        .await
        .unwrap();
    }
}
