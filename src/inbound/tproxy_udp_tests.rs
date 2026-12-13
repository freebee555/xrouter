use super::tests::MockReplyWriter;
use super::*;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

async fn fixture() -> (
    Arc<TProxyUdpManager>,
    Arc<MockReplyWriter>,
    TcpListener,
    UdpSocket,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = crate::config::Config::default();
    let json = serde_json::json!({
        "outbounds": {"default": [format!("socks5://{}", listener.local_addr().unwrap())]},
        "routing": {"alwaysProxy": true, "udpAllowedPorts": ["all"]},
        "tproxy": {"sniff": true}
    });
    crate::config::json::parse_json_config_str(&json.to_string(), &mut cfg, false).unwrap();
    cfg.stat_file.clear();
    cfg.direct_file.clear();
    cfg.proxy_file.clear();
    cfg.block_file.clear();
    cfg.fault_file.clear();
    let rw = Arc::new(MockReplyWriter {
        replies: Mutex::new(Vec::new()),
    });
    let mgr = TProxyUdpManager::new(
        AppState::build(cfg).unwrap(),
        "0.0.0.0:7893".into(),
        rw.clone(),
    );
    (mgr, rw, listener, relay)
}

async fn associate(listener: &TcpListener, relay: &UdpSocket) -> TcpStream {
    let (mut ctrl, _) = listener.accept().await.unwrap();
    assert_eq!(ctrl.read_u8().await.unwrap(), 5);
    let count = ctrl.read_u8().await.unwrap();
    ctrl.read_exact(&mut vec![0; count as usize]).await.unwrap();
    ctrl.write_all(&[5, 0]).await.unwrap();
    let mut req = [0; 10];
    ctrl.read_exact(&mut req).await.unwrap();
    assert_eq!(&req[..4], &[5, 3, 0, 1]);
    let mut response = vec![5, 0, 0, 1, 127, 0, 0, 1];
    response.extend_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
    ctrl.write_all(&response).await.unwrap();
    ctrl
}

async fn recv(relay: &UdpSocket) -> (SocketAddr, String, Vec<u8>) {
    let mut buf = [0; 4096];
    let (n, peer) = relay.recv_from(&mut buf).await.unwrap();
    let (host, _, data) = parse_socks_udp_packet(&buf[..n]).unwrap();
    (peer, host, data.to_vec())
}

#[tokio::test]
async fn concurrent_quic_and_ip_replies_are_isolated() {
    timeout(Duration::from_secs(4), async {
        let (mgr, rw, listener, relay) = fixture().await;
        let a = "192.168.1.2:50101".parse().unwrap();
        let b = "192.168.1.3:50102".parse().unwrap();
        let c = "192.168.1.4:50103".parse().unwrap();
        let target = "192.0.2.1:443".parse().unwrap();
        let other = "192.0.2.2:443".parse().unwrap();
        let initial = crate::sniff::quic::build_test_quic_initial_packet;
        let qa = initial(1, &[1; 8], "a.example.org");
        let qb = initial(1, &[2; 8], "b.example.org");
        let (_, _, _, _controls) = tokio::join!(
            mgr.handle_packet(a, target, &qa),
            mgr.handle_packet(b, target, &qb),
            mgr.handle_packet(c, other, b"raw"),
            async {
                [
                    associate(&listener, &relay).await,
                    associate(&listener, &relay).await,
                    associate(&listener, &relay).await,
                ]
            }
        );
        assert_eq!(
            mgr.state
                .health
                .snapshot(0)
                .active_tproxy_dedicated_upstreams,
            2
        );
        let mut peers = HashMap::new();
        for _ in 0..3 {
            let (peer, host, _) = recv(&relay).await;
            peers.insert(host, peer);
        }
        assert_eq!(peers.values().collect::<HashSet<_>>().len(), 3);
        for (host, data) in [
            ("a.example.org", b"a"),
            ("b.example.org", b"b"),
            ("192.0.2.2", b"c"),
        ] {
            let reply = encode_socks_udp_packet("192.0.2.2", 443, data).unwrap();
            relay.send_to(&reply, peers[host]).await.unwrap();
        }
        while rw.replies.lock().len() < 3 {
            tokio::task::yield_now().await;
        }
        for (dst, cli, data) in [(target, a, b"a"), (target, b, b"b"), (other, c, b"c")] {
            assert!(rw.replies.lock().contains(&(dst, cli, data.to_vec())));
        }
        mgr.close().await;
        assert_eq!(
            mgr.state
                .health
                .snapshot(0)
                .active_tproxy_dedicated_upstreams,
            0
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dedicated_flow_stays_pinned_after_conflict_and_control_eof() {
    timeout(Duration::from_secs(4), async {
        let (mgr, _, listener, relay) = fixture().await;
        let a = "192.168.1.2:50101".parse().unwrap();
        let b = "192.168.1.3:50102".parse().unwrap();
        let target = "192.0.2.1:443".parse().unwrap();
        let (_, primary) = tokio::join!(
            mgr.handle_packet(a, target, b"one"),
            associate(&listener, &relay)
        );
        let (shared, _, _) = recv(&relay).await;
        let (_, dedicated) = tokio::join!(
            mgr.handle_packet(b, target, b"two"),
            associate(&listener, &relay)
        );
        let (pinned, _, _) = recv(&relay).await;
        assert_ne!(shared, pinned);
        mgr.get_or_create_flow(a, target).unwrap().close().await;
        mgr.handle_packet(b, target, b"three").await;
        assert_eq!(recv(&relay).await.0, pinned);
        let flow = mgr.get_or_create_flow(b, target).unwrap();
        drop(dedicated);
        while flow.upstream.lock().await.is_some() {
            tokio::task::yield_now().await;
        }
        let (_, _new) = tokio::join!(
            mgr.handle_packet(b, target, b"four"),
            associate(&listener, &relay)
        );
        assert_eq!(recv(&relay).await.2, b"four");
        assert!(flow.upstream.lock().await.is_some());
        drop(primary);
        mgr.close().await;
        assert_eq!(
            mgr.state
                .health
                .snapshot(0)
                .active_tproxy_dedicated_upstreams,
            0
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shared_eof_reconnects_and_stale_cleanup_cannot_remove_replacement() {
    timeout(Duration::from_secs(4), async {
        let (mgr, rw, listener, relay) = fixture().await;
        let a = "192.168.1.2:50101".parse().unwrap();
        let b = "192.168.1.3:50102".parse().unwrap();
        let target = "192.0.2.1:443".parse().unwrap();
        let other = "192.0.2.2:443".parse().unwrap();
        let (_, primary) = tokio::join!(
            mgr.handle_packet(a, target, b"first"),
            associate(&listener, &relay)
        );
        let (first, _, _) = recv(&relay).await;
        mgr.handle_packet(b, other, b"second").await;
        assert_eq!(recv(&relay).await.0, first);
        let su = mgr.shared_upstreams.lock()[""].clone();
        let old = su.conn.lock().await.as_ref().unwrap().udp.clone();
        drop(primary);
        while su.conn.lock().await.is_some() {
            tokio::task::yield_now().await;
        }
        let (_, _replacement) = tokio::join!(
            mgr.handle_packet(a, target, b"again"),
            associate(&listener, &relay)
        );
        let (new, _, _) = recv(&relay).await;
        assert_ne!(first, new);
        su.reset_if_current(&old).await;
        assert!(su.conn.lock().await.is_some());
        mgr.handle_packet(b, other, b"still shared").await;
        assert_eq!(recv(&relay).await.0, new);

        mgr.get_or_create_flow(a, target).unwrap().close().await;
        for (host, port) in [
            ("192.0.2.1", 443),
            ("192.0.2.2", 444),
            ("unknown.example", 443),
        ] {
            let invalid = encode_socks_udp_packet(host, port, b"wrong").unwrap();
            relay.send_to(&invalid, new).await.unwrap();
        }
        while mgr.state.health.snapshot(0).udp_error_packets < 3 {
            tokio::task::yield_now().await;
        }
        assert!(rw.replies.lock().is_empty());
        let valid = encode_socks_udp_packet("192.0.2.2", 443, b"right").unwrap();
        relay.send_to(&valid, new).await.unwrap();
        while rw.replies.lock().is_empty() {
            tokio::task::yield_now().await;
        }
        assert_eq!(*rw.replies.lock(), vec![(other, b, b"right".to_vec())]);
        mgr.close().await;
        assert_eq!(
            mgr.state
                .health
                .snapshot(0)
                .active_tproxy_dedicated_upstreams,
            0
        );
    })
    .await
    .unwrap();
}

#[test]
fn udp_counters_separate_policy_errors_and_quic() {
    use UdpDropReason::*;
    let health = crate::observability::health::RuntimeHealth::default();
    for reason in [
        TproxyRule,
        SocksRule,
        TproxyPortDenied,
        SocksPortDenied,
        TproxySelf,
        TproxyUnmatched,
    ] {
        health.inc_udp_drop(reason);
    }
    health.inc_quic_block();
    health.inc_udp_reply_fail();
    let snap = health.snapshot(0);
    assert_eq!(snap.udp_rule_blocked_packets, 2);
    assert_eq!(snap.udp_policy_rejected_packets, 3);
    assert_eq!(snap.udp_error_packets, 1);
    assert_eq!(snap.udp_dropped_packets, 6);
    assert_eq!(snap.quic_blocked_packets, 1);
    assert_eq!(snap.udp_reply_failures, 1);
    health.reset_counters();
    let snap = health.snapshot(0);
    assert_eq!(
        snap.udp_rule_blocked_packets + snap.udp_policy_rejected_packets + snap.udp_error_packets,
        0
    );
}

#[tokio::test]
async fn quotas_preserve_live_flows_across_listeners_and_socks() {
    timeout(Duration::from_secs(4), async {
        let mut cfg = crate::config::Config::default();
        cfg.direct_file.clear();
        cfg.stat_file.clear();
        cfg.proxy_file.clear();
        cfg.block_file.clear();
        cfg.fault_file.clear();
        cfg.udp_allowed_port.allow_all = true;
        cfg.limits.max_udp_flows = 2;
        cfg.limits.max_udp_flows_per_client = 1;
        let st = AppState::build(cfg).unwrap();
        let rw = Arc::new(MockReplyWriter {
            replies: Mutex::new(Vec::new()),
        });
        let first = TProxyUdpManager::new(st.clone(), "127.0.0.1:0".into(), rw.clone());
        let second = TProxyUdpManager::new(st.clone(), "127.0.0.1:0".into(), rw.clone());
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = server.local_addr().unwrap();
        let a = "192.168.1.1:10001".parse().unwrap();
        let b: SocketAddr = "192.168.1.2:10002".parse().unwrap();
        first.handle_packet(a, target, b"first").await;
        let mut buf = [0; 32];
        let (_, source) = server.recv_from(&mut buf).await.unwrap();
        assert!(second.get_or_create_flow(a, target).is_none());
        assert!(st.admit_udp(a.ip(), true).is_none());
        let socks = st.admit_udp(b.ip(), true).unwrap();
        second.handle_packet(b, target, b"reject").await;
        assert_eq!(second.flow_count(), 0);
        first.handle_packet(a, target, b"second").await;
        let (len, source2) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"second");
        assert_eq!(source2, source);
        server.send_to(b"ok", source).await.unwrap();
        while rw.replies.lock().is_empty() {
            tokio::task::yield_now().await;
        }
        assert_eq!(rw.replies.lock()[0], (target, a, b"ok".to_vec()));
        let snap = st.health.snapshot(0);
        assert_eq!((snap.udp_limit_rejected, snap.udp_error_packets), (3, 0));
        drop(socks);
        assert!(second.get_or_create_flow(b, target).is_some());
        first.close().await;
        second.close().await;
        assert_eq!(st.health.snapshot(0).active_udp_flows, 0);
    })
    .await
    .unwrap();
}
