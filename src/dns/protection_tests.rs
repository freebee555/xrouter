use super::*;
use crate::config::{Config, DnsBlockResponse};
use crate::upstream::socket::build_dns_query;
use wire::{build_blocked_response, validate_response};

fn answer(query: &[u8]) -> Vec<u8> {
    let q = parse_dns_question(query).unwrap();
    build_blocked_response(query, &q, DnsBlockResponse::Zero, 30)
}

fn fixture(addr: SocketAddr, proto: &str) -> Arc<AppState> {
    let mut cfg = Config::default();
    let json = serde_json::json!({"dns":{"servers":{"default":[{"address":format!("{proto}://{addr}")}]}}});
    crate::config::json::parse_json_config_str(&json.to_string(), &mut cfg, false).unwrap();
    cfg.stat_file.clear();
    cfg.direct_file.clear();
    cfg.proxy_file.clear();
    cfg.block_file.clear();
    cfg.fault_file.clear();
    cfg.dns.timeout = Duration::from_secs(1);
    AppState::build(cfg).unwrap()
}

#[test]
fn reject_wrong_questions_and_broken_records() {
    let q = build_dns_query("test.example", 1);
    let good = answer(&q);
    let mut mixed = good.clone();
    mixed[13] = b'T';
    assert!(validate_response(&q, &mixed).is_ok());
    for i in [
        0,
        2,
        5,
        7,
        9,
        11,
        13,
        q.len() - 3,
        q.len() - 1,
        q.len() + 1,
        q.len() + 11,
    ] {
        let mut bad = good.clone();
        bad[i] ^= if i == 2 { 128 } else { 1 };
        assert!(validate_response(&q, &bad).is_err(), "offset {i}");
    }
    for len in 0..good.len() {
        assert!(validate_response(&q, &good[..len]).is_err());
    }
    let mut cycle = good.clone();
    cycle[q.len() + 1] = q.len() as u8;
    assert!(validate_response(&q, &cycle).is_err());
    let mut trailing = good;
    trailing.push(0);
    assert!(validate_response(&q, &trailing).is_err());
}

#[tokio::test]
async fn reject_mismatch_then_retry_truncated_udp_over_tcp() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).await.unwrap();
    let state = fixture(addr, "udp");
    let q = build_dns_query("test.example", 1);
    let query = q.clone();
    let server = tokio::spawn(async move {
        let mut buf = [0; 512];
        let (_, peer) = udp.recv_from(&mut buf).await.unwrap();
        let mut wrong = answer(&query);
        wrong[13] = b'x';
        udp.send_to(&wrong, peer).await.unwrap();
        let mut tc = query.clone();
        tc[2] |= 0x82;
        udp.send_to(&tc, peer).await.unwrap();
        let (mut conn, _) = tcp.accept().await.unwrap();
        let len = conn.read_u16().await.unwrap() as usize;
        conn.read_exact(&mut buf[..len]).await.unwrap();
        assert_eq!(&buf[..len], query);
        let resp = answer(&query);
        conn.write_u16(resp.len() as u16).await.unwrap();
        conn.write_all(&resp).await.unwrap();
    });
    assert_eq!(
        state.dns.handle_query(&state, &q, false).await.unwrap(),
        answer(&q)
    );
    server.await.unwrap();
    assert_eq!(state.dns.stats.invalid_responses.load(Ordering::Relaxed), 1);
    assert_eq!(state.dns.cache.len(), 1);
}

#[tokio::test]
async fn bad_stream_response_is_not_cached() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let state = fixture(tcp.local_addr().unwrap(), "tcp");
    let q = build_dns_query("test.example", 1);
    let server = tokio::spawn(async move {
        let (mut stream, _) = tcp.accept().await.unwrap();
        let mut buf = vec![0; stream.read_u16().await.unwrap() as usize];
        stream.read_exact(&mut buf).await.unwrap();
        let mut bad = answer(&buf);
        bad[buf.len() - 3] = 28;
        stream.write_u16(bad.len() as u16).await.unwrap();
        stream.write_all(&bad).await.unwrap();
    });
    let reply = state.dns.handle_query(&state, &q, true).await.unwrap();
    assert_eq!(reply[3] & 15, 2);
    assert!(state.dns.cache.is_empty());
    assert_eq!(state.dns.stats.invalid_responses.load(Ordering::Relaxed), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn stale_burst_is_bounded_and_invalidation_prevents_late_writes() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let state = fixture(udp.local_addr().unwrap(), "udp");
    let dns = &state.dns;
    for i in 0..17 {
        let name = format!("n{i}.example");
        let q = build_dns_query(&name, 1);
        let wire = answer(&q);
        let meta = validate_response(&q, &wire).unwrap();
        let key = DnsCacheKey {
            qname: name.clone(),
            qtype: 1,
            qclass: 1,
            route_key: decide_dns_route(&state, &name).route_cache_key,
        };
        dns.cache
            .put(key, wire, &meta, Instant::now() - Duration::from_secs(100));
        for _ in 0..3 {
            dns.handle_query(&state, &q, false).await.unwrap();
        }
    }
    assert_eq!(dns.refresh_slots.available_permits(), 0);
    assert_eq!(dns.stats.refresh_skipped.load(Ordering::Relaxed), 35);
    dns.clear_cache();
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut buf = [0; 512];
        for _ in 0..16 {
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            udp.send_to(&answer(&buf[..n]), peer).await.unwrap();
        }
        while dns.refresh_slots.available_permits() != 16 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(dns.stats.refresh_failed.load(Ordering::Relaxed), 0);
    assert!(dns.cache.is_empty());
}

#[tokio::test]
async fn edns_client_options_bypass_cache() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let state = fixture(udp.local_addr().unwrap(), "udp");
    let mut q = build_dns_query("test.example", 1);
    let server = tokio::spawn(async move {
        let mut buf = [0; 512];
        for _ in 0..2 {
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            udp.send_to(&answer(&buf[..n]), peer).await.unwrap();
        }
    });
    assert_eq!(
        state.dns.handle_query(&state, &q, false).await.unwrap(),
        answer(&q)
    );
    q[11] = 1;
    q.extend_from_slice(&[
        0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 12, 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8,
    ]);
    assert_eq!(
        state.dns.handle_query(&state, &q, false).await.unwrap(),
        answer(&q)
    );
    assert_eq!(state.dns.stats.cache_misses.load(Ordering::Relaxed), 2);
    assert_eq!(state.dns.cache.len(), 1);
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn listener_enforces_acl_before_udp_and_tcp_processing() {
    let temp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = temp.local_addr().unwrap();
    let mut cfg = fixture(addr, "udp").config.clone();
    cfg.dns.port = addr.port();
    cfg.dns.enabled = true;
    cfg.dns.allowed_clients = Some(vec![]);
    let state = AppState::build(cfg).unwrap();
    let (stop, rx) = watch::channel(false);
    drop(temp);
    let task = tokio::spawn(serve_dns_server(state.clone(), rx));
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(_tcp) = TcpStream::connect(addr).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.send_to(&build_dns_query("test.example", 1), addr)
            .await
            .unwrap();
        while state.dns.stats.access_denied.load(Ordering::Relaxed) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(state.dns.stats.total_queries.load(Ordering::Relaxed), 0);
    stop.send(true).unwrap();
    task.await.unwrap();
}

#[test]
fn zero_ttl_large_and_invalidated_answers_are_not_cached() {
    let dns = DnsService::new(&DnsConfig::default());
    let q = build_dns_query("test.example", 1);
    let wire = answer(&q);
    let mut meta = validate_response(&q, &wire).unwrap();
    let key = DnsCacheKey {
        qname: "test.example".into(),
        qtype: 1,
        qclass: 1,
        route_key: "default".into(),
    };
    let now = Instant::now();
    let generation = dns.cache.generation();
    dns.remove_domain("example");
    dns.cache
        .put_if_current(key.clone(), wire.clone(), &meta, now, generation);
    dns.cache.put(key.clone(), vec![0; 16385], &meta, now);
    meta.min_ttl = Some(0);
    dns.cache.put(key, wire, &meta, now);
    assert!(dns.cache.is_empty());
}

#[tokio::test]
async fn udp_and_tcp_share_foreground_capacity() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        let mut cfg = fixture(server.local_addr().unwrap(), "udp").config.clone();
        cfg.dns.enabled = true;
        cfg.dns.port = addr.port();
        cfg.dns.timeout = Duration::from_secs(3);
        cfg.limits.max_dns_queries = 1;
        let state = AppState::build(cfg).unwrap();
        let (stop, rx) = watch::channel(false);
        drop(probe);
        let task = tokio::spawn(serve_dns_server(state.clone(), rx));
        let mut tcp = loop {
            if let Ok(stream) = TcpStream::connect(addr).await {
                break stream;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let query = build_dns_query("limit.example", 1);
        udp.send_to(&query, addr).await.unwrap();
        let mut buf = [0; 512];
        let (n, peer) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], query);
        assert_eq!(state.dns.snapshot(&state.config.dns).active_queries, 1);
        tcp.write_u16(query.len() as u16).await.unwrap();
        tcp.write_all(&query).await.unwrap();
        assert_eq!(tcp.read(&mut buf).await.unwrap(), 0);
        assert_eq!(state.dns.stats.overloaded.load(Ordering::Relaxed), 1);
        server.send_to(&answer(&query), peer).await.unwrap();
        let (n, _) = udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], answer(&query));
        while state.dns.snapshot(&state.config.dns).active_queries > 0 {
            tokio::task::yield_now().await;
        }
        let mut retry = TcpStream::connect(addr).await.unwrap();
        retry.write_u16(query.len() as u16).await.unwrap();
        retry.write_all(&query).await.unwrap();
        assert_eq!(
            retry.read_u16().await.unwrap() as usize,
            answer(&query).len()
        );
        stop.send(true).unwrap();
        task.await.unwrap();
    })
    .await
    .unwrap();
}
