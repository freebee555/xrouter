use super::*;
use crate::config::{Config, DnsStrategy};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn server_config(proto: DnsProto, port: u16) -> DnsServerConfig {
    DnsServerConfig {
        proto,
        raw_address: String::new(),
        host: "127.0.0.1".into(),
        port,
        path: "/dns-query".into(),
        server_name: "localhost".into(),
        detour: "direct".into(),
        strategy: DnsStrategy::Default,
    }
}

fn state() -> Arc<AppState> {
    let mut cfg = Config::default();
    cfg.stat_file.clear();
    cfg.direct_file.clear();
    cfg.proxy_file.clear();
    cfg.block_file.clear();
    cfg.fault_file.clear();
    AppState::build(cfg).unwrap()
}

// Public test-only certificate and key, trusted only by this test connector.
#[allow(deprecated)]
fn tls_pair() -> (TlsConnector, TlsAcceptor) {
    let cert =
        CertificateDer::from(include_bytes!("../../tests/fixtures/dns-tls/cert.der").to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        include_bytes!("../../tests/fixtures/dns-tls/key.der").to_vec(),
    ));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let client = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    (
        TlsConnector::from(Arc::new(client)),
        TlsAcceptor::from(Arc::new(server)),
    )
}

async fn read_http_query<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await?);
    }
    let text = String::from_utf8(head).unwrap();
    assert!(text.contains("Connection: keep-alive"));
    let len: usize = text
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .unwrap()
        .parse()
        .unwrap();
    let mut q = vec![0; len];
    s.read_exact(&mut q).await?;
    Ok(q)
}

async fn mock_tls_dns(
    proto: DnsProto,
    close_each: bool,
) -> (
    DnsServerConfig,
    TlsConnector,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let (tls, acceptor) = tls_pair();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg = server_config(proto, listener.local_addr().unwrap().port());
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    let task = tokio::spawn(async move {
        let mut sessions = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (stream, _) = accepted.unwrap();
                    counter.fetch_add(1, Ordering::SeqCst);
                    let acceptor = acceptor.clone();
                    sessions.spawn(async move {
                        let mut stream = acceptor.accept(stream).await.unwrap();
                        loop {
                            let query = if proto == DnsProto::Https {
                                read_http_query(&mut stream).await
                            } else {
                                match stream.read_u16().await {
                                    Ok(n) => { let mut q = vec![0; n as usize];
                                        stream.read_exact(&mut q).await.map(|_| q) }
                                    Err(e) => Err(e),
                                }
                            };
                            let Ok(mut response) = query else { break; };
                            response[2] |= 0x80;
                            if proto == DnsProto::Https {
                                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", response.len()).as_bytes()).await.unwrap();
                            } else { stream.write_u16(response.len() as u16).await.unwrap(); }
                            stream.write_all(&response).await.unwrap();
                            stream.flush().await.unwrap();
                            if close_each { stream.shutdown().await.unwrap(); break; }
                        }
                    });
                }
                Some(result) = sessions.join_next(), if !sessions.is_empty() => { result.unwrap(); }
            }
        }
    });
    (cfg, tls, count, task)
}

#[tokio::test]
async fn encrypted_dns_reuses_connections_and_recovers_from_idle_close() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for proto in [DnsProto::Https, DnsProto::Tls] {
            for close_each in [false, true] {
                let (server, tls, count, task) = mock_tls_dns(proto, close_each).await;
                let state = state();
                for id in 1u16..=3 {
                    let mut query = build_dns_query("example.com", 1);
                    query[..2].copy_from_slice(&id.to_be_bytes());
                    let response = query_single_server(
                        &state,
                        &tls,
                        &server,
                        &EffectiveDetour::Direct,
                        &query,
                        Duration::from_secs(1),
                    )
                    .await
                    .unwrap();
                    assert_eq!(&response[..2], &id.to_be_bytes());
                }
                assert_eq!(count.load(Ordering::SeqCst), if close_each { 3 } else { 1 });
                let stats = state.dns.snapshot(&state.config.dns);
                assert_eq!(stats.fresh_stream_responses, if close_each { 3 } else { 1 });
                assert_eq!(stats.reused_stream_responses, if close_each { 0 } else { 2 });
                assert_eq!(stats.idle_connections, 1);
                state.dns.clear_cache();
                assert_eq!(state.dns.connections.idle_count(), 0);
                query_single_server(
                    &state,
                    &tls,
                    &server,
                    &EffectiveDetour::Direct,
                    &build_dns_query("other.example", 1),
                    Duration::from_secs(1),
                )
                .await
                .unwrap();
                assert_eq!(count.load(Ordering::SeqCst), if close_each { 4 } else { 2 });
                task.abort();
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn concurrent_dns_queries_do_not_share_an_inflight_stream() {
    for proto in [DnsProto::Https, DnsProto::Tls] {
        let (server, tls, _, task) = mock_tls_dns(proto, false).await;
        let state = state();
        let mut jobs = tokio::task::JoinSet::new();
        for id in 1u16..=16 {
            let (state, server, tls) = (state.clone(), server.clone(), tls.clone());
            jobs.spawn(async move {
                let mut query = build_dns_query(&format!("q{id}.example"), 1);
                query[..2].copy_from_slice(&id.to_be_bytes());
                let response = query_single_server(
                    &state,
                    &tls,
                    &server,
                    &EffectiveDetour::Direct,
                    &query,
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
                query[2] |= 0x80;
                assert_eq!(response, query);
            });
        }
        while let Some(result) = jobs.join_next().await {
            result.unwrap();
        }
        task.abort();
    }
}

#[tokio::test]
async fn doh_response_framing_controls_reuse() {
    for (response, reusable) in [
        ("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", true),
        ("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc", false),
        ("HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nabc", false),
        ("HTTP/1.1 200 OK\r\n\r\nabc", false),
        ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Trailer: value\r\n\r\n", true),
    ] {
        let (mut client, mut peer) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            read_http_query(&mut peer).await.unwrap();
            // Fragment trailers as well as the body.
            for byte in response.as_bytes() { peer.write_all(&[*byte]).await.unwrap(); tokio::task::yield_now().await; }
        });
        let (body, can_reuse) = exchange_doh_http(&mut client, &server_config(DnsProto::Https, 443),
            b"query", Duration::from_secs(1)).await.unwrap();
        assert_eq!(body, b"abc"); assert_eq!(can_reuse, reusable);
        task.await.unwrap();
    }
    assert!(try_decode_chunked(b"3\r\nabcXX0\r\n\r\n").is_err());
    assert!(try_decode_chunked(b"0\r\nX-Trailer: incomplete")
        .unwrap()
        .is_none());
    assert!(try_decode_chunked(b"ffffffffffffffff\r\n").is_err());
}

#[test]
fn pool_keys_isolate_routes_and_tls_identity() {
    let server = server_config(DnsProto::Https, 443);
    let direct = connection_key(&server, &EffectiveDetour::Direct);
    let proxy = connection_key(&server, &EffectiveDetour::DefaultProxy);
    let named = connection_key(&server, &EffectiveDetour::NamedProxy("proxy2".into()));
    assert_ne!(direct, proxy);
    assert_ne!(proxy, named);
    let mut other = server.clone();
    other.server_name = "other.example".into();
    assert_ne!(direct, connection_key(&other, &EffectiveDetour::Direct));
}

#[tokio::test]
async fn doh_named_socks_proxy_reuses_tunnel_and_stays_separate_from_direct() {
    use crate::config::{ParentKind, ParentProxyConfig};
    let (server, tls, tls_count, tls_task) = mock_tls_dns(DnsProto::Https, false).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let socks_count = Arc::new(AtomicUsize::new(0));
    let count = socks_count.clone();
    let target_port = server.port;
    let socks_task = tokio::spawn(async move {
        let mut sessions = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut stream, _) = accepted.unwrap();
                    count.fetch_add(1, Ordering::SeqCst);
                    sessions.spawn(async move {
                        let mut greeting = [0; 3];
                        stream.read_exact(&mut greeting).await.unwrap();
                        assert_eq!(greeting, [5, 1, 0]);
                        stream.write_all(&[5, 0]).await.unwrap();
                        let mut request = [0; 10];
                        stream.read_exact(&mut request).await.unwrap();
                        assert_eq!(&request[..8], &[5, 1, 0, 1, 127, 0, 0, 1]);
                        assert_eq!(u16::from_be_bytes([request[8], request[9]]), target_port);
                        let mut remote = tokio::net::TcpStream::connect(("127.0.0.1", target_port)).await.unwrap();
                        stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut remote).await;
                    });
                }
                Some(result) = sessions.join_next(), if !sessions.is_empty() => { result.unwrap(); }
            }
        }
    });
    let mut cfg = state().config.clone();
    cfg.named_parents.push(ParentProxyConfig {
        name: "proxy2".into(),
        order: 2,
        kind: ParentKind::Socks5,
        server: addr.to_string(),
        user: String::new(),
        passwd: String::new(),
    });
    let state = AppState::build(cfg).unwrap();
    let query = build_dns_query("example.com", 1);
    for _ in 0..3 {
        query_single_server(
            &state,
            &tls,
            &server,
            &EffectiveDetour::NamedProxy("proxy2".into()),
            &query,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
    }
    assert_eq!(socks_count.load(Ordering::SeqCst), 1);
    assert_eq!(tls_count.load(Ordering::SeqCst), 1);
    query_single_server(
        &state,
        &tls,
        &server,
        &EffectiveDetour::Direct,
        &query,
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(socks_count.load(Ordering::SeqCst), 1);
    assert_eq!(tls_count.load(Ordering::SeqCst), 2);
    socks_task.abort();
    tls_task.abort();
}

#[tokio::test]
async fn incomplete_idle_response_is_discarded_before_retry() {
    let (server, tls, count, task) = mock_tls_dns(DnsProto::Https, false).await;
    let state = state();
    let key = connection_key(&server, &EffectiveDetour::Direct);
    let (generation, _) = state.dns.connections.take(&key);
    let (client, mut peer) = tokio::io::duplex(4096);
    state.dns.connections.put(key, generation, Box::new(client));
    let partial = tokio::spawn(async move {
        read_http_query(&mut peer).await.unwrap();
        peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
            .await
            .unwrap();
        std::future::pending::<()>().await;
    });
    let query = build_dns_query("example.com", 1);
    let response = query_single_server(
        &state,
        &tls,
        &server,
        &EffectiveDetour::Direct,
        &query,
        Duration::from_millis(200),
    )
    .await
    .unwrap();
    assert_eq!(response.len(), query.len());
    assert_eq!(count.load(Ordering::SeqCst), 1);
    partial.abort();
    task.abort();
}

#[tokio::test]
async fn lan_names_avoid_public_dns_and_preserve_local_resolvers() {
    use crate::dns::wire::build_nodata_response;
    let mut cfg = state().config.clone();
    let mut external = server_config(DnsProto::Udp, 53);
    external.host = "192.0.2.1".into();
    cfg.dns.timeout = Duration::from_millis(500);
    cfg.dns.servers.direct = vec![external];
    let public_only = AppState::build(cfg.clone()).unwrap();
    for (name, qtype) in [
        ("lb._dns-sd._udp.LAN", 12),
        ("db._dns-sd._udp.lan", 12),
        ("clientservices.googleapis.com.lan", 1),
        ("baidu.com.lan", 28),
        ("printer.lan", 1),
    ] {
        let query = build_dns_query(name, qtype);
        for tcp in [false, true] {
            let answer = public_only.dns.handle_query(&public_only, &query, tcp).await.unwrap();
            let q = crate::dns::wire::parse_dns_question(&query).unwrap();
            assert_eq!(answer, build_nodata_response(&query, &q));
        }
    }
    assert!(public_only.faults.list("").is_empty());
    assert_eq!(public_only.dns.stats.failed_queries.load(Ordering::Relaxed), 0);
    assert_eq!(public_only.dns.stats.rejected_queries.load(Ordering::Relaxed), 0);
    // Direct routes also use the default server list when the direct list is empty.
    cfg.dns.servers.default = std::mem::take(&mut cfg.dns.servers.direct);
    let fallback = AppState::build(cfg.clone()).unwrap();
    let query = build_dns_query("clientservices.googleapis.com.lan", 1);
    let q = crate::dns::wire::parse_dns_question(&query).unwrap();
    let answer = fallback.dns.handle_query(&fallback, &query, false).await.unwrap();
    assert_eq!(answer, build_nodata_response(&query, &q));
    assert!(fallback.faults.list("").is_empty());

    let local = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    cfg.dns.servers.default.push(server_config(DnsProto::Udp, local.local_addr().unwrap().port()));
    let mixed = AppState::build(cfg).unwrap();
    let request = build_dns_query("lb._dns-sd._udp.lan", 12);
    let expected = request.clone();
    let mock = tokio::spawn(async move {
        let mut buf = [0; 512];
        let (n, peer) = local.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &expected);
        let q = crate::dns::wire::parse_dns_question(&expected).unwrap();
        let reply = crate::dns::wire::build_error_response(&expected, &q, 3);
        local.send_to(&reply, peer).await.unwrap();
    });
    let answer = mixed.dns.handle_query(&mixed, &request, false).await.unwrap();
    assert_eq!(answer[3] & 15, 3);
    assert!(mixed.faults.list("").is_empty());
    mock.await.unwrap();
}

#[test]
fn socks_dns_checks_destination_without_resolving_names_locally() {
    let mut server = server_config(DnsProto::Udp, 53);
    assert!(matches_resolver(&server, "::ffff:127.0.0.1", 53));
    assert!(!matches_resolver(&server, "127.0.0.2", 53));
    assert!(!matches_resolver(&server, "127.0.0.1", 54));
    assert!(!matches_resolver(&server, "resolver.example", 53));
    server.host = "resolver.example".into();
    assert!(matches_resolver(&server, "RESOLVER.example.", 53));
    assert!(matches_resolver(&server, "192.0.2.1", 53));
    assert!(!matches_resolver(&server, "different.example", 53));
}
