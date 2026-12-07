use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use xrouter::config::{Config, ListenConfig, ParentKind, ParentProxyConfig};
use xrouter::inbound::http::{handle_http_client, HttpListenerMeta};
use xrouter::inbound::mixed::handle_mixed_connection;
use xrouter::inbound::socks5::handle_socks_connection;
use xrouter::route::decision::{decide_initial_route, route_pool_key, RouteMode};
use xrouter::state::AppState;
use xrouter::url::parse_request_uri;

#[tokio::test]
async fn test_http_post_not_retried_on_server_eof_via_duplex() {
    let exec_cnt = Arc::new(AtomicUsize::new(0));
    let srv_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_ln.local_addr().unwrap();

    let exec_clone = Arc::clone(&exec_cnt);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = srv_ln.accept().await {
            let c = Arc::clone(&exec_clone);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                c.fetch_add(1, Ordering::SeqCst);
                // Immediately close without response
            });
        }
    });

    let cfg = Config {
        race_delay: Duration::ZERO,
        stat_file: String::new(),
        direct_file: String::new(),
        proxy_file: String::new(),
        block_file: String::new(),
        fault_file: String::new(),
        ..Config::default()
    };
    let state = AppState::build(cfg).unwrap();

    let (mut cli_app, cli_proxy) = tokio::io::duplex(8192);
    let meta = Arc::new(HttpListenerMeta::new("127.0.0.1:7777".into(), String::new(), true));
    let st = Arc::clone(&state);
    let h = tokio::spawn(async move {
        handle_http_client(st, cli_proxy, None, None, meta).await;
    });

    let raw_req = format!(
        "POST http://{srv_addr}/pay HTTP/1.1\r\nHost: {srv_addr}\r\nContent-Length: 10\r\n\r\namount=100"
    );
    cli_app.write_all(raw_req.as_bytes()).await.unwrap();
    cli_app.shutdown().await.unwrap();

    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), cli_app.read_to_end(&mut resp))
        .await
        .unwrap();
    let _ = h.await;

    assert_eq!(exec_cnt.load(Ordering::SeqCst), 1, "POST must execute strictly once");
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 502 "), "got: {text}");
}

#[tokio::test]
async fn test_http_get_and_pac_and_mixed_dispatch() {
    let target_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = target_ln.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
                    .await;
            });
        }
    });

    let mut cfg = Config {
        race_delay: Duration::ZERO,
        stat_file: String::new(),
        direct_file: String::new(),
        proxy_file: String::new(),
        block_file: String::new(),
        fault_file: String::new(),
        listens: vec![ListenConfig::Mixed {
            addr: "127.0.0.1:7777".into(),
            addr_in_pac: String::new(),
        }],
        ..Config::default()
    };
    cfg.tunnel_allowed_port.insert(target_addr.port().to_string());
    let state = AppState::build(cfg).unwrap();

    // 1. Mixed listener serving HTTP GET
    let mixed_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mixed_addr = mixed_ln.local_addr().unwrap();
    let st_m = Arc::clone(&state);
    tokio::spawn(async move {
        let meta = Arc::new(HttpListenerMeta::new(mixed_addr.to_string(), String::new(), true));
        while let Ok((stream, remote)) = mixed_ln.accept().await {
            let local = stream.local_addr().ok();
            let s = Arc::clone(&st_m);
            let m = Arc::clone(&meta);
            tokio::spawn(async move {
                handle_mixed_connection(s, stream, Some(remote), local, m).await;
            });
        }
    });

    let mut cli = tokio::net::TcpStream::connect(mixed_addr).await.unwrap();
    let req = format!(
        "GET http://{target_addr}/hi HTTP/1.1\r\nHost: {target_addr}\r\nConnection: close\r\n\r\n"
    );
    cli.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    cli.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("200 OK") && text.ends_with("hello"), "got: {text}");

    // 2. Mixed listener serving PAC
    let mut pac_cli = tokio::net::TcpStream::connect(mixed_addr).await.unwrap();
    pac_cli
        .write_all(b"GET /pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut pac_out = Vec::new();
    pac_cli.read_to_end(&mut pac_out).await.unwrap();
    let pac_str = String::from_utf8_lossy(&pac_out);
    assert!(pac_str.contains("application/x-ns-proxy-autoconfig"));
    assert!(pac_str.contains("FindProxyForURL"));

    // 3. Mixed listener serving SOCKS5 CONNECT
    let mut s5 = tokio::net::TcpStream::connect(mixed_addr).await.unwrap();
    s5.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut m_rep = [0u8; 2];
    s5.read_exact(&mut m_rep).await.unwrap();
    assert_eq!(m_rep, [0x05, 0x00]);

    let std::net::SocketAddr::V4(v4) = target_addr else {
        unreachable!()
    };
    let mut req_s5 = vec![0x05, 0x01, 0x00, 0x01];
    req_s5.extend_from_slice(&v4.ip().octets());
    req_s5.extend_from_slice(&v4.port().to_be_bytes());
    s5.write_all(&req_s5).await.unwrap();
    let mut c_rep = [0u8; 10];
    s5.read_exact(&mut c_rep).await.unwrap();
    assert_eq!(c_rep[1], 0x00);

    s5.write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut s5_out = Vec::new();
    s5.read_to_end(&mut s5_out).await.unwrap();
    assert!(String::from_utf8_lossy(&s5_out).ends_with("hello"));
}

#[tokio::test]
async fn test_socks5_auth_and_parent_proxy_chain() {
    let target_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = target_ln.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    // Upstream SOCKS5 server
    let mut up_cfg = Config::default();
    up_cfg.tunnel_allowed_port.insert(target_addr.port().to_string());
    up_cfg.stat_file.clear();
    up_cfg.direct_file.clear();
    up_cfg.proxy_file.clear();
    up_cfg.block_file.clear();
    up_cfg.fault_file.clear();
    let up_state = AppState::build(up_cfg).unwrap();
    let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_ln.local_addr().unwrap();
    let up_st = Arc::clone(&up_state);
    tokio::spawn(async move {
        while let Ok((stream, remote)) = up_ln.accept().await {
            let local = stream.local_addr().ok();
            let s = Arc::clone(&up_st);
            tokio::spawn(async move {
                handle_socks_connection(s, stream, Some(remote), local).await;
            });
        }
    });

    // Downstream SOCKS5 server with proxy.sites overriding private-ip for 127.0.0.1 -> upstream SOCKS5
    let chain_dir = std::env::temp_dir().join(format!("xrouter_p3_chain_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&chain_dir);
    let chain_proxy_file = chain_dir.join("proxy.sites");
    std::fs::write(&chain_proxy_file, "127.0.0.1\n").unwrap();
    let mut dn_cfg = Config {
        always_proxy: true,
        stat_file: String::new(),
        direct_file: String::new(),
        proxy_file: chain_proxy_file.to_string_lossy().into_owned(),
        block_file: String::new(),
        fault_file: String::new(),
        parents: vec![ParentProxyConfig {
            name: String::new(),
            order: 0,
            kind: ParentKind::Socks5,
            server: up_addr.to_string(),
            user: String::new(),
            passwd: String::new(),
        }],
        ..Config::default()
    };
    dn_cfg.tunnel_allowed_port.insert(target_addr.port().to_string());
    let dn_state = AppState::build(dn_cfg).unwrap();
    let dn_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dn_addr = dn_ln.local_addr().unwrap();
    let dn_st = Arc::clone(&dn_state);
    tokio::spawn(async move {
        while let Ok((stream, remote)) = dn_ln.accept().await {
            let local = stream.local_addr().ok();
            let s = Arc::clone(&dn_st);
            tokio::spawn(async move {
                handle_socks_connection(s, stream, Some(remote), local).await;
            });
        }
    });

    let mut cli = tokio::net::TcpStream::connect(dn_addr).await.unwrap();
    cli.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut m_rep = [0u8; 2];
    cli.read_exact(&mut m_rep).await.unwrap();
    assert_eq!(m_rep, [0x05, 0x00]);

    let std::net::SocketAddr::V4(v4) = target_addr else {
        unreachable!()
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    cli.write_all(&req).await.unwrap();
    let mut c_rep = [0u8; 10];
    cli.read_exact(&mut c_rep).await.unwrap();
    assert_eq!(c_rep[1], 0x00);

    cli.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    cli.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ping");
    assert!(
        up_state.traffic.snapshot().direct_tx_bytes >= 4,
        "upstream proxy must have forwarded the chained connection"
    );
    let _ = std::fs::remove_dir_all(&chain_dir);
}

#[test]
fn test_route_decision_priority_and_pool_key_isolation() {
    let dir = std::env::temp_dir().join(format!("xrouter_p3_prio_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let block_file = dir.join("block.sites");
    std::fs::write(&block_file, "ads.blocked.example\n203.0.113.0/24\n").unwrap();

    let cfg = Config {
        always_proxy: false,
        stat_file: String::new(),
        direct_file: String::new(),
        proxy_file: String::new(),
        block_file: block_file.to_string_lossy().into_owned(),
        fault_file: String::new(),
        ..Config::default()
    };
    let state = AppState::build(cfg).unwrap();

    let u = parse_request_uri("https://example.com").unwrap();
    let vc = state.site_stat.get_visit_cnt(&u, true);
    let d1 = decide_initial_route(
        Some(&u),
        Some(&vc),
        &state.site_stat,
        &state.rules,
        false,
        true,
        "tcp",
        true,
    );
    assert_eq!(d1.mode, RouteMode::Direct);
    assert_eq!(route_pool_key("example.com:443", &d1), "example.com:443|direct");

    let d2 = decide_initial_route(
        Some(&u),
        Some(&vc),
        &state.site_stat,
        &state.rules,
        true,
        true,
        "tcp",
        true,
    );
    assert_eq!(d2.mode, RouteMode::ProxyOnly);
    assert_eq!(route_pool_key("example.com:443", &d2), "example.com:443|proxy");

    // Private IPs and .local/.lan local domains bypass alwaysProxy -> Direct
    for (host, want_reason) in [
        ("http://192.168.1.1:80", "private-ip"),
        ("https://10.0.0.5:443", "private-ip"),
        ("http://[::1]:8080", "private-ip"),
        ("http://[fe80::1]:80", "private-ip"),
        ("http://printer.local:631", "local-domain"),
        ("http://router.lan:80", "local-domain"),
        ("http://localhost:3000", "local-domain"),
        ("http://nas:5000", "local-domain"),
    ] {
        let lu = parse_request_uri(host).unwrap();
        let lvc = state.site_stat.get_visit_cnt(&lu, true);
        let ld = decide_initial_route(
            Some(&lu),
            Some(&lvc),
            &state.site_stat,
            &state.rules,
            true,
            true,
            "tcp",
            true,
        );
        assert_eq!(ld.mode, RouteMode::Direct, "host={host}");
        assert_eq!(ld.reason, want_reason, "host={host}");
    }

    // Public IPv6 literal must NOT be misclassified as a dotless local domain
    let pub_v6 = parse_request_uri("https://[2606:4700:4700::1111]:443").unwrap();
    let pv6_vc = state.site_stat.peek_visit_cnt(Some(&pub_v6), true);
    let pv6_d = decide_initial_route(
        Some(&pub_v6),
        Some(&pv6_vc),
        &state.site_stat,
        &state.rules,
        true,
        true,
        "tcp",
        true,
    );
    assert_eq!(pv6_d.mode, RouteMode::ProxyOnly);

    // block.sites exact host, SLD subdomain, and CIDR block even when alwaysProxy is true or without parent proxy
    std::fs::write(&block_file, "blocked.example\nexact.only.org\n203.0.113.0/24\n").unwrap();
    state
        .site_stat
        .reload_user_lists(&state.config.direct_file, &state.config.proxy_file, &state.config.block_file)
        .unwrap();
    for tgt in [
        "https://sub.blocked.example:443",
        "https://exact.only.org:443",
        "https://203.0.113.42:443",
    ] {
        let bu = parse_request_uri(tgt).unwrap();
        let bvc = state.site_stat.get_visit_cnt(&bu, false);
        let bd = decide_initial_route(
            Some(&bu),
            Some(&bvc),
            &state.site_stat,
            &state.rules,
            true,
            false,
            "tcp",
            true,
        );
        assert_eq!(bd.mode, RouteMode::Block, "tgt={tgt}");
        assert_eq!(bd.reason, "user-block", "tgt={tgt}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}
