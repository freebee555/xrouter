use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use xrouter::cli::check::run_config_check;
use xrouter::config::parser::parse_config_file;
use xrouter::dns::serve_dns_server;
use xrouter::dns::wire::{extract_response_meta, parse_dns_question};
use xrouter::state::AppState;
use xrouter::upstream::socket::{build_dns_query, parse_dns_ips};
use xrouter::web::build_web_router;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("xrouter-phase6-{tag}-{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_a_response(req: &[u8], ip: [u8; 4], ttl: u32) -> Vec<u8> {
    let q = parse_dns_question(req).expect("valid dns query");
    let mut out = Vec::with_capacity(q.question_end + 16);
    out.extend_from_slice(&req[0..2]); // ID
    out.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, NOERROR
    out.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    out.extend_from_slice(&[0x00, 0x01]); // ANCOUNT = 1
    out.extend_from_slice(&[0x00, 0x00]); // NSCOUNT = 0
    out.extend_from_slice(&[0x00, 0x00]); // ARCOUNT = 0
    out.extend_from_slice(&req[12..q.question_end]);
    out.extend_from_slice(&[0xC0, 0x0C]); // Name ptr to question
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // TYPE A, CLASS IN
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x04]);
    out.extend_from_slice(&ip);
    out
}

async fn spawn_mock_udp_dns(
    ip: [u8; 4],
    ttl: u32,
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let h = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            hits_c.fetch_add(1, Ordering::Relaxed);
            let resp = build_a_response(&buf[..n], ip, ttl);
            let _ = sock.send_to(&resp, peer).await;
        }
    });
    (addr, hits, h)
}

async fn spawn_mock_tcp_dns(
    ip: [u8; 4],
    ttl: u32,
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let h = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = ln.accept().await else {
                break;
            };
            let hits_conn = Arc::clone(&hits_c);
            tokio::spawn(async move {
                let mut lbuf = [0u8; 2];
                while s.read_exact(&mut lbuf).await.is_ok() {
                    let qlen = u16::from_be_bytes(lbuf) as usize;
                    let mut qbuf = vec![0u8; qlen];
                    if s.read_exact(&mut qbuf).await.is_err() {
                        break;
                    }
                    hits_conn.fetch_add(1, Ordering::Relaxed);
                    let resp = build_a_response(&qbuf, ip, ttl);
                    let rlen = (resp.len() as u16).to_be_bytes();
                    if s.write_all(&rlen).await.is_err() || s.write_all(&resp).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, hits, h)
}

fn build_test_query(id: u16, host: &str) -> Vec<u8> {
    let mut pkt = build_dns_query(host, 1);
    pkt[0..2].copy_from_slice(&id.to_be_bytes());
    pkt
}

fn extract_ips(pkt: &[u8]) -> Vec<std::net::IpAddr> {
    let mut ips = Vec::new();
    parse_dns_ips(pkt, &mut ips);
    ips
}

fn free_tcp_udp_port() -> u16 {
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.local_addr().unwrap().port()
}

fn unused_closed_port() -> u16 {
    let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    ln.local_addr().unwrap().port()
}

#[tokio::test]
async fn test_dns_routing_anti_leak_cache_and_dual_protocol() {
    let dir = temp_dir("e2e");
    let direct_file = dir.join("direct");
    let block_rs_path = dir.join("block-rules.json");
    let cfg_path = dir.join("config.json");

    std::fs::write(&direct_file, "direct.example.com\n").unwrap();
    let block_rs_json = serde_json::json!({
        "version": 1,
        "rules": [
            { "domain": ["ads.example.com"] }
        ]
    });
    std::fs::write(
        &block_rs_path,
        serde_json::to_vec_pretty(&block_rs_json).unwrap(),
    )
    .unwrap();

    let (direct_dns_addr, direct_hits, h_direct) = spawn_mock_udp_dns([11, 22, 33, 44], 120).await;
    let (default_dns_addr, default_hits, h_default) =
        spawn_mock_tcp_dns([55, 66, 77, 88], 90).await;
    let closed_socks_port = unused_closed_port();
    let closed_proxy_dns_port = unused_closed_port();
    let proxy_listen_port = unused_closed_port();
    let web_cfg_port = unused_closed_port();
    let dns_listen_port = free_tcp_udp_port();

    let cfg_json = serde_json::json!({
        "inbounds": [
            { "type": "http", "listen": format!("127.0.0.1:{proxy_listen_port}") }
        ],
        "outbounds": {
            "default": [format!("socks5://127.0.0.1:{closed_socks_port}")]
        },
        "routing": {
            "alwaysProxy": true,
            "ruleSets": [
                {
                    "name": "test-block",
                    "action": "block",
                    "path": block_rs_path.to_string_lossy(),
                    "format": "json"
                }
            ]
        },
        "web": {
            "listen": format!("127.0.0.1:{web_cfg_port}"),
            "auth": "admin:pass123"
        },
        "storage": {
            "directFile": direct_file.to_string_lossy(),
            "statFile": ""
        },
        "dns": {
            "enabled": true,
            "listen": "127.0.0.1",
            "port": dns_listen_port,
            "protocols": ["udp", "tcp"],
            "timeout": "1s",
            "blockResponse": "zero",
            "servers": {
                "direct": [
                    { "address": format!("udp://{direct_dns_addr}"), "detour": "direct" }
                ],
                "proxy": [
                    { "address": format!("tcp://127.0.0.1:{closed_proxy_dns_port}"), "detour": "proxy" }
                ],
                "default": [
                    { "address": format!("tcp://{default_dns_addr}"), "detour": "direct" }
                ]
            },
            "cache": {
                "enabled": true,
                "capacity": 128,
                "minTtl": "10s",
                "maxTtl": "600s",
                "negativeTtl": "30s",
                "serveStale": false
            }
        }
    });
    std::fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_json).unwrap()).unwrap();

    // 1. Validate config check accepts our config without errors
    let cfg_path_str = cfg_path.to_string_lossy().into_owned();
    let report = run_config_check(&cfg_path_str);
    assert!(report.ok, "expected config check ok, errors: {:?}", report.errors);

    // 2. Build AppState and start dual-protocol DNS + Web server
    let cfg = parse_config_file(&cfg_path_str, None).unwrap().config;
    let state = AppState::build(cfg).unwrap();

    let (sd_tx, sd_rx) = watch::channel(false);
    let dns_state = Arc::clone(&state);
    let h_dns = tokio::spawn(async move {
        serve_dns_server(dns_state, sd_rx).await;
    });

    let web_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_addr = web_ln.local_addr().unwrap();
    let web_state = Arc::clone(&state);
    let h_web = tokio::spawn(async move {
        let app = build_web_router(web_state).into_make_service_with_connect_info::<SocketAddr>();
        let _ = axum::serve(web_ln, app).await;
    });

    tokio::time::sleep(Duration::from_millis(80)).await;
    let dns_target: SocketAddr = format!("127.0.0.1:{dns_listen_port}").parse().unwrap();

    // 3. Query direct domain over UDP twice with different IDs -> first hits mock upstream, second hits cache
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let q1 = build_test_query(0x1111, "direct.example.com");
    client_udp.send_to(&q1, dns_target).await.unwrap();
    let mut rbuf = [0u8; 2048];
    let (rn, _) = tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let r1 = &rbuf[..rn];
    assert_eq!(&r1[0..2], &[0x11, 0x11]);
    let ips1 = extract_ips(r1);
    assert_eq!(ips1, vec![std::net::IpAddr::V4([11, 22, 33, 44].into())]);
    assert_eq!(direct_hits.load(Ordering::Relaxed), 1);

    let q2 = build_test_query(0x2222, "direct.example.com");
    client_udp.send_to(&q2, dns_target).await.unwrap();
    let (rn2, _) = tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let r2 = &rbuf[..rn2];
    assert_eq!(&r2[0..2], &[0x22, 0x22]);
    let ips2 = extract_ips(r2);
    assert_eq!(ips2, vec![std::net::IpAddr::V4([11, 22, 33, 44].into())]);
    // Upstream must still be hit only once because cache satisfied q2
    assert_eq!(direct_hits.load(Ordering::Relaxed), 1);

    // 4. Query blocked domain over TCP -> local zero-IP answer (0.0.0.0), zero upstream hits
    let mut tcp_cli = tokio::net::TcpStream::connect(dns_target).await.unwrap();
    let qb = build_test_query(0x3333, "ads.example.com");
    tcp_cli
        .write_all(&(qb.len() as u16).to_be_bytes())
        .await
        .unwrap();
    tcp_cli.write_all(&qb).await.unwrap();
    let mut len_hdr = [0u8; 2];
    tcp_cli.read_exact(&mut len_hdr).await.unwrap();
    let rlen = u16::from_be_bytes(len_hdr) as usize;
    let mut tcp_resp = vec![0u8; rlen];
    tcp_cli.read_exact(&mut tcp_resp).await.unwrap();
    assert_eq!(&tcp_resp[0..2], &[0x33, 0x33]);
    assert_eq!(
        extract_ips(&tcp_resp),
        vec![std::net::IpAddr::V4([0, 0, 0, 0].into())]
    );
    assert_eq!(direct_hits.load(Ordering::Relaxed), 1);
    assert_eq!(default_hits.load(Ordering::Relaxed), 0);

    // 5. Strict anti-leak test:
    //    `proxy.example.com` falls under `alwaysProxy: true`, so it goes to `servers.proxy`.
    //    `servers.proxy` points to a dead SOCKS5 parent + closed port.
    //    Even though `servers.default` uses direct and is healthy, and `servers.direct` is healthy,
    //    the DNS server MUST NEVER leak `proxy.example.com` to `servers.direct` (and since `servers.proxy`
    //    failed and `servers.default` is present, wait: if `servers.proxy` fails, does `select_servers_for_plan`
    //    ONLY return `servers.proxy` when non-empty?). Let's verify `direct_hits` == 1 and `default_hits` == 0!
    let qp = build_test_query(0x4444, "proxy.example.com");
    client_udp.send_to(&qp, dns_target).await.unwrap();
    let (rnp, _) = tokio::time::timeout(Duration::from_secs(3), client_udp.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let meta = extract_response_meta(&rbuf[..rnp]).unwrap();
    assert_eq!(meta.id, 0x4444);
    assert_eq!(meta.rcode, 2, "proxy upstream failure must yield SERVFAIL");
    assert_eq!(
        direct_hits.load(Ordering::Relaxed),
        1,
        "must never leak proxy domain to direct upstream"
    );
    assert_eq!(
        default_hits.load(Ordering::Relaxed),
        0,
        "must not touch default upstream when proxy group is configured"
    );

    // 6. Verify Web API /api/status, /api/diagnose, and /api/dns/clear-cache
    let http = reqwest::Client::new();
    let auth_hdr = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("admin:pass123")
    );
    let st_resp = http
        .get(format!("http://{web_addr}/api/status"))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap();
    assert_eq!(st_resp.status().as_u16(), 200);
    let st_bytes = st_resp.bytes().await.unwrap();
    let st_json: serde_json::Value = serde_json::from_slice(&st_bytes).unwrap();
    assert_eq!(st_json["dns"]["enabled"], true);
    assert!(st_json["dns"]["totalQueries"].as_i64().unwrap() >= 4);
    assert_eq!(st_json["dns"]["cacheEntries"], 1);
    assert_eq!(st_json["dns"]["cacheHits"], 1);
    assert_eq!(st_json["dns"]["blockedQueries"], 1);
    assert_eq!(st_json["dns"]["failedQueries"], 1);

    let diag_resp = http
        .get(format!(
            "http://{web_addr}/api/diagnose?target=direct.example.com"
        ))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap();
    assert_eq!(diag_resp.status().as_u16(), 200);
    let diag_bytes = diag_resp.bytes().await.unwrap();
    let diag_json: serde_json::Value = serde_json::from_slice(&diag_bytes).unwrap();
    assert_eq!(diag_json["dnsGroup"], "direct");

    let clr_resp = http
        .post(format!("http://{web_addr}/api/dns/clear-cache"))
        .header("Authorization", &auth_hdr)
        .header("X-XROUTER-CSRF", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(clr_resp.status().as_u16(), 200);

    let st_after_bytes = http
        .get(format!("http://{web_addr}/api/status"))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let st_after: serde_json::Value = serde_json::from_slice(&st_after_bytes).unwrap();
    assert_eq!(st_after["dns"]["cacheEntries"], 0);

    let _ = sd_tx.send(true);
    h_dns.abort();
    h_web.abort();
    h_direct.abort();
    h_default.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
