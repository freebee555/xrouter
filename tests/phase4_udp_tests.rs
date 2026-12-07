use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use xrouter::config::{Config, ListenConfig};
use xrouter::inbound::socks5::handle_socks_connection;
use xrouter::inbound::socks5_udp::{encode_socks_udp_packet, parse_socks_udp_packet};
use xrouter::inbound::tproxy::is_tproxy_self_target;
use xrouter::state::AppState;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn base_config() -> Config {
    Config {
        listens: vec![ListenConfig::Socks5 {
            addr: "127.0.0.1:0".to_string(),
        }],
        stat_file: String::new(),
        fault_file: String::new(),
        direct_file: String::new(),
        proxy_file: String::new(),
        block_file: String::new(),
        dial_timeout: Duration::from_secs(2),
        read_timeout: Duration::from_secs(2),
        ..Config::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_socks5_udp_associate_direct_echo() {
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = udp_echo.local_addr().unwrap();
    let echo_handle = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        if let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });

    let cfg = base_config();
    let state = AppState::build(cfg).unwrap();

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = ln.local_addr().unwrap();
    let state_srv = Arc::clone(&state);
    let srv_handle = tokio::spawn(async move {
        if let Ok((stream, peer)) = ln.accept().await {
            let local = stream.local_addr().ok();
            handle_socks_connection(state_srv, stream, Some(peer), local).await;
        }
    });

    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    // Greeting: SOCKS5, 1 method (NO AUTH)
    tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method_rep = [0u8; 2];
    tcp.read_exact(&mut method_rep).await.unwrap();
    assert_eq!(method_rep, [0x05, 0x00]);

    // UDP ASSOCIATE request: 0.0.0.0:0
    tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut rep_hdr = [0u8; 4];
    tcp.read_exact(&mut rep_hdr).await.unwrap();
    assert_eq!(rep_hdr[0], 0x05);
    assert_eq!(rep_hdr[1], 0x00);
    assert_eq!(rep_hdr[3], 0x01); // IPv4 bind addr
    let mut addr_port = [0u8; 6];
    tcp.read_exact(&mut addr_port).await.unwrap();
    let relay_ip = std::net::Ipv4Addr::new(addr_port[0], addr_port[1], addr_port[2], addr_port[3]);
    let relay_port = u16::from_be_bytes([addr_port[4], addr_port[5]]);
    let relay_addr = SocketAddr::new(relay_ip.into(), relay_port);

    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pkt = encode_socks_udp_packet(&echo_addr.ip().to_string(), echo_addr.port(), b"ping-udp")
        .unwrap();
    client_udp.send_to(&pkt, relay_addr).await.unwrap();

    let mut recv_buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut recv_buf))
        .await
        .expect("udp response timeout")
        .unwrap();
    let (_dst_host, dst_port, payload) = parse_socks_udp_packet(&recv_buf[..n]).unwrap();
    assert_eq!(dst_port, echo_addr.port());
    assert_eq!(payload, b"ping-udp");
    assert_eq!(state.health.snapshot(0).active_socks_udp_sessions, 1);

    drop(tcp);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(state.health.snapshot(0).active_socks_udp_sessions, 0);

    let _ = srv_handle.await;
    let _ = echo_handle.await;
}

#[test]
fn test_tproxy_self_target_protection() {
    let self_dst: SocketAddr = "127.0.0.1:17777".parse().unwrap();
    let other_dst: SocketAddr = "127.0.0.1:443".parse().unwrap();
    assert!(is_tproxy_self_target(self_dst, "127.0.0.1:17777"));
    assert!(is_tproxy_self_target(self_dst, "0.0.0.0:17777"));
    assert!(!is_tproxy_self_target(other_dst, "127.0.0.1:17777"));
}
