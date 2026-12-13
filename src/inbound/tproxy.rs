use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::watch;

use crate::config::DEFAULT_TPROXY_SNIFF_TIMEOUT;
use crate::inbound::relay::relay_tunnel_with_retry;
use crate::inbound::socks5_udp::unmap_sockaddr;
use crate::route::race::route_connect_with_meta;
use crate::sniff::http::{bytes_maybe_incomplete_http, extract_http_host};
use crate::sniff::tls::{extract_tls_client_hello_sni, tls_client_hello_need_more};
use crate::state::{local_interface_ips, AppState};
use crate::upstream::socket::PrefixStream;
use crate::url::{join_host_port, split_host_port, Url};

pub const MAX_TPROXY_SNIFF_BYTES: usize = 4096;
pub const DEFAULT_TPROXY_CLIENT_FIRST_SNIFF_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(5);

pub fn is_tproxy_self_target(dst: SocketAddr, listen_addr: &str) -> bool {
    let dst = unmap_sockaddr(dst);
    if dst.port() == 0 {
        return true;
    }
    let Some((listen_host, listen_port_str)) = split_host_port(listen_addr) else {
        return false;
    };
    let Ok(listen_port) = listen_port_str.parse::<u16>() else {
        return false;
    };
    if listen_port == 0 || listen_port != dst.port() {
        return false;
    }
    let dst_ip = dst.ip();
    if dst_ip.is_loopback() || dst_ip.is_unspecified() {
        return true;
    }
    let clean_listen = listen_host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(lip) = clean_listen.parse::<IpAddr>() {
        let lip = match lip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        if !lip.is_unspecified() {
            return lip == dst_ip;
        }
    }
    local_interface_ips().into_iter().any(|ip| ip == dst_ip)
}

pub fn should_skip_tcp_sniff_port(port: u16) -> bool {
    matches!(port, 21 | 22 | 25 | 110 | 143 | 587 | 3306)
}

pub fn is_client_first_tcp_sniff_port(port: u16) -> bool {
    matches!(port, 80 | 443)
}

pub async fn sniff_tproxy_tcp_prefix<S: AsyncRead + Unpin>(
    conn: &mut S,
    dst_port: u16,
    enable_sniff: bool,
    sniff_timeout: std::time::Duration,
    first_byte_timeout: std::time::Duration,
) -> (Option<String>, Vec<u8>, bool) {
    if !enable_sniff || should_skip_tcp_sniff_port(dst_port) {
        return (None, Vec::new(), false);
    }
    let tail_timeout = if sniff_timeout.is_zero() {
        DEFAULT_TPROXY_SNIFF_TIMEOUT
    } else {
        sniff_timeout
    };
    let initial_timeout = if is_client_first_tcp_sniff_port(dst_port) {
        let fb = if first_byte_timeout.is_zero() {
            DEFAULT_TPROXY_CLIENT_FIRST_SNIFF_TIMEOUT
        } else {
            first_byte_timeout
        };
        fb.max(tail_timeout)
    } else {
        tail_timeout
    };

    let mut buf = Vec::with_capacity(MAX_TPROXY_SNIFF_BYTES);
    let mut tmp = [0u8; MAX_TPROXY_SNIFF_BYTES];

    match tokio::time::timeout(initial_timeout, conn.read(&mut tmp)).await {
        Ok(Ok(0)) => return (None, Vec::new(), true),
        Ok(Err(_)) | Err(_) => return (None, Vec::new(), false),
        Ok(Ok(n)) => {
            buf.extend_from_slice(&tmp[..n]);
            if let Some(sni) = extract_tls_client_hello_sni(&buf) {
                return (Some(sni), buf, false);
            }
            if let Some(h) = extract_http_host(&buf) {
                return (Some(h), buf, false);
            }
            if !tls_client_hello_need_more(&buf) && !bytes_maybe_incomplete_http(&buf) {
                return (None, buf, false);
            }
        }
    }

    let deadline = tokio::time::Instant::now() + tail_timeout;
    while buf.len() < MAX_TPROXY_SNIFF_BYTES {
        let rem = MAX_TPROXY_SNIFF_BYTES - buf.len();
        let read_res = tokio::time::timeout_at(deadline, conn.read(&mut tmp[..rem])).await;
        match read_res {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(sni) = extract_tls_client_hello_sni(&buf) {
                    return (Some(sni), buf, false);
                }
                if let Some(h) = extract_http_host(&buf) {
                    return (Some(h), buf, false);
                }
                if !tls_client_hello_need_more(&buf) && !bytes_maybe_incomplete_http(&buf) {
                    break;
                }
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }
    (None, buf, false)
}

pub async fn handle_tproxy_tcp_conn<S>(
    state: Arc<AppState>,
    conn: S,
    remote_addr: Option<SocketAddr>,
    orig_dst: SocketAddr,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(permit) = state.admit_tcp(remote_addr) else { return; };
    handle_tproxy_tcp_conn_admitted(state, conn, remote_addr, orig_dst, permit).await;
}

pub(super) async fn handle_tproxy_tcp_conn_admitted<S>(
    state: Arc<AppState>,
    mut conn: S,
    remote_addr: Option<SocketAddr>,
    orig_dst: SocketAddr,
    mut permit: super::limits::Permit,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let orig_dst = unmap_sockaddr(orig_dst);
    let (sniffed_host, peeked, closed_early) = sniff_tproxy_tcp_prefix(
        &mut conn,
        orig_dst.port(),
        state.config.tproxy_sniff,
        state.config.tproxy_sniff_timeout,
        state.config.read_timeout,
    )
    .await;
    permit.ready();
    if closed_early {
        return;
    }

    let target_host = sniffed_host.unwrap_or_else(|| orig_dst.ip().to_string());
    let mut url = Url::default();
    url.parse_host_port(&join_host_port(&target_host, &orig_dst.port().to_string()));

    let site_info = state.site_stat.get_visit_cnt(&url, !state.parents.empty());
    let client_ip = remote_addr.map(|a| a.ip().to_string()).unwrap_or_default();

    let Ok((sv, _)) = route_connect_with_meta(&state, &url, &site_info, "TPROXY", &client_ip).await
    else {
        return;
    };

    let cli_stream = PrefixStream::new(conn, peeked);
    relay_tunnel_with_retry(
        &state,
        cli_stream,
        &url,
        &site_info,
        sv,
        "TPROXY",
        "TPROXY-RETRY",
        &client_ip,
        &[],
    )
    .await;
}

pub async fn serve_tproxy_listener(
    state: Arc<AppState>,
    addr: String,
    shutdown: watch::Receiver<bool>,
) {
    #[cfg(target_os = "linux")]
    crate::inbound::tproxy_linux::serve_tproxy_linux(state, addr, shutdown).await;

    #[cfg(not(target_os = "linux"))]
    crate::inbound::tproxy_other::serve_tproxy_other(state, addr, shutdown).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn test_is_tproxy_self_target() {
        assert!(is_tproxy_self_target(
            "127.0.0.1:7893".parse().unwrap(),
            "0.0.0.0:7893"
        ));
        assert!(!is_tproxy_self_target(
            "1.1.1.1:443".parse().unwrap(),
            "0.0.0.0:7893"
        ));
        assert!(is_tproxy_self_target(
            "192.168.1.10:7893".parse().unwrap(),
            "192.168.1.10:7893"
        ));
    }

    #[tokio::test]
    async fn test_sniff_tproxy_tcp_http_and_tls() {
        let (mut cli, mut srv) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            cli.write_all(b"GET / HTTP/1.1\r\nHost: Example.ORG:8080\r\n\r\n")
                .await
                .unwrap();
        });
        let (host, peeked, closed) = sniff_tproxy_tcp_prefix(
            &mut srv,
            80,
            true,
            Duration::from_millis(200),
            Duration::from_millis(200),
        )
        .await;
        assert!(!closed);
        assert_eq!(host.as_deref(), Some("example.org"));
        assert!(!peeked.is_empty());

        // Skip port 22 (SSH)
        let (mut cli2, mut srv2) = tokio::io::duplex(64);
        tokio::spawn(async move {
            cli2.write_all(b"SSH-2.0-OpenSSH\r\n").await.unwrap();
        });
        let (h2, p2, c2) = sniff_tproxy_tcp_prefix(
            &mut srv2,
            22,
            true,
            Duration::from_millis(50),
            Duration::from_millis(50),
        )
        .await;
        assert!(!c2);
        assert!(h2.is_none());
        assert!(p2.is_empty());
    }

    fn build_tls_client_hello_record(sni: &str) -> Vec<u8> {
        let mut ext = Vec::new();
        let sb = sni.as_bytes();
        let list_len = 1 + 2 + sb.len();
        let ext_len = 2 + list_len;
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&(ext_len as u16).to_be_bytes());
        ext.extend_from_slice(&(list_len as u16).to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(sb.len() as u16).to_be_bytes());
        ext.extend_from_slice(sb);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = Vec::new();
        hs.push(0x01);
        let blen = body.len();
        hs.push(((blen >> 16) & 0xff) as u8);
        hs.push(((blen >> 8) & 0xff) as u8);
        hs.push((blen & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[tokio::test]
    async fn test_sniff_tproxy_tcp_preconnect_wait_on_443_and_fast_timeout_on_other_ports() {
        // 1. Port 443 delayed preconnect (100ms > 40ms tail timeout, < 400ms first-byte wait)
        let (mut cli1, mut srv1) = tokio::io::duplex(4096);
        let ch = build_tls_client_hello_record("www.google.com");
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = cli1.write_all(&ch).await;
        });
        let (h1, p1, c1) = sniff_tproxy_tcp_prefix(
            &mut srv1,
            443,
            true,
            Duration::from_millis(40),
            Duration::from_millis(400),
        )
        .await;
        assert!(!c1);
        assert_eq!(h1.as_deref(), Some("www.google.com"));
        assert!(!p1.is_empty());

        // 2. Port 443 unused preconnect closed early -> closed_early == true
        let (cli2, mut srv2) = tokio::io::duplex(64);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            drop(cli2);
        });
        let (h2, p2, c2) = sniff_tproxy_tcp_prefix(
            &mut srv2,
            443,
            true,
            Duration::from_millis(40),
            Duration::from_millis(400),
        )
        .await;
        assert!(c2);
        assert!(h2.is_none());
        assert!(p2.is_empty());

        // 3. Non-80/443 port keeps short tail_timeout (40ms) instead of waiting 400ms
        let (_cli3, mut srv3) = tokio::io::duplex(64);
        let t0 = std::time::Instant::now();
        let (h3, p3, c3) = sniff_tproxy_tcp_prefix(
            &mut srv3,
            8443,
            true,
            Duration::from_millis(40),
            Duration::from_millis(400),
        )
        .await;
        assert!(t0.elapsed() < Duration::from_millis(200));
        assert!(!c3);
        assert!(h3.is_none());
        assert!(p3.is_empty());
    }
}
