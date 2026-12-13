use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::error::CowError;
use crate::inbound::http::CLIENT_CONN_TIMEOUT;
use crate::inbound::relay::relay_tunnel_with_retry;
use crate::inbound::socks5_udp::start_udp_association;
use crate::route::race::route_connect_with_meta;
use crate::state::AppState;
use crate::url::{join_host_port, Url};

pub async fn serve_socks5_listener(
    state: Arc<AppState>,
    addr: String,
    mut shutdown: watch::Receiver<bool>,
) {
    let ln = match TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("listen socks5 failed: {e}");
            return;
        }
    };
    tracing::info!("xRouter {} listen socks5 {}", crate::VERSION, addr);

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = ln.accept() => {
                match res {
                    Ok((stream, remote)) => {
                        let local = stream.local_addr().ok();
                        let Some(permit) = state.admit_tcp(Some(remote)) else { continue; };
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            handle_socks_connection_admitted(st, stream, Some(remote), local, permit).await;
                        });
                    }
                    Err(e) => {
                        state.health.inc_tcp_accept_err();
                        tracing::error!("socks5 accept error on {addr}: {e}");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }
    }
}

pub async fn handle_socks_connection<S>(
    state: Arc<AppState>,
    client: S,
    remote_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(permit) = state.admit_tcp(remote_addr) else { return; };
    handle_socks_connection_admitted(state, client, remote_addr, local_addr, permit).await;
}

pub(super) async fn handle_socks_connection_admitted<S>(
    state: Arc<AppState>,
    mut client: S,
    remote_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    mut permit: super::limits::Permit,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let handshake_res = tokio::time::timeout(CLIENT_CONN_TIMEOUT, async {
        if !negotiate_socks_method(&state, &mut client, remote_addr, local_addr).await {
            return Err(());
        }
        let mut req = [0u8; 4];
        if client.read_exact(&mut req).await.is_err() {
            return Err(());
        }
        if req[0] != 0x05 || req[2] != 0x00 {
            let _ = send_socks_reply(&mut client, 0x01).await;
            return Err(());
        }
        Ok(req)
    })
    .await;

    let Ok(Ok(req)) = handshake_res else {
        return;
    };

    if !matches!(req[1], 0x01 | 0x03) {
        let _ = send_socks_reply(&mut client, 0x07).await;
        return;
    }
    let udp = req[1] == 0x03;
    let Ok(Ok(Some((host_port, port)))) = tokio::time::timeout(
        CLIENT_CONN_TIMEOUT,
        read_socks_addr(&mut client, req[3], udp),
    ).await else {
        let _ = send_socks_reply(&mut client, 0x08).await;
        return;
    };
    permit.ready();
    if udp {
        start_udp_association(state, client, port, remote_addr, local_addr).await;
        return;
    }

    let mut url = Url::default();
    url.parse_host_port(&host_port);

    if !state.config.is_tunnel_port_allowed(&url.port) {
        let _ = send_socks_reply(&mut client, 0x02).await;
        return;
    }

    let site_info = state.site_stat.get_visit_cnt(&url, !state.parents.empty());
    let client_ip = remote_addr.map(|a| a.ip().to_string()).unwrap_or_default();

    let (sv, _) = match route_connect_with_meta(&state, &url, &site_info, "SOCKS5", &client_ip).await
    {
        Ok(r) => r,
        Err(e) => {
            let _ = send_socks_reply(&mut client, socks_err_to_reply(&e)).await;
            return;
        }
    };

    if client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .is_err()
    {
        return;
    }

    relay_tunnel_with_retry(
        &state,
        client,
        &url,
        &site_info,
        sv,
        "SOCKS5",
        "SOCKS5-RETRY",
        &client_ip,
        &[],
    )
    .await;
}

async fn negotiate_socks_method<S: AsyncRead + AsyncWrite + Unpin>(
    state: &AppState,
    client: &mut S,
    remote_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
) -> bool {
    let mut hdr = [0u8; 2];
    if client.read_exact(&mut hdr).await.is_err() {
        return false;
    }
    if hdr[0] != 0x05 || hdr[1] == 0 {
        return false;
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    if client.read_exact(&mut methods).await.is_err() {
        return false;
    }

    let mut need_auth = false;
    if state.auth.required {
        let client_ip = remote_addr.map(|a| a.ip().to_string()).unwrap_or_default();
        if !state.auth.auth_ip(&client_ip) {
            need_auth = true;
        }
    }

    if need_auth {
        if state.auth.users.is_empty() || !methods.contains(&0x02) {
            let _ = client.write_all(&[0x05, 0xFF]).await;
            return false;
        }
        if client.write_all(&[0x05, 0x02]).await.is_err() {
            return false;
        }
        return authenticate_socks_user_pass(state, client, remote_addr, local_addr).await;
    }

    if !methods.contains(&0x00) {
        let _ = client.write_all(&[0x05, 0xFF]).await;
        return false;
    }
    client.write_all(&[0x05, 0x00]).await.is_ok()
}

async fn authenticate_socks_user_pass<S: AsyncRead + AsyncWrite + Unpin>(
    state: &AppState,
    client: &mut S,
    remote_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
) -> bool {
    let mut hdr = [0u8; 2];
    if client.read_exact(&mut hdr).await.is_err() {
        return false;
    }
    if hdr[0] != 0x01 || hdr[1] == 0 {
        let _ = client.write_all(&[0x01, 0x01]).await;
        return false;
    }
    let mut user_buf = vec![0u8; hdr[1] as usize];
    if client.read_exact(&mut user_buf).await.is_err() {
        return false;
    }
    let mut plen = [0u8; 1];
    if client.read_exact(&mut plen).await.is_err() {
        return false;
    }
    let mut pass_buf = vec![0u8; plen[0] as usize];
    if client.read_exact(&mut pass_buf).await.is_err() {
        return false;
    }
    let user = String::from_utf8_lossy(&user_buf);
    let pass = String::from_utf8_lossy(&pass_buf);
    if !state
        .auth
        .auth_user_passwd_raw(&user, &pass, local_addr, remote_addr)
    {
        let _ = client.write_all(&[0x01, 0x01]).await;
        return false;
    }
    client.write_all(&[0x01, 0x00]).await.is_ok()
}

pub async fn read_socks_addr<S: AsyncRead + Unpin>(
    conn: &mut S,
    atyp: u8,
    allow_zero_port: bool,
) -> std::io::Result<Option<(String, u16)>> {
    match atyp {
        0x01 => {
            let mut addr = [0u8; 6];
            conn.read_exact(&mut addr).await?;
            let ip = IpAddr::V4(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]));
            let port = u16::from_be_bytes([addr[4], addr[5]]);
            if !allow_zero_port && port == 0 {
                return Ok(None);
            }
            Ok(Some((join_host_port(&ip.to_string(), &port.to_string()), port)))
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            conn.read_exact(&mut len_buf).await?;
            let dlen = len_buf[0] as usize;
            let mut buf = vec![0u8; dlen + 2];
            conn.read_exact(&mut buf).await?;
            let host = String::from_utf8_lossy(&buf[..dlen]).into_owned();
            let port = u16::from_be_bytes([buf[dlen], buf[dlen + 1]]);
            if dlen == 0 || (!allow_zero_port && port == 0) {
                return Ok(None);
            }
            Ok(Some((join_host_port(&host, &port.to_string()), port)))
        }
        0x04 => {
            let mut addr = [0u8; 18];
            conn.read_exact(&mut addr).await?;
            let oct: [u8; 16] = addr[..16].try_into().unwrap();
            let ip = IpAddr::V6(Ipv6Addr::from(oct));
            let port = u16::from_be_bytes([addr[16], addr[17]]);
            if !allow_zero_port && port == 0 {
                return Ok(None);
            }
            Ok(Some((join_host_port(&ip.to_string(), &port.to_string()), port)))
        }
        _ => Ok(None),
    }
}

pub fn socks_err_to_reply(err: &CowError) -> u8 {
    match err {
        CowError::BlockedByRule => 0x02,
        CowError::Io(ioe) if ioe.kind() == std::io::ErrorKind::TimedOut => 0x03,
        _ => 0x01,
    }
}

pub async fn send_socks_reply<S: AsyncWrite + Unpin>(conn: &mut S, rep: u8) -> std::io::Result<()> {
    conn.write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
}
