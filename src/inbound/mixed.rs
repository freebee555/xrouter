use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::inbound::http::{handle_http_client_admitted, HttpListenerMeta, CLIENT_CONN_TIMEOUT};
use crate::inbound::socks5::handle_socks_connection_admitted;
use crate::pac::pac_url_for_addr;
use crate::state::AppState;
use crate::upstream::socket::PrefixStream;

pub async fn serve_mixed_listener(
    state: Arc<AppState>,
    addr: String,
    addr_in_pac: String,
    mut shutdown: watch::Receiver<bool>,
) {
    let ln = match TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("listen mixed failed: {e}");
            return;
        }
    };
    tracing::info!(
        "xRouter {} listen mixed (http+socks5) {}, PAC url {}",
        crate::VERSION,
        addr,
        pac_url_for_addr(&addr, &addr_in_pac)
    );
    let meta = Arc::new(HttpListenerMeta::new(addr.clone(), addr_in_pac, true));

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
                        let m = Arc::clone(&meta);
                        tokio::spawn(async move {
                            handle_mixed_connection_admitted(st, stream, Some(remote), local, m, permit).await;
                        });
                    }
                    Err(e) => {
                        state.health.inc_tcp_accept_err();
                        tracing::error!("mixed accept error on {addr}: {e}");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }
    }
}

pub async fn handle_mixed_connection(
    state: Arc<AppState>,
    stream: TcpStream,
    remote_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    meta: Arc<HttpListenerMeta>,
) {
    let Some(permit) = state.admit_tcp(remote_addr) else { return; };
    handle_mixed_connection_admitted(state, stream, remote_addr, local_addr, meta, permit).await;
}

pub(super) async fn handle_mixed_connection_admitted(
    state: Arc<AppState>,
    mut stream: TcpStream,
    remote_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    meta: Arc<HttpListenerMeta>,
    permit: super::limits::Permit,
) {
    let mut first = [0u8; 1];
    let Ok(Ok(_)) =
        tokio::time::timeout(CLIENT_CONN_TIMEOUT, stream.read_exact(&mut first)).await
    else {
        return;
    };

    let pstream = PrefixStream::new(stream, first.to_vec());
    if first[0] == 0x05 {
        handle_socks_connection_admitted(state, pstream, remote_addr, local_addr, permit).await;
    } else {
        handle_http_client_admitted(state, pstream, remote_addr, local_addr, meta, permit).await;
    }
}
