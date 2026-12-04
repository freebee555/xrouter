use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::inbound::http::{handle_http_client, HttpListenerMeta, CLIENT_CONN_TIMEOUT};
use crate::inbound::socks5::handle_socks_connection;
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
                        let st = Arc::clone(&state);
                        let m = Arc::clone(&meta);
                        tokio::spawn(async move {
                            handle_mixed_connection(st, stream, Some(remote), local, m).await;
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
    mut stream: TcpStream,
    remote_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    meta: Arc<HttpListenerMeta>,
) {
    let mut first = [0u8; 1];
    let Ok(Ok(_)) =
        tokio::time::timeout(CLIENT_CONN_TIMEOUT, stream.read_exact(&mut first)).await
    else {
        return;
    };

    let pstream = PrefixStream::new(stream, first.to_vec());
    state.health.inc_cli();
    state.health.inc_task();
    if first[0] == 0x05 {
        handle_socks_connection(state.clone(), pstream, remote_addr, local_addr).await;
    } else {
        handle_http_client(state.clone(), pstream, remote_addr, local_addr, meta).await;
    }
    state.health.dec_task();
    state.health.dec_cli();
}
