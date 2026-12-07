use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::observability::events::RouteEvent;
use crate::route::decision::maybe_proxy_io;
use crate::route::race::route_connect_with_meta;
use crate::route::sitestat::VisitCnt;
use crate::route::timeout::{MAX_TIMEOUT, MIN_READ_TIMEOUT};
use crate::sniff::hijack::{
    detect_tls_client_cert_alert, detect_tls_hijack_server_reply, is_safe_replayable_tls_client_hello,
    TlsPrefixSniffer,
};
use crate::state::AppState;
use crate::upstream::{UpstreamConn, SV_SEND_RECV_RESPONSE};
use crate::url::Url;

pub const CONNECT_BUF_SIZE: usize = 4096;
pub const RELAY_VISIT_THRESHOLD: usize = 8192;
pub const MAX_TUNNEL_RETRY_BUF: usize = 2 * 8192;
pub const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

pub fn can_replay_tunnel_bytes(buf: &[u8]) -> bool {
    buf.is_empty() || is_safe_replayable_tls_client_hello(buf)
}

pub fn server_read_timeout(state: &AppState, site_info: &VisitCnt) -> Duration {
    let to = state.timeouts.read_timeout();
    if site_info.once_proxy() && to > crate::config::DEFAULT_READ_TIMEOUT {
        MIN_READ_TIMEOUT
    } else if site_info.as_direct() {
        MAX_TIMEOUT
    } else {
        to
    }
}

/// Bidirectional TCP relay with half-close tail drain and visit tracking.
pub async fn relay_bidirectional<C>(
    client: C,
    sv: UpstreamConn,
    network_bad: bool,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send,
{
    let sv_site_info = Arc::clone(&sv.site_info);
    let sv_direct = sv.direct;
    let mut sv_visited = sv.visited.load(Ordering::Acquire);
    let (mut cli_rd, mut cli_wr) = tokio::io::split(client);
    let (mut sv_rd, mut sv_wr) = tokio::io::split(sv);

    let c2s = async {
        let mut buf = vec![0u8; CONNECT_BUF_SIZE];
        let res = loop {
            match cli_rd.read(&mut buf).await {
                Ok(0) => break Ok(()),
                Ok(n) => {
                    if let Err(e) = sv_wr.write_all(&buf[..n]).await {
                        break Err(e);
                    }
                }
                Err(e) => break Err(e),
            }
        };
        if res.is_ok() {
            let _ = sv_wr.shutdown().await;
        }
        res
    };

    let s2c = async {
        let mut buf = vec![0u8; CONNECT_BUF_SIZE];
        let mut total = 0usize;
        let res = loop {
            match sv_rd.read(&mut buf).await {
                Ok(0) => break Ok(()),
                Ok(n) => {
                    if let Err(e) = cli_wr.write_all(&buf[..n]).await {
                        break Err(e);
                    }
                    total += n;
                    if total > RELAY_VISIT_THRESHOLD && !sv_visited {
                        sv_visited = true;
                        if sv_direct {
                            sv_site_info.direct_visit(network_bad);
                        } else {
                            sv_site_info.proxy_visit(network_bad);
                        }
                    }
                }
                Err(e) => break Err(e),
            }
        };
        if res.is_ok() {
            let _ = cli_wr.shutdown().await;
        }
        res
    };

    tokio::pin!(c2s);
    tokio::pin!(s2c);

    tokio::select! {
        _ = &mut c2s => {
            let _ = tokio::time::timeout(HALF_CLOSE_DRAIN_TIMEOUT, &mut s2c).await;
        }
        _ = &mut s2c => {
            let _ = tokio::time::timeout(HALF_CLOSE_DRAIN_TIMEOUT, &mut c2s).await;
        }
    }
}

/// Shared tunnel relay for HTTP CONNECT, SOCKS5 CONNECT, and TPROXY TCP.
/// Supports post-dial direct anomaly detection (TLS hijack, EOF after ClientHello, timeout, reset)
/// and safe ClientHello replay over a parent proxy.
#[allow(clippy::too_many_arguments)]
pub async fn relay_tunnel_with_retry<C>(
    state: &Arc<AppState>,
    client: C,
    url: &Url,
    site_info: &Arc<VisitCnt>,
    mut sv: UpstreamConn,
    protocol: &str,
    retry_proto: &str,
    client_ip: &str,
    pre_sent_retry_bytes: &[u8],
) where
    C: AsyncRead + AsyncWrite + Unpin + Send,
{
    if !sv.maybe_fake() {
        relay_bidirectional(client, sv, state.timeouts.network_bad()).await;
        return;
    }

    let mut retry_buf: Vec<u8> = Vec::with_capacity(CONNECT_BUF_SIZE);
    let mut partial = false;
    let mut sniffer = TlsPrefixSniffer::default();
    let mut cli_sent_any = false;

    if !pre_sent_retry_bytes.is_empty() {
        cli_sent_any = true;
        let (confirmed_tls, decided_non_tls) = sniffer.feed(pre_sent_retry_bytes);
        if confirmed_tls {
            sv.client_sent_tls.store(true, Ordering::Release);
        } else if decided_non_tls {
            partial = true;
        }
        if !partial && pre_sent_retry_bytes.len() <= MAX_TUNNEL_RETRY_BUF {
            retry_buf.extend_from_slice(pre_sent_retry_bytes);
        } else {
            partial = true;
            retry_buf.clear();
        }
    }

    let (mut cli_rd, mut cli_wr) = tokio::io::split(client);
    let mut cli_buf = vec![0u8; CONNECT_BUF_SIZE];
    let mut srv_buf = vec![0u8; CONNECT_BUF_SIZE];
    let mut cli_eof = false;
    let mut total_from_srv = 0usize;
    let has_parent = !state.parents.empty();
    let detect_ssl_err = state.config.detect_ssl_err;
    let mut retry_reason: Option<String> = None;

    loop {
        let read_to = if sv.maybe_fake() {
            Some(server_read_timeout(state, site_info))
        } else {
            None
        };

        let srv_read_fut = async {
            match read_to {
                Some(to) => match tokio::time::timeout(to, sv.read(&mut srv_buf)).await {
                    Ok(r) => r,
                    Err(_) => Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "server read timeout",
                    )),
                },
                None => sv.read(&mut srv_buf).await,
            }
        };

        tokio::select! {
            cli_res = cli_rd.read(&mut cli_buf), if !cli_eof => {
                match cli_res {
                    Ok(0) => {
                        cli_eof = true;
                        let _ = sv.shutdown().await;
                    }
                    Ok(n) => {
                        let chunk = &cli_buf[..n];
                        if sv.maybe_fake() {
                            let (confirmed_tls, decided_non_tls) = sniffer.feed(chunk);
                            if confirmed_tls {
                                sv.client_sent_tls.store(true, Ordering::Release);
                            } else if decided_non_tls {
                                partial = true;
                                retry_buf.clear();
                            }
                        }

                        if !cli_sent_any {
                            cli_sent_any = true;
                        } else if detect_ssl_err
                            && sv.get_state() == SV_SEND_RECV_RESPONSE
                            && sv.direct
                            && !sv.site_info.always_direct()
                            && has_parent
                            && sv.client_sent_tls.load(Ordering::Acquire)
                            && !sv.tls_cert_checked.load(Ordering::Acquire)
                        {
                            if chunk[0] == 0x17 {
                                sv.tls_cert_checked.store(true, Ordering::Release);
                            } else if let Some(desc) = detect_tls_client_cert_alert(chunk) {
                                sv.tls_cert_checked.store(true, Ordering::Release);
                                state.site_stat.mark_temp_proxy(url, has_parent);
                                state.events.record(RouteEvent {
                                    protocol: protocol.to_string(),
                                    host: url.host.clone(),
                                    host_port: url.host_port.clone(),
                                    domain: url.domain.clone(),
                                    client: client_ip.to_string(),
                                    action: "temp-proxy".to_string(),
                                    reason: format!("tls-client-cert-alert-{desc}"),
                                    upstream: "direct".to_string(),
                                    ..Default::default()
                                });
                            }
                        }

                        if sv.maybe_fake() && !partial {
                            if retry_buf.len() + n <= MAX_TUNNEL_RETRY_BUF {
                                retry_buf.extend_from_slice(chunk);
                            } else {
                                partial = true;
                                retry_buf.clear();
                            }
                        }

                        if sv.write_all(chunk).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        break;
                    }
                }
            }
            srv_res = srv_read_fut => {
                match srv_res {
                    Ok(0) => {
                        if sv.maybe_fake()
                            && detect_ssl_err
                            && sv.client_sent_tls.load(Ordering::Acquire)
                            && has_parent
                        {
                            state.site_stat.mark_temp_proxy(url, has_parent);
                            state.events.record(RouteEvent {
                                protocol: protocol.to_string(),
                                host: url.host.clone(),
                                host_port: url.host_port.clone(),
                                domain: url.domain.clone(),
                                client: client_ip.to_string(),
                                action: "retry-proxy".to_string(),
                                reason: "tls-direct-eof".to_string(),
                                upstream: "direct".to_string(),
                                ..Default::default()
                            });
                            retry_reason = Some("tls-direct-eof".to_string());
                        } else {
                            let _ = cli_wr.shutdown().await;
                            // Drain remaining client->server bytes cleanly up to HALF_CLOSE_DRAIN_TIMEOUT
                            if !cli_eof {
                                let _ = tokio::time::timeout(HALF_CLOSE_DRAIN_TIMEOUT, async {
                                    loop {
                                        match cli_rd.read(&mut cli_buf).await {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => {
                                                if sv.write_all(&cli_buf[..n]).await.is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    let _ = sv.shutdown().await;
                                }).await;
                            }
                        }
                        break;
                    }
                    Ok(n) => {
                        let data = &srv_buf[..n];
                        if total_from_srv == 0
                            && sv.maybe_fake()
                            && detect_ssl_err
                            && sv.client_sent_tls.load(Ordering::Acquire)
                            && has_parent
                        {
                            if let Some(reason) = detect_tls_hijack_server_reply(data) {
                                state.site_stat.mark_temp_proxy(url, has_parent);
                                state.events.record(RouteEvent {
                                    protocol: protocol.to_string(),
                                    host: url.host.clone(),
                                    host_port: url.host_port.clone(),
                                    domain: url.domain.clone(),
                                    client: client_ip.to_string(),
                                    action: "retry-proxy".to_string(),
                                    reason: reason.clone(),
                                    upstream: "direct".to_string(),
                                    ..Default::default()
                                });
                                retry_reason = Some(reason);
                                break;
                            }
                        }
                        total_from_srv += n;
                        sv.set_state(SV_SEND_RECV_RESPONSE);
                        if cli_wr.write_all(data).await.is_err() {
                            break;
                        }
                        if total_from_srv > RELAY_VISIT_THRESHOLD {
                            sv.update_visit(state.timeouts.network_bad());
                        }
                        // Once server responded cleanly and SSL cert check is either not needed or complete,
                        // we can continue in this loop (which already has read_to=None once maybe_fake() is false).
                    }
                    Err(e) => {
                        if sv.maybe_fake() && maybe_proxy_io(&e, has_parent) {
                            state.site_stat.mark_temp_proxy(url, has_parent);
                            retry_reason = Some(e.to_string());
                        }
                        break;
                    }
                }
            }
        }
    }

    drop(sv);

    if retry_reason.is_some() && !partial && has_parent && can_replay_tunnel_bytes(&retry_buf) {
        if let Ok((mut new_sv, _)) =
            route_connect_with_meta(state, url, site_info, retry_proto, client_ip).await
        {
            if !retry_buf.is_empty() && new_sv.write_all(&retry_buf).await.is_err() {
                return;
            }
            let client = cli_rd.unsplit(cli_wr);
            relay_bidirectional(client, new_sv, state.timeouts.network_bad()).await;
        }
    }
}
