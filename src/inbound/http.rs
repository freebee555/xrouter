use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::error::CowError;
use crate::inbound::http_proto::{
    build_error_page_bytes, gen_err_msg, is_idempotent_http_method, parse_request, parse_response,
    send_body, HttpRequest, ReqState, DEFAULT_SERVER_CONN_TIMEOUT, HTTP_BUF_SIZE, STATUS_BAD_REQ,
    STATUS_EXPECT_FAILED, STATUS_FORBIDDEN, STATUS_REQUEST_TIMEOUT,
};
use crate::inbound::relay::{relay_tunnel_with_retry, server_read_timeout};
use crate::observability::events::RouteEvent;
use crate::pac::pac_url_for_addr;
use crate::route::decision::{decide_initial_route, maybe_proxy_io, route_pool_key, RouteMode};
use crate::route::race::{describe_route_failure, route_connect_with_meta};
use crate::route::sitestat::VisitCnt;
use crate::state::AppState;
use crate::upstream::{UpstreamConn, SV_CONNECTED, SV_SEND_RECV_RESPONSE};
use crate::url::split_host_port;

pub const CLIENT_CONN_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RETRY_REQ_BUF: usize = 2 * HTTP_BUF_SIZE;

#[derive(Debug, Clone)]
pub struct HttpListenerMeta {
    pub addr: String,
    pub port: String,
    pub addr_in_pac: String,
    pub is_http_capable: bool,
}

impl HttpListenerMeta {
    pub fn new(addr: String, addr_in_pac: String, is_http_capable: bool) -> Self {
        let port = split_host_port(&addr)
            .map(|(_, p)| p)
            .unwrap_or_else(|| "7777".to_string());
        Self {
            addr,
            port,
            addr_in_pac,
            is_http_capable,
        }
    }
}

pub async fn serve_http_listener(
    state: Arc<AppState>,
    addr: String,
    addr_in_pac: String,
    mut shutdown: watch::Receiver<bool>,
) {
    let ln = match TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("listen http failed: {e}");
            return;
        }
    };
    tracing::info!(
        "xRouter {} listen http {}, PAC url {}",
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
                            handle_http_client_admitted(st, stream, Some(remote), local, m, permit).await;
                        });
                    }
                    Err(e) => {
                        state.health.inc_tcp_accept_err();
                        tracing::error!("http accept error on {addr}: {e}");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }
    }
}

enum HttpOutcome {
    Continue,
    Close,
}

enum ReqFailure {
    Retry(String),
    PageSent,
    Fatal,
}

fn is_self_request(state: &AppState, req: &mut HttpRequest) -> bool {
    if !req.url.host_port.is_empty() {
        return false;
    }
    if req.url.path == "/pac" || req.url.path.starts_with("/pac?") {
        return true;
    }
    req.url.parse_host_port(&req.header.host);
    state.self_listen_hosts.contains(&req.url.host)
}

async fn serve_self_url<S: AsyncWrite + Unpin>(
    state: &AppState,
    stream: &mut S,
    req: &HttpRequest,
    local_addr: Option<SocketAddr>,
    meta: &HttpListenerMeta,
) -> HttpOutcome {
    if meta.is_http_capable
        && req.method == "GET"
        && (req.url.path == "/pac" || req.url.path.starts_with("/pac?"))
    {
        let resp = state
            .pac
            .generate_pac_response(&meta.port, &meta.addr_in_pac, local_addr);
        let _ = stream.write_all(&resp).await;
        return HttpOutcome::Close;
    }
    let page = build_error_page_bytes(
        "404 not found",
        "Page not found",
        &gen_err_msg(req, None, "Serving request to xRouter proxy."),
    );
    let _ = stream.write_all(&page).await;
    HttpOutcome::Close
}

pub async fn handle_http_client<S>(
    state: Arc<AppState>,
    stream: S,
    remote_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    meta: Arc<HttpListenerMeta>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let Some(permit) = state.admit_tcp(remote_addr) else { return; };
    handle_http_client_admitted(state, stream, remote_addr, local_addr, meta, permit).await;
}

pub(super) async fn handle_http_client_admitted<S>(
    state: Arc<AppState>,
    stream: S,
    remote_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    meta: Arc<HttpListenerMeta>,
    mut permit: super::limits::Permit,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut reader = BufReader::with_capacity(HTTP_BUF_SIZE, stream);
    let mut authed = false;
    let client_ip = remote_addr.map(|a| a.ip().to_string()).unwrap_or_default();

    loop {
        let mut req = match parse_request(&mut reader, CLIENT_CONN_TIMEOUT + Duration::from_secs(2)).await
        {
            Ok(r) => r,
            Err(CowError::Io(ref e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                return;
            }
            Err(CowError::Io(ref e)) if e.kind() == std::io::ErrorKind::TimedOut => {
                let page = build_error_page_bytes(
                    STATUS_REQUEST_TIMEOUT,
                    STATUS_REQUEST_TIMEOUT,
                    "Your browser didn't send a complete request in time.",
                );
                let _ = reader.get_mut().write_all(&page).await;
                return;
            }
            Err(e) => {
                let page = build_error_page_bytes(STATUS_BAD_REQ, "Bad request", &e.to_string());
                let _ = reader.get_mut().write_all(&page).await;
                return;
            }
        };

        permit.ready();
        if is_self_request(&state, &mut req) {
            match serve_self_url(&state, reader.get_mut(), &req, local_addr, &meta).await {
                HttpOutcome::Continue => continue,
                HttpOutcome::Close => return,
            }
        }

        if state.auth.required && !authed {
            match state.auth.authenticate_http_request(
                remote_addr,
                local_addr,
                &req.header.proxy_authorization,
                &req.method,
            ) {
                Ok(None) => authed = true,
                Ok(Some(challenge_407)) => {
                    let _ = reader.get_mut().write_all(&challenge_407).await;
                    return;
                }
                Err(e) => {
                    let page = build_error_page_bytes(
                        STATUS_BAD_REQ,
                        "Bad authorization request",
                        &e.to_string(),
                    );
                    let _ = reader.get_mut().write_all(&page).await;
                    return;
                }
            }
        }

        if req.is_connect && !state.config.is_tunnel_port_allowed(&req.url.port) {
            let page = build_error_page_bytes(
                STATUS_FORBIDDEN,
                "Forbidden tunnel port",
                &gen_err_msg(&req, None, "Please contact proxy admin."),
            );
            let _ = reader.get_mut().write_all(&page).await;
            return;
        }

        if req.header.expect_continue {
            let page = build_error_page_bytes(
                STATUS_EXPECT_FAILED,
                "Expect header not supported",
                "Please contact xRouter's developer if you see this.",
            );
            let _ = reader.get_mut().write_all(&page).await;
            return;
        }

        // Retry loop for this single request
        let mut should_continue_conn = false;
        loop {
            req.try_once();
            let site_info = state.site_stat.get_visit_cnt(&req.url, !state.parents.empty());
            let sv = match get_server_conn(&state, reader.get_mut(), &req, &site_info, &client_ip).await {
                Ok(sv) => sv,
                Err(HttpOutcome::Continue) => {
                    if !req.is_connect && req.has_body() {
                        let mut sink = tokio::io::sink();
                        let _ = send_body(
                            &mut sink,
                            &mut reader,
                            req.header.cont_len,
                            req.header.chunking,
                        )
                        .await;
                    }
                    if !req.is_connect {
                        should_continue_conn = req.header.connection_keep_alive;
                    }
                    break;
                }
                Err(HttpOutcome::Close) => return,
            };

            if req.is_connect {
                if !req.is_retry()
                    && reader
                        .get_mut()
                        .write_all(b"HTTP/1.1 200 Tunnel established\r\n\r\n")
                        .await
                        .is_err()
                {
                    return;
                }
                let buffered_cli = reader.buffer().to_vec();
                let mut raw_cli = reader.into_inner();
                let mut sv = sv;
                if !buffered_cli.is_empty() && sv.write_all(&buffered_cli).await.is_err() {
                    return;
                }
                let _ = raw_cli.flush().await;
                relay_tunnel_with_retry(
                    &state,
                    raw_cli,
                    &req.url,
                    &site_info,
                    sv,
                    "CONNECT",
                    "CONNECT",
                    &client_ip,
                    &buffered_cli,
                )
                .await;
                return;
            }

            match execute_http_request(&state, &mut reader, &mut req, sv).await {
                Ok((sv_back, keep_alive)) => {
                    if keep_alive {
                        state.conn_pool.put(sv_back);
                    }
                    should_continue_conn = req.header.connection_keep_alive;
                    break;
                }
                Err((sv_opt, ReqFailure::Retry(err_msg))) => {
                    if !req.response_not_sent() {
                        return;
                    }
                    if !is_idempotent_http_method(&req.method) {
                        let desc = sv_opt.as_ref().map(|s| s.description());
                        let page = build_error_page_bytes(
                            "502 bad gateway",
                            &err_msg,
                            &gen_err_msg(
                                &req,
                                desc.as_deref(),
                                "Non-idempotent request cannot be safely retried automatically.",
                            ),
                        );
                        let _ = reader.get_mut().write_all(&page).await;
                        return;
                    }
                    if req.partial {
                        let desc = sv_opt.as_ref().map(|s| s.description());
                        let page = build_error_page_bytes(
                            "502 partial request",
                            &err_msg,
                            &gen_err_msg(
                                &req,
                                desc.as_deref(),
                                "Request is too large to hold in buffer, can't retry. Refresh to retry may work.",
                            ),
                        );
                        let _ = reader.get_mut().write_all(&page).await;
                        return;
                    }
                    if req.too_many_retry() {
                        if sv_opt.as_ref().is_some_and(|s| s.maybe_fake()) {
                            state.site_stat.mark_temp_proxy(&req.url, !state.parents.empty());
                            req.try_cnt = 0;
                            continue;
                        }
                        let desc = sv_opt.as_ref().map(|s| s.description());
                        let page = build_error_page_bytes(
                            "502 retry failed",
                            "Can't finish HTTP request",
                            &gen_err_msg(&req, desc.as_deref(), "Has tried several times."),
                        );
                        let _ = reader.get_mut().write_all(&page).await;
                        return;
                    }
                    continue;
                }
                Err((_, ReqFailure::PageSent)) => {
                    if !req.has_body() || req.has_sent() {
                        should_continue_conn = req.header.connection_keep_alive;
                        break;
                    }
                    return;
                }
                Err((_, ReqFailure::Fatal)) => return,
            }
        }

        if !should_continue_conn {
            return;
        }
    }
}

async fn get_server_conn<S: AsyncWrite + Unpin>(
    state: &Arc<AppState>,
    cli_stream: &mut S,
    req: &HttpRequest,
    site_info: &Arc<VisitCnt>,
    client_ip: &str,
) -> std::result::Result<UpstreamConn, HttpOutcome> {
    let has_parent = !state.parents.empty();
    let decision = decide_initial_route(
        Some(&req.url),
        Some(site_info),
        &state.site_stat,
        &state.rules,
        state.config.always_proxy,
        has_parent,
        "tcp",
        true, // read-only check before pool lookup; route_connect_with_meta counts on dial
    );

    if decision.mode == RouteMode::Block {
        // Consume hit count on actual decision
        let _ = decide_initial_route(
            Some(&req.url),
            Some(site_info),
            &state.site_stat,
            &state.rules,
            state.config.always_proxy,
            has_parent,
            "tcp",
            false,
        );
        state.traffic.inc_blocked();
        state.events.record(RouteEvent {
            protocol: if req.is_connect { "CONNECT" } else { "HTTP" }.to_string(),
            host: req.url.host.clone(),
            host_port: req.url.host_port.clone(),
            domain: req.url.domain.clone(),
            client: client_ip.to_string(),
            action: "block".to_string(),
            reason: decision.reason,
            ..Default::default()
        });
        let page = build_error_page_bytes(
            STATUS_FORBIDDEN,
            "Blocked by rule",
            &gen_err_msg(req, None, "Request blocked by custom ruleset."),
        );
        let _ = cli_stream.write_all(&page).await;
        return Err(HttpOutcome::Continue);
    }

    if !req.is_connect && is_idempotent_http_method(&req.method) {
        let pool_key = route_pool_key(&req.url.host_port, &decision);
        if let Some(sv) = state.conn_pool.get(&pool_key) {
            sv.set_state(SV_CONNECTED);
            return Ok(sv);
        }
    }

    let proto = if req.is_connect { "CONNECT" } else { "HTTP" };
    match route_connect_with_meta(state, &req.url, site_info, proto, client_ip).await {
        Ok((mut sv, actual_decision)) => {
            if !sv.direct {
                if actual_decision.mode == RouteMode::ProxyOnly {
                    sv.pool_key = route_pool_key(&req.url.host_port, &actual_decision);
                } else {
                    sv.pool_key = format!("{}|proxy-fb", req.url.host_port);
                }
            }
            Ok(sv)
        }
        Err(CowError::BlockedByRule) => {
            let page = build_error_page_bytes(
                STATUS_FORBIDDEN,
                "Blocked by rule",
                &gen_err_msg(req, None, "Request blocked by custom ruleset."),
            );
            let _ = cli_stream.write_all(&page).await;
            Err(HttpOutcome::Continue)
        }
        Err(e) => {
            let what = describe_route_failure(state, &req.url, site_info);
            let page = build_error_page_bytes(
                "504 Connection failed",
                &e.to_string(),
                &gen_err_msg(req, None, &what),
            );
            let _ = cli_stream.write_all(&page).await;
            Err(HttpOutcome::Continue)
        }
    }
}

struct RetryBodyWriter<'a, W: AsyncWrite + Unpin> {
    inner: &'a mut W,
    req: &'a mut HttpRequest,
}

impl<'a, W: AsyncWrite + Unpin> AsyncWrite for RetryBodyWriter<'a, W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if !self.req.partial {
            if self.req.raw.len() + buf.len() >= MAX_RETRY_REQ_BUF {
                self.req.partial = true;
            } else if self.req.response_not_sent() {
                self.req.raw.extend_from_slice(buf);
            }
        }
        std::pin::Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

#[allow(clippy::result_large_err)]
async fn execute_http_request<S>(
    state: &AppState,
    cli_reader: &mut BufReader<S>,
    req: &mut HttpRequest,
    mut sv: UpstreamConn,
) -> std::result::Result<(UpstreamConn, bool), (Option<UpstreamConn>, ReqFailure)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    req.state = ReqState::Created;
    let has_parent = !state.parents.empty();

    if let Err(e) = sv.write_all(req.raw_request()).await {
        if sv.maybe_fake() {
            state.site_stat.mark_temp_proxy(&req.url, has_parent);
        }
        return Err((Some(sv), ReqFailure::Retry(e.to_string())));
    }

    if req.has_body() && !req.is_retry() {
        let req_cl = req.header.cont_len;
        let req_chunk = req.header.chunking;
        let mut bw = RetryBodyWriter {
            inner: &mut sv,
            req,
        };
        if let Err(e) = send_body(&mut bw, cli_reader, req_cl, req_chunk).await
        {
            if let CowError::Io(ref ioe) = e {
                if sv.maybe_fake() && ioe.kind() == std::io::ErrorKind::ConnectionReset {
                    state.site_stat.mark_temp_proxy(&req.url, has_parent);
                }
                return Err((Some(sv), ReqFailure::Retry(ioe.to_string())));
            }
            return Err((Some(sv), ReqFailure::Retry(e.to_string())));
        }
    }
    req.state = ReqState::Sent;

    let mut sv_reader = BufReader::with_capacity(HTTP_BUF_SIZE, sv);
    let parse_res = if sv_reader.get_ref().maybe_fake() {
        let to = server_read_timeout(state, &sv_reader.get_ref().site_info);
        match tokio::time::timeout(
            to,
            parse_response(&mut sv_reader, req, state.config.http_error_code),
        )
        .await
        {
            Ok(r) => r,
            Err(_) => Err(CowError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "parse response timeout",
            ))),
        }
    } else {
        parse_response(&mut sv_reader, req, state.config.http_error_code).await
    };

    let rp = match parse_res {
        Ok(r) => r,
        Err(e) => {
            let sv_inner = sv_reader.into_inner();
            let is_eof = matches!(
                e,
                CowError::Io(ref ioe) if ioe.kind() == std::io::ErrorKind::UnexpectedEof
            );
            let need_proxy = match &e {
                CowError::CustomHttpErr => state.config.http_error_code > 0 && has_parent,
                CowError::Io(ioe) => maybe_proxy_io(ioe, has_parent),
                _ => false,
            };
            if is_eof {
                return Err((Some(sv_inner), ReqFailure::Retry(e.to_string())));
            }
            if sv_inner.maybe_fake() && need_proxy {
                state.site_stat.mark_temp_proxy(&req.url, has_parent);
                return Err((Some(sv_inner), ReqFailure::Retry(e.to_string())));
            }
            if req.response_not_sent() {
                let desc = sv_inner.description();
                let page = build_error_page_bytes(
                    "502 read error",
                    &e.to_string(),
                    &gen_err_msg(req, Some(&desc), "parse response"),
                );
                let _ = cli_reader.get_mut().write_all(&page).await;
                return Err((None, ReqFailure::PageSent));
            }
            return Err((None, ReqFailure::Fatal));
        }
    };

    sv_reader.get_ref().set_state(SV_SEND_RECV_RESPONSE);
    req.state = ReqState::RecvBody;

    {
        let mut cli_wr = BufWriter::with_capacity(HTTP_BUF_SIZE, cli_reader.get_mut());
        if cli_wr.write_all(&rp.raw).await.is_err() || cli_wr.flush().await.is_err() {
            return Err((None, ReqFailure::Fatal));
        }
    }

    if rp.has_body(&req.method) {
        if let Err(e) = send_body(
            cli_reader.get_mut(),
            &mut sv_reader,
            rp.header.cont_len,
            rp.header.chunking,
        )
        .await
        {
            if let CowError::Io(ref ioe) = e {
                if sv_reader.get_ref().maybe_fake() && maybe_proxy_io(ioe, has_parent) {
                    let sv_inner = sv_reader.into_inner();
                    state.site_stat.mark_temp_proxy(&req.url, has_parent);
                    return Err((Some(sv_inner), ReqFailure::Retry(ioe.to_string())));
                }
            }
            return Err((None, ReqFailure::Fatal));
        }
    }

    req.state = ReqState::Done;
    let leftover = sv_reader.buffer().to_vec();
    let mut sv_inner = sv_reader.into_inner();
    sv_inner.buffered_bytes = leftover;
    sv_inner.update_visit(state.timeouts.network_bad());

    let keep_alive = rp.header.connection_keep_alive;
    if keep_alive {
        let dur = rp.header.keep_alive.unwrap_or(DEFAULT_SERVER_CONN_TIMEOUT);
        sv_inner.will_close_on = Some(Instant::now() + dur);
    }
    Ok((sv_inner, keep_alive))
}
