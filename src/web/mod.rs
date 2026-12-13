pub mod diagnose;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{header, HeaderMap, Method, Request, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::observability::events::RouteEvent;
use crate::observability::faults::FaultEntry;
use crate::observability::health::RuntimeMetricsSnapshot;
use crate::observability::traffic::TrafficSnapshot;
use crate::route::sitestat::{StatsSummary, TempProxyEntry};
use crate::ruleset::RuleSetStatus;
use crate::state::AppState;
use crate::upstream::ParentStatus;
use crate::web::diagnose::diagnose_route;

const WEB_UI_HTML: &[u8] = include_bytes!("../../web_ui.html");
pub const WEB_SESSION_COOKIE: &str = "xrouter_session";
const LOGIN_FAIL_LIMIT: u32 = 10;
const LOGIN_FAIL_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Serialize)]
pub struct WebStatusResponse {
    pub version: &'static str,
    #[serde(rename = "uptimeSec")]
    pub uptime_sec: i64,
    #[serde(rename = "listenAddrs")]
    pub listen_addrs: Vec<String>,
    #[serde(rename = "alwaysProxy")]
    pub always_proxy: bool,
    #[serde(rename = "raceDelay")]
    pub race_delay: String,
    #[serde(rename = "dialTimeout")]
    pub dial_timeout: String,
    #[serde(rename = "readTimeout")]
    pub read_timeout: String,
    #[serde(rename = "networkBad")]
    pub network_bad: bool,
    #[serde(rename = "estimateTarget")]
    pub estimate_target: String,
    #[serde(rename = "estimateFailCnt")]
    pub estimate_fail_cnt: i32,
    #[serde(rename = "activeClients")]
    pub active_clients: i32,
    pub parents: Vec<ParentStatus>,
    #[serde(rename = "tempProxy")]
    pub temp_proxy: Vec<TempProxyEntry>,
    #[serde(rename = "userDirect")]
    pub user_direct: Vec<String>,
    #[serde(rename = "userProxy")]
    pub user_proxy: Vec<String>,
    #[serde(rename = "userBlock")]
    pub user_block: Vec<String>,
    #[serde(rename = "ruleSets")]
    pub rule_sets: Vec<RuleSetStatus>,
    #[serde(rename = "statsSummary")]
    pub stats_summary: StatsSummary,
    pub traffic: TrafficSnapshot,
    pub limits: crate::config::Limits,
    pub runtime: RuntimeMetricsSnapshot,
    pub faults: Vec<FaultEntry>,
    #[serde(rename = "configFiles")]
    pub config_files: HashMap<&'static str, String>,
    pub dns: crate::dns::DnsStatsSnapshot,
}

pub fn format_duration(d: Duration) -> String {
    if d.is_zero() {
        return "0s".to_string();
    }
    let ms = d.as_millis();
    if ms < 1000 && ms * 1_000_000 == d.as_nanos() {
        return format!("{ms}ms");
    }
    let secs = d.as_secs();
    let rem_ms = d.subsec_millis();
    if secs >= 60 && secs.is_multiple_of(60) && rem_ms == 0 {
        let mins = secs / 60;
        if mins >= 60 && mins.is_multiple_of(60) {
            return format!("{}h0m0s", mins / 60);
        }
        return format!("{mins}m0s");
    }
    if rem_ms == 0 {
        format!("{secs}s")
    } else {
        format!("{:.3}s", d.as_secs_f64())
    }
}

pub fn is_loopback_listen(addr: &str) -> bool {
    let host = if let Some((h, _)) = addr.rsplit_once(':') {
        h.trim_start_matches('[').trim_end_matches(']')
    } else {
        addr.trim_start_matches('[').trim_end_matches(']')
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
}

pub fn build_web_status(state: &AppState) -> WebStatusResponse {
    let listen_addrs: Vec<String> = state.config.listens.iter().map(|l| l.label()).collect();
    let (user_direct, user_proxy, user_block) = state.site_stat.get_user_rule_lists(
        &state.config.direct_file,
        &state.config.proxy_file,
        &state.config.block_file,
    );
    let faults = state.faults.list("");
    let runtime = state.health.snapshot(faults.len());

    let mut config_files = HashMap::new();
    config_files.insert("rcFile", state.config.rc_file.clone());
    config_files.insert("directFile", state.config.direct_file.clone());
    config_files.insert("proxyFile", state.config.proxy_file.clone());
    config_files.insert("blockFile", state.config.block_file.clone());
    config_files.insert("statFile", state.config.stat_file.clone());
    config_files.insert("faultFile", state.config.fault_file.clone());

    WebStatusResponse {
        version: crate::VERSION,
        uptime_sec: state.start_time.elapsed().as_secs() as i64,
        listen_addrs,
        always_proxy: state.config.always_proxy,
        race_delay: format_duration(state.config.race_delay),
        dial_timeout: format_duration(state.timeouts.dial_timeout()),
        read_timeout: format_duration(state.timeouts.read_timeout()),
        network_bad: state.timeouts.network_bad(),
        estimate_target: state.config.estimate_target.clone(),
        estimate_fail_cnt: state.timeouts.fail_count(),
        active_clients: state.health.active_cli(),
        parents: state.parents.statuses(),
        temp_proxy: state.site_stat.get_temp_proxy_list(),
        user_direct,
        user_proxy,
        user_block,
        rule_sets: state.rules.statuses(),
        stats_summary: state.site_stat.get_stats_summary(),
        traffic: state.traffic.snapshot(),
        limits: state.config.limits,
        runtime,
        faults,
        config_files,
        dns: state.dns.snapshot(&state.config.dns),
    }
}

fn json_with_no_store<T: Serialize>(status: StatusCode, val: T) -> Response {
    let mut resp = (status, Json(val)).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp
}

fn parse_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let val = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let b64 = val.strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(b64.trim()).ok()?;
    let s = String::from_utf8(decoded).ok()?;
    let (u, p) = s.split_once(':')?;
    Some((u.to_string(), p.to_string()))
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[derive(Debug, Default)]
pub struct LoginRateLimiter {
    failures: Mutex<HashMap<String, (u32, Instant)>>,
}

impl LoginRateLimiter {
    pub fn is_limited(&self, ip: &str) -> bool {
        let key = if ip.is_empty() { "unknown" } else { ip };
        let now = Instant::now();
        let mut map = self.failures.lock();
        if let Some((cnt, start)) = map.get(key) {
            if now.saturating_duration_since(*start) < LOGIN_FAIL_WINDOW {
                return *cnt >= LOGIN_FAIL_LIMIT;
            }
            map.remove(key);
        }
        false
    }

    pub fn record_failure(&self, ip: &str) {
        let key = if ip.is_empty() { "unknown" } else { ip };
        let now = Instant::now();
        let mut map = self.failures.lock();
        if map.len() >= 1024 {
            map.retain(|_, (_, s)| now.saturating_duration_since(*s) < LOGIN_FAIL_WINDOW);
        }
        match map.get_mut(key) {
            Some((cnt, start)) if now.saturating_duration_since(*start) < LOGIN_FAIL_WINDOW => {
                *cnt = cnt.saturating_add(1);
            }
            _ => {
                map.insert(key.to_string(), (1, now));
            }
        }
    }

    pub fn record_success(&self, ip: &str) {
        let key = if ip.is_empty() { "unknown" } else { ip };
        self.failures.lock().remove(key);
    }
}

fn derive_session_key(state: &AppState) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"xrouter-web-session-v1\0");
    if !state.config.web_auth.is_empty() {
        h.update(state.config.web_auth.as_bytes());
    } else {
        h.update(state.auth.session_key_material());
    }
    h.finalize().into()
}

pub fn issue_session_token(state: &AppState, username: &str, now_unix: i64) -> (String, i64) {
    let ttl_secs = (state.config.web_session_ttl.as_secs() as i64).max(1);
    let exp = now_unix.saturating_add(ttl_secs);
    let payload = format!("{username}|{exp}");
    let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes());
    let key = derive_session_key(state);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("HMAC key");
    mac.update(payload_b64.as_bytes());
    let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    (format!("{payload_b64}.{sig_b64}"), exp)
}

fn is_session_user_valid(state: &AppState, user: &str) -> bool {
    if !state.config.web_auth.is_empty() {
        let Some((expected_user, _)) = state.config.web_auth.split_once(':') else {
            return false;
        };
        return ct_eq(user, expected_user);
    }
    if state.auth.required {
        return state.auth.has_user(user);
    }
    false
}

pub fn verify_session_token(
    state: &AppState,
    token: &str,
    now_unix: i64,
) -> Option<(String, i64)> {
    let (payload_b64, sig_b64) = token.trim().split_once('.')?;
    if payload_b64.is_empty() || sig_b64.is_empty() {
        return None;
    }
    let sig_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(sig_b64)
        .ok()?;
    let key = derive_session_key(state);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).ok()?;
    mac.update(payload_b64.as_bytes());
    mac.verify_slice(&sig_bytes).ok()?;

    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    let payload_str = String::from_utf8(payload_bytes).ok()?;
    let (user, exp_str) = payload_str.rsplit_once('|')?;
    let exp: i64 = exp_str.parse().ok()?;
    if now_unix >= exp {
        return None;
    }
    if !is_session_user_valid(state, user) {
        return None;
    }
    Some((user.to_string(), exp))
}

pub fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == WEB_SESSION_COOKIE {
                    let tok = v.trim();
                    if !tok.is_empty() {
                        return Some(tok.to_string());
                    }
                }
            }
        }
    }
    None
}

fn is_request_https(headers: &HeaderMap, uri: &Uri) -> bool {
    if uri.scheme_str() == Some("https") {
        return true;
    }
    if let Some(proto) = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
    {
        return proto
            .split(',')
            .any(|p| p.trim().eq_ignore_ascii_case("https"));
    }
    false
}

fn is_web_auth_required_for(state: &AppState, client_ip: &str) -> bool {
    if !state.config.web_auth.is_empty() {
        return true;
    }
    if state.auth.required {
        return client_ip.is_empty() || !state.auth.auth_ip(client_ip);
    }
    false
}

fn verify_credentials(state: &AppState, user: &str, pass: &str) -> bool {
    if !state.config.web_auth.is_empty() {
        let Some((expected_user, expected_pass)) = state.config.web_auth.split_once(':') else {
            return false;
        };
        return ct_eq(user, expected_user) && ct_eq(pass, expected_pass);
    }
    if state.auth.required {
        return state.auth.auth_user_passwd_raw(user, pass, None, None);
    }
    false
}

fn resolve_authenticated_user(
    state: &AppState,
    headers: &HeaderMap,
) -> Option<(String, Option<i64>)> {
    if let Some(tok) = extract_session_cookie(headers) {
        if let Some((user, exp)) = verify_session_token(state, &tok, now_unix_secs()) {
            return Some((user, Some(exp)));
        }
    }
    if let Some((u, p)) = parse_basic_auth(headers) {
        if verify_credentials(state, &u, &p) {
            return Some((u, None));
        }
    }
    None
}

fn unauthorized_response() -> Response {
    json_with_no_store(
        StatusCode::UNAUTHORIZED,
        serde_json::json!({"error": "unauthorized"}),
    )
}

async fn web_auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let method = req.method();
    if (method == Method::GET && (path == "/" || path == "/api/auth/me"))
        || (method == Method::POST && (path == "/api/login" || path == "/api/logout"))
    {
        return next.run(req).await;
    }

    let client_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_default();

    if !is_web_auth_required_for(&state, &client_ip) {
        return next.run(req).await;
    }

    if resolve_authenticated_user(&state, req.headers()).is_some() {
        return next.run(req).await;
    }

    unauthorized_response()
}

async fn csrf_post_middleware(req: Request<Body>, next: Next) -> Response {
    if req.method() == Method::POST {
        let hdr_matches = |name: &str| {
            req.headers().get(name).and_then(|v| v.to_str().ok()) == Some("1")
        };
        if !hdr_matches("X-XROUTER-CSRF") && !hdr_matches("X-COW-CSRF") {
            return json_with_no_store(
                StatusCode::FORBIDDEN,
                serde_json::json!({"error": "missing X-XROUTER-CSRF header"}),
            );
        }
    }
    next.run(req).await
}

async fn handle_index() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(WEB_UI_HTML))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn handle_status(State(state): State<Arc<AppState>>) -> Response {
    json_with_no_store(StatusCode::OK, build_web_status(&state))
}

#[derive(Deserialize, Default)]
struct EventsQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    action: String,
}

#[derive(Serialize)]
struct EventsResp {
    events: Vec<RouteEvent>,
}

async fn handle_events(
    State(state): State<Arc<AppState>>,
    Query(q): Query<EventsQuery>,
) -> Response {
    let events = state.events.list(&q.q, &q.action);
    json_with_no_store(StatusCode::OK, EventsResp { events })
}

#[derive(Deserialize)]
struct SetRuleReq {
    #[serde(default)]
    site: String,
    #[serde(default)]
    action: String,
}

async fn handle_set_rule(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SetRuleReq>,
) -> Response {
    match state.site_stat.set_site_rule(
        &req.site,
        &req.action,
        &state.config.direct_file,
        &state.config.proxy_file,
        &state.config.block_file,
    ) {
        Ok(site) => {
            state.pac.update_direct_list(&state.site_stat);
            state.dns.remove_domain(&site);
            json_with_no_store(
                StatusCode::OK,
                serde_json::json!({
                    "ok": true,
                    "site": site,
                    "action": req.action,
                }),
            )
        }
        Err(e) => json_with_no_store(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"error": e.to_string()}),
        ),
    }
}

#[derive(Deserialize)]
struct PreferParentReq {
    index: i32,
}

async fn handle_prefer_parent(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PreferParentReq>,
) -> Response {
    if state.parents.empty() {
        return json_with_no_store(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"error": "parent pool does not support selection"}),
        );
    }
    match state.parents.set_preferred(req.index) {
        Ok(()) => {
            state.dns.connections.clear();
            json_with_no_store(
                StatusCode::OK,
                serde_json::json!({"ok": true, "preferred": req.index}),
            )
        }
        Err(e) => json_with_no_store(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"error": e.to_string()}),
        ),
    }
}

async fn handle_reload(State(state): State<Arc<AppState>>) -> Response {
    state.reload_rules();
    json_with_no_store(StatusCode::OK, serde_json::json!({"ok": true}))
}

async fn handle_rulesets_update(State(state): State<Arc<AppState>>) -> Response {
    let timeout = crate::ruleset::ruleset_batch_timeout(state.rules.count());
    let (statuses, started) = match tokio::time::timeout(timeout, state.refresh_remote_rules()).await
    {
        Ok(res) => res,
        Err(_) => return json_with_no_store(
            StatusCode::GATEWAY_TIMEOUT,
            serde_json::json!({"ok": false, "error": "更新超时，已保留原规则"}),
        ),
    };

    if !started {
        return json_with_no_store(
            StatusCode::CONFLICT,
            serde_json::json!({
                "ok": false,
                "busy": true,
                "error": "规则集正在更新中，请稍候",
                "ruleSets": statuses,
            }),
        );
    }
    let failed = statuses.iter().filter(|s| s.remote && !s.last_error.is_empty()).count();
    json_with_no_store(
        StatusCode::OK,
        serde_json::json!({
            "ok": failed == 0,
            "failed": failed,
            "ruleSets": statuses,
        }),
    )
}

async fn handle_clear_dns_cache(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    state.dns.clear_cache();
    json_with_no_store(
        StatusCode::OK,
        serde_json::json!({
            "ok": true,
        }),
    )
}

async fn handle_reset_network(State(state): State<Arc<AppState>>) -> Response {
    state.reset_network_state();
    json_with_no_store(StatusCode::OK, serde_json::json!({"ok": true}))
}

async fn handle_clear_events(State(state): State<Arc<AppState>>) -> Response {
    state.events.clear();
    json_with_no_store(StatusCode::OK, serde_json::json!({"ok": true}))
}

#[derive(Deserialize, Default)]
struct ClearTempProxyReq {
    #[serde(default)]
    host: String,
}

async fn handle_clear_temp_proxy(
    State(state): State<Arc<AppState>>,
    body: axum::body::Bytes,
) -> Response {
    let req: ClearTempProxyReq = if body.is_empty() {
        ClearTempProxyReq::default()
    } else {
        serde_json::from_slice(&body).unwrap_or_default()
    };
    state.site_stat.clear_temp_proxy(req.host.trim());
    state.pac.update_direct_list(&state.site_stat);
    json_with_no_store(StatusCode::OK, serde_json::json!({"ok": true}))
}

async fn handle_reset_traffic(State(state): State<Arc<AppState>>) -> Response {
    state.traffic.reset();
    state.health.reset_counters();
    json_with_no_store(StatusCode::OK, serde_json::json!({"ok": true}))
}

#[derive(Deserialize, Default)]
struct FaultsQuery {
    #[serde(default)]
    category: String,
}

async fn handle_faults(
    State(state): State<Arc<AppState>>,
    Query(q): Query<FaultsQuery>,
) -> Response {
    json_with_no_store(
        StatusCode::OK,
        serde_json::json!({
            "faults": state.faults.list(&q.category),
        }),
    )
}

async fn handle_clear_faults(State(state): State<Arc<AppState>>) -> Response {
    match state.faults.clear() {
        Ok(()) => json_with_no_store(StatusCode::OK, serde_json::json!({"ok": true})),
        Err(e) => json_with_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({"error": e.to_string()}),
        ),
    }
}

#[derive(Deserialize, Default)]
struct DiagnoseQuery {
    #[serde(default)]
    target: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    port: String,
    #[serde(default)]
    network: String,
}

async fn handle_diagnose(
    State(state): State<Arc<AppState>>,
    Query(q): Query<DiagnoseQuery>,
) -> Response {
    let raw_target = if !q.target.trim().is_empty() {
        q.target
    } else {
        q.host
    };
    match diagnose_route(&state, &raw_target, &q.port, &q.network) {
        Ok(diag) => json_with_no_store(StatusCode::OK, diag),
        Err(e) => json_with_no_store(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"error": e.to_string()}),
        ),
    }
}

#[derive(Deserialize, Default)]
struct LoginReq {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

async fn handle_auth_me(
    State(state): State<Arc<AppState>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Response {
    let client_ip = connect_info
        .map(|Extension(ci)| ci.0.ip().to_string())
        .unwrap_or_default();
    let required = is_web_auth_required_for(&state, &client_ip);
    let session_ttl_sec = state.config.web_session_ttl.as_secs();

    if !required {
        return json_with_no_store(
            StatusCode::OK,
            serde_json::json!({
                "authRequired": false,
                "authenticated": true,
                "username": "",
                "sessionTtlSec": session_ttl_sec,
                "expiresAt": serde_json::Value::Null,
            }),
        );
    }

    match resolve_authenticated_user(&state, &headers) {
        Some((user, exp)) => json_with_no_store(
            StatusCode::OK,
            serde_json::json!({
                "authRequired": true,
                "authenticated": true,
                "username": user,
                "sessionTtlSec": session_ttl_sec,
                "expiresAt": exp,
            }),
        ),
        None => json_with_no_store(
            StatusCode::OK,
            serde_json::json!({
                "authRequired": true,
                "authenticated": false,
                "username": "",
                "sessionTtlSec": session_ttl_sec,
                "expiresAt": serde_json::Value::Null,
            }),
        ),
    }
}

async fn handle_login(
    State(state): State<Arc<AppState>>,
    Extension(limiter): Extension<Arc<LoginRateLimiter>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    uri: Uri,
    Json(req): Json<LoginReq>,
) -> Response {
    let client_ip = connect_info
        .map(|Extension(ci)| ci.0.ip().to_string())
        .unwrap_or_default();
    let ttl_secs = state.config.web_session_ttl.as_secs().max(1);

    if !is_web_auth_required_for(&state, &client_ip) {
        return json_with_no_store(
            StatusCode::OK,
            serde_json::json!({
                "ok": true,
                "authRequired": false,
                "username": "",
                "sessionTtlSec": ttl_secs,
            }),
        );
    }

    if limiter.is_limited(&client_ip) {
        return json_with_no_store(
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({"error": "too many failed login attempts, try again later"}),
        );
    }

    let user = req.username.trim();
    if !verify_credentials(&state, user, &req.password) {
        limiter.record_failure(&client_ip);
        return json_with_no_store(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({"error": "invalid username or password"}),
        );
    }

    limiter.record_success(&client_ip);
    let (token, exp) = issue_session_token(&state, user, now_unix_secs());
    let secure_attr = if is_request_https(&headers, &uri) {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{WEB_SESSION_COOKIE}={token}; Max-Age={ttl_secs}; Path=/; HttpOnly; SameSite=Lax{secure_attr}"
    );
    let mut resp = json_with_no_store(
        StatusCode::OK,
        serde_json::json!({
            "ok": true,
            "username": user,
            "sessionTtlSec": ttl_secs,
            "expiresAt": exp,
        }),
    );
    if let Ok(hv) = header::HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

async fn handle_logout(headers: HeaderMap, uri: Uri) -> Response {
    let secure_attr = if is_request_https(&headers, &uri) {
        "; Secure"
    } else {
        ""
    };
    let cookie =
        format!("{WEB_SESSION_COOKIE}=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax{secure_attr}");
    let mut resp = json_with_no_store(StatusCode::OK, serde_json::json!({"ok": true}));
    if let Ok(hv) = header::HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

pub fn build_web_router(state: Arc<AppState>) -> Router {
    let limiter = Arc::new(LoginRateLimiter::default());
    Router::new()
        .route("/", get(handle_index))
        .route("/api/auth/me", get(handle_auth_me))
        .route("/api/login", post(handle_login))
        .route("/api/logout", post(handle_logout))
        .route("/api/status", get(handle_status))
        .route("/api/events", get(handle_events))
        .route("/api/rule", post(handle_set_rule))
        .route("/api/parent/prefer", post(handle_prefer_parent))
        .route("/api/reload", post(handle_reload))
        .route("/api/rulesets/update", post(handle_rulesets_update))
        .route("/api/reset-network", post(handle_reset_network))
        .route("/api/clear-events", post(handle_clear_events))
        .route("/api/clear-temp-proxy", post(handle_clear_temp_proxy))
        .route("/api/reset-traffic", post(handle_reset_traffic))
        .route("/api/faults", get(handle_faults))
        .route("/api/clear-faults", post(handle_clear_faults))
        .route("/api/dns/clear-cache", post(handle_clear_dns_cache))
        .route("/api/diagnose", get(handle_diagnose))
        .layer(middleware::from_fn(csrf_post_middleware))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            web_auth_middleware,
        ))
        .layer(Extension(limiter))
        .with_state(state)
}

pub async fn serve_web_dashboard(
    state: Arc<AppState>,
    addr: String,
    mut shutdown: watch::Receiver<bool>,
) {
    if !is_loopback_listen(&addr) && state.config.web_auth.is_empty() && !state.auth.required {
        tracing::error!(
            "WARNING: webAddr {addr} is non-loopback without webAuth; configure web.auth = user:pass to protect dashboard"
        );
    }

    let ln = match TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("web dashboard bind {addr} failed: {e}");
            return;
        }
    };
    tracing::info!("xRouter {} web dashboard listening on http://{addr}", crate::VERSION);

    let health = Arc::clone(&state.health);
    let app = build_web_router(state).into_make_service_with_connect_info::<SocketAddr>();
    let server = axum::serve(ln, app).with_graceful_shutdown(async move {
        let _ = shutdown.changed().await;
    });
    tokio::select! {
        result = std::future::IntoFuture::into_future(server) => {
            if let Err(e) = result {
                tracing::error!("web dashboard server error: {e}");
            }
        }
        _ = health.monitor.run() => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn test_web_session_token_issue_verify_expire_and_password_rotation() {
        let mut cfg = Config {
            stat_file: String::new(),
            direct_file: String::new(),
            proxy_file: String::new(),
            block_file: String::new(),
            fault_file: String::new(),
            web_auth: "admin:s3cr3t".to_string(),
            web_session_ttl: Duration::from_secs(7 * 86_400),
            ..Config::default()
        };
        let state = AppState::build(cfg.clone()).unwrap();
        let now = 1_700_000_000i64;
        let (tok, exp) = issue_session_token(&state, "admin", now);
        assert_eq!(exp, now + 7 * 86_400);

        // Valid within 7 days (e.g. +6 days)
        let verified = verify_session_token(&state, &tok, now + 6 * 86_400);
        assert_eq!(verified, Some(("admin".to_string(), exp)));

        // Expired at exactly exp
        assert_eq!(verify_session_token(&state, &tok, exp), None);

        // Tampered token rejected
        let mut tampered = tok.clone();
        tampered.push('x');
        assert_eq!(verify_session_token(&state, &tampered, now + 10), None);

        // Password change invalidates existing token immediately
        cfg.web_auth = "admin:new_secret".to_string();
        let rotated_state = AppState::build(cfg).unwrap();
        assert_eq!(verify_session_token(&rotated_state, &tok, now + 10), None);
    }

    #[test]
    fn test_extract_session_cookie() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            header::COOKIE,
            header::HeaderValue::from_static("foo=bar; xrouter_session=abc.def; baz=1"),
        );
        assert_eq!(extract_session_cookie(&hdrs).as_deref(), Some("abc.def"));
    }
}
