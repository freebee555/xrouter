pub mod diagnose;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::observability::events::RouteEvent;
use crate::observability::faults::FaultEntry;
use crate::observability::health::RuntimeMetricsSnapshot;
use crate::observability::traffic::TrafficSnapshot;
use crate::route::sitestat::{StatsSummary, TempBlockedEntry};
use crate::ruleset::RuleSetStatus;
use crate::state::AppState;
use crate::upstream::ParentStatus;
use crate::web::diagnose::diagnose_route;

const WEB_UI_HTML: &[u8] = include_bytes!("../../web_ui.html");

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
    #[serde(rename = "tempBlocked")]
    pub temp_blocked: Vec<TempBlockedEntry>,
    #[serde(rename = "userDirect")]
    pub user_direct: Vec<String>,
    #[serde(rename = "userBlocked")]
    pub user_blocked: Vec<String>,
    #[serde(rename = "ruleSets")]
    pub rule_sets: Vec<RuleSetStatus>,
    #[serde(rename = "statsSummary")]
    pub stats_summary: StatsSummary,
    pub traffic: TrafficSnapshot,
    pub runtime: RuntimeMetricsSnapshot,
    pub faults: Vec<FaultEntry>,
    #[serde(rename = "configFiles")]
    pub config_files: HashMap<&'static str, String>,
}

pub fn format_go_duration(d: Duration) -> String {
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
    let (user_direct, user_blocked) = state
        .site_stat
        .get_user_rule_lists(&state.config.direct_file, &state.config.blocked_file);
    let faults = state.faults.list("");
    let runtime = state.health.snapshot(faults.len());

    let mut config_files = HashMap::new();
    config_files.insert("rcFile", state.config.rc_file.clone());
    config_files.insert("directFile", state.config.direct_file.clone());
    config_files.insert("blockedFile", state.config.blocked_file.clone());
    config_files.insert("statFile", state.config.stat_file.clone());
    config_files.insert("faultFile", state.config.fault_file.clone());

    WebStatusResponse {
        version: crate::VERSION,
        uptime_sec: state.start_time.elapsed().as_secs() as i64,
        listen_addrs,
        always_proxy: state.config.always_proxy,
        race_delay: format_go_duration(state.config.race_delay),
        dial_timeout: format_go_duration(state.timeouts.dial_timeout()),
        read_timeout: format_go_duration(state.timeouts.read_timeout()),
        network_bad: state.timeouts.network_bad(),
        estimate_target: state.config.estimate_target.clone(),
        estimate_fail_cnt: state.timeouts.fail_count(),
        active_clients: state.health.active_cli(),
        parents: state.parents.statuses(),
        temp_blocked: state.site_stat.get_temp_blocked_list(),
        user_direct,
        user_blocked,
        rule_sets: state.rules.statuses(),
        stats_summary: state.site_stat.get_stats_summary(),
        traffic: state.traffic.snapshot(),
        runtime,
        faults,
        config_files,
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

fn unauthorized_response() -> Response {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(header::WWW_AUTHENTICATE, r#"Basic realm="xRouter Dashboard""#)
        .body(Body::from("Unauthorized"))
        .unwrap_or_else(|_| StatusCode::UNAUTHORIZED.into_response())
}

async fn web_auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if !state.config.web_auth.is_empty() {
        let Some((expected_user, expected_pass)) = state.config.web_auth.split_once(':') else {
            return unauthorized_response();
        };
        let Some((u, p)) = parse_basic_auth(req.headers()) else {
            return unauthorized_response();
        };
        if !ct_eq(&u, expected_user) || !ct_eq(&p, expected_pass) {
            return unauthorized_response();
        }
        return next.run(req).await;
    }

    if state.auth.required {
        let client_ip = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip().to_string())
            .unwrap_or_default();
        if client_ip.is_empty() || !state.auth.auth_ip(&client_ip) {
            let Some((u, p)) = parse_basic_auth(req.headers()) else {
                return unauthorized_response();
            };
            if !state.auth.auth_user_passwd_raw(&u, &p, None, None) {
                return unauthorized_response();
            }
        }
    }

    next.run(req).await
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
        &state.config.blocked_file,
    ) {
        Ok(site) => {
            state.pac.update_direct_list(&state.site_stat);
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
        Ok(()) => json_with_no_store(
            StatusCode::OK,
            serde_json::json!({"ok": true, "preferred": req.index}),
        ),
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
    let (statuses, started) = match tokio::time::timeout(timeout, state.rules.try_update_all(true)).await
    {
        Ok(res) => res,
        Err(_) => (state.rules.statuses(), false),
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
    json_with_no_store(
        StatusCode::OK,
        serde_json::json!({
            "ok": true,
            "ruleSets": statuses,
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
struct ClearTempBlockedReq {
    #[serde(default)]
    host: String,
}

async fn handle_clear_temp_blocked(
    State(state): State<Arc<AppState>>,
    body: axum::body::Bytes,
) -> Response {
    let req: ClearTempBlockedReq = if body.is_empty() {
        ClearTempBlockedReq::default()
    } else {
        serde_json::from_slice(&body).unwrap_or_default()
    };
    state.site_stat.clear_temp_blocked(req.host.trim());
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

pub fn build_web_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(handle_index))
        .route("/api/status", get(handle_status))
        .route("/api/events", get(handle_events))
        .route("/api/rule", post(handle_set_rule))
        .route("/api/parent/prefer", post(handle_prefer_parent))
        .route("/api/reload", post(handle_reload))
        .route("/api/rulesets/update", post(handle_rulesets_update))
        .route("/api/reset-network", post(handle_reset_network))
        .route("/api/clear-events", post(handle_clear_events))
        .route("/api/clear-temp-blocked", post(handle_clear_temp_blocked))
        .route("/api/reset-traffic", post(handle_reset_traffic))
        .route("/api/faults", get(handle_faults))
        .route("/api/clear-faults", post(handle_clear_faults))
        .route("/api/diagnose", get(handle_diagnose))
        .layer(middleware::from_fn(csrf_post_middleware))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            web_auth_middleware,
        ))
        .with_state(state)
}

pub async fn serve_web_dashboard(
    state: Arc<AppState>,
    addr: String,
    mut shutdown: watch::Receiver<bool>,
) {
    if !is_loopback_listen(&addr) && state.config.web_auth.is_empty() && !state.auth.required {
        tracing::error!(
            "WARNING: webAddr {addr} is non-loopback without webAuth; configure webAuth = user:pass to protect dashboard"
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

    let app = build_web_router(state).into_make_service_with_connect_info::<SocketAddr>();
    let server = axum::serve(ln, app).with_graceful_shutdown(async move {
        let _ = shutdown.changed().await;
    });
    if let Err(e) = server.await {
        tracing::error!("web dashboard server error: {e}");
    }
}
