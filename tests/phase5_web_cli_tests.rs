use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use xrouter::cli::check::run_config_check;
use xrouter::cli::doctor::{
    parse_policy_routing_output, parse_proc_status_cap_eff, run_doctor, DoctorOptions,
};
use xrouter::config::{Config, ListenConfig};
use xrouter::observability::events::RouteEvent;
use xrouter::state::AppState;
use xrouter::url::parse_request_uri;
use xrouter::web::build_web_router;
use tokio::net::TcpListener;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("xrouter-phase5-{tag}-{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn start_test_web(state: Arc<AppState>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let app = build_web_router(state).into_make_service_with_connect_info::<SocketAddr>();
    let h = tokio::spawn(async move {
        let _ = axum::serve(ln, app).await;
    });
    (addr, h)
}

async fn get_json(client: &reqwest::Client, url: &str, auth_hdr: &str) -> (u16, serde_json::Value) {
    let resp = client
        .get(url)
        .header("Authorization", auth_hdr)
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, val)
}

async fn post_json(
    client: &reqwest::Client,
    url: &str,
    auth_hdr: &str,
    body: serde_json::Value,
) -> (u16, serde_json::Value) {
    let resp = client
        .post(url)
        .header("Authorization", auth_hdr)
        .header("X-XROUTER-CSRF", "1")
        .header("Content-Type", "application/json")
        .body(serde_json::to_vec(&body).unwrap())
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, val)
}

#[tokio::test]
async fn test_web_auth_csrf_status_rule_diagnose_and_faults() {
    let dir = temp_dir("web");
    let direct_file = dir.join("direct.sites");
    let proxy_file = dir.join("proxy.sites");
    let block_file = dir.join("block.sites");
    let fault_file = dir.join("faults.json");

    let cfg = Config {
        rc_file: dir.join("rc").to_string_lossy().into_owned(),
        stat_file: String::new(),
        direct_file: direct_file.to_string_lossy().into_owned(),
        proxy_file: proxy_file.to_string_lossy().into_owned(),
        block_file: block_file.to_string_lossy().into_owned(),
        fault_file: fault_file.to_string_lossy().into_owned(),
        web_auth: "admin:s3cr3t".to_string(),
        listens: vec![ListenConfig::Http {
            addr: "127.0.0.1:7777".to_string(),
            addr_in_pac: String::new(),
        }],
        ..Config::default()
    };

    let state = AppState::build(cfg).unwrap();
    state.faults.record("dns", "example.com", "direct", "timeout");
    state.traffic.add("direct", true, 128, 256);
    state.events.record(RouteEvent {
        protocol: "tcp".to_string(),
        host: "example.com".to_string(),
        host_port: "example.com:443".to_string(),
        action: "direct".to_string(),
        reason: "direct-ok".to_string(),
        upstream: "direct".to_string(),
        ..Default::default()
    });
    let tb_url = parse_request_uri("temp-proxy.example.com:443").unwrap();
    state.site_stat.mark_temp_proxy(&tb_url, true);

    let (addr, _srv) = start_test_web(Arc::clone(&state)).await;
    let base = format!("http://{addr}");
    let auth_hdr = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("admin:s3cr3t")
    );

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    // 1. Unauthenticated request must fail with 401, while /api/auth/me reports authRequired=true
    let r = client.get(format!("{base}/api/status")).send().await.unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED);

    let me_resp = client.get(format!("{base}/api/auth/me")).send().await.unwrap();
    assert_eq!(me_resp.status(), reqwest::StatusCode::OK);
    let me_bytes = me_resp.bytes().await.unwrap();
    let me_json: serde_json::Value = serde_json::from_slice(&me_bytes).unwrap();
    assert_eq!(me_json["authRequired"], true);
    assert_eq!(me_json["authenticated"], false);
    assert_eq!(me_json["sessionTtlSec"], 7 * 86_400);

    // 1b. POST /api/login issues 7-day HttpOnly session cookie, usable without Basic Auth
    let login_resp = client
        .post(format!("{base}/api/login"))
        .header("X-XROUTER-CSRF", "1")
        .header("Content-Type", "application/json")
        .body(r#"{"username":"admin","password":"s3cr3t"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), reqwest::StatusCode::OK);
    let set_cookie = login_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("xrouter_session="));
    assert!(set_cookie.contains("Max-Age=604800"));
    assert!(set_cookie.contains("HttpOnly"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

    let cookie_status = client
        .get(format!("{base}/api/status"))
        .header("Cookie", &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(cookie_status.status(), reqwest::StatusCode::OK);

    let logout_resp = client
        .post(format!("{base}/api/logout"))
        .header("X-XROUTER-CSRF", "1")
        .header("Cookie", &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(logout_resp.status(), reqwest::StatusCode::OK);
    let clear_cookie = logout_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(clear_cookie.contains("Max-Age=0"));

    // 2. GET / returns web_ui.html
    let r = client
        .get(format!("{base}/"))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::OK);
    let html = r.text().await.unwrap();
    assert!(html.contains("<!doctype html>") || html.contains("<html"));

    // 3. POST without X-COW-CSRF: 1 must return 403
    let r = client
        .post(format!("{base}/api/reload"))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);

    // 4. GET /api/status reports runtime metrics in camelCase
    let (code, status_json) = get_json(&client, &format!("{base}/api/status"), &auth_hdr).await;
    assert_eq!(code, 200);
    assert_eq!(status_json["version"], xrouter::VERSION);
    assert_eq!(status_json["listenAddrs"][0], "http://127.0.0.1:7777");
    assert!(status_json["statsSummary"].is_object());
    let resources = &status_json["runtime"]["resources"];
    assert!(resources["tokioTasks"].is_number());
    assert!(resources["tokioWorkers"].is_number());
    assert!(resources["sampleAgeMs"].is_number());
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    for key in ["rssBytes", "peakRssBytes", "threads", "openFds", "fdLimit"] {
        assert!(resources[key].as_u64().unwrap() > 0, "{key}");
    }
    assert!(status_json["configFiles"]["directFile"].is_string());
    assert!(status_json["configFiles"]["proxyFile"].is_string());
    assert!(status_json["configFiles"]["blockFile"].is_string());
    assert!(status_json["userBlock"].is_array());
    assert_eq!(status_json["faults"].as_array().unwrap().len(), 1);
    assert_eq!(status_json["tempProxy"].as_array().unwrap().len(), 1);

    // 5. POST /api/rule persists direct rule and reflects in /api/diagnose
    let (code, _) = post_json(
        &client,
        &format!("{base}/api/rule"),
        &auth_hdr,
        serde_json::json!({"site": "example.org", "action": "direct"}),
    )
    .await;
    assert_eq!(code, 200);
    let direct_txt = std::fs::read_to_string(&direct_file).unwrap();
    assert!(direct_txt.contains("example.org"));

    let (code, diag) = get_json(
        &client,
        &format!("{base}/api/diagnose?target=example.org:443"),
        &auth_hdr,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(diag["action"], "direct");
    assert_eq!(diag["reason"], "always-direct");
    assert_eq!(diag["port"], 443);

    // Reset rule back
    let (code, _) = post_json(
        &client,
        &format!("{base}/api/rule"),
        &auth_hdr,
        serde_json::json!({"site": "example.org", "action": "proxy"}),
    )
    .await;
    assert_eq!(code, 200);
    let proxy_txt = std::fs::read_to_string(&proxy_file).unwrap();
    assert!(proxy_txt.contains("example.org"));

    let (code, _) = post_json(
        &client,
        &format!("{base}/api/rule"),
        &auth_hdr,
        serde_json::json!({"site": "10.20.0.0/16", "action": "block"}),
    )
    .await;
    assert_eq!(code, 200);
    let block_txt = std::fs::read_to_string(&block_file).unwrap();
    assert!(block_txt.contains("10.20.0.0/16"));

    let (code, diag_cidr) = get_json(
        &client,
        &format!("{base}/api/diagnose?target=10.20.5.6:443"),
        &auth_hdr,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(diag_cidr["action"], "block");
    assert_eq!(diag_cidr["reason"], "user-block");

    let (code, status_blk) = get_json(&client, &format!("{base}/api/status"), &auth_hdr).await;
    assert_eq!(code, 200);
    assert_eq!(status_blk["statsSummary"]["userBlock"], 1);
    assert_eq!(status_blk["userBlock"][0], "10.20.0.0/16");

    let (code, _) = post_json(
        &client,
        &format!("{base}/api/rule"),
        &auth_hdr,
        serde_json::json!({"site": "10.20.0.0/16", "action": "reset"}),
    )
    .await;
    assert_eq!(code, 200);

    let (code, _) = post_json(
        &client,
        &format!("{base}/api/rule"),
        &auth_hdr,
        serde_json::json!({"site": "example.org", "action": "reset"}),
    )
    .await;
    assert_eq!(code, 200);

    // 6. Faults, events, temp-proxy, traffic reset
    let (code, faults_json) =
        get_json(&client, &format!("{base}/api/faults?category=dns"), &auth_hdr).await;
    assert_eq!(code, 200);
    assert_eq!(faults_json["faults"].as_array().unwrap().len(), 1);

    let (code, _) = post_json(
        &client,
        &format!("{base}/api/clear-faults"),
        &auth_hdr,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(state.faults.count(), 0);

    let (code, ev_json) = get_json(&client, &format!("{base}/api/events"), &auth_hdr).await;
    assert_eq!(code, 200);
    assert_eq!(ev_json["events"].as_array().unwrap().len(), 1);

    let (code, _) = post_json(
        &client,
        &format!("{base}/api/clear-events"),
        &auth_hdr,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(code, 200);
    assert!(state.events.list("", "").is_empty());

    let (code, _) = post_json(
        &client,
        &format!("{base}/api/clear-temp-proxy"),
        &auth_hdr,
        serde_json::json!({"host": "temp-proxy.example.com"}),
    )
    .await;
    assert_eq!(code, 200);
    assert!(state.site_stat.get_temp_proxy_list().is_empty());

    let (code, _) = post_json(
        &client,
        &format!("{base}/api/reset-traffic"),
        &auth_hdr,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(state.traffic.snapshot().direct_tx_bytes, 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_config_check_valid_and_invalid_cases() {
    let dir = temp_dir("check");
    let rc_ok = dir.join("rc_ok");
    std::fs::write(
        &rc_ok,
        "listen = 127.0.0.1:0\nproxy = socks5://127.0.0.1:1080\nalwaysProxy = true\n",
    )
    .unwrap();
    let rep_ok = run_config_check(&rc_ok.to_string_lossy());
    assert!(rep_ok.ok, "errors: {:?}", rep_ok.errors);
    assert_eq!(rep_ok.listeners, vec!["http://127.0.0.1:0"]);
    assert_eq!(rep_ok.parents, vec!["default#1=socks5://127.0.0.1:1080"]);

    let rc_bad = dir.join("rc_bad");
    std::fs::write(
        &rc_bad,
        "listen = 127.0.0.1:7777\nlisten = 127.0.0.1:7777\nalwaysProxy = true\n",
    )
    .unwrap();
    let rep_bad = run_config_check(&rc_bad.to_string_lossy());
    assert!(!rep_bad.ok);
    assert!(rep_bad.errors.len() >= 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_doctor_report_and_linux_parsers() {
    assert_eq!(
        parse_proc_status_cap_eff("Name:\tcow\nCapEff:\t0000000000001400\n"),
        Some(0x1400)
    );
    assert_eq!(parse_proc_status_cap_eff("Name:\tcow\n"), None);

    let (tbl, has_lo, has_fw) = parse_policy_routing_output(
        "32765: from all fwmark 0x1 lookup 100\n",
        "local default dev lo scope host\n",
        "chain prerouting { meta l4proto tcp tproxy to :12345 }\n",
    );
    assert_eq!(tbl, "100");
    assert!(has_lo);
    assert!(has_fw);

    let dir = temp_dir("doctor");
    let rc_path = dir.join("rc");
    std::fs::write(&rc_path, "listen = 127.0.0.1:0\n").unwrap();

    let rep = run_doctor(DoctorOptions {
        rc_file: rc_path.to_string_lossy().into_owned(),
        timeout: Duration::from_secs(2),
        target: "localhost:80".to_string(),
    })
    .await;
    assert_eq!(rep.version, xrouter::VERSION);
    assert!(rep.checks.iter().any(|c| c.name == "config" && c.status != "FAIL"));
    assert!(rep.checks.iter().any(|c| c.name == "listen:http://127.0.0.1:0"));

    let _ = std::fs::remove_dir_all(&dir);
}
