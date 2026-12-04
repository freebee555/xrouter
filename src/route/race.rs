use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::error::{CowError, Result};
use crate::observability::events::RouteEvent;
use crate::route::decision::{decide_initial_route, RouteDecision, RouteMode};
use crate::route::sitestat::VisitCnt;
use crate::route::timeout::{MAX_TIMEOUT, MIN_DIAL_TIMEOUT};
use crate::state::AppState;
use crate::upstream::socket::connect_tcp_with_mark;
use crate::upstream::UpstreamConn;
use crate::url::Url;

pub async fn connect_direct(
    state: &AppState,
    url: &Url,
    site_info: &Arc<VisitCnt>,
) -> Result<UpstreamConn> {
    let to = if site_info.always_direct() {
        MAX_TIMEOUT
    } else {
        let cur = state.timeouts.dial_timeout();
        if site_info.once_blocked() && cur >= crate::route::timeout::DEFAULT_DIAL_TIMEOUT {
            MIN_DIAL_TIMEOUT
        } else if site_info.as_direct() {
            MAX_TIMEOUT
        } else {
            cur
        }
    };

    let stream = connect_tcp_with_mark(&url.host_port, to, state.config.tproxy_mark)
        .await
        .map_err(CowError::Io)?;

    Ok(UpstreamConn::new(
        Box::new(stream),
        url.host_port.clone(),
        "direct".to_string(),
        true,
        Arc::clone(site_info),
        Some(Arc::clone(&state.traffic)),
    ))
}

async fn connect_default_parent(
    state: &AppState,
    url: &Url,
    site_info: &Arc<VisitCnt>,
) -> Result<UpstreamConn> {
    let (stream, label) = state
        .parents
        .connect(
            url,
            state.config.tproxy_mark,
            &state.timeouts,
            &state.faults,
        )
        .await?;
    Ok(UpstreamConn::new(
        stream,
        url.host_port.clone(),
        label,
        false,
        Arc::clone(site_info),
        Some(Arc::clone(&state.traffic)),
    ))
}

async fn connect_rule_parent(
    state: &AppState,
    proxy_name: &str,
    url: &Url,
    site_info: &Arc<VisitCnt>,
) -> Result<UpstreamConn> {
    let (stream, label) = state
        .parents
        .connect_rule_proxy(
            proxy_name,
            url,
            state.config.tproxy_mark,
            &state.timeouts,
            &state.faults,
        )
        .await?;
    Ok(UpstreamConn::new(
        stream,
        url.host_port.clone(),
        label,
        false,
        Arc::clone(site_info),
        Some(Arc::clone(&state.traffic)),
    ))
}

/// Staggered direct-first / parent-race connect.
pub async fn race_connect(
    state: &Arc<AppState>,
    url: &Url,
    site_info: &Arc<VisitCnt>,
) -> (Result<UpstreamConn>, &'static str) {
    let mut delay = state.config.race_delay;
    if site_info.once_blocked() && delay > Duration::from_millis(250) {
        delay /= 2;
    }

    let st1 = Arc::clone(state);
    let url1 = url.clone();
    let vc1 = Arc::clone(site_info);
    let mut direct_fut = Box::pin(async move { connect_direct(&st1, &url1, &vc1).await });

    tokio::select! {
        res = &mut direct_fut => {
            if res.is_ok() {
                return (res, "race-direct");
            }
            if let Ok(pconn) = connect_default_parent(state, url, site_info).await {
                state.site_stat.temp_blocked(url, !state.parents.empty());
                return (Ok(pconn), "direct-fallback");
            }
            return (res, "race-failed");
        }
        _ = tokio::time::sleep(delay) => {}
    }

    let st2 = Arc::clone(state);
    let url2 = url.clone();
    let vc2 = Arc::clone(site_info);
    let mut parent_fut = Box::pin(async move { connect_default_parent(&st2, &url2, &vc2).await });

    tokio::select! {
        dres = &mut direct_fut => {
            if dres.is_ok() {
                return (dres, "race-direct");
            }
            match parent_fut.await {
                Ok(pconn) => {
                    state.site_stat.temp_blocked(url, !state.parents.empty());
                    (Ok(pconn), "direct-fallback")
                }
                Err(_) => (dres, "race-failed"),
            }
        }
        pres = &mut parent_fut => {
            if pres.is_ok() {
                // Note: dropping direct_fut cancels pending direct dial cleanly; also check if direct had already failed?
                // In async Rust, dropping the future cancels in-flight connect cleanly without leaking a socket.
                return (pres, "race-proxy");
            }
            let dres = direct_fut.await;
            if dres.is_ok() {
                (dres, "race-direct")
            } else {
                (dres, "race-failed")
            }
        }
    }
}

pub async fn route_connect_with_meta(
    state: &Arc<AppState>,
    url: &Url,
    site_info: &Arc<VisitCnt>,
    protocol: &str,
    client_ip: &str,
) -> Result<(UpstreamConn, RouteDecision)> {
    let start = Instant::now();
    let has_parent = !state.parents.empty();
    let decision = decide_initial_route(
        Some(url),
        Some(site_info),
        &state.site_stat,
        &state.rules,
        state.config.always_proxy,
        has_parent,
        "tcp",
        false,
    );

    let is_retry_proto = protocol == "SOCKS5-RETRY" || protocol == "TPROXY-RETRY";
    let mut action: &str;
    let mut reason: String = decision.reason.clone();

    let res: Result<UpstreamConn> = match decision.mode {
        RouteMode::Block => {
            state.traffic.inc_blocked();
            action = "blocked";
            Err(CowError::BlockedByRule)
        }
        RouteMode::ProxyOnly => {
            action = if is_retry_proto { "retry-proxy" } else { "proxy" };
            if !decision.proxy_name.is_empty() {
                connect_rule_parent(state, &decision.proxy_name, url, site_info).await
            } else {
                connect_default_parent(state, url, site_info).await
            }
        }
        RouteMode::ProxyWithDirectFallback => {
            action = if is_retry_proto { "retry-proxy" } else { "proxy" };
            match connect_default_parent(state, url, site_info).await {
                Ok(c) => Ok(c),
                Err(_) => {
                    action = "direct";
                    reason = "blocked-fallback-direct".to_string();
                    connect_direct(state, url, site_info).await
                }
            }
        }
        RouteMode::Direct => {
            if decision.reason == "always-direct"
                || decision.reason == "no-parent"
                || decision.reason.starts_with("ruleset:")
            {
                action = "direct";
                connect_direct(state, url, site_info).await
            } else if !state.config.race_delay.is_zero() && !site_info.is_confirmed_direct() {
                let (r, r_reason) = race_connect(state, url, site_info).await;
                reason = r_reason.to_string();
                action = match r_reason {
                    "race-direct" => "race-direct",
                    "race-proxy" | "direct-fallback" => "race-proxy",
                    _ => "failed",
                };
                r
            } else {
                match connect_direct(state, url, site_info).await {
                    Ok(c) => {
                        action = "direct";
                        reason = if site_info.is_confirmed_direct() {
                            "confirmed-direct".to_string()
                        } else {
                            "direct".to_string()
                        };
                        Ok(c)
                    }
                    Err(d_err) => {
                        if let Ok(pc) = connect_default_parent(state, url, site_info).await {
                            state.site_stat.temp_blocked(url, has_parent);
                            action = "proxy";
                            reason = "direct-fallback".to_string();
                            Ok(pc)
                        } else {
                            action = "failed";
                            reason = "direct-and-proxy-failed".to_string();
                            Err(d_err)
                        }
                    }
                }
            }
        }
    };

    if !protocol.is_empty() {
        let mut ev = RouteEvent {
            protocol: protocol.to_string(),
            host: url.host.clone(),
            host_port: url.host_port.clone(),
            domain: url.domain.clone(),
            client: client_ip.to_string(),
            action: action.to_string(),
            reason,
            duration_ms: start.elapsed().as_millis() as i64,
            ..Default::default()
        };
        match &res {
            Ok(conn) => {
                ev.upstream = conn.upstream_key.clone();
            }
            Err(CowError::BlockedByRule) => {
                ev.action = "blocked".to_string();
            }
            Err(e) => {
                ev.action = "failed".to_string();
                ev.error = e.to_string();
            }
        }
        state.events.record(ev);
    }

    res.map(|conn| (conn, decision))
}

pub fn describe_route_failure(
    state: &AppState,
    url: &Url,
    site_info: &Arc<VisitCnt>,
) -> String {
    let has_parent = !state.parents.empty();
    let decision = decide_initial_route(
        Some(url),
        Some(site_info),
        &state.site_stat,
        &state.rules,
        state.config.always_proxy,
        has_parent,
        "tcp",
        true,
    );
    if decision.mode == RouteMode::ProxyOnly && !decision.proxy_name.is_empty() {
        return format!(
            "Parent proxy ({}) connection failed, matched by {}.",
            decision.proxy_name, decision.reason
        );
    }
    if state.config.always_proxy {
        return "Parent proxy connection failed, always use parent proxy.".to_string();
    }
    if site_info.as_blocked() && has_parent {
        if site_info.always_blocked() {
            return "Parent proxy connection failed, always blocked site.".to_string();
        }
        if site_info.as_temp_blocked() {
            return "Parent proxy connection failed, temporarily blocked site.".to_string();
        }
        return "Parent proxy and direct connection failed, maybe blocked site.".to_string();
    }
    if !has_parent {
        return "Direct connection failed, no parent proxy.".to_string();
    }
    if site_info.always_direct() {
        return "Direct connection failed, always direct site.".to_string();
    }
    "Direct and parent proxy connection failed, maybe blocked site.".to_string()
}
