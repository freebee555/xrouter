use serde::{Deserialize, Serialize};

use crate::dns::router::{decide_dns_route, select_servers_for_plan, DnsUpstreamGroup};
use crate::dns::upstream::resolve_effective_detour;
use crate::error::{CowError, Result};
use crate::route::decision::{decide_initial_route, RouteMode};
use crate::ruleset::RuleSetMatchDetail;
use crate::state::AppState;
use crate::url::{join_host_port, parse_port_number, parse_request_uri};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteDiagnosis {
    pub target: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    pub port: u16,
    pub network: String,
    pub action: String,
    pub reason: String,
    #[serde(
        rename = "proxyName",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub proxy_name: String,
    pub upstream: String,
    #[serde(rename = "siteState")]
    pub site_state: String,
    #[serde(rename = "portAllowed")]
    pub port_allowed: bool,
    #[serde(rename = "wouldRace")]
    pub would_race: bool,
    #[serde(rename = "matchedSets")]
    pub matched_sets: Vec<RuleSetMatchDetail>,
    #[serde(rename = "dnsGroup", default, skip_serializing_if = "String::is_empty")]
    pub dns_group: String,
    #[serde(rename = "dnsUpstreams", default, skip_serializing_if = "Vec::is_empty")]
    pub dns_upstreams: Vec<String>,
}

pub fn diagnose_route(
    state: &AppState,
    raw_target: &str,
    port_str: &str,
    network: &str,
) -> Result<RouteDiagnosis> {
    let target = raw_target.trim();
    if target.is_empty() {
        return Err(CowError::Message("target is required".into()));
    }

    let net_lower = {
        let s = network.trim().to_ascii_lowercase();
        if s.is_empty() {
            "tcp".to_string()
        } else {
            s
        }
    };
    if net_lower != "tcp" && net_lower != "udp" {
        return Err(CowError::Message(format!(
            "invalid network {network:?} (expected tcp or udp)"
        )));
    }

    let mut url = parse_request_uri(target)
        .map_err(|_| CowError::Message(format!("invalid target {raw_target:?}")))?;
    if url.host.is_empty() {
        return Err(CowError::Message(format!("invalid target {raw_target:?}")));
    }

    let ps = port_str.trim();
    if !ps.is_empty() {
        parse_port_number(ps)?;
        url.port = ps.to_string();
        url.host_port = join_host_port(&url.host, ps);
    } else if url.port.is_empty() {
        url.port = "443".to_string();
        url.host_port = join_host_port(&url.host, "443");
    }

    let port_num = parse_port_number(&url.port)?;
    let has_parent = !state.parents.empty();
    let vc = state.site_stat.peek_visit_cnt(Some(&url), has_parent);
    let decision = decide_initial_route(
        Some(&url),
        Some(&vc),
        &state.site_stat,
        &state.rules,
        state.config.always_proxy,
        has_parent,
        &net_lower,
        true,
    );
    let matched_sets = state.rules.match_all(&url.host, port_num, &net_lower);

    let (action_str, upstream_str) = match decision.mode {
        RouteMode::Block => ("block".to_string(), "block".to_string()),
        RouteMode::Direct => ("direct".to_string(), "direct".to_string()),
        RouteMode::ProxyOnly => {
            let upstream = if !decision.proxy_name.is_empty() {
                match state.parents.resolve_rule_proxy(&decision.proxy_name) {
                    Ok(pwf) => format!(
                        "{} -> {}",
                        decision.proxy_name,
                        pwf.proxy.diagnosis_label()
                    ),
                    Err(e) => format!("unconfigured ({e})"),
                }
            } else {
                state.parents.default_diagnosis_upstream()
            };
            ("proxy".to_string(), upstream)
        }
        RouteMode::ProxyWithDirectFallback => (
            "proxy".to_string(),
            format!(
                "{} (fallback: direct)",
                state.parents.default_diagnosis_upstream()
            ),
        ),
    };

    let port_allowed = if net_lower == "udp" {
        state.config.udp_allowed_port.allows(port_num)
    } else {
        state.config.tunnel_allowed_port.contains(&url.port)
    };

    let would_race = net_lower == "tcp"
        && decision.mode == RouteMode::Direct
        && decision.reason != "always-direct"
        && decision.reason != "private-ip"
        && decision.reason != "local-domain"
        && decision.reason != "no-parent"
        && !decision.reason.starts_with("ruleset:")
        && !state.config.race_delay.is_zero()
        && !vc.is_confirmed_direct();

    let (dns_group, dns_upstreams) = if state.config.dns.enabled {
        let plan = decide_dns_route(state, &url.host);
        let (servers, selected_group) =
            select_servers_for_plan(&state.config.dns, &plan, state.config.always_proxy);
        let group_label = if plan.group == DnsUpstreamGroup::Block {
            "block".to_string()
        } else if selected_group != plan.group.as_str() {
            format!("{} -> {}", plan.group.as_str(), selected_group)
        } else {
            selected_group.to_string()
        };
        let upstreams = servers
            .iter()
            .map(|srv| {
                let eff = resolve_effective_detour(
                    srv,
                    plan.group,
                    &plan.rule_proxy_name,
                    state.config.always_proxy,
                    has_parent,
                );
                let eff_strategy = srv.effective_strategy(state.config.dns.strategy);
                if eff_strategy == crate::config::DnsStrategy::Default {
                    format!("{} (detour: {})", srv.raw_address, eff.label())
                } else {
                    format!(
                        "{} (detour: {}, strategy: {})",
                        srv.raw_address,
                        eff.label(),
                        eff_strategy.as_str()
                    )
                }
            })
            .collect();
        (group_label, upstreams)
    } else {
        (String::new(), Vec::new())
    };

    Ok(RouteDiagnosis {
        target: url.host_port,
        host: url.host,
        domain: url.domain,
        port: port_num,
        network: net_lower,
        action: action_str,
        reason: decision.reason,
        proxy_name: decision.proxy_name,
        upstream: upstream_str,
        site_state: state.site_stat.describe_visit_cnt(&vc, has_parent),
        port_allowed,
        would_race,
        matched_sets,
        dns_group,
        dns_upstreams,
    })
}
