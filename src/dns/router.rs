use crate::config::{DnsConfig, DnsServerConfig};
use crate::route::decision::{decide_initial_route, RouteMode};
use crate::state::AppState;
use crate::url::{host_to_domain, Url};
pub use crate::url::is_local_or_private_domain;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsUpstreamGroup {
    Direct,
    Proxy,
    Default,
    Block,
}

impl DnsUpstreamGroup {
    pub fn as_str(&self) -> &'static str {
        match self {
            DnsUpstreamGroup::Direct => "direct",
            DnsUpstreamGroup::Proxy => "proxy",
            DnsUpstreamGroup::Default => "default",
            DnsUpstreamGroup::Block => "block",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRoutePlan {
    pub group: DnsUpstreamGroup,
    pub reason: String,
    pub rule_proxy_name: String,
    pub route_cache_key: String,
    pub cache_generation: u64,
}

pub fn decide_dns_route(state: &AppState, qname: &str) -> DnsRoutePlan {
    let cache_generation = state.dns.cache.generation();
    let norm = qname.trim().trim_end_matches('.').to_ascii_lowercase();
    let url = Url {
        host_port: norm.clone(),
        host: norm.clone(),
        port: String::new(),
        domain: host_to_domain(&norm),
        path: String::new(),
    };
    let has_parent = !state.parents.empty();
    let vc = state.site_stat.peek_visit_cnt(Some(&url), has_parent);
    let decision = decide_initial_route(
        Some(&url),
        Some(&vc),
        &state.site_stat,
        &state.rules,
        state.config.always_proxy,
        has_parent,
        "udp",
        true,
    );

    match decision.mode {
        RouteMode::Block => DnsRoutePlan {
            cache_generation,
            group: DnsUpstreamGroup::Block,
            reason: decision.reason,
            rule_proxy_name: String::new(),
            route_cache_key: "block".into(),
        },
        RouteMode::ProxyOnly | RouteMode::ProxyWithDirectFallback => {
            // Named routes can use a "follow" resolver in either the proxy
            // group or its default fallback. Keep their answers separate.
            let cache_key = if !decision.proxy_name.is_empty() {
                format!("proxy:{}", decision.proxy_name)
            } else {
                "proxy".to_string()
            };
            DnsRoutePlan {
                cache_generation,
                group: DnsUpstreamGroup::Proxy,
                reason: decision.reason,
                rule_proxy_name: decision.proxy_name,
                route_cache_key: cache_key,
            }
        }
        RouteMode::Direct => {
            let explicit_direct = decision.reason == "always-direct"
                || decision.reason == "private-ip"
                || decision.reason == "local-domain"
                || decision.reason.starts_with("ruleset:")
                || vc.is_confirmed_direct();
            if explicit_direct {
                DnsRoutePlan {
                    cache_generation,
                    group: DnsUpstreamGroup::Direct,
                    reason: decision.reason,
                    rule_proxy_name: String::new(),
                    route_cache_key: "direct".into(),
                }
            } else {
                DnsRoutePlan {
                    cache_generation,
                    group: DnsUpstreamGroup::Default,
                    reason: decision.reason,
                    rule_proxy_name: String::new(),
                    route_cache_key: "default".into(),
                }
            }
        }
    }
}

/// Selects upstream DNS servers strictly preventing DNS leaks:
/// - `Proxy` NEVER falls back to `direct` (only `proxy` -> `default`).
/// - `Direct` uses `direct` -> `default`.
/// - `Default` uses `default`, then `proxy` (if `always_proxy`), else `direct`.
pub fn select_servers_for_plan<'a>(
    dns_cfg: &'a DnsConfig,
    plan: &DnsRoutePlan,
    always_proxy: bool,
) -> (&'a [DnsServerConfig], &'static str) {
    match plan.group {
        DnsUpstreamGroup::Block => (&[], "block"),
        DnsUpstreamGroup::Direct => {
            if !dns_cfg.servers.direct.is_empty() {
                (&dns_cfg.servers.direct, "direct")
            } else if !dns_cfg.servers.default.is_empty() {
                (&dns_cfg.servers.default, "default")
            } else {
                (&[], "direct")
            }
        }
        DnsUpstreamGroup::Proxy => {
            if !dns_cfg.servers.proxy.is_empty() {
                (&dns_cfg.servers.proxy, "proxy")
            } else if !dns_cfg.servers.default.is_empty() {
                (&dns_cfg.servers.default, "default")
            } else {
                (&[], "proxy")
            }
        }
        DnsUpstreamGroup::Default => {
            if !dns_cfg.servers.default.is_empty() {
                (&dns_cfg.servers.default, "default")
            } else if always_proxy {
                if !dns_cfg.servers.proxy.is_empty() {
                    (&dns_cfg.servers.proxy, "proxy")
                } else {
                    (&[], "default")
                }
            } else if !dns_cfg.servers.direct.is_empty() {
                (&dns_cfg.servers.direct, "direct")
            } else {
                (&dns_cfg.servers.proxy, "proxy")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, DnsProto, ParentKind, ParentProxyConfig, RuleAction, RuleSetConfig};

    fn test_dns_srv(addr: &str, detour: &str) -> DnsServerConfig {
        DnsServerConfig {
            proto: DnsProto::Udp,
            raw_address: addr.into(),
            host: "1.1.1.1".into(),
            port: 53,
            path: String::new(),
            server_name: String::new(),
            detour: detour.into(),
            strategy: crate::config::DnsStrategy::Default,
        }
    }

    #[test]
    fn test_dns_router_strict_anti_leak() {
        let dir = std::env::temp_dir().join(format!("xrouter_dns_rt_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let direct_f = dir.join("direct.sites");
        let proxy_f = dir.join("proxy.sites");
        let block_f = dir.join("block.sites");
        let ads_f = dir.join("ads.json");
        let google_f = dir.join("google.json");
        std::fs::write(&direct_f, "cn-manual.com\n").unwrap();
        std::fs::write(&proxy_f, "proxy-manual.com\n").unwrap();
        std::fs::write(&block_f, "manual-block.com\n").unwrap();
        std::fs::write(&ads_f, r#"{"version":2,"rules":[{"domain_suffix":["doubleclick.net"]}]}"#).unwrap();
        std::fs::write(&google_f, r#"{"version":2,"rules":[{"domain_suffix":["google.com"]}]}"#).unwrap();

        let mut cfg = Config {
            stat_file: String::new(),
            fault_file: String::new(),
            direct_file: direct_f.to_string_lossy().into_owned(),
            proxy_file: proxy_f.to_string_lossy().into_owned(),
            block_file: block_f.to_string_lossy().into_owned(),
            parents: vec![ParentProxyConfig {
                name: String::new(),
                order: 0,
                kind: ParentKind::Socks5,
                server: "127.0.0.1:1080".into(),
                user: String::new(),
                passwd: String::new(),
            }],
            named_parents: vec![ParentProxyConfig {
                name: "proxy2".into(),
                order: 2,
                kind: ParentKind::Socks5,
                server: "127.0.0.1:1182".into(),
                user: String::new(),
                passwd: String::new(),
            }],
            rule_sets: vec![
                RuleSetConfig {
                    name: "ads".into(),
                    action: RuleAction::block(),
                    format: "json".into(),
                    source: ads_f.to_string_lossy().into_owned(),
                    remote: false,
                },
                RuleSetConfig {
                    name: "google".into(),
                    action: RuleAction("proxy2".into()),
                    format: "json".into(),
                    source: google_f.to_string_lossy().into_owned(),
                    remote: false,
                },
            ],
            ..Config::default()
        };
        cfg.dns.enabled = true;
        cfg.dns.servers.direct = vec![test_dns_srv("udp://223.5.5.5:53", "direct")];
        // Leave proxy & default empty to verify strict non-leak fallback
        let state = AppState::build(cfg).unwrap();
        // Check the two rulesets used by these routing assertions.
        let sets = state.rules.statuses();
        assert_eq!(sets.len(), 2);
        assert!(sets.iter().all(|s| s.loaded && s.rule_count > 0 && s.last_error.is_empty()));

        assert_eq!(decide_dns_route(&state, "ad.doubleclick.net").group, DnsUpstreamGroup::Block);
        assert_eq!(decide_dns_route(&state, "manual-block.com").group, DnsUpstreamGroup::Block);
        assert_eq!(decide_dns_route(&state, "cn-manual.com").group, DnsUpstreamGroup::Direct);
        let local_plan = decide_dns_route(&state, "printer.local");
        assert_eq!(local_plan.group, DnsUpstreamGroup::Direct);
        assert_eq!(local_plan.reason, "local-domain");
        assert_eq!(decide_dns_route(&state, "router.lan").group, DnsUpstreamGroup::Direct);
        assert_eq!(decide_dns_route(&state, "proxy-manual.com").group, DnsUpstreamGroup::Proxy);
        // No built-in hardcoded proxy/direct domains (unlisted goes to Default)
        assert_eq!(decide_dns_route(&state, "youtube.com").group, DnsUpstreamGroup::Default);
        assert_eq!(decide_dns_route(&state, "bilibili.com").group, DnsUpstreamGroup::Default);

        let g_plan = decide_dns_route(&state, "www.google.com");
        assert_eq!(g_plan.group, DnsUpstreamGroup::Proxy);
        assert_eq!(g_plan.rule_proxy_name, "proxy2");
        // Strict anti-leak: Proxy plan must NEVER fall back to direct servers!
        let (srvs, _) = select_servers_for_plan(&state.config.dns, &g_plan, state.config.always_proxy);
        assert!(srvs.is_empty());

        let unk = decide_dns_route(&state, "unknown-example.org");
        assert_eq!(unk.group, DnsUpstreamGroup::Default);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
