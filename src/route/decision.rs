use std::sync::Arc;

use crate::config::is_proxy_rule_action;
use crate::route::sitestat::{SiteStat, VisitCnt};
use crate::ruleset::RuleManager;
use crate::url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteMode {
    Direct,
    ProxyOnly,
    ProxyWithDirectFallback,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision {
    pub mode: RouteMode,
    pub reason: String,
    pub proxy_name: String,
}

pub fn route_pool_key(host_port: &str, decision: &RouteDecision) -> String {
    match decision.mode {
        RouteMode::Direct => format!("{host_port}|direct"),
        RouteMode::ProxyOnly => {
            if decision.proxy_name.is_empty() {
                format!("{host_port}|proxy")
            } else {
                format!("{host_port}|proxy:{}", decision.proxy_name)
            }
        }
        RouteMode::ProxyWithDirectFallback => format!("{host_port}|proxy-fb"),
        RouteMode::Block => format!("{host_port}|block"),
    }
}

/// Shared routing policy for TCP/HTTP tunnels, SOCKS5 UDP associations, TPROXY, and DNS:
/// explicit block/direct/proxy > custom ruleSets > built-in private IP & local domain > alwaysProxy > learned stats.
#[allow(clippy::too_many_arguments)]
pub fn decide_initial_route(
    url: Option<&Url>,
    site_info: Option<&Arc<VisitCnt>>,
    site_stat: &SiteStat,
    rules: &RuleManager,
    always_proxy: bool,
    has_parent: bool,
    network: &str,
    read_only: bool,
) -> RouteDecision {
    if let Some(vc) = site_info {
        if !site_stat.is_always_direct_sentinel(vc) {
            if vc.always_block() {
                return RouteDecision {
                    mode: RouteMode::Block,
                    reason: "user-block".into(),
                    proxy_name: String::new(),
                };
            }
            if vc.always_direct() {
                return RouteDecision {
                    mode: RouteMode::Direct,
                    reason: "always-direct".into(),
                    proxy_name: String::new(),
                };
            }
            if vc.always_proxy() {
                return RouteDecision {
                    mode: RouteMode::ProxyOnly,
                    reason: "user-proxy".into(),
                    proxy_name: String::new(),
                };
            }
        }
    }

    if let Some(u) = url {
        let port: u16 = u.port.parse().unwrap_or(0);
        let matched = if read_only {
            rules.match_read_only(&u.host, port, network)
        } else {
            rules.match_target(&u.host, port, network)
        };
        if let Some((act, name)) = matched {
            let reason = format!("ruleset:{name}");
            if act.is_block() {
                return RouteDecision {
                    mode: RouteMode::Block,
                    reason,
                    proxy_name: String::new(),
                };
            } else if act.is_direct() {
                return RouteDecision {
                    mode: RouteMode::Direct,
                    reason,
                    proxy_name: String::new(),
                };
            } else if is_proxy_rule_action(act.as_str()) {
                return RouteDecision {
                    mode: RouteMode::ProxyOnly,
                    reason,
                    proxy_name: act.0,
                };
            }
        }

        if crate::url::host_is_ip(&u.host).1 {
            return RouteDecision {
                mode: RouteMode::Direct,
                reason: "private-ip".into(),
                proxy_name: String::new(),
            };
        }
        if crate::url::is_local_or_private_domain(&u.host) {
            return RouteDecision {
                mode: RouteMode::Direct,
                reason: "local-domain".into(),
                proxy_name: String::new(),
            };
        }
    }

    if always_proxy {
        return RouteDecision {
            mode: RouteMode::ProxyOnly,
            reason: "always-proxy".into(),
            proxy_name: String::new(),
        };
    }

    if let Some(vc) = site_info {
        if vc.always_direct() {
            return RouteDecision {
                mode: RouteMode::Direct,
                reason: "always-direct".into(),
                proxy_name: String::new(),
            };
        }
        if vc.as_proxy() && has_parent {
            if vc.as_temp_proxy() {
                return RouteDecision {
                    mode: RouteMode::ProxyOnly,
                    reason: "temp-proxy".into(),
                    proxy_name: String::new(),
                };
            }
            return RouteDecision {
                mode: RouteMode::ProxyWithDirectFallback,
                reason: "learned-proxy".into(),
                proxy_name: String::new(),
            };
        }
    }

    if !has_parent {
        return RouteDecision {
            mode: RouteMode::Direct,
            reason: "no-parent".into(),
            proxy_name: String::new(),
        };
    }

    RouteDecision {
        mode: RouteMode::Direct,
        reason: "direct".into(),
        proxy_name: String::new(),
    }
}

pub fn is_io_timeout(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::TimedOut
}

pub fn is_io_conn_reset(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
    )
}

pub fn maybe_proxy_io(err: &std::io::Error, has_parent: bool) -> bool {
    if !has_parent {
        return false;
    }
    is_io_timeout(err) || is_io_conn_reset(err)
}
