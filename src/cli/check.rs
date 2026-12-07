use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::auth::AuthManager;
use crate::cli::args::CheckArgs;
use crate::config::parser::parse_config_file;
use crate::config::{is_proxy_rule_action, DnsProto, ListenConfig, ParentKind};
use crate::route::sitestat::{parse_site_cidr, read_user_site_lists};
use crate::ruleset::{
    parse_ruleset_bytes, read_file_limited, rule_cache_file_path, CompiledRuleSet,
    MAX_RULESET_DOWNLOAD_BYTES,
};
use crate::upstream::{ParentManager, ParentProxyImpl};
use crate::url::expand_tilde;
use crate::web::is_loopback_listen;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckItem {
    pub level: String, // "ok", "warn", "error"
    pub area: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckReport {
    pub ok: bool,
    pub version: String,
    #[serde(rename = "rcFile")]
    pub rc_file: String,
    pub listeners: Vec<String>,
    pub parents: Vec<String>,
    #[serde(rename = "ruleSets")]
    pub rule_sets: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub items: Vec<CheckItem>,
}

impl CheckReport {
    pub fn add_ok(&mut self, area: &str, msg: impl Into<String>) {
        self.items.push(CheckItem {
            level: "ok".to_string(),
            area: area.to_string(),
            message: msg.into(),
        });
    }

    pub fn add_warn(&mut self, area: &str, msg: impl Into<String>) {
        let m = msg.into();
        self.warnings.push(m.clone());
        self.items.push(CheckItem {
            level: "warn".to_string(),
            area: area.to_string(),
            message: m,
        });
    }

    pub fn add_error(&mut self, area: &str, msg: impl Into<String>) {
        let m = msg.into();
        self.ok = false;
        self.errors.push(m.clone());
        self.items.push(CheckItem {
            level: "error".to_string(),
            area: area.to_string(),
            message: m,
        });
    }
}

pub fn format_parent_check_label(name: &str, proxy: &ParentProxyImpl) -> String {
    format!("{name}={}://{}", proxy.kind_str(), proxy.server())
}

pub fn is_addr_in_use_err(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("address already in use")
        || lower.contains("only one usage of each socket address")
}

pub fn run_config_check(rc_path: &str) -> CheckReport {
    let expanded = expand_tilde(rc_path);
    let mut report = CheckReport {
        ok: true,
        version: crate::VERSION.to_string(),
        rc_file: expanded.clone(),
        listeners: Vec::new(),
        parents: Vec::new(),
        rule_sets: 0,
        errors: Vec::new(),
        warnings: Vec::new(),
        items: Vec::new(),
    };

    let parsed = match parse_config_file(&expanded, None) {
        Ok(p) => p,
        Err(e) => {
            report.add_error("config", e.to_string());
            return report;
        }
    };
    report.add_ok("config", format!("parsed {expanded} cleanly"));
    if parsed.need_upgrade {
        report.add_warn(
            "config",
            "legacy option syntax detected (xRouter would create .upgrade file on normal start)",
        );
    }

    let cfg = parsed.config;
    let auth = match AuthManager::from_config(&cfg) {
        Ok(a) => a,
        Err(e) => {
            report.add_error("auth", e.to_string());
            return report;
        }
    };
    let parents = ParentManager::from_config(&cfg);

    let mut seen_listens = HashSet::new();
    let mut has_tproxy = false;
    for lp in &cfg.listens {
        let lbl = lp.label();
        report.listeners.push(lbl.clone());
        if !seen_listens.insert(lbl.clone()) {
            report.add_error("listen", format!("duplicate listen address {lbl}"));
        }
        if matches!(lp, ListenConfig::Tproxy { .. }) {
            has_tproxy = true;
            if std::env::consts::OS != "linux" {
                report.add_warn(
                    "tproxy",
                    format!(
                        "{lbl} configured on {} (tproxy only runs on Linux)",
                        std::env::consts::OS
                    ),
                );
            }
        }
    }
    if has_tproxy && cfg.tproxy_mark == 0 {
        report.add_warn(
            "tproxy",
            "tproxyMark is 0; if intercepting host OUTPUT traffic, set tproxyMark (e.g. 255) to prevent routing loops",
        );
    }

    if !cfg.web_addr.is_empty() {
        for lp in &cfg.listens {
            if lp.addr() == cfg.web_addr {
                report.add_error(
                    "web",
                    format!("webAddr {} collides with proxy listen address", cfg.web_addr),
                );
            }
        }
        if !is_loopback_listen(&cfg.web_addr) && cfg.web_auth.is_empty() && !auth.required {
            report.add_warn(
                "web",
                format!(
                    "webAddr {} is non-loopback without webAuth or allowedClient protection",
                    cfg.web_addr
                ),
            );
        }
        report.add_ok(
            "web",
            format!("web dashboard configured on {}", cfg.web_addr),
        );
    }

    if cfg.dns.enabled {
        let dns_label = cfg.dns.listen_label();
        match cfg.dns.listen_addr() {
            Ok(dns_sa) => {
                if cfg.listens.iter().any(|l| l.addr() == dns_label)
                    || (!cfg.web_addr.is_empty() && cfg.web_addr == dns_label)
                {
                    report.add_error(
                        "dns",
                        format!("dns listen {dns_label} conflicts with proxy/web listener"),
                    );
                }
                let total_servers = cfg.dns.servers.direct.len()
                    + cfg.dns.servers.proxy.len()
                    + cfg.dns.servers.default.len();
                if total_servers == 0 {
                    report.add_error(
                        "dns",
                        "dns.enabled is true but no upstream servers are configured",
                    );
                }
                let has_socks5_parent = cfg.parents.iter().any(|p| p.kind == ParentKind::Socks5);
                for (group, servers) in [
                    ("direct", &cfg.dns.servers.direct),
                    ("proxy", &cfg.dns.servers.proxy),
                    ("default", &cfg.dns.servers.default),
                ] {
                    for srv in servers {
                        let detour = srv.detour.as_str();
                        if detour == "direct" {
                            if group == "proxy" {
                                report.add_warn(
                                    "dns",
                                    format!(
                                        "DNS leak risk: dns.servers.proxy entry {} uses detour \"direct\"",
                                        srv.raw_address
                                    ),
                                );
                            }
                        } else if detour == "proxy" || detour == "follow" {
                            if parents.empty() {
                                report.add_warn(
                                    "dns",
                                    format!(
                                        "dns.servers.{group} entry {} uses detour \"{detour}\" without default parent proxies",
                                        srv.raw_address
                                    ),
                                );
                            } else if srv.proto == DnsProto::Udp && !has_socks5_parent {
                                report.add_error(
                                    "dns",
                                    format!(
                                        "dns.servers.{group} entry {} uses UDP over \"{detour}\", which requires a SOCKS5 parent proxy",
                                        srv.raw_address
                                    ),
                                );
                            }
                        } else if !detour.is_empty() {
                            match parents.resolve_rule_proxy(detour) {
                                Ok(pwf) => {
                                    if srv.proto == DnsProto::Udp
                                        && matches!(pwf.proxy, ParentProxyImpl::Http(_))
                                    {
                                        report.add_error(
                                            "dns",
                                            format!(
                                                "dns.servers.{group} entry {} uses UDP with HTTP proxy detour \"{detour}\" (SOCKS5 required)",
                                                srv.raw_address
                                            ),
                                        );
                                    }
                                }
                                Err(e) => {
                                    report.add_error(
                                        "dns",
                                        format!(
                                            "dns.servers.{group} entry {} references unknown proxy \"{detour}\": {e}",
                                            srv.raw_address
                                        ),
                                    );
                                }
                            }
                        } else if group == "proxy" {
                            if parents.empty() {
                                report.add_warn(
                                    "dns",
                                    format!(
                                        "dns.servers.proxy entry {} has no parent proxies configured",
                                        srv.raw_address
                                    ),
                                );
                            } else if srv.proto == DnsProto::Udp && !has_socks5_parent {
                                report.add_error(
                                    "dns",
                                    format!(
                                        "dns.servers.proxy entry {} uses UDP over proxy, which requires a SOCKS5 parent proxy",
                                        srv.raw_address
                                    ),
                                );
                            }
                        }
                    }
                }
                let mut dns_protos = Vec::new();
                if cfg.dns.enable_udp {
                    dns_protos.push("udp");
                }
                if cfg.dns.enable_tcp {
                    dns_protos.push("tcp");
                }
                report.add_ok(
                    "dns",
                    format!(
                        "built-in DNS configured on {} ({})",
                        dns_sa,
                        dns_protos.join(",")
                    ),
                );
            }
            Err(e) => {
                report.add_error("dns", format!("invalid dns listen {dns_label}: {e}"));
            }
        }
    }

    let has_default_parent = !parents.empty();
    for (name, pwf) in parents.all_parents_labeled() {
        report
            .parents
            .push(format_parent_check_label(&name, &pwf.proxy));
        if name != format!("default#{}", name.strip_prefix("default#").unwrap_or(""))
            && matches!(pwf.proxy, ParentProxyImpl::Http(_))
        {
            report.add_ok(
                "parent",
                format!(
                    "{name} uses HTTP CONNECT upstream (TCP supported; UDP associate unsupported)"
                ),
            );
        }
    }

    if cfg.always_proxy && !has_default_parent {
        report.add_error(
            "proxy",
            "alwaysProxy = true requires at least one default proxy = ... upstream",
        );
    }
    if report.parents.is_empty() {
        report.add_warn("proxy", "no upstream proxy configured; running in direct-only mode");
    } else {
        report.add_ok(
            "proxy",
            format!("{} upstream proxy node(s) configured", report.parents.len()),
        );
    }

    match read_user_site_lists(&cfg.direct_file, &cfg.proxy_file, &cfg.block_file) {
        Ok((d_list, p_list, b_list)) => {
            report.add_ok("lists", "user direct.sites/proxy.sites/block.sites files readable");
            for (fname, list) in [
                ("direct.sites", d_list),
                ("proxy.sites", p_list),
                ("block.sites", b_list),
            ] {
                for entry in list {
                    if entry.contains('/') && parse_site_cidr(&entry).is_none() {
                        report.add_warn(
                            "lists",
                            format!("ignoring invalid CIDR entry {entry:?} in {fname}"),
                        );
                    }
                }
            }
        }
        Err(e) => report.add_error(
            "lists",
            format!("failed reading direct.sites/proxy.sites/block.sites files: {e}"),
        ),
    }

    report.rule_sets = cfg.rule_sets.len();
    for rs in &cfg.rule_sets {
        if is_proxy_rule_action(rs.action.as_str()) && !parents.has_rule_proxy(rs.action.as_str())
        {
            report.add_error(
                "ruleset",
                format!(
                    "ruleSet {:?} references unconfigured proxy {:?}",
                    rs.name,
                    rs.action.as_str()
                ),
            );
        }
        let path = if rs.remote {
            rule_cache_file_path(&cfg.rule_cache_dir, rs)
        } else {
            rs.source.clone()
        };
        if path.is_empty() {
            continue;
        }
        let data = match read_file_limited(&path, MAX_RULESET_DOWNLOAD_BYTES) {
            Ok(d) => d,
            Err(e) => {
                if rs.remote && e.kind() == std::io::ErrorKind::NotFound {
                    report.add_warn(
                        "ruleset",
                        format!("remote ruleSet {:?} cache not present yet ({path})", rs.name),
                    );
                } else {
                    report.add_error(
                        "ruleset",
                        format!("ruleSet {:?} read failed ({path}): {e}", rs.name),
                    );
                }
                continue;
            }
        };
        match parse_ruleset_bytes(&data, &rs.format) {
            Ok((rules, actual_fmt)) => {
                let cs = CompiledRuleSet {
                    cfg: rs.clone(),
                    actual_fmt: actual_fmt.clone(),
                    rules: std::sync::Arc::new(rules),
                    loaded: true,
                    last_updated: None,
                    last_error: String::new(),
                    hits: std::sync::atomic::AtomicI64::new(0),
                };
                report.add_ok(
                    "ruleset",
                    format!(
                        "ruleSet {:?} valid ({}, {}, {} entries)",
                        rs.name,
                        rs.action.as_str(),
                        actual_fmt,
                        cs.entry_count()
                    ),
                );
            }
            Err(e) => {
                report.add_error(
                    "ruleset",
                    format!("ruleSet {:?} parse failed ({path}): {e}", rs.name),
                );
            }
        }
    }

    report
}

pub fn print_check_report(r: &CheckReport) {
    let status = if r.ok { "OK" } else { "FAILED" };
    println!("xRouter check (v{}) - {status}", r.version);
    println!("  rc:        {}", r.rc_file);
    if !r.listeners.is_empty() {
        println!("  listen:    {}", r.listeners.join(", "));
    }
    if !r.parents.is_empty() {
        println!("  upstreams: {}", r.parents.join(", "));
    }
    println!("  ruleSets:  {}\n", r.rule_sets);

    for it in &r.items {
        let tag = match it.level.as_str() {
            "warn" => "[WARN] ",
            "error" => "[ERROR]",
            _ => "[OK]   ",
        };
        println!("{tag} {:<8} {}", it.area, it.message);
    }
    println!(
        "\nSummary: {} error(s), {} warning(s)",
        r.errors.len(),
        r.warnings.len()
    );
}

pub fn run_check_cli(args: &CheckArgs) -> i32 {
    let rc_file = match &args.rc_file {
        Some(p) if !p.trim().is_empty() => expand_tilde(p),
        _ => crate::config::get_default_rc_file(),
    };
    let report = run_config_check(&rc_file);
    if args.json {
        if let Ok(s) = serde_json::to_string_pretty(&report) {
            println!("{s}");
        }
    } else {
        print_check_report(&report);
    }
    if report.ok {
        0
    } else {
        1
    }
}
