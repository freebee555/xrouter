use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::parser::{
    derive_ruleset_name, infer_ruleset_format, is_user_passwd_valid, parse_int_auto_radix,
    parse_parent_proxy_url,
};
use crate::config::{
    format_duration, parse_dns_server_address, parse_dns_strategy, parse_duration,
    parse_port_allow_entry, parse_proxy_name, parse_rule_action, Config, DnsBlockResponse,
    DnsCacheConfig, DnsConfig, DnsProto, DnsServerConfig, DnsServersConfig, DnsStrategy,
    ListenConfig, ParentKind, ParentProxyConfig, PortRange, RuleSetConfig, DEFAULT_DNS_PORT,
    DEFAULT_TUNNEL_ALLOWED_PORTS,
};
use crate::error::{CowError, Result};
use crate::url::{check_server_addr, expand_tilde, is_file_exists, split_host_port};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PortSpec {
    Num(u16),
    Str(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum IntOrHex {
    Int(i32),
    Str(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct JsonInbound {
    #[serde(rename = "type")]
    pub kind: String,
    pub listen: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pac_addr: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct JsonOutbounds {
    #[serde(default)]
    pub default: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub named: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct JsonRuleSet {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub format: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct JsonRouting {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_policy: Option<super::QuicPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub always_proxy: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub race_delay: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dial_timeout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_timeout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detect_ssl_err: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_error_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimate_timeout: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimate_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_allowed_ports: Option<Vec<PortSpec>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_allowed_ports: Option<Vec<PortSpec>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_update_interval: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_cache_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_sets: Vec<JsonRuleSet>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct JsonTproxy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<IntOrHex>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sniff: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sniff_timeout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_policy: Option<super::QuicPolicy>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct JsonAuth {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_clients: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_passwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_passwd_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct JsonWeb {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_ttl: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct JsonStorage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stat_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault_file: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct JsonRuntime {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_file: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct JsonDnsServer {
    pub address: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detour: String,
    #[serde(alias = "sni", default, skip_serializing_if = "String::is_empty")]
    pub server_name: String,
    #[serde(default, alias = "addressStrategy", skip_serializing_if = "String::is_empty")]
    pub strategy: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct JsonDnsServers {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default: Vec<JsonDnsServer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy: Vec<JsonDnsServer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct: Vec<JsonDnsServer>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct JsonDnsCache {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_ttl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ttl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negative_ttl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serve_stale: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct JsonDns {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_clients: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_queries_per_second: Option<u32>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocols: Vec<String>,
    #[serde(default)]
    pub servers: JsonDnsServers,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_response: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<JsonDnsCache>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct JsonConfig {
    #[serde(default)]
    pub limits: super::Limits,
    #[serde(default)]
    pub inbounds: Vec<JsonInbound>,
    #[serde(default)]
    pub outbounds: JsonOutbounds,
    #[serde(default)]
    pub routing: JsonRouting,
    #[serde(default)]
    pub tproxy: JsonTproxy,
    #[serde(default)]
    pub auth: JsonAuth,
    #[serde(default)]
    pub web: JsonWeb,
    #[serde(default)]
    pub storage: JsonStorage,
    #[serde(default)]
    pub runtime: JsonRuntime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<JsonDns>,
}

/// Strips JSONC `//` line comments, `/* ... */` block comments, and trailing commas
/// outside string literals while preserving URLs and escape sequences verbatim.
pub fn strip_jsonc(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_str = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            no_comments.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }

        if b == b'"' {
            in_str = true;
            no_comments.push(b);
            i += 1;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    no_comments.push(b'\n');
                }
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            } else {
                i = bytes.len();
            }
        } else {
            no_comments.push(b);
            i += 1;
        }
    }

    let mut out = Vec::with_capacity(no_comments.len());
    let mut j = 0;
    in_str = false;
    escaped = false;

    while j < no_comments.len() {
        let b = no_comments[j];
        if in_str {
            out.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            j += 1;
            continue;
        }

        if b == b'"' {
            in_str = true;
            out.push(b);
            j += 1;
        } else if b == b',' {
            let mut k = j + 1;
            while k < no_comments.len() && no_comments[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < no_comments.len() && (no_comments[k] == b'}' || no_comments[k] == b']') {
                j += 1;
                continue;
            }
            out.push(b);
            j += 1;
        } else {
            out.push(b);
            j += 1;
        }
    }

    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_json_config_str(content: &str, cfg: &mut Config, cmd_has_listen: bool) -> Result<()> {
    let clean = strip_jsonc(content);
    let jc: JsonConfig = serde_json::from_str(&clean)
        .map_err(|e| CowError::Config(format!("invalid JSON config: {e}")))?;

    jc.limits.validate()?;
    cfg.limits = jc.limits;

    if !cmd_has_listen {
        for inb in &jc.inbounds {
            let proto = inb.kind.trim().to_ascii_lowercase();
            let addr = inb.listen.trim();
            if addr.is_empty() {
                return Err(CowError::Config(format!(
                    "empty listen address for inbound type {proto:?}"
                )));
            }
            check_server_addr(addr)
                .map_err(|e| CowError::Config(format!("inbound {proto} listen: {e}")))?;

            let pac_addr = inb.pac_addr.trim();
            if !pac_addr.is_empty() {
                let Some((host, _)) = split_host_port(pac_addr) else {
                    return Err(CowError::Config(format!(
                        "inbound pacAddr invalid: {pac_addr}"
                    )));
                };
                if host == "0.0.0.0" {
                    return Err(CowError::Config(
                        "can't use 0.0.0.0 as pacAddr".into(),
                    ));
                }
            }

            let lc = match proto.as_str() {
                "http" => ListenConfig::Http {
                    addr: addr.to_string(),
                    addr_in_pac: pac_addr.to_string(),
                },
                "socks5" => {
                    if !pac_addr.is_empty() {
                        return Err(CowError::Config(
                            "can't specify pacAddr for socks5 inbound".into(),
                        ));
                    }
                    ListenConfig::Socks5 {
                        addr: addr.to_string(),
                    }
                }
                "mixed" => ListenConfig::Mixed {
                    addr: addr.to_string(),
                    addr_in_pac: pac_addr.to_string(),
                },
                "tproxy" => {
                    if !pac_addr.is_empty() {
                        return Err(CowError::Config(
                            "can't specify pacAddr for tproxy inbound".into(),
                        ));
                    }
                    ListenConfig::Tproxy {
                        addr: addr.to_string(),
                    }
                }
                _ => {
                    return Err(CowError::Config(format!(
                        "unsupported inbound type {:?}",
                        inb.kind
                    )));
                }
            };
            cfg.listens.push(lc);
        }
    }

    for p in &jc.outbounds.default {
        let trimmed = p.trim();
        if trimmed.is_empty() {
            continue;
        }
        cfg.parents.push(parse_parent_proxy_url(trimmed)?);
    }

    for (raw_name, raw_url) in &jc.outbounds.named {
        let Some((norm_name, idx)) = parse_proxy_name(raw_name) else {
            return Err(CowError::Config(format!(
                "invalid named outbound {raw_name:?}, expected proxy1, proxy2, ..."
            )));
        };
        if idx < 1 {
            return Err(CowError::Config(format!(
                "named outbound {raw_name:?} must have index >= 1"
            )));
        }
        if cfg.named_parents.iter().any(|p| p.name == norm_name) {
            return Err(CowError::Config(format!(
                "duplicate named outbound {norm_name:?}"
            )));
        }
        let val = raw_url.trim();
        if val.is_empty() {
            return Err(CowError::Config(format!(
                "empty URL for named outbound {raw_name:?}"
            )));
        }
        let mut pp = parse_parent_proxy_url(val)?;
        pp.name = norm_name;
        pp.order = idx;
        cfg.named_parents.push(pp);
    }

    if let Some(v) = jc.routing.always_proxy {
        cfg.always_proxy = v;
    }
    if let Some(ref s) = jc.routing.race_delay {
        cfg.race_delay = parse_duration(s)?;
    }
    if let Some(ref s) = jc.routing.dial_timeout {
        cfg.dial_timeout = parse_duration(s)?;
    }
    if let Some(ref s) = jc.routing.read_timeout {
        cfg.read_timeout = parse_duration(s)?;
    }
    if let Some(v) = jc.routing.detect_ssl_err {
        cfg.detect_ssl_err = v;
    }
    if let Some(v) = jc.routing.http_error_code {
        cfg.http_error_code = v;
    }
    if let Some(v) = jc.routing.estimate_timeout {
        cfg.estimate_timeout = v;
    }
    if let Some(ref s) = jc.routing.estimate_target {
        if !s.trim().is_empty() {
            cfg.estimate_target = s.trim().to_string();
        }
    }
    if let Some(ref ports) = jc.routing.tunnel_allowed_ports {
        for spec in ports {
            let p_str = match spec {
                PortSpec::Num(n) => {
                    if *n == 0 {
                        return Err(CowError::Config("tunnelAllowedPorts cannot include 0".into()));
                    }
                    n.to_string()
                }
                PortSpec::Str(s) => {
                    let t = s.trim();
                    let p: u16 = t.parse().map_err(|_| {
                        CowError::Config(format!("tunnelAllowedPorts invalid port {t:?}"))
                    })?;
                    if p == 0 {
                        return Err(CowError::Config("tunnelAllowedPorts cannot include 0".into()));
                    }
                    p.to_string()
                }
            };
            cfg.tunnel_allowed_port.insert(p_str);
        }
    }
    if let Some(ref ports) = jc.routing.udp_allowed_ports {
        for spec in ports {
            let token = match spec {
                PortSpec::Num(n) => n.to_string(),
                PortSpec::Str(s) => s.trim().to_string(),
            };
            if token.is_empty() {
                continue;
            }
            let (min_p, max_p, is_all) = parse_port_allow_entry(&token)?;
            if is_all {
                cfg.udp_allowed_port.allow_all = true;
                cfg.udp_allowed_port.restrict = false;
                continue;
            }
            cfg.udp_allowed_port.restrict = true;
            if min_p == max_p {
                cfg.udp_allowed_port.ports.insert(min_p);
            } else {
                cfg.udp_allowed_port
                    .ranges
                    .push(PortRange { min: min_p, max: max_p });
            }
        }
    }
    if let Some(ref s) = jc.routing.rule_update_interval {
        cfg.rule_update_interval = parse_duration(s)?;
    }
    if let Some(ref s) = jc.routing.rule_cache_dir {
        if !s.trim().is_empty() {
            cfg.rule_cache_dir = expand_tilde(s.trim());
        }
    }
    for rs in &jc.routing.rule_sets {
        let action = parse_rule_action(&rs.action).ok_or_else(|| {
            CowError::Config(format!(
                "ruleSet action {:?} invalid, expected direct, block, or proxy/proxyN",
                rs.action
            ))
        })?;
        let url_trim = rs.url.trim();
        let path_trim = rs.path.trim();
        if url_trim.is_empty() == path_trim.is_empty() {
            return Err(CowError::Config(
                "ruleSet must specify exactly one of \"url\" or \"path\"".into(),
            ));
        }
        let (source, remote) = if !url_trim.is_empty() {
            let lower = url_trim.to_ascii_lowercase();
            if !lower.starts_with("http://") && !lower.starts_with("https://") {
                return Err(CowError::Config(format!(
                    "ruleSet url must start with http:// or https://: {url_trim:?}"
                )));
            }
            let rest = &url_trim[url_trim.find("://").unwrap() + 3..];
            let host = rest.split('/').next().unwrap_or("");
            if host.is_empty() {
                return Err(CowError::Config(format!("ruleSet url invalid {url_trim:?}")));
            }
            (url_trim.to_string(), true)
        } else {
            let expanded = expand_tilde(path_trim);
            let p = Path::new(&expanded);
            let resolved = if !p.is_absolute() && !cfg.dir.is_empty() {
                Path::new(&cfg.dir).join(p).to_string_lossy().into_owned()
            } else {
                expanded
            };
            (resolved, false)
        };
        let format = infer_ruleset_format(&source, &rs.format)?;
        let explicit_name = rs.name.trim();
        let name = if explicit_name.is_empty() {
            derive_ruleset_name(&source, &cfg.rule_sets)
        } else {
            if cfg.rule_sets.iter().any(|existing| existing.name == explicit_name) {
                return Err(CowError::Config(format!(
                    "duplicate ruleSet name {explicit_name:?}"
                )));
            }
            explicit_name.to_string()
        };
        cfg.rule_sets.push(RuleSetConfig {
            name,
            action,
            format,
            source,
            remote,
        });
    }

    if let Some(ref m) = jc.tproxy.mark {
        let n = match m {
            IntOrHex::Int(v) => *v,
            IntOrHex::Str(s) => parse_int_auto_radix(s)?,
        };
        if n < 0 {
            return Err(CowError::Config(
                "tproxy.mark must be a non-negative integer".into(),
            ));
        }
        cfg.tproxy_mark = n;
    }
    if let Some(v) = jc.tproxy.sniff {
        cfg.tproxy_sniff = v;
    }
    if let (Some(global), Some(legacy)) = (jc.routing.quic_policy, jc.tproxy.quic_policy) {
        if global != legacy {
            return Err(CowError::Config("conflicting routing.quicPolicy and tproxy.quicPolicy".into()));
        }
    }
    if let Some(policy) = jc.routing.quic_policy.or(jc.tproxy.quic_policy) {
        cfg.quic_policy = policy;
    }
    if let Some(ref s) = jc.tproxy.sniff_timeout {
        let d = parse_duration(s)?;
        if d.is_zero() {
            return Err(CowError::Config("tproxy.sniffTimeout must be > 0".into()));
        }
        cfg.tproxy_sniff_timeout = d;
    }

    if !jc.auth.allowed_clients.is_empty() {
        let joined: Vec<&str> = jc
            .auth
            .allowed_clients
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        cfg.allowed_client = joined.join(", ");
    }
    if let Some(ref s) = jc.auth.user_passwd {
        let t = s.trim();
        if !t.is_empty() {
            if !is_user_passwd_valid(t) {
                return Err(CowError::Config(
                    "auth.userPasswd must be in the form user:password".into(),
                ));
            }
            cfg.user_passwd = t.to_string();
        }
    }
    if let Some(ref s) = jc.auth.user_passwd_file {
        let t = s.trim();
        if !t.is_empty() {
            let p = expand_tilde(t);
            is_file_exists(&p)
                .map_err(|e| CowError::Config(format!("auth.userPasswdFile: {e}")))?;
            cfg.user_passwd_file = p;
        }
    }
    if let Some(ref s) = jc.auth.timeout {
        cfg.auth_timeout = parse_duration(s)?;
    }

    if let Some(ref s) = jc.web.listen {
        let t = s.trim();
        if !t.is_empty() {
            check_server_addr(t)
                .map_err(|e| CowError::Config(format!("web.listen invalid: {e}")))?;
            cfg.web_addr = t.to_string();
        }
    }
    if let Some(ref s) = jc.web.auth {
        let t = s.trim();
        if !t.is_empty() {
            if !is_user_passwd_valid(t) {
                return Err(CowError::Config(
                    "web.auth must be in the form user:password".into(),
                ));
            }
            cfg.web_auth = t.to_string();
        }
    }
    if let Some(ref s) = jc.web.session_ttl {
        let d = parse_duration(s)?;
        if d.is_zero() {
            return Err(CowError::Config("web.sessionTtl must be > 0".into()));
        }
        cfg.web_session_ttl = d;
    }

    if let Some(ref s) = jc.storage.stat_file {
        if !s.trim().is_empty() {
            cfg.stat_file = expand_tilde(s.trim());
        }
    }
    if let Some(ref s) = jc.storage.direct_file {
        if !s.trim().is_empty() {
            let p = expand_tilde(s.trim());
            is_file_exists(&p)
                .map_err(|e| CowError::Config(format!("storage.directFile: {e}")))?;
            cfg.direct_file = p;
        }
    }
    if let Some(ref s) = jc.storage.proxy_file {
        if !s.trim().is_empty() {
            let p = expand_tilde(s.trim());
            is_file_exists(&p)
                .map_err(|e| CowError::Config(format!("storage.proxyFile: {e}")))?;
            cfg.proxy_file = p;
        }
    }
    if let Some(ref s) = jc.storage.block_file {
        if !s.trim().is_empty() {
            let p = expand_tilde(s.trim());
            is_file_exists(&p)
                .map_err(|e| CowError::Config(format!("storage.blockFile: {e}")))?;
            cfg.block_file = p;
        }
    }
    if let Some(ref s) = jc.storage.fault_file {
        if !s.trim().is_empty() {
            cfg.fault_file = expand_tilde(s.trim());
        }
    }

    if let Some(c) = jc.runtime.core {
        cfg.core = c;
    }
    if let Some(ref s) = jc.runtime.log_file {
        cfg.log_file = expand_tilde(s.trim());
    }

    if let Some(ref jdns) = jc.dns {
        parse_json_dns(jdns, &mut cfg.dns)?;
    }

    Ok(())
}

fn parse_dns_server_list(list: &[JsonDnsServer], group: &str) -> Result<Vec<DnsServerConfig>> {
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        let addr = item.address.trim();
        if addr.is_empty() {
            return Err(CowError::Config(format!(
                "dns.servers.{group} contains an entry with empty address"
            )));
        }
        let (proto, host, port, path) = parse_dns_server_address(addr)?;
        let detour_raw = item.detour.trim().to_ascii_lowercase();
        let detour = if detour_raw.is_empty() {
            String::new()
        } else if detour_raw == "direct" || detour_raw == "follow" {
            detour_raw
        } else if let Some((norm, _)) = parse_proxy_name(&detour_raw) {
            norm
        } else {
            return Err(CowError::Config(format!(
                "dns.servers.{group} invalid detour {:?} (expected direct, proxy, proxyN, or follow)",
                item.detour
            )));
        };
        let strategy = parse_dns_strategy(&item.strategy)?;
        out.push(DnsServerConfig {
            proto,
            raw_address: addr.to_string(),
            host,
            port,
            path,
            server_name: item.server_name.trim().to_string(),
            detour,
            strategy,
        });
    }
    Ok(out)
}

fn parse_json_dns(jdns: &JsonDns, dns: &mut DnsConfig) -> Result<()> {
    dns.enabled = jdns.enabled;
    if let Some(clients) = &jdns.allowed_clients {
        let mut nets = Vec::new();
        for client in clients {
            let mut net = crate::auth::NetAddr::parse(client)
                .map_err(|e| CowError::Config(format!("dns.allowedClients: {e}")))?;
            if let std::net::IpAddr::V6(ip) = net.network {
                if let Some(v4) = ip.to_ipv4_mapped() {
                    net.network = v4.into();
                    net.prefix_len -= 96;
                }
            }
            nets.push(net);
        }
        dns.allowed_clients = Some(nets);
    }
    if let Some(limit) = jdns.max_queries_per_second {
        dns.max_queries_per_second = limit;
    }
    if let Some(ref l) = jdns.listen {
        let t = l.trim();
        if !t.is_empty() {
            dns.listen = t.to_string();
        }
    }
    if let Some(p) = jdns.port {
        if p == 0 {
            return Err(CowError::Config("dns.port must be between 1 and 65535".into()));
        }
        dns.port = p;
    } else if dns.port == 0 {
        dns.port = DEFAULT_DNS_PORT;
    }

    if !jdns.protocols.is_empty() {
        dns.enable_udp = false;
        dns.enable_tcp = false;
        for proto in &jdns.protocols {
            match proto.trim().to_ascii_lowercase().as_str() {
                "udp" => dns.enable_udp = true,
                "tcp" => dns.enable_tcp = true,
                other => {
                    return Err(CowError::Config(format!(
                        "unsupported dns protocol {other:?} (expected udp or tcp)"
                    )));
                }
            }
        }
        if !dns.enable_udp && !dns.enable_tcp {
            return Err(CowError::Config(
                "dns.protocols must include at least one of udp or tcp".into(),
            ));
        }
    }

    dns.servers = DnsServersConfig {
        default: parse_dns_server_list(&jdns.servers.default, "default")?,
        proxy: parse_dns_server_list(&jdns.servers.proxy, "proxy")?,
        direct: parse_dns_server_list(&jdns.servers.direct, "direct")?,
    };

    if let Some(ref bs) = jdns.bootstrap {
        let t = bs.trim();
        if !t.is_empty() {
            let normalized = if t.contains("://") {
                t.to_string()
            } else {
                format!("udp://{t}")
            };
            let (proto, host, _, _) = parse_dns_server_address(&normalized)?;
            if !matches!(proto, DnsProto::Udp | DnsProto::Tcp) {
                return Err(CowError::Config(
                    "dns.bootstrap must use udp:// or tcp://".into(),
                ));
            }
            if host.parse::<IpAddr>().is_err() {
                return Err(CowError::Config(format!(
                    "dns.bootstrap host must be an IP address, got {host:?}"
                )));
            }
            dns.bootstrap = normalized;
        }
    }

    if let Some(ref to) = jdns.timeout {
        let d = parse_duration(to)?;
        if d.is_zero() {
            return Err(CowError::Config("dns.timeout must be > 0".into()));
        }
        dns.timeout = d;
    }

    if let Some(ref br) = jdns.block_response {
        match br.trim().to_ascii_lowercase().as_str() {
            "" | "nxdomain" => dns.block_response = DnsBlockResponse::Nxdomain,
            "zero" => dns.block_response = DnsBlockResponse::Zero,
            other => {
                return Err(CowError::Config(format!(
                    "dns.blockResponse invalid {other:?} (expected nxdomain or zero)"
                )));
            }
        }
    }

    if let Some(ref st) = jdns.strategy {
        dns.strategy = parse_dns_strategy(st)?;
    }

    if let Some(ref jc) = jdns.cache {
        if let Some(en) = jc.enabled {
            dns.cache.enabled = en;
        }
        if let Some(cap) = jc.capacity {
            dns.cache.capacity = cap;
        }
        if let Some(ref min_s) = jc.min_ttl {
            dns.cache.min_ttl = parse_duration(min_s)?;
        }
        if let Some(ref max_s) = jc.max_ttl {
            dns.cache.max_ttl = parse_duration(max_s)?;
        }
        if let Some(ref neg_s) = jc.negative_ttl {
            dns.cache.negative_ttl = parse_duration(neg_s)?;
        }
        if let Some(ss) = jc.serve_stale {
            dns.cache.serve_stale = ss;
        }
        if dns.cache.min_ttl > dns.cache.max_ttl {
            return Err(CowError::Config(
                "dns.cache.minTtl cannot exceed dns.cache.maxTtl".into(),
            ));
        }
    }

    if dns.enabled {
        let _ = dns.listen_addr()?;
        if dns.servers.total_count() == 0 {
            return Err(CowError::Config(
                "dns.enabled = true requires at least one server in dns.servers (default, proxy, or direct)".into(),
            ));
        }
    }
    Ok(())
}

fn format_parent_url(p: &ParentProxyConfig) -> String {
    let proto = match p.kind {
        ParentKind::Socks5 => "socks5",
        ParentKind::Http => "http",
    };
    if p.user.is_empty() {
        format!("{proto}://{}", p.server)
    } else {
        format!("{proto}://{}:{}@{}", p.user, p.passwd, p.server)
    }
}

pub fn config_to_json_string(cfg: &Config) -> Result<String> {
    let defaults = Config::new(&cfg.rc_file);

    let inbounds = cfg
        .listens
        .iter()
        .map(|l| match l {
            ListenConfig::Http { addr, addr_in_pac } => JsonInbound {
                kind: "http".into(),
                listen: addr.clone(),
                pac_addr: addr_in_pac.clone(),
            },
            ListenConfig::Socks5 { addr } => JsonInbound {
                kind: "socks5".into(),
                listen: addr.clone(),
                pac_addr: String::new(),
            },
            ListenConfig::Mixed { addr, addr_in_pac } => JsonInbound {
                kind: "mixed".into(),
                listen: addr.clone(),
                pac_addr: addr_in_pac.clone(),
            },
            ListenConfig::Tproxy { addr } => JsonInbound {
                kind: "tproxy".into(),
                listen: addr.clone(),
                pac_addr: String::new(),
            },
        })
        .collect();

    let mut named = BTreeMap::new();
    for np in &cfg.named_parents {
        named.insert(np.name.clone(), format_parent_url(np));
    }
    let outbounds = JsonOutbounds {
        default: cfg.parents.iter().map(format_parent_url).collect(),
        named,
    };

    let default_tunnel_ports: HashSet<String> = DEFAULT_TUNNEL_ALLOWED_PORTS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let tunnel_allowed_ports = if cfg.tunnel_allowed_port == default_tunnel_ports {
        None
    } else {
        let mut nums: Vec<u16> = cfg
            .tunnel_allowed_port
            .iter()
            .filter_map(|s| s.parse::<u16>().ok())
            .collect();
        nums.sort_unstable();
        Some(nums.into_iter().map(PortSpec::Num).collect())
    };

    let udp_allowed_ports = if cfg.udp_allowed_port.restrict && !cfg.udp_allowed_port.allow_all {
        let mut items = Vec::new();
        let mut nums: Vec<u16> = cfg.udp_allowed_port.ports.iter().copied().collect();
        nums.sort_unstable();
        for n in nums {
            items.push(PortSpec::Num(n));
        }
        for r in &cfg.udp_allowed_port.ranges {
            items.push(PortSpec::Str(format!("{}-{}", r.min, r.max)));
        }
        Some(items)
    } else if cfg.udp_allowed_port.allow_all {
        Some(vec![PortSpec::Str("all".into())])
    } else {
        None
    };

    let rule_sets = cfg
        .rule_sets
        .iter()
        .map(|rs| JsonRuleSet {
            name: rs.name.clone(),
            action: rs.action.0.clone(),
            url: if rs.remote { rs.source.clone() } else { String::new() },
            path: if rs.remote { String::new() } else { rs.source.clone() },
            format: rs.format.clone(),
        })
        .collect();

    let routing = JsonRouting {
        quic_policy: Some(cfg.quic_policy),
        always_proxy: Some(cfg.always_proxy),
        race_delay: Some(format_duration(cfg.race_delay)),
        dial_timeout: Some(format_duration(cfg.dial_timeout)),
        read_timeout: Some(format_duration(cfg.read_timeout)),
        detect_ssl_err: Some(cfg.detect_ssl_err),
        http_error_code: if cfg.http_error_code != 0 {
            Some(cfg.http_error_code)
        } else {
            None
        },
        estimate_timeout: Some(cfg.estimate_timeout),
        estimate_target: Some(cfg.estimate_target.clone()),
        tunnel_allowed_ports,
        udp_allowed_ports,
        rule_update_interval: Some(format_duration(cfg.rule_update_interval)),
        rule_cache_dir: if cfg.rule_cache_dir != defaults.rule_cache_dir {
            Some(cfg.rule_cache_dir.clone())
        } else {
            None
        },
        rule_sets,
    };

    let tproxy = JsonTproxy {
        mark: Some(IntOrHex::Int(cfg.tproxy_mark)),
        quic_policy: None,
        sniff: Some(cfg.tproxy_sniff),
        sniff_timeout: Some(format_duration(cfg.tproxy_sniff_timeout)),
    };

    let allowed_clients = cfg
        .allowed_client
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let auth = JsonAuth {
        allowed_clients,
        user_passwd: if cfg.user_passwd.is_empty() {
            None
        } else {
            Some(cfg.user_passwd.clone())
        },
        user_passwd_file: if cfg.user_passwd_file.is_empty() {
            None
        } else {
            Some(cfg.user_passwd_file.clone())
        },
        timeout: Some(format_duration(cfg.auth_timeout)),
    };

    let web = JsonWeb {
        listen: if cfg.web_addr.is_empty() {
            None
        } else {
            Some(cfg.web_addr.clone())
        },
        auth: if cfg.web_auth.is_empty() {
            None
        } else {
            Some(cfg.web_auth.clone())
        },
        session_ttl: Some(format_session_ttl(cfg.web_session_ttl)),
    };

    let storage = JsonStorage {
        stat_file: if cfg.stat_file != defaults.stat_file {
            Some(cfg.stat_file.clone())
        } else {
            None
        },
        direct_file: if cfg.direct_file != defaults.direct_file {
            Some(cfg.direct_file.clone())
        } else {
            None
        },
        proxy_file: if cfg.proxy_file != defaults.proxy_file {
            Some(cfg.proxy_file.clone())
        } else {
            None
        },
        block_file: if cfg.block_file != defaults.block_file {
            Some(cfg.block_file.clone())
        } else {
            None
        },
        fault_file: if cfg.fault_file != defaults.fault_file {
            Some(cfg.fault_file.clone())
        } else {
            None
        },
    };

    let runtime = JsonRuntime {
        core: Some(cfg.core),
        log_file: if cfg.log_file.is_empty() {
            None
        } else {
            Some(cfg.log_file.clone())
        },
    };

    let dns = if cfg.dns != DnsConfig::default() {
        let to_json_srv = |list: &[DnsServerConfig]| -> Vec<JsonDnsServer> {
            list.iter()
                .map(|s| JsonDnsServer {
                    address: s.raw_address.clone(),
                    detour: s.detour.clone(),
                    server_name: s.server_name.clone(),
                    strategy: s.strategy.as_str().to_string(),
                })
                .collect()
        };
        let mut protocols = Vec::new();
        if cfg.dns.enable_udp {
            protocols.push("udp".to_string());
        }
        if cfg.dns.enable_tcp {
            protocols.push("tcp".to_string());
        }
        let default_cache = DnsCacheConfig::default();
        let cache = if cfg.dns.cache != default_cache {
            Some(JsonDnsCache {
                enabled: Some(cfg.dns.cache.enabled),
                capacity: Some(cfg.dns.cache.capacity),
                min_ttl: Some(format_duration(cfg.dns.cache.min_ttl)),
                max_ttl: Some(format_duration(cfg.dns.cache.max_ttl)),
                negative_ttl: Some(format_duration(cfg.dns.cache.negative_ttl)),
                serve_stale: Some(cfg.dns.cache.serve_stale),
            })
        } else {
            None
        };
        Some(JsonDns {
            allowed_clients: cfg.dns.allowed_clients.as_ref().map(|nets| {
                nets.iter().map(|n| format!("{}/{}", n.network, n.prefix_len)).collect()
            }),
            max_queries_per_second: Some(cfg.dns.max_queries_per_second),
            enabled: cfg.dns.enabled,
            listen: Some(cfg.dns.listen.clone()),
            port: Some(cfg.dns.port),
            protocols,
            servers: JsonDnsServers {
                default: to_json_srv(&cfg.dns.servers.default),
                proxy: to_json_srv(&cfg.dns.servers.proxy),
                direct: to_json_srv(&cfg.dns.servers.direct),
            },
            bootstrap: if cfg.dns.bootstrap.is_empty() {
                None
            } else {
                Some(cfg.dns.bootstrap.clone())
            },
            timeout: Some(format_duration(cfg.dns.timeout)),
            block_response: Some(cfg.dns.block_response.as_str().to_string()),
            strategy: if cfg.dns.strategy == DnsStrategy::Default {
                None
            } else {
                Some(cfg.dns.strategy.as_str().to_string())
            },
            cache,
        })
    } else {
        None
    };

    let jc = JsonConfig {
        limits: cfg.limits,
        inbounds,
        outbounds,
        routing,
        tproxy,
        auth,
        web,
        storage,
        runtime,
        dns,
    };

    serde_json::to_string_pretty(&jc)
        .map(|s| format!("{s}\n"))
        .map_err(|e| CowError::Config(format!("failed to serialize JSON config: {e}")))
}

fn format_session_ttl(d: std::time::Duration) -> String {
    let secs = d.as_secs();
    if secs >= 86_400 && secs.is_multiple_of(86_400) && d.subsec_nanos() == 0 {
        return format!("{}d", secs / 86_400);
    }
    format_duration(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parser::parse_config_file;
    use std::time::Duration;

    #[test]
    fn test_strip_jsonc_preserves_urls() {
        let raw = r#"{
            // line comment
            "routing": {
                /* block comment
                   multiline */
                "ruleSets": [
                    { "name": "google", "action": "proxy", "url": "https://example.com/a//b.srs", },
                ],
            },
        }"#;
        let clean = strip_jsonc(raw);
        let v: serde_json::Value = serde_json::from_str(&clean).unwrap();
        assert_eq!(
            v["routing"]["ruleSets"][0]["url"],
            "https://example.com/a//b.srs"
        );
    }

    #[test]
    fn test_parse_modular_json_config_full() {
        let dir = std::env::temp_dir().join(format!("xrouter_json_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cfg_path = dir.join("config.json");
        std::fs::write(
            &cfg_path,
            r#"{
                // Inbounds
                "inbounds": [
                    { "type": "mixed", "listen": "127.0.0.1:7777" },
                    { "type": "tproxy", "listen": "0.0.0.0:7893" },
                ],
                "outbounds": {
                    "default": ["socks5://u1:p1@127.0.0.1:1080"],
                    "named": {
                        "proxy2": "socks5://127.0.0.1:1182",
                    }
                },
                "routing": {
                    "alwaysProxy": true,
                    "raceDelay": "250ms",
                    "udpAllowedPorts": [53, 443, "10000-10005"],
                    "ruleSets": [
                        { "name": "my-cn", "action": "direct", "url": "https://example.com/cn.srs" },
                        { "action": "proxy2", "path": "custom.json" },
                    ]
                },
                "tproxy": {
                    "mark": "0xff",
                    "sniff": true,
                    "sniffTimeout": "200ms"
                },
                "auth": {
                    "allowedClients": ["127.0.0.1", "192.168.1.0/24"],
                    "timeout": "4h"
                },
                "web": {
                    "listen": "127.0.0.1:7778",
                    "auth": "admin:secret",
                    "sessionTtl": "7d"
                },
                "runtime": {
                    "core": 4
                }
            }"#,
        )
        .unwrap();

        let parsed = parse_config_file(cfg_path.to_str().unwrap(), None).unwrap();
        let c = &parsed.config;
        assert_eq!(c.listens.len(), 2);
        assert_eq!(c.parents.len(), 1);
        assert_eq!(c.named_parents.len(), 1);
        assert_eq!(c.named_parents[0].name, "proxy2");
        assert!(c.always_proxy);
        assert_eq!(c.race_delay, Duration::from_millis(250));
        assert!(c.is_udp_port_allowed(53));
        assert!(c.is_udp_port_allowed(10002));
        assert!(!c.is_udp_port_allowed(80));
        assert_eq!(c.rule_sets.len(), 2);
        assert_eq!(c.rule_sets[0].name, "my-cn");
        assert_eq!(c.rule_sets[0].format, "srs");
        assert_eq!(c.rule_sets[1].name, "custom");
        assert_eq!(c.tproxy_mark, 255);
        assert_eq!(c.tproxy_sniff_timeout, Duration::from_millis(200));
        assert_eq!(c.allowed_client, "127.0.0.1, 192.168.1.0/24");
        assert_eq!(c.web_addr, "127.0.0.1:7778");
        assert_eq!(c.web_auth, "admin:secret");
        assert_eq!(c.web_session_ttl, Duration::from_secs(7 * 86_400));
        assert_eq!(c.core, 4);
        assert!(c.direct_file.ends_with("direct.sites"));
        assert!(c.proxy_file.ends_with("proxy.sites"));
        assert!(c.block_file.ends_with("block.sites"));

        // Unknown fields (including legacy storage.blockedFile) must be rejected
        let mut dummy = Config::default();
        assert_eq!(dummy.quic_policy, crate::config::QuicPolicy::Allow);
        assert!(parse_json_config_str(r#"{"tproxy":{"quicPolicy":"bad"}}"#, &mut dummy, false).is_err());
        assert!(parse_json_config_str(r#"{"unknownSection": {}}"#, &mut dummy, false).is_err());
        assert!(parse_json_config_str(r#"{"storage": {"blockedFile": "blocked"}}"#, &mut dummy, false).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_rc_to_json_roundtrip() {
        let dir = std::env::temp_dir().join(format!("xrouter_mig_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let rc_path = dir.join("rc");
        std::fs::write(
            &rc_path,
            "listen = mixed://127.0.0.1:7777\n\
             listen = tproxy://0.0.0.0:7893\n\
             proxy = socks5://127.0.0.1:1181\n\
             proxy2 = socks5://127.0.0.1:1182\n\
             alwaysProxy = true\n\
             udpAllowedPort = 53, 443, 10000-10010\n\
             ruleSet = direct https://example.com/cn.srs\n\
             ruleSet = proxy2 https://example.com/google.srs\n\
             tproxyQuicPolicy = allow\n\
             tproxyMark = 255\n\
             webAddr = 0.0.0.0:7778\n\
             webAuth = admin:pass123\n\
             webSessionTtl = 7d\n",
        )
        .unwrap();

        let p1 = parse_config_file(rc_path.to_str().unwrap(), None).unwrap();
        let json_str = config_to_json_string(&p1.config).unwrap();
        let json_path = dir.join("config.json");
        std::fs::write(&json_path, &json_str).unwrap();

        let p2 = parse_config_file(json_path.to_str().unwrap(), None).unwrap();
        assert_eq!(p2.config.quic_policy, crate::config::QuicPolicy::Allow);
        assert_eq!(p1.config.listens, p2.config.listens);
        assert_eq!(p1.config.parents, p2.config.parents);
        assert_eq!(p1.config.named_parents, p2.config.named_parents);
        assert_eq!(p1.config.always_proxy, p2.config.always_proxy);
        assert_eq!(p1.config.udp_allowed_port, p2.config.udp_allowed_port);
        assert_eq!(p1.config.rule_sets, p2.config.rule_sets);
        assert_eq!(p1.config.tproxy_mark, p2.config.tproxy_mark);
        assert_eq!(p1.config.web_addr, p2.config.web_addr);
        assert_eq!(p1.config.web_auth, p2.config.web_auth);
        assert_eq!(p1.config.web_session_ttl, p2.config.web_session_ttl);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_parse_json_dns_module() {
        let raw = r#"{
            "inbounds": [{ "type": "mixed", "listen": "127.0.0.1:7777" }],
            "outbounds": {
                "default": ["socks5://127.0.0.1:1080"],
                "named": { "proxy2": "socks5://127.0.0.1:1182" }
            },
            "dns": {
                "enabled": true,
                "listen": "::",
                "port": 5353,
                "protocols": ["udp", "tcp"],
                "strategy": "prefer_ipv4",
                "servers": {
                    "direct": [{ "address": "https://223.5.5.5/dns-query", "detour": "direct", "strategy": "ipv4 only" }],
                    "proxy": [
                        { "address": "tls://dns.google:853", "detour": "follow", "sni": "dns.google", "strategy": "prefer-ipv6" },
                        { "address": "udp://1.1.1.1:53", "detour": "proxy", "strategy": "ipv6_only" }
                    ],
                    "default": [{ "address": "tcp://8.8.8.8", "detour": "proxy2" }]
                },
                "bootstrap": "223.5.5.5:53",
                "timeout": "4s",
                "blockResponse": "zero",
                "cache": {
                    "enabled": true,
                    "capacity": 2048,
                    "minTtl": "30s",
                    "maxTtl": "12h",
                    "negativeTtl": "45s",
                    "serveStale": false
                }
            }
        }"#;

        let mut cfg = Config::default();
        parse_json_config_str(raw, &mut cfg, false).unwrap();
        assert!(cfg.dns.enabled);
        assert_eq!(cfg.dns.listen_addr().unwrap().to_string(), "[::]:5353");
        assert!(cfg.dns.enable_udp && cfg.dns.enable_tcp);
        assert_eq!(cfg.dns.servers.direct[0].proto, DnsProto::Https);
        assert_eq!(cfg.dns.servers.direct[0].path, "/dns-query");
        assert_eq!(cfg.dns.servers.proxy[0].proto, DnsProto::Tls);
        assert_eq!(cfg.dns.servers.proxy[0].detour, "follow");
        assert_eq!(cfg.dns.servers.proxy[0].server_name, "dns.google");
        assert_eq!(cfg.dns.servers.default[0].port, 53);
        assert_eq!(cfg.dns.servers.default[0].detour, "proxy2");
        assert_eq!(cfg.dns.bootstrap, "udp://223.5.5.5:53");
        assert_eq!(cfg.dns.block_response, DnsBlockResponse::Zero);
        assert_eq!(cfg.dns.cache.capacity, 2048);
        assert!(!cfg.dns.cache.serve_stale);
        assert_eq!(cfg.dns.strategy, DnsStrategy::PreferIpv4);
        assert_eq!(cfg.dns.servers.direct[0].strategy, DnsStrategy::Ipv4Only);
        assert_eq!(cfg.dns.servers.proxy[0].strategy, DnsStrategy::PreferIpv6);
        assert_eq!(cfg.dns.servers.proxy[1].strategy, DnsStrategy::Ipv6Only);
        assert_eq!(
            cfg.dns.servers.default[0].effective_strategy(cfg.dns.strategy),
            DnsStrategy::PreferIpv4
        );

        let rt_json = config_to_json_string(&cfg).unwrap();
        let mut cfg_rt = Config::default();
        parse_json_config_str(&rt_json, &mut cfg_rt, false).unwrap();
        assert_eq!(cfg_rt.dns, cfg.dns);

        // Invalid detour rejected
        let mut bad = Config::default();
        assert!(parse_json_config_str(
            r#"{"dns":{"enabled":true,"servers":{"default":[{"address":"udp://1.1.1.1","detour":"bad"}]}}}"#,
            &mut bad,
            false
        ).is_err());

        // Invalid protocol rejected
        assert!(parse_json_config_str(
            r#"{"dns":{"enabled":true,"protocols":["quic"],"servers":{"default":[{"address":"udp://1.1.1.1"}]}}}"#,
            &mut bad,
            false
        ).is_err());

        // Invalid strategy rejected
        assert!(parse_json_config_str(
            r#"{"dns":{"enabled":true,"servers":{"default":[{"address":"udp://1.1.1.1","strategy":"ipv5_only"}]}}}"#,
            &mut bad,
            false
        ).is_err());
    }

    #[test]
    fn quic_policy_global_and_legacy_config() {
        use crate::config::QuicPolicy;
        let mut defaults = Config::default();
        parse_json_config_str("{}", &mut defaults, false).unwrap();
        assert_eq!(defaults.quic_policy, QuicPolicy::Allow);
        for section in ["routing", "tproxy"] {
            let mut explicit = Config::default();
            let proxy = serde_json::json!({(section): {"quicPolicy": "block-proxy"}});
            parse_json_config_str(&proxy.to_string(), &mut explicit, false).unwrap();
            assert_eq!(explicit.quic_policy, QuicPolicy::BlockProxy);
            let mut cfg = Config::default();
            let json = serde_json::json!({(section): {"quicPolicy": "block-all"}});
            parse_json_config_str(&json.to_string(), &mut cfg, false).unwrap();
            assert_eq!(cfg.quic_policy, QuicPolicy::BlockAll);
        }
        let conflict = r#"{"routing":{"quicPolicy":"allow"},"tproxy":{"quicPolicy":"block-all"}}"#;
        assert!(parse_json_config_str(conflict, &mut Config::default(), false).is_err());
    }
}
