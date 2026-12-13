use std::path::Path;

use crate::cli::args::RunArgs;
use crate::config::{
    parse_duration, parse_port_allow_entry, parse_proxy_name, parse_rule_action, Config,
    ListenConfig, ParentKind, ParentProxyConfig, RuleSetConfig, DEFAULT_LISTEN_ADDR,
};
use crate::error::{CowError, Result};
use crate::url::{check_server_addr, expand_tilde, is_file_exists, split_host_port};

#[derive(Debug, Clone)]
pub struct ParsedConfig {
    pub config: Config,
    pub need_upgrade: bool,
    pub warnings: Vec<String>,
}

pub fn redact_proxy_url(raw: &str) -> String {
    let Some(at) = raw.rfind('@') else {
        return raw.to_string();
    };
    if let Some(scheme) = raw.find("://") {
        if scheme + 3 <= at {
            return format!("{}***@{}", &raw[..scheme + 3], &raw[at + 1..]);
        }
    }
    format!("***@{}", &raw[at + 1..])
}

pub(crate) fn is_user_passwd_valid(val: &str) -> bool {
    let Some((u, p)) = val.split_once(':') else {
        return false;
    };
    !u.is_empty() && !p.is_empty()
}

pub fn parse_socks5_parent(val: &str) -> Result<ParentProxyConfig> {
    let (user, passwd, addr) = if let Some((creds, addr)) = val.rsplit_once('@') {
        let Some((u, p)) = creds.split_once(':') else {
            return Err(CowError::Config(
                "parent socks5 credentials must be user:password".into(),
            ));
        };
        if u.is_empty() || p.is_empty() {
            return Err(CowError::Config(
                "parent socks5 credentials must be user:password".into(),
            ));
        }
        if u.len() > 255 || p.len() > 255 {
            return Err(CowError::Config(
                "parent socks5 username/password too long (max 255 bytes)".into(),
            ));
        }
        (u.to_string(), p.to_string(), addr.to_string())
    } else {
        (String::new(), String::new(), val.to_string())
    };
    check_server_addr(&addr)
        .map_err(|e| CowError::Config(format!("parent socks server: {e}")))?;
    Ok(ParentProxyConfig {
        name: String::new(),
        order: 0,
        kind: ParentKind::Socks5,
        server: addr,
        user,
        passwd,
    })
}

pub fn parse_http_parent(val: &str) -> Result<ParentProxyConfig> {
    let (user, passwd, addr) = if let Some((creds, addr)) = val.rsplit_once('@') {
        let Some((u, p)) = creds.split_once(':') else {
            return Err(CowError::Config(
                "parent http credentials must be user:password".into(),
            ));
        };
        if u.is_empty() || p.is_empty() {
            return Err(CowError::Config(
                "parent http credentials must be user:password".into(),
            ));
        }
        (u.to_string(), p.to_string(), addr.to_string())
    } else {
        (String::new(), String::new(), val.to_string())
    };
    check_server_addr(&addr)
        .map_err(|e| CowError::Config(format!("parent http server: {e}")))?;
    Ok(ParentProxyConfig {
        name: String::new(),
        order: 0,
        kind: ParentKind::Http,
        server: addr,
        user,
        passwd,
    })
}

pub(crate) fn parse_parent_proxy_url(val: &str) -> Result<ParentProxyConfig> {
    let Some((proto, rest)) = val.split_once("://") else {
        return Err(CowError::Config(format!(
            "proxy has no protocol specified: {}",
            redact_proxy_url(val)
        )));
    };
    if proto.is_empty() {
        return Err(CowError::Config(format!(
            "proxy has no protocol specified: {}",
            redact_proxy_url(val)
        )));
    }
    match proto.to_ascii_lowercase().as_str() {
        "socks5" => parse_socks5_parent(rest),
        "http" => parse_http_parent(rest),
        _ => Err(CowError::Config(format!("no such protocol {proto:?}"))),
    }
}

pub fn parse_listen_entry(val: &str) -> Result<(ListenConfig, bool)> {
    let (protocol, server, legacy_upgrade) = if let Some((proto, rest)) = val.split_once("://") {
        if proto.is_empty() {
            return Err(CowError::Config(format!(
                "listen has no protocol specified: {val}"
            )));
        }
        (proto.to_ascii_lowercase(), rest, false)
    } else {
        ("http".to_string(), val, true)
    };

    let fields: Vec<&str> = server.split_whitespace().collect();
    if fields.is_empty() {
        return Err(CowError::Config(format!(
            "empty listen = {protocol}:// address"
        )));
    }

    let lc = match protocol.as_str() {
        "http" => {
            if fields.len() > 2 {
                return Err(CowError::Config(format!(
                    "too many fields in listen = http:// {server}"
                )));
            }
            check_server_addr(fields[0])
                .map_err(|e| CowError::Config(format!("listen http server: {e}")))?;
            ListenConfig::Http {
                addr: fields[0].to_string(),
                addr_in_pac: fields.get(1).copied().unwrap_or("").to_string(),
            }
        }
        "socks5" => {
            if fields.len() > 1 {
                return Err(CowError::Config(format!(
                    "too many fields in listen = socks5:// {server}"
                )));
            }
            check_server_addr(fields[0])
                .map_err(|e| CowError::Config(format!("listen socks5 server: {e}")))?;
            ListenConfig::Socks5 {
                addr: fields[0].to_string(),
            }
        }
        "mixed" => {
            if fields.len() > 2 {
                return Err(CowError::Config(format!(
                    "too many fields in listen = mixed:// {server}"
                )));
            }
            check_server_addr(fields[0])
                .map_err(|e| CowError::Config(format!("listen mixed server: {e}")))?;
            ListenConfig::Mixed {
                addr: fields[0].to_string(),
                addr_in_pac: fields.get(1).copied().unwrap_or("").to_string(),
            }
        }
        "tproxy" => {
            if fields.len() > 1 {
                return Err(CowError::Config(format!(
                    "too many fields in listen = tproxy:// {server}"
                )));
            }
            check_server_addr(fields[0])
                .map_err(|e| CowError::Config(format!("listen tproxy server: {e}")))?;
            ListenConfig::Tproxy {
                addr: fields[0].to_string(),
            }
        }
        _ => {
            return Err(CowError::Config(format!(
                "no such listen protocol {protocol:?}"
            )));
        }
    };

    Ok((lc, legacy_upgrade))
}

pub(crate) fn infer_ruleset_format(src: &str, explicit: &str) -> Result<String> {
    if !explicit.is_empty() {
        let f = explicit.trim().to_ascii_lowercase();
        if f != "json" && f != "srs" {
            return Err(CowError::Config(format!(
                "unsupported ruleSet format {explicit:?} (expected json or srs)"
            )));
        }
        return Ok(f);
    }
    let clean = strip_url_query_fragment(src);
    let lower = clean.to_ascii_lowercase();
    if lower.ends_with(".srs") {
        Ok("srs".to_string())
    } else if lower.ends_with(".json") {
        Ok("json".to_string())
    } else {
        Ok(String::new())
    }
}

fn strip_url_query_fragment(src: &str) -> &str {
    let lower = src.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        let rest = &src[src.find("://").unwrap() + 3..];
        let path_part = match rest.find('/') {
            Some(i) => &rest[i..],
            None => "",
        };
        match path_part.find(['?', '#']) {
            Some(i) => &path_part[..i],
            None => path_part,
        }
    } else {
        src
    }
}

pub(crate) fn derive_ruleset_name(src: &str, existing: &[RuleSetConfig]) -> String {
    let lower_src = src.to_ascii_lowercase();
    let mut base = if lower_src.starts_with("http://") || lower_src.starts_with("https://") {
        let rest = &src[src.find("://").unwrap() + 3..];
        let (host, path_part) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let path_clean = match path_part.find(['?', '#']) {
            Some(i) => &path_part[..i],
            None => path_part,
        };
        let fname = Path::new(path_clean)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if fname.is_empty() || fname == "." || fname == "/" {
            host.to_string()
        } else {
            fname.to_string()
        }
    } else {
        Path::new(src)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string()
    };

    let lower = base.to_ascii_lowercase();
    if lower.ends_with(".srs") {
        base.truncate(base.len() - 4);
    } else if lower.ends_with(".json") {
        base.truncate(base.len() - 5);
    }
    if base.is_empty() || base == "." || base == "/" {
        base = format!("rule-{}", existing.len() + 1);
    }

    let mut name = base.clone();
    let mut suffix = 2usize;
    loop {
        if !existing.iter().any(|rs| rs.name == name) {
            return name;
        }
        name = format!("{base}-{suffix}");
        suffix += 1;
    }
}

fn parse_bool(val: &str, key: &str) -> Result<bool> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(CowError::Config(format!("{key} should be true or false"))),
    }
}

fn parse_i32(val: &str, key: &str) -> Result<i32> {
    val.parse::<i32>()
        .map_err(|_| CowError::Config(format!("{key} should be an integer")))
}

pub(crate) fn parse_int_auto_radix(val: &str) -> Result<i32> {
    let s = val.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i32::from_str_radix(hex, 16)
            .map_err(|_| CowError::Config(format!("invalid hex integer {val:?}")))
    } else if let Some(oct) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        i32::from_str_radix(oct, 8)
            .map_err(|_| CowError::Config(format!("invalid octal integer {val:?}")))
    } else {
        s.parse::<i32>()
            .map_err(|_| CowError::Config(format!("invalid integer {val:?}")))
    }
}

pub fn parse_config_file(rc_path: &str, cli_override: Option<&RunArgs>) -> Result<ParsedConfig> {
    let expanded_rc = expand_tilde(rc_path);
    is_file_exists(&expanded_rc)
        .map_err(|e| CowError::Config(format!("config file not accessible ({expanded_rc}): {e}")))?;

    let raw_bytes = std::fs::read(&expanded_rc)
        .map_err(|e| CowError::Config(format!("error opening config file {expanded_rc}: {e}")))?;
    let content_bytes = raw_bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw_bytes);
    let content = std::str::from_utf8(content_bytes)
        .map_err(|e| CowError::Config(format!("config file is not valid UTF-8: {e}")))?;

    let mut cfg = Config::new(&expanded_rc);
    let cmd_has_listen = cli_override.and_then(|a| a.listen.as_ref()).is_some();
    if let Some(listen) = cli_override.and_then(|a| a.listen.as_ref()) {
        let (lc, _) = parse_listen_entry(listen)?;
        cfg.listens.push(lc);
    }

    let mut need_upgrade = false;
    let mut warnings = Vec::new();

    let lower_path = expanded_rc.to_ascii_lowercase();
    let trimmed = content.trim_start();
    let is_json = lower_path.ends_with(".json")
        || lower_path.ends_with(".jsonc")
        || trimmed.starts_with('{')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*");

    if is_json {
        crate::config::json::parse_json_config_str(content, &mut cfg, cmd_has_listen)?;
    } else {
        for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(CowError::Config(format!(
                "config syntax error on line {line_no}"
            )));
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() {
            return Err(CowError::Config(format!(
                "empty option key on line {line_no}"
            )));
        }

        if let Some((norm_key, p_idx)) = parse_proxy_name(key) {
            if p_idx >= 1 {
                if val.is_empty() {
                    return Err(CowError::Config(format!(
                        "empty {key}, please comment or remove unused option"
                    )));
                }
                if cfg.named_parents.iter().any(|p| p.name == norm_key) {
                    return Err(CowError::Config(format!(
                        "duplicate parent proxy {norm_key:?}"
                    )));
                }
                let mut pp = parse_parent_proxy_url(val)?;
                pp.name = norm_key;
                pp.order = p_idx;
                cfg.named_parents.push(pp);
                continue;
            }
        }

        if val.is_empty() && key != "logFile" {
            return Err(CowError::Config(format!(
                "empty {key}, please comment or remove unused option"
            )));
        }

        let limit = || val.parse::<u16>().map_err(|_| {
            CowError::Config(format!("{key} must be between 1 and 65535"))
        });
        match key {
            "listen" => {
                if !cmd_has_listen {
                    let (lc, upg) = parse_listen_entry(val)?;
                    if upg {
                        need_upgrade = true;
                    }
                    cfg.listens.push(lc);
                }
            }
            "proxy" => {
                let pp = parse_parent_proxy_url(val)?;
                cfg.parents.push(pp);
            }
            "socksParent" => {
                let pp = parse_socks5_parent(val)?;
                cfg.parents.push(pp);
                need_upgrade = true;
            }
            "addrInPAC" => {
                need_upgrade = true;
                for (i, part) in val.split(',').enumerate() {
                    if part.is_empty() {
                        continue;
                    }
                    if i >= cfg.listens.len() {
                        return Err(CowError::Config(
                            "addrInPAC specified before or with more entries than listen".into(),
                        ));
                    }
                    let s = part.trim();
                    let Some((host, _)) = split_host_port(s) else {
                        return Err(CowError::Config(format!("proxy address in PAC invalid: {s}")));
                    };
                    if host == "0.0.0.0" {
                        return Err(CowError::Config(
                            "can't use 0.0.0.0 as proxy address in PAC".into(),
                        ));
                    }
                    match &mut cfg.listens[i] {
                        ListenConfig::Http { addr_in_pac, .. }
                        | ListenConfig::Mixed { addr_in_pac, .. } => {
                            *addr_in_pac = s.to_string();
                        }
                        _ => {
                            return Err(CowError::Config(
                                "can't specify address in PAC for non http/mixed proxy".into(),
                            ));
                        }
                    }
                }
            }
            "logFile" => cfg.log_file = expand_tilde(val),
            "alwaysProxy" => cfg.always_proxy = parse_bool(val, "alwaysProxy")?,
            "tunnelAllowedPort" => {
                for s in val.split(',') {
                    let s = s.trim();
                    let _: u16 = s
                        .parse()
                        .map_err(|_| CowError::Config(format!("tunnel allowed ports: {s:?}")))?;
                    cfg.tunnel_allowed_port.insert(s.to_string());
                }
            }
            "udpAllowedPort" => {
                for s in val.split(',') {
                    let s = s.trim();
                    if s.is_empty() {
                        continue;
                    }
                    let (min_p, max_p, is_all) = parse_port_allow_entry(s)?;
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
                            .push(crate::config::PortRange {
                                min: min_p,
                                max: max_p,
                            });
                    }
                }
            }
            "statFile" => cfg.stat_file = expand_tilde(val),
            "faultFile" => cfg.fault_file = expand_tilde(val),
            "proxyFile" => {
                let p = expand_tilde(val);
                is_file_exists(&p)
                    .map_err(|e| CowError::Config(format!("proxy file: {e}")))?;
                cfg.proxy_file = p;
            }
            "directFile" => {
                let p = expand_tilde(val);
                is_file_exists(&p)
                    .map_err(|e| CowError::Config(format!("direct file: {e}")))?;
                cfg.direct_file = p;
            }
            "blockFile" => {
                let p = expand_tilde(val);
                is_file_exists(&p)
                    .map_err(|e| CowError::Config(format!("block file: {e}")))?;
                cfg.block_file = p;
            }
            "userPasswd" => {
                if !is_user_passwd_valid(val) {
                    return Err(CowError::Config(
                        "userPassword syntax wrong, should be in the form of user:passwd".into(),
                    ));
                }
                cfg.user_passwd = val.to_string();
            }
            "userPasswdFile" => {
                let p = expand_tilde(val);
                is_file_exists(&p)
                    .map_err(|e| CowError::Config(format!("userPasswdFile: {e}")))?;
                cfg.user_passwd_file = p;
            }
            "allowedClient" => cfg.allowed_client = val.to_string(),
            "authTimeout" => cfg.auth_timeout = parse_duration(val)?,
            "core" => cfg.core = parse_i32(val, "core")?,
            "httpErrorCode" => cfg.http_error_code = parse_i32(val, "httpErrorCode")?,
            "readTimeout" => cfg.read_timeout = parse_duration(val)?,
            "dialTimeout" => cfg.dial_timeout = parse_duration(val)?,
            "raceDelay" => cfg.race_delay = parse_duration(val)?,
            "detectSSLErr" => cfg.detect_ssl_err = parse_bool(val, "detectSSLErr")?,
            "estimateTarget" => cfg.estimate_target = val.to_string(),
            "ruleSet" => {
                let fields: Vec<&str> = val.split_whitespace().collect();
                if fields.len() < 2 || fields.len() > 3 {
                    return Err(CowError::Config(format!(
                        "ruleSet syntax wrong {val:?}, expected: <direct|proxy|proxy1|...|block> <url-or-path> [json|srs]"
                    )));
                }
                let action = parse_rule_action(fields[0]).ok_or_else(|| {
                    CowError::Config(format!(
                        "ruleSet action {:?} invalid, expected direct, block, or proxy/proxyN",
                        fields[0]
                    ))
                })?;
                let raw_src = fields[1];
                let lower_src = raw_src.to_ascii_lowercase();
                let remote =
                    lower_src.starts_with("http://") || lower_src.starts_with("https://");
                let src = if remote {
                    let rest = &raw_src[raw_src.find("://").unwrap() + 3..];
                    let host = rest.split('/').next().unwrap_or("");
                    if host.is_empty() {
                        return Err(CowError::Config(format!("ruleSet URL invalid {raw_src:?}")));
                    }
                    raw_src.to_string()
                } else {
                    let expanded = expand_tilde(raw_src);
                    let p = Path::new(&expanded);
                    if !p.is_absolute() && !cfg.dir.is_empty() {
                        Path::new(&cfg.dir).join(p).to_string_lossy().into_owned()
                    } else {
                        expanded
                    }
                };
                let explicit_fmt = fields.get(2).copied().unwrap_or("");
                let format = infer_ruleset_format(&src, explicit_fmt)?;
                let name = derive_ruleset_name(&src, &cfg.rule_sets);
                cfg.rule_sets.push(RuleSetConfig {
                    name,
                    action,
                    format,
                    source: src,
                    remote,
                });
            }
            "ruleUpdateInterval" => cfg.rule_update_interval = parse_duration(val)?,
            "ruleCacheDir" => cfg.rule_cache_dir = expand_tilde(val),
            "webAddr" => {
                check_server_addr(val)
                    .map_err(|e| CowError::Config(format!("webAddr invalid: {e}")))?;
                cfg.web_addr = val.to_string();
            }
            "webAuth" => {
                if !is_user_passwd_valid(val) {
                    return Err(CowError::Config(
                        "webAuth syntax wrong, should be user:password".into(),
                    ));
                }
                cfg.web_auth = val.to_string();
            }
            "webSessionTtl" => {
                let d = parse_duration(val)?;
                if d.is_zero() {
                    return Err(CowError::Config("webSessionTtl must be > 0".into()));
                }
                cfg.web_session_ttl = d;
            }
            "tproxyMark" => {
                let n = parse_int_auto_radix(val)?;
                if n < 0 {
                    return Err(CowError::Config(format!(
                        "tproxyMark invalid {val:?}: must be non-negative integer"
                    )));
                }
                cfg.tproxy_mark = n;
            }
            "maxTcpConnections" => cfg.limits.max_tcp_connections = limit()?,
            "maxTcpConnectionsPerClient" => cfg.limits.max_tcp_connections_per_client = limit()?,
            "maxPendingHandshakes" => cfg.limits.max_pending_handshakes = limit()?,
            "maxPendingHandshakesPerClient" => cfg.limits.max_pending_handshakes_per_client = limit()?,
            "maxUdpFlows" => cfg.limits.max_udp_flows = limit()?,
            "maxUdpFlowsPerClient" => cfg.limits.max_udp_flows_per_client = limit()?,
            "maxDnsQueries" => cfg.limits.max_dns_queries = limit()?,
            "quicPolicy" | "tproxyQuicPolicy" => {
                cfg.quic_policy = serde_json::from_value(serde_json::Value::String(val.into()))
                    .map_err(|e| CowError::Config(format!("quicPolicy: {e}")))?;
            }
            "tproxySniff" => cfg.tproxy_sniff = parse_bool(val, "tproxySniff")?,
            "tproxySniffTimeout" => {
                let d = parse_duration(val)?;
                if d.is_zero() {
                    return Err(CowError::Config(
                        "tproxySniffTimeout must be > 0".into(),
                    ));
                }
                cfg.tproxy_sniff_timeout = d;
            }
            other => return Err(CowError::Config(format!("no such option {other:?}"))),
        }
    }
    }

    cfg.limits.validate()?;
    if let Some(cli) = cli_override {
        if let Some(c) = cli.core {
            if c != 0 {
                cfg.core = c;
            }
        }
        if let Some(ref lf) = cli.log_file {
            if !lf.is_empty() {
                cfg.log_file = expand_tilde(lf);
            }
        }
        if let Some(ref wa) = cli.web_addr {
            if !wa.is_empty() {
                cfg.web_addr = wa.clone();
            }
        }
        if let Some(ref wauth) = cli.web_auth {
            if !wauth.is_empty() {
                cfg.web_auth = wauth.clone();
            }
        }
        cfg.estimate_timeout = cli.estimate_timeout;
    }

    cfg.named_parents.sort_by(|a, b| {
        a.order
            .cmp(&b.order)
            .then_with(|| a.name.cmp(&b.name))
    });

    if cfg.listens.is_empty() {
        cfg.listens.push(ListenConfig::Http {
            addr: DEFAULT_LISTEN_ADDR.to_string(),
            addr_in_pac: String::new(),
        });
    }
    if !cfg.web_addr.is_empty() {
        check_server_addr(&cfg.web_addr)
            .map_err(|e| CowError::Config(format!("webAddr invalid: {e}")))?;
    }
    if !cfg.web_auth.is_empty() && !is_user_passwd_valid(&cfg.web_auth) {
        return Err(CowError::Config(
            "webAuth syntax wrong, should be user:password".into(),
        ));
    }
    for rs in &cfg.rule_sets {
        if rs.action.is_proxy() && !cfg.has_rule_proxy(rs.action.as_str()) {
            warnings.push(format!(
                "warning: ruleSet {:?} references unconfigured proxy {:?}",
                rs.name,
                rs.action.as_str()
            ));
        }
    }

    Ok(ParsedConfig {
        config: cfg,
        need_upgrade,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_parse_duration() {
        assert_eq!(parse_duration("0").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("5s").unwrap(), Duration::from_secs(5));
        assert_eq!(parse_duration("24h").unwrap(), Duration::from_secs(86400));
        assert_eq!(
            parse_duration("1h30m").unwrap(),
            Duration::from_secs(5400)
        );
        assert_eq!(
            parse_duration("1.5s").unwrap(),
            Duration::from_millis(1500)
        );
    }

    #[test]
    fn test_parse_listen_and_ports() {
        let (l1, u1) = parse_listen_entry("http://127.0.0.1:8888").unwrap();
        assert!(!u1);
        assert_eq!(
            l1,
            ListenConfig::Http {
                addr: "127.0.0.1:8888".into(),
                addr_in_pac: String::new()
            }
        );
        let (l2, _) = parse_listen_entry("mixed://127.0.0.1:7777 1.2.3.4:5678").unwrap();
        assert_eq!(
            l2,
            ListenConfig::Mixed {
                addr: "127.0.0.1:7777".into(),
                addr_in_pac: "1.2.3.4:5678".into()
            }
        );
        let (l3, _) = parse_listen_entry("tproxy://0.0.0.0:7893").unwrap();
        assert_eq!(
            l3,
            ListenConfig::Tproxy {
                addr: "0.0.0.0:7893".into()
            }
        );
        let (_, u4) = parse_listen_entry("127.0.0.1:7777").unwrap();
        assert!(u4);
    }

    #[test]
    fn test_parse_rc_full() {
        let dir = std::env::temp_dir().join(format!("cow_cfg_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let rc = dir.join("rc");
        std::fs::write(
            &rc,
            "\u{FEFF}# sample rc\n\
             listen = mixed://127.0.0.1:7777\n\
             listen = tproxy://0.0.0.0:7893\n\
             tproxyMark = 0xff\n\
             tproxySniff = true\n\
             tproxySniffTimeout = 200ms\n\
             proxy = socks5://u1:p1@127.0.0.1:1080\n\
             proxy1 = http://u2:p2@10.0.0.2:8080\n\
             udpAllowedPort = 53, 443, 10000-10005\n\
             ruleSet = proxy1 https://example.com/cn.srs\n\
             webAddr = 127.0.0.1:7778\n\
             webAuth = admin:secret\n",
        )
        .unwrap();

        let parsed = parse_config_file(rc.to_str().unwrap(), None).unwrap();
        assert_eq!(parsed.config.listens.len(), 2);
        assert_eq!(parsed.config.tproxy_mark, 255);
        assert_eq!(
            parsed.config.tproxy_sniff_timeout,
            Duration::from_millis(200)
        );
        assert_eq!(parsed.config.parents.len(), 1);
        assert_eq!(parsed.config.named_parents.len(), 1);
        assert_eq!(parsed.config.named_parents[0].name, "proxy1");
        assert!(parsed.config.is_udp_port_allowed(53));
        assert!(parsed.config.is_udp_port_allowed(10003));
        assert!(!parsed.config.is_udp_port_allowed(80));
        assert_eq!(parsed.config.rule_sets.len(), 1);
        assert_eq!(parsed.config.rule_sets[0].format, "srs");
        assert!(parsed.warnings.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_redact_proxy_url() {
        assert_eq!(
            redact_proxy_url("socks5://user:pass@127.0.0.1:1080"),
            "socks5://***@127.0.0.1:1080"
        );
    }
}
