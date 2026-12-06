pub mod json;
pub mod parser;
pub mod reload;

use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{CowError, Result};
use crate::url::{get_user_home_dir, parse_port_number};

pub const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:7777";
pub const DEFAULT_ESTIMATE_TARGET: &str = "connect.rom.miui.com/generate_204";
pub const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_RACE_DELAY: Duration = Duration::from_millis(500);
pub const DEFAULT_TPROXY_SNIFF_TIMEOUT: Duration = Duration::from_millis(150);
pub const DEFAULT_WEB_SESSION_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
pub const JSON_CONFIG_FNAME: &str = "config.json";

pub const DEFAULT_TUNNEL_ALLOWED_PORTS: &[&str] = &[
    "22", "80", "443", "873", "143", "220", "585", "993", "109", "110", "473", "995", "5222",
    "5269", "2401", "3690", "9418",
];

#[cfg(not(windows))]
pub const RC_FNAME: &str = "rc";
#[cfg(not(windows))]
pub const BLOCKED_FNAME: &str = "blocked";
#[cfg(not(windows))]
pub const DIRECT_FNAME: &str = "direct";
#[cfg(not(windows))]
pub const STAT_FNAME: &str = "stat";
#[cfg(not(windows))]
pub const NEW_LINE: &str = "\n";

#[cfg(windows)]
pub const RC_FNAME: &str = "rc.txt";
#[cfg(windows)]
pub const BLOCKED_FNAME: &str = "blocked.txt";
#[cfg(windows)]
pub const DIRECT_FNAME: &str = "direct.txt";
#[cfg(windows)]
pub const STAT_FNAME: &str = "stat.txt";
#[cfg(windows)]
pub const NEW_LINE: &str = "\r\n";

pub fn get_default_rc_file() -> String {
    #[cfg(not(windows))]
    {
        let dir = Path::new(&get_user_home_dir()).join(".xrouter");
        let json_path = dir.join(JSON_CONFIG_FNAME);
        if json_path.exists() {
            return json_path.to_string_lossy().into_owned();
        }
        dir.join(RC_FNAME).to_string_lossy().into_owned()
    }
    #[cfg(windows)]
    {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let json_path = dir.join(JSON_CONFIG_FNAME);
                if json_path.exists() {
                    return json_path.to_string_lossy().into_owned();
                }
                return dir.join(RC_FNAME).to_string_lossy().into_owned();
            }
        }
        if Path::new(JSON_CONFIG_FNAME).exists() {
            return JSON_CONFIG_FNAME.to_string();
        }
        std::path::PathBuf::from(RC_FNAME).to_string_lossy().into_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RuleAction(pub String);

impl RuleAction {
    pub const DIRECT: &'static str = "direct";
    pub const PROXY: &'static str = "proxy";
    pub const BLOCK: &'static str = "block";

    pub fn direct() -> Self {
        Self(Self::DIRECT.to_string())
    }
    pub fn proxy() -> Self {
        Self(Self::PROXY.to_string())
    }
    pub fn block() -> Self {
        Self(Self::BLOCK.to_string())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn is_direct(&self) -> bool {
        self.0 == Self::DIRECT
    }
    pub fn is_block(&self) -> bool {
        self.0 == Self::BLOCK
    }
    pub fn is_proxy(&self) -> bool {
        is_proxy_rule_action(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub min: u16,
    pub max: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortAllowPolicy {
    pub restrict: bool,
    pub allow_all: bool,
    pub ports: HashSet<u16>,
    pub ranges: Vec<PortRange>,
}

impl PortAllowPolicy {
    pub fn allows(&self, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        if !self.restrict || self.allow_all {
            return true;
        }
        if self.ports.contains(&port) {
            return true;
        }
        self.ranges.iter().any(|r| port >= r.min && port <= r.max)
    }
}

pub fn parse_port_allow_entry(s: &str) -> Result<(u16, u16, bool)> {
    let token = s.trim();
    if token.is_empty() {
        return Err(CowError::Config("empty port entry".into()));
    }
    if token.eq_ignore_ascii_case("all") || token == "*" {
        return Ok((0, 0, true));
    }
    if let Some((a, b)) = token.split_once('-') {
        let start = parse_port_number(a)?;
        let end = parse_port_number(b)?;
        if start > end {
            return Err(CowError::Config(format!("invalid port range {token:?}")));
        }
        return Ok((start, end, false));
    }
    let p = parse_port_number(token)?;
    Ok((p, p, false))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSetConfig {
    pub name: String,
    pub action: RuleAction,
    pub format: String, // "json", "srs", or ""
    pub source: String,
    pub remote: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenConfig {
    Http { addr: String, addr_in_pac: String },
    Socks5 { addr: String },
    Mixed { addr: String, addr_in_pac: String },
    Tproxy { addr: String },
}

impl ListenConfig {
    pub fn addr(&self) -> &str {
        match self {
            ListenConfig::Http { addr, .. }
            | ListenConfig::Socks5 { addr }
            | ListenConfig::Mixed { addr, .. }
            | ListenConfig::Tproxy { addr } => addr,
        }
    }

    pub fn label(&self) -> String {
        match self {
            ListenConfig::Http { addr, .. } => format!("http://{addr}"),
            ListenConfig::Socks5 { addr } => format!("socks5://{addr}"),
            ListenConfig::Mixed { addr, .. } => format!("mixed://{addr}"),
            ListenConfig::Tproxy { addr } => format!("tproxy://{addr}"),
        }
    }

    pub fn gen_config(&self) -> String {
        match self {
            ListenConfig::Http { addr, addr_in_pac } => {
                if addr_in_pac.is_empty() {
                    format!("listen = http://{addr}")
                } else {
                    format!("listen = http://{addr} {addr_in_pac}")
                }
            }
            ListenConfig::Socks5 { addr } => format!("listen = socks5://{addr}"),
            ListenConfig::Mixed { addr, addr_in_pac } => {
                if addr_in_pac.is_empty() {
                    format!("listen = mixed://{addr}")
                } else {
                    format!("listen = mixed://{addr} {addr_in_pac}")
                }
            }
            ListenConfig::Tproxy { addr } => format!("listen = tproxy://{addr}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParentKind {
    Socks5,
    Http,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentProxyConfig {
    pub name: String,  // empty for default pool entries, "proxy1".. for named
    pub order: usize,  // numeric suffix for named proxies
    pub kind: ParentKind,
    pub server: String,
    pub user: String,
    pub passwd: String,
}

impl ParentProxyConfig {
    pub fn gen_config(&self) -> String {
        let proto = match self.kind {
            ParentKind::Socks5 => "socks5",
            ParentKind::Http => "http",
        };
        if self.user.is_empty() {
            format!("proxy = {proto}://{}", self.server)
        } else {
            format!("proxy = {proto}://{}:{}@{}", self.user, self.passwd, self.server)
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub rc_file: String,
    pub dir: String,
    pub log_file: String,
    pub always_proxy: bool,

    pub listens: Vec<ListenConfig>,
    pub parents: Vec<ParentProxyConfig>,
    pub named_parents: Vec<ParentProxyConfig>,

    pub tunnel_allowed_port: HashSet<String>,
    pub udp_allowed_port: PortAllowPolicy,

    pub rule_sets: Vec<RuleSetConfig>,
    pub rule_update_interval: Duration,
    pub rule_cache_dir: String,

    pub user_passwd: String,
    pub user_passwd_file: String,
    pub allowed_client: String,
    pub auth_timeout: Duration,

    pub dial_timeout: Duration,
    pub read_timeout: Duration,
    pub race_delay: Duration,

    pub core: i32,
    pub detect_ssl_err: bool,
    pub http_error_code: i32,

    pub stat_file: String,
    pub blocked_file: String,
    pub direct_file: String,
    pub fault_file: String,

    pub print_ver: bool,
    pub estimate_timeout: bool,
    pub estimate_target: String,

    pub web_addr: String,
    pub web_auth: String,
    pub web_session_ttl: Duration,

    pub tproxy_mark: i32,
    pub tproxy_sniff: bool,
    pub tproxy_sniff_timeout: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self::new("")
    }
}

impl Config {
    pub fn new(rc_file: &str) -> Self {
        let dir = if rc_file.is_empty() {
            String::new()
        } else {
            Path::new(rc_file)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| ".".to_string())
        };
        let join_dir = |name: &str| -> String {
            if dir.is_empty() {
                name.to_string()
            } else {
                Path::new(&dir).join(name).to_string_lossy().into_owned()
            }
        };
        let tunnel_allowed_port: HashSet<String> = DEFAULT_TUNNEL_ALLOWED_PORTS
            .iter()
            .map(|s| (*s).to_string())
            .collect();

        Self {
            rc_file: rc_file.to_string(),
            dir: dir.clone(),
            log_file: String::new(),
            always_proxy: false,
            listens: Vec::new(),
            parents: Vec::new(),
            named_parents: Vec::new(),
            tunnel_allowed_port,
            udp_allowed_port: PortAllowPolicy::default(),
            rule_sets: Vec::new(),
            rule_update_interval: Duration::from_secs(24 * 3600),
            rule_cache_dir: join_dir("rules"),
            user_passwd: String::new(),
            user_passwd_file: String::new(),
            allowed_client: String::new(),
            auth_timeout: Duration::from_secs(2 * 3600),
            dial_timeout: DEFAULT_DIAL_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            race_delay: DEFAULT_RACE_DELAY,
            core: 2,
            detect_ssl_err: true,
            http_error_code: 0,
            stat_file: join_dir(STAT_FNAME),
            blocked_file: join_dir(BLOCKED_FNAME),
            direct_file: join_dir(DIRECT_FNAME),
            fault_file: join_dir("faults.json"),
            print_ver: false,
            estimate_timeout: true,
            estimate_target: DEFAULT_ESTIMATE_TARGET.to_string(),
            web_addr: String::new(),
            web_auth: String::new(),
            web_session_ttl: DEFAULT_WEB_SESSION_TTL,
            tproxy_mark: 0,
            tproxy_sniff: true,
            tproxy_sniff_timeout: DEFAULT_TPROXY_SNIFF_TIMEOUT,
        }
    }

    pub fn is_tunnel_port_allowed(&self, port: &str) -> bool {
        self.tunnel_allowed_port.is_empty() || self.tunnel_allowed_port.contains(port)
    }

    pub fn is_udp_port_allowed(&self, port: u16) -> bool {
        self.udp_allowed_port.allows(port)
    }

    pub fn has_rule_proxy(&self, name: &str) -> bool {
        let Some((norm, idx)) = parse_proxy_name(name) else {
            return false;
        };
        if idx == 0 {
            return !self.parents.is_empty();
        }
        self.named_parents.iter().any(|p| p.name == norm)
    }

    pub fn has_tproxy_listener(&self) -> bool {
        self.listens
            .iter()
            .any(|l| matches!(l, ListenConfig::Tproxy { .. }))
    }
}

pub fn parse_proxy_name(s: &str) -> Option<(String, usize)> {
    let lower = s.trim().to_ascii_lowercase();
    if lower == RuleAction::PROXY {
        return Some((lower, 0));
    }
    let suffix = lower.strip_prefix("proxy")?;
    let first = suffix.as_bytes().first().copied()?;
    if !(b'1'..=b'9').contains(&first) {
        return None;
    }
    if !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let idx: usize = suffix.parse().ok()?;
    if idx < 1 {
        return None;
    }
    Some((format!("proxy{idx}"), idx))
}

pub fn is_proxy_rule_action(act: &str) -> bool {
    parse_proxy_name(act).is_some()
}

pub fn parse_rule_action(s: &str) -> Option<RuleAction> {
    let trimmed = s.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        RuleAction::DIRECT => Some(RuleAction::direct()),
        RuleAction::BLOCK => Some(RuleAction::block()),
        _ => parse_proxy_name(&trimmed).map(|(norm, _)| RuleAction(norm)),
    }
}

/// Parses Go-style duration strings (e.g. `"0"`, `"500ms"`, `"1.5s"`, `"2m30s"`, `"24h"`, `"100us"`).
pub fn parse_go_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    if s.is_empty() {
        return Err(CowError::Config("empty duration".into()));
    }
    if s == "0" || s == "+0" {
        return Ok(Duration::ZERO);
    }
    if s.starts_with('-') {
        return Err(CowError::Config(format!("negative duration {s:?} not supported")));
    }

    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_ns: u128 = 0;

    while i < bytes.len() {
        let num_start = i;
        let mut saw_dot = false;
        let mut saw_digit = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_digit() {
                saw_digit = true;
                i += 1;
            } else if b == b'.' && !saw_dot {
                saw_dot = true;
                i += 1;
            } else {
                break;
            }
        }
        if !saw_digit {
            return Err(CowError::Config(format!("invalid duration {s:?}")));
        }
        let num_val: f64 = s[num_start..i]
            .parse()
            .map_err(|_| CowError::Config(format!("invalid duration number in {s:?}")))?;

        let unit_start = i;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_digit() || b == b'.' {
                break;
            }
            i += 1;
        }
        let unit = &s[unit_start..i];
        let unit_ns: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3600.0 * 1_000_000_000.0,
            "d" => 86_400.0 * 1_000_000_000.0,
            _ => {
                return Err(CowError::Config(format!(
                    "unknown duration unit {unit:?} in {s:?}"
                )))
            }
        };
        let add_ns = num_val * unit_ns;
        if !add_ns.is_finite() || add_ns < 0.0 || add_ns > u64::MAX as f64 {
            return Err(CowError::Config(format!("duration overflow in {s:?}")));
        }
        total_ns = total_ns.saturating_add(add_ns.round() as u128);
    }

    if total_ns > u64::MAX as u128 {
        return Err(CowError::Config(format!("duration overflow in {s:?}")));
    }
    Ok(Duration::from_nanos(total_ns as u64))
}

pub fn format_go_duration(d: Duration) -> String {
    if d.is_zero() {
        return "0s".to_string();
    }
    let ns = d.as_nanos();
    if ns.is_multiple_of(1_000_000_000) {
        let secs = ns / 1_000_000_000;
        if secs >= 3600 && secs.is_multiple_of(3600) {
            return format!("{}h0m0s", secs / 3600);
        }
        if secs >= 60 && secs.is_multiple_of(60) {
            return format!("{}m0s", secs / 60);
        }
        return format!("{secs}s");
    }
    if ns.is_multiple_of(1_000_000) {
        return format!("{}ms", ns / 1_000_000);
    }
    if ns.is_multiple_of(1_000) {
        return format!("{}µs", ns / 1_000);
    }
    format!("{ns}ns")
}
