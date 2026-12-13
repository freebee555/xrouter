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
pub const DEFAULT_DNS_PORT: u16 = 53;
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_DNS_CACHE_CAPACITY: usize = 4096;
pub const DEFAULT_DNS_MIN_TTL: Duration = Duration::from_secs(60);
pub const DEFAULT_DNS_MAX_TTL: Duration = Duration::from_secs(24 * 3600);
pub const DEFAULT_DNS_NEGATIVE_TTL: Duration = Duration::from_secs(60);

pub const DEFAULT_TUNNEL_ALLOWED_PORTS: &[&str] = &[
    "22", "80", "443", "873", "143", "220", "585", "993", "109", "110", "473", "995", "5222",
    "5269", "2401", "3690", "9418",
];

#[cfg(not(windows))]
pub const RC_FNAME: &str = "rc";
#[cfg(not(windows))]
pub const STAT_FNAME: &str = "stat";
#[cfg(not(windows))]
pub const NEW_LINE: &str = "\n";

#[cfg(windows)]
pub const RC_FNAME: &str = "rc.txt";
#[cfg(windows)]
pub const STAT_FNAME: &str = "stat.txt";
#[cfg(windows)]
pub const NEW_LINE: &str = "\r\n";

pub const PROXY_SITES_FNAME: &str = "proxy.sites";
pub const DIRECT_SITES_FNAME: &str = "direct.sites";
pub const BLOCK_SITES_FNAME: &str = "block.sites";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Limits {
    pub max_tcp_connections: u16,
    pub max_tcp_connections_per_client: u16,
    pub max_pending_handshakes: u16,
    pub max_pending_handshakes_per_client: u16,
    pub max_udp_flows: u16,
    pub max_udp_flows_per_client: u16,
    pub max_dns_queries: u16,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_tcp_connections: 4096,
            max_tcp_connections_per_client: 512,
            max_pending_handshakes: 256,
            max_pending_handshakes_per_client: 64,
            max_udp_flows: 512,
            max_udp_flows_per_client: 256,
            max_dns_queries: 512,
        }
    }
}

impl Limits {
    pub fn validate(&self) -> Result<()> {
        for (name, value) in [
            ("maxTcpConnections", self.max_tcp_connections),
            ("maxTcpConnectionsPerClient", self.max_tcp_connections_per_client),
            ("maxPendingHandshakes", self.max_pending_handshakes),
            ("maxPendingHandshakesPerClient", self.max_pending_handshakes_per_client),
            ("maxUdpFlows", self.max_udp_flows),
            ("maxUdpFlowsPerClient", self.max_udp_flows_per_client),
            ("maxDnsQueries", self.max_dns_queries),
        ] {
            if value == 0 {
                return Err(CowError::Config(format!("limits.{name} must be between 1 and 65535")));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub limits: Limits,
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
    pub proxy_file: String,
    pub direct_file: String,
    pub block_file: String,
    pub fault_file: String,

    pub print_ver: bool,
    pub estimate_timeout: bool,
    pub estimate_target: String,

    pub web_addr: String,
    pub web_auth: String,
    pub web_session_ttl: Duration,

    pub tproxy_mark: i32,
    pub quic_policy: QuicPolicy,
    pub tproxy_sniff: bool,
    pub tproxy_sniff_timeout: Duration,

    pub dns: DnsConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuicPolicy {
    Allow,
    BlockProxy,
    BlockAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsProto {
    Udp,
    Tcp,
    Tls,
    Https,
}

impl DnsProto {
    pub fn as_str(&self) -> &'static str {
        match self {
            DnsProto::Udp => "udp",
            DnsProto::Tcp => "tcp",
            DnsProto::Tls => "tls",
            DnsProto::Https => "https",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsStrategy {
    #[default]
    Default,
    Ipv4Only,
    Ipv6Only,
    PreferIpv4,
    PreferIpv6,
}

impl DnsStrategy {
    pub fn as_str(&self) -> &'static str {
        match self {
            DnsStrategy::Default => "",
            DnsStrategy::Ipv4Only => "ipv4_only",
            DnsStrategy::Ipv6Only => "ipv6_only",
            DnsStrategy::PreferIpv4 => "prefer_ipv4",
            DnsStrategy::PreferIpv6 => "prefer_ipv6",
        }
    }
}

pub fn parse_dns_strategy(raw: &str) -> Result<DnsStrategy> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => Ok(DnsStrategy::Default),
        "ipv4_only" | "ipv4-only" | "ipv4 only" | "ipv4only" => Ok(DnsStrategy::Ipv4Only),
        "ipv6_only" | "ipv6-only" | "ipv6 only" | "ipv6only" => Ok(DnsStrategy::Ipv6Only),
        "prefer_ipv4" | "prefer-ipv4" | "prefer ipv4" | "preferipv4" => {
            Ok(DnsStrategy::PreferIpv4)
        }
        "prefer_ipv6" | "prefer-ipv6" | "prefer ipv6" | "preferipv6" => {
            Ok(DnsStrategy::PreferIpv6)
        }
        other => Err(CowError::Config(format!(
            "invalid dns strategy {other:?} (expected ipv4_only, ipv6_only, prefer_ipv4, or prefer_ipv6)"
        ))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsServerConfig {
    pub proto: DnsProto,
    pub raw_address: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub server_name: String,
    pub detour: String,
    pub strategy: DnsStrategy,
}

impl DnsServerConfig {
    pub fn effective_strategy(&self, fallback: DnsStrategy) -> DnsStrategy {
        if self.strategy == DnsStrategy::Default {
            fallback
        } else {
            self.strategy
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsBlockResponse {
    #[default]
    Nxdomain,
    Zero,
}

impl DnsBlockResponse {
    pub fn as_str(&self) -> &'static str {
        match self {
            DnsBlockResponse::Nxdomain => "nxdomain",
            DnsBlockResponse::Zero => "zero",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsCacheConfig {
    pub enabled: bool,
    pub capacity: usize,
    pub min_ttl: Duration,
    pub max_ttl: Duration,
    pub negative_ttl: Duration,
    pub serve_stale: bool,
}

impl Default for DnsCacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            capacity: DEFAULT_DNS_CACHE_CAPACITY,
            min_ttl: DEFAULT_DNS_MIN_TTL,
            max_ttl: DEFAULT_DNS_MAX_TTL,
            negative_ttl: DEFAULT_DNS_NEGATIVE_TTL,
            serve_stale: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsServersConfig {
    pub default: Vec<DnsServerConfig>,
    pub proxy: Vec<DnsServerConfig>,
    pub direct: Vec<DnsServerConfig>,
}

impl DnsServersConfig {
    pub fn total_count(&self) -> usize {
        self.default.len() + self.proxy.len() + self.direct.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsConfig {
    pub allowed_clients: Option<Vec<crate::auth::NetAddr>>,
    pub max_queries_per_second: u32,
    pub enabled: bool,
    pub listen: String,
    pub port: u16,
    pub enable_udp: bool,
    pub enable_tcp: bool,
    pub servers: DnsServersConfig,
    pub bootstrap: String,
    pub timeout: Duration,
    pub block_response: DnsBlockResponse,
    pub strategy: DnsStrategy,
    pub cache: DnsCacheConfig,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_clients: None,
            max_queries_per_second: 300,
            listen: "127.0.0.1".to_string(),
            port: DEFAULT_DNS_PORT,
            enable_udp: true,
            enable_tcp: true,
            servers: DnsServersConfig::default(),
            bootstrap: String::new(),
            timeout: DEFAULT_DNS_TIMEOUT,
            block_response: DnsBlockResponse::Nxdomain,
            strategy: DnsStrategy::Default,
            cache: DnsCacheConfig::default(),
        }
    }
}

impl DnsConfig {
    pub fn listen_addr(&self) -> Result<std::net::SocketAddr> {
        let raw = self.listen.trim();
        let port = if self.port == 0 {
            DEFAULT_DNS_PORT
        } else {
            self.port
        };
        if raw.is_empty() {
            return Ok(std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                port,
            ));
        }
        if let Ok(sa) = raw.parse::<std::net::SocketAddr>() {
            return Ok(sa);
        }
        let clean = raw.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
            return Ok(std::net::SocketAddr::new(ip, port));
        }
        Err(CowError::Config(format!(
            "invalid dns listen address {raw:?} (expected IP such as 0.0.0.0, 127.0.0.1, ::, or ip:port)"
        )))
    }

    pub fn listen_label(&self) -> String {
        match self.listen_addr() {
            Ok(sa) => sa.to_string(),
            Err(_) => format!("{}:{}", self.listen, self.port),
        }
    }
}

pub fn parse_dns_server_address(raw: &str) -> Result<(DnsProto, String, u16, String)> {
    let s = raw.trim();
    let Some((scheme, rest)) = s.split_once("://") else {
        return Err(CowError::Config(format!(
            "dns server {raw:?} must include scheme (udp://, tcp://, tls://, or https://)"
        )));
    };
    let proto = match scheme.to_ascii_lowercase().as_str() {
        "udp" => DnsProto::Udp,
        "tcp" => DnsProto::Tcp,
        "tls" => DnsProto::Tls,
        "https" => DnsProto::Https,
        _ => {
            return Err(CowError::Config(format!(
                "unsupported dns protocol {scheme:?} in {raw:?}"
            )))
        }
    };
    let default_port = match proto {
        DnsProto::Udp | DnsProto::Tcp => 53,
        DnsProto::Tls => 853,
        DnsProto::Https => 443,
    };

    let (authority, path_raw) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let path = match proto {
        DnsProto::Https => {
            if path_raw.is_empty() || path_raw == "/" {
                "/dns-query".to_string()
            } else {
                path_raw.to_string()
            }
        }
        _ => {
            if !path_raw.is_empty() && path_raw != "/" {
                return Err(CowError::Config(format!(
                    "dns server path not supported for {}://: {raw:?}",
                    proto.as_str()
                )));
            }
            String::new()
        }
    };

    let auth = authority.trim();
    if auth.is_empty() {
        return Err(CowError::Config(format!("empty host in dns server {raw:?}")));
    }

    let (host, port) = if auth.starts_with('[') {
        if let Some((h, p_str)) = crate::url::split_host_port(auth) {
            let p = parse_port_number(&p_str)?;
            (h.trim_start_matches('[').trim_end_matches(']').to_string(), p)
        } else if auth.ends_with(']') {
            (auth[1..auth.len() - 1].to_string(), default_port)
        } else {
            return Err(CowError::Config(format!("invalid IPv6 host in dns server {raw:?}")));
        }
    } else if auth.matches(':').count() == 1 {
        let (h, p_str) = crate::url::split_host_port(auth)
            .ok_or_else(|| CowError::Config(format!("invalid dns server address {raw:?}")))?;
        let p = parse_port_number(&p_str)?;
        (h, p)
    } else {
        (auth.to_string(), default_port)
    };

    if host.is_empty() {
        return Err(CowError::Config(format!("empty host in dns server {raw:?}")));
    }
    Ok((proto, host, port, path))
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
            limits: Limits::default(),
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
            proxy_file: join_dir(PROXY_SITES_FNAME),
            direct_file: join_dir(DIRECT_SITES_FNAME),
            block_file: join_dir(BLOCK_SITES_FNAME),
            fault_file: join_dir("faults.json"),
            print_ver: false,
            estimate_timeout: true,
            estimate_target: DEFAULT_ESTIMATE_TARGET.to_string(),
            web_addr: String::new(),
            web_auth: String::new(),
            web_session_ttl: DEFAULT_WEB_SESSION_TTL,
            tproxy_mark: 0,
            quic_policy: QuicPolicy::Allow,
            tproxy_sniff: true,
            tproxy_sniff_timeout: DEFAULT_TPROXY_SNIFF_TIMEOUT,
            dns: DnsConfig::default(),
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
pub fn parse_duration(s: &str) -> Result<Duration> {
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

pub fn format_duration(d: Duration) -> String {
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
