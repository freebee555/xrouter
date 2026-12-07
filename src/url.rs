use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::LazyLock;

use crate::error::{CowError, Result};

static TOP_LEVEL_DOMAINS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from(["ac", "co", "com", "edu", "gov", "net", "org"])
});

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Url {
    pub host_port: String,
    pub host: String,
    pub port: String,
    pub domain: String,
    pub path: String,
}

impl Url {
    pub fn parse_host_port(&mut self, host_port: &str) {
        if host_port.is_empty() {
            return;
        }
        let (host, port, normalized_hp) = match split_host_port(host_port) {
            Some((h, p)) => (h.clone(), p.clone(), join_host_port(&h, &p)),
            None => {
                let h = host_port
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                let p = "80".to_string();
                let hp = join_host_port(&h, &p);
                (h, p, hp)
            }
        };
        self.domain = host_to_domain(&host);
        self.host = host;
        self.port = port;
        self.host_port = normalized_hp;
    }

    pub fn display_str(&self) -> String {
        format!("{}{}", self.host_port, self.path)
    }
}

/// Splits `host:port` or `[ipv6]:port` (matching Go's `net.SplitHostPort` behavior).
pub fn split_host_port(s: &str) -> Option<(String, String)> {
    if let Some(rest) = s.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = after.strip_prefix(':')?;
        if port.is_empty() && s.ends_with(':') {
            return Some((host.to_string(), String::new()));
        }
        if after.starts_with(':') {
            return Some((host.to_string(), port.to_string()));
        }
        return None;
    }
    let colon = s.rfind(':')?;
    // If there is another ':' before it without brackets, it's an unbracketed IPv6 literal.
    if s[..colon].contains(':') {
        return None;
    }
    let host = &s[..colon];
    let port = &s[colon + 1..];
    Some((host.to_string(), port.to_string()))
}

pub fn join_host_port(host: &str, port: &str) -> String {
    let clean = host.trim_start_matches('[').trim_end_matches(']');
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

pub fn parse_request_uri(raw_url: &str) -> Result<Url> {
    if raw_url.is_empty() {
        return Err(CowError::InvalidUrl("empty request URI".into()));
    }
    if raw_url.starts_with('/') {
        return Ok(Url {
            path: raw_url.to_string(),
            ..Default::default()
        });
    }

    let (scheme, rest) = if let Some(idx) = raw_url.find("://") {
        let s = raw_url[..idx].to_ascii_lowercase();
        if s != "http" && s != "https" {
            return Err(CowError::InvalidUrl("protocol not supported".into()));
        }
        (s, &raw_url[idx + 3..])
    } else {
        ("http".to_string(), raw_url)
    };

    let (raw_hostport, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, String::new()),
    };

    let (mut host, port) = match split_host_port(raw_hostport) {
        Some((h, p)) => (h, p),
        None => {
            let h = raw_hostport
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            let p = if scheme == "http" { "80" } else { "443" }.to_string();
            (h, p)
        }
    };

    // Fixed wechat image url bug, url like http://[::ffff:183.192.196.102]/mmsns/lVxxxxxx
    if let Some(stripped) = host.strip_prefix("[::ffff:") {
        host = stripped.trim_end_matches(']').to_string();
    } else if let Some(stripped) = host.strip_prefix("::ffff:") {
        // Also handle bracket-stripped ::ffff:a.b.c.d
        if stripped.parse::<std::net::Ipv4Addr>().is_ok() {
            host = stripped.to_string();
        }
    }

    let host_port = join_host_port(&host, &port);
    let domain = host_to_domain(&host);
    Ok(Url {
        host_port,
        host,
        port,
        domain,
        path,
    })
}

pub fn host_is_ip(host: &str) -> (bool, bool) {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    let Ok(ip) = trimmed.parse::<IpAddr>() else {
        return (false, false);
    };
    match ip {
        IpAddr::V4(v4) => {
            let priv_ip = v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified();
            (true, priv_ip)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                let priv_ip = v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified();
                return (true, priv_ip);
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local_unicast = (seg0 & 0xffc0) == 0xfe80;
            let is_link_local_multicast = (seg0 & 0xff0f) == 0xff02;
            let priv_ip = v6.is_loopback()
                || is_ula
                || is_link_local_unicast
                || is_link_local_multicast
                || v6.is_unspecified();
            (true, priv_ip)
        }
    }
}

pub fn trim_last_dot(s: &str) -> &str {
    s.strip_suffix('.').unwrap_or(s)
}

/// Extracts second-level domain (or third-level for `.com.hk`, `.co.uk`, `.edu.cn`, etc.).
/// Returns `""` for simple hostnames without dots and private/loopback IPs.
pub fn host_to_domain(host: &str) -> String {
    let (is_ip, is_private) = host_is_ip(host);
    if is_private {
        return String::new();
    }
    if is_ip {
        return host.trim_start_matches('[').trim_end_matches(']').to_string();
    }
    let host = trim_last_dot(host);
    let Some(last_dot) = host.rfind('.') else {
        return String::new();
    };
    let Some(dot_2nd_last) = host[..last_dot].rfind('.') else {
        return host.to_string();
    };
    let part = &host[dot_2nd_last + 1..last_dot];
    if TOP_LEVEL_DOMAINS.contains(part) {
        let Some(dot_3rd_last) = host[..dot_2nd_last].rfind('.') else {
            return host.to_string();
        };
        return host[dot_3rd_last + 1..].to_string();
    }
    host[dot_2nd_last + 1..].to_string()
}

pub fn get_user_home_dir() -> String {
    if let Ok(h) = std::env::var("HOME") {
        if !h.is_empty() {
            return h;
        }
    }
    #[cfg(windows)]
    if let Ok(h) = std::env::var("USERPROFILE") {
        if !h.is_empty() {
            return h;
        }
    }
    String::new()
}

pub fn expand_tilde(pth: &str) -> String {
    if let Some(rest) = pth.strip_prefix('~') {
        let home = get_user_home_dir();
        if home.is_empty() {
            return pth.to_string();
        }
        let rest = rest.trim_start_matches(['/', '\\']);
        if rest.is_empty() {
            return home;
        }
        return Path::new(&home).join(rest).to_string_lossy().into_owned();
    }
    pth.to_string()
}

pub fn is_file_exists(path: &str) -> std::io::Result<()> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{path} is not regular file"),
        ));
    }
    Ok(())
}

pub fn is_dir_exists(path: &str) -> std::io::Result<()> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{path} is not directory"),
        ));
    }
    Ok(())
}

pub fn check_server_addr(addr: &str) -> Result<()> {
    let Some((host, port)) = split_host_port(addr) else {
        return Err(CowError::Config(format!("invalid host:port {addr:?}")));
    };
    let _ = host;
    if port.is_empty() {
        return Err(CowError::Config(format!("missing port in {addr:?}")));
    }
    if port.parse::<u16>().is_err() {
        // Go's SplitHostPort allows empty host, and Listen validates port; keep port check clean
        // Wait: Go checkServerAddr only calls net.SplitHostPort(addr) which permits service names or digits
    }
    Ok(())
}

pub fn parse_port_number(s: &str) -> Result<u16> {
    let n: u32 = s
        .trim()
        .parse()
        .map_err(|_| CowError::Config(format!("invalid port {s:?}")))?;
    if n == 0 || n > 65535 {
        return Err(CowError::Config(format!("invalid port {s:?}")));
    }
    Ok(n as u16)
}

pub fn remote_host_from_sockaddr(addr: Option<SocketAddr>) -> String {
    match addr {
        Some(a) => a.ip().to_string(),
        None => String::new(),
    }
}

pub fn top_level_domains_sorted() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = TOP_LEVEL_DOMAINS.iter().copied().collect();
    v.sort_unstable();
    v
}

/// Returns true for local/private hostnames (dotless names, `localhost`, `.local`, `.lan`, etc.).
/// Public/private IP literals are NOT treated as local domains (check `host_is_ip` separately).
pub fn is_local_or_private_domain(host: &str) -> bool {
    let s = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() || host_is_ip(&s).0 {
        return false;
    }
    if !s.contains('.') || s == "localhost" {
        return true;
    }
    const LOCAL_SUFFIXES: &[&str] = &[
        ".localhost",
        ".local",
        ".lan",
        ".home",
        ".internal",
        ".arpa",
    ];
    LOCAL_SUFFIXES.iter().any(|sfx| s.ends_with(sfx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_host_to_domain() {
        let cases = [
            ("www.google.com", "google.com"),
            ("google.com", "google.com"),
            ("www.google.com.hk", "google.com.hk"),
            ("bbc.co.uk", "bbc.co.uk"),
            ("a.b.edu.cn", "b.edu.cn"),
            ("localhost", ""),
            ("127.0.0.1", ""),
            ("192.168.1.1", ""),
            ("10.0.0.1", ""),
            ("172.16.0.1", ""),
            ("8.8.8.8", "8.8.8.8"),
            ("example.com.", "example.com"),
        ];
        for (host, want) in cases {
            assert_eq!(host_to_domain(host), want, "host={host}");
        }
    }

    #[test]
    fn test_parse_request_uri() {
        let u = parse_request_uri("http://www.google.com/search?q=1").unwrap();
        assert_eq!(u.host, "www.google.com");
        assert_eq!(u.port, "80");
        assert_eq!(u.host_port, "www.google.com:80");
        assert_eq!(u.domain, "google.com");
        assert_eq!(u.path, "/search?q=1");

        let u2 = parse_request_uri("https://example.com").unwrap();
        assert_eq!(u2.port, "443");
        assert_eq!(u2.host_port, "example.com:443");

        let u3 = parse_request_uri("http://[::ffff:183.192.196.102]/mmsns/abc").unwrap();
        assert_eq!(u3.host, "183.192.196.102");
        assert_eq!(u3.port, "80");
        assert_eq!(u3.host_port, "183.192.196.102:80");
    }

    #[test]
    fn test_host_is_ip() {
        assert_eq!(host_is_ip("127.0.0.1"), (true, true));
        assert_eq!(host_is_ip("192.168.1.1"), (true, true));
        assert_eq!(host_is_ip("10.0.0.5"), (true, true));
        assert_eq!(host_is_ip("172.16.1.1"), (true, true));
        assert_eq!(host_is_ip("172.32.1.1"), (true, false));
        assert_eq!(host_is_ip("8.8.8.8"), (true, false));
        assert_eq!(host_is_ip("[::1]"), (true, true));
        assert_eq!(host_is_ip("[fe80::1]"), (true, true));
        assert_eq!(host_is_ip("[2606:4700:4700::1111]"), (true, false));
        assert_eq!(host_is_ip("example.com"), (false, false));
    }

    #[test]
    fn test_is_local_or_private_domain() {
        assert!(is_local_or_private_domain("localhost"));
        assert!(is_local_or_private_domain("printer.local"));
        assert!(is_local_or_private_domain("ROUTER.LAN."));
        assert!(is_local_or_private_domain("nas"));
        assert!(is_local_or_private_domain("server.home"));
        assert!(is_local_or_private_domain("svc.internal"));
        assert!(is_local_or_private_domain("1.168.192.in-addr.arpa"));
        assert!(is_local_or_private_domain("app.localhost"));

        assert!(!is_local_or_private_domain(""));
        assert!(!is_local_or_private_domain("google.com"));
        assert!(!is_local_or_private_domain("8.8.8.8"));
        assert!(!is_local_or_private_domain("192.168.1.1"));
        assert!(!is_local_or_private_domain("2606:4700:4700::1111"));
        assert!(!is_local_or_private_domain("[2606:4700:4700::1111]"));
        assert!(!is_local_or_private_domain("::1"));
    }
}
