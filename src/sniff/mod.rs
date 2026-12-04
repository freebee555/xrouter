pub mod hijack;
pub mod http;
pub mod quic;
pub mod tls;

use std::net::IpAddr;

pub const MAX_SNIFF_HOST_LEN: usize = 253;

pub fn sanitize_sniffed_host(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let clean_owned: String = if let Some((host, _)) = crate::url::split_host_port(s) {
        if s.starts_with('[') {
            host
        } else if s.matches(':').count() == 1 {
            s.split_once(':').map(|(h, _)| h).unwrap_or(s).to_string()
        } else {
            return None;
        }
    } else if s.contains(':') {
        return None;
    } else {
        s.to_string()
    };

    let normalized = clean_owned
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string();
    validate_sniffed_hostname(&normalized)
}

fn validate_sniffed_hostname(s: &str) -> Option<String> {
    if s.is_empty() || s.len() > MAX_SNIFF_HOST_LEN || !s.contains('.') {
        return None;
    }
    if s.parse::<IpAddr>().is_ok() {
        return None;
    }
    for label in s.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return None;
        }
        for &ch in bytes {
            if !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == b'-' || ch == b'_') {
                return None;
            }
        }
    }
    Some(s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_sniffed_host() {
        assert_eq!(
            sanitize_sniffed_host("WWW.Example.COM.:443"),
            Some("www.example.com".to_string())
        );
        assert_eq!(sanitize_sniffed_host("127.0.0.1"), None);
        assert_eq!(sanitize_sniffed_host("[::1]:443"), None);
        assert_eq!(sanitize_sniffed_host("localhost"), None);
        assert_eq!(sanitize_sniffed_host("-bad.example.com"), None);
        assert_eq!(
            sanitize_sniffed_host("_srv.example.com"),
            Some("_srv.example.com".to_string())
        );
    }
}
