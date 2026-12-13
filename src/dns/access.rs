use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::config::DnsConfig;

const MAX_CLIENTS: usize = 4096;

pub(super) fn allowed(cfg: &DnsConfig, peer: IpAddr) -> bool {
    let ip = peer.to_canonical();
    if let Some(nets) = &cfg.allowed_clients {
        return nets.iter().any(|net| net.contains(ip));
    }
    match ip {
        IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_link_local(),
        IpAddr::V6(v) => v.is_loopback() || v.is_unique_local() || v.is_unicast_link_local(),
    }
}

#[derive(Default)]
pub(super) struct RateLimit(Mutex<Option<Window>>);

struct Window {
    start: Instant,
    clients: HashMap<IpAddr, u32>,
}

impl RateLimit {
    // One bounded window for both protocols, including persistent TCP sessions.
    pub(super) fn admit(&self, peer: IpAddr, limit: u32, now: Instant) -> bool {
        if limit == 0 {
            return true;
        }
        let mut guard = self.0.lock();
        let window = guard.get_or_insert_with(|| Window {
            start: now,
            clients: HashMap::new(),
        });
        if now.saturating_duration_since(window.start) >= Duration::from_secs(1) {
            window.clients.clear();
            window.start = now;
        }
        let ip = peer.to_canonical();
        if window.clients.len() >= MAX_CLIENTS && !window.clients.contains_key(&ip) {
            return false;
        }
        let count = window.clients.entry(ip).or_default();
        if *count >= limit {
            return false;
        }
        *count += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        json::{config_to_json_string, parse_json_config_str},
        Config,
    };

    #[test]
    fn defaults_and_explicit_networks() {
        let mut cfg = Config::default();
        for ip in [
            "127.0.0.1",
            "::1",
            "::ffff:192.168.1.1",
            "fe80::1",
            "fd00::2",
        ] {
            assert!(allowed(&cfg.dns, ip.parse().unwrap()));
        }
        for ip in ["192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1"] {
            assert!(!allowed(&cfg.dns, ip.parse().unwrap()));
        }
        parse_json_config_str(r#"{"dns":{"allowedClients":["::ffff:192.0.2.0/120","2001:db8::/64"],"maxQueriesPerSecond":5}}"#,&mut cfg,false).unwrap();
        assert!(allowed(&cfg.dns, "192.0.2.33".parse().unwrap()));
        assert!(allowed(&cfg.dns, "2001:db8::a".parse().unwrap()));
        assert!(!allowed(&cfg.dns, "::1".parse().unwrap()));
        let mut restored = Config::default();
        parse_json_config_str(&config_to_json_string(&cfg).unwrap(), &mut restored, false).unwrap();
        assert_eq!(cfg.dns, restored.dns);
        assert!(parse_json_config_str(
            r#"{"dns":{"allowedClients":["10.0.0.0/33"]}}"#,
            &mut cfg,
            false
        )
        .is_err());
        parse_json_config_str(r#"{"dns":{"allowedClients":[]}}"#, &mut cfg, false).unwrap();
        assert!(!allowed(&cfg.dns, "127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn limits_are_per_address_bounded_and_reset() {
        let limiter = RateLimit::default();
        let now = Instant::now();
        let ip = "127.0.0.1".parse().unwrap();
        assert!(limiter.admit(ip, 1, now));
        assert!(!limiter.admit("::ffff:127.0.0.1".parse().unwrap(), 1, now));
        for i in 1..MAX_CLIENTS {
            assert!(limiter.admit(std::net::Ipv4Addr::from(i as u32).into(), 1, now));
        }
        assert!(!limiter.admit("::1".parse().unwrap(), 1, now));
        assert!(limiter.admit(ip, 0, now));
        assert!(limiter.admit(ip, 1, now + Duration::from_secs(1)));
    }
}
