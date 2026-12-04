use std::cmp::Ordering;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use regex::Regex;

use crate::config::PortRange;
use crate::error::{CowError, Result};
use crate::ruleset::domain_trie::SrsDomainMatcher;
use crate::url::parse_port_number;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpAddrRange {
    pub from: IpAddr,
    pub to: IpAddr,
}

pub fn unmap_ip(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn ip_cmp(a: IpAddr, b: IpAddr) -> Ordering {
    match (a, b) {
        (IpAddr::V4(a4), IpAddr::V4(b4)) => u32::from(a4).cmp(&u32::from(b4)),
        (IpAddr::V6(a6), IpAddr::V6(b6)) => u128::from(a6).cmp(&u128::from(b6)),
        (IpAddr::V4(_), IpAddr::V6(_)) => Ordering::Less,
        (IpAddr::V6(_), IpAddr::V4(_)) => Ordering::Greater,
    }
}

fn ip_next(a: IpAddr) -> Option<IpAddr> {
    match a {
        IpAddr::V4(v4) => u32::from(v4).checked_add(1).map(|n| IpAddr::V4(Ipv4Addr::from(n))),
        IpAddr::V6(v6) => u128::from(v6).checked_add(1).map(|n| IpAddr::V6(Ipv6Addr::from(n))),
    }
}

pub fn parse_cidr_to_range(s: &str) -> Result<IpAddrRange> {
    let s = s.trim();
    if let Some((ip_str, bits_str)) = s.split_once('/') {
        let ip: IpAddr = ip_str
            .trim()
            .parse()
            .map_err(|e| CowError::Config(format!("invalid CIDR {s:?}: {e}")))?;
        let bits: u8 = bits_str
            .trim()
            .parse()
            .map_err(|_| CowError::Config(format!("invalid CIDR prefix {s:?}")))?;
        match unmap_ip(ip) {
            IpAddr::V4(v4) => {
                if bits > 32 {
                    return Err(CowError::Config(format!("invalid IPv4 prefix {s:?}")));
                }
                let mask = if bits == 0 { 0u32 } else { !0u32 << (32 - bits) };
                let from_u = u32::from(v4) & mask;
                let to_u = from_u | !mask;
                Ok(IpAddrRange {
                    from: IpAddr::V4(Ipv4Addr::from(from_u)),
                    to: IpAddr::V4(Ipv4Addr::from(to_u)),
                })
            }
            IpAddr::V6(v6) => {
                if bits > 128 {
                    return Err(CowError::Config(format!("invalid IPv6 prefix {s:?}")));
                }
                let mask = if bits == 0 {
                    0u128
                } else {
                    !0u128 << (128 - bits)
                };
                let from_u = u128::from(v6) & mask;
                let to_u = from_u | !mask;
                Ok(IpAddrRange {
                    from: IpAddr::V6(Ipv6Addr::from(from_u)),
                    to: IpAddr::V6(Ipv6Addr::from(to_u)),
                })
            }
        }
    } else {
        let ip: IpAddr = s
            .parse()
            .map_err(|e| CowError::Config(format!("invalid IP {s:?}: {e}")))?;
        let u = unmap_ip(ip);
        Ok(IpAddrRange { from: u, to: u })
    }
}

pub fn normalize_ip_ranges(ranges: Vec<IpAddrRange>) -> Vec<IpAddrRange> {
    let mut cp: Vec<IpAddrRange> = ranges
        .into_iter()
        .filter_map(|r| {
            let mut from = unmap_ip(r.from);
            let mut to = unmap_ip(r.to);
            if from.is_ipv4() != to.is_ipv4() {
                return None;
            }
            if ip_cmp(to, from) == Ordering::Less {
                std::mem::swap(&mut from, &mut to);
            }
            Some(IpAddrRange { from, to })
        })
        .collect();

    if cp.is_empty() {
        return Vec::new();
    }
    cp.sort_by(|a, b| {
        ip_cmp(a.from, b.from).then_with(|| ip_cmp(a.to, b.to))
    });

    let mut merged: Vec<IpAddrRange> = Vec::with_capacity(cp.len());
    for cur in cp {
        if let Some(last) = merged.last_mut() {
            if last.from.is_ipv4() == cur.from.is_ipv4() {
                let adj = ip_next(last.to);
                if ip_cmp(cur.from, last.to) != Ordering::Greater
                    || adj.is_some_and(|n| ip_cmp(cur.from, n) != Ordering::Greater)
                {
                    if ip_cmp(last.to, cur.to) == Ordering::Less {
                        last.to = cur.to;
                    }
                    continue;
                }
            }
        }
        merged.push(cur);
    }
    merged
}

pub fn ip_ranges_contain(ranges: &[IpAddrRange], addr: IpAddr) -> bool {
    if ranges.is_empty() {
        return false;
    }
    let addr = unmap_ip(addr);
    let pos = ranges.partition_point(|r| ip_cmp(r.from, addr) != Ordering::Greater);
    if pos == 0 {
        return false;
    }
    let r = ranges[pos - 1];
    r.from.is_ipv4() == addr.is_ipv4()
        && ip_cmp(addr, r.from) != Ordering::Less
        && ip_cmp(addr, r.to) != Ordering::Greater
}

pub fn parse_port_range_string(s: &str) -> Result<PortRange> {
    let s = s.trim();
    let sep = s.find(':').or_else(|| s.find('-'));
    let Some(sep) = sep else {
        let p = parse_port_number(s)?;
        return Ok(PortRange { min: p, max: p });
    };
    let start_str = s[..sep].trim();
    let end_str = s[sep + 1..].trim();
    let min_p = if start_str.is_empty() {
        0u16
    } else {
        start_str
            .parse::<u16>()
            .map_err(|_| CowError::Config(format!("invalid port range start {s:?}")))?
    };
    let max_p = if end_str.is_empty() {
        65535u16
    } else {
        end_str
            .parse::<u16>()
            .map_err(|_| CowError::Config(format!("invalid port range end {s:?}")))?
    };
    if min_p > max_p {
        return Err(CowError::Config(format!("invalid port range {s:?}")));
    }
    Ok(PortRange {
        min: min_p,
        max: max_p,
    })
}

#[derive(Debug, Default)]
pub struct CompiledRule {
    pub is_logical: bool,
    pub logical_or: bool,
    pub sub_rules: Vec<CompiledRule>,
    pub invert: bool,

    pub has_supported: bool,
    pub has_unsupported: bool,

    pub networks: HashSet<String>,
    pub ports: HashSet<u16>,
    pub port_ranges: Vec<PortRange>,
    pub ip_ranges: Vec<IpAddrRange>,
    pub domain_matcher: Option<SrsDomainMatcher>,
    pub adguard_matcher: Option<SrsDomainMatcher>,
    pub domain_keywords: Vec<String>,
    pub domain_regexes: Vec<Regex>,
}

impl CompiledRule {
    pub fn add_networks(&mut self, nets: &[String]) {
        let mut added = false;
        for n in nets {
            let n = n.trim().to_ascii_lowercase();
            if !n.is_empty() {
                self.networks.insert(n);
                added = true;
            }
        }
        if added {
            self.has_supported = true;
        }
    }

    pub fn add_ports(&mut self, ports: &[u16]) {
        if ports.is_empty() {
            return;
        }
        for &p in ports {
            self.ports.insert(p);
        }
        self.has_supported = true;
    }

    pub fn add_port_ranges(&mut self, ranges: &[String]) -> Result<()> {
        for s in ranges {
            self.port_ranges.push(parse_port_range_string(s)?);
            self.has_supported = true;
        }
        Ok(())
    }

    pub fn add_domain_keywords(&mut self, kws: &[String]) {
        for kw in kws {
            let kw = kw.trim().to_ascii_lowercase();
            if !kw.is_empty() {
                self.domain_keywords.push(kw);
                self.has_supported = true;
            }
        }
    }

    pub fn add_domain_regexes(&mut self, patterns: &[String]) -> Result<()> {
        for p in patterns {
            if p.is_empty() {
                continue;
            }
            let re = Regex::new(p)
                .map_err(|e| CowError::Config(format!("invalid domain_regex {p:?}: {e}")))?;
            self.domain_regexes.push(re);
            self.has_supported = true;
        }
        Ok(())
    }

    pub fn has_domain_conditions(&self) -> bool {
        self.domain_matcher.as_ref().is_some_and(|m| m.has_entries())
            || self.adguard_matcher.as_ref().is_some_and(|m| m.has_entries())
            || !self.domain_keywords.is_empty()
            || !self.domain_regexes.is_empty()
    }

    fn match_domain(&self, domain: &str) -> bool {
        if domain.is_empty() {
            return false;
        }
        if self
            .domain_matcher
            .as_ref()
            .is_some_and(|m| m.match_domain(domain))
        {
            return true;
        }
        if self
            .adguard_matcher
            .as_ref()
            .is_some_and(|m| m.match_domain(domain))
        {
            return true;
        }
        if self.domain_keywords.iter().any(|kw| domain.contains(kw)) {
            return true;
        }
        self.domain_regexes.iter().any(|re| re.is_match(domain))
    }

    fn match_port(&self, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        if self.ports.contains(&port) {
            return true;
        }
        self.port_ranges
            .iter()
            .any(|pr| port >= pr.min && port <= pr.max)
    }

    pub fn matches(&self, domain: &str, ip: Option<IpAddr>, port: u16, network: &str) -> bool {
        if self.is_logical {
            if self.sub_rules.is_empty() {
                return false;
            }
            let mut matched = !self.logical_or;
            for sub in &self.sub_rules {
                let sub_match = sub.matches(domain, ip, port, network);
                if self.logical_or {
                    if sub_match {
                        matched = true;
                        break;
                    }
                } else if !sub_match {
                    matched = false;
                    break;
                }
            }
            return if self.invert { !matched } else { matched };
        }

        if !self.has_supported || self.has_unsupported {
            return false;
        }

        let mut matched = true;
        if !self.networks.is_empty() && (network.is_empty() || !self.networks.contains(network)) {
            matched = false;
        }
        if matched && (!self.ports.is_empty() || !self.port_ranges.is_empty()) && !self.match_port(port)
        {
            matched = false;
        }
        if matched && !self.ip_ranges.is_empty() {
            // Never perform local DNS resolution for ip_cidr rules when target is a domain.
            if !ip.is_some_and(|addr| ip_ranges_contain(&self.ip_ranges, addr)) {
                matched = false;
            }
        }
        if matched && self.has_domain_conditions() && (ip.is_some() || !self.match_domain(domain)) {
            matched = false;
        }

        if self.invert {
            !matched
        } else {
            matched
        }
    }

    pub fn entry_count(&self) -> usize {
        if self.is_logical {
            return self.sub_rules.iter().map(CompiledRule::entry_count).sum();
        }
        self.domain_matcher.as_ref().map_or(0, SrsDomainMatcher::len)
            + self.adguard_matcher.as_ref().map_or(0, SrsDomainMatcher::len)
            + self.domain_keywords.len()
            + self.domain_regexes.len()
            + self.ip_ranges.len()
            + self.ports.len()
            + self.port_ranges.len()
            + self.networks.len()
    }
}
