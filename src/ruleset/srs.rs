use std::io::{BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use flate2::{Decompress, FlushDecompress, Status};

use crate::error::{CowError, Result};
use crate::ruleset::compiled::{normalize_ip_ranges, CompiledRule, IpAddrRange};
use crate::ruleset::domain_trie::SrsDomainMatcher;

pub const SRS_MAX_DECOMPRESSED_BYTES: u64 = 64 << 20;
pub const SRS_MAX_COLLECTION_LEN: u64 = 4_000_000;
pub const SRS_MAX_RULE_DEPTH: usize = 32;
pub const SRS_MAX_TOTAL_RULES: usize = 200_000;
pub const SRS_MAX_TOTAL_ALLOC_BYTES: usize = 64 << 20;

const SRS_RULE_TYPE_DEFAULT: u8 = 0x00;
const SRS_RULE_TYPE_LOGICAL: u8 = 0x01;

const SRS_LOGICAL_AND: u8 = 0x00;
const SRS_LOGICAL_OR: u8 = 0x01;

const SRS_ITEM_QUERY_TYPE: u8 = 0x00;
const SRS_ITEM_NETWORK: u8 = 0x01;
const SRS_ITEM_DOMAIN: u8 = 0x02;
const SRS_ITEM_DOMAIN_KEYWORD: u8 = 0x03;
const SRS_ITEM_DOMAIN_REGEX: u8 = 0x04;
const SRS_ITEM_SOURCE_IP_CIDR: u8 = 0x05;
const SRS_ITEM_IP_CIDR: u8 = 0x06;
const SRS_ITEM_SOURCE_PORT: u8 = 0x07;
const SRS_ITEM_SOURCE_PORT_RANGE: u8 = 0x08;
const SRS_ITEM_PORT: u8 = 0x09;
const SRS_ITEM_PORT_RANGE: u8 = 0x0A;
const SRS_ITEM_PROCESS_NAME: u8 = 0x0B;
const SRS_ITEM_PROCESS_PATH: u8 = 0x0C;
const SRS_ITEM_PACKAGE_NAME: u8 = 0x0D;
const SRS_ITEM_WIFI_SSID: u8 = 0x0E;
const SRS_ITEM_WIFI_BSSID: u8 = 0x0F;
const SRS_ITEM_ADGUARD_DOMAIN: u8 = 0x10;
const SRS_ITEM_PROCESS_PATH_REGEX: u8 = 0x11;
const SRS_ITEM_NETWORK_TYPE: u8 = 0x12;
const SRS_ITEM_NETWORK_IS_EXPENSIVE: u8 = 0x13;
const SRS_ITEM_NETWORK_IS_CONSTRAINED: u8 = 0x14;
const SRS_ITEM_FINAL: u8 = 0xFF;

struct SrsReader<R: Read> {
    r: BufReader<R>,
    total_rules: usize,
    alloc_bytes: usize,
}

impl<R: Read> SrsReader<R> {
    fn new(inner: R) -> Self {
        Self {
            r: BufReader::with_capacity(16 * 1024, inner),
            total_rules: 0,
            alloc_bytes: 0,
        }
    }

    fn charge_bytes(&mut self, n: usize) -> Result<()> {
        if n > SRS_MAX_TOTAL_ALLOC_BYTES
            || self.alloc_bytes.saturating_add(n) > SRS_MAX_TOTAL_ALLOC_BYTES
        {
            return Err(CowError::Config(format!(
                "SRS allocation budget exceeded ({SRS_MAX_TOTAL_ALLOC_BYTES} bytes)"
            )));
        }
        self.alloc_bytes += n;
        Ok(())
    }

    fn charge_rule(&mut self) -> Result<()> {
        self.total_rules += 1;
        if self.total_rules > SRS_MAX_TOTAL_RULES {
            return Err(CowError::Config(format!(
                "SRS total rule count exceeded limit ({SRS_MAX_TOTAL_RULES})"
            )));
        }
        Ok(())
    }

    fn read_u8(&mut self) -> Result<u8> {
        let mut b = [0u8; 1];
        self.r.read_exact(&mut b)?;
        Ok(b[0])
    }

    fn read_bool(&mut self) -> Result<bool> {
        Ok(self.read_u8()? != 0)
    }

    fn read_u16_be(&mut self) -> Result<u16> {
        let mut b = [0u8; 2];
        self.r.read_exact(&mut b)?;
        Ok(u16::from_be_bytes(b))
    }

    fn read_u64_be(&mut self) -> Result<u64> {
        let mut b = [0u8; 8];
        self.r.read_exact(&mut b)?;
        Ok(u64::from_be_bytes(b))
    }

    fn read_uvarint(&mut self) -> Result<u64> {
        let mut x = 0u64;
        let mut s = 0u32;
        for i in 0..10 {
            let b = self.read_u8()?;
            if b < 0x80 {
                if i == 9 && b > 1 {
                    return Err(CowError::Config("uvarint overflows 64-bit integer".into()));
                }
                return Ok(x | (u64::from(b) << s));
            }
            x |= u64::from(b & 0x7f) << s;
            s += 7;
        }
        Err(CowError::Config("uvarint overflows 64-bit integer".into()))
    }

    fn read_var_bytes(&mut self, max_len: u64) -> Result<Vec<u8>> {
        let n = self.read_uvarint()?;
        if n > max_len {
            return Err(CowError::Config(format!("srs byte slice too large: {n}")));
        }
        let n_usize = n as usize;
        if n_usize == 0 {
            return Ok(Vec::new());
        }
        self.charge_bytes(n_usize)?;
        let mut buf = vec![0u8; n_usize];
        self.r.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn read_var_string(&mut self) -> Result<String> {
        let b = self.read_var_bytes(1 << 20)?;
        String::from_utf8(b)
            .map_err(|e| CowError::Config(format!("invalid UTF-8 in SRS string: {e}")))
    }

    fn read_string_slice(&mut self) -> Result<Vec<String>> {
        let n = self.read_uvarint()?;
        if n > SRS_MAX_COLLECTION_LEN {
            return Err(CowError::Config(format!("srs string slice too large: {n}")));
        }
        let n_usize = n as usize;
        self.charge_bytes(n_usize.saturating_mul(16))?;
        let mut out = Vec::with_capacity(n_usize);
        for _ in 0..n_usize {
            out.push(self.read_var_string()?);
        }
        Ok(out)
    }

    fn read_u16_slice(&mut self) -> Result<Vec<u16>> {
        let n = self.read_uvarint()?;
        if n > SRS_MAX_COLLECTION_LEN {
            return Err(CowError::Config(format!("srs uint16 slice too large: {n}")));
        }
        let n_usize = n as usize;
        self.charge_bytes(n_usize.saturating_mul(2))?;
        let mut out = Vec::with_capacity(n_usize);
        for _ in 0..n_usize {
            out.push(self.read_u16_be()?);
        }
        Ok(out)
    }

    fn read_u64_slice(&mut self) -> Result<Vec<u64>> {
        let n = self.read_uvarint()?;
        if n > SRS_MAX_COLLECTION_LEN {
            return Err(CowError::Config(format!("srs uint64 slice too large: {n}")));
        }
        let n_usize = n as usize;
        self.charge_bytes(n_usize.saturating_mul(8))?;
        let mut out = Vec::with_capacity(n_usize);
        for _ in 0..n_usize {
            out.push(self.read_u64_be()?);
        }
        Ok(out)
    }

    fn read_u8_slice(&mut self) -> Result<Vec<u8>> {
        self.read_var_bytes(SRS_MAX_COLLECTION_LEN)
    }
}

fn read_srs_domain_matcher<R: Read>(sr: &mut SrsReader<R>) -> Result<SrsDomainMatcher> {
    let ver = sr.read_u8()?;
    if ver != 0 && ver != 1 {
        return Err(CowError::Config(format!(
            "unsupported domain matcher version: {ver}"
        )));
    }
    let leaves = sr.read_u64_slice()?;
    let label_bitmap = sr.read_u64_slice()?;
    let labels = sr.read_var_bytes(SRS_MAX_COLLECTION_LEN * 4)?;
    sr.charge_bytes((labels.len() + 1).saturating_mul(4))?;
    Ok(SrsDomainMatcher::from_raw(leaves, label_bitmap, labels))
}

fn addr_from_slice(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => {
            let arr: [u8; 4] = b.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(arr)))
        }
        16 => {
            let arr: [u8; 16] = b.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(arr)))
        }
        _ => None,
    }
}

fn read_srs_ip_set<R: Read>(sr: &mut SrsReader<R>) -> Result<Vec<IpAddrRange>> {
    let ver = sr.read_u8()?;
    if ver != 1 {
        return Err(CowError::Config(format!(
            "unsupported SRS IPSet version: {ver}"
        )));
    }
    let count = sr.read_u64_be()?;
    if count > SRS_MAX_COLLECTION_LEN {
        return Err(CowError::Config(format!(
            "SRS IPSet range count too large: {count}"
        )));
    }
    let count_usize = count as usize;
    sr.charge_bytes(count_usize.saturating_mul(48))?;
    let mut out = Vec::with_capacity(count_usize);
    for _ in 0..count_usize {
        let from_bytes = sr.read_var_bytes(16)?;
        let to_bytes = sr.read_var_bytes(16)?;
        let from = addr_from_slice(&from_bytes)
            .ok_or_else(|| CowError::Config("invalid IP address bytes in SRS IPSet".into()))?;
        let to = addr_from_slice(&to_bytes)
            .ok_or_else(|| CowError::Config("invalid IP address bytes in SRS IPSet".into()))?;
        out.push(IpAddrRange { from, to });
    }
    Ok(normalize_ip_ranges(out))
}

fn read_srs_rule<R: Read>(sr: &mut SrsReader<R>, depth: usize) -> Result<CompiledRule> {
    if depth > SRS_MAX_RULE_DEPTH {
        return Err(CowError::Config(format!(
            "SRS logical rule nesting depth exceeds limit ({SRS_MAX_RULE_DEPTH})"
        )));
    }
    sr.charge_rule()?;
    let rule_type = sr.read_u8()?;
    match rule_type {
        SRS_RULE_TYPE_DEFAULT => read_srs_default_rule(sr),
        SRS_RULE_TYPE_LOGICAL => {
            let mode = sr.read_u8()?;
            if mode != SRS_LOGICAL_AND && mode != SRS_LOGICAL_OR {
                return Err(CowError::Config(format!(
                    "invalid SRS logical mode: {mode}"
                )));
            }
            let cnt = sr.read_uvarint()?;
            if cnt > 10_000 {
                return Err(CowError::Config(format!(
                    "SRS logical sub-rule count too large: {cnt}"
                )));
            }
            let mut subs = Vec::with_capacity(cnt as usize);
            for _ in 0..cnt {
                subs.push(read_srs_rule(sr, depth + 1)?);
            }
            let invert = sr.read_bool()?;
            Ok(CompiledRule {
                is_logical: true,
                logical_or: mode == SRS_LOGICAL_OR,
                sub_rules: subs,
                invert,
                ..Default::default()
            })
        }
        other => Err(CowError::Config(format!(
            "unknown SRS rule type: 0x{other:02x}"
        ))),
    }
}

fn read_srs_default_rule<R: Read>(sr: &mut SrsReader<R>) -> Result<CompiledRule> {
    let mut r = CompiledRule::default();
    loop {
        let item_type = sr.read_u8()?;
        if item_type == SRS_ITEM_FINAL {
            break;
        }
        match item_type {
            SRS_ITEM_QUERY_TYPE => {
                let _ = sr.read_u16_slice()?;
                r.has_unsupported = true;
            }
            SRS_ITEM_NETWORK => {
                let nets = sr.read_string_slice()?;
                r.add_networks(&nets);
            }
            SRS_ITEM_DOMAIN => {
                let m = read_srs_domain_matcher(sr)?;
                if m.has_entries() {
                    r.has_supported = true;
                }
                r.domain_matcher = Some(m);
            }
            SRS_ITEM_DOMAIN_KEYWORD => {
                let kws = sr.read_string_slice()?;
                r.add_domain_keywords(&kws);
            }
            SRS_ITEM_DOMAIN_REGEX => {
                let res = sr.read_string_slice()?;
                r.add_domain_regexes(&res)?;
            }
            SRS_ITEM_SOURCE_IP_CIDR => {
                let _ = read_srs_ip_set(sr)?;
                r.has_unsupported = true;
            }
            SRS_ITEM_IP_CIDR => {
                let ranges = read_srs_ip_set(sr)?;
                if !ranges.is_empty() {
                    r.ip_ranges.extend(ranges);
                    r.ip_ranges = normalize_ip_ranges(std::mem::take(&mut r.ip_ranges));
                    r.has_supported = true;
                }
            }
            SRS_ITEM_SOURCE_PORT => {
                let _ = sr.read_u16_slice()?;
                r.has_unsupported = true;
            }
            SRS_ITEM_SOURCE_PORT_RANGE => {
                let _ = sr.read_string_slice()?;
                r.has_unsupported = true;
            }
            SRS_ITEM_PORT => {
                let ports = sr.read_u16_slice()?;
                r.add_ports(&ports);
            }
            SRS_ITEM_PORT_RANGE => {
                let ranges = sr.read_string_slice()?;
                r.add_port_ranges(&ranges)?;
            }
            SRS_ITEM_PROCESS_NAME
            | SRS_ITEM_PROCESS_PATH
            | SRS_ITEM_PACKAGE_NAME
            | SRS_ITEM_WIFI_SSID
            | SRS_ITEM_WIFI_BSSID
            | SRS_ITEM_PROCESS_PATH_REGEX => {
                let _ = sr.read_string_slice()?;
                r.has_unsupported = true;
            }
            SRS_ITEM_ADGUARD_DOMAIN => {
                let m = read_srs_domain_matcher(sr)?;
                if m.has_entries() {
                    r.has_supported = true;
                }
                r.adguard_matcher = Some(m);
            }
            SRS_ITEM_NETWORK_TYPE => {
                let _ = sr.read_u8_slice()?;
                r.has_unsupported = true;
            }
            SRS_ITEM_NETWORK_IS_EXPENSIVE | SRS_ITEM_NETWORK_IS_CONSTRAINED => {
                r.has_unsupported = true;
            }
            other => {
                return Err(CowError::Config(format!(
                    "unknown SRS rule item type: 0x{other:02x}"
                )));
            }
        }
    }
    r.invert = sr.read_bool()?;
    Ok(r)
}

// Require a complete zlib stream, including its checksum. An ordinary
// Read adapter can also report EOF when the input ends before StreamEnd.
struct StrictZlib<'a> {
    input: &'a [u8],
    decoder: Decompress,
    done: bool,
}

impl Read for StrictZlib<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while !self.done && !out.is_empty() {
            let start = self.decoder.total_in() as usize;
            let before = self.decoder.total_out();
            let status =
                self.decoder
                    .decompress(&self.input[start..], out, FlushDecompress::None)?;
            let count = (self.decoder.total_out() - before) as usize;
            let end = self.decoder.total_in() as usize;
            if status == Status::StreamEnd {
                if end != self.input.len() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "trailing SRS bytes",
                    ));
                }
                self.done = true;
            } else if count == 0 && end == start {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "incomplete SRS stream",
                ));
            }
            if count != 0 {
                return Ok(count);
            }
        }
        Ok(0)
    }
}

pub fn parse_srs_ruleset(data: &[u8]) -> Result<Vec<CompiledRule>> {
    if data.len() < 4 || &data[..3] != b"SRS" {
        return Err(CowError::Config("invalid SRS magic header".into()));
    }
    let ver = data[3];
    if !(1..=4).contains(&ver) {
        return Err(CowError::Config(format!(
            "unsupported SRS format version {ver}"
        )));
    }
    let zr = StrictZlib {
        input: &data[4..],
        decoder: Decompress::new(true),
        done: false,
    }
    .take(SRS_MAX_DECOMPRESSED_BYTES + 1);
    let mut sr = SrsReader::new(zr);
    let rule_count = sr.read_uvarint()?;
    if rule_count > 100_000 {
        return Err(CowError::Config(format!(
            "SRS rule count too large: {rule_count}"
        )));
    }
    let mut rules = Vec::with_capacity(rule_count as usize);
    for i in 0..rule_count {
        let rule = read_srs_rule(&mut sr, 0)
            .map_err(|e| CowError::Config(format!("read SRS rule #{i}: {e}")))?;
        rules.push(rule);
    }
    if sr.r.read(&mut [0u8; 1])? != 0 || sr.r.get_ref().limit() == 0 {
        return Err(CowError::Config("trailing or oversized SRS payload".into()));
    }
    Ok(rules)
}

#[cfg(test)]
pub fn encode_test_srs(
    domains: &[String],
    suffixes: &[String],
    cidrs: &[&str],
    ports: &[u16],
) -> Vec<u8> {
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;

    use crate::ruleset::compiled::parse_cidr_to_range;
    use crate::ruleset::domain_trie::build_srs_domain_matcher;

    fn write_uvarint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push((v as u8 & 0x7f) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    let mut body = Vec::new();
    write_uvarint(&mut body, 1); // 1 rule
    body.push(SRS_RULE_TYPE_DEFAULT);

    if !domains.is_empty() || !suffixes.is_empty() {
        body.push(SRS_ITEM_DOMAIN);
        let dm = build_srs_domain_matcher(domains, suffixes);
        body.push(0); // ver 0
        write_uvarint(&mut body, dm.leaves.len() as u64);
        for v in &dm.leaves {
            body.extend_from_slice(&v.to_be_bytes());
        }
        write_uvarint(&mut body, dm.label_bitmap.len() as u64);
        for v in &dm.label_bitmap {
            body.extend_from_slice(&v.to_be_bytes());
        }
        write_uvarint(&mut body, dm.labels.len() as u64);
        body.extend_from_slice(&dm.labels);
    }

    if !cidrs.is_empty() {
        body.push(SRS_ITEM_IP_CIDR);
        let ranges = normalize_ip_ranges(
            cidrs
                .iter()
                .map(|c| parse_cidr_to_range(c).unwrap())
                .collect(),
        );
        body.push(1); // ipset ver 1
        body.extend_from_slice(&(ranges.len() as u64).to_be_bytes());
        for r in ranges {
            let fb: Vec<u8> = match r.from {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            let tb: Vec<u8> = match r.to {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            write_uvarint(&mut body, fb.len() as u64);
            body.extend_from_slice(&fb);
            write_uvarint(&mut body, tb.len() as u64);
            body.extend_from_slice(&tb);
        }
    }

    if !ports.is_empty() {
        body.push(SRS_ITEM_PORT);
        write_uvarint(&mut body, ports.len() as u64);
        for p in ports {
            body.extend_from_slice(&p.to_be_bytes());
        }
    }

    body.push(SRS_ITEM_FINAL);
    body.push(0); // invert = false

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&body).unwrap();
    let compressed = enc.finish().unwrap();

    let mut out = b"SRS\x02".to_vec();
    out.extend_from_slice(&compressed);
    out
}
