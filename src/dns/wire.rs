use crate::config::DnsBlockResponse;
use crate::error::{CowError, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub id: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub rd: bool,
    pub edns_udp_size: u16,
    pub question_end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResponseMeta {
    pub id: u16,
    pub rcode: u8,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
    pub tc: bool,
    pub min_ttl: Option<u32>,
}

pub fn decode_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut end_pos = None;
    let mut labels: Vec<String> = Vec::new();
    let mut jumps = 0usize;

    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos];
        if (len & 0xC0) == 0xC0 {
            if pos + 2 > pkt.len() {
                return None;
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            let offset = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if offset >= pkt.len() {
                return None;
            }
            pos = offset;
            jumps += 1;
            if jumps > 64 {
                return None;
            }
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }
        let l = len as usize;
        pos += 1;
        if pos + l > pkt.len() {
            return None;
        }
        let label = String::from_utf8_lossy(&pkt[pos..pos + l]).to_ascii_lowercase();
        labels.push(label);
        pos += l;
    }

    let name = labels.join(".");
    Some((name, end_pos.unwrap_or(pos)))
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0usize;
    while pos < pkt.len() {
        let len = pkt[pos];
        if (len & 0xC0) == 0xC0 {
            if pos + 2 > pkt.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        if len == 0 {
            return Some(pos + 1);
        }
        pos += 1 + (len as usize);
        jumps += 1;
        if jumps > 64 {
            return None;
        }
    }
    None
}

pub fn parse_dns_question(pkt: &[u8]) -> Result<DnsQuestion> {
    if pkt.len() < 12 {
        return Err(CowError::Message("dns query packet shorter than 12 bytes".into()));
    }
    if (pkt[2] & 0x80) != 0 {
        return Err(CowError::Message("expected dns query (QR=0)".into()));
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let rd = (pkt[2] & 0x01) != 0;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]);
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]);
    if qdcount == 0 {
        return Err(CowError::Message("dns query has QDCOUNT=0".into()));
    }

    let (qname, mut pos) = decode_dns_name(pkt, 12)
        .ok_or_else(|| CowError::Message("invalid qname in dns query".into()))?;
    if pos + 4 > pkt.len() {
        return Err(CowError::Message("truncated dns question".into()));
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    pos += 4;
    let question_end = pos;

    for _ in 1..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return Err(CowError::Message("invalid extra question in dns query".into()));
        };
        if next + 4 > pkt.len() {
            return Err(CowError::Message("truncated extra question in dns query".into()));
        }
        pos = next + 4;
    }

    let mut edns_udp_size = 512u16;
    for _ in 0..(ancount as usize + nscount as usize) {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return Ok(DnsQuestion {
                id,
                qname,
                qtype,
                qclass,
                rd,
                edns_udp_size,
                question_end,
            });
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        pos = next + 10 + rdlen;
        if pos > pkt.len() {
            break;
        }
    }

    for _ in 0..arcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        if rtype == 41 {
            edns_udp_size = rclass.max(512);
        }
        pos = next + 10 + rdlen;
        if pos > pkt.len() {
            break;
        }
    }

    Ok(DnsQuestion {
        id,
        qname,
        qtype,
        qclass,
        rd,
        edns_udp_size,
        question_end,
    })
}

pub fn extract_response_meta(pkt: &[u8]) -> Result<DnsResponseMeta> {
    if pkt.len() < 12 {
        return Err(CowError::Message("dns response shorter than 12 bytes".into()));
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let tc = (pkt[2] & 0x02) != 0;
    let rcode = pkt[3] & 0x0F;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]);
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]);

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return Err(CowError::Message("invalid question in dns response".into()));
        };
        if next + 4 > pkt.len() {
            return Err(CowError::Message("truncated question in dns response".into()));
        }
        pos = next + 4;
    }

    let mut min_ttl: Option<u32> = None;
    for _ in 0..(ancount as usize + nscount as usize) {
        let Some(next) = skip_dns_name(pkt, pos) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let ttl = u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        if rdata_start + rdlen > pkt.len() {
            break;
        }
        if rtype != 41 {
            let eff_ttl = if rtype == 6 && rdlen >= 20 {
                let soa_min = u32::from_be_bytes([
                    pkt[rdata_start + rdlen - 4],
                    pkt[rdata_start + rdlen - 3],
                    pkt[rdata_start + rdlen - 2],
                    pkt[rdata_start + rdlen - 1],
                ]);
                ttl.min(soa_min)
            } else {
                ttl
            };
            min_ttl = Some(min_ttl.map_or(eff_ttl, |cur| cur.min(eff_ttl)));
        }
        pos = rdata_start + rdlen;
    }

    Ok(DnsResponseMeta {
        id,
        rcode,
        ancount,
        nscount,
        arcount,
        tc,
        min_ttl,
    })
}

pub fn rewrite_response_id_and_ttl(
    pkt: &[u8],
    new_id: u16,
    elapsed_secs: u32,
    force_ttl: Option<u32>,
) -> Vec<u8> {
    let mut out = pkt.to_vec();
    if out.len() < 12 {
        return out;
    }
    let id_bytes = new_id.to_be_bytes();
    out[0] = id_bytes[0];
    out[1] = id_bytes[1];

    if elapsed_secs == 0 && force_ttl.is_none() {
        return out;
    }

    let qdcount = u16::from_be_bytes([out[4], out[5]]);
    let ancount = u16::from_be_bytes([out[6], out[7]]);
    let nscount = u16::from_be_bytes([out[8], out[9]]);
    let arcount = u16::from_be_bytes([out[10], out[11]]);

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(&out, pos) else {
            return out;
        };
        if next + 4 > out.len() {
            return out;
        }
        pos = next + 4;
    }

    let total_rrs = ancount as usize + nscount as usize + arcount as usize;
    for _ in 0..total_rrs {
        let Some(next) = skip_dns_name(&out, pos) else {
            break;
        };
        if next + 10 > out.len() {
            break;
        }
        let rtype = u16::from_be_bytes([out[next], out[next + 1]]);
        let rdlen = u16::from_be_bytes([out[next + 8], out[next + 9]]) as usize;
        let rdata_end = next + 10 + rdlen;
        if rdata_end > out.len() {
            break;
        }
        if rtype != 41 {
            let old_ttl = u32::from_be_bytes([out[next + 4], out[next + 5], out[next + 6], out[next + 7]]);
            let new_ttl = match force_ttl {
                Some(t) => t,
                None => {
                    if old_ttl == 0 {
                        0
                    } else {
                        old_ttl.saturating_sub(elapsed_secs).max(1)
                    }
                }
            };
            let b = new_ttl.to_be_bytes();
            out[next + 4..next + 8].copy_from_slice(&b);
        }
        pos = rdata_end;
    }

    out
}

/// Strips EDNS Client Subnet (option code 8) from any OPT RR in the query packet
/// to prevent client IP leaks on proxied DNS lookups.
pub fn strip_edns_client_subnet(pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]);
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]);
    if arcount == 0 {
        return None;
    }

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)? + 4;
        if pos > pkt.len() {
            return None;
        }
    }
    for _ in 0..(ancount as usize + nscount as usize) {
        let next = skip_dns_name(pkt, pos)?;
        if next + 10 > pkt.len() {
            return None;
        }
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        pos = next + 10 + rdlen;
        if pos > pkt.len() {
            return None;
        }
    }

    for _ in 0..arcount {
        let next = skip_dns_name(pkt, pos)?;
        if next + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > pkt.len() {
            return None;
        }
        if rtype == 41 && rdlen >= 4 {
            let rdata = &pkt[rdata_start..rdata_end];
            let mut op = 0usize;
            let mut has_ecs = false;
            let mut kept_opts = Vec::with_capacity(rdlen);
            while op + 4 <= rdata.len() {
                let code = u16::from_be_bytes([rdata[op], rdata[op + 1]]);
                let olen = u16::from_be_bytes([rdata[op + 2], rdata[op + 3]]) as usize;
                if op + 4 + olen > rdata.len() {
                    return None;
                }
                if code == 8 {
                    has_ecs = true;
                } else {
                    kept_opts.extend_from_slice(&rdata[op..op + 4 + olen]);
                }
                op += 4 + olen;
            }
            if has_ecs {
                let mut out = Vec::with_capacity(pkt.len());
                out.extend_from_slice(&pkt[..next + 8]);
                out.extend_from_slice(&(kept_opts.len() as u16).to_be_bytes());
                out.extend_from_slice(&kept_opts);
                out.extend_from_slice(&pkt[rdata_end..]);
                return Some(out);
            }
        }
        pos = rdata_end;
    }
    None
}

pub fn build_error_response(query: &[u8], q: &DnsQuestion, rcode: u8) -> Vec<u8> {
    let q_end = q.question_end.min(query.len());
    let mut out = Vec::with_capacity(q_end);
    out.extend_from_slice(&query[..q_end]);
    if out.len() < 12 {
        return out;
    }
    let rd_bit = if q.rd { 0x01 } else { 0x00 };
    out[2] = 0x80 | rd_bit; // QR=1, Opcode=0, AA=0, TC=0, RD
    out[3] = 0x80 | (rcode & 0x0F); // RA=1, Z=0, RCODE
    out[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out[6..12].fill(0); // AN/NS/AR = 0
    out
}

pub fn build_nodata_response(query: &[u8], q: &DnsQuestion) -> Vec<u8> {
    build_error_response(query, q, 0)
}

/// Checks whether a DNS wire response is NOERROR (`rcode == 0`) and contains
/// at least one Answer RR whose type matches `want_type` (CNAME-only answers return `false`).
pub fn response_has_answer_type(pkt: &[u8], want_type: u16) -> bool {
    if pkt.len() < 12 || (pkt[3] & 0x0F) != 0 {
        return false;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    if ancount == 0 {
        return false;
    }
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return false;
        };
        if next + 4 > pkt.len() {
            return false;
        }
        pos = next + 4;
    }
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return false;
        };
        if next + 10 > pkt.len() {
            return false;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        if rtype == want_type {
            return true;
        }
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        pos = next + 10 + rdlen;
        if pos > pkt.len() {
            return false;
        }
    }
    false
}

pub fn build_blocked_response(
    query: &[u8],
    q: &DnsQuestion,
    mode: DnsBlockResponse,
    ttl: u32,
) -> Vec<u8> {
    if mode == DnsBlockResponse::Nxdomain {
        return build_error_response(query, q, 3);
    }
    // DnsBlockResponse::Zero
    if q.qclass != 1 || (q.qtype != 1 && q.qtype != 28) {
        return build_error_response(query, q, 0); // NODATA
    }
    let mut out = build_error_response(query, q, 0);
    out[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    out.extend_from_slice(&[0xC0, 0x0C]); // Name pointer to offset 12
    out.extend_from_slice(&q.qtype.to_be_bytes());
    out.extend_from_slice(&q.qclass.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    if q.qtype == 1 {
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
    } else {
        out.extend_from_slice(&16u16.to_be_bytes());
        out.extend_from_slice(&[0u8; 16]);
    }
    out
}

pub fn truncate_udp_response_if_needed(resp: &[u8], max_udp_size: u16) -> Vec<u8> {
    let limit = (max_udp_size as usize).max(512);
    if resp.len() <= limit || resp.len() < 12 {
        return resp.to_vec();
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(resp, pos) else {
            pos = 12;
            break;
        };
        if next + 4 > resp.len() {
            pos = 12;
            break;
        }
        pos = next + 4;
    }
    let mut out = resp[..pos].to_vec();
    out[2] |= 0x02; // Set TC=1
    out[6..12].fill(0); // Clear AN/NS/AR counts
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_query_with_ecs(host: &str, qtype: u16, add_ecs: bool) -> Vec<u8> {
        let mut pkt = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x00, if add_ecs { 0x01 } else { 0x00 },
        ];
        for label in host.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        if add_ecs {
            // OPT RR with ECS option (code 8)
            pkt.push(0); // root
            pkt.extend_from_slice(&41u16.to_be_bytes());
            pkt.extend_from_slice(&1232u16.to_be_bytes()); // UDP size
            pkt.extend_from_slice(&[0, 0, 0, 0]); // ext rcode / flags
            let ecs_data = [0x00, 0x08, 0x00, 0x07, 0x00, 0x01, 0x18, 0x00, 0x01, 0x02, 0x03];
            pkt.extend_from_slice(&(ecs_data.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&ecs_data);
        }
        pkt
    }

    #[test]
    fn test_parse_question_and_strip_ecs() {
        let q_pkt = build_query_with_ecs("WWW.Example.COM", 1, true);
        let q = parse_dns_question(&q_pkt).unwrap();
        assert_eq!(q.id, 0x1234);
        assert_eq!(q.qname, "www.example.com");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.edns_udp_size, 1232);

        let stripped = strip_edns_client_subnet(&q_pkt).expect("ecs must be stripped");
        let q2 = parse_dns_question(&stripped).unwrap();
        assert_eq!(q2.edns_udp_size, 1232);
        assert!(strip_edns_client_subnet(&stripped).is_none());
    }

    #[test]
    fn test_rewrite_id_and_ttl_and_blocked_responses() {
        let q_pkt = build_query_with_ecs("ads.example.com", 1, false);
        let q = parse_dns_question(&q_pkt).unwrap();

        let nxd = build_blocked_response(&q_pkt, &q, DnsBlockResponse::Nxdomain, 60);
        let meta_nxd = extract_response_meta(&nxd).unwrap();
        assert_eq!(meta_nxd.rcode, 3);
        assert_eq!(meta_nxd.ancount, 0);

        let zero = build_blocked_response(&q_pkt, &q, DnsBlockResponse::Zero, 120);
        let meta_zero = extract_response_meta(&zero).unwrap();
        assert_eq!(meta_zero.rcode, 0);
        assert_eq!(meta_zero.ancount, 1);
        assert_eq!(meta_zero.min_ttl, Some(120));

        let aged = rewrite_response_id_and_ttl(&zero, 0xABCD, 45, None);
        let meta_aged = extract_response_meta(&aged).unwrap();
        assert_eq!(meta_aged.id, 0xABCD);
        assert_eq!(meta_aged.min_ttl, Some(75));

        let stale = rewrite_response_id_and_ttl(&zero, 0x9999, 200, Some(5));
        let meta_stale = extract_response_meta(&stale).unwrap();
        assert_eq!(meta_stale.id, 0x9999);
        assert_eq!(meta_stale.min_ttl, Some(5));

        let nodata = build_nodata_response(&q_pkt, &q);
        let meta_nodata = extract_response_meta(&nodata).unwrap();
        assert_eq!(meta_nodata.rcode, 0);
        assert_eq!(meta_nodata.ancount, 0);
        assert!(!response_has_answer_type(&nodata, 1));
        assert!(response_has_answer_type(&zero, 1));
        assert!(!response_has_answer_type(&zero, 28));
    }
}
