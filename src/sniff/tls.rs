use crate::sniff::hijack::{classify_tls_client_prefix, is_tls_client_hello};
use crate::sniff::sanitize_sniffed_host;

pub fn tls_client_hello_need_more(b: &[u8]) -> bool {
    let (_, need_more) = classify_tls_client_prefix(b);
    if need_more {
        return true;
    }
    if !is_tls_client_hello(b) {
        return false;
    }
    let rec_len = ((b[3] as usize) << 8) | (b[4] as usize);
    rec_len > 0 && rec_len <= 16384 && b.len() < 5 + rec_len
}

pub fn extract_tls_client_hello_sni(b: &[u8]) -> Option<String> {
    if !is_tls_client_hello(b) {
        return None;
    }
    let rec_len = ((b[3] as usize) << 8) | (b[4] as usize);
    if rec_len == 0 || rec_len > 16384 {
        return None;
    }
    let end = (5 + rec_len).min(b.len());
    extract_tls_handshake_sni(&b[5..end])
}

pub fn extract_tls_handshake_sni(hs: &[u8]) -> Option<String> {
    // ClientHello header: type(1)=0x01 + length(3) + legacy_version(2) + random(32)
    if hs.len() < 4 + 2 + 32 + 1 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let end = (4 + hs_len).min(hs.len());
    let msg = &hs[..end];
    let mut pos = 4 + 2 + 32;

    // Session ID
    if pos >= msg.len() {
        return None;
    }
    let sid_len = msg[pos] as usize;
    pos += 1;
    if pos + sid_len > msg.len() {
        return None;
    }
    pos += sid_len;

    // Cipher suites
    if pos + 2 > msg.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([msg[pos], msg[pos + 1]]) as usize;
    pos += 2;
    if cs_len < 2 || !cs_len.is_multiple_of(2) || pos + cs_len > msg.len() {
        return None;
    }
    pos += cs_len;

    // Compression methods
    if pos >= msg.len() {
        return None;
    }
    let cm_len = msg[pos] as usize;
    pos += 1;
    if cm_len < 1 || pos + cm_len > msg.len() {
        return None;
    }
    pos += cm_len;

    // Extensions
    if pos + 2 > msg.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([msg[pos], msg[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(msg.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let ext_len = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            let ext_data = &msg[pos..pos + ext_len];
            if ext_data.len() < 2 {
                return None;
            }
            let list_len = (u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize)
                .min(ext_data.len() - 2);
            let mut npos = 2;
            while npos + 3 <= 2 + list_len {
                let name_type = ext_data[npos];
                let name_len = u16::from_be_bytes([ext_data[npos + 1], ext_data[npos + 2]]) as usize;
                npos += 3;
                if npos + name_len > 2 + list_len {
                    break;
                }
                if name_type == 0x00 {
                    let s = std::str::from_utf8(&ext_data[npos..npos + name_len]).ok()?;
                    return sanitize_sniffed_host(s);
                }
                npos += name_len;
            }
            return None;
        }
        pos += ext_len;
    }
    None
}
