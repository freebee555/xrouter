pub fn is_tls_client_hello(b: &[u8]) -> bool {
    b.len() >= 6 && b[0] == 0x16 && b[1] == 0x03 && b[2] <= 0x04 && b[5] == 0x01
}

/// Classifies an initial chunk of client bytes as (is_tls, need_more).
pub fn classify_tls_client_prefix(b: &[u8]) -> (bool, bool) {
    if b.is_empty() {
        return (false, true);
    }
    if b[0] != 0x16 {
        return (false, false);
    }
    if b.len() == 1 {
        return (false, true);
    }
    if b[1] != 0x03 {
        return (false, false);
    }
    if b.len() == 2 {
        return (false, true);
    }
    if b[2] > 0x04 {
        return (false, false);
    }
    if b.len() < 6 {
        return (false, true);
    }
    (b[5] == 0x01, false)
}

/// Buffers up to the first 6 client-to-server bytes across TCP segments
/// to determine whether a tunnel begins with a TLS ClientHello.
#[derive(Debug, Default)]
pub struct TlsPrefixSniffer {
    buf: [u8; 6],
    n: usize,
    decided: bool,
    is_tls: bool,
}

impl TlsPrefixSniffer {
    pub fn feed(&mut self, chunk: &[u8]) -> (bool, bool) {
        if self.decided || chunk.is_empty() {
            return (false, false);
        }
        let avail = 6 - self.n;
        let to_copy = avail.min(chunk.len());
        self.buf[self.n..self.n + to_copy].copy_from_slice(&chunk[..to_copy]);
        self.n += to_copy;
        let (is_tls, need_more) = classify_tls_client_prefix(&self.buf[..self.n]);
        if !need_more {
            self.decided = true;
            self.is_tls = is_tls;
            return (is_tls, !is_tls);
        }
        (false, false)
    }

    pub fn is_decided(&self) -> bool {
        self.decided
    }

    pub fn is_tls(&self) -> bool {
        self.is_tls
    }
}

/// Reports whether `b` contains only an initial TLS ClientHello handshake record
/// (plus optional TLS 1.3 ChangeCipherSpec / Handshake), rejecting TLS 0-RTT Application Data (0x17).
pub fn is_safe_replayable_tls_client_hello(b: &[u8]) -> bool {
    if !is_tls_client_hello(b) {
        return false;
    }
    const MAX_TLS_RECORD_PAYLOAD: usize = 18432;
    let rec_len = ((b[3] as usize) << 8) | (b[4] as usize);
    if rec_len == 0 || rec_len > MAX_TLS_RECORD_PAYLOAD {
        return false;
    }
    let mut pos = 5 + rec_len;
    if pos >= b.len() {
        return true;
    }
    while pos < b.len() {
        if b.len() - pos < 5 {
            return false;
        }
        let ct = b[pos];
        if ct != 0x16 && ct != 0x14 {
            return false;
        }
        if b[pos + 1] != 0x03 || b[pos + 2] > 0x04 {
            return false;
        }
        let rlen = ((b[pos + 3] as usize) << 8) | (b[pos + 4] as usize);
        if rlen == 0 || rlen > MAX_TLS_RECORD_PAYLOAD {
            return false;
        }
        pos += 5 + rlen;
    }
    true
}

pub fn detect_tls_hijack_server_reply(b: &[u8]) -> Option<String> {
    if b.is_empty() {
        return None;
    }
    if b.len() >= 7 && b[0] == 0x15 && b[1] == 0x03 && b[2] <= 0x04 && b[5] == 0x02 {
        return Some(format!("tls-server-alert-{}", b[6]));
    }
    if b.starts_with(b"HTTP/")
        || b.starts_with(b"<html")
        || b.starts_with(b"<HTML")
        || b.starts_with(b"<!doc")
        || b.starts_with(b"<!DOC")
    {
        return Some("tls-plaintext-http-hijack".to_string());
    }
    if b[0] != 0x16 {
        return Some(format!("tls-invalid-record-0x{:02x}", b[0]));
    }
    if b.len() >= 3 && (b[1] != 0x03 || b[2] > 0x04) {
        return Some("tls-invalid-version".to_string());
    }
    None
}

pub fn detect_tls_client_cert_alert(b: &[u8]) -> Option<u8> {
    if b.len() < 7 {
        return None;
    }
    if b[0] != 0x15 || b[1] != 0x03 || b[2] > 0x04 || b[3] != 0x00 || b[4] != 0x02 || b[5] != 0x02
    {
        return None;
    }
    let desc = b[6];
    match desc {
        42 | 43 | 44 | 45 | 46 | 48 | 112 | 113 => Some(desc),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tls_prefix_sniffer_segmented() {
        let mut s = TlsPrefixSniffer::default();
        assert_eq!(s.feed(&[0x16]), (false, false));
        assert_eq!(s.feed(&[0x03, 0x01]), (false, false));
        assert_eq!(s.feed(&[0x00, 0x50, 0x01]), (true, false));

        let mut non = TlsPrefixSniffer::default();
        assert_eq!(non.feed(b"SSH-2.0"), (false, true));
    }

    #[test]
    fn test_safe_replayable_tls_rejects_0rtt() {
        let mut ch = vec![0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0, 0, 1, 0];
        assert!(is_safe_replayable_tls_client_hello(&ch));
        // Append ChangeCipherSpec (0x14) - still safe
        ch.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        assert!(is_safe_replayable_tls_client_hello(&ch));
        // Append AppData (0x17) - unsafe
        ch.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb]);
        assert!(!is_safe_replayable_tls_client_hello(&ch));
    }

    #[test]
    fn test_hijack_and_cert_alert() {
        assert_eq!(
            detect_tls_hijack_server_reply(b"HTTP/1.1 302 Found"),
            Some("tls-plaintext-http-hijack".to_string())
        );
        assert_eq!(
            detect_tls_hijack_server_reply(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40]),
            Some("tls-server-alert-40".to_string())
        );
        assert_eq!(detect_tls_hijack_server_reply(&[0x16, 0x03, 0x03, 0x00, 0x30]), None);
        assert_eq!(
            detect_tls_client_cert_alert(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 48]),
            Some(48)
        );
    }
}
