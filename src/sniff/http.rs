use crate::sniff::sanitize_sniffed_host;

pub const HTTP_SNIFF_METHOD_PREFIXES: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

pub fn bytes_maybe_incomplete_http(b: &[u8]) -> bool {
    for prefix in HTTP_SNIFF_METHOD_PREFIXES {
        if b.starts_with(prefix) {
            return !b.windows(4).any(|w| w == b"\r\n\r\n") && !b.windows(2).any(|w| w == b"\n\n");
        }
    }
    false
}

pub fn extract_http_host(b: &[u8]) -> Option<String> {
    if b.len() < 12 {
        return None;
    }
    if !HTTP_SNIFF_METHOD_PREFIXES.iter().any(|p| b.starts_with(p)) {
        return None;
    }
    let first_nl = b.iter().position(|&c| c == b'\n')?;
    if first_nl + 1 >= b.len() {
        return None;
    }
    let mut rest = &b[first_nl + 1..];
    while !rest.is_empty() {
        let line = match rest.iter().position(|&c| c == b'\n') {
            Some(nl) => {
                let l = &rest[..nl];
                rest = &rest[nl + 1..];
                l
            }
            None => {
                let l = rest;
                rest = &[];
                l
            }
        };
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line.len() > 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let val = std::str::from_utf8(&line[5..]).ok()?;
            return sanitize_sniffed_host(val);
        }
    }
    None
}
