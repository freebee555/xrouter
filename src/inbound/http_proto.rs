use std::time::{Duration, Instant};

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{CowError, Result};
use crate::url::{parse_request_uri, Url};

pub const HTTP_BUF_SIZE: usize = 8192;
pub const MAX_HTTP_HEADER_LINES: usize = 256;
pub const MAX_HTTP_HEADER_BYTES: usize = 64 << 10;
pub const DEFAULT_SERVER_CONN_TIMEOUT: Duration = Duration::from_secs(15);

pub const STATUS_BAD_REQ: &str = "400 Bad Request";
pub const STATUS_FORBIDDEN: &str = "403 Forbidden";
pub const STATUS_REQUEST_TIMEOUT: &str = "408 Request Timeout";
pub const STATUS_EXPECT_FAILED: &str = "417 Expectation Failed";

#[derive(Debug, Clone)]
pub struct HttpHeader {
    pub cont_len: i64,
    pub keep_alive: Option<Duration>,
    pub proxy_authorization: String,
    pub chunking: bool,
    pub trailer: bool,
    pub connection_keep_alive: bool,
    pub expect_continue: bool,
    pub host: String,
}

impl Default for HttpHeader {
    fn default() -> Self {
        Self {
            cont_len: -1,
            keep_alive: None,
            proxy_authorization: String::new(),
            chunking: false,
            trailer: false,
            connection_keep_alive: true,
            expect_continue: false,
            host: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReqState {
    Created = 0,
    Sent = 1,
    RecvBody = 2,
    Done = 3,
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: Url,
    pub raw: Vec<u8>,
    pub head_start: usize,
    pub body_start: usize,
    pub header: HttpHeader,
    pub is_connect: bool,
    pub partial: bool,
    pub state: ReqState,
    pub try_cnt: u8,
}

impl HttpRequest {
    pub fn has_body(&self) -> bool {
        self.header.chunking || self.header.cont_len > 0
    }

    pub fn is_retry(&self) -> bool {
        self.try_cnt > 1
    }

    pub fn try_once(&mut self) {
        self.try_cnt = self.try_cnt.saturating_add(1);
    }

    pub fn too_many_retry(&self) -> bool {
        self.try_cnt > 3
    }

    pub fn response_not_sent(&self) -> bool {
        (self.state as u8) <= (ReqState::Sent as u8)
    }

    pub fn has_sent(&self) -> bool {
        (self.state as u8) >= (ReqState::Sent as u8)
    }

    pub fn raw_request(&self) -> &[u8] {
        &self.raw
    }

    pub fn raw_body(&self) -> &[u8] {
        if self.body_start <= self.raw.len() {
            &self.raw[self.body_start..]
        } else {
            &[]
        }
    }

    pub fn display_str(&self) -> String {
        format!("{} {}{}", self.method, self.url.host_port, self.url.path)
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: i32,
    pub reason: String,
    pub header: HttpHeader,
    pub raw: Vec<u8>,
}

impl HttpResponse {
    pub fn has_body(&self, method: &str) -> bool {
        !(method == "HEAD" || self.status == 304 || self.status == 204 || self.status < 200)
    }
}

pub fn is_idempotent_http_method(method: &str) -> bool {
    matches!(
        method.trim().to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS" | "TRACE" | "PUT" | "DELETE"
    )
}

fn is_hop_by_hop(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "connection"
            | "keep-alive"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn fields_n(s: &[u8], n: usize) -> Vec<&[u8]> {
    if n == 0 {
        return Vec::new();
    }
    let mut res = Vec::with_capacity(n);
    let mut field_start: Option<usize> = None;
    for i in 0..s.len() {
        let is_sep = s[i] == b' ' || s[i] == b'\t';
        if field_start.is_none() && !is_sep {
            field_start = Some(i);
        } else if let Some(st) = field_start {
            if is_sep {
                if res.len() == n - 1 {
                    res.push(trim_ascii(&s[st..]));
                    return res;
                }
                res.push(&s[st..i]);
                field_start = None;
            }
        }
    }
    if let Some(st) = field_start {
        let tail = trim_ascii(&s[st..]);
        if !tail.is_empty() {
            res.push(tail);
        }
    }
    res
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn trim_trailing_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

async fn read_line_raw<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(128);
    let n = reader.read_until(b'\n', &mut buf).await?;
    if n == 0 {
        return Err(CowError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "EOF",
        )));
    }
    Ok(buf)
}

async fn read_continued_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let line = read_line_raw(reader).await?;
    let trimmed = trim_ascii(&line);
    if trimmed.is_empty() {
        if line.len() > 2 {
            return Err(CowError::Message(format!(
                "malformed end of headers, len: {}",
                line.len()
            )));
        }
        return Ok(None);
    }
    if line[0] == b' ' || line[0] == b'\t' {
        return Err(CowError::Message("malformed header, start with space".into()));
    }

    let peek = reader.fill_buf().await.unwrap_or(&[]);
    if !peek.is_empty() && peek[0] != b' ' && peek[0] != b'\t' {
        return Ok(Some(line));
    }

    let mut buf = trimmed.to_vec();
    loop {
        let peek = reader.fill_buf().await.unwrap_or(&[]);
        if peek.is_empty() || (peek[0] != b' ' && peek[0] != b'\t') {
            break;
        }
        // consume leading spaces/tabs
        let mut spaces = 0usize;
        for &b in peek {
            if b == b' ' || b == b'\t' {
                spaces += 1;
            } else {
                break;
            }
        }
        reader.consume(spaces);
        let cont = match read_line_raw(reader).await {
            Ok(l) => l,
            Err(_) => break,
        };
        let t = trim_trailing_ascii(&cont);
        let mut t_start = 0usize;
        while t_start < t.len() && (t[t_start] == b' ' || t[t_start] == b'\t') {
            t_start += 1;
        }
        let t = &t[t_start..];
        if buf.len() + 1 + t.len() + 2 > MAX_HTTP_HEADER_BYTES {
            return Err(CowError::Message("http header too large".into()));
        }
        buf.push(b' ');
        buf.extend_from_slice(t);
    }
    buf.extend_from_slice(b"\r\n");
    Ok(Some(buf))
}

pub async fn parse_headers<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    raw: &mut Vec<u8>,
    header: &mut HttpHeader,
) -> Result<()> {
    header.cont_len = -1;
    let mut lines = 0usize;
    let mut total_bytes = 0usize;

    while let Some(line) = read_continued_line(reader).await? {
        lines += 1;
        total_bytes += line.len();
        if lines > MAX_HTTP_HEADER_LINES || total_bytes > MAX_HTTP_HEADER_BYTES {
            return Err(CowError::Message("http header too large".into()));
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err(CowError::Message("malformed header".into()));
        };
        let name_lower = String::from_utf8_lossy(&line[..colon]).to_ascii_lowercase();
        let val = trim_ascii(&line[colon + 1..]);

        if !val.is_empty() {
            match name_lower.as_str() {
                "connection" | "proxy-connection" => {
                    let v = String::from_utf8_lossy(val).to_ascii_lowercase();
                    header.connection_keep_alive = !v.contains("close");
                }
                "content-length" => {
                    let s = std::str::from_utf8(val)
                        .map_err(|_| CowError::Message("invalid content-length".into()))?;
                    let n: i64 = s
                        .parse()
                        .map_err(|_| CowError::Message(format!("invalid content-length: {s}")))?;
                    if n < 0 {
                        return Err(CowError::Message(format!("negative content-length: {n}")));
                    }
                    if header.cont_len >= 0 && header.cont_len != n {
                        return Err(CowError::Message(format!(
                            "conflicting content-length headers: {} vs {}",
                            header.cont_len, n
                        )));
                    }
                    header.cont_len = n;
                }
                "host" => {
                    if header.host.is_empty() {
                        header.host = String::from_utf8_lossy(val).into_owned();
                    }
                }
                "keep-alive" => {
                    let v = String::from_utf8_lossy(val).to_ascii_lowercase();
                    if let Some(pos) = v.find("timeout=") {
                        let rest = &v[pos + "timeout=".len()..];
                        let digits: String =
                            rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                        if !digits.is_empty() {
                            if let Ok(sec) = digits.parse::<u64>() {
                                header.keep_alive = Some(Duration::from_secs(sec));
                            }
                        }
                    }
                }
                "proxy-authorization" => {
                    header.proxy_authorization = String::from_utf8_lossy(val).into_owned();
                }
                "transfer-encoding" => {
                    let v = String::from_utf8_lossy(val).to_ascii_lowercase();
                    header.chunking = v.contains("chunked");
                    if !header.chunking && !v.contains("identity") {
                        return Err(CowError::Message(format!("invalid transfer encoding: {v}")));
                    }
                }
                "trailer" => {
                    header.trailer = true;
                }
                "expect" => {
                    header.expect_continue = true;
                }
                _ => {}
            }
        }

        if is_hop_by_hop(&name_lower) {
            continue;
        }
        raw.extend_from_slice(&line);
    }
    Ok(())
}

pub async fn parse_request<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    read_timeout: Duration,
) -> Result<HttpRequest> {
    let req_line = match tokio::time::timeout(read_timeout, read_line_raw(reader)).await {
        Ok(Ok(l)) => l,
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(CowError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "read client request timeout",
            )))
        }
    };

    let f = fields_n(&req_line, 3);
    if f.len() != 3 {
        return Err(CowError::Message(format!(
            "malformed request line: {:?}",
            String::from_utf8_lossy(&req_line)
        )));
    }
    let method = String::from_utf8_lossy(f[0]).to_ascii_uppercase();
    let raw_uri = std::str::from_utf8(f[1])
        .map_err(|_| CowError::InvalidUrl("non-utf8 request URI".into()))?;
    let url = parse_request_uri(raw_uri)?;

    let mut header = HttpHeader {
        host: url.host_port.clone(),
        ..HttpHeader::default()
    };

    let is_connect = method == "CONNECT";
    let mut raw = Vec::with_capacity(512);
    if !is_connect {
        raw.extend_from_slice(method.as_bytes());
        raw.push(b' ');
        if url.path.is_empty() {
            raw.extend_from_slice(b"/");
        } else {
            raw.extend_from_slice(url.path.as_bytes());
        }
        raw.extend_from_slice(b" HTTP/1.1\r\n");
    }
    let head_start = raw.len();

    match tokio::time::timeout(read_timeout, parse_headers(reader, &mut raw, &mut header)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(CowError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "read client request timeout",
            )))
        }
    }

    if header.chunking && header.cont_len >= 0 {
        return Err(CowError::Message(
            "request has both Transfer-Encoding and Content-Length".into(),
        ));
    }
    if header.chunking {
        raw.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    if header.connection_keep_alive {
        raw.extend_from_slice(b"Connection: keep-alive\r\n");
    } else {
        raw.extend_from_slice(b"Connection: close\r\n");
    }
    raw.extend_from_slice(b"\r\n");
    let body_start = raw.len();

    Ok(HttpRequest {
        method,
        url,
        raw,
        head_start,
        body_start,
        header,
        is_connect,
        partial: false,
        state: ReqState::Created,
        try_cnt: 0,
    })
}

pub async fn parse_response<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    req: &HttpRequest,
    http_error_code: i32,
) -> Result<HttpResponse> {
    loop {
        let status_line = read_line_raw(reader).await?;
        let f = fields_n(&status_line, 3);
        if f.len() < 2 {
            return Err(CowError::Message(format!(
                "malformed response status line: {:?}",
                String::from_utf8_lossy(&status_line)
            )));
        }
        let proto = f[0];
        if proto.len() != 8 || &proto[..7] != b"HTTP/1." {
            return Err(CowError::Message("invalid response status line".into()));
        }
        let status: i32 = std::str::from_utf8(f[1])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| CowError::Message("response status not valid".into()))?;
        let reason = if f.len() == 3 {
            String::from_utf8_lossy(f[2]).into_owned()
        } else {
            String::new()
        };

        let mut raw = Vec::with_capacity(512);
        if proto[7] == b'1' {
            raw.extend_from_slice(&status_line);
        } else if proto[7] == b'0' {
            raw.extend_from_slice(b"HTTP/1.1 ");
            raw.extend_from_slice(status.to_string().as_bytes());
            if !reason.is_empty() {
                raw.push(b' ');
                raw.extend_from_slice(reason.as_bytes());
            }
            raw.extend_from_slice(b"\r\n");
        } else {
            return Err(CowError::Message("response protocol not supported".into()));
        }

        let mut header = HttpHeader::default();
        parse_headers(reader, &mut raw, &mut header).await?;

        if header.chunking && header.cont_len >= 0 {
            return Err(CowError::Message(
                "response has both Transfer-Encoding and Content-Length".into(),
            ));
        }

        if http_error_code > 0 && status == http_error_code {
            return Err(CowError::CustomHttpErr);
        }

        if status == 100 && !req.header.expect_continue {
            continue;
        }

        let mut rp = HttpResponse {
            status,
            reason,
            header,
            raw,
        };

        if rp.header.chunking {
            rp.raw.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        } else if rp.header.cont_len == -1 {
            rp.header.connection_keep_alive = false;
            if rp.has_body(&req.method) {
                rp.raw.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
            } else {
                rp.raw.extend_from_slice(b"Content-Length: 0\r\n");
            }
        }

        if req.header.connection_keep_alive {
            rp.raw
                .extend_from_slice(b"Connection: keep-alive\r\nKeep-Alive: timeout=15\r\n");
        } else {
            rp.raw.extend_from_slice(b"Connection: close\r\n");
        }
        rp.raw.extend_from_slice(b"\r\n");
        return Ok(rp);
    }
}

pub async fn copy_exact_n<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    dst: &mut W,
    src: &mut R,
    mut n: u64,
) -> Result<()> {
    let mut buf = [0u8; HTTP_BUF_SIZE];
    while n > 0 {
        let to_read = (n as usize).min(buf.len());
        let nr = src.read(&mut buf[..to_read]).await?;
        if nr == 0 {
            return Err(CowError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF",
            )));
        }
        dst.write_all(&buf[..nr]).await?;
        n -= nr as u64;
    }
    Ok(())
}

async fn skip_trailer<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<()> {
    loop {
        let line = read_line_raw(reader).await?;
        if line == b"\r\n" || line == b"\n" {
            return Ok(());
        }
        if line.len() <= 2 {
            return Err(CowError::Message("malformed chunk body end".into()));
        }
    }
}

pub async fn send_body<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    dst: &mut W,
    src: &mut R,
    cont_len: i64,
    chunking: bool,
) -> Result<()> {
    if chunking {
        loop {
            let line = read_line_raw(src).await?;
            let smid = line.iter().position(|&b| b == b';').unwrap_or(line.len());
            let size_bytes = trim_ascii(&line[..smid]);
            let size_str = std::str::from_utf8(size_bytes)
                .map_err(|_| CowError::Message("invalid chunk size".into()))?;
            let size = u64::from_str_radix(size_str, 16)
                .map_err(|_| CowError::Message(format!("invalid chunk size: {size_str}")))?;
            if size == 0 {
                skip_trailer(src).await?;
                dst.write_all(b"0\r\n\r\n").await?;
                return Ok(());
            }
            dst.write_all(&line).await?;
            copy_exact_n(dst, src, size + 2).await?;
        }
    } else if cont_len >= 0 {
        if cont_len > 0 {
            copy_exact_n(dst, src, cont_len as u64).await?;
        }
        Ok(())
    } else {
        // Close-delimited server response -> chunked to client
        let mut buf = [0u8; 4096];
        loop {
            let n = src.read(&mut buf).await?;
            if n == 0 {
                dst.write_all(b"0\r\n\r\n").await?;
                return Ok(());
            }
            let sz_line = format!("{n:x}\r\n");
            dst.write_all(sz_line.as_bytes()).await?;
            dst.write_all(&buf[..n]).await?;
            dst.write_all(b"\r\n").await?;
        }
    }
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn build_error_page_bytes(code_reason: &str, h1: &str, msg_html: &str) -> Vec<u8> {
    let now = chrono::Local::now().format("%a %b %e %H:%M:%S %Y").to_string();
    let page = format!(
        "<!DOCTYPE html>\n\
         <html>\n\
         \t<head> <title>xRouter Proxy</title> </head>\n\
         \t<body>\n\
         \t\t<h1>[Error] {}</h1>\n\
         \t\t{msg_html}\n\
         \t\t<hr />\n\
         \t\tGenerated by <i>xRouter {}</i> <br />\n\
         \t\t{now}\n\
         \t</body>\n\
         </html>\n",
        html_escape(h1),
        crate::VERSION
    );
    format!(
        "HTTP/1.1 {code_reason}\r\n\
         Connection: keep-alive\r\n\
         Cache-Control: no-cache\r\n\
         Pragma: no-cache\r\n\
         Content-Type: text/html\r\n\
         Content-Length: {}\r\n\r\n{page}",
        page.len()
    )
    .into_bytes()
}

pub fn gen_err_msg(req: &HttpRequest, upstream_desc: Option<&str>, what: &str) -> String {
    let req_esc = html_escape(&req.display_str());
    let what_esc = html_escape(what);
    match upstream_desc {
        Some(u) => format!(
            "<p>HTTP Request <strong>{req_esc}</strong></p> <p>{what_esc}</p> <p>Using {}.</p>",
            html_escape(u)
        ),
        None => format!("<p>HTTP Request <strong>{req_esc}</strong></p> <p>{what_esc}</p>"),
    }
}

pub fn should_skip_timeout_check(_start: Instant) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[tokio::test]
    async fn test_parse_headers_and_folding() {
        let cases = [
            (
                "content-length: 64\r\nConnection: keep-alive\r\n\r\n",
                "content-length: 64\r\n",
                64i64,
                false,
                true,
                None,
            ),
            (
                "Connection: keep-alive\r\nKeep-Alive: timeout=10\r\nTransfer-Encoding: chunked\r\nTE: trailers\r\n\r\n",
                "",
                -1,
                true,
                true,
                Some(Duration::from_secs(10)),
            ),
            (
                "Connection: \r\n close\r\nLong: line\r\n continued\r\n\tagain\r\n\r\n",
                "Long: line continued again\r\n",
                -1,
                false,
                false,
                None,
            ),
        ];

        for (raw_in, want_raw, want_cl, want_chunk, want_ka, want_kat) in cases {
            let mut br = BufReader::new(raw_in.as_bytes());
            let mut out = Vec::new();
            let mut hdr = HttpHeader::default();
            parse_headers(&mut br, &mut out, &mut hdr).await.unwrap();
            assert_eq!(hdr.cont_len, want_cl);
            assert_eq!(hdr.chunking, want_chunk);
            assert_eq!(hdr.connection_keep_alive, want_ka);
            assert_eq!(hdr.keep_alive, want_kat);
            assert_eq!(String::from_utf8(out).unwrap(), want_raw);
        }
    }

    #[tokio::test]
    async fn test_reject_conflicting_and_negative_content_length() {
        let raw1 = b"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n";
        let mut br1 = BufReader::new(&raw1[..]);
        assert!(parse_request(&mut br1, Duration::from_secs(5))
            .await
            .is_err());

        let raw2 = b"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: -1\r\n\r\n";
        let mut br2 = BufReader::new(&raw2[..]);
        assert!(parse_request(&mut br2, Duration::from_secs(5))
            .await
            .is_err());
    }
}
