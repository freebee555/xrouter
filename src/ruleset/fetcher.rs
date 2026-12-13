use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use crate::error::{CowError, Result};
use crate::ruleset::{
    RemoteFetchFn, MAX_RULESET_DOWNLOAD_BYTES, RULESET_DIRECT_FAST_TIMEOUT,
    RULESET_DOWNLOAD_TIMEOUT, RULESET_FETCH_MAX_ATTEMPTS,
};
use crate::state::AppState;
use crate::upstream::socket::connect_tcp_with_mark;
use crate::upstream::AsyncStream;
use crate::url::{host_to_domain, join_host_port, parse_request_uri, split_host_port, Url};

const MAX_REDIRECTS: usize = 5;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;

pub fn build_ruleset_fetcher(state: Arc<AppState>) -> RemoteFetchFn {
    Arc::new(move |raw_url: &str| {
        let state = Arc::clone(&state);
        let url_owned = raw_url.to_string();
        Box::pin(async move { default_fetch_ruleset(&state, &url_owned).await })
    })
}

async fn default_fetch_ruleset(state: &AppState, raw_url: &str) -> Result<Vec<u8>> {
    if state.parents.empty() {
        return fetch_with_retry(RULESET_FETCH_MAX_ATTEMPTS, || {
            fetch_direct(state, raw_url, RULESET_DOWNLOAD_TIMEOUT)
        })
        .await;
    }

    let parsed_url = parse_request_uri(raw_url).ok();
    let mut prefer_proxy = state.config.always_proxy;
    if !prefer_proxy {
        if let Some(ref u) = parsed_url {
            if state.site_stat.get_visit_cnt(u, true).as_proxy() {
                prefer_proxy = true;
            }
        }
    }

    if prefer_proxy {
        match fetch_via_parent(state, raw_url, RULESET_DOWNLOAD_TIMEOUT).await {
            Ok(data) => return Ok(data),
            Err(proxy_err) => {
                match fetch_direct(state, raw_url, RULESET_DIRECT_FAST_TIMEOUT).await {
                    Ok(data) => return Ok(data),
                    Err(direct_err) => {
                        return Err(CowError::Message(format!(
                            "parent proxy: {proxy_err}; direct: {direct_err}"
                        )));
                    }
                }
            }
        }
    }

    match fetch_direct(state, raw_url, RULESET_DIRECT_FAST_TIMEOUT).await {
        Ok(data) => Ok(data),
        Err(direct_err) => {
            if let Some(ref u) = parsed_url {
                state.site_stat.mark_temp_proxy(u, true);
            }
            match fetch_via_parent(state, raw_url, RULESET_DOWNLOAD_TIMEOUT).await {
                Ok(data) => Ok(data),
                Err(proxy_err) => Err(CowError::Message(format!(
                    "direct: {direct_err}; parent proxy: {proxy_err}"
                ))),
            }
        }
    }
}

async fn fetch_direct(state: &AppState, raw_url: &str, timeout: Duration) -> Result<Vec<u8>> {
    fetch_http_once(state, raw_url, false, timeout).await
}

async fn fetch_via_parent(state: &AppState, raw_url: &str, timeout: Duration) -> Result<Vec<u8>> {
    if state.parents.empty() {
        return Err(CowError::Message("no parent proxy".into()));
    }
    fetch_with_retry(RULESET_FETCH_MAX_ATTEMPTS, || {
        fetch_http_once(state, raw_url, true, timeout)
    })
    .await
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedHttpUrl {
    scheme: String,
    host: String,
    port: u16,
    path_and_query: String,
    host_header: String,
}

impl ParsedHttpUrl {
    fn to_route_url(&self) -> Url {
        let port_str = self.port.to_string();
        Url {
            host_port: join_host_port(&self.host, &port_str),
            host: self.host.clone(),
            port: port_str,
            domain: host_to_domain(&self.host),
            path: self.path_and_query.clone(),
        }
    }
}

fn default_port_for_scheme(scheme: &str) -> u16 {
    if scheme == "https" {
        443
    } else {
        80
    }
}

fn format_host_header(host: &str, port: u16, scheme: &str) -> String {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let quoted_host = if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_string()
    };
    if port == default_port_for_scheme(scheme) {
        quoted_host
    } else {
        format!("{quoted_host}:{port}")
    }
}

fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl> {
    let no_frag = raw.trim().split('#').next().unwrap_or("").trim();
    if no_frag.contains(|c: char| c.is_control() || c.is_whitespace()) {
        return Err(CowError::Message("invalid character in ruleSet URL".into()));
    }
    let idx = no_frag
        .find("://")
        .ok_or_else(|| CowError::Message(format!("invalid ruleSet URL {raw:?}: missing scheme")))?;
    let scheme = no_frag[..idx].to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(CowError::Message(format!(
            "unsupported ruleSet scheme {scheme:?} in {raw:?}"
        )));
    }
    let rest = &no_frag[idx + 3..];
    let split_pos = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..split_pos];
    let tail = &rest[split_pos..];
    if authority.is_empty() {
        return Err(CowError::Message(format!(
            "invalid ruleSet URL {raw:?}: empty host"
        )));
    }
    // Note: authority does not take userinfo here; strip only if explicitly present before host.
    let host_port_part = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let (host, port) = match split_host_port(host_port_part) {
        Some((h, p)) => {
            let parsed_port: u16 = p.parse().map_err(|_| {
                CowError::Message(format!("invalid port {p:?} in ruleSet URL {raw:?}"))
            })?;
            (h, parsed_port)
        }
        None => {
            let h = host_port_part
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            (h, default_port_for_scheme(&scheme))
        }
    };
    if host.is_empty() {
        return Err(CowError::Message(format!(
            "invalid ruleSet URL {raw:?}: empty host"
        )));
    }
    let path_and_query = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };
    let host_header = format_host_header(&host, port, &scheme);
    Ok(ParsedHttpUrl {
        scheme,
        host,
        port,
        path_and_query,
        host_header,
    })
}

fn resolve_redirect_url(base: &ParsedHttpUrl, location: &str) -> Result<ParsedHttpUrl> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err(CowError::Message("empty Location redirect header".into()));
    }
    if loc.contains(|c: char| c.is_control() || c.is_whitespace()) {
        return Err(CowError::Message("invalid redirect location".into()));
    }
    if loc
        .split_once("://")
        .is_some_and(|(scheme, _)| !scheme.contains(['/', '?']))
    {
        let target = parse_http_url(loc)?;
        if base.scheme == "https" && target.scheme != "https" {
            return Err(CowError::Message(
                "refusing HTTPS downgrade for ruleSet".into(),
            ));
        }
        return Ok(target);
    }
    if let Some(after_slashes) = loc.strip_prefix("//") {
        return parse_http_url(&format!("{}://{after_slashes}", base.scheme));
    }
    let no_frag = loc.split('#').next().unwrap_or("");
    let path_and_query = if no_frag.starts_with('/') {
        no_frag.to_string()
    } else {
        let base_path = base.path_and_query.split('?').next().unwrap_or("/");
        let dir = match base_path.rfind('/') {
            Some(pos) => &base_path[..=pos],
            None => "/",
        };
        format!("{dir}{no_frag}")
    };
    Ok(ParsedHttpUrl {
        scheme: base.scheme.clone(),
        host: base.host.clone(),
        port: base.port,
        path_and_query,
        host_header: base.host_header.clone(),
    })
}

fn remaining_timeout(deadline: Instant) -> Result<Duration> {
    let now = Instant::now();
    if now >= deadline {
        return Err(CowError::Message("fetch timeout".into()));
    }
    Ok(deadline.saturating_duration_since(now))
}

struct HttpResponseHead {
    status: u16,
    location: Option<String>,
    content_length: Option<usize>,
    chunked: bool,
    leftover: Vec<u8>,
}

async fn read_http_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    deadline: Instant,
) -> Result<HttpResponseHead> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(CowError::Message(format!(
                "http response header exceeds {MAX_HTTP_HEADER_BYTES} bytes"
            )));
        }
        let rem = remaining_timeout(deadline)?;
        let n = tokio::time::timeout(rem, stream.read(&mut tmp))
            .await
            .map_err(|_| CowError::Message("read http header timeout".into()))?
            .map_err(|e| CowError::Message(format!("read http header error: {e}")))?;
        if n == 0 {
            return Err(CowError::Message(
                "unexpected EOF while reading http response headers".into(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|e| CowError::Message(format!("invalid UTF-8 in http headers: {e}")))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| CowError::Message("missing http status line".into()))?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(CowError::Message(format!(
            "unsupported http response version in status line: {status_line:?}"
        )));
    }
    let status: u16 = code_str.parse().map_err(|_| {
        CowError::Message(format!("invalid http status code in line: {status_line:?}"))
    })?;

    let mut location = None;
    let mut content_length = None;
    let mut chunked = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let key = name.trim();
        let val = val.trim();
        if key.eq_ignore_ascii_case("location") {
            location = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("content-length") {
            let parsed_len = val.parse::<usize>().map_err(|_| {
                CowError::Message(format!("invalid Content-Length header: {val:?}"))
            })?;
            if content_length.replace(parsed_len).is_some() {
                return Err(CowError::Message("duplicate Content-Length".into()));
            }
        } else if key.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !val.eq_ignore_ascii_case("chunked") {
                return Err(CowError::Message("unsupported Transfer-Encoding".into()));
            }
            chunked = true;
        } else if key.eq_ignore_ascii_case("content-range") {
            return Err(CowError::Message("partial ruleSet response".into()));
        }
    }
    if chunked && content_length.is_some() {
        return Err(CowError::Message("ambiguous response length".into()));
    }

    Ok(HttpResponseHead {
        status,
        location,
        content_length,
        chunked,
        leftover: buf[header_end + 4..].to_vec(),
    })
}

async fn read_exact_len_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut buf: Vec<u8>,
    expected_len: usize,
    deadline: Instant,
) -> Result<Vec<u8>> {
    if expected_len > MAX_RULESET_DOWNLOAD_BYTES {
        return Err(CowError::Message(format!(
            "ruleSet exceeds max allowed size ({MAX_RULESET_DOWNLOAD_BYTES} bytes)"
        )));
    }
    if buf.len() >= expected_len {
        buf.truncate(expected_len);
        return Ok(buf);
    }
    buf.reserve(expected_len - buf.len());
    let mut tmp = [0u8; 8192];
    while buf.len() < expected_len {
        let rem = remaining_timeout(deadline)?;
        let need = (expected_len - buf.len()).min(tmp.len());
        let n = tokio::time::timeout(rem, stream.read(&mut tmp[..need]))
            .await
            .map_err(|_| CowError::Message("read response body timeout".into()))?
            .map_err(|e| CowError::Message(format!("read response body: {e}")))?;
        if n == 0 {
            return Err(CowError::Message(format!(
                "unexpected EOF reading response body (got {}/{expected_len} bytes)",
                buf.len()
            )));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(buf)
}

async fn read_eof_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut out: Vec<u8>,
    deadline: Instant,
) -> Result<Vec<u8>> {
    if out.len() > MAX_RULESET_DOWNLOAD_BYTES {
        return Err(CowError::Message(format!(
            "ruleSet exceeds max allowed size ({MAX_RULESET_DOWNLOAD_BYTES} bytes)"
        )));
    }
    let mut tmp = [0u8; 8192];
    loop {
        let rem = remaining_timeout(deadline)?;
        let n = tokio::time::timeout(rem, stream.read(&mut tmp))
            .await
            .map_err(|_| CowError::Message("read response body timeout".into()))?
            .map_err(|e| CowError::Message(format!("read response body: {e}")))?;
        if n == 0 {
            break;
        }
        if out.len() + n > MAX_RULESET_DOWNLOAD_BYTES {
            return Err(CowError::Message(format!(
                "ruleSet exceeds max allowed size ({MAX_RULESET_DOWNLOAD_BYTES} bytes)"
            )));
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(out)
}

async fn read_chunked_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut raw_buf: Vec<u8>,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    let mut trailers = None;
    let mut tmp = [0u8; 8192];

    loop {
        // Read chunk size line up to \r\n.
        let line_end = loop {
            if let Some(rel) = raw_buf[cursor..].windows(2).position(|w| w == b"\r\n") {
                break cursor + rel;
            }
            if raw_buf.len() - cursor > 1024 {
                return Err(CowError::Message("chunk size line too long".into()));
            }
            let rem = remaining_timeout(deadline)?;
            let n = tokio::time::timeout(rem, stream.read(&mut tmp))
                .await
                .map_err(|_| CowError::Message("read chunk header timeout".into()))?
                .map_err(|e| CowError::Message(format!("read response body: {e}")))?;
            if n == 0 {
                return Err(CowError::Message(
                    "unexpected EOF in chunked response header".into(),
                ));
            }
            raw_buf.extend_from_slice(&tmp[..n]);
        };

        if line_end - cursor > 1024 {
            return Err(CowError::Message("chunk line too long".into()));
        }
        if let Some(start) = trailers {
            if line_end - start > MAX_HTTP_HEADER_BYTES {
                return Err(CowError::Message("chunk trailers too large".into()));
            }
            if line_end == cursor {
                break;
            }
            if !raw_buf[cursor..line_end].contains(&b':') {
                return Err(CowError::Message("invalid chunk trailer".into()));
            }
            cursor = line_end + 2;
            continue;
        }
        let size_line = std::str::from_utf8(&raw_buf[cursor..line_end])
            .map_err(|e| CowError::Message(format!("invalid UTF-8 in chunk header: {e}")))?;
        let hex_str = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_str, 16).map_err(|_| {
            CowError::Message(format!("invalid chunk size {hex_str:?} in response"))
        })?;
        cursor = line_end + 2;

        if chunk_len == 0 {
            trailers = Some(cursor);
            continue;
        }
        if chunk_len > MAX_RULESET_DOWNLOAD_BYTES - out.len() {
            return Err(CowError::Message(format!(
                "ruleSet exceeds max allowed size ({MAX_RULESET_DOWNLOAD_BYTES} bytes)"
            )));
        }

        // Ensure chunk_len + trailing \r\n are in raw_buf.
        let need_total = chunk_len + 2;
        while raw_buf.len() - cursor < need_total {
            let rem = remaining_timeout(deadline)?;
            let n = tokio::time::timeout(rem, stream.read(&mut tmp))
                .await
                .map_err(|_| CowError::Message("read chunk payload timeout".into()))?
                .map_err(|e| CowError::Message(format!("read response body: {e}")))?;
            if n == 0 {
                return Err(CowError::Message(
                    "unexpected EOF inside chunked response body".into(),
                ));
            }
            raw_buf.extend_from_slice(&tmp[..n]);
        }

        out.extend_from_slice(&raw_buf[cursor..cursor + chunk_len]);
        if &raw_buf[cursor + chunk_len..cursor + chunk_len + 2] != b"\r\n" {
            return Err(CowError::Message("malformed chunked terminator".into()));
        }
        cursor += need_total;

        // Compact consumed prefix periodically so raw_buf stays bounded.
        if cursor >= 16 * 1024 {
            raw_buf.drain(..cursor);
            cursor = 0;
        }
    }

    Ok(out)
}

async fn fetch_http_once(
    state: &AppState,
    raw_url: &str,
    via_proxy: bool,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut current = parse_http_url(raw_url)?;

    for _hop in 0..=MAX_REDIRECTS {
        let route_url = current.to_route_url();
        let dial_rem = remaining_timeout(deadline)?;

        let tcp_stream: Box<dyn AsyncStream> = if via_proxy {
            let (stream, _) = state
                .parents
                .connect(
                    &route_url,
                    state.config.tproxy_mark,
                    &state.timeouts,
                    &state.faults,
                )
                .await?;
            stream
        } else {
            let s = connect_tcp_with_mark(&route_url.host_port, dial_rem, state.config.tproxy_mark)
                .await
                .map_err(|e| {
                    CowError::Message(format!("tcp connect {}: {e}", route_url.host_port))
                })?;
            Box::new(s)
        };

        let mut stream: Box<dyn AsyncStream> = if current.scheme == "https" {
            let tls_rem = remaining_timeout(deadline)?;
            let sni = ServerName::try_from(current.host.clone()).map_err(|e| {
                CowError::Message(format!("invalid TLS SNI {:?}: {e}", current.host))
            })?;
            let tls = tokio::time::timeout(tls_rem, state.dns.tls.connect(sni, tcp_stream))
                .await
                .map_err(|_| CowError::Message(format!("TLS handshake {} timeout", current.host)))?
                .map_err(|e| CowError::Message(format!("TLS handshake {}: {e}", current.host)))?;
            Box::new(tls)
        } else {
            tcp_stream
        };

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: xRouter/{}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            current.path_and_query, current.host_header, crate::VERSION
        );
        let write_rem = remaining_timeout(deadline)?;
        tokio::time::timeout(write_rem, stream.write_all(req.as_bytes()))
            .await
            .map_err(|_| CowError::Message("write http request timeout".into()))?
            .map_err(|e| CowError::Message(format!("write http request error: {e}")))?;
        let _ = stream.flush().await;

        let head = read_http_head(&mut stream, deadline).await?;
        if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
            let Some(loc) = head.location else {
                return Err(CowError::Message(format!(
                    "HTTP {} redirect missing Location header",
                    head.status
                )));
            };
            current = resolve_redirect_url(&current, &loc)?;
            continue;
        }

        if head.status != 200 {
            return Err(CowError::Message(format!("HTTP {}", head.status)));
        }

        if head.chunked {
            return read_chunked_body(&mut stream, head.leftover, deadline).await;
        }
        if let Some(len) = head.content_length {
            return read_exact_len_body(&mut stream, head.leftover, len, deadline).await;
        }
        return read_eof_body(&mut stream, head.leftover, deadline).await;
    }

    Err(CowError::Message(format!(
        "exceeded max HTTP redirects ({MAX_REDIRECTS})"
    )))
}

async fn fetch_with_retry<F, Fut>(max_attempts: usize, mut f: F) -> Result<Vec<u8>>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<u8>>>,
{
    let attempts = max_attempts.max(1);
    let mut last_err = None;
    for attempt in 1..=attempts {
        match f().await {
            Ok(data) => return Ok(data),
            Err(e) => {
                let msg = e.to_string();
                let non_retryable = msg.contains("exceeds max allowed size")
                    || (msg.starts_with("HTTP 4") && !msg.starts_with("HTTP 429"));
                last_err = Some(e);
                if attempt == attempts || non_retryable {
                    return Err(last_err.unwrap());
                }
                tokio::time::sleep(Duration::from_millis(500 * attempt as u64)).await;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| CowError::Message("fetch failed".into())))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::config::{Config, ParentKind, ParentProxyConfig};

    #[test]
    fn test_parse_http_url_and_redirects() {
        let u = parse_http_url(
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-games@cn.srs?raw=1#frag",
        )
        .unwrap();
        assert_eq!(u.scheme, "https");
        assert_eq!(u.host, "raw.githubusercontent.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.host_header, "raw.githubusercontent.com");
        assert_eq!(
            u.path_and_query,
            "/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-games@cn.srs?raw=1"
        );

        let r1 = resolve_redirect_url(&u, "/other/file.srs").unwrap();
        assert_eq!(r1.host, "raw.githubusercontent.com");
        assert_eq!(r1.path_and_query, "/other/file.srs");

        let r2 = resolve_redirect_url(&u, "//cdn.example.com:8443/rules.json").unwrap();
        assert_eq!(r2.scheme, "https");
        assert_eq!(r2.host, "cdn.example.com");
        assert_eq!(r2.port, 8443);
        assert_eq!(r2.host_header, "cdn.example.com:8443");
        assert_eq!(r2.path_and_query, "/rules.json");

        let v6 = parse_http_url("http://[::1]:8080/a.srs").unwrap();
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 8080);
        assert_eq!(v6.host_header, "[::1]:8080");
        assert_eq!(v6.to_route_url().host_port, "[::1]:8080");
    }

    #[tokio::test]
    async fn test_fetch_http_direct_redirect_chunked_and_404() {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = ln.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    match path {
                        "/redir" => {
                            let resp = "HTTP/1.1 302 Found\r\nLocation: /chunked\r\nContent-Length: 0\r\n\r\n";
                            let _ = s.write_all(resp.as_bytes()).await;
                        }
                        "/chunked" => {
                            let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
                            let _ = s.write_all(resp.as_bytes()).await;
                        }
                        "/notfound" => {
                            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
                            let _ = s.write_all(resp.as_bytes()).await;
                        }
                        _ => {
                            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
                            let _ = s.write_all(resp.as_bytes()).await;
                        }
                    }
                });
            }
        });

        let state = AppState::build(Config {
            stat_file: String::new(),
            ..Config::default()
        })
        .unwrap();

        let body1 = fetch_http_once(
            &state,
            &format!("http://{addr}/plain"),
            false,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(body1, b"abc");

        let body2 = fetch_http_once(
            &state,
            &format!("http://{addr}/redir"),
            false,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(body2, b"hello world");

        let err_404 = fetch_http_once(
            &state,
            &format!("http://{addr}/notfound"),
            false,
            Duration::from_secs(2),
        )
        .await
        .unwrap_err()
        .to_string();
        assert_eq!(err_404, "HTTP 404");

        srv.abort();
    }

    #[tokio::test]
    async fn test_fetch_via_socks5_parent_uses_remote_domain_resolution() {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = ln.local_addr().unwrap();
        let captured_atyp = Arc::new(std::sync::atomic::AtomicU8::new(0));
        let captured_host = Arc::new(parking_lot::Mutex::new(String::new()));
        let atyp_c = Arc::clone(&captured_atyp);
        let host_c = Arc::clone(&captured_host);

        let srv = tokio::spawn(async move {
            let Ok((mut s, _)) = ln.accept().await else {
                return;
            };
            // Greeting
            let mut g = [0u8; 2];
            s.read_exact(&mut g).await.unwrap();
            let mut methods = vec![0u8; g[1] as usize];
            s.read_exact(&mut methods).await.unwrap();
            s.write_all(&[0x05, 0x00]).await.unwrap();

            // CONNECT request
            let mut hdr = [0u8; 4];
            s.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0x05);
            assert_eq!(hdr[1], 0x01); // CONNECT
            atyp_c.store(hdr[3], std::sync::atomic::Ordering::SeqCst);
            if hdr[3] == 0x03 {
                let mut lenb = [0u8; 1];
                s.read_exact(&mut lenb).await.unwrap();
                let mut dom = vec![0u8; lenb[0] as usize];
                s.read_exact(&mut dom).await.unwrap();
                *host_c.lock() = String::from_utf8_lossy(&dom).into_owned();
                let mut portb = [0u8; 2];
                s.read_exact(&mut portb).await.unwrap();
            }
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                .await
                .unwrap();

            let mut req_buf = [0u8; 1024];
            let _ = s.read(&mut req_buf).await.unwrap();
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nPASS";
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let cfg = Config {
            stat_file: String::new(),
            parents: vec![ParentProxyConfig {
                name: String::new(),
                order: 0,
                kind: ParentKind::Socks5,
                server: proxy_addr.to_string(),
                user: String::new(),
                passwd: String::new(),
            }],
            ..Config::default()
        };
        let state = AppState::build(cfg).unwrap();

        let body = fetch_http_once(
            &state,
            "http://raw.githubusercontent.com/test.srs",
            true,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(body, b"PASS");
        // ATYP=0x03 confirms domain name was sent for proxy-side resolution (no local DNS leak)
        assert_eq!(
            captured_atyp.load(std::sync::atomic::Ordering::SeqCst),
            0x03
        );
        assert_eq!(&*captured_host.lock(), "raw.githubusercontent.com");

        srv.abort();
    }
}

#[cfg(test)]
mod response_tests {
    use super::*;

    #[tokio::test]
    async fn rejects_downgrade_ambiguous_and_incomplete_responses() {
        let base = parse_http_url("https://example.org/test").unwrap();
        assert!(resolve_redirect_url(&base, "HTTP://example.org/test").is_err());
        assert!(parse_http_url("https://example.org/a\r\nb").is_err());
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut head =
            &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"[..];
        assert!(read_http_head(&mut head, deadline).await.is_err());
        for data in [
            b"1\r\nx\r\n0\r\n".as_slice(),
            b"1\r\nx\r\nffffffffffffffff\r\n",
        ] {
            assert!(
                read_chunked_body(&mut tokio::io::empty(), data.to_vec(), deadline)
                    .await
                    .is_err()
            );
        }
    }
}
