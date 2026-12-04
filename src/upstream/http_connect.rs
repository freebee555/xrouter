use base64::Engine;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::error::{CowError, Result};
use crate::observability::faults::FaultStore;
use crate::route::timeout::{TimeoutEstimator, DEFAULT_DIAL_TIMEOUT, DEFAULT_READ_TIMEOUT};
use crate::upstream::socket::{connect_tcp_with_mark, enable_tcp_keepalive, PrefixStream};
use crate::url::{join_host_port, Url};

const MAX_HTTP_HEADER_BYTES: usize = 64 << 10;

#[derive(Debug, Clone)]
pub struct HttpParent {
    pub name: String,
    pub server: String,
    pub user: String,
    pub passwd: String,
}

impl HttpParent {
    pub fn label(&self) -> String {
        if self.name.is_empty() {
            self.server.clone()
        } else {
            format!("{} ({})", self.name, self.server)
        }
    }

    pub fn gen_config(&self) -> String {
        if self.user.is_empty() {
            format!("proxy = http://{}", self.server)
        } else {
            format!("proxy = http://{}:{}@{}", self.user, self.passwd, self.server)
        }
    }

    pub async fn connect(
        &self,
        url: &Url,
        tproxy_mark: i32,
        timeouts: &TimeoutEstimator,
        faults: &FaultStore,
    ) -> Result<PrefixStream<TcpStream>> {
        let target = format_http_connect_target(url)?;
        let dial_to = timeouts.dial_timeout().max(DEFAULT_DIAL_TIMEOUT);
        let read_to = timeouts.read_timeout().max(DEFAULT_READ_TIMEOUT);
        let label = self.label();

        let stream = match connect_tcp_with_mark(&self.server, dial_to, tproxy_mark).await {
            Ok(s) => s,
            Err(e) => {
                faults.record("upstream-http", &target, &label, &e.to_string());
                tracing::error!("can't connect to http parent {label} for {target}: {e}");
                return Err(CowError::Io(e));
            }
        };

        let res = tokio::time::timeout(read_to, http_parent_handshake(stream, self, &target)).await;
        match res {
            Ok(Ok(ps)) => {
                enable_tcp_keepalive(&ps.inner);
                Ok(ps)
            }
            Ok(Err(e)) => {
                faults.record("upstream-http", &target, &label, &e.to_string());
                tracing::error!("{e}");
                Err(e)
            }
            Err(_) => {
                let err = CowError::Message(format!("http parent {label} ({target}) CONNECT timeout"));
                faults.record("upstream-http", &target, &label, &err.to_string());
                Err(err)
            }
        }
    }
}

pub fn format_http_connect_target(url: &Url) -> Result<String> {
    if url.host.is_empty() || url.port.is_empty() {
        return Err(CowError::Message(
            "http parent: missing target host or port".into(),
        ));
    }
    if url.host.contains(['\r', '\n', '\0']) || url.port.contains(['\r', '\n', '\0']) {
        return Err(CowError::Message(
            "http parent: invalid control characters in target".into(),
        ));
    }
    let port_num: u16 = url
        .port
        .parse()
        .map_err(|_| CowError::Message(format!("http parent: invalid target port {:?}", url.port)))?;
    if port_num == 0 {
        return Err(CowError::Message(format!(
            "http parent: invalid target port {:?}",
            url.port
        )));
    }
    let host = url.host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err(CowError::Message("http parent: empty target host".into()));
    }
    Ok(join_host_port(host, &url.port))
}

async fn http_parent_handshake(
    mut stream: TcpStream,
    hp: &HttpParent,
    target: &str,
) -> Result<PrefixStream<TcpStream>> {
    let mut req = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n"
    );
    if !hp.user.is_empty() || !hp.passwd.is_empty() {
        let cred = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", hp.user, hp.passwd));
        req.push_str("Proxy-Authorization: Basic ");
        req.push_str(&cred);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;

    let label = hp.label();
    let mut br = BufReader::with_capacity(8192, stream);
    let mut status_line = String::new();
    let n = br.read_line(&mut status_line).await.map_err(|e| {
        CowError::Message(format!(
            "http parent {label} ({target}) read CONNECT status: {e}"
        ))
    })?;
    if n == 0 {
        return Err(CowError::Message(format!(
            "http parent {label} ({target}) read CONNECT status: EOF"
        )));
    }
    let mut total_bytes = status_line.len();
    if total_bytes > MAX_HTTP_HEADER_BYTES {
        return Err(CowError::Message(format!(
            "http parent {label} ({target}) status line too large"
        )));
    }

    let trimmed_status = status_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed_status.splitn(3, ' ');
    let proto = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") || code_str.is_empty() {
        return Err(CowError::Message(format!(
            "http parent {label} ({target}) malformed response {trimmed_status:?}"
        )));
    }
    let code: u16 = code_str.parse().map_err(|_| {
        CowError::Message(format!(
            "http parent {label} ({target}) CONNECT rejected: {trimmed_status}"
        ))
    })?;
    if !(200..300).contains(&code) {
        return Err(CowError::Message(format!(
            "http parent {label} ({target}) CONNECT rejected: {trimmed_status}"
        )));
    }

    loop {
        let mut line = String::new();
        let rn = br.read_line(&mut line).await.map_err(|e| {
            CowError::Message(format!(
                "http parent {label} ({target}) read CONNECT headers: {e}"
            ))
        })?;
        if rn == 0 {
            return Err(CowError::Message(format!(
                "http parent {label} ({target}) read CONNECT headers: EOF"
            )));
        }
        total_bytes += line.len();
        if total_bytes > MAX_HTTP_HEADER_BYTES {
            return Err(CowError::Message(format!(
                "http parent {label} ({target}) CONNECT response headers exceed limit"
            )));
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
    }

    let prefix = br.buffer().to_vec();
    let inner = br.into_inner();
    Ok(PrefixStream::new(inner, prefix))
}
