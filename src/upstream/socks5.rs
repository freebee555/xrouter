use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::{CowError, Result};
use crate::observability::faults::FaultStore;
use crate::route::timeout::{TimeoutEstimator, DEFAULT_DIAL_TIMEOUT, DEFAULT_READ_TIMEOUT};
use crate::upstream::socket::{connect_tcp_with_mark, enable_tcp_keepalive, resolve_outbound_udp_addr};
use crate::url::{split_host_port, Url};

pub const SOCKS_EOF_RETRY_DELAY: Duration = Duration::from_millis(50);

const SOCKS_ERRORS: &[&str] = &[
    "",
    "General SOCKS server failure",
    "Connection not allowed by ruleset",
    "Network unreachable",
    "Host unreachable",
    "Connection refused",
    "TTL expired",
    "Command not supported",
    "Address type not supported",
    "to X'FF' unassigned",
];

#[derive(Debug, Clone)]
pub struct SocksParent {
    pub name: String,
    pub server: String,
    pub user: String,
    pub passwd: String,
}

impl SocksParent {
    pub fn label(&self) -> String {
        if self.name.is_empty() {
            self.server.clone()
        } else {
            format!("{} ({})", self.name, self.server)
        }
    }

    pub fn gen_config(&self) -> String {
        if self.user.is_empty() {
            format!("proxy = socks5://{}", self.server)
        } else {
            format!("proxy = socks5://{}:{}@{}", self.user, self.passwd, self.server)
        }
    }

    async fn dial_and_connect_with_timeouts(
        &self,
        url: &Url,
        tproxy_mark: i32,
        timeouts: &TimeoutEstimator,
        faults: &FaultStore,
    ) -> Result<TcpStream> {
        let dial_to = timeouts.dial_timeout().max(DEFAULT_DIAL_TIMEOUT);
        let read_to = timeouts.read_timeout().max(DEFAULT_READ_TIMEOUT);
        let target_label = &url.host_port;
        let label = self.label();

        const MAX_ATTEMPTS: usize = 2;
        let mut last_err: Option<CowError> = None;

        for attempt in 0..MAX_ATTEMPTS {
            let mut stream = match connect_tcp_with_mark(&self.server, dial_to, tproxy_mark).await {
                Ok(s) => s,
                Err(e) => {
                    faults.record("upstream-socks", target_label, &label, &e.to_string());
                    tracing::error!("can't connect to socks parent {label} for {target_label}: {e}");
                    return Err(CowError::Io(e));
                }
            };

            let log_err = attempt + 1 == MAX_ATTEMPTS;
            let hs = tokio::time::timeout(
                read_to,
                socks_parent_connect_handshake(&mut stream, self, url, log_err, faults),
            )
            .await;

            match hs {
                Ok(Ok(())) => {
                    enable_tcp_keepalive(&stream);
                    return Ok(stream);
                }
                Ok(Err((e, is_eof))) => {
                    last_err = Some(e);
                    if attempt + 1 < MAX_ATTEMPTS && is_eof {
                        tokio::time::sleep(SOCKS_EOF_RETRY_DELAY).await;
                        continue;
                    }
                    return Err(last_err.unwrap());
                }
                Err(_) => {
                    return Err(CowError::Message(format!(
                        "socks parent {label} ({target_label}) handshake timeout"
                    )));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| CowError::Message("socks handshake failed".into())))
    }

    pub async fn connect(
        &self,
        url: &Url,
        tproxy_mark: i32,
        timeouts: &TimeoutEstimator,
        faults: &FaultStore,
    ) -> Result<TcpStream> {
        self.dial_and_connect_with_timeouts(url, tproxy_mark, timeouts, faults)
            .await
    }

    pub async fn associate_udp(
        self: &Arc<Self>,
        tproxy_mark: i32,
        timeouts: &TimeoutEstimator,
        faults: &FaultStore,
    ) -> Result<SocksUdpAssoc> {
        let dial_to = timeouts.dial_timeout().max(DEFAULT_DIAL_TIMEOUT);
        let read_to = timeouts.read_timeout().max(DEFAULT_READ_TIMEOUT);
        let label = self.label();

        const MAX_ATTEMPTS: usize = 2;
        let mut last_err: Option<CowError> = None;

        for attempt in 0..MAX_ATTEMPTS {
            let mut stream = match connect_tcp_with_mark(&self.server, dial_to, tproxy_mark).await {
                Ok(s) => s,
                Err(e) => {
                    faults.record("upstream-socks", "udp-associate", &label, &e.to_string());
                    return Err(CowError::Io(e));
                }
            };
            let log_err = attempt + 1 == MAX_ATTEMPTS;
            let res = tokio::time::timeout(
                read_to,
                socks_parent_udp_associate_handshake(&mut stream, self, log_err, faults),
            )
            .await;

            match res {
                Ok(Ok((relay_host, relay_port))) => {
                    enable_tcp_keepalive(&stream);
                    let relay_addr = resolve_outbound_udp_addr(&relay_host, relay_port, tproxy_mark)
                        .await
                        .map_err(CowError::Io)?;
                    return Ok(SocksUdpAssoc {
                        ctrl_conn: stream,
                        relay_addr,
                        parent: Arc::clone(self),
                    });
                }
                Ok(Err((e, is_eof))) => {
                    last_err = Some(e);
                    if attempt + 1 < MAX_ATTEMPTS && is_eof {
                        tokio::time::sleep(SOCKS_EOF_RETRY_DELAY).await;
                        continue;
                    }
                    return Err(last_err.unwrap());
                }
                Err(_) => {
                    return Err(CowError::Message(format!(
                        "socks parent {label} udp associate handshake timeout"
                    )));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| CowError::Message("socks udp associate failed".into())))
    }
}

#[derive(Debug)]
pub struct SocksUdpAssoc {
    pub ctrl_conn: TcpStream,
    pub relay_addr: SocketAddr,
    pub parent: Arc<SocksParent>,
}

fn is_transient_eof(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
    )
}

async fn socks_parent_negotiate(
    stream: &mut TcpStream,
    sp: &SocksParent,
    target_label: &str,
    log_err: bool,
    faults: &FaultStore,
) -> std::result::Result<(), (CowError, bool)> {
    let label = sp.label();
    let method_msg: &[u8] = if sp.user.is_empty() {
        &[0x05, 0x01, 0x00]
    } else {
        &[0x05, 0x02, 0x00, 0x02]
    };
    if let Err(e) = stream.write_all(method_msg).await {
        faults.record("upstream-socks", target_label, &label, &e.to_string());
        return Err((CowError::Io(e), false));
    }

    let mut rep_buf = [0u8; 2];
    if let Err(e) = stream.read_exact(&mut rep_buf).await {
        let eof = is_transient_eof(&e);
        if log_err || !eof {
            faults.record(
                "upstream-socks",
                target_label,
                &label,
                &format!("read ver/method selection: {e}"),
            );
            tracing::error!("socks parent {label} ({target_label}) read ver/method selection error {e}");
        }
        return Err((
            CowError::Message(format!(
                "socks parent {label} ({target_label}) read ver/method selection: {e}"
            )),
            eof,
        ));
    }
    if rep_buf[0] != 5 {
        let msg = format!(
            "ver/method selection reply error ver {} method {}",
            rep_buf[0], rep_buf[1]
        );
        faults.record("upstream-socks", target_label, &label, &msg);
        return Err((CowError::Message("socks protocol error".into()), false));
    }
    match rep_buf[1] {
        0x00 => Ok(()),
        0x02 => {
            if sp.user.is_empty() {
                return Err((CowError::Message("socks protocol error".into()), false));
            }
            socks_parent_auth(stream, &sp.user, &sp.passwd)
                .await
                .map_err(|e| (e, false))
        }
        _ => {
            let msg = format!(
                "ver/method selection reply error ver {} method {}",
                rep_buf[0], rep_buf[1]
            );
            faults.record("upstream-socks", target_label, &label, &msg);
            Err((CowError::Message("socks protocol error".into()), false))
        }
    }
}

async fn socks_parent_auth(stream: &mut TcpStream, user: &str, passwd: &str) -> Result<()> {
    if user.is_empty() || user.len() > 255 || passwd.len() > 255 {
        return Err(CowError::Message(
            "socks5 auth: invalid credential length".into(),
        ));
    }
    let mut buf = Vec::with_capacity(3 + user.len() + passwd.len());
    buf.push(0x01);
    buf.push(user.len() as u8);
    buf.extend_from_slice(user.as_bytes());
    buf.push(passwd.len() as u8);
    buf.extend_from_slice(passwd.as_bytes());
    stream.write_all(&buf).await?;

    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != 0x01 || resp[1] != 0x00 {
        return Err(CowError::Message(
            "socks5 parent authentication failed".into(),
        ));
    }
    Ok(())
}

async fn read_socks_reply_addr(
    stream: &mut TcpStream,
    parent_label: &str,
    target_label: &str,
    faults: &FaultStore,
) -> Result<(String, u16)> {
    let mut hdr = [0u8; 4];
    if let Err(e) = stream.read_exact(&mut hdr).await {
        faults.record(
            "upstream-socks",
            target_label,
            parent_label,
            &format!("read socks reply failed: {e}"),
        );
        return Err(CowError::Message(format!("read socks reply failed: {e}")));
    }
    if hdr[0] != 5 {
        faults.record(
            "upstream-socks",
            target_label,
            parent_label,
            &format!("VER {} not supported", hdr[0]),
        );
        return Err(CowError::Message("socks protocol error".into()));
    }
    if hdr[1] != 0 {
        let idx = hdr[1] as usize;
        let msg = SOCKS_ERRORS
            .get(idx)
            .copied()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown error");
        faults.record(
            "upstream-socks",
            target_label,
            parent_label,
            &format!("error {} ({msg})", hdr[1]),
        );
        return Err(CowError::Message(format!(
            "socks command failed: {msg} (code {})",
            hdr[1]
        )));
    }

    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
            let ip = std::net::Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok((ip.to_string(), port))
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let dlen = len_buf[0] as usize;
            let mut rest = vec![0u8; dlen + 2];
            stream.read_exact(&mut rest).await?;
            let host = String::from_utf8_lossy(&rest[..dlen]).into_owned();
            let port = u16::from_be_bytes([rest[dlen], rest[dlen + 1]]);
            Ok((host, port))
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
            let oct: [u8; 16] = rest[..16].try_into().unwrap();
            let ip = std::net::Ipv6Addr::from(oct);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok((ip.to_string(), port))
        }
        _ => Err(CowError::Message("socks protocol error".into())),
    }
}

pub fn build_socks_connect_req(host: &str, port: u16) -> Result<Vec<u8>> {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                let mut req = Vec::with_capacity(10);
                req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
                req.extend_from_slice(&v4.octets());
                req.extend_from_slice(&port.to_be_bytes());
                return Ok(req);
            }
            IpAddr::V6(v6) => {
                let mut req = Vec::with_capacity(22);
                req.extend_from_slice(&[0x05, 0x01, 0x00, 0x04]);
                req.extend_from_slice(&v6.octets());
                req.extend_from_slice(&port.to_be_bytes());
                return Ok(req);
            }
        }
    }
    if host.is_empty() || host.len() > 255 {
        return Err(CowError::Message(format!(
            "socks5 target host length {} out of range",
            host.len()
        )));
    }
    let mut req = Vec::with_capacity(5 + host.len() + 2);
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host.len() as u8]);
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    Ok(req)
}

async fn socks_parent_connect_handshake(
    stream: &mut TcpStream,
    sp: &SocksParent,
    url: &Url,
    log_err: bool,
    faults: &FaultStore,
) -> std::result::Result<(), (CowError, bool)> {
    socks_parent_negotiate(stream, sp, &url.host_port, log_err, faults).await?;
    let port: u16 = url
        .port
        .parse()
        .map_err(|_| (CowError::Message(format!("invalid target port {:?}", url.port)), false))?;
    if port == 0 {
        return Err((
            CowError::Message(format!("invalid target port {:?}", url.port)),
            false,
        ));
    }
    let req = build_socks_connect_req(&url.host, port).map_err(|e| (e, false))?;
    stream
        .write_all(&req)
        .await
        .map_err(|e| (CowError::Io(e), false))?;
    read_socks_reply_addr(stream, &sp.label(), &url.host_port, faults)
        .await
        .map(|_| ())
        .map_err(|e| (e, false))
}

async fn socks_parent_udp_associate_handshake(
    stream: &mut TcpStream,
    sp: &SocksParent,
    log_err: bool,
    faults: &FaultStore,
) -> std::result::Result<(String, u16), (CowError, bool)> {
    socks_parent_negotiate(stream, sp, "udp-associate", log_err, faults).await?;
    stream
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| (CowError::Io(e), false))?;
    let (mut host, port) = read_socks_reply_addr(stream, &sp.label(), "udp-associate", faults)
        .await
        .map_err(|e| (e, false))?;
    if port == 0 {
        return Err((
            CowError::Message("socks5 udp associate returned port 0".into()),
            false,
        ));
    }
    if host.is_empty() || host == "0.0.0.0" || host == "::" {
        if let Some((ph, _)) = split_host_port(&sp.server) {
            if !ph.is_empty() {
                host = ph;
            }
        }
    }
    Ok((host, port))
}
