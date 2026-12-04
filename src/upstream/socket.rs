use std::io;
#[cfg(any(target_os = "linux", test))]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::url::split_host_port;

/// A stream that prepends already-buffered prefix bytes before delegating I/O to `S`.
#[derive(Debug)]
pub struct PrefixStream<S> {
    pub inner: S,
    pub prefix: Vec<u8>,
    pub offset: usize,
}

impl<S> PrefixStream<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            offset: 0,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let rem = &self.prefix[self.offset..];
            let to_copy = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..to_copy]);
            self.offset += to_copy;
            if self.offset >= self.prefix.len() {
                self.prefix.clear();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub fn enable_tcp_keepalive(stream: &TcpStream) {
    let sock_ref = socket2::SockRef::from(stream);
    let ka = TcpKeepalive::new().with_time(Duration::from_secs(30));
    let _ = sock_ref.set_tcp_keepalive(&ka);
}

#[cfg(target_os = "linux")]
pub fn set_socket_mark_fd(fd: std::os::unix::io::RawFd, mark: i32) -> io::Result<()> {
    if mark <= 0 {
        return Ok(());
    }
    let val: libc::c_int = mark;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &val as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_socket_mark_fd(_fd: i64, _mark: i32) -> io::Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_mark_socket2(sock: &Socket, mark: i32) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    set_socket_mark_fd(sock.as_raw_fd(), mark)
}

#[cfg(not(target_os = "linux"))]
fn apply_mark_socket2(_sock: &Socket, _mark: i32) -> io::Result<()> {
    Ok(())
}

pub fn probe_outbound_udp_mark(mark: i32) -> io::Result<()> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    apply_mark_socket2(&sock, mark)?;
    let bind_sa: SocketAddr = "127.0.0.1:0".parse().unwrap();
    sock.bind(&bind_sa.into())?;
    Ok(())
}

pub async fn connect_tcp_with_mark(
    addr_str: &str,
    timeout: Duration,
    tproxy_mark: i32,
) -> io::Result<TcpStream> {
    let addrs = resolve_tcp_addrs(addr_str, timeout, tproxy_mark).await?;
    let mut last_err = None;
    for sa in addrs {
        let sock = if sa.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        #[cfg(target_os = "linux")]
        if tproxy_mark > 0 {
            use std::os::unix::io::AsRawFd;
            set_socket_mark_fd(sock.as_raw_fd(), tproxy_mark)?;
        }
        match tokio::time::timeout(timeout, sock.connect(sa)).await {
            Ok(Ok(stream)) => {
                enable_tcp_keepalive(&stream);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => last_err = Some(io::Error::new(io::ErrorKind::TimedOut, "dial timeout")),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no resolved address")))
}

pub async fn listen_outbound_udp(
    bind_addr: SocketAddr,
    tproxy_mark: i32,
) -> io::Result<UdpSocket> {
    let domain = if bind_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    apply_mark_socket2(&sock, tproxy_mark)?;
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_udp)
}

pub async fn resolve_outbound_udp_addr(
    host: &str,
    port: u16,
    tproxy_mark: i32,
) -> io::Result<SocketAddr> {
    let clean = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs = resolve_host_ips(clean, Duration::from_secs(5), tproxy_mark).await?;
    let ip = addrs
        .into_iter()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no such host: {host}")))?;
    Ok(SocketAddr::new(ip, port))
}

async fn resolve_tcp_addrs(
    addr_str: &str,
    timeout: Duration,
    tproxy_mark: i32,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(sa) = addr_str.parse::<SocketAddr>() {
        return Ok(vec![sa]);
    }
    let Some((host, port_str)) = split_host_port(addr_str) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid address {addr_str:?}"),
        ));
    };
    let port: u16 = port_str.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid port in {addr_str:?}"),
        )
    })?;
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let ips = resolve_host_ips(clean_host, timeout, tproxy_mark).await?;
    Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect())
}

async fn resolve_host_ips(
    host: &str,
    timeout: Duration,
    tproxy_mark: i32,
) -> io::Result<Vec<IpAddr>> {
    #[cfg(target_os = "linux")]
    if tproxy_mark > 0 {
        if let Ok(ips) = resolve_via_marked_dns(host, timeout, tproxy_mark).await {
            if !ips.is_empty() {
                return Ok(ips);
            }
        }
    }
    let _ = tproxy_mark;
    let lookup_res = tokio::time::timeout(timeout, tokio::net::lookup_host((host, 0u16)))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timeout"))??;
    let ips: Vec<IpAddr> = lookup_res.map(|sa| sa.ip()).collect();
    if ips.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no such host: {host}"),
        ));
    }
    Ok(ips)
}

#[cfg(target_os = "linux")]
async fn resolve_via_marked_dns(
    host: &str,
    timeout: Duration,
    tproxy_mark: i32,
) -> io::Result<Vec<IpAddr>> {
    let nameservers = read_resolv_conf_nameservers();
    if nameservers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no nameservers in /etc/resolv.conf",
        ));
    }
    for ns in nameservers {
        let bind_addr = if ns.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        };
        let Ok(udp) = listen_outbound_udp(bind_addr, tproxy_mark).await else {
            continue;
        };
        let ns_addr = SocketAddr::new(ns, 53);
        let mut results = Vec::new();
        for qtype in [1u16, 28u16] {
            let query = build_dns_query(host, qtype);
            if udp.send_to(&query, ns_addr).await.is_ok() {
                let mut buf = [0u8; 1500];
                if let Ok(Ok((n, _))) = tokio::time::timeout(timeout, udp.recv_from(&mut buf)).await
                {
                    parse_dns_ips(&buf[..n], &mut results);
                }
            }
        }
        if !results.is_empty() {
            return Ok(results);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("marked DNS failed for {host}"),
    ))
}

#[cfg(target_os = "linux")]
fn read_resolv_conf_nameservers() -> Vec<IpAddr> {
    let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            let ip_str = rest.split('#').next().unwrap_or("").trim();
            if let Ok(ip) = ip_str.parse::<IpAddr>() {
                out.push(ip);
            }
        }
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn build_dns_query(host: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    let txid: u16 = rand::random();
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard recursive query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    for label in host.trim_end_matches('.').split('.') {
        let lb = label.as_bytes();
        if lb.len() <= 63 && !lb.is_empty() {
            pkt.push(lb.len() as u8);
            pkt.extend_from_slice(lb);
        }
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    pkt
}

#[cfg(any(target_os = "linux", test))]
fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0;
    while pos < pkt.len() {
        let len = pkt[pos];
        if (len & 0xC0) == 0xC0 {
            if pos + 2 > pkt.len() {
                return None;
            }
            return Some(pos + 2);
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

#[cfg(any(target_os = "linux", test))]
fn parse_dns_ips(pkt: &[u8], out: &mut Vec<IpAddr>) {
    if pkt.len() < 12 {
        return;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]);
    let an = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut pos = 12usize;
    for _ in 0..qd {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return;
        };
        pos = next + 4;
        if pos > pkt.len() {
            return;
        }
    }
    for _ in 0..an {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return;
        };
        pos = next;
        if pos + 10 > pkt.len() {
            return;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return;
        }
        if rtype == 1 && rdlen == 4 {
            let oct: [u8; 4] = pkt[pos..pos + 4].try_into().unwrap();
            out.push(IpAddr::V4(Ipv4Addr::from(oct)));
        } else if rtype == 28 && rdlen == 16 {
            let oct: [u8; 16] = pkt[pos..pos + 16].try_into().unwrap();
            out.push(IpAddr::V6(Ipv6Addr::from(oct)));
        }
        pos += rdlen;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_query_and_parse_helper() {
        let q = build_dns_query("example.com", 1);
        assert!(q.len() > 12);
        // Synthesize minimal DNS response with 1 A record = 93.184.216.34
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0;
        resp[7] = 1; // ANCOUNT=1
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4]);
        resp.extend_from_slice(&[93, 184, 216, 34]);
        let mut ips = Vec::new();
        parse_dns_ips(&resp, &mut ips);
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    }
}
