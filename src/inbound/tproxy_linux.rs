#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::io::{AsRawFd, RawFd};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::unix::AsyncFd;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{watch, Semaphore};

use crate::inbound::socks5_udp::{unmap_sockaddr, MAX_SOCKS_UDP_PACKET_SIZE};
use crate::inbound::tproxy::{handle_tproxy_tcp_conn, is_tproxy_self_target};
use crate::inbound::tproxy_udp::{parse_orig_dst_sockaddr, TProxyReplyWriter, TProxyUdpManager};
use crate::observability::health::UdpDropReason;
use crate::state::AppState;

fn setsockopt_int(fd: RawFd, level: libc::c_int, name: libc::c_int, val: libc::c_int) -> io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            &val as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn configure_tproxy_socket(sock: &Socket, is_v6: bool, is_udp: bool) -> io::Result<()> {
    let fd = sock.as_raw_fd();
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    if is_v6 {
        setsockopt_int(fd, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1)?;
        if is_udp {
            setsockopt_int(fd, libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR, 1)?;
        }
        let _ = setsockopt_int(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1);
        if is_udp {
            let _ = setsockopt_int(fd, libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1);
        }
    } else {
        setsockopt_int(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
        if is_udp {
            setsockopt_int(fd, libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1)?;
        }
    }
    Ok(())
}

struct LinuxTProxyReplyPool {
    max_sockets: usize,
    idle_to: Duration,
    tproxy_mark: i32,
    sockets: parking_lot::Mutex<HashMap<SocketAddr, (Arc<UdpSocket>, Instant)>>,
}

impl LinuxTProxyReplyPool {
    fn new(tproxy_mark: i32) -> Arc<Self> {
        Arc::new(Self {
            max_sockets: 256,
            idle_to: Duration::from_secs(60),
            tproxy_mark,
            sockets: parking_lot::Mutex::new(HashMap::new()),
        })
    }

    fn get_or_bind(&self, orig_dst: SocketAddr) -> io::Result<Arc<UdpSocket>> {
        let orig_dst = unmap_sockaddr(orig_dst);
        let now = Instant::now();
        {
            let mut map = self.sockets.lock();
            map.retain(|_, (_, t)| now.saturating_duration_since(*t) < self.idle_to);
            if let Some((sock, ts)) = map.get_mut(&orig_dst) {
                *ts = now;
                return Ok(Arc::clone(sock));
            }
        }

        let is_v6 = orig_dst.is_ipv6();
        let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_nonblocking(true)?;
        let fd = sock.as_raw_fd();
        setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        if is_v6 {
            setsockopt_int(fd, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1)?;
        } else {
            setsockopt_int(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
        }
        if self.tproxy_mark > 0 {
            setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_MARK, self.tproxy_mark)?;
        }
        sock.bind(&orig_dst.into())?;
        let std_udp: std::net::UdpSocket = sock.into();
        let tokio_udp = Arc::new(UdpSocket::from_std(std_udp)?);

        let mut map = self.sockets.lock();
        if map.len() >= self.max_sockets {
            if let Some(oldest) = map.iter().min_by_key(|(_, (_, t))| *t).map(|(k, _)| *k) {
                map.remove(&oldest);
            }
        }
        map.insert(orig_dst, (Arc::clone(&tokio_udp), now));
        Ok(tokio_udp)
    }

    fn drop_socket(&self, orig_dst: SocketAddr) {
        self.sockets.lock().remove(&unmap_sockaddr(orig_dst));
    }
}

impl TProxyReplyWriter for LinuxTProxyReplyPool {
    fn send_reply<'a>(
        &'a self,
        orig_dst: SocketAddr,
        client_addr: SocketAddr,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let orig_dst = unmap_sockaddr(orig_dst);
            let client_addr = unmap_sockaddr(client_addr);
            let uc = self.get_or_bind(orig_dst)?;
            if let Err(e) = uc.send_to(payload, client_addr).await {
                self.drop_socket(orig_dst);
                return Err(e);
            }
            Ok(())
        })
    }

    fn close(&self) {
        self.sockets.lock().clear();
    }
}

fn recv_msg_orig_dst(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut name_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut cmsg_buf = [0u8; 256];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut name_storage as *mut _ as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_buf.len() as _;

    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    let src_addr = sockaddr_storage_to_socketaddr(&name_storage)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid recvmsg src addr"))?;

    let mut orig_dst: Option<SocketAddr> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let level = (*cmsg).cmsg_level;
            let ty = (*cmsg).cmsg_type;
            let data_ptr = libc::CMSG_DATA(cmsg);
            let header_len = libc::CMSG_LEN(0) as usize;
            let cmsg_len = (*cmsg).cmsg_len as usize;
            if cmsg_len >= header_len {
                let data_len = cmsg_len - header_len;
                let data = std::slice::from_raw_parts(data_ptr, data_len);
                if level == libc::SOL_IP && ty == libc::IP_ORIGDSTADDR {
                    orig_dst = parse_orig_dst_sockaddr(false, data);
                    if orig_dst.is_some() {
                        break;
                    }
                } else if level == libc::SOL_IPV6 && ty == libc::IPV6_ORIGDSTADDR {
                    orig_dst = parse_orig_dst_sockaddr(true, data);
                    if orig_dst.is_some() {
                        break;
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    let dst_addr = orig_dst.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "tproxy: missing IP_ORIGDSTADDR control message",
        )
    })?;
    Ok((n as usize, src_addr, dst_addr))
}

fn sockaddr_storage_to_socketaddr(ss: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match ss.ss_family as libc::c_int {
        libc::AF_INET => {
            let s4 = unsafe { &*(ss as *const _ as *const libc::sockaddr_in) };
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(s4.sin_addr.s_addr)));
            let port = u16::from_be(s4.sin_port);
            Some(SocketAddr::new(ip, port))
        }
        libc::AF_INET6 => {
            let s6 = unsafe { &*(ss as *const _ as *const libc::sockaddr_in6) };
            let ip = IpAddr::V6(std::net::Ipv6Addr::from(s6.sin6_addr.s6_addr));
            let port = u16::from_be(s6.sin6_port);
            Some(unmap_sockaddr(SocketAddr::new(ip, port)))
        }
        _ => None,
    }
}

pub fn probe_tproxy_bind(addr: &str) -> (io::Result<()>, io::Result<()>) {
    let bind_sa: SocketAddr = match addr.parse() {
        Ok(sa) => sa,
        Err(e) => {
            let e1 = io::Error::new(io::ErrorKind::InvalidInput, e);
            let e2 = io::Error::new(io::ErrorKind::InvalidInput, "invalid tproxy addr");
            return (Err(e1), Err(e2));
        }
    };
    let is_v6 = bind_sa.is_ipv6();
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let tcp_res = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .and_then(|s| {
            configure_tproxy_socket(&s, is_v6, false)?;
            s.bind(&bind_sa.into())?;
            s.listen(16)?;
            Ok(())
        });
    let udp_res = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .and_then(|s| {
            configure_tproxy_socket(&s, is_v6, true)?;
            s.bind(&bind_sa.into())?;
            Ok(())
        });
    (tcp_res, udp_res)
}

pub async fn serve_tproxy_linux(
    state: Arc<AppState>,
    addr: String,
    mut shutdown: watch::Receiver<bool>,
) {
    let bind_sa: SocketAddr = match addr.parse() {
        Ok(sa) => sa,
        Err(e) => {
            eprintln!("listen tproxy invalid addr {addr}: {e}");
            return;
        }
    };
    let is_v6 = bind_sa.is_ipv6();
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };

    let tcp_sock = match Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .and_then(|s| {
            s.set_nonblocking(true)?;
            configure_tproxy_socket(&s, is_v6, false)?;
            s.bind(&bind_sa.into())?;
            s.listen(1024)?;
            Ok(s)
        }) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("listen tproxy tcp failed: {e}");
            return;
        }
    };
    let std_tcp: std::net::TcpListener = tcp_sock.into();
    let ln = match TcpListener::from_std(std_tcp) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("listen tproxy tcp failed: {e}");
            return;
        }
    };

    let udp_sock = match Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .and_then(|s| {
            s.set_nonblocking(true)?;
            configure_tproxy_socket(&s, is_v6, true)?;
            s.bind(&bind_sa.into())?;
            Ok(s)
        }) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("listen tproxy udp failed: {e}");
            return;
        }
    };
    // SAFETY: `udp_sock` is an owned socket2::Socket whose raw fd stays valid and open
    // until the `AsyncFd` drops it.
    let async_udp = match unsafe { AsyncFd::register(udp_sock) } {
        Ok(a) => Arc::new(a),
        Err(e) => {
            eprintln!("listen tproxy udp AsyncFd failed: {e}");
            return;
        }
    };

    let reply_pool = LinuxTProxyReplyPool::new(state.config.tproxy_mark);
    let udp_mgr = TProxyUdpManager::new(Arc::clone(&state), addr.clone(), reply_pool);

    tracing::info!(
        "xRouter {} listen tproxy (tcp+udp) {} (mark={}, sniff={})",
        crate::VERSION,
        addr,
        state.config.tproxy_mark,
        state.config.tproxy_sniff
    );

    let mut udp_shutdown = shutdown.clone();
    let st_u = Arc::clone(&state);
    let mgr_u = Arc::clone(&udp_mgr);
    let udp_task = tokio::spawn(async move {
        const MAX_INFLIGHT_TPROXY_UDP_TASKS: usize = 256;
        let udp_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_TPROXY_UDP_TASKS));
        let mut buf = vec![0u8; MAX_SOCKS_UDP_PACKET_SIZE];
        loop {
            tokio::select! {
                _ = udp_shutdown.changed() => {
                    if *udp_shutdown.borrow() {
                        break;
                    }
                }
                guard_res = async_udp.readable() => {
                    let Ok(mut guard) = guard_res else {
                        break;
                    };
                    loop {
                        match guard.try_io(|inner| recv_msg_orig_dst(inner.as_raw_fd(), &mut buf)) {
                            Ok(Ok((n, src_addr, orig_dst))) => {
                                if n > 0 {
                                    match Arc::clone(&udp_sem).try_acquire_owned() {
                                        Ok(permit) => {
                                            let pkt = buf[..n].to_vec();
                                            let mgr = Arc::clone(&mgr_u);
                                            tokio::spawn(async move {
                                                let _permit = permit;
                                                mgr.handle_packet(src_addr, orig_dst, &pkt).await;
                                            });
                                        }
                                        Err(_) => {
                                            st_u.health.inc_udp_drop(UdpDropReason::TproxyBusy);
                                        }
                                    }
                                }
                            }
                            Ok(Err(_)) => {
                                st_u.health.inc_udp_drop(UdpDropReason::TproxyReceive);
                                break;
                            }
                            Err(_would_block) => break,
                        }
                    }
                }
            }
        }
    });

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = ln.accept() => {
                match res {
                    Ok((stream, remote)) => {
                        let Ok(orig_dst) = stream.local_addr() else {
                            continue;
                        };
                        if is_tproxy_self_target(orig_dst, &addr) {
                            continue;
                        }
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            st.health.inc_cli();
                            st.health.inc_task();
                            handle_tproxy_tcp_conn(st.clone(), stream, Some(remote), orig_dst).await;
                            st.health.dec_task();
                            st.health.dec_cli();
                        });
                    }
                    Err(e) => {
                        state.health.inc_tcp_accept_err();
                        tracing::error!("tproxy tcp accept error on {addr}: {e}");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }
    }

    let _ = udp_task.await;
    udp_mgr.close().await;
}
