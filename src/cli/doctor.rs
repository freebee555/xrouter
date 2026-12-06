use std::net::IpAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::cli::args::DoctorArgs;
use crate::cli::check::{format_parent_check_label, is_addr_in_use_err, run_config_check};
use crate::config::parser::parse_config_file;
use crate::config::{Config, ListenConfig};
use crate::observability::faults::FaultStore;
use crate::route::timeout::TimeoutEstimator;
use crate::upstream::ParentManager;
use crate::url::{expand_tilde, join_host_port, parse_port_number, parse_request_uri, split_host_port, Url};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: String, // PASS, WARN, FAIL, SKIP
    pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub version: String,
    pub os: String,
    pub arch: String,
    #[serde(rename = "rcFile")]
    pub rc_file: String,
    pub target: String,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub fn add(&mut self, c: DoctorCheck) {
        if c.status == "FAIL" {
            self.ok = false;
        }
        self.checks.push(c);
    }
}

#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub rc_file: String,
    pub timeout: Duration,
    pub target: String,
}

pub fn parse_proc_status_cap_eff(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            return u64::from_str_radix(rest.trim(), 16).ok();
        }
    }
    None
}

pub fn parse_policy_routing_output(
    ip_rule_out: &str,
    ip_route_out: &str,
    fw_out: &str,
) -> (String, bool, bool) {
    let mut table_name = String::new();
    for line in ip_rule_out.lines() {
        let lower = line.trim().to_ascii_lowercase();
        if lower.is_empty() || !lower.contains("fwmark") {
            continue;
        }
        let fields: Vec<&str> = lower.split_whitespace().collect();
        for w in fields.windows(2) {
            if w[0] == "lookup" || w[0] == "table" {
                table_name = w[1].to_string();
                break;
            }
        }
        if !table_name.is_empty() {
            break;
        }
    }

    let mut has_local_route = false;
    for line in ip_route_out.lines() {
        let lower = line.trim().to_ascii_lowercase();
        if lower.starts_with("local ") && lower.contains("dev lo") {
            has_local_route = true;
            break;
        }
    }

    let has_fw_rule = fw_out.to_ascii_lowercase().contains("tproxy");
    (table_name, has_local_route, has_fw_rule)
}

#[cfg(unix)]
fn get_nofile_limit() -> Option<(u64, u64)> {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) };
    if rc == 0 {
        Some((rlim.rlim_cur, rlim.rlim_max))
    } else {
        None
    }
}

#[cfg(not(unix))]
fn get_nofile_limit() -> Option<(u64, u64)> {
    None
}

fn has_tproxy_listener_configured(cfg: &Config) -> bool {
    cfg.listens
        .iter()
        .any(|lp| matches!(lp, ListenConfig::Tproxy { .. }))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn has_port_below_1024(cfg: &Config) -> bool {
    for lp in &cfg.listens {
        if let Some((_, port_str)) = split_host_port(lp.addr()) {
            if let Ok(p) = parse_port_number(&port_str) {
                if p < 1024 {
                    return true;
                }
            }
        }
    }
    false
}

fn resolve_doctor_target(explicit_target: &str, cfg: &Config) -> (Url, String) {
    let raw = if !explicit_target.trim().is_empty() {
        explicit_target.trim()
    } else if !cfg.estimate_target.trim().is_empty() {
        cfg.estimate_target.trim()
    } else {
        "example.com:443"
    };
    let mut url = match parse_request_uri(raw) {
        Ok(u) if !u.host.is_empty() => u,
        _ => Url {
            host: "example.com".to_string(),
            domain: "example.com".to_string(),
            port: "443".to_string(),
            host_port: "example.com:443".to_string(),
            ..Url::default()
        },
    };
    if url.port.is_empty() {
        url.port = "80".to_string();
        url.host_port = join_host_port(&url.host, &url.port);
    }
    let hp = url.host_port.clone();
    (url, hp)
}

#[cfg(target_os = "linux")]
fn doctor_check_permissions(cfg: &Config) -> Vec<DoctorCheck> {
    const LINUX_CAP_NET_BIND_SERVICE_BIT: u32 = 10;
    const LINUX_CAP_NET_ADMIN_BIT: u32 = 12;

    let mut checks = Vec::new();
    let need_net_admin = has_tproxy_listener_configured(cfg) || cfg.tproxy_mark > 0;
    let need_low_port = has_port_below_1024(cfg);

    match std::fs::read_to_string("/proc/self/status") {
        Err(e) => {
            checks.push(DoctorCheck {
                name: "permissions".to_string(),
                status: "WARN".to_string(),
                detail: format!("unable to read /proc/self/status: {e}"),
                hint: String::new(),
            });
        }
        Ok(raw_status) => match parse_proc_status_cap_eff(&raw_status) {
            None => {
                checks.push(DoctorCheck {
                    name: "permissions".to_string(),
                    status: "WARN".to_string(),
                    detail: "CapEff not found in /proc/self/status".to_string(),
                    hint: String::new(),
                });
            }
            Some(cap_eff) => {
                let has_net_admin = (cap_eff & (1u64 << LINUX_CAP_NET_ADMIN_BIT)) != 0;
                let has_net_bind = (cap_eff & (1u64 << LINUX_CAP_NET_BIND_SERVICE_BIT)) != 0;
                let euid = unsafe { libc::geteuid() };

                if need_net_admin {
                    if has_net_admin {
                        checks.push(DoctorCheck {
                            name: "permissions".to_string(),
                            status: "PASS".to_string(),
                            detail: format!("CAP_NET_ADMIN present (CapEff=0x{cap_eff:x})"),
                            hint: String::new(),
                        });
                    } else {
                        checks.push(DoctorCheck {
                            name: "permissions".to_string(),
                            status: "FAIL".to_string(),
                            detail: format!("CAP_NET_ADMIN missing (CapEff=0x{cap_eff:x}), required for TPROXY/SO_MARK"),
                            hint: "run as root or grant `sudo setcap cap_net_admin,cap_net_bind_service+eip /usr/local/bin/xrouter` (or systemd AmbientCapabilities=CAP_NET_ADMIN)".to_string(),
                        });
                    }
                } else {
                    checks.push(DoctorCheck {
                        name: "permissions".to_string(),
                        status: "PASS".to_string(),
                        detail: format!("non-TPROXY mode (uid={euid}, CapEff=0x{cap_eff:x})"),
                        hint: String::new(),
                    });
                }

                if need_low_port && !has_net_bind && euid != 0 {
                    checks.push(DoctorCheck {
                        name: "privileged-port".to_string(),
                        status: "WARN".to_string(),
                        detail: "listener port < 1024 configured without CAP_NET_BIND_SERVICE"
                            .to_string(),
                        hint: String::new(),
                    });
                }
            }
        },
    }

    if let Some((cur, max)) = get_nofile_limit() {
        let (st, hint) = if cur < 4096 {
            (
                "WARN",
                "raise LimitNOFILE=65536 in systemd or ulimit -n for long-running proxy stability",
            )
        } else {
            ("PASS", "")
        };
        checks.push(DoctorCheck {
            name: "fd-limit".to_string(),
            status: st.to_string(),
            detail: format!("RLIMIT_NOFILE soft={cur} hard={max}"),
            hint: hint.to_string(),
        });
    }
    checks
}

#[cfg(not(target_os = "linux"))]
fn doctor_check_permissions(cfg: &Config) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    if has_tproxy_listener_configured(cfg) || cfg.tproxy_mark > 0 {
        checks.push(DoctorCheck {
            name: "permissions".to_string(),
            status: "WARN".to_string(),
            detail: format!(
                "TPROXY/SO_MARK features are Linux-only (current OS: {})",
                std::env::consts::OS
            ),
            hint: String::new(),
        });
    } else {
        checks.push(DoctorCheck {
            name: "permissions".to_string(),
            status: "PASS".to_string(),
            detail: format!(
                "non-Linux host ({}/{})",
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
            hint: String::new(),
        });
    }
    if let Some((cur, max)) = get_nofile_limit() {
        let (st, hint) = if cur < 4096 {
            (
                "WARN",
                "consider raising ulimit -n (>= 4096) for high concurrency",
            )
        } else {
            ("PASS", "")
        };
        checks.push(DoctorCheck {
            name: "fd-limit".to_string(),
            status: st.to_string(),
            detail: format!("RLIMIT_NOFILE soft={cur} hard={max}"),
            hint: hint.to_string(),
        });
    }
    checks
}

#[cfg(target_os = "linux")]
fn doctor_probe_tproxy_listener(addr: &str) -> DoctorCheck {
    use crate::inbound::tproxy_linux::probe_tproxy_bind;

    let lbl = format!("tproxy://{addr}");
    let (tcp_res, udp_res) = probe_tproxy_bind(addr);
    if tcp_res.is_ok() && udp_res.is_ok() {
        return DoctorCheck {
            name: format!("listen:{lbl}"),
            status: "PASS".to_string(),
            detail: format!("TCP IP_TRANSPARENT and UDP IP_RECVORIGDSTADDR verified on {addr}"),
            hint: String::new(),
        };
    }
    let tcp_msg = tcp_res.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
    let udp_msg = udp_res.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
    if is_addr_in_use_err(&tcp_msg) || is_addr_in_use_err(&udp_msg) {
        let (ptcp, pudp) = probe_tproxy_bind("127.0.0.1:0");
        if ptcp.is_ok() && pudp.is_ok() {
            return DoctorCheck {
                name: format!("listen:{lbl}"),
                status: "WARN".to_string(),
                detail: format!("port {addr} already in use; ephemeral socket probe confirms IP_TRANSPARENT+IP_RECVORIGDSTADDR supported"),
                hint: String::new(),
            };
        }
        return DoctorCheck {
            name: format!("listen:{lbl}"),
            status: "FAIL".to_string(),
            detail: format!(
                "port {addr} in use and ephemeral TPROXY socket failed: tcp={:?} udp={:?}",
                ptcp.err(),
                pudp.err()
            ),
            hint: "verify CAP_NET_ADMIN / kernel xt_TPROXY support".to_string(),
        };
    }

    DoctorCheck {
        name: format!("listen:{lbl}"),
        status: "FAIL".to_string(),
        detail: format!("TPROXY socket bind failed on {addr}: tcp={tcp_msg} udp={udp_msg}"),
        hint: "verify CAP_NET_ADMIN permissions and kernel IP_TRANSPARENT support".to_string(),
    }
}

#[cfg(not(target_os = "linux"))]
fn doctor_probe_tproxy_listener(addr: &str) -> DoctorCheck {
    DoctorCheck {
        name: format!("listen:tproxy://{addr}"),
        status: "WARN".to_string(),
        detail: format!(
            "tproxy://{addr} is skipped/unsupported on {} (Linux only)",
            std::env::consts::OS
        ),
        hint: String::new(),
    }
}

#[cfg(target_os = "linux")]
fn doctor_check_so_mark(cfg: &Config) -> DoctorCheck {
    if cfg.tproxy_mark <= 0 {
        if has_tproxy_listener_configured(cfg) {
            return DoctorCheck {
                name: "so-mark".to_string(),
                status: "WARN".to_string(),
                detail: "tproxyMark is 0 (disabled)".to_string(),
                hint: "if intercepting local host OUTPUT chain traffic, configure tproxyMark = 255"
                    .to_string(),
            };
        }
        return DoctorCheck {
            name: "so-mark".to_string(),
            status: "SKIP".to_string(),
            detail: "tproxyMark disabled (0)".to_string(),
            hint: String::new(),
        };
    }
    match crate::upstream::socket::probe_outbound_udp_mark(cfg.tproxy_mark) {
        Ok(()) => DoctorCheck {
            name: "so-mark".to_string(),
            status: "PASS".to_string(),
            detail: format!("SO_MARK={} verified on outbound socket", cfg.tproxy_mark),
            hint: String::new(),
        },
        Err(e) => DoctorCheck {
            name: "so-mark".to_string(),
            status: "FAIL".to_string(),
            detail: format!("SO_MARK={} probe failed: {e}", cfg.tproxy_mark),
            hint: "CAP_NET_ADMIN is required for SO_MARK".to_string(),
        },
    }
}

#[cfg(not(target_os = "linux"))]
fn doctor_check_so_mark(cfg: &Config) -> DoctorCheck {
    if cfg.tproxy_mark <= 0 {
        DoctorCheck {
            name: "so-mark".to_string(),
            status: "SKIP".to_string(),
            detail: "tproxyMark disabled (0)".to_string(),
            hint: String::new(),
        }
    } else {
        DoctorCheck {
            name: "so-mark".to_string(),
            status: "WARN".to_string(),
            detail: format!(
                "tproxyMark={} configured, but SO_MARK only applies on Linux",
                cfg.tproxy_mark
            ),
            hint: String::new(),
        }
    }
}

#[cfg(target_os = "linux")]
fn run_doctor_command(name: &str, args: &[&str]) -> String {
    match std::process::Command::new(name).args(args).output() {
        Ok(out) => {
            let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
            if !out.stderr.is_empty() {
                combined.push_str(&String::from_utf8_lossy(&out.stderr));
            }
            combined
        }
        Err(_) => String::new(),
    }
}

#[cfg(target_os = "linux")]
fn doctor_check_policy_routing(cfg: &Config) -> DoctorCheck {
    if !has_tproxy_listener_configured(cfg) {
        return DoctorCheck {
            name: "policy-routing".to_string(),
            status: "SKIP".to_string(),
            detail: "no tproxy:// listener configured".to_string(),
            hint: String::new(),
        };
    }
    let ip_rule_out = run_doctor_command("ip", &["rule", "show"]);
    if ip_rule_out.trim().is_empty() {
        return DoctorCheck {
            name: "policy-routing".to_string(),
            status: "WARN".to_string(),
            detail: "unable to inspect policy routing (`ip rule show` unavailable or empty)".to_string(),
            hint: "ensure `ip rule add fwmark 1 table 100` and `ip route add local 0.0.0.0/0 dev lo table 100` are active".to_string(),
        };
    }
    let (table_name, _, _) = parse_policy_routing_output(&ip_rule_out, "", "");
    if table_name.is_empty() {
        return DoctorCheck {
            name: "policy-routing".to_string(),
            status: "WARN".to_string(),
            detail: "no fwmark policy rule found in `ip rule show`".to_string(),
            hint: "configure `ip rule add fwmark 1 table 100` and `ip route add local 0.0.0.0/0 dev lo table 100`".to_string(),
        };
    }
    let ip_route_out = run_doctor_command("ip", &["route", "show", "table", &table_name]);
    let mut fw_out = run_doctor_command("nft", &["list", "ruleset"]);
    if !fw_out.to_ascii_lowercase().contains("tproxy") {
        let ipt = run_doctor_command("iptables-save", &["-t", "mangle"]);
        if !ipt.is_empty() {
            fw_out.push('\n');
            fw_out.push_str(&ipt);
        }
    }
    let (_, has_local, has_fw) = parse_policy_routing_output(&ip_rule_out, &ip_route_out, &fw_out);
    if !has_local {
        return DoctorCheck {
            name: "policy-routing".to_string(),
            status: "WARN".to_string(),
            detail: format!("fwmark rule uses table {table_name}, but missing `local ... dev lo` route"),
            hint: format!("run `ip route add local 0.0.0.0/0 dev lo table {table_name}`"),
        };
    }
    if !has_fw {
        return DoctorCheck {
            name: "policy-routing".to_string(),
            status: "WARN".to_string(),
            detail: format!("policy route table {table_name} -> dev lo OK, but no active nftables/iptables TPROXY rule detected"),
            hint: "verify your nftables/iptables mangle rules redirect traffic to the tproxy:// port".to_string(),
        };
    }
    DoctorCheck {
        name: "policy-routing".to_string(),
        status: "PASS".to_string(),
        detail: format!("fwmark rule (table {table_name} -> local dev lo) and netfilter TPROXY rule present"),
        hint: String::new(),
    }
}

#[cfg(not(target_os = "linux"))]
fn doctor_check_policy_routing(_cfg: &Config) -> DoctorCheck {
    DoctorCheck {
        name: "policy-routing".to_string(),
        status: "SKIP".to_string(),
        detail: format!(
            "policy routing check only applies on Linux (current OS: {})",
            std::env::consts::OS
        ),
        hint: String::new(),
    }
}

fn doctor_check_listeners(cfg: &Config, report: &mut DoctorReport) {
    for lp in &cfg.listens {
        let lbl = lp.label();
        match lp {
            ListenConfig::Tproxy { addr } => {
                report.add(doctor_probe_tproxy_listener(addr));
            }
            _ => match std::net::TcpListener::bind(lp.addr()) {
                Ok(ln) => {
                    drop(ln);
                    report.add(DoctorCheck {
                        name: format!("listen:{lbl}"),
                        status: "PASS".to_string(),
                        detail: format!("TCP listener {lbl} bindable"),
                        hint: String::new(),
                    });
                }
                Err(e) => {
                    let msg = e.to_string();
                    if is_addr_in_use_err(&msg) {
                        report.add(DoctorCheck {
                            name: format!("listen:{lbl}"),
                            status: "WARN".to_string(),
                            detail: format!("port already in use on {lbl} (active xrouter or another service running?)"),
                            hint: String::new(),
                        });
                    } else {
                        report.add(DoctorCheck {
                            name: format!("listen:{lbl}"),
                            status: "FAIL".to_string(),
                            detail: format!("cannot bind {lbl}: {msg}"),
                            hint: String::new(),
                        });
                    }
                }
            },
        }
    }

    if !cfg.web_addr.is_empty() {
        match std::net::TcpListener::bind(&cfg.web_addr) {
            Ok(ln) => {
                drop(ln);
                report.add(DoctorCheck {
                    name: "listen:web".to_string(),
                    status: "PASS".to_string(),
                    detail: format!("web dashboard {} bindable", cfg.web_addr),
                    hint: String::new(),
                });
            }
            Err(e) => {
                let msg = e.to_string();
                if is_addr_in_use_err(&msg) {
                    report.add(DoctorCheck {
                        name: "listen:web".to_string(),
                        status: "WARN".to_string(),
                        detail: format!("webAddr {} already in use", cfg.web_addr),
                        hint: String::new(),
                    });
                } else {
                    report.add(DoctorCheck {
                        name: "listen:web".to_string(),
                        status: "FAIL".to_string(),
                        detail: format!("cannot bind webAddr {}: {msg}", cfg.web_addr),
                        hint: String::new(),
                    });
                }
            }
        }
    }

    if cfg.dns.enabled {
        match cfg.dns.listen_addr() {
            Ok(sa) => {
                if cfg.dns.enable_udp {
                    match std::net::UdpSocket::bind(sa) {
                        Ok(_) => report.add(DoctorCheck {
                            name: "listen:dns-udp".to_string(),
                            status: "PASS".to_string(),
                            detail: format!("DNS UDP listener {sa} bindable"),
                            hint: String::new(),
                        }),
                        Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                            report.add(DoctorCheck {
                                name: "listen:dns-udp".to_string(),
                                status: "WARN".to_string(),
                                detail: format!("DNS UDP {sa} already in use"),
                                hint: String::new(),
                            });
                        }
                        Err(err) => report.add(DoctorCheck {
                            name: "listen:dns-udp".to_string(),
                            status: "FAIL".to_string(),
                            detail: format!("cannot bind DNS UDP {sa}: {err}"),
                            hint: String::new(),
                        }),
                    }
                }
                if cfg.dns.enable_tcp {
                    match std::net::TcpListener::bind(sa) {
                        Ok(_) => report.add(DoctorCheck {
                            name: "listen:dns-tcp".to_string(),
                            status: "PASS".to_string(),
                            detail: format!("DNS TCP listener {sa} bindable"),
                            hint: String::new(),
                        }),
                        Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                            report.add(DoctorCheck {
                                name: "listen:dns-tcp".to_string(),
                                status: "WARN".to_string(),
                                detail: format!("DNS TCP {sa} already in use"),
                                hint: String::new(),
                            });
                        }
                        Err(err) => report.add(DoctorCheck {
                            name: "listen:dns-tcp".to_string(),
                            status: "FAIL".to_string(),
                            detail: format!("cannot bind DNS TCP {sa}: {err}"),
                            hint: String::new(),
                        }),
                    }
                }
            }
            Err(e) => report.add(DoctorCheck {
                name: "listen:dns".to_string(),
                status: "FAIL".to_string(),
                detail: format!("invalid DNS listen {}: {e}", cfg.dns.listen_label()),
                hint: String::new(),
            }),
        }
    }
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

async fn doctor_check_dns(timeout: Duration, cfg: &Config, host: &str) -> DoctorCheck {
    let start = Instant::now();
    let res = tokio::time::timeout(timeout, tokio::net::lookup_host((host, 80))).await;
    let rtt_ms = start.elapsed().as_millis();

    let addrs: Vec<_> = match res {
        Err(_) => {
            return DoctorCheck {
                name: "dns".to_string(),
                status: "FAIL".to_string(),
                detail: format!(
                    "failed to resolve {host} (mark={}): timeout",
                    cfg.tproxy_mark
                ),
                hint: "check system DNS resolvers or TPROXY OUTPUT mark bypass".to_string(),
            };
        }
        Ok(Err(e)) => {
            return DoctorCheck {
                name: "dns".to_string(),
                status: "FAIL".to_string(),
                detail: format!("failed to resolve {host} (mark={}): {e}", cfg.tproxy_mark),
                hint: "check system DNS resolvers or TPROXY OUTPUT mark bypass".to_string(),
            };
        }
        Ok(Ok(iter)) => iter.map(|sa| unmap_ip(sa.ip())).collect(),
    };

    if addrs.is_empty() {
        return DoctorCheck {
            name: "dns".to_string(),
            status: "FAIL".to_string(),
            detail: format!("DNS lookup for {host} returned no addresses"),
            hint: String::new(),
        };
    }

    let mut list = Vec::new();
    let mut all_suspicious = true;
    for ip in addrs {
        if !ip.is_loopback() && !ip.is_unspecified() {
            all_suspicious = false;
        }
        let s = ip.to_string();
        if !list.contains(&s) {
            list.push(s);
        }
    }
    if all_suspicious {
        return DoctorCheck {
            name: "dns".to_string(),
            status: "WARN".to_string(),
            detail: format!(
                "{host} resolved only to local/unspecified IP(s): {} ({rtt_ms}ms)",
                list.join(", ")
            ),
            hint: "verify upstream DNS is not poisoned or hijacked to 0.0.0.0 / 127.0.0.1"
                .to_string(),
        };
    }

    DoctorCheck {
        name: "dns".to_string(),
        status: "PASS".to_string(),
        detail: format!(
            "{host} -> {} ({rtt_ms}ms, mark={})",
            list.join(", "),
            cfg.tproxy_mark
        ),
        hint: String::new(),
    }
}

async fn doctor_check_upstreams(
    timeout: Duration,
    cfg: &Config,
    parents: &ParentManager,
    target: &Url,
) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    let timeouts = TimeoutEstimator::new(timeout, timeout);
    let faults = FaultStore::default();

    for (name, pwf) in parents.all_parents_labeled() {
        let lbl = format_parent_check_label(&name, &pwf.proxy);
        let start = Instant::now();
        let res = tokio::time::timeout(
            timeout,
            pwf.proxy.connect(target, cfg.tproxy_mark, &timeouts, &faults),
        )
        .await;
        let rtt_ms = start.elapsed().as_millis();
        match res {
            Ok(Ok(_stream)) => checks.push(DoctorCheck {
                name: format!("upstream:{name}"),
                status: "PASS".to_string(),
                detail: format!("{lbl} -> {} OK ({rtt_ms}ms)", target.host_port),
                hint: String::new(),
            }),
            Ok(Err(e)) => checks.push(DoctorCheck {
                name: format!("upstream:{name}"),
                status: "FAIL".to_string(),
                detail: format!("{lbl} -> {} failed: {e}", target.host_port),
                hint: "verify upstream proxy process is running, credentials match, and target is reachable via upstream".to_string(),
            }),
            Err(_) => checks.push(DoctorCheck {
                name: format!("upstream:{name}"),
                status: "FAIL".to_string(),
                detail: format!("{lbl} -> {} failed: probe timeout", target.host_port),
                hint: "verify upstream proxy process is running, credentials match, and target is reachable via upstream".to_string(),
            }),
        }
    }

    if checks.is_empty() {
        checks.push(DoctorCheck {
            name: "upstream".to_string(),
            status: "SKIP".to_string(),
            detail: "no upstream proxy configured (direct-only mode)".to_string(),
            hint: String::new(),
        });
    }
    checks
}

pub async fn run_doctor(mut opts: DoctorOptions) -> DoctorReport {
    if opts.timeout.is_zero() {
        opts.timeout = Duration::from_secs(5);
    }
    let expanded_rc = expand_tilde(&opts.rc_file);
    opts.rc_file = expanded_rc.clone();

    let mut report = DoctorReport {
        ok: true,
        version: crate::VERSION.to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        rc_file: expanded_rc.clone(),
        target: opts.target.clone(),
        checks: Vec::new(),
    };

    let cfg_report = run_config_check(&expanded_rc);
    if !cfg_report.ok {
        report.add(DoctorCheck {
            name: "config".to_string(),
            status: "FAIL".to_string(),
            detail: cfg_report.errors.join("; "),
            hint: "run `xrouter check` for complete configuration details".to_string(),
        });
        return report;
    }

    let parsed = match parse_config_file(&expanded_rc, None) {
        Ok(p) => p,
        Err(e) => {
            report.add(DoctorCheck {
                name: "config".to_string(),
                status: "FAIL".to_string(),
                detail: e.to_string(),
                hint: "run `xrouter check` for complete configuration details".to_string(),
            });
            return report;
        }
    };
    let cfg = parsed.config;
    let parents = ParentManager::from_config(&cfg);

    let mut cfg_detail = format!(
        "loaded cleanly ({} listen, {} upstream, {} ruleSets)",
        cfg_report.listeners.len(),
        cfg_report.parents.len(),
        cfg_report.rule_sets
    );
    let cfg_status = if cfg_report.warnings.is_empty() {
        "PASS"
    } else {
        cfg_detail.push_str(&format!(
            "; {} warning(s): {}",
            cfg_report.warnings.len(),
            cfg_report.warnings.join("; ")
        ));
        "WARN"
    };
    report.add(DoctorCheck {
        name: "config".to_string(),
        status: cfg_status.to_string(),
        detail: cfg_detail,
        hint: String::new(),
    });

    let (probe_url, target_str) = resolve_doctor_target(&opts.target, &cfg);
    report.target = target_str;

    for c in doctor_check_permissions(&cfg) {
        report.add(c);
    }
    doctor_check_listeners(&cfg, &mut report);
    report.add(doctor_check_so_mark(&cfg));
    report.add(doctor_check_policy_routing(&cfg));
    report.add(doctor_check_dns(opts.timeout, &cfg, &probe_url.host).await);
    for c in doctor_check_upstreams(opts.timeout, &cfg, &parents, &probe_url).await {
        report.add(c);
    }

    report
}

pub fn print_doctor_report(r: &DoctorReport) {
    let status = if r.ok { "HEALTHY" } else { "ISSUES FOUND" };
    println!("xRouter doctor (v{}, {}/{}) - {status}", r.version, r.os, r.arch);
    println!("  rc:     {}", r.rc_file);
    if !r.target.is_empty() {
        println!("  target: {}", r.target);
    }
    println!();
    for c in &r.checks {
        println!("[{:<4}] {:<22} {}", c.status, c.name, c.detail);
        if !c.hint.is_empty() {
            println!("       hint: {}", c.hint);
        }
    }
}

pub async fn run_doctor_cli(args: &DoctorArgs) -> i32 {
    let rc_file = match &args.rc_file {
        Some(p) if !p.trim().is_empty() => expand_tilde(p),
        _ => crate::config::get_default_rc_file(),
    };
    let report = run_doctor(DoctorOptions {
        rc_file,
        timeout: args.timeout,
        target: args.target.clone(),
    })
    .await;
    if args.json {
        if let Ok(s) = serde_json::to_string_pretty(&report) {
            println!("{s}");
        }
    } else {
        print_doctor_report(&report);
    }
    if report.ok {
        0
    } else {
        1
    }
}
