use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use crate::auth::AuthManager;
use crate::config::Config;
use crate::dns::DnsService;
use crate::error::Result;
use crate::observability::events::EventRing;
use crate::observability::faults::FaultStore;
use crate::observability::health::RuntimeHealth;
use crate::observability::traffic::TrafficStats;
use crate::pac::PacManager;
use crate::route::sitestat::SiteStat;
use crate::route::timeout::TimeoutEstimator;
use crate::ruleset::RuleManager;
use crate::upstream::conn_pool::ConnPool;
use crate::upstream::ParentManager;
use crate::url::split_host_port;

pub struct AppState {
    pub start_time: Instant,
    pub config: Config,
    pub auth: Arc<AuthManager>,
    pub site_stat: Arc<SiteStat>,
    pub parents: Arc<ParentManager>,
    pub rules: Arc<RuleManager>,
    pub conn_pool: Arc<ConnPool>,
    pub pac: Arc<PacManager>,
    pub timeouts: Arc<TimeoutEstimator>,
    pub traffic: Arc<TrafficStats>,
    pub events: Arc<EventRing>,
    pub health: Arc<RuntimeHealth>,
    pub faults: Arc<FaultStore>,
    pub dns: Arc<DnsService>,
    pub self_listen_hosts: HashSet<String>,
}

impl AppState {
    pub fn build(cfg: Config) -> Result<Arc<Self>> {
        cfg.limits.validate()?;
        let auth = AuthManager::from_config(&cfg)?;
        let parents = Arc::new(ParentManager::from_config(&cfg));
        let site_stat = Arc::new(SiteStat::new());
        site_stat.load_with_backup(&cfg);

        let pac = Arc::new(PacManager::new());
        pac.update_direct_list(&site_stat);

        let faults = Arc::new(FaultStore::default());
        if let Err(e) = faults.load(&cfg.fault_file) {
            tracing::warn!("failed to load faults summary ({}): {e}", cfg.fault_file);
        }

        let rules = Arc::new(RuleManager::new());
        rules.set_fault_store(Arc::clone(&faults));
        rules.load_initial(&cfg.rule_sets, &cfg.rule_cache_dir);

        let timeouts = Arc::new(TimeoutEstimator::from_config(&cfg));
        let dns = Arc::new(DnsService::with_limit(&cfg.dns, cfg.limits.max_dns_queries));
        let self_listen_hosts = compute_self_listen_hosts(&cfg);

        Ok(Arc::new(Self {
            start_time: Instant::now(),
            config: cfg,
            auth,
            site_stat,
            parents,
            rules,
            conn_pool: Arc::new(ConnPool::new()),
            pac,
            timeouts,
            traffic: Arc::new(TrafficStats::new()),
            events: Arc::new(EventRing::new(200)),
            health: Arc::new(RuntimeHealth::new()),
            faults,
            dns,
            self_listen_hosts,
        }))
    }

    pub async fn refresh_remote_rules(&self) -> (Vec<crate::ruleset::RuleSetStatus>, bool) {
        let (statuses, started, changed) = self.rules.try_update_with_changes(true).await;
        if changed {
            self.dns.clear_cache();
        }
        (statuses, started)
    }

    pub fn reload_rules(&self) {
        if let Err(e) = self.site_stat.reload_user_lists(
            &self.config.direct_file,
            &self.config.proxy_file,
            &self.config.block_file,
        ) {
            tracing::error!("aborting reload_user_lists, preserving existing manual rules: {e}");
        }
        if self.rules.reload_local() {
            self.conn_pool.close_all();
        }
        self.pac.update_direct_list(&self.site_stat);
        self.dns.clear_cache();
        self.conn_pool.close_all();
        tracing::info!("reloaded direct.sites/proxy.sites/block.sites rules");
    }

    pub fn reset_network_state(&self) {
        self.parents.reset_failures();
        self.dns.connections.clear();
        self.conn_pool.close_all();
        tracing::info!("network recovered, reset parent proxy failure counts and idle pool");
    }
}

pub fn compute_self_listen_hosts(cfg: &Config) -> HashSet<String> {
    let mut set = HashSet::new();
    set.insert(String::new());
    for l in &cfg.listens {
        let addr = l.addr();
        if addr.starts_with(':') || addr.starts_with("0.0.0.0") || addr.starts_with("[::]") {
            set.insert("127.0.0.1".to_string());
            set.insert("::1".to_string());
            set.insert("localhost".to_string());
            for ip in local_interface_ips() {
                set.insert(ip.to_string());
            }
            continue;
        }
        if let Some((host, _)) = split_host_port(addr) {
            set.insert(host.clone());
            if host == "127.0.0.1" {
                set.insert("localhost".to_string());
            } else if host == "localhost" {
                set.insert("127.0.0.1".to_string());
            }
        }
    }
    set
}

pub fn local_interface_ips() -> Vec<IpAddr> {
    let mut out = Vec::new();
    #[cfg(unix)]
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) == 0 {
            let mut cur = ifap;
            while !cur.is_null() {
                let addr_ptr = (*cur).ifa_addr;
                if !addr_ptr.is_null() {
                    let family = (*addr_ptr).sa_family as i32;
                    if family == libc::AF_INET {
                        let sa = &*(addr_ptr as *const libc::sockaddr_in);
                        let ip = std::net::Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
                        out.push(IpAddr::V4(ip));
                    } else if family == libc::AF_INET6 {
                        let sa = &*(addr_ptr as *const libc::sockaddr_in6);
                        let ip = std::net::Ipv6Addr::from(sa.sin6_addr.s6_addr);
                        out.push(IpAddr::V6(ip));
                    }
                }
                cur = (*cur).ifa_next;
            }
            libc::freeifaddrs(ifap);
        }
    }
    out
}
