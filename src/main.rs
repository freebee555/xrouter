use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tracing_subscriber::filter::LevelFilter;

use xrouter::cli::args::{parse_cli_args, print_usage, CliCommand, RunArgs};
use xrouter::cli::check::run_check_cli;
use xrouter::cli::doctor::run_doctor_cli;
use xrouter::cli::migrate::run_migrate_cli;
use xrouter::config::get_default_rc_file;
use xrouter::config::parser::parse_config_file;
use xrouter::config::reload::watch_rule_files;
use xrouter::config::{Config, ListenConfig};
use xrouter::dns::serve_dns_server;
use xrouter::inbound::http::serve_http_listener;
use xrouter::inbound::mixed::serve_mixed_listener;
use xrouter::inbound::socks5::serve_socks5_listener;
use xrouter::inbound::tproxy::serve_tproxy_listener;
use xrouter::ruleset::fetcher::build_ruleset_fetcher;
use xrouter::ruleset::ruleset_batch_timeout;
use xrouter::state::AppState;
use xrouter::url::expand_tilde;
use xrouter::web::serve_web_dashboard;

fn init_logging(args: &RunArgs, log_file: &str) {
    let level = if args.debug_log || args.verbose {
        LevelFilter::DEBUG
    } else if args.info_log || args.request_log || args.reply_log {
        LevelFilter::INFO
    } else if args.err_log {
        LevelFilter::ERROR
    } else {
        LevelFilter::WARN
    };

    if !log_file.is_empty() {
        if let Some(parent) = std::path::Path::new(log_file).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_file)
        {
            Ok(file) => {
                let _ = tracing_subscriber::fmt()
                    .with_max_level(level)
                    .with_ansi(false)
                    .with_writer(std::sync::Mutex::new(file))
                    .try_init();
                return;
            }
            Err(e) => {
                eprintln!("failed to open logFile {log_file}: {e}; falling back to stderr");
            }
        }
    }

    let _ = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_ansi(args.color)
        .with_writer(std::io::stdout)
        .try_init();
}

async fn refresh_remote(state: &AppState) {
    let timeout = ruleset_batch_timeout(state.rules.count());
    if tokio::time::timeout(timeout, state.refresh_remote_rules())
        .await
        .is_err()
    {
        tracing::error!("remote ruleSet batch timed out, keeping previous rules");
    }
}

async fn persist_background(state: Arc<AppState>, stats: bool) {
    if let Err(e) = tokio::task::spawn_blocking(move || {
        if stats {
            state.site_stat.store_on_tick(&state.config, false);
        } else if let Err(e) = state.faults.flush() {
            tracing::error!("failed to flush faults, will retry: {e}");
        }
    })
    .await
    {
        tracing::error!("persistence task failed: {e}");
    }
}

fn spawn_background_tasks(state: Arc<AppState>, shutdown: watch::Receiver<bool>) {
    // Watch direct/blocked and local ruleSet files for hot reload.
    {
        let st = Arc::clone(&state);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            watch_rule_files(st, sd).await;
        });
    }

    // Remote ruleSet initial fetch + periodic refresh.
    if state.rules.has_remote() {
        let st = Arc::clone(&state);
        let mut sd = shutdown.clone();
        let interval = state.config.rule_update_interval;
        tokio::spawn(async move {
            refresh_remote(&st).await;

            if interval.is_zero() {
                return;
            }
            let mut tick = tokio::time::interval(interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = sd.changed() => {
                        if *sd.borrow() {
                            break;
                        }
                    }
                    _ = tick.tick() => {
                        refresh_remote(&st).await;
                    }
                }
            }
        });
    }

    // Periodic timeout estimation loop.
    if state.config.estimate_timeout && !state.config.estimate_target.is_empty() {
        let st = Arc::clone(&state);
        let mut sd = shutdown.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = sd.changed() => {
                        if *sd.borrow() {
                            break;
                        }
                    }
                    _ = tick.tick() => {
                        st.timeouts
                            .probe_once(&st.config.estimate_target, st.config.tproxy_mark)
                            .await;
                    }
                }
            }
        });
    }

    // Periodic SiteStat persistence (every 5m).
    if !state.config.stat_file.is_empty() {
        let st = Arc::clone(&state);
        let mut sd = shutdown.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(300));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = sd.changed() => {
                        if *sd.borrow() {
                            break;
                        }
                    }
                    _ = tick.tick() => {
                        persist_background(Arc::clone(&st), true).await;
                    }
                }
            }
        });
    }

    // Periodic FaultStore flush (every 5s) + ConnPool idle reap (every 60s).
    {
        let st = Arc::clone(&state);
        let mut sd = shutdown;
        tokio::spawn(async move {
            let mut fault_tick = tokio::time::interval(Duration::from_secs(5));
            fault_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            fault_tick.tick().await;
            let mut reap_cnt = 0u32;
            loop {
                tokio::select! {
                    _ = sd.changed() => {
                        if *sd.borrow() {
                            break;
                        }
                    }
                    _ = fault_tick.tick() => {
                        persist_background(Arc::clone(&st), false).await;
                        st.dns.connections.reap_stale();
                        reap_cnt = reap_cnt.wrapping_add(1);
                        if reap_cnt.is_multiple_of(12) {
                            st.conn_pool.reap_stale();
                        }
                    }
                }
            }
        });
    }
}

async fn run_proxy_server(state: Arc<AppState>, cfg: Config) {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_background_tasks(Arc::clone(&state), shutdown_rx.clone());

    let mut listener_handles = Vec::new();
    for lp in &cfg.listens {
        let st = Arc::clone(&state);
        let sd = shutdown_rx.clone();
        match lp {
            ListenConfig::Http { addr, addr_in_pac } => {
                let a = addr.clone();
                let pac = addr_in_pac.clone();
                listener_handles.push(tokio::spawn(async move {
                    serve_http_listener(st, a, pac, sd).await;
                }));
            }
            ListenConfig::Socks5 { addr } => {
                let a = addr.clone();
                listener_handles.push(tokio::spawn(async move {
                    serve_socks5_listener(st, a, sd).await;
                }));
            }
            ListenConfig::Mixed { addr, addr_in_pac } => {
                let a = addr.clone();
                let pac = addr_in_pac.clone();
                listener_handles.push(tokio::spawn(async move {
                    serve_mixed_listener(st, a, pac, sd).await;
                }));
            }
            ListenConfig::Tproxy { addr } => {
                let a = addr.clone();
                listener_handles.push(tokio::spawn(async move {
                    serve_tproxy_listener(st, a, sd).await;
                }));
            }
        }
    }

    if !cfg.web_addr.is_empty() {
        let st = Arc::clone(&state);
        let web_addr = cfg.web_addr.clone();
        let sd = shutdown_rx.clone();
        listener_handles.push(tokio::spawn(async move {
            serve_web_dashboard(st, web_addr, sd).await;
        }));
    }

    if cfg.dns.enabled {
        let st = Arc::clone(&state);
        let sd = shutdown_rx.clone();
        listener_handles.push(tokio::spawn(async move {
            serve_dns_server(st, sd).await;
        }));
    }

    wait_for_signals(&state, &cfg, &shutdown_tx).await;

    let _ = shutdown_tx.send(true);
    state.site_stat.store_on_tick(&cfg, true);
    if let Err(e) = state.faults.flush() {
        tracing::error!("failed to flush faults at shutdown: {e}");
    }

    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        for h in listener_handles {
            let _ = h.await;
        }
    })
    .await;
}

#[cfg(unix)]
async fn wait_for_signals(state: &Arc<AppState>, cfg: &Config, shutdown_tx: &watch::Sender<bool>) {
    use std::os::unix::process::CommandExt;
    use tokio::signal::unix::{signal, SignalKind};

    let mut sig_int = signal(SignalKind::interrupt()).ok();
    let mut sig_term = signal(SignalKind::terminate()).ok();
    let mut sig_hup = signal(SignalKind::hangup()).ok();
    let mut sig_usr1 = signal(SignalKind::user_defined1()).ok();

    async fn recv_opt(s: &mut Option<tokio::signal::unix::Signal>) {
        match s {
            Some(sig) => {
                sig.recv().await;
            }
            None => std::future::pending::<()>().await,
        }
    }

    loop {
        tokio::select! {
            _ = recv_opt(&mut sig_int) => {
                tracing::info!("received SIGINT, exiting");
                break;
            }
            _ = recv_opt(&mut sig_term) => {
                tracing::info!("received SIGTERM, exiting");
                break;
            }
            _ = recv_opt(&mut sig_hup) => {
                tracing::info!("received SIGHUP, reloading rules");
                state.reload_rules();
            }
            _ = recv_opt(&mut sig_usr1) => {
                tracing::info!("received SIGUSR1, saving state and relaunching");
                let _ = shutdown_tx.send(true);
                state.site_stat.store_on_tick(cfg, true);
                if let Err(e) = state.faults.flush() { tracing::error!("failed to flush faults at shutdown: {e}"); }
                if let Ok(exe) = std::env::current_exe() {
                    let args: Vec<String> = std::env::args().skip(1).collect();
                    let err = std::process::Command::new(exe).args(args).exec();
                    tracing::error!("SIGUSR1 relaunch failed: {err}");
                }
                break;
            }
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_signals(
    _state: &Arc<AppState>,
    _cfg: &Config,
    _shutdown_tx: &watch::Sender<bool>,
) {
    let _ = tokio::signal::ctrl_c().await;
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match parse_cli_args(&raw_args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("argument error: {e}");
            print_usage();
            return ExitCode::from(2);
        }
    };

    match cmd {
        CliCommand::Help => {
            print_usage();
            ExitCode::SUCCESS
        }
        CliCommand::Check(c) => {
            let code = run_check_cli(&c);
            ExitCode::from(code as u8)
        }
        CliCommand::Doctor(d) => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("failed to create tokio runtime");
            let code = rt.block_on(run_doctor_cli(&d));
            ExitCode::from(code as u8)
        }
        CliCommand::Migrate(m) => {
            let code = run_migrate_cli(&m);
            ExitCode::from(code as u8)
        }
        CliCommand::Run(args) => {
            if args.print_ver {
                println!("xRouter version {}", xrouter::VERSION);
                return ExitCode::SUCCESS;
            }

            let rc_path = match &args.rc_file {
                Some(p) if !p.trim().is_empty() => expand_tilde(p),
                _ => get_default_rc_file(),
            };

            let parsed = match parse_config_file(&rc_path, Some(&args)) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("failed to load config {rc_path}: {e}");
                    return ExitCode::from(1);
                }
            };
            let cfg = parsed.config;
            init_logging(&args, &cfg.log_file);

            for w in &parsed.warnings {
                tracing::warn!("{w}");
            }
            if parsed.need_upgrade {
                tracing::info!("legacy config syntax detected; consider updating {rc_path}");
            }

            let workers = cfg.core.clamp(1, 256) as usize;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(workers)
                .enable_all()
                .build()
                .expect("failed to build tokio multi-thread runtime");

            rt.block_on(async move {
                let state = match AppState::build(cfg.clone()) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("failed to initialize application state: {e}");
                        std::process::exit(1);
                    }
                };
                state
                    .rules
                    .set_fetcher(build_ruleset_fetcher(Arc::clone(&state)));

                run_proxy_server(state, cfg).await;
            });

            ExitCode::SUCCESS
        }
    }
}
