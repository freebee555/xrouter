use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::sync::watch;

use crate::state::AppState;

fn file_mtime(path: &str) -> Option<SystemTime> {
    if path.is_empty() {
        return None;
    }
    std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

fn watched_rule_paths(state: &AppState) -> Vec<String> {
    let mut paths = Vec::new();
    if !state.config.direct_file.is_empty() {
        paths.push(state.config.direct_file.clone());
    }
    if !state.config.proxy_file.is_empty() {
        paths.push(state.config.proxy_file.clone());
    }
    if !state.config.block_file.is_empty() {
        paths.push(state.config.block_file.clone());
    }
    for rs in &state.config.rule_sets {
        if !rs.remote && !rs.source.is_empty() {
            paths.push(rs.source.clone());
        }
    }
    paths
}

/// Polls direct.sites/proxy.sites/block.sites and local ruleSet files every 5 seconds and hot-reloads on change.
pub async fn watch_rule_files(state: Arc<AppState>, mut shutdown: watch::Receiver<bool>) {
    let paths = watched_rule_paths(&state);
    if paths.is_empty() {
        return;
    }

    let mut mtimes: HashMap<String, Option<SystemTime>> = paths
        .iter()
        .map(|p| (p.clone(), file_mtime(p)))
        .collect();

    let mut tick = tokio::time::interval(Duration::from_secs(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick.tick().await;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = tick.tick() => {
                let mut changed = false;
                for p in &paths {
                    let cur = file_mtime(p);
                    if let Some(prev) = mtimes.get_mut(p) {
                        if *prev != cur {
                            *prev = cur;
                            changed = true;
                        }
                    }
                }
                if changed {
                    state.reload_rules();
                }
            }
        }
    }
}
