#![cfg(not(target_os = "linux"))]

use std::sync::Arc;

use tokio::sync::watch;

use crate::state::AppState;

pub async fn serve_tproxy_other(
    _state: Arc<AppState>,
    addr: String,
    mut shutdown: watch::Receiver<bool>,
) {
    let msg = format!("listen tproxy://{addr} is only supported on Linux");
    eprintln!("{msg}");
    tracing::error!("{msg}");
    let _ = shutdown.changed().await;
}
