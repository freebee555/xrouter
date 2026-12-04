use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;

use crate::error::{CowError, Result};
use crate::ruleset::{
    RemoteFetchFn, MAX_RULESET_DOWNLOAD_BYTES, RULESET_DIRECT_FAST_TIMEOUT,
    RULESET_DOWNLOAD_TIMEOUT, RULESET_FETCH_MAX_ATTEMPTS,
};
use crate::state::AppState;
use crate::url::parse_request_uri;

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
            fetch_direct(raw_url, RULESET_DOWNLOAD_TIMEOUT)
        })
        .await;
    }

    let parsed_url = parse_request_uri(raw_url).ok();
    let mut prefer_proxy = state.config.always_proxy;
    if !prefer_proxy {
        if let Some(ref u) = parsed_url {
            if state.site_stat.get_visit_cnt(u, true).as_blocked() {
                prefer_proxy = true;
            }
        }
    }

    if prefer_proxy {
        match fetch_via_parent(state, raw_url, RULESET_DOWNLOAD_TIMEOUT).await {
            Ok(data) => return Ok(data),
            Err(proxy_err) => {
                match fetch_direct(raw_url, RULESET_DIRECT_FAST_TIMEOUT).await {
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

    match fetch_direct(raw_url, RULESET_DIRECT_FAST_TIMEOUT).await {
        Ok(data) => Ok(data),
        Err(direct_err) => {
            if let Some(ref u) = parsed_url {
                state.site_stat.temp_blocked(u, true);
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

async fn fetch_direct(raw_url: &str, timeout: Duration) -> Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .no_proxy()
        .user_agent(format!("xRouter/{}", crate::VERSION))
        .build()
        .map_err(|e| CowError::Message(format!("build reqwest client: {e}")))?;
    fetch_with_client(&client, raw_url).await
}

async fn fetch_via_parent(state: &AppState, raw_url: &str, timeout: Duration) -> Result<Vec<u8>> {
    let statuses = state.parents.statuses();
    let default_parent = statuses
        .iter()
        .find(|p| p.preferred && !p.named)
        .or_else(|| statuses.iter().find(|p| !p.named));

    let Some(p) = default_parent else {
        return Err(CowError::Message("no parent proxy".into()));
    };

    let parent_cfg = state
        .config
        .parents
        .get(p.index as usize)
        .ok_or_else(|| CowError::Message("parent proxy missing".into()))?;
    let proxy_url = if parent_cfg.user.is_empty() {
        format!("{}://{}", p.kind, p.server)
    } else {
        format!(
            "{}://{}:{}@{}",
            p.kind, parent_cfg.user, parent_cfg.passwd, p.server
        )
    };

    fetch_with_retry(RULESET_FETCH_MAX_ATTEMPTS, || {
        let raw_url = raw_url.to_string();
        let proxy_url = proxy_url.clone();
        async move {
            let proxy = reqwest::Proxy::all(&proxy_url)
                .map_err(|e| CowError::Message(format!("proxy url: {e}")))?;
            let client = reqwest::Client::builder()
                .timeout(timeout)
                .proxy(proxy)
                .user_agent(format!("xRouter/{}", crate::VERSION))
                .build()
                .map_err(|e| CowError::Message(format!("build proxy client: {e}")))?;
            fetch_with_client(&client, &raw_url).await
        }
    })
    .await
}

async fn fetch_with_client(client: &reqwest::Client, raw_url: &str) -> Result<Vec<u8>> {
    let mut resp = client
        .get(raw_url)
        .send()
        .await
        .map_err(|e| CowError::Message(format!("http fetch error: {e}")))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(HttpStatusErr(status).into());
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| CowError::Message(format!("read response body: {e}")))?
    {
        if out.len() + chunk.len() > MAX_RULESET_DOWNLOAD_BYTES {
            return Err(CowError::Message(format!(
                "ruleSet exceeds max allowed size ({MAX_RULESET_DOWNLOAD_BYTES} bytes)"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[derive(Debug)]
struct HttpStatusErr(StatusCode);

impl std::fmt::Display for HttpStatusErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {}", self.0)
    }
}

impl From<HttpStatusErr> for CowError {
    fn from(value: HttpStatusErr) -> Self {
        CowError::Message(value.to_string())
    }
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
