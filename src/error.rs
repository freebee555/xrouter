use thiserror::Error;

#[derive(Debug, Error)]
pub enum CowError {
    #[error("{0}")]
    Message(String),

    #[error("config error: {0}")]
    Config(String),

    #[error("auth required")]
    AuthRequired,

    #[error("bad auth request: {0}")]
    BadAuthRequest(String),

    #[error("blocked by custom ruleset")]
    BlockedByRule,

    #[error("custom http error")]
    CustomHttpErr,

    #[error("invalid url: {0}")]
    InvalidUrl(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, CowError>;
