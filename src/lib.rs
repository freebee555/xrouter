pub mod auth;
pub mod cli;
pub mod config;
pub mod dns;
pub mod error;
pub mod inbound;
pub mod observability;
pub mod pac;
mod persistence;
pub mod route;
pub mod ruleset;
pub mod sniff;
pub mod state;
pub mod upstream;
pub mod url;
pub mod web;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
