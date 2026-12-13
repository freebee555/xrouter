pub mod http;
pub mod http_proto;
pub(crate) mod limits;
pub mod mixed;
pub mod relay;
pub mod socks5;
pub mod socks5_udp;
pub mod tproxy;
#[cfg(target_os = "linux")]
pub mod tproxy_linux;
#[cfg(not(target_os = "linux"))]
pub mod tproxy_other;
pub mod tproxy_udp;

use crate::config::QuicPolicy;
use crate::route::decision::RouteMode;

fn quic_block_reason(policy: QuicPolicy, route: RouteMode) -> Option<&'static str> {
    match (policy, route) {
        (_, RouteMode::Block) => None,
        (QuicPolicy::BlockAll, _) => Some("quic-block-all"),
        (QuicPolicy::BlockProxy, RouteMode::ProxyOnly | RouteMode::ProxyWithDirectFallback) => {
            Some("quic-block-proxy")
        }
        _ => None,
    }
}
