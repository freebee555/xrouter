use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;

use crate::route::sitestat::SiteStat;
use crate::url::{join_host_port, split_host_port, top_level_domains_sorted};

#[derive(Debug, Default)]
pub struct PacManager {
    direct_list: ArcSwap<String>,
}

impl PacManager {
    pub fn new() -> Self {
        Self {
            direct_list: ArcSwap::from_pointee(String::new()),
        }
    }

    pub fn update_direct_list(&self, site_stat: &SiteStat) {
        let mut domains = site_stat.get_direct_list();
        domains.sort();
        let mut b = String::new();
        for d in domains {
            b.push_str(",\n");
            b.push_str(&serde_json::to_string(&d).unwrap_or_else(|_| format!("{d:?}")));
        }
        self.direct_list.store(Arc::new(b));
    }

    pub fn get_direct_list(&self) -> Arc<String> {
        self.direct_list.load_full()
    }

    pub fn generate_pac_response(&self, listen_port: &str, addr_in_pac: &str, local_addr: Option<SocketAddr>) -> Vec<u8> {
        let proxy_addr = if !addr_in_pac.is_empty() {
            addr_in_pac.to_string()
        } else if let Some(la) = local_addr {
            join_host_port(&la.ip().to_string(), listen_port)
        } else {
            join_host_port("127.0.0.1", listen_port)
        };

        let header = "HTTP/1.1 200 OK\r\nServer: xrouter-proxy\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nConnection: close\r\n\r\n";
        let dl = self.get_direct_list();
        if dl.is_empty() {
            return format!(
                "{header}function FindProxyForURL(url, host) {{ return 'PROXY {proxy_addr}; DIRECT'; }};"
            )
            .into_bytes();
        }

        let mut top_level = String::new();
        let keys = top_level_domains_sorted();
        for (i, k) in keys.iter().enumerate() {
            top_level.push_str(&format!("\t\"{k}\": true"));
            if i + 1 < keys.len() {
                top_level.push_str(",\n");
            }
        }

        let body = format!(
            "var direct = 'DIRECT';\n\
var httpProxy = 'PROXY {proxy_addr}; DIRECT';\n\
\n\
var directList = [\n\
\"\"{dl}\n\
];\n\
\n\
var directAcc = {{}};\n\
for (var i = 0; i < directList.length; i += 1) {{\n\
\tdirectAcc[directList[i]] = true;\n\
}}\n\
\n\
var topLevel = {{\n\
{top_level}\n\
}};\n\
\n\
function hostIsIP(host) {{\n\
\tif (host.indexOf(':') !== -1) {{\n\
\t\tvar h = host.toLowerCase();\n\
\t\tif (h.charAt(0) === '[' && h.charAt(h.length - 1) === ']') {{\n\
\t\t\th = h.substring(1, h.length - 1);\n\
\t\t}}\n\
\t\tif (h === '::1' || h === '::' ||\n\
\t\t\th.indexOf('fe80:') === 0 ||\n\
\t\t\th.indexOf('fc') === 0 || h.indexOf('fd') === 0 ||\n\
\t\t\th.indexOf('::ffff:') === 0) {{\n\
\t\t\treturn [true, true];\n\
\t\t}}\n\
\t\treturn [true, false];\n\
\t}}\n\
\tvar part = host.split('.');\n\
\tif (part.length != 4) {{\n\
\t\treturn [false, false];\n\
\t}}\n\
\tvar n;\n\
\tfor (var i = 3; i >= 0; i--) {{\n\
\t\tif (part[i].length === 0 || part[i].length > 3) {{\n\
\t\t\treturn [false, false];\n\
\t\t}}\n\
\t\tn = Number(part[i]);\n\
\t\tif (isNaN(n) || n < 0 || n > 255) {{\n\
\t\t\treturn [false, false];\n\
\t\t}}\n\
\t}}\n\
\tif (part[0] == '127' || part[0] == '10' || (part[0] == '192' && part[1] == '168')) {{\n\
\t\treturn [true, true];\n\
\t}}\n\
\tif (part[0] == '172') {{\n\
\t\tn = Number(part[1]);\n\
\t\tif (16 <= n && n <= 31) {{\n\
\t\t\treturn [true, true];\n\
\t\t}}\n\
\t}}\n\
\treturn [true, false];\n\
}}\n\
\n\
function host2Domain(host) {{\n\
\tvar arr, isIP, isPrivate;\n\
\tarr = hostIsIP(host);\n\
\tisIP = arr[0];\n\
\tisPrivate = arr[1];\n\
\tif (isPrivate) {{\n\
\t\treturn \"\";\n\
\t}}\n\
\tif (isIP) {{\n\
\t\treturn host;\n\
\t}}\n\
\n\
\tvar lastDot = host.lastIndexOf('.');\n\
\tif (lastDot === -1) {{\n\
\t\treturn \"\";\n\
\t}}\n\
\tvar dot2ndLast = host.lastIndexOf(\".\", lastDot-1);\n\
\tif (dot2ndLast === -1)\n\
\t\treturn host;\n\
\n\
\tvar part = host.substring(dot2ndLast+1, lastDot);\n\
\tif (topLevel[part]) {{\n\
\t\tvar dot3rdLast = host.lastIndexOf(\".\", dot2ndLast-1);\n\
\t\tif (dot3rdLast === -1) {{\n\
\t\t\treturn host;\n\
\t\t}}\n\
\t\treturn host.substring(dot3rdLast+1);\n\
\t}}\n\
\treturn host.substring(dot2ndLast+1);\n\
}}\n\
\n\
function FindProxyForURL(url, host) {{\n\
\tif (url.substring(0,4) == \"ftp:\")\n\
\t\treturn direct;\n\
\tif (host.substring(0,7) == \"::ffff:\")\n\
\t\treturn direct;\n\
\tif (host.indexOf(\".local\", host.length - 6) !== -1) {{\n\
\t\treturn direct;\n\
\t}}\n\
\tvar domain = host2Domain(host);\n\
\tif (host.length == domain.length) {{\n\
\t\treturn directAcc[host] ? direct : httpProxy;\n\
\t}}\n\
\treturn (directAcc[host] || directAcc[domain]) ? direct : httpProxy;\n\
}}\n"
        );

        let mut res = Vec::with_capacity(header.len() + body.len());
        res.extend_from_slice(header.as_bytes());
        res.extend_from_slice(body.as_bytes());
        res
    }
}

pub fn pac_url_for_addr(addr: &str, addr_in_pac: &str) -> String {
    let (host, port) = split_host_port(addr).unwrap_or_else(|| (String::new(), "7777".to_string()));
    if host.is_empty() || host == "0.0.0.0" {
        format!("http://<hostip>:{port}/pac")
    } else if addr_in_pac.is_empty() {
        format!("http://{addr}/pac")
    } else {
        format!("http://{addr_in_pac}/pac")
    }
}
