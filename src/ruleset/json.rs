use serde::Deserialize;

use crate::error::{CowError, Result};
use crate::ruleset::compiled::{normalize_ip_ranges, parse_cidr_to_range, CompiledRule};
use crate::ruleset::domain_trie::build_srs_domain_matcher;
use crate::ruleset::srs::SRS_MAX_RULE_DEPTH;

#[derive(Debug, Default)]
struct StringOrVec(Vec<String>);

impl<'de> Deserialize<'de> for StringOrVec {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let val = Option::<serde_json::Value>::deserialize(deserializer)?;
        match val {
            None | Some(serde_json::Value::Null) => Ok(Self(Vec::new())),
            Some(serde_json::Value::String(s)) => Ok(Self(vec![s])),
            Some(serde_json::Value::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item
                        .as_str()
                        .ok_or_else(|| serde::de::Error::custom("expected string element"))?;
                    out.push(s.to_string());
                }
                Ok(Self(out))
            }
            _ => Err(serde::de::Error::custom("expected string or array of strings")),
        }
    }
}

#[derive(Debug, Default)]
struct U16OrVec(Vec<u16>);

impl<'de> Deserialize<'de> for U16OrVec {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let val = Option::<serde_json::Value>::deserialize(deserializer)?;
        match val {
            None | Some(serde_json::Value::Null) => Ok(Self(Vec::new())),
            Some(serde_json::Value::Number(n)) => {
                let v = n
                    .as_u64()
                    .and_then(|x| u16::try_from(x).ok())
                    .ok_or_else(|| serde::de::Error::custom("expected u16"))?;
                Ok(Self(vec![v]))
            }
            Some(serde_json::Value::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let v = item
                        .as_u64()
                        .and_then(|x| u16::try_from(x).ok())
                        .ok_or_else(|| serde::de::Error::custom("expected u16 element"))?;
                    out.push(v);
                }
                Ok(Self(out))
            }
            _ => Err(serde::de::Error::custom("expected u16 or array of u16")),
        }
    }
}

#[derive(Debug, Deserialize)]
struct JsonRuleSetFile {
    version: i32,
    #[serde(default)]
    rules: Vec<JsonRuleNode>,
}

#[derive(Debug, Deserialize)]
struct JsonRuleNode {
    #[serde(default, rename = "type")]
    rule_type: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    rules: Vec<JsonRuleNode>,
    #[serde(default)]
    invert: bool,

    #[serde(default)]
    network: StringOrVec,
    #[serde(default)]
    domain: StringOrVec,
    #[serde(default)]
    domain_suffix: StringOrVec,
    #[serde(default)]
    domain_keyword: StringOrVec,
    #[serde(default)]
    domain_regex: StringOrVec,
    #[serde(default)]
    ip_cidr: StringOrVec,
    #[serde(default)]
    port: U16OrVec,
    #[serde(default)]
    port_range: StringOrVec,

    // Unsupported fields tracked so rules don't silently false-match.
    #[serde(default)]
    query_type: serde_json::Value,
    #[serde(default)]
    source_ip_cidr: StringOrVec,
    #[serde(default)]
    source_port: U16OrVec,
    #[serde(default)]
    source_port_range: StringOrVec,
    #[serde(default)]
    process_name: StringOrVec,
    #[serde(default)]
    process_path: StringOrVec,
    #[serde(default)]
    process_path_regex: StringOrVec,
    #[serde(default)]
    package_name: StringOrVec,
    #[serde(default)]
    wifi_ssid: StringOrVec,
    #[serde(default)]
    wifi_bssid: StringOrVec,
    #[serde(default)]
    network_type: serde_json::Value,
    #[serde(default)]
    network_is_expensive: Option<bool>,
    #[serde(default)]
    network_is_constrained: Option<bool>,
}

fn has_non_empty_json(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Null => false,
        serde_json::Value::Array(a) => !a.is_empty(),
        serde_json::Value::Object(o) => !o.is_empty(),
        _ => true,
    }
}

fn compile_json_rule_node(node: JsonRuleNode, depth: usize) -> Result<CompiledRule> {
    if depth > SRS_MAX_RULE_DEPTH {
        return Err(CowError::Config(format!(
            "JSON logical rule nesting depth exceeds limit ({SRS_MAX_RULE_DEPTH})"
        )));
    }
    if node.rule_type.eq_ignore_ascii_case("logical") {
        let mode = node.mode.trim().to_ascii_lowercase();
        if mode != "and" && mode != "or" {
            return Err(CowError::Config(format!(
                "invalid logical rule mode {:?}",
                node.mode
            )));
        }
        let mut subs = Vec::with_capacity(node.rules.len());
        for sub in node.rules {
            subs.push(compile_json_rule_node(sub, depth + 1)?);
        }
        return Ok(CompiledRule {
            is_logical: true,
            logical_or: mode == "or",
            sub_rules: subs,
            invert: node.invert,
            ..Default::default()
        });
    }
    if !node.rule_type.is_empty() && !node.rule_type.eq_ignore_ascii_case("default") {
        return Err(CowError::Config(format!(
            "unknown JSON rule type {:?}",
            node.rule_type
        )));
    }

    let mut r = CompiledRule {
        invert: node.invert,
        ..Default::default()
    };
    r.add_networks(&node.network.0);
    if !node.domain.0.is_empty() || !node.domain_suffix.0.is_empty() {
        let dm = build_srs_domain_matcher(&node.domain.0, &node.domain_suffix.0);
        if dm.has_entries() {
            r.has_supported = true;
        }
        r.domain_matcher = Some(dm);
    }
    r.add_domain_keywords(&node.domain_keyword.0);
    r.add_domain_regexes(&node.domain_regex.0)?;
    if !node.ip_cidr.0.is_empty() {
        let mut ranges = Vec::with_capacity(node.ip_cidr.0.len());
        for cidr in &node.ip_cidr.0 {
            ranges.push(parse_cidr_to_range(cidr)?);
        }
        r.ip_ranges = normalize_ip_ranges(ranges);
        r.has_supported = true;
    }
    r.add_ports(&node.port.0);
    r.add_port_ranges(&node.port_range.0)?;

    if has_non_empty_json(&node.query_type)
        || !node.source_ip_cidr.0.is_empty()
        || !node.source_port.0.is_empty()
        || !node.source_port_range.0.is_empty()
        || !node.process_name.0.is_empty()
        || !node.process_path.0.is_empty()
        || !node.process_path_regex.0.is_empty()
        || !node.package_name.0.is_empty()
        || !node.wifi_ssid.0.is_empty()
        || !node.wifi_bssid.0.is_empty()
        || has_non_empty_json(&node.network_type)
        || node.network_is_expensive.is_some()
        || node.network_is_constrained.is_some()
    {
        r.has_unsupported = true;
    }

    Ok(r)
}

pub fn parse_json_ruleset(data: &[u8]) -> Result<Vec<CompiledRule>> {
    let f: JsonRuleSetFile = serde_json::from_slice(data)
        .map_err(|e| CowError::Config(format!("decode JSON ruleset: {e}")))?;
    if f.version < 1 || f.version > 4 {
        return Err(CowError::Config(format!(
            "unsupported JSON ruleset version {}",
            f.version
        )));
    }
    let mut rules = Vec::with_capacity(f.rules.len());
    for (i, node) in f.rules.into_iter().enumerate() {
        let cr = compile_json_rule_node(node, 0)
            .map_err(|e| CowError::Config(format!("compile JSON rule #{i}: {e}")))?;
        rules.push(cr);
    }
    Ok(rules)
}
