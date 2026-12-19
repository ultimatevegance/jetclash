//! Subscription import adapted from Clash Verge Rev 2.5.3 (`85eb3931`),
//! src/utils/uri-parser and src-tauri/src/config/prfitem.rs, GPL-3.0-only.
mod remote;
mod uri;

use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use std::collections::HashSet;

pub use remote::{
    Downloaded, Options, Proxy, TransferError, Usage, fetch, fetch_cancellable, parse_link,
    valid_redirect_host, valid_web_page,
};

const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_NODES: usize = 16_384;
const MAX_LINK: usize = 64 * 1024;

struct YamlBuffer(String);

impl std::fmt::Write for YamlBuffer {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        if text.len() > MAX_BYTES - self.0.len() {
            return Err(std::fmt::Error);
        }
        self.0.push_str(text);
        Ok(())
    }
}

fn is_uri(line: &str) -> bool {
    line.split_once("://")
        .is_some_and(|(s, _)| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Preserve editable full profiles; supply a selector and rule for bare lists.
pub fn normalize(input: &str) -> Result<String> {
    ensure!(input.len() <= MAX_BYTES, "subscription too large");
    let raw = input.trim_start_matches('\u{feff}');
    let text = raw.trim();
    ensure!(!text.is_empty(), "empty subscription");
    let decoded;
    let text = if !text.contains(':') {
        decoded = uri::base64_text(text).ok_or_else(|| anyhow!("invalid subscription"))?;
        decoded.trim()
    } else {
        text
    };
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .peekable();
    let mut nodes = if lines.peek().is_some_and(|s| is_uri(s)) {
        let mut list = Vec::new();
        for line in lines {
            ensure!(
                line.len() <= MAX_LINK && list.len() < MAX_NODES,
                "node list too large"
            );
            list.push(uri::parse(line).ok_or_else(|| {
                anyhow!(
                    "invalid or unsupported proxy at position {}",
                    list.len() + 1
                )
            })?);
        }
        list
    } else {
        let options = serde_saphyr::options! {
            budget: serde_saphyr::budget! {
                max_documents: 1,
                max_total_scalar_bytes: MAX_BYTES,
                max_recorded_anchor_bytes: MAX_BYTES,
            },
        };
        let mut profile: Value = serde_saphyr::from_str_with_options(raw, options)
            .map_err(|_| anyhow!("invalid subscription YAML"))?;
        if let Some(obj) = profile.as_object_mut() {
            ensure!(
                obj.contains_key("proxies") || obj.contains_key("proxy-providers"),
                "missing proxies or proxy-providers"
            );
            if let Some(proxies) = obj.get("proxies") {
                ensure!(
                    proxies.as_array().is_some_and(|a| a.len() <= MAX_NODES),
                    "invalid proxy list"
                );
            }
            if let Some(providers) = obj.get("proxy-providers") {
                ensure!(providers.is_object(), "invalid proxy providers");
            }
            if obj.len() != 1 || obj.contains_key("proxy-providers") {
                return Ok(raw.to_owned());
            }
            profile = profile["proxies"].take();
        }
        let Value::Array(nodes) = profile else {
            return Err(anyhow!("expected a profile or proxy list"));
        };
        nodes
    };
    ensure!(
        !nodes.is_empty() && nodes.len() <= MAX_NODES,
        "invalid proxy count"
    );
    let mut names = Vec::with_capacity(nodes.len());
    let mut seen = HashSet::from([
        "DIRECT".to_owned(),
        "REJECT".to_owned(),
        "GLOBAL".to_owned(),
    ]);
    let mut serial = 1;
    for node in &mut nodes {
        let name = node["name"]
            .as_str()
            .filter(|s| !s.trim().is_empty() && s.len() <= 4096)
            .ok_or_else(|| anyhow!("invalid proxy name"))?;
        ensure!(node["type"].is_string(), "missing proxy type");
        let mut unique = name.to_owned();
        while !seen.insert(unique.clone()) {
            serial += 1;
            unique = format!("{name} ({serial})");
        }
        node["name"] = json!(unique);
        names.push(unique);
    }
    let mut group = "PROXY".to_owned();
    while seen.contains(&group) {
        group.push('_');
    }
    let mut profile = json!({
        "proxies": [],
        "proxy-groups": [{"name":group, "type":"select", "proxies":names}],
        "rules": [format!("MATCH,{group}")]
    });
    profile["proxies"] = Value::Array(nodes);
    let mut yaml = YamlBuffer(String::new());
    serde_saphyr::to_fmt_writer(&mut yaml, &profile)
        .map_err(|_| anyhow!("cannot encode profile within size limit"))?;
    Ok(yaml.0)
}
