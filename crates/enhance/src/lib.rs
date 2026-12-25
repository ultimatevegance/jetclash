//! Profile transforms adapted from Clash Verge Rev 2.5.3 (GPL-3.0-only).
//! Operates on an already loaded profile. Call on a worker thread, before
//! handing the candidate to the core for protocol-specific validation.
#![forbid(unsafe_code)]

mod chain;
#[path = "../../subscription/src/profile_yaml.rs"]
mod profile_yaml;
mod script;
mod sequence;

use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use chain::{apply_proxy_chain, proxy_chain};

/// Empty fields disable individual edits. YAML sequence edits accept a mapping
/// with optional `prepend`, `append` and `delete` arrays. Deletion matches only
/// old items, by exact string or `name`. Added items retain their order.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Enhancement {
    /// YAML mapping. Recurse through maps, replace arrays/scalars (including null).
    pub merge: String,
    /// Synchronous JavaScript `function main(config, profileName) { return config; }`.
    pub script: String,
    /// Rule edits, e.g. `prepend: ["DOMAIN,example.org,DIRECT"]`.
    pub rules: String,
    /// Proxy edits, e.g. `append: [{name: local, type: direct}]`.
    pub proxies: String,
    /// `proxy-groups` edits, e.g. `delete: [OldGroup]`.
    pub groups: String,
}

/// Input control fields are authoritative, including their absence. Supply
/// app-owned values here or install them after `apply`. Never persist a failed
/// candidate. Defaults to Mihomo builtins and profile-owned DNS.
pub fn apply(
    input: Value,
    profile_name: &str,
    global: &Enhancement,
    local: &Enhancement,
) -> Result<Value> {
    apply_with_options(input, profile_name, global, local, true, false)
}

/// A sanitized, bounded `console.*` diagnostic captured from an enhance script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleEntry {
    /// Script scope that emitted the entry: `"global"` or `"profile"`.
    pub scope: String,
    /// Console method name (e.g. `"log"`, `"info"`, `"warn"`, `"error"`, `"debug"`, `"table"`).
    pub level: String,
    /// Bounded, control-character-sanitized message text.
    pub message: String,
}

/// Transformed profile alongside bounded `console.*` diagnostics from scripts.
#[derive(Clone, Debug)]
pub struct Enhanced {
    pub config: Value,
    pub logs: Vec<ConsoleEntry>,
}

/// As [`apply`], with explicit builtin and app DNS ownership switches.
pub fn apply_with_options(
    input: Value,
    profile_name: &str,
    global: &Enhancement,
    local: &Enhancement,
    mihomo_builtins: bool,
    app_dns: bool,
) -> Result<Value> {
    apply_with_logs(input, profile_name, global, local, mihomo_builtins, app_dns)
        .map(|enhanced| enhanced.config)
}

/// As [`apply_with_options`], also returning bounded `console.*` diagnostics
/// emitted by global and profile scripts.
pub fn apply_with_logs(
    input: Value,
    profile_name: &str,
    global: &Enhancement,
    local: &Enhancement,
    mihomo_builtins: bool,
    app_dns: bool,
) -> Result<Enhanced> {
    let mut config = lowercase(input)?;
    sequence::edit(&mut config, global, false).context("global sequence edits")?;
    sequence::edit(&mut config, local, true).context("profile sequence edits")?;
    if mihomo_builtins {
        if config["mode"] == "script" {
            config["mode"] = "rule".into();
        }
        if let Some(proxies) = config["proxies"].as_array_mut() {
            for proxy in proxies {
                if proxy["type"] == "hysteria" && proxy["alpn"].is_string() {
                    proxy["alpn"] = Value::Array(vec![proxy["alpn"].take()]);
                }
            }
        }
    }
    let control: Vec<_> = CONTROL
        .iter()
        .map(|&key| (key, config.get(key).cloned()))
        .collect();
    let ipv6 = app_dns
        .then(|| config["dns"].get("ipv6").cloned())
        .flatten();
    let mut logs = Vec::new();
    for (scope, edits) in [("global", global), ("profile", local)] {
        if !blank_yaml(&edits.merge) {
            let patch = yaml(&edits.merge, "merge")
                .and_then(lowercase)
                .with_context(|| format!("{scope} merge"))?;
            merge(&mut config, patch);
        }
        if !edits.script.trim().is_empty() {
            let (next, script_logs) = script::run(&edits.script, &config, profile_name, scope)
                .with_context(|| format!("{scope} script"))?;
            config = lowercase(next).with_context(|| format!("{scope} script"))?;
            logs.extend(script_logs);
        }
    }
    let object = config
        .as_object_mut()
        .context("expected a profile mapping")?;
    for (key, value) in control {
        if let Some(value) = value {
            object.insert(key.into(), value);
        } else {
            object.shift_remove(key);
        }
    }
    if let Some(ipv6) = ipv6
        && let Some(Value::Object(dns)) = object.get_mut("dns")
    {
        dns.insert("ipv6".into(), ipv6);
    }
    if config["allow-lan"] == true && config["bind-address"].as_str().is_some_and(loopback) {
        config["bind-address"] = "*".into();
    }
    for key in ["rules", "proxies", "proxy-groups"] {
        ensure!(
            config.get(key).is_none_or(Value::is_array),
            "{key} must be an array"
        );
    }
    sequence::cleanup(&mut config);
    Ok(Enhanced { config, logs })
}

const CONTROL: &[&str] = &[
    "external-controller",
    #[cfg(unix)]
    "external-controller-unix",
    #[cfg(windows)]
    "external-controller-pipe",
    "external-controller-cors",
    "secret",
    "mixed-port",
    "socks-port",
    "port",
    #[cfg(not(windows))]
    "redir-port",
    #[cfg(target_os = "linux")]
    "tproxy-port",
    "tun",
    "mode",
    "allow-lan",
    "log-level",
    "ipv6",
    "unified-delay",
];

fn loopback(addr: &str) -> bool {
    let addr = addr.trim();
    let addr = addr
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(addr);
    if addr.eq_ignore_ascii_case("localhost")
        || addr
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    {
        return true;
    }
    let Ok(parts) = addr
        .split('.')
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
    else {
        return false;
    };
    match parts.as_slice() {
        [127, a] => *a <= 0xffffff,
        [127, a, b] => *a <= 255 && *b <= 65535,
        [127, a, b, c] => *a <= 255 && *b <= 255 && *c <= 255,
        _ => false,
    }
}

fn lowercase(value: Value) -> Result<Value> {
    let Value::Object(map) = value else {
        anyhow::bail!("expected a mapping")
    };
    Ok(Value::Object(
        map.into_iter()
            .map(|(mut k, v)| {
                k.make_ascii_lowercase();
                (k, v)
            })
            .collect(),
    ))
}

fn blank_yaml(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .all(|line| line.is_empty() || line.starts_with('#'))
}

fn yaml(text: &str, kind: &str) -> Result<Value> {
    ensure!(text.len() <= 10 * 1024 * 1024, "YAML size limit exceeded");
    match kind {
        "merge" => profile_yaml::decode::<false>(text, Default::default()),
        "proxies" => profile_yaml::decode::<true>(text, Default::default()),
        _ => serde_saphyr::from_str_with_options(
            text,
            serde_saphyr::options! { strict_booleans: true, legacy_octal_numbers: true },
        ),
    }
    .map_err(|_| anyhow!("invalid enhancement YAML"))
}

fn merge(base: &mut Value, patch: Value) {
    match (base, patch) {
        (Value::Object(a), Value::Object(b)) => {
            for (key, value) in b {
                merge(a.entry(key).or_insert(Value::Null), value);
            }
        }
        (base, patch) => *base = patch,
    }
}
