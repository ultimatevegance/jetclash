//! Subscription import adapted from Clash Verge Rev 2.5.3 (`85eb3931`),
//! src/utils/uri-parser and src-tauri/src/config/prfitem.rs, GPL-3.0-only.
mod profile_yaml;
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

/// Decode a profile or bare list with the caller's YAML budget. Only recover
/// REALITY IDs: generic number decoding loses leading zeros and exponent text.
pub fn decode_profile_yaml(
    text: &str,
    options: serde_saphyr::Options,
) -> Result<Value, serde_saphyr::Error> {
    profile_yaml::decode::<false>(text, options)
        .map_err(|_| serde::de::Error::custom("invalid profile YAML"))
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
        let mut profile =
            decode_profile_yaml(raw, options).map_err(|_| anyhow!("invalid subscription YAML"))?;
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
    // A bare JSON list gets a generated group and rule. Keep its numeric
    // IDs in JSON so a later profile decode cannot mistake them for YAML IDs.
    let keep_json = nodes
        .iter()
        .any(|node| node["reality-opts"]["short-id"].is_number())
        && serde_json::from_str::<serde::de::IgnoredAny>(raw).is_ok();
    profile["proxies"] = Value::Array(nodes);
    let mut yaml = YamlBuffer(String::new());
    if keep_json {
        use std::fmt::Write;
        write!(&mut yaml, "{profile}")
            .map_err(|_| anyhow!("cannot encode profile within size limit"))?;
        return Ok(yaml.0);
    }
    serde_saphyr::to_fmt_writer(&mut yaml, &profile)
        .map_err(|_| anyhow!("cannot encode profile within size limit"))?;
    Ok(yaml.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_json_ids_survive_generated_profiles() -> Result<()> {
        let list = r#"[{"name":"A","type":"vless","port":443,"reality-opts":{"short-id":1234}}]"#;
        for input in [list.to_owned(), format!(r#"{{"proxies":{list}}}"#)] {
            let imported = normalize(&input)?;
            let profile = decode_profile_yaml(&imported, Default::default())?;
            assert_eq!(profile["proxies"][0]["reality-opts"]["short-id"], 1234);
            assert_eq!(profile["proxies"][0]["port"], 443);
            assert_eq!(profile["proxy-groups"][0]["proxies"][0], "A");
        }
        Ok(())
    }

    #[test]
    fn explicit_ids_override_merges_in_either_order() -> Result<()> {
        for opts in ["<<: *opts, short-id: 0034", "short-id: 0034, <<: *opts"] {
            let text = format!(
                "defaults: &opts {{short-id: 0012}}\nproxies: [{{reality-opts: {{{opts}}}}}]"
            );
            let profile = decode_profile_yaml(&text, Default::default())?;
            assert_eq!(profile["proxies"][0]["reality-opts"]["short-id"], "0034");
            assert!(profile["defaults"]["short-id"].is_number());
        }
        Ok(())
    }

    #[test]
    fn unrelated_shapes_do_not_disable_recovery() -> Result<()> {
        let text = r#"
defaults: &opts {'short-id': 0012}
"proxies":
  - false
  - {reality-opts: [1, 2]}
  - {"reality-opts": {<<: *opts}} # short-id: 9999
  - {reality-opts: false}
  - {reality-opts: {"short\u002did": 12e999}}
  - [ignored]
proxy-providers:
  z: {payload: wrong}
  a: {payload: [null, {reality-opts: *opts}, 1]}
  b: false
  c: {payload: {short-id: 1234}}
metadata: {short-id: 0012, port: 443}
"#;
        let mut expected: Value = serde_saphyr::from_str(&text.replace("12e999", "'12e999'"))?;
        expected["proxies"][2]["reality-opts"]["short-id"] = json!("0012");
        expected["proxy-providers"]["a"]["payload"][1]["reality-opts"]["short-id"] = json!("0012");
        assert_eq!(decode_profile_yaml(text, Default::default())?, expected);
        Ok(())
    }

    #[test]
    fn overflow_aliases_must_stay_within_ids() -> Result<()> {
        let text = "proxies: [{reality-opts: &opts {short-id: &sid 12e999}}, {reality-opts: {short-id: *sid}}, {reality-opts: {<<: *opts}}]";
        let value = decode_profile_yaml(text, Default::default())?;
        for proxy in value["proxies"].as_array().unwrap() {
            assert_eq!(proxy["reality-opts"]["short-id"], "12e999");
        }
        for other in ["*sid", "*opts", "{<<: *opts}", "[*sid]"] {
            let input = format!("{text}\nsensitive: {other}");
            let err = decode_profile_yaml(&input, Default::default()).unwrap_err();
            assert!(!format!("{err:?}").contains("sensitive"));
        }
        assert!(
            decode_profile_yaml(
                "other: &n 12e999\nproxies: [{reality-opts: {short-id: *n}}]",
                Default::default()
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn reality_short_ids_preserve_shared_yaml_data() -> Result<()> {
        let text = r#"
number: &id 1234e123
opts: &opts {short-id: 0012}
proxies:
  - {name: A, reality-opts: {short-id: *id}}
  - {name: B, reality-opts: *opts}
  - {name: C, reality-opts: {short-id: &shared 0e5}}
  - {name: D, reality-opts: {<<: *opts}}
other: *shared
"#;
        let mut expected: Value = serde_saphyr::from_str(text)?;
        for (i, id) in ["1234e123", "0012", "0e5", "0012"].iter().enumerate() {
            expected["proxies"][i]["reality-opts"]["short-id"] = json!(id);
        }
        assert_eq!(decode_profile_yaml(text, Default::default())?, expected);
        let options = serde_saphyr::options! {
            budget: serde_saphyr::budget! { max_total_scalar_bytes: 32 },
        };
        assert!(decode_profile_yaml(text, options).is_err());
        let malformed = "proxies: [{name: sensitive, reality-opts: {short-id: *missing}}]";
        let error = decode_profile_yaml(malformed, Default::default()).unwrap_err();
        assert!(!format!("{error:?}").contains("sensitive"));
        assert!(!format!("{:?}", normalize(malformed).unwrap_err()).contains("sensitive"));
        Ok(())
    }

    #[test]
    fn reality_short_ids_in_inline_proxy_payloads_only() -> Result<()> {
        let text = r#"
proxy-providers:
  "a/b~c":
    type: inline
    payload: [{name: A, type: vless, reality-opts: {short-id: 1234e123}}]
rule-providers:
  other:
    payload: [{reality-opts: {short-id: 1234}}]
"#;
        let mut expected: Value = serde_saphyr::from_str(text)?;
        expected["proxy-providers"]["a/b~c"]["payload"][0]["reality-opts"]["short-id"] =
            json!("1234e123");
        let imported = normalize(text)?;
        assert_eq!(imported, text);
        assert_eq!(
            decode_profile_yaml(&imported, Default::default())?,
            expected
        );
        Ok(())
    }

    #[test]
    fn reality_short_ids_leave_other_scalars_and_json_alone() -> Result<()> {
        let input = r#"
proxies:
  - {name: 测试, type: vless, port: 443, udp: true, short-id: 0e5, reality-opts: {short-id: 0012}}
  - {name: B, type: vless, reality-opts: {short-id: 1.5}}
  - {name: C, type: vless, reality-opts: {short-id: '0e5'}}
  - {name: D, type: vless, reality-opts: {short-id: false}}
  - {name: E, type: vless, reality-opts: {short-id: [12]}}
metadata: {reality-opts: {short-id: 1234}}
description: |
  reality-opts: {short-id: 0012}
"#;
        let mut expected: Value = serde_saphyr::from_str(input)?;
        expected["proxies"][0]["reality-opts"]["short-id"] = json!("0012");
        assert_eq!(decode_profile_yaml(input, Default::default())?, expected);
        let json = r#"{"proxies":[{"reality-opts":{"short-id":1234}}]}"#;
        assert_eq!(
            decode_profile_yaml(json, Default::default())?,
            serde_json::from_str::<Value>(json)?
        );
        assert!(
            normalize("proxies: [{reality-opts: {short-id: 0012, short-id: 1234}}]\nrules: []")
                .is_err()
        );
        assert!(normalize("proxies: [{reality-opts: {short-id: 0012}}]\nother: 12e999").is_err());
        Ok(())
    }

    #[test]
    fn reality_short_ids_survive_list_import() -> Result<()> {
        for id in [
            "1234e123",
            "0e5",
            "00123456",
            "1234567890123456",
            "00E5",
            "12e999",
        ] {
            let node = format!("{{name: Test, type: vless, reality-opts: {{short-id: {id}}}}}");
            for input in [
                format!("[{node}]"),
                format!("proxies:\n  - {node}"),
                format!("vless://test@example.invalid:443?security=reality&sid={id}#Test"),
            ] {
                let profile: Value = serde_saphyr::from_str(&normalize(&input)?)?;
                assert_eq!(
                    profile["proxies"][0]["reality-opts"]["short-id"], id,
                    "{input}"
                );
            }
        }
        Ok(())
    }
}
