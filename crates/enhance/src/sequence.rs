use super::{Enhancement, blank_yaml, yaml};
use anyhow::{Context, Result, anyhow, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashSet;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Edits {
    prepend: Vec<Value>,
    append: Vec<Value>,
    delete: HashSet<String>,
}

fn name(item: &Value) -> Option<&str> {
    item.as_str().or_else(|| item["name"].as_str())
}

pub(super) fn edit(config: &mut Value, edits: &Enhancement, materialize: bool) -> Result<()> {
    for (key, text) in [
        ("rules", &edits.rules),
        ("proxies", &edits.proxies),
        ("proxy-groups", &edits.groups),
    ] {
        let edits = if blank_yaml(text) {
            if !materialize {
                continue;
            }
            Edits::default()
        } else {
            let value = yaml(text, key).context(key)?;
            ensure!(value.is_object(), "{key} edits must be a mapping");
            serde_json::from_value(value).map_err(|_| anyhow!("invalid {key} edits"))?
        };
        update(config, key, edits);
    }
    Ok(())
}

fn update(config: &mut Value, key: &str, edits: Edits) {
    let Edits {
        mut prepend,
        append,
        delete,
    } = edits;
    if key == "proxies"
        && (!prepend.is_empty() || !append.is_empty() || !delete.is_empty())
        && let Some(Value::Array(groups)) = config.get_mut("proxy-groups")
    {
        let mut added: Vec<Value> = prepend
            .iter()
            .chain(&append)
            .filter_map(name)
            .map(Value::from)
            .collect();
        for group in groups.iter_mut().filter(|g| g.is_object()) {
            if !delete.is_empty()
                && let Some(Value::Array(members)) = group.get_mut("proxies")
            {
                members.retain(|item| item.as_str().is_none_or(|s| !delete.contains(s)));
            }
            if !added.is_empty()
                && group["type"].as_str().is_some_and(|ty| {
                    ty.eq_ignore_ascii_case("select") || ty.eq_ignore_ascii_case("selector")
                })
            {
                if let Value::Array(old) = group["proxies"].take() {
                    added.extend(old);
                }
                let mut seen = HashSet::new();
                added.retain(|v| v.as_str().is_none_or(|s| seen.insert(s.to_owned())));
                group["proxies"] = Value::Array(std::mem::take(&mut added));
            }
            if added.is_empty() && delete.is_empty() {
                break;
            }
        }
    }
    // Empty templates are common. Keep the old allocation, and don't even
    // inspect individual items when there is no deletion filter.
    if let Some(Value::Array(old)) = config.get_mut(key) {
        if !delete.is_empty() {
            old.retain(|v| name(v).is_none_or(|s| !delete.contains(s)));
        }
        if prepend.is_empty() {
            old.extend(append);
            return;
        }
        prepend.reserve(old.len() + append.len());
        prepend.append(old);
    }
    prepend.extend(append);
    config[key] = Value::Array(prepend);
}

pub(super) fn cleanup(config: &mut Value) {
    let Some(Value::Array(groups)) = config.get_mut("proxy-groups") else {
        return;
    };
    if groups.is_empty() {
        return;
    }
    // Temporarily detach groups so proxy/provider names can be borrowed
    // throughout cleanup without cloning thousands of strings.
    let mut groups = std::mem::take(groups);
    let providers = config["proxy-providers"].as_object();
    let mut allowed = HashSet::from([
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "PASS-RULE",
        "COMPATIBLE",
    ]);
    if let Some(map) = providers {
        allowed.extend(map.keys().map(String::as_str));
    }
    if let Some(proxies) = config["proxies"].as_array() {
        allowed.reserve(proxies.len() + groups.len());
        allowed.extend(proxies.iter().filter_map(name));
    }
    let names: Vec<_> = groups
        .iter()
        .filter_map(|g| g["name"].as_str().map(String::from))
        .collect();
    allowed.extend(names.iter().map(String::as_str));
    for group in &mut groups {
        if let Some(Value::Array(uses)) = group.get_mut("use") {
            uses.retain(|v| {
                v.as_str()
                    .is_some_and(|s| providers.is_some_and(|map| map.contains_key(s)))
            });
            // A live provider can supply names absent from the static list.
            if !uses.is_empty() {
                continue;
            }
        }
        if let Some(Value::Array(members)) = group.get_mut("proxies") {
            members.retain(|v| v.as_str().is_none_or(|s| allowed.contains(s)));
        }
    }
    config["proxy-groups"] = Value::Array(groups);
}
