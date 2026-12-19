use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::collections::HashMap;

/// Replace **all** dialer links with a path from entry to exit. Pass `&[]`
/// to reset. Reject ambiguous, missing or repeated hops before mutation.
pub fn apply_proxy_chain(config: &mut Value, hops: &[String]) -> Result<()> {
    let proxies = config
        .get_mut("proxies")
        .and_then(Value::as_array_mut)
        .context("expected a proxy array")?;
    // Index only the requested hops; reset needs no index at all.
    let mut positions = HashMap::with_capacity(hops.len());
    for (i, hop) in hops.iter().enumerate() {
        ensure!(
            !hop.trim().is_empty() && positions.insert(hop.as_str(), i).is_none(),
            "empty or repeated chain hop"
        );
    }
    let mut path = vec![None; hops.len()];
    if !positions.is_empty() {
        for (i, proxy) in proxies.iter().enumerate() {
            if let Some(name) = proxy["name"].as_str()
                && let Some(&pos) = positions.get(name)
            {
                ensure!(
                    path[pos].replace(i).is_none(),
                    "missing or ambiguous chain hop"
                );
            }
        }
        ensure!(
            path.iter().all(Option::is_some),
            "missing or ambiguous chain hop"
        );
    }
    for proxy in proxies.iter_mut().filter_map(Value::as_object_mut) {
        proxy.shift_remove("dialer-proxy");
    }
    for (&idx, previous) in path.iter().skip(1).flatten().zip(hops) {
        proxies[idx]["dialer-proxy"] = previous.clone().into();
    }
    Ok(())
}

/// Resolve an exit to ordered names. An unchained or unknown exit yields an
/// empty list. An unresolved entry truncates the path as in Clash Verge Rev.
pub fn proxy_chain(config: &Value, exit: &str) -> Result<Vec<String>> {
    let proxies = config["proxies"]
        .as_array()
        .context("expected a proxy array")?;
    let mut links = HashMap::with_capacity(proxies.len());
    for proxy in proxies {
        if let Some(name) = proxy["name"].as_str() {
            links.insert(name, (proxy.get("dialer-proxy"), false));
        }
    }
    let mut path = Vec::new();
    let mut current = exit;
    while let Some((link, visited)) = links.get_mut(current) {
        ensure!(!*visited, "cyclic proxy chain");
        *visited = true;
        if link.is_some() || !path.is_empty() {
            path.push(current.to_owned());
        }
        let Some(next) = *link else { break };
        current = next.as_str().context("invalid dialer link")?;
    }
    path.reverse();
    Ok(path)
}
