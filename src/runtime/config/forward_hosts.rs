//! Static subset of Mihomo's DomainTrie and Hosts.Search. Never consult the
//! system resolver. A flat arena also bounds stack use when dropping the trie.
use super::{SettingsMap, Value};
use std::{collections::HashMap, net::IpAddr};

pub(super) struct Hosts(Vec<Node>);

#[derive(Default)]
struct Node {
    children: HashMap<String, usize>,
    target: Option<Target>,
    subdomains: Option<Target>,
}

fn merge(slot: &mut Option<Target>, target: Target) {
    // Go map iteration has no stable winner for case or '+.' collisions.
    *slot = Some(if slot.as_ref().is_some_and(|old| *old != target) {
        Target::Unsafe
    } else {
        target
    });
}

#[derive(PartialEq)]
enum Target {
    Remote,
    Unsafe,
    Alias(String),
}

// Go strings.ToLower uses simple, one-rune mappings (e.g. İ -> i).
fn lowercase(name: &str) -> String {
    name.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

fn address(text: &str) -> Option<IpAddr> {
    // Go's netip accepts scoped IPv6 literals.
    let ip = text
        .split_once('%')
        .filter(|(ip, _)| ip.contains(':'))
        .map_or(text, |(ip, _)| ip);
    ip.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

fn target(value: &Value) -> Target {
    let values = value
        .as_array()
        .map_or(std::slice::from_ref(value), Vec::as_slice);
    if let [Value::String(name)] = values
        && address(name).is_none()
    {
        let alias = name.trim_matches('.');
        if alias.len() > 4 * 253 {
            return Target::Unsafe;
        }
        let alias = lowercase(alias);
        if alias.len() > 253
            || alias.eq_ignore_ascii_case("localhost")
            || address(&alias).is_some_and(|ip| ip.is_loopback() || ip.is_unspecified())
        {
            return Target::Unsafe;
        }
        return Target::Alias(alias);
    }
    // A multi-value entry must be all IPs; any one can be selected.
    if !values.is_empty()
        && values.iter().all(|v| {
            v.as_str()
                .and_then(address)
                .is_some_and(|ip| !ip.is_loopback() && !ip.is_unspecified())
        })
    {
        Target::Remote
    } else {
        Target::Unsafe
    }
}

impl Hosts {
    pub(super) fn new(hosts: &SettingsMap) -> Option<Self> {
        let mut nodes = vec![Node::default()];
        for (pattern, value) in hosts {
            if pattern.len() > 4 * 255 || pattern.trim() != pattern {
                continue;
            }
            let pattern = lowercase(pattern);
            let suffix = pattern
                .strip_prefix("+.")
                .or_else(|| pattern.strip_prefix('.'));
            let domain = suffix.unwrap_or(&pattern);
            // Invalid patterns are skipped by Mihomo. Longer suffixes cannot
            // match a DNS name or an alias accepted by this check.
            if domain.len() > 253
                || domain.split('.').any(|part| {
                    part.is_empty() || part.contains('+') || (part.contains('*') && part != "*")
                })
            {
                continue;
            }
            let mut node = 0;
            for label in domain.rsplit('.') {
                let next = nodes.len();
                node = *nodes[node].children.entry(label.into()).or_insert(next);
                if node == next {
                    if next >= 262_144 {
                        return None;
                    }
                    nodes.push(Node::default());
                }
            }
            let entry = &mut nodes[node];
            if !pattern.starts_with('.') {
                merge(&mut entry.target, target(value));
            }
            if suffix.is_some() {
                merge(&mut entry.subdomains, target(value));
            }
        }
        Some(Self(nodes))
    }

    pub(super) fn unsafe_target(&self, host: &str) -> bool {
        let name = host.trim_end_matches('.').to_ascii_lowercase();
        let mut domain = name.as_str();
        let mut budget = 16_384;
        // Bound both alias cycles and wildcard backtracking across the chain.
        for _ in 0..64 {
            let labels: Vec<_> = domain.split('.').collect();
            let mut stack = vec![(0, labels.as_slice())];
            let mut found = None;
            while let Some((index, remaining)) = stack.pop() {
                if budget == 0 {
                    return true;
                }
                budget -= 1;
                let node = &self.0[index];
                let Some((&label, rest)) = remaining.split_last() else {
                    if node.target.is_some() {
                        found = node.target.as_ref();
                        break;
                    }
                    continue;
                };
                // LIFO: exact label before '*', then the subdomain fallback.
                if let Some(target) = &node.subdomains {
                    // This fallback outranks all pending sibling branches.
                    found = Some(target);
                    stack.clear();
                }
                for key in ["*", label] {
                    if let Some(&child) = node.children.get(key) {
                        stack.push((child, rest));
                    }
                }
            }
            match found {
                None | Some(Target::Remote) => return false,
                Some(Target::Unsafe) => return true,
                Some(Target::Alias(alias)) => domain = alias,
            }
        }
        true
    }
}
