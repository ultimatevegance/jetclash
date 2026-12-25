//! Offline membership in one validated provider. No resolution or route selection.
use super::{Behavior, Snapshot, entries, valid_domain};
use std::{collections::BTreeMap, net::IpAddr};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Default)]
pub struct Input<'a> {
    pub domain: Option<&'a str>,
    pub ip: Option<IpAddr>,
    pub process: Option<&'a str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Coverage {
    Hit(String),
    Miss,
    Unknown,
}

/// Return the first matching provider entry in file order for each known input.
/// Only the field corresponding to the provider's behavior is consulted.
pub fn evaluate(snapshot: &Snapshot, inputs: &[Input<'_>]) -> Vec<Coverage> {
    evaluate_until(snapshot, inputs, &|| false).expect("uninterrupted evaluation")
}

/// Cancellation discards the entire result. A partly scanned list could
/// otherwise turn later entries into apparent misses.
pub(super) fn evaluate_until(
    snapshot: &Snapshot,
    inputs: &[Input<'_>],
    cancelled: &dyn Fn() -> bool,
) -> Option<Vec<Coverage>> {
    if cancelled() {
        return None;
    }
    let mut results = vec![Coverage::Unknown; inputs.len()];
    let source = snapshot.source();
    let mut names = BTreeMap::new();
    let mut addresses = BTreeMap::new();
    for (index, input) in inputs.iter().enumerate() {
        let indices = match source.behavior {
            Behavior::Domain => {
                let Some(host) = input.domain.filter(|host| known_host(host)) else {
                    continue;
                };
                names.entry(reversed(host)).or_insert_with(Vec::new)
            }
            Behavior::Process => {
                // EqualFold agrees with ASCII folding here. Don't guess at Unicode
                // equivalents or derive a process name from a path.
                let Some(name) = input.process.filter(|s| {
                    s.len() <= 255
                        && s.is_ascii()
                        && !s.trim().is_empty()
                        && !s.contains(char::is_control)
                }) else {
                    continue;
                };
                names
                    .entry(name.to_ascii_lowercase())
                    .or_insert_with(Vec::new)
            }
            Behavior::Cidr => {
                let Some(ip) = input.ip else { continue };
                // Mihomo's tunnel.fixMetadata unmaps the destination, not the prefix.
                addresses.entry(ip.to_canonical()).or_insert_with(Vec::new)
            }
        };
        indices.push(index);
        results[index] = Coverage::Miss;
    }

    // Index only outstanding queries. Even overlapping ranges visit each hit
    // once; memory is independent of the number of entries in the snapshot.
    for (index, entry) in entries(source, &snapshot.raw.body).enumerate() {
        if index.is_multiple_of(1024) && cancelled() {
            return None;
        }
        if names.is_empty() && addresses.is_empty() {
            break;
        }
        let line = entry.expect("validated snapshot entry");
        let mut hit = |indices: Vec<usize>| {
            for index in indices {
                results[index] = Coverage::Hit(line.to_owned());
            }
        };
        match source.behavior {
            Behavior::Domain => {
                let base = line.strip_prefix("+.").or_else(|| line.strip_prefix('.'));
                let key = reversed(base.unwrap_or(line));
                if !line.starts_with('.')
                    && let Some(indices) = names.remove(&key)
                {
                    hit(indices);
                }
                if base.is_some() {
                    // Reversal turns a whole-label suffix into a prefix. '/' is
                    // the byte immediately after '.', bounding all descendants.
                    let descendants = format!("{key}.")..format!("{key}/");
                    for (_, indices) in names.extract_if(descendants, |_, _| true) {
                        hit(indices);
                    }
                }
            }
            Behavior::Process => {
                let name = line
                    .strip_prefix("PROCESS-NAME,")
                    .expect("validated process");
                if let Some(indices) = names.remove(&name.to_ascii_lowercase()) {
                    hit(indices);
                }
            }
            Behavior::Cidr => {
                let (start, end) = cidr_bounds(line);
                for (_, indices) in addresses.extract_if(start..=end, |_, _| true) {
                    hit(indices);
                }
            }
        }
    }
    (!cancelled()).then_some(results)
}

pub(super) fn known_host(host: &str) -> bool {
    // RuleHost is compared literally after case folding. A single final dot
    // is valid input but must remain on the lookup key.
    host.len() <= 254
        && !host.starts_with(['.', '+'])
        && valid_domain(host.strip_suffix('.').unwrap_or(host))
        && host.parse::<IpAddr>().is_err()
}

fn reversed(name: &str) -> String {
    name.bytes()
        .rev()
        .map(|b| char::from(b.to_ascii_lowercase()))
        .collect()
}

fn cidr_bounds(line: &str) -> (IpAddr, IpAddr) {
    let (address, prefix) = line.split_once('/').expect("validated CIDR");
    let bits = prefix.parse::<u32>().expect("validated prefix");
    // Snapshot validation excludes /0. RangeOfPrefix masks any host bits.
    match address.parse().expect("validated address") {
        IpAddr::V4(ip) => {
            let mask = u32::MAX << (32 - bits);
            (
                IpAddr::V4((ip.to_bits() & mask).into()),
                IpAddr::V4((ip.to_bits() | !mask).into()),
            )
        }
        IpAddr::V6(ip) => {
            let mask = u128::MAX << (128 - bits);
            (
                IpAddr::V6((ip.to_bits() & mask).into()),
                IpAddr::V6((ip.to_bits() | !mask).into()),
            )
        }
    }
}
