//! Compare membership for a frozen set of active targets and, on request,
//! compare their observed routes with a fresh table. No DNS, probes or history.
use super::{
    Behavior, Binding, Snapshot,
    coverage::{self, Coverage, Input},
};
use crate::controller::impact::{Metadata, Tracker};
use jiff::Timestamp;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::IpAddr,
};
use uuid::Uuid;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Membership {
    Added,
    Removed,
    Retained,
    Unknown,
    Outside,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    NoNew,
    OldOnly,
    Unknown,
    Mixed,
    Changed,
    Same,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Match {
    ThisList,
    OtherRule,
    Mixed,
    Unknown,
}

/// Keep raw ordered components separate. A node name can contain a separator,
/// and two providers can advertise nodes with the same display name.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Route {
    pub rule: String,
    pub payload: String,
    hidden_identity: Option<String>,
    pub chain: Vec<String>,
    pub providers: Vec<String>,
}

fn safe(value: &str, max: usize) -> bool {
    value.len() <= max
        && !value.contains(|c: char| {
            c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

impl Route {
    pub fn payload_hidden(&self) -> bool {
        self.hidden_identity.is_some()
    }

    fn from_tracker(row: Tracker) -> Option<Self> {
        let rule = row.rule?;
        let mut payload = row.payload?;
        let chain = row.chains?;
        // Mihomo appends one provider entry per hop, including an empty
        // string for inline proxies. A missing entry loses hop identity.
        let providers = row.provider_chains?;
        if !safe(&rule, 128)
            || rule.trim().is_empty()
            || !safe(&payload, 8192)
            || (rule != "Match" && payload.trim().is_empty())
            || !(1..=128).contains(&chain.len())
            || chain.iter().any(|s| s.trim().is_empty() || !safe(s, 1024))
            || providers.len() != chain.len()
            || providers.iter().any(|s| !safe(s, 1024))
        {
            return None;
        }
        // InUser and logical rules may contain a whole list of inbound
        // usernames. Keep an opaque equality key, never their display text.
        let hidden_identity = matches!(rule.as_str(), "InUser" | "AND" | "OR" | "NOT" | "SubRules")
            .then(|| jetclash_updates::digest(std::mem::take(&mut payload).as_bytes()));
        Some(Self {
            rule,
            payload,
            hidden_identity,
            chain,
            providers,
        })
    }
}

#[derive(Default)]
pub struct Routes {
    pub counts: BTreeMap<Route, usize>,
    pub missing: usize,
}

impl Routes {
    fn observe(&mut self, row: Tracker) {
        if let Some(route) = Route::from_tracker(row) {
            *self.counts.entry(route).or_default() += 1;
        } else {
            self.missing += 1;
        }
    }

    pub fn total(&self) -> usize {
        self.missing + self.counts.values().sum::<usize>()
    }
}

/// An IP is never a substitute for a reported domain. A changed IP need not
/// split a domain target, except for IP providers where it is the actual key.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Endpoint {
    domain: Option<String>,
    original: Option<String>,
    ip: Option<IpAddr>,
    port: Option<u16>,
    network: Option<String>,
    kind: Option<String>,
    inbound: Option<String>,
    inbound_port: Option<u16>,
    source: Option<IpAddr>,
}

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Key {
    // A partial identity can rule out conflicts or make a match ambiguous.
    // Only a complete one can group baseline rows or own a fresh route.
    comparable: bool,
    endpoint: Endpoint,
    process: Option<String>,
    process_path: Option<String>,
}

/// One bit per fresh tracker. Store only nonempty words for each value:
/// linear space even with unique paths, no combinations of wildcard keys.
struct Field<T> {
    missing: Vec<u64>,
    known: HashMap<T, Vec<(usize, u64)>>,
}

impl<T: Eq + std::hash::Hash> Field<T> {
    fn index<'a, R>(rows: &'a [R], value: impl Fn(&'a R) -> Option<T>) -> Self {
        let mut field = Self {
            missing: vec![0; rows.len().div_ceil(64)],
            known: HashMap::new(),
        };
        for (i, row) in rows.iter().enumerate() {
            let word = i / 64;
            let bit = 1 << (i % 64);
            if let Some(value) = value(row) {
                let words = field.known.entry(value).or_default();
                match words.last_mut() {
                    Some((last, bits)) if *last == word => *bits |= bit,
                    _ => words.push((word, bit)),
                }
            } else {
                field.missing[word] |= bit;
            }
        }
        field
    }

    fn retain(&self, candidates: &mut [u64], value: Option<T>) {
        let Some(value) = value else { return };
        let mut matches = self.known.get(&value).into_iter().flatten().peekable();
        for (i, bits) in candidates.iter_mut().enumerate() {
            let equal = matches
                .next_if(|(word, _)| *word == i)
                .map_or(0, |(_, bits)| *bits);
            *bits &= self.missing[i] | equal;
        }
    }
}

fn reported(value: String, limit: usize) -> Option<String> {
    (safe(&value, limit) && !value.trim().is_empty()).then_some(value)
}

fn address(ip: Option<IpAddr>) -> Option<IpAddr> {
    ip.map(|ip| ip.to_canonical())
        .filter(|ip| !ip.is_unspecified())
}

impl Metadata {
    fn rule_host(&self) -> &str {
        if self.sniff_host.is_empty() {
            &self.host
        } else {
            &self.sniff_host
        }
    }

    fn input(&self) -> Input<'_> {
        Input {
            domain: Some(self.rule_host()),
            ip: address(self.destination),
            process: Some(&self.process),
        }
    }

    fn into_key(self, behavior: Behavior) -> Key {
        let host = self.rule_host();
        let domain = coverage::known_host(host).then(|| host.to_ascii_lowercase());
        let original = (coverage::known_host(&self.host) || self.host.parse::<IpAddr>().is_ok())
            .then(|| self.host.to_ascii_lowercase());
        let ip =
            address(self.destination).filter(|_| domain.is_none() || behavior == Behavior::Cidr);
        let port = self.port.filter(|p| *p != 0);
        let source = address(self.source);
        let has_target = domain.is_some() || (host.is_empty() && ip.is_some());
        let network = matches!(self.network.as_str(), "tcp" | "udp").then_some(self.network);
        let kind = reported(self.kind, 64);
        let comparable = network.is_some()
            && port.is_some()
            && source.is_some()
            && kind.is_some()
            && safe(&self.inbound_name, 1024)
            // Private forwarders rotate their listener identity on reload.
            // Treat them as non-comparable even if a port is ever reused.
            && !self.inbound_name.starts_with("jetclash-forward-")
            && safe(&self.process, 255)
            && safe(&self.process_path, 4096)
            && (self.host.is_empty() || original.is_some())
            && has_target
            && match behavior {
                Behavior::Domain => domain.is_some(),
                Behavior::Cidr => ip.is_some(),
                Behavior::Process => !self.process.trim().is_empty(),
            };
        Key {
            comparable,
            endpoint: Endpoint {
                domain,
                original,
                ip,
                port,
                network,
                kind,
                inbound: reported(self.inbound_name, 1024),
                inbound_port: self.inbound_port,
                source,
            },
            process: reported(self.process, 255),
            process_path: reported(self.process_path, 4096),
        }
    }
}

pub struct Target {
    key: Key,
    // Domain keys can group several addresses. Keep these only to rule
    // out conflicts when a fresh tracker lacks a hostname.
    addresses: Vec<Option<IpAddr>>,
    pub before: Option<Coverage>,
    pub candidate: Coverage,
    pub routes: Routes,
}

impl Target {
    pub fn membership(&self) -> Membership {
        use Coverage::{Hit, Miss, Unknown};
        match (&self.before, &self.candidate) {
            (Some(Unknown), _) | (_, Unknown) => Membership::Unknown,
            (Some(Hit(_)), Hit(_)) => Membership::Retained,
            (Some(Hit(_)), Miss) => Membership::Removed,
            (_, Hit(_)) => Membership::Added,
            (_, Miss) => Membership::Outside,
        }
    }

    pub fn endpoint(&self) -> Option<String> {
        let k = &self.key.endpoint;
        if !self.key.comparable {
            return k.domain.clone().or_else(|| k.ip.map(|ip| ip.to_string()));
        }
        let port = k.port?;
        let host = match (&k.domain, k.ip) {
            (None, Some(ip)) => std::net::SocketAddr::new(ip, port).to_string(),
            (Some(name), Some(ip)) => format!("{name}:{port} · {ip}"),
            (Some(name), None) => format!("{name}:{port}"),
            (None, None) => return None,
        };
        Some(format!(
            "{} · {host}",
            k.network.as_ref()?.to_ascii_uppercase()
        ))
    }

    pub fn process(&self) -> Option<&str> {
        self.key.process.as_deref()
    }

    pub fn context(&self) -> Option<String> {
        let Key {
            endpoint: k,
            process_path,
            ..
        } = &self.key;
        Some(
            [
                Some(k.source?.to_string()),
                k.kind.clone(),
                k.inbound.clone(),
                process_path.clone(),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · "),
        )
    }

    /// Report a changed private payload even if the chain changed as well.
    pub fn hidden_payload_changed(&self, after: &Observation) -> bool {
        if self.outcome(after) != Outcome::Changed {
            return false;
        }
        let (Some(old), Some(new)) = (
            self.routes.counts.keys().next(),
            after.new.counts.keys().next(),
        ) else {
            return false;
        };
        old.payload_hidden() && new.payload_hidden() && old.hidden_identity != new.hidden_identity
    }

    pub fn outcome(&self, after: &Observation) -> Outcome {
        if !self.key.comparable || after.uncertain > 0 {
            return Outcome::Unknown;
        }
        if after.new.total() == 0 {
            return if after.old > 0 {
                Outcome::OldOnly
            } else {
                Outcome::NoNew
            };
        }
        if self.routes.missing > 0 || after.new.missing > 0 {
            return Outcome::Unknown;
        }
        if self.routes.counts.len() > 1 || after.new.counts.len() > 1 {
            return Outcome::Mixed;
        }
        if self.routes.counts.keys().eq(after.new.counts.keys()) {
            Outcome::Same
        } else {
            Outcome::Changed
        }
    }
}

#[derive(Default)]
pub struct Observation {
    pub new: Routes,
    pub old: usize,
    pub uncertain: usize,
}

pub struct Baseline {
    pub targets: Vec<Target>,
    pub captured: Timestamp,
    ids: HashSet<Uuid>,
    behavior: Behavior,
    provider: String,
}

impl Baseline {
    #[cfg(test)]
    pub(crate) fn capture(
        rows: Vec<Tracker>,
        previous: Option<&Binding>,
        candidate: &Snapshot,
        captured: Timestamp,
    ) -> Self {
        Self::try_capture(rows, previous, candidate, captured, &|| false)
            .expect("uninterrupted capture")
    }

    pub(crate) fn try_capture(
        rows: Vec<Tracker>,
        previous: Option<&Binding>,
        candidate: &Snapshot,
        captured: Timestamp,
        cancelled: &dyn Fn() -> bool,
    ) -> Option<Self> {
        let behavior = candidate.source().behavior;
        let inputs: Vec<_> = rows
            .iter()
            .map(|row| {
                row.metadata
                    .as_ref()
                    .map(Metadata::input)
                    .unwrap_or_default()
            })
            .collect();
        let old = previous.filter(|row| row.enabled).map(|row| &*row.snapshot);
        let next = coverage::evaluate_until(candidate, &inputs, cancelled)?;
        let before = match old {
            None => vec![None; rows.len()],
            Some(list) if list.sha256() == candidate.sha256() => {
                next.iter().cloned().map(Some).collect()
            }
            Some(list) => coverage::evaluate_until(list, &inputs, cancelled)?
                .into_iter()
                .map(Some)
                .collect(),
        };
        let ids = rows.iter().map(|r| r.id).collect();
        let mut targets = Vec::<Target>::new();
        let mut indices = HashMap::new();
        for ((mut row, before), candidate) in rows.into_iter().zip(before).zip(next) {
            let metadata = row.metadata.take().unwrap_or_default();
            let destination = address(metadata.destination);
            let key = metadata.into_key(behavior);
            // Never group unrelated incomplete targets into one apparent route.
            let i = if key.comparable {
                *indices.entry(key.clone()).or_insert(targets.len())
            } else {
                targets.len()
            };
            if i == targets.len() {
                targets.push(Target {
                    key,
                    addresses: Vec::new(),
                    before,
                    candidate,
                    routes: Routes::default(),
                });
            }
            targets[i].addresses.push(destination);
            targets[i].routes.observe(row);
        }
        targets.sort_by(|a, b| {
            a.membership()
                .cmp(&b.membership())
                .then_with(|| a.key.cmp(&b.key))
        });
        Some(Self {
            targets,
            captured,
            ids,
            behavior,
            provider: candidate.provider(),
        })
    }

    pub fn connections(&self) -> usize {
        self.ids.len()
    }

    pub fn counts(&self, after: Option<&[Observation]>) -> Counts {
        let mut counts = Counts {
            connections: self.connections(),
            targets: self.targets.len(),
            checked: after.is_some(),
            ..Counts::default()
        };
        for (i, target) in self.targets.iter().enumerate() {
            match target.membership() {
                Membership::Added => counts.added += 1,
                Membership::Removed => counts.removed += 1,
                Membership::Retained => counts.retained += 1,
                Membership::Outside => counts.outside += 1,
                Membership::Unknown => counts.unknown += 1,
            }
            let Some(rows) = after else { continue };
            let Some(observation) = rows.get(i) else {
                counts.incomplete += 1;
                continue;
            };
            counts.new += observation.new.total();
            match target.outcome(observation) {
                Outcome::NoNew => counts.no_new += 1,
                Outcome::OldOnly => counts.old_only += 1,
                Outcome::Unknown => counts.incomplete += 1,
                Outcome::Mixed => counts.mixed += 1,
                Outcome::Changed => counts.changed += 1,
                Outcome::Same => counts.same += 1,
            }
            match self.matched(observation) {
                Match::ThisList => counts.list += 1,
                Match::OtherRule => counts.other += 1,
                Match::Mixed => counts.both += 1,
                Match::Unknown => {}
            }
        }
        counts
    }

    pub fn matched(&self, after: &Observation) -> Match {
        if after.uncertain > 0 || after.new.missing > 0 || after.new.counts.is_empty() {
            return Match::Unknown;
        }
        let mut hits = after
            .new
            .counts
            .keys()
            .map(|route| route.rule == "RuleSet" && route.payload == self.provider);
        let first = hits.next().expect("non-empty observations");
        if hits.any(|v| v != first) {
            Match::Mixed
        } else if first {
            Match::ThisList
        } else {
            Match::OtherRule
        }
    }

    pub(crate) fn compare(
        &self,
        rows: Vec<Tracker>,
        applied: Timestamp,
        observed: Timestamp,
    ) -> Vec<Observation> {
        let index: HashMap<_, _> = self
            .targets
            .iter()
            .enumerate()
            .filter(|(_, t)| t.key.comparable)
            .map(|(i, t)| (&t.key, i))
            .collect();
        let mut observations: Vec<_> = self
            .targets
            .iter()
            .map(|_| Observation::default())
            .collect();
        let mut fresh = Vec::new();
        let mut destinations = Vec::new();
        let mut exact = Vec::new();
        for mut row in rows {
            let metadata = row.metadata.take().unwrap_or_default();
            let destination = address(metadata.destination);
            let key = metadata.into_key(self.behavior);
            let found = index.get(&key).copied();
            let start = row
                .start
                .as_deref()
                .and_then(|s| s.parse::<Timestamp>().ok());
            if self.ids.contains(&row.id) || start.is_some_and(|t| t <= applied) {
                if let Some(i) = found {
                    observations[i].old += 1;
                }
                continue;
            }
            fresh.push(key);
            destinations.push(destination);
            let Some(i) = found else { continue };
            // A tracker begins after dial, not necessarily after rule selection.
            // A retired version of this provider positively identifies such
            // an in-flight dial even if the UUID and timestamp are both new.
            let retired = row.rule.as_deref() == Some("RuleSet")
                && row.payload.as_deref().is_some_and(|name| {
                    name != self.provider
                        && super::managed(name)
                        && name.rsplit_once('-').map(|v| v.0)
                            == self.provider.rsplit_once('-').map(|v| v.0)
                });
            if !retired && start.is_some_and(|t| t <= observed) {
                exact.push((fresh.len() - 1, i, row));
            }
        }
        if fresh.is_empty() {
            return observations;
        }
        // Missing fields can never establish a route. Intersect the rows
        // consistent with each known field, including lazy process lookups.
        let domain = Field::index(&fresh, |k| k.endpoint.domain.as_deref());
        let original = Field::index(&fresh, |k| k.endpoint.original.as_deref());
        let ip = Field::index(&destinations, |&addr| addr);
        let port = Field::index(&fresh, |k| k.endpoint.port);
        let source = Field::index(&fresh, |k| k.endpoint.source);
        let network = Field::index(&fresh, |k| k.endpoint.network.as_deref());
        let kind = Field::index(&fresh, |k| k.endpoint.kind.as_deref());
        let inbound = Field::index(&fresh, |k| k.endpoint.inbound.as_deref());
        let inbound_port = Field::index(&fresh, |k| k.endpoint.inbound_port);
        let process = Field::index(&fresh, |k| k.process.as_deref());
        let path = Field::index(&fresh, |k| k.process_path.as_deref());
        let mut all = vec![u64::MAX; fresh.len().div_ceil(64)];
        if let n @ 1.. = fresh.len() % 64 {
            *all.last_mut().unwrap() = (1 << n) - 1;
        }
        let mut candidates = all.clone();
        let mut allowed = ip.missing.clone();
        let mut seen = vec![0_u64; all.len()];
        let mut ambiguous = vec![0_u64; all.len()];
        // Include incomplete baselines here even though they are excluded
        // from the exact lookup. They can overlap an otherwise exact match.
        for (i, target) in self.targets.iter().enumerate() {
            let key = &target.key;
            let k = &key.endpoint;
            candidates.copy_from_slice(&all);
            domain.retain(&mut candidates, k.domain.as_deref());
            original.retain(&mut candidates, k.original.as_deref());
            if k.ip.is_some() {
                ip.retain(&mut candidates, k.ip);
            } else if !target.addresses.contains(&None) {
                // A named domain can change IP. Without a name, require
                // either a missing address or one seen for this target.
                allowed.copy_from_slice(&ip.missing);
                for addr in target.addresses.iter().flatten() {
                    for &(word, bits) in ip.known.get(addr).into_iter().flatten() {
                        allowed[word] |= bits;
                    }
                }
                for ((bits, missing), allowed) in
                    candidates.iter_mut().zip(&domain.missing).zip(&allowed)
                {
                    *bits &= !missing | allowed;
                }
            }
            port.retain(&mut candidates, k.port);
            source.retain(&mut candidates, k.source);
            network.retain(&mut candidates, k.network.as_deref());
            kind.retain(&mut candidates, k.kind.as_deref());
            inbound.retain(&mut candidates, k.inbound.as_deref());
            inbound_port.retain(&mut candidates, k.inbound_port);
            process.retain(&mut candidates, key.process.as_deref());
            path.retain(&mut candidates, key.process_path.as_deref());
            // An exact key can still overlap another baseline with a missing
            // process or inbound field. Keep both uncertain in that case.
            for ((&bits, seen), ambiguous) in candidates.iter().zip(&mut seen).zip(&mut ambiguous) {
                *ambiguous |= *seen & bits;
                *seen |= bits;
                observations[i].uncertain += bits.count_ones() as usize;
            }
        }
        // Only attribute a fresh route after checking all possible targets.
        // Retired providers and unreliable timestamps stay uncertain.
        for (row_index, target, row) in exact {
            let bit = 1_u64 << (row_index % 64);
            if ambiguous[row_index / 64] & bit == 0 {
                observations[target].uncertain -= 1;
                observations[target].new.observe(row);
            }
        }
        observations
    }
}

/// The only shareable representation. Keep this type free of strings, rule
/// IDs, timestamps, addresses, names, digests and arbitrary metadata.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Counts {
    pub connections: usize,
    pub targets: usize,
    pub added: usize,
    pub removed: usize,
    pub retained: usize,
    pub outside: usize,
    pub unknown: usize,
    pub checked: bool,
    pub new: usize,
    pub no_new: usize,
    pub old_only: usize,
    pub incomplete: usize,
    pub mixed: usize,
    pub changed: usize,
    pub same: usize,
    pub list: usize,
    pub other: usize,
    pub both: usize,
}

impl Counts {
    pub fn report(&self) -> String {
        let mut report = format!(
            "Rule list comparison\nBaseline: {} connections, {} targets\nMembership (targets): added {}, removed {}, retained {}, outside {}, unknown {}\n",
            self.connections,
            self.targets,
            self.added,
            self.removed,
            self.retained,
            self.outside,
            self.unknown,
        );
        if self.checked {
            use std::fmt::Write;
            writeln!(
                report,
                "New trackers for baseline targets: {}\nRoutes (targets): changed {}, same {}, mixed {}, old only {}, none {}, unknown {}\nMatches (targets): this list {}, other rules {}, both {}",
                self.new, self.changed, self.same, self.mixed, self.old_only, self.no_new, self.incomplete, self.list, self.other, self.both
            ).expect("writing to a string");
        }
        report
    }
}
