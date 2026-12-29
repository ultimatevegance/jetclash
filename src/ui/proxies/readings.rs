//! Last completed node tests. Only opaque keys, times and outcomes cross the
//! disk boundary. Controller history and the tray's freshness clock never do.
use super::{Delay, DelayCache, Group, Reading, State};
use jetclash::data::{atomic_write, now, read_limited};
use jetclash_updates::digest;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::Arc,
    time::Instant,
};

const FILE: &str = "latency-v1.json";
const MAX_ROWS: usize = 4096;
const MAX_BYTES: u64 = 512 * 1024;

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Outcome {
    Ms(u16),
    Timeout,
    Error,
}

impl Outcome {
    fn completed(delay: Delay) -> Option<Self> {
        Some(match delay {
            Delay::Measured(ms) => Self::Ms(ms.try_into().ok()?),
            Delay::Timeout => Self::Timeout,
            Delay::Error => Self::Error,
            Delay::Testing | Delay::Untested => return None,
        })
    }

    fn delay(self, timeout: u64) -> Option<Delay> {
        Some(match self {
            Self::Ms(ms) if (1..timeout).contains(&u64::from(ms)) => Delay::Measured(ms.into()),
            Self::Ms(_) => return None,
            Self::Timeout => Delay::Timeout,
            Self::Error => Delay::Error,
        })
    }
}

fn fingerprint(value: impl Serialize) -> Option<String> {
    Some(digest(&serde_json::to_vec(&value).ok()?))
}

pub(in crate::ui) fn source_changed(old: &State, new: &State) -> bool {
    let (a, b) = (old.active(), new.active());
    a.source.as_ref().map(|s| &s.url) != b.source.as_ref().map(|s| &s.url)
        || a.chain != b.chain
        || a.enhancement != b.enhancement
        || old.global != new.global
}

fn profile_scope(state: &State) -> Option<String> {
    let profile = state.active();
    fingerprint((
        profile.id,
        profile.source.as_ref().map(|s| &s.url),
        digest(profile.yaml.as_bytes()),
        &profile.chain,
        &profile.enhancement,
        &state.global,
        state.network.mode,
        state.preferences.timeout_ms,
    ))
}

// A group's own selection does not affect tests of its individual members.
// When the member is itself a group, however, the entire selected path matters.
struct Source {
    group: String,
    route: Option<String>,
}

fn sources(scope: &str, state: &State, groups: &[Group]) -> Option<HashMap<String, Source>> {
    let mut ids = HashMap::new();
    for g in groups {
        let members: Vec<_> = g.nodes.iter().map(|n| (&n.name, &n.kind)).collect();
        // Only the group issuing the test chooses the URL. A child group's
        // custom URL does not change the route measured by its parent.
        let id = fingerprint((&g.name, &g.kind, members))?;
        ids.insert(g.name.as_str(), (id, g.now.as_str(), g.latency_url(state)));
    }
    // Memoize shared tails, walking iteratively even for cyclic input. A cycle
    // has no identifiable exit, so it can have a live reading but no saved one.
    let mut result = HashMap::<String, Source>::new();
    for group in groups {
        let mut name = group.name.as_str();
        let mut path = Vec::new();
        let mut seen = HashSet::new();
        let mut route = loop {
            if let Some(source) = result.get(name) {
                break source.route.clone();
            }
            let Some((id, next, url)) = ids.get(name) else {
                break Some(String::new());
            };
            if !seen.insert(name) {
                break None;
            }
            path.push((name, id, next, url));
            name = next;
        };
        for (name, id, next, url) in path.into_iter().rev() {
            route = route.and_then(|tail| fingerprint((id, next, tail)));
            result.insert(
                name.into(),
                Source {
                    group: fingerprint((scope, id, url))?,
                    route: route.clone(),
                },
            );
        }
    }
    Some(result)
}

type Saved = HashMap<String, (u64, Outcome)>;

#[derive(Default)]
pub(in crate::ui) struct DelayStore {
    saved: Saved,
    scope: Option<String>,
    sources: HashMap<String, Source>,
    dirty: bool,
}

impl DelayStore {
    pub(in crate::ui) fn load(root: &Path) -> Self {
        let path = root.join(FILE);
        let mut saved = path
            .symlink_metadata()
            .ok()
            .filter(|info| info.is_file())
            .and_then(|_| read_limited(&path, MAX_BYTES).ok())
            .and_then(|bytes| serde_json::from_slice::<Saved>(&bytes).ok())
            .filter(|rows| rows.len() <= MAX_ROWS)
            .unwrap_or_default();
        let time = now();
        saved.retain(|key, (at, outcome)| {
            key.len() == 64
                && key.bytes().all(|b| b.is_ascii_hexdigit())
                && (1..=time).contains(at)
                && outcome.delay(32_767).is_some()
        });
        Self {
            saved,
            ..Self::default()
        }
    }

    fn key(&self, group: &str, node: &str) -> Option<String> {
        let scope = &self.sources.get(group)?.group;
        let route = match self.sources.get(node) {
            Some(source) => source.route.as_deref()?,
            None => "",
        };
        fingerprint((scope, node, route))
    }

    pub(in crate::ui) fn bind(&mut self, state: &State, groups: &[Group], cache: &mut DelayCache) {
        self.scope = None;
        self.bind_groups(state, groups, cache);
    }

    pub(in crate::ui) fn bind_groups(
        &mut self,
        state: &State,
        groups: &[Group],
        cache: &mut DelayCache,
    ) {
        if groups.is_empty() {
            self.sources.clear();
            return;
        }
        // A controller poll or selection change never changes the profile
        // document. Only a state change can invalidate its (potentially large) hash.
        if self.scope.is_none() {
            self.scope = profile_scope(state);
        }
        self.sources = self
            .scope
            .as_deref()
            .and_then(|s| sources(s, state, groups))
            .unwrap_or_default();
        self.restore(state, groups, cache);
    }

    pub(in crate::ui) fn restore(&self, state: &State, groups: &[Group], cache: &mut DelayCache) {
        if self.saved.is_empty() {
            return;
        }
        for g in groups {
            let name: Arc<str> = g.name.as_str().into();
            for node in &g.nodes {
                if node.kind.is_empty()
                    || node.name.is_empty()
                    || cache
                        .get(&name)
                        .is_some_and(|rows| rows.contains_key(&node.name))
                {
                    continue;
                }
                if let Some(key) = self.key(&g.name, &node.name)
                    && let Some(&(tested, outcome)) = self.saved.get(&key)
                    && let Some(delay) = outcome.delay(state.preferences.timeout_ms)
                {
                    cache.entry(name.clone()).or_default().insert(
                        node.name.clone(),
                        Reading {
                            delay,
                            tested: Some(tested),
                            at: None,
                            testing: false,
                        },
                    );
                }
            }
        }
    }

    pub(in crate::ui) fn observe(
        &mut self,
        cache: &mut DelayCache,
        rows: Vec<(Arc<str>, String, Delay)>,
        batch: bool,
    ) {
        let at = Instant::now();
        let tested = now();
        for (group, name, delay) in rows {
            if delay == Delay::Testing {
                let row = cache
                    .entry(group)
                    .or_default()
                    .entry(name)
                    .or_insert(Reading {
                        delay,
                        at: None,
                        tested: None,
                        testing: true,
                    });
                row.testing = true;
                continue;
            }
            let Some(outcome) = Outcome::completed(delay) else {
                continue;
            };
            // A route, source or core change can clear a target before a late
            // result arrives. Never attribute that result to the new scope.
            if batch
                && !cache
                    .get(&group)
                    .and_then(|r| r.get(&name))
                    .is_some_and(|r| r.testing)
            {
                continue;
            }
            if let Some(key) = self.key(&group, &name) {
                self.saved.insert(key, (tested, outcome));
                self.dirty = true;
                if self.saved.len() >= MAX_ROWS * 2 {
                    self.trim();
                }
            }
            cache.entry(group).or_default().insert(
                name,
                Reading {
                    delay,
                    at: Some(at),
                    tested: Some(tested),
                    testing: false,
                },
            );
        }
    }

    fn trim(&mut self) {
        if self.saved.len() > MAX_ROWS {
            let mut rows: Vec<_> = self.saved.drain().collect();
            rows.select_nth_unstable_by_key(MAX_ROWS, |(_, (time, _))| std::cmp::Reverse(*time));
            self.saved.extend(rows.into_iter().take(MAX_ROWS));
        }
    }

    pub(in crate::ui) fn finish(&mut self, cache: &mut DelayCache, root: &Path) -> bool {
        cache.retain(|_, rows| {
            rows.retain(|_, r| {
                r.testing = false;
                r.delay != Delay::Testing
            });
            !rows.is_empty()
        });
        if !self.dirty {
            return true;
        }
        self.trim();
        let Ok(bytes) = serde_json::to_vec(&self.saved) else {
            return false;
        };
        if bytes.len() as u64 > MAX_BYTES || atomic_write(&root.join(FILE), &bytes).is_err() {
            return false;
        }
        self.dirty = false;
        true
    }

    pub(super) fn clear(&mut self, root: &Path) -> bool {
        self.saved.clear();
        self.dirty = false;
        match std::fs::remove_file(root.join(FILE)) {
            Ok(()) => true,
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_discards_invalid_files_and_keeps_the_newest_bounded_set() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let path = root.join(FILE);
        for invalid in [b"{".to_vec(), vec![b' '; MAX_BYTES as usize + 1]] {
            std::fs::write(&path, invalid).unwrap();
            assert!(DelayStore::load(root).saved.is_empty());
        }
        let mut store = DelayStore {
            dirty: true,
            ..Default::default()
        };
        for i in 1..=MAX_ROWS + 1 {
            store
                .saved
                .insert(format!("{i:064x}"), (i as u64, Outcome::Timeout));
        }
        let mut cache = DelayCache::new();
        assert!(!store.finish(&mut cache, &root.join("missing")));
        assert!(store.finish(&mut cache, root));
        assert!(path.metadata().unwrap().len() <= MAX_BYTES);
        let saved = DelayStore::load(root).saved;
        assert_eq!(saved.len(), MAX_ROWS);
        assert!(!saved.contains_key(&format!("{:064x}", 1)));
    }
}
