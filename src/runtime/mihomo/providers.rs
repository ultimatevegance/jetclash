//! A remote provider can replace an entire outbound protocol definition.
//! Keep the source, credentials and cache on the desktop. Only inspected
//! inline payloads enter the privileged process, including on later updates.
mod cache;

use super::{Controller, Mihomo, Plan, Process, Replay};
use crate::controller::Provider;
use anyhow::{Context, Result, ensure};
use cache::{Cache, Contents, WriteBack};
use jetclash_subscription::{ProviderRequest, provider_payload};
use jetclash_tun::hosted::{Access, Policy};
use jiff::Timestamp;
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, HashSet},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use uuid::Uuid;

const INVALID: &str = "请检查代理集文件、HTTPS 地址和更新设置。 · Check provider files, HTTPS URLs and update settings.";
const MISSING: &str = "请先在普通代理模式下刷新代理集，再开启 TUN。 · Refresh providers in ordinary proxy mode before enabling TUN.";
const STALE: &str = "路由已改变 · Provider update cancelled";
const LIMIT: usize = 8 << 20;
const TOTAL: usize = 32 << 20;
const MAX_FEEDS: usize = 64;

#[derive(PartialEq, Eq)]
struct Source {
    profile: Uuid,
    cache: Cache,
    remote: Option<ProviderRequest>,
    limit: usize,
}

#[derive(Clone)]
struct Feed {
    source: Arc<Source>,
    digest: Option<String>,
    updated: Option<Timestamp>,
    cost: usize,
    interval: u64,
    attempted: Option<Instant>,
    retry: bool,
}

#[derive(Default, Clone)]
pub(super) struct Feeds(BTreeMap<String, Feed>);

struct Update {
    bytes: Vec<u8>,
    payload: Value,
    updated: Timestamp,
    cost: usize,
}

/// Bound to a single running instance and its source objects. These are
/// owned by the I/O job until the serialized worker accepts its generation.
pub(crate) struct ProviderTransfers {
    instance: Uuid,
    port: u16,
    // Only a live service session authorizes network I/O. File-only jobs
    // never need a controller handle.
    access: Option<Access>,
    feeds: Feeds,
    updates: BTreeMap<String, Update>,
    budget: usize,
}

fn number(fields: &Map<String, Value>, key: &str) -> Result<u64> {
    let Some(v) = fields.get(key) else {
        return Ok(0);
    };
    v.as_u64()
        .or_else(|| v.as_str()?.parse().ok())
        .context(INVALID)
}

fn string<'a>(fields: &'a Map<String, Value>, key: &str) -> Result<&'a str> {
    fields
        .get(key)
        .map_or(Ok(""), |v| v.as_str().context(INVALID))
}

fn cost(payload: &Value, bytes: usize) -> Result<usize> {
    Ok(serde_json::to_vec(payload)?.len().max(bytes))
}

// The pinned core drops excluded types, removes duplicates by the original
// name and only then applies name overrides. A successful HTTP status and a
// nonempty provider alone could also describe the *previous* snapshot.
fn matches_nodes(row: &Value, reported: &[String]) -> bool {
    let Some(payload) = row["payload"].as_array() else {
        return false;
    };
    let options = &row["override"];
    let prefix = options["additional-prefix"].as_str().unwrap_or_default();
    let suffix = options["additional-suffix"].as_str().unwrap_or_default();
    let names = reported
        .iter()
        .map(|s| s.strip_prefix(prefix)?.strip_suffix(suffix))
        .collect::<Option<Vec<_>>>();
    let Some(names) = names.filter(|a| !a.is_empty()) else {
        return false;
    };
    let filter = row["filter"].as_str().unwrap_or_default();
    let filtered = !filter.is_empty()
        || row["exclude-filter"]
            .as_str()
            .is_some_and(|v| !v.is_empty());
    let passes = filter.bytes().filter(|b| *b == b'`').count() + 1;
    let renamed = options["proxy-name"]
        .as_array()
        .is_some_and(|rules| !rules.is_empty());
    let excluded: HashSet<_> = row["exclude-type"]
        .as_str()
        .unwrap_or_default()
        .split('|')
        .map(str::to_ascii_lowercase)
        .collect();
    let mut seen = HashSet::new();
    let mut originals = payload.iter().filter_map(|node| {
        if excluded.contains(node["type"].as_str()?) {
            return None;
        }
        let name = node["name"].as_str()?;
        seen.insert(name).then_some(name)
    });
    // The core implements .NET regular expressions. Do not substitute a
    // different regex engine for its filters or replacement expressions.
    if renamed || (passes > 1 && (!prefix.is_empty() || !suffix.is_empty())) {
        let count = originals.count();
        return if filtered {
            names.len() <= count.saturating_mul(passes)
        } else {
            names.len() == count
        };
    }
    if !filtered {
        return originals.eq(names);
    }
    if passes == 1 {
        return names
            .into_iter()
            .all(|reported| originals.any(|name| name == reported));
    }
    // Multiple filter passes can reorder surviving members.
    names.len() <= originals.count() && names.into_iter().all(|reported| seen.remove(reported))
}

impl Feed {
    fn parse(fields: &Map<String, Value>, dir: &Path, profile: Uuid, ua: &str) -> Result<Self> {
        // A named fetch route or an encrypted document cannot be silently
        // interpreted as a download through the mixed listener.
        ensure!(
            string(fields, "proxy")?.is_empty() && string(fields, "age-secret-key")?.is_empty(),
            INVALID
        );
        let path = string(fields, "path")?;
        let interval = number(fields, "interval")?;
        let size = number(fields, "size-limit")?;
        let limit = if size == 0 {
            LIMIT
        } else {
            size.min(LIMIT as u64) as usize
        };
        let (url, remote) = match string(fields, "type")? {
            "http" => {
                let url = string(fields, "url")?;
                let request = ProviderRequest::new(url, ua, fields.get("header"), limit)?;
                (Some(url), Some(request))
            }
            "file" => {
                ensure!(
                    string(fields, "url")?.is_empty() && !fields.contains_key("header"),
                    INVALID
                );
                (None, None)
            }
            _ => anyhow::bail!(INVALID),
        };
        let source = Source {
            profile,
            cache: Cache::new(dir, path, url)?,
            remote,
            limit,
        };
        Ok(Self {
            source: Arc::new(source),
            interval,
            updated: None,
            digest: None,
            cost: 0,
            attempted: None,
            retry: false,
        })
    }

    fn initial(&mut self, fallback: Option<Value>) -> Result<Value> {
        // Startup and validation never start a download. Always prefer the
        // same successfully parsed user cache that ordinary Mihomo reads.
        let Some(file) = self.source.cache.read(self.source.limit)? else {
            return fallback.context(MISSING);
        };
        let payload = provider_payload(&file.bytes)?;
        self.updated = Some(file.modified);
        self.cost = cost(&payload, file.bytes.len())?;
        self.digest = Some(jetclash_updates::digest(&file.bytes));
        Ok(payload)
    }

    fn due(&self, now: Timestamp) -> bool {
        if self.retry
            && self
                .attempted
                .is_some_and(|last| last.elapsed() < Duration::from_secs(30))
        {
            return false;
        }
        if self.source.remote.is_none() {
            // Metadata polling only. Content is read on the I/O pool.
            return self.source.cache.modified(self.source.limit).ok() != self.updated;
        }
        self.interval > 0
            && self.updated.is_none_or(|time| {
                let age = now.as_second().saturating_sub(time.as_second());
                age < 0 || age as u64 >= self.interval
            })
    }
}

impl Feeds {
    pub(super) fn prepare(
        doc: &mut Value,
        dir: &Path,
        profile: Uuid,
        old: Option<&Plan>,
    ) -> Result<Self> {
        // Rule providers can use Mihomo's own private HTTPS cache. The
        // desktop cache path must never cross to the service account.
        if let Some(rules) = doc.get_mut("rule-providers").and_then(Value::as_object_mut) {
            for rule in rules.values_mut().filter(|v| v["type"] == "http") {
                if let Some(row) = rule.as_object_mut() {
                    row.shift_remove("path");
                }
            }
        }
        let mut feeds = Self::default();
        let ua = doc["global-ua"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| format!("clash.meta/{}", jetclash_updates::BUNDLED));
        let Some(rows) = doc.get_mut("proxy-providers") else {
            return Ok(feeds);
        };
        let mut paths = HashSet::new();
        let mut budget = TOTAL;
        for (name, row) in rows.as_object_mut().context(INVALID)? {
            if row["type"] == "inline" {
                continue;
            }
            ensure!(feeds.0.len() < MAX_FEEDS && !name.is_empty(), INVALID);
            let fields = row.as_object_mut().context(INVALID)?;
            let mut feed =
                Feed::parse(fields, dir, profile, &ua).map_err(|_| anyhow::anyhow!(INVALID))?;
            ensure!(paths.insert(feed.source.cache.key()), INVALID);
            let fallback = fields.shift_remove("payload");
            let payload = if let Some((previous, doc)) = old
                .and_then(|plan| Some((plan.feeds.0.get(name)?, plan.hosted.as_deref()?)))
                .filter(|(previous, _)| previous.source == feed.source)
            {
                // Recompiling unrelated settings must not import a file
                // change outside the checked provider update transaction.
                let old_payload = &doc["proxy-providers"][name]["payload"];
                if previous.digest.is_some() || fallback.as_ref() == Some(old_payload) {
                    feed = Feed {
                        interval: feed.interval,
                        ..previous.clone()
                    };
                    old_payload.clone()
                } else {
                    // A fallback is part of the editable profile. Reuse only
                    // a matching snapshot. A different fallback also starts
                    // a new source identity for pending transfers.
                    fallback.context(MISSING)?
                }
            } else {
                feed.initial(fallback)?
            };
            Policy::check_payload(&payload)?;
            if feed.cost == 0 {
                feed.cost = cost(&payload, 0)?;
            }
            budget = budget.checked_sub(feed.cost).context(INVALID)?;
            for key in [
                "url",
                "path",
                "header",
                "proxy",
                "age-secret-key",
                "size-limit",
                "interval",
            ] {
                fields.shift_remove(key);
            }
            fields.insert("type".into(), "inline".into());
            fields.insert("payload".into(), payload);
            feeds.0.insert(name.to_owned(), feed);
        }
        Ok(feeds)
    }

    pub(super) fn verify(&self, api: &Controller, doc: Option<&Value>) -> Result<()> {
        self.verify_after(api, doc, None)
    }

    // v1.19.35 assigns every newly constructed outbound a fresh UUID, even
    // when its name and type survive a change to its server or credentials.
    // Compare across the same serialized reload, including any rollback.
    pub(super) fn before_reload(
        &self,
        api: &Controller,
        next: &Self,
    ) -> Result<Option<HashSet<Uuid>>> {
        if self.0.is_empty() && next.0.is_empty() {
            return Ok(None);
        }
        Ok(Some(api.inline_proxy_providers()?.ids))
    }

    pub(super) fn verify_after(
        &self,
        api: &Controller,
        doc: Option<&Value>,
        previous: Option<&HashSet<Uuid>>,
    ) -> Result<()> {
        if self.0.is_empty() && previous.is_none() {
            return Ok(());
        }
        let rows = &doc.context(INVALID)?["proxy-providers"];
        let loaded = api.inline_proxy_providers()?;
        ensure!(
            previous.is_none_or(|old| old.is_disjoint(&loaded.ids))
                && loaded.names.len() == rows.as_object().map_or(0, Map::len)
                && loaded
                    .names
                    .keys()
                    .all(|name| rows[name]["type"] == "inline")
                && self.0.keys().all(|name| loaded
                    .names
                    .get(name)
                    .is_some_and(|nodes| matches_nodes(&rows[name], nodes))),
            INVALID
        );
        Ok(())
    }

    fn describe(&self, rows: &mut [Provider]) {
        for row in rows
            .iter_mut()
            .filter(|row| !row.rules && row.kind.eq_ignore_ascii_case("inline"))
        {
            if let Some(feed) = self.0.get(&row.name) {
                row.kind = if feed.source.remote.is_some() {
                    "HTTP"
                } else {
                    "File"
                }
                .into();
                row.updated = feed.updated.map(|t| format!("{t:.0}")).unwrap_or_default();
            }
        }
    }

    fn due(&self, now: Timestamp) -> Vec<String> {
        // Prioritize feeds that have waited the longest. A few short
        // intervals must not permanently starve a later provider.
        let mut due: Vec<_> = self.0.iter().filter(|(_, feed)| feed.due(now)).collect();
        due.sort_by_key(|(_, feed)| feed.attempted);
        due.into_iter()
            .take(4)
            .map(|(name, _)| name.clone())
            .collect()
    }

    fn attempted(&mut self, batch: &Feeds) -> Result<()> {
        for (name, previous) in &batch.0 {
            let feed = self.0.get(name).context(STALE)?;
            ensure!(
                Arc::ptr_eq(&feed.source, &previous.source) && feed.digest == previous.digest,
                STALE
            );
        }
        let now = Instant::now();
        for name in batch.0.keys() {
            let feed = self.0.get_mut(name).context(STALE)?;
            feed.attempted = Some(now);
            feed.retry = true;
        }
        Ok(())
    }
}

impl ProviderTransfers {
    pub(crate) fn fetch(&mut self, name: &str, cancelled: &dyn Fn() -> bool) -> Result<()> {
        let cancelled = || cancelled() || self.access.as_ref().is_some_and(|a| !a.alive());
        ensure!(!cancelled(), STALE);
        let source = &self.feeds.0.get(name).context(STALE)?.source;
        let (bytes, updated) = if let Some(request) = &source.remote {
            ensure!(self.access.is_some(), STALE);
            (request.fetch(self.port, &cancelled)?, Timestamp::now())
        } else {
            let file = source.cache.read(source.limit)?.context(MISSING)?;
            (file.bytes, file.modified)
        };
        ensure!(!cancelled(), STALE);
        let payload = provider_payload(&bytes)?;
        Policy::check_payload(&payload)?;
        let cost = cost(&payload, bytes.len())?;
        ensure!(!cancelled(), STALE);
        self.budget = self.budget.checked_sub(cost).context(INVALID)?;
        self.updates.insert(
            name.to_owned(),
            Update {
                bytes,
                payload,
                updated,
                cost,
            },
        );
        Ok(())
    }

    pub(crate) fn completed(&self) -> impl Iterator<Item = &String> {
        self.updates.keys()
    }

    fn prepare(self, next: &mut Plan) -> Result<Vec<WriteBack>> {
        let mut writes = Vec::new();
        let doc = Arc::make_mut(next.hosted.as_mut().context(STALE)?);
        for (name, update) in self.updates {
            let feed = next.feeds.0.get_mut(&name).context(STALE)?;
            let previous = self.feeds.0.get(&name).context(STALE)?;
            ensure!(
                Arc::ptr_eq(&feed.source, &previous.source) && feed.digest == previous.digest,
                STALE
            );
            let digest = jetclash_updates::digest(&update.bytes);
            feed.cost = update.cost;
            if feed.source.remote.is_some() {
                let pending = Contents {
                    bytes: update.bytes,
                    modified: update.updated,
                };
                writes.push(WriteBack::new(
                    &feed.source.cache,
                    feed.digest.as_deref(),
                    pending,
                )?);
            } else {
                let current = feed
                    .source
                    .cache
                    .read(feed.source.limit)?
                    .context(MISSING)?;
                ensure!(
                    current.modified == update.updated && current.bytes == update.bytes,
                    STALE
                );
            }
            doc["proxy-providers"][&name]["payload"] = update.payload;
            feed.updated = Some(update.updated);
            feed.digest = Some(digest);
            feed.retry = false;
        }
        // A small batch can increase the total beyond the startup limit.
        // Reject it here so the same profile remains usable after restart.
        let mut budget = TOTAL;
        for feed in next.feeds.0.values() {
            budget = budget.checked_sub(feed.cost).context(INVALID)?;
        }
        Ok(writes)
    }
}

impl Mihomo {
    pub(crate) fn describe_providers(&self, rows: &mut [Provider]) {
        if let Some(live) = &self.live {
            live.plan.feeds.describe(rows);
        }
    }

    pub(crate) fn due_providers(&self) -> Vec<String> {
        let Some(live) = &self.live else {
            return vec![];
        };
        if live.plan.feeds.0.is_empty() || !self.status().tun {
            return vec![];
        }
        live.plan.feeds.due(Timestamp::now())
    }

    pub(crate) fn provider_transfers(&self, names: &[String]) -> Option<ProviderTransfers> {
        let live = self.live.as_ref()?;
        live.plan.hosted.as_ref()?;
        let mut feeds = Feeds::default();
        for name in names {
            if let Some(feed) = live.plan.feeds.0.get(name) {
                feeds.0.insert(name.clone(), feed.clone());
            }
        }
        let access = match &live.process {
            Process::Service(access)
                if feeds.0.values().any(|feed| feed.source.remote.is_some()) =>
            {
                Some(access.clone())
            }
            _ => None,
        };
        Some(ProviderTransfers {
            instance: live.instance,
            port: live.plan.endpoints.mixed,
            access,
            feeds,
            updates: Default::default(),
            budget: TOTAL,
        })
    }

    /// A completed batch gets one hot reload, preserving live selector pins
    /// and the original adapter identity. No downloader can change a plan.
    pub(crate) fn apply_providers(&mut self, transfers: ProviderTransfers) -> Result<bool> {
        self.check_alive()?;
        ensure!(self.status().tun, STALE);
        let live = self.live.as_mut().context(STALE)?;
        ensure!(
            live.instance == transfers.instance
                && live.plan.hosted.is_some()
                && live.plan.endpoints.mixed == transfers.port,
            STALE
        );
        // Start the failure cooldown on completion, even for a slow timeout
        // or a subsequent transaction rollback. Successful entries clear it.
        live.plan.feeds.attempted(&transfers.feeds)?;
        if transfers.updates.is_empty() {
            return Ok(false);
        }
        let prev = live.plan.clone();
        let mut next = prev.clone();
        let writes = transfers.prepare(&mut next)?;
        if prev.hosted == next.hosted {
            live.verify_tunnel_for_reload()?;
            next.feeds.verify(&live.api, next.hosted.as_deref())?;
            WriteBack::publish(&writes)?;
            live.plan.feeds = next.feeds;
            return Ok(false);
        }
        // Validator diagnostics may contain parts of a provider's document.
        next.validate().map_err(|_| anyhow::anyhow!(INVALID))?;
        self.transition(
            prev,
            next,
            false,
            Replay::Exact,
            || Ok(()),
            || WriteBack::publish(&writes),
        )?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
