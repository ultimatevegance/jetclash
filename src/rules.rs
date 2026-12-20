//! Optional, local rule overlays. Each snapshot is validated on receipt and
//! when reopening a saved state. Refreshing a subscription leaves it intact.
mod catalog;
pub mod coverage;
pub mod impact;
mod targets;
#[cfg(test)]
mod tests;
pub use catalog::{Behavior, CATALOG, Publisher, Source, source};

use crate::{
    data::State,
    runtime::config::{Endpoints, compile},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use ureq::http::{Response, StatusCode, header};

const LIMIT: usize = 16 << 20;
const MAX_ENTRIES: usize = 500_000;
const INVALID: &str = "规则集格式无效，已取消导入 · Invalid rule set. Import cancelled.";
const TOO_LARGE: &str = "规则集超过大小或条数限制 · Rule set exceeds the size or entry limit";
const UNAVAILABLE: &str =
    "无法下载规则集，请检查下载路径 · Cannot download the rule set. Check the download route.";
const CANCELLED: &str = "操作已取消 · Cancelled";
pub(crate) const DIRECTORY: &str = "jetclash-rules";

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Stored {
    source: String,
    downloaded: u64,
    sha256: String,
    // Keep the exact response including upstream attribution. Change neither
    // the profile YAML nor the policy when writing out the local provider.
    body: String,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(try_from = "Stored")]
pub struct Snapshot {
    #[serde(flatten)]
    raw: Stored,
    #[serde(skip)]
    count: usize,
}

fn valid_domain(domain: &str) -> bool {
    let name = domain
        .strip_prefix("+.")
        .or_else(|| domain.strip_prefix('.'))
        .unwrap_or(domain);
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        })
}

fn valid_cidr(cidr: &str) -> bool {
    let Some((address, prefix)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(ip), Ok(bits)) = (address.parse::<IpAddr>(), prefix.parse::<u8>()) else {
        return false;
    };
    // None of the curated IP lists needs a default route.
    bits != 0 && prefix == bits.to_string() && bits <= if ip.is_ipv4() { 32 } else { 128 }
}

fn valid_process(value: &str) -> bool {
    value.strip_prefix("PROCESS-NAME,").is_some_and(|name| {
        !name.is_empty()
            && name.len() <= 255
            && name.trim() == name
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_%. ".contains(&b))
    })
}

// The upstream YAML files use a small subset: one payload and one plain or
// quoted scalar per line. Parsing only this grammar avoids tag/alias expansion,
// nested rules, arbitrary provider options, and policy injection.
fn entries<'a>(source: &Source, body: &'a str) -> impl Iterator<Item = Result<&'a str>> {
    let yaml = source.publisher == Publisher::Loyalsoldier;
    let mut lines = body
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let invalid_header = yaml && lines.next() != Some("payload:");
    lines.map(move |line| {
        ensure!(!invalid_header, INVALID);
        if !yaml {
            return Ok(line);
        }
        let value = line.strip_prefix("- ").context(INVALID)?.trim();
        if let Some(quote @ ('\'' | '"')) = value.chars().next() {
            return value[1..].strip_suffix(quote).context(INVALID);
        }
        Ok(value)
    })
}

impl TryFrom<Stored> for Snapshot {
    type Error = anyhow::Error;
    fn try_from(raw: Stored) -> Result<Self> {
        ensure!(raw.body.len() <= LIMIT, TOO_LARGE);
        ensure!(
            raw.sha256 == jetclash_updates::digest(raw.body.as_bytes()),
            "本地规则集校验失败 · Rule set checksum mismatch"
        );
        Self::validated(raw)
    }
}

impl Snapshot {
    fn validated(raw: Stored) -> Result<Self> {
        let source = source(&raw.source).context(INVALID)?;
        let mut count = 0;
        let mut has_domain = false;
        for line in entries(source, &raw.body) {
            let value = line?;
            let valid = match source.behavior {
                Behavior::Domain => {
                    has_domain |= value.contains('.');
                    valid_domain(value)
                }
                Behavior::Cidr => valid_cidr(value),
                Behavior::Process => valid_process(value),
            };
            ensure!(valid, INVALID);
            count += 1;
            ensure!(count <= MAX_ENTRIES, TOO_LARGE);
        }
        ensure!(
            count > 0 && (source.behavior != Behavior::Domain || has_domain),
            INVALID
        );
        Ok(Self { raw, count })
    }

    fn parse(source: &Source, bytes: Vec<u8>) -> Result<Self> {
        ensure!(bytes.len() <= LIMIT, TOO_LARGE);
        let raw = Stored {
            source: source.id.into(),
            downloaded: crate::data::now(),
            sha256: jetclash_updates::digest(&bytes),
            body: String::from_utf8(bytes).map_err(|_| anyhow::anyhow!(INVALID))?,
        };
        Self::validated(raw)
    }
    pub fn source(&self) -> &'static Source {
        source(&self.raw.source).expect("validated catalog entry")
    }
    pub fn downloaded(&self) -> u64 {
        self.raw.downloaded
    }
    pub fn sha256(&self) -> &str {
        &self.raw.sha256
    }
    /// A provider name is visible in rule hits and in the controller API.
    /// A snapshot version in the name makes equal-sized replacements distinct.
    pub fn provider(&self) -> String {
        format!("{}-{}", self.source().provider(), &self.sha256()[..16])
    }
    pub fn count(&self) -> usize {
        self.count
    }
    pub fn bytes(&self) -> usize {
        self.raw.body.len()
    }
    pub fn sample(&self) -> impl Iterator<Item = &str> {
        entries(self.source(), &self.raw.body).take(8).flatten()
    }
    fn filename(&self) -> String {
        format!("{DIRECTORY}/{}-{}.list", self.source().id, self.sha256())
    }

    fn provider_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(self.bytes() + 1);
        for line in entries(self.source(), &self.raw.body) {
            bytes.extend_from_slice(line?.as_bytes());
            bytes.push(b'\n');
        }
        Ok(bytes)
    }
}

/// No environment proxy, cookies, credentials, arbitrary feeds or redirects.
/// A selected Mihomo listener is mandatory for the entire proxied transfer.
pub(crate) fn fetch(
    source: &'static Source,
    port: Option<u16>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Snapshot> {
    ensure!(!cancelled(), CANCELLED);
    #[cfg(all(debug_assertions, feature = "ui-driver"))]
    if std::env::var_os("GPUI_KIT_DRIVER").is_some() {
        // Never issue public requests during the native automation run.
        let fixture: &[u8] = match source.id {
            "github" => b"+.example.invalid\napi.example.invalid\n",
            "lan" => b"payload:\n  - 127.0.0.1/32\n",
            _ => anyhow::bail!(UNAVAILABLE),
        };
        for _ in 0..9 {
            std::thread::sleep(Duration::from_millis(50));
            ensure!(!cancelled(), CANCELLED);
        }
        return Snapshot::parse(source, fixture.to_vec());
    }
    let proxy = port
        .map(|port| {
            ensure!(port != 0, UNAVAILABLE);
            ureq::Proxy::new(&format!("http://127.0.0.1:{port}")).context(UNAVAILABLE)
        })
        .transpose()?;
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .proxy(proxy)
        .timeout_connect(Some(Duration::from_secs(8)))
        .timeout_resolve(Some(Duration::from_secs(8)))
        .timeout_per_read(Some(Duration::from_secs(10)))
        .timeout_global(Some(Duration::from_secs(40)))
        .build()
        .into();
    let response = agent
        .get(source.url())
        .header(
            "User-Agent",
            concat!("JetClash/", env!("CARGO_PKG_VERSION")),
        )
        .header("Accept-Encoding", "identity")
        .call()
        .map_err(|_| anyhow::anyhow!(UNAVAILABLE))?;
    read_snapshot(source, response, cancelled)
}

fn read_snapshot(
    source: &'static Source,
    mut response: Response<ureq::Body>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Snapshot> {
    // A range can end on a line boundary and pass both parsing and the
    // Content-Length check while omitting the rest of the list.
    ensure!(
        response.status() == StatusCode::OK
            && !response.headers().contains_key(header::CONTENT_RANGE),
        UNAVAILABLE
    );
    let length = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .map(|v| {
            v.to_str()
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .context(INVALID)
        })
        .transpose()?;
    ensure!(length.is_none_or(|length| length <= LIMIT), TOO_LARGE);
    let mut bytes = Vec::with_capacity(length.unwrap_or(0));
    let mut reader = response.body_mut().as_reader();
    let mut buffer = [0_u8; 32768];
    loop {
        ensure!(!cancelled(), CANCELLED);
        let count = reader
            .read(&mut buffer)
            .map_err(|_| anyhow::anyhow!(UNAVAILABLE))?;
        if count == 0 {
            break;
        }
        ensure!(bytes.len() + count <= LIMIT, TOO_LARGE);
        bytes.extend_from_slice(&buffer[..count]);
    }
    ensure!(
        length.is_none_or(|length| length == bytes.len()),
        UNAVAILABLE
    );
    ensure!(!cancelled(), CANCELLED);
    Snapshot::parse(source, bytes)
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Placement {
    First,
    #[default]
    BeforeMatch,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub snapshot: Arc<Snapshot>,
    pub target: String,
    pub placement: Placement,
    pub enabled: bool,
}

impl Binding {
    pub fn source(&self) -> &'static Source {
        self.snapshot.source()
    }
    pub fn rule(&self) -> String {
        let suffix = if self.source().behavior == Behavior::Cidr {
            ",no-resolve"
        } else {
            ""
        };
        format!(
            "RULE-SET,{},{target}{suffix}",
            self.snapshot.provider(),
            target = self.target
        )
    }
}

pub fn valid_target(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= 1024
        && target.trim() == target
        && !target.contains([',', '\u{2028}', '\u{2029}'])
        && !target.contains(char::is_control)
}

pub(crate) fn validate(storage: &[Binding]) -> Result<()> {
    let mut ids = HashSet::new();
    ensure!(
        storage
            .iter()
            .all(|row| ids.insert(row.source().id) && valid_target(&row.target)),
        "规则集重复或策略无效 · Duplicate rule set or invalid policy"
    );
    Ok(())
}

fn fallback_index(rules: &[Value]) -> usize {
    rules
        .iter()
        .position(|v| {
            v.as_str()
                .and_then(|line| line.split_once(','))
                .is_some_and(|(kind, _)| {
                    kind.trim().eq_ignore_ascii_case("MATCH")
                        || kind.trim().eq_ignore_ascii_case("FINAL")
                })
        })
        .unwrap_or(rules.len())
}

/// Compute the insertion point and policy choices from the same enhanced
/// configuration as the runtime, even while the core is stopped. Only small,
/// non-secret fields cross from the parser to the UI.
pub struct Layout {
    pub groups: Vec<String>,
    pub before_match: usize,
    pub total: usize,
    pub conflicts: HashSet<&'static str>,
    digest: String,
}

fn preview_endpoints(state: &State) -> Endpoints {
    Endpoints {
        mixed: state.network.mixed_port,
        controller: 0,
        secret: String::new(),
    }
}

/// A global edit must not strand a rule set on an inactive profile whose
/// editor can only be reached after successful activation.
pub(crate) fn check_inactive(state: &State) -> Result<()> {
    let endpoints = preview_endpoints(state);
    for (index, profile) in state.profiles.iter().enumerate() {
        if profile.id != state.active && profile.rule_library.iter().any(|b| b.enabled) {
            compile(state, profile, &endpoints)
                .with_context(|| format!("Profile #{}", index + 1))?;
        }
    }
    Ok(())
}

/// A background refresh of an unrelated feed or a new usage counter doesn't
/// change the preview. Restoring a backup replaces the YAML allocation.
pub fn same_context(before: &State, after: &State) -> bool {
    let (old, new) = (before.active(), after.active());
    old.id == new.id
        && Arc::ptr_eq(&old.yaml, &new.yaml)
        && old.name == new.name
        && old.source.as_ref().map(|s| &s.url) == new.source.as_ref().map(|s| &s.url)
        && old.enhancement == new.enhancement
        && old.dns_override == new.dns_override
        && old.chain == new.chain
        && old.rule_library == new.rule_library
        && before.global == after.global
        && before.network == after.network
}

#[derive(Clone)]
pub struct Approval {
    digest: String,
    // Undoing a first install has no previous enabled line to check. The
    // profile rules must still be the ones reviewed before that install.
    focus: Option<(usize, String)>,
}

impl Approval {
    /// Enhancement scripts may depend on the time. Compare the actual
    /// compiled document with the preview, including pre-existing exceptions.
    pub(crate) fn check(&self, config: &Value) -> Result<()> {
        let rules = config["rules"].as_array().map_or(&[][..], Vec::as_slice);
        let base: Vec<_> = rules
            .iter()
            .filter(|rule| rule.as_str().and_then(managed_route).is_none())
            .collect();
        ensure!(
            self.focus.as_ref().is_none_or(|(line, expected)| {
                line.checked_sub(1)
                    .and_then(|i| rules.get(i))
                    .and_then(Value::as_str)
                    == Some(expected)
            }) && self.digest == jetclash_updates::digest(&serde_json::to_vec(&base)?),
            "设置已更改，请重新确认 · State changed; confirm again"
        );
        Ok(())
    }
}

impl Layout {
    pub fn from_state(state: &State) -> Result<Self> {
        let mut profile = state.active().clone();
        profile.rule_library.clear();
        let config = compile(state, &profile, &preview_endpoints(state))?;
        let mut seen = HashSet::from(["DIRECT", "REJECT"]);
        let mut groups = vec!["DIRECT".to_string(), "REJECT".to_string()];
        if let Some(rows) = config["proxy-groups"].as_array() {
            groups.extend(
                rows.iter()
                    .filter_map(|g| g["name"].as_str())
                    .filter(|name| valid_target(name) && seen.insert(name))
                    .map(str::to_owned),
            );
        }
        let rules = config["rules"].as_array().map_or(&[][..], Vec::as_slice);
        let conflicts = CATALOG
            .iter()
            .filter(|s| config["rule-providers"].get(s.provider()).is_some())
            .map(|s| s.id)
            .collect();
        Ok(Self {
            groups,
            before_match: fallback_index(rules),
            total: rules.len(),
            conflicts,
            digest: jetclash_updates::digest(&serde_json::to_vec(rules)?),
        })
    }

    pub fn approve(&self, binding: &Binding, line: usize) -> Approval {
        Approval {
            digest: self.digest.clone(),
            focus: Some((line, binding.rule())),
        }
    }

    pub(crate) fn review(&self, rows: &[Binding], id: &str) -> Approval {
        let mut top = 0;
        let mut end = self.before_match
            + rows
                .iter()
                .filter(|b| b.enabled && b.placement == Placement::First)
                .count();
        for row in rows.iter().filter(|b| b.enabled) {
            let index = match row.placement {
                Placement::First => &mut top,
                Placement::BeforeMatch => &mut end,
            };
            *index += 1;
            if row.source().id == id {
                return self.approve(row, *index);
            }
        }
        Approval {
            digest: self.digest.clone(),
            focus: None,
        }
    }
}

pub(crate) fn inject(map: &mut Map<String, Value>, bindings: &[Binding]) -> Result<()> {
    if let Some(providers) = map.get("rule-providers").and_then(Value::as_object) {
        ensure!(
            !providers.keys().any(|name| managed(name)),
            "规则库和配置中的规则集重名 · Rule library provider name conflict"
        );
    }
    if !bindings.iter().any(|b| b.enabled) {
        return Ok(());
    }
    validate(bindings)?;
    let mut first = Vec::new();
    let mut fallback = Vec::new();
    for binding in bindings.iter().filter(|b| b.enabled) {
        let target = binding.target.as_str();
        ensure!(
            matches!(target, "DIRECT" | "REJECT")
                || map
                    .get("proxy-groups")
                    .and_then(Value::as_array)
                    .is_some_and(|groups| groups
                        .iter()
                        .any(|g| g["name"].as_str() == Some(target))),
            "规则库绑定的代理组不存在，请重新选择 · The rule library policy group is missing. Choose another group."
        );
        let source = binding.source();
        let provider = binding.snapshot.provider();
        let providers = map
            .entry("rule-providers")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .context(INVALID)?;
        ensure!(
            !providers.contains_key(&source.provider()),
            "规则库和配置中的规则集重名 · Rule library provider name conflict"
        );
        providers.insert(
            provider,
            json!({
                "type": "file", "format": "text", "behavior": source.behavior.name(),
                "path": binding.snapshot.filename(),
            }),
        );
        let rules = match binding.placement {
            Placement::First => &mut first,
            Placement::BeforeMatch => &mut fallback,
        };
        rules.push(Value::String(binding.rule()));
    }
    let rules = map
        .entry("rules")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .context(INVALID)?;
    let split = fallback_index(rules);
    rules.splice(split..split, fallback);
    rules.splice(..0, first);
    Ok(())
}

/// Only the validated snapshot crosses into the service. A user-controlled
/// file path or a later on-disk replacement cannot change the approved set.
#[cfg(any(target_os = "macos", windows))]
pub(crate) fn inline_managed(config: &mut Value, bindings: &[Binding]) -> Result<()> {
    for binding in bindings.iter().filter(|b| b.enabled) {
        let snapshot = &binding.snapshot;
        let provider = config
            .get_mut("rule-providers")
            .and_then(|providers| providers.get_mut(snapshot.provider()))
            .context(INCOMPLETE)?;
        ensure!(
            provider["type"] == "file" && provider["path"] == snapshot.filename(),
            INCOMPLETE
        );
        let payload = entries(snapshot.source(), &snapshot.raw.body).collect::<Result<Vec<_>>>()?;
        ensure!(payload.len() == snapshot.count(), INCOMPLETE);
        *provider = json!({"type":"inline", "format":"text", "behavior":snapshot.source().behavior.name(),
            "payload":payload});
    }
    Ok(())
}

pub(crate) fn managed(name: &str) -> bool {
    name.strip_prefix("jetclash-")
        .and_then(|s| s.rsplit_once('-'))
        .is_some_and(|(id, hash)| {
            hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()) && source(id).is_some()
        })
}

fn managed_route(line: &str) -> Option<(&str, &str)> {
    let (name, rest) = line.strip_prefix("RULE-SET,")?.split_once(',')?;
    managed(name).then(|| {
        (
            name,
            rest.split_once(',').map_or(rest, |(target, _)| target),
        )
    })
}

const INCOMPLETE: &str = "内核未完整载入规则集 · The core did not load every rule";

#[derive(Clone, Default)]
pub(crate) struct RulePlan {
    files: Vec<Arc<ProviderFile>>,
    // Compiled zero-based indices include all profile, enhanced and local rules.
    routes: BTreeMap<usize, (String, String)>,
    pub(crate) count: usize,
    pub(crate) fallback: Option<Arc<str>>,
    pub(crate) targets: Arc<[String]>,
}

impl RulePlan {
    pub(crate) fn has_providers(&self) -> bool {
        !self.files.is_empty()
    }

    pub(crate) fn ensure_files(&self) -> Result<()> {
        for file in &self.files {
            file.ensure_present()?;
        }
        Ok(())
    }

    pub(crate) fn prepare(
        dir: &Path,
        bindings: &[Binding],
        old: Option<&Self>,
        config: &Value,
    ) -> Result<Self> {
        let files = stage(dir, bindings, old.map_or(&[], |plan| &plan.files[..]))?;
        let rules = config["rules"].as_array().map_or(&[][..], Vec::as_slice);
        // The sidebar and quick switcher only need this summary. Reuse the
        // final enhanced document instead of requesting /rules on every start.
        let (fallback, targets) = targets::summary(config, rules);
        let mut routes = BTreeMap::new();
        if !files.is_empty() {
            for (index, line) in rules.iter().enumerate() {
                if let Some((name, target)) = line.as_str().and_then(managed_route) {
                    routes.insert(index, (name.to_owned(), target.to_owned()));
                }
            }
        }
        ensure!(routes.len() == files.len(), INCOMPLETE);
        Ok(Self {
            files,
            routes,
            count: rules.len(),
            fallback,
            targets,
        })
    }

    pub(crate) fn verify(&self, api: &crate::controller::Controller) -> Result<()> {
        // The empty set matters on disable, removal and rollback after a
        // failed first install. Don't fetch the large routing table then.
        let counts = api.rule_counts()?;
        ensure!(self.matches_counts(&counts), INCOMPLETE);
        if self.has_providers() {
            ensure!(self.matches_routes(&api.managed_rules()?), INCOMPLETE);
        }
        Ok(())
    }

    fn matches_counts(&self, counts: &BTreeMap<String, usize>) -> bool {
        counts.keys().filter(|key| managed(key)).count() == self.files.len()
            && self
                .files
                .iter()
                .all(|file| counts.get(&file.name) == Some(&file.count))
    }

    fn matches_routes(&self, rules: &[(usize, crate::controller::Rule)]) -> bool {
        let observed = rules
            .iter()
            .map(|(index, rule)| (*index, &rule.payload, &rule.target));
        observed.eq(self
            .routes
            .iter()
            .map(|(index, (name, target))| (*index, name, target)))
    }
}

/// A live or rollback plan retains these precise immutable provider files.
/// Different versions never share a path. The authoritative copies are in
/// state.json, so portable backups work offline and need no additional files.
struct ProviderFile {
    path: PathBuf,
    name: String,
    count: usize,
    normalized_digest: String,
    snapshot: Arc<Snapshot>,
}

impl ProviderFile {
    // The upstream checksum covers comments and YAML; the file consumed by
    // Mihomo contains just the normalized entries. Verify that representation
    // when reusing a live file, even if its size and entry count are unchanged.
    fn ensure_present(&self) -> Result<()> {
        let dir = self.path.parent().context(INVALID)?;
        ensure!(
            !dir.is_symlink() && !self.path.is_symlink(),
            "Unexpected rule library link"
        );
        if let Ok(metadata) = self.path.symlink_metadata() {
            ensure!(metadata.is_file(), INVALID);
            if metadata.len() <= LIMIT as u64 + 1
                && let Ok(contents) = crate::data::read_limited(&self.path, metadata.len())
                && jetclash_updates::digest(&contents) == self.normalized_digest
            {
                return Ok(());
            }
        }
        crate::data::private_dir(dir)?;
        crate::data::atomic_write(&self.path, &self.snapshot.provider_bytes()?)
    }
}

impl Drop for ProviderFile {
    fn drop(&mut self) {
        if self
            .path
            .parent()
            .is_some_and(|parent| !parent.is_symlink())
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn stage(
    dir: &Path,
    bindings: &[Binding],
    old: &[Arc<ProviderFile>],
) -> Result<Vec<Arc<ProviderFile>>> {
    let mut result = Vec::new();
    let folder = dir.join(DIRECTORY);
    for binding in bindings.iter().filter(|b| b.enabled) {
        ensure!(!folder.is_symlink(), "Unexpected rule library link");
        if result.is_empty() {
            crate::data::private_dir(&folder)?;
        }
        let snapshot = &binding.snapshot;
        let path = dir.join(snapshot.filename());
        ensure!(!path.is_symlink(), "Unexpected rule library link");
        if let Some(existing) = old.iter().find(|p| p.path == path) {
            existing.ensure_present()?;
            result.push(existing.clone());
            continue;
        }
        let bytes = snapshot.provider_bytes()?;
        crate::data::atomic_write(&path, &bytes)?;
        result.push(Arc::new(ProviderFile {
            path,
            name: snapshot.provider(),
            count: snapshot.count(),
            normalized_digest: jetclash_updates::digest(&bytes),
            snapshot: snapshot.clone(),
        }));
    }
    Ok(result)
}
