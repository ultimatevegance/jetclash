//! Local last readings only. Keep this file out of the settings document and
//! backups. Never dispatch a request, recover a URL or choose a route from it.
use super::*;
use jetclash::data::{TestSite, atomic_write, now, read_limited};
use jetclash::runtime::log::timestamp;
use jetclash_updates::digest;
use serde::{Deserialize, Serialize};
use std::{fs, io::ErrorKind, path::Path};

const FILE: &str = "diagnostics-v1.json";
const MAX_BYTES: u64 = 1024 * 1024;
const MAX_ROWS: usize = 512;

#[derive(Default)]
pub(super) struct Cache {
    scope: String,
    network: NetworkState,
    rows: Vec<Saved>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct NetworkState {
    system: bool,
    tun: bool,
    tun_unknown: bool,
}

impl From<&CoreStatus> for NetworkState {
    fn from(core: &CoreStatus) -> Self {
        Self {
            system: core.system,
            tun: core.tun,
            tun_unknown: core.tun_unknown,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Saved {
    scope: String,
    network: NetworkState,
    path: TestPath,
    target: Target,
    measured_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ai_batch: Option<Uuid>,
    result: Outcome,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
enum Target {
    Ip,
    Media(String),
    Ai(String),
    Site(String),
}

impl Target {
    fn batch(&self) -> bool {
        matches!(self, Self::Media(key) | Self::Site(key) if key.is_empty())
    }

    fn replaces(&self, old: &Self) -> bool {
        // An empty key records a rejected batch. Any individual result for
        // that tab supersedes the rejection, and vice versa.
        match (self, old) {
            (Self::Ip, Self::Ip) => true,
            (Self::Ai(a), Self::Ai(b)) => a == b,
            (Self::Media(a), Self::Media(b)) | (Self::Site(a), Self::Site(b)) => {
                a.is_empty() || b.is_empty() || a == b
            }
            _ => false,
        }
    }
}

// Hash the document separately to avoid copying or escaping a subscription
// into another large string. No profile, proxy name or test-site URL is saved.
fn scope(state: &State) -> String {
    let profile = state.active();
    let context = (
        profile.id,
        digest(profile.yaml.as_bytes()),
        profile.source.as_ref().map(|source| &source.url),
        &profile.enhancement,
        &profile.rule_library,
        &state.global,
        state.network.mode,
        &profile.selected,
        &profile.chain,
    );
    digest(&serde_json::to_vec(&context).expect("serializable route identity"))
}

fn site_key(id: &str, url: &str) -> String {
    // TestSite::valid_id rejects control characters, including the separator.
    digest(format!("{id}\0{url}").as_bytes())
}

pub(super) fn display_time(at: u64) -> String {
    timestamp(at, "%m-%d %H:%M:%S")
}

impl Saved {
    fn reading(&self, sites: &HashMap<String, &TestSite>) -> Option<Arc<Reading>> {
        let rejected = matches!(self.result, Outcome::Rejected(_));
        let (kind, key, name, site_url) = match &self.target {
            Target::Ai(key) => {
                let target = checks::Target::all().find(|t| t.id() == key)?;
                if !rejected
                    && !matches!(&self.result, Outcome::Ai(row) if row.target == target && row.valid())
                {
                    return None;
                }
                (Some(Tab::Ai), key.clone(), key.clone(), None)
            }
            Target::Ip => {
                if !rejected
                    && !matches!(&self.result, Outcome::Address(ip)
                    if ip.ip.parse::<std::net::IpAddr>().is_ok())
                {
                    return None;
                }
                (None, String::new(), String::new(), None)
            }
            Target::Media(id) => {
                if !(self.target.batch() && rejected)
                    && (!jetclash_diagnostics::media_targets().any(|(key, _)| key == id)
                        || (!rejected
                            && !matches!(&self.result, Outcome::Media(c) if &c.name == id)))
                {
                    return None;
                }
                (Some(Tab::Media), id.clone(), id.clone(), None)
            }
            Target::Site(_) if self.target.batch() && rejected => {
                (Some(Tab::Sites), String::new(), String::new(), None)
            }
            Target::Site(key) => {
                if !matches!(
                    self.result,
                    Outcome::Site(_) | Outcome::Failed(_) | Outcome::Rejected(_)
                ) {
                    return None;
                }
                let site = sites.get(key)?;
                (
                    Some(Tab::Sites),
                    site.id.clone(),
                    site.name.clone(),
                    Some(site.url.clone()),
                )
            }
        };
        Some(Arc::new(Reading {
            kind,
            key,
            name,
            site_url,
            path: self.path,
            measured_at: self.measured_at,
            ai_batch: self.ai_batch,
            time: display_time(self.measured_at),
            result: self.result.clone(),
        }))
    }
}

impl Cache {
    fn load(root: &Path) -> Option<Vec<Saved>> {
        let file = root.join(FILE);
        if !file.symlink_metadata().ok()?.is_file() {
            return None;
        }
        let data = read_limited(&file, MAX_BYTES).ok()?;
        let rows: Vec<Saved> = serde_json::from_slice(&data).ok()?;
        let clock = now();
        (rows.len() <= MAX_ROWS
            && rows.iter().all(|row| {
                (1..=clock).contains(&row.measured_at)
                    && !matches!(
                        row.path,
                        TestPath::Mihomo(Some(0)) | TestPath::Auto(Some(0))
                    )
            }))
        .then_some(rows)
    }

    pub(super) fn remember(&mut self, reading: &Reading) {
        let target = match reading.kind {
            None => Target::Ip,
            Some(Tab::Media) => Target::Media(reading.key.clone()),
            Some(Tab::Ai) => Target::Ai(reading.key.clone()),
            Some(Tab::Sites) => Target::Site(
                reading
                    .site_url
                    .as_ref()
                    .map_or_else(String::new, |url| site_key(&reading.key, url)),
            ),
            Some(Tab::History) => unreachable!("history is read-only"),
        };
        self.rows.retain(|row| {
            row.scope != self.scope
                || row.network != self.network
                || row.path != reading.path
                || !target.replaces(&row.target)
        });
        // Worker rejections can include configuration or system error text.
        // Keep their failure state without storing arbitrary descriptions.
        let result = match &reading.result {
            Outcome::Rejected(_) => Outcome::Rejected("Route unconfirmed".into()),
            other => other.clone(),
        };
        self.rows.push(Saved {
            scope: self.scope.clone(),
            network: self.network,
            path: reading.path,
            target,
            measured_at: reading.measured_at,
            ai_batch: reading.ai_batch,
            result,
        });
        if self.rows.len() > MAX_ROWS {
            self.rows.remove(0);
        }
    }

    fn save(&self, root: &Path) -> anyhow::Result<()> {
        let bytes = serde_json::to_vec(&self.rows)?;
        anyhow::ensure!(
            bytes.len() as u64 <= MAX_BYTES,
            "diagnostic snapshot too large"
        );
        atomic_write(&root.join(FILE), &bytes)
    }
}

impl Diagnostics {
    pub(in crate::ui) fn load(root: &Path, state: &State) -> Self {
        let mut tests = Self::default();
        tests.cache.rows = Cache::load(root).unwrap_or_default();
        tests.cache.scope = scope(state);
        tests.restore(state, true);
        tests
    }

    fn restore(&mut self, state: &State, startup: bool) {
        let sites = state
            .preferences
            .test_sites
            .iter()
            .map(|site| (site_key(&site.id, &site.url), site))
            .collect();
        self.latest.clear();
        for row in &self.cache.rows {
            if row.scope != self.cache.scope {
                continue;
            }
            if let Some(reading) = row.reading(&sites) {
                if startup {
                    self.history.push_front(reading.clone());
                    self.history.truncate(HISTORY_LIMIT);
                }
                if row.network == self.cache.network {
                    self.latest.push(reading);
                }
            }
        }
    }

    pub(in crate::ui) fn route_changed(
        &mut self,
        state: &State,
        core: &CoreStatus,
        profile_changed: bool,
    ) {
        if profile_changed {
            self.cache.scope = scope(state);
        }
        self.cache.network = core.into();
        self.restore(state, false);
    }

    pub(in crate::ui) fn save(&self, root: &Path) -> anyhow::Result<()> {
        self.cache.save(root)
    }

    fn clear(&mut self, root: &Path) -> bool {
        self.confirming_clear = false;
        self.issues_only = false;
        self.cache.rows.clear();
        self.latest.clear();
        self.history.clear();
        match fs::remove_file(root.join(FILE)) {
            Ok(()) => true,
            Err(error) => error.kind() == ErrorKind::NotFound,
        }
    }
}

impl JetClash {
    pub(super) fn clear_controls(&self, actions: Div, p: Palette, cx: &Context<Self>) -> Div {
        if self.testing
            || self
                .probes
                .values()
                .any(|probe| matches!(probe, Probe::Via(..)))
        {
            return actions.child(progress(p));
        }
        if !self.diagnostics.confirming_clear {
            return actions.child(link("clear-tests", t("Clear test results"), p).on_click(
                cx.listener(|app, _, _, cx| {
                    app.diagnostics.confirming_clear = true;
                    cx.notify();
                }),
            ));
        }
        actions
            .max_w_full()
            .flex_wrap()
            .child(text(
                t("Clear saved diagnostics and node delays?"),
                13.,
                p.dim,
            ))
            .child(
                link("cancel-clear-tests", t("Cancel"), p).on_click(cx.listener(
                    |app, _, _, cx| {
                        app.diagnostics.confirming_clear = false;
                        cx.notify();
                    },
                )),
            )
            .child(
                danger("confirm-clear-tests", t("Clear test results"), None, p).on_click(
                    cx.listener(|app, _, _, cx| {
                        let cleared = app.diagnostics.clear(&app.root);
                        if !app.clear_delay_results() || !cleared {
                            app.notify(t("Could not clear test results.").into(), true, cx);
                        }
                        app.sync_desktop(cx);
                        cx.notify();
                    }),
                ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Check, CoreStatus, Diagnostic, Diagnostics, Event, FILE, HashMap, IpInfo, MAX_BYTES, Mode,
        Outcome, Probe, State, Tab, TestPath, TestSite, Uuid, fs, results,
    };

    fn fixture() -> State {
        let mut state = State::default();
        let profile = &mut state.profiles[0];
        profile.yaml = "private-subscription".into();
        profile
            .selected
            .insert("private-group".into(), "private-node".into());
        state.preferences.test_sites = vec![TestSite {
            id: "private-id".into(),
            name: "private-name".into(),
            url: "https://private.invalid/a?token=private-key#fragment".into(),
        }];
        state
    }

    fn measure(tests: &mut Diagnostics, state: &State, path: TestPath, ms: u64) {
        let sites = &state.preferences.test_sites;
        tests.stage(Event::Sites(vec![(sites[0].id.clone(), Ok(ms))]));
        assert!(tests.finish(1, path, &Diagnostic::Sites(None, sites.clone()), None));
    }

    #[test]
    fn restart_matches_sites_by_route_id_and_url_and_uses_the_current_name() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let mut state = fixture();
        let mut tests = Diagnostics::load(root, &state);
        measure(&mut tests, &state, TestPath::Direct, 125);
        measure(&mut tests, &state, TestPath::Auto(None), 42);
        measure(&mut tests, &state, TestPath::Direct, 0);
        tests.save(root)?;
        assert!(!fs::read_to_string(root.join(FILE))?.contains("private"));
        state.preferences.test_sites[0].name = "Renamed".into();
        let restored = Diagnostics::load(root, &state);
        assert_eq!(restored.latest.len(), 2);
        assert_eq!(restored.history.len(), 2);
        assert_eq!(restored.history[0].name, "Renamed");
        assert!(matches!(restored.history[0].result, Outcome::Site(0)));
        assert!(matches!(restored.history[1].result, Outcome::Site(42)));
        assert_eq!(restored.history[1].path, TestPath::Auto(None));
        assert_eq!(
            restored.history[0].measured_at,
            tests.history[0].measured_at
        );
        let mut changed = state.clone();
        changed.preferences.test_sites[0].id.push('2');
        assert!(Diagnostics::load(root, &changed).latest.is_empty());
        state.preferences.test_sites[0].url.push('2');
        assert!(Diagnostics::load(root, &state).latest.is_empty());
        Ok(())
    }

    #[test]
    fn restore_keeps_addresses_private_and_never_crosses_configurations() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let mut state = fixture();
        let mut tests = Diagnostics::load(root, &state);
        let core = CoreStatus {
            tun: true,
            ..Default::default()
        };
        tests.route_changed(&state, &core, false);
        let path = TestPath::Auto(Some(7897));
        tests.stage(Event::Ip(IpInfo {
            ip: "2001:db8::1".into(),
            organization: "Example Network".into(),
            country_code: "JP".into(),
            city: "Tokyo".into(),
            ..Default::default()
        }));
        assert!(tests.finish(2, path, &Diagnostic::Ip, None));
        tests.save(root)?;
        state.preferences.hide_public_ip = true;
        let mut restored = Diagnostics::load(root, &state);
        assert!(restored.latest.is_empty());
        assert!(matches!(
            restored.history[0].result.displayed(true),
            Outcome::HiddenAddress
        ));
        restored.route_changed(&state, &core, false);
        assert!(matches!(&restored.latest[0].result, Outcome::Address(ip)
            if ip.organization == "Example Network" && ip.ip == "2001:db8::1"));
        assert_eq!(restored.history.len(), 1);
        for change in 0..4 {
            let mut other = state.clone();
            let profile = &mut other.profiles[0];
            match change {
                0 => profile.yaml = "other".into(),
                1 => profile.selected.clear(),
                2 => other.network.mode = Mode::Global,
                _ => {
                    profile.id = Uuid::new_v4();
                    other.active = profile.id;
                }
            }
            let mut isolated = Diagnostics::load(root, &other);
            isolated.route_changed(&other, &core, true);
            assert!(isolated.latest.is_empty() && isolated.history.is_empty());
        }
        assert!(restored.clear(root));
        assert!(restored.clear(root));
        assert!(Diagnostics::load(root, &state).history.is_empty());
        Ok(())
    }

    #[test]
    fn late_results_and_raw_route_errors_are_not_replayed() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let state = fixture();
        let mut tests = Diagnostics::load(root, &state);
        let path = TestPath::Direct;
        let test = Diagnostic::Media(None);
        let media = || {
            Event::Media(vec![Check {
                name: "Claude".into(),
                status: "ok".into(),
                region: "JP".into(),
                detail: "Region check only".into(),
            }])
        };
        tests.stage(media());
        assert!(tests.finish(1, path, &test, None));
        tests.save(root)?;
        let mut tests = Diagnostics::load(root, &state);
        assert_eq!(
            tests.latest[0].result.verdict(),
            results::Verdict::RegionOnly
        );
        assert!(tests.finish(2, path, &test, Some("private error")));
        tests.invalidate(&HashMap::from([(3, Probe::Via(path, test.clone()))]));
        tests.stage(media());
        assert!(!tests.finish(3, path, &test, None));
        tests.save(root)?;
        assert!(!fs::read_to_string(root.join(FILE))?.contains("private"));
        let restored = Diagnostics::load(root, &state);
        assert_eq!(restored.latest.len(), 1);
        assert!(restored.results(Tab::Media, path, &[]).rejected.is_some());
        Ok(())
    }

    #[test]
    fn damaged_oversize_and_future_snapshots_are_discarded_and_can_be_replaced()
    -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let state = fixture();
        let file = root.join(FILE);
        fs::write(&file, b"[{")?;
        assert!(Diagnostics::load(root, &state).latest.is_empty());
        fs::File::create(&file)?.set_len(MAX_BYTES + 1)?;
        assert!(Diagnostics::load(root, &state).latest.is_empty());
        let mut tests = Diagnostics::load(root, &state);
        measure(&mut tests, &state, TestPath::Direct, 13);
        tests.cache.rows[0].measured_at = u64::MAX;
        tests.save(root)?;
        assert!(Diagnostics::load(root, &state).latest.is_empty());
        measure(&mut tests, &state, TestPath::Direct, 21);
        tests.save(root)?;
        assert_eq!(Diagnostics::load(root, &state).latest.len(), 1);
        Ok(())
    }
}
