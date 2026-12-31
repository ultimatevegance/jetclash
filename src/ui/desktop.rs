use super::*;
use jetclash_desktop::{Action, Desktop, State as TrayState, TrayColor};
use std::collections::BTreeMap;

fn hotkey_rollback(
    prefs: &Preferences,
    working: &BTreeMap<String, String>,
) -> Option<(bool, BTreeMap<String, String>)> {
    if !prefs.hotkeys_enabled || prefs.hotkeys.is_empty() {
        // Never repopulate shortcuts cleared during backup restoration.
        None
    } else if working.is_empty() {
        // A conflict on first registration or re-enable must preserve the editor values.
        Some((false, prefs.hotkeys.clone()))
    } else {
        Some((true, working.clone()))
    }
}

#[cfg(test)]
#[::core::prelude::v1::test]
fn hotkeys_legacy_switch_conflict_and_restore() {
    let mut prefs: Preferences =
        serde_json::from_str(r#"{"hotkeys":{"toggle_tun_mode":"Alt+T"}}"#).unwrap();
    assert!(prefs.hotkeys_enabled);
    let working = prefs.hotkeys.clone();
    prefs.hotkeys_enabled = false;
    let mut prefs: Preferences =
        serde_json::from_slice(&serde_json::to_vec(&prefs).unwrap()).unwrap();
    assert!(!prefs.hotkeys_enabled);
    assert_eq!(prefs.hotkeys, working);
    assert_eq!(hotkey_rollback(&prefs, &working), None);
    prefs.hotkeys_enabled = true;
    assert_eq!(
        hotkey_rollback(&prefs, &BTreeMap::new()),
        Some((false, working.clone()))
    );
    prefs
        .hotkeys
        .insert("toggle_tun_mode".into(), "Alt+Y".into());
    assert_eq!(
        hotkey_rollback(&prefs, &working),
        Some((true, working.clone()))
    );
    prefs.hotkeys.clear();
    assert_eq!(hotkey_rollback(&prefs, &working), None);
}

fn hidden_groups(groups: &[Group], show_hidden: bool) -> HashSet<&str> {
    groups
        .iter()
        .filter(|g| g.hidden && !show_hidden)
        .map(|g| g.name.as_str())
        .collect()
}

fn visible_node(node: &Node, hidden: &HashSet<&str>) -> bool {
    !node.name.is_empty() && !hidden.contains(node.name.as_str()) && !node.name.contains("://")
}

fn test_nodes<'a>(group: &'a Group, hidden: &'a HashSet<&str>) -> impl Iterator<Item = &'a Node> {
    group
        .nodes
        .iter()
        .filter(|n| !n.kind.is_empty() && visible_node(n, hidden))
}

fn tray_groups(groups: &[Group], mode: Mode, show_hidden: bool) -> impl Iterator<Item = &Group> {
    // A global route can itself point at another selector. Expose its next
    // hops alongside GLOBAL on macOS, preserving subscription order below it.
    let global = cfg!(target_os = "macos") && mode == Mode::Global;
    groups
        .iter()
        .filter(move |g| global && g.name == "GLOBAL")
        .chain(groups.iter().filter(move |g| {
            if global {
                g.name != "GLOBAL"
            } else {
                proxies::in_mode(&g.name, mode, true)
            }
        }))
        .filter(move |g| g.selectable && (!g.hidden || show_hidden))
        .filter(|g| !g.name.is_empty() && !g.name.contains("://") && !g.nodes.is_empty())
}

fn tray_choices<'a>(
    group: &'a Group,
    hidden: &HashSet<&str>,
    remaining: &mut usize,
) -> (Vec<&'a Node>, bool) {
    let mut visible = group
        .nodes
        .iter()
        .filter(|n| visible_node(n, hidden))
        .peekable();
    let mut choices: Vec<_> = visible.by_ref().take((*remaining).min(80)).collect();
    let truncated = visible.peek().is_some();
    if truncated
        && !choices.is_empty()
        && !group.now.is_empty()
        && !choices.iter().any(|node| node.name == group.now)
        && let Some(selected) = visible.find(|node| node.name == group.now)
    {
        choices.pop();
        choices.insert(0, selected);
    }
    *remaining -= choices.len();
    (choices, truncated)
}

/// Return whether the on-disk identities need rebuilding. Ordinary history
/// refreshes require neither hashing nor a second pass over the nodes.
pub(super) fn retain_route_delays(
    cache: &mut proxies::DelayCache,
    old: &[Group],
    new: &[Group],
) -> bool {
    if old.len() == new.len()
        && old
            .iter()
            .zip(new)
            .all(|(a, b)| a.now == b.now && a.same_delay_source(b))
    {
        return false;
    }
    if cache.is_empty() {
        return true;
    }
    let mut previous: HashMap<_, _> = old.iter().map(|g| (g.name.as_str(), g)).collect();
    let mut kept = HashMap::new();
    let mut changed = Vec::new();
    for group in new {
        let name = group.name.as_str();
        let Some(before) = previous.remove(name).filter(|g| g.same_delay_source(group)) else {
            changed.push(name);
            continue;
        };
        if before.now != group.now {
            changed.push(name);
        }
        if let Some((key, rows)) = cache.remove_entry(name) {
            kept.insert(key, rows);
        }
    }
    *cache = kept;
    changed.extend(previous.into_keys());
    if changed.is_empty() || cache.is_empty() {
        return true;
    }

    // Follow selected edges backwards once, even for shared or cyclic routes.
    // A measurement of H in any menu is stale, but H's own leaf tests survive.
    let mut parents = HashMap::<_, Vec<_>>::new();
    for group in new {
        if !group.now.is_empty() {
            parents
                .entry(group.now.as_str())
                .or_default()
                .push(group.name.as_str());
        }
    }
    let mut stale = HashSet::new();
    while let Some(name) = changed.pop() {
        if stale.insert(name)
            && let Some(groups) = parents.remove(name)
        {
            changed.extend(groups);
        }
    }
    cache.retain(|_, rows| {
        rows.retain(|name, _| !stale.contains(name.as_str()));
        !rows.is_empty()
    });
    true
}

/// Index the existing group caches by effective probe URL without copying
/// subscription data. The main window retains its per-group test semantics.
struct TraySource<'a> {
    index: usize,
    cache: &'a proxies::DelayCache,
    rows: Vec<&'a HashMap<String, proxies::Reading>>,
}

impl<'a> TraySource<'a> {
    fn collect(
        cache: &'a proxies::DelayCache,
        state: &'a State,
        groups: &'a [Group],
    ) -> HashMap<&'a str, Self> {
        let mut sources = HashMap::new();
        for group in groups {
            let index = sources.len();
            let source = sources
                .entry(group.latency_url(state))
                .or_insert_with(|| Self {
                    index,
                    cache,
                    rows: Vec::new(),
                });
            if let Some(rows) = cache.get(group.name.as_str()) {
                source.rows.push(rows);
            }
        }
        sources
    }

    fn latest(&self, name: &str) -> Option<&proxies::Reading> {
        self.rows
            .iter()
            .filter_map(|rows| rows.get(name))
            .filter(|r| r.at.is_some())
            .max_by_key(|r| r.at)
    }

    fn latency(
        &self,
        state: &State,
        group: &Group,
        node: &Node,
        nested: bool,
    ) -> Option<jetclash_desktop::TrayLatency> {
        if node.kind.is_empty() {
            return None;
        }
        // URL sharing is only for live measurements. Restore an older reading
        // strictly in its original group, never for preview freshness.
        let reading = self
            .latest(&node.name)
            .or_else(|| self.cache.get(group.name.as_str())?.get(&node.name));
        let mut delay = reading.map_or(Delay::Untested, |r| r.delay);
        // Generic controller history cannot attest to a group's current exit.
        if !nested && matches!(delay, Delay::Untested | Delay::Testing) {
            let previous = proxies::history(state, group, node);
            if previous != Delay::Untested {
                delay = previous;
            }
        }
        let mut label = tray_latency(delay)?;
        // The native menu reserves only 48 points for the badge. Keep the
        // full local time in the overview and node tooltips.
        if reading.is_some_and(|r| r.at.is_none() && r.tested.is_some()) {
            label.text.push('*');
        }
        Some(label)
    }

    fn preview(
        &self,
        group: &Group,
        hidden: &HashSet<&str>,
        shown: &[String],
        now: Instant,
    ) -> Vec<String> {
        let mut remaining: HashSet<_> = shown.iter().map(String::as_str).collect();
        test_nodes(group, hidden)
            .filter(|node| remaining.remove(node.name.as_str()))
            .filter(|node| {
                self.latest(&node.name)
                    .and_then(|r| r.at)
                    .is_none_or(|at| now.saturating_duration_since(at) >= Duration::from_secs(30))
            })
            .map(|node| node.name.clone())
            .collect()
    }
}

#[cfg(test)]
#[::core::prelude::v1::test]
fn tray_route_change_drops_only_measurements_through_changed_descendants() {
    let group = |name: &str, now: &str, nodes: &[&str]| Group {
        name: name.into(),
        now: now.into(),
        nodes: nodes
            .iter()
            .map(|&name| Node {
                name: name.into(),
                kind: "Proxy".into(),
                delay: Some(630),
            })
            .collect(),
        ..Default::default()
    };
    let old = [
        group("Root", "G", &["G"]),
        group("G", "H", &["H", "C"]),
        group("H", "A", &["A", "B"]),
    ];
    let mut cache = proxies::DelayCache::new();
    for g in &old {
        for node in &g.nodes {
            cache
                .entry(g.name.as_str().into())
                .or_default()
                .insert(node.name.clone(), Delay::Measured(630).into());
        }
    }
    let mut new = old.clone();
    new[2].record_selection(Some("B".into()));
    retain_route_delays(&mut cache, &old, &new);
    assert!(!cache["G"].contains_key("H"));
    assert!(!cache.contains_key("Root"));
    assert_eq!(cache["G"]["C"].delay, Delay::Measured(630));
    assert_eq!(cache["H"]["B"].delay, Delay::Measured(630));
    let state = State::default();
    let parent = &new[1];
    let child = &parent.nodes[0];
    assert_eq!(
        TraySource::collect(&cache, &state, &new)[parent.latency_url(&state)]
            .latency(&state, parent, child, true),
        None
    );
    cache
        .get_mut("G")
        .unwrap()
        .insert("H".into(), Delay::Measured(42).into());
    retain_route_delays(&mut cache, &new, &new);
    assert_eq!(
        TraySource::collect(&cache, &state, &new)[parent.latency_url(&state)]
            .latency(&state, parent, child, true),
        tray_latency(Delay::Measured(42))
    );
}

fn tray_latency(delay: Delay) -> Option<jetclash_desktop::TrayLatency> {
    use jetclash_desktop::{LatencyTone, TrayLatency};
    Some(match delay {
        Delay::Measured(ms) => TrayLatency {
            measured: true,
            text: format!("{ms} ms"),
            tone: if ms < 180 {
                LatencyTone::Fast
            } else if ms < 500 {
                LatencyTone::Medium
            } else {
                LatencyTone::Slow
            },
        },
        Delay::Timeout => TrayLatency {
            measured: false,
            text: t("Timeout").into(),
            tone: LatencyTone::Slow,
        },
        Delay::Error => TrayLatency {
            measured: false,
            text: t("Failed").into(),
            tone: LatencyTone::Slow,
        },
        Delay::Testing => TrayLatency {
            measured: false,
            text: t("Testing").into(),
            tone: LatencyTone::Testing,
        },
        Delay::Untested => return None,
    })
}

#[cfg(test)]
#[::core::prelude::v1::test]
fn global_menu_exposes_selectors_without_revealing_hidden_or_remote_names() {
    let groups = [
        "Route",
        "Private",
        "GLOBAL",
        "https://example.invalid",
        "SG",
    ]
    .map(|name| Group {
        name: name.into(),
        selectable: true,
        hidden: name == "Private",
        nodes: vec![Node::default()],
        ..Default::default()
    });
    let names = |mode, hidden| {
        tray_groups(&groups, mode, hidden)
            .map(|g| g.name.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(Mode::Rule, false), ["Route", "SG"]);
    assert_eq!(names(Mode::Direct, true), ["Route", "Private", "SG"]);
    if cfg!(target_os = "macos") {
        assert_eq!(names(Mode::Global, false), ["GLOBAL", "Route", "SG"]);
    } else {
        assert_eq!(names(Mode::Global, false), ["GLOBAL"]);
    }
}

#[cfg(test)]
#[::core::prelude::v1::test]
fn tray_test_excludes_hidden_missing_and_url_members() {
    let groups = [Group {
        name: "private".into(),
        hidden: true,
        ..Default::default()
    }];
    let g = Group {
        nodes: ["private", "https://example.invalid/token", "", "A"]
            .map(|name| Node {
                name: name.into(),
                kind: "Direct".into(),
                ..Default::default()
            })
            .into_iter()
            .chain([Node {
                name: "missing".into(),
                ..Default::default()
            }])
            .collect(),
        ..Default::default()
    };
    let hidden = hidden_groups(&groups, false);
    assert_eq!(
        test_nodes(&g, &hidden)
            .map(|n| n.name.as_str())
            .collect::<Vec<_>>(),
        ["A"]
    );
}

#[cfg(test)]
#[::core::prelude::v1::test]
fn tray_preview_tests_only_stale_visible_nodes_on_the_same_endpoint() {
    let state = State::default();
    let group = |name: &str, url: Option<&str>| Group {
        name: name.into(),
        test_url: url.map(str::to_string),
        nodes: [
            "Nested",
            "Timeout",
            "Fresh",
            "Other",
            "Hidden",
            "Other",
            "Offscreen",
        ]
        .map(|name| Node {
            name: name.into(),
            kind: "Proxy".into(),
            ..Default::default()
        })
        .to_vec(),
        ..Default::default()
    };
    let groups = [
        group("Menu", None),
        group("Sibling", None),
        group("Private", Some("https://different.test/")),
    ];
    let now = Instant::now();
    let mut cache = proxies::DelayCache::new();
    for (group, name, delay, at) in [
        ("Menu", "Fresh", Delay::Measured(90), now),
        (
            "Menu",
            "Nested",
            Delay::Measured(500),
            now - Duration::from_secs(31),
        ),
        ("Sibling", "Nested", Delay::Measured(14), now),
        ("Sibling", "Timeout", Delay::Timeout, now),
        ("Private", "Other", Delay::Measured(3), now),
    ] {
        let mut reading = proxies::Reading::from(delay);
        reading.at = Some(at);
        cache
            .entry(group.into())
            .or_default()
            .insert(name.into(), reading);
    }
    let menu = &groups[0];
    let sources = TraySource::collect(&cache, &state, &groups);
    let source = &sources[menu.latency_url(&state)];
    assert_eq!(
        source.latency(&state, menu, &menu.nodes[0], true),
        tray_latency(Delay::Measured(14))
    );
    assert_eq!(source.latency(&state, menu, &menu.nodes[3], false), None);
    let shown = ["Nested", "Timeout", "Fresh", "Other", "Hidden"].map(str::to_string);
    let hidden = HashSet::from(["Hidden"]);
    assert_eq!(source.preview(menu, &hidden, &shown, now), ["Other"]);
    assert_eq!(
        source.preview(menu, &hidden, &shown, now + Duration::from_secs(30)),
        ["Nested", "Timeout", "Fresh", "Other"]
    );
}

#[cfg(test)]
#[::core::prelude::v1::test]
fn tray_restores_only_the_original_group_and_still_previews_its_node() {
    let state = State::default();
    let groups = ["Menu", "Sibling"].map(|name| Group {
        name: name.into(),
        nodes: vec![Node {
            name: "Node".into(),
            kind: "Proxy".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    let mut cache = proxies::DelayCache::new();
    let mut store = proxies::DelayStore::default();
    store.bind(&state, &groups, &mut cache);
    let observe = |delay| vec![("Menu".into(), "Node".into(), delay)];
    store.observe(&mut cache, observe(Delay::Measured(81)), false);
    cache.clear();
    store.restore(&state, &groups, &mut cache);
    let shown = ["Node".into()];
    let group = &groups[0];
    for delay in [Delay::Untested, Delay::Testing, Delay::Measured(12)] {
        store.observe(&mut cache, observe(delay), true);
        let sources = TraySource::collect(&cache, &state, &groups);
        let source = &sources[group.latency_url(&state)];
        let text = source
            .latency(&state, group, &group.nodes[0], false)
            .unwrap()
            .text;
        let preview = source.preview(group, &HashSet::new(), &shown, Instant::now());
        if delay == Delay::Measured(12) {
            assert_eq!(text, "12 ms");
            assert!(preview.is_empty());
        } else {
            assert_eq!(text, "81 ms*");
            assert_eq!(preview, shown);
            assert_eq!(
                source.latency(&state, &groups[1], &groups[1].nodes[0], false),
                None
            );
        }
    }
}

#[cfg(test)]
#[::core::prelude::v1::test]
fn tray_filters_before_spending_the_visible_budget() {
    let hidden = HashSet::from(["private"]);
    let node = |name: &str| Node {
        name: name.into(),
        ..Default::default()
    };
    let mut group = Group {
        now: "private".into(),
        nodes: (0..40)
            .flat_map(|_| [node("private"), node("https://example.invalid")])
            .chain([node("A")])
            .collect(),
        ..Default::default()
    };
    let mut remaining = 350;
    let (choices, more) = tray_choices(&group, &hidden, &mut remaining);
    assert_eq!(choices.len(), 1);
    assert_eq!(choices[0].name, "A");
    assert!(!more);
    assert_eq!(remaining, 349);
    group.nodes.extend([node("B"), node("private")]);
    remaining = 1;
    let (choices, more) = tray_choices(&group, &hidden, &mut remaining);
    assert_eq!(choices[0].name, "A");
    assert!(more);
    assert_eq!(remaining, 0);
}

#[cfg(test)]
#[::core::prelude::v1::test]
fn tray_selection_uses_the_actual_node_within_budget() {
    let mut group = Group {
        now: "999".into(),
        nodes: (0..1000)
            .map(|i| Node {
                name: i.to_string(),
                delay: Some(i),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    let (choices, more) = tray_choices(&group, &HashSet::new(), &mut 350);
    assert!(more);
    assert_eq!(choices.len(), 80);
    assert_eq!(choices[0].delay, Some(999));
    assert_eq!(choices[79].name, "78");
    group.now = "removed".into();
    assert_eq!(tray_choices(&group, &HashSet::new(), &mut 1).0[0].name, "0");
    assert_eq!(
        tray_latency(Delay::Measured(37)),
        Some(jetclash_desktop::TrayLatency {
            measured: true,
            text: "37 ms".into(),
            tone: jetclash_desktop::LatencyTone::Fast,
        })
    );
    assert_eq!(
        tray_latency(Delay::Measured(250)).map(|l| l.tone),
        Some(jetclash_desktop::LatencyTone::Medium)
    );
    assert_eq!(
        tray_latency(Delay::Measured(650)).map(|l| l.tone),
        Some(jetclash_desktop::LatencyTone::Slow)
    );
    assert_eq!(tray_latency(Delay::Untested), None);
}

#[derive(PartialEq, Eq)]
pub(super) enum Switch {
    Profile,
    Mode,
    Proxy(String),
    Reload,
}

impl Switch {
    pub(super) fn for_command(cmd: &Command) -> Option<Self> {
        match cmd {
            Command::Activate(_) => Some(Self::Profile),
            Command::Mode(_) => Some(Self::Mode),
            Command::Select { group, .. } => Some(Self::Proxy(group.clone())),
            Command::Reactivate => Some(Self::Reload),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Switches {
    // Keep superseded tickets until Done so they cannot fall through to a dialog.
    tickets: HashMap<u64, Option<Switch>>,
    failures: VecDeque<(Switch, String)>,
    showing: Option<Instant>,
}

impl Switches {
    fn attempt(&mut self, key: Switch, result: Option<Result<u64, String>>) -> Option<Instant> {
        for pending in self.tickets.values_mut() {
            if pending.as_ref() == Some(&key) {
                *pending = None;
            }
        }
        let mut dismiss = None;
        if self.failures.front().is_some_and(|(k, _)| k == &key) {
            dismiss = self.showing.take();
        }
        self.failures.retain(|(k, _)| k != &key);
        match result {
            Some(Ok(ticket)) => {
                self.tickets.insert(ticket, Some(key));
            }
            Some(Err(reason)) => self.failures.push_back((key, reason)),
            None => {} // Window actions own their own dialog and completion.
        }
        dismiss
    }

    fn finish(&mut self, ticket: u64, outcome: &Result<(), String>) -> bool {
        let Some(key) = self.tickets.remove(&ticket) else {
            return false;
        };
        if let (Some(key), Err(reason)) = (key, outcome)
            && reason != jetclash::worker::PROFILE_SUPERSEDED
        {
            self.failures.push_back((key, reason.clone()));
        }
        true
    }

    fn warning(&self) -> bool {
        self.failures.len() > usize::from(self.showing.is_some())
    }

    fn dismiss(&mut self, opened: Option<Instant>) {
        if opened.is_some() && self.showing == opened {
            self.showing = None;
            self.failures.pop_front();
        }
    }

    // A modal, another notice or losing focus interrupts the reading period.
    fn present(&mut self, ready: bool, opened: Option<Instant>, now: Instant) -> Option<String> {
        if !ready || self.showing != opened {
            self.showing = None;
        }
        if !ready || self.showing.is_some() {
            return None;
        }
        let (_, reason) = self.failures.front()?;
        self.showing = Some(now);
        Some(localized(reason))
    }
}

#[cfg(test)]
#[::core::prelude::v1::test]
fn switch_queue_failure_survives_inactivity_and_restarts_after_interruption() {
    let mut switches = Switches::default();
    let now = Instant::now();
    let later = now + Duration::from_secs(90);
    switches.attempt(Switch::Mode, Some(Err("queue full".into())));
    assert!(switches.present(false, None, now).is_none());
    assert!(switches.warning());
    assert_eq!(
        switches.present(true, None, later).as_deref(),
        Some("queue full")
    );
    assert!(!switches.warning());
    assert!(switches.present(true, Some(later), later).is_none());
    assert!(switches.present(false, Some(later), later).is_none());
    assert!(switches.warning());
    let resumed = later + Duration::from_secs(60);
    assert_eq!(
        switches.present(true, None, resumed).as_deref(),
        Some("queue full")
    );
    switches.dismiss(Some(later));
    assert_eq!(switches.showing, Some(resumed));
    switches.dismiss(Some(resumed));
    assert!(!switches.warning());
    assert!(switches.present(true, None, resumed).is_none());
}

#[cfg(test)]
#[::core::prelude::v1::test]
fn switch_supersession_and_retries_ignore_obsolete_completions() {
    let mut switches = Switches::default();
    switches.attempt(Switch::Profile, Some(Ok(1)));
    switches.attempt(Switch::Profile, Some(Ok(2)));
    assert!(switches.finish(2, &Ok(())));
    assert!(switches.finish(1, &Err("old".into())));
    assert!(!switches.warning());
    switches.attempt(Switch::Profile, Some(Ok(3)));
    assert!(switches.finish(3, &Err(jetclash::worker::PROFILE_SUPERSEDED.into())));
    assert!(!switches.warning());
    switches.attempt(Switch::Mode, Some(Ok(4)));
    switches.attempt(Switch::Mode, Some(Err("queue full".into())));
    assert!(switches.finish(4, &Ok(())));
    assert!(switches.warning());
    let now = Instant::now();
    assert_eq!(
        switches.present(true, None, now).as_deref(),
        Some("queue full")
    );
    assert_eq!(switches.attempt(Switch::Mode, None), Some(now));
    assert!(!switches.warning());
    assert!(!switches.finish(5, &Err("window".into())));
}

#[cfg(test)]
#[::core::prelude::v1::test]
fn switch_failures_are_independent_across_groups_and_profile() {
    let mut switches = Switches::default();
    switches.attempt(Switch::Proxy("a".into()), Some(Ok(1)));
    switches.attempt(Switch::Proxy("b".into()), Some(Ok(2)));
    switches.attempt(Switch::Profile, Some(Ok(3)));
    assert!(switches.finish(2, &Err("second".into())));
    assert!(switches.finish(1, &Err("first".into())));
    assert!(switches.finish(3, &Ok(())));
    let now = Instant::now();
    assert_eq!(switches.present(true, None, now).as_deref(), Some("second"));
    assert!(switches.warning());
    switches.dismiss(Some(now));
    assert_eq!(switches.present(true, None, now).as_deref(), Some("first"));
    assert!(!switches.warning());
    switches.dismiss(Some(now));
    assert!(switches.failures.is_empty());
    assert!(switches.tickets.is_empty());
}

#[derive(Default)]
pub(super) struct Integration {
    pub(super) test_generation: u64,
    test_ticket: Option<TrayTest>,
    switches: Switches,
    handle: Option<Desktop>,
    #[cfg(target_os = "macos")]
    dock_hidden: bool,
    state: TrayState,
    hidden_since: Option<Instant>,
    tun_prompt: Option<TunPrompt>,
    lightweight: bool,
    restart: Restart,
    hotkeys: BTreeMap<String, String>,
    observed_hotkeys_enabled: bool,
}

struct TrayTest {
    ticket: u64,
    preview: bool,
}

impl Integration {
    pub(super) fn testing(&self) -> bool {
        self.test_ticket.is_some()
    }

    pub(super) fn finish_test(&mut self, ticket: u64) -> bool {
        self.test_ticket
            .take_if(|test| test.ticket == ticket)
            .is_some_and(|test| test.preview)
    }

    pub(super) fn core_changed(&mut self, old: &CoreStatus, new: &CoreStatus) {
        if new.running != old.running
            || new.instance != old.instance
            || new.control_unavailable != old.control_unavailable
        {
            self.test_generation += 1;
        }
    }

    pub(super) fn groups_changed(&mut self, old: &[Group], new: &[Group]) {
        if !self.state.testable_groups.is_empty()
            && (old.len() != new.len()
                || old.iter().zip(new).any(|(a, b)| {
                    a.hidden != b.hidden || a.selectable != b.selectable || !a.same_delay_source(b)
                }))
        {
            self.test_generation += 1;
        }
    }

    fn can_test(&self, name: &str, generation: u64) -> bool {
        self.state.running
            && generation == self.test_generation
            && self.test_ticket.is_none()
            && self.state.testable_groups.iter().any(|g| g == name)
    }
}

#[cfg(test)]
#[::core::prelude::v1::test]
fn tray_recovery_invalidates_queued_tests() {
    let mut tray = Integration::default();
    tray.state.testable_groups.push("G".into());
    tray.state.running = true;
    let live = CoreStatus {
        running: true,
        ..Default::default()
    };
    let mut lost = live.clone();
    lost.control_unavailable = true;
    tray.core_changed(&live, &lost);
    let during = tray.test_generation;
    tray.core_changed(&lost, &live);
    assert!(!tray.can_test("G", 0));
    assert!(!tray.can_test("G", during));
    assert!(tray.can_test("G", tray.test_generation));
}

#[cfg(test)]
#[::core::prelude::v1::test]
fn tray_tests_reject_stale_stopped_and_duplicate_requests() {
    let mut tray = Integration::default();
    tray.state.testable_groups.push("G".into());
    assert!(!tray.can_test("G", 0));
    tray.state.running = true;
    assert!(tray.can_test("G", 0));
    tray.test_ticket = Some(TrayTest {
        ticket: 1,
        preview: true,
    });
    assert!(!tray.can_test("G", 0));
    assert!(!tray.finish_test(2));
    assert!(!tray.can_test("G", 0));
    assert!(tray.finish_test(1));
    assert!(tray.can_test("G", 0));
    tray.test_ticket = Some(TrayTest {
        ticket: 3,
        preview: false,
    });
    assert!(!tray.finish_test(3));
    assert!(tray.can_test("G", 0));
    let before = Group {
        name: "G".into(),
        ..Default::default()
    };
    let mut after = before.clone();
    after.now = "B".into();
    tray.groups_changed(std::slice::from_ref(&before), std::slice::from_ref(&after));
    assert!(tray.can_test("G", 0));
    after.nodes.push(Node {
        name: "new".into(),
        ..Default::default()
    });
    tray.groups_changed(&[before], &[after]);
    assert!(!tray.can_test("G", 0));
}

// Window activation is asynchronous, in particular after ShowWindowAsync on
// Windows. Only carry the offer to show a confirmation across that boundary.
struct TunPrompt {
    expires: Instant,
    state: std::sync::Weak<State>,
    core: CoreStatus,
}

impl TunPrompt {
    fn new(state: &Arc<State>, core: &CoreStatus) -> Self {
        Self {
            expires: Instant::now() + Duration::from_secs(3),
            state: Arc::downgrade(state),
            core: core.clone(),
        }
    }

    fn current(&self, state: &Arc<State>, core: &CoreStatus) -> bool {
        Instant::now() < self.expires
            && self.state.ptr_eq(&Arc::downgrade(state))
            && self.core == *core
            && !tun::active(core)
    }
}

#[cfg(test)]
#[::core::prelude::v1::test]
fn tray_prompts_expire_and_never_target_a_different_session() {
    let state = Arc::new(State::default());
    let core = CoreStatus {
        tun_unknown: true,
        control_unavailable: true,
        ..Default::default()
    };
    let mut prompt = TunPrompt::new(&state, &core);
    assert!(prompt.current(&state, &core));
    assert!(!prompt.current(&Arc::new((*state).clone()), &core));
    assert!(!prompt.current(&state, &CoreStatus::default()));
    prompt.expires = Instant::now();
    assert!(!prompt.current(&state, &core));
    let live = CoreStatus {
        running: true,
        tun: true,
        ..Default::default()
    };
    assert!(!TunPrompt::new(&state, &live).current(&state, &live));
}

#[derive(Default, Clone, Copy)]
enum Restart {
    #[default]
    Idle,
    Stopping(u64),
    Requested,
}

pub fn show_window(w: &Window, cx: &App) {
    #[cfg(windows)]
    set_visible(w, true);
    w.activate_window();
    cx.activate(true);
}

#[cfg(windows)]
fn set_visible(w: &Window, visible: bool) -> bool {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOW, ShowWindowAsync};
    let Ok(handle) = HasWindowHandle::window_handle(w) else {
        return false;
    };
    let RawWindowHandle::Win32(win) = handle.as_raw() else {
        return false;
    };
    // SAFETY: GPUI keeps the handle alive for this call. Posting avoids
    // synchronously dispatching a visibility callback during a view update.
    unsafe { ShowWindowAsync(win.hwnd.get() as _, if visible { SW_SHOW } else { SW_HIDE }) != 0 }
}

impl JetClash {
    pub(super) fn switch_attempt(
        &mut self,
        key: Switch,
        result: Option<Result<u64, String>>,
        cx: &mut Context<Self>,
    ) {
        if let Some(old) = self.desktop.switches.attempt(key, result)
            && self.notice.as_ref().and_then(|n| n.opened) == Some(old)
        {
            self.notice = None;
        }
        self.sync_tray_flags();
        cx.notify();
    }

    pub(super) fn switch_done(
        &mut self,
        ticket: u64,
        outcome: &Result<(), String>,
        w: &Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if !self.desktop.switches.finish(ticket, outcome) {
            return false;
        }
        self.pending.remove(&ticket);
        self.present_switch(w, cx);
        true
    }

    fn tray_test_busy(&self) -> bool {
        self.testing || self.desktop.test_ticket.is_some() || !self.pending.is_empty()
    }

    pub(super) fn sync_tray_flags(&mut self) {
        let warning = self.desktop.switches.warning();
        let busy = self.tray_test_busy();
        let state = &mut self.desktop.state;
        let previous = (state.switch_failed, state.test_busy);
        if previous != (warning, busy)
            && let Some(handle) = &mut self.desktop.handle
        {
            (state.switch_failed, state.test_busy) = (warning, busy);
            if handle.update(state).is_err() {
                // Retry on the next poll without replacing the original error.
                (state.switch_failed, state.test_busy) = previous;
            }
        }
    }

    pub(super) fn dismiss_switch(&mut self, opened: Option<Instant>) {
        self.desktop.switches.dismiss(opened);
    }

    pub(super) fn present_switch(&mut self, w: &Window, cx: &mut Context<Self>) {
        let opened = self.notice.as_ref().and_then(|n| n.opened);
        let own_notice = opened.is_some() && self.desktop.switches.showing == opened;
        let ready = !self.suspended
            && w.is_window_active()
            && w.is_visible()
            && !self.modal()
            && (own_notice
                || !self
                    .notice
                    .as_ref()
                    .is_some_and(|n| n.kind == shell::NoticeKind::Error && n.opened.is_some()));
        if !ready && own_notice {
            self.notice = None;
            cx.notify();
        }
        let now = Instant::now();
        if let Some(value) = self.desktop.switches.present(ready, opened, now) {
            self.notice = Some(shell::Notice {
                value,
                kind: shell::NoticeKind::Error,
                opened: Some(now),
                #[cfg(all(debug_assertions, feature = "ui-driver"))]
                copied: None,
            });
            cx.notify();
        }
        self.sync_tray_flags();
    }

    pub(super) fn tray_group(&self, name: &str) -> Option<&Group> {
        if !self.core.running {
            return None;
        }
        tray_groups(
            &self.groups,
            self.state.network.mode,
            self.state.preferences.show_hidden_groups,
        )
        .find(|g| g.name == name)
    }

    pub(super) fn init_desktop(
        &mut self,
        resuming_update: bool,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !driven() {
            let p = &self.state.preferences;
            match Desktop::with_style(p.tray_style, TrayColor::Status) {
                Ok(tray) => self.desktop.handle = Some(tray),
                Err(e) => self.notify(format!("{}: {e}", t("Tray unavailable")), true, cx),
            }
            self.apply_hotkeys(cx);
            self.sync_desktop(cx);
        }
        let view = cx.weak_entity();
        w.on_window_should_close(cx, move |w, cx| {
            view.update(cx, |app, cx| app.should_close(w, cx))
                .unwrap_or(true)
        });
        // Install was requested from a visible window. A one-time service
        // repair must not disappear into the tray on a silent-launch setup.
        let silent = !resuming_update && self.queued.is_empty() && self.state.preferences.silent;
        cx.spawn_in(w, async move |view, cx| {
            let mut first = true;
            loop {
                let Ok(hidden) = view.update_in(cx, |app, w, cx| {
                    if first {
                        first = false;
                        if silent && !app.hide(w, cx) && !driven() {
                            show_window(w, cx);
                        }
                    }
                    app.poll_desktop(w, cx);
                    app.refresh_clocks(w, cx);
                    app.suspended
                }) else {
                    break;
                };
                cx.background_executor()
                    .timer(Duration::from_millis(if hidden { 250 } else { 135 }))
                    .await;
            }
        })
        .detach();
    }
    pub(super) fn should_close(&mut self, w: &mut Window, cx: &mut Context<Self>) -> bool {
        if self.share.is_some() {
            self.close_share(w, cx);
            return false;
        }
        if self.structured_editor.is_some() {
            self.close_structured(w, cx);
            return false;
        }
        if self.uwp.is_some() {
            self.close_uwp(w, cx);
            return false;
        }
        if self.chain_editor.is_some() {
            self.close_chain(w, cx);
            return false;
        }
        if self.dialog.is_some() {
            self.close_dialog(w, cx);
            return false;
        }
        !(self.state.preferences.background && self.hide(w, cx))
    }
    fn hide(&mut self, w: &Window, cx: &App) -> bool {
        if !self.desktop.handle.as_ref().is_some_and(Desktop::has_tray) {
            return false;
        }
        if let Some(share) = &mut self.share {
            share.hide();
        }
        #[cfg(target_os = "macos")]
        cx.hide();
        #[cfg(windows)]
        if !set_visible(w, false) {
            return false;
        }
        #[cfg(target_os = "linux")]
        w.minimize_window();
        let _ = cx;
        self.suspended = true;
        self.desktop.tun_prompt = None;
        self.desktop.hidden_since = Some(Instant::now());
        self.watch(w);
        true
    }
    pub(super) fn apply_hotkeys(&mut self, cx: &mut Context<Self>) {
        let Some(handle) = &mut self.desktop.handle else {
            return;
        };
        let prefs = &self.state.preferences;
        self.desktop.observed_hotkeys_enabled = prefs.hotkeys_enabled;
        let empty = BTreeMap::new();
        let next = if prefs.hotkeys_enabled {
            &prefs.hotkeys
        } else {
            &empty
        };
        if *next == self.desktop.hotkeys {
            return;
        }
        match jetclash_desktop::bindings(next).and_then(|keys| handle.set_hotkeys(&keys)) {
            Ok(()) => self.desktop.hotkeys = next.clone(),
            Err(err) => {
                let rollback = hotkey_rollback(prefs, &self.desktop.hotkeys);
                self.notify(
                    format!("{}: {err}", t("Couldn’t register shortcuts")),
                    true,
                    cx,
                );
                if let Some((enabled, keys)) = rollback {
                    self.prefs(cx, |p| {
                        p.hotkeys_enabled = enabled;
                        p.hotkeys = keys;
                    });
                }
            }
        }
    }
    fn tray_speed(&self) -> String {
        if self.state.preferences.tray_speed && self.core.running {
            format!(" ↓{} ↑{}", rate(self.metrics.down), rate(self.metrics.up))
        } else {
            String::new()
        }
    }
    pub(super) fn sync_speed(&mut self, cx: &mut Context<Self>) {
        // Warning-only updates reuse this snapshot, including the latest rate.
        self.desktop.state.speed = self.tray_speed();
        if let Some(handle) = &mut self.desktop.handle
            && let Err(e) = handle.update_speed(&self.desktop.state.speed)
        {
            self.notify(e.to_string(), true, cx);
        }
    }
    fn tray_metadata(&self, p: &Preferences) -> TrayState {
        TrayState {
            update_available: self.app_update.offer().is_some(),
            switch_failed: self.desktop.switches.warning(),
            running: self.core.running,
            core_started_at: self.core.started_at,
            core_warning: dashboard::core_warning(&self.core),
            restart_blocked: self.core.tun
                || self.core.tun_unknown
                || self.core.control_unavailable,
            lightweight: self.desktop.lightweight,
            system: self.core.system,
            tun: tun::active(&self.core),
            tun_unknown: tun::unknown(&self.core),
            mode: self.state.network.mode.as_str().into(),
            tray_speed: p.tray_speed,
            tray_mode_label: cfg!(target_os = "macos") && p.tray_mode_label,
            dock_hidden: cfg!(target_os = "macos") && !p.show_in_dock,
            tray_style: p.tray_style,
            tray_color: TrayColor::Status,
            language: i18n::language().into(),
            active: self.state.active.to_string(),
            tray_menu: p.tray_menu.clone(),
            tray_event: p.tray_event.clone(),
            tray_inline_outbound_modes: p.tray_inline_outbound_modes,
            tray_proxy_groups_display_mode: p.tray_proxy_groups_display_mode.clone(),
            speed: self.tray_speed(),
            ..Default::default()
        }
    }

    pub(super) fn tray_preview(
        &self,
        menu: Vec<String>,
        groups: &str,
        inline_modes: bool,
    ) -> Vec<jetclash_desktop::MenuPreviewRow> {
        let prefs = &self.state.preferences;
        let mut draft = self.tray_metadata(prefs);
        draft.tray_menu = menu;
        draft.tray_proxy_groups_display_mode = groups.to_owned();
        draft.tray_inline_outbound_modes = inline_modes;
        // Only the active profile and group headings appear at the top level.
        // Keep node names, test results and action handlers out of the preview.
        draft.profiles.push((
            draft.active.clone(),
            profiles::display_name(self.state.active()),
        ));
        if groups != "hidden" {
            let hidden = hidden_groups(&self.groups, prefs.show_hidden_groups);
            let mut remaining = 350;
            for g in tray_groups(
                &self.groups,
                self.state.network.mode,
                prefs.show_hidden_groups,
            ) {
                if remaining == 0 || draft.groups.len() == 50 {
                    draft.more_groups = g.nodes.iter().any(|n| visible_node(n, &hidden));
                    if draft.more_groups {
                        break;
                    }
                    continue;
                }
                if !tray_choices(g, &hidden, &mut remaining).0.is_empty() {
                    draft
                        .groups
                        .push((g.name.clone(), String::new(), vec![String::new()]));
                    if groups != "inline" {
                        break;
                    }
                }
            }
        }
        draft.menu_preview()
    }

    pub(super) fn sync_desktop(&mut self, cx: &mut Context<Self>) {
        if self.desktop.handle.is_none() {
            return;
        }
        // The state event also reaches here for switch-only edits.
        if self.desktop.observed_hotkeys_enabled != self.state.preferences.hotkeys_enabled {
            self.apply_hotkeys(cx);
        }
        let p = &self.state.preferences;
        // Native menus allocate one platform object per item. Keep a huge
        // subscription navigable through its searchable, virtualized window.
        let mut remaining = 350;
        let mut truncated_groups = Vec::new();
        let mut latencies = BTreeMap::new();
        let mut testable_groups = Vec::new();
        let hidden = hidden_groups(&self.groups, p.show_hidden_groups);
        let show_groups = p.tray_shows_proxy_groups();
        let sources = TraySource::collect(&self.delays, &self.state, &self.groups);
        let mut group_sources = BTreeMap::new();
        let group_names: HashSet<_> = self.groups.iter().map(|g| g.name.as_str()).collect();
        let mut menu_groups = tray_groups(
            if show_groups { &self.groups } else { &[] },
            self.state.network.mode,
            p.show_hidden_groups,
        );
        let mut groups = Vec::new();
        while remaining > 0 && groups.len() < 50 {
            let Some(g) = menu_groups.next() else {
                break;
            };
            let (choices, truncated) = tray_choices(g, &hidden, &mut remaining);
            let source = &sources[g.latency_url(&self.state)];
            let mut nodes = Vec::with_capacity(choices.len());
            let mut values = BTreeMap::new();
            for node in choices {
                if self.core.running
                    && let Some(text) = source.latency(
                        &self.state,
                        g,
                        node,
                        group_names.contains(node.name.as_str()),
                    )
                {
                    values.insert(node.name.clone(), text);
                }
                nodes.push(node.name.clone());
            }
            if nodes.is_empty() {
                continue;
            }
            group_sources.insert(g.name.clone(), source.index);
            if self.core.running
                && !self.core.control_unavailable
                && test_nodes(g, &hidden).next().is_some()
                && jetclash::data::validate_test_url(g.latency_url(&self.state)).is_ok()
            {
                testable_groups.push(g.name.clone());
            }
            if !values.is_empty() {
                latencies.insert(g.name.clone(), values);
            }
            if truncated {
                truncated_groups.push(g.name.clone());
            }
            let now = if nodes.contains(&g.now) {
                g.now.clone()
            } else {
                String::new()
            };
            groups.push((g.name.clone(), now, nodes));
        }
        self.desktop.state = TrayState {
            profiles: self
                .state
                .profiles
                .iter()
                .map(|p| (p.id.to_string(), profiles::display_name(p)))
                .collect(),
            groups,
            group_sources,
            testable_groups,
            test_generation: self.desktop.test_generation,
            test_busy: self.tray_test_busy(),
            latencies,
            truncated_groups,
            more_groups: menu_groups
                .flat_map(|g| &g.nodes)
                .any(|n| visible_node(n, &hidden)),
            ..self.tray_metadata(p)
        };
        if let Some(handle) = &mut self.desktop.handle {
            let updated = handle.update(&self.desktop.state);
            // Install the reopen command before switching to accessory mode.
            // No tray (including the offline driver) leaves the Dock alone.
            #[cfg(target_os = "macos")]
            if updated.is_ok() && self.desktop.dock_hidden != self.desktop.state.dock_hidden {
                let focused = cx.active_window();
                self.desktop.dock_hidden = self.desktop.state.dock_hidden;
                cx.set_activation_policy(if self.desktop.dock_hidden {
                    ActivationPolicy::Accessory
                } else {
                    ActivationPolicy::Regular
                });
                // Changing policy can deactivate the app. Retain focus for an
                // interactive change without surfacing a hidden startup window.
                if let Some(window) = focused
                    && !self.suspended
                {
                    cx.defer(move |cx| {
                        let _ = window.update(cx, |_, w, cx| show_window(w, cx));
                    });
                }
            }
            if let Err(err) = updated {
                self.notify(err.to_string(), true, cx);
            }
        }
    }
    pub(super) fn copy_env(&mut self, cx: &mut Context<Self>) {
        let Some(port) = self.core.usable_port() else {
            return self.notify(t("Start Mihomo first").into(), true, cx);
        };
        match jetclash_diagnostics::env_script(&self.state.preferences.env_type, port) {
            Ok(text) => self.copy(text, cx),
            Err(e) => self.notify(e.to_string(), true, cx),
        }
    }
    fn poll_desktop(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        self.present_update_repair(w, cx);
        if self.app_transfer.refresh() && !self.suspended {
            cx.notify();
        }
        self.present_switch(w, cx);
        if let Some(notice) = &mut self.notice
            && notice
                .opened
                .is_some_and(|start| start.elapsed() >= notice.kind.duration())
        {
            self.desktop.switches.dismiss(notice.opened.take());
            cx.notify();
        }
        let incoming = bridge::take();
        if !incoming.is_empty() {
            if !driven() {
                show_window(w, cx);
            }
            self.queued.extend(
                incoming
                    .into_iter()
                    .take(128usize.saturating_sub(self.queued.len())),
            );
        }
        if !self.modal()
            && let Some(request) = self.queued.pop_front()
        {
            match request {
                Request::Show => {}
                Request::Link(link) => {
                    self.import_dialog(Some(jetclash::runtime::import::Input::Text(link)), w, cx)
                }
                Request::File(path) => {
                    self.import_dialog(Some(jetclash::runtime::import::Input::File(path)), w, cx)
                }
            }
        }
        let prefs = &self.state.preferences;
        let hotkeys = prefs.hotkeys_enabled && !prefs.hotkeys.is_empty() && !self.editing_hotkeys();
        if let Some(handle) = &mut self.desktop.handle {
            for action in handle.poll_with_hotkeys(hotkeys) {
                // Don't enqueue another core/proxy change behind the stop.
                if (matches!(self.desktop.restart, Restart::Stopping(_))
                    || self.app_transfer.stopping())
                    && !matches!(action, Action::Show | Action::Quit)
                {
                    continue;
                }
                let quitting = action == Action::Quit;
                self.desktop_action(action, w, cx);
                if quitting {
                    return;
                }
            }
        }
        self.finish_restart(cx);
        if let Some(prompt) = self.desktop.tun_prompt.take()
            && prompt.current(&self.state, &self.core)
            && !self.modal()
            && self.pending.is_empty()
        {
            if self.suspended || (!driven() && !w.is_visible()) {
                self.desktop.tun_prompt = Some(prompt);
            } else {
                self.toggle_tun(w, cx);
            }
        }
        if self.suspended {
            let minutes = self.state.preferences.auto_lite_minutes;
            if minutes > 0
                && self
                    .desktop
                    .hidden_since
                    .is_some_and(|start| start.elapsed().as_secs() >= minutes * 60)
            {
                self.release_caches(cx);
            }
        } else {
            self.desktop.hidden_since = None;
            // Activation via the Dock, a shortcut or an import also exits lite mode.
            if self.desktop.lightweight {
                self.resume_lightweight(w, cx);
            }
        }
    }
    fn release_caches(&mut self, cx: &mut Context<Self>) {
        self.desktop.hidden_since = None;
        self.desktop.lightweight = true;
        self.logs.truncate(100);
        self.logs.shrink_to_fit();
        self.rules = Arc::default();
        // Preserve the pending targets until the worker closes its batch.
        if !self.testing {
            self.delays.clear();
            self.delays.shrink_to_fit();
            self.delay_store
                .restore(&self.state, &self.groups, &mut self.delays);
        }
        self.inspect = Default::default();
        self.sync_desktop(cx);
    }
    fn resume_lightweight(&mut self, w: &Window, cx: &mut Context<Self>) {
        self.desktop.lightweight = false;
        self.suspended = false;
        self.watch(w);
        self.send(Command::Refresh, cx);
        self.sync_desktop(cx);
        cx.notify();
    }
    // A driver has no tray and must not activate or hide desktop windows.
    // Exercise the same suspension, cache release and resume paths in-process.
    #[cfg(all(debug_assertions, feature = "ui-driver"))]
    pub(super) fn drive_desktop(
        &mut self,
        key: &Keystroke,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let m = key.modifiers;
        if self.modal() || !(m.control && m.alt && m.shift) || m.platform {
            return false;
        }
        match key.key.as_str() {
            "f8" => self.desktop_action(Action::RetryTunCleanup, w, cx),
            "f9" => self.desktop_action(Action::ToggleTun, w, cx),
            "f10" if !self.suspended => {
                self.tun_service.dismiss_followup();
                self.desktop.tun_prompt = None;
                self.suspended = true;
                self.watch(w);
                self.release_caches(cx);
                cx.notify();
            }
            "f11" if self.desktop.lightweight => self.resume_lightweight(w, cx),
            _ => return false,
        }
        true
    }
    pub(super) fn lite(&mut self, w: &Window, cx: &mut Context<Self>) {
        if self.hide(w, cx) {
            self.release_caches(cx);
        } else {
            self.notify(
                t("No tray is available. The window will stay open.").into(),
                true,
                cx,
            );
        }
    }
    fn can_restart(&self) -> bool {
        !self.modal()
            && !self.app_transfer.blocks_restart()
            && !self.core.tun
            && self.safe_to_stop()
    }
    pub(super) fn can_install_update(&self, w: &Window) -> bool {
        matches!(self.desktop.restart, Restart::Idle)
            && !self.suspended
            && w.is_visible()
            && self.showing_about()
            && self.safe_to_stop()
    }
    fn safe_to_stop(&self) -> bool {
        !cfg!(test)
            && !driven()
            && !self.script.busy
            && self.preview_glass.is_none()
            && self.pref_pending.is_none()
            && self.pending.is_empty()
            && self.refresh_tickets.is_empty()
            && self.updating.is_empty()
            && self.probes.is_empty()
            && !self.testing
            && self.queued.is_empty()
            && !self.state.network.tun
            && !self.tun_service.busy()
            && self.core.check_update_handoff().is_ok()
    }
    fn finish_restart(&mut self, cx: &mut Context<Self>) {
        let Restart::Stopping(ticket) = self.desktop.restart else {
            return;
        };
        // Worker publishes Core before Done. Never relaunch while the worker
        // still owns a proxy, needs recovery, or failed to stop the process.
        if self.pending.contains(&ticket) {
            return;
        }
        self.desktop.restart = Restart::Idle;
        if self.can_restart() && !self.core.running && !self.core.system {
            self.desktop.restart = Restart::Requested;
            // GPUI waits for process exit (including on_app_quit and store
            // lock release). Don't replay startup files or subscription URLs.
            cx.set_restart_arguments(Vec::new());
            cx.restart();
        }
    }
    fn desktop_action(&mut self, action: Action, w: &mut Window, cx: &mut Context<Self>) {
        let preview = matches!(action, Action::PreviewGroup(..));
        if !preview {
            self.desktop.tun_prompt = None;
        }
        match action {
            Action::Quit => {
                self.desktop.restart = Restart::Idle;
                cx.quit();
            }
            Action::Show => show_window(w, cx),
            Action::ToggleDashboard => {
                if self.suspended || !w.is_window_active() || !self.hide(w, cx) {
                    show_window(w, cx);
                }
            }
            Action::Settings => {
                show_window(w, cx);
                self.navigate(Watch::Settings, w, cx);
            }
            Action::About => {
                show_window(w, cx);
                self.about(w, cx);
            }
            Action::CheckUpdates => {
                show_window(w, cx);
                self.check_app_updates(w, cx);
            }
            Action::OpenData => cx.reveal_path(&self.root),
            Action::OpenLogs => cx.reveal_path(&self.root.join("logs")),
            Action::TestGroup(name, generation) | Action::PreviewGroup(name, generation) => {
                if !self.desktop.can_test(&name, generation)
                    || self.tray_test_busy()
                    || self.core.control_unavailable
                    || self.app_transfer.stopping()
                    || (preview && self.modal())
                {
                    return;
                }
                let Some(group) = self.tray_group(&name) else {
                    return;
                };
                let hidden = hidden_groups(&self.groups, self.state.preferences.show_hidden_groups);
                let names = if preview {
                    let Some((_, _, shown)) =
                        self.desktop.state.groups.iter().find(|g| g.0 == name)
                    else {
                        return;
                    };
                    let sources = TraySource::collect(&self.delays, &self.state, &self.groups);
                    sources[group.latency_url(&self.state)].preview(
                        group,
                        &hidden,
                        shown,
                        Instant::now(),
                    )
                } else {
                    test_nodes(group, &hidden).map(|n| n.name.clone()).collect()
                };
                if !names.is_empty() {
                    let target = jetclash::worker::DelayTarget::new(&self.state, group);
                    let command = Command::Delay(target, names);
                    let ticket = if preview {
                        self.client.send(command).ok()
                    } else {
                        self.dispatch(command, cx)
                    };
                    self.desktop.test_ticket = ticket.map(|ticket| TrayTest { ticket, preview });
                    self.sync_tray_flags();
                }
            }
            Action::MoreProxies(group) => {
                show_window(w, cx);
                if self.modal() {
                    return;
                }
                if !group.is_empty() {
                    self.quick_for(Some(&group), w, cx);
                    return;
                }
                self.proxies = Default::default();
                self.navigate(Watch::Proxies, w, cx);
                self.search.update(cx, |s, cx| s.focus(w, cx));
            }
            Action::CloseConnections => {
                show_window(w, cx);
                if !self.modal() {
                    self.confirm(
                        t("Close all connections?").into(),
                        t("Transfers in progress may be interrupted.").into(),
                        Command::Close(None),
                        w,
                        cx,
                    );
                }
            }
            Action::RetryTunCleanup if !tun::unknown(&self.core) => {}
            Action::ToggleCore if self.core.running || !tun::unknown(&self.core) => {
                self.setting("run", w, cx)
            }
            Action::ToggleSystem => self.send(Command::System(!self.core.system), cx),
            Action::ToggleTraySpeed => self.prefs(cx, |p| p.tray_speed = !p.tray_speed),
            Action::ToggleTun | Action::RetryTunCleanup | Action::ToggleCore => {
                if !driven() {
                    show_window(w, cx);
                }
                if !tun::active(&self.core) && (self.suspended || (!driven() && !w.is_visible())) {
                    if !self.modal() && self.pending.is_empty() {
                        self.desktop.tun_prompt = Some(TunPrompt::new(&self.state, &self.core));
                    }
                } else {
                    self.toggle_tun(w, cx);
                }
            }
            Action::Restart => {
                if self.core.running && !self.core.control_unavailable {
                    self.setting("restart", w, cx);
                }
            }
            Action::RestartApp => {
                if matches!(self.desktop.restart, Restart::Idle) {
                    if !self.can_restart() {
                        show_window(w, cx);
                    } else if let Some(ticket) = self.dispatch(Command::Stop, cx) {
                        self.desktop.restart = Restart::Stopping(ticket);
                    }
                }
            }
            Action::CopyEnv => self.copy_env(cx),
            Action::Mode(name) => {
                if let Some(mode) = Mode::parse(&name) {
                    self.desktop_switch(Command::Mode(mode), cx);
                }
            }
            Action::Select(group, name) => self.desktop_switch(
                Command::Select {
                    group,
                    node: Some(name),
                },
                cx,
            ),
            Action::Profile(id) => {
                if let Ok(id) = Uuid::parse_str(&id) {
                    self.desktop_switch(Command::Activate(id), cx);
                }
            }
            Action::UpdateProfiles => self.refresh_profiles(None, cx),
            Action::ReactivateProfiles => self.desktop_switch(Command::Reactivate, cx),
            Action::Lightweight => self.lite(w, cx),
            Action::ExitLightweight => {
                show_window(w, cx);
                if self.desktop.lightweight {
                    self.resume_lightweight(w, cx);
                }
            }
        }
    }
}
