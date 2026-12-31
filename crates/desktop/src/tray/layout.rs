// SPDX-License-Identifier: GPL-3.0-only
//! Shared presentation for native tray menus. A branch is identified
//! from its actions, never by parsing translated titles or subscription text.

use super::status::{ProxyMode, Routing};
use super::*;
use jetclash_i18n::Language;
use std::collections::HashSet;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

pub(super) fn language(state: &State) -> &'static Language {
    jetclash_i18n::lookup(&state.language).unwrap_or(&jetclash_i18n::ENGLISH)
}

pub(super) fn elapsed(state: &State) -> Option<Duration> {
    if !state.running || Status::from(state).routing == Routing::Warning {
        return None;
    }
    Instant::now().checked_duration_since(state.core_started_at?)
}

pub(super) fn core_status(state: &State) -> &'static str {
    state.core_warning.unwrap_or_else(|| {
        language(state).tr(if state.running {
            "Core running"
        } else {
            "Core stopped"
        })
    })
}

pub(super) fn captions(state: &State) -> [&'static str; 5] {
    let lang = language(state);
    [
        lang.tr("Rule"),
        lang.tr("Global"),
        lang.tr("Direct"),
        lang.tr(jetclash_i18n::msgid!("tray", "Off")),
        lang.tr(jetclash_i18n::msgid!("tray", "Alert")),
    ]
}

pub(super) fn caption(state: &State) -> &'static str {
    let status = Status::from(state);
    let labels = captions(state);
    match (status.routing, status.mode) {
        (Routing::Warning, _) => labels[4],
        (Routing::Stopped, _) => labels[3],
        (_, ProxyMode::Rule) => labels[0],
        (_, ProxyMode::Global) => labels[1],
        (_, ProxyMode::Direct) => labels[2],
    }
}

pub(super) fn summary(state: &State) -> String {
    let lang = language(state);
    let route = match Status::from(state).routing {
        Routing::Warning => {
            return state
                .core_warning
                .unwrap_or_else(|| {
                    if state.tun_unknown {
                        lang.tr("Retry TUN cleanup")
                    } else {
                        lang.tr("Switch failed. Open JetClash")
                    }
                })
                .to_owned();
        }
        Routing::Stopped => return core_status(state).into(),
        Routing::Local => lang
            .tr(jetclash_i18n::msgid!("tray", "Core only"))
            .to_owned(),
        Routing::System => lang.tr("System proxy").to_owned(),
        Routing::Tun => "TUN".to_owned(),
        Routing::Both => format!("{} + TUN", lang.tr("System proxy")),
    };
    format!("{} · {route}", caption(state))
}

pub(super) fn is_header(state: &State, action: &Action, text: &str) -> bool {
    matches!(action, Action::Show) && text == language(state).tr("Show JetClash")
}

pub(super) enum Note {
    Section(&'static str, &'static str),
    Path(String),
    Footer(&'static str),
}

impl Note {
    pub(super) fn label(&self) -> String {
        match self {
            Self::Section(title, "") | Self::Footer(title) => label(title),
            #[cfg(target_os = "macos")]
            Self::Section(title, value) => label(&format!("{title}    {value}")),
            #[cfg(not(target_os = "macos"))]
            Self::Section(title, value) => plain::pair(title, value),
            Self::Path(path) => label(path),
        }
    }
}

pub(super) fn group_name(rows: &[Row]) -> Option<&str> {
    match rows.first()? {
        Row::Item(_, Action::Select(name, _) | Action::TestGroup(name, _), ..) => Some(name),
        _ => None,
    }
}

#[derive(PartialEq, Eq)]
pub(super) enum Branch<'a> {
    Group {
        name: String,
        path: String,
        reading: &'a str,
    },
    Pair(&'static str, &'a str),
}

pub(super) fn group_branch<'a>(state: &'a State, group: &str) -> Branch<'a> {
    let selected = state
        .groups
        .iter()
        .take(MAX_GROUPS)
        .find(|g| g.0 == group)
        .and_then(|(_, now, choices)| {
            let mut selected = selection(state, group, now, choices)?;
            if cfg!(target_os = "macos") {
                // The right column shows the immediate choice, even when
                // its reading comes from a deeper selection on the same URL.
                selected.path = display_name(now, 96);
            }
            Some(selected)
        });
    let reading = selected
        .as_ref()
        .and_then(|s| s.reading)
        .map_or("—", |l| l.text.as_str());
    Branch::Group {
        name: display_name(group, 48),
        path: selected.map_or_else(|| "—".into(), |s| s.path),
        reading,
    }
}

pub(super) fn branch<'a>(state: &'a State, children: &'a [Row]) -> Option<Branch<'a>> {
    if let Some(group) = group_name(children) {
        return Some(group_branch(state, group));
    }
    let lang = language(state);
    let title = match children.first() {
        Some(Row::Item(_, Action::Mode(_), ..)) => lang.tr("Proxy mode"),
        Some(Row::Item(_, Action::Profile(_) | Action::UpdateProfiles, ..)) => lang.tr("Profile"),
        _ => return None,
    };
    let value = children.iter().find_map(|row| match row {
        Row::Item(text, _, Some(true), _) => Some(text.as_str()),
        _ => None,
    });
    Some(Branch::Pair(title, value.unwrap_or("—")))
}

pub(super) fn untested(state: &State) -> &'static str {
    language(state).tr(jetclash_i18n::msgid!("tray", "Untested"))
}

#[cfg(any(not(target_os = "macos"), test))]
pub(super) mod plain {
    use super::*;

    pub(in crate::tray) fn tooltip(state: &State, speed: &str) -> String {
        let mut text = summary(state);
        if state.running && state.tray_speed && !speed.trim().is_empty() {
            text.push('\n');
            text.push_str(speed.trim());
        }
        text
    }

    // Escape user text first. Only our own separator may create a column.
    pub(super) fn pair(left: &str, right: &str) -> String {
        format!("{}\t{}", label(left), label(right))
    }

    pub(in crate::tray) fn header(state: &State, seconds: Option<u64>) -> String {
        let mut status = summary(state);
        if let Some(s) = seconds {
            use std::fmt::Write;
            let _ = write!(status, "  {:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60);
        }
        pair("JetClash", &status)
    }

    pub(in crate::tray) fn branch_label(text: &str, state: &State, children: &[Row]) -> String {
        match branch(state, children) {
            Some(Branch::Group {
                name,
                path,
                reading,
            }) => pair(&name, &format!("{path}  ·  {reading}")),
            Some(Branch::Pair(left, right)) => pair(left, &bounded_text(right, 36)),
            None => label(text),
        }
    }

    pub(in crate::tray) fn node(
        state: &State,
        name: &str,
        reading: Option<&TrayLatency>,
    ) -> String {
        pair(
            &display_name(name, 72),
            reading.map_or_else(|| untested(state), |r| r.text.as_str()),
        )
    }

    pub(in crate::tray) fn check(text: &str, state: &State, action: &Action) -> String {
        if let Action::Select(group, name) = action {
            node(state, name, latency(state, group, name))
        } else {
            label(text)
        }
    }
}

fn group_path(state: &State, name: &str) -> Note {
    let mut path = display_name(name, 48);
    if let Some((_, current, choices)) = state.groups.iter().take(MAX_GROUPS).find(|g| g.0 == name)
        && !current.is_empty()
        && choices.contains(current)
    {
        path.push_str("  ›  ");
        path.push_str(&display_name(current, 72));
    }
    Note::Path(path)
}

fn node_menu(rows: Vec<Row>, name: &str, state: &State) -> Vec<Row> {
    let testable = matches!(rows.first(), Some(Row::Item(_, Action::TestGroup(..), ..)));
    let mut result = vec![Row::Note(group_path(state, name)), Row::Separator];
    result.extend(rows);
    if testable {
        result.push(Row::Separator);
        result.push(Row::Note(Note::Footer(language(state).tr(
            jetclash_i18n::msgid!(
                "tray",
                "Tests only update readings. Your selection stays the same."
            ),
        ))));
    }
    result
}

fn branch_name(row: &Row) -> Option<&str> {
    match row {
        Row::Branch(_, _, children) => group_name(children),
        _ => None,
    }
}

fn is_region(name: &str) -> bool {
    // Common proxy locations only: other ISO codes such as AI and IT are
    // also common service groups. Match the whole, case-sensitive name.
    const CODES: &[&str] = &[
        "AU", "BR", "CA", "CN", "DE", "FR", "GB", "HK", "ID", "IN", "JP", "KR", "MO", "MY", "NL",
        "PH", "RU", "SG", "TH", "TR", "TW", "US", "VN",
    ];
    if CODES.contains(&name.trim()) {
        return true;
    }
    // Unicode CLDR 48.1 territory names in the 13 UI languages, plus common
    // short names. See packaging/NOTICES.md. No subscription data is retained.
    static REGIONS: LazyLock<HashSet<&str>> =
        LazyLock::new(|| include_str!("regions.txt").lines().collect());
    let label = display_name(name, 48);
    // Two regional indicator scalars form a flag. One indicator on its
    // own, or a country mentioned inside a service name, is not a region.
    let mut chars = label.trim_start().chars();
    if matches!(chars.next(), Some('🇦'..='🇿')) && matches!(chars.next(), Some('🇦'..='🇿'))
    {
        return true;
    }
    REGIONS.contains(label.trim().to_lowercase().as_str())
}

fn sections(rows: Vec<Row>, state: &State) -> Vec<Row> {
    let lang = language(state);
    let columns = lang.tr(jetclash_i18n::msgid!("tray", "Selection · Latency"));
    let mut result = Vec::new();
    let mut iter = rows.into_iter().peekable();
    while let Some(row) = iter.next() {
        if branch_name(&row).is_none() {
            result.push(row);
            continue;
        }
        // Partition this run only. Do not move groups past custom commands.
        let mut normal = Vec::new();
        let mut regions = Vec::new();
        let mut current = Some(row);
        while let Some(group) = current {
            if branch_name(&group).is_some_and(is_region) {
                regions.push(group);
            } else {
                normal.push(group);
            }
            current = iter.next_if(|row| branch_name(row).is_some());
        }
        let only_regions = normal.is_empty();
        if !only_regions {
            result.push(Row::Note(Note::Section(lang.tr("Proxy groups"), columns)));
            result.extend(normal);
        }
        if !regions.is_empty() {
            if !only_regions {
                result.push(Row::Separator);
            }
            result.push(Row::Note(Note::Section(
                lang.tr(jetclash_i18n::msgid!("tray", "Regions")),
                if only_regions { columns } else { "" },
            )));
            result.extend(regions);
        }
    }
    result
}

fn compact_default(rows: Vec<Row>, state: &State, mac: bool) -> Vec<Row> {
    use Action::*;
    let mut root = Vec::new();
    let mut more = Vec::new();
    let mut core = None;
    let mut copy = None;
    for row in rows {
        match row {
            Row::Item(_, ToggleCore, ..) if mac => core = Some(row),
            Row::Item(_, CopyEnv, ..) if mac => copy = Some(row),
            Row::Item(
                _,
                CopyEnv | CloseConnections | Restart | RestartApp | Lightweight | ExitLightweight
                | OpenData | OpenLogs | About,
                ..,
            ) => more.push(row),
            Row::Item(_, ToggleCore, ..) if state.running => more.push(row),
            Row::Item(_, CheckUpdates, ..) if !state.update_available => more.push(row),
            Row::Separator => {
                if !more.is_empty() && !matches!(more.last(), Some(Row::Separator)) {
                    more.push(Row::Separator);
                }
                if !matches!(root.last(), Some(Row::Separator)) {
                    root.push(row);
                }
            }
            _ => root.push(row),
        }
    }
    if let Some(toggle) = core {
        let after_header = root
            .iter()
            .position(
                |row| matches!(row, Row::Item(text, action, ..) if is_header(state, action, text)),
            )
            .map_or(0, |pos| (pos + 2).min(root.len()));
        root.insert(after_header, toggle);
    }
    if let Some(copy) = copy {
        let pos = root
            .iter()
            .position(|row| matches!(row, Row::Item(_, ToggleSystem, ..)))
            .unwrap_or(root.len());
        root.splice(pos..pos, [copy, Row::Separator]);
    }
    if matches!(more.last(), Some(Row::Separator)) {
        more.pop();
    }
    if let Some(pos) = root
        .iter()
        .position(|row| matches!(row, Row::Item(_, Settings, ..)))
    {
        root.insert(
            pos,
            Row::Branch(language(state).tr("More actions").into(), true, more),
        );
    }
    root
}

pub(super) fn arrange(rows: Vec<Row>, state: &State) -> Vec<Row> {
    arrange_for(rows, state, cfg!(target_os = "macos"))
}

fn arrange_for(rows: Vec<Row>, state: &State, mac: bool) -> Vec<Row> {
    if !mac && let Some(name) = group_name(&rows).map(str::to_owned) {
        return node_menu(rows, &name, state);
    }
    let root = state.tray_menu.is_empty()
        && rows
            .iter()
            .any(|row| matches!(row, Row::Item(_, Action::Settings, ..)));
    let rows = if root {
        compact_default(rows, state, mac)
    } else {
        rows
    };
    // macOS already shows the route and latency on the parent row. Keep
    // subscription order and let AppKit draw just the commands and checkmarks.
    if mac { rows } else { sections(rows, state) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tray::rows;

    #[test]
    fn region_codes_require_an_exact_uppercase_location() {
        for name in ["HK", "JP", "TW", "SG", "US"] {
            assert!(is_region(name));
            assert!(!is_region(&name.to_lowercase()));
        }
        for name in ["AI", "IT", "Video US", "JP-1", "HK Streaming"] {
            assert!(!is_region(name));
        }
    }

    #[test]
    fn clock_requires_a_healthy_core_and_tracks_restarts() {
        let now = Instant::now();
        let mut state = State {
            running: true,
            core_started_at: Some(now - Duration::from_secs(120)),
            ..State::default()
        };
        assert!(elapsed(&state).unwrap().as_secs() >= 120);
        assert!(plain::header(&state, Some(101 * 3600 + 123)).ends_with("101:02:03"));
        let healthy = state.clone();
        state.running = false;
        assert_eq!(elapsed(&state), None);
        assert!(plain::header(&state, None).ends_with("Core stopped"));
        state.running = true;
        state.core_warning = Some("Unknown");
        assert_eq!(elapsed(&state), None);
        assert!(plain::header(&state, None).ends_with("Unknown"));
        assert!(!same_layout(&healthy, &state));
        state.core_warning = None;
        state.core_started_at = None;
        assert_eq!(elapsed(&state), None);
        state.core_started_at = Some(now + Duration::from_secs(60));
        assert_eq!(elapsed(&state), None);
        state.core_started_at = Some(now);
        assert!(!same_layout(&healthy, &state));
        assert!(elapsed(&state) < elapsed(&healthy));
    }

    #[test]
    fn header_and_tooltip_share_the_route_without_leaking_profile_names() {
        let mut state = State {
            running: true,
            tun: true,
            system: true,
            mode: "global".into(),
            profiles: vec![("id".into(), "private".into())],
            ..State::default()
        };
        let speed = " ↓9 MB/s ↑1 KB/s";
        assert_eq!(plain::tooltip(&state, speed), "Global · System proxy + TUN");
        assert_eq!(
            plain::header(&state, None),
            "JetClash\tGlobal · System proxy + TUN"
        );
        state.tray_speed = true;
        assert_eq!(
            plain::tooltip(&state, speed),
            "Global · System proxy + TUN\n↓9 MB/s ↑1 KB/s"
        );
        state.running = false;
        assert_eq!(plain::tooltip(&state, speed), "Core stopped");
        state.switch_failed = true;
        assert_eq!(
            plain::tooltip(&state, speed),
            "Switch failed. Open JetClash"
        );
    }

    #[test]
    fn hidden_only_entry_falls_back_to_the_dashboard_header() {
        let state = State {
            tray_menu: vec!["proxies".into()],
            tray_proxy_groups_display_mode: "hidden".into(),
            ..State::default()
        };
        assert!(matches!(arrange(rows(&state), &state).as_slice(),
            [Row::Item(text, action, None, true)] if is_header(&state, action, text)));
        assert!(!is_header(&state, &Action::Show, "Show more in JetClash…"));
        let mut restarted = state.clone();
        restarted.core_started_at = Some(Instant::now());
        assert!(!same_layout(&state, &restarted));
    }

    #[test]
    fn plain_labels_escape_once_and_keep_the_selected_values() {
        let state = State {
            running: true,
            groups: vec![("HK".into(), "Node".into(), vec!["Node".into()])],
            ..State::default()
        };
        let sep = "\t";
        let escaped = if cfg!(target_os = "linux") {
            "A&B__ C"
        } else {
            "A&&B_ C"
        };
        let select = Action::Select("HK".into(), "A&B_\tC".into());
        assert_eq!(
            plain::check("", &state, &select),
            format!("{escaped}{sep}Untested")
        );
        for (action, text, left, right) in [
            (
                Action::Select("HK".into(), "Node".into()),
                "Node",
                "HK",
                "Node  ·  —",
            ),
            (Action::Mode("rule".into()), "Rule", "Proxy mode", "Rule"),
            (Action::Profile("opaque".into()), "Work", "Profile", "Work"),
        ] {
            let children = [checked(text, action, true)];
            assert_eq!(
                plain::branch_label("", &state, &children),
                format!("{left}{sep}{right}")
            );
        }
    }

    fn commands(menu: &[Row]) -> Vec<(&Action, Option<bool>, bool)> {
        let mut actions = Vec::new();
        for row in menu {
            match row {
                Row::Item(_, action, check, enabled) => actions.push((action, *check, *enabled)),
                Row::Branch(_, _, children) => actions.extend(commands(children)),
                _ => (),
            }
        }
        actions
    }

    #[test]
    fn default_menu_keeps_each_command_and_prioritizes_recovery_and_updates() {
        for running in [false, true] {
            for alert in [false, true] {
                let state = State {
                    running,
                    update_available: alert,
                    switch_failed: alert,
                    tun_unknown: alert,
                    ..State::default()
                };
                let plain = rows(&state);
                let menu = arrange(rows(&state), &state);
                let mut actual = commands(&menu);
                for expected in commands(&plain) {
                    let index = actual.iter().position(|a| a == &expected).unwrap();
                    actual.swap_remove(index);
                }
                assert!(actual.is_empty());
                let top_level = |action| {
                    menu.iter()
                        .any(|row| matches!(row, Row::Item(_, a, ..) if a == &action))
                };
                assert!(top_level(Action::Settings) && top_level(Action::Quit));
                assert_eq!(top_level(Action::CheckUpdates), alert);
                assert_eq!(
                    top_level(Action::ToggleCore),
                    (cfg!(target_os = "macos") && running) || (!running && !alert)
                );
                if alert {
                    assert!(matches!(
                        menu.first(),
                        Some(Row::Item(_, Action::RetryTunCleanup, ..))
                    ));
                    assert!(!top_level(Action::ToggleTun));
                }
            }
        }
    }

    #[test]
    fn compact_group_menu_starts_with_the_latency_command_and_has_no_notes() {
        let state = State {
            running: true,
            testable_groups: vec!["Cloudflare".into()],
            groups: vec![
                (
                    "Cloudflare".into(),
                    "Proxies".into(),
                    vec!["Proxies".into(), "DIRECT".into()],
                ),
                ("Proxies".into(), "HK".into(), vec!["HK".into()]),
            ],
            tray_proxy_groups_display_mode: "inline".into(),
            ..Default::default()
        };
        let mut menu = arrange_for(rows(&state), &state, true);
        assert!(matches!(
            &menu[..],
            [
                Row::Item(_, Action::Show, ..),
                Row::Separator,
                Row::Item(_, Action::ToggleCore, ..),
                ..
            ]
        ));
        assert_eq!(
            menu.iter()
                .filter(|row| matches!(
                    row,
                    Row::Item(
                        _,
                        Action::ToggleSystem | Action::ToggleTun | Action::ToggleTraySpeed,
                        Some(_),
                        true
                    )
                ))
                .count(),
            3
        );
        let i = menu
            .iter()
            .position(|row| branch_name(row) == Some("Cloudflare"))
            .unwrap();
        let Row::Branch(_, true, children) = menu.remove(i) else {
            panic!()
        };
        assert!(matches!(
            arrange_for(children, &state, true).as_slice(),
            [
                Row::Item(_, Action::TestGroup(..), None, true),
                Row::Separator,
                Row::Item(_, Action::Select(..), Some(true), true),
                Row::Item(_, Action::Select(..), Some(false), true),
            ]
        ));
        #[cfg(target_os = "macos")]
        assert!(
            matches!(group_branch(&state, "Cloudflare"), Branch::Group {path, ..} if path == "Proxies")
        );
    }

    #[test]
    fn sections_follow_exact_region_names_and_preserve_custom_commands() {
        let mut state = State {
            language: "zh-CN".into(),
            running: true,
            tray_proxy_groups_display_mode: "inline".into(),
            tray_menu: ["exit", "proxies", "copy_env", "settings"]
                .map(String::from)
                .into(),
            ..State::default()
        };
        for name in [
            "香港",
            "Video · US",
            "🇯🇵 东京",
            "Japan news",
            "🇺",
            "singapore",
        ] {
            state
                .groups
                .push((name.into(), "A".into(), vec!["A".into()]));
        }
        let mac = arrange_for(rows(&state), &state, true);
        assert_eq!(
            mac.iter().filter_map(branch_name).collect::<Vec<_>>(),
            [
                "香港",
                "Video · US",
                "🇯🇵 东京",
                "Japan news",
                "🇺",
                "singapore"
            ]
        );
        assert!(!mac.iter().any(|row| matches!(row, Row::Note(_))));
        let menu = arrange_for(rows(&state), &state, false);
        assert_eq!(
            menu.iter().filter_map(branch_name).collect::<Vec<_>>(),
            [
                "Video · US",
                "Japan news",
                "🇺",
                "香港",
                "🇯🇵 东京",
                "singapore"
            ]
        );
        assert!(matches!(
            menu.as_slice(),
            [
                Row::Item(_, Action::Quit, ..),
                Row::Note(Note::Section("代理组", _)),
                _,
                _,
                _,
                Row::Separator,
                Row::Note(Note::Section("地区组", _)),
                _,
                _,
                _,
                Row::Item(_, Action::CopyEnv, ..),
                Row::Item(_, Action::Settings, ..)
            ]
        ));
    }

    #[test]
    fn node_notes_do_not_parse_or_retarget_subscription_names() {
        let group = "G · H";
        let node = "N › A";
        for testable in [false, true] {
            let mut menu = vec![Row::Item(
                node.into(),
                Action::Select(group.into(), node.into()),
                Some(true),
                true,
            )];
            if testable {
                menu.insert(0, Row::Separator);
                menu.insert(
                    0,
                    Row::Item(
                        "test".into(),
                        Action::TestGroup(group.into(), 42),
                        None,
                        true,
                    ),
                );
            }
            let state = State {
                groups: vec![(group.into(), node.into(), vec![node.into()])],
                ..Default::default()
            };
            let styled = arrange_for(menu, &state, false);
            assert!(matches!(&styled[0], Row::Note(Note::Path(path)) if path == "G · H  ›  N › A"));
            let actions = commands(&styled);
            assert_eq!(
                actions.last().unwrap().0,
                &Action::Select(group.into(), node.into())
            );
            assert_eq!(
                matches!(styled.last(), Some(Row::Note(Note::Footer(_)))),
                testable
            );
            if testable {
                assert_eq!(actions[0].0, &Action::TestGroup(group.into(), 42));
            }
        }
    }
}
