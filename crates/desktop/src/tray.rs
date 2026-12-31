// SPDX-License-Identifier: GPL-3.0-only
use super::{Action, State, TrayColor, TrayLatency, TrayStyle};
use anyhow::Result;
use image::{ImageFormat, ImageReader, Limits, imageops::FilterType};
use std::io::Cursor;

#[cfg(any(target_os = "linux", test))]
mod dbus_menu;
mod layout;
#[cfg(target_os = "macos")]
mod macos_style;
mod status;
pub use status::tray_mode_color;
use status::{Ink, Status};

impl TrayStyle {
    /// Unselected options show only the silhouette. Only the chosen preset
    /// previews the mode dot, so the legend cannot look like a second picker.
    pub fn silhouette(self, dark: bool) -> Result<std::sync::Arc<[u8]>> {
        let mut rgba = pixels(self.template_png(), 36)?;
        for pixel in rgba.as_chunks_mut::<4>().0 {
            pixel[..3].fill(if dark { 255 } else { 0 });
        }
        Self::preview_image(rgba)
    }

    pub fn settings_preview(self, color: TrayColor, dark: bool) -> Result<std::sync::Arc<[u8]>> {
        self.mode_preview(color, dark, "rule")
    }

    /// Sample only. The active system proxy here never changes real routing.
    pub fn mode_preview(
        self,
        color: TrayColor,
        dark: bool,
        mode: &str,
    ) -> Result<std::sync::Arc<[u8]>> {
        const EDGE: u32 = 36;
        let state = State {
            tray_style: self,
            tray_color: color,
            running: true,
            system: true,
            mode: mode.into(),
            ..State::default()
        };
        let art = Artwork::new(&state, None, EDGE)?;
        let mut rgba = art.render(EDGE);
        if dark && cfg!(target_os = "macos") && matches!(art.ink, Ink::Mono | Ink::Status(_)) {
            for pixel in rgba.as_chunks_mut::<4>().0 {
                if pixel[..3] == [0; 3] {
                    pixel[..3].fill(255);
                }
            }
        }
        #[cfg(windows)]
        let rgba = status::on_taskbar(rgba, art.ink, dark);
        Self::preview_image(rgba)
    }

    fn preview_image(rgba: Vec<u8>) -> Result<std::sync::Arc<[u8]>> {
        let image = image::RgbaImage::from_raw(36, 36, rgba)
            .ok_or_else(|| anyhow::anyhow!("Invalid tray preview dimensions"))?;
        let mut out = Cursor::new(Vec::new());
        image.write_to(&mut out, ImageFormat::Png)?;
        Ok(out.into_inner().into())
    }
}

// Independent of the last menu snapshot: an icon-only update skips menu work.
struct Artwork {
    style: TrayStyle,
    base: Vec<u8>,
    ink: Ink,
    status: Status,
}

impl Artwork {
    fn ink(state: &State) -> Ink {
        match state.tray_color {
            TrayColor::Mono => Ink::Mono,
            TrayColor::Status => Ink::Status(state.tray_style),
            TrayColor::Colored
                if cfg!(target_os = "macos") && state.tray_style != TrayStyle::PurpleJet =>
            {
                Ink::Tinted
            }
            TrayColor::Colored => Ink::Original,
        }
    }

    fn new(state: &State, initial: Option<&[u8]>, edge: u32) -> Result<Self> {
        let style = state.tray_style;
        let png = style.png(state.tray_color);
        Ok(Self {
            style,
            base: pixels(initial.unwrap_or(png), edge)?,
            ink: Self::ink(state),
            status: Status::from(state),
        })
    }

    fn render(&self, edge: u32) -> Vec<u8> {
        self.status.render(&self.base, edge, self.ink)
    }

    fn template(&self) -> bool {
        cfg!(target_os = "macos") && self.ink == Ink::Mono
    }

    fn update(
        &mut self,
        state: &State,
        edge: u32,
        publish: impl FnOnce(Vec<u8>, bool) -> Result<()>,
    ) -> Result<bool> {
        let status = Status::from(state);
        if self.style != state.tray_style || self.ink != Self::ink(state) {
            let next = Self::new(state, None, edge)?;
            publish(next.render(edge), next.template())?;
            *self = next;
        } else if self.status != status {
            publish(status.render(&self.base, edge, self.ink), self.template())?;
            self.status = status;
        } else {
            return Ok(false);
        }
        Ok(true)
    }
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(super) use linux::Tray;
#[cfg(any(target_os = "macos", windows))]
pub(super) use native::Tray;

fn pixels(png: &[u8], edge: u32) -> Result<Vec<u8>> {
    let mut reader = ImageReader::with_format(Cursor::new(png), ImageFormat::Png);
    let mut limits = Limits::default();
    limits.max_image_width = Some(4096);
    limits.max_image_height = Some(4096);
    limits.max_alloc = Some(128 << 20);
    reader.limits(limits);
    let pixels = reader
        .decode()?
        .resize_exact(edge, edge, FilterType::Lanczos3)
        .into_rgba8();
    Ok(pixels.into_raw())
}

/// `separator` may occur multiple times; omitted commands are hidden.
pub const DEFAULT_TRAY_MENU: &[&str] = &[
    "dashboard",
    "separator",
    "outbound_modes",
    "profiles",
    "separator",
    "proxies",
    "separator",
    "system_proxy",
    "tun_mode",
    "tray_speed",
    "copy_env",
    "close_all_connections",
    "separator",
    "toggle_core",
    "restart_clash",
    "restart_app",
    "lightweight_mode",
    "separator",
    "conf_dir",
    "logs_dir",
    "settings",
    "about",
    "check_updates",
    "exit",
];

/// Accept legacy prefixed IDs without stripping part of a canonical key.
pub fn tray_key(raw: &str) -> &str {
    if raw == "tray_speed" {
        raw
    } else {
        raw.strip_prefix("tray_").unwrap_or(raw)
    }
}

fn click(event: &str) -> Option<Action> {
    match event {
        "tray_menu" | "disabled" => None,
        "main_window" => Some(Action::Show),
        "system_proxy" => Some(Action::ToggleSystem),
        "tun_mode" => Some(Action::ToggleTun),
        _ if cfg!(target_os = "macos") => None,
        _ => Some(Action::Show),
    }
}

fn opens_menu(event: &str) -> bool {
    event != "disabled" && click(event).is_none()
}

enum Row {
    Item(String, Action, Option<bool>, bool),
    Branch(String, bool, Vec<Row>),
    Note(layout::Note),
    Separator,
}

/// A non-interactive summary of the top level. Never expose action IDs to
/// the editor or replace the active menu before the user saves.
#[derive(Debug, PartialEq, Eq)]
pub enum MenuPreviewRow {
    Command {
        label: String,
        checked: bool,
        submenu: bool,
        enabled: bool,
    },
    Section(String),
    Separator,
}

impl State {
    pub fn menu_preview(&self) -> Vec<MenuPreviewRow> {
        layout::arrange(rows(self), self)
            .into_iter()
            .map(|row| match row {
                Row::Separator => MenuPreviewRow::Separator,
                Row::Note(note) => MenuPreviewRow::Section(note.label()),
                Row::Item(label, _, checked, enabled) => MenuPreviewRow::Command {
                    label,
                    checked: checked.unwrap_or(false),
                    submenu: false,
                    enabled,
                },
                Row::Branch(label, enabled, children) => MenuPreviewRow::Command {
                    label: match layout::branch(self, &children) {
                        Some(layout::Branch::Group { name, .. }) => name,
                        Some(layout::Branch::Pair(title, value)) => format!("{title} · {value}"),
                        None => label,
                    },
                    checked: false,
                    submenu: true,
                    enabled,
                },
            })
            .collect()
    }
}

fn item(label: &str, action: Action) -> Row {
    Row::Item(label.into(), action, None, true)
}

fn checked(label: &str, action: Action, selected: bool) -> Row {
    Row::Item(label.into(), action, Some(selected), true)
}

// Bound native item counts even when a caller passes an entire subscription.
// Reserve a place for the current selection if it falls outside the prefix.
const MAX_PROFILES: usize = 100;
const MAX_GROUPS: usize = 50;
const MAX_PER_GROUP: usize = 81; // Host supplies up to 80 plus the current node.
const MAX_CHOICES: usize = 400;
const SEARCH_THRESHOLD: usize = 30;

fn proxy_text(name: &str, latency: Option<&TrayLatency>) -> String {
    let name = display_name(name, if latency.is_some() { 72 } else { 96 });
    match latency {
        Some(value) => format!("{name}  ·  {}", value.text),
        None => name,
    }
}

fn display_name(name: &str, limit: usize) -> String {
    if name.contains("://") || name.trim().is_empty() {
        return "…".into();
    }
    bounded_text(name, limit)
}

#[derive(Debug, PartialEq, Eq)]
struct Selection<'a> {
    path: String,
    reading: Option<&'a TrayLatency>,
}

fn selection<'a>(
    s: &'a State,
    group: &str,
    now: &str,
    choices: &[String],
) -> Option<Selection<'a>> {
    if !s.running || now.is_empty() || !choices.iter().any(|n| n == now) {
        return None;
    }
    let mut path = display_name(now, 24);
    // Follow only groups already exposed in this menu snapshot. On cycles,
    // missing selections or deep chains keep the immediate choice.
    let mut source = group;
    let mut node = now;
    // A timeout, failure or test in progress is not a missing measurement.
    // Only fall back to the leaf when the parent has no result at all.
    let mut result = latency(s, group, now);
    for _ in 0..8 {
        let Some((_, next, members)) = s.groups.iter().take(MAX_GROUPS).find(|g| g.0 == node)
        else {
            if node != now {
                path.push_str(" → ");
                path.push_str(&display_name(node, 24));
            }
            if s.group_sources.get(group) == s.group_sources.get(source) {
                result = result.or_else(|| latency(s, source, node));
            }
            break;
        };
        if next.is_empty() || !members.contains(next) {
            break;
        }
        source = node;
        node = next;
    }
    Some(Selection {
        path,
        reading: result,
    })
}

fn group_title(s: &State, group: &str, now: &str, choices: &[String]) -> String {
    let mut title = display_name(group, 24);
    let Some(selected) = selection(s, group, now, choices) else {
        return title;
    };
    title.push_str(" · ");
    title.push_str(&selected.path);
    if let Some(value) = selected.reading.filter(|v| v.measured) {
        title.push_str(" · ");
        title.push_str(&value.text);
    }
    title
}

fn latency<'a>(state: &'a State, group: &str, name: &str) -> Option<&'a TrayLatency> {
    state.latencies.get(group)?.get(name)
}

fn limited<T>(
    items: &[T],
    limit: usize,
    selected: impl Fn(&T) -> bool,
) -> impl Iterator<Item = &T> {
    let (head, rest) = items.split_at(items.len().min(limit));
    let extra = if rest.is_empty() || head.iter().any(&selected) {
        None
    } else {
        rest.iter().find(|item| selected(item))
    };
    head.iter().chain(extra)
}

fn visible(s: &State, key: &str) -> bool {
    (key != "proxies" || s.tray_proxy_groups_display_mode != "hidden")
        && (s.tray_menu.is_empty() || s.tray_menu.iter().any(|k| tray_key(k) == key))
}

// Speed is independent of the menu. Ignore data for omitted sections, too.
fn same_layout(a: &State, b: &State) -> bool {
    a.switch_failed == b.switch_failed
        && a.running == b.running
        // An empty custom menu still displays the dashboard as its fallback.
        && a.core_started_at == b.core_started_at
        && a.core_warning == b.core_warning
        && (!visible(b, "check_updates") || a.update_available == b.update_available)
        && a.tun_unknown == b.tun_unknown
        && a.restart_blocked == b.restart_blocked
        && a.lightweight == b.lightweight
        && a.language == b.language
        && a.dock_hidden == b.dock_hidden
        && a.tray_menu == b.tray_menu
        && a.tray_inline_outbound_modes == b.tray_inline_outbound_modes
        && a.tray_proxy_groups_display_mode == b.tray_proxy_groups_display_mode
        && (!visible(b, "profiles") || a.profiles == b.profiles)
        && (!visible(b, "proxies")
            || (a.more_groups == b.more_groups
                && a.group_sources == b.group_sources
                && a.testable_groups == b.testable_groups
                && (b.testable_groups.is_empty()
                    || (a.test_generation == b.test_generation && (cfg!(target_os = "macos") || a.test_busy == b.test_busy)))
                && a.truncated_groups == b.truncated_groups
                && a.groups.len() == b.groups.len()
                && a.groups
                    .iter()
                    .zip(&b.groups)
                    .all(|(old, new)| old.0 == new.0 && old.2 == new.2)))
}

fn same_values(a: &State, b: &State) -> bool {
    a.system == b.system
        && a.tun == b.tun
        && a.tray_speed == b.tray_speed
        && a.mode == b.mode
        && a.tray_event == b.tray_event
        && (!visible(b, "profiles") || a.active == b.active)
        && (!visible(b, "proxies")
            || ((b.testable_groups.is_empty() || a.test_busy == b.test_busy)
                && a.latencies == b.latencies
                && a.groups
                    .iter()
                    .zip(&b.groups)
                    .all(|(old, new)| old.1 == new.1)))
}

fn rows(s: &State) -> Vec<Row> {
    use Action::*;
    use Row::{Branch, Separator};
    let language = jetclash_i18n::lookup(&s.language).unwrap_or(&jetclash_i18n::ENGLISH);
    let t = |key: &'static str| language.tr(key);
    let mut mode_title = t("Proxy mode").to_owned();
    let modes = [
        ("rule", t("Rule")),
        ("global", t("Global")),
        ("direct", t("Direct")),
    ]
    .into_iter()
    .map(|(key, text)| {
        let selected = s.mode.eq_ignore_ascii_case(key);
        if selected {
            mode_title.push_str(" · ");
            mode_title.push_str(text);
        }
        Row::Item(text.into(), Mode(key.into()), Some(selected), s.running)
    })
    .collect();
    let mut groups = Vec::new();
    if visible(s, "proxies") {
        let mut remaining = MAX_CHOICES;
        for (group, now, choices) in &s.groups {
            if groups.len() == MAX_GROUPS || remaining == 0 {
                break;
            }
            let mut options: Vec<_> =
                limited(choices, remaining.min(MAX_PER_GROUP), |name| name == now)
                    .map(|name| {
                        Row::Item(
                            proxy_text(name, latency(s, group, name)),
                            Select(group.clone(), name.clone()),
                            Some(name == now),
                            s.running,
                        )
                    })
                    .collect();
            remaining = remaining.saturating_sub(options.len());
            if choices.len() >= SEARCH_THRESHOLD
                || options.len() < choices.len()
                || s.truncated_groups.contains(group)
            {
                options.push(item(t("Show all proxies…"), MoreProxies(group.clone())));
            }
            if s.running && !choices.is_empty() && s.testable_groups.contains(group) {
                options.insert(0, Separator);
                options.insert(
                    0,
                    Row::Item(
                        if cfg!(target_os = "macos") {
                            t("Test latency")
                        } else {
                            t(jetclash_i18n::msgid!("tray", "Test group latency"))
                        }
                        .into(),
                        TestGroup(group.clone(), s.test_generation),
                        None,
                        !s.test_busy,
                    ),
                );
            }
            groups.push(Branch(
                group_title(s, group, now, choices),
                s.running && !options.is_empty(),
                options,
            ));
        }
        if s.more_groups || groups.len() < s.groups.len() {
            groups.push(item(
                t("Show all proxy groups…"),
                MoreProxies(String::new()),
            ));
        }
    }
    let mut profiles = Vec::new();
    let mut profile_title = t("tray::Profiles").to_owned();
    if visible(s, "profiles") {
        if let Some((_, name)) = s.profiles.iter().find(|(id, _)| id == &s.active) {
            profile_title.push_str(" · ");
            profile_title.push_str(&display_name(name, 36));
        }
        profiles.extend(
            limited(&s.profiles, MAX_PROFILES, |(id, _)| id == &s.active).map(|(id, name)| {
                checked(
                    &display_name(name, 96),
                    Profile(id.clone()),
                    id == &s.active,
                )
            }),
        );
        if profiles.len() < s.profiles.len() {
            profiles.push(item(t("Show more in JetClash…"), Show));
        }
    }
    if !profiles.is_empty() {
        profiles.push(Separator);
    }
    profiles.push(Row::Item(
        t("Update all profiles").into(),
        UpdateProfiles,
        None,
        !s.profiles.is_empty(),
    ));
    let core = if s.running {
        t("Stop core")
    } else {
        t("Start core")
    };
    let show = || item(t("Show JetClash"), Show);
    let mut entries = std::collections::HashMap::from([
        ("dashboard", show()),
        ("outbound_modes", Branch(mode_title, s.running, modes)),
        (
            "proxies",
            Branch(
                t("Proxy groups").into(),
                s.running && !groups.is_empty(),
                groups,
            ),
        ),
        ("profiles", Branch(profile_title, true, profiles)),
        (
            "system_proxy",
            checked(t("System proxy"), ToggleSystem, s.system),
        ),
        ("tun_mode", checked(t("TUN mode"), ToggleTun, s.tun)),
        (
            "tray_speed",
            checked(
                if cfg!(target_os = "macos") {
                    t(jetclash_i18n::msgid!("tray", "Show speed in menu bar"))
                } else {
                    t("Show speed in tray")
                },
                ToggleTraySpeed,
                s.tray_speed,
            ),
        ),
        (
            "copy_env",
            Row::Item(
                t("Copy proxy shell commands").into(),
                CopyEnv,
                None,
                s.running,
            ),
        ),
        (
            "close_all_connections",
            Row::Item(
                t("tray::Close all connections").into(),
                CloseConnections,
                None,
                s.running,
            ),
        ),
        ("conf_dir", item(t("Open data folder"), OpenData)),
        ("logs_dir", item(t("Open logs folder"), OpenLogs)),
        ("toggle_core", item(core, ToggleCore)),
        (
            "restart_clash",
            Row::Item(
                t("Restart Mihomo").into(),
                Restart,
                None,
                s.running && !s.restart_blocked,
            ),
        ),
        (
            "restart_app",
            Row::Item(
                t("Restart JetClash").into(),
                RestartApp,
                None,
                !s.restart_blocked,
            ),
        ),
        (
            "lightweight_mode",
            if s.lightweight {
                item(t("Exit lightweight mode"), ExitLightweight)
            } else {
                item(t("Enter lightweight mode"), Lightweight)
            },
        ),
        ("settings", item(t("Settings…"), Settings)),
        ("about", item(t("About JetClash"), About)),
        (
            "check_updates",
            if s.update_available {
                item(&format!("{}  NEW", t("Check for Updates")), CheckUpdates)
            } else {
                item(t("Check for Updates"), CheckUpdates)
            },
        ),
        ("exit", item(t("Quit JetClash"), Quit)),
    ]);
    let order: Vec<_> = if s.tray_menu.is_empty() {
        DEFAULT_TRAY_MENU.to_vec()
    } else {
        s.tray_menu.iter().map(String::as_str).collect()
    };
    let mut result = Vec::new();
    for key in order {
        let key = tray_key(key);
        if s.tun_unknown && (key == "tun_mode" || (key == "toggle_core" && !s.running)) {
            continue;
        }
        if key == "separator" && !result.is_empty() && !matches!(result.last(), Some(Separator)) {
            result.push(Separator);
        }
        let Some(row) = entries.remove(key) else {
            continue;
        };
        match (key, row) {
            ("proxies", _) if s.tray_proxy_groups_display_mode == "hidden" => (),
            ("proxies", Branch(_, _, children)) if s.tray_proxy_groups_display_mode == "inline" => {
                result.extend(children)
            }
            ("outbound_modes", Branch(_, _, children)) if s.tray_inline_outbound_modes => {
                result.extend(children)
            }
            (_, row) => result.push(row),
        }
    }
    if matches!(result.last(), Some(Separator)) {
        result.pop();
    }
    if result.is_empty() {
        result.push(show());
    } else if s.dock_hidden && !visible(s, "dashboard") {
        // The stored custom menu stays intact. Restore it when the Dock returns.
        result.insert(0, Separator);
        result.insert(0, show());
    }
    if s.switch_failed {
        result.insert(0, Separator);
        result.insert(0, item(t("Switch failed. Open JetClash"), Show));
    }
    if s.tun_unknown {
        result.insert(0, Separator);
        result.insert(0, item(t("Retry TUN cleanup"), RetryTunCleanup));
    }
    result
}

#[cfg(any(target_os = "macos", windows))]
mod native {
    use super::*;
    use std::collections::HashMap;
    #[cfg(target_os = "macos")]
    use tray_icon::menu::ContextMenu;
    use tray_icon::{
        Icon, TrayIcon, TrayIconBuilder, TrayIconEvent,
        menu::{
            CheckMenuItem, IsMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem,
            Submenu,
        },
    };

    const EDGE: u32 = if cfg!(windows) { 32 } else { 36 };

    #[cfg(windows)]
    fn dark_taskbar() -> bool {
        use winreg::{RegKey, enums::HKEY_CURRENT_USER};
        RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
            .and_then(|key| key.get_value::<u32, _>("SystemUsesLightTheme"))
            .is_ok_and(|light| light == 0)
    }

    fn icon(rgba: Vec<u8>) -> Result<Icon> {
        // AppKit: 36 physical pixels at 18 points, avoiding a resize to
        // the status bar's 22 pt maximum. Windows ignores the scale.
        Ok(Icon::from_rgba_with_scale(rgba, EDGE, EDGE, 2.0)?)
    }

    struct Route {
        action: Action,
        check: Option<(CheckMenuItem, bool)>,
        #[cfg(target_os = "macos")]
        ns_item: Option<objc2::rc::Retained<objc2_app_kit::NSMenuItem>>,
    }

    // Opaque, library-generated IDs keep subscription text out of the event protocol.
    #[derive(Default)]
    struct Routes {
        items: HashMap<MenuId, Route>,
        #[cfg(target_os = "macos")]
        tracking: macos_style::Tracking,
    }

    // Menu events carry only an opaque ID. Keep the live menu installed until
    // its clicks are drained on the UI thread. Intermediate snapshots never
    // become clickable, so only the latest replacement needs to be retained.
    struct Menus<M> {
        live: Routes,
        pending: Option<(M, Routes)>,
    }

    impl<M> Menus<M> {
        fn new() -> Self {
            Self {
                live: Routes::default(),
                pending: None,
            }
        }

        fn rebuild(&mut self, menu: M, routes: Routes, queued: bool) -> Option<M> {
            self.pending = Some((menu, routes));
            if queued { None } else { self.install() }
        }

        fn latest(&mut self) -> &mut Routes {
            self.pending
                .as_mut()
                .map_or(&mut self.live, |(_, routes)| routes)
        }

        fn drain(
            &mut self,
            ids: impl Iterator<Item = MenuId>,
            actions: &mut Vec<Action>,
        ) -> Option<M> {
            for id in ids {
                if let Some(route) = self.live.items.get(&id) {
                    // Native check items toggle eagerly. The host may reject the action.
                    if let Some((item, value)) = &route.check {
                        item.set_checked(*value);
                        if !item.is_enabled() {
                            continue;
                        }
                    }
                    actions.push(route.action.clone());
                }
            }
            self.install()
        }

        fn install(&mut self) -> Option<M> {
            #[cfg(target_os = "macos")]
            if self.live.tracking.active() {
                return None;
            }
            let (menu, routes) = self.pending.take()?;
            self.live = routes;
            Some(menu)
        }
    }

    #[test]
    fn queued_retry_uses_live_routes_across_repeated_rebuilds() {
        let mut menus = Menus::new();
        let routes = |id: &str, action| Routes {
            items: HashMap::from([(
                MenuId::new(id),
                Route {
                    action,
                    check: None,
                    #[cfg(target_os = "macos")]
                    ns_item: None,
                },
            )]),
            #[cfg(target_os = "macos")]
            tracking: Default::default(),
        };
        let retry = Action::Select("group".into(), "retry".into());
        assert_eq!(
            menus.rebuild(0, routes("live", retry.clone()), false),
            Some(0)
        );
        let mut queued = vec![MenuId::new("live")];
        for n in 1..100 {
            assert!(
                menus
                    .rebuild(n, routes("intermediate", Action::Quit), !queued.is_empty())
                    .is_none()
            );
        }
        queued.push(MenuId::new("live"));
        assert!(
            menus
                .rebuild(100, routes("latest", Action::Show), !queued.is_empty())
                .is_none()
        );
        assert!(menus.latest().items.contains_key(&MenuId::new("latest")));
        let mut actions = Vec::new();
        assert_eq!(menus.drain(queued.into_iter(), &mut actions), Some(100));
        assert_eq!(actions, [retry.clone(), retry]);
        actions.clear();
        let ids = ["live", "intermediate", "latest"]
            .into_iter()
            .map(MenuId::new);
        assert_eq!(menus.drain(ids, &mut actions), None);
        assert_eq!(actions, [Action::Show]);
    }

    // AppKit can refresh a branch and its header in place. Windows still
    // needs to rebuild when the selected route's reading changes.
    pub(super) fn can_recheck(a: &State, b: &State) -> bool {
        if (visible(b, "profiles") && a.active != b.active)
            || (visible(b, "outbound_modes") && !b.tray_inline_outbound_modes && a.mode != b.mode)
        {
            return false;
        }
        if !visible(b, "proxies") {
            return true;
        }
        let readings_unchanged = a.latencies == b.latencies;
        a.groups
            .iter()
            .zip(&b.groups)
            .take(MAX_GROUPS)
            .all(|(old, new)| {
                old.1 == new.1
                    && (cfg!(target_os = "macos")
                        || readings_unchanged
                        || selection(a, &old.0, &old.1, &old.2)
                            == selection(b, &new.0, &new.1, &new.2))
            })
    }

    pub(super) fn publish_speed(
        last: &mut String,
        speed: &str,
        publish: impl FnOnce(&str) -> Result<()>,
    ) -> Result<()> {
        if last != speed {
            publish(speed)?;
            speed.clone_into(last);
        }
        Ok(())
    }

    pub(super) fn confirmed(action: &Action, state: &State) -> Option<bool> {
        match action {
            Action::ToggleSystem => Some(state.system),
            Action::ToggleTun => Some(state.tun),
            Action::ToggleTraySpeed => Some(state.tray_speed),
            Action::Mode(key) => Some(state.mode.eq_ignore_ascii_case(key)),
            Action::Profile(id) => Some(id == &state.active),
            Action::Select(group, node) => state
                .groups
                .iter()
                .take(MAX_GROUPS)
                .find(|(name, _, _)| name == group)
                .map(|(_, now, _)| now == node),
            _ => None,
        }
    }

    fn append_rows(
        rows: Vec<Row>,
        state: &State,
        routes: &mut Routes,
        #[cfg(target_os = "macos")] parent_ns: *mut std::ffi::c_void,
        #[cfg(windows)] header: &mut Option<(MenuItem, Option<u64>)>,
        append: &dyn Fn(&dyn IsMenuItem) -> tray_icon::menu::Result<()>,
    ) -> Result<()> {
        for row in layout::arrange(rows, state) {
            match row {
                Row::Note(note) => {
                    let item = MenuItem::new(note.label(), false, None);
                    append(&item)?;
                }
                Row::Item(text, action, None, enabled) => {
                    #[cfg(target_os = "macos")]
                    let item = MenuItem::new(label(&text), enabled, None);
                    #[cfg(windows)]
                    let item = if layout::is_header(state, &action, &text) {
                        let seconds = layout::elapsed(state).map(|d| d.as_secs());
                        let item =
                            MenuItem::new(layout::plain::header(state, seconds), enabled, None);
                        *header = Some((item.clone(), seconds));
                        item
                    } else {
                        MenuItem::new(label(&text), enabled, None)
                    };
                    append(&item)?;
                    #[cfg(target_os = "macos")]
                    let ns_item = macos_style::last_menu_item(parent_ns).filter(|ns| {
                        macos_style::style_command(ns, state, &action, &text);
                        matches!(action, Action::TestGroup(..))
                            || layout::is_header(state, &action, &text)
                    });
                    // Even a disabled test can become available in the open menu.
                    if enabled
                        || (cfg!(target_os = "macos") && matches!(action, Action::TestGroup(..)))
                    {
                        routes.items.insert(
                            item.id().clone(),
                            Route {
                                action,
                                check: None,
                                #[cfg(target_os = "macos")]
                                ns_item,
                            },
                        );
                    }
                }
                Row::Item(text, action, Some(value), enabled) => {
                    #[cfg(target_os = "macos")]
                    let title = label(&text);
                    #[cfg(windows)]
                    let title = layout::plain::check(&text, state, &action);
                    let item = CheckMenuItem::new(title, enabled, value, None);
                    append(&item)?;
                    #[cfg(target_os = "macos")]
                    let ns_item = macos_style::last_menu_item(parent_ns)
                        .filter(|ns| macos_style::style_check(ns, state, &action));
                    // Keep disabled checks in sync too (e.g. saved mode while stopped).
                    routes.items.insert(
                        item.id().clone(),
                        Route {
                            action,
                            check: Some((item, value)),
                            #[cfg(target_os = "macos")]
                            ns_item,
                        },
                    );
                }
                Row::Branch(text, enabled, children) => {
                    #[cfg(target_os = "macos")]
                    let title = label(&text);
                    #[cfg(windows)]
                    let title = layout::plain::branch_label(&text, state, &children);
                    let menu = Submenu::new(title, enabled);
                    #[cfg(target_os = "macos")]
                    let child_ns = {
                        // muda creates a separate NSMenu for each attachment.
                        // Retain the displayed one across recursion so styling
                        // and later route updates target the same native items.
                        append(&menu)?;
                        macos_style::last_menu_item(parent_ns).and_then(|item| {
                            macos_style::style_branch(&item, state, &children);
                            let submenu = item.submenu();
                            routes.tracking.group(item, &children);
                            submenu
                        })
                    };
                    append_rows(
                        children,
                        state,
                        routes,
                        #[cfg(target_os = "macos")]
                        child_ns.as_ref().map_or(std::ptr::null_mut(), |ns| {
                            objc2::rc::Retained::as_ptr(ns).cast_mut().cast()
                        }),
                        #[cfg(windows)]
                        header,
                        &|item| menu.append(item),
                    )?;
                    #[cfg(windows)]
                    append(&menu)?;
                }
                Row::Separator => append(&PredefinedMenuItem::separator())?,
            }
        }
        Ok(())
    }

    pub(crate) struct Tray {
        icon: TrayIcon,
        #[cfg(target_os = "macos")]
        bar: macos_style::Bar,
        artwork: Artwork,
        menus: Menus<Menu>,
        last: Option<State>,
        #[cfg(windows)]
        header: Option<(MenuItem, Option<u64>)>,
        #[cfg(windows)]
        dark: bool,
        #[cfg(windows)]
        theme_check: std::time::Instant,
    }

    impl Tray {
        pub(crate) fn available(&self) -> bool {
            true
        }

        pub(crate) fn new(state: State, png: Option<&[u8]>) -> Result<Self> {
            let artwork = Artwork::new(&state, png, EDGE)?;
            let initial = artwork.render(EDGE);
            #[cfg(windows)]
            let dark = dark_taskbar();
            #[cfg(windows)]
            let initial = status::on_taskbar(initial, artwork.ink, dark);
            let initial = icon(initial)?;
            let builder = TrayIconBuilder::new().with_tooltip("JetClash");
            #[cfg(target_os = "macos")]
            let builder = if artwork.template() {
                builder.with_icon_templated(initial)
            } else {
                builder.with_icon(initial)
            };
            #[cfg(windows)]
            let builder = builder.with_icon(initial).with_menu_on_left_click(false);
            let mut tray = Self {
                icon: builder.build()?,
                #[cfg(target_os = "macos")]
                bar: macos_style::Bar::default(),
                artwork,
                menus: Menus::new(),
                last: None,
                #[cfg(windows)]
                header: None,
                #[cfg(windows)]
                dark,
                #[cfg(windows)]
                theme_check: std::time::Instant::now(),
            };
            #[cfg(target_os = "macos")]
            if state.tray_color == TrayColor::Status {
                macos_style::adapt_status_icon(&tray.icon);
            }
            tray.update(&state)?;
            Ok(tray)
        }

        pub(crate) fn set_icon(&self, png: &[u8], template: bool) -> Result<()> {
            Self::publish_icon(&self.icon, pixels(png, EDGE)?, template)
        }

        fn publish_icon(tray: &TrayIcon, rgba: Vec<u8>, template: bool) -> Result<()> {
            let icon = Some(icon(rgba)?);
            #[cfg(target_os = "macos")]
            if template {
                return Ok(tray.set_icon_templated(icon)?);
            }
            #[cfg(windows)]
            let _ = template;
            Ok(tray.set_icon(icon)?)
        }

        pub(crate) fn update_speed(&mut self, speed: &str) -> Result<()> {
            if let Some(last) = &mut self.last {
                #[cfg(windows)]
                if last.speed != speed {
                    Self::publish_tooltip(&self.icon, last, speed)?;
                }
                publish_speed(&mut last.speed, speed, |speed| {
                    #[cfg(target_os = "macos")]
                    self.bar.publish(&self.icon, speed);
                    #[cfg(windows)]
                    let _ = speed;
                    Ok(())
                })?;
            }
            Ok(())
        }

        #[cfg(windows)]
        fn publish_tooltip(icon: &TrayIcon, state: &State, speed: &str) -> Result<()> {
            let status = layout::plain::tooltip(state, speed);
            Ok(icon.set_tooltip(Some(format!("JetClash · {status}")))?)
        }

        pub(crate) fn update(&mut self, state: &State) -> Result<()> {
            self.artwork.update(state, EDGE, |rgba, template| {
                #[cfg(windows)]
                let rgba = status::on_taskbar(rgba, Artwork::ink(state), self.dark);
                Self::publish_icon(&self.icon, rgba, template)?;
                #[cfg(target_os = "macos")]
                if state.tray_color == TrayColor::Status {
                    macos_style::adapt_status_icon(&self.icon);
                }
                Ok(())
            })?;
            if self.last.as_ref().is_none_or(|last| {
                last.language != state.language
                    || Status::from(last) != Status::from(state)
                    || last.running != state.running
                    || last.tray_speed != state.tray_speed
                    || last.tray_mode_label != state.tray_mode_label
                    || last.core_warning != state.core_warning
                    || last.switch_failed != state.switch_failed
                    || last.tun_unknown != state.tun_unknown
            }) {
                #[cfg(target_os = "macos")]
                self.bar.update(&self.icon, state)?;
                #[cfg(windows)]
                Self::publish_tooltip(&self.icon, state, &state.speed)?;
                if let Some(last) = &mut self.last {
                    last.speed.clone_from(&state.speed);
                    last.tray_mode_label = state.tray_mode_label;
                }
            }
            self.update_speed(&state.speed)?;
            if let Some(last) = &mut self.last {
                let stable = same_layout(last, state);
                if stable && same_values(last, state) {
                    return Ok(());
                }
                if stable && can_recheck(last, state) {
                    #[cfg(windows)]
                    if (last.mode != state.mode
                        || last.system != state.system
                        || last.tun != state.tun)
                        && let Some((item, seconds)) = &mut self.header
                    {
                        *seconds = layout::elapsed(state).map(|d| d.as_secs());
                        item.set_text(layout::plain::header(state, *seconds));
                    }
                    let relabel = visible(state, "proxies") && last.latencies != state.latencies;
                    let routes = self.menus.latest();
                    #[cfg(target_os = "macos")]
                    if relabel {
                        routes.tracking.refresh(last, state);
                    }
                    for route in routes.items.values_mut() {
                        #[cfg(target_os = "macos")]
                        if matches!(route.action, Action::Show)
                            && let Some(item) = &route.ns_item
                            && (last.mode != state.mode
                                || last.system != state.system
                                || last.tun != state.tun)
                        {
                            macos_style::style_header(item, state);
                        }
                        #[cfg(target_os = "macos")]
                        if last.test_busy != state.test_busy
                            && matches!(route.action, Action::TestGroup(..))
                            && let Some(item) = &route.ns_item
                        {
                            item.setEnabled(!state.test_busy);
                        }
                        if relabel
                            && let Action::Select(group, name) = &route.action
                            && let Some((item, _)) = &route.check
                        {
                            let next = latency(state, group, name);
                            if latency(last, group, name) != next {
                                #[cfg(windows)]
                                item.set_text(layout::plain::node(state, name, next));
                                #[cfg(target_os = "macos")]
                                if let Some(ns_item) = &route.ns_item {
                                    // AppKit measures each title change while tracking. A
                                    // temporary plain title can widen the open submenu even
                                    // after the compact columns replace it.
                                    macos_style::style_node(ns_item, state, name, next);
                                } else {
                                    item.set_text(label(&proxy_text(name, next)));
                                }
                            }
                        }
                        if let Some((item, value)) = &mut route.check
                            && let Some(next) = confirmed(&route.action, state)
                            && next != *value
                        {
                            item.set_checked(next);
                            *value = next;
                        }
                    }
                    if last.tray_event != state.tray_event {
                        self.icon
                            .set_show_menu_on_left_click(opens_menu(&state.tray_event));
                        last.tray_event.clone_from(&state.tray_event);
                    }
                    last.test_busy = state.test_busy;
                    last.system = state.system;
                    last.tun = state.tun;
                    last.tray_speed = state.tray_speed;
                    last.mode.clone_from(&state.mode);
                    last.active.clone_from(&state.active);
                    if relabel {
                        last.latencies.clone_from(&state.latencies);
                    }
                    if visible(state, "proxies") {
                        for (old, new) in last.groups.iter_mut().zip(&state.groups) {
                            if old.1 != new.1 {
                                old.1.clone_from(&new.1);
                            }
                        }
                    }
                    return Ok(());
                }
            }
            let menu = Menu::new();
            let mut routes = Routes::default();
            #[cfg(target_os = "macos")]
            let root_ns = menu.ns_menu();
            #[cfg(target_os = "macos")]
            routes.tracking.attach(root_ns);
            #[cfg(windows)]
            let mut header = None;
            append_rows(
                rows(state),
                state,
                &mut routes,
                #[cfg(target_os = "macos")]
                root_ns,
                #[cfg(windows)]
                &mut header,
                &|item| menu.append(item),
            )?;
            #[cfg(windows)]
            {
                self.header = header;
            }
            self.icon
                .set_show_menu_on_left_click(opens_menu(&state.tray_event));
            if let Some(menu) = self
                .menus
                .rebuild(menu, routes, !MenuEvent::receiver().is_empty())
            {
                self.icon.set_menu(Some(Box::new(menu)));
            }
            self.last = Some(state.clone());
            Ok(())
        }

        pub(crate) fn poll(&mut self, actions: &mut Vec<Action>) {
            #[cfg(windows)]
            if matches!(self.artwork.ink, Ink::Mono | Ink::Status(_))
                && self.theme_check.elapsed().as_secs() >= 5
            {
                self.theme_check = std::time::Instant::now();
                let dark = dark_taskbar();
                if self.dark != dark {
                    let rgba =
                        status::on_taskbar(self.artwork.render(EDGE), self.artwork.ink, dark);
                    if Self::publish_icon(&self.icon, rgba, false).is_ok() {
                        self.dark = dark;
                    }
                }
            }
            let ids = MenuEvent::receiver().try_iter().map(|event| event.id);
            if let Some(menu) = self.menus.drain(ids, actions) {
                self.icon.set_menu(Some(Box::new(menu)));
            }
            #[cfg(target_os = "macos")]
            if self.menus.pending.is_none()
                && let Some(state) = self.last.as_ref()
                && let Some(action) = self.menus.live.tracking.preview(state)
            {
                actions.push(action);
            }
            #[cfg(windows)]
            if let (Some((item, last)), Some(state)) = (&mut self.header, &self.last) {
                let seconds = layout::elapsed(state).map(|d| d.as_secs());
                if seconds != *last {
                    item.set_text(layout::plain::header(state, seconds));
                    *last = seconds;
                }
            }
            for event in TrayIconEvent::receiver().try_iter() {
                if matches!(event, TrayIconEvent::Click {
                id, button: tray_icon::MouseButton::Left,
                button_state: tray_icon::MouseButtonState::Up, ..
            } if id == self.icon.id())
                    && let Some(action) = self.last.as_ref().and_then(|s| click(&s.tray_event))
                {
                    actions.push(action);
                }
            }
        }
    }
}

fn bounded_text(text: &str, limit: usize) -> String {
    // Keep very long subscription labels from pushing controls off screen.
    // Only the display text is shortened; routes retain the full value.
    let mut chars = text.chars();
    let mut text: String = chars
        .by_ref()
        .take(limit)
        .map(|ch| {
            if ch.is_control() || matches!(ch, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                ' '
            } else {
                ch
            }
        })
        .collect();
    if chars.next().is_some() {
        text.push('…');
    }
    text
}

fn label(text: &str) -> String {
    let text = bounded_text(text, 96);
    if cfg!(target_os = "linux") {
        text.replace('_', "__")
    } else {
        text.replace('&', "&&")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_mode_previews_match_the_native_icon_and_preserve_colored_marks() {
        for mode in ["rule", "global", "direct"] {
            for style in TrayStyle::ALL {
                for color in [TrayColor::Mono, TrayColor::Colored, TrayColor::Status] {
                    let state = State {
                        tray_style: style,
                        tray_color: color,
                        running: true,
                        system: true,
                        mode: mode.into(),
                        ..State::default()
                    };
                    let art = Artwork::new(&state, None, 36).unwrap();
                    let native = art.render(36);
                    for dark in [false, true] {
                        let png = style.mode_preview(color, dark, mode).unwrap();
                        let sample = pixels(&png, 36).unwrap();
                        if dark && cfg!(target_os = "macos") && color != TrayColor::Colored {
                            for (day, night) in native
                                .as_chunks::<4>()
                                .0
                                .iter()
                                .zip(sample.as_chunks::<4>().0)
                            {
                                assert_eq!(day[3], night[3]);
                                if day[..3] == [0; 3] {
                                    assert_eq!(night[..3], [255; 3]);
                                } else {
                                    assert_eq!(day, night);
                                }
                            }
                        } else if cfg!(windows) {
                            assert_eq!(sample, status::on_taskbar(native.clone(), art.ink, dark));
                        } else {
                            assert_eq!(sample, native);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn artwork_changes_repaint_without_menu_changes_and_retry_failed_publication() {
        let mut state = State::default();
        let mut art = Artwork::new(&state, None, 36).unwrap();
        let mut last = art.render(36);
        for style in [
            TrayStyle::Paw,
            TrayStyle::PurpleJet,
            TrayStyle::PaperPlane,
            TrayStyle::FlyCat,
        ] {
            state.tray_style = style;
            assert!(
                same_layout(&state, &State::default()) && same_values(&state, &State::default())
            );
            assert!(
                art.update(&state, 36, |_, _| anyhow::bail!("publish failed"))
                    .is_err()
            );
            assert!(
                art.update(&state, 36, |rgba, template| {
                    assert!(last != rgba, "{style:?}");
                    assert!(!template);
                    last = rgba;
                    Ok(())
                })
                .unwrap()
            );
            state.speed.push('1');
            assert!(
                !art.update(&state, 36, |_, _| panic!("speed-only repaint"))
                    .unwrap()
            );
        }
    }

    #[test]
    fn color_styles_keep_artwork_under_the_latest_badges() {
        let mut state = State {
            tray_style: TrayStyle::PurpleJet,
            tray_color: TrayColor::Colored,
            ..State::default()
        };
        let mut art = Artwork::new(&state, None, 36).unwrap();
        for style in [TrayStyle::PurpleJet, TrayStyle::Paw] {
            state.tray_style = style;
            let base = pixels(style.preview_png(), 36).unwrap();
            let ink = if cfg!(target_os = "macos") && style == TrayStyle::Paw {
                Ink::Tinted
            } else {
                Ink::Original
            };
            let mut seen = std::collections::HashSet::new();
            for (running, tun, warning, mode) in [
                (true, false, false, "rule"),
                (true, false, false, "direct"),
                (true, true, false, "direct"),
                (true, true, true, "global"),
                (false, false, false, "rule"),
            ] {
                state.running = running;
                state.tun = tun;
                state.tun_unknown = warning;
                state.mode = mode.into();
                assert!(
                    art.update(&state, 36, |rgba, template| {
                        assert!(!template);
                        assert!(rgba == Status::from(&state).render(&base, 36, ink));
                        assert!(seen.insert(rgba));
                        Ok(())
                    })
                    .unwrap()
                );
            }
        }
    }

    #[test]
    fn color_only_changes_repaint_once_and_leave_the_menu_alone() {
        let mut state = State {
            running: true,
            tun: true,
            ..State::default()
        };
        assert_eq!(state.tray_color, TrayColor::Status);
        state.tray_color = TrayColor::Colored;
        let initial = state.clone();
        let mut art = Artwork::new(&state, None, 36).unwrap();
        for (color, name) in [
            (TrayColor::Status, "status"),
            (TrayColor::Mono, "mono"),
            (TrayColor::Colored, "colored"),
        ] {
            assert_eq!(serde_json::to_value(color).unwrap(), name);
            state.tray_color = color;
            assert!(same_layout(&initial, &state) && same_values(&initial, &state));
            let previous = art.render(36);
            assert!(
                art.update(&state, 36, |rgba, template| {
                    assert_eq!(
                        template,
                        cfg!(target_os = "macos") && color == TrayColor::Mono
                    );
                    assert!(rgba != previous);
                    Ok(())
                })
                .unwrap()
            );
            assert!(
                !art.update(&state, 36, |_, _| panic!("duplicate repaint"))
                    .unwrap()
            );
        }
    }

    #[test]
    fn switching_color_keeps_the_image_and_single_mode_badge() {
        for tray_style in TrayStyle::ALL {
            let mut state = State {
                tray_style,
                tray_color: TrayColor::Colored,
                ..State::default()
            };
            let mut art = Artwork::new(&state, None, 36).unwrap();
            let stopped = art.render(36);
            assert!(
                stopped
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .any(|p| p[3] > 128 && p[0] != p[2])
            );
            for color in [TrayColor::Mono, TrayColor::Status, TrayColor::Colored] {
                state.tray_color = color;
                let mut seen = std::collections::HashSet::new();
                for (running, system, tun, warning, mode) in [
                    (false, false, false, false, "rule"),
                    (true, false, false, false, "rule"),
                    (true, false, false, false, "global"),
                    (true, false, false, false, "direct"),
                    (true, true, false, false, "rule"),
                    (true, false, true, false, "global"),
                    (true, true, true, false, "direct"),
                    (true, true, true, true, "rule"),
                ] {
                    state.running = running;
                    state.system = system;
                    state.tun = tun;
                    state.switch_failed = warning;
                    state.mode = mode.into();
                    assert!(
                        art.update(&state, 36, |rgba, template| {
                            assert_eq!(
                                template,
                                color == TrayColor::Mono && cfg!(target_os = "macos")
                            );
                            let chromatic = rgba
                                .as_chunks::<4>()
                                .0
                                .iter()
                                .any(|p| p[3] > 128 && (p[0] != p[1] || p[1] != p[2]));
                            assert_eq!(chromatic, color != TrayColor::Mono);
                            if color == TrayColor::Status {
                                // Color is confined to the center of each glyph.
                                let (cx, cy) = tray_style.dot_center();
                                let body = rgba.as_chunks::<4>().0.iter().enumerate().filter_map(
                                    |(i, p)| {
                                        let x = (i % 36) as f32 / 2. + 0.25;
                                        let y = (i / 36) as f32 / 2. + 0.25;
                                        ((x - cx).hypot(y - cy) > 4.25 && p[3] > 64).then_some(p)
                                    },
                                );
                                assert!(body.clone().all(|p| p[0] == p[1] && p[1] == p[2]));
                                assert!(body.clone().any(|p| p[0] < 64));
                                assert_eq!(
                                    body.clone().any(|p| p[0] > 192),
                                    !cfg!(target_os = "macos")
                                );
                            }
                            assert!(seen.insert(rgba), "{tray_style:?}: {mode}");
                            Ok(())
                        })
                        .unwrap()
                    );
                }
            }
            state.switch_failed = false;
            state.running = false;
            assert!(
                art.update(&state, 36, |rgba, template| {
                    assert!(!template);
                    assert!(rgba == stopped);
                    Ok(())
                })
                .unwrap()
            );
        }
    }

    #[test]
    fn preview_follows_native_order_separators_checks_and_compact_default() {
        let mut s = State {
            running: true,
            mode: "global".into(),
            ..State::default()
        };
        assert!(s.menu_preview().iter().any(|row| matches!(
            row, MenuPreviewRow::Command { label, submenu: true, .. } if label == "More actions"
        )));
        s.tray_menu = [
            "tray_exit",
            "separator",
            "separator",
            "proxies",
            "outbound_modes",
            "separator",
        ]
        .map(String::from)
        .into();
        s.tray_proxy_groups_display_mode = "hidden".into();
        s.tray_inline_outbound_modes = true;
        assert!(matches!(s.menu_preview().as_slice(), [
            MenuPreviewRow::Command { label: first, .. },
            MenuPreviewRow::Separator,
            MenuPreviewRow::Command { checked: false, .. },
            MenuPreviewRow::Command { label: selected, checked: true, submenu: false, .. },
            MenuPreviewRow::Command { checked: false, .. },
        ] if first == "Quit JetClash" && selected == "Global"));
        s.dock_hidden = true;
        assert!(matches!(s.menu_preview().first(),
            Some(MenuPreviewRow::Command { label, enabled: true, .. }) if label == "Show JetClash"
        ));
    }

    #[test]
    fn hiding_dock_preserves_a_reopen_route_without_modifying_custom_order() {
        let mut state = State {
            tray_menu: vec!["exit".into()],
            tray_event: "disabled".into(),
            ..State::default()
        };
        let original = state.clone();
        assert!(matches!(
            rows(&state).as_slice(),
            [Row::Item(_, Action::Quit, ..)]
        ));
        state.dock_hidden = true;
        assert!(!same_layout(&state, &original));
        assert!(matches!(
            rows(&state).as_slice(),
            [
                Row::Item(_, Action::Show, ..),
                Row::Separator,
                Row::Item(_, Action::Quit, ..)
            ]
        ));
        assert_eq!(state.tray_menu, original.tray_menu);
        for menu in [
            vec![],
            vec!["tray_dashboard".into(), "exit".into()],
            vec!["separator".into()],
        ] {
            state.tray_menu = menu;
            assert_eq!(
                rows(&state)
                    .iter()
                    .filter(|r| matches!(r, Row::Item(_, Action::Show, ..)))
                    .count(),
                1
            );
        }
    }

    #[test]
    fn unconfirmed_adapter_has_one_explicit_recovery_route_even_in_a_custom_menu() {
        for running in [false, true] {
            for menu in [
                vec![],
                vec!["exit".into()],
                vec!["tun_mode".into(), "toggle_core".into()],
            ] {
                let mut s = State {
                    running,
                    restart_blocked: true,
                    tray_menu: menu,
                    ..Default::default()
                };
                let normal = s.clone();
                s.tun_unknown = true;
                assert_eq!(Status::from(&s).routing, status::Routing::Warning);
                assert!(!same_layout(&normal, &s) && !same_layout(&s, &normal));
                let menu = rows(&s);
                assert!(
                    matches!(&menu[0], Row::Item(name, Action::RetryTunCleanup, None, true)
                    if name == "Retry TUN cleanup")
                );
                assert!(!menu[1..].iter().any(|row| {
                    matches!(
                        row,
                        Row::Item(_, Action::RetryTunCleanup | Action::ToggleTun, ..)
                    ) || (!running && matches!(row, Row::Item(_, Action::ToggleCore, ..)))
                }));
            }
        }
    }

    #[test]
    fn warning_rebuilds_and_preserves_custom_routes() {
        let normal = State {
            tray_menu: vec!["exit".into(), "settings".into()],
            language: "en".into(),
            ..Default::default()
        };
        let mut failed = normal.clone();
        failed.switch_failed = true;
        assert!(!same_layout(&normal, &failed));
        assert!(!same_layout(&failed, &normal));
        assert!(matches!(rows(&failed).as_slice(), [
            Row::Item(text, Action::Show, None, true), Row::Separator,
            Row::Item(_, Action::Quit, ..), Row::Item(_, Action::Settings, ..)
        ] if text == "Switch failed. Open JetClash"));
        failed.switch_failed = false;
        assert!(same_layout(&failed, &normal));
        assert_eq!(rows(&failed).len(), 2);
    }

    #[test]
    fn tray_speed_keeps_its_canonical_key() {
        for tray_menu in [
            vec![],
            vec!["tray_speed".into()],
            vec!["tray_tray_speed".into(), "tray_speed".into()],
        ] {
            let s = State {
                tray_menu,
                ..Default::default()
            };
            assert_eq!(
                rows(&s)
                    .iter()
                    .filter(|r| matches!(
                        r,
                        Row::Item(_, Action::ToggleTraySpeed, Some(false), true)
                    ))
                    .count(),
                1
            );
        }
    }

    #[test]
    fn tray_branch_titles_use_only_visible_choices() {
        let mut s = State {
            running: true,
            tray_menu: vec!["outbound_modes".into(), "profiles".into(), "proxies".into()],
            mode: "global".into(),
            active: "id".into(),
            profiles: vec![("id".into(), "Work".into())],
            groups: vec![("G".into(), "A".into(), vec!["A".into()])],
            ..Default::default()
        };
        let titles = |s: &State| {
            let menu = rows(s);
            let [
                Row::Branch(mode, ..),
                Row::Branch(profile, ..),
                Row::Branch(_, _, groups),
            ] = menu.as_slice()
            else {
                panic!()
            };
            let Row::Branch(group, ..) = &groups[0] else {
                panic!()
            };
            (mode.clone(), profile.clone(), group.clone())
        };
        let (mode, profile, group) = titles(&s);
        assert!(mode.ends_with("Global") && profile.ends_with("Work"));
        assert_eq!(group, "G · A");
        s.groups[0].1 = "removed".into();
        assert_eq!(titles(&s).2, "G");
        s.active = "missing".into();
        assert!(!titles(&s).1.contains("missing"));
    }

    #[test]
    fn tray_nested_choice_and_manual_test_keep_the_parent_route() {
        let mut s = State {
            running: true,
            tray_menu: vec!["proxies".into()],
            tray_proxy_groups_display_mode: "inline".into(),
            groups: vec![
                ("G".into(), "H".into(), vec!["H".into()]),
                ("H".into(), "A".into(), vec!["A".into(), "G".into()]),
            ],
            testable_groups: vec!["G".into()],
            test_generation: 7,
            ..Default::default()
        };
        s.latencies.entry("H".into()).or_default().insert(
            "A".into(),
            TrayLatency {
                measured: true,
                text: "21 ms".into(),
                tone: crate::LatencyTone::Fast,
            },
        );
        let menu = rows(&s);
        let Row::Branch(title, true, items) = &menu[0] else {
            panic!()
        };
        assert_eq!(title, "G · H → A · 21 ms");
        assert!(matches!(items.as_slice(), [
            Row::Item(_, Action::TestGroup(group, 7), None, true),
            Row::Separator,
            Row::Item(_, Action::Select(parent, node), Some(true), true)
        ] if group == "G" && parent == "G" && node == "H"));
        let old = s.clone();
        s.test_generation += 1;
        assert!(!same_layout(&old, &s));
        s.groups[1].1 = "G".into();
        assert!(matches!(&rows(&s)[0], Row::Branch(t, ..) if t == "G · H"));
        s.running = false;
        assert!(
            matches!(&rows(&s)[0], Row::Branch(t, false, items) if t == "G" && items.len() == 1)
        );
        assert_eq!(display_name("https://example.invalid/token", 24), "…");
        assert_eq!(display_name("a\nb\u{202e}c", 24), "a b c");
    }

    #[test]
    fn tray_nested_latency_respects_the_parent_test_result() {
        let mut s = State {
            running: true,
            groups: vec![
                ("G".into(), "H".into(), vec!["H".into()]),
                ("H".into(), "A".into(), vec!["A".into(), "G".into()]),
            ],
            ..Default::default()
        };
        let title = |s: &State| group_title(s, "G", "H", &s.groups[0].2);
        let result = |text: &str, measured| TrayLatency {
            measured,
            text: text.into(),
            tone: crate::LatencyTone::Slow,
        };
        s.latencies
            .entry("H".into())
            .or_default()
            .insert("A".into(), result("21 ms", true));
        #[cfg(any(target_os = "macos", windows))]
        let missing = s.clone();
        assert_eq!(title(&s), "G · H → A · 21 ms");
        s.group_sources.insert("G".into(), 0);
        s.group_sources.insert("H".into(), 1);
        assert_eq!(title(&s), "G · H → A");
        s.group_sources.insert("H".into(), 0);
        assert_eq!(title(&s), "G · H → A · 21 ms");
        s.group_sources.clear();
        s.latencies
            .entry("G".into())
            .or_default()
            .insert("H".into(), result("Timeout", false));
        assert_eq!(title(&s), "G · H → A");
        #[cfg(any(target_os = "macos", windows))]
        assert_eq!(native::can_recheck(&missing, &s), cfg!(target_os = "macos"));
        s.latencies
            .get_mut("G")
            .unwrap()
            .insert("H".into(), result("630 ms", true));
        assert_eq!(title(&s), "G · H → A · 630 ms");
        s.groups[1].1 = "G".into();
        assert_eq!(title(&s), "G · H · 630 ms");
        s.groups.pop();
        assert_eq!(title(&s), "G · H · 630 ms");
        s.groups[0].2.clear();
        assert_eq!(title(&s), "G");
    }

    #[test]
    fn tray_busy_disables_only_the_group_test() {
        let mut s = State {
            running: true,
            tray_menu: vec!["proxies".into()],
            tray_proxy_groups_display_mode: "inline".into(),
            groups: vec![("G".into(), "A".into(), vec!["A".into()])],
            testable_groups: vec!["G".into()],
            ..Default::default()
        };
        let idle = s.clone();
        s.test_busy = true;
        assert!(
            matches!(&rows(&s)[0], Row::Branch(_, true, items) if matches!(items.as_slice(), [
                Row::Item(_, Action::TestGroup(..), None, false), Row::Separator,
                Row::Item(_, Action::Select(..), Some(true), true)
            ]))
        );
        assert_eq!(same_layout(&idle, &s), cfg!(target_os = "macos"));
        assert!(!same_values(&idle, &s) || !same_layout(&idle, &s));
        s.testable_groups.clear();
        let mut idle = s.clone();
        idle.test_busy = false;
        assert!(same_layout(&idle, &s));
    }

    #[test]
    fn latencies_are_group_specific_and_never_change_routes() {
        let name = "a&b_".repeat(30);
        let mut s = State {
            running: true,
            tray_menu: vec!["proxies".into()],
            tray_proxy_groups_display_mode: "inline".into(),
            groups: ["g:a", "g:b"]
                .map(|g| (g.into(), name.clone(), vec![name.clone()]))
                .into(),
            ..Default::default()
        };
        let before = s.clone();
        for (group, value, tone) in [
            ("g:a", "25 ms", crate::LatencyTone::Fast),
            ("g:b", "Timeout", crate::LatencyTone::Slow),
        ] {
            s.latencies.entry(group.into()).or_default().insert(
                name.clone(),
                TrayLatency {
                    measured: value == "25 ms",
                    text: value.into(),
                    tone,
                },
            );
        }
        assert!(same_layout(&before, &s) && !same_values(&before, &s));
        for (row, value) in rows(&s).iter().zip(["25 ms", "Timeout"]) {
            let Row::Branch(group, true, items) = row else {
                panic!()
            };
            assert_eq!(group.ends_with("25 ms"), value == "25 ms");
            assert!(!group.contains("Timeout"));
            assert!(matches!(items.as_slice(), [
                Row::Item(text, Action::Select(g, n), Some(true), true)
            ] if group.starts_with(g) && n == &name && label(text).ends_with(value)));
        }
        s.latencies.remove("g:b");
        assert!(matches!(&rows(&s)[1], Row::Branch(_, _, items)
            if matches!(&items[0], Row::Item(text, ..) if text == &display_name(&name, 96))));
        s.tray_proxy_groups_display_mode = "hidden".into();
        let hidden = s.clone();
        s.latencies.clear();
        assert!(same_layout(&hidden, &s) && same_values(&hidden, &s));
    }

    #[test]
    fn large_untruncated_group_offers_search() {
        let s = State {
            running: true,
            tray_menu: vec!["proxies".into()],
            tray_proxy_groups_display_mode: "inline".into(),
            groups: vec![(
                "G".into(),
                "0".into(),
                (0..SEARCH_THRESHOLD).map(|i| i.to_string()).collect(),
            )],
            ..Default::default()
        };
        assert!(matches!(&rows(&s)[0], Row::Branch(_, true, items)
            if matches!(items.last(), Some(Row::Item(_, Action::MoreProxies(g), None, true)) if g == "G")));
    }

    #[test]
    fn a_new_application_release_refreshes_only_visible_update_items() {
        let mut old = State::default();
        let mut new = State {
            update_available: true,
            ..old.clone()
        };
        assert!(!same_layout(&old, &new));
        assert!(rows(&new).iter().any(|row| matches!(row,
            Row::Item(title, Action::CheckUpdates, None, true) if title.ends_with("NEW"))));
        old.tray_menu = vec!["settings".into()];
        new.tray_menu.clone_from(&old.tray_menu);
        assert!(same_layout(&old, &new));
    }

    #[test]
    fn app_actions_follow_settings_by_default_and_respect_custom_order() {
        assert!(rows(&State::default()).windows(3).any(|items| matches!(
            items,
            [
                Row::Item(_, Action::Settings, _, true),
                Row::Item(_, Action::About, _, true),
                Row::Item(_, Action::CheckUpdates, _, true)
            ]
        )));
        let s = State {
            language: "zh-CN".into(),
            tray_menu: vec!["tray_check_updates".into(), "about".into()],
            ..Default::default()
        };
        assert!(matches!(rows(&s).as_slice(), [
            Row::Item(check, Action::CheckUpdates, None, true),
            Row::Item(about, Action::About, None, true)
        ] if check == "检查更新" && about == "关于 JetClash"));
    }

    #[test]
    fn lifecycle_routes_follow_confirmed_state() {
        assert!(
            rows(&State::default())
                .iter()
                .any(|row| { matches!(row, Row::Item(_, Action::RestartApp, None, true)) })
        );
        let mut s = State {
            language: "en".into(),
            tray_menu: ["tray_restart_app", "restart_clash", "lightweight_mode"]
                .map(String::from)
                .into(),
            ..Default::default()
        };
        assert!(matches!(rows(&s).as_slice(), [
            Row::Item(name, Action::RestartApp, None, true),
            Row::Item(_, Action::Restart, None, false),
            Row::Item(enter, Action::Lightweight, None, true)
        ] if name == "Restart JetClash" && enter == "Enter lightweight mode"));
        let old = s.clone();
        s.lightweight = true;
        assert!(!same_layout(&old, &s));
        s.running = true;
        assert!(matches!(rows(&s).as_slice(), [
            Row::Item(_, Action::RestartApp, None, true),
            Row::Item(_, Action::Restart, None, true),
            Row::Item(exit, Action::ExitLightweight, None, true)
        ] if exit == "Exit lightweight mode"));
        let old = s.clone();
        s.restart_blocked = true;
        assert!(!same_layout(&old, &s));
        assert!(matches!(
            rows(&s).as_slice(),
            [
                Row::Item(_, Action::RestartApp, None, false),
                Row::Item(_, Action::Restart, None, false),
                _
            ]
        ));
    }

    #[test]
    fn connection_and_folder_commands_respect_order_and_availability() {
        for running in [false, true] {
            let s = State {
                running,
                tray_menu: [
                    "tray_logs_dir",
                    "conf_dir",
                    "tray_close_all_connections",
                    "copy_env",
                ]
                .map(String::from)
                .into(),
                ..Default::default()
            };
            assert!(matches!(rows(&s).as_slice(), [
                Row::Item(_, Action::OpenLogs, None, true),
                Row::Item(_, Action::OpenData, None, true),
                Row::Item(_, Action::CloseConnections, None, close),
                Row::Item(_, Action::CopyEnv, None, copy)
            ] if *close == running && *copy == running));
        }
    }

    #[test]
    fn host_overflow_links_follow_their_group_and_display_mode() {
        let mut s = State {
            running: true,
            tray_menu: vec!["tray_proxies".into()],
            tray_proxy_groups_display_mode: "inline".into(),
            groups: vec![("a&b".into(), "node".into(), vec!["node".into()])],
            ..Default::default()
        };
        let before = s.clone();
        s.truncated_groups.push("a&b".into());
        assert!(!same_layout(&before, &s));
        let before = s.clone();
        s.more_groups = true;
        assert!(!same_layout(&before, &s));
        let menu = rows(&s);
        let [
            Row::Branch(_, true, items),
            Row::Item(_, Action::MoreProxies(all), None, true),
        ] = menu.as_slice()
        else {
            panic!()
        };
        assert!(all.is_empty());
        assert!(matches!(items.as_slice(), [
            Row::Item(_, Action::Select(_, _), Some(true), _),
            Row::Item(_, Action::MoreProxies(group), None, true)
        ] if group == "a&b"));
        s.tray_proxy_groups_display_mode = "hidden".into();
        assert!(matches!(
            rows(&s).as_slice(),
            [Row::Item(_, Action::Show, _, _)]
        ));
        let before = s.clone();
        s.groups.clear();
        s.truncated_groups.clear();
        s.more_groups = false;
        assert!(same_layout(&before, &s) && same_values(&before, &s));
    }

    #[test]
    fn oversized_lists_preserve_active_choices_and_offer_an_exit() {
        let choices: Vec<_> = (0..2000).map(|i| i.to_string()).collect();
        let s = State {
            running: true,
            tray_menu: vec!["proxies".into(), "profiles".into()],
            groups: (0..10)
                .map(|i| (i.to_string(), "1999".into(), choices.clone()))
                .collect(),
            profiles: choices.iter().map(|id| (id.clone(), id.clone())).collect(),
            active: "1999".into(),
            ..Default::default()
        };
        let menu = rows(&s);
        let [Row::Branch(_, true, groups), Row::Branch(_, true, profiles)] = menu.as_slice() else {
            panic!()
        };
        assert!(
            matches!(groups.last(), Some(Row::Item(_, Action::MoreProxies(g), _, _)) if g.is_empty())
        );
        let mut total = 0;
        for row in &groups[..groups.len() - 1] {
            let Row::Branch(group, true, items) = row else {
                panic!()
            };
            assert!(
                matches!(items.last(), Some(Row::Item(_, Action::MoreProxies(g), _, _)) if *group == format!("{g} · 1999"))
            );
            assert!(items.iter().any(|row| matches!(row, Row::Item(_, Action::Select(_, n), Some(true), _) if n == "1999")));
            total += items.len() - 1;
        }
        assert!(total <= MAX_CHOICES + 1);
        assert!(profiles.len() <= MAX_PROFILES + 4);
        assert!(
            matches!(&profiles[MAX_PROFILES], Row::Item(_, Action::Profile(id), Some(true), _) if id == "1999")
        );
        assert!(matches!(
            &profiles[MAX_PROFILES + 1],
            Row::Item(_, Action::Show, _, _)
        ));
        assert_eq!(label(&"翼".repeat(200)).chars().count(), 97);
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn native_rechecks_follow_confirmed_state_and_rebuild_when_needed() {
        let old = State {
            running: true,
            mode: "rule".into(),
            active: "a".into(),
            profiles: vec![("a".into(), "A".into()), ("b".into(), "B".into())],
            groups: vec![("G".into(), "1".into(), vec!["1".into(), "2".into()])],
            ..Default::default()
        };
        let mut next = old.clone();
        next.system = true;
        next.tun = true;
        next.tray_speed = true;
        next.mode = "GLOBAL".into();
        next.active = "b".into();
        next.groups[0].1 = "2".into();
        assert!(same_layout(&old, &next) && !same_values(&old, &next));
        assert!(!native::can_recheck(&old, &next));
        let mut tick = old.clone();
        tick.latencies.entry("G".into()).or_default().insert(
            "2".into(),
            TrayLatency {
                measured: true,
                text: "30 ms".into(),
                tone: crate::LatencyTone::Fast,
            },
        );
        assert!(native::can_recheck(&old, &tick));
        tick.latencies.get_mut("G").unwrap().insert(
            "1".into(),
            TrayLatency {
                measured: true,
                text: "31 ms".into(),
                tone: crate::LatencyTone::Fast,
            },
        );
        assert_eq!(native::can_recheck(&old, &tick), cfg!(target_os = "macos"));
        for action in [
            Action::ToggleSystem,
            Action::ToggleTun,
            Action::ToggleTraySpeed,
            Action::Mode("global".into()),
            Action::Profile("b".into()),
            Action::Select("G".into(), "2".into()),
        ] {
            assert_eq!(native::confirmed(&action, &old), Some(false));
            assert_eq!(native::confirmed(&action, &next), Some(true));
        }
        next.groups[0].2.push("3".into());
        assert!(!same_layout(&old, &next));
        next.groups[0].2.resize(MAX_PER_GROUP + 1, "N".into());
        let mut shifted = next.clone();
        shifted.groups[0].1 = "N".into();
        assert!(!native::can_recheck(&next, &shifted));
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn speed_ticks_deduplicate_clear_and_retry_failed_writes() {
        let mut last = String::new();
        let mut writes = 0;
        for tick in 0..10_000 {
            native::publish_speed(&mut last, &(tick / 10).to_string(), |_| {
                writes += 1;
                Ok(())
            })
            .unwrap();
        }
        assert_eq!(writes, 1000);
        assert!(native::publish_speed(&mut last, "", |_| anyhow::bail!("failed")).is_err());
        assert_eq!(last, "999");
        native::publish_speed(&mut last, "", |_| Ok(())).unwrap();
        assert!(last.is_empty());
        native::publish_speed(&mut last, "", |_| panic!("duplicate clear")).unwrap();
    }

    #[test]
    fn flycat_icons_decode_at_native_sizes() {
        for png in [
            include_bytes!("../../../assets/tray.png").as_slice(),
            include_bytes!("../../../assets/tray-template.png").as_slice(),
        ] {
            for edge in [32, 36, 48] {
                let rgba = pixels(png, edge).unwrap();
                assert_eq!(rgba.len(), (edge * edge * 4) as usize);
                assert!(rgba.as_chunks::<4>().0.iter().any(|pixel| pixel[3] != 0));
            }
        }
    }

    #[test]
    fn click_fixtures() {
        assert_eq!(click("disabled"), None);
        assert!(!opens_menu("disabled"));
        assert!(opens_menu("tray_menu"));
        assert_eq!(opens_menu(""), cfg!(target_os = "macos"));
        assert_eq!(click("tray_menu"), None);
        assert_eq!(click("main_window"), Some(Action::Show));
        assert_eq!(click("system_proxy"), Some(Action::ToggleSystem));
        assert_eq!(click("tun_mode"), Some(Action::ToggleTun));
        assert_eq!(click("unknown"), click(""));
        assert_eq!(click("").is_none(), cfg!(target_os = "macos"));
    }

    #[test]
    fn custom_order_filters_duplicates_and_empty_sections() {
        let mut s = State {
            language: "zh-CN".into(),
            tray_menu: [
                "separator",
                "tray_tun_mode",
                "separator",
                "unknown",
                "proxies",
                "separator",
                "tun_mode",
                "dashboard",
                "separator",
            ]
            .map(String::from)
            .into(),
            tray_proxy_groups_display_mode: "hidden".into(),
            groups: vec![("Group".into(), "A".into(), vec!["A".into()])],
            ..Default::default()
        };
        assert!(matches!(rows(&s).as_slice(), [
            Row::Item(name, Action::ToggleTun, _, true), Row::Separator,
            Row::Item(_, Action::Show, _, true)
        ] if name == "TUN 模式"));
        s.tray_menu = vec!["unknown".into()];
        assert!(matches!(
            rows(&s).as_slice(),
            [Row::Item(_, Action::Show, _, true)]
        ));
    }

    #[test]
    fn default_menu_puts_mode_and_profile_above_proxy_groups() {
        let s = State {
            running: true,
            active: "p".into(),
            mode: "rule".into(),
            profiles: vec![("p".into(), "Work".into())],
            groups: vec![("G".into(), "A".into(), vec!["A".into()])],
            tray_proxy_groups_display_mode: "inline".into(),
            ..Default::default()
        };
        assert!(matches!(rows(&s).as_slice(), [
            Row::Item(_, Action::Show, ..), Row::Separator,
            Row::Branch(mode, ..), Row::Branch(profile, ..), Row::Separator,
            Row::Branch(group, ..), Row::Separator, Row::Item(_, Action::ToggleSystem, ..), ..
        ] if mode.ends_with("Rule") && profile.ends_with("Work") && group == "G · A"));
    }

    #[test]
    fn inline_modes_and_groups_follow_core_state() {
        let mut s = State {
            tray_menu: vec!["outbound_modes".into(), "proxies".into()],
            tray_inline_outbound_modes: true,
            tray_proxy_groups_display_mode: "inline".into(),
            mode: "direct".into(),
            groups: vec![("Group".into(), "A".into(), vec!["A".into()])],
            ..Default::default()
        };
        for running in [false, true] {
            s.running = running;
            let menu = rows(&s);
            assert_eq!(menu.len(), 4);
            assert!(
                matches!(&menu[2], Row::Item(_, Action::Mode(key), Some(true), enabled)
                if key == "direct" && *enabled == running)
            );
            assert!(matches!(&menu[3], Row::Branch(group, enabled, _)
                if group == if running { "Group · A" } else { "Group" } && *enabled == running));
        }
    }

    #[test]
    fn stopped_core_keeps_start_and_proxy_recovery_available() {
        let menu = rows(&State {
            language: "zh-CN".into(),
            system: true,
            ..State::default()
        });
        assert!(matches!(&menu[2], Row::Branch(_, false, _)));
        assert!(matches!(&menu[3], Row::Branch(_, true, _)));
        assert!(matches!(&menu[5], Row::Branch(_, false, _)));
        assert!(
            menu.iter()
                .any(|row| matches!(row, Row::Item(_, Action::ToggleSystem, Some(true), true)))
        );
        assert!(menu.iter().any(|row| matches!(row,
            Row::Item(name, Action::ToggleCore, None, true) if name == "启动内核")));
        assert!(
            menu.iter()
                .any(|row| matches!(row, Row::Item(_, Action::Restart, None, false)))
        );
    }

    #[test]
    fn ordered_choices_and_opaque_ids() {
        let s = State {
            running: true,
            language: "zh-TW".into(),
            mode: "Rule".into(),
            groups: vec![("a:b".into(), "x&y".into(), vec!["z".into(), "x&y".into()])],
            profiles: vec![("quit".into(), "A".into()), ("b".into(), "A".into())],
            active: "b".into(),
            ..State::default()
        };
        let menu = rows(&s);
        let Row::Branch(_, true, modes) = &menu[2] else {
            panic!()
        };
        assert!(
            matches!(&modes[0], Row::Item(t, Action::Mode(m), Some(true), _) if t == "規則" && m == "rule")
        );
        let Row::Branch(_, true, groups) = &menu[5] else {
            panic!()
        };
        let Row::Branch(_, true, choices) = &groups[0] else {
            panic!()
        };
        assert!(
            matches!(&choices[1], Row::Item(_, Action::Select(g, n), Some(true), _) if g == "a:b" && n == "x&y")
        );
        let Row::Branch(_, true, profiles) = &menu[3] else {
            panic!()
        };
        assert!(
            matches!(&profiles[0], Row::Item(_, Action::Profile(id), Some(false), _) if id == "quit")
        );
        assert!(
            matches!(&profiles[1], Row::Item(_, Action::Profile(id), Some(true), _) if id == "b")
        );
        assert_eq!(
            label("a\0&b_\t"),
            if cfg!(target_os = "linux") {
                "a &b__ "
            } else {
                "a &&b_ "
            }
        );
    }
}
