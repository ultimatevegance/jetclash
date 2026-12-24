// SPDX-License-Identifier: GPL-3.0-only
use super::{Action, State, TrayLatency};
use anyhow::Result;
use image::{ImageFormat, ImageReader, Limits, imageops::FilterType};
use std::io::Cursor;

#[cfg(target_os = "macos")]
mod macos_style;
mod status;
use status::Status;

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
    "proxies",
    "profiles",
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
    Separator,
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
    match latency {
        Some(value) => format!("{}  ·  {name}", value.text),
        None => name.to_owned(),
    }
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
        && (s.tray_menu.is_empty()
            || s.tray_menu
                .iter()
                .any(|k| k.strip_prefix("tray_").unwrap_or(k) == key))
}

// Speed is independent of the menu. Ignore data for omitted sections, too.
fn same_layout(a: &State, b: &State) -> bool {
    a.switch_failed == b.switch_failed
        && a.running == b.running
        && a.tun_unknown == b.tun_unknown
        && a.restart_blocked == b.restart_blocked
        && a.lightweight == b.lightweight
        && a.language == b.language
        && a.tray_menu == b.tray_menu
        && a.tray_inline_outbound_modes == b.tray_inline_outbound_modes
        && a.tray_proxy_groups_display_mode == b.tray_proxy_groups_display_mode
        && (!visible(b, "profiles") || a.profiles == b.profiles)
        && (!visible(b, "proxies")
            || (a.more_groups == b.more_groups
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
            || (a.latencies == b.latencies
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
    let modes = [
        ("rule", t("Rule")),
        ("global", t("Global")),
        ("direct", t("Direct")),
    ]
    .into_iter()
    .map(|(key, text)| {
        Row::Item(
            text.into(),
            Mode(key.into()),
            Some(s.mode.eq_ignore_ascii_case(key)),
            s.running,
        )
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
            groups.push(Branch(
                group.clone(),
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
    if visible(s, "profiles") {
        profiles.extend(
            limited(&s.profiles, MAX_PROFILES, |(id, _)| id == &s.active)
                .map(|(id, name)| checked(name, Profile(id.clone()), id == &s.active)),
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
        (
            "outbound_modes",
            Branch(t("Proxy mode").into(), s.running, modes),
        ),
        (
            "proxies",
            Branch(
                t("Proxy groups").into(),
                s.running && !groups.is_empty(),
                groups,
            ),
        ),
        (
            "profiles",
            Branch(t("tray::Profiles").into(), true, profiles),
        ),
        (
            "system_proxy",
            checked(t("System proxy"), ToggleSystem, s.system),
        ),
        ("tun_mode", checked(t("TUN mode"), ToggleTun, s.tun)),
        (
            "tray_speed",
            checked(t("Show speed in tray"), ToggleTraySpeed, s.tray_speed),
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
        ("check_updates", item(t("Check for Updates"), CheckUpdates)),
        ("exit", item(t("Quit JetClash"), Quit)),
    ]);
    let order: Vec<_> = if s.tray_menu.is_empty() {
        DEFAULT_TRAY_MENU.to_vec()
    } else {
        s.tray_menu.iter().map(String::as_str).collect()
    };
    let mut result = Vec::new();
    for key in order {
        let key = key.strip_prefix("tray_").unwrap_or(key);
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
    type Routes = HashMap<MenuId, Route>;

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
                live: Routes::new(),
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
                if let Some(route) = self.live.get(&id) {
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
            let (menu, routes) = self.pending.take()?;
            self.live = routes;
            Some(menu)
        }
    }

    #[test]
    fn queued_retry_uses_live_routes_across_repeated_rebuilds() {
        let mut menus = Menus::new();
        let routes = |id: &str, action| {
            Routes::from([(
                MenuId::new(id),
                Route {
                    action,
                    check: None,
                    #[cfg(target_os = "macos")]
                    ns_item: None,
                },
            )])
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
        assert!(menus.latest().contains_key(&MenuId::new("latest")));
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

    // A changed selection in a truncated list may bring a new item into view.
    // In that case regenerate the routes along with the menu.
    pub(super) fn can_recheck(a: &State, b: &State) -> bool {
        if visible(b, "profiles") && a.active != b.active && b.profiles.len() > MAX_PROFILES {
            return false;
        }
        if !visible(b, "proxies")
            || a.groups
                .iter()
                .zip(&b.groups)
                .all(|(old, new)| old.1 == new.1)
        {
            return true;
        }
        let groups = b.groups.iter().take(MAX_GROUPS);
        groups
            .clone()
            .all(|(_, _, choices)| choices.len() <= MAX_PER_GROUP)
            && groups.map(|(_, _, choices)| choices.len()).sum::<usize>() <= MAX_CHOICES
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
        append: &dyn Fn(&dyn IsMenuItem) -> tray_icon::menu::Result<()>,
    ) -> Result<()> {
        for row in rows {
            match row {
                Row::Item(text, action, None, enabled) => {
                    let item = MenuItem::new(label(&text), enabled, None);
                    append(&item)?;
                    if enabled {
                        routes.insert(
                            item.id().clone(),
                            Route {
                                action,
                                check: None,
                                #[cfg(target_os = "macos")]
                                ns_item: None,
                            },
                        );
                    }
                }
                Row::Item(text, action, Some(value), enabled) => {
                    let item = CheckMenuItem::new(label(&text), enabled, value, None);
                    append(&item)?;
                    #[cfg(target_os = "macos")]
                    let ns_item = if let Action::Select(group, name) = &action {
                        let ns_item = macos_style::last_menu_item(parent_ns);
                        if let Some(ns) = &ns_item {
                            let lat = latency(state, group, name);
                            macos_style::style_proxy_item(ns, &sanitize_text(name), lat);
                        }
                        ns_item
                    } else {
                        None
                    };
                    #[cfg(not(target_os = "macos"))]
                    let _ = state;
                    // Keep disabled checks in sync too (e.g. saved mode while stopped).
                    routes.insert(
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
                    let menu = Submenu::new(label(&text), enabled);
                    #[cfg(target_os = "macos")]
                    let child_ns = menu.ns_menu();
                    append_rows(
                        children,
                        state,
                        routes,
                        #[cfg(target_os = "macos")]
                        child_ns,
                        &|item| menu.append(item),
                    )?;
                    append(&menu)?;
                }
                Row::Separator => append(&PredefinedMenuItem::separator())?,
            }
        }
        Ok(())
    }

    pub(crate) struct Tray {
        icon: TrayIcon,
        base: Vec<u8>,
        status: Status,
        menus: Menus<Menu>,
        last: Option<State>,
    }

    impl Tray {
        pub(crate) fn available(&self) -> bool {
            true
        }

        pub(crate) fn new(png: &[u8]) -> Result<Self> {
            let base = pixels(png, EDGE)?;
            let status = Status::STOPPED;
            let silhouette = cfg!(target_os = "macos");
            let initial = icon(status.render(&base, EDGE, silhouette))?;
            let builder = TrayIconBuilder::new().with_tooltip("JetClash");
            #[cfg(target_os = "macos")]
            let builder = if status.uses_template(silhouette) {
                builder.with_icon_templated(initial)
            } else {
                builder.with_icon(initial)
            };
            #[cfg(windows)]
            let builder = builder.with_icon(initial).with_menu_on_left_click(false);
            let mut tray = Self {
                icon: builder.build()?,
                base,
                status,
                menus: Menus::new(),
                last: None,
            };
            tray.update(&State::default())?;
            Ok(tray)
        }

        pub(crate) fn set_icon(&self, png: &[u8], template: bool) -> Result<()> {
            self.publish_icon(pixels(png, EDGE)?, template)
        }

        fn publish_icon(&self, rgba: Vec<u8>, template: bool) -> Result<()> {
            let icon = Some(icon(rgba)?);
            #[cfg(target_os = "macos")]
            if template {
                return Ok(self.icon.set_icon_templated(icon)?);
            }
            #[cfg(windows)]
            let _ = template;
            Ok(self.icon.set_icon(icon)?)
        }

        pub(crate) fn update_speed(&mut self, speed: &str) -> Result<()> {
            if let Some(last) = &mut self.last {
                publish_speed(&mut last.speed, speed, |speed| {
                    #[cfg(target_os = "macos")]
                    macos_style::set_speed_title(&self.icon, speed);
                    #[cfg(windows)]
                    self.icon
                        .set_tooltip(Some(format!("JetClash {}", speed.trim()).trim_end()))?;
                    Ok(())
                })?;
            }
            Ok(())
        }

        pub(crate) fn update(&mut self, state: &State) -> Result<()> {
            let status = Status::from(state);
            if self.status != status {
                let silhouette = cfg!(target_os = "macos");
                let template = status.uses_template(silhouette);
                self.publish_icon(status.render(&self.base, EDGE, silhouette), template)?;
                self.status = status;
            }
            self.update_speed(&state.speed)?;
            if let Some(last) = &mut self.last {
                let stable = same_layout(last, state);
                if stable && same_values(last, state) {
                    return Ok(());
                }
                if stable && can_recheck(last, state) {
                    let relabel = visible(state, "proxies") && last.latencies != state.latencies;
                    for route in self.menus.latest().values_mut() {
                        if relabel
                            && let Action::Select(group, name) = &route.action
                            && let Some((item, _)) = &route.check
                        {
                            let next = latency(state, group, name);
                            if latency(last, group, name) != next {
                                item.set_text(label(&proxy_text(name, next)));
                                #[cfg(target_os = "macos")]
                                if let Some(ns_item) = &route.ns_item {
                                    macos_style::style_proxy_item(
                                        ns_item,
                                        &sanitize_text(name),
                                        next,
                                    );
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
            let mut routes = Routes::new();
            #[cfg(target_os = "macos")]
            let root_ns = menu.ns_menu();
            append_rows(
                rows(state),
                state,
                &mut routes,
                #[cfg(target_os = "macos")]
                root_ns,
                &|item| menu.append(item),
            )?;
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
            let ids = MenuEvent::receiver().try_iter().map(|event| event.id);
            if let Some(menu) = self.menus.drain(ids, actions) {
                self.icon.set_menu(Some(Box::new(menu)));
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

fn sanitize_text(text: &str) -> String {
    // Keep very long subscription labels from pushing controls off screen.
    // Only the display text is shortened; routes retain the full value.
    let mut chars = text.chars();
    let mut text: String = chars
        .by_ref()
        .take(96)
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    if chars.next().is_some() {
        text.push('…');
    }
    text
}

fn label(text: &str) -> String {
    let text = sanitize_text(text);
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
            assert!(matches!(items.as_slice(), [
                Row::Item(text, Action::Select(g, n), Some(true), true)
            ] if g == group && n == &name && label(text).starts_with(value)));
        }
        s.latencies.remove("g:b");
        assert!(matches!(&rows(&s)[1], Row::Branch(_, _, items)
            if matches!(&items[0], Row::Item(text, ..) if text == &name)));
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
                matches!(items.last(), Some(Row::Item(_, Action::MoreProxies(g), _, _)) if g == group)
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
        assert!(native::can_recheck(&old, &next));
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
    fn existing_wing_icons_decode_at_native_sizes() {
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
                if group == "Group" && *enabled == running));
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
        assert!(matches!(&menu[3], Row::Branch(_, false, _)));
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
        let Row::Branch(_, true, groups) = &menu[3] else {
            panic!()
        };
        let Row::Branch(_, true, choices) = &groups[0] else {
            panic!()
        };
        assert!(
            matches!(&choices[1], Row::Item(_, Action::Select(g, n), Some(true), _) if g == "a:b" && n == "x&y")
        );
        let Row::Branch(_, true, profiles) = &menu[4] else {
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
