use super::*;
use jetclash_desktop::{Action, Desktop, State as TrayState};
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

fn tray_choices(group: &Group, count: usize) -> Vec<&Node> {
    let mut choices: Vec<_> = group.nodes.iter().take(count).collect();
    if count > 0
        && count < group.nodes.len()
        && !group.now.is_empty()
        && !choices.iter().any(|node| node.name == group.now)
        && let Some(selected) = group.nodes[count..]
            .iter()
            .find(|node| node.name == group.now)
    {
        choices.pop();
        choices.insert(0, selected);
    }
    choices
}

fn tray_latency(delay: Delay) -> Option<String> {
    Some(match delay {
        Delay::Measured(ms) => format!("{ms} ms"),
        Delay::Timeout => t("超时", "Timeout").into(),
        Delay::Error => t("失败", "Failed").into(),
        Delay::Testing => t("测速中", "Testing").into(),
        Delay::Untested => return None,
    })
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
    let choices = tray_choices(&group, 80);
    assert_eq!(choices.len(), 80);
    assert_eq!(choices[0].delay, Some(999));
    assert_eq!(choices[79].name, "78");
    group.now = "removed".into();
    assert_eq!(tray_choices(&group, 1)[0].name, "0");
    assert_eq!(tray_latency(Delay::Measured(37)).as_deref(), Some("37 ms"));
    assert_eq!(tray_latency(Delay::Untested), None);
}

#[derive(Default)]
pub(super) struct Integration {
    handle: Option<Desktop>,
    state: TrayState,
    hidden_since: Option<Instant>,
    lightweight: bool,
    restart: Restart,
    hotkeys: BTreeMap<String, String>,
    observed_hotkeys_enabled: bool,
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
    pub(super) fn tray_group(&self, name: &str) -> Option<&Group> {
        self.groups.iter().find(|g| {
            self.core.running
                && g.name == name
                && g.selectable
                && (!g.hidden || self.state.preferences.show_hidden_groups)
                && proxies::in_mode(name, self.state.network.mode, true)
        })
    }

    pub(super) fn init_desktop(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if !driven() {
            #[cfg(target_os = "macos")]
            let icon = include_bytes!("../../assets/tray-template.png");
            #[cfg(not(target_os = "macos"))]
            let icon = include_bytes!("../../assets/tray.png");
            match Desktop::new(icon) {
                Ok(tray) => self.desktop.handle = Some(tray),
                Err(e) => self.notify(
                    format!("{}: {e}", t("托盘不可用", "Tray unavailable")),
                    true,
                    cx,
                ),
            }
            self.apply_hotkeys(cx);
            self.sync_desktop(cx);
        }
        let view = cx.weak_entity();
        w.on_window_should_close(cx, move |w, cx| {
            view.update(cx, |app, cx| app.should_close(w, cx))
                .unwrap_or(true)
        });
        let silent = self.queued.is_empty() && self.state.preferences.silent;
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
                    format!(
                        "{}: {err}",
                        t("快捷键未注册", "Couldn’t register shortcuts")
                    ),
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
        let speed = self.tray_speed();
        if let Some(handle) = &mut self.desktop.handle
            && let Err(e) = handle.update_speed(&speed)
        {
            self.notify(e.to_string(), true, cx);
        }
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
        let show_groups = p.tray_proxy_groups_display_mode != "hidden"
            && (p.tray_menu.is_empty()
                || p.tray_menu
                    .iter()
                    .any(|key| matches!(key.as_str(), "proxies" | "tray_proxies")));
        let mut menu_groups = self
            .groups
            .iter()
            .take(if show_groups { self.groups.len() } else { 0 })
            .filter(|g| proxies::in_mode(&g.name, self.state.network.mode, true))
            .filter(|g| g.selectable && (!g.hidden || p.show_hidden_groups))
            .filter(|g| !g.nodes.is_empty());
        let mut groups = Vec::new();
        while remaining > 0 && groups.len() < 50 {
            let Some(g) = menu_groups.next() else {
                break;
            };
            let count = g.nodes.len().min(remaining).min(80);
            remaining -= count;
            let mut nodes = Vec::with_capacity(count);
            let mut values = BTreeMap::new();
            for node in tray_choices(g, count) {
                if self.core.running
                    && let Some(text) = tray_latency(self.delay_for(g, node))
                {
                    values.insert(node.name.clone(), text);
                }
                nodes.push(node.name.clone());
            }
            if !values.is_empty() {
                latencies.insert(g.name.clone(), values);
            }
            if count < g.nodes.len() {
                truncated_groups.push(g.name.clone());
            }
            groups.push((g.name.clone(), g.now.clone(), nodes));
        }
        self.desktop.state = TrayState {
            running: self.core.running,
            service: self.core.service,
            lightweight: self.desktop.lightweight,
            system: self.core.system,
            tun: self.core.tun,
            mode: self.state.network.mode.as_str().into(),
            language: i18n::language().into(),
            active: self.state.active.to_string(),
            profiles: self
                .state
                .profiles
                .iter()
                .map(|p| (p.id.to_string(), profiles::display_name(p)))
                .collect(),
            groups,
            latencies,
            truncated_groups,
            more_groups: menu_groups.next().is_some(),
            tray_menu: p.tray_menu.clone(),
            tray_event: p.tray_event.clone(),
            tray_inline_outbound_modes: p.tray_inline_outbound_modes,
            tray_proxy_groups_display_mode: p.tray_proxy_groups_display_mode.clone(),
            speed: self.tray_speed(),
        };
        if let Some(handle) = &mut self.desktop.handle
            && let Err(err) = handle.update(&self.desktop.state)
        {
            self.notify(err.to_string(), true, cx);
        }
    }
    pub(super) fn copy_env(&mut self, cx: &mut Context<Self>) {
        let Some(port) = self.core.usable_port() else {
            return self.notify(t("请先启动内核", "Start Mihomo first").into(), true, cx);
        };
        match jetclash_diagnostics::env_script(&self.state.preferences.env_type, port) {
            Ok(text) => self.copy(text, cx),
            Err(e) => self.notify(e.to_string(), true, cx),
        }
    }
    fn poll_desktop(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if let Some(notice) = &mut self.notice
            && notice
                .opened
                .is_some_and(|start| start.elapsed().as_secs() >= if notice.error { 9 } else { 3 })
        {
            notice.opened = None;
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
                if matches!(self.desktop.restart, Restart::Stopping(_))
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
        self.delays.clear();
        self.delays.shrink_to_fit();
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
    pub(super) fn drive_lite(
        &mut self,
        key: &Keystroke,
        w: &Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let m = key.modifiers;
        if self.modal() || !(m.control && m.alt && m.shift) || m.platform {
            return false;
        }
        match key.key.as_str() {
            "f10" if !self.suspended => {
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
                t(
                    "托盘不可用，窗口将保持打开",
                    "No tray is available. The window will stay open.",
                )
                .into(),
                true,
                cx,
            );
        }
    }
    fn can_restart(&self) -> bool {
        !cfg!(test)
            && !driven()
            && !self.script.busy
            && !self.modal()
            && self.preview_glass.is_none()
            && self.pref_pending.is_none()
            && self.pending.is_empty()
            && self.queued.is_empty()
            && !self.core.service
            && !self.core.recovery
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
                        t("关闭全部连接？", "Close all connections?").into(),
                        t(
                            "正在进行的传输可能中断。",
                            "Transfers in progress may be interrupted.",
                        )
                        .into(),
                        Command::Close(None),
                        w,
                        cx,
                    );
                }
            }
            Action::ToggleCore => self.send(
                if self.core.running {
                    Command::Stop
                } else {
                    Command::Start
                },
                cx,
            ),
            Action::ToggleSystem => self.send(Command::System(!self.core.system), cx),
            Action::ToggleTun => {
                show_window(w, cx);
                self.toggle_tun(w, cx);
            }
            Action::Restart => {
                if self.core.running && !self.core.service {
                    self.send(Command::Restart, cx);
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
                    self.send(Command::Mode(mode), cx);
                }
            }
            Action::Select(group, name) => self.send(
                Command::Select {
                    group,
                    node: Some(name),
                },
                cx,
            ),
            Action::Profile(id) => {
                if let Ok(id) = Uuid::parse_str(&id) {
                    self.send(Command::Activate(id), cx);
                }
            }
            Action::UpdateProfiles => self.refresh_profiles(None, cx),
            Action::ReactivateProfiles => self.send(Command::Reactivate, cx),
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
