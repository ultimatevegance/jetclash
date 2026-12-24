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

fn tray_latency(delay: Delay) -> Option<jetclash_desktop::TrayLatency> {
    use jetclash_desktop::{LatencyTone, TrayLatency};
    Some(match delay {
        Delay::Measured(ms) => TrayLatency {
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
            text: t("Timeout").into(),
            tone: LatencyTone::Slow,
        },
        Delay::Error => TrayLatency {
            text: t("Failed").into(),
            tone: LatencyTone::Slow,
        },
        Delay::Testing => TrayLatency {
            text: t("Testing").into(),
            tone: LatencyTone::Testing,
        },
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
    assert_eq!(
        tray_latency(Delay::Measured(37)),
        Some(jetclash_desktop::TrayLatency {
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
    switches: Switches,
    handle: Option<Desktop>,
    state: TrayState,
    hidden_since: Option<Instant>,
    tun_prompt: Option<TunPrompt>,
    lightweight: bool,
    restart: Restart,
    hotkeys: BTreeMap<String, String>,
    observed_hotkeys_enabled: bool,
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
        self.sync_warning();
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

    fn sync_warning(&mut self) {
        let warning = self.desktop.switches.warning();
        if warning != self.desktop.state.switch_failed
            && let Some(handle) = &mut self.desktop.handle
        {
            self.desktop.state.switch_failed = warning;
            if handle.update(&self.desktop.state).is_err() {
                // Retry on the next poll without replacing the original error.
                self.desktop.state.switch_failed = !warning;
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
        self.sync_warning();
    }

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
            switch_failed: self.desktop.switches.warning(),
            running: self.core.running,
            restart_blocked: self.core.tun
                || self.core.tun_unknown
                || self.core.control_unavailable,
            lightweight: self.desktop.lightweight,
            system: self.core.system,
            tun: tun::active(&self.core),
            tun_unknown: tun::unknown(&self.core),
            mode: self.state.network.mode.as_str().into(),
            tray_speed: p.tray_speed,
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
            return self.notify(t("Start Mihomo first").into(), true, cx);
        };
        match jetclash_diagnostics::env_script(&self.state.preferences.env_type, port) {
            Ok(text) => self.copy(text, cx),
            Err(e) => self.notify(e.to_string(), true, cx),
        }
    }
    fn poll_desktop(&mut self, w: &mut Window, cx: &mut Context<Self>) {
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
        !cfg!(test)
            && !driven()
            && !self.script.busy
            && !self.modal()
            && self.preview_glass.is_none()
            && self.pref_pending.is_none()
            && self.pending.is_empty()
            && self.queued.is_empty()
            && !self.core.tun
            && !self.core.tun_unknown
            && !self.core.control_unavailable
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
        self.desktop.tun_prompt = None;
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
