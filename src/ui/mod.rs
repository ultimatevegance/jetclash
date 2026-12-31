mod about;
mod app_transfer;
mod chain;
mod dashboard;
mod desktop;
mod dialog;
mod focus;
mod i18n;
pub(crate) mod icons;
mod inspect;
mod profiles;
mod providers;
mod proxies;
mod settings;
mod share;
mod shell;
pub(crate) mod startup;
mod structured;
mod tests;
pub(crate) mod theme;
mod tun;
mod uwp;

use gpui::{prelude::*, *};
use gpui_kit::component::input::{self, Input, InputEvent, InputState};
use gpui_kit::component::slider::{SliderEvent, SliderState};
use i18n::{localized, t};
use icons::Icon;
use jetclash::{
    bridge::{self, Request},
    controller::{Group, Node, Provider, RuleTable},
    data::{Appearance, Mode, Network, Preferences, State},
    display::{Delay, Matcher, Search},
    metrics::Metrics,
    runtime::{CoreStatus, log::Record, update, vault::Backup},
    worker::{Client, Command, CoreProgress, CoreTarget, Event, InstallPhase, Probe, Watch},
};
use jetclash_backup::Entry;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use theme::*;
use uuid::Uuid;

#[cfg(target_os = "macos")]
pub use desktop::show_window;
pub use shell::{install, problem};

pub(crate) fn driven() -> bool {
    cfg!(all(debug_assertions, feature = "ui-driver"))
        && std::env::var_os("GPUI_KIT_DRIVER").is_some()
}

pub struct Session {
    pub root: PathBuf,
    pub state: Arc<State>,
    pub client: Client,
    pub events: async_channel::Receiver<Event>,
    pub initial: Vec<Request>,
    pub launch: startup::Launch,
    pub resuming_update: bool,
}

#[derive(Clone, Copy)]
enum RefreshJob {
    Single(Uuid),
    Batch,
    Finished { succeeded: usize, failed: usize },
}

pub struct JetClash {
    root: PathBuf,
    state: Arc<State>,
    client: Client,
    core: CoreStatus,
    core_version: Option<update::Status>,
    core_available: Option<String>,
    app_update: about::Check,
    app_transfer: app_transfer::Transfer,
    script: startup::Script,
    groups: Arc<Vec<Group>>,
    rules: Arc<RuleTable>,
    providers: Arc<Vec<Provider>>,
    provider_jobs: [providers::Progress; 2],
    delays: proxies::DelayCache,
    delay_store: proxies::DelayStore,
    logs: VecDeque<Record>,
    metrics: Metrics,
    revision: u64,
    testing: bool,
    updating: HashSet<Uuid>,
    refresh_failed: HashMap<Uuid, jetclash::worker::RefreshFailure>,
    refresh_tickets: HashMap<u64, RefreshJob>,
    profiles_list: ListState,
    profiles_minute: u64,
    probes: HashMap<u64, Probe>,
    backups: [Vec<Entry>; 2],
    webdav: bool,
    remembered: bool,
    page: Watch,
    focus: FocusHandle,
    modal_focus: FocusHandle,
    modal_layer: motion::ModalLayer,
    search: Entity<InputState>,
    search_options: Search,
    page_searches: shell::PageSearches,
    dialog: Option<dialog::Dialog>,
    chain_editor: Option<chain::ChainEditor>,
    structured_editor: Option<structured::Editor>,
    share: Option<share::Share>,
    uwp: Option<uwp::Uwp>,
    glass: Entity<SliderState>,
    preview_glass: Option<u8>,
    material: WindowBackgroundAppearance,
    notice: Option<shell::Notice>,
    pending: HashSet<u64>,
    pref_pending: Option<(u64, Preferences)>,
    queued: VecDeque<Request>,
    desktop: desktop::Integration,
    suspended: bool,
    home: dashboard::Dashboard,
    settings: settings::Settings,
    tun_service: tun::Service,
    proxies: proxies::Proxies,
    inspect: inspect::Inspector,
    diagnostics: tests::Diagnostics,
    profile_menu: Option<profiles::Panel>,
}

impl JetClash {
    pub fn new(session: Session, w: &mut Window, cx: &mut Context<Self>) -> Self {
        let Session {
            root,
            state,
            client,
            events,
            initial,
            launch,
            resuming_update,
        } = session;
        let focus = cx.focus_handle();
        focus.focus(w, cx);
        let search = cx.new(|cx| InputState::new(w, cx).placeholder(t("Search")));
        let glass = cx.new(|_| {
            SliderState::new()
                .min(0.)
                .max(80.)
                .step(1.)
                .default_value(f32::from(state.preferences.glass))
        });
        cx.subscribe_in(&glass, w, |app, _, event: &SliderEvent, w, cx| {
            match event {
                SliderEvent::Change(value) => {
                    app.preview_glass = Some(value.end().round() as u8);
                }
                SliderEvent::Release(value) => {
                    let value = value.end().round() as u8;
                    app.preview_glass = None;
                    if value != app.window_glass() {
                        app.prefs(cx, |p| p.glass = value);
                    }
                }
            }
            app.sync_material(w, cx);
            cx.notify();
        })
        .detach();
        cx.subscribe(&search, |app, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                if app.page == Watch::Profiles {
                    app.profile_menu = None;
                    app.profiles_list.reset(0);
                }
                app.revision = app.revision.wrapping_add(1);
                cx.notify();
            }
        })
        .detach();
        cx.observe_window_appearance(w, |app, w, cx| {
            if app.display_preferences().appearance == Appearance::System {
                theme::apply(Palette::new(app.display_preferences(), w.appearance()), cx);
                cx.notify();
            }
        })
        .detach();
        cx.observe_window_activation(w, |app, w, cx| {
            if w.is_window_active() {
                #[cfg(any(target_os = "macos", target_os = "windows"))]
                gpui_kit::base::apply_system_reduce_motion(cx);
                app.suspended = false;
                if app.state.preferences.language == "system" && i18n::activate("system", cx) {
                    app.refresh_language(w, cx);
                    app.sync_desktop(cx);
                }
            } else if let Some(share) = &mut app.share {
                share.hide();
                app.modal_focus.focus(w, cx);
            }
            app.present_switch(w, cx);
            app.watch(w);
            cx.notify();
        })
        .detach();
        cx.observe_window_visibility(w, |app, visibility, w, cx| {
            if visibility.is_visible() {
                app.suspended = false;
                cx.notify();
            } else {
                app.tun_service.dismiss_followup();
                app.close_share(w, cx);
            }
            app.present_switch(w, cx);
            app.watch(w);
        })
        .detach();
        // Coalesce snapshots arriving together into one render pass.
        cx.spawn_in(w, async move |view, cx| {
            while let Ok(first) = events.recv().await {
                if view
                    .update_in(cx, |app, w, cx| {
                        let mut changed = app.receive(first, w, cx);
                        for _ in 0..48 {
                            let Ok(event) = events.try_recv() else { break };
                            changed |= app.receive(event, w, cx);
                        }
                        if changed && !app.suspended {
                            cx.notify();
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
        let page = shell::page(&state.preferences.start_page).unwrap_or_default();
        let mut app = Self {
            delay_store: proxies::DelayStore::load(&root),
            diagnostics: tests::Diagnostics::load(&root, &state),
            root,
            material: background(&state.preferences),
            state,
            client,
            core: CoreStatus::default(),
            app_update: Default::default(),
            app_transfer: Default::default(),
            script: Default::default(),
            core_version: None,
            core_available: None,
            groups: Arc::default(),
            rules: Arc::default(),
            providers: Arc::default(),
            provider_jobs: Default::default(),
            delays: HashMap::new(),
            logs: VecDeque::new(),
            metrics: Metrics::default(),
            revision: 0,
            testing: false,
            updating: HashSet::new(),
            refresh_failed: HashMap::new(),
            refresh_tickets: HashMap::new(),
            profiles_minute: 0,
            profiles_list: ListState::new(0, ListAlignment::Top, px(160.)),
            probes: HashMap::new(),
            backups: Default::default(),
            webdav: false,
            remembered: false,
            page,
            focus,
            modal_focus: cx.focus_handle(),
            modal_layer: Default::default(),
            search,
            search_options: Search::default(),
            page_searches: Default::default(),
            dialog: None,
            chain_editor: None,
            structured_editor: None,
            share: None,
            uwp: None,
            glass,
            preview_glass: None,
            notice: None,
            pending: HashSet::new(),
            pref_pending: None,
            queued: initial.into(),
            desktop: Default::default(),
            suspended: false,
            home: Default::default(),
            settings: Default::default(),
            tun_service: Default::default(),
            proxies: Default::default(),
            inspect: Default::default(),
            profile_menu: None,
        };
        app.init_desktop(resuming_update, w, cx);
        app.watch(w);
        app.start_script(launch, cx);
        app
    }

    fn modal(&self) -> bool {
        self.dialog.is_some()
            || self.chain_editor.is_some()
            || self.share.is_some()
            || self.structured_editor.is_some()
            || self.uwp.is_some()
    }

    fn display_preferences(&self) -> &Preferences {
        self.pref_pending
            .as_ref()
            .map_or(&self.state.preferences, |(_, next)| next)
    }

    fn window_glass(&self) -> u8 {
        self.preview_glass
            .unwrap_or_else(|| self.display_preferences().glass)
    }

    // Preview locally while dragging. A failed save, a restore, or a second
    // preference edit must leave the native material and the slider in sync.
    fn sync_material(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let value = f32::from(self.window_glass());
        if self.glass.read(cx).value().end() != value {
            self.glass
                .update(cx, |slider, cx| slider.set_value(value, w, cx));
        }
        let requested = material(self.window_glass(), self.display_preferences().window_blur);
        if self.material != requested {
            w.set_background_appearance(requested);
            self.material = requested;
        }
    }

    fn watch(&self, w: &Window) {
        let page = if self.suspended || (!w.is_visible() && !driven()) {
            Watch::Hidden
        } else {
            self.page
        };
        let _ = self
            .client
            .send(Command::Watch(page, w.is_window_active() || driven()));
    }
    fn refresh_language(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        shell::menus(cx);
        self.search
            .update(cx, |s, cx| s.set_placeholder(t("Search"), w, cx));
        self.revision = self.revision.wrapping_add(1);
        cx.notify();
    }
    fn dispatch(&mut self, cmd: Command, cx: &mut Context<Self>) -> Option<u64> {
        self.dispatch_from(cmd, false, cx)
    }
    fn desktop_switch(&mut self, cmd: Command, cx: &mut Context<Self>) {
        self.dispatch_from(cmd, true, cx);
    }
    fn dispatch_from(
        &mut self,
        cmd: Command,
        desktop: bool,
        cx: &mut Context<Self>,
    ) -> Option<u64> {
        if self.app_transfer.stopping() {
            return None;
        }
        if driven()
            && matches!(&cmd,Command::System(_)|Command::Tun { .. }|Command::TunService(_)|Command::Network(_)
            if !matches!(&cmd,Command::Network(n) if !n.tun && !n.allow_lan))
        {
            let reason = match &cmd {
                Command::Tun { enabled: true, .. } => "TUN enable blocked",
                Command::Tun { enabled: false, .. } => "TUN cleanup blocked",
                _ => "System changes disabled during automation",
            };
            self.notify(reason.into(), true, cx);
            return None;
        }
        if driven()
            && let Command::ProfileDns {
                enabled: true,
                yaml,
                ..
            } = &cmd
            && (self.state.network.tun
                || self.state.network.allow_lan
                || !jetclash::runtime::config::network_section(yaml, "dns").is_ok_and(
                    |(body, _)| !body.keys().any(|key| key.eq_ignore_ascii_case("listen")),
                ))
        {
            self.notify("DNS listeners disabled during automation".into(), true, cx);
            return None;
        }
        let busy = matches!(
            cmd,
            Command::Start
                | Command::Stop
                | Command::StopForUpdate(_)
                | Command::ResumeAfterUpdate(_)
                | Command::Restart
                | Command::InstallCore { .. }
                | Command::RollbackCore(_)
                | Command::ResetCore(_)
                | Command::Reactivate
                | Command::System(_)
                | Command::Tun { .. }
                | Command::TunService(_)
                | Command::Network(_)
                | Command::ProfileDns { .. }
                | Command::Forwards(..)
                | Command::Activate(_)
                | Command::ApplyRules(..)
                | Command::ApplyImpact(_)
                | Command::UndoImpact(_)
                | Command::EditConnectionRule { .. }
                | Command::Restore(_)
        );
        let tun_target = match &cmd {
            Command::Tun { enabled, .. } => Some(*enabled),
            _ => None,
        };
        let switch = desktop::Switch::for_command(&cmd);
        match self.client.send(cmd) {
            Ok(ticket) => {
                if let Some(enabled) = tun_target {
                    self.tun_service.begin_switch(ticket, enabled);
                }
                if let Some(key) = switch {
                    self.switch_attempt(key, desktop.then_some(Ok(ticket)), cx);
                }
                if busy {
                    self.pending.insert(ticket);
                }
                cx.notify();
                Some(ticket)
            }
            Err(err) => {
                if desktop && let Some(key) = switch {
                    self.switch_attempt(key, Some(Err(err.to_string())), cx);
                } else {
                    self.notify(err.to_string(), true, cx);
                }
                None
            }
        }
    }
    fn send(&mut self, cmd: Command, cx: &mut Context<Self>) {
        self.dispatch(cmd, cx);
    }
    fn refreshing_all(&self) -> bool {
        self.refresh_tickets
            .values()
            .any(|job| !matches!(job, RefreshJob::Single(_)))
    }
    fn any_refresh_busy(&self) -> bool {
        !self.updating.is_empty() || !self.refresh_tickets.is_empty()
    }
    fn refresh_profiles(&mut self, id: Option<Uuid>, cx: &mut Context<Self>) {
        self.refresh_profiles_with(id, Command::Update(id), cx);
    }
    fn refresh_profiles_with(
        &mut self,
        id: Option<Uuid>,
        command: Command,
        cx: &mut Context<Self>,
    ) {
        if self.modal() || self.refreshing_all() {
            return;
        }
        let blocked = match id {
            Some(id) => {
                self.refresh_busy(id)
                    || !self
                        .state
                        .profile(id)
                        .is_ok_and(|profile| profile.source.is_some())
            }
            None => {
                self.any_refresh_busy() || !self.state.profiles.iter().any(|p| p.source.is_some())
            }
        };
        if !blocked && let Some(ticket) = self.dispatch(command, cx) {
            self.refresh_tickets
                .insert(ticket, id.map_or(RefreshJob::Batch, RefreshJob::Single));
        }
    }
    fn prefs(&mut self, cx: &mut Context<Self>, edit: impl FnOnce(&mut Preferences)) {
        let mut next = self
            .pref_pending
            .as_ref()
            .map(|(_, p)| p)
            .unwrap_or(&self.state.preferences)
            .clone();
        edit(&mut next);
        if let Some(ticket) = self.dispatch(Command::Preferences(Box::new(next.clone())), cx) {
            self.pref_pending = Some((ticket, next));
        }
    }
    fn probe(&mut self, probe: Probe, cx: &mut Context<Self>) {
        if self.probing(&probe) {
            return;
        }
        let probe = self.routed_probe(probe);
        if let Some(id) = self.dispatch(Command::Probe(probe.clone()), cx) {
            if matches!(probe, Probe::CoreRelease) {
                self.core_available = None;
            }
            self.probes.insert(id, probe);
        }
    }
    fn probing(&self, probe: &Probe) -> bool {
        self.probes.values().any(|p| match (probe, p) {
            (_, Probe::Via(path, test)) => {
                *path == self.test_path() && tests::overlaps(probe, test)
            }
            (Probe::Media(a), Probe::Media(b)) | (Probe::Sites(a), Probe::Sites(b)) => {
                a.is_none() || b.is_none() || a == b
            }
            (Probe::Ai(a), Probe::Ai(b)) => a.overlaps(*b),
            _ => p == probe,
        })
    }
    fn query(&self, cx: &App) -> String {
        self.search.read(cx).value().trim().to_owned()
    }
    fn matcher(&self, cx: &App) -> Matcher {
        self.search_options.compile(&self.query(cx))
    }
    fn delay_for(&self, group: &Group, node: &Node) -> Delay {
        proxies::lookup_delay(&self.delays, &self.state, group, node)
    }
    fn copy(&mut self, value: String, cx: &mut Context<Self>) {
        #[cfg(all(debug_assertions, feature = "ui-driver"))]
        if driven() {
            // The native automation process has no reason to touch a user's
            // pasteboard. Its disposable toast doubles as an in-memory sink.
            self.notify(t("Copied to clipboard").into(), false, cx);
            if let Some(notice) = &mut self.notice {
                notice.copied = Some(value);
            }
            return;
        }
        cx.write_to_clipboard(ClipboardItem::new_string(value));
        self.notify(t("Copied to clipboard").to_string(), false, cx);
    }
    fn notify(&mut self, value: String, error: bool, cx: &mut Context<Self>) {
        let kind = if error {
            shell::NoticeKind::Error
        } else {
            shell::NoticeKind::Success
        };
        self.show_notice(value, kind, cx);
    }
    fn show_notice(&mut self, value: String, kind: shell::NoticeKind, cx: &mut Context<Self>) {
        if kind == shell::NoticeKind::Error
            && let Some(dialog) = self.dialog.as_mut()
        {
            dialog.error = Some(localized(&value));
        } else {
            self.notice = Some(shell::Notice {
                value: localized(&value),
                kind,
                opened: Some(Instant::now()),
                #[cfg(all(debug_assertions, feature = "ui-driver"))]
                copied: None,
            });
        }
        cx.notify();
    }
    fn clear_probes(&mut self) {
        self.diagnostics.invalidate(&self.probes);
    }
    fn receive(&mut self, event: Event, w: &mut Window, cx: &mut Context<Self>) -> bool {
        let check_dialog = matches!(
            &event,
            Event::State(_)
                | Event::Core(_)
                | Event::CoreUpdateStatus(_)
                | Event::Groups(_)
                | Event::ImpactExpired
                | Event::Selection(..)
                | Event::ProviderProgress { .. }
                | Event::Rules(_)
        );
        let mut tray = false;
        match event {
            Event::StartupComplete => {
                #[cfg(all(debug_assertions, feature = "ui-driver"))]
                if driven() {
                    self.preview_update_tun(w, cx);
                }
                if self.tun_service.status.is_none() && !self.core.tun {
                    self.check_tun_service_on_launch(w, cx);
                }
                // The first controller readback precedes this event. A manual
                // check made while the engine started already covers this run.
                if self.display_preferences().check_app_on_launch
                    && matches!(self.app_update, about::Check::Idle)
                    && !driven()
                    && !cfg!(test)
                {
                    self.begin_app_check(cx);
                }
            }
            Event::UpdateTun(status) => self.update_tun_status(status, w, cx),
            Event::State(state) => {
                let old = std::mem::replace(&mut self.state, state);
                if old.preferences.pin_active_subscription
                    != self.state.preferences.pin_active_subscription
                    || (self.state.preferences.pin_active_subscription
                        && old.active != self.state.active)
                {
                    self.profiles_list.reset(0);
                }
                self.inspect.library_state_changed(&self.state);
                let profile_changed = old.active != self.state.active
                    || old.network.mode != self.state.network.mode
                    || !Arc::ptr_eq(&old.active().yaml, &self.state.active().yaml);
                let source_changed = profile_changed || proxies::source_changed(&old, &self.state);
                if source_changed
                    || old.active().selected != self.state.active().selected
                    || old.active().rule_library != self.state.active().rule_library
                {
                    self.clear_probes();
                    self.diagnostics
                        .route_changed(&self.state, &self.core, true);
                } else if old.preferences.test_sites != self.state.preferences.test_sites {
                    self.diagnostics.sites_changed(&self.probes);
                    self.diagnostics
                        .route_changed(&self.state, &self.core, false);
                }
                self.share_changed(w, cx);
                self.refresh_failed.retain(|id, _| {
                    matches!((old.profile(*id), self.state.profile(*id)), (Ok(a),Ok(b))
                        if a.source == b.source && a.last_refresh() == b.last_refresh()
                            && Arc::ptr_eq(&a.yaml, &b.yaml))
                });
                if old.preferences.language != self.state.preferences.language {
                    i18n::activate(&self.state.preferences.language, cx);
                    self.refresh_language(w, cx);
                }
                self.sync_material(w, cx);
                let prefs = &self.state.preferences;
                let reset_delays = source_changed
                    || old.preferences.timeout_ms != prefs.timeout_ms
                    || old.preferences.test_url != prefs.test_url;
                if old.preferences.appearance != prefs.appearance
                    || old.preferences.accent != prefs.accent
                    || old.preferences.custom_accent != prefs.custom_accent
                    || old.preferences.design_theme != prefs.design_theme
                    || old.preferences.vibrant_palette != prefs.vibrant_palette
                {
                    theme::apply(Palette::new(self.display_preferences(), w.appearance()), cx);
                }
                if old.preferences.hotkeys != prefs.hotkeys {
                    self.apply_hotkeys(cx);
                }
                if old.preferences.show_hidden_groups != self.state.preferences.show_hidden_groups {
                    self.desktop.test_generation += 1;
                }
                if profile_changed {
                    self.provider_jobs = Default::default();
                }
                if reset_delays
                    || old.active().group_test_urls != self.state.active().group_test_urls
                {
                    self.desktop.test_generation += 1;
                    if reset_delays {
                        self.delays.clear();
                    } else {
                        self.delays.retain(|group, _| {
                            old.active().group_test_urls.get(group.as_ref())
                                == self.state.active().group_test_urls.get(group.as_ref())
                        });
                    }
                    self.delay_store
                        .bind(&self.state, &self.groups, &mut self.delays);
                    self.proxies.measurements_finished();
                }
                tray = true;
            }
            Event::Core(status) => {
                self.desktop.core_changed(&self.core, &status);
                if status.instance != self.core.instance || status.running != self.core.running {
                    self.delays.clear();
                    if status.running {
                        // The new instance may publish exactly the same group snapshot.
                        self.delay_store
                            .restore(&self.state, &self.groups, &mut self.delays);
                    }
                    self.proxies.measurements_finished();
                }
                if tun::unknown(&status) != tun::unknown(&self.core)
                    || status.instance != self.core.instance
                {
                    self.tun_service.status = None;
                }
                if status.usable_port().is_none() || status.instance != self.core.instance {
                    self.metrics.stop();
                }
                if status.running != self.core.running
                    || status.control_unavailable != self.core.control_unavailable
                    || status.instance != self.core.instance
                    || status.mixed != self.core.mixed
                    || status.system != self.core.system
                    || status.tun != self.core.tun
                    || status.tun_unknown != self.core.tun_unknown
                {
                    self.clear_probes();
                    self.diagnostics.route_changed(&self.state, &status, false);
                }
                self.core = status;
                tray = true;
            }
            Event::CoreUpdateStatus(status) => {
                if self.core_version != status {
                    self.core_available = None;
                }
                self.core_version = status;
            }
            Event::CoreOffer(offer) => {
                self.core_available = Some(offer.tag().into());
                self.confirm_core_update(offer, w, cx);
            }
            Event::CoreAvailable(tag) => {
                self.core_available = Some(tag.clone());
                if !self.suspended && !self.modal() {
                    self.notify(
                        format!("Mihomo {tag} · {}", t("Update available")),
                        false,
                        cx,
                    );
                }
            }
            Event::CoreCurrent(tag) => {
                self.core_available = None;
                let detail = settings::updates::checked_version(
                    &self.core,
                    self.core_version.as_ref(),
                    &tag,
                );
                self.notify(detail, false, cx);
            }
            Event::CoreSelected(tag) => {
                self.core_available = None;
                self.notify(format!("Mihomo {tag} · {}", t("Core switched")), false, cx);
            }
            Event::CoreProgress(ticket) => {
                return self
                    .dialog
                    .as_ref()
                    .is_some_and(|d| d.ticket == Some(ticket));
            }
            Event::Traffic(ms, live) => {
                self.metrics.observe_with_interval(
                    ms,
                    live,
                    self.state.preferences.live_interval_ms,
                );
                self.home.invalidate_statistics();
                if self.state.preferences.tray_speed {
                    self.sync_speed(cx);
                }
                if !matches!(self.page, Watch::Home | Watch::Connections | Watch::Traffic) {
                    return false;
                }
            }
            Event::Groups(groups) => {
                // Invalidate queued tests on membership changes, not latency or selection updates.
                self.desktop.groups_changed(&self.groups, &groups);
                if desktop::retain_route_delays(&mut self.delays, &self.groups, &groups) {
                    self.delay_store
                        .bind_groups(&self.state, &groups, &mut self.delays);
                }
                self.groups = groups;
                tray = true;
            }
            Event::Selection(name, node) => {
                if let Some(group) = Arc::make_mut(&mut self.groups)
                    .iter_mut()
                    .find(|g| g.name == name)
                {
                    group.record_selection(node);
                }
                // State, published before Selection, already switched the
                // diagnostic scope to the complete (possibly linked) route.
                tray = true;
            }
            Event::Rules(rows) => {
                if self.page != Watch::Rules || self.suspended {
                    return false;
                }
                self.rules = rows;
            }
            Event::RulePreview(ticket, snapshot) => {
                self.inspect.rule_preview(ticket, snapshot);
            }
            Event::RuleImpact(ticket, result) => self.inspect.stage_impact(ticket, result),
            Event::Providers(rows) => self.providers = rows,
            Event::ProviderProgress {
                ticket,
                rules,
                done,
                total,
                failed,
            } => {
                self.provider_jobs[usize::from(rules)].record(ticket, done, total, failed);
            }
            Event::Logs(records) => {
                // Also fence batches queued before the worker saw Pause.
                let paused =
                    self.state.preferences.log_paused || self.display_preferences().log_paused;
                if !self.inspect.receive_logs(&mut self.logs, records, paused)
                    || self.page != Watch::Logs
                {
                    return false;
                }
            }
            Event::Delays(rows) => {
                self.delay_store
                    .observe(&mut self.delays, rows, self.testing);
                if !self.testing && !self.delay_store.finish(&mut self.delays, &self.root) {
                    self.notify(t("Could not save test results.").into(), true, cx);
                }
                // Repaint an open menu as batches arrive. Background sweeps
                // still commit the entire set just once at Testing(false).
                tray = !self.testing || (cfg!(target_os = "macos") && self.desktop.testing());
            }
            Event::Testing(busy) => {
                if self.testing && !busy {
                    self.proxies.measurements_finished();
                }
                self.testing = busy;
                if !busy {
                    if !self.delay_store.finish(&mut self.delays, &self.root) {
                        self.notify(t("Could not save test results.").into(), true, cx);
                    }
                    tray = true;
                }
            }
            Event::RetryImport(ticket) => self.offer_import_retry(ticket, cx),
            Event::Updating(id, busy) => {
                if busy {
                    if self.profile_menu == Some(profiles::Panel::Routes(id)) {
                        self.profile_menu = None;
                    }
                    self.updating.insert(id);
                    self.refresh_failed.remove(&id);
                } else {
                    self.updating.remove(&id);
                }
            }
            Event::RefreshFailed(id, failure) => {
                self.refresh_failed.insert(id, failure);
            }
            Event::RefreshSummary {
                ticket,
                succeeded,
                failed,
            } => {
                if let Some(job @ RefreshJob::Batch) = self.refresh_tickets.get_mut(&ticket) {
                    *job = RefreshJob::Finished { succeeded, failed };
                }
            }
            Event::Ip(_) | Event::Media(_) | Event::Sites(_) | Event::Ai(_) => {
                self.diagnostics.stage(event);
            }
            Event::Interfaces(rows) => {
                let text = rows
                    .into_iter()
                    .map(|i| format!("{}\n{}", i.name, i.addresses.join("  ·  ")))
                    .collect::<Vec<_>>()
                    .join("\n\n");
                self.show_text(t("Network interfaces").into(), text, w, cx);
            }
            Event::TunService(action, status) => self.tun_service.record(action, status),
            Event::Detail(title, body) => {
                let body = if body == "No script output." {
                    localized(&body)
                } else {
                    body
                };
                self.show_text(localized(&title), body, w, cx);
            }
            Event::Yaml(title, body) => self.show_text(title, body, w, cx),
            Event::Dashboard(url) => cx.open_url(&url),
            Event::Backups { cloud, entries } => self.backups[usize::from(cloud)] = entries,
            Event::WebDav {
                connected,
                remembered,
            } => {
                self.webdav = connected;
                self.remembered = remembered;
            }
            Event::Restore(state, warnings) => {
                let desc = format!(
                    "{} · {}\n{}\n{}",
                    state.profiles.len(),
                    profiles::display_name(state.active()),
                    t(
                        "Your current profiles and settings will be backed up locally before replacement. Only restore trusted backups."
                    ),
                    localized(&warnings.join("\n"))
                );
                self.confirm(
                    t("Restore backup?").into(),
                    desc,
                    Command::Restore(state),
                    w,
                    cx,
                );
            }
            Event::ImpactExpired => {}
            Event::Notice(value) => self.notify(value, false, cx),
            Event::Error(value) => self.notify(value, true, cx),
            Event::Done(ticket, outcome) => {
                self.tun_service.finish_switch(ticket);
                let preview = self.desktop.finish_test(ticket);
                self.sync_tray_flags();
                if preview {
                    // A passive preview never raises a window or error toast.
                    return false;
                }
                if self.finish_tun_service(ticket, outcome.is_ok(), w, cx) {
                    self.revision = self.revision.wrapping_add(1);
                    return true;
                }
                if self.switch_done(ticket, &outcome, w, cx) {
                    self.revision = self.revision.wrapping_add(1);
                    return true;
                }
                if self.inspect.rule_download_done(ticket, &outcome)
                    || self.finish_impact(ticket, &outcome, w, cx)
                {
                    return true;
                }
                if self.chain_done(ticket, &outcome, w, cx)
                    || self.structured_done(ticket, &outcome, w, cx)
                {
                    self.pending.remove(&ticket);
                    return true;
                }
                self.finish_providers(ticket, &outcome, cx);
                let refreshed = self.refresh_tickets.remove(&ticket);
                let probe = self.probes.remove(&ticket);
                if let Some(Probe::Via(path, test)) = &probe
                    && self.diagnostics.finish(
                        ticket,
                        *path,
                        test,
                        outcome.as_ref().err().map(String::as_str),
                    )
                    && self.diagnostics.save(&self.root).is_err()
                {
                    self.notify(t("Could not save test results.").into(), true, cx);
                }
                let visible = self.pending.remove(&ticket) | probe.is_some() | refreshed.is_some();
                if self.finish_app_install(ticket, &outcome, w, cx) {
                    self.revision = self.revision.wrapping_add(1);
                    return true;
                }
                if self
                    .pref_pending
                    .as_ref()
                    .is_some_and(|(id, _)| *id == ticket)
                {
                    self.pref_pending = None;
                    self.sync_material(w, cx);
                    if outcome.is_err() {
                        theme::apply(Palette::new(&self.state.preferences, w.appearance()), cx);
                    }
                    cx.notify();
                }
                let submitted = self
                    .dialog
                    .as_mut()
                    .is_some_and(|d| d.ticket == Some(ticket));
                if submitted && let Some(d) = self.dialog.as_mut() {
                    d.ticket = None;
                    if outcome.is_err() {
                        d.offer_core_recheck();
                        self.dialog_state_changed(w, cx);
                    }
                }
                match (refreshed, outcome) {
                    (Some(RefreshJob::Finished { succeeded, failed }), _) => {
                        let message = t("Updated {ok} · Failed {failed}")
                            .replace("{ok}", &succeeded.to_string())
                            .replace("{failed}", &failed.to_string());
                        self.notify(message, failed != 0, cx);
                    }
                    (Some(_), Ok(())) => {
                        self.notify(t("Subscriptions refreshed").into(), false, cx)
                    }
                    // A faster selection replaced this queued request. Its
                    // successor owns the success or error shown to the user.
                    (_, Err(reason)) if reason == jetclash::worker::PROFILE_SUPERSEDED => {}
                    (_, Err(reason)) => self.notify(reason, true, cx),
                    (_, Ok(())) if submitted => self.close_dialog(w, cx),
                    (_, Ok(())) if !visible => return false,
                    _ => {}
                }
            }
        }
        if check_dialog {
            self.expire_impact(w, cx);
            self.dialog_state_changed(w, cx);
        }
        if tray {
            self.sync_desktop(cx);
        }
        self.revision = self.revision.wrapping_add(1);
        true
    }
}
