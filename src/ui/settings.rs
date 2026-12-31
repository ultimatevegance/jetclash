mod appearance;
mod edit;
mod forwarding;
mod storage;
mod tray_icon;
pub(super) mod updates;

use super::dialog::{Form, Label, Values};
use super::*;
use anyhow::ensure;
use gpui_kit::component::slider::Slider;
use jetclash_tun::Action as TunAction;

#[derive(Default)]
pub(super) struct Settings {
    tab: Section,
    autostart: Option<bool>,
    checking_start: bool,
    cloud: bool,
    tray_icon: tray_icon::Picker,
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Section {
    #[default]
    General,
    Network,
    Core,
    Display,
    Desktop,
    Data,
}
impl Section {
    const ALL: [Self; 6] = [
        Self::General,
        Self::Network,
        Self::Core,
        Self::Display,
        Self::Desktop,
        Self::Data,
    ];
    fn title(self) -> Label {
        match self {
            Self::General => t("General"),
            Self::Network => t("Network"),
            Self::Core => t("Core"),
            Self::Display => t("Appearance"),
            Self::Desktop => t("Desktop"),
            Self::Data => t("Backups"),
        }
    }
}
enum Control {
    Toggle(bool),
    Detail(String),
    NewRelease,
}

fn tun_control(core: &CoreStatus) -> (Label, Icon, Label, Control) {
    if tun::unknown(core) {
        ("tun-recover", Icon::Warning, tun::retry_label(), "".into())
    } else {
        ("tun", Icon::Shield, t("TUN mode"), tun::active(core).into())
    }
}

fn service_key(action: TunAction) -> Label {
    match action {
        TunAction::Install => "tun-install",
        TunAction::Repair => "tun-repair",
        TunAction::OpenSettings => "tun-approve",
        TunAction::Uninstall => "tun-uninstall",
    }
}

impl From<bool> for Control {
    fn from(b: bool) -> Self {
        Self::Toggle(b)
    }
}
impl From<String> for Control {
    fn from(s: String) -> Self {
        Self::Detail(s)
    }
}
impl From<&str> for Control {
    fn from(s: &str) -> Self {
        Self::Detail(s.to_owned())
    }
}

impl JetClash {
    pub(super) fn network_settings(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        self.navigate(Watch::Settings, w, cx);
        self.settings_tab(Section::Network, w, cx);
    }

    pub(super) fn core_settings(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        self.navigate(Watch::Settings, w, cx);
        self.settings_tab(Section::Core, w, cx);
    }

    pub(super) fn settings_page(&mut self, p: Palette, width: f32, cx: &mut Context<Self>) -> Div {
        if !driven() && self.settings.autostart.is_none() && !self.settings.checking_start {
            self.autostart(None, cx);
        }
        let query = self.query(cx).to_lowercase();
        let tab = self.settings.tab;
        let mut body = scroll((
            "settings-section",
            if query.is_empty() { tab as usize } else { 9 },
        ));
        let mut found = false;
        for section in Section::ALL {
            if query.is_empty() && section != tab {
                continue;
            }
            if section == Section::Data && query.is_empty() {
                body = body.child(self.storage_page(p, width, cx));
                found = true;
                continue;
            }
            if section == Section::Display && self.appearance_matches(&query) {
                body = body.child(self.appearance_controls(width, p, cx));
                found = true;
            }
            if section == Section::Desktop && tray_icon::matches(&query) {
                body = body.child(self.tray_icon_controls(width, p, cx));
                found = true;
            }
            let mut rows = Vec::new();
            let mut add =
                |key: Label, glyph: Icon, title: Label, hint: SharedString, value: Control| {
                    if !query.is_empty()
                        && ![title, hint.as_ref(), key, section.title()]
                            .iter()
                            .any(|s| s.to_lowercase().contains(&query))
                    {
                        return;
                    }
                    if !rows.is_empty() {
                        rows.push(
                            divider(p)
                                .when(i18n::rtl(), |s| s.mr(px(56.)))
                                .when(!i18n::rtl(), |s| s.ml(px(56.)))
                                .w_auto()
                                .into_any_element(),
                        );
                    }
                    let mut line = p
                        .hit(key, title)
                        .min_h(px(if self.display_preferences().compact {
                            52.
                        } else {
                            64.
                        }))
                        .flex_shrink_0()
                        .w_full()
                        .gap(px(12.))
                        .px(px(12.))
                        .py(px(8.))
                        .rounded(px(p.radius.row))
                        .when(i18n::rtl(), |s| s.flex_row_reverse())
                        .hover(move |s| s.bg(p.soft))
                        .child(
                            center()
                                .size(px(32.))
                                .rounded(px(p.radius.icon))
                                .bg(p.surface_alt)
                                .flex_shrink_0()
                                .child(icon(glyph, 18., p.ink)),
                        )
                        .child(
                            col()
                                .gap(px(2.))
                                .min_w_0()
                                .flex_1()
                                .when(i18n::rtl(), |s| s.items_end().text_right())
                                .child(text(title, 14., p.ink).font_weight(FontWeight::MEDIUM))
                                .when(!hint.is_empty(), |s| s.child(text(hint, 12., p.muted))),
                        );
                    line = match value {
                        Control::Toggle(b) => line
                            .role(Role::Switch)
                            .aria_toggled(b.into())
                            .child(switch(b, p)),
                        Control::NewRelease => line
                            .aria_label(format!("{title} · {}", self.app_update.summary()))
                            .child(about::new_badge())
                            .child(icon(
                                if i18n::rtl() { Icon::Left } else { Icon::Right },
                                14.,
                                p.muted,
                            )),
                        Control::Detail(label) => line
                            .when(!label.is_empty(), |s| {
                                s.child(
                                    text(label, 13., p.muted).max_w(px(width * 0.30)).truncate(),
                                )
                            })
                            .child(icon(
                                if i18n::rtl() { Icon::Left } else { Icon::Right },
                                14.,
                                p.muted,
                            )),
                    };
                    rows.push(
                        line.on_click(cx.listener(move |app, _, w, cx| app.setting(key, w, cx)))
                            .into_any_element(),
                    );
                };
            let n = &self.state.network;
            let pref = self.display_preferences();
            let core = &self.core;
            macro_rules! setting {
                ($key:literal,$glyph:ident,$title:expr,$hint:expr,$value:expr) => {
                    add($key, Icon::$glyph, $title, ($hint).into(), ($value).into())
                };
                ($key:literal,$glyph:ident,$title:expr,$value:expr) => {
                    setting!($key, $glyph, $title, "", $value)
                };
            }
            match section {
                Section::General => {
                    setting!("about", Info, t("About JetClash"), about::VERSION);
                    setting!(
                        "check-app",
                        Download,
                        t("Check for JetClash updates"),
                        if self.app_update.offer().is_some() {
                            Control::NewRelease
                        } else {
                            Control::Detail(self.app_update.summary())
                        }
                    );
                    setting!(
                        "app-on-launch",
                        Clock,
                        t("Check for JetClash updates on launch"),
                        t("Notify me about stable releases without installing them."),
                        pref.check_app_on_launch
                    );
                    setting!(
                        "language",
                        Globe,
                        t("Language"),
                        i18n::language_name(&pref.language)
                    );
                    setting!(
                        "startup",
                        Rocket,
                        t("Start page"),
                        shell::info(shell::page(&pref.start_page).unwrap_or_default()).1
                    );
                    setting!(
                        "startup-script",
                        Terminal,
                        t("Startup script"),
                        t("Runs on this device only, for up to 30 seconds."),
                        self.script.label()
                    );
                    if self.script.can_revoke() {
                        setting!("forget-script", Shield, t("Revoke script permission"), "");
                    }
                    setting!(
                        "autostart",
                        Power,
                        t("Launch at login"),
                        if let Some(on) = self.settings.autostart {
                            Control::Toggle(on)
                        } else {
                            t("Check status").into()
                        }
                    );
                    setting!(
                        "silent",
                        Moon,
                        t("Start minimized"),
                        t("Hide the window on launch when the tray is available."),
                        pref.silent
                    );
                    setting!(
                        "background",
                        Tray,
                        t("Keep running after closing the window"),
                        pref.background
                    );
                    setting!(
                        "start-core",
                        Cpu,
                        t("Start Mihomo on launch"),
                        t("Starting the core leaves your system proxy unchanged."),
                        pref.start_core
                    );
                    setting!(
                        "perf",
                        Pulse,
                        t("Performance"),
                        format!("{} ms", pref.live_interval_ms)
                    );
                    setting!(
                        "lite",
                        Moon,
                        t("Enter lightweight mode"),
                        t(
                            "Hide the window and release list caches. Keep the core and tray active."
                        ),
                        ""
                    );
                }
                Section::Network => {
                    setting!(
                        "system",
                        Globe,
                        t("System proxy"),
                        t("Applies to apps that use the system proxy."),
                        core.system
                    );
                    if core.recovery {
                        setting!("recover", History, t("Restore previous proxy settings"), "");
                    }
                    setting!(
                        "pac",
                        Code,
                        t("PAC and bypass settings"),
                        if n.pac { "PAC" } else { t("Manual") }
                    );
                    setting!(
                        "host",
                        Search,
                        t("Inspect system proxy"),
                        t("Read-only inspection of the current network service."),
                        ""
                    );
                    let (key, glyph, title, value) = tun_control(core);
                    add(key, glyph, title, self.tun_hint().into(), value);
                    if tun::MANAGED {
                        setting!(
                            "tun-check",
                            Search,
                            t("JetClash TUN service"),
                            self.tun_service.hint(core),
                            t("Check")
                        );
                        if self.can_manage_tun() {
                            for &action in self.tun_service.actions() {
                                let (glyph, title) = match action {
                                    TunAction::OpenSettings => {
                                        (Icon::External, t("Approve TUN service in Login Items"))
                                    }
                                    TunAction::Repair => (Icon::Wrench, t("Repair TUN service")),
                                    TunAction::Install => (Icon::Shield, t("Install TUN service")),
                                    TunAction::Uninstall => {
                                        (Icon::Shield, t("Uninstall TUN service"))
                                    }
                                };
                                add(service_key(action), glyph, title, "".into(), "".into());
                            }
                        }
                        setting!(
                            "tun-config",
                            Network,
                            t("TUN configuration"),
                            n.tun_stack.to_uppercase()
                        );
                    }
                    setting!(
                        "dns",
                        Split,
                        t("DNS override"),
                        profiles::display_name(self.state.active()),
                        if self.state.active().dns_needs_review() {
                            t("Paused")
                        } else if self.state.active().dns_enabled(n) {
                            t("status::On")
                        } else {
                            t("follow::Profile")
                        }
                    );
                    setting!("flush", Refresh, t("Clear DNS cache"), "");
                    setting!("lan", Wifi, t("Allow LAN clients"), n.allow_lan);
                    setting!(
                        "ports",
                        Server,
                        t("Ports and outbound interface"),
                        format!("Mixed  {}", n.mixed_port)
                    );
                    setting!("interfaces", Monitor, t("Show network interfaces"), "");
                    setting!(
                        "env-type",
                        Terminal,
                        t("Shell environment"),
                        pref.env_type.clone()
                    );
                    setting!("copy-env", Copy, t("Copy shell command"), "");
                    #[cfg(windows)]
                    setting!(
                        "uwp",
                        Shield,
                        t("UWP loopback exemptions"),
                        t("Allow selected Microsoft Store apps to reach the local proxy."),
                        ""
                    );
                }
                Section::Core => {
                    if !core.running && tun::unknown(core) {
                        setting!(
                            "run-recover",
                            Warning,
                            tun::retry_label(),
                            self.tun_hint(),
                            ""
                        );
                    } else {
                        setting!(
                            "run",
                            Power,
                            t("Run core"),
                            updates::running_description(core),
                            core.running
                        );
                    }
                    if !tun::unknown(core) {
                        setting!(
                            "restart",
                            Refresh,
                            t("Restart Mihomo"),
                            if core.tun { tun::restart_hint() } else { "" },
                            ""
                        );
                    }
                    setting!(
                        "restart-automatically",
                        History,
                        t("Restart after a crash"),
                        t("Up to 3 attempts in 90 seconds, only when TUN is off."),
                        pref.auto_restart
                    );
                    setting!(
                        "update",
                        Download,
                        t("Check for a stable Mihomo release"),
                        t("Selected version"),
                        if self.probing(&Probe::CoreRelease) {
                            t("Checking…").to_owned()
                        } else if let Some(tag) = &self.core_available {
                            format!("{} {tag}", t("Update available"))
                        } else {
                            self.core_version
                                .as_ref()
                                .map_or_else(|| t("Unavailable").to_owned(), |s| s.current.clone())
                        }
                    );
                    if let Some(previous) =
                        self.core_version.as_ref().and_then(|s| s.previous.as_ref())
                    {
                        setting!(
                            "rollback-core",
                            History,
                            t("Roll back Mihomo"),
                            previous.clone()
                        );
                    }
                    if !core.running
                        && self
                            .core_version
                            .as_ref()
                            .is_none_or(|s| s.current != update::BUNDLED)
                    {
                        setting!(
                            "reset-core",
                            History,
                            t("Restore bundled core"),
                            update::BUNDLED
                        );
                    }
                    setting!(
                        "auto-check",
                        Clock,
                        t("Check for stable Mihomo releases on launch"),
                        pref.auto_check_update
                    );
                    setting!("ipv6", Globe, "IPv6", n.ipv6);
                    setting!("delay", Clock, t("Unified delay"), n.unified_delay);
                    setting!("tcp", Network, t("Concurrent TCP"), n.tcp_concurrent);
                    setting!(
                        "builtins",
                        Brackets,
                        t("Built-in compatibility rules"),
                        n.builtins
                    );
                    setting!(
                        "kill-old",
                        Connections,
                        t("Close connections on proxy change"),
                        pref.close_on_switch
                    );
                    setting!(
                        "measure",
                        Gauge,
                        t("Latency tests"),
                        format!("{} ms", pref.timeout_ms)
                    );
                    setting!(
                        "sites",
                        Pulse,
                        t("Test sites"),
                        pref.test_sites.len().to_string()
                    );
                    setting!(
                        "controller",
                        Key,
                        t("Controller and CORS"),
                        if core.running && core.controller != 0 {
                            format!("127.0.0.1:{}", core.controller)
                        } else {
                            String::new()
                        }
                    );
                    setting!(
                        "dashboards",
                        External,
                        t("External dashboards"),
                        pref.web_dashboards.len().to_string()
                    );
                    setting!("geodata", Database, t("Update GeoData"), "");
                    setting!("extra", Code, t("Advanced configuration"), "YAML");
                }
                Section::Display => {
                    setting!("layout", Home, t("Overview and sidebar layout"), "");
                    setting!("compact", List, t("Compact layout"), pref.compact);
                    setting!("collapsed", Collapse, t("Collapse sidebar"), pref.collapsed);
                    setting!(
                        "graph",
                        Trend,
                        t("Show live traffic graph"),
                        pref.show_graph
                    );
                    setting!("memory", Cpu, t("Show core memory"), pref.show_memory);
                    setting!("flags", World, t("Show flags"), pref.show_flags);
                    setting!(
                        "hidden",
                        Eye,
                        t("Show hidden groups"),
                        pref.show_hidden_groups
                    );
                    setting!("latency-sort", Sort, t("Sort by delay"), pref.latency_sort);
                    setting!("notifications", Info, t("Notification position"), "");
                }
                Section::Desktop => {
                    let click = edit::tray_click_actions(&pref.tray_event)
                        .into_iter()
                        .find(|(key, _)| *key == pref.tray_event)
                        .map_or(t("Default"), |(_, label)| label);
                    setting!(
                        "tray",
                        Tray,
                        t("Customize menu"),
                        format!("{} · {click}", t("Click action"))
                    );
                    #[cfg(target_os = "macos")]
                    {
                        setting!(
                            "tray-mode-label",
                            Globe,
                            t("Show mode name in menu bar"),
                            pref.tray_mode_label
                        );
                        setting!(
                            "speed",
                            Trend,
                            t("tray::Show speed in menu bar"),
                            pref.tray_speed
                        );
                        setting!(
                            "dock",
                            Monitor,
                            t("Show JetClash in the Dock"),
                            t("When hidden, open JetClash from the menu bar."),
                            pref.show_in_dock
                        );
                    }
                    #[cfg(not(target_os = "macos"))]
                    setting!("speed", Trend, t("Show speed in tray"), pref.tray_speed);
                    setting!(
                        "hotkeys-enabled",
                        Keyboard,
                        t("Enable global shortcuts"),
                        pref.hotkeys_enabled
                    );
                    setting!(
                        "hotkeys",
                        Keyboard,
                        t("Global shortcuts"),
                        pref.hotkeys.len().to_string()
                    );
                    setting!("keys", Keyboard, t("Window shortcuts"), "");
                    setting!("system-info", Info, t("System information"), "");
                    setting!("log-folder", Log, t("Show log folder"), "");
                    setting!(
                        "export-diagnostics",
                        Archive,
                        t("Export diagnostics"),
                        "ZIP"
                    );
                    setting!("data-folder", Folder, t("Show data folder"), "");
                }
                Section::Data => {
                    setting!(
                        "backups",
                        Archive,
                        t("Local backups, WebDAV and migration"),
                        ""
                    );
                }
            }
            let forwards = if section == Section::Network {
                self.forwarding_card(&query, p, cx)
            } else {
                None
            };
            if rows.is_empty() && forwards.is_none() {
                continue;
            }
            found = true;
            if !query.is_empty() {
                body = body.child(headline(section.title(), p));
            }
            if !rows.is_empty() {
                body = body.child(card(p).p(px(4.)).flex_shrink_0().children(rows));
            }
            if let Some(forwards) = forwards {
                body = body.child(forwards);
            }
            if section == Section::Core && query.is_empty() {
                for (index, url) in pref.web_dashboards.iter().enumerate() {
                    let url = url.clone();
                    let host = url::Url::parse(&url)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_owned))
                        .unwrap_or_default();
                    body = body.child(
                        card(p).flex_shrink_0().child(
                            p.hit(("panel", index), host.clone())
                                .gap(px(10.))
                                .p(px(15.))
                                .child(icon(Icon::External, 17., p.blue))
                                .child(strong(host, 14., p.blue))
                                .child(spacer())
                                .child(text(t("Open in browser"), 12., p.muted))
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    app.send(Command::Dashboard(url.clone()), cx)
                                })),
                        ),
                    );
                }
            }
        }
        let menu = motion::track(p, "settings", query.is_empty().then_some(tab as usize))
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .children(Section::ALL.into_iter().enumerate().map(|(i, part)| {
                segment(
                    ("section", i),
                    part.title(),
                    tab == part && query.is_empty(),
                    p,
                )
                .flex_1()
                .min_w_0()
                .px(px(6.))
                .tooltip(move |w, cx| {
                    gpui_kit::component::tooltip::Tooltip::new(part.title()).build(w, cx)
                })
                .on_click(cx.listener(move |app, _, w, cx| app.settings_tab(part, w, cx)))
            }));
        col()
            .flex_1()
            .min_h_0()
            .gap(px(12.))
            .child(menu)
            .child(body)
            .when(!found, |s| {
                s.child(empty(
                    Icon::Search,
                    t("No settings found"),
                    t("Try another keyword."),
                    p,
                ))
            })
    }
    fn settings_tab(&mut self, part: Section, w: &mut Window, cx: &mut Context<Self>) {
        self.tun_service.dismiss_followup();
        self.settings.tab = part;
        self.search.update(cx, |s, cx| s.set_value("", w, cx));
        if part == Section::Data {
            self.refresh_backups(cx);
        }
        cx.notify();
    }
    fn autostart(&mut self, value: Option<bool>, cx: &mut Context<Self>) {
        if driven() || self.settings.checking_start {
            return;
        }
        self.settings.checking_start = true;
        let work = cx.background_executor().spawn(async move {
            if let Some(on) = value {
                jetclash_desktop::set_autostart(on)?;
            }
            jetclash_desktop::autostart_enabled()
        });
        cx.spawn(async move |app, cx| {
            let status = work.await;
            let _ = app.update(cx, |app, cx| {
                match status {
                    Ok(enabled) => {
                        app.settings.autostart = Some(enabled);
                        app.settings.checking_start = false;
                    }
                    Err(err) => {
                        app.settings.checking_start = value.is_none();
                        app.notify(err.to_string(), true, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
    pub(super) fn tun_hint(&self) -> Label {
        if let Some(label) = self.tun_service.switching_label() {
            label
        } else if tun::unknown(&self.core) {
            tun::unknown_hint(&self.core)
        } else if tun::MANAGED {
            if self.tun_service.busy() {
                self.tun_service.hint(&self.core)
            } else if self.core.control_unavailable {
                t("Core disconnected. Stop and restart the core first.")
            } else if self.core.tun {
                t("This core session only. Turning off TUN may briefly interrupt connections.")
            } else {
                t("Authorize once. Turn TUN on manually after stopping the core.")
            }
        } else {
            t("TUN service is unavailable on this system. Use the system proxy.")
        }
    }
    pub(super) fn tun_request(&self, enabled: bool) -> Command {
        Command::Tun {
            enabled,
            snapshot: self.state.clone(),
            expected: Box::new(self.core.clone()),
        }
    }
    pub(super) fn retry_tun_cleanup(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        // A recovery action can outlive the menu or panel that displayed it.
        // It must never fall through to installation, enabling or startup.
        if !tun::unknown(&self.core) || self.modal() || !self.pending.is_empty() {
            return;
        }
        if !self.core.running {
            return self.send(self.tun_request(false), cx);
        }
        self.confirm(
            t("Try turning TUN off?").into(),
            self.tun_hint().into(),
            self.tun_request(false),
            w,
            cx,
        );
    }
    pub(super) fn toggle_tun(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if tun::unknown(&self.core) {
            return self.retry_tun_cleanup(w, cx);
        }
        if self.modal() || !self.pending.is_empty() {
            return;
        }
        if self.core.tun {
            return self.send(self.tun_request(false), cx);
        }
        if !self.can_manage_tun() {
            return self.notify(self.tun_hint().into(), true, cx);
        }
        self.request_tun_service(None, tun::Intent::Enable, w, cx);
    }
    pub(super) fn setting(&mut self, key: Label, w: &mut Window, cx: &mut Context<Self>) {
        let mut n = self.state.network.clone();
        match key {
            "about" => self.about(w, cx),
            "check-app" => self.check_app_updates(w, cx),
            "app-on-launch" => self.prefs(cx, |p| p.check_app_on_launch = !p.check_app_on_launch),
            "startup-script" => self.choose_script(w, cx),
            "forget-script" => self.confirm_script(None, w, cx),
            "autostart" => self.autostart(self.settings.autostart.map(|v| !v), cx),
            "silent" => self.prefs(cx, |p| p.silent = !p.silent),
            "background" => self.prefs(cx, |p| p.background = !p.background),
            "start-core" => self.prefs(cx, |p| p.start_core = !p.start_core),
            "lite" => self.lite(w, cx),
            "speed" => self.prefs(cx, |p| p.tray_speed = !p.tray_speed),
            #[cfg(target_os = "macos")]
            "tray-mode-label" => self.prefs(cx, |p| p.tray_mode_label = !p.tray_mode_label),
            #[cfg(target_os = "macos")]
            "dock" => self.prefs(cx, |p| p.show_in_dock = !p.show_in_dock),
            "compact" => self.prefs(cx, |p| p.compact = !p.compact),
            "window-blur" => self.prefs(cx, |p| p.window_blur = !p.window_blur),
            "collapsed" => self.prefs(cx, |p| p.collapsed = !p.collapsed),
            "kill-old" => self.prefs(cx, |p| p.close_on_switch = !p.close_on_switch),
            "memory" => self.prefs(cx, |p| p.show_memory = !p.show_memory),
            "graph" => self.prefs(cx, |p| p.show_graph = !p.show_graph),
            "flags" => self.prefs(cx, |p| p.show_flags = !p.show_flags),
            "hidden" => self.prefs(cx, |p| p.show_hidden_groups = !p.show_hidden_groups),
            "latency-sort" => self.prefs(cx, |p| p.latency_sort = !p.latency_sort),
            "restart-automatically" => self.prefs(cx, |p| p.auto_restart = !p.auto_restart),
            "auto-check" => self.prefs(cx, |p| p.auto_check_update = !p.auto_check_update),
            "recover" => {
                if self.core.recovery
                    && !self.core.system
                    && self.pending.is_empty()
                    && !self.modal()
                {
                    self.send(Command::System(false), cx);
                }
            }
            "host" => self.probe(Probe::HostProxy, cx),
            "tun" => self.toggle_tun(w, cx),
            "tun-recover" | "run-recover" => self.retry_tun_cleanup(w, cx),
            "tun-check" => self.request_tun_service(None, tun::Intent::Manage, w, cx),
            "tun-install" | "tun-repair" | "tun-approve" | "tun-uninstall" => {
                if let Some(&action) = self
                    .tun_service
                    .actions()
                    .iter()
                    .find(|&&a| service_key(a) == key)
                {
                    self.confirm_tun_service(action, tun::Intent::Manage, w, cx);
                }
            }
            "tun-config" if tun::config_locked(&self.core) => {
                self.notify(tun::config_hint().into(), true, cx);
            }
            "hotkeys-enabled" => self.prefs(cx, |p| p.hotkeys_enabled = !p.hotkeys_enabled),
            "system" => self.send(Command::System(!self.core.system), cx),
            "interfaces" => self.probe(Probe::Interfaces, cx),
            "system-info" => self.probe(Probe::System, cx),
            "update" => self.probe(Probe::CoreRelease, cx),
            "rollback-core" => self.confirm_core_rollback(w, cx),
            "reset-core" => self.confirm_core_reset(w, cx),
            "run" if !self.core.running && tun::unknown(&self.core) => {
                self.retry_tun_cleanup(w, cx)
            }
            "run" => self.send(
                if self.core.running {
                    Command::Stop
                } else {
                    Command::Start
                },
                cx,
            ),
            "restart" if self.core.tun || self.core.tun_unknown => {
                self.notify(tun::restart_hint().into(), true, cx)
            }
            "restart" => self.send(Command::Restart, cx),
            "geodata" => self.send(Command::UpdateGeo, cx),
            "flush" => self.send(Command::FlushDns, cx),
            "lan" | "ipv6" | "tcp" | "builtins" | "delay" => {
                match key {
                    "lan" => n.allow_lan = !n.allow_lan,
                    "ipv6" => n.ipv6 = !n.ipv6,
                    "tcp" => n.tcp_concurrent = !n.tcp_concurrent,
                    "builtins" => n.builtins = !n.builtins,
                    _ => n.unified_delay = !n.unified_delay,
                }
                if key == "lan" && n.allow_lan {
                    self.confirm(t("Allow LAN clients?").into(),t("Other devices on this network can access proxy ports. Enable only on a trusted network.").into(),Command::Network(Box::new(n)),w,cx);
                } else {
                    self.send(Command::Network(Box::new(n)), cx);
                }
            }
            "data-folder" => cx.reveal_path(&self.root),
            "log-folder" => cx.reveal_path(&self.root.join("logs")),
            "export-diagnostics" => self.export_diagnostics(cx),
            "copy-env" => self.copy_env(cx),
            #[cfg(windows)]
            "uwp" => self.open_uwp(w, cx),
            "sites" => self.edit_sites(w, cx),
            "backups" => self.settings_tab(Section::Data, w, cx),
            "keys" => {
                let key = if cfg!(target_os = "macos") {
                    "⌘"
                } else {
                    "Ctrl"
                };
                let shortcuts = [
                    ("1–8", t("Switch page")),
                    ("K", t("Switch proxy")),
                    ("B", t("Toggle sidebar")),
                    ("F", t("Find")),
                    ("N", t("Import profile")),
                    (",", t("Settings")),
                    ("R", t("Refresh")),
                    ("Enter", t("Submit form")),
                    ("W", t("Close")),
                    ("Q", t("Quit")),
                ];
                let text = shortcuts
                    .into_iter()
                    .map(|(k, v)| format!("{key} {k:8} {v}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                self.show_text(t("Window shortcuts").into(), text, w, cx);
            }
            _ => self.edit_setting(key, w, cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Control, CoreStatus, tun_control};

    #[test]
    fn tun_control_reflects_only_the_current_session() {
        let mut core = CoreStatus::default();
        assert!(matches!(
            tun_control(&core),
            ("tun", _, _, Control::Toggle(false))
        ));
        core.running = true;
        core.tun = true;
        assert!(matches!(
            tun_control(&core),
            ("tun", _, _, Control::Toggle(true))
        ));
        core.tun_unknown = true;
        for running in [true, false] {
            core.running = running;
            core.tun = running;
            assert!(matches!(
                tun_control(&core),
                ("tun-recover", _, "Retry TUN cleanup", Control::Detail(_))
            ));
        }
    }
}
