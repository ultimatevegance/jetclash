mod appearance;
mod edit;
mod forwarding;
mod storage;
pub(super) mod updates;

use super::dialog::{Form, Label, Values};
use super::*;
use anyhow::ensure;
use gpui_kit::component::slider::Slider;

#[derive(Default)]
pub(super) struct Settings {
    tab: Section,
    autostart: Option<bool>,
    checking_start: bool,
    cloud: bool,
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
            Self::General => t("通用", "General"),
            Self::Network => t("网络与代理", "Network"),
            Self::Core => t("内核", "Core"),
            Self::Display => t("外观", "Appearance"),
            Self::Desktop => t("托盘与快捷键", "Desktop"),
            Self::Data => t("备份与迁移", "Backups"),
        }
    }
}
enum Control {
    Toggle(bool),
    Detail(String),
}

pub(super) fn unknown_tun_hint() -> Label {
    t(
        "无法确认虚拟网卡状态。可尝试关闭 TUN。",
        "Adapter status unknown. You can try turning TUN off.",
    )
}

fn tun_control(core: &CoreStatus, macos: bool) -> Control {
    if core.tun_unknown {
        Control::Detail(t("未知", "Unknown").into())
    } else if macos && !core.service && !core.tun {
        Control::Detail(t("检查系统服务", "Check system service").into())
    } else {
        Control::Toggle(core.tun)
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
                    setting!(
                        "about",
                        Info,
                        t("关于 JetClash", "About JetClash"),
                        about::VERSION
                    );
                    setting!(
                        "check-app",
                        Download,
                        t("检查 JetClash 更新", "Check for JetClash updates"),
                        self.app_update.summary()
                    );
                    setting!(
                        "app-on-launch",
                        Clock,
                        t(
                            "启动时检查 JetClash 更新",
                            "Check for JetClash updates on launch"
                        ),
                        t(
                            "只通知稳定版更新，不自动安装。",
                            "Notify me about stable releases without installing them."
                        ),
                        pref.check_app_on_launch
                    );
                    setting!(
                        "language",
                        Globe,
                        t("界面语言", "Language"),
                        i18n::language_name(&pref.language)
                    );
                    setting!(
                        "startup",
                        Rocket,
                        t("启动页面", "Start page"),
                        shell::info(shell::page(&pref.start_page).unwrap_or_default()).1
                    );
                    setting!(
                        "startup-script",
                        Terminal,
                        t("启动脚本", "Startup script"),
                        t(
                            "仅在本机运行，限时 30 秒。",
                            "Runs on this device only, for up to 30 seconds."
                        ),
                        self.script.label()
                    );
                    if self.script.can_revoke() {
                        setting!(
                            "forget-script",
                            Shield,
                            t("撤销脚本授权", "Revoke script permission"),
                            ""
                        );
                    }
                    setting!(
                        "autostart",
                        Power,
                        t("开机自动启动", "Launch at login"),
                        if let Some(on) = self.settings.autostart {
                            Control::Toggle(on)
                        } else {
                            t("检查状态", "Check status").into()
                        }
                    );
                    setting!(
                        "silent",
                        Moon,
                        t("静默启动", "Start minimized"),
                        t(
                            "托盘可用时，启动后隐藏窗口",
                            "Hide the window on launch when the tray is available."
                        ),
                        pref.silent
                    );
                    setting!(
                        "background",
                        Tray,
                        t(
                            "关闭窗口后在后台运行",
                            "Keep running after closing the window"
                        ),
                        pref.background
                    );
                    setting!(
                        "start-core",
                        Cpu,
                        t("启动时运行 Mihomo", "Start Mihomo on launch"),
                        t(
                            "启动内核不会自动更改系统代理。",
                            "Starting the core leaves your system proxy unchanged."
                        ),
                        pref.start_core
                    );
                    setting!(
                        "perf",
                        Pulse,
                        t("性能与刷新", "Performance"),
                        format!("{} ms", pref.live_interval_ms)
                    );
                    setting!(
                        "lite",
                        Moon,
                        t("进入轻量模式", "Enter lightweight mode"),
                        t(
                            "隐藏窗口并释放列表缓存，保留内核与托盘",
                            "Hide the window and release list caches. Keep the core and tray active."
                        ),
                        ""
                    );
                }
                Section::Network => {
                    setting!(
                        "system",
                        Globe,
                        t("系统代理", "System proxy"),
                        t(
                            "仅对遵循系统代理设置的应用生效",
                            "Applies to apps that use the system proxy."
                        ),
                        core.system
                    );
                    if core.recovery {
                        setting!(
                            "recover",
                            History,
                            t("恢复之前的系统代理设置", "Restore previous proxy settings"),
                            ""
                        );
                    }
                    setting!(
                        "pac",
                        Code,
                        t("自动代理与绕过规则", "PAC and bypass settings"),
                        if n.pac { "PAC" } else { t("手动", "Manual") }
                    );
                    setting!(
                        "host",
                        Search,
                        t("检查系统代理状态", "Inspect system proxy"),
                        t(
                            "只读检查当前网络服务",
                            "Read-only inspection of the current network service."
                        ),
                        ""
                    );
                    setting!(
                        "tun",
                        Shield,
                        t("TUN 模式", "TUN mode"),
                        self.tun_hint(),
                        tun_control(core, cfg!(target_os = "macos"))
                    );
                    if !core.service && n.tun && !core.tun {
                        setting!(
                            "revoke-tun",
                            Shield,
                            t("取消下次启动时开启 TUN", "Clear TUN on next start"),
                            ""
                        );
                    }
                    setting!(
                        "tun-config",
                        Network,
                        t("虚拟网卡配置", "TUN configuration"),
                        n.tun_stack.to_uppercase()
                    );
                    setting!(
                        "dns",
                        Split,
                        t("DNS 覆写", "DNS override"),
                        profiles::display_name(self.state.active()),
                        if self.state.active().dns_needs_review() {
                            t("已暂停", "Paused")
                        } else if self.state.active().dns_enabled(n) {
                            t("已启用", "On")
                        } else {
                            t("跟随配置", "Profile")
                        }
                    );
                    setting!("flush", Refresh, t("清空 DNS 缓存", "Clear DNS cache"), "");
                    setting!(
                        "lan",
                        Wifi,
                        t("允许局域网连接", "Allow LAN clients"),
                        n.allow_lan
                    );
                    setting!(
                        "ports",
                        Server,
                        t("代理端口与出口网卡", "Ports and outbound interface"),
                        format!("Mixed  {}", n.mixed_port)
                    );
                    setting!(
                        "interfaces",
                        Monitor,
                        t("查看网络接口", "Show network interfaces"),
                        ""
                    );
                    setting!(
                        "env-type",
                        Terminal,
                        t("终端环境变量", "Shell environment"),
                        pref.env_type.clone()
                    );
                    setting!(
                        "copy-env",
                        Copy,
                        t("复制环境变量", "Copy shell command"),
                        ""
                    );
                }
                Section::Core => {
                    setting!(
                        "run",
                        Power,
                        t("运行内核", "Run core"),
                        updates::running_description(core),
                        core.running
                    );
                    setting!("restart", Refresh, t("重启内核", "Restart Mihomo"), "");
                    setting!(
                        "restart-automatically",
                        History,
                        t("意外退出后重启", "Restart after a crash"),
                        t(
                            "90 秒内最多 3 次，独占服务除外",
                            "Up to 3 attempts in 90 seconds. Excludes exclusive service mode."
                        ),
                        pref.auto_restart
                    );
                    setting!(
                        "update",
                        Download,
                        t("检查 Mihomo 稳定版", "Check for a stable Mihomo release"),
                        t("普通模式下的已选版本", "Selected version in normal mode"),
                        if self.probing(&Probe::CoreRelease) {
                            t("检查中…", "Checking…").to_owned()
                        } else if let Some(tag) = &self.core_available {
                            format!("{} {tag}", t("发现新版本", "Update available"))
                        } else {
                            self.core_version.as_ref().map_or_else(
                                || t("不可用", "Unavailable").to_owned(),
                                |s| s.current.clone(),
                            )
                        }
                    );
                    if let Some(previous) =
                        self.core_version.as_ref().and_then(|s| s.previous.as_ref())
                    {
                        setting!(
                            "rollback-core",
                            History,
                            t("回滚到上一稳定版", "Roll back Mihomo"),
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
                            t("恢复内置内核", "Restore bundled core"),
                            update::BUNDLED
                        );
                    }
                    setting!(
                        "auto-check",
                        Clock,
                        t(
                            "启动时检查 Mihomo 稳定版",
                            "Check for stable Mihomo releases on launch"
                        ),
                        pref.auto_check_update
                    );
                    setting!("ipv6", Globe, "IPv6", n.ipv6);
                    setting!(
                        "delay",
                        Clock,
                        t("统一延迟", "Unified delay"),
                        n.unified_delay
                    );
                    setting!(
                        "tcp",
                        Network,
                        t("TCP 并发", "Concurrent TCP"),
                        n.tcp_concurrent
                    );
                    setting!(
                        "builtins",
                        Brackets,
                        t("内置配置兼容处理", "Built-in compatibility rules"),
                        n.builtins
                    );
                    setting!(
                        "kill-old",
                        Connections,
                        t("切换节点后关闭旧连接", "Close connections on proxy change"),
                        pref.close_on_switch
                    );
                    setting!(
                        "measure",
                        Gauge,
                        t("节点测速设置", "Latency tests"),
                        format!("{} ms", pref.timeout_ms)
                    );
                    setting!(
                        "sites",
                        Pulse,
                        t("网络检测站点", "Test sites"),
                        pref.test_sites.len().to_string()
                    );
                    setting!(
                        "controller",
                        Key,
                        t("控制接口与跨域访问", "Controller and CORS"),
                        if core.running {
                            format!("127.0.0.1:{}", core.controller)
                        } else {
                            String::new()
                        }
                    );
                    setting!(
                        "dashboards",
                        External,
                        t("外部控制面板", "External dashboards"),
                        pref.web_dashboards.len().to_string()
                    );
                    setting!(
                        "geodata",
                        Database,
                        t("更新地理数据库", "Update GeoData"),
                        ""
                    );
                    setting!(
                        "extra",
                        Code,
                        t("高级内核配置", "Advanced configuration"),
                        "YAML"
                    );
                    setting!(
                        "service",
                        Wrench,
                        t("检查系统服务", "Check system service"),
                        if cfg!(unix) {
                            t(
                                "手动检查内核和协议。服务需另行安装。",
                                "Manual core and protocol check. Requires a separate service installation.",
                            )
                        } else {
                            t(
                                "仅检查协议，不支持服务会话。",
                                "Protocol check only. No service sessions.",
                            )
                        },
                        ""
                    );
                    #[cfg(unix)]
                    if !core.service {
                        setting!(
                            "exclusive",
                            Shield,
                            t("独占服务模式", "Exclusive service mode"),
                            t(
                                "需单独授权，可能中断其他应用的连接",
                                "Separate consent required. May interrupt other apps."
                            ),
                            ""
                        );
                        setting!(
                            "exclusive-tun",
                            Shield,
                            t(
                                "通过独占服务启动 TUN",
                                "Start TUN with the exclusive service"
                            ),
                            t(
                                "仅本次会话有效，需要兼容的特权服务。",
                                "For this session only. Requires a compatible privileged service."
                            ),
                            ""
                        );
                    }
                }
                Section::Display => {
                    setting!(
                        "layout",
                        Home,
                        t("概览卡片与侧栏顺序", "Overview and sidebar layout"),
                        ""
                    );
                    setting!(
                        "compact",
                        List,
                        t("紧凑布局", "Compact layout"),
                        pref.compact
                    );
                    setting!(
                        "collapsed",
                        Collapse,
                        t("收起侧栏", "Collapse sidebar"),
                        pref.collapsed
                    );
                    setting!(
                        "graph",
                        Trend,
                        t("显示实时流量图", "Show live traffic graph"),
                        pref.show_graph
                    );
                    setting!(
                        "memory",
                        Cpu,
                        t("显示内核内存", "Show core memory"),
                        pref.show_memory
                    );
                    setting!(
                        "flags",
                        World,
                        t("显示节点旗帜", "Show flags"),
                        pref.show_flags
                    );
                    setting!(
                        "hidden",
                        Eye,
                        t("显示隐藏代理组", "Show hidden groups"),
                        pref.show_hidden_groups
                    );
                    setting!(
                        "latency-sort",
                        Sort,
                        t("按延迟排序", "Sort by delay"),
                        pref.latency_sort
                    );
                    setting!(
                        "notifications",
                        Info,
                        t("提示位置", "Notification position"),
                        ""
                    );
                }
                Section::Desktop => {
                    setting!(
                        "tray",
                        Tray,
                        t("托盘菜单与单击行为", "Tray menu and click action"),
                        ""
                    );
                    setting!(
                        "speed",
                        Trend,
                        t("托盘显示实时速率", "Show speed in tray"),
                        pref.tray_speed
                    );
                    setting!(
                        "hotkeys-enabled",
                        Keyboard,
                        t("启用全局快捷键", "Enable global shortcuts"),
                        pref.hotkeys_enabled
                    );
                    setting!(
                        "hotkeys",
                        Keyboard,
                        t("全局快捷键", "Global shortcuts"),
                        pref.hotkeys.len().to_string()
                    );
                    setting!("keys", Keyboard, t("窗口快捷键", "Window shortcuts"), "");
                    setting!("system-info", Info, t("系统信息", "System information"), "");
                    setting!("log-folder", Log, t("打开日志目录", "Show log folder"), "");
                    setting!(
                        "data-folder",
                        Folder,
                        t("打开数据目录", "Show data folder"),
                        ""
                    );
                }
                Section::Data => {
                    setting!(
                        "backups",
                        Archive,
                        t(
                            "本地备份、WebDAV 与迁移",
                            "Local backups, WebDAV and migration"
                        ),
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
                                .child(text(t("在浏览器中打开", "Open in browser"), 12., p.muted))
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
                    t("未找到设置项", "No settings found"),
                    t("试试其他关键词", "Try another keyword."),
                    p,
                ))
            })
    }
    fn settings_tab(&mut self, part: Section, w: &mut Window, cx: &mut Context<Self>) {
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
        if self.core.tun_unknown {
            unknown_tun_hint()
        } else if self.core.service {
            t(
                "TUN 开关仅对本次独占服务会话生效。",
                "The TUN switch applies only to this service session.",
            )
        } else if cfg!(target_os = "macos") {
            t(
                "macOS 需要受信任的系统服务才能开启 TUN",
                "TUN on macOS requires a trusted system service",
            )
        } else if self.state.network.tun && !self.core.tun {
            t("已配置，但尚未运行。", "Configured, currently inactive.")
        } else {
            t(
                "使用虚拟网卡接管流量，需要系统权限",
                "Route traffic through a virtual adapter. Requires privileges.",
            )
        }
    }
    fn tun_request(&self, enabled: bool) -> Command {
        Command::Tun {
            enabled,
            snapshot: self.state.clone(),
            expected: Box::new(self.core.clone()),
        }
    }
    pub(super) fn toggle_tun(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.modal() || !self.pending.is_empty() {
            return;
        }
        if self.core.tun {
            return self.send(self.tun_request(false), cx);
        }
        if self.core.tun_unknown {
            return self.confirm(
                t("尝试关闭 TUN？", "Try turning TUN off?").into(),
                self.tun_hint().into(),
                self.tun_request(false),
                w,
                cx,
            );
        }
        if cfg!(target_os = "macos") && !self.core.service {
            return self.confirm(
                t("TUN 需要系统服务", "TUN requires a system service").into(),
                format!("{}\n\n{}", super::service::experimental_warning(), t(
                    "此安装包不含服务安装程序。请使用本地内核并关闭 TUN。检查服务不会更改网络设置。",
                    "This package includes no service installer. Use the local core with TUN off. Checking the service leaves network settings unchanged.",
                )),
                Command::Probe(Probe::Service), w, cx,
            );
        }
        let scope = if self.core.service {
            self.tun_hint()
        } else {
            t(
                "开启成功后，下次启动内核时也会启用。",
                "After a successful start, TUN will also be enabled on future core launches.",
            )
        };
        self.confirm(
            t("开启 TUN 模式？", "Enable TUN?").into(),
            format!("{}\n\n{scope}", tun_warning()),
            self.tun_request(true),
            w,
            cx,
        );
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
            "recover" => self.confirm(
                t("恢复系统代理？", "Restore system proxy?").into(),
                t(
                    "只会恢复由 JetClash 接管且未被更改的设置。",
                    "Only settings still owned by JetClash will be restored.",
                )
                .into(),
                Command::System(false),
                w,
                cx,
            ),
            "host" => self.probe(Probe::HostProxy, cx),
            "tun" => self.toggle_tun(w, cx),
            "revoke-tun" => self.send(self.tun_request(false), cx),
            "hotkeys-enabled" => self.prefs(cx, |p| p.hotkeys_enabled = !p.hotkeys_enabled),
            "system" => self.send(Command::System(!self.core.system), cx),
            "interfaces" => self.probe(Probe::Interfaces, cx),
            "system-info" => self.probe(Probe::System, cx),
            "update" => self.probe(Probe::CoreRelease, cx),
            "rollback-core" => self.confirm_core_rollback(w, cx),
            "reset-core" => self.confirm_core_reset(w, cx),
            "run" => self.send(
                if self.core.running {
                    Command::Stop
                } else {
                    Command::Start
                },
                cx,
            ),
            "restart" => self.send(Command::Restart, cx),
            "geodata" => self.send(Command::UpdateGeo, cx),
            "flush" => self.send(Command::FlushDns, cx),
            "service" => self.probe(Probe::Service, cx),
            #[cfg(unix)]
            "exclusive" | "exclusive-tun" => {
                if self.core.running || self.core.system || self.core.recovery {
                    return self.notify(
                        t(
                            "请先停止本地内核并恢复系统代理",
                            "Stop the local core and restore the system proxy first",
                        )
                        .into(),
                        true,
                        cx,
                    );
                }
                let tun = key == "exclusive-tun";
                self.confirm(
                    if tun {
                        t(
                            "独占启动系统服务和 TUN？",
                            "Start exclusive service with TUN?",
                        )
                    } else {
                        t("独占启动系统服务？", "Start exclusive service?")
                    }
                    .into(),
                    exclusive_warning(tun),
                    Command::ExclusiveConfirmed(self.state.clone(), tun),
                    w,
                    cx,
                );
            }
            "lan" | "ipv6" | "tcp" | "builtins" | "delay" => {
                match key {
                    "lan" => n.allow_lan = !n.allow_lan,
                    "ipv6" => n.ipv6 = !n.ipv6,
                    "tcp" => n.tcp_concurrent = !n.tcp_concurrent,
                    "builtins" => n.builtins = !n.builtins,
                    _ => n.unified_delay = !n.unified_delay,
                }
                if key == "lan" && n.allow_lan {
                    self.confirm(t("允许局域网连接？","Allow LAN clients?").into(),t("同一网络中的其他设备可访问代理端口。请仅在可信网络中开启。","Other devices on this network can access proxy ports. Enable only on a trusted network.").into(),Command::Network(Box::new(n)),w,cx);
                } else {
                    self.send(Command::Network(Box::new(n)), cx);
                }
            }
            "data-folder" => cx.reveal_path(&self.root),
            "log-folder" => cx.reveal_path(&self.root.join("logs")),
            "copy-env" => self.copy_env(cx),
            "sites" => self.edit_sites(w, cx),
            "backups" => self.settings_tab(Section::Data, w, cx),
            "keys" => {
                let key = if cfg!(target_os = "macos") {
                    "⌘"
                } else {
                    "Ctrl"
                };
                let shortcuts = [
                    ("1–8", t("切换页面", "Switch page")),
                    ("K", t("切换节点", "Switch proxy")),
                    ("B", t("收起或展开侧栏", "Toggle sidebar")),
                    ("F", t("查找", "Find")),
                    ("N", t("导入订阅", "Import profile")),
                    (",", t("设置", "Settings")),
                    ("R", t("刷新", "Refresh")),
                    ("Enter", t("提交表单", "Submit form")),
                    ("W", t("关闭", "Close")),
                    ("Q", t("退出", "Quit")),
                ];
                let text = shortcuts
                    .into_iter()
                    .map(|(k, v)| format!("{key} {k:8} {v}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                self.show_text(t("窗口快捷键", "Window shortcuts").into(), text, w, cx);
            }
            _ => self.edit_setting(key, w, cx),
        }
    }
}

#[cfg(unix)]
fn exclusive_warning(tun: bool) -> String {
    let mut detail = format!("{}\n\n", super::service::experimental_warning());
    if tun {
        detail.push_str(tun_warning());
        detail.push_str("\n\n");
    }
    if i18n::language() != "en" {
        detail.push_str(t(
            "即使启动失败，也可能停止其他应用的内核、清除它的系统代理并中断网络连接。此授权仅本次有效。",
            "Even a failed start may stop another app’s core, clear its system proxy and interrupt connections. This consent is valid once.",
        ));
        detail.push_str("\n\n");
    }
    detail.push_str(jetclash_service::EXCLUSIVE_WARNING);
    detail
}

fn tun_warning() -> Label {
    t(
        "Mihomo 将创建虚拟网卡，并按 TUN 配置修改系统路由和 DNS。可能需要系统权限，连接可能短暂中断。",
        "Mihomo will create a virtual adapter and apply its routes and DNS settings. System permission may be needed. Connections may be interrupted.",
    )
}

#[cfg(test)]
mod tests {
    use super::{Control, CoreStatus, tun_control};

    #[cfg(unix)]
    #[test]
    fn tun_presentation_both_exclusive_confirmations_preserve_warnings() {
        for tun in [false, true] {
            let text = super::exclusive_warning(tun);
            assert!(text.contains("experimental and unverified"));
            assert!(text.contains("No service distribution has been validated"));
            assert_eq!(text.contains(super::tun_warning()), tun);
            assert!(text.ends_with(jetclash_service::EXCLUSIVE_WARNING));
        }
    }

    #[test]
    fn tun_control_distinguishes_service_check_from_toggle_and_unknown_state() {
        let mut core = CoreStatus::default();
        assert!(
            matches!(tun_control(&core, true), Control::Detail(s) if s == "Check system service")
        );
        assert!(matches!(tun_control(&core, false), Control::Toggle(false)));
        core.service = true;
        assert!(matches!(tun_control(&core, true), Control::Toggle(false)));
        core.service = false;
        core.tun = true;
        assert!(matches!(tun_control(&core, true), Control::Toggle(true)));
        core.tun = false;
        core.tun_unknown = true;
        for macos in [true, false] {
            assert!(matches!(tun_control(&core, macos), Control::Detail(s) if s == "Unknown"));
        }
    }
}
