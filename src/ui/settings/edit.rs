use super::*;
use jetclash_desktop::HOTKEYS;
mod network;

fn port(v: &Values, key: Label) -> anyhow::Result<Option<u16>> {
    if v.get(key).trim().is_empty() {
        Ok(None)
    } else {
        Ok(Some(v.number(key)?))
    }
}
fn number(val: Option<u16>) -> String {
    val.map(|v| v.to_string()).unwrap_or_default()
}

fn save_net(n: Network) -> anyhow::Result<Command> {
    n.validate()?;
    Ok(Command::Network(Box::new(n)))
}
fn save_prefs(p: Preferences) -> anyhow::Result<Command> {
    p.validate()?;
    Ok(Command::Preferences(Box::new(p)))
}

impl JetClash {
    pub(in crate::ui) fn edit_site(
        &mut self,
        original: Option<jetclash::data::TestSite>,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        use jetclash::data::{TestSite, validate_test_url};
        let title = if original.is_some() {
            t("Edit site")
        } else {
            t("Add site")
        };
        let site = original.clone().unwrap_or_else(|| TestSite {
            id: Uuid::new_v4().to_string(),
            name: String::new(),
            url: String::new(),
        });
        let form = Form::new(title, Icon::Globe)
            .caption(t("Sites are contacted only when you run a test."))
            .field("name", t("Name"), &site.name, "")
            .field("url", t("Test URL"), &site.url, "https://example.com");
        self.form(form, w, cx, move |app, v| {
            let mut p = app.display_preferences().clone();
            let name = v.get("name").trim();
            let url = v.get("url").trim();
            ensure!(
                !name.is_empty() && !name.contains(char::is_control),
                "{}",
                t("Enter a site name.")
            );
            validate_test_url(url)?;
            let updated = TestSite {
                id: site.id.clone(),
                name: name.into(),
                url: url.into(),
            };
            if let Some(old) = &original {
                let Some(row) = p.test_sites.iter_mut().find(|s| *s == old) else {
                    anyhow::bail!("{}", t("Test sites changed"));
                };
                *row = updated;
            } else {
                p.test_sites.push(updated);
            }
            save_prefs(p)
        });
    }
    pub(super) fn edit_setting(&mut self, key: Label, w: &mut Window, cx: &mut Context<Self>) {
        let n = &self.state.network;
        if key == "dns" {
            let expected = self.state.clone();
            let profile = expected.active();
            let template = profile.network_with_dns(n);
            let form = network::form(&template, key).for_profile(&profiles::display_name(profile));
            self.form(form, w, cx, move |app, values| {
                ensure!(
                    jetclash::rules::same_context(&expected, &app.state),
                    "{}",
                    t("The profile changed while editing")
                );
                let mut edited = template.clone();
                network::save(&mut edited, key, values)?;
                Ok(Command::ProfileDns {
                    expected: expected.clone(),
                    enabled: edited.dns_enabled,
                    yaml: edited.dns_yaml,
                })
            });
            return;
        }
        let pref = self.display_preferences();
        let dark = Palette::new(pref, w.appearance()).dark;
        let automatic = t("Automatic");
        let disabled = t("Leave blank to disable");
        let form=match key{
            "language"=>Form::new(t("Language"),Icon::Globe)
                .choice("language",t("Display language"),jetclash_i18n::lookup(&pref.language).map_or("system",|l|l.tag),i18n::choices()),
            "startup"=>Form::new(t("Start page"),Icon::Rocket)
                .choice("page",t("Open at launch"),&pref.start_page,shell::PAGES.into_iter().map(|page|{let (name,label,_)=shell::info(page);(name,label)}).collect()),
            "colors"=>Form::new(t("Personalize appearance"),Icon::Palette)
                .caption(t("Leave the accent blank to use the theme color."))
                .field("accent",t("Accent · HEX"),format!("#{}",pref.accent_hex(dark)),"#0485F7")
                .field("font",t("Font family"),&pref.font,t("System default")),
            "notifications"=>Form::new(t("Notifications"),Icon::Info)
                .choice("position",t("Position within the window"),&pref.notice_position,vec![
                    ("top-left",t("Top left")),("top-center",t("Top")),("top-right",t("Top right")),
                    ("bottom-left",t("Bottom left")),("bottom-center",t("Bottom")),("bottom-right",t("Bottom right"))]),
            "layout"=>{
                let visible=|id:&str|!pref.hidden_cards.iter().any(|s|s==id);
                Form::new(t("Overview and sidebar"),Icon::Home)
                    .flag("proxy",t("Current proxy"),visible("proxy"))
                    .flag("profiles",t("Active profile"),visible("profiles"))
                    .flag("traffic",t("Traffic graph"),visible("traffic")&&pref.show_graph)
                    .flag("overview",t("Core status"),visible("overview"))
                    .flag("home-ip",t("Public IP"),pref.home_ip)
                    .flag("home-sites",t("Sites"),pref.home_sites)
                    .flag("home-system",t("System information"),pref.home_system)
                    .field("hover",t("Switch groups on hover (ms, 0 disables)"),pref.hover_delay,"280")
                    .sidebar_order(pref)
            }
            "perf"=>Form::new(t("Performance"),Icon::Cpu)
                .field("interval",t("Traffic refresh interval (250–10000 ms)"),pref.live_interval_ms,"1000")
                .flag("blur",t("Reduce refresh rate when inactive"),pref.pause_on_blur)
                .field("lite",t("Lightweight mode after hiding (minutes, 0 disables)"),pref.auto_lite_minutes,"0")
                .choice("app-level",t("Minimum app log level (excludes Mihomo)"),pref.log_app_level.key(),vec![
                    ("debug",t("Debug")),("info",t("Info")),("warning",t("Warning")),("error",t("Error"))])
                .field("logs",t("Log retention (0–365 days, 0 disables file logging)"),pref.log_retention,"7")
                .field("log-size",t("Maximum log file size (1–64 MiB)"),pref.log_max_mib,"8")
                .field("log-files",t("Maximum log files (1–100)"),pref.log_max_files,"14"),
            "env-type"=>Form::new(t("Shell environment"),Icon::Terminal)
                .choice("shell","Shell",&pref.env_type,vec![("bash","Bash / Zsh"),("fish","Fish"),("nushell","Nushell"),("cmd","CMD"),("powershell","PowerShell")]),
            "measure"=>Form::new(t("Latency test"),Icon::Gauge)
                .field("url",t("Test URL"),&pref.test_url,jetclash::data::DEFAULT_TEST)
                .field("timeout",t("Timeout (ms)"),pref.timeout_ms,"5000")
                .field("auto",t("Retest selected proxies (minutes, 0 disables)"),pref.auto_delay_minutes,"0"),
            "dashboards"=>Form::new(t("External dashboards"),Icon::External)
                .caption(t("One URL per line. No controller secret is sent with the URL. Connect only from dashboards you trust."))
                .area("urls",t("Dashboard URLs"),pref.web_dashboards.join("\n"),"https://"),
            "hotkeys"=>{
                let mut form=Form::new(t("Global shortcuts"),Icon::Keyboard)
                    .caption(t("Select a shortcut and press a key combination. Esc cancels recording; Backspace clears it. System conflicts are checked on activation."))
                    .flag("hotkeys_enabled",t("Enable global shortcuts"),pref.hotkeys_enabled);
                for &(id,en) in HOTKEYS{
                    form=form.shortcut(id,t(en),pref.hotkeys.get(id).cloned().unwrap_or_default());
                }
                form
            }
            "tray"=>{
                Form::new(t("Customize tray"),Icon::Tray)
                    .choice("event",t("Click action"),&pref.tray_event,vec![
                        ("",t("Default")),("tray_menu",t("Menu")),("main_window",t("Show window")),("system_proxy",t("Toggle proxy")),("tun_mode",t("TUN mode")),("disabled",t("Do nothing"))])
                    .choice("groups",t("display::Proxy groups"),&pref.tray_proxy_groups_display_mode,
                        vec![(if pref.tray_proxy_groups_display_mode.is_empty(){""}else{"default"},t("Submenu")),("inline",t("Inline")),("hidden",t("Hidden"))])
                    .flag("inline",t("Show modes inline"),pref.tray_inline_outbound_modes)
                    .tray_order(pref)
            }
            "ports" => {
                let form = Form::new(t("Proxy ports and interface"), Icon::Server)
                    .caption(t("Ports are checked before saving. Changes restart the core."))
                    .field("mixed", t("Mixed port"), n.mixed_port, "7897")
                    .field("http", "HTTP", number(n.http_port), disabled)
                    .field("socks", "SOCKS5", number(n.socks_port), disabled)
                    .field("interface", t("Outbound interface"), &n.interface, automatic);
                let form = if cfg!(not(windows)) {
                    form.advanced().field("redir", "Redir", number(n.redir_port), disabled)
                } else {
                    form
                };
                if cfg!(target_os = "linux") {
                    form.field("tproxy", "TProxy (Linux)", number(n.tproxy_port), disabled)
                } else {
                    form
                }
            }
            "controller"=>Form::new(t("Controller"),Icon::Key)
                .caption(t("Listens on 127.0.0.1 only. Blank fields use a temporary port and random secret. Allow only trusted origins."))
                .field("port",t("Controller port"),number(n.controller_port),automatic)
                .secret("secret",t("Secret (at least 12 characters)"),&n.controller_secret,automatic)
                .area("origins",t("Allowed CORS origins (one per line)"),&n.cors,""),
            "pac"=>Form::new(t("System proxy settings"),Icon::Globe)
                .flag("pac",t("Use a PAC script"),n.pac)
                .field("guard",t("Proxy guard interval (seconds, 0 disables)"),n.guard_seconds,"0")
                .flag("defaults",t("Keep default exclusions with custom bypass rules"),n.use_default_bypass)
                .area("bypass",t("Manual proxy bypass list"),&n.bypass,t("Leave blank to use defaults"))
                .advanced().code("script","PAC · JavaScript",&n.pac_script,"javascript"),
            "tun-config"=>network::form(n,key),
            "extra"=>Form::new(t("Advanced configuration"),Icon::Code)
                .caption(t("Fields override the profile and may expose additional listeners. Review every entry."))
                .code("config","Mihomo · YAML",&n.extra_yaml,"yaml"),
            _=>return,
        };
        let original_network = (key == "tun-config").then(|| n.clone());
        self.form(form, w, cx, move |app, v| {
            let mut n = app.state.network.clone();
            ensure!(
                original_network.as_ref().is_none_or(|old| old == &n),
                "{}",
                t("Network settings changed. Reopen this form.")
            );
            match key {
                "ports" => {
                    n.mixed_port = v.number("mixed")?;
                    n.socks_port = port(v, "socks")?;
                    n.http_port = port(v, "http")?;
                    if cfg!(not(windows)) {
                        n.redir_port = port(v, "redir")?;
                    }
                    if cfg!(target_os = "linux") {
                        n.tproxy_port = port(v, "tproxy")?;
                    }
                    n.interface = v.get("interface").trim().into();
                }
                "controller" => {
                    n.controller_port = port(v, "port")?;
                    n.controller_secret = v.get("secret").into();
                    n.cors = v.get("origins").into();
                }
                "pac" => {
                    n.pac = v.on("pac");
                    n.guard_seconds = v.number("guard")?;
                    n.use_default_bypass = v.on("defaults");
                    jetclash::system_proxy::validate_manual(v.get("bypass"), n.use_default_bypass)?;
                    n.bypass = v.get("bypass").trim().into();
                    n.pac_script = v.get("script").into();
                }
                "tun-config" => {
                    ensure!(!tun::config_locked(&app.core), "{}", tun::config_hint());
                    network::save(&mut n, key, v)?;
                }
                "extra" => n.extra_yaml = v.get("config").into(),
                _ => return edit_prefs(app.display_preferences().clone(), key, v, dark),
            }
            save_net(n)
        });
    }
}

fn edit_prefs(mut p: Preferences, key: Label, v: &Values, dark: bool) -> anyhow::Result<Command> {
    match key {
        "language" => p.language = v.get("language").into(),
        "startup" => p.start_page = v.get("page").into(),
        "colors" => {
            let hex = v
                .get("accent")
                .trim()
                .trim_start_matches('#')
                .to_uppercase();
            if hex.is_empty() {
                p.select_theme(p.design_theme);
            } else if !hex.eq_ignore_ascii_case(p.accent_hex(dark)) {
                p.accent = hex;
                p.custom_accent = true;
            }
            p.font = v.get("font").trim().into();
        }
        "notifications" => p.notice_position = v.get("position").into(),
        "layout" => {
            if v.on("order") {
                p.menu_order = v.lines("order");
                p.hidden_pages = v.lines("hidden_pages");
            }
            p.hover_delay = v.number("hover")?;
            p.home_ip = v.on("home-ip");
            p.home_sites = v.on("home-sites");
            p.home_system = v.on("home-system");
            for id in ["proxy", "profiles", "overview", "traffic"] {
                let hidden = p.hidden_cards.iter().any(|s| s == id);
                if v.on(id) == (!hidden && (id != "traffic" || p.show_graph)) {
                    continue;
                }
                p.hidden_cards.retain(|s| s != id);
                if id == "traffic" {
                    p.show_graph = v.on(id);
                } else if !v.on(id) {
                    p.hidden_cards.push(id.into());
                }
            }
        }
        "perf" => {
            p.pause_on_blur = v.on("blur");
            p.live_interval_ms = v.number("interval")?;
            p.auto_lite_minutes = v.number("lite")?;
            p.log_retention = v.number("logs")?;
            p.log_max_mib = v.number("log-size")?;
            p.log_max_files = v.number("log-files")?;
            p.log_app_level = serde_json::from_value(v.get("app-level").into())
                .map_err(|_| anyhow::anyhow!("{}", t("Invalid app log level")))?;
        }
        "env-type" => p.env_type = v.get("shell").into(),
        "measure" => {
            p.timeout_ms = v.number("timeout")?;
            p.test_url = v.get("url").trim().into();
            p.auto_delay_minutes = v.number("auto")?;
        }
        "dashboards" => p.web_dashboards = v.lines("urls"),
        "hotkeys" => {
            p.hotkeys_enabled = v.on("hotkeys_enabled");
            let mut changed = false;
            for &(id, _) in HOTKEYS {
                let key = v.get(id).trim();
                if p.hotkeys.get(id).map_or("", |s| s.trim()) == key {
                    continue;
                }
                changed = true;
                if key.is_empty() {
                    p.hotkeys.remove(id);
                } else {
                    p.hotkeys.insert(id.into(), key.into());
                }
            }
            if changed || p.hotkeys_enabled {
                jetclash_desktop::bindings(&p.hotkeys)?;
            }
        }
        "tray" => {
            if v.on("menu") {
                let menu = v.lines("menu");
                ensure!(menu.len() <= 128, "{}", t("Show up to 128 tray items."));
                ensure!(
                    v.on("reset_menu")
                        || menu.iter().any(|id| {
                            match id.strip_prefix("tray_").unwrap_or(id) {
                                "separator" => false,
                                "proxies" => v.get("groups") != "hidden",
                                _ => true,
                            }
                        }),
                    "{}",
                    t("Show at least one tray command.")
                );
                p.tray_menu = menu;
            }
            p.tray_event = v.get("event").into();
            p.tray_proxy_groups_display_mode = v.get("groups").into();
            p.tray_inline_outbound_modes = v.on("inline");
        }
        _ => anyhow::bail!("Unknown preference"),
    }
    save_prefs(p)
}
