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
            t("编辑站点", "Edit site")
        } else {
            t("添加站点", "Add site")
        };
        let site = original.clone().unwrap_or_else(|| TestSite {
            id: Uuid::new_v4().to_string(),
            name: String::new(),
            url: String::new(),
        });
        let form = Form::new(title, Icon::Globe)
            .caption(t(
                "只在手动检测时访问。",
                "Sites are contacted only when you run a test.",
            ))
            .field("name", t("名称", "Name"), &site.name, "")
            .field(
                "url",
                t("测试地址", "Test URL"),
                &site.url,
                "https://example.com",
            );
        self.form(form, w, cx, move |app, v| {
            let mut p = app.display_preferences().clone();
            let name = v.get("name").trim();
            let url = v.get("url").trim();
            ensure!(
                !name.is_empty() && !name.contains(char::is_control),
                "{}",
                t("请输入站点名称。", "Enter a site name.")
            );
            validate_test_url(url)?;
            let updated = TestSite {
                id: site.id.clone(),
                name: name.into(),
                url: url.into(),
            };
            if let Some(old) = &original {
                let Some(row) = p.test_sites.iter_mut().find(|s| *s == old) else {
                    anyhow::bail!("{}", t("测试站点已改变", "Test sites changed"));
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
                    t(
                        "订阅已更新，请重新打开编辑器",
                        "The profile changed while editing"
                    )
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
        let automatic = t("自动", "Automatic");
        let disabled = t("留空关闭", "Leave blank to disable");
        let form=match key{
            "language"=>Form::new(t("界面语言","Language"),Icon::Globe)
                .choice("language",t("显示语言","Display language"),jetclash_i18n::lookup(&pref.language).map_or("system",|l|l.tag),i18n::choices()),
            "startup"=>Form::new(t("启动页面","Start page"),Icon::Rocket)
                .choice("page",t("启动时显示","Open at launch"),&pref.start_page,shell::PAGES.into_iter().map(|page|{let (name,label,_)=shell::info(page);(name,label)}).collect()),
            "colors"=>Form::new(t("个性化外观","Personalize appearance"),Icon::Palette)
                .caption(t("留空使用当前主题的默认颜色。","Leave the accent blank to use the theme color."))
                .field("accent",t("主题色 · HEX","Accent · HEX"),format!("#{}",pref.accent_hex(dark)),"#0485F7")
                .field("font",t("字体名称","Font family"),&pref.font,t("系统默认","System default")),
            "notifications"=>Form::new(t("提示位置","Notifications"),Icon::Info)
                .choice("position",t("窗口内位置","Position within the window"),&pref.notice_position,vec![
                    ("top-left",t("左上","Top left")),("top-center",t("顶部","Top")),("top-right",t("右上","Top right")),
                    ("bottom-left",t("左下","Bottom left")),("bottom-center",t("底部","Bottom")),("bottom-right",t("右下","Bottom right"))]),
            "layout"=>{
                let visible=|id:&str|!pref.hidden_cards.iter().any(|s|s==id);
                Form::new(t("概览与侧栏","Overview and sidebar"),Icon::Home)
                    .flag("proxy",t("当前节点","Current proxy"),visible("proxy"))
                    .flag("profiles",t("当前配置","Active profile"),visible("profiles"))
                    .flag("traffic",t("实时流量","Traffic graph"),visible("traffic")&&pref.show_graph)
                    .flag("overview",t("运行状态","Core status"),visible("overview"))
                    .flag("home-ip",t("公网 IP","Public IP"),pref.home_ip)
                    .flag("home-sites",t("站点延迟","Sites"),pref.home_sites)
                    .flag("home-system",t("系统信息","System information"),pref.home_system)
                    .field("hover",t("悬停切换代理组（毫秒，0 关闭）","Switch groups on hover (ms, 0 disables)"),pref.hover_delay,"280")
                    .sidebar_order(pref)
            }
            "perf"=>Form::new(t("性能与刷新","Performance"),Icon::Cpu)
                .field("interval",t("流量刷新间隔（250–10000 毫秒）","Traffic refresh interval (250–10000 ms)"),pref.live_interval_ms,"1000")
                .flag("blur",t("窗口失焦时降低刷新频率","Reduce refresh rate when inactive"),pref.pause_on_blur)
                .field("lite",t("隐藏后进入轻量模式（分钟，0 关闭）","Lightweight mode after hiding (minutes, 0 disables)"),pref.auto_lite_minutes,"0")
                .choice("app-level",t("应用日志最低级别（不影响 Mihomo）","Minimum app log level (excludes Mihomo)"),pref.log_app_level.key(),vec![
                    ("debug",t("调试","Debug")),("info",t("信息","Info")),("warning",t("警告","Warning")),("error",t("错误","Error"))])
                .field("logs",t("日志保留天数（0–365，0 不写入磁盘）","Log retention (0–365 days, 0 disables file logging)"),pref.log_retention,"7")
                .field("log-size",t("单个日志文件上限（1–64 MiB）","Maximum log file size (1–64 MiB)"),pref.log_max_mib,"8")
                .field("log-files",t("日志文件总数上限（1–100）","Maximum log files (1–100)"),pref.log_max_files,"14"),
            "env-type"=>Form::new(t("终端环境变量","Shell environment"),Icon::Terminal)
                .choice("shell","Shell",&pref.env_type,vec![("bash","Bash / Zsh"),("fish","Fish"),("nushell","Nushell"),("cmd","CMD"),("powershell","PowerShell")]),
            "measure"=>Form::new(t("节点测速","Latency test"),Icon::Gauge)
                .field("url",t("测试地址","Test URL"),&pref.test_url,jetclash::data::DEFAULT_TEST)
                .field("timeout",t("超时（毫秒）","Timeout (ms)"),pref.timeout_ms,"5000")
                .field("auto",t("定时测试已选节点（分钟，0 关闭）","Retest selected proxies (minutes, 0 disables)"),pref.auto_delay_minutes,"0"),
            "dashboards"=>Form::new(t("外部控制面板","External dashboards"),Icon::External)
                .caption(t("每行填写一个地址。打开时不会传送控制密钥，仅在可信面板中手动连接。","One URL per line. No controller secret is sent with the URL. Connect only from dashboards you trust."))
                .area("urls",t("面板地址","Dashboard URLs"),pref.web_dashboards.join("\n"),"https://"),
            "hotkeys"=>{
                let mut form=Form::new(t("全局快捷键","Global shortcuts"),Icon::Keyboard)
                    .caption(t("选择快捷键后按组合键。Esc 取消录制，退格键清除。系统占用情况在启用时检查。","Select a shortcut and press a key combination. Esc cancels recording; Backspace clears it. System conflicts are checked on activation."))
                    .flag("hotkeys_enabled",t("启用全局快捷键","Enable global shortcuts"),pref.hotkeys_enabled);
                for &(id,zh,en) in HOTKEYS{
                    form=form.shortcut(id,t(zh,en),pref.hotkeys.get(id).cloned().unwrap_or_default());
                }
                form
            }
            "tray"=>{
                Form::new(t("自定义托盘","Customize tray"),Icon::Tray)
                    .choice("event",t("单击行为","Click action"),&pref.tray_event,vec![
                        ("",t("默认","Default")),("tray_menu",t("菜单","Menu")),("main_window",t("显示窗口","Show window")),("system_proxy",t("切换系统代理","Toggle proxy")),("tun_mode",t("TUN 模式","TUN mode")),("disabled",t("无操作","Do nothing"))])
                    .choice("groups",t("代理组显示方式","Proxy groups"),&pref.tray_proxy_groups_display_mode,
                        vec![(if pref.tray_proxy_groups_display_mode.is_empty(){""}else{"default"},t("子菜单","Submenu")),("inline",t("展开","Inline")),("hidden",t("隐藏","Hidden"))])
                    .flag("inline",t("展开显示代理模式","Show modes inline"),pref.tray_inline_outbound_modes)
                    .tray_order(pref)
            }
            "ports"=>Form::new(t("代理端口与出口网卡","Proxy ports and interface"),Icon::Server)
                .caption(t("保存时将检查端口可用性。更改后内核会重新启动。","Ports are checked before saving. Changes restart the core."))
                .field("mixed",t("混合端口","Mixed port"),n.mixed_port,"7897")
                .field("http","HTTP",number(n.http_port),disabled)
                .field("socks","SOCKS5",number(n.socks_port),disabled)
                .field("interface",t("出口网卡名称","Outbound interface"),&n.interface,automatic)
                .advanced().field("redir","Redir",number(n.redir_port),disabled)
                .field("tproxy","TProxy (Linux)",number(n.tproxy_port),disabled),
            "controller"=>Form::new(t("控制接口","Controller"),Icon::Key)
                .caption(t("仅监听 127.0.0.1。留空将使用临时端口和随机密钥。仅允许可信来源跨域访问。","Listens on 127.0.0.1 only. Blank fields use a temporary port and random secret. Allow only trusted origins."))
                .field("port",t("控制端口","Controller port"),number(n.controller_port),automatic)
                .secret("secret",t("控制密钥（至少 12 位）","Secret (at least 12 characters)"),&n.controller_secret,automatic)
                .area("origins",t("CORS 允许的来源（每行一个）","Allowed CORS origins (one per line)"),&n.cors,""),
            "pac"=>Form::new(t("系统代理设置","System proxy settings"),Icon::Globe)
                .flag("pac",t("使用 PAC 脚本","Use a PAC script"),n.pac)
                .field("guard",t("代理守卫间隔（秒，0 关闭）","Proxy guard interval (seconds, 0 disables)"),n.guard_seconds,"0")
                .flag("defaults",t("自定义列表保留默认绕过规则","Keep default exclusions with custom bypass rules"),n.use_default_bypass)
                .area("bypass",t("手动代理绕过列表","Manual proxy bypass list"),&n.bypass,t("留空使用默认规则","Leave blank to use defaults"))
                .advanced().code("script","PAC · JavaScript",&n.pac_script,"javascript"),
            "tun-config"=>network::form(n,key),
            "extra"=>Form::new(t("高级内核配置","Advanced configuration"),Icon::Code)
                .caption(t("附加字段将覆盖订阅设置，可能开放额外端口。请只添加你了解的配置。","Fields override the profile and may expose additional listeners. Review every entry."))
                .code("config","Mihomo · YAML",&n.extra_yaml,"yaml"),
            _=>return,
        };
        let original_network = (key == "tun-config").then(|| n.clone());
        self.form(form, w, cx, move |app, v| {
            let mut n = app.state.network.clone();
            ensure!(
                original_network.as_ref().is_none_or(|old| old == &n),
                "{}",
                t(
                    "网络设置已更改，请重新打开。",
                    "Network settings changed. Reopen this form."
                )
            );
            match key {
                "ports" => {
                    n.mixed_port = v.number("mixed")?;
                    n.socks_port = port(v, "socks")?;
                    n.http_port = port(v, "http")?;
                    n.redir_port = port(v, "redir")?;
                    n.tproxy_port = port(v, "tproxy")?;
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
                .map_err(|_| anyhow::anyhow!("无效的应用日志级别 · Invalid app log level"))?;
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
            for &(id, _, _) in HOTKEYS {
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
                ensure!(
                    menu.len() <= 128,
                    "{}",
                    t("托盘菜单最多可显示 128 项。", "Show up to 128 tray items.")
                );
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
                    t(
                        "请至少显示一项托盘命令。",
                        "Show at least one tray command."
                    )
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
