use super::*;
use jetclash::worker::TestPath;

// Direct tests belong on the diagnostics page, where the bypass is explained.
fn can_run_here(path: TestPath) -> bool {
    matches!(
        path,
        TestPath::Auto(Some(_)) | TestPath::Mihomo(Some(_)) | TestPath::System
    )
}

#[derive(Clone, Debug, PartialEq)]
struct SystemSummary {
    value: String,
    detail_primary: String,
    detail_secondary: String,
    tooltip_lines: Vec<String>,
}

struct SystemInput<'a> {
    os: &'a str,
    arch: &'a str,
    app_version: &'a str,
    core: &'a CoreStatus,
    mode: Mode,
    tun_stack: &'a str,
    pac: bool,
    memory: Option<u64>,
    uptime_secs: Option<u64>,
    profile_name: &'a str,
    narrow: bool,
}

fn format_system_summary(input: SystemInput<'_>) -> SystemSummary {
    let os_arch = format!("{} {}", input.os, input.arch);
    let memory = input.memory.filter(|&n| input.core.running && n > 0);
    let value = match memory {
        Some(bytes_used) => format!("{os_arch} · {}", bytes(bytes_used)),
        None => format!("{os_arch} · v{}", input.app_version),
    };
    let warning = core_warning(input.core);
    let usable_port = input.core.usable_port();

    let (detail_primary, full_core_line) = if input.core.running {
        let mut primary = if input.core.version.is_empty() {
            "Mihomo".to_owned()
        } else {
            format!("Mihomo {}", input.core.version)
        };
        let mut full = vec![primary.clone()];
        if let Some(port) = usable_port {
            primary.push_str(&format!(" · {} {port}", t("Port")));
            full.push(format!("127.0.0.1:{port}"));
        } else if let Some(warn) = warning {
            primary = warn.to_owned();
            full.push(primary.clone());
        }
        if let Some(secs) = input.uptime_secs {
            let formatted = clock(secs);
            if !input.narrow {
                primary.push_str(&format!(" · {formatted}"));
            }
            full.push(formatted);
        }
        (primary, full.join(" · "))
    } else {
        let status = warning.unwrap_or_else(|| t("Core stopped"));
        (status.to_owned(), status.to_owned())
    };

    let mut routing = vec![mode_name(input.mode).to_owned()];
    if input.core.running && usable_port.is_some() {
        let tun_on = tun::active(input.core);
        if tun_on {
            routing.push(format!("TUN ({})", input.tun_stack.to_uppercase()));
        } else if tun::unknown(input.core) {
            routing.push(tun::unknown_label().to_owned());
        }
        if input.core.system {
            routing.push(if input.pac {
                "PAC".to_owned()
            } else {
                t("System proxy").to_owned()
            });
        }
        if !tun_on && !tun::unknown(input.core) && !input.core.system {
            routing.push(t("Local proxy ready").to_owned());
        }
    }
    if !input.profile_name.is_empty() {
        routing.push(input.profile_name.to_owned());
    }
    let detail_secondary = routing.join(" · ");

    let mut tooltip_lines = Vec::new();
    if memory.is_some() {
        tooltip_lines.push(format!("JetClash v{}", input.app_version));
    }
    if !full_core_line.is_empty() {
        tooltip_lines.push(full_core_line);
    }
    if !detail_secondary.is_empty() {
        tooltip_lines.push(detail_secondary.clone());
    }

    SystemSummary {
        value,
        detail_primary,
        detail_secondary,
        tooltip_lines,
    }
}

fn card_hint(title: &str, value: &str, action: &str, lines: &[String]) -> (String, String) {
    let header = if action == value || action.is_empty() {
        format!("{title} · {value}")
    } else {
        format!("{title} · {value} · {action}")
    };
    let mut parts = vec![header];
    for line in lines {
        if !line.is_empty() && !parts.iter().any(|existing| existing == line) {
            parts.push(line.clone());
        }
    }
    (parts.join(" · "), parts.join("\n"))
}

impl JetClash {
    fn ip_visibility(&self, p: Palette, cx: &Context<Self>) -> Button {
        let (label, glyph) = if self.display_preferences().hide_public_ip {
            (t("Show public IP"), Icon::EyeOff)
        } else {
            (t("Hide public IP"), Icon::Eye)
        };
        p.hit("home-ip-visibility", label)
            .size_full()
            .justify_center()
            .rounded(px(p.radius.sm))
            .hover(move |s| s.bg(p.hover))
            .child(icon(glyph, 14., p.dim))
            .tooltip(move |w, cx| Tooltip::new(label).build(w, cx))
            .on_click(cx.listener(|app, _, _, cx| {
                cx.stop_propagation();
                app.prefs(cx, |prefs| prefs.hide_public_ip = !prefs.hide_public_ip);
            }))
    }

    fn ip_routing_context(&self) -> String {
        if !self.core.running {
            return core_warning(&self.core)
                .unwrap_or_else(|| t("Core stopped"))
                .to_owned();
        }
        if let Some(warn) = core_warning(&self.core) {
            return warn.to_owned();
        }
        if self.core.usable_port().is_none() {
            return t("Cannot confirm core status").to_owned();
        }
        let mode = mode_name(self.state.network.mode);
        if let Some(root) = self.route() {
            let leaf = members::path(root, &self.groups)
                .last()
                .copied()
                .unwrap_or(root);
            let target = if members::pool(&leaf.kind) {
                leaf.kind.as_str()
            } else {
                leaf.now.as_str()
            };
            if root.name == "GLOBAL" || target.is_empty() {
                if !target.is_empty() {
                    return format!("{mode} · {target}");
                }
                return format!("{mode} · {}", root.name);
            }
            if root.name == target {
                return format!("{mode} · {target}");
            }
            return format!("{mode} · {} · {target}", root.name);
        }
        let transport = if tun::active(&self.core) {
            t("TUN mode")
        } else if self.core.system {
            if self.state.network.pac {
                "PAC"
            } else {
                t("System proxy")
            }
        } else if self.state.network.mode == Mode::Rule {
            t("Follow rules")
        } else {
            t("Local proxy ready")
        };
        format!("{mode} · {transport}")
    }

    pub(super) fn diagnostic_cards(
        &self,
        visible: [bool; 3],
        width: f32,
        short: bool,
        p: Palette,
        w: &Window,
        cx: &Context<Self>,
    ) -> Div {
        let count = visible.iter().filter(|&&v| v).count() as f32;
        let narrow = width < count * 232. + (count - 1.) * 12.;
        let rtl = i18n::rtl();
        let detail_size = if short { 11.5 } else { 12. };
        let padding = if narrow { 10. } else { 14. };
        let available = (width - (count - 1.) * 12.) / count - 2. * padding - 4.;
        let mut style = w.text_style();
        let font = &self.display_preferences().font;
        if !font.is_empty() {
            style.font_family = font.clone().into();
        }
        let fits = |line: &str| {
            w.text_system()
                .layout_line(line, px(detail_size), &[style.to_run(line.len())], None)
                .width
                <= px(available)
        };
        let mut cards = row()
            .gap(px(12.))
            .flex_shrink_0()
            .when(rtl, |s| s.flex_row_reverse());
        let path = self.test_path();
        let sites = self.state.preferences.test_sites.len();
        let items = [
            ("home-ip", Icon::World, t("Public IP"), Probe::Ip),
            ("home-sites", Icon::Globe, t("Sites"), Probe::Sites(None)),
            (
                "home-system",
                Icon::Cpu,
                t("System information"),
                Probe::System,
            ),
        ];
        for (show, (id, glyph, title, probe)) in visible.into_iter().zip(items) {
            if !show {
                continue;
            }
            let system = matches!(probe, Probe::System);
            let empty = matches!(probe, Probe::Sites(_)) && sites == 0;
            let busy = self.probing(&probe);
            let open_tests = !system && !can_run_here(path);
            let action = if busy {
                t("Testing…").to_owned()
            } else if empty {
                t("Add sites").to_owned()
            } else if open_tests {
                t("Open diagnostics").to_owned()
            } else if system {
                t("View details").to_owned()
            } else if matches!(probe, Probe::Ip) {
                t("Check IP").to_owned()
            } else {
                format!("{} ({sites})", t("Test all"))
            };
            let (value, color, detail_primary, detail_secondary, tooltip_lines) = if system {
                let os = match std::env::consts::OS {
                    "macos" => "macOS",
                    "windows" => "Windows",
                    "linux" => "Linux",
                    other => other,
                };
                let arch = match std::env::consts::ARCH {
                    "aarch64" => "ARM64",
                    "x86_64" => "x64",
                    other => other,
                };
                let memory = self
                    .metrics
                    .live()
                    .memory
                    .filter(|&n| n > 0 && self.display_preferences().show_memory);
                let profile_name = profiles::display_name(self.state.active());
                let summary = format_system_summary(SystemInput {
                    os,
                    arch,
                    app_version: env!("CARGO_PKG_VERSION"),
                    core: &self.core,
                    mode: self.state.network.mode,
                    tun_stack: &self.state.network.tun_stack,
                    pac: self.state.network.pac,
                    memory,
                    uptime_secs: uptime(&self.core, Instant::now()),
                    profile_name: &profile_name,
                    narrow,
                });
                let (value, color) = if busy {
                    (action.clone(), p.blue)
                } else {
                    (summary.value, p.ink)
                };
                (
                    value,
                    color,
                    summary.detail_primary,
                    summary.detail_secondary,
                    summary.tooltip_lines,
                )
            } else if busy {
                let (d1, d2, lines) = if matches!(probe, Probe::Ip) {
                    let context = self.ip_routing_context();
                    (
                        tests::compact_route(path),
                        context.clone(),
                        vec![tests::route(path), context],
                    )
                } else {
                    tests::preview_sites(&self.state.preferences.test_sites, path, &fits)
                };
                (action.clone(), p.blue, d1, d2, lines)
            } else {
                let mut reading = self.dashboard_reading(&probe, p, &fits);
                if matches!(probe, Probe::Ip) && reading.value.is_none() {
                    let context = self.ip_routing_context();
                    reading.detail_secondary = context.clone();
                    if !context.is_empty() {
                        reading.tooltip_lines.push(context);
                    }
                }
                let (value, color) = reading.value.unwrap_or_else(|| (action.clone(), p.blue));
                (
                    value,
                    color,
                    reading.detail_primary,
                    reading.detail_secondary,
                    reading.tooltip_lines,
                )
            };
            let (aria_label, tooltip_text) = card_hint(title, &value, &action, &tooltip_lines);
            let heading = row()
                .h(px(if short { 18. } else { 20. }))
                .gap(px(6.))
                .when(rtl, |s| s.flex_row_reverse())
                .child(icon(glyph, 14., p.blue))
                .child(
                    text(title, 12., p.dim)
                        .font_weight(FontWeight::MEDIUM)
                        .min_w_0()
                        .truncate(),
                )
                .when(matches!(probe, Probe::Ip), |s| {
                    s.child(
                        div()
                            .size(px(22.))
                            .flex_shrink_0()
                            .occlude()
                            .child(self.ip_visibility(p, cx)),
                    )
                })
                .child(spacer())
                .when(busy, |s| s.child(icon(Icon::Pulse, 14., p.blue)))
                .when(!busy, |s| {
                    s.child(if system || open_tests || empty {
                        chevron(p)
                    } else {
                        icon(Icon::Play, 14., p.blue)
                    })
                });
            let details = col()
                .min_w_0()
                .gap(px(if short { 1. } else { 2. }))
                .when(!detail_primary.is_empty(), |s| {
                    s.child(
                        text(detail_primary, detail_size, p.dim)
                            .min_w_0()
                            .truncate(),
                    )
                })
                .when(!detail_secondary.is_empty(), |s| {
                    s.child(
                        text(detail_secondary, detail_size, p.muted)
                            .min_w_0()
                            .truncate(),
                    )
                });
            let content = col()
                .size_full()
                .justify_center()
                .px(px(padding))
                .gap(px(if short { 2. } else { 3. }))
                .when(rtl, |s| s.text_right())
                .child(heading)
                .child(strong(value, 14., color).min_w_0().truncate())
                .child(details);
            // Keep the full-card action behind the content, outside the eye's focus tree.
            let button = p
                .hit(id, aria_label)
                .absolute()
                .inset_0()
                .rounded(px((p.radius.card - 1.).max(0.)))
                .tooltip(move |w, cx| Tooltip::new(tooltip_text.clone()).build(w, cx))
                .when(busy, |s| s.tab_stop(false).cursor_default())
                .when(!busy, |s| {
                    s.hover(move |s| s.bg(p.soft))
                        .on_click(cx.listener(move |app, _, w, cx| {
                            if empty {
                                app.edit_sites(w, cx);
                            } else if !system && (open_tests || app.test_path() != path) {
                                app.navigate(Watch::Tests, w, cx);
                            } else {
                                app.probe(probe.clone(), cx);
                            }
                        }))
                });
            cards = cards.child(
                card(p)
                    .relative()
                    .flex_1()
                    .h_full()
                    .child(button)
                    .child(content),
            );
        }
        cards
    }
}

#[cfg(test)]
mod card_tests {
    use super::{
        CoreStatus, Mode, SystemInput, TestPath, can_run_here, card_hint, format_system_summary, t,
    };

    #[test]
    fn dashboard_never_starts_direct_or_unavailable_routes() {
        assert!(!can_run_here(TestPath::Direct));
        assert!(!can_run_here(TestPath::Auto(None)));
        assert!(!can_run_here(TestPath::Mihomo(None)));
    }

    #[test]
    fn dashboard_preserves_proxy_routes() {
        assert!(can_run_here(TestPath::System));
        assert!(can_run_here(TestPath::Auto(Some(7890))));
        assert!(can_run_here(TestPath::Mihomo(Some(7890))));
    }

    #[test]
    fn system_summary_shows_memory_core_uptime_and_routing_when_running() {
        let core = CoreStatus {
            running: true,
            version: "v1.19.10".into(),
            mixed: 7897,
            tun: true,
            system: true,
            ..Default::default()
        };
        let summary = format_system_summary(SystemInput {
            os: "macOS",
            arch: "ARM64",
            app_version: "1.0.4",
            core: &core,
            mode: Mode::Rule,
            tun_stack: "gvisor",
            pac: false,
            memory: Some(34 * 1024 * 1024),
            uptime_secs: Some(3725),
            profile_name: "Loopback Lab",
            narrow: false,
        });
        assert_eq!(summary.value, "macOS ARM64 · 34.0 MB");
        assert_eq!(
            summary.detail_primary,
            "Mihomo v1.19.10 · Port 7897 · 01:02:05"
        );
        assert_eq!(
            summary.detail_secondary,
            format!(
                "{} · TUN (GVISOR) · {} · Loopback Lab",
                t("Rule"),
                t("System proxy")
            )
        );
        assert!(summary.tooltip_lines.iter().any(|l| l == "JetClash v1.0.4"));
        assert!(
            summary
                .tooltip_lines
                .iter()
                .any(|line| line.contains("127.0.0.1:7897"))
        );

        let narrow_summary = format_system_summary(SystemInput {
            os: "macOS",
            arch: "ARM64",
            app_version: "1.0.4",
            core: &core,
            mode: Mode::Rule,
            tun_stack: "gvisor",
            pac: false,
            memory: None,
            uptime_secs: Some(3725),
            profile_name: "Loopback Lab",
            narrow: true,
        });
        assert_eq!(narrow_summary.value, "macOS ARM64 · v1.0.4");
        assert_eq!(narrow_summary.detail_primary, "Mihomo v1.19.10 · Port 7897");
        assert!(
            narrow_summary
                .tooltip_lines
                .iter()
                .any(|l| l.contains("01:02:05"))
        );
    }

    #[test]
    fn system_summary_handles_stopped_and_local_only_states() {
        let stopped = CoreStatus::default();
        let summary = format_system_summary(SystemInput {
            os: "Linux",
            arch: "x64",
            app_version: "1.0.4",
            core: &stopped,
            mode: Mode::Global,
            tun_stack: "system",
            pac: false,
            memory: Some(1024 * 1024),
            uptime_secs: Some(10),
            profile_name: "Local",
            narrow: false,
        });
        assert_eq!(summary.value, "Linux x64 · v1.0.4");
        assert_eq!(summary.detail_primary, t("Core stopped"));
        let (aria, _) = card_hint(
            "System",
            &summary.value,
            "View details",
            &summary.tooltip_lines,
        );
        assert_eq!(aria.matches("v1.0.4").count(), 1);
        assert_eq!(summary.detail_secondary, format!("{} · Local", t("Global")));

        let local_only = CoreStatus {
            running: true,
            version: "v1.19.10".into(),
            mixed: 7890,
            ..Default::default()
        };
        let summary = format_system_summary(SystemInput {
            os: "Windows",
            arch: "x64",
            app_version: "1.0.4",
            core: &local_only,
            mode: Mode::Direct,
            tun_stack: "gvisor",
            pac: false,
            memory: None,
            uptime_secs: None,
            profile_name: "Work",
            narrow: false,
        });
        assert_eq!(
            summary.detail_secondary,
            format!("{} · {} · Work", t("Direct"), t("Local proxy ready"))
        );
    }

    #[test]
    fn card_hint_deduplicates_lines_and_keeps_multiline_tooltip() {
        let lines = vec![
            "Auto · Mihomo 127.0.0.1:7897".into(),
            String::new(),
            "Auto · Mihomo 127.0.0.1:7897".into(),
            "Rule · Proxy · HK-01".into(),
        ];
        let (aria, tip) = card_hint("Public IP", "Check IP", "Check IP", &lines);
        assert_eq!(
            aria,
            "Public IP · Check IP · Auto · Mihomo 127.0.0.1:7897 · Rule · Proxy · HK-01"
        );
        assert_eq!(
            tip,
            "Public IP · Check IP\nAuto · Mihomo 127.0.0.1:7897\nRule · Proxy · HK-01"
        );

        let (aria2, tip2) = card_hint("Public IP", "192.0.2.1", "Check IP", &lines);
        assert!(aria2.starts_with("Public IP · 192.0.2.1 · Check IP · "));
        assert!(tip2.starts_with("Public IP · 192.0.2.1 · Check IP\n"));
    }
}
