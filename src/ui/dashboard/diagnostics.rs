use super::*;
use jetclash::worker::TestPath;

// Direct tests belong on the diagnostics page, where the bypass is explained.
fn can_run_here(path: TestPath) -> bool {
    matches!(
        path,
        TestPath::Auto(Some(_)) | TestPath::Mihomo(Some(_)) | TestPath::System
    )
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

    pub(super) fn diagnostic_cards(
        &self,
        visible: [bool; 3],
        width: f32,
        short: bool,
        p: Palette,
        cx: &Context<Self>,
    ) -> Div {
        let count = visible.iter().filter(|&&v| v).count() as f32;
        let narrow = width < count * 232. + (count - 1.) * 12.;
        let rtl = i18n::rtl();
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
            let (detail, last) = if system {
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
                let app_version = concat!("JetClash v", env!("CARGO_PKG_VERSION"));
                let summary = if self.core.running && !self.core.version.is_empty() {
                    format!("{app_version} · Mihomo {}", self.core.version)
                } else {
                    app_version.to_owned()
                };
                (summary, Some((format!("{os} {arch}"), p.ink)))
            } else if empty {
                (t("No sites").to_owned(), None)
            } else {
                self.dashboard_reading(&probe, p)
            };
            let (value, color) = last
                .filter(|_| !busy)
                .unwrap_or_else(|| (action.clone(), p.blue));
            let hint = format!("{title} · {value} · {detail}");
            let hint = if action == value {
                hint
            } else {
                format!("{hint} · {action}")
            };
            let heading = row()
                .h(px(16.))
                .gap(px(4.))
                .when(rtl, |s| s.flex_row_reverse())
                .child(text(title, 12., p.dim).min_w_0().truncate())
                .when(matches!(probe, Probe::Ip), |s| {
                    s.child(
                        div()
                            .size(px(24.))
                            .flex_shrink_0()
                            .occlude()
                            .child(self.ip_visibility(p, cx)),
                    )
                });
            let body = col()
                .flex_1()
                .min_w_0()
                .gap(px(if short { 1. } else { 3. }))
                .when(rtl, |s| s.text_right())
                .child(heading)
                .child(strong(value, 14., color).truncate())
                .child(text(detail, 12., p.muted).truncate());
            let content = row()
                .size_full()
                .px(px(if narrow { 10. } else { 14. }))
                .gap(px(if narrow { 8. } else { 12. }))
                .when(rtl, |s| s.flex_row_reverse())
                .when(!narrow, |s| s.child(icon_plate(glyph, p.blue, p)))
                .child(body)
                .when(!busy, |s| {
                    s.child(if system || open_tests || empty {
                        chevron(p)
                    } else {
                        icon(Icon::Play, 16., p.blue)
                    })
                });
            // Keep the full-card action behind the content, outside the eye's focus tree.
            let button = p
                .hit(id, hint.clone())
                .absolute()
                .inset_0()
                .rounded(px((p.radius.card - 1.).max(0.)))
                .tooltip(move |w, cx| Tooltip::new(hint.clone()).build(w, cx))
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
mod tests {
    use super::{TestPath, can_run_here};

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
}
