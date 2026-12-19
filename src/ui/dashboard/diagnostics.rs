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
            ("home-ip", Icon::World, t("公网 IP", "Public IP"), Probe::Ip),
            (
                "home-sites",
                Icon::Globe,
                t("站点延迟", "Sites"),
                Probe::Sites(None),
            ),
            (
                "home-system",
                Icon::Cpu,
                t("系统信息", "System information"),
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
                t("测试中…", "Testing…").to_owned()
            } else if empty {
                t("添加站点", "Add sites").to_owned()
            } else if open_tests {
                t("打开网络检测", "Open diagnostics").to_owned()
            } else if system {
                t("查看详情", "View details").to_owned()
            } else if matches!(probe, Probe::Ip) {
                t("查询 IP", "Check IP").to_owned()
            } else {
                format!("{} ({sites})", t("全部测试", "Test all"))
            };
            let (detail, last) = if system {
                (
                    format!("{} · {}", std::env::consts::OS, std::env::consts::ARCH),
                    None,
                )
            } else if empty {
                (t("暂无站点", "No sites").to_owned(), None)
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
            let body = col()
                .flex_1()
                .min_w_0()
                .gap(px(if short { 1. } else { 3. }))
                .when(rtl, |s| s.text_right())
                .child(text(title, 12., p.dim).truncate())
                .child(strong(value, 14., color).truncate())
                .child(text(detail, 12., p.muted).truncate());
            let button = p
                .hit(id, hint.clone())
                .size_full()
                .px(px(if narrow { 8. } else { 14. }))
                .gap(px(if narrow { 5. } else { 10. }))
                .when(rtl, |s| s.flex_row_reverse())
                .when(!narrow, |s| s.child(icon_plate(glyph, p.blue, p)))
                .child(body)
                .tooltip(move |w, cx| Tooltip::new(hint.clone()).build(w, cx))
                .when(busy, |s| s.tab_stop(false).cursor_default())
                .when(!busy, |s| {
                    let indicator = if system || open_tests || empty {
                        chevron(p)
                    } else {
                        icon(Icon::Play, 16., p.blue)
                    };
                    s.hover(move |s| s.bg(p.hover))
                        .child(indicator)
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
            cards = cards.child(card(p).flex_1().h_full().child(button));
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
