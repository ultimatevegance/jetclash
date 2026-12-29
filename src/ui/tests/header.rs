use super::*;
use gpui_kit::component::tooltip::Tooltip;

impl JetClash {
    pub(in crate::ui) fn ip_visibility(
        &self,
        id: &'static str,
        p: Palette,
        cx: &Context<Self>,
    ) -> Button {
        let (label, glyph) = if self.display_preferences().hide_public_ip {
            (t("Show public IP"), Icon::EyeOff)
        } else {
            (t("Hide public IP"), Icon::Eye)
        };
        p.hit(id, label)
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

    pub(super) fn test_header(
        &self,
        p: Palette,
        width: f32,
        short: bool,
        cx: &Context<Self>,
    ) -> Div {
        let path = self.test_path();
        let selected = self.diagnostics.choice;
        let mut choices = motion::track(p, "test-path", Some(selected as usize))
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .max_w_full()
            .flex_wrap()
            .h_auto()
            .min_h(px(40.));
        for (i, item) in [Choice::Auto, Choice::Direct, Choice::System, Choice::Mihomo]
            .into_iter()
            .enumerate()
        {
            choices = choices.child(
                segment(("path-choice", i), item.label(), selected == item, p).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.diagnostics.choice = item;
                        this.diagnostics.issues_only = false;
                        cx.notify();
                    }),
                ),
            );
        }
        let unavailable = self.core.control_unavailable
            && matches!(path, TestPath::Auto(_) | TestPath::Mihomo(_));
        let via = if unavailable {
            t("Cannot confirm core status").to_owned()
        } else {
            route(path)
        };
        let warning = unavailable || matches!(path, TestPath::Mihomo(None));
        // The selected segment already says Auto. In a compact window keep
        // the actual endpoint or the direct-route warning in view.
        let description = match path {
            TestPath::Auto(Some(port)) | TestPath::Mihomo(Some(port))
                if width < 760. && !warning =>
            {
                format!("Mihomo · 127.0.0.1:{port}")
            }
            TestPath::Auto(None) if width < 760. && !warning => route(TestPath::Direct),
            _ => via.clone(),
        };
        let label = if self.diagnostics.tab == Tab::Ai
            && matches!(path, TestPath::Auto(Some(_)) | TestPath::Mihomo(Some(_)))
            && !warning
        {
            format!("{} · {}", t("Next test via"), self.ip_routing_context())
        } else {
            t("Next test via").to_owned()
        };
        let route_bar = flow()
            .gap(px(10.))
            .child(icon_plate(Icon::Branch, if warning { p.amber } else { p.blue }, p))
            .child(col().flex_1().min_w_0()
                .child(text(label, 12., p.muted).truncate())
                .child(strong(description, if width < 760. { 13. } else { 14. }, if warning { p.amber } else { p.ink }).min_w_0().truncate()))
            .child(tool("test-route", t("Route details"), Icon::Info, p)
                .on_click(cx.listener(move |this, _, w, cx| {
                    let body = match selected {
                        Choice::Auto => t("Auto uses Mihomo when running and connects directly otherwise."),
                        Choice::Direct => t("Ignores system and environment proxies. VPNs and OS routing can still affect the exit IP."),
                        Choice::System => t("Uses the manual system HTTP/HTTPS proxy, ignoring bypass lists. PAC, auto-discovery and SOCKS-only settings are unsupported. Tests fail if the proxy is unavailable."),
                        Choice::Mihomo => t("Uses only the local Mihomo mixed port. Tests fail if Mihomo is stopped."),
                    };
                    this.show_text(t("Test route").into(), format!("{via}\n\n{body}"), w, cx);
                })))
            .child(choices);
        card(p)
            .flex_shrink_0()
            .px(px(if short { 12. } else { 16. }))
            .py(px(if short { 8. } else { 12. }))
            .gap(px(if short { 7. } else { 10. }))
            .when(i18n::rtl(), |s| s.text_right())
            .child(route_bar)
            .when(self.diagnostics.tab != Tab::Ai, |s| {
                s.child(divider(p)).child(self.address_row(p, width, cx))
            })
    }

    fn address_row(&self, p: Palette, width: f32, cx: &Context<Self>) -> Div {
        let busy = self.probing(&Probe::Ip);
        let last = self
            .diagnostics
            .latest
            .iter()
            .find(|r| r.kind.is_none() && r.path == self.test_path())
            .map(Arc::as_ref);
        let result = last.map(|r| {
            r.result
                .displayed(self.display_preferences().hide_public_ip)
        });
        let title = if matches!(result, Some(Outcome::Address(_) | Outcome::HiddenAddress)) {
            t("Last public IP")
        } else {
            t("Public IP")
        };
        let mut caption = flow()
            .gap(px(6.))
            .child(text(title, 12., p.muted).min_w_0().truncate());
        if let Some(reading) = last {
            caption = caption.child(text(reading.time.clone(), 12., p.muted).truncate());
        }
        let mut content = col().min_w_0().flex_1().child(caption);
        if busy && last.is_none() {
            content = content.child(text(t("Looking up public IP…"), 14., p.blue).truncate());
        } else if let Some(Outcome::Address(info)) = result {
            let ip = info.ip.clone();
            let location = address_location(info);
            let network = address_network(info);
            let mut details = col().flex_1().min_w_0();
            let place = [location.as_str(), info.timezone.as_str()]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
            if !place.is_empty() || network.is_empty() {
                let place = if place.is_empty() {
                    t("Location unavailable").to_owned()
                } else {
                    place
                };
                details = details.child(text(place, 13., p.dim).truncate());
            }
            if !network.is_empty() {
                details = details.child(text(network, 12., p.muted).truncate());
            }
            let address = flow()
                .min_w_0()
                .gap(px(4.))
                .child(headline(ip.clone(), p).min_w_0().truncate())
                .child(
                    tool("copy-ip", t("Copy IP"), Icon::Copy, p)
                        .size(px(24.))
                        .on_click(cx.listener(move |this, _, _, cx| this.copy(ip.clone(), cx))),
                );
            content = if width >= 760. {
                col().flex_1().min_w_0().child(
                    flow()
                        .gap(px(16.))
                        .child(
                            content
                                .flex_none()
                                .w(px((width * 0.29).min(340.)))
                                .child(address),
                        )
                        .child(div().w(px(1.)).h(px(32.)).bg(p.line))
                        .child(details),
                )
            } else {
                content.child(address).child(details.flex_none())
            };
        } else {
            let (message, color) = match result {
                Some(Outcome::Rejected(err) | Outcome::Failed(err)) => (
                    format!("{} · {}", t("Lookup failed"), localized(err)),
                    p.red,
                ),
                Some(Outcome::HiddenAddress) => (t("Public IP hidden").to_owned(), p.dim),
                _ => (
                    t("Tries up to six HTTPS providers until one succeeds.").to_owned(),
                    p.dim,
                ),
            };
            content = content.child(text(message, 13., color).truncate());
        }

        flow()
            .min_h(px(42.))
            .gap(px(10.))
            .child(icon_plate(Icon::World, p.blue, p))
            .child(content)
            .child(
                div()
                    .size(px(28.))
                    .flex_shrink_0()
                    .child(self.ip_visibility("test-ip-visibility", p, cx)),
            )
            .when(last.is_none() && !busy, |s| {
                let title = t("IP lookup providers");
                s.child(
                    tool("ip-providers", title, Icon::Info, p).on_click(cx.listener(
                        move |this, _, w, cx| {
                            this.show_text(
                                title.into(),
                                jetclash_diagnostics::IP_PROVIDERS.join("\n"),
                                w,
                                cx,
                            )
                        },
                    )),
                )
            })
            .when_some(
                last.zip(result)
                    .filter(|(_, r)| !matches!(r, Outcome::HiddenAddress)),
                |s, (reading, outcome)| {
                    let body = format!(
                        "{}\n{}\n{}\n{}",
                        reading.time,
                        reading.path(),
                        outcome.status(p).0,
                        outcome.detail()
                    );
                    s.child(
                        tool("ip-info", t("Last lookup"), Icon::Info, p).on_click(cx.listener(
                            move |this, _, w, cx| this.show_text(title.into(), body.clone(), w, cx),
                        )),
                    )
                },
            )
            .map(|s| {
                if busy {
                    s.child(progress(p))
                } else {
                    s.child(
                        action("test-ip", t("Check IP"), Some(Icon::Locate), false, p)
                            .on_click(cx.listener(|this, _, _, cx| this.probe(Probe::Ip, cx))),
                    )
                }
            })
    }
}
