use super::*;

fn indicator(label: &str, value: Option<bool>, p: Palette) -> Div {
    let (mark, fg) = match value {
        Some(true) => ("✓", p.blue),
        Some(false) => ("–", p.dim),
        None => ("?", p.muted),
    };
    flow()
        .gap(px(5.))
        .h(px(22.))
        .px(px(7.))
        .rounded(px(p.radius.row))
        .bg(if value == Some(true) {
            p.tint
        } else {
            p.surface_alt
        })
        .child(strong(mark, 12., fg))
        .child(text(label.to_owned(), 12., fg).whitespace_nowrap())
}

fn score(value: Option<u8>, p: Palette) -> Div {
    let color = p.blue;
    col()
        .w(px(113.))
        .min_w_0()
        .gap(px(5.))
        .child(
            row()
                .when(i18n::rtl(), |s| s.justify_end())
                .gap(px(5.))
                .child(strong(
                    value.map_or_else(|| "—".into(), |n| n.to_string()),
                    26.,
                    p.ink,
                ))
                .child(text("/ 100", 13., p.dim)),
        )
        .child(
            div()
                .h(px(5.))
                .w_full()
                .bg(p.line)
                .rounded_full()
                .overflow_hidden()
                .when_some(value, |s, n| {
                    s.child(
                        div()
                            .w(relative(n as f32 / 100.))
                            .h_full()
                            .bg(color)
                            .rounded_full(),
                    )
                }),
        )
        .child(text(t("IP risk score"), 12., p.dim).truncate())
}

fn profile_body(profile: &Profile, hide: bool, wide: bool, p: Palette) -> Div {
    let mut attrs = flow().flex_wrap().min_w_0().gap(px(6.)).justify_end();
    for (label, value) in flags(profile) {
        attrs = attrs.child(indicator(label, value, p));
    }
    let address = col().flex_1().min_w_0().gap(px(2.));
    let address = if hide {
        address.child(strong(t("Public IP hidden"), 15., p.dim).truncate())
    } else {
        let place = place(profile);
        let owner = owner(profile);
        address
            .child(strong(profile.ip.to_string(), 16., p.ink).truncate())
            .when(!place.is_empty(), |s| {
                s.child(text(place, 13., p.dim).truncate())
            })
            .when(!owner.is_empty(), |s| {
                s.child(text(owner, 12., p.muted).truncate())
            })
    };
    let main = flow()
        .min_w_0()
        .gap(px(18.))
        .child(score(profile.risk, p))
        .child(div().w(px(1.)).h(px(56.)).bg(p.line))
        .child(address);
    if wide {
        main.child(attrs.w(px(290.)))
    } else {
        col()
            .w_full()
            .gap(px(8.))
            .child(main.w_full())
            .child(attrs.justify_start())
    }
}

impl JetClash {
    fn ai_profile(&self, p: Palette, width: f32, cx: &Context<Self>) -> Div {
        let target = Target::Reputation;
        let reading = self.ai_reading(target);
        let hide = self.display_preferences().hide_public_ip;
        let result = reading.map(|r| &r.result);
        let detail = self.ai_help(target);
        let label = format!("{} · {detail}", name(target));
        let help = detail.clone();
        let header = flow()
            .gap(px(8.))
            .child(icon(Icon::Shield, 19., p.blue))
            .child(strong(name(target), 15., p.ink))
            .child(text("IPQuery", 12., p.muted))
            .when(width >= 745., |s| {
                s.child(
                    text(t("Higher scores mean more risk."), 12., p.dim)
                        .min_w_0()
                        .truncate(),
                )
            })
            .when_some(reading, |s, r| {
                s.child(
                    text(
                        format!("{} · {}", t("Last test"), ltr_token(&r.time)),
                        12.,
                        p.muted,
                    )
                    .min_w_0()
                    .truncate(),
                )
            })
            .child(spacer())
            .child(
                div()
                    .size(px(28.))
                    .flex_shrink_0()
                    .child(self.ip_visibility("test-ip-visibility", p, cx)),
            )
            .child(
                tool("ai-about", t("Details"), Icon::Info, p).on_click(cx.listener(
                    move |app, _, w, cx| {
                        app.show_details(name(target).into(), help.clone(), w, cx);
                    },
                )),
            )
            .child(self.ai_retry(target, p, cx));
        let body = match result {
            Some(Outcome::Ai(Finding {
                result: O::Reputation(profile),
                ..
            })) => profile_body(profile, hide, width >= 745., p),
            other => {
                let (headline, note, color) = match other {
                    Some(result) => {
                        let (status, color) = result.status(p);
                        (status, result.detail(), color)
                    }
                    None if self.probing(&Probe::Ai(Request::One(target))) => {
                        (t("Testing…").into(), "IPQuery".to_owned(), p.blue)
                    }
                    None => (
                        t("Check your current exit IP").into(),
                        t("IP risk, network type and IPv4 / IPv6 regions").into(),
                        p.ink,
                    ),
                };
                flow()
                    .gap(px(18.))
                    .child(score(None, p))
                    .child(div().w(px(1.)).h(px(46.)).bg(p.line))
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .gap(px(3.))
                            .child(strong(headline, 15., color).truncate())
                            .child(text(note, 13., p.dim).truncate()),
                    )
                    .when(width >= 820. && other.is_none(), |s| {
                        s.child(
                            flow()
                                .gap(px(6.))
                                .child(indicator(t("Hosting"), None, p))
                                .child(indicator("VPN", None, p))
                                .child(indicator(t("Proxy network"), None, p))
                                .child(indicator("Tor", None, p)),
                        )
                    })
            }
        };
        col()
            .flex_shrink_0()
            .min_w_0()
            .gap(px(6.))
            .child(header)
            .child(
                p.hit("ai-result-reputation", label)
                    .py(px(4.))
                    .px(px(7.))
                    .rounded(px(p.radius.row))
                    .hover(move |s| s.bg(p.hover))
                    .child(body.w_full())
                    .on_click(cx.listener(move |app, _, w, cx| {
                        app.show_details(name(target).into(), detail.clone(), w, cx)
                    })),
            )
    }

    fn ai_cell(&self, target: Target, standalone: bool, p: Palette, cx: &Context<Self>) -> Div {
        let hide = self.display_preferences().hide_public_ip;
        let caption = title(target);
        let help = self.ai_help(target);
        let reading = self.ai_reading(target);
        let (mut value, mut fg) = match reading.map(|r| r.result.displayed(hide)) {
            Some(Outcome::HiddenAddress) => (t("Hidden").to_owned(), p.dim),
            Some(result) => result.status(p),
            None => (t("Untested").into(), p.muted),
        };
        if !hide && let Some(same) = self.diagnostics.same_exit(self.test_path(), target) {
            value.push_str(" · ");
            value.push_str(exit_label(same));
            if !same {
                fg = p.amber;
            }
        }
        let tooltip = help.clone();
        let label = format!("{caption} · {value} · {help}");
        let button = p
            .hit(format!("ai-result-{}", target.id()), label)
            .flex_1()
            .min_w_0()
            .gap(px(7.))
            .px(px(6.))
            .h(px(34.))
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .rounded(px(p.radius.row))
            .hover(move |s| s.bg(p.hover))
            .when(standalone, |s| {
                s.child(service_glyph(Some(Tab::Ai), target.id(), p))
            })
            .child(
                text(
                    if standalone {
                        caption.clone()
                    } else {
                        name(target).to_owned()
                    },
                    13.,
                    p.ink,
                )
                .min_w_0()
                .flex_shrink_0()
                .max_w(relative(0.48))
                .truncate(),
            )
            .child(spacer())
            .when(reading.is_some(), |s| s.child(dot(fg, 6.)))
            .child(strong(value, 12., fg).min_w_0().truncate())
            .tooltip(move |w, cx| Tooltip::new(tooltip.clone()).build(w, cx))
            .on_click(cx.listener(move |app, _, w, cx| {
                app.show_details(caption.clone(), help.clone(), w, cx);
            }));
        flow()
            .min_w_0()
            .gap(px(2.))
            .child(button)
            .child(self.ai_retry(target, p, cx))
    }

    fn ai_service(&self, service: Service, p: Palette, cx: &Context<Self>) -> Div {
        let request = Request::Service(service);
        let targets = [
            Target::Web(service),
            Target::Login(service),
            Target::Api(service),
        ];
        let responses = targets.iter().filter_map(|&target| self.ai_reading(target));
        let passed = responses.clone().filter(|r| !r.result.is_issue()).count();
        let finished = responses.count();
        let busy = self.probing(&Probe::Ai(request));
        let (summary, color) = if finished == 0 {
            (service.host().to_owned(), p.muted)
        } else {
            (
                format!("{} {passed}/3", t("Reachable")),
                if finished > passed {
                    p.amber
                } else if passed == 3 {
                    p.green
                } else {
                    p.dim
                },
            )
        };
        let button = format!("ai-service-{}", service.name());
        let mut panel = col().min_w_0().gap(px(1.)).child(
            flow()
                .gap(px(8.))
                .h(px(39.))
                .pl(px(6.))
                .child(service_logo(service, 22., p))
                .child(strong(service.name(), 15., p.ink))
                .child(text(summary, 12., color).min_w_0().truncate())
                .child(spacer())
                .map(|s| {
                    if busy {
                        s.child(center().size(px(32.)).child(icon(Icon::Pulse, 17., p.blue)))
                    } else {
                        s.child(
                            tool(
                                button,
                                format!("{} {}", t("Check"), service.name()),
                                if finished > 0 {
                                    Icon::Refresh
                                } else {
                                    Icon::Play
                                },
                                p,
                            )
                            .bg(p.surface_alt)
                            .on_click(
                                cx.listener(move |app, _, _, cx| app.probe(Probe::Ai(request), cx)),
                            ),
                        )
                    }
                }),
        );
        for target in service
            .targets()
            .into_iter()
            .filter(|t| !matches!(t, Target::Cli(_)))
        {
            panel = panel
                .child(divider(p))
                .child(self.ai_cell(target, false, p, cx));
        }
        panel
    }

    pub(in crate::ui::tests) fn ai_health(
        &self,
        p: Palette,
        width: f32,
        short: bool,
        cx: &Context<Self>,
    ) -> Div {
        let mut list = scroll("ai-results")
            .px(px(if short { 10. } else { 14. }))
            .py(px(10.))
            .gap(px(7.));
        let query = self.query(cx);
        if !query.is_empty() {
            let matcher = self.search_options.compile(&query);
            let mut found = false;
            for target in Target::all() {
                // Only search what is currently disclosed, including details.
                // Hidden IPs and locations must not be discoverable by filtering.
                if !matcher.matches(&title(target))
                    && !matcher.matches(source(target))
                    && !target.service().is_some_and(|s| matcher.matches(s.name()))
                    && !matcher.matches(&self.ai_help(target))
                {
                    continue;
                }
                if found {
                    list = list.child(divider(p));
                }
                let result = if target == Target::Reputation {
                    self.ai_profile(p, width, cx)
                } else {
                    self.ai_cell(target, true, p, cx)
                };
                list = list.child(result.flex_shrink_0());
                found = true;
            }
            return if found {
                col().min_h_0().flex_1().child(list)
            } else {
                no_matches(p)
            };
        }
        let wide = width >= 715.;
        let mut services = if wide { flow() } else { col() };
        let mut tools = if wide { flow() } else { col() };
        for service in Service::ALL {
            if service == Service::ChatGpt {
                services = services.child(if wide {
                    div().w(px(1.)).h(px(204.)).bg(p.line)
                } else {
                    divider(p)
                });
            }
            services = services.child(self.ai_service(service, p, cx).when(wide, |s| s.flex_1()));
        }
        for target in [
            Target::Cli(Service::Claude),
            Target::Cli(Service::ChatGpt),
            Target::ProxyEnv,
        ] {
            tools = tools.child(
                self.ai_cell(target, false, p, cx)
                    .when(wide, |s| s.flex_1()),
            );
        }
        list = list
            .child(self.ai_profile(p, width, cx))
            .child(divider(p))
            .child(
                self.ai_cell(Target::DualStack, false, p, cx)
                    .flex_shrink_0(),
            )
            .child(divider(p))
            .child(services.flex_shrink_0().gap(px(14.)))
            .child(divider(p))
            .child(tools.flex_shrink_0().gap(px(10.)));
        let hint =
            t("IPQuery and GeoJS check your exit. Service checks do not sign in or send API keys.");
        list = list.child(text(hint, 12., p.muted).flex_shrink_0().px(px(6.)));
        col().min_h_0().flex_1().child(list)
    }
}
