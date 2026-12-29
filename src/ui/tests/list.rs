use super::*;
use gpui_kit::{base::TestSupportExt, component::tooltip::Tooltip};
use results::{Results, Summary, Verdict};

impl Summary {
    fn labels(&self, tab: Tab, total: usize, p: Palette) -> Vec<(String, Rgba)> {
        let mut labels = Vec::new();
        if tab == Tab::Media {
            for (kind, count) in [
                (Verdict::Available, self.available),
                (Verdict::RegionOnly, self.regional),
                (Verdict::Limited, self.limited),
                (Verdict::Blocked, self.blocked),
                (Verdict::Failed, self.failed),
            ] {
                if count > 0 {
                    let (name, color) = kind.media_label(p);
                    labels.push((format!("{name} {count}"), color));
                }
            }
        } else {
            if self.available > 0 {
                labels.push((
                    format!("{} {}/{total}", t("Reachable"), self.available),
                    p.green,
                ));
            }
            if self.failed > 0 {
                labels.push((format!("{} {}", t("Failed"), self.failed), p.red));
            }
            if let Some(avg) = self.average() {
                let average = ltr_token(format!("{avg} ms"));
                labels.push((format!("{} {average}", t("Average")), p.blue));
            }
            if let Some((min, max)) = self.range
                && min != max
            {
                let range = ltr_token(format!("{min}–{max} ms"));
                labels.push((format!("{} {range}", t("tests::Range")), p.dim));
            }
        }
        if self.untested > 0 {
            labels.push((format!("{} {}", t("Untested"), self.untested), p.muted));
        }
        labels
    }
}

// Length is relative to the slowest measured site on this path. Zero is a
// valid reading. A failed or missing sample gets no track.
fn latency_bar(ms: u64, max: u64, p: Palette) -> Div {
    flow()
        .h(px(5.))
        .w(px(112.))
        .flex_shrink_0()
        .rounded(px(p.radius.pill))
        .overflow_hidden()
        .bg(p.ink.alpha(0.09))
        .when(ms > 0, |s| {
            s.child(
                div()
                    .h_full()
                    .min_w(px(2.))
                    .w(relative(ms as f32 / max.max(1) as f32))
                    .rounded(px(p.radius.pill))
                    .bg(p.blue),
            )
        })
}

impl JetClash {
    fn summary_bar(
        &self,
        labels: Vec<(String, Rgba)>,
        note: Option<String>,
        issues: usize,
        p: Palette,
        cx: &Context<Self>,
    ) -> Div {
        let summary = labels
            .iter()
            .map(|(label, _)| label.as_str())
            .chain(note.as_deref())
            .collect::<Vec<_>>()
            .join(" · ");
        let metrics = flow()
            .min_w_0()
            .flex_1()
            .flex_wrap()
            .gap_x(px(14.))
            .gap_y(px(4.))
            .children(labels.into_iter().map(|(label, color)| {
                flow()
                    .gap(px(6.))
                    .flex_shrink_0()
                    .child(dot(color, 6.))
                    .child(strong(label, 12., p.dim).whitespace_nowrap())
            }))
            .when_some(note, |s, note| {
                s.child(text(note, 12., p.muted).min_w_0().truncate())
            });
        let active = self.diagnostics.issues_only;
        flow()
            .px(px(14.))
            .gap(px(10.))
            .min_h(px(40.))
            .py(px(6.))
            .flex_shrink_0()
            .border_b_1()
            .border_color(p.line)
            .child(
                metrics
                    .id("test-summary")
                    .test_support()
                    .role(Role::Group)
                    .aria_label(summary.clone())
                    .tooltip(move |w, cx| Tooltip::new(summary.clone()).build(w, cx)),
            )
            .when(issues > 0, |s| {
                let label = format!("{} ({issues})", t("Issues only"));
                let fg = if active { p.blue } else { p.dim };
                s.child(
                    p.hit("test-issues", label.clone())
                        .aria_selected(active)
                        .when(i18n::rtl(), |s| s.flex_row_reverse())
                        .rounded(px(p.radius.row))
                        .px(px(8.))
                        .gap(px(5.))
                        .h(px(28.))
                        .flex_shrink_0()
                        .when(active, |s| s.bg(p.tint))
                        .hover(move |s| s.bg(p.hover))
                        .child(icon(
                            if active { Icon::Check } else { Icon::Warning },
                            14.,
                            fg,
                        ))
                        .child(strong(label, 12., fg).whitespace_nowrap())
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.diagnostics.issues_only = !active;
                            cx.notify();
                        })),
                )
            })
    }

    pub(super) fn test_list(
        &self,
        results: Results<'_>,
        p: Palette,
        width: f32,
        short: bool,
        cx: &Context<Self>,
    ) -> Div {
        if results.targets.is_empty() {
            return empty(
                Icon::Globe,
                t("No sites"),
                t("Edit the site list to add a URL."),
                p,
            )
            .child(
                action("add-sites", t("Add sites"), Some(Icon::Plus), false, p)
                    .on_click(cx.listener(|this, _, w, cx| this.edit_sites(w, cx))),
            );
        }
        let tab = self.diagnostics.tab;
        let matcher = self.matcher(cx);
        let columns = if tab == Tab::Sites {
            1
        } else if width >= 1260. {
            3
        } else if width >= 840. {
            2
        } else {
            1
        };
        let stats = Summary::for_targets(&results.targets);
        let total = results.targets.len();
        let untested = stats.untested == total;
        let (labels, note) = if let Some(rejected) = results.rejected {
            (
                vec![(t("Route unconfirmed").into(), p.red)],
                Some(rejected.result.detail()),
            )
        } else {
            let note = if untested {
                Some(if tab == Tab::Media {
                    t("Checks service access or region. Account permissions may vary.").to_owned()
                } else {
                    format!(
                        "{} · {} {}",
                        t("GET response headers · No redirects"),
                        t("Timeout"),
                        ltr_token(format!("{} ms", self.state.preferences.timeout_ms))
                    )
                })
            } else {
                results
                    .targets
                    .iter()
                    .filter_map(|target| target.reading)
                    .max_by_key(|reading| reading.measured_at)
                    .map(|reading| format!("{} · {}", t("Last test"), ltr_token(&reading.time)))
            };
            (stats.labels(tab, total, p), note)
        };
        let only_issues = self.diagnostics.issues_only && stats.issues() > 0;
        let header = self.summary_bar(labels, note, stats.issues(), p, cx);
        let mut rows = Vec::new();
        for (i, target) in results.targets.into_iter().enumerate() {
            let last = target.reading;
            let result = last.map(|r| &r.result);
            if only_issues && !result.is_some_and(Outcome::is_issue) {
                continue;
            }
            let (label, color) = result
                .map(|v| v.status(p))
                .unwrap_or_else(|| (t("Untested").into(), p.muted));
            let detail = result.map(Outcome::detail).unwrap_or_default();
            let title = target.name;
            let destination = target.destination;
            if ![title, destination, &label, &detail]
                .iter()
                .any(|v| matcher.matches(v))
                && !(tab == Tab::Media && matcher.matches(target.key))
            {
                continue;
            }
            let probe = test_probe(tab, Some(target.key.to_owned()));
            let subtitle = match result {
                Some(Outcome::Media(_)) if !detail.is_empty() => detail.clone(),
                Some(Outcome::Failed(_) | Outcome::Rejected(_)) if tab == Tab::Sites => {
                    if width < 590. {
                        format!("{detail} · {destination}")
                    } else {
                        destination.to_owned()
                    }
                }
                Some(Outcome::Rejected(_)) => detail.clone(),
                _ => destination.to_owned(),
            };
            let mut item = flow()
                .flex_1()
                .min_w_0()
                .gap(px(10.))
                .px(px(14.))
                .h(px(if short { 50. } else { 56. }))
                .hover(move |s| s.bg(p.soft))
                .child(service_icon(Some(tab), target.key, p))
                .child(
                    col()
                        .flex_1()
                        .min_w_0()
                        .child(strong(title.to_owned(), 14., p.ink).truncate())
                        .child(text(subtitle, 12., p.muted).truncate()),
                );
            let busy = self.probing(&probe);
            if let Some(reading) = last {
                let heading = title.to_owned();
                let body = format!(
                    "{label}\n{detail}\n{}\n{}\n{destination}",
                    reading.time,
                    reading.path()
                );
                if tab == Tab::Sites && width >= 720. {
                    item = item.child(text(reading.time.clone(), 12., p.muted).whitespace_nowrap());
                }
                if tab == Tab::Sites && width >= 590. {
                    item = item.child(match (&reading.result, stats.range) {
                        (Outcome::Site(ms), Some((_, max))) => latency_bar(*ms, max, p),
                        _ => text(detail.clone(), 12., p.red)
                            .w(px(112.))
                            .flex_shrink_0()
                            .text_center()
                            .truncate(),
                    });
                }
                item = item.child(
                    p.hit(
                        ("test-detail", i),
                        format!("{} · {title} · {label} · {detail}", t("Show result")),
                    )
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .max_w(px(176.))
                    .tooltip({
                        let hint = body.clone();
                        move |w, cx| Tooltip::new(hint.clone()).build(w, cx)
                    })
                    .gap(px(5.))
                    .h(px(30.))
                    .when(tab == Tab::Sites, |s| s.min_w(px(80.)).justify_end())
                    .rounded(px(p.radius.sm))
                    .hover(move |s| s.bg(p.hover))
                    .child(strong(label, 12., color).min_w_0().truncate())
                    .child(icon(Icon::Info, 14., p.muted))
                    .on_click(cx.listener(move |this, _, w, cx| {
                        this.show_text(heading.clone(), body.clone(), w, cx)
                    })),
                );
            } else if !untested && !busy {
                item = item.child(text(label, 12., color).truncate());
            }
            if busy {
                item = item.child(
                    center()
                        .size(px(32.))
                        .flex_shrink_0()
                        .id(("test-running", i))
                        .test_support()
                        .role(Role::Group)
                        .aria_label(format!("{} · {title}", t("Testing…")))
                        .child(icon(Icon::Pulse, 18., p.blue)),
                );
            } else {
                item = item.child(
                    tool(
                        ("run-test", i),
                        format!("{} {title}", t("Test")),
                        if result.is_some() {
                            Icon::Refresh
                        } else {
                            Icon::Play
                        },
                        p,
                    )
                    .bg(p.surface_alt)
                    .on_click(cx.listener(move |this, _, _, cx| this.probe(probe.clone(), cx))),
                );
            }
            rows.push(item);
        }
        let frame = col().flex_1().min_h_0().child(header);
        if rows.is_empty() {
            return frame.child(no_matches(p));
        }
        let mut list = scroll(("test-list", tab as usize)).gap_0();
        let mut items = rows.into_iter();
        while let Some(first) = items.next() {
            let mut line = flow()
                .flex_shrink_0()
                .border_b_1()
                .border_color(p.line)
                .child(first);
            for _ in 1..columns {
                line = line
                    .child(div().w(px(1.)).h(px(30.)).bg(p.line))
                    .child(items.next().unwrap_or_else(|| spacer().px(px(14.))));
            }
            list = list.child(line);
        }
        frame.child(list)
    }

    pub(super) fn history_list(
        &self,
        p: Palette,
        width: f32,
        short: bool,
        cx: &Context<Self>,
    ) -> Div {
        let history = &self.diagnostics.history;
        if history.is_empty() {
            // Node tests live with their groups. Keep them discoverable here
            // when they are the only results the user has saved.
            let times = self
                .delays
                .values()
                .flat_map(|rows| rows.values())
                .filter_map(|row| row.tested);
            if let Some(at) = times.clone().max() {
                let when = ltr_token(cache::display_time(at));
                return empty(
                    Icon::History,
                    format!("{} · {when}", t("Last test")),
                    t("The latest result for each test is saved on this device."),
                    p,
                )
                .child(
                    action(
                        "history-proxies",
                        format!("{} · {} ({})", t("Proxies"), t("Latency"), times.count()),
                        Some(Icon::Proxies),
                        false,
                        p,
                    )
                    .on_click(cx.listener(|app, _, w, cx| {
                        app.diagnostics.confirming_clear = false;
                        app.navigate(Watch::Proxies, w, cx);
                    })),
                );
            }
            return empty(
                Icon::History,
                t("No test history"),
                t("The latest result for each test is saved on this device."),
                p,
            );
        }
        let hide_ip = self.display_preferences().hide_public_ip;
        let issues = history
            .iter()
            .filter(|r| r.result.displayed(hide_ip).is_issue())
            .count();
        let header = self.summary_bar(
            vec![(
                format!("{} {}/{HISTORY_LIMIT}", t("Recent results"), history.len()),
                p.blue,
            )],
            Some(t("All routes").into()),
            issues,
            p,
            cx,
        );
        let matcher = self.matcher(cx);
        let mut list = scroll("test-history").gap_0();
        let mut found = false;
        for (i, reading) in history.iter().enumerate() {
            let result = reading.result.displayed(hide_ip);
            if self.diagnostics.issues_only && issues > 0 && !result.is_issue() {
                continue;
            }
            let title = if reading.kind == Some(Tab::Ai) {
                ai::history_title(&reading.key)
            } else {
                match reading.kind {
                    None => t("Public IP"),
                    Some(tab) if reading.name.is_empty() => tab.label(),
                    Some(Tab::Media) => service_name(&reading.name),
                    _ => &reading.name,
                }
                .to_owned()
            };
            let (mut status, color) = result.status(p);
            let detail = result.detail();
            let path = reading.path();
            if ![&title, &status, &detail, &path, &reading.time]
                .iter()
                .any(|s| matcher.matches(s))
            {
                continue;
            }
            found = true;
            let address = reading
                .site_url
                .as_deref()
                .map(|url| format!("\n{}", display_destination(url)))
                .unwrap_or_default();
            let body = format!("{}\n{path}{address}\n\n{status}\n{detail}", reading.time);
            let is_ai = reading.kind == Some(Tab::Ai);
            let subtitle = match result {
                Outcome::Ai(row) => ai::history_summary(row, &mut status),
                Outcome::Address(info) => address_location(info),
                Outcome::Site(_) => {
                    display_destination(reading.site_url.as_deref().unwrap_or_default()).to_owned()
                }
                _ => detail,
            };
            let subtitle = subtitle.split_whitespace().collect::<Vec<_>>().join(" ");
            let second = if width < 740. {
                let prefix = if result.is_issue() {
                    format!("{subtitle} · ")
                } else {
                    String::new()
                };
                format!(
                    "{prefix}{} · {}",
                    ltr_token(&reading.time),
                    reading.compact_path()
                )
            } else {
                subtitle
            };
            list = list.child(
                p.hit(
                    ("history-entry", i),
                    format!("{title} · {status} · {second} · {path} · {}", reading.time),
                )
                .when(i18n::rtl(), |s| s.flex_row_reverse().text_right())
                .h(px(if short { 50. } else { 56. }))
                .flex_shrink_0()
                .gap(px(12.))
                .px(px(14.))
                .border_b_1()
                .border_color(p.line)
                .hover(move |s| s.bg(p.soft))
                .child(service_icon(reading.kind, &reading.name, p))
                .child(
                    col()
                        .flex_1()
                        .min_w_0()
                        .child(strong(title.clone(), 14., p.ink).truncate())
                        .when(!second.is_empty(), |s| {
                            s.child(text(second, 12., p.muted).truncate())
                        }),
                )
                .when(width >= 740., |s| {
                    s.child(
                        col()
                            .w(px(252.))
                            .min_w_0()
                            .child(text(path, 13., p.dim).truncate())
                            .child(text(reading.time.clone(), 12., p.muted).truncate()),
                    )
                })
                .child(
                    strong(status, 13., color)
                        .min_w_0()
                        .max_w(px(200.))
                        .when(width >= 740., |s| {
                            s.w(px(160.)).when(!i18n::rtl(), |s| s.text_right())
                        })
                        .truncate(),
                )
                .child(icon(
                    if i18n::rtl() { Icon::Left } else { Icon::Right },
                    14.,
                    p.muted,
                ))
                .on_click(cx.listener(move |this, _, w, cx| {
                    if is_ai {
                        this.show_details(title.clone(), body.clone(), w, cx)
                    } else {
                        this.show_text(title.clone(), body.clone(), w, cx)
                    }
                })),
            );
        }
        let frame = col().flex_1().min_h_0().child(header);
        if found {
            frame.child(list)
        } else {
            frame.child(no_matches(p))
        }
    }
}
