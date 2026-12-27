//! In-memory usage for the selected observation window. The view and the
//! chart share a snapshot, including during hover and animation frames.
use super::*;
use gpui_kit::base::{TestSupportExt, motion::transition};
use jetclash::metrics::{AppUsage, Sample, Usage, UsageBin, UsageGroup, UsageOrder};

mod plots;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Chart {
    Rates,
    Volume,
    Share,
}

const GROUPS: [UsageGroup; 4] = [
    UsageGroup::App,
    UsageGroup::Host,
    UsageGroup::Chain,
    UsageGroup::Protocol,
];

fn group_name(group: UsageGroup) -> &'static str {
    match group {
        UsageGroup::App => t("App"),
        UsageGroup::Host => t("Destination"),
        UsageGroup::Chain => t("Chain"),
        UsageGroup::Protocol => t("Protocol"),
    }
}

pub(super) struct Statistics {
    pub(super) seconds: u64,
    pub(super) clock_ms: u64,
    group: Option<UsageGroup>,
    order: UsageOrder,
    chart: Chart,
    pub(super) confirming_clear: bool,
    cache: Option<Rc<Snapshot>>,
}

impl Default for Statistics {
    fn default() -> Self {
        Self {
            seconds: 300,
            clock_ms: 0,
            group: None,
            order: UsageOrder::Total,
            chart: Chart::Rates,
            confirming_clear: false,
            cache: None,
        }
    }
}

struct Snapshot {
    samples: Rc<[Sample]>,
    bins: Rc<[UsageBin]>,
    usage: Usage,
    // The ring always ranks by transferred bytes, even if the table ranks by upload.
    by_total: Option<Vec<AppUsage>>,
    group: UsageGroup,
    query: String,
    options: [bool; 3],
}

impl Snapshot {
    fn total(&self) -> u128 {
        u128::from(self.usage.upload) + u128::from(self.usage.download)
    }
}

impl Statistics {
    pub(super) fn advance(&mut self, metrics: &mut Metrics, now_ms: u64) -> bool {
        if self.clock_ms >= now_ms {
            return false;
        }
        self.clock_ms = now_ms;
        if metrics.advance_usage(now_ms)
            || self.cache.as_ref().is_some_and(|s| !s.samples.is_empty())
        {
            self.invalidate();
            if !metrics.has_usage() {
                self.confirming_clear = false;
            }
            return true;
        }
        false
    }

    pub(super) fn select(&mut self, seconds: u64) {
        if self.seconds != seconds {
            self.seconds = seconds;
            self.invalidate();
        }
    }

    pub(super) fn invalidate(&mut self) {
        self.cache = None;
    }

    fn select_group(&mut self, group: UsageGroup) {
        self.group = Some(group);
        self.invalidate();
    }

    fn snapshot(&mut self, metrics: &Metrics, query: String, search: Search) -> Rc<Snapshot> {
        let options = [
            search.match_case,
            search.match_whole_word,
            search.use_regular_expression,
        ];
        if let Some(cached) = &self.cache
            && cached.query == query
            && cached.options == options
        {
            return cached.clone();
        }
        // Pick the first usable dimension from actual observations, independent
        // of the search. Keep it stable while the user reads or filters rows.
        let mut group = self.group.unwrap_or(UsageGroup::App);
        let matcher = search.compile(&query);
        let usage = if self.group.is_none() {
            let mut all = metrics.usage_by(self.seconds, group, self.order);
            if all.upload > 0 || all.download > 0 {
                for candidate in &GROUPS[1..] {
                    if !all.apps.is_empty() {
                        break;
                    }
                    let next = metrics.usage_by(self.seconds, *candidate, self.order);
                    if !next.apps.is_empty() {
                        group = *candidate;
                        all = next;
                    }
                }
                if !all.apps.is_empty() {
                    self.group = Some(group);
                }
            }
            Some(all)
        } else {
            None
        };
        let usage = usage.filter(|_| query.is_empty()).unwrap_or_else(|| {
            metrics.usage_matching(self.seconds, group, self.order, |name| {
                matcher.matches(name)
            })
        });
        let mut snapshot = Snapshot {
            usage,
            group,
            query,
            options,
            by_total: None,
            samples: Rc::default(),
            bins: Rc::default(),
        };
        match self.chart {
            Chart::Rates => {
                snapshot.samples = metrics.series_at(self.clock_ms, self.seconds, 480).into()
            }
            Chart::Volume => {
                let count = if self.seconds <= 3600 { 30 } else { 24 };
                snapshot.bins = metrics.usage_bins(self.seconds, count).into();
            }
            Chart::Share if self.order != UsageOrder::Total => {
                snapshot.by_total = Some(
                    metrics
                        .usage_matching(self.seconds, group, UsageOrder::Total, |name| {
                            matcher.matches(name)
                        })
                        .apps,
                );
            }
            Chart::Share => {}
        }
        let snapshot = Rc::new(snapshot);
        self.cache = Some(snapshot.clone());
        snapshot
    }
}

fn average(bytes: u64, observed_ms: u64) -> u64 {
    let per_second = u128::from(bytes) * 1000 / u128::from(observed_ms.max(1));
    u64::try_from(per_second).unwrap_or(u64::MAX)
}

fn combined(up: u64, down: u64) -> u128 {
    u128::from(up) + u128::from(down)
}

fn volume(n: u128) -> String {
    u64::try_from(n)
        .map(value)
        .unwrap_or_else(|_| format!("{:.2} EiB", n as f64 / (1_u64 << 60) as f64))
}

fn percentage(n: u128, total: u128) -> String {
    let share = n as f64 * 100. / total.max(1) as f64;
    if n > 0 && share < 0.1 {
        "<0.1%".into()
    } else {
        format!("{share:.1}%")
    }
}

// With an active search this includes non-matching labels as well. Keep
// them in the chart denominator, but never call them unidentified.
fn remainder(usage: &Usage) -> Option<AppUsage> {
    let (upload, download) =
        usage
            .apps
            .iter()
            .fold((usage.upload, usage.download), |(up, down), app| {
                (
                    up.saturating_sub(app.upload),
                    down.saturating_sub(app.download),
                )
            });
    (upload > 0 || download > 0).then(|| AppUsage {
        name: t("Other or unidentified").into(),
        upload,
        download,
    })
}

fn summary(usage: &Usage, p: Palette, width: f32, w: &mut Window, cx: &mut App) -> Div {
    let narrow = width < 840.;
    let measured = usage.observed_ms > 0;
    let direction = |label, glyph, color, volume, peak| {
        let reading = |label, n| {
            row()
                .gap(px(5.))
                .min_w_0()
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .child(text(label, 12., p.muted).truncate())
                .child(
                    strong(if measured { rate(n) } else { "—".into() }, 12., p.ink)
                        .whitespace_nowrap(),
                )
        };
        col()
            .flex_1()
            .min_w_0()
            .gap(px(5.))
            .when(i18n::rtl(), |s| s.items_end())
            .child(
                row()
                    .gap(px(6.))
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .child(icon(glyph, 15., color))
                    .child(strong(label, 13., color)),
            )
            .child(strong(
                if measured {
                    value(volume)
                } else {
                    "—".into()
                },
                24.,
                p.ink,
            ))
            .child(
                row()
                    .gap(px(if narrow { 3. } else { 16. }))
                    .when(narrow, |s| s.flex_col().items_start())
                    .when(!narrow && i18n::rtl(), |s| s.flex_row_reverse())
                    .when(narrow && i18n::rtl(), |s| s.items_end())
                    .child(reading(t("Average"), average(volume, usage.observed_ms)))
                    .child(reading(t("Peak"), peak)),
            )
    };
    let total = combined(usage.upload, usage.download);
    let amounts = AppUsage {
        name: String::new(),
        download: usage.download,
        upload: usage.upload,
    };
    let split = row()
        .w_full()
        .child(usage_bar("usage-split".into(), &amounts, total, p, w, cx));
    let overall = col()
        .gap(px(6.))
        .min_w_0()
        .when(i18n::rtl(), |s| s.items_end())
        .child(strong(t("Total"), 13., p.dim))
        .child(
            strong(
                if measured {
                    volume(total)
                } else {
                    "—".into()
                },
                24.,
                p.ink,
            )
            .whitespace_nowrap(),
        )
        .child(split.h(px(16.)));
    let separator = || {
        div()
            .w(px(1.))
            .h(px(60.))
            .mx(px(if width < 580. { 10. } else { 18. }))
            .bg(p.line)
    };
    card(p)
        .flex_shrink_0()
        .px(px(16.))
        .py(px(12.))
        .gap(px(8.))
        .child(
            row()
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .when(width >= 640., |s| {
                    s.child(overall.w(relative(0.23))).child(separator())
                })
                .child(direction(
                    t("Down"),
                    Icon::ArrowDown,
                    p.traffic.download,
                    usage.download,
                    usage.peak_down,
                ))
                .child(separator())
                .child(direction(
                    t("Up"),
                    Icon::ArrowUp,
                    p.traffic.upload,
                    usage.upload,
                    usage.peak_up,
                )),
        )
        .when(width < 640., |s| {
            s.child(
                row()
                    .gap(px(8.))
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .child(text(t("Total"), 12., p.muted))
                    .child(strong(
                        if measured {
                            volume(total)
                        } else {
                            "—".into()
                        },
                        13.,
                        p.ink,
                    ))
                    .child(usage_bar(
                        "usage-compact-split".into(),
                        &amounts,
                        total,
                        p,
                        w,
                        cx,
                    )),
            )
        })
}

fn usage_bar(
    id: ElementId,
    app: &AppUsage,
    total: u128,
    p: Palette,
    w: &mut Window,
    cx: &mut App,
) -> Div {
    let share = |bytes| bytes as f32 / total.max(1) as f32;
    let down = transition(
        (id.clone(), "usage-down"),
        share(app.download),
        motion::glide(p, 250),
        w,
        cx,
    );
    let up = transition(
        (id, "usage-up"),
        share(app.upload),
        motion::glide(p, 250),
        w,
        cx,
    );
    let rtl = i18n::rtl();
    // Only repaint the fill. The track and surrounding text stay put.
    div()
        .flex_1()
        .min_w_0()
        .h(px(7.))
        .rounded_full()
        .bg(p.line)
        .child(
            canvas(
                |_, _, _| (),
                move |b, _, w, _| {
                    for (start, fraction, color) in
                        [(0., down, p.traffic.download), (down, up, p.traffic.upload)]
                    {
                        let width = b.size.width * fraction.clamp(0., (1. - start).max(0.));
                        if width <= px(0.) {
                            continue;
                        }
                        let offset = b.size.width * start;
                        let x = if rtl {
                            b.right() - offset - width
                        } else {
                            b.left() + offset
                        };
                        let rect = Bounds::new(point(x, b.top()), size(width, b.size.height));
                        w.paint_quad(fill(rect, color).corner_radii(px(2.)));
                    }
                },
            )
            .size_full(),
        )
}

impl JetClash {
    pub(super) fn chart_choices(&self, width: f32, p: Palette, cx: &Context<Self>) -> Div {
        let selected = self.home.statistics.chart;
        let choices = [
            (Chart::Rates, "chart-rates", t("Rates")),
            (Chart::Volume, "chart-volume", t("Volume")),
            (Chart::Share, "chart-share", t("Share")),
        ];
        let mut tabs = motion::track(
            p,
            "usage-charts",
            choices.iter().position(|x| x.0 == selected),
        );
        for (chart, id, label) in choices {
            tabs = tabs.child(
                segment(id, label, chart == selected, p)
                    .px(px(if width < 820. { 8. } else { 12. }))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.home.statistics.chart = chart;
                        app.home.leave_chart();
                        cx.notify();
                    })),
            );
        }
        tabs.min_w_0().flex_shrink(1.)
    }

    fn breakdown_header(
        &self,
        group: UsageGroup,
        width: f32,
        p: Palette,
        cx: &Context<Self>,
    ) -> Div {
        let mut tabs = motion::track(p, "usage-groups", GROUPS.iter().position(|&g| g == group));
        for (index, item) in GROUPS.into_iter().enumerate() {
            let name = group_name(item);
            tabs = tabs.child(
                segment(("usage-group", index), name, item == group, p)
                    .px(px(if width < 700. { 8. } else { 11. }))
                    .tooltip(move |w, cx| Tooltip::new(name).build(w, cx))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.home.statistics.select_group(item);
                        app.home.cursor = None;
                        cx.notify();
                    })),
            );
        }
        row()
            .gap(px(8.))
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .when(width >= 635., |s| {
                s.child(headline(t("Traffic breakdown"), p).min_w_0().truncate())
                    .child(spacer())
            })
            .child(tabs.flex_shrink(1.).min_w_0())
            .when(width < 635., |s| s.child(spacer()))
            .when(self.metrics.has_usage(), |s| {
                s.child(
                    tool("usage-clear", t("Clear traffic statistics"), Icon::Trash, p).on_click(
                        cx.listener(|app, _, _, cx| {
                            let flag = &mut app.home.statistics.confirming_clear;
                            *flag = !*flag;
                            cx.notify();
                        }),
                    ),
                )
            })
    }

    fn confirm_clear_statistics(&self, p: Palette, cx: &Context<Self>) -> Div {
        row()
            .gap(px(6.))
            .p(px(5.))
            .rounded(px(p.radius.row))
            .bg(p.soft)
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .child(
                strong(t("Clear traffic statistics?"), 13., p.ink)
                    .flex_1()
                    .min_w_0(),
            )
            .child(
                link("usage-cancel", t("Cancel"), p).on_click(cx.listener(|app, _, w, cx| {
                    app.home.statistics.confirming_clear = false;
                    app.focus.focus(w, cx);
                    cx.notify();
                })),
            )
            .child(
                link("usage-confirm", t("Clear"), p).on_click(cx.listener(|app, _, w, cx| {
                    if app.page == Watch::Traffic && app.home.statistics.confirming_clear {
                        app.metrics.clear_usage();
                        app.home.leave_chart();
                        app.search
                            .update(cx, |field, cx| field.set_value("", w, cx));
                        app.focus.focus(w, cx);
                        cx.notify();
                    }
                })),
            )
    }

    fn breakdown(
        &self,
        snapshot: &Snapshot,
        width: f32,
        p: Palette,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let group = snapshot.group;
        let usage = &snapshot.usage;
        let total = snapshot.total();
        let narrow = width < 660.;
        let compact = width < 530.;
        let gap = if narrow { 6. } else { 12. };
        let column = px(if narrow { 74. } else { 86. });
        let line = || {
            row()
                .gap(px(gap))
                .w_full()
                .px(px(6.))
                .when(i18n::rtl(), |s| s.flex_row_reverse())
        };
        let mut heading = line()
            .child(
                text(t("Top 10"), 12., p.muted)
                    .flex_1()
                    .min_w_0()
                    .truncate(),
            )
            .when(!compact, |s| {
                s.child(text(t("Traffic share"), 12., p.muted).min_w_0().truncate())
            });
        for (order, label, id, color) in [
            (UsageOrder::Total, t("Total"), "usage-total", p.ink),
            (
                UsageOrder::Download,
                t("Down"),
                "usage-download",
                p.traffic.download,
            ),
            (
                UsageOrder::Upload,
                t("Up"),
                "usage-upload",
                p.traffic.upload,
            ),
        ] {
            let active = order == self.home.statistics.order;
            let description = format!("{label} · {}", t("Sort descending"));
            heading = heading.child(
                p.hit(id, description.clone())
                    .aria_selected(active)
                    .w(column)
                    .h(px(28.))
                    .flex_shrink_0()
                    .justify_end()
                    .gap(px(4.))
                    .rounded(px(p.radius.sm))
                    .hover(move |s| s.bg(p.hover))
                    .tooltip(move |w, cx| Tooltip::new(description.clone()).build(w, cx))
                    .when(active, |s| s.child(icon(Icon::ArrowDown, 12., color)))
                    .child(strong(label, 12., color).min_w_0().truncate())
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.home.statistics.order = order;
                        app.home.statistics.invalidate();
                        cx.notify();
                    })),
            );
        }
        let other = snapshot
            .query
            .is_empty()
            .then(|| remainder(usage))
            .flatten();
        let mut list = col()
            .child(heading.child(div().w(px(14.))))
            .child(divider(p));
        for (i, app) in usage.apps.iter().chain(other.iter()).enumerate() {
            let attributed = i < usage.apps.len();
            let bytes = combined(app.upload, app.download);
            let pct = percentage(bytes, total);
            let label = format!(
                "{} · {} {} · {pct} · {} {} · {} {}",
                app.name,
                t("Total"),
                volume(bytes),
                t("Down"),
                value(app.download),
                t("Up"),
                value(app.upload)
            );
            let size = |amount, color| {
                strong(amount, 12., color)
                    .w(column)
                    .flex_shrink_0()
                    .whitespace_nowrap()
                    .text_right()
            };
            let bar = usage_bar(("usage-bar", i).into(), app, total, p, w, cx);
            let name = strong(
                app.name.clone(),
                13.,
                if attributed { p.ink } else { p.dim },
            )
            .min_w_0()
            .truncate();
            let share = text(pct, 12., p.dim)
                .w(px(53.))
                .text_right()
                .whitespace_nowrap();
            let contents = line()
                .py(px(if narrow { 6. } else { 9. }))
                .child(if narrow {
                    col()
                        .flex_1()
                        .min_w_0()
                        .gap(px(2.))
                        .child(name)
                        .child(row().gap(px(4.)).child(bar).child(share))
                } else {
                    row()
                        .flex_1()
                        .min_w_0()
                        .gap(px(gap))
                        .when(i18n::rtl(), |s| s.flex_row_reverse())
                        .child(name.w(relative(0.48)))
                        .child(bar)
                        .child(share)
                })
                .child(size(volume(bytes), p.ink))
                .child(size(value(app.download), p.traffic.download))
                .child(size(value(app.upload), p.traffic.upload))
                .child(if attributed {
                    icon(
                        if i18n::rtl() { Icon::Left } else { Icon::Right },
                        14.,
                        p.muted,
                    )
                } else {
                    icon(Icon::Info, 14., p.muted)
                });
            if attributed {
                let name = app.name.clone();
                let hint = format!("{} · {}", name, t("View connections"));
                list = list.child(
                    p.hit(
                        ("usage-row", i),
                        format!("{label} · {}", t("View connections")),
                    )
                    .w_full()
                    .rounded(px(p.radius.sm))
                    .hover(move |s| s.bg(p.hover))
                    .tooltip(move |w, cx| Tooltip::new(hint.clone()).build(w, cx))
                    .child(contents)
                    .on_click(cx.listener(move |app, _, w, cx| {
                        app.view_traffic_connections(group, name.clone(), w, cx)
                    })),
                );
            } else {
                list = list.child(contents.id(("usage-row",i)).test_support().role(Role::Group)
                    .aria_label(label)
                    .tooltip(|w,cx| Tooltip::new(t("Includes short connections, missing labels and traffic outside the top 10.")).build(w,cx)));
            }
        }
        let empty = if total == 0 {
            Some(if self.core.running {
                t("Waiting for traffic")
            } else {
                t("Core stopped")
            })
        } else if usage.apps.is_empty() && !snapshot.query.is_empty() {
            Some(t("No matches"))
        } else if usage.apps.is_empty() && group == UsageGroup::App {
            Some(t("No app names available. Try Destination or Chain."))
        } else {
            None
        };
        card(p)
            .flex_shrink_0()
            .gap(px(5.))
            .px(px(12.))
            .py(px(10.))
            .child(self.breakdown_header(group, width, p, cx))
            .when(self.home.statistics.confirming_clear, |s| {
                s.child(self.confirm_clear_statistics(p, cx))
            })
            .child(list)
            .when_some(empty, |s, msg| {
                s.child(center().py(px(8.)).child(text(msg, 13., p.dim)))
            })
    }

    pub(in crate::ui) fn traffic_page(
        &mut self,
        p: Palette,
        width: f32,
        short: bool,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        self.advance_statistics();
        let query = self.query(cx);
        let snapshot = self
            .home
            .statistics
            .snapshot(&self.metrics, query, self.search_options);
        let usage = &snapshot.usage;
        let detail = |glyph, label: &'static str, n: Option<String>| {
            row()
                .min_w_0()
                .gap(px(5.))
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .child(icon(glyph, 14., p.muted))
                .child(text(label, 12., p.muted).min_w_0().truncate())
                .child(strong(n.unwrap_or_else(|| "—".into()), 12., p.ink).whitespace_nowrap())
        };
        let observed = usage.observed_ms > 0;
        let chart = match self.home.statistics.chart {
            Chart::Rates => self.rate_chart(width, short, p, cx, Some(snapshot.samples.clone())),
            Chart::Volume => self.volume_chart(snapshot.bins.clone(), width, short, p, cx),
            Chart::Share => self.share_chart(&snapshot, width, short, p, cx),
        };
        let height = if short { 220. } else { 252. };
        col().flex_1().min_h_0().child(
            scroll("traffic-scroll")
                .child(
                    row()
                        .w_full()
                        .flex_shrink_0()
                        .h(px(height + if width < 670. { 48. } else { 0. }))
                        .child(chart),
                )
                .child(summary(usage, p, width, w, cx))
                .child(
                    row()
                        .px(px(4.))
                        .gap(px(8.))
                        .flex_shrink_0()
                        .when(i18n::rtl(), |s| s.flex_row_reverse())
                        .child(detail(
                            Icon::Clock,
                            t("Observed time"),
                            observed.then(|| clock(usage.observed_ms / 1_000)),
                        ))
                        .child(spacer())
                        .when(width >= 560., |s| {
                            s.child(detail(
                                Icon::Connections,
                                t("Active"),
                                self.core
                                    .running
                                    .then(|| self.metrics.live().items.len().to_string()),
                            ))
                            .child(spacer())
                        })
                        .child(detail(
                            Icon::Trend,
                            t("Peak connections"),
                            observed.then(|| usage.max_connections.to_string()),
                        )),
                )
                .child(self.breakdown(&snapshot, width, p, w, cx)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{AppUsage, Metrics, Statistics, Usage, average, remainder};
    use std::rc::Rc;

    #[test]
    fn fallback_finds_real_destinations_until_the_user_selects_a_dimension() {
        use super::{Search, UsageGroup};
        use jetclash::controller::{Connection, Connections};
        let mut metrics = Metrics::default();
        for (ms, bytes) in [(1000, 0), (2000, 40)] {
            metrics.observe(
                ms,
                Connections {
                    download: bytes + bytes,
                    items: vec![Connection {
                        id: "stable".into(),
                        host: "cdn.example".into(),
                        network: "tcp".into(),
                        download: bytes,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            );
        }
        let mut stats = Statistics::default();
        let query = Search::default();
        let initial = stats.snapshot(&metrics, String::new(), query);
        assert_eq!(initial.group, UsageGroup::Host);
        assert_eq!(initial.usage.apps[0].name, "cdn.example");
        assert_eq!(initial.usage.download, 80);
        let unmatched = stats.snapshot(&metrics, "other".into(), query);
        assert!(unmatched.usage.apps.is_empty());
        assert_eq!(unmatched.usage.download, 80);
        assert_eq!(unmatched.group, UsageGroup::Host);
        stats.select_group(UsageGroup::App);
        let apps = stats.snapshot(&metrics, String::new(), query);
        assert_eq!(apps.group, UsageGroup::App);
        assert!(apps.usage.apps.is_empty());
        stats.select_group(UsageGroup::Host);
        metrics.stop();
        assert!(stats.advance(&mut metrics, 121_000));
        let paused = stats.snapshot(&metrics, String::new(), query);
        assert_eq!(paused.usage.download, 80);
        assert!(!stats.advance(&mut metrics, 121_000));
        assert!(stats.advance(&mut metrics, 303_000));
        let expired = stats.snapshot(&metrics, String::new(), query);
        assert!(expired.usage.apps.is_empty());
        assert!(expired.samples.is_empty());
        assert_eq!(expired.usage.observed_ms, 0);
    }

    #[test]
    fn app_filter_does_not_reclassify_hidden_traffic() {
        let usage = Usage {
            upload: 6,
            download: 42,
            apps: vec![
                AppUsage {
                    name: "One".into(),
                    upload: 6,
                    download: 8,
                },
                AppUsage {
                    name: "Two".into(),
                    upload: 0,
                    download: 20,
                },
            ],
            ..Default::default()
        };
        let rest = remainder(&usage).unwrap();
        assert_eq!((rest.download, rest.upload), (14, 0));
        assert_eq!(average(42, 1500), 28);
        assert_eq!(average(u64::MAX, 250), u64::MAX);
    }

    #[test]
    fn reuse_snapshots_for_animation_but_not_after_range_change_or_new_traffic() {
        let metrics = Metrics::default();
        let mut stats = Statistics::default();
        let snapshot =
            |stats: &mut Statistics| stats.snapshot(&metrics, String::new(), Default::default());
        let initial = snapshot(&mut stats);
        assert!(Rc::ptr_eq(&initial, &snapshot(&mut stats)));
        stats.select(3600);
        let next = snapshot(&mut stats);
        assert!(!Rc::ptr_eq(&initial, &next));
        stats.invalidate();
        assert!(!Rc::ptr_eq(&next, &snapshot(&mut stats)));
    }
}
