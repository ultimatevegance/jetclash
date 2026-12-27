//! In-memory usage for the selected observation window. The view and the
//! chart share a snapshot, including during hover and animation frames.
use super::*;
use gpui_kit::base::{TestSupportExt, motion::transition};
use jetclash::metrics::{AppUsage, Sample, Usage};

pub(super) struct Statistics {
    pub(super) seconds: u64,
    cache: RefCell<Option<Rc<Snapshot>>>,
}

impl Default for Statistics {
    fn default() -> Self {
        Self {
            seconds: 300,
            cache: RefCell::default(),
        }
    }
}

pub(super) struct Snapshot {
    pub(super) samples: Rc<[Sample]>,
    usage: Usage,
}

impl Statistics {
    pub(super) fn select(&mut self, seconds: u64) {
        if self.seconds != seconds {
            self.seconds = seconds;
            self.invalidate();
        }
    }

    pub(super) fn invalidate(&mut self) {
        self.cache.get_mut().take();
    }

    pub(super) fn snapshot(&self, metrics: &Metrics) -> Rc<Snapshot> {
        self.cache
            .borrow_mut()
            .get_or_insert_with(|| {
                Rc::new(Snapshot {
                    samples: metrics.series(self.seconds, 480).into(),
                    usage: metrics.usage(self.seconds),
                })
            })
            .clone()
    }
}

fn average(bytes: u64, observed_ms: u64) -> u64 {
    let per_second = u128::from(bytes) * 1000 / u128::from(observed_ms.max(1));
    u64::try_from(per_second).unwrap_or(u64::MAX)
}

// Compute this before filtering. Short-lived connections, unidentified
// processes and applications outside the top ten remain in the denominator.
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

fn summary(usage: &Usage, p: Palette, narrow: bool) -> Div {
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
    card(p).flex_shrink_0().px(px(18.)).py(px(14.)).child(
        row()
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .child(direction(
                t("Down"),
                Icon::ArrowDown,
                p.traffic.download,
                usage.download,
                usage.peak_down,
            ))
            .child(div().w(px(1.)).h(px(60.)).mx(px(18.)).bg(p.line))
            .child(direction(
                t("Up"),
                Icon::ArrowUp,
                p.traffic.upload,
                usage.upload,
                usage.peak_up,
            )),
    )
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
    pub(in crate::ui) fn traffic_page(
        &self,
        p: Palette,
        width: f32,
        short: bool,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let snapshot = self.home.statistics.snapshot(&self.metrics);
        let usage = &snapshot.usage;
        let observed = usage.observed_ms > 0;
        let narrow = width < 690.;
        let total = u128::from(usage.download) + u128::from(usage.upload);
        let app_filter = self.matcher(cx);
        let other = remainder(usage);
        let mut list = col().gap(px(2.));
        let mut count = 0;
        for (i, app) in usage.apps.iter().chain(other.iter()).enumerate() {
            if !app_filter.matches(&app.name) {
                continue;
            }
            count += 1;
            let id = if i == usage.apps.len() {
                ElementId::from("usage-other")
            } else {
                ElementId::from(SharedString::from(format!("usage-app:{}", app.name)))
            };
            let share = (u128::from(app.download) + u128::from(app.upload)) as f64 * 100.
                / total.max(1) as f64;
            let pct = if share < 0.1 {
                "<0.1%".into()
            } else {
                format!("{share:.1}%")
            };
            let size = |n, color| {
                strong(value(n), 12., color)
                    .w(px(if narrow { 74. } else { 92. }))
                    .whitespace_nowrap()
                    .text_right()
            };
            list = list.child(
                row()
                    .id(("usage-row", i))
                    .test_support()
                    .role(Role::Group)
                    .aria_label(format!(
                        "{} · {} {} · {} {} · {pct}",
                        app.name,
                        t("Down"),
                        value(app.download),
                        t("Up"),
                        value(app.upload)
                    ))
                    .gap(px(if narrow { 8. } else { 14. }))
                    .py(px(if short { 7. } else { 9. }))
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .child(
                        strong(app.name.clone(), 13., p.ink)
                            .w(relative(0.27))
                            .truncate(),
                    )
                    .child(usage_bar(id, app, total, p, w, cx))
                    .child(
                        text(pct, 12., p.muted)
                            .w(px(52.))
                            .text_right()
                            .whitespace_nowrap(),
                    )
                    .child(size(app.download, p.traffic.download))
                    .child(size(app.upload, p.traffic.upload)),
            );
        }
        let detail = |glyph, label: &'static str, n: String| {
            row()
                .min_w_0()
                .gap(px(6.))
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .child(icon(glyph, 15., p.muted))
                .child(text(label, 12., p.muted).truncate())
                .child(
                    strong(if observed { n } else { "—".into() }, 12., p.ink).whitespace_nowrap(),
                )
        };
        let apps = card(p)
            .flex_shrink_0()
            .gap(px(9.))
            .p(px(16.))
            .child(
                row()
                    .gap(px(10.))
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .child(headline(t("Traffic by app"), p).min_w_0().truncate())
                    .child(spacer())
                    .child(dot(p.traffic.download, 7.))
                    .child(text(t("Down"), 12., p.muted))
                    .child(dot(p.traffic.upload, 7.))
                    .child(text(t("Up"), 12., p.muted)),
            )
            .child(divider(p))
            .child(if count == 0 {
                let message = if total == 0 {
                    if self.core.running {
                        t("Waiting for traffic")
                    } else {
                        t("Core stopped")
                    }
                } else {
                    t("No matching apps")
                };
                center().py(px(22.)).child(text(message, 13., p.muted))
            } else {
                list
            });
        col().flex_1().min_h_0().child(
            scroll("traffic-scroll")
                .child(
                    row()
                        .w_full()
                        .flex_shrink_0()
                        .h(px(if short { 213. } else { 256. }))
                        .child(self.chart(width, short, p, cx)),
                )
                .child(summary(usage, p, narrow))
                .child(
                    row()
                        .px(px(4.))
                        .gap(px(12.))
                        .flex_shrink_0()
                        .when(i18n::rtl(), |s| s.flex_row_reverse())
                        .child(detail(
                            Icon::Clock,
                            t("Observed time"),
                            clock(usage.observed_ms / 1_000),
                        ))
                        .child(spacer())
                        .child(detail(
                            Icon::Connections,
                            t("Peak connections"),
                            usage.max_connections.to_string(),
                        )),
                )
                .child(apps),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{AppUsage, Metrics, Statistics, Usage, average, remainder};
    use std::rc::Rc;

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
        let initial = stats.snapshot(&metrics);
        assert!(Rc::ptr_eq(&initial, &stats.snapshot(&metrics)));
        stats.select(3600);
        let next = stats.snapshot(&metrics);
        assert!(!Rc::ptr_eq(&initial, &next));
        stats.invalidate();
        assert!(!Rc::ptr_eq(&next, &stats.snapshot(&metrics)));
    }
}
