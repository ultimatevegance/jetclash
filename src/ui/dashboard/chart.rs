use super::*;
use gpui_kit::base::TestSupportExt;
use jetclash::{metrics::Sample, runtime::log::timestamp};

#[derive(Clone, Copy)]
pub(super) enum Signal {
    Download,
    Upload,
    Connections,
}

impl Signal {
    pub(super) fn color(self, p: Palette) -> Rgba {
        match self {
            Self::Download => p.traffic.download,
            Self::Upload => p.traffic.upload,
            Self::Connections => p.green,
        }
    }

    fn marker_radius(self, radius: Pixels) -> Pixels {
        match self {
            Self::Upload => radius * 0.33,
            _ => radius,
        }
    }

    fn value(self, sample: &Sample) -> u64 {
        match self {
            Self::Download => sample.down,
            Self::Upload => sample.up,
            Self::Connections => sample.connections,
        }
    }
}

/// Each curve stays between the two observed readings. Break the line at
/// missing intervals (e.g. suspend / resume) instead of inventing a ramp.
fn draw_series(
    w: &mut Window,
    b: Bounds<Pixels>,
    samples: &[Sample],
    point_at: impl Fn(&Sample) -> Point<Pixels>,
    color: Rgba,
    mini: bool,
) {
    for run in samples.chunk_by(|a, b| a.segment_start_ms == b.segment_start_ms) {
        if run.len() < 2 {
            continue;
        }
        let first = point_at(&run[0]);
        let mut last = first;
        let mut line = PathBuilder::stroke(px(if mini { 1.5 } else { 2. }));
        let mut area = PathBuilder::fill();
        let mut above_baseline = first.y < b.bottom();
        line.move_to(first);
        area.move_to(first);
        for sample in &run[1..] {
            let next = point_at(sample);
            let mid = (last.x + next.x) * 0.5;
            for path in [&mut line, &mut area] {
                path.cubic_bezier_to(next, point(mid, last.y), point(mid, next.y));
            }
            above_baseline |= next.y < b.bottom();
            last = next;
        }
        if above_baseline {
            area.line_to(point(last.x, b.bottom()));
            area.line_to(point(first.x, b.bottom()));
            area.close();
            if let Ok(path) = area.build() {
                w.paint_path(
                    path,
                    linear_gradient(
                        180.,
                        linear_color_stop(color.alpha(if mini { 0.17 } else { 0.23 }), 0.),
                        linear_color_stop(color.alpha(0.), 1.),
                    ),
                );
            }
        }
        if let Ok(path) = line.build() {
            w.paint_path(path, color);
        }
    }
}

/// A shared one-minute sample window feeds all three overview cards.
/// The timeline grows from the trailing edge until a full minute is available.
pub(super) fn sparkline(samples: Rc<[Sample]>, signal: Signal, color: Rgba, short: bool) -> Div {
    let end = samples.last().map_or(0, |s| s.timestamp_ms);
    let peak = samples.iter().map(|s| signal.value(s)).max().unwrap_or(0);
    // GPUI only clips rectangular children. Leave just enough space for the
    // baseline to remain inside the rounded surface, even for a flat signal.
    div()
        .absolute()
        .bottom(px(10.))
        .when(i18n::rtl(), |s| s.left(px(5.)))
        .when(!i18n::rtl(), |s| s.right(px(5.)))
        .w(relative(0.49))
        .h(px(if short { 42. } else { 72. }))
        .child(
            canvas(
                |_, _, _| (),
                move |b, _, w, _| {
                    let at = |s: &Sample| {
                        let x = 1. - end.saturating_sub(s.timestamp_ms) as f32 / 60_000.;
                        let y = signal.value(s) as f32 / peak.max(1) as f32;
                        point(
                            b.left() + b.size.width * x,
                            b.bottom() - b.size.height * (y * 0.86),
                        )
                    };
                    draw_series(
                        w,
                        b,
                        &samples,
                        at,
                        if peak == 0 { color.alpha(0.36) } else { color },
                        true,
                    );
                },
            )
            .size_full(),
        )
}

struct Plot {
    samples: Rc<[Sample]>,
    end: u64,
    span: u64,
    ceiling: u64,
    peak: u64,
    selected: Option<usize>,
}

impl Plot {
    fn new(
        samples: impl Into<Rc<[Sample]>>,
        seconds: u64,
        cursor: Option<f32>,
        clock_ms: u64,
    ) -> Self {
        let samples = samples.into();
        let peak = samples
            .iter()
            .map(|s| s.up.max(s.down))
            .max()
            .unwrap_or_default();
        let ceiling = if peak == 0 {
            1024 * 1024
        } else {
            let target = peak.saturating_add(peak / 10).max(4);
            let base = 1u64 << target.ilog2();
            [base, base.saturating_add(base / 2), base.saturating_mul(2)]
                .into_iter()
                .find(|v| *v >= target)
                .unwrap_or(u64::MAX)
        };
        let end = samples.last().map_or(0, |s| s.timestamp_ms).max(clock_ms);
        let mut plot = Self {
            samples,
            end,
            span: seconds * 1000,
            ceiling,
            peak,
            selected: None,
        };
        if let Some(x) = cursor {
            let at = end.saturating_sub(((1. - x) * plot.span as f32) as u64);
            let i = plot.samples.partition_point(|s| s.timestamp_ms < at);
            plot.selected = [i.saturating_sub(1), i]
                .into_iter()
                .filter(|i| *i < plot.samples.len())
                .min_by_key(|i| plot.samples[*i].timestamp_ms.abs_diff(at))
                .filter(|i| (plot.x(&plot.samples[*i]) - x).abs() < 0.07);
        }
        plot
    }

    fn x(&self, sample: &Sample) -> f32 {
        (1. - self.end.saturating_sub(sample.timestamp_ms) as f32 / self.span as f32).clamp(0., 1.)
    }

    fn draw(&self, w: &mut Window, b: Bounds<Pixels>, signal: Signal, p: Palette) {
        let color = signal.color(p);
        let Some(last) = self.samples.last() else {
            return;
        };
        let point_at = |s: &Sample| {
            let n = signal.value(s);
            point(
                b.left() + b.size.width * self.x(s),
                b.bottom() - b.size.height * (n as f32 / self.ceiling as f32),
            )
        };
        draw_series(w, b, &self.samples, point_at, color, false);
        let at = point_at(self.selected.map_or(last, |i| &self.samples[i]));
        for (radius, paint) in [(6., color.alpha(0.18)), (3., color)] {
            let r = px(radius);
            w.paint_quad(
                fill(Bounds::new(at - point(r, r), size(r * 2., r * 2.)), paint)
                    .corner_radii(signal.marker_radius(r)),
            );
        }
    }
}

impl JetClash {
    pub(super) fn chart_frame(
        &self,
        width: f32,
        short: bool,
        p: Palette,
        cx: &Context<Self>,
    ) -> Div {
        let detailed = self.page == Watch::Traffic;
        let narrow = width < 525. || (detailed && width < 790.);
        let seconds = if detailed {
            self.home.statistics.seconds
        } else {
            self.home.seconds
        };
        let five_minutes = (300, "5m", t("5 min"));
        let hour = (3600, "1h", t("1 hr"));
        let day = (86400, "24h", t("24 hr"));
        let periods = if detailed {
            [five_minutes, hour, (21600, "6h", t("6 hr")), day]
        } else {
            [(60, "1m", t("1 min")), five_minutes, hour, day]
        };
        let mut times = motion::track(
            p,
            "traffic-span",
            periods.iter().position(|(sec, _, _)| *sec == seconds),
        );
        for (sec, abbrev, label) in periods {
            let text = if narrow || label.chars().count() > 7 {
                abbrev
            } else {
                label
            };
            times = times.child(
                segment(("span", sec as usize), text, sec == seconds, p)
                    .aria_label(label)
                    .px(px(if narrow { 8. } else { 10. }))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if detailed {
                            app.home.statistics.select(sec);
                        } else {
                            app.home.seconds = sec;
                        }
                        app.home.cursor = None;
                        cx.notify();
                    })),
            );
        }
        let controls = if detailed {
            self.chart_choices(width, p, cx)
        } else {
            row()
                .min_w_0()
                .gap(px(7.))
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .when(!narrow, |s| {
                    s.child(icon(Icon::Trend, 18., p.traffic.accent))
                })
                .child(
                    headline(t("Live traffic"), p)
                        .text_color(p.traffic.accent)
                        .min_w_0()
                        .truncate(),
                )
        };
        let stacked = detailed && width < 670.;
        card(p)
            .flex_1()
            .min_h_0()
            .min_w_0()
            .h_full()
            .p(px(if short { 12. } else { 16. }))
            .child(
                row()
                    .gap(px(7.))
                    .flex_shrink_0()
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .when(stacked, |s| {
                        s.flex_col()
                            .items_start()
                            .when(i18n::rtl(), |s| s.items_end())
                    })
                    .child(controls)
                    .when(!stacked, |s| s.child(spacer()))
                    .child(times),
            )
    }

    pub(super) fn rate_chart(
        &self,
        width: f32,
        short: bool,
        p: Palette,
        cx: &Context<Self>,
        detail: Option<Rc<[Sample]>>,
    ) -> Div {
        let narrow = width < 525.;
        let (seconds, samples, clock_ms) = match detail {
            Some(samples) => (
                self.home.statistics.seconds,
                samples,
                self.home.statistics.clock_ms,
            ),
            None => (
                self.home.seconds,
                self.metrics.series(self.home.seconds, 480).into(),
                0,
            ),
        };
        let plot = Plot::new(samples, seconds, self.home.cursor, clock_ms);
        let selected = plot
            .selected
            .map(|i| (plot.samples[i], plot.x(&plot.samples[i])));
        let mut lines = col().absolute().inset_0().justify_between();
        let mut scale = col()
            .justify_between()
            .h_full()
            .w(px(if narrow { 63. } else { 73. }))
            .flex_shrink_0();
        for i in (0..=4).rev() {
            if short && i % 2 == 1 {
                continue;
            }
            lines = lines.child(divider(p).bg(p.ink.alpha(if p.dark { 0.055 } else { 0.08 })));
            scale = scale.child(
                text(format!("{}/s", value(plot.ceiling / 4 * i)), 11., p.muted)
                    .whitespace_nowrap(),
            );
        }
        let waiting = plot.peak == 0 && selected.is_none();
        let bounds = self.home.bounds.clone();
        let graph = canvas(
            |_, _, _| (),
            move |b, _, w, _| {
                bounds.set(b);
                plot.draw(w, b, Signal::Upload, p);
                plot.draw(w, b, Signal::Download, p);
            },
        )
        .size_full();
        let down = selected.map_or(self.metrics.down, |(s, _)| s.down);
        let up = selected.map_or(self.metrics.up, |(s, _)| s.up);
        let offline = if tun::unknown(&self.core) {
            t("Unavailable")
        } else {
            t("Core stopped")
        };
        let label = if !self.core.running && selected.is_none() {
            offline.to_owned()
        } else {
            format!(
                "{} · {} {} · {} {}",
                selected.map_or_else(
                    || t("Now").to_owned(),
                    |(s, _)| timestamp(s.timestamp_ms / 1000, "%T")
                ),
                t("Down"),
                rate(down),
                t("Up"),
                rate(up)
            )
        };
        let chart = div()
            .id("traffic-chart")
            .test_support()
            .role(Role::Group)
            .aria_label(label)
            .flex_1()
            .min_w_0()
            .h_full()
            .relative()
            .child(lines)
            .child(graph)
            .when(waiting, |s| {
                s.child(
                    center().absolute().inset_0().child(
                        text(
                            if self.core.running {
                                t("Waiting for traffic")
                            } else {
                                offline
                            },
                            12.,
                            p.dim,
                        )
                        .rounded(px(p.radius.pill))
                        .px(px(12.))
                        .py(px(4.))
                        .bg(p.soft),
                    ),
                )
            })
            .when_some(selected, |s, (_, x)| {
                s.child(
                    div()
                        .absolute()
                        .left(relative(x))
                        .top_0()
                        .bottom_0()
                        .w(px(1.))
                        .bg(p.muted.alpha(0.48)),
                )
            })
            .on_mouse_move(cx.listener(|app, e: &MouseMoveEvent, _, cx| {
                let b = app.home.bounds.get();
                if b.size.width > px(0.) {
                    app.home.cursor =
                        Some(((e.position.x - b.left()) / b.size.width).clamp(0., 1.));
                    cx.notify();
                }
            }))
            .on_hover(cx.listener(|app, over, _, cx| {
                if !over && app.home.cursor.take().is_some() {
                    cx.notify();
                }
            }));
        let reading = |label: &'static str, n: u64, signal: Signal| {
            let color = signal.color(p);
            let missing = !self.core.running && selected.is_none();
            row()
                .gap(px(6.))
                .min_w_0()
                .child(dot(color, 7.).rounded(signal.marker_radius(px(3.5))))
                .child(text(label, 12., p.muted).truncate())
                .child(
                    strong(
                        if missing { "—".into() } else { rate(n) },
                        12.,
                        if missing { p.dim } else { color },
                    )
                    .whitespace_nowrap(),
                )
        };
        self.chart_frame(width, short, p, cx)
            .child(
                row()
                    .gap(px(if narrow { 12. } else { 20. }))
                    .my(px(if short { 8. } else { 15. }))
                    .child(reading(t("Down"), down, Signal::Download))
                    .child(reading(t("Up"), up, Signal::Upload))
                    .when_some(selected, |s, (sample, _)| {
                        s.child(spacer()).child(text(
                            timestamp(sample.timestamp_ms / 1000, "%T"),
                            11.,
                            p.muted,
                        ))
                    }),
            )
            .child(
                row().min_h_0().flex_1().child(scale).child(
                    row()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .py(px(8.))
                        .pr(px(6.))
                        .child(chart),
                ),
            )
            .child(time_axis(seconds, narrow, p))
    }
}

pub(super) fn time_axis(seconds: u64, narrow: bool, p: Palette) -> Div {
    let marks = match seconds {
        60 => ["−60s", "−45s", "−30s", "−15s"],
        300 => ["−5m", "−225s", "−150s", "−75s"],
        3600 => ["−1h", "−45m", "−30m", "−15m"],
        21600 => ["−6h", "−4h30", "−3h", "−1h30"],
        _ => ["−24h", "−18h", "−12h", "−6h"],
    };
    row()
        .ml(px(if narrow { 63. } else { 73. }))
        .mt(px(6.))
        .justify_between()
        .children(marks.into_iter().map(|m| text(m, 11., p.muted)))
        .child(text(t("Now"), 11., p.muted))
}

#[cfg(test)]
mod tests {
    use super::{Plot, Sample};

    #[test]
    fn cursor_selects_only_an_observed_time() {
        let samples = [1000, 2000, 60000].map(|timestamp_ms| Sample {
            timestamp_ms,
            segment_start_ms: if timestamp_ms == 60000 { 60000 } else { 1000 },
            up: 0,
            down: 2200,
            connections: 2,
        });
        let chart = Plot::new(samples.to_vec(), 60, Some(0.50), 0);
        assert!(chart.selected.is_none());
        assert!(chart.ceiling > chart.peak);
        assert_eq!(
            Plot::new(samples.to_vec(), 60, Some(0.03), 0).selected,
            Some(1)
        );
        assert_eq!(
            Plot::new(samples.to_vec(), 60, Some(1.), 0).selected,
            Some(2)
        );
        assert!(Plot::new(vec![], 60, Some(1.), 0).selected.is_none());
        let paused = Plot::new(vec![samples[2]], 60, Some(1.), 90_000);
        assert!(paused.selected.is_none());
        assert_eq!(paused.x(&samples[2]), 0.5);
    }
}
