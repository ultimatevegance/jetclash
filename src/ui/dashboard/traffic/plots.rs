use super::*;
use jetclash::runtime::log::timestamp;
use std::f32::consts::TAU;

fn active_bin(bins: &[UsageBin], cursor: Option<f32>) -> Option<usize> {
    if let Some(x) = cursor {
        let last = bins.len().checked_sub(1)?;
        return Some(((x * bins.len() as f32) as usize).min(last));
    }
    // Prefer the busiest interval, breaking ties in favour of the latest one.
    bins.iter()
        .enumerate()
        .filter(|(_, b)| b.observed_ms > 0)
        .max_by_key(|(_, b)| combined(b.upload, b.download))
        .map(|(i, _)| i)
}

fn sectors(labels: &[AppUsage], total: u128) -> Vec<(Option<&str>, u128)> {
    let mut parts = Vec::with_capacity(5);
    let mut remaining = total;
    for item in labels.iter().take(4) {
        let bytes = combined(item.upload, item.download);
        if bytes > 0 {
            parts.push((Some(item.name.as_str()), bytes));
            remaining -= bytes;
        }
    }
    if remaining > 0 {
        parts.push((None, remaining));
    }
    parts
}

fn paint_bars(
    w: &mut Window,
    b: Bounds<Pixels>,
    bins: &[UsageBin],
    selected: Option<usize>,
    ceiling: u128,
    p: Palette,
) {
    let cell = b.size.width / bins.len().max(1) as f32;
    let width = cell * 0.7;
    for (i, bin) in bins.iter().enumerate() {
        let x = b.left() + cell * i as f32;
        if selected == Some(i) {
            w.paint_quad(
                fill(
                    Bounds::new(point(x, b.top()), size(cell, b.size.height)),
                    p.ink.alpha(0.065),
                )
                .corner_radii(px(3.)),
            );
        }
        if bin.observed_ms == 0 {
            continue;
        }
        let left = x + (cell - width) * 0.5;
        let mut bottom = b.bottom();
        let mut paint = |height: Pixels, color| {
            bottom -= height;
            let rect = Bounds::new(point(left, bottom), size(width, height));
            w.paint_quad(fill(rect, color).corner_radii(height.min(px(2.))));
        };
        // A small neutral tick distinguishes a measured idle period from a gap.
        if bin.upload == 0 && bin.download == 0 {
            paint(px(2.), p.muted);
        }
        for (n, color) in [
            (bin.download, p.traffic.download),
            (bin.upload, p.traffic.upload),
        ] {
            if n > 0 {
                let height = b.size.height * (n as f32 / ceiling as f32);
                paint(height.max(px(1.)), color);
            }
        }
    }
}

fn ring(arcs: Vec<(f32, Rgba)>) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |b, _, w, _| {
            let diameter = b.size.width.min(b.size.height);
            let thickness = diameter * 0.115;
            let radius = (diameter - thickness) * 0.5;
            let center = b.center();
            let at = |radians: f32| {
                point(
                    center.x + radius * radians.sin(),
                    center.y - radius * radians.cos(),
                )
            };
            let mut start = 0.;
            for &(fraction, color) in &arcs {
                let sweep = fraction * TAU;
                let gap = if arcs.len() == 1 {
                    0.
                } else {
                    0.026_f32.min(sweep * 0.2)
                };
                let steps = (sweep * 24.).ceil().max(1.);
                let mut path = PathBuilder::stroke(thickness);
                path.move_to(at(start + gap * 0.5));
                for i in 1..=steps as usize {
                    path.line_to(at(start + gap * 0.5 + (sweep - gap) * (i as f32 / steps)));
                }
                if let Ok(path) = path.build() {
                    w.paint_path(path, color);
                }
                start += sweep;
            }
        },
    )
    .size_full()
}

impl JetClash {
    pub(super) fn volume_chart(
        &self,
        bins: Rc<[UsageBin]>,
        width: f32,
        short: bool,
        p: Palette,
        cx: &Context<Self>,
    ) -> Div {
        let seconds = self.home.statistics.seconds;
        let narrow = width < 525.;
        let peak = active_bin(&bins, None);
        let selected = active_bin(&bins, self.home.cursor);
        let ceiling = peak.map_or(0, |i| combined(bins[i].upload, bins[i].download));
        let ceiling = if ceiling == 0 {
            1024 * 1024
        } else {
            ceiling.div_ceil(4) * 4
        };
        let current = selected.map(|i| bins[i]);
        let period = current.map(|b| {
            format!(
                "{}–{}",
                timestamp(b.start_ms / 1000, "%T"),
                timestamp(b.end_ms / 1000, "%T")
            )
        });
        let interval = match seconds {
            300 => "10s",
            3600 => "2m",
            21600 => "15m",
            _ => "1h",
        };
        let measured = current.filter(|b| b.observed_ms > 0);
        let label = format!(
            "{} · {} {interval} · {} · {}",
            t("Volume"),
            t("Per bar"),
            period.as_deref().unwrap_or("—"),
            measured.map_or_else(
                || t("No readings").to_owned(),
                |b| format!(
                    "{} {} · {} {} · {} {}",
                    t("Down"),
                    value(b.download),
                    t("Up"),
                    value(b.upload),
                    t("Observed time"),
                    clock(b.observed_ms / 1000)
                )
            )
        );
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
            scale = scale.child(text(volume(ceiling / 4 * i), 11., p.muted).whitespace_nowrap());
        }
        let bounds = self.home.bounds.clone();
        let bars = canvas(
            |_, _, _| (),
            move |b, _, w, _| {
                bounds.set(b);
                paint_bars(w, b, &bins, selected, ceiling, p);
            },
        )
        .size_full();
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
            .child(bars)
            .when(peak.is_none(), |s| {
                s.child(
                    center()
                        .absolute()
                        .inset_0()
                        .child(text(t("No readings"), 12., p.dim).px(px(10.)).bg(p.soft)),
                )
            })
            .on_mouse_move(cx.listener(|app, e: &MouseMoveEvent, _, cx| {
                let bounds = app.home.bounds.get();
                if bounds.size.width > px(0.) {
                    app.home.cursor =
                        Some(((e.position.x - bounds.left()) / bounds.size.width).clamp(0., 1.));
                    cx.notify();
                }
            }))
            .on_hover(cx.listener(|app, over, _, cx| {
                if !over && app.home.cursor.take().is_some() {
                    cx.notify();
                }
            }));
        let reading = |name, color, bytes| {
            row()
                .gap(px(5.))
                .min_w_0()
                .child(dot(color, 7.))
                .when(!narrow, |s| s.child(text(name, 12., p.muted).truncate()))
                .child(strong(value(bytes), 12., color).whitespace_nowrap())
        };
        self.chart_frame(width, short, p, cx)
            .child(
                row()
                    .gap(px(if narrow { 8. } else { 14. }))
                    .my(px(if short { 8. } else { 15. }))
                    .when_some(measured, |s, bin| {
                        s.child(reading(t("Down"), p.traffic.download, bin.download))
                            .child(reading(t("Up"), p.traffic.upload, bin.upload))
                    })
                    .when(measured.is_none() && peak.is_some(), |s| {
                        s.child(text(t("No readings"), 12., p.dim))
                    })
                    .child(spacer())
                    .when(width > 710., |s| {
                        s.child(text(format!("{} {interval}", t("Per bar")), 12., p.muted))
                    })
                    .when_some(period, |s, range| {
                        s.when(
                            self.home.cursor.is_none()
                                && !narrow
                                && measured.is_some_and(|b| b.upload > 0 || b.download > 0),
                            |s| s.child(strong(t("Peak"), 12., p.dim).truncate()),
                        )
                        .child(text(range, 12., p.dim).whitespace_nowrap())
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
            .child(chart::time_axis(seconds, narrow, p))
    }

    pub(super) fn share_chart(
        &self,
        snapshot: &Snapshot,
        width: f32,
        short: bool,
        p: Palette,
        cx: &Context<Self>,
    ) -> Div {
        let total = snapshot.total();
        let group = snapshot.group;
        let labels = snapshot.by_total.as_deref().unwrap_or(&snapshot.usage.apps);
        let parts = sectors(labels, total);
        let narrow = width < 550.;
        let diameter = if narrow {
            114.
        } else if short {
            133.
        } else {
            152.
        };
        let colors = [p.traffic.download, p.traffic.upload, p.green, p.red];
        let mut arcs = Vec::with_capacity(5);
        let mut legend =
            col()
                .flex_1()
                .min_w_0()
                .max_w(px(510.))
                .gap(px(if short { 1. } else { 3. }));
        let amount = if snapshot.usage.observed_ms > 0 {
            volume(total)
        } else {
            "—".into()
        };
        let mut description = format!(
            "{} · {} · {} {amount}",
            t("Traffic share"),
            group_name(group),
            t("Total")
        );
        for (i, (key, bytes)) in parts.into_iter().enumerate() {
            let name = key.unwrap_or_else(|| t("Remaining traffic"));
            let color = if key.is_some() { colors[i] } else { p.muted };
            let pct = percentage(bytes, total);
            let size = volume(bytes);
            let hint = format!("{name} · {size} · {pct}");
            description.push_str(" · ");
            description.push_str(&hint);
            arcs.push((bytes as f32 / total as f32, color));
            let content = row()
                .w_full()
                .gap(px(7.))
                .h(px(if short { 26. } else { 29. }))
                .px(px(6.))
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .child(dot(color, 9.))
                .child(
                    text(name.to_owned(), 13., p.ink)
                        .min_w_0()
                        .flex_1()
                        .truncate(),
                )
                .when(!narrow, |s| {
                    s.child(text(size, 12., p.dim).whitespace_nowrap())
                })
                .child(
                    strong(pct, 13., p.ink)
                        .w(px(55.))
                        .text_right()
                        .whitespace_nowrap(),
                );
            if let Some(name) = key {
                let name = name.to_owned();
                let action = format!("{hint} · {}", t("View connections"));
                legend = legend.child(
                    p.hit(("share-label", i), action.clone())
                        .rounded(px(p.radius.sm))
                        .hover(move |s| s.bg(p.hover))
                        .tooltip(move |w, cx| Tooltip::new(action.clone()).build(w, cx))
                        .child(content)
                        .on_click(cx.listener(move |app, _, w, cx| {
                            app.view_traffic_connections(group, name.clone(), w, cx)
                        })),
                );
            } else {
                legend = legend.child(
                    content
                        .id("share-remaining")
                        .tooltip(move |w, cx| Tooltip::new(hint.clone()).build(w, cx)),
                );
            }
        }
        if arcs.is_empty() {
            arcs.push((1., p.line));
            let status = if snapshot.usage.observed_ms == 0 {
                t("No readings")
            } else {
                t("Waiting for traffic")
            };
            legend = legend.child(text(status, 13., p.dim));
        }
        self.chart_frame(width, short, p, cx).child(
            center()
                .id("traffic-chart")
                .test_support()
                .role(Role::Group)
                .aria_label(description)
                .flex_1()
                .min_h_0()
                .pt(px(8.))
                .gap(px(if narrow { 10. } else { 36. }))
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .child(
                    center()
                        .relative()
                        .size(px(diameter))
                        .flex_shrink_0()
                        .child(ring(arcs))
                        .child(
                            col()
                                .absolute()
                                .inset_0()
                                .items_center()
                                .justify_center()
                                .child(
                                    text(t("Total"), 12., p.muted)
                                        .max_w(px(diameter * 0.70))
                                        .truncate(),
                                )
                                .child(
                                    strong(amount, if narrow { 12. } else { 15. }, p.ink)
                                        .whitespace_nowrap(),
                                ),
                        ),
                )
                .child(legend),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{AppUsage, UsageBin, active_bin, sectors};

    #[test]
    fn hover_includes_missing_bars_and_both_edges() {
        let mut bins = [UsageBin::default(); 4];
        bins[0].download = 20;
        bins[0].observed_ms = 1000;
        bins[3].upload = 30;
        bins[3].observed_ms = 1000;
        assert_eq!(active_bin(&[], None), None);
        assert_eq!(active_bin(&bins, None), Some(3));
        assert_eq!(active_bin(&bins, Some(0.)), Some(0));
        assert_eq!(active_bin(&bins, Some(0.25)), Some(1));
        assert_eq!(active_bin(&bins, Some(1.)), Some(3));
        bins[3].upload = 0;
        assert_eq!(active_bin(&bins, None), Some(0));
        bins[0].download = 0;
        assert_eq!(active_bin(&bins, None), Some(3));
        assert_eq!(active_bin(&[UsageBin::default()], None), None);
    }

    #[test]
    fn sectors_account_for_every_byte_even_with_a_search() {
        let labels = (1..=5)
            .map(|i| AppUsage {
                name: format!("app{i}"),
                download: 2,
                upload: 3,
            })
            .collect::<Vec<_>>();
        let parts = sectors(&labels, 30);
        assert_eq!(parts.len(), 5);
        assert_eq!(parts[4], (None, 10));
        assert_eq!(sectors(&labels[..1], 30), [(Some("app1"), 5), (None, 25)]);
        assert_eq!(sectors(&[], 30), [(None, 30)]);
        assert!(sectors(&[], 0).is_empty());
        assert_eq!(sectors(&labels[..1], 5), [(Some("app1"), 5)]);
    }
}
