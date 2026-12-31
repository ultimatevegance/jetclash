use super::status::{Quota, Schedule, percent, schedule};
use super::*;
use gpui_kit::component::tooltip::Tooltip;
use jetclash::{
    data::{Source, now},
    worker::{RefreshFailure, RefreshReason},
};

pub(super) fn date(at: u64) -> Option<String> {
    (1..=jiff::Timestamp::MAX.as_second() as u64)
        .contains(&at)
        .then(|| timestamp(at, "%Y-%m-%d %H:%M"))
}

/// The tooltip always uses the absolute local time. Round elapsed time down
/// and time left up, so an unexpired subscription never reads as zero.
pub(super) fn relative_time(at: u64, time: u64) -> String {
    let diff = at.abs_diff(time);
    let future = at > time;
    let (unit, label) = match (future, diff) {
        (false, 0..60) => return t("Just now").into(),
        (false, 60..3600) => (60, t("{n} min ago")),
        (false, 3600..86400) => (3600, t("{n} h ago")),
        (false, _) => (86400, t("{n} d ago")),
        (true, 0..3600) => (60, t("in {n} min")),
        (true, 3600..86400) => (3600, t("in {n} h")),
        (true, _) => (86400, t("in {n} d")),
    };
    let count = if future {
        diff.div_ceil(unit)
    } else {
        diff / unit
    };
    label.replace("{n}", &count.to_string())
}

pub(super) fn failure_text(failure: RefreshFailure, time: u64) -> String {
    let mut reason = t("Refresh failed").to_owned();
    match failure.reason {
        RefreshReason::Http(status) => reason.push_str(&format!(" · HTTP {status}")),
        RefreshReason::Message(msg) if msg != "Refresh failed" => {
            reason.push_str(&format!(" · {}", t(msg)))
        }
        _ => {}
    }
    format!("{reason}  ·  {}", relative_time(failure.at, time))
}

pub(super) fn refresh(
    app: &JetClash,
    index: usize,
    id: Uuid,
    failed: bool,
    p: Palette,
    cx: &Context<JetClash>,
) -> AnyElement {
    if app.refresh_busy(id) || app.refreshing_all() {
        let label = if app.refresh_busy(id) {
            t("Refreshing…")
        } else {
            t("Subscription update in progress")
        };
        return tool(("refresh-busy", index), label, Icon::Clock, p)
            .size(px(36.))
            .bg(p.soft)
            .opacity(0.65)
            .tab_stop(false)
            .cursor_default()
            .into_any_element();
    }
    let click = cx.listener(move |app, _, _, cx| {
        app.profile_menu = None;
        app.refresh_profiles(Some(id), cx);
    });
    if !failed {
        return tool(("update", index), t("Refresh"), Icon::Refresh, p)
            .size(px(36.))
            .bg(p.soft)
            .on_click(click)
            .into_any_element();
    }
    let expanded = app.profile_menu == Some(Panel::Routes(id));
    flow()
        .rounded(px(p.radius.pill))
        .bg(p.red.alpha(0.09))
        .child(
            p.hit(("update", index), t("Retry"))
                .h(px(34.))
                .px(px(11.))
                .gap(px(6.))
                .rounded(px(p.radius.pill))
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .hover(move |s| s.bg(p.red.alpha(0.12)))
                .child(icon(Icon::Refresh, 16., p.red))
                .child(
                    text(t("Retry"), 13., p.red)
                        .font_weight(FontWeight::MEDIUM)
                        .whitespace_nowrap(),
                )
                .on_click(click),
        )
        .child(div().w(px(1.)).h(px(14.)).bg(p.red.alpha(0.2)))
        .child(
            tool(
                ("retry-via", index),
                t("Retry via"),
                if expanded { Icon::Up } else { Icon::Down },
                p,
            )
            .aria_selected(expanded)
            .on_click(cx.listener(move |app, _, _, cx| {
                app.profile_menu = (!expanded).then_some(Panel::Routes(id));
                cx.notify();
            })),
        )
        .into_any_element()
}

pub(super) fn routes(app: &JetClash, id: Uuid, p: Palette, cx: &Context<JetClash>) -> Div {
    let mut line = flow().flex_wrap().gap(px(7.));
    for (key, label, glyph, hint) in [
        (
            "refresh-direct",
            t("Direct"),
            Icon::Refresh,
            t("Refresh directly once"),
        ),
        (
            "refresh-system",
            t("System proxy"),
            Icon::Monitor,
            t("Refresh via system proxy once"),
        ),
        (
            "refresh-mihomo",
            "Mihomo",
            Icon::Proxies,
            t("Refresh via Mihomo once"),
        ),
    ] {
        let disabled = key == "refresh-mihomo" && app.core.usable_port().is_none();
        let hint = if disabled {
            t("mihomo::Start Mihomo first")
        } else {
            hint
        };
        let state = app.state.clone();
        line = line.child(
            p.hit(key, hint)
                .tooltip(move |w, cx| Tooltip::new(hint).build(w, cx))
                .gap(px(6.))
                .h(px(32.))
                .px(px(10.))
                .rounded(px(p.radius.row))
                .bg(p.soft)
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .when(disabled, |s| {
                    s.opacity(0.55).tab_stop(false).cursor_default()
                })
                .child(icon(glyph, 15., p.dim))
                .child(text(label, 13., p.ink))
                .when(!disabled, |s| {
                    s.hover(move |s| s.bg(p.hover))
                        .on_click(cx.listener(move |app, _, w, cx| {
                            app.profile_menu = None;
                            if !Arc::ptr_eq(&state, &app.state) {
                                app.notify(t("Profiles changed, try again").into(), true, cx);
                                return;
                            }
                            app.profile_action(id, key, w, cx);
                        }))
                }),
        );
    }
    line
}

fn allowance(n: u64) -> String {
    if n == 0 {
        return "0 B".into();
    }
    let power = n.ilog2() / 10;
    let value = n as f64 / (1u64 << (10 * power)) as f64;
    // Retain a decimal on large quotas, e.g. 129.6 GB rather than 130 GB.
    if power == 0 || value < 100. {
        return bytes(n);
    }
    let unit = ["B", "KB", "MB", "GB", "TB", "PB", "EB"][power as usize];
    let amount = format!("{value:.1}");
    format!("{} {unit}", amount.strip_suffix(".0").unwrap_or(&amount))
}

fn traffic(quota: Quota, p: Palette) -> Div {
    let (used, total) = match quota {
        Quota::Unknown => return text(t("Usage unavailable"), 13., p.dim),
        Quota::Used(used) => {
            return flow()
                .flex_wrap()
                .gap(px(7.))
                .child(strong(format!("{} {}", t("Used"), bytes(used)), 13., p.ink))
                .child(text(t("Limit unknown"), 13., p.dim));
        }
        Quota::Metered { used, total } => (used, total),
    };
    let accent = usage_color(used, total, p);
    let usage = allowance(used);
    col()
        .gap(px(6.))
        .child(
            flow()
                .flex_wrap()
                .gap(px(6.))
                .child(text(t("Used"), 13., p.dim))
                .child(strong(usage, 13., p.ink))
                .child(text(format!("/ {}", allowance(total)), 13., p.dim))
                .child(strong(percent(used, total), 13., accent))
                .child(spacer())
                .when(used <= total, |s| {
                    s.child(
                        text(
                            t("{amount} left").replace("{amount}", &allowance(total - used)),
                            13.,
                            if used >= total - total / 10 {
                                accent
                            } else {
                                p.dim
                            },
                        )
                        .whitespace_nowrap(),
                    )
                })
                .when(used > total, |s| s.child(text(t("Over limit"), 12., p.red))),
        )
        .child(usage_bar(used, total, p))
}

pub(super) fn details(
    profile: &Profile,
    source: &Source,
    failed: Option<u64>,
    width: f32,
    p: Palette,
) -> Div {
    let time = now();
    let usage = source.usage.as_ref();
    let quota = usage.map_or(Quota::Unknown, |u| {
        Quota::new(u.upload, u.download, u.total)
    });
    let expiry = usage
        .and_then(|u| u.expire)
        .filter(|&at| date(at).is_some());
    let expired = expiry.is_some_and(|at| at <= time);
    let soon = expiry.is_some_and(|at| at <= time.saturating_add(3 * 86400));
    let last = profile.last_refresh();
    let missing = match last {
        None | Some(0) => t("Never refreshed"),
        _ => t("Unknown"),
    };
    let (next, fallback) = match schedule(source.interval, profile.next_refresh(), failed, time) {
        Schedule::Manual if source.paused_interval.is_some() => (None, t("Paused")),
        Schedule::Manual => (None, t("Off")),
        Schedule::Due => (None, t("Due")),
        Schedule::At(at) => (Some(at), t("Unknown")),
    };
    let field =
        |key: &'static str, glyph, label: Label, at: Option<u64>, fallback: Label, color| {
            let absolute = at.and_then(date);
            let value = match (at, &absolute) {
                (Some(at), Some(_)) => relative_time(at, time),
                _ => fallback.to_owned(),
            };
            let heading = flow()
                .gap(px(5.))
                .child(icon(glyph, 15., color))
                .child(text(label, 12., color));
            let value = text(value, 12.5, color).whitespace_nowrap();
            let body = if width >= 820. || width < 500. {
                flow().gap(px(6.)).flex_wrap().child(heading).child(value)
            } else {
                col()
                    .gap(px(2.))
                    .when(i18n::rtl(), |s| s.items_end())
                    .child(heading)
                    .child(value)
            };
            body.id(key).when_some(absolute, |s, exact| {
                let info = format!("{label} · {exact}");
                s.role(Role::Group)
                    .aria_label(info.clone())
                    .tooltip(move |w, cx| Tooltip::new(info.clone()).build(w, cx))
            })
        };
    let times = if width < 500. {
        col().gap(px(5.))
    } else {
        flow().gap(px(9.)).justify_between().flex_wrap()
    };
    col().gap(px(10.)).child(traffic(quota, p)).child(
        times
            .child(field(
                "last-refresh",
                Icon::History,
                t("Last successful refresh"),
                last,
                missing,
                p.dim,
            ))
            .child(field(
                "next-refresh",
                Icon::Refresh,
                if source.interval == 0 {
                    t("Auto-refresh")
                } else {
                    t("Next auto-refresh")
                },
                next,
                fallback,
                p.dim,
            ))
            .child(field(
                "expiry",
                if soon { Icon::Warning } else { Icon::Clock },
                if expired { t("Expired") } else { t("Expires") },
                expiry,
                t("Unknown"),
                if expired {
                    p.red
                } else if soon {
                    p.amber
                } else {
                    p.dim
                },
            )),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[::core::prelude::v1::test]
    fn deadlines_never_show_zero_time_while_still_valid() {
        let now = 1_700_000_000;
        for (at, label) in [
            (now - 59, "Just now"),
            (now - 60, "1 min ago"),
            (now - 3600, "1 h ago"),
            (now - 86_400, "1 d ago"),
            (now + 1, "in 1 min"),
            (now + 3599, "in 60 min"),
            (now + 3600, "in 1 h"),
            (now + 86400, "in 1 d"),
            (now + 86_401, "in 2 d"),
        ] {
            assert_eq!(relative_time(at, now), label);
        }
        assert!(date(0).is_none() && date(u64::MAX).is_none());
    }

    #[::core::prelude::v1::test]
    fn subscription_amounts_preserve_large_fractional_quotas() {
        assert_eq!(allowance(0), "0 B");
        assert_eq!(allowance(200 << 30), "200 GB");
        assert_eq!(allowance((200 << 30) - 704 * (1u64 << 30) / 10), "129.6 GB");
        assert_eq!(allowance(u64::MAX), "16.0 EB");
    }
}
