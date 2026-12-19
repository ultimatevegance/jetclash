use super::status::{Quota, Schedule, percent, schedule};
use super::*;
use jetclash::data::{Source, now};

pub(super) fn date(at: u64) -> Option<String> {
    (1..=jiff::Timestamp::MAX.as_second() as u64)
        .contains(&at)
        .then(|| timestamp(at, "%Y-%m-%d %H:%M"))
}

pub(super) fn refresh(
    target: Option<(usize, Uuid)>,
    busy: bool,
    failed: bool,
    p: Palette,
    cx: &Context<JetClash>,
) -> AnyElement {
    if busy {
        return flow()
            .h(px(36.))
            .px(px(14.))
            .gap(px(7.))
            .rounded(px(p.radius.pill))
            .bg(p.soft)
            .child(icon(Icon::Clock, 16., p.dim))
            .child(text(t("刷新中…", "Refreshing…"), 13., p.dim).whitespace_nowrap())
            .into_any_element();
    }
    let Some((index, id)) = target else {
        return action(
            "update-all",
            t("全部刷新", "Refresh all"),
            Some(Icon::Refresh),
            true,
            p,
        )
        .on_click(cx.listener(|app, _, _, cx| app.refresh_profiles(None, cx)))
        .into_any_element();
    };
    let (label, color) = if failed {
        (t("重试", "Retry"), p.red)
    } else {
        (t("刷新", "Refresh"), p.blue)
    };
    motion::feedback(
        p.hit(("update", index), label),
        if failed { color.alpha(0.1) } else { p.tint },
        color.alpha(0.18),
        p,
    )
    .h(px(36.))
    .px(px(14.))
    .gap(px(7.))
    .flex_shrink_0()
    .rounded(px(p.radius.pill))
    .when(i18n::rtl(), |s| s.flex_row_reverse())
    .child(icon(Icon::Refresh, 16., color))
    .child(
        text(label, 14., color)
            .font_weight(FontWeight::MEDIUM)
            .whitespace_nowrap(),
    )
    .on_click(cx.listener(move |app, _, _, cx| app.refresh_profiles(Some(id), cx)))
    .into_any_element()
}

fn traffic(quota: Quota, p: Palette) -> Div {
    let (used, total) = match quota {
        Quota::Unknown => return text(t("流量信息未知", "Usage unavailable"), 13., p.dim),
        Quota::Used(used) => {
            return flow()
                .flex_wrap()
                .gap(px(7.))
                .child(strong(
                    format!("{} {}", t("已用", "Used"), bytes(used)),
                    13.,
                    p.ink,
                ))
                .child(text(t("总额未知", "Limit unknown"), 13., p.dim));
        }
        Quota::Metered { used, total } => (used, total),
    };
    let ratio = used as f64 / total as f64;
    let accent = if used >= total {
        p.red
    } else if ratio >= 0.9 {
        p.amber
    } else {
        p.blue
    };
    let usage = if used == 0 { "0 B".into() } else { bytes(used) };
    col()
        .gap(px(6.))
        .child(
            flow()
                .flex_wrap()
                .gap(px(6.))
                .child(text(t("已用", "Used"), 13., p.dim))
                .child(strong(usage, 13., p.ink))
                .child(text(format!("/ {}", bytes(total)), 13., p.dim))
                .child(spacer())
                .when(used > total, |s| {
                    s.child(text(t("已超额", "Over limit"), 12., p.red))
                })
                .child(strong(percent(used, total), 13., accent)),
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
    let unknown = || t("未知", "Unknown").to_owned();
    let expiry = usage.and_then(|u| u.expire);
    let expired = expiry.is_some_and(|at| at > 0 && at <= time);
    let last = match profile.last_refresh() {
        None | Some(0) => t("尚未刷新", "Never refreshed").to_owned(),
        Some(at) => date(at).unwrap_or_else(unknown),
    };
    let next = match schedule(source.interval, profile.next_refresh(), failed, time) {
        Schedule::Manual if source.paused_interval.is_some() => t("已暂停", "Paused").into(),
        Schedule::Manual => t("手动", "Manual").into(),
        Schedule::Due => t("待刷新", "Due").into(),
        Schedule::At(at) => date(at).unwrap_or_else(unknown),
    };
    let field = |glyph, label: Label, value: String, color| {
        let heading = flow()
            .gap(px(5.))
            .child(icon(glyph, 15., color))
            .child(text(label, 12., color));
        let value = text(value, 12.5, color).whitespace_nowrap();
        if width >= 820. || width < 500. {
            flow().gap(px(6.)).flex_wrap().child(heading).child(value)
        } else {
            col()
                .gap(px(2.))
                .when(i18n::rtl(), |s| s.items_end())
                .child(heading)
                .child(value)
        }
    };
    let times = if width < 500. {
        col().gap(px(5.))
    } else {
        flow().gap(px(9.)).justify_between().flex_wrap()
    };
    col().gap(px(10.)).child(traffic(quota, p)).child(
        times
            .child(field(
                Icon::History,
                t("最近成功刷新", "Last successful refresh"),
                last,
                p.dim,
            ))
            .child(field(
                Icon::Refresh,
                t("下次自动刷新", "Next auto-refresh"),
                next,
                p.dim,
            ))
            .child(field(
                if expired { Icon::Warning } else { Icon::Clock },
                if expired {
                    t("已到期", "Expired")
                } else {
                    t("到期", "Expires")
                },
                expiry.and_then(date).unwrap_or_else(unknown),
                if expired { p.red } else { p.dim },
            )),
    )
}
