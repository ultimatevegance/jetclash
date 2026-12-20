use super::super::view::{note, panel};
use super::*;
use gpui_kit::base::TestSupportExt;
use jetclash::rules::{
    coverage::Coverage,
    impact::{Match, Observation, Routes, Target},
};

fn membership(value: Membership) -> &'static str {
    match value {
        Membership::Added => t("新纳入", "Added"),
        Membership::Removed => t("已移出", "Removed"),
        Membership::Retained => t("仍在名单", "Still listed"),
        Membership::Outside => t("不在名单", "Outside list"),
        Membership::Unknown => t("未知", "Unknown"),
    }
}

fn outcome(value: Outcome) -> &'static str {
    match value {
        Outcome::Changed => t("路径已变", "Route changed"),
        Outcome::Same => t("路径未变", "Same route"),
        Outcome::Mixed => t("多种路径", "Mixed routes"),
        Outcome::OldOnly => t("仅旧连接", "Old only"),
        Outcome::NoNew => t("未见新连接", "No new connections"),
        Outcome::Unknown => t("未知", "Unknown"),
    }
}

fn matched(value: Match) -> &'static str {
    match value {
        Match::ThisList => t("命中本规则集", "Matched this list"),
        Match::OtherRule => t("命中其他规则", "Matched other rules"),
        Match::Mixed => t("两者均命中", "Matched both"),
        Match::Unknown => t("未知", "Unknown"),
    }
}

fn coverage(value: Option<&Coverage>) -> &str {
    match value {
        Some(Coverage::Hit(entry)) => entry,
        Some(Coverage::Miss) => t("不在名单", "Outside list"),
        Some(Coverage::Unknown) => t("未知", "Unknown"),
        None => t("此前未启用", "Previously inactive"),
    }
}

fn clock(time: jiff::Timestamp) -> String {
    timestamp(time.as_second().max(0) as u64, "%H:%M:%S")
}

impl Filter {
    fn label(self) -> &'static str {
        match self {
            Self::All => t("全部", "All"),
            Self::Membership(v) => membership(v),
            Self::Route(v) => outcome(v),
        }
    }

    fn color(self, p: Palette) -> Rgba {
        match self {
            Self::Membership(Membership::Added) | Self::Route(Outcome::Changed) => p.blue,
            Self::Membership(Membership::Removed) | Self::Route(Outcome::Mixed) => p.amber,
            Self::Membership(Membership::Retained) | Self::Route(Outcome::Same) => p.green,
            _ => p.dim,
        }
    }

    fn choices(counts: &Counts) -> Vec<(Self, usize)> {
        let mut choices = vec![(Self::All, counts.targets)];
        if counts.checked {
            choices.extend([
                (Self::Route(Outcome::Changed), counts.changed),
                (Self::Route(Outcome::Same), counts.same),
                (Self::Route(Outcome::Mixed), counts.mixed),
                (Self::Route(Outcome::OldOnly), counts.old_only),
                (Self::Route(Outcome::NoNew), counts.no_new),
                (Self::Route(Outcome::Unknown), counts.incomplete),
            ]);
        } else {
            choices.extend([
                (Self::Membership(Membership::Added), counts.added),
                (Self::Membership(Membership::Removed), counts.removed),
                (Self::Membership(Membership::Retained), counts.retained),
                (Self::Membership(Membership::Outside), counts.outside),
                (Self::Membership(Membership::Unknown), counts.unknown),
            ]);
        }
        choices.retain(|(filter, n)| *filter == Self::All || *n != 0);
        choices
    }
}

fn classify(target: &Target, after: Option<&Observation>) -> Filter {
    match after {
        Some(row) => Filter::Route(target.outcome(row)),
        None => Filter::Membership(target.membership()),
    }
}

impl Review {
    pub(in crate::ui::inspect::library) fn render(
        &self,
        app: &JetClash,
        width: f32,
        p: Palette,
        cx: &Context<JetClash>,
    ) -> Div {
        let candidate = self.proposal.candidate();
        let applied = self.result().and_then(|r| r.applied_at());
        let name = info(candidate.source()).1;
        let busy = self.requests.reading();
        let back = if busy {
            t("取消", "Cancel")
        } else if applied.is_some() && self.detail.is_none() {
            t("完成", "Done")
        } else {
            t("返回", "Back")
        };
        let bar = toolbar()
            .child(
                action(
                    "impact-back",
                    back,
                    Some(if i18n::rtl() { Icon::Right } else { Icon::Left }),
                    false,
                    p,
                )
                .track_focus(&self.focus)
                .on_click(cx.listener(|app, _, w, cx| {
                    app.back_rule_view(w, cx);
                    app.focus.focus(w, cx);
                    cx.notify();
                })),
            )
            .child(
                headline(
                    format!("{} · {name}", t("规则集对比", "Rule list comparison")),
                    p,
                )
                .min_w_0()
                .flex_1()
                .truncate()
                .when(i18n::rtl(), |s| s.text_right()),
            )
            .when(self.verified.is_some() && self.requests.ready(), |s| {
                s.child(
                    action(
                        "impact-copy",
                        t("仅复制统计", "Copy counts only"),
                        Some(Icon::Copy),
                        false,
                        p,
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        if let Some(page) = &app.inspect.library.impact
                            && let Some(data) = &page.verified
                            && page.current(&app.state, &app.core)
                            && page.requests.ready()
                        {
                            app.copy(data.counts.report(), cx);
                        }
                    })),
                )
            });
        let mut page = surface().child(bar);
        if busy {
            return page.child(
                center()
                    .flex_1()
                    .gap(px(8.))
                    .child(icon(Icon::Connections, 20., p.blue))
                    .child(text(
                        t("正在核对活动连接…", "Checking active connections…"),
                        14.,
                        p.dim,
                    )),
            );
        }
        if let Some(error) = &self.requests.error {
            page = page.child(sheet(p).child(note(error.clone(), p).text_color(p.red).m(px(16.))));
        } else if let Some(data) = &self.verified {
            if let Some(detail) = &self.detail {
                return page.child(detail.render(data, p, cx));
            }
            let baseline = data.result.baseline();
            let times = format!(
                "{}  {}   ·   {}  {}",
                t("变更前", "Before"),
                clock(baseline.captured),
                t("活动连接", "Active connections"),
                data.counts.connections,
            );
            let meta = toolbar()
                .child(
                    badge(candidate.target.clone(), p.blue, p)
                        .max_w(px(width * 0.3))
                        .overflow_hidden(),
                )
                .child(note(times, p))
                .when_some(applied, |s, time| {
                    s.child(note(
                        format!("{}  {}", t("已应用", "Applied"), clock(time)),
                        p,
                    ))
                })
                .when_some(data.result.observations(), |s, (time, _)| {
                    s.child(note(
                        format!(
                            "{}  {}   ·   {}  {}",
                            t("复核时间", "Checked at"),
                            clock(time),
                            t("新连接", "New connections"),
                            data.counts.new
                        ),
                        p,
                    ))
                });
            let explanation = if applied.is_none() {
                if candidate.source().behavior == Behavior::Cidr {
                    t(
                        "仅比对连接记录中的 IP，不查询 DNS。IP 可能在选定路径后才获得；匹配规则时未必可用。",
                        "Only recorded IPs are compared. No DNS lookups. An IP learned after routing may have been unavailable to the rule.",
                    )
                } else {
                    t(
                        "仅离线比对名单。实际命中取决于规则顺序和匹配时已知的信息。不会发起请求或查询 DNS。",
                        "Offline list membership only. Matching depends on rule order and available data. No probes or DNS lookups.",
                    )
                }
            } else {
                t(
                    "请在原应用中新建连接后复核。仅比较应用后开始记录的活动连接。离开此页会结束对比和本次撤销。",
                    "Reconnect in the original app, then check. Only active connections recorded after Apply count. Leaving ends comparison and undo.",
                )
            };
            page = page.child(meta).child(note(explanation, p));
            if data.counts.connections == 0 {
                page = page.child(sheet(p).child(empty(
                    Icon::Connections,
                    t("暂无活动连接", "No active connections"),
                    t(
                        "先产生需要检查的流量，再重新对比。",
                        "Start the traffic you want to check, then compare again.",
                    ),
                    p,
                )));
            } else {
                page = page
                    .child(self.filters(&data.counts, p, cx))
                    .child(self.targets(app, data, p, cx));
            }
        }
        let bottom = toolbar()
            .when(applied.is_some(), |s| {
                s.child(
                    action(
                        "impact-undo",
                        t("撤销本次变更", "Undo this change"),
                        Some(Icon::History),
                        false,
                        p,
                    )
                    .on_click(cx.listener(|app, _, w, cx| app.undo_impact(w, cx))),
                )
            })
            .child(spacer())
            .child(
                action(
                    "impact-read",
                    if applied.is_some() {
                        t("复核新连接", "Check new connections")
                    } else {
                        t("重新对比", "Compare again")
                    },
                    Some(Icon::Refresh),
                    applied.is_some() || self.verified.is_none() || self.requests.error.is_some(),
                    p,
                )
                .on_click(cx.listener(|app, _, _, cx| app.read_impact(cx))),
            )
            .when(
                applied.is_none()
                    && self.requests.ready()
                    && self
                        .verified
                        .as_ref()
                        .is_some_and(|d| d.counts.connections > 0),
                |s| {
                    s.child(
                        action(
                            "impact-apply",
                            t("预览并应用", "Review & apply"),
                            Some(Icon::Check),
                            true,
                            p,
                        )
                        .on_click(cx.listener(|app, _, w, cx| {
                            app.confirm_rule_change(Change::Apply, w, cx)
                        })),
                    )
                },
            );
        page.child(bottom)
    }

    fn filters(&self, counts: &Counts, p: Palette, cx: &Context<JetClash>) -> Div {
        toolbar().children(Filter::choices(counts).into_iter().enumerate().map(
            |(i, (filter, n))| {
                let label = format!("{}  {n}", filter.label());
                let active = self.filter == filter;
                p.hit(("impact-filter", i), label.clone())
                    .aria_selected(active)
                    .rounded(px(p.radius.pill))
                    .when(active, |s| s.bg(p.nav.background))
                    .when(!active, |s| s.hover(move |s| s.bg(p.hover)))
                    .h(px(30.))
                    .px(px(10.))
                    .flex_shrink_0()
                    .child(strong(
                        label,
                        13.,
                        if active { p.nav.foreground } else { p.dim },
                    ))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if let Some(page) = &mut app.inspect.library.impact {
                            page.filter = filter;
                            cx.notify();
                        }
                    }))
            },
        ))
    }

    fn targets(&self, app: &JetClash, data: &Evidence, p: Palette, cx: &Context<JetClash>) -> Div {
        let result = &data.result;
        let matcher = app.matcher(cx);
        let after = result.observations().map(|(_, rows)| rows);
        let indices: Vec<_> = result
            .baseline()
            .targets
            .iter()
            .enumerate()
            .filter_map(|(i, t)| {
                if self.filter != Filter::All
                    && self.filter != classify(t, after.map(|rows| &rows[i]))
                {
                    return None;
                }
                (matches!(matcher, Matcher::All)
                    || t.endpoint().is_some_and(|s| matcher.matches(&s))
                    || t.process().is_some_and(|s| matcher.matches(s))
                    || [&t.candidate]
                        .into_iter()
                        .chain(t.before.as_ref())
                        .any(|v| matches!(v, Coverage::Hit(s) if matcher.matches(s))))
                .then_some(i)
            })
            .collect();
        if indices.is_empty() {
            return sheet(p).child(empty(
                Icon::Search,
                t("没有匹配的连接", "No matching connections"),
                t(
                    "试试其他分类或搜索词。",
                    "Try another category or search term.",
                ),
                p,
            ));
        }
        let result = result.clone();
        let rows = uniform_list(
            "impact-targets",
            indices.len(),
            cx.processor(move |_, range: std::ops::Range<usize>, _, cx| {
                range
                    .map(|i| target_row(&result, indices[i], p, cx))
                    .collect()
            }),
        )
        .flex_1()
        .min_h_0();
        sheet(p).child(rows)
    }
}

fn target_row(result: &RuleImpact, i: usize, p: Palette, cx: &Context<JetClash>) -> Button {
    let target = &result.baseline().targets[i];
    let after = result.observations().map(|(_, rows)| &rows[i]);
    let status = classify(target, after);
    let endpoint = target
        .endpoint()
        .unwrap_or_else(|| t("未知", "Unknown").into());
    let mut description = vec![format!(
        "{} × {}",
        t("变更前", "Before"),
        target.routes.total()
    )];
    if let Some(process) = target.process() {
        description.push(process.to_owned());
    }
    if let Some(row) = after {
        description.push(membership(target.membership()).to_owned());
        if row.new.total() > 0 {
            description.push(format!(
                "{} × {}",
                matched(result.baseline().matched(row)),
                row.new.total()
            ));
        }
    } else if let Coverage::Hit(entry) = &target.candidate {
        description.push(entry.clone());
    }
    let description = description.join("  ·  ");
    let label = format!("{endpoint} · {} · {description}", status.label());
    p.hit(("impact-target", i), label)
        .w_full()
        .h(px(62.))
        .px(px(14.))
        .gap(px(10.))
        .when(i18n::rtl(), |s| s.flex_row_reverse())
        .border_b_1()
        .border_color(p.line)
        .hover(move |s| s.bg(p.soft))
        .child(
            col()
                .flex_1()
                .min_w_0()
                .gap(px(3.))
                .child(title(endpoint, p))
                .child(
                    text(description, 12., p.muted)
                        .truncate()
                        .when(i18n::rtl(), |s| s.text_right()),
                ),
        )
        .child(badge(status.label(), status.color(p), p))
        .child(icon(
            if i18n::rtl() { Icon::Left } else { Icon::Right },
            16.,
            p.dim,
        ))
        .on_click(cx.listener(move |app, _, w, cx| {
            if let Some(page) = &mut app.inspect.library.impact {
                page.detail = Some(Detail {
                    index: i,
                    ..Detail::default()
                });
                page.focus.focus(w, cx);
                cx.notify();
            }
        }))
}

fn field(key: &'static str, value: impl Into<SharedString>, p: Palette) -> Div {
    flow()
        .items_start()
        .gap(px(12.))
        .flex_shrink_0()
        .child(
            text(key, 13., p.muted)
                .w(px(145.))
                .flex_shrink_0()
                .whitespace_normal()
                .when(i18n::rtl(), |s| s.text_right()),
        )
        .child(
            text(value, 14., p.ink)
                .flex_1()
                .min_w_0()
                .whitespace_normal()
                .when(i18n::rtl(), |s| s.text_right()),
        )
}

// Only a single, fully observed path on each side can explain a change.
// Leave mixed/unknown results to the individual route pages below.
fn differences(target: &Target, row: &Observation) -> Option<String> {
    if target.outcome(row) != Outcome::Changed {
        return None;
    }
    let before = target.routes.counts.keys().next()?;
    let after = row.new.counts.keys().next()?;
    let mut fields = Vec::with_capacity(4);
    if before.rule != after.rule {
        fields.push(t("规则", "Rule"));
    }
    if before.payload != after.payload || before.payload_hidden() != after.payload_hidden() {
        fields.push(t("规则内容", "Rule payload"));
    } else if target.hidden_payload_changed(row) {
        fields.push(t("隐藏的规则内容已变更", "Hidden rule payload changed"));
    }
    if before.chain != after.chain {
        fields.push(t("代理链", "Chain"));
    }
    if before.providers != after.providers {
        fields.push(t("代理提供器", "Proxy providers"));
    }
    Some(fields.join(" · "))
}

impl Detail {
    fn render(&self, data: &Evidence, p: Palette, cx: &Context<JetClash>) -> Stateful<Div> {
        let result = &data.result;
        let target = &result.baseline().targets[self.index];
        let after = result.observations().map(|(_, rows)| &rows[self.index]);
        let status = classify(target, after);
        let endpoint = target
            .endpoint()
            .unwrap_or_else(|| t("未知", "Unknown").into());
        let meta = panel(p)
            .child(
                flow()
                    .gap(px(10.))
                    .child(
                        headline(endpoint, p)
                            .flex_1()
                            .min_w_0()
                            .whitespace_normal()
                            .when(i18n::rtl(), |s| s.text_right()),
                    )
                    .child(badge(status.label(), status.color(p), p)),
            )
            .child(field(
                t("进程", "Process"),
                target.process().unwrap_or(t("未知", "Unknown")).to_owned(),
                p,
            ))
            .when_some(target.context(), |s, details| {
                s.child(field(t("来源", "Source"), details, p))
            })
            .child(divider(p))
            .child(field(
                t("原名单", "Previous list"),
                coverage(target.before.as_ref()).to_owned(),
                p,
            ))
            .child(field(
                t("候选名单", "Candidate list"),
                coverage(Some(&target.candidate)).to_owned(),
                p,
            ))
            .when_some(after, |s, row| {
                s.child(field(
                    t("命中规则", "Rule match"),
                    matched(result.baseline().matched(row)),
                    p,
                ))
                .when_some(differences(target, row), |s, changes| {
                    s.child(
                        field(t("路径已变", "Route changed"), changes.clone(), p)
                            .id("impact-differences")
                            .test_support()
                            .role(Role::Group)
                            .aria_label(changes),
                    )
                })
                .child(field(
                    t("旧连接", "Old connections"),
                    row.old.to_string(),
                    p,
                ))
                .when(row.uncertain > 0, |s| {
                    s.child(field(t("未知", "Unknown"), row.uncertain.to_string(), p))
                })
            });
        scroll(("impact-detail", self.index)).child(meta)
            .child(self.routes(0, &target.routes, p, cx))
            .when_some(after, |s, row| s.child(self.routes(1, &row.new, p, cx)))
            .child(note(
                t(
                    "快照可能漏掉短连接。记录开始前可能已选好路径，自动选组也会改变路径。对比无法证明可达性或变更原因。",
                    "Snapshots can miss short connections. A route may be chosen before recording starts or change automatically. This comparison cannot prove reachability or cause."
                ), p,
            ).flex_shrink_0())
    }

    fn routes(&self, side: usize, routes: &Routes, p: Palette, cx: &Context<JetClash>) -> Div {
        let count = routes.counts.len();
        let page = self.pages[side].min(count.saturating_sub(1));
        let heading = if side == 0 {
            t("变更前", "Before")
        } else {
            t("新连接", "New connections")
        };
        let tool_for = |forward: bool| {
            let icon = if forward != i18n::rtl() {
                Icon::Right
            } else {
                Icon::Left
            };
            let label = if forward {
                t("下一条路径", "Next route")
            } else {
                t("上一条路径", "Previous route")
            };
            tool(("impact-page", side * 2 + forward as usize), label, icon, p).on_click(
                cx.listener(move |app, _, _, cx| {
                    if let Some(detail) = app
                        .inspect
                        .library
                        .impact
                        .as_mut()
                        .and_then(|r| r.detail.as_mut())
                    {
                        detail.pages[side] = if forward {
                            page + 1
                        } else {
                            page.saturating_sub(1)
                        };
                        cx.notify();
                    }
                }),
            )
        };
        let mut section = panel(p)
            .child(
                toolbar()
                    .child(strong(
                        format!("{heading}  ·  {}", routes.total()),
                        14.,
                        p.ink,
                    ))
                    .child(spacer())
                    .when(count > 1, |s| {
                        s.when(page > 0, |s| s.child(tool_for(false)))
                            .child(text(format!("{} / {count}", page + 1), 13., p.dim))
                            .when(page + 1 < count, |s| s.child(tool_for(true)))
                    }),
            )
            .when(routes.missing > 0, |s| {
                s.child(note(
                    format!(
                        "{}: {}",
                        t("路径信息不完整", "Incomplete route data"),
                        routes.missing
                    ),
                    p,
                ))
            });
        if let Some((route, n)) = routes.counts.iter().nth(page) {
            let label = format!("{} × {n}", route.rule);
            let chain = route
                .chain
                .iter()
                .rev()
                .enumerate()
                .map(|(i, hop)| format!("{}. {hop}", i + 1))
                .collect::<Vec<_>>()
                .join("\n");
            let providers = route
                .providers
                .iter()
                .rev()
                .enumerate()
                .filter(|(_, s)| !s.is_empty())
                .map(|(i, s)| format!("{}. {s}", i + 1))
                .collect::<Vec<_>>()
                .join("\n");
            section = section
                .child(field(t("规则", "Rule"), label, p))
                .when(route.payload_hidden() || !route.payload.is_empty(), |s| {
                    let payload = if route.payload_hidden() {
                        t("已隐藏敏感规则内容", "Sensitive rule payload hidden").to_owned()
                    } else {
                        route.payload.clone()
                    };
                    s.child(
                        field(t("规则内容", "Rule payload"), payload.clone(), p)
                            .id(("impact-payload", side))
                            .test_support()
                            .role(Role::Group)
                            .aria_label(payload),
                    )
                })
                .child(
                    field(t("代理链", "Chain"), chain.clone(), p)
                        .id(("impact-chain", side))
                        .test_support()
                        .role(Role::Group)
                        .aria_label(chain),
                )
                .when(!providers.is_empty(), |s| {
                    s.child(field(t("代理提供器", "Proxy providers"), providers, p))
                });
        }
        section
    }
}
