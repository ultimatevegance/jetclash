use super::*;
use gpui_kit::component::tooltip::Tooltip;

pub(super) fn note(value: impl Into<SharedString>, p: Palette) -> Div {
    text(value, 13., p.dim)
        .min_w_0()
        .whitespace_normal()
        .when(i18n::rtl(), |s| s.text_right())
}

pub(super) fn panel(p: Palette) -> Div {
    card(p).flex_shrink_0().p(px(16.)).gap(px(12.))
}

fn source_row(
    source: &'static Source,
    binding: Option<&Binding>,
    width: f32,
    p: Palette,
    cx: &Context<JetClash>,
) -> Button {
    let (category, name) = info(source);
    let label = format!(
        "{} · {}",
        source.publisher.repository(),
        source.behavior.name()
    );
    let next = if i18n::rtl() { Icon::Left } else { Icon::Right };
    let icon = match source.id {
        "telegram" | "telegram-ip" => Icon::Chat,
        "youtube" => Icon::Video,
        "spotify" => Icon::Music,
        "lan" | "private" => Icon::Network,
        _ => category.icon(),
    };
    p.hit(format!("library-{}", source.id), name)
        .when(i18n::rtl(), |s| s.flex_row_reverse())
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .h(px(68.))
        .gap(px(12.))
        .px(px(14.))
        .rounded(px(p.radius.row))
        .hover(move |s| s.bg(p.soft))
        .child(icon_plate(
            icon,
            if binding.is_some() { p.blue } else { p.ink },
            p,
        ))
        .child(
            col()
                .flex_1()
                .min_w_0()
                .gap(px(3.))
                .child(title(name, p))
                .child(
                    text(label, 12., p.muted)
                        .truncate()
                        .when(i18n::rtl(), |s| s.text_right()),
                ),
        )
        .when_some(binding, |s, b| {
            s.when(width > 700., |s| {
                s.child(
                    col()
                        .min_w_0()
                        .max_w(px(width * 0.32))
                        .gap(px(2.))
                        .child(title(b.target.clone(), p).text_right())
                        .child(
                            text(
                                format!(
                                    "{} {} · {}",
                                    b.snapshot.count(),
                                    t("条规则", "rules"),
                                    timestamp(b.snapshot.downloaded(), "%m-%d %H:%M")
                                ),
                                12.,
                                p.muted,
                            )
                            .text_right()
                            .truncate(),
                        ),
                )
            })
            .child(if b.enabled {
                badge(t("已启用", "Enabled"), p.green, p)
            } else {
                badge(t("已停用", "Disabled"), p.dim, p)
            })
        })
        .child(super::icon(
            if binding.is_some() { next } else { Icon::Plus },
            16.,
            p.dim,
        ))
        .on_click(cx.listener(move |app, _, w, cx| app.open_rule_source(source, w, cx)))
}

impl JetClash {
    pub(in crate::ui::inspect) fn library_page(
        &self,
        p: Palette,
        width: f32,
        cx: &Context<Self>,
    ) -> Div {
        let library = &self.inspect.library;
        if let Some(review) = &library.impact {
            return review.render(self, width, p, cx);
        }
        if let Some(edit) = &library.edit {
            return self.rule_detail(edit, p, cx);
        }
        let matcher = self.matcher(cx);
        let rows = CATALOG
            .iter()
            .filter_map(|source| {
                let (category, label) = info(source);
                let binding = installed(&self.state, source);
                if !match library.category {
                    Category::All => true,
                    Category::Added => binding.is_some(),
                    c => category == c,
                } {
                    return None;
                }
                let found = [
                    label,
                    source.file,
                    source.id,
                    source.publisher.repository(),
                    category.label(),
                    source.behavior.name(),
                    binding.map_or("", |b| b.target.as_str()),
                ]
                .iter()
                .any(|v| matcher.matches(v));
                found.then_some((source, binding))
            })
            .collect::<Vec<_>>();
        let tab = toolbar()
            .child(self.rule_tabs(p, cx))
            .child(count(rows.len(), CATALOG.len(), p))
            .child(spacer())
            .child(
                text(profiles::display_name(self.state.active()), 13., p.dim)
                    .min_w_0()
                    .max_w(px(width * 0.35))
                    .truncate(),
            );
        let filter = toolbar().children(Category::ALL.map(|category| {
            let active = library.category == category;
            let label = category.label();
            p.hit(("library-category", category as usize), label)
                .aria_selected(active)
                .rounded(px(p.radius.pill))
                .px(px(11.))
                .h(px(30.))
                .flex_shrink_0()
                .when(active, |s| s.bg(p.nav.background))
                .when(!active, |s| s.hover(move |s| s.bg(p.hover)))
                .child(
                    text(label, 13., if active { p.nav.foreground } else { p.dim })
                        .font_weight(FontWeight::MEDIUM),
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.inspect.library.category = category;
                    cx.notify();
                }))
        }));
        let list = scroll(("rule-catalog", library.category as usize))
            .gap_0()
            .p(px(4.))
            .children(rows.iter().enumerate().map(|(i, &(source, binding))| {
                col()
                    .flex_shrink_0()
                    .when(i > 0, |s| s.child(divider(p)))
                    .child(source_row(source, binding, width, p, cx))
            }));
        surface().child(tab).child(filter)
            .child(note(t("选择开源规则集，预览后添加到当前配置。订阅更新时会保留这些规则。", "Preview an open-source list and add it to this profile. Your rules survive subscription updates."), p))
            .child(sheet(p).when(rows.is_empty(), |s| s.child(empty(Icon::Database,
                t("没有匹配的规则集", "No matching rule sets"),
                t("试试其他分类或搜索词。", "Try another category or search term."), p)))
                .when(!rows.is_empty(), |s| s.child(list)))
    }

    fn rule_detail(&self, edit: &Edit, p: Palette, cx: &Context<Self>) -> Div {
        let source = edit.source;
        let saved = installed(&self.state, source);
        let (category, name) = info(source);
        let bar = toolbar()
            .child(
                action(
                    "library-back",
                    t("返回", "Back"),
                    Some(if i18n::rtl() { Icon::Right } else { Icon::Left }),
                    false,
                    p,
                )
                .on_click(cx.listener(|app, _, w, cx| {
                    app.inspect.back_to_library();
                    app.focus.focus(w, cx);
                    cx.notify();
                })),
            )
            .child(
                headline(name, p)
                    .min_w_0()
                    .flex_1()
                    .truncate()
                    .when(i18n::rtl(), |s| s.text_right()),
            )
            .when_some(saved.filter(|_| edit.transfer.is_none()), |s, old| {
                s.when(old.enabled, |s| {
                    s.child(
                        action(
                            "library-disable",
                            t("停用", "Disable"),
                            Some(Icon::Pause),
                            false,
                            p,
                        )
                        .on_click(cx.listener(|app, _, w, cx| {
                            app.confirm_rule_change(Change::Disable, w, cx)
                        })),
                    )
                })
                .child(
                    tool("library-remove", t("移除", "Remove"), Icon::Trash, p).on_click(
                        cx.listener(|app, _, w, cx| app.confirm_rule_change(Change::Remove, w, cx)),
                    ),
                )
            });
        let meta = panel(p)
            .child(flow().gap(px(10.))
                .child(icon_plate(category.icon(), p.blue, p))
                .child(col().flex_1().min_w_0()
                    .child(title(source.publisher.repository(), p))
                    .child(text(format!("{} · {} · {}", source.file, source.behavior.name(), source.upstream_format()), 12., p.muted)
                        .truncate().when(i18n::rtl(), |s| s.text_right())))
                .child(link("library-license", source.publisher.license_name(), p)
                    .on_click(move |_, _, cx| if !driven() { cx.open_url(&source.publisher.license()) }))
                .child(tool("library-source", t("查看来源", "View source"), Icon::External, p)
                    .on_click(move |_, _, cx| if !driven() { cx.open_url(&source.url()) })))
            .child(note(t("下载前请查看项目许可及上游使用条款。第三方规则可能误判。", "Review the project license and upstream terms before downloading. Third-party rules can produce false matches."), p))
            .when(source.id == "threats", |s| s.child(note(t(
                "仅匹配列出的完整域名，不包含其子域名。", "Matches listed domains exactly. Subdomains are excluded."), p)))
            .when(source.behavior == Behavior::Cidr, |s| s.child(note(t(
                "使用 no-resolve，仅匹配已知 IP 地址。", "Uses no-resolve to match only known IP addresses."), p)))
            .when(source.behavior == Behavior::Process, |s| s.child(note(t(
                "仅当内核能够识别进程名称时生效。", "Requires a process name from the core."), p)))
            .child(divider(p))
            .child(self.rule_download_bar(edit, p, cx))
            .when_some(edit.error.as_ref(), |s, error| s.child(note(error.clone(), p).text_color(p.red)));
        let mut page = scroll("rule-library-editor").child(meta);
        if let Some(snapshot) = edit.loaded(&self.state) {
            page = page.child(preview(snapshot, saved, edit.preview.is_some(), p, cx));
        }
        if let Some(layout) = &edit.layout {
            if layout.conflicts.contains(source.id) {
                page = page.child(
                    note(
                        t(
                            "配置中已有同名规则集，请先解决重名。",
                            "Resolve the provider name conflict in this profile first.",
                        ),
                        p,
                    )
                    .text_color(p.red),
                );
            } else {
                page = page.child(self.rule_policy(edit, layout, p, cx));
            }
        } else if edit.parsing.is_none() {
            page = page.child(
                note(
                    t(
                        "无法读取当前配置，请检查 YAML 和增强设置。",
                        "Cannot read this profile. Check its YAML and enhancements.",
                    ),
                    p,
                )
                .text_color(p.red),
            );
        }
        let ready = edit.loaded(&self.state).is_some()
            && edit.transfer.is_none()
            && edit.layout.as_ref().is_some_and(|layout| {
                layout.groups.contains(&edit.target) && !layout.conflicts.contains(source.id)
            });
        let bottom = toolbar()
            .child(
                text(profiles::display_name(self.state.active()), 13., p.dim)
                    .min_w_0()
                    .flex_1()
                    .truncate(),
            )
            .when(
                ready
                    && self.core.usable_port().is_some()
                    && self.state.network.mode == Mode::Rule
                    && edit
                        .bindings(&self.state, Change::Apply)
                        .is_some_and(|rows| {
                            jetclash::worker::RuleChange::changes(&self.state, &rows)
                        }),
                |s| {
                    s.child(
                        action(
                            "library-compare",
                            t("对比活动连接", "Compare connections"),
                            Some(Icon::Split),
                            false,
                            p,
                        )
                        .on_click(cx.listener(|app, _, w, cx| app.start_impact(w, cx))),
                    )
                },
            )
            .when(ready, |s| {
                s.child(
                    action(
                        "library-apply",
                        t("预览并应用", "Review & apply"),
                        Some(Icon::Check),
                        true,
                        p,
                    )
                    .on_click(
                        cx.listener(|app, _, w, cx| app.confirm_rule_change(Change::Apply, w, cx)),
                    ),
                )
            })
            .when(!ready, |s| {
                s.child(
                    text(
                        if edit.loaded(&self.state).is_none() {
                            t("先下载规则集", "Download a list first")
                        } else if edit.transfer.is_some() {
                            t("下载中", "Downloading")
                        } else {
                            t("请选择策略", "Choose a policy")
                        },
                        13.,
                        p.muted,
                    )
                    .min_w_0()
                    .truncate(),
                )
            });
        surface().child(bar).child(page).child(bottom)
    }

    fn rule_download_bar(&self, edit: &Edit, p: Palette, cx: &Context<Self>) -> Div {
        let installed = installed(&self.state, edit.source).is_some();
        let via = self.inspect.library.proxied;
        let routes = [t("直连", "Direct"), "Mihomo"];
        if edit.transfer.is_some() {
            return toolbar()
                .child(icon(Icon::Download, 18., p.blue))
                .child(strong(
                    format!("{} · {}", t("下载中", "Downloading"), routes[via as usize]),
                    14.,
                    p.ink,
                ))
                .child(spacer())
                .child(
                    action("library-cancel", t("取消", "Cancel"), None, false, p).on_click(
                        cx.listener(|app, _, _, cx| {
                            app.inspect.library.cancel();
                            cx.notify();
                        }),
                    ),
                );
        }
        toolbar()
            .child(text(t("下载路径", "Download route"), 13., p.dim))
            .child(choices(p, "library-route", Some(via as usize)).children(
                routes.into_iter().enumerate().map(|(i, label)| {
                    segment(("library-route", i), label, i == via as usize, p).on_click(
                        cx.listener(move |app, _, _, cx| {
                            app.inspect.library.proxied = i == 1;
                            cx.notify();
                        }),
                    )
                }),
            ))
            .child(spacer())
            .child(
                action(
                    "library-download",
                    if installed {
                        t("检查更新", "Check for Updates")
                    } else {
                        t("下载预览", "Download preview")
                    },
                    Some(if installed {
                        Icon::Refresh
                    } else {
                        Icon::Download
                    }),
                    edit.loaded(&self.state).is_none(),
                    p,
                )
                .on_click(cx.listener(|app, _, _, cx| app.fetch_rule_source(cx))),
            )
    }

    fn rule_policy(&self, edit: &Edit, layout: &RuleLayout, p: Palette, cx: &Context<Self>) -> Div {
        let label = if edit.target.is_empty() {
            t("请选择策略", "Choose a policy")
        } else {
            &edit.target
        };
        let target = p
            .hit("library-policies", label.to_owned())
            .min_w_0()
            .flex_1()
            .h(px(36.))
            .px(px(12.))
            .gap(px(8.))
            .rounded(px(p.radius.field))
            .bg(p.surface_alt)
            .hover(move |s| s.bg(p.hover))
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .child(title(label.to_owned(), p).flex_1())
            .child(icon(
                if edit.choosing { Icon::Up } else { Icon::Down },
                16.,
                p.dim,
            ))
            .on_click(cx.listener(|app, _, _, cx| {
                if let Some(edit) = &mut app.inspect.library.edit {
                    edit.choosing = !edit.choosing;
                    cx.notify();
                }
            }));
        let mut area = panel(p).child(
            flow()
                .gap(px(14.))
                .child(strong(t("策略", "Policy"), 14., p.ink))
                .child(target),
        );
        if edit.choosing {
            let rows = uniform_list(
                "library-groups",
                layout.groups.len(),
                cx.processor(move |app, range: std::ops::Range<usize>, _, cx| {
                    let Some(edit) = &app.inspect.library.edit else {
                        return Vec::new();
                    };
                    let Some(layout) = &edit.layout else {
                        return Vec::new();
                    };
                    range
                        .filter_map(|i| {
                            let name = layout.groups.get(i)?.clone();
                            let selected = edit.target == name;
                            let hint = SharedString::from(name.clone());
                            Some(
                                p.hit(("library-policy", i), name.clone())
                                    .aria_selected(selected)
                                    .h(px(36.))
                                    .w_full()
                                    .px(px(12.))
                                    .gap(px(8.))
                                    .rounded(px(p.radius.row))
                                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                                    .when(selected, |s| s.bg(p.nav.background))
                                    .hover(move |s| s.bg(p.hover))
                                    .child(title(name.clone(), p).flex_1())
                                    .when(selected, |s| s.child(icon(Icon::Check, 16., p.blue)))
                                    .tooltip(move |w, cx| Tooltip::new(hint.clone()).build(w, cx))
                                    .on_click(cx.listener(move |app, _, _, cx| {
                                        if let Some(edit) = &mut app.inspect.library.edit {
                                            edit.target.clone_from(&name);
                                            edit.choosing = false;
                                            cx.notify();
                                        }
                                    })),
                            )
                        })
                        .collect()
                }),
            )
            .h(px(36. * layout.groups.len().min(5) as f32))
            .flex_shrink_0();
            area = area.child(rows);
        }
        let placement = edit.placement;
        let fallback = if layout.before_match < layout.total {
            t("在 MATCH 之前", "Before MATCH")
        } else {
            t("放在末尾", "At the end")
        };
        let peers = edit.peers(&self.state);
        area.child(divider(p))
            .child(
                toolbar()
                    .child(strong(t("插入位置", "Placement"), 14., p.ink))
                    .child(spacer())
                    .child(
                        choices(
                            p,
                            "library-place",
                            Some((placement == Placement::First) as usize),
                        )
                        .children(
                            [
                                (Placement::BeforeMatch, fallback),
                                (Placement::First, t("置顶", "At the top")),
                            ]
                            .into_iter()
                            .enumerate()
                            .map(|(i, (value, label))| {
                                segment(("library-placement", i), label, placement == value, p)
                                    .on_click(cx.listener(move |app, _, _, cx| {
                                        if let Some(edit) = &mut app.inspect.library.edit
                                            && edit.placement != value
                                        {
                                            edit.placement = value;
                                            edit.index = edit.peers(&app.state);
                                            cx.notify();
                                        }
                                    }))
                            }),
                        ),
                    ),
            )
            .child(
                flow()
                    .gap(px(8.))
                    .child(badge(
                        format!("#{}", edit.line(&self.state).unwrap_or_default()),
                        p.blue,
                        p,
                    ))
                    .child(
                        title(
                            format!(
                                "RULE-SET,{},{}{}",
                                edit.loaded(&self.state)
                                    .map_or_else(|| edit.source.provider(), |b| b.provider()),
                                label,
                                if edit.source.behavior == Behavior::Cidr {
                                    ",no-resolve"
                                } else {
                                    ""
                                }
                            ),
                            p,
                        )
                        .flex_1(),
                    )
                    .when(edit.index > 0, |s| s.child(move_button(false, p, cx)))
                    .when(edit.index < peers, |s| s.child(move_button(true, p, cx))),
            )
            .child(if placement == Placement::First {
                note(
                    t(
                        "置顶会优先于原配置的例外规则。",
                        "Top priority takes precedence over existing exceptions.",
                    ),
                    p,
                )
                .text_color(p.amber)
            } else {
                note(
                    t(
                        "已有规则优先匹配。若前面的规则已命中，此规则不会生效。",
                        "Existing rules take priority. An earlier match skips this list.",
                    ),
                    p,
                )
            })
    }
}

fn move_button(down: bool, p: Palette, cx: &Context<JetClash>) -> Button {
    let (id, label, glyph) = if down {
        ("library-down", t("下移", "Move down"), Icon::ArrowDown)
    } else {
        ("library-up", t("上移", "Move up"), Icon::ArrowUp)
    };
    tool(id, label, glyph, p).on_click(cx.listener(move |app, _, _, cx| {
        if let Some(edit) = &mut app.inspect.library.edit {
            edit.index = if down {
                (edit.index + 1).min(edit.peers(&app.state))
            } else {
                edit.index.saturating_sub(1)
            };
            cx.notify();
        }
    }))
}

fn preview(
    snapshot: &Snapshot,
    saved: Option<&Binding>,
    fresh: bool,
    p: Palette,
    cx: &Context<JetClash>,
) -> Div {
    let digest = snapshot.sha256().to_owned();
    let sample = snapshot
        .sample()
        .take(3)
        .collect::<Vec<_>>()
        .join("   ·   ");
    let label = if !fresh {
        t("本地副本", "Local copy")
    } else if saved.is_some_and(|b| b.snapshot.sha256() == digest) {
        t("已是最新", "Up to date")
    } else {
        t("预览", "Preview")
    };
    panel(p)
        .child(
            toolbar()
                .child(badge(label, p.blue, p))
                .child(strong(
                    format!("{} {}", snapshot.count(), t("条规则", "rules")),
                    14.,
                    p.ink,
                ))
                .child(text(bytes(snapshot.bytes() as u64), 13., p.dim))
                .child(spacer())
                .child(text(
                    timestamp(snapshot.downloaded(), "%Y-%m-%d %H:%M"),
                    12.,
                    p.muted,
                )),
        )
        .child(text(sample, 13., p.dim).truncate())
        .child(
            flow()
                .gap(px(6.))
                .child(
                    text(format!("SHA-256  {digest}"), 12., p.muted)
                        .flex_1()
                        .min_w_0()
                        .truncate(),
                )
                .child(
                    tool("library-copy-digest", t("复制", "Copy"), Icon::Copy, p)
                        .on_click(cx.listener(move |app, _, _, cx| app.copy(digest.clone(), cx))),
                ),
        )
}
