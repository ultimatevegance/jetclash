use super::*;
use gpui_kit::component::tooltip::Tooltip;
use jetclash::data::Preferences;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Column {
    Protocol,
    Host,
    Route,
    Rule,
    Process,
    Source,
    Destination,
    #[default]
    Start,
    Upload,
    Download,
    Sent,
    Received,
}

impl Column {
    const ALL: [Self; 12] = [
        Self::Protocol,
        Self::Host,
        Self::Process,
        Self::Route,
        Self::Rule,
        Self::Source,
        Self::Destination,
        Self::Start,
        Self::Upload,
        Self::Download,
        Self::Sent,
        Self::Received,
    ];
    const BELOW: [Self; 5] = [
        Self::Process,
        Self::Source,
        Self::Destination,
        Self::Rule,
        Self::Route,
    ];

    // Keep the upstream table identifiers independent of localization and display order.
    fn key(self) -> &'static str {
        match self {
            Self::Protocol => "type",
            Self::Host => "host",
            Self::Route => "chains",
            Self::Rule => "rule",
            Self::Process => "process",
            Self::Source => "source",
            Self::Destination => "remoteDestination",
            Self::Start => "time",
            Self::Upload => "ulSpeed",
            Self::Download => "dlSpeed",
            Self::Sent => "upload",
            Self::Received => "download",
        }
    }
    fn parse(key: &str) -> Option<Self> {
        match key {
            "destination" => Some(Self::Destination),
            "route" => Some(Self::Route),
            "start" => Some(Self::Start),
            "network" | "protocol" => Some(Self::Protocol),
            _ => Self::ALL.into_iter().find(|c| c.key() == key),
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Protocol => t("协议", "Protocol"),
            Self::Host => t("主机", "Host"),
            Self::Route => t("代理链", "Chain"),
            Self::Rule => t("规则", "Rule"),
            Self::Process => t("进程", "Process"),
            Self::Source => t("来源", "Source"),
            Self::Destination => t("目标", "Destination"),
            Self::Start => t("开始时间", "Started"),
            Self::Upload => t("上传速度", "Upload/s"),
            Self::Download => t("下载速度", "Download/s"),
            Self::Sent => t("已上传", "Sent"),
            Self::Received => t("已下载", "Received"),
        }
    }
    fn width(self) -> f32 {
        match self {
            Self::Host => 158.,
            Self::Protocol => 80.,
            Self::Route => 146.,
            Self::Source | Self::Destination => 148.,
            Self::Process | Self::Rule => 124.,
            Self::Start => 86.,
            Self::Upload | Self::Download => 102.,
            Self::Sent | Self::Received => 92.,
        }
    }
    fn weight(self) -> f32 {
        match self {
            Self::Host => 2.,
            Self::Route => 1.5,
            Self::Process | Self::Rule | Self::Source | Self::Destination => 1.,
            _ => 0.,
        }
    }
    pub(super) fn value(self, c: &Connection) -> &str {
        match self {
            Self::Host if c.host.is_empty() => &c.destination,
            Self::Host => &c.host,
            Self::Protocol => &c.network,
            Self::Source => &c.source,
            Self::Destination => &c.destination,
            Self::Process => &c.process,
            Self::Rule => &c.rule,
            _ => unreachable!("computed column"),
        }
    }
    pub(super) fn speed(self) -> bool {
        matches!(self, Self::Upload | Self::Download)
    }
    fn numeric(self) -> bool {
        self.speed() || matches!(self, Self::Sent | Self::Received)
    }
    fn display(self, c: &Connection, speed: Option<(u64, u64)>) -> String {
        let value = match self {
            Self::Start => local_time(&c.start, "%H:%M:%S"),
            Self::Route => chain(c),
            Self::Sent => bytes(c.upload),
            Self::Received => bytes(c.download),
            Self::Upload => speed.map(|v| rate(v.0)).unwrap_or_default(),
            Self::Download => speed.map(|v| rate(v.1)).unwrap_or_default(),
            Self::Protocol => c.network.to_ascii_uppercase(),
            Self::Rule if !c.rule_payload.is_empty() && !c.rule.is_empty() => {
                format!("{} ({})", c.rule, c.rule_payload)
            }
            Self::Host if !c.host.is_empty() => c.host_endpoint(),
            _ => self.value(c).to_owned(),
        };
        if value.is_empty() {
            "—".into()
        } else {
            value
        }
    }
}

fn defaults(width: f32) -> Vec<Column> {
    use Column::*;
    let mut fields = vec![Protocol, Host];
    if width >= 760. {
        fields.push(Route);
    }
    if width >= 930. {
        fields.push(Destination);
    }
    fields.extend([Start, Upload, Download]);
    if width >= 1120. {
        fields.extend([Sent, Received]);
    }
    if width >= 1310. {
        fields.insert(3, Rule);
    }
    if width >= 1510. {
        fields.insert(4, Source);
    }
    fields
}

fn configured(keys: &[String]) -> Vec<Column> {
    let mut fields = Vec::new();
    for field in keys.iter().filter_map(|s| Column::parse(s)) {
        if !fields.contains(&field) {
            fields.push(field);
        }
    }
    fields
}

fn secondary(prefs: &Preferences) -> Column {
    Column::parse(&prefs.connection_secondary)
        .filter(|c| Column::BELOW.contains(c))
        .unwrap_or(Column::Process)
}

pub(super) struct Editor {
    fields: Vec<Column>,
    automatic: bool,
    below: Column,
    compact: bool,
}

impl Editor {
    fn reset(width: f32) -> Self {
        Self {
            fields: defaults(width),
            automatic: true,
            compact: false,
            below: Column::Process,
        }
    }
    pub(super) fn new(prefs: &Preferences, width: f32) -> Self {
        let fields = configured(&prefs.connection_columns);
        let automatic = fields.is_empty();
        Self {
            fields: if automatic { defaults(width) } else { fields },
            automatic,
            below: secondary(prefs),
            compact: prefs.connection_compact,
        }
    }
    fn save(&self, prefs: &mut Preferences) {
        prefs.connection_columns = if self.automatic {
            vec![]
        } else {
            self.fields.iter().map(|c| c.key().to_owned()).collect()
        };
        prefs.connection_secondary = self.below.key().into();
        prefs.connection_compact = self.compact;
    }
    fn toggle(&mut self, field: Column) {
        if let Some(i) = self.fields.iter().position(|&c| c == field) {
            if self.fields.len() == 1 {
                return;
            }
            self.fields.remove(i);
        } else {
            self.fields.push(field);
        }
        self.automatic = false;
    }
    fn move_to(&mut self, field: Column, index: usize) {
        if let Some(from) = self.fields.iter().position(|&c| c == field)
            && from != index
            && index < self.fields.len()
        {
            self.fields.remove(from);
            self.fields.insert(index, field);
            self.automatic = false;
        }
    }

    pub(super) fn render(&self, width: f32, p: Palette, cx: &Context<JetClash>) -> Div {
        let bar = toolbar()
            .child(
                headline(t("连接列", "Connection columns"), p)
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .when(i18n::rtl(), |s| s.text_right()),
            )
            .child(
                link("reset-columns", t("恢复默认", "Reset"), p).on_click(cx.listener(
                    move |app, _, _, cx| {
                        app.inspect.editor = Some(Self::reset(width));
                        cx.notify();
                    },
                )),
            )
            .child(
                action("cancel-columns", t("取消", "Cancel"), None, false, p).on_click(
                    cx.listener(|app, _, _, cx| {
                        app.inspect.editor = None;
                        cx.notify();
                    }),
                ),
            )
            .child(
                action(
                    "save-columns",
                    t("保存", "Save"),
                    Some(Icon::Check),
                    true,
                    p,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    if let Some(editor) = app.inspect.editor.take() {
                        app.inspect.horizontal = ScrollHandle::new();
                        if !editor.fields.contains(&app.inspect.sort) {
                            app.inspect.sort = Column::Start;
                            app.inspect.ascending = false;
                            app.reindex(cx);
                        }
                        app.prefs(cx, |prefs| editor.save(prefs));
                        cx.notify();
                    }
                })),
            );
        let settings = col()
            .flex_shrink_0()
            .gap(px(8.))
            .child(
                toolbar()
                    .child(
                        text(t("行高", "Rows"), 12., p.dim)
                            .min_w(px(96.))
                            .when(i18n::rtl(), |s| s.text_right()),
                    )
                    .child(
                        choices(p, "column-density", Some(self.compact as usize)).children(
                            [(false, t("详细", "Detailed")), (true, t("紧凑", "Compact"))].map(
                                |(compact, label)| {
                                    segment(
                                        ("column-density", compact as usize),
                                        label,
                                        self.compact == compact,
                                        p,
                                    )
                                    .on_click(cx.listener(
                                        move |app, _, _, cx| {
                                            app.edit_columns(cx, |draft| draft.compact = compact)
                                        },
                                    ))
                                },
                            ),
                        ),
                    )
                    .child(spacer())
                    .child(text(
                        if self.automatic {
                            t("按窗口宽度自动调整", "Auto-fit to window")
                        } else {
                            t("自定义顺序", "Custom order")
                        },
                        12.,
                        p.muted,
                    )),
            )
            .when(self.fields.contains(&Column::Host), |s| {
                s.child(
                    toolbar()
                        .child(
                            text(t("主机下方", "Below host"), 12., p.dim)
                                .min_w(px(96.))
                                .when(i18n::rtl(), |s| s.text_right()),
                        )
                        .child(
                            choices(
                                p,
                                "below-host",
                                Column::BELOW
                                    .iter()
                                    .position(|field| !self.compact && *field == self.below),
                            )
                            .children(Column::BELOW.map(|field| {
                                segment(
                                    format!("below-{}", field.key()),
                                    field.label(),
                                    !self.compact && field == self.below,
                                    p,
                                )
                                .px(px(7.))
                                .on_click(cx.listener(
                                    move |app, _, _, cx| {
                                        app.edit_columns(cx, |draft| {
                                            draft.below = field;
                                            draft.compact = false;
                                        })
                                    },
                                ))
                            })),
                        ),
                )
            });
        let visible =
            sheet(p)
                .child(
                    flow()
                        .h(px(48.))
                        .px(px(16.))
                        .gap(px(8.))
                        .flex_shrink_0()
                        .child(headline(t("显示", "Visible"), p).flex_shrink_0())
                        .child(badge(self.fields.len().to_string(), p.blue, p))
                        .child(spacer())
                        .child(
                            text(t("拖动排序", "Drag to reorder"), 12., p.muted)
                                .min_w_0()
                                .truncate(),
                        ),
                )
                .child(divider(p))
                .child(scroll("visible-columns").gap_0().children(
                    self.fields.iter().enumerate().map(|(i, &field)| {
                        line(p, 40.)
                            .flex_shrink_0()
                            .drag_over::<Column>(move |style, _, _, _| style.bg(p.surface_alt))
                            .on_drop(cx.listener(move |app, drag: &Column, _, cx| {
                                app.edit_columns(cx, |draft| draft.move_to(*drag, i))
                            }))
                            .child(
                                center()
                                    .id(format!("drag-{}", field.key()))
                                    .size(px(32.))
                                    .flex_shrink_0()
                                    .cursor_grab()
                                    .child(icon(Icon::List, 14., p.muted))
                                    .on_drag(field, move |field, _, _, cx| {
                                        cx.new(|_| DragLabel(*field, p))
                                    }),
                            )
                            .child(
                                text(field.label(), 14., p.ink)
                                    .when(i18n::rtl(), |s| s.text_right())
                                    .flex_1()
                                    .min_w_0()
                                    .truncate(),
                            )
                            .children(
                                [
                                    (i > 0, Icon::Up, t("上移", "Move up"), i.saturating_sub(1)),
                                    (
                                        i + 1 < self.fields.len(),
                                        Icon::Down,
                                        t("下移", "Move down"),
                                        i + 1,
                                    ),
                                ]
                                .into_iter()
                                .enumerate()
                                .map(
                                    |(which, (enabled, glyph, label, to))| {
                                        center().size(px(32.)).flex_shrink_0().when(enabled, |s| {
                                            s.child(
                                                tool(
                                                    format!("move-{}-{which}", field.key()),
                                                    format!("{label} · {}", field.label()),
                                                    glyph,
                                                    p,
                                                )
                                                .on_click(cx.listener(move |app, _, _, cx| {
                                                    app.edit_columns(cx, |draft| {
                                                        draft.move_to(field, to)
                                                    })
                                                })),
                                            )
                                        })
                                    },
                                ),
                            )
                            .when(self.fields.len() > 1, |s| {
                                s.child(
                                    tool(
                                        format!("hide-{}", field.key()),
                                        format!("{} · {}", t("隐藏", "Hide"), field.label()),
                                        Icon::EyeOff,
                                        p,
                                    )
                                    .on_click(cx.listener(
                                        move |app, _, _, cx| {
                                            app.edit_columns(cx, |draft| draft.toggle(field))
                                        },
                                    )),
                                )
                            })
                    }),
                ));
        let available = sheet(p)
            .child(
                flow()
                    .h(px(48.))
                    .px(px(16.))
                    .flex_shrink_0()
                    .child(headline(t("可添加", "Available"), p)),
            )
            .child(divider(p))
            .child(
                scroll("available-columns")
                    .gap_0()
                    .when(self.fields.len() == Column::ALL.len(), |s| {
                        s.child(
                            text(t("已显示所有列", "All columns visible"), 12., p.muted)
                                .p(px(16.))
                                .when(i18n::rtl(), |s| s.text_right()),
                        )
                    })
                    .children(
                        Column::ALL
                            .into_iter()
                            .filter(|field| !self.fields.contains(field))
                            .map(|field| {
                                p.hit(
                                    format!("add-{}", field.key()),
                                    format!("{} · {}", t("添加", "Add"), field.label()),
                                )
                                .h(px(40.))
                                .flex_shrink_0()
                                .px(px(16.))
                                .when(i18n::rtl(), |s| s.flex_row_reverse())
                                .gap(px(8.))
                                .border_b_1()
                                .border_color(p.line)
                                .hover(move |s| s.bg(p.hover))
                                .child(icon(Icon::Plus, 15., p.blue))
                                .child(text(field.label(), 14., p.dim).min_w_0().truncate())
                                .on_click(cx.listener(
                                    move |app, _, _, cx| {
                                        app.edit_columns(cx, |draft| draft.toggle(field))
                                    },
                                ))
                            }),
                    ),
            );
        surface().child(bar).child(settings).child(
            div()
                .flex()
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .flex_1()
                .min_h_0()
                .gap(px(12.))
                .child(visible)
                .child(available),
        )
    }
}

struct DragLabel(Column, Palette);
impl Render for DragLabel {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        row()
            .bg(self.1.panel)
            .rounded(px(self.1.radius.row))
            .shadow_md()
            .px(px(12.))
            .py(px(7.))
            .child(strong(self.0.label(), 14., self.1.ink))
    }
}

impl JetClash {
    fn edit_columns(&mut self, cx: &mut Context<Self>, edit: impl FnOnce(&mut Editor)) {
        if let Some(draft) = &mut self.inspect.editor {
            edit(draft);
            cx.notify();
        }
    }
    pub(super) fn connection_prefs(&self) -> &Preferences {
        self.pref_pending
            .as_ref()
            .map(|(_, p)| p)
            .unwrap_or(&self.state.preferences)
    }
}

pub(super) struct Layout {
    fields: Vec<(Column, f32)>,
    automatic: bool,
    compact: bool,
    below: Column,
    history: bool,
    width: f32,
    overflow: bool,
}

impl Layout {
    pub(super) fn new(prefs: &Preferences, width: f32, history: bool) -> Self {
        use Column::*;
        let Editor {
            mut fields,
            automatic,
            below,
            compact,
        } = Editor::new(prefs, width);
        // History has byte counts only. Keep a speed-only configuration useful.
        if history {
            for (rate, total) in [(Upload, Sent), (Download, Received)] {
                if fields.contains(&total) {
                    fields.retain(|&f| f != rate);
                } else if let Some(slot) = fields.iter_mut().find(|f| **f == rate) {
                    *slot = total;
                }
            }
        }
        let available = width - 2.;
        let chrome = if history { 16. } else { 54. };
        let minimum = chrome + fields.iter().map(|c| c.width()).sum::<f32>();
        let extra = (available - minimum).max(0.);
        let weights = fields.iter().map(|c| c.weight()).sum::<f32>();
        let sizes = fields
            .iter()
            .map(|&field| {
                let fraction = if weights == 0. {
                    1. / fields.len() as f32
                } else {
                    field.weight() / weights
                };
                (field, field.width() + extra * fraction)
            })
            .collect();
        Self {
            fields: sizes,
            automatic,
            compact,
            below,
            history,
            width: minimum.max(available),
            overflow: minimum > available,
        }
    }
    fn has(&self, key: Column) -> bool {
        self.fields.iter().any(|(field, _)| *field == key)
    }

    fn secondary(&self, field: Column) -> Option<Column> {
        use Column::*;
        if self.compact {
            return None;
        }
        match field {
            Host => Some(self.below),
            _ if !self.automatic => None,
            Route if !self.has(Rule) && self.below != Rule => Some(Rule),
            Destination if !self.has(Source) && self.below != Source => Some(Source),
            Upload if !self.has(Sent) => Some(Sent),
            Download if !self.has(Received) => Some(Received),
            _ => None,
        }
    }
    fn heading(&self, state: &Inspector, p: Palette, cx: &Context<JetClash>) -> Div {
        flow()
            .h(px(36.))
            .flex_shrink_0()
            .px(px(8.))
            .bg(p.surface_alt)
            .border_b_1()
            .border_color(p.line)
            .when(!self.history && self.leading_close(), |s| {
                s.child(div().w(px(38.)).flex_shrink_0())
            })
            .children(self.fields.iter().map(|&(field, width)| {
                let selected = state.sort == field;
                let ascending = if selected {
                    !state.ascending
                } else {
                    !field.numeric() && field != Column::Start
                };
                let label = field.label();
                let direction = if ascending {
                    t("升序", "Sort ascending")
                } else {
                    t("降序", "Sort descending")
                };
                p.hit(
                    format!("sort-connections-{}", field.key()),
                    format!("{direction} · {label}"),
                )
                .h_full()
                .w(px(width))
                .tooltip(move |w, cx| Tooltip::new(label).build(w, cx))
                .flex_shrink_0()
                .px(px(6.))
                .gap(px(3.))
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .when(field.numeric() && !i18n::rtl(), |s| s.justify_end())
                .hover(move |s| s.bg(p.hover))
                .child(
                    strong(label, 12., if selected { p.blue } else { p.dim })
                        .min_w_0()
                        .truncate(),
                )
                .when(selected, |s| {
                    s.child(icon(
                        if state.ascending {
                            Icon::Up
                        } else {
                            Icon::Down
                        },
                        11.,
                        p.blue,
                    ))
                })
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.inspect.ascending = ascending;
                    app.inspect.sort = field;
                    app.reindex(cx);
                }))
            }))
    }

    pub(super) fn controls(&self, state: &Inspector, p: Palette, cx: &Context<JetClash>) -> Div {
        flow()
            .gap(px(4.))
            .flex_shrink_0()
            .when(self.overflow && state.index.rows.len > 0, |s| {
                s.child(
                    row().gap(px(4.)).children(
                        [
                            (Icon::Left, t("向左滚动", "Scroll left"), 1.),
                            (Icon::Right, t("向右滚动", "Scroll right"), -1.),
                        ]
                        .map(|(glyph, label, dir)| {
                            tool(
                                if dir > 0. {
                                    "columns-left"
                                } else {
                                    "columns-right"
                                },
                                label,
                                glyph,
                                p,
                            )
                            .on_click(cx.listener(
                                move |app, _, _, cx| {
                                    let scroll = &app.inspect.horizontal;
                                    let x = (scroll.offset().x + px(dir * 260.))
                                        .clamp(-scroll.max_offset().x, px(0.));
                                    scroll.set_offset(point(x, px(0.)));
                                    cx.notify();
                                },
                            ))
                        }),
                    ),
                )
            })
            .child(
                tool(
                    "choose-connection-sort",
                    t("选择排序字段", "Sort by field"),
                    Icon::Sort,
                    p,
                )
                .when(state.sort_open, |s| s.bg(p.surface_alt))
                .on_click(cx.listener(|app, _, _, cx| {
                    app.inspect.sort_open = !app.inspect.sort_open;
                    cx.notify();
                })),
            )
            .child(
                link("connection-sort-direction", state.sort.label(), p)
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .child(icon(
                        if state.ascending {
                            Icon::Up
                        } else {
                            Icon::Down
                        },
                        12.,
                        p.blue,
                    ))
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.inspect.ascending = !app.inspect.ascending;
                        app.reindex(cx);
                    })),
            )
            .when(state.sort != Column::Start || state.ascending, |s| {
                s.child(
                    tool(
                        "reset-connection-sort",
                        t("最新在前", "Newest first"),
                        Icon::History,
                        p,
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.inspect.sort = Column::Start;
                        app.inspect.ascending = false;
                        app.reindex(cx);
                    })),
                )
            })
    }

    pub(super) fn sort_choices(
        &self,
        state: &Inspector,
        p: Palette,
        cx: &Context<JetClash>,
    ) -> Div {
        flow()
            .flex_wrap()
            .flex_shrink_0()
            .gap(px(4.))
            .px(px(16.))
            .pb(px(8.))
            .children(
                Column::ALL
                    .into_iter()
                    .filter(|c| !self.history || !c.speed())
                    .map(|field| {
                        let selected = field == state.sort;
                        segment(
                            format!("choose-sort-{}", field.key()),
                            field.label(),
                            selected,
                            p,
                        )
                        .when(selected, |s| s.bg(p.selection))
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.inspect.ascending = if selected {
                                !app.inspect.ascending
                            } else {
                                !field.numeric() && field != Column::Start
                            };
                            app.inspect.sort = field;
                            app.inspect.sort_open = false;
                            app.reindex(cx);
                        }))
                    }),
            )
    }

    pub(super) fn table(self, app: &JetClash, p: Palette, cx: &Context<JetClash>) -> Div {
        let head = self.heading(&app.inspect, p, cx);
        let width = self.width;
        let list = app.inspect_list("connection-list", p, cx, move |app, i, cx| {
            self.render_row(app, i, p, cx)
        });
        col().flex_1().min_h_0().min_w_0().child(
            div()
                .id("connection-table")
                .flex()
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_x_scroll()
                .track_scroll(&app.inspect.horizontal)
                .child(
                    col()
                        .w(px(width))
                        .flex_shrink_0()
                        .min_h_0()
                        .child(head)
                        .child(list),
                ),
        )
    }

    // GPUI horizontal scroll starts at the physical left edge in both directions.
    fn leading_close(&self) -> bool {
        self.overflow && !i18n::rtl()
    }

    fn render_row(&self, app: &JetClash, index: usize, p: Palette, cx: &Context<JetClash>) -> Div {
        let rows = if self.history {
            &app.metrics.history
        } else {
            &app.metrics.live().items
        };
        let Some(c) = rows.get(index) else {
            return div();
        };
        let speed = (!self.history).then(|| app.metrics.speed(&c.id));
        let host = dash(Column::Host.value(c));
        let id = c.id.clone();
        let history = self.history;
        let details = p
            .hit(
                format!("connection-{}", c.id),
                format!("{} · {host}", t("连接详情", "Connection details")),
            )
            .h_full()
            .when(i18n::rtl(), |s| s.flex_row_reverse().text_right())
            .min_w_0()
            .flex_1()
            .children(self.fields.iter().map(|&(field, width)| {
                let value = field.display(c, speed);
                let mut group = col()
                    .w(px(width))
                    .flex_shrink_0()
                    .px(px(6.))
                    .min_w_0()
                    .when(field.numeric(), |s| s.items_end());
                group = match field {
                    Column::Protocol => {
                        group.child(flow().overflow_hidden().child(badge(value, p.blue, p)))
                    }
                    Column::Host => group.child(title(value, p)),
                    _ => group.child(
                        text(value, 12., if field.numeric() { p.ink } else { p.dim }).truncate(),
                    ),
                };
                group
                    .when(
                        field == Column::Protocol && !self.compact && !c.kind.is_empty(),
                        |s| s.child(text(c.kind.clone(), 12., p.muted).truncate()),
                    )
                    .when_some(self.secondary(field), |s, sub| {
                        let value = sub.display(c, speed);
                        s.when(value != "—", |s| {
                            s.child(text(value, 12., p.muted).truncate())
                        })
                    })
            }))
            .on_click(cx.listener(move |app, _, w, cx| {
                // Rows may move between paint and activation. Never open a different ID.
                let rows = if history {
                    &app.metrics.history
                } else {
                    &app.metrics.live().items
                };
                let Some(snapshot) = rows
                    .get(index)
                    .filter(|row| row.id == id)
                    .or_else(|| rows.iter().find(|row| row.id == id))
                else {
                    return;
                };
                let focus = cx.focus_handle();
                focus.focus(w, cx);
                app.inspect.detail = Some((
                    focus,
                    Detail {
                        connection: snapshot.clone(),
                        speed: (!history).then(|| app.metrics.speed(&id)),
                        selected: 0,
                    },
                ));
                cx.notify();
            }));
        let close = || {
            let close_id = c.id.clone();
            tool(
                format!("close-connection-{}", c.id),
                format!("{} · {host}", t("关闭", "Close")),
                Icon::X,
                p,
            )
            .on_click(cx.listener(move |app, _, _, cx| {
                app.send(Command::Close(Some(close_id.clone())), cx)
            }))
        };
        let row = line(p, if self.compact { 40. } else { 56. }).px(px(8.));
        if self.history {
            row.child(details)
        } else if self.leading_close() {
            row.child(close()).child(details)
        } else {
            row.child(details).child(close())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Column, Editor, Layout, Preferences};
    use Column::*;

    #[test]
    fn editor_roundtrip_keeps_order_and_density_and_protects_last_column() {
        let mut prefs = Preferences {
            connection_columns: vec![
                "host".into(),
                "unknown".into(),
                "host".into(),
                "rule".into(),
            ],
            ..Default::default()
        };
        let mut draft = Editor::new(&prefs, 900.);
        assert_eq!(draft.fields, [Host, Rule]);
        draft.toggle(Rule);
        draft.toggle(Host);
        assert_eq!(draft.fields, [Host]);
        draft.toggle(Destination);
        draft.toggle(Upload);
        draft.move_to(Upload, 0);
        draft.compact = true;
        draft.below = Source;
        draft.save(&mut prefs);
        assert_eq!(
            prefs.connection_columns,
            ["ulSpeed", "host", "remoteDestination"]
        );
        let restored = Editor::new(&prefs, 590.);
        assert_eq!(restored.fields, [Upload, Host, Destination]);
        assert!(restored.compact);
        assert_eq!(restored.below, Source);
        assert!(!restored.automatic);
        Editor::reset(590.).save(&mut prefs);
        assert!(prefs.connection_columns.is_empty());
        assert!(!prefs.connection_compact);
        assert_eq!(prefs.connection_secondary, "process");
        assert!(Editor::new(&prefs, 1600.).automatic);
    }

    #[test]
    fn automatic_layout_fits_at_each_window_width() {
        let prefs = Preferences::default();
        for width in 590..=1600 {
            for history in [false, true] {
                let layout = Layout::new(&prefs, width as f32, history);
                assert!(!layout.overflow, "{width}");
                let chrome = if history { 16. } else { 54. };
                let occupied = layout.fields.iter().map(|(_, w)| w).sum::<f32>() + chrome;
                assert!((occupied - layout.width).abs() < 0.01);
                assert!(layout.has(Host) && layout.has(Start));
            }
        }
    }

    #[test]
    fn closed_connections_use_each_total_once_without_changing_saved_columns() {
        let prefs = Preferences {
            connection_columns: vec!["ulSpeed".into(), "download".into(), "dlSpeed".into()],
            ..Default::default()
        };
        let history = Layout::new(&prefs, 590., true);
        assert_eq!(
            history.fields.iter().map(|(c, _)| *c).collect::<Vec<_>>(),
            [Sent, Received]
        );
        let active = Layout::new(&prefs, 590., false);
        assert!(active.has(Upload) && active.has(Download));
        assert_eq!(active.secondary(Upload), None);
    }

    #[test]
    fn wide_custom_table_never_silently_drops_columns() {
        let prefs = Preferences {
            connection_columns: Column::ALL
                .into_iter()
                .map(|c| c.key().to_owned())
                .collect(),
            ..Default::default()
        };
        let layout = Layout::new(&prefs, 590., false);
        assert!(layout.overflow);
        assert_eq!(layout.fields.len(), Column::ALL.len());
        assert!(layout.fields.iter().all(|(c, w)| *w >= c.width()));
    }
}
