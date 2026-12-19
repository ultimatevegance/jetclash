use super::*;
use crate::ui::chain::Catalog;

impl Form {
    pub fn policy(mut self, key: Label, label: Label, initial: &str, hint: Label) -> Self {
        self.fields
            .push((key, label, Spec::Policy(initial.into(), hint)));
        self
    }
}

pub(super) struct Policy {
    pub(super) state: Arc<State>,
    pub(super) input: Entity<InputState>,
    search: Entity<InputState>,
    catalog: Catalog,
    open: bool,
    cursor: Option<(usize, Choice)>,
    list: UniformListScrollHandle,
}

#[derive(Clone, Debug, PartialEq)]
struct Choice {
    value: String,
    detail: String,
}

impl Choice {
    fn button(&self, index: usize, active: bool, selected: bool, p: Palette) -> Button {
        let name = label(&self.value).to_owned();
        let rtl = i18n::rtl();
        p.hit(("forward-option", index), name.clone())
            .tab_stop(false)
            .aria_selected(selected)
            .when(rtl, |s| s.flex_row_reverse())
            .w_full()
            .h(px(36.))
            .px(px(8.))
            .gap(px(8.))
            .rounded(px(p.radius.row))
            .when(active, |s| s.bg(p.tint))
            .hover(move |s| s.bg(p.hover))
            .child(icon(
                if selected {
                    Icon::CheckCircle
                } else {
                    Icon::Proxies
                },
                16.,
                if selected { p.blue } else { p.muted },
            ))
            .child(
                strong(name, 14., p.ink)
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .when(rtl, |s| s.text_right()),
            )
            .child(
                text(self.detail.clone(), 12., p.muted)
                    .max_w(relative(0.32))
                    .truncate(),
            )
    }
}

fn label(value: &str) -> &str {
    if value.is_empty() {
        t("跟随规则", "Follow rules")
    } else {
        value
    }
}

fn choices(groups: &[Group], catalog: &Catalog, query: &str) -> Vec<Choice> {
    let query = query.trim().to_lowercase();
    let mut seen = HashSet::new();
    // The chain editor's Live fallback also contains provider-only members.
    // A listener can address only independently registered proxies.
    let nodes = match catalog {
        Catalog::Inline(_) => catalog.nodes(groups),
        Catalog::Loading | Catalog::Live => Vec::new(),
    };
    [("", ""), ("DIRECT", ""), ("REJECT", "")]
        .into_iter()
        .chain(
            groups
                .iter()
                .filter(|g| !g.hidden)
                .map(|g| (g.name.as_str(), g.kind.as_str())),
        )
        .chain(
            nodes
                .into_iter()
                .map(|n| (n.name.as_str(), n.kind.as_str())),
        )
        .filter(|&(name, detail)| {
            name.trim() == name
                && name.len() <= 512
                && !name.contains(char::is_control)
                && seen.insert(name)
                && (query.is_empty()
                    || label(name).to_lowercase().contains(&query)
                    || detail.to_lowercase().contains(&query))
        })
        .map(|(name, detail)| Choice {
            value: name.into(),
            detail: detail.into(),
        })
        .collect()
}

fn selection(rows: &[Choice], cursor: Option<&(usize, Choice)>) -> Option<String> {
    let row = match cursor {
        Some((index, expected)) => rows.get(*index).filter(|row| *row == expected)?,
        None => rows.first()?,
    };
    Some(row.value.clone())
}

impl Dialog {
    fn policy(&mut self) -> Option<&mut Policy> {
        self.fields
            .iter_mut()
            .find_map(|field| match &mut field.widget {
                Widget::Policy(p) => Some(p.as_mut()),
                _ => None,
            })
    }
}

impl Policy {
    pub(super) fn new(
        id: Uuid,
        state: Arc<State>,
        value: String,
        hint: Label,
        w: &mut Window,
        cx: &mut Context<JetClash>,
    ) -> Box<Self> {
        let input = cx.new(|cx| {
            InputState::new(w, cx)
                .placeholder(hint)
                .default_value(value)
        });
        let search = cx.new(|cx| {
            InputState::new(w, cx).placeholder(t("搜索节点或协议", "Search name or protocol"))
        });
        cx.subscribe(&search, move |app, input, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change)
                && let Some(p) = app.active_dialog(id).and_then(Dialog::policy)
                && p.open
                && p.search == input
            {
                p.cursor = None;
                p.list.scroll_to_item_strict(0, ScrollStrategy::Top);
                cx.notify();
            }
        })
        .detach();
        let snapshot = state.clone();
        let task = cx
            .background_executor()
            .spawn(async move { Catalog::load(&snapshot) });
        cx.spawn(async move |view, cx| {
            let catalog = task.await;
            let _ = view.update(cx, |app, cx| {
                if let Some(p) = app
                    .dialog
                    .as_mut()
                    .filter(|d| d.id == id)
                    .and_then(Dialog::policy)
                {
                    p.catalog = catalog;
                    cx.notify();
                }
            });
        })
        .detach();
        Box::new(Self {
            state,
            input,
            search,
            catalog: Catalog::Loading,
            open: false,
            cursor: None,
            list: UniformListScrollHandle::new(),
        })
    }

    fn rows(&self, groups: &[Group], running: bool, cx: &App) -> Vec<Choice> {
        choices(
            if running { groups } else { &[] },
            &self.catalog,
            &self.search.read(cx).value(),
        )
    }

    fn close(&mut self, value: Option<String>, w: &mut Window, cx: &mut Context<JetClash>) {
        self.open = false;
        self.input.update(cx, |s, cx| {
            if let Some(value) = value {
                s.set_value(value, w, cx);
            }
            s.focus(w, cx);
        });
        cx.notify();
    }
}

impl JetClash {
    pub(in crate::ui) fn policy_key(
        &mut self,
        key: &str,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if !matches!(key, "escape" | "up" | "down" | "enter") {
            return false;
        }
        let Some(d) = self.dialog.as_mut().filter(|d| d.ticket.is_none()) else {
            return false;
        };
        let Some(p) = d.policy().filter(|p| p.open) else {
            return false;
        };
        if key == "escape" {
            p.close(None, w, cx);
            return true;
        }
        if !p.search.focus_handle(cx).is_focused(w) {
            return false;
        }
        if !Arc::ptr_eq(&self.state, &p.state) {
            return true;
        }
        let rows = p.rows(&self.groups, self.core.running, cx);
        if key == "enter" {
            if let Some(value) = selection(&rows, p.cursor.as_ref()) {
                p.close(Some(value), w, cx);
            }
        } else if !rows.is_empty() {
            let current = p.cursor.as_ref().map_or(0, |(i, _)| *i);
            let index = if key == "up" {
                current.saturating_sub(1)
            } else {
                current + 1
            }
            .min(rows.len() - 1);
            p.cursor = Some((index, rows[index].clone()));
            p.list.scroll_to_item(index, ScrollStrategy::Center);
            cx.notify();
        }
        true
    }

    pub(super) fn policy_field(
        &self,
        d: &Dialog,
        idx: usize,
        policy: &Policy,
        p: Palette,
        cx: &Context<Self>,
    ) -> Div {
        let id = d.id;
        let busy = d.ticket.is_some();
        let open = policy.open && !busy;
        let rtl = i18n::rtl();
        let field = row()
            .min_w_0()
            .gap(px(8.))
            .when(rtl, |s| s.flex_row_reverse())
            .child(
                field_shell(p).flex_1().child(
                    Input::new(&policy.input)
                        .readonly(busy)
                        .appearance(false)
                        .aria_label(d.fields[idx].label)
                        .text_size(px(14.)),
                ),
            )
            .when(!busy, |s| {
                s.child(
                    tool(
                        "forward-picker",
                        t("快速查找", "Find a proxy"),
                        if open { Icon::X } else { Icon::Down },
                        p,
                    )
                    .aria_toggled(open.into())
                    .on_click(cx.listener(move |app, _, w, cx| {
                        let Some(d) = app.active_dialog(id) else {
                            return;
                        };
                        let row = idx + usize::from(!d.caption.is_empty());
                        let Some(policy) = d.policy().filter(|p| p.open == open) else {
                            return;
                        };
                        if open {
                            return policy.close(None, w, cx);
                        }
                        policy.open = true;
                        policy.cursor = None;
                        policy.list.scroll_to_item_strict(0, ScrollStrategy::Top);
                        policy.search.update(cx, |s, cx| {
                            s.set_value("", w, cx);
                            s.focus(w, cx);
                        });
                        d.scroll.scroll_to_top_of_item(row);
                        cx.notify();
                    })),
                )
            });
        let field = col().min_w_0().gap(px(8.)).child(field);
        if !open {
            return field;
        }
        let rows = policy.rows(&self.groups, self.core.running, cx);
        let panel = col()
            .min_w_0()
            .gap(px(4.))
            .p(px(6.))
            .rounded(px(p.radius.field))
            .border_1()
            .border_color(p.line)
            .bg(p.panel)
            .child(
                field_shell(p)
                    .when(rtl, |s| s.flex_row_reverse())
                    .child(icon(Icon::Search, 16., p.muted))
                    .child(
                        Input::new(&policy.search)
                            .aria_label(t("搜索", "Search"))
                            .appearance(false)
                            .text_size(px(14.)),
                    ),
            );
        if rows.is_empty() {
            let msg = if matches!(policy.catalog, Catalog::Loading) {
                t("正在读取节点…", "Reading proxies…")
            } else {
                t("没有匹配的节点", "No matching proxies")
            };
            return field.child(panel.child(center().h(px(36.)).child(text(msg, 13., p.muted))));
        }
        let view = cx.entity();
        let cursor = policy.cursor.as_ref().map_or(0, |(i, _)| *i);
        let current = policy.input.read(cx).value();
        let height = rows.len().min(4) as f32 * 36.;
        field.child(
            panel.child(
                uniform_list("forward-options", rows.len(), move |range, _, cx| {
                    view.update(cx, |_, cx| {
                        range
                            .map(|i| {
                                let choice = rows[i].clone();
                                let selected = current.trim() == choice.value;
                                choice
                                    .button(i, i == cursor, selected, p)
                                    .on_click(cx.listener(move |app, _, w, cx| {
                                        if let Some(policy) = app
                                            .dialog
                                            .as_mut()
                                            .filter(|d| d.accepts(id))
                                            .and_then(Dialog::policy)
                                            && policy.open
                                            && Arc::ptr_eq(&policy.state, &app.state)
                                            && policy.rows(&app.groups, app.core.running, cx).get(i)
                                                == Some(&choice)
                                        {
                                            policy.close(Some(choice.value.clone()), w, cx);
                                        }
                                    }))
                            })
                            .collect()
                    })
                })
                .track_scroll(&policy.list)
                .h(px(height)),
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Catalog, Group, Node, choices, selection};

    #[test]
    fn only_verified_inline_members_and_visible_groups_are_searchable() {
        let groups = [
            Group {
                name: "Route".into(),
                kind: "Selector".into(),
                nodes: ["日本", "provider", "日本", "DIRECT", "Route"]
                    .map(|name| Node {
                        name: name.into(),
                        kind: "VMess".into(),
                        ..Default::default()
                    })
                    .into(),
                ..Default::default()
            },
            Group {
                name: "Hidden".into(),
                hidden: true,
                ..Default::default()
            },
        ];
        let catalog = Catalog::Inline(["日本".into(), "Route".into()].into());
        let names = |catalog: &Catalog, query: &str| {
            choices(&groups, catalog, query)
                .into_iter()
                .map(|row| row.value)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names(&catalog, ""),
            ["", "DIRECT", "REJECT", "Route", "日本"]
        );
        assert_eq!(names(&catalog, "  vMeSS "), ["日本"]);
        assert_eq!(names(&catalog, "rOuT"), ["Route"]);
        assert!(names(&catalog, "provider").is_empty());
        assert_eq!(names(&catalog, "follow rules"), [""]);
        assert_eq!(choices(&[], &catalog, "").len(), 3);
        for fallback in [Catalog::Loading, Catalog::Live] {
            assert_eq!(names(&fallback, ""), ["", "DIRECT", "REJECT", "Route"]);
        }
    }

    #[test]
    fn selection_distinguishes_follow_rules_from_no_match_and_stale_indices() {
        let rows = choices(&[], &Catalog::Loading, "");
        assert_eq!(selection(&rows, None).as_deref(), Some(""));
        assert_eq!(selection(&[], None), None);
        let direct = (1, rows[1].clone());
        assert_eq!(selection(&rows, Some(&direct)).as_deref(), Some("DIRECT"));
        assert_eq!(selection(&rows[1..], Some(&direct)), None);
        assert_eq!(selection(&rows[..1], Some(&direct)), None);
    }
}
