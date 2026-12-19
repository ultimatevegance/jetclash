use super::*;
use jetclash_desktop::DEFAULT_TRAY_MENU;

impl Form {
    pub(in crate::ui) fn sidebar_order(mut self, prefs: &Preferences) -> Self {
        self.fields.push((
            "order",
            t("侧栏", "Sidebar"),
            Spec::Ordering(List::sidebar(prefs)),
        ));
        self
    }

    pub(in crate::ui) fn tray_order(mut self, prefs: &Preferences) -> Self {
        self.fields.push((
            "menu",
            t("托盘菜单", "Tray menu"),
            Spec::Ordering(List::tray(&prefs.tray_menu)),
        ));
        self
    }
}

fn tray_label(key: &str) -> Label {
    match key {
        "dashboard" => t("显示窗口", "Show window"),
        "separator" => t("分隔线", "Separator"),
        "outbound_modes" => t("代理模式", "Proxy mode"),
        "proxies" => t("代理组", "Proxy groups"),
        "profiles" => t("订阅管理", "Profiles"),
        "system_proxy" => t("系统代理", "System proxy"),
        "tun_mode" => t("TUN 模式", "TUN mode"),
        "copy_env" => t("复制环境变量", "Copy environment variables"),
        "close_all_connections" => t("关闭所有连接", "Close all connections"),
        "toggle_core" => t("启动或停止内核", "Start or stop core"),
        "restart_clash" => t("重启内核", "Restart core"),
        "restart_app" => t("重启应用", "Restart app"),
        "lightweight_mode" => t("轻量模式", "Lightweight mode"),
        "conf_dir" => t("配置目录", "Configuration folder"),
        "logs_dir" => t("日志目录", "Logs folder"),
        "settings" => t("设置", "Settings"),
        "about" => t("关于", "About"),
        "check_updates" => t("检查更新", "Check for updates"),
        "exit" => t("退出", "Quit"),
        _ => unreachable!("unknown tray command"),
    }
}

struct Item {
    id: usize,
    key: String,
    label: Label,
    visible: bool,
}

#[derive(PartialEq)]
enum Change {
    Original,
    Reset,
    Edited,
}

pub(super) struct List {
    items: Vec<Item>,
    tray: bool,
    change: Change,
}

impl List {
    fn sidebar(prefs: &Preferences) -> Self {
        let mut items = Vec::new();
        for page in prefs
            .menu_order
            .iter()
            .filter_map(|key| shell::page(key))
            .chain(shell::PAGES)
        {
            let (key, label, _) = shell::info(page);
            if page != Watch::Settings && !items.iter().any(|i: &Item| i.key == key) {
                items.push(Item {
                    id: items.len(),
                    key: key.into(),
                    label,
                    visible: !prefs.hidden_pages.iter().any(|s| s == key),
                });
            }
        }
        Self {
            items,
            tray: false,
            change: Change::Original,
        }
    }

    fn tray(order: &[String]) -> Self {
        // Consume each default slot once. Repeated separators are independent,
        // while the desktop library renders each command at most once.
        let mut remaining = DEFAULT_TRAY_MENU.to_vec();
        let mut items = Vec::new();
        for raw in order {
            let key = raw.strip_prefix("tray_").unwrap_or(raw);
            if let Some(i) = remaining.iter().position(|s| *s == key) {
                remaining.remove(i);
            } else if key != "separator" {
                continue;
            }
            items.push(Item {
                id: items.len(),
                key: raw.clone(),
                label: tray_label(key),
                visible: true,
            });
        }
        for key in remaining {
            items.push(Item {
                id: items.len(),
                key: key.into(),
                label: tray_label(key),
                visible: order.is_empty(),
            });
        }
        Self {
            items,
            tray: true,
            change: Change::Original,
        }
    }

    pub(super) fn write(&self, values: &mut Values, key: Label) {
        if self.change == Change::Original {
            return;
        }
        values.flags.insert(key, true);
        if self.change == Change::Reset {
            values.flags.insert("reset_menu", self.tray);
            return;
        }
        let keys = |filter: fn(&Item) -> bool| {
            self.items
                .iter()
                .filter(|item| filter(item))
                .map(|item| item.key.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        };
        if self.tray {
            values.text.insert(key, keys(|i| i.visible));
        } else {
            values.text.insert(key, keys(|_| true));
            values.text.insert("hidden_pages", keys(|i| !i.visible));
        }
    }

    fn apply(&mut self, op: Op) -> Option<usize> {
        let index = |id| self.items.iter().position(|i| i.id == id);
        let pos = match op {
            Op::Reset => {
                *self = if self.tray {
                    Self::tray(&[])
                } else {
                    Self::sidebar(&Preferences::default())
                };
                self.change = Change::Reset;
                return None;
            }
            Op::Toggle(id) | Op::ShowGroups(id) => {
                let at = index(id)?;
                if matches!(op, Op::ShowGroups(_)) && self.items[at].visible {
                    return Some(at);
                }
                self.items[at].visible ^= true;
                at
            }
            Op::Move(id, dest) => {
                let at = index(id)?;
                if dest >= self.items.len() || dest == at {
                    return None;
                }
                let item = self.items.remove(at);
                self.items.insert(dest, item);
                dest
            }
        };
        self.change = Change::Edited;
        Some(pos)
    }

    pub(super) fn render(
        &self,
        body: Div,
        d: &Dialog,
        idx: usize,
        p: Palette,
        cx: &Context<JetClash>,
    ) -> Div {
        let id = d.id;
        let key = d.fields[idx].key;
        let groups_hidden = self.tray
            && d.fields.iter().any(|field| {
                field.key == "groups"
                    && matches!(&field.widget, Widget::Choice(v, _) if v == "hidden")
            });
        let edit = move |app: &mut JetClash, op, cx: &mut Context<JetClash>| {
            if let Some(d) = app.active_dialog(id)
                && let Some(Field {
                    widget: Widget::Ordering(list),
                    ..
                }) = d.fields.get_mut(idx)
            {
                if let Some(pos) = list.apply(op) {
                    d.scroll
                        .scroll_to_item(idx + usize::from(!d.caption.is_empty()) + 1 + pos);
                }
                if matches!(op, Op::ShowGroups(_))
                    && let Some(field) = d.fields.iter_mut().find(|f| f.key == "groups")
                    && let Widget::Choice(value, _) = &mut field.widget
                {
                    *value = "default".into();
                }
                d.error = None;
                cx.notify();
            }
        };
        body.child(
            col()
                .flex_shrink_0()
                .gap(px(4.))
                .child(
                    row()
                        .flex_wrap()
                        .gap(px(4.))
                        .child(strong(d.fields[idx].label, 14., p.ink))
                        .child(spacer())
                        .child(
                            action(
                                format!("{key}-reset"),
                                t("恢复默认", "Restore defaults"),
                                Some(Icon::Refresh),
                                false,
                                p,
                            )
                            .on_click(cx.listener(move |app, _, _, cx| edit(app, Op::Reset, cx))),
                        ),
                )
                .child(
                    text(
                        t(
                            "拖动或按 ↑ ↓ 排序，空格切换显隐。",
                            "Drag or press ↑ ↓ to reorder. Space toggles visibility.",
                        ),
                        12.,
                        p.dim,
                    )
                    .whitespace_normal(),
                ),
        )
        .children(self.items.iter().enumerate().map(|(at, item)| {
            let uid = item.id;
            let suppressed =
                groups_hidden && matches!(item.key.as_str(), "proxies" | "tray_proxies");
            let visible = item.visible && !suppressed;
            let toggle = if suppressed {
                Op::ShowGroups(uid)
            } else {
                Op::Toggle(uid)
            };
            let label = item.label;
            let name = format!("{key}-{uid}");
            let drag = Drag(id, uid, label);
            row()
                .flex_shrink_0()
                .min_w_0()
                .gap(px(4.))
                .rounded(px(p.radius.row))
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .drag_over::<Drag>(move |s, _, _, _| s.bg(p.tint))
                .on_drop(cx.listener(move |app, source: &Drag, _, cx| {
                    if source.0 == id {
                        edit(app, Op::Move(source.1, at), cx)
                    }
                }))
                .child(
                    center()
                        .id(format!("{name}-drag"))
                        .size(px(26.))
                        .flex_shrink_0()
                        .cursor_grab()
                        .child(icon(Icon::List, 14., p.muted))
                        .on_drag(drag, move |drag, _, _, cx| cx.new(|_| Preview(drag.2, p))),
                )
                .child(
                    p.hit(
                        format!("{name}-visible"),
                        format!(
                            "{} · {}",
                            label,
                            if visible {
                                t("显示", "Visible")
                            } else {
                                t("隐藏", "Hidden")
                            }
                        ),
                    )
                    .flex_1()
                    .min_w_0()
                    .min_h(px(36.))
                    .gap(px(6.))
                    .rounded(px(p.radius.row))
                    .hover(move |s| s.bg(p.hover))
                    .child(
                        text(label, 14., if visible { p.ink } else { p.dim })
                            .flex_1()
                            .min_w_0()
                            .whitespace_normal(),
                    )
                    .child(switch(visible, p))
                    .on_key_down(cx.listener(move |app, e: &KeyDownEvent, _, cx| {
                        let dest = match e.keystroke.key.as_str() {
                            "up" => at.saturating_sub(1),
                            "down" => at + 1,
                            _ => return,
                        };
                        cx.stop_propagation();
                        edit(app, Op::Move(uid, dest), cx)
                    }))
                    .on_click(cx.listener(move |app, _, _, cx| edit(app, toggle, cx))),
                )
                .children(
                    [
                        ("up", Icon::Up, t("上移", "Move up"), at.saturating_sub(1)),
                        ("down", Icon::Down, t("下移", "Move down"), at + 1),
                    ]
                    .into_iter()
                    .map(|(dir, glyph, hint, dest)| {
                        let enabled = at != dest && dest < self.items.len();
                        tool(
                            format!("{name}-{dir}"),
                            format!("{hint} · {label}"),
                            glyph,
                            p,
                        )
                        .when(!enabled, |s| {
                            s.opacity(0.35).cursor_default().tab_stop(false)
                        })
                        .when(enabled, |s| {
                            s.on_click(
                                cx.listener(move |app, _, _, cx| {
                                    edit(app, Op::Move(uid, dest), cx)
                                }),
                            )
                        })
                    }),
                )
        }))
    }
}

#[derive(Clone, Copy)]
enum Op {
    Reset,
    Toggle(usize),
    ShowGroups(usize),
    Move(usize, usize),
}
#[derive(Clone)]
struct Drag(Uuid, usize, Label);
struct Preview(Label, Palette);
impl Render for Preview {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        row()
            .bg(self.1.panel)
            .rounded(px(self.1.radius.row))
            .shadow_md()
            .px(px(12.))
            .py(px(7.))
            .child(strong(self.0, 14., self.1.ink))
    }
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_TRAY_MENU, List, Op, Preferences, Values};

    #[test]
    fn sidebar_migrated_order_and_independent_visibility() {
        let prefs: Preferences =
            serde_json::from_str(r#"{"menu_order":["profiles","home","logs"]}"#).unwrap();
        assert!(prefs.hidden_pages.is_empty());
        let mut list = List::sidebar(&prefs);
        assert_eq!(list.items.len(), 7);
        let mut values = Values::default();
        list.write(&mut values, "order");
        assert!(!values.on("order"));
        list.apply(Op::Toggle(1));
        list.apply(Op::Move(2, 0));
        list.write(&mut values, "order");
        assert_eq!(&values.lines("order")[..3], ["logs", "profiles", "home"]);
        assert_eq!(values.lines("hidden_pages"), ["home"]);
        assert!(!values.lines("order").iter().any(|s| s == "settings"));
        list.apply(Op::Reset);
        let mut reset = Values::default();
        list.write(&mut reset, "order");
        assert!(
            reset.on("order")
                && reset.lines("order").is_empty()
                && reset.lines("hidden_pages").is_empty()
        );
    }

    #[test]
    fn tray_long_order_and_proxy_group_visibility() {
        let mut order = vec![String::from("separator"); 127];
        order.push("tray_proxies".into());
        let mut list = List::tray(&order);
        list.apply(Op::ShowGroups(127));
        let mut values = Values::default();
        list.write(&mut values, "menu");
        assert!(!values.on("menu"));
        list.apply(Op::Move(127, 0));
        list.write(&mut values, "menu");
        let menu = values.lines("menu");
        assert_eq!(menu.len(), 128);
        assert_eq!(menu[0], "tray_proxies");
    }

    #[test]
    fn tray_aliases_hidden_commands_and_repeated_separators() {
        let mut list = List::tray(&[
            "tray_settings".into(),
            "separator".into(),
            "tray_separator".into(),
            "exit".into(),
        ]);
        let mut values = Values::default();
        list.write(&mut values, "menu");
        assert!(!values.on("menu"));
        assert_eq!(list.items.len(), DEFAULT_TRAY_MENU.len());
        assert!(!list.items[4].visible);
        list.apply(Op::Toggle(4));
        list.apply(Op::Move(4, 0));
        list.apply(Op::Toggle(1));
        list.write(&mut values, "menu");
        assert_eq!(
            values.lines("menu"),
            ["dashboard", "tray_settings", "tray_separator", "exit"]
        );
        list.apply(Op::Reset);
        let mut reset = Values::default();
        list.write(&mut reset, "menu");
        assert!(reset.on("reset_menu") && reset.lines("menu").is_empty());
        assert!(list.items.iter().all(|i| i.visible));
    }
}
