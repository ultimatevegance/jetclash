use super::*;
use jetclash_desktop::{DEFAULT_TRAY_MENU, MenuPreviewRow, tray_key};

impl Form {
    pub(in crate::ui) fn sidebar_order(mut self, prefs: &Preferences) -> Self {
        self.fields
            .push(("order", t("Sidebar"), Spec::Ordering(List::sidebar(prefs))));
        self
    }

    pub(in crate::ui) fn tray_order(mut self, prefs: &Preferences) -> Self {
        self.fields.push((
            "menu",
            t("Menu items"),
            Spec::Ordering(List::tray(&prefs.tray_menu)),
        ));
        self
    }
}

impl Values {
    /// Saving and previewing must converge, including an explicit reset to
    /// the compact native layout. An edited empty list is not a reset.
    pub(in crate::ui) fn tray_order(&self, saved: &[String]) -> anyhow::Result<Vec<String>> {
        let order = if self.on("menu") {
            self.lines("menu")
        } else {
            saved.to_vec()
        };
        anyhow::ensure!(order.len() <= 128, "{}", t("Show up to 128 tray items."));
        let default = order.is_empty() && (!self.on("menu") || self.on("reset_menu"));
        anyhow::ensure!(
            default
                || order.iter().any(|id| match tray_key(id) {
                    "separator" => false,
                    "proxies" => self.get("groups") != "hidden",
                    _ => true,
                }),
            "{}",
            t("Show at least one tray command.")
        );
        Ok(order)
    }
}

impl Dialog {
    pub(super) fn menu_item_hidden(&self, command: &str) -> bool {
        self.fields.iter().any(|field| {
            matches!(&field.widget, Widget::Ordering(list) if list.tray &&
                list.items.iter().any(|item| tray_key(&item.key) == command && !item.visible))
        })
    }

    /// A command can also be hidden by the custom order. Choosing a visible
    /// display style should reveal it in that same draft, without saving it.
    pub(super) fn reveal_menu_item(&mut self, command: &str) {
        for field in &mut self.fields {
            if let Widget::Ordering(list) = &mut field.widget
                && list.tray
                && let Some(item) = list.items.iter_mut().find(|i| tray_key(&i.key) == command)
                && !item.visible
            {
                item.visible = true;
                list.change = Change::Edited;
            }
        }
    }
}

pub(super) fn menu_preview(app: &JetClash, d: &Dialog, modal: &Modal, cx: &App) -> Div {
    let p = modal.p;
    let short = modal.height < 620.;
    let v = d.values(cx);
    let rtl = i18n::rtl();
    let mut list = col().min_w_0().gap(px(1.)).p(px(8.));
    let mut labels = Vec::new();
    let mut compact = false;
    let mut dock_fallback = false;
    match v.tray_order(&app.state.preferences.tray_menu) {
        Ok(menu) => {
            compact = menu.is_empty();
            dock_fallback = cfg!(target_os = "macos")
                && !app.state.preferences.show_in_dock
                && !compact
                && !menu.iter().any(|id| tray_key(id) == "dashboard");
            for entry in app.tray_preview(menu, v.get("groups"), v.on("inline")) {
                let line = match entry {
                    MenuPreviewRow::Separator => divider(p).my(px(if short { 2. } else { 4. })),
                    MenuPreviewRow::Section(title) => {
                        text(title, 11., p.muted).px(px(8.)).truncate()
                    }
                    MenuPreviewRow::Command {
                        label,
                        checked,
                        submenu,
                        enabled,
                    } => {
                        labels.push(label.clone());
                        row()
                            .when(rtl, |s| s.flex_row_reverse())
                            .gap(px(5.))
                            .px(px(4.))
                            .h(px(if short { 22. } else { 25. }))
                            .min_w_0()
                            .child(
                                center()
                                    .w(px(14.))
                                    .flex_shrink_0()
                                    .when(checked, |s| s.child(icon(Icon::Check, 13., p.ink))),
                            )
                            .child(
                                text(label, 13., if enabled { p.ink } else { p.muted })
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .when(rtl, |s| s.text_right()),
                            )
                            .when(submenu, |s| {
                                s.child(icon(
                                    if rtl { Icon::Left } else { Icon::Right },
                                    12.,
                                    p.dim,
                                ))
                            })
                    }
                };
                list = list.child(line.flex_shrink_0());
            }
        }
        Err(error) => {
            labels.push(error.to_string());
            list = list.child(
                text(error.to_string(), 13., p.amber)
                    .whitespace_normal()
                    .p(px(8.)),
            );
        }
    }
    col()
        .gap(px(10.))
        .min_h_0()
        .min_w_0()
        .child(strong(t("Menu preview"), 14., p.ink).when(rtl, |s| s.text_right()))
        .child(
            list.id("tray-menu-preview")
                .test_support()
                .role(Role::Group)
                .aria_label(labels.join("\n"))
                .rounded(px(p.radius.row))
                .bg(p.surface_alt)
                .border_1()
                .border_color(p.edge)
                .min_h_0()
                .overflow_y_scroll(),
        )
        .when(compact, |s| {
            s.child(
                text(
                    t("The default menu groups less-used commands under More actions."),
                    12.,
                    p.dim,
                )
                .whitespace_normal()
                .flex_shrink_0()
                .when(rtl, |s| s.text_right()),
            )
        })
        .when(dock_fallback, |s| {
            s.child(
                text(
                    t("Show JetClash stays available while the Dock icon is hidden."),
                    12.,
                    p.dim,
                )
                .whitespace_normal()
                .flex_shrink_0()
                .when(rtl, |s| s.text_right()),
            )
        })
}

fn tray_label(key: &str) -> Label {
    match key {
        "dashboard" => t("Show window"),
        "separator" => t("Separator"),
        "outbound_modes" => t("Proxy mode"),
        "proxies" => t("Proxy groups"),
        "profiles" => t("Profiles"),
        "system_proxy" => t("System proxy"),
        "tun_mode" => t("TUN mode"),
        "tray_speed" if cfg!(target_os = "macos") => t("tray::Show speed in menu bar"),
        "tray_speed" => t("Show speed in tray"),
        "copy_env" => t("Copy environment variables"),
        "close_all_connections" => t("Close all connections"),
        "toggle_core" => t("Start or stop core"),
        "restart_clash" => t("Restart core"),
        "restart_app" => t("Restart app"),
        "lightweight_mode" => t("Lightweight mode"),
        "conf_dir" => t("Configuration folder"),
        "logs_dir" => t("Logs folder"),
        "settings" => t("Settings"),
        "about" => t("About"),
        "check_updates" => t("Check for updates"),
        "exit" => t("Quit"),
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
            let key = jetclash_desktop::tray_key(raw);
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
        let suppressed = |item: &Item| groups_hidden && tray_key(&item.key) == "proxies";
        let tray = self.tray;
        let commands = self
            .items
            .iter()
            .filter(|i| tray_key(&i.key) != "separator");
        let visible_count = commands
            .clone()
            .filter(|i| i.visible && !suppressed(i))
            .count();
        let total = commands.count();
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
                    && let Widget::Choice(value, choices) = &mut field.widget
                    && let Some(&(submenu, _, _)) = choices.first()
                {
                    // Older profiles use an empty string for the submenu.
                    *value = submenu.into();
                }
                d.error = None;
                cx.notify();
            }
        };
        body.when(tray, |s| s.gap(px(5.)))
            .child(
                col()
                    .flex_shrink_0()
                    .when(tray, |s| s.mt(px(5.)).mb(px(3.)))
                    .gap(px(4.))
                    .child(
                        row()
                            .when(i18n::rtl(), |s| s.flex_row_reverse())
                            .flex_wrap()
                            .gap(px(8.))
                            .child(strong(d.fields[idx].label, 14., p.ink))
                            .when(tray, |s| {
                                s.child(text(format!("{visible_count}/{total}"), 12., p.dim))
                            })
                            .child(spacer())
                            .child(
                                action(
                                    format!("{key}-reset"),
                                    if tray {
                                        t("Reset list")
                                    } else {
                                        t("Restore defaults")
                                    },
                                    Some(Icon::Refresh),
                                    false,
                                    p,
                                )
                                .on_click(
                                    cx.listener(move |app, _, _, cx| edit(app, Op::Reset, cx)),
                                ),
                            ),
                    )
                    .child(
                        text(
                            t("Drag or press ↑ ↓ to reorder. Space toggles visibility."),
                            12.,
                            p.dim,
                        )
                        .whitespace_normal(),
                    ),
            )
            .children(self.items.iter().enumerate().map(|(at, item)| {
                let uid = item.id;
                let separator = tray && tray_key(&item.key) == "separator";
                let suppressed = suppressed(item);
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
                            .test_support()
                            .role(Role::Group)
                            .aria_label(label)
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
                                if visible { t("Visible") } else { t("Hidden") }
                            ),
                        )
                        .flex_1()
                        .min_w_0()
                        .min_h(px(if separator {
                            26.
                        } else if tray {
                            32.
                        } else {
                            36.
                        }))
                        .when(tray, |s| s.aria_selected(visible).px(px(5.)))
                        .when(i18n::rtl(), |s| s.flex_row_reverse())
                        .gap(px(8.))
                        .rounded(px(p.radius.row))
                        .hover(move |s| s.bg(p.hover))
                        .child(
                            text(
                                label,
                                if separator { 11. } else { 14. },
                                if !visible || separator {
                                    p.muted
                                } else {
                                    p.ink
                                },
                            )
                            .when(!separator, |s| s.flex_1())
                            .when(i18n::rtl(), |s| s.text_right())
                            .min_w_0()
                            .whitespace_normal(),
                        )
                        .when(separator, |s| {
                            s.child(div().flex_1().h(px(1.)).bg(if visible {
                                p.edge
                            } else {
                                p.line
                            }))
                        })
                        .when(tray, |s| {
                            s.child(if visible {
                                icon(Icon::Eye, 17., p.dim)
                            } else {
                                icon(Icon::EyeOff, 17., p.muted)
                            })
                        })
                        .when(!tray, |s| s.child(switch(visible, p)))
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
                            ("up", Icon::Up, t("Move up"), at.saturating_sub(1)),
                            ("down", Icon::Down, t("Move down"), at + 1),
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
                            .when(separator, |s| s.h(px(26.)))
                            .when(!enabled, |s| {
                                s.opacity(0.35).cursor_default().tab_stop(false)
                            })
                            .when(enabled, |s| {
                                s.on_click(cx.listener(move |app, _, _, cx| {
                                    edit(app, Op::Move(uid, dest), cx)
                                }))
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
        assert_eq!(list.items.len(), 8);
        let mut values = Values::default();
        list.write(&mut values, "order");
        assert!(!values.on("order"));
        list.apply(Op::Toggle(1));
        list.apply(Op::Move(2, 0));
        list.write(&mut values, "order");
        assert_eq!(&values.lines("order")[..3], ["logs", "profiles", "home"]);
        assert_eq!(values.lines("hidden_pages"), ["home"]);
        assert!(values.lines("order").iter().any(|s| s == "traffic"));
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
    fn empty_or_suppressed_custom_menu_is_distinct_from_a_reset() {
        let mut draft = Values::default();
        assert!(draft.tray_order(&[]).unwrap().is_empty());
        draft.text.insert("groups", "hidden".into());
        assert!(draft.tray_order(&["tray_proxies".into()]).is_err());
        draft.flags.insert("menu", true);
        for invalid in ["", "separator", "tray_separator\nproxies"] {
            draft.text.insert("menu", invalid.into());
            assert!(draft.tray_order(&["exit".into()]).is_err());
        }
        draft.text.insert("menu", "tray_speed".into());
        assert_eq!(draft.tray_order(&[]).unwrap(), ["tray_speed"]);
        draft.text.insert("menu", "exit\n".repeat(129));
        assert!(draft.tray_order(&[]).is_err());
        draft.text.remove("menu");
        draft.flags.insert("reset_menu", true);
        assert!(draft.tray_order(&["exit".into()]).unwrap().is_empty());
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
    fn tray_speed_survives_reordering() {
        let mut list = List::tray(&["tray_speed".into(), "exit".into(), "tray_tray_speed".into()]);
        list.apply(Op::Move(0, 1));
        let mut values = Values::default();
        list.write(&mut values, "menu");
        assert_eq!(values.lines("menu"), ["exit", "tray_speed"]);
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
