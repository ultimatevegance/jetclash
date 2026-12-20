use super::*;
use gpui_kit::base::FocusTrapElement;

pub(super) struct ChainEditor {
    id: Uuid,
    original: Arc<State>,
    hops: Vec<String>,
    group: Option<String>,
    search: Entity<InputState>,
    cursor: usize,
    list: UniformListScrollHandle,
    catalog: Catalog,
    ticket: Option<u64>,
    error: Option<&'static str>,
}

pub(super) enum Catalog {
    Loading,
    // Scripts can change the registry. Only the worker runs them.
    Live,
    Inline(HashSet<String>),
}

impl Catalog {
    pub(super) fn load(state: &State) -> Self {
        let profile = state.active();
        if !state.global.script.trim().is_empty() || !profile.enhancement.script.trim().is_empty() {
            return Self::Live;
        }
        let config = jetclash::runtime::config::parse(&profile.yaml).and_then(|input| {
            jetclash_enhance::apply_with_options(
                input,
                &profile.name,
                &state.global,
                &profile.enhancement,
                state.network.builtins,
                profile.dns_enabled(&state.network),
            )
        });
        let Ok(config) = config else {
            return Self::Live;
        };
        // apply_proxy_chain writes only the profile's proxies array. A provider
        // member is usable if it also resolves to one unambiguous inline node.
        let mut names = HashSet::new();
        let mut duplicates = HashSet::new();
        for name in config["proxies"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|n| n["name"].as_str())
        {
            if !names.insert(name.to_owned()) {
                duplicates.insert(name);
            }
        }
        names.retain(|n| !duplicates.contains(n.as_str()));
        Self::Inline(names)
    }

    pub(super) fn nodes<'a>(&self, groups: &'a [Group]) -> Vec<&'a Node> {
        let mut seen: HashSet<_> = groups.iter().map(|g| g.name.as_str()).collect();
        groups
            .iter()
            .flat_map(|g| &g.nodes)
            .filter(|n| {
                !n.kind.is_empty()
                    && !n.name.trim().is_empty()
                    && !matches!(
                        n.name.as_str(),
                        "DIRECT"
                            | "REJECT"
                            | "REJECT-DROP"
                            | "PASS"
                            | "PASS-RULE"
                            | "COMPATIBLE"
                            | "GLOBAL"
                    )
                    && match self {
                        Self::Loading => false,
                        Self::Live => true,
                        Self::Inline(names) => names.contains(&n.name),
                    }
                    && seen.insert(n.name.as_str())
            })
            .collect()
    }
}

fn current(original: &State, state: &State, id: Uuid) -> bool {
    original.active == state.active
        && original.global == state.global
        && matches!((original.profile(id), state.profile(id)), (Ok(old), Ok(new)) if old == new)
}

fn valid(hops: &[String]) -> bool {
    let mut seen = HashSet::new();
    hops.len() >= 2 && hops.iter().all(|n| !n.trim().is_empty() && seen.insert(n))
}

fn targets<'a>(groups: &'a [Group], hops: &[String]) -> Vec<&'a Group> {
    groups
        .iter()
        .filter(|g| {
            g.selectable && hops.len() >= 2 && g.nodes.iter().any(|n| Some(&n.name) == hops.last())
        })
        .collect()
}

#[derive(Clone, Copy)]
enum Submit {
    Save,
    Connect,
    Disconnect,
}

impl ChainEditor {
    fn matches(&self, groups: &[Group], cx: &App) -> Vec<(String, String)> {
        let query = self.search.read(cx).value().trim().to_lowercase();
        self.catalog
            .nodes(groups)
            .into_iter()
            .filter(|n| {
                !self.hops.contains(&n.name)
                    && (query.is_empty()
                        || n.name.to_lowercase().contains(&query)
                        || n.kind.to_lowercase().contains(&query))
            })
            .map(|n| (n.name.clone(), n.kind.clone()))
            .collect()
    }

    fn issue(&self, app: &JetClash) -> Option<&'static str> {
        if !current(&self.original, &app.state, self.id)
            || app.state.active != self.id
            || !app.core.running
        {
            Some(t(
                "配置或内核已变更，请重新打开。",
                "Profile or core changed. Reopen the editor.",
            ))
        } else if matches!(self.catalog, Catalog::Loading) {
            Some(t("正在读取节点…", "Reading proxies…"))
        } else if !self.hops.is_empty() && !valid(&self.hops) {
            Some(t(
                "请添加至少两个不同节点。",
                "Add at least two distinct proxies.",
            ))
        } else if !self.hops.is_empty() {
            let names: HashSet<_> = self
                .catalog
                .nodes(&app.groups)
                .into_iter()
                .map(|n| &n.name)
                .collect();
            self.hops.iter().any(|n| !names.contains(n)).then(|| {
                t(
                    "节点已不可用，请移除或手动编辑。",
                    "A hop is unavailable. Remove it or edit manually.",
                )
            })
        } else {
            None
        }
    }
}

impl JetClash {
    pub(super) fn open_chain(&mut self, id: Uuid, w: &mut Window, cx: &mut Context<Self>) {
        if self.modal() {
            return;
        }
        let Ok(profile) = self.state.profile(id) else {
            return;
        };
        let hops = profile.chain.clone().unwrap_or_default();
        if id != self.state.active || !self.core.running || self.groups.is_empty() {
            return self.manual_chain(id, hops, w, cx);
        }
        let search = cx.new(|cx| {
            InputState::new(w, cx).placeholder(t("搜索节点或协议", "Search name or protocol"))
        });
        cx.subscribe(&search, |app, input, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change)
                && let Some(d) = &mut app.chain_editor
                && d.search == input
            {
                d.cursor = 0;
                d.list.scroll_to_item(0, ScrollStrategy::Top);
                cx.notify();
            }
        })
        .detach();
        self.modal_focus.focus(w, cx);
        search.update(cx, |s, cx| s.focus(w, cx));
        self.profile_menu = None;
        self.notice = None;
        let original = self.state.clone();
        let token = search.entity_id();
        self.chain_editor = Some(ChainEditor {
            id,
            original: original.clone(),
            hops,
            search,
            group: None,
            cursor: 0,
            list: UniformListScrollHandle::new(),
            catalog: Catalog::Loading,
            ticket: None,
            error: None,
        });
        let task = cx
            .background_executor()
            .spawn(async move { Catalog::load(&original) });
        cx.spawn(async move |view, cx| {
            let catalog = task.await;
            let _ = view.update(cx, |app, cx| {
                if let Some(d) = &mut app.chain_editor
                    && d.search.entity_id() == token
                {
                    d.catalog = catalog;
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    fn manual_chain(
        &mut self,
        id: Uuid,
        hops: Vec<String>,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let original = self.state.clone();
        let disabled = hops.is_empty()
            && original
                .profile(id)
                .is_ok_and(|p| p.chain.as_ref().is_some_and(Vec::is_empty));
        let form = dialog::Form::new(t("手动编辑代理链", "Edit chain manually"), Icon::Link)
            .caption(t("每行一个配置内节点名，从入口到出口。留空恢复原配置。", "One inline proxy name per line, entry to exit. Leave blank to restore the profile default."))
            .area("hops",t("节点顺序", "Proxy order"),hops.join("\n"),"")
            .flag("clear",t("留空时断开所有代理链", "Disconnect all chains when blank"),disabled);
        self.form(form, w, cx, move |app, v| {
            anyhow::ensure!(
                current(&original, &app.state, id),
                "{}",
                t(
                    "配置已变更，请重新打开。",
                    "Profile changed. Reopen the editor."
                )
            );
            let hops = v.lines("hops");
            anyhow::ensure!(
                hops.is_empty() || valid(&hops),
                "{}",
                t(
                    "请添加至少两个不同节点。",
                    "Add at least two distinct proxies."
                )
            );
            Ok(Command::Chain(
                id,
                (!hops.is_empty() || v.on("clear")).then_some(hops),
            ))
        });
    }

    pub(super) fn close_chain(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self
            .chain_editor
            .as_ref()
            .is_some_and(|d| d.ticket.is_none())
        {
            self.chain_editor = None;
            self.focus.focus(w, cx);
            cx.notify();
        }
    }

    pub(super) fn chain_done(
        &mut self,
        ticket: u64,
        outcome: &Result<(), String>,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(d) = self
            .chain_editor
            .as_mut()
            .filter(|d| d.ticket == Some(ticket))
        else {
            return false;
        };
        d.ticket = None;
        if outcome.is_ok() {
            self.close_chain(w, cx);
        } else {
            d.error = Some(t(
                "无法应用。请检查配置内节点和代理组。",
                "Could not apply. Check inline proxy names and the exit group.",
            ));
            cx.notify();
        }
        true
    }

    fn edit_chain(&mut self, cx: &mut Context<Self>, change: impl FnOnce(&mut Vec<String>)) {
        let Some(d) = self.chain_editor.as_mut().filter(|d| d.ticket.is_none()) else {
            return;
        };
        let exit = d.hops.last().cloned();
        change(&mut d.hops);
        if exit.as_ref() != d.hops.last() {
            d.group = None;
        }
        d.error = None;
        cx.notify();
    }

    fn add_hop(&mut self, name: String, w: &mut Window, cx: &mut Context<Self>) {
        let Some(d) = &self.chain_editor else { return };
        if d.ticket.is_some()
            || d.hops.contains(&name)
            || !d.catalog.nodes(&self.groups).iter().any(|n| n.name == name)
        {
            return;
        }
        let input = d.search.clone();
        self.edit_chain(cx, |hops| hops.push(name));
        input.update(cx, |s, cx| {
            s.set_value("", w, cx);
            s.focus(w, cx);
        });
    }

    fn submit_chain(&mut self, submit: Submit, cx: &mut Context<Self>) {
        let Some(d) = &self.chain_editor else { return };
        if d.ticket.is_some()
            || !current(&d.original, &self.state, d.id)
            || self.state.active != d.id
            || !self.core.running
        {
            return;
        }
        let id = d.id;
        let cmd = match submit {
            Submit::Disconnect => Command::Chain(id, Some(vec![])),
            _ if d.issue(self).is_some() => return,
            Submit::Save => Command::Chain(id, (!d.hops.is_empty()).then(|| d.hops.clone())),
            Submit::Connect => {
                let Some(group) = &d.group else { return };
                if !targets(&self.groups, &d.hops)
                    .iter()
                    .any(|g| &g.name == group)
                {
                    return;
                }
                Command::ConnectChain {
                    id,
                    hops: d.hops.clone(),
                    group: group.clone(),
                }
            }
        };
        let ticket = self.dispatch(cmd, cx);
        if let Some(d) = &mut self.chain_editor {
            d.ticket = ticket;
            d.error = ticket
                .is_none()
                .then(|| t("无法发送请求。", "Could not send request."));
        }
    }

    fn chain_search(&self, d: &ChainEditor, h: f32, p: Palette, cx: &Context<Self>) -> Div {
        let items = d.matches(&self.groups, cx);
        let cursor = d.cursor.min(items.len().saturating_sub(1));
        let search = dialog::field_shell(p)
            .h(px(36.))
            .child(icon(Icon::Search, 16., p.dim))
            .child(
                Input::new(&d.search)
                    .aria_label(t("搜索节点", "Find proxies"))
                    .appearance(false)
                    .text_size(px(14.)),
            )
            .capture_key_down(cx.listener(|app, e: &KeyDownEvent, w, cx| {
                let key = e.keystroke.key.as_str();
                if !matches!(key, "up" | "down" | "enter") {
                    return;
                }
                let Some(d) = &mut app.chain_editor else {
                    return;
                };
                cx.stop_propagation();
                let items = d.matches(&app.groups, cx);
                if items.is_empty() {
                    return;
                }
                let i = d.cursor.min(items.len() - 1);
                if key == "enter" {
                    app.add_hop(items[i].0.clone(), w, cx);
                } else {
                    d.cursor = if key == "up" {
                        i.saturating_sub(1)
                    } else {
                        (i + 1).min(items.len() - 1)
                    };
                    d.list.scroll_to_item(d.cursor, ScrollStrategy::Center);
                    cx.notify();
                }
            }));
        let view = cx.entity();
        let left = col().min_w_0().gap(px(8.)).child(search);
        if items.is_empty() {
            return left.child(
                text(
                    if matches!(d.catalog, Catalog::Loading) {
                        t("正在读取…", "Loading…")
                    } else {
                        t("没有匹配的配置内节点。", "No matching inline proxies.")
                    },
                    14.,
                    p.dim,
                )
                .p(px(12.)),
            );
        }
        left.child(
            uniform_list("chain-results", items.len(), move |range, _, cx| {
                view.update(cx, |_, cx| {
                    range
                        .map(|i| {
                            let (name, kind) = &items[i];
                            let hop = name.clone();
                            div().h(px(40.)).child(
                                p.hit(("chain-add", i), format!("{} {}", t("添加", "Add"), name))
                                    .h(px(36.))
                                    .w_full()
                                    .gap(px(8.))
                                    .px(px(8.))
                                    .rounded(px(p.radius.row))
                                    .when(i == cursor, |s| s.bg(p.tint))
                                    .hover(move |s| s.bg(p.hover))
                                    .child(icon(Icon::Plus, 16., p.blue))
                                    .child(
                                        text(name.clone(), 14., p.ink)
                                            .flex_1()
                                            .min_w_0()
                                            .truncate(),
                                    )
                                    .child(text(kind.clone(), 12., p.dim).max_w(px(86.)).truncate())
                                    .on_click(cx.listener(move |app, _, w, cx| {
                                        app.add_hop(hop.clone(), w, cx)
                                    })),
                            )
                        })
                        .collect()
                })
            })
            .track_scroll(&d.list)
            .h(px(h - 44.))
            .w_full(),
        )
    }

    fn chain_order(&self, d: &ChainEditor, h: f32, p: Palette, cx: &Context<Self>) -> Div {
        let count = d.hops.len();
        let mut list = col()
            .id("chain-order")
            .overflow_y_scroll()
            .h(px(h - 44.))
            .gap(px(8.));
        if count == 0 {
            list = list.child(
                text(
                    t(
                        "按顺序添加节点。空链保存后将恢复原配置。",
                        "Add proxies in order. Saving an empty list restores the profile default.",
                    ),
                    14.,
                    p.dim,
                )
                .whitespace_normal()
                .p(px(12.)),
            );
        }
        for (i, name) in d.hops.iter().enumerate() {
            let label = if i == 0 {
                t("入口", "Entry").to_owned()
            } else if i + 1 == count {
                t("出口", "Exit").to_owned()
            } else {
                (i + 1).to_string()
            };
            let mut item = row()
                .bg(p.surface_alt)
                .rounded(px(p.radius.row))
                .h(px(36.))
                .flex_shrink_0()
                .pl(px(8.))
                .pr(px(4.))
                .child(strong(label, 12., p.blue).w(px(43.)))
                .child(text(name.clone(), 14., p.ink).flex_1().min_w_0().truncate());
            for (id, title, glyph, to) in [
                (
                    "chain-up",
                    t("上移", "Move up"),
                    Icon::ArrowUp,
                    i.checked_sub(1),
                ),
                (
                    "chain-down",
                    t("下移", "Move down"),
                    Icon::ArrowDown,
                    (i + 1 < count).then_some(i + 1),
                ),
                ("chain-remove", t("移除", "Remove"), Icon::X, Some(i)),
            ] {
                if let Some(to) = to {
                    item = item.child(
                        tool((id, i), format!("{title} {name}"), glyph, p)
                            .size(px(32.))
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.edit_chain(cx, |hops| {
                                    if i.max(to) < hops.len() {
                                        if i == to {
                                            hops.remove(i);
                                        } else {
                                            hops.swap(i, to);
                                        }
                                    }
                                })
                            })),
                    );
                } else {
                    item = item.child(div().w(px(32.)).flex_shrink_0());
                }
            }
            list = list.child(item);
        }
        col()
            .min_w_0()
            .gap(px(8.))
            .child(
                row()
                    .h(px(36.))
                    .child(strong(
                        format!("{}  ({count})", t("入口 → 出口", "Entry → Exit")),
                        14.,
                        p.ink,
                    ))
                    .child(spacer())
                    .child(
                        link("chain-clear", t("清空", "Clear"), p)
                            .on_click(cx.listener(|app, _, _, cx| app.edit_chain(cx, Vec::clear))),
                    ),
            )
            .child(list)
    }

    pub(super) fn chain_overlay(
        &self,
        p: Palette,
        width: f32,
        height: f32,
        cx: &Context<Self>,
    ) -> Div {
        let Some(d) = &self.chain_editor else {
            return div();
        };
        let busy = d.ticket.is_some();
        let modal = dialog::Modal::new(p, width, height, 840.);
        let stacked = modal.content_width() < 620.;
        let available = modal.height - 2. * modal.padding - 6. * modal.gap - 148.;
        let h = if stacked {
            ((available - 65.) / 2.).clamp(124., 240.)
        } else {
            available.clamp(164., 360.)
        };
        let issue = d.issue(self);
        let choices = targets(&self.groups, &d.hops);
        let selected = choices.iter().any(|g| Some(&g.name) == d.group.as_ref());
        let mut groups = row()
            .id("chain-groups")
            .overflow_x_scroll()
            .gap(px(8.))
            .h(px(36.))
            .flex_1()
            .min_w_0();
        if choices.is_empty() {
            groups = groups.child(text(
                if d.hops.len() < 2 {
                    t("添加出口后选择代理组", "Add an exit to choose a group")
                } else {
                    t(
                        "没有包含出口的可选代理组",
                        "No selectable group contains this exit",
                    )
                },
                14.,
                p.dim,
            ));
        }
        for (i, g) in choices.into_iter().enumerate() {
            let name = g.name.clone();
            let chosen = Some(&name) == d.group.as_ref();
            groups = groups.child(
                segment(("chain-group", i), name.clone(), chosen, p)
                    .flex_shrink_0()
                    .bg(if chosen { p.tint } else { p.surface_alt })
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if let Some(d) = &mut app.chain_editor
                            && d.ticket.is_none()
                        {
                            d.group = Some(name.clone());
                            d.error = None;
                            cx.notify();
                        }
                    })),
            );
        }
        let stale = !current(&d.original, &self.state, d.id) || !self.core.running;
        let mut footer = row()
            .flex_wrap()
            .justify_end()
            .flex_shrink_0()
            .gap(px(8.))
            .child(
                link("chain-manual", t("手动编辑", "Edit manually"), p).on_click(cx.listener(
                    |app, _, w, cx| {
                        let Some(d) = &app.chain_editor else { return };
                        if d.ticket.is_some() || !current(&d.original, &app.state, d.id) {
                            return;
                        }
                        let (id, hops) = (d.id, d.hops.clone());
                        app.close_chain(w, cx);
                        app.manual_chain(id, hops, w, cx);
                    },
                )),
            )
            .child(spacer());
        for (id, label, glyph, submit, disabled) in [
            (
                "chain-disconnect",
                t("断开所有链", "Disconnect all"),
                Icon::Stop,
                Submit::Disconnect,
                stale,
            ),
            (
                "chain-save",
                t("保存", "Save"),
                Icon::Check,
                Submit::Save,
                issue.is_some(),
            ),
            (
                "chain-connect",
                t("保存并连接", "Save & connect"),
                Icon::Link,
                Submit::Connect,
                issue.is_some() || !selected,
            ),
        ] {
            footer = footer.child(
                action(
                    id,
                    label,
                    (!stacked).then_some(glyph),
                    matches!(submit, Submit::Connect),
                    p,
                )
                .when(stacked, |s| s.px(px(12.)))
                .when(disabled || busy, |s| {
                    s.opacity(0.45).cursor_default().tab_stop(false)
                })
                .when(!disabled && !busy, |s| {
                    s.on_click(cx.listener(move |app, _, _, cx| app.submit_chain(submit, cx)))
                }),
            );
        }
        let status = if busy {
            Some(t("处理中…", "Applying…"))
        } else {
            d.error.or(issue)
        };
        let message = status.unwrap_or_else(|| {
            t(
                "仅支持配置内节点。保存会替换所有链；连接还会切换所选组的出口。",
                "Inline proxies only. Save replaces all chains. Connect also selects the exit in the chosen group.",
            )
        });
        let body = col()
            .id("chain-body")
            .min_h_0()
            .overflow_y_scroll()
            .gap(px(modal.gap))
            .child(modal.panes(
                stacked,
                self.chain_search(d, h, p, cx),
                self.chain_order(d, h, p, cx),
            ))
            .child(divider(p))
            .child(
                row()
                    .gap(px(12.))
                    .flex_shrink_0()
                    .child(strong(t("出口代理组", "Exit group"), 14., p.ink).flex_shrink_0())
                    .child(groups),
            )
            .child(
                text(
                    message,
                    12.,
                    if status.is_some() && !busy {
                        p.red
                    } else {
                        p.dim
                    },
                )
                .line_height(px(16.))
                .flex_shrink_0()
                .whitespace_normal(),
            );
        let frame = modal
            .frame()
            .child(
                modal
                    .header(Icon::Link, t("代理链", "Proxy chain"), false)
                    .child(
                        text(profiles::display_name(d.original.active()), 12., p.dim)
                            .line_height(px(16.))
                            .flex_1()
                            .min_w_0()
                            .truncate(),
                    )
                    .child(
                        tool("chain-close", t("关闭", "Close"), Icon::X, p)
                            .on_click(cx.listener(|app, _, w, cx| app.close_chain(w, cx))),
                    ),
            )
            .child(body)
            .child(footer)
            .focus_trap("chain-modal", &self.modal_focus);
        modal.overlay(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::{Catalog, Group, Node, State, Uuid, current, targets, valid};

    fn group(name: &str, selectable: bool, members: &[&str]) -> Group {
        Group {
            name: name.into(),
            selectable,
            nodes: members
                .iter()
                .map(|name| Node {
                    name: (*name).into(),
                    kind: "VMess".into(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn only_distinct_hops_and_selectable_groups_with_the_current_exit() {
        let groups = [
            group("a", true, &["first"]),
            group("b", false, &["last"]),
            group("c", true, &["last"]),
        ];
        let mut hops = vec!["first".into(), "last".into()];
        assert!(valid(&hops));
        assert!(!valid(&hops[..1]));
        assert!(!valid(&["first".into(), "first".into()]));
        assert!(!valid(&["first".into(), " ".into()]));
        let choices = targets(&groups, &hops);
        assert_eq!(choices.len(), 1);
        assert_eq!(choices[0].name, "c");
        hops.reverse();
        assert_eq!(targets(&groups, &hops)[0].name, "a");
        assert!(targets(&groups[1..], &hops).is_empty());
    }

    #[test]
    fn catalog_intersects_enhanced_profile_with_live_members() {
        let mut state = State::default();
        let profile = state.profile_mut(state.active).unwrap();
        profile.yaml = "proxies: [{name: x}, {name: dup}, {name: dup}, {name: absent}]".into();
        profile.enhancement.proxies = "append: [{name: added, type: direct}]".into();
        let groups = [
            group("a", true, &["x", "DIRECT", "dup", "b", "provider"]),
            group("b", true, &["x", "added"]),
        ];
        let catalog = Catalog::load(&state);
        let names = |c: &Catalog| {
            c.nodes(&groups)
                .into_iter()
                .map(|n| n.name.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&catalog), ["x", "added"]);
        state.global.script = "throw new Error()".into();
        assert_eq!(
            names(&Catalog::load(&state)),
            ["x", "dup", "provider", "added"]
        );
    }

    #[test]
    fn stale_drafts_cannot_overwrite_a_changed_profile() {
        let original = State::default();
        let id = original.active;
        let mut state = original.clone();
        assert!(current(&original, &state, id));
        state.profile_mut(id).unwrap().chain = Some(vec![]);
        assert!(!current(&original, &state, id));
        state = original.clone();
        state.active = Uuid::new_v4();
        assert!(!current(&original, &state, id));
    }
}
