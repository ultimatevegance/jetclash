use super::*;

#[derive(Clone)]
pub(in crate::ui) struct Level {
    pub(super) profile: Uuid,
    mode: Mode,
    groups: Rc<[String]>,
    index: usize,
}

fn single_member(kind: &str) -> bool {
    ["select", "selector", "urltest", "url-test", "fallback"]
        .iter()
        .any(|s| kind.eq_ignore_ascii_case(s))
}

pub(super) fn pool(kind: &str) -> bool {
    ["loadbalance", "load-balance", "relay"]
        .iter()
        .any(|s| kind.eq_ignore_ascii_case(s))
}

// A partial chain could make a missing group look like a concrete node.
// Keep the original tile on any inconsistent edge, including a cycle.
pub(super) fn path<'a>(root: &'a Group, groups: &'a [Group]) -> Vec<&'a Group> {
    let mut chain = vec![root];
    let mut group = root;
    let mut remaining = None;
    while !group.hidden && single_member(&group.kind) && !group.now.is_empty() {
        let Some(node) = group.nodes.iter().find(|n| n.name == group.now) else {
            break;
        };
        if node.kind.is_empty() {
            break;
        }
        if matches!(
            node.name.as_str(),
            "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "PASS-RULE" | "COMPATIBLE"
        ) {
            return chain;
        }
        if node.name == "GLOBAL" || pool(&node.kind) {
            break;
        }
        if !single_member(&node.kind) {
            if !groups.iter().any(|g| g.name == node.name) {
                return chain;
            }
            break;
        }
        // Build the index only on the first nested hop. Removing each visited
        // group bounds the walk even for a long cycle in a controller snapshot.
        let unvisited = remaining.get_or_insert_with(|| {
            groups
                .iter()
                .filter(|g| g.name != root.name)
                .map(|g| (g.name.as_str(), g))
                .collect::<HashMap<_, _>>()
        });
        let Some(next) = unvisited.remove(node.name.as_str()) else {
            break;
        };
        if next.kind != node.kind {
            break;
        }
        chain.push(next);
        group = next;
    }
    chain.truncate(1);
    chain
}

impl Level {
    pub(super) fn new(app: &JetClash, chain: &[&Group]) -> Self {
        Self {
            profile: app.state.active,
            mode: app.state.network.mode,
            groups: chain.iter().map(|g| g.name.clone()).collect(),
            index: 0,
        }
    }

    fn matches(&self, profile: Uuid, mode: Mode, chain: &[&Group]) -> bool {
        self.profile == profile
            && self.mode == mode
            && self.groups.iter().eq(chain.iter().map(|g| &g.name))
    }

    pub(in crate::ui) fn live<'a>(&self, app: &'a JetClash) -> Option<&'a Group> {
        let chain = path(app.route()?, &app.groups);
        if !self.matches(app.state.active, app.state.network.mode, &chain) {
            return None;
        }
        chain.get(self.index).copied()
    }

    fn step(&self, index: usize, p: Palette, cx: &Context<JetClash>) -> Button {
        let mut target = self.clone();
        target.index = index;
        let forward = index > self.index;
        let (id, label) = if forward {
            ("quick-member-next", t("下一级代理组", "Child group"))
        } else {
            ("quick-member-back", t("上一级代理组", "Parent group"))
        };
        let glyph = if forward != i18n::rtl() {
            Icon::Right
        } else {
            Icon::Left
        };
        tool(id, format!("{label} · {}", self.groups[index]), glyph, p).on_click(cx.listener(
            move |app, _, _, cx| {
                if target.live(app).is_some() {
                    app.home.level = Some(target.clone());
                    cx.notify();
                }
            },
        ))
    }
}

impl JetClash {
    pub(super) fn member_browser(
        &self,
        chain: &[&Group],
        short: bool,
        p: Palette,
        cx: &Context<Self>,
    ) -> Option<Div> {
        let level = self
            .home
            .level
            .as_ref()
            .filter(|l| l.matches(self.state.active, self.state.network.mode, chain))?;
        let i = level.index;
        let group = chain.get(i)?;
        let caption = format!("{}/{} · {}", i + 1, chain.len(), group.name);
        let detail = format!(
            "{} · {}: {}",
            group.name,
            t("当前成员", "Current member"),
            group.now
        );
        let content = tile_text(caption, &group.now, short, p);
        let mut body = row()
            .size_full()
            .px(px(8.))
            .gap(px(4.))
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .when(i > 0, |s| s.child(level.step(i - 1, p, cx)));
        if group.selectable {
            let target = level.clone();
            body = body.child(
                p.hit(
                    "quick-member-switch",
                    format!("{} · {detail}", t("切换节点", "Switch proxy")),
                )
                .tooltip(move |w, cx| Tooltip::new(detail.clone()).build(w, cx))
                .flex_1()
                .min_w_0()
                .h_full()
                .gap(px(4.))
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .hover(move |s| s.bg(p.hover))
                .child(content)
                .child(icon(Icon::Proxies, 16., p.blue))
                .on_click(cx.listener(move |app, _, w, cx| {
                    app.quick_member(target.clone(), w, cx);
                })),
            );
        } else {
            body = body.child(
                row()
                    .id("quick-member-info")
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .tooltip(move |w, cx| Tooltip::new(detail.clone()).build(w, cx))
                    .child(content),
            );
        }
        Some(
            card(p).flex_1().h_full().child(
                body.when(i + 1 < chain.len(), |s| s.child(level.step(i + 1, p, cx)))
                    .child(
                        tool(
                            "quick-member-close",
                            t("关闭层级视图", "Close group view"),
                            Icon::X,
                            p,
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.home.level = None;
                            cx.notify();
                        })),
                    ),
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Group, Level, Mode, Node, Rc, Uuid, path};

    fn selector(name: &str, now: &str, kind: &str) -> Group {
        Group {
            name: name.into(),
            kind: "Selector".into(),
            now: now.into(),
            selectable: true,
            nodes: vec![Node {
                name: now.into(),
                kind: kind.into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn names(groups: &[Group]) -> Vec<&str> {
        path(&groups[0], groups)
            .iter()
            .map(|g| g.name.as_str())
            .collect()
    }

    #[test]
    fn follows_only_the_live_member_including_global_and_direct() {
        let mut groups = [
            selector("GLOBAL", "A", "Selector"),
            selector("B", "DIRECT", "Direct"),
            selector("A", "B", "Selector"),
            selector("DIRECT", "wrong", "Http"),
        ];
        assert_eq!(names(&groups), ["GLOBAL", "A", "B"]);
        groups[2] = selector("A", "server", "Http");
        assert_eq!(names(&groups), ["GLOBAL", "A"]);
        groups[0] = selector("GLOBAL", "DIRECT", "Direct");
        assert_eq!(names(&groups), ["GLOBAL"]);
    }

    #[test]
    fn rejects_incomplete_or_cyclic_paths_even_after_valid_hops() {
        let mut groups = [
            selector("root", "A", "Selector"),
            selector("A", "B", "Selector"),
            selector("B", "server", "Http"),
        ];
        assert_eq!(names(&groups), ["root", "A", "B"]);
        assert_eq!(names(&groups[..2]), ["root"]);
        groups[2].hidden = true;
        assert_eq!(names(&groups), ["root"]);
        groups[2].hidden = false;
        groups[2].nodes.clear();
        assert_eq!(names(&groups), ["root"]);
        for next in ["A", "B", "root", "GLOBAL", ""] {
            groups[2] = selector("B", next, "Selector");
            assert_eq!(names(&groups), ["root"], "{next}");
        }
    }

    #[test]
    fn global_rejects_mismatched_edges_and_unresolved_terminal_members() {
        let mut groups = [
            selector("GLOBAL", "A", "Selector"),
            selector("A", "DIRECT", "Direct"),
        ];
        groups[1].selectable = false;
        assert_eq!(names(&groups), ["GLOBAL", "A"]);
        groups[1].kind = "Fallback".into();
        assert_eq!(names(&groups), ["GLOBAL"]);
        groups[0].nodes[0].kind = "Fallback".into();
        groups[1].nodes[0].kind.clear();
        assert_eq!(names(&groups), ["GLOBAL"]);
    }

    #[test]
    fn never_derives_a_single_member_from_a_pool_or_relay() {
        for kind in ["LoadBalance", "load-balance", "Relay"] {
            let mut groups = [
                selector("root", "pool", kind),
                selector("pool", "server", "Http"),
            ];
            groups[1].kind = kind.into();
            assert_eq!(names(&groups), ["root"]);
        }
    }

    #[test]
    fn group_view_follows_live_leaf_changes_but_requires_the_same_context() {
        let mut groups = [
            selector("root", "A", "URLTest"),
            selector("A", "one", "Http"),
        ];
        groups[1].kind = "URLTest".into();
        let profile = Uuid::from_u128(1);
        let level = Level {
            profile,
            mode: Mode::Rule,
            groups: Rc::from(["root".to_string(), "A".to_string()]),
            index: 1,
        };
        groups[1].now = "two".into();
        groups[1].nodes[0].name = "two".into();
        let chain = path(&groups[0], &groups);
        assert!(level.matches(profile, Mode::Rule, &chain));
        assert!(!level.matches(profile, Mode::Global, &chain));
        assert!(!level.matches(Uuid::from_u128(2), Mode::Rule, &chain));
        assert!(!level.matches(profile, Mode::Rule, &chain[..1]));
        assert_eq!(chain[level.index].now, "two");
    }
}
