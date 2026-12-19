use super::*;
use gpui_kit::base::TestSupportExt;
use jetclash::data::TestSite;

struct DragSite(String);
struct Preview(String, Palette);

impl Render for Preview {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        row()
            .bg(self.1.panel)
            .rounded(px(self.1.radius.row))
            .shadow_md()
            .px(px(12.))
            .py(px(7.))
            .child(
                strong(self.0.clone(), 14., self.1.ink)
                    .max_w(px(240.))
                    .truncate(),
            )
    }
}

fn move_to(sites: &mut Vec<TestSite>, id: &str, target: &str) -> bool {
    let position = |key: &str| sites.iter().position(|s| s.id == key);
    let (Some(from), Some(to)) = (position(id), position(target)) else {
        return false;
    };
    if from == to {
        return false;
    }
    let site = sites.remove(from);
    sites.insert(to, site);
    true
}

impl JetClash {
    pub(in crate::ui) fn edit_sites(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        self.diagnostics.tab = Tab::Sites;
        self.diagnostics.managing_sites = true;
        self.navigate(Watch::Tests, w, cx);
    }

    fn move_site(&mut self, id: &str, target: &str, cx: &mut Context<Self>) {
        let mut next = self.display_preferences().test_sites.clone();
        if move_to(&mut next, id, target) {
            self.prefs(cx, |p| p.test_sites = next);
        }
    }

    fn delete_site(&mut self, site: &TestSite, w: &mut Window, cx: &mut Context<Self>) {
        let mut p = self.display_preferences().clone();
        let Some(index) = p.test_sites.iter().position(|s| s == site) else {
            return;
        };
        p.test_sites.remove(index);
        self.confirm(
            t("删除站点？", "Delete site?").into(),
            format!("{}\n{}", site.name, site.url),
            Command::Preferences(Box::new(p)),
            w,
            cx,
        );
    }

    pub(super) fn site_manager(&self, p: Palette, cx: &mut Context<Self>) -> Div {
        let sites = &self.display_preferences().test_sites;
        let header = flow()
            .gap(px(8.))
            .flex_shrink_0()
            .flex_wrap()
            .child(headline(t("网络检测站点", "Test sites"), p))
            .child(badge(
                format!("{}/{}", sites.len(), TestSite::LIMIT),
                p.blue,
                p,
            ))
            .child(spacer())
            .when(sites.len() < TestSite::LIMIT, |s| {
                s.child(
                    action(
                        "site-add",
                        t("添加站点", "Add site"),
                        Some(Icon::Plus),
                        false,
                        p,
                    )
                    .on_click(cx.listener(|app, _, w, cx| app.edit_site(None, w, cx))),
                )
            })
            .child(
                action("sites-done", t("完成", "Done"), Some(Icon::Check), true, p).on_click(
                    cx.listener(|app, _, w, cx| {
                        app.diagnostics.managing_sites = false;
                        app.navigate(Watch::Tests, w, cx);
                    }),
                ),
            );
        let mut list = scroll("site-manager").gap_0();
        let matcher = self.matcher(cx);
        let mut visible = Vec::new();
        for site in sites {
            if matcher.matches(&site.name) || matcher.matches(&site.url) {
                visible.push(site);
            }
        }
        for (i, &site) in visible.iter().enumerate() {
            let target = site.id.clone();
            let name = site.name.clone();
            let edit = site.clone();
            let delete = site.clone();
            let id = site.id.clone();
            let previous = i.checked_sub(1).map(|i| visible[i].id.clone());
            let next = visible.get(i + 1).map(|s| s.id.clone());
            let moves = [
                ("site-up", Icon::Up, t("上移", "Move up"), previous.clone()),
                (
                    "site-down",
                    Icon::Down,
                    t("下移", "Move down"),
                    next.clone(),
                ),
            ];
            let line = flow()
                .id(format!("site-row-{id}"))
                .h(px(60.))
                .flex_shrink_0()
                .px(px(8.))
                .gap(px(4.))
                .border_b_1()
                .border_color(p.line)
                .capture_key_down(cx.listener(move |app, e: &KeyDownEvent, _, cx| {
                    if !e.keystroke.modifiers.alt {
                        return;
                    }
                    let destination = match e.keystroke.key.as_str() {
                        "up" => &previous,
                        "down" => &next,
                        _ => return,
                    };
                    cx.stop_propagation();
                    if let Some(to) = destination {
                        app.move_site(&id, to, cx);
                    }
                }))
                .drag_over::<DragSite>(move |s, _, _, _| s.bg(p.surface_alt))
                .on_drop(cx.listener(move |app, from: &DragSite, _, cx| {
                    app.move_site(&from.0, &target, cx);
                }))
                .child(
                    center()
                        .id(format!("site-drag-{}", site.id))
                        .test_support()
                        .size(px(32.))
                        .flex_shrink_0()
                        .cursor_grab()
                        .child(icon(Icon::List, 16., p.muted))
                        .on_drag(DragSite(site.id.clone()), move |_, _, _, cx| {
                            cx.new(|_| Preview(name.clone(), p))
                        }),
                )
                .child(
                    col()
                        .flex_1()
                        .min_w_0()
                        .child(strong(site.name.clone(), 14., p.ink).truncate())
                        .child(text(site.url.clone(), 12., p.muted).truncate()),
                )
                .children(moves.into_iter().map(|(key, glyph, label, to)| {
                    let id = site.id.clone();
                    center()
                        .size(px(32.))
                        .flex_shrink_0()
                        .when_some(to, |s, to| {
                            s.child(
                                tool(
                                    format!("{key}-{id}"),
                                    format!("{label} · {}", site.name),
                                    glyph,
                                    p,
                                )
                                .on_click(
                                    cx.listener(move |app, _, _, cx| app.move_site(&id, &to, cx)),
                                ),
                            )
                        })
                }))
                .child(
                    tool(
                        format!("site-edit-{}", site.id),
                        format!("{} · {}", t("编辑站点", "Edit site"), site.name),
                        Icon::Edit,
                        p,
                    )
                    .on_click(
                        cx.listener(move |app, _, w, cx| app.edit_site(Some(edit.clone()), w, cx)),
                    ),
                )
                .child(
                    tool(
                        format!("site-delete-{}", site.id),
                        format!("{} · {}", t("删除", "Delete"), site.name),
                        Icon::Trash,
                        p,
                    )
                    .on_click(cx.listener(move |app, _, w, cx| app.delete_site(&delete, w, cx))),
                );
            list = list.child(line);
        }
        let content = if sites.is_empty() {
            empty(
                Icon::Globe,
                t("暂无站点", "No sites"),
                t(
                    "编辑站点列表，添加要测试的网址。",
                    "Edit the site list to add a URL.",
                ),
                p,
            )
        } else if visible.is_empty() {
            no_matches(p)
        } else {
            col().flex_1().min_h_0().child(list)
        };
        col()
            .flex_1()
            .min_h_0()
            .gap(px(12.))
            .child(header)
            .child(flow().flex_shrink_0().child(text(
                t(
                    "拖动排序，或聚焦按钮后按 Alt + ↑ / ↓",
                    "Drag to reorder or focus a button and press Alt + ↑ / ↓",
                ),
                12.,
                p.muted,
            )))
            .child(card(p).flex_1().min_h_0().child(content))
    }
}

#[cfg(test)]
mod tests {
    use super::{TestSite, move_to};
    #[test]
    fn move_sites_by_id_with_identical_names_and_urls() {
        let mut sites = ["z", "a", "b"]
            .map(|id| TestSite {
                id: id.into(),
                name: "A".into(),
                url: "https://a.invalid/".into(),
            })
            .to_vec();
        let before = sites.clone();
        assert!(move_to(&mut sites, "z", "b"));
        assert_eq!(sites[2].id, "z");
        assert!(move_to(&mut sites, "z", "a"));
        assert!(!move_to(&mut sites, "z", "z"));
        assert!(!move_to(&mut sites, "missing", "a"));
        assert_eq!(sites, before);
    }
}
