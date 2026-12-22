use super::*;

fn label(key: &'static str) -> &'static str {
    match key {
        "name" => t("Name"),
        "type" => t("Type"),
        "server" => t("Server"),
        "port" => t("Port"),
        "username" => t("Username"),
        "password" => t("Password"),
        "cipher" => t("Cipher"),
        "payload" => t("Condition"),
        "target" => t("Policy"),
        "option" => t("Option"),
        "proxies" => t("Members · one per line"),
        "use" => t("Providers · one per line"),
        "interval" => t("Interval (s)"),
        "url" => t("Test URL"),
        "uuid" => "UUID",
        _ => key,
    }
}

impl Editor {
    fn results(&self, h: f32, p: Palette, cx: &Context<JetClash>) -> Div {
        let left = col().min_w_0().gap(px(8.)).child(
            dialog::field_shell(p)
                .h(px(36.))
                .child(icon(Icon::Search, 16., p.dim))
                .child(
                    Input::new(&self.search)
                        .aria_label(t("Search entries"))
                        .appearance(false)
                        .readonly(self.busy())
                        .text_size(px(14.)),
                ),
        );
        if self.matches.is_empty() || self.document.is_none() {
            return left.child(
                text(
                    if self.working {
                        t("Processing…")
                    } else {
                        t("No matching entries.")
                    },
                    14.,
                    p.dim,
                )
                .p(px(12.)),
            );
        }
        let items = self.matches.clone();
        let section = self.section;
        let selected = self.draft.as_ref().and_then(|d| d.index);
        let view = cx.entity();
        left.child(
            uniform_list("structured-results", items.len(), move |range, _, cx| {
                view.update(cx, |app, cx| {
                    let Some(doc) = app
                        .structured_editor
                        .as_ref()
                        .and_then(|d| d.document.as_ref())
                    else {
                        return vec![];
                    };
                    range
                        .filter_map(|row| {
                            let i = *items.get(row)?;
                            let v = doc.items(section).get(i)?;
                            let name: String = summary(section, v).chars().take(256).collect();
                            let kind: String = v
                                .get("type")
                                .and_then(|k| k.as_str())
                                .unwrap_or("")
                                .chars()
                                .take(18)
                                .collect();
                            Some(
                                div().h(px(40.)).child(
                                    p.hit(("structured-entry", i), name.clone())
                                        .w_full()
                                        .h(px(36.))
                                        .gap(px(8.))
                                        .px(px(8.))
                                        .rounded(px(p.radius.row))
                                        .when(selected == Some(i), |s| s.bg(p.tint))
                                        .hover(move |s| s.bg(p.hover))
                                        .child(
                                            text((i + 1).to_string(), 12., p.muted).min_w(px(24.)),
                                        )
                                        .child(text(name, 14., p.ink).flex_1().min_w_0().truncate())
                                        .child(text(kind, 12., p.blue).max_w(px(90.)).truncate())
                                        .on_click(cx.listener(move |app, _, w, cx| {
                                            app.structured_change(Change::Select(Some(i)), w, cx)
                                        })),
                                ),
                            )
                        })
                        .collect()
                })
            })
            .track_scroll(&self.list)
            .h(px(h - 44.))
            .w_full(),
        )
    }

    fn details(&self, h: f32, p: Palette, cx: &Context<JetClash>) -> Div {
        let right = col().min_w_0().gap(px(8.));
        let (Some(draft), Some(doc)) = (&self.draft, &self.document) else {
            return right.child(strong(t("Entry details"), 14., p.ink)).child(
                text(
                    t("Select an entry or add one. Hidden advanced options are preserved."),
                    14.,
                    p.dim,
                )
                .whitespace_normal(),
            );
        };
        let mut header = row()
            .gap(px(8.))
            .min_h(px(36.))
            .child(
                strong(
                    draft.index.map_or_else(
                        || t("Add entry").to_owned(),
                        |i| format!("{} · {}", self.section.title(), i + 1),
                    ),
                    14.,
                    p.ink,
                )
                .min_w_0()
                .truncate(),
            )
            .child(spacer());
        if let Some(i) = draft.index {
            for (id, title, glyph, change) in [
                (
                    "structured-up",
                    t("Move up"),
                    Icon::ArrowUp,
                    i.checked_sub(1).map(Change::Move),
                ),
                (
                    "structured-down",
                    t("Move down"),
                    Icon::ArrowDown,
                    (i + 1 < doc.items(self.section).len()).then_some(Change::Move(i + 1)),
                ),
                (
                    "structured-remove",
                    t("Delete"),
                    Icon::Trash,
                    Some(Change::Delete),
                ),
            ] {
                if let Some(change) = change {
                    let control = if matches!(change, Change::Delete) {
                        danger(id, title, Some(glyph), p).px(px(12.))
                    } else {
                        tool(id, title, glyph, p)
                    };
                    header = header.child(control.on_click(
                        cx.listener(move |app, _, w, cx| app.structured_change(change, w, cx)),
                    ));
                }
            }
        }
        let mut form = col()
            .id(("structured-form", draft.index.map_or(0, |i| i + 1)))
            .overflow_y_scroll()
            .h(px(h - 88.))
            .gap(px(12.))
            .pr(px(8.));
        let hint = match self.section {
            Section::Rules => t("Leave the condition blank for MATCH. IP rules accept no-resolve."),
            Section::Nodes => {
                t("Examples: socks5, ss, trojan. Hidden protocol options are preserved.")
            }
            Section::Groups => t("Examples: select, url-test, fallback. Line order sets priority."),
        };
        form = form.child(
            text(hint, 12., p.dim)
                .line_height(px(16.))
                .whitespace_normal()
                .flex_shrink_0(),
        );
        for (&key, field) in self.section.keys().iter().zip(&draft.inputs) {
            let title = label(key);
            let slot = dialog::field_shell(p);
            let caption = text(title, 12., p.dim)
                .line_height(px(16.))
                .font_weight(FontWeight::MEDIUM);
            let field_row = col().gap(px(8.)).flex_shrink_0().child(caption);
            form = match field {
                Field::Line(input) => form.child(
                    field_row.child(
                        slot.h(px(36.)).child(
                            Input::new(input)
                                .appearance(false)
                                .readonly(self.busy())
                                .aria_label(title)
                                .text_size(px(14.))
                                .when(
                                    matches!(key, "password" | "uuid" | "username" | "url"),
                                    |s| s.mask_toggle(),
                                ),
                        ),
                    ),
                ),
                Field::Lines(input) => form.child(
                    field_row.child(
                        slot.py(px(8.)).child(
                            Textarea::new(input)
                                .appearance(false)
                                .readonly(self.busy())
                                .aria_label(title)
                                .text_size(px(14.))
                                .h(px(80.)),
                        ),
                    ),
                ),
            };
        }
        right.child(header).child(form).child(
            row()
                .gap(px(8.))
                .flex_wrap()
                .min_h(px(36.))
                .justify_end()
                .child(link("structured-discard", t("Discard edit"), p).on_click(
                    cx.listener(|app, _, w, cx| app.structured_change(Change::Discard, w, cx)),
                ))
                .child(
                    action(
                        "structured-apply",
                        t("Apply entry"),
                        Some(Icon::Check),
                        false,
                        p,
                    )
                    .on_click(
                        cx.listener(|app, _, w, cx| app.structured_change(Change::Apply, w, cx)),
                    ),
                ),
        )
    }
}

impl JetClash {
    pub(in crate::ui) fn structured_overlay(
        &self,
        p: Palette,
        width: f32,
        height: f32,
        cx: &Context<Self>,
    ) -> Div {
        let Some(d) = &self.structured_editor else {
            return div();
        };
        let modal = dialog::Modal::new(p, width, height, 950.);
        let stacked = modal.content_width() < 660.;
        let available = modal.height - 2. * modal.padding - 6. * modal.gap - 144.;
        let results_h = if stacked {
            (available * 0.35).clamp(124., 204.)
        } else {
            available.clamp(216., 480.)
        };
        let details_h = if stacked {
            (available - results_h - 25.).clamp(216., 400.)
        } else {
            results_h
        };
        let stale = !current(&d.original, &self.state);
        let mut tabs = motion::track(
            p,
            "structured",
            SECTIONS.iter().position(|s| *s == d.section),
        )
        .max_w_full()
        .flex_wrap();
        for (i, s) in SECTIONS.into_iter().enumerate() {
            let title = if let Some(doc) = &d.document {
                format!("{}  {}", s.title(), doc.items(s).len())
            } else {
                s.title().to_string()
            };
            tabs = tabs.child(
                segment(("structured-tab", i), title, s == d.section, p).on_click(cx.listener(
                    move |app, _, w, cx| app.structured_change(Change::Section(s), w, cx),
                )),
            );
        }
        let disabled = d.busy() || stale || d.document.is_none() || (!d.dirty && d.draft.is_none());
        let status = if d.busy() {
            t("Processing…")
        } else if stale {
            t("Profile changed. Reopen the editor.")
        } else if let Some(error) = d.error {
            error
        } else if d.dirty {
            t("Unsaved changes. Check references after renaming.")
        } else {
            t("Saving reformats YAML and removes comments.")
        };
        let warning =
            t("Subscription updates overwrite local changes. Use enhancements for lasting edits.");
        let body = col()
            .id("structured-body")
            .min_h_0()
            .overflow_y_scroll()
            .gap(px(modal.gap))
            .child(
                row()
                    .flex_wrap()
                    .flex_shrink_0()
                    .gap(px(8.))
                    .child(tabs)
                    .child(spacer())
                    .child(
                        action("structured-add", t("Add"), Some(Icon::Plus), false, p).on_click(
                            cx.listener(|app, _, w, cx| {
                                app.structured_change(Change::Select(None), w, cx)
                            }),
                        ),
                    ),
            )
            .child(modal.panes(
                stacked,
                d.results(results_h, p, cx),
                d.details(details_h, p, cx),
            ))
            .child(divider(p))
            .child(
                row()
                    .gap(px(8.))
                    .flex_shrink_0()
                    .child(icon(Icon::Warning, 16., p.amber))
                    .child(
                        text(warning, 12., p.dim)
                            .line_height(px(16.))
                            .min_w_0()
                            .flex_1()
                            .whitespace_normal(),
                    ),
            );
        let frame = modal
            .frame()
            .child(
                modal
                    .header(Icon::List, t("Profile editor"), false)
                    .child(
                        text(profiles::display_name(&d.original), 12., p.dim)
                            .line_height(px(16.))
                            .flex_1()
                            .min_w_0()
                            .truncate(),
                    )
                    .child(
                        tool("structured-close", t("Close"), Icon::X, p)
                            .on_click(cx.listener(|app, _, w, cx| app.close_structured(w, cx))),
                    ),
            )
            .child(body)
            .child(
                row()
                    .flex_wrap()
                    .flex_shrink_0()
                    .justify_end()
                    .gap(px(8.))
                    .child(
                        text(
                            status,
                            12.,
                            if stale || d.error.is_some() {
                                p.red
                            } else {
                                p.dim
                            },
                        )
                        .line_height(px(16.))
                        .when(stacked, |s| s.w_full().flex_shrink_0())
                        .when(!stacked, |s| s.flex_1())
                        .min_w_0()
                        .whitespace_normal(),
                    )
                    .child(
                        action("structured-cancel", t("Cancel"), None, false, p)
                            .on_click(cx.listener(|app, _, w, cx| app.close_structured(w, cx))),
                    )
                    .child(
                        action("structured-save", t("Save"), Some(Icon::Check), true, p)
                            .when(disabled, |s| {
                                s.opacity(0.45).cursor_default().tab_stop(false)
                            })
                            .when(!disabled, |s| {
                                s.on_click(cx.listener(|app, _, w, cx| app.save_structured(w, cx)))
                            }),
                    ),
            )
            .focus_trap("structured-modal", &self.modal_focus);
        modal.overlay(frame)
    }
}
