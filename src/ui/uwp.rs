use super::*;
use gpui_kit::base::FocusTrapElement;
use jetclash::system_proxy::uwp::{self, AppContainer};

pub(super) struct Uwp {
    apps: Vec<AppContainer>,
    search: Entity<InputState>,
    list: UniformListScrollHandle,
    loading: bool,
    busy_sid: Option<String>,
    error: Option<String>,
    session: Uuid,
    load_gen: u64,
}

fn filter_and_sort_apps(apps: &[AppContainer], query: &str) -> Vec<usize> {
    let needle = query.trim().to_lowercase();
    let mut indices: Vec<usize> = apps
        .iter()
        .enumerate()
        .filter(|(_, app)| {
            needle.is_empty()
                || app.name.to_lowercase().contains(&needle)
                || app.sid.to_ascii_lowercase().contains(&needle)
        })
        .map(|(i, _)| i)
        .collect();
    indices.sort_by(|&a, &b| {
        let left = &apps[a];
        let right = &apps[b];
        right
            .exempted
            .cmp(&left.exempted)
            .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
            .then_with(|| left.sid.cmp(&right.sid))
    });
    indices
}

#[cfg_attr(not(windows), allow(dead_code))]
fn apply_exemption(apps: &mut [AppContainer], sid: &str, enabled: bool) -> bool {
    let Some(app) = apps.iter_mut().find(|app| app.sid == sid) else {
        return false;
    };
    app.exempted = enabled;
    true
}

#[cfg_attr(not(windows), allow(dead_code))]
fn format_error(message: &str) -> String {
    if message.contains("Administrator privileges are required") {
        t("Administrator privileges are required to modify UWP loopback exemptions.").into()
    } else if message.contains("Windows UWP loopback exemption is unavailable") {
        t("Windows UWP loopback exemption is unavailable on this platform.").into()
    } else {
        localized(message)
    }
}

impl JetClash {
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(super) fn open_uwp(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.modal() {
            return;
        }
        let search = cx.new(|cx| InputState::new(w, cx).placeholder(t("Search app name or SID")));
        cx.subscribe(&search, |app, input, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change)
                && let Some(uwp) = &mut app.uwp
                && uwp.search == input
            {
                uwp.list.scroll_to_item(0, ScrollStrategy::Top);
                cx.notify();
            }
        })
        .detach();
        self.profile_menu = None;
        self.notice = None;
        self.uwp = Some(Uwp {
            apps: Vec::new(),
            search: search.clone(),
            list: UniformListScrollHandle::default(),
            loading: false,
            busy_sid: None,
            error: None,
            session: Uuid::new_v4(),
            load_gen: 0,
        });
        self.modal_focus.focus(w, cx);
        search.update(cx, |s, cx| s.focus(w, cx));
        self.refresh_uwp(cx);
    }

    pub(super) fn close_uwp(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.uwp.take().is_some() {
            self.focus.focus(w, cx);
            cx.notify();
        }
    }

    fn refresh_uwp(&mut self, cx: &mut Context<Self>) {
        let Some(state) = &mut self.uwp else {
            return;
        };
        if state.loading || state.busy_sid.is_some() {
            return;
        }
        state.loading = true;
        state.error = None;
        state.load_gen = state.load_gen.wrapping_add(1);
        let session = state.session;
        let load_gen = state.load_gen;
        cx.notify();

        let task = cx.background_executor().spawn(async {
            if driven() {
                Ok(Vec::new())
            } else {
                uwp::list_apps()
            }
        });
        cx.spawn(async move |view, cx| {
            let result = task.await;
            let _ = view.update(cx, |app, cx| {
                let Some(state) = &mut app.uwp else {
                    return;
                };
                if state.session != session || state.load_gen != load_gen {
                    return;
                }
                state.loading = false;
                match result {
                    Ok(apps) => {
                        state.apps = apps;
                        state.list.scroll_to_item(0, ScrollStrategy::Top);
                    }
                    Err(err) => {
                        state.error = Some(format_error(&err.to_string()));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn toggle_uwp(&mut self, sid: String, enabled: bool, cx: &mut Context<Self>) {
        let Some(state) = &mut self.uwp else {
            return;
        };
        if state.loading || state.busy_sid.is_some() {
            return;
        }
        let session = state.session;
        state.busy_sid = Some(sid.clone());
        state.error = None;
        cx.notify();

        let target_sid = sid.clone();
        let task = cx.background_executor().spawn(async move {
            if driven() {
                Ok(())
            } else {
                uwp::set_exempt(&target_sid, enabled)
            }
        });
        cx.spawn(async move |view, cx| {
            let result = task.await;
            let _ = view.update(cx, |app, cx| {
                let Some(state) = &mut app.uwp else {
                    return;
                };
                if state.session != session || state.busy_sid.as_deref() != Some(sid.as_str()) {
                    return;
                }
                state.busy_sid = None;
                match result {
                    Ok(()) => {
                        apply_exemption(&mut state.apps, &sid, enabled);
                    }
                    Err(err) => {
                        state.error = Some(format_error(&err.to_string()));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn uwp_overlay(
        &self,
        p: Palette,
        width: f32,
        height: f32,
        cx: &Context<Self>,
    ) -> Div {
        let Some(state) = &self.uwp else {
            return div();
        };
        let rtl = i18n::rtl();
        let modal = dialog::Modal::new(p, width, height, 680.);
        let query = state.search.read(cx).value().to_string();
        let indices = filter_and_sort_apps(&state.apps, &query);
        let exempted_count = state.apps.iter().filter(|a| a.exempted).count();
        let total_count = state.apps.len();
        let busy = state.loading || state.busy_sid.is_some();
        let list_h = (modal.height - 2. * modal.padding - 5. * modal.gap - 210.).clamp(160., 380.);

        let note = row()
            .when(rtl, |s| s.flex_row_reverse())
            .flex_shrink_0()
            .gap(px(8.))
            .rounded(px(p.radius.sm))
            .p(px(12.))
            .bg(p.amber.alpha(0.1))
            .child(icon(Icon::Warning, 16., p.amber))
            .child(
                text(
                    t("Modifying UWP loopback exemptions may require administrator privileges. Exempt only apps that need access to the local proxy."),
                    12.,
                    p.ink,
                )
                .line_height(px(16.))
                .flex_1()
                .min_w_0()
                .whitespace_normal()
                .when(rtl, |s| s.text_right()),
            );

        let search = dialog::field_shell(p)
            .when(rtl, |s| s.flex_row_reverse())
            .h(px(36.))
            .flex_shrink_0()
            .child(icon(Icon::Search, 16., p.dim))
            .child(
                Input::new(&state.search)
                    .aria_label(t("Search apps"))
                    .appearance(false)
                    .text_size(px(14.)),
            );

        let error_bar = state.error.as_ref().map(|message| {
            row()
                .when(rtl, |s| s.flex_row_reverse())
                .flex_shrink_0()
                .gap(px(8.))
                .rounded(px(p.radius.sm))
                .p(px(10.))
                .bg(p.red.alpha(0.1))
                .child(icon(Icon::Warning, 16., p.red))
                .child(
                    text(message.clone(), 12., p.red)
                        .line_height(px(16.))
                        .flex_1()
                        .min_w_0()
                        .whitespace_normal()
                        .when(rtl, |s| s.text_right()),
                )
        });

        let body = if state.loading && state.apps.is_empty() {
            center()
                .h(px(list_h))
                .flex_shrink_0()
                .child(text(t("Loading UWP apps…"), 14., p.dim))
        } else if state.apps.is_empty() {
            col().h(px(list_h)).flex_shrink_0().child(empty(
                Icon::Shield,
                t("No UWP apps found"),
                t("Make sure AppContainer exemptions are available on this system."),
                p,
            ))
        } else if indices.is_empty() {
            col().h(px(list_h)).flex_shrink_0().child(empty(
                Icon::Search,
                t("No matching apps"),
                t("Try another name or SID."),
                p,
            ))
        } else {
            let view = cx.entity();
            let list_indices = indices.clone();
            col().h(px(list_h)).flex_shrink_0().min_w_0().child(
                uniform_list("uwp-apps-list", list_indices.len(), move |range, _, cx| {
                    view.update(cx, |app, cx| {
                        let Some(state) = &app.uwp else {
                            return Vec::new();
                        };
                        let busy = state.loading || state.busy_sid.is_some();
                        range
                            .filter_map(|pos| {
                                let idx = *list_indices.get(pos)?;
                                let entry = state.apps.get(idx)?;
                                let name = entry.name.clone();
                                let sid = entry.sid.clone();
                                let exempted = entry.exempted;
                                let row_busy =
                                    state.busy_sid.as_deref() == Some(entry.sid.as_str());
                                let toggle_sid = sid.clone();
                                let toggle = p
                                    .hit(("uwp-toggle", idx), name.clone())
                                    .role(Role::Switch)
                                    .aria_toggled(exempted.into())
                                    .flex_shrink_0()
                                    .when(busy, |s| s.opacity(0.45).cursor_default())
                                    .when(!busy, |s| {
                                        s.on_click(cx.listener(move |app, _, _, cx| {
                                            app.toggle_uwp(toggle_sid.clone(), !exempted, cx)
                                        }))
                                    })
                                    .child(switch(exempted, p));
                                Some(
                                    row()
                                        .when(rtl, |s| s.flex_row_reverse())
                                        .h(px(56.))
                                        .w_full()
                                        .gap(px(12.))
                                        .px(px(10.))
                                        .border_b_1()
                                        .border_color(p.line)
                                        .child(
                                            col()
                                                .flex_1()
                                                .min_w_0()
                                                .gap(px(2.))
                                                .when(rtl, |s| s.items_end().text_right())
                                                .child(strong(name, 14., p.ink).truncate())
                                                .child(text(sid, 12., p.muted).truncate()),
                                        )
                                        .when(row_busy, |s| s.child(icon(Icon::Clock, 16., p.blue)))
                                        .child(toggle),
                                )
                            })
                            .collect()
                    })
                })
                .track_scroll(&state.list)
                .size_full(),
            )
        };

        let footer = row()
            .when(rtl, |s| s.flex_row_reverse())
            .gap(px(8.))
            .flex_shrink_0()
            .min_h(px(36.))
            .child(text(
                format!("{exempted_count} / {total_count}  {}", t("Exempted")),
                12.,
                p.muted,
            ))
            .child(spacer())
            .child(
                action("uwp-done", t("Close"), None, false, p)
                    .on_click(cx.listener(|app, _, w, cx| app.close_uwp(w, cx))),
            );

        let frame = modal
            .frame()
            .child(
                modal
                    .header(Icon::Shield, t("UWP loopback exemptions"), false)
                    .child(spacer())
                    .child(
                        tool("uwp-refresh", t("Refresh list"), Icon::Refresh, p)
                            .when(busy, |s| s.opacity(0.45).tab_stop(false).cursor_default())
                            .when(!busy, |s| {
                                s.on_click(cx.listener(|app, _, _, cx| app.refresh_uwp(cx)))
                            }),
                    )
                    .child(
                        tool("uwp-close", t("Close"), Icon::X, p)
                            .on_click(cx.listener(|app, _, w, cx| app.close_uwp(w, cx))),
                    ),
            )
            .child(note)
            .child(search)
            .when_some(error_bar, |frame, bar| frame.child(bar))
            .child(body)
            .child(footer)
            .on_key_down(cx.listener(|app, e: &KeyDownEvent, w, cx| {
                if e.keystroke.key == "escape" {
                    app.close_uwp(w, cx);
                    cx.stop_propagation();
                }
            }))
            .focus_trap("uwp-modal", &self.modal_focus);
        modal.overlay(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::{AppContainer, apply_exemption, filter_and_sort_apps, format_error};

    fn app(name: &str, sid: &str, exempted: bool) -> AppContainer {
        AppContainer {
            name: name.into(),
            sid: sid.into(),
            exempted,
        }
    }

    #[test]
    fn filters_by_name_or_sid_and_sorts_exempted_first() {
        let apps = [
            app("Terminal", "S-1-15-2-30", false),
            app("alpha", "S-1-15-2-10", false),
            app("Store", "S-1-15-2-20", true),
            app("Beta", "S-1-15-2-10-1", true),
            app("Beta", "S-1-15-2-10-2", false),
        ];

        assert_eq!(filter_and_sort_apps(&apps, ""), vec![3, 2, 1, 4, 0]);
        assert_eq!(filter_and_sort_apps(&apps, "BETA"), vec![3, 4]);
        assert_eq!(filter_and_sort_apps(&apps, "s-1-15-2-10"), vec![3, 1, 4]);
        assert_eq!(filter_and_sort_apps(&apps, "  store  "), vec![2]);
        assert!(filter_and_sort_apps(&apps, "missing").is_empty());
    }

    #[test]
    fn applies_exemption_only_to_matching_sid() {
        let mut apps = [
            app("One", "S-1-15-2-1", false),
            app("Two", "S-1-15-2-2", true),
        ];
        assert!(apply_exemption(&mut apps, "S-1-15-2-1", true));
        assert!(apps[0].exempted);
        assert!(apps[1].exempted);
        assert!(!apply_exemption(&mut apps, "S-1-15-2-999", false));
        assert!(apps[0].exempted);
        assert!(apps[1].exempted);
    }

    #[test]
    fn formats_known_errors_for_display() {
        assert_eq!(
            format_error("Administrator privileges are required to modify UWP loopback exemptions"),
            "Administrator privileges are required to modify UWP loopback exemptions."
        );
        assert_eq!(
            format_error("Windows UWP loopback exemption is unavailable on this platform"),
            "Windows UWP loopback exemption is unavailable on this platform."
        );
        assert_eq!(format_error("Custom failure"), "Custom failure");
    }
}
