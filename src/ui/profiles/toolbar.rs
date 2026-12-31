use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum Panel {
    Options,
    Row(Uuid),
    Routes(Uuid),
}

fn visible_indices(state: &State, matcher: &Matcher, pin: bool) -> Vec<usize> {
    let mut list: Vec<_> = state
        .profiles
        .iter()
        .enumerate()
        .filter_map(|(i, profile)| {
            (matcher.matches(&profile.name) || matcher.matches(&profile.description)).then_some(i)
        })
        .collect();
    if pin
        && let Some(position) = list.iter().position(|&index| {
            let profile = &state.profiles[index];
            profile.id == state.active && profile.source.is_some()
        })
    {
        list[..=position].rotate_right(1);
    }
    list
}

impl JetClash {
    pub(super) fn visible_profiles(&self, cx: &App) -> Vec<usize> {
        visible_indices(
            &self.state,
            &self.matcher(cx),
            self.display_preferences().pin_active_subscription,
        )
    }

    pub(super) fn pinned(&self, profile: &Profile) -> bool {
        self.display_preferences().pin_active_subscription
            && self.state.active == profile.id
            && profile.source.is_some()
    }

    pub(super) fn profile_neighbors(&self, id: Uuid, cx: &App) -> (Option<Uuid>, Option<Uuid>) {
        let visible = self.visible_profiles(cx);
        let mut movable = visible
            .iter()
            .map(|&i| &self.state.profiles[i])
            .filter(|pr| !self.pinned(pr))
            .map(|pr| pr.id);
        let mut previous = None;
        while let Some(current) = movable.next() {
            if current == id {
                return (previous, movable.next());
            }
            previous = Some(current);
        }
        (None, None)
    }

    pub(in crate::ui) fn refresh_visible(&mut self, retry: bool, cx: &mut Context<Self>) {
        if self.any_refresh_busy() {
            self.show_notice(
                t("Subscription update in progress").into(),
                shell::NoticeKind::Info,
                cx,
            );
            return;
        }
        let ids = self
            .visible_profiles(cx)
            .into_iter()
            .map(|index| &self.state.profiles[index])
            .filter(|pr| {
                pr.source.is_some() && (!retry || self.refresh_failed.contains_key(&pr.id))
            })
            .map(|pr| pr.id)
            .collect::<HashSet<_>>();
        if ids.is_empty() {
            self.show_notice(t("No remote profiles").into(), shell::NoticeKind::Info, cx);
            return;
        }
        self.refresh_profiles_with(None, Command::UpdateSelected(self.state.clone(), ids), cx);
    }

    pub(super) fn toggle_pin(&mut self, cx: &mut Context<Self>) {
        self.profile_menu = None;
        self.prefs(cx, |prefs| {
            prefs.pin_active_subscription = !prefs.pin_active_subscription
        });
    }

    pub(super) fn profiles_toolbar(&self, list: &[usize], p: Palette, cx: &Context<Self>) -> Div {
        let filtered = !self.query(cx).is_empty();
        let busy = self.any_refresh_busy();
        let options = self.profile_menu == Some(Panel::Options);
        let visible = || list.iter().map(|&i| &self.state.profiles[i]);
        let remote = visible().any(|pr| pr.source.is_some());
        let failed = visible()
            .filter(|pr| self.refresh_failed.contains_key(&pr.id))
            .count();
        let count = if filtered {
            format!(
                "{}  {} / {}",
                t("Search results"),
                list.len(),
                self.state.profiles.len()
            )
        } else {
            format!("{}  {}", t("All profiles"), list.len())
        };
        let controls = flow()
            .flex_wrap()
            .gap(px(7.))
            .flex_shrink_0()
            .child(strong(count, 14., p.dim))
            .child(spacer())
            .when(failed > 0 && !busy, |s| {
                let retry = t("Retry failed ({count})").replace("{count}", &failed.to_string());
                s.child(
                    link("retry-failed", retry, p)
                        .on_click(cx.listener(|app, _, _, cx| app.refresh_visible(true, cx))),
                )
            })
            .when(visible().any(|pr| pr.id != self.state.active), |s| {
                let visible = list.to_vec();
                s.child(
                    action(
                        "profile-manage",
                        t("multi::Select"),
                        Some(Icon::CheckCircle),
                        false,
                        p,
                    )
                    .on_click(
                        cx.listener(move |app, _, _, cx| app.begin_selection(visible.clone(), cx)),
                    ),
                )
            })
            .when(remote, |s| {
                let refresh = if busy {
                    tool(
                        "profiles-busy",
                        t("Subscription update in progress"),
                        Icon::Clock,
                        p,
                    )
                    .tab_stop(false)
                    .cursor_default()
                    .opacity(0.65)
                } else {
                    let label = if filtered {
                        t("Refresh matching subscriptions")
                    } else {
                        t("Refresh all")
                    };
                    tool("update-all", label, Icon::Refresh, p)
                        .on_click(cx.listener(|app, _, _, cx| app.refresh_visible(false, cx)))
                };
                s.child(refresh.size(px(36.)).bg(p.surface_alt))
            })
            .child(
                tool("profile-tools", t("Profile options"), Icon::Dots, p)
                    .size(px(36.))
                    .bg(if options { p.tint } else { p.surface_alt })
                    .aria_selected(options)
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.profile_menu = (!options).then_some(Panel::Options);
                        cx.notify();
                    })),
            );
        let pinned = self.display_preferences().pin_active_subscription;
        col()
            .flex_shrink_0()
            .gap(px(8.))
            .child(controls)
            .when(options, |s| {
                s.child(
                    flow()
                        .justify_end()
                        .gap(px(8.))
                        .flex_wrap()
                        .child(
                            p.hit("pin-active", t("Pin active subscription"))
                                .aria_selected(pinned)
                                .h(px(34.))
                                .px(px(10.))
                                .gap(px(7.))
                                .when(i18n::rtl(), |s| s.flex_row_reverse())
                                .rounded(px(p.radius.row))
                                .hover(move |s| s.bg(p.hover))
                                .child(icon(Icon::Pin, 16., p.dim))
                                .child(text(t("Pin active subscription"), 13., p.ink))
                                .child(switch(pinned, p))
                                .on_click(cx.listener(|app, _, _, cx| app.toggle_pin(cx))),
                        )
                        .child(
                            action(
                                "edit-global",
                                t("global::Enhancements"),
                                Some(Icon::Brackets),
                                false,
                                p,
                            )
                            .on_click(cx.listener(|app, _, w, cx| app.enhancement(None, w, cx))),
                        ),
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[::core::prelude::v1::test]
    fn pinning_is_a_stable_view_of_filtered_subscriptions_only() {
        let mut state = State::default();
        let local = state.active;
        for name in ["West", "East", "North"] {
            let mut pr = Profile::local(name, jetclash::data::STARTER);
            pr.source = Some(jetclash::data::Source::default());
            state.profiles.push(pr);
        }
        let order: Vec<_> = state.profiles.iter().map(|p| p.id).collect();
        state.active = order[2];
        let show = |state: &State, q: &str, pin| {
            visible_indices(state, &Search::default().compile(q), pin)
        };
        assert_eq!(show(&state, "", true), [2, 0, 1, 3]);
        assert_eq!(show(&state, "", false), [0, 1, 2, 3]);
        assert_eq!(show(&state, "st", true), [2, 1]);
        assert_eq!(show(&state, "West", true), [1]);
        assert!(show(&state, "Offscreen", true).is_empty());
        state.active = order[3];
        assert_eq!(show(&state, "", true), [3, 0, 1, 2]);
        state.active = local;
        assert_eq!(show(&state, "", true), [0, 1, 2, 3]);
        assert_eq!(
            state.profiles.iter().map(|p| p.id).collect::<Vec<_>>(),
            order
        );
    }
}
