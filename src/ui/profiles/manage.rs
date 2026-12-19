use super::*;
use std::sync::Weak;

pub(super) struct Drag(pub Uuid, pub Arc<State>);
pub(super) struct Preview(pub String, pub Palette);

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

// Virtual rows are recreated on scroll. Scope the selection to the published
// snapshot and visible rows without retaining any old subscription data.
#[derive(Default)]
pub(super) struct Selection {
    snapshot: Weak<State>,
    visible: Vec<usize>,
    eligible: HashSet<Uuid>,
    pub ids: HashSet<Uuid>,
}
impl Global for Selection {}

#[cfg(test)]
#[::core::prelude::v1::test]
fn selection_excludes_hidden_active_and_replaced_profiles() {
    let mut state = State::default();
    for name in ["One", "Two", "Hidden"] {
        state
            .profiles
            .push(Profile::local(name, jetclash::data::STARTER));
    }
    let state = Arc::new(state);
    let mut selected = Selection::new(&state, vec![0, 1, 2]);
    assert!(selected.current(&state));
    selected.toggle(state.active);
    selected.toggle(state.profiles[3].id);
    assert!(selected.ids.is_empty());
    selected.toggle(state.profiles[1].id);
    assert_eq!(selected.ids.len(), 1);
    selected.toggle_all();
    assert_eq!(
        selected.ids,
        HashSet::from([state.profiles[1].id, state.profiles[2].id])
    );
    selected.toggle_all();
    assert!(selected.ids.is_empty());
    assert!(!selected.current(&Arc::new((*state).clone())));
    assert!(!Selection::new(&state, vec![0]).current(&state));
    assert!(!Selection::new(&state, vec![]).current(&state));
}

impl Selection {
    fn new(state: &Arc<State>, visible: Vec<usize>) -> Self {
        let eligible = visible
            .iter()
            .filter_map(|&i| state.profiles.get(i))
            .map(|profile| profile.id)
            .filter(|&id| id != state.active)
            .collect();
        Self {
            snapshot: Arc::downgrade(state),
            visible,
            eligible,
            ids: HashSet::new(),
        }
    }

    pub fn current(&self, state: &Arc<State>) -> bool {
        self.snapshot.as_ptr() == Arc::as_ptr(state) && !self.eligible.is_empty()
    }

    fn toggle(&mut self, id: Uuid) {
        if self.eligible.contains(&id) && !self.ids.remove(&id) {
            self.ids.insert(id);
        }
    }

    fn toggle_all(&mut self) {
        if self.ids == self.eligible {
            self.ids.clear();
        } else {
            self.ids.clone_from(&self.eligible);
        }
    }
}

impl JetClash {
    pub(in crate::ui) fn refresh_busy(&self, id: Uuid) -> bool {
        self.updating.contains(&id)
            || self
                .refresh_tickets
                .values()
                .any(|target| *target == Some(id))
    }

    pub(super) fn begin_selection(&mut self, visible: Vec<usize>, cx: &mut Context<Self>) {
        self.profile_menu = None;
        cx.set_global(Selection::new(&self.state, visible));
        cx.notify();
    }

    pub(super) fn toggle_profile(&self, id: Uuid, cx: &mut Context<Self>) {
        let selection = cx.default_global::<Selection>();
        if selection.current(&self.state) {
            selection.toggle(id);
            cx.notify();
        }
    }

    pub(super) fn selection_bar(
        &self,
        visible: &[usize],
        p: Palette,
        cx: &mut Context<Self>,
    ) -> Option<Div> {
        let selection = cx.try_global::<Selection>()?;
        if !selection.current(&self.state) || selection.visible != visible {
            if !selection.visible.is_empty() {
                cx.set_global(Selection::default());
            }
            return None;
        }
        let count = selection.ids.len();
        let all = count == selection.eligible.len();
        let select = action(
            "profile-select-all",
            if all {
                t("取消全选", "Clear all")
            } else {
                t("全选非活动配置", "Select all inactive")
            },
            Some(if all { Icon::CheckCircle } else { Icon::Circle }),
            false,
            p,
        )
        .on_click(cx.listener(|app, _, _, cx| {
            let selection = cx.default_global::<Selection>();
            if selection.current(&app.state) {
                selection.toggle_all();
                cx.notify();
            }
        }));
        let cancel = action(
            "profile-selection-cancel",
            t("取消", "Cancel"),
            None,
            false,
            p,
        )
        .on_click(cx.listener(|_, _, _, cx| {
            cx.set_global(Selection::default());
            cx.notify();
        }));
        Some(
            flow()
                .flex_wrap()
                .gap(px(8.))
                .flex_shrink_0()
                .child(select)
                .child(spacer())
                .when(count > 0, |s| {
                    s.child(
                        action(
                            "profile-delete-selected",
                            format!("{} ({count})", t("删除", "Delete")),
                            Some(Icon::Trash),
                            false,
                            p,
                        )
                        .on_click(cx.listener(|app, _, w, cx| app.confirm_selection(w, cx))),
                    )
                })
                .child(cancel),
        )
    }

    fn confirm_selection(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let selection = cx.default_global::<Selection>();
        if !selection.current(&self.state) || selection.ids.is_empty() {
            return;
        }
        let ids = selection.ids.clone();
        self.confirm(
            format!(
                "{} ({})?",
                t("删除所选配置", "Delete selected profiles"),
                ids.len()
            ),
            t(
                "将先创建本地备份。使用中的配置会保留。",
                "A local backup will be made first. The active profile will be kept.",
            )
            .into(),
            Command::DeleteSelected(self.state.clone(), ids),
            w,
            cx,
        );
    }
}
