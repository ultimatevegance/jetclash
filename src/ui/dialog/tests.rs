use super::{
    Arc, ClickEvent, Command, Dialog, Group, Icon, KeyboardButton, KeyboardClickEvent, Node,
    Purpose, State, TouchClickEvent, confirmation_current, current_index, explicit_activation,
    same_choices,
};

fn dialog(purpose: Purpose) -> Dialog {
    Dialog::simple(String::new(), String::new(), "", Icon::Info, purpose)
}

#[test]
fn confirmation_requires_same_snapshot_even_when_values_match() {
    let state = Arc::new(State::default());
    let replacement = Arc::new((*state).clone());
    assert!(confirmation_current(
        &Command::System(false),
        &state,
        &state.clone()
    ));
    assert!(!confirmation_current(
        &Command::System(false),
        &state,
        &replacement
    ));
    #[cfg(unix)]
    assert!(!confirmation_current(
        &Command::ExclusiveConfirmed(state, false),
        &replacement,
        &replacement
    ));
}

#[test]
fn enter_and_repeated_clicks_do_not_confirm() {
    assert!(!explicit_activation(&ClickEvent::Keyboard(
        KeyboardClickEvent {
            button: KeyboardButton::Enter,
            ..Default::default()
        }
    )));
    assert!(explicit_activation(&ClickEvent::Keyboard(
        KeyboardClickEvent {
            button: KeyboardButton::Space,
            ..Default::default()
        }
    )));
    let tap = |tap_count| {
        ClickEvent::Touch(TouchClickEvent {
            tap_count,
            ..Default::default()
        })
    };
    assert!(explicit_activation(&tap(1)));
    assert!(!explicit_activation(&tap(2)));
}

#[test]
fn busy_consent_only_completes_for_its_ticket_and_cannot_be_reused() {
    let mut d = dialog(Purpose::ApplyingExclusive);
    assert!(!d.accepts(d.id));
    d.ticket = Some(41);
    assert!(!d.accepts(d.id));
    assert!(!d.consumes_ticket(42));
    assert!(d.consumes_ticket(41));
    d.ticket = None;
    assert!(!d.accepts(d.id));
    assert!(!d.consumes_ticket(41));
}

#[test]
fn form_rejects_replacement_and_stale_handlers() {
    let form = || dialog(Purpose::Edit(Box::new(|_, _| unreachable!())));
    let mut d = form();
    let next = form();
    assert!(!d.can_replace_with(&next));
    assert!(!d.accepts(next.id));
    assert!(d.accepts(d.id));
    d.import = true;
    assert!(d.can_replace_with(&next));
    assert!(!d.can_replace_with(&dialog(Purpose::About)));
    d.ticket = Some(9);
    assert!(!d.can_replace_with(&next));
    assert!(!d.accepts(d.id));
    assert!(!d.consumes_ticket(9));
}

#[test]
fn quick_switch_tracks_current_after_sort_and_rejects_changed_targets() {
    let group = Group {
        selectable: true,
        now: "A".into(),
        nodes: ["A", "B"]
            .into_iter()
            .map(|name| Node {
                name: name.into(),
                kind: "http".into(),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    assert_eq!(current_index(&group, &[1, 0]), 1);
    let mut update = group.clone();
    update.nodes[0].delay = Some(42);
    assert!(same_choices(&group, &update));
    update.nodes.swap(0, 1);
    assert!(!same_choices(&group, &update));
    update.nodes.swap(0, 1);
    update.selectable = false;
    assert!(!same_choices(&group, &update));
    update.selectable = true;
    update.nodes.clear();
    assert!(!same_choices(&group, &update));
}
