use super::{
    Arc, ClickEvent, Command, Dialog, Group, Icon, KeyboardButton, KeyboardClickEvent, Node,
    Purpose, State, TouchClickEvent, confirmation_current, current_index, explicit_activation,
    same_choices,
};

fn dialog(purpose: Purpose) -> Dialog {
    Dialog::simple(String::new(), String::new(), "", Icon::Info, purpose)
}

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
impl super::Form {
    /// Match the values read from collapsed as well as visible controls.
    pub(in crate::ui) fn test_values(self, changes: &[(&str, &str)]) -> super::Values {
        use super::{Spec, Values};
        let mut values = Values::default();
        for (key, _, spec) in self.fields {
            let change = changes.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
            match spec {
                Spec::Single(s, ..) | Spec::Area(s, _) | Spec::Select(s, _) => {
                    values.text.insert(key, change.unwrap_or(&s).into());
                }
                Spec::Flag(b) => {
                    values
                        .flags
                        .insert(key, change.map_or(b, |v| v.parse().unwrap()));
                }
                _ => panic!("unexpected control in TUN settings: {key}"),
            }
        }
        for (key, _) in changes {
            assert!(
                values.text.contains_key(key) || values.flags.contains_key(key),
                "missing {key}"
            );
        }
        values
    }
}

#[test]
fn rtl_consent_wraps_before_shaping_and_keeps_paragraph_order() {
    let value = "يستخدم TUN النواة المستقرة\n\nDNS فعال\nhttps://example.test";
    let wrapped = super::rtl_lines(value, |s| s.split_whitespace().count() <= 2);
    assert_eq!(
        wrapped,
        "\u{200f}يستخدم TUN\n\u{200f}النواة المستقرة\n\n\u{200f}DNS فعال\nhttps://example.test"
    );
    let persian = "تأیید  می‌کنید؟\n\nهشدار\n";
    assert_eq!(
        super::rtl_lines(persian, |_| true).replace('\u{200f}', ""),
        persian
    );
    assert_eq!(super::rtl_lines("فقط", |_| false), "\u{200f}فقط");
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
    assert!(!confirmation_current(
        &Command::Tun {
            snapshot: state,
            enabled: true,
            expected: Box::default(),
        },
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
