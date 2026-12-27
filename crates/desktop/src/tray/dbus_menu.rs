// SPDX-License-Identifier: GPL-3.0-only
//! Keep the same D-Bus registration only while every menu ID retains its action.
//! In ksni 0.3.9 a layout change offsets GetLayout IDs, but GetGroupProperties
//! with an empty ID list still returns the original indices. A new registration
//! starts both at zero and also expires old clicks on same-size reorders.
use super::{Row, State, label, layout, rows};
use std::sync::Arc;

pub(super) fn snapshot(state: &State) -> Arc<[Row]> {
    arranged(rows(state), state).into()
}

pub(super) fn routes_match(previous: &[Row], next: &[Row]) -> bool {
    previous.len() == next.len()
        && previous.iter().zip(next).all(|(a, b)| match (a, b) {
            (Row::Branch(_, _, a), Row::Branch(_, _, b)) => routes_match(a, b),
            (Row::Item(_, a, _, _), Row::Item(_, b, _, _)) => a == b,
            (Row::Note(_), Row::Note(_)) | (Row::Separator, Row::Separator) => true,
            _ => false,
        })
}

fn arranged(rows: Vec<Row>, state: &State) -> Vec<Row> {
    let mut rows = layout::arrange(rows, state);
    for row in &mut rows {
        match row {
            Row::Branch(text, _, children) => {
                *text = layout::plain::branch_label(text, state, children);
                *children = arranged(std::mem::take(children), state);
            }
            Row::Item(text, action, Some(_), _) => {
                *text = layout::plain::check(text, state, action);
            }
            Row::Item(text, action, None, _) if !layout::is_header(state, action, text) => {
                *text = label(text);
            }
            _ => (),
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn growing_a_custom_menu_cannot_relabel_quit_as_the_dashboard() {
        let mut state = State {
            tray_menu: vec!["settings".into()],
            ..State::default()
        };
        let first = snapshot(&state);
        state.tray_menu = vec!["exit".into(), "settings".into(), "dashboard".into()];
        let expanded = snapshot(&state);
        // The old root plus Settings consume IDs 0 and 1. An in-place
        // ksni layout update would give Quit ID 3, which the bulk query
        // also returns for Dashboard.
        assert!(!routes_match(&first, &expanded));
        assert!(!routes_match(&expanded, &first));
        state.language = "zh-CN".into();
        assert!(routes_match(&expanded, &snapshot(&state)));
    }

    #[test]
    fn stale_menu_ids_cannot_be_reused_for_reordered_nodes() {
        let mut state = State {
            running: true,
            tray_menu: vec!["proxies".into()],
            groups: vec![("HK".into(), "A".into(), vec!["A".into(), "B".into()])],
            ..State::default()
        };
        let first = snapshot(&state);
        state.groups[0].2.swap(0, 1);
        let second = snapshot(&state);
        assert!(
            !routes_match(&first, &second),
            "node A's old ID must not select B"
        );
        state.groups[0].1 = "B".into();
        assert!(
            routes_match(&second, &snapshot(&state)),
            "a checkmark change keeps the IDs"
        );
        state.groups[0].2.swap(0, 1);
        assert!(routes_match(&first, &snapshot(&state)));
        state.tray_menu = vec!["tun_mode".into()];
        let toggle = snapshot(&state);
        state.tun_unknown = true;
        assert!(!routes_match(&toggle, &snapshot(&state)));
    }
}
