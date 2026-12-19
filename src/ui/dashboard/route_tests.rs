use super::{Dashboard, Group, Mode, Uuid};

fn group(name: &str, now: &str) -> Group {
    Group {
        name: name.into(),
        now: now.into(),
        selectable: true,
        ..Default::default()
    }
}

#[test]
fn quick_route_tracks_live_selection_only_for_the_same_rule_profile() {
    let profile = Uuid::from_u128(1);
    let other = Uuid::from_u128(2);
    let home = Dashboard {
        selection: Some((profile, "港区".into())),
        ..Default::default()
    };
    let mut groups = [
        group("GLOBAL", "global"),
        group("港区", "A"),
        group("default", "B"),
    ];
    let current = |profile, mode, groups: &[Group]| {
        home.route(profile, mode, groups, Some("default"))
            .map(|g| g.now.clone())
    };
    assert_eq!(current(profile, Mode::Rule, &groups).as_deref(), Some("A"));
    groups[1].now = "C".into();
    assert_eq!(current(profile, Mode::Rule, &groups).as_deref(), Some("C"));
    assert_eq!(current(other, Mode::Rule, &groups).as_deref(), Some("B"));
    assert_eq!(
        current(profile, Mode::Global, &groups).as_deref(),
        Some("global")
    );
    assert_eq!(current(profile, Mode::Direct, &groups), None);
    groups[1].hidden = true;
    assert_eq!(current(profile, Mode::Rule, &groups).as_deref(), Some("B"));
    assert_eq!(current(profile, Mode::Rule, &groups[..1]), None);
}
