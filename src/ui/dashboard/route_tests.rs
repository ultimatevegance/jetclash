use super::{Dashboard, Group, Mode, Uuid};
use std::{rc::Rc, sync::Arc};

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
        selection: [(profile, "港区".into())].into(),
        ..Default::default()
    };
    let mut groups = Arc::new(vec![
        group("GLOBAL", "global"),
        group("港区", "A"),
        group("default", "B"),
    ]);
    let current = |profile, mode, groups: &Arc<Vec<Group>>| {
        home.route(profile, mode, groups, Some("default"), None)
            .0
            .map(|g| g.now.clone())
    };
    assert_eq!(current(profile, Mode::Rule, &groups).as_deref(), Some("A"));
    Arc::make_mut(&mut groups)[1].now = "C".into();
    assert_eq!(current(profile, Mode::Rule, &groups).as_deref(), Some("C"));
    assert_eq!(current(other, Mode::Rule, &groups).as_deref(), Some("B"));
    assert_eq!(
        current(profile, Mode::Global, &groups).as_deref(),
        Some("global")
    );
    assert_eq!(current(profile, Mode::Direct, &groups), None);
    Arc::make_mut(&mut groups)[1].hidden = true;
    assert_eq!(current(profile, Mode::Rule, &groups).as_deref(), Some("B"));
    Arc::make_mut(&mut groups).truncate(1);
    assert_eq!(current(profile, Mode::Rule, &groups), None);
}

#[test]
fn ranked_targets_exclude_unused_groups_and_require_explicit_global() {
    let profile = Uuid::from_u128(1);
    let home = Dashboard::default();
    let mut groups = vec![
        group("GLOBAL", "proxy"),
        group("unused", "proxy"),
        group("rare", "proxy"),
        group("match", "proxy"),
        group("hidden", "proxy"),
        group("empty", ""),
    ];
    groups[3].selectable = false;
    groups[4].hidden = true;
    let groups = Arc::new(groups);
    let route = |targets: &[String]| {
        let targets = Arc::from(targets);
        let (g, multiple) =
            home.route(profile, Mode::Rule, &groups, Some("unused"), Some(&targets));
        (g.map(|g| g.name.as_str()), multiple)
    };
    assert_eq!(route(&[]), (None, false));
    assert_eq!(
        route(&[
            "DIRECT".into(),
            "proxy".into(),
            "hidden".into(),
            "empty".into()
        ]),
        (None, false)
    );
    assert_eq!(route(&["GLOBAL".into()]), (Some("GLOBAL"), false));
    let ranked = ["hidden", "match", "rare"].map(String::from);
    assert_eq!(route(&ranked), (Some("match"), true));
    assert_eq!(
        home.rule_groups(&groups, Some(&Arc::from(ranked)))
            .map(|g| g.name.as_str())
            .collect::<Vec<_>>(),
        ["match", "rare"]
    );
}

#[test]
fn preferences_survive_profile_switches_but_not_removal_or_invalid_targets() {
    let a = Uuid::from_u128(1);
    let b = Uuid::from_u128(2);
    let mut home = Dashboard::default();
    home.selection.insert(a, "A".into());
    home.selection.insert(b, "B".into());
    let groups = Arc::new(vec![group("first", "1"), group("A", "2"), group("B", "3")]);
    let targets: Arc<[String]> = Arc::from(["first", "A", "B"].map(String::from));
    let current = |home: &Dashboard, profile, targets: &Arc<[String]>| {
        home.route(profile, Mode::Rule, &groups, None, Some(targets))
            .0
            .unwrap()
            .name
            .as_str()
    };
    assert_eq!(current(&home, a, &targets), "A");
    assert_eq!(current(&home, b, &targets), "B");
    assert_eq!(current(&home, a, &Arc::from(&targets[..1])), "first");
    home.retain_profiles([b].into_iter());
    assert_eq!(current(&home, a, &targets), "first");
    assert_eq!(current(&home, b, &targets), "B");
}

#[test]
fn route_and_menu_share_indices_until_either_snapshot_changes() {
    let home = Dashboard::default();
    let mut groups = Arc::new(vec![group("A", "1"), group("B", "2")]);
    let mut targets: Arc<[String]> = Arc::from(["B".into(), "A".into()]);
    let cached = || home.ranking.borrow().as_ref().unwrap().indices.clone();
    let route = |groups: &Arc<Vec<Group>>, targets: Option<&Arc<[String]>>| {
        let (g, multiple) = home.route(Uuid::nil(), Mode::Rule, groups, None, targets);
        (g.map(|g| g.now.clone()), multiple)
    };
    assert_eq!(route(&groups, Some(&targets)), (Some("2".into()), true));
    let first = cached();
    assert_eq!(home.rule_groups(&groups, Some(&targets)).count(), 2);
    assert_eq!(route(&groups, Some(&targets)), (Some("2".into()), true));
    assert!(Rc::ptr_eq(&first, &cached()));
    assert_eq!(Arc::strong_count(&groups), 1);
    assert_eq!(Arc::strong_count(&targets), 1);

    Arc::make_mut(&mut targets)[0] = "missing".into();
    assert_eq!(route(&groups, Some(&targets)), (Some("1".into()), false));
    Arc::make_mut(&mut groups).swap(0, 1);
    assert_eq!(route(&groups, Some(&targets)), (Some("1".into()), false));
    Arc::make_mut(&mut groups)[1].now.clear();
    assert_eq!(route(&groups, Some(&targets)), (None, false));
    assert_eq!(route(&groups, None), (Some("2".into()), false));
    assert_eq!(route(&groups, Some(&Arc::from([]))), (None, false));
    assert_eq!(route(&groups, None), (Some("2".into()), false));
}
