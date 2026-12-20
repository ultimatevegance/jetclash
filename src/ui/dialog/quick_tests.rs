use super::{Delay, Group, Node, QuickItems, QuickSort, quick_order};

#[test]
fn quick_orders_keep_favorites_first_and_search_returns_original_indices() {
    let group = Group {
        nodes: [
            ("Zulu", "SS", Some(5)),
            ("日本", "TLS", None),
            ("alpha", "SS", Some(55)),
            ("missing", "", Some(1)),
            ("Beta", "TLS", Some(30)),
            ("Omega", "SS", None),
        ]
        .map(|(name, kind, delay)| Node {
            name: name.into(),
            kind: kind.into(),
            delay,
        })
        .into(),
        ..Default::default()
    };
    let order = |sort| {
        quick_order(&group, &["日本".into(), "Beta".into()], sort, |n| {
            n.delay.map(Delay::Measured).unwrap_or(Delay::Untested)
        })
    };
    assert_eq!(order(QuickSort::Original), [1, 4, 0, 2, 5]);
    assert_eq!(order(QuickSort::Latency), [4, 1, 0, 2, 5]);
    let names = order(QuickSort::Name);
    assert_eq!(names, [4, 1, 2, 5, 0]);
    let items = QuickItems::Proxies(group);
    assert_eq!(items.filtered(&names, " ss "), [2, 5, 0]);
    assert_eq!(items.filtered(&names, "ALPHA"), [2]);
    assert!(items.filtered(&names, "missing").is_empty());
}

#[test]
fn quick_member_rejects_lost_write_access_or_visibility() {
    let before = Group {
        name: "nested".into(),
        selectable: true,
        ..Default::default()
    };
    let mut live = before.clone();
    assert!(super::same_choices(&before, &live));
    live.selectable = false;
    assert!(!super::same_choices(&before, &live));
    live.selectable = true;
    live.hidden = true;
    assert!(!super::same_choices(&before, &live));
}

#[test]
fn quick_group_search_accepts_group_or_current_proxy() {
    let items = QuickItems::Groups(vec![
        ("欧洲".into(), "DE".into()),
        ("東京".into(), "JP".into()),
    ]);
    assert_eq!(items.filtered(&[0, 1], "東京"), [1]);
    assert_eq!(items.filtered(&[0, 1], "de"), [0]);
}
