use super::{
    Arc, AtomicBool, Binding, Change, Download, Edit, Inspector, Ordering, Placement, RuleLayout,
    Snapshot, State,
};
use jetclash::rules::source;

fn snapshot(id: &str, domain: &str) -> Arc<Snapshot> {
    let body = format!("{domain}.example\n");
    Arc::new(
        serde_json::from_value(serde_json::json!({
            "source": id,
            "downloaded": 1,
            "sha256": jetclash_updates::digest(body.as_bytes()),
            "body": body,
        }))
        .unwrap(),
    )
}

fn edit(state: &Arc<State>, id: &str) -> Edit {
    let mut edit = Edit::new(source(id).unwrap(), state);
    edit.layout = Some(RuleLayout::from_state(state).unwrap());
    edit
}

fn downloading(state: &Arc<State>, ticket: u64, cancel: Arc<AtomicBool>) -> Inspector {
    let mut inspector = Inspector::default();
    let mut job = edit(state, "github");
    job.target = "Route".into();
    job.transfer = Some(Download { ticket, cancel });
    inspector.library.edit = Some(job);
    inspector
}

#[test]
fn cancellation_between_preview_and_completion_discards_the_download() {
    let state = Arc::new(State::default());
    let cancel = Arc::new(AtomicBool::new(false));
    let mut inspector = downloading(&state, 17, cancel.clone());
    inspector.rule_preview(17, snapshot("github", "candidate"));
    assert!(
        inspector
            .library
            .edit
            .as_ref()
            .unwrap()
            .bindings(&state, Change::Apply)
            .is_none()
    );
    inspector.library.cancel();
    assert!(cancel.load(Ordering::Acquire));
    inspector.rule_preview(17, snapshot("github", "late"));
    assert!(inspector.rule_download_done(17, &Ok(())));
    let edit = inspector.library.edit.as_ref().unwrap();
    assert!(
        edit.loaded(&state).is_none(),
        "a cancelled preview must not be applicable"
    );
    assert!(edit.bindings(&state, Change::Apply).is_none());
    assert!(!inspector.rule_download_done(17, &Ok(())));
}

#[test]
fn stale_tickets_wrong_sources_and_failed_transfers_cannot_publish() {
    let state = Arc::new(State::default());
    let mut inspector = downloading(&state, 18, Default::default());
    inspector.rule_preview(17, snapshot("github", "stale"));
    inspector.rule_preview(18, snapshot("google", "wrong"));
    assert!(!inspector.rule_download_done(17, &Ok(())));
    assert!(inspector.library.edit.as_ref().unwrap().preview.is_none());
    inspector.rule_preview(18, snapshot("github", "candidate"));
    assert!(inspector.rule_download_done(18, &Err("Cancelled".into())));
    let edit = inspector.library.edit.as_ref().unwrap();
    assert!(edit.error.is_some());
    assert!(
        edit.preview.is_none(),
        "a failed transfer left its preview visible"
    );
}

#[test]
fn changing_profiles_cancels_the_editor_and_invalidates_all_three_actions() {
    let mut old = State::default();
    old.profiles[0]
        .rule_library
        .push(row("github", Placement::First));
    let old = Arc::new(old);
    let cancel = Arc::new(AtomicBool::new(false));
    let mut inspector = downloading(&old, 21, cancel.clone());
    let other = Arc::new(State::default());
    inspector.library_state_changed(&old);
    let editor = edit(&old, "github");
    for change in [Change::Apply, Change::Disable, Change::Remove] {
        assert!(editor.bindings(&other, change).is_none());
    }
    inspector.library_state_changed(&other);
    assert!(cancel.load(Ordering::Acquire));
    assert!(inspector.library.edit.is_none());
    inspector.rule_preview(21, snapshot("github", "late"));
    assert!(inspector.rule_download_done(21, &Ok(())));
    assert!(other.active().rule_library.is_empty());
}

fn row(id: &str, placement: Placement) -> Binding {
    Binding {
        snapshot: snapshot(id, id),
        target: "DIRECT".into(),
        placement,
        enabled: true,
    }
}

fn with_rows(rows: Vec<Binding>) -> Arc<State> {
    let mut state = State::default();
    state.profiles[0].rule_library = rows;
    Arc::new(state)
}

#[test]
fn comparison_requires_an_effective_rule_change() {
    use jetclash::worker::RuleChange;
    let mut paused = row("google", Placement::First);
    paused.enabled = false;
    let original = with_rows(vec![
        row("github", Placement::First),
        paused,
        row("gitlab", Placement::BeforeMatch),
        row("docker", Placement::First),
    ]);
    let mut edit = edit(&original, "github");
    let mut rows = edit.bindings(&original, Change::Apply).unwrap();
    assert!(!RuleChange::changes(&original, &rows));
    let mut snapshot = serde_json::to_value(&rows[2].snapshot).unwrap();
    snapshot["downloaded"] = 2.into();
    rows[2].snapshot = serde_json::from_value(snapshot).unwrap();
    assert!(!RuleChange::changes(&original, &rows));
    assert!(
        RuleChange::new(
            original.clone(),
            uuid::Uuid::new_v4(),
            rows,
            "github",
            edit.layout.as_ref().unwrap()
        )
        .is_err()
    );
    edit.index = 1;
    assert!(RuleChange::changes(
        &original,
        &edit.bindings(&original, Change::Apply).unwrap()
    ));
    edit.index = 0;
    edit.target = "REJECT".into();
    assert!(RuleChange::changes(
        &original,
        &edit.bindings(&original, Change::Apply).unwrap()
    ));
}

#[test]
fn unrelated_updates_preserve_a_draft_but_a_new_profile_document_closes_it() {
    let state = with_rows(vec![row("github", Placement::First)]);
    let mut inspector = downloading(&state, 32, Default::default());
    inspector.rule_preview(32, snapshot("github", "new"));
    assert!(inspector.rule_download_done(32, &Ok(())));
    let mut next = (*state).clone();
    next.profiles
        .push(jetclash::data::Profile::local("Other", "proxies: []"));
    next.preferences.collapsed = !next.preferences.collapsed;
    let next = Arc::new(next);
    inspector.library_state_changed(&next);
    let editor = inspector
        .library
        .edit
        .as_ref()
        .expect("the active profile is unchanged");
    assert_eq!(
        editor.bindings(&next, Change::Apply).unwrap()[0].target,
        "Route"
    );
    let mut changed = (*next).clone();
    changed.profiles[0].yaml = "rules: ['MATCH,REJECT']".into();
    inspector.library_state_changed(&Arc::new(changed));
    assert!(inspector.library.edit.is_none());
}

#[test]
fn replacing_pausing_resuming_and_removing_use_the_latest_confirmed_snapshot() {
    let original = with_rows(vec![row("github", Placement::First)]);
    let mut inspector = downloading(&original, 30, Default::default());
    let candidate = snapshot("github", "revision");
    inspector.rule_preview(30, candidate.clone());
    assert!(inspector.rule_download_done(30, &Ok(())));
    let apply = inspector.library.edit.as_ref().unwrap();
    let updated = with_rows(apply.bindings(&original, Change::Apply).unwrap());
    assert_eq!(updated.active().rule_library.len(), 1);
    assert_eq!(updated.active().rule_library[0].target, "Route");
    assert_eq!(original.active().rule_library[0].target, "DIRECT");
    let disabled = with_rows(
        edit(&updated, "github")
            .bindings(&updated, Change::Disable)
            .unwrap(),
    );
    assert!(!disabled.active().rule_library[0].enabled);
    let enabled = with_rows(
        edit(&disabled, "github")
            .bindings(&disabled, Change::Apply)
            .unwrap(),
    );
    let first = &enabled.active().rule_library[0];
    assert!(first.enabled && Arc::ptr_eq(&first.snapshot, &candidate));
    assert!(
        edit(&enabled, "github")
            .bindings(&enabled, Change::Remove)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn placement_counts_enabled_peers_and_respects_the_first_fallback() {
    let mut paused = row("gitlab", Placement::BeforeMatch);
    paused.enabled = false;
    let mut state = with_rows(vec![
        row("google", Placement::First),
        row("github", Placement::BeforeMatch),
        paused,
        row("docker", Placement::BeforeMatch),
    ]);
    Arc::make_mut(&mut state).profiles[0].yaml =
        "rules: ['DOMAIN,localhost,DIRECT', 'FINAL,DIRECT', 'MATCH,REJECT']".into();
    let mut candidate = edit(&state, "docker");
    assert_eq!(candidate.line(&state), Some(4));
    candidate.index = 0;
    assert_eq!(candidate.line(&state), Some(3));
    let ids = candidate
        .bindings(&state, Change::Apply)
        .unwrap()
        .into_iter()
        .filter(|b| b.enabled)
        .map(|b| b.source().id)
        .collect::<Vec<_>>();
    assert_eq!(ids, ["google", "docker", "github"]);
    candidate.placement = Placement::First;
    assert_eq!(candidate.line(&state), Some(1));
    candidate.index = candidate.peers(&state);
    assert_eq!(candidate.line(&state), Some(2));
    Arc::make_mut(&mut state).profiles[0].yaml = "rules: ['DOMAIN,localhost,DIRECT']".into();
    assert_eq!(edit(&state, "docker").line(&state), Some(4));
}

#[test]
fn missing_groups_and_provider_name_conflicts_block_apply_but_allow_removal() {
    let mut state = with_rows(vec![row("github", Placement::First)]);
    let mut candidate = edit(&state, "github");
    candidate.target = "missing-group".into();
    assert!(candidate.bindings(&state, Change::Apply).is_none());
    Arc::make_mut(&mut state).profiles[0].yaml =
        "rules: ['MATCH,DIRECT']\nrule-providers: {jetclash-github: {type: inline}}".into();
    let conflict = edit(&state, "github");
    assert!(conflict.bindings(&state, Change::Apply).is_none());
    assert!(
        conflict
            .bindings(&state, Change::Remove)
            .unwrap()
            .is_empty()
    );
}
