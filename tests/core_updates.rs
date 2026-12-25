//! Offline checks only: no engine, proxy, credentials, or network access.
use jetclash::{
    data::{State, atomic_write, private_dir},
    runtime::{Mihomo, update},
};

#[test]
fn no_implicit_update_or_rollback() {
    let temp = tempfile::tempdir().unwrap();
    let mut core = Mihomo::new(temp.path());
    let status = core.core_update_status().unwrap();
    assert_eq!(status.current, update::BUNDLED);
    assert_eq!(status.previous, None);
    assert!(core.rollback_core_update(&State::default()).is_err());
    assert!(temp.path().read_dir().unwrap().next().is_none());
    fn send<T: Send>() {}
    send::<update::Offer>();
    send::<update::Prepared>();
}

#[test]
fn selection_cannot_point_outside_fixed_slots() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("core-updates");
    private_dir(&dir).unwrap();
    let core = Mihomo::new(temp.path());
    for selection in [
        serde_json::json!({"current":"Bundled","path":"/bin/other"}),
        serde_json::json!({"current":{"Stable":{"tag":"v1.19.30","slot":3,"sha256":"a".repeat(64)}}}),
        serde_json::json!({"current":{"Stable":{"tag":"v1.19.30-rc","slot":1,"sha256":"a".repeat(64)}}}),
        serde_json::json!({"current":{"Stable":{"tag":"v1.19.30","slot":1,"sha256":""}}}),
    ] {
        atomic_write(
            &dir.join("selection.json"),
            &serde_json::to_vec(&selection).unwrap(),
        )
        .unwrap();
        assert!(core.core_update_status().is_err());
    }
}

#[cfg(unix)]
#[test]
fn linked_update_folder_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), temp.path().join("core-updates")).unwrap();
    assert!(Mihomo::new(temp.path()).core_update_status().is_err());
    assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
}
