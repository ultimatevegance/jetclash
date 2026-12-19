use jetclash_backup::{Automatic, Backups, Local};

#[test]
fn a_retried_edit_cannot_evict_older_recovery_points() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let local = Local::new(dir.path());
    local.create_automatic(b"original", Automatic::Scheduled)?;
    let saved = local
        .create_automatic(b"current", Automatic::PreChange)?
        .entries?;
    for _ in 0..24 {
        let entries = local
            .create_automatic(b"current", Automatic::PreChange)?
            .entries?;
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, saved[0].name);
        assert_eq!(local.restore(&entries[1].name)?, b"original");
    }
    // A damaged or missing file can never stand in for a good backup.
    std::fs::write(
        dir.path().join(&saved[0].name),
        vec![0; saved[0].size as usize],
    )?;
    let repaired = local
        .create_automatic(b"current", Automatic::PreChange)?
        .entries?;
    assert_eq!(repaired.len(), 3);
    assert_eq!(local.restore(&repaired[0].name)?, b"current");
    // Separate scheduled ticks retain their own timestamps.
    let scheduled = local
        .create_automatic(b"current", Automatic::Scheduled)?
        .entries?;
    assert_eq!(scheduled.len(), 4);
    Ok(())
}

#[test]
fn automatic_retention_is_shared_and_protects_unmarked_archives() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let local = Local::new(dir.path());
    let manual = local.create(b"manual")?;
    let lookalike = "jetclash-00000000000000000001-auto-scheduled-user.zip";
    local.export(&manual.name, &dir.path().join(lookalike))?;
    let imported = local.import(&dir.path().join(lookalike))?;
    for i in 0..26u8 {
        let trigger = if i % 2 == 0 {
            Automatic::Scheduled
        } else {
            Automatic::PreChange
        };
        let entries = local.create_automatic(&[i], trigger)?.entries?;
        assert_eq!(entries.len(), (i as usize + 1).min(20) + 3);
    }
    assert!(local.create_automatic(&[], Automatic::Scheduled).is_err());
    for name in [manual.name.as_str(), lookalike, &imported.name] {
        assert_eq!(local.restore(name)?, b"manual");
    }
    let entries = local.list()?;
    let mut newest = entries
        .iter()
        .filter(|e| e.name != manual.name && e.name != imported.name && e.name != lookalike);
    for i in (6..26u8).rev() {
        let entry = newest.next().unwrap();
        assert!(entry.name.contains(if i % 2 == 0 {
            "-auto-scheduled-"
        } else {
            "-auto-pre-change-"
        }));
        assert_eq!(local.restore(&entry.name)?, [i]);
    }
    assert!(newest.next().is_none());
    Ok(())
}
