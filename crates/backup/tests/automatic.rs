use jetclash_backup::{Automatic, Backups, Local};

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
