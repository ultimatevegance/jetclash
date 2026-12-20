//! Explicit release qualification, separate from the offline and loopback suites.
//! Set JETCLASH_VERIFY_MIHOMO to the reviewed stable tag to allow a download
//! and trial in a disposable directory. No OS proxy, TUN or stored settings.
use anyhow::{Result, ensure};
use jetclash::{
    data::State,
    runtime::{Mihomo, update},
};
use jetclash_updates::app::{self, CheckError};
use std::net::{Ipv4Addr, TcpListener};

#[test]
fn jetclash_core_supervisor() -> Result<()> {
    jetclash::watchdog::libtest_entry()
}

#[test]
#[ignore = "requires explicit JETCLASH_VERIFY_APP and access to GitHub"]
fn official_app_release() -> Result<()> {
    if std::env::var_os("JETCLASH_VERIFY_APP").is_none() {
        eprintln!("Skipping online app release check: no opt-in supplied");
        return Ok(());
    }
    match app::check(env!("CARGO_PKG_VERSION")) {
        Ok(release) => eprintln!("JetClash: {release:?}"),
        Err(CheckError::Unavailable) => eprintln!("JetClash: no public stable release"),
        Err(error) => anyhow::bail!("JetClash release check failed: {error:?}"),
    }
    Ok(())
}

#[test]
#[ignore = "requires explicit JETCLASH_VERIFY_MIHOMO and access to GitHub"]
fn official_mihomo_release_and_temporary_core_switch() -> Result<()> {
    let Ok(tag) = std::env::var("JETCLASH_VERIFY_MIHOMO") else {
        eprintln!("Skipping online release verification: no reviewed tag supplied");
        return Ok(());
    };
    jetclash::watchdog::libtest_entry()?;
    let offered = update::check()?;
    ensure!(
        offered.tag() == tag,
        "Unexpected latest tag: {}",
        offered.tag()
    );
    eprintln!(
        "Mihomo {} · {} bytes · SHA-256 {}",
        offered.tag(),
        offered.size(),
        offered.sha256()
    );
    if !offered.newer_than(update::BUNDLED)? {
        ensure!(tag == update::BUNDLED);
        return Ok(());
    }
    let mut progress = 0;
    let prepared =
        jetclash_updates::download_with_progress(&offered, &|| false, &mut |n, size| {
            assert!(n > progress && n <= size && size == offered.size());
            progress = n;
        })?;
    ensure!(progress == offered.size());
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let mut state = State::default();
    state.network.mixed_port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port();
    let mut runtime = Mihomo::new(&root);
    runtime.start(&state)?;
    let original = runtime.status();
    assert_eq!(original.version, update::BUNDLED);
    runtime.apply_core_update(prepared)?;
    let next = runtime.status();
    assert!(next.running && !next.system && !next.tun && next.pid.is_some());
    assert_eq!(next.version, tag);
    assert_eq!(next.mixed, original.mixed);
    assert_eq!(next.controller, original.controller);
    assert_eq!(
        runtime.core_update_status()?.previous.as_deref(),
        Some(update::BUNDLED)
    );
    assert_eq!(runtime.api()?.config()?.mixed_port, next.mixed);
    assert!(runtime.api()?.rules()?.len() >= 8);
    runtime.stop()?;
    drop(runtime);
    let mut reopened = Mihomo::new(&root);
    reopened.start(&state)?;
    assert_eq!(reopened.api()?.version()?, tag);
    reopened.rollback_core_update(&state)?;
    assert_eq!(reopened.api()?.version()?, update::BUNDLED);
    assert_eq!(reopened.core_update_status()?.previous, None);
    assert!(!root.join("core-updates/launch.json").exists());
    reopened.stop()?;
    eprintln!(
        "Verified {} → {tag} → restart → {}",
        update::BUNDLED,
        update::BUNDLED
    );
    Ok(())
}
