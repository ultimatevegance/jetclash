use super::{Controller, FixturePorts, HOST, Mihomo, State};
use anyhow::{Context, Result, ensure};
use jetclash::{
    data::{ForwardProtocol, PortForward},
    runtime::{config, log, vault},
};
use jetclash_backup::Backups;
use std::{
    fs,
    net::TcpListener,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use uuid::Uuid;

fn fixture() -> Result<(State, TcpListener, FixturePorts)> {
    let mut ports = FixturePorts::default();
    let mut s = ports.state()?;
    let target = ports.tcp()?;
    let local = ports.pair(HOST)?.2;
    s.network.log_level = "debug".into();
    s.network.forwards.push(PortForward {
        enabled: true,
        protocol: ForwardProtocol::Tcp,
        local_port: local,
        target_host: HOST.to_string(),
        target_port: target.local_addr()?.port(),
        proxy: String::new(),
    });
    Ok((s, target, ports))
}

// Never derive Debug or propagate parser, controller or engine diagnostics to libtest.
#[derive(PartialEq)]
struct Identity {
    secret: String,
    user: Uuid,
    key: String,
    cert: String,
}

impl Identity {
    fn read(root: &Path, controller: u16) -> Result<Self> {
        let dir = root.join("runtime");
        let path = dir.join("config.yaml");
        #[cfg(unix)]
        for file in [&dir, &path] {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::symlink_metadata(file)?;
            ensure!(!meta.is_symlink() && meta.mode() & 0o077 == 0);
        }
        let id = Self::parse(&fs::read_to_string(path)?)?;
        Controller::new(controller, &id.secret).version()?;
        Ok(id)
    }

    fn parse(text: &str) -> Result<Self> {
        let doc = config::parse(text)?;
        let gateway = &doc["listeners"][0];
        ensure!(gateway["type"] == "vless" && gateway["listen"] == "127.0.0.1");
        let user = gateway["users"][0]["uuid"].as_str().context("user")?;
        let secret = doc["secret"].as_str().context("controller")?;
        ensure!(secret.len() >= 12);
        let pem = |field: &str| -> Result<String> {
            let pem = gateway[field].as_str().context("TLS")?;
            ensure!(pem.starts_with("-----BEGIN ") && pem.len() > 100);
            Ok(pem.to_owned())
        };
        Ok(Self {
            secret: secret.to_owned(),
            user: Uuid::parse_str(user)?,
            key: pem("private-key")?,
            cert: pem("certificate")?,
        })
    }

    fn rotated(&self, next: &Self) -> bool {
        self.secret != next.secret
            && self.user != next.user
            && self.key != next.key
            && self.cert != next.cert
    }

    fn absent(&self, text: &str) -> bool {
        !text.contains(&self.secret)
            && !text.contains(&self.user.to_string())
            && !text.contains(&self.user.simple().to_string())
            && !self
                .key
                .lines()
                .chain(self.cert.lines())
                .filter(|l| l.len() >= 24)
                .any(|l| text.contains(l))
    }
}

fn no_checks(root: &Path) -> Result<()> {
    for entry in fs::read_dir(root.join("runtime"))? {
        ensure!(!entry?.file_name().to_string_lossy().starts_with(".check-"));
    }
    Ok(())
}

#[test]
#[ignore = "requires verified local Mihomo and GeoData"]
fn private_plan_lifetime() {
    assert!(lifetime().is_ok(), "private plan lifecycle check failed");
}

fn lifetime() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (_store, _) = jetclash::data::Store::open(root.to_owned())?;
    let path = root.join("runtime/config.yaml");
    let (s, _target, _ports) = fixture()?;
    let mut core = Mihomo::new(root);
    core.start(&s)?;
    let id = Identity::read(root, core.status().controller)?;
    let preview = core.preview(&s, s.active())?;
    assert!(preview.contains("<hidden>") && id.absent(&preview));
    assert!(!preview.contains("jetclash-forward-"));
    let vault::Response::Entries(entries) =
        vault::run(root, None, false, vault::Backup::Create, &s)?
    else {
        anyhow::bail!("missing archive");
    };
    let bytes = vault::local(root).restore(&entries.first().context("archive")?.name)?;
    assert!(id.absent(std::str::from_utf8(&bytes)?));
    assert!(State::decode(&bytes)?.network.controller_secret.is_empty());
    let mut manual = s.clone();
    manual.network.controller_secret = Uuid::new_v4().simple().to_string();
    let key = &manual.network.controller_secret;
    assert!(!core.preview(&manual, manual.active())?.contains(key));
    assert!(!log::scrub(&format!("secret: {key}")).contains(key));

    // The candidate shares the live controller; force rejection by -t.
    let mut bad = s.clone();
    bad.profiles[0].yaml = "proxies: []\nrules: ['MATCH,missing-group']".into();
    let failure = core
        .validate(&bad, bad.active())
        .err()
        .context("validator")?;
    let detail = format!("{failure:#}");
    assert!(detail.contains("Invalid configuration") && id.absent(&detail));
    no_checks(root)?;
    assert!(Identity::read(root, core.status().controller)? == id);
    let mut logs = core.logs();
    logs.extend(core.logs());
    assert!(!logs.is_empty() && logs.iter().all(|r| id.absent(&r.message)));
    let mut prefs = s.preferences.clone();
    prefs.log_retention = 1;
    log::Journal::new(root).write(&logs, &prefs)?;
    let files = fs::read_dir(root.join("logs"))?.collect::<std::io::Result<Vec<_>>>()?;
    assert!(!files.is_empty());
    for file in files {
        assert!(id.absent(&fs::read_to_string(file.path())?));
    }
    core.stop()?;
    assert!(!path.try_exists()?);
    core.start(&s)?;
    let next = Identity::read(root, core.status().controller)?;
    assert!(id.rotated(&next));
    core.stop()?;
    no_checks(root)?;
    assert!(!path.try_exists()?);
    Ok(())
}

#[test]
#[ignore = "requires verified local Mihomo and GeoData"]
fn owner_exit_and_restart() {
    for reload in [false, true] {
        assert!(
            restart(reload).is_ok(),
            "owner exit recovery check failed (reload={reload})"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires verified local Mihomo and GeoData"]
fn owner_exit_at_publication() -> Result<()> {
    const CHILD: &str = "JETCLASH_PRIVACY_PUBLISH_CHILD";
    if let Some(step) = std::env::var_os(CHILD) {
        let root = tempfile::Builder::new()
            .prefix("publish-")
            .tempdir_in(".")?;
        let (store, _) = jetclash::data::Store::open(root.path().to_owned())?;
        let (s, _target, _ports) = fixture()?;
        store.save(&s)?;
        fs::write(root.path().join("port"), s.network.mixed_port.to_string())?;
        let mut core = Mihomo::new(root.path());
        let reload = step == "reload" || step == "restart";
        if reload {
            core.start(&s)?;
            Identity::read(root.path(), core.status().controller)?;
        }
        // The child exits before launch acknowledgement or reload completion.
        // Neither the store nor the desktop's runtime file can run Drop.
        jetclash::watchdog::libtest_on_publish(|| std::process::exit(93));
        if reload {
            core.apply(&s, false, || Ok(()))?;
        } else {
            core.start(&s)?;
        }
        anyhow::bail!("publication boundary missed");
    }
    for step in ["launch", "reload", "restart"] {
        let scratch = tempfile::tempdir()?;
        let status = Command::new(std::env::current_exe()?)
            .args(["--ignored", "--exact", "privacy::owner_exit_at_publication"])
            .env(CHILD, step)
            .current_dir(scratch.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        ensure!(
            status.code() == Some(93),
            "{step} did not reach publication"
        );
        let root = fs::read_dir(scratch.path())?
            .next()
            .context("owner")??
            .path();
        let port: u16 = fs::read_to_string(root.join("port"))?.parse()?;
        let runtime = root.join("runtime");
        let path = runtime.join("config.yaml");
        if step == "restart" {
            // Separate from the absence checks below: reopen immediately, with
            // no wait for the prior supervisor to acknowledge or exit.
            let (_store, saved) = jetclash::data::Store::open(root.clone())?;
            jetclash::watchdog::libtest_entry()?;
            let mut core = Mihomo::new(&root);
            core.start(&saved)
                .map_err(|_| anyhow::anyhow!("immediate restart failed"))?;
            let id = Identity::read(&root, core.status().controller)?;
            std::thread::sleep(Duration::from_millis(300));
            ensure!(Identity::read(&root, core.status().controller)? == id);
            core.stop()?;
            ensure!(!path.try_exists()?);
            continue;
        }
        let deadline = Instant::now() + Duration::from_secs(6);
        // Observe retirement *before* another desktop can mask a stale file.
        while path.try_exists()? || TcpListener::bind((HOST, port)).is_err() {
            ensure!(Instant::now() < deadline, "{step} left a file or listener");
            std::thread::sleep(Duration::from_millis(20));
        }
        for lock in [root.join("app.lock"), runtime.join("engine.lock")] {
            let file = fs::File::open(lock)?;
            while file.try_lock().is_err() {
                ensure!(Instant::now() < deadline, "{step} left a lock");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        no_checks(&root)?;
        let (_store, saved) = jetclash::data::Store::open(root.clone())?;
        ensure!(saved.network.mixed_port == port && saved.network.forwards.len() == 1);
        let (s, _target, _ports) = fixture()?;
        let mut core = Mihomo::new(&root);
        core.start(&s)?;
        Identity::read(&root, core.status().controller)?;
        core.stop()?;
        ensure!(!path.try_exists()?);
    }
    Ok(())
}

fn restart(reload: bool) -> Result<()> {
    const CHILD: &str = "JETCLASH_PRIVACY_EXIT_CHILD";
    if let Some(action) = std::env::var_os(CHILD) {
        // Only create new scratch data. Skip destructors to exercise watchdog EOF.
        let dir = tempfile::Builder::new().prefix("owner-").tempdir_in(".")?;
        let (_store, _) = jetclash::data::Store::open(dir.path().to_owned())?;
        let (s, _target, _ports) = fixture()?;
        let mut core = Mihomo::new(dir.path());
        core.start(&s)?;
        let port = core.status().controller;
        let original = Identity::read(dir.path(), port)?;
        if action == "reload" {
            let before = core.status().instance;
            core.apply(&s, false, || Ok(()))?;
            let next = Identity::read(dir.path(), port)?;
            ensure!(core.status().instance == before);
            ensure!(
                original.secret == next.secret
                    && original.user != next.user
                    && original.key != next.key
            );
        }
        fs::write(dir.path().join("port"), port.to_string())?;
        std::process::exit(0);
    }
    let scratch = tempfile::tempdir()?;
    let exit = Command::new(std::env::current_exe()?)
        .args(["--ignored", "--exact", "privacy::owner_exit_and_restart"])
        .env(CHILD, if reload { "reload" } else { "launch" })
        // Inherited environment overrides must not supersede the validated file.
        .env("CLASH_CONFIG_STRING", "invalid-base64")
        .current_dir(scratch.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    ensure!(exit.success());
    let root = fs::read_dir(scratch.path())?
        .next()
        .context("owner")??
        .path();
    let port: u16 = fs::read_to_string(root.join("port"))?.parse()?;
    let deadline = Instant::now() + Duration::from_secs(6);
    while TcpListener::bind((HOST, port)).is_err() {
        ensure!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    let path = root.join("runtime/config.yaml");
    // Closing the listener precedes wait/reap and the supervisor's cleanup.
    while path.try_exists()? {
        assert!(
            Instant::now() < deadline,
            "owner exit left runtime credentials"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let (s, _target, _ports) = fixture()?;
    let mut core = Mihomo::new(&root);
    core.start(&s)?;
    Identity::read(&root, core.status().controller)?;
    core.stop()?;
    assert!(!path.try_exists()?);
    no_checks(&root)
}
