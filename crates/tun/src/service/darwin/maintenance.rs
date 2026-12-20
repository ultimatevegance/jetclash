//! Administrator-approved operations for the local distribution. Only an
//! already verified copy in a root-owned temporary directory may run these.
//! The demand-start job has no command channel for modifying its own grant.
use super::{INVALID, ROOT, assets, install::*, jc_service_console, private_root};
use anyhow::{Context, Result, bail, ensure};
use jetclash_tun::{Action, Status};
use std::{
    ffi::CString,
    fs::{self, File},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::OnceLock,
};

static INSTANCE: OnceLock<(File, Grant)> = OnceLock::new();

fn root() -> Result<()> {
    // SAFETY: read-only queries. In particular, reject setuid execution.
    ensure!(
        unsafe { libc::getuid() == 0 && libc::geteuid() == 0 },
        INVALID
    );
    Ok(())
}

pub(super) fn daemon() -> Result<Grant> {
    root()?;
    let dir = Path::new(DIR);
    let helper = dir.join(HELPER);
    ensure!(std::env::current_exe()? == helper, INVALID);
    let admission = protected(Path::new(ROOT), true, Some(0o700))?;
    admission.try_lock_shared().ok().context(INVALID)?;
    let installed = Installation::inspect()?;
    ensure!(installed.registered, INVALID);
    let grant = installed.grant.context(INVALID)?;
    ensure!(
        code(&helper, true, std::process::id() as i32, 0)? == grant.service,
        INVALID
    );
    INSTANCE
        .set((protected(dir, true, Some(0o755))?, grant.clone()))
        .ok()
        .context(INVALID)?;
    Ok(grant)
}

/// Held from admission through the last reply, including before Launch and
/// after child exit. Maintenance takes the exclusive side, then the child's
/// inheritable lifecycle lock. A retired daemon can never admit new requests.
pub(crate) fn admit() -> Result<Option<File>> {
    if !local_build() {
        return Ok(None);
    }
    let gate = protected(Path::new(ROOT), true, Some(0o700))?;
    gate.try_lock_shared().ok().context(INVALID)?;
    let (instance, grant) = INSTANCE.get().context(INVALID)?;
    ensure!(grant.current(), INVALID);
    same_directory(instance, Path::new(DIR), 0o755)?;
    Ok(Some(gate))
}

pub(super) fn authorized(uid: u32) -> bool {
    !local_build()
        || INSTANCE
            .get()
            .is_some_and(|(_, grant)| grant.uid == uid && grant.current())
}

fn same_directory(file: &File, path: &Path, mode: u32) -> Result<()> {
    let original = file.metadata()?;
    let current = protected(path, true, Some(mode))?.metadata()?;
    ensure!(
        original.dev() == current.dev() && original.ino() == current.ino(),
        INVALID
    );
    Ok(())
}

struct Request {
    action: Action,
    pid: i32,
    grant: Grant,
    deadline: u64,
    tool: PathBuf,
}

fn staging_path(path: &Path) -> bool {
    let Some(dir) = path.parent() else {
        return false;
    };
    path.file_name().is_some_and(|s| s == HELPER)
        && dir.parent() == Some(Path::new("/private/var/db"))
        && dir
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_prefix("jetclash-install."))
            .is_some_and(|id| id.len() == 8 && id.bytes().all(|c| c.is_ascii_alphanumeric()))
}

fn fresh(deadline: u64, now: u64) -> bool {
    (1..=105).contains(&deadline.saturating_sub(now))
}

impl Request {
    fn parse() -> Result<Self> {
        root()?;
        let args = std::env::args_os()
            .skip(1)
            .map(|s| s.into_string().ok().context(INVALID))
            .collect::<Result<Vec<_>>>()?;
        let [action, pid, uid, desktop, sha, expires] = args.as_slice() else {
            bail!(INVALID)
        };
        let action = match action.as_str() {
            "--install" => Action::Install,
            "--repair" => Action::Repair,
            "--uninstall" => Action::Uninstall,
            _ => bail!(INVALID),
        };
        let deadline = expires.parse()?;
        ensure!(fresh(deadline, monotonic()?), INVALID);
        let pid = pid.parse::<i32>()?;
        let uid = uid.parse::<u32>()?;
        let tool = std::env::current_exe()?;
        ensure!(staging_path(&tool), INVALID);
        protected(tool.parent().context(INVALID)?, true, Some(0o700))?;
        ensure!(
            digest(protected(&tool, false, Some(0o500))?)? == *sha,
            INVALID
        );
        let grant = Grant::from_bundle(pid, uid, sha)?;
        let expected = grant
            .desktop
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        ensure!(
            expected == *desktop
                && code(&tool, true, std::process::id() as i32, 0)? == grant.service,
            INVALID
        );
        Ok(Self {
            action,
            pid,
            grant,
            deadline,
            tool,
        })
    }

    fn confirm(&self) -> Result<()> {
        // SAFETY: read-only foreground login check, independent of which
        // administrator supplied credentials in the authorization sheet.
        ensure!(
            unsafe { jc_service_console(self.grant.uid) } == 1
                && code(Path::new(APP), false, self.pid, self.grant.uid)? == self.grant.desktop
                && fresh(self.deadline, monotonic()?),
            INVALID
        );
        Ok(())
    }
}

fn authorize(action: Action, uid: u32, prior: &Installation, loaded: bool) -> Result<()> {
    ensure!(!loaded || prior.registered, INVALID);
    match (&prior.grant, action) {
        (None, Action::Install) if !prior.registered => Ok(()),
        (Some(grant), Action::Repair | Action::Uninstall) if grant.uid == uid => Ok(()),
        _ => bail!(INVALID),
    }
}

fn rename(from: &Path, to: &Path, swap: bool) -> Result<()> {
    let src = CString::new(from.as_os_str().as_encoded_bytes())?;
    let dst = CString::new(to.as_os_str().as_encoded_bytes())?;
    let flags = if swap {
        libc::RENAME_SWAP
    } else {
        libc::RENAME_EXCL
    };
    // SAFETY: both names are fixed or generated inside a protected parent.
    if unsafe { libc::renamex_np(src.as_ptr(), dst.as_ptr(), flags) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn parent(path: &Path) -> Result<()> {
    if !exists(path)? {
        fs::DirBuilder::new().mode(0o755).create(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    protected(path, true, None)?;
    Ok(())
}

fn seal(file: &File, mode: u32) -> Result<()> {
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.sync_all()?;
    Ok(())
}

fn stage(request: &Request, dir: &Path) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    let helper = dir.join(HELPER);
    assets::copy(&request.tool, &helper, &request.grant.sha256)?;
    seal(&open(&helper, false)?, 0o755)?;
    // Copy and check the bytes in the protected destination. The daemon
    // will never execute or read a database from an app-writable location.
    let contents = Path::new(APP).join("Contents");
    let core = dir.join(CORE);
    assets::copy(&contents.join("MacOS").join(CORE), &core, assets::pin()?)?;
    seal(&open(&core, false)?, 0o755)?;
    assets::copy_geo(&contents.join("Resources/engines"), dir)?;
    for name in DATA {
        seal(&open(&dir.join(name), false)?, 0o644)?;
    }
    let mut record = File::create_new(dir.join(GRANT))?;
    record.write_all(&serde_json::to_vec(&request.grant)?)?;
    seal(&record, 0o644)?;
    seal(&File::open(dir)?, 0o755)?;
    ensure!(Grant::installed(dir)? == request.grant, INVALID);
    Ok(())
}

fn publish_job() -> Result<()> {
    let mut file = tempfile::Builder::new()
        .prefix(".jetclash-job.")
        .tempfile_in(DAEMONS)?;
    file.write_all(JOB)?;
    seal(file.as_file(), 0o644)?;
    rename(file.path(), Path::new(PLIST), false)?;
    File::open(DAEMONS)?.sync_all()?;
    Ok(())
}

fn remove_job() -> Result<()> {
    fs::remove_file(PLIST)?;
    File::open(DAEMONS)?.sync_all()?;
    Ok(())
}

/// Keep the entire previous generation available until registration has
/// been verified. Record a successful rename *before* the durability
/// barrier so even a failed fsync can be rolled back.
struct Replacement<'a> {
    installed: &'a Path,
    staged: &'a Path,
    action: Action,
    changed: bool,
}

impl Replacement<'_> {
    fn switch(&mut self) -> Result<()> {
        let (from, to) = if (self.action == Action::Uninstall) ^ self.changed {
            (self.installed, self.staged)
        } else {
            (self.staged, self.installed)
        };
        rename(from, to, self.action == Action::Repair)?;
        self.changed = !self.changed;
        File::open(to.parent().context(INVALID)?)?.sync_all()?;
        File::open(from.parent().context(INVALID)?)?.sync_all()?;
        Ok(())
    }

    fn apply(&mut self, request: &Request, prior: &Installation) -> Result<()> {
        if self.action == Action::Uninstall {
            if prior.registered {
                remove_job()?;
            }
            self.switch()?;
            ensure!(
                !exists(self.installed)? && !exists(Path::new(PLIST))? && !job_loaded()?,
                INVALID
            );
            return Ok(());
        }
        self.switch()?;
        if !prior.registered {
            publish_job()?;
        }
        ensure!(Installation::inspect()?.matches(&request.grant), INVALID);
        // Never call `launchctl enable` on an item disabled by the user.
        if let Err(error) = set_loaded(true)
            && consent(false) != Status::ApprovalRequired
        {
            return Err(error);
        }
        Ok(())
    }

    fn rollback(&mut self, prior: &Installation, loaded: bool) -> Result<()> {
        // The observed path, plist, owner and grant must still be valid.
        // Never unload an unrelated job after a lost launchctl response.
        let observed = Installation::inspect()?;
        if job_loaded()? {
            ensure!(observed.registered, INVALID);
            set_loaded(false)?;
        }
        if observed.registered && !prior.registered {
            remove_job()?;
        }
        if self.changed {
            if let Some(previous) = &prior.grant {
                ensure!(Grant::installed(self.staged)? == *previous, INVALID);
            }
            self.switch()?;
        }
        if prior.registered && !observed.registered {
            publish_job()?;
        }
        ensure!(Installation::inspect()? == *prior, INVALID);
        if loaded {
            set_loaded(true)?;
        }
        Ok(())
    }
}

pub(super) fn manage() -> Result<()> {
    let request = Request::parse()?;
    request.confirm()?;
    let root = private_root()?;
    let gate = protected(&root, true, Some(0o700))?;
    gate.try_lock().ok().context(INVALID)?;
    same_directory(&gate, &root, 0o700)?;
    let prior = Installation::inspect()?;
    let loaded = job_loaded()?;
    authorize(request.action, request.grant.uid, &prior, loaded)?;
    let _owner = assets::lock(&root)?;
    assets::reconcile(&root)?;
    parent(Path::new(TOOLS))?;
    if request.action != Action::Uninstall {
        parent(Path::new(DAEMONS))?;
    }
    let work = tempfile::Builder::new()
        .prefix(".jetclash-stage.")
        .tempdir_in(TOOLS)?;
    let mut replacement = Replacement {
        installed: Path::new(DIR),
        staged: &work.path().join("service"),
        action: request.action,
        changed: false,
    };
    if request.action != Action::Uninstall {
        stage(&request, replacement.staged)?;
    }
    request.confirm()?;
    ensure!(
        Installation::inspect()? == prior && job_loaded()? == loaded,
        INVALID
    );
    if loaded {
        set_loaded(false)?;
    }
    if let Err(error) = replacement.apply(&request, &prior) {
        if replacement.rollback(&prior, loaded).is_err()
            && replacement.changed
            && prior.grant.is_some()
        {
            // Keep the protected, previous generation if we could not
            // positively restore it. Never delete it on an ambiguous result.
            let _ = work.keep();
        }
        return Err(error);
    }
    work.close()?;
    if request.action == Action::Uninstall {
        // Reconciliation has retired all journals. Remove only our lock
        // and the now-empty directory, holding both locks to the end.
        same_directory(&gate, &root, 0o700)?;
        fs::remove_file(root.join("owner"))?;
        fs::remove_dir(&root)?;
        File::open(root.parent().context(INVALID)?)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_explicit_operation_can_change_an_owned_installation() {
        for owner in [None, Some(501), Some(502)] {
            for registered in [false, true] {
                for loaded in [false, true] {
                    let prior = Installation {
                        grant: owner.map(|uid| Grant {
                            uid,
                            desktop: [1; 20],
                            service: [2; 20],
                            sha256: "a".repeat(64),
                        }),
                        registered,
                    };
                    for action in [
                        Action::Install,
                        Action::Repair,
                        Action::Uninstall,
                        Action::OpenSettings,
                    ] {
                        let allowed = if owner.is_none() {
                            !registered && !loaded && action == Action::Install
                        } else {
                            owner == Some(501)
                                && (!loaded || registered)
                                && matches!(action, Action::Repair | Action::Uninstall)
                        };
                        assert_eq!(authorize(action, 501, &prior, loaded).is_ok(), allowed);
                    }
                }
            }
        }
    }

    #[test]
    fn stale_prompts_and_unprotected_paths_are_rejected() {
        assert!(fresh(105, 0) && fresh(105, 104));
        assert!(!fresh(106, 0) && !fresh(105, 105) && !fresh(105, 106));
        let valid = "/private/var/db/jetclash-install.Abc01234/jetclash-service";
        assert!(staging_path(Path::new(valid)));
        for bad in [
            valid.replace("Abc", ".."),
            valid.replace("db", "tmp"),
            valid.replace("install.", "install/"),
            valid.replace("service", "other"),
        ] {
            assert!(!staging_path(Path::new(&bad)));
        }
    }

    #[test]
    fn a_failed_registration_can_restore_every_previous_generation() -> Result<()> {
        for action in [Action::Install, Action::Repair, Action::Uninstall] {
            let tmp = tempfile::tempdir()?;
            let installed = tmp.path().join("installed");
            let staged = tmp.path().join("staged");
            let generation = |path: &Path, byte: u8| -> Result<()> {
                fs::create_dir(path)?;
                for name in [HELPER, GRANT, CORE].into_iter().chain(DATA) {
                    fs::write(path.join(name), [byte])?;
                }
                Ok(())
            };
            if action != Action::Install {
                generation(&installed, 1)?;
            }
            if action != Action::Uninstall {
                generation(&staged, 2)?;
            }
            let mut transaction = Replacement {
                installed: &installed,
                staged: &staged,
                action,
                changed: false,
            };
            transaction.switch()?;
            assert_eq!(installed.exists(), action != Action::Uninstall);
            assert_eq!(staged.exists(), action != Action::Install);
            transaction.switch()?;
            assert!(!transaction.changed);
            assert_eq!(installed.exists(), action != Action::Install);
            assert_eq!(staged.exists(), action != Action::Uninstall);
            for name in [HELPER, GRANT, CORE].into_iter().chain(DATA) {
                if installed.exists() {
                    assert_eq!(fs::read(installed.join(name))?, [1]);
                }
                if staged.exists() {
                    assert_eq!(fs::read(staged.join(name))?, [2]);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn maintenance_excludes_every_admitted_worker_and_swaps_only_complete_directories() -> Result<()>
    {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let a = File::open(root)?;
        let b = File::open(root)?;
        let admin = File::open(root)?;
        a.try_lock_shared()?;
        b.try_lock_shared()?;
        assert!(admin.try_lock().is_err());
        drop(a);
        assert!(admin.try_lock().is_err());
        drop(b);
        admin.try_lock()?;
        assert!(File::open(root)?.try_lock_shared().is_err());
        let old = root.join("old");
        let new = root.join("new");
        let installed = root.join("installed");
        for (dir, text) in [(&old, "a"), (&new, "b")] {
            fs::create_dir(dir)?;
            fs::write(dir.join(HELPER), text)?;
            fs::write(dir.join(GRANT), text)?;
        }
        rename(&old, &installed, false)?;
        assert!(rename(&new, &installed, false).is_err());
        rename(&new, &installed, true)?;
        for name in [HELPER, GRANT] {
            assert_eq!(fs::read_to_string(installed.join(name))?, "b");
            assert_eq!(fs::read_to_string(new.join(name))?, "a");
        }
        Ok(())
    }
}
