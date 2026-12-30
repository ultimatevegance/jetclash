//! The GUI sends signed bytes, never paths. The helper stages and probes while
//! the GUI still holds app.lock. EOF before COMMIT cancels the transaction.
mod inventory;
mod platform;
mod restart;
pub(crate) use restart::Relaunch;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, ensure};
use inventory::{Install, PACKAGE, PROGRAM, Tree};
use jetclash::{data::Store, worker::UpdateSession};
use jetclash_updates::app::{self, VerifiedUpdate};
use std::{
    env,
    fs::{self, File, TryLockError},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const SWITCH: &str = "--jetclash-install-update";
const READY: &[u8; 8] = b"JCREADY1";
const COMMIT: &[u8; 8] = b"JCAPPLY1";

pub(crate) fn supported(root: &Path) -> bool {
    if cfg!(windows) {
        return downloads().is_some();
    }
    env::current_exe().is_ok_and(|exe| Install::inspect(&exe, root, false).is_ok())
}

fn downloads() -> Option<PathBuf> {
    Some(directories::UserDirs::new()?.download_dir()?.to_owned())
}

pub(crate) fn save_download(
    update: VerifiedUpdate,
    cancelled: impl Fn() -> bool,
) -> Result<PathBuf> {
    let dir = downloads().context("Missing Downloads folder")?;
    // The verifier accepts only canonical numeric release tags.
    let name = format!("JetClash-{}-windows-x86_64", update.tag());
    save_zip(&dir, &name, update.archive(), cancelled)
}

fn save_zip(dir: &Path, name: &str, bytes: &[u8], cancelled: impl Fn() -> bool) -> Result<PathBuf> {
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    for chunk in bytes.chunks(1 << 20) {
        ensure!(!cancelled(), "Download cancelled");
        file.write_all(chunk)?;
    }
    file.as_file().sync_all()?;
    ensure!(!cancelled(), "Download cancelled");
    let path = dir.join(format!("{name}.zip"));
    match file.persist_noclobber(&path) {
        Ok(_) => Ok(path),
        Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => {
            let path = dir.join(format!("{name}-{}.zip", uuid::Uuid::new_v4().simple()));
            e.file.persist_noclobber(&path)?;
            Ok(path)
        }
        Err(e) => Err(e.error.into()),
    }
}

pub(crate) struct Prepared {
    child: Option<Child>,
    #[cfg(windows)]
    copy: Option<CopyGuard>,
}

impl Drop for Prepared {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            drop(child.stdin.take());
            #[cfg(windows)]
            let copy = self.copy.take();
            // A cancelled preparation may still be probing. Never wait on GPUI.
            let _ = thread::Builder::new().spawn(move || {
                let _ = child.wait();
                #[cfg(windows)]
                drop(copy);
            });
        }
    }
}

impl Prepared {
    pub(crate) fn is_alive(&mut self) -> bool {
        self.child
            .as_mut()
            .is_some_and(|child| matches!(child.try_wait(), Ok(None)))
    }

    pub(crate) fn launch(mut self, session: &UpdateSession) -> Result<()> {
        let child = self.child.as_mut().context("Missing update helper")?;
        ensure!(child.try_wait()?.is_none());
        child
            .stdin
            .take()
            .context("Missing control pipe")?
            .write_all(&[COMMIT.as_slice(), &session.encode()].concat())?;
        self.child.take();
        #[cfg(windows)]
        if let Some(mut copy) = self.copy.take() {
            // The relaunched app will reap this image after the helper exits.
            copy.file = None;
        }
        Ok(())
    }
}

#[cfg(windows)]
struct CopyGuard {
    dir: PathBuf,
    directory: inventory::Id,
    file: Option<inventory::Id>,
    hash: String,
}

#[cfg(windows)]
impl Drop for CopyGuard {
    fn drop(&mut self) {
        let Some(id) = self.file else { return };
        let path = self.dir.join(PROGRAM);
        if inventory::parents(&self.dir).is_ok()
            && inventory::id(&self.dir, true).is_ok_and(|id| id == self.directory)
        {
            let _ = platform::remove_copy(&path, id, &self.hash);
            let _ = fs::remove_dir(&self.dir);
        }
    }
}

#[cfg(windows)]
use platform::private_dir;

#[cfg(unix)]
fn private_dir(parent: &Path, prefix: &str) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let mut builder = tempfile::Builder::new();
    builder.permissions(fs::Permissions::from_mode(0o700));
    Ok(builder.prefix(prefix).tempdir_in(parent)?.keep())
}

struct Preparation<'a> {
    deadline: Instant,
    cancelled: &'a dyn Fn() -> bool,
}

impl Preparation<'_> {
    fn check(&self) -> Result<()> {
        ensure!(
            !(self.cancelled)(),
            io::Error::from(io::ErrorKind::Interrupted)
        );
        ensure!(
            Instant::now() < self.deadline,
            io::Error::from(io::ErrorKind::TimedOut)
        );
        Ok(())
    }

    fn wait<T>(&self, mut poll: impl FnMut() -> Result<Option<T>>) -> Result<T> {
        loop {
            self.check()?;
            if let Some(result) = poll()? {
                return Ok(result);
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    // Retain the process handle on the supervising thread. Either pipe may
    // block indefinitely, including the first write of a large package.
    fn handshake(
        &self,
        child: &mut Child,
        send: impl FnOnce(&mut std::process::ChildStdin) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        use std::sync::mpsc::{self, TryRecvError};
        let result = (|| {
            let mut input = child.stdin.take().context("Missing control pipe")?;
            let mut output = child.stdout.take().context("Missing reply pipe")?;
            let (tx, rx) = mpsc::channel();
            thread::Builder::new().spawn(move || {
                let ready = send(&mut input)
                    .and_then(|()| expect(&mut output, READY))
                    .map(|()| input);
                let _ = tx.send(ready);
            })?;
            child.stdin = Some(self.wait(|| match rx.try_recv() {
                Ok(result) => result.map(Some),
                Err(TryRecvError::Empty) => Ok(None),
                Err(TryRecvError::Disconnected) => anyhow::bail!("Update handoff interrupted"),
            })?);
            Ok(())
        })();
        if result.is_err() {
            // Only before COMMIT. The unreaped child leads a private group
            // so a stalled codesign or probe cannot outlive its helper.
            #[cfg(unix)]
            {
                use nix::{
                    sys::signal::{Signal, killpg},
                    unistd::Pid,
                };
                let _ = killpg(Pid::from_raw(child.id() as i32), Signal::SIGKILL);
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        result
    }
}

pub(crate) fn prepare(
    update: VerifiedUpdate,
    root: &Path,
    cancelled: impl Fn() -> bool,
) -> Result<Prepared> {
    ensure!(
        !cfg!(windows),
        "Windows updates require manual installation"
    );
    let preparation = Preparation {
        deadline: Instant::now() + Duration::from_secs(180),
        cancelled: &cancelled,
    };
    preparation.check()?;
    let exe = env::current_exe()?;
    let installed = Install::inspect(&exe, root, true)?;
    ensure!(installed.root == Store::location()?.canonicalize()?);
    platform::signature(&installed.path, &preparation)?;
    #[cfg(windows)]
    let dir = private_dir(installed.parent(), ".jetclash-helper-")?;
    #[cfg(windows)]
    let mut copy = CopyGuard {
        directory: inventory::id(&dir, true)?,
        dir,
        file: None,
        hash: installed.tree.program_hash().to_owned(),
    };
    #[cfg(windows)]
    let exe = {
        let dest = copy.dir.join(PROGRAM);
        let mut file = File::create_new(&dest)?;
        copy.file = Some(inventory::id(&dest, false)?);
        io::copy(&mut File::open(exe)?, &mut file)?;
        drop(file);
        ensure!(inventory::hash(&dest)? == installed.tree.program_hash());
        dest
    };
    #[cfg(target_os = "linux")]
    let exe = PathBuf::from("/proc/self/exe");
    let receipt = installed.receipt();
    #[cfg(windows)]
    let receipt = receipt + &platform::copy_receipt(&exe, installed.tree.program_hash())?;
    preparation.check()?;
    let mut cmd = Command::new(&exe);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let mut child = cmd
        .arg(SWITCH)
        .current_dir(installed.parent())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    preparation.handshake(&mut child, move |input| {
        input.write_all(receipt.as_bytes())?;
        for field in [
            update.tag().as_bytes(),
            update.manifest(),
            update.signature(),
            update.archive(),
        ] {
            input.write_all(&u32::try_from(field.len())?.to_le_bytes())?;
            input.write_all(field)?;
        }
        Ok(())
    })?;
    Ok(Prepared {
        child: Some(child),
        #[cfg(windows)]
        copy: Some(copy),
    })
}

fn expect(input: &mut impl Read, expected: &[u8; 8]) -> Result<()> {
    let mut bytes = [0; 8];
    input.read_exact(&mut bytes)?;
    ensure!(&bytes == expected, "Invalid update handoff");
    Ok(())
}

fn receive(mut input: impl Read) -> Result<VerifiedUpdate> {
    let mut field = |limit| -> Result<Vec<u8>> {
        let mut size = [0; 4];
        input.read_exact(&mut size)?;
        let size = u32::from_le_bytes(size);
        ensure!((1..=limit).contains(&size));
        let mut bytes = vec![0; size as usize];
        input.read_exact(&mut bytes)?;
        Ok(bytes)
    };
    app::verify_archive(
        env!("CARGO_PKG_VERSION"),
        std::str::from_utf8(&field(64)?)?,
        &field(4095)?,
        &field(64)?,
        field(512 << 20)?,
    )
    .map_err(|_| anyhow::anyhow!("Update authentication failed"))
}

impl Install {
    fn parent(&self) -> &Path {
        self.path.parent().expect("validated install path")
    }

    fn receipt(&self) -> String {
        jetclash_updates::digest(format!("{self:?}").as_bytes())
    }

    fn lock(&self) -> Result<File> {
        let path = self.root.join("app.lock");
        inventory::parents(&self.root)?;
        ensure!(inventory::id(&path, false)? == self.lock);
        let file = File::options().read(true).write(true).open(&path)?;
        ensure!(inventory::id(&path, false)? == self.lock);
        Ok(file)
    }
}

fn acquire(file: &File) -> Result<()> {
    let start = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) if start.elapsed() < Duration::from_secs(30) => {
                thread::sleep(Duration::from_millis(50))
            }
            Err(e) => return Err(e.into()),
        }
    }
}

pub(crate) fn dispatch() -> Result<bool> {
    let mut args = env::args_os().skip(1);
    if !args.next().is_some_and(|arg| arg == SWITCH) {
        return Ok(false);
    }
    ensure!(
        !cfg!(windows),
        "Windows updates require manual installation"
    );
    ensure!(args.next().is_none(), "Unexpected update argument");
    let exe = platform::caller()?;
    let installed = Install::inspect(&exe, &Store::location()?, true)?;
    ensure!(inventory::hash(&env::current_exe()?)? == installed.tree.program_hash());
    let lock = installed.lock()?;
    ensure!(matches!(lock.try_lock(), Err(TryLockError::WouldBlock)));
    let mut input = io::stdin().lock();
    let mut receipt = [0; 64];
    input.read_exact(&mut receipt)?;
    ensure!(receipt == installed.receipt().as_bytes());
    #[cfg(windows)]
    let cleanup = {
        let mut receipt = [0; 64];
        input.read_exact(&mut receipt)?;
        ensure!(
            receipt
                == platform::copy_receipt(&env::current_exe()?, installed.tree.program_hash())?
                    .as_bytes()
        );
        receipt
    };
    #[cfg(not(windows))]
    let cleanup = [];
    let update = receive(&mut input)?;
    let stage = Stage::extract(&installed, |dir| Ok(update.extract_with_hashes(dir)?))?;
    drop(update);
    platform::signature(
        &stage.path,
        &Preparation {
            deadline: Instant::now() + Duration::from_secs(60),
            cancelled: &|| false,
        },
    )?;
    probe(&stage)?;
    stage.verify(&stage.tree)?;
    ensure!(Install::inspect(&exe, &installed.root, true)? == installed);
    let mut output = io::stdout().lock();
    output.write_all(READY)?;
    output.flush()?;
    if expect(&mut input, COMMIT).is_err() {
        return Ok(true);
    }
    let session = restart::read_session(&mut input)?;
    acquire(&lock)?;
    replace(&installed, &stage, lock, |path| {
        // Both the new app and a verified rollback inherit the same request.
        restart::launch(path, &cleanup, &session)
    })?;
    Ok(true)
}

struct Stage {
    path: PathBuf,
    directory: inventory::Id,
    tree: Tree,
}

impl Stage {
    fn extract(
        installed: &Install,
        unpack: impl FnOnce(&Path) -> Result<std::collections::BTreeMap<PathBuf, String>>,
    ) -> Result<Self> {
        let dir = private_dir(installed.parent(), ".jetclash-update-")?;
        let id = inventory::id(&dir, true)?;
        let result = (|| {
            let hashes = unpack(&dir)?;
            ensure!(inventory::id(&dir, true)? == id);
            let path = dir.join(PACKAGE);
            let tree = Tree::read(&path, true)?;
            tree.verify_members(hashes)?;
            #[cfg(unix)]
            let tree = tree.restore_directory_modes(&path, &installed.tree)?;
            Ok(Self {
                path,
                directory: id,
                tree,
            })
        })();
        if result.is_err() {
            inventory::discard_partial(&dir, id);
        }
        result
    }

    fn parent(&self) -> Result<&Path> {
        let dir = self.path.parent().context("Missing stage")?;
        inventory::parents(dir)?;
        ensure!(inventory::id(dir, true)? == self.directory);
        Ok(dir)
    }

    fn verify(&self, expected: &Tree) -> Result<()> {
        self.parent()?;
        ensure!(Tree::read(&self.path, true)? == *expected);
        Ok(())
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if let Ok(dir) = self.parent()
            && self.tree.discard(&self.path).is_ok()
        {
            let _ = fs::remove_dir(dir);
        }
    }
}

fn probe(stage: &Stage) -> Result<()> {
    let home = private_dir(stage.parent()?, "probe-")?;
    let mut cmd = Command::new(stage.path.join(PROGRAM));
    cmd.arg("--verify-install")
        .env_clear()
        .current_dir(&home)
        .env("JETCLASH_HOME", home.join("home"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for key in ["HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP"] {
        cmd.env(key, &home);
    }
    #[cfg(windows)]
    if let Some(system) = env::var_os("SystemRoot") {
        cmd.env("SystemRoot", system);
    }
    // The probe has its own 45s worker deadline. Bound the outer process too.
    stage.verify(&stage.tree)?;
    let result = cmd.spawn().and_then(|mut child| {
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            if start.elapsed() >= Duration::from_secs(60) {
                child.kill()?;
                let _ = thread::Builder::new().spawn(move || child.wait());
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(Duration::from_millis(50));
        }
    });
    fs::remove_dir(home)?;
    ensure!(result?.success(), "Installation probe failed");
    Ok(())
}

fn replace(
    installed: &Install,
    stage: &Stage,
    lock: File,
    mut start: impl FnMut(&Path) -> Result<restart::Outcome>,
) -> Result<()> {
    let exe = installed.path.join(PROGRAM);
    ensure!(Install::inspect(&exe, &installed.root, true)? == *installed);
    let exchange = (|| -> Result<()> {
        stage.verify(&stage.tree)?;
        platform::exchange(&installed.path, &stage.path)
    })();
    if let Err(error) = exchange {
        ensure!(Tree::read(&installed.path, true)? == installed.tree);
        drop(lock);
        start(&exe)?;
        return Err(error);
    }
    // Until launch succeeds the guard may discard only the *new* tree.
    stage.verify(&installed.tree)?;
    ensure!(Tree::read(&installed.path, true)? == stage.tree);
    drop(lock);
    match start(&exe) {
        Ok(restart::Outcome::Ready) => {}
        Ok(restart::Outcome::Unknown) => anyhow::bail!("Startup unconfirmed; retaining backup"),
        Err(error) => {
            let lock = installed.lock()?;
            lock.try_lock()?;
            stage.verify(&installed.tree)?;
            ensure!(Tree::read(&installed.path, true)? == stage.tree);
            platform::exchange(&installed.path, &stage.path)?;
            ensure!(Tree::read(&installed.path, true)? == installed.tree);
            drop(lock);
            start(&exe)?;
            return Err(error);
        }
    }
    ensure!(Tree::read(&installed.path, true)? == stage.tree);
    let parent = stage.parent()?;
    installed.tree.discard(&stage.path)?;
    fs::remove_dir(parent)?;
    Ok(())
}
