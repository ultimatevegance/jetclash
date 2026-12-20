//! The local distribution binds one administrator-approved desktop build to
//! a separate, protected launchd job. There is no publisher identity in an
//! ad-hoc signature. Never learn the desktop's hash from a later app update.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CString, c_char, c_int},
    fs::{self, File},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    process::Command,
    time::Duration,
};

pub const APP: &str = "/Applications/JetClash.app";
pub const BUNDLED: &str = "/Applications/JetClash.app/Contents/MacOS/jetclash-service";
pub const TOOLS: &str = "/Library/PrivilegedHelperTools";
pub const DIR: &str = "/Library/PrivilegedHelperTools/app.justus.JetClash.tun.local";
pub const HELPER: &str = "jetclash-service";
pub const GRANT: &str = "authorization.json";
pub const CORE: &str = "mihomo";
pub const DATA: [&str; 3] = ["Country.mmdb", "geoip.dat", "geosite.dat"];
pub const DAEMONS: &str = "/Library/LaunchDaemons";
pub const PLIST: &str = "/Library/LaunchDaemons/app.justus.JetClash.tun.local.plist";
pub const JOB: &[u8] = include_bytes!("../../native/macos/app.justus.JetClash.tun.local.plist");
pub const LABEL: &str = "system/app.justus.JetClash.tun.local";
const INVALID: &str = "Unverified local TUN installation";
const MAX_HELPER: u64 = 128 << 20;

// This is a build-time choice, never a runtime fallback from a failed
// Developer ID check. Plain cargo builds do not enable local installation.
pub fn local_build() -> bool {
    option_env!("JETCLASH_MACOS_TUN") == Some("local")
}

unsafe extern "C" {
    fn jc_local_check(
        path: *const c_char,
        helper: c_int,
        pid: i32,
        uid: u32,
        out: *mut u8,
    ) -> c_int;
    fn jc_no_extra_access(fd: c_int) -> c_int;
    fn jc_local_status(settings: c_int) -> c_int;
}

pub fn consent(settings: bool) -> crate::Status {
    // SAFETY: bounded ServiceManagement query for the fixed legacy job.
    crate::macos::decode(unsafe { jc_local_status(settings.into()) })
}

pub fn code(path: &Path, helper: bool, pid: i32, uid: u32) -> Result<[u8; 20]> {
    let path = CString::new(path.as_os_str().as_encoded_bytes())?;
    let mut hash = [0; 20];
    // SAFETY: the bridge checks the path synchronously and writes exactly
    // one 20-byte CodeDirectory hash on success.
    ensure!(
        unsafe { jc_local_check(path.as_ptr(), helper.into(), pid, uid, hash.as_mut_ptr()) } == 1,
        INVALID
    );
    Ok(hash)
}

pub fn open(path: &Path, directory: bool) -> Result<File> {
    let flags =
        libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK | if directory { libc::O_DIRECTORY } else { 0 };
    let file = File::options().read(true).custom_flags(flags).open(path)?;
    let m = file.metadata()?;
    ensure!(
        if directory {
            m.is_dir()
        } else {
            m.is_file() && m.nlink() == 1
        },
        INVALID
    );
    Ok(file)
}

pub fn protected(path: &Path, directory: bool, mode: Option<u32>) -> Result<File> {
    let file = open(path, directory)?;
    let m = file.metadata()?;
    // SAFETY: read-only ACL query on the same descriptor whose ownership
    // and permissions we check, with all symlinks rejected at open time.
    ensure!(
        m.uid() == 0
            && m.mode() & 0o022 == 0
            && mode.is_none_or(|mode| m.mode() & 0o7777 == mode)
            && unsafe { jc_no_extra_access(file.as_raw_fd()) } == 1,
        INVALID
    );
    Ok(file)
}

pub fn digest(file: File) -> Result<String> {
    let len = file.metadata()?.len();
    ensure!((1..=MAX_HELPER).contains(&len), INVALID);
    let mut hash = Sha256::new();
    ensure!(
        io::copy(&mut file.take(MAX_HELPER + 1), &mut hash)? == len,
        INVALID
    );
    Ok(format!("{:x}", hash.finalize()))
}

pub fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn read(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    protected(path, false, Some(0o644))?
        .take(4097)
        .read_to_end(&mut bytes)?;
    ensure!((1..=4096).contains(&bytes.len()), INVALID);
    Ok(bytes)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub uid: u32,
    pub desktop: [u8; 20],
    pub service: [u8; 20],
    pub sha256: String,
}

impl Grant {
    pub fn from_bundle(pid: i32, uid: u32, sha256: &str) -> Result<Self> {
        ensure!(pid > 1 && uid > 0 && uid != u32::MAX, INVALID);
        let bundle = Path::new(APP);
        let service = Path::new(BUNDLED);
        ensure!(digest(open(service, false)?)? == sha256, INVALID);
        Ok(Self {
            uid,
            desktop: code(bundle, false, pid, uid)?,
            service: code(service, true, 0, 0)?,
            sha256: sha256.into(),
        })
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let grant: Self = serde_json::from_slice(bytes)?;
        ensure!(
            grant.uid > 0
                && grant.uid != u32::MAX
                && grant.sha256.len() == 64
                && grant
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                && serde_json::to_vec(&grant)? == bytes,
            INVALID
        );
        Ok(grant)
    }

    pub fn installed(dir: &Path) -> Result<Self> {
        protected(dir, true, Some(0o755))?;
        // No recursive deletion or replacement of an unfamiliar tree.
        for entry in fs::read_dir(dir)? {
            let name = entry?.file_name();
            let name = name.to_str().context(INVALID)?;
            ensure!(
                matches!(name, HELPER | GRANT | CORE) || DATA.contains(&name),
                INVALID
            );
        }
        // The daemon verifies the contents against its embedded digests
        // when staging a session. Do not hash every database on a UI probe.
        protected(&dir.join(CORE), false, Some(0o755))?;
        for name in DATA {
            protected(&dir.join(name), false, Some(0o644))?;
        }
        let grant = Self::decode(&read(&dir.join(GRANT))?)?;
        let helper = dir.join(HELPER);
        ensure!(
            digest(protected(&helper, false, Some(0o755))?)? == grant.sha256
                && code(&helper, true, 0, 0)? == grant.service,
            INVALID
        );
        Ok(grant)
    }

    /// Fast revocation check for an existing, pinned lease. A replaced
    /// authorization or job must also stop a still-running daemon.
    pub fn current(&self) -> bool {
        protected(Path::new(DIR), true, Some(0o755)).is_ok()
            && read(Path::new(PLIST)).is_ok_and(|bytes| bytes == JOB)
            && read(&Path::new(DIR).join(GRANT))
                .and_then(|bytes| Self::decode(&bytes))
                .is_ok_and(|grant| grant == *self)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Installation {
    pub grant: Option<Grant>,
    pub registered: bool,
}

impl Installation {
    pub fn inspect() -> Result<Self> {
        protected(Path::new("/Library"), true, None)?;
        for parent in [TOOLS, DAEMONS] {
            if exists(Path::new(parent))? {
                protected(Path::new(parent), true, None)?;
            }
        }
        let dir = Path::new(DIR);
        let grant = exists(dir)?.then(|| Grant::installed(dir)).transpose()?;
        let plist = Path::new(PLIST);
        let registered = exists(plist)?;
        if registered {
            ensure!(grant.is_some() && read(plist)? == JOB, INVALID);
        }
        Ok(Self { grant, registered })
    }

    pub fn matches(&self, expected: &Grant) -> bool {
        self.registered && self.grant.as_ref() == Some(expected)
    }
}

pub fn monotonic() -> Result<u64> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: CLOCK_MONOTONIC is system-wide and includes sleep on Darwin.
    ensure!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } == 0,
        INVALID
    );
    time.tv_sec.try_into().ok().context(INVALID)
}

/// Only the fixed, administrator-managed job can be queried or changed.
/// The full launchctl diagnostic may contain system details; never log it.
pub fn job_loaded() -> Result<bool> {
    let (status, text) = crate::utility::run(
        Command::new("/bin/launchctl").args(["print", LABEL]),
        Duration::from_secs(3),
    )?;
    job_state(status, &text)
}

fn job_state(status: i32, text: &str) -> Result<bool> {
    if status == 113 && text.is_empty() {
        return Ok(false); // service not found in the system domain
    }
    ensure!(status == 0, INVALID);
    for (field, expected) in [
        ("path = ", PLIST),
        ("program = ", &format!("{DIR}/{HELPER}")),
    ] {
        let mut values = text
            .lines()
            .filter_map(|line| line.trim().strip_prefix(field));
        ensure!(
            values.next() == Some(expected) && values.next().is_none(),
            INVALID
        );
    }
    Ok(true)
}

pub fn set_loaded(load: bool) -> Result<()> {
    let command = if load { "bootstrap" } else { "bootout" };
    let (status, _) = crate::utility::run(
        Command::new("/bin/launchctl").args([command, "system", PLIST]),
        Duration::from_secs(10),
    )?;
    ensure!(status == 0, INVALID);
    let until = std::time::Instant::now() + Duration::from_secs(3);
    while job_loaded()? != load {
        ensure!(std::time::Instant::now() < until, INVALID);
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_grant_matches_exactly_one_user_and_pair_of_binaries() -> Result<()> {
        let grant = Grant {
            uid: 501,
            desktop: [1; 20],
            service: [2; 20],
            sha256: "3".repeat(64),
        };
        let bytes = serde_json::to_vec(&grant)?;
        let mut installed = Installation {
            grant: Some(Grant::decode(&bytes)?),
            registered: true,
        };
        assert!(installed.matches(&grant));
        installed.registered = false;
        assert!(!installed.matches(&grant));
        installed.registered = true;
        for field in ["uid", "desktop", "service", "sha256"] {
            let mut other = Grant::decode(&bytes)?;
            match field {
                "uid" => other.uid += 1,
                "desktop" => other.desktop[0] += 1,
                "service" => other.service[0] += 1,
                _ => other.sha256 = "a".repeat(64),
            }
            assert!(!installed.matches(&other));
        }
        let text = String::from_utf8(bytes)?;
        for invalid in [
            text.replace("501", "0"),
            text.replace("501", "4294967295"),
            text.replace(&"3".repeat(64), "abcd"),
            text.replace(&"3".repeat(64), &"Z".repeat(64)),
            text.replace('{', "{\"extra\":1,"),
            format!("{text} "),
        ] {
            assert!(Grant::decode(invalid.as_bytes()).is_err());
        }
        Ok(())
    }

    #[test]
    fn untrusted_files_links_and_directories_cannot_become_installations() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        let file = root.join("file");
        fs::write(&file, b"example")?;
        assert!(open(&file, false).is_ok());
        assert!(protected(&file, false, Some(0o755)).is_err());
        assert!(open(&root, false).is_err());
        let link = root.join("link");
        std::os::unix::fs::symlink(&root, &link)?;
        assert!(open(&link.join("file"), false).is_err());
        fs::hard_link(&file, root.join("copy"))?;
        assert!(open(&file, false).is_err());
        assert!(Grant::installed(&root).is_err());
        Ok(())
    }

    #[test]
    fn only_the_exact_system_job_can_be_unloaded() -> Result<()> {
        let sample = format!("{LABEL} = {{\n\tpath = {PLIST}\n\tprogram = {DIR}/{HELPER}\n}}");
        assert!(job_state(0, &sample)?);
        assert!(!job_state(113, "")?);
        for (status, output) in [
            (1, String::new()),
            (113, sample.clone()),
            (0, sample.replace(PLIST, "/other.plist")),
            (0, sample.replace(HELPER, "other")),
            (0, format!("{sample}\nprogram = /other")),
            (0, format!("{sample}\npath = {PLIST}")),
        ] {
            assert!(job_state(status, &output).is_err());
        }
        Ok(())
    }
}
