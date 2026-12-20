//! Standalone package executable. No subprocesses, paths or UIDs from argv.
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

const DIR: &str = "/etc/jetclash-tund";
const FILE: &str = "/etc/jetclash-tund/authorized";
const TEMP: &str = "/etc/jetclash-tund/authorized.new";
const SELF: &str = "/usr/lib/jetclash/jetclash-tun-authorize";

unsafe extern "C" {
    fn getuid() -> u32;
    fn geteuid() -> u32;
}

fn require(ok: bool) -> io::Result<()> {
    if !ok {
        return Err(io::Error::other("unsafe installation, caller or grant"));
    }
    Ok(())
}

fn main() -> io::Result<()> {
    require(unsafe { getuid() == 0 && geteuid() == 0 })?;
    require(env::current_exe()? == Path::new(SELF))?;
    for path in [
        "/",
        "/usr",
        "/usr/lib",
        "/usr/lib/jetclash",
        SELF,
        "/etc",
        DIR,
    ] {
        let m = fs::symlink_metadata(path)?;
        require(
            m.uid() == 0
                && m.mode() & 0o022 == 0
                && if path == SELF {
                    m.is_file() && m.mode() & 0o6000 == 0
                } else {
                    m.is_dir()
                },
        )?;
    }
    let args: Vec<_> = env::args_os().collect();
    require(args.len() == 2)?;
    let op = args[1].to_str().unwrap_or("");
    require(matches!(op, "install" | "repair" | "uninstall"))?;
    // pkexec sets PKEXEC_UID after authentication. Never accept a target uid argument.
    let uid = env::var("PKEXEC_UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    require((1000..=60000).contains(&uid))?;
    let uid_str = uid.to_string();
    require(
        fs::read_to_string("/etc/passwd")?
            .lines()
            .filter(|s| s.split(':').nth(2) == Some(&uid_str))
            .count()
            == 1,
    )?;
    let expected = format!("jetclash-tund-v1:{uid}\n");
    let dir = File::open(DIR)?;
    dir.try_lock()?;
    match fs::symlink_metadata(FILE) {
        Ok(m) => {
            require(
                m.uid() == 0
                    && m.is_file()
                    && m.nlink() == 1
                    && m.mode() & 0o022 == 0
                    && m.len() == expected.len() as u64
                    && fs::read_to_string(FILE)? == expected,
            )?;
            if op == "uninstall" {
                fs::remove_file(FILE)?;
                return dir.sync_all();
            }
            if op == "install" {
                return Ok(());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if op == "uninstall" {
                return Ok(());
            }
        }
        Err(e) => return Err(e),
    }
    let mut out = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o644)
        .open(TEMP)?;
    let result = (|| {
        out.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
        out.write_all(expected.as_bytes())?;
        out.sync_all()?;
        fs::rename(TEMP, FILE)?;
        dir.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(TEMP);
    }
    result
}
