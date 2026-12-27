use anyhow::{Result, ensure};
use std::{
    io::{self, Read},
    os::{fd::AsRawFd, unix::process::ExitStatusExt},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

// Callers supply only fixed system utilities and validated arguments. Avoid
// waiting for exit with a full pipe, bound retained data and never log output.
pub(crate) fn run(cmd: &mut Command, timeout: Duration) -> Result<(i32, String)> {
    let deadline = Instant::now() + timeout;
    let mut child = cmd
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdout = child.stdout.take().unwrap();
    let result = (|| -> Result<_> {
        // SAFETY: stdout owns this pipe for the duration of the call.
        if unsafe { libc::fcntl(stdout.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut out = Vec::new();
        let mut buf = [0; 8192];
        loop {
            if Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "utility timeout").into());
            }
            match stdout.read(&mut buf) {
                Ok(0) => {
                    if let Some(s) = child.try_wait()? {
                        return Ok((
                            s.code().unwrap_or(-s.signal().unwrap_or(1)),
                            String::from_utf8(out)?,
                        ));
                    }
                }
                Ok(n) => {
                    ensure!(out.len() + n <= 131072, "utility output limit");
                    out.extend_from_slice(&buf[..n]);
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        // A pkexec process may have already changed its uid.
        let _ = std::thread::Builder::new().spawn(move || child.wait());
    }
    result
}
