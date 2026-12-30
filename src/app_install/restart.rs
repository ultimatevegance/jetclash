use super::*;

// Older helpers keep their input pipe open waiting for the readiness nonce.
// Never try to read a session from them, even with a timeout.
const LEGACY_SWITCH: &str = "--jetclash-update-relaunch";
const SWITCH: &str = "--jetclash-update-relaunch-v2";
const TIMEOUT: Duration = Duration::from_secs(60);

// The nonce travels only over the spawned child's private pipes. In particular
// no file, forwarded launch, or other instance can signal readiness.
pub(crate) struct Relaunch {
    nonce: [u8; 16],
    pub(crate) session: Option<UpdateSession>,
}

pub(super) fn read_session(input: &mut impl Read) -> Result<UpdateSession> {
    let mut bytes = [0; UpdateSession::SIZE];
    input.read_exact(&mut bytes)?;
    UpdateSession::decode(bytes)
}

pub(super) fn read_challenge(input: &mut impl Read, legacy: bool) -> Result<Relaunch> {
    let mut nonce = [0; 16];
    input.read_exact(&mut nonce)?;
    let session = if legacy {
        None
    } else {
        Some(read_session(input)?)
    };
    Ok(Relaunch { nonce, session })
}

impl Relaunch {
    pub(crate) fn requested() -> bool {
        env::args_os()
            .nth(1)
            .is_some_and(|arg| arg == SWITCH || arg == LEGACY_SWITCH)
    }

    pub(crate) fn receive() -> Result<Self> {
        use std::io::IsTerminal;
        ensure!(env::args_os().nth(2).is_none() && !io::stdin().is_terminal());
        let legacy = env::args_os()
            .nth(1)
            .is_some_and(|arg| arg == LEGACY_SWITCH);
        let mut launch = read_challenge(&mut io::stdin().lock(), legacy)?;
        if let Some(session) = &mut launch.session {
            platform::verify_relaunch(session)?;
        }
        #[cfg(windows)]
        platform::reap_helper()?;
        Ok(launch)
    }

    pub(crate) fn ready(self) {
        let mut output = io::stdout().lock();
        // A late window can still be used after the helper has timed out.
        let _ = output.write_all(&self.nonce).and_then(|_| output.flush());
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Ready,
    Unknown,
}

// Only spawn failure or confirmed child exit authorizes a rollback. Neither
// timeout nor broken pipes prove that it is safe to swap a running package.
pub(super) fn launch(exe: &Path, cleanup: &[u8], session: &UpdateSession) -> Result<Outcome> {
    let mut challenge = uuid::Uuid::new_v4().into_bytes().to_vec();
    challenge.extend_from_slice(&session.encode());
    challenge.extend_from_slice(cleanup);
    let mut child = Command::new(exe)
        .arg(SWITCH)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    confirm(&mut child, challenge, TIMEOUT)
}

pub(super) fn confirm(child: &mut Child, challenge: Vec<u8>, timeout: Duration) -> Result<Outcome> {
    let start = Instant::now();
    let (tx, rx) = std::sync::mpsc::channel();
    let pipes = child.stdin.take().zip(child.stdout.take());
    let _ = thread::Builder::new().spawn(move || {
        if let Some((mut input, mut output)) = pipes {
            let sent = input.write_all(&challenge);
            // Keep the server end live for the Windows parent identity check.
            let mut response = [0; 16];
            if sent.is_ok()
                && output.read_exact(&mut response).is_ok()
                && response == challenge[..16]
            {
                let _ = tx.send(());
            }
        }
    });
    loop {
        let ready = rx.try_recv().is_ok();
        match child.try_wait() {
            Ok(Some(_)) => anyhow::bail!("JetClash exited during startup"),
            Err(_) => return Ok(Outcome::Unknown),
            Ok(None) if ready => return Ok(Outcome::Ready),
            Ok(None) if start.elapsed() >= timeout => return Ok(Outcome::Unknown),
            Ok(None) => thread::sleep(Duration::from_millis(25)),
        }
    }
}
