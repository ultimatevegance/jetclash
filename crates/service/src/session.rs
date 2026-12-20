use crate::{blocking, bundle, ipc, probe};
use anyhow::{Context, Result, ensure};
use rustix::process::{getegid, geteuid};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
};

#[cfg(target_os = "macos")]
pub const PACKAGED_ENGINE: &str = "/Applications/JetClash.app/Contents/MacOS/mihomo";
#[cfg(not(target_os = "macos"))]
pub const PACKAGED_ENGINE: &str = "/usr/lib/jetclash/mihomo";

pub const MIHOMO_VERSION: &str = "v1.19.35";

// Uncompressed stable release payloads pinned in scripts/prepare-engines.py.
fn verify_payload(mut reader: impl std::io::Read) -> Result<()> {
    let expected = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "24601096e9fbee0c4917c5deb78b998c255308bce107727f65f7f92034e8e071",
        ("macos", "x86_64") => "550d3e66540dc99b2344633fab65132e4546aad5b3dde4f687db672c611a4a3e",
        ("linux", "aarch64") => "482a2c247334e892356598d956d492067d100cc7cc874145b0e0c96e4529db13",
        ("linux", "x86_64") => "ab320356310bc646eb157cb0ad6e1778c7d3e7de3451d0e320ccf8f98e9d5031",
        _ => anyhow::bail!("No pinned Mihomo payload for this platform"),
    };
    let mut hash = Sha256::new();
    std::io::copy(&mut reader, &mut hash)?;
    // Cargo tracks option_env! changes. No runtime setting or sidecar can
    // authorize a replacement, including the original after re-signing.
    #[cfg(target_os = "macos")]
    let package = option_env!("JETCLASH_PACKAGED_MIHOMO");
    #[cfg(not(target_os = "macos"))]
    let package = None;
    ensure!(
        matches_payload(expected, &format!("{:x}", hash.finalize()), package),
        "Packaged mihomo does not match the pinned {MIHOMO_VERSION} release"
    );
    Ok(())
}

fn matches_payload(upstream: &str, actual: &str, package: Option<&str>) -> bool {
    match package {
        Some(pin) => pin == format!("jetclash-mihomo:{upstream}:{actual}"),
        None => actual == upstream,
    }
}

pub(super) fn check_endpoint() -> Result<()> {
    let socket = Path::new(ipc::IPC_PATH);
    let parent = fs::symlink_metadata(socket.parent().context("Invalid service path")?)
        .context("System service directory unavailable")?;
    ensure!(
        parent.is_dir() && parent.uid() == 0 && parent.mode() & 0o022 == 0,
        "Untrusted service directory"
    );
    let file = fs::symlink_metadata(socket).context("Service socket unavailable")?;
    ensure!(
        file.file_type().is_socket() && file.uid() == 0,
        "Untrusted service socket"
    );
    Ok(())
}

pub(super) fn check_engine(engine: &Path) -> Result<()> {
    ensure!(
        engine.as_os_str() == PACKAGED_ENGINE,
        "Service mode requires the fixed packaged engine location"
    );
    for path in engine.ancestors() {
        let file = fs::symlink_metadata(path).context("Missing packaged engine or directory")?;
        let trusted_admin_dir =
            cfg!(target_os = "macos") && path == Path::new("/Applications") && file.gid() == 80;
        ensure!(
            file.uid() == 0
                && file.mode() & 0o002 == 0
                && (file.mode() & 0o020 == 0 || trusted_admin_dir)
                && if path == engine {
                    file.is_file() && file.mode() & 0o111 != 0 && file.mode() & 0o6000 == 0
                } else {
                    file.is_dir()
                },
            "Unsafe packaged engine installation"
        );
    }
    verify_payload(fs::File::open(engine)?)
}

/// Read-only installation and protocol check. Does not query owner state.
pub fn preflight(engine: &Path) -> Result<String> {
    check_engine(engine)?;
    crate::status()
}

fn credentials(dir: &Path) -> Result<ipc::OwnerCredentials> {
    let uid = geteuid().as_raw();
    let gid = getegid().as_raw();
    let meta = fs::symlink_metadata(dir)?;
    ensure!(
        uid != 0
            && dir.is_absolute()
            && meta.is_dir()
            && meta.uid() == uid
            && meta.mode() & 0o077 == 0,
        "Use an absolute private (0700) JetClash runtime directory owned by the current non-root user"
    );
    let root = dir.canonicalize()?;
    Ok(ipc::OwnerCredentials {
        identity: ipc::OwnerIdentity::Unix { uid, gid },
        app_data_dir: root.to_str().context("Non-UTF-8 runtime path")?.into(),
        token: None,
    })
}

fn request(runtime: ipc::RuntimeBundle) -> Result<ipc::StartClashRequest> {
    let mut token = [0u8; 32];
    getrandom::fill(&mut token)?;
    Ok(ipc::StartClashRequest {
        runtime,
        proposed_session_token: token.iter().map(|byte| format!("{byte:02x}")).collect(),
        macos_proxy: None,
    })
}

#[must_use = "Dropping the session requests a proof-authenticated stop"]
pub struct Session {
    owner: ipc::OwnerCredentials,
    proof: Option<ipc::OwnerSessionProof>,
    last_core: Option<Box<ipc::ServiceStatusSnapshot>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Observation {
    Running { changed: bool },
    Recovering,
    Displaced,
}

pub enum Stage {
    Unchanged(anyhow::Error),
    Declined,
    Staged(String),
}

impl Session {
    /// Call exactly once in response to a fresh affirmative UI decision showing
    /// [`crate::EXCLUSIVE_WARNING`]. Never call on startup, reload, retries or
    /// background recovery. This can stop another user's core and clear their
    /// proxy. Supply only JetClash's compiled runtime and dedicated private dir.
    pub fn start_after_confirmation(engine: &Path, dir: &Path, yaml: &str) -> Result<Self> {
        check_engine(engine)?;
        let owner = credentials(dir)?;
        let request = request(bundle::build(Path::new(&owner.app_data_dir), yaml)?)?;
        blocking(async move {
            probe().await?;
            let reply = ipc::start_clash(&owner, &request).await.map_err(|_| {
                anyhow::anyhow!("Service start outcome unknown; do not retry automatically")
            })?;
            let proof = accepted(request, reply.code, reply.data)?;
            Ok(Self {
                owner,
                proof: Some(proof),
                last_core: None,
            })
        })
    }

    /// Only definite displacement retires the proof. A watchdog restart
    /// invalidates controller readiness even if no intermediate poll saw it.
    pub fn observe(&mut self) -> Result<Observation> {
        let Some(proof) = &self.proof else {
            return Ok(Observation::Displaced);
        };
        let snapshot = blocking(self.snapshot(proof))?;
        Ok(self.record(snapshot))
    }

    fn record(&mut self, snapshot: Snapshot) -> Observation {
        match snapshot {
            Snapshot::Running(core) => {
                let changed = self
                    .last_core
                    .as_ref()
                    .is_none_or(|old| ensure_same_core(old, &core).is_err());
                self.last_core = Some(core);
                Observation::Running { changed }
            }
            Snapshot::Recovering => {
                self.last_core = None;
                Observation::Recovering
            }
            Snapshot::Displaced => {
                self.proof = None;
                self.last_core = None;
                Observation::Displaced
            }
        }
    }

    /// Check both sides of a controller operation without advancing the
    /// observed identity. A replacement must pass a fresh readiness check.
    pub fn confirm_core(&self) -> Result<()> {
        let proof = self.proof.as_ref().context("No active service session")?;
        let expected = self
            .last_core
            .as_ref()
            .context("No observed service core")?;
        let current = blocking(self.snapshot(proof))?.require_running()?;
        ensure_same_core(expected, &current)
    }

    async fn snapshot(&self, proof: &ipc::OwnerSessionProof) -> Result<Snapshot> {
        let reply = ipc::get_status(&self.owner)
            .await
            .map_err(|_| anyhow::anyhow!("Service status unavailable"))?;
        running(proof, reply.code, reply.data)
    }

    /// Only errors after dispatch can require a compensating stage.
    pub fn stage(&self, yaml: &str) -> Result<Stage> {
        let mut dispatched = false;
        let result = self.stage_inner(yaml, &mut dispatched);
        classify_stage(dispatched, result)
    }

    fn stage_inner(&self, yaml: &str, dispatched: &mut bool) -> Result<Option<String>> {
        let proof = self.proof.as_ref().context("No active service session")?;
        let expected = self
            .last_core
            .as_ref()
            .context("Observe the service before staging")?;
        check_engine(Path::new(PACKAGED_ENGINE))?;
        let root = Path::new(&self.owner.app_data_dir);
        let current = credentials(root)?;
        ensure!(
            current.identity == self.owner.identity
                && current.app_data_dir == self.owner.app_data_dir,
            "Service runtime identity changed"
        );
        blocking(async {
            let info = crate::protocol().await?;
            if !info.supports_runtime_staging() {
                return Ok(None);
            }
            let runtime = bundle::build(root, yaml)?;
            let before = self.snapshot(proof).await?.require_running()?;
            ensure_same_core(expected, &before)?;
            // The server verifies the original token and generation while
            // holding its lifecycle lock. Status alone cannot authorize a PUT.
            *dispatched = true;
            let reply = ipc::stage_runtime(&self.owner, proof, &runtime)
                .await
                .map_err(|_| anyhow::anyhow!("Service staging outcome unknown"))?;
            let path = staged(&self.owner.identity, reply.code, reply.data)?;
            let after = self.snapshot(proof).await?.require_running()?;
            ensure_same_core(&before, &after)?;
            Ok(path)
        })
    }

    /// The service verifies the generation AND token under its lifecycle lock.
    /// Transport failures leave the proof available for a later explicit stop.
    pub fn stop(&mut self) -> Result<()> {
        let Some(proof) = &self.proof else {
            return Ok(());
        };
        let code = blocking(async {
            ipc::stop_clash(&self.owner, proof)
                .await
                .map(|reply| reply.code)
                .map_err(|_| anyhow::anyhow!("Service stop outcome unknown"))
        });
        finish_stop(&mut self.proof, code)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn accepted(
    request: ipc::StartClashRequest,
    code: u16,
    result: Option<ipc::StartClashResult>,
) -> Result<ipc::OwnerSessionProof> {
    ensure!(code == 0, "Service refused exclusive start (code {code})");
    let generation = result
        .context("Service omitted session; start outcome unknown")?
        .session
        .generation;
    ensure!(generation != 0, "Invalid service generation");
    Ok(ipc::OwnerSessionProof {
        generation,
        token: request.proposed_session_token,
    })
}

fn displaced(code: u16) -> bool {
    code == ipc::ServiceErrorCode::NotActive as u16
        || code == ipc::ServiceErrorCode::StaleOwnerSession as u16
}

fn classify_stage(dispatched: bool, result: Result<Option<String>>) -> Result<Stage> {
    match result {
        Ok(Some(path)) => Ok(Stage::Staged(path)),
        Ok(None) => Ok(Stage::Declined),
        Err(error) if !dispatched => Ok(Stage::Unchanged(error)),
        Err(error) => Err(error),
    }
}

enum Snapshot {
    Running(Box<ipc::ServiceStatusSnapshot>),
    Recovering,
    Displaced,
}

impl Snapshot {
    fn require_running(self) -> Result<Box<ipc::ServiceStatusSnapshot>> {
        match self {
            Self::Running(core) => Ok(core),
            _ => anyhow::bail!("Service session is not running"),
        }
    }
}

fn running(
    proof: &ipc::OwnerSessionProof,
    code: u16,
    snapshot: Option<ipc::ServiceStatusSnapshot>,
) -> Result<Snapshot> {
    if displaced(code) {
        return Ok(Snapshot::Displaced);
    }
    ensure!(code == 0, "Service rejected status query (code {code})");
    let s = snapshot.context("Service omitted owner status")?;
    if s.active_generation
        .is_some_and(|generation| generation != proof.generation)
    {
        return Ok(Snapshot::Displaced);
    }
    ensure!(
        s.is_active && s.active_generation == Some(proof.generation),
        "Cannot confirm service ownership"
    );
    if s.desired_core_should_be_running
        && s.core_pid.is_some_and(|pid| pid > 0)
        && s.service_state == ipc::ServiceLifecycleState::Running
    {
        Ok(Snapshot::Running(Box::new(s)))
    } else {
        Ok(Snapshot::Recovering)
    }
}

fn ensure_same_core(
    before: &ipc::ServiceStatusSnapshot,
    after: &ipc::ServiceStatusSnapshot,
) -> Result<()> {
    ensure!(
        before.active_generation == after.active_generation
            && before.core_pid == after.core_pid
            && before.core_started_at == after.core_started_at
            && before.restart_count == after.restart_count,
        "Service core changed during staging"
    );
    Ok(())
}

fn staged(
    identity: &ipc::OwnerIdentity,
    code: u16,
    outcome: Option<ipc::StageRuntimeOutcome>,
) -> Result<Option<String>> {
    use ipc::{StageRejection as Rejection, StageRuntimeOutcome as Outcome};
    ensure!(code == 0, "Service staging failed (code {code})");
    match outcome.context("Service omitted staging outcome")? {
        Outcome::Staged { config_path } => {
            // The private service directory is not traversable by our UID.
            // Compare bytes, not Path components (which normalize '/' and '.').
            let expected = ipc::service_paths()
                .for_owner(identity)
                .runtime_dir()
                .join("config.yaml");
            ensure!(
                expected.is_absolute() && expected.as_os_str() == config_path.as_str(),
                "Unexpected service configuration location"
            );
            Ok(Some(config_path))
        }
        Outcome::RestartRequired {
            reason: Rejection::CoreNotRunning | Rejection::CorePathChanged,
        } => Ok(None),
        // Cache removal and asset copies can precede these failures.
        Outcome::RestartRequired { .. } => anyhow::bail!("Service runtime may have changed"),
    }
}

fn finish_stop(proof: &mut Option<ipc::OwnerSessionProof>, reply: Result<u16>) -> Result<()> {
    let code = reply?;
    if code == 0 || displaced(code) {
        *proof = None;
    }
    ensure!(code == 0, "Service rejected session stop (code {code})");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> ipc::StartClashRequest {
        request(ipc::RuntimeBundle {
            core_path: PACKAGED_ENGINE.into(),
            yaml: String::new(),
            assets: vec![],
            remote_providers: vec![],
        })
        .unwrap()
    }

    #[test]
    fn only_success_can_bind_a_new_random_proof() {
        let start = fixture();
        assert!(start.macos_proxy.is_none());
        assert_eq!(
            start.proposed_session_token.len(),
            ipc::SESSION_TOKEN_HEX_LEN
        );
        assert!(
            start
                .proposed_session_token
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        );
        assert_ne!(
            start.proposed_session_token,
            fixture().proposed_session_token
        );
        let result = ipc::StartClashResult {
            session: ipc::OwnerSessionHandle { generation: 41 },
            proxy_outcome: ipc::ProxyApplyOutcome::NotRequested,
        };
        assert!(accepted(start.clone(), 1001, Some(result.clone())).is_err());
        assert!(accepted(start.clone(), 0, None).is_err());
        let proof = accepted(start.clone(), 0, Some(result)).unwrap();
        assert_eq!(proof.generation, 41);
        assert_eq!(proof.token, start.proposed_session_token);
    }

    #[test]
    fn same_user_different_generation_is_not_ours() {
        let proof = ipc::OwnerSessionProof {
            generation: 41,
            token: "fixture".into(),
        };
        let mut s = ipc::ServiceStatusSnapshot {
            is_active: true,
            active_generation: Some(41),
            service_state: ipc::ServiceLifecycleState::Running,
            core_pid: Some(27),
            core_started_at: None,
            last_core_exit_reason: None,
            restart_count: 0,
            last_recovery_at: None,
            desired_core_should_be_running: true,
            desired_generation: 2,
            desired_updated_at: 0,
        };
        let mut session = Session {
            owner: ipc::OwnerCredentials {
                identity: ipc::OwnerIdentity::Unix { uid: 501, gid: 20 },
                app_data_dir: String::new(),
                token: None,
            },
            // Synthetic session: Drop must never issue IPC, even on panic.
            proof: None,
            last_core: None,
        };
        let mut observe = |s: &ipc::ServiceStatusSnapshot| {
            session.record(running(&proof, 0, Some(s.clone())).unwrap())
        };
        assert_eq!(observe(&s), Observation::Running { changed: true });
        assert_eq!(observe(&s), Observation::Running { changed: false });
        let before = s.clone();
        ensure_same_core(&before, &s).unwrap();
        s.restart_count += 1;
        assert!(ensure_same_core(&before, &s).is_err());
        assert_eq!(observe(&s), Observation::Running { changed: true });
        s.restart_count = 0;
        s.core_pid = Some(28);
        assert!(ensure_same_core(&before, &s).is_err());
        s.service_state = ipc::ServiceLifecycleState::Starting;
        assert_eq!(observe(&s), Observation::Recovering);
        s.service_state = ipc::ServiceLifecycleState::Running;
        assert_eq!(observe(&s), Observation::Running { changed: true });
        s.desired_core_should_be_running = false;
        assert_eq!(observe(&s), Observation::Recovering);
        s.desired_core_should_be_running = true;
        s.active_generation = Some(42);
        assert_eq!(observe(&s), Observation::Displaced);
        s.active_generation = Some(41);
        s.core_pid = None;
        assert_eq!(observe(&s), Observation::Recovering);
        s.active_generation = None;
        assert!(running(&proof, 0, Some(s)).is_err());
        assert!(matches!(
            running(&proof, 1002, None),
            Ok(Snapshot::Displaced)
        ));
        assert!(running(&proof, 1001, None).is_err());
        assert!(running(&proof, 0, None).is_err());
    }

    #[test]
    fn only_dispatched_errors_allow_compensation() {
        for cause in ["engine", "directory", "protocol", "assets", "ownership"] {
            assert!(matches!(
                classify_stage(false, Err(anyhow::anyhow!(cause))),
                Ok(Stage::Unchanged(_))
            ));
        }
        assert!(classify_stage(true, Err(anyhow::anyhow!("lost reply"))).is_err());
        assert!(matches!(
            classify_stage(true, Ok(None)),
            Ok(Stage::Declined)
        ));
    }

    #[test]
    fn staged_path_must_exactly_match_private_owner_runtime() {
        let owner = ipc::OwnerIdentity::Unix { uid: 501, gid: 20 };
        let path = ipc::service_paths()
            .for_owner(&owner)
            .runtime_dir()
            .join("config.yaml");
        let path = path.to_str().unwrap();
        let reply = |config_path| {
            staged(
                &owner,
                0,
                Some(ipc::StageRuntimeOutcome::Staged { config_path }),
            )
        };
        assert_eq!(reply(path.into()).unwrap().as_deref(), Some(path));
        for invalid in [
            path.trim_start_matches('/').into(),
            path.replace("/501/", "/502/"),
            path.replace("/runtime/", "/runtime/./"),
            path.replace("/runtime/", "/runtime//"),
            path.replace("/runtime/", "/runtime/../runtime/"),
            path.replace("config.yaml", "cache.db"),
            format!("{path}\0"),
            format!("{path}\n"),
            "/tmp/runtime/config.yaml".into(),
        ] {
            let error = reply(invalid).unwrap_err();
            assert!(!format!("{error:#}").contains('/'));
        }
    }

    #[test]
    fn only_known_clean_refusals_return_none() {
        use ipc::StageRejection::*;
        let owner = ipc::OwnerIdentity::Unix { uid: 501, gid: 20 };
        let refusal = |reason| Some(ipc::StageRuntimeOutcome::RestartRequired { reason });
        for reason in [CoreNotRunning, CorePathChanged] {
            assert_eq!(staged(&owner, 0, refusal(reason)).unwrap(), None);
        }
        for reason in [
            CoreRestarted,
            RuntimeUnwritable {
                detail: "sensitive".into(),
            },
        ] {
            let error = staged(&owner, 0, refusal(reason)).unwrap_err();
            assert!(!format!("{error:#}").contains("sensitive"));
        }
        assert!(staged(&owner, 0, None).is_err());
        assert!(staged(&owner, 1008, refusal(CorePathChanged)).is_err());
    }

    #[test]
    fn stop_consumes_success_and_displacement_only() {
        for code in [0, 1002, 1008] {
            let mut proof = Some(ipc::OwnerSessionProof {
                generation: 8,
                token: "fixture".into(),
            });
            for failure in [Err(anyhow::anyhow!("timeout")), Ok(1006)] {
                assert!(finish_stop(&mut proof, failure).is_err());
                let retained = proof.as_ref().unwrap();
                assert_eq!(retained.generation, 8);
                assert_eq!(retained.token, "fixture");
            }
            assert_eq!(finish_stop(&mut proof, Ok(code)).is_ok(), code == 0);
            assert!(proof.is_none());
        }
    }

    #[test]
    fn packaged_pin_binds_both_upstream_and_exact_signed_bytes() {
        let upstream = format!("{:x}", Sha256::digest(b"original"));
        let signed = format!("{:x}", Sha256::digest(b"signed"));
        let pin = format!("jetclash-mihomo:{upstream}:{signed}");
        assert!(matches_payload(&upstream, &upstream, None));
        assert!(!matches_payload(&upstream, &signed, None));
        assert!(matches_payload(&upstream, &signed, Some(&pin)));
        assert!(!matches_payload(&upstream, &upstream, Some(&pin)));
        assert!(!matches_payload(&signed, &signed, Some(&pin)));
        assert!(!matches_payload(&upstream, &signed, Some("")));
    }

    #[test]
    fn reject_untrusted_engine_before_ipc() {
        assert!(verify_payload(MIHOMO_VERSION.as_bytes()).is_err());
        for path in [
            "mihomo",
            "/tmp/mihomo",
            "/usr/local/bin/mihomo",
            "/Applications/Other.app/Contents/MacOS/mihomo",
        ] {
            assert!(preflight(Path::new(path)).is_err());
        }
    }
}
