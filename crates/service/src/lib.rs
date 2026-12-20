//! Blocking adapter for the official Clash Verge Service. Run on a dedicated
//! background thread, including shutdown. See README.md for the consent contract.
#![forbid(unsafe_code)]

use anyhow::{Context, Result, ensure};
use clash_verge_service_ipc as ipc;
use std::time::Duration;

pub use ipc::{PROTOCOL_EPOCH, PROTOCOL_REVISION, VERSION as IPC_VERSION};

#[cfg(unix)]
mod bundle;
#[cfg(unix)]
mod session;
#[cfg(unix)]
pub use session::{MIHOMO_VERSION, Observation, PACKAGED_ENGINE, Session, Stage, preflight};

/// Show this warning on every exclusive start. Never persist approval.
pub const EXCLUSIVE_WARNING: &str = "Start privileged Mihomo v1.19.35 in exclusive mode? \
    This may stop another app’s active core, clear its system proxy and interrupt \
    network connections, even if the new core fails to start.";

fn blocking<T>(operation: impl Future<Output = Result<T>>) -> Result<T> {
    #[cfg(unix)]
    let check = session::check_endpoint;
    #[cfg(not(unix))]
    let check = || Ok(());
    blocking_with(check, operation)
}

fn blocking_with<T>(
    check: impl FnOnce() -> Result<()>,
    operation: impl Future<Output = Result<T>>,
) -> Result<T> {
    ensure!(
        tokio::runtime::Handle::try_current().is_err(),
        "Run service operations on a dedicated background thread"
    );
    check().context(EndpointCheck)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            // One attempt: never replay a start or stage after a lost reply.
            ipc::set_config(Some(ipc::IpcConfig {
                default_timeout: Duration::from_secs(3),
                max_retries: 1,
                retry_delay: Duration::ZERO,
            }))
            .await;
            operation.await
        })
}

/// Preserve the stage of failure without exposing socket paths to the UI.
#[derive(Debug)]
struct EndpointCheck;

impl std::fmt::Display for EndpointCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Service endpoint could not be verified")
    }
}

/// Explicit read-only version probe. Does not indicate who owns a running core.
pub fn status() -> Result<String> {
    blocking(probe())
}

/// Only numeric protocol fields and fixed states cross the diagnostic boundary.
#[derive(Debug, PartialEq, Eq)]
pub enum Diagnostic {
    MissingEngine,
    UnverifiedEngine,
    UnverifiedEndpoint,
    Unavailable,
    InvalidReply,
    Incompatible {
        epoch: u16,
        revision: u16,
        minimum: u16,
    },
    Compatible {
        epoch: u16,
        revision: u16,
        minimum: u16,
        staging: bool,
    },
}

/// Explicit user action only. No owner query, session creation or TUN check.
pub fn diagnose() -> Diagnostic {
    #[cfg(unix)]
    let installation = session::check_engine(std::path::Path::new(PACKAGED_ENGINE));
    #[cfg(not(unix))]
    let installation = Ok(());
    diagnose_with(installation, || blocking(version_reply()))
}

fn diagnose_with(
    installation: Result<()>,
    query: impl FnOnce() -> Result<(u16, Option<ipc::ProtocolInfo>)>,
) -> Diagnostic {
    if let Err(error) = installation {
        return match error.downcast_ref::<std::io::Error>() {
            Some(e) if e.kind() == std::io::ErrorKind::NotFound => Diagnostic::MissingEngine,
            _ => Diagnostic::UnverifiedEngine,
        };
    }
    match query() {
        Err(error) if error.is::<EndpointCheck>() => {
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                Diagnostic::Unavailable
            } else {
                Diagnostic::UnverifiedEndpoint
            }
        }
        Err(_) => Diagnostic::Unavailable,
        Ok((0, Some(info))) if supports_client(&info) => Diagnostic::Compatible {
            epoch: info.protocol.epoch,
            revision: info.protocol.revision,
            minimum: info.min_client_revision,
            staging: info.supports_runtime_staging(),
        },
        Ok((0, Some(info))) => Diagnostic::Incompatible {
            epoch: info.protocol.epoch,
            revision: info.protocol.revision,
            minimum: info.min_client_revision,
        },
        Ok(_) => Diagnostic::InvalidReply,
    }
}

async fn probe() -> Result<String> {
    let info = protocol().await?;
    let protocol = info.protocol.header_value();
    Ok(format!("System service reachable (protocol {protocol})"))
}

async fn protocol() -> Result<ipc::ProtocolInfo> {
    let (code, data) = version_reply().await?;
    compatible(code, data)
}

async fn version_reply() -> Result<(u16, Option<ipc::ProtocolInfo>)> {
    let reply = tokio::time::timeout(Duration::from_secs(5), ipc::get_version())
        .await
        .context("Service version query timed out")?
        .map_err(|_| anyhow::anyhow!("Could not query the system service"))?;
    Ok((reply.code, reply.data))
}

fn supports_client(info: &ipc::ProtocolInfo) -> bool {
    info.supports_client(
        ipc::ProtocolVersion::current(),
        ipc::MIN_REQUIRED_SERVICE_REVISION,
    )
}

fn compatible(code: u16, info: Option<ipc::ProtocolInfo>) -> Result<ipc::ProtocolInfo> {
    ensure!(code == 0, "Service rejected version query (code {code})");
    let info = info.context("Service omitted protocol information")?;
    let protocol = info.protocol.header_value();
    ensure!(
        supports_client(&info),
        "Incompatible system service protocol {protocol}"
    );
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_installation_failure_skips_query_and_redacts_details() {
        for (kind, expected) in [
            (std::io::ErrorKind::NotFound, Diagnostic::MissingEngine),
            (
                std::io::ErrorKind::PermissionDenied,
                Diagnostic::UnverifiedEngine,
            ),
        ] {
            let error = std::io::Error::new(kind, "private path");
            assert_eq!(
                diagnose_with(Err(error).context("private detail"), || panic!()),
                expected
            );
        }
        assert_eq!(
            diagnose_with(Err(anyhow::anyhow!("pin mismatch")), || panic!()),
            Diagnostic::UnverifiedEngine
        );
    }

    #[test]
    fn diagnostic_failed_endpoint_never_dispatches() {
        for (error, expected) in [
            (
                anyhow::anyhow!("unsafe private socket"),
                Diagnostic::UnverifiedEndpoint,
            ),
            (
                std::io::Error::from(std::io::ErrorKind::PermissionDenied).into(),
                Diagnostic::UnverifiedEndpoint,
            ),
            (
                std::io::Error::from(std::io::ErrorKind::NotFound).into(),
                Diagnostic::Unavailable,
            ),
        ] {
            let result = diagnose_with(Ok(()), || {
                blocking_with(|| Err(error).context("private path"), async {
                    panic!("endpoint failure must prevent dispatch")
                })
            });
            assert_eq!(result, expected);
        }
    }

    #[test]
    fn diagnostic_protocol_matrix() {
        let mut info = ipc::ProtocolInfo::current();
        assert_eq!((info.protocol.epoch, info.protocol.revision), (2, 2));
        let check = |info| diagnose_with(Ok(()), || Ok((0, Some(info))));
        let mut obsolete = info.clone();
        obsolete.protocol.revision = 0;
        assert!(compatible(0, Some(obsolete.clone())).is_err());
        assert!(matches!(
            check(obsolete),
            Diagnostic::Incompatible { revision: 0, .. }
        ));
        assert_eq!(
            check(info.clone()),
            Diagnostic::Compatible {
                epoch: 2,
                revision: 2,
                minimum: 1,
                staging: true
            }
        );
        info.protocol.revision = 1;
        assert_eq!(
            check(info.clone()),
            Diagnostic::Compatible {
                epoch: 2,
                revision: 1,
                minimum: 1,
                staging: false
            }
        );
        info.protocol.epoch = 3;
        assert!(matches!(
            check(info.clone()),
            Diagnostic::Incompatible { epoch: 3, .. }
        ));
        info.protocol.epoch = 2;
        info.protocol.revision = 6;
        info.min_client_revision = 5;
        assert!(compatible(0, Some(info.clone())).is_err());
        assert_eq!(
            check(info),
            Diagnostic::Incompatible {
                epoch: 2,
                revision: 6,
                minimum: 5
            }
        );
        assert_eq!(
            diagnose_with(Ok(()), || Ok((0, None))),
            Diagnostic::InvalidReply
        );
        assert_eq!(
            diagnose_with(Ok(()), || Ok((1, Some(ipc::ProtocolInfo::current())))),
            Diagnostic::InvalidReply
        );
        assert_eq!(
            diagnose_with(Ok(()), || anyhow::bail!("private endpoint")),
            Diagnostic::Unavailable
        );
    }

    #[test]
    fn protocol_compatibility() {
        let mut info = ipc::ProtocolInfo::current();
        assert!(
            compatible(0, Some(info.clone()))
                .unwrap()
                .supports_runtime_staging()
        );
        assert!(compatible(1, Some(info.clone())).is_err());
        assert!(compatible(0, None).is_err());
        info.protocol.revision = ipc::MIN_REQUIRED_SERVICE_REVISION;
        assert!(
            !compatible(0, Some(info.clone()))
                .unwrap()
                .supports_runtime_staging()
        );
        info.min_client_revision += 10;
        assert!(compatible(0, Some(info)).is_err());
        let mut info = ipc::ProtocolInfo::current();
        info.protocol.epoch += 1;
        assert!(compatible(0, Some(info)).is_err());
    }
}
