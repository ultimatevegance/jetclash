//! Blocking adapter for the official Clash Verge Service. Run on a dedicated
//! background thread, including shutdown. See README.md for the consent contract.
#![forbid(unsafe_code)]

use anyhow::{Context, Result, ensure};
use clash_verge_service_ipc as ipc;
use std::time::Duration;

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
    ensure!(
        tokio::runtime::Handle::try_current().is_err(),
        "Run service operations on a dedicated background thread"
    );
    #[cfg(unix)]
    session::check_endpoint()?;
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

/// Explicit read-only version probe. Does not indicate who owns a running core.
pub fn status() -> Result<String> {
    blocking(probe())
}

async fn probe() -> Result<String> {
    let info = protocol().await?;
    let protocol = info.protocol.header_value();
    Ok(format!("System service reachable (protocol {protocol})"))
}

async fn protocol() -> Result<ipc::ProtocolInfo> {
    let reply = tokio::time::timeout(Duration::from_secs(5), ipc::get_version())
        .await
        .context("Service version query timed out")?
        .map_err(|_| anyhow::anyhow!("Could not query the system service"))?;
    compatible(reply.code, reply.data)
}

fn compatible(code: u16, info: Option<ipc::ProtocolInfo>) -> Result<ipc::ProtocolInfo> {
    ensure!(code == 0, "Service rejected version query (code {code})");
    let info = info.context("Service omitted protocol information")?;
    let protocol = info.protocol.header_value();
    ensure!(
        info.supports_client(
            ipc::ProtocolVersion::current(),
            ipc::MIN_REQUIRED_SERVICE_REVISION
        ),
        "Incompatible system service protocol {protocol}"
    );
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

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
