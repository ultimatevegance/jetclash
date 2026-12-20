use super::t;
use jetclash_service::{Diagnostic, IPC_VERSION, PROTOCOL_EPOCH, PROTOCOL_REVISION};

pub(super) fn experimental_warning() -> &'static str {
    t(
        "独占服务模式为实验性功能，尚未验证。JetClash 尚未验证任何服务发行包。",
        "Exclusive service mode is experimental and unverified. No service distribution has been validated for JetClash.",
    )
}

pub(super) fn diagnostic_text(diagnostic: Diagnostic) -> String {
    format_diagnostic(diagnostic, cfg!(unix))
}

fn format_diagnostic(diagnostic: Diagnostic, supports_sessions: bool) -> String {
    let result = match diagnostic {
        Diagnostic::MissingEngine => t(
            "未找到受保护的内核，未查询服务。请联系管理员检查安装。",
            "Protected core missing. Ask an administrator to check the installation. Service not queried.",
        ),
        Diagnostic::UnverifiedEngine => t(
            "无法验证内核权限或文件完整性，未查询服务。请联系管理员核实安装包。",
            "Core installation or integrity could not be verified. Ask an administrator to verify the package. Service not queried.",
        ),
        Diagnostic::UnverifiedEndpoint => t(
            "无法确认服务端点安全，未发送请求。请联系管理员检查服务安装和权限。",
            "Could not verify the service endpoint. No request was sent. Ask an administrator to check the installation and permissions.",
        ),
        Diagnostic::Unavailable => t(
            "无法安全获取服务版本。请确认已单独安装兼容服务且正在运行。",
            "Could not verify the service version. Check that a compatible service is installed separately and running.",
        ),
        Diagnostic::InvalidReply => t(
            "版本请求被拒绝或响应不完整。请核对兼容性。",
            "Version query rejected or incomplete. Check service compatibility.",
        ),
        Diagnostic::Incompatible { .. } => t(
            "协议不兼容。可手动选择本地内核并关闭 TUN。",
            "Incompatible protocol. You can use the local core with TUN off.",
        ),
        Diagnostic::Compatible { .. } if !supports_sessions => {
            t("服务协议兼容。", "Service protocol compatible.")
        }
        Diagnostic::Compatible { staging: true, .. } => t(
            "本地内核检查通过，协议兼容，支持运行时配置暂存。",
            "Core check passed. Compatible protocol with runtime staging.",
        ),
        Diagnostic::Compatible { staging: false, .. } => t(
            "本地内核检查通过，协议兼容，但不支持运行时配置暂存。更改配置前请先停止独占服务。",
            "Core check passed. Compatible protocol without runtime staging. Stop the exclusive session before reconfiguring.",
        ),
    };
    let client = t(
        "IPC v{version} · 客户端协议 {epoch}.{revision}",
        "IPC v{version} · Client protocol {epoch}.{revision}",
    )
    .replace("{version}", IPC_VERSION)
    .replace("{epoch}", &PROTOCOL_EPOCH.to_string())
    .replace("{revision}", &PROTOCOL_REVISION.to_string());
    let mut text = format!("{result}\n\n{client}");
    if let Diagnostic::Compatible {
        epoch,
        revision,
        minimum,
        ..
    }
    | Diagnostic::Incompatible {
        epoch,
        revision,
        minimum,
    } = diagnostic
    {
        let peer = t(
            "服务协议 {epoch}.{revision} · 最低客户端修订版 {minimum}",
            "Service protocol {epoch}.{revision} · Minimum client revision {minimum}",
        )
        .replace("{epoch}", &epoch.to_string())
        .replace("{revision}", &revision.to_string())
        .replace("{minimum}", &minimum.to_string());
        text.push('\n');
        text.push_str(&peer);
    }
    if matches!(diagnostic, Diagnostic::Compatible { .. }) {
        text.push_str("\n\n");
        text.push_str(t(
            "未检查服务实际使用的内核或运行状态。",
            "The core used by the service and its running state were not checked.",
        ));
    }
    let scope = if supports_sessions {
        text.push_str("\n\n");
        text.push_str(experimental_warning());
        t(
            "安装包不含服务安装程序。未检查服务是否空闲或 TUN 是否可用。独占启动仍需确认。",
            "No service installer included. Service availability for exclusive use and TUN operation are unverified. Exclusive start requires consent.",
        )
    } else {
        t(
            "Windows 仅支持协议检查，不支持独占服务会话。未检查 TUN。",
            "Windows supports protocol checks only. Exclusive service sessions are unavailable. TUN was not tested.",
        )
    };
    format!("{text}\n\n{scope}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_diagnostic_limits_windows_to_protocol_claims() {
        for staging in [false, true] {
            let reply = || Diagnostic::Compatible {
                epoch: 2,
                revision: if staging { 2 } else { 1 },
                minimum: 1,
                staging,
            };
            let windows = format_diagnostic(reply(), false);
            assert!(windows.contains("Windows supports protocol checks only"));
            assert!(windows.contains("TUN was not tested"));
            assert!(!windows.contains("Core check passed"));
            assert!(!windows.contains("runtime staging"));
            assert!(!windows.contains(experimental_warning()));
            let unix = format_diagnostic(reply(), true);
            assert!(unix.contains("experimental and unverified"));
            assert!(unix.contains("No service distribution has been validated"));
            assert!(unix.contains("No service installer included"));
            assert!(unix.contains("TUN operation are unverified"));
            assert_eq!(unix.contains("with runtime staging"), staging);
        }
    }

    #[test]
    fn service_diagnostic_formats_only_reported_protocol_fields() {
        let text = diagnostic_text(Diagnostic::Incompatible {
            epoch: 2,
            revision: 6,
            minimum: 5,
        });
        assert!(text.contains("Client protocol 2.2"));
        assert!(text.contains("Service protocol 2.6"));
        assert!(text.contains("Minimum client revision 5"));
        assert!(text.contains("local core with TUN off"));
        assert!(!text.contains(['{', '}']));
        let compatible = diagnostic_text(Diagnostic::Compatible {
            epoch: 2,
            revision: 1,
            minimum: 1,
            staging: false,
        });
        assert!(compatible.contains("Service protocol 2.1"));
        assert!(compatible.contains("running state were not checked"));
        assert_eq!(compatible.contains("without runtime staging"), cfg!(unix));
        for failure in [
            Diagnostic::MissingEngine,
            Diagnostic::UnverifiedEngine,
            Diagnostic::UnverifiedEndpoint,
            Diagnostic::Unavailable,
            Diagnostic::InvalidReply,
        ] {
            let text = diagnostic_text(failure);
            assert!(!text.contains("Minimum client revision"));
            assert!(!text.contains(['{', '}']));
        }
    }
}
