use super::*;
use jetclash::display::bytes;

pub(super) fn running_description(core: &CoreStatus) -> String {
    if !core.running {
        return format!("Mihomo · {}", t("内核已停止", "Core stopped"));
    }
    let mode = if core.service {
        t("独占服务模式", "Exclusive service mode")
    } else {
        t("运行版本", "Running version")
    };
    format!("Mihomo {} · {mode}", about::engine_label(core, None))
}

pub(in crate::ui) fn checked_version(
    core: &CoreStatus,
    selected: Option<&update::Status>,
    tag: &str,
) -> String {
    // Only normal mode follows the selection. The service runs the bundled
    // executable even when a newer version has already been installed.
    let Some(selected) = selected else {
        return format!("Mihomo · {} {tag}", t("稳定版", "Stable"));
    };
    if core.service || (core.running && core.version != selected.current) {
        return format!(
            "{}\n{}: {} · {} {tag}",
            running_description(core),
            t("普通模式下的已选版本", "Selected version in normal mode"),
            selected.current,
            t("稳定版", "Stable")
        );
    }
    if selected.current == tag {
        format!("Mihomo {tag} · {}", t("已是最新版本", "Up to date"))
    } else {
        format!(
            "Mihomo {} · {} ({tag})",
            selected.current,
            t("高于最新稳定版", "Ahead of stable")
        )
    }
}

impl JetClash {
    pub(in crate::ui) fn confirm_core_update(
        &mut self,
        offer: update::Offer,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // A slow check must never displace a form the user has since opened.
        let Some(selected) = self.core_version.as_ref().filter(|s| {
            !self.modal()
                && !self.suspended
                && self.core.running
                && !self.core.service
                && self.core.version == s.current
        }) else {
            return self.notify(
                format!(
                    "Mihomo {} · {}",
                    offer.tag(),
                    t(
                        "请在本地内核运行时重新检查更新。",
                        "Check again while the local core is running."
                    )
                ),
                false,
                cx,
            );
        };
        let title = format!("{} Mihomo {}?", t("安装", "Install"), offer.tag());
        let body = format!(
            "{} → {}  ·  {}\n{}\n\nGitHub · MetaCubeX/mihomo\nSHA-256: {}",
            selected.current,
            offer.tag(),
            bytes(offer.size()),
            t(
                "下载并校验稳定版后将重启内核，现有连接可能中断。",
                "The core will restart after the stable release is downloaded and verified. Active connections may be interrupted."
            ),
            offer.sha256()
        );
        let expected = CoreTarget::new(&self.core, Some(selected));
        self.confirm(
            title,
            body,
            Command::InstallCore {
                offer,
                expected,
                progress: CoreProgress::default(),
            },
            w,
            cx,
        );
    }

    pub(super) fn confirm_core_rollback(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let Some(selected) = &self.core_version else {
            return;
        };
        let Some(previous) = &selected.previous else {
            return;
        };
        if self.core.service {
            return self.notify(
                t(
                    "请先停止独占服务",
                    "Stop the exclusive service before reconfiguring",
                )
                .into(),
                true,
                cx,
            );
        }
        let detail = if self.core.running {
            t(
                "切换后将重启内核，现有连接可能中断。",
                "Switching will restart the core and may interrupt active connections.",
            )
        } else {
            t(
                "切换后内核将保持停止状态。",
                "The core will stay stopped after the switch.",
            )
        };
        self.confirm(
            t(
                "回滚到上一稳定版？",
                "Roll back to the previous stable release?",
            )
            .into(),
            format!("Mihomo {} → {previous}\n{detail}", selected.current),
            Command::RollbackCore(CoreTarget::new(&self.core, Some(selected))),
            w,
            cx,
        );
    }

    pub(super) fn confirm_core_reset(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.core.running
            || self
                .core_version
                .as_ref()
                .is_some_and(|s| s.current == update::BUNDLED)
        {
            return;
        }
        let detail = t(
            "将清除已下载的内核版本和回滚记录。订阅和设置会保留，内核保持停止。",
            "Downloaded cores and rollback history will be removed. Profiles and settings will be kept. The core will stay stopped.",
        );
        let validation = t(
            "本次仅验证内置内核。下次启动时将检查当前配置，若不兼容需先修复或切换配置。",
            "Only the bundled core is verified now. The active profile will be checked on next start. If incompatible, edit it or switch profiles.",
        );
        self.confirm(
            t("恢复内置内核", "Restore bundled core").into(),
            format!("Mihomo {}\n{detail}\n\n{validation}", update::BUNDLED),
            Command::ResetCore(CoreTarget::new(&self.core, self.core_version.as_ref())),
            w,
            cx,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{CoreStatus, checked_version, update};

    #[test]
    fn a_current_selection_does_not_make_an_older_service_current() {
        let stable = "v1.99.9";
        let selected = update::Status {
            current: stable.into(),
            previous: None,
        };
        let mut core = CoreStatus {
            running: true,
            service: true,
            version: update::BUNDLED.into(),
            ..Default::default()
        };
        let result = checked_version(&core, Some(&selected), stable);
        assert!(result.contains(update::BUNDLED) && result.contains(stable));
        assert!(!result.contains("Up to date"));
        core.service = false;
        assert!(!checked_version(&core, Some(&selected), stable).contains("Up to date"));
        core.version = stable.into();
        assert!(checked_version(&core, Some(&selected), stable).contains("Up to date"));
        assert!(
            checked_version(&core, Some(&selected), update::BUNDLED).contains("Ahead of stable")
        );
        assert!(!checked_version(&core, None, stable).contains("Up to date"));
    }
}
