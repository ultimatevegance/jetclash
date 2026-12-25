use super::*;
use jetclash::display::bytes;

pub(super) fn running_description(core: &CoreStatus) -> String {
    if !core.running {
        return format!("Mihomo · {}", t("Core stopped"));
    }
    let mode = t("Running version");
    format!("Mihomo {} · {mode}", about::engine_label(core, None))
}

pub(in crate::ui) fn checked_version(
    core: &CoreStatus,
    selected: Option<&update::Status>,
    tag: &str,
) -> String {
    let Some(selected) = selected else {
        return format!("Mihomo · {} {tag}", t("Stable"));
    };
    if core.running && core.version != selected.current {
        return format!(
            "{}\n{}: {} · {} {tag}",
            running_description(core),
            t("Selected version"),
            selected.current,
            t("Stable")
        );
    }
    if selected.current == tag {
        format!("Mihomo {tag} · {}", t("Up to date"))
    } else {
        format!(
            "Mihomo {} · {} ({tag})",
            selected.current,
            t("Ahead of stable")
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
                && !self.core.control_unavailable
                && (self.core.tun || self.core.version == s.current)
        }) else {
            return self.notify(
                format!(
                    "Mihomo {} · {}",
                    offer.tag(),
                    t("Check again while the local core is running.")
                ),
                false,
                cx,
            );
        };
        if self.core.tun_unknown {
            return self.notify(
                format!("Mihomo {} · {}", offer.tag(), switch_hint()),
                false,
                cx,
            );
        }
        let title = format!("{} Mihomo {}?", t("Install"), offer.tag());
        let note = if self.core.tun {
            t("The new core will be verified now and used automatically after TUN is turned off.")
        } else {
            t(
                "The core will restart after the stable release is downloaded and verified. Active connections may be interrupted.",
            )
        };
        let body = format!(
            "{} → {}  ·  {}\n{note}\n\nGitHub · MetaCubeX/mihomo\nSHA-256: {}",
            selected.current,
            offer.tag(),
            bytes(offer.size()),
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
        if self.core.tun_unknown {
            return self.notify(switch_hint().into(), true, cx);
        }
        let detail = if self.core.tun {
            t("The new core will be verified now and used automatically after TUN is turned off.")
        } else if self.core.running {
            t("Switching will restart the core and may interrupt active connections.")
        } else {
            t("The core will stay stopped after the switch.")
        };
        self.confirm(
            t("Roll back to the previous stable release?").into(),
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
            "Downloaded cores and rollback history will be removed. Profiles and settings will be kept. The core will stay stopped.",
        );
        let validation = t(
            "Only the bundled core is verified now. The active profile will be checked on next start. If incompatible, edit it or switch profiles.",
        );
        self.confirm(
            t("Restore bundled core").into(),
            format!("Mihomo {}\n{detail}\n\n{validation}", update::BUNDLED),
            Command::ResetCore(CoreTarget::new(&self.core, self.core_version.as_ref())),
            w,
            cx,
        );
    }
}

fn switch_hint() -> Label {
    t("Turn off TUN before switching cores.")
}

#[cfg(test)]
mod tests {
    use super::{CoreStatus, checked_version, update};

    #[test]
    fn a_current_selection_does_not_make_an_older_running_core_current() {
        let stable = "v1.99.9";
        let selected = update::Status {
            current: stable.into(),
            previous: None,
        };
        let mut core = CoreStatus {
            running: true,
            version: update::BUNDLED.into(),
            ..Default::default()
        };
        let result = checked_version(&core, Some(&selected), stable);
        assert!(result.contains(update::BUNDLED) && result.contains(stable));
        assert!(!result.contains("Up to date"));
        core.version = stable.into();
        assert!(checked_version(&core, Some(&selected), stable).contains("Up to date"));
        assert!(
            checked_version(&core, Some(&selected), update::BUNDLED).contains("Ahead of stable")
        );
        assert!(!checked_version(&core, None, stable).contains("Up to date"));
    }
}
