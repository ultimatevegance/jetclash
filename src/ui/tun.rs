use super::*;
use jetclash_tun::{Action, Status};
use shell::NoticeKind;

pub(super) const MANAGED: bool = cfg!(any(target_os = "macos", target_os = "linux", windows));

pub(super) fn active(core: &CoreStatus) -> bool {
    core.tun && !unknown(core)
}

pub(super) fn unknown(core: &CoreStatus) -> bool {
    core.tun_unknown || (core.tun && (!core.running || core.control_unavailable))
}

pub(super) fn retry_label() -> &'static str {
    t("重试清理 TUN", "Retry TUN cleanup")
}

pub(super) fn unknown_label() -> &'static str {
    t("TUN 状态未知", "TUN status unknown")
}

pub(super) fn unknown_hint(core: &CoreStatus) -> &'static str {
    if !core.running {
        t(
            "无法确认上次 TUN 会话已结束。请先重试清理，再启动内核。",
            "JetClash couldn't confirm that the last TUN session ended. Retry cleanup before starting the core.",
        )
    } else {
        t(
            "无法确认虚拟网卡状态。可尝试关闭 TUN。",
            "Adapter status unknown. You can try turning TUN off.",
        )
    }
}

pub(super) fn config_locked(core: &CoreStatus) -> bool {
    MANAGED && (core.tun || core.tun_unknown)
}

pub(super) fn config_hint() -> &'static str {
    t(
        "请先关闭 TUN 再修改虚拟网卡配置。",
        "Turn off TUN before changing adapter settings.",
    )
}

pub(super) fn restart_hint() -> &'static str {
    t(
        "请先关闭 TUN 再更改网卡配置或重启内核。",
        "Turn off TUN before changing the adapter or restarting the core.",
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Intent {
    Manage,
    Enable,
}

struct Request {
    ticket: u64,
    action: Option<Action>,
    result: Option<Status>,
    intent: Intent,
    state: Arc<State>,
    core: CoreStatus,
    followup: bool,
}

#[derive(Default)]
pub(super) struct Service {
    pub status: Option<Status>,
    request: Option<Request>,
    #[cfg(all(debug_assertions, feature = "ui-driver"))]
    simulated: Option<Status>,
}

impl Service {
    pub fn busy(&self) -> bool {
        self.request.is_some()
    }

    pub fn dismiss_followup(&mut self) {
        if let Some(request) = &mut self.request {
            request.followup = false;
        }
    }

    // The status event has no ticket. Serialize checks and mutations, and
    // consume their result only at the matching worker completion.
    pub fn record(&mut self, action: Option<Action>, status: Status) {
        if let Some(request) = &mut self.request
            && request.action == action
            && request.result.is_none()
        {
            request.result = Some(status);
        }
    }

    pub fn hint(&self, core: &CoreStatus) -> &'static str {
        if self.busy() {
            t("正在处理服务请求…", "Working on the service request…")
        } else if let Some(status) = self.status {
            inspection(status, core)
        } else {
            t(
                "只读检查，不会更改网络设置。",
                "Check status without changing network settings.",
            )
        }
    }

    pub fn actions(&self) -> &'static [Action] {
        match self.status {
            Some(Status::NotInstalled) => &[Action::Install],
            Some(Status::ApprovalRequired) if cfg!(target_os = "macos") => {
                &[Action::OpenSettings, Action::Uninstall]
            }
            Some(Status::Ready | Status::NeedsRepair) => &[Action::Repair, Action::Uninstall],
            Some(Status::Incompatible) => &[Action::Uninstall],
            _ => &[],
        }
    }
}

fn inspection(status: Status, core: &CoreStatus) -> &'static str {
    // A healthy service can coexist with a missing desktop cleanup receipt.
    // A probe must never suggest that the user can already start a new lease.
    if status == Status::Ready && unknown(core) {
        t(
            "服务已就绪，仍需重试清理 TUN。",
            "Service ready. Retry TUN cleanup.",
        )
    } else {
        message(status)
    }
}

fn message(status: Status) -> &'static str {
    match status {
        Status::NotInstalled => t(
            "服务未安装。首次使用需管理员授权。",
            "Service not installed. First use requires administrator approval.",
        ),
        Status::ApprovalRequired if cfg!(target_os = "macos") => t(
            "在“登录项”中允许 JetClash 后台运行，再检查或开启 TUN。",
            "Allow JetClash to run in the background in Login Items, then check again or enable TUN.",
        ),
        Status::ApprovalRequired => t(
            "请确认桌面授权代理正在运行，并请管理员批准后重试。",
            "Check that a desktop authentication agent is running and retry with administrator approval.",
        ),
        Status::Ready => t(
            "服务已就绪。可使用 TUN 开关。",
            "Service ready. Use the TUN switch to control routing.",
        ),
        Status::NeedsRepair => t(
            "服务需要修复。请先关闭 TUN，再授权当前版本。",
            "Service needs repair. Turn off TUN, then authorize this version.",
        ),
        Status::Unsupported if cfg!(target_os = "macos") => t(
            "请升级至 macOS 13 或更高版本，或使用系统代理。",
            "Upgrade to macOS 13 or later, or use the system proxy.",
        ),
        Status::Unsupported => t(
            "此系统不支持 TUN 服务。请使用系统代理。",
            "TUN service is unavailable on this system. Use the system proxy.",
        ),
        Status::Untrusted if cfg!(target_os = "macos") => t(
            "请安装来源可信的 JetClash，并使用最初申请授权的 macOS 账户。",
            "Install a trusted copy of JetClash and use the macOS account that requested access.",
        ),
        Status::Relocate if cfg!(target_os = "macos") => t(
            "请将应用放在 /Applications/JetClash.app，再重新打开。",
            "Move JetClash to /Applications/JetClash.app and reopen it.",
        ),
        Status::Relocate if cfg!(windows) => t(
            "请将完整的 JetClash 文件夹安装到 %ProgramFiles%\\JetClash，再以普通用户身份重新打开。",
            "Install the full JetClash folder in %ProgramFiles%\\JetClash and reopen it as a standard user.",
        ),
        Status::Untrusted | Status::Relocate => t(
            "请使用系统安装包将 JetClash 安装到受保护的路径，并确认当前用户已获授权。",
            "Install JetClash in a protected location using the system package and verify authorization for this user.",
        ),
        Status::Incompatible => t(
            "当前桌面环境无法使用 TUN。你仍可卸载服务以撤销授权。",
            "TUN is unavailable in this desktop session. You can still uninstall the service to revoke access.",
        ),
        Status::Busy => t(
            "服务正忙。请稍后重新检查。",
            "Service busy. Check again shortly.",
        ),
        Status::Cancelled => t(
            "未获授权。可再次开启 TUN 或重新检查服务。",
            "Permission was not granted. Try enabling TUN again or recheck the service.",
        ),
        Status::Failed => t(
            "无法确认服务状态。请在“设置 → 网络与代理”中重新检查，必要时修复服务。",
            "Could not verify the service. Check again in Settings → Network and repair if needed.",
        ),
    }
}

pub(super) fn consent(action: Action) -> (&'static str, &'static str, &'static str) {
    match action {
        Action::Install => (
            t(
                "安装 JetClash TUN 服务？",
                "Install the JetClash TUN service?",
            ),
            if cfg!(any(target_os = "macos", windows)) {
                t(
                    "安装需要管理员授权。单独确认开启 TUN 后，服务会以系统权限运行内置 Mihomo，管理虚拟网卡、路由和 DNS。关闭 TUN 后服务仍会保留。",
                    "Installation requires administrator approval. After you confirm TUN separately, the service runs the bundled Mihomo with system privileges to manage the adapter, routes and DNS. It stays installed when TUN is off.",
                )
            } else {
                t(
                    "需要管理员授权，以便管理虚拟网卡、路由和 DNS。服务会保留，日常开关和切换节点无需再次授权。安装后仍需单独确认开启 TUN。",
                    "Administrator approval lets the service manage the virtual adapter, routes and DNS. It stays installed so you can toggle TUN and switch proxies without authorizing again. Enabling TUN requires separate confirmation.",
                )
            },
            t("安装服务", "Install service"),
        ),
        Action::OpenSettings => (
            t("允许 JetClash 后台运行", "Allow JetClash in the background"),
            message(Status::ApprovalRequired),
            t("打开登录项", "Open Login Items"),
        ),
        Action::Repair => (
            t(
                "修复 JetClash TUN 服务？",
                "Repair the JetClash TUN service?",
            ),
            t(
                "将为当前版本的 JetClash 重新配置服务，可能需要管理员授权。修复不会开启 TUN。",
                "Reconfigure the service for this version of JetClash. Administrator approval may be required. TUN will stay off.",
            ),
            t("修复服务", "Repair service"),
        ),
        Action::Uninstall => (
            t(
                "卸载 JetClash TUN 服务？",
                "Uninstall the JetClash TUN service?",
            ),
            t(
                "将移除系统服务，可能需要管理员授权。下次使用 TUN 需重新安装并授权。",
                "Remove the system service. Administrator approval may be required. To use TUN again, reinstall and authorize the service.",
            ),
            t("卸载服务", "Uninstall service"),
        ),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Next {
    Offer(Action),
    ConfirmEnable,
    Report,
}

fn next(intent: Intent, action: Option<Action>, status: Status, current: bool) -> Next {
    if !current || intent != Intent::Enable || action == Some(Action::Uninstall) {
        return Next::Report;
    }
    match status {
        Status::Ready => Next::ConfirmEnable,
        Status::NotInstalled if action.is_none() => Next::Offer(Action::Install),
        Status::NeedsRepair if action.is_none() => Next::Offer(Action::Repair),
        Status::ApprovalRequired
            if cfg!(target_os = "macos") && action != Some(Action::OpenSettings) =>
        {
            Next::Offer(Action::OpenSettings)
        }
        _ => Next::Report,
    }
}

fn report(action: Option<Action>, status: Status) -> &'static str {
    match (action, status) {
        (Some(Action::Uninstall), Status::NotInstalled) => t(
            "已卸载 JetClash TUN 服务。",
            "JetClash TUN service uninstalled.",
        ),
        (Some(Action::Install), Status::Failed | Status::NotInstalled) => t(
            "安装失败。请检查管理员权限，再重新检查服务。",
            "Installation failed. Verify administrator permissions and check the service again.",
        ),
        (Some(Action::Uninstall), Status::Ready) => t(
            "服务尚未卸载。请重新检查后再尝试卸载。",
            "The service is still installed. Check again before retrying removal.",
        ),
        _ => message(status),
    }
}

fn report_kind(action: Option<Action>, status: Status, unchanged: bool) -> NoticeKind {
    if !unchanged {
        return NoticeKind::Info;
    }
    match (action, status) {
        (_, Status::Cancelled | Status::Busy | Status::ApprovalRequired)
        | (None, Status::NotInstalled) => NoticeKind::Info,
        (Some(Action::Uninstall), Status::NotInstalled) => NoticeKind::Success,
        (Some(Action::Uninstall), _) => NoticeKind::Error,
        (_, Status::Ready) => NoticeKind::Success,
        _ => NoticeKind::Error,
    }
}

impl JetClash {
    pub(super) fn can_manage_tun(&self) -> bool {
        MANAGED
            && !self.core.tun
            && !self.core.tun_unknown
            && !self.core.control_unavailable
            && self.pending.is_empty()
            && !self.tun_service.busy()
    }

    pub(super) fn request_tun_service(
        &mut self,
        action: Option<Action>,
        intent: Intent,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !MANAGED
            || self.modal()
            || !self.pending.is_empty()
            || self.tun_service.busy()
            || (action.is_some() || intent == Intent::Enable) && !self.can_manage_tun()
        {
            return;
        }
        if let Some(ticket) = self.send_tun_service(action, w, cx) {
            self.tun_service.status = None;
            self.tun_service.request = Some(Request {
                ticket,
                action,
                result: None,
                intent,
                state: self.state.clone(),
                core: self.core.clone(),
                followup: true,
            });
        }
    }

    fn send_tun_service(
        &mut self,
        action: Option<Action>,
        _w: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<u64> {
        // Driver builds keep the dispatch ban on all real service/TUN actions.
        // A disposable in-memory fixture can deliver only UI events, including
        // a delayed reply while the user navigates or opens another dialog.
        #[cfg(all(debug_assertions, feature = "ui-driver"))]
        if driven()
            && let Ok(mode) = std::env::var("JETCLASH_DRIVER_TUN")
        {
            let initial = match mode.as_str() {
                "install" | "cancel" => Status::NotInstalled,
                "approval" => Status::ApprovalRequired,
                "ready" => Status::Ready,
                "repair" => Status::NeedsRepair,
                "untrusted" => Status::Untrusted,
                "relocate" => Status::Relocate,
                "incompatible" => Status::Incompatible,
                _ => return None,
            };
            let status = match action {
                None => self.tun_service.simulated.unwrap_or(initial),
                Some(Action::Install) if mode == "cancel" => Status::Cancelled,
                Some(Action::Install | Action::Repair) => Status::Ready,
                Some(Action::Uninstall) => Status::NotInstalled,
                Some(Action::OpenSettings) => Status::ApprovalRequired,
            };
            // Workers never emit Done(0); one service request at a time.
            self.pending.insert(0);
            cx.spawn_in(_w, async move |view, cx| {
                cx.background_executor()
                    .timer(Duration::from_millis(350))
                    .await;
                let _ = view.update_in(cx, |app, w, cx| {
                    if status != Status::Cancelled {
                        app.tun_service.simulated = Some(status);
                    }
                    app.receive(Event::TunService(action, status), w, cx);
                    app.receive(Event::Done(0, Ok(())), w, cx);
                    cx.notify();
                });
            })
            .detach();
            cx.notify();
            return Some(0);
        }
        self.dispatch(Command::TunService(action), cx)
    }

    pub(super) fn finish_tun_service(
        &mut self,
        ticket: u64,
        success: bool,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(request) = self.tun_service.request.take_if(|r| r.ticket == ticket) else {
            return false;
        };
        self.pending.remove(&ticket);
        let status = request
            .result
            .filter(|s| success || *s != Status::Ready)
            .unwrap_or(Status::Failed);
        let unchanged = Arc::ptr_eq(&request.state, &self.state) && request.core == self.core;
        self.tun_service.status = unchanged.then_some(status);
        if self.modal() || self.suspended || (!w.is_visible() && !driven()) {
            return true;
        }
        let current = success && unchanged && request.followup && self.can_manage_tun();
        match next(request.intent, request.action, status, current) {
            Next::Offer(action) => self.confirm_tun_service(action, request.intent, w, cx),
            Next::ConfirmEnable => self.confirm(
                t("开启 TUN 模式？", "Enable TUN?").into(),
                t(
                    "仅使用内置稳定版内核。默认接管系统 DNS 和路由，关闭时清理本次临时设置。开关可能短暂中断连接。\n\n退出应用或停止内核后需手动重新开启，服务授权保留。",
                    "TUN uses only the bundled stable core. By default it manages system DNS and routes, and removes temporary settings when turned off. Switching may briefly interrupt connections.\n\nAfter quitting or stopping the core, turn TUN on again manually. Service authorization is retained.",
                ).into(),
                self.tun_request(true),
                w,
                cx,
            ),
            Next::Report => {
                let text = if !unchanged {
                    t("状态已变化，请重新检查 TUN 服务。", "State changed. Check the TUN service again.")
                } else if request.action.is_none() {
                    inspection(status, &self.core)
                } else {
                    report(request.action, status)
                };
                let ready_for_use = !(status == Status::Ready && unknown(&self.core));
                let kind = report_kind(request.action, status, unchanged && ready_for_use);
                self.show_notice(text.into(), kind, cx);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Action, CoreStatus, Intent, Next, NoticeKind, Service, Status, active, next, report_kind,
    };

    #[test]
    fn only_confirmed_service_results_get_a_success_icon() {
        use NoticeKind::{Error, Info, Success};
        for action in [
            None,
            Some(Action::Install),
            Some(Action::Repair),
            Some(Action::Uninstall),
        ] {
            for status in [Status::Cancelled, Status::Busy, Status::ApprovalRequired] {
                assert_eq!(report_kind(action, status, true), Info);
            }
            for status in [
                Status::Incompatible,
                Status::Failed,
                Status::Untrusted,
                Status::Unsupported,
                Status::Relocate,
                Status::NeedsRepair,
            ] {
                assert_eq!(report_kind(action, status, true), Error);
            }
            assert_eq!(report_kind(action, Status::Ready, false), Info);
            assert_eq!(report_kind(action, Status::NotInstalled, false), Info);
        }
        assert_eq!(report_kind(None, Status::NotInstalled, true), Info);
        assert_eq!(
            report_kind(Some(Action::Install), Status::NotInstalled, true),
            Error
        );
        assert_eq!(
            report_kind(Some(Action::Uninstall), Status::Ready, true),
            Error
        );
        assert_eq!(
            report_kind(Some(Action::Uninstall), Status::NotInstalled, true),
            Success
        );
        assert_eq!(
            report_kind(Some(Action::Repair), Status::Ready, true),
            Success
        );
    }

    #[test]
    fn service_actions_require_a_relevant_result() {
        let mut service = Service::default();
        service.record(None, Status::Ready);
        assert!(service.actions().is_empty());
        service.status = Some(Status::NotInstalled);
        assert_eq!(service.actions(), &[Action::Install]);
        service.status = Some(Status::NeedsRepair);
        assert_eq!(service.actions(), &[Action::Repair, Action::Uninstall]);
        service.status = Some(Status::Incompatible);
        assert_eq!(service.actions(), &[Action::Uninstall]);
        service.status = Some(Status::Cancelled);
        assert!(service.actions().is_empty());
    }

    #[test]
    fn ready_service_does_not_imply_a_cleanup_receipt() {
        let mut core = CoreStatus::default();
        let service = Service {
            status: Some(Status::Ready),
            ..Default::default()
        };
        assert!(service.hint(&core).contains("TUN switch"));
        core.tun_unknown = true;
        for running in [true, false] {
            core.running = running;
            assert!(service.hint(&core).contains("cleanup"));
            assert!(!service.hint(&core).contains("TUN switch"));
        }
    }

    #[test]
    fn service_management_never_requests_enable() {
        for action in [
            None,
            Some(Action::Install),
            Some(Action::Repair),
            Some(Action::OpenSettings),
            Some(Action::Uninstall),
        ] {
            assert_eq!(
                next(Intent::Manage, action, Status::Ready, true),
                Next::Report
            );
            for status in [
                Status::Ready,
                Status::NotInstalled,
                Status::NeedsRepair,
                Status::ApprovalRequired,
            ] {
                assert_eq!(next(Intent::Enable, action, status, false), Next::Report);
            }
            for status in [
                Status::Cancelled,
                Status::Busy,
                Status::Unsupported,
                Status::Untrusted,
                Status::Incompatible,
                Status::Relocate,
                Status::Failed,
            ] {
                assert_eq!(next(Intent::Enable, action, status, true), Next::Report);
            }
        }
    }

    #[test]
    fn first_use_requires_separate_consent_and_never_repeats_a_failed_step() {
        assert_eq!(
            next(Intent::Enable, None, Status::NotInstalled, true),
            Next::Offer(Action::Install)
        );
        assert_eq!(
            next(Intent::Enable, Some(Action::Install), Status::Ready, true),
            Next::ConfirmEnable
        );
        assert_eq!(
            next(
                Intent::Enable,
                Some(Action::Repair),
                Status::NeedsRepair,
                true
            ),
            Next::Report
        );
        assert_eq!(
            next(
                Intent::Enable,
                Some(Action::OpenSettings),
                Status::ApprovalRequired,
                true
            ),
            Next::Report
        );
    }

    #[test]
    fn disconnected_or_unknown_is_never_on() {
        let mut core = CoreStatus {
            running: true,
            tun: true,
            ..Default::default()
        };
        assert!(active(&core));
        core.control_unavailable = true;
        assert!(!active(&core));
        core.control_unavailable = false;
        core.tun_unknown = true;
        assert!(!active(&core));
    }
}
