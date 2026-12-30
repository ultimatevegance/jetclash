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
    t("Retry TUN cleanup")
}

pub(super) fn unknown_label() -> &'static str {
    t("TUN status unknown")
}

pub(super) fn unknown_hint(core: &CoreStatus) -> &'static str {
    if !core.running {
        t(
            "JetClash couldn't confirm that the last TUN session ended. Retry cleanup before starting the core.",
        )
    } else {
        t("Adapter status unknown. You can try turning TUN off.")
    }
}

pub(super) fn config_locked(core: &CoreStatus) -> bool {
    MANAGED && (core.tun || core.tun_unknown)
}

pub(super) fn config_hint() -> &'static str {
    t("Turn off TUN before changing adapter settings.")
}

pub(super) fn restart_hint() -> &'static str {
    t("Turn off TUN before changing the adapter or restarting the core.")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Intent {
    Manage,
    Enable,
    ResumeUpdate,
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
    update_repair: Option<(std::sync::Weak<State>, CoreStatus)>,
    request: Option<Request>,
    switching: Option<(u64, bool)>,
    #[cfg(all(debug_assertions, feature = "ui-driver"))]
    simulated: Option<Status>,
}

impl Service {
    pub fn busy(&self) -> bool {
        self.request.is_some() || self.switching.is_some()
    }

    // The requested direction is a progress hint. Only CoreStatus can
    // confirm that traffic has actually moved to or from the adapter.
    pub fn begin_switch(&mut self, ticket: u64, enabled: bool) {
        self.switching = Some((ticket, enabled));
    }

    pub fn finish_switch(&mut self, ticket: u64) {
        if self.switching.is_some_and(|(id, _)| id == ticket) {
            self.switching = None;
        }
    }

    pub fn switching_label(&self) -> Option<&'static str> {
        self.switching.map(|(_, enabled)| {
            if enabled {
                t("Enabling TUN…")
            } else {
                t("Disabling TUN…")
            }
        })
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
        if let Some(label) = self.switching_label() {
            label
        } else if self.busy() {
            t("Working on the service request…")
        } else if let Some(status) = self.status {
            inspection(status, core)
        } else {
            t("Check status without changing network settings.")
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
        t("Service ready. Retry TUN cleanup.")
    } else {
        message(status)
    }
}

fn message(status: Status) -> &'static str {
    match status {
        Status::NotInstalled => {
            t("Service not installed. First use requires administrator approval.")
        }
        Status::ApprovalRequired if cfg!(target_os = "macos") => t(
            "Allow JetClash to run in the background in Login Items, then check again or enable TUN.",
        ),
        Status::ApprovalRequired => t(
            "Check that a desktop authentication agent is running and retry with administrator approval.",
        ),
        Status::Ready => t("Service ready. Use the TUN switch to control routing."),
        Status::NeedsRepair => {
            t("Service needs repair. Turn off TUN, then authorize this version.")
        }
        Status::Unsupported if cfg!(target_os = "macos") => {
            t("Upgrade to macOS 13 or later, or use the system proxy.")
        }
        Status::Unsupported => {
            t("TUN service is unavailable on this system. Use the system proxy.")
        }
        Status::Untrusted if cfg!(target_os = "macos") => {
            t("Install a trusted copy of JetClash and use the macOS account that requested access.")
        }
        Status::Relocate if cfg!(target_os = "macos") => {
            t("Move JetClash to /Applications/JetClash.app and reopen it.")
        }
        Status::Relocate if cfg!(windows) => t(
            "Install the full JetClash folder in %ProgramFiles%\\JetClash and reopen it as a standard user.",
        ),
        Status::Untrusted | Status::Relocate => t(
            "Install JetClash in a protected location using the system package and verify authorization for this user.",
        ),
        Status::Incompatible => t(
            "TUN is unavailable in this desktop session. You can still uninstall the service to revoke access.",
        ),
        Status::Busy => t("Service busy. Check again shortly."),
        Status::Cancelled => {
            t("Permission was not granted. Try enabling TUN again or recheck the service.")
        }
        Status::Failed => t(
            "Could not verify the service. Check again in Settings → Network and repair if needed.",
        ),
    }
}

pub(super) fn consent(
    action: Action,
    intent: Intent,
) -> (&'static str, &'static str, &'static str) {
    // Service management never implies permission to change routing. Explain
    // both operations together only when the user asked to turn TUN on.
    let enable = || {
        t(
            "After authorization, TUN will turn on for this session. The service uses system privileges to manage the adapter, routes and DNS. Switching may briefly interrupt connections. Stopping the core turns TUN off.",
        )
    };
    match action {
        Action::Install => (
            t("Install the JetClash TUN service?"),
            if intent == Intent::Enable {
                enable()
            } else {
                t(
                    "Administrator approval allows the service to manage the adapter, routes and DNS. TUN will stay off until you turn it on.",
                )
            },
            t("Install service"),
        ),
        Action::OpenSettings => (
            t("Allow JetClash in the background"),
            message(Status::ApprovalRequired),
            t("Open Login Items"),
        ),
        Action::Repair => (
            t("Repair the JetClash TUN service?"),
            if intent != Intent::Manage {
                enable()
            } else {
                t(
                    "Reconfigure the service for this version of JetClash. Administrator approval may be required. TUN will stay off.",
                )
            },
            t("Repair service"),
        ),
        Action::Uninstall => (
            t("Uninstall the JetClash TUN service?"),
            t(
                "Remove the system service. Administrator approval may be required. To use TUN again, reinstall and authorize the service.",
            ),
            t("Uninstall service"),
        ),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Next {
    Offer(Action),
    Enable,
    Report,
}

fn next(intent: Intent, action: Option<Action>, status: Status, current: bool) -> Next {
    if intent == Intent::ResumeUpdate {
        return if current && action == Some(Action::Repair) && status == Status::Ready {
            Next::Enable
        } else {
            Next::Report
        };
    }
    if !current || intent != Intent::Enable || action == Some(Action::Uninstall) {
        return Next::Report;
    }
    match status {
        Status::Ready => Next::Enable,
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
        (Some(Action::Uninstall), Status::NotInstalled) => t("JetClash TUN service uninstalled."),
        (Some(Action::Install), Status::Failed | Status::NotInstalled) => {
            t("Installation failed. Verify administrator permissions and check the service again.")
        }
        (Some(Action::Uninstall), Status::Ready) => {
            t("The service is still installed. Check again before retrying removal.")
        }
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
    #[cfg(all(debug_assertions, feature = "ui-driver"))]
    pub(super) fn preview_update_tun(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let status = match std::env::var("JETCLASH_DRIVER_TUN").as_deref() {
            Ok("update-repair") => Status::NeedsRepair,
            Ok("update-missing") => Status::NotInstalled,
            Ok("update-ready") => Status::Ready,
            _ => return,
        };
        self.update_tun_status(status, w, cx);
    }

    pub(super) fn update_tun_status(
        &mut self,
        status: Status,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.tun_service.status = Some(status);
        if status == Status::NeedsRepair && !unknown(&self.core) && !self.core.recovery {
            self.tun_service.update_repair = Some((Arc::downgrade(&self.state), self.core.clone()));
            self.present_update_repair(w, cx);
        } else if status != Status::Ready {
            self.show_notice(inspection(status, &self.core).into(), NoticeKind::Error, cx);
        }
    }

    // A fast worker can report before the window becomes visible. Offer the
    // existing repair dialog just once and never retarget a different session.
    pub(super) fn present_update_repair(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let Some((state, core)) = self.tun_service.update_repair.as_ref() else {
            return;
        };
        if !state.ptr_eq(&Arc::downgrade(&self.state))
            || *core != self.core
            || self.tun_service.status != Some(Status::NeedsRepair)
            || self.tun_service.busy()
        {
            self.tun_service.update_repair = None;
            return;
        }
        if self.suspended
            || self.modal()
            || (!w.is_visible() && !driven())
            || !self.can_manage_tun()
        {
            return;
        }
        self.tun_service.update_repair = None;
        self.confirm_tun_service(Action::Repair, Intent::ResumeUpdate, w, cx);
    }

    pub(super) fn can_manage_tun(&self) -> bool {
        MANAGED
            && !self.core.tun
            && !self.core.tun_unknown
            && !self.core.control_unavailable
            && self.pending.is_empty()
            && !self.tun_service.busy()
    }

    pub(super) fn check_tun_service_on_launch(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if !MANAGED || driven() || cfg!(test) {
            return;
        }
        let task = cx
            .background_executor()
            .spawn(async move { jetclash_tun::status() });
        cx.spawn_in(w, async move |view, cx| {
            let status = task.await;
            let _ = view.update_in(cx, |this, _w, cx| {
                if this.tun_service.busy() || this.tun_service.status.is_some() {
                    return;
                }
                this.tun_service.status = Some(status);
                cx.notify();
            });
        })
        .detach();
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
                "repair" | "update-repair" => Status::NeedsRepair,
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
            Next::Enable => self.send(self.tun_request(true), cx),
            Next::Report => {
                let text = if !unchanged {
                    t("State changed. Check the TUN service again.")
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
    fn ready_enables_directly_only_for_a_current_enable_request() {
        for action in [
            None,
            Some(Action::Install),
            Some(Action::Repair),
            Some(Action::OpenSettings),
        ] {
            assert_eq!(
                next(Intent::Enable, action, Status::Ready, true),
                Next::Enable
            );
        }
        assert_eq!(
            next(Intent::Enable, Some(Action::Uninstall), Status::Ready, true),
            Next::Report
        );
    }

    #[test]
    fn service_changes_require_consent_and_never_repeat_a_failed_step() {
        assert_eq!(
            next(Intent::Enable, None, Status::NotInstalled, true),
            Next::Offer(Action::Install)
        );
        assert_eq!(
            next(Intent::Enable, None, Status::NeedsRepair, true),
            Next::Offer(Action::Repair)
        );
        #[cfg(target_os = "macos")]
        assert_eq!(
            next(Intent::Enable, None, Status::ApprovalRequired, true),
            Next::Offer(Action::OpenSettings)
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

    #[test]
    fn switching_does_not_confirm_routing_or_finish_for_an_unrelated_ticket() {
        let core = CoreStatus::default();
        let mut service = Service::default();
        service.begin_switch(11, true);
        assert_eq!(service.hint(&core), "Enabling TUN…");
        assert!(!active(&core));
        service.finish_switch(10);
        assert!(service.busy());
        service.finish_switch(11);
        assert!(!service.busy());
        service.begin_switch(12, false);
        assert_eq!(service.hint(&core), "Disabling TUN…");
        service.finish_switch(12);
        assert!(service.switching_label().is_none());
    }

    #[test]
    fn only_a_current_successful_update_repair_resumes_without_more_prompts() {
        for status in [
            Status::NeedsRepair,
            Status::NotInstalled,
            Status::ApprovalRequired,
            Status::Cancelled,
            Status::Busy,
            Status::Untrusted,
            Status::Failed,
        ] {
            assert_eq!(
                next(Intent::ResumeUpdate, Some(Action::Repair), status, true),
                Next::Report
            );
        }
        assert_eq!(
            next(
                Intent::ResumeUpdate,
                Some(Action::Repair),
                Status::Ready,
                true
            ),
            Next::Enable
        );
        assert_eq!(
            next(
                Intent::ResumeUpdate,
                Some(Action::Repair),
                Status::Ready,
                false
            ),
            Next::Report
        );
        assert_eq!(
            next(
                Intent::ResumeUpdate,
                Some(Action::Install),
                Status::Ready,
                true
            ),
            Next::Report
        );
    }
}
