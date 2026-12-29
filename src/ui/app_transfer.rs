//! An app download belongs to the window, not to the About dialog. Only an
//! explicit install action can submit a stop ticket and launch the handoff.
use super::*;
use crate::app_install::{self, Prepared};
use gpui_kit::base::TestSupportExt;
use jetclash::display::bytes;
use jetclash_updates::app::{self, DownloadError};
use std::sync::{Mutex, Weak};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Progress {
    received: u64,
    total: u64,
}

impl Progress {
    fn percent(self) -> u64 {
        self.received
            .saturating_mul(100)
            .checked_div(self.total)
            .unwrap_or(0)
            .min(100)
    }

    fn label(self) -> &'static str {
        if self.total != 0 && self.received == self.total {
            t("Verifying…")
        } else {
            t("Downloading…")
        }
    }
}

// The UI holds the only long-lived strong reference. Cancelling a transfer
// invalidates both its progress callback and any racing completion, even when
// the user immediately retries the same release.
type Writer = Weak<Mutex<Progress>>;

fn report(writer: &Writer, received: u64, total: u64) -> bool {
    let Some(shared) = writer.upgrade() else {
        return false;
    };
    let Ok(mut progress) = shared.lock() else {
        return false;
    };
    *progress = Progress { received, total };
    true
}

#[derive(Default)]
enum Phase {
    #[default]
    Idle,
    Downloading(Arc<Mutex<Progress>>),
    Ready(Prepared),
    Manual(PathBuf),
    Failed(Failure),
    #[cfg(all(debug_assertions, feature = "ui-driver"))]
    PreviewReady,
}

#[derive(Clone, Copy)]
enum Failure {
    Network,
    Verification,
    Save,
    Install,
}

impl Failure {
    fn message(self) -> &'static str {
        match self {
            Self::Network => t("Download failed. Check your connection and try again."),
            Self::Verification => t("Couldn’t verify this update. Check for updates again."),
            Self::Save => {
                t("Couldn’t save the ZIP. Check your Downloads folder or use the release page.")
            }
            Self::Install => {
                t("Couldn’t install the update. Try again or download it from the release page.")
            }
        }
    }
}

struct Handoff {
    ticket: u64,
    // The worker holds a weak reference and rejects new work until we quit
    // or release this lease before restoring an interrupted runtime.
    _lease: Arc<()>,
    running: bool,
    system: bool,
}

impl Handoff {
    fn resume(self, core: &CoreStatus, tun_requested: bool) -> Option<Command> {
        if !self.running
            || core.running
            || core.system
            || core.recovery
            || core.control_unavailable
            || core.tun
            || core.tun_unknown
            || tun_requested
        {
            return None;
        }
        Some(if self.system {
            Command::System(true)
        } else {
            Command::Start
        })
    }
}

#[derive(Default)]
pub(super) struct Transfer {
    pub(super) supported: bool,
    phase: Phase,
    progress: Progress,
    dismissed: bool,
    handoff: Option<Handoff>,
}

impl Transfer {
    pub(super) fn active(&self) -> bool {
        !matches!(self.phase, Phase::Idle | Phase::Failed(_))
    }

    pub(super) fn blocks_restart(&self) -> bool {
        !matches!(
            self.phase,
            Phase::Idle | Phase::Manual(_) | Phase::Failed(_)
        )
    }

    pub(super) fn stopping(&self) -> bool {
        self.handoff.is_some()
    }

    fn begin(&mut self) -> Writer {
        let shared = Arc::<Mutex<Progress>>::default();
        let writer = Arc::downgrade(&shared);
        self.phase = Phase::Downloading(shared);
        self.progress = Progress::default();
        self.dismissed = false;
        writer
    }

    fn complete(&mut self, writer: &Writer, phase: Phase) {
        if let Phase::Downloading(shared) = &self.phase
            && writer.ptr_eq(&Arc::downgrade(shared))
        {
            self.phase = phase;
            self.dismissed = false;
        }
    }

    fn cancel(&mut self) {
        if matches!(self.phase, Phase::Downloading(_)) {
            self.phase = Phase::Idle;
        }
    }

    fn discard(&mut self) {
        if self.active() && !self.stopping() && !matches!(self.phase, Phase::Downloading(_)) {
            self.phase = Phase::Idle;
        }
    }

    // Sample once per desktop tick instead of posting a UI task for every
    // network read. Dismissing the toast doesn't cancel or pause the transfer.
    pub(super) fn refresh(&mut self) -> bool {
        if let Phase::Downloading(shared) = &self.phase
            && let Ok(latest) = shared.lock()
            && self.progress != *latest
        {
            self.progress = *latest;
            return true;
        }
        false
    }
}

fn prepare(offer: app::Offer, proxy: Option<String>, root: PathBuf, writer: &Writer) -> Phase {
    let update = app::download(
        &offer,
        env!("CARGO_PKG_VERSION"),
        proxy.as_deref(),
        |n, total| report(writer, n, total),
    );
    match update {
        Err(DownloadError::Cancelled) => Phase::Idle,
        Err(DownloadError::Network) => Phase::Failed(Failure::Network),
        Err(DownloadError::Invalid) => Phase::Failed(Failure::Verification),
        Ok(_) if writer.strong_count() == 0 => Phase::Idle,
        Ok(update) if cfg!(windows) => {
            match app_install::save_download(update, || writer.strong_count() == 0) {
                Ok(path) => Phase::Manual(path),
                Err(_) => Phase::Failed(Failure::Save),
            }
        }
        Ok(update) => match app_install::prepare(update, &root, || writer.strong_count() == 0) {
            Ok(prepared) => Phase::Ready(prepared),
            Err(_) => Phase::Failed(Failure::Install),
        },
    }
}

pub(super) fn manual_update_note() -> &'static str {
    t("On Windows, JetClash verifies the ZIP and saves it to Downloads for manual installation.")
}

fn ready_label() -> &'static str {
    if cfg!(windows) {
        t("ZIP verified. Turn off TUN and quit JetClash before installing manually.")
    } else {
        t("Ready to install")
    }
}

impl JetClash {
    fn download_app(&mut self, cx: &mut Context<Self>) {
        if !self.showing_about() || self.app_transfer.active() || !self.app_transfer.supported {
            return;
        }
        let Some(offer) = self.app_update.offer().cloned() else {
            return;
        };
        #[cfg(all(debug_assertions, feature = "ui-driver"))]
        if driven() {
            self.preview_download(cx);
            return;
        }
        if cfg!(test) || driven() || !offer.can_install() {
            return;
        }
        let proxy = self
            .core
            .usable_port()
            .map(|port| format!("http://127.0.0.1:{port}"));
        let root = self.root.clone();
        let writer = self.app_transfer.begin();
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let phase = prepare(offer, proxy, root, &writer);
            (writer, phase)
        });
        cx.spawn(async move |view, cx| {
            let (writer, phase) = task.await;
            let _ = view.update(cx, |this, cx| {
                this.app_transfer.complete(&writer, phase);
                cx.notify();
            });
        })
        .detach();
    }

    fn install_app(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if !matches!(self.app_transfer.phase, Phase::Ready(_)) || self.app_transfer.stopping() {
            return;
        }
        if !self.modal() {
            self.about(w, cx);
        }
        if !self.can_install_update(w) {
            let message = if self.core.tun || self.core.tun_unknown || self.state.network.tun {
                t("Turn off TUN before installing the update.")
            } else {
                t("JetClash can’t restart safely yet. Finish pending tasks and try again.")
            };
            return self.notify(message.into(), true, cx);
        }
        if let Phase::Ready(prepared) = &mut self.app_transfer.phase
            && !prepared.is_alive()
        {
            self.app_transfer.phase = Phase::Failed(Failure::Install);
            self.app_transfer.dismissed = false;
            cx.notify();
            return;
        }
        let lease = Arc::new(());
        if let Some(ticket) = self.dispatch(Command::StopForUpdate(Arc::downgrade(&lease)), cx) {
            self.app_transfer.handoff = Some(Handoff {
                ticket,
                _lease: lease,
                running: self.core.running,
                system: self.core.system,
            });
        }
    }

    pub(super) fn finish_app_install(
        &mut self,
        ticket: u64,
        success: bool,
        w: &Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(handoff) = self.app_transfer.handoff.take_if(|h| h.ticket == ticket) else {
            return false;
        };
        if success && !self.core.running && !self.core.system && self.can_install_update(w) {
            if let Phase::Ready(prepared) = std::mem::take(&mut self.app_transfer.phase)
                && prepared.launch().is_ok()
            {
                self.app_transfer.handoff = Some(handoff);
                cx.quit();
                return true;
            }
            self.app_transfer.phase = Phase::Failed(Failure::Install);
            self.app_transfer.dismissed = false;
            cx.notify();
        } else {
            self.notify(
                t("JetClash can’t restart safely yet. Finish pending tasks and try again.").into(),
                true,
                cx,
            );
        }
        if success && let Some(resume) = handoff.resume(&self.core, self.state.network.tun) {
            self.dispatch(resume, cx);
        }
        true
    }

    fn update_action(&self, p: Palette, cx: &Context<Self>) -> Button {
        if cfg!(windows) {
            return action(
                "show-app-zip",
                t("Show in folder"),
                Some(Icon::External),
                true,
                p,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                if let Phase::Manual(path) = &this.app_transfer.phase {
                    cx.reveal_path(path);
                }
            }));
        }
        action(
            "install-app",
            t("Install and restart"),
            Some(Icon::Refresh),
            true,
            p,
        )
        .on_click(cx.listener(|this, _, w, cx| this.install_app(w, cx)))
    }

    pub(super) fn transfer_panel(&self, p: Palette, cx: &Context<Self>) -> Div {
        let transfer = &self.app_transfer;
        let panel = col().gap(px(10.)).pb(px(14.)).flex_shrink_0().min_w_0();
        let details = |value, color| {
            text(value, 13., color)
                .whitespace_normal()
                .when(i18n::rtl(), |s| s.text_right())
        };
        if !transfer.supported {
            return panel.child(details(
                t("Use the release page to update this installation."),
                p.dim,
            ));
        }
        if transfer.stopping() {
            return panel.child(details(t("Restarting JetClash…"), p.dim));
        }
        let controls = row()
            .gap(px(8.))
            .flex_wrap()
            .when(i18n::rtl(), |s| s.flex_row_reverse());
        match transfer.phase {
            Phase::Downloading(_) => {
                let progress = transfer.progress;
                panel
                    .child(details(progress.label(), p.dim))
                    .child(progress_bar(progress.received, progress.total, p))
                    .child(
                        controls
                            .child(
                                action(
                                    "background-app",
                                    t("Download in background"),
                                    Some(Icon::Tray),
                                    false,
                                    p,
                                )
                                .on_click(cx.listener(
                                    |this, _, w, cx| {
                                        this.app_transfer.dismissed = false;
                                        this.close_dialog(w, cx);
                                    },
                                )),
                            )
                            .child(link("cancel-app", t("Cancel download"), p).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.app_transfer.cancel();
                                    cx.notify();
                                }),
                            )),
                    )
            }
            Phase::Idle | Phase::Failed(_) => {
                let retry = matches!(transfer.phase, Phase::Failed(_));
                panel
                    .when(cfg!(windows), |s| {
                        s.child(details(manual_update_note(), p.dim))
                    })
                    .when(retry, |s| {
                        if let Phase::Failed(reason) = transfer.phase {
                            s.child(details(reason.message(), p.red))
                        } else {
                            s
                        }
                    })
                    .child(
                        controls.child(
                            action(
                                "download-app",
                                if retry {
                                    t("Retry")
                                } else {
                                    t("Download update")
                                },
                                Some(Icon::Download),
                                true,
                                p,
                            )
                            .on_click(cx.listener(|this, _, _, cx| this.download_app(cx))),
                        ),
                    )
            }
            _ => panel.child(
                controls
                    .child(icon(Icon::CheckCircle, 18., p.green))
                    .child(details(ready_label(), p.ink))
                    .child(spacer())
                    .child(
                        if cfg!(windows) {
                            tool("discard-app", t("Dismiss"), Icon::X, p)
                        } else {
                            tool("discard-app", t("Discard download"), Icon::Trash, p)
                        }
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.app_transfer.discard();
                            cx.notify();
                        })),
                    )
                    .child(self.update_action(p, cx)),
            ),
        }
    }

    pub(super) fn transfer_notice(&self, p: Palette, cx: &Context<Self>) -> Option<Div> {
        let transfer = &self.app_transfer;
        if self.modal() || transfer.dismissed || transfer.stopping() || self.suspended {
            return None;
        }
        let version = self.app_update.offer()?.tag();
        let (glyph, tint, label) = match transfer.phase {
            Phase::Idle => return None,
            Phase::Downloading(_) => (Icon::Download, p.blue, transfer.progress.label()),
            Phase::Failed(reason) => (Icon::Warning, p.red, reason.message()),
            _ => (Icon::CheckCircle, p.green, ready_label()),
        };
        let label = format!("JetClash {version} · {label}");
        let body = col()
            .flex_1()
            .min_w_0()
            .gap(px(5.))
            .when(i18n::rtl(), |s| s.text_right())
            .child(text(label.clone(), 14., p.ink).whitespace_normal());
        let mut card = shell::notice_card(p)
            .w(px(485.))
            .child(icon(glyph, 18., tint));
        card = match transfer.phase {
            Phase::Downloading(_) => {
                let Progress { received, total } = transfer.progress;
                card.child(
                    p.hit("show-app-download", label)
                        .flex_1()
                        .min_w_0()
                        .child(body.child(progress_bar(received, total, p)))
                        .on_click(cx.listener(|this, _, w, cx| this.about(w, cx))),
                )
                .child(
                    tool("cancel-app", t("Cancel download"), Icon::Stop, p).on_click(cx.listener(
                        |this, _, _, cx| {
                            this.app_transfer.cancel();
                            cx.notify();
                        },
                    )),
                )
            }
            Phase::Failed(_) => card.child(body).child(
                link("show-app-error", t("View release"), p)
                    .on_click(cx.listener(|this, _, w, cx| this.about(w, cx))),
            ),
            _ => card.child(body).child(self.update_action(p, cx)),
        };
        Some(card.child(
            tool("dismiss-app", t("Dismiss"), Icon::X, p).on_click(cx.listener(
                |this, _, w, cx| {
                    this.app_transfer.dismissed = true;
                    this.focus.focus(w, cx);
                    cx.notify();
                },
            )),
        ))
    }
}

pub(super) fn progress_bar(received: u64, total: u64, p: Palette) -> Div {
    let percent = Progress { received, total }.percent();
    let amounts = format!("{} / {}", bytes(received), bytes(total));
    let ratio = (received as f32 / total.max(1) as f32).clamp(0., 1.);
    col()
        .gap(px(5.))
        .flex_shrink_0()
        .min_w_0()
        .child(
            row()
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .child(text(amounts.clone(), 13., p.dim))
                .child(spacer())
                .child(strong(format!("{percent}%"), 13., p.blue)),
        )
        .child(
            row()
                .id("download-progress")
                .test_support()
                .role(Role::Status)
                .aria_label(format!("{percent}% · {amounts}"))
                .h(px(5.))
                .rounded(px(p.radius.pill))
                .overflow_hidden()
                .bg(p.surface_alt)
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .child(
                    div()
                        .h_full()
                        .w(relative(ratio))
                        .rounded(px(p.radius.pill))
                        .bg(p.primary),
                ),
        )
}

// No download, process launch, writes or network activity in a driven window.
#[cfg(all(debug_assertions, feature = "ui-driver"))]
pub(super) fn preview_release() -> std::result::Result<app::Release, app::CheckError> {
    app::check_metadata(
        env!("CARGO_PKG_VERSION"),
        br#"{"id":1503425207,"full_name":"ultimatevegance/jetclash","private":false,"owner":{"id":9568495}}"#,
        br#"{"tag_name":"v1.0.6","html_url":"https://github.com/ultimatevegance/jetclash/releases/tag/v1.0.6","draft":false,"prerelease":false}"#,
    )
}

#[cfg(all(debug_assertions, feature = "ui-driver"))]
impl JetClash {
    fn preview_download(&mut self, cx: &mut Context<Self>) {
        let writer = self.app_transfer.begin();
        cx.spawn(async move |view, cx| {
            for percent in 1..=100 {
                if !report(&writer, percent * 512 * 1024, 50 * 1024 * 1024) {
                    return;
                }
                cx.background_executor()
                    .timer(Duration::from_millis(80))
                    .await;
            }
            let _ = view.update(cx, |this, cx| {
                this.app_transfer.complete(&writer, Phase::PreviewReady);
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Arc, Command, CoreStatus, Failure, Handoff, PathBuf, Phase, Progress, Transfer, report,
    };

    fn handoff(running: bool, system: bool) -> Handoff {
        Handoff {
            ticket: 1,
            _lease: Arc::new(()),
            running,
            system,
        }
    }

    #[test]
    fn aborted_install_releases_lease_and_restores_only_what_it_stopped() {
        let stopped = CoreStatus::default();
        let h = handoff(true, true);
        let worker = Arc::downgrade(&h._lease);
        assert!(matches!(
            h.resume(&stopped, false),
            Some(Command::System(true))
        ));
        assert!(worker.upgrade().is_none());
        assert!(matches!(
            handoff(true, false).resume(&stopped, false),
            Some(Command::Start)
        ));
        assert!(handoff(false, false).resume(&stopped, false).is_none());
        assert!(handoff(true, true).resume(&stopped, true).is_none());
        for core in [
            CoreStatus {
                running: true,
                ..Default::default()
            },
            CoreStatus {
                system: true,
                ..Default::default()
            },
            CoreStatus {
                recovery: true,
                ..Default::default()
            },
            CoreStatus {
                tun_unknown: true,
                ..Default::default()
            },
            CoreStatus {
                control_unavailable: true,
                ..Default::default()
            },
        ] {
            assert!(handoff(true, true).resume(&core, false).is_none());
        }
    }

    #[cfg(all(debug_assertions, feature = "ui-driver"))]
    #[test]
    fn a_ready_download_can_be_discarded_only_before_handoff() {
        let mut t = Transfer {
            phase: Phase::PreviewReady,
            handoff: Some(handoff(false, false)),
            ..Default::default()
        };
        t.discard();
        assert!(t.active());
        t.handoff = None;
        t.discard();
        assert!(!t.active());
    }

    #[test]
    fn progress_never_rounds_an_unverified_download_up_to_complete() {
        let mut p = Progress::default();
        assert_eq!(p.percent(), 0);
        p.total = 100_000_000;
        p.received = p.total - 1;
        assert_eq!(p.percent(), 99);
        p.received += 1;
        assert_eq!(p.percent(), 100);
    }

    #[test]
    fn cancellation_and_immediate_retry_ignore_a_late_failure() {
        let mut t = Transfer::default();
        let old = t.begin();
        assert!(report(&old, 5, 10));
        assert!(t.refresh());
        assert_eq!(t.progress.percent(), 50);
        t.cancel();
        assert!(!report(&old, 6, 10));
        let next = t.begin();
        t.complete(&old, Phase::Failed(Failure::Network));
        assert!(t.active());
        assert!(report(&next, 2, 10));
        assert!(t.refresh());
        assert_eq!(t.progress.percent(), 20);
        assert!(!t.refresh());
    }

    #[test]
    fn dismissing_progress_does_not_cancel_and_completion_reshows_the_notice() {
        let mut t = Transfer::default();
        let writer = t.begin();
        t.dismissed = true;
        assert!(report(&writer, 3, 4));
        assert!(t.refresh());
        assert!(t.dismissed);
        t.complete(&writer, Phase::Failed(Failure::Verification));
        assert!(!t.dismissed);
        assert!(!t.active());
        assert!(!t.blocks_restart());
        assert!(!t.stopping());
        assert!(!report(&writer, 4, 4));
    }

    #[test]
    fn manual_zip_stays_active_in_about_without_blocking_app_restart() {
        let mut t = Transfer::default();
        assert!(!t.blocks_restart());
        let writer = t.begin();
        assert!(t.blocks_restart());
        t.complete(
            &writer,
            Phase::Manual(PathBuf::from("JetClash-v1.0.4-windows-x86_64.zip")),
        );
        assert!(t.active());
        assert!(!t.blocks_restart());
    }
}
