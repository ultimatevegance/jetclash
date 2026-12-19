//! Local approval is separate from preferences, backups, imports and IPC.
use super::*;
use jetclash::runtime::startup::{self, Candidate};
use std::{
    cell::RefCell,
    sync::{
        Weak,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};

struct Work {
    cancelled: AtomicBool,
    // Disconnect only when shutdown and every active operation drop their Arc.
    _done: mpsc::Sender<()>,
}

pub(crate) struct Launch(Weak<Work>);

pub(crate) struct Shutdown {
    work: RefCell<Option<Arc<Work>>>,
    done: mpsc::Receiver<()>,
}

pub(crate) fn prepare() -> (Launch, Shutdown) {
    let (tx, rx) = mpsc::channel();
    let work = Arc::new(Work {
        cancelled: AtomicBool::new(false),
        _done: tx,
    });
    (
        Launch(Arc::downgrade(&work)),
        Shutdown {
            work: RefCell::new(Some(work)),
            done: rx,
        },
    )
}

impl Shutdown {
    pub(crate) fn cancel(&self) {
        if !self.cancel_and_wait(Duration::from_secs(1)) {
            eprintln!("Startup shutdown timed out; cleanup may still be pending.");
        }
    }

    fn cancel_and_wait(&self, timeout: Duration) -> bool {
        if let Some(work) = self.work.take() {
            work.cancelled.store(true, Ordering::Release);
        }
        match self.done.recv_timeout(timeout) {
            Err(mpsc::RecvTimeoutError::Disconnected) => true,
            Err(mpsc::RecvTimeoutError::Timeout) => false,
            Ok(()) => unreachable!("completion uses channel disconnection"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, Ordering, prepare};

    #[test]
    fn shutdown_tracks_all_authorization_work() {
        let (launch, shutdown) = prepare();
        let startup = launch.0.upgrade().unwrap();
        let edit = launch.0.upgrade().unwrap();
        assert!(!shutdown.cancel_and_wait(Duration::ZERO));
        assert!(startup.cancelled.load(Ordering::Acquire));
        drop(startup);
        assert!(!shutdown.cancel_and_wait(Duration::ZERO));
        drop(edit);
        assert!(shutdown.cancel_and_wait(Duration::ZERO));
        assert!(launch.0.upgrade().is_none());
    }
}

#[derive(Default)]
pub(super) struct Script {
    work: Weak<Work>,
    pub(super) busy: bool,
    approved: Option<Candidate>,
    unknown: bool,
}

impl Script {
    pub(super) fn label(&self) -> String {
        if self.busy {
            return t("处理中…", "Applying…").into();
        }
        if self.unknown {
            return t("无法读取授权", "Permission unavailable").into();
        }
        if let Some(file) = self.approved.as_ref().and_then(|s| s.path.file_name()) {
            return file.to_string_lossy().into_owned();
        }
        if cfg!(windows) { ".ps1 / .bat" } else { ".sh" }.to_owned()
    }

    pub(super) fn can_revoke(&self) -> bool {
        !self.busy && (self.approved.is_some() || self.unknown)
    }
}

fn message(error: &anyhow::Error) -> &'static str {
    match error.to_string().as_str() {
        "Unsupported startup script" => t(
            "请选择支持的脚本格式。",
            "Choose a supported script format.",
        ),
        "Unsafe startup privileges" => t(
            "请使用普通账户设置启动脚本。",
            "Use a standard account to configure a startup script.",
        ),
        "Unsafe startup storage" => t(
            "无法安全访问本机授权目录。",
            "Cannot safely access the local permissions folder.",
        ),
        "Unsafe startup script" => t(
            "请在应用数据目录外选择本人拥有且其他用户不可写入的本地脚本。",
            "Choose a local script outside the app data folder that you own and other users cannot modify.",
        ),
        "Reselect startup script" => t(
            "启动脚本已更改或不可用，请重新选择。",
            "The startup script changed or is unavailable. Choose it again.",
        ),
        _ => t(
            "启动脚本运行失败或超时。",
            "The startup script failed or timed out.",
        ),
    }
}

impl JetClash {
    fn script_work(&self) -> Option<Arc<Work>> {
        if cfg!(test) || driven() || self.script.busy {
            return None;
        }
        self.script
            .work
            .upgrade()
            .filter(|work| !work.cancelled.load(Ordering::Acquire))
    }

    pub(super) fn can_edit_script(&self) -> bool {
        self.script_work().is_some()
    }

    /// Called only by the primary window, after setup and lock acquisition.
    pub(super) fn start_script(&mut self, launch: Launch, cx: &mut Context<Self>) {
        self.script.work = launch.0;
        let Some(work) = self.script_work() else {
            return;
        };
        let root = self.root.clone();
        let (tx, rx) = async_channel::bounded(1);
        self.script.busy = true;
        let launched = std::thread::Builder::new()
            .name("jetclash-startup".into())
            .spawn(move || {
                let outcome = startup::run_once(&root, &work.cancelled);
                if !work.cancelled.load(Ordering::Acquire) {
                    let status = startup::status(&root, &work.cancelled);
                    let _ = tx.try_send((outcome, status));
                }
            });
        if launched.is_err() {
            self.script.busy = false;
            self.script.unknown = true;
            self.notify(
                t("无法启动脚本任务。", "Couldn’t start the script task.").into(),
                true,
                cx,
            );
            return;
        }
        cx.spawn(async move |view, cx| {
            let response = rx.recv().await;
            let _ = view.update(cx, |app, cx| {
                app.script.busy = false;
                if let Ok((outcome, status)) = response {
                    app.script.unknown = status.is_err();
                    if let Some(error) = outcome.err().as_ref().or_else(|| status.as_ref().err()) {
                        app.notify(message(error).into(), true, cx);
                    }
                    app.script.approved = status.ok().flatten();
                } else {
                    app.script.unknown = true;
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn choose_script(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if !self.can_edit_script() || self.modal() {
            return;
        }
        self.choose_file(false, w, cx, |app, path, w, cx| {
            if app.modal() || app.page != Watch::Settings {
                return;
            }
            let Some(work) = app.script_work() else {
                return;
            };
            app.script.busy = true;
            cx.notify();
            let inspection = cx
                .background_executor()
                .spawn(async move { startup::inspect(&path, &work.cancelled) });
            cx.spawn_in(w, async move |view, cx| {
                let inspected = inspection.await;
                let _ = view.update_in(cx, |app, w, cx| {
                    app.script.busy = false;
                    cx.notify();
                    if app.can_edit_script() && !app.modal() && app.page == Watch::Settings {
                        match inspected {
                            Ok(file) => app.confirm_script(Some(file), w, cx),
                            Err(err) => app.notify(message(&err).into(), true, cx),
                        }
                    }
                });
            })
            .detach();
        });
    }

    /// Consume the exact candidate rendered in the explicit confirmation.
    pub(super) fn save_script(&mut self, candidate: Option<Candidate>, cx: &mut Context<Self>) {
        let Some(work) = self.script_work() else {
            return;
        };
        self.script.busy = true;
        let root = self.root.clone();
        cx.notify();
        let operation = cx.background_executor().spawn(async move {
            match candidate {
                Some(file) => startup::register(&root, &file, &work.cancelled).map(|()| Some(file)),
                None => startup::forget(&root, &work.cancelled).map(|()| None),
            }
        });
        cx.spawn(async move |view, cx| {
            let result = operation.await;
            let _ = view.update(cx, |app, cx| {
                app.script.busy = false;
                match result {
                    Ok(approved) => {
                        let notice = if approved.is_some() {
                            t(
                                "启动脚本将在下次启动时生效。",
                                "The script will run on the next launch.",
                            )
                        } else {
                            t("已撤销脚本授权。", "Script permission revoked.")
                        };
                        app.script.approved = approved;
                        app.script.unknown = false;
                        app.notify(notice.into(), false, cx);
                    }
                    Err(err) => app.notify(message(&err).into(), true, cx),
                }
                cx.notify();
            });
        })
        .detach();
    }
}
