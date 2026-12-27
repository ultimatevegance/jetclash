//! A rejected window task has no close event. Quit through GPUI so the
//! single-instance server and Worker still get their normal shutdown hooks.
use gpui::{App, AsyncApp, Task};
use std::{cell::Cell, io::Write, process::ExitCode, rc::Rc};

#[derive(Clone, Default)]
pub(crate) struct Startup(Rc<Cell<Option<Failure>>>);

// GUI processes may have no stderr on Windows. Keep window failures distinct
// from service status codes, and never print the platform's error chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Setup = 19,
    Window = 20,
    Display = 21,
    DirectX = 22,
    DirectComposition = 23,
    DirectManipulation = 24,
    Headless = 25,
    DragDrop = 26,
}

impl Failure {
    fn classify(error: &anyhow::Error) -> Self {
        // GPUI's errors are contextual strings. Classification is diagnostic
        // only: every rejected window, including an unknown error, must quit.
        let mut failure = Self::Window;
        for cause in error.chain() {
            match cause.to_string().as_str() {
                "failed to find any monitor" => return Self::Display,
                "Creating DirectX renderer" => failure = Self::DirectX,
                "Creating DirectComposition" | "Setting swap chain for DirectComposition" => {
                    return Self::DirectComposition;
                }
                "initializing Direct Manipulation" => return Self::DirectManipulation,
                "cannot open windows while headless" => return Self::Headless,
                "Windows drag-and-drop helper is unavailable"
                | "unable to register drag-drop event" => {
                    return Self::DragDrop;
                }
                _ => {}
            }
        }
        failure
    }

    fn quit(self, cx: &mut AsyncApp) {
        let _ = writeln!(std::io::stderr().lock(), "JetClash window: {self:?}");
        #[cfg(target_os = "macos")]
        {
            // AppKit's terminate: exits with zero without returning to main.
            // Run GPUI's quit observers first, including the Worker and bridge,
            // then report the failed launch to our caller.
            cx.update(App::shutdown);
            std::process::exit(self as i32);
        }
        #[cfg(not(target_os = "macos"))]
        cx.update(|cx| cx.quit());
    }
}

impl Startup {
    pub(crate) fn setup_failed(&self, cx: &mut App) {
        self.0.set(Some(Failure::Setup));
        cx.quit();
    }

    pub(crate) fn watch<T: 'static>(self, opening: Task<anyhow::Result<T>>, cx: &mut App) {
        self.watch_main(opening, None, cx);
    }

    pub(crate) fn watch_main<T: 'static>(
        self,
        opening: Task<anyhow::Result<T>>,
        relaunch: Option<crate::app_install::Relaunch>,
        cx: &mut App,
    ) {
        cx.spawn(async move |cx| {
            if self.complete(opening.await, |failure| failure.quit(cx))
                && let Some(relaunch) = relaunch
            {
                relaunch.ready();
            }
        })
        .detach();
    }

    fn complete<T>(&self, result: anyhow::Result<T>, quit: impl FnOnce(Failure)) -> bool {
        if let Err(error) = result {
            let failure = Failure::classify(&error);
            self.0.set(Some(failure));
            quit(failure);
            return false;
        }
        true
    }

    pub(crate) fn exit_code(&self) -> ExitCode {
        if let Some(failure) = self.0.get() {
            (failure as u8).into()
        } else {
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_failed_window_requests_shutdown_and_sets_the_exit_status_first() {
        let status = Startup::default();
        let startup = status.clone();
        assert!(startup.complete(Ok(()), |_| panic!("unexpected shutdown")));
        assert_eq!(status.exit_code(), ExitCode::SUCCESS);
        let mut quit = false;
        assert!(
            !startup.complete::<()>(Err(anyhow::anyhow!("unknown")), |failure| {
                assert_eq!(failure, Failure::Window);
                assert_eq!(status.0.get(), Some(Failure::Window));
                assert_eq!(status.exit_code(), ExitCode::from(20));
                quit = true;
            })
        );
        assert!(quit);
    }

    #[test]
    fn only_fixed_window_diagnostics_escape_the_platform_error() {
        for (context, expected) in [
            ("failed to find any monitor", Failure::Display),
            ("Creating DirectX renderer", Failure::DirectX),
            ("cannot open windows while headless", Failure::Headless),
            ("unable to register drag-drop event", Failure::DragDrop),
            (
                "Windows drag-and-drop helper is unavailable",
                Failure::DragDrop,
            ),
            (
                "initializing Direct Manipulation",
                Failure::DirectManipulation,
            ),
            ("unknown platform details", Failure::Window),
        ] {
            let error = anyhow::anyhow!("private").context(context);
            assert_eq!(Failure::classify(&error), expected);
        }
        let nested = anyhow::anyhow!("private")
            .context("Creating DirectComposition")
            .context("Creating DirectX renderer");
        assert_eq!(Failure::classify(&nested), Failure::DirectComposition);
    }
}
