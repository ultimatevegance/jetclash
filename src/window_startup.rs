//! A rejected window task has no close event. Quit through GPUI so the
//! single-instance server and Worker still get their normal shutdown hooks.
use gpui::{App, Task};
use std::{cell::Cell, io::Write, process::ExitCode, rc::Rc};

#[derive(Clone, Default)]
pub(crate) struct Startup(Rc<Cell<Option<Failure>>>);

// GUI processes may have no stderr on Windows. Keep window failures distinct
// from service status codes, and never print the platform's error chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Window = 20,
    Display = 21,
    DirectX = 22,
    DirectComposition = 23,
    DirectManipulation = 24,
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
                _ => {}
            }
        }
        failure
    }
}

impl Startup {
    pub(crate) fn watch<T: 'static>(self, opening: Task<anyhow::Result<T>>, cx: &mut App) {
        cx.spawn(async move |cx| {
            self.complete(opening.await, || cx.update(|cx| cx.quit()));
        })
        .detach();
    }

    fn complete<T>(&self, result: anyhow::Result<T>, quit: impl FnOnce()) {
        if let Err(error) = result {
            self.0.set(Some(Failure::classify(&error)));
            quit();
        }
    }

    pub(crate) fn exit_code(&self) -> ExitCode {
        if let Some(failure) = self.0.get() {
            let _ = writeln!(std::io::stderr().lock(), "JetClash window: {failure:?}");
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
        startup.complete(Ok(()), || panic!("unexpected shutdown"));
        assert_eq!(status.exit_code(), ExitCode::SUCCESS);
        let mut quit = false;
        startup.complete::<()>(Err(anyhow::anyhow!("unknown")), || {
            assert_eq!(status.0.get(), Some(Failure::Window));
            quit = true;
        });
        assert!(quit);
    }

    #[test]
    fn only_fixed_window_diagnostics_escape_the_platform_error() {
        for (context, expected) in [
            ("failed to find any monitor", Failure::Display),
            ("Creating DirectX renderer", Failure::DirectX),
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
