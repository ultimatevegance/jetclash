#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[cfg(any(target_os = "macos", windows))]
mod tun_status;
mod ui;
mod verify_install;
mod window_startup;

use gpui::{prelude::*, *};
use jetclash::{
    bridge,
    data::{self, Store},
    worker::Worker,
};
use std::{borrow::Cow, cell::Cell, path::Path, rc::Rc, sync::Arc};

struct Assets;
impl AssetSource for Assets {
    fn load(&self, name: &str) -> Result<Option<Cow<'static, [u8]>>> {
        let path = if name == "icons/x.svg" {
            ui::icons::Icon::X.path()
        } else {
            name
        };
        match ui::icons::load(path) {
            Some(bytes) => Ok(Some(Cow::Borrowed(bytes))),
            None => gpui_kit::assets::Assets.load(name),
        }
    }
    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        gpui_kit::assets::Assets.list(path)
    }
}

fn window_size(file: &Path, cx: &App) -> Size<Pixels> {
    let (width, height) = data::read_limited(file, 64)
        .ok()
        .and_then(|s| serde_json::from_slice::<(u32, u32)>(&s).ok())
        .unwrap_or((1120, 742));
    let available = cx
        .primary_display()
        .map(|d| d.bounds().size)
        .unwrap_or_else(|| size(px(1440.), px(900.)));
    let fit = |n: u32, limit: Pixels, min: f32| {
        px((n as f32).min(f32::from(limit) - 64.).clamp(min, 8192.))
    };
    size(
        fit(width, available.width, 820.),
        fit(height, available.height, 560.),
    )
}

fn main() -> anyhow::Result<std::process::ExitCode> {
    #[cfg(any(target_os = "macos", windows))]
    if let Some(code) = tun_status::dispatch()? {
        return Ok(code);
    }
    let startup = window_startup::Startup::default();
    run(startup.clone())?;
    Ok(startup.exit_code())
}

fn run(startup: window_startup::Startup) -> anyhow::Result<()> {
    if verify_install::dispatch()? {
        return Ok(());
    }
    if jetclash::watchdog::dispatch()? {
        return Ok(());
    }
    // The headless package probe above uses a fixed synthetic profile. Never
    // open the actual data store or forward an import from an elevated launch.
    if jetclash::runtime::startup::require_desktop_user().is_err() {
        let reason = "请以普通用户身份打开 JetClash。TUN 服务会单独请求管理员授权。 · Open JetClash as a standard user. The TUN service requests administrator approval separately.";
        let (zh, en) = reason.split_once(" · ").unwrap_or((reason, reason));
        let message = jetclash_i18n::resolve("", sys_locale::get_locales()).text(zh, en);
        #[cfg(windows)]
        {
            use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
            let text: Vec<_> = message.encode_utf16().chain([0]).collect();
            let title: Vec<_> = "JetClash".encode_utf16().chain([0]).collect();
            // SAFETY: both nul-terminated UTF-16 buffers live until the call returns.
            unsafe {
                MessageBoxW(
                    std::ptr::null_mut(),
                    text.as_ptr(),
                    title.as_ptr(),
                    MB_OK | MB_ICONERROR,
                );
            }
        }
        anyhow::bail!("{message}");
    }
    let initial = bridge::arguments()?;
    let root = Store::location()?;
    let session = Store::open(root.clone());
    if let Err(err) = &session
        && matches!(
            err.downcast_ref::<std::fs::TryLockError>(),
            Some(std::fs::TryLockError::WouldBlock)
        )
    {
        return bridge::forward(&root, &initial);
    }
    let app = gpui_kit::application().with_assets(Assets);
    #[cfg(target_os = "macos")]
    app.on_open_urls(bridge::opened).on_reopen(|cx| {
        if let Some(handle) = cx.windows().first().copied() {
            let _ = handle.update(cx, |_, window, cx| ui::show_window(window, cx));
        }
    });
    app.run(move |cx| {
        gpui_kit::init(cx);
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        let setup = session.and_then(|(store, state)| {
            let server = bridge::Server::bind(&root)?;
            let state = Arc::new(state);
            let worker = Worker::spawn(store, state.clone())?;
            Ok((state, server, worker))
        });
        let (state, server, (client, events, mut shutdown)) = match setup {
            Ok(ready) => ready,
            Err(err) => return ui::problem(root, err, startup, cx),
        };
        let mut server = Some(server);
        let (launch, scripts) = ui::startup::prepare();
        ui::install(&state.preferences, cx);
        let file = root.join("window.json");
        let bounds = Bounds::centered(None, window_size(&file, cx), cx);
        // A failed window creation must not replace the last saved geometry.
        let last_size = Rc::new(Cell::new(None::<Size<Pixels>>));
        let saved = last_size.clone();
        cx.on_app_quit(move |_| {
            scripts.cancel();
            drop(server.take());
            if let Some(size) = saved.get()
                && let Ok(data) = serde_json::to_vec(&(
                    f32::from(size.width) as u32,
                    f32::from(size.height) as u32,
                ))
            {
                let _ = data::atomic_write(&file, &data);
            }
            shutdown.stop();
            async {}
        })
        .detach();
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(820.), px(560.))),
            window_background: ui::theme::background(&state.preferences),
            app_owns_titlebar_drag: cfg!(target_os = "macos"),
            titlebar: Some(TitlebarOptions {
                title: Some("JetClash".into()),
                appears_transparent: cfg!(target_os = "macos"),
                traffic_light_position: Some(point(px(20.), px(19.))),
            }),
            app_id: Some("app.justus.JetClash".into()),
            focus: !ui::driven(),
            ..Default::default()
        };
        let activate = !state.preferences.silent || !initial.is_empty();
        let opening = gpui_kit::open_window(options, cx, move |window, cx| {
            last_size.set(Some(bounds.size));
            cx.new(|cx| {
                cx.observe_window_bounds(window, move |_, w, _| {
                    if let WindowBounds::Windowed(bounds) = w.window_bounds() {
                        last_size.set(Some(bounds.size));
                    }
                })
                .detach();
                ui::JetClash::new(
                    ui::Session {
                        state,
                        root,
                        client,
                        events,
                        initial,
                        launch,
                    },
                    window,
                    cx,
                )
            })
        });
        startup.watch(opening, cx);
        if activate && !ui::driven() {
            cx.activate(true);
        }
    });
    Ok(())
}
