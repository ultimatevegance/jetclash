#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[macro_use]
extern crate jetclash_i18n;

mod app_install;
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

const DEFAULT_WIDTH: u32 = 1120;
const DEFAULT_HEIGHT: u32 = 742;
const MIN_WIDTH: f32 = 820.;
const MIN_HEIGHT: f32 = 560.;
const MAX_DIMENSION: f32 = 8192.;
const MIN_OVERLAP_WIDTH: f32 = 120.;
const MIN_OVERLAP_HEIGHT: f32 = 80.;
const DISPLAY_MARGIN: f32 = 64.;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct WindowGeometry {
    width: u32,
    height: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    x: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    y: Option<i32>,
}

impl Default for WindowGeometry {
    fn default() -> Self {
        Self {
            width: DEFAULT_WIDTH,
            height: DEFAULT_HEIGHT,
            x: None,
            y: None,
        }
    }
}

impl WindowGeometry {
    fn from_bounds(bounds: Bounds<Pixels>) -> Self {
        let to_u32 = |v: Pixels| f32::from(v).round().clamp(0., u32::MAX as f32) as u32;
        let to_i32 =
            |v: Pixels| f32::from(v).round().clamp(i32::MIN as f32, i32::MAX as f32) as i32;
        Self {
            width: to_u32(bounds.size.width),
            height: to_u32(bounds.size.height),
            x: Some(to_i32(bounds.origin.x)),
            y: Some(to_i32(bounds.origin.y)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum WindowPlacement {
    At(Bounds<Pixels>),
    Centered(Size<Pixels>),
}

fn parse_window_geometry(bytes: &[u8]) -> Option<WindowGeometry> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    match value {
        serde_json::Value::Object(_) => serde_json::from_value(value).ok(),
        serde_json::Value::Array(_) => {
            let (width, height) = serde_json::from_value::<(u32, u32)>(value).ok()?;
            Some(WindowGeometry {
                width,
                height,
                x: None,
                y: None,
            })
        }
        _ => None,
    }
}

fn fit_window_size(geometry: WindowGeometry, display_size: Size<Pixels>) -> Size<Pixels> {
    let fit = |n: u32, limit: Pixels, min: f32| {
        px((n as f32)
            .min(f32::from(limit) - DISPLAY_MARGIN)
            .clamp(min, MAX_DIMENSION))
    };
    size(
        fit(geometry.width, display_size.width, MIN_WIDTH),
        fit(geometry.height, display_size.height, MIN_HEIGHT),
    )
}

fn resolve_window_placement(
    geometry: WindowGeometry,
    displays: &[Bounds<Pixels>],
    primary: Option<Bounds<Pixels>>,
) -> WindowPlacement {
    let fallback_size = primary
        .map(|d| d.size)
        .unwrap_or_else(|| size(px(1440.), px(900.)));
    if let (Some(x), Some(y)) = (geometry.x, geometry.y) {
        let cand_left = x as f32;
        let cand_top = y as f32;
        let cand_w = (geometry.width as f32).clamp(MIN_WIDTH, MAX_DIMENSION);
        let cand_h = (geometry.height as f32).clamp(MIN_HEIGHT, MAX_DIMENSION);
        let cand_right = cand_left + cand_w;
        let cand_bottom = cand_top + cand_h;
        let best = displays
            .iter()
            .copied()
            .filter_map(|display| {
                let d_left = f32::from(display.origin.x);
                let d_top = f32::from(display.origin.y);
                let d_right = d_left + f32::from(display.size.width);
                let d_bottom = d_top + f32::from(display.size.height);
                let overlap_w = (cand_right.min(d_right) - cand_left.max(d_left)).max(0.);
                let overlap_h = (cand_bottom.min(d_bottom) - cand_top.max(d_top)).max(0.);
                (overlap_w >= MIN_OVERLAP_WIDTH && overlap_h >= MIN_OVERLAP_HEIGHT)
                    .then_some((overlap_w * overlap_h, display))
            })
            .max_by(|(a, _), (b, _)| a.total_cmp(b))
            .map(|(_, display)| display);
        if let Some(display) = best {
            let fitted = fit_window_size(geometry, display.size);
            let d_left = f32::from(display.origin.x);
            let d_top = f32::from(display.origin.y);
            let max_x = d_left + (f32::from(display.size.width) - f32::from(fitted.width)).max(0.);
            let max_y = d_top + (f32::from(display.size.height) - f32::from(fitted.height)).max(0.);
            let origin = point(
                px(cand_left.clamp(d_left, max_x)),
                px(cand_top.clamp(d_top, max_y)),
            );
            return WindowPlacement::At(Bounds::new(origin, fitted));
        }
    }
    WindowPlacement::Centered(fit_window_size(geometry, fallback_size))
}

fn initial_window_bounds(file: &Path, cx: &App) -> Bounds<Pixels> {
    let geometry = data::read_limited(file, 256)
        .ok()
        .and_then(|bytes| parse_window_geometry(&bytes))
        .unwrap_or_default();
    let displays: Vec<_> = cx.displays().into_iter().map(|d| d.bounds()).collect();
    let primary = cx.primary_display().map(|d| d.bounds());
    match resolve_window_placement(geometry, &displays, primary) {
        WindowPlacement::At(bounds) => bounds,
        WindowPlacement::Centered(size) => Bounds::centered(None, size, cx),
    }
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
    let relaunch = app_install::Relaunch::requested();
    if let Err(error) = jetclash::runtime::startup::require_desktop_user() {
        if relaunch {
            return Err(error);
        }
        let reason = msgid!(
            "Open JetClash as a standard user. The TUN service requests administrator approval separately."
        );
        let message = jetclash_i18n::resolve("", sys_locale::get_locales()).tr(reason);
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
    if app_install::dispatch()? {
        return Ok(());
    }
    let relaunch = relaunch.then(app_install::Relaunch::receive).transpose()?;
    let resume = relaunch.as_ref().and_then(|launch| launch.session);
    let initial = if relaunch.is_some() {
        Vec::new()
    } else {
        bridge::arguments()?
    };
    let root = Store::location()?;
    let session = Store::open(root.clone());
    if relaunch.is_none()
        && let Err(err) = &session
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
            let worker = Worker::spawn_with_update(store, state.clone(), resume)?;
            Ok((state, server, worker))
        });
        let (state, server, (client, events, mut shutdown)) = match setup {
            Ok(ready) => ready,
            Err(_) if relaunch.is_some() => return startup.setup_failed(cx),
            Err(err) => return ui::problem(root, err, startup, cx),
        };
        let mut server = Some(server);
        let (launch, scripts) = ui::startup::prepare();
        ui::install(&state.preferences, cx);
        let file = root.join("window.json");
        let bounds = initial_window_bounds(&file, cx);
        // A failed window creation must not replace the last saved geometry.
        let last_bounds = Rc::new(Cell::new(None::<WindowGeometry>));
        let saved = last_bounds.clone();
        cx.on_app_quit(move |_| {
            scripts.cancel();
            drop(server.take());
            if let Some(geometry) = saved.get()
                && let Ok(data) = serde_json::to_vec(&geometry)
            {
                let _ = data::atomic_write(&file, &data);
            }
            shutdown.stop();
            async {}
        })
        .detach();
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(MIN_WIDTH), px(MIN_HEIGHT))),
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
        let activate = resume.is_some() || !state.preferences.silent || !initial.is_empty();
        let opening = gpui_kit::open_window(options, cx, move |window, cx| {
            last_bounds.set(Some(WindowGeometry::from_bounds(bounds)));
            cx.new(|cx| {
                cx.observe_window_bounds(window, move |_, w, _| {
                    if let WindowBounds::Windowed(bounds) = w.window_bounds() {
                        last_bounds.set(Some(WindowGeometry::from_bounds(bounds)));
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
                        resuming_update: resume.is_some(),
                    },
                    window,
                    cx,
                )
            })
        });
        startup.watch_main(opening, relaunch, cx);
        if activate && !ui::driven() {
            cx.activate(true);
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        Bounds, Pixels, WindowGeometry, WindowPlacement, fit_window_size, parse_window_geometry,
        point, px, resolve_window_placement, size,
    };

    fn rect(x: f32, y: f32, w: f32, h: f32) -> Bounds<Pixels> {
        Bounds::new(point(px(x), px(y)), size(px(w), px(h)))
    }

    #[test]
    fn parses_legacy_tuple_and_rejects_malformed_shapes() {
        assert_eq!(
            parse_window_geometry(br#"[1280, 800]"#),
            Some(WindowGeometry {
                width: 1280,
                height: 800,
                x: None,
                y: None,
            })
        );
        for bad in [
            br#"[1280]"#.as_slice(),
            br#"[1280, 800, 1]"#.as_slice(),
            br#"[-1, 800]"#.as_slice(),
            br#"{}"#.as_slice(),
            br#"not json"#.as_slice(),
        ] {
            assert_eq!(parse_window_geometry(bad), None, "input: {bad:?}");
        }
    }

    #[test]
    fn window_geometry_object_round_trips() {
        let with_origin = WindowGeometry {
            width: 1320,
            height: 860,
            x: Some(-1500),
            y: Some(120),
        };
        let encoded = serde_json::to_vec(&with_origin).unwrap();
        assert_eq!(parse_window_geometry(&encoded), Some(with_origin));

        let without_origin = WindowGeometry {
            width: 1120,
            height: 742,
            x: None,
            y: None,
        };
        let encoded = serde_json::to_vec(&without_origin).unwrap();
        let text = String::from_utf8(encoded.clone()).unwrap();
        assert!(!text.contains("\"x\""));
        assert!(!text.contains("\"y\""));
        assert_eq!(parse_window_geometry(&encoded), Some(without_origin));
    }

    #[test]
    fn resolves_connected_monitor_and_falls_back_when_offscreen() {
        let primary = rect(0., 0., 1440., 900.);
        let left_monitor = rect(-1920., 0., 1920., 1080.);
        let displays = [primary, left_monitor];

        // Restores on secondary monitor with negative origin.
        let saved = WindowGeometry {
            width: 1200,
            height: 800,
            x: Some(-1800),
            y: Some(100),
        };
        assert_eq!(
            resolve_window_placement(saved, &displays, Some(primary)),
            WindowPlacement::At(rect(-1800., 100., 1200., 800.))
        );

        // Slightly overhanging window overlapping by >= 120x80 is clamped onto the display.
        let overhang = WindowGeometry {
            width: 1120,
            height: 742,
            x: Some(1300),
            y: Some(800),
        };
        assert_eq!(
            resolve_window_placement(overhang, &displays, Some(primary)),
            WindowPlacement::At(rect(320., 158., 1120., 742.))
        );

        // Overlap strictly below 120x80 falls back to centered.
        let barely = WindowGeometry {
            width: 1120,
            height: 742,
            x: Some(1321),
            y: Some(820),
        };
        assert_eq!(
            resolve_window_placement(barely, &displays, Some(primary)),
            WindowPlacement::Centered(size(px(1120.), px(742.)))
        );

        // Unplugged monitor origin falls back to centered on primary.
        let unplugged = WindowGeometry {
            width: 1000,
            height: 700,
            x: Some(3000),
            y: Some(100),
        };
        assert_eq!(
            resolve_window_placement(unplugged, &[primary], Some(primary)),
            WindowPlacement::Centered(size(px(1000.), px(700.)))
        );

        // Half-present coordinates fall back to centered.
        let partial = WindowGeometry {
            width: 1000,
            height: 700,
            x: Some(100),
            y: None,
        };
        assert_eq!(
            resolve_window_placement(partial, &displays, Some(primary)),
            WindowPlacement::Centered(size(px(1000.), px(700.)))
        );
    }

    #[test]
    fn clamps_window_size_to_bounds() {
        let primary = rect(0., 0., 1440., 900.);
        assert_eq!(
            fit_window_size(
                WindowGeometry {
                    width: 200,
                    height: 150,
                    x: None,
                    y: None,
                },
                primary.size
            ),
            size(px(820.), px(560.))
        );
        assert_eq!(
            fit_window_size(
                WindowGeometry {
                    width: 4000,
                    height: 3000,
                    x: None,
                    y: None,
                },
                primary.size
            ),
            size(px(1376.), px(836.))
        );
        assert_eq!(
            fit_window_size(
                WindowGeometry {
                    width: 10000,
                    height: 10000,
                    x: None,
                    y: None,
                },
                size(px(10000.), px(10000.))
            ),
            size(px(8192.), px(8192.))
        );
        assert_eq!(
            fit_window_size(
                WindowGeometry {
                    width: 1000,
                    height: 700,
                    x: None,
                    y: None,
                },
                size(px(800.), px(500.))
            ),
            size(px(820.), px(560.))
        );
    }
}
