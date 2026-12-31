// SPDX-License-Identifier: GPL-3.0-only
use super::{State, TrayStyle};

/// Use the same RGB value in the settings legend and the native icon.
pub fn tray_mode_color(mode: &str) -> u32 {
    let [r, g, b] = ProxyMode::parse(mode).color();
    u32::from_be_bytes([0, r, g, b])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProxyMode {
    Rule,
    Global,
    Direct,
}

impl ProxyMode {
    fn parse(value: &str) -> Self {
        if value.eq_ignore_ascii_case("global") {
            Self::Global
        } else if value.eq_ignore_ascii_case("direct") {
            Self::Direct
        } else {
            Self::Rule
        }
    }

    /// Distinct high-contrast colors that read cleanly on both dark and light
    /// menu bars and taskbars.
    fn color(self) -> [u8; 3] {
        match self {
            Self::Rule => [48, 156, 255],
            Self::Global => [174, 102, 255],
            Self::Direct => [42, 206, 122],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Routing {
    Stopped,
    Local,
    System,
    Tun,
    Both,
    Warning,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Status {
    pub(super) routing: Routing,
    pub(super) mode: ProxyMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ink {
    Mono,
    Status(TrayStyle),
    Tinted,
    Original,
}

impl TrayStyle {
    /// Optical center of each silhouette, in the 18 pt menu-bar coordinate space.
    /// Keep the indicator clear of faces, wings, tails and the rocket exhaust.
    pub(super) fn dot_center(self) -> (f32, f32) {
        match self {
            Self::FlyCat => (9., 12.75),
            Self::PurpleJet => (9., 8.5),
            Self::PaperPlane => (9.75, 10.75),
            Self::Paw => (9., 12.5),
            Self::Rocket => (9., 7.75),
            Self::Cat => (7.1, 12.75),
        }
    }
}

/// Windows uses the taskbar appearance independently of the app. Keep the
/// contrasting outline, alpha and the status colors intact.
#[cfg(any(windows, test))]
pub(super) fn on_taskbar(mut rgba: Vec<u8>, ink: Ink, dark: bool) -> Vec<u8> {
    if dark && matches!(ink, Ink::Mono | Ink::Status(_)) {
        for pixel in rgba.as_chunks_mut::<4>().0 {
            if pixel[0] == pixel[1] && pixel[1] == pixel[2] {
                let inverse = 255 - pixel[0];
                pixel[..3].fill(inverse);
            }
        }
    }
    rgba
}

impl Status {
    // Work in 18 pt menu-bar coordinates. Use signed distances to keep the
    // edges antialiased over one physical pixel at each platform's resolution.
    pub(super) fn render(self, base: &[u8], edge: u32, ink: Ink) -> Vec<u8> {
        let mut rgba = self.paint(base, edge, ink, cfg!(target_os = "macos"));
        // AppKit supplies foreground contrast for templates. Other desktops
        // have no template API, so outline black artwork for dark taskbars.
        if ink == Ink::Mono && !cfg!(target_os = "macos") {
            outline(&mut rgba, edge as usize);
        }
        rgba
    }

    fn paint(self, base: &[u8], edge: u32, ink: Ink, appkit: bool) -> Vec<u8> {
        let mut rgba = base.to_vec();
        let mono = ink == Ink::Mono;
        let silhouette = ink != Ink::Original;
        if matches!(ink, Ink::Mono | Ink::Status(_)) {
            for pixel in rgba.as_chunks_mut::<4>().0 {
                pixel[..3].fill(0);
            }
            // AppKit tints the glyph separately from the colored marks.
            // Other hosts can put a dark taskbar underneath a light app.
            if !mono && !appkit {
                outline(&mut rgba, edge as usize);
            }
        } else if ink == Ink::Tinted && self.routing != Routing::Stopped {
            let tint = match self.routing {
                Routing::Warning => [255, 94, 87],
                _ => self.mode.color(),
            };
            for pixel in rgba.as_chunks_mut::<4>().0.iter_mut() {
                if pixel[3] > 0 {
                    pixel[0] = tint[0];
                    pixel[1] = tint[1];
                    pixel[2] = tint[2];
                }
            }
        }
        let scale = edge as f32 / 18.;
        let coverage = |distance: f32| (0.5 - distance * scale).clamp(0., 1.);

        // A single shared dot changes color with the mode. The legacy
        // monochrome template needs a shape cue because it has no color.
        let centered = matches!(ink, Ink::Status(_));
        let (cx, cy) = match ink {
            Ink::Status(style) => style.dot_center(),
            _ => (14., 14.),
        };
        let badge_color = match self.routing {
            Routing::Stopped => [255, 177, 97],
            Routing::Warning => [255, 103, 92],
            _ => self.mode.color(),
        };
        for (i, pixel) in rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let x = (((i as u32 % edge) as f32 + 0.5) / scale - cx).abs();
            let dy = ((i as u32 / edge) as f32 + 0.5) / scale - cy;
            let y = dy.abs();
            let outer = match self.routing {
                Routing::Warning => x.max((dy + 1.35).abs() - 1.).min(x.hypot(dy - 1.9)) - 0.85,
                Routing::Stopped => (x - 1.6).max(0.).hypot(y) - 0.9,
                _ if centered => x.hypot(y) - 2.35,
                _ => match self.mode {
                    ProxyMode::Rule => x.hypot(y) - 3.15,
                    ProxyMode::Global => (x + y - 3.95) * std::f32::consts::FRAC_1_SQRT_2,
                    ProxyMode::Direct => {
                        let (a, b) = (x - 1.85, y - 1.85);
                        a.max(0.).hypot(b.max(0.)) + a.max(b).min(0.) - 1.05
                    }
                },
            };
            let surround = coverage(outer - if centered { 0.65 } else { 0.8 });
            if surround == 0. {
                continue;
            }
            let fill = if self.routing == Routing::Local {
                coverage(outer).min(coverage(-outer - if centered { 1. } else { 1.35 }))
            } else {
                coverage(outer)
            };
            // Keep the gap and the center of a hollow dot transparent on
            // every silhouette. Only full-color artwork needs a navy keyline.
            let original = pixel[3] as f32 / 255. * (1. - surround);
            let alpha = original + if silhouette { fill } else { surround };
            if !mono && alpha > 0. {
                let stroke_weight = if silhouette { 0. } else { surround - fill };
                for (channel, (ink, stroke)) in pixel[..3]
                    .iter_mut()
                    .zip(badge_color.into_iter().zip([9, 18, 49]))
                {
                    *channel = ((*channel as f32 * original
                        + ink as f32 * fill
                        + stroke as f32 * stroke_weight)
                        / alpha)
                        .round() as u8;
                }
            }
            pixel[3] = (alpha * 255.).round() as u8;
        }
        rgba
    }
}

fn outline(rgba: &mut [u8], edge: usize) {
    let mask: Vec<_> = rgba.as_chunks::<4>().0.iter().map(|p| p[3]).collect();
    for (i, pixel) in rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let (x, y) = (i % edge, i / edge);
        let mut alpha = mask[i];
        for row in y.saturating_sub(1)..=(y + 1).min(edge - 1) {
            for col in x.saturating_sub(1)..=(x + 1).min(edge - 1) {
                alpha = alpha.max(mask[row * edge + col]);
            }
        }
        if alpha > mask[i] {
            pixel[..3].fill((255 * u16::from(alpha - mask[i]) / u16::from(alpha)) as u8);
            pixel[3] = alpha;
        }
    }
}

impl From<&State> for Status {
    fn from(state: &State) -> Self {
        let mode = ProxyMode::parse(&state.mode);
        let routing = match (state.running, state.system, state.tun) {
            _ if state.switch_failed || state.tun_unknown || state.core_warning.is_some() => {
                Routing::Warning
            }
            (false, _, _) => Routing::Stopped,
            (true, false, false) => Routing::Local,
            (true, true, false) => Routing::System,
            (true, false, true) => Routing::Tun,
            (true, true, true) => Routing::Both,
        };
        Self { routing, mode }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_flags_and_proxy_mode_select_the_status() {
        let mut state = State::default();
        for (system, tun, expected) in [
            (false, false, Routing::Local),
            (true, false, Routing::System),
            (false, true, Routing::Tun),
            (true, true, Routing::Both),
        ] {
            state.system = system;
            state.tun = tun;
            state.running = false;
            assert_eq!(Status::from(&state).routing, Routing::Stopped);
            state.running = true;
            state.speed.push('1');
            state.restart_blocked = !state.restart_blocked;
            state.mode = "global".into();
            let status = Status::from(&state);
            assert_eq!(status.routing, expected);
            assert_eq!(status.mode, ProxyMode::Global);
        }
    }

    #[test]
    fn warning_restores_latest_confirmed_mark() {
        let mut state = State {
            switch_failed: true,
            ..Default::default()
        };
        assert_eq!(Status::from(&state).routing, Routing::Warning);
        state.running = true;
        state.tun = true;
        assert_eq!(Status::from(&state).routing, Routing::Warning);
        state.switch_failed = false;
        assert_eq!(Status::from(&state).routing, Routing::Tun);
    }

    #[test]
    fn taskbar_theme_reverses_only_the_monochrome_artwork() {
        let sample = vec![0, 0, 0, 127, 255, 255, 255, 40, 48, 156, 255, 255];
        let ink = Ink::Status(TrayStyle::FlyCat);
        assert_eq!(on_taskbar(sample.clone(), ink, false), sample);
        assert_eq!(on_taskbar(sample.clone(), Ink::Original, true), sample);
        let dark = on_taskbar(sample.clone(), ink, true);
        assert_eq!(dark, [255, 255, 255, 127, 0, 0, 0, 40, 48, 156, 255, 255]);
        assert_eq!(on_taskbar(dark, ink, true), sample);
    }

    #[test]
    fn every_preset_uses_the_same_center_dot_and_survives_16px_scaling() {
        // Exercise the template, outlined and inverted paths on every host.
        for dark_taskbar in [None, Some(false), Some(true)] {
            check_presets(dark_taskbar);
        }
    }

    fn check_presets(dark_taskbar: Option<bool>) {
        for style in TrayStyle::ALL {
            for edge in [32, 36, 48] {
                let base = super::super::pixels(style.template_png(), edge).unwrap();
                let (cx, cy) = style.dot_center();
                let scaled = |v: f32| (v * edge as f32 / 18.) as u32;
                let mut seen = std::collections::HashSet::new();
                for mode in ["rule", "global", "direct"] {
                    let draw = |routing| {
                        let ink = Ink::Status(style);
                        let pixels = Status {
                            mode: ProxyMode::parse(mode),
                            routing,
                        }
                        .paint(&base, edge, ink, dark_taskbar.is_none());
                        on_taskbar(pixels, ink, dark_taskbar.unwrap_or(false))
                    };
                    assert_eq!(draw(Routing::System), draw(Routing::Tun));
                    assert_eq!(draw(Routing::System), draw(Routing::Both));
                    for route in [Routing::System, Routing::Local] {
                        let icon = image::RgbaImage::from_raw(edge, edge, draw(route)).unwrap();
                        let [r, g, b, alpha] = icon.get_pixel(scaled(cx), scaled(cy)).0;
                        let filled = alpha == 255
                            && u32::from_be_bytes([0, r, g, b]) == tray_mode_color(mode);
                        assert_eq!(filled, route == Routing::System, "{style:?} {edge} {mode}");
                        if route == Routing::Local {
                            assert_eq!(alpha, 0, "{style:?} {edge} {mode} {dark_taskbar:?}");
                        }
                        let small = image::imageops::resize(
                            &icon,
                            16,
                            16,
                            image::imageops::FilterType::Triangle,
                        );
                        let mask: Vec<_> = small
                            .pixels()
                            .map(|p| (p[3] > 127, p[0] > 125, p[1] > 128, p[2] > 180))
                            .collect();
                        assert!(
                            seen.insert(mask),
                            "{style:?} {edge} {mode} {route:?} {dark_taskbar:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn one_badge_encodes_mode_and_activation_but_keeps_route_details_in_tooltip() {
        let edge = 36;
        let base =
            super::super::pixels(include_bytes!("../../../../assets/tray-template.png"), edge)
                .unwrap();
        let draw = |mode, routing| Status { mode, routing }.render(&base, edge, Ink::Mono);
        let active = draw(ProxyMode::Rule, Routing::System);
        assert_eq!(active, draw(ProxyMode::Rule, Routing::Tun));
        assert_eq!(active, draw(ProxyMode::Rule, Routing::Both));
        let mut seen = std::collections::HashSet::from([active.clone()]);
        for route in [Routing::Local, Routing::Stopped, Routing::Warning] {
            assert!(seen.insert(draw(ProxyMode::Rule, route)));
        }
        let local = draw(ProxyMode::Rule, Routing::Local);
        for (i, (&a, &b)) in local.iter().zip(&active).enumerate() {
            if a != b {
                assert!(i / 4 % 36 >= 18 && i / 4 / 36 >= 18);
            }
        }
    }

    #[test]
    fn proxy_modes_produce_distinct_colored_icons() {
        for (edge, silhouette, png) in [
            (
                36,
                true,
                include_bytes!("../../../../assets/tray-template.png").as_slice(),
            ),
            (
                32,
                false,
                include_bytes!("../../../../assets/tray.png").as_slice(),
            ),
        ] {
            let base = super::super::pixels(png, edge).unwrap();
            let mut rendered = std::collections::HashSet::new();
            for mode in [ProxyMode::Rule, ProxyMode::Global, ProxyMode::Direct] {
                let status = Status {
                    routing: Routing::System,
                    mode,
                };
                assert!(rendered.insert(status.render(
                    &base,
                    edge,
                    if silhouette {
                        Ink::Tinted
                    } else {
                        Ink::Original
                    }
                )));
            }
        }
    }

    #[test]
    fn modes_active_and_inactive_plus_stop_and_warning_survive_downsampling() {
        for (edge, silhouette, png) in [
            (
                36,
                true,
                include_bytes!("../../../../assets/tray-template.png").as_slice(),
            ),
            (
                32,
                false,
                include_bytes!("../../../../assets/tray.png").as_slice(),
            ),
            (
                48,
                false,
                include_bytes!("../../../../assets/tray.png").as_slice(),
            ),
        ] {
            let base = super::super::pixels(png, edge).unwrap();
            let mut marks = std::collections::HashSet::new();
            for (mode, routing) in [
                (ProxyMode::Rule, Routing::Stopped),
                (ProxyMode::Rule, Routing::Warning),
                (ProxyMode::Rule, Routing::System),
                (ProxyMode::Global, Routing::Tun),
                (ProxyMode::Direct, Routing::Both),
                (ProxyMode::Rule, Routing::Local),
                (ProxyMode::Global, Routing::Local),
                (ProxyMode::Direct, Routing::Local),
            ] {
                let status = Status { routing, mode };
                let rgba = status.render(
                    &base,
                    edge,
                    if silhouette { Ink::Mono } else { Ink::Original },
                );
                let image = image::RgbaImage::from_raw(edge, edge, rgba).unwrap();
                let small =
                    image::imageops::resize(&image, 16, 16, image::imageops::FilterType::Triangle);
                let mask: Vec<_> = small
                    .pixels()
                    .map(|p| {
                        if silhouette {
                            (p[3] > 127, p[0] > 180, p[1] > 180, p[2] > 180)
                        } else {
                            (p[1] > 112, p[0] > 180, p[1] > 180, p[2] > 180)
                        }
                    })
                    .collect();
                assert!(marks.insert(mask), "{edge} {status:?}");
            }
        }
    }
}
