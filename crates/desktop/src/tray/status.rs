// SPDX-License-Identifier: GPL-3.0-only
use super::State;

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

impl Status {
    pub(super) const STOPPED: Self = Self {
        routing: Routing::Stopped,
        mode: ProxyMode::Rule,
    };

    /// On macOS, keep the stopped icon as a monochrome template so it adapts
    /// to light/dark menu bars, and render full-color icons when running or
    /// warning so proxy mode colors are visible at a glance.
    pub(super) fn uses_template(self, macos: bool) -> bool {
        macos && self.routing == Routing::Stopped
    }

    // Work in 18 pt menu-bar coordinates. Use signed distances to keep the
    // edges antialiased over one physical pixel at each platform's resolution.
    pub(super) fn render(self, base: &[u8], edge: u32, silhouette: bool) -> Vec<u8> {
        let mut rgba = base.to_vec();
        let template = self.uses_template(silhouette);
        if silhouette && !template {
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

        // On non-silhouette platform icons (Windows/Linux app icon), add a
        // crisp top-left mode dot while running so Rule / Global / Direct
        // are distinct without obscuring the brand mark.
        if !silhouette && !matches!(self.routing, Routing::Stopped | Routing::Warning) {
            let mode_color = self.mode.color();
            for (i, pixel) in rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                let x = ((i as u32 % edge) as f32 + 0.5) / scale - 3.8;
                let y = ((i as u32 / edge) as f32 + 0.5) / scale - 3.8;
                let outer = x.hypot(y) - 2.35;
                let surround = coverage(outer - 0.75);
                if surround == 0. {
                    continue;
                }
                let fill = coverage(outer);
                let original = pixel[3] as f32 / 255. * (1. - surround);
                let alpha = original + surround;
                for (channel, (ink, stroke)) in pixel[..3]
                    .iter_mut()
                    .zip(mode_color.into_iter().zip([9, 18, 49]))
                {
                    *channel = ((*channel as f32 * original
                        + ink as f32 * fill
                        + stroke as f32 * (surround - fill))
                        / alpha)
                        .round() as u8;
                }
                pixel[3] = (alpha * 255.).round() as u8;
            }
        }

        let badge_color = match self.routing {
            Routing::Local => return rgba,
            Routing::Stopped => [255, 177, 97],
            Routing::System => [63, 235, 186],
            Routing::Tun => [91, 202, 255],
            Routing::Both => [201, 166, 255],
            Routing::Warning => [255, 117, 101],
        };
        for (i, pixel) in rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let offset = |v: u32| ((v as f32 + 0.5) / scale - 14.).abs();
            let x = offset(i as u32 % edge);
            let y = offset(i as u32 / edge);
            let outer = match self.routing {
                // Exclamation mark, including a gap in the monochrome template.
                Routing::Warning => {
                    let dy = (i as u32 / edge) as f32 / scale + 0.5 / scale - 14.;
                    x.max((dy + 1.75).abs() - 1.25).min(x.hypot(dy - 2.4)) - 1.
                }
                Routing::Stopped => (x - 2.).max(0.).hypot(y) - 1.,
                Routing::System => x.hypot(y) - 3.,
                _ => (x + y - 3.8) * std::f32::consts::FRAC_1_SQRT_2,
            };
            let surround = coverage(outer - 0.8);
            if surround == 0. {
                continue;
            }
            let fill = if self.routing == Routing::Both {
                coverage(outer).min(coverage(1.35 - x.hypot(y)))
            } else {
                coverage(outer)
            };
            // On macOS silhouettes, carve clean negative space between the
            // wing and the badge so there is no dark halo on transparent menu
            // bars. On Windows/Linux, draw a navy keyline for light taskbars.
            let original = pixel[3] as f32 / 255. * (1. - surround);
            let alpha = original + if silhouette { fill } else { surround };
            if !template && alpha > 0. {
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

impl From<&State> for Status {
    fn from(state: &State) -> Self {
        let mode = ProxyMode::parse(&state.mode);
        if state.switch_failed || state.tun_unknown {
            return Self {
                routing: Routing::Warning,
                mode,
            };
        }
        let routing = match (state.running, state.system, state.tun) {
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
            assert!(Status::from(&state).uses_template(true));
            state.running = true;
            state.speed.push('1');
            state.restart_blocked = !state.restart_blocked;
            state.mode = "global".into();
            let status = Status::from(&state);
            assert_eq!(status.routing, expected);
            assert_eq!(status.mode, ProxyMode::Global);
            assert!(!status.uses_template(true));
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
                assert!(rendered.insert(status.render(&base, edge, silhouette)));
            }
        }
    }

    #[test]
    fn all_six_marks_survive_taskbar_downsampling() {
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
            for routing in [
                Routing::Stopped,
                Routing::Local,
                Routing::System,
                Routing::Tun,
                Routing::Both,
                Routing::Warning,
            ] {
                let status = Status {
                    routing,
                    mode: ProxyMode::Rule,
                };
                let rgba = status.render(&base, edge, silhouette);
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
