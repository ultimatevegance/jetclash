// SPDX-License-Identifier: GPL-3.0-only
use super::State;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Status {
    Stopped,
    Local,
    System,
    Tun,
    Both,
    Warning,
}

impl From<&State> for Status {
    fn from(state: &State) -> Self {
        if state.switch_failed || state.tun_unknown {
            return Self::Warning;
        }
        match (state.running, state.system, state.tun) {
            (false, _, _) => Self::Stopped,
            (true, false, false) => Self::Local,
            (true, true, false) => Self::System,
            (true, false, true) => Self::Tun,
            (true, true, true) => Self::Both,
        }
    }
}

impl Status {
    // Work in 18 pt menu-bar coordinates. Use signed distances to keep the
    // edges antialiased over one physical pixel at each platform's resolution.
    pub(super) fn render(self, base: &[u8], edge: u32, template: bool) -> Vec<u8> {
        let mut rgba = base.to_vec();
        let color = match self {
            Self::Local => return rgba,
            Self::Stopped => [255, 177, 97],
            Self::System => [63, 235, 186],
            Self::Tun => [91, 202, 255],
            Self::Both => [201, 166, 255],
            Self::Warning => [255, 117, 101],
        };
        let scale = edge as f32 / 18.;
        let coverage = |distance: f32| (0.5 - distance * scale).clamp(0., 1.);
        for (i, pixel) in rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let offset = |v: u32| ((v as f32 + 0.5) / scale - 14.).abs();
            let x = offset(i as u32 % edge);
            let y = offset(i as u32 / edge);
            let outer = match self {
                // Exclamation mark, including a gap in the monochrome template.
                Self::Warning => {
                    let dy = (i as u32 / edge) as f32 / scale + 0.5 / scale - 14.;
                    x.max((dy + 1.75).abs() - 1.25).min(x.hypot(dy - 2.4)) - 1.
                }
                Self::Stopped => (x - 2.).max(0.).hypot(y) - 1.,
                Self::System => x.hypot(y) - 3.,
                _ => (x + y - 3.8) * std::f32::consts::FRAC_1_SQRT_2,
            };
            let surround = coverage(outer - 0.8);
            if surround == 0. {
                continue;
            }
            let fill = if self == Self::Both {
                coverage(outer).min(coverage(1.35 - x.hypot(y)))
            } else {
                coverage(outer)
            };
            // Separate the badge from the wing with negative space on
            // AppKit, or a navy keyline on a potentially light taskbar.
            let original = pixel[3] as f32 / 255. * (1. - surround);
            let alpha = original + if template { fill } else { surround };
            if !template {
                for (channel, (ink, stroke)) in pixel[..3]
                    .iter_mut()
                    .zip(color.into_iter().zip([9, 18, 49]))
                {
                    *channel = ((*channel as f32 * original
                        + ink as f32 * fill
                        + stroke as f32 * (surround - fill))
                        / alpha)
                        .round() as u8;
                }
            }
            pixel[3] = (alpha * 255.).round() as u8;
        }
        rgba
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_confirmed_running_flags_select_the_mark() {
        let mut state = State::default();
        for (system, tun, expected) in [
            (false, false, Status::Local),
            (true, false, Status::System),
            (false, true, Status::Tun),
            (true, true, Status::Both),
        ] {
            state.system = system;
            state.tun = tun;
            state.running = false;
            assert_eq!(Status::from(&state), Status::Stopped);
            state.running = true;
            state.speed.push('1');
            state.restart_blocked = !state.restart_blocked;
            state.mode = "global".into();
            assert_eq!(Status::from(&state), expected);
        }
    }

    #[test]
    fn warning_restores_latest_confirmed_mark() {
        let mut state = State {
            switch_failed: true,
            ..Default::default()
        };
        assert_eq!(Status::from(&state), Status::Warning);
        state.running = true;
        state.tun = true;
        assert_eq!(Status::from(&state), Status::Warning);
        state.switch_failed = false;
        assert_eq!(Status::from(&state), Status::Tun);
    }

    #[test]
    fn all_six_marks_survive_taskbar_downsampling() {
        for (edge, template, png) in [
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
            for status in [
                Status::Stopped,
                Status::Local,
                Status::System,
                Status::Tun,
                Status::Both,
                Status::Warning,
            ] {
                let rgba = status.render(&base, edge, template);
                assert!(rgba[..base.len() / 2] == base[..base.len() / 2]);
                let image = image::RgbaImage::from_raw(edge, edge, rgba).unwrap();
                let small =
                    image::imageops::resize(&image, 16, 16, image::imageops::FilterType::Triangle);
                let mask: Vec<_> = small
                    .pixels()
                    .map(|p| if template { p[3] > 127 } else { p[1] > 112 })
                    .collect();
                assert!(marks.insert(mask), "{edge} {status:?}");
            }
        }
    }
}
