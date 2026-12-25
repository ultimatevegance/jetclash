//! Native equivalents of the HeroUI design themes. The background material
//! belongs to the window. Panel and label colors must also work without blur.
use super::blend;
use gpui::{Hsla, Rgba, WindowAppearance, rgb, rgba};
use gpui_kit::component::{Colorize, oklch};
use jetclash::data::{Appearance, DesignTheme, Preferences};

#[derive(Clone, Copy)]
pub struct Radius {
    pub card: f32,
    pub field: f32,
    pub row: f32,
    pub icon: f32,
    pub sm: f32,
    pub pill: f32,
}

#[derive(Clone, Copy)]
pub struct NavSelection {
    pub background: Rgba,
    pub foreground: Rgba,
    pub badge: Rgba,
}

/// Traffic directions keep their meanings when the user changes the accent.
#[derive(Clone, Copy)]
pub struct TrafficColors {
    pub download: Rgba,
    pub upload: Rgba,
    pub accent: Rgba,
}

impl Radius {
    fn new(theme: DesignTheme, dark: bool) -> Self {
        use DesignTheme::*;
        let (base, field, card, pill) = match theme {
            Brutalism => (0., 0., 0., 0.),
            Netflix => (2., 2., 6., 6.),
            Uber => (4., 4., 12., 12.),
            Mouve if dark => (12., 18., 24., 36.),
            Mouve => (8.64, 24., 24., 36.),
            Glass => (8., 12., 16., 24.),
            _ => (8., 12., 24., 24.),
        };
        Self {
            card,
            field,
            row: base,
            icon: base,
            sm: base * 0.75,
            pill,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Palette {
    pub dark: bool,
    pub design: DesignTheme,
    pub radius: Radius,
    pub base: Rgba,
    pub sidebar: Rgba,
    pub main: Rgba,
    pub card: Rgba,
    pub panel: Rgba,
    pub surface_alt: Rgba,
    pub selection: Rgba,
    pub nav: NavSelection,
    pub ink: Rgba,
    pub dim: Rgba,
    pub muted: Rgba,
    pub line: Rgba,
    pub soft: Rgba,
    pub hover: Rgba,
    pub primary: Rgba,
    pub traffic: TrafficColors,
    pub on_primary: Rgba,
    /// Foreground on neutral or soft surfaces, including custom accents.
    pub blue: Rgba,
    pub tint: Rgba,
    pub green: Rgba,
    pub red: Rgba,
    pub danger: Rgba,
    pub amber: Rgba,
    pub edge: Rgba,
    pub scrim: Rgba,
}

/// sRGB values at the public theme swatches, independent of the OS accent.
#[rustfmt::skip]
fn colors(theme: DesignTheme, dark: bool) -> [u32; 9] {
    use DesignTheme::*;
    match (theme, dark) {
        //                       background surface   secondary default   border    separator ink       muted     on accent
        (Default, false)      => [0xf5f5f5, 0xffffff, 0xefeff0, 0xebebec, 0xdddee0, 0xe4e4e7, 0x18181b, 0x71717a, 0xfcfcfc],
        (Default, true)       => [0x060607, 0x18181b, 0x232325, 0x27272a, 0x28282c, 0x212124, 0xfcfcfc, 0x9f9fa9, 0xfcfcfc],
        (Sky, false)          => [0xecf7fe, 0xfaffff, 0xe1f3fc, 0xe2edf3, 0xd4e0e6, 0xdbe7ed, 0x111a1e, 0x617681, 0x030d12],
        (Sky, true)           => [0x02070a, 0x081b24, 0x18252c, 0x20292d, 0x212a2f, 0x1a2328, 0xf2feff, 0x8ea4af, 0x030d12],
        (Lavender, false)     => [0xf7f3fe, 0xfffeff, 0xf3ecfc, 0xede9f3, 0xe0dce6, 0xe7e2ed, 0x1a171e, 0x766e80, 0x0e0815],
        (Lavender, true)      => [0x07050a, 0x1c1523, 0x26212c, 0x29262d, 0x2b272f, 0x232027, 0xfefaff, 0xa49caf, 0x0e0815],
        (Mint, false)         => [0xeef8f1, 0xfbfffd, 0xe4f4e9, 0xe4eee7, 0xd7e1da, 0xdde8e0, 0x131a15, 0x65786a, 0x030e06],
        (Mint, true)          => [0x030704, 0x0d1c12, 0x1b271e, 0x222a24, 0x232b26, 0x1c241e, 0xf5fff8, 0x92a698, 0x030e06],
        (Netflix | Uber,false)=> [0xf5f5f5, 0xffffff, 0xefefef, 0xebebeb, 0xdedede, 0xe4e4e4, 0x181818, 0x727272, 0xfcfcfc],
        (Netflix | Uber,true) => [0x060606, 0x181818, 0x232323, 0x272727, 0x292929, 0x222222, 0xfcfcfc, 0xa0a0a0, if theme == Uber {0} else {0xfcfcfc}],
        (Brutalism, false)    => [0xf5f5f5, 0xffffff, 0xefeff0, 0xebebec, 0x18181b, 0x71717a, 0x18181b, 0x62626a, 0xfcfcfc],
        (Brutalism, true)     => [0x060607, 0x18181b, 0x232325, 0x27272a, 0xfcfcfc, 0x71717a, 0xfcfcfc, 0x9f9fa9, 0x060607],
        (Glass, false)        => [0xf4f5f7, 0xffffff, 0xf0f1f4, 0xebecef, 0xd7d9df, 0xe8e9eb, 0x18181b, 0x676973, 0xfcfcfc],
        (Glass, true)         => [0x0a0b0c, 0x1d1d24, 0x24252d, 0x282931, 0x35353e, 0x262630, 0xfcfcfc, 0x9f9fa9, 0x0a0b0c],
        (Mouve, false)        => [0xf1eef7, 0xf7f6fc, 0xefedf6, 0xe5e3ec, 0xd9d5e0, 0xe5e3ea, 0x1d1924, 0x7d778a, 0xfcfcfc],
        (Mouve, true)         => [0x0f0b15, 0x17141e, 0x211d27, 0x25222c, 0x2f2c37, 0x2a2731, 0xfcfcfc, 0x918d9a, 0x0c0912],
    }
}

fn luminance(color: Rgba) -> f32 {
    let linear = |v: f32| {
        if v <= 0.04045 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    linear(color.r) * 0.2126 + linear(color.g) * 0.7152 + linear(color.b) * 0.0722
}

fn contrast(a: Rgba, b: Rgba) -> f32 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

fn legible(color: Rgba, ink: Rgba, background: Rgba, minimum: f32) -> Rgba {
    if contrast(color, background) >= minimum {
        return color;
    }
    let (mut lo, mut hi) = (0., 1.);
    for _ in 0..8 {
        let f = (lo + hi) / 2.;
        if contrast(blend(color, ink, f), background) < minimum {
            lo = f;
        } else {
            hi = f;
        }
    }
    blend(color, ink, hi)
}

impl NavSelection {
    fn new(primary: Rgba, canvas: Rgba, ink: Rgba, dark: bool, glass: bool) -> Self {
        // Keep a visible tint even when a custom HEX matches the window.
        let tint = legible(primary, ink, canvas, 3.);
        let background = blend(canvas, tint, if dark { 0.17 } else { 0.14 }).alpha(if glass {
            0.84
        } else {
            1.
        });
        // Keep the exact primary whenever it reads well. For translucent
        // selections, include the worst possible desktop in the contrast test.
        let backdrop = rgb(if dark { 0xffffff } else { 0x000000 });
        let worst = blend(backdrop, background, background.a);
        Self {
            background,
            foreground: legible(primary, ink, worst, 4.55),
            badge: canvas.alpha(0.58),
        }
    }
}

impl Palette {
    pub fn new(prefs: &Preferences, system: WindowAppearance) -> Self {
        Self::with_glass(prefs, system, prefs.glass)
    }

    pub fn with_glass(prefs: &Preferences, system: WindowAppearance, transparency: u8) -> Self {
        let dark = match prefs.appearance {
            Appearance::Dark => true,
            Appearance::Light => false,
            Appearance::System => matches!(
                system,
                WindowAppearance::Dark | WindowAppearance::VibrantDark
            ),
        };
        let design = prefs.design_theme;
        let glass = design == DesignTheme::Glass;
        let brutalist = design == DesignTheme::Brutalism;
        let alpha = f32::from(transparency.min(80)) / 100.;
        let [
            canvas,
            paper,
            secondary,
            neutral,
            border,
            separator,
            ink,
            muted,
            label,
        ] = colors(design, dark).map(rgb);
        let hex = prefs.accent_hex(dark);
        let primary = rgb(u32::from_str_radix(hex, 16).unwrap_or(0x0485f7));
        let on_primary = if hex.eq_ignore_ascii_case(design.accent(dark)) {
            label
        } else if luminance(primary) > 0.179 {
            rgb(0x000000)
        } else {
            rgb(0xffffff)
        };
        let vivid = prefs.vibrant_palette;
        let foreground = |color: Rgba, weight: f32| {
            // HeroUI's vibrant switch modifies only the soft foregrounds.
            // Colorize::mix_oklab takes the *first* color's share.
            let color = Hsla::from(color)
                .mix_oklab(ink.into(), if vivid { 0.92 } else { 1. - weight })
                .to_rgb();
            legible(color, ink, paper, if vivid { 3.1 } else { 4.5 })
        };
        let blue = foreground(primary, if dark { 0.30 } else { 0.18 });
        let danger = rgb(if dark { 0xdb3b3e } else { 0xce2c36 });
        let surface_alt = if glass {
            ink.alpha(if dark { 0.08 } else { 0.07 })
        } else {
            neutral
        };
        let light = rgb(0xffffff);
        let selection = match (design, dark) {
            (DesignTheme::Mouve, true) => oklch(0.28, 0.025, 300.).to_rgb(),
            (DesignTheme::Glass, true) => ink.alpha(0.12),
            (_, true) => blend(secondary, ink, 0.07),
            (_, false) => light,
        };
        let main = if glass { 0.34_f32 } else { 0.65_f32 };
        // On a high-contrast desktop keep text legible even without blur.
        // Reserve stronger translucency for Glass and keep opaque mode exact.
        let sidebar = if dark { 0.28 } else { 0.17 };
        let minimum_tint = |limit: f32| {
            if alpha > limit {
                1. - limit / alpha
            } else {
                0.
            }
        };
        let muted = if dark {
            muted
        } else {
            legible(muted, ink, canvas, 4.5)
        };
        let base = canvas.alpha(1. - alpha);
        let main = canvas.alpha(main.max(minimum_tint(if dark { 0.24 } else { 0.14 })));
        let card = if glass {
            light.alpha(if dark { 0.05 } else { 0.80 })
        } else {
            paper.alpha(1. - alpha * 0.35)
        };
        // The same colors also carry 12 px readouts. For Glass, allow for
        // the tinted backdrop between the window base and the main surface.
        let desktop = rgb(if dark { 0xffffff } else { 0 });
        let backdrop = blend(desktop, base, base.a);
        // Bound each channel of both decorative fades even where they
        // overlap. The opaque portion of the bands uses the canvas color.
        let backdrop = if glass {
            let limit = |bg: Rgba, tint: Rgba| {
                let bound = if dark { f32::max } else { f32::min };
                let fade = blend(bg, tint, tint.a);
                Rgba {
                    r: bound(bg.r, fade.r),
                    g: bound(bg.g, fade.g),
                    b: bound(bg.b, fade.b),
                    a: 1.,
                }
            };
            let [cool, warm, _] = super::glass_colors(dark);
            limit(limit(backdrop, rgba(cool)), rgba(warm))
        } else {
            backdrop
        };
        let surface = blend(blend(backdrop, main, main.a), card, card.a);
        let traffic_color = |color| legible(color, ink, surface, 4.55);
        let traffic = TrafficColors {
            download: traffic_color(rgb(if dark { 0x61c2ff } else { 0x205dcf })),
            upload: traffic_color(rgb(if dark { 0xffaf73 } else { 0xb04909 })),
            accent: traffic_color(primary),
        };
        Self {
            dark,
            design,
            primary,
            on_primary,
            blue,
            ink,
            muted,
            surface_alt,
            danger,
            traffic,
            radius: Radius::new(design, dark),
            base,
            sidebar: canvas.alpha(minimum_tint(sidebar)),
            main,
            card,
            panel: paper,
            selection,
            nav: NavSelection::new(primary, canvas, ink, dark, glass),
            dim: blend(ink, muted, 0.34),
            line: if glass { ink.alpha(0.11) } else { separator },
            soft: if glass {
                ink.alpha(0.06)
            } else {
                secondary.alpha(0.84)
            },
            hover: ink.alpha(if dark { 0.095 } else { 0.07 }),
            edge: if brutalist {
                border
            } else if glass {
                ink.alpha(0.10)
            } else {
                border.alpha(0.56)
            },
            tint: primary.alpha(if dark { 0.15 } else { 0.12 }),
            green: foreground(rgb(0x17c964), if dark { 0.23 } else { 0.30 }),
            red: foreground(if dark { danger } else { rgb(0xff383c) }, 0.24),
            amber: foreground(rgb(if dark { 0xf7b750 } else { 0xf5a524 }), 0.16),
            scrim: match (design, dark) {
                (DesignTheme::Mouve, true) => rgba(0x00000080),
                (DesignTheme::Mouve, false) => oklch(0.5, 0.04, 300.).to_rgb().alpha(0.4),
                (DesignTheme::Glass, true) => rgba(0x0000004d),
                (DesignTheme::Glass, false) => oklch(0.7721, 0.0036, 247.87).to_rgb().alpha(0.6),
                (_, true) => rgba(0x0000008c),
                (_, false) => rgba(0x09090b5c),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_directions_are_distinct_and_legible_over_translucent_cards() {
        let mut prefs = Preferences::default();
        for theme in DesignTheme::ALL {
            prefs.select_theme(theme);
            for mode in [WindowAppearance::Light, WindowAppearance::Dark] {
                for transparency in [0, 28, 50, 80] {
                    let original = Palette::with_glass(&prefs, mode, transparency).traffic;
                    for accent in ["FFFF00", "FFFFFF", "000000", "205DCF", "B04909"] {
                        prefs.accent = accent.into();
                        prefs.custom_accent = true;
                        let p = Palette::with_glass(&prefs, mode, transparency);
                        let colors = p.traffic;
                        assert_eq!(colors.download, original.download);
                        assert_eq!(colors.upload, original.upload);
                        assert!(
                            colors.download.b - colors.download.r > 0.35,
                            "{theme:?} {mode:?} {transparency} {:?}",
                            colors.download
                        );
                        assert!(
                            colors.upload.r - colors.upload.b > 0.35,
                            "{theme:?} {mode:?} {transparency} {:?}",
                            colors.upload
                        );
                        for desktop in [rgb(0), rgb(0xffffff)] {
                            let base = blend(desktop, p.base, p.base.a);
                            let main = blend(base, p.main, p.main.a);
                            let card = blend(main, p.card, p.card.a);
                            for color in [colors.download, colors.upload, colors.accent] {
                                assert!(
                                    contrast(color, card) >= 4.5,
                                    "{theme:?} {mode:?} {transparency}"
                                );
                                let plate = blend(card, color, 0.12);
                                assert!(contrast(color, plate) >= 3.);
                            }
                        }
                    }
                }
            }
        }
    }
    #[test]
    fn navigation_tracks_the_primary_in_both_appearances() {
        let mut prefs = Preferences::default();
        for theme in DesignTheme::ALL {
            for mode in [WindowAppearance::Light, WindowAppearance::Dark] {
                for custom in [
                    None,
                    Some("000000"),
                    Some("FFFFFF"),
                    Some("FFFF00"),
                    Some("D557A1"),
                ] {
                    prefs.select_theme(theme);
                    if let Some(hex) = custom {
                        prefs.accent = hex.into();
                        prefs.custom_accent = true;
                    }
                    let p = Palette::with_glass(&prefs, mode, 80);
                    let nav = p.nav;
                    let worst = rgb(if p.dark { 0xffffff } else { 0x000000 });
                    let surface = blend(worst, nav.background, nav.background.a);
                    if contrast(p.primary, surface) >= 4.55 {
                        assert_eq!(nav.foreground, p.primary);
                    }
                    assert!(
                        contrast(nav.background, p.base) > 1.05,
                        "{theme:?} {mode:?} {custom:?}"
                    );
                    for backdrop in [rgb(0), rgb(0xffffff), p.base] {
                        let row = blend(backdrop, nav.background, nav.background.a);
                        let badge = blend(row, nav.badge, nav.badge.a);
                        for bg in [row, badge] {
                            assert!(
                                contrast(nav.foreground, bg) >= 4.5,
                                "{theme:?} {mode:?} {custom:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn theme_pairs_and_custom_colors() {
        let mut prefs = Preferences::default();
        for theme in DesignTheme::ALL {
            prefs.select_theme(theme);
            for (dark, system) in [
                (true, WindowAppearance::Dark),
                (false, WindowAppearance::Light),
            ] {
                let p = Palette::new(&prefs, system);
                assert_eq!(p.dark, dark);
                assert_eq!(
                    p.primary,
                    rgb(u32::from_str_radix(theme.accent(dark), 16).unwrap())
                );
                assert!(contrast(p.primary, p.on_primary) > 3.0, "{theme:?}");
                assert!(contrast(p.blue, p.panel) >= 4.49);
                assert_eq!(p.radius.card == 0., theme == DesignTheme::Brutalism);
                assert_eq!(Palette::with_glass(&prefs, system, 0).base.a, 1.);
            }
        }
        for accent in ["000000", "777777", "FFFFFF", "FFFF00", "8451C9"] {
            prefs.accent = accent.into();
            prefs.custom_accent = true;
            let p = Palette::new(&prefs, WindowAppearance::Dark);
            assert_eq!(p.primary, rgb(u32::from_str_radix(accent, 16).unwrap()));
            assert!(contrast(p.on_primary, p.primary) >= 4.5);
        }
    }
}
