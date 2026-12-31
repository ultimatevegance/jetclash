use super::{Icon, t};
use gpui::{prelude::*, *};
use gpui_kit::component::{Theme, ThemeMode, tooltip::Tooltip};
use jetclash::data::{DesignTheme, Mode, Preferences};
use jetclash::display::{Delay, bytes};
use std::{collections::HashMap, sync::Arc};

pub(super) mod motion;
mod palette;
pub use palette::Palette;

fn glass_colors(dark: bool) -> [u32; 3] {
    if dark {
        [0x3625bc41, 0xdd306f52, 0x0a0b0c]
    } else {
        [0x635aff2d, 0xfd70ab33, 0xf4f5f7]
    }
}

/// Low-opacity lighting behind the panels. Preserve the window's native
/// compositing and use a fixed number of GPU quads at any window size.
pub fn glass_tint(p: Palette) -> Div {
    let [cool, warm, shade] = glass_colors(p.dark);
    let rtl = super::i18n::rtl();
    let fade = |angle, rgba_value, stop| {
        let color = rgba(rgba_value);
        div().absolute().inset_0().bg(linear_gradient(
            angle,
            linear_color_stop(color, 0.),
            linear_color_stop(color.alpha(0.), stop),
        ))
    };
    let band = |start, end| {
        div().flex_1().bg(linear_gradient(
            180.,
            linear_color_stop(rgb(shade).alpha(start), 0.),
            linear_color_stop(rgb(shade).alpha(end), 1.),
        ))
    };
    col()
        .absolute()
        .inset_0()
        .child(fade(if rtl { 130. } else { 230. }, cool, 1.))
        .child(fade(if rtl { 270. } else { 90. }, warm, 0.34))
        .child(band(0.77, 0.))
        .child(band(0., 0.78))
}

pub fn blend(a: Rgba, b: Rgba, f: f32) -> Rgba {
    Rgba {
        r: a.r + (b.r - a.r) * f,
        g: a.g + (b.g - a.g) * f,
        b: a.b + (b.b - a.b) * f,
        a: 1.,
    }
}
pub fn background(prefs: &Preferences) -> WindowBackgroundAppearance {
    material(prefs.glass, prefs.window_blur)
}
pub fn material(glass: u8, blur: bool) -> WindowBackgroundAppearance {
    match (glass, blur) {
        (0, _) => WindowBackgroundAppearance::Opaque,
        (_, true) => WindowBackgroundAppearance::Blurred,
        (_, false) => WindowBackgroundAppearance::Transparent,
    }
}
pub fn apply(p: Palette, cx: &mut App) {
    Theme::change(
        if p.dark {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        },
        None,
        cx,
    );
    Theme::update(cx, |theme| {
        theme.tokens.background = transparent_black().into();
        theme.colors.foreground = p.ink.into();
        theme.colors.muted_foreground = p.muted.into();
        theme.colors.primary = p.primary.into();
        theme.colors.primary_foreground = p.on_primary.into();
        theme.colors.ring = p.blue.into();
        theme.colors.border = p.line.into();
        theme.colors.popover = p.panel.into();
        theme.colors.popover_foreground = p.ink.into();
        theme.colors.secondary = p.surface_alt.into();
        theme.radius = px(p.radius.field);
        theme.radius_lg = px(p.radius.card);
    });
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub enum Art {
    Mark,
}
#[derive(Default)]
struct Images(HashMap<(Art, DevicePixels), Result<Arc<RenderImage>, ImageCacheError>>);
impl Global for Images {}
pub fn art(kind: Art, width: f32) -> impl IntoElement {
    let (src, height): (&'static [u8], f32) = match kind {
        Art::Mark => (include_bytes!("../../assets/mark.svg"), width),
    };
    img(move |w: &mut Window, cx: &mut App| {
        let device = |x: f32| DevicePixels((x * w.scale_factor()).round() as i32);
        let size = size(device(width), device(height));
        let renderer = cx.svg_renderer();
        let cache = cx.default_global::<Images>();
        let image = cache.0.entry((kind, size.width)).or_insert_with(|| {
            let svg = renderer.parse_svg(src)?;
            Ok(renderer.render_parsed(&svg, SvgSize::ExactSize(size))?)
        });
        Some(image.clone())
    })
    .w(px(width))
    .h(px(height))
    .flex_shrink_0()
}
pub fn icon(glyph: Icon, size: f32, color: Rgba) -> Svg {
    svg()
        .path(glyph.path())
        .size(px(size))
        .text_color(color)
        .flex_shrink_0()
}
pub fn icon_plate(glyph: Icon, color: Rgba, p: Palette) -> Div {
    center()
        .size(px(32.))
        .flex_shrink_0()
        .rounded(px(p.radius.icon))
        .bg(if color == p.ink {
            p.surface_alt
        } else {
            color.alpha(0.12)
        })
        .child(icon(glyph, 18., color))
}

pub fn usage_color(used: u64, total: u64, p: Palette) -> Rgba {
    if total == 0 {
        return p.primary;
    }
    let ratio = used as f64 / total as f64;
    if used >= total || ratio >= 0.85 {
        p.red
    } else if ratio >= 0.60 {
        p.amber
    } else {
        p.green
    }
}

pub fn usage_bar(used: u64, total: u64, p: Palette) -> Div {
    let ratio = if total == 0 {
        0.
    } else {
        used as f64 / total as f64
    };
    let color = usage_color(used, total, p);
    row()
        .h(px(4.))
        .w_full()
        .flex_shrink_0()
        .rounded(px(p.radius.pill))
        .overflow_hidden()
        .bg(p.ink.alpha(0.08))
        .when(super::i18n::rtl(), |s| s.flex_row_reverse())
        .when(ratio > 0., |s| {
            s.child(
                div()
                    .h_full()
                    .min_w(px(2.))
                    .w(relative(ratio.min(1.) as f32))
                    .rounded(px(p.radius.pill))
                    .bg(color),
            )
        })
}
pub fn row() -> Div {
    div().flex().items_center()
}
pub fn center() -> Div {
    row().justify_center()
}
pub fn col() -> Div {
    div().flex().flex_col()
}
pub fn spacer() -> Div {
    div().flex_1().min_w_0()
}
pub fn dot(color: Rgba, diameter: f32) -> Div {
    div()
        .size(px(diameter))
        .rounded_full()
        .bg(color)
        .flex_shrink_0()
}
pub fn divider(p: Palette) -> Div {
    div().h(px(1.)).w_full().bg(p.line).flex_shrink_0()
}
pub fn text(value: impl Into<SharedString>, size: f32, color: Rgba) -> Div {
    div()
        .text_size(px(size))
        .line_height(px(match size {
            12. => 16.,
            14. => 20.,
            16. => 24.,
            18. => 28.,
            24. => 32.,
            _ => (size * 1.43).round(),
        }))
        .text_color(color)
        .child(value.into())
}
pub fn strong(value: impl Into<SharedString>, size: f32, color: Rgba) -> Div {
    text(value, size, color).font_weight(FontWeight::SEMIBOLD)
}
pub fn headline(label: impl Into<SharedString>, p: Palette) -> Div {
    strong(label, 16., p.ink)
}
fn shadow(color: u32, y: f32, blur: f32, spread: f32, inset: bool) -> BoxShadow {
    BoxShadow {
        color: rgba(color).into(),
        offset: point(px(0.), px(y)),
        blur_radius: px(blur),
        spread_radius: px(spread),
        inset,
    }
}

fn surface_shadows(p: Palette) -> Vec<BoxShadow> {
    match (p.design, p.dark) {
        (DesignTheme::Glass | DesignTheme::Brutalism, _) => vec![],
        (DesignTheme::Mouve, true) => vec![
            shadow(0xffffff0a, 1., 0., 0., true),
            shadow(0xffffff0a, 0., 0., 1., true),
            shadow(0x00000029, 0., 0., 1., false),
            shadow(0x0000002e, 1., 1., -0.5, false),
            shadow(0x0000002e, 3., 3., -1.5, false),
            shadow(0x0000002e, 6., 6., -3., false),
            shadow(0x0000002e, 12., 12., -6., false),
        ],
        (DesignTheme::Mouve, false) => vec![
            shadow(0x00000005, 0., 5., 0., false),
            shadow(0x0000000f, 2., 10., 0., false),
            shadow(0x00000033, 0., 1., 0., false),
        ],
        _ => vec![shadow(
            if p.dark { 0x00000035 } else { 0x0000000d },
            1.,
            2.,
            0.,
            false,
        )],
    }
}

pub fn overlay_shadows(p: Palette) -> Vec<BoxShadow> {
    match (p.design, p.dark) {
        (DesignTheme::Brutalism, _) => vec![],
        (DesignTheme::Mouve, true) => vec![
            shadow(0xffffff0a, 1., 3., 0., true),
            shadow(0xffffff0a, 0.5, 0.5, 0., true),
            shadow(0x0000003d, 16., 56., 0., false),
            shadow(0x0000003d, 4., 16., 0., false),
            shadow(0x0000003d, 1., 2., 0., false),
            shadow(0x0000001a, 0., 0., 1., false),
        ],
        (DesignTheme::Mouve, false) => vec![
            shadow(0x00000014, 24., 40., -12., false),
            shadow(0x0000000a, 16., 28., -8., false),
            shadow(0x0000000a, 4., 6., -2., false),
            shadow(0x0000000a, 0., 2., 0., false),
            shadow(0x0000000a, 0., 0., 1., false),
        ],
        _ => vec![
            shadow(0x0000000f, 2., 8., 0., false),
            shadow(0x00000008, -6., 12., 0., false),
            shadow(0x00000014, 14., 28., 0., false),
        ],
    }
}

pub fn card(p: Palette) -> Div {
    col()
        .bg(p.card)
        .rounded(px(p.radius.card))
        .border_1()
        .border_color(p.edge)
        .shadow(surface_shadows(p))
        .overflow_hidden()
        .min_w_0()
}
pub fn badge(value: impl Into<SharedString>, color: Rgba, p: Palette) -> Div {
    row()
        .px(px(6.))
        .h(px(20.))
        .rounded(px(p.radius.pill))
        .bg(color.alpha(0.12))
        .flex_shrink_0()
        .child(
            text(value, 12., color)
                .font_weight(FontWeight::MEDIUM)
                .whitespace_nowrap(),
        )
}
pub use super::focus::Button;

impl Palette {
    pub fn hit(&self, id: impl Into<ElementId>, label: impl Into<SharedString>) -> Button {
        let (ring, gap) = (self.blue, self.panel);
        Button::new(row().id(id))
            .role(Role::Button)
            .aria_label(label)
            .cursor_pointer()
            .active(|s| s.opacity(0.76))
            // Mask the shadow's center on transparent buttons and separate
            // the ring from filled buttons without changing layout.
            .focus_visible(move |s| {
                s.shadow(vec![
                    BoxShadow::new(px(0.), px(0.), ring.into()).spread_radius(px(4.)),
                    BoxShadow::new(px(0.), px(0.), gap.into()).spread_radius(px(2.)),
                ])
            })
    }
}
pub fn tool(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    glyph: Icon,
    p: Palette,
) -> Button {
    let label = label.into();
    motion::feedback(p.hit(id, label.clone()), rgba(0), p.hover, p)
        .size(px(32.))
        .tooltip(move |w, cx| Tooltip::new(label.clone()).build(w, cx))
        .flex_shrink_0()
        .rounded(px(p.radius.pill))
        .justify_center()
        .child(icon(glyph, 18., p.dim))
}
pub fn action(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    glyph: Option<Icon>,
    primary: bool,
    p: Palette,
) -> Button {
    let value = label.into();
    let (fg, bg, hover) = if primary {
        (
            p.on_primary,
            p.primary,
            blend(p.primary, p.on_primary, 0.10),
        )
    } else {
        (p.ink, p.surface_alt, p.surface_alt.blend(p.hover))
    };
    button(id, value, glyph, fg, bg, hover, p)
}
pub fn tinted_action(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    glyph: Option<Icon>,
    p: Palette,
) -> Button {
    // Reuse the two soft surfaces checked for contrast with custom accents.
    button(
        id,
        label.into(),
        glyph,
        p.nav.foreground,
        p.nav.background.blend(p.nav.badge),
        p.nav.background,
        p,
    )
}
pub fn danger(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    glyph: Option<Icon>,
    p: Palette,
) -> Button {
    button(
        id,
        label.into(),
        glyph,
        rgb(0xffffff),
        p.danger,
        blend(p.danger, rgb(0x180306), 0.1),
        p,
    )
}
fn button(
    id: impl Into<ElementId>,
    value: SharedString,
    glyph: Option<Icon>,
    fg: Rgba,
    bg: Rgba,
    hover: Rgba,
    p: Palette,
) -> Button {
    motion::feedback(p.hit(id, value.clone()), bg, hover, p)
        .when(super::i18n::rtl(), |s| s.flex_row_reverse())
        .px(px(16.))
        .h(px(36.))
        .gap(px(8.))
        .rounded(px(p.radius.pill))
        .justify_center()
        .flex_shrink_0()
        .when_some(glyph, |s, ic| s.child(icon(ic, 16., fg)))
        .child(
            text(value, 14., fg)
                .font_weight(FontWeight::MEDIUM)
                .whitespace_nowrap(),
        )
}
pub fn link(id: impl Into<ElementId>, label: impl Into<SharedString>, p: Palette) -> Button {
    let value = label.into();
    p.hit(id, value.clone())
        .gap(px(5.))
        .h(px(29.))
        .rounded(px(p.radius.row))
        .px(px(7.))
        .flex_shrink_0()
        .hover(move |s| s.bg(p.tint))
        .child(text(value, 13., p.blue).font_weight(FontWeight::MEDIUM))
}
pub fn switch(on: bool, p: Palette) -> Div {
    div()
        .w(px(40.))
        .h(px(20.))
        .flex_shrink_0()
        .child(motion::Switch { on, p })
}
pub fn segments(p: Palette) -> Div {
    row()
        .p(px(4.))
        .rounded(px(p.radius.pill))
        .bg(p.soft)
        .flex_shrink_0()
}
pub fn segment(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    active: bool,
    p: Palette,
) -> Button {
    let value = label.into();
    p.hit(id, value.clone())
        .aria_selected(active)
        .justify_center()
        .h(px(32.))
        .rounded(px(p.radius.pill))
        .px(px(12.))
        .when(!active, |s| s.hover(move |s| s.bg(p.hover)))
        .child(
            text(value, 14., if active { p.ink } else { p.muted })
                .font_weight(FontWeight::MEDIUM)
                .min_w_0()
                .truncate(),
        )
}
pub fn drag_bar() -> Div {
    div().on_mouse_down(MouseButton::Left, |event, window, _| {
        if event.click_count == 2 {
            window.zoom_window();
        } else {
            window.start_window_move();
        }
    })
}
pub fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Rule => t("Rule"),
        Mode::Global => t("Global"),
        Mode::Direct => t("Direct"),
    }
}
pub fn latency(delay: Delay, p: Palette) -> (String, Rgba) {
    match delay {
        Delay::Measured(n) => (
            format!("{n} ms"),
            if n < 180 {
                p.green
            } else if n < 500 {
                p.amber
            } else {
                p.red
            },
        ),
        Delay::Timeout => (t("Timeout").into(), p.red),
        Delay::Error => (t("Failed").into(), p.red),
        Delay::Testing => (t("Testing").into(), p.blue),
        Delay::Untested => ("—".into(), p.muted),
    }
}
pub fn rate(n: u64) -> String {
    if n == 0 {
        "0 B/s".into()
    } else {
        format!("{}/s", bytes(n))
    }
}
pub fn empty(
    glyph: Icon,
    title: impl Into<SharedString>,
    detail: impl Into<SharedString>,
    p: Palette,
) -> Div {
    col()
        .flex_1()
        .min_h(px(128.))
        .gap(px(6.))
        .items_center()
        .justify_center()
        .child(icon(glyph, 35., p.blue).mb(px(6.)))
        .child(strong(title, 16., p.ink))
        .child(text(detail, 13., p.muted).max_w(px(480.)).text_center())
}
pub fn scroll(id: impl Into<ElementId>) -> Stateful<Div> {
    col()
        .id(id)
        .flex_1()
        .w_full()
        .min_h_0()
        .gap(px(12.))
        .overflow_y_scroll()
}
