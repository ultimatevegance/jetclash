//! Motion is sampled against element IDs. A traffic sample can invalidate a
//! view many times a second without restarting any animation.
use super::*;
use gpui_kit::base::motion::{Easing, Presence, PresenceSample, Transition, transition};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::Duration,
};

fn policy(p: Palette, millis: u64, curve: Easing) -> Transition {
    let (millis, curve) = if p.radius.card == 0. {
        (80, Easing::Linear)
    } else {
        (millis, curve)
    };
    Transition::new(Duration::from_millis(millis)).easing(curve)
}

pub fn ease(p: Palette, ms: u64) -> Transition {
    policy(p, ms, Easing::Ease)
}

pub fn glide(p: Palette, ms: u64) -> Transition {
    policy(
        p,
        ms,
        Easing::CubicBezier {
            x1: 0.32,
            y1: 0.72,
            x2: 0.,
            y2: 1.,
        },
    )
}

fn presence(
    id: &'static str,
    visible: bool,
    p: Palette,
    durations: (u64, u64),
    w: &mut Window,
    cx: &mut App,
) -> PresenceSample {
    let ms = if visible { durations.0 } else { durations.1 };
    Presence::new(id, visible)
        .transition(glide(p, ms))
        .sample(w, cx)
}

/// Persist geometry only. Editors, confirmation closures and QR codes must
/// be dropped as soon as the user closes a window, even while it fades out.
#[derive(Default)]
pub struct ModalLayer {
    last: Rc<Cell<Size<Pixels>>>,
}

impl ModalLayer {
    pub fn render(
        &self,
        content: Option<Div>,
        p: Palette,
        w: &mut Window,
        cx: &mut App,
    ) -> Option<Div> {
        let visible = content.is_some();
        let panel = presence("dialog-surface", visible, p, (250, 100), w, cx);
        let scrim = presence("dialog-backdrop", visible, p, (150, 100), w, cx);
        if !panel.should_render() && !scrim.should_render() {
            return None;
        }
        let last = self.last.clone();
        // Only the shell scales around the center. Keeping the text layout
        // fixed avoids rewrapping fields or moving a focused insertion point.
        let outset = relative((1. - panel.progress) * if visible { -0.025 } else { 0.025 });
        let shell = div()
            .absolute()
            .top(outset)
            .bottom(outset)
            .left(outset)
            .right(outset)
            .rounded(px(p.radius.card))
            .bg(p.panel)
            .border_1()
            .border_color(p.edge)
            .shadow(overlay_shadows(p));
        let mut frame = col()
            .min_h_0()
            .max_h_full()
            .relative()
            .opacity(panel.progress)
            .child(shell);
        if let Some(content) = content {
            frame = frame
                .child(content)
                .on_children_prepainted(move |bounds, _, _| {
                    if let Some(content) = bounds.last() {
                        last.set(content.size);
                    }
                });
        } else {
            let size = last.get();
            frame = frame.w(size.width).h(size.height);
        }
        Some(
            center()
                .absolute()
                .inset_0()
                .occlude()
                .bg(p.scrim.alpha(p.scrim.a * scrim.progress))
                .child(frame),
        )
    }
}

pub struct Toast {
    pub alpha: f32,
    pub offset: f32,
}

impl Toast {
    pub fn sample(visible: bool, p: Palette, w: &mut Window, cx: &mut App) -> Option<Self> {
        let position = presence("toast-slide", visible, p, (350, 250), w, cx);
        let opacity = presence("toast-opacity", visible, p, (150, 150), w, cx);
        position.should_render().then_some(Self {
            alpha: opacity.progress,
            offset: (1. - position.progress) * 24.,
        })
    }
}

fn mix(from: Rgba, to: Rgba, f: f32) -> Rgba {
    blend(from, to, f).alpha(from.a + (to.a - from.a) * f)
}

#[derive(IntoElement)]
pub struct Switch {
    pub on: bool,
    pub p: Palette,
}

impl RenderOnce for Switch {
    fn render(self, w: &mut Window, cx: &mut App) -> impl IntoElement {
        let Self { on, p } = self;
        let value = if on { 1.0_f32 } else { 0. };
        let t = transition("switch-track", value, ease(p, 250), w, cx);
        let x = transition("switch-thumb", value, glide(p, 300), w, cx);
        let x = if super::super::i18n::rtl() { 1. - x } else { x };
        let off = blend(p.panel, p.ink, if p.dark { 0.14 } else { 0.16 });
        let thumb = mix(rgb(0xffffff), p.on_primary, t);
        row()
            .size_full()
            .rounded(px(p.radius.pill))
            .bg(mix(off, p.primary, t))
            .child(
                div()
                    .ml(px(2. + 14. * x))
                    .w(px(22.))
                    .h(px(16.))
                    .rounded(px(p.radius.pill))
                    .bg(thumb)
                    .shadow_sm(),
            )
    }
}

#[derive(Default, Clone, Copy, PartialEq)]
struct Interaction {
    hovered: bool,
    pressed: bool,
}

/// Paint only the moving surface, leaving the hit rectangle and sibling
/// measurements alone. Capture release outside the original hit rectangle.
pub fn feedback(button: Button, bg: Rgba, hover: Rgba, p: Palette) -> Button {
    let state = Rc::new(RefCell::new(None::<Entity<Interaction>>));
    let change = |edit: fn(&mut Interaction)| {
        let state = state.clone();
        move |cx: &mut App| {
            if let Some(entity) = &*state.borrow() {
                entity.update(cx, |value, cx| {
                    let old = *value;
                    edit(value);
                    if old != *value {
                        cx.notify();
                    }
                })
            }
        }
    };
    let enter = change(|s| s.hovered = true);
    let leave = change(|s| *s = Interaction::default());
    let press = change(|s| s.pressed = true);
    let release = change(|s| s.pressed = false);
    let cancel = change(|s| s.pressed = false);
    button
        .relative()
        .on_hover(move |over, _, cx| if *over { enter(cx) } else { leave(cx) })
        .on_mouse_down(MouseButton::Left, move |_, _, cx| press(cx))
        .on_mouse_up(MouseButton::Left, move |_, _, cx| release(cx))
        .on_mouse_up_out(MouseButton::Left, move |_, _, cx| cancel(cx))
        .child(
            canvas(
                move |_, w, cx| {
                    let entity =
                        w.use_keyed_state("interaction", cx, |_, _| Interaction::default());
                    let interaction = *entity.read(cx);
                    *state.borrow_mut() = Some(entity);
                    let hovered =
                        transition("hover", f32::from(interaction.hovered), ease(p, 100), w, cx);
                    let pressed =
                        transition("press", f32::from(interaction.pressed), ease(p, 250), w, cx);
                    (mix(bg, hover, hovered), pressed)
                },
                move |b, (color, pressed), w, _| {
                    if color.a == 0. {
                        return;
                    }
                    let inset = point(
                        b.size.width * pressed * 0.015,
                        b.size.height * pressed * 0.015,
                    );
                    let bounds = Bounds::new(
                        b.origin + inset,
                        size(b.size.width - inset.x * 2., b.size.height - inset.y * 2.),
                    );
                    w.paint_quad(
                        fill(bounds, color)
                            .corner_radii(px(p.radius.pill).min(bounds.size.height * 0.5)),
                    );
                },
            )
            .absolute()
            .inset_0(),
        )
}

/// The indicator follows measured children, including unequal translations,
/// reversed layouts and wrapping. Relative coordinates prevent scroll lag.
pub fn track(p: Palette, id: &'static str, selected: Option<usize>) -> Div {
    indicator(segments(p), p, id, selected, p.selection)
}

pub fn navigation(p: Palette, selected: Option<usize>) -> Div {
    indicator(col(), p, "navigation", selected, p.nav.background)
}

fn indicator(
    container: Div,
    p: Palette,
    id: &'static str,
    selected: Option<usize>,
    color: Rgba,
) -> Div {
    let frame = Rc::new(Cell::new(None::<Bounds<Pixels>>));
    let paint = frame.clone();
    container
        .relative()
        .child(
            canvas(
                |_, _, _| (),
                move |b, _, w, _| {
                    if let Some(mut rect) = paint.get() {
                        rect.origin += b.origin;
                        w.paint_quad(
                            fill(rect, color)
                                .corner_radii(px(p.radius.pill).min(rect.size.height * 0.5)),
                        );
                    }
                },
            )
            .absolute()
            .inset_0(),
        )
        .on_children_prepainted(move |children, w, cx| {
            if let Some(index) = selected
                && let Some(&bounds) = children.get(index + 1)
            {
                let local = Bounds::new(bounds.origin - children[0].origin, bounds.size);
                let mut rect = transition((id, "indicator"), local, glide(p, 250), w, cx);
                // The sidebar itself is already animated. A second width
                // interpolation would lag behind it and clip the trailing cap.
                if id == "navigation" {
                    rect.origin.x = local.origin.x;
                    rect.size.width = local.size.width;
                }
                frame.set(Some(rect));
            }
        })
}
