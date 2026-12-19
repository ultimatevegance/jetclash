use super::*;
use gpui_kit::base::FocusTrapElement;
use qrcode::{Color, QrCode};
use std::sync::Weak;

pub(super) struct Share {
    id: Uuid,
    session: Uuid,
    original: Weak<State>,
    view: View,
}

enum View {
    Masked,
    Visible(Arc<QrCode>),
    TooLong,
}

fn address(state: &State, id: Uuid) -> Option<&str> {
    let url = &state.profile(id).ok()?.source.as_ref()?.url;
    if url.trim() != url || url.contains(char::is_control) {
        return None;
    }
    jetclash::data::web_url(url).ok()?;
    Some(url)
}

impl Share {
    fn new(state: &Arc<State>, id: Uuid) -> Option<Self> {
        address(state, id)?;
        Some(Self {
            id,
            session: Uuid::new_v4(),
            original: Arc::downgrade(state),
            view: View::Masked,
        })
    }

    fn current(&self, state: &Arc<State>) -> bool {
        self.original.as_ptr() == Arc::as_ptr(state)
    }

    pub(super) fn hide(&mut self) {
        self.view = View::Masked;
        self.session = Uuid::new_v4();
    }

    fn reveal(&mut self, state: &Arc<State>, session: Uuid) {
        if self.session != session || !self.current(state) || !matches!(self.view, View::Masked) {
            return;
        }
        let Some(url) = address(state, self.id) else {
            return;
        };
        // Even a purely numeric version 40 QR cannot exceed 7089 digits.
        self.view = match (url.len() <= 7089).then(|| QrCode::new(url.as_bytes())) {
            Some(Ok(code)) => View::Visible(Arc::new(code)),
            _ => View::TooLong,
        };
    }

    fn copy_address<'a>(&self, state: &'a Arc<State>, session: Uuid) -> Option<&'a str> {
        if self.session != session || !self.current(state) || matches!(self.view, View::Masked) {
            return None;
        }
        address(state, self.id)
    }
}

// Keep the matrix out of the image cache. A pending paint cannot retain it
// after the dialog is closed or masked again.
fn qr_canvas(code: Weak<QrCode>) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, w, _| {
            let Some(code) = code.upgrade() else {
                return;
            };
            let n = code.width();
            let scale = w.scale_factor();
            let side = f32::from(bounds.size.width.min(bounds.size.height)) * scale;
            // Four white modules on each edge, with integral device pixels.
            let unit = (side / (n + 8) as f32).floor();
            if unit < 1. {
                return;
            }
            let margin = (side - unit * n as f32) / 2.;
            let origin = |v: Pixels| (f32::from(v) * scale + margin).round();
            let left = origin(bounds.left());
            let top = origin(bounds.top());
            let cell = px(unit / scale);
            for y in 0..n {
                let mut x = 0;
                while x < n {
                    if code[(x, y)] == Color::Light {
                        x += 1;
                        continue;
                    }
                    let start = x;
                    while x < n && code[(x, y)] == Color::Dark {
                        x += 1;
                    }
                    let at = point(
                        px((left + start as f32 * unit) / scale),
                        px((top + y as f32 * unit) / scale),
                    );
                    let run = Bounds::new(at, size(cell * (x - start) as f32, cell));
                    w.paint_quad(fill(run, rgb(0x000000)));
                }
            }
        },
    )
    .size_full()
}

impl JetClash {
    pub(super) fn open_share(&mut self, id: Uuid, w: &mut Window, cx: &mut Context<Self>) {
        if self.modal() {
            return;
        }
        let Some(share) = Share::new(&self.state, id) else {
            return;
        };
        self.profile_menu = None;
        self.notice = None;
        self.share = Some(share);
        self.modal_focus.focus(w, cx);
        cx.notify();
    }

    pub(super) fn close_share(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.share.take().is_some() {
            self.focus.focus(w, cx);
            cx.notify();
        }
    }

    pub(super) fn share_changed(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.share.as_ref().is_some_and(|s| !s.current(&self.state)) {
            self.close_share(w, cx);
        }
    }

    pub(super) fn share_overlay(
        &self,
        p: Palette,
        width: f32,
        height: f32,
        cx: &Context<Self>,
    ) -> Div {
        let Some(share) = self.share.as_ref().filter(|s| s.current(&self.state)) else {
            return div();
        };
        let session = share.session;
        let modal = dialog::Modal::new(p, width, height, 420.);
        // Reserve four quiet modules around even the largest QR at 1x.
        let side = (modal.height - 2. * modal.padding - 3. * modal.gap - 164.)
            .min(modal.content_width())
            .clamp(192., 320.);
        let square = center()
            .size(px(side))
            .rounded(px(p.radius.field))
            .flex_shrink_0();
        let preview = match &share.view {
            View::Masked => square.bg(p.surface_alt).child(
                col()
                    .items_center()
                    .gap(px(12.))
                    .child(icon(Icon::EyeOff, 32., p.muted))
                    .child(strong(t("二维码已隐藏", "QR code hidden"), 14., p.dim))
                    .child(
                        action(
                            "share-reveal",
                            t("显示二维码", "Show QR code"),
                            Some(Icon::Eye),
                            true,
                            p,
                        )
                        .on_click(cx.listener(move |app, _, w, cx| {
                            if let Some(s) = &mut app.share
                                && s.session == session
                            {
                                s.reveal(&app.state, session);
                                // The focused button is removed in the next frame.
                                // Keep Escape and Tab inside the share dialog.
                                app.modal_focus.focus(w, cx);
                                cx.notify();
                            }
                        })),
                    ),
            ),
            View::Visible(code) => square
                .bg(rgb(0xffffff))
                .child(qr_canvas(Arc::downgrade(code))),
            View::TooLong => square.bg(p.surface_alt).p(px(16.)).child(
                text(
                    t(
                        "地址过长，无法生成二维码。可复制地址。",
                        "URL too long for a QR code. Copy the URL instead.",
                    ),
                    14.,
                    p.dim,
                )
                .whitespace_normal(),
            ),
        };
        let footer = center()
            .gap(px(8.))
            .flex_wrap()
            .flex_shrink_0()
            .min_h(px(36.))
            .when(matches!(share.view, View::Masked), |s| {
                s.child(
                    text(
                        t("二维码仅在本机生成", "QR code generated on this device"),
                        12.,
                        p.dim,
                    )
                    .line_height(px(16.))
                    .whitespace_normal(),
                )
            })
            .when(!matches!(share.view, View::Masked), |s| {
                s.child(
                    action(
                        "share-hide",
                        t("隐藏", "Hide"),
                        Some(Icon::EyeOff),
                        false,
                        p,
                    )
                    .on_click(cx.listener(move |app, _, w, cx| {
                        if let Some(s) = &mut app.share
                            && s.session == session
                        {
                            s.hide();
                            app.modal_focus.focus(w, cx);
                            cx.notify();
                        }
                    })),
                )
                .child(
                    action(
                        "share-copy",
                        t("复制地址", "Copy URL"),
                        Some(Icon::Copy),
                        true,
                        p,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if let Some(url) = app
                            .share
                            .as_ref()
                            .and_then(|s| s.copy_address(&app.state, session))
                        {
                            app.copy(url.to_owned(), cx);
                        }
                    })),
                )
            });
        let warning = t(
            "任何人都可通过二维码或地址使用你的订阅。请勿公开截图，注意剪贴板泄露。",
            "Anyone with the code or URL can use your subscription. Keep screenshots and clipboard history private.",
        );
        let body = col()
            .id("share-body")
            .min_h_0()
            .overflow_y_scroll()
            .gap(px(modal.gap))
            .child(
                row()
                    .flex_shrink_0()
                    .gap(px(8.))
                    .rounded(px(p.radius.sm))
                    .p(px(12.))
                    .bg(p.amber.alpha(0.1))
                    .child(icon(Icon::Warning, 16., p.amber))
                    .child(
                        text(warning, 12., p.ink)
                            .line_height(px(16.))
                            .flex_1()
                            .min_w_0()
                            .whitespace_normal(),
                    ),
            )
            .child(center().flex_shrink_0().child(preview));
        let frame = modal
            .frame()
            .child(
                modal
                    .header(Icon::Link, t("分享订阅", "Share subscription"), false)
                    .child(spacer())
                    .child(
                        tool("share-close", t("关闭", "Close"), Icon::X, p)
                            .on_click(cx.listener(|app, _, w, cx| app.close_share(w, cx))),
                    ),
            )
            .child(body)
            .child(footer)
            .focus_trap("share-modal", &self.modal_focus);
        modal.overlay(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::{Arc, Share, State, Uuid, View};
    use jetclash::data::Source;

    fn remote(url: &str) -> Arc<State> {
        let mut state = State::default();
        state.profiles[0].source = Some(Source {
            url: url.into(),
            timeout_secs: 30,
            ..Default::default()
        });
        Arc::new(state)
    }

    #[test]
    fn rejects_missing_local_and_invalid_sources() {
        let local = Arc::new(State::default());
        assert!(Share::new(&local, local.active).is_none());
        for url in [
            "file:///test",
            "https://user:pass@example.invalid",
            "https://x\n",
            "",
        ] {
            let state = remote(url);
            assert!(Share::new(&state, state.active).is_none());
        }
        let state = remote("http://example.invalid");
        assert!(Share::new(&state, Uuid::nil()).is_none());
    }

    #[test]
    fn only_explicit_reveal_allows_copy_and_close_releases_matrix() {
        let url = "https://example.invalid/a%2Fb?k=1&k=2#tag";
        let state = remote(url);
        let mut share = Share::new(&state, state.active).unwrap();
        let session = share.session;
        assert!(share.copy_address(&state, session).is_none());
        share.reveal(&state, session);
        let View::Visible(code) = &share.view else {
            panic!("expected QR")
        };
        let paint = Arc::downgrade(code);
        assert_eq!(share.copy_address(&state, session), Some(url));
        drop(share);
        assert!(paint.upgrade().is_none());
        let mut reopened = Share::new(&state, state.active).unwrap();
        reopened.reveal(&state, session);
        assert!(matches!(reopened.view, View::Masked));
        assert!(reopened.copy_address(&state, reopened.session).is_none());
    }

    #[test]
    fn hiding_revokes_old_controls_and_releases_the_code() {
        let state = remote("http://example.invalid/sub");
        let mut share = Share::new(&state, state.active).unwrap();
        let session = share.session;
        share.reveal(&state, session);
        let View::Visible(code) = &share.view else {
            panic!("expected QR")
        };
        let paint = Arc::downgrade(code);
        share.hide();
        assert!(paint.upgrade().is_none());
        share.reveal(&state, session);
        assert!(matches!(share.view, View::Masked));
        share.reveal(&state, share.session);
        assert!(share.copy_address(&state, session).is_none());
        assert!(share.copy_address(&state, share.session).is_some());
    }

    #[test]
    fn replaced_state_invalidates_reveal_and_copy() {
        let state = remote("https://example.invalid/original");
        let mut replaced = state.clone();
        let mut share = Share::new(&state, state.active).unwrap();
        Arc::make_mut(&mut replaced).profiles[0]
            .source
            .as_mut()
            .unwrap()
            .url
            .push_str("/new");
        share.reveal(&replaced, share.session);
        assert!(matches!(share.view, View::Masked));
        share.reveal(&state, share.session);
        assert!(!share.current(&replaced));
        assert!(share.copy_address(&replaced, share.session).is_none());
    }

    #[test]
    fn oversized_url_has_a_gated_copy_fallback() {
        let url = format!("https://example.invalid/{}", "x".repeat(3200));
        let state = remote(&url);
        let mut share = Share::new(&state, state.active).unwrap();
        assert!(share.copy_address(&state, share.session).is_none());
        share.reveal(&state, share.session);
        assert!(matches!(share.view, View::TooLong));
        assert_eq!(
            share.copy_address(&state, share.session),
            Some(url.as_str())
        );
    }
}
