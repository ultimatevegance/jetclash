use super::*;
use gpui_kit::TestSupportExt;
use jetclash_desktop::{TrayColor, TrayStyle};

fn styles() -> [(Label, TrayStyle, Label); 4] {
    [
        ("tray-style-fly-cat", TrayStyle::FlyCat, t("FlyCat")),
        (
            "tray-style-purple-jet",
            TrayStyle::PurpleJet,
            t("Purple jet"),
        ),
        (
            "tray-style-paper-plane",
            TrayStyle::PaperPlane,
            t("Paper plane"),
        ),
        ("tray-style-paw", TrayStyle::Paw, t("Paw")),
    ]
}

fn colors() -> [(Label, TrayColor, Label); 3] {
    [
        ("tray-color-mono", TrayColor::Mono, t("Monochrome")),
        ("tray-color-colored", TrayColor::Colored, t("Colored")),
        ("tray-color-status", TrayColor::Status, t("Status colors")),
    ]
}

pub(super) fn matches(query: &str) -> bool {
    query.is_empty()
        || [
            "tray icon",
            "menu bar icon",
            "flycat",
            "color",
            t("Desktop"),
            t("Tray icon"),
            t("Menu bar icon"),
        ]
        .into_iter()
        .chain(styles().into_iter().flat_map(|(id, _, name)| [id, name]))
        .chain(colors().into_iter().flat_map(|(id, _, name)| [id, name]))
        .any(|s| s.to_lowercase().contains(query))
}

#[derive(Default)]
pub(super) struct Picker {
    dark: bool,
    images: Vec<(TrayStyle, TrayColor, Arc<Image>)>,
}

impl Picker {
    fn sync(&mut self, dark: bool) {
        if cfg!(target_os = "macos") && self.dark != dark {
            // Only the monochrome AppKit template simulates the foreground.
            self.images
                .retain(|(_, color, _)| *color != TrayColor::Mono);
            self.dark = dark;
        }
    }

    fn image(&mut self, style: TrayStyle, color: TrayColor) -> Arc<Image> {
        if let Some((_, _, image)) = self
            .images
            .iter()
            .find(|(s, c, _)| (*s, *c) == (style, color))
        {
            return image.clone();
        }
        let bytes = style
            .settings_preview(color, self.dark)
            .unwrap_or_else(|_| style.preview_png().into());
        let image = Arc::new(Image::from_bytes(ImageFormat::Png, bytes.to_vec()));
        self.images.push((style, color, image.clone()));
        image
    }
}

fn flow() -> Div {
    row()
        .gap(px(8.))
        .when(i18n::rtl(), |s| s.flex_row_reverse())
}

fn choice(
    id: Label,
    label: Label,
    image: Arc<Image>,
    selected: bool,
    stacked: bool,
    p: Palette,
) -> Button {
    p.hit(id, label)
        .aria_selected(selected)
        .flex_1()
        .min_w_0()
        .justify_center()
        .when(i18n::rtl(), |s| s.flex_row_reverse())
        .when(stacked, |s| s.flex_col())
        .gap(px(if stacked { 4. } else { 8. }))
        .py(px(8.))
        .px(px(4.))
        .rounded(px(p.radius.row))
        .border_1()
        .border_color(if selected { p.primary } else { p.edge })
        .when(selected, |s| s.bg(p.tint))
        .when(!selected, |s| s.hover(move |s| s.bg(p.hover)))
        .child(img(image).size(px(22.)).flex_shrink_0())
        .child(
            text(label, 12., p.ink)
                .font_weight(FontWeight::MEDIUM)
                .min_w_0()
                .text_center(),
        )
}

impl JetClash {
    pub(super) fn tray_icon_controls(&mut self, width: f32, p: Palette, cx: &Context<Self>) -> Div {
        let prefs = self.display_preferences();
        let (style, color) = (prefs.tray_style, prefs.tray_color);
        let picker = &mut self.settings.tray_icon;
        picker.sync(p.dark);
        let title = if cfg!(target_os = "macos") {
            t("Menu bar icon")
        } else {
            t("Tray icon")
        };
        let caption = format!("{} · {} · {}", t("Preview"), t("Rule"), t("System proxy"));
        let preview = flow()
            .id("tray-icon-preview")
            .test_support()
            .role(Role::Group)
            .aria_label(caption.clone())
            .child(
                img(picker.image(style, color))
                    .size(px(32.))
                    .flex_shrink_0(),
            )
            .child(
                col()
                    .min_w_0()
                    .when(i18n::rtl(), |s| s.items_end().text_right())
                    .child(text(title, 14., p.ink).font_weight(FontWeight::MEDIUM))
                    .child(text(caption, 12., p.muted)),
            );
        let mut glyphs = flow().items_stretch();
        for (id, next, label) in styles() {
            let stacked = width < 680.;
            glyphs = glyphs.child(
                choice(
                    id,
                    label,
                    picker.image(next, color),
                    style == next,
                    stacked,
                    p,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    if app.display_preferences().tray_style != next {
                        app.prefs(cx, |prefs| prefs.tray_style = next);
                    }
                })),
            );
        }
        let mut modes = flow().items_stretch();
        for (id, next, label) in colors() {
            modes = modes.child(
                choice(
                    id,
                    label,
                    picker.image(style, next),
                    color == next,
                    width < 510.,
                    p,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    if app.display_preferences().tray_color != next {
                        app.prefs(cx, |prefs| prefs.tray_color = next);
                    }
                })),
            );
        }
        card(p)
            .flex_shrink_0()
            .p(px(16.))
            .gap(px(12.))
            .child(preview)
            .child(glyphs)
            .child(modes)
    }
}

#[cfg(test)]
mod tests {
    use super::{Arc, Picker, colors, matches, styles};

    #[test]
    fn theme_changes_only_invalidate_previews_that_render_differently() {
        for (_, style, _) in styles() {
            let mut picker = Picker::default();
            let mut previews = colors().map(|(_, color, _)| {
                let light = style.settings_preview(color, false).unwrap();
                let dark = style.settings_preview(color, true).unwrap();
                (color, light != dark, picker.image(style, color))
            });
            for dark in [true, false] {
                picker.sync(dark);
                for (color, changes, previous) in &mut previews {
                    let current = picker.image(style, *color);
                    assert_eq!(
                        !Arc::ptr_eq(previous, &current),
                        *changes,
                        "{style:?} {color:?} dark={dark}"
                    );
                    *previous = current;
                }
                picker.sync(dark);
                for (color, _, current) in &previews {
                    assert!(Arc::ptr_eq(current, &picker.image(style, *color)));
                }
                assert_eq!(picker.images.len(), previews.len());
            }
        }
    }

    #[test]
    fn search_covers_all_choices() {
        for name in styles()
            .map(|(_, _, name)| name)
            .into_iter()
            .chain(colors().map(|(_, _, name)| name))
        {
            assert!(matches(&name.to_lowercase()));
        }
        assert!(!matches("png"));
        assert!(matches("tray icon") && matches("menu bar"));
        assert!(!matches("controller"));
    }
}
