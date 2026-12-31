use super::*;
use gpui_kit::TestSupportExt;
use jetclash_desktop::{TrayColor, TrayStyle, tray_mode_color};

fn styles() -> [(Label, TrayStyle, Label); 6] {
    [
        ("tray-style-fly-cat", TrayStyle::FlyCat, t("FlyCat")),
        ("tray-style-purple-jet", TrayStyle::PurpleJet, t("Jet")),
        (
            "tray-style-paper-plane",
            TrayStyle::PaperPlane,
            t("Paper plane"),
        ),
        ("tray-style-paw", TrayStyle::Paw, t("Paw")),
        ("tray-style-rocket", TrayStyle::Rocket, t("Rocket")),
        ("tray-style-cat", TrayStyle::Cat, t("Cat")),
    ]
}

pub(super) fn matches(query: &str) -> bool {
    query.is_empty()
        || [
            "tray icon",
            "menu bar icon",
            "flycat",
            t("Desktop"),
            t("Tray icon"),
            t("Menu bar icon"),
        ]
        .into_iter()
        .chain(styles().into_iter().flat_map(|(id, _, name)| [id, name]))
        .any(|s| s.to_lowercase().contains(query))
}

#[derive(Default)]
pub(super) struct Picker {
    dark: bool,
    images: Vec<(TrayStyle, Option<Label>, Arc<Image>)>,
}

impl Picker {
    fn sync(&mut self, dark: bool) {
        if self.dark != dark {
            self.images.clear();
            self.dark = dark;
        }
    }

    fn image(&mut self, style: TrayStyle, mode: Option<Label>) -> Arc<Image> {
        if let Some((_, _, image)) = self
            .images
            .iter()
            .find(|(s, m, _)| (*s, *m) == (style, mode))
        {
            return image.clone();
        }
        let bytes = match mode {
            Some(mode) => style.mode_preview(TrayColor::Status, self.dark, mode),
            None => style.silhouette(self.dark),
        }
        .unwrap_or_else(|_| style.template_png().into());
        let image = Arc::new(Image::from_bytes(ImageFormat::Png, bytes.to_vec()));
        self.images.push((style, mode, image.clone()));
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
        .gap(px(if stacked { 5. } else { 8. }))
        .py(px(10.))
        .px(px(4.))
        .rounded(px(p.radius.row))
        .border_1()
        .border_color(if selected { p.primary } else { p.edge })
        .when(selected, |s| s.bg(p.tint))
        .when(!selected, |s| s.hover(move |s| s.bg(p.hover)))
        .child(
            img(image)
                .size(px(24.))
                .flex_shrink_0()
                .when(!selected, |s| s.opacity(0.78)),
        )
        .child(
            text(label, 12., if selected { p.ink } else { p.dim })
                .font_weight(FontWeight::MEDIUM)
                .min_w_0()
                .text_center(),
        )
}

impl JetClash {
    pub(super) fn tray_icon_controls(&mut self, width: f32, p: Palette, cx: &Context<Self>) -> Div {
        let prefs = self.display_preferences();
        let style = prefs.tray_style;
        let labeled = cfg!(target_os = "macos") && prefs.tray_mode_label;
        let speed = cfg!(target_os = "macos") && prefs.tray_speed;
        let mode = self.state.network.mode.as_str();
        let picker = &mut self.settings.tray_icon;
        picker.sync(p.dark);
        let title = if cfg!(target_os = "macos") {
            t("Menu bar icon")
        } else {
            t("Tray icon")
        };
        let legend = flow()
            .gap(px(14.))
            .flex_wrap()
            .children(Mode::ALL.map(|mode| {
                let key = mode.as_str();
                let label = mode_name(mode);
                flow()
                    .id(format!("tray-sample-{key}"))
                    .test_support()
                    .role(Role::Group)
                    .aria_label(label)
                    .gap(px(5.))
                    .child(dot(rgb(tray_mode_color(key)), 8.))
                    .child(text(label, 12., p.dim))
            }));
        let header = flow()
            .flex_wrap()
            .justify_between()
            .child(text(title, 14., p.ink).font_weight(FontWeight::MEDIUM))
            .child(legend);
        let mut panel = card(p)
            .id("tray-icon-preview")
            .test_support()
            .role(Role::Group)
            .aria_label(title)
            .flex_shrink_0()
            .p(px(16.))
            .gap(px(12.))
            .child(header);
        let columns = if width < 720. { 3 } else { 6 };
        let stacked = width / (columns as f32) < 155.;
        for group in styles().chunks(columns) {
            let mut options = flow().items_stretch();
            for &(id, next, label) in group {
                let selected = style == next;
                let icon = picker.image(next, selected.then_some(mode));
                options = options.child(choice(id, label, icon, selected, stacked, p).on_click(
                    cx.listener(move |app, _, _, cx| {
                        if app.display_preferences().tray_style != next {
                            app.prefs(cx, |prefs| prefs.tray_style = next);
                        }
                    }),
                ));
            }
            panel = panel.child(options);
        }
        if speed || labeled {
            const SAMPLE_SPEED: &str = "↓1.85 MB/s  ↑12.4 KB/s";
            let label = mode_name(self.state.network.mode);
            let mut sample = vec![t("Preview")];
            if labeled {
                sample.push(label);
            }
            if speed {
                sample.push(SAMPLE_SPEED);
            }
            panel = panel.child(
                flow()
                    .id("tray-status-sample")
                    .test_support()
                    .role(Role::Group)
                    .aria_label(sample.join(" · "))
                    .flex_wrap()
                    .child(text(t("Preview"), 12., p.muted))
                    .child(
                        row()
                            .gap(px(6.))
                            .child(img(picker.image(style, Some(mode))).size(px(19.)))
                            .when(labeled, |s| s.child(strong(label, 12., p.ink)))
                            .when(speed, |s| {
                                s.child(text(SAMPLE_SPEED, 11., p.ink).font_family("Menlo"))
                            }),
                    ),
            );
        }
        div().flex_shrink_0().child(panel)
    }
}

#[cfg(test)]
mod tests {
    use super::{Arc, Picker, TrayStyle, matches, styles};

    #[test]
    fn only_selected_icon_previews_the_current_mode_and_theme() {
        let mut picker = Picker::default();
        for (_, style, _) in styles() {
            let plain = picker.image(style, None);
            let selected = picker.image(style, Some("rule"));
            assert!(!Arc::ptr_eq(&plain, &selected));
            assert!(Arc::ptr_eq(&selected, &picker.image(style, Some("rule"))));
            assert!(!Arc::ptr_eq(
                &selected,
                &picker.image(style, Some("global"))
            ));
            picker.sync(!picker.dark);
            assert!(!Arc::ptr_eq(&plain, &picker.image(style, None)));
            assert!(!Arc::ptr_eq(&selected, &picker.image(style, Some("rule"))));
        }
    }

    #[test]
    fn search_covers_all_choices() {
        assert_eq!(styles().map(|(_, style, _)| style), TrayStyle::ALL);
        for (_, _, name) in styles() {
            assert!(matches(&name.to_lowercase()));
        }
        assert!(!matches("png"));
        assert!(matches("tray icon") && matches("menu bar"));
        assert!(!matches("controller"));
    }
}
