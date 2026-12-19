use super::*;
use gpui_kit::base::motion::transition;
use jetclash::data::DesignTheme;

/// Light and shadow stops sampled from the public HeroUI theme menu. Keep
/// the swatches recognizable when the window appearance or accent changes.
fn swatch(design: DesignTheme) -> (&'static str, u32, u32) {
    use DesignTheme::*;
    match design {
        Default => ("Default", 0x5da1e8, 0x2437f6),
        Sky => ("Sky", 0x5dd5e7, 0x1f8af7),
        Lavender => ("Lavender", 0xee84f9, 0x9f2bfb),
        Mint => ("Mint", 0x53dfbd, 0x30a68e),
        Netflix => ("Netflix", 0xfd7475, 0xff2730),
        Uber => ("Uber", 0x7f7f7f, 0x3f3f3f),
        Brutalism => ("Brutalism", 0xc4c4c4, 0x8c8c8c),
        Glass => ("Glass", 0x8dbeee, 0x606ef6),
        Mouve => ("Mouve", 0xee84f9, 0x9f2bfb),
    }
}

fn flow() -> Div {
    row().when(i18n::rtl(), |s| s.flex_row_reverse())
}

#[derive(IntoElement)]
struct Swatch {
    design: DesignTheme,
    selected: bool,
    p: Palette,
}

impl RenderOnce for Swatch {
    fn render(self, w: &mut Window, cx: &mut App) -> impl IntoElement {
        let p = self.p;
        let (_, start, end) = swatch(self.design);
        let f = transition(
            "ring",
            f32::from(self.selected),
            motion::ease(p, 150),
            w,
            cx,
        );
        center()
            .size(px(48.))
            .rounded_full()
            .border_2()
            .border_color(p.primary.alpha(f))
            .child(div().size(px(40.)).rounded_full().bg(linear_gradient(
                135.,
                linear_color_stop(
                    rgb(start),
                    if self.design == DesignTheme::Glass {
                        0.21
                    } else {
                        0.44
                    },
                ),
                linear_color_stop(rgb(end), 0.81),
            )))
    }
}

impl JetClash {
    pub(super) fn appearance_matches(&self, query: &str) -> bool {
        query.is_empty()
            || [
                "theme",
                "accent",
                "color",
                "hex",
                "font",
                "glass",
                "blur",
                t("主题", "Theme"),
                t("外观模式", "Appearance"),
                t("跟随系统", "System"),
                t("浅色", "Light"),
                t("深色", "Dark"),
                t("主题色与字体", "Accent and font"),
                t("窗口透明度", "Window transparency"),
                t("背景模糊", "Background blur"),
                t("鲜艳配色", "Vibrant palette"),
                t("色彩更饱和，降低对比度", "More saturated, less contrast"),
            ]
            .into_iter()
            .chain(DesignTheme::ALL.map(|theme| swatch(theme).0))
            .any(|s| s.to_lowercase().contains(query))
    }

    pub(super) fn appearance_controls(&self, width: f32, p: Palette, cx: &Context<Self>) -> Div {
        let prefs = self.display_preferences();
        let mut picker = col().gap(px(7.)).flex_shrink_0();
        for designs in DesignTheme::ALL.chunks(4) {
            let mut line = flow().w_full();
            for design in designs.iter().copied() {
                let name = swatch(design).0;
                let selected = prefs.design_theme == design;
                line = line.child(
                    p.hit(("theme", design as usize), name)
                        .aria_selected(selected)
                        .w(relative(0.25))
                        .flex_col()
                        .gap(px(8.))
                        .rounded(px(p.radius.row))
                        .when(!selected, |s| s.hover(move |s| s.bg(p.hover)))
                        .child(Swatch {
                            design,
                            selected,
                            p,
                        })
                        .child(
                            text(name, 12., if selected { p.ink } else { p.muted })
                                .font_weight(FontWeight::MEDIUM)
                                .whitespace_nowrap(),
                        )
                        .on_click(cx.listener(move |app, _, w, cx| {
                            app.prefs(cx, |prefs| prefs.select_theme(design));
                            theme::apply(
                                Palette::new(app.display_preferences(), w.appearance()),
                                cx,
                            );
                        })),
                );
            }
            picker = picker.child(line);
        }
        let vibrant = t("鲜艳配色", "Vibrant palette");
        let colors = card(p)
            .w(px((width * 0.40).clamp(286., 340.)))
            .flex_shrink_0()
            .p(px(16.))
            .gap(px(14.))
            .justify_between()
            .child(picker)
            .child(divider(p))
            .child(
                p.hit("vibrant-palette", vibrant)
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .role(Role::Switch)
                    .aria_toggled(prefs.vibrant_palette.into())
                    .gap(px(8.))
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .gap(px(2.))
                            .when(i18n::rtl(), |s| s.items_end().text_right())
                            .child(text(vibrant, 14., p.ink).font_weight(FontWeight::MEDIUM))
                            .child(text(
                                t("色彩更饱和，降低对比度", "More saturated, less contrast"),
                                12.,
                                p.muted,
                            )),
                    )
                    .child(switch(prefs.vibrant_palette, p))
                    .on_click(cx.listener(|app, _, w, cx| {
                        app.prefs(cx, |pref| pref.vibrant_palette = !pref.vibrant_palette);
                        theme::apply(Palette::new(app.display_preferences(), w.appearance()), cx);
                    })),
            );

        let modes = motion::track(p, "appearance", Some(prefs.appearance as usize))
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .children(
                [
                    (
                        "appearance-system",
                        Appearance::System,
                        t("跟随系统", "System"),
                    ),
                    ("appearance-light", Appearance::Light, t("浅色", "Light")),
                    ("appearance-dark", Appearance::Dark, t("深色", "Dark")),
                ]
                .map(|(id, mode, label)| {
                    segment(id, label, prefs.appearance == mode, p)
                        .flex_1()
                        .min_w_0()
                        .px(px(4.))
                        .on_click(cx.listener(move |app, _, w, cx| {
                            if app.display_preferences().appearance != mode {
                                app.prefs(cx, |pref| pref.appearance = mode);
                                theme::apply(
                                    Palette::new(app.display_preferences(), w.appearance()),
                                    cx,
                                );
                            }
                        }))
                }),
            );
        let custom_label = t("主题色与字体", "Accent and font");
        let blur_label = t("背景模糊", "Background blur");
        let transparency = t("窗口透明度", "Window transparency");
        let appearance_icon = match prefs.appearance {
            Appearance::System => Icon::Monitor,
            Appearance::Light => Icon::Sun,
            Appearance::Dark => Icon::Moon,
        };
        let material = card(p)
            .flex_1()
            .p(px(16.))
            .gap(px(12.))
            .justify_between()
            .child(
                col()
                    .gap(px(8.))
                    .child(
                        flow()
                            .gap(px(8.))
                            .child(icon(appearance_icon, 17., p.dim))
                            .child(
                                text(t("外观模式", "Appearance"), 14., p.ink)
                                    .font_weight(FontWeight::MEDIUM),
                            ),
                    )
                    .child(modes),
            )
            .child(
                p.hit("colors", custom_label)
                    .h(px(36.))
                    .gap(px(8.))
                    .rounded(px(p.radius.row))
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .hover(move |s| s.bg(p.hover))
                    .child(
                        text(custom_label, 14., p.ink)
                            .font_weight(FontWeight::MEDIUM)
                            .min_w_0()
                            .truncate(),
                    )
                    .child(spacer())
                    .child(dot(p.primary, 14.))
                    .child(
                        text(format!("#{}", prefs.accent_hex(p.dark)), 13., p.dim)
                            .whitespace_nowrap(),
                    )
                    .child(icon(
                        if i18n::rtl() { Icon::Left } else { Icon::Right },
                        14.,
                        p.muted,
                    ))
                    .on_click(cx.listener(|app, _, w, cx| app.setting("colors", w, cx))),
            )
            .child(divider(p))
            .child(
                col()
                    .id("glass")
                    .gap(px(4.))
                    .child(
                        flow()
                            .gap(px(6.))
                            .child(
                                text(transparency, 14., p.ink)
                                    .font_weight(FontWeight::MEDIUM)
                                    .min_w_0(),
                            )
                            .child(spacer())
                            .child(
                                text(format!("{}%", self.window_glass()), 13., p.dim)
                                    .whitespace_nowrap(),
                            )
                            .child(
                                tool("reset-glass", t("恢复默认", "Reset"), Icon::Refresh, p)
                                    .on_click(cx.listener(|app, _, w, cx| {
                                        app.preview_glass = None;
                                        app.prefs(cx, |pref| {
                                            pref.glass = Preferences::default().glass
                                        });
                                        app.sync_material(w, cx);
                                    })),
                            ),
                    )
                    .child(
                        div().mx(px(4.)).child(
                            Slider::new(&self.glass)
                                .accessibility_label(transparency)
                                .bg(p.primary)
                                .text_color(p.on_primary),
                        ),
                    ),
            )
            .child(divider(p))
            .child(
                p.hit("window-blur", blur_label)
                    .role(Role::Switch)
                    .aria_toggled(prefs.window_blur.into())
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .gap(px(8.))
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .gap(px(2.))
                            .when(i18n::rtl(), |s| s.items_end().text_right())
                            .child(text(blur_label, 14., p.ink).font_weight(FontWeight::MEDIUM))
                            .child(text(
                                t(
                                    "透明度大于 0 时使用系统模糊效果",
                                    "Use native blur when the window is translucent.",
                                ),
                                12.,
                                p.muted,
                            )),
                    )
                    .child(switch(prefs.window_blur, p))
                    .on_click(cx.listener(|app, _, w, cx| {
                        app.setting("window-blur", w, cx);
                        app.sync_material(w, cx);
                    })),
            );
        flow()
            .items_stretch()
            .gap(px(12.))
            .flex_shrink_0()
            .child(colors)
            .child(material)
    }
}
