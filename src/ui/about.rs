//! The application and the proxy core have independent releases. An application
//! check can only open a verified release page after the user chooses to do so.
use super::*;
use gpui_kit::{base::TestSupportExt, component::tooltip::Tooltip};
use jetclash_updates::app::{self, CheckError, Release};

pub(super) const VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));
type Outcome = std::result::Result<Release, CheckError>;

#[derive(Default)]
pub(super) enum Check {
    #[default]
    Idle,
    Checking,
    Finished {
        result: Outcome,
        at: String,
    },
}

impl Check {
    fn begin(&mut self) -> bool {
        if matches!(self, Self::Checking) {
            return false;
        }
        *self = Self::Checking;
        true
    }

    fn offer(&self) -> Option<&app::Offer> {
        match self {
            Self::Finished {
                result: Ok(Release::Available(offer)),
                ..
            } => Some(offer),
            _ => None,
        }
    }

    pub(super) fn summary(&self) -> String {
        let Self::Finished { result, .. } = self else {
            return if matches!(self, Self::Checking) {
                t("检查中…", "Checking…").into()
            } else {
                t("稳定版", "Stable").into()
            };
        };
        match result {
            Ok(Release::Current) => t("已是最新版本", "Up to date").into(),
            Ok(Release::Ahead(_)) => t("高于最新稳定版", "Ahead of stable").into(),
            Ok(Release::Available(offer)) => {
                format!("{} {}", t("发现新版本", "Update available"), offer.tag())
            }
            Err(CheckError::Unavailable) => t("暂无公开稳定版", "No public stable release").into(),
            Err(CheckError::RateLimited) => t(
                "请求过于频繁，请稍后重试。",
                "Rate limit reached. Try again later.",
            )
            .into(),
            Err(CheckError::Invalid) => {
                t("无法验证版本信息", "Couldn’t verify release information").into()
            }
            Err(CheckError::Network) => t(
                "检查失败，请检查网络后重试。",
                "Check failed. Check your connection and try again.",
            )
            .into(),
        }
    }
}

fn flow() -> Div {
    row().when(i18n::rtl(), |s| s.flex_row_reverse())
}

fn platform() -> String {
    let os = match std::env::consts::OS {
        "macos" => "macOS",
        "windows" => "Windows",
        "linux" => "Linux",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "aarch64" => "ARM64",
        "x86_64" => "x64",
        other => other,
    };
    format!("{os} {arch}  ·  Rust / GPUI")
}

fn installed_notes(version: &str) -> Option<&'static str> {
    match version {
        "v0.1.0" => Some(t(
            "在「设置 → 网络」中管理 TUN 服务。安装后，每次开启 TUN 都需单独确认。可在更新规则前预览受影响的目标，并在新连接中查看命中的规则和代理链。",
            "Manage the TUN service in Settings → Network. Confirm each TUN session separately after installation. Preview which destinations a rule update affects, then check the matched rule and proxy chain on new connections.",
        )),
        _ => None,
    }
}

pub(super) fn engine_label(core: &CoreStatus, selected: Option<&update::Status>) -> String {
    if core.running {
        return if core.version.is_empty() {
            t("未知", "Unknown").into()
        } else {
            core.version.clone()
        };
    }
    selected.map_or_else(|| t("不可用", "Unavailable").into(), |s| s.current.clone())
}

fn diagnostic_versions(core: &CoreStatus, selected: Option<&update::Status>) -> String {
    let running = if core.running {
        engine_label(core, selected)
    } else if tun::unknown(core) {
        t("无法确认内核状态", "Cannot confirm core status").into()
    } else {
        t("内核已停止", "Core stopped").into()
    };
    let selected = selected.map_or(t("不可用", "Unavailable"), |s| s.current.as_str());
    format!(
        "JetClash {VERSION}\n{}\nMihomo · {}: {running}\nMihomo · {}: {selected}\nMihomo · {}: {}",
        platform(),
        t("运行版本", "Running version"),
        t("已选版本", "Selected version"),
        t("内置版本", "Bundled version"),
        update::BUNDLED
    )
}

impl JetClash {
    pub(super) fn version_button(
        &self,
        small: bool,
        stacked: bool,
        p: Palette,
        cx: &Context<Self>,
    ) -> Button {
        let available = self.app_update.offer().is_some();
        let label = format!("{}  {VERSION}", t("关于 JetClash", "About JetClash"));
        p.hit("about-app", label.clone())
            .tooltip(move |w, cx| Tooltip::new(label.clone()).build(w, cx))
            .h(px(40.))
            .px(px(8.))
            .gap(px(12.))
            .rounded(px(p.radius.pill))
            .flex_shrink_0()
            .hover(move |s| s.bg(p.hover))
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .when(small, |s| s.justify_center().px_0())
            .when(small && available, |s| {
                s.child(icon(Icon::Download, 20., p.blue))
            })
            .when(!small || !available, |s| s.child(art(Art::Mark, 20.)))
            .when(!small, |s| {
                let name = text("JetClash", 14., p.ink)
                    .font_weight(FontWeight::MEDIUM)
                    .min_w_0()
                    .truncate()
                    .when(!stacked, |s| s.flex_1())
                    .when(stacked, |s| s.line_height(px(17.)))
                    .when(i18n::rtl(), |s| s.text_right());
                let version = flow()
                    .gap(px(5.))
                    .flex_shrink_0()
                    .when(available, |s| s.child(dot(p.blue, 6.)))
                    .child(
                        text(VERSION, 12., if available { p.blue } else { p.muted })
                            .font_weight(FontWeight::MEDIUM),
                    );
                let labels = if stacked { col() } else { flow().gap(px(8.)) };
                s.child(labels.flex_1().min_w_0().child(name).child(version))
            })
            .on_click(cx.listener(|app, _, w, cx| app.about(w, cx)))
    }

    pub(super) fn check_app_updates(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if !self.showing_about() {
            self.about(w, cx);
        }
        if self.showing_about() {
            self.begin_app_check(cx);
        }
    }

    pub(super) fn begin_app_check(&mut self, cx: &mut Context<Self>) {
        if !self.app_update.begin() {
            return;
        }
        cx.notify();
        let task = cx.background_executor().spawn(async {
            if driven() || cfg!(test) {
                // Automated UI runs are entirely local, including the retry path.
                Err(CheckError::Unavailable)
            } else {
                app::check(env!("CARGO_PKG_VERSION"))
            }
        });
        cx.spawn(async move |view, cx| {
            let result = task.await;
            let _ = view.update(cx, |this, cx| {
                this.app_update = Check::Finished {
                    result,
                    at: jiff::Zoned::now().strftime("%H:%M").to_string(),
                };
                // A late completion must never reopen a dismissed dialog or
                // replace an editor. The sidebar also keeps the update marker.
                if this.app_update.offer().is_some() && !this.modal() && !this.suspended {
                    this.notify(
                        format!("JetClash · {}", this.app_update.summary()),
                        false,
                        cx,
                    );
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn version_panel(&self, expanded: bool, p: Palette, cx: &Context<Self>) -> Div {
        let state = &self.app_update;
        let offer = state.offer();
        let checking = matches!(state, Check::Checking);
        let failed = matches!(state, Check::Finished { result: Err(e), .. } if *e != CheckError::Unavailable);
        let status_color = if failed {
            p.red
        } else if offer.is_some() {
            p.blue
        } else {
            p.dim
        };
        let status = match state {
            Check::Idle => format!("GitHub  ·  {}", state.summary()),
            Check::Finished {
                result: Ok(Release::Ahead(tag)),
                ..
            } => format!("{}  ·  {tag}", state.summary()),
            Check::Finished {
                result: Ok(Release::Current),
                at,
            } => format!("{}  ·  {at}", state.summary()),
            _ => state.summary(),
        };
        let check = t("检查更新", "Check for Updates");
        let actions = if let Some(offer) = offer {
            let tag = offer.tag().to_owned();
            flow()
                .gap(px(4.))
                .child(
                    tool("recheck-app", check, Icon::Refresh, p)
                        .on_click(cx.listener(|this, _, w, cx| this.check_app_updates(w, cx))),
                )
                .child(
                    action(
                        "open-release",
                        t("前往下载", "View release"),
                        Some(Icon::External),
                        true,
                        p,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if !driven()
                            && this.showing_about()
                            && let Some(current) = this
                                .app_update
                                .offer()
                                .filter(|release| release.tag() == tag)
                        {
                            cx.open_url(&current.url());
                        }
                    })),
                )
        } else {
            flow().child(
                action("check-version", check, Some(Icon::Refresh), false, p)
                    .when(checking, |s| {
                        s.opacity(0.55).tab_stop(false).cursor_default()
                    })
                    .when(!checking, |s| {
                        s.on_click(cx.listener(|this, _, _, cx| {
                            if this.showing_about() {
                                this.begin_app_check(cx);
                            }
                        }))
                    }),
            )
        };
        let title = t("更新说明", "Release notes");
        let notes = offer
            .map(|new| new.notes())
            .or_else(|| installed_notes(VERSION));
        let arrow = if expanded { Icon::Up } else { Icon::Down };
        col()
            .rounded(px(p.radius.field))
            .border_1()
            .border_color(p.line)
            .bg(p.soft)
            .px(px(16.))
            .flex_shrink_0()
            .min_w_0()
            .child(
                flow()
                    .py(px(14.))
                    .gap(px(12.))
                    .flex_wrap()
                    .child(
                        col()
                            .flex_1()
                            .min_w(px(158.))
                            .gap(px(3.))
                            .when(i18n::rtl(), |s| s.items_end().text_right())
                            .child(strong(t("版本更新", "Software update"), 14., p.ink))
                            .child(
                                text(status.clone(), 13., status_color)
                                    .id("app-update-status")
                                    .test_support()
                                    .role(Role::Status)
                                    .aria_label(status)
                                    .whitespace_normal()
                                    .w_full(),
                            ),
                    )
                    .child(actions),
            )
            .when_some(notes, |panel, notes| {
                panel
                    .child(divider(p))
                    .child(
                        p.hit("release-notes", title)
                            .aria_toggled(expanded.into())
                            .when(i18n::rtl(), |s| s.flex_row_reverse())
                            .h(px(44.))
                            .gap(px(8.))
                            .rounded(px(p.radius.row))
                            .hover(move |s| s.bg(p.hover))
                            .child(icon(Icon::History, 16., p.dim))
                            .child(text(title, 14., p.ink).min_w_0().truncate())
                            .child(spacer())
                            .child(text(
                                offer.map_or(VERSION, |o| o.tag()).to_owned(),
                                12.,
                                p.muted,
                            ))
                            .child(icon(arrow, 14., p.muted))
                            .on_click(cx.listener(|this, _, _, cx| this.toggle_release_notes(cx))),
                    )
                    .when(expanded, |s| {
                        let notes = if notes.is_empty() {
                            t("请在发布页查看详情。", "See the release page for details.")
                        } else {
                            notes
                        };
                        s.child(
                            text(notes.to_owned(), 13., p.dim)
                                .w_full()
                                .whitespace_normal()
                                .pb(px(16.))
                                .when(i18n::rtl(), |s| s.text_right()),
                        )
                    })
            })
    }

    pub(super) fn about_body(&self, expanded: bool, p: Palette, cx: &Context<Self>) -> Div {
        let heading = flow()
            .gap(px(12.))
            .child(art(Art::Mark, 48.))
            .child(
                col()
                    .flex_1()
                    .min_w_0()
                    .gap(px(2.))
                    .when(i18n::rtl(), |s| s.items_end())
                    .child(
                        flow()
                            .gap(px(8.))
                            .child(strong("JetClash", 18., p.ink))
                            .child(badge(VERSION, p.blue, p)),
                    )
                    .child(text(format!("{}  ·  GPL-3.0", platform()), 13., p.muted)),
            )
            .child(
                tool(
                    "copy-version",
                    t("复制版本信息", "Copy version information"),
                    Icon::Copy,
                    p,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if !driven() && this.showing_about() {
                        this.copy(
                            diagnostic_versions(&this.core, this.core_version.as_ref()),
                            cx,
                        );
                    }
                })),
            );
        let core = flow()
            .gap(px(10.))
            .child(icon_plate(Icon::Cpu, p.ink, p))
            .child(strong("Mihomo", 14., p.ink))
            .child(
                text(
                    engine_label(&self.core, self.core_version.as_ref()),
                    13.,
                    p.dim,
                )
                .min_w_0()
                .truncate(),
            )
            .child(spacer())
            .child(
                link("about-core", t("内核设置", "Core settings"), p).on_click(cx.listener(
                    |this, _, w, cx| {
                        if this.showing_about() {
                            this.close_dialog(w, cx);
                            this.core_settings(w, cx);
                        }
                    },
                )),
            );
        col()
            .min_w_0()
            .flex_shrink_0()
            .gap(px(16.))
            .child(heading)
            .child(self.version_panel(expanded, p, cx))
            .child(core)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Check, CheckError, CoreStatus, Release, VERSION, diagnostic_versions, engine_label,
        installed_notes, update,
    };

    #[test]
    fn copy_has_distinct_running_selected_and_bundled_versions() {
        let mut core = CoreStatus {
            running: true,
            version: update::BUNDLED.into(),
            ..Default::default()
        };
        let selection = update::Status {
            current: "v1.99.1".into(),
            previous: None,
        };
        assert_eq!(engine_label(&core, Some(&selection)), update::BUNDLED);
        let text = diagnostic_versions(&core, Some(&selection));
        assert!(text.contains(&format!("Running version: {}", update::BUNDLED)));
        assert!(text.contains("Selected version: v1.99.1"));
        assert!(text.contains(&format!("Bundled version: {}", update::BUNDLED)));
        core.running = false;
        assert_eq!(engine_label(&core, Some(&selection)), "v1.99.1");
        assert_eq!(engine_label(&core, None), "Unavailable");
        assert!(!diagnostic_versions(&core, None).contains("v1.99.1"));
    }

    #[test]
    fn release_notes_belong_to_this_build() {
        assert!(installed_notes(VERSION).is_some());
        assert!(installed_notes("v99.0.0").is_none());
    }

    #[test]
    fn only_successful_equal_version_can_say_current() {
        let current = Check::Finished {
            result: Ok(Release::Current),
            at: String::new(),
        }
        .summary();
        for error in [
            CheckError::Network,
            CheckError::RateLimited,
            CheckError::Unavailable,
            CheckError::Invalid,
        ] {
            let mut check = Check::Finished {
                result: Err(error),
                at: String::new(),
            };
            assert_ne!(check.summary(), current);
            assert!(check.begin(), "errors must be retryable");
            assert!(!check.begin(), "deduplicate concurrent requests");
            assert!(check.offer().is_none());
            assert_ne!(check.summary(), current);
        }
        assert_ne!(
            Check::Finished {
                result: Ok(Release::Ahead("v0.0.1".into())),
                at: String::new()
            }
            .summary(),
            current
        );
        assert_eq!(VERSION.strip_prefix('v'), Some(env!("CARGO_PKG_VERSION")));
    }
}
