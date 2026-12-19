mod manage;
mod status;
mod subscription;

use super::dialog::{Form, Label};
use super::*;
use anyhow::ensure;
use gpui_kit::base::TestSupportExt;
use jetclash::{
    data::Profile,
    display::bytes,
    runtime::{
        import::{Import, Input as SourceInput},
        log::timestamp,
    },
};
use jetclash_enhance::Enhancement;

fn flow() -> Div {
    row().when(i18n::rtl(), |s| s.flex_row_reverse())
}

fn local_metadata(kind: &str, updated: u64) -> String {
    match subscription::date(updated) {
        Some(modified) => format!("{kind}  ·  {} {modified}", t("修改于", "Modified")),
        None => kind.to_owned(),
    }
}

#[cfg(test)]
mod metadata_tests {
    use super::{local_metadata, t, timestamp};

    #[test]
    fn missing_or_invalid_modification_omits_label_and_separator() {
        for at in [0, i64::MAX as u64, u64::MAX] {
            assert_eq!(local_metadata("Local", at), "Local");
        }
    }

    #[test]
    fn known_modification_uses_local_time() {
        for at in [1, 1_700_000_000] {
            assert_eq!(
                local_metadata("Local", at),
                format!(
                    "Local  ·  {} {}",
                    t("修改于", "Modified"),
                    timestamp(at, "%Y-%m-%d %H:%M")
                )
            );
        }
    }
}

pub(super) fn display_name(profile: &Profile) -> String {
    if profile.name == "Local · DIRECT" && profile.yaml.as_ref() == jetclash::data::STARTER {
        t("本地直连", "Local · DIRECT").into()
    } else {
        safe_label(&profile.name).unwrap_or_else(|| t("配置", "Profile").into())
    }
}

fn safe_label(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()
        && !value.contains("://")
        && !value.contains('@')
        && jetclash::runtime::log::scrub(value) == value)
        .then(|| value.to_owned())
}

/// Website metadata is controlled by the subscription server. Keep the
/// subscription endpoint out of the browser, even if it is echoed as a link.
pub(super) fn website(profile: &Profile) -> Option<url::Url> {
    let source = profile.source.as_ref()?;
    let page = source.web_page.as_deref()?;
    if !jetclash_subscription::valid_web_page(page) {
        return None;
    }
    let mut page = url::Url::parse(page).ok()?;
    let mut subscription = url::Url::parse(&source.url).ok()?;
    page.set_fragment(None);
    subscription.set_fragment(None);
    (page != subscription).then_some(page)
}

#[cfg(test)]
#[::core::prelude::v1::test]
fn portal_does_not_reveal_the_subscription_or_accept_other_schemes() {
    let mut profile = Profile::local("sample", jetclash::data::STARTER);
    let subscription = "https://provider.invalid/subscription?token=secret";
    for url in [
        subscription,
        "https://provider.invalid:443/subscription?token=secret#fragment",
        "file:///etc/hosts",
        "https://other.invalid@provider.invalid/account",
    ] {
        profile.source = Some(jetclash::data::Source {
            url: subscription.into(),
            web_page: Some(url.into()),
            ..Default::default()
        });
        assert!(website(&profile).is_none());
    }
    profile.source.as_mut().unwrap().web_page =
        Some("https://provider.invalid/account?private=1".into());
    assert_eq!(
        website(&profile).unwrap().origin().ascii_serialization(),
        "https://provider.invalid"
    );
}

#[cfg(test)]
#[::core::prelude::v1::test]
fn hides_links_and_credentials_in_list_labels() {
    assert_eq!(safe_label("  工作  ").as_deref(), Some("工作"));
    for label in [
        "订阅https://example.invalid/access",
        "user:pass@example.invalid",
        "token=sample",
        "Authorization: Bearer sample",
    ] {
        assert_eq!(safe_label(label), None);
    }
}

impl JetClash {
    pub(super) fn choose_file(
        &mut self,
        folders: bool,
        w: &mut Window,
        cx: &mut Context<Self>,
        apply: impl FnOnce(&mut Self, PathBuf, &mut Window, &mut Context<Self>) + 'static,
    ) {
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files: !folders,
            directories: folders,
            multiple: false,
            prompt: Some(t("选择", "Choose").into()),
        });
        cx.spawn_in(w, async move |view, cx| {
            let reply = answer.await;
            let _ = view.update_in(cx, |app, w, cx| match reply {
                Ok(Ok(Some(paths))) => {
                    if let Some(path) = paths.into_iter().next() {
                        apply(app, path, w, cx);
                    }
                }
                Ok(Ok(None)) => {}
                _ => app.notify(
                    t("无法打开文件选择器", "File picker unavailable").into(),
                    true,
                    cx,
                ),
            });
        })
        .detach();
    }
    pub(super) fn export_file(
        &mut self,
        name: &str,
        cx: &mut Context<Self>,
        save: impl FnOnce(PathBuf) -> Command + 'static,
    ) {
        let base = directories::UserDirs::new()
            .and_then(|d| d.download_dir().map(ToOwned::to_owned))
            .unwrap_or_else(|| self.root.clone());
        let reply = cx.prompt_for_new_path(&base, Some(name));
        cx.spawn(async move |view, cx| {
            let result = reply.await;
            let _ = view.update(cx, |app, cx| match result {
                Ok(Ok(Some(path))) => app.send(save(path), cx),
                Ok(Ok(None)) => {}
                _ => app.notify(
                    t("无法打开保存对话框", "Save panel unavailable").into(),
                    true,
                    cx,
                ),
            });
        })
        .detach();
    }
    pub(super) fn import_options(&self, p: Palette, cx: &Context<Self>) -> Div {
        row()
            .gap(px(9.))
            .child(
                action(
                    "paste-source",
                    t("从剪贴板粘贴", "Paste"),
                    Some(Icon::Paste),
                    false,
                    p,
                )
                .on_click(cx.listener(|app, _, w, cx| app.paste_first(w, cx))),
            )
            .child(
                action(
                    "choose-profile",
                    t("本地文件", "Choose file"),
                    Some(Icon::Folder),
                    false,
                    p,
                )
                .on_click(cx.listener(|app, _, w, cx| {
                    app.choose_file(false, w, cx, |app, path, w, cx| {
                        app.import_dialog(Some(SourceInput::File(path)), w, cx)
                    })
                })),
            )
            .child(spacer())
            .child(
                link("blank", t("新建 YAML", "New YAML"), p)
                    .on_click(cx.listener(|app, _, w, cx| app.new_yaml(w, cx))),
            )
    }
    fn subscription_route(form: Form, mihomo: bool, system: bool) -> Form {
        form.choice(
            "proxy",
            t("订阅下载方式", "Download via"),
            if mihomo {
                "mihomo"
            } else if system {
                "system"
            } else {
                "direct"
            },
            vec![
                ("direct", t("直连", "Direct")),
                ("system", t("系统代理", "System proxy")),
                ("mihomo", "Mihomo"),
            ],
        )
    }
    fn proxy_flags(value: &str) -> anyhow::Result<(bool, bool)> {
        match value {
            "direct" => Ok((false, false)),
            "system" => Ok((false, true)),
            "mihomo" => Ok((true, false)),
            _ => anyhow::bail!("Invalid subscription route"),
        }
    }
    fn redirect_field(form: Form, hosts: &[String]) -> Form {
        form.area(
            "redirects",
            t(
                "信任的 HTTPS 跳转域名（每行一个，可留空）",
                "Trusted HTTPS redirect hosts (one per line, optional)",
            ),
            hosts.join("\n"),
            "cdn.example.com",
        )
    }
    pub(super) fn import_dialog(
        &mut self,
        input: Option<SourceInput>,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let form =
            Form::new(t("导入订阅", "Import profile"), Icon::Profiles).button(t("导入", "Import"));
        let (form, file) = match input {
            Some(SourceInput::File(path)) => {
                let name = path
                    .file_stem()
                    .and_then(|v| v.to_str())
                    .unwrap_or_default();
                let f = form.caption(path.to_string_lossy()).field(
                    "name",
                    t("配置名称", "Profile name"),
                    name,
                    "",
                );
                (f, Some(path))
            }
            source => {
                let initial = if let Some(SourceInput::Text(text)) = source {
                    text
                } else {
                    String::new()
                };
                let f=form.import()
                    .area("source",t("订阅地址或配置内容","Subscription URL or configuration"),initial,
                        t("粘贴订阅链接、节点 URI、Base64 或 YAML，也可以将文件拖入窗口。","Paste a link, proxy URI, Base64 or YAML. You can also drop a file here."))
                    .field("name",t("名称（可选）","Name (optional)"),"",t("自动识别","Use the profile name"));
                (f, None)
            }
        };
        let mut form = form.flag(
            "activate",
            t("导入后立即使用", "Activate after import"),
            true,
        );
        if file.is_none() {
            form = form
                .advanced()
                .field(
                    "interval",
                    t("自动更新间隔（分钟）", "Update interval (minutes)"),
                    "",
                    t(
                        "留空跟随服务器，0 表示关闭",
                        "Leave blank for server default, 0 to disable",
                    ),
                )
                .field(
                    "ua",
                    "User-Agent",
                    jetclash_subscription::Options::default().user_agent,
                    "",
                )
                .field("timeout", t("超时（秒）", "Timeout (seconds)"), 20, "");
            form = Self::redirect_field(Self::subscription_route(form, false, false), &[]);
        }
        self.form(form, w, cx, move |_, v| {
            let input = if let Some(path) = file.clone() {
                SourceInput::File(path)
            } else {
                let text = v.get("source").trim();
                ensure!(
                    !text.is_empty(),
                    "{}",
                    t(
                        "请输入订阅链接或配置。",
                        "Enter a subscription or configuration."
                    )
                );
                SourceInput::Text(text.to_owned())
            };
            let mut request = Import::new(input);
            request.name = v.get("name").trim().into();
            request.activate = v.on("activate");
            if file.is_none() {
                if !v.get("interval").trim().is_empty() {
                    request.interval = Some(v.number("interval")?);
                }
                if !v.get("ua").trim().is_empty() {
                    request.user_agent = v.get("ua").trim().into();
                }
                request.timeout_secs = v.number("timeout")?;
                request.trusted_redirect_hosts = v.lines("redirects");
                (request.use_proxy, request.system_proxy) = Self::proxy_flags(v.get("proxy"))?;
            }
            Ok(Command::Import(request))
        });
    }
    fn new_yaml(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let form = Form::new(t("新建本地配置", "Create local profile"), Icon::File)
            .field(
                "name",
                t("名称", "Name"),
                "",
                t("本地配置", "Local profile"),
            )
            .code("yaml", "YAML", jetclash::data::STARTER, "yaml")
            .flag("activate", t("保存后立即使用", "Activate on save"), false);
        self.form(form, w, cx, |_, v| {
            let text = v.get("yaml");
            ensure!(
                jetclash::runtime::config::parse(text).is_ok(),
                "{}",
                t("请输入有效的 Clash YAML。", "Enter valid Clash YAML.")
            );
            let mut request = Import::new(SourceInput::Text(text.into()));
            request.name = v.get("name").trim().into();
            request.activate = v.on("activate");
            Ok(Command::Import(request))
        });
    }
    fn edit_profile(&mut self, id: Uuid, raw: bool, w: &mut Window, cx: &mut Context<Self>) {
        let Ok(profile) = self.state.profile(id).cloned() else {
            return;
        };
        let mut form = if raw {
            Form::new(display_name(&profile),Icon::Code).code("yaml","YAML",&profile.yaml,"yaml")
                .caption(if profile.source.is_some(){t("订阅更新可能覆盖直接编辑的内容，长期修改可使用配置增强。","A subscription update may overwrite these changes. Use enhancements for persistent edits.")}else{t("保存前会使用 Mihomo 校验。","Mihomo will validate before saving.")})
        } else {
            Form::new(t("编辑配置", "Edit profile"), Icon::Edit)
                .field("name", t("名称", "Name"), &profile.name, "")
                .field(
                    "detail",
                    t("备注", "Notes"),
                    &profile.description,
                    t("添加备注", "Add notes"),
                )
        };
        if !raw && profile.has_paused_providers() {
            form = form.flag(
                "providers",
                t(
                    "恢复此配置的提供器更新和健康检查",
                    "Resume provider updates and health checks for this profile",
                ),
                false,
            );
        }
        if !raw && let Some(src) = &profile.source {
            form = form
                .secret(
                    "url",
                    t("订阅地址", "Subscription URL"),
                    &src.url,
                    "https://",
                )
                .field(
                    "interval",
                    t(
                        "更新间隔（分钟，0 关闭）",
                        "Interval (minutes, 0 to disable)",
                    ),
                    src.paused_interval.unwrap_or(src.interval),
                    "",
                );
            if src.paused_interval.is_some() {
                form = form.flag(
                    "resume",
                    t("恢复已暂停的自动更新", "Resume paused automatic updates"),
                    false,
                );
            }
            form = Self::subscription_route(form, src.use_proxy, src.system_proxy)
                .advanced()
                .field("ua", "User-Agent", &src.user_agent, "")
                .field(
                    "timeout",
                    t("超时（秒）", "Timeout (seconds)"),
                    src.timeout_secs,
                    "",
                );
            form = Self::redirect_field(form, &src.trusted_redirect_hosts);
        }
        self.form(form, w, cx, move |app, v| {
            let mut next = profile.clone();
            if raw {
                next.yaml = v.get("yaml").into();
            } else {
                next.name = v.get("name").trim().into();
                next.description = v.get("detail").trim().into();
                if let Some(src) = &mut next.source {
                    let url = v.get("url").trim();
                    let hosts = v.lines("redirects");
                    if src.url != url {
                        ensure!(
                            hosts.is_empty() || hosts == src.trusted_redirect_hosts,
                            "{}",
                            t(
                                "请先保存新地址，再设置跳转域名。",
                                "Save the new URL before adding trusted hosts."
                            )
                        );
                        src.trusted_redirect_hosts.clear();
                    } else {
                        src.trusted_redirect_hosts = hosts;
                    }
                    if src.url != url && src.paused_interval.is_some() {
                        ensure!(
                            !v.on("resume"),
                            "{}",
                            t(
                                "请先保存新地址，再启用自动更新。",
                                "Save the new URL before enabling automatic updates."
                            )
                        );
                        src.paused_interval = None;
                    } else {
                        let minutes = (!v.get("interval").trim().is_empty())
                            .then(|| v.number("interval"))
                            .transpose()?;
                        src.edit_schedule(minutes, v.on("resume"))?;
                    }
                    src.url = url.into();
                    if !v.get("timeout").trim().is_empty() {
                        src.timeout_secs = v.number("timeout")?;
                    }
                    src.user_agent = v.get("ua").trim().into();
                    (src.use_proxy, src.system_proxy) = Self::proxy_flags(v.get("proxy"))?;
                }
                if v.on("providers") {
                    app.state.resume_providers(&mut next)?;
                }
            }
            next.validate()?;
            Ok(Command::Edit {
                profile: Box::new(next),
                previous: Box::new(profile.clone()),
            })
        });
    }
    pub(super) fn enhancement(
        &mut self,
        scope: Option<Uuid>,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (title, e) = match scope.and_then(|id| self.state.profile(id).ok()) {
            Some(p) => (
                format!("{} · {}", display_name(p), t("配置增强", "Enhancements")),
                &p.enhancement,
            ),
            None => (
                t("全局增强", "Global enhancements").to_string(),
                &self.state.global,
            ),
        };
        let old = e.clone();
        let form=Form::new(title,Icon::Brackets).tabs()
            .caption(t("列表可用 prepend、append、delete。脚本入口为 main(config, profileName)，请只使用可信脚本。","Use prepend, append and delete for lists. Only use trusted scripts with main(config, profileName)."))
            .code("merge",t("合并配置","Merge"),&e.merge,"yaml")
            .code("rules",t("规则","Rules"),&e.rules,"yaml")
            .code("proxies",t("节点","Proxies"),&e.proxies,"yaml")
            .code("groups",t("代理组","Groups"),&e.groups,"yaml")
            .code("script","JavaScript",&e.script,"javascript");
        self.form(form, w, cx, move |app, v| {
            let current = if let Some(id) = scope {
                &app.state.profile(id)?.enhancement
            } else {
                &app.state.global
            };
            ensure!(
                current == &old,
                "{}",
                t(
                    "增强配置已变更，请重新打开。",
                    "Enhancements changed. Reopen the editor."
                )
            );
            Ok(Command::Enhance(
                scope,
                Box::new(Enhancement {
                    merge: v.get("merge").into(),
                    script: v.get("script").into(),
                    rules: v.get("rules").into(),
                    proxies: v.get("proxies").into(),
                    groups: v.get("groups").into(),
                }),
            ))
        });
    }
    fn profile_action(&mut self, id: Uuid, action: Label, w: &mut Window, cx: &mut Context<Self>) {
        let Ok(profile) = self.state.profile(id) else {
            return;
        };
        let pos = self
            .state
            .profiles
            .iter()
            .position(|p| p.id == id)
            .unwrap_or_default();
        match action {
            "refresh-direct" => self.refresh_profiles_with(Some(id), Command::UpdateDirect(id, self.state.clone()), cx),
            "refresh-system" => self.refresh_profiles_with(Some(id), Command::UpdateSystem(id, self.state.clone()), cx),
            "refresh-mihomo" => {
                if self.core.usable_port().is_none() {
                    self.notify(t("请先启动 Mihomo", "Start Mihomo first").into(), true, cx);
                    return;
                }
                self.refresh_profiles_with(Some(id), Command::UpdateMihomo(id, self.state.clone(), self.core.mixed), cx);
            }
            "edit" => self.edit_profile(id, false, w, cx),
            "yaml" => self.edit_profile(id, true, w, cx),
            "enhance" => self.enhancement(Some(id), w, cx),
            "chain" => self.open_chain(id, w, cx),
            "use" => self.send(Command::Activate(id), cx),
            "share" if profile.source.is_some() => self.open_share(id, w, cx),
            "website" => self.open_website(id, w, cx),
            "structured" => self.open_structured(id, w, cx),
            "up" => self.send(Command::Move(id, pos.saturating_sub(1)), cx),
            "down" => self.send(Command::Move(id, pos + 1), cx),
            "validate" => self.send(Command::Validate(id), cx),
            "duplicate" => self.send(Command::Duplicate(id), cx),
            "preview" => self.send(Command::Preview(id), cx),
            "export" => self.export_file("profile.yaml", cx, move |path| Command::Export(id, path)),
            "delete" => self.confirm(
                format!("{} “{}”?", t("删除", "Delete"), display_name(profile)),
                t(
                    "将先创建本地备份。如果此配置正在使用，会切换至相邻配置。",
                    "A local backup will be made. The next available profile will become active if needed.",
                ).into(),
                Command::Delete(id),
                w,
                cx,
            ),
            _ => {}
        }
    }
    fn profile_row(
        &self,
        index: usize,
        profile: &Profile,
        width: f32,
        p: Palette,
        cx: &Context<Self>,
    ) -> Div {
        let id = profile.id;
        let active = self.state.active == id;
        let selected = self.profile_menu == Some(id);
        let remote = profile.source.is_some();
        let busy = self.refresh_busy(id);
        let selection = cx
            .try_global::<manage::Selection>()
            .filter(|s| s.current(&self.state));
        let checked = selection.is_some_and(|s| s.ids.contains(&id));
        let (kind, glyph) = if remote {
            (t("远程订阅", "Subscription"), Icon::Cloud)
        } else {
            (t("本地配置", "Local profile"), Icon::File)
        };
        let failed = self.refresh_failed.get(&id).copied();
        let mut meta = if remote {
            kind.to_owned()
        } else {
            local_metadata(kind, profile.updated)
        };
        if remote
            && !busy
            && let Some(at) = failed
        {
            meta = t("刷新失败", "Refresh failed").to_owned();
            if let Some(date) = subscription::date(at) {
                meta.push_str(&format!("  ·  {date}"));
            }
        } else if let Some(note) = safe_label(&profile.description) {
            meta.push_str(&format!("  ·  {note}"));
        }
        let name = display_name(profile);
        let header = flow()
            .gap(px(8.))
            .when(selection.is_none() && self.state.profiles.len() > 1, |s| {
                s.child(
                    center()
                        .id(("profile-drag", index))
                        .test_support()
                        .size(px(28.))
                        .flex_shrink_0()
                        .cursor_grab()
                        .child(icon(Icon::List, 16., p.muted))
                        .on_drag(manage::Drag(id, self.state.clone()), move |_, _, _, cx| {
                            cx.new(|_| manage::Preview(name.clone(), p))
                        }),
                )
            })
            .when(selection.is_some() && !active, |s| {
                s.child(
                    tool(
                        ("profile-select", index),
                        if checked {
                            t("取消选择", "Deselect")
                        } else {
                            t("选择", "Select")
                        },
                        if checked {
                            Icon::CheckCircle
                        } else {
                            Icon::Circle
                        },
                        p,
                    )
                    .when(checked, |s| s.bg(p.tint))
                    .on_click(cx.listener(move |app, _, _, cx| app.toggle_profile(id, cx))),
                )
            })
            .when(width >= 420. || active, |s| {
                s.child(icon_plate(glyph, if active { p.blue } else { p.ink }, p))
            })
            .child(
                col()
                    .flex_1()
                    .min_w_0()
                    .gap(px(2.))
                    .child(
                        flow()
                            .gap(px(9.))
                            .child(
                                strong(display_name(profile), 16., p.ink)
                                    .min_w_0()
                                    .truncate(),
                            )
                            .when(active, |s| s.child(badge(t("使用中", "Active"), p.blue, p))),
                    )
                    .child(
                        text(
                            meta,
                            12.,
                            if remote && failed.is_some() && !busy {
                                p.red
                            } else {
                                p.dim
                            },
                        )
                        .truncate(),
                    ),
            );
        let button = |key: Label, label: Label, glyph| {
            tool((key, index), label, glyph, p)
                .on_click(cx.listener(move |app, _, w, cx| app.profile_action(id, key, w, cx)))
        };
        let controls = flow()
            .gap(px(6.))
            .flex_wrap()
            .when(!active, |s| {
                s.child(
                    action(("activate", index), t("使用", "Use"), None, false, p).on_click(
                        cx.listener(move |app, _, w, cx| app.profile_action(id, "use", w, cx)),
                    ),
                )
            })
            .when(remote, |s| {
                s.child(subscription::refresh(
                    Some((index, id)),
                    busy,
                    failed.is_some(),
                    p,
                    cx,
                ))
            })
            .when(width >= 640., |s| {
                s.child(button("yaml", t("编辑 YAML", "Edit YAML"), Icon::Code))
                    .child(button("edit", t("编辑配置", "Edit profile"), Icon::Edit))
            })
            .when(width >= 720. && website(profile).is_some(), |s| {
                s.child(button(
                    "website",
                    t("服务商网站", "Provider website"),
                    Icon::External,
                ))
            })
            .child(
                tool(
                    ("expand", index),
                    t("更多操作", "More actions"),
                    Icon::Dots,
                    p,
                )
                .when(selected, |s| s.bg(p.tint))
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.profile_menu = (!selected).then_some(id);
                    cx.notify();
                })),
            );
        let heading = if selection.is_some() {
            header
        } else if width < 555. {
            col().gap(px(8.)).child(header).child(controls)
        } else {
            flow()
                .gap(px(10.))
                .child(header.flex_1().min_w_0())
                .child(controls)
        };
        let line = card(p)
            .p(px(16.))
            .gap(px(12.))
            .when(selected || active || checked, |s| {
                s.border_color(p.blue.alpha(0.4))
            })
            .child(heading)
            .when_some(profile.source.as_ref(), |s, source| {
                s.child(subscription::details(profile, source, failed, width, p))
            });
        div().w_full().pb(px(12.)).child(
            line.id(("profile-row", index))
                .drag_over::<manage::Drag>(move |s, _, _, _| s.bg(p.tint).border_color(p.blue))
                .on_drop(cx.listener(move |app, from: &manage::Drag, _, cx| {
                    if id != from.0 && Arc::ptr_eq(&from.1, &app.state) && !app.modal() {
                        app.send(Command::MoveOnto(from.1.clone(), from.0, id), cx);
                    }
                })),
        )
    }
    fn profile_actions(&self, id: Uuid, width: f32, p: Palette, cx: &Context<Self>) -> Div {
        let actions = [
            (
                "refresh-direct",
                t("此次直连刷新", "Refresh directly once"),
                Icon::Refresh,
            ),
            (
                "refresh-mihomo",
                t("此次通过 Mihomo 刷新", "Refresh via Mihomo once"),
                Icon::Proxies,
            ),
            (
                "refresh-system",
                t("此次通过系统代理刷新", "Refresh via system proxy once"),
                Icon::Monitor,
            ),
            ("share", t("分享订阅", "Share subscription"), Icon::Network),
            (
                "website",
                t("服务商网站", "Provider website"),
                Icon::External,
            ),
            (
                "structured",
                t("编辑规则与节点", "Edit rules and proxies"),
                Icon::List,
            ),
            ("edit", t("编辑配置", "Edit profile"), Icon::Edit),
            ("yaml", t("编辑 YAML", "Edit YAML"), Icon::Code),
            ("preview", t("查看生效配置", "Preview"), Icon::Eye),
            ("validate", t("校验", "Validate"), Icon::Shield),
            ("enhance", t("配置增强", "Enhance"), Icon::Brackets),
            ("chain", t("代理链", "Chain"), Icon::Link),
            ("duplicate", t("复制为本地", "Duplicate"), Icon::Copy),
            ("export", t("导出", "Export"), Icon::Export),
            ("up", t("上移", "Move up"), Icon::ArrowUp),
            ("down", t("下移", "Move down"), Icon::ArrowDown),
            ("delete", t("删除", "Delete"), Icon::Trash),
        ];
        let Ok(profile) = self.state.profile(id) else {
            return div();
        };
        let first = self.state.profiles.first().is_some_and(|p| p.id == id);
        let last = self.state.profiles.last().is_some_and(|p| p.id == id);
        let can_refresh =
            profile.source.is_some() && !self.refresh_busy(id) && !self.refreshing_all();
        card(p)
            .p(px(15.))
            .gap(px(9.))
            .flex_shrink_0()
            .child(
                flow()
                    .gap(px(9.))
                    .child(icon(Icon::Profiles, 17., p.blue))
                    .child(
                        strong(display_name(profile), 14., p.ink)
                            .truncate()
                            .flex_1(),
                    )
                    .child(
                        tool("hide-operations", t("收起操作", "Hide actions"), Icon::X, p)
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.profile_menu = None;
                                cx.notify();
                            })),
                    ),
            )
            .child(
                flow()
                    .id("profile-options")
                    .max_h(px(125.))
                    .overflow_y_scroll()
                    .flex_wrap()
                    .gap(px(7.))
                    .children(
                        actions
                            .into_iter()
                            .filter(|(key, _, _)| {
                                (!key.starts_with("refresh-") || can_refresh)
                                    && !matches!(*key,"share" if profile.source.is_none())
                                    && !matches!(*key,"website" if width >= 720. || website(profile).is_none())
                                    && !matches!(*key,"yaml"|"edit" if width >= 640.)
                                    && !matches!(*key,"up" if first)
                                    && !matches!(*key,"down" if last)
                                    && !(*key == "delete" && first && last)
                            })
                            .map(|(key, label, glyph)| {
                                let color = if key == "delete" { p.red } else { p.dim };
                                let snapshot = self.state.clone();
                                p.hit(key, label)
                                    .gap(px(6.))
                                    .h(px(34.))
                                    .px(px(11.))
                                    .rounded(px(p.radius.row))
                                    .bg(p.soft)
                                    .hover(move |s| s.bg(p.hover))
                                    .child(icon(glyph, 16., color))
                                    .child(text(label, 13., color))
                                    .on_click(cx.listener(move |app, _, w, cx| {
                                        if key.starts_with("refresh-") && !Arc::ptr_eq(&snapshot, &app.state) {
                                            app.notify(t("配置已变更，请重试", "Profiles changed, try again").into(), true, cx);
                                            return;
                                        }
                                        app.profile_action(id, key, w, cx)
                                    }))
                            }),
                    ),
            )
    }
    pub(super) fn profiles_page(&self, p: Palette, width: f32, cx: &mut Context<Self>) -> Div {
        let matcher = self.matcher(cx);
        let list: Vec<_> = self
            .state
            .profiles
            .iter()
            .enumerate()
            .filter_map(|(i, pr)| {
                (matcher.matches(&pr.name) || matcher.matches(&pr.description)).then_some(i)
            })
            .collect();
        let remote = self.state.profiles.iter().any(|p| p.source.is_some());
        if self.profiles_list.item_count() != list.len() {
            self.profiles_list.reset(list.len());
        }
        let batch = self.selection_bar(&list, p, cx);
        let mut page = col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .gap(px(12.))
            .child(batch.unwrap_or_else(|| {
                flow()
                    .flex_wrap()
                    .gap(px(9.))
                    .flex_shrink_0()
                    .child(strong(
                        format!("{}  {}", t("所有配置", "All profiles"), list.len()),
                        14.,
                        p.dim,
                    ))
                    .child(spacer())
                    .when(
                        list.iter()
                            .any(|&i| self.state.profiles[i].id != self.state.active),
                        |s| {
                            let visible = list.clone();
                            s.child(
                                action(
                                    "profile-manage",
                                    t("多选", "Select"),
                                    Some(Icon::CheckCircle),
                                    false,
                                    p,
                                )
                                .on_click(cx.listener(
                                    move |app, _, _, cx| app.begin_selection(visible.clone(), cx),
                                )),
                            )
                        },
                    )
                    .child(
                        action(
                            "edit-global",
                            t("全局增强", "Enhancements"),
                            Some(Icon::Brackets),
                            false,
                            p,
                        )
                        .on_click(cx.listener(|app, _, w, cx| app.enhancement(None, w, cx))),
                    )
                    .when(remote, |s| {
                        s.child(subscription::refresh(
                            None,
                            self.refreshing_all(),
                            false,
                            p,
                            cx,
                        ))
                    })
            }));
        if list.is_empty() {
            return page.child(empty(
                Icon::Search,
                t("没有匹配的配置", "No matching profiles"),
                t("试试其他名称或备注", "Try a different name or note."),
                p,
            ));
        }
        let shown = self
            .profile_menu
            .filter(|id| list.iter().any(|&i| self.state.profiles[i].id == *id));
        let state = self.state.clone();
        let view = cx.entity();
        page = page.child(
            gpui::list(self.profiles_list.clone(), move |i, _, cx| {
                view.update(cx, |app, cx| {
                    let index = list[i];
                    app.profile_row(index, &state.profiles[index], width, p, cx)
                        .into_any_element()
                })
            })
            .w_full()
            .flex_1()
            .min_h_0(),
        );
        page.when_some(shown, |s, id| {
            s.child(self.profile_actions(id, width, p, cx))
        })
        .when(shown.is_none() && self.state.profiles.len() <= 2, |s| {
            s.child(
                flow()
                    .flex_wrap()
                    .justify_center()
                    .gap(px(7.))
                    .min_h(px(36.))
                    .child(icon(Icon::Download, 17., p.muted))
                    .child(text(
                        t("可将 YAML 文件拖到这里。", "Drop a YAML file here."),
                        12.5,
                        p.muted,
                    ))
                    .child(
                        link("migrate", t("迁移数据", "Migrate"), p).on_click(
                            cx.listener(|app, _, w, cx| app.migration_picker(false, w, cx)),
                        ),
                    ),
            )
        })
    }
}
