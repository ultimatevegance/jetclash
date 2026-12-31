mod manage;
mod status;
mod subscription;
mod toolbar;
pub(super) use toolbar::Panel;

use super::dialog::{Form, Label};
use super::*;
use anyhow::ensure;
use gpui_kit::{base::TestSupportExt, component::tooltip::Tooltip};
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

fn local_metadata(kind: &str, updated: u64, time: u64) -> String {
    match subscription::date(updated) {
        Some(_) => format!(
            "{kind}  ·  {} {}",
            t("Modified"),
            subscription::relative_time(updated, time)
        ),
        None => kind.to_owned(),
    }
}

#[cfg(test)]
mod metadata_tests {
    use super::{local_metadata, subscription, timestamp};

    #[test]
    fn missing_or_invalid_modification_omits_label_and_separator() {
        for at in [0, i64::MAX as u64, u64::MAX] {
            assert_eq!(local_metadata("Local", at, 1_700_000_000), "Local");
        }
    }

    #[test]
    fn known_modification_uses_local_time() {
        for at in [1, 1_700_000_000] {
            assert_eq!(
                subscription::date(at).unwrap(),
                timestamp(at, "%Y-%m-%d %H:%M")
            );
            assert_eq!(
                local_metadata("Local", at, at + 300),
                "Local  ·  Modified 5 min ago"
            );
        }
    }
}

pub(super) fn display_name(profile: &Profile) -> String {
    if profile.name == "Local · DIRECT" && profile.yaml.as_ref() == jetclash::data::STARTER {
        t("Local · DIRECT").into()
    } else {
        safe_label(&profile.name).unwrap_or_else(|| t("Profile").into())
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
            prompt: Some(t("Choose").into()),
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
                _ => app.notify(t("File picker unavailable").into(), true, cx),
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
                _ => app.notify(t("Save panel unavailable").into(), true, cx),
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
                    t("clipboard::Paste"),
                    Some(Icon::Paste),
                    false,
                    p,
                )
                .on_click(cx.listener(|app, _, w, cx| app.paste_first(w, cx))),
            )
            .child(
                action(
                    "choose-profile",
                    t("Choose file"),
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
                link("blank", t("New YAML"), p)
                    .on_click(cx.listener(|app, _, w, cx| app.new_yaml(w, cx))),
            )
    }
    fn subscription_route(form: Form, mihomo: bool, system: bool) -> Form {
        form.choice(
            "proxy",
            t("Download via"),
            if mihomo {
                "mihomo"
            } else if system {
                "system"
            } else {
                "direct"
            },
            vec![
                ("direct", t("Direct")),
                ("system", t("System proxy")),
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
            t("Trusted HTTPS redirect hosts (one per line, optional)"),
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
        let form = Form::new(t("Import profile"), Icon::Profiles).button(t("Import"));
        let (form, file) = match input {
            Some(SourceInput::File(path)) => {
                let name = path
                    .file_stem()
                    .and_then(|v| v.to_str())
                    .unwrap_or_default();
                let f =
                    form.caption(path.to_string_lossy())
                        .field("name", t("Profile name"), name, "");
                (f, Some(path))
            }
            source => {
                let initial = if let Some(SourceInput::Text(text)) = source {
                    text
                } else {
                    String::new()
                };
                let f=form.import()
                    .area("source",t("Subscription URL or configuration"),initial,
                        t("Paste a link, proxy URI, Base64 or YAML. You can also drop a file here."))
                    .field("name",t("Name (optional)"),"",t("Use the profile name"));
                (f, None)
            }
        };
        let mut form = form.flag("activate", t("Activate after import"), true);
        if file.is_none() {
            form = form
                .advanced()
                .field(
                    "interval",
                    t("Update interval (minutes)"),
                    "",
                    t("Leave blank for server default, 0 to disable"),
                )
                .field(
                    "ua",
                    "User-Agent",
                    "",
                    jetclash_subscription::DEFAULT_USER_AGENT,
                )
                .field("timeout", t("Timeout (seconds)"), 20, "");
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
                    t("Enter a subscription or configuration.")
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
        let form = Form::new(t("Create local profile"), Icon::File)
            .field("name", t("Name"), "", t("Local profile"))
            .code("yaml", "YAML", jetclash::data::STARTER, "yaml")
            .flag("activate", t("Activate on save"), false);
        self.form(form, w, cx, |_, v| {
            let text = v.get("yaml");
            ensure!(
                jetclash::runtime::config::parse(text).is_ok(),
                "{}",
                t("Enter valid Clash YAML.")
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
                .caption(if profile.source.is_some(){t("A subscription update may overwrite these changes. Use enhancements for persistent edits.")}else{t("Mihomo will validate before saving.")})
        } else {
            Form::new(t("Edit profile"), Icon::Edit)
                .field("name", t("Name"), &profile.name, "")
                .field("detail", t("Notes"), &profile.description, t("Add notes"))
        };
        if !raw && profile.has_paused_providers() {
            form = form.flag(
                "providers",
                t("Resume provider updates and health checks for this profile"),
                false,
            );
        }
        if !raw && let Some(src) = &profile.source {
            form = form
                .secret("url", t("Subscription URL"), &src.url, "https://")
                .field(
                    "interval",
                    t("Interval (minutes, 0 to disable)"),
                    src.paused_interval.unwrap_or(src.interval),
                    "",
                );
            if src.paused_interval.is_some() {
                form = form.flag("resume", t("Resume paused automatic updates"), false);
            }
            form = Self::subscription_route(form, src.use_proxy, src.system_proxy)
                .advanced()
                .field(
                    "ua",
                    "User-Agent",
                    &src.user_agent,
                    jetclash_subscription::DEFAULT_USER_AGENT,
                )
                .field("timeout", t("Timeout (seconds)"), src.timeout_secs, "");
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
                            t("Save the new URL before adding trusted hosts.")
                        );
                        src.trusted_redirect_hosts.clear();
                    } else {
                        src.trusted_redirect_hosts = hosts;
                    }
                    if src.url != url && src.paused_interval.is_some() {
                        ensure!(
                            !v.on("resume"),
                            "{}",
                            t("Save the new URL before enabling automatic updates.")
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
                format!("{} · {}", display_name(p), t("Enhancements")),
                &p.enhancement,
            ),
            None => (t("Global enhancements").to_string(), &self.state.global),
        };
        let old = e.clone();
        let form=Form::new(title,Icon::Brackets).tabs()
            .caption(t("Use prepend, append and delete for lists. Only use trusted scripts with main(config, profileName)."))
            .code("merge",t("Merge"),&e.merge,"yaml")
            .code("rules",t("Rules"),&e.rules,"yaml")
            .code("proxies",t("items::Proxies"),&e.proxies,"yaml")
            .code("groups",t("profile::Groups"),&e.groups,"yaml")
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
                t("Enhancements changed. Reopen the editor.")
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
        match action {
            "refresh-direct" => self.refresh_profiles_with(Some(id), Command::UpdateDirect(id, self.state.clone()), cx),
            "refresh-system" => self.refresh_profiles_with(Some(id), Command::UpdateSystem(id, self.state.clone()), cx),
            "refresh-mihomo" => {
                if self.core.usable_port().is_none() {
                    self.notify(t("mihomo::Start Mihomo first").into(), true, cx);
                    return;
                }
                self.refresh_profiles_with(Some(id), Command::UpdateMihomo(id, self.state.clone(), self.core.mixed), cx);
            }
            "edit" => self.edit_profile(id, false, w, cx),
            "yaml" => self.edit_profile(id, true, w, cx),
            "enhance" => self.enhancement(Some(id), w, cx),
            "script-logs"
                if !self.state.global.script.trim().is_empty()
                    || !profile.enhancement.script.trim().is_empty() =>
            {
                self.send(Command::ScriptLogs(id), cx)
            }
            "chain" => self.open_chain(id, w, cx),
            "use" => self.send(Command::Activate(id), cx),
            "share" if profile.source.is_some() => self.open_share(id, w, cx),
            "website" => self.open_website(id, w, cx),
            "structured" => self.open_structured(id, w, cx),
            "up" | "down" => {
                let (previous, next) = self.profile_neighbors(id,cx);
                if let Some(target) = if action == "up" {previous} else {next} {
                    self.send(Command::MoveOnto(self.state.clone(),id,target),cx);
                }
            }
            "validate" => self.send(Command::Validate(id), cx),
            "duplicate" => self.send(Command::Duplicate(id), cx),
            "preview" => self.send(Command::Preview(id), cx),
            "export" => self.export_file("profile.yaml", cx, move |path| Command::Export(id, path)),
            "delete" => self.confirm(
                format!("{} “{}”?", t("Delete"), display_name(profile)),
                t("A local backup will be made. The next available profile will become active if needed.").into(),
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
        let selected = self.profile_menu == Some(Panel::Row(id));
        let pinned = self.pinned(profile);
        let remote = profile.source.is_some();
        let busy = self.refresh_busy(id);
        let selection = cx
            .try_global::<manage::Selection>()
            .filter(|s| s.current(&self.state));
        let checked = selection.is_some_and(|s| s.ids.contains(&id));
        let (kind, glyph) = if remote {
            (t("Subscription"), Icon::Cloud)
        } else {
            (t("Local profile"), Icon::File)
        };
        let failed = self.refresh_failed.get(&id).copied();
        let time = jetclash::data::now();
        let failure = failed.filter(|_| remote && !busy);
        let mut meta = if let Some(failure) = failure {
            subscription::failure_text(failure, time)
        } else if remote {
            kind.to_owned()
        } else {
            local_metadata(kind, profile.updated, time)
        };
        if failure.is_none()
            && let Some(note) = safe_label(&profile.description)
        {
            meta.push_str(&format!("  ·  {note}"));
        }
        let exact = failure
            .map(|f| f.at)
            .or_else(|| (!remote).then_some(profile.updated))
            .and_then(subscription::date);
        let tooltip = exact
            .map(|at| format!("{meta}  ·  {at}"))
            .unwrap_or_else(|| meta.clone());
        let name = display_name(profile);
        let header = flow()
            .gap(px(8.))
            .when(selection.is_none() && pinned, |s| {
                s.child(
                    tool(
                        ("unpin", index),
                        t("Unpin active subscription"),
                        Icon::Pin,
                        p,
                    )
                    .size(px(28.))
                    .on_click(cx.listener(|app, _, _, cx| app.toggle_pin(cx))),
                )
            })
            .when(
                selection.is_none() && !pinned && self.state.profiles.len() > 1,
                |s| {
                    s.child(
                        center()
                            .id(("profile-drag", index))
                            .opacity(0.)
                            .group_hover("profile-card", |s| s.opacity(1.))
                            .test_support()
                            .size(px(28.))
                            .flex_shrink_0()
                            .cursor_grab()
                            .child(icon(Icon::List, 16., p.muted))
                            .on_drag(manage::Drag(id, self.state.clone()), move |_, _, _, cx| {
                                cx.new(|_| manage::Preview(name.clone(), p))
                            }),
                    )
                },
            )
            .when(selection.is_some() && !active, |s| {
                s.child(
                    tool(
                        ("profile-select", index),
                        if checked { t("Deselect") } else { t("Select") },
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
                            .when(active, |s| s.child(badge(t("profile::Active"), p.blue, p))),
                    )
                    .child(
                        text(meta, 12., if failure.is_some() { p.red } else { p.dim })
                            .truncate()
                            .id(("profile-meta", index))
                            .role(Role::Group)
                            .aria_label(tooltip.clone())
                            .tooltip(move |w, cx| Tooltip::new(tooltip.clone()).build(w, cx)),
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
                    action(("activate", index), t("Use"), None, false, p).on_click(
                        cx.listener(move |app, _, w, cx| app.profile_action(id, "use", w, cx)),
                    ),
                )
            })
            .when(remote, |s| {
                s.child(subscription::refresh(
                    self,
                    index,
                    id,
                    failed.is_some(),
                    p,
                    cx,
                ))
            })
            .when(width >= 640., |s| {
                s.child(button("yaml", t("Edit YAML"), Icon::Code))
                    .child(button("edit", t("Edit profile"), Icon::Edit))
            })
            .when(width >= 720. && website(profile).is_some(), |s| {
                s.child(button("website", t("Provider website"), Icon::External))
            })
            .child(
                tool(("expand", index), t("More actions"), Icon::Dots, p)
                    .when(selected, |s| s.bg(p.tint))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.profile_menu = (!selected).then_some(Panel::Row(id));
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
            .when(failure.is_some(), |s| {
                s.child(
                    flow()
                        .gap(px(6.))
                        .flex_wrap()
                        .child(icon(Icon::Info, 15., p.muted))
                        .child(text(t("Previous profile kept."), 12., p.dim))
                        .when(
                            self.profile_menu == Some(Panel::Routes(id))
                                && !self.refreshing_all()
                                && selection.is_none(),
                            |s| {
                                s.child(spacer())
                                    .child(subscription::routes(self, id, p, cx))
                            },
                        ),
                )
            })
            .when_some(profile.source.as_ref(), |s, source| {
                s.child(subscription::details(
                    profile,
                    source,
                    failed.map(|f| f.at),
                    width,
                    p,
                ))
            });
        div().w_full().pb(px(12.)).child(
            line.id(("profile-row", index))
                .group("profile-card")
                .when(!pinned, |line| {
                    line.drag_over::<manage::Drag>(move |s, _, _, _| {
                        s.bg(p.tint).border_color(p.blue)
                    })
                    .on_drop(cx.listener(
                        move |app, from: &manage::Drag, _, cx| {
                            if id != from.0
                                && Arc::ptr_eq(&from.1, &app.state)
                                && !app.modal()
                                && app.state.profile(from.0).is_ok_and(|p| !app.pinned(p))
                            {
                                app.send(Command::MoveOnto(from.1.clone(), from.0, id), cx);
                            }
                        },
                    ))
                }),
        )
    }
    fn profile_actions(&self, id: Uuid, width: f32, p: Palette, cx: &Context<Self>) -> Div {
        let actions = [
            ("refresh-direct", t("Refresh directly once"), Icon::Refresh),
            (
                "refresh-mihomo",
                t("Refresh via Mihomo once"),
                Icon::Proxies,
            ),
            (
                "refresh-system",
                t("Refresh via system proxy once"),
                Icon::Monitor,
            ),
            ("share", t("Share subscription"), Icon::Network),
            ("website", t("Provider website"), Icon::External),
            ("structured", t("Edit rules and proxies"), Icon::List),
            ("edit", t("Edit profile"), Icon::Edit),
            ("yaml", t("Edit YAML"), Icon::Code),
            ("preview", t("effective::Preview"), Icon::Eye),
            ("validate", t("Validate"), Icon::Shield),
            ("enhance", t("Enhance"), Icon::Brackets),
            ("script-logs", t("Script output"), Icon::Terminal),
            ("chain", t("Chain"), Icon::Link),
            ("duplicate", t("Duplicate"), Icon::Copy),
            ("export", t("Export"), Icon::Export),
            ("up", t("Move up"), Icon::ArrowUp),
            ("down", t("Move down"), Icon::ArrowDown),
            ("delete", t("Delete"), Icon::Trash),
        ];
        let Ok(profile) = self.state.profile(id) else {
            return div();
        };
        let (previous, next) = self.profile_neighbors(id, cx);
        let only_profile = self.state.profiles.len() == 1;
        let can_refresh =
            profile.source.is_some() && !self.refresh_busy(id) && !self.refreshing_all();
        let has_script = !self.state.global.script.trim().is_empty()
            || !profile.enhancement.script.trim().is_empty();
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
                        tool("hide-operations", t("Hide actions"), Icon::X, p)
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
                                    && !matches!(*key,"script-logs" if !has_script)
                                    && !matches!(*key,"website" if width >= 720. || website(profile).is_none())
                                    && !matches!(*key,"yaml"|"edit" if width >= 640.)
                                    && !matches!(*key,"up" if previous.is_none())
                                    && !matches!(*key,"down" if next.is_none())
                                    && !(*key == "delete" && only_profile)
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
                                            app.notify(t("Profiles changed, try again").into(), true, cx);
                                            return;
                                        }
                                        app.profile_action(id, key, w, cx)
                                    }))
                            }),
                    ),
            )
    }
    pub(super) fn profiles_page(&self, p: Palette, width: f32, cx: &mut Context<Self>) -> Div {
        let list = self.visible_profiles(cx);
        if self.profiles_list.item_count() != list.len() {
            self.profiles_list.reset(list.len());
        }
        let batch = self.selection_bar(&list, p, cx);
        let mut page = col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .gap(px(12.))
            .child(batch.unwrap_or_else(|| self.profiles_toolbar(&list, p, cx)));
        if list.is_empty() {
            return page.child(empty(
                Icon::Search,
                t("No matching profiles"),
                t("Try a different name or note."),
                p,
            ));
        }
        let shown = match self.profile_menu {
            Some(Panel::Row(id)) if list.iter().any(|&i| self.state.profiles[i].id == id) => {
                Some(id)
            }
            _ => None,
        };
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
                    .child(text(t("Drop a YAML file here."), 12.5, p.muted))
                    .child(
                        link("migrate", t("Migrate"), p).on_click(
                            cx.listener(|app, _, w, cx| app.migration_picker(false, w, cx)),
                        ),
                    ),
            )
        })
    }
}
