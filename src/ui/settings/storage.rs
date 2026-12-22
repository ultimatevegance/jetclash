use super::*;
use jetclash::{
    display::bytes,
    runtime::{log::timestamp, vault::Account},
};

impl JetClash {
    pub(in crate::ui) fn migration_picker(
        &mut self,
        dir: bool,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.choose_file(dir, w, cx, |app, path, _, cx| {
            app.send(
                Command::Backup {
                    cloud: false,
                    action: Backup::Verge(path),
                },
                cx,
            )
        });
    }
    fn backup_settings(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let p = &self.state.preferences;
        let f=Form::new(t("Automatic backups"),Icon::Clock)
            .caption(t("Local archives include subscription links and proxy credentials. Keep them private."))
            .field("hours",t("Interval in hours (0 disables)"),p.auto_backup_hours,"0")
            .flag("change",t("Back up before changing the active configuration"),p.backup_on_change);
        self.form(f, w, cx, |app, v| {
            let mut pref = app.state.preferences.clone();
            pref.auto_backup_hours = v.number("hours")?;
            pref.backup_on_change = v.on("change");
            pref.validate()?;
            Ok(Command::Preferences(Box::new(pref)))
        });
    }
    fn connect_dav(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let f = Form::new(t("Connect WebDAV"), Icon::Cloud)
            .caption(t(
                "Use a trusted HTTPS directory. Archive contents are unencrypted.",
            ))
            .field("url", t("Server address"), "", "https://example.com/dav/")
            .field("user", t("Username"), "", "")
            .secret("password", t("Password"), "", "")
            .flag(
                "save",
                t("Remember credentials in the system keychain"),
                self.remembered,
            )
            .button(t("Connect"));
        self.form(f, w, cx, |_, v| {
            let account = Account {
                address: v.get("url").trim().into(),
                username: v.get("user").into(),
                password: v.get("password").into(),
            };
            Ok(Command::Backup {
                cloud: true,
                action: Backup::Connect {
                    account,
                    remember: v.on("save"),
                },
            })
        });
    }
    pub(super) fn refresh_backups(&mut self, cx: &mut Context<Self>) {
        let cloud = self.settings.cloud;
        if !cloud || self.webdav {
            self.send(
                Command::Backup {
                    cloud,
                    action: Backup::List,
                },
                cx,
            );
        }
    }
    pub(super) fn storage_page(&self, p: Palette, width: f32, cx: &Context<Self>) -> Div {
        let cloud = self.settings.cloud;
        let available = !cloud || self.webdav;
        let tabs = motion::track(p, "storage", Some(cloud as usize))
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .children(
                [(false, t("Local")), (true, "WebDAV")].map(|(active, label)| {
                    segment(("storage", usize::from(active)), label, active == cloud, p).on_click(
                        cx.listener(move |app, _, _, cx| {
                            app.settings.cloud = active;
                            app.refresh_backups(cx);
                            cx.notify();
                        }),
                    )
                }),
            );
        let controls=row().gap(px(9.)).flex_wrap()
            .child(tabs).child(spacer())
            .when(!cloud,|s|s.child(action("restore-zip",t("Import ZIP"),Some(Icon::File),false,p)
                .on_click(cx.listener(|app,_,w,cx|app.choose_file(false,w,cx,|app,path,_,cx|
                    app.send(Command::Backup{cloud:false,action:Backup::Import(path)},cx))))))
            .when(cloud,|s|s.child(action("dav-account",if self.webdav{t("Account")}else{t("Connect")},Some(Icon::Cloud),false,p)
                .on_click(cx.listener(|app,_,w,cx|app.connect_dav(w,cx)))))
            .when(cloud&&!self.webdav&&self.remembered,|s|s.child(action("reconnect",t("Reconnect"),None,false,p)
                .on_click(cx.listener(|app,_,_,cx|app.send(Command::Backup{cloud:true,action:Backup::Reconnect},cx)))))
            .when(cloud&&(self.webdav||self.remembered),|s|s.child(link("forget",t("Forget"),p)
                .on_click(cx.listener(|app,_,w,cx|app.confirm(t("Disconnect and remove credentials?").into(),
                    t("Archives on the server will be preserved.").into(),Command::Backup{cloud:true,action:Backup::Forget},w,cx)))))
            .when(available,|s|s.child(tool("refresh-backups",t("Refresh list"),Icon::Refresh,p)
                .on_click(cx.listener(|app,_,_,cx|app.refresh_backups(cx))))
                .child(action("backup-now",t("Back up now"),Some(Icon::Plus),true,p)
                    .on_click(cx.listener(move|app,_,w,cx|{
                        let cmd=Command::Backup{cloud,action:Backup::Create};
                        if cloud{
                            app.confirm(t("Upload backup?").into(),t("This sends an unencrypted archive of profiles and settings to your server.").into(),cmd,w,cx);
                        }else{app.send(cmd,cx);}
                    }))));
        let backup = &self.backups[usize::from(cloud)];
        let mut archives = card(p)
            .gap(px(10.))
            .p(px(17.))
            .flex_shrink_0()
            .child(controls);
        if backup.is_empty() {
            archives = archives.child(empty(
                Icon::Archive,
                if available {
                    t("No backups yet")
                } else {
                    t("Disconnected")
                },
                if available {
                    t("Keep archives private. They contain profiles and subscription information.")
                } else {
                    t("Connect a trusted HTTPS WebDAV directory.")
                },
                p,
            ));
        }
        for (i, b) in backup.iter().enumerate() {
            let name = b.name.clone();
            let export = b.name.clone();
            let remove = b.name.clone();
            archives = archives.child(divider(p)).child(
                row()
                    .gap(px(10.))
                    .h(px(48.))
                    .child(icon(Icon::Archive, 20., p.blue))
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .child(strong(b.name.clone(), 13.5, p.ink).truncate())
                            .child(text(
                                format!(
                                    "{}   {}",
                                    bytes(b.size),
                                    b.modified
                                        .map(|s| timestamp(s, "%F %R"))
                                        .unwrap_or_default()
                                ),
                                12.,
                                p.muted,
                            )),
                    )
                    .child(link(("restore", i), t("Restore"), p).on_click(cx.listener(
                        move |app, _, _, cx| {
                            app.send(
                                Command::Backup {
                                    cloud,
                                    action: Backup::Restore(name.clone()),
                                },
                                cx,
                            )
                        },
                    )))
                    .child(
                        tool(("export-zip", i), t("Export backup"), Icon::Export, p).on_click(
                            cx.listener(move |app, _, _, cx| {
                                let name = export.clone();
                                app.export_file(&export, cx, move |path| Command::Backup {
                                    cloud,
                                    action: Backup::Export(name, path),
                                });
                            }),
                        ),
                    )
                    .child(
                        tool(("remove-zip", i), t("Delete backup"), Icon::Trash, p).on_click(
                            cx.listener(move |app, _, w, cx| {
                                app.confirm(
                                    t("Delete backup?").into(),
                                    remove.clone(),
                                    Command::Backup {
                                        cloud,
                                        action: Backup::Delete(remove.clone()),
                                    },
                                    w,
                                    cx,
                                )
                            }),
                        ),
                    ),
            );
        }
        let options=card(p).p(px(19.)).gap(px(14.)).flex_shrink_0()
            .child(row().gap(px(11.)).child(icon(Icon::Clock,20.,p.blue))
                .child(headline(t("Automatic local backups"),p)).child(spacer())
                .child(link("auto-backup",t("Configure"),p).on_click(cx.listener(|app,_,w,cx|app.backup_settings(w,cx)))))
            .child(divider(p))
            .child(row().gap(px(10.)).flex_wrap()
                .child(icon(Icon::History,20.,p.blue)).child(headline(t("Migrate"),p))
                .when(width>745.,|s|s.child(spacer()))
                .child(action("migrate-folder",t("Data folder"),Some(Icon::Folder),false,p)
                    .on_click(cx.listener(|app,_,w,cx|app.migration_picker(true,w,cx))))
                .child(action("migrate-archive",t("Backup file"),Some(Icon::Archive),false,p)
                    .on_click(cx.listener(|app,_,w,cx|app.migration_picker(false,w,cx)))))
            .child(text(t("Review profiles and compatibility before restoring. Original application files are kept intact."),12.5,p.muted));
        col()
            .gap(px(14.))
            .flex_shrink_0()
            .child(archives)
            .child(options)
    }
}
