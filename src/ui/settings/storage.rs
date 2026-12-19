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
        let f=Form::new(t("自动备份","Automatic backups"),Icon::Clock)
            .caption(t("备份保存在本地数据目录，包含订阅地址和节点凭据。请妥善保管。","Local archives include subscription links and proxy credentials. Keep them private."))
            .field("hours",t("自动备份间隔（小时，0 关闭）","Interval in hours (0 disables)"),p.auto_backup_hours,"0")
            .flag("change",t("变更运行配置前备份","Back up before changing the active configuration"),p.backup_on_change);
        self.form(f, w, cx, |app, v| {
            let mut pref = app.state.preferences.clone();
            pref.auto_backup_hours = v.number("hours")?;
            pref.backup_on_change = v.on("change");
            pref.validate()?;
            Ok(Command::Preferences(Box::new(pref)))
        });
    }
    fn connect_dav(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let f = Form::new(t("连接 WebDAV", "Connect WebDAV"), Icon::Cloud)
            .caption(t(
                "请使用可信的 HTTPS 目录，备份内容未加密。",
                "Use a trusted HTTPS directory. Archive contents are unencrypted.",
            ))
            .field(
                "url",
                t("服务器地址", "Server address"),
                "",
                "https://example.com/dav/",
            )
            .field("user", t("用户名", "Username"), "", "")
            .secret("password", t("密码", "Password"), "", "")
            .flag(
                "save",
                t(
                    "将登录信息存入系统凭据库",
                    "Remember credentials in the system keychain",
                ),
                self.remembered,
            )
            .button(t("连接", "Connect"));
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
                [(false, t("本地", "Local")), (true, "WebDAV")].map(|(active, label)| {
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
            .when(!cloud,|s|s.child(action("restore-zip",t("导入 ZIP","Import ZIP"),Some(Icon::File),false,p)
                .on_click(cx.listener(|app,_,w,cx|app.choose_file(false,w,cx,|app,path,_,cx|
                    app.send(Command::Backup{cloud:false,action:Backup::Import(path)},cx))))))
            .when(cloud,|s|s.child(action("dav-account",if self.webdav{t("账户","Account")}else{t("连接","Connect")},Some(Icon::Cloud),false,p)
                .on_click(cx.listener(|app,_,w,cx|app.connect_dav(w,cx)))))
            .when(cloud&&!self.webdav&&self.remembered,|s|s.child(action("reconnect",t("重新连接","Reconnect"),None,false,p)
                .on_click(cx.listener(|app,_,_,cx|app.send(Command::Backup{cloud:true,action:Backup::Reconnect},cx)))))
            .when(cloud&&(self.webdav||self.remembered),|s|s.child(link("forget",t("断开并忘记","Forget"),p)
                .on_click(cx.listener(|app,_,w,cx|app.confirm(t("断开并移除凭据？","Disconnect and remove credentials?").into(),
                    t("不会删除服务器上的备份。","Archives on the server will be preserved.").into(),Command::Backup{cloud:true,action:Backup::Forget},w,cx)))))
            .when(available,|s|s.child(tool("refresh-backups",t("刷新列表","Refresh list"),Icon::Refresh,p)
                .on_click(cx.listener(|app,_,_,cx|app.refresh_backups(cx))))
                .child(action("backup-now",t("立即备份","Back up now"),Some(Icon::Plus),true,p)
                    .on_click(cx.listener(move|app,_,w,cx|{
                        let cmd=Command::Backup{cloud,action:Backup::Create};
                        if cloud{
                            app.confirm(t("上传备份？","Upload backup?").into(),t("备份包含未加密的订阅与代理配置，请确认服务器可信。","This sends an unencrypted archive of profiles and settings to your server.").into(),cmd,w,cx);
                        }else{app.send(cmd,cx);}
                    }))));
        let backup = &self.backups[usize::from(cloud)];
        let mut archives = card(p)
            .gap(px(10.))
            .p(px(17.))
            .flex_shrink_0()
            .child(controls);
        if backup.is_empty() {
            archives=archives.child(empty(Icon::Archive,if available{t("暂无备份","No backups yet")}else{t("尚未连接","Disconnected")},
                if available{t("备份包含订阅与配置，请保存在可信位置。","Keep archives private. They contain profiles and subscription information.")}else{t("使用 HTTPS WebDAV 目录同步备份。","Connect a trusted HTTPS WebDAV directory.")},p));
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
                    .child(
                        link(("restore", i), t("恢复", "Restore"), p).on_click(cx.listener(
                            move |app, _, _, cx| {
                                app.send(
                                    Command::Backup {
                                        cloud,
                                        action: Backup::Restore(name.clone()),
                                    },
                                    cx,
                                )
                            },
                        )),
                    )
                    .child(
                        tool(
                            ("export-zip", i),
                            t("导出备份", "Export backup"),
                            Icon::Export,
                            p,
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            let name = export.clone();
                            app.export_file(&export, cx, move |path| Command::Backup {
                                cloud,
                                action: Backup::Export(name, path),
                            });
                        })),
                    )
                    .child(
                        tool(
                            ("remove-zip", i),
                            t("删除备份", "Delete backup"),
                            Icon::Trash,
                            p,
                        )
                        .on_click(cx.listener(move |app, _, w, cx| {
                            app.confirm(
                                t("删除备份？", "Delete backup?").into(),
                                remove.clone(),
                                Command::Backup {
                                    cloud,
                                    action: Backup::Delete(remove.clone()),
                                },
                                w,
                                cx,
                            )
                        })),
                    ),
            );
        }
        let options=card(p).p(px(19.)).gap(px(14.)).flex_shrink_0()
            .child(row().gap(px(11.)).child(icon(Icon::Clock,20.,p.blue))
                .child(headline(t("本地自动备份","Automatic local backups"),p)).child(spacer())
                .child(link("auto-backup",t("配置","Configure"),p).on_click(cx.listener(|app,_,w,cx|app.backup_settings(w,cx)))))
            .child(divider(p))
            .child(row().gap(px(10.)).flex_wrap()
                .child(icon(Icon::History,20.,p.blue)).child(headline(t("迁移数据","Migrate"),p))
                .when(width>745.,|s|s.child(spacer()))
                .child(action("migrate-folder",t("数据目录","Data folder"),Some(Icon::Folder),false,p)
                    .on_click(cx.listener(|app,_,w,cx|app.migration_picker(true,w,cx))))
                .child(action("migrate-archive",t("备份文件","Backup file"),Some(Icon::Archive),false,p)
                    .on_click(cx.listener(|app,_,w,cx|app.migration_picker(false,w,cx)))))
            .child(text(t("迁移前可预览配置数量与兼容性提示，原应用的数据会保留。","Review profiles and compatibility before restoring. Original application files are kept intact."),12.5,p.muted));
        col()
            .gap(px(14.))
            .flex_shrink_0()
            .child(archives)
            .child(options)
    }
}
