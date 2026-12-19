use super::*;
use jetclash::data::{ForwardProtocol, PortForward};

fn destination(item: &PortForward) -> String {
    item.destination().unwrap_or_else(|_| "—".into())
}

fn impact() -> Label {
    t(
        "保存更改可能中断正在运行的内核连接。",
        "Saving changes may interrupt connections through the running core.",
    )
}

impl JetClash {
    pub(super) fn forwarding_card(
        &self,
        query: &str,
        p: Palette,
        cx: &Context<Self>,
    ) -> Option<Div> {
        let title = t("端口转发", "Port forwarding");
        let hint = t(
            "启用后，本机应用可通过 127.0.0.1 访问目标。新增项默认暂停。",
            "When enabled, local apps can reach the target via 127.0.0.1. New entries start paused.",
        );
        let all = query.is_empty()
            || [
                Section::Network.title(),
                title,
                hint,
                "端口转发",
                "port forwarding",
                "tcp/udp",
            ]
            .iter()
            .any(|s| s.to_lowercase().contains(query));
        let rtl = i18n::rtl();
        let compact = self.display_preferences().compact;
        let line = || {
            row()
                .min_w_0()
                .gap(px(8.))
                .when(rtl, |s| s.flex_row_reverse())
        };
        let info = || {
            col()
                .min_w_0()
                .flex_1()
                .gap(px(2.))
                .when(rtl, |s| s.items_end().text_right())
        };
        let mut list = card(p)
            .flex_shrink_0()
            .p(px(if compact { 12. } else { 16. }))
            .gap(px(if compact { 8. } else { 12. }))
            .child(
                line()
                    .child(icon(Icon::Split, 18., p.ink))
                    .child(
                        strong(title, 14., p.ink)
                            .min_w_0()
                            .flex_1()
                            .whitespace_normal()
                            .when(rtl, |s| s.text_right()),
                    )
                    .child(
                        action("forward-add", t("添加", "Add"), Some(Icon::Plus), false, p)
                            .on_click(cx.listener(|app, _, w, cx| {
                                app.edit_forward(app.state.clone(), None, w, cx)
                            })),
                    ),
            )
            .child(
                text(format!("{hint} {}", impact()), 12., p.muted)
                    .whitespace_normal()
                    .when(rtl, |s| s.text_right()),
            );
        let mut found = all;
        for (index, item) in self.state.network.forwards.iter().enumerate() {
            let local = format!(
                "{}  127.0.0.1:{}",
                item.protocol.as_str().to_ascii_uppercase(),
                item.local_port
            );
            let proxy = if item.proxy.is_empty() {
                t("跟随规则", "Follow rules")
            } else {
                &item.proxy
            };
            let target = format!("{} · {proxy}", destination(item));
            let status = if item.enabled {
                t("已启用", "Enabled")
            } else {
                t("已暂停", "Paused")
            };
            if !all
                && ![&local[..], &target, status]
                    .iter()
                    .any(|s| s.to_lowercase().contains(query))
            {
                continue;
            }
            found = true;
            // Keep each index paired with the exact list the user saw.
            let edit = self.state.clone();
            let toggle = edit.clone();
            let delete = edit.clone();
            let label = format!("{local} → {target}");
            let change = if item.enabled {
                t("暂停", "Pause")
            } else {
                t("启用", "Enable")
            };
            list = list.child(divider(p)).child(
                line()
                    .child(
                        info()
                            .child(strong(local, 14., p.ink).w_full().truncate())
                            .child(text(target, 12., p.muted).w_full().truncate())
                            .child(text(
                                status,
                                12.,
                                if item.enabled { p.green } else { p.dim },
                            )),
                    )
                    .child(
                        p.hit(("forward-toggle", index), format!("{change} · {label}"))
                            .role(Role::Switch)
                            .aria_toggled(item.enabled.into())
                            .h(px(32.))
                            .flex_shrink_0()
                            .child(switch(item.enabled, p))
                            .on_click(cx.listener(move |app, _, w, cx| {
                                app.confirm_forward(toggle.clone(), index, false, w, cx)
                            })),
                    )
                    .child(
                        tool(
                            ("forward-edit", index),
                            format!("{} · {label}", t("编辑", "Edit")),
                            Icon::Edit,
                            p,
                        )
                        .on_click(cx.listener(move |app, _, w, cx| {
                            app.edit_forward(edit.clone(), Some(index), w, cx)
                        })),
                    )
                    .child(
                        tool(
                            ("forward-delete", index),
                            format!("{} · {label}", t("删除", "Delete")),
                            Icon::Trash,
                            p,
                        )
                        .on_click(cx.listener(move |app, _, w, cx| {
                            app.confirm_forward(delete.clone(), index, true, w, cx)
                        })),
                    ),
            );
        }
        found.then_some(list)
    }

    fn confirm_forward(
        &mut self,
        snapshot: Arc<State>,
        index: usize,
        delete: bool,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut forwards = snapshot.network.forwards.clone();
        let item = &forwards[index];
        let title = if delete {
            t("删除端口转发？", "Delete port forward?")
        } else if item.enabled {
            t("暂停端口转发？", "Pause port forwarding?")
        } else {
            t("启用端口转发？", "Enable port forwarding?")
        };
        let mut detail = format!(
            "{}  127.0.0.1:{} → {}",
            item.protocol.as_str().to_ascii_uppercase(),
            item.local_port,
            destination(item)
        );
        if !item.proxy.is_empty() {
            detail.push_str(&format!(" · {}", item.proxy));
        }
        if !delete && !item.enabled {
            detail.push_str("\n\n");
            detail.push_str(t(
                "内核运行时，本机所有应用均可通过此端口访问目标。",
                "While the core is running, any local app can reach the target through this port.",
            ));
        }
        if delete {
            forwards.remove(index);
        } else {
            forwards[index].enabled = !item.enabled;
        }
        self.confirm(
            title.into(),
            format!("{detail}\n\n{}", impact()),
            Command::Forwards(snapshot, forwards),
            w,
            cx,
        );
    }

    fn edit_forward(
        &mut self,
        snapshot: Arc<State>,
        index: Option<usize>,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !Arc::ptr_eq(&snapshot, &self.state) || self.modal() {
            return;
        }
        let original = index.map(|i| &snapshot.network.forwards[i]);
        let enabled = original.is_some_and(|item| item.enabled);
        let title = if original.is_some() {
            t("编辑端口转发", "Edit port forward")
        } else {
            t("添加端口转发", "Add port forward")
        };
        let scope = if enabled {
            t(
                "保存后仍将启用转发，本机应用可访问新目标。",
                "Forwarding stays enabled after saving. Local apps can reach the new target.",
            )
        } else {
            t(
                "保存后保持暂停。请在列表中单独启用监听。",
                "Saving leaves this entry paused. Enable it in the list to start listening.",
            )
        };
        let udp_hint = cfg!(target_os = "macos").then(|| {
            t(
                "macOS 上请指定使用 TCP 传输且支持 UDP 的 VLESS、VMess 或 Trojan 节点，或开启了 UDP over TCP 的 Shadowsocks 节点。直连 UDP 需要原生 IPv6 地址。",
                "On macOS, choose a UDP-enabled VLESS, VMess or Trojan node over TCP, or Shadowsocks with UDP over TCP. Direct UDP requires a native IPv6 address.",
            )
        });
        let form = Form::new(title, Icon::Split)
            .caption(format!("{scope} {}", impact()))
            .field(
                "local-port",
                t("本地端口 · 127.0.0.1", "Local port · 127.0.0.1"),
                original
                    .map(|v| v.local_port.to_string())
                    .unwrap_or_default(),
                "1–65535",
            )
            .choice_with_hints(
                "forward-protocol",
                t("协议", "Protocol"),
                original
                    .map_or(ForwardProtocol::Tcp, |v| v.protocol)
                    .as_str(),
                vec![
                    ("tcp", "TCP", None),
                    ("udp", "UDP", udp_hint),
                    ("tcp/udp", "TCP/UDP", udp_hint),
                ],
            )
            .field(
                "target-host",
                t("目标主机", "Target host"),
                original.map_or("", |v| v.target_host.as_str()),
                "example.com",
            )
            .field(
                "target-port",
                t("目标端口", "Target port"),
                original
                    .map(|v| v.target_port.to_string())
                    .unwrap_or_default(),
                "1–65535",
            )
            .policy(
                "forward-proxy",
                t(
                    "代理组或节点名（留空跟随规则）",
                    "Proxy group or node name (blank to follow rules)",
                ),
                original.map_or("", |v| v.proxy.as_str()),
                t("跟随规则", "Follow rules"),
            );
        self.form(form, w, cx, move |_, values| {
            let mut network = snapshot.network.clone();
            let item = PortForward {
                enabled,
                protocol: match values.get("forward-protocol") {
                    "tcp" => ForwardProtocol::Tcp,
                    "udp" => ForwardProtocol::Udp,
                    "tcp/udp" => ForwardProtocol::Both,
                    _ => anyhow::bail!("{}", t("协议", "Protocol")),
                },
                local_port: values.number("local-port")?,
                target_host: values.get("target-host").trim().into(),
                target_port: values.number("target-port")?,
                proxy: values.get("forward-proxy").trim().into(),
            };
            if let Some(i) = index {
                network.forwards[i] = item;
            } else {
                network.forwards.push(item);
            }
            network.validate()?;
            Ok(Command::Forwards(snapshot.clone(), network.forwards))
        });
    }
}
