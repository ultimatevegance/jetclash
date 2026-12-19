use super::*;
use jetclash_desktop::{HOTKEYS, bindings};

impl Form {
    pub(in crate::ui) fn shortcut(mut self, key: Label, label: Label, value: String) -> Self {
        self.fields.push((key, label, Spec::Shortcut(value)));
        self
    }
}

fn chord(key: &Keystroke) -> String {
    let m = key.modifiers;
    let mut parts = Vec::new();
    if m.control {
        parts.push("Ctrl");
    }
    if m.alt {
        parts.push("Alt");
    }
    if m.platform {
        parts.push("Super");
    }
    if m.shift {
        parts.push("Shift");
    }
    let name = match key.key.as_str() {
        "up" => "ArrowUp",
        "down" => "ArrowDown",
        "left" => "ArrowLeft",
        "right" => "ArrowRight",
        "+" => "PLUS",
        "=" => "Equal",
        "-" => "Minus",
        "," => "Comma",
        "." => "Period",
        "/" => "Slash",
        "\\" => "Backslash",
        "[" => "BracketLeft",
        "]" => "BracketRight",
        ";" => "Semicolon",
        "'" => "Quote",
        "`" => "Backquote",
        other => other,
    };
    let upper;
    if name.len() == 1 || name.starts_with('f') && name[1..].parse::<u8>().is_ok() {
        upper = name.to_ascii_uppercase();
        parts.push(&upper);
    } else {
        parts.push(name);
    }
    parts.join("+")
}

// Use the same parser as registration, including CmdOrCtrl, PLUS and physical key aliases.
fn valid(value: &str) -> bool {
    bindings(&[(HOTKEYS[0].0.into(), value.into())].into()).is_ok()
}

fn collides(a: &str, b: &str) -> bool {
    bindings(
        &[
            (HOTKEYS[0].0.into(), a.into()),
            (HOTKEYS[1].0.into(), b.into()),
        ]
        .into(),
    )
    .is_err()
}

fn reserved(value: &str) -> bool {
    // Keep in sync with shell::install and the numbered page shortcuts.
    ["Q", "N", "F", "K", "B", "Comma", "W", "Enter", "R"]
        .iter()
        .any(|key| collides(value, &format!("CmdOrCtrl+{key}")))
        || (1..=8).any(|n| {
            ["Ctrl", "Super"]
                .iter()
                .any(|m| collides(value, &format!("{m}+{n}")))
        })
}

pub(super) struct Recorder {
    pub(super) value: String,
    focus: FocusHandle,
    recording: Option<[Subscription; 2]>,
    held: Option<String>,
    warning: Option<String>,
}

impl Dialog {
    pub(super) fn check_shortcuts(&mut self) {
        let mut entries = Vec::new();
        for (i, field) in self.fields.iter_mut().enumerate() {
            if let Widget::Shortcut(r) = &mut field.widget {
                r.warning = None;
                if r.value.is_empty() {
                    continue;
                }
                if valid(&r.value) {
                    entries.push((i, field.label, r.value.clone()));
                } else {
                    r.warning = Some(t("不支持此快捷键。", "Unsupported shortcut.").into());
                }
            }
        }
        for (i, _, value) in &entries {
            if let Widget::Shortcut(r) = &mut self.fields[*i].widget {
                if let Some((_, label, _)) = entries
                    .iter()
                    .find(|(j, _, v)| i != j && collides(value, v))
                {
                    r.warning = Some(format!(
                        "{} · {label}",
                        t("快捷键冲突", "Shortcut conflict")
                    ));
                } else if reserved(value) {
                    r.warning = Some(
                        t(
                            "与应用内快捷键冲突。",
                            "Conflicts with a JetClash window shortcut.",
                        )
                        .into(),
                    );
                }
            }
        }
    }

    fn recorder(&mut self, idx: usize) -> Option<&mut Recorder> {
        match &mut self.fields.get_mut(idx)?.widget {
            Widget::Shortcut(r) => Some(r),
            _ => None,
        }
    }
}

impl JetClash {
    pub(super) fn shortcut_error(&self) -> Option<String> {
        if !self.editing_hotkeys() {
            return None;
        }
        let d = self.dialog.as_ref()?;
        let prefs = self.display_preferences();
        d.fields.iter().find_map(|field| {
            let Widget::Shortcut(r) = &field.widget else {
                return None;
            };
            let warning = r.warning.as_ref()?;
            // Keep legacy assignments editable and allow disabling the master switch.
            if prefs.hotkeys.get(field.key) == Some(&r.value) {
                return None;
            }
            Some(format!("{} · {warning}", field.label))
        })
    }

    /// Gate native hotkey polling for the entire edit session, including focus
    /// transitions and the interval between key-down and the next desktop poll.
    pub(in crate::ui) fn editing_hotkeys(&self) -> bool {
        self.dialog.as_ref().is_some_and(|d| {
            d.fields
                .iter()
                .any(|f| matches!(f.widget, Widget::Shortcut(_)))
        })
    }

    fn record(&mut self, id: Uuid, idx: usize, w: &mut Window, cx: &mut Context<Self>) {
        let Some(r) = self.active_dialog(id).and_then(|d| d.recorder(idx)) else {
            return;
        };
        if r.recording.take().is_some() {
            let cancel = r.held.take().is_none();
            cx.notify();
            if cancel {
                return;
            }
        }
        r.focus.focus(w, cx);
        let focus = r.focus.clone();
        let weak = cx.weak_entity();
        let blur = cx.on_blur(&focus, w, move |app, _, cx| {
            if let Some(r) = app.active_dialog(id).and_then(|d| d.recorder(idx)) {
                r.recording = None;
                r.held = None;
                cx.notify();
            }
        });
        // GPUI dispatches actions before capture_key_down. Intercept only the
        // focused recorder so Cmd+Q, Cmd+Enter and Escape cannot reach the shell.
        let keys = cx.intercept_keystrokes(move |event, w, cx| {
            if !focus.is_focused(w) {
                return;
            }
            let key = &event.keystroke;
            let _ = weak.update(cx, |app, cx| {
                let Some(d) = app.active_dialog(id) else {
                    return;
                };
                let Some(r) = d.recorder(idx) else {
                    return;
                };
                if r.recording.is_none() {
                    return;
                }
                if let Some(held) = r.held.take() {
                    if held == key.key {
                        r.held = Some(held);
                        cx.stop_propagation();
                        w.prevent_default();
                    } else {
                        r.recording = None;
                    }
                    return;
                }
                if key.key == "tab" {
                    r.recording = None;
                } else {
                    // Consume OS auto-repeat until key-up, even for Cmd+Q or Esc.
                    r.held = Some(key.key.clone());
                    cx.stop_propagation();
                    w.prevent_default();
                    match key.key.as_str() {
                        "escape" => (),
                        "backspace" | "delete" if key.modifiers == Modifiers::default() => {
                            r.value.clear()
                        }
                        _ => r.value = chord(key),
                    }
                }
                d.error = None;
                d.check_shortcuts();
                cx.notify();
            });
        });
        r.recording = Some([blur, keys]);
        cx.notify();
    }
}

impl Recorder {
    pub(super) fn new(value: String, cx: &mut Context<JetClash>) -> Self {
        Self {
            value,
            focus: cx.focus_handle(),
            recording: None,
            held: None,
            warning: None,
        }
    }

    pub(super) fn render(&self, d: &Dialog, idx: usize, p: Palette, cx: &Context<JetClash>) -> Div {
        let id = d.id;
        let field = &d.fields[idx];
        let active = self.recording.is_some() && self.held.is_none();
        let display = if active {
            t("请按组合键…", "Press a shortcut…")
        } else if self.value.is_empty() {
            t("未绑定", "Unassigned")
        } else {
            &self.value
        };
        col()
            .min_w_0()
            .gap(px(4.))
            .child(
                row()
                    .gap(px(8.))
                    .min_w_0()
                    .child(
                        p.hit(
                            format!("record-{}", field.key),
                            format!("{} · {display}", field.label),
                        )
                        .track_focus(&self.focus)
                        .on_key_up(cx.listener(move |app, event: &KeyUpEvent, _, _| {
                            if let Some(r) = app.active_dialog(id).and_then(|d| d.recorder(idx))
                                && r.held.as_ref() == Some(&event.keystroke.key)
                            {
                                r.held = None;
                                r.recording = None;
                            }
                        }))
                        .flex_1()
                        .min_w_0()
                        .h(px(38.))
                        .px(px(12.))
                        .gap(px(8.))
                        .rounded(px(p.radius.field))
                        .border_1()
                        .border_color(if active {
                            p.blue
                        } else if self.warning.is_some() {
                            p.red
                        } else {
                            p.line
                        })
                        .bg(if active { p.tint } else { p.surface_alt })
                        .hover(move |s| s.bg(p.hover))
                        .child(icon(Icon::Keyboard, 16., p.dim))
                        .child(
                            text(display.to_owned(), 14., if active { p.blue } else { p.ink })
                                .min_w_0()
                                .truncate(),
                        )
                        .on_click(cx.listener(move |app, _, w, cx| app.record(id, idx, w, cx))),
                    )
                    .child(
                        tool(
                            format!("clear-{}", field.key),
                            format!("{} · {}", t("清除", "Clear"), field.label),
                            Icon::X,
                            p,
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if let Some(d) = app.active_dialog(id)
                                && let Some(r) = d.recorder(idx)
                            {
                                r.recording = None;
                                r.held = None;
                                r.value.clear();
                                d.error = None;
                                d.check_shortcuts();
                                cx.notify();
                            }
                        })),
                    ),
            )
            .when_some(self.warning.clone(), |s, msg| {
                s.child(text(msg, 12., p.red).whitespace_normal())
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{Keystroke, chord, collides, reserved, valid};

    #[test]
    fn shortcut_recording_uses_desktop_syntax() {
        for (keys, expected) in [
            ("ctrl-alt-p", "Ctrl+Alt+P"),
            ("cmd-shift-=", "Super+Shift+Equal"),
            ("alt-up", "Alt+ArrowUp"),
            ("f12", "F12"),
        ] {
            let value = chord(&Keystroke::parse(keys).unwrap());
            assert_eq!(value, expected);
            assert!(valid(&value), "{value}");
        }
    }

    #[test]
    fn shortcut_aliases_duplicates_and_window_actions() {
        assert!(collides("Alt+PLUS", "Alt+Shift+Equal"));
        assert!(collides("Ctrl+K", "Control+KeyK"));
        assert!(!collides("Ctrl+K", "Ctrl+Shift+K"));
        assert!(reserved("CmdOrCtrl+Q"));
        assert!(reserved("CmdOrCtrl+Comma"));
        assert!(reserved("Super+1"));
        assert!(!reserved("Alt+Shift+K"));
        assert!(!valid("Ctrl+bad-key"));
    }
}
