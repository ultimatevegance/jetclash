//! A connection is only a source of match values. It carries no profile identity.
use super::*;
use anyhow::{Context as _, Result, ensure};
use jetclash::data::Profile;
use serde_json::{Value, json};
use serde_saphyr::Spanned;
use std::net::IpAddr;

#[cfg(test)]
mod tests;

pub(super) fn label() -> &'static str {
    t("创建或编辑规则", "Create or edit rule")
}

fn stale() -> &'static str {
    t(
        "订阅已更新，请重新打开编辑器",
        "The profile changed while editing",
    )
}

fn safe(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 4096
        && s.trim() == s
        && !s.contains(|c: char| {
            c.is_control() || matches!(c, ',' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

fn domain(s: &str) -> Option<&str> {
    let s = s.strip_suffix('.').unwrap_or(s);
    (s.len() <= 253
        && s.bytes().any(|b| b.is_ascii_alphabetic())
        && s.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }))
    .then_some(s)
}

#[derive(Clone, Debug, PartialEq)]
struct Condition(&'static str, String);

fn conditions(c: &Connection) -> Vec<Condition> {
    let mut rows = Vec::new();
    if let Some(name) = c.rule_domain().and_then(domain) {
        rows.push(Condition("DOMAIN", name.to_ascii_lowercase()));
        // A suffix always means this whole hostname and its descendants.
        if name.contains('.') {
            rows.push(Condition("DOMAIN-SUFFIX", name.to_ascii_lowercase()));
        }
    }
    if let Some(ip) = c.destination_ip()
        && !ip.is_unspecified()
    {
        rows.push(match ip {
            IpAddr::V4(v) => Condition("IP-CIDR", format!("{v}/32")),
            IpAddr::V6(v) => Condition("IP-CIDR6", format!("{v}/128")),
        });
    }
    if safe(&c.process) && !c.process.contains(['/', '\\']) {
        rows.push(Condition("PROCESS-NAME", c.process.clone()));
    }
    if safe(&c.process_path) {
        rows.push(Condition("PROCESS-PATH", c.process_path.clone()));
    }
    rows
}

impl Condition {
    fn matches(&self, kind: &str, payload: &str) -> bool {
        if self.0 != kind && !(self.0 == "IP-CIDR6" && kind == "IP-CIDR") {
            return false;
        }
        match self.0 {
            "DOMAIN" | "DOMAIN-SUFFIX" | "PROCESS-NAME" | "PROCESS-PATH" => {
                self.1.eq_ignore_ascii_case(payload)
            }
            "IP-CIDR" | "IP-CIDR6" => payload.split_once('/').is_some_and(|(ip, mask)| {
                ip.parse::<IpAddr>()
                    .is_ok_and(|ip| format!("{ip}/{mask}") == self.1)
            }),
            _ => self.1 == payload,
        }
    }
}

struct Preview {
    rules: String,
    line: String,
    old: Option<String>,
    section: &'static str,
    index: usize,
}

type Sections = HashMap<String, Spanned<Vec<Spanned<Value>>>>;

// Patch a single scalar or insert at the head of a sequence. Avoid serializing
// the whole document: comments and YAML presentation are user data too.
fn patch_rules(source: &str, sections: &Sections, edit: &Preview) -> Option<String> {
    let mut output = source.to_owned();
    let quoted = serde_json::to_string(&edit.line).ok()?;
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    if let Some(old) = &edit.old {
        let row = sections.get(edit.section)?.value.get(edit.index)?;
        let span = row.referenced.span();
        let start = usize::try_from(span.byte_offset()?).ok()?;
        let end = start.checked_add(usize::try_from(span.byte_len()?).ok()?)?;
        let raw = source.get(start..end)?;
        if raw.contains(['\r', '\n']) || row.defined != row.referenced {
            return None;
        }
        let replacement = if raw.starts_with('\'') {
            format!("'{}'", edit.line.replace('\'', "''"))
        } else if raw == old
            && !edit.line.contains(" #")
            && !edit.line.contains(": ")
            && !edit.line.ends_with(':')
        {
            edit.line.clone()
        } else {
            quoted
        };
        output.replace_range(start..end, &replacement);
    } else if let Some(rows) = sections.get("prepend") {
        let start = usize::try_from(rows.referenced.span().byte_offset()?).ok()?;
        if source.get(start..)?.starts_with('[') {
            let separator = if rows.value.is_empty() { "" } else { ", " };
            output.insert_str(start + 1, &format!("{quoted}{separator}"));
        } else {
            let first = rows.value.first()?.referenced.span().byte_offset()? as usize;
            let prefix = source.get(..first)?;
            let line = prefix.rsplit('\n').next()?;
            let indent = line.get(..line.find('-')?)?;
            if !indent.trim().is_empty() {
                return None;
            }
            output.insert_str(first - line.len(), &format!("{indent}- {quoted}{newline}"));
        }
    } else {
        let pos = source
            .split_inclusive('\n')
            .take_while(|line| {
                let line = line.trim();
                line.is_empty() || line.starts_with('#') || line == "---"
            })
            .map(str::len)
            .sum::<usize>();
        let rest = &source[pos..];
        let content = rest.trim_start();
        let indent = &rest[..rest.len() - content.len()];
        if content.starts_with('{') {
            let separator = if sections.is_empty() { "" } else { ", " };
            output.insert_str(
                pos + indent.len() + 1,
                &format!("\"prepend\": [{quoted}]{separator}"),
            );
        } else if content.is_empty() {
            if !source.is_empty() && !source.ends_with('\n') {
                output.push_str(newline);
            }
            output.push_str(&format!("prepend:{newline}  - {quoted}{newline}"));
        } else {
            output.insert_str(pos, &format!("{indent}prepend: [{quoted}]{newline}"));
        }
    }
    Some(output)
}

fn preview(source: &str, condition: &Condition, target: &str) -> Result<Preview> {
    const LIMIT: usize = 10 * 1024 * 1024;
    let invalid = "invalid rule overrides";
    ensure!(safe(target) && safe(&condition.1), invalid);
    ensure!(source.len() <= LIMIT, invalid);
    let sections: Sections = if source
        .lines()
        .map(str::trim)
        .all(|s| s.is_empty() || s.starts_with('#'))
    {
        Sections::new()
    } else {
        serde_saphyr::from_str(source).ok().context(invalid)?
    };
    let mut edits = serde_json::to_value(&sections).ok().context(invalid)?;
    let map = edits.as_object_mut().context(invalid)?;
    ensure!(
        map.iter().all(|(key, list)| {
            matches!(key.as_str(), "prepend" | "append" | "delete")
                && list
                    .as_array()
                    .is_some_and(|rows| rows.iter().all(Value::is_string))
        }),
        invalid
    );
    let mut result = Preview {
        rules: String::new(),
        line: format!("{},{},{target}", condition.0, condition.1),
        old: None,
        section: "prepend",
        index: 0,
    };
    // Preserve priority and options of the first local match, even in append.
    'search: for section in ["prepend", "append"] {
        let Some(rows) = map.get_mut(section).and_then(Value::as_array_mut) else {
            continue;
        };
        for (index, row) in rows.iter_mut().enumerate() {
            let old = row.as_str().context(invalid)?;
            let mut parts = old.split(',').map(str::trim);
            let (Some(kind), Some(payload)) = (parts.next(), parts.next()) else {
                continue;
            };
            if !condition.matches(kind, payload) {
                continue;
            }
            let policy = parts.next().filter(|s| safe(s)).context(invalid)?;
            ensure!(
                old.len() <= 8192 && !old.contains(char::is_control),
                invalid
            );
            if let Some(option) = parts.next() {
                ensure!(option == "no-resolve" && parts.next().is_none(), invalid);
            }
            // Retain the user's spelling, address notation, whitespace and options.
            let tail = old.splitn(3, ',').nth(2).context(invalid)?;
            let start = old.len() - tail.trim_start().len();
            result.line = old.to_owned();
            result
                .line
                .replace_range(start..start + policy.len(), target);
            result.old = Some(old.to_owned());
            result.section = section;
            result.index = index;
            *row = Value::String(result.line.clone());
            break 'search;
        }
    }
    ensure!(result.line.len() <= 8192, invalid);
    if result.old.is_none() {
        map.entry("prepend")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .context(invalid)?
            .insert(0, Value::String(result.line.clone()));
    }
    result.rules = patch_rules(source, &sections, &result).context(invalid)?;
    drop(sections);
    ensure!(result.rules.len() <= LIMIT, invalid);
    ensure!(
        serde_saphyr::from_str::<Value>(&result.rules).ok().as_ref() == Some(&edits),
        invalid
    );
    Ok(result)
}

fn current(previous: &Profile, active: &Profile) -> bool {
    std::ptr::eq(previous, active)
        || (Arc::ptr_eq(&previous.yaml, &active.yaml) && previous == active)
}

fn command(previous: &Profile, active: &Profile, rules: &str) -> Result<Command> {
    ensure!(current(previous, active), stale());
    Ok(Command::EditConnectionRule {
        previous: Box::new(previous.clone()),
        rules: rules.to_owned(),
    })
}

pub(super) struct Picker {
    opened: Arc<State>,
    conditions: Vec<Condition>,
    selected: Option<usize>,
    policies: Vec<String>,
    review: Option<Task<()>>,
}

impl Inspector {
    pub(in crate::ui) fn leave_connection_rule(&mut self) {
        self.connection_rule = None;
    }

    pub(in crate::ui) fn back_from_connection_rule(&mut self) -> bool {
        let Some(picker) = &mut self.connection_rule else {
            return false;
        };
        // Dropping the foreground task cancels delivery, including after reopening.
        picker.review = None;
        if picker.selected.take().is_none() {
            self.connection_rule = None;
        }
        true
    }
}

impl Picker {
    pub(super) fn render(&self, focus: &FocusHandle, p: Palette, cx: &Context<JetClash>) -> Div {
        let choosing_policy = self.selected.is_some();
        let bar = toolbar()
            .child(
                action("connection-rule-back", t("返回", "Back"), None, false, p)
                    .track_focus(focus)
                    .on_click(cx.listener(|app, _, w, cx| {
                        app.inspect.back_from_connection_rule();
                        if let Some((focus, _)) = &app.inspect.detail {
                            focus.focus(w, cx);
                        }
                        cx.notify();
                    })),
            )
            .child(headline(
                if self.review.is_some() {
                    t("正在检查规则…", "Checking rules…")
                } else if choosing_policy {
                    t("策略", "Policy")
                } else {
                    t("匹配内容", "Match")
                },
                p,
            ));
        let (id, len) = if choosing_policy {
            ("connection-rule-policy", self.policies.len())
        } else {
            ("connection-rule-match", self.conditions.len())
        };
        let view = cx.entity();
        let list = uniform_list(id, len, move |range, _, cx| {
            view.update(cx, |app, cx| {
                let Some(picker) = &app.inspect.connection_rule else {
                    return vec![];
                };
                range
                    .filter_map(|i| {
                        let name = if choosing_policy {
                            picker.policies.get(i)?.clone()
                        } else {
                            let Condition(kind, payload) = picker.conditions.get(i)?;
                            format!("{kind},{payload}")
                        };
                        Some(
                            line(p, 44.).child(
                                p.hit((id, i), name.clone())
                                    .w_full()
                                    .h_full()
                                    .child(title(name, p).flex_1())
                                    .on_click(cx.listener(move |app, _, w, cx| {
                                        if choosing_policy {
                                            app.review_connection_rule(i, w, cx);
                                        } else if let Some(picker) =
                                            &mut app.inspect.connection_rule
                                        {
                                            picker.selected = Some(i);
                                            if let Some((focus, _)) = &app.inspect.detail {
                                                focus.focus(w, cx);
                                            }
                                            cx.notify();
                                        }
                                    })),
                            ),
                        )
                    })
                    .collect()
            })
        })
        .flex_1()
        .min_h_0();
        surface()
            .capture_key_down(cx.listener(|app, e: &KeyDownEvent, w, cx| {
                if e.keystroke.key == "backspace"
                    && e.keystroke.modifiers == Modifiers::default()
                    && !app.modal()
                    && app.inspect.back_from_connection_rule()
                {
                    cx.stop_propagation();
                    if let Some((focus, _)) = &app.inspect.detail {
                        focus.focus(w, cx);
                    }
                    cx.notify();
                }
            }))
            .child(bar)
            .when_some(
                self.selected.and_then(|i| self.conditions.get(i)),
                |s, c| s.child(title(format!("{},{}", c.0, c.1), p)),
            )
            .child(sheet(p).child(list))
    }
}

impl JetClash {
    fn rule_policy_available(&self, target: &str) -> bool {
        matches!(target, "DIRECT" | "REJECT")
            || self.groups.iter().any(|g| !g.hidden && g.name == target)
    }

    pub(super) fn pick_connection_rule(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let Some((focus, detail)) = &self.inspect.detail else {
            return;
        };
        let conditions = conditions(&detail.connection);
        if conditions.is_empty() {
            return self.notify(
                t("没有可用的匹配条件。", "No usable match conditions.").into(),
                false,
                cx,
            );
        }
        let policies = ["DIRECT", "REJECT"]
            .into_iter()
            .chain(
                self.groups
                    .iter()
                    .filter(|g| {
                        !g.hidden
                            && safe(&g.name)
                            && !matches!(g.name.as_str(), "DIRECT" | "REJECT")
                    })
                    .map(|g| g.name.as_str()),
            )
            .map(str::to_owned)
            .collect();
        focus.focus(w, cx);
        self.inspect.connection_rule = Some(Picker {
            opened: self.state.clone(),
            conditions,
            selected: None,
            policies,
            review: None,
        });
        cx.notify();
    }

    fn review_connection_rule(&mut self, i: usize, w: &mut Window, cx: &mut Context<Self>) {
        let Some(picker) = &mut self.inspect.connection_rule else {
            return;
        };
        if picker.review.is_some() {
            return;
        }
        let Some(condition) = picker.selected.and_then(|j| picker.conditions.get(j)) else {
            return;
        };
        let Some(target) = picker.policies.get(i) else {
            return;
        };
        let previous = picker.opened.active();
        if !current(previous, self.state.active()) {
            self.inspect.connection_rule = None;
            return self.notify(stale().into(), true, cx);
        }
        let opened = picker.opened.clone();
        let condition = condition.clone();
        let target = target.clone();
        let work = cx.background_executor().spawn(async move {
            let result = preview(&opened.active().enhancement.rules, &condition, &target);
            (result, target)
        });
        picker.review = Some(cx.spawn_in(w, async move |view, cx| {
            let (result, target) = work.await;
            let _ = view.update_in(cx, |app, w, cx| {
                let Some(picker) = &mut app.inspect.connection_rule else { return };
                picker.review = None;
                let opened = picker.opened.clone();
                cx.notify();
                if app.page != Watch::Connections || app.modal() || app.inspect.detail.is_none() {
                    return;
                }
                if !current(opened.active(), app.state.active()) || !app.rule_policy_available(&target) {
                    app.inspect.connection_rule = None;
                    return app.notify(stale().into(), true, cx);
                }
                let Ok(edit) = result else {
                    return app.notify(t(
                        "无法安全修改规则，请在订阅增强中检查规则。",
                        "Couldn’t safely update the rules. Check the rules in profile enhancements.",
                    ).into(), true, cx);
                };
                if edit.old.as_ref() == Some(&edit.line) {
                    return app.notify(t("该规则已使用此策略。", "This rule already uses that policy.").into(), false, cx);
                }
                app.confirm_connection_rule(opened, target, edit, w, cx);
            });
        }));
        cx.notify();
    }

    fn confirm_connection_rule(
        &mut self,
        opened: Arc<State>,
        target: String,
        edit: Preview,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let heading = if edit.old.is_some() {
            t("编辑规则", "Edit rule")
        } else {
            t("创建规则", "Create rule")
        };
        let caption = format!(
            "{}: {}\n{}\n{} #{}\n{}{}\n{}\n{}",
            t("当前订阅增强", "Active profile enhancements"),
            opened.active().name,
            t(
                "连接快照可能来自其他订阅。",
                "The connection snapshot may come from another profile."
            ),
            edit.section,
            edit.index + 1,
            edit.old.map(|old| format!("{old}\n→ ")).unwrap_or_default(),
            edit.line,
            t(
                "前置规则在原规则之前，追加规则在之后。合并、脚本或规则库可能改变优先级。",
                "Prepend runs before original rules and append after them. Merges, scripts or the rule library may change priority."
            ),
            t(
                "仅修改增强规则，原订阅不变。",
                "Only rule overrides will change. The original profile stays intact."
            )
        );
        let confirm = t(
            "确认写入当前订阅增强",
            "Confirm changes to active profile enhancements",
        );
        let form = dialog::Form::new(heading, Icon::Rules)
            .caption(caption)
            .flag("confirmed", confirm, false);
        self.inspect.connection_rule = None;
        self.form(form, w, cx, move |app, values| {
            ensure!(values.on("confirmed"), confirm);
            ensure!(app.rule_policy_available(&target), stale());
            command(opened.active(), app.state.active(), &edit.rules)
        });
    }
}
