//! Inline profile editor. Keep the original Arc for the worker's optimistic
//! concurrency check. Neither opening nor saving parses YAML on the UI thread.
use super::*;
use gpui_kit::{
    base::FocusTrapElement,
    component::input::{Textarea, TextareaState},
};
use jetclash::data::Profile;
use model::{Document, SECTIONS, Section};

mod model;
#[cfg(test)]
mod tests;
mod view;

pub(super) struct Editor {
    original: Profile,
    document: Option<Document>,
    section: Section,
    search: Entity<InputState>,
    matches: Arc<Vec<usize>>,
    list: UniformListScrollHandle,
    draft: Option<Draft>,
    dirty: bool,
    working: bool,
    ticket: Option<u64>,
    error: Option<&'static str>,
}

enum Field {
    Line(Entity<InputState>),
    Lines(Entity<TextareaState>),
}

struct Draft {
    index: Option<usize>,
    initial: Vec<String>,
    inputs: Vec<Field>,
}

impl Draft {
    fn values(&self, cx: &App) -> Vec<String> {
        self.inputs
            .iter()
            .map(|field| match field {
                Field::Line(input) => input.read(cx).value().to_string(),
                Field::Lines(input) => input.read(cx).value().to_string(),
            })
            .collect()
    }
}

#[derive(Clone, Copy)]
enum Change {
    Section(Section),
    Select(Option<usize>),
    Discard,
    Apply,
    Move(usize),
    Delete,
}

fn current(original: &Profile, state: &State) -> bool {
    state
        .profile(original.id)
        .is_ok_and(|live| Arc::ptr_eq(&live.yaml, &original.yaml) && original == live)
}

fn summary(section: Section, v: &serde_json::Value) -> &str {
    match section {
        Section::Rules => v.as_str(),
        _ => v.get("name").and_then(|s| s.as_str()),
    }
    .unwrap_or_else(|| t("未知条目", "Unknown entry"))
}

impl Editor {
    fn busy(&self) -> bool {
        self.working || self.ticket.is_some()
    }

    fn filter(&mut self, cx: &App) {
        let Some(doc) = &self.document else { return };
        let query = self.search.read(cx).value().trim().to_lowercase();
        self.matches = Arc::new(
            doc.items(self.section)
                .iter()
                .enumerate()
                .filter(|(_, v)| {
                    query.is_empty()
                        || summary(self.section, v).to_lowercase().contains(&query)
                        || ["type", "server"].iter().any(|&k| {
                            v.get(k)
                                .and_then(|s| s.as_str())
                                .is_some_and(|s| s.to_lowercase().contains(&query))
                        })
                })
                .map(|(i, _)| i)
                .collect(),
        );
    }

    fn apply(&mut self, cx: &App) -> bool {
        let (Some(draft), Some(doc)) = (&self.draft, &mut self.document) else {
            return true;
        };
        let values = draft.values(cx);
        if draft.index.is_some() && values == draft.initial {
            return true;
        }
        match doc.put(self.section, draft.index, &values) {
            Ok(i) => {
                self.dirty = true;
                self.error = None;
                self.draft = None;
                self.filter(cx);
                if let Ok(row) = self.matches.binary_search(&i) {
                    self.list.scroll_to_item(row, ScrollStrategy::Center);
                }
                true
            }
            Err(error) => {
                self.error = Some(error);
                false
            }
        }
    }

    fn change(&mut self, action: Change, w: &mut Window, cx: &mut Context<JetClash>) {
        if self.busy() || self.document.is_none() {
            return;
        }
        self.error = None;
        if !matches!(action, Change::Discard | Change::Apply)
            && self
                .draft
                .as_ref()
                .is_some_and(|draft| draft.values(cx) != draft.initial)
        {
            self.error = Some(t(
                "请先应用或取消当前修改。",
                "Apply or discard the current edits first.",
            ));
            return;
        }
        let doc = self.document.as_mut().unwrap();
        match action {
            Change::Section(s) => {
                self.section = s;
                self.draft = None;
                self.search
                    .update(cx, |input, cx| input.set_value("", w, cx));
                self.list.scroll_to_item(0, ScrollStrategy::Top);
                self.filter(cx);
            }
            Change::Select(index) => {
                let value = index.and_then(|i| doc.items(self.section).get(i));
                if index.is_some() && value.is_none() {
                    return;
                }
                self.draft = None;
                let Some(initial) = self.section.fields(value) else {
                    self.error = Some(t(
                        "复杂或未知条目已保留，请使用 YAML 编辑。",
                        "Complex or unknown entry preserved. Edit it in YAML.",
                    ));
                    return;
                };
                let inputs = self
                    .section
                    .keys()
                    .iter()
                    .zip(&initial)
                    .map(|(&key, value)| {
                        if matches!(key, "proxies" | "use") {
                            Field::Lines(cx.new(|cx| {
                                TextareaState::new(w, cx)
                                    .rows(4)
                                    .default_value(value.clone())
                            }))
                        } else {
                            Field::Line(cx.new(|cx| {
                                InputState::new(w, cx)
                                    .masked(matches!(key, "password" | "uuid" | "username" | "url"))
                                    .default_value(value.clone())
                            }))
                        }
                    })
                    .collect();
                self.draft = Some(Draft {
                    index,
                    initial,
                    inputs,
                });
            }
            Change::Discard => self.draft = None,
            Change::Apply => {
                if self.apply(cx) {
                    self.draft = None;
                }
            }
            Change::Move(to) => {
                if let Some(draft) = &mut self.draft
                    && let Some(i) = draft.index
                    && doc.move_to(self.section, i, to)
                {
                    draft.index = Some(to);
                    self.dirty = true;
                    self.filter(cx);
                    if let Ok(row) = self.matches.binary_search(&to) {
                        self.list.scroll_to_item(row, ScrollStrategy::Center);
                    }
                }
            }
            Change::Delete => {
                if let Some(i) = self.draft.as_ref().and_then(|d| d.index)
                    && doc.remove(self.section, i)
                {
                    self.draft = None;
                    self.dirty = true;
                    self.filter(cx);
                }
            }
        }
    }
}

impl JetClash {
    pub(super) fn open_structured(&mut self, id: Uuid, w: &mut Window, cx: &mut Context<Self>) {
        if self.modal() {
            return;
        }
        let Ok(original) = self.state.profile(id).cloned() else {
            return;
        };
        let yaml = original.yaml.clone();
        let search = cx.new(|cx| {
            InputState::new(w, cx).placeholder(t(
                "搜索规则、名称、类型或地址",
                "Search rules, names, types or hosts",
            ))
        });
        cx.subscribe(&search, |app, input, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change)
                && let Some(d) = &mut app.structured_editor
                && d.search == input
            {
                d.filter(cx);
                d.list.scroll_to_item(0, ScrollStrategy::Top);
                cx.notify();
            }
        })
        .detach();
        self.modal_focus.focus(w, cx);
        search.update(cx, |input, cx| input.focus(w, cx));
        self.profile_menu = None;
        self.notice = None;
        let token = search.entity_id();
        self.structured_editor = Some(Editor {
            original,
            document: None,
            section: Section::Rules,
            search,
            matches: Arc::default(),
            list: UniformListScrollHandle::new(),
            draft: None,
            dirty: false,
            working: true,
            ticket: None,
            error: None,
        });
        let task = cx
            .background_executor()
            .spawn(async move { Document::load(&yaml) });
        cx.spawn(async move |view, cx| {
            let document = task.await;
            let _ = view.update(cx, |app, cx| {
                if let Some(d) = &mut app.structured_editor
                    && d.search.entity_id() == token
                {
                    d.working = false;
                    d.document = document;
                    if d.document.is_none() {
                        d.error = Some(t(
                            "配置无效或列表格式不受支持，请使用 YAML 编辑。",
                            "Invalid profile or unsupported lists. Use the YAML editor.",
                        ));
                    }
                    d.filter(cx);
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    fn structured_change(&mut self, change: Change, w: &mut Window, cx: &mut Context<Self>) {
        if let Some(d) = &mut self.structured_editor {
            d.change(change, w, cx);
            cx.notify();
        }
    }

    fn save_structured(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let Some(d) = &mut self.structured_editor else {
            return;
        };
        if d.busy() || !current(&d.original, &self.state) {
            return;
        }
        cx.notify();
        if !d.apply(cx) {
            return;
        }
        if !d.dirty {
            return self.close_structured(w, cx);
        }
        let Some(doc) = d.document.take() else { return };
        let previous = d.original.clone();
        let token = d.search.entity_id();
        d.working = true;
        d.error = None;
        let task = cx.background_executor().spawn(async move {
            let cmd = doc.command(&previous);
            (doc, cmd)
        });
        cx.spawn(async move |view, cx| {
            let (doc, cmd) = task.await;
            let _ = view.update(cx, |app, cx| {
                let Some(d) = app
                    .structured_editor
                    .as_mut()
                    .filter(|d| d.search.entity_id() == token)
                else {
                    return;
                };
                d.working = false;
                d.document = Some(doc);
                cx.notify();
                if !current(&d.original, &app.state) {
                    return;
                }
                let Some(cmd) = cmd else {
                    d.error = Some(t(
                        "配置过大或无法无损转换，请检查 YAML。",
                        "Profile too large or unsafe to serialize. Check YAML.",
                    ));
                    return;
                };
                let ticket = app.dispatch(cmd, cx);
                if let Some(d) = &mut app.structured_editor {
                    d.ticket = ticket;
                    d.error = ticket
                        .is_none()
                        .then(|| t("无法发送请求。", "Could not send request."));
                }
            });
        })
        .detach();
    }

    pub(super) fn close_structured(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self
            .structured_editor
            .as_ref()
            .is_some_and(|d| d.ticket.is_none())
        {
            self.structured_editor = None;
            self.focus.focus(w, cx);
            cx.notify();
        }
    }

    pub(super) fn structured_done(
        &mut self,
        ticket: u64,
        outcome: &Result<(), String>,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(d) = self
            .structured_editor
            .as_mut()
            .filter(|d| d.ticket == Some(ticket))
        else {
            return false;
        };
        d.ticket = None;
        if outcome.is_ok() {
            self.close_structured(w, cx);
        } else {
            d.error = Some(t(
                "保存失败，请检查规则、协议参数和分组引用。",
                "Save failed. Check rules, protocol options and group references.",
            ));
            cx.notify();
        }
        true
    }
}
