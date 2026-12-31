use super::*;
use anyhow::Context as _;
use gpui_kit::{
    base::{FocusTrapElement, ScrollBounce, TestSupportExt},
    component::input::{Editor, EditorState, Textarea, TextareaState},
    component::tooltip::Tooltip,
};

mod ordering;
mod policy;
mod shortcuts;
#[cfg(test)]
mod tests;

pub(super) struct Modal {
    pub width: f32,
    pub height: f32,
    pub padding: f32,
    pub gap: f32,
    pub p: Palette,
}

// GPUI wraps a shaped paragraph in visual glyph order. With Arabic script
// this can put the end of a consent notice above its beginning. Choose line
// boundaries in logical order first, then let the platform shape each line.
fn rtl_lines(value: &str, fits: impl Fn(&str) -> bool) -> String {
    let mut out = String::with_capacity(value.len());
    for (i, paragraph) in value.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        if !paragraph.contains(|c| matches!(c, '\u{0600}'..='\u{06ff}')) {
            out.push_str(paragraph);
            continue;
        }
        // Keep mixed lines starting with "TUN", "DNS" or a number RTL.
        out.push('\u{200f}');
        let mut start = out.len();
        for word in paragraph.split_inclusive(' ') {
            let offset = out.len();
            out.push_str(word);
            if offset > start && !fits(out[start..].trim_end()) {
                out.replace_range(offset - 1..offset, "\n\u{200f}");
                start = offset + '\u{200f}'.len_utf8();
            }
        }
    }
    out
}

impl Modal {
    pub fn new(p: Palette, width: f32, height: f32, limit: f32) -> Self {
        let compact = width < 720. || height < 680.;
        let margin = if compact { 12. } else { 24. };
        Self {
            width: (width - 2. * margin).clamp(0., limit),
            height: (height - 2. * margin).max(0.),
            padding: if compact { 16. } else { 24. },
            gap: if compact { 12. } else { 16. },
            p,
        }
    }

    pub fn content_width(&self) -> f32 {
        (self.width - 2. * self.padding - 2.).max(0.)
    }

    pub fn frame(&self) -> Div {
        col()
            .w(px(self.width))
            .max_h(px(self.height))
            .p(px(self.padding))
            .gap(px(self.gap))
            .border_1()
            .border_color(transparent_black())
    }

    pub fn header(&self, glyph: Icon, title: impl Into<SharedString>, warning: bool) -> Div {
        let p = self.p;
        row()
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .min_w_0()
            .gap(px(12.))
            .flex_shrink_0()
            .child(
                center()
                    .size(px(32.))
                    .flex_shrink_0()
                    .rounded(px(p.radius.icon))
                    .bg(if warning { p.amber.alpha(0.1) } else { p.tint })
                    .child(icon(glyph, 18., if warning { p.amber } else { p.blue })),
            )
            .child(strong(title, 18., p.ink).min_w_0().truncate())
    }

    pub fn panes(&self, stacked: bool, first: Div, second: Div) -> Div {
        let p = self.p;
        if stacked {
            col()
                .gap(px(12.))
                .child(first)
                .child(divider(p))
                .child(second)
        } else {
            row()
                .items_start()
                .gap(px(16.))
                .child(first.flex_1())
                .child(div().w(px(1.)).h_full().bg(p.line))
                .child(second.flex_1())
        }
        .min_w_0()
        .flex_shrink_0()
    }

    // The root owns the animated background and occlusion, including exit.
    pub fn overlay(&self, frame: impl IntoElement) -> Div {
        col().max_h(px(self.height)).min_h_0().child(frame)
    }
}

pub(super) fn field_shell(p: Palette) -> Div {
    row()
        .min_w_0()
        .min_h(px(36.))
        .gap(px(8.))
        .px(px(12.))
        .rounded(px(p.radius.field))
        .bg(p.surface_alt)
        .border_1()
        .border_color(p.line)
}

pub(super) type Label = &'static str;
type ChoiceOption = (Label, Label, Option<Label>);
type Build = Box<dyn Fn(&JetClash, &Values) -> anyhow::Result<Command>>;

#[derive(Default)]
pub(super) struct Values {
    text: HashMap<Label, String>,
    flags: HashMap<Label, bool>,
}
impl Values {
    pub fn get(&self, key: Label) -> &str {
        self.text.get(key).map(String::as_str).unwrap_or("")
    }
    pub fn on(&self, key: Label) -> bool {
        self.flags.get(key).copied().unwrap_or(false)
    }
    pub fn number<T: std::str::FromStr>(&self, key: Label) -> anyhow::Result<T> {
        self.get(key)
            .trim()
            .parse()
            .ok()
            .with_context(|| format!("{}: {key}", t("Invalid number")))
    }
    pub fn lines(&self, key: Label) -> Vec<String> {
        self.get(key)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    }
}

enum Spec {
    Shortcut(String),
    Ordering(ordering::List),
    Single(String, Label, bool),
    Policy(String, Label),
    Area(String, Label),
    Code(String, Label),
    Flag(bool),
    Select(String, Vec<ChoiceOption>),
}
pub(super) struct Form {
    title: String,
    caption: String,
    button: Label,
    icon: Icon,
    fields: Vec<(Label, Label, Spec)>,
    advanced: Option<usize>,
    import: bool,
    tabs: bool,
}
impl Form {
    pub fn new(title: impl Into<String>, icon: Icon) -> Self {
        Self {
            title: title.into(),
            icon,
            button: t("Save"),
            caption: String::new(),
            fields: vec![],
            advanced: None,
            import: false,
            tabs: false,
        }
    }
    pub fn caption(mut self, text: impl Into<String>) -> Self {
        self.caption = text.into();
        self
    }
    pub fn for_profile(mut self, name: &str) -> Self {
        self.title.push_str(" · ");
        self.title.push_str(name);
        self
    }
    pub fn button(mut self, label: Label) -> Self {
        self.button = label;
        self
    }
    pub fn advanced(mut self) -> Self {
        self.advanced = Some(self.fields.len());
        self
    }
    pub fn import(mut self) -> Self {
        self.import = true;
        self
    }
    pub fn tabs(mut self) -> Self {
        self.tabs = true;
        self
    }
    pub fn field(mut self, key: Label, label: Label, initial: impl ToString, hint: Label) -> Self {
        self.fields
            .push((key, label, Spec::Single(initial.to_string(), hint, false)));
        self
    }
    pub fn secret(mut self, key: Label, label: Label, initial: impl ToString, hint: Label) -> Self {
        self.fields
            .push((key, label, Spec::Single(initial.to_string(), hint, true)));
        self
    }
    pub fn area(mut self, key: Label, label: Label, initial: impl ToString, hint: Label) -> Self {
        self.fields
            .push((key, label, Spec::Area(initial.to_string(), hint)));
        self
    }
    pub fn code(
        mut self,
        key: Label,
        label: Label,
        initial: impl ToString,
        language: Label,
    ) -> Self {
        self.fields
            .push((key, label, Spec::Code(initial.to_string(), language)));
        self
    }
    pub fn flag(mut self, key: Label, label: Label, on: bool) -> Self {
        self.fields.push((key, label, Spec::Flag(on)));
        self
    }
    pub fn choice(
        self,
        key: Label,
        label: Label,
        value: impl Into<String>,
        options: Vec<(Label, Label)>,
    ) -> Self {
        self.choice_with_hints(
            key,
            label,
            value,
            options.into_iter().map(|(k, v)| (k, v, None)).collect(),
        )
    }
    pub fn choice_with_hints(
        mut self,
        key: Label,
        label: Label,
        value: impl Into<String>,
        options: Vec<ChoiceOption>,
    ) -> Self {
        self.fields
            .push((key, label, Spec::Select(value.into(), options)));
        self
    }
}

enum Widget {
    Shortcut(shortcuts::Recorder),
    Ordering(ordering::List),
    Input(Entity<InputState>, bool),
    Policy(Box<policy::Policy>),
    Area(Entity<TextareaState>),
    Code(Entity<EditorState>),
    Flag(bool),
    Choice(String, Vec<ChoiceOption>),
}
struct Field {
    key: Label,
    label: Label,
    widget: Widget,
}
#[cfg(test)]
mod quick_tests;

#[derive(Clone, Copy, PartialEq)]
enum QuickSort {
    Original,
    Name,
    Latency,
}

fn quick_order(
    group: &Group,
    stars: &[String],
    sort: QuickSort,
    delay: impl Fn(&Node) -> Delay,
) -> Vec<usize> {
    let favorites: HashSet<_> = stars.iter().collect();
    let mut order: Vec<_> = group
        .nodes
        .iter()
        .enumerate()
        .filter_map(|(i, n)| (!n.kind.is_empty()).then_some(i))
        .collect();
    match sort {
        QuickSort::Original => {}
        QuickSort::Name => order.sort_by_cached_key(|&i| group.nodes[i].name.to_lowercase()),
        QuickSort::Latency => order.sort_by_cached_key(|&i| match delay(&group.nodes[i]) {
            d @ Delay::Measured(_) => d,
            _ => Delay::Untested,
        }),
    }
    order.sort_by_key(|&i| !favorites.contains(&group.nodes[i].name));
    order
}

enum QuickItems {
    Groups(Vec<(String, String)>),
    Proxies(Group),
}

impl QuickItems {
    fn row(&self, i: usize) -> (&str, &str) {
        match self {
            Self::Groups(rows) => (&rows[i].0, &rows[i].1),
            Self::Proxies(g) => (&g.nodes[i].name, &g.nodes[i].kind),
        }
    }

    fn filtered(&self, order: &[usize], query: &str) -> Vec<usize> {
        let query = query.trim().to_lowercase();
        order
            .iter()
            .copied()
            .filter(|&i| {
                let (name, detail) = self.row(i);
                query.is_empty()
                    || name.to_lowercase().contains(&query)
                    || detail.to_lowercase().contains(&query)
            })
            .collect()
    }
}

enum QuickSource {
    Overview,
    Tray,
    Member(dashboard::members::Level),
}

struct Quick {
    input: Entity<InputState>,
    index: usize,
    items: QuickItems,
    sort: QuickSort,
    current_group: String,
    yaml: std::sync::Weak<str>,
    mode: Mode,
    profile: Uuid,
    source: QuickSource,
    order: Vec<usize>,
    list: UniformListScrollHandle,
}
impl Quick {
    fn nodes(&self, cx: &App) -> Vec<usize> {
        self.items
            .filtered(&self.order, &self.input.read(cx).value())
    }
    fn reset(&mut self, cx: &App) {
        self.index = if self.input.read(cx).value().trim().is_empty() {
            match &self.items {
                QuickItems::Groups(rows) => rows
                    .iter()
                    .position(|(name, _)| *name == self.current_group)
                    .unwrap_or(0),
                QuickItems::Proxies(group) => current_index(group, &self.order),
            }
        } else {
            0
        };
        self.list
            .scroll_to_item_strict(self.index, ScrollStrategy::Center);
    }
}
fn current_index(group: &Group, order: &[usize]) -> usize {
    order
        .iter()
        .position(|&i| group.nodes[i].name == group.now)
        .unwrap_or(0)
}
// Latency refreshes are harmless. Never reinterpret a visible row index as
// another proxy after a provider update, route change or external selection.
fn same_choices(before: &Group, after: &Group) -> bool {
    after.selectable
        && !after.hidden
        && before.name == after.name
        && before.kind == after.kind
        && before.now == after.now
        && before.nodes.len() == after.nodes.len()
        && before
            .nodes
            .iter()
            .zip(&after.nodes)
            .all(|(a, b)| a.name == b.name && a.kind == b.kind)
}

struct Confirmation {
    command: Box<Command>,
    state: Arc<State>,
    tun: Option<(Box<CoreStatus>, tun::Intent)>,
    cancel: FocusHandle,
}
impl Confirmation {
    fn destructive(&self) -> bool {
        match self.command.as_ref() {
            Command::Forwards(snapshot, forwards) => {
                forwards.len() < snapshot.network.forwards.len()
            }
            Command::Delete(_)
            | Command::DeleteSelected(..)
            | Command::Tun { enabled: true, .. }
            | Command::TunService(Some(jetclash_tun::Action::Uninstall))
            | Command::Restore(_)
            | Command::ResetCore(_)
            | Command::Close(_)
            | Command::Backup {
                action: Backup::Delete(_) | Backup::Forget,
                ..
            } => true,
            _ => false,
        }
    }
}
fn confirmation_current(command: &Command, opened: &Arc<State>, current: &Arc<State>) -> bool {
    match command {
        Command::Tun { snapshot, .. } if !Arc::ptr_eq(snapshot, current) => false,
        Command::Forwards(snapshot, _) if !Arc::ptr_eq(snapshot, current) => false,
        Command::ApplyRules(snapshot, ..) => {
            Arc::ptr_eq(snapshot, opened) && jetclash::rules::same_context(snapshot, current)
        }
        Command::ApplyImpact(_) | Command::UndoImpact(_) => {
            jetclash::rules::same_context(opened, current)
                && opened.active().selected == current.active().selected
        }
        _ => Arc::ptr_eq(opened, current),
    }
}

fn explicit_activation(event: &ClickEvent) -> bool {
    event.click_count() == 1
        && !matches!(event, ClickEvent::Keyboard(k) if k.button == KeyboardButton::Enter)
}

enum Purpose {
    Edit(Build),
    Confirm(Confirmation),
    Website {
        profile: Uuid,
        target: url::Url,
        cancel: FocusHandle,
    },
    Script {
        candidate: Option<jetclash::runtime::startup::Candidate>,
        cancel: FocusHandle,
    },
    Inspect(Entity<EditorState>),
    Details,
    Quick(Box<Quick>),
    About,
}
pub(super) struct Dialog {
    id: Uuid,
    scroll: ScrollHandle,
    title: String,
    caption: String,
    button: Label,
    icon: Icon,
    fields: Vec<Field>,
    purpose: Purpose,
    advanced: Option<usize>,
    expanded: bool,
    import: bool,
    tab: Option<usize>,
    pub error: Option<String>,
    retry_source: Option<String>,
    pub ticket: Option<u64>,
}
impl Dialog {
    fn core_progress(&self) -> Option<&CoreProgress> {
        if self.ticket.is_some()
            && let Purpose::Confirm(confirmation) = &self.purpose
            && let Command::InstallCore { progress, .. } = confirmation.command.as_ref()
        {
            Some(progress)
        } else {
            None
        }
    }

    pub(super) fn offer_core_recheck(&mut self) {
        if let Purpose::Confirm(confirmation) = &mut self.purpose
            && matches!(confirmation.command.as_ref(), Command::InstallCore { .. })
        {
            // A submitted offer has been consumed. A retry always obtains
            // fresh metadata and asks again before another download.
            *confirmation.command = Command::Probe(Probe::CoreRelease);
            self.title = t("Check for a stable Mihomo release").into();
            self.caption.clear();
            self.icon = Icon::Download;
            self.button = t("Check for Updates");
        }
    }

    fn can_replace_with(&self, next: &Self) -> bool {
        // Choose file and New YAML are deliberate transitions from Import.
        self.import
            && self.ticket.is_none()
            && matches!(next.purpose, Purpose::Edit(_))
            && !next.import
    }
    fn accepts(&self, id: Uuid) -> bool {
        self.id == id && self.ticket.is_none()
    }
    fn simple(title: String, caption: String, button: Label, icon: Icon, purpose: Purpose) -> Self {
        Self {
            id: Uuid::new_v4(),
            scroll: ScrollHandle::new(),
            title,
            caption,
            button,
            icon,
            fields: vec![],
            purpose,
            advanced: None,
            expanded: false,
            import: false,
            tab: None,
            error: None,
            retry_source: None,
            ticket: None,
        }
    }
    fn values(&self, cx: &App) -> Values {
        let mut value = Values::default();
        for field in &self.fields {
            let key = field.key;
            let text = match &field.widget {
                Widget::Shortcut(recorder) => recorder.value.clone(),
                Widget::Ordering(list) => {
                    list.write(&mut value, key);
                    continue;
                }
                Widget::Input(s, _) => s.read(cx).value().to_string(),
                Widget::Policy(policy) => policy.input.read(cx).value().to_string(),
                Widget::Code(s) => s.read(cx).value().to_string(),
                Widget::Area(s) => s.read(cx).value().to_string(),
                Widget::Flag(b) => {
                    value.flags.insert(key, *b);
                    continue;
                }
                Widget::Choice(s, _) => s.clone(),
            };
            value.text.insert(key, text);
        }
        value
    }
    fn wide(&self) -> bool {
        self.fields
            .iter()
            .any(|f| matches!(f.widget, Widget::Code(_)))
            || matches!(self.purpose, Purpose::Inspect(_))
    }

    fn direct_import(&self) -> bool {
        self.import
            && self.fields.iter().any(|f| {
                f.key == "proxy"
                    && matches!(&f.widget, Widget::Choice(route, _) if route == "direct")
            })
    }
}

impl JetClash {
    fn active_dialog(&mut self, id: Uuid) -> Option<&mut Dialog> {
        self.dialog.as_mut().filter(|d| d.accepts(id))
    }

    fn decline_dialog(&mut self, cx: &mut Context<Self>) {
        self.notify(t("Close this dialog and try again.").into(), false, cx);
    }

    pub(super) fn dialog_state_changed(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        // This hook receives profile removals even when the picker is closed.
        self.home
            .retain_profiles(self.state.profiles.iter().map(|p| p.id));
        let Some(d) = &self.dialog else { return };
        if d.ticket.is_some() {
            return;
        }
        let stale = match &d.purpose {
            Purpose::Confirm(c) => {
                !confirmation_current(&c.command, &c.state, &self.state)
                    || match c.command.as_ref() {
                        Command::Tun { expected, enabled, .. } => {
                            **expected != self.core
                                || (*enabled && !self.can_manage_tun())
                        }
                        Command::TunService(_) => c.tun.as_ref().is_none_or(|(core, _)| {
                            **core != self.core || !self.can_manage_tun()
                        }),
                        Command::ApplyImpact(review) | Command::UndoImpact(review) => {
                            !review.current(&self.state, &self.core) || !self.inspect.reviewing(review)
                        }
                        Command::RollbackCore(expected)
                        | Command::ResetCore(expected)
                        | Command::InstallCore { expected, .. } => {
                            !expected.matches(&self.core, self.core_version.as_ref())
                        }
                        _ => false,
                    }
            }
            Purpose::Website {
                profile, target, ..
            } => {
                self.state
                    .profile(*profile)
                    .ok()
                    .and_then(profiles::website)
                    .as_ref()
                    != Some(target)
            }
            Purpose::Quick(q) => {
                self.state.active != q.profile
                    || self.state.network.mode != q.mode
                    || !q.yaml.ptr_eq(&Arc::downgrade(&self.state.active().yaml))
                    || match &q.items {
                        QuickItems::Groups(rows) => !self
                            .home_groups()
                            .map(|g| (&g.name, &g.now))
                            .eq(rows.iter().map(|(name, now)| (name, now))),
                        QuickItems::Proxies(group) => match &q.source {
                            QuickSource::Tray => self
                                .tray_group(&group.name)
                                .is_none_or(|g| g.now != group.now || !group.same_delay_source(g)),
                            QuickSource::Member(level) => level.live(self).is_none_or(|g| !same_choices(group, g)),
                            QuickSource::Overview => self.route().is_none_or(|g| !same_choices(group, g)),
                        },
                    }
            }
            Purpose::Edit(_) => d.fields.iter().any(|f| {
                matches!(&f.widget, Widget::Policy(policy) if !Arc::ptr_eq(&policy.state, &self.state))
            }),
            _ => false,
        };
        if stale {
            self.close_dialog(w, cx);
            self.notify(
                t("The selection or settings changed. Reopen the dialog.").into(),
                true,
                cx,
            );
        }
    }

    fn open_dialog(&mut self, d: Dialog, w: &mut Window, cx: &mut Context<Self>) {
        if self.chain_editor.is_some()
            || self.share.is_some()
            || self.structured_editor.is_some()
            || self.uwp.is_some()
            || self
                .dialog
                .as_ref()
                .is_some_and(|old| !old.can_replace_with(&d))
        {
            return self.decline_dialog(cx);
        }
        self.tun_service.dismiss_followup();
        self.modal_focus.focus(w, cx);
        if let Purpose::Confirm(c) = &d.purpose {
            c.cancel.focus(w, cx);
        } else if let Purpose::Website { cancel, .. } | Purpose::Script { cancel, .. } = &d.purpose
        {
            cancel.focus(w, cx);
        } else if let Purpose::Quick(q) = &d.purpose {
            q.input.update(cx, |s, cx| s.focus(w, cx));
        } else if let Some(first) = d.fields.first() {
            match &first.widget {
                Widget::Input(s, _) => s.update(cx, |s, cx| s.focus(w, cx)),
                Widget::Area(s) => s.update(cx, |s, cx| s.focus(w, cx)),
                Widget::Code(s) => s.update(cx, |s, cx| s.focus(w, cx)),
                _ => {}
            }
        }
        self.profile_menu = None;
        self.notice = None;
        self.dialog = Some(d);
        cx.notify();
    }
    pub(super) fn form(
        &mut self,
        spec: Form,
        w: &mut Window,
        cx: &mut Context<Self>,
        submit: impl Fn(&JetClash, &Values) -> anyhow::Result<Command> + 'static,
    ) {
        let mut d = Dialog::simple(
            spec.title,
            spec.caption,
            spec.button,
            spec.icon,
            Purpose::Edit(Box::new(submit)),
        );
        d.advanced = spec.advanced;
        d.import = spec.import;
        d.tab = spec.tabs.then_some(0);
        for (key, label, spec) in spec.fields {
            let widget = match spec {
                Spec::Shortcut(value) => Widget::Shortcut(shortcuts::Recorder::new(value, cx)),
                Spec::Ordering(list) => Widget::Ordering(list),
                Spec::Policy(value, hint) => Widget::Policy(policy::Policy::new(
                    d.id,
                    self.state.clone(),
                    value,
                    hint,
                    w,
                    cx,
                )),
                Spec::Single(val, hint, secret) => Widget::Input(
                    cx.new(|cx| {
                        InputState::new(w, cx)
                            .masked(secret)
                            .placeholder(hint)
                            .default_value(val)
                    }),
                    secret,
                ),
                Spec::Area(val, hint) => Widget::Area(cx.new(|cx| {
                    TextareaState::new(w, cx)
                        .rows(4)
                        .placeholder(hint)
                        .default_value(val)
                })),
                Spec::Code(val, lang) => Widget::Code(cx.new(|cx| {
                    EditorState::new(w, cx)
                        .language(lang)
                        .line_number(true)
                        .default_value(val)
                })),
                Spec::Flag(active) => Widget::Flag(active),
                Spec::Select(value, options) => Widget::Choice(value, options),
            };
            if d.import
                && key == "source"
                && let Widget::Area(input) = &widget
            {
                let id = d.id;
                cx.subscribe(input, move |app, _, event: &InputEvent, cx| {
                    if matches!(event, InputEvent::Change)
                        && let Some(form) = app.active_dialog(id)
                        && form.retry_source.take().is_some()
                    {
                        form.error = None;
                        cx.notify();
                    }
                })
                .detach();
            }
            d.fields.push(Field { key, label, widget });
        }
        d.check_shortcuts();
        self.open_dialog(d, w, cx);
    }
    pub(super) fn close_dialog(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.app_transfer.stopping() {
            return;
        }
        if let Some(d) = &self.dialog
            && d.ticket.is_some()
            && !d.core_progress().is_some_and(CoreProgress::cancel)
        {
            return;
        }
        self.dialog = None;
        self.focus.focus(w, cx);
        cx.notify();
    }
    pub(super) fn confirm(
        &mut self,
        title: String,
        detail: String,
        cmd: Command,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.suspended || (!w.is_visible() && !driven()) {
            return self.notify(t("Reopen the window and try again.").into(), false, cx);
        }
        let label = match &cmd {
            Command::Tun { enabled: true, .. } => t("Enable TUN"),
            Command::Tun { enabled: false, .. } => tun::retry_label(),
            Command::Forwards(snapshot, forwards) => {
                let before = &snapshot.network.forwards;
                if forwards.len() < before.len() {
                    t("Delete")
                } else if forwards
                    .iter()
                    .zip(before)
                    .any(|(new, old)| new.enabled && !old.enabled)
                {
                    t("Enable")
                } else {
                    t("Pause")
                }
            }
            Command::Delete(_)
            | Command::DeleteSelected(..)
            | Command::Backup {
                action: Backup::Delete(_),
                ..
            } => t("Delete"),
            Command::Restore(_) => t("backup::Restore"),
            Command::InstallCore { .. } => t("Download and install"),
            Command::RollbackCore(_) => t("Roll back"),
            Command::ResetCore(_) => t("Restore bundled core"),
            Command::Close(_) => t("Close connections"),
            Command::ApplyImpact(_) => t("Apply"),
            Command::UndoImpact(_) => t("Undo this change"),
            _ => t("Confirm"),
        };
        self.open_dialog(
            Dialog::simple(
                title,
                detail,
                label,
                Icon::Warning,
                Purpose::Confirm(Confirmation {
                    command: Box::new(cmd),
                    state: self.state.clone(),
                    tun: None,
                    cancel: cx.focus_handle().tab_stop(true),
                }),
            ),
            w,
            cx,
        );
    }
    pub(super) fn confirm_tun_service(
        &mut self,
        action: jetclash_tun::Action,
        intent: tun::Intent,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.modal()
            || !self.can_manage_tun()
            || self.suspended
            || (!w.is_visible() && !driven())
        {
            return;
        }
        let (title, caption, button) = tun::consent(action, intent);
        self.open_dialog(
            Dialog::simple(
                title.into(),
                caption.into(),
                button,
                Icon::Shield,
                Purpose::Confirm(Confirmation {
                    command: Box::new(Command::TunService(Some(action))),
                    state: self.state.clone(),
                    tun: Some((Box::new(self.core.clone()), intent)),
                    cancel: cx.focus_handle().tab_stop(true),
                }),
            ),
            w,
            cx,
        );
    }
    /// Compact read-only explanations. The full text inspector deliberately
    /// has a Copy action, which isn't appropriate for private address details.
    pub(super) fn show_details(
        &mut self,
        title: String,
        body: String,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.modal() {
            return self.decline_dialog(cx);
        }
        self.open_dialog(
            Dialog::simple(title, body, t("Close"), Icon::Info, Purpose::Details),
            w,
            cx,
        );
    }

    pub(super) fn show_text(
        &mut self,
        title: String,
        body: String,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.modal() {
            return self.decline_dialog(cx);
        }
        let input = cx.new(|cx| {
            EditorState::new(w, cx)
                .line_number(false)
                .default_value(body)
        });
        self.open_dialog(
            Dialog::simple(
                title,
                String::new(),
                t("Copy"),
                Icon::File,
                Purpose::Inspect(input),
            ),
            w,
            cx,
        );
    }
    pub(super) fn open_website(&mut self, profile: Uuid, w: &mut Window, cx: &mut Context<Self>) {
        let Some(target) = self.state.profile(profile).ok().and_then(profiles::website) else {
            return;
        };
        self.open_dialog(
            Dialog::simple(
                t("Provider website").into(),
                target.origin().ascii_serialization(),
                t("Open in browser"),
                Icon::External,
                Purpose::Website {
                    profile,
                    target,
                    cancel: cx.focus_handle().tab_stop(true),
                },
            ),
            w,
            cx,
        );
    }
    pub(super) fn confirm_script(
        &mut self,
        candidate: Option<jetclash::runtime::startup::Candidate>,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.can_edit_script() || !w.is_visible() || self.suspended || self.modal() {
            return;
        }
        let (title, caption, button) = if let Some(script) = &candidate {
            (
                t("Allow this script to run on launch?"),
                format!(
                    "{}\n\n{}\n\nSHA-256\n{}",
                    t(
                        "Starting next launch, this script will run with your account permissions for up to 30 seconds. Review the script first. Changes require new permission."
                    ),
                    script.path.display(),
                    script.digest
                ),
                t("Allow script"),
            )
        } else if self.script.can_revoke() {
            (
                t("Revoke script permission?"),
                t("JetClash will stop running the script at launch. The file will be kept.").into(),
                t("Revoke permission"),
            )
        } else {
            return;
        };
        self.open_dialog(
            Dialog::simple(
                title.into(),
                caption,
                button,
                Icon::Shield,
                Purpose::Script {
                    candidate,
                    cancel: cx.focus_handle().tab_stop(true),
                },
            ),
            w,
            cx,
        );
    }
    pub(super) fn about(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.showing_about() {
            return;
        }
        self.open_dialog(
            Dialog::simple(
                t("About JetClash").into(),
                String::new(),
                t("Done"),
                Icon::Info,
                Purpose::About,
            ),
            w,
            cx,
        );
    }
    pub(super) fn showing_about(&self) -> bool {
        self.dialog
            .as_ref()
            .is_some_and(|dialog| matches!(dialog.purpose, Purpose::About))
    }
    pub(super) fn toggle_release_notes(&mut self, cx: &mut Context<Self>) {
        if let Some(d) = &mut self.dialog
            && matches!(d.purpose, Purpose::About)
        {
            d.expanded = !d.expanded;
            cx.notify();
        }
    }
    pub(super) fn quick(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        self.quick_for(None, w, cx);
    }
    pub(super) fn quick_groups(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.modal() {
            return;
        }
        let rows: Vec<_> = self
            .home_groups()
            .map(|g| (g.name.clone(), g.now.clone()))
            .collect();
        if rows.len() > 1 {
            self.open_quick(QuickItems::Groups(rows), QuickSource::Overview, w, cx);
        }
    }
    pub(super) fn quick_member(
        &mut self,
        level: dashboard::members::Level,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.modal()
            && let Some(g) = level.live(self).filter(|g| g.selectable)
        {
            self.open_quick(
                QuickItems::Proxies(g.clone()),
                QuickSource::Member(level),
                w,
                cx,
            );
        }
    }
    pub(super) fn quick_for(
        &mut self,
        requested: Option<&str>,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.modal() {
            return;
        }
        let (target, source) = match requested {
            None => (self.route(), QuickSource::Overview),
            Some(name) => (self.tray_group(name), QuickSource::Tray),
        };
        let Some(g) = target.filter(|g| g.selectable && !g.nodes.is_empty()) else {
            self.navigate(Watch::Proxies, w, cx);
            return;
        };
        self.open_quick(QuickItems::Proxies(g.clone()), source, w, cx);
    }

    fn open_quick(
        &mut self,
        items: QuickItems,
        source: QuickSource,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (title, placeholder, current_group, order) = match &items {
            QuickItems::Groups(rows) => (
                t("Choose proxy group"),
                t("Find a group or current proxy…"),
                self.route().map(|g| g.name.clone()).unwrap_or_default(),
                (0..rows.len()).collect(),
            ),
            QuickItems::Proxies(group) => (
                t("Switch proxy"),
                t("Filter by proxy name or protocol…"),
                group.name.clone(),
                quick_order(
                    group,
                    &self.state.preferences.favorites,
                    QuickSort::Original,
                    |n| self.delay_for(group, n),
                ),
            ),
        };
        if order.is_empty() {
            self.navigate(Watch::Proxies, w, cx);
            return;
        }
        let input = cx.new(|cx| InputState::new(w, cx).placeholder(placeholder));
        cx.subscribe(&input, |app, input, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change)
                && let Some(Dialog {
                    purpose: Purpose::Quick(q),
                    ticket: None,
                    ..
                }) = &mut app.dialog
                && q.input == input
            {
                q.reset(cx);
                cx.notify();
            }
        })
        .detach();
        let mut quick = Quick {
            input,
            index: 0,
            items,
            sort: QuickSort::Original,
            current_group,
            yaml: Arc::downgrade(&self.state.active().yaml),
            mode: self.state.network.mode,
            order,
            profile: self.state.active,
            source,
            list: UniformListScrollHandle::new(),
        };
        quick.reset(cx);
        let dialog = Dialog::simple(
            title.into(),
            quick.current_group.clone(),
            "",
            Icon::Proxies,
            Purpose::Quick(Box::new(quick)),
        );
        self.open_dialog(dialog, w, cx);
    }

    fn quick_sort(&mut self, id: Uuid, sort: QuickSort, w: &mut Window, cx: &mut Context<Self>) {
        let Some(d) = self.dialog.as_ref().filter(|d| d.accepts(id)) else {
            return;
        };
        let Purpose::Quick(q) = &d.purpose else {
            return;
        };
        let QuickItems::Proxies(snapshot) = &q.items else {
            return;
        };
        let Some(group) = self.groups.iter().find(|g| same_choices(snapshot, g)) else {
            return;
        };
        // Keep the order stable while test results arrive; re-sort only on request.
        let order = quick_order(group, &self.state.preferences.favorites, sort, |n| {
            self.delay_for(group, n)
        });
        let selected = q.nodes(cx).get(q.index).copied();
        if let Some(Dialog {
            purpose: Purpose::Quick(q),
            ..
        }) = self.active_dialog(id)
        {
            q.sort = sort;
            q.order = order;
            q.index = selected
                .and_then(|i| q.nodes(cx).iter().position(|&n| n == i))
                .unwrap_or(0);
            q.list
                .scroll_to_item_strict(q.index, ScrollStrategy::Center);
            q.input.update(cx, |s, cx| s.focus(w, cx));
            cx.notify();
        }
    }
    pub(super) fn quick_key(&mut self, key: &str, w: &mut Window, cx: &mut Context<Self>) -> bool {
        let Some(Dialog {
            purpose: Purpose::Quick(q),
            ticket,
            id,
            ..
        }) = &self.dialog
        else {
            return false;
        };
        if !matches!(key, "up" | "down" | "enter") {
            return false;
        }
        if ticket.is_some() {
            return true;
        }
        if !q.input.focus_handle(cx).is_focused(w) {
            return false;
        }
        let nodes = q.nodes(cx);
        if nodes.is_empty() {
            return true;
        }
        if key == "enter" {
            if let Some(&i) = nodes.get(q.index) {
                self.pick_node(*id, i, w, cx);
            }
        } else if let Some(Dialog {
            purpose: Purpose::Quick(q),
            ..
        }) = &mut self.dialog
        {
            q.index = if key == "down" {
                (q.index + 1).min(nodes.len().saturating_sub(1))
            } else {
                q.index.saturating_sub(1)
            };
            q.list.scroll_to_item(q.index, ScrollStrategy::Center);
            cx.notify();
        }
        true
    }
    fn pick_node(&mut self, id: Uuid, i: usize, w: &mut Window, cx: &mut Context<Self>) {
        if self.active_dialog(id).is_none() {
            return;
        }
        self.dialog_state_changed(w, cx);
        let Some(Dialog {
            purpose: Purpose::Quick(q),
            ticket: None,
            ..
        }) = &self.dialog
        else {
            return;
        };
        if !q.nodes(cx).contains(&i) {
            return;
        }
        let group = match &q.items {
            QuickItems::Groups(rows) => {
                let name = rows[i].0.clone();
                self.show_home_group(q.profile, &name);
                self.close_dialog(w, cx);
                return;
            }
            QuickItems::Proxies(group) => group,
        };
        let node = &group.nodes[i];
        if group.now == node.name {
            self.close_dialog(w, cx);
            return;
        }
        let cmd = Command::Select {
            group: group.name.clone(),
            node: Some(node.name.clone()),
        };
        if let Some(id) = self.dispatch(cmd, cx)
            && let Some(d) = &mut self.dialog
        {
            d.ticket = Some(id);
        }
    }
    pub(super) fn offer_import_retry(&mut self, ticket: u64, cx: &App) {
        if let Some(d) = &mut self.dialog
            && d.ticket == Some(ticket)
            && d.direct_import()
        {
            // No URL is put in the worker event or exposed in the notice.
            d.retry_source = Some(jetclash_updates::digest(
                d.values(cx).get("source").trim().as_bytes(),
            ));
        }
    }

    fn retry_import(&mut self, id: Uuid, w: &mut Window, cx: &mut Context<Self>) {
        let Some(d) = &self.dialog else { return };
        if !d.accepts(id) || !d.direct_import() || self.core.usable_port().is_none() {
            return;
        }
        let Purpose::Edit(build) = &d.purpose else {
            return;
        };
        let values = d.values(cx);
        if d.retry_source.as_ref()
            != Some(&jetclash_updates::digest(
                values.get("source").trim().as_bytes(),
            ))
        {
            if let Some(d) = &mut self.dialog {
                d.retry_source = None;
            }
            self.notify(
                t("The URL changed. Import the profile again.").into(),
                true,
                cx,
            );
            return;
        }
        match build(self, &values) {
            Ok(Command::Import(mut request)) if !request.use_proxy && !request.system_proxy => {
                request.retry_via = Some(self.core.mixed);
                self.modal_focus.focus(w, cx);
                self.submit_command(Command::Import(request), cx);
            }
            Err(err) => self.notify(err.to_string(), true, cx),
            _ => {}
        }
    }

    pub(super) fn submit_dialog(&mut self, clicked: bool, w: &mut Window, cx: &mut Context<Self>) {
        self.dialog_state_changed(w, cx);
        if let Some(error) = self.shortcut_error() {
            return self.notify(error, true, cx);
        }
        let Some(d) = &self.dialog else {
            return;
        };
        if d.ticket.is_some() {
            return;
        }
        let cmd = match &d.purpose {
            Purpose::Quick(_) => {
                self.quick_key("enter", w, cx);
                return;
            }
            Purpose::Details | Purpose::About => return self.close_dialog(w, cx),
            Purpose::Inspect(editor) => return self.copy(editor.read(cx).value().to_string(), cx),
            Purpose::Script { candidate, .. } => {
                if clicked && self.can_edit_script() && !self.suspended && w.is_visible() {
                    let candidate = candidate.clone();
                    self.close_dialog(w, cx);
                    self.save_script(candidate, cx);
                }
                return;
            }
            Purpose::Website { target, .. } => {
                if clicked && !self.suspended && (w.is_visible() || driven()) {
                    if !driven() {
                        cx.open_url(target.as_str());
                    }
                    self.close_dialog(w, cx);
                }
                return;
            }
            Purpose::Confirm(c) => {
                if !clicked || self.suspended || (!w.is_visible() && !driven()) {
                    return;
                }
                if let Command::TunService(action) = c.command.as_ref() {
                    let (Some(action), Some((_, intent))) = (*action, &c.tun) else {
                        return;
                    };
                    let intent = *intent;
                    self.close_dialog(w, cx);
                    self.request_tun_service(Some(action), intent, w, cx);
                    return;
                }
                if matches!(*c.command, Command::Tun { enabled: true, .. }) {
                    // Consume the offer once. A failed start must recheck the service.
                    let cmd = *c.command.clone();
                    self.close_dialog(w, cx);
                    self.tun_service.status = None;
                    self.send(cmd, cx);
                    return;
                }
                *c.command.clone()
            }
            Purpose::Edit(on_submit) => match on_submit(self, &d.values(cx)) {
                Ok(cmd) => cmd,
                Err(error) => return self.notify(error.to_string(), true, cx),
            },
        };
        if let Command::Probe(probe @ Probe::CoreRelease) = cmd {
            self.close_dialog(w, cx);
            self.probe(probe, cx);
            return;
        }
        self.submit_command(cmd, cx);
    }
    fn submit_command(&mut self, cmd: Command, cx: &mut Context<Self>) {
        let impact = matches!(&cmd, Command::ApplyImpact(_) | Command::UndoImpact(_));
        let undo = matches!(&cmd, Command::UndoImpact(_));
        if let Some(ticket) = self.dispatch(cmd, cx)
            && let Some(d) = &mut self.dialog
        {
            if impact {
                self.inspect.commit_impact(ticket, undo);
            }
            d.ticket = Some(ticket);
            d.error = None;
            d.retry_source = None;
        }
    }
    fn field_row(&self, idx: usize, field: &Field, h: f32, p: Palette, cx: &Context<Self>) -> Div {
        let Some(d) = &self.dialog else { return div() };
        let id = d.id;
        let busy = d.ticket.is_some();
        let caption = text(field.label, 12., p.dim)
            .line_height(px(16.))
            .font_weight(FontWeight::MEDIUM)
            .min_w_0()
            .whitespace_normal();
        let wrap = || {
            div()
                .bg(p.surface_alt)
                .rounded(px(p.radius.field))
                .min_w_0()
                .border_1()
                .border_color(p.line)
        };
        let slot = col().gap(px(8.)).min_w_0().flex_shrink_0();
        let content = match &field.widget {
            Widget::Shortcut(recorder) => recorder.render(d, idx, p, cx),
            Widget::Ordering(_) => unreachable!("list rows render directly in the scroll area"),
            Widget::Policy(policy) => self.policy_field(d, idx, policy, p, cx),
            Widget::Input(input, masked) => field_shell(p).child(
                Input::new(input)
                    .readonly(busy)
                    .appearance(false)
                    .aria_label(field.label)
                    .text_size(px(14.))
                    .when(*masked, |input| input.mask_toggle()),
            ),
            Widget::Area(input) => wrap().py(px(8.)).px(px(12.)).child(
                Textarea::new(input)
                    .readonly(busy)
                    .appearance(false)
                    .aria_label(field.label)
                    .text_size(px(14.))
                    .h(px(80.)),
            ),
            Widget::Code(editor) => wrap().p(px(8.)).child(
                Editor::new(editor)
                    .readonly(busy)
                    .appearance(false)
                    .aria_label(field.label)
                    .h(px(h))
                    .text_size(px(14.)),
            ),
            Widget::Flag(on) => {
                let inline_modes = field.key == "inline";
                return slot.child(
                    p.hit(("flag", idx), field.label)
                        .role(Role::Switch)
                        .aria_toggled((*on).into())
                        .w_full()
                        .min_h(px(36.))
                        .gap(px(8.))
                        .when(i18n::rtl(), |s| s.flex_row_reverse())
                        .rounded(px(p.radius.row))
                        .child(text(field.label, 14., p.ink).min_w_0().whitespace_normal())
                        .child(spacer())
                        .child(switch(*on, p))
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if let Some(d) = app.active_dialog(id)
                                && let Some(Field {
                                    widget: Widget::Flag(v),
                                    ..
                                }) = d.fields.get_mut(idx)
                            {
                                *v = !*v;
                                if inline_modes && *v {
                                    d.reveal_menu_item("outbound_modes");
                                }
                                cx.notify();
                            }
                        })),
                );
            }
            Widget::Choice(selected, options) => {
                let selected = if field.key == "groups" && d.menu_item_hidden("proxies") {
                    "hidden"
                } else {
                    selected.as_str()
                };
                let hint = options
                    .iter()
                    .find(|(key, ..)| selected == *key)
                    .and_then(|(_, _, hint)| *hint);
                let buttons = options.iter().enumerate().map(|(n, &(key, name, _))| {
                    segment((field.key, n), name, selected == key, p)
                        .bg(if selected == key {
                            p.tint
                        } else {
                            p.surface_alt
                        })
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if let Some(d) = app.active_dialog(id)
                                && let Some(Field {
                                    key: field_key,
                                    widget: Widget::Choice(v, _),
                                    ..
                                }) = d.fields.get_mut(idx)
                            {
                                if *field_key == "proxy"
                                    && v != key
                                    && d.retry_source.take().is_some()
                                {
                                    d.error = None;
                                }
                                *v = key.into();
                                if *field_key == "groups" {
                                    if key != "hidden" {
                                        d.reveal_menu_item("proxies");
                                    }
                                    d.error = None;
                                }
                                cx.notify();
                            }
                        }))
                });
                let choices = slot.child(caption).child(
                    row()
                        .when(i18n::rtl(), |s| s.flex_row_reverse())
                        .flex_wrap()
                        .gap(px(8.))
                        .children(buttons),
                );
                return choices.when_some(hint, |choices, hint| {
                    choices.child(
                        div()
                            .id(("choice-hint", idx))
                            .test_support()
                            .role(Role::Status)
                            .aria_label(hint)
                            .child(
                                text(hint, 12., p.dim)
                                    .line_height(px(16.))
                                    .whitespace_normal()
                                    .when(i18n::rtl(), |s| s.text_right()),
                            ),
                    )
                });
            }
        };
        slot.child(caption).child(content)
    }
    fn quick_list(&self, q: &Quick, p: Palette, h: f32, cx: &Context<Self>) -> Div {
        let Some(d) = &self.dialog else { return div() };
        let id = d.id;
        let groups = matches!(q.items, QuickItems::Groups(_));
        let mut list = col().flex_shrink_0().min_w_0().gap(px(8.)).child(
            field_shell(p)
                .id("quick-search")
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .child(icon(Icon::Search, 16., p.muted))
                .child(
                    Input::new(&q.input)
                        .text_size(px(14.))
                        .readonly(d.ticket.is_some())
                        .aria_label(if groups {
                            t("Find a group")
                        } else {
                            t("Find a proxy")
                        })
                        .appearance(false),
                ),
        );
        if !groups {
            let sorts = [
                (QuickSort::Original, t("Default")),
                (QuickSort::Name, t("Name")),
                (QuickSort::Latency, t("Latency")),
            ];
            list = list.child(
                segments(p)
                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                    .children(sorts.into_iter().enumerate().map(|(i, (sort, title))| {
                        segment(("quick-sort", i), title, q.sort == sort, p)
                            .flex_1()
                            .min_w_0()
                            .when(q.sort == sort, |s| s.bg(p.tint))
                            .on_click(
                                cx.listener(move |app, _, w, cx| app.quick_sort(id, sort, w, cx)),
                            )
                    })),
            );
        }
        let nodes = q.nodes(cx);
        if nodes.is_empty() {
            return list.child(empty(
                Icon::Search,
                if groups {
                    t("dialog::No matching groups")
                } else {
                    t("No matching proxies")
                },
                t("Try another search."),
                p,
            ));
        }
        let group = q.current_group.clone();
        let selected = q.index;
        let view = cx.entity();
        let list_height = (nodes.len() as f32 * 40.).min(if groups { h } else { h - 48. });
        list = list.child(
            uniform_list("quick-nodes", nodes.len(), move |range, _, cx| {
                view.update(cx, |app, cx| {
                    let Some(Dialog {
                        purpose: Purpose::Quick(q),
                        ..
                    }) = app.dialog.as_ref().filter(|d| d.id == id)
                    else {
                        return Vec::new();
                    };
                    let live = app.groups.iter().find(|g| g.name == group);
                    range
                        .filter_map(|index| {
                            let i = nodes[index];
                            let (name, detail) = q.items.row(i);
                            let (active, reading) = match &q.items {
                                QuickItems::Groups(_) => (name == group, None),
                                QuickItems::Proxies(g) => {
                                    let live = live?;
                                    let node = live.nodes.get(i).filter(|n| n.name == name)?;
                                    let (label, color) = latency(app.delay_for(live, node), p);
                                    let hint =
                                        app.delay_detail(live, node, format!("{name} · {label}"));
                                    let marker = app.delay_marker(live, node);
                                    (name == g.now, Some((label, color, hint, marker)))
                                }
                            };
                            let key = if groups { "quick-group" } else { "quick-proxy" };
                            Some(
                                div().h(px(40.)).child(
                                    p.hit((key, i), name.to_owned())
                                        .when(i18n::rtl(), |s| s.flex_row_reverse())
                                        .w_full()
                                        .h(px(36.))
                                        .px(px(8.))
                                        .gap(px(8.))
                                        .rounded(px(p.radius.row))
                                        .tab_stop(false)
                                        .aria_selected(selected == index)
                                        .when(selected == index, |s| s.bg(p.tint))
                                        .hover(move |s| s.bg(p.hover))
                                        .child(icon(
                                            if active {
                                                Icon::CheckCircle
                                            } else {
                                                Icon::Proxies
                                            },
                                            16.,
                                            if active { p.blue } else { p.muted },
                                        ))
                                        .child(
                                            strong(name.to_owned(), 14., p.ink)
                                                .flex_1()
                                                .min_w_0()
                                                .truncate(),
                                        )
                                        .child(
                                            text(detail.to_owned(), 12., p.muted)
                                                .min_w_0()
                                                .max_w(relative(if groups { 0.44 } else { 0.25 }))
                                                .truncate(),
                                        )
                                        .when_some(reading, |s, (label, color, hint, marker)| {
                                            s.child(
                                                row()
                                                    .id(("quick-delay", i))
                                                    .test_support()
                                                    .role(Role::Status)
                                                    .aria_label(hint.clone())
                                                    .tooltip(move |w, cx| {
                                                        Tooltip::new(hint.clone()).build(w, cx)
                                                    })
                                                    .when(i18n::rtl(), |s| s.flex_row_reverse())
                                                    .max_w(relative(0.25))
                                                    .gap(px(3.))
                                                    .when_some(marker, |s, glyph| {
                                                        s.child(icon(glyph, 13., p.dim))
                                                    })
                                                    .child(
                                                        text(label, 12., color)
                                                            .min_w_0()
                                                            .truncate(),
                                                    ),
                                            )
                                        })
                                        .on_click(cx.listener(move |app, _, w, cx| {
                                            app.pick_node(id, i, w, cx)
                                        })),
                                ),
                            )
                        })
                        .collect()
                })
            })
            .track_scroll(&q.list)
            .h(px(list_height)),
        );
        list
    }
    pub(super) fn dialog_overlay(
        &self,
        p: Palette,
        width: f32,
        height: f32,
        w: &Window,
        cx: &Context<Self>,
    ) -> Div {
        let Some(d) = &self.dialog else {
            return div();
        };
        let quick = matches!(d.purpose, Purpose::Quick(_));
        let tray_editor = d
            .fields
            .iter()
            .any(|f| f.key == "menu" && matches!(f.widget, Widget::Ordering(_)));
        let info = matches!(d.purpose, Purpose::Inspect(_) | Purpose::About);
        let id = d.id;
        let prompt = matches!(
            d.purpose,
            Purpose::Confirm(_) | Purpose::Website { .. } | Purpose::Script { .. }
        );
        let busy = d.ticket.is_some();
        let installation = d.core_progress().map(CoreProgress::phase);
        let can_cancel = installation.is_some_and(|phase| {
            !matches!(phase, InstallPhase::Switching | InstallPhase::Cancelled)
        });
        let modal = Modal::new(
            p,
            width,
            height,
            if tray_editor || d.wide() {
                850.
            } else if prompt {
                472.
            } else {
                526.
            },
        );
        let mut body = col().min_w_0().gap(px(modal.gap));
        let mut title = d.title.clone();
        if prompt
            && (title.chars().count() > 24 || title.contains('\n') || modal.content_width() < 400.)
        {
            body = body.child(
                strong(title, 14., p.ink)
                    .w_full()
                    .flex_shrink_0()
                    .whitespace_normal(),
            );
            title = d.button.into();
        }
        if !d.caption.is_empty() {
            let caption = if i18n::rtl() && !quick && d.caption.len() <= 8192 {
                let mut style = w.text_style();
                let font = &self.display_preferences().font;
                if !font.is_empty() {
                    style.font_family = font.clone().into();
                }
                let limit = px((modal.content_width() - 6.).max(0.));
                rtl_lines(&d.caption, |s| {
                    w.text_system()
                        .layout_line(s, px(14.), &[style.to_run(s.len())], None)
                        .width
                        <= limit
                })
            } else {
                d.caption.clone()
            };
            body = body.child(
                text(caption, 14., p.dim)
                    .w_full()
                    .flex_shrink_0()
                    .whitespace_normal()
                    .when(i18n::rtl(), |s| s.text_right())
                    .when(quick, |s| s.truncate()),
            );
        }
        if let Some(InstallPhase::Downloading { received, total }) = installation {
            body = body.child(app_transfer::progress_bar(received, total, p));
        }
        let max = (modal.height - 2. * modal.padding - 4. * modal.gap - 104.).clamp(120., 560.);
        match &d.purpose {
            Purpose::Inspect(input) => {
                body = body.child(
                    div()
                        .rounded(px(p.radius.field))
                        .bg(p.surface_alt)
                        .p(px(8.))
                        .min_w_0()
                        .flex_shrink_0()
                        .child(
                            Editor::new(input)
                                .appearance(false)
                                .readonly(true)
                                .aria_label(title.clone())
                                .h(px(max))
                                .text_size(px(14.)),
                        ),
                )
            }
            Purpose::About => {
                body = body.child(self.about_body(d.expanded, p, cx));
            }
            Purpose::Quick(q) => body = body.child(self.quick_list(q, p, max, cx)),
            Purpose::Edit(_) => {
                if d.import && !busy {
                    body = body.child(self.import_options(p, cx).flex_shrink_0());
                }
                if let Some(tab) = d.tab {
                    body = body.child(motion::track(p, "editor", Some(tab)).flex_wrap().children(
                        d.fields.iter().enumerate().map(|(i, f)| {
                            segment(("editor-tab", i), f.label, i == tab, p)
                                .flex_1()
                                .on_click(cx.listener(move |app, _, w, cx| {
                                    if let Some(d) = app.active_dialog(id)
                                        && let Some(Field {
                                            widget: Widget::Code(editor),
                                            ..
                                        }) = d.fields.get(i)
                                    {
                                        d.tab = Some(i);
                                        editor.update(cx, |s, cx| s.focus(w, cx));
                                        d.scroll
                                            .scroll_to_item(usize::from(!d.caption.is_empty()) + 1);
                                        cx.notify();
                                    }
                                }))
                        }),
                    ));
                }
                for (i, field) in d.fields.iter().enumerate() {
                    if d.tab.is_some_and(|n| n != i) {
                        continue;
                    }
                    if d.advanced == Some(i) {
                        body = body.child(
                            p.hit("advanced", t("Advanced options"))
                                .gap(px(8.))
                                .h(px(36.))
                                .flex_shrink_0()
                                .rounded(px(p.radius.row))
                                .child(icon(
                                    if d.expanded { Icon::Down } else { Icon::Right },
                                    12.,
                                    p.blue,
                                ))
                                .child(strong(t("Advanced options"), 14., p.blue))
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    if let Some(d) = app.active_dialog(id) {
                                        d.expanded = !d.expanded;
                                        let row = i
                                            + usize::from(!d.caption.is_empty())
                                            + usize::from(d.import);
                                        d.scroll.scroll_to_top_of_item(if d.expanded {
                                            row
                                        } else {
                                            0
                                        });
                                        cx.notify();
                                    }
                                })),
                        );
                        if !d.expanded {
                            break;
                        }
                    }
                    if let Widget::Ordering(list) = &field.widget {
                        body = list.render(body, d, i, p, cx);
                    } else {
                        body = body.child(self.field_row(i, field, max - 42., p, cx));
                    }
                }
            }
            Purpose::Details
            | Purpose::Confirm(_)
            | Purpose::Website { .. }
            | Purpose::Script { .. } => {}
        }
        let mut footer = row()
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .flex_wrap()
            .justify_end()
            .gap(px(8.))
            .flex_shrink_0();
        if !busy && d.retry_source.is_some() && d.direct_import() && self.core.running {
            footer = footer
                .child(
                    action(
                        "retry-import",
                        t("Retry once via Mihomo"),
                        Some(Icon::Refresh),
                        false,
                        p,
                    )
                    .on_click(cx.listener(move |app, _, w, cx| app.retry_import(id, w, cx))),
                )
                .child(spacer());
        }
        if (!busy || can_cancel) && !matches!(d.purpose, Purpose::Details | Purpose::About) {
            let cancel = if info { t("Close") } else { t("Cancel") };
            let mut button = action("cancel", cancel, None, false, p);
            if let Purpose::Confirm(Confirmation { cancel, .. })
            | Purpose::Website { cancel, .. }
            | Purpose::Script { cancel, .. } = &d.purpose
            {
                button = button
                    .track_focus(cancel)
                    .focus(move |s| s.border_1().border_color(p.blue));
            }
            footer = footer.child(button.on_click(cx.listener(move |app, _, w, cx| {
                if app.dialog.as_ref().is_some_and(|d| d.id == id) {
                    app.close_dialog(w, cx);
                }
            })));
        }
        let label = match installation {
            Some(InstallPhase::Checking) => t("Checking…"),
            Some(InstallPhase::Downloading { .. }) => t("Downloading…"),
            Some(InstallPhase::Verifying) => t("Verifying…"),
            Some(InstallPhase::Switching) => t("Switching core…"),
            Some(InstallPhase::Cancelled) => t("status::Cancelled"),
            None if busy => t("Applying…"),
            None => d.button,
        };
        let submit = if matches!(&d.purpose, Purpose::Confirm(c) if c.destructive()) {
            danger("submit", label, None, p)
        } else {
            let glyph = matches!(d.purpose, Purpose::Inspect(_)).then_some(Icon::Copy);
            action("submit", label, glyph, true, p)
        };
        footer = footer.child(
            submit
                .when(busy, |s| s.opacity(0.6).tab_stop(false).cursor_default())
                .when(!busy, |s| {
                    s.on_click(cx.listener(move |app, event, w, cx| {
                        if (!prompt || explicit_activation(event))
                            && app.active_dialog(id).is_some()
                        {
                            app.submit_dialog(true, w, cx);
                        }
                    }))
                }),
        );
        let mut preview = tray_editor.then(|| ordering::menu_preview(self, d, &modal, cx));
        if modal.content_width() < 640.
            && let Some(pane) = preview.take()
        {
            body = body.child(pane.flex_shrink_0().mt(px(10.)));
        }
        let scroll = ScrollBounce::new(
            "dialog-scroll",
            &d.scroll,
            body.id("dialog-content")
                .min_h_0()
                .overflow_y_scroll()
                .track_scroll(&d.scroll),
        )
        .enabled(false);
        let content = if let Some(preview) = preview {
            row()
                .items_stretch()
                .min_h_0()
                .flex_1()
                .gap(px(20.))
                .when(i18n::rtl(), |s| s.flex_row_reverse())
                .child(col().flex_1().min_w_0().min_h_0().child(scroll))
                .child(
                    preview
                        .w(px((modal.content_width() * 0.36).min(286.)))
                        .flex_shrink_0(),
                )
                .into_any_element()
        } else {
            scroll.into_any_element()
        };
        let frame = modal
            .frame()
            .when(tray_editor, |s| s.h(px(modal.height.min(780.))))
            .child(
                modal
                    .header(d.icon, title, prompt)
                    .child(spacer())
                    .when(!busy, |s| {
                        s.child(
                            tool("dismiss-dialog", t("Close dialog"), Icon::X, p).on_click(
                                cx.listener(move |app, _, w, cx| {
                                    if app.active_dialog(id).is_some() {
                                        app.close_dialog(w, cx);
                                    }
                                }),
                            ),
                        )
                    }),
            )
            .child(content)
            .when_some(d.error.clone(), |s, msg| {
                s.child(
                    div()
                        .id("dialog-error")
                        .test_support()
                        .role(Role::Alert)
                        .aria_label(msg.clone())
                        .max_h(px((height * 0.15).min(76.)))
                        .flex_shrink_0()
                        .overflow_y_scroll()
                        .child(
                            text(msg, 12., p.red)
                                .line_height(px(16.))
                                .w_full()
                                .whitespace_normal(),
                        ),
                )
            })
            .when(!quick || busy, |s| s.child(footer))
            .focus_trap("modal", &self.modal_focus);
        modal.overlay(frame)
    }
    pub(super) fn paste_first(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if !self
            .dialog
            .as_ref()
            .is_some_and(|d| d.import && d.ticket.is_none())
        {
            return;
        }
        let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            return;
        };
        if let Some(f) = self.dialog.as_ref().and_then(|d| d.fields.first()) {
            match &f.widget {
                Widget::Input(input, _) => input.update(cx, |s, cx| s.set_value(text, w, cx)),
                Widget::Area(input) => input.update(cx, |s, cx| s.set_value(text, w, cx)),
                _ => {}
            }
        }
    }
}
