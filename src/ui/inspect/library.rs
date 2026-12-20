//! A download produces a preview. Only the confirmation dialog can publish
//! the new bindings. Profiles, parser results and transfers have separate
//! lifetimes so late events cannot populate another profile's editor.
use super::*;
use jetclash::rules::{
    Behavior, Binding, CATALOG, Layout as RuleLayout, Placement, Snapshot, Source,
};
use std::sync::atomic::{AtomicBool, Ordering};

mod impact;
#[cfg(test)]
mod tests;
mod view;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Category {
    #[default]
    All,
    Added,
    Privacy,
    Services,
    Media,
    Network,
}

impl Category {
    const ALL: [Self; 6] = [
        Self::All,
        Self::Added,
        Self::Privacy,
        Self::Services,
        Self::Media,
        Self::Network,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::All => t("全部", "All"),
            Self::Added => t("已添加", "Added"),
            Self::Privacy => t("安全与隐私", "Security & privacy"),
            Self::Services => t("应用与服务", "Apps & services"),
            Self::Media => t("流媒体", "Streaming"),
            Self::Network => t("网络与地区", "Networks & regions"),
        }
    }

    fn icon(self) -> Icon {
        match self {
            Self::Privacy => Icon::Shield,
            Self::Services => Icon::Code,
            Self::Media => Icon::Film,
            Self::Network => Icon::Globe,
            _ => Icon::Database,
        }
    }
}

fn info(source: &Source) -> (Category, &'static str) {
    use Category::*;
    match source.id {
        "ads" => (Privacy, t("广告域名", "Advertising domains")),
        "reject" => (Privacy, t("广告与跟踪器", "Ads & trackers")),
        "threats" => (
            Privacy,
            t("恶意域名 · TIF Mini", "Threat domains · TIF Mini"),
        ),
        "private" => (Network, t("本地域名", "Local domains")),
        "lan" => (Network, t("局域网与保留地址", "LAN & reserved addresses")),
        "github" => (Services, "GitHub"),
        "gitlab" => (Services, "GitLab"),
        "docker" => (Services, "Docker"),
        "openai" => (Services, "OpenAI"),
        "youtube" => (Media, "YouTube"),
        "netflix" => (Media, "Netflix"),
        "spotify" => (Media, "Spotify"),
        "disney" => (Media, "Disney+"),
        "telegram" => (Services, "Telegram"),
        "telegram-ip" => (Services, "Telegram · IP"),
        "apple" => (Services, "Apple"),
        "google" => (Services, "Google"),
        "applications" => (Services, t("常用工具进程", "Utility processes")),
        "direct" => (Network, t("常用直连域名", "Direct domains")),
        "proxy" => (Network, t("常用代理域名", "Proxy domains")),
        "gfw" => (Network, "GFWList"),
        "cn-ip" => (Network, t("中国大陆 IP", "Mainland China IPs")),
        _ => (Network, source.file),
    }
}

fn installed<'a>(state: &'a State, source: &Source) -> Option<&'a Binding> {
    state
        .active()
        .rule_library
        .iter()
        .find(|b| b.source().id == source.id)
}

fn suggested(source: &Source) -> &'static str {
    match source.id {
        "ads" | "reject" | "threats" => "REJECT",
        "private" | "lan" | "direct" | "cn-ip" => "DIRECT",
        _ => "",
    }
}

#[derive(Default)]
pub(super) struct Library {
    pub(super) open: bool,
    category: Category,
    proxied: bool,
    edit: Option<Edit>,
    impact: Option<impact::Review>,
    cancelled: HashSet<u64>,
}

struct Download {
    ticket: u64,
    cancel: Arc<AtomicBool>,
}

impl Drop for Download {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}

struct Edit {
    source: &'static Source,
    state: Weak<State>,
    layout: Option<RuleLayout>,
    parsing: Option<Task<()>>,
    target: String,
    placement: Placement,
    index: usize,
    choosing: bool,
    transfer: Option<Download>,
    preview: Option<Arc<Snapshot>>,
    error: Option<String>,
}

#[derive(Clone, Copy)]
enum Change {
    Apply,
    Disable,
    Remove,
}

fn position(state: &State, source: &Source, placement: Placement) -> usize {
    state
        .active()
        .rule_library
        .iter()
        .take_while(|b| b.source().id != source.id)
        .filter(|b| b.enabled && b.placement == placement)
        .count()
}

impl Edit {
    fn new(source: &'static Source, state: &Arc<State>) -> Self {
        let existing = installed(state, source);
        let placement = existing.map(|b| b.placement).unwrap_or_default();
        Self {
            source,
            state: Arc::downgrade(state),
            layout: None,
            parsing: None,
            target: existing.map_or_else(|| suggested(source).to_string(), |b| b.target.clone()),
            placement,
            index: position(state, source, placement),
            choosing: false,
            transfer: None,
            preview: None,
            error: None,
        }
    }

    fn loaded<'a>(&'a self, state: &'a State) -> Option<&'a Arc<Snapshot>> {
        self.preview
            .as_ref()
            .or_else(|| installed(state, self.source).map(|b| &b.snapshot))
    }

    fn peers(&self, state: &State) -> usize {
        state
            .active()
            .rule_library
            .iter()
            .filter(|b| {
                b.enabled && b.placement == self.placement && b.source().id != self.source.id
            })
            .count()
    }

    fn line(&self, state: &State) -> Option<usize> {
        let layout = self.layout.as_ref()?;
        let preceding = match self.placement {
            Placement::First => 0,
            Placement::BeforeMatch => {
                layout.before_match
                    + state
                        .active()
                        .rule_library
                        .iter()
                        .filter(|b| {
                            b.enabled
                                && b.placement == Placement::First
                                && b.source().id != self.source.id
                        })
                        .count()
            }
        };
        Some(1 + preceding + self.index.min(self.peers(state)))
    }

    fn bindings(&self, state: &Arc<State>, change: Change) -> Option<Vec<Binding>> {
        if !self.state.ptr_eq(&Arc::downgrade(state)) || self.transfer.is_some() {
            return None;
        }
        let mut rows = state.active().rule_library.clone();
        let existing = rows
            .iter()
            .position(|row| row.source().id == self.source.id);
        match change {
            Change::Remove => {
                rows.remove(existing?);
            }
            Change::Disable => rows[existing?].enabled = false,
            Change::Apply => {
                let layout = self.layout.as_ref()?;
                if !layout.groups.contains(&self.target)
                    || layout.conflicts.contains(self.source.id)
                {
                    return None;
                }
                if let Some(i) = existing {
                    rows.remove(i);
                }
                let new = Binding {
                    snapshot: self.loaded(state)?.clone(),
                    target: self.target.clone(),
                    enabled: true,
                    placement: self.placement,
                };
                let insertion = rows
                    .iter()
                    .enumerate()
                    .filter(|(_, row)| row.enabled && row.placement == self.placement)
                    .nth(self.index)
                    .map_or(rows.len(), |(i, _)| i);
                rows.insert(insertion, new);
            }
        }
        Some(rows)
    }
}

impl Library {
    fn cancel(&mut self) {
        if let Some(edit) = self.edit.as_mut()
            && let Some(download) = edit.transfer.take()
        {
            edit.preview = None;
            self.cancelled.insert(download.ticket);
        }
    }
}

impl Inspector {
    pub(in crate::ui) fn library_state_changed(&mut self, state: &Arc<State>) {
        if let Some(edit) = &mut self.library.edit {
            if edit
                .state
                .upgrade()
                .is_some_and(|old| jetclash::rules::same_context(&old, state))
            {
                edit.state = Arc::downgrade(state);
            } else {
                // On Apply, the new state arrives before the reviewed result.
                // Release the draft, leaving the submitted ticket in charge.
                self.library.cancel();
                self.library.edit = None;
            }
        }
    }

    pub(in crate::ui) fn back_to_library(&mut self) -> bool {
        if self.library.back_from_impact() {
            return true;
        }
        self.library.cancel();
        self.library.edit.take().is_some()
    }

    pub(in crate::ui) fn leave_library(&mut self) {
        self.library.reset_editor();
        self.library.open = false;
    }

    pub(in crate::ui) fn rule_preview(&mut self, ticket: u64, snapshot: Arc<Snapshot>) {
        if let Some(edit) = &mut self.library.edit
            && edit
                .transfer
                .as_ref()
                .is_some_and(|job| job.ticket == ticket)
            && snapshot.source().id == edit.source.id
        {
            edit.preview = Some(snapshot);
            edit.error = None;
        }
    }

    pub(in crate::ui) fn rule_download_done(
        &mut self,
        ticket: u64,
        outcome: &Result<(), String>,
    ) -> bool {
        if self.library.cancelled.remove(&ticket) {
            return true;
        }
        if let Some(edit) = &mut self.library.edit
            && edit
                .transfer
                .as_ref()
                .is_some_and(|job| job.ticket == ticket)
        {
            edit.transfer = None;
            if outcome.is_err() {
                edit.preview = None;
            }
            edit.error = outcome.as_ref().err().map(|e| localized(e));
            return true;
        }
        false
    }
}

impl JetClash {
    pub(super) fn open_rule_source(
        &mut self,
        source: &'static Source,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.inspect.library.reset_editor();
        self.inspect.library.open = true;
        let mut edit = Edit::new(source, &self.state);
        let state = self.state.clone();
        let job = cx
            .background_executor()
            .spawn(async move { RuleLayout::from_state(&state) });
        edit.parsing = Some(cx.spawn(async move |this, cx| {
            let layout = job.await;
            let _ = this.update(cx, |app, cx| {
                if let Some(edit) = &mut app.inspect.library.edit
                    && edit.source.id == source.id
                {
                    edit.layout = layout.ok();
                    edit.parsing = None;
                    cx.notify();
                }
            });
        }));
        self.inspect.library.edit = Some(edit);
        self.focus.focus(w, cx);
        cx.notify();
    }

    fn fetch_rule_source(&mut self, cx: &mut Context<Self>) {
        let library = &self.inspect.library;
        let Some(edit) = library.edit.as_ref().filter(|e| e.transfer.is_none()) else {
            return;
        };
        if self.modal() || !edit.state.ptr_eq(&Arc::downgrade(&self.state)) {
            return;
        }
        let via = if library.proxied {
            let Some(instance) = self
                .core
                .instance
                .filter(|_| self.core.usable_port().is_some())
            else {
                return self.notify(t("请先启动 Mihomo", "Start Mihomo first").into(), true, cx);
            };
            Some((instance, self.core.mixed))
        } else {
            None
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let command = Command::FetchRules {
            snapshot: self.state.clone(),
            id: edit.source.id,
            via,
            cancel: cancel.clone(),
        };
        if let Some(ticket) = self.dispatch(command, cx)
            && let Some(edit) = &mut self.inspect.library.edit
        {
            edit.error = None;
            edit.preview = None;
            edit.transfer = Some(Download { ticket, cancel });
        }
    }

    fn confirm_rule_change(&mut self, change: Change, w: &mut Window, cx: &mut Context<Self>) {
        let Some(edit) = &self.inspect.library.edit else {
            return;
        };
        let Some(rows) = edit.bindings(&self.state, change) else {
            return;
        };
        let name = info(edit.source).1;
        let profile = profiles::display_name(self.state.active());
        let mut approval = None;
        let (title, detail) = match change {
            Change::Remove => (
                t("移除规则集？", "Remove rule set?"),
                t(
                    "这会移除此配置中的规则和本地副本。",
                    "This removes the rules and their local copy from this profile.",
                )
                .to_string(),
            ),
            Change::Disable => (
                t("停用规则集？", "Disable rule set?"),
                t(
                    "保留本地副本，稍后可重新启用。",
                    "Keep the local copy so you can enable it again.",
                )
                .to_string(),
            ),
            Change::Apply => {
                let Some(candidate) = rows.iter().find(|b| b.source().id == edit.source.id) else {
                    return;
                };
                let (Some(layout), Some(line)) = (&edit.layout, edit.line(&self.state)) else {
                    return;
                };
                approval = Some(layout.approve(candidate, line));
                let mut detail = format!(
                    "{} {} · SHA-256 {}…\n#{}  {}\n{}",
                    candidate.snapshot.count(),
                    t("条规则", "rules"),
                    &candidate.snapshot.sha256()[..12],
                    line,
                    candidate.rule(),
                    t("按顺序匹配，首条命中生效", "The first matching rule wins")
                );
                if candidate.placement == Placement::First {
                    detail.push('\n');
                    detail.push_str(t(
                        "置顶会优先于原配置的例外规则。",
                        "Top priority takes precedence over existing exceptions.",
                    ));
                }
                if self.state.network.mode != Mode::Rule {
                    detail.push('\n');
                    detail.push_str(t(
                        "切换到规则模式后生效。",
                        "Switch to Rule mode for these rules to take effect.",
                    ));
                }
                (t("应用规则集？", "Apply rule set?"), detail)
            }
        };
        let command = if self.inspect.library.impact.is_some() {
            let Some(result) = self.inspect.library.preview_impact() else {
                return;
            };
            if !matches!(change, Change::Apply)
                || !result.change().matches(&rows)
                || !result.current(&self.state, &self.core)
            {
                return;
            }
            Command::ApplyImpact(result.clone())
        } else {
            Command::ApplyRules(self.state.clone(), rows, approval)
        };
        self.confirm(
            title.into(),
            format!("{profile} · {name}\n{detail}"),
            command,
            w,
            cx,
        );
    }
}
