//! One proposal per editor. Keep evidence here only, out of the saved state,
//! the connection history and the general-purpose text/copy dialog.
use super::*;
use jetclash::{
    rules::impact::{Counts, Membership, Outcome},
    worker::{RuleChange, RuleImpact},
};

mod requests;
mod view;
use requests::{Operation, Requests};

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Filter {
    #[default]
    All,
    Membership(Membership),
    Route(Outcome),
}

#[derive(Default)]
struct Detail {
    index: usize,
    pages: [usize; 2],
}

struct Evidence {
    result: Arc<RuleImpact>,
    counts: Counts,
}

impl Evidence {
    fn new(result: Arc<RuleImpact>) -> Self {
        let rows = result.observations().map(|(_, rows)| rows);
        let counts = result.baseline().counts(rows);
        Self { result, counts }
    }
}

pub(super) struct Review {
    proposal: Arc<RuleChange>,
    focus: FocusHandle,
    return_search: (String, Search),
    requests: Requests<Arc<RuleImpact>>,
    verified: Option<Evidence>,
    filter: Filter,
    detail: Option<Detail>,
}

impl Review {
    fn result(&self) -> Option<&Arc<RuleImpact>> {
        self.verified.as_ref().map(|data| &data.result)
    }

    fn current(&self, state: &State, core: &CoreStatus) -> bool {
        self.result().map_or_else(
            || self.proposal.current(state, core),
            |result| result.current(state, core),
        )
    }
}

impl Library {
    pub(super) fn preview_impact(&self) -> Option<&Arc<RuleImpact>> {
        let page = self.impact.as_ref()?;
        page.result()
            .filter(|result| result.applied_at().is_none() && page.requests.ready())
    }

    fn clear_impact(&mut self) {
        if let Some(mut page) = self.impact.take()
            && let Some(ticket) = page.requests.cancel_read()
        {
            self.cancelled.insert(ticket);
        }
    }

    pub(super) fn reset_editor(&mut self) {
        self.clear_impact();
        self.cancel();
        self.edit = None;
    }

    pub(super) fn back_from_impact(&mut self) -> bool {
        let Some(page) = &mut self.impact else {
            return false;
        };
        if !page.requests.committing() && page.detail.take().is_none() {
            self.clear_impact();
        }
        true
    }
}

impl Inspector {
    pub(in crate::ui) fn before_impact_search(&self) -> Option<(String, Search)> {
        Some(self.library.impact.as_ref()?.return_search.clone())
    }

    pub(in crate::ui) fn reviewing(&self, result: &Arc<RuleImpact>) -> bool {
        self.library.impact.as_ref().is_some_and(|page| {
            page.requests.idle()
                && (page.requests.error.is_none() || result.applied_at().is_some())
                && page
                    .result()
                    .is_some_and(|active| Arc::ptr_eq(active, result))
        })
    }

    pub(in crate::ui) fn commit_impact(&mut self, ticket: u64, undo: bool) {
        if let Some(page) = &mut self.library.impact {
            page.requests.begin(if undo {
                Operation::Undo(ticket)
            } else {
                Operation::Apply(ticket)
            });
        }
    }

    pub(in crate::ui) fn stage_impact(&mut self, ticket: u64, result: Arc<RuleImpact>) {
        let Some(page) = &mut self.library.impact else {
            return;
        };
        if std::ptr::eq(result.change(), page.proposal.as_ref()) {
            page.requests.stage(ticket, result);
        }
    }
}

impl JetClash {
    pub(super) fn start_impact(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.modal() || self.inspect.library.impact.is_some() {
            return;
        }
        let Some(edit) = &self.inspect.library.edit else {
            return;
        };
        let (Some(rows), Some(layout), Some(instance)) = (
            edit.bindings(&self.state, Change::Apply),
            &edit.layout,
            self.core.instance,
        ) else {
            return;
        };
        let proposal =
            match RuleChange::new(self.state.clone(), instance, rows, edit.source.id, layout) {
                Ok(change) => Arc::new(change),
                Err(err) => return self.notify(err.to_string(), true, cx),
            };
        let focus = cx.focus_handle();
        focus.focus(w, cx);
        let return_search = (
            self.search.read(cx).value().to_string(),
            std::mem::take(&mut self.search_options),
        );
        self.search.update(cx, |s, cx| s.set_value("", w, cx));
        self.inspect.library.impact = Some(Review {
            proposal,
            focus,
            return_search,
            requests: Requests::new(),
            verified: None,
            filter: Filter::All,
            detail: None,
        });
        self.read_impact(cx);
    }

    fn read_impact(&mut self, cx: &mut Context<Self>) {
        if self.modal() {
            return;
        }
        let Some(page) = &mut self.inspect.library.impact else {
            return;
        };
        if !page.requests.idle() {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let command = if let Some(result) = page.result().filter(|r| r.applied_at().is_some()) {
            Command::CheckImpact(result.clone(), cancel.clone())
        } else {
            Command::PreviewImpact(page.proposal.clone(), cancel.clone())
        };
        // These two read-only commands have no general busy state. A full
        // queue never produces Done, so invalidate the view synchronously.
        page.requests.enqueue(self.client.send(command), cancel);
        cx.notify();
    }

    fn close_impact(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if let Some(page) = &mut self.inspect.library.impact {
            let (query, options) = std::mem::take(&mut page.return_search);
            self.search_options = options;
            self.inspect.library.clear_impact();
            self.search.update(cx, |s, cx| s.set_value(query, w, cx));
            self.focus.focus(w, cx);
            cx.notify();
        }
    }

    pub(in crate::ui) fn back_rule_view(&mut self, w: &mut Window, cx: &mut Context<Self>) -> bool {
        // Cancelling a reread should leave the last completed view and its
        // undo capability intact. A cancelled first read has no view yet.
        if let Some(page) = &mut self.inspect.library.impact
            && page.verified.is_some()
            && let Some(ticket) = page.requests.cancel_read()
        {
            self.inspect.library.cancelled.insert(ticket);
            return true;
        }
        if let Some(page) = &self.inspect.library.impact
            && page.detail.is_none()
            && !page.requests.committing()
        {
            self.close_impact(w, cx);
            return true;
        }
        self.inspect.back_to_library()
    }

    pub(in crate::ui) fn expire_impact(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.inspect.library.impact.as_ref().is_some_and(|page| {
            !page.requests.committing() && !page.current(&self.state, &self.core)
        }) {
            self.close_impact(w, cx);
            if !self.modal() {
                self.notify(
                    t("路由已更改，请重新比较", "Routing changed. Compare again.").into(),
                    true,
                    cx,
                );
            }
        }
    }

    pub(in crate::ui) fn finish_impact(
        &mut self,
        ticket: u64,
        outcome: &Result<(), String>,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(page) = &mut self.inspect.library.impact else {
            return false;
        };
        let Some((operation, staged)) = page.requests.finish(ticket, outcome, |result| {
            result.current(&self.state, &self.core)
        }) else {
            return false;
        };
        let reading = matches!(operation, Operation::Read(_));
        if outcome.is_err() {
            self.expire_impact(w, cx);
        } else if let Some(result) = staged {
            page.verified = Some(Evidence::new(result));
            page.detail = None;
            page.filter = Filter::All;
            if !reading {
                self.inspect.library.edit = None;
            }
        } else {
            // A successful undo produces no new evidence. A superseded read
            // must never appear as a successful comparison with zero rows.
            self.close_impact(w, cx);
            if reading {
                self.notify(
                    t("路由已更改，请重新比较", "Routing changed. Compare again.").into(),
                    true,
                    cx,
                );
            } else if matches!(operation, Operation::Apply(_)) {
                self.notify(
                    t(
                        "变更已保存。路由随后发生变化，本次对比和撤销已失效。",
                        "Change saved. Routing changed again, so comparison and undo have expired.",
                    )
                    .into(),
                    false,
                    cx,
                );
            }
        }
        // Let the shared confirmation code close its dialog and release busy state.
        reading
    }

    fn undo_impact(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let Some(result) = self
            .inspect
            .library
            .impact
            .as_ref()
            .and_then(Review::result)
        else {
            return;
        };
        if !self.inspect.reviewing(result)
            || result.applied_at().is_none()
            || !result.current(&self.state, &self.core)
        {
            return;
        }
        let change = result.change();
        let name = info(change.candidate().source()).1;
        let restore = match change.previous() {
            None => t(
                "移除此配置中的本次新增规则集。",
                "Remove the list just added to this profile.",
            )
            .to_owned(),
            Some(old) => format!(
                "{} · SHA-256 {}…\n{}",
                if old.enabled {
                    t("已启用", "Enabled")
                } else {
                    t("已停用", "Disabled")
                },
                &old.snapshot.sha256()[..12],
                old.rule()
            ),
        };
        self.confirm(
            t("撤销本次变更", "Undo this change").into(),
            format!(
                "{} · {name}\n{restore}",
                profiles::display_name(self.state.active())
            ),
            Command::UndoImpact(result.clone()),
            w,
            cx,
        );
    }
}
