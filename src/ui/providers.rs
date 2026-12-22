use super::*;

#[derive(Default)]
pub(super) struct Progress {
    ticket: Option<u64>,
    done: usize,
    total: usize,
    failed: Vec<String>,
}

impl Progress {
    pub fn record(&mut self, ticket: u64, done: usize, total: usize, failed: Vec<String>) {
        if self.ticket == Some(ticket) {
            self.done = done;
            self.total = total;
            self.failed = failed;
        }
    }
}

pub(super) fn updateable(provider: &Provider) -> bool {
    !["compatible", "inline"]
        .iter()
        .any(|kind| provider.kind.eq_ignore_ascii_case(kind))
}

impl JetClash {
    pub(super) fn updating_providers(&self, rules: bool) -> bool {
        self.provider_jobs[usize::from(rules)].ticket.is_some()
    }

    pub(super) fn update_providers(
        &mut self,
        names: Vec<String>,
        rules: bool,
        cx: &mut Context<Self>,
    ) {
        if names.is_empty() || self.updating_providers(rules) {
            return;
        }
        let total = names.len();
        if let Some(ticket) = self.dispatch(Command::UpdateProviders(names, rules), cx) {
            self.provider_jobs[usize::from(rules)] = Progress {
                ticket: Some(ticket),
                total,
                ..Default::default()
            };
        }
    }

    pub(super) fn finish_providers(
        &mut self,
        ticket: u64,
        outcome: &Result<(), String>,
        cx: &mut Context<Self>,
    ) {
        let Some(job) = self
            .provider_jobs
            .iter_mut()
            .find(|job| job.ticket == Some(ticket))
        else {
            return;
        };
        job.ticket = None;
        // A route change can cancel a batch after a partial progress event.
        // Those retry names belonged to the previous route.
        if job.done != job.total {
            job.failed.clear();
        }
        if outcome.is_ok() {
            self.notify(t("Providers updated").into(), false, cx);
        }
        cx.notify();
    }

    pub(super) fn provider_buttons(
        &self,
        rules: bool,
        indices: impl Iterator<Item = usize>,
        p: Palette,
        cx: &Context<Self>,
    ) -> Div {
        let job = &self.provider_jobs[usize::from(rules)];
        let bar = row()
            .when(i18n::rtl(), |s| s.flex_row_reverse())
            .gap(px(8.))
            .flex_shrink_0();
        if job.ticket.is_some() {
            return bar
                .h(px(36.))
                .child(icon(Icon::Clock, 16., p.blue))
                .child(strong(
                    format!("{}  {}/{}", t("Updating"), job.done, job.total),
                    14.,
                    p.ink,
                ));
        }
        if !job.failed.is_empty() {
            let failed = job.failed.clone();
            let details = failed.join("\n");
            let count = failed.len();
            return bar
                .child(
                    link("provider-errors", format!("{} {count}", t("Failed")), p)
                        .h(px(36.))
                        .on_click(cx.listener(move |app, _, w, cx| {
                            app.show_text(t("Failed to update").into(), details.clone(), w, cx)
                        })),
                )
                .child(
                    action("retry-providers", t("Retry"), Some(Icon::Refresh), false, p).on_click(
                        cx.listener(move |app, _, _, cx| {
                            app.update_providers(failed.clone(), rules, cx)
                        }),
                    ),
                )
                .child(
                    tool("dismiss-providers", t("ignore::Dismiss"), Icon::X, p).on_click(
                        cx.listener(move |app, _, _, cx| {
                            app.provider_jobs[usize::from(rules)] = Progress::default();
                            cx.notify();
                        }),
                    ),
                );
        }
        let names: Vec<_> = indices
            .filter_map(|i| self.providers.get(i))
            .filter(|v| v.rules == rules && updateable(v))
            .filter(|v| {
                !rules
                    || !self
                        .state
                        .active()
                        .rule_library
                        .iter()
                        .any(|row| row.enabled && row.snapshot.provider() == v.name)
            })
            .map(|v| v.name.clone())
            .collect();
        let filtered = !self.query(cx).is_empty();
        bar.when(names.len() > 1, |s| {
            s.child(
                action(
                    "update-providers",
                    if filtered {
                        t("Update filtered")
                    } else {
                        t("Update all")
                    },
                    Some(Icon::Refresh),
                    false,
                    p,
                )
                .on_click(
                    cx.listener(move |app, _, _, cx| {
                        app.update_providers(names.clone(), rules, cx)
                    }),
                ),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Progress;

    #[test]
    fn a_previous_batch_cannot_replace_new_retry_names() {
        let mut job = Progress {
            ticket: Some(8),
            total: 3,
            ..Default::default()
        };
        job.record(7, 2, 2, vec!["previous".into()]);
        job.record(0, 1, 1, vec!["scheduled".into()]);
        assert!(job.failed.is_empty() && job.done == 0 && job.total == 3);
        job.record(8, 3, 3, vec!["current".into()]);
        job.ticket = None;
        job.record(8, 1, 3, vec![]);
        assert_eq!(job.failed, ["current"]);
    }
}
