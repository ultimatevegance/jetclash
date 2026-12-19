use super::*;

impl Worker {
    pub(super) fn update_providers(
        &mut self,
        ticket: u64,
        mut names: Vec<String>,
        rules: bool,
    ) -> Result<Dispatch> {
        ensure!(
            !self.provider_tickets.contains_key(&rules),
            "正在更新提供器 · Provider update in progress"
        );
        let api = self.runtime.api()?.clone();
        // File-backed library snapshots can only change via the preview and
        // confirmation path, never via a generic controller provider update.
        if rules {
            names.retain(|name| !crate::rules::managed(name));
        }
        let mut seen = HashSet::new();
        names.retain(|name| seen.insert(name.clone()));
        let total = names.len();
        ensure!(total > 0, "请选择提供器 · No providers selected");
        let generation = self.generation;
        let cancelled = self.route.clone();
        let tx = self.tx.clone();
        // One pool slot per batch, independent of the number of providers.
        // Only the terminal event is required for retry; intermediate snapshots
        // are coalesced and may be dropped under backpressure.
        let dispatch = self.submit(ticket, Kind::UpdateProviders(rules), move || {
            let mut failed = Vec::new();
            let stride = total.div_ceil(32);
            for (index, name) in names.into_iter().enumerate() {
                ensure!(
                    !cancelled.load(Ordering::Acquire),
                    "Provider update cancelled"
                );
                if api.update_provider(&name, rules).is_err() {
                    failed.push(name);
                }
                let done = index + 1;
                if done < total && done.is_multiple_of(stride) {
                    let _ = tx.try_send(Message::ProviderProgress(
                        generation,
                        Event::ProviderProgress {
                            rules,
                            done,
                            total,
                            failed: failed.clone(),
                        },
                    ));
                }
            }
            Ok(Output::ProvidersUpdated(rules, total, failed))
        })?;
        self.provider_tickets.insert(rules, ticket);
        self.emit(Event::ProviderProgress {
            rules,
            done: 0,
            total,
            failed: vec![],
        });
        Ok(dispatch)
    }

    pub(super) fn providers_updated(
        &mut self,
        rules: bool,
        total: usize,
        failed: Vec<String>,
    ) -> Result<()> {
        let count = failed.len();
        self.emit(Event::ProviderProgress {
            rules,
            done: total,
            total,
            failed,
        });
        // A read started before the last PUT cannot count as the final refresh.
        for kind in [Kind::Groups, Kind::Rules, Kind::Providers] {
            if self.active.iter().any(|(active, _)| *active == kind) {
                self.pending_reads.insert(kind);
            }
        }
        self.lists(true);
        ensure!(
            count == 0,
            "提供器更新失败 · {count}/{total} provider updates failed"
        );
        Ok(())
    }
}
