use super::*;

enum Updater {
    Controller(crate::controller::Controller),
    #[cfg(any(target_os = "macos", windows))]
    Snapshots(Box<crate::runtime::ProviderTransfers>),
}

impl Worker {
    #[cfg(any(target_os = "macos", windows))]
    pub(super) fn schedule_providers(&mut self) {
        if self.pending_mutations != 0 || !self.provider_tickets.is_empty() {
            return;
        }
        let names = self.runtime.due_providers();
        if !names.is_empty()
            && let Err(error) = self.update_providers(0, names, false)
        {
            self.log(Level::Warning, &error.to_string());
        }
    }

    pub(super) fn update_providers(
        &mut self,
        ticket: u64,
        mut names: Vec<String>,
        rules: bool,
    ) -> Result<Dispatch> {
        ensure!(
            !self.provider_tickets.contains_key(&rules)
                && !(cfg!(any(target_os = "macos", windows))
                    && self.runtime.status().tun
                    && !self.provider_tickets.is_empty()),
            msgid!("Provider update in progress")
        );
        let api = self.runtime.api()?.clone();
        // File-backed library snapshots can only change via the preview and
        // confirmation path, never via a generic controller provider update.
        if rules {
            names.retain(|name| !crate::rules::managed(name));
        }
        let mut seen = HashSet::new();
        names.retain(|name| seen.insert(name.clone()));
        ensure!(!names.is_empty(), msgid!("No providers selected"));
        #[cfg(any(target_os = "macos", windows))]
        let updater = if !rules && let Some(transfers) = self.runtime.provider_transfers(&names) {
            Updater::Snapshots(Box::new(transfers))
        } else {
            Updater::Controller(api)
        };
        #[cfg(not(any(target_os = "macos", windows)))]
        let updater = Updater::Controller(api);
        self.queue_providers(ticket, names, rules, updater)
    }

    fn queue_providers(
        &mut self,
        ticket: u64,
        names: Vec<String>,
        rules: bool,
        updater: Updater,
    ) -> Result<Dispatch> {
        let total = names.len();
        let generation = self.generation;
        let tx = self.tx.clone();
        // One pool slot per batch, independent of the number of providers.
        // Only the terminal event is required for retry; intermediate snapshots
        // are coalesced and may be dropped under backpressure.
        let dispatch =
            self.submit_cancellable(ticket, Kind::UpdateProviders(rules), move |cancelled| {
                let mut updater = updater;
                let mut failed = Vec::new();
                let stride = total.div_ceil(32);
                for (index, name) in names.into_iter().enumerate() {
                    ensure!(!cancelled(), "Provider update cancelled");
                    let result = match &mut updater {
                        Updater::Controller(api) => api.update_provider(&name, rules),
                        #[cfg(any(target_os = "macos", windows))]
                        Updater::Snapshots(batch) => batch.fetch(&name, cancelled),
                    };
                    if result.is_err() {
                        failed.push(name);
                    }
                    let done = index + 1;
                    if ticket != 0 && done < total && done.is_multiple_of(stride) {
                        let _ = tx.try_send(Message::ProviderProgress(
                            generation,
                            Event::ProviderProgress {
                                ticket,
                                rules,
                                done,
                                total,
                                failed: failed.clone(),
                            },
                        ));
                    }
                }
                ensure!(!cancelled(), "Provider update cancelled");
                Ok(match updater {
                    Updater::Controller(_) => Output::ProvidersUpdated(rules, total, failed),
                    #[cfg(any(target_os = "macos", windows))]
                    Updater::Snapshots(batch) => Output::ProviderSnapshots(batch, total, failed),
                })
            })?;
        self.provider_tickets.insert(rules, ticket);
        if ticket != 0 {
            self.emit(Event::ProviderProgress {
                ticket,
                rules,
                done: 0,
                total,
                failed: vec![],
            });
        }
        Ok(dispatch)
    }

    pub(super) fn healthcheck_provider(&mut self, ticket: u64, name: String) -> Result<Dispatch> {
        ensure!(
            !name.trim().is_empty()
                && !matches!(name.as_str(), "." | "..")
                && !name.chars().any(char::is_control),
            msgid!("Invalid provider name")
        );
        let api = self.runtime.api()?.clone();
        let generation = self.generation;
        let tx = self.tx.clone();
        self.submit_cancellable(ticket, Kind::Maintenance, move |cancelled| {
            api.healthcheck_proxy_provider(&name)?;
            ensure!(!cancelled(), "Provider health check cancelled");
            let _ = tx.try_send(Message::ProviderProgress(
                generation,
                Event::Notice(msgid!("Provider health check complete").into()),
            ));
            Ok(Output::Refresh)
        })
    }

    #[cfg(any(target_os = "macos", windows))]
    pub(super) fn publish_providers(
        &mut self,
        ticket: u64,
        batch: crate::runtime::ProviderTransfers,
        total: usize,
        mut failed: Vec<String>,
    ) -> Result<()> {
        let candidates: Vec<_> = batch.completed().cloned().collect();
        let result = self.runtime.apply_providers(batch);
        if result.is_err() {
            failed.extend(candidates);
        }
        // Every candidate in a rejected batch is retryable, including one
        // that downloaded successfully before the live selector disappeared.
        if matches!(&result, Ok(false)) {
            return self.providers_updated(ticket, false, total, failed);
        }
        self.reloaded();
        let progress = self.provider_result(ticket, false, total, failed);
        result?;
        progress
    }

    pub(super) fn providers_updated(
        &mut self,
        ticket: u64,
        rules: bool,
        total: usize,
        failed: Vec<String>,
    ) -> Result<()> {
        let progress = self.provider_result(ticket, rules, total, failed);
        // A read started before the last PUT cannot count as the final refresh.
        for kind in [Kind::Groups, Kind::Rules, Kind::Providers] {
            if self.active.iter().any(|(active, _)| *active == kind) {
                self.pending_reads.insert(kind);
            }
        }
        self.lists(true);
        progress
    }

    fn provider_result(
        &self,
        ticket: u64,
        rules: bool,
        total: usize,
        failed: Vec<String>,
    ) -> Result<()> {
        let count = failed.len();
        // A scheduled refresh has no UI ticket. Its result can arrive while
        // a manual request is still in the command queue.
        if ticket != 0 {
            self.emit(Event::ProviderProgress {
                ticket,
                rules,
                done: total,
                total,
                failed,
            });
        }
        ensure!(count == 0, "{count}/{total} provider updates failed");
        Ok(())
    }
}

#[cfg(all(test, any(target_os = "macos", windows)))]
mod tests;

#[cfg(test)]
mod healthcheck_tests {
    use super::*;

    #[test]
    fn healthcheck_provider_rejects_invalid_names_before_touching_controller() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (store, mut state) = Store::open(dir.path().into())?;
        state.preferences.start_core = false;
        let (tx, _messages) = mpsc::sync_channel(4);
        let client = Client {
            tx,
            ticket: Default::default(),
            stopped: Default::default(),
        };
        let (events_tx, _events) = async_channel::unbounded();
        let (pool, jobs) = async_channel::bounded(4);
        let mut worker = Worker::new(
            store,
            Arc::new(state),
            &client,
            events_tx,
            pool.clone(),
            pool,
        );
        for bad in ["", "   ", ".", "..", "a\0b", "a\nb"] {
            let err = worker
                .handle(1, Command::HealthcheckProvider(bad.into()))
                .err()
                .expect("invalid provider name should be rejected");
            assert!(
                err.to_string().contains("Invalid provider name"),
                "{bad:?}: {err}"
            );
        }
        assert!(jobs.is_empty());
        Ok(())
    }
}
