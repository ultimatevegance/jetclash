use super::*;
use crate::{runtime::log::timestamp, system_proxy::SystemProxy};
use jetclash_diagnostics as checks;
use std::time::{SystemTime, UNIX_EPOCH};

fn system_info_tun(status: &CoreStatus) -> &'static str {
    if !status.running || status.tun_unknown || status.control_unavailable {
        "Unknown"
    } else if status.tun {
        "Enabled"
    } else {
        "Disabled"
    }
}

#[test]
fn tun_presentation_system_info_preserves_unknown() {
    let mut status = CoreStatus::default();
    assert_eq!(system_info_tun(&status), "Unknown");
    status.running = true;
    assert_eq!(system_info_tun(&status), "Disabled");
    status.tun = true;
    assert_eq!(system_info_tun(&status), "Enabled");
    status.control_unavailable = true;
    assert_eq!(system_info_tun(&status), "Unknown");
    status.control_unavailable = false;
    status.tun_unknown = true;
    assert_eq!(system_info_tun(&status), "Unknown");
    status.tun = false;
    assert_eq!(system_info_tun(&status), "Unknown");
}

fn selected_sites<'a>(
    sites: &'a [crate::data::TestSite],
    only: Option<&str>,
) -> Result<&'a [crate::data::TestSite]> {
    match only {
        None => Ok(sites),
        Some(id) => sites
            .iter()
            .find(|site| site.id == id)
            .map(std::slice::from_ref)
            .context(msgid!("Test sites changed")),
    }
}

// Driven builds never contact public media endpoints. Keep the same service
// order and payload shape as the worker, including limited and region-only
// outcomes. The verifier checks the binary marker before clicking Test all.
#[cfg(all(debug_assertions, feature = "ui-driver"))]
fn media_fixture(only: Option<&str>) -> Vec<checks::Check> {
    checks::services()
        .into_iter()
        .filter(|name| only.is_none_or(|wanted| name == wanted))
        .map(|name| {
            let (status, detail, region) = match name.as_str() {
                "Bilibili · Mainland China" => ("blocked", "Regional restriction", ""),
                "Bilibili · HK, MO, TW" => ("ok", "Playback API accepted", ""),
                "ChatGPT iOS" => ("limited", "Endpoint reached; request refused", "JP"),
                "ChatGPT Web" => ("ok", "Compliance endpoint reachable", "JP"),
                "Claude" | "Prime Video" | "TikTok" => ("ok", "Region check only", "JP"),
                "Gemini" => ("ok", "Region check only", "JPN"),
                "YouTube Premium" => ("ok", "Premium offer page", "JP"),
                "Bahamut Anime" => ("error", "Request timed out", ""),
                "Netflix" => ("ok", "Catalog title reachable", "JP"),
                "Disney+" => ("limited", "Region detected; availability unconfirmed", "JP"),
                "Spotify" => ("ok", "Country selector reachable", "JP"),
                _ => ("error", "Missing offline media fixture", ""),
            };
            checks::Check {
                name,
                status: status.into(),
                detail: detail.into(),
                region: region.into(),
            }
        })
        .collect()
}

// Driven windows never inspect the developer's CLI installation or public IP.
#[cfg(all(debug_assertions, feature = "ui-driver"))]
fn ai_fixture(request: ai::Request) -> Vec<ai::Finding> {
    use ai::{Finding, Observation as O, Profile, ProxyEnv, Request, Service, Target as T};
    let retry = matches!(request, Request::One(_));
    thread::sleep(Duration::from_millis(if retry { 1050 } else { 300 }));
    let ip = "192.0.2.42".parse().expect("offline AI health fixture");
    request
        .targets()
        .map(|target| {
            let result = match target {
                T::Reputation => O::Reputation(Profile {
                    ip,
                    country: Some("JP".into()),
                    city: Some("Tokyo".into()),
                    asn: Some(64512),
                    org: Some("Example Network".into()),
                    risk: Some(if retry { 0 } else { 28 }),
                    datacenter: Some(true),
                    vpn: Some(!retry),
                    tor: Some(false),
                    proxy: Some(false),
                    mobile: None,
                }),
                T::DualStack => O::DualStack {
                    v4: Some("JP".into()),
                    v6: Some(if retry { "JP" } else { "SG" }.into()),
                },
                T::Region(_) => O::Region {
                    country: "JP".into(),
                    ip: Some(ip),
                },
                T::Web(Service::ChatGpt) if !retry => O::Http { code: 403, ms: 173 },
                T::Web(_) => O::Http { code: 200, ms: 121 },
                T::Login(_) => O::Http { code: 302, ms: 142 },
                T::Api(_) => O::Http { code: 401, ms: 109 },
                T::Dns(_) => O::ProxyDns,
                T::Cli(s) => O::Cli(s == Service::Claude),
                T::ProxyEnv => O::ProxyEnv(ProxyEnv::Absent),
            };
            Finding { target, result }
        })
        .collect()
}

#[test]
fn site_selection_preserves_order_and_rejects_stale_ids() {
    let sites = ["second", "first"].map(|id| crate::data::TestSite {
        id: id.into(),
        name: "Same".into(),
        url: format!("https://example.invalid/{id}"),
    });
    assert_eq!(selected_sites(&sites, None).unwrap(), &sites);
    assert_eq!(selected_sites(&sites, Some("first")).unwrap(), &sites[1..]);
    assert!(selected_sites(&sites, Some("Same")).is_err());
    assert!(selected_sites(&sites, Some("removed")).is_err());
}

impl Worker {
    pub(super) fn submit(
        &mut self,
        ticket: u64,
        kind: Kind,
        work: impl FnOnce() -> Result<Output> + Send + 'static,
    ) -> Result<Dispatch> {
        self.submit_cancellable(ticket, kind, move |_| work())
    }
    pub(super) fn submit_cancellable(
        &mut self,
        ticket: u64,
        kind: Kind,
        work: impl FnOnce(&dyn Fn() -> bool) -> Result<Output> + Send + 'static,
    ) -> Result<Dispatch> {
        let generation = self.generation;
        if !kind.recurring() {
            ensure!(
                self.install.upgrade().is_none(),
                msgid!("Restarting JetClash…")
            );
            // Scheduled work shares ticket zero; never let two jobs own the
            // same completion key.
            ensure!(
                !self.inflight.contains(&(ticket, generation, kind)),
                msgid!("Background queue full")
            );
        }
        if kind.recurring() && self.active.iter().any(|(active, _)| *active == kind) {
            if !self.active.contains(&(kind, generation)) {
                self.pending_reads.insert(kind);
            }
            return Ok(Dispatch::Immediate);
        }
        let cancelled = match kind {
            Kind::Update(_, false) => self.transfers.clone(),
            Kind::Read | Kind::Backup | Kind::ScheduledBackup | Kind::TunService => {
                self.stopped.clone()
            }
            Kind::Delays => self.cancel.clone(),
            Kind::Impact => self.impact_epoch.clone(),
            _ => self.route.clone(),
        };
        let refresh = if let Kind::Update(id, _) = kind {
            ensure!(!self.refresh_cancel.contains_key(&id), "Already updating");
            Some((id, Arc::new(AtomicBool::new(false))))
        } else {
            None
        };
        let scoped = refresh.as_ref().map(|(_, flag)| flag.clone());
        let stopped = self.stopped.clone();
        let tx = self.tx.clone();
        let job: Job = Box::new(move || {
            let is_cancelled = || {
                stopped.load(Ordering::Acquire)
                    || cancelled.load(Ordering::Acquire)
                    || scoped
                        .as_ref()
                        .is_some_and(|flag| flag.load(Ordering::Acquire))
            };
            let result = if is_cancelled() {
                Err(anyhow!(msgid!("Cancelled")))
            } else {
                work(&is_cancelled)
            };
            let _ = tx.send(Message::Finish {
                ticket,
                generation,
                kind,
                cancelled,
                result,
            });
        });
        let pool = if kind.recurring() {
            &self.monitor
        } else {
            &self.pool
        };
        pool.try_send(job)
            .map_err(|_| anyhow!(msgid!("Background queue full")))?;
        if !kind.recurring() {
            self.inflight.insert((ticket, generation, kind));
        }
        if matches!(kind, Kind::UpdateProviders(_) | Kind::Maintenance) {
            self.revoke_impact();
            self.pending_mutations += 1;
        }
        if let Some((id, flag)) = refresh {
            self.refresh_cancel.insert(id, flag);
        }
        if kind.recurring()
            || matches!(
                kind,
                Kind::Update(..) | Kind::RetryImport | Kind::Delays | Kind::TunService
            )
        {
            self.active.insert((kind, generation));
        }
        Ok(Dispatch::Deferred)
    }
    pub(super) fn finish(
        &mut self,
        ticket: u64,
        generation: u64,
        kind: Kind,
        cancelled: bool,
        result: Result<Output>,
    ) {
        if !kind.recurring() && !self.inflight.remove(&(ticket, generation, kind)) {
            return;
        }
        if matches!(kind, Kind::UpdateProviders(_) | Kind::Maintenance) {
            self.pending_mutations -= 1;
        }
        if matches!(kind, Kind::CoreCheck | Kind::CoreDownload)
            && !self.accept_core_result(ticket, generation, kind)
        {
            return;
        }
        if !self.active.remove(&(kind, generation)) && matches!(kind, Kind::Update(..)) {
            return;
        }
        if let Kind::UpdateProviders(rules) = kind {
            // Route changes already completed this ticket. A new batch may
            // have started while the previous controller PUT was draining.
            if generation != self.generation || self.provider_tickets.get(&rules) != Some(&ticket) {
                return;
            }
            self.provider_tickets.remove(&rules);
        }
        if kind == Kind::Rules && self.watch != Watch::Rules {
            self.pending_reads.remove(&kind);
            return;
        }
        if self.pending_reads.remove(&kind) {
            // A newer route or completed provider update superseded this
            // snapshot. Publish only the replacement, even on a read error.
            self.controller_read(kind);
            return;
        }
        let mut cancelled = cancelled;
        if let Kind::Update(id, _) = kind {
            cancelled |= self
                .refresh_cancel
                .remove(&id)
                .is_some_and(|flag| flag.load(Ordering::Acquire));
            self.emit(Event::Updating(id, false));
        }
        if matches!(kind, Kind::Backup | Kind::ScheduledBackup) {
            self.backup_activity = BackupActivity::Idle;
            if kind == Kind::ScheduledBackup {
                self.record_backup(matches!(&result, Ok(Output::ScheduledBackup(_))));
            }
        }
        if cancelled {
            if ticket != 0 {
                self.done(ticket, Err(anyhow!(msgid!("Request cancelled"))));
            }
            self.complete_batch_item(kind, false);
            return;
        }
        match kind {
            Kind::Delays => {
                self.flush_delays();
                self.emit(Event::Testing(false));
            }
            Kind::Poll => {
                if result.is_err() {
                    self.failures += 1;
                    if self.failures == 3 {
                        self.emit(Event::Error(msgid!("Controller unresponsive").into()));
                    }
                    return;
                }
                self.failures = 0;
            }
            _ => {}
        }
        let applying = matches!(result, Ok(Output::Updated(..)));
        let result = result.and_then(|output| {
            match output {
                Output::Adapter(instance, observed) => {
                    if let Err(error) = self.runtime.observe_tun(instance, observed) {
                        // This is an intentional safety stop, not a crash.
                        self.retry = None;
                        self.invalidate();
                        return Err(error);
                    }
                }
                Output::Event(mut event) => {
                    #[cfg(any(target_os = "macos", windows))]
                    if let Event::Providers(rows) = &mut event {
                        self.runtime
                            .describe_providers(Arc::make_mut(rows).as_mut_slice());
                    }
                    if let Event::Traffic(_, live) = &mut event
                        && self.watch == Watch::Home
                        && self.state.preferences.show_memory
                        && let Ok(api) = self.runtime.api()
                    {
                        self.memory.sample(live, api, &self.stopped);
                    }
                    if let Event::Groups(groups) = &event {
                        if self.active.contains(&(Kind::Delays, self.generation))
                            && !routing::same_delay_sources(&self.groups, groups)
                        {
                            self.cancel_delays();
                        }
                        self.groups = groups.clone();
                    }
                    let trigger_auto_delay =
                        matches!(&event, Event::Groups(groups) if !groups.is_empty())
                            && std::mem::take(&mut self.auto_delay_on_groups);
                    self.emit(event);
                    if trigger_auto_delay {
                        self.last_delay = Instant::now();
                        let _ = self.delay_all();
                    }
                }
                Output::Imported(profile, activate) => {
                    self.imported(*profile, activate)?;
                }
                Output::Updated(profile, data) => self.updated(&profile, data)?,
                Output::CoreChecked(offer) => {
                    self.core_checked(offer, kind == Kind::StartupCheck)?
                }
                Output::CoreDownloaded(prepared, expected, progress) => {
                    self.apply_download(ticket, prepared, &expected, &progress)?
                }
                Output::Backup(cloud, response) => self.vault_response(cloud, response),
                Output::ScheduledBackup(snapshot) => self.snapshot_created(snapshot),
                Output::ProvidersUpdated(rules, total, failed) => {
                    self.providers_updated(ticket, rules, total, failed)?;
                }
                #[cfg(any(target_os = "macos", windows))]
                Output::ProviderSnapshots(batch, total, failed) => {
                    self.publish_providers(ticket, *batch, total, failed)?
                }
                Output::Refresh => self.lists(true),
                Output::Nothing => {}
            }
            Ok(())
        });
        if kind == Kind::StartupCheck {
            // Opt-in startup checks are best effort, including network failures.
            self.complete_batch_item(kind, true);
            return;
        }
        if ticket == 0 && matches!(kind, Kind::UpdateProviders(_)) {
            if let Err(error) = result {
                self.log(Level::Warning, &scrub(&error.to_string()));
            }
            self.refresh_status();
            return;
        }
        if kind == Kind::Import
            && ticket != 0
            && self.port().is_some()
            && result
                .as_ref()
                .is_err_and(|error| error.is::<jetclash_subscription::TransferError>())
        {
            self.emit(Event::RetryImport(ticket));
        }
        if let Err(error) = &result
            && let Kind::Update(id, _) = kind
        {
            self.emit(Event::RefreshFailed(
                id,
                RefreshFailure::new(error, applying),
            ));
        }
        if !self.complete_batch_item(kind, result.is_ok()) && (!kind.recurring() || result.is_err())
        {
            self.done(ticket, result);
        }
        self.refresh_status();
    }
    pub(super) fn poll(&mut self) {
        self.sample_anchor = Instant::now();
        self.controller_read(Kind::Poll);
    }
    pub(super) fn controller_read(&mut self, kind: Kind) {
        if kind == Kind::Rules && self.watch != Watch::Rules {
            return;
        }
        let Ok(api) = self.runtime.api().cloned() else {
            return;
        };
        let instance = self.last_status.instance;
        let mixed = self.last_status.mixed;
        let _ = self.submit(0, kind, move || {
            let event = match kind {
                Kind::Adapter => {
                    let Some(instance) = instance else {
                        return Ok(Output::Nothing);
                    };
                    let observed = api
                        .config()
                        .ok()
                        .filter(|config| config.mixed_port == mixed)
                        .and_then(|config| config.tun_enabled());
                    return Ok(Output::Adapter(instance, observed));
                }
                Kind::Poll => {
                    let connections = api.connections()?;
                    let ms = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64;
                    Event::Traffic(ms, connections)
                }
                Kind::Groups => Event::Groups(Arc::new(api.proxies()?)),
                Kind::Rules => Event::Rules(Arc::new(api.rules()?)),
                Kind::Providers => Event::Providers(Arc::new(api.providers()?)),
                _ => unreachable!("controller read"),
            };
            Ok(Output::Event(event))
        });
    }
    pub(super) fn lists(&mut self, full: bool) {
        self.last_groups = Instant::now();
        self.controller_read(Kind::Groups);
        if full {
            self.controller_read(Kind::Rules);
            self.controller_read(Kind::Providers);
        }
    }
    pub(super) fn probe(&mut self, ticket: u64, probe: Probe) -> Result<Dispatch> {
        if probe == Probe::CoreRelease {
            return self.check_core(ticket);
        }
        let state = self.state.clone();
        let status = self.runtime.status();
        let port = status.usable_port();
        if matches!(probe, Probe::Via(TestPath::System, _)) {
            status.check_system_route()?;
        }
        if status.control_unavailable
            && matches!(
                probe,
                Probe::Via(TestPath::Auto(_) | TestPath::Mihomo(_), _)
                    | Probe::Ip
                    | Probe::Ai(_)
                    | Probe::Media(_)
                    | Probe::Sites(_)
            )
        {
            bail!(msgid!("Cannot confirm core status"));
        }
        let cancelled = self.route.clone();
        self.submit(ticket,Kind::Probe,move||{
            let system;
            let (probe, route) = match probe {
                Probe::Via(path, test) => {
                    let route = match path {
                        TestPath::Auto(expected) => {
                            ensure!(port == expected, msgid!("Test route changed"));
                            checks::Route::from(port)
                        }
                        TestPath::Mihomo(expected) => {
                            let port = port.context(msgid!("Start Mihomo first"))?;
                            ensure!(expected == Some(port), msgid!("Test route changed"));
                            checks::Route::Mihomo(port)
                        }
                        TestPath::Direct => checks::Route::Direct,
                        TestPath::System => {
                            system = SystemProxy::inspect()
                                .map_err(|_| anyhow!(msgid!("Cannot inspect system proxy")))?;
                            ensure!(
                                system.manual && !system.pac && !system.auto_discovery,
                                msgid!("A manual system proxy is required")
                            );
                            checks::Route::System(&system.endpoints)
                        }
                    };
                    let probe = match test {
                        Diagnostic::Ip => Probe::Ip,
                        Diagnostic::Ai(request) => Probe::Ai(request),
                        Diagnostic::Media(name) => Probe::Media(name),
                        Diagnostic::Sites(id, sites) => {
                            ensure!(sites == state.preferences.test_sites, msgid!("Test sites changed"));
                            Probe::Sites(id)
                        }
                    };
                    (probe, route)
                }
                other => (other, checks::Route::from(port)),
            };
            let result=match probe{
                Probe::Via(..) => unreachable!("resolved above"),
                // Exercise the same route checks, result and privacy UI in
                // automation without querying a public address provider.
                #[cfg(all(debug_assertions, feature = "ui-driver"))]
                Probe::Ip if std::env::var_os("GPUI_KIT_DRIVER").is_some() => {
                    Event::Ip(checks::IpInfo {
                        ip: "192.0.2.42".into(),
                        provider: "https://geo.jetclash.invalid/ip-ui-fixture".into(),
                        country_code: "JP".into(),
                        country: "Japan".into(),
                        region: "Japan Kanto".into(),
                        city: "Tokyo".into(),
                        asn: Some(64512),
                        asn_organization: "Example Network".into(),
                        timezone: "Asia/Tokyo".into(),
                        ..Default::default()
                    })
                }
                Probe::Ip=>Event::Ip(checks::ip(route)?),
                #[cfg(all(debug_assertions, feature = "ui-driver"))]
                Probe::Ai(request) if std::env::var_os("GPUI_KIT_DRIVER").is_some() => {
                    Event::Ai(ai_fixture(request))
                }
                Probe::Ai(request) => Event::Ai(ai::check(
                    route, request, Duration::from_millis(state.preferences.timeout_ms),
                    || cancelled.load(Ordering::Acquire)
                )?),
                #[cfg(all(debug_assertions, feature = "ui-driver"))]
                Probe::Media(only) if std::env::var_os("GPUI_KIT_DRIVER").is_some() => {
                    Event::Media(media_fixture(only.as_deref()))
                }
                Probe::Media(None)=>Event::Media(checks::media(route)?),
                Probe::Media(Some(name))=>Event::Media(vec![checks::media_one(&name,route)?]),
                Probe::Sites(only)=>{
                    let prefs=&state.preferences;
                    let sites = selected_sites(&prefs.test_sites, only.as_deref())?;
                    let mut results=vec![];
                    for chunk in sites.chunks(6){
                        ensure!(!cancelled.load(Ordering::Acquire), "Request cancelled");
                        thread::scope(|scope|->Result<()>{
                            let tasks:Vec<_>=chunk.iter().map(|site|scope.spawn(move||{
                                (site.id.clone(),checks::latency(&site.url,route,prefs.timeout_ms).map_err(|err|err.to_string()))
                            })).collect();
                            for task in tasks{results.push(task.join().map_err(|_|anyhow!("Site test failed"))?);}
                            Ok(())
                        })?;
                    }
                    Event::Sites(results)
                }
                Probe::Interfaces=>Event::Interfaces(checks::interfaces()?),
                Probe::System=>{
                    let execution = if status.running { "Local core" } else { "Stopped" };
                    let text=format!("JetClash {}\n{}\nMihomo {}\nExecution mode: {}\nSystem proxy (JetClash lease active): {}  ·  Recovery needed: {}\nTUN (core report): {}\nMixed: {}  ·  Mode: {}\nProfiles: {}\nTime: {}",
                        env!("CARGO_PKG_VERSION"),checks::system_info(),status.version,execution,status.system,status.recovery,system_info_tun(&status),
                        status.mixed,state.network.mode.as_str(),state.profiles.len(),timestamp(now(),"%F %T"));
                    Event::Detail(msgid!("System information").into(),text)
                }
                Probe::HostProxy=>{
                    let settings=SystemProxy::inspect()?;
                    let text=format!("{} \nHTTP / SOCKS: {}\nPAC: {}\nWPAD: {}\n{}",settings.service,settings.manual,settings.pac,settings.auto_discovery,settings.endpoints.join("\n"));
                    Event::Detail(msgid!("System proxy").into(),text)
                }
                Probe::CoreRelease=>unreachable!("handled by check_core"),
            };
            Ok(Output::Event(result))
        })
    }
}
