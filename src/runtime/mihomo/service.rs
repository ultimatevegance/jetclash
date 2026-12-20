//! Reconfigure only a service generation that we already own. A lost reply
//! must never turn a settings edit into another exclusive start.
use super::*;

const STOP_FIRST: &str = "请先停止独占服务 · Stop the exclusive service before reconfiguring";

pub(super) fn check_start_identity(observed: bool, health: Health) -> Result<()> {
    // The first Running observation establishes the PID. A later change,
    // including recovery while the controller was warming up, needs a new
    // authorization. Never trust counts alone on the replacement process.
    ensure!(!observed || health != Health::Changed, STOP_FIRST);
    Ok(())
}

fn compatible(old: &Plan, new: &Plan) -> bool {
    old.service
        && new.service
        && old.bin == new.bin
        && old.engine == Engine::Bundled
        && new.engine == Engine::Bundled
        && old.dir == new.dir
        && old.endpoints.controller == new.endpoints.controller
        && old.endpoints.secret == new.endpoints.secret
        && old.dns.is_none()
        && new.dns.is_none()
        && old.ports().eq(new.ports())
        && can_reload(&old.net, &new.net)
}

enum Applied {
    Loaded,
    Declined,
    Unchanged(anyhow::Error),
}

fn needs_restage(plan: &Plan, status: &crate::controller::LiveConfig) -> bool {
    // The service watchdog has a separate copy of each provider. Counts alone
    // cannot prove its contents. Runtime PATCHes can also postdate that copy.
    plan.rules.has_providers()
        || Mode::parse(&status.mode) != Some(plan.net.mode)
        || !status.log_level.eq_ignore_ascii_case(&plan.net.log_level)
}

fn recover_plan(plan: &Plan, stage: impl FnOnce(&Plan) -> Result<Applied>) -> Result<()> {
    plan.rules.ensure_files()?;
    match stage(plan)? {
        Applied::Loaded => Ok(()),
        Applied::Declined => bail!(STOP_FIRST),
        Applied::Unchanged(error) => Err(error),
    }
}

pub(super) enum Outcome {
    Committed,
    Restored(anyhow::Error),
    Rejected(anyhow::Error),
    Uncertain(anyhow::Error),
}

/// A lightweight PATCH/PUT and its readback share a single verified process.
/// A failed disk commit may roll back only on that exact same process.
pub(super) fn change_route(
    confirm: impl Fn() -> Result<()>,
    apply: impl FnOnce() -> Result<()>,
    save: impl FnOnce() -> Result<()>,
    rollback: impl FnOnce() -> Result<()>,
) -> Outcome {
    if let Err(error) = confirm() {
        return Outcome::Rejected(error);
    }
    let result = apply();
    if let Err(error) = confirm() {
        return Outcome::Uncertain(error);
    }
    match result.and_then(|()| save()) {
        Ok(()) => Outcome::Committed,
        Err(error) => match with_confirmed_core(confirm, rollback) {
            Ok(()) => Outcome::Restored(error),
            Err(recovery) => Outcome::Uncertain(
                error.context(format!("恢复先前配置失败 · Recovery failed: {recovery:#}")),
            ),
        },
    }
}

fn with_confirmed_core<T>(
    confirm: impl Fn() -> Result<()>,
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    confirm()?;
    let value = operation()?;
    confirm()?;
    Ok(value)
}

fn restore_verified(
    replay: Replay,
    confirm: impl Fn() -> Result<()>,
    restore: impl FnOnce() -> Result<()>,
    verify: impl FnOnce() -> Result<()>,
) -> Result<()> {
    with_confirmed_core(confirm, || {
        restore()?;
        // A profile can lose members. Rule changes and rollback must preserve
        // the entire route, including the absence of automatic group pins.
        if matches!(replay, Replay::Exact) {
            verify()?;
        }
        Ok(())
    })
}

fn change(
    previous: &Plan,
    next: &Plan,
    replay: Replay,
    mut apply: impl FnMut(&Plan, Replay) -> Result<Applied>,
    commit: impl FnOnce() -> Result<()>,
) -> Outcome {
    let failed = match apply(next, replay) {
        Ok(Applied::Unchanged(error)) => return Outcome::Rejected(error),
        Ok(Applied::Declined) => return Outcome::Rejected(anyhow::anyhow!(STOP_FIRST)),
        Ok(Applied::Loaded) => match commit() {
            Ok(()) => return Outcome::Committed,
            Err(error) => error,
        },
        Err(error) => error,
    };
    // An ambiguous transport failure may have committed the new config to
    // the service watchdog even if the running core still uses the old one.
    match apply(previous, Replay::Exact) {
        Ok(Applied::Loaded) => {
            Outcome::Restored(failed.context("已保留先前配置 · Previous configuration restored"))
        }
        Ok(Applied::Unchanged(error)) | Err(error) => Outcome::Uncertain(
            failed.context(format!("恢复先前配置失败 · Recovery failed: {error:#}")),
        ),
        Ok(Applied::Declined) => Outcome::Uncertain(failed),
    }
}

impl Control {
    fn reconcile(
        &mut self,
        observation: Result<Health>,
        verify: impl FnOnce() -> Result<()>,
    ) -> Result<Health> {
        if matches!(observation, Ok(Health::Gone)) {
            return Ok(Health::Gone);
        }
        ensure!(*self != Self::StopOnly, STOP_FIRST);
        if *self == Self::Ready && matches!(observation, Ok(Health::Running)) {
            return Ok(Health::Running);
        }
        *self = Self::Recheck;
        observation?;
        verify()?;
        *self = Self::Ready;
        Ok(Health::Changed)
    }
}

fn cleanup_failure(
    error: anyhow::Error,
    confirmed: bool,
    stop: impl FnOnce() -> Result<()>,
) -> anyhow::Error {
    if confirmed && stop().is_ok() {
        return error.context("已停止独占服务 · Exclusive service stopped.");
    }
    error.context(
        "独占服务状态未知，请手动停止内核 · Service status unknown. Stop the core manually.",
    )
}

impl Live {
    pub(super) fn check_service(
        &mut self,
        observation: Result<Health>,
        allow_recovery: bool,
    ) -> Result<Health> {
        let mut control = self.control;
        let result = control.reconcile(observation, || {
            ensure!(
                allow_recovery,
                "Service changed; wait for verification and retry"
            );
            let Process::Service(session) = &self.process else {
                bail!("Missing service session");
            };
            ensure!(
                self.api.version()? == self.version,
                "Service version changed"
            );
            session.confirm_core()?;
            let status = self.api.config()?;
            if needs_restage(&self.plan, &status) {
                let previous = self.plan.clone();
                return recover_plan(&previous, |plan| self.stage_verified(plan, Replay::Profile));
            }
            self.verify_config(&self.plan, &status)?;
            with_confirmed_core(
                || session.confirm_core(),
                || self.plan.apply_selections(&self.api),
            )
        });
        self.control = control;
        match &result {
            Ok(Health::Changed) => {
                self.tun = Some(self.plan.net.tun);
                self.instance = Uuid::new_v4();
            }
            Err(_) => self.tun = None,
            _ => (),
        }
        result
    }

    fn stage(&mut self, plan: &Plan, replay: Replay) -> Result<Applied> {
        if let Err(error) = plan.rules.ensure_files() {
            return Ok(Applied::Unchanged(error));
        }
        self.stage_verified(plan, replay)
    }

    fn stage_verified(&mut self, plan: &Plan, replay: Replay) -> Result<Applied> {
        use jetclash_service::Stage;
        let Process::Service(session) = &self.process else {
            return Ok(Applied::Unchanged(anyhow::anyhow!(
                "Missing service session"
            )));
        };
        let path = match session.stage(&plan.document())? {
            Stage::Unchanged(error) => {
                // The pre-dispatch failure may itself be a lost status read.
                self.control = Control::Recheck;
                self.tun = None;
                return Ok(Applied::Unchanged(error));
            }
            Stage::Declined => return Ok(Applied::Declined),
            Stage::Staged(path) => path,
        };
        session.confirm_core()?;
        self.api.reload_staged(&path)?;
        self.verify(plan)?;
        restore_verified(
            replay,
            || session.confirm_core(),
            || plan.apply_selections(&self.api),
            || plan.verify_route(&self.api),
        )?;
        self.tun = Some(plan.net.tun);
        Ok(Applied::Loaded)
    }
}

impl Mihomo {
    // Failed startup and ambiguous rollback both own a proof. Only clean up
    // automatically if the exact observed core is still running.
    pub(super) fn failed_service(&mut self, error: anyhow::Error) -> anyhow::Error {
        let Some(live) = self.live.as_mut() else {
            return error;
        };
        live.control.quarantine(&mut live.tun);
        let confirmed = matches!(&live.process, Process::Service(s) if s.confirm_core().is_ok());
        let restored = self.restore_lease();
        let error = cleanup_failure(error, confirmed, || self.finish_stop(Ok(()), Process::stop));
        match restored {
            Ok(()) => error,
            Err(proxy) => error.context(format!("System proxy restore failed: {proxy:#}")),
        }
    }

    pub(crate) fn set_service_tun(&mut self, state: &State, enabled: bool) -> Result<()> {
        let mut session = state.clone();
        session.network.tun = enabled;
        self.apply_service(&session, None, || Ok(()), || Ok(()))
    }

    pub(super) fn apply_service(
        &mut self,
        state: &State,
        approval: Option<&crate::rules::Approval>,
        before_change: impl FnOnce() -> Result<()>,
        commit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.check_lease()?;
        self.check_alive()?;
        let live = self.live.as_mut().context("Missing live core")?;
        let mut previous = live.plan.clone();
        ensure!(
            previous.service && live.control == Control::Ready,
            STOP_FIRST
        );
        let mut next = Plan::build(
            &self.root,
            state,
            state.active(),
            Some(&previous),
            true,
            None,
            approval,
        )?;
        ensure!(compatible(&previous, &next), STOP_FIRST);
        next.validate()?;
        let Process::Service(session) = &live.process else {
            bail!("Missing service session");
        };
        with_confirmed_core(
            || session.confirm_core(),
            || previous.capture_route(&live.api),
        )
        .inspect_err(|_| {
            live.control = Control::Recheck;
            live.tun = None;
        })?;
        let replay = Replay::for_change(approval);
        if matches!(replay, Replay::Exact) {
            next.inherit_route(&previous);
        }
        before_change()?;
        match change(
            &previous,
            &next,
            replay,
            |plan, replay| live.stage(plan, replay),
            commit,
        ) {
            Outcome::Committed => {
                live.plan = next;
                Ok(())
            }
            Outcome::Restored(error) => {
                live.plan = previous;
                Err(error)
            }
            Outcome::Rejected(error) => Err(error),
            Outcome::Uncertain(error) => Err(self.failed_service(error)),
        }
    }
}

#[cfg(test)]
mod selection_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Plan, Plan) {
        let mut old = super::super::tests::plan();
        old.service = true;
        let mut new = old.clone();
        new.net.tun = true;
        (old, new)
    }

    #[test]
    fn watchdog_replays_only_the_saved_plan_after_runtime_patches() -> Result<()> {
        let (mut plan, _) = pair();
        let mut status = crate::controller::LiveConfig {
            mixed_port: plan.endpoints.mixed,
            mode: "rule".into(),
            allow_lan: plan.net.allow_lan,
            log_level: "info".into(),
            tun: serde_json::json!({"enable": false}),
        };
        assert!(!needs_restage(&plan, &status));
        plan.net.mode = Mode::Global;
        assert!(needs_restage(&plan, &status));
        status.mode = "Global".into();
        assert!(!needs_restage(&plan, &status));
        plan.net.log_level = "warning".into();
        assert!(needs_restage(&plan, &status));
        recover_plan(&plan, |previous| {
            assert!(
                previous
                    .document()
                    .starts_with("mode: global\nlog-level: warning\n")
            );
            Ok(Applied::Loaded)
        })?;
        status.log_level = "warning".into();
        assert!(!needs_restage(&plan, &status));
        Ok(())
    }

    #[test]
    fn watchdog_must_replace_equal_count_provider_copies_before_reopening_control() -> Result<()> {
        use crate::rules::{Binding, RulePlan, inject};
        use serde_json::json;

        let dir = tempfile::tempdir()?;
        let body = "one.example\ntwo.example\n";
        let wrong = "bad.example\ntwo.example\n";
        let binding: Binding = serde_json::from_value(json!({
            "snapshot": {
                "source":"github", "body":body, "downloaded":1,
                "sha256":jetclash_updates::digest(body.as_bytes())
            },
            "enabled":true, "target":"REJECT", "placement":"first"
        }))?;
        let mut config = json!({"rules":["MATCH,DIRECT"]});
        let rows = [binding];
        inject(config.as_object_mut().unwrap(), &rows)?;
        let path = &config["rule-providers"][rows[0].snapshot.provider()]["path"];
        let local = dir.path().join(path.as_str().unwrap());
        let copy = dir.path().join("watchdog.list");
        let (mut plan, _) = pair();
        plan.rules = RulePlan::prepare(dir.path(), &rows, None, &config)?;
        assert!(plan.rules.has_providers());
        fs::write(&local, wrong)?;
        fs::write(&copy, wrong)?;
        let mut control = Control::Ready;
        for outcome in [
            Ok(Applied::Declined),
            Ok(Applied::Unchanged(anyhow::anyhow!("not dispatched"))),
            Err(anyhow::anyhow!("lost reply")),
        ] {
            assert!(
                control
                    .reconcile(Ok(Health::Changed), || { recover_plan(&plan, |_| outcome) })
                    .is_err()
            );
            assert_eq!(control, Control::Recheck);
        }
        assert_eq!(fs::read_to_string(&copy)?, wrong);
        fs::write(&local, wrong)?;
        let recovered = control.reconcile(Ok(Health::Running), || {
            recover_plan(&plan, |_| {
                fs::copy(&local, &copy)?;
                ensure!(
                    fs::read_to_string(&copy)? == body,
                    "same-count provider changed"
                );
                Ok(Applied::Loaded)
            })
        })?;
        assert_eq!(recovered, Health::Changed);
        assert_eq!(control, Control::Ready);
        fs::remove_file(&local)?;
        fs::create_dir(&local)?;
        assert!(
            control
                .reconcile(Ok(Health::Changed), || {
                    recover_plan(&plan, |_| panic!("invalid snapshot reached the service"))
                })
                .is_err()
        );
        assert_eq!(control, Control::Recheck);
        Ok(())
    }

    #[test]
    fn startup_binds_the_first_observed_process_while_controller_warms_up() {
        assert!(check_start_identity(false, Health::Changed).is_ok());
        assert!(check_start_identity(true, Health::Running).is_ok());
        assert!(check_start_identity(true, Health::Changed).is_err());
    }

    #[test]
    fn recovery_requires_a_fresh_verified_controller_and_stable_core() -> Result<()> {
        let mut control = Control::Ready;
        assert_eq!(
            control.reconcile(Ok(Health::Running), || panic!())?,
            Health::Running
        );
        assert!(
            control
                .reconcile(Err(anyhow::anyhow!("recovering")), || panic!())
                .is_err()
        );
        assert_eq!(control, Control::Recheck);
        for reason in [
            "command before poll",
            "controller",
            "TUN",
            "rules",
            "core changed",
        ] {
            assert!(
                control
                    .reconcile(Ok(Health::Running), || bail!("{reason}"))
                    .is_err()
            );
            assert_eq!(control, Control::Recheck);
        }
        assert_eq!(
            control.reconcile(Ok(Health::Running), || Ok(()))?,
            Health::Changed
        );
        assert_eq!(control, Control::Ready);
        // A restart can also complete between two successful polls.
        assert!(
            control
                .reconcile(Ok(Health::Changed), || bail!("new PID"))
                .is_err()
        );
        assert_eq!(control, Control::Recheck);
        assert_eq!(
            control.reconcile(Ok(Health::Gone), || panic!())?,
            Health::Gone
        );
        Ok(())
    }

    #[test]
    fn failed_start_or_rollback_cannot_reopen_control_on_liveness() {
        for initial in [Control::Recheck, Control::Ready] {
            let mut control = initial;
            let mut tun = Some(true);
            control.quarantine(&mut tun);
            assert_eq!(tun, None);
            for observation in [
                Ok(Health::Running),
                Ok(Health::Changed),
                Err(anyhow::anyhow!("lost")),
            ] {
                assert!(
                    control
                        .reconcile(observation, || panic!("must not verify"))
                        .is_err()
                );
                assert_eq!(control, Control::StopOnly);
            }
            assert_eq!(
                control.reconcile(Ok(Health::Gone), || panic!()).unwrap(),
                Health::Gone
            );
        }
    }

    #[test]
    fn cleanup_requires_stable_ownership_and_confirmed_stop() {
        let failure = || anyhow::anyhow!("startup failed");
        let unknown = cleanup_failure(failure(), false, || panic!("must not stop"));
        assert!(unknown.to_string().contains("unknown"));
        let mut attempts = 0;
        let failed = cleanup_failure(failure(), true, || {
            attempts += 1;
            bail!("no reply")
        });
        assert_eq!(attempts, 1);
        assert!(failed.to_string().contains("unknown"));
        assert!(
            cleanup_failure(failure(), true, || Ok(()))
                .to_string()
                .contains("stopped")
        );
    }

    #[test]
    fn pre_dispatch_errors_never_restage_or_commit() {
        let (old, new) = pair();
        let result = change(
            &old,
            &new,
            Replay::Profile,
            |plan, _| {
                assert!(plan.net.tun, "unexpected rollback");
                Ok(Applied::Unchanged(anyhow::anyhow!("asset validation")))
            },
            || panic!("must not commit"),
        );
        assert!(matches!(result, Outcome::Rejected(_)));
        let result = change(
            &old,
            &new,
            Replay::Profile,
            |plan, _| {
                if plan.net.tun {
                    bail!("lost stage reply")
                }
                Ok(Applied::Unchanged(anyhow::anyhow!("lost ownership")))
            },
            || panic!("must not commit"),
        );
        assert!(matches!(result, Outcome::Uncertain(_)));
    }

    #[test]
    fn service_reconfiguration_keeps_the_same_controller_and_listeners() {
        let (old, mut new) = pair();
        assert!(compatible(&old, &new));
        new.net.dns_enabled = true;
        assert!(compatible(&old, &new));
        let doc = serde_json::json!({"dns": {"enable": true, "listen": "127.0.0.1:5353"}});
        new.dns = dns::Listener::from_config(doc.as_object().unwrap()).unwrap();
        assert!(new.dns.is_some());
        assert!(!compatible(&old, &new));
        new.dns = None;
        new.endpoints.secret = "changed".into();
        assert!(!compatible(&old, &new));
        new.endpoints.secret.clear();
        new.net.http_port = Some(8888);
        assert!(!compatible(&old, &new));
        new.net.http_port = None;
        new.net.allow_lan = true;
        assert!(!compatible(&old, &new));
    }

    #[test]
    fn refusal_never_restarts_or_retries_a_service() {
        let (old, new) = pair();
        let mut attempts = 0;
        let result = change(
            &old,
            &new,
            Replay::Profile,
            |_, _| {
                attempts += 1;
                Ok(Applied::Declined)
            },
            || panic!("must not save"),
        );
        assert!(matches!(result, Outcome::Rejected(_)));
        assert_eq!(attempts, 1);
    }

    #[test]
    fn failed_activation_or_save_restages_previous_generation_once() {
        let (old, new) = pair();
        for fail_apply in [false, true] {
            let mut calls = Vec::new();
            let result = change(
                &old,
                &new,
                Replay::Profile,
                |p, _| {
                    calls.push(p.net.tun);
                    ensure!(!(p.net.tun && fail_apply), "unverified");
                    Ok(Applied::Loaded)
                },
                || {
                    assert!(!fail_apply);
                    bail!("disk full")
                },
            );
            assert!(matches!(result, Outcome::Restored(_)));
            assert_eq!(calls, [true, false]);
        }
        let result = change(
            &old,
            &new,
            Replay::Profile,
            |_, _| bail!("no reply"),
            || panic!(),
        );
        assert!(matches!(result, Outcome::Uncertain(_)));
    }
}
