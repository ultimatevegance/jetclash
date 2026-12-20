//! Rule experiments are scoped to a single immutable proposal, live route
//! generation and editor. The worker never retains connection evidence.
use super::*;
use crate::{
    controller::Controller,
    rules::{
        self, Approval, Binding, Layout, Placement,
        impact::{Baseline, Observation},
    },
};
use jiff::Timestamp;

#[cfg(test)]
mod tests;

const STALE: &str = "路由已更改，请重新比较 · Routing changed. Compare again.";
const READ_FAILED: &str = "无法核验连接快照 · Could not verify the connection snapshot";
const RULE_MODE: &str = "请先切换到规则模式 · Switch to Rule mode first";

/// The only permitted edit is replacing, reordering or enabling one list.
/// Retain the approved order on both sides, including disabled snapshots.
pub struct RuleChange {
    original: Arc<State>,
    instance: Uuid,
    rows: Vec<Binding>,
    index: usize,
    before_match: usize,
    approve: Approval,
    undo: Approval,
}

impl RuleChange {
    /// A new download timestamp or a different position relative to a
    /// disabled row does not constitute a routing change.
    pub fn changes(state: &State, rows: &[Binding]) -> bool {
        fn effective(
            rows: &[Binding],
            placement: rules::Placement,
        ) -> impl Iterator<Item = (&str, &str, &str)> {
            rows.iter()
                .filter(move |row| row.enabled && row.placement == placement)
                .map(|row| (row.source().id, row.snapshot.sha256(), row.target.as_str()))
        }
        [rules::Placement::First, rules::Placement::BeforeMatch]
            .into_iter()
            .any(|place| effective(&state.active().rule_library, place).ne(effective(rows, place)))
    }

    pub fn new(
        original: Arc<State>,
        instance: Uuid,
        rows: Vec<Binding>,
        id: &str,
        layout: &Layout,
    ) -> Result<Self> {
        rules::validate(&rows)?;
        ensure!(
            Self::changes(&original, &rows),
            "规则集未更改 · Rule list unchanged"
        );
        let existing = &original.active().rule_library;
        let index = rows
            .iter()
            .position(|b| b.enabled && b.source().id == id)
            .context(STALE)?;
        ensure!(
            layout.groups.contains(&rows[index].target)
                && !layout.conflicts.contains(id)
                && rows
                    .iter()
                    .filter(|b| b.source().id != id)
                    .eq(existing.iter().filter(|b| b.source().id != id)),
            STALE
        );
        Ok(Self {
            approve: layout.review(&rows, id),
            undo: layout.review(existing, id),
            original,
            instance,
            rows,
            index,
            before_match: layout.before_match,
        })
    }

    pub fn candidate(&self) -> &Binding {
        &self.rows[self.index]
    }

    pub fn matches(&self, rows: &[Binding]) -> bool {
        self.rows == rows
    }

    pub fn previous(&self) -> Option<&Binding> {
        self.original
            .active()
            .rule_library
            .iter()
            .find(|b| b.source().id == self.candidate().source().id)
    }

    pub fn current(&self, state: &State, status: &CoreStatus) -> bool {
        Some(self.instance) == status.instance
            && status.usable_port().is_some()
            && same_route(&self.original, state)
    }
}

fn same_route(expected: &State, current: &State) -> bool {
    rules::same_context(expected, current)
        && expected.active().selected == current.active().selected
}

struct Applied {
    state: Arc<State>,
    instance: Option<Uuid>,
    time: Timestamp,
}

pub struct RuleImpact {
    change: Arc<RuleChange>,
    route: Arc<AtomicBool>,
    baseline: Arc<Baseline>,
    applied: Option<Arc<Applied>>,
    observed: Option<(Timestamp, Vec<Observation>)>,
}

impl RuleImpact {
    pub fn change(&self) -> &RuleChange {
        &self.change
    }

    pub fn baseline(&self) -> &Baseline {
        &self.baseline
    }

    pub fn applied_at(&self) -> Option<Timestamp> {
        self.applied.as_ref().map(|a| a.time)
    }

    pub fn observations(&self) -> Option<(Timestamp, &[Observation])> {
        self.observed
            .as_ref()
            .map(|(time, rows)| (*time, rows.as_slice()))
    }

    pub fn current(&self, state: &State, core: &CoreStatus) -> bool {
        if self.route.load(Ordering::Acquire) {
            return false;
        }
        match &self.applied {
            None => self.change.current(state, core),
            Some(applied) => {
                core.usable_port().is_some()
                    && applied.instance.is_some()
                    && applied.instance == core.instance
                    && same_route(&applied.state, state)
            }
        }
    }
}

fn check_config(api: &Controller, port: u16, cancelled: &dyn Fn() -> bool) -> Result<()> {
    ensure!(!cancelled(), "操作已取消 · Cancelled");
    let config = api.config().map_err(|_| anyhow!(READ_FAILED))?;
    ensure!(config.mixed_port == port, STALE);
    ensure!(Mode::parse(&config.mode) == Some(Mode::Rule), RULE_MODE);
    Ok(())
}

fn check_rules(
    api: &Controller,
    rows: &[Binding],
    before_match: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<()> {
    ensure!(!cancelled(), "操作已取消 · Cancelled");
    let actual = api.rule_counts().map_err(|_| anyhow!(READ_FAILED))?;
    let expected = rows.iter().filter(|b| b.enabled);
    ensure!(
        actual.keys().filter(|k| rules::managed(k)).count() == expected.clone().count()
            && expected
                .clone()
                .all(|b| { actual.get(&b.snapshot.provider()) == Some(&b.snapshot.count()) }),
        STALE
    );
    // Even a first install must reject an unexpected managed line. Compare
    // absolute indices in injection order, ignoring unrelated user payloads.
    ensure!(!cancelled(), "操作已取消 · Cancelled");
    let live = api.managed_rules().map_err(|_| anyhow!(READ_FAILED))?;
    let first = expected.clone().filter(|b| b.placement == Placement::First);
    let end = expected.filter(|b| b.placement == Placement::BeforeMatch);
    let planned = first.chain(end).enumerate().map(|(i, b)| {
        let index = match b.placement {
            Placement::First => i,
            Placement::BeforeMatch => before_match + i,
        };
        (index, b.snapshot.provider(), b.target.clone())
    });
    let observed = live.into_iter().map(|(i, r)| (i, r.payload, r.target));
    ensure!(observed.eq(planned), STALE);
    Ok(())
}

// Finish with the cheap mode/port check: streaming a large /rules response
// can take long enough for a dashboard to switch routing modes.
fn verify_live(
    api: &Controller,
    port: u16,
    state: &State,
    before_match: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<()> {
    check_rules(api, &state.active().rule_library, before_match, cancelled)?;
    check_config(api, port, cancelled)
}

// These authenticated samples bracket the tracker read. They cannot make
// separate controller requests atomic or attest to all user-authored rules.
fn read(
    api: &Controller,
    port: u16,
    state: &State,
    before_match: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<(Vec<crate::controller::impact::Tracker>, Timestamp)> {
    check_config(api, port, cancelled)?;
    check_rules(api, &state.active().rule_library, before_match, cancelled)?;
    ensure!(!cancelled(), "操作已取消 · Cancelled");
    let rows = api.rule_trackers()?;
    let captured = Timestamp::now();
    verify_live(api, port, state, before_match, cancelled)?;
    ensure!(!cancelled(), "操作已取消 · Cancelled");
    Ok((rows, captured))
}

impl Worker {
    pub(super) fn revoke_impact(&mut self) {
        let expired = std::mem::take(&mut self.impact_epoch);
        expired.store(true, Ordering::Release);
        // Avoid idle events when no job or view holds an experiment.
        if Arc::strong_count(&expired) > 1 {
            self.emit(Event::ImpactExpired);
        }
    }

    pub(super) fn preview_impact(
        &mut self,
        ticket: u64,
        change: Arc<RuleChange>,
        cancel: Arc<AtomicBool>,
    ) -> Result<Dispatch> {
        self.runtime.check_alive()?;
        let status = self.runtime.status();
        ensure!(
            self.pending_mutations == 0,
            "正在更新路由数据，请稍后重试 · Routing data is updating. Try again later."
        );
        ensure!(change.current(&self.state, &status), STALE);
        ensure!(self.state.network.mode == Mode::Rule, RULE_MODE);
        let route = self.impact_epoch.clone();
        let api = self.runtime.api()?.clone();
        self.submit_cancellable(ticket, Kind::Impact, move |stale| {
            let stopped = || stale() || cancel.load(Ordering::Acquire);
            let (rows, time) = read(
                &api,
                status.mixed,
                &change.original,
                change.before_match,
                &stopped,
            )?;
            let baseline = Baseline::try_capture(
                rows,
                change.previous(),
                &change.candidate().snapshot,
                time,
                &stopped,
            )
            .context("操作已取消 · Cancelled")?;
            ensure!(!stopped(), "操作已取消 · Cancelled");
            let result = RuleImpact {
                change,
                route,
                baseline: Arc::new(baseline),
                applied: None,
                observed: None,
            };
            Ok(Output::Event(Event::RuleImpact(ticket, Arc::new(result))))
        })
    }

    fn verify_impact(&mut self, impact: &RuleImpact) -> Result<()> {
        self.runtime.check_alive()?;
        ensure!(
            self.pending_mutations == 0
                && Arc::ptr_eq(&impact.route, &self.impact_epoch)
                && impact.current(&self.state, &self.runtime.status()),
            STALE
        );
        Ok(())
    }

    pub(super) fn apply_impact(
        &mut self,
        ticket: u64,
        impact: &RuleImpact,
        undo: bool,
    ) -> Result<()> {
        self.verify_impact(impact)?;
        ensure!(impact.applied.is_some() == undo, STALE);
        let change = impact.change();
        let (bindings, approval) = if undo {
            (&change.original.active().rule_library, &change.undo)
        } else {
            (&change.rows, &change.approve)
        };
        let mut next = (*self.state).clone();
        next.profile_mut(next.active)?
            .rule_library
            .clone_from(bindings);
        let api = self.runtime.api()?.clone();
        let port = self.runtime.status().mixed;
        let current = self.state.clone();
        // Core validation can take seconds. Sample the previous route after
        // that preflight and before consuming a backup or mutating the core.
        let mut lost_route = false;
        let result = self.commit_guarded(
            next,
            true,
            Change::Protected,
            Some(approval),
            || {
                verify_live(&api, port, &current, change.before_match, &|| false)
                    .inspect_err(|_| lost_route = true)
            },
            || check_config(&api, port, &|| false),
        );
        // An independent controller may have changed the route. Rejecting
        // before the first mutation skips the ordinary reload invalidation.
        if lost_route {
            self.revoke_impact();
        }
        result?;
        // Publish a new capability only once activation, persistence and route
        // invalidation have all succeeded. Never carry a pre-commit clock over.
        if !undo {
            let result = RuleImpact {
                change: impact.change.clone(),
                route: self.impact_epoch.clone(),
                baseline: impact.baseline.clone(),
                applied: Some(Arc::new(Applied {
                    state: self.state.clone(),
                    instance: self.runtime.status().instance,
                    time: Timestamp::now(),
                })),
                observed: None,
            };
            self.emit(Event::RuleImpact(ticket, Arc::new(result)));
        } else {
            self.emit(Event::Notice(
                "已撤销本次规则变更 · Rule change undone".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn check_impact(
        &mut self,
        ticket: u64,
        impact: Arc<RuleImpact>,
        cancel: Arc<AtomicBool>,
    ) -> Result<Dispatch> {
        self.verify_impact(&impact)?;
        let applied = impact.applied.clone().context(STALE)?;
        let api = self.runtime.api()?.clone();
        let port = self.runtime.status().mixed;
        self.submit_cancellable(ticket, Kind::Impact, move |stale| {
            let stopped = || stale() || cancel.load(Ordering::Acquire);
            let (rows, time) = read(
                &api,
                port,
                &applied.state,
                impact.change.before_match,
                &stopped,
            )?;
            ensure!(
                time >= applied.time && applied.time >= impact.baseline.captured,
                READ_FAILED
            );
            let observations = impact.baseline.compare(rows, applied.time, time);
            ensure!(!stopped(), "操作已取消 · Cancelled");
            let result = RuleImpact {
                change: impact.change.clone(),
                route: impact.route.clone(),
                baseline: impact.baseline.clone(),
                applied: Some(applied),
                observed: Some((time, observations)),
            };
            Ok(Output::Event(Event::RuleImpact(ticket, Arc::new(result))))
        })
    }
}
