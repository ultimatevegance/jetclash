use std::time::Duration;

const MIN_SLEEP: Duration = Duration::from_millis(500);
const MAX_RECOVERY: Duration = Duration::from_secs(90);

// Both clocks are monotonic. Only the first advances while Darwin is asleep.
// Bracket the uptime read so descheduling the reader cannot look like sleep.
#[derive(Clone, Copy)]
pub(super) struct Clocks {
    pub(super) before: Duration,
    pub(super) uptime: Duration,
    pub(super) after: Duration,
}

impl Clocks {
    pub(super) fn read() -> Option<Self> {
        let before = read(libc::CLOCK_MONOTONIC_RAW)?;
        let uptime = read(libc::CLOCK_UPTIME_RAW)?;
        let after = read(libc::CLOCK_MONOTONIC_RAW)?;
        (after >= before).then_some(Self {
            before,
            uptime,
            after,
        })
    }
}

fn read(id: libc::clockid_t) -> Option<Duration> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the system clock writes to a valid, exclusively borrowed timespec.
    if unsafe { libc::clock_gettime(id, &mut time) } != 0 {
        return None;
    }
    Some(Duration::new(
        time.tv_sec.try_into().ok()?,
        time.tv_nsec.try_into().ok()?,
    ))
}

pub(super) struct WakeWindow {
    previous: Option<Clocks>,
    until: Option<Duration>,
}

impl WakeWindow {
    pub(super) fn new(previous: Option<Clocks>) -> Self {
        Self {
            previous,
            until: None,
        }
    }

    pub(super) fn advance(&mut self, current: Option<Clocks>) -> Option<()> {
        let old = std::mem::replace(&mut self.previous, current)?;
        let now = current?;
        let awake = now.uptime.checked_sub(old.uptime)?;
        let elapsed = now.before.checked_sub(old.after)?;
        if self.until.is_none() && elapsed.saturating_sub(awake) >= MIN_SLEEP {
            // Charge all awake time since the last heartbeat. Sleeping again
            // during a single outage cannot postpone its deadline.
            self.until = Some((now.before - awake).checked_add(MAX_RECOVERY)?);
        }
        Some(())
    }

    pub(super) fn recovered(&mut self) {
        self.until = None;
    }

    // An awake outage starts at the first tunnel-only probe. Include the
    // entire scutil read, even if the machine sleeps while it is running.
    pub(super) fn covers_sample(&mut self, end: Option<Clocks>) -> bool {
        let (Some(start), Some(end)) = (self.previous, end) else {
            return false;
        };
        let until = *self
            .until
            .get_or_insert_with(|| start.before.saturating_add(MAX_RECOVERY));
        end.before >= start.after && end.uptime >= start.uptime && end.after < until
    }
}
