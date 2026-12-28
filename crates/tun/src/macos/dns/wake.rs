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
    pub(super) waiting_for_uplink: bool,
}

impl WakeWindow {
    pub(super) fn new(previous: Option<Clocks>) -> Self {
        Self {
            previous,
            until: None,
            waiting_for_uplink: false,
        }
    }

    pub(super) fn advance(&mut self, current: Option<Clocks>) {
        self.until = current.and_then(|now| self.deadline(now));
        self.previous = current;
    }

    fn deadline(&self, now: Clocks) -> Option<Duration> {
        let old = self.previous?;
        let awake = now.uptime.checked_sub(old.uptime)?;
        let elapsed = now.before.checked_sub(old.after)?;
        let until = if !self.waiting_for_uplink && elapsed.saturating_sub(awake) >= MIN_SLEEP {
            // Charge all awake time since the last heartbeat. Sleeping again
            // during a single outage cannot postpone its deadline.
            now.before.checked_add(MAX_RECOVERY.checked_sub(awake)?)?
        } else {
            self.until?
        };
        (now.after < until).then_some(until)
    }

    // A second sleep can occur inside scutil. Check the continuous clock
    // against the original deadline again before accepting its observation.
    pub(super) fn covers_sample(&self, end: Option<Clocks>) -> bool {
        let (Some(start), Some(end), Some(until)) = (self.previous, end, self.until) else {
            return false;
        };
        end.before >= start.after && end.uptime >= start.uptime && end.after < until
    }
}
