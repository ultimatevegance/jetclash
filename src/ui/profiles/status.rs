#[derive(Debug, PartialEq)]
pub(super) enum Quota {
    Unknown,
    Used(u64),
    Metered { used: u64, total: u64 },
}

impl Quota {
    pub(super) fn new(upload: u64, download: u64, total: u64) -> Self {
        let used = upload.saturating_add(download);
        match (used, total) {
            (0, 0) => Self::Unknown,
            (_, 0) => Self::Used(used),
            _ => Self::Metered { used, total },
        }
    }
}

// Keep the text truthful around the two boundaries even for very large counters.
pub(super) fn percent(used: u64, total: u64) -> String {
    let total = u128::from(total);
    let scaled = u128::from(used) * 1000;
    let tenths = (scaled + total / 2) / total;
    match tenths {
        _ if used > 0 && scaled < total => "<0.1%".into(),
        1000 if u128::from(used) < total => "99.9%".into(),
        1000 if u128::from(used) > total => ">100%".into(),
        n if n % 10 == 0 => format!("{}%", n / 10),
        n => format!("{}.{}%", n / 10, n % 10),
    }
}

#[derive(Debug, PartialEq)]
pub(super) enum Schedule {
    Manual,
    Due,
    At(u64),
}

pub(super) fn schedule(
    interval: u64,
    next: Option<u64>,
    failed: Option<u64>,
    now: u64,
) -> Schedule {
    if interval == 0 {
        return Schedule::Manual;
    }
    // Match the worker's cooldown without moving an existing later deadline forward.
    let retry = failed.map(|at| at.saturating_add(interval.min(5) * 60));
    match next.max(retry) {
        Some(at) if at > now => Schedule::At(at),
        _ => Schedule::Due,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_and_zero_usage() {
        assert_eq!(Quota::new(0, 0, 0), Quota::Unknown);
        assert_eq!(Quota::new(2, 3, 0), Quota::Used(5));
        assert_eq!(Quota::new(u64::MAX, 1, 0), Quota::Used(u64::MAX));
        assert_eq!(Quota::new(0, 0, 5), Quota::Metered { used: 0, total: 5 });
    }

    #[test]
    fn percent_does_not_round_away_overages_or_tiny_usage() {
        assert_eq!(percent(0, 5), "0%");
        assert_eq!(percent(1, u64::MAX), "<0.1%");
        assert_eq!(percent(9, 10000), "<0.1%");
        assert_eq!(percent(704 * (1u64 << 30) / 10, 200 << 30), "35.2%");
        assert_eq!(percent(1, 8), "12.5%");
        assert_eq!(percent(u64::MAX - 1, u64::MAX), "99.9%");
        assert_eq!(percent(4, 4), "100%");
        assert_eq!(percent(u64::MAX, u64::MAX - 1), ">100%");
        assert_eq!(percent(5, 4), "125%");
    }

    #[test]
    fn manual_and_automatic_retries() {
        assert_eq!(schedule(0, None, Some(80), 100), Schedule::Manual);
        assert_eq!(schedule(1, None, None, 100), Schedule::Due);
        assert_eq!(schedule(1, Some(80), Some(90), 100), Schedule::At(150));
        assert_eq!(schedule(10, Some(80), Some(90), 100), Schedule::At(390));
        assert_eq!(schedule(10, Some(500), Some(90), 100), Schedule::At(500));
        assert_eq!(schedule(10, Some(80), Some(90), 390), Schedule::Due);
    }
}
