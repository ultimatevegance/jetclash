//! After a successful private control, SCM may still report the old running
//! state. Observe only that transition; the caller separately requires STOPPED.
use anyhow::{Result, ensure};

pub(super) fn await_departure(
    pid: u32,
    mut running: impl FnMut() -> Result<Option<u32>>,
    mut wait: impl FnMut() -> bool,
) -> Result<()> {
    while let Some(current) = running()? {
        ensure!(current == pid && wait());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maintenance_allows_delayed_status_publication() -> Result<()> {
        let mut states = [Some(42), Some(42), None].into_iter();
        let mut ticks = 0;
        await_departure(
            42,
            || Ok(states.next().unwrap()),
            || {
                ticks += 1;
                ticks <= 2
            },
        )?;
        assert_eq!(ticks, 2);
        await_departure(42, || Ok(None), || panic!("already transitioned"))
    }

    #[test]
    fn maintenance_rejects_replacement_timeout_and_query_failure() {
        assert!(await_departure(42, || Ok(Some(43)), || panic!("different process")).is_err());
        assert!(await_departure(42, || Ok(Some(42)), || false).is_err());
        assert!(await_departure(42, || anyhow::bail!("query"), || panic!("query failed")).is_err());
    }
}
