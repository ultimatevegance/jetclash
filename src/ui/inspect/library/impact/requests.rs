//! The worker delivers evidence and completion separately. Keep the staged
//! result inside its operation so a cancelled ticket can never publish it.
use super::{Arc, AtomicBool, Download, localized};

pub(super) enum Operation {
    Read(Download),
    Apply(u64),
    Undo(u64),
}

impl Operation {
    fn ticket(&self) -> u64 {
        match self {
            Self::Read(request) => request.ticket,
            Self::Apply(id) | Self::Undo(id) => *id,
        }
    }
}

struct Pending<T> {
    operation: Operation,
    staged: Option<T>,
}

pub(super) struct Requests<T> {
    pending: Option<Pending<T>>,
    pub(super) error: Option<String>,
}

impl<T> Requests<T> {
    pub(super) fn new() -> Self {
        Self {
            pending: None,
            error: None,
        }
    }

    pub(super) fn idle(&self) -> bool {
        self.pending.is_none()
    }

    pub(super) fn ready(&self) -> bool {
        self.idle() && self.error.is_none()
    }

    pub(super) fn reading(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| matches!(p.operation, Operation::Read(_)))
    }

    pub(super) fn committing(&self) -> bool {
        !self.idle() && !self.reading()
    }

    pub(super) fn begin(&mut self, operation: Operation) {
        debug_assert!(self.idle());
        self.pending = Some(Pending {
            operation,
            staged: None,
        });
    }

    pub(super) fn enqueue(&mut self, result: anyhow::Result<u64>, cancel: Arc<AtomicBool>) {
        match result {
            Ok(ticket) => self.begin(Operation::Read(Download { ticket, cancel })),
            Err(error) => self.error = Some(localized(&error.to_string())),
        }
    }

    pub(super) fn cancel_read(&mut self) -> Option<u64> {
        if !self.reading() {
            return None;
        }
        Some(self.pending.take()?.operation.ticket())
    }

    pub(super) fn stage(&mut self, ticket: u64, value: T) {
        if let Some(p) = &mut self.pending
            && p.operation.ticket() == ticket
            && !matches!(p.operation, Operation::Undo(_))
            && p.staged.is_none()
        {
            p.staged = Some(value);
        }
    }

    pub(super) fn finish(
        &mut self,
        ticket: u64,
        outcome: &Result<(), String>,
        current: impl FnOnce(&T) -> bool,
    ) -> Option<(Operation, Option<T>)> {
        if self.pending.as_ref()?.operation.ticket() != ticket {
            return None;
        }
        let Pending { operation, staged } = self.pending.take()?;
        if let Err(reason) = outcome {
            if matches!(operation, Operation::Read(_)) {
                self.error = Some(localized(reason));
            }
            return Some((operation, None));
        }
        let result = staged.filter(current);
        if result.is_some() {
            self.error = None;
        }
        Some((operation, result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn rejected_read_hides_previous_evidence_even_when_retry_is_cancelled() {
        let mut requests = Requests::<u64>::new();
        assert!(requests.ready());
        requests.enqueue(Err(anyhow::anyhow!("queue full")), Arc::default());
        assert!(!requests.ready());
        assert_eq!(requests.error.as_deref(), Some("queue full"));
        let cancel = Arc::new(AtomicBool::new(false));
        requests.enqueue(Ok(5), cancel.clone());
        assert!(!requests.ready());
        assert_eq!(requests.cancel_read(), Some(5));
        assert!(cancel.load(Ordering::Acquire));
        assert!(!requests.ready());
        requests.enqueue(Ok(6), Arc::default());
        requests.stage(6, 71);
        assert_eq!(requests.finish(6, &Ok(()), |_| true).unwrap().1, Some(71));
        assert!(requests.ready());
    }

    #[test]
    fn cancelled_staged_read_cannot_replace_a_later_result_in_either_order() {
        for late_result_first in [false, true] {
            let mut requests = Requests::new();
            let first = Arc::new(AtomicBool::new(false));
            requests.enqueue(Ok(10), first.clone());
            let evidence = Arc::new("cancelled");
            requests.stage(10, evidence.clone());
            assert_eq!(Arc::strong_count(&evidence), 2);
            assert_eq!(requests.cancel_read(), Some(10));
            assert!(first.load(Ordering::Acquire));
            assert_eq!(Arc::strong_count(&evidence), 1);
            requests.enqueue(Ok(11), Arc::default());
            if late_result_first {
                requests.stage(10, evidence.clone());
            }
            assert!(requests.finish(10, &Ok(()), |_| true).is_none());
            if !late_result_first {
                requests.stage(10, evidence.clone());
            }
            assert!(requests.reading());
            requests.stage(11, Arc::new("fresh"));
            requests.stage(11, Arc::new("duplicate"));
            let (_, result) = requests.finish(11, &Ok(()), |_| true).unwrap();
            assert_eq!(result.as_deref(), Some(&"fresh"));
            assert!(requests.finish(11, &Ok(()), |_| true).is_none());
        }
    }

    #[test]
    fn revoked_failed_or_undone_requests_never_publish_evidence() {
        let mut requests = Requests::new();
        requests.enqueue(Ok(12), Arc::default());
        let revoked = Arc::new(AtomicBool::new(false));
        requests.stage(12, revoked.clone());
        revoked.store(true, Ordering::Release);
        let current = |flag: &Arc<AtomicBool>| !flag.load(Ordering::Acquire);
        assert!(requests.finish(12, &Ok(()), current).unwrap().1.is_none());
        requests.enqueue(Ok(13), Arc::default());
        requests.stage(13, Arc::default());
        assert!(
            requests
                .finish(13, &Err("unavailable".into()), current)
                .unwrap()
                .1
                .is_none()
        );
        assert!(!requests.ready());
        for operation in [Operation::Undo(14), Operation::Apply(15)] {
            let ticket = operation.ticket();
            requests.begin(operation);
            assert!(requests.committing());
            assert!(requests.cancel_read().is_none());
            requests.stage(ticket, Arc::default());
            let done = if ticket == 14 {
                Ok(())
            } else {
                Err("rolled back".into())
            };
            assert!(requests.finish(ticket, &done, current).unwrap().1.is_none());
        }
    }
}
