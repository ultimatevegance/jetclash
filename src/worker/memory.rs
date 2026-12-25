use super::*;
use crate::controller::Controller;

const INTERVAL: Duration = Duration::from_secs(5);
// Allow for the slowest live interval (10s) and a delayed refresh.
const MAX_AGE: Duration = Duration::from_secs(15);

#[derive(Default)]
pub(super) struct Fallback {
    reader: Option<async_channel::Sender<Job>>,
    pending: Option<async_channel::Receiver<(Instant, u64)>>,
    last_attempt: Option<Instant>,
    cached: Option<(Instant, u64)>,
}

impl Fallback {
    pub(super) fn clear(&mut self) {
        // Dropping the receiver revokes even a completed but unread sample.
        // Keep the throttle across rapid navigation and route changes.
        self.pending = None;
        self.cached = None;
    }

    pub(super) fn sample(
        &mut self,
        live: &mut Connections,
        api: &Controller,
        stopped: &Arc<AtomicBool>,
    ) {
        if live.memory.is_some_and(|bytes| bytes > 0) {
            self.clear();
            return;
        }
        if let Some(rx) = &self.pending {
            match rx.try_recv() {
                Ok(sample) => {
                    self.cached = Some(sample);
                    self.pending = None;
                }
                Err(async_channel::TryRecvError::Closed) => self.pending = None,
                Err(async_channel::TryRecvError::Empty) => {}
            }
        }
        if let Some((at, bytes)) = self.cached
            && at.elapsed() < MAX_AGE
        {
            live.memory = Some(bytes);
        }
        if self.pending.is_some() || self.last_attempt.is_some_and(|t| t.elapsed() < INTERVAL) {
            return;
        }
        self.last_attempt = Some(Instant::now());
        // Streaming reads can last several traffic intervals. Never borrow
        // a monitor thread or wait for a result on the control thread.
        if self.reader.is_none() {
            self.reader = pool("memory", 1, 1, stopped).ok();
        }
        let Some(reader) = &self.reader else { return };
        let (tx, rx) = async_channel::bounded(1);
        let api = api.clone();
        let job = Box::new(move || {
            if !tx.is_closed()
                && let Ok(bytes) = api.memory()
                && bytes > 0
            {
                let _ = tx.try_send((Instant::now(), bytes));
            }
        });
        if reader.try_send(job).is_ok() {
            self.pending = Some(rx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_reads_coalesce_and_invalidated_results_are_discarded() {
        let (reader, jobs) = async_channel::bounded(2);
        let mut fallback = Fallback {
            reader: Some(reader),
            ..Default::default()
        };
        let stopped = Arc::default();
        let api = Controller::new(0, "");
        let mut live = Connections::default();
        fallback.sample(&mut live, &api, &stopped);
        fallback.last_attempt = Some(Instant::now() - INTERVAL);
        fallback.sample(&mut live, &api, &stopped);
        assert_eq!(jobs.len(), 1);
        assert_eq!(live.memory, None);
        fallback.clear();
        jobs.try_recv().unwrap()(); // Revoked before dispatch; no HTTP.
        let (tx, rx) = async_channel::bounded(1);
        fallback.pending = Some(rx);
        fallback.last_attempt = Some(Instant::now());
        tx.try_send((Instant::now(), 123)).unwrap();
        fallback.clear();
        fallback.sample(&mut live, &api, &stopped);
        assert_eq!(live.memory, None);
        assert!(jobs.is_empty());
    }

    #[test]
    fn cached_memory_expires_and_never_replaces_native_memory() {
        let (tx, rx) = async_channel::bounded(1);
        let mut fallback = Fallback {
            last_attempt: Some(Instant::now()),
            pending: Some(rx),
            ..Default::default()
        };
        let stopped = Arc::default();
        let api = Controller::new(0, "");
        let mut live = Connections {
            memory: Some(0),
            ..Default::default()
        };
        tx.try_send((Instant::now(), 123)).unwrap();
        fallback.sample(&mut live, &api, &stopped);
        assert_eq!(live.memory, Some(123));
        live.memory = None;
        fallback.sample(&mut live, &api, &stopped);
        assert_eq!(live.memory, Some(123));
        live.memory = Some(456);
        fallback.sample(&mut live, &api, &stopped);
        assert_eq!(live.memory, Some(456));
        assert!(fallback.cached.is_none());
        fallback.cached = Some((Instant::now() - MAX_AGE, 123));
        live.memory = Some(0);
        fallback.sample(&mut live, &api, &stopped);
        assert_eq!(live.memory, Some(0));
        assert!(fallback.reader.is_none());
    }
}
