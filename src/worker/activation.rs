use super::{Command, Duration, Instant, Message, VecDeque, mpsc};

pub const SUPERSEDED: &str = "已切换到更新的选择 · Profile selection superseded";
const GRACE: Duration = Duration::from_millis(20);
// Bound lookahead even when producers continuously refill the control channel.
const MAX_BURST: usize = 256;

pub(super) struct Input {
    rx: mpsc::Receiver<Message>,
    pending: VecDeque<Message>,
    latest: Option<u64>,
}

impl Input {
    pub(super) fn new(rx: mpsc::Receiver<Message>) -> Self {
        Self {
            rx,
            pending: VecDeque::new(),
            latest: None,
        }
    }

    pub(super) fn superseded(&self, ticket: u64) -> bool {
        self.latest != Some(ticket)
    }

    pub(super) fn recv_timeout(
        &mut self,
        wait: Duration,
    ) -> Result<Message, mpsc::RecvTimeoutError> {
        // Replay everything, including the first barrier, in arrival order.
        // Only skipped Activate commands change behavior. Watch and Finish
        // still run at their original positions in the normal worker loop.
        if let Some(message) = self.pending.pop_front() {
            return Ok(message);
        }
        let first = self.rx.recv_timeout(wait)?;
        let Message::Run(ticket, Command::Activate(_)) = &first else {
            return Ok(first);
        };
        self.latest = Some(*ticket);
        let deadline = Instant::now() + GRACE;
        while self.pending.len() < MAX_BURST - 1 {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let Ok(next) = self.rx.recv_timeout(remaining) else {
                break;
            };
            match &next {
                Message::Run(ticket, Command::Activate(_)) => self.latest = Some(*ticket),
                Message::Run(_, Command::Watch(..)) => {}
                Message::Finish {
                    ticket: 0, kind, ..
                } if kind.recurring() => {}
                _ => {
                    self.pending.push_back(next);
                    break;
                }
            }
            self.pending.push_back(next);
        }
        Ok(first)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::{Kind, Output, Watch};
    use uuid::Uuid;

    fn activate(ticket: u64) -> Message {
        Message::Run(ticket, Command::Activate(Uuid::new_v4()))
    }

    fn finish(kind: Kind) -> Message {
        Message::Finish {
            ticket: 0,
            generation: 1,
            kind,
            cancelled: Default::default(),
            result: Ok(Output::Nothing),
        }
    }

    #[test]
    fn replay_preserves_watch_and_recurring_reads_but_stops_at_background_commit() {
        let (tx, rx) = mpsc::sync_channel(8);
        for message in [
            activate(9),
            Message::Run(10, Command::Watch(Watch::Rules, true)),
            finish(Kind::Poll),
            activate(3), // Concurrent senders can enqueue tickets out of numeric order.
            finish(Kind::Update(Uuid::new_v4(), false)),
            activate(11),
            Message::Wake,
        ] {
            tx.send(message).unwrap();
        }
        let mut input = Input::new(rx);
        let next = |input: &mut Input| input.recv_timeout(Duration::ZERO).unwrap();
        assert!(matches!(next(&mut input), Message::Run(9, _)));
        assert!(input.superseded(9));
        assert!(matches!(
            next(&mut input),
            Message::Run(10, Command::Watch(..))
        ));
        assert!(matches!(
            next(&mut input),
            Message::Finish {
                kind: Kind::Poll,
                ..
            }
        ));
        assert!(matches!(next(&mut input), Message::Run(3, _)));
        assert!(!input.superseded(3));
        assert!(matches!(
            next(&mut input),
            Message::Finish {
                kind: Kind::Update(..),
                ..
            }
        ));
        assert!(matches!(next(&mut input), Message::Run(11, _)));
        assert!(!input.superseded(11));
        assert!(matches!(next(&mut input), Message::Wake));
    }
}
