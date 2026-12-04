use std::collections::VecDeque;

use futures::stream::FuturesOrdered;
use tokio::sync::oneshot;

use crate::backend::{MempoolError, QueuedWrite, WriteReply};

pub(super) type AddReply = oneshot::Sender<Result<(), MempoolError>>;

pub(super) struct PendingWrite<Key, Item> {
    pub(super) write: QueuedWrite<Key>,
    pub(super) add_replies: Vec<AddReply>,
    pub(super) local_item: Option<Item>,
}

impl<Key: PartialEq, Item> PendingWrite<Key, Item> {
    fn stores(&self, key: &Key) -> bool {
        matches!(&self.write, QueuedWrite::Store(queued_key) if queued_key == key)
    }
}

/// Tracks writes until the service handles their results.
///
/// `FuturesOrdered` yields results in registration order, so each result
/// belongs to the entry at the front of the queue. Storage executes writes
/// in queue order, so the latest store for a key determines its pool state.
pub(super) struct PendingWrites<Key, Item> {
    queued: VecDeque<PendingWrite<Key, Item>>,
    pub(super) results: FuturesOrdered<WriteReply>,
}

impl<Key: PartialEq, Item> PendingWrites<Key, Item> {
    pub(super) fn new() -> Self {
        Self {
            queued: VecDeque::new(),
            results: FuturesOrdered::new(),
        }
    }

    /// Tracks the writes the pool handed over.
    pub(super) fn track(&mut self, writes: Vec<(QueuedWrite<Key>, WriteReply)>) {
        for (write, result) in writes {
            self.queued.push_back(PendingWrite {
                write,
                add_replies: Vec::new(),
                local_item: None,
            });
            self.results.push_back(result);
        }
    }

    pub(super) fn settle_next(&mut self) -> PendingWrite<Key, Item> {
        self.queued
            .pop_front()
            .expect("A result always belongs to a queued write.")
    }

    pub(super) fn latest_store(&mut self, key: &Key) -> Option<&mut PendingWrite<Key, Item>> {
        self.queued
            .iter_mut()
            .rev()
            .find(|pending| pending.stores(key))
    }

    /// Checks for a later store after settling this write.
    pub(super) fn has_newer_store(&self, write: &QueuedWrite<Key>) -> bool {
        let QueuedWrite::Store(key) = write else {
            return false;
        };

        self.queued.iter().rev().any(|pending| pending.stores(key))
    }
}

#[cfg(test)]
mod tests {
    use futures::future;

    use super::*;

    #[test]
    fn pending_stores_keep_their_own_add_replies() {
        let stored = || -> WriteReply { Box::pin(future::ready(Ok(()))) };
        let mut writes = PendingWrites::<u8, ()>::new();
        writes.track(vec![(QueuedWrite::Store(1), stored())]);
        let (first_sender, mut first_reply) = oneshot::channel();
        writes
            .latest_store(&1)
            .unwrap()
            .add_replies
            .push(first_sender);

        writes.track(vec![
            (QueuedWrite::Delete(vec![1]), stored()),
            (QueuedWrite::Store(2), stored()),
            (QueuedWrite::Store(1), stored()),
        ]);
        let (last_sender, mut last_reply) = oneshot::channel();
        writes
            .latest_store(&1)
            .unwrap()
            .add_replies
            .push(last_sender);

        let mut first = writes.settle_next();
        assert!(writes.has_newer_store(&first.write));
        first.add_replies.pop().unwrap().send(Ok(())).unwrap();
        first_reply.try_recv().unwrap().unwrap();
        assert!(matches!(
            last_reply.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));

        assert_eq!(writes.settle_next().write, QueuedWrite::Delete(vec![1]));
        assert_eq!(writes.settle_next().write, QueuedWrite::Store(2));

        let mut last = writes.settle_next();
        assert_eq!(last.write, QueuedWrite::Store(1));
        assert!(!writes.has_newer_store(&last.write));
        last.add_replies.pop().unwrap().send(Ok(())).unwrap();
        last_reply.try_recv().unwrap().unwrap();
    }
}
