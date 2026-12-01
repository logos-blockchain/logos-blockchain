use std::collections::{BTreeMap, VecDeque};

use futures::stream::FuturesOrdered;
use tokio::sync::oneshot;

use crate::backend::{MempoolError, QueuedWrite, WriteReply};

pub(super) type AddReply = oneshot::Sender<Result<(), MempoolError>>;

pub(super) struct PendingWrite<Key, Item> {
    pub(super) write: QueuedWrite<Key>,
    pub(super) local_adds: BTreeMap<Key, LocalAdds<Item>>,
}

pub(super) struct LocalAdds<Item> {
    pub(super) item: Item,
    pub(super) replies: Vec<AddReply>,
}

impl<Key: PartialEq, Item> PendingWrite<Key, Item> {
    fn stores(&self, key: &Key) -> bool {
        matches!(&self.write, QueuedWrite::Store(keys) if keys.contains(key))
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
                local_adds: BTreeMap::new(),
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

    /// Checks for a later store of this key after settling a write.
    pub(super) fn has_newer_store(&self, key: &Key) -> bool {
        self.queued.iter().rev().any(|pending| pending.stores(key))
    }
}

#[cfg(test)]
mod tests {
    use futures::future;

    use super::*;

    #[test]
    fn pending_batches_keep_their_own_add_replies() {
        let stored = || -> WriteReply { Box::pin(future::ready(Ok(()))) };
        let mut writes = PendingWrites::<u8, ()>::new();
        writes.track(vec![(QueuedWrite::Store(vec![1, 2]), stored())]);
        let (first_sender, mut first_reply) = oneshot::channel();
        writes.latest_store(&1).unwrap().local_adds.insert(
            1,
            LocalAdds {
                item: (),
                replies: vec![first_sender],
            },
        );

        writes.track(vec![
            (QueuedWrite::Delete(vec![1]), stored()),
            (QueuedWrite::Store(vec![1, 3]), stored()),
        ]);
        let (last_sender, mut last_reply) = oneshot::channel();
        writes.latest_store(&1).unwrap().local_adds.insert(
            1,
            LocalAdds {
                item: (),
                replies: vec![last_sender],
            },
        );

        let mut first = writes.settle_next();
        assert_eq!(first.write, QueuedWrite::Store(vec![1, 2]));
        assert!(writes.has_newer_store(&1));
        assert!(!writes.has_newer_store(&2));
        first
            .local_adds
            .get_mut(&1)
            .unwrap()
            .replies
            .pop()
            .unwrap()
            .send(Ok(()))
            .unwrap();
        first_reply.try_recv().unwrap().unwrap();
        assert!(matches!(
            last_reply.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));

        assert_eq!(writes.settle_next().write, QueuedWrite::Delete(vec![1]));

        let mut last = writes.settle_next();
        assert_eq!(last.write, QueuedWrite::Store(vec![1, 3]));
        assert!(!writes.has_newer_store(&1));
        last.local_adds
            .get_mut(&1)
            .unwrap()
            .replies
            .pop()
            .unwrap()
            .send(Ok(()))
            .unwrap();
        last_reply.try_recv().unwrap().unwrap();
    }
}
