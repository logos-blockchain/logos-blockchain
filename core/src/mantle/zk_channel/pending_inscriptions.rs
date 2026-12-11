use lb_cryptarchia_engine::Slot;
use rpds::RedBlackTreeMapSync;
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeSeq as _};

use crate::crypto::Hash;

/// The unproven inscriptions of a ZK channel in posting order.
///
/// Clones share the tree in O(1). Inspecting, appending, or removing the head
/// takes O(log(n + 1)) time in the number of pending records, with at most
/// O(log(n + 1)) new nodes for an update to a shared tree. Removal deletes
/// the record from this version of the tree.
#[derive(Clone, Debug, Default)]
pub struct PendingInscriptions {
    entries: RedBlackTreeMapSync<usize, (Hash, Slot)>,
    head: usize,
}

impl PendingInscriptions {
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.size()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn peek(&self) -> Option<&(Hash, Slot)> {
        self.entries.get(&self.head)
    }

    #[must_use]
    pub fn enqueue(&self, inscription: (Hash, Slot)) -> Self {
        let mut queue = self.clone();
        queue.enqueue_mut(inscription);
        queue
    }

    pub fn enqueue_mut(&mut self, inscription: (Hash, Slot)) {
        // Positions form a ring independent of checkpoint indices. Even when
        // they wrap, all occupied positions are consecutive from head, and
        // the tail is vacant because the ring has more positions than usize
        // can represent as a length.
        let tail = self.head.wrapping_add(self.len());
        self.entries.insert_mut(tail, inscription);
    }

    #[must_use]
    pub fn dequeue(&self) -> Option<Self> {
        let mut queue = self.clone();
        queue.dequeue_mut().then_some(queue)
    }

    pub fn dequeue_mut(&mut self) -> bool {
        if !self.entries.remove_mut(&self.head) {
            return false;
        }
        self.head = self.head.wrapping_add(1);
        true
    }

    pub fn iter(&self) -> impl Iterator<Item = &(Hash, Slot)> {
        self.entries
            .range(self.head..)
            .chain(self.entries.range(..self.head))
            .map(|(_, inscription)| inscription)
    }
}

impl PartialEq for PendingInscriptions {
    fn eq(&self, other: &Self) -> bool {
        (self.head == other.head && self.entries.ptr_eq(&other.entries))
            || (self.len() == other.len() && self.iter().eq(other.iter()))
    }
}

impl Eq for PendingInscriptions {}

impl FromIterator<(Hash, Slot)> for PendingInscriptions {
    fn from_iter<T: IntoIterator<Item = (Hash, Slot)>>(iter: T) -> Self {
        let mut queue = Self::default();
        for inscription in iter {
            queue.enqueue_mut(inscription);
        }
        queue
    }
}

impl Serialize for PendingInscriptions {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Preserve the sequence of (operation ID, slot) used by QueueSync.
        let mut seq = serializer.serialize_seq(Some(self.len()))?;
        for inscription in self.iter() {
            seq.serialize_element(inscription)?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for PendingInscriptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let inscriptions = Vec::deserialize(deserializer)?;
        Ok(inscriptions.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use lb_binary_codec::bincode::{DeserializeOp as _, SerializeOp as _};
    use rpds::QueueSync;
    use serde_json::{from_value, to_value};

    use super::*;

    fn inscription(index: u64) -> (Hash, Slot) {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&(!index).to_be_bytes());
        (id, Slot::from(index / 2))
    }

    #[test]
    fn live_backlog_and_interleaved_updates_preserve_order() {
        let mut queue = PendingInscriptions::default();
        let mut expected = VecDeque::new();
        for index in 0..4096 {
            let record = inscription(index);
            queue.enqueue_mut(record);
            expected.push_back(record);
        }
        for index in 4096..8192 {
            assert_eq!(queue.peek().copied(), expected.pop_front());
            assert!(queue.dequeue_mut());
            let record = inscription(index);
            queue.enqueue_mut(record);
            expected.push_back(record);
        }
        assert!(queue.iter().eq(&expected));
        while let Some(record) = expected.pop_front() {
            assert_eq!(queue.peek(), Some(&record));
            assert!(queue.dequeue_mut());
        }
        assert!(queue.entries.is_empty());
        assert!(queue.dequeue().is_none());
        queue.enqueue_mut(inscription(8192));
        assert_eq!(queue.peek(), Some(&inscription(8192)));
    }

    #[test]
    fn forks_advance_independently_across_position_wrap() {
        let mut parent = PendingInscriptions {
            head: usize::MAX - 1,
            ..PendingInscriptions::default()
        };
        for index in 0..4 {
            parent.enqueue_mut(inscription(index));
        }
        let mut left = parent.dequeue().unwrap();
        let right = parent.enqueue(inscription(4));
        assert!(left.dequeue_mut());
        left.enqueue_mut(inscription(5));

        assert!(parent.iter().copied().eq((0..4).map(inscription)));
        assert!(right.iter().copied().eq((0..5).map(inscription)));
        assert!(left.iter().copied().eq([2, 3, 5].map(inscription)));
        assert_eq!(left.peek(), Some(&inscription(2)));
        assert!(left.entries.get(&(usize::MAX - 1)).is_none());
        assert!(left.entries.get(&usize::MAX).is_none());
    }

    #[test]
    fn serialization_preserves_the_fifo_sequence() {
        let mut queue = PendingInscriptions {
            head: usize::MAX - 1,
            ..PendingInscriptions::default()
        };
        let mut previous = QueueSync::new_sync();
        for index in 0..4 {
            queue.enqueue_mut(inscription(index));
            previous.enqueue_mut(inscription(index));
        }
        assert!(queue.dequeue_mut());
        assert!(previous.dequeue_mut());

        let json = to_value(&previous).unwrap();
        assert_eq!(to_value(&queue).unwrap(), json);
        assert_eq!(from_value::<PendingInscriptions>(json).unwrap(), queue);
        let bytes = previous.to_bytes().unwrap();
        assert_eq!(queue.to_bytes().unwrap(), bytes);
        assert_eq!(PendingInscriptions::from_bytes(&bytes).unwrap(), queue);
    }
}
