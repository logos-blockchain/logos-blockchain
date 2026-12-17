//! The blocks whose proposal the node received on the broadcasting channel
//! while they were not in the block tree, so that `broadcast` is recorded for
//! them once they are.

use std::collections::{BTreeMap, HashMap, HashSet};

use lb_core::header::HeaderId;
use lb_cryptarchia_engine::Slot;

/// The most blocks kept. Beyond it, a block of the oldest slot is dropped.
pub const CAPACITY: usize = 1024;

pub struct UnmarkedBroadcasts {
    by_slot: BTreeMap<Slot, HashSet<HeaderId>>,
    slots: HashMap<HeaderId, Slot>,
    capacity: usize,
}

impl UnmarkedBroadcasts {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            by_slot: BTreeMap::new(),
            slots: HashMap::new(),
            capacity,
        }
    }

    /// Keeps `block`, of `slot`. Drops a block of the oldest slot if there are
    /// `capacity`.
    pub fn insert(&mut self, block: HeaderId, slot: Slot) {
        if self.capacity == 0 || self.slots.contains_key(&block) {
            return;
        }
        if self.slots.len() == self.capacity
            && let Some(mut oldest) = self.by_slot.first_entry()
        {
            let dropped = *oldest.get().iter().next().expect("no slot is kept empty");
            oldest.get_mut().remove(&dropped);
            if oldest.get().is_empty() {
                oldest.remove();
            }
            self.slots.remove(&dropped);
        }
        self.slots.insert(block, slot);
        self.by_slot.entry(slot).or_default().insert(block);
    }

    /// Removes `block`. Returns whether it was kept.
    pub fn take(&mut self, block: &HeaderId) -> bool {
        let Some(slot) = self.slots.remove(block) else {
            return false;
        };
        if let Some(blocks) = self.by_slot.get_mut(&slot) {
            blocks.remove(block);
            if blocks.is_empty() {
                self.by_slot.remove(&slot);
            }
        }
        true
    }

    /// The oldest slot of a kept block.
    #[must_use]
    pub fn oldest_slot(&self) -> Option<Slot> {
        self.by_slot.keys().next().copied()
    }

    /// Drops the blocks of `slot`.
    pub fn drop_slot(&mut self, slot: Slot) {
        for block in self.by_slot.remove(&slot).into_iter().flatten() {
            self.slots.remove(&block);
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    #[cfg(test)]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> HeaderId {
        HeaderId::from([byte; 32])
    }

    #[test]
    fn a_block_is_taken_once() {
        let mut unmarked = UnmarkedBroadcasts::new(2);
        unmarked.insert(id(1), Slot::new(1));
        assert!(unmarked.take(&id(1)));
        assert!(!unmarked.take(&id(1)));
        assert!(!unmarked.take(&id(2)));
        assert!(unmarked.is_empty());
    }

    #[test]
    fn a_block_of_the_oldest_slot_is_dropped_beyond_the_capacity() {
        let mut unmarked = UnmarkedBroadcasts::new(2);
        unmarked.insert(id(3), Slot::new(3));
        unmarked.insert(id(1), Slot::new(1));
        unmarked.insert(id(2), Slot::new(2));
        assert_eq!(unmarked.len(), 2);
        assert!(!unmarked.take(&id(1)));
        assert!(unmarked.take(&id(2)));
        assert!(unmarked.take(&id(3)));
    }

    #[test]
    fn the_blocks_of_a_slot_are_dropped_together() {
        let mut unmarked = UnmarkedBroadcasts::new(4);
        unmarked.insert(id(1), Slot::new(1));
        unmarked.insert(id(2), Slot::new(1));
        unmarked.insert(id(3), Slot::new(2));
        assert_eq!(unmarked.oldest_slot(), Some(Slot::new(1)));
        unmarked.drop_slot(Slot::new(1));
        assert_eq!(unmarked.oldest_slot(), Some(Slot::new(2)));
        assert!(!unmarked.take(&id(1)));
        assert!(!unmarked.take(&id(2)));
        assert!(unmarked.take(&id(3)));
    }
}
