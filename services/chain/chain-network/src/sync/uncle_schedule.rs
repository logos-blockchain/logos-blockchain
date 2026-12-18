//! Which missing uncle to download next, and when to repeat a failed download,
//! as Downloading Uncles defines.

use core::{hash::Hash, time::Duration};
use std::{collections::HashMap, time::Instant};

use lb_core::header::HeaderId;
use lb_cryptarchia_engine::UncleEntry;

/// An entry whose uncle is missing: the block that holds it, the lottery win
/// of that block, and the entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<Win> {
    pub block: HeaderId,
    pub win: Win,
    pub uncle: UncleEntry<HeaderId>,
}

impl<Win> Entry<Win> {
    const fn key(&self) -> (HeaderId, UncleEntry<HeaderId>) {
        (self.block, self.uncle)
    }
}

/// The wait before an entry's download is repeated.
#[derive(Clone, Copy, Debug)]
struct Retry {
    wait: Duration,
    deadline: Instant,
}

/// The download schedule of missing uncles.
///
/// Of the blocks of one lottery win, only the entries of the win's current
/// block are downloaded. A failed download moves the win to its next block,
/// and sets a wait on the entry: `first_wait` the first time, then twice the
/// previous wait, but never more than the cap given with the failure.
pub struct UncleSchedule<Win> {
    first_wait: Duration,
    retries: HashMap<(HeaderId, UncleEntry<HeaderId>), Retry>,
    current_blocks: HashMap<Win, HeaderId>,
}

impl<Win> UncleSchedule<Win>
where
    Win: Copy + Eq + Hash,
{
    #[must_use]
    pub fn new(first_wait: Duration) -> Self {
        Self {
            first_wait,
            retries: HashMap::new(),
            current_blocks: HashMap::new(),
        }
    }

    /// The index in `missing` of the first entry, in its order, to download at
    /// `now`: an entry of the current block of its win whose wait has ended.
    ///
    /// `missing` is the current list of missing uncles. The waits of entries it
    /// no longer lists end, and so do the current blocks of wins it no longer
    /// lists.
    pub fn next(&mut self, missing: &[Entry<Win>], now: Instant) -> Option<usize> {
        self.forget_unlisted(missing);
        missing.iter().position(|entry| {
            self.current_block(missing, entry.win) == Some(entry.block)
                && self
                    .retries
                    .get(&entry.key())
                    .is_none_or(|retry| retry.deadline <= now)
        })
    }

    /// Records that the download of `entry` failed at `now`. `missing` is the
    /// current list of missing uncles, and `cap` the longest wait. A download
    /// of an entry that `missing` no longer lists did not fail: its uncle is in
    /// the block tree.
    pub fn failed(
        &mut self,
        entry: &Entry<Win>,
        missing: &[Entry<Win>],
        now: Instant,
        cap: Duration,
    ) {
        if !missing.iter().any(|listed| listed.key() == entry.key()) {
            return;
        }
        let wait = self
            .retries
            .get(&entry.key())
            .map_or(self.first_wait, |retry| retry.wait.saturating_mul(2))
            .min(cap);
        self.retries.insert(
            entry.key(),
            Retry {
                wait,
                deadline: now + wait,
            },
        );

        let blocks = blocks_of_win(missing, &entry.win);
        if let Some(index) = blocks.iter().position(|block| *block == entry.block) {
            let next = blocks[(index + 1) % blocks.len()];
            self.current_blocks.insert(entry.win, next);
        }
    }

    /// When the earliest wait that has not ended at `now` ends.
    #[must_use]
    pub fn next_deadline(&self, now: Instant) -> Option<Instant> {
        self.retries
            .values()
            .map(|retry| retry.deadline)
            .filter(|deadline| *deadline > now)
            .min()
    }

    fn forget_unlisted(&mut self, missing: &[Entry<Win>]) {
        self.retries
            .retain(|key, _| missing.iter().any(|entry| entry.key() == *key));
        self.current_blocks.retain(|win, block| {
            missing
                .iter()
                .any(|entry| entry.win == *win && entry.block == *block)
        });
    }

    fn current_block(&self, missing: &[Entry<Win>], win: Win) -> Option<HeaderId> {
        self.current_blocks
            .get(&win)
            .copied()
            .or_else(|| blocks_of_win(missing, &win).first().copied())
    }
}

/// The blocks of `win` in `missing`, in their order.
fn blocks_of_win<Win: Eq>(missing: &[Entry<Win>], win: &Win) -> Vec<HeaderId> {
    let mut blocks = Vec::new();
    for entry in missing.iter().filter(|entry| entry.win == *win) {
        if !blocks.contains(&entry.block) {
            blocks.push(entry.block);
        }
    }
    blocks
}

#[cfg(test)]
mod tests {
    use lb_cryptarchia_engine::Slot;

    use super::*;

    const FIRST_WAIT: Duration = Duration::from_secs(1);
    const CAP: Duration = Duration::from_secs(5);

    fn id(byte: u8) -> HeaderId {
        HeaderId::from([byte; 32])
    }

    fn entry(block: u8, win: u64, uncle: u8) -> Entry<u64> {
        Entry {
            block: id(block),
            win,
            uncle: UncleEntry {
                id: id(uncle),
                slot: Slot::new(u64::from(uncle)),
            },
        }
    }

    #[test]
    fn entries_are_taken_in_order() {
        let mut schedule = UncleSchedule::new(FIRST_WAIT);
        let missing = [entry(1, 1, 10), entry(2, 2, 20)];
        assert_eq!(schedule.next(&missing, Instant::now()), Some(0));
    }

    #[test]
    fn a_failed_entry_waits_doubling_up_to_the_cap() {
        let mut schedule = UncleSchedule::new(FIRST_WAIT);
        let missing = [entry(1, 1, 10)];
        let mut now = Instant::now();

        for wait in [1, 2, 4, 5, 5].map(Duration::from_secs) {
            assert_eq!(schedule.next(&missing, now), Some(0));
            schedule.failed(&missing[0], &missing, now, CAP);
            assert_eq!(schedule.next_deadline(now), Some(now + wait));
            assert_eq!(schedule.next(&missing, now), None);
            now += wait;
        }
        // A wait that has ended sets no deadline.
        assert_eq!(schedule.next_deadline(now), None);
    }

    #[test]
    fn the_wait_ends_when_the_entry_is_no_longer_missing() {
        let mut schedule = UncleSchedule::new(FIRST_WAIT);
        let missing = [entry(1, 1, 10)];
        let now = Instant::now();
        schedule.failed(&missing[0], &missing, now, CAP);

        assert_eq!(schedule.next(&[], now), None);
        assert_eq!(schedule.next_deadline(now), None);
        // Listed again, it is downloaded at once, after the first wait if it
        // fails.
        assert_eq!(schedule.next(&missing, now), Some(0));
        schedule.failed(&missing[0], &missing, now, CAP);
        assert_eq!(schedule.next_deadline(now), Some(now + FIRST_WAIT));
    }

    #[test]
    fn one_block_of_a_lottery_win_at_a_time() {
        // Blocks 1 and 2 share win 7, block 3 has its own.
        let mut schedule = UncleSchedule::new(FIRST_WAIT);
        let missing = [
            entry(1, 7, 10),
            entry(1, 7, 11),
            entry(3, 8, 30),
            entry(2, 7, 20),
        ];
        let now = Instant::now();

        assert_eq!(schedule.next(&missing, now), Some(0));
        schedule.failed(&missing[0], &missing, now, CAP);
        // The win moved to block 2. Block 1's other entry waits for its turn.
        assert_eq!(schedule.next(&missing, now), Some(2));
        schedule.failed(&missing[2], &missing, now, CAP);
        assert_eq!(schedule.next(&missing, now), Some(3));
        schedule.failed(&missing[3], &missing, now, CAP);
        // Back to block 1: its entry that has not failed goes first.
        assert_eq!(schedule.next(&missing, now), Some(1));
    }

    #[test]
    fn a_download_whose_uncle_is_no_longer_missing_did_not_fail() {
        // Blocks 1 and 2 share win 7. Block 1's uncle 10 enters the tree while
        // its download runs.
        let mut schedule = UncleSchedule::new(FIRST_WAIT);
        let missing = [entry(1, 7, 10), entry(1, 7, 11), entry(2, 7, 20)];
        let now = Instant::now();
        assert_eq!(schedule.next(&missing, now), Some(0));

        let missing = [entry(1, 7, 11), entry(2, 7, 20)];
        schedule.failed(&entry(1, 7, 10), &missing, now, CAP);
        // The win stays at block 1, and nothing waits.
        assert_eq!(schedule.next(&missing, now), Some(0));
        assert_eq!(schedule.next_deadline(now), None);
    }

    #[test]
    fn a_win_whose_current_block_is_no_longer_listed_starts_again() {
        let mut schedule = UncleSchedule::new(FIRST_WAIT);
        let missing = [entry(1, 7, 10), entry(2, 7, 20)];
        let now = Instant::now();
        schedule.failed(&missing[0], &missing, now, CAP);
        assert_eq!(schedule.next(&missing, now), Some(1));

        // Block 2's entry is no longer missing.
        let missing = [entry(1, 7, 10)];
        assert_eq!(schedule.next(&missing, now + FIRST_WAIT), Some(0));
    }
}
