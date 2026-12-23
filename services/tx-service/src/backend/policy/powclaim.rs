use std::{
    collections::{BTreeMap, HashMap},
    hash::Hash,
    num::NonZeroU64,
};

use indexmap::{IndexMap, IndexSet};
use lb_core::mantle::traits::Hashable;
use lb_cryptarchia_engine::Slot;
use lb_time::era::EraSchedule;

use crate::backend::{
    AdmissionTime, IncludedItem,
    policy::{BlockSlots, EvictableTx, EvictionPolicy, PolicyClock},
};

/// Settings for [`PowClaimPolicy`] in an era.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowClaimEvictionSettings {
    /// The consensus acceptance window, in slots, of the claims anchored in
    /// the era: a claim anchored at slot `s` is accepted by blocks up to slot
    /// `s + slot_window` inclusive. Must match the era's `PoW` reward
    /// configuration.
    pub slot_window: NonZeroU64,
}

impl PowClaimEvictionSettings {
    /// How many slots past expiry a claim stays in the pool before it is
    /// evicted: twice the acceptance window, so a claim is only dropped once
    /// it is well beyond any reorg that could bring it back into the window.
    #[must_use]
    pub const fn grace_slots(&self) -> u64 {
        self.slot_window.get().saturating_mul(2)
    }
}

/// Evicts transactions carrying a `PoW` reward claim the ledger can no longer
/// accept.
///
/// A claim op names the block its puzzle was solved against but not that
/// block's slot, so expiry is resolved from the anchor block: the pool looks
/// its slot up in storage on admission, and claims whose anchor is not stored
/// yet wait for the chain to report it processed. A transaction with several
/// claims expires with its earliest one, since one rejected op rejects the
/// whole transaction. A claim expires under the settings of the era of its
/// anchor block, the era whose window the ledger accepts it with.
///
/// The policy also remembers the slot of every processed block a claim could
/// still be anchored to without being expired, so the pool resolves the
/// anchors of incoming claims from memory instead of storage. A block is
/// forgotten once a claim anchored to it would be expired anyway.
///
/// A claim whose anchor is unknown is not left to wait for the TTL either: it
/// was solved against a block that already existed, so its anchor's slot is no
/// later than the slot in progress when the claim arrived, and its deadline no
/// later than the deadline of a claim anchored at that slot. The claim is
/// tracked with that deadline, and only an anchor seen in time brings it
/// forward. See [`Self::latest_possible_anchor_slot`].
///
/// The policy keeps no persistent state: it learns about transactions as the
/// pool admits them, and the pool adds the ones it recovers after a restart
/// again, bounding unknown anchors from the time of the restart.
pub struct PowClaimPolicy<Key, BlockId> {
    settings: EraSchedule<PowClaimEvictionSettings>,
    /// Eviction slot of every tracked transaction.
    deadline_by_key: HashMap<Key, Slot>,
    /// Tracked transactions ordered by eviction slot.
    keys_by_deadline: BTreeMap<Slot, IndexSet<Key>>,
    /// Transactions whose anchor block has not been seen yet, by anchor.
    parked_by_block: HashMap<BlockId, IndexSet<Key>>,
    /// The unseen anchors of every parked transaction.
    parked_by_key: HashMap<Key, IndexSet<BlockId>>,
    /// Slot of every processed block whose claims are not expired yet.
    recent_blocks: HashMap<BlockId, Slot>,
    /// The blocks in [`Self::recent_blocks`] by the slot their claims expire.
    recent_blocks_by_deadline: BTreeMap<Slot, Vec<BlockId>>,
    /// Highest slot of any processed block, `None` until the first one.
    slot: Option<Slot>,
}

impl<Key, BlockId> PowClaimPolicy<Key, BlockId>
where
    Key: Hash + Eq + Clone,
    BlockId: Hash + Eq + Clone,
{
    #[must_use]
    pub fn new(settings: EraSchedule<PowClaimEvictionSettings>) -> Self {
        Self {
            settings,
            deadline_by_key: HashMap::new(),
            keys_by_deadline: BTreeMap::new(),
            parked_by_block: HashMap::new(),
            parked_by_key: HashMap::new(),
            recent_blocks: HashMap::new(),
            recent_blocks_by_deadline: BTreeMap::new(),
            slot: None,
        }
    }

    /// Remember that `block_id` is at `slot`, unless a claim anchored to it
    /// is already expired, and forget the blocks whose claims expired now
    /// that the chain reached `self.slot`.
    fn remember_block(&mut self, block_id: &BlockId, slot: Slot) {
        let current = self.slot.map_or(slot, |current| current.max(slot));
        self.slot = Some(current);

        let deadline = self.deadline_for(slot);
        if deadline > current && !self.recent_blocks.contains_key(block_id) {
            self.recent_blocks.insert(block_id.clone(), slot);
            self.recent_blocks_by_deadline
                .entry(deadline)
                .or_default()
                .push(block_id.clone());
        }

        // A claim expires once its deadline is at or below the current slot.
        let first_unexpired = Slot::from(u64::from(current).saturating_add(1));
        let unexpired = self.recent_blocks_by_deadline.split_off(&first_unexpired);
        let expired = std::mem::replace(&mut self.recent_blocks_by_deadline, unexpired);
        for block_id in expired.into_values().flatten() {
            self.recent_blocks.remove(&block_id);
        }
    }

    /// The first slot at which a claim anchored at `anchor_slot` is evicted:
    /// the slot after its acceptance window closes, plus the grace, both of the
    /// era of the anchor.
    fn deadline_for(&self, anchor_slot: Slot) -> Slot {
        let settings = self.settings.at_slot(anchor_slot).parameters;
        u64::from(anchor_slot)
            .saturating_add(settings.slot_window.get())
            .saturating_add(1)
            .saturating_add(settings.grace_slots())
            .into()
    }

    /// The latest slot the anchor of a claim arriving at `clock` can be at:
    /// the slot in progress, or the highest slot of any processed block if
    /// that is later, plus a margin of the acceptance window of that slot's
    /// era. A node only processes blocks up to its own current slot, but the
    /// peer that mined against the anchor may have a clock somewhat ahead of
    /// this node's, and the margin covers that drift. `None` if neither the
    /// time nor any processed block gives a slot.
    fn latest_possible_anchor_slot(&self, clock: &PolicyClock) -> Option<Slot> {
        let latest = clock.slot_in_progress.max(clock.slot)?;
        let margin = self.settings.at_slot(latest).parameters.slot_window.get();
        Some(u64::from(latest).saturating_add(margin).into())
    }

    /// Tracked keys whose deadline the chain reached at `clock`.
    fn past_deadline(&self, clock: &PolicyClock) -> Vec<Key> {
        let Some(slot) = clock.slot else {
            return Vec::new();
        };
        self.keys_by_deadline
            .range(..=slot)
            .flat_map(|(_, keys)| keys.iter().cloned())
            .collect()
    }

    /// Track `key` for eviction at `deadline`, or earlier if it already is.
    fn track(&mut self, key: Key, deadline: Slot) {
        if let Some(&current) = self.deadline_by_key.get(&key) {
            if current <= deadline {
                return;
            }
            self.untrack_deadline(&key, current);
        }
        self.deadline_by_key.insert(key.clone(), deadline);
        self.keys_by_deadline
            .entry(deadline)
            .or_default()
            .insert(key);
    }

    fn untrack_deadline(&mut self, key: &Key, deadline: Slot) {
        let Some(keys) = self.keys_by_deadline.get_mut(&deadline) else {
            return;
        };
        keys.swap_remove(key);
        if keys.is_empty() {
            self.keys_by_deadline.remove(&deadline);
        }
    }

    fn park(&mut self, key: Key, anchor: BlockId) {
        self.parked_by_block
            .entry(anchor.clone())
            .or_default()
            .insert(key.clone());
        self.parked_by_key.entry(key).or_default().insert(anchor);
    }

    fn unpark(&mut self, key: &Key) {
        let Some(anchors) = self.parked_by_key.remove(key) else {
            return;
        };
        for anchor in anchors {
            let Some(keys) = self.parked_by_block.get_mut(&anchor) else {
                continue;
            };
            keys.swap_remove(key);
            if keys.is_empty() {
                self.parked_by_block.remove(&anchor);
            }
        }
    }

    /// Transactions tracked for eviction, parked ones included.
    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.deadline_by_key.len()
            + self
                .parked_by_key
                .keys()
                .filter(|key| !self.deadline_by_key.contains_key(key))
                .count()
    }
}

impl<Tx, BlockId> EvictionPolicy<Tx, BlockId> for PowClaimPolicy<Tx::Hash, BlockId>
where
    Tx: Hashable + EvictableTx,
    Tx::Hash: Ord + Send + Sync,
    BlockId: Hash + Eq + Clone + From<[u8; 32]> + Send + Sync,
{
    /// A claim whose anchor is known and whose deadline the chain already
    /// reached. Claims with an unknown anchor are admitted and parked.
    fn is_expired(&self, tx: &Tx, clock: &PolicyClock, block_slots: &BlockSlots<BlockId>) -> bool {
        let Some(slot) = clock.slot else {
            return false;
        };
        tx.pow_reward_claims().any(|claim| {
            block_slots
                .get(&BlockId::from(claim.block_hash))
                .is_some_and(|&anchor_slot| self.deadline_for(anchor_slot) <= slot)
        })
    }

    /// Claims with a known anchor are tracked with their deadline. Claims
    /// with an unknown anchor are parked until the anchor is processed, and
    /// tracked meanwhile with the deadline of the latest slot their anchor can
    /// be at, so a claim whose anchor never shows up is not kept past the
    /// point it would be expired anyway.
    fn on_add(
        &mut self,
        key: &Tx::Hash,
        tx: &Tx,
        clock: &PolicyClock,
        block_slots: &BlockSlots<BlockId>,
    ) {
        let mut parked = false;
        for claim in tx.pow_reward_claims() {
            let anchor = BlockId::from(claim.block_hash);
            if let Some(&anchor_slot) = block_slots.get(&anchor) {
                let deadline = self.deadline_for(anchor_slot);
                self.track(key.clone(), deadline);
            } else {
                self.park(key.clone(), anchor);
                parked = true;
            }
        }
        if parked && let Some(latest_anchor_slot) = self.latest_possible_anchor_slot(clock) {
            let deadline = self.deadline_for(latest_anchor_slot);
            self.track(key.clone(), deadline);
        }
    }

    fn on_release(&mut self, key: &Tx::Hash) {
        self.unpark(key);
        if let Some(deadline) = self.deadline_by_key.remove(key) {
            self.untrack_deadline(key, deadline);
        }
    }

    fn known_block_slot(&self, block_id: &BlockId) -> Option<Slot> {
        self.recent_blocks.get(block_id).copied()
    }

    fn on_processed_block(&mut self, block_id: &BlockId, slot: Slot) {
        self.remember_block(block_id, slot);
        let Some(keys) = self.parked_by_block.remove(block_id) else {
            return;
        };
        let deadline = self.deadline_for(slot);
        for key in keys {
            if let Some(anchors) = self.parked_by_key.get_mut(&key) {
                anchors.swap_remove(block_id);
                if anchors.is_empty() {
                    self.parked_by_key.remove(&key);
                }
            }
            self.track(key, deadline);
        }
    }

    fn select_retirements(
        &self,
        clock: &PolicyClock,
        _pending_txs: &IndexMap<Tx::Hash, AdmissionTime>,
    ) -> Vec<Tx::Hash> {
        self.past_deadline(clock)
    }

    /// A retired claim past its deadline: no block can carry it anymore.
    fn select_releases(
        &self,
        clock: &PolicyClock,
        retired_txs: &BTreeMap<Tx::Hash, AdmissionTime>,
        included_txs: &HashMap<Tx::Hash, IncludedItem>,
    ) -> Vec<Tx::Hash> {
        self.past_deadline(clock)
            .into_iter()
            .filter(|key| retired_txs.contains_key(key) || included_txs.contains_key(key))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use core::{num::NonZero, time::Duration};

    use lb_core::{
        era::ForkDigest,
        header::HeaderId,
        mantle::{
            Op,
            ops::{channel::inscribe::InscriptionOp, pow::ClaimPowRewardOp},
            transactions::{hash::TxHash, tx_list::ops::Ops},
        },
    };
    use lb_time::era::{EraEntriesAfterGenesis, EraTiming};
    use time::OffsetDateTime;

    use super::*;

    const FORK_DIGEST: ForkDigest = ForkDigest::new([0x11; 32]);

    type Policy = PowClaimPolicy<TxHash, HeaderId>;

    const NONE: [TxHash; 0] = [];

    const WINDOW: u64 = 10;

    /// A schedule of 100-slot epochs whose era `i`, from epoch `i`, has the
    /// acceptance window `windows[i]`.
    fn schedule(windows: &[u64]) -> EraSchedule<PowClaimEvictionSettings> {
        let timing = EraTiming {
            slot_duration: Duration::from_secs(1),
            epoch_length: NonZero::new(100).expect("non-zero"),
        };
        let after_genesis = EraEntriesAfterGenesis::try_from_iter((1..windows.len()).map(|era| {
            let first_epoch = u32::try_from(era).expect("few eras");
            (NonZero::new(first_epoch).expect("non-zero"), timing)
        }))
        .expect("few eras");
        EraSchedule::new(OffsetDateTime::UNIX_EPOCH, timing, after_genesis)
            .expect("a representable schedule")
            .map(|era| PowClaimEvictionSettings {
                slot_window: NonZeroU64::new(windows[usize::from(era.era.into_inner())])
                    .expect("non-zero"),
            })
    }

    /// With a window of 10 and the grace of twice that, a claim anchored at
    /// slot 100 is accepted through slot 110 and evicted from slot 131.
    fn policy() -> Policy {
        Policy::new(schedule(&[WINDOW]))
    }

    fn claim(anchor: [u8; 32]) -> Op {
        Op::ClaimPowReward(ClaimPowRewardOp {
            block_hash: anchor,
            ..ClaimPowRewardOp::sample()
        })
    }

    fn clock(slot: Option<u64>) -> PolicyClock {
        clock_at(slot, None)
    }

    /// A clock with `slot` the highest processed slot and `slot_in_progress`
    /// the slot the wall-clock time is in.
    fn clock_at(slot: Option<u64>, slot_in_progress: Option<u64>) -> PolicyClock {
        PolicyClock {
            now_millis: 0,
            era: lb_time::Era::genesis(),
            slot: slot.map(Slot::from),
            slot_in_progress: slot_in_progress.map(Slot::from),
        }
    }

    fn add_at(
        policy: &mut Policy,
        tx: &Ops,
        clock: &PolicyClock,
        block_slots: &BlockSlots<HeaderId>,
    ) -> TxHash {
        let key = tx.hash();
        EvictionPolicy::<Ops, HeaderId>::on_add(policy, &key, tx, clock, block_slots);
        key
    }

    fn known(blocks: &[([u8; 32], u64)]) -> BlockSlots<HeaderId> {
        blocks
            .iter()
            .map(|(id, slot)| (HeaderId::from(*id), Slot::from(*slot)))
            .collect()
    }

    fn add(policy: &mut Policy, tx: &Ops, block_slots: &BlockSlots<HeaderId>) -> TxHash {
        let key = tx.hash();
        EvictionPolicy::<Ops, HeaderId>::on_add(policy, &key, tx, &clock(None), block_slots);
        key
    }

    fn select(policy: &Policy, slot: u64) -> Vec<TxHash> {
        EvictionPolicy::<Ops, HeaderId>::select_retirements(
            policy,
            &clock(Some(slot)),
            &IndexMap::new(),
        )
    }

    #[test]
    fn claim_is_evicted_once_its_window_and_grace_pass() {
        let anchor = [1u8; 32];
        let mut policy = policy();
        let tx = Ops::new(FORK_DIGEST, [claim(anchor)]);
        let key = add(&mut policy, &tx, &known(&[(anchor, 100)]));

        // Rejected by the ledger from slot 111, evicted once the grace passes.
        assert_eq!(select(&policy, 111), NONE);
        assert_eq!(select(&policy, 130), NONE);
        assert_eq!(select(&policy, 131), vec![key]);
    }

    #[test]
    fn claim_past_its_deadline_is_expired_on_arrival() {
        let anchor = [1u8; 32];
        let policy = policy();
        let tx = Ops::new(FORK_DIGEST, [claim(anchor)]);
        let block_slots = known(&[(anchor, 100)]);
        let expired_at = |slot| {
            EvictionPolicy::<Ops, HeaderId>::is_expired(
                &policy,
                &tx,
                &clock(Some(slot)),
                &block_slots,
            )
        };

        assert!(!expired_at(130));
        assert!(expired_at(131));

        // Neither an unknown anchor nor a chain without blocks can expire it.
        assert!(!EvictionPolicy::<Ops, HeaderId>::is_expired(
            &policy,
            &tx,
            &clock(Some(u64::MAX)),
            &known(&[])
        ));
        assert!(!EvictionPolicy::<Ops, HeaderId>::is_expired(
            &policy,
            &tx,
            &clock(None),
            &block_slots
        ));
    }

    #[test]
    fn grace_is_twice_the_window() {
        let settings = PowClaimEvictionSettings {
            slot_window: NonZeroU64::new(7).expect("non-zero"),
        };
        assert_eq!(settings.grace_slots(), 14);

        let anchor = [1u8; 32];
        let mut policy = Policy::new(schedule(&[7]));
        let tx = Ops::new(FORK_DIGEST, [claim(anchor)]);
        let key = add(&mut policy, &tx, &known(&[(anchor, 100)]));

        // Window closes after 107, grace runs to 121, eviction from 122.
        assert_eq!(select(&policy, 121), NONE);
        assert_eq!(select(&policy, 122), vec![key]);
    }

    #[test]
    fn claim_expires_with_the_window_of_the_era_of_its_anchor() {
        // Era 0 has a window of 10 and era 1, from slot 100, one of 20.
        let early = [1u8; 32];
        let late = [2u8; 32];
        let mut policy = Policy::new(schedule(&[10, 20]));
        let early_key = add(
            &mut policy,
            &Ops::new(FORK_DIGEST, [claim(early)]),
            &known(&[(early, 50)]),
        );
        let late_key = add(
            &mut policy,
            &Ops::new(FORK_DIGEST, [claim(late)]),
            &known(&[(late, 150)]),
        );

        // Anchored at slot 50, in era 0: accepted through 60, evicted from 81.
        assert_eq!(select(&policy, 80), NONE);
        assert_eq!(select(&policy, 81), vec![early_key]);
        // Anchored at slot 150, in era 1: accepted through 170, evicted from
        // 211.
        assert_eq!(select(&policy, 210), vec![early_key]);
        assert_eq!(select(&policy, 211), vec![early_key, late_key]);
    }

    #[test]
    fn nothing_is_selected_before_the_first_block() {
        let anchor = [1u8; 32];
        let mut policy = policy();
        let tx = Ops::new(FORK_DIGEST, [claim(anchor)]);
        add(&mut policy, &tx, &known(&[(anchor, 0)]));

        assert_eq!(
            EvictionPolicy::<Ops, HeaderId>::select_retirements(
                &policy,
                &clock(None),
                &IndexMap::new()
            ),
            NONE
        );
    }

    #[test]
    fn transaction_without_claims_is_ignored() {
        let mut policy = policy();
        let tx = Ops::new(FORK_DIGEST, [Op::ChannelInscribe(InscriptionOp::sample())]);
        add(&mut policy, &tx, &known(&[]));

        assert_eq!(policy.tracked(), 0);
        assert_eq!(select(&policy, u64::MAX), NONE);
    }

    #[test]
    fn earliest_claim_decides_the_deadline() {
        let early = [1u8; 32];
        let late = [2u8; 32];
        let mut policy = policy();
        let tx = Ops::new(FORK_DIGEST, [claim(late), claim(early)]);
        let key = add(&mut policy, &tx, &known(&[(early, 100), (late, 200)]));

        assert_eq!(select(&policy, 131), vec![key]);
        assert_eq!(policy.tracked(), 1);
    }

    #[test]
    fn unknown_anchor_waits_for_its_block() {
        let anchor = [1u8; 32];
        let mut policy = policy();
        let tx = Ops::new(FORK_DIGEST, [claim(anchor)]);
        let key = add(&mut policy, &tx, &known(&[]));

        assert_eq!(select(&policy, u64::MAX), NONE);
        assert_eq!(policy.tracked(), 1);

        EvictionPolicy::<Ops, HeaderId>::on_processed_block(
            &mut policy,
            &HeaderId::from(anchor),
            Slot::from(100u64),
        );
        assert_eq!(select(&policy, 130), NONE);
        assert_eq!(select(&policy, 131), vec![key]);
        assert!(policy.parked_by_key.is_empty());
        assert!(policy.parked_by_block.is_empty());
    }

    #[test]
    fn late_anchor_can_only_bring_the_deadline_forward() {
        let known_anchor = [1u8; 32];
        let unknown_anchor = [2u8; 32];
        let mut policy = policy();
        let tx = Ops::new(FORK_DIGEST, [claim(known_anchor), claim(unknown_anchor)]);
        let key = add(&mut policy, &tx, &known(&[(known_anchor, 200)]));

        EvictionPolicy::<Ops, HeaderId>::on_processed_block(
            &mut policy,
            &HeaderId::from(unknown_anchor),
            Slot::from(100u64),
        );
        assert_eq!(select(&policy, 131), vec![key]);

        // A later anchor than the one already tracked changes nothing.
        let mut policy = policy_with(&[(known_anchor, 100)], &tx);
        EvictionPolicy::<Ops, HeaderId>::on_processed_block(
            &mut policy,
            &HeaderId::from(unknown_anchor),
            Slot::from(200u64),
        );
        assert_eq!(select(&policy, 131), vec![key]);
        assert_eq!(policy.tracked(), 1);
    }

    fn policy_with(blocks: &[([u8; 32], u64)], tx: &Ops) -> Policy {
        let mut policy = policy();
        add(&mut policy, tx, &known(blocks));
        policy
    }

    #[test]
    fn removal_forgets_tracked_and_parked_keys() {
        let known_anchor = [1u8; 32];
        let unknown_anchor = [2u8; 32];
        let mut policy = policy();
        let tracked = Ops::new(FORK_DIGEST, [claim(known_anchor)]);
        let parked = Ops::new(FORK_DIGEST, [claim(unknown_anchor)]);
        let tracked_key = add(&mut policy, &tracked, &known(&[(known_anchor, 100)]));
        let parked_key = add(&mut policy, &parked, &known(&[]));
        assert_eq!(policy.tracked(), 2);

        EvictionPolicy::<Ops, HeaderId>::on_release(&mut policy, &tracked_key);
        EvictionPolicy::<Ops, HeaderId>::on_release(&mut policy, &parked_key);

        assert_eq!(policy.tracked(), 0);
        assert!(policy.keys_by_deadline.is_empty());
        assert!(policy.parked_by_block.is_empty());

        // The parked anchor arriving later finds nothing to resolve.
        EvictionPolicy::<Ops, HeaderId>::on_processed_block(
            &mut policy,
            &HeaderId::from(unknown_anchor),
            Slot::from(0u64),
        );
        assert_eq!(select(&policy, u64::MAX), NONE);
    }

    fn processed(policy: &mut Policy, block: [u8; 32], slot: u64) {
        EvictionPolicy::<Ops, HeaderId>::on_processed_block(
            policy,
            &HeaderId::from(block),
            Slot::from(slot),
        );
    }

    fn known_slot(policy: &Policy, block: [u8; 32]) -> Option<Slot> {
        EvictionPolicy::<Ops, HeaderId>::known_block_slot(policy, &HeaderId::from(block))
    }

    #[test]
    fn processed_block_is_remembered_until_its_claims_expire() {
        let anchor = [1u8; 32];
        let mut policy = policy();
        processed(&mut policy, anchor, 100);
        assert_eq!(known_slot(&policy, anchor), Some(Slot::from(100u64)));

        // A claim anchored at slot 100 is evicted from slot 131.
        processed(&mut policy, [2u8; 32], 130);
        assert_eq!(known_slot(&policy, anchor), Some(Slot::from(100u64)));
        processed(&mut policy, [3u8; 32], 131);
        assert_eq!(known_slot(&policy, anchor), None);
        assert!(
            !policy
                .recent_blocks_by_deadline
                .values()
                .flatten()
                .any(|block| *block == HeaderId::from(anchor))
        );
    }

    #[test]
    fn block_whose_claims_already_expired_is_not_remembered() {
        let mut policy = policy();
        processed(&mut policy, [2u8; 32], 131);
        // Arriving late, e.g. from a fork, a block at slot 100 is past its
        // claims' deadline.
        processed(&mut policy, [1u8; 32], 100);
        assert_eq!(known_slot(&policy, [1u8; 32]), None);
        assert_eq!(known_slot(&policy, [2u8; 32]), Some(Slot::from(131u64)));
    }

    #[test]
    fn block_processed_twice_is_remembered_once() {
        let anchor = [1u8; 32];
        let mut policy = policy();
        processed(&mut policy, anchor, 100);
        processed(&mut policy, anchor, 100);
        assert_eq!(policy.recent_blocks.len(), 1);
        assert_eq!(
            policy.recent_blocks_by_deadline.values().flatten().count(),
            1
        );
    }

    #[test]
    fn unknown_anchor_is_evicted_once_any_anchor_would_be_expired() {
        let mut policy = policy();
        let tx = Ops::new(FORK_DIGEST, [claim([1u8; 32])]);
        // Arriving in slot 100, the anchor is at most at slot 100 plus the
        // window of drift, 110, whose claims are evicted from 141.
        let key = add_at(&mut policy, &tx, &clock_at(None, Some(100)), &known(&[]));

        assert_eq!(select(&policy, 140), NONE);
        assert_eq!(select(&policy, 141), vec![key]);
        // Still parked until released.
        assert_eq!(policy.parked_by_key.len(), 1);
        EvictionPolicy::<Ops, HeaderId>::on_release(&mut policy, &key);
        assert!(policy.parked_by_key.is_empty());
        assert!(policy.parked_by_block.is_empty());
        assert!(policy.keys_by_deadline.is_empty());
    }

    #[test]
    fn unknown_anchor_bound_uses_the_later_of_the_time_and_the_chain() {
        let tx = Ops::new(FORK_DIGEST, [claim([1u8; 32])]);

        // The chain is ahead of the local clock: its slot bounds the anchor.
        let mut policy = policy();
        let key = add_at(
            &mut policy,
            &tx,
            &clock_at(Some(200), Some(100)),
            &known(&[]),
        );
        assert_eq!(select(&policy, 240), NONE);
        assert_eq!(select(&policy, 241), vec![key]);

        // Without the time, the chain alone bounds it.
        let mut policy = Policy::new(schedule(&[WINDOW]));
        let key = add_at(&mut policy, &tx, &clock_at(Some(100), None), &known(&[]));
        assert_eq!(select(&policy, 140), NONE);
        assert_eq!(select(&policy, 141), vec![key]);
    }

    #[test]
    fn anchor_seen_in_time_brings_the_deadline_forward() {
        let anchor = [1u8; 32];
        let mut policy = policy();
        let tx = Ops::new(FORK_DIGEST, [claim(anchor)]);
        let key = add_at(&mut policy, &tx, &clock_at(None, Some(100)), &known(&[]));

        // The anchor turns out to be at slot 90: evicted from 121, not 141.
        processed(&mut policy, anchor, 90);
        assert_eq!(select(&policy, 120), NONE);
        assert_eq!(select(&policy, 121), vec![key]);
        assert!(policy.parked_by_key.is_empty());
    }

    #[test]
    fn known_anchor_ignores_the_unknown_anchor_bound() {
        let known_anchor = [1u8; 32];
        let mut policy = policy();
        let tx = Ops::new(FORK_DIGEST, [claim(known_anchor)]);
        let key = add_at(
            &mut policy,
            &tx,
            &clock_at(None, Some(100)),
            &known(&[(known_anchor, 100)]),
        );

        // Nothing is parked, so only the anchor's own deadline counts.
        assert!(policy.parked_by_key.is_empty());
        assert_eq!(select(&policy, 130), NONE);
        assert_eq!(select(&policy, 131), vec![key]);
    }
}
