pub mod config;
pub mod time;

use core::{fmt::Debug, hash::Hash, ops::Bound};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    num::NonZero,
    sync::Arc,
};

pub use config::*;
use lb_log_targets::cryptarchia;
use lb_utils::bounded::UpperRuntimeBoundedVec;
use rpds::{HashTrieMapSync, HashTrieSetSync};
use thiserror::Error;
pub use time::{Epoch, EpochConfig, Era, EraEntryView, EraSchedule, Slot};

pub(crate) const LOG_TARGET: &str = cryptarchia::engine::ROOT;

/// Slots occupied by the uncles a block references, at most as many as the
/// era of the block allows.
pub type UncleSlots = UpperRuntimeBoundedVec<Slot, u8>;

/// An entry of the `uncles` field of a block: the ID and the slot of the
/// block it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct UncleEntry<Id> {
    pub id: Id,
    pub slot: Slot,
}

/// Whether an entry is valid in the block that holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UncleStatus {
    /// `valid_uncle` holds.
    Valid,
    /// The named block is in the tree, and `valid_uncle` fails.
    Invalid,
    /// The named block is not in the tree.
    Missing,
}

#[derive(Clone, Debug, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum State {
    Bootstrapping,
    Online,
}

impl State {
    #[must_use]
    pub const fn is_bootstrapping(&self) -> bool {
        matches!(self, Self::Bootstrapping)
    }

    #[must_use]
    pub const fn is_online(&self) -> bool {
        matches!(self, Self::Online)
    }

    /// Runs the fork choice rule of this state from `start` over `candidates`,
    /// visited in increasing order of their ID, and returns the selected
    /// chain.
    ///
    /// Two chains are compared using the rules of the era of the slot of their
    /// common ancestor.
    fn maxvalid<'a, Id>(
        cryptarchia: &'a Cryptarchia<Id>,
        start: &'a Branch<Id>,
        candidates: impl IntoIterator<Item = &'a Branch<Id>>,
    ) -> &'a Branch<Id>
    where
        Id: Eq + Ord + Hash + Copy,
    {
        let mut candidates = candidates.into_iter().collect::<Vec<_>>();
        candidates.sort_by_key(|candidate| candidate.id);
        match cryptarchia.state {
            Self::Bootstrapping => maxvalid_bg(start, candidates, &cryptarchia.branches, |slot| {
                let FinalityParameters {
                    finality_window,
                    s_gen,
                    ..
                } = finality_parameters_at(&cryptarchia.era_schedule, slot, |config| config);
                (finality_window, s_gen)
            }),
            Self::Online => maxvalid_mc(start, candidates),
        }
    }

    fn lib<Id>(cryptarchia: &Cryptarchia<Id>) -> Id
    where
        Id: Eq + Ord + Hash + Copy + Debug,
    {
        match cryptarchia.state {
            Self::Bootstrapping => cryptarchia.branches.lib,
            Self::Online => {
                // The LIB is the LIB candidate of the local chain.
                cryptarchia
                    .branches
                    .lib_candidate(&cryptarchia.local_chain, &cryptarchia.era_schedule)
                    .expect("The local chain contains the LIB.")
                    .id
            }
        }
    }
}

/// The Bootstrap fork choice rule, `maxvalid-bg` of Ouroboros Genesis with the
/// age in slots of the common ancestor in place of the depth of the fork.
///
/// A fork whose common ancestor with `cmax` lies less than `K` slots before
/// the later of the two tips is compared by length. An older one is compared
/// by the density of the `s_gen` slots after the common ancestor, and by length
/// on equal density. `params_at` gives `K` and `s_gen` of the era of a slot,
/// read at the slot of the common ancestor. A tie keeps `cmax`.
fn maxvalid_bg<'b, Id, SlotParams>(
    start: &'b Branch<Id>,
    candidates: impl IntoIterator<Item = &'b Branch<Id>>,
    branches: &'b Branches<Id>,
    params_at: SlotParams,
) -> &'b Branch<Id>
where
    Id: Eq + Hash + Copy,
    SlotParams: Fn(Slot) -> (NonZero<u64>, NonZero<u64>),
{
    let mut cmax = start;

    for chain in candidates {
        let lowest_common_ancestor = branches
            .lca(cmax, chain)
            .expect("local chain and fork must have a common ancestor");
        let (finality_window, s_gen) = params_at(lowest_common_ancestor.slot);
        let latest_tip_slot = cmax.slot.max(chain.slot).into_inner();
        if lowest_common_ancestor
            .slot
            .into_inner()
            .saturating_add(finality_window.get())
            > latest_tip_slot
        {
            if cmax.length < chain.length {
                cmax = chain;
            }
        } else {
            // The densest chain in the `s_gen` slots after the common
            // ancestor wins.
            let density_slot = Slot::new(
                lowest_common_ancestor
                    .slot
                    .into_inner()
                    .checked_add(s_gen.get())
                    .expect(
                        "The Genesis density window ends below `u64::MAX`: no block slot runs \
                         ahead of the clock.",
                    ),
            );
            let cmax_density = branches.walk_back_before(cmax, density_slot).length;
            let candidate_density = branches.walk_back_before(chain, density_slot).length;
            if cmax_density < candidate_density
                || (cmax_density == candidate_density && cmax.length < chain.length)
            {
                cmax = chain;
            }
        }
    }
    cmax
}

/// The Online fork choice rule, `maxvalid-mc` of Ouroboros Praos without its
/// depth bound: the longest chain. A tie keeps `cmax`.
fn maxvalid_mc<'b, Id>(
    start: &'b Branch<Id>,
    candidates: impl IntoIterator<Item = &'b Branch<Id>>,
) -> &'b Branch<Id>
where
    Id: Eq + Hash,
{
    let mut cmax = start;
    for chain in candidates {
        if cmax.length < chain.length {
            cmax = chain;
        }
    }
    cmax
}

#[derive(Clone, Debug, PartialEq)]
pub struct Cryptarchia<Id>
where
    Id: Eq + Hash,
{
    local_chain: Branch<Id>,
    branches: Branches<Id>,
    era_schedule: Arc<EraSchedule<Config>>,
    state: State,
    /// Whether Commit is held: no block moves the LIB until
    /// [`Cryptarchia::release_commit`], [`Cryptarchia::bootstrap`] or
    /// [`Cryptarchia::online`].
    commit_held: bool,
}

#[derive(Clone, Debug)]
pub struct Branches<Id>
where
    Id: Eq + Hash,
{
    branches: HashTrieMapSync<Id, Branch<Id>>,
    tips: HashTrieSetSync<Id>,
    lib: Id,
    /// For each block missing from the tree, the blocks with an entry that
    /// names it.
    missing_uncles: HashTrieMapSync<Id, HashTrieSetSync<Id>>,
    /// The blocks of the tree for which `broadcast` holds: the node received
    /// a proposal with the block's header on the broadcasting channel, or sent
    /// one there.
    broadcast: HashTrieSetSync<Id>,
}

impl<Id> PartialEq for Branches<Id>
where
    Id: Eq + Hash,
{
    fn eq(&self, other: &Self) -> bool {
        self.branches == other.branches && self.tips == other.tips && self.lib == other.lib
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Branch<Id> {
    id: Id,
    parent: Id,
    slot: Slot,
    // chain length
    length: u64,
    /// The entries of the block's `uncles` field, in order, each with its
    /// status.
    uncles: Vec<(UncleEntry<Id>, UncleStatus)>,
}

impl<Id: Copy> Branch<Id> {
    pub const fn id(&self) -> Id {
        self.id
    }
    pub const fn parent(&self) -> Id {
        self.parent
    }
    pub const fn slot(&self) -> Slot {
        self.slot
    }
    pub const fn length(&self) -> u64 {
        self.length
    }
    /// The entries of the block's `uncles` field, in order, each with its
    /// status.
    pub fn uncles(&self) -> impl Iterator<Item = (UncleEntry<Id>, UncleStatus)> + '_ {
        self.uncles.iter().copied()
    }
    /// The slots of the entries of the block's `uncles` field, in order.
    pub fn uncle_slots(&self) -> impl Iterator<Item = Slot> + '_ {
        self.uncles.iter().map(|(entry, _)| entry.slot)
    }
}

/// `uncles` as the entries of a block not yet in the tree, before
/// [`Cryptarchia::settle_uncles`] sets their status.
fn unsettled<Id: Copy>(uncles: &[UncleEntry<Id>]) -> Vec<(UncleEntry<Id>, UncleStatus)> {
    uncles
        .iter()
        .map(|entry| (*entry, UncleStatus::Missing))
        .collect()
}

impl<Id> Branches<Id>
where
    Id: Eq + Hash + Copy,
{
    /// Creates the tree with `lib` as its only block.
    pub fn from_lib(
        lib: Id,
        lib_parent: Id,
        slot: Slot,
        length: u64,
        uncles: &[UncleEntry<Id>],
    ) -> Self {
        let mut branches = HashTrieMapSync::new_sync();
        branches.insert_mut(
            lib,
            Branch {
                id: lib,
                parent: lib_parent,
                slot,
                length,
                uncles: unsettled(uncles),
            },
        );
        let mut tips = HashTrieSetSync::new_sync();
        tips.insert_mut(lib);
        Self {
            branches,
            tips,
            lib,
            missing_uncles: HashTrieMapSync::new_sync(),
            broadcast: HashTrieSetSync::new_sync(),
        }
    }

    /// Apply a new header to the branches.
    ///
    /// On error, `self` is not modified.
    #[must_use = "this returns the result of the operation, without modifying the original"]
    fn apply_header(
        &mut self,
        header: Id,
        parent: Id,
        slot: Slot,
        uncles: &[UncleEntry<Id>],
    ) -> Result<(), Error<Id>> {
        let parent_branch = self
            .branches
            .get(&parent)
            .ok_or(Error::ParentMissing(parent))?;

        if parent_branch.slot > slot {
            return Err(Error::InvalidSlot(parent));
        }

        let length = parent_branch
            .length
            .checked_add(1)
            .expect("New branch height overflows.");

        self.tips.remove_mut(&parent);
        self.tips.insert_mut(header);

        self.branches.insert_mut(
            header,
            Branch {
                id: header,
                parent,
                length,
                slot,
                uncles: unsettled(uncles),
            },
        );

        Ok(())
    }

    /// Removes `id` from the tree, with the entries of it that wait for a
    /// missing block and whether `broadcast` holds for it.
    fn remove_block(&mut self, id: &Id) -> Option<Branch<Id>> {
        let branch = self.branches.get(id)?.clone();
        self.branches.remove_mut(id);
        self.broadcast.remove_mut(id);
        for (entry, status) in &branch.uncles {
            if *status == UncleStatus::Missing {
                self.forget_missing_uncle(entry.id, id);
            }
        }
        Some(branch)
    }

    fn record_missing_uncle(&mut self, uncle: Id, block: Id) {
        let mut blocks = self
            .missing_uncles
            .get(&uncle)
            .cloned()
            .unwrap_or_else(HashTrieSetSync::new_sync);
        blocks.insert_mut(block);
        self.missing_uncles.insert_mut(uncle, blocks);
    }

    fn forget_missing_uncle(&mut self, uncle: Id, block: &Id) {
        let Some(mut blocks) = self.missing_uncles.get(&uncle).cloned() else {
            return;
        };
        blocks.remove_mut(block);
        if blocks.is_empty() {
            self.missing_uncles.remove_mut(&uncle);
        } else {
            self.missing_uncles.insert_mut(uncle, blocks);
        }
    }

    pub fn branches(&self) -> impl Iterator<Item = &Branch<Id>> + '_ {
        self.tips.iter().map(|id| &self.branches[id])
    }

    /// The IDs of every block of the tree.
    pub fn block_ids(&self) -> impl Iterator<Item = Id> + '_ {
        self.branches.keys().copied()
    }

    /// find the lowest common ancestor of two branches
    ///
    /// `None` if the two branches have no common ancestor in this tree.
    pub fn lca<'a>(
        &'a self,
        mut b1: &'a Branch<Id>,
        mut b2: &'a Branch<Id>,
    ) -> Option<&'a Branch<Id>> {
        // first reduce branches to the same length
        while b1.length > b2.length {
            b1 = self.parent(b1)?;
        }

        while b2.length > b1.length {
            b2 = self.parent(b2)?;
        }

        // then walk up the chain until we find the common ancestor
        while b1.id != b2.id {
            b1 = self.parent(b1)?;
            b2 = self.parent(b2)?;
        }

        Some(b1)
    }

    pub fn get(&self, id: &Id) -> Option<&Branch<Id>> {
        self.branches.get(id)
    }

    /// Whether `ancestor` is `branch` or one of its ancestors in this tree.
    pub fn is_ancestor(&self, ancestor: &Branch<Id>, branch: &Branch<Id>) -> bool {
        let mut current = branch;
        while current.length > ancestor.length {
            let Some(parent) = self.parent(current) else {
                return false;
            };
            current = parent;
        }
        current.id == ancestor.id
    }

    /// The parent of `branch`, or `None` if `branch` is the oldest block in the
    /// tree, whose parent is either itself (genesis) or outside the tree
    /// (pruned).
    fn parent<'a>(&'a self, branch: &Branch<Id>) -> Option<&'a Branch<Id>> {
        if branch.parent == branch.id {
            return None;
        }
        self.branches.get(&branch.parent)
    }

    /// Walk back the chain until the target slot, stopping at the oldest block
    /// in the tree.
    fn walk_back_before<'a>(&'a self, branch: &'a Branch<Id>, slot: Slot) -> &'a Branch<Id> {
        let mut current = branch;
        while current.slot > slot {
            let Some(parent) = self.parent(current) else {
                break;
            };
            current = parent;
        }
        current
    }

    /// Walk back the chain and return all blocks in the range
    /// `[branch.id, target_exclusive)`.
    ///
    /// Ends at the oldest block in the tree if `target_exclusive` is not an
    /// ancestor of `branch` or is not in the tree (pruned).
    fn walk_back_to_block<'s>(
        &'s self,
        branch: &'s Branch<Id>,
        target_exclusive: Id,
    ) -> impl Iterator<Item = Id> + 's {
        let mut current = Some(branch);
        std::iter::from_fn(move || {
            let branch = current?;
            if branch.id == target_exclusive {
                return None;
            }
            current = self.parent(branch);
            Some(branch.id)
        })
    }

    /// The LIB candidate of `tip`: the block Commit makes the latest immutable
    /// block with `tip` as the local chain, or `None` if the chain of `tip`
    /// does not contain the LIB.
    fn lib_candidate<'a>(
        &'a self,
        tip: &'a Branch<Id>,
        era_schedule: &EraSchedule<Config>,
    ) -> Option<&'a Branch<Id>> {
        self.blocks_down_to_lib_candidate(tip, era_schedule).last()
    }

    /// The blocks from `tip` down to its LIB candidate, or none if the chain of
    /// `tip` does not contain the LIB.
    ///
    /// Commit moves `B` from the LIB to its child `C` on the chain of `tip`
    /// while `sl_C + K ≤ sl_tip` and `floor_count(tip, sl_C + 1, sl_tip − sl_C)
    /// ≥ φ`, with the `K` and `φ` of the era of the slot of `B`.
    fn blocks_down_to_lib_candidate<'a>(
        &'a self,
        tip: &'a Branch<Id>,
        era_schedule: &EraSchedule<Config>,
    ) -> impl Iterator<Item = &'a Branch<Id>> {
        // The chain of `tip` from `tip` down to the LIB.
        let mut blocks: Vec<_> = core::iter::successors(Some(tip), |block| {
            (block.id != self.lib).then(|| self.parent(block)).flatten()
        })
        .collect();
        if blocks.last().is_none_or(|block| block.id != self.lib) {
            blocks.clear();
        }
        // The slots of the chain's blocks and of their valid entries. A block
        // after `C` lies in the counted range, and the slots of the entries of
        // `C` and of the blocks before it precede `sl_C + 1`, so `floor_count`
        // from `sl_C + 1` counts the slots above `sl_C`.
        let occupied_slots: BTreeSet<Slot> = blocks
            .iter()
            .flat_map(|block| {
                core::iter::once(block.slot).chain(
                    block
                        .uncles()
                        .filter(|(_, status)| *status == UncleStatus::Valid)
                        .map(|(entry, _)| entry.slot),
                )
            })
            .collect();
        let floor_count = |child: &Branch<Id>| {
            occupied_slots
                .range((Bound::Excluded(child.slot), Bound::Unbounded))
                .count() as u64
        };
        // The LIB is last; move up while Commit's condition holds.
        let mut committed = blocks.len().saturating_sub(1);
        while committed > 0 {
            let child = blocks[committed - 1];
            let FinalityParameters {
                finality_window,
                finality_floor,
                ..
            } = finality_parameters_at(era_schedule, blocks[committed].slot, |config| config);
            if child
                .slot
                .into_inner()
                .saturating_add(finality_window.get())
                > tip.slot.into_inner()
                || floor_count(child) < finality_floor
            {
                break;
            }
            committed -= 1;
        }
        blocks.truncate(committed + 1);
        blocks.into_iter()
    }

    /// The blocks from `tip` down to its base candidate: the newest block of
    /// its chain at least `w` slots before its LIB candidate, `w` being the
    /// widest uncle window of the LIB candidate. It is the block that would be
    /// the base of the nullifier DB if the LIB candidate were the LIB. Ends
    /// early at the oldest block in the tree. None if `tip` has no LIB
    /// candidate.
    fn blocks_down_to_base_candidate<'a>(
        &'a self,
        tip: &'a Branch<Id>,
        era_schedule: &EraSchedule<Config>,
    ) -> Vec<&'a Branch<Id>> {
        let mut blocks: Vec<_> = self
            .blocks_down_to_lib_candidate(tip, era_schedule)
            .collect();
        let Some(&last) = blocks.last() else {
            return blocks;
        };
        let mut block = last;
        let last_slot = block.slot.into_inner().saturating_sub(widest_uncle_window(
            era_schedule,
            block.slot,
            |config| config,
        ));
        while block.slot.into_inner() > last_slot
            && let Some(parent) = self.parent(block)
        {
            blocks.push(parent);
            block = parent;
        }
        blocks
    }

    /// Walks back from `branch`, newest first, while the slot is newer than
    /// `oldest_slot`. `branch` itself is yielded first if it qualifies.
    ///
    /// Ends early at the oldest block in the tree.
    pub fn ancestors_newer_than<'s>(
        &'s self,
        branch: &'s Branch<Id>,
        oldest_slot: Slot,
    ) -> impl Iterator<Item = &'s Branch<Id>> + 's {
        let mut current = Some(branch);
        core::iter::from_fn(move || {
            let branch = current?;
            if branch.slot <= oldest_slot {
                return None;
            }
            current = self.parent(branch);
            Some(branch)
        })
    }
}

#[derive(Debug, Clone, Error)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub enum Error<Id> {
    #[error("Parent block: {0:?} is not know to this node")]
    ParentMissing(Id),
    #[error("Orphan proof has was not found in the ledger: {0:?}, can't import it")]
    OrphanMissing(Id),
    #[error("Invalid slot for block {0:?}, parent slot is greater than child slot")]
    InvalidSlot(Id),
    #[error(
        "Block {0:?} forks from the chain of the latest immutable block too far before that block"
    )]
    OutsideUncleWindow(Id),
}

/// Result of accepting a block into the block tree and applying fork choice.
pub struct ReceiveBlockOutcome<Id> {
    pub pruned_blocks: PrunedBlocks<Id>,
    pub reorged_blocks: ReorgedBlocks<Id>,
    pub newly_canonical_blocks: Vec<Id>,
    /// Whether the block descends from the LIB it was admitted under. A block
    /// that does not can never be canonical: it is in the tree only for Uncle
    /// Selection.
    pub descends_from_lib: bool,
}

/// Information about a fork's divergence from the canonical branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkDivergenceInfo<Id> {
    /// The tip of the diverging fork.
    pub tip: Branch<Id>,
    /// The LCA (lowest common ancestor) of the fork and the local canonical
    /// chain.
    pub lca: Branch<Id>,
}

impl<Id> Cryptarchia<Id>
where
    Id: Eq + Ord + Hash + Copy + Debug,
{
    /// Creates the chain with `genesis` as its only block.
    pub fn from_genesis(genesis: Id, era_schedule: Arc<EraSchedule<Config>>, state: State) -> Self {
        Self::from_lib(
            genesis,
            genesis,
            era_schedule,
            state,
            Slot::genesis(),
            0,
            &[],
        )
    }

    pub fn from_lib(
        id: Id,
        parent: Id,
        era_schedule: Arc<EraSchedule<Config>>,
        state: State,
        slot: Slot,
        length: u64,
        uncles: &[UncleEntry<Id>],
    ) -> Self {
        let branches = Branches::from_lib(id, parent, slot, length, uncles);
        let mut cryptarchia = Self {
            local_chain: branches.branches[&id].clone(),
            branches,
            era_schedule,
            state,
            commit_held: false,
        };
        cryptarchia.settle_uncles(id);
        cryptarchia
    }

    /// Apply the given block.
    ///
    /// On success, returns the pruned/reorged blocks resulting from the update.
    /// On error, `self` is not modified.
    #[must_use = "Returns a new instance with the updated state, without modifying the original."]
    pub fn receive_block(
        &mut self,
        id: Id,
        parent: Id,
        slot: Slot,
        uncles: &[UncleEntry<Id>],
    ) -> Result<(PrunedBlocks<Id>, ReorgedBlocks<Id>), Error<Id>> {
        let outcome = self.receive_block_with_canonical_change(id, parent, slot, uncles)?;
        Ok((outcome.pruned_blocks, outcome.reorged_blocks))
    }

    /// Apply a block and report the complete canonical segment adopted by the
    /// fork-choice change, in chronological order.
    ///
    /// Unlike [`ReorgedBlocks`], which contains only the blocks removed from
    /// the old local chain, `newly_canonical_blocks` also includes blocks that
    /// were received earlier while their branch was non-canonical.
    #[must_use = "Returns the canonical-change result produced by the update"]
    pub fn receive_block_with_canonical_change(
        &mut self,
        id: Id,
        parent: Id,
        slot: Slot,
        uncles: &[UncleEntry<Id>],
    ) -> Result<ReceiveBlockOutcome<Id>, Error<Id>> {
        let old_local_chain = self.local_chain.clone();

        let descends_from_lib = match self.branches.get(&parent) {
            Some(parent_branch) => {
                let fork_point = self
                    .admitted_fork_point(parent_branch)
                    .ok_or(Error::OutsideUncleWindow(id))?;
                fork_point.id == self.lib()
            }
            // `apply_header` reports the missing parent.
            None => false,
        };
        self.branches.apply_header(id, parent, slot, uncles)?;
        self.settle_uncles(id);
        // The rule runs from `B` if `B` extends the local chain and its chain
        // is adoptable, and from the local chain otherwise.
        let adoptable_tips = self.adoptable_tips();
        let start = adoptable_tips
            .iter()
            .find(|tip| tip.id == id && parent == old_local_chain.id)
            .copied()
            .unwrap_or(&self.local_chain);
        self.local_chain = State::maxvalid(self, start, adoptable_tips).clone();

        // Before `update_lib` which may prune blocks,
        // collect the reorged blocks in the old local chain.
        let (reorged_blocks, newly_canonical_blocks) = if self.local_chain.id == old_local_chain.id
        {
            (ReorgedBlocks::new(), Vec::new())
        } else {
            // It's safer to compute LCA here, not in `fork_choice`,
            // because `fork_choice` may walk through multiple candidates
            // whose pairwise LCAs don't lie on `old_local_chain`'s parent
            // chain.
            let lca = self
                .branches
                .lca(&old_local_chain, &self.local_chain)
                .expect("old and new local chains must have a common ancestor");
            let reorged_blocks = ReorgedBlocks(
                self.branches
                    .walk_back_to_block(&old_local_chain, lca.id())
                    .collect(),
            );
            let newly_canonical_blocks = self
                .branches
                .walk_back_to_block(&self.local_chain, lca.id())
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            (reorged_blocks, newly_canonical_blocks)
        };

        let pruned_blocks = self.update_lib();

        Ok(ReceiveBlockOutcome {
            pruned_blocks,
            reorged_blocks,
            newly_canonical_blocks,
            descends_from_lib,
        })
    }

    /// Sets the status of the entries of `id`, a block just added to the tree,
    /// and of the entries of other blocks that name it.
    fn settle_uncles(&mut self, id: Id) {
        self.settle_entries(id);
        // The local chain is a copy of its tip, whose entries may have changed.
        self.local_chain = self.branches.branches[&self.local_chain.id].clone();
    }

    fn settle_entries(&mut self, id: Id) {
        let block = self.branches.branches[&id].clone();
        let uncles = block
            .uncles
            .iter()
            .map(|(entry, _)| (*entry, self.uncle_status(entry, &block)))
            .collect::<Vec<_>>();
        for (entry, status) in &uncles {
            if *status == UncleStatus::Missing {
                self.branches.record_missing_uncle(entry.id, id);
            }
        }
        self.branches
            .branches
            .insert_mut(id, Branch { uncles, ..block });

        let Some(referrers) = self.branches.missing_uncles.get(&id).cloned() else {
            return;
        };
        self.branches.missing_uncles.remove_mut(&id);
        for referrer in &referrers {
            let Some(block) = self.branches.get(referrer).cloned() else {
                continue;
            };
            let uncles = block
                .uncles
                .iter()
                .map(|(entry, status)| {
                    if entry.id == id {
                        (*entry, self.uncle_status(entry, &block))
                    } else {
                        (*entry, *status)
                    }
                })
                .collect();
            self.branches
                .branches
                .insert_mut(*referrer, Branch { uncles, ..block });
        }
    }

    /// The status of `entry` in `block`, by `valid_uncle` of Uncle References.
    fn uncle_status(&self, entry: &UncleEntry<Id>, block: &Branch<Id>) -> UncleStatus {
        let Some(uncle) = self.branches.get(&entry.id) else {
            return UncleStatus::Missing;
        };
        if entry.slot == uncle.slot && self.is_valid_uncle(uncle, block.slot, block) {
            UncleStatus::Valid
        } else {
            UncleStatus::Invalid
        }
    }

    /// `valid_uncle` of Uncle References for `uncle`, a block of the tree, and
    /// a block at `slot` whose chain ends with `head`, with the window of
    /// the era of `slot`.
    fn is_valid_uncle(&self, uncle: &Branch<Id>, slot: Slot, head: &Branch<Id>) -> bool {
        let window = self
            .era_schedule
            .at_slot(slot)
            .parameters
            .uncle_reference_window_in_slot();
        uncle.slot < slot
            && self.branches.lca(uncle, head).is_some_and(|fork_point| {
                fork_point.id != uncle.id
                    && slot.into_inner() - fork_point.slot.into_inner() <= window
            })
    }

    /// Attempts to update the LIB.
    /// Whether the LIB is actually updated or not depends on the
    /// current state.
    ///
    /// If the LIB is updated, the forks that rule 7 of Block Header Validation
    /// admits no further block on are pruned, and so are the ancestors of the
    /// LIB that no admitted block can fork from. The blocks of the pruned
    /// forks and the blocks that became immutable are returned as
    /// [`PrunedBlocks`]. Otherwise, an empty [`PrunedBlocks`] is returned.
    fn update_lib(&mut self) -> PrunedBlocks<Id> {
        if self.commit_held {
            return PrunedBlocks::new();
        }
        self.move_lib(State::lib(&*self))
    }

    /// Makes `lib`, a block of the tree, the LIB and the local chain, in
    /// `state`, as they were before a restart. Prunes as a move of the LIB
    /// does.
    pub fn restore_lib(&mut self, lib: Id, state: State) -> PrunedBlocks<Id> {
        self.state = state;
        self.local_chain = self.branches.branches[&lib].clone();
        self.move_lib(lib)
    }

    /// Moves the LIB up to `new_lib`, and prunes.
    fn move_lib(&mut self, new_lib: Id) -> PrunedBlocks<Id> {
        // Trigger pruning only if the LIB has changed.
        if self.branches.lib == new_lib {
            return PrunedBlocks::new();
        }
        let old_lib = core::mem::replace(&mut self.branches.lib, new_lib);
        let immutable_blocks = self.newly_immutable_blocks(old_lib);
        let stale_blocks = self.prune_forks();
        self.prune_old_ancestors();
        PrunedBlocks {
            stale_blocks,
            immutable_blocks,
        }
    }

    /// The blocks that became immutable when the LIB moved up from `old_lib`:
    /// `old_lib` and its descendants below the LIB.
    fn newly_immutable_blocks(&self, old_lib: Id) -> BTreeMap<Slot, Id> {
        let mut blocks = BTreeMap::new();
        let mut current = self.branches.parent(self.lib_branch());
        while let Some(block) = current {
            blocks.insert(block.slot, block.id);
            if block.id == old_lib {
                break;
            }
            current = self.branches.parent(block);
        }
        blocks
    }

    /// Rule 7 of Block Header Validation, for a block extending `parent`: its
    /// fork point with the LIB lies less than `w(LIB)` slots before the LIB.
    /// The fork point of a descendant of the LIB is the LIB, which passes as
    /// `w(LIB) ≥ 1`.
    #[must_use]
    pub fn admits_child_of(&self, parent: &Branch<Id>) -> bool {
        self.admitted_fork_point(parent).is_some()
    }

    /// The fork point with the LIB of a block extending `parent`, if the block
    /// passes rule 7 of Block Header Validation (see
    /// [`Self::admits_child_of`]).
    fn admitted_fork_point<'a>(&'a self, parent: &'a Branch<Id>) -> Option<&'a Branch<Id>> {
        self.branches
            .lca(parent, self.lib_branch())
            .filter(|fork_point| self.within_uncle_window(fork_point.slot))
    }

    /// Whether a block at `slot` can pass rule 7 of Block Header Validation.
    /// It cannot if it lies `w(LIB)` or more slots before the LIB, whatever its
    /// parent, as its fork point with the LIB is no later than it.
    #[must_use]
    pub fn admits_block_at(&self, slot: Slot) -> bool {
        self.within_uncle_window(slot)
    }

    /// Whether a block that forks from the chain of the LIB at `fork_point`
    /// lies on a fork that no further block can extend: `fork_point` lies
    /// `w(LIB)` or more slots before the LIB.
    fn is_beyond_uncle_window(&self, fork_point: &Branch<Id>) -> bool {
        !self.within_uncle_window(fork_point.slot)
    }

    /// `slot + w(LIB) > sl(LIB)`: the comparison of rule 7 of Block Header
    /// Validation, for a fork point at `slot`.
    fn within_uncle_window(&self, slot: Slot) -> bool {
        let lib = self.lib_branch();
        slot.into_inner()
            .saturating_add(self.widest_uncle_window(lib.slot))
            > lib.slot.into_inner()
    }

    /// Runs the fork choice rule over the adoptable tips `C_T`.
    pub fn fork_choice(&self) -> &Branch<Id> {
        State::maxvalid(self, &self.local_chain, self.adoptable_tips())
    }

    /// The block that the fork choice rule would select if every chain that
    /// contains the LIB were adoptable.
    #[must_use]
    pub fn best_tip(&self) -> &Branch<Id> {
        State::maxvalid(self, &self.local_chain, self.tips_from_lib())
    }

    /// `C_T`: the blocks whose chain is adoptable and that have no child whose
    /// chain is, with the local chain as `c_loc`.
    #[must_use]
    pub fn adoptable_tips(&self) -> Vec<&Branch<Id>> {
        let mut commit_points = None;
        let mut adoptable: Vec<&Branch<Id>> = Vec::new();
        for tip in self.tips_from_lib() {
            // The longest adoptable prefix of the chain of `tip`: up to the
            // first block after the fork point with an entry that is not valid,
            // unless that block is exempt.
            let mut prefix = tip;
            for block in self.blocks_after_fork_point(tip) {
                if block
                    .uncles()
                    .all(|(_, status)| status == UncleStatus::Valid)
                    || self.is_exempt(block, &mut commit_points)
                {
                    continue;
                }
                prefix = self
                    .branches
                    .parent(block)
                    .expect("A block after the fork point has its parent in the tree.");
                break;
            }
            if !adoptable.iter().any(|block| block.id == prefix.id) {
                adoptable.push(prefix);
            }
        }
        adoptable
            .iter()
            .filter(|block| {
                !adoptable.iter().any(|descendant| {
                    descendant.id != block.id && self.branches.is_ancestor(block, descendant)
                })
            })
            .copied()
            .collect()
    }

    /// The entries whose uncle the node downloads, each with the block that
    /// holds it, as Downloading Uncles of the bootstrapping and
    /// synchronization protocol defines.
    ///
    /// They are the missing entries that keep a chain from being adoptable,
    /// for every chain that contains the LIB and that the fork choice rule
    /// would prefer to the local chain if it were adoptable. A chain is read up
    /// to its first block that keeps it from being adoptable with an invalid
    /// entry, as no download makes the chain adoptable past it. The entries of
    /// the chain of [`Self::best_tip`] come first. An entry is skipped if its
    /// slot is not before the slot of its block, or lies `W·f⁻¹` or more
    /// slots before it, with the `W` and `f` of the era of the slot of its
    /// block.
    #[must_use]
    pub fn missing_uncles(&self) -> Vec<(Id, UncleEntry<Id>)> {
        let best_tip = self.best_tip().id;
        let mut tips = self
            .tips_from_lib()
            .filter(|tip| {
                State::maxvalid(self, &self.local_chain, [*tip]).id != self.local_chain.id
            })
            .collect::<Vec<_>>();
        tips.sort_by_key(|tip| (tip.id != best_tip, core::cmp::Reverse(tip.length)));

        let mut commit_points = None;
        let mut listed = HashSet::new();
        let mut missing = Vec::new();
        for tip in tips {
            for block in self.blocks_after_fork_point(tip) {
                if block
                    .uncles()
                    .all(|(_, status)| status == UncleStatus::Valid)
                    || self.is_exempt(block, &mut commit_points)
                {
                    continue;
                }
                if block
                    .uncles()
                    .any(|(_, status)| status == UncleStatus::Invalid)
                {
                    break;
                }
                let config = self.era_schedule.at_slot(block.slot).parameters;
                for (index, (entry, status)) in block.uncles().enumerate() {
                    if status != UncleStatus::Missing
                        || entry.slot >= block.slot
                        || config.reaches_uncle_reference_window(
                            block.slot.into_inner() - entry.slot.into_inner(),
                        )
                    {
                        continue;
                    }
                    if listed.insert((block.id, index)) {
                        missing.push((block.id, entry));
                    }
                }
            }
        }
        missing
    }

    /// `outside_window` of Downloading Uncles: whether a download of `uncle`,
    /// an entry of `block`, stops before it adds `candidate`, which extends
    /// `candidate_parent` at `candidate_slot`.
    ///
    /// A block of the tree never stops it. Otherwise it stops if
    /// `candidate_parent` is not in the tree, if the fork point of
    /// `candidate_parent` with `block` lies more than `W·f⁻¹` slots before
    /// `block`, with the `W` and `f` of the era of the slot of `block`, or if
    /// `candidate` is not the uncle and its slot is not before the uncle's.
    #[must_use]
    pub fn uncle_download_stops(
        &self,
        block: &Id,
        uncle: &UncleEntry<Id>,
        candidate: &Id,
        candidate_parent: &Id,
        candidate_slot: Slot,
    ) -> bool {
        if self.branches.get(candidate).is_some() {
            return false;
        }
        let (Some(parent), Some(block)) = (
            self.branches.get(candidate_parent),
            self.branches.get(block),
        ) else {
            return true;
        };
        let window = self
            .era_schedule
            .at_slot(block.slot)
            .parameters
            .uncle_reference_window_in_slot();
        let beyond_window = self.branches.lca(parent, block).is_none_or(|fork_point| {
            block
                .slot
                .into_inner()
                .saturating_sub(fork_point.slot.into_inner())
                > window
        });
        beyond_window || (candidate_slot >= uncle.slot && *candidate != uncle.id)
    }

    /// The tips of the tree whose chain contains the LIB.
    fn tips_from_lib(&self) -> impl Iterator<Item = &Branch<Id>> + '_ {
        let lib = self.lib_branch();
        self.branches
            .branches()
            .filter(move |tip| self.branches.is_ancestor(lib, tip))
    }

    /// The blocks of the chain of `tip` after its fork point with the local
    /// chain, oldest first.
    fn blocks_after_fork_point<'a>(&'a self, tip: &'a Branch<Id>) -> Vec<&'a Branch<Id>> {
        let fork_point = self
            .branches
            .lca(tip, &self.local_chain)
            .expect("A chain that contains the LIB shares it with the local chain.")
            .id;
        let mut blocks = core::iter::successors(Some(tip), |block| self.branches.parent(block))
            .take_while(|block| block.id != fork_point)
            .collect::<Vec<_>>();
        blocks.reverse();
        blocks
    }

    /// Whether Commit would make `block` immutable if a descendant of it in
    /// the tree were the local chain, whatever the fork choice rule.
    ///
    /// Commit's test only gets easier as a chain grows, so it is enough to
    /// evaluate it from each tip. `commit_points` caches the block Commit
    /// would make the LIB from each tip whose chain contains the LIB.
    fn is_exempt<'a>(
        &'a self,
        block: &Branch<Id>,
        commit_points: &mut Option<Vec<&'a Branch<Id>>>,
    ) -> bool {
        commit_points
            .get_or_insert_with(|| {
                self.tips_from_lib()
                    .filter_map(|tip| self.branches.lib_candidate(tip, &self.era_schedule))
                    .collect()
            })
            .iter()
            .any(|commit_point| self.branches.is_ancestor(block, commit_point))
    }

    pub const fn tip(&self) -> Id {
        self.local_chain.id
    }

    pub const fn tip_branch(&self) -> &Branch<Id> {
        &self.local_chain
    }

    /// Prunes the forks whose fork point with the chain of the LIB lies
    /// `w(LIB)` or more slots before the LIB, and returns their blocks.
    ///
    /// For example, with a window of 2 slots and block `bi` at slot `i`,
    /// given a block tree:
    ///               b6
    ///             /
    /// G - b1 - b2 - b3(LIB) - b4 - b5 == local chain tip
    ///            ///          b7
    /// `b7` is removed because its fork point `b1` lies 2 slots before the LIB.
    /// `b6` is not removed since its fork point `b2` lies 1 slot before it.
    fn prune_forks(&mut self) -> HashSet<Id> {
        let lib = self.lib_branch();
        let forks: Vec<_> = self
            .branches
            .branches()
            .filter_map(|tip| {
                let fork_point = self
                    .branches
                    .lca(tip, lib)
                    .expect("Every block of the tree shares an ancestor with the LIB.");
                self.is_beyond_uncle_window(fork_point)
                    .then(|| ForkDivergenceInfo {
                        tip: tip.clone(),
                        lca: fork_point.clone(),
                    })
            })
            .collect();
        forks
            .iter()
            .flat_map(|fork| self.prune_fork(fork))
            .collect()
    }

    /// Returns all the forks that are not part of the local canonical chain.
    ///
    /// The result contains both prunable and non prunable forks.
    pub fn non_canonical_forks(&self) -> impl Iterator<Item = &Branch<Id>> + '_ {
        self.branches
            .branches()
            .filter(|fork_tip| fork_tip.id != self.tip())
    }

    /// Returns `block` and its ancestors down to the LIB candidate of `block`,
    /// or nothing if the chain of `block` does not contain the LIB.
    ///
    /// The LIB candidate of `block` is the block Commit makes the LIB with
    /// `block` as the local chain.
    #[cfg(test)]
    pub fn blocks_down_to_lib_candidate<'a>(
        &'a self,
        block: &'a Branch<Id>,
    ) -> impl Iterator<Item = Id> + 'a {
        self.branches
            .blocks_down_to_lib_candidate(block, &self.era_schedule)
            .map(Branch::id)
    }

    /// Returns the blocks from every tip down to its LIB candidate.
    #[cfg(test)]
    pub fn blocks_down_to_lib_candidates(&self) -> HashSet<Id> {
        self.branches
            .branches()
            .flat_map(|tip| self.blocks_down_to_lib_candidate(tip))
            .collect()
    }

    /// Returns `block` and its ancestors down to the base candidate of
    /// `block`, or nothing if the chain of `block` does not contain the LIB.
    ///
    /// The LIB candidate of `block` is the block Commit makes the LIB with
    /// `block` as the local chain. The base candidate is the newest ancestor at
    /// least `w(LIB candidate)` slots before the LIB candidate: the block that
    /// would then be the base of the nullifier DB.
    pub fn blocks_down_to_base_candidate<'a>(
        &'a self,
        block: &'a Branch<Id>,
    ) -> impl Iterator<Item = Id> + 'a {
        self.branches
            .blocks_down_to_base_candidate(block, &self.era_schedule)
            .into_iter()
            .map(Branch::id)
    }

    /// `w(B)` of a block `B` of `slot`, over the eras of the engine (see
    /// [`crate::widest_uncle_window`]).
    #[must_use]
    pub fn widest_uncle_window(&self, slot: Slot) -> u64 {
        widest_uncle_window(&self.era_schedule, slot, |config| config)
    }

    /// Returns the blocks from every tip down to its base candidate.
    #[cfg(test)]
    pub fn blocks_down_to_base_candidates(&self) -> HashSet<Id> {
        self.branches
            .branches()
            .flat_map(|tip| self.blocks_down_to_base_candidate(tip))
            .collect()
    }

    /// Returns `block` and its ancestors whose ledger states a node keeps under
    /// the Bootstrap rule: down to the base candidate of `block` if its chain
    /// contains the LIB, and otherwise, if a child of `block` passes rule 7 of
    /// Block Header Validation, down through the uncle window of `block`: to
    /// the first block at least `w(block)` slots below it, stopping above its
    /// fork point with the LIB.
    pub fn blocks_with_kept_states<'a>(&'a self, block: &'a Branch<Id>) -> Vec<Id> {
        let down_to_base_candidate: Vec<Id> = self.blocks_down_to_base_candidate(block).collect();
        if !down_to_base_candidate.is_empty() {
            return down_to_base_candidate;
        }
        let Some(fork_point) = self.admitted_fork_point(block) else {
            return Vec::new();
        };
        let last_slot = block
            .slot
            .into_inner()
            .saturating_sub(self.widest_uncle_window(block.slot));
        let mut blocks = Vec::new();
        let mut current = Some(block);
        while let Some(branch) = current.filter(|branch| branch.id != fork_point.id) {
            blocks.push(branch.id);
            if branch.slot.into_inner() <= last_slot {
                break;
            }
            current = self.branches.parent(branch);
        }
        blocks
    }

    /// [`Self::blocks_with_kept_states`] of every tip.
    pub fn blocks_with_kept_states_of_tips(&self) -> HashSet<Id> {
        self.branches
            .branches()
            .flat_map(|tip| self.blocks_with_kept_states(tip))
            .collect()
    }

    /// Remove all blocks of a fork from `tip` to `lca`, excluding `lca`.
    fn prune_fork(&mut self, ForkDivergenceInfo { lca, tip }: &ForkDivergenceInfo<Id>) -> Vec<Id> {
        let tip_removed = self.branches.tips.remove_mut(&tip.id);
        if !tip_removed {
            tracing::error!(target: LOG_TARGET, "Fork tip {tip:#?} not found in the set of tips.");
        }

        let mut current_tip = tip.id;
        let mut removed_blocks = vec![];
        while current_tip != lca.id {
            let Some(branch) = self.branches.remove_block(&current_tip) else {
                // If tip is not in branch set, it means this tip was sharing
                // part of its history with another fork that
                // has already been removed.
                break;
            };
            removed_blocks.push(branch.id);
            current_tip = branch.parent;
        }
        tracing::debug!(
            target: LOG_TARGET,
            "Pruned {} blocks from {tip:#?} to {current_tip:#?}.", removed_blocks.len()
        );
        removed_blocks
    }

    /// Removes the ancestors of the LIB that no admitted block can fork from:
    /// those `w(LIB)` or more slots before the LIB.
    fn prune_old_ancestors(&mut self) {
        let mut ancestor = self.branches.parent(self.lib_branch());
        while let Some(block) = ancestor
            && !self.is_beyond_uncle_window(block)
        {
            ancestor = self.branches.parent(block);
        }
        let mut block = ancestor.map(|ancestor| ancestor.id);
        while let Some(id) = block {
            let Some(branch) = self.branches.remove_block(&id) else {
                break;
            };
            block = (branch.parent != id).then_some(branch.parent);
        }
    }

    pub const fn branches(&self) -> &Branches<Id> {
        &self.branches
    }

    /// Get the latest immutable block (LIB) in the chain. No re-orgs past this
    /// point are allowed.
    pub const fn lib(&self) -> Id {
        self.branches.lib
    }

    pub fn lib_branch(&self) -> &Branch<Id> {
        &self.branches.branches[&self.lib()]
    }

    /// Records that `broadcast` holds for `block`. Returns whether `block` is
    /// in the tree and was not recorded before.
    pub fn mark_broadcast(&mut self, block: Id) -> bool {
        if !self.branches.branches.contains_key(&block) || self.is_broadcast(&block) {
            return false;
        }
        self.branches.broadcast.insert_mut(block);
        true
    }

    /// Whether `broadcast` holds for `block`.
    #[must_use]
    pub fn is_broadcast(&self, block: &Id) -> bool {
        self.branches.broadcast.contains(block)
    }

    /// The blocks of the tree for which `broadcast` holds.
    pub fn broadcast_blocks(&self) -> impl Iterator<Item = &Id> + '_ {
        self.branches.broadcast.iter()
    }

    /// The oldest block of the tree: the oldest ancestor of the LIB it keeps,
    /// or the LIB.
    #[must_use]
    pub fn root_branch(&self) -> &Branch<Id> {
        core::iter::successors(Some(self.lib_branch()), |block| self.branches.parent(block))
            .last()
            .expect("The walk starts at the LIB.")
    }

    pub const fn state(&self) -> &State {
        &self.state
    }

    /// The latest block of the local chain in the tree whose slot lies at
    /// least `K` slots behind the slot of the tip, with `K` of the era of that
    /// block, if any.
    #[must_use]
    pub fn block_k_behind_tip(&self) -> Option<Id> {
        self.latest_block_behind_tip(|slot, tip_slot| {
            tip_slot.into_inner() - slot.into_inner()
                >= finality_parameters_at(&self.era_schedule, slot, |config| config)
                    .finality_window
                    .get()
        })
    }

    /// The latest block of the local chain in the tree for whose slot and the
    /// slot of the tip `lies_behind` holds, if any. `lies_behind` holds for
    /// every block before one it holds for.
    #[must_use]
    pub fn latest_block_behind_tip(&self, lies_behind: impl Fn(Slot, Slot) -> bool) -> Option<Id> {
        let tip = self.tip_branch();
        let mut current = Some(tip);
        while let Some(branch) = current {
            if lies_behind(branch.slot, tip.slot) {
                return Some(branch.id);
            }
            current = self.branches.parent(branch);
        }
        None
    }

    /// Switches to the Bootstrap rule, and ends a hold of Commit without
    /// running it. The LIB stays where it is.
    #[must_use]
    pub const fn bootstrap(mut self) -> Self {
        self.state = State::Bootstrapping;
        self.commit_held = false;
        self
    }

    pub fn online(mut self) -> (Self, PrunedBlocks<Id>) {
        self.state = State::Online;
        self.commit_held = false;
        // Update the LIB to the current local chain's tip
        let pruned_blocks = self.update_lib();
        (self, pruned_blocks)
    }

    /// Holds Commit: until [`Self::release_commit`], [`Self::bootstrap`] or
    /// [`Self::online`], no block moves the LIB.
    #[must_use]
    pub const fn hold_commit(mut self) -> Self {
        self.commit_held = true;
        self
    }

    /// Ends a hold of Commit and runs Commit on the local chain. Returns the
    /// blocks it prunes, as [`Self::online`] does.
    pub fn release_commit(mut self) -> (Self, PrunedBlocks<Id>) {
        self.commit_held = false;
        let pruned_blocks = self.update_lib();
        (self, pruned_blocks)
    }

    #[must_use]
    pub const fn commit_held(&self) -> bool {
        self.commit_held
    }

    pub fn era_schedule(&self) -> &EraSchedule<Config> {
        &self.era_schedule
    }

    /// Selects the uncles of a new block extending `parent` at `slot`, as
    /// Uncle Selection defines, with the window and the most uncles of the era
    /// of `slot`. `message_traversal` is `T_M` in slots.
    ///
    /// A candidate `X` is a block of the tree off the chain of `parent` such
    /// that:
    /// - its fork point lies within the window: `slot - fork_point.slot <=
    ///   uncle_reference_window_in_slot`;
    /// - `X.slot + T_M <= slot`, and `X.slot < slot`;
    /// - its slot is not occupied by a block of the chain of `parent` or by an
    ///   entry of one;
    /// - `broadcast` holds for every block after the fork point up to `X`, or
    ///   an entry of the chain of `parent` names that block.
    ///
    /// Candidates are taken oldest fork point first, then by slot and ID, at
    /// most one per slot.
    ///
    /// # Example
    /// ```text
    ///          |---------------------- window -------------------------|
    ///          |                                                       |
    /// - b1(1) - b2(2) ------ b3(4, uncle_slots=[3]) -- b4(6)           <- adding b5(9)
    ///    |       |            |                         |----------------- u9(9)
    ///    |       |            |                         |---u7(7)--u8(8)
    ///    |       |            |----------------------------------- u6(8)
    ///    |       |            |------------------- u5(5)
    ///    |       |-------------------------------- u4(5)
    ///    |       |---------- u3(4)
    ///    |       |---- u2(3)
    ///    |------ u1(2)
    /// ```
    /// With `T_M = 0` and every block broadcast, `[u4, u6, u7]` are selected.
    /// - u1's fork point is out of the window.
    /// - u2's slot(3) is already occupied by b3's uncle.
    /// - u3's slot(4) is already occupied by b3.
    /// - u5's slot is already taken by u4 selected earlier.
    /// - u8's slot is already taken by u6 selected earlier.
    /// - u9's slot(9) is not smaller than the slot(9) of the new block.
    pub fn select_uncles(
        &self,
        parent: &Branch<Id>,
        slot: Slot,
        message_traversal: u64,
    ) -> Vec<&Branch<Id>>
    where
        Id: Ord,
    {
        let era = self.era_schedule.at_slot(slot);
        let window_start = Slot::new(
            slot.into_inner()
                .saturating_sub(era.parameters.uncle_reference_window_in_slot()),
        );

        let chain = self.chain_within_window(parent, window_start);
        let mut candidates =
            self.uncle_candidates(parent, slot, window_start, message_traversal, &chain);
        // Oldest fork point first, because the window moves and the oldest
        // candidates are the closest to leaving it.
        candidates.sort_unstable_by_key(|(fork_point_slot, uncle)| {
            (*fork_point_slot, uncle.slot, uncle.id)
        });

        let mut selected_slots = HashSet::new();
        candidates
            .into_iter()
            .filter(|(_, uncle)| selected_slots.insert(uncle.slot))
            .take(usize::from(era.parameters.max_uncles()))
            .map(|(_, uncle)| uncle)
            .collect()
    }

    /// Within the window, the blocks of the chain of `parent` (including
    /// itself), the slots they and their entries occupy, and the blocks their
    /// entries name.
    ///
    /// Blocks of the chain older than the window don't need to be collected:
    /// their entries are older than the window too.
    /// Complexity: `O(window_size)`
    fn chain_within_window(
        &self,
        parent: &Branch<Id>,
        window_start: Slot,
    ) -> ChainWithinWindow<Id> {
        let mut chain = ChainWithinWindow {
            blocks: HashMap::new(),
            occupied_slots: HashSet::new(),
            referenced: HashSet::new(),
        };
        let mut ancestor = Some(parent);
        while let Some(block) = ancestor {
            if block.slot < window_start {
                break;
            }
            chain.blocks.insert(block.id, block.slot);
            chain.occupied_slots.insert(block.slot);
            for (entry, _) in block.uncles() {
                chain.occupied_slots.insert(entry.slot);
                chain.referenced.insert(entry.id);
            }
            ancestor = self.branches.parent(block);
        }
        chain
    }

    /// Collects the uncle candidates by walking back every branch of the tree
    /// to its fork point with `chain`, the chain of `parent` within the window.
    /// Each candidate is returned with the slot of its fork point.
    ///
    /// Complexity: `O(n_forks * window_size)` blocks walked, and a lowest
    /// common ancestor per candidate.
    fn uncle_candidates(
        &self,
        parent: &Branch<Id>,
        slot: Slot,
        window_start: Slot,
        message_traversal: u64,
        chain: &ChainWithinWindow<Id>,
    ) -> Vec<(Slot, &Branch<Id>)> {
        let mut candidates = HashMap::new();
        let mut fork = Vec::new();
        for branch_tip in self.branches.branches() {
            // The blocks after the fork point, newest first.
            fork.clear();
            let mut current = Some(branch_tip);
            let fork_point_slot = loop {
                let Some(block) = current else {
                    break None;
                };
                if block.slot < window_start {
                    break None;
                }
                if let Some(fork_point_slot) = chain.blocks.get(&block.id) {
                    break Some(*fork_point_slot);
                }
                fork.push(block);
                current = self.branches.parent(block);
            };
            let Some(fork_point_slot) = fork_point_slot else {
                continue;
            };

            for block in fork.iter().rev() {
                if !self.is_broadcast(&block.id) && !chain.referenced.contains(&block.id) {
                    break;
                }
                if self.is_valid_uncle(block, slot, parent)
                    && block.slot.into_inner().saturating_add(message_traversal)
                        <= slot.into_inner()
                    && !chain.occupied_slots.contains(&block.slot)
                {
                    candidates.insert(block.id, (fork_point_slot, *block));
                }
            }
        }
        candidates.into_values().collect()
    }
}

/// The chain of a new block's parent within the uncle reference window, as
/// [`Cryptarchia::select_uncles`] reads it.
struct ChainWithinWindow<Id> {
    /// The blocks of the chain, with their slots.
    blocks: HashMap<Id, Slot>,
    /// The slots of the blocks of the chain and of their entries.
    occupied_slots: HashSet<Slot>,
    /// The blocks the entries of the chain name.
    referenced: HashSet<Id>,
}

/// The blocks a move of the LIB prunes or makes immutable.
pub struct PrunedBlocks<Id> {
    /// Blocks of the forks that no further block can extend, removed from
    /// the tree.
    stale_blocks: HashSet<Id>,
    /// Blocks that became immutable: the previous LIB and its descendants
    /// below the new LIB. The tree keeps them while an admitted block can
    /// fork from them.
    immutable_blocks: BTreeMap<Slot, Id>,
}

impl<Id> Default for PrunedBlocks<Id> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Id> PrunedBlocks<Id> {
    /// Creates an empty instance of [`PrunedBlocks`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            stale_blocks: HashSet::new(),
            immutable_blocks: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.stale_blocks.is_empty() && self.immutable_blocks.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.stale_blocks.len() + self.immutable_blocks.len()
    }

    /// Returns an iterator over all the blocks, both stale and immutable.
    pub fn all(&self) -> impl Iterator<Item = &Id> + '_ {
        self.stale_blocks
            .iter()
            .chain(self.immutable_blocks.values())
    }

    /// Returns an iterator over pruned stale blocks.
    pub fn stale_blocks(&self) -> impl Iterator<Item = &Id> + '_ {
        self.stale_blocks.iter()
    }

    /// Returns the blocks that became immutable, in slot order.
    #[must_use]
    pub const fn immutable_blocks(&self) -> &BTreeMap<Slot, Id> {
        &self.immutable_blocks
    }
}

impl<Id> PrunedBlocks<Id>
where
    Id: Eq + Hash + Copy,
{
    /// Extends the current instance with another [`PrunedBlocks`].
    pub fn extend(&mut self, other: &Self) {
        self.stale_blocks.extend(other.stale_blocks.iter());
        self.immutable_blocks.extend(other.immutable_blocks.iter());
    }
}

pub struct ReorgedBlocks<Id>(Vec<Id>);

impl<Id> ReorgedBlocks<Id> {
    #[must_use]
    const fn new() -> Self {
        Self(vec![])
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Id> {
        <&Self as IntoIterator>::into_iter(self)
    }
}

impl<'a, Id> IntoIterator for &'a ReorgedBlocks<Id> {
    type Item = &'a Id;
    type IntoIter = std::slice::Iter<'a, Id>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

#[cfg(test)]
pub mod tests {
    use std::{
        hash::{DefaultHasher, Hash, Hasher as _},
        num::NonZero,
        sync::Arc,
        time::Duration,
    };

    use lb_time::era::{EraEntriesAfterGenesis, EraTiming};
    use lb_utils::{math::PositiveU32Ratio, num::LosslessFrom as _};

    use super::{Cryptarchia, Error, Slot, UncleEntry, maxvalid_bg};
    use crate::{
        Config, EraSchedule, FinalityParameters, ReorgedBlocks, SlotActivationCoeff, State,
        finality_parameters_at, widest_uncle_window,
    };

    /// The most uncles a block may reference in the tests' eras.
    pub const TEST_MAX_UNCLES: u8 = 4;

    #[must_use]
    pub fn config() -> Config {
        config_with(1)
    }

    /// `config` as the only era, from genesis.
    #[must_use]
    pub fn single_era(config: Config) -> Arc<EraSchedule<Config>> {
        schedule(1, config, [])
    }

    /// `genesis` from genesis, then each config of `after_genesis` from the
    /// epoch it is paired with, every epoch holding `slots_per_epoch` slots.
    #[must_use]
    pub fn schedule(
        slots_per_epoch: u64,
        genesis: Config,
        after_genesis: impl IntoIterator<Item = (u32, Config)>,
    ) -> Arc<EraSchedule<Config>> {
        let timing = EraTiming {
            slot_duration: Duration::from_secs(1),
            epoch_length: NonZero::new(slots_per_epoch).unwrap(),
        };
        let after_genesis = after_genesis.into_iter().collect::<Vec<_>>();
        let timings_after_genesis = EraEntriesAfterGenesis::try_from_iter(
            after_genesis
                .iter()
                .map(|(first_epoch, _)| (NonZero::new(*first_epoch).unwrap(), timing)),
        )
        .unwrap();
        let configs = std::iter::once(genesis)
            .chain(after_genesis.into_iter().map(|(_, config)| config))
            .collect::<Vec<_>>();
        Arc::new(
            EraSchedule::new(
                ::time::OffsetDateTime::UNIX_EPOCH,
                timing,
                timings_after_genesis,
            )
            .unwrap()
            .map(|era| configs[usize::from(era.era.into_inner())].clone()),
        )
    }

    /// `K = k` slots and `φ = k`: on a chain with a block in every slot,
    /// Commit makes the block `k` below the tip the LIB.
    ///
    /// Its `s_gen` of `⌊10k/4⌋` breaks `2·s_gen ≤ K` (fork-choice.md,
    /// Definitions), which the engine does not enforce. `test_fork_choice` and
    /// `fork_choice_compares_chains_under_the_era_of_their_common_ancestor`
    /// check the arithmetic of the density comparison at these values.
    /// `the_bootstrap_rule_measures_the_age_of_a_fork_from_the_later_tip`
    /// covers values that meet the rule.
    #[must_use]
    pub fn config_with(security_param: u32) -> Config {
        Config::new(
            NonZero::new(security_param).unwrap(),
            SlotActivationCoeff::new(1, 10.try_into().unwrap()).unwrap(),
            NonZero::new(u64::from(security_param)).unwrap(),
            u64::from(security_param),
            PositiveU32Ratio::ONE,
            NonZero::new(12).unwrap(),
            TEST_MAX_UNCLES,
        )
        .unwrap()
    }

    /// [`config_with`] with `W = window`: at `f = 1/10`, `10·window` slots.
    /// It breaks `2·s_gen ≤ K` as [`config_with`] does.
    #[must_use]
    pub fn config_with_window(security_param: u32, window: u32) -> Config {
        Config::new(
            NonZero::new(security_param).unwrap(),
            SlotActivationCoeff::new(1, 10.try_into().unwrap()).unwrap(),
            NonZero::new(u64::from(security_param)).unwrap(),
            u64::from(security_param),
            PositiveU32Ratio::ONE,
            NonZero::new(window).expect("W is at least 1"),
            TEST_MAX_UNCLES,
        )
        .unwrap()
    }

    fn hash<T: Hash>(t: &T) -> [u8; 32] {
        let mut s = DefaultHasher::new();
        t.hash(&mut s);
        let hash = s.finish();
        let mut res = [0; 32];
        res[..8].copy_from_slice(&hash.to_le_bytes());
        res
    }

    /// Create a canonical chain with the `length` blocks and the provided `c`
    /// config.
    ///
    /// Blocks IDs for blocks other than the genesis are the hash of each block
    /// index, so for a chain of length 10, the sequence of block IDs will be
    /// `[0, hash(1), hash(2), ..., hash(9)]`.
    fn create_canonical_chain(length: NonZero<u64>, c: Option<Config>) -> Cryptarchia<[u8; 32]> {
        create_canonical_chain_over(length, single_era(c.unwrap_or_else(config)))
    }

    /// [`create_canonical_chain`] over the eras of `era_schedule`, block `i`
    /// at slot `i`.
    fn create_canonical_chain_over(
        length: NonZero<u64>,
        era_schedule: Arc<EraSchedule<Config>>,
    ) -> Cryptarchia<[u8; 32]> {
        let mut engine = Cryptarchia::from_genesis(hash(&0u64), era_schedule, State::Bootstrapping);
        let mut parent = engine.lib();
        for i in 1..length.get() {
            let new_block = hash(&i);
            let (_, reorged_blocks) = engine
                .receive_block(new_block, parent, Slot::new(i), &[])
                .expect("test block to be applied successfully.");
            assert!(
                reorged_blocks.is_empty(),
                "no reorgs should happen in a canonical chain"
            );
            parent = new_block;
        }
        engine
    }

    #[test]
    fn test_slot_increasing() {
        // parent
        // └── child

        let mut branches = super::Branches::from_lib(hash(&0u64), hash(&0u64), 0.into(), 0, &[]);
        let parent = hash(&1u64);
        let child = hash(&2u64);

        branches
            .apply_header(parent, hash(&0u64), 2.into(), &[])
            .unwrap();
        assert!(matches!(
            branches.apply_header(child, parent, 1.into(), &[]),
            Err(Error::InvalidSlot(_))
        ));
    }

    #[test]
    fn lca_with_branch_outside_the_tree() {
        // b0(LIB) - b1 - b2      c0 (a separate tree)
        let cryptarchia = create_canonical_chain(3.try_into().unwrap(), None);
        let branches = cryptarchia.branches();
        let other = super::Branches::from_lib(hash(&100u64), hash(&100u64), 0.into(), 0, &[]);

        assert!(
            branches
                .lca(
                    branches.get(&hash(&2u64)).unwrap(),
                    other.get(&hash(&100u64)).unwrap(),
                )
                .is_none()
        );
    }

    #[test]
    fn walk_back_before_stops_at_the_oldest_block() {
        // b0(LIB, slot 5) - b1(slot 6)
        let mut branches = super::Branches::from_lib(hash(&0u64), hash(&0u64), 5.into(), 0, &[]);
        branches
            .apply_header(hash(&1u64), hash(&0u64), 6.into(), &[])
            .unwrap();

        // Slot 0 precedes the oldest block, so the walk stops there.
        assert_eq!(
            branches
                .walk_back_before(branches.get(&hash(&1u64)).unwrap(), 0.into())
                .id(),
            hash(&0u64)
        );
    }

    #[test]
    fn walk_back_to_block_outside_the_tree() {
        // b0(LIB) - b1 - b2
        let cryptarchia = create_canonical_chain(3.try_into().unwrap(), None);
        let branches = cryptarchia.branches();

        // The target is not an ancestor, so the walk ends at the oldest block.
        assert_eq!(
            branches
                .walk_back_to_block(branches.get(&hash(&2u64)).unwrap(), hash(&100u64))
                .collect::<Vec<_>>(),
            vec![hash(&2u64), hash(&1u64), hash(&0u64)]
        );
    }

    #[test]
    fn test_immutable_fork() {
        // A window of 10 slots and k=1, block `i` at slot `i`.
        // b0 - b1 - ... - b11(LIB) - b12
        let cryptarchia =
            create_canonical_chain(13.try_into().unwrap(), Some(config_with_window(1, 1)));

        // Switch to Online to update LIB and trigger pruning.
        let (mut cryptarchia, pruned_blocks) = cryptarchia.online();
        assert_eq!(cryptarchia.lib(), hash(&11u64));
        assert_eq!(
            pruned_blocks.immutable_blocks,
            (0..=10u64).map(|i| (i.into(), hash(&i))).collect(),
        );

        // b0 and b1 lie 10 or more slots before the LIB, so they are pruned and
        // a fork from b0 fails with `Error::ParentMissing`.
        assert!(!cryptarchia.branches.branches.contains_key(&hash(&1u64)));
        assert!(matches!(
            cryptarchia.receive_block(hash(&100u64), hash(&0u64), 1.into(), &[]),
            Err(Error::ParentMissing(_)),
        ));
        // b2 lies 9 slots before it, so a fork from b2 is admitted.
        cryptarchia
            .receive_block(hash(&101u64), hash(&2u64), 3.into(), &[])
            .expect("a fork within the window should be admitted");
    }

    #[test]
    fn test_fork_choice() {
        // by setting a low `K` we trigger the density choice rule, and the
        // shorter chain is denser after the fork
        let config = config_with(10);
        let s_gen = config.s_gen().get();
        let initial_height = 49;
        let orig_engine =
            create_canonical_chain((initial_height + 1).try_into().unwrap(), Some(config));

        let mut engine = orig_engine.clone();
        let mut long_p = engine.tip();
        let mut short_p = engine.tip();
        // the node sees first the short chain.
        for slot in initial_height..(initial_height + s_gen) {
            // build chain not too dense because we'll build a denser chain
            // later
            if slot % 2 == 0 {
                let new_block = hash(&format!("short-{slot}"));
                let (_, reorged_blocks) = engine
                    .receive_block(new_block, short_p, Slot::new(slot), &[])
                    .unwrap();
                assert!(reorged_blocks.is_empty());
                short_p = new_block;
            }
        }
        assert_eq!(engine.tip(), short_p);

        // then it receives a longer chain which is however less dense after the
        // fork
        for slot in initial_height..(initial_height + s_gen) {
            if slot % 3 == 0 {
                let new_block = hash(&format!("long-{slot}"));
                let (_, reorged_blocks) = engine
                    .receive_block(new_block, long_p, Slot::new(slot), &[])
                    .unwrap();
                assert!(reorged_blocks.is_empty());
                long_p = new_block;
            }
            assert_eq!(engine.tip(), short_p);
        }
        // even if the long chain is much longer, it will never be accepted as
        // it's not dense enough
        for slot in (initial_height + s_gen)..(initial_height + 2 * s_gen) {
            let new_block = hash(&format!("long-{slot}"));
            let (_, reorged_blocks) = engine
                .receive_block(new_block, long_p, Slot::new(slot), &[])
                .unwrap();
            assert!(reorged_blocks.is_empty());
            long_p = new_block;
            assert_eq!(engine.tip(), short_p);
        }

        {
            let bs = engine.branches();
            let short_branch = bs.branches().find(|b| b.id == short_p).unwrap();

            // however, with a `K` wider than the age of the fork, it will be
            // accepted
            let s_gen = engine.era_schedule.genesis().parameters.s_gen();
            assert_eq!(
                maxvalid_bg(
                    short_branch,
                    engine.branches().branches(),
                    engine.branches(),
                    |_| (NonZero::<u64>::MAX, s_gen)
                )
                .id,
                long_p
            );

            // a new denser chain will be selected as the main tip
            let mut parent = orig_engine.tip();
            let tip_height = engine.tip_branch().length;
            for slot in initial_height..=tip_height {
                let new_block = hash(&format!("dense-{slot}"));
                let (_, reorged_blocks) = engine
                    .receive_block(new_block, parent, Slot::new(slot), &[])
                    .unwrap();

                if slot < tip_height {
                    assert!(reorged_blocks.is_empty());
                } else {
                    // on the last block we trigger the reorg
                    let expected_reorg_len = usize::lossless_from(tip_height - initial_height);
                    assert_reorged_blocks(
                        &reorged_blocks,
                        &orig_engine.tip(),
                        &short_p,
                        expected_reorg_len,
                        &engine,
                    );
                }
                parent = new_block;
            }
            assert_eq!(engine.tip(), parent);
        }
    }

    #[test]
    fn newly_canonical_blocks_include_previously_received_fork_blocks() {
        // G - b1 - b2 - b3 (local chain)
        //       \
        //        f1 - f2 - f3 (received first, selected only at f3)
        let mut engine = create_canonical_chain(4.try_into().unwrap(), Some(config_with(10)));
        let fork_parent = hash(&1u64);
        let f1 = hash(&"fork-1");
        let f2 = hash(&"fork-2");
        let f3 = hash(&"fork-3");

        let outcome = engine
            .receive_block_with_canonical_change(f1, fork_parent, 4.into(), &[])
            .unwrap();
        assert_eq!(outcome.newly_canonical_blocks, Vec::<[u8; 32]>::new());

        let outcome = engine
            .receive_block_with_canonical_change(f2, f1, 5.into(), &[])
            .unwrap();
        assert_eq!(outcome.newly_canonical_blocks, Vec::<[u8; 32]>::new());

        let outcome = engine
            .receive_block_with_canonical_change(f3, f2, 6.into(), &[])
            .unwrap();
        assert_eq!(engine.tip(), f3);
        assert_eq!(outcome.newly_canonical_blocks, vec![f1, f2, f3]);
    }

    /// Check that reorged blocks are as below:
    /// origin - [... - tip]
    ///          \_________/
    ///         reorged blocks
    fn assert_reorged_blocks<Id: std::fmt::Debug + Eq + Ord + Hash + Copy>(
        blocks: &ReorgedBlocks<Id>,
        origin_excluded: &Id,
        tip: &Id,
        length: usize,
        cryptarchia: &Cryptarchia<Id>,
    ) {
        assert_eq!(blocks.iter().next().unwrap(), tip);
        assert_eq!(blocks.len(), length);
        blocks
            .iter()
            .rev()
            .fold(origin_excluded, |expected_parent, id| {
                assert_eq!(
                    &cryptarchia.branches().get(id).unwrap().parent(),
                    expected_parent
                );
                id
            });
    }

    #[test]
    fn test_getters() {
        let engine =
            <Cryptarchia<_>>::from_genesis(hash(&0u64), single_era(config()), State::Bootstrapping);
        let id_0 = engine.lib();

        // Get branch directly from HashMap
        let branch1 = engine.branches.get(&id_0).expect("branch1 should be there");

        let branches = engine.branches();

        // Get branch using getter
        let branch2 = branches.get(&id_0).expect("branch2 should be there");

        assert_eq!(branch1, branch2);
        assert_eq!(branch1.id(), branch2.id());
        assert_eq!(branch1.parent(), branch2.parent());
        assert_eq!(branch1.slot(), branch2.slot());
        assert_eq!(branch1.length(), branch2.length());

        let slot = Slot::genesis();

        assert_eq!(slot.strict_add(10.into()), Slot::from(10));

        let id_100 = hash(&100u64);

        assert!(
            branches.get(&id_100).is_none(),
            "id_100 should not be related to this branch"
        );
    }

    // It tests that a fork is kept until its fork point leaves the window.
    #[test]
    fn pruning_too_back_in_time() {
        // A window of 10 slots and k=50.
        // b0(LIB) - b1 - ... - b49
        //         \
        //          b100
        let mut cryptarchia =
            create_canonical_chain(50.try_into().unwrap(), Some(config_with_window(50, 1)));
        let (pruned_blocks, _) = cryptarchia
            .receive_block(hash(&100u64), hash(&0u64), 1.into(), &[])
            .expect("test block to be applied successfully.");
        // No block was pruned during Boostrapping.
        assert!(pruned_blocks.all().next().is_none());

        // The LIB stays at b0, as the chain is not longer than k.
        let (mut cryptarchia, pruned_blocks) = cryptarchia.online();
        assert_eq!(cryptarchia.lib(), hash(&0u64));
        assert!(pruned_blocks.all().next().is_none());

        // The LIB moves up one block a slot from b51 on. Up to b9, b100's fork
        // point b0 lies within the window, so the fork is kept.
        for i in 50..=59u64 {
            let (pruned_blocks, _) = cryptarchia
                .receive_block(hash(&i), hash(&(i - 1)), i.into(), &[])
                .expect("test block to be applied successfully.");
            assert!(pruned_blocks.stale_blocks.is_empty());
        }
        assert_eq!(cryptarchia.lib(), hash(&9u64));
        assert!(cryptarchia.branches.tips.contains(&hash(&100u64)));
        assert!(cryptarchia.branches.branches.contains_key(&hash(&0u64)));

        // At b10, b0 lies 10 slots before the LIB: the fork and b0 are pruned.
        let (pruned_blocks, _) = cryptarchia
            .receive_block(hash(&60u64), hash(&59u64), 60.into(), &[])
            .expect("test block to be applied successfully.");
        assert_eq!(cryptarchia.lib(), hash(&10u64));
        assert_eq!(pruned_blocks.stale_blocks, [hash(&100u64)].into());
        assert_eq!(
            pruned_blocks.immutable_blocks,
            [(9.into(), hash(&9u64))].into()
        );
        assert!(!cryptarchia.branches.tips.contains(&hash(&100u64)));
        assert!(!cryptarchia.branches.branches.contains_key(&hash(&100u64)));
        assert!(!cryptarchia.branches.branches.contains_key(&hash(&0u64)));
        assert!(cryptarchia.branches.branches.contains_key(&hash(&1u64)));
    }

    #[test]
    fn blocks_down_to_lib_candidates_are_the_last_blocks_of_every_branch() {
        // k=2
        // b0(LIB) - b1 - b2 - b3 - b4 - b5
        //                  \
        //                   b100
        let mut cryptarchia = create_canonical_chain(6.try_into().unwrap(), Some(config_with(2)));
        cryptarchia
            .receive_block(hash(&100u64), hash(&2u64), 3.into(), &[])
            .expect("test block to be applied successfully.");

        assert_eq!(
            cryptarchia.blocks_down_to_lib_candidates(),
            [3u64, 4, 5, 1, 2, 100].iter().map(hash).collect()
        );
    }

    #[test]
    fn blocks_down_to_base_candidate_reach_w_slots_below_the_lib_candidate() {
        // k=2, and `W = 1` at `f = 1/10`: a window of 10 slots. Block `i` is
        // at slot `i`.
        // b0(LIB) - ... - b17 - ... - b27 - b28 - b29
        //                               \
        //                                b100
        let mut cryptarchia =
            create_canonical_chain(30.try_into().unwrap(), Some(config_with_window(2, 1)));
        cryptarchia
            .receive_block(hash(&100u64), hash(&27u64), 28.into(), &[])
            .expect("test block to be applied successfully.");

        // The LIB candidate of b29 is b27, and its base candidate b17, the
        // newest block at least 10 slots before b27.
        assert_eq!(
            cryptarchia
                .blocks_down_to_base_candidate(cryptarchia.tip_branch())
                .collect::<Vec<_>>(),
            (17..=29u64).rev().map(|i| hash(&i)).collect::<Vec<_>>()
        );
        // b100's LIB candidate is b26, so its base candidate is b16.
        assert_eq!(
            cryptarchia.blocks_down_to_base_candidates(),
            (16..=29u64).chain([100]).map(|i| hash(&i)).collect()
        );

        // Near genesis the walk ends at the oldest block in the tree.
        let cryptarchia =
            create_canonical_chain(6.try_into().unwrap(), Some(config_with_window(2, 1)));
        assert_eq!(
            cryptarchia
                .blocks_down_to_base_candidate(cryptarchia.tip_branch())
                .count(),
            6
        );
    }

    #[test]
    fn lib_candidate_reads_the_finality_window_of_the_era_of_the_lib() {
        // K = 10 slots up to slot 49, and K = 5 from slot 50.
        // b0 - ... - b47 - ... - b57
        let eras = schedule(50, config_with(10), [(1, config_with(5))]);
        let cryptarchia = create_canonical_chain_over(58.try_into().unwrap(), eras);

        // Commit stops at b47: 48 + K > 57 with the K = 10 of the era of b47,
        // not the K = 5 of the era of the tip.
        let blocks: Vec<_> = cryptarchia
            .blocks_down_to_lib_candidate(cryptarchia.tip_branch())
            .collect();
        assert_eq!(
            blocks,
            (47..=57u64).rev().map(|i| hash(&i)).collect::<Vec<_>>()
        );

        let (cryptarchia, _) = cryptarchia.online();
        assert_eq!(cryptarchia.lib(), hash(&47u64));
    }

    #[test]
    fn pruning_with_no_stale_fork() {
        // Create a chain with 50 blocks with k=10.
        // b0(LIB) - b1 - ... b39 - b40 - ... - b49
        //                              \
        //                               b100
        let mut cryptarchia = create_canonical_chain(50.try_into().unwrap(), Some(config_with(10)));
        let (pruned_blocks, _) = cryptarchia
            .receive_block(hash(&100u64), hash(&40u64), 41.into(), &[])
            .expect("test block to be applied successfully.");
        // No block was pruned during Boostrapping.
        assert!(pruned_blocks.all().next().is_none());

        // Switch to Online to update LIB and trigger pruning.
        // b0 - b1 - ... b39(LIB) - b40 - ... - b49
        //                              \
        //                               b100
        let (cryptarchia, pruned_blocks) = cryptarchia.online();
        assert_eq!(cryptarchia.lib(), hash(&39u64));

        // But, b100 was not pruned.
        assert!(pruned_blocks.stale_blocks.is_empty());
        assert!(cryptarchia.branches.tips.contains(&hash(&100u64)));
        assert!(cryptarchia.branches.branches.contains_key(&hash(&100u64)));

        // Immutable blocks (excluding LIB) were pruned.
        assert_eq!(
            pruned_blocks.immutable_blocks,
            (0..=38u64).rev().map(|i| (i.into(), hash(&i))).collect()
        );
    }

    #[test]
    fn pruning_with_no_forks() {
        // Create an Online chain with 50 blocks with k=1.
        // b0 - b1 - ... - b48(LIB) - b49
        let (cryptarchia, pruned_blocks) =
            create_canonical_chain(50.try_into().unwrap(), Some(config_with(1))).online();
        assert_eq!(cryptarchia.lib(), hash(&48u64));

        // There were no stale forks.
        assert!(pruned_blocks.stale_blocks.is_empty());

        // Immutable blocks (excluding LIB) were pruned.
        assert_eq!(
            pruned_blocks.immutable_blocks,
            (0..=47u64).rev().map(|i| (i.into(), hash(&i))).collect()
        );
    }

    #[test]
    fn the_lib_keeps_the_finality_window_of_its_own_era_when_the_next_era_narrows_it() {
        // An online chain of 50 blocks with k=10, block `i` at slot `i`, which
        // an era with k=5 follows from slot 50.
        // b0 - ... - b39(LIB) - ... - b49
        let eras = schedule(50, config_with(10), [(1, config_with(5))]);
        let (mut cryptarchia, _) =
            create_canonical_chain_over(50.try_into().unwrap(), eras).online();
        assert_eq!(cryptarchia.lib(), hash(&39u64));

        // Commit reads `K` of the era of the slot of `B`. From a block of the
        // first era, `K = 10`, so the LIB keeps 10 slots behind the tip, up to
        // b49 at b59. b60 moves it to b50, and from b50 in the next era,
        // `K = 5`, on up to b55.
        for i in 50..=60u64 {
            cryptarchia
                .receive_block(hash(&i), hash(&(i - 1)), i.into(), &[])
                .expect("test block to be applied successfully.");
            let expected_lib = if i < 60 { i - 10 } else { 55 };
            assert_eq!(cryptarchia.lib(), hash(&expected_lib));
        }
    }

    #[test]
    fn the_lib_keeps_the_finality_window_of_its_own_era_when_the_next_era_widens_it() {
        // An online chain of 50 blocks with k=10, block `i` at slot `i`, which
        // an era with k=20 follows from slot 50.
        // b0 - ... - b39(LIB) - ... - b49
        let eras = schedule(50, config_with(10), [(1, config_with(20))]);
        let (mut cryptarchia, _) =
            create_canonical_chain_over(50.try_into().unwrap(), eras).online();
        assert_eq!(cryptarchia.lib(), hash(&39u64));

        // Commit reads `K` of the era of the slot of `B`. From a block of the
        // first era, `K = 10`, so the LIB keeps 10 slots behind the tip, up to
        // b50 at b60. From b50 in the next era, `K = 20`, so it holds at b50 up
        // to b70 and moves up with b71.
        for i in 50..=71u64 {
            cryptarchia
                .receive_block(hash(&i), hash(&(i - 1)), i.into(), &[])
                .expect("test block to be applied successfully.");
            let expected_lib = match i {
                ..=60 => i - 10,
                61..=70 => 50,
                _ => 51,
            };
            assert_eq!(cryptarchia.lib(), hash(&expected_lib));
        }
    }

    #[test]
    fn fork_choice_compares_chains_under_the_era_of_their_common_ancestor() {
        // A bootstrapping chain of 25 blocks, block `i` at slot `i`, over an
        // era with K = 10 and s_gen = 25 and, from slot 20, an era with K = 2
        // and s_gen = 5.
        // b0 - ... - b15 - ... - b21 - ... - b24
        let eras = schedule(20, config_with(10), [(1, config_with(2))]);
        let mut cryptarchia = create_canonical_chain_over(25.try_into().unwrap(), eras);

        // A fork off b21 at slots 25 to 28 is longer, but its common ancestor
        // lies 2 or more slots before the later tip, so the 5 slots after b21
        // decide: b22, b23 and b24 against 2 blocks.
        let mut parent = hash(&21u64);
        for i in 0..4u64 {
            let block = hash(&format!("a-{i}"));
            cryptarchia
                .receive_block(block, parent, (25 + i).into(), &[])
                .expect("test block to be applied successfully.");
            parent = block;
        }
        assert_eq!(cryptarchia.tip(), hash(&24u64));

        // A fork off b15 at slots 30 to 39 is read with the K and s_gen of the
        // era of b15: its 10 blocks in the 25 slots after b15 outnumber b16 to
        // b24. Under the s_gen = 5 of the tip's era, b16 to b20 would keep the
        // local chain.
        let mut parent = hash(&15u64);
        for i in 0..10u64 {
            let block = hash(&format!("b-{i}"));
            cryptarchia
                .receive_block(block, parent, (30 + i).into(), &[])
                .expect("test block to be applied successfully.");
            let expected_tip = if i < 9 { hash(&24u64) } else { block };
            assert_eq!(cryptarchia.tip(), expected_tip);
            parent = block;
        }
    }

    #[test]
    fn pruning_with_single_stale_fork() {
        // A window of 10 slots and k=10.
        // b0 - ... - b29 - b30 - ... - b39 - b40 - ... - b49
        //               \     \            \
        //                b100  b101          b102
        let mut cryptarchia =
            create_canonical_chain(50.try_into().unwrap(), Some(config_with_window(10, 1)));
        for (fork, parent) in [(100u64, 29u64), (101, 30), (102, 40)] {
            cryptarchia
                .receive_block(hash(&fork), hash(&parent), (parent + 1).into(), &[])
                .expect("test block to be applied successfully.");
        }

        // Switch to Online to update LIB and trigger pruning.
        let (mut cryptarchia, pruned_blocks) = cryptarchia.online();
        assert_eq!(cryptarchia.lib(), hash(&39u64));

        // b29 lies 10 slots before the LIB: its fork and itself were pruned.
        assert_eq!(pruned_blocks.stale_blocks, [hash(&100u64)].into());
        assert!(!cryptarchia.branches.tips.contains(&hash(&100u64)));
        assert!(!cryptarchia.branches.branches.contains_key(&hash(&100u64)));
        assert!(!cryptarchia.branches.branches.contains_key(&hash(&29u64)));

        // b30 lies 9 slots before it: its fork was kept, as was the fork above
        // the LIB.
        assert!(cryptarchia.branches.tips.contains(&hash(&101u64)));
        assert!(cryptarchia.branches.branches.contains_key(&hash(&30u64)));
        assert!(cryptarchia.branches.tips.contains(&hash(&102u64)));

        // Blocks up to the LIB became immutable.
        assert_eq!(
            pruned_blocks.immutable_blocks,
            (0..=38u64).map(|i| (i.into(), hash(&i))).collect()
        );

        // The fork kept below the LIB can be extended.
        cryptarchia
            .receive_block(hash(&103u64), hash(&101u64), 50.into(), &[])
            .expect("a fork within the window should be extended");
    }

    #[test]
    fn a_fork_below_the_lib_has_no_lib_candidate() {
        // A window of 10 slots, and K = 10 slots.
        // b0 - ... - b30 - ... - b39(LIB) - ... - b49
        //              \
        //               b101
        let mut cryptarchia =
            create_canonical_chain(50.try_into().unwrap(), Some(config_with_window(10, 1)));
        cryptarchia
            .receive_block(hash(&101u64), hash(&30u64), 31.into(), &[])
            .expect("test block to be applied successfully.");
        let (cryptarchia, _) = cryptarchia.online();
        assert_eq!(cryptarchia.lib(), hash(&39u64));

        // b30 lies 9 slots before the LIB, so its fork is kept, but the chain
        // of b101 does not contain the LIB.
        let fork_tip = cryptarchia.branches.get(&hash(&101u64)).unwrap();
        assert_eq!(
            cryptarchia.blocks_down_to_lib_candidate(fork_tip).count(),
            0
        );
        assert_eq!(
            cryptarchia.blocks_down_to_base_candidate(fork_tip).count(),
            0
        );
        assert_eq!(
            cryptarchia.blocks_down_to_base_candidates(),
            cryptarchia
                .blocks_down_to_base_candidate(cryptarchia.tip_branch())
                .collect()
        );
    }

    #[test]
    fn the_states_of_a_fork_below_the_lib_are_kept_within_the_window_of_each_tip() {
        // A window of 10 slots, and K = 10 slots.
        // b0 - ... - b30 - ... - b39(LIB) - ... - b49
        //              \
        //               b101(31) - b102(32) - b103(45) - b104(47)
        //                             \
        //                              b201(33)
        //                             \
        //                              b301(42)
        // b104 keeps b104, b103 and b102, the first block at least 10 slots
        // before it. b201 keeps b201, b102 and b101, stopping above the fork
        // point b30. b301 keeps b301 and b102, exactly 10 slots before it.
        let mut cryptarchia =
            create_canonical_chain(50.try_into().unwrap(), Some(config_with_window(10, 1)));
        for (id, parent, slot) in [
            (101u64, 30u64, 31u64),
            (102, 101, 32),
            (103, 102, 45),
            (104, 103, 47),
            (201, 102, 33),
            (301, 102, 42),
        ] {
            cryptarchia
                .receive_block(hash(&id), hash(&parent), slot.into(), &[])
                .expect("test block to be applied successfully.");
        }
        let (cryptarchia, _) = cryptarchia.online();
        assert_eq!(cryptarchia.lib(), hash(&39u64));

        let kept = |tip: u64| {
            cryptarchia.blocks_with_kept_states(cryptarchia.branches.get(&hash(&tip)).unwrap())
        };
        assert_eq!(kept(104), [104u64, 103, 102].map(|id| hash(&id)));
        assert_eq!(kept(201), [201u64, 102, 101].map(|id| hash(&id)));
        assert_eq!(kept(301), [301u64, 102].map(|id| hash(&id)));
        assert_eq!(
            kept(49),
            cryptarchia
                .blocks_down_to_base_candidate(cryptarchia.tip_branch())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            cryptarchia.blocks_with_kept_states_of_tips(),
            [kept(49), kept(104), kept(201), kept(301)]
                .concat()
                .into_iter()
                .collect()
        );

        // A LIB moved to b40 without pruning leaves the fork point b30 10
        // slots below it: a child of the fork fails rule 7, so the fork keeps
        // nothing. Only a move of the LIB without pruning reaches this state.
        let mut cryptarchia = cryptarchia;
        cryptarchia.branches.lib = hash(&40u64);
        let fork_tip = cryptarchia.branches.get(&hash(&104u64)).unwrap();
        assert!(!cryptarchia.admits_child_of(fork_tip));
        assert_eq!(
            cryptarchia.blocks_with_kept_states(fork_tip),
            Vec::<[u8; 32]>::new()
        );
    }

    #[test]
    fn pruning_with_multiple_stale_forks() {
        // A window of 10 slots and k=10.
        //              b200
        //             /
        // b0 - ... - b29 - b30 - ... - b49
        //               \     \
        //                b100  b101
        let mut cryptarchia =
            create_canonical_chain(50.try_into().unwrap(), Some(config_with_window(10, 1)));
        for (fork, parent) in [(100u64, 29u64), (200, 29), (101, 30)] {
            cryptarchia
                .receive_block(hash(&fork), hash(&parent), (parent + 1).into(), &[])
                .expect("test block to be applied successfully.");
        }

        let (cryptarchia, pruned_blocks) = cryptarchia.online();
        assert_eq!(cryptarchia.lib(), hash(&39u64));

        // Both forks from b29 were pruned.
        assert_eq!(
            pruned_blocks.stale_blocks,
            [hash(&100u64), hash(&200u64)].into()
        );
        assert!(!cryptarchia.branches.branches.contains_key(&hash(&100u64)));
        assert!(!cryptarchia.branches.branches.contains_key(&hash(&200u64)));

        // The fork from b30 was not.
        assert!(cryptarchia.branches.tips.contains(&hash(&101u64)));
    }

    #[test]
    fn pruning_stale_fork_with_multiple_tips() {
        // A window of 10 slots and k=10.
        // b0 - ... - b29 - ... - b49
        //               \
        //                b100 - b101
        //                     \
        //                       b200
        let mut cryptarchia =
            create_canonical_chain(50.try_into().unwrap(), Some(config_with_window(10, 1)));
        for (block, parent, slot) in [(100u64, 29u64, 30u64), (101, 100, 31), (200, 100, 32)] {
            cryptarchia
                .receive_block(hash(&block), hash(&parent), slot.into(), &[])
                .expect("test block to be applied successfully.");
        }

        let (cryptarchia, pruned_blocks) = cryptarchia.online();
        assert_eq!(cryptarchia.lib(), hash(&39u64));

        // All the blocks of the fork (b100, b101 and b200) were pruned.
        assert_eq!(
            pruned_blocks.stale_blocks,
            [hash(&100u64), hash(&101u64), hash(&200u64)].into()
        );
        for block in [100u64, 101, 200] {
            assert!(!cryptarchia.branches.branches.contains_key(&hash(&block)));
            assert!(!cryptarchia.branches.tips.contains(&hash(&block)));
        }
    }

    #[test]
    fn pruning_forks_when_receive_block() {
        // An Online chain with a window of 10 slots and k=2.
        // b0 - ... - b3 - ... - b12(LIB) - b13 - b14
        let (mut cryptarchia, _) =
            create_canonical_chain(15.try_into().unwrap(), Some(config_with_window(2, 1))).online();
        assert_eq!(cryptarchia.lib(), hash(&12u64));

        // Add a fork from b3, 9 slots before the LIB, and one above the LIB.
        // b3 - ... - b12(LIB) - b13 - b14
        //    \              \
        //     b100            b101
        for (fork, parent) in [(100u64, 3u64), (101, 13)] {
            let (pruned_blocks, _) = cryptarchia
                .receive_block(hash(&fork), hash(&parent), (parent + 1).into(), &[])
                .expect("test block to be applied successfully.");
            // No block is pruned since LIB was not updated.
            assert!(pruned_blocks.all().next().is_none());
        }
        assert_eq!(cryptarchia.lib(), hash(&12u64));

        // Add a block to the tip to update the LIB to b13, 10 slots after b3.
        let (pruned_blocks, _) = cryptarchia
            .receive_block(hash(&15u64), hash(&14u64), 15.into(), &[])
            .expect("test block to be applied successfully.");
        assert_eq!(cryptarchia.lib(), hash(&13u64));
        // The fork from b3 was pruned, and b3 with it.
        assert_eq!(pruned_blocks.stale_blocks, [hash(&100u64)].into());
        assert!(!cryptarchia.branches.branches.contains_key(&hash(&100u64)));
        assert!(!cryptarchia.branches.branches.contains_key(&hash(&3u64)));
        assert!(cryptarchia.branches.branches.contains_key(&hash(&4u64)));
        // b101 was not pruned.
        assert!(cryptarchia.branches.tips.contains(&hash(&101u64)));
        // b12 became immutable.
        assert_eq!(
            pruned_blocks.immutable_blocks,
            [(12.into(), hash(&12u64))].into(),
        );
    }

    #[test]
    fn pruning_a_block_forgets_its_missing_uncles() {
        // A window of 10 slots and k=1, block `i` at slot `i`.
        // b0 - b1 - ... - b12
        //       \
        //        b100(uncles=[absent])
        let mut cryptarchia =
            create_canonical_chain(13.try_into().unwrap(), Some(config_with_window(1, 1)));
        let absent = hash(&200u64);
        cryptarchia
            .receive_block(
                hash(&100u64),
                hash(&1u64),
                2.into(),
                &[UncleEntry {
                    id: absent,
                    slot: 1.into(),
                }],
            )
            .unwrap();
        assert!(cryptarchia.branches.missing_uncles.contains_key(&absent));

        // The LIB moves to b11, and the fork from b1 is pruned.
        let (cryptarchia, pruned_blocks) = cryptarchia.online();
        assert!(pruned_blocks.stale_blocks.contains(&hash(&100u64)));
        assert!(cryptarchia.branches.missing_uncles.is_empty());
    }

    #[test]
    fn broadcast_is_recorded_for_blocks_of_the_tree_until_they_are_pruned() {
        // A window of 10 slots and k=1, block `i` at slot `i`.
        // b0 - b1 - ... - b12
        //       \
        //        b100
        let mut cryptarchia =
            create_canonical_chain(13.try_into().unwrap(), Some(config_with_window(1, 1)));
        cryptarchia
            .receive_block(hash(&100u64), hash(&1u64), 2.into(), &[])
            .unwrap();

        assert!(!cryptarchia.mark_broadcast(hash(&200u64)));
        assert!(cryptarchia.mark_broadcast(hash(&100u64)));
        assert!(!cryptarchia.mark_broadcast(hash(&100u64)));
        assert!(cryptarchia.mark_broadcast(hash(&12u64)));
        assert!(cryptarchia.is_broadcast(&hash(&100u64)));
        assert!(!cryptarchia.is_broadcast(&hash(&11u64)));

        // The LIB moves to b11, and the fork from b1 is pruned.
        let (cryptarchia, pruned_blocks) = cryptarchia.online();
        assert!(pruned_blocks.stale_blocks.contains(&hash(&100u64)));
        assert_eq!(
            cryptarchia.broadcast_blocks().copied().collect::<Vec<_>>(),
            [hash(&12u64)]
        );
    }

    #[test]
    fn rule_7_refuses_a_block_forking_too_far_before_the_lib() {
        // A window of 10 slots and k=50, so that the LIB stays at b0.
        // b0(LIB) - b1 - ... - b19
        let mut cryptarchia =
            create_canonical_chain(20.try_into().unwrap(), Some(config_with_window(50, 1)));

        // With b11 as the LIB, b1 lies 10 slots before it and b2 9 slots.
        cryptarchia.branches.lib = hash(&11u64);
        let b1 = cryptarchia.branches.get(&hash(&1u64)).unwrap().clone();
        let b2 = cryptarchia.branches.get(&hash(&2u64)).unwrap().clone();
        assert!(!cryptarchia.admits_child_of(&b1));
        assert!(cryptarchia.admits_child_of(&b2));
        assert!(!cryptarchia.admits_block_at(1.into()));
        assert!(cryptarchia.admits_block_at(2.into()));

        assert_eq!(
            cryptarchia
                .receive_block(hash(&100u64), hash(&1u64), 2.into(), &[])
                .err(),
            Some(Error::OutsideUncleWindow(hash(&100u64)))
        );
        cryptarchia
            .receive_block(hash(&101u64), hash(&2u64), 3.into(), &[])
            .expect("a fork within the window should be admitted");
        // A block descending from the LIB is admitted.
        cryptarchia
            .receive_block(hash(&102u64), hash(&11u64), 12.into(), &[])
            .expect("a block descending from the LIB should be admitted");
    }

    /// Rule 7 reads `w(B_imm)`, the widest window of the eras from the slot of
    /// the LIB on, not the window of the era of the block.
    #[test]
    fn rule_7_reads_the_widest_window_from_the_lib() {
        // A window of 10 slots up to slot 49, and of 30 slots from slot 50.
        // b0 - b1 - ... - b40(LIB) - ... - b46, block `i` at slot `i`.
        let eras = schedule(
            50,
            config_with_window(10, 1),
            [(1, config_with_window(10, 3))],
        );
        let mut cryptarchia = create_canonical_chain_over(47.try_into().unwrap(), eras);
        cryptarchia.branches.lib = hash(&40u64);

        // A block at slot 46, of the era with a window of 10 slots, forking at
        // b15: 15 + 30 is above 40.
        cryptarchia
            .receive_block(hash(&100u64), hash(&15u64), 46.into(), &[])
            .expect("the fork point lies within w(B_imm)");
        // Forking at b10: 10 + 30 is not above 40.
        assert_eq!(
            cryptarchia
                .receive_block(hash(&101u64), hash(&10u64), 46.into(), &[])
                .err(),
            Some(Error::OutsideUncleWindow(hash(&101u64)))
        );
    }

    #[test]
    fn the_widest_uncle_window_covers_the_later_eras() {
        // 10 slots in era 0, 30 from slot 50 in era 1.
        let widening = schedule(
            50,
            config_with_window(10, 1),
            [(1, config_with_window(10, 3))],
        );
        assert_eq!(
            widest_uncle_window(&widening, 10.into(), |config| config),
            30
        );
        assert_eq!(
            widest_uncle_window(&widening, 60.into(), |config| config),
            30
        );

        // 30 slots in era 0, 10 from slot 50 in era 1.
        let narrowing = schedule(
            50,
            config_with_window(10, 3),
            [(1, config_with_window(10, 1))],
        );
        assert_eq!(
            widest_uncle_window(&narrowing, 10.into(), |config| config),
            30
        );
        assert_eq!(
            widest_uncle_window(&narrowing, 60.into(), |config| config),
            10
        );
    }

    #[test]
    fn the_block_k_behind_the_tip_reads_k_of_its_own_era() {
        // K = 10 until slot 50, in era 0, then K = 20 in era 1. Block `i` is at
        // slot `i`.
        let schedule = schedule(50, config_with(10), [(1, config_with(20))]);
        let k = |slot: u64| {
            finality_parameters_at(&schedule, slot.into(), |config| config)
                .finality_window
                .get()
        };
        let behind = |tip: u64| {
            create_canonical_chain_over(NonZero::new(tip + 1).unwrap(), Arc::clone(&schedule))
                .block_k_behind_tip()
        };

        assert_eq!((k(20), k(49), k(50)), (10, 10, 20));
        assert_eq!(behind(30), Some(hash(&20u64)), "30 - 20 is K of slot 20");
        assert_eq!(
            behind(65),
            Some(hash(&49u64)),
            "no block of era 1 lies its K behind, and 65 - 49 > K of slot 49"
        );
        assert_eq!(behind(75), Some(hash(&55u64)), "75 - 55 is K of slot 55");
        assert_eq!(behind(5), None, "5 - 0 < K of slot 0");
    }

    #[test]
    fn the_latest_block_behind_the_tip_is_none_if_no_block_lies_behind() {
        let chain = create_canonical_chain_over(
            NonZero::new(11).unwrap(),
            schedule(50, config_with(10), []),
        );
        let three_behind =
            |slot: Slot, tip_slot: Slot| tip_slot.into_inner() - slot.into_inner() >= 3;
        assert_eq!(
            chain.latest_block_behind_tip(three_behind),
            Some(hash(&7u64))
        );
        assert_eq!(chain.latest_block_behind_tip(|_, _| false), None);
    }

    #[test]
    fn the_finality_parameters_are_those_of_the_era_of_the_slot() {
        // k = 10 until slot 50, in era 0, then k = 20 in era 1; f = 1/10.
        let schedule = schedule(50, config_with(10), [(1, config_with(20))]);
        let at = |slot: u64| finality_parameters_at(&schedule, slot.into(), |config| config);
        let era_0 = FinalityParameters {
            finality_window: NonZero::new(10).unwrap(),
            finality_floor: 10,
            s_gen: NonZero::new(25).unwrap(),
        };
        let era_1 = FinalityParameters {
            finality_window: NonZero::new(20).unwrap(),
            finality_floor: 20,
            s_gen: NonZero::new(50).unwrap(),
        };
        assert_eq!(at(0), era_0);
        assert_eq!(at(49), era_0);
        assert_eq!(at(50), era_1);
        assert_eq!(at(99), era_1);
    }
}

#[cfg(test)]
mod uncle_tests {
    use std::{
        collections::HashSet,
        num::{NonZero, NonZeroU32},
        sync::Arc,
    };

    use lb_utils::math::PositiveU32Ratio;

    use crate::{
        Branch, Config, Cryptarchia, EraSchedule, Slot, SlotActivationCoeff, State, UncleEntry,
        UncleStatus,
        tests::{TEST_MAX_UNCLES, config_with_window, schedule, single_era},
    };

    /// The uncles [`Cryptarchia::select_uncles`] selects for a block
    /// extending `parent` at `slot`, with `T_M = 0` and every block broadcast.
    fn select(engine: &Cryptarchia<HeaderId>, parent: HeaderId, slot: u64) -> Vec<HeaderId> {
        select_with(&broadcast_all(engine), parent, slot, 0)
    }

    /// The uncles [`Cryptarchia::select_uncles`] selects for a block
    /// extending `parent` at `slot`, with `T_M = message_traversal`.
    fn select_with(
        engine: &Cryptarchia<HeaderId>,
        parent: HeaderId,
        slot: u64,
        message_traversal: u64,
    ) -> Vec<HeaderId> {
        engine
            .select_uncles(
                engine.branches().get(&parent).unwrap(),
                slot.into(),
                message_traversal,
            )
            .iter()
            .map(|uncle| uncle.id())
            .collect()
    }

    /// `engine` with `broadcast` holding for every block.
    fn broadcast_all(engine: &Cryptarchia<HeaderId>) -> Cryptarchia<HeaderId> {
        let mut engine = engine.clone();
        let blocks: Vec<HeaderId> = engine.branches.branches.keys().copied().collect();
        for block in blocks {
            engine.mark_broadcast(block);
        }
        engine
    }

    #[test]
    fn select_uncles_honors_the_window() {
        //           |----- window ------|
        //           |                   |
        // g(0) ----- b1(8) -- b2(10)     <- adding b2(11)
        //  |          |-- u3(9)
        //  |          |------------------- u4(11)
        //  |-- u1(7)
        //  |-------- u2(8)
        //
        // Only u3 is selected. Other uncles are excluded because of the
        // following reasons:
        // - u1's parent is older than the window.
        // - u2's parent is older than the window.
        // - u4 is out of the window.
        let [g, b1, b2, u1, u2, u3, u4] = [0u64, 1, 2, 3, 4, 5, 6];
        let window = 3;
        let engine = build_tree(
            window,
            g,
            [
                (b1, g, 8.into()),
                (b2, b1, 10.into()),
                (u1, g, 7.into()),
                (u2, g, 8.into()),
                (u3, b1, 9.into()),
                (u4, b1, 11.into()),
            ],
        );

        assert_eq!(select(&engine, b2, 11), [u3]);
    }

    #[test]
    fn select_uncles_selects_nothing_with_the_minimum_window() {
        //              |-- window ---|
        //              |             |
        // g(0) -- b1(9) -- b2(10)     <- adding b2(11)
        //          |        |----------- u3(11)
        //          |
        //  |       |------ u2(10)
        //  |
        //  |----- u1(9)
        //
        // With `uncle_reference_window_in_slot = 1`, a proposal at slot 11 can
        // only reference slot 10. It means that no uncle can be
        // selected.
        let [g, b1, b2, u1, u2, u3] = [0u64, 1, 2, 3, 4, 5];
        let window = 1;
        let engine = build_tree(
            window,
            g,
            [
                (b1, g, 9.into()),
                (b2, b1, 10.into()),
                (u1, g, 9.into()),
                (u2, b1, 10.into()),
                (u3, b2, 11.into()),
            ],
        );

        assert_eq!(select(&engine, b1, 11), Vec::<HeaderId>::new());
    }

    /// Rule 7 and fork pruning at the narrowest window, `w(LIB) = 1` slot,
    /// with the LIB at b3: `sl + w` is below `sl(LIB)` for b1, equal to it for
    /// b2, and above it for the LIB itself.
    #[test]
    fn rule_7_and_fork_pruning_compare_at_the_minimum_window() {
        // g(0) - b1(1) - b2(2) - b3(3) - ... - b13(13)
        //         \       \       \
        //          x1(2)   x2(3)   x3(4)
        let [x1, x2, x3] = [101u64, 102, 103];
        let blocks: Vec<(HeaderId, HeaderId, Slot)> = (1..=13u64)
            .map(|i| (i, i - 1, i.into()))
            .chain([(x1, 1, 2.into()), (x2, 2, 3.into()), (x3, 3, 4.into())])
            .collect();

        let mut engine = build_tree(1, 0, blocks.clone());
        engine.branches.lib = 3;
        for (parent, admitted) in [(1, false), (2, false), (3, true), (x3, true), (4, true)] {
            let parent = engine.branches.get(&parent).unwrap().clone();
            assert_eq!(
                engine.admits_child_of(&parent),
                admitted,
                "a child of {}",
                parent.id
            );
        }
        for (slot, admitted) in [(1u64, false), (2, false), (3, true)] {
            assert_eq!(
                engine.admits_block_at(slot.into()),
                admitted,
                "a block at {slot}"
            );
        }

        // K = 10 slots and φ = 10 put the LIB at b3.
        let (engine, pruned) = build_tree(1, 0, blocks).online();
        assert_eq!(engine.lib(), 3);
        assert_eq!(pruned.stale_blocks, [x1, x2].into());
        assert!(engine.branches.tips.contains(&x3));
    }

    #[test]
    fn a_held_commit_moves_no_lib_until_its_release() {
        // K = 10 slots and φ = 2. A fork x(100) off genesis, then
        // g(0) - b1(1) - ... - b20(20).
        let config = || single_era(config_with_finality(10, TEST_MAX_UNCLES, 10, 2));
        let blocks = || {
            core::iter::once((100, 0, Slot::from(1)))
                .chain((1..=20u64).map(|i| (i, i - 1, i.into())))
        };

        let mut reference = Cryptarchia::from_genesis(0, config(), State::Online);
        let mut reference_stale = HashSet::new();
        for (id, parent, slot) in blocks() {
            let (pruned, _) = reference.receive_block(id, parent, slot, &[]).unwrap();
            reference_stale.extend(pruned.stale_blocks);
        }

        let mut engine = Cryptarchia::from_genesis(0, config(), State::Online).hold_commit();
        for (id, parent, slot) in blocks() {
            let (pruned, _) = engine.receive_block(id, parent, slot, &[]).unwrap();
            assert!(pruned.all().next().is_none());
            assert_eq!(engine.lib(), 0);
        }
        let commit_point = commit_point_from(&engine, 20);
        assert_ne!(commit_point, 0);

        let (engine, pruned) = engine.release_commit();
        assert!(!engine.commit_held());
        assert_eq!(engine.lib(), commit_point);
        assert_eq!(engine.lib(), reference.lib());
        assert!(pruned.stale_blocks.contains(&100));
        assert_eq!(pruned.stale_blocks, reference_stale);
    }

    #[test]
    fn the_bootstrap_rule_ends_a_hold_of_commit_without_running_it() {
        let config = single_era(config_with_finality(10, TEST_MAX_UNCLES, 10, 2));
        let mut engine = Cryptarchia::from_genesis(0, config, State::Online).hold_commit();
        for i in 1..=20u64 {
            let (_pruned, _reorged) = engine.receive_block(i, i - 1, i.into(), &[]).unwrap();
        }

        let engine = engine.bootstrap();
        assert!(!engine.commit_held());
        assert_eq!(engine.lib(), 0);

        // The switch back to the Online rule runs Commit.
        let (engine, _) = engine.online();
        assert_eq!(engine.lib(), commit_point_from(&engine, 20));
        assert_ne!(engine.lib(), 0);
    }

    /// The block Commit makes the LIB from `tip`, with the LIB at genesis.
    fn commit_point_from(engine: &Cryptarchia<HeaderId>, tip: HeaderId) -> HeaderId {
        engine
            .branches
            .lib_candidate(engine.branches.get(&tip).unwrap(), &engine.era_schedule)
            .expect("The chain of the tip contains the LIB.")
            .id
    }

    #[test]
    fn the_lib_candidate_follows_the_finality_window_and_floor_of_the_era_of_each_candidate() {
        // K = 8 slots and φ = 4 up to slot 19, and K = 4 slots and φ = 2 from
        // slot 20, with a window of 10 slots.
        // g(0) - b1(1) - b2(2) - b3(5) - b4(7) - b5(12) - b6(16) - b7(19)
        //                  \                       \
        //                   u1(3)                   u2(13)
        // b4 references u1 and b7 references u2. The chain goes on with
        // b8(21), b9(22), b10(26), b11(27) and b12(30).
        let blocks: [(HeaderId, HeaderId, u64, Vec<u64>); 14] = [
            (1, 0, 1, vec![]),
            (2, 1, 2, vec![]),
            (101, 2, 3, vec![]),
            (3, 2, 5, vec![]),
            (4, 3, 7, vec![3]),
            (5, 4, 12, vec![]),
            (102, 5, 13, vec![]),
            (6, 5, 16, vec![]),
            (7, 6, 19, vec![13]),
            (8, 7, 21, vec![]),
            (9, 8, 22, vec![]),
            (10, 9, 26, vec![]),
            (11, 10, 27, vec![]),
            (12, 11, 30, vec![]),
        ];
        let uncle_at = |slot: u64| match slot {
            3 => 101,
            13 => 102,
            _ => unreachable!("no uncle at slot {slot}"),
        };
        let engine = build_tree_with_uncle_slots_over(
            schedule(
                20,
                config_with_finality(10, TEST_MAX_UNCLES, 8, 4),
                [(1, config_with_finality(10, TEST_MAX_UNCLES, 4, 2))],
            ),
            0,
            blocks.iter().map(|(id, parent, slot, uncles)| {
                (
                    *id,
                    *parent,
                    (*slot).into(),
                    uncles
                        .iter()
                        .map(|slot| UncleEntry {
                            id: uncle_at(*slot),
                            slot: (*slot).into(),
                        })
                        .collect(),
                )
            }),
        );
        for (id, _, _, uncles) in &blocks {
            assert!(
                engine
                    .branches
                    .get(id)
                    .unwrap()
                    .uncles()
                    .all(|(_, status)| status == UncleStatus::Valid),
                "the entries of {id} are valid"
            );
            assert_eq!(
                engine.branches.get(id).unwrap().uncles().count(),
                uncles.len()
            );
        }

        // The rule, from the blocks above: the candidate `B` moves from the
        // LIB to its child `C` while `sl_C + K ≤ sl_tip` and at least `φ`
        // slots in `(sl_C, sl_tip]` hold a block of the chain or a valid
        // entry of one, with the `K` and `φ` of the era of `sl_B`.
        let oracle = |tip: HeaderId| {
            let block = |id: HeaderId| blocks.iter().find(|block| block.0 == id);
            let slot = |id: HeaderId| block(id).map_or(0, |block| block.2);
            let mut chain = vec![tip];
            while let Some((_, parent, _, _)) = block(*chain.last().unwrap()) {
                chain.push(*parent);
            }
            chain.reverse();
            let occupied = |s: u64| {
                chain.iter().any(|id| {
                    slot(*id) == s || block(*id).is_some_and(|block| block.3.contains(&s))
                })
            };
            let tip_slot = slot(tip);
            chain
                .windows(2)
                .find(|pair| {
                    let (finality_window, finality_floor) =
                        if slot(pair[0]) < 20 { (8, 4) } else { (4, 2) };
                    let child_slot = slot(pair[1]);
                    child_slot + finality_window > tip_slot
                        || ((child_slot + 1)..=tip_slot)
                            .filter(|s| occupied(*s))
                            .count()
                            < finality_floor
                })
                .map_or(tip, |pair| pair[0])
        };

        for (tip, lib_candidate) in [
            // The entry of b7 occupies slot 13. Without it, b3 stays.
            (7, 4),
            // K of the era of b7 keeps b8 back. K of the era of b8 would not.
            (11, 7),
            (12, 10),
        ] {
            assert_eq!(oracle(tip), lib_candidate, "the oracle at b{tip}");
        }
        for tip in core::iter::once(0).chain(blocks.iter().map(|block| block.0)) {
            assert_eq!(
                commit_point_from(&engine, tip),
                oracle(tip),
                "the LIB candidate of b{tip}"
            );
        }
    }

    #[test]
    fn commit_keeps_the_finality_window_in_slots() {
        // K = 10 slots and φ = 2.
        let config = || single_era(config_with_finality(10, TEST_MAX_UNCLES, 10, 2));

        // A block in every slot: b10 is the last block K slots below b20.
        let engine = build_tree_over(config(), 0, (1..=20u64).map(|i| (i, i - 1, i.into())));
        assert_eq!(commit_point_from(&engine, 20), 10);

        // g(0) - b1(1) - b2(2) - b3(20) - b4(21)
        // b3 lies 1 slot below b4, so Commit stops at b2, two blocks deep.
        let engine = build_tree_over(
            config(),
            0,
            [
                (1, 0, 1.into()),
                (2, 1, 2.into()),
                (3, 2, 20.into()),
                (4, 3, 21.into()),
            ],
        );
        assert_eq!(commit_point_from(&engine, 4), 2);
    }

    #[test]
    fn commit_stops_where_the_slots_after_the_child_fall_below_the_floor() {
        // K = 4 slots and φ = 3.
        // g(0) - b1(1) - b2(2) - b3(10) - b4(11)
        // b2 lies more than K slots below b4, but only slots 10 and 11 are
        // occupied after it, so Commit stops at b1.
        let engine = build_tree_over(
            single_era(config_with_finality(10, TEST_MAX_UNCLES, 4, 3)),
            0,
            [
                (1, 0, 1.into()),
                (2, 1, 2.into()),
                (3, 2, 10.into()),
                (4, 3, 11.into()),
            ],
        );
        assert_eq!(commit_point_from(&engine, 4), 1);
    }

    #[test]
    fn the_floor_counts_the_slots_of_valid_entries_only() {
        // K = 4 slots, φ = 3 and a window of 10 slots.
        // g(0) - b1(1) - b2(2) - b3(10) - b4(11)
        //                   \
        //                    u(5)
        // b3 holds one entry. Valid, it occupies slot 5 after b2, and Commit
        // reaches b2. Invalid or Missing, it counts for nothing, and Commit
        // stops at b1.
        let u = 50;
        for (entry, status, lib) in [
            (
                UncleEntry {
                    id: u,
                    slot: 5.into(),
                },
                UncleStatus::Valid,
                2,
            ),
            (
                UncleEntry {
                    id: u,
                    slot: 6.into(),
                },
                UncleStatus::Invalid,
                1,
            ),
            (
                UncleEntry {
                    id: 99,
                    slot: 5.into(),
                },
                UncleStatus::Missing,
                1,
            ),
        ] {
            let engine = build_tree_with_uncle_slots_over(
                single_era(config_with_finality(10, TEST_MAX_UNCLES, 4, 3)),
                0,
                [
                    (1, 0, 1.into(), vec![]),
                    (2, 1, 2.into(), vec![]),
                    (u, 2, 5.into(), vec![]),
                    (3, 2, 10.into(), vec![entry]),
                    (4, 3, 11.into(), vec![]),
                ],
            );
            assert_eq!(
                engine
                    .branches
                    .get(&3)
                    .unwrap()
                    .uncles()
                    .collect::<Vec<_>>(),
                [(entry, status)]
            );
            assert_eq!(commit_point_from(&engine, 4), lib, "{status:?}");
        }
    }

    #[test]
    fn the_floor_counts_from_the_slot_after_the_child_to_the_slot_of_the_tip() {
        // K = 36,000 slots and φ = 1,001, the values of Finality Floor. The
        // LIB moves from genesis to C = b1 only if `sl_C + K ≤ sl_tip` and
        // the slots 2 to `sl_tip` hold φ occupied slots. Each block's id is
        // its slot.
        const K: u64 = 36_000;
        const PHI: u64 = 1_001;
        let config = || single_era(config_with_finality(10, TEST_MAX_UNCLES, K, PHI));
        let chain = |slots: &[u64]| {
            build_tree_over(
                config(),
                0,
                core::iter::once(&1).chain(slots).scan(0, |parent, &slot| {
                    let block = (slot, *parent, slot.into());
                    *parent = slot;
                    Some(block)
                }),
            )
        };
        let between = |last: u64| (2..=last).collect::<Vec<_>>();

        // The first slot counted, 2, and the last, the tip's 1 + K, with
        // φ − 2 slots between them: Commit reaches C.
        let engine = chain(&[between(1_001), vec![1 + K]].concat());
        assert_eq!(commit_point_from(&engine, 1 + K), 1);

        // The tip one slot earlier: C lies less than K slots below it.
        let engine = chain(&[between(1_001), vec![K]].concat());
        assert_eq!(commit_point_from(&engine, K), 0);

        // An occupied slot past the tip, on a block after it, is not counted
        // from that tip: φ − 1 slots. From the later block it is.
        let engine = chain(&[between(1_000), vec![1 + K, 2 + K]].concat());
        assert_eq!(commit_point_from(&engine, 1 + K), 0);
        assert_eq!(commit_point_from(&engine, 2 + K), 1);

        // Slot 2 left empty, and a valid uncle entry of b3 occupies a slot in
        // its place. At slot 2, after C, it is counted and Commit reaches C.
        // At C's own slot 1 it is not: φ − 1 slots.
        for (uncle_slot, uncle_parent, lib) in [(2, 1, 1), (1, 0, 0)] {
            let uncle = 100_000 + uncle_slot;
            let entry = UncleEntry {
                id: uncle,
                slot: uncle_slot.into(),
            };
            let blocks = [
                (1, 0, 1.into(), vec![]),
                (uncle, uncle_parent, uncle_slot.into(), vec![]),
            ]
            .into_iter()
            .chain(
                (3..=1_001u64)
                    .chain(core::iter::once(1 + K))
                    .scan(1, |parent, slot| {
                        let entries = if slot == 3 { vec![entry] } else { vec![] };
                        let block = (slot, *parent, slot.into(), entries);
                        *parent = slot;
                        Some(block)
                    }),
            );
            let engine = build_tree_with_uncle_slots_over(config(), 0, blocks);
            assert_eq!(
                engine
                    .branches
                    .get(&3)
                    .unwrap()
                    .uncles()
                    .collect::<Vec<_>>(),
                [(entry, UncleStatus::Valid)]
            );
            assert_eq!(
                commit_point_from(&engine, 1 + K),
                lib,
                "uncle at {uncle_slot}"
            );
        }
    }

    #[test]
    fn the_online_rule_adopts_a_longer_chain_at_any_depth_above_the_lib() {
        // k = 1, K = 20 slots and φ = 1.
        // b0 - ... - b20(LIB) - ... - b25 - ... - b40
        //                                \
        //                                 f41 - ... - f56
        let (mut engine, _) = build_tree_over(
            single_era(config_with_finality(10, TEST_MAX_UNCLES, 20, 1)),
            0,
            (1..=40u64).map(|i| (i, i - 1, i.into())),
        )
        .online();
        assert_eq!(engine.lib(), 20);
        // The fork from b25 is 15 blocks deep from b40, beyond k. It is
        // adopted once it is longer.
        let mut parent = 25;
        for slot in 41..=56u64 {
            let block = 100 + slot;
            engine
                .receive_block(block, parent, slot.into(), &[])
                .unwrap();
            let expected_tip = if slot < 56 { 40 } else { block };
            assert_eq!(engine.tip(), expected_tip, "at slot {slot}");
            parent = block;
        }
    }

    #[test]
    fn the_bootstrap_rule_takes_the_longer_chain_on_equal_density() {
        // K = 4 slots and s_gen = 2. Once a tip reaches slot 4, the forks from
        // genesis are compared by density over slots 1 and 2: 2 blocks each.
        // g(0) - b1(1) - b2(2) - b3(3)
        //   \
        //    x1(1) - x2(2) - x3(5) - x4(6)
        let mut engine = build_tree_over(
            single_era(config_with_finality(10, TEST_MAX_UNCLES, 4, 1)),
            0,
            [(1, 0, 1.into()), (2, 1, 2.into()), (3, 2, 3.into())],
        );
        assert_eq!(engine.era_schedule.genesis().parameters.s_gen().get(), 2);
        for (block, parent, slot, expected_tip) in [
            (11, 0, 1, 3),
            (12, 11, 2, 3),
            (13, 12, 5, 3),
            (14, 13, 6, 14),
        ] {
            engine
                .receive_block(block, parent, slot.into(), &[])
                .unwrap();
            assert_eq!(engine.tip(), expected_tip, "after {block}");
        }
    }

    #[test]
    fn a_block_that_extends_the_local_chain_wins_a_tie() {
        // g(0) - b1(1) - b2(2) - b(4)
        //         \
        //          f2(3) - f3(5), which references b
        // f3 waits for b. When b arrives, b and f3 are equally long, and the
        // rule runs from b, which extends the local chain b2, so a tie keeps
        // b although f3 has the lower ID.
        let b = 90;
        let mut engine = build_tree_with_uncle_slots_over(
            single_era(config_with_finality(10, TEST_MAX_UNCLES, 10, 1)),
            0,
            [
                (1, 0, 1.into(), vec![]),
                (2, 1, 2.into(), vec![]),
                (20, 1, 3.into(), vec![]),
                (
                    30,
                    20,
                    5.into(),
                    vec![UncleEntry {
                        id: b,
                        slot: 4.into(),
                    }],
                ),
            ],
        );
        assert_eq!(engine.tip(), 2);
        engine.receive_block(b, 2, 4.into(), &[]).unwrap();
        assert_eq!(
            engine.branches.get(&30).unwrap().uncles().next(),
            Some((
                UncleEntry {
                    id: b,
                    slot: 4.into()
                },
                UncleStatus::Valid
            ))
        );
        assert_eq!(engine.tip(), b);
    }

    #[test]
    fn equally_long_forks_are_visited_in_order_of_id() {
        // g(0) - b1(1) - b2(2) - x(5 + i) for each fork x
        //         \
        //          u(3)
        // Every fork references u, so none is adoptable until u arrives. Then
        // all are longer than b2 and equally long, and the one with the lowest
        // ID wins, whatever its slot.
        let u = 77;
        let forks = [60, 45, 52, 41, 58, 47];
        let mut engine = build_tree_with_uncle_slots_over(
            single_era(config_with_finality(10, TEST_MAX_UNCLES, 10, 1)),
            0,
            [(1, 0, 1.into(), vec![]), (2, 1, 2.into(), vec![])]
                .into_iter()
                .chain(forks.iter().zip(5u64..).map(|(&fork, slot)| {
                    (
                        fork,
                        2,
                        slot.into(),
                        vec![UncleEntry {
                            id: u,
                            slot: 3.into(),
                        }],
                    )
                })),
        );
        assert_eq!(engine.tip(), 2);
        engine.receive_block(u, 1, 3.into(), &[]).unwrap();
        assert_eq!(engine.tip(), 41);
    }

    #[test]
    fn the_bootstrap_rule_measures_the_age_of_a_fork_from_the_later_tip() {
        // K = 10 slots and s_gen = 2.
        // g(0) - b1(1) - b2(2) - b3(3)
        //   \
        //    x1(9) - x2(10) - x3(11) - x4(12)
        // The common ancestor g lies 10 slots before x4, so the forks are
        // compared by density over slots 1 and 2, where only b1 and b2 lie:
        // the longer fork is not adopted.
        let mut engine = build_tree_over(
            single_era(config_with_finality(10, TEST_MAX_UNCLES, 10, 1)),
            0,
            [(1, 0, 1.into()), (2, 1, 2.into()), (3, 2, 3.into())],
        );
        assert_eq!(engine.era_schedule.genesis().parameters.s_gen().get(), 2);
        let mut parent = 0;
        for (block, slot) in [(11, 9), (12, 10), (13, 11), (14, 12)] {
            engine
                .receive_block(block, parent, slot.into(), &[])
                .unwrap();
            assert_eq!(engine.tip(), 3, "after {block}");
            parent = block;
        }
    }

    #[test]
    fn select_uncles_takes_at_most_max_uncles() {
        //  |----------------- window -------------------|
        //  |                                            |
        // g(0) ----------------------------------- b1(6)  <- adding b2(7)
        //  |
        //  |- u1(1)
        //  |-------- u2(2)
        //  |--------------- u3(3)
        //  |--------------------- u4(4)
        //  |--------------------------- u5(5)
        //
        // u1~u4 are selected. u5 is excluded because the era allows 4 uncles.
        let [g, b1, u1, u2, u3, u4, u5] = [0u64, 1, 2, 3, 4, 5, 6];
        let window = 10;
        let engine = build_tree(
            window,
            g,
            [
                (b1, g, 6.into()),
                (u1, g, 1.into()),
                (u2, g, 2.into()),
                (u3, g, 3.into()),
                (u4, g, 4.into()),
                (u5, g, 5.into()),
            ],
        );

        assert_eq!(select(&engine, b1, 7), [u1, u2, u3, u4]);
    }

    #[test]
    fn select_uncles_takes_uncles_of_an_earlier_era() {
        // The tree of `select_uncles_takes_at_most_max_uncles`, with the era of
        // the new block starting at slot 3: u1 and u2 are of the previous era,
        // and taken with u3 and u4 as the era's 4 uncles.
        let [g, b1, u1, u2, u3, u4, u5] = [0u64, 1, 2, 3, 4, 5, 6];
        let window = config(10.try_into().unwrap());
        let engine = build_tree_over(
            schedule(3, window.clone(), [(1, window)]),
            g,
            [
                (b1, g, 6.into()),
                (u1, g, 1.into()),
                (u2, g, 2.into()),
                (u3, g, 3.into()),
                (u4, g, 4.into()),
                (u5, g, 5.into()),
            ],
        );

        assert_eq!(select(&engine, b1, 7), [u1, u2, u3, u4]);
    }

    #[test]
    fn select_uncles_takes_at_most_the_maximum_of_the_era_of_the_block() {
        // The tree of `select_uncles_takes_at_most_max_uncles`, with the era of
        // the new block starting at slot 3 and allowing 2 uncles: the first 2
        // are taken, u1 and u2 of the previous era.
        let [g, b1, u1, u2, u3, u4, u5] = [0u64, 1, 2, 3, 4, 5, 6];
        let window = 10;
        let engine = build_tree_over(
            schedule(3, config(window), [(1, config_with_max_uncles(window, 2))]),
            g,
            [
                (b1, g, 6.into()),
                (u1, g, 1.into()),
                (u2, g, 2.into()),
                (u3, g, 3.into()),
                (u4, g, 4.into()),
                (u5, g, 5.into()),
            ],
        );

        assert_eq!(select(&engine, b1, 7), [u1, u2]);
    }

    #[test]
    fn select_uncles_takes_the_window_of_the_era_of_the_block() {
        //               |-- window of the block's era --|
        //               |                               |
        // g(0) ------- b1(5) ----------------------- b2(9)  <- adding b3(10)
        //  |            |
        //  |- u1(4)     |- u2(6)
        //
        // The era of the new block starts at slot 3, with a window of 5 slots,
        // which holds only u2's parent: only u2 is selected, though the window
        // of 10 slots of the era before would hold u1's parent too.
        let [g, b1, b2, u1, u2] = [0u64, 1, 2, 3, 4];
        let engine = build_tree_over(
            schedule(
                3,
                config(10.try_into().unwrap()),
                [(1, config(5.try_into().unwrap()))],
            ),
            g,
            [
                (b1, g, 5.into()),
                (b2, b1, 9.into()),
                (u1, g, 4.into()),
                (u2, b1, 6.into()),
            ],
        );

        assert_eq!(select(&engine, b2, 10), [u2]);
    }

    #[test]
    fn select_uncles_takes_any_block_of_a_fork() {
        //  |----------------- window -------------------|
        //  |                                            |
        // g(0) ----------------------------------- b1(6)  <- adding b2(7)
        //  |
        //  |- u1(1) -- u2(2)
        //
        // Both are selected: u2's fork point g is within the window too.
        let [g, b1, u1, u2] = [0u64, 1u64, 2, 3];
        let window = 10;
        let engine = build_tree(
            window,
            g,
            [(b1, g, 6.into()), (u1, g, 1.into()), (u2, u1, 2.into())],
        );

        assert_eq!(select(&engine, b1, 7), [u1, u2]);
    }

    #[test]
    fn select_uncles_waits_the_message_traversal_time() {
        // g(0) ------------- b1(6)  <- adding b2(8)
        //  |-- u1(4)
        //  |-- u2(5)
        //
        // With `T_M = 4`, u1 is selected (4 + 4 <= 8) and u2 is not (5 + 4 >
        // 8). With `T_M = 5`, neither is.
        let [g, b1, u1, u2] = [0u64, 1, 2, 3];
        let engine = broadcast_all(&build_tree(
            10,
            g,
            [(b1, g, 6.into()), (u1, g, 4.into()), (u2, g, 5.into())],
        ));

        assert_eq!(select_with(&engine, b1, 8, 4), [u1]);
        assert_eq!(select_with(&engine, b1, 8, 5), Vec::<HeaderId>::new());
    }

    #[test]
    fn select_uncles_takes_only_broadcast_or_referenced_forks() {
        // g(0) -- b1(5, uncles=[u1 at 1]) ---- b2(6)  <- adding b3(7)
        //  |-- u1(1) -- u2(2) -- u3(3)
        //  |-- v1(1) ---------- v2(4)
        //
        // `broadcast` holds for u2 and v2 only.
        // - u1 is referenced by b1, so u2 is selected. u3 is not broadcast.
        //   u1's slot is occupied by b1's entry.
        // - v1 is neither broadcast nor referenced, so neither v1 nor v2 is
        //   selected.
        let [g, b1, b2, u1, u2, u3, v1, v2] = [0u64, 1, 2, 3, 4, 5, 6, 7];
        let mut engine = build_tree_with_uncle_slots(
            10,
            g,
            [
                (u1, g, 1.into(), Vec::new()),
                (u2, u1, 2.into(), Vec::new()),
                (u3, u2, 3.into(), Vec::new()),
                (v1, g, 1.into(), Vec::new()),
                (v2, v1, 4.into(), Vec::new()),
                (b1, g, 5.into(), vec![entry(u1, 1)]),
                (b2, b1, 6.into(), Vec::new()),
            ],
        );
        assert!(engine.mark_broadcast(u2));
        assert!(engine.mark_broadcast(v2));

        assert_eq!(select_with(&engine, b2, 7, 0), [u2]);
    }

    #[test]
    fn select_uncles_skips_occupied_slots() {
        //        |------------------- window ------------------|
        //        |                                             |
        // g(0) -- b1(5) -- b3(7, uncle_slots=[6]) -- b4(8)     <- adding b5(10)
        //           |       |                         |---u4(9)
        //           |       |
        //           |       |----------------------- u3(8)
        //           |
        //           |-- u1(6)
        //           |-- u2(7)
        //
        // Only u4 is selected. Other uncles' slots are already occupied:
        // - u1's slot 6 is occupied by b3's uncle slot.
        // - u2's slot 7 is occupied by b3.
        // - u3's slot 8 is occupied by b4.

        let [g, b1, b3, b4, u1, u2, u3, u4] = [0u64, 1, 2, 3, 4, 5, 6, 7];
        let window = 5;
        let engine = build_tree_with_uncle_slots(
            window,
            g,
            [
                (b1, g, 5.into(), Vec::new()),
                (
                    b3,
                    b1,
                    7.into(),
                    vec![UncleEntry {
                        id: u1,
                        slot: 6.into(),
                    }],
                ),
                (b4, b3, 8.into(), Vec::new()),
                (u1, b1, 6.into(), Vec::new()),
                (u2, b1, 7.into(), Vec::new()),
                (u3, b3, 8.into(), Vec::new()),
                (u4, b4, 9.into(), Vec::new()),
            ],
        );

        assert_eq!(select(&engine, b4, 10), [u4]);
    }

    #[test]
    fn select_uncles_takes_one_uncle_per_slot() {
        // |----------- window -----------|
        // |                              |
        // g(0) -- b1(6) --- b2(8)         <- adding b3(11)
        //          |        |-------u3(10)
        //          |        |--- u2(9)
        //          |--------------- u1(10)
        //
        // [u1, u2] are selected. u3's slot is colliding with u1's slot.
        let [g, b1, b2, u1, u2, u3] = [0u64, 1u64, 2, 3, 4, 5];
        let window = 15;
        let engine = build_tree(
            window,
            g,
            [
                (b1, g, 6.into()),
                (b2, b1, 8.into()),
                (u1, b1, 10.into()),
                (u2, b2, 9.into()),
                (u3, b2, 10.into()),
            ],
        );

        assert_eq!(select(&engine, b2, 11), [u1, u2]);
    }

    #[test]
    fn select_uncles_ordering() {
        // |-------------------- window ------------------|
        // |                                              |
        // g(0) -- b1(3) -- b2(4)                         <-- adding b3(8)
        //          |         |------------------- u4(7)
        //          |         |------------------- u3(7)
        //          |--------------------- u1(6)
        //          |--------------- u2(5)
        //
        // The order of the selected uncles should be: [u2, u1, u3].
        // - The parent slot(3) of u1 and u2 is smaller than the parent slot(4)
        //   of u3 and u4.
        // - u2's slot(5) is smaller than u1's slot(6).
        // - u3's ID(3) is smaller than u4's ID(4).
        let [g, b1, b2, u1, u2, u3, u4] = [0u64, 1u64, 2, 3, 4, 5, 6];
        let window = 10;
        let engine = build_tree(
            window,
            g,
            [
                (b1, g, 3.into()),
                (b2, b1, 4.into()),
                (u1, b1, 6.into()),
                (u2, b1, 5.into()),
                (u3, b2, 7.into()),
                (u4, b2, 7.into()),
            ],
        );

        assert_eq!(select(&engine, b2, 8), [u2, u1, u3]);
    }

    #[test]
    fn select_uncles_orders_by_fork_point_first_and_skips_a_taken_slot_uncounted() {
        // |----------------------- window -----------------------|
        // |                                                      |
        // g(0) -- b1(2) -- b2(4)                                  <- adding
        // b3(12)  |       |        |-- u5(5), u6(6), u7(7)
        //  |       |-- u3(9), u4(9)
        //  |-- u1(10), u2(10)
        //
        // `select_uncles` sorts by fork point slot, then slot, then ID. u2 and
        // u4 share the slot of a candidate before them and are skipped, and a
        // skipped candidate does not count toward the 4 the era allows. So
        // [u1, u3, u5, u6] are selected, although u5, u6 and u7 have the
        // earliest slots.
        let [g, b1, b2, u1, u2, u3, u4, u5, u6, u7] = [0u64, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        let engine = build_tree(
            15,
            g,
            [
                (b1, g, 2.into()),
                (b2, b1, 4.into()),
                (u1, g, 10.into()),
                (u2, g, 10.into()),
                (u3, b1, 9.into()),
                (u4, b1, 9.into()),
                (u5, b2, 5.into()),
                (u6, b2, 6.into()),
                (u7, b2, 7.into()),
            ],
        );

        assert_eq!(select(&engine, b2, 12), [u1, u3, u5, u6]);
    }

    /// Back-calculates `uncle_reference_window_in_block` from
    /// `uncle_reference_window_in_slot`, which is handier to specify in tests.
    #[must_use]
    fn entry(id: HeaderId, slot: u64) -> UncleEntry<HeaderId> {
        UncleEntry {
            id,
            slot: slot.into(),
        }
    }

    fn statuses(engine: &Cryptarchia<HeaderId>, block: HeaderId) -> Vec<UncleStatus> {
        engine
            .branches()
            .get(&block)
            .unwrap()
            .uncles()
            .map(|(_, status)| status)
            .collect()
    }

    #[test]
    fn uncle_status_follows_valid_uncle() {
        //       |--------- window --------|
        // g(0) - b1(1) - b2(2) - b3(3) ---- a(6)
        //  |      |-- u1(2)
        //  |      |------------------- u2(6)
        //  |-- u3(1)
        let [g, b1, b2, b3, u1, u2, u3, a, absent] = [0u64, 1, 2, 3, 4, 5, 6, 7, 8];
        let engine = build_tree_with_uncle_slots(
            5,
            g,
            [
                (b1, g, 1.into(), Vec::new()),
                (b2, b1, 2.into(), Vec::new()),
                (b3, b2, 3.into(), Vec::new()),
                (u1, b1, 2.into(), Vec::new()),
                (u2, b1, 6.into(), Vec::new()),
                (u3, g, 1.into(), Vec::new()),
                (
                    a,
                    b3,
                    6.into(),
                    vec![
                        entry(u1, 2),
                        entry(u3, 1),
                        entry(b2, 2),
                        entry(u1, 3),
                        entry(u2, 6),
                        entry(absent, 4),
                    ],
                ),
            ],
        );

        assert_eq!(
            statuses(&engine, a),
            [
                // Its fork point b1 lies 5 slots before a.
                UncleStatus::Valid,
                // Its fork point g lies 6 slots before a.
                UncleStatus::Invalid,
                // On the chain of a.
                UncleStatus::Invalid,
                // Not the slot of u1.
                UncleStatus::Invalid,
                // Not before the slot of a.
                UncleStatus::Invalid,
                // Not in the tree.
                UncleStatus::Missing,
            ]
        );
    }

    /// The window bounds the fork point of an uncle, not its parent.
    #[test]
    fn an_uncle_is_judged_by_its_fork_point_not_its_parent() {
        //       |--------- window --------|
        // g(0) - b1(1) - b2(2) - b3(3) ---- a1(6)
        //  |      |-- u1(2) - d1(4)
        //  |-- v1(2) - w1(3)
        let [g, b1, b2, b3, u1, d1, v1, w1, a1] = [0u64, 1, 2, 3, 4, 5, 6, 7, 8];
        let engine = build_tree_with_uncle_slots(
            5,
            g,
            [
                (b1, g, 1.into(), Vec::new()),
                (b2, b1, 2.into(), Vec::new()),
                (b3, b2, 3.into(), Vec::new()),
                (u1, b1, 2.into(), Vec::new()),
                (d1, u1, 4.into(), Vec::new()),
                (v1, g, 2.into(), Vec::new()),
                (w1, v1, 3.into(), Vec::new()),
                (a1, b3, 6.into(), vec![entry(d1, 4), entry(w1, 3)]),
            ],
        );

        assert_eq!(
            statuses(&engine, a1),
            [
                // Two blocks past its fork point b1, 5 slots before a1.
                UncleStatus::Valid,
                // Its parent v1 lies 4 slots before a1, its fork point g 6.
                UncleStatus::Invalid,
            ]
        );
    }

    #[test]
    fn missing_uncle_is_settled_when_it_arrives() {
        // g(0) - b1(1) - b2(3, uncles=[u1 at 2, u2 at 2])
        //  |-- u1(2)
        //  |----- u2(4)
        let [g, b1, b2, u1, u2] = [0u64, 1, 2, 3, 4];
        let mut engine = build_tree_with_uncle_slots(
            5,
            g,
            [
                (b1, g, 1.into(), Vec::new()),
                (b2, b1, 3.into(), vec![entry(u1, 2), entry(u2, 2)]),
            ],
        );
        assert_eq!(
            statuses(&engine, b2),
            [UncleStatus::Missing, UncleStatus::Missing]
        );

        engine.receive_block(u1, g, 2.into(), &[]).unwrap();
        assert_eq!(
            statuses(&engine, b2),
            [UncleStatus::Valid, UncleStatus::Missing]
        );
        // u2 does not hold the slot the entry names.
        engine.receive_block(u2, g, 4.into(), &[]).unwrap();
        assert_eq!(
            statuses(&engine, b2),
            [UncleStatus::Valid, UncleStatus::Invalid]
        );
        assert!(engine.branches.missing_uncles.is_empty());
    }

    #[test]
    fn uncle_status_reads_the_window_of_the_era_of_the_block() {
        // A window of 2 slots up to slot 2, and of 5 slots from slot 3.
        // g(0) - b1(1) - a1(5, uncles=[u1]) - a2(6, uncles=[u1])
        //  |-- u1(1)
        let [g, b1, u1, a1, a2] = [0u64, 1, 2, 3, 4];
        let engine = build_tree_with_uncle_slots_over(
            schedule(3, config(2), [(1, config(5))]),
            g,
            [
                (b1, g, 1.into(), Vec::new()),
                (u1, g, 1.into(), Vec::new()),
                (a1, b1, 5.into(), vec![entry(u1, 1)]),
                (a2, a1, 6.into(), vec![entry(u1, 1)]),
            ],
        );

        // u1 is of the era before that of a1, and its fork point g lies 5
        // slots before a1, within the window of the era of a1.
        assert_eq!(statuses(&engine, a1), [UncleStatus::Valid]);
        // g lies 6 slots before a2.
        assert_eq!(statuses(&engine, a2), [UncleStatus::Invalid]);
    }

    /// `missing_uncles` skips an entry by the window of the era of the slot
    /// of the block that holds it, not of the slot of the entry or of a tip.
    #[test]
    fn missing_uncles_reads_the_window_of_the_era_of_the_block() {
        // A window of 2 slots up to slot 2, of 5 slots from slot 3, and of 2
        // slots again from slot 6.
        // g(0) - b1(1) - a(5, uncles=[u1]) - c(6)
        // u1(1), missing, lies 4 slots before a.
        let [g, b1, a, c, u1] = [0u64, 1, 2, 3, 4];
        let engine = build_tree_with_uncle_slots_over(
            schedule(3, config(2), [(1, config(5)), (2, config(2))]),
            g,
            [
                (b1, g, 1.into(), Vec::new()),
                (a, b1, 5.into(), vec![entry(u1, 1)]),
                (c, a, 6.into(), Vec::new()),
            ],
        );

        assert_eq!(engine.tip(), b1);
        assert_eq!(engine.best_tip().id(), c);
        assert_eq!(engine.missing_uncles(), [(a, entry(u1, 1))]);
    }

    fn ids(blocks: Vec<&Branch<HeaderId>>) -> Vec<HeaderId> {
        blocks.into_iter().map(Branch::id).collect()
    }

    #[test]
    fn a_chain_waits_for_its_missing_uncle() {
        // g(0) - b1(1) - b2(2, uncles=[u1])
        //  |-- u1(1)
        let [g, b1, b2, u1] = [0u64, 1, 2, 3];
        let mut engine = build_tree_with_uncle_slots(
            5,
            g,
            [
                (b1, g, 1.into(), Vec::new()),
                (b2, b1, 2.into(), vec![entry(u1, 1)]),
            ],
        );

        // b2 is preferred, but its entry is missing.
        assert_eq!(ids(engine.adoptable_tips()), [b1]);
        assert_eq!(engine.tip(), b1);
        assert_eq!(engine.best_tip().id(), b2);
        assert_eq!(engine.missing_uncles(), [(b2, entry(u1, 1))]);

        engine.receive_block(u1, g, 1.into(), &[]).unwrap();
        assert_eq!(engine.tip(), b2);
        assert_eq!(engine.missing_uncles(), []);
    }

    /// A chain that does not contain the LIB is never adopted, though the
    /// fork choice rule prefers it to the local chain.
    #[test]
    fn a_longer_chain_without_the_lib_is_not_adopted() {
        // k=10 and a window of 100 slots, the LIB at b3:
        // g(0) - b1(1) - b2(2) - b3(3, LIB) - b4(4) - b5(5)
        //         \- x2(2) - x3(3) - ... - x9(9)
        let main: Vec<(HeaderId, HeaderId, Slot)> =
            (1..=5u64).map(|i| (i, i - 1, i.into())).collect();
        let mut engine = build_tree(100, 0, main);
        engine.branches.lib = 3;
        for i in 2..=9u64 {
            let parent = if i == 2 { 1 } else { 100 + i - 1 };
            engine
                .receive_block(100 + i, parent, i.into(), &[])
                .expect("the fork lies within the window");
        }

        let fork_tip = engine.branches.get(&109).unwrap().clone();
        assert_eq!(
            State::maxvalid(&engine, &engine.local_chain, [&fork_tip]).id,
            109,
            "the fork choice rule prefers the fork"
        );
        assert_eq!(engine.tip(), 5);
        assert_eq!(engine.best_tip().id, 5);
        assert_eq!(ids(engine.adoptable_tips()), [5]);
    }

    /// `C_T'` reads `c_loc` from the state before the block: the chain of a
    /// new block is adoptable only if its blocks after the fork point with
    /// that `c_loc` are.
    #[test]
    fn a_new_block_is_read_from_its_fork_point_with_the_local_chain_before_it() {
        // g(0) - b1(1) - b2(2, uncles=[u1]) - b3(3)
        //  |-- u1(1), missing
        let [g, b1, b2, b3, u1] = [0u64, 1, 2, 4, 3];
        let mut engine = build_tree_with_uncle_slots(
            5,
            g,
            [
                (b1, g, 1.into(), Vec::new()),
                (b2, b1, 2.into(), vec![entry(u1, 1)]),
            ],
        );
        assert_eq!(engine.tip(), b1);

        // From b1, the chain of b3 holds b2, whose entry is missing.
        engine.receive_block(b3, b2, 3.into(), &[]).unwrap();
        assert_eq!(engine.tip(), b1);
        assert_eq!(ids(engine.adoptable_tips()), [b1]);
        assert_eq!(engine.best_tip().id(), b3);
    }

    #[test]
    fn a_chain_is_not_adopted_past_an_invalid_entry() {
        // g(0) - b1(1) - b2(2, uncles=[b1, u1]) - b3(3, uncles=[u2])
        let [g, b1, b2, b3, u1, u2] = [0u64, 1, 2, 3, 4, 5];
        let engine = build_tree_with_uncle_slots(
            5,
            g,
            [
                (b1, g, 1.into(), Vec::new()),
                (b2, b1, 2.into(), vec![entry(b1, 1), entry(u1, 1)]),
                (b3, b2, 3.into(), vec![entry(u2, 2)]),
            ],
        );

        assert_eq!(ids(engine.adoptable_tips()), [b1]);
        assert_eq!(engine.tip(), b1);
        // No download makes the chain adoptable past the invalid entry of b2.
        assert_eq!(engine.missing_uncles(), []);
    }

    #[test]
    fn commit_exempts_a_block_deep_enough_from_a_descendant() {
        // With k=1 and a window of 10 slots:
        // g(0) - b1(1) - b2(2, uncles=[u1]) - b3(3, uncles=[u2])
        //  |-- u1(1)
        let [g, b1, b2, b3, u1, u2] = [0u64, 1, 2, 3, 4, 5];
        let mut engine = build_tree_with_uncle_slots_over(
            single_era(config_with_window(1, 1)),
            g,
            [
                (b1, g, 1.into(), Vec::new()),
                (b2, b1, 2.into(), vec![entry(u1, 1)]),
                (b3, b2, 3.into(), vec![entry(u2, 2)]),
            ],
        );

        // Commit from b3 would make b2 immutable, so the missing entry of b2
        // does not keep the chain of b2 from being adoptable. That of b3 does.
        assert_eq!(ids(engine.adoptable_tips()), [b2]);
        assert_eq!(engine.tip(), b2);
        assert_eq!(engine.missing_uncles(), [(b3, entry(u2, 2))]);

        // The local chain sees the entry of b2 settled.
        engine.receive_block(u1, g, 1.into(), &[]).unwrap();
        assert_eq!(engine.tip(), b2);
        assert_eq!(
            engine
                .tip_branch()
                .uncles()
                .map(|(_, status)| status)
                .collect::<Vec<_>>(),
            [UncleStatus::Valid]
        );
    }

    #[test]
    fn missing_uncles_lists_the_best_chain_first_and_skips_entries_outside_the_window() {
        // A window of 5 slots, W·f⁻¹ = 35/6.
        // g(0) - b1(1) - p1(2, uncles=[m1 at 1, m2 at 2]) - p2(8, uncles=[m3 at
        // 3, m4 at 2])  |       |-- r1(4, uncles=[m6 at 3])
        //  |-- q1(3, uncles=[m5 at 2])
        let [g, b1, p1, p2, q1, r1] = [0u64, 1, 2, 3, 4, 5];
        let [m1, m2, m3, m4, m5, m6] = [11u64, 12, 13, 14, 15, 16];
        let engine = build_tree_with_uncle_slots(
            5,
            g,
            [
                (b1, g, 1.into(), Vec::new()),
                (p1, b1, 2.into(), vec![entry(m1, 1), entry(m2, 2)]),
                (p2, p1, 8.into(), vec![entry(m3, 3), entry(m4, 2)]),
                (q1, g, 3.into(), vec![entry(m5, 2)]),
                (r1, b1, 4.into(), vec![entry(m6, 3)]),
            ],
        );
        assert_eq!(engine.tip(), b1);
        assert_eq!(engine.best_tip().id(), p2);

        // The chain of p2 comes first. m2 is not before p1, and m4 lies 6 slots
        // before p2; m3 lies 5 slots before it, under W·f⁻¹. q1 is not
        // preferred to b1.
        assert_eq!(
            engine.missing_uncles(),
            [(p1, entry(m1, 1)), (p2, entry(m3, 3)), (r1, entry(m6, 3))]
        );
    }

    #[test]
    fn uncle_download_stops_outside_the_window_of_the_uncle() {
        // A window of 5 slots.
        // g(0) - b1(1) - b2(2) - b3(3) - a(8, uncles=[u at 5])
        let [g, b1, b2, b3, a] = [0u64, 1, 2, 3, 4];
        let [uncle, inside, late, far, absent] = [10u64, 11, 12, 13, 99];
        let engine = build_tree_with_uncle_slots(
            5,
            g,
            [
                (b1, g, 1.into(), Vec::new()),
                (b2, b1, 2.into(), Vec::new()),
                (b3, b2, 3.into(), Vec::new()),
                (a, b3, 8.into(), vec![entry(uncle, 5)]),
            ],
        );
        let stops = |candidate, parent, slot: u64| {
            engine.uncle_download_stops(&a, &entry(uncle, 5), &candidate, &parent, slot.into())
        };

        // The fork point b3 lies 5 slots before a: within the window.
        assert!(!stops(inside, b3, 4));
        assert!(!stops(uncle, b3, 5));
        // Not the uncle, and not before its slot.
        assert!(stops(late, b3, 5));
        // The fork point b2 lies 6 slots before a.
        assert!(stops(far, b2, 4));
        // The parent is not in the tree.
        assert!(stops(inside, absent, 4));
        // A block of the tree never stops the download.
        assert!(!stops(b2, b1, 2));
    }

    fn config(uncle_reference_window_in_slot: u32) -> Config {
        config_with_max_uncles(uncle_reference_window_in_slot, TEST_MAX_UNCLES)
    }

    fn config_with_max_uncles(uncle_reference_window_in_slot: u32, max_uncles: u8) -> Config {
        // A window of one block at an `f` of `3/(3w + 2)` spans `⌊w + 2/3⌋ = w`
        // slots, at an `f` of at most 3/5, below the `1 - 1/e` the lottery
        // allows. `k = 10` and `φ = 10`. `K` is 10 slots, or `2·s_gen` where
        // that is more, so that `2·s_gen ≤ K` (fork-choice.md, Definitions).
        let f_denominator = NonZeroU32::new(3 * uncle_reference_window_in_slot + 2).unwrap();
        let config = |finality_window: u64| {
            Config::new(
                NonZero::new(10).unwrap(),
                SlotActivationCoeff::new(3, f_denominator).unwrap(),
                NonZero::new(finality_window).unwrap(),
                10,
                PositiveU32Ratio::ONE,
                NonZeroU32::MIN,
                max_uncles,
            )
            .unwrap()
        };
        config(10.max(2 * config(10).s_gen().get()))
    }

    /// [`config_with_max_uncles`] with `k = 1`, `K = finality_window` slots and
    /// `φ = finality_floor`.
    fn config_with_finality(
        uncle_reference_window_in_slot: u32,
        max_uncles: u8,
        finality_window: u64,
        finality_floor: u64,
    ) -> Config {
        // The window of [`config_with_max_uncles`]. At `w = 10`, `f = 3/32`
        // and `k = 1` give `s_gen = ⌊k/4f⌋ = 2` and a base period of
        // `⌊k/f⌋ = 10` slots.
        let f_denominator = NonZeroU32::new(3 * uncle_reference_window_in_slot + 2).unwrap();

        Config::new(
            NonZero::new(1).unwrap(),
            SlotActivationCoeff::new(3, f_denominator).unwrap(),
            NonZero::new(finality_window).unwrap(),
            finality_floor,
            PositiveU32Ratio::ONE,
            NonZeroU32::MIN,
            max_uncles,
        )
        .unwrap()
    }

    type HeaderId = u64;

    fn build_tree(
        uncle_reference_window_in_slot: u32,
        genesis: HeaderId,
        blocks: impl IntoIterator<Item = (HeaderId, HeaderId, Slot)>,
    ) -> Cryptarchia<HeaderId> {
        build_tree_over(
            single_era(config(uncle_reference_window_in_slot)),
            genesis,
            blocks,
        )
    }

    /// [`build_tree`] over the eras of `era_schedule`.
    fn build_tree_over(
        era_schedule: Arc<EraSchedule<Config>>,
        genesis: HeaderId,
        blocks: impl IntoIterator<Item = (HeaderId, HeaderId, Slot)>,
    ) -> Cryptarchia<HeaderId> {
        build_tree_with_uncle_slots_over(
            era_schedule,
            genesis,
            blocks
                .into_iter()
                .map(|(id, parent, slot)| (id, parent, slot, Vec::new())),
        )
    }

    fn build_tree_with_uncle_slots(
        uncle_reference_window_in_slot: u32,
        genesis: HeaderId,
        blocks: impl IntoIterator<Item = (HeaderId, HeaderId, Slot, Vec<UncleEntry<HeaderId>>)>,
    ) -> Cryptarchia<HeaderId> {
        build_tree_with_uncle_slots_over(
            single_era(config(uncle_reference_window_in_slot)),
            genesis,
            blocks,
        )
    }

    fn build_tree_with_uncle_slots_over(
        era_schedule: Arc<EraSchedule<Config>>,
        genesis: HeaderId,
        blocks: impl IntoIterator<Item = (HeaderId, HeaderId, Slot, Vec<UncleEntry<HeaderId>>)>,
    ) -> Cryptarchia<HeaderId> {
        let mut engine = Cryptarchia::from_genesis(genesis, era_schedule, State::Bootstrapping);
        for (id, parent, slot, uncles) in blocks {
            engine.receive_block(id, parent, slot, &uncles).unwrap();
        }
        engine
    }
}
