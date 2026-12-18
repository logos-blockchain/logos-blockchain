//! The storage of the nullifier trees of the ledger states.
//!
//! Every state of a [`Ledger`](crate::Ledger) keeps its nullifier trees in one
//! store (see [`NoteSets`]), copy on write: a committed block writes its nodes
//! under its own [`Version`], so the states of sibling forks never overwrite
//! each other. The store follows the chain:
//!
//! - **Commit** ([`NullifierStorage::commit`]): a block applied on top of its
//!   parent gets a version from the [`VersionRegistry`], and its pending tree
//!   blocks are written under it, in one batch with the registry entry and the
//!   list of the note sets the block wrote to.
//! - **Pruning** ([`NullifierStorage::prune`]), once the LIB advances, in one
//!   batch: the note sets of the new base, the newest canonical block at least
//!   `w(LIB)` slots before the LIB (see [`crate::Ledger`]), become the
//!   finalized base of the store, everything the blocks of the pruned stale
//!   forks wrote is deleted from the sets they listed, and the versions of the
//!   base and of the blocks below it are forgotten.
//! - **Garbage collection** ([`NullifierStorage::collect_garbage`]), right
//!   after: the nodes the finalized blocks replaced are deleted once no state
//!   still kept reads them. See [`retention_floors`].
//!
//! A state holds three note sets, each one a version of every nullifier tree:
//! its own, and the snapshots of the current and next epochs taken at the
//! stake distribution freeze. They are all canonical states once their block is
//! final, the snapshots reading the store below its finalized base.
//!
//! Each time the LIB advances, the [`crate::LibState`] (the LIB, the base and
//! its ledger state) may also be written under [`LIB_STATE_KEY`], in the same
//! atomic write. A restart reads it to start from the base, so it always
//! matches the trees in the DB, whenever the node stops.

use std::{collections::HashMap, sync::Arc};

use lb_binary_codec::bincode::{DeserializeOp as _, SerializeOp as _};
use lb_core::mantle::note_set::{CommittedSets, NoteSetError, NoteSetIndex, NoteSets};
use lb_imt::store::{BlockId, ImtError, Version, VersionRegistry};
use lb_kv_store::{Bytes, DynKvStore, KvStore as _, Prefixed, WriteBatch};

use crate::cryptarchia::LedgerState as CryptarchiaLedger;

/// The namespace of the [`VersionRegistry`] in the store, next to those of the
/// note sets (see [`lb_core::mantle::note_set::note_set_namespace`]).
pub const VERSIONS_NAMESPACE: &[u8] = b"V";

/// The namespace of the note sets each committed block wrote to, by version,
/// so that pruning the block deletes its writes in those sets alone.
pub const WRITTEN_NAMESPACE: &[u8] = b"W";

// The key of the sets the block of `version` wrote to.
fn written_key(version: Version) -> Vec<u8> {
    version.0.to_be_bytes().to_vec()
}

/// The key of the saved [`crate::LibState`]. It differs from the first byte of
/// every other key.
pub const LIB_STATE_KEY: &[u8] = b"A";

/// The store of the nullifier trees of a ledger, and the versions of its
/// committed blocks.
#[derive(Clone)]
pub struct NullifierStorage {
    store: DynKvStore,
    versions: VersionRegistry<Prefixed<DynKvStore>>,
    versions_store: Prefixed<DynKvStore>,
    written_store: Prefixed<DynKvStore>,
}

/// The blocks [`NullifierStorage::prune`] removes from the store.
pub struct PrunedVersions<'a> {
    /// The blocks of the forks that diverged below the new base: everything
    /// they wrote is deleted.
    pub stale: &'a [BlockId],
    /// The canonical blocks below the new base: their nodes stay, read by the
    /// base and its descendants, and only their versions are forgotten.
    pub immutable: &'a [BlockId],
}

impl NullifierStorage {
    #[must_use]
    pub fn new(store: DynKvStore) -> Self {
        let versions_store = Prefixed::new(Arc::clone(&store), VERSIONS_NAMESPACE);
        let written_store = Prefixed::new(Arc::clone(&store), WRITTEN_NAMESPACE);
        Self {
            store,
            versions: VersionRegistry::new(versions_store.clone()),
            versions_store,
            written_store,
        }
    }

    #[must_use]
    pub const fn store(&self) -> &DynKvStore {
        &self.store
    }

    /// Writes `batch` in the store, atomically.
    pub fn write(&self, batch: WriteBatch) -> Result<(), NoteSetError> {
        write(&self.store, batch)
    }

    /// The [`crate::LibState`] saved with the last move of the base, if any.
    pub fn read_lib_state(store: &DynKvStore) -> Result<Option<Bytes>, NoteSetError> {
        store.get(LIB_STATE_KEY).map_err(storage_error)
    }

    /// Deletes everything in `store`. Used when `store` has no LIB state, so
    /// nothing in it can be read again.
    pub fn clear(store: &DynKvStore) -> Result<(), NoteSetError> {
        let mut batch = WriteBatch::new();
        batch.delete_prefix(Bytes::new());
        write(store, batch)
    }

    // The writes of the registry, as writes of the store.
    fn versions_batch(&self, writes: WriteBatch) -> WriteBatch {
        self.versions_store.namespace_batch(writes)
    }

    // The writes forgetting the version of `block_id` and the sets it wrote to,
    // if it has a version.
    fn release(&self, block_id: BlockId, batch: &mut WriteBatch) -> Result<(), NoteSetError> {
        if let Some(version) = self.versions.lookup(block_id)? {
            batch.append(self.versions_batch(
                VersionRegistry::<Prefixed<DynKvStore>>::release_writes(block_id),
            ));
            batch.append(self.forget_written(version));
        }
        Ok(())
    }

    // The writes forgetting the sets the block of `version` wrote to.
    fn forget_written(&self, version: Version) -> WriteBatch {
        let mut written = WriteBatch::new();
        written.delete(written_key(version));
        self.written_store.namespace_batch(written)
    }

    // The writes recording that the block of `version` wrote to `sets`.
    fn record_written(
        &self,
        version: Version,
        sets: &[NoteSetIndex],
    ) -> Result<WriteBatch, NoteSetError> {
        let mut written = WriteBatch::new();
        if !sets.is_empty() {
            let bytes = sets.to_bytes().map_err(|error| {
                NoteSetError::Imt(ImtError::Corrupted(format!("written note sets: {error}")))
            })?;
            written.put(written_key(version), bytes);
        }
        Ok(self.written_store.namespace_batch(written))
    }

    /// The note sets the block of `version` wrote to, none if it wrote nothing.
    pub fn written(&self, version: Version) -> Result<Vec<NoteSetIndex>, NoteSetError> {
        let Some(bytes) = self
            .written_store
            .get(&written_key(version))
            .map_err(storage_error)?
        else {
            return Ok(Vec::new());
        };
        Vec::<NoteSetIndex>::from_bytes(&bytes).map_err(|error| {
            NoteSetError::Imt(ImtError::Corrupted(format!("written note sets: {error}")))
        })
    }

    /// Commits the state of block `block_id`, written in the store before it
    /// is returned. A block replayed at restart gets the version it had, and
    /// writes the same nodes again.
    ///
    /// The returned state holds in memory only what is above the finalized
    /// base (see [`rebase_state`]). It drops the rest here, once, where it
    /// shares everything else with its parent state: dropping it from every
    /// kept state at each move of the base would leave them sharing nothing.
    pub fn commit(
        &self,
        block_id: BlockId,
        state: CryptarchiaLedger,
    ) -> Result<CryptarchiaLedger, NoteSetError> {
        let allocation = self.versions.allocate(block_id)?;
        let (state, committed) = commit_state(state, allocation.version)?;
        let mut batch = self.versions_batch(allocation.writes);
        batch.append(committed.writes);
        batch.append(self.record_written(allocation.version, &committed.written)?);
        self.write(batch)?;
        rebase_state(state)
    }

    /// Makes the trees of the state of block `block_id` the base of the DB:
    /// the trees every later block builds on. Changes the state has not
    /// written yet, as a genesis state has, are written first. A state
    /// restored from the DB already is the base.
    ///
    /// Returns the changes as one atomic write ([`WriteBatch`]), for the caller
    /// to apply before collecting the garbage.
    pub fn finalize_base(
        &self,
        block_id: BlockId,
        state: CryptarchiaLedger,
    ) -> Result<(CryptarchiaLedger, WriteBatch), NoteSetError> {
        let state = if has_pending(&state) {
            self.commit(block_id, state)?
        } else {
            state
        };
        let mut batch = WriteBatch::new();
        let state = finalize_state(state, block_id, &mut batch)?;
        self.release(block_id, &mut batch)?;
        Ok((state, batch))
    }

    /// Makes `base`, the state of block `base_id`, the finalized base of the
    /// store, and removes the `pruned` blocks, in one batch. A stale block's
    /// writes are deleted from the note sets it recorded at its commit, so the
    /// states of the stale forks are not needed. Every state kept
    /// afterwards must be `base`, one of its descendants, or one of their
    /// epoch snapshots: the others read a base that is not theirs.
    ///
    /// Returns the batch doing it all, for the caller to write.
    pub fn prune(
        &self,
        base_id: BlockId,
        base: CryptarchiaLedger,
        pruned: &PrunedVersions<'_>,
    ) -> Result<(CryptarchiaLedger, WriteBatch), NoteSetError> {
        let mut batch = WriteBatch::new();
        let base = finalize_state(base, base_id, &mut batch)?;
        for block_id in pruned.stale {
            if let Some(version) = self.versions.lookup(*block_id)? {
                batch.append(NoteSets::discard_writes(
                    &self.store,
                    self.written(version)?,
                    version,
                ));
            }
            self.release(*block_id, &mut batch)?;
        }
        for block_id in pruned.immutable.iter().chain(std::iter::once(&base_id)) {
            self.release(*block_id, &mut batch)?;
        }
        Ok((base, batch))
    }

    /// Deletes the nodes and forgets the version of every block that still has
    /// a version but is not `kept`. After a restart, these are the blocks the
    /// replay did not apply again: forks lost when the node stopped, or blocks
    /// of a pruning the stop interrupted. Each block's nodes are deleted from
    /// the note sets it recorded at its commit.
    ///
    /// Returns the number of blocks discarded.
    pub fn discard_lost(&self, kept: impl Fn(BlockId) -> bool) -> Result<usize, NoteSetError> {
        let mut batch = WriteBatch::new();
        let mut discarded = 0usize;
        for live in self.versions.live_blocks()? {
            if kept(live.block_id) {
                continue;
            }
            batch.append(NoteSets::discard_writes(
                &self.store,
                self.written(live.version)?,
                live.version,
            ));
            batch.append(self.forget_written(live.version));
            batch.append(self.versions_batch(
                VersionRegistry::<Prefixed<DynKvStore>>::release_writes(live.block_id),
            ));
            discarded = discarded.saturating_add(1);
        }
        self.write(batch)?;
        Ok(discarded)
    }

    /// Deletes the nodes the finalized blocks of `base` replaced that no state
    /// of `kept` reads anymore, `kept` holding `base` and every state the
    /// ledger keeps.
    pub fn collect_garbage<'a>(
        &self,
        base: &CryptarchiaLedger,
        kept: impl IntoIterator<Item = &'a CryptarchiaLedger>,
    ) -> Result<(), NoteSetError> {
        let floors = retention_floors(kept);
        let mut batch = WriteBatch::new();
        // Only the sets of the base are finalized, and so have replaced nodes
        // waiting for the collection.
        for (index, _) in base.note_sets.nullifier_lens() {
            if let Some(floor) = floors.get(&index) {
                batch.append(NoteSets::collect_garbage(&self.store, index, *floor)?);
            }
        }
        self.write(batch)
    }
}

/// The retention floor of each note set: the length of the shortest of its
/// trees that a kept state reads, among the three note sets of each state.
///
/// The collection deletes the nodes a finalized block replaced once every
/// state is at least as long as the tree after that block: such a state reads
/// the nodes that replaced them instead. A tree only grows along a chain, and a
/// state is a descendant of the base or the base itself, so the floor is the
/// length of the oldest tree still read: usually the epoch snapshot of the
/// base, taken up to an epoch below it, which leader proofs read.
///
/// The floor is computed from every kept state, not from the base alone, so
/// that it does not depend on the snapshots of the descendants being at least
/// as long as those of the base. A set a state does not hold yet, a channel set
/// created after its snapshot was taken, does not bound the floor of that set.
pub fn retention_floors<'a>(
    kept: impl IntoIterator<Item = &'a CryptarchiaLedger>,
) -> HashMap<NoteSetIndex, u64> {
    let mut floors = HashMap::new();
    for state in kept {
        for note_sets in held_note_sets(state) {
            for (index, len) in note_sets.nullifier_lens() {
                floors
                    .entry(index)
                    .and_modify(|floor: &mut u64| *floor = (*floor).min(len))
                    .or_insert(len);
            }
        }
    }
    floors
}

/// Connects the note sets of `state`, read from a saved base state, to the
/// trees in `store`. The trees of `state` itself must be the base of `store`.
pub fn attach_state(
    state: CryptarchiaLedger,
    store: &DynKvStore,
) -> Result<CryptarchiaLedger, NoteSetError> {
    let mut state = state;
    state.note_sets = state.note_sets.attach(Arc::clone(store))?;
    state.note_sets.check_base()?;
    state.epoch_state.note_sets = state.epoch_state.note_sets.attach(Arc::clone(store))?;
    state.next_epoch_state.note_sets =
        state.next_epoch_state.note_sets.attach(Arc::clone(store))?;
    Ok(state)
}

/// The note sets of `state`, never committed, moved to `store` (see
/// [`NoteSets::move_to`]).
pub fn move_state(
    state: CryptarchiaLedger,
    store: &DynKvStore,
) -> Result<CryptarchiaLedger, NoteSetError> {
    let mut state = state;
    state.note_sets = state.note_sets.move_to(Arc::clone(store))?;
    state.epoch_state.note_sets = state.epoch_state.note_sets.move_to(Arc::clone(store))?;
    state.next_epoch_state.note_sets = state
        .next_epoch_state
        .note_sets
        .move_to(Arc::clone(store))?;
    Ok(state)
}

/// Drops from the memory of `state` what the finalized base of the store holds.
pub fn rebase_state(state: CryptarchiaLedger) -> Result<CryptarchiaLedger, NoteSetError> {
    let mut state = state;
    state.note_sets = state.note_sets.rebase()?;
    state.epoch_state.note_sets = state.epoch_state.note_sets.rebase()?;
    state.next_epoch_state.note_sets = state.next_epoch_state.note_sets.rebase()?;
    Ok(state)
}

// The three note sets of a state: its own and its two epoch snapshots.
const fn held_note_sets(state: &CryptarchiaLedger) -> [&NoteSets; 3] {
    [
        &state.note_sets,
        &state.epoch_state.note_sets,
        &state.next_epoch_state.note_sets,
    ]
}

fn storage_error(error: lb_kv_store::StoreError) -> NoteSetError {
    NoteSetError::Imt(ImtError::Storage(Arc::new(error)))
}

fn write(store: &DynKvStore, batch: WriteBatch) -> Result<(), NoteSetError> {
    if batch.is_empty() {
        return Ok(());
    }
    store.write_batch(batch).map_err(storage_error)
}

fn has_pending(state: &CryptarchiaLedger) -> bool {
    held_note_sets(state)
        .iter()
        .any(|note_sets| note_sets.has_pending())
}

// Commits the note sets of `state` under `version`. The epoch snapshots are
// those of the parent state, committed already, except in a genesis state,
// where they are the note sets of the state itself and committed with them.
// The returned sets are those of the state; their writes cover the snapshots.
fn commit_state(
    state: CryptarchiaLedger,
    version: Version,
) -> Result<(CryptarchiaLedger, CommittedSets), NoteSetError> {
    let mut state = state;
    let committed = state.note_sets.commit(version)?;
    let snapshot = |note_sets: NoteSets| {
        if !note_sets.has_pending() {
            Ok(note_sets)
        } else if note_sets == state.note_sets {
            Ok(committed.sets.clone())
        } else {
            Err(NoteSetError::Imt(ImtError::UncommittedBlock))
        }
    };
    state.epoch_state.note_sets = snapshot(state.epoch_state.note_sets.clone())?;
    state.next_epoch_state.note_sets = snapshot(state.next_epoch_state.note_sets.clone())?;
    state.note_sets = committed.sets.clone();
    Ok((state, committed))
}

fn finalize_state(
    state: CryptarchiaLedger,
    block_id: BlockId,
    batch: &mut WriteBatch,
) -> Result<CryptarchiaLedger, NoteSetError> {
    let mut state = state;
    let (finalized, writes) = state.note_sets.finalize(block_id)?;
    batch.append(writes);
    state.note_sets = finalized;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use std::{
        io::Error as IoError,
        num::NonZero,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    use lb_core::{
        crypto::ZkHasher,
        events::Events,
        mantle::{
            note_set::{CommitmentMmr, NoteSet, note_set_namespace},
            notes::{InputNullifiers, NoteCommitment, NoteNullifier, OutputCommitments},
            ops::channel::{
                ChannelId,
                withdraw::{PendingWithdrawal, PendingWithdrawals},
            },
        },
    };
    use lb_cryptarchia_engine::{Cryptarchia, PrunedBlocks, Slot, State};
    use lb_groth16::Fr;
    use lb_imt::{
        IndexedMerkleTree, LeafIndex, NullifierLeaf,
        store::{NodeKey, StaleKey},
    };
    use lb_kv_store::{ErasedKv, KvEntry, KvStore, MemKv, StoreError};
    use serde::{Serialize, Serializer};

    use super::*;
    use crate::{
        Ledger, LedgerState, LibState, Restored,
        cryptarchia::tests::{config, config_with_window, genesis_parameters},
        test_utils::single_era,
        update::VerifiedUpdate,
    };

    type Id = [u8; 32];
    type Oracle = IndexedMerkleTree<ZkHasher, 40>;

    const GENESIS: Id = [0; 32];
    const LEDGER_SET: NoteSetIndex = NoteSetIndex::Ledger;
    const PROBES: [u64; 9] = [1, 3, 5, 8, 13, 21, 40, 77, 500];

    struct CountingInfo<'a> {
        serialization_passes: &'a AtomicUsize,
        value: u8,
    }

    impl Serialize for CountingInfo<'_> {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            self.serialization_passes.fetch_add(1, Ordering::Relaxed);
            serializer.serialize_u8(self.value)
        }
    }

    struct FailingStore {
        inner: DynKvStore,
        fail_write: AtomicBool,
        fail_read_after_write: AtomicBool,
        fail_read: AtomicBool,
    }

    impl FailingStore {
        fn new() -> Self {
            Self {
                inner: ErasedKv::into_dyn(MemKv::new()),
                fail_write: AtomicBool::new(false),
                fail_read_after_write: AtomicBool::new(false),
                fail_read: AtomicBool::new(false),
            }
        }

        fn fail_next_write(&self) {
            self.fail_write.store(true, Ordering::Relaxed);
        }

        fn fail_read_after_next_write(&self) {
            self.fail_read_after_write.store(true, Ordering::Relaxed);
        }
    }

    impl KvStore for FailingStore {
        type Error = StoreError;

        fn get(&self, key: &[u8]) -> Result<Option<Bytes>, Self::Error> {
            if self.fail_read.swap(false, Ordering::Relaxed) {
                return Err(StoreError::new(IoError::other(
                    "injected storage read failure",
                )));
            }
            self.inner.get(key)
        }

        fn get_prev(&self, prefix: &[u8], key: &[u8]) -> Result<Option<KvEntry>, Self::Error> {
            self.inner.get_prev(prefix, key)
        }

        fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<KvEntry>, Self::Error> {
            if self.fail_read.swap(false, Ordering::Relaxed) {
                return Err(StoreError::new(IoError::other(
                    "injected storage read failure",
                )));
            }
            self.inner.scan_prefix(prefix)
        }

        fn write_batch(&self, batch: WriteBatch) -> Result<(), Self::Error> {
            if self.fail_write.swap(false, Ordering::Relaxed) {
                return Err(StoreError::new(IoError::other(
                    "injected pruning write failure",
                )));
            }
            self.inner.write_batch(batch)?;
            if self.fail_read_after_write.swap(false, Ordering::Relaxed) {
                self.fail_read.store(true, Ordering::Relaxed);
            }
            Ok(())
        }
    }

    fn channel(n: u8) -> ChannelId {
        ChannelId::from([n; 32])
    }

    // The set of the channel created in the tests.
    fn channel_set() -> NoteSetIndex {
        NoteSetIndex::Channel(channel(2))
    }

    // A block creating the set of `channel`.
    fn create_channel(channel: ChannelId) -> impl FnOnce(LedgerState) -> LedgerState {
        move |mut state| {
            state.cryptarchia_ledger.note_sets = state
                .cryptarchia_ledger
                .note_sets
                .clone()
                .with_channel(channel);
            state
        }
    }

    fn fr(n: u64) -> Fr {
        Fr::from(n)
    }

    // A path as its sides and siblings, `MerkleNode` having no `PartialEq`.
    fn nodes<const N: usize>(path: &[lb_dynamic_merkle::MerkleNode<Fr>; N]) -> Vec<(bool, Fr)> {
        path.iter()
            .map(|node| {
                (
                    matches!(node, lb_dynamic_merkle::MerkleNode::Left(_)),
                    *node.item(),
                )
            })
            .collect()
    }

    // The nullifier tree of `set` reads as `oracle` does.
    fn check_set(name: &str, set: &NoteSet, oracle: &Oracle, probes: &[u64]) {
        let tree = set.nullifiers();
        assert_eq!(tree.len(), oracle.len() as u64, "len of {name}");
        assert_eq!(
            set.nullifier_root().unwrap(),
            oracle.root(),
            "root of {name}"
        );
        for probe in probes.iter().copied().map(fr) {
            assert_eq!(
                tree.contains(&probe).unwrap(),
                oracle.contains(&probe),
                "contains {probe} in {name}"
            );
            let low = tree.low_leaf(&probe).unwrap();
            assert_eq!(
                low.map(|low| (low.index.as_u64(), low.leaf)),
                oracle.low_leaf(&probe).map(|(index, leaf)| (index, *leaf)),
                "low leaf of {probe} in {name}"
            );
            if let Some((index, _)) = oracle.low_leaf(&probe) {
                assert_eq!(
                    tree.path(LeafIndex::new(index))
                        .unwrap()
                        .as_ref()
                        .map(nodes),
                    oracle.path(index).as_ref().map(nodes),
                    "path {index} in {name}"
                );
            }
        }
    }

    // Discards the lost blocks of `ledger`. The tree of each test is the
    // blocks it replayed, each with a state.
    fn discard_lost(ledger: &Ledger<Id>) -> usize {
        ledger
            .discard_lost_blocks(ledger.states.keys().copied())
            .unwrap()
    }

    fn spend(note_sets: &NoteSets, index: NoteSetIndex, nullifiers: &[u64]) -> NoteSets {
        let spent: Vec<NoteNullifier> = nullifiers.iter().map(|n| NoteNullifier(fr(*n))).collect();
        let set = note_sets
            .get(index)
            .unwrap()
            .clone()
            .execute_spending(&spent)
            .unwrap();
        note_sets.clone().update(index, set)
    }

    fn insert_all(oracle: &Oracle, nullifiers: &[u64]) -> Oracle {
        nullifiers
            .iter()
            .fold(oracle.clone(), |oracle, n| oracle.insert(fr(*n)).unwrap())
    }

    // A block as applied, to be applied again after a restart.
    #[derive(Clone)]
    struct Applied {
        parent: Id,
        slot: Slot,
        spent: Vec<(NoteSetIndex, Vec<u64>)>,
    }

    /// A ledger and the consensus engine driving its pruning, with what each
    /// set of each kept block should hold. Each finalization writes a LIB state
    /// whose info is the first byte of the id of the LIB.
    struct Chain {
        ledger: Ledger<Id>,
        engine: Cryptarchia<Id>,
        store: DynKvStore,
        oracles: HashMap<Id, HashMap<NoteSetIndex, Oracle>>,
        applied: HashMap<Id, Applied>,
        next: u8,
        // The slots between blocks `n` and `n + 1`.
        spacing: u64,
        snapshot_serialization_passes: AtomicUsize,
    }

    // A block of slot `slot` on `parent` spending `spent`, applied on the state
    // of `parent` in `ledger` after `amend`.
    fn build(
        ledger: &Ledger<Id>,
        id: Id,
        parent: Id,
        slot: Slot,
        spent: &[(NoteSetIndex, Vec<u64>)],
        amend: impl FnOnce(LedgerState) -> LedgerState,
    ) -> VerifiedUpdate<Id> {
        let mut state = ledger.state(&parent).unwrap().clone();
        state.block_number += 1;
        state.cryptarchia_ledger.slot = slot;
        let mut state = amend(state);
        let mut note_sets = state.cryptarchia_ledger.note_sets.clone();
        for (index, nullifiers) in spent {
            note_sets = spend(&note_sets, *index, nullifiers);
        }
        state.cryptarchia_ledger.note_sets = note_sets.end_block(state.block_number, 1024).unwrap();
        VerifiedUpdate {
            id,
            state,
            events: Events::new(),
        }
    }

    impl Chain {
        // A chain with the narrowest uncle window, `W = 1`, and a block every
        // `f⁻¹ = 10` slots: the window spans one block, and the base is the
        // parent of the LIB.
        fn new() -> Self {
            Self::with_store(ErasedKv::into_dyn(MemKv::new()))
        }

        // A chain whose uncle window spans `10·window` slots, a block per slot.
        fn with_window(window: u32) -> Self {
            Self::with_config(
                ErasedKv::into_dyn(MemKv::new()),
                PendingWithdrawals::new(),
                NonZero::new(window).expect("W is at least 1"),
                1,
            )
        }

        fn with_store(store: DynKvStore) -> Self {
            Self::with_store_and_pending(store, PendingWithdrawals::new())
        }

        fn with_store_and_pending(
            store: DynKvStore,
            pending_withdrawals: PendingWithdrawals,
        ) -> Self {
            Self::with_config(store, pending_withdrawals, NonZero::<u32>::MIN, 10)
        }

        fn with_config(
            store: DynKvStore,
            pending_withdrawals: PendingWithdrawals,
            window: NonZero<u32>,
            spacing: u64,
        ) -> Self {
            let config = config_with_window(window);
            // a genesis state is built in memory, then moved to the store
            let mut state = LedgerState::from_notes([], &config, &genesis_parameters());
            state.cryptarchia_ledger.pending_withdrawals = pending_withdrawals;
            let state = state.with_nullifier_store(&store).unwrap();
            let eras = single_era(config);
            let engine = Cryptarchia::from_genesis(
                GENESIS,
                Arc::new(eras.map(|era| era.parameters.consensus_config.clone())),
                State::Online,
            );
            let snapshot_serialization_passes = AtomicUsize::new(0);
            let info = CountingInfo {
                serialization_passes: &snapshot_serialization_passes,
                value: GENESIS[0],
            };
            let ledger = Ledger::new_with_lib_state(GENESIS, state, Arc::new(eras), &info).unwrap();
            let genesis = HashMap::from([(LEDGER_SET, Oracle::new())]);
            Self {
                ledger,
                engine,
                store,
                oracles: HashMap::from([(GENESIS, genesis)]),
                applied: HashMap::new(),
                next: 1,
                spacing,
                snapshot_serialization_passes,
            }
        }

        fn dyn_store(&self) -> DynKvStore {
            Arc::clone(&self.store)
        }

        // The ledger a restart restores from the LIB state of the DB.
        fn restore(&self) -> Restored<Id, u8> {
            Ledger::restore(&self.dyn_store(), Arc::clone(self.ledger.era_schedule()))
                .unwrap()
                .expect("the store has a LIB state")
        }

        fn state(&self, id: &Id) -> &CryptarchiaLedger {
            &self.ledger.state(id).unwrap().cryptarchia_ledger
        }

        fn extend(&mut self, parent: Id, nullifiers: &[u64]) -> Id {
            self.extend_with(parent, &[(LEDGER_SET, nullifiers)], |state| state)
        }

        // Applies a block on `parent`: `amend` to its state, then the spending
        // of `spent` in each set. Then prunes what the consensus
        // prunes.
        fn extend_with(
            &mut self,
            parent: Id,
            spent: &[(NoteSetIndex, &[u64])],
            amend: impl FnOnce(LedgerState) -> LedgerState,
        ) -> Id {
            let id = self.commit(parent, spent, amend);
            let (pruned, _) = self
                .engine
                .receive_block(id, parent, self.slot(id), &[])
                .unwrap();
            let lib = self.engine.lib();
            let info = CountingInfo {
                serialization_passes: &self.snapshot_serialization_passes,
                value: lib[0],
            };
            self.ledger
                .prune_with_lib_state(lib, &pruned, &info)
                .unwrap();
            let ledger = &self.ledger;
            self.oracles
                .retain(|block, _| ledger.state(block).is_some());
            id
        }

        // Commits a block on `parent`, without telling the consensus: as when
        // the node stops before the pruning that follows.
        fn commit(
            &mut self,
            parent: Id,
            spent: &[(NoteSetIndex, &[u64])],
            amend: impl FnOnce(LedgerState) -> LedgerState,
        ) -> Id {
            let id = [self.next; 32];
            let slot = Slot::from(u64::from(self.next) * self.spacing);
            self.next += 1;
            let spent: Vec<(NoteSetIndex, Vec<u64>)> = spent
                .iter()
                .map(|(index, nullifiers)| (*index, nullifiers.to_vec()))
                .collect();
            let update = build(&self.ledger, id, parent, slot, &spent, amend);
            self.ledger.commit_update(update).unwrap();
            let mut oracles = self.oracles[&parent].clone();
            for (index, nullifiers) in &spent {
                let oracle = oracles.entry(*index).or_default();
                *oracle = insert_all(oracle, nullifiers);
            }
            self.oracles.insert(id, oracles);
            self.applied.insert(
                id,
                Applied {
                    parent,
                    slot,
                    spent,
                },
            );
            id
        }

        fn parent(&self, id: Id) -> Id {
            self.applied[&id].parent
        }

        // The slot of the block `id`, which the consensus receives it at.
        fn slot(&self, id: Id) -> Slot {
            self.applied[&id].slot
        }

        // Applies again on `ledger` the blocks from the child of `from` to
        // `to`, as a restart does: those up to the LIB as immutable.
        fn replay(&self, ledger: &mut Ledger<Id>, from: Id, to: Id, immutable: bool) {
            for id in self.path(from, to) {
                let Applied {
                    parent,
                    slot,
                    spent,
                } = self.applied[&id].clone();
                let update = build(ledger, id, parent, slot, &spent, |state| state);
                if immutable {
                    ledger.commit_immutable_update(update).unwrap();
                } else {
                    ledger.commit_update(update).unwrap();
                }
            }
        }

        // The blocks from the child of `lib` to `tip`, in order.
        fn path(&self, lib: Id, tip: Id) -> Vec<Id> {
            let mut path = Vec::new();
            let mut id = tip;
            while id != lib {
                path.push(id);
                id = self.applied[&id].parent;
            }
            path.reverse();
            path
        }

        // Every kept state reads as its oracles.
        fn check(&self, probes: &[u64]) {
            for (id, oracles) in &self.oracles {
                let note_sets = &self.state(id).note_sets;
                for (index, oracle) in oracles {
                    check_set(
                        &format!("set {index} of block {}", id[0]),
                        note_sets.get(*index).unwrap(),
                        oracle,
                        probes,
                    );
                }
            }
        }

        fn version(&self, id: Id) -> Version {
            let versions =
                VersionRegistry::new(Prefixed::new(Arc::clone(&self.store), VERSIONS_NAMESPACE));
            versions.lookup(BlockId(id)).unwrap().unwrap()
        }

        // The keys the block of `version` wrote in the set `index`.
        fn written(&self, index: NoteSetIndex, version: Version) -> usize {
            let set_store = Prefixed::new(Arc::clone(&self.store), note_set_namespace(index));
            let nodes = set_store
                .scan_prefix(&NodeKey::version_prefix(version))
                .unwrap();
            let stale = set_store
                .scan_prefix(&StaleKey::version_prefix(version))
                .unwrap();
            nodes.len() + stale.len()
        }
    }

    fn pending_withdrawals(due: u64, outputs: &[u64]) -> PendingWithdrawals {
        outputs
            .iter()
            .fold(PendingWithdrawals::new(), |pending, value| {
                pending.push(PendingWithdrawal {
                    due: Slot::from(due),
                    note_set_index: NoteSetIndex::Sdp,
                    inputs: InputNullifiers::default(),
                    outputs: OutputCommitments::try_from_iter([NoteCommitment(Fr::from(*value))])
                        .unwrap(),
                })
            })
    }

    #[test]
    fn test_chain_reads_as_the_oracle_while_the_lib_advances() {
        let mut chain = Chain::new();
        let mut tip = GENESIS;
        for block in 0..8u64 {
            let nullifiers: Vec<u64> = (0..3).map(|i| (block * 31 + i * 7) % 90 + 1).collect();
            tip = chain.extend(tip, &nullifiers);
            chain.check(&PROBES);
        }
        let lib = chain.engine.lib();
        assert_ne!(lib, GENESIS, "the LIB advanced");
        let base = chain.ledger.base();
        assert_eq!(base, chain.parent(lib));
        assert!(
            chain.ledger.state(&GENESIS).is_none(),
            "below the base is pruned"
        );
        assert!(
            chain
                .state(&base)
                .note_sets
                .get(LEDGER_SET)
                .unwrap()
                .nullifiers()
                .is_finalized()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "Keep the persistence, restart, and due-release regression on one end-to-end path"
    )]
    fn test_lib_snapshot_serializes_pending_withdrawals_only_when_the_lib_advances() {
        let expected_outputs = [
            NoteCommitment(Fr::from(11u64)),
            NoteCommitment(Fr::from(22u64)),
            NoteCommitment(Fr::from(33u64)),
        ];
        let mut chain = Chain::with_store_and_pending(
            ErasedKv::into_dyn(MemKv::new()),
            pending_withdrawals(10_000, &[11, 22, 33]),
        );
        let passes_per_snapshot = chain.snapshot_serialization_passes.load(Ordering::Relaxed);
        assert!(
            passes_per_snapshot > 0,
            "genesis serializes one LIB snapshot"
        );

        let mut tip = GENESIS;
        let mut finalized = false;
        let mut non_finalizing = false;
        for _ in 0..32 {
            let previous_lib = chain.engine.lib();
            let passes_before = chain.snapshot_serialization_passes.load(Ordering::Relaxed);
            tip = chain.extend(tip, &[]);
            if chain.engine.lib() == previous_lib {
                non_finalizing = true;
                assert_eq!(
                    chain.snapshot_serialization_passes.load(Ordering::Relaxed),
                    passes_before,
                    "a non-finalizing block must not encode the pending backlog"
                );
            } else {
                assert_eq!(
                    chain.snapshot_serialization_passes.load(Ordering::Relaxed) - passes_before,
                    passes_per_snapshot,
                    "a new LIB must serialize the snapshot exactly once"
                );
                finalized = true;
                break;
            }
        }
        assert!(
            non_finalizing,
            "the test chain should include non-finalizing blocks"
        );
        assert!(finalized, "the test chain should advance its LIB");

        let lib = chain.engine.lib();
        let passes_before = chain.snapshot_serialization_passes.load(Ordering::Relaxed);
        let info = CountingInfo {
            serialization_passes: &chain.snapshot_serialization_passes,
            value: lib[0],
        };
        chain
            .ledger
            .prune_with_lib_state(lib, &PrunedBlocks::new(), &info)
            .unwrap();
        assert_eq!(
            chain.snapshot_serialization_passes.load(Ordering::Relaxed),
            passes_before,
            "re-pruning the same finalized LIB must not rewrite its snapshot"
        );

        let persisted_bytes = NullifierStorage::read_lib_state(&chain.store)
            .unwrap()
            .expect("the finalized LIB snapshot is persisted");
        let persisted = LibState::<Id, u8>::from_bytes(&persisted_bytes).unwrap();
        assert_eq!(persisted.lib, lib);
        assert_eq!(
            persisted
                .base_state
                .cryptarchia_ledger
                .pending_withdrawals
                .iter()
                .map(|withdrawal| withdrawal.outputs.as_slice()[0])
                .collect::<Vec<_>>(),
            expected_outputs,
            "the serialized backlog retains posting order"
        );

        let base = chain.parent(lib);
        assert_eq!(persisted.base, base);
        let expected_snapshot = LibState {
            lib,
            info: lib[0],
            base,
            base_state: chain.ledger.state(&base).unwrap().clone(),
        };
        assert_eq!(
            persisted_bytes,
            expected_snapshot.to_bytes().unwrap(),
            "the benchmark LibState format must match the actual persisted snapshot"
        );

        let mut restored = chain.restore();
        assert_eq!(restored.lib, lib);
        chain.replay(&mut restored.ledger, base, lib, true);
        let restored_state = restored
            .ledger
            .state(&lib)
            .unwrap()
            .cryptarchia_ledger
            .clone();
        let (released_state, released) = restored_state
            .release_withdrawals(Slot::from(10_000u64))
            .unwrap();
        assert_eq!(
            released
                .iter()
                .map(|withdrawal| withdrawal.outputs.as_slice()[0])
                .collect::<Vec<_>>(),
            expected_outputs,
            "due withdrawals are released in their original posting order"
        );
        assert_eq!(released_state.pending_withdrawals.iter().count(), 0);
        let expected_root = CommitmentMmr::new()
            .push(expected_outputs[0])
            .unwrap()
            .push(expected_outputs[1])
            .unwrap()
            .push(expected_outputs[2])
            .unwrap()
            .frontier_root();
        assert_eq!(
            released_state.latest_note_sets().ledger().commitment_root(),
            expected_root,
            "released outputs are applied to the ledger in posting order"
        );
    }

    #[test]
    fn test_a_pruned_fork_leaves_nothing_in_the_store() {
        let mut chain = Chain::new();
        let b1 = chain.extend(GENESIS, &[10, 30]);
        // both rewrite the low leaf of 10
        let fork = chain.extend(b1, &[20]);
        let doomed = chain.state(&fork).note_sets.clone();
        let fork_version = chain.version(fork);
        assert!(chain.written(LEDGER_SET, fork_version) > 0);
        let mut tip = chain.extend(b1, &[25]);
        chain.check(&PROBES);
        while chain.ledger.state(&fork).is_some() {
            tip = chain.extend(tip, &[]);
        }
        assert_eq!(chain.written(LEDGER_SET, fork_version), 0);
        assert!(matches!(
            doomed
                .get(LEDGER_SET)
                .unwrap()
                .nullifiers()
                .path(LeafIndex::new(3)),
            Err(ImtError::MissingNode(_))
        ));
        chain.check(&PROBES);
    }

    #[test]
    fn test_an_epoch_snapshot_below_the_lib_stays_readable_until_replaced() {
        let mut chain = Chain::new();
        let b1 = chain.extend(GENESIS, &[10, 30, 50]);
        let snapshot = chain.state(&b1).note_sets.clone();
        let snapshot_oracle = chain.oracles[&b1][&LEDGER_SET].clone();
        // the snapshots are taken by the next block, as at the stake freeze
        let mut tip = chain.extend_with(b1, &[(LEDGER_SET, &[20])], |mut state| {
            state.cryptarchia_ledger.epoch_state.note_sets = snapshot.clone();
            state.cryptarchia_ledger.next_epoch_state.note_sets = snapshot.clone();
            state
        });
        for n in [40, 5, 60, 35] {
            tip = chain.extend(tip, &[n]);
        }
        assert!(
            chain.ledger.state(&b1).is_none(),
            "the snapshot is below the base"
        );
        let held = &chain.state(&tip).epoch_state.note_sets;
        check_set(
            "epoch snapshot",
            held.get(LEDGER_SET).unwrap(),
            &snapshot_oracle,
            &PROBES,
        );
        assert_eq!(
            retention_floors([chain.state(&tip)])[&LEDGER_SET],
            snapshot_oracle.len() as u64
        );

        // The next snapshots replace it: once no kept state holds the old one,
        // the nodes only it read are collected.
        let current = chain.state(&tip).note_sets.clone();
        tip = chain.extend_with(tip, &[(LEDGER_SET, &[70])], |mut state| {
            state.cryptarchia_ledger.epoch_state.note_sets = current.clone();
            state.cryptarchia_ledger.next_epoch_state.note_sets = current.clone();
            state
        });
        for n in [80, 90] {
            tip = chain.extend(tip, &[n]);
        }
        chain.check(&PROBES);
        assert!(matches!(
            snapshot
                .get(LEDGER_SET)
                .unwrap()
                .nullifiers()
                .path(LeafIndex::new(1)),
            Err(ImtError::MissingNode(_))
        ));
    }

    #[test]
    fn test_two_forks_create_the_same_channel_set() {
        let mut chain = Chain::new();
        let b1 = chain.extend(GENESIS, &[1]);
        let left = chain.extend_with(b1, &[(channel_set(), &[4, 9])], create_channel(channel(2)));
        let right = chain.extend_with(b1, &[(channel_set(), &[6])], create_channel(channel(2)));
        let right_version = chain.version(right);
        chain.check(&PROBES);
        let mut tip = left;
        // until the fork is pruned, and the base holds the set
        while chain.ledger.state(&right).is_some() || chain.ledger.base() != left {
            let nullifier = u64::from(tip[0]) + 10;
            tip = chain.extend_with(tip, &[(channel_set(), &[nullifier])], |state| state);
        }
        assert_eq!(chain.written(channel_set(), right_version), 0);
        chain.check(&[1, 4, 6, 9, 12, 15]);
        assert!(
            chain
                .state(&chain.ledger.base())
                .note_sets
                .get(channel_set())
                .unwrap()
                .nullifiers()
                .is_finalized()
        );
    }

    #[test]
    fn test_a_pruned_fork_leaves_nothing_in_the_channel_it_created() {
        let mut chain = Chain::new();
        let b1 = chain.extend(GENESIS, &[1]);
        let doomed_set = NoteSetIndex::Channel(channel(3));
        let fork = chain.extend_with(b1, &[(doomed_set, &[6, 8])], create_channel(channel(3)));
        let fork_version = chain.version(fork);
        assert!(chain.written(doomed_set, fork_version) > 0);
        assert_eq!(
            chain.ledger.storage.written(fork_version).unwrap(),
            vec![doomed_set]
        );
        let mut tip = chain.extend(b1, &[2]);
        while chain.ledger.state(&fork).is_some() {
            tip = chain.extend(tip, &[]);
        }
        // The channel exists on no kept state, and the fork's writes in it are
        // gone with the record of them.
        assert!(chain.state(&tip).note_sets.channel(&channel(3)).is_none());
        assert_eq!(chain.written(doomed_set, fork_version), 0);
        assert_eq!(chain.ledger.storage.written(fork_version).unwrap(), []);
        chain.check(&PROBES);
    }

    #[test]
    fn test_a_restored_lib_state_keeps_reading() {
        let mut chain = Chain::new();
        let mut tip = GENESIS;
        for nullifiers in [[3, 9], [1, 7], [5, 2], [8, 4]] {
            tip = chain.extend(tip, &nullifiers);
        }
        let lib = chain.engine.lib();
        let base = chain.parent(lib);
        assert_ne!(base, GENESIS);
        let Restored {
            ledger,
            lib: restored_lib,
            info,
        } = chain.restore();
        assert_eq!((restored_lib, info, ledger.base()), (lib, lib[0], base));
        let state = &ledger.state(&base).unwrap().cryptarchia_ledger;
        let oracle = &chain.oracles[&base][&LEDGER_SET];
        check_set(
            "restored",
            state.note_sets.get(LEDGER_SET).unwrap(),
            oracle,
            &PROBES,
        );
        assert_eq!(*state, *chain.state(&base));
    }

    #[test]
    fn test_a_decoded_state_reads_nothing_until_attached() {
        let mut chain = Chain::new();
        let mut tip = GENESIS;
        for nullifiers in [[3, 9], [1, 7], [5, 2]] {
            tip = chain.extend(tip, &nullifiers);
        }
        let base = chain.ledger.base();
        assert_eq!(base, chain.parent(chain.engine.lib()));
        let saved = chain.ledger.state(&base).unwrap().to_bytes().unwrap();
        let decoded = LedgerState::from_bytes(&saved).unwrap();
        let set = decoded.latest_note_sets().get(LEDGER_SET).unwrap();
        assert!(matches!(
            set.contains_nullifier(&NoteNullifier(fr(3))),
            Err(NoteSetError::Imt(ImtError::Storage(_)))
        ));
        let attached = attach_state(decoded.cryptarchia_ledger, &chain.dyn_store()).unwrap();
        assert_eq!(attached, *chain.state(&base));
        // a tree above the base is not a canonical state to attach
        let saved = chain.ledger.state(&tip).unwrap().to_bytes().unwrap();
        let above = LedgerState::from_bytes(&saved).unwrap();
        assert!(attach_state(above.cryptarchia_ledger, &chain.dyn_store()).is_err());
    }

    #[test]
    fn test_restart_replays_the_chain_and_discards_lost_forks() {
        let mut chain = Chain::new();
        let mut tip = GENESIS;
        for nullifiers in [[3, 9], [1, 7], [5, 2], [8, 4]] {
            tip = chain.extend(tip, &nullifiers);
        }
        let lib = chain.engine.lib();
        // Committed before the stop, never seen by the consensus nor pruned:
        // two blocks on the chain, and a fork above the LIB the restart
        // forgets, as one received just before the stop.
        let lost = chain.commit(lib, &[(LEDGER_SET, &[60])], |state| state);
        let lost_version = chain.version(lost);
        assert!(chain.written(LEDGER_SET, lost_version) > 0);
        tip = chain.commit(tip, &[(LEDGER_SET, &[11])], |state| state);
        tip = chain.commit(tip, &[(LEDGER_SET, &[12, 13])], |state| state);

        let base = chain.parent(lib);
        let Restored { mut ledger, .. } = chain.restore();
        assert_eq!(ledger.base(), base);
        chain.replay(&mut ledger, base, lib, true);
        for id in chain.path(lib, tip) {
            let version = chain.version(id);
            let Applied {
                parent,
                slot,
                spent,
            } = chain.applied[&id].clone();
            let update = build(&ledger, id, parent, slot, &spent, |state| state);
            ledger.commit_update(update).unwrap();
            assert_eq!(chain.version(id), version, "the version is reused");
            assert_eq!(
                ledger.state(&id).unwrap().cryptarchia_ledger,
                *chain.state(&id)
            );
        }
        assert_eq!(discard_lost(&ledger), 1);
        assert_eq!(chain.written(LEDGER_SET, lost_version), 0);
        assert_eq!(discard_lost(&ledger), 0);
        for id in chain.path(lib, tip) {
            check_set(
                &format!("replayed block {}", id[0]),
                ledger
                    .state(&id)
                    .unwrap()
                    .cryptarchia_ledger
                    .note_sets
                    .get(LEDGER_SET)
                    .unwrap(),
                &chain.oracles[&id][&LEDGER_SET],
                &PROBES,
            );
        }
    }

    // A block of the tree without a state, as the Bootstrapping mode leaves
    // one, keeps its writes. So does a block with a state outside the tree, as
    // a failed pruning leaves one.
    #[test]
    fn test_discard_keeps_the_blocks_of_the_tree_and_the_blocks_with_a_state() {
        let mut chain = Chain::new();
        let mut tip = GENESIS;
        for nullifiers in [[3, 9], [1, 7], [5, 2], [8, 4]] {
            tip = chain.extend(tip, &nullifiers);
        }
        let lib = chain.engine.lib();
        let lost = chain.commit(lib, &[(LEDGER_SET, &[60])], |state| state);
        let lost_version = chain.version(lost);
        for nullifiers in [&[11][..], &[12, 13], &[14]] {
            tip = chain.commit(tip, &[(LEDGER_SET, nullifiers)], |state| state);
        }

        let Restored { mut ledger, .. } = chain.restore();
        let base = ledger.base();
        chain.replay(&mut ledger, base, lib, true);
        let path = chain.path(lib, tip);
        for id in &path {
            let Applied {
                parent,
                slot,
                spent,
            } = chain.applied[id].clone();
            let update = build(&ledger, *id, parent, slot, &spent, |state| state);
            ledger.commit_update(update).unwrap();
        }
        let (stateless, outside) = (path[0], path[1]);
        ledger.states.remove_mut(&stateless);
        let tree: Vec<Id> = std::iter::once(lib)
            .chain(path.iter().copied().filter(|id| *id != outside))
            .collect();
        let outside_written = chain.written(LEDGER_SET, chain.version(outside));
        assert!(outside_written > 0);

        assert_eq!(ledger.discard_lost_blocks(tree).unwrap(), 1);
        assert_eq!(chain.written(LEDGER_SET, lost_version), 0);
        assert!(chain.written(LEDGER_SET, chain.version(stateless)) > 0);
        assert_eq!(
            chain.written(LEDGER_SET, chain.version(outside)),
            outside_written
        );
        check_set(
            "tip",
            ledger
                .state(&tip)
                .unwrap()
                .cryptarchia_ledger
                .note_sets
                .get(LEDGER_SET)
                .unwrap(),
            &chain.oracles[&tip][&LEDGER_SET],
            &PROBES,
        );
    }

    #[test]
    fn test_failed_pruning_then_restart_preserves_finalized_nodes() {
        let failing = Arc::new(FailingStore::new());
        let store = ErasedKv::into_dyn(Arc::clone(&failing));
        let mut chain = Chain::with_store(store);
        let mut tip = GENESIS;
        let mut pruning = 0;
        let mut failures = 0;
        for n in 1..=12u64 {
            let id = chain.commit(
                tip,
                &[(LEDGER_SET, &[n * 10]), (channel_set(), &[n * 10 + 1])],
                |mut state| {
                    if n == 1 {
                        state = create_channel(channel(2))(state);
                    }
                    if n == 4 || n == 8 {
                        let snapshot = state.cryptarchia_ledger.note_sets.clone();
                        state.cryptarchia_ledger.epoch_state.note_sets = snapshot.clone();
                        state.cryptarchia_ledger.next_epoch_state.note_sets = snapshot;
                    }
                    state
                },
            );
            let (pruned, _) = chain
                .engine
                .receive_block(id, tip, chain.slot(id), &[])
                .unwrap();
            if !pruned.is_empty() {
                pruning += 1;
                let lib = chain.engine.lib();
                if pruning == 2 || pruning == 3 {
                    failing.fail_next_write();
                    assert!(
                        chain
                            .ledger
                            .prune_with_lib_state(lib, &pruned, &lib[0])
                            .is_err()
                    );
                    failures += 1;
                } else {
                    chain
                        .ledger
                        .prune_with_lib_state(lib, &pruned, &lib[0])
                        .unwrap();
                }
            }
            tip = id;
        }
        assert_eq!(failures, 2);

        // A real lost fork must still be discarded after replay.
        let lost = chain.commit(chain.engine.lib(), &[(LEDGER_SET, &[999])], |state| state);
        let lost_version = chain.version(lost);
        let Restored {
            mut ledger, lib, ..
        } = chain.restore();
        let base = chain.parent(lib);
        assert_eq!(ledger.base(), base);
        chain.replay(&mut ledger, base, lib, true);
        chain.replay(&mut ledger, lib, tip, false);

        let check = |ledger: &Ledger<Id>| {
            for (id, state) in &ledger.states {
                for (index, oracle) in &chain.oracles[id] {
                    check_set(
                        "restored set",
                        state.latest_note_sets().get(*index).unwrap(),
                        oracle,
                        &PROBES,
                    );
                }
                for sets in held_note_sets(&state.cryptarchia_ledger) {
                    for (index, len) in sets.nullifier_lens() {
                        let tree = sets.get(index).unwrap().nullifiers();
                        for leaf in 0..len {
                            tree.leaf(LeafIndex::new(leaf)).unwrap();
                            tree.path(LeafIndex::new(leaf)).unwrap();
                        }
                    }
                }
            }
        };
        check(&ledger);
        let discarded = discard_lost(&ledger);
        check(&ledger);
        assert_eq!(discarded, 1);
        assert_eq!(chain.written(LEDGER_SET, lost_version), 0);
        assert_eq!(discard_lost(&ledger), 0);
    }

    #[test]
    fn test_failed_pruning_retries_without_new_pruned_blocks_after_clone() {
        let failing = Arc::new(FailingStore::new());
        let store = ErasedKv::into_dyn(Arc::clone(&failing));
        let mut chain = Chain::with_store(store);
        let b1 = chain.extend(GENESIS, &[10, 30]);
        let fork = chain.extend(b1, &[20]);
        let fork_version = chain.version(fork);
        let parent = chain.extend(b1, &[25]);
        let tip = chain.commit(parent, &[(LEDGER_SET, &[40])], |state| state);
        let (pruned, _) = chain
            .engine
            .receive_block(tip, parent, chain.slot(tip), &[])
            .unwrap();
        assert!(pruned.stale_blocks().any(|block| *block == fork));
        let lib = chain.engine.lib();
        let saved_lib = NullifierStorage::read_lib_state(&chain.store).unwrap();

        failing.fail_next_write();
        assert!(
            chain
                .ledger
                .prune_with_lib_state(lib, &pruned, &lib[0])
                .is_err()
        );
        assert_eq!(
            NullifierStorage::read_lib_state(&chain.store).unwrap(),
            saved_lib
        );
        assert!(chain.ledger.state(&fork).is_some());
        assert!(chain.written(LEDGER_SET, fork_version) > 0);

        // Block processing clones the ledger before applying the next block.
        chain.ledger = chain.ledger.clone();
        let removed = chain
            .ledger
            .prune_with_lib_state(lib, &PrunedBlocks::new(), &lib[0])
            .unwrap();
        assert_eq!(removed, pruned.len());
        assert!(chain.ledger.state(&fork).is_none());
        assert_eq!(chain.written(LEDGER_SET, fork_version), 0);
        assert_eq!(chain.restore().lib, lib);
        let ledger = &chain.ledger;
        chain
            .oracles
            .retain(|block, _| ledger.state(block).is_some());
        chain.check(&PROBES);
        assert_eq!(
            chain
                .ledger
                .prune_with_lib_state(lib, &PrunedBlocks::new(), &lib[0])
                .unwrap(),
            0,
        );
    }

    #[test]
    fn test_restart_before_pruning_retry_replays_from_unchanged_lib_state() {
        let failing = Arc::new(FailingStore::new());
        let store = ErasedKv::into_dyn(Arc::clone(&failing));
        let mut chain = Chain::with_store(store);
        let mut tip = GENESIS;
        for n in 1..=4 {
            tip = chain.extend(tip, &[n * 10]);
        }
        let old_lib = chain.engine.lib();
        let parent = tip;
        tip = chain.commit(parent, &[(LEDGER_SET, &[50])], |state| state);
        let (pruned, _) = chain
            .engine
            .receive_block(tip, parent, chain.slot(tip), &[])
            .unwrap();
        let lib = chain.engine.lib();
        assert_ne!(lib, old_lib);

        failing.fail_next_write();
        assert!(
            chain
                .ledger
                .prune_with_lib_state(lib, &pruned, &lib[0])
                .is_err()
        );
        let Restored {
            mut ledger, lib, ..
        } = chain.restore();
        assert_eq!(lib, old_lib);
        let base = chain.parent(old_lib);
        assert_eq!(ledger.base(), base);
        chain.replay(&mut ledger, base, lib, true);
        chain.replay(&mut ledger, lib, tip, false);
        assert_eq!(discard_lost(&ledger), 0);
        for (id, state) in &ledger.states {
            check_set(
                "replayed after failed pruning",
                state.latest_note_sets().get(LEDGER_SET).unwrap(),
                &chain.oracles[id][&LEDGER_SET],
                &PROBES,
            );
        }
    }

    #[test]
    fn test_a_kept_state_holds_only_its_blocks_above_the_base_of_its_commit() {
        let mut chain = Chain::new();
        let mut tip = GENESIS;
        let mut heights = HashMap::from([(GENESIS, 0usize)]);
        for n in 1..=12 {
            let parent = tip;
            let base = heights[&chain.ledger.base()];
            tip = chain.extend(parent, &[n * 10]);
            heights.insert(tip, heights[&parent] + 1);
            // The blocks the base held when the block was committed are
            // dropped, the others are kept whatever the base became since.
            let above_base = chain
                .state(&tip)
                .note_sets
                .get(LEDGER_SET)
                .unwrap()
                .nullifiers()
                .unfinalized_versions()
                .count();
            assert_eq!(above_base, heights[&tip] - base, "block {n}");
        }
        assert_ne!(chain.ledger.base(), GENESIS);
        for (id, state) in &chain.ledger.states {
            check_set(
                "kept state",
                state.latest_note_sets().get(LEDGER_SET).unwrap(),
                &chain.oracles[id][&LEDGER_SET],
                &PROBES,
            );
        }
    }

    #[test]
    fn test_collection_failure_after_pruning_commit_preserves_finalized_nodes() {
        let failing = Arc::new(FailingStore::new());
        let store = ErasedKv::into_dyn(Arc::clone(&failing));
        let mut chain = Chain::with_store(store);
        let mut tip = GENESIS;
        for n in 1..=4 {
            tip = chain.extend(tip, &[n * 10]);
        }
        let parent = tip;
        tip = chain.commit(parent, &[(LEDGER_SET, &[50])], |state| state);
        let (pruned, _) = chain
            .engine
            .receive_block(tip, parent, chain.slot(tip), &[])
            .unwrap();
        assert!(!pruned.is_empty());
        let lib = chain.engine.lib();

        // Fail the first read of the garbage collection, after finalization
        // and its LIB state commit.
        failing.fail_read_after_next_write();
        assert!(
            chain
                .ledger
                .prune_with_lib_state(lib, &pruned, &lib[0])
                .is_err()
        );
        let Restored {
            mut ledger,
            lib: restored_lib,
            ..
        } = chain.restore();
        let base = chain.parent(lib);
        assert_eq!((restored_lib, ledger.base()), (lib, base));
        assert_eq!(
            chain.ledger.storage.versions.lookup(BlockId(base)).unwrap(),
            None
        );
        chain.replay(&mut ledger, base, lib, true);
        chain.replay(&mut ledger, lib, tip, false);
        assert_eq!(discard_lost(&ledger), 0);
        check_set(
            "finalized despite collection error",
            ledger
                .state(&base)
                .unwrap()
                .latest_note_sets()
                .get(LEDGER_SET)
                .unwrap(),
            &chain.oracles[&base][&LEDGER_SET],
            &PROBES,
        );

        // The running ledger can still advance and complete later maintenance.
        chain.extend(tip, &[60]);
        chain.check(&PROBES);
    }

    #[test]
    fn test_restart_reopens_the_store_on_disk() {
        let directory = tempfile::tempdir().expect("a temporary directory is created");
        let open = || {
            ErasedKv::into_dyn(
                lb_kv_store::RocksKv::open(directory.path()).expect("the database opens"),
            )
        };
        let mut chain = Chain::with_store(open());
        let mut tip = GENESIS;
        for nullifiers in [[3, 9], [1, 7], [5, 2], [8, 4]] {
            tip = chain.extend(tip, &nullifiers);
        }
        let lost = chain.commit(chain.engine.lib(), &[(LEDGER_SET, &[60])], |state| state);
        tip = chain.commit(tip, &[(LEDGER_SET, &[11])], |state| state);
        let lib = chain.engine.lib();
        let base = chain.parent(lib);
        let path = chain.path(base, tip);
        let (applied, oracles) = (chain.applied.clone(), chain.oracles.clone());
        // a state holds its store: its encoding is kept instead
        let base_state = chain.state(&base).to_bytes().unwrap();
        let eras = Arc::clone(chain.ledger.era_schedule());
        // the stop: every handle of the database is dropped, closing it
        drop(chain);

        let store = open();
        let Restored {
            mut ledger,
            lib: restored_lib,
            info,
        } = Ledger::<Id>::restore::<u8>(&store, eras)
            .unwrap()
            .expect("the store has a LIB state");
        assert_eq!((restored_lib, info, ledger.base()), (lib, lib[0], base));
        assert_eq!(
            ledger
                .state(&base)
                .unwrap()
                .cryptarchia_ledger
                .to_bytes()
                .unwrap(),
            base_state
        );
        for id in &path {
            let Applied {
                parent,
                slot,
                spent,
            } = applied[id].clone();
            let update = build(&ledger, *id, parent, slot, &spent, |state| state);
            if id[0] <= lib[0] {
                ledger.commit_immutable_update(update).unwrap();
            } else {
                ledger.commit_update(update).unwrap();
            }
        }
        assert_eq!(discard_lost(&ledger), 1);
        assert!(ledger.state(&lost).is_none());
        for id in path.iter().chain([&base]) {
            check_set(
                &format!("block {} after the restart", id[0]),
                ledger
                    .state(id)
                    .unwrap()
                    .cryptarchia_ledger
                    .note_sets
                    .get(LEDGER_SET)
                    .unwrap(),
                &oracles[id][&LEDGER_SET],
                &PROBES,
            );
        }
    }

    #[test]
    fn test_a_store_without_lib_state_restores_nothing() {
        let store = ErasedKv::into_dyn(MemKv::new());
        let config = config();
        let state = LedgerState::from_notes([], &config, &genesis_parameters())
            .with_nullifier_store(&store)
            .unwrap();
        let eras = Arc::new(single_era(config));
        assert!(
            Ledger::<Id>::restore::<u8>(&store, Arc::clone(&eras))
                .unwrap()
                .is_none()
        );
        // a ledger created without LIB state writes none
        let ledger = Ledger::new(GENESIS, state, Arc::clone(&eras)).unwrap();
        assert!(
            Ledger::<Id>::restore::<u8>(ledger.storage.store(), eras)
                .unwrap()
                .is_none()
        );
        assert_ne!(store.scan_prefix(b"").unwrap(), vec![]);
        NullifierStorage::clear(&store).unwrap();
        assert_eq!(store.scan_prefix(b"").unwrap(), vec![]);
    }

    #[test]
    fn test_retention_floors_take_the_shortest_held_tree_of_each_set() {
        let mut chain = Chain::new();
        let b1 = chain.extend(GENESIS, &[10]);
        let b1_sets = chain.state(&b1).note_sets.clone();
        let b2 = chain.extend_with(b1, &[(LEDGER_SET, &[20, 30])], |mut state| {
            state.cryptarchia_ledger.next_epoch_state.note_sets = b1_sets.clone();
            create_channel(channel(2))(state)
        });
        let floors = retention_floors([chain.state(&b2)]);
        // the sentinel only, in the genesis tree its epoch snapshot still holds
        assert_eq!(floors[&LEDGER_SET], 1);
        // a channel set no snapshot holds yet: its only tree, the sentinel
        assert_eq!(floors[&channel_set()], 1);

        let b3 = chain.extend_with(b2, &[], |mut state| {
            state.cryptarchia_ledger.epoch_state.note_sets = b1_sets.clone();
            state
        });
        // the sentinel and 10, in the snapshots of block 1
        assert_eq!(retention_floors([chain.state(&b3)])[&LEDGER_SET], 2);
        // the floor of a set is the shortest tree among every kept state
        assert_eq!(
            retention_floors([chain.state(&b3), chain.state(&b2)])[&LEDGER_SET],
            1
        );
    }

    // The block of slot `slot` in a chain with a block per slot from genesis.
    const fn at_slot(slot: u64) -> Id {
        #[expect(clippy::cast_possible_truncation, reason = "test chains are short")]
        [slot as u8; 32]
    }

    // The leaves of the set `index` of `state` read back from the store, and
    // match its oracle.
    fn check_leaves(name: &str, state: &CryptarchiaLedger, oracle: &Oracle) {
        let leaves = state
            .note_sets
            .get(LEDGER_SET)
            .unwrap()
            .nullifiers()
            .leaves()
            .unwrap();
        let expected: Vec<NullifierLeaf> = (0..oracle.len() as u64)
            .map(|index| *oracle.leaf(index).unwrap())
            .collect();
        assert_eq!(leaves, expected, "leaves of {name}");
    }

    #[test]
    fn test_the_base_trails_the_lib_by_the_uncle_window() {
        // `W = 1` at `f = 1/10`: a window of 10 slots, with a block per slot.
        let mut chain = Chain::with_window(1);
        let mut tip = GENESIS;
        for n in 1..=30 {
            tip = chain.extend(tip, &[n * 10]);
            let lib = chain.engine.lib();
            let lib_slot = u64::from(lib[0]);
            let base = chain.ledger.base();
            // `sl + w = sl(LIB)`: the newest canonical block that far below it
            assert_eq!(base, at_slot(lib_slot.saturating_sub(10)), "LIB {lib_slot}");
            assert!(
                chain
                    .state(&base)
                    .note_sets
                    .get(LEDGER_SET)
                    .unwrap()
                    .nullifiers()
                    .is_finalized()
            );
            // `sl + w = sl(LIB) + 1`: kept above the base
            if lib_slot >= 9 {
                assert!(chain.ledger.state(&at_slot(lib_slot - 9)).is_some());
            }
            // `sl + w = sl(LIB) - 1`: below the base, dropped
            if lib_slot >= 11 {
                assert!(chain.ledger.state(&at_slot(lib_slot - 11)).is_none());
            }
            let saved = LibState::<Id, u8>::from_bytes(
                &NullifierStorage::read_lib_state(&chain.store)
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!((saved.lib, saved.base), (lib, base));
            assert_eq!(saved.base_state, *chain.ledger.state(&base).unwrap());
        }
        assert!(u64::from(chain.ledger.base()[0]) > 10, "the base moved");
        chain.check(&PROBES);
    }

    #[test]
    fn test_a_fork_below_the_lib_reads_its_own_past() {
        const FORK_PROBES: [u64; 10] = [3, 5, 101, 115, 116, 117, 118, 119, 124, 500];
        // A window of 10 slots, with a block per slot.
        let mut chain = Chain::with_window(1);
        let mut tip = GENESIS;
        for n in 1..=20 {
            tip = chain.extend(tip, &[100 + n]);
        }
        let split = at_slot(15);
        assert!(
            chain.engine.lib()[0] > split[0],
            "the split is below the LIB"
        );
        let base = chain.ledger.base();
        assert!(base[0] < split[0], "the split is above the base");
        // On its own past, the fork spends what the canonical chain spent after
        // the split.
        let fork = chain.commit(split, &[(LEDGER_SET, &[116, 117, 3])], |state| state);
        for n in 21..=24 {
            tip = chain.extend(tip, &[100 + n]);
        }
        assert!(chain.ledger.base()[0] > base[0], "the base moved");
        assert!(chain.ledger.base()[0] < split[0]);
        // Applied after the base moved and the garbage was collected.
        let child = chain.commit(fork, &[(LEDGER_SET, &[118, 5])], |state| state);
        for block in [fork, child] {
            let name = format!("fork block {}", block[0]);
            check_set(
                &name,
                chain.state(&block).note_sets.get(LEDGER_SET).unwrap(),
                &chain.oracles[&block][&LEDGER_SET],
                &FORK_PROBES,
            );
            check_leaves(
                &name,
                chain.state(&block),
                &chain.oracles[&block][&LEDGER_SET],
            );
        }
        chain.check(&FORK_PROBES);
    }

    #[test]
    fn test_restart_restores_the_base_and_the_states_above_it() {
        // A window of 10 slots, with a block per slot.
        let mut chain = Chain::with_window(1);
        let mut tip = GENESIS;
        for n in 1..=20 {
            tip = chain.extend(tip, &[100 + n]);
        }
        let (lib, base) = (chain.engine.lib(), chain.ledger.base());
        assert_ne!(base, lib);

        let Restored {
            mut ledger,
            lib: restored_lib,
            info,
        } = chain.restore();
        assert_eq!((restored_lib, info, ledger.base()), (lib, lib[0], base));
        let replay = |ledger: &mut Ledger<Id>, id: Id, immutable: bool| {
            let Applied {
                parent,
                slot,
                spent,
            } = chain.applied[&id].clone();
            let update = build(ledger, id, parent, slot, &spent, |state| state);
            if immutable {
                ledger.commit_immutable_update(update).unwrap();
            } else {
                ledger.commit_update(update).unwrap();
            }
            assert_eq!(
                ledger.state(&id).unwrap().cryptarchia_ledger,
                *chain.state(&id),
                "block {}",
                id[0]
            );
        };
        for id in chain.path(base, lib) {
            replay(&mut ledger, id, true);
        }
        for id in chain.path(lib, tip) {
            replay(&mut ledger, id, false);
        }
        assert_eq!(discard_lost(&ledger), 0);

        // The restored ledger moves its base as the original did.
        chain.ledger = ledger;
        for n in 21..=30 {
            tip = chain.extend(tip, &[100 + n]);
        }
        let lib_slot = u64::from(chain.engine.lib()[0]);
        assert_eq!(chain.ledger.base(), at_slot(lib_slot - 10));
        assert!(chain.ledger.state(&at_slot(lib_slot - 11)).is_none());
        chain.check(&PROBES);
    }
}
