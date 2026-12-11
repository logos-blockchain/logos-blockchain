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
//!   batch: the note sets of the new LIB become the finalized base of the
//!   store, everything the blocks of the pruned stale forks wrote is deleted
//!   from the sets they listed, and the versions of the pruned blocks and of
//!   the LIB are forgotten.
//! - **Garbage collection** ([`NullifierStorage::collect_garbage`]), right
//!   after: the nodes the finalized blocks replaced are deleted once no state
//!   still kept reads them. See [`retention_floors`].
//!
//! A state holds three note sets, each one a version of every nullifier tree:
//! its own, and the snapshots of the current and next epochs taken at the
//! stake distribution freeze. They are all canonical states once their block is
//! final, the snapshots reading the store below its finalized base.
//!
//! A LIB checkpoint and its pending ZK channel records may also be written
//! in the same atomic write. A restart reads them to start from the LIB, so
//! they always match the trees in the DB, whenever the node stops.

use std::{collections::HashMap, sync::Arc};

use lb_binary_codec::bincode::{DeserializeOp as _, SerializeOp as _};
use lb_core::mantle::note_set::{CommittedSets, NoteSetError, NoteSetIndex, NoteSets};
use lb_imt::store::{BlockId, ImtError, Version, VersionRegistry};
use lb_kv_store::{Bytes, DynKvStore, KvStore as _, Prefixed, StoreError, WriteBatch};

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
    /// The blocks of the forks that diverged below the new LIB: everything
    /// they wrote is deleted.
    pub stale: &'a [BlockId],
    /// The canonical blocks below the new LIB: their nodes stay, read by the
    /// LIB and its descendants, and only their versions are forgotten.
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

    /// Makes `lib`, the state of block `lib_id`, the finalized base of the
    /// store, and removes the `pruned` blocks, in one batch. A stale block's
    /// writes are deleted from the note sets it recorded at its commit, so the
    /// states of the stale forks are not needed. Every state kept
    /// afterwards must be `lib`, one of its descendants, or one of their epoch
    /// snapshots: the others read a base that is not theirs.
    ///
    /// Returns the batch doing it all, for the caller to write.
    pub fn prune(
        &self,
        lib_id: BlockId,
        lib: CryptarchiaLedger,
        pruned: &PrunedVersions<'_>,
    ) -> Result<(CryptarchiaLedger, WriteBatch), NoteSetError> {
        let mut batch = WriteBatch::new();
        let lib = finalize_state(lib, lib_id, &mut batch)?;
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
        for block_id in pruned.immutable.iter().chain(std::iter::once(&lib_id)) {
            self.release(*block_id, &mut batch)?;
        }
        Ok((lib, batch))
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

    /// Deletes the nodes the finalized blocks of `lib` replaced that no state
    /// of `kept` reads anymore, `kept` holding `lib` and every state the ledger
    /// keeps.
    pub fn collect_garbage<'a>(
        &self,
        lib: &CryptarchiaLedger,
        kept: impl IntoIterator<Item = &'a CryptarchiaLedger>,
    ) -> Result<(), NoteSetError> {
        let floors = retention_floors(kept);
        let mut batch = WriteBatch::new();
        // Only the sets of the LIB have a finalized base, and so replaced nodes
        // waiting for the collection.
        for (index, _) in lib.note_sets.nullifier_lens() {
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
/// state is a descendant of the LIB or the LIB itself, so the floor is the
/// length of the oldest tree still read: usually the epoch snapshot of the LIB,
/// taken up to an epoch below it, which leader proofs read.
///
/// The floor is computed from every kept state, not from the LIB alone, so
/// that it does not depend on the snapshots of the descendants being at least
/// as long as those of the LIB. A set a state does not hold yet, a channel set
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

/// Connects the note sets of `state`, read from a saved LIB state, to the trees
/// in `store`. The trees of `state` itself must be the base of `store`.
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

pub(super) fn storage_error(error: StoreError) -> NoteSetError {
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
    mod zk_channel_checkpoint;

    use std::{
        io::Error as IoError,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    use lb_core::{
        crypto::ZkHasher,
        events::Events,
        mantle::{
            channel::ChannelState,
            note_set::{CommitmentMmr, NoteSet, note_set_namespace},
            notes::{InputNullifiers, NoteCommitment, NoteNullifier, OutputCommitments},
            ops::channel::{
                ChannelId, MsgId,
                withdraw::{PendingWithdrawal, PendingWithdrawals},
            },
            zk_channel::{
                PendingDeposit,
                test_utils::{create_zk_channel, sample_config},
            },
        },
    };
    use lb_cryptarchia_engine::{Cryptarchia, PrunedBlocks, Slot, State, UncleSlots};
    use lb_groth16::Fr;
    use lb_imt::{
        IndexedMerkleTree, LeafIndex,
        store::{NodeKey, StaleKey},
    };
    use lb_key_management_system_keys::keys::Ed25519Key;
    use lb_kv_store::{ErasedKv, KvEntry, KvStore, MemKv, WriteOp};
    use rpds::QueueSync;
    use serde::{Serialize, Serializer};

    use super::*;
    use crate::{
        Ledger, LedgerState, LibState, Restored,
        cryptarchia::tests::{config, genesis_parameters},
        lib_checkpoint::{CHECKPOINT_KEY, PENDING_PREFIX, PendingChange},
        test_utils::single_era,
        update::BatchVerifiedUpdate,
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
        pending_writes: AtomicUsize,
    }

    impl FailingStore {
        fn new() -> Self {
            Self {
                inner: ErasedKv::into_dyn(MemKv::new()),
                fail_write: AtomicBool::new(false),
                fail_read_after_write: AtomicBool::new(false),
                fail_read: AtomicBool::new(false),
                pending_writes: AtomicUsize::new(0),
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
            let pending_writes = batch
                .ops()
                .iter()
                .filter(|op| {
                    match op {
                        WriteOp::Put(entry) => &entry.key,
                        WriteOp::Delete { key } => key,
                        WriteOp::DeletePrefix { prefix } => prefix,
                    }
                    .starts_with(PENDING_PREFIX)
                })
                .count();
            self.inner.write_batch(batch)?;
            self.pending_writes
                .fetch_add(pending_writes, Ordering::Relaxed);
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
        snapshot_serialization_passes: AtomicUsize,
    }

    // A block on `parent` spending `spent`, applied on the state of `parent` in
    // `ledger` after `amend`.
    fn build(
        ledger: &Ledger<Id>,
        id: Id,
        parent: Id,
        spent: &[(NoteSetIndex, Vec<u64>)],
        amend: impl FnOnce(LedgerState) -> LedgerState,
    ) -> BatchVerifiedUpdate<Id> {
        let mut state = ledger.state(&parent).unwrap().clone();
        state.block_number += 1;
        state.mantle_ledger.pending_zk_changes = QueueSync::new_sync();
        let mut state = amend(state);
        let mut note_sets = state.cryptarchia_ledger.note_sets.clone();
        for (index, nullifiers) in spent {
            note_sets = spend(&note_sets, *index, nullifiers);
        }
        state.cryptarchia_ledger.note_sets = note_sets.end_block(state.block_number, 1024).unwrap();
        BatchVerifiedUpdate {
            id,
            state,
            events: Events::new(),
        }
    }

    impl Chain {
        fn new() -> Self {
            Self::with_store(ErasedKv::into_dyn(MemKv::new()))
        }

        fn with_store(store: DynKvStore) -> Self {
            Self::with_store_and_pending(store, PendingWithdrawals::new())
        }

        fn with_store_and_pending(
            store: DynKvStore,
            pending_withdrawals: PendingWithdrawals,
        ) -> Self {
            Self::with_genesis(store, |mut state| {
                state.cryptarchia_ledger.pending_withdrawals = pending_withdrawals;
                state
            })
        }

        fn with_genesis(store: DynKvStore, amend: impl FnOnce(LedgerState) -> LedgerState) -> Self {
            let config = config();
            // a genesis state is built in memory, then moved to the store
            let state = amend(LedgerState::from_notes([], &config, &genesis_parameters()));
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

        // Drives consensus to a chosen checkpoint without writing it.
        fn advance_to_lib(&mut self, mut parent: Id, target: Id) -> (Id, PrunedBlocks<Id>) {
            let mut pruned = PrunedBlocks::new();
            let mut tip = target;
            for _ in 0..32 {
                let (newly_pruned, _) = self
                    .engine
                    .receive_block(
                        tip,
                        parent,
                        Slot::from(u64::from(tip[0])),
                        UncleSlots::default(),
                    )
                    .unwrap();
                pruned.extend(&newly_pruned);
                if self.engine.lib() == target {
                    return (tip, pruned);
                }
                parent = tip;
                tip = self.commit(tip, &[], |state| state);
            }
            panic!("LIB failed to advance to {target:?}");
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
            let slot = Slot::from(u64::from(id[0]));
            let (pruned, _) = self
                .engine
                .receive_block(id, parent, slot, UncleSlots::default())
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
            self.next += 1;
            let spent: Vec<(NoteSetIndex, Vec<u64>)> = spent
                .iter()
                .map(|(index, nullifiers)| (*index, nullifiers.to_vec()))
                .collect();
            let update = build(&self.ledger, id, parent, &spent, amend);
            self.ledger.commit_update(update).unwrap();
            let mut oracles = self.oracles[&parent].clone();
            for (index, nullifiers) in &spent {
                let oracle = oracles.entry(*index).or_default();
                *oracle = insert_all(oracle, nullifiers);
            }
            self.oracles.insert(id, oracles);
            self.applied.insert(id, Applied { parent, spent });
            id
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

    fn pending_id(index: u64) -> [u8; 32] {
        let mut id = [0; 32];
        // Use the reverse of posting order to catch ordering by op ID.
        id[..8].copy_from_slice(&(!index).to_be_bytes());
        id
    }

    fn pending_deposit(index: u64) -> PendingDeposit {
        PendingDeposit {
            value: index,
            intent: fr(index * 3),
        }
    }

    fn pending_inscription(index: u64) -> ([u8; 32], Slot) {
        (pending_id(index), Slot::from(index / 2))
    }

    fn add_pending(index: u64) -> [PendingChange; 2] {
        [
            PendingChange::Deposit(channel(3), pending_id(index), Some(pending_deposit(index))),
            PendingChange::Inscription(channel(3), Some(pending_inscription(index))),
        ]
    }

    // Injects a block's resulting channel state and its journal together.
    fn edit_zk_pending(
        mut state: LedgerState,
        changes: impl IntoIterator<Item = PendingChange>,
    ) -> LedgerState {
        let mut channels = state.mantle_ledger.channels().clone();
        let Some(ChannelState::ZkChannel(data)) = channels.channels.get_mut(&channel(3)) else {
            panic!("missing ZK channel");
        };
        for change in changes {
            match &change {
                PendingChange::Deposit(_, id, Some(deposit)) => {
                    data.zk_state.deposits.insert_mut(*id, *deposit);
                }
                PendingChange::Deposit(_, id, None) => {
                    assert!(data.zk_state.deposits.remove_mut(id));
                }
                PendingChange::Inscription(_, Some(inscription)) => {
                    data.zk_state.unproven.enqueue_mut(*inscription);
                }
                PendingChange::Inscription(_, None) => {
                    assert!(data.zk_state.unproven.dequeue_mut());
                }
            }
            state.mantle_ledger.pending_zk_changes.enqueue_mut(change);
        }
        state.mantle_ledger = state.mantle_ledger.update_channels(channels);
        state
    }

    fn with_zk_pending(mut state: LedgerState, backlog: u64) -> LedgerState {
        let keys = Ed25519Key::from_bytes(&[3; 32]).public_key().into();
        let (channels, note_sets) = create_zk_channel(
            state.mantle_ledger.channels().clone(),
            state.latest_note_sets().clone(),
            channel(3),
            MsgId::root(),
            &sample_config(keys),
        );
        state.cryptarchia_ledger = state
            .cryptarchia_ledger
            .with_genesis_note_sets(note_sets.end_block(0, config().root_window).unwrap());
        state.mantle_ledger = state.mantle_ledger.update_channels(channels);
        edit_zk_pending(state, (1..=backlog).flat_map(add_pending))
    }

    fn assert_zk_pending(
        chain: &Chain,
        lib: Id,
        deposits: impl IntoIterator<Item = u64>,
        inscriptions: impl IntoIterator<Item = u64>,
    ) {
        let restored = chain.restore();
        assert_eq!(restored.lib, lib);
        assert_eq!(restored.info, lib[0]);
        assert_zk_pending_records(
            restored.ledger.state(&lib).unwrap(),
            deposits
                .into_iter()
                .map(|i| (pending_id(i), pending_deposit(i))),
            inscriptions.into_iter().map(pending_inscription),
        );
    }

    fn assert_zk_pending_records(
        state: &LedgerState,
        deposits: impl IntoIterator<Item = (Id, PendingDeposit)>,
        inscriptions: impl IntoIterator<Item = (Id, Slot)>,
    ) {
        let data = &state
            .mantle_ledger
            .channels()
            .zk_channel_data(channel(3))
            .unwrap()
            .zk_state;
        let deposits = deposits.into_iter().collect::<HashMap<_, _>>();
        assert_eq!(data.deposits.size(), deposits.len());
        for (id, deposit) in deposits {
            assert_eq!(data.deposits.get(&id), Some(&deposit));
        }
        let mut unproven = data.unproven.clone();
        for inscription in inscriptions {
            assert_eq!(unproven.peek(), Some(&inscription));
            unproven = unproven.dequeue().unwrap();
        }
        assert!(unproven.is_empty());
    }

    #[test]
    fn zk_channel_checkpoint_bytes_stay_constant_for_an_unchanged_backlog() {
        let checkpoint_size = |backlog| {
            let backing = Arc::new(FailingStore::new());
            let store = ErasedKv::into_dyn(Arc::clone(&backing));
            let mut chain = Chain::with_genesis(store, |state| with_zk_pending(state, backlog));
            let writes = backing.pending_writes.load(Ordering::Relaxed);
            assert_eq!(writes, 2 * backlog as usize + 2);
            chain.ledger = chain.restore().ledger;
            let lib = chain.commit(GENESIS, &[], |state| state);
            let (_, pruned) = chain.advance_to_lib(GENESIS, lib);
            chain
                .ledger
                .prune_with_lib_state(lib, &pruned, &lib[0])
                .unwrap();
            assert_eq!(backing.pending_writes.load(Ordering::Relaxed), writes);
            assert_zk_pending(&chain, lib, 1..=backlog, 1..=backlog);
            chain.store.get(CHECKPOINT_KEY).unwrap().unwrap().len()
        };
        assert_eq!(checkpoint_size(1), checkpoint_size(1024));
    }

    #[test]
    fn zk_channel_checkpoint_restores_a_drained_inscription_queue() {
        let store = ErasedKv::into_dyn(MemKv::new());
        let mut chain = Chain::with_genesis(store, |state| with_zk_pending(state, 1));
        let lib = chain.commit(GENESIS, &[], |state| {
            edit_zk_pending(state, [PendingChange::Inscription(channel(3), None)])
        });
        let (_, pruned) = chain.advance_to_lib(GENESIS, lib);
        chain
            .ledger
            .prune_with_lib_state(lib, &pruned, &lib[0])
            .unwrap();
        assert_zk_pending(&chain, lib, [1], []);
    }

    #[test]
    fn zk_channel_checkpoint_restores_fifo_and_retries_at_a_newer_lib() {
        let backing = Arc::new(FailingStore::new());
        let store = ErasedKv::into_dyn(Arc::clone(&backing));
        let mut chain = Chain::with_genesis(store, |state| with_zk_pending(state, 3));
        let added = chain.commit(GENESIS, &[], |state| {
            edit_zk_pending(state, (4..=5).flat_map(add_pending))
        });
        let (tip, pruned) = chain.advance_to_lib(GENESIS, added);
        chain
            .ledger
            .prune_with_lib_state(added, &pruned, &added[0])
            .unwrap();
        assert_zk_pending(&chain, added, 1..=5, 1..=5);

        let consumed = chain.commit(tip, &[], |state| {
            edit_zk_pending(
                state,
                [
                    PendingChange::Deposit(channel(3), pending_id(2), None),
                    PendingChange::Deposit(channel(3), pending_id(4), None),
                    PendingChange::Inscription(channel(3), None),
                ],
            )
        });
        let (tip, pruned) = chain.advance_to_lib(tip, consumed);
        let writes = backing.pending_writes.load(Ordering::Relaxed);
        backing.fail_next_write();
        assert!(
            chain
                .ledger
                .prune_with_lib_state(consumed, &pruned, &consumed[0])
                .is_err()
        );
        assert_eq!(backing.pending_writes.load(Ordering::Relaxed), writes);
        assert_zk_pending(&chain, added, 1..=5, 1..=5);

        chain.ledger = chain.ledger.clone();
        let newer = chain.commit(tip, &[], |state| {
            edit_zk_pending(
                state,
                add_pending(6)
                    .into_iter()
                    .chain([PendingChange::Inscription(channel(3), None)]),
            )
        });
        let (_, pruned) = chain.advance_to_lib(tip, newer);
        chain
            .ledger
            .prune_with_lib_state(newer, &pruned, &newer[0])
            .unwrap();
        assert_eq!(backing.pending_writes.load(Ordering::Relaxed) - writes, 7);
        assert_zk_pending(&chain, newer, [1, 3, 5, 6], 3..=6);
    }

    #[test]
    fn zk_channel_checkpoint_initializes_on_a_fresh_store() {
        let store = ErasedKv::into_dyn(MemKv::new());
        assert!(
            Ledger::<Id>::restore::<u8>(&store, Arc::new(single_era(config())))
                .unwrap()
                .is_none()
        );
        let chain = Chain::with_genesis(store, |state| with_zk_pending(state, 3));
        assert!(chain.store.get(CHECKPOINT_KEY).unwrap().is_some());
        assert_zk_pending(&chain, GENESIS, 1..=3, 1..=3);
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
        assert_ne!(chain.engine.lib(), GENESIS, "the LIB advanced");
        assert!(
            chain.ledger.state(&GENESIS).is_none(),
            "below the LIB is pruned"
        );
        let lib = chain.state(&chain.engine.lib());
        assert!(
            lib.note_sets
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

        let persisted_bytes = chain
            .store
            .get(CHECKPOINT_KEY)
            .unwrap()
            .expect("the finalized LIB snapshot is persisted");
        let persisted = LibState::<Id, u8>::from_bytes(&persisted_bytes).unwrap();
        assert_eq!(persisted.lib, lib);
        assert_eq!(
            persisted
                .state
                .cryptarchia_ledger
                .pending_withdrawals
                .iter()
                .map(|withdrawal| withdrawal.outputs.as_slice()[0])
                .collect::<Vec<_>>(),
            expected_outputs,
            "the serialized backlog retains posting order"
        );

        let expected_snapshot = LibState {
            lib,
            state: chain.ledger.state(&lib).unwrap().clone(),
            info: lib[0],
        };
        assert_eq!(
            persisted_bytes,
            expected_snapshot.to_bytes().unwrap(),
            "the benchmark LibState format must match the actual persisted snapshot"
        );

        let restored = chain.restore();
        assert_eq!(restored.lib, lib);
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
            "the snapshot is below the LIB"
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
        while chain.ledger.state(&right).is_some() {
            let nullifier = u64::from(tip[0]) + 10;
            tip = chain.extend_with(tip, &[(channel_set(), &[nullifier])], |state| state);
        }
        assert_eq!(chain.written(channel_set(), right_version), 0);
        chain.check(&[1, 4, 6, 9, 12, 15]);
        assert!(
            chain
                .state(&chain.engine.lib())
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
        assert_ne!(lib, GENESIS);
        let Restored {
            ledger,
            lib: restored_lib,
            info,
        } = chain.restore();
        assert_eq!((restored_lib, info), (lib, lib[0]));
        let state = &ledger.state(&lib).unwrap().cryptarchia_ledger;
        let oracle = &chain.oracles[&lib][&LEDGER_SET];
        check_set(
            "restored",
            state.note_sets.get(LEDGER_SET).unwrap(),
            oracle,
            &PROBES,
        );
        assert_eq!(*state, *chain.state(&lib));
    }

    #[test]
    fn test_a_decoded_state_reads_nothing_until_attached() {
        let mut chain = Chain::new();
        let mut tip = GENESIS;
        for nullifiers in [[3, 9], [1, 7], [5, 2]] {
            tip = chain.extend(tip, &nullifiers);
        }
        let lib = chain.engine.lib();
        let saved = chain.ledger.state(&lib).unwrap().to_bytes().unwrap();
        let decoded = LedgerState::from_bytes(&saved).unwrap();
        let set = decoded.latest_note_sets().get(LEDGER_SET).unwrap();
        assert!(matches!(
            set.contains_nullifier(&NoteNullifier(fr(3))),
            Err(NoteSetError::Imt(ImtError::Storage(_)))
        ));
        let attached = attach_state(decoded.cryptarchia_ledger, &chain.dyn_store()).unwrap();
        assert_eq!(attached, *chain.state(&lib));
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

        let Restored { mut ledger, .. } = chain.restore();
        for id in chain.path(lib, tip) {
            let version = chain.version(id);
            let Applied { parent, spent } = chain.applied[&id].clone();
            let update = build(&ledger, id, parent, &spent, |state| state);
            ledger.commit_update(update).unwrap();
            assert_eq!(chain.version(id), version, "the version is reused");
            assert_eq!(
                ledger.state(&id).unwrap().cryptarchia_ledger,
                *chain.state(&id)
            );
        }
        assert_eq!(ledger.discard_lost_blocks().unwrap(), 1);
        assert_eq!(chain.written(LEDGER_SET, lost_version), 0);
        assert_eq!(ledger.discard_lost_blocks().unwrap(), 0);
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
                .receive_block(id, tip, Slot::from(n), UncleSlots::default())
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
        for id in chain.path(lib, tip) {
            let Applied { parent, spent } = chain.applied[&id].clone();
            ledger
                .commit_update(build(&ledger, id, parent, &spent, |state| state))
                .unwrap();
        }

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
        let discarded = ledger.discard_lost_blocks().unwrap();
        check(&ledger);
        assert_eq!(discarded, 1);
        assert_eq!(chain.written(LEDGER_SET, lost_version), 0);
        assert_eq!(ledger.discard_lost_blocks().unwrap(), 0);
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
            .receive_block(
                tip,
                parent,
                Slot::from(u64::from(tip[0])),
                UncleSlots::default(),
            )
            .unwrap();
        assert!(pruned.stale_blocks().any(|block| *block == fork));
        let lib = chain.engine.lib();
        let saved_lib = chain.store.get(CHECKPOINT_KEY).unwrap();

        failing.fail_next_write();
        assert!(
            chain
                .ledger
                .prune_with_lib_state(lib, &pruned, &lib[0])
                .is_err()
        );
        assert_eq!(chain.store.get(CHECKPOINT_KEY).unwrap(), saved_lib);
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
            .receive_block(
                tip,
                parent,
                Slot::from(u64::from(tip[0])),
                UncleSlots::default(),
            )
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
        for id in chain.path(lib, tip) {
            let Applied { parent, spent } = chain.applied[&id].clone();
            ledger
                .commit_update(build(&ledger, id, parent, &spent, |state| state))
                .unwrap();
        }
        assert_eq!(ledger.discard_lost_blocks().unwrap(), 0);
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
            let base = heights[&chain.engine.lib()];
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
        assert_ne!(chain.engine.lib(), GENESIS);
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
            .receive_block(
                tip,
                parent,
                Slot::from(u64::from(tip[0])),
                UncleSlots::default(),
            )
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
        assert_eq!(restored_lib, lib);
        assert_eq!(
            chain.ledger.storage.versions.lookup(BlockId(lib)).unwrap(),
            None
        );
        for id in chain.path(lib, tip) {
            let Applied { parent, spent } = chain.applied[&id].clone();
            ledger
                .commit_update(build(&ledger, id, parent, &spent, |state| state))
                .unwrap();
        }
        assert_eq!(ledger.discard_lost_blocks().unwrap(), 0);
        check_set(
            "finalized despite collection error",
            ledger
                .state(&lib)
                .unwrap()
                .latest_note_sets()
                .get(LEDGER_SET)
                .unwrap(),
            &chain.oracles[&lib][&LEDGER_SET],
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
        let path = chain.path(lib, tip);
        let (applied, oracles) = (chain.applied.clone(), chain.oracles.clone());
        // a state holds its store: its encoding is kept instead
        let lib_state = chain.state(&lib).to_bytes().unwrap();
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
        assert_eq!((restored_lib, info), (lib, lib[0]));
        assert_eq!(
            ledger
                .state(&lib)
                .unwrap()
                .cryptarchia_ledger
                .to_bytes()
                .unwrap(),
            lib_state
        );
        for id in &path {
            let Applied { parent, spent } = applied[id].clone();
            ledger
                .commit_update(build(&ledger, *id, parent, &spent, |state| state))
                .unwrap();
        }
        assert_eq!(ledger.discard_lost_blocks().unwrap(), 1);
        assert!(ledger.state(&lost).is_none());
        for id in path.iter().chain([&lib]) {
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
}
