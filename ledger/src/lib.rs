pub mod block_rewards;
pub mod config;
// The ledger is split into two modules:
// - `cryptarchia`: the base functionalities needed by the Cryptarchia consensus
//   algorithm, including a minimal UTxO model.
// - `mantle_ops`: our extensions in the form of Mantle operations, e.g. SDP.
pub mod cryptarchia;
mod gas_and_fees;
mod intent;
mod lib_checkpoint;
pub mod mantle;
pub mod nullifier_storage;
mod update;

#[cfg(test)]
mod test_utils;

use std::{hash::Hash, mem::replace, sync::Arc};

pub use config::Config;
pub use cryptarchia::EpochState;
use cryptarchia::LedgerState as CryptarchiaLedger;
pub use gas_and_fees::GasAndFees;
pub use intent::{Intent, IntentStatus};
use lb_binary_codec::bincode::{DeserializeOp as _, SerializeOp as _};
#[cfg(any(test, feature = "test-utils"))]
use lb_core::mantle::ops::channel::withdraw::PendingWithdrawals;
use lb_core::{
    block::BlockNumber,
    crypto::Hash as BlockHash,
    era::ForkDigest,
    events::{BlockEvent, Events, HeaderEvent, TxEvent, TxEventPayload},
    mantle::{
        GenesisParameters, Value, VerificationError,
        batch::DeferredProofs,
        channel::Channels,
        gas::{Gas, GasCost, GasOverflow, GasProfile},
        ledger::verification_mode::StandardMode,
        note_set::{NoteSetError, NoteSets, TxNoteState},
        notes::{self, NoteCommitment},
        ops::{
            OpRef, SignedOp,
            channel::{deposit::DepositExecutionContext, withdraw::WithdrawExecutionContext},
            pow::ClaimPoWRewardExecutionContext,
            sdp::{SDPActiveOp, SDPDeclareOp},
        },
        traits::{GenesisTx, PreverifiedMantleTransaction, StorageSize, genesis::GenesisOps},
        transactions::{
            GasPrices,
            hash::TxHash,
            states::Verified,
            thresholds::TxGasState,
            tx_list::ops::{OpsContext, OpsGasContext},
        },
    },
    proofs::leader_proof::LeaderPublic,
};
use lb_cryptarchia_engine::{Epoch, PrunedBlocks, Slot, UncleSlots};
use lb_groth16::Fr;
use lb_imt::store::BlockId;
use lb_kv_store::{Bytes, DynKvStore, KvStore as _, WriteBatch};
use lb_log_targets::{diagnostic::BLEND_REACHABILITY, ledger};
use lib_checkpoint::{
    CHECKPOINT_KEY, apply_pending_changes, restore_pending_records, seed_pending_records,
    without_pending_records,
};
use mantle::LedgerState as MantleLedger;
use nullifier_storage::{
    NullifierStorage, PrunedVersions, attach_state, move_state, storage_error,
};
use rpds::{HashTrieMapSync, HashTrieSetSync, QueueSync};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;

use crate::{
    block_rewards::BlockRewardsError,
    config::{EraScheduledConfig, ExecutionMarketConfig, config_for_slot},
    mantle::{helpers::MantleOperationVerificationHelper, pow::PowState, sdp::SdpLedger},
    update::{BatchVerifiedUpdate, PreparedUpdate},
};

const LOG_TARGET: &str = ledger::ROOT;

// While individual notes are constrained to be `u64`, intermediate calculations
// may overflow, so we use `i128` to avoid that and to easily represent negative
// balances which may arise in special circumstances (e.g. rewards calculation).
pub type Balance = i128;

// What applying one transaction yields: the new state, the transaction balance,
// the execution gas its operations consumed, the events and the deferred
// proofs.
#[cfg(test)]
type AppliedTxOutcome = (LedgerState, Balance, Gas, Vec<TxEvent>, DeferredProofs);
type CountedTxOutcome = (
    LedgerState,
    Balance,
    Gas,
    usize,
    Vec<TxEvent>,
    DeferredProofs,
);

// The Execution Gas of the Operations of a transaction, priced as they are
// admitted and held to the gas a transaction can have.
struct OperationsGas {
    profile: GasProfile,
    limit: Gas,
    // The gas of the Operations admitted, without their root extensions.
    operations: Gas,
    // The state the Operations are priced against, moved by those admitted.
    state: TxGasState<Channels>,
}

impl OperationsGas {
    // The Operations are priced against the channels as the transaction found
    // them.
    fn new(profile: GasProfile, limit: Gas, channels: Channels) -> Self {
        Self {
            profile,
            limit,
            operations: Gas::new(0),
            state: TxGasState::new(channels),
        }
    }

    // Prices `operation` against the state the Operations before moved, and
    // admits it only if the transaction has the gas for it and for the root
    // extensions so far, its own with them: verifying it extends the roots its
    // proofs name over the commitments buffered so far, work that must be paid
    // for before it is done.
    fn admit<Id>(&mut self, operation: OpRef<'_>) -> Result<(), LedgerError<Id>> {
        self.operations = self
            .operations
            .checked_add(operation.execution_gas(&self.profile, &self.state)?)?;
        self.state.apply(operation);
        let gas = self.total()?;
        if gas > self.limit {
            return Err(LedgerError::TooMuchTransactionExecutionGas {
                gas,
                limit: self.limit,
            });
        }
        Ok(())
    }

    // The gas of the Operations admitted, with the root extensions their proofs
    // share paid once.
    fn total(&self) -> Result<Gas, GasOverflow> {
        self.operations
            .checked_add(self.state.root_extensions_gas(&self.profile)?)
    }

    fn changed_note_sets(&self) -> usize {
        self.state.changed_note_sets()
    }
}

// Mantle Validation step 2: the excess of TRANSFER, CHANNEL_DEPOSIT and
// SDP_WITHDRAW adds to a checked uint64 balance.
fn add_excess<Id>(balance: Balance, excess_value: Value) -> Result<Balance, LedgerError<Id>> {
    balance
        .checked_add(Balance::from(excess_value))
        .filter(|sum| *sum <= Balance::from(Value::MAX))
        .ok_or(LedgerError::BalanceOverflow)
}

/// What the published distribution and the `SDP_DECLARE` Operations of a
/// genesis block hold together, unless the reserves exceed its maximum supply.
///
/// It is the maximum supply less the `PoW` reward pool and the rewards reserve
/// the genesis starts with (Mantle Ledger Initialization in the genesis spec).
#[must_use]
pub const fn genesis_stake_supply(
    max_supply: Value,
    pow_reward_pool: Value,
    rewards_reserve: Value,
) -> Option<Value> {
    match max_supply.checked_sub(pow_reward_pool) {
        Some(rest) => rest.checked_sub(rewards_reserve),
        None => None,
    }
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum LedgerError<Id> {
    #[error("Invalid block slot {block:?} for parent slot {parent:?}")]
    InvalidSlot { parent: Slot, block: Slot },
    #[error("Parent block could not be found: {0:?}")]
    ParentNotFound(Id),
    #[error("Invalid leader proof")]
    InvalidProof,
    #[error("Insufficient balance")]
    InsufficientBalance,
    #[error("Applying this transaction would cause a balance overflow")]
    BalanceOverflow,
    #[error("Unbalanced transaction, balance does not match fees")]
    UnbalancedTransaction,
    #[error(transparent)]
    GasOverflow(#[from] GasOverflow),
    #[error("Mantle error: {0}")]
    Mantle(#[from] mantle::Error),
    #[error(
        "The genesis distribution and declarations hold {total}, the maximum supply requires {expected}"
    )]
    GenesisSupplyMismatch { total: Value, expected: Value },
    #[error(
        "The PoW reward pool and the rewards reserve the genesis starts with exceed its maximum supply"
    )]
    GenesisReservesExceedMaxSupply,
    #[error("The first Transfer Operation is missing in genesis tx")]
    MissingTransferGenesis(),
    #[error("Fees don't cover the minimal execution base fee cost")]
    InsufficientExecutionFee,
    #[error("The execution gas of the transaction ({gas:?}) exceeds the block limit ({limit:?})")]
    TooMuchTransactionExecutionGas { gas: Gas, limit: Gas },
    #[error("The execution gas of the block ({gas:?}) exceeds the maximum limit ({limit:?})")]
    TooMuchExecutionGas { gas: Gas, limit: Gas },
    #[error("The block holds more transactions than the {max} its era allows")]
    TooManyTransactions { max: u16 },
    #[error("The block's transactions take {size} bytes, more than the {max} its era allows")]
    TransactionsTooLarge { size: usize, max: u32 },
    #[error("An Operation carries {size} bytes of data, more than the {max} its era allows")]
    OpDataTooLarge { size: usize, max: u32 },
    #[error("Storage fees aren't equal to the storage fee of the current epoch")]
    InvalidStoragePrice,
    #[error("Verification error: {0}")]
    VerificationError(#[from] VerificationError),
    #[error("The era of the block does not accept the fork digest {0} of the transaction")]
    UnacceptedForkDigest(ForkDigest),
    #[error("Note set error: {0}")]
    NoteSet(#[from] NoteSetError),
    #[error(transparent)]
    BlockRewards(#[from] BlockRewardsError),
    #[error("The header carries the reward value {header}, the block computes {computed}")]
    WrongRewardValue { header: Value, computed: Value },
    #[error("The state of the LIB {0:?} could not be found")]
    LibNotFound(Id),
    #[error("The LIB state could not be encoded or decoded: {0}")]
    LibState(String),
}

impl<Id> LedgerError<Id> {
    #[must_use]
    pub const fn is_store_failure(&self) -> bool {
        match self {
            Self::NoteSet(err) => err.is_store_failure(),
            Self::Mantle(err) => err.is_store_failure(),
            Self::VerificationError(err) => err.is_store_failure(),
            Self::InvalidSlot { .. }
            | Self::ParentNotFound(_)
            | Self::InvalidProof
            | Self::InsufficientBalance
            | Self::BalanceOverflow
            | Self::UnbalancedTransaction
            | Self::GasOverflow(_)
            | Self::GenesisSupplyMismatch { .. }
            | Self::GenesisReservesExceedMaxSupply
            | Self::MissingTransferGenesis()
            | Self::InsufficientExecutionFee
            | Self::TooMuchTransactionExecutionGas { .. }
            | Self::TooMuchExecutionGas { .. }
            | Self::TooManyTransactions { .. }
            | Self::TransactionsTooLarge { .. }
            | Self::OpDataTooLarge { .. }
            | Self::InvalidStoragePrice
            | Self::UnacceptedForkDigest(_)
            | Self::BlockRewards(_)
            | Self::WrongRewardValue { .. }
            | Self::LibNotFound(_)
            | Self::LibState(_) => false,
        }
    }
}

fn block_id<Id: Into<BlockHash>>(id: Id) -> BlockId {
    BlockId(id.into())
}

/// The LIB, its ledger state, and what the consensus keeps of the LIB block
/// (`info`), saved in the nullifier DB (`RocksDB`) so that a restarted node can
/// start from the LIB.
///
/// The nullifier trees are kept in the DB, not in [`LedgerState`], and the
/// DB deletes old tree nodes each time the LIB moves. The LIB state is saved
/// together with that move, in one atomic write, so after a restart it always
/// matches the trees in the DB.
///
/// Written by [`Ledger::new_with_lib_state`] and
/// [`Ledger::prune_with_lib_state`], read by [`Ledger::restore`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LibState<Id, Info> {
    pub lib: Id,
    pub state: LedgerState,
    pub info: Info,
}

// Serializes as a [`LibState`] without cloning its fields.
#[derive(Serialize)]
#[serde(rename = "LibState")]
struct LibStateRef<'a, Id, Info> {
    lib: &'a Id,
    state: &'a LedgerState,
    info: &'a Info,
}

fn encode_lib_state<Id: Serialize, Info: Serialize>(
    lib: &Id,
    state: &LedgerState,
    info: &Info,
) -> Result<Bytes, LedgerError<Id>> {
    let state = without_pending_records(state);
    LibStateRef {
        lib,
        state: &state,
        info,
    }
    .to_bytes()
    .map_err(|error| LedgerError::LibState(error.to_string()))
}

/// A ledger rebuilt from the LIB state saved in its DB (see
/// [`Ledger::restore`]).
pub struct Restored<Id: Eq + Hash, Info> {
    pub ledger: Ledger<Id>,
    pub lib: Id,
    pub info: Info,
}

/// The states of the blocks the chain holds: the LIB and the blocks above it.
///
/// The nullifier trees of the states are kept in the nullifier DB, not in
/// memory (see [`nullifier_storage`]): [`Self::commit_update`] writes the trees
/// of each block, and [`Self::prune`] moves the LIB up and deletes the
/// pruned blocks.
#[derive(Clone)]
pub struct Ledger<Id: Eq + Hash> {
    states: HashTrieMapSync<Id, LedgerState>,
    /// The config of every era: each block is applied under the config of the
    /// era of its slot, and each epoch is settled under the config of its era.
    era_schedule: Arc<EraScheduledConfig>,
    storage: NullifierStorage,
    pending_pruning: PendingPruning<Id>,
    // The pending record entries match the finalized base in storage.
    checkpoint_matches_base: bool,
}

// Consensus reports each pruned block once. Keep its storage work until the
// finalization batch succeeds, even if consensus advances the LIB meanwhile.
#[derive(Clone)]
struct PendingPruning<Id: Eq + Hash> {
    stale: HashTrieSetSync<Id>,
    immutable: HashTrieSetSync<Id>,
}

impl<Id: Eq + Hash + Copy> PendingPruning<Id> {
    fn new() -> Self {
        Self {
            stale: HashTrieSetSync::new_sync(),
            immutable: HashTrieSetSync::new_sync(),
        }
    }

    fn is_empty(&self) -> bool {
        self.stale.is_empty() && self.immutable.is_empty()
    }

    fn extend(&mut self, lib: Id, pruned: &PrunedBlocks<Id>) {
        for block in pruned.stale_blocks() {
            self.stale.insert_mut(*block);
        }
        for block in pruned.immutable_blocks().values() {
            self.immutable.insert_mut(*block);
        }
        self.immutable.insert_mut(lib);
    }
}

impl<Id: Eq + Hash + core::fmt::Debug> core::fmt::Debug for Ledger<Id> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ledger")
            .field("states", &self.states)
            .field("era_schedule", &self.era_schedule)
            .finish_non_exhaustive()
    }
}

// The storage is where the states are kept, not what they hold.
impl<Id: Eq + Hash> PartialEq for Ledger<Id> {
    fn eq(&self, other: &Self) -> bool {
        self.states == other.states && self.era_schedule == other.era_schedule
    }
}

impl<Id> Ledger<Id>
where
    Id: Eq + Hash + Copy,
{
    /// A ledger with the state of block `id` as its LIB. The nullifier trees of
    /// the state become the base of the nullifier DB: the trees every later
    /// block builds on.
    pub fn new(
        id: Id,
        state: LedgerState,
        era_schedule: Arc<EraScheduledConfig>,
    ) -> Result<Self, LedgerError<Id>>
    where
        Id: Into<BlockHash>,
    {
        Self::with_lib(id, state, era_schedule, |_, _| Ok(None))
    }

    /// Like [`Self::new`], and also saves the [`LibState`] with `info`, in the
    /// same write as the base.
    pub fn new_with_lib_state<Info: Serialize>(
        id: Id,
        state: LedgerState,
        era_schedule: Arc<EraScheduledConfig>,
        info: &Info,
    ) -> Result<Self, LedgerError<Id>>
    where
        Id: Into<BlockHash> + Serialize,
    {
        Self::with_lib(id, state, era_schedule, |id, state| {
            encode_lib_state(id, state, info).map(Some)
        })
    }

    /// Rebuilds the ledger from the [`LibState`] saved in `store`, with its LIB
    /// as the only block, or returns `None` if `store` has none.
    ///
    /// The caller then applies the blocks above the LIB again with
    /// [`Self::commit_update`], which reuses what they already wrote, and calls
    /// [`Self::discard_lost_blocks`] to delete what other blocks wrote.
    pub fn restore<Info: DeserializeOwned>(
        store: &DynKvStore,
        era_schedule: Arc<EraScheduledConfig>,
    ) -> Result<Option<Restored<Id, Info>>, LedgerError<Id>>
    where
        Id: Into<BlockHash> + DeserializeOwned,
    {
        let Some(bytes) = store.get(CHECKPOINT_KEY).map_err(storage_error)? else {
            return Ok(None);
        };
        let LibState {
            lib,
            mut state,
            info,
        } = LibState::<Id, Info>::from_bytes(&bytes)
            .map_err(|error| LedgerError::LibState(error.to_string()))?;
        restore_pending_records(store, &mut state)?;
        state.cryptarchia_ledger = attach_state(state.cryptarchia_ledger, store)?;
        let mut ledger = Self::with_lib(lib, state, era_schedule, |_, _| Ok(None))?;
        ledger.checkpoint_matches_base = true;
        Ok(Some(Restored { ledger, lib, info }))
    }

    // Creates a ledger with `state` as its LIB, and saves the nullifier trees
    // of `state` in the DB as the base: the trees all later blocks build
    // on.
    //
    // `lib_state_bytes` encodes the [`LibState`] to save in the same atomic
    // write, or returns `None` if it is already saved.
    fn with_lib(
        id: Id,
        mut state: LedgerState,
        era_schedule: Arc<EraScheduledConfig>,
        lib_state_bytes: impl FnOnce(&Id, &LedgerState) -> Result<Option<Bytes>, LedgerError<Id>>,
    ) -> Result<Self, LedgerError<Id>>
    where
        Id: Into<BlockHash>,
    {
        // Record the LIB block among the recently seen blocks, so early
        // `PoW` reward claims can anchor to it. Later blocks are recorded
        // as they are applied in `try_update`.
        let slot = state.slot();
        state
            .mantle_ledger
            .add_seen_block(id.into(), slot, &era_schedule);
        let storage = NullifierStorage::new(Arc::clone(state.latest_note_sets().store()));
        let (base, mut batch) = storage.finalize_base(block_id(id), state.cryptarchia_ledger)?;
        state.cryptarchia_ledger = base;
        let checkpoint = lib_state_bytes(&id, &state)?;
        let checkpoint_matches_base = checkpoint.is_some();
        if let Some(bytes) = checkpoint {
            seed_pending_records(&state, &mut batch)?;
            batch.put(Bytes::from_static(CHECKPOINT_KEY), bytes);
        }
        storage.write(batch)?;
        storage.collect_garbage(
            &state.cryptarchia_ledger,
            std::iter::once(&state.cryptarchia_ledger),
        )?;
        state.mantle_ledger.pending_zk_changes = QueueSync::new_sync();
        Ok(Self {
            states: HashTrieMapSync::new_sync().insert(id, state),
            era_schedule,
            storage,
            pending_pruning: PendingPruning::new(),
            checkpoint_matches_base,
        })
    }

    /// Deletes what the blocks with a version but no state wrote, and forgets
    /// their versions: after a restart and the replay of the blocks above the
    /// LIB, the blocks of forks lost with the stop, or pruned by a pruning
    /// the stop interrupted.
    ///
    /// Returns the number of blocks discarded.
    pub fn discard_lost_blocks(&self) -> Result<usize, LedgerError<Id>>
    where
        Id: Into<BlockHash>,
    {
        let kept: std::collections::HashSet<BlockId> =
            self.states.keys().map(|id| block_id(*id)).collect();
        Ok(self.storage.discard_lost(|block| kept.contains(&block))?)
    }

    /// Prepare to add a new [`LedgerState`] by applying the given header
    /// components and transactions on top of the parent state.
    ///
    /// The header components must come from a header that passed Block Header
    /// Verification, since this does not verify the proof of leadership.
    ///
    /// On success, a new [`LedgerState`] is returned, which can then be
    /// committed by calling [`Self::commit_update`].
    #[expect(clippy::too_many_arguments, reason = "Need all args")]
    pub fn prepare_update<Tx>(
        &self,
        id: Id,
        parent_id: Id,
        slot: Slot,
        proof_entropy: &Fr,
        reward_commitment: NoteCommitment,
        reward_value: Value,
        uncle_slots: &UncleSlots,
        txs: impl Iterator<Item = Tx>,
    ) -> Result<PreparedUpdate<Id>, LedgerError<Id>>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
        Id: Into<BlockHash>,
    {
        let parent_state = self
            .states
            .get(&parent_id)
            .ok_or(LedgerError::ParentNotFound(parent_id))?;

        let (new_state, events, deferred_proofs) = parent_state.clone().try_update(
            id,
            slot,
            proof_entropy,
            reward_commitment,
            reward_value,
            uncle_slots,
            txs,
            &self.era_schedule,
        )?;

        Ok(PreparedUpdate::new(id, new_state, events, deferred_proofs))
    }

    /// Commits a new [`LedgerState`] created by [`Self::prepare_update`]: its
    /// nullifier trees are written in the store before it is kept.
    pub fn commit_update(
        &mut self,
        update: BatchVerifiedUpdate<Id>,
    ) -> Result<Events, LedgerError<Id>>
    where
        Id: Into<BlockHash>,
    {
        let BatchVerifiedUpdate {
            id,
            mut state,
            events,
        } = update;
        state.cryptarchia_ledger = self
            .storage
            .commit(block_id(id), state.cryptarchia_ledger)?;
        self.states.insert_mut(id, state);
        Ok(events)
    }

    pub fn state(&self, id: &Id) -> Option<&LedgerState> {
        self.states.get(id)
    }

    /// The store the nullifier trees of the states are kept in.
    #[must_use]
    pub const fn store(&self) -> &DynKvStore {
        self.storage.store()
    }

    #[must_use]
    pub const fn era_schedule(&self) -> &Arc<EraScheduledConfig> {
        &self.era_schedule
    }

    /// Returns the public inputs that a `PoL` for a block at `slot` with
    /// `parent` must be verified against.
    pub fn leader_public(&self, parent: Id, slot: Slot) -> Result<LeaderPublic, LedgerError<Id>> {
        self.states
            .get(&parent)
            .ok_or(LedgerError::ParentNotFound(parent))?
            .leader_public(slot, &self.era_schedule)
    }

    /// Moves the LIB up to `lib` after the consensus pruned the `pruned`
    /// blocks.
    ///
    /// - The states of the pruned blocks are deleted from memory.
    /// - The tree nodes written by pruned forks are deleted from the DB.
    /// - The trees of `lib` become the base of the DB: the trees all later
    ///   blocks build on.
    /// - Old tree nodes that no remaining state reads are then deleted (see
    ///   [`nullifier_storage::retention_floors`]).
    ///
    /// The pruned blocks must be every block that is not `lib` or one of its
    /// descendants, as [`lb_cryptarchia_engine::Cryptarchia`] prunes them.
    /// Failed pruning work is retried even when no new blocks are pruned.
    ///
    /// Returns the number of states removed.
    pub fn prune(&mut self, lib: Id, pruned: &PrunedBlocks<Id>) -> Result<usize, LedgerError<Id>>
    where
        Id: Into<BlockHash>,
    {
        self.prune_inner(lib, pruned, |_, _| Ok(None))
    }

    /// Like [`Self::prune`], and also saves the [`LibState`] of `lib`
    /// with `info`, in the same write that moves the base to `lib`.
    pub fn prune_with_lib_state<Info: Serialize>(
        &mut self,
        lib: Id,
        pruned: &PrunedBlocks<Id>,
        info: &Info,
    ) -> Result<usize, LedgerError<Id>>
    where
        Id: Into<BlockHash> + Serialize,
    {
        self.prune_inner(lib, pruned, |lib, state| {
            encode_lib_state(lib, state, info).map(Some)
        })
    }

    fn prune_inner(
        &mut self,
        lib: Id,
        pruned: &PrunedBlocks<Id>,
        lib_state_bytes: impl FnOnce(&Id, &LedgerState) -> Result<Option<Bytes>, LedgerError<Id>>,
    ) -> Result<usize, LedgerError<Id>>
    where
        Id: Into<BlockHash>,
    {
        if pruned.is_empty() && self.pending_pruning.is_empty() {
            return Ok(0);
        }
        self.pending_pruning.extend(lib, pruned);
        let lib_state = self
            .states
            .get(&lib)
            .ok_or(LedgerError::LibNotFound(lib))?
            .clone();
        let stale: Vec<BlockId> = self
            .pending_pruning
            .stale
            .iter()
            .copied()
            .map(block_id)
            .collect();
        let immutable: Vec<BlockId> = self
            .pending_pruning
            .immutable
            .iter()
            .copied()
            .filter(|block| *block != lib)
            .map(block_id)
            .collect();
        let (lib_ledger, mut batch) = self.storage.prune(
            block_id(lib),
            lib_state.cryptarchia_ledger.clone(),
            &PrunedVersions {
                stale: &stale,
                immutable: &immutable,
            },
        )?;
        let mut lib_state = LedgerState {
            cryptarchia_ledger: lib_ledger,
            ..lib_state
        };
        let checkpoint = lib_state_bytes(&lib, &lib_state)?;
        let wrote_checkpoint = checkpoint.is_some();
        if let Some(bytes) = checkpoint {
            self.stage_checkpoint_records(&lib_state, &mut batch)?;
            batch.put(Bytes::from_static(CHECKPOINT_KEY), bytes);
        }
        self.storage.write(batch)?;

        // Registry releases and the LIB state have committed. Later rebase or
        // GC failures must not leave this completed work pending.
        self.checkpoint_matches_base = wrote_checkpoint;
        lib_state.mantle_ledger.pending_zk_changes = QueueSync::new_sync();
        let completed = replace(&mut self.pending_pruning, PendingPruning::new());
        let mut removed = 0usize;
        for block in completed.stale.iter().chain(completed.immutable.iter()) {
            if *block != lib && self.states.remove_mut(block) {
                removed = removed.saturating_add(1);
            }
        }
        // The kept states are left as they are: each dropped what the base
        // held when its block was committed, and holds its blocks since.
        self.states.insert_mut(lib, lib_state);

        let lib_ledger = &self
            .states
            .get(&lib)
            .expect("the LIB state was just kept")
            .cryptarchia_ledger;
        self.storage.collect_garbage(
            lib_ledger,
            self.states.values().map(|state| &state.cryptarchia_ledger),
        )?;
        Ok(removed)
    }

    fn stage_checkpoint_records(
        &self,
        lib_state: &LedgerState,
        batch: &mut WriteBatch,
    ) -> Result<(), LedgerError<Id>> {
        if !self.checkpoint_matches_base {
            return seed_pending_records(lib_state, batch);
        }

        // This includes canonical blocks retained after a failed write. The
        // previous saved LIB has an empty journal.
        let mut changed: Vec<_> = self
            .pending_pruning
            .immutable
            .iter()
            .filter_map(|id| self.states.get(id))
            .filter(|state| !state.mantle_ledger.pending_zk_changes.is_empty())
            .collect();
        changed.sort_unstable_by_key(|state| state.block_number);
        let changes = changed
            .into_iter()
            .flat_map(|state| &state.mantle_ledger.pending_zk_changes);
        apply_pending_changes(self.storage.store(), changes, batch)
    }
}

/// A ledger state
///
/// NOTE: Most collection fields in this struct should use `rpds`
/// since we keep a copy of this state for each block.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct LedgerState {
    block_number: BlockNumber,
    cryptarchia_ledger: CryptarchiaLedger,
    mantle_ledger: MantleLedger,
}

impl LedgerState {
    #[expect(clippy::too_many_arguments, reason = "Need all args")]
    fn try_update<Tx, Id>(
        self,
        block_id: Id,
        slot: Slot,
        proof_entropy: &Fr,
        reward_commitment: NoteCommitment,
        reward_value: Value,
        uncle_slots: &UncleSlots,
        txs: impl Iterator<Item = Tx>,
        eras: &EraScheduledConfig,
    ) -> Result<(Self, Events, DeferredProofs), LedgerError<Id>>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
        Id: Into<BlockHash>,
    {
        let (mut state, header_events) =
            self.try_apply_header(slot, proof_entropy, uncle_slots, eras)?;
        // Record the applied block among the recently seen blocks `PoW`
        // claims may anchor to. This is the canonical apply path, where the
        // block's id is known — unlike a proposer's direct
        // `try_apply_header` call for a block still being built.
        let block_hash: BlockHash = block_id.into();
        state.mantle_ledger.add_seen_block(block_hash, slot, eras);
        // Count the block's transactions into the epoch totals the Blend `PoW`
        // difficulty is retargeted from, for the same reason as above: only a
        // block that is actually applied, contents included, belongs in the
        // epoch's average.
        let mut txs_in_block = 0u64;
        let (mut state, tx_events, block_events, deferred_proofs) = state
            .try_apply_block_contents(
                eras,
                reward_commitment,
                reward_value,
                txs.inspect(|_| txs_in_block = txs_in_block.saturating_add(1)),
            )?;
        state.mantle_ledger.pow.record_block_txs(txs_in_block);
        state.update_pow_reward_difficulty(
            // count all claimed rewards
            tx_events
                .iter()
                .filter(|TxEvent { payload, .. }| {
                    matches!(payload, TxEventPayload::PoWRewardClaimed { .. })
                })
                .count() as u64,
            config_for_slot(eras, slot),
        );
        let events = header_events
            .into_iter()
            .map(Into::into)
            .chain(tx_events.into_iter().map(Into::into))
            .chain(block_events.into_iter().map(Into::into))
            .collect::<Events>();
        Ok((state, events, deferred_proofs))
    }

    /// Apply header-related changed to the ledger state. These include
    /// leadership and in general any changes that not related to
    /// transactions that should be applied before that.
    ///
    /// Returns any [`HeaderEvent`]s emitted while processing the header.
    pub fn try_apply_header<Id>(
        self,
        slot: Slot,
        proof_entropy: &Fr,
        uncle_slots: &UncleSlots,
        eras: &EraScheduledConfig,
    ) -> Result<(Self, Vec<HeaderEvent>), LedgerError<Id>> {
        self.apply_header_with(slot, eras, |cryptarchia_ledger, sdp, pow| {
            cryptarchia_ledger.try_apply_header::<Id>(
                slot,
                proof_entropy,
                uncle_slots,
                sdp,
                pow,
                eras,
            )
        })
    }

    /// Applies the header of a block being proposed at `slot`, before its
    /// proof exists, to select the transactions of the block against: the
    /// header of [`Self::try_apply_header`] without the proof, so neither
    /// verifying it nor folding its entropy into the epoch nonce. The proposed
    /// block is applied with its proof once built.
    pub fn try_apply_proposal_header<Id>(
        self,
        slot: Slot,
        uncle_slots: &UncleSlots,
        eras: &EraScheduledConfig,
    ) -> Result<(Self, Vec<HeaderEvent>), LedgerError<Id>> {
        self.apply_header_with(slot, eras, |cryptarchia_ledger, sdp, pow| {
            cryptarchia_ledger.try_apply_proposal_header::<Id>(slot, uncle_slots, sdp, pow, eras)
        })
    }

    // The header at `slot`, its leadership step taken by `apply_leadership`.
    fn apply_header_with<Id>(
        self,
        slot: Slot,
        eras: &EraScheduledConfig,
        apply_leadership: impl FnOnce(
            CryptarchiaLedger,
            &SdpLedger,
            &PowState,
        ) -> Result<CryptarchiaLedger, LedgerError<Id>>,
    ) -> Result<(Self, Vec<HeaderEvent>), LedgerError<Id>> {
        let last_epoch_state = self.cryptarchia_ledger.epoch_state().clone();
        // TODO: threading SDP here because EpochState is currently embedded in
        // CryptarchiaLedger.
        // In the future, we will pull EpochState up into LedgerState.
        let mut cryptarchia_ledger = apply_leadership(
            self.cryptarchia_ledger,
            &self.mantle_ledger.sdp,
            &self.mantle_ledger.pow,
        )?;
        let (mantle_ledger, effect) = self.mantle_ledger.try_apply_header(
            &last_epoch_state,
            cryptarchia_ledger.epoch_state(),
            eras,
        )?;

        if last_epoch_state.epoch() < cryptarchia_ledger.epoch_state().epoch() {
            cryptarchia_ledger =
                cryptarchia_ledger.pay_service_rewards::<Id>(&effect.reward_notes)?;
        }

        // Block Execution step 2: the channel and SDP withdrawals due at this
        // slot, before the transactions.
        let (cryptarchia_ledger, released) = cryptarchia_ledger.release_withdrawals(slot)?;
        let mut events = effect.events;
        events.extend(
            released
                .into_iter()
                .map(|withdrawal| HeaderEvent::WithdrawalReleased {
                    note_set: withdrawal.note_set_index,
                    inputs: withdrawal.inputs,
                    outputs: withdrawal.outputs,
                }),
        );

        Ok((
            Self {
                block_number: self
                    .block_number
                    .checked_add(1)
                    .expect("Logos blockchain lived long and prospered"),
                cryptarchia_ledger,
                mantle_ledger,
            },
            events,
        ))
    }

    /// Returns the public inputs that a `PoL` for a block at `slot` must be
    /// verified against.
    pub fn leader_public<Id>(
        &self,
        slot: Slot,
        eras: &EraScheduledConfig,
    ) -> Result<LeaderPublic, LedgerError<Id>> {
        self.cryptarchia_ledger.leader_public(
            slot,
            &self.mantle_ledger.sdp,
            &self.mantle_ledger.pow,
            eras,
        )
    }

    #[must_use]
    pub const fn get_gas_prices(&self) -> GasPrices {
        GasPrices {
            execution_base_gas_price: *self.cryptarchia_ledger.execution_base_fee(),
            storage_gas_price: *self.cryptarchia_ledger.storage_gas_price(),
        }
    }

    /// Sets both gas prices, for benchmarks measuring transactions that fund
    /// no fee.
    #[cfg(feature = "test-utils")]
    #[must_use]
    pub fn with_gas_prices(mut self, prices: &GasPrices) -> Self {
        self.cryptarchia_ledger = self
            .cryptarchia_ledger
            .with_gas_prices(prices.execution_base_gas_price, prices.storage_gas_price);
        self
    }

    /// Replaces the latest note sets, for benchmarks filling them without
    /// transactions.
    #[cfg(feature = "test-utils")]
    #[must_use]
    pub fn with_latest_note_sets(mut self, note_sets: NoteSets) -> Self {
        self.cryptarchia_ledger = self.cryptarchia_ledger.update_note_sets(note_sets);
        self
    }

    /// Replaces pending withdrawals for serialization benchmarks.
    #[cfg(feature = "test-utils")]
    #[must_use]
    pub fn with_pending_withdrawals(mut self, pending_withdrawals: PendingWithdrawals) -> Self {
        self.cryptarchia_ledger.pending_withdrawals = pending_withdrawals;
        self
    }

    /// Replaces the genesis note sets and their epoch snapshots, for benchmarks
    /// that build a state with a different genesis configuration.
    #[cfg(feature = "test-utils")]
    #[must_use]
    pub fn with_genesis_note_sets(mut self, note_sets: NoteSets) -> Self {
        self.cryptarchia_ledger = self.cryptarchia_ledger.with_genesis_note_sets(note_sets);
        self
    }

    /// total estimated stake and on the average of fees consumed per block over
    /// the window of blocks of the era. See the block rewards
    /// specification: <https://lip.logos.co/blockchain/raw/block-rewards.html>
    fn compute_block_rewards<Id>(
        mut self,
        total_fee_burned: GasCost,
        total_fee_tip: GasCost,
        config: &Config,
    ) -> Result<(Self, Value), LedgerError<Id>> {
        // Divert the PoW share of the collected fees to the PoW reward pool
        // before the rest is pooled for block rewards. See the proof of work
        // specification: <https://lip.logos.co/blockchain/raw/proof-of-work.html>
        let pow_share = GasCost::from(
            config
                .pow_config
                .reward
                .pow_fee_share(total_fee_burned.into_inner()),
        );
        let pooled_fees = total_fee_burned.checked_sub(pow_share)?;

        let (cryptarchia_ledger, blend_share, leader_reward) =
            self.cryptarchia_ledger.distribute_block_reward(
                pooled_fees.into_inner(),
                total_fee_tip.into_inner(),
                &config.block_rewards,
            )?;
        self.cryptarchia_ledger = cryptarchia_ledger;

        self.mantle_ledger.sdp.add_blend_income(blend_share);
        self.mantle_ledger
            .pow
            .credit_reward_pool(pow_share.into_inner())
            .map_err(mantle::Error::from)?;

        Ok((self, leader_reward))
    }

    /// The leader reward of a block under construction: `self` is the state
    /// with its header and transactions applied, whose fees are `gas_and_fees`.
    pub fn leader_reward<Id>(
        &self,
        gas_and_fees: &GasAndFees,
        eras: &EraScheduledConfig,
    ) -> Result<Value, LedgerError<Id>> {
        let config = config_for_slot(eras, self.slot());
        let (_, leader_reward) = self.clone().compute_block_rewards(
            gas_and_fees.fee_burned,
            gas_and_fees.fee_tip,
            config,
        )?;
        Ok(leader_reward)
    }

    /// For each block received, execution base fees and average execution
    /// consumption are updated based on the total execution gas consumed in the
    /// block and the smoothed average consumption. This function updates the
    /// `average_execution_gas` and the `execution_base_fee` stored in the
    /// cryptarchia ledger. See the specification <https://lip.logos.co/blockchain/raw/execution-market.html>
    fn update_execution_market(
        self,
        block_execution_gas_consumed: Gas,
        market: &ExecutionMarketConfig,
    ) -> Self {
        Self {
            cryptarchia_ledger: self
                .cryptarchia_ledger
                .update_execution_market(block_execution_gas_consumed, market),
            ..self
        }
    }

    /// Accumulates the storage gas consumed by the block into the current
    /// epoch's counter, which drives the storage price update at the next
    /// epoch rotation.
    fn add_storage_gas_consumed<Id>(
        self,
        block_storage_gas_consumed: Gas,
    ) -> Result<Self, LedgerError<Id>> {
        Ok(Self {
            cryptarchia_ledger: self
                .cryptarchia_ledger
                .add_storage_gas_consumed(block_storage_gas_consumed)?,
            ..self
        })
    }

    /// Validates and applies one transaction to the current ledger state,
    /// under the era of its slot.
    ///
    /// Returns the updated state, gas and fees, emitted events, and
    /// deferred proof verifications. Block-wide accounting is not finalized.
    pub fn try_apply_transaction<Tx, Id>(
        self,
        eras: &EraScheduledConfig,
        tx: &Tx,
    ) -> Result<(Self, GasAndFees, Vec<TxEvent>, DeferredProofs), LedgerError<Id>>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
    {
        let config = config_for_slot(eras, self.slot());
        let (ledger_state, balance, operations_gas, changed_note_sets, events, deferred_proofs) =
            self.try_apply_tx_operations_counting_note_sets(eras, tx.clone())?;

        // The transaction itself, once: its bytes and the note sets it changed.
        let execution_gas = operations_gas.checked_add(
            config
                .gas_profile
                .tx_terms_gas(tx.storage_size(), changed_note_sets)?,
        )?;
        let gas_prices = ledger_state.get_gas_prices();
        let storage_gas = Gas::new(tx.storage_size() as u64);
        let execution_base_fees =
            GasCost::calculate(execution_gas, gas_prices.execution_base_gas_price)?;
        let permanent_storage_fees = GasCost::calculate(storage_gas, gas_prices.storage_gas_price)?;
        let total_gas_cost = execution_base_fees.checked_add(permanent_storage_fees)?;
        tracing::debug!(
            target: LOG_TARGET,
            balance,
            total_gas_cost = total_gas_cost.into_inner(),
            storage_gas_price = ?gas_prices.storage_gas_price,
            execution_gas_price = ?gas_prices.execution_base_gas_price,
            "tx balance check"
        );

        if balance < Balance::from(total_gas_cost.into_inner()) {
            return Err(LedgerError::InsufficientBalance);
        }

        let fee_burned = total_gas_cost;
        let fee_tip = GasCost::from(balance as Value).checked_sub(fee_burned)?;
        let gas_and_fees = GasAndFees {
            execution_gas,
            storage_gas,
            fee_burned,
            fee_tip,
        };

        Ok((ledger_state, gas_and_fees, events, deferred_proofs))
    }

    /// Applies all transactions in a block and finalizes block-wide
    /// accounting, under the era of the block's slot.
    #[expect(clippy::type_complexity, reason = "the block outcome tuple")]
    pub fn try_apply_block_contents<Tx, Id>(
        self,
        eras: &EraScheduledConfig,
        reward_commitment: NoteCommitment,
        reward_value: Value,
        txs: impl Iterator<Item = Tx>,
    ) -> Result<(Self, Vec<TxEvent>, Vec<BlockEvent>, DeferredProofs), LedgerError<Id>>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
    {
        let (state, gas_and_fees, tx_events, deferred_proofs) =
            self.try_apply_block_transactions::<_, Id>(eras, txs)?;
        let (state, block_events) =
            state.try_finish_block(eras, &gas_and_fees, reward_commitment, reward_value)?;
        Ok((state, tx_events, block_events, deferred_proofs))
    }

    /// Applies all transactions in a block, with block-wide accounting left
    /// for [`Self::try_finish_block`].
    pub fn try_apply_block_transactions<Tx, Id>(
        mut self,
        eras: &EraScheduledConfig,
        txs: impl Iterator<Item = Tx>,
    ) -> Result<(Self, GasAndFees, Vec<TxEvent>, DeferredProofs), LedgerError<Id>>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
    {
        let config = config_for_slot(eras, self.slot());
        let mut gas_and_fees = GasAndFees::default();
        let mut tx_events = Vec::new();
        let mut deferred_proofs = DeferredProofs::new();
        let mut transactions_size = 0usize;

        for (index, tx) in txs.enumerate() {
            if index >= usize::from(config.max_transactions) {
                return Err(LedgerError::TooManyTransactions {
                    max: config.max_transactions,
                });
            }
            transactions_size = transactions_size.saturating_add(tx.storage_size());
            if transactions_size > config.max_transactions_size as usize {
                return Err(LedgerError::TransactionsTooLarge {
                    size: transactions_size,
                    max: config.max_transactions_size,
                });
            }
            let (next_state, tx_gas_and_fees, events, deferred) =
                self.try_apply_transaction::<_, Id>(eras, &tx)?;
            gas_and_fees = gas_and_fees.checked_add::<Id>(
                tx_gas_and_fees,
                config.execution_market.max_gas_per_block.into(),
            )?;
            self = next_state;
            tx_events.extend(events);
            deferred_proofs.extend(deferred);
        }
        Ok((self, gas_and_fees, tx_events, deferred_proofs))
    }

    /// Finalizes the accounting of a block whose transactions are applied and
    /// cost `gas_and_fees`, paying the leader the note its header names.
    pub fn try_finish_block<Id>(
        mut self,
        eras: &EraScheduledConfig,
        gas_and_fees: &GasAndFees,
        reward_commitment: NoteCommitment,
        reward_value: Value,
    ) -> Result<(Self, Vec<BlockEvent>), LedgerError<Id>> {
        // Compute Block rewards and give tips
        let config = config_for_slot(eras, self.slot());
        let leader_reward;
        (self, leader_reward) =
            self.compute_block_rewards(gas_and_fees.fee_burned, gas_and_fees.fee_tip, config)?;
        // Leader Reward Validation. The block ID covers the value and, through
        // the body root every block has confirmed by now, the
        // transactions, so this failure condemns the block and not one
        // copy of it.
        if reward_value != leader_reward {
            return Err(LedgerError::WrongRewardValue {
                header: reward_value,
                computed: leader_reward,
            });
        }
        self.cryptarchia_ledger = self
            .cryptarchia_ledger
            .append_leader_reward(reward_commitment)?;
        let (cryptarchia_ledger, updates) = self
            .cryptarchia_ledger
            .end_block_with_updates(self.block_number, config.root_window)?;
        self.cryptarchia_ledger = cryptarchia_ledger;
        let block_events = std::iter::once(BlockEvent::LeaderRewardPaid {
            commitment: reward_commitment,
            value: reward_value,
        })
        .chain(updates.into_iter().map(BlockEvent::NoteSetUpdated))
        .collect();
        // Update Execution market state
        self = self.update_execution_market(gas_and_fees.execution_gas, &config.execution_market);
        // Accumulate storage gas consumed so the storage market can update the
        // price at the next epoch rotation.
        self = self.add_storage_gas_consumed(gas_and_fees.storage_gas)?;
        Ok((self, block_events))
    }

    /// The ledger state of a chain whose genesis inscribes `parameters` and
    /// starts with `notes`.
    pub fn from_notes(
        notes: impl IntoIterator<Item = notes::Note>,
        config: &Config,
        parameters: &GenesisParameters,
    ) -> Self {
        let cryptarchia_ledger = CryptarchiaLedger::from_notes(notes, config, parameters);
        let mantle_ledger = MantleLedger::new(
            config,
            parameters.pow_reward_pool,
            cryptarchia_ledger.epoch_state(),
            &config.genesis_epoch_slots(),
        );
        // Seed the genesis epoch-state membership snapshots from the genesis
        // SDP ledger, which only exists after the mantle ledger is
        // built.
        let cryptarchia_ledger = cryptarchia_ledger.with_genesis_sdp(&mantle_ledger.sdp, config);
        Self {
            block_number: 0,
            cryptarchia_ledger,
            mantle_ledger,
        }
    }

    /// The ledger state a chain starts from: its genesis transaction applied
    /// under `config`, the genesis era's, with the genesis parameters it
    /// inscribes.
    pub fn from_genesis_tx<Id>(
        tx: impl GenesisTx,
        config: &Config,
    ) -> Result<(Self, Vec<TxEvent>), LedgerError<Id>> {
        let parameters = tx.genesis_parameters();
        let initial_notes = tx.initial_notes();
        let GenesisOps {
            inscription,
            distribution_inscription,
            declarations,
        } = tx.into_genesis_ops();
        let total_stake = CryptarchiaLedger::genesis_total_stake(
            initial_notes.iter().map(|note| note.value),
            declarations
                .iter()
                .map(|declaration| declaration.operation().amount),
        )?;
        // Mantle Ledger Initialization: with the pow reward pool and the
        // rewards reserve, the distribution and the declarations sum to
        // the maximum supply.
        let Some(expected) = genesis_stake_supply(
            parameters.max_supply,
            parameters.pow_reward_pool,
            parameters.rewards_reserve,
        ) else {
            return Err(LedgerError::GenesisReservesExceedMaxSupply);
        };
        if total_stake != expected {
            return Err(LedgerError::GenesisSupplyMismatch {
                total: total_stake,
                expected,
            });
        }
        let cryptarchia_ledger =
            CryptarchiaLedger::from_genesis_notes(&initial_notes, total_stake, config, &parameters);
        let genesis_epoch_slots = config.genesis_epoch_slots();
        let (mantle_ledger, note_sets, events) = MantleLedger::from_genesis_tx(
            [inscription, distribution_inscription],
            declarations,
            config,
            parameters.pow_reward_pool,
            cryptarchia_ledger.latest_note_sets().clone(),
            cryptarchia_ledger.epoch_state(),
            &genesis_epoch_slots,
        )?;
        // Once the whole genesis transaction is executed every note set records
        // its root, and the epoch states and the Blend inputs are taken
        // from the result.
        let cryptarchia_ledger =
            cryptarchia_ledger.with_genesis_note_sets(note_sets.end_block(0, config.root_window)?);
        let mantle_ledger = mantle_ledger.with_genesis_epoch_state(
            config,
            cryptarchia_ledger.epoch_state(),
            &genesis_epoch_slots,
        );
        let cryptarchia_ledger = cryptarchia_ledger.with_genesis_sdp(&mantle_ledger.sdp, config);
        Ok((
            Self {
                block_number: 0,
                cryptarchia_ledger,
                mantle_ledger,
            },
            events,
        ))
    }

    #[must_use]
    pub const fn slot(&self) -> Slot {
        self.cryptarchia_ledger.slot()
    }

    #[must_use]
    pub const fn epoch_state(&self) -> &EpochState {
        self.cryptarchia_ledger.epoch_state()
    }

    #[must_use]
    pub const fn next_epoch_state(&self) -> &EpochState {
        self.cryptarchia_ledger.next_epoch_state()
    }

    /// Computes the epoch state for a given slot.
    ///
    /// This handles the case where epochs have been skipped (no blocks
    /// produced).
    ///
    /// Returns [`LedgerError::InvalidSlot`] if the slot is in the past before
    /// the current ledger state.
    pub fn epoch_state_for_slot<Id>(
        &self,
        slot: Slot,
        eras: &EraScheduledConfig,
    ) -> Result<EpochState, LedgerError<Id>> {
        self.cryptarchia_ledger.epoch_state_for_slot(
            slot,
            &self.mantle_ledger.sdp,
            &self.mantle_ledger.pow,
            eras,
        )
    }

    #[must_use]
    pub const fn latest_note_sets(&self) -> &NoteSets {
        self.cryptarchia_ledger.latest_note_sets()
    }

    /// This state, its nullifier trees rebuilt in `store`: a genesis state,
    /// built in memory, moves to the store of the node before its ledger is
    /// created. Only trees never committed can move.
    pub fn with_nullifier_store(mut self, store: &DynKvStore) -> Result<Self, NoteSetError> {
        self.cryptarchia_ledger = move_state(self.cryptarchia_ledger, store)?;
        Ok(self)
    }

    #[must_use]
    pub const fn aged_note_sets(&self) -> &NoteSets {
        self.cryptarchia_ledger.aged_note_sets()
    }

    #[must_use]
    pub const fn mantle_ledger(&self) -> &MantleLedger {
        &self.mantle_ledger
    }

    /// What a transaction is priced against on top of this state, under
    /// `gas_profile`.
    #[must_use]
    pub fn tx_context(&self, gas_profile: GasProfile) -> OpsContext {
        OpsContext {
            gas_context: OpsGasContext::from_channels(
                self.mantle_ledger().channels(),
                self.get_gas_prices(),
                gas_profile,
            ),
        }
    }

    fn log_sdp_declaration_evaluation(
        &self,
        op: &SDPDeclareOp,
        result: &MantleLedger,
        config: &Config,
    ) {
        if !tracing::enabled!(tracing::Level::TRACE) {
            return;
        }
        let Some(declaration) = result.sdp_ledger().get_declaration(&op.id()) else {
            return;
        };
        let inactivity_period = config
            .sdp_config
            .service_params
            .get(&declaration.service_type)
            .map_or(0, |parameters| {
                parameters.inactivity_period.into_inner().into_inner()
            });
        tracing::trace!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = "sdp_declaration_applied",
            evaluation_context = "candidate",
            canonical = false,
            provider_id = ?declaration.provider_id,
            declaration_id = ?op.id(),
            ledger_epoch = u32::from(self.cryptarchia_ledger.epoch_state().epoch),
            ledger_slot = u64::from(self.cryptarchia_ledger.slot()),
            initial_active_epoch = u32::from(declaration.active),
            inactivity_period,
            "Evaluated SDP declaration on a candidate block"
        );
    }

    fn log_sdp_activity_evaluation(
        &self,
        op: &SDPActiveOp,
        result: &MantleLedger,
        config: &Config,
        tx_hash: &TxHash,
        previous_active_epoch: Option<Epoch>,
    ) {
        if !tracing::enabled!(tracing::Level::TRACE) {
            return;
        }
        let Some(new_declaration) = result.sdp_ledger().get_declaration(&op.declaration_id) else {
            return;
        };
        let slot = self.cryptarchia_ledger.slot();
        let epoch = self.cryptarchia_ledger.epoch_state().epoch;
        let inactivity_period = config
            .sdp_config
            .service_params
            .get(&new_declaration.service_type)
            .map_or(0, |parameters| {
                parameters.inactivity_period.into_inner().into_inner()
            });
        tracing::trace!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = "sdp_activity_applied",
            evaluation_context = "candidate",
            canonical = false,
            proof_epoch = u32::from(op.metadata.origin_epoch()),
            ledger_epoch = u32::from(epoch),
            ledger_slot = u64::from(slot),
            tx_id = %tx_hash,
            provider_id = ?new_declaration.provider_id,
            declaration_id = %op.declaration_id,
            previous_active_epoch = ?previous_active_epoch,
            new_active_epoch = ?new_declaration.active,
            active_until_epoch = u32::from(new_declaration.active).saturating_add(inactivity_period),
            "Evaluated SDP activity message on a candidate block"
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "This will be refactored in an upcoming PR."
    )]
    #[expect(
        clippy::too_many_arguments,
        reason = "The transaction-scoped arguments are grouped when this is refactored."
    )]
    fn try_apply_op<Id>(
        mut self,
        signed_op: SignedOp<Verified, StandardMode>,
        config: &Config,
        eras: &EraScheduledConfig,
        tx_hash: &TxHash,
        tx_notes: &mut TxNoteState,
        mut balance: Balance,
        mut tx_events: Vec<TxEvent>,
    ) -> Result<(Self, Balance, Vec<TxEvent>), LedgerError<Id>> {
        match signed_op {
            SignedOp::ChannelInscribe(signed_operation) => {
                check_op_data_size(signed_operation.operation().inscriptions_len(), config)?;
                let (result, note_sets, events) =
                    self.mantle_ledger.try_apply_channel_inscription(
                        signed_operation,
                        self.cryptarchia_ledger.latest_note_sets().clone(),
                        tx_notes,
                        self.cryptarchia_ledger.slot,
                    )?;
                self.mantle_ledger = result;
                self.cryptarchia_ledger = self.cryptarchia_ledger.update_note_sets(note_sets);
                tx_events.extend(events);
            }
            SignedOp::ChannelConfig(signed_operation) => {
                let (result, note_sets, events) = self.mantle_ledger.try_apply_channel_config(
                    signed_operation,
                    self.cryptarchia_ledger.latest_note_sets().clone(),
                    self.cryptarchia_ledger.slot,
                )?;
                self.mantle_ledger = result;
                self.cryptarchia_ledger = self.cryptarchia_ledger.update_note_sets(note_sets);
                tx_events.extend(events);
            }
            SignedOp::ChannelDeposit(signed_operation) => {
                check_op_data_size(signed_operation.operation().metadata.len(), config)?;
                let excess_value = signed_operation.operation().excess_value;
                let (result, events) = signed_operation
                    .execute(DepositExecutionContext {
                        channels: self.mantle_ledger.channels(),
                        note_sets: self.cryptarchia_ledger.latest_note_sets().clone(),
                        tx_notes,
                        tx_hash: *tx_hash,
                    })
                    .map_err(|(_signed_operation, error)| mantle::Error::Channel(error))?;
                self.cryptarchia_ledger =
                    self.cryptarchia_ledger.update_note_sets(result.note_sets);
                balance = add_excess(balance, excess_value)?;
                tx_events.extend(events);
            }
            SignedOp::ChannelWithdraw(signed_operation) => {
                let (result, events) = signed_operation
                    .execute(WithdrawExecutionContext {
                        channels: self.mantle_ledger.channels(),
                        pending_withdrawals: self.cryptarchia_ledger.pending_withdrawals.clone(),
                        block_slot: self.cryptarchia_ledger.slot,
                        withdraw_delay: config.channel_withdraw_delay,
                    })
                    .map_err(|(_signed_operation, error)| mantle::Error::Channel(error))?;
                self.cryptarchia_ledger.pending_withdrawals = result.pending_withdrawals;
                tx_events.extend(events);
            }
            SignedOp::SDPDeclare(signed_operation) => {
                let operation = signed_operation.operation().clone();
                let (mantle_ledger, note_sets, events) =
                    self.mantle_ledger.try_apply_sdp_declaration(
                        signed_operation,
                        self.cryptarchia_ledger.latest_note_sets().clone(),
                        config,
                    )?;
                self.mantle_ledger = mantle_ledger;
                self.cryptarchia_ledger = self.cryptarchia_ledger.update_note_sets(note_sets);
                self.log_sdp_declaration_evaluation(&operation, &self.mantle_ledger, config);
                tx_events.extend(events);
            }
            SignedOp::SDPActive(signed_operation) => {
                let operation = signed_operation.operation().clone();
                let previous_active_epoch = tracing::enabled!(tracing::Level::TRACE).then(|| {
                    self.mantle_ledger
                        .sdp_ledger()
                        .get_declaration(&operation.declaration_id)
                        .map(|declaration| declaration.active)
                });
                let (mantle_ledger, events) = self
                    .mantle_ledger
                    .try_apply_sdp_active(signed_operation, config)?;
                self.mantle_ledger = mantle_ledger;
                self.log_sdp_activity_evaluation(
                    &operation,
                    &self.mantle_ledger,
                    config,
                    tx_hash,
                    previous_active_epoch.flatten(),
                );
                tx_events.extend(events);
            }
            SignedOp::SDPWithdraw(signed_operation) => {
                let excess_value = signed_operation.operation().excess_value;
                // The declaration is removed, and the outputs released, at the
                // first slot of the epoch after its
                // `withdraw_at`.
                let release_slot = eras.starting_slot_for_epoch(
                    self.mantle_ledger
                        .sdp
                        .epoch()
                        .strict_add(lb_core::sdp::SNAPSHOT_FINALIZATION_DELAY)
                        .strict_add(Epoch::new(1)),
                );
                let (result, note_sets, pending_withdrawals, events) =
                    self.mantle_ledger.try_apply_sdp_withdraw(
                        signed_operation,
                        self.cryptarchia_ledger.latest_note_sets().clone(),
                        self.cryptarchia_ledger.pending_withdrawals.clone(),
                        release_slot,
                        config,
                    )?;
                self.mantle_ledger = result;
                self.cryptarchia_ledger = self.cryptarchia_ledger.update_note_sets(note_sets);
                self.cryptarchia_ledger.pending_withdrawals = pending_withdrawals;
                balance = add_excess(balance, excess_value)?;
                tx_events.extend(events);
            }
            SignedOp::Transfer(signed_operation) => {
                let transfer_excess;
                let events;
                (self.cryptarchia_ledger, transfer_excess, events) = self
                    .cryptarchia_ledger
                    .try_apply_transfer(signed_operation, tx_notes)?;
                balance = add_excess(balance, transfer_excess)?;
                tx_events.extend(events);
            }
            SignedOp::ClaimPowReward(signed_operation) => {
                let (result, events) = signed_operation
                    .execute(ClaimPoWRewardExecutionContext {
                        reward_pool: self.mantle_ledger.pow.reward_pool(),
                        // TODO: check correctness of epoch reward, as it should be from the op
                        // specified epoch
                        epoch_reward: self.mantle_ledger.pow.epoch_reward(),
                        nullifiers: self.mantle_ledger.pow.nullifiers().clone(),
                        tx_hash: *tx_hash,
                        note_sets: self.cryptarchia_ledger.latest_note_sets().clone(),
                        tx_notes,
                        block_slots: self.mantle_ledger.pow.block_slots().clone(),
                    })
                    .map_err(|(_signed_operation, error)| mantle::Error::ClaimPow(error))?;
                self.mantle_ledger
                    .pow
                    .update_from_claim_execution_result(&result);
                self.cryptarchia_ledger =
                    self.cryptarchia_ledger.update_note_sets(result.note_sets);
                tx_events.extend(events);
            }
            SignedOp::ZkChannelCreate(signed_operation) => {
                let (result, note_sets, events) = self.mantle_ledger.try_apply_zk_channel_create(
                    signed_operation,
                    self.cryptarchia_ledger.latest_note_sets().clone(),
                    self.cryptarchia_ledger.slot,
                )?;
                self.mantle_ledger = result;
                self.cryptarchia_ledger = self.cryptarchia_ledger.update_note_sets(note_sets);
                tx_events.extend(events);
            }
            SignedOp::ZkChannelDeposit(signed_operation) => {
                check_op_data_size(signed_operation.operation().inscription.len(), config)?;
                let excess_value = signed_operation.operation().excess_value;
                let (result, note_sets, events) = self.mantle_ledger.try_apply_zk_channel_deposit(
                    signed_operation,
                    self.cryptarchia_ledger.latest_note_sets().clone(),
                    tx_notes,
                    *tx_hash,
                )?;
                self.mantle_ledger = result;
                self.cryptarchia_ledger = self.cryptarchia_ledger.update_note_sets(note_sets);
                balance = add_excess(balance, excess_value)?;
                tx_events.extend(events);
            }
            SignedOp::ZkChannelProve(signed_operation) => {
                let (result, note_sets, events) = self.mantle_ledger.try_apply_zk_channel_prove(
                    signed_operation,
                    self.cryptarchia_ledger.latest_note_sets().clone(),
                    tx_notes,
                    self.cryptarchia_ledger.slot,
                )?;
                self.mantle_ledger = result;
                self.cryptarchia_ledger = self.cryptarchia_ledger.update_note_sets(note_sets);
                tx_events.extend(events);
            }
            SignedOp::ZkChannelInscribe(signed_operation) => {
                check_op_data_size(signed_operation.operation().inscription.len(), config)?;
                let (result, events) = self.mantle_ledger.try_apply_zk_channel_inscription(
                    signed_operation,
                    self.cryptarchia_ledger.slot,
                )?;
                self.mantle_ledger = result;
                tx_events.extend(events);
            }
        }

        Ok((self, balance, tx_events))
    }

    /// Applies a transaction to the ledger state, under the era of its slot.
    ///
    /// # Note
    ///
    /// Verification is interleaved with execution: each operation is verified
    /// against the current ledger state (via
    /// [`SignedOps::verified_ops`]) immediately before it is executed,
    /// so an operation may depend on state produced by earlier operations
    /// in the same transaction.
    ///
    /// # Returns
    ///
    /// On success, returns the updated ledger state, the net balance change of
    /// the transaction, and any events emitted during execution.
    ///
    /// If any operation fails verification or execution, returns a
    /// [`LedgerError`] describing the failure.
    #[cfg(test)]
    fn try_apply_tx_operations<Tx, Id>(
        self,
        eras: &EraScheduledConfig,
        tx: Tx,
    ) -> Result<AppliedTxOutcome, LedgerError<Id>>
    where
        Tx: PreverifiedMantleTransaction,
    {
        let (state, balance, execution_gas, _, events, deferred_proofs) =
            self.try_apply_tx_operations_counting_note_sets(eras, tx)?;
        Ok((state, balance, execution_gas, events, deferred_proofs))
    }

    /// As [`Self::try_apply_tx_operations`], also returning the number of
    /// channel and SDP note sets the transaction changed, which the gas of the
    /// transaction itself is charged over.
    fn try_apply_tx_operations_counting_note_sets<Tx, Id>(
        mut self,
        eras: &EraScheduledConfig,
        tx: Tx,
    ) -> Result<CountedTxOutcome, LedgerError<Id>>
    where
        Tx: PreverifiedMantleTransaction,
    {
        let config = config_for_slot(eras, self.slot());
        let fork_digest = tx.fork_digest();
        if !config.accepted_fork_digests.accepts(&fork_digest) {
            return Err(LedgerError::UnacceptedForkDigest(fork_digest));
        }
        // The buffers and roots the Operations share, empty for every Mantle
        // Transaction and dropped with it.
        let mut tx_notes = TxNoteState::new();
        let mut verified_operations = tx.into_verified_operations();

        let mut balance: Balance = 0;
        let mut gas = OperationsGas::new(
            config.gas_profile,
            config.execution_market.max_gas_per_block.into(),
            self.mantle_ledger.channels().clone(),
        );
        let mut tx_events = Vec::new();
        let mut deferred_proofs = DeferredProofs::new();

        // Each Operation is admitted before it is verified.
        while let Some(operation) = verified_operations.peek_operation() {
            gas.admit(operation)?;

            let helper = MantleOperationVerificationHelper::new(
                &self.mantle_ledger,
                &self.cryptarchia_ledger,
                &tx_notes,
                self.block_number,
                eras,
            );

            let Some((remaining_verified_operations, signed_op)) = verified_operations
                .next(&helper, &mut deferred_proofs)
                .transpose()?
            else {
                break;
            };
            verified_operations = remaining_verified_operations;

            (self, balance, tx_events) = self.try_apply_op(
                signed_op,
                config,
                eras,
                verified_operations.tx_hash_view().tx_hash(),
                &mut tx_notes,
                balance,
                tx_events,
            )?;
        }

        Ok((
            self,
            balance,
            gas.total()?,
            gas.changed_note_sets(),
            tx_events,
            deferred_proofs,
        ))
    }

    fn update_pow_reward_difficulty(&mut self, claims_in_block: u64, config: &Config) {
        self.mantle_ledger
            .pow
            .update_difficulty(claims_in_block, &config.pow_config.reward);
    }
}

/// Refuses `size` bytes of data in an Operation if the era of `config` allows
/// fewer.
const fn check_op_data_size<Id>(size: usize, config: &Config) -> Result<(), LedgerError<Id>> {
    let max = config.max_op_data_size;
    if size > max as usize {
        return Err(LedgerError::OpDataTooLarge { size, max });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::num::NonZero;

    use cryptarchia::tests::{
        GAS_PROFILE, GENESIS_EXECUTION_GAS_PRICE, GENESIS_POW_REWARD_POOL, GENESIS_REWARDS_RESERVE,
        GENESIS_STAKE_SUPPLY, GENESIS_STORAGE_GAS_PRICE, MAX_SUPPLY, config, generate_proof,
        genesis_parameters,
    };
    use lb_binary_codec::canonical::BinaryEncode as _;
    use lb_core::{
        block::genesis::GenesisBlockBuilder,
        mantle::{
            GenesisTime, Op, OpProof, SignedOps,
            channel::ChannelKind,
            gas::TxGasCalculator as _,
            note_set::{
                CommitmentMmr, NoteSet, NoteSetIndex, NoteSetUpdate, TxBuffer, TxNoteState,
                TypedNoteSet,
            },
            notes::{
                InputNullifiers, NoteNullifier, OutputCommitments, derive_note_nonce,
                derive_note_nullifier,
            },
            ops::{
                ChannelInscribeProof, NoOpProof, OpId as _, SignedOperation, ZkAndEd25519Proof,
                ZkTransferProof,
                channel::{
                    ChannelId, GENESIS_CHANNEL_ID, MsgId,
                    config::ChannelConfigOp,
                    deposit::{DepositOp, Metadata},
                    inscribe::{Inscription, InscriptionOp, MiniBlock, MiniBlocks, Step, step_id},
                    withdraw::{ChannelWithdrawOp, PendingWithdrawal},
                },
                op_proof::samples::SampleProof as _,
                sdp::{SDPWithdrawOp, SdpError},
                transfer::{TransferError, TransferOp, test_utils::prove_transfer},
                zk_channel::{
                    create::ZkChannelCreateOp,
                    deposit::ZkChannelDepositOp,
                    inscribe::ZkChannelInscribeOp,
                    prove::{ZkChannelProveOp, ZkChannelProveProof},
                },
            },
            traits::Hashable as _,
            transactions::{
                GenesisAllocation, GenesisTx, OpProofs, Ops, TxList,
                hash::TxHashView,
                states::{Preverified, Unverified},
            },
            zk_channel::{
                PendingDeposit, STF_PUBLIC_INPUTS, StfProof, StfPublicInputs,
                ZkChannelVerificationKey, test_utils::sample_config,
            },
        },
        proofs::{
            channel_multi_sig_proof::{ChannelMultiSigProof, IndexedSignatures},
            leader_proof::{LeaderProof as _, LeaderWitnessError, pol_wallet_inputs},
        },
        sdp::{ActivityError, ActivityMetadata, DeclarationId, Nonce},
    };
    use lb_groth16::{
        AdditiveGroup as _, CompressedGroth16Proof, Field as _,
        test_utils::{TestProvingKey, sum_square_prove, sum_square_setup},
    };
    use lb_key_management_system_keys::keys::{
        Ed25519Key, Ed25519PublicKey, Ed25519Signature, UnverifiedEd25519PublicKey, ZkKey,
        ZkPublicKey,
    };
    use num_bigint::BigUint;

    use super::*;
    use crate::{
        config::{MaxGasPerBlock, ModulusShift},
        cryptarchia::tests::{
            apply_and_add_utxo, apply_and_add_utxo_and_declaration, declaration_in_snapshot,
            ledger, note, note_with_sk, update_ledger,
        },
        lib_checkpoint::PendingChange,
        mantle::sdp::test_utils::generate_activity_proof,
        test_utils::{FORK_DIGEST, schedule, single_era},
    };

    fn create_test_keys() -> (Ed25519Key, Ed25519PublicKey) {
        create_test_keys_with_seed(0)
    }

    type HeaderId = [u8; 32];

    fn create_tx(
        inputs: Vec<NoteNullifier>,
        outputs: Vec<NoteCommitment>,
        commitment_merkle_root: Fr,
        excess_value: Value,
    ) -> SignedOps<Unverified, StandardMode> {
        let transfer_op = TransferOp::new(
            InputNullifiers::try_from(inputs).expect("Invalid inputs size"),
            OutputCommitments::try_from(outputs).expect("Invalid outputs size"),
            commitment_merkle_root,
            excess_value,
        );
        let mantle_tx = Ops::new(FORK_DIGEST, [Op::Transfer(transfer_op)]);
        let ops_proofs = OpProofs::from([OpProof::ZkTransfer(ZkTransferProof::new(
            CompressedGroth16Proof::from_bytes(&[0u8; 128]),
        ))]);
        SignedOps::from_parts(mantle_tx, ops_proofs).unwrap()
    }

    // Applies the contents of a block whose header carries the reward they
    // compute.
    #[expect(clippy::type_complexity, reason = "the block outcome tuple")]
    fn apply_contents<const N: usize>(
        state: LedgerState,
        eras: &EraScheduledConfig,
        txs: [SignedOps<Preverified, StandardMode>; N],
    ) -> Result<(LedgerState, Vec<TxEvent>, Vec<BlockEvent>, DeferredProofs), LedgerError<HeaderId>>
    {
        let (state, gas_and_fees, tx_events, deferred_proofs) =
            state.try_apply_block_transactions::<_, HeaderId>(eras, txs.into_iter())?;
        let reward_value = state.leader_reward(&gas_and_fees, eras)?;
        let (state, block_events) =
            state.try_finish_block(eras, &gas_and_fees, NoteCommitment(Fr::ZERO), reward_value)?;
        Ok((state, tx_events, block_events, deferred_proofs))
    }

    fn ledger_root(state: &LedgerState) -> Fr {
        state.latest_note_sets().ledger().commitment_root()
    }

    pub fn create_test_ledger() -> (Ledger<HeaderId>, HeaderId, (Fr, notes::Note)) {
        let config = config();
        let (secret_key, note) = note_with_sk();
        let mut genesis_state = LedgerState::from_notes([note], &config, &genesis_parameters());
        update_ledger_prices(&mut genesis_state, 1, 1);
        let ledger = Ledger::new([0; 32], genesis_state, Arc::new(single_era(config))).unwrap();
        (ledger, [0; 32], (secret_key, note))
    }

    #[test]
    fn block_contents_record_the_note_set_roots() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let genesis_note =
            notes::Note::new(10_000, Fr::from(1u64), ZkPublicKey::new(Fr::from(2u64)));
        let mut state =
            LedgerState::from_notes([genesis_note], &test_config, &genesis_parameters());
        state.block_number = 5;
        let old_root = state.latest_note_sets().ledger().commitment_root();
        let added = NoteCommitment(Fr::from(77u64));
        let ledger_set = state
            .latest_note_sets()
            .ledger()
            .clone()
            .execute_adding(&[added])
            .unwrap();
        state.cryptarchia_ledger.note_sets =
            state.cryptarchia_ledger.note_sets.update_ledger(ledger_set);

        let reward_commitment = NoteCommitment(Fr::from(0x4444u64));
        let (state, _, _, _) = state
            .try_apply_block_contents::<_, HeaderId>(
                &eras,
                reward_commitment,
                38_051_750_380,
                std::iter::empty::<SignedOps<Preverified, StandardMode>>(),
            )
            .unwrap();

        let ledger_set = state.latest_note_sets().ledger();
        let empty = TxBuffer::new();
        assert!(
            ledger_set
                .tx_commitment_root(&empty, &old_root, 1028)
                .is_ok()
        );
        assert_eq!(
            ledger_set.tx_commitment_root(&empty, &old_root, 1029),
            Err(NoteSetError::UnknownRoot(old_root))
        );
        assert!(
            ledger_set
                .tx_commitment_root(&empty, &ledger_set.commitment_root(), 5000)
                .is_ok()
        );
        let expected = NoteSets::new()
            .update_ledger(
                NoteSets::new()
                    .ledger()
                    .clone()
                    .execute_adding(&[genesis_note.commitment(), added, reward_commitment])
                    .unwrap(),
            )
            .end_block(5, 1024)
            .unwrap();
        assert_eq!(
            state.latest_note_sets().eligible_root(),
            expected.eligible_root()
        );
    }

    #[test]
    fn empty_block_pays_the_leader_note_before_the_roots_are_recorded() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let genesis_note =
            notes::Note::new(10_000, Fr::from(1u64), ZkPublicKey::new(Fr::from(2u64)));
        let mut state =
            LedgerState::from_notes([genesis_note], &test_config, &genesis_parameters());
        state.block_number = 1;
        let reward_commitment = NoteCommitment(Fr::from(0x4444u64));

        let (state, events, _, _) = state
            .try_apply_block_contents::<_, HeaderId>(
                &eras,
                reward_commitment,
                38_051_750_380,
                std::iter::empty::<SignedOps<Preverified, StandardMode>>(),
            )
            .unwrap();

        let expected = CommitmentMmr::new()
            .push(genesis_note.commitment())
            .unwrap()
            .push(reward_commitment)
            .unwrap()
            .frontier_root();
        let ledger_set = state.latest_note_sets().ledger();
        assert_eq!(ledger_set.commitment_root(), expected);
        // The recorded root of block 1 includes the leader note.
        assert!(
            ledger_set
                .tx_commitment_root(&TxBuffer::new(), &expected, 2)
                .is_ok()
        );
        assert_eq!(events, []);
        let block_rewards = &state.cryptarchia_ledger.block_rewards;
        assert_eq!(block_rewards.rewards_reserve(), 999_999_904_870_624_049);
        assert_eq!(block_rewards.rewards_pool(), 0);
        assert_eq!(block_rewards.blend_rewards_pending(), 57_077_625_571);
    }

    #[test]
    fn a_reward_value_differing_from_the_computed_reward_fails_the_block() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());

        for header in [38_051_750_381, 38_051_750_379] {
            let result = state.clone().try_apply_block_contents::<_, HeaderId>(
                &eras,
                NoteCommitment(Fr::from(0x4444u64)),
                header,
                std::iter::empty::<SignedOps<Preverified, StandardMode>>(),
            );

            assert_eq!(
                result.err(),
                Some(LedgerError::WrongRewardValue {
                    header,
                    computed: 38_051_750_380,
                })
            );
        }
    }

    #[test]
    fn block_contents_report_the_leader_note_and_the_note_set_updates() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let genesis_note =
            notes::Note::new(10_000, Fr::from(1u64), ZkPublicKey::new(Fr::from(2u64)));
        let mut state =
            LedgerState::from_notes([genesis_note], &test_config, &genesis_parameters());
        state.block_number = 1;
        let reward_commitment = NoteCommitment(Fr::from(0x4444u64));

        // The empty block reference: stake 10_000, the maximum release, no
        // tips.
        let (_, tx_events, block_events, _) = state
            .try_apply_block_contents::<_, HeaderId>(
                &eras,
                reward_commitment,
                38_051_750_380,
                std::iter::empty::<SignedOps<Preverified, StandardMode>>(),
            )
            .unwrap();

        assert_eq!(tx_events, []);
        assert_eq!(
            block_events,
            vec![
                BlockEvent::LeaderRewardPaid {
                    commitment: reward_commitment,
                    value: 38_051_750_380,
                },
                BlockEvent::NoteSetUpdated(NoteSetUpdate {
                    note_set: NoteSetIndex::Ledger,
                    nullifiers: vec![],
                    commitments: vec![reward_commitment],
                }),
            ]
        );
    }

    #[test]
    fn blend_rewards_pending_is_the_income_the_sdp_ledger_holds() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let mut state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        for _ in 0..2 {
            (state, _, _, _) = apply_contents(state, &eras, []).unwrap();
        }
        assert_eq!(
            state
                .cryptarchia_ledger
                .block_rewards
                .blend_rewards_pending(),
            114_155_251_142
        );
        assert_eq!(
            state.mantle_ledger.sdp.pending_rewards_income(),
            114_155_251_142
        );
    }

    /// The maximum release of a block, the stake being far below target.
    const MAX_RELEASE: Value = 95_129_375_951;
    /// The Blend share of [`MAX_RELEASE`].
    const BLEND_SHARE: Value = 57_077_625_571;

    fn expected_reserve(blocks: Value, returned: Value) -> Value {
        1_000_000_000_000_000_000 - blocks * MAX_RELEASE + returned
    }

    /// Block Rewards, Deterministic Implementation: below the minimum network
    /// size no note is paid, so the Blend share of an epoch waits through the
    /// next epoch and returns to the reserve at the first block of the epoch
    /// after next, never to the pool. A jump over several epochs is a single
    /// first block.
    #[test]
    fn undistributed_blend_share_returns_to_the_reserve_at_the_epoch_after_next() {
        let leader = note();
        let config = config();
        let epoch_length = config.epoch_length();
        let (mut ledger, genesis) = ledger(&[leader], config);
        let stocks = |ledger: &Ledger<HeaderId>, id: &HeaderId| {
            let rewards = &ledger.states[id].cryptarchia_ledger.block_rewards;
            (
                rewards.rewards_reserve(),
                rewards.rewards_pool(),
                rewards.blend_rewards_closed(),
                rewards.blend_rewards_pending(),
            )
        };

        // Epoch 0 earns one share and epoch 1 finds nothing to settle.
        let h_0 = update_ledger(&mut ledger, genesis, 1u64, leader).unwrap();
        assert_eq!(
            stocks(&ledger, &h_0),
            (expected_reserve(1, 0), 0, 0, BLEND_SHARE)
        );
        let h_1 = update_ledger(&mut ledger, h_0, epoch_length, leader).unwrap();
        assert_eq!(
            stocks(&ledger, &h_1),
            (expected_reserve(2, 0), 0, BLEND_SHARE, BLEND_SHARE)
        );

        // The first block of epoch 2 returns the share of epoch 0.
        let h_2 = update_ledger(&mut ledger, h_1, 2 * epoch_length, leader).unwrap();
        assert_eq!(
            stocks(&ledger, &h_2),
            (
                expected_reserve(3, BLEND_SHARE),
                0,
                BLEND_SHARE,
                BLEND_SHARE
            )
        );

        // A later block of epoch 2 settles nothing.
        let h_3 = update_ledger(&mut ledger, h_2, 2 * epoch_length + 1, leader).unwrap();
        assert_eq!(
            stocks(&ledger, &h_3),
            (
                expected_reserve(4, BLEND_SHARE),
                0,
                BLEND_SHARE,
                2 * BLEND_SHARE
            )
        );

        // The jump to epoch 5 returns the share of epoch 1 only: the two shares
        // of epoch 2 wait for the next first block.
        let h_5 = update_ledger(&mut ledger, h_3, 5 * epoch_length, leader).unwrap();
        assert_eq!(
            stocks(&ledger, &h_5),
            (
                expected_reserve(5, 2 * BLEND_SHARE),
                0,
                2 * BLEND_SHARE,
                BLEND_SHARE
            )
        );
        let h_6 = update_ledger(&mut ledger, h_5, 6 * epoch_length, leader).unwrap();
        assert_eq!(
            stocks(&ledger, &h_6),
            (
                expected_reserve(6, 4 * BLEND_SHARE),
                0,
                BLEND_SHARE,
                BLEND_SHARE
            )
        );
    }

    /// Service Reward Distribution: the notes of epoch N are paid at the first
    /// block of epoch N+2 from the Blend share of epoch N, and the remainder of
    /// the division returns to the reserve.
    #[test]
    fn blend_reward_notes_are_paid_from_the_share_of_their_epoch() {
        let leader_utxo = note();
        let (sdp_utxo_key, sdp_utxo) = note_with_sk();
        let config = config();
        let epoch_length = config.epoch_length();
        let (mut ledger, genesis) = ledger(&[leader_utxo, sdp_utxo], config);

        // Declared at epoch 3, so in the snapshot of epoch 5, and active for
        // epoch 5 during epoch 6.
        let h_1 = update_ledger(&mut ledger, genesis, epoch_length, leader_utxo).unwrap();
        let h_2 = update_ledger(&mut ledger, h_1, 2 * epoch_length, leader_utxo).unwrap();
        let (h_3, declare, zk_key) = apply_and_add_utxo_and_declaration(
            &mut ledger,
            h_2,
            3 * epoch_length,
            leader_utxo,
            note(),
            (sdp_utxo_key, sdp_utxo),
        );
        let h_4 = update_ledger(&mut ledger, h_3, 4 * epoch_length, leader_utxo).unwrap();
        let h_5 = update_ledger(&mut ledger, h_4, 5 * epoch_length, leader_utxo).unwrap();
        let epoch5 = ledger.states[&h_5].cryptarchia_ledger.epoch_state.clone();
        let h_6 = apply_and_add_utxo_and_activity(
            &mut ledger,
            h_5,
            6 * epoch_length,
            &epoch5,
            leader_utxo,
            note(),
            declare.id(),
            &zk_key,
            Nonce::new(Epoch::new(3), 1),
        );
        let reserve_of = |ledger: &Ledger<HeaderId>, id: &HeaderId| {
            ledger.states[id]
                .cryptarchia_ledger
                .block_rewards
                .rewards_reserve()
        };
        // The shares of epochs 1 to 4 returned, none of them paid.
        assert_eq!(
            reserve_of(&ledger, &h_6),
            expected_reserve(6, 4 * BLEND_SHARE)
        );

        // One provider, base and premium: floor(BLEND_SHARE / 2) * 2, the
        // remainder 1 returning to the reserve.
        let h_7 = update_ledger(&mut ledger, h_6, 7 * epoch_length, leader_utxo).unwrap();
        assert_eq!(
            reserve_of(&ledger, &h_7),
            expected_reserve(7, 4 * BLEND_SHARE + 1)
        );
        assert_eq!(
            ledger.states[&h_7]
                .cryptarchia_ledger
                .block_rewards
                .rewards_pool(),
            0
        );
    }

    fn transfer_tx(transfers: Vec<TransferOp>) -> SignedOps<Preverified, StandardMode> {
        let proofs = transfers
            .iter()
            .map(|_| {
                OpProof::ZkTransfer(ZkTransferProof::new(CompressedGroth16Proof::from_bytes(
                    &[0u8; 128],
                )))
            })
            .collect();
        SignedOps::from_parts(
            Ops::new(
                FORK_DIGEST,
                TxList::new_unchecked(transfers.into_iter().map(Op::Transfer).collect()),
            ),
            OpProofs::new_unchecked(proofs),
        )
        .unwrap()
        .preverify()
        .unwrap()
    }

    fn spend(nullifier: u64, commitment: u64, root: Fr, excess_value: Value) -> TransferOp {
        TransferOp::new(
            [NoteNullifier(Fr::from(nullifier))].into(),
            [NoteCommitment(Fr::from(commitment))].into(),
            root,
            excess_value,
        )
    }

    #[test]
    fn transfer_spends_an_output_of_an_earlier_operation_of_the_transaction() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let genesis_note = note();
        let state = LedgerState::from_notes([genesis_note], &test_config, &genesis_parameters());
        let root = ledger_root(&state);

        let (_, _, _, _, deferred) = state
            .try_apply_tx_operations::<_, HeaderId>(
                &eras,
                transfer_tx(vec![spend(1, 10, root, 0), spend(2, 11, root, 0)]),
            )
            .unwrap();

        let extended = CommitmentMmr::new()
            .push(genesis_note.commitment())
            .unwrap()
            .push(NoteCommitment(Fr::from(10u64)))
            .unwrap()
            .frontier_root();
        let tx_commitment_roots: Vec<Fr> = deferred
            .zk_transfers()
            .iter()
            .map(|deferred| deferred.inputs().tx_commitment_root.into_inner())
            .collect();
        assert_eq!(tx_commitment_roots, vec![root, extended]);
    }

    /// Verifying an Operation extends the roots its proofs name over the
    /// commitments the Operations before buffered. That work is priced, and
    /// held to the gas a transaction can have, before it is done: a transaction
    /// that cannot pay for it is refused before its Operation is verified.
    #[test]
    fn root_extensions_are_held_to_the_transaction_gas_before_verification() {
        let genesis_note = note();
        let apply_under = |max_gas: u64, second_root: Option<Fr>| {
            let test_config = Config {
                execution_market: ExecutionMarketConfig {
                    max_gas_per_block: MaxGasPerBlock::new(max_gas).unwrap(),
                    ..config().execution_market
                },
                ..config()
            };
            let state =
                LedgerState::from_notes([genesis_note], &test_config, &genesis_parameters());
            let root = ledger_root(&state);
            // The second Transfer extends the root over the output of the
            // first.
            let tx = transfer_tx(vec![
                spend(1, 10, root, 0),
                spend(2, 11, second_root.unwrap_or(root), 0),
            ]);
            state
                .try_apply_tx_operations::<_, HeaderId>(&single_era(test_config), tx)
                .map(|(_, _, gas, _, _)| gas)
        };
        let limit = u64::from(config().execution_market.max_gas_per_block);
        let gas = apply_under(limit, None).unwrap();

        assert_eq!(apply_under(gas.into_inner(), None), Ok(gas));
        let over_budget = Err(LedgerError::TooMuchTransactionExecutionGas {
            gas,
            limit: Gas::new(gas.into_inner() - 1),
        });
        assert_eq!(apply_under(gas.into_inner() - 1, None), over_budget);
        // A root verification would refuse, so the budget refused the
        // transaction before verifying the second Transfer.
        assert_eq!(
            apply_under(gas.into_inner() - 1, Some(Fr::from(12_345u64))),
            over_budget
        );
    }

    #[test]
    fn transactions_of_a_block_do_not_chain() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let root = ledger_root(&state);
        let (state, _, _, _, _) = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, transfer_tx(vec![spend(1, 10, root, 0)]))
            .unwrap();
        let unrecorded = ledger_root(&state);

        let (_, _, _, _, deferred) = state
            .clone()
            .try_apply_tx_operations::<_, HeaderId>(&eras, transfer_tx(vec![spend(2, 11, root, 0)]))
            .unwrap();
        assert_eq!(
            deferred.zk_transfers()[0]
                .inputs()
                .tx_commitment_root
                .into_inner(),
            root
        );

        assert_eq!(
            state
                .try_apply_tx_operations::<_, HeaderId>(
                    &eras,
                    transfer_tx(vec![spend(2, 11, unrecorded, 0)])
                )
                .err(),
            Some(LedgerError::VerificationError(
                VerificationError::TransferVerificationError(TransferError::NoteSet(
                    NoteSetError::UnknownRoot(unrecorded)
                ))
            ))
        );
    }

    #[test]
    fn a_nullifier_spent_by_an_earlier_transaction_of_the_block_is_rejected() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let mut state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        update_ledger_prices(&mut state, 1, 1);
        let root = ledger_root(&state);
        let gas_context =
            OpsGasContext::from_channels(&Channels::new(), state.get_gas_prices(), GAS_PROFILE);
        let fees = transfer_tx(vec![spend(1, 10, root, 0)])
            .op_refs()
            .total_gas_cost(&gas_context)
            .unwrap()
            .into_inner();
        let first = transfer_tx(vec![spend(1, 10, root, fees)]);
        let second = transfer_tx(vec![spend(1, 11, root, fees)]);
        let other = transfer_tx(vec![spend(2, 12, root, fees)]);

        assert_eq!(
            apply_contents(
                state.clone(),
                &eras,
                [first.clone(), other.clone(), second.clone()],
            )
            .err(),
            Some(LedgerError::VerificationError(
                VerificationError::TransferVerificationError(TransferError::NoteSet(
                    NoteSetError::AlreadySpent(NoteNullifier(Fr::ONE))
                ))
            ))
        );

        // In the next block the nullifier is still spent, the other one too.
        let (state, _, _, _) = apply_contents(state, &eras, [first, other]).unwrap();
        let ledger_set = state.latest_note_sets().ledger();
        assert!(
            ledger_set
                .contains_nullifier(&NoteNullifier(Fr::ONE))
                .unwrap()
        );
        assert!(
            ledger_set
                .contains_nullifier(&NoteNullifier(Fr::from(2u64)))
                .unwrap()
        );
        assert_eq!(
            apply_contents(state, &eras, [second]).err(),
            Some(LedgerError::VerificationError(
                VerificationError::TransferVerificationError(TransferError::NoteSet(
                    NoteSetError::AlreadySpent(NoteNullifier(Fr::ONE))
                ))
            ))
        );
    }

    #[test]
    fn transaction_balance_sums_the_excess_values() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let root = ledger_root(&state);
        let (_, balance, _, _, _) = state
            .try_apply_tx_operations::<_, HeaderId>(
                &eras,
                transfer_tx(vec![spend(1, 10, root, 6), spend(2, 11, root, 7)]),
            )
            .unwrap();
        assert_eq!(balance, 13);
    }

    #[test]
    fn transaction_balance_above_u64_is_rejected() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let root = ledger_root(&state);
        assert_eq!(
            state
                .try_apply_tx_operations::<_, HeaderId>(
                    &eras,
                    transfer_tx(vec![spend(1, 10, root, u64::MAX), spend(2, 11, root, 1)]),
                )
                .err(),
            Some(LedgerError::BalanceOverflow)
        );
    }

    // One SDP Operation proven by a zero ZkTransfer and signed by the provider
    // of `SDPDeclareOp::sample()`.
    fn provider_signed_tx(op: Op) -> SignedOps<Preverified, StandardMode> {
        let ops = Ops::new(FORK_DIGEST, [op]);
        let signature = Ed25519Key::from_bytes(&[24; 32])
            .sign_payload(TxHashView::from(ops.hash()).as_bytes().as_ref());
        let proof = ZkAndEd25519Proof::new(
            ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
            signature,
        );
        SignedOps::from_parts(ops, OpProofs::from([OpProof::ZkAndEd25519Sigs(proof)]))
            .unwrap()
            .preverify()
            .unwrap()
    }

    fn service_note_root(declare: &SDPDeclareOp) -> Fr {
        CommitmentMmr::new()
            .push(declare.service_note().commitment())
            .unwrap()
            .frontier_root()
    }

    #[test]
    fn sdp_declare_excess_does_not_pay_fees() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let root = ledger_root(&state);
        let declare = SDPDeclareOp {
            commitment_merkle_root: root,
            ..SDPDeclareOp::sample()
        };

        let (state, balance, _, _, deferred) = state
            .try_apply_tx_operations::<_, HeaderId>(
                &eras,
                provider_signed_tx(Op::SDPDeclare(declare.clone())),
            )
            .unwrap();

        assert_eq!(balance, 0);
        let public = deferred.zk_transfers()[0].inputs();
        assert_eq!(public.excess_value.into_inner(), Fr::from(45u64));
        assert_eq!(public.tx_commitment_root.into_inner(), root);
        let sets = state.latest_note_sets();
        assert!(
            sets.ledger()
                .contains_nullifier(&NoteNullifier(Fr::from(26u64)))
                .unwrap()
        );
        assert_eq!(sets.sdp().commitment_root(), service_note_root(&declare));
        assert!(
            state
                .mantle_ledger()
                .sdp_ledger()
                .get_declaration(&declare.id())
                .is_some()
        );
    }

    #[test]
    fn sdp_withdraw_excess_adds_to_the_balance() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let mut state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let declare = SDPDeclareOp::sample();
        let (mantle_ledger, note_sets, _) = state
            .mantle_ledger
            .clone()
            .try_apply_sdp_declaration(
                SignedOperation::new(declare.clone(), ZkAndEd25519Proof::sample())
                    .into_state_trusted(),
                state.latest_note_sets().clone(),
                &test_config,
            )
            .unwrap();
        state.mantle_ledger = mantle_ledger;
        state.cryptarchia_ledger = state.cryptarchia_ledger.update_note_sets(note_sets);
        let root_before = ledger_root(&state);
        let withdraw = SDPWithdrawOp {
            declaration_id: declare.id(),
            ..SDPWithdrawOp::sample()
        };

        let (state, balance, _, _, deferred) = state
            .try_apply_tx_operations::<_, HeaderId>(
                &eras,
                provider_signed_tx(Op::SDPWithdraw(withdraw)),
            )
            .unwrap();

        assert_eq!(balance, 47);
        assert_eq!(
            deferred.zk_transfers()[0]
                .inputs()
                .tx_commitment_root
                .into_inner(),
            service_note_root(&declare)
        );
        assert!(
            state
                .latest_note_sets()
                .sdp()
                .contains_nullifier(&NoteNullifier(Fr::from(28u64)))
                .unwrap()
        );
        assert_eq!(ledger_root(&state), root_before);
        // The outputs wait, with no input, for the removal of the declaration.
        assert_eq!(
            state
                .cryptarchia_ledger
                .pending_withdrawals
                .iter()
                .map(|pending| (
                    pending.note_set_index,
                    pending.inputs.len(),
                    pending.outputs.clone()
                ))
                .collect::<Vec<_>>(),
            vec![(
                NoteSetIndex::Sdp,
                0,
                [NoteCommitment(Fr::from(46u64))].into()
            )]
        );
    }

    #[test]
    fn verification_helper_reads_the_epoch_of_the_applied_header() {
        use lb_core::mantle::transactions::OperationVerificationHelper as _;

        let leader = note();
        let config = config();
        let epoch_length = config.epoch_length();
        let (mut ledger, genesis) = ledger(&[leader], config);
        let block = update_ledger(&mut ledger, genesis, epoch_length, leader).unwrap();

        let state = ledger.state(&block).unwrap();
        let tx_notes = TxNoteState::new();
        let helper = MantleOperationVerificationHelper::new(
            &state.mantle_ledger,
            &state.cryptarchia_ledger,
            &tx_notes,
            state.block_number,
            ledger.era_schedule(),
        );
        assert_eq!(helper.get_epoch(), Epoch::new(1));
    }

    #[test]
    fn withdrawal_outputs_enter_the_ledger_set_the_epoch_after_withdraw_at() {
        let leader_utxo = note();
        let config = config();
        let epoch_length = config.epoch_length();
        let (mut ledger, genesis) = ledger(&[leader_utxo], config.clone());

        // Declared and withdrawn in epoch 1: `withdraw_at = 3`, released in the
        // first block of epoch 4.
        let declare = SDPDeclareOp::sample();
        let withdraw = SDPWithdrawOp {
            declaration_id: declare.id(),
            ..SDPWithdrawOp::sample()
        };
        let h_1 = cryptarchia::tests::update_ledger_amended(
            &mut ledger,
            genesis,
            epoch_length,
            leader_utxo,
            |mut state| {
                let (mantle_ledger, note_sets, _) = state
                    .mantle_ledger
                    .clone()
                    .try_apply_sdp_declaration(
                        SignedOperation::new(declare.clone(), ZkAndEd25519Proof::sample())
                            .into_state_trusted(),
                        state.latest_note_sets().clone(),
                        &config,
                    )
                    .unwrap();
                let (mantle_ledger, note_sets, pending_withdrawals, _) = mantle_ledger
                    .try_apply_sdp_withdraw(
                        SignedOperation::new(withdraw, ZkAndEd25519Proof::sample())
                            .into_state_trusted(),
                        note_sets,
                        state.cryptarchia_ledger.pending_withdrawals.clone(),
                        Slot::from(4 * epoch_length),
                        &config,
                    )
                    .unwrap();
                state.mantle_ledger = mantle_ledger;
                state.cryptarchia_ledger =
                    state.cryptarchia_ledger.clone().update_note_sets(note_sets);
                state.cryptarchia_ledger.pending_withdrawals = pending_withdrawals;
                state
            },
        )
        .unwrap();
        let ledger_set_before = ledger.states[&h_1].latest_note_sets().ledger().clone();

        // Every block also pays its leader, under the commitment its header
        // names.
        let leader_note = NoteCommitment(Fr::ZERO);
        let h_2 = update_ledger(&mut ledger, h_1, 2 * epoch_length, leader_utxo).unwrap();
        let h_3 = update_ledger(&mut ledger, h_2, 3 * epoch_length, leader_utxo).unwrap();
        assert_eq!(
            ledger_root(&ledger.states[&h_3]),
            ledger_set_before
                .clone()
                .execute_adding(&[leader_note, leader_note])
                .unwrap()
                .commitment_root()
        );
        let h_4 = update_ledger(&mut ledger, h_3, 4 * epoch_length, leader_utxo).unwrap();
        assert_eq!(
            ledger_root(&ledger.states[&h_4]),
            ledger_set_before
                .execute_adding(&[
                    leader_note,
                    leader_note,
                    NoteCommitment(Fr::from(46u64)),
                    leader_note
                ])
                .unwrap()
                .commitment_root()
        );
        assert!(
            ledger.states[&h_4]
                .mantle_ledger()
                .sdp_ledger()
                .get_declaration(&declare.id())
                .is_none()
        );
    }

    /// The genesis epoch-state active-declarations snapshots must be seeded
    /// from the genesis SDP ledger, not left as the empty default the
    /// cryptarchia genesis constructor initializes them with.
    #[test]
    fn genesis_seeds_epoch_state_sdp_from_mantle() {
        let config = config();
        let ledger = LedgerState::from_notes([note()], &config, &genesis_parameters());

        let expected_for_epoch_0 = ledger
            .mantle_ledger
            .sdp
            .active_declarations(0.into(), &config.sdp_config.service_params);
        let expected_for_epoch_1 = ledger
            .mantle_ledger
            .sdp
            .active_declarations(1.into(), &config.sdp_config.service_params);

        assert_eq!(
            *ledger.epoch_state().active_declarations,
            expected_for_epoch_0
        );
        assert_eq!(
            *ledger.next_epoch_state().active_declarations,
            expected_for_epoch_1
        );
    }

    fn cryptarchia_inscription() -> InscriptionOp {
        InscriptionOp {
            channel_id: GENESIS_CHANNEL_ID,
            inscription: Inscription::new_unchecked(
                GenesisParameters {
                    chain_id: "test-chain".to_owned().try_into().unwrap(),
                    start_time: GenesisTime::new(1000),
                    ..genesis_parameters()
                }
                .encode_to_vec(),
            ),
            parent: MsgId::root(),
            signer: UnverifiedEd25519PublicKey::from_bytes(&[0; 32]).unwrap(),
            mini_blocks: MiniBlocks::default(),
        }
    }

    // A genesis transaction holding these notes and a Blend declaration.
    fn genesis_tx_of(allocations: &[GenesisAllocation; 9], declaration: SDPDeclareOp) -> GenesisTx {
        GenesisBlockBuilder::new()
            .add_notes(*allocations)
            .set_inscription(cryptarchia_inscription())
            .add_declaration(declaration)
            .build()
            .unwrap()
            .genesis_tx()
            .clone()
    }

    // Nine distributed notes and a Blend declaration, which consumes none of
    // them. The last note holds what the supply rule leaves.
    fn genesis_with_a_declaration() -> (GenesisTx, [GenesisAllocation; 9], SDPDeclareOp) {
        let declaration = SDPDeclareOp {
            inputs: InputNullifiers::default(),
            commitment_merkle_root: CommitmentMmr::new().frontier_root(),
            amount: 1_000,
            ..SDPDeclareOp::sample()
        };
        let allocations: [GenesisAllocation; 9] = core::array::from_fn(|i| GenesisAllocation {
            value: if i == 8 {
                GENESIS_STAKE_SUPPLY - 36_000 - declaration.amount
            } else {
                1_000 * (i as u64 + 1)
            },
            public_key: ZkPublicKey::new(Fr::from(100 + i as u64)),
        });
        (
            genesis_tx_of(&allocations, declaration.clone()),
            allocations,
            declaration,
        )
    }

    #[test]
    fn genesis_records_the_roots_after_the_whole_transaction() {
        let config = config();
        let (tx, allocations, declaration) = genesis_with_a_declaration();
        // The initial notes, created from the distribution inscription.
        let distribution_op_id = tx.distribution_inscription().operation().op_id();
        let (state, _) = LedgerState::from_genesis_tx::<HeaderId>(tx, &config).unwrap();

        let ledger_set = state.latest_note_sets().ledger();
        let ledger_root = allocations
            .iter()
            .enumerate()
            .fold(CommitmentMmr::new(), |mmr, (index, allocation)| {
                mmr.push(allocation.note(&distribution_op_id, index).commitment())
                    .unwrap()
            })
            .frontier_root();
        assert_eq!(ledger_set.commitment_root(), ledger_root);
        // The declaration consumed no note, so the nullifier tree still holds
        // its single sentinel leaf.
        assert_eq!(
            ledger_set.nullifier_root().unwrap(),
            NoteSets::new().ledger().nullifier_root().unwrap()
        );
        // A block 1 transaction sees the recorded root alone.
        assert_eq!(
            ledger_set.tx_commitment_root(&TxBuffer::new(), &ledger_root, 1),
            Ok(ledger_root)
        );
        assert_eq!(
            state.latest_note_sets().sdp().commitment_root(),
            CommitmentMmr::new()
                .push(declaration.service_note().commitment())
                .unwrap()
                .frontier_root()
        );
        assert!(
            state
                .mantle_ledger()
                .sdp_ledger()
                .get_declaration(&declaration.id())
                .is_some()
        );
        // The genesis channel exists before Genesis with the first channel note
        // set, which the genesis inscriptions leave empty.
        assert_eq!(
            state
                .latest_note_sets()
                .channel(&GENESIS_CHANNEL_ID)
                .cloned()
                .map(TypedNoteSet::into_inner),
            Some(NoteSet::empty())
        );

        // C_LEAD of epochs 0 and 1 is the eligible root after the genesis
        // transaction.
        let eligible_root = state.latest_note_sets().eligible_root();
        assert_ne!(eligible_root, NoteSets::new().eligible_root());
        assert_eq!(state.epoch_state().eligible_root(), eligible_root);
        assert_eq!(state.next_epoch_state().eligible_root(), eligible_root);

        // The Blend leader inputs were taken from that epoch state, not from
        // the sets before the declarations.
        let rewards_params = &config.sdp_config.service_rewards_params;
        let sdp = state.mantle_ledger().sdp_ledger().clone();
        assert_eq!(
            sdp.clone().with_genesis_epoch_state(
                rewards_params,
                state.epoch_state(),
                &config.genesis_epoch_slots()
            ),
            sdp
        );
        let before_declarations = EpochState {
            note_sets: NoteSets::new(),
            ..state.epoch_state().clone()
        };
        assert_ne!(
            sdp.clone().with_genesis_epoch_state(
                rewards_params,
                &before_declarations,
                &config.genesis_epoch_slots()
            ),
            sdp
        );
    }

    #[test]
    fn genesis_total_stake_is_the_distribution_and_the_declared_amounts() {
        let config = config();
        let (tx, allocations, declaration) = genesis_with_a_declaration();
        let (state, _) = LedgerState::from_genesis_tx::<HeaderId>(tx, &config).unwrap();
        let distributed: Value = allocations.iter().map(|allocation| allocation.value).sum();
        // Initial Epoch State item 3: D counts the amounts of the declarations.
        assert_eq!(
            state.epoch_state().total_stake(),
            distributed + declaration.amount
        );
        assert_eq!(
            state.next_epoch_state().total_stake(),
            distributed + declaration.amount
        );

        assert_eq!(
            CryptarchiaLedger::genesis_total_stake::<HeaderId>([u64::MAX, 1], []),
            Err(LedgerError::BalanceOverflow)
        );
        assert_eq!(
            CryptarchiaLedger::genesis_total_stake::<HeaderId>([u64::MAX], [1]),
            Err(LedgerError::BalanceOverflow)
        );
    }

    // Mantle Ledger Initialization: the values of the published distribution,
    // the amounts of the declarations, the pow reward pool and the rewards
    // reserve must sum to the maximum supply.
    #[test]
    fn genesis_rejects_a_total_other_than_the_maximum_supply() {
        let (_, allocations, declaration) = genesis_with_a_declaration();
        let rejected_with = |total| {
            Some(LedgerError::<HeaderId>::GenesisSupplyMismatch {
                total,
                expected: GENESIS_STAKE_SUPPLY,
            })
        };

        let mut short = allocations;
        short[8].value -= 1;
        assert_eq!(
            LedgerState::from_genesis_tx::<HeaderId>(
                genesis_tx_of(&short, declaration.clone()),
                &config()
            )
            .err(),
            rejected_with(GENESIS_STAKE_SUPPLY - 1)
        );

        let over_declared = SDPDeclareOp {
            amount: declaration.amount + 1,
            ..declaration
        };
        assert_eq!(
            LedgerState::from_genesis_tx::<HeaderId>(
                genesis_tx_of(&allocations, over_declared),
                &config()
            )
            .err(),
            rejected_with(GENESIS_STAKE_SUPPLY + 1)
        );
    }

    // Mantle Ledger Initialization: the pool starts with what the inscription
    // holds.
    #[test]
    fn genesis_seeds_the_pow_reward_pool_with_the_inscribed_balance() {
        let config = config();
        let (tx, _, _) = genesis_with_a_declaration();
        let (state, _) = LedgerState::from_genesis_tx::<HeaderId>(tx, &config).unwrap();
        assert_eq!(
            state.mantle_ledger().pow,
            PowState::from_reward_pool_and_config(GENESIS_POW_REWARD_POOL, &config)
        );
    }

    // The pool and the reserve the genesis starts with may not hold more than
    // its maximum supply.
    #[test]
    fn genesis_rejects_reserves_above_the_maximum_supply() {
        let (_, allocations, declaration) = genesis_with_a_declaration();
        let parameters = GenesisParameters {
            rewards_reserve: MAX_SUPPLY,
            ..genesis_parameters()
        };
        let block = GenesisBlockBuilder::new()
            .add_notes(allocations)
            .set_inscription(InscriptionOp {
                inscription: Inscription::new_unchecked(parameters.encode_to_vec()),
                ..cryptarchia_inscription()
            })
            .add_declaration(declaration)
            .build()
            .unwrap();
        assert_eq!(
            LedgerState::from_genesis_tx::<HeaderId>(block.genesis_tx().clone(), &config()).err(),
            Some(LedgerError::GenesisReservesExceedMaxSupply)
        );
    }
    #[test]
    fn genesis_initializes_the_block_reward_stocks() {
        let (tx, _, _) = genesis_with_a_declaration();
        let (state, _) = LedgerState::from_genesis_tx::<HeaderId>(tx, &config()).unwrap();
        let block_rewards = &state.cryptarchia_ledger.block_rewards;
        assert_eq!(block_rewards.rewards_reserve(), GENESIS_REWARDS_RESERVE);
        assert_eq!(block_rewards.rewards_pool(), 0);
        assert_eq!(block_rewards.blend_rewards_closed(), 0);
        assert_eq!(block_rewards.blend_rewards_pending(), 0);
        assert!(
            block_rewards
                .pooled_fees_window()
                .iter()
                .all(|fees| *fees == 0)
        );
    }

    // Genesis Validation Exemptions 1: the placeholder ZkTransfer and signature
    // of a declaration are not verified.
    #[test]
    fn genesis_accepts_a_declaration_with_placeholder_proofs() {
        let (tx, _, declaration) = genesis_with_a_declaration();
        let (state, _) = LedgerState::from_genesis_tx::<HeaderId>(tx, &config()).unwrap();
        assert!(
            state
                .mantle_ledger()
                .sdp_ledger()
                .get_declaration(&declaration.id())
                .is_some()
        );
    }

    #[test]
    fn genesis_rejects_a_second_declaration_of_a_provider_id_or_zk_id() {
        use lb_core::sdp::{ProviderId, ServiceType};

        let declaration = |provider_seed: u8, zk_id: u64| SDPDeclareOp {
            provider_id: ProviderId(Ed25519Key::from_bytes(&[provider_seed; 32]).public_key()),
            zk_id: ZkPublicKey::new(Fr::from(zk_id)),
            inputs: InputNullifiers::default(),
            commitment_merkle_root: CommitmentMmr::new().frontier_root(),
            amount: 1_000,
            ..SDPDeclareOp::sample()
        };
        let apply = |second: SDPDeclareOp| {
            let block = GenesisBlockBuilder::new()
                .add_note(GenesisAllocation {
                    value: GENESIS_STAKE_SUPPLY - 2_000,
                    public_key: ZkPublicKey::new(Fr::from(1u64)),
                })
                .set_inscription(cryptarchia_inscription())
                .add_declaration(declaration(1, 7))
                .add_declaration(second)
                .unwrap()
                .build()
                .unwrap();
            LedgerState::from_genesis_tx::<HeaderId>(block.genesis_tx().clone(), &config())
                .map(|_| ())
        };

        assert_eq!(
            apply(declaration(1, 8)),
            Err(LedgerError::Mantle(mantle::Error::Sdp(
                SdpError::DuplicateProviderId {
                    service_type: ServiceType::BlendNetwork,
                    provider_id: Box::new(declaration(1, 8).provider_id),
                }
                .into()
            )))
        );
        assert_eq!(
            apply(declaration(2, 7)),
            Err(LedgerError::Mantle(mantle::Error::Sdp(
                SdpError::DuplicateDeclaration(declaration(2, 7).id()).into()
            )))
        );
        assert_eq!(apply(declaration(2, 8)), Ok(()));
    }

    fn create_test_keys_with_seed(seed: u8) -> (Ed25519Key, Ed25519PublicKey) {
        let signing_key = Ed25519Key::from_bytes(&[seed; 32]);
        let verifying_key = signing_key.public_key();
        (signing_key, verifying_key)
    }

    fn update_ledger_prices(ledger_state: &mut LedgerState, new_execution: u64, new_storage: u64) {
        ledger_state.cryptarchia_ledger = ledger_state
            .cryptarchia_ledger
            .clone()
            .set_storage_price(new_storage.into());
        ledger_state.cryptarchia_ledger = ledger_state
            .cryptarchia_ledger
            .clone()
            .set_execution_base_fee(new_execution.into());
    }

    enum Key {
        Ed25519(Ed25519Key),
        MultiSequencer(ChannelMultiSigProof),
    }

    fn create_signed_tx(op: Op, signing_key: &Key) -> SignedOps<Preverified, StandardMode> {
        create_multi_signed_tx(vec![op], vec![signing_key])
    }

    fn create_multi_signed_tx(
        ops_vec: Vec<Op>,
        signing_keys: Vec<&Key>,
    ) -> SignedOps<Preverified, StandardMode> {
        let ops = Ops::new(FORK_DIGEST, TxList::new_unchecked(ops_vec));

        let tx_hash = ops.hash();
        let ops_proofs = signing_keys
            .into_iter()
            .zip(ops.iter())
            .map(|(key, _)| match key {
                Key::Ed25519(key) => OpProof::ChannelInscribe(ChannelInscribeProof::without_steps(
                    key.sign_payload(tx_hash.as_signing_bytes()),
                )),
                Key::MultiSequencer(proof) => OpProof::ChannelMultiSigProof(proof.clone()),
            })
            .collect::<Vec<_>>();
        let ops_proofs = OpProofs::new_unchecked(ops_proofs);
        SignedOps::from_parts(ops, ops_proofs)
            .unwrap()
            .preverify()
            .expect("Test transaction should have valid signatures")
    }

    // The first configuration of a channel, which creates it accrediting the
    // signing key alone.
    fn default_channel(id: ChannelId, signing_key: &Ed25519Key) -> ChannelConfigOp {
        ChannelConfigOp::new(
            id,
            MsgId::root(),
            signing_key.public_key().into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
        )
        .unwrap()
    }

    fn create_channel(
        ledger_state: LedgerState,
        eras: &EraScheduledConfig,
        id: ChannelId,
        signing_key: &Ed25519Key,
    ) -> LedgerState {
        let tx = create_genesis_config_tx(default_channel(id, signing_key));
        ledger_state
            .try_apply_tx_operations::<_, HeaderId>(eras, tx)
            .unwrap()
            .0
    }

    // A channel that does not exist yet accredits no key, so its configuration
    // is verified against a threshold of 0 and must carry an empty proof.
    fn create_genesis_config_tx(
        config_op: ChannelConfigOp,
    ) -> SignedOps<Preverified, StandardMode> {
        create_signed_tx(
            Op::ChannelConfig(config_op),
            &Key::MultiSequencer(ChannelMultiSigProof::empty()),
        )
    }

    fn create_config_tx(
        config_op: ChannelConfigOp,
        signing_key: &Ed25519Key,
    ) -> SignedOps<Preverified, StandardMode> {
        let ops = Ops::new(FORK_DIGEST, [Op::ChannelConfig(config_op.clone())]);
        let config_tx_hash = ops.hash();
        let config_proof = ChannelMultiSigProof::new(IndexedSignatures::from((
            0,
            signing_key.sign_payload(config_tx_hash.as_signing_bytes()),
        )));

        create_signed_tx(
            Op::ChannelConfig(config_op),
            &Key::MultiSequencer(config_proof),
        )
    }

    #[expect(clippy::too_many_arguments, reason = "test fn")]
    fn apply_and_add_utxo_and_activity(
        ledger: &mut Ledger<HeaderId>,
        parent: HeaderId,
        slot: impl Into<Slot>,
        target_epoch_state: &EpochState,
        utxo_proof: notes::Note,
        utxo_add: notes::Note,
        declaration_id: DeclarationId,
        zk_key: &ZkKey,
        nonce: Nonce,
    ) -> HeaderId {
        let id = apply_and_add_utxo(ledger, parent, slot, utxo_proof, utxo_add);
        let current_epoch_state = ledger
            .states
            .get(&id)
            .unwrap()
            .cryptarchia_ledger
            .epoch_state
            .clone();

        let eras = ledger.era_schedule();
        let config = eras.genesis().parameters.clone();
        let target_epoch_slots = eras.starting_slot_for_epoch(target_epoch_state.epoch)
            ..=eras.last_slot_for_epoch(target_epoch_state.epoch);
        let active_op = SDPActiveOp {
            declaration_id,
            nonce,
            metadata: ActivityMetadata::Blend(Box::new(generate_activity_proof(
                zk_key,
                target_epoch_state,
                &target_epoch_slots,
                &current_epoch_state,
                &config.sdp_config.service_rewards_params.blend,
            ))),
        };
        let signed_operation =
            SignedOperation::new(active_op, Ed25519Signature::zero()).into_state_trusted();

        let block_ledger = ledger.states.get_mut(&id).unwrap();
        block_ledger.mantle_ledger = block_ledger
            .mantle_ledger
            .clone()
            .try_apply_sdp_active(signed_operation, &config)
            .unwrap()
            .0;
        id
    }

    #[test]
    fn test_ledger_creation() {
        let (ledger, genesis_id, (_, genesis_note)) = create_test_ledger();
        let state = ledger.state(&genesis_id).unwrap();
        let expected = CommitmentMmr::new()
            .push(genesis_note.commitment())
            .unwrap()
            .frontier_root();
        assert_eq!(ledger_root(state), expected);
        assert_eq!(state.slot(), 0.into());
    }

    #[test]
    fn test_ledger_try_update_with_transaction() {
        let (mut ledger, genesis_id, (secret_key, genesis_note)) = create_test_ledger();
        let root = ledger_root(ledger.state(&genesis_id).unwrap());
        let (mmr, path) = CommitmentMmr::new()
            .push_with_paths(genesis_note.commitment(), &mut [])
            .unwrap();
        assert_eq!(mmr.frontier_root(), root);
        let nullifier = derive_note_nullifier(
            &genesis_note.commitment(),
            &ZkKey::new(secret_key).nullifier_key(),
        );

        // The fee depends on the encoded size only, so a draft with placeholder
        // values prices it.
        let draft = Ops::new(
            FORK_DIGEST,
            [Op::Transfer(TransferOp::new(
                [nullifier].into(),
                [NoteCommitment(Fr::ZERO)].into(),
                root,
                0,
            ))],
        );
        let gas_context =
            OpsGasContext::from_channels(&Channels::new(), GasPrices::new(1, 1), GAS_PROFILE);
        let fees = draft
            .by_ref()
            .total_gas_cost(&gas_context)
            .unwrap()
            .into_inner();
        let output = notes::Note::new(
            genesis_note.value.checked_sub(fees).unwrap(),
            Fr::from(5u64),
            ZkPublicKey::new(Fr::from(1u64)),
        );
        let ops = Ops::new(
            FORK_DIGEST,
            [Op::Transfer(TransferOp::new(
                [nullifier].into(),
                [output.commitment()].into(),
                root,
                fees,
            ))],
        );
        let msg = *TxHashView::from(ops.hash()).as_fr();
        let proof = prove_transfer(&[(genesis_note, secret_key, path)], &[output], root, msg);
        let tx = SignedOps::from_parts(
            ops,
            OpProofs::from([OpProof::ZkTransfer(ZkTransferProof::new(proof))]),
        )
        .unwrap()
        .preverify()
        .unwrap();
        let mut leader_proof = generate_proof(
            &ledger.state(&genesis_id).unwrap().cryptarchia_ledger,
            &note(),
            Slot::from(1u64),
        );
        leader_proof.reward_value = cryptarchia::tests::computed_reward_value(
            &ledger,
            genesis_id,
            Slot::from(1u64),
            &leader_proof,
            &UncleSlots::default(),
            [tx.clone()],
        )
        .unwrap();

        let new_id = [1; 32];
        let update = ledger
            .prepare_update(
                new_id,
                genesis_id,
                Slot::from(1u64),
                &leader_proof.entropy(),
                leader_proof.reward_commitment(),
                leader_proof.reward_value(),
                &UncleSlots::default(),
                std::iter::once(tx),
            )
            .unwrap()
            .verify_batch_proofs()
            .unwrap();
        // A transfer emits no transaction event, the block events remain.
        assert!(
            !ledger
                .commit_update(update)
                .unwrap()
                .iter()
                .any(|event| matches!(event, lb_core::events::Event::Tx(_)))
        );

        let ledger_set = ledger.state(&new_id).unwrap().latest_note_sets().ledger();
        assert!(ledger_set.contains_nullifier(&nullifier).unwrap());
        assert_eq!(
            ledger_set.commitment_root(),
            mmr.push(output.commitment())
                .unwrap()
                .push(NoteCommitment(Fr::ZERO))
                .unwrap()
                .frontier_root()
        );
    }

    #[test]
    fn test_channel_inscribe_operation() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([2; 32]);

        let inscribe_op = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![1, 2, 3, 4]),
            parent: MsgId::root(),
            signer: verifying_key.into_unverified(),
            mini_blocks: MiniBlocks::default(),
        };
        let tx = create_signed_tx(
            Op::ChannelInscribe(inscribe_op.clone()),
            &Key::Ed25519(signing_key.clone()),
        );

        // Only a configuration creates a channel
        assert!(matches!(
            state
                .clone()
                .try_apply_tx_operations::<_, HeaderId>(&eras, tx.clone()),
            Err(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(
                    mantle::channel::Error::ChannelNotFound { .. }
                )
            ))
        ));

        let state = create_channel(state, &eras, channel_id, &signing_key);
        let (new_state, _, _, events, deferred_proofs) = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, tx)
            .unwrap();
        deferred_proofs.verify().unwrap();

        assert_eq!(
            new_state
                .mantle_ledger
                .channels()
                .channel_state(&channel_id)
                .map(|state| state.data().tip_message),
            Some(inscribe_op.id())
        );
        assert_eq!(
            new_state
                .latest_note_sets()
                .channel(&channel_id)
                .cloned()
                .map(TypedNoteSet::into_inner),
            Some(NoteSet::empty())
        );
        assert_eq!(events, []);
    }

    #[test]
    fn a_block_is_held_to_the_transaction_limits_of_its_era() {
        let (signing_key, verifying_key) = create_test_keys();
        let tx = create_signed_tx(
            Op::ChannelInscribe(InscriptionOp {
                channel_id: ChannelId::from([2; 32]),
                inscription: Inscription::new_unchecked(vec![1, 2, 3, 4]),
                parent: MsgId::root(),
                signer: verifying_key.into_unverified(),
                mini_blocks: MiniBlocks::default(),
            }),
            &Key::Ed25519(signing_key),
        );
        let size = tx.storage_size();
        let apply_under = |test_config: Config| {
            let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
            apply_contents(state, &single_era(test_config), [tx.clone()]).err()
        };

        assert_eq!(
            apply_under(Config {
                max_transactions: 0,
                ..config()
            }),
            Some(LedgerError::TooManyTransactions { max: 0 })
        );
        assert_eq!(
            apply_under(Config {
                max_transactions_size: size as u32 - 1,
                ..config()
            }),
            Some(LedgerError::TransactionsTooLarge {
                size,
                max: size as u32 - 1,
            })
        );
    }

    /// A block rebuilt from a proposal takes its transactions from the mempool,
    /// which decoded them under the era that admitted them, so applying them is
    /// what holds their data to the era of the block.
    #[test]
    fn operation_data_is_held_to_the_limit_of_the_era_of_the_block() {
        let test_config = Config {
            max_op_data_size: 4,
            ..config()
        };
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([4; 32]);
        let state = create_channel(state, &eras, channel_id, &signing_key);
        let refused = Some(LedgerError::OpDataTooLarge { size: 5, max: 4 });

        let inscription = create_signed_tx(
            Op::ChannelInscribe(InscriptionOp {
                channel_id,
                inscription: Inscription::new_unchecked(vec![1; 5]),
                parent: MsgId::root(),
                signer: verifying_key.into_unverified(),
                mini_blocks: MiniBlocks::default(),
            }),
            &Key::Ed25519(signing_key),
        );
        assert_eq!(
            state
                .clone()
                .try_apply_tx_operations::<_, HeaderId>(&eras, inscription)
                .err(),
            refused
        );

        let root = ledger_root(&state);
        let deposit = |metadata_size| {
            deposit_tx(DepositOp {
                channel_id,
                inputs: [NoteNullifier(Fr::ONE)].into(),
                commitment_merkle_root: root,
                outputs: [NoteCommitment(Fr::from(10u64))].into(),
                excess_value: 0,
                metadata: Metadata::new_unchecked(vec![5; metadata_size]),
            })
        };
        assert!(
            state
                .clone()
                .try_apply_tx_operations::<_, HeaderId>(&eras, deposit(4))
                .is_ok()
        );
        assert_eq!(
            state
                .try_apply_tx_operations::<_, HeaderId>(&eras, deposit(5))
                .err(),
            refused
        );
    }

    /// A ZK channel under `[0x40; 32]`, continuing `[0x3f; 32]`, with one
    /// sequencer.
    fn zk_channel_create() -> ZkChannelCreateOp {
        ZkChannelCreateOp {
            zk_channel: ChannelId::from([0x40; 32]),
            parent: MsgId::from([0x3f; 32]),
            config: sample_config([Ed25519Key::from_bytes(&[0x41; 32]).public_key()].into()),
            state_root: Fr::from(0x43u64),
        }
    }

    fn zk_channel_create_tx(operation: ZkChannelCreateOp) -> SignedOps<Preverified, StandardMode> {
        let ops = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![Op::ZkChannelCreate(operation)]),
        );
        let proofs = OpProofs::new_unchecked(vec![OpProof::None(NoOpProof)]);
        SignedOps::from_parts(ops, proofs)
            .unwrap()
            .preverify()
            .unwrap()
    }

    #[test]
    fn zk_channel_create_creates_a_zk_channel_under_a_free_id_only() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let operation = zk_channel_create();

        let (state, ..) = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, zk_channel_create_tx(operation.clone()))
            .unwrap();
        let zk_channel = state
            .mantle_ledger
            .channels()
            .channel_state(&operation.zk_channel)
            .unwrap();
        assert_eq!(zk_channel.kind(), ChannelKind::ZkChannel);
        assert_eq!(zk_channel.data().tip_message, operation.parent);
        assert!(
            state
                .latest_note_sets()
                .channel(&operation.zk_channel)
                .is_some()
        );

        // Neither a second ZK channel nor a channel can take the id.
        assert!(matches!(
            state.clone().try_apply_tx_operations::<_, HeaderId>(
                &eras,
                zk_channel_create_tx(operation.clone())
            ),
            Err(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(
                    mantle::channel::Error::AlreadyExists { .. }
                )
            ))
        ));
        let (signing_key, _) = create_test_keys();
        assert!(matches!(
            state.try_apply_tx_operations::<_, HeaderId>(
                &eras,
                create_genesis_config_tx(default_channel(operation.zk_channel, &signing_key)),
            ),
            Err(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(
                    mantle::channel::Error::WrongKind { .. }
                )
            ))
        ));
    }

    fn zk_channel_inscribe_tx(
        operation: ZkChannelInscribeOp,
        signing_key: &Ed25519Key,
    ) -> SignedOps<Preverified, StandardMode> {
        let ops = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![Op::ZkChannelInscribe(operation)]),
        );
        let signature = signing_key.sign_payload(ops.hash().as_signing_bytes());
        let proofs = OpProofs::new_unchecked(vec![OpProof::Ed25519Sig(signature)]);
        SignedOps::from_parts(ops, proofs)
            .unwrap()
            .preverify()
            .unwrap()
    }

    #[test]
    fn zk_channel_inscribe_extends_the_zk_channel_and_queues_its_inscriptions() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (signing_key, _) = create_test_keys();
        let mut create = zk_channel_create();
        create.config.keys = signing_key.public_key().into();
        let (state, ..) = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, zk_channel_create_tx(create.clone()))
            .unwrap();

        let first = ZkChannelInscribeOp {
            zk_channel: create.zk_channel,
            inscription: Inscription::new_unchecked(b"first".to_vec()),
            parent: create.parent,
            signer: signing_key.public_key(),
        };
        let second = ZkChannelInscribeOp {
            inscription: Inscription::new_unchecked(b"second".to_vec()),
            parent: first.id(),
            ..first
        };

        // The era of the block holds the inscription to its data limit, as it
        // does a channel inscription.
        let small_eras = single_era(Config {
            max_op_data_size: 4,
            ..test_config
        });
        assert_eq!(
            state
                .clone()
                .try_apply_tx_operations::<_, HeaderId>(
                    &small_eras,
                    zk_channel_inscribe_tx(first.clone(), &signing_key),
                )
                .err(),
            Some(LedgerError::OpDataTooLarge { size: 5, max: 4 })
        );

        let (state, ..) = state
            .try_apply_tx_operations::<_, HeaderId>(
                &eras,
                zk_channel_inscribe_tx(first.clone(), &signing_key),
            )
            .unwrap();

        // An inscription that does not follow the new tip fails.
        assert!(matches!(
            state.clone().try_apply_tx_operations::<_, HeaderId>(
                &eras,
                zk_channel_inscribe_tx(first.clone(), &signing_key),
            ),
            Err(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(
                    mantle::channel::Error::InvalidParent { .. }
                )
            ))
        ));

        let (state, ..) = state
            .try_apply_tx_operations::<_, HeaderId>(
                &eras,
                zk_channel_inscribe_tx(second.clone(), &signing_key),
            )
            .unwrap();
        let channel = state
            .mantle_ledger
            .channels()
            .zk_channel_data(create.zk_channel)
            .unwrap();
        assert_eq!(channel.base.tip_message, second.id());
        let slot = state.cryptarchia_ledger.slot;
        assert_eq!(
            channel
                .zk_state
                .unproven
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            [(first.op_id(), slot), (second.op_id(), slot)]
        );
    }

    #[test]
    fn zk_channel_deposit_waits_in_the_zk_channel_and_pays_with_its_excess_only() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let create = zk_channel_create();
        let (state, ..) = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, zk_channel_create_tx(create.clone()))
            .unwrap();
        let deposit = ZkChannelDepositOp {
            zk_channel: create.zk_channel,
            inputs: [NoteNullifier(Fr::ONE)].into(),
            commitment_merkle_root: ledger_root(&state),
            excess_value: 0x49,
            value: 0x4a,
            intent: Fr::from(0x4bu64),
            inscription: Inscription::new_unchecked(b"zone-deposit-inscription".to_vec()),
        };
        let tx = SignedOps::from_parts(
            Ops::new(FORK_DIGEST, [Op::ZkChannelDeposit(deposit.clone())]),
            OpProofs::from([OpProof::ZkTransfer(zero_proof())]),
        )
        .unwrap()
        .preverify()
        .unwrap();

        // The era of the block holds the inscription to its data limit, as it
        // does a ZK channel inscription.
        let small_eras = single_era(Config {
            max_op_data_size: 4,
            ..test_config
        });
        assert_eq!(
            state
                .clone()
                .try_apply_tx_operations::<_, HeaderId>(&small_eras, tx.clone())
                .err(),
            Some(LedgerError::OpDataTooLarge {
                size: deposit.inscription.len(),
                max: 4
            })
        );

        let (state, balance, _, events, deferred) = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, tx)
            .unwrap();

        // The deposited value leaves the ledger: only the excess pays fees.
        assert_eq!(balance, i128::from(deposit.excess_value));
        assert_eq!(deferred.zk_transfers().len(), 1);
        assert_eq!(
            events
                .iter()
                .map(|event| (event.op_id, event.payload.clone()))
                .collect::<Vec<_>>(),
            [(
                deposit.op_id(),
                TxEventPayload::ZkChannelDeposit {
                    zk_channel: deposit.zk_channel,
                    value: deposit.value,
                    intent: deposit.intent,
                    inscription: deposit.inscription.clone(),
                }
            )]
        );
        assert!(
            state
                .latest_note_sets()
                .ledger()
                .contains_nullifier(&NoteNullifier(Fr::ONE))
                .unwrap()
        );
        let channel = state
            .mantle_ledger
            .channels()
            .zk_channel_data(create.zk_channel)
            .unwrap();
        let pending = channel.zk_state.deposits.get(&deposit.op_id()).unwrap();
        assert_eq!(
            (pending.value, pending.intent),
            (deposit.value, deposit.intent)
        );
    }

    fn zk_channel_prove_tx(
        state_root: Fr,
        config_root: Fr,
        step: &ZkChannelProveOp,
        inscription_slot: Slot,
        proving_key: &TestProvingKey,
    ) -> SignedOps<Preverified, StandardMode> {
        let ops = Ops::new(FORK_DIGEST, [Op::ZkChannelProve(step.clone())]);
        let public = StfPublicInputs {
            state_root,
            next_state_root: step.state_root,
            config_root,
            next_config_root: config_root,
            inscription_id: step.msg(),
            inscription_slot,
            stf_slot: step.stf_slot,
            tx_hash: ops.hash().to_fr(),
        };
        let stf_proof = sum_square_prove(proving_key, public.to_array(), 5);
        let proof = ZkChannelProveProof {
            transfer_proofs: Vec::new(),
            stf_proof: StfProof::new(CompressedGroth16Proof::try_from(&stf_proof).unwrap()),
        };
        SignedOps::from_parts(ops, OpProofs::from([OpProof::ZkChannelProve(proof)]))
            .unwrap()
            .preverify()
            .unwrap()
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "The test follows the full deposit, inscription, and proof sequence"
    )]
    fn zk_channel_prove_mints_a_deposit_under_a_valid_stf_proof() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (signing_key, _) = create_test_keys();
        let (stf_key, stf_proving_key) = sum_square_setup::<STF_PUBLIC_INPUTS>(3);
        let mut create = zk_channel_create();
        create.config.keys = signing_key.public_key().into();
        create.config.verification_key = ZkChannelVerificationKey::try_from(&stf_key).unwrap();
        let (state, ..) = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, zk_channel_create_tx(create.clone()))
            .unwrap();

        let inscription = ZkChannelInscribeOp {
            zk_channel: create.zk_channel,
            inscription: Inscription::new_unchecked(b"state transition".to_vec()),
            parent: create.parent,
            signer: signing_key.public_key(),
        };
        let deposit = ZkChannelDepositOp {
            zk_channel: create.zk_channel,
            inputs: [NoteNullifier(Fr::ONE)].into(),
            commitment_merkle_root: ledger_root(&state),
            excess_value: 0x49,
            value: 0x4a,
            intent: Fr::from(0x4bu64),
            inscription: Inscription::new_unchecked(b"zone-deposit-inscription".to_vec()),
        };
        let (state, ..) = state
            .try_apply_tx_operations::<_, HeaderId>(
                &eras,
                zk_channel_inscribe_tx(inscription.clone(), &signing_key),
            )
            .unwrap();
        let deposit_tx = SignedOps::from_parts(
            Ops::new(FORK_DIGEST, [Op::ZkChannelDeposit(deposit.clone())]),
            OpProofs::from([OpProof::ZkTransfer(zero_proof())]),
        )
        .unwrap()
        .preverify()
        .unwrap();
        let (state, ..) = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, deposit_tx)
            .unwrap();

        let slot = state.cryptarchia_ledger.slot;
        let step = ZkChannelProveOp {
            zk_channel: create.zk_channel,
            inscription_id: inscription.op_id(),
            deposits: [deposit.op_id()].into(),
            transfers: [].into(),
            state_root: Fr::from(99u64),
            stf_slot: slot,
            next_config: None,
        };
        let tx = zk_channel_prove_tx(
            create.state_root,
            create.config.root(),
            &step,
            slot,
            &stf_proving_key,
        );

        let (state, balance, _, _, deferred) = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, tx)
            .unwrap();
        deferred.verify().unwrap();

        assert_eq!(balance, 0);
        assert_eq!(
            state
                .mantle_ledger
                .pending_zk_changes
                .iter()
                .cloned()
                .collect::<Vec<_>>(),
            [
                PendingChange::Inscription(create.zk_channel, Some((inscription.op_id(), slot))),
                PendingChange::Deposit(
                    create.zk_channel,
                    deposit.op_id(),
                    Some(PendingDeposit {
                        value: deposit.value,
                        intent: deposit.intent,
                    }),
                ),
                PendingChange::Deposit(create.zk_channel, deposit.op_id(), None),
                PendingChange::Inscription(create.zk_channel, None),
            ],
        );
        let zk_channel = &state
            .mantle_ledger
            .channels()
            .zk_channel_data(create.zk_channel)
            .unwrap()
            .zk_state;
        assert_eq!(zk_channel.state_root, step.state_root);
        assert_eq!(zk_channel.deposits.size(), 0);
        assert_eq!(zk_channel.unproven.peek(), None);
        let deposit_note = step.deposit_note(deposit.value).unwrap();
        assert_eq!(
            state
                .latest_note_sets()
                .channel(&create.zk_channel)
                .unwrap()
                .commitment_root(),
            CommitmentMmr::new()
                .push(deposit_note)
                .unwrap()
                .frontier_root()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "The regression follows the live backlog through rejection, checkpoint, and restore"
    )]
    fn zk_channel_fifo_advances_after_restore_and_survives_late_fee_rejection() {
        const BACKLOG: usize = 128;

        let config = config();
        let eras = Arc::new(single_era(config.clone()));
        let state = LedgerState::from_notes([note()], &config, &genesis_parameters());
        let (signing_key, _) = create_test_keys();
        let (stf_key, proving_key) = sum_square_setup::<STF_PUBLIC_INPUTS>(3);
        let mut create = zk_channel_create();
        create.config.keys = signing_key.public_key().into();
        create.config.verification_key = ZkChannelVerificationKey::try_from(&stf_key).unwrap();
        let channel_id = create.zk_channel;
        let (mut state, ..) = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, zk_channel_create_tx(create.clone()))
            .unwrap();
        let data = |state: &LedgerState| {
            state
                .mantle_ledger
                .channels()
                .zk_channel_data(channel_id)
                .unwrap()
                .zk_state
                .clone()
        };
        let slot = state.slot();
        let mut tip = create.parent;
        let mut pending = Vec::new();
        for index in 0..BACKLOG {
            let inscription = ZkChannelInscribeOp {
                zk_channel: channel_id,
                inscription: Inscription::new_unchecked(index.to_be_bytes().to_vec()),
                parent: tip,
                signer: signing_key.public_key(),
            };
            tip = inscription.id();
            pending.push((inscription.op_id(), slot));
            (state, ..) = state
                .try_apply_tx_operations::<_, HeaderId>(
                    &eras,
                    zk_channel_inscribe_tx(inscription, &signing_key),
                )
                .unwrap();
        }

        let step = ZkChannelProveOp {
            zk_channel: channel_id,
            inscription_id: pending[0].0,
            deposits: [].into(),
            transfers: [].into(),
            state_root: Fr::from(99u64),
            stf_slot: slot,
            next_config: None,
        };
        let tx = zk_channel_prove_tx(
            create.state_root,
            create.config.root(),
            &step,
            slot,
            &proving_key,
        );
        for _ in 0..4 {
            assert!(matches!(
                state
                    .clone()
                    .try_apply_transaction::<_, HeaderId>(&eras, &tx),
                Err(LedgerError::InsufficientBalance)
            ));
            assert!(data(&state).unproven.iter().eq(&pending));
        }

        let note_sets = state
            .latest_note_sets()
            .clone()
            .end_block(0, config.root_window)
            .unwrap();
        let store = Arc::clone(note_sets.store());
        state.cryptarchia_ledger = state.cryptarchia_ledger.with_genesis_note_sets(note_sets);
        let checkpoint = [1u8; 32];
        Ledger::new_with_lib_state(checkpoint, state, Arc::clone(&eras), &()).unwrap();
        let restored = Ledger::<HeaderId>::restore::<()>(&store, Arc::clone(&eras))
            .unwrap()
            .unwrap();
        assert_eq!(restored.lib, checkpoint);
        let restored_state = restored.ledger.state(&checkpoint).unwrap();
        assert!(data(restored_state).unproven.iter().eq(&pending));

        let live_slot = Slot::from(1u64);
        let inscription = ZkChannelInscribeOp {
            zk_channel: channel_id,
            inscription: Inscription::new_unchecked(b"after restore".to_vec()),
            parent: tip,
            signer: signing_key.public_key(),
        };
        pending.push((inscription.op_id(), live_slot));
        let (parent, _) = restored_state
            .clone()
            .try_apply_header::<HeaderId>(live_slot, &Fr::ZERO, &UncleSlots::default(), &eras)
            .unwrap();
        let (parent, ..) = parent
            .try_apply_tx_operations::<_, HeaderId>(
                &eras,
                zk_channel_inscribe_tx(inscription, &signing_key),
            )
            .unwrap();

        // The same STF step succeeds when applying its operations alone.
        let (advanced, balance, _, _, deferred) = parent
            .try_apply_tx_operations::<_, HeaderId>(&eras, tx)
            .unwrap();
        deferred.verify().unwrap();
        assert_eq!(balance, 0);
        assert_eq!(data(&advanced).state_root, step.state_root);
        assert!(data(&advanced).unproven.iter().eq(&pending[1..]));
        assert!(data(restored_state).unproven.iter().eq(&pending[..BACKLOG]));
    }

    #[test]
    fn test_channel_config_operation() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (_, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([3; 32]);

        let config_op = ChannelConfigOp::new(
            channel_id,
            MsgId::root(),
            verifying_key.into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
        )
        .unwrap();

        let tx = create_genesis_config_tx(config_op);
        let result = state.try_apply_tx_operations::<_, HeaderId>(&eras, tx);
        assert!(result.is_ok());

        let (new_state, _, _, events, deferred_proofs) = result.unwrap();
        deferred_proofs.verify().unwrap();

        assert!(
            new_state
                .mantle_ledger
                .channels()
                .channels
                .contains_key(&channel_id)
        );
        assert_eq!(
            *new_state
                .mantle_ledger
                .channels()
                .channel_data(channel_id)
                .unwrap()
                .accredited_keys,
            verifying_key.into_unverified().into()
        );
        assert_eq!(events, []);
    }

    #[test]
    fn test_jit_config_requires_zero_parent() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (_, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([1u8; 32]);

        let config_with_parent = |parent| {
            ChannelConfigOp::new(
                channel_id,
                parent,
                verifying_key.into(),
                0.into(),
                0.into(),
                NonZero::<u16>::MIN,
            )
            .unwrap()
        };

        // The channel doesn't exist yet, so any parent but ZERO is dangling
        let dangling_config = config_with_parent(MsgId::from([1; 32]));
        let dangling_tx = create_genesis_config_tx(dangling_config);
        let result = state
            .clone()
            .try_apply_tx_operations::<_, HeaderId>(&eras, dangling_tx);
        assert!(matches!(
            result,
            Err(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(
                    mantle::channel::Error::InvalidParent { .. }
                )
            ))
        ));

        // The same configuration rooted at ZERO creates the channel
        let rooted_config = config_with_parent(MsgId::root());
        let rooted_tx = create_genesis_config_tx(rooted_config.clone());
        let new_state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, rooted_tx)
            .unwrap()
            .0;
        let channel = new_state
            .mantle_ledger
            .channels()
            .channel_data(channel_id)
            .unwrap();
        assert_eq!(channel.config_tip_hash, rooted_config.id());
        assert_eq!(channel.tip_message, MsgId::root());
    }

    #[test]
    fn test_channel_config_valid_after_inscriptions() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let mut state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([1u8; 32]);

        // Create the channel, then inscribe: no inscription moves the config
        // tip
        let creation = default_channel(channel_id, &signing_key);
        state = create_channel(state, &eras, channel_id, &signing_key);
        let first_inscribe = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![1, 2, 3]),
            parent: MsgId::root(),
            signer: verifying_key.into_unverified(),
            mini_blocks: MiniBlocks::default(),
        };
        let mut tip = first_inscribe.id();
        let first_tx = create_signed_tx(
            Op::ChannelInscribe(first_inscribe),
            &Key::Ed25519(signing_key.clone()),
        );
        state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, first_tx)
            .unwrap()
            .0;

        // Sign a configuration against the current config tip
        let config_op = ChannelConfigOp::new(
            channel_id,
            creation.id(),
            verifying_key.into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
        )
        .unwrap();
        let config_tx = create_config_tx(config_op.clone(), &signing_key);

        // Inscriptions keep extending the channel, none of them moves the
        // config tip
        for byte in [4u8, 5, 6] {
            let inscribe = InscriptionOp {
                channel_id,
                inscription: Inscription::new_unchecked(vec![byte]),
                parent: tip,
                signer: verifying_key.into_unverified(),
                mini_blocks: MiniBlocks::default(),
            };
            tip = inscribe.id();
            let tx = create_signed_tx(
                Op::ChannelInscribe(inscribe),
                &Key::Ed25519(signing_key.clone()),
            );
            state = state
                .try_apply_tx_operations::<_, HeaderId>(&eras, tx)
                .unwrap()
                .0;
        }

        // The configuration is still valid and leaves the message tip untouched
        let new_state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, config_tx)
            .unwrap()
            .0;
        let channel = new_state
            .mantle_ledger
            .channels()
            .channel_data(channel_id)
            .unwrap();
        assert_eq!(channel.config_tip_hash, config_op.id());
        assert_eq!(channel.tip_message, tip);
    }

    #[test]
    fn test_channel_config_rejected_after_later_config() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let mut state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([1u8; 32]);

        let config_with = |parent, posting_timeframe: u32| {
            ChannelConfigOp::new(
                channel_id,
                parent,
                verifying_key.into(),
                posting_timeframe.into(),
                0.into(),
                NonZero::<u16>::MIN,
            )
            .unwrap()
        };

        // C1 creates the channel, C2 supersedes it
        let config1 = config_with(MsgId::root(), 0);
        let config1_tx = create_genesis_config_tx(config1.clone());
        state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, config1_tx.clone())
            .unwrap()
            .0;
        let config2 = config_with(config1.id(), 0);
        let config2_tx = create_config_tx(config2, &signing_key);
        state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, config2_tx)
            .unwrap()
            .0;

        // The superseded configuration cannot be re-included after a
        // reorganization abandons its block
        let result = state
            .clone()
            .try_apply_tx_operations::<_, HeaderId>(&eras, config1_tx);
        assert!(matches!(
            result,
            Err(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(
                    mantle::channel::Error::InvalidParent { .. }
                )
            ))
        ));

        // Neither can a sibling extending the same superseded parent
        let sibling = config_with(config1.id(), 1);
        let sibling_tx = create_config_tx(sibling, &signing_key);
        let result = state.try_apply_tx_operations::<_, HeaderId>(&eras, sibling_tx);
        assert!(matches!(
            result,
            Err(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(
                    mantle::channel::Error::InvalidParent { .. }
                )
            ))
        ));
    }

    #[test]
    fn test_inscription_valid_after_config() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let mut state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([1u8; 32]);

        // Create the channel, then inscribe: the message tip is now I1
        let creation = default_channel(channel_id, &signing_key);
        state = create_channel(state, &eras, channel_id, &signing_key);
        let first_inscribe = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![1, 2, 3]),
            parent: MsgId::root(),
            signer: verifying_key.into_unverified(),
            mini_blocks: MiniBlocks::default(),
        };
        let first_tx = create_signed_tx(
            Op::ChannelInscribe(first_inscribe.clone()),
            &Key::Ed25519(signing_key.clone()),
        );
        state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, first_tx)
            .unwrap()
            .0;

        // A configuration keeping the signer accredited executes
        let config_op = ChannelConfigOp::new(
            channel_id,
            creation.id(),
            verifying_key.into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
        )
        .unwrap();
        let config_tx = create_config_tx(config_op.clone(), &signing_key);
        state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, config_tx)
            .unwrap()
            .0;

        // An inscription signed before the configuration still extends I1
        let second_inscribe = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![4, 5, 6]),
            parent: first_inscribe.id(),
            signer: verifying_key.into_unverified(),
            mini_blocks: MiniBlocks::default(),
        };
        let second_tx = create_signed_tx(
            Op::ChannelInscribe(second_inscribe.clone()),
            &Key::Ed25519(signing_key),
        );
        let new_state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, second_tx)
            .unwrap()
            .0;
        let channel = new_state
            .mantle_ledger
            .channels()
            .channel_data(channel_id)
            .unwrap();
        assert_eq!(channel.tip_message, second_inscribe.id());
        assert_eq!(channel.config_tip_hash, config_op.id());
    }

    fn deposit_tx(deposit: DepositOp) -> SignedOps<Preverified, StandardMode> {
        SignedOps::from_parts(
            Ops::new(FORK_DIGEST, [Op::ChannelDeposit(deposit)]),
            OpProofs::from([OpProof::ZkTransfer(zero_proof())]),
        )
        .unwrap()
        .preverify()
        .unwrap()
    }

    fn zero_proof() -> ZkTransferProof {
        ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128]))
    }

    fn note_commitments_with_paths(
        commitments: &[NoteCommitment],
    ) -> (CommitmentMmr, Vec<lb_mmr::MerklePath>) {
        let mut mmr = CommitmentMmr::new();
        let mut paths = Vec::with_capacity(commitments.len());
        for commitment in commitments {
            let (next, path) = mmr.push_with_paths(*commitment, &mut paths).unwrap();
            mmr = next;
            paths.push(path);
        }
        (mmr, paths)
    }

    fn note_nullifier(note: &notes::Note, secret_key: Fr) -> NoteNullifier {
        derive_note_nullifier(&note.commitment(), &ZkKey::new(secret_key).nullifier_key())
    }

    fn prove_note_transfer(
        input: notes::Note,
        secret_key: Fr,
        input_index: usize,
        outputs: &[notes::Note],
        commitments: &[NoteCommitment],
        message: Fr,
    ) -> ZkTransferProof {
        let (mmr, paths) = note_commitments_with_paths(commitments);
        ZkTransferProof::new(prove_transfer(
            &[(input, secret_key, paths[input_index].clone())],
            outputs,
            mmr.frontier_root(),
            message,
        ))
    }

    fn assert_deferred_transfers_are_valid(deferred: &DeferredProofs) {
        assert!(!deferred.zk_transfers().is_empty());
        for transfer in deferred.zk_transfers() {
            assert!(lb_zktransfer::verify(transfer.proof(), transfer.inputs()).unwrap());
        }
    }

    fn eligible_stake_value(
        result: Result<lb_pol::PolWalletInputsData, LeaderWitnessError>,
    ) -> Value {
        result.map_or(0, |inputs| inputs.note_value)
    }

    fn pol_witness_for(
        note: &notes::Note,
        secret_key: Fr,
        note_set: NoteSetIndex,
        aged_commitments: &[NoteCommitment],
        aged: &NoteSets,
        latest: &NoteSets,
    ) -> Result<lb_pol::PolWalletInputsData, LeaderWitnessError> {
        let Some(aged_set) = aged.get(note_set) else {
            return Err(LeaderWitnessError::UnknownNoteSet(note_set));
        };
        let (mmr, paths) = note_commitments_with_paths(aged_commitments);
        assert_eq!(mmr.frontier_root(), aged_set.commitment_root());
        let path_index = aged_commitments
            .iter()
            .position(|commitment| *commitment == note.commitment())
            .unwrap_or(0);
        pol_wallet_inputs(
            note,
            note_set,
            &note_nullifier(note, secret_key),
            &paths[path_index],
            aged,
            latest,
        )
    }

    fn finish_test_block(
        state: LedgerState,
        eras: &EraScheduledConfig,
        gas_and_fees: &GasAndFees,
        reward_nonce: u64,
    ) -> (LedgerState, NoteCommitment) {
        let reward_value = state.leader_reward::<HeaderId>(gas_and_fees, eras).unwrap();
        let reward_note = notes::Note::new(
            reward_value,
            Fr::from(reward_nonce),
            ZkKey::new(Fr::from(reward_nonce + 1_000)).to_public_key(),
        );
        let (state, _) = state
            .try_finish_block::<HeaderId>(
                eras,
                gas_and_fees,
                reward_note.commitment(),
                reward_value,
            )
            .unwrap();
        (state, reward_note.commitment())
    }

    fn apply_empty_test_block(
        state: LedgerState,
        eras: &EraScheduledConfig,
        slot: Slot,
        reward_nonce: u64,
    ) -> (LedgerState, NoteCommitment) {
        let (state, _) = state
            .try_apply_header::<HeaderId>(slot, &Fr::ZERO, &UncleSlots::default(), eras)
            .unwrap();
        let (state, gas_and_fees, _, _) = state
            .try_apply_block_transactions::<SignedOps<Preverified, StandardMode>, HeaderId>(
                eras,
                std::iter::empty(),
            )
            .unwrap();
        finish_test_block(state, eras, &gas_and_fees, reward_nonce)
    }

    fn assert_fee_budget(gas_and_fees: &GasAndFees, budget: Value) {
        assert_eq!(
            gas_and_fees.fee_burned.into_inner() + gas_and_fees.fee_tip.into_inner(),
            budget,
            "the operation excess is fully accounted for as fees and tips"
        );
    }

    fn assert_set_commitments(note_set: &NoteSet, commitments: &[NoteCommitment]) {
        let (mmr, _) = note_commitments_with_paths(commitments);
        assert_eq!(note_set.commitment_root(), mmr.frontier_root());
    }

    #[test]
    fn deposit_moves_ledger_notes_into_the_channel_set_and_pays_with_its_excess() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (signing_key, _) = create_test_keys();
        let channel_id = ChannelId::from([1u8; 32]);
        let state = create_channel(state, &eras, channel_id, &signing_key);
        let root = ledger_root(&state);
        let deposit = DepositOp {
            channel_id,
            inputs: [NoteNullifier(Fr::ONE)].into(),
            commitment_merkle_root: root,
            outputs: [NoteCommitment(Fr::from(10u64))].into(),
            excess_value: 6,
            metadata: Metadata::new_unchecked(vec![5, 6, 7, 8]),
        };

        let (state, balance, _, events, deferred) = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, deposit_tx(deposit.clone()))
            .unwrap();

        assert_eq!(balance, 6);
        assert_eq!(deferred.zk_transfers().len(), 1);
        assert!(
            state
                .latest_note_sets()
                .ledger()
                .contains_nullifier(&NoteNullifier(Fr::ONE))
                .unwrap()
        );
        assert_eq!(
            state
                .latest_note_sets()
                .channel(&channel_id)
                .unwrap()
                .commitment_root(),
            CommitmentMmr::new()
                .push(NoteCommitment(Fr::from(10u64)))
                .unwrap()
                .frontier_root()
        );
        assert!(matches!(
            events.as_slice(),
            [TxEvent { payload: TxEventPayload::Deposit { outputs, .. }, .. }] if *outputs == deposit.outputs
        ));
    }

    // Shared fixture data and ledger state for the lifecycle regression.
    const CHANNEL_LIFECYCLE_FEE: Value = 100_000_000;

    struct ChannelLifecycleFixture {
        eras: EraScheduledConfig,
        withdraw_delay: Slot,
        channel_id: ChannelId,
        signing_key: Ed25519Key,
        verifying_key: Ed25519PublicKey,
        deposit_input: notes::Note,
        fee_transfer_input: notes::Note,
        fee_withdraw_input: notes::Note,
        fee_cancel_input: notes::Note,
    }

    struct ChannelLifecycleState {
        state: LedgerState,
        ledger_commitments: Vec<NoteCommitment>,
        channel_commitments: Vec<NoteCommitment>,
        channel_parent: MsgId,
        reward_nonce: u64,
    }

    struct ChannelSnapshot {
        ledger: Vec<NoteCommitment>,
        channel: Vec<NoteCommitment>,
    }

    struct PendingChannelWithdrawal {
        progress: ChannelLifecycleState,
        bob_note: notes::Note,
        withdrawal_output: notes::Note,
        withdraw_slot: Slot,
        due: Slot,
        transfer_snapshot: ChannelSnapshot,
    }

    struct SpentBeforeRelease {
        state: LedgerState,
        ledger_commitments: Vec<NoteCommitment>,
        channel_commitments: Vec<NoteCommitment>,
        carol_note: notes::Note,
        reward_nonce: u64,
    }

    // Phase 0: Create independent genesis inputs for the deposit and fees.
    fn channel_lifecycle_fixture() -> (ChannelLifecycleFixture, ChannelLifecycleState) {
        let deposit_secret = Fr::from(1u64);
        let fee_transfer_secret = Fr::from(2u64);
        let fee_withdraw_secret = Fr::from(3u64);
        let fee_cancel_secret = Fr::from(4u64);

        let deposit_input = notes::Note::new(
            1_000_000_000,
            Fr::from(101u64),
            ZkKey::new(deposit_secret).to_public_key(),
        );
        let fee_transfer_input = notes::Note::new(
            1_000_000_000,
            Fr::from(102u64),
            ZkKey::new(fee_transfer_secret).to_public_key(),
        );
        let fee_withdraw_input = notes::Note::new(
            1_000_000_000,
            Fr::from(103u64),
            ZkKey::new(fee_withdraw_secret).to_public_key(),
        );
        let fee_cancel_input = notes::Note::new(
            1_000_000_000,
            Fr::from(104u64),
            ZkKey::new(fee_cancel_secret).to_public_key(),
        );

        let genesis_notes = [
            deposit_input,
            fee_transfer_input,
            fee_withdraw_input,
            fee_cancel_input,
        ];
        let ledger_commitments = genesis_notes
            .iter()
            .map(notes::Note::commitment)
            .collect::<Vec<_>>();

        let mut test_config = config();
        test_config.channel_withdraw_delay = Slot::from(3u64);
        let withdraw_delay = test_config.channel_withdraw_delay;
        let eras = single_era(test_config.clone());
        let mut state = LedgerState::from_notes(genesis_notes, &test_config, &genesis_parameters());
        update_ledger_prices(&mut state, 1, 1);

        let (signing_key, verifying_key) = create_test_keys_with_seed(9);
        let channel_id = ChannelId::from([41u8; 32]);
        let state = create_channel(state, &eras, channel_id, &signing_key);

        assert_set_commitments(state.aged_note_sets().ledger(), &ledger_commitments);
        assert_eq!(
            eligible_stake_value(pol_witness_for(
                &deposit_input,
                deposit_secret,
                NoteSetIndex::Ledger,
                &ledger_commitments,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )),
            deposit_input.value,
            "genesis ledger notes begin in the PoL eligible snapshot"
        );

        let channel_parent = state
            .mantle_ledger
            .channels()
            .channel_data(channel_id)
            .unwrap()
            .tip_message;

        (
            ChannelLifecycleFixture {
                eras,
                withdraw_delay,
                channel_id,
                signing_key,
                verifying_key,
                deposit_input,
                fee_transfer_input,
                fee_withdraw_input,
                fee_cancel_input,
            },
            ChannelLifecycleState {
                state,
                ledger_commitments,
                channel_commitments: Vec::new(),
                channel_parent,
                reward_nonce: 10_001,
            },
        )
    }

    // Advance through the two epoch boundaries needed for an aged PoL
    // snapshot, keeping reward-note commitments in the expected ledger MMR.
    fn advance_channel_snapshot(
        mut state: LedgerState,
        eras: &EraScheduledConfig,
        ledger_commitments: &mut Vec<NoteCommitment>,
        reward_nonce: &mut u64,
        epochs: [Epoch; 2],
    ) -> LedgerState {
        for epoch in epochs {
            let (next, reward) = apply_empty_test_block(
                state,
                eras,
                eras.starting_slot_for_epoch(epoch),
                *reward_nonce,
            );
            state = next;
            ledger_commitments.push(reward);
            *reward_nonce += 1;
        }
        state
    }

    fn channel_deposit_tx(
        fixture: &ChannelLifecycleFixture,
        ledger_commitments: &[NoteCommitment],
        alice_note: notes::Note,
    ) -> SignedOps<Preverified, StandardMode> {
        let (ledger_mmr, _) = note_commitments_with_paths(ledger_commitments);
        let deposit = DepositOp {
            channel_id: fixture.channel_id,
            inputs: [note_nullifier(&fixture.deposit_input, Fr::from(1u64))].into(),
            outputs: [alice_note.commitment()].into(),
            commitment_merkle_root: ledger_mmr.frontier_root(),
            excess_value: CHANNEL_LIFECYCLE_FEE,
            metadata: Metadata::empty(),
        };
        let ops = Ops::new(FORK_DIGEST, [Op::ChannelDeposit(deposit)]);
        let message = *TxHashView::from(ops.hash()).as_fr();
        let proof = prove_note_transfer(
            fixture.deposit_input,
            Fr::from(1u64),
            0,
            &[alice_note],
            ledger_commitments,
            message,
        );
        SignedOps::from_parts(ops, OpProofs::from([OpProof::ZkTransfer(proof)]))
            .unwrap()
            .preverify()
            .unwrap()
    }

    fn assert_deposit_before_snapshot(
        state: &LedgerState,
        fixture: &ChannelLifecycleFixture,
        alice_note: &notes::Note,
        genesis_commitments: &[NoteCommitment],
        channel_commitments: &[NoteCommitment],
    ) {
        let deposit_secret = Fr::from(1u64);
        let alice_secret = Fr::from(5u64);
        let channel_set = NoteSetIndex::Channel(fixture.channel_id);
        assert!(
            state
                .latest_note_sets()
                .ledger()
                .contains_nullifier(&note_nullifier(&fixture.deposit_input, deposit_secret))
                .unwrap()
        );
        assert!(
            !state
                .latest_note_sets()
                .channel(&fixture.channel_id)
                .unwrap()
                .contains_nullifier(&note_nullifier(alice_note, alice_secret))
                .unwrap()
        );
        assert!(matches!(
            pol_witness_for(
                &fixture.deposit_input,
                deposit_secret,
                NoteSetIndex::Ledger,
                genesis_commitments,
                state.aged_note_sets(),
                state.latest_note_sets(),
            ),
            Err(LeaderWitnessError::Spent)
        ));
        assert!(matches!(
            pol_witness_for(
                alice_note,
                alice_secret,
                channel_set,
                channel_commitments,
                state.aged_note_sets(),
                state.latest_note_sets(),
            ),
            Err(LeaderWitnessError::UnknownNoteSet(index)) if index == channel_set
        ));
    }

    fn assert_deposit_snapshot(
        state: &LedgerState,
        fixture: &ChannelLifecycleFixture,
        alice_note: &notes::Note,
        snapshot: &ChannelSnapshot,
    ) {
        let deposit_secret = Fr::from(1u64);
        let alice_secret = Fr::from(5u64);
        let channel_id = fixture.channel_id;
        let channel_set = NoteSetIndex::Channel(channel_id);
        assert_set_commitments(state.aged_note_sets().ledger(), &snapshot.ledger);
        assert_set_commitments(
            state.aged_note_sets().channel(&channel_id).unwrap(),
            &snapshot.channel,
        );
        assert!(matches!(
            pol_witness_for(
                &fixture.deposit_input,
                deposit_secret,
                NoteSetIndex::Ledger,
                &snapshot.ledger,
                state.aged_note_sets(),
                state.latest_note_sets(),
            ),
            Err(LeaderWitnessError::Spent)
        ));
        assert!(
            pol_witness_for(
                alice_note,
                alice_secret,
                channel_set,
                &snapshot.channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )
            .is_ok()
        );
        assert_eq!(
            eligible_stake_value(pol_witness_for(
                &fixture.deposit_input,
                deposit_secret,
                NoteSetIndex::Ledger,
                &snapshot.ledger,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )) + eligible_stake_value(pol_witness_for(
                alice_note,
                alice_secret,
                channel_set,
                &snapshot.channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )),
            alice_note.value,
            "the spent ledger input and replacement channel note contribute stake only once"
        );
    }

    // Phase 1: Deposit a ledger note and verify the channel replacement
    // becomes eligible only after its aged snapshot has matured.
    fn deposit_to_alice_and_mature(
        fixture: &ChannelLifecycleFixture,
        progress: ChannelLifecycleState,
    ) -> (ChannelLifecycleState, notes::Note) {
        let ChannelLifecycleState {
            state,
            mut ledger_commitments,
            mut channel_commitments,
            channel_parent,
            mut reward_nonce,
        } = progress;

        let eras = &fixture.eras;
        let channel_id = fixture.channel_id;
        let deposit_input = fixture.deposit_input;
        let alice_secret = Fr::from(5u64);
        let genesis_commitments = ledger_commitments.clone();

        // The excess funds the fee; Alice's channel note contains the
        // remaining value under a different ownership key.
        let alice_note = notes::Note::new(
            deposit_input.value - CHANNEL_LIFECYCLE_FEE,
            Fr::from(105u64),
            ZkKey::new(alice_secret).to_public_key(),
        );
        assert_eq!(
            deposit_input.value,
            alice_note.value + CHANNEL_LIFECYCLE_FEE
        );
        assert_ne!(deposit_input.public_key, alice_note.public_key);
        assert_eq!(
            alice_note.public_key,
            ZkKey::new(alice_secret).to_public_key()
        );

        let deposit_tx = channel_deposit_tx(fixture, &ledger_commitments, alice_note);

        let (state, _) = state
            .try_apply_header::<HeaderId>(Slot::from(1u64), &Fr::ZERO, &UncleSlots::default(), eras)
            .unwrap();
        let (state, deposit_fees, _, deposit_deferred) = state
            .try_apply_transaction::<_, HeaderId>(eras, &deposit_tx)
            .unwrap();

        assert_deferred_transfers_are_valid(&deposit_deferred);
        assert_eq!(deposit_deferred.zk_transfers().len(), 1);
        assert_fee_budget(&deposit_fees, CHANNEL_LIFECYCLE_FEE);

        let (mut state, reward_commitment) =
            finish_test_block(state, eras, &deposit_fees, reward_nonce);
        reward_nonce += 1;
        ledger_commitments.push(reward_commitment);
        channel_commitments.push(alice_note.commitment());

        assert_set_commitments(state.latest_note_sets().ledger(), &ledger_commitments);
        assert_set_commitments(
            state.latest_note_sets().channel(&channel_id).unwrap(),
            &channel_commitments,
        );

        // The latest nullifier excludes the spent ledger note, while the
        // channel output has not yet reached an eligible snapshot.
        assert_deposit_before_snapshot(
            &state,
            fixture,
            &alice_note,
            &genesis_commitments,
            &channel_commitments,
        );

        // Epoch 2's snapshot includes the deposit block from epoch 1.
        let deposit_snapshot_ledger = ledger_commitments.clone();
        let deposit_snapshot_channel = channel_commitments.clone();
        state = advance_channel_snapshot(
            state,
            eras,
            &mut ledger_commitments,
            &mut reward_nonce,
            [Epoch::new(1), Epoch::new(2)],
        );

        assert_deposit_snapshot(
            &state,
            fixture,
            &alice_note,
            &ChannelSnapshot {
                ledger: deposit_snapshot_ledger,
                channel: deposit_snapshot_channel,
            },
        );

        (
            ChannelLifecycleState {
                state,
                ledger_commitments,
                channel_commitments,
                channel_parent,
                reward_nonce,
            },
            alice_note,
        )
    }

    fn channel_transfer_tx(
        fixture: &ChannelLifecycleFixture,
        ledger_commitments: &[NoteCommitment],
        channel_commitments: &[NoteCommitment],
        channel_parent: MsgId,
        alice_note: notes::Note,
    ) -> (
        SignedOps<Preverified, StandardMode>,
        InscriptionOp,
        notes::Note,
        notes::Note,
    ) {
        let channel_id = fixture.channel_id;
        let fee_transfer_input = fixture.fee_transfer_input;
        let fee_transfer_secret = Fr::from(2u64);
        let alice_secret = Fr::from(5u64);
        let bob_secret = Fr::from(7u64);

        // The transaction fee is funded by an independent ledger note;
        // transferring ownership does not reduce channel value.
        let bob_note = notes::Note::new(
            alice_note.value,
            Fr::from(106u64),
            ZkKey::new(bob_secret).to_public_key(),
        );
        assert_eq!(alice_note.value, bob_note.value);
        assert_ne!(alice_note.public_key, bob_note.public_key);
        assert_eq!(bob_note.public_key, ZkKey::new(bob_secret).to_public_key());

        let fee_transfer_change = notes::Note::new(
            fee_transfer_input.value - CHANNEL_LIFECYCLE_FEE,
            Fr::from(107u64),
            fee_transfer_input.public_key,
        );
        let (ledger_mmr, _) = note_commitments_with_paths(ledger_commitments);
        let (channel_mmr, _) = note_commitments_with_paths(channel_commitments);
        let user_step = Step {
            inputs: [note_nullifier(&alice_note, alice_secret)].into(),
            outputs: [bob_note.commitment()].into(),
            commitment_merkle_root: channel_mmr.frontier_root(),
            inscription: Inscription::default(),
        };
        let transfer_inscription = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(b"alice to bob".to_vec()),
            parent: channel_parent,
            signer: fixture.verifying_key.into_unverified(),
            mini_blocks: [MiniBlock::from([user_step.clone()])].into(),
        };
        let fee_transfer = TransferOp::new(
            [note_nullifier(&fee_transfer_input, fee_transfer_secret)].into(),
            [fee_transfer_change.commitment()].into(),
            ledger_mmr.frontier_root(),
            CHANNEL_LIFECYCLE_FEE,
        );
        let transfer_ops = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![
                Op::Transfer(fee_transfer),
                Op::ChannelInscribe(transfer_inscription.clone()),
            ]),
        );
        let transfer_hash = transfer_ops.hash();
        let transfer_hash_fr = *TxHashView::from(transfer_hash).as_fr();
        let fee_transfer_proof = prove_note_transfer(
            fee_transfer_input,
            fee_transfer_secret,
            1,
            &[fee_transfer_change],
            ledger_commitments,
            transfer_hash_fr,
        );
        let channel_transfer_proof = prove_note_transfer(
            alice_note,
            alice_secret,
            0,
            &[bob_note],
            channel_commitments,
            step_id(&channel_id, &user_step),
        );
        let transfer_tx = SignedOps::from_parts(
            transfer_ops,
            OpProofs::from([
                OpProof::ZkTransfer(fee_transfer_proof),
                OpProof::ChannelInscribe(ChannelInscribeProof::new(
                    fixture
                        .signing_key
                        .sign_payload(transfer_hash.as_signing_bytes()),
                    vec![channel_transfer_proof],
                )),
            ]),
        )
        .unwrap()
        .preverify()
        .unwrap();

        (
            transfer_tx,
            transfer_inscription,
            bob_note,
            fee_transfer_change,
        )
    }

    fn assert_transfer_snapshot(
        state: &LedgerState,
        fixture: &ChannelLifecycleFixture,
        alice_note: &notes::Note,
        bob_note: &notes::Note,
        snapshot: &ChannelSnapshot,
    ) {
        let channel_id = fixture.channel_id;
        let channel_set = NoteSetIndex::Channel(channel_id);
        let alice_secret = Fr::from(5u64);
        let bob_secret = Fr::from(7u64);
        assert_set_commitments(state.aged_note_sets().ledger(), &snapshot.ledger);
        assert_set_commitments(
            state.aged_note_sets().channel(&channel_id).unwrap(),
            &snapshot.channel,
        );
        assert!(matches!(
            pol_witness_for(
                alice_note,
                alice_secret,
                channel_set,
                &snapshot.channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            ),
            Err(LeaderWitnessError::Spent)
        ));
        assert!(
            pol_witness_for(
                bob_note,
                bob_secret,
                channel_set,
                &snapshot.channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )
            .is_ok()
        );
        assert_eq!(
            eligible_stake_value(pol_witness_for(
                alice_note,
                alice_secret,
                channel_set,
                &snapshot.channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )) + eligible_stake_value(pol_witness_for(
                bob_note,
                bob_secret,
                channel_set,
                &snapshot.channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )),
            bob_note.value,
            "a channel transfer moves eligible stake from Alice's spent note to Bob's replacement"
        );
    }

    // Phase 2: Transfer Alice's channel value to Bob and verify that only
    // Bob can use the value for PoL after the next snapshot matures.
    fn transfer_alice_to_bob_and_mature(
        fixture: &ChannelLifecycleFixture,
        progress: ChannelLifecycleState,
        alice_note: notes::Note,
    ) -> (ChannelLifecycleState, notes::Note, ChannelSnapshot) {
        let ChannelLifecycleState {
            state,
            mut ledger_commitments,
            mut channel_commitments,
            mut channel_parent,
            mut reward_nonce,
        } = progress;
        let eras = &fixture.eras;
        let channel_id = fixture.channel_id;
        let fee_transfer_input = fixture.fee_transfer_input;
        let fee_transfer_secret = Fr::from(2u64);
        let alice_secret = Fr::from(5u64);
        let transfer_slot = eras
            .starting_slot_for_epoch(Epoch::new(2))
            .strict_add(1u64.into());

        let (transfer_tx, transfer_inscription, bob_note, fee_transfer_change) =
            channel_transfer_tx(
                fixture,
                &ledger_commitments,
                &channel_commitments,
                channel_parent,
                alice_note,
            );
        let (ledger_mmr, _) = note_commitments_with_paths(&ledger_commitments);
        assert_eq!(
            ledger_mmr.frontier_root(),
            state.latest_note_sets().ledger().commitment_root()
        );
        let (channel_mmr, _) = note_commitments_with_paths(&channel_commitments);
        assert_eq!(
            channel_mmr.frontier_root(),
            state
                .latest_note_sets()
                .channel(&channel_id)
                .unwrap()
                .commitment_root()
        );

        let (state, _) = state
            .try_apply_header::<HeaderId>(transfer_slot, &Fr::ZERO, &UncleSlots::default(), eras)
            .unwrap();
        let (state, transfer_fees, _, transfer_deferred) = state
            .try_apply_transaction::<_, HeaderId>(eras, &transfer_tx)
            .unwrap();

        assert_deferred_transfers_are_valid(&transfer_deferred);
        assert_eq!(transfer_deferred.zk_transfers().len(), 2);
        assert_fee_budget(&transfer_fees, CHANNEL_LIFECYCLE_FEE);
        assert!(
            state
                .latest_note_sets()
                .channel(&channel_id)
                .unwrap()
                .contains_nullifier(&note_nullifier(&alice_note, alice_secret))
                .unwrap()
        );
        assert!(
            state
                .latest_note_sets()
                .ledger()
                .contains_nullifier(&note_nullifier(&fee_transfer_input, fee_transfer_secret))
                .unwrap()
        );

        ledger_commitments.push(fee_transfer_change.commitment());
        channel_commitments.push(bob_note.commitment());
        channel_parent = transfer_inscription.id();
        let (mut state, reward_commitment) =
            finish_test_block(state, eras, &transfer_fees, reward_nonce);
        reward_nonce += 1;
        ledger_commitments.push(reward_commitment);

        assert_set_commitments(state.latest_note_sets().ledger(), &ledger_commitments);
        assert_set_commitments(
            state.latest_note_sets().channel(&channel_id).unwrap(),
            &channel_commitments,
        );

        // Alice's commitment remains in the aged MMR, but the latest
        // nullifier records her spend. Bob is the eligible replacement.
        let transfer_snapshot_ledger = ledger_commitments.clone();
        let transfer_snapshot_channel = channel_commitments.clone();
        state = advance_channel_snapshot(
            state,
            eras,
            &mut ledger_commitments,
            &mut reward_nonce,
            [Epoch::new(3), Epoch::new(4)],
        );
        let transfer_snapshot = ChannelSnapshot {
            ledger: transfer_snapshot_ledger,
            channel: transfer_snapshot_channel,
        };
        assert_transfer_snapshot(&state, fixture, &alice_note, &bob_note, &transfer_snapshot);

        (
            ChannelLifecycleState {
                state,
                ledger_commitments,
                channel_commitments,
                channel_parent,
                reward_nonce,
            },
            bob_note,
            transfer_snapshot,
        )
    }

    // Phase 3: Schedule a delayed withdrawal. Bob remains unspent while
    // pending; the future ledger output must not duplicate eligible stake.
    fn channel_withdrawal_tx(
        fixture: &ChannelLifecycleFixture,
        ledger_commitments: &[NoteCommitment],
        channel_commitments: &[NoteCommitment],
        bob_note: notes::Note,
        withdrawal_output: notes::Note,
        fee_withdraw_change: notes::Note,
    ) -> SignedOps<Preverified, StandardMode> {
        let channel_id = fixture.channel_id;
        let bob_secret = Fr::from(7u64);
        let fee_withdraw_input = fixture.fee_withdraw_input;
        let fee_withdraw_secret = Fr::from(3u64);
        let (ledger_mmr, _) = note_commitments_with_paths(ledger_commitments);
        let (channel_mmr, _) = note_commitments_with_paths(channel_commitments);
        let withdraw_op = ChannelWithdrawOp {
            channel_id,
            inputs: [note_nullifier(&bob_note, bob_secret)].into(),
            outputs: [withdrawal_output.commitment()].into(),
            commitment_merkle_root: channel_mmr.frontier_root(),
        };
        let fee_withdraw_op = TransferOp::new(
            [note_nullifier(&fee_withdraw_input, fee_withdraw_secret)].into(),
            [fee_withdraw_change.commitment()].into(),
            ledger_mmr.frontier_root(),
            CHANNEL_LIFECYCLE_FEE,
        );
        let ops = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![
                Op::Transfer(fee_withdraw_op),
                Op::ChannelWithdraw(withdraw_op),
            ]),
        );
        let message = *TxHashView::from(ops.hash()).as_fr();
        let fee_proof = prove_note_transfer(
            fee_withdraw_input,
            fee_withdraw_secret,
            2,
            &[fee_withdraw_change],
            ledger_commitments,
            message,
        );
        let channel_proof = prove_note_transfer(
            bob_note,
            bob_secret,
            1,
            &[withdrawal_output],
            channel_commitments,
            message,
        );
        SignedOps::from_parts(
            ops,
            OpProofs::from([
                OpProof::ZkTransfer(fee_proof),
                OpProof::ZkTransfer(channel_proof),
            ]),
        )
        .unwrap()
        .preverify()
        .unwrap()
    }

    fn assert_pending_withdrawal_stake(
        state: &LedgerState,
        fixture: &ChannelLifecycleFixture,
        pending: &PendingChannelWithdrawal,
    ) {
        let bob_secret = Fr::from(7u64);
        let channel_set = NoteSetIndex::Channel(fixture.channel_id);
        assert!(
            pol_witness_for(
                &pending.bob_note,
                bob_secret,
                channel_set,
                &pending.transfer_snapshot.channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )
            .is_ok()
        );
        assert_eq!(
            eligible_stake_value(pol_witness_for(
                &pending.bob_note,
                bob_secret,
                channel_set,
                &pending.transfer_snapshot.channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )) + eligible_stake_value(pol_witness_for(
                &pending.withdrawal_output,
                bob_secret,
                NoteSetIndex::Ledger,
                &pending.transfer_snapshot.ledger,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )),
            pending.bob_note.value,
            "a pending withdrawal does not duplicate Bob's stake into the ledger"
        );
    }

    fn schedule_bob_withdrawal(
        fixture: &ChannelLifecycleFixture,
        progress: ChannelLifecycleState,
        bob_note: notes::Note,
        transfer_snapshot: ChannelSnapshot,
    ) -> PendingChannelWithdrawal {
        let ChannelLifecycleState {
            state,
            mut ledger_commitments,
            channel_commitments,
            channel_parent,
            mut reward_nonce,
        } = progress;

        let eras = &fixture.eras;
        let channel_id = fixture.channel_id;
        let fee_withdraw_input = fixture.fee_withdraw_input;
        let bob_secret = Fr::from(7u64);

        let withdrawal_output =
            notes::Note::new(bob_note.value, Fr::from(108u64), bob_note.public_key);
        assert_eq!(bob_note.value, withdrawal_output.value);
        let fee_withdraw_change = notes::Note::new(
            fee_withdraw_input.value - CHANNEL_LIFECYCLE_FEE,
            Fr::from(109u64),
            fee_withdraw_input.public_key,
        );

        let withdraw_tx = channel_withdrawal_tx(
            fixture,
            &ledger_commitments,
            &channel_commitments,
            bob_note,
            withdrawal_output,
            fee_withdraw_change,
        );

        let withdraw_slot = eras
            .starting_slot_for_epoch(Epoch::new(4))
            .strict_add(1u64.into());
        let (state, _) = state
            .try_apply_header::<HeaderId>(withdraw_slot, &Fr::ZERO, &UncleSlots::default(), eras)
            .unwrap();
        let (state, withdraw_fees, _, withdraw_deferred) = state
            .try_apply_transaction::<_, HeaderId>(eras, &withdraw_tx)
            .unwrap();

        assert_deferred_transfers_are_valid(&withdraw_deferred);
        assert_eq!(withdraw_deferred.zk_transfers().len(), 2);
        assert_fee_budget(&withdraw_fees, CHANNEL_LIFECYCLE_FEE);
        assert!(
            !state
                .latest_note_sets()
                .channel(&channel_id)
                .unwrap()
                .contains_nullifier(&note_nullifier(&bob_note, bob_secret))
                .unwrap()
        );

        let due = withdraw_slot.strict_add(fixture.withdraw_delay);
        assert_eq!(
            state
                .cryptarchia_ledger
                .pending_withdrawals
                .iter()
                .map(|withdrawal| withdrawal.due)
                .collect::<Vec<_>>(),
            vec![due]
        );

        ledger_commitments.push(fee_withdraw_change.commitment());
        let (state, reward_commitment) =
            finish_test_block(state, eras, &withdraw_fees, reward_nonce);
        reward_nonce += 1;
        ledger_commitments.push(reward_commitment);

        let pending = PendingChannelWithdrawal {
            progress: ChannelLifecycleState {
                state,
                ledger_commitments,
                channel_commitments,
                channel_parent,
                reward_nonce,
            },
            bob_note,
            withdrawal_output,
            withdraw_slot,
            due,
            transfer_snapshot,
        };
        assert_pending_withdrawal_stake(&pending.progress.state, fixture, &pending);
        pending
    }

    fn assert_release_immediate(
        state: &LedgerState,
        events: &[HeaderEvent],
        fixture: &ChannelLifecycleFixture,
        pending: &PendingChannelWithdrawal,
        ledger_root_before_release: Fr,
        released_ledger_commitments: &[NoteCommitment],
    ) {
        let channel_id = fixture.channel_id;
        let channel_set = NoteSetIndex::Channel(channel_id);
        let bob_note = pending.bob_note;
        let bob_secret = Fr::from(7u64);
        let withdrawal_output = pending.withdrawal_output;
        assert_eq!(
            state.cryptarchia_ledger.pending_withdrawals.iter().count(),
            0
        );
        assert!(events.iter().any(|event| matches!(
            event,
            HeaderEvent::WithdrawalReleased { note_set, outputs, .. }
                if *note_set == channel_set && outputs.as_slice() == [withdrawal_output.commitment()]
        )));
        assert!(
            state
                .latest_note_sets()
                .channel(&channel_id)
                .unwrap()
                .contains_nullifier(&note_nullifier(&bob_note, bob_secret))
                .unwrap()
        );
        assert_eq!(bob_note.value, withdrawal_output.value);
        assert_ne!(
            state.latest_note_sets().ledger().commitment_root(),
            ledger_root_before_release
        );
        // Bob is spent immediately. The released note is still too new
        // to be included in the aged ledger snapshot.
        assert!(matches!(
            pol_witness_for(
                &bob_note,
                bob_secret,
                channel_set,
                &pending.transfer_snapshot.channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            ),
            Err(LeaderWitnessError::Spent)
        ));
        assert!(matches!(
            pol_witness_for(
                &withdrawal_output,
                bob_secret,
                NoteSetIndex::Ledger,
                &pending.transfer_snapshot.ledger,
                state.aged_note_sets(),
                state.latest_note_sets(),
            ),
            Err(LeaderWitnessError::AgedPathMismatch(NoteSetIndex::Ledger))
        ));
        assert_eq!(
            eligible_stake_value(pol_witness_for(
                &bob_note,
                bob_secret,
                channel_set,
                &pending.transfer_snapshot.channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )) + eligible_stake_value(pol_witness_for(
                &withdrawal_output,
                bob_secret,
                NoteSetIndex::Ledger,
                &pending.transfer_snapshot.ledger,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )),
            0,
            "released value is not eligible before the ledger snapshot matures"
        );
        assert_set_commitments(
            state.latest_note_sets().ledger(),
            released_ledger_commitments,
        );
    }

    fn assert_released_snapshot(
        state: &LedgerState,
        fixture: &ChannelLifecycleFixture,
        pending: &PendingChannelWithdrawal,
        released_snapshot_ledger: &[NoteCommitment],
        released_ledger_commitments: &[NoteCommitment],
    ) {
        let channel_id = fixture.channel_id;
        let channel_set = NoteSetIndex::Channel(channel_id);
        let bob_secret = Fr::from(7u64);
        let bob_note = pending.bob_note;
        let withdrawal_output = pending.withdrawal_output;
        let released_snapshot_channel = &pending.progress.channel_commitments;
        assert_set_commitments(
            state.latest_note_sets().ledger(),
            released_ledger_commitments,
        );
        assert_set_commitments(state.aged_note_sets().ledger(), released_snapshot_ledger);
        assert!(
            pol_witness_for(
                &withdrawal_output,
                bob_secret,
                NoteSetIndex::Ledger,
                released_snapshot_ledger,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )
            .is_ok()
        );
        assert!(matches!(
            pol_witness_for(
                &bob_note,
                bob_secret,
                channel_set,
                released_snapshot_channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            ),
            Err(LeaderWitnessError::Spent)
        ));
        assert_eq!(
            eligible_stake_value(pol_witness_for(
                &bob_note,
                bob_secret,
                channel_set,
                released_snapshot_channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )) + eligible_stake_value(pol_witness_for(
                &withdrawal_output,
                bob_secret,
                NoteSetIndex::Ledger,
                released_snapshot_ledger,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )),
            withdrawal_output.value,
            "released value becomes eligible once, after the ledger snapshot matures"
        );
    }

    // Phase 4a: Successful release consumes Bob's channel note and
    // eventually makes its ledger replacement eligible for PoL.
    fn assert_successful_withdrawal_release(
        fixture: &ChannelLifecycleFixture,
        pending: &PendingChannelWithdrawal,
    ) -> u64 {
        let eras = &fixture.eras;
        let mut reward_nonce = pending.progress.reward_nonce;
        let mut released_ledger_commitments = pending.progress.ledger_commitments.clone();
        let (released_state, release_events) = pending
            .progress
            .state
            .clone()
            .try_apply_header::<HeaderId>(pending.due, &Fr::ZERO, &UncleSlots::default(), eras)
            .unwrap();
        let ledger_root_before_release = pending
            .progress
            .state
            .latest_note_sets()
            .ledger()
            .commitment_root();
        released_ledger_commitments.push(pending.withdrawal_output.commitment());
        assert_release_immediate(
            &released_state,
            &release_events,
            fixture,
            pending,
            ledger_root_before_release,
            &released_ledger_commitments,
        );

        let (released_state, reward_commitment) =
            finish_test_block(released_state, eras, &GasAndFees::default(), reward_nonce);
        reward_nonce += 1;
        released_ledger_commitments.push(reward_commitment);
        let released_snapshot_ledger = released_ledger_commitments.clone();
        let released_state = advance_channel_snapshot(
            released_state,
            eras,
            &mut released_ledger_commitments,
            &mut reward_nonce,
            [Epoch::new(5), Epoch::new(6)],
        );
        assert_released_snapshot(
            &released_state,
            fixture,
            pending,
            &released_snapshot_ledger,
            &released_ledger_commitments,
        );

        // Keep the deterministic reward nonce sequence for the other branch.
        reward_nonce
    }

    // Phase 4b: Spend Bob's channel note to Carol before the withdrawal
    // due slot, leaving its already-scheduled withdrawal pending.
    fn channel_cancel_tx(
        fixture: &ChannelLifecycleFixture,
        pending: &PendingChannelWithdrawal,
        ledger_commitments: &[NoteCommitment],
        channel_commitments: &[NoteCommitment],
        carol_note: notes::Note,
        fee_cancel_change: notes::Note,
    ) -> SignedOps<Preverified, StandardMode> {
        let channel_id = fixture.channel_id;
        let fee_cancel_input = fixture.fee_cancel_input;
        let fee_cancel_secret = Fr::from(4u64);
        let bob_note = pending.bob_note;
        let bob_secret = Fr::from(7u64);
        let (ledger_mmr, _) = note_commitments_with_paths(ledger_commitments);
        let (channel_mmr, _) = note_commitments_with_paths(channel_commitments);
        let cancel_step = Step {
            inputs: [note_nullifier(&bob_note, bob_secret)].into(),
            outputs: [carol_note.commitment()].into(),
            commitment_merkle_root: channel_mmr.frontier_root(),
            inscription: Inscription::default(),
        };
        let cancel_inscription = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(b"bob to carol".to_vec()),
            parent: pending.progress.channel_parent,
            signer: fixture.verifying_key.into_unverified(),
            mini_blocks: [MiniBlock::from([cancel_step.clone()])].into(),
        };
        let fee_cancel_op = TransferOp::new(
            [note_nullifier(&fee_cancel_input, fee_cancel_secret)].into(),
            [fee_cancel_change.commitment()].into(),
            ledger_mmr.frontier_root(),
            CHANNEL_LIFECYCLE_FEE,
        );
        let cancel_ops = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![
                Op::Transfer(fee_cancel_op),
                Op::ChannelInscribe(cancel_inscription),
            ]),
        );
        let cancel_hash = cancel_ops.hash();
        let cancel_hash_fr = *TxHashView::from(cancel_hash).as_fr();
        let fee_cancel_proof = prove_note_transfer(
            fee_cancel_input,
            fee_cancel_secret,
            3,
            &[fee_cancel_change],
            ledger_commitments,
            cancel_hash_fr,
        );
        let channel_cancel_proof = prove_note_transfer(
            bob_note,
            bob_secret,
            1,
            &[carol_note],
            channel_commitments,
            step_id(&channel_id, &cancel_step),
        );
        SignedOps::from_parts(
            cancel_ops,
            OpProofs::from([
                OpProof::ZkTransfer(fee_cancel_proof),
                OpProof::ChannelInscribe(ChannelInscribeProof::new(
                    fixture
                        .signing_key
                        .sign_payload(cancel_hash.as_signing_bytes()),
                    vec![channel_cancel_proof],
                )),
            ]),
        )
        .unwrap()
        .preverify()
        .unwrap()
    }

    // Phase 4b: Spend Bob's channel note to Carol before the withdrawal
    // due slot, leaving its already-scheduled withdrawal pending.
    fn spend_bob_to_carol_before_release(
        fixture: &ChannelLifecycleFixture,
        pending: &PendingChannelWithdrawal,
        mut reward_nonce: u64,
    ) -> SpentBeforeRelease {
        let eras = &fixture.eras;
        let channel_id = fixture.channel_id;
        let fee_cancel_input = fixture.fee_cancel_input;
        let bob_note = pending.bob_note;
        let bob_secret = Fr::from(7u64);
        let carol_secret = Fr::from(6u64);
        let mut ledger_commitments = pending.progress.ledger_commitments.clone();
        let mut channel_commitments = pending.progress.channel_commitments.clone();

        let carol_note = notes::Note::new(
            bob_note.value,
            Fr::from(110u64),
            ZkKey::new(carol_secret).to_public_key(),
        );
        assert_eq!(bob_note.value, carol_note.value);
        let fee_cancel_change = notes::Note::new(
            fee_cancel_input.value - CHANNEL_LIFECYCLE_FEE,
            Fr::from(111u64),
            fee_cancel_input.public_key,
        );

        // The spend is after the withdrawal request, but before release.
        let cancel_slot = pending.withdraw_slot.strict_add(1u64.into());
        let (cancel_state, _) = pending
            .progress
            .state
            .clone()
            .try_apply_header::<HeaderId>(cancel_slot, &Fr::ZERO, &UncleSlots::default(), eras)
            .unwrap();

        let cancel_tx = channel_cancel_tx(
            fixture,
            pending,
            &ledger_commitments,
            &channel_commitments,
            carol_note,
            fee_cancel_change,
        );

        let (cancel_state, cancel_fees, _, cancel_deferred) = cancel_state
            .try_apply_transaction::<_, HeaderId>(eras, &cancel_tx)
            .unwrap();
        assert_deferred_transfers_are_valid(&cancel_deferred);
        assert_eq!(cancel_deferred.zk_transfers().len(), 2);
        assert_fee_budget(&cancel_fees, CHANNEL_LIFECYCLE_FEE);
        assert!(
            cancel_state
                .latest_note_sets()
                .channel(&channel_id)
                .unwrap()
                .contains_nullifier(&note_nullifier(&bob_note, bob_secret))
                .unwrap()
        );
        assert_eq!(
            cancel_state
                .cryptarchia_ledger
                .pending_withdrawals
                .iter()
                .count(),
            1
        );

        ledger_commitments.push(fee_cancel_change.commitment());
        channel_commitments.push(carol_note.commitment());
        let (state, reward_commitment) =
            finish_test_block(cancel_state, eras, &cancel_fees, reward_nonce);
        reward_nonce += 1;
        ledger_commitments.push(reward_commitment);

        SpentBeforeRelease {
            state,
            ledger_commitments,
            channel_commitments,
            carol_note,
            reward_nonce,
        }
    }

    fn assert_withdrawal_cancelled_at_due(
        state: &LedgerState,
        events: &[HeaderEvent],
        fixture: &ChannelLifecycleFixture,
        pending: &PendingChannelWithdrawal,
        ledger_commitments: &[NoteCommitment],
        carol_note: &notes::Note,
    ) {
        let channel_id = fixture.channel_id;
        let channel_set = NoteSetIndex::Channel(channel_id);
        let bob_note = pending.bob_note;
        let bob_secret = Fr::from(7u64);
        let carol_secret = Fr::from(6u64);
        let withdrawal_output = pending.withdrawal_output;
        assert_eq!(
            state.cryptarchia_ledger.pending_withdrawals.iter().count(),
            0
        );
        assert!(events.iter().all(|event| !matches!(
            event,
            HeaderEvent::WithdrawalReleased { note_set, outputs, .. }
                if *note_set == channel_set && outputs.as_slice() == [withdrawal_output.commitment()]
        )));
        assert!(
            state
                .latest_note_sets()
                .channel(&channel_id)
                .unwrap()
                .contains_nullifier(&note_nullifier(&bob_note, bob_secret))
                .unwrap()
        );
        assert_set_commitments(state.latest_note_sets().ledger(), ledger_commitments);
        assert!(matches!(
            pol_witness_for(
                &bob_note,
                bob_secret,
                channel_set,
                &pending.transfer_snapshot.channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            ),
            Err(LeaderWitnessError::Spent)
        ));
        assert!(matches!(
            pol_witness_for(
                carol_note,
                carol_secret,
                channel_set,
                &pending.transfer_snapshot.channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            ),
            Err(LeaderWitnessError::AgedPathMismatch(channel)) if channel == channel_set
        ));
    }

    fn assert_cancelled_withdrawal_snapshot(
        state: &LedgerState,
        fixture: &ChannelLifecycleFixture,
        pending: &PendingChannelWithdrawal,
        carol_note: &notes::Note,
        cancel_snapshot_ledger: &[NoteCommitment],
        cancel_snapshot_channel: &[NoteCommitment],
        ledger_commitments: &[NoteCommitment],
    ) {
        let channel_id = fixture.channel_id;
        let channel_set = NoteSetIndex::Channel(channel_id);
        let bob_note = pending.bob_note;
        let bob_secret = Fr::from(7u64);
        let carol_secret = Fr::from(6u64);
        let withdrawal_output = pending.withdrawal_output;
        assert_set_commitments(state.latest_note_sets().ledger(), ledger_commitments);
        assert_set_commitments(state.aged_note_sets().ledger(), cancel_snapshot_ledger);
        assert_set_commitments(
            state.aged_note_sets().channel(&channel_id).unwrap(),
            cancel_snapshot_channel,
        );
        assert!(
            pol_witness_for(
                carol_note,
                carol_secret,
                channel_set,
                cancel_snapshot_channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )
            .is_ok()
        );
        assert!(matches!(
            pol_witness_for(
                &withdrawal_output,
                bob_secret,
                NoteSetIndex::Ledger,
                cancel_snapshot_ledger,
                state.aged_note_sets(),
                state.latest_note_sets(),
            ),
            Err(LeaderWitnessError::AgedPathMismatch(NoteSetIndex::Ledger))
        ));
        assert_eq!(
            eligible_stake_value(pol_witness_for(
                &bob_note,
                bob_secret,
                channel_set,
                cancel_snapshot_channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )) + eligible_stake_value(pol_witness_for(
                carol_note,
                carol_secret,
                channel_set,
                cancel_snapshot_channel,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )) + eligible_stake_value(pol_witness_for(
                &withdrawal_output,
                bob_secret,
                NoteSetIndex::Ledger,
                cancel_snapshot_ledger,
                state.aged_note_sets(),
                state.latest_note_sets(),
            )),
            carol_note.value,
            "cancellation leaves Carol's replacement as the sole eligible channel value"
        );
    }

    // Phase 4c: Verify that the pending withdrawal is cancelled, no ledger
    // output is released, and Carol alone eventually holds the eligible value.
    fn assert_spend_cancels_withdrawal(
        fixture: &ChannelLifecycleFixture,
        pending: &PendingChannelWithdrawal,
        spent: SpentBeforeRelease,
    ) {
        let eras = &fixture.eras;
        let SpentBeforeRelease {
            state,
            mut ledger_commitments,
            channel_commitments,
            carol_note,
            mut reward_nonce,
        } = spent;

        // At the due slot the pending entry is removed without a release
        // event or an additional ledger commitment.
        let root_before_due = state.latest_note_sets().ledger().commitment_root();
        let (state, events) = state
            .try_apply_header::<HeaderId>(pending.due, &Fr::ZERO, &UncleSlots::default(), eras)
            .unwrap();
        assert_eq!(
            state.latest_note_sets().ledger().commitment_root(),
            root_before_due,
            "a cancelled withdrawal does not append its pending ledger output"
        );
        assert_withdrawal_cancelled_at_due(
            &state,
            &events,
            fixture,
            pending,
            &ledger_commitments,
            &carol_note,
        );

        let (state, reward_commitment) =
            finish_test_block(state, eras, &GasAndFees::default(), reward_nonce);
        reward_nonce += 1;
        ledger_commitments.push(reward_commitment);

        let cancel_snapshot_ledger = ledger_commitments.clone();
        let cancel_snapshot_channel = channel_commitments;
        let state = advance_channel_snapshot(
            state,
            eras,
            &mut ledger_commitments,
            &mut reward_nonce,
            [Epoch::new(5), Epoch::new(6)],
        );

        assert_cancelled_withdrawal_snapshot(
            &state,
            fixture,
            pending,
            &carol_note,
            &cancel_snapshot_ledger,
            &cancel_snapshot_channel,
            &ledger_commitments,
        );
    }

    /// Verifies ledger/channel value conservation and `PoL` eligibility across
    /// deposit, transfer, delayed withdrawal, and withdrawal cancellation.
    ///
    /// Each transition uses real proofs and production ledger operations.
    /// The two withdrawal outcomes start from the identical pending state.
    /// Spent notes must not contribute stake, and replacement notes become
    /// eligible only after the relevant aged snapshot has matured.
    #[test]
    fn channel_note_transitions_conserve_value_and_pol_eligibility() {
        let (fixture, progress) = channel_lifecycle_fixture();

        let (progress, alice_note) = deposit_to_alice_and_mature(&fixture, progress);
        let (progress, bob_note, snapshot) =
            transfer_alice_to_bob_and_mature(&fixture, progress, alice_note);
        let pending = schedule_bob_withdrawal(&fixture, progress, bob_note, snapshot);

        // Independent outcomes from the same pending-withdrawal state.
        let next_reward_nonce = assert_successful_withdrawal_release(&fixture, &pending);
        let spent = spend_bob_to_carol_before_release(&fixture, &pending, next_reward_nonce);
        assert_spend_cancels_withdrawal(&fixture, &pending, spent);
    }

    fn inscribe_tx(
        ops: Vec<Op>,
        signing_key: &Ed25519Key,
        step_proofs: usize,
    ) -> SignedOps<Preverified, StandardMode> {
        let ops = Ops::new(FORK_DIGEST, TxList::new_unchecked(ops));
        let tx_hash = ops.hash();
        let proofs = ops
            .iter()
            .map(|op| match op {
                Op::ChannelInscribe(_) => OpProof::ChannelInscribe(ChannelInscribeProof::new(
                    signing_key.sign_payload(tx_hash.as_signing_bytes()),
                    std::iter::repeat_with(zero_proof)
                        .take(step_proofs)
                        .collect(),
                )),
                _ => OpProof::ZkTransfer(zero_proof()),
            })
            .collect();
        SignedOps::from_parts(ops, OpProofs::new_unchecked(proofs))
            .unwrap()
            .preverify()
            .unwrap()
    }

    fn one_step(input: u64, output: u64, commitment_merkle_root: Fr) -> MiniBlocks {
        [MiniBlock::from([Step {
            inputs: [NoteNullifier(Fr::from(input))].into(),
            outputs: [NoteCommitment(Fr::from(output))].into(),
            commitment_merkle_root,
            inscription: Inscription::default(),
        }])]
        .into()
    }

    #[test]
    fn deposit_then_step_in_one_transaction_covers_the_deposit() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([1u8; 32]);
        let state = create_channel(state, &eras, channel_id, &signing_key);
        let channel = state
            .mantle_ledger()
            .channels()
            .channel_data(channel_id)
            .unwrap()
            .clone();
        let channel_root = state
            .latest_note_sets()
            .channel(&channel_id)
            .unwrap()
            .commitment_root();
        let deposit = DepositOp {
            channel_id,
            inputs: [NoteNullifier(Fr::ONE)].into(),
            commitment_merkle_root: ledger_root(&state),
            outputs: [NoteCommitment(Fr::from(10u64))].into(),
            excess_value: 0,
            metadata: Metadata::empty(),
        };
        let inscribe = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![1]),
            parent: channel.tip_message,
            signer: verifying_key.into_unverified(),
            mini_blocks: one_step(11, 12, channel_root),
        };

        let (state, _, _, _, deferred) = state
            .try_apply_tx_operations::<_, HeaderId>(
                &eras,
                inscribe_tx(
                    vec![Op::ChannelDeposit(deposit), Op::ChannelInscribe(inscribe)],
                    &signing_key,
                    1,
                ),
            )
            .unwrap();

        let covered = CommitmentMmr::new()
            .push(NoteCommitment(Fr::from(10u64)))
            .unwrap()
            .frontier_root();
        assert_eq!(
            deferred.zk_transfers()[1]
                .inputs()
                .tx_commitment_root
                .into_inner(),
            covered
        );
        assert!(
            state
                .latest_note_sets()
                .channel(&channel_id)
                .unwrap()
                .contains_nullifier(&NoteNullifier(Fr::from(11u64)))
                .unwrap()
        );
    }

    #[test]
    fn a_step_cannot_consume_a_note_an_earlier_inscription_of_the_transaction_consumed() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([1u8; 32]);
        let state = create_channel(state, &eras, channel_id, &signing_key);
        let channel = state
            .mantle_ledger()
            .channels()
            .channel_data(channel_id)
            .unwrap()
            .clone();
        let channel_root = state
            .latest_note_sets()
            .channel(&channel_id)
            .unwrap()
            .commitment_root();
        let first = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![1]),
            parent: channel.tip_message,
            signer: verifying_key.into_unverified(),
            mini_blocks: one_step(11, 12, channel_root),
        };
        let second = InscriptionOp {
            parent: first.id(),
            inscription: Inscription::new_unchecked(vec![2]),
            mini_blocks: one_step(11, 13, channel_root),
            ..first
        };

        assert_eq!(
            state
                .try_apply_tx_operations::<_, HeaderId>(
                    &eras,
                    inscribe_tx(
                        vec![Op::ChannelInscribe(first), Op::ChannelInscribe(second)],
                        &signing_key,
                        1
                    ),
                )
                .err(),
            Some(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(mantle::channel::Error::NoteSet(
                    NoteSetError::AlreadySpent(NoteNullifier(Fr::from(11u64)))
                ))
            ))
        );
    }

    // As `inscribe_tx`, with one sample proof per step of each inscription.
    fn stepped_tx(ops: Vec<Op>, signing_key: &Ed25519Key) -> SignedOps<Preverified, StandardMode> {
        let ops = Ops::new(FORK_DIGEST, TxList::new_unchecked(ops));
        let tx_hash = ops.hash();
        let proofs = ops
            .iter()
            .map(|op| match op {
                Op::ChannelInscribe(inscribe) => {
                    OpProof::ChannelInscribe(ChannelInscribeProof::new(
                        signing_key.sign_payload(tx_hash.as_signing_bytes()),
                        inscribe.steps().map(|_| zero_proof()).collect(),
                    ))
                }
                // A configuration creating its channel takes no signature
                Op::ChannelConfig(_) => {
                    OpProof::ChannelMultiSigProof(ChannelMultiSigProof::empty())
                }
                _ => OpProof::ZkTransfer(zero_proof()),
            })
            .collect();
        SignedOps::from_parts(ops, OpProofs::new_unchecked(proofs))
            .unwrap()
            .preverify()
            .unwrap()
    }

    // The wallet estimate and the ledger charge the same Execution Gas for a
    // transaction mixing every priced shape: a Transfer buffering outputs for
    // the Transfer after it, a configuration creating a channel, a Deposit, and
    // an inscription with a step of `buffered = 1`.
    #[test]
    fn wallet_estimate_matches_the_ledger_charge() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let mut state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        update_ledger_prices(&mut state, 1, 1);
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([1u8; 32]);
        let root = ledger_root(&state);
        let channel_root = CommitmentMmr::new().frontier_root();

        let funding = TransferOp::new(
            [NoteNullifier(Fr::from(31u64))].into(),
            [
                NoteCommitment(Fr::from(32u64)),
                NoteCommitment(Fr::from(33u64)),
            ]
            .into(),
            root,
            1_000_000,
        );
        let second_transfer = TransferOp::new(
            [NoteNullifier(Fr::from(34u64))].into(),
            [NoteCommitment(Fr::from(35u64))].into(),
            root,
            0,
        );
        let deposit = DepositOp {
            channel_id,
            inputs: [NoteNullifier(Fr::ONE)].into(),
            commitment_merkle_root: root,
            outputs: [NoteCommitment(Fr::from(10u64))].into(),
            excess_value: 0,
            metadata: Metadata::empty(),
        };
        let creation = default_channel(channel_id, &signing_key);
        // One mini-block covering the deposit.
        let inscribe = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![2]),
            parent: MsgId::root(),
            signer: verifying_key.into_unverified(),
            mini_blocks: one_step(11, 12, channel_root),
        };
        let tx = stepped_tx(
            vec![
                Op::Transfer(funding),
                Op::Transfer(second_transfer),
                Op::ChannelConfig(creation),
                Op::ChannelDeposit(deposit),
                Op::ChannelInscribe(inscribe),
            ],
            &signing_key,
        );

        let gas_context = OpsGasContext::from_channels(
            state.mantle_ledger().channels(),
            state.get_gas_prices(),
            GAS_PROFILE,
        );
        let estimated = tx
            .op_refs()
            .execution_gas_consumption(&gas_context)
            .unwrap();

        let (_, _, operations_gas, _, _) = state
            .clone()
            .try_apply_tx_operations::<_, HeaderId>(&eras, tx.clone())
            .unwrap();
        let (_, gas_and_fees, _, _) = state
            .try_apply_transaction::<_, HeaderId>(&eras, &tx)
            .unwrap();

        // The first Transfer (10 + 4177 + 1758 + 2 * 58), the second one with
        // its root extended over the 2 commitments buffered (10 + 4177
        // + 2332 + 2 * 60 + 1758 + 58), the creating configuration, the
        // Deposit with its root extended over the 3 buffered (26 + 4177 +
        // 2332 + 3 * 60 + 1758 + 58) and the inscription of the step
        // buffering 1 (28 + 4177 + 2332 + 60 + 1758 + 58).
        assert_eq!(
            operations_gas,
            Gas::new(
                (10 + 4_177 + 1_758 + 116)
                    + (10 + 4_177 + 2_332 + 120 + 1_758 + 58)
                    + 24
                    + (26 + 4_177 + 2_332 + 180 + 1_758 + 58)
                    + (26 + 557)
                    + (28 + 4_177 + 2_332 + 60 + 1_758 + 58)
            )
        );
        // The bytes of the transaction and the one channel note set it changed.
        let terms = GAS_PROFILE.tx_terms_gas(tx.storage_size(), 1).unwrap();
        assert_eq!(
            gas_and_fees.execution_gas,
            operations_gas.checked_add(terms).unwrap()
        );
        assert_eq!(estimated, gas_and_fees.execution_gas);
    }

    #[test]
    fn withdrawal_waits_for_its_due_slot_and_adds_nothing_to_the_balance() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (signing_key, _) = create_test_keys();
        let channel_id = ChannelId::from([1u8; 32]);
        let state = create_channel(state, &eras, channel_id, &signing_key);
        let channel_root = state
            .latest_note_sets()
            .channel(&channel_id)
            .unwrap()
            .commitment_root();
        let ledger_before = ledger_root(&state);
        let withdraw = ChannelWithdrawOp {
            channel_id,
            inputs: [NoteNullifier(Fr::from(5u64))].into(),
            commitment_merkle_root: channel_root,
            outputs: [NoteCommitment(Fr::from(50u64))].into(),
        };
        let tx = SignedOps::from_parts(
            Ops::new(FORK_DIGEST, [Op::ChannelWithdraw(withdraw)]),
            OpProofs::from([OpProof::ZkTransfer(zero_proof())]),
        )
        .unwrap()
        .preverify()
        .unwrap();

        let (state, balance, _, events, deferred) = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, tx)
            .unwrap();

        assert_eq!(balance, 0);
        assert_eq!(events, []);
        assert_eq!(deferred.zk_transfers().len(), 1);
        assert_eq!(ledger_root(&state), ledger_before);
        assert!(
            !state
                .latest_note_sets()
                .channel(&channel_id)
                .unwrap()
                .contains_nullifier(&NoteNullifier(Fr::from(5u64)))
                .unwrap()
        );
        assert_eq!(
            state
                .cryptarchia_ledger
                .pending_withdrawals
                .iter()
                .map(|w| (w.due, w.note_set_index))
                .collect::<Vec<_>>(),
            vec![(
                state.slot().strict_add(test_config.channel_withdraw_delay),
                NoteSetIndex::Channel(channel_id)
            )]
        );
    }

    #[test]
    fn a_proposal_header_is_the_header_without_its_proof() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let slot = Slot::from(1u64);
        let proof = generate_proof(&state.cryptarchia_ledger, &note(), slot);

        let (mut header, header_events) = state
            .clone()
            .try_apply_header::<HeaderId>(slot, &proof.entropy(), &UncleSlots::default(), &eras)
            .unwrap();
        let (proposal, proposal_events) = state
            .clone()
            .try_apply_proposal_header::<HeaderId>(slot, &UncleSlots::default(), &eras)
            .unwrap();

        // only the header with its proof folds the proof's entropy into the
        // nonce
        assert_ne!(
            header.cryptarchia_ledger.nonce,
            state.cryptarchia_ledger.nonce
        );
        assert_eq!(
            proposal.cryptarchia_ledger.nonce,
            state.cryptarchia_ledger.nonce
        );
        header.cryptarchia_ledger.nonce = state.cryptarchia_ledger.nonce;
        assert_eq!(proposal, header);
        assert_eq!(format!("{proposal_events:?}"), format!("{header_events:?}"));
    }

    #[test]
    fn due_withdrawals_are_released_before_the_transactions_of_the_block() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let mut state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let channel_id = ChannelId::from([4u8; 32]);
        let channel_set = NoteSetIndex::Channel(channel_id);
        state.cryptarchia_ledger.note_sets = state
            .cryptarchia_ledger
            .note_sets
            .clone()
            .with_channel(channel_id);
        let ledger_before = state.latest_note_sets().ledger().clone();
        let withdrawal = PendingWithdrawal {
            due: Slot::from(1u64),
            note_set_index: channel_set,
            inputs: [NoteNullifier(Fr::from(7u64))].into(),
            outputs: [NoteCommitment(Fr::from(70u64))].into(),
        };
        state.cryptarchia_ledger.pending_withdrawals =
            PendingWithdrawals::new().push(withdrawal.clone());
        let proof = generate_proof(&state.cryptarchia_ledger, &note(), Slot::from(1u64));

        let (state, events) = state
            .try_apply_header::<HeaderId>(
                Slot::from(1u64),
                &proof.entropy(),
                &UncleSlots::default(),
                &eras,
            )
            .unwrap();

        assert_eq!(
            state.cryptarchia_ledger.pending_withdrawals.iter().count(),
            0
        );
        assert!(
            state
                .latest_note_sets()
                .get(channel_set)
                .unwrap()
                .contains_nullifier(&NoteNullifier(Fr::from(7u64)))
                .unwrap()
        );
        assert_eq!(
            state.latest_note_sets().ledger().commitment_root(),
            ledger_before
                .execute_adding(&[NoteCommitment(Fr::from(70u64))])
                .unwrap()
                .commitment_root()
        );
        assert!(events.iter().any(|event| matches!(
            event,
            HeaderEvent::WithdrawalReleased { note_set, outputs, .. }
                if *note_set == channel_set && *outputs == withdrawal.outputs
        )));
    }

    // An inscription creates the channel when it does not exist, so the config
    // following it is verified against a threshold of 1 rather than 0. Predict
    // 0 and the transaction is funded short and rejected.
    #[test]
    fn test_fee_estimate_covers_config_then_inscribe_in_one_tx() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([1u8; 32]);

        let inscribe_op = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![1, 2, 3]),
            parent: MsgId::root(),
            signer: verifying_key.into_unverified(),
            mini_blocks: MiniBlocks::default(),
        };
        let config_op = ChannelConfigOp::new(
            channel_id,
            MsgId::root(),
            verifying_key.into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
        )
        .unwrap();
        // The configuration creates the channel the inscription extends
        let ops = vec![
            Op::ChannelConfig(config_op),
            Op::ChannelInscribe(inscribe_op),
        ];

        let inscribe_key = Key::Ed25519(signing_key);
        // A channel that does not exist yet takes no signature
        let config_key = Key::MultiSequencer(ChannelMultiSigProof::empty());
        let tx = create_multi_signed_tx(ops, vec![&config_key, &inscribe_key]);

        let prices = GasPrices::new(
            GENESIS_EXECUTION_GAS_PRICE.get(),
            GENESIS_STORAGE_GAS_PRICE.get(),
        );
        let gas_context = OpsGasContext::from_channels(
            state.mantle_ledger().channels(),
            prices.clone(),
            GAS_PROFILE,
        );
        let predicted = tx.op_refs().total_gas_cost(&gas_context).unwrap();

        let (_, _, operations_gas, _, deferred_proofs) = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, tx.clone())
            .unwrap();
        deferred_proofs.verify().unwrap();

        // The config creating the channel is priced at a threshold of 0, and
        // the inscription follows it.
        assert_eq!(operations_gas.into_inner(), 24 + (26 + 557));

        // The transaction adds its bytes and the note set of the channel it
        // created.
        let execution_gas = operations_gas
            .checked_add(GAS_PROFILE.tx_terms_gas(tx.storage_size(), 1).unwrap())
            .unwrap();

        let storage_gas = Gas::new(tx.storage_size() as u64);
        let charged = GasCost::calculate(execution_gas, prices.execution_base_gas_price)
            .unwrap()
            .checked_add(GasCost::calculate(storage_gas, prices.storage_gas_price).unwrap())
            .unwrap();

        assert_eq!(predicted, charged);
    }

    #[test]
    fn test_invalid_parent_error() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let mut state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([5; 32]);

        // First, create a channel with one message
        state = create_channel(state, &eras, channel_id, &signing_key);
        let first_inscribe = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![1, 2, 3]),
            parent: MsgId::root(),
            signer: verifying_key.into_unverified(),
            mini_blocks: MiniBlocks::default(),
        };

        let first_tx = create_signed_tx(
            Op::ChannelInscribe(first_inscribe),
            &Key::Ed25519(signing_key.clone()),
        );
        state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, first_tx)
            .unwrap()
            .0;

        // Now try to add a message with wrong parent
        let wrong_parent = MsgId::from([99; 32]);
        let second_inscribe = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![4, 5, 6]),
            parent: wrong_parent,
            signer: verifying_key.into_unverified(),
            mini_blocks: MiniBlocks::default(),
        };

        let second_tx = create_signed_tx(
            Op::ChannelInscribe(second_inscribe),
            &Key::Ed25519(signing_key.clone()),
        );
        let result = state
            .clone()
            .try_apply_tx_operations::<_, HeaderId>(&eras, second_tx);
        assert!(matches!(
            result,
            Err(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(
                    mantle::channel::Error::InvalidParent { .. }
                )
            ))
        ));

        // Writing into a new channel with a parent != MsgId::root() should
        // also fail
        let empty_channel_id = ChannelId::from([8; 32]);
        state = create_channel(state, &eras, empty_channel_id, &signing_key);
        let empty_inscribe = InscriptionOp {
            channel_id: empty_channel_id,
            inscription: Inscription::new_unchecked(vec![7, 8, 9]),
            parent: MsgId::from([1; 32]), // non-root parent
            signer: verifying_key.into_unverified(),
            mini_blocks: MiniBlocks::default(),
        };

        let empty_tx = create_signed_tx(
            Op::ChannelInscribe(empty_inscribe),
            &Key::Ed25519(signing_key),
        );
        let empty_result = state.try_apply_tx_operations::<_, HeaderId>(&eras, empty_tx);
        assert!(matches!(
            empty_result,
            Err(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(
                    mantle::channel::Error::InvalidParent { .. }
                )
            ))
        ));
    }

    #[test]
    fn test_unauthorized_signer_error() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let mut state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (signing_key, verifying_key) = create_test_keys();
        let (unauthorized_signing_key, unauthorized_verifying_key) = create_test_keys_with_seed(3);
        let channel_id = ChannelId::from([6; 32]);

        // First, create a channel with authorized signer
        state = create_channel(state, &eras, channel_id, &signing_key);
        let first_inscribe = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![1, 2, 3]),
            parent: MsgId::root(),
            signer: verifying_key.into_unverified(),
            mini_blocks: MiniBlocks::default(),
        };

        let correct_parent = first_inscribe.id();
        let first_tx = create_signed_tx(
            Op::ChannelInscribe(first_inscribe),
            &Key::Ed25519(signing_key),
        );
        state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, first_tx)
            .unwrap()
            .0;

        // Now try to add a message with unauthorized signer
        let second_inscribe = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![4, 5, 6]),
            parent: correct_parent,
            signer: unauthorized_verifying_key.into_unverified(),
            mini_blocks: MiniBlocks::default(),
        };

        let second_tx = create_signed_tx(
            Op::ChannelInscribe(second_inscribe),
            &Key::Ed25519(unauthorized_signing_key),
        );
        let result = state.try_apply_tx_operations::<_, HeaderId>(&eras, second_tx);
        assert!(matches!(
            result,
            Err(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(
                    mantle::channel::Error::UnauthorizedSigner { .. }
                )
            ))
        ));
    }

    #[test]
    fn test_multiple_operations_in_transaction() {
        // Create channel 1 and channel 2 by their first configuration
        // Post an inscription in each
        // Change the keys for channel 1
        // Post another inscription in channel 1
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_notes([note()], &test_config, &genesis_parameters());
        let (sk1, vk1) = create_test_keys_with_seed(1);
        let (sk2, vk2) = create_test_keys_with_seed(2);
        let (sk3, vk3) = create_test_keys_with_seed(3);
        let (_, vk4) = create_test_keys_with_seed(4);

        let channel1 = ChannelId::from([10; 32]);
        let channel2 = ChannelId::from([20; 32]);

        let creation1 = default_channel(channel1, &sk1);
        let creation2 = default_channel(channel2, &sk2);

        let inscribe_op1 = InscriptionOp {
            channel_id: channel1,
            inscription: Inscription::new_unchecked(vec![1, 2, 3]),
            parent: MsgId::root(),
            signer: vk1.into_unverified(),
            mini_blocks: MiniBlocks::default(),
        };

        let inscribe_op2 = InscriptionOp {
            channel_id: channel2,
            inscription: Inscription::new_unchecked(vec![4, 5, 6]),
            parent: MsgId::root(),
            signer: vk2.into_unverified(),
            mini_blocks: MiniBlocks::default(),
        };

        let config_op = ChannelConfigOp::new(
            channel1,
            creation1.id(),
            [vk3, vk4].into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
        )
        .unwrap();

        let inscribe_op3 = InscriptionOp {
            channel_id: channel1,
            inscription: Inscription::new_unchecked(vec![7, 8, 9]),
            parent: inscribe_op1.id(),
            signer: vk3.into_unverified(),
            mini_blocks: MiniBlocks::default(),
        };

        let ops = vec![
            Op::ChannelConfig(creation1),
            Op::ChannelConfig(creation2),
            Op::ChannelInscribe(inscribe_op1),
            Op::ChannelInscribe(inscribe_op2),
            Op::ChannelConfig(config_op.clone()),
            Op::ChannelInscribe(inscribe_op3.clone()),
        ];
        let config_tx = Ops::new(FORK_DIGEST, TxList::new_unchecked(ops.clone()));
        let config_tx_hash = config_tx.hash();
        let config_proof = ChannelMultiSigProof::new(IndexedSignatures::from((
            0,
            sk1.sign_payload(config_tx_hash.as_signing_bytes()),
        )));

        let tx = create_multi_signed_tx(
            ops,
            vec![
                &Key::MultiSequencer(ChannelMultiSigProof::empty()),
                &Key::MultiSequencer(ChannelMultiSigProof::empty()),
                &Key::Ed25519(sk1),
                &Key::Ed25519(sk2),
                &Key::MultiSequencer(config_proof),
                &Key::Ed25519(sk3),
            ],
        );

        let result = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, tx)
            .unwrap()
            .0;

        let channels = result.mantle_ledger.channels();
        let channel1 = channels.channel_data(channel1).unwrap();
        assert!(channels.channel_data(channel2).is_ok());
        assert_eq!(channel1.tip_message, inscribe_op3.id());
        assert_eq!(channel1.config_tip_hash, config_op.id());
    }

    /// The Blend rewards refuse every activity until they have a target epoch,
    /// so an active message reporting one fails verification, before anything
    /// is executed.
    #[test]
    fn active_message_the_service_rewards_refuse_fails_verification() {
        let (tx, _, declaration) = genesis_with_a_declaration();
        let config = config();
        let (state, _) = LedgerState::from_genesis_tx::<HeaderId>(tx, &config).unwrap();
        let created = state
            .mantle_ledger
            .sdp_ledger()
            .get_declaration(&declaration.id())
            .expect("the genesis declaration was applied")
            .created;
        let active_op = SDPActiveOp {
            declaration_id: declaration.id(),
            nonce: Nonce::new(created, 1),
            ..SDPActiveOp::sample()
        };
        // The signature is not checked: the rewards refuse the activity first.
        let tx = SignedOps::from_parts(
            Ops::new(FORK_DIGEST, [Op::SDPActive(active_op)]),
            OpProofs::new_unchecked(vec![OpProof::Ed25519Sig(Ed25519Signature::zero())]),
        )
        .unwrap()
        .preverify()
        .unwrap();

        assert_eq!(
            state
                .try_apply_tx_operations::<_, HeaderId>(&single_era(config), tx)
                .err(),
            Some(LedgerError::VerificationError(
                VerificationError::SDPVerificationError(SdpError::RejectedActivity(
                    ActivityError::TargetEpochNotSet
                ))
            ))
        );
    }

    /// Tests the snapshot-finalization-delay scenario behind the
    /// `inactivity_period >= SNAPSHOT_FINALIZATION_DELAY` invariant:
    ///
    ///   - A declaration is created at epoch 3 — `active = created +
    ///     SNAPSHOT_FINALIZATION_DELAY = 5`.
    ///   - An activity message accepted at epoch 6 refreshes the live SDP's
    ///     `active` to 6.
    ///   - But the snapshot for epoch 7 was built at the 5→6 transition, before
    ///     the activity message landed. The snapshot sees the decl with
    ///     `active=5`, not 6.
    ///
    /// With `inactivity_period = SNAPSHOT_FINALIZATION_DELAY = 2`, the
    /// filter at epoch 7 is `5 + 2 ≥ 7` → INCLUDED. The decl survives the
    /// finalization-delay gap.
    #[test]
    fn snapshot_includes_decl_when_active_refresh_lags_finalization() {
        let leader_utxo = note();
        let (sdp_utxo_key, sdp_utxo) = note_with_sk();
        let new_utxo_1 = note();
        let new_utxo_2 = note();
        let config = config();
        let epoch_length = config.epoch_length();
        let (mut ledger, genesis) = ledger(&[leader_utxo, sdp_utxo], config);

        // Declare at the first slot of epoch 3 — `active = 3 + 2 = 5`.
        let h_1 = update_ledger(&mut ledger, genesis, epoch_length, leader_utxo).unwrap();
        let h_2 = update_ledger(&mut ledger, h_1, 2 * epoch_length, leader_utxo).unwrap();
        let (h_3, declare, zk_key) = apply_and_add_utxo_and_declaration(
            &mut ledger,
            h_2,
            3 * epoch_length,
            leader_utxo,
            new_utxo_1,
            (sdp_utxo_key, sdp_utxo),
        );

        // Advance to the first slot of epoch 6 and submit an Active message.
        // This sets the live SDP's `active` to 6.
        let h_4 = update_ledger(&mut ledger, h_3, 4 * epoch_length, leader_utxo).unwrap();
        let h_5 = update_ledger(&mut ledger, h_4, 5 * epoch_length, leader_utxo).unwrap();
        let epoch5 = ledger.states[&h_5].cryptarchia_ledger.epoch_state.clone();
        let h_6 = apply_and_add_utxo_and_activity(
            &mut ledger,
            h_5,
            6 * epoch_length,
            &epoch5,
            leader_utxo,
            new_utxo_2,
            declare.id(),
            &zk_key,
            Nonce::new(Epoch::new(3), 1),
        );

        // Advance to epoch 7. The snapshot for epoch 7 was built at the 5→6
        // transition, before the epoch-6 Active was applied.
        let h_7 = update_ledger(&mut ledger, h_6, 7 * epoch_length, leader_utxo).unwrap();
        assert_eq!(
            ledger.states[&h_7].cryptarchia_ledger.epoch_state.epoch,
            Epoch::new(7)
        );
        let decl = declaration_in_snapshot(&ledger, &h_7, &declare.id()).expect(
            "decl must be in the epoch-7 because inactivity_period >= SNAPSHOT_FINALIZATION_DELAY",
        );
        assert_eq!(
            decl.active,
            Epoch::new(5),
            "decl must have active=5 because the snapshot was taken at the end of epoch 5 before the activity message was accepted"
        );

        // Advance to epoch 8. The snapshot for epoch 8 was built at the 6→7
        // transition, after the epoch-6 Active was applied.
        let h_8 = update_ledger(&mut ledger, h_7, 8 * epoch_length, leader_utxo).unwrap();
        assert_eq!(
            ledger.states[&h_8].cryptarchia_ledger.epoch_state.epoch,
            Epoch::new(8)
        );
        let decl = declaration_in_snapshot(&ledger, &h_8, &declare.id()).expect(
            "decl must be in the epoch-7 because inactivity_period >= SNAPSHOT_FINALIZATION_DELAY",
        );
        assert_eq!(
            decl.active,
            Epoch::new(6),
            "decl must have active=6 because the snapshot was taken at the end of epoch 6 after the activity message was accepted"
        );
    }

    // TODO: Update this test to work with the new SDP API
    // This test needs to be rewritten to use the new SDP ledger API which no
    // longer exposes get_declaration() or uses declaration_id() methods.
    // #[test]
    // #[expect(clippy::, reason = "Test function.")]
    #[test]
    fn _test_sdp_withdraw_operation() {
        // This test has been disabled pending API updates
    }

    #[test]
    fn test_fee_rejection() {
        let config = config();
        let eras = single_era(config.clone());
        let mut ledger = LedgerState::from_notes([note()], &config, &genesis_parameters());
        update_ledger_prices(&mut ledger, 1, 1);
        let root = ledger_root(&ledger);

        let tx = create_tx(
            vec![NoteNullifier(Fr::ONE)],
            vec![NoteCommitment(Fr::from(2u64))],
            root,
            0,
        );
        let gas_context =
            OpsGasContext::from_channels(&Channels::new(), ledger.get_gas_prices(), GAS_PROFILE);
        let fees = tx.op_refs().total_gas_cost(&gas_context).unwrap();
        let tx = create_tx(
            vec![NoteNullifier(Fr::ONE)],
            vec![NoteCommitment(Fr::from(2u64))],
            root,
            fees.into_inner(),
        )
        .preverify()
        .unwrap();

        let result = apply_contents(ledger.clone(), &eras, [tx.clone()]);
        // The `unwrap` should succeed because the user pays at least the base
        // fee of 2705
        let _apply_result = result.unwrap();

        ledger.cryptarchia_ledger = ledger.cryptarchia_ledger.set_execution_base_fee(10.into());

        let err = apply_contents(ledger, &eras, [tx]).err().unwrap();
        // The transaction should be rejected because the price indicated for
        // execution doesn't cover the base fee that cost 27 050
        assert_eq!(err, LedgerError::InsufficientBalance);
    }

    #[test]
    fn a_transaction_whose_fork_digest_the_era_does_not_accept_is_rejected() {
        let config = config();
        let ledger = LedgerState::from_notes([note()], &config, &genesis_parameters());
        let other_fork = ForkDigest::new([0x22; 32]);
        let mantle_tx = Ops::new(
            other_fork,
            [Op::Transfer(TransferOp::new(
                [NoteNullifier(Fr::ONE)].into(),
                OutputCommitments::default(),
                ledger_root(&ledger),
                0,
            ))],
        );
        let tx = SignedOps::from_parts(
            mantle_tx,
            OpProofs::from([OpProof::ZkTransfer(zero_proof())]),
        )
        .unwrap()
        .preverify()
        .unwrap();

        let err = apply_contents(ledger, &single_era(config), [tx])
            .err()
            .unwrap();
        assert_eq!(err, LedgerError::UnacceptedForkDigest(other_fork));
    }

    #[test]
    fn test_priority_fees_go_to_leader() {
        let config = config();
        let eras = single_era(config.clone());
        let mut ledger = LedgerState::from_notes([note()], &config, &genesis_parameters());
        let root = ledger_root(&ledger);

        let tx = create_tx(
            vec![NoteNullifier(Fr::ONE)],
            vec![NoteCommitment(Fr::from(2u64))],
            root,
            0,
        );
        update_ledger_prices(&mut ledger, 1, 1);
        let ledger_set_before = ledger.latest_note_sets().ledger().clone();
        let reward_commitment = NoteCommitment(Fr::from(0x4444u64));
        let gas_context =
            OpsGasContext::from_channels(&Channels::new(), ledger.get_gas_prices(), GAS_PROFILE);
        let fees = tx.op_refs().total_gas_cost(&gas_context).unwrap();
        let tx = create_tx(
            vec![NoteNullifier(Fr::ONE)],
            vec![NoteCommitment(Fr::from(2u64))],
            root,
            fees.into_inner(),
        )
        .preverify()
        .unwrap();

        let result = ledger.clone().try_apply_block_contents::<_, HeaderId>(
            &eras,
            reward_commitment,
            38_051_750_380,
            std::iter::once(tx),
        );
        // The `unwrap` should succeed because the user pays at least the base
        // fee of 823
        let (no_priority_fee_ledger, events, _, _) = result.unwrap();
        assert_eq!(events, []);

        // The tx ays 1823 fees = 619 execution base fee + 1000 execution tip +
        // 204 storage
        let tx = create_tx(
            vec![NoteNullifier(Fr::ONE)],
            vec![NoteCommitment(Fr::from(2u64))],
            root,
            fees.into_inner() + 1000,
        )
        .preverify()
        .unwrap();

        let result = ledger.try_apply_block_contents::<_, HeaderId>(
            &eras,
            reward_commitment,
            38_051_751_380,
            std::iter::once(tx),
        );
        // The `unwrap` should succeed because the user pays at least the base
        // fee of 823
        let (priority_fee_ledger, events, _, _) = result.unwrap();

        assert_eq!(events, []);
        let expected_root = ledger_set_before
            .execute_adding(&[NoteCommitment(Fr::from(2u64)), reward_commitment])
            .unwrap()
            .commitment_root();
        assert_eq!(ledger_root(&no_priority_fee_ledger), expected_root);
        assert_eq!(ledger_root(&priority_fee_ledger), expected_root);
    }

    #[test]
    fn test_apply_contents_accumulates_storage_gas() {
        let config = config();
        let eras = single_era(config.clone());
        let mut ledger = LedgerState::from_notes([note()], &config, &genesis_parameters());
        update_ledger_prices(&mut ledger, 1, 1);
        let root = ledger_root(&ledger);

        // No outputs: the whole input covers the gas cost and the remainder is
        // tipped. We only assert on the storage counter, not the tip, so the
        // exact balance is irrelevant.
        let tx = create_tx(vec![NoteNullifier(Fr::ONE)], vec![], root, 10_000)
            .preverify()
            .unwrap();

        // The tx must consume a non-zero amount of storage gas for the check to
        // be meaningful.
        let storage_gas = Gas::new(tx.storage_size() as u64);
        assert!(storage_gas.into_inner() > 0);

        let (applied, _, _, _) = apply_contents(ledger, &eras, [tx]).unwrap();

        // Storage gas consumed by the tx should be accumulated in the ledger
        assert_eq!(
            applied.cryptarchia_ledger.storage_gas_consumed_in_epoch(),
            storage_gas
        );
    }

    mod pow {
        use std::num::NonZeroU64;

        use lb_core::mantle::ops::pow::{ClaimPowRewardError, ClaimPowRewardOp, PowTarget};

        use super::*;
        use crate::config::RewardPoWConfig;

        /// A reward config with claiming disabled (`rate_num = 0`), standing in
        /// for a real deployment config.
        fn disabled_reward_config() -> RewardPoWConfig {
            RewardPoWConfig {
                minimum_difficulty: ModulusShift::new::<26>(),
                ema_smoothing_factor: 9,
                ema_smoothing_precision: NonZeroU64::new(10).expect("10 is non-zero"),
                target_claims_per_block: NonZeroU64::new(100).expect("100 is non-zero"),
                rate_num: 0,
                rate_den: NonZeroU64::MIN,
                pow_share: 0,
                share_den: NonZeroU64::MIN,
                slot_window: NonZeroU64::new(100).expect("100 is non-zero"),
            }
        }

        /// A payout rate of `1/100`: `sigma_e = pool / 100`, used to give the
        /// `PoW` state a nonzero per-claim reward in tests. The rate is `10`
        /// over `rate_den (1) * target_claims_per_block (100) *
        /// expected_blocks_per_epoch (10, derived from the test consensus
        /// schedule)`.
        fn test_pool_config() -> Config {
            let mut config = config();
            config.pow_config.reward = RewardPoWConfig {
                rate_num: 10,
                rate_den: NonZeroU64::MIN,
                ..disabled_reward_config()
            };
            config
        }

        /// A ledger state with a funded `PoW` pool (1000, `sigma_e` = 10) and
        /// a seeded reward difficulty.
        fn pow_ledger_state(reward_difficulty: u64) -> (LedgerState, Config) {
            let config = config();
            let mut state = LedgerState::from_notes([note()], &config, &genesis_parameters());
            state.mantle_ledger.pow.credit_reward_pool(1_000).unwrap();
            state
                .mantle_ledger
                .pow
                .update_epoch_reward(&test_pool_config());
            state
                .mantle_ledger
                .pow
                .set_reward_difficulty(PowTarget::from(reward_difficulty));
            (state, config)
        }

        fn claim_op() -> ClaimPowRewardOp {
            ClaimPowRewardOp {
                block_hash: [1u8; 32],
                public_key: ZkPublicKey::new(Fr::from(42u64)),
                nonce: Fr::ZERO,
            }
        }

        /// Read the reward difficulty of a block's committed state.
        fn difficulty_at(ledger: &Ledger<HeaderId>, id: HeaderId) -> PowTarget {
            ledger
                .state(&id)
                .expect("block state should exist")
                .mantle_ledger
                .pow
                .reward_difficulty()
        }

        #[test]
        fn difficulty_eases_on_each_applied_block_without_claims() {
            // The retarget runs in `try_update`, on the canonical block-apply
            // path, once the block's contents have applied successfully.
            // `PoWDifficultySettings`: q = 9/10, T = 100. An empty block is
            // the largest easing step, a factor of P/F = 10/9 per block:
            //   900 -> 10·100·900/(9·100) = 1000 -> 1000000/900 = 1111.
            let test_utxo = note();
            let (mut test_ledger, genesis) = ledger(&[test_utxo], config());
            test_ledger
                .states
                .get_mut(&genesis)
                .expect("genesis state should exist")
                .mantle_ledger
                .pow
                .set_reward_difficulty(PowTarget::from(900u64));

            let block_1 = update_ledger(&mut test_ledger, genesis, 1, test_utxo)
                .expect("empty block should apply");
            assert_eq!(
                difficulty_at(&test_ledger, block_1),
                PowTarget::from(1_000u64)
            );

            let block_2 = update_ledger(&mut test_ledger, block_1, 2, test_utxo)
                .expect("empty block should apply");
            assert_eq!(
                difficulty_at(&test_ledger, block_2),
                PowTarget::from(1_111u64)
            );
        }

        #[test]
        fn difficulty_hardens_when_claims_exceed_the_target() {
            // Exercises the `LedgerState` plumbing directly with a claim
            // count: 2T claims shrink the target,
            // 1000 -> 10·100·1000/(1·200 + 9·100) = 909.
            let (mut state, config) = pow_ledger_state(1_000);

            state.update_pow_reward_difficulty(200, &config);

            assert_eq!(
                state.mantle_ledger.pow.reward_difficulty(),
                PowTarget::from(909u64)
            );
        }

        #[test]
        fn difficulty_is_seeded_at_genesis_and_the_controller_can_move_it() {
            // Genesis seeds a nonzero initial difficulty (zero would be an
            // absorbing state for the controller, with no ticket ever able
            // to satisfy it). It is also the minimum difficulty: an empty
            // block (no claims) cannot ease the target past it. The per-block
            // retarget still moves it the other way: excess claims harden it.
            let test_utxo = note();
            let config = config();
            let (mut test_ledger, genesis) = ledger(&[test_utxo], config.clone());
            let genesis_difficulty = difficulty_at(&test_ledger, genesis);
            assert_ne!(genesis_difficulty, Fr::ZERO);

            let block_1 = update_ledger(&mut test_ledger, genesis, 1, test_utxo)
                .expect("empty block should apply");
            assert_eq!(difficulty_at(&test_ledger, block_1), genesis_difficulty);

            let mut state = test_ledger
                .state(&block_1)
                .expect("block state should exist")
                .clone();
            state.update_pow_reward_difficulty(u64::MAX, &config);
            let hardened = state.mantle_ledger.pow.reward_difficulty();
            assert!(
                BigUint::from_bytes_le(&lb_groth16::fr_to_bytes(&hardened))
                    < BigUint::from_bytes_le(&lb_groth16::fr_to_bytes(&genesis_difficulty))
            );
        }

        fn claim_tx() -> SignedOps<Preverified, StandardMode> {
            let mantle_tx = Ops::new(FORK_DIGEST, [Op::ClaimPowReward(claim_op())]);
            let op_proofs = OpProofs::from([OpProof::None(NoOpProof)]);
            SignedOps::from_parts(mantle_tx, op_proofs)
                .unwrap()
                .preverify()
                .expect("claim op with OpProof::None should pass preverification")
        }

        #[test]
        fn claim_tx_validation_rejects_disabled_rewards() {
            // End-to-end through `try_apply_tx_operations`: with `sigma_e`
            // forced to zero the claim fails the §5.6 safety
            // cutoff. This exercises the full wiring:
            // preverification, the stateful `ClaimPowReward` arm
            // and the helper-built context.
            let config = config();
            let mut state = LedgerState::from_notes([note()], &config, &genesis_parameters());
            // The default reward config disables claiming (`rate_num = 0`).
            state.mantle_ledger.pow.update_epoch_reward(&config);
            assert_eq!(state.mantle_ledger.pow.epoch_reward(), 0);

            let err = state
                .try_apply_tx_operations::<_, HeaderId>(&single_era(config), claim_tx())
                .err()
                .expect("claim should fail validation");

            assert!(matches!(
                err,
                LedgerError::VerificationError(VerificationError::ClaimPowRewardError(
                    ClaimPowRewardError::EmptyRewards
                ))
            ));
        }

        #[test]
        fn claim_tx_validation_rejects_unknown_anchor_block() {
            // With a funded pool the claim advances to the window-of-
            // acceptance check, which fails because the anchor block is not
            // among the ledger's recently seen blocks.
            let (state, config) = pow_ledger_state(1_000);

            let err = state
                .try_apply_tx_operations::<_, HeaderId>(&single_era(config), claim_tx())
                .err()
                .expect("claim should fail validation");

            assert!(matches!(
                err,
                LedgerError::VerificationError(VerificationError::ClaimPowRewardError(
                    ClaimPowRewardError::MissingBlock { block_id }
                )) if block_id == claim_op().block_hash
            ));
        }

        /// A funded state where `claim_tx()` passes full validation: max
        /// difficulty (every ticket wins) and the anchor block recorded as
        /// seen at the current slot.
        fn claim_accepting_state() -> (LedgerState, Config) {
            let (mut state, config) = pow_ledger_state(1_000);
            state
                .mantle_ledger
                .pow
                .set_reward_difficulty(-PowTarget::ONE);
            state
                .mantle_ledger
                .pow
                .add_seen_block_slots(claim_op().block_hash, Slot::from(0u64));
            (state, config)
        }

        #[test]
        fn a_drained_pool_pays_again_once_a_block_credits_it() {
            // The reward per claim stays fixed for the epoch, and the fee share
            // each block credits brings a drained pool back within it.
            let (mut state, config) = claim_accepting_state();
            let epoch_reward = state.mantle_ledger.pow.epoch_reward();
            state.mantle_ledger.pow.set_reward_pool(epoch_reward - 1);

            let err = state
                .clone()
                .try_apply_tx_operations::<_, HeaderId>(&single_era(config.clone()), claim_tx())
                .err()
                .expect("claim should fail validation");
            assert!(matches!(
                err,
                LedgerError::VerificationError(VerificationError::ClaimPowRewardError(
                    ClaimPowRewardError::InsufficientPoolBalance { .. }
                ))
            ));

            let mut reward_config = config.clone();
            reward_config.pow_config.reward.pow_share = 10;
            reward_config.pow_config.reward.share_den = NonZeroU64::new(100).unwrap();
            (state, _) = state
                .compute_block_rewards::<HeaderId>(10.into(), 0.into(), &reward_config)
                .expect("reward computation should succeed");
            assert_eq!(state.mantle_ledger.pow.reward_pool(), epoch_reward);
            assert_eq!(state.mantle_ledger.pow.epoch_reward(), epoch_reward);

            let (state, _balance, _, _, deferred_proofs) = state
                .try_apply_tx_operations::<_, HeaderId>(&single_era(config), claim_tx())
                .expect("claim should validate and execute");
            deferred_proofs.verify().unwrap();
            assert_eq!(state.mantle_ledger.pow.reward_pool(), 0);
        }

        #[test]
        fn claim_tx_end_to_end_pays_the_reward() {
            // The full §5.3 pipeline through `try_apply_tx_operations`:
            // preverification, helper-built validation context
            // (pool, window, epoch nonce, difficulty, double-claim)
            // and execution.
            let (state, config) = claim_accepting_state();
            let pool_before = state.mantle_ledger.pow.reward_pool();
            let epoch_reward = state.mantle_ledger.pow.epoch_reward();
            let root_before = ledger_root(&state);

            let (state, _balance, _, events, deferred_proofs) = state
                .try_apply_tx_operations::<_, HeaderId>(&single_era(config), claim_tx())
                .expect("claim should validate and execute");
            deferred_proofs.verify().unwrap();

            assert_eq!(
                state.mantle_ledger.pow.reward_pool(),
                pool_before - epoch_reward
            );
            assert!(
                state
                    .mantle_ledger
                    .pow
                    .nullifiers()
                    .contains_key(&claim_op().get_puzzle_ticket())
            );
            let ledger_set = state.latest_note_sets().ledger();
            assert_ne!(ledger_set.commitment_root(), root_before);
            assert_eq!(events.len(), 1);
            let TxEventPayload::PoWRewardClaimed { note, .. } = &events[0].payload else {
                panic!("expected PoWRewardClaimed tx event");
            };
            assert_eq!(
                *note,
                notes::Note::new(
                    epoch_reward,
                    derive_note_nonce(&claim_op().op_id(), 0, epoch_reward, &claim_op().public_key),
                    claim_op().public_key
                )
            );
        }

        #[test]
        fn claim_tx_double_claim_is_rejected() {
            // Replaying the same solution is caught by the nullifier check
            // during tx-level validation.
            let (state, config) = claim_accepting_state();
            let eras = single_era(config);
            let (state, _, _, _, deferred_proofs) = state
                .try_apply_tx_operations::<_, HeaderId>(&eras, claim_tx())
                .expect("first claim should succeed");
            deferred_proofs.verify().unwrap();

            let err = state
                .try_apply_tx_operations::<_, HeaderId>(&eras, claim_tx())
                .err()
                .expect("second claim should be rejected");

            assert!(matches!(
                err,
                LedgerError::VerificationError(VerificationError::ClaimPowRewardError(
                    ClaimPowRewardError::DoubleClaimed
                ))
            ));
        }

        #[test]
        fn a_claim_is_judged_under_the_window_of_the_era_of_its_anchor_block() {
            // Era 1, from epoch 2 (slot 200), shrinks the acceptance window
            // from 100 slots to 10.
            let era_0 = config();
            let mut era_1 = era_0.clone();
            era_1.pow_config.reward.slot_window = NonZeroU64::new(10).unwrap();
            let eras = schedule(era_0, [(2, era_1)]);
            // A block at slot 215, in epoch 2.
            let (mut state, _) = claim_accepting_state();
            state.cryptarchia_ledger.slot = Slot::from(215u64);
            state.cryptarchia_ledger.epoch_state.epoch = 2.into();
            let apply_claim = |state: &LedgerState, anchor_slot: u64| {
                let mut state = state.clone();
                state
                    .mantle_ledger
                    .pow
                    .add_seen_block_slots(claim_op().block_hash, Slot::from(anchor_slot));
                state.try_apply_tx_operations::<_, HeaderId>(&eras, claim_tx())
            };

            // Anchored 55 slots back, in era 0: inside its window.
            assert!(apply_claim(&state, 160).is_ok());
            // Anchored 15 slots back, in era 1: outside its window.
            assert!(matches!(
                apply_claim(&state, 200).err(),
                Some(LedgerError::VerificationError(
                    VerificationError::ClaimPowRewardError(
                        ClaimPowRewardError::OutOfWindowSlot { .. }
                    )
                ))
            ));
        }

        #[test]
        fn a_claim_uses_anchor_era_window_across_short_to_long_transition() {
            // Era 1 starts at slot 100 and grows the reward window from 10 to
            // 100 slots: eligibility is determined by the anchor era.
            let mut era_0 = config();
            era_0.pow_config.reward.slot_window = NonZeroU64::new(10).unwrap();
            let mut era_1 = era_0.clone();
            era_1.pow_config.reward.slot_window = NonZeroU64::new(100).unwrap();
            let eras = schedule(era_0, [(1, era_1)]);
            let (initial_state, _) = claim_accepting_state();

            for (anchor, current, accepted) in [
                (95, 105, true),
                (95, 106, false),
                (101, 105, true),
                (101, 201, true),
                (101, 202, false),
            ] {
                let mut state = initial_state.clone();
                state.cryptarchia_ledger.slot = Slot::from(current);
                state.cryptarchia_ledger.epoch_state.epoch =
                    u32::try_from(current / 100).unwrap().into();
                state
                    .mantle_ledger
                    .pow
                    .add_seen_block_slots(claim_op().block_hash, Slot::from(anchor));

                let result = state.try_apply_tx_operations::<_, HeaderId>(&eras, claim_tx());
                if accepted {
                    assert!(result.is_ok(), "anchor {anchor}, current {current}");
                } else {
                    assert!(
                        matches!(
                            result,
                            Err(LedgerError::VerificationError(
                                VerificationError::ClaimPowRewardError(
                                    ClaimPowRewardError::OutOfWindowSlot { .. }
                                )
                            ))
                        ),
                        "anchor {anchor}, current {current} should be out of window"
                    );
                }
            }
        }

        #[test]
        fn claim_execution_pays_the_reward_and_updates_the_ledger() {
            // The execution path (`try_apply_op`): the claim drains sigma_e
            // from the pool, records the nullifier, adds the reward note to
            // the ledger set and emits the claim event.
            let (mut state, config) = pow_ledger_state(1_000);
            // Execution reads the anchor block's slot from the seen-block
            // map (validation, skipped here, guarantees its presence), so
            // record it directly.
            state
                .mantle_ledger
                .pow
                .add_seen_block_slots(claim_op().block_hash, Slot::from(0u64));
            let pool_before = state.mantle_ledger.pow.reward_pool();
            let epoch_reward = state.mantle_ledger.pow.epoch_reward();
            let root_before = ledger_root(&state);
            let op = claim_op();
            let signed_operation =
                SignedOperation::<_, _, StandardMode>::new(op.clone(), NoOpProof)
                    .into_state_trusted();
            let tx_hash = TxHash::from([9u8; 32]);

            let eras = single_era(config.clone());
            let mut tx_notes = TxNoteState::new();
            let (state, _balance, events) = state
                .try_apply_op::<HeaderId>(
                    signed_operation.into(),
                    &config,
                    &eras,
                    &tx_hash,
                    &mut tx_notes,
                    0,
                    Vec::new(),
                )
                .expect("claim execution should succeed");

            assert_eq!(
                state.mantle_ledger.pow.reward_pool(),
                pool_before - epoch_reward
            );
            assert!(
                state
                    .mantle_ledger
                    .pow
                    .nullifiers()
                    .contains_key(&op.get_puzzle_ticket())
            );

            let ledger_set = state.latest_note_sets().ledger();
            assert_eq!(
                tx_notes.commitment_root(ledger_set, &root_before, 0),
                Ok(ledger_set.commitment_root())
            );
            assert_ne!(ledger_set.commitment_root(), root_before);

            assert_eq!(events.len(), 1);
            assert!(matches!(
                &events[0],
                TxEvent {
                    tx_hash: event_tx_hash,
                    payload: TxEventPayload::PoWRewardClaimed { .. },
                    ..
                } if *event_tx_hash == tx_hash
            ));
            let TxEventPayload::PoWRewardClaimed { note, .. } = &events[0].payload else {
                panic!("expected PoWRewardClaimed tx event");
            };
            assert_eq!(
                *note,
                notes::Note::new(
                    epoch_reward,
                    derive_note_nonce(&claim_op().op_id(), 0, epoch_reward, &claim_op().public_key),
                    claim_op().public_key
                )
            );
        }

        #[test]
        fn claim_execution_alone_has_no_double_claim_guard() {
            // `try_apply_op` is execute-only by design (like the other op
            // arms): the double-claim check lives in
            // `ClaimPowRewardOp::validate`, which `try_apply_tx_operations`
            // runs via `verify_stateful_op` before execution (see
            // `claim_tx_double_claim_is_rejected`). Calling the execution
            // path directly therefore pays the same solution twice — pinned
            // here to document that the guard lives in validation, not
            // execution.
            let (mut state, config) = pow_ledger_state(1_000);
            // Execution reads the anchor block's slot from the seen-block
            // map (validation, skipped here, guarantees its presence), so
            // record it directly.
            state
                .mantle_ledger
                .pow
                .add_seen_block_slots(claim_op().block_hash, Slot::from(0u64));
            let pool_before = state.mantle_ledger.pow.reward_pool();
            let epoch_reward = state.mantle_ledger.pow.epoch_reward();
            let op = claim_op();
            let signed_operation =
                SignedOperation::<_, _, StandardMode>::new(op, NoOpProof).into_state_trusted();

            let eras = single_era(config.clone());
            let tx_hash = TxHash::from([9u8; 32]);

            let (state, _, _) = state
                .try_apply_op::<HeaderId>(
                    signed_operation.clone().into(),
                    &config,
                    &eras,
                    &tx_hash,
                    &mut TxNoteState::new(),
                    0,
                    Vec::new(),
                )
                .expect("first claim should succeed");
            let (state, _, _) = state
                .try_apply_op::<HeaderId>(
                    signed_operation.into(),
                    &config,
                    &eras,
                    &tx_hash,
                    &mut TxNoteState::new(),
                    0,
                    Vec::new(),
                )
                .expect("second claim currently also succeeds (no validation)");

            assert_eq!(
                state.mantle_ledger.pow.reward_pool(),
                pool_before - 2 * epoch_reward
            );
        }

        #[test]
        fn block_fees_credit_the_pow_pool_by_the_configured_share() {
            // A tenth of the collected fees goes to the PoW pool in the block
            // and the rest is pooled for block rewards.
            let mut config = config();
            config.pow_config.reward.pow_share = 10;
            config.pow_config.reward.share_den = NonZeroU64::new(100).unwrap();
            let mut state = LedgerState::from_notes([note()], &config, &genesis_parameters());
            let pool_before = state.mantle_ledger.pow.reward_pool();

            (state, _) = state
                .compute_block_rewards::<HeaderId>(1_000.into(), 0.into(), &config)
                .expect("reward computation should succeed");

            // The pooled fees of the block are the last entry of the window.
            assert_eq!(
                state
                    .cryptarchia_ledger
                    .block_rewards
                    .pooled_fees_window()
                    .last(),
                900
            );
            assert_eq!(state.mantle_ledger.pow.reward_pool(), pool_before + 100);
        }

        #[test]
        fn block_fees_do_not_credit_the_pow_pool_while_the_share_is_zero() {
            // With `pow_share = 0` every collected fee is pooled for block
            // rewards and nothing goes to the PoW pool.
            let config = config();
            let mut state = LedgerState::from_notes([note()], &config, &genesis_parameters());
            let pool_before = state.mantle_ledger.pow.reward_pool();

            (state, _) = state
                .compute_block_rewards::<HeaderId>(1_000.into(), 0.into(), &config)
                .expect("reward computation should succeed");

            assert_eq!(
                state
                    .cryptarchia_ledger
                    .block_rewards
                    .pooled_fees_window()
                    .last(),
                1_000
            );
            assert_eq!(state.mantle_ledger.pow.reward_pool(), pool_before);
        }
    }
}
