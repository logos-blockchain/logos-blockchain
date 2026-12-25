pub mod api;
mod bootstrap;
mod metrics;
mod notifier;
mod relays;
mod service;
mod states;
mod sync;
#[cfg(test)]
mod tests;
mod uncle;
mod verified;

use core::fmt::Debug;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Display,
    marker::PhantomData,
    ops::RangeInclusive,
    pin::{Pin, pin},
    sync::Arc,
};

use educe::Educe;
use futures::{Stream, StreamExt as _, TryStreamExt as _, stream};
use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_chain_broadcast_service::BlockBroadcastService;
use lb_core::{
    block::{HeaderError, TxInBlock, Uncles, genesis::GenesisBlock},
    era::ForkDigest,
    events::Events,
    header::{Header, HeaderId},
    mantle::{
        TxHash,
        ledger::verification_mode::StandardMode,
        traits::{PreverifiedMantleTransaction, SignedMantleTx, StorageSize},
        transactions::states::Preverified,
    },
    sdp::{Declaration, DeclarationId},
};
use lb_cryptarchia_engine::{Branch, EraSchedule, PrunedBlocks, ReorgedBlocks, UncleEntry};
pub use lb_cryptarchia_engine::{Epoch, Slot, State};
use lb_key_management_system_keys::keys::ZkPublicKey;
use lb_kv_store::{DynKvStore, ErasedKv, KvStoreSettings, OpenKvStore};
pub use lb_ledger::EpochState;
use lb_ledger::{
    LedgerError, LedgerState, Restored,
    config::EraScheduledConfig,
    mantle::sdp::{SdpRegistry, rewards::blend::RewardEstimate},
    nullifier_storage::NullifierStorage,
};
use lb_log_targets::chain;
use lb_network_service::message::ChainSyncEvent;
use lb_services_utils::{
    overwatch::{RecoveryData, RecoveryOperator},
    wait_until_services_are_ready,
};
use lb_storage_service::{
    StorageService,
    api::StorageApi,
    recovery::{StorageRecoveryBackend, StorageRecoverySettings},
};
use lb_time::era::EraTimingSchedule;
use lb_time_service::TimeService;
use overwatch::{
    DynError, OpaqueServiceResourcesHandle,
    services::{AsServiceId, ServiceCore, ServiceData},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_with::serde_as;
use thiserror::Error;
use tokio::sync::{broadcast, oneshot, watch};
use tracing::{Instrument as _, Level, debug, error, info, span, trace, warn};

pub use crate::{
    bootstrap::config::{BootstrapConfig, OfflineGracePeriodConfig},
    service::phases::PhaseTag,
    states::{CryptarchiaConsensusState, TipEra, saved_tip_era},
    sync::config::{BlockProviderConfig, SyncConfig},
    verified::{BlockWithVerifiedHeader, StatelessVerifiedBlockHeader, VerifiedBlockHeader},
};
use crate::{
    bootstrap::state::{BootstrapEntry, Start, choose_engine_state},
    notifier::ChainOnlineNotifier,
    relays::CryptarchiaConsensusRelays,
    service::{
        Service, delete_stale_blocks_from_storage, load_block_ids_from_storage,
        persist_recovery_state, process_block, store_immutable_blocks_index,
    },
    sync::block_provider::BlockProvider,
    verified::{BlockToApply, StoredBlock},
};

// Limit the number of blocks returned by GetHeaders
const SERVICE_ID: &str = "Chain";

pub(crate) const LOG_TARGET: &str = chain::service::ROOT;

#[derive(Debug, Error)]
pub enum Error {
    #[error("Invalid block header: {0}")]
    InvalidHeader(HeaderError),
    #[error("Block slot {block:?} is not after its parent's slot {parent:?}")]
    InvalidSlot { parent: Slot, block: Slot },
    #[error("Invalid proof of leadership")]
    InvalidLeaderProof,
    #[error("Missing parent while applying block {parent}, {info:?}")]
    ParentMissing {
        parent: HeaderId,
        info: Box<CryptarchiaInfo>,
    },
    #[error("Block from future slot({block_slot:?}): current_slot:{current_slot:?}")]
    FutureBlock {
        block_slot: Slot,
        current_slot: Slot,
    },
    #[error("Block {0} has already been applied")]
    AlreadyApplied(HeaderId),
    #[error("Ledger error: {0}")]
    Ledger(#[from] LedgerError<HeaderId>),
    #[error("Consensus error: {0}")]
    Consensus(#[from] lb_cryptarchia_engine::Error<HeaderId>),
    #[error("Serialization error: {0}")]
    Serialisation(#[from] lb_binary_codec::bincode::Error),
    #[error("Invalid block: {0}")]
    InvalidBlock(String),
    #[error("Storage error: {0}")]
    Storage(String),
    #[error("Mempool error: {0}")]
    Mempool(String),
    #[error("Block header id not found: {0}")]
    HeaderIdNotFound(HeaderId),
    #[error("Parent header ID not found for child={0}")]
    ParentIdNotFound(HeaderId),
    #[error("The parent {0} is not in the tree")]
    ParentNotInTree(HeaderId),
    #[error("Awaiting genesis time")]
    AwaitingGenesisTime,
    #[error(
        "Block {0} forks from the chain of the latest immutable block too far before that block"
    )]
    OutsideUncleWindow(HeaderId),
    #[error("Block carries {count} uncles, more than the {max} its era allows")]
    TooManyUncles { count: usize, max: u8 },
    #[error("Batch deferred proof verification error: {0}")]
    BatchDeferredProofVerification(#[from] lb_core::mantle::batch::Error),
    #[error(
        "The saved chain state starts from the LIB {0}, but the nullifier DB has no saved LIB state: remove the chain data, and sync from genesis"
    )]
    NoLibState(HeaderId),
}

/// What the consensus needs about the LIB block to restart from it, saved in
/// the [`lb_ledger::LibState`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibInfo {
    pub parent: HeaderId,
    pub slot: Slot,
    pub length: u64,
    pub uncles: Vec<UncleEntry<HeaderId>>,
}

impl LibInfo {
    fn of(branch: &Branch<HeaderId>) -> Self {
        Self {
            parent: branch.parent(),
            slot: branch.slot(),
            length: branch.length(),
            uncles: branch.uncles().map(|(entry, _)| entry).collect(),
        }
    }
}

struct InitializedCryptarchia {
    cryptarchia: Cryptarchia,
    pruned_blocks: PrunedBlocks<HeaderId>,
}

/// Why a node stops when the stored data cannot recover its chain.
const CHAIN_UNRECOVERABLE: &str =
    "The chain can't be recovered from storage. Remove the chain data, and sync from genesis";

/// The chain the service starts with: a chain the stored data cannot recover
/// stops the node.
fn recovered_or_stop(initialized: Result<InitializedCryptarchia, Error>) -> InitializedCryptarchia {
    initialized.expect(CHAIN_UNRECOVERABLE)
}

struct RecoveryBlocks {
    /// Parents first.
    block_ids: Vec<HeaderId>,
    /// The blocks of `block_ids` on the chain of the recovered tip.
    tip_chain: HashSet<HeaderId>,
}

#[derive(Educe)]
#[educe(Debug)]
pub enum ConsensusMsg<Tx> {
    /// Read-only queries and subscriptions.
    /// These are served in every service phase.
    Query(Query),
    /// Apply a block whose header is verified to the chain,
    /// and return how the canonical chain changed if successful.
    ApplyBlock {
        block: Box<BlockWithVerifiedHeader<Tx>>,
        reply_channel: oneshot::Sender<Result<AppliedBlock<Tx>, Error>>,
    },
    /// Forward chain sync events from the network to chain-service.
    /// Chain-service will handle these directly and respond via the embedded
    /// `reply_sender`.
    ChainSync(ChainSyncEvent),
    /// Notification from chain-network that Initial Block Download has
    /// completed.
    IbdCompleted,
    /// Notification from chain-network that the last round before the switch
    /// to the Online rule has ended.
    LastRoundDone,
    /// Records that `broadcast` holds for a block of the tree: the node
    /// received a proposal with its header on the broadcasting channel, or
    /// sent one there. Replies whether the block is in the tree.
    MarkBroadcast {
        block: HeaderId,
        reply_channel: oneshot::Sender<bool>,
    },
}

impl<Tx> From<Query> for ConsensusMsg<Tx> {
    fn from(query: Query) -> Self {
        Self::Query(query)
    }
}

/// Read-only queries and subscriptions, served in every service phase.
#[derive(Educe)]
#[educe(Debug)]
pub enum Query {
    Info {
        reply_channel: oneshot::Sender<ChainServiceInfo>,
    },
    /// Returns the genesis block of the starting state.
    GetGenesisBlock {
        reply_channel: oneshot::Sender<GenesisBlock>,
    },
    NewBlockSubscribe {
        sender: oneshot::Sender<broadcast::Receiver<ProcessedBlockEvent>>,
    },
    LibSubscribe {
        sender: oneshot::Sender<broadcast::Receiver<LibUpdate>>,
    },
    /// Returns the ID and slot of the block of the highest slot in the block
    /// tree.
    HighestBlock {
        reply_channel: oneshot::Sender<(HeaderId, Slot)>,
    },
    GetHeaders {
        from_descendant: Option<HeaderId>,
        to_ancestor: Option<HeaderId>,
        #[educe(Debug(ignore))]
        reply_channel: oneshot::Sender<HeaderIdStream>,
    },
    /// Returns the ledger state of a block, if it is in memory.
    GetLedgerState {
        block_id: HeaderId,
        reply_channel: oneshot::Sender<Option<LedgerState>>,
    },
    /// Returns whether a block is in the block tree.
    HasBlock {
        block_id: HeaderId,
        reply_channel: oneshot::Sender<bool>,
    },
    /// Returns the ledger config of the era of `slot`.
    GetLedgerConfigAtSlot {
        slot: Slot,
        reply_channel: oneshot::Sender<lb_ledger::Config>,
    },
    /// Returns all declarations in the current SDP registry, not snapshot
    GetSdpDeclarations {
        reply_channel: oneshot::Sender<HashMap<DeclarationId, Declaration>>,
    },
    /// Returns one declaration from the current SDP snapshot: the registry at
    /// the last block of epoch `n − 2`, for the epoch `n` of the clock.
    GetFinalizedSdpDeclaration {
        declaration_id: DeclarationId,
        reply_channel: oneshot::Sender<Option<Declaration>>,
    },
    /// Returns every declaration for one service from the current SDP
    /// snapshot.
    GetFinalizedSdpDeclarations {
        service_type: lb_core::sdp::ServiceType,
        reply_channel: oneshot::Sender<Option<HashMap<DeclarationId, Declaration>>>,
    },
    /// Returns the frozen SDP snapshot for the current epoch
    GetSdpSnapshot {
        reply_channel: oneshot::Sender<HashMap<DeclarationId, Declaration>>,
    },
    /// Returns the Blend rewards at the tip of the declaration `declaration_id`
    GetBlendRewards {
        declaration_id: DeclarationId,
        reply_channel: oneshot::Sender<Option<BlendRewards>>,
    },
    /// Returns the Blend status at the tip, with the declaration
    /// `declaration_id` if there is one
    GetBlendStatus {
        declaration_id: Option<DeclarationId>,
        reply_channel: oneshot::Sender<Option<BlendStatus>>,
    },
    GetEpochState {
        slot: Slot,
        reply_channel: oneshot::Sender<Result<EpochState, Error>>,
    },
    /// Returns the epoch state and registers the exact chain source for stale
    /// source correlation when that source later leaves the canonical chain.
    GetEpochStateWithSource {
        slot: Slot,
        reply_channel: oneshot::Sender<Result<EpochStateQueryResult, Error>>,
    },
    GetBlockEvents {
        id: HeaderId,
        reply_channel: oneshot::Sender<Option<Events>>,
    },
    /// Verifies a block header against the block tree and the current slot.
    VerifyHeader {
        header: Box<Header>,
        uncles: Box<Uncles>,
        reply_channel: oneshot::Sender<Result<VerifiedBlockHeader, Error>>,
    },
    /// Selects uncles for a new block extending `parent` at `slot`, with
    /// `message_traversal` as `T_M` in slots. Fails with
    /// [`Error::ParentNotInTree`] if `parent` is not in the block tree.
    SelectUncles {
        parent: HeaderId,
        slot: Slot,
        message_traversal: u64,
        reply_channel: oneshot::Sender<Result<Uncles, Error>>,
    },
    /// Whether a block at `slot` can pass rule 7 of Block Header Validation.
    AdmitsBlockAt {
        slot: Slot,
        reply_channel: oneshot::Sender<bool>,
    },
    /// Returns `best_tip()`: the block the fork choice rule would select if
    /// every chain containing the LIB were adoptable.
    BestTip {
        reply_channel: oneshot::Sender<HeaderId>,
    },
    /// Returns the missing uncles to download, as Downloading Uncles defines.
    MissingUncles {
        reply_channel: oneshot::Sender<MissingUncles>,
    },
    /// Whether a download of `uncle`, an entry of `block`, stops before it
    /// adds `candidate`: `outside_window` of Downloading Uncles.
    UncleDownloadStops {
        block: HeaderId,
        uncle: UncleEntry<HeaderId>,
        candidate: HeaderId,
        candidate_parent: HeaderId,
        candidate_slot: Slot,
        reply_channel: oneshot::Sender<bool>,
    },
    /// Subscribe to whether the chain is under the Online rule: `true` after
    /// each switch to the Online rule, and `false` after each switch to the
    /// Bootstrap rule. Late subscribers see the current value.
    SubscribeChainOnline {
        sender: oneshot::Sender<watch::Receiver<bool>>,
    },
    /// Subscribe to the last round before the switch to the Online rule:
    /// `Some` while chain-service waits for it to end, `None` otherwise. Late
    /// subscribers see the current value.
    SubscribeLastRound {
        sender: oneshot::Sender<watch::Receiver<Option<LastRound>>>,
    },
    /// Returns the latest blocks of the local chain whose slots lie at least
    /// `T_offline`, `s_gen` and `K` behind the slot of its tip, where each
    /// exists.
    LastRoundKnownBlocks {
        reply_channel: oneshot::Sender<Vec<HeaderId>>,
    },
}

/// The last round before the switch to the Online rule, as chain-service
/// requests it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LastRound {
    /// The block recorded when the Prolonged Bootstrap Period started.
    pub recorded: HeaderId,
    /// `T_offline`.
    pub offline_limit: core::time::Duration,
}

/// The missing uncles to download, as Downloading Uncles defines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingUncles {
    /// The entries to download, in the order to download them.
    pub entries: Vec<MissingUncle>,
}

/// An entry whose uncle is missing, with the block that holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingUncle {
    pub block: HeaderId,
    pub block_parent: HeaderId,
    /// The lottery win of `block`.
    pub lottery_win: LotteryWin,
    pub uncle: UncleEntry<HeaderId>,
}

/// A lottery win: the slot and the entropy contribution that the blocks of
/// one win share.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LotteryWin {
    pub slot: Slot,
    pub entropy: lb_groth16::Fr,
}

pub(crate) type HeaderIdStream =
    Pin<Box<dyn Stream<Item = Result<HeaderId, Error>> + Send + 'static>>;

#[serde_as]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ChainServiceInfo {
    pub cryptarchia_info: CryptarchiaInfo,
    pub phase: PhaseTag,
}

#[serde_as]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CryptarchiaInfo {
    pub lib: HeaderId,
    pub lib_slot: Slot,
    pub tip: HeaderId,
    pub slot: Slot,
    pub height: u64,
    pub state: State,
}

/// The Blend rewards of a declaration.
#[derive(Debug, Clone, Serialize)]
pub struct BlendRewards {
    /// The public key of the declaration's service note. Rewards are created
    /// under it.
    pub note_pk: ZkPublicKey,
    /// `None` while no epoch is being paid out.
    pub estimate: Option<RewardEstimate>,
}

/// The Blend status at the tip.
#[derive(Debug, Clone)]
pub struct BlendStatus {
    pub epoch: Epoch,
    /// `None` if the declaration is not in the ledger.
    pub declaration_status: Option<BlendDeclarationStatus>,
}

/// A declaration's Blend status at the tip.
#[derive(Debug, Clone)]
pub struct BlendDeclarationStatus {
    pub declaration: Declaration,
    /// Whether the declaration is in the current epoch's Blend snapshot.
    pub is_in_snapshot: bool,
    /// `None` while no epoch is being paid out.
    pub estimate: Option<RewardEstimate>,
}

/// The epoch state returned by a chain query together with the exact
/// Cryptarchia view from which it was synthesized.
///
/// Keeping the source metadata beside the state prevents diagnostic callers
/// from issuing a second, racy `Info` query after receiving the epoch state.
#[derive(Debug, Clone)]
pub struct EpochStateQueryResult {
    pub requested_slot: Slot,
    pub requested_epoch: Epoch,
    pub epoch_state: EpochState,
    /// The slots of the epoch of `epoch_state`, under its era.
    pub epoch_slots: RangeInclusive<Slot>,
    pub source_tip_id: HeaderId,
    pub source_tip_slot: Slot,
    pub source_tip_height: u64,
    pub source_lib_id: HeaderId,
    pub source_lib_slot: Slot,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LibUpdate {
    pub new_lib: HeaderId,
    pub pruned_blocks: PrunedBlocksInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PrunedBlocksInfo {
    pub stale_blocks: Vec<HeaderId>,
    pub immutable_blocks: BTreeMap<Slot, HeaderId>,
}

/// How the canonical chain changed when a block was applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedBlock<Tx> {
    /// The canonical tip after applying the block.
    pub tip: HeaderId,
    /// Hashes of the transactions carried by the blocks that entered the
    /// canonical chain, including blocks applied earlier while their branch
    /// was not canonical, each mapped to the slot of the block carrying it.
    pub newly_canonical_txs: HashMap<TxHash, Slot>,
    /// Transactions carried by the blocks that left the canonical chain,
    /// except those also carried by the blocks that entered it, each with
    /// the slot of the block carrying it.
    pub reorged_txs: Vec<TxInBlock<Tx>>,
    /// The slot of the latest immutable block after applying the block.
    pub lib_slot: Slot,
}

/// Event emitted when a block is processed by cryptarchia.
///
/// Note: The first message after subscribing may be an initial snapshot of the
/// current state. In this case, `block_id` can equal the current `tip` and does
/// not represent a newly processed block. Clients should handle events
/// idempotently.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ProcessedBlockEvent {
    /// The ID of the block that was just processed.
    pub block_id: HeaderId,
    pub block_slot: Slot,
    /// The current canonical tip after processing this block.
    pub tip: HeaderId,
    pub tip_slot: Slot,
    /// The current Last Irreversible Block after processing this block.
    pub lib: HeaderId,
    pub lib_slot: Slot,
}

impl PrunedBlocksInfo {
    /// Returns an iterator over all pruned blocks, both stale and immutable.
    pub fn all(&self) -> impl Iterator<Item = HeaderId> + '_ {
        self.stale_blocks
            .iter()
            .chain(self.immutable_blocks.values())
            .copied()
    }
}

fn log_pruned_ledger_states(pruned_states_count: usize) {
    if pruned_states_count <= 1 {
        trace!(target: LOG_TARGET, "Pruned {pruned_states_count} old forks and their ledger states.");
    } else {
        debug!(target: LOG_TARGET, "Pruned {pruned_states_count} old forks and their ledger states.");
    }
}

#[derive(Clone)]
pub struct Cryptarchia {
    pub ledger: lb_ledger::Ledger<HeaderId>,
    pub consensus: lb_cryptarchia_engine::Cryptarchia<HeaderId>,
    pub genesis_id: HeaderId,
    /// The slot at which the node last switched to the Online rule.
    pub switched_to_online_at: Option<Slot>,
}

pub(crate) struct TryApplyBlockOutcome {
    pub(crate) pruned_blocks: PrunedBlocks<HeaderId>,
    pub(crate) reorged_blocks: ReorgedBlocks<HeaderId>,
    pub(crate) newly_canonical_blocks: Vec<HeaderId>,
    pub(crate) events: Events,
    /// See [`lb_cryptarchia_engine::ReceiveBlockOutcome::descends_from_lib`].
    pub(crate) descends_from_lib: bool,
}

impl Cryptarchia {
    /// Creates the chain with the genesis block as its only block, and saves
    /// the genesis state as the LIB state of the nullifier DB.
    pub fn from_genesis(
        genesis_id: HeaderId,
        genesis_ledger_state: LedgerState,
        era_schedule: Arc<EraScheduledConfig>,
        state: State,
    ) -> Result<Self, Error> {
        let info = LibInfo {
            parent: genesis_id,
            slot: Slot::genesis(),
            length: 0,
            uncles: Vec::new(),
        };
        let ledger = <lb_ledger::Ledger<_>>::new_with_lib_state(
            genesis_id,
            genesis_ledger_state,
            era_schedule,
            &info,
        )?;
        Ok(Self::with_ledger(
            ledger, genesis_id, &info, genesis_id, state,
        ))
    }

    /// Creates the chain from a LIB state read from the nullifier DB: the
    /// consensus with the LIB as its only block, and the ledger with the base
    /// of the DB as its only state (see [`lb_ledger::Ledger::restore`]).
    #[must_use]
    pub fn from_restored(
        restored: Restored<HeaderId, LibInfo>,
        genesis_id: HeaderId,
        state: State,
    ) -> Self {
        let Restored { ledger, lib, info } = restored;
        Self::with_ledger(ledger, lib, &info, genesis_id, state)
    }

    // The consensus starts from `lib`, under the eras of the ledger.
    fn with_ledger(
        ledger: lb_ledger::Ledger<HeaderId>,
        lib: HeaderId,
        info: &LibInfo,
        genesis_id: HeaderId,
        state: State,
    ) -> Self {
        Self {
            consensus: <lb_cryptarchia_engine::Cryptarchia<_>>::from_lib(
                lib,
                info.parent,
                Arc::new(
                    ledger
                        .era_schedule()
                        .map(|era| era.parameters.consensus_config.clone()),
                ),
                state,
                info.slot,
                info.length,
                &info.uncles,
            ),
            ledger,
            genesis_id,
            switched_to_online_at: None,
        }
    }

    /// The error for a block whose parent `parent` is not in the block tree.
    fn parent_missing(&self, parent: HeaderId) -> Error {
        Error::ParentMissing {
            parent,
            info: Box::new(self.info()),
        }
    }

    /// The SDP snapshot that `state_id` holds for the epoch of `slot`: `None`
    /// if the state is unknown or `slot` precedes it.
    fn snapshot_at(&self, state_id: HeaderId, slot: Slot) -> Option<SdpRegistry> {
        self.ledger
            .state(&state_id)?
            .sdp_snapshot_for_slot::<HeaderId>(slot, self.ledger.era_schedule())
            .ok()
    }

    #[must_use]
    pub fn info(&self) -> CryptarchiaInfo {
        let tip_branch = self.tip_branch();
        let lib_branch = self.lib_branch();

        CryptarchiaInfo {
            lib: lib_branch.id(),
            lib_slot: lib_branch.slot(),
            tip: tip_branch.id(),
            slot: tip_branch.slot(),
            height: tip_branch.length(),
            state: *self.state(),
        }
    }

    #[must_use]
    pub const fn tip(&self) -> HeaderId {
        self.consensus.tip()
    }

    #[must_use]
    pub const fn tip_branch(&self) -> &Branch<HeaderId> {
        self.consensus.tip_branch()
    }

    #[must_use]
    pub const fn lib(&self) -> HeaderId {
        self.consensus.lib()
    }

    #[must_use]
    pub fn lib_branch(&self) -> &Branch<HeaderId> {
        self.consensus.lib_branch()
    }

    /// The block of the highest slot in the block tree. It is a tip, since a
    /// block's slot is higher than its parent's.
    #[must_use]
    pub fn highest_branch(&self) -> &Branch<HeaderId> {
        self.consensus
            .branches()
            .branches()
            .max_by_key(|branch| branch.slot())
            .expect("the block tree has at least one tip")
    }

    /// Try to apply a block to the chain.
    #[cfg(test)]
    fn try_apply_block<Tx>(
        &mut self,
        block: lb_core::block::Block<Tx>,
        current_slot: Slot,
    ) -> Result<(PrunedBlocks<HeaderId>, ReorgedBlocks<HeaderId>, Events), Error>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
    {
        let block = self.verify_block(block, current_slot)?;
        let outcome = self.try_apply_block_with_state_retention(&block)?;
        self.prune_ledger_states(&outcome.pruned_blocks);
        if self.is_bootstrapping() {
            self.keep_recent_ledger_states();
        }
        Ok((
            outcome.pruned_blocks,
            outcome.reorged_blocks,
            outcome.events,
        ))
    }

    /// Verifies the header of `block` against the block tree at
    /// `current_slot`, as chain-network does for a block received in full.
    #[cfg(test)]
    fn verify_block<Tx>(
        &self,
        block: lb_core::block::Block<Tx>,
        current_slot: Slot,
    ) -> Result<BlockWithVerifiedHeader<Tx>, Error>
    where
        Tx: lb_core::mantle::traits::Hashable<Hash = TxHash>,
    {
        let header = StatelessVerifiedBlockHeader::new(
            block.header().clone(),
            block.uncles().clone(),
            self,
            current_slot,
        )?
        .verify(self)?;
        let transactions =
            lb_core::block::BlockTransactions::try_new(block.into_transactions(), u16::MAX)
                .map_err(|err| Error::InvalidBlock(err.to_string()))?;
        BlockWithVerifiedHeader::new(header, transactions)
            .map_err(|err| Error::InvalidBlock(err.to_string()))
    }

    /// Apply a block while retaining pruned ledger states until the caller has
    /// observed any canonical transition represented by the result.
    pub(crate) fn try_apply_block_with_state_retention<Tx, Block>(
        &mut self,
        block: &Block,
    ) -> Result<TryApplyBlockOutcome, Error>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
        Block: BlockToApply<Tx>,
    {
        let header = block.as_block().header();
        let id = header.id();
        let parent = header.parent();
        let slot = header.slot();

        if self.has_block(&id) {
            return Err(Error::AlreadyApplied(id));
        }

        // Apply the block to the ledger. This ledger update is not finalized
        // yet, and will be committed only after checking if the block is
        // accepted by the consensus engine.
        let update = block.prepare_verified_update(self)?;

        let outcome = self
            .consensus
            .receive_block_with_canonical_change(
                id,
                parent,
                slot,
                &block.as_block().uncles().entries(),
            )
            .map_err(|err| match err {
                lb_cryptarchia_engine::Error::ParentMissing(parent) => self.parent_missing(parent),
                lb_cryptarchia_engine::Error::OutsideUncleWindow(id) => {
                    Error::OutsideUncleWindow(id)
                }
                err => Error::Consensus(err),
            })?;

        // Only a storage failure fails a commit, which leaves the consensus
        // ahead of the ledger: the block is known but not its state.
        let events = self.ledger.commit_update(update)?;

        metrics::emit_consensus_metrics(&self.consensus, &self.ledger);
        metrics::emit_block_imported_metric();
        Ok(TryApplyBlockOutcome {
            pruned_blocks: outcome.pruned_blocks,
            reorged_blocks: outcome.reorged_blocks,
            newly_canonical_blocks: outcome.newly_canonical_blocks,
            events,
            descends_from_lib: outcome.descends_from_lib,
        })
    }

    /// Applies `block`, a canonical block between the base of the nullifier DB
    /// and the LIB, on the ledger alone, after a restart (see
    /// [`lb_ledger::Ledger::restore`]). Its proofs were verified before it was
    /// stored.
    fn replay_immutable_block<Tx>(&mut self, block: &StoredBlock<Tx>) -> Result<(), Error>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
    {
        let update = block.prepare_verified_update(self)?;
        self.ledger.commit_immutable_update(update)?;
        Ok(())
    }

    /// Rebuilds the consensus from `base`, the base of the nullifier DB, after
    /// a restart. `base` is `None` at genesis. `blocks` are the canonical
    /// blocks after it up to the LIB, parents first: the consensus takes them
    /// again and the ledger applies them (see
    /// [`Self::replay_immutable_block`]). The LIB is then restored in the
    /// state the consensus held, which prunes as its move would. Returns
    /// the blocks this prunes.
    fn restore_from_base<Tx>(
        &mut self,
        base: Option<&StoredBlock<Tx>>,
        blocks: &[StoredBlock<Tx>],
    ) -> Result<PrunedBlocks<HeaderId>, Error>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
    {
        let lib = self.lib_branch().clone();
        let state = *self.consensus.state();
        self.consensus = self.consensus_at_base(base, blocks.len(), State::Bootstrapping)?;
        for block in blocks {
            self.replay_immutable_block(block)?;
            let block = block.as_block();
            let header = block.header();
            self.consensus.receive_block(
                header.id(),
                header.parent(),
                header.slot(),
                &block.uncles().entries(),
            )?;
        }
        if self.consensus.branches().get(&lib.id()) != Some(&lib) {
            return Err(Error::Storage(
                "The blocks from the base of the nullifier DB do not lead to the LIB".into(),
            ));
        }
        let pruned_blocks = self.consensus.restore_lib(lib.id(), state);
        self.prune_ledger_states(&pruned_blocks);
        Ok(pruned_blocks)
    }

    /// Starts the consensus from `base`, the base of the nullifier DB, as a
    /// checkpoint at a start without a stored record: the base is the only
    /// block of the tree and the LIB, and the blocks above it are not
    /// replayed. `base` is `None` at genesis, and `blocks_above` counts the
    /// canonical blocks from it up to the LIB. Saves the LIB state of the base.
    fn start_from_base<Tx>(
        &mut self,
        base: Option<&StoredBlock<Tx>>,
        blocks_above: usize,
    ) -> Result<(), Error>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
    {
        let state = *self.consensus.state();
        self.consensus = self.consensus_at_base(base, blocks_above, state)?;
        self.prune_ledger_states(&PrunedBlocks::new());
        Ok(())
    }

    // The consensus with `base` as its only block, under `state`. `base` is
    // `None` at genesis, and `blocks_above` counts the canonical blocks from
    // it up to the current LIB.
    fn consensus_at_base<Tx>(
        &self,
        base: Option<&StoredBlock<Tx>>,
        blocks_above: usize,
        state: State,
    ) -> Result<lb_cryptarchia_engine::Cryptarchia<HeaderId>, Error>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
    {
        let era_schedule = Arc::new(self.consensus.era_schedule().clone());
        let Some(base) = base else {
            return Ok(<lb_cryptarchia_engine::Cryptarchia<_>>::from_genesis(
                self.genesis_id,
                era_schedule,
                state,
            ));
        };
        let block = base.as_block();
        let header = block.header();
        let length = u64::try_from(blocks_above)
            .ok()
            .and_then(|count| self.lib_branch().length().checked_sub(count))
            .ok_or_else(|| {
                Error::Storage("The base of the nullifier DB precedes genesis".into())
            })?;
        Ok(<lb_cryptarchia_engine::Cryptarchia<_>>::from_lib(
            header.id(),
            header.parent(),
            era_schedule,
            state,
            header.slot(),
            length,
            &block.uncles().entries(),
        ))
    }

    fn epoch_state_for_slot(&self, slot: Slot) -> Result<EpochState, Error> {
        Ok(self.epoch_state_for_slot_with_source(slot)?.epoch_state)
    }

    fn epoch_state_for_slot_with_source(&self, slot: Slot) -> Result<EpochStateQueryResult, Error> {
        let tip = self.tip_branch();
        let lib = self.lib_branch();
        let state = self.ledger.state(&tip.id()).expect("no state for tip");
        let eras = self.ledger.era_schedule();
        let epoch_state = state.epoch_state_for_slot(slot, eras)?;
        let requested_epoch = eras.epoch_for_slot(slot);
        let epoch_slots = eras.starting_slot_for_epoch(epoch_state.epoch)
            ..=eras.last_slot_for_epoch(epoch_state.epoch);

        Ok(EpochStateQueryResult {
            requested_slot: slot,
            requested_epoch,
            epoch_state,
            epoch_slots,
            source_tip_id: tip.id(),
            source_tip_slot: tip.slot(),
            source_tip_height: tip.length(),
            source_lib_id: lib.id(),
            source_lib_slot: lib.slot(),
        })
    }

    /// Prunes the ledger states of the `pruned_blocks` and of the canonical
    /// blocks the uncle window no longer reaches, moves the base of the
    /// nullifier DB up behind the LIB (see [`lb_ledger::Ledger::prune`]), and
    /// saves the LIB state.
    ///
    /// Details on which blocks are pruned can be found in the
    /// [`lb_cryptarchia_engine::Cryptarchia::receive_block`].
    pub(crate) fn prune_ledger_states(&mut self, pruned_blocks: &PrunedBlocks<HeaderId>) {
        let info = LibInfo::of(self.lib_branch());
        match self
            .ledger
            .prune_with_lib_state(self.lib(), pruned_blocks, &info)
        {
            Ok(pruned_states_count) => {
                // The count can include work retried from earlier updates.
                log_pruned_ledger_states(pruned_states_count);
            }
            // A failed finalization write leaves its work pending in the
            // ledger. A later call retries it, possibly with a newer LIB.
            Err(err) => error!(
                target: LOG_TARGET,
                "Failed to prune the ledger states of {} pruned blocks: {err}",
                pruned_blocks.len()
            ),
        }
    }

    /// Keeps in memory only the ledger states of the blocks of
    /// [`lb_cryptarchia_engine::Cryptarchia::blocks_with_kept_states_of_tips`],
    /// and those the ledger keeps (see
    /// [`lb_ledger::Ledger::retain_states`]). The switch to Online then finds
    /// the states of its new base and of the canonical blocks above it.
    ///
    /// It is for the Bootstrapping mode, in which the LIB does not move.
    pub(crate) fn keep_recent_ledger_states(&mut self) {
        debug_assert!(
            self.is_bootstrapping(),
            "only Bootstrapping, whose LIB does not move, keeps the recent ledger states"
        );

        self.ledger
            .retain_states(&self.consensus.blocks_with_kept_states_of_tips());
    }

    /// Switches the engine to online, which prunes the blocks the switch
    /// finalizes. Their ledger states are left to
    /// [`Self::prune_ledger_states`], which the caller runs once the immutable
    /// index of the pruned blocks is stored: it writes the anchor, from which a
    /// restart replays the chain.
    fn online(self) -> (Self, PrunedBlocks<HeaderId>) {
        let (consensus, pruned_blocks) = self.consensus.online();
        (
            Self {
                ledger: self.ledger,
                consensus,
                genesis_id: self.genesis_id,
                switched_to_online_at: self.switched_to_online_at,
            },
            pruned_blocks,
        )
    }

    /// Holds Commit if the chain is under the Online rule: a start under it
    /// runs no Commit until Initial Block Download completes or is skipped.
    #[must_use]
    fn hold_commit_if_online(self) -> Self {
        if self.is_bootstrapping() {
            return self;
        }
        Self {
            consensus: self.consensus.hold_commit(),
            ..self
        }
    }

    /// Ends a hold of Commit and runs Commit on the local chain, which prunes
    /// as [`Self::online`] does.
    fn release_commit(self) -> (Self, PrunedBlocks<HeaderId>) {
        let (consensus, pruned_blocks) = self.consensus.release_commit();
        (Self { consensus, ..self }, pruned_blocks)
    }

    /// Switches to the Bootstrap rule, keeping the LIB and the slot of the
    /// last switch to the Online rule.
    fn bootstrap(self) -> Self {
        Self {
            consensus: self.consensus.bootstrap(),
            ..self
        }
    }

    const fn is_bootstrapping(&self) -> bool {
        self.consensus.state().is_bootstrapping()
    }

    const fn state(&self) -> &State {
        self.consensus.state()
    }

    #[must_use]
    pub fn has_block(&self, block_id: &HeaderId) -> bool {
        self.consensus.branches().get(block_id).is_some()
    }
}

#[derive(Debug, Clone)]
pub struct CryptarchiaSettings {
    pub era_schedule: Arc<EraSchedule<(lb_ledger::Config, ForkDigest)>>,
    pub starting_state: StartingState,
    pub bootstrap: BootstrapConfig,
    pub sync: SyncConfig,
    pub recovery_data: RecoveryData,
    /// Where the store of the nullifier trees, of the type the service is
    /// declared with, keeps them.
    pub nullifier_store: KvStoreSettings,
}

impl StorageRecoverySettings for CryptarchiaSettings {
    const RECOVERY_KEY_SUFFIX: &'static [u8] = b"cryptarchia";
    const UNDECODABLE_STATE_IS_ABSENT: bool = true;

    fn recovery_data(&self) -> &RecoveryData {
        &self.recovery_data
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub enum StartingState {
    Genesis { genesis_block: Box<GenesisBlock> },
    // TODO: add `Checkpoint` when implementing fast bootstrapping
}

impl From<GenesisBlock> for StartingState {
    fn from(genesis_block: GenesisBlock) -> Self {
        Self::Genesis {
            genesis_block: Box::new(genesis_block),
        }
    }
}

#[expect(clippy::allow_attributes_without_reason)]
/// The chain service. `NullifierStore` is the store of the nullifier trees of
/// the ledger states, which the service opens from
/// [`CryptarchiaSettings::nullifier_store`].
pub struct CryptarchiaConsensus<Tx, TimeBackend, NullifierStore, RuntimeServiceId> {
    service_resources_handle: OpaqueServiceResourcesHandle<Self, RuntimeServiceId>,
    new_block_subscription_sender: broadcast::Sender<ProcessedBlockEvent>,
    lib_subscription_sender: broadcast::Sender<LibUpdate>,
    state: <Self as ServiceData>::State,
    // opened at `init`, erased to the type the ledger keeps
    nullifier_store: DynKvStore,
    nullifier_store_type: PhantomData<fn() -> NullifierStore>,
}

impl<Tx, TimeBackend, NullifierStore, RuntimeServiceId> ServiceData
    for CryptarchiaConsensus<Tx, TimeBackend, NullifierStore, RuntimeServiceId>
{
    type Settings = CryptarchiaSettings;
    type State = CryptarchiaConsensusState;
    type StateOperator =
        RecoveryOperator<StorageRecoveryBackend<Self::State, Self::Settings, RuntimeServiceId>>;
    type Message = ConsensusMsg<Tx>;
}

#[async_trait::async_trait]
impl<Tx, TimeBackend, NullifierStore, RuntimeServiceId> ServiceCore<RuntimeServiceId>
    for CryptarchiaConsensus<Tx, TimeBackend, NullifierStore, RuntimeServiceId>
where
    NullifierStore: OpenKvStore,
    Tx: PreverifiedMantleTransaction
        + SignedMantleTx<Preverified, StandardMode>
        + StorageSize
        + Debug
        + Clone
        + Eq
        + Serialize
        + DeserializeOwned
        + BinaryEncode
        + BinaryDecode<Context = u32>
        + Send
        + Sync
        + Unpin
        + 'static,
    TimeBackend: lb_time_service::backends::TimeBackend,
    RuntimeServiceId: Debug
        + Clone
        + Send
        + Sync
        + Display
        + 'static
        + AsServiceId<Self>
        + AsServiceId<BlockBroadcastService<RuntimeServiceId>>
        + AsServiceId<StorageService<RuntimeServiceId>>
        + AsServiceId<TimeService<TimeBackend, RuntimeServiceId>>,
{
    fn init(
        service_resources_handle: OpaqueServiceResourcesHandle<Self, RuntimeServiceId>,
        initial_state: Self::State,
    ) -> Result<Self, DynError> {
        let (new_block_subscription_sender, _) = broadcast::channel(16);
        let (lib_subscription_sender, _) = broadcast::channel(16);
        let nullifier_store = Self::open_nullifier_store(
            &service_resources_handle
                .settings_handle
                .notifier()
                .get_updated_settings()
                .nullifier_store,
        )?;

        Ok(Self {
            service_resources_handle,
            new_block_subscription_sender,
            lib_subscription_sender,
            state: initial_state,
            nullifier_store,
            nullifier_store_type: PhantomData,
        })
    }

    #[expect(clippy::too_many_lines, reason = "TODO: Address this at some point.")]
    async fn run(self) -> Result<(), DynError> {
        let relays: CryptarchiaConsensusRelays<Tx> =
            CryptarchiaConsensusRelays::from_service_resources_handle::<
                TimeBackend,
                NullifierStore,
                RuntimeServiceId,
            >(&self.service_resources_handle)
            .await;

        let CryptarchiaSettings {
            era_schedule,
            bootstrap: bootstrap_config,
            starting_state,
            sync: sync_config,
            ..
        } = self.settings();

        wait_until_services_are_ready!(
            &self.service_resources_handle.overwatch_handle,
            None,
            BlockBroadcastService<_>,
            StorageService<_>,
            TimeService<_, _>
        )
        .await?;

        let (current_slot, timing, clock, slot_timer) = Self::get_slot_timer(&relays).await?;
        let fork_digests = Arc::new(era_schedule.map(|era| era.parameters.1));

        let InitializedCryptarchia {
            cryptarchia,
            pruned_blocks,
        } = recovered_or_stop(
            Self::initialize_cryptarchia(
                &self.state,
                &self.nullifier_store,
                &starting_state,
                &bootstrap_config,
                (current_slot, &timing),
                Arc::new(era_schedule.map(|era| era.parameters.0.clone())),
                &relays,
                &self.new_block_subscription_sender,
                &self.lib_subscription_sender,
            )
            .await,
        );

        // These are blocks that have been pruned by the cryptarchia engine but
        // have not yet been deleted from the storage layer.
        let storage_blocks_to_remove = delete_stale_blocks_from_storage(
            pruned_blocks.stale_blocks().copied(),
            &self.state.storage_blocks_to_remove,
            relays.storage(),
        )
        .await;

        let immutable_blocks_to_index = store_immutable_blocks_index(
            BTreeMap::new(),
            &self.state.immutable_blocks_to_index,
            relays.storage(),
        )
        .await;

        persist_recovery_state(
            &cryptarchia,
            storage_blocks_to_remove.clone(),
            immutable_blocks_to_index.clone(),
            &fork_digests,
            &self.service_resources_handle.state_updater,
        );

        let sync_blocks_provider: BlockProvider<_> =
            BlockProvider::new(relays.storage().clone(), sync_config.block_provider);

        let chain_online_notifier = ChainOnlineNotifier::new(*cryptarchia.state());

        // Mark the service as ready. The service is operational and can handle
        // requests even while in bootstrap mode waiting for IBD+PBP to
        // complete.
        self.notify_service_ready();

        let Self {
            service_resources_handle,
            new_block_subscription_sender,
            lib_subscription_sender,
            ..
        } = self;
        let service = Service::new(
            starting_state,
            cryptarchia,
            service_resources_handle.inbound_relay,
            service_resources_handle.state_updater,
            fork_digests,
            new_block_subscription_sender,
            lib_subscription_sender,
            chain_online_notifier,
            current_slot,
            storage_blocks_to_remove,
            immutable_blocks_to_index,
            relays,
            sync_blocks_provider,
            slot_timer,
            (
                timing,
                clock,
                bootstrap_config.offline_grace_period.grace_period,
            ),
            (
                BootstrapEntry::at_start(
                    self.state.last_engine_state.as_ref(),
                    bootstrap_config.force_bootstrap,
                    self.state.tip_era.slot,
                    current_slot,
                ),
                bootstrap_config.prolonged_bootstrap_period,
            ),
        );

        // Run all phases in order. Each phase consumes the service and
        // returns it in the next phase. Phases that don't apply run as no-ops.
        // Following returns to IBD when the chain switches to the Bootstrap
        // rule.
        let run_service = async {
            let mut following = service
                .process_awaiting_genesis_time()
                .await
                .process_initial_block_download()
                .await
                .process_prolonged_bootstrap_period()
                .await;
            loop {
                following = following
                    .process_following()
                    .await
                    .process_initial_block_download()
                    .await
                    .process_prolonged_bootstrap_period()
                    .await;
            }
        };

        // It sucks to use `SERVICE_ID` when we have `<RuntimeServiceId as
        // AsServiceId<Self>>::SERVICE_ID`.
        // Somehow it just does not let us use it.
        //
        // Hypothesis:
        // 1. Probably related to too many generics.
        // 2. It seems `span` requires a `const` string literal.
        run_service
            .instrument(span!(target: LOG_TARGET, Level::TRACE, SERVICE_ID))
            .await;

        Ok(())
    }
}

impl<Tx, TimeBackend, NullifierStore, RuntimeServiceId>
    CryptarchiaConsensus<Tx, TimeBackend, NullifierStore, RuntimeServiceId>
where
    Tx: PreverifiedMantleTransaction
        + SignedMantleTx<Preverified, StandardMode>
        + StorageSize
        + Debug
        + Clone
        + Eq
        + Serialize
        + DeserializeOwned
        + BinaryEncode
        + BinaryDecode<Context = u32>
        + Send
        + Sync
        + Unpin
        + 'static,
    RuntimeServiceId: Display + AsServiceId<Self>,
{
    fn settings(&self) -> CryptarchiaSettings {
        self.service_resources_handle
            .settings_handle
            .notifier()
            .get_updated_settings()
    }

    fn open_nullifier_store(settings: &KvStoreSettings) -> Result<DynKvStore, DynError>
    where
        NullifierStore: OpenKvStore,
    {
        NullifierStore::open(settings)
            .map(ErasedKv::into_dyn)
            .map_err(|error| {
                DynError::from(format!(
                    "failed to open the nullifier store at {}: {error}",
                    settings.path.display()
                ))
            })
    }

    fn notify_service_ready(&self) {
        self.service_resources_handle.status_updater.notify_ready();
        info!(
            target: LOG_TARGET,
            "Service '{}' is ready.",
            <RuntimeServiceId as AsServiceId<Self>>::SERVICE_ID
        );
    }

    /// Get the current slot, the slot timing of each era, the node's clock and
    /// the slot timer from the time service.
    async fn get_slot_timer(
        relays: &CryptarchiaConsensusRelays<Tx>,
    ) -> Result<
        (
            Slot,
            EraTimingSchedule,
            lb_time_service::Clock,
            lb_time_service::EpochSlotTickStream,
        ),
        DynError,
    > {
        let slot_timer = {
            let (sender, receiver) = oneshot::channel();
            relays
                .time_relay()
                .send(lb_time_service::TimeServiceMessage::SubscribeToEpochSlots { sender })
                .await
                .expect("Request time subscription to time service should succeed");
            receiver.await?
        };

        // TODO: Improve Subscribe API to return current slot immediately,
        // so we don't need to call Info API separately.
        let info = {
            let (sender, receiver) = oneshot::channel();
            relays
                .time_relay()
                .send(lb_time_service::TimeServiceMessage::Info { sender })
                .await
                .expect("Request time info from time service should succeed");
            receiver.await?
        };

        Ok((
            info.current_slot,
            info.era_schedules,
            info.clock,
            slot_timer,
        ))
    }

    async fn load_recovery_block_ids_from_storage(
        tip: HeaderId,
        lib: HeaderId,
        storage: StorageApi<Tx>,
    ) -> Result<Vec<HeaderId>, Error> {
        // `load_block_ids_from_storage` walks from tip back to LIB and includes
        // LIB. Replay recovery blocks in LIB->tip order, skipping LIB
        // because Cryptarchia is already initialized from it.
        let mut ids = load_block_ids_from_storage(tip, lib, storage)
            .try_collect::<Vec<_>>()
            .await?;
        ids.pop();
        ids.reverse();
        Ok(ids)
    }

    /// Loads the stored blocks of `ids` one at a time, as the stream is read.
    fn load_stored_blocks(
        ids: impl IntoIterator<Item = HeaderId>,
        storage: &StorageApi<Tx>,
    ) -> impl Stream<Item = Result<StoredBlock<Tx>, Error>> {
        stream::iter(ids).then(move |id| Self::load_stored_block(id, storage))
    }

    async fn load_stored_block(
        id: HeaderId,
        storage: &StorageApi<Tx>,
    ) -> Result<StoredBlock<Tx>, Error> {
        let block = StoredBlock::load(storage, &id)
            .await
            .map_err(|error| Error::Storage(format!("Failed to load block {id}: {error}")))?
            .ok_or(Error::HeaderIdNotFound(id))?;
        if block.as_block().header().id() != id {
            return Err(Error::InvalidBlock(format!(
                "Unexpected header id for stored block {id}"
            )));
        }
        Ok(block)
    }

    /// Finds the stored blocks of the chain of each of `tips` that the tree
    /// of `cryptarchia` does not hold. Each block is loaded and dropped before
    /// the next: only its ID, slot and parent are kept.
    ///
    /// The chain of a tip is skipped if a block of it is missing from storage
    /// or lies at or before the root of the tree.
    async fn load_tree_blocks(
        cryptarchia: &Cryptarchia,
        tip: HeaderId,
        tips: &[HeaderId],
        storage: &StorageApi<Tx>,
    ) -> RecoveryBlocks {
        let root_slot = cryptarchia.consensus.root_branch().slot();
        let mut found = HashMap::new();
        for &chain_tip in core::iter::once(&tip).chain(tips) {
            let mut chain = Vec::new();
            let mut current = chain_tip;
            let attached = loop {
                if cryptarchia.has_block(&current) || found.contains_key(&current) {
                    break true;
                }
                let Ok(Some(block)) = StoredBlock::load(storage, &current).await else {
                    break false;
                };
                let header = block.as_block().header();
                if header.slot() <= root_slot {
                    break false;
                }
                chain.push((current, (header.slot(), header.parent())));
                current = header.parent();
            };
            if attached {
                found.extend(chain);
            } else {
                warn!(
                    target: LOG_TARGET, tip = ?chain_tip,
                    "could not reconstruct a recovered chain from storage; skipping it",
                );
            }
        }
        let tip_chain =
            core::iter::successors(Some(tip), |id| found.get(id).map(|&(_, parent)| parent))
                .take_while(|id| found.contains_key(id))
                .collect();
        let mut blocks = found
            .into_iter()
            .map(|(id, (slot, _))| (slot, id))
            .collect::<Vec<_>>();
        // A block's slot is after that of its parent.
        blocks.sort_unstable();
        RecoveryBlocks {
            block_ids: blocks.into_iter().map(|(_, id)| id).collect(),
            tip_chain,
        }
    }

    /// Replays the canonical blocks in (base, LIB] from storage: the consensus
    /// takes them again from the base, so that it holds the ancestors of the
    /// LIB a fork may still extend (see [`Cryptarchia::restore_from_base`]).
    /// Without them the LIB has no state, so a missing block fails the
    /// recovery. Returns the blocks this prunes.
    async fn restore_from_base(
        cryptarchia: &mut Cryptarchia,
        storage: &StorageApi<Tx>,
    ) -> Result<PrunedBlocks<HeaderId>, Error> {
        let (base, lib) = (cryptarchia.ledger.base(), cryptarchia.lib());
        if base == lib {
            return Ok(PrunedBlocks::new());
        }
        let ids = Self::load_recovery_block_ids_from_storage(lib, base, storage.clone()).await?;
        let blocks = Self::load_stored_blocks(ids, storage)
            .try_collect::<Vec<_>>()
            .await?;
        let base_block = if base == cryptarchia.genesis_id {
            None
        } else {
            Some(Self::load_stored_block(base, storage).await?)
        };
        info!(
            target: LOG_TARGET, ?base, ?lib,
            "replaying {} stored blocks from the base of the nullifier store to the LIB",
            blocks.len()
        );
        cryptarchia.restore_from_base(base_block.as_ref(), &blocks)
    }

    /// The stored blocks of the tree to replay (see
    /// [`Self::load_tree_blocks`]): none at a start without a stored
    /// record.
    async fn stored_tree_blocks(
        cryptarchia: &Cryptarchia,
        recovery_state: &CryptarchiaConsensusState,
        storage: &StorageApi<Tx>,
    ) -> RecoveryBlocks {
        if recovery_state.last_engine_state.is_none() {
            return RecoveryBlocks {
                block_ids: Vec::new(),
                tip_chain: HashSet::new(),
            };
        }
        Self::load_tree_blocks(
            cryptarchia,
            recovery_state.tip,
            &recovery_state.tips,
            storage,
        )
        .await
    }

    /// Builds the tree from the base of the nullifier DB: the base alone at a
    /// start without a stored record, and otherwise the canonical blocks up to
    /// the LIB again. Returns the blocks this prunes.
    async fn tree_from_base(
        cryptarchia: &mut Cryptarchia,
        recovery_state: &CryptarchiaConsensusState,
        storage: &StorageApi<Tx>,
    ) -> Result<PrunedBlocks<HeaderId>, Error> {
        if recovery_state.last_engine_state.is_none() {
            Self::start_from_base(cryptarchia, storage).await?;
            return Ok(PrunedBlocks::new());
        }
        let lib = cryptarchia.lib();
        if lib != recovery_state.lib {
            info!(
                target: LOG_TARGET, saved_lib = ?recovery_state.lib, ?lib,
                "starting from the LIB of the nullifier store, newer than the saved one",
            );
        }
        Self::restore_from_base(cryptarchia, storage).await
    }

    /// Starts the consensus from the base of the nullifier DB at a start
    /// without a stored record (see [`Cryptarchia::start_from_base`]), after
    /// removing the immutable index entries above the base: a restart that
    /// stops in between starts without a record again.
    async fn start_from_base(
        cryptarchia: &mut Cryptarchia,
        storage: &StorageApi<Tx>,
    ) -> Result<(), Error> {
        let (base, lib) = (cryptarchia.ledger.base(), cryptarchia.lib());
        if base == lib {
            return Ok(());
        }
        // From the LIB back to the base, both included.
        let chain = load_block_ids_from_storage(lib, base, storage.clone())
            .try_collect::<Vec<_>>()
            .await?;
        let base_block = if base == cryptarchia.genesis_id {
            None
        } else {
            Some(Self::load_stored_block(base, storage).await?)
        };
        info!(
            target: LOG_TARGET, ?base, ?lib,
            "no stored record: starting from the base of the nullifier store",
        );
        let base_slot = base_block
            .as_ref()
            .map_or_else(Slot::genesis, |block| block.as_block().header().slot());
        storage
            .remove_immutable_block_ids_after(base_slot)
            .await
            .map_err(|error| {
                Error::Storage(format!(
                    "Failed to remove the immutable index above the base: {error}"
                ))
            })?;
        cryptarchia.start_from_base(base_block.as_ref(), chain.len().saturating_sub(1))
    }

    /// Initialize cryptarchia
    /// It rebuilds the block tree from the base of the nullifier DB (initially
    /// genesis): it replays the canonical blocks up to the LIB, then the other
    /// stored blocks of the tree received before the service restarted. A
    /// start without a stored record starts from the base instead, and
    /// replays nothing above it.
    ///
    /// # Arguments
    ///
    /// * `bootstrap_config` - The bootstrap configuration.
    /// * `ledger_config` - The ledger configuration.
    /// * `clock` - The slot of the clock, and the slot timing of each era.
    /// * `relays` - The relays object containing all the necessary relays for
    ///   the consensus.
    ///
    /// # Errors
    ///
    /// Returns an error if the parent of a non-genesis LIB is not found in
    /// storage.
    ///
    /// Returns an error if a canonical block up to the LIB or a block of the
    /// chain of the recovered tip fails to be replayed, without continuing
    /// with a partially recovered chain. A block of another chain that fails
    /// to be replayed is skipped.
    #[expect(
        clippy::cognitive_complexity,
        reason = "TODO: address this in a dedicated refactor"
    )]
    #[expect(
        clippy::too_many_arguments,
        reason = "the recovery needs each of them; TODO: group the relays and senders"
    )]
    async fn initialize_cryptarchia(
        recovery_state: &CryptarchiaConsensusState,
        nullifier_store: &DynKvStore,
        starting_state: &StartingState,
        bootstrap_config: &BootstrapConfig,
        clock: (Slot, &EraTimingSchedule),
        era_schedule: Arc<EraScheduledConfig>,
        relays: &CryptarchiaConsensusRelays<Tx>,
        new_block_subscription_sender: &broadcast::Sender<ProcessedBlockEvent>,
        lib_subscription_sender: &broadcast::Sender<LibUpdate>,
    ) -> Result<InitializedCryptarchia, Error> {
        info!(
            target: LOG_TARGET, tip = ?recovery_state.tip, lib = ?recovery_state.lib, lib_height = recovery_state.lib_block_length, genesis = ?recovery_state.genesis_id,
            "recovering Cryptarchia",
        );

        let mut cryptarchia = Self::cryptarchia_from_store(
            recovery_state,
            nullifier_store,
            starting_state,
            bootstrap_config,
            era_schedule,
            clock,
        )?;
        let mut pruned_blocks =
            Self::tree_from_base(&mut cryptarchia, recovery_state, relays.storage()).await?;
        // Held before the blocks of the tree are replayed.
        cryptarchia = cryptarchia.hold_commit_if_online();
        let lib_id = cryptarchia.lib();

        // Stream the already applied state.
        let init_tip = cryptarchia.tip_branch();
        let init_event = {
            let lib = cryptarchia.lib_branch();
            ProcessedBlockEvent {
                block_id: init_tip.id(),
                block_slot: init_tip.slot(),
                tip: init_tip.id(),
                tip_slot: init_tip.slot(),
                lib: lib.id(),
                lib_slot: lib.slot(),
            }
        };
        if let Err(e) = new_block_subscription_sender.send(init_event) {
            debug!(target: LOG_TARGET, "No new-block subscribers to notify: {e}");
        }

        // Phase 1: Load the other stored blocks of the tree.
        info!(
            target: LOG_TARGET, lib = ?lib_id, tip = ?recovery_state.tip, tips = recovery_state.tips.len(),
            "loading stored blocks for chain recovery",
        );
        let RecoveryBlocks {
            block_ids,
            tip_chain,
        } = Self::stored_tree_blocks(&cryptarchia, recovery_state, relays.storage()).await;
        let n_blocks = block_ids.len();
        info!(
            target: LOG_TARGET,
            "found {n_blocks} stored blocks to replay during chain recovery",
        );

        // Phase 2: Apply each block, parents first, loading it only when it is
        // applied.
        let mut blocks = pin!(Self::load_stored_blocks(block_ids, relays.storage()));
        let mut applied = 0usize;
        while let Some(block) = blocks.try_next().await? {
            let block_id = block.as_block().header().id();
            match process_block(
                &mut cryptarchia,
                block,
                relays,
                new_block_subscription_sender,
                lib_subscription_sender,
            )
            .await
            {
                Ok(outcome) => pruned_blocks.extend(&outcome.pruned_blocks),
                Err(error) if !tip_chain.contains(&block_id) => {
                    warn!(target: LOG_TARGET, ?block_id, ?error, "skipped a stored fork block ({}/{n_blocks})", applied + 1);
                }
                Err(error) => {
                    error!(target: LOG_TARGET, ?block_id, ?error, "failed to replay the stored block ({}/{n_blocks})", applied + 1);
                    return Err(error);
                }
            }
            applied += 1;
            debug!(target: LOG_TARGET, "{applied}/{n_blocks} blocks applied during initialization");
        }

        for &block in &recovery_state.broadcast {
            cryptarchia.consensus.mark_broadcast(block);
        }

        // What the blocks not replayed wrote in the nullifier store: forks lost
        // with the stop, or blocks of a pruning the stop interrupted.
        let tree = cryptarchia.consensus.branches().block_ids();
        let discarded = cryptarchia.ledger.discard_lost_blocks(tree)?;
        if discarded > 0 {
            info!(target: LOG_TARGET, "discarded the nullifier trees of {discarded} blocks not replayed");
        }

        info!(
            target: LOG_TARGET, tip_height = cryptarchia.consensus.tip_branch().length(), lib_height = cryptarchia.consensus.lib_branch().length(),
            "{n_blocks} blocks replayed. Chain recovery finished",
        );

        Ok(InitializedCryptarchia {
            cryptarchia,
            pruned_blocks,
        })
    }

    /// Creates [`Cryptarchia`] from the LIB state saved in the nullifier DB,
    /// with that LIB as the only block of the consensus and the base of the DB
    /// as the only state of the ledger, under the fork choice rule the start
    /// sets (see [`choose_engine_state`]). The LIB in `recovery_state` may be
    /// older, since it is saved after the LIB state of the DB, and the DB may
    /// have deleted its trees.
    ///
    /// A DB without a LIB state never moved its base: the chain starts from
    /// genesis, after clearing what the DB holds.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoLibState`] if the DB has no LIB state while
    /// `recovery_state` starts above genesis: the trees of its LIB are gone.
    fn cryptarchia_from_store(
        recovery_state: &CryptarchiaConsensusState,
        nullifier_store: &DynKvStore,
        starting_state: &StartingState,
        bootstrap_config: &BootstrapConfig,
        era_schedule: Arc<EraScheduledConfig>,
        (clock, timing): (Slot, &EraTimingSchedule),
    ) -> Result<Cryptarchia, Error> {
        let genesis_id = recovery_state.genesis_id;
        let engine_state = |from_checkpoint| {
            choose_engine_state(&Start {
                force_bootstrap: bootstrap_config.force_bootstrap,
                record: recovery_state.last_engine_state.as_ref(),
                from_checkpoint,
                tip_slot: recovery_state.tip_era.slot,
                clock,
                offline_limit: bootstrap_config.offline_grace_period.grace_period,
                eras: &era_schedule,
                timing,
            })
        };
        if let Some(restored) =
            lb_ledger::Ledger::restore(nullifier_store, Arc::clone(&era_schedule))?
        {
            let (state, switched_to_online_at) = engine_state(restored.ledger.base() != genesis_id);
            return Ok(Cryptarchia {
                switched_to_online_at,
                ..Cryptarchia::from_restored(restored, genesis_id, state)
            });
        }
        if recovery_state.lib != genesis_id {
            return Err(Error::NoLibState(recovery_state.lib));
        }
        NullifierStorage::clear(nullifier_store).map_err(LedgerError::from)?;
        let StartingState::Genesis { genesis_block } = starting_state;
        let (genesis_state, _events) = LedgerState::from_genesis_tx(
            genesis_block.genesis_tx().clone(),
            era_schedule.genesis().parameters,
        )?;
        let genesis_state = genesis_state
            .with_nullifier_store(nullifier_store)
            .map_err(LedgerError::from)?;
        let (state, switched_to_online_at) = engine_state(false);
        Ok(Cryptarchia {
            switched_to_online_at,
            ..Cryptarchia::from_genesis(genesis_id, genesis_state, era_schedule, state)?
        })
    }
}
