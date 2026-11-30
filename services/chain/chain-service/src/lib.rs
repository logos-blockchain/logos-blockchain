pub mod api;
mod bootstrap;
mod experiment_ibd;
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
    collections::{BTreeMap, HashMap},
    fmt::Display,
    num::NonZeroU64,
    pin::Pin,
    sync::Arc,
};

use educe::Educe;
use futures::{Stream, StreamExt as _, TryStreamExt as _};
use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_chain_broadcast_service::BlockBroadcastService;
use lb_core::{
    block::{HeaderError, TxInBlock, UncleHeaders, genesis::GenesisBlock},
    era::ForkDigest,
    events::Events,
    header::{Header, HeaderId},
    mantle::{
        TxHash,
        ledger::verification_mode::StandardMode,
        traits::{PreverifiedMantleTransaction, SignedMantleTx, StorageSize},
        transactions::states::Preverified,
    },
    proofs::leader_proof::LeaderProof as _,
    sdp::{Declaration, DeclarationId},
};
use lb_cryptarchia_engine::{Branch, EraSchedule, PrunedBlocks, ReorgedBlocks, UncleSlots};
pub use lb_cryptarchia_engine::{Epoch, Slot, State};
use lb_key_management_system_keys::keys::{Ed25519Signature, ZkPublicKey};
pub use lb_ledger::EpochState;
use lb_ledger::{
    LedgerState, config::EraScheduledConfig, mantle::sdp::rewards::blend::RewardEstimate,
};
use lb_log_targets::chain;
use lb_network_service::message::ChainSyncEvent;
use lb_services_utils::{
    overwatch::{RecoveryData, recovery::StorageRecoverySettings},
    wait_until_services_are_ready,
};
use lb_storage_service::{StorageService, api::StorageApi};
use lb_time_service::TimeService;
use overwatch::{
    DynError, OpaqueServiceResourcesHandle,
    services::{
        AsServiceId, ServiceCore, ServiceData,
        state::{NoOperator, NoState},
    },
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_with::serde_as;
use thiserror::Error;
use tokio::sync::{broadcast, oneshot, watch};
use tracing::{Level, debug, error, info, span, trace, warn};
use tracing_futures::Instrument as _;

pub use crate::{
    bootstrap::config::{BootstrapConfig, OfflineGracePeriodConfig},
    service::phases::PhaseTag,
    states::{LibCheckpoint, TipEra, saved_tip_era},
    sync::config::{BlockProviderConfig, SyncConfig},
    uncle::UncleError,
    verified::{BlockWithVerifiedHeader, VerifiedBlockHeader},
};
use crate::{
    bootstrap::state::choose_engine_state,
    notifier::ChainOnlineNotifier,
    relays::CryptarchiaConsensusRelays,
    service::{
        Service, delete_stale_blocks_from_storage, load_block_ids_from_storage, process_block,
    },
    states::{RecoveryProgress, RecoveryRecorder},
    sync::block_provider::BlockProvider,
};

// Limit the number of blocks returned by GetHeaders
const SERVICE_ID: &str = "Chain";

pub(crate) const LOG_TARGET: &str = chain::service::ROOT;

#[derive(Debug, Error)]
pub enum Error {
    #[error("Invalid block header: {0}")]
    InvalidHeader(HeaderError),
    #[error("Invalid header signature")]
    InvalidSignature,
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
    Ledger(#[from] lb_ledger::LedgerError<HeaderId>),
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
    #[error("Awaiting genesis time")]
    AwaitingGenesisTime,
    #[error("Invalid uncle {uncle}: {reason}")]
    InvalidUncle { uncle: HeaderId, reason: UncleError },
    #[error("Block carries {count} uncles, more than the {max} its era allows")]
    TooManyUncles { count: usize, max: u8 },
    #[error("Batch deferred proof verification error: {0}")]
    BatchDeferredProofVerification(#[from] lb_core::mantle::batch::Error),
}

struct InitializedCryptarchia {
    cryptarchia: Cryptarchia,
    pruned_blocks: PrunedBlocks<HeaderId>,
    fell_back_to_lib: bool,
}

struct RecoveryBlocks<Tx> {
    blocks: Vec<BlockWithVerifiedHeader<Tx>>,
    fell_back_to_lib: bool,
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
    GetLedgerState {
        block_id: HeaderId,
        reply_channel: oneshot::Sender<Option<LedgerState>>,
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
    /// Returns one declaration from the finalized registry (the LIB state).
    GetFinalizedSdpDeclaration {
        declaration_id: DeclarationId,
        reply_channel: oneshot::Sender<Option<Declaration>>,
    },
    /// Returns every declaration for one service from the finalized registry.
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
        uncle_headers: Box<UncleHeaders>,
        signature: Box<Ed25519Signature>,
        reply_channel: oneshot::Sender<Result<VerifiedBlockHeader, Error>>,
    },
    /// Selects uncles for a new block extending `parent` at `slot`.
    SelectUncles {
        parent: HeaderId,
        slot: Slot,
        reply_channel: oneshot::Sender<UncleHeaders>,
    },
    /// Subscribe to be notified when the chain becomes online mode.
    /// Since chain never goes back after entering online,
    /// the notification is delivered at most once.
    /// Late subscribers are notified immediately.
    SubscribeChainOnline {
        sender: oneshot::Sender<watch::Receiver<bool>>,
    },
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
    /// The declaration's `zk_id`. Rewards are minted to it.
    pub zk_id: ZkPublicKey,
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
}

pub(crate) struct TryApplyBlockOutcome {
    pub(crate) pruned_blocks: PrunedBlocks<HeaderId>,
    pub(crate) reorged_blocks: ReorgedBlocks<HeaderId>,
    pub(crate) newly_canonical_blocks: Vec<HeaderId>,
    pub(crate) events: Events,
}

impl Cryptarchia {
    /// Creates the chain with the genesis block as its only block.
    #[must_use]
    pub fn from_genesis(
        genesis_id: HeaderId,
        genesis_ledger_state: LedgerState,
        era_schedule: Arc<EraScheduledConfig>,
        state: State,
    ) -> Self {
        Self::from_lib(
            genesis_id,
            genesis_id,
            genesis_ledger_state,
            genesis_id,
            era_schedule,
            state,
            Slot::genesis(),
            0,
            UncleSlots::default(),
        )
    }

    /// Initialize a new [`Cryptarchia`] instance.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "TODO: define Lib struct to reduce args"
    )]
    pub fn from_lib(
        lib_id: HeaderId,
        lib_parent: HeaderId,
        lib_ledger_state: LedgerState,
        genesis_id: HeaderId,
        era_schedule: Arc<EraScheduledConfig>,
        state: State,
        lib_slot: Slot,
        lib_length: u64,
        lib_uncle_slots: UncleSlots,
    ) -> Self {
        Self {
            consensus: <lb_cryptarchia_engine::Cryptarchia<_>>::from_lib(
                lib_id,
                lib_parent,
                Arc::new(era_schedule.map(|era| era.parameters.consensus_config.clone())),
                state,
                lib_slot,
                lib_length,
                lib_uncle_slots,
            ),
            ledger: <lb_ledger::Ledger<_>>::new(lib_id, lib_ledger_state, era_schedule),
            genesis_id,
        }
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
        self.prune_ledger_states(outcome.pruned_blocks.all());
        Ok((
            outcome.pruned_blocks,
            outcome.reorged_blocks,
            outcome.events,
        ))
    }

    /// Verifies a block header against the block tree at `current_slot`.
    ///
    /// Returns [`Error::AlreadyApplied`] without verifying it, if the block is
    /// already applied.
    pub fn verify_header(
        &self,
        header: Header,
        uncle_headers: UncleHeaders,
        signature: Ed25519Signature,
        current_slot: Slot,
    ) -> Result<VerifiedBlockHeader, Error> {
        let id = header.id();
        if self.ledger.state(&id).is_some() {
            return Err(Error::AlreadyApplied(id));
        }

        VerifiedBlockHeader::new(header, uncle_headers, signature, self, current_slot)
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
        Tx: StorageSize + lb_core::mantle::traits::Hashable<Hash = TxHash>,
    {
        let header = self.verify_header(
            block.header().clone(),
            block.uncle_headers().clone(),
            *block.signature(),
            current_slot,
        )?;
        let transactions =
            lb_core::block::BlockTransactions::try_new(block.into_transactions(), u16::MAX)
                .map_err(|err| Error::InvalidBlock(err.to_string()))?;
        BlockWithVerifiedHeader::new(header, transactions)
            .map_err(|err| Error::InvalidBlock(err.to_string()))
    }

    /// Apply a block while retaining pruned ledger states until the caller has
    /// observed any canonical transition represented by the result.
    pub(crate) fn try_apply_block_with_state_retention<Tx>(
        &mut self,
        block: &BlockWithVerifiedHeader<Tx>,
    ) -> Result<TryApplyBlockOutcome, Error>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
    {
        self.try_apply_block_inner(block, false)
            .map(|(outcome, _)| outcome)
    }

    /// EXPERIMENT (pipelined IBD): applies `block` like
    /// [`Self::try_apply_block_with_state_retention`], but WITHOUT verifying
    /// its deferred transaction proofs, which are returned instead. Only for a
    /// pending view whose blocks are verified later.
    pub(crate) fn experimental_try_apply_block_deferring_proofs<Tx>(
        &mut self,
        block: &BlockWithVerifiedHeader<Tx>,
    ) -> Result<(TryApplyBlockOutcome, lb_core::mantle::batch::DeferredProofs), Error>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
    {
        self.try_apply_block_inner(block, true)
            .map(|(outcome, proofs)| (outcome, proofs.expect("deferred proofs are returned")))
    }

    fn try_apply_block_inner<Tx>(
        &mut self,
        block: &BlockWithVerifiedHeader<Tx>,
        defer_proofs: bool,
    ) -> Result<
        (
            TryApplyBlockOutcome,
            Option<lb_core::mantle::batch::DeferredProofs>,
        ),
        Error,
    >
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
    {
        let header = block.header();
        let id = header.id();
        let parent = header.parent();
        let slot = header.slot();

        if self.ledger.state(&id).is_some() {
            return Err(Error::AlreadyApplied(id));
        }

        let block_uncle_headers_slots = block.uncle_headers().slots();
        let leader_proof = header.leader_proof();

        // Apply the block to the ledger, and batch-verify ZK proofs.
        // This ledger update is not finalized yet, and will be committed only
        // after checking if the block is accepted by the consensus
        // engine.
        let update = self
            .ledger
            .prepare_update(
                id,
                parent,
                slot,
                &leader_proof.entropy(),
                *leader_proof.voucher_cm(),
                &block_uncle_headers_slots,
                block.transactions_iter().cloned(),
            )
            .map_err(|err| match err {
                lb_ledger::LedgerError::ParentNotFound(parent) => Error::ParentMissing {
                    parent,
                    info: Box::new(self.info()),
                },
                err => Error::Ledger(err),
            })?;
        let (update, deferred) = if defer_proofs {
            let (update, proofs) = update.experimental_into_unverified_parts();
            (update, Some(proofs))
        } else {
            (update.verify_batch_proofs()?, None)
        };

        let outcome = self
            .consensus
            .receive_block_with_canonical_change(id, parent, slot, block_uncle_headers_slots)
            .map_err(|err| match err {
                lb_cryptarchia_engine::Error::ParentMissing(parent) => Error::ParentMissing {
                    parent,
                    info: Box::new(self.info()),
                },
                err => Error::Consensus(err),
            })?;

        let events = self.ledger.commit_update(update);

        metrics::emit_consensus_metrics(&self.consensus, &self.ledger);
        metrics::emit_block_imported_metric();
        Ok((
            TryApplyBlockOutcome {
                pruned_blocks: outcome.pruned_blocks,
                reorged_blocks: outcome.reorged_blocks,
                newly_canonical_blocks: outcome.newly_canonical_blocks,
                events,
            },
            deferred,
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

        Ok(EpochStateQueryResult {
            requested_slot: slot,
            requested_epoch,
            epoch_state,
            source_tip_id: tip.id(),
            source_tip_slot: tip.slot(),
            source_tip_height: tip.length(),
            source_lib_id: lib.id(),
            source_lib_slot: lib.slot(),
        })
    }

    /// Remove the ledger states associated with blocks that have been pruned by
    /// the [`lb_cryptarchia_engine::Cryptarchia`].
    ///
    /// Details on which blocks are pruned can be found in the
    /// [`lb_cryptarchia_engine::Cryptarchia::receive_block`].
    pub(crate) fn prune_ledger_states<'a>(
        &'a mut self,
        blocks: impl Iterator<Item = &'a HeaderId>,
    ) {
        let mut pruned_states_count = 0usize;
        for block in blocks {
            if self.ledger.prune_state_at(block) {
                pruned_states_count = pruned_states_count.saturating_add(1);
            } else {
                error!(
                   target: LOG_TARGET,
                    "Failed to prune ledger state for block {:?} which should exist.",
                    block
                );
            }
        }
        log_pruned_ledger_states(pruned_states_count);
    }

    fn online(self) -> (Self, PrunedBlocks<HeaderId>) {
        let (consensus, pruned_blocks) = self.consensus.online();
        let mut cryptarchia = Self {
            ledger: self.ledger,
            consensus,
            genesis_id: self.genesis_id,
        };

        // Prune the ledger states of all the pruned blocks.
        cryptarchia.prune_ledger_states(pruned_blocks.all());

        (cryptarchia, pruned_blocks)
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

/// Default number of finalized blocks between full ledger checkpoints.
pub const DEFAULT_CHECKPOINT_INTERVAL_BLOCKS: NonZeroU64 = NonZeroU64::new(120).unwrap();

#[derive(Debug, Clone)]
pub struct CryptarchiaSettings {
    pub era_schedule: Arc<EraSchedule<(lb_ledger::Config, ForkDigest)>>,
    pub starting_state: StartingState,
    pub bootstrap: BootstrapConfig,
    pub sync: SyncConfig,
    pub checkpoint_interval_blocks: NonZeroU64,
    pub recovery_data: RecoveryData,
}

impl StorageRecoverySettings for CryptarchiaSettings {
    const RECOVERY_KEY_SUFFIX: &'static [u8] = b"cryptarchia";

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
pub struct CryptarchiaConsensus<Tx, TimeBackend, RuntimeServiceId>
where
    Tx: PreverifiedMantleTransaction + Clone + Eq + Debug,
    TimeBackend: lb_time_service::backends::TimeBackend,
{
    service_resources_handle: OpaqueServiceResourcesHandle<Self, RuntimeServiceId>,
    new_block_subscription_sender: broadcast::Sender<ProcessedBlockEvent>,
    lib_subscription_sender: broadcast::Sender<LibUpdate>,
}

impl<Tx, TimeBackend, RuntimeServiceId> ServiceData
    for CryptarchiaConsensus<Tx, TimeBackend, RuntimeServiceId>
where
    Tx: PreverifiedMantleTransaction + Clone + Eq + Debug,
    TimeBackend: lb_time_service::backends::TimeBackend,
{
    type Settings = CryptarchiaSettings;
    type State = NoState<Self::Settings>;
    // The chain commits recovery records atomically with chain data.
    type StateOperator = NoOperator<Self::State>;
    type Message = ConsensusMsg<Tx>;
}

#[async_trait::async_trait]
impl<Tx, TimeBackend, RuntimeServiceId> ServiceCore<RuntimeServiceId>
    for CryptarchiaConsensus<Tx, TimeBackend, RuntimeServiceId>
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
        + BinaryDecode<Context = lb_core::mantle::transactions::TxDecodeContext>
        + Send
        + Sync
        + Unpin
        + 'static,
    TimeBackend: lb_time_service::backends::TimeBackend,
    TimeBackend::Settings: Clone + Send + Sync + 'static,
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
        _initial_state: Self::State,
    ) -> Result<Self, DynError> {
        let (new_block_subscription_sender, _) = broadcast::channel(16);
        let (lib_subscription_sender, _) = broadcast::channel(16);

        Ok(Self {
            service_resources_handle,
            new_block_subscription_sender,
            lib_subscription_sender,
        })
    }

    async fn run(self) -> Result<(), DynError> {
        let relays: CryptarchiaConsensusRelays<Tx> =
            CryptarchiaConsensusRelays::from_service_resources_handle::<
                TimeBackend,
                RuntimeServiceId,
            >(&self.service_resources_handle)
            .await;

        let settings = self
            .service_resources_handle
            .settings_handle
            .notifier()
            .get_updated_settings();
        let (checkpoint, progress) = Self::load_recovery(&settings);

        let CryptarchiaSettings {
            era_schedule,
            bootstrap: bootstrap_config,
            starting_state,
            sync: sync_config,
            checkpoint_interval_blocks,
            ..
        } = settings;

        wait_until_services_are_ready!(
            &self.service_resources_handle.overwatch_handle,
            None,
            BlockBroadcastService<_>,
            StorageService<_>,
            TimeService<_, _>
        )
        .await?;

        let (current_slot, slot_timer) = Self::get_slot_timer(&relays).await?;
        let fork_digests = Arc::new(era_schedule.map(|era| era.parameters.1));

        let InitializedCryptarchia {
            cryptarchia,
            pruned_blocks,
            fell_back_to_lib,
        } = Self::initialize_cryptarchia(
            &checkpoint,
            &progress,
            &bootstrap_config,
            Arc::new(era_schedule.map(|era| era.parameters.0.clone())),
            &relays,
            &self.new_block_subscription_sender,
            &self.lib_subscription_sender,
        )
        .await
        .expect("The chain can't be recovered from storage. Remove the chain data, and sync from genesis");

        // These are blocks that have been pruned by the cryptarchia engine but
        // have not yet been deleted from the storage layer.
        let storage_blocks_to_remove = delete_stale_blocks_from_storage(
            pruned_blocks.stale_blocks().copied(),
            &progress.storage_blocks_to_remove,
            relays.storage(),
        )
        .await;

        let sync_blocks_provider: BlockProvider<_> =
            BlockProvider::new(relays.storage().clone(), sync_config.block_provider);

        // Start the timer for periodic state recording for offline grace period
        let state_recording_timer = tokio::time::interval(
            bootstrap_config
                .offline_grace_period
                .state_recording_interval,
        );

        let chain_online_notifier = ChainOnlineNotifier::new(*cryptarchia.state());

        let recovery_recorder =
            RecoveryRecorder::new(&checkpoint, fork_digests, checkpoint_interval_blocks);
        drop(checkpoint);

        let Self {
            service_resources_handle,
            new_block_subscription_sender,
            lib_subscription_sender,
        } = self;
        let mut service = Service::new(
            starting_state,
            cryptarchia,
            service_resources_handle.inbound_relay,
            recovery_recorder,
            new_block_subscription_sender,
            lib_subscription_sender,
            chain_online_notifier,
            current_slot,
            storage_blocks_to_remove,
            relays,
            sync_blocks_provider,
            slot_timer,
            state_recording_timer,
            bootstrap_config.prolonged_bootstrap_period,
        );

        if fell_back_to_lib {
            service.record_recovery_state().await;
        }

        // The service can handle requests while IBD and PBP are in progress.
        service_resources_handle.status_updater.notify_ready();
        info!(
            target: LOG_TARGET,
            "Service '{}' is ready.",
            <RuntimeServiceId as AsServiceId<Self>>::SERVICE_ID
        );

        service::phases::run_phases(service)
            .instrument(span!(target: LOG_TARGET, Level::TRACE, SERVICE_ID))
            .await?;

        Ok(())
    }
}

impl<Tx, TimeBackend, RuntimeServiceId> CryptarchiaConsensus<Tx, TimeBackend, RuntimeServiceId>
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
        + BinaryDecode<Context = lb_core::mantle::transactions::TxDecodeContext>
        + Send
        + Sync
        + Unpin
        + 'static,
    TimeBackend: lb_time_service::backends::TimeBackend,
    RuntimeServiceId: Display + AsServiceId<Self> + 'static,
{
    fn load_recovery(settings: &CryptarchiaSettings) -> (LibCheckpoint, RecoveryProgress) {
        let checkpoint = LibCheckpoint::load(settings).unwrap_or_else(|error| {
            panic!(
                "The saved chain checkpoint cannot be read ({error}). Remove the node's state and sync again."
            )
        });

        let progress = RecoveryProgress::load(&checkpoint, &settings.recovery_data)
            .unwrap_or_else(|error| {
                panic!(
                    "The saved chain recovery progress cannot be read ({error}). Remove the node's state and sync again."
                )
            });

        (checkpoint, progress)
    }

    /// Get current slot and slot timer from time service.
    async fn get_slot_timer(
        relays: &CryptarchiaConsensusRelays<Tx>,
    ) -> Result<(Slot, lb_time_service::EpochSlotTickStream), DynError> {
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
        // so we don't need to call CurrentSlot API separately.
        let current_slot = {
            let (sender, receiver) = oneshot::channel();
            relays
                .time_relay()
                .send(lb_time_service::TimeServiceMessage::CurrentSlot { sender })
                .await
                .expect("Request current slot from time service should succeed");
            receiver.await?.slot
        };

        Ok((current_slot, slot_timer))
    }

    async fn load_recovery_blocks_from_storage(
        tip: HeaderId,
        lib: HeaderId,
        storage: StorageApi<Tx>,
    ) -> Result<Vec<BlockWithVerifiedHeader<Tx>>, Error> {
        let ids = load_block_ids_from_storage(tip, lib, storage.clone())
            .try_collect::<Vec<_>>()
            .await?;

        let mut blocks = Vec::new();
        // `load_block_ids_from_storage` walks from tip back to LIB and includes
        // LIB. Replay recovery blocks in LIB->tip order, skipping LIB
        // because Cryptarchia is already initialized from it.
        for id in ids.into_iter().rev().skip(1) {
            let block = BlockWithVerifiedHeader::load_stored(&storage, &id)
                .await
                .ok_or(Error::HeaderIdNotFound(id))?;
            blocks.push(block);
        }

        Ok(blocks)
    }

    async fn load_recovery_blocks_or_fall_back_to_lib(
        tip: HeaderId,
        lib: HeaderId,
        storage: StorageApi<Tx>,
    ) -> RecoveryBlocks<Tx> {
        if tip == lib {
            // Cryptarchia already starts from LIB, so there is no branch to
            // replay.
            return RecoveryBlocks {
                blocks: Vec::new(),
                fell_back_to_lib: false,
            };
        }

        match Self::load_recovery_blocks_from_storage(tip, lib, storage).await {
            Ok(blocks) => RecoveryBlocks {
                blocks,
                fell_back_to_lib: false,
            },
            // TODO: Check if it's safe to remove this. We shouldn't fall back to LIB
            // since uncle validations would fail without enough ancestor blocks.
            Err(error @ (Error::ParentIdNotFound(_) | Error::HeaderIdNotFound(_))) => {
                warn!(
                    target: LOG_TARGET, ?tip, ?lib, ?error,
                    "could not reconstruct recovered tip branch from storage; falling back to recovered LIB",
                );

                RecoveryBlocks {
                    blocks: Vec::new(),
                    fell_back_to_lib: true,
                }
            }
            Err(error) => {
                panic!(
                    "failed to load recovery blocks from storage during initialization: {error:?}"
                );
            }
        }
    }

    /// Initialize cryptarchia
    /// It initialize cryptarchia from the LIB (initially genesis) +
    /// (optionally) known blocks which were received before the service
    /// restarted.
    ///
    /// # Arguments
    ///
    /// * `bootstrap_config` - The bootstrap configuration.
    /// * `era_schedule` - The ledger configuration for each era.
    /// * `relays` - The relays object containing all the necessary relays for
    ///   the consensus.
    ///
    /// # Errors
    ///
    /// Returns an error if the parent of a non-genesis LIB is not found in
    /// storage.
    ///
    /// Returns an error if any stored block fails to be replayed, without
    /// continuing with a partially recovered chain. Otherwise, the remaining
    /// blocks are downloaded from peers, and their uncles can't be verified if
    /// the parent of an uncle is older than LIB.
    #[expect(
        clippy::cognitive_complexity,
        reason = "TODO: address this in a dedicated refactor"
    )]
    async fn initialize_cryptarchia(
        checkpoint: &LibCheckpoint,
        progress: &RecoveryProgress,
        bootstrap_config: &BootstrapConfig,
        era_schedule: Arc<EraScheduledConfig>,
        relays: &CryptarchiaConsensusRelays<Tx>,
        new_block_subscription_sender: &broadcast::Sender<ProcessedBlockEvent>,
        lib_subscription_sender: &broadcast::Sender<LibUpdate>,
    ) -> Result<InitializedCryptarchia, Error> {
        info!(
            target: LOG_TARGET, tip = ?progress.tip, lib = ?progress.lib, lib_height = progress.lib_height, checkpoint_lib = ?checkpoint.lib, genesis = ?checkpoint.genesis_id,
            "recovering Cryptarchia",
        );

        let lib_id = progress.lib;
        let state = choose_engine_state(
            lib_id,
            checkpoint.genesis_id,
            bootstrap_config,
            progress.last_engine_state.as_ref(),
        );

        let mut cryptarchia =
            Self::cryptarchia_from_recovered_lib(checkpoint, era_schedule, state, relays.storage())
                .await?;

        Self::restore_latest_lib(&mut cryptarchia, progress, state, relays.storage()).await?;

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

        // Phase 1: Collect and load blocks in (LIB, tip].
        info!(
            target: LOG_TARGET, lib = ?lib_id, tip = ?progress.tip,
            "loading stored blocks for chain recovery",
        );
        let RecoveryBlocks {
            blocks,
            fell_back_to_lib,
        } = Self::load_recovery_blocks_or_fall_back_to_lib(
            progress.tip,
            lib_id,
            relays.storage().clone(),
        )
        .await;
        info!(
            target: LOG_TARGET,
            "found {} stored blocks to replay during chain recovery",
            blocks.len()
        );

        // EXPERIMENT (pipelined IBD): replay in the mode of
        // `LB_EXPERIMENT_IBD`, print a summary and exit. Unset: the
        // normal replay below.
        let mut blocks = blocks;
        if let Some(max) = experiment_ibd::max_blocks() {
            blocks.truncate(max);
        }
        if let Some(mode) = experiment_ibd::Mode::from_env() {
            let result = experiment_ibd::replay(
                mode,
                &mut cryptarchia,
                blocks,
                relays,
                new_block_subscription_sender,
                lib_subscription_sender,
            )
            .await;
            if let Err(error) = &result {
                error!(target: LOG_TARGET, ?error, "EXPERIMENT replay failed");
            }
            std::process::exit(i32::from(result.is_err()));
        }

        // Phase 2: Apply each block in lib->tip order.
        let mut pruned_blocks = PrunedBlocks::new();
        let n_blocks = blocks.len();
        for (i, block) in blocks.into_iter().enumerate() {
            let block_id = block.header().id();
            let outcome = process_block(
                &mut cryptarchia,
                block,
                relays,
                new_block_subscription_sender,
                lib_subscription_sender,
                None,
            )
            .await
            .inspect_err(|error| {
                error!(target: LOG_TARGET, ?block_id, ?error, "failed to replay the stored block ({}/{n_blocks})", i + 1);
            })?;
            debug!(target: LOG_TARGET, "{}/{} blocks applied during initialization", i + 1, n_blocks);
            pruned_blocks.extend(&outcome.pruned_blocks);
        }

        info!(
            target: LOG_TARGET, tip_height = cryptarchia.consensus.tip_branch().length(), lib_height = cryptarchia.consensus.lib_branch().length(),
            "{n_blocks} blocks replayed. Chain recovery finished",
        );

        Ok(InitializedCryptarchia {
            cryptarchia,
            pruned_blocks,
            fell_back_to_lib,
        })
    }

    /// Replay the finalized prefix directly into the ledger. The startup
    /// engine's fork-choice floor is the saved LIB, even in bootstrap mode.
    async fn restore_latest_lib(
        cryptarchia: &mut Cryptarchia,
        progress: &RecoveryProgress,
        state: State,
        storage: &StorageApi<Tx>,
    ) -> Result<(), Error> {
        let checkpoint_lib = cryptarchia.lib();
        let checkpoint_branch = cryptarchia.lib_branch();
        let expected_blocks = progress
            .lib_height
            .checked_sub(checkpoint_branch.length())
            .and_then(|count| usize::try_from(count).ok())
            .ok_or_else(|| Error::Storage("Recovered LIB height precedes the checkpoint".into()))?;

        if expected_blocks == 0 && progress.lib == checkpoint_lib {
            return Ok(());
        }

        let ids = load_block_ids_from_storage(progress.lib, checkpoint_lib, storage.clone())
            .take(expected_blocks.saturating_add(1))
            .try_collect::<Vec<_>>()
            .await?;

        if ids.last() != Some(&checkpoint_lib) || ids.len() != expected_blocks.saturating_add(1) {
            return Err(Error::Storage(
                "Recovered LIB ancestry does not match the checkpoint".into(),
            ));
        }

        let mut parent = checkpoint_lib;
        let mut slot = checkpoint_branch.slot();
        for id in ids.into_iter().rev().skip(1) {
            let block = storage
                .try_get_block(&id)
                .await
                .map_err(|error| {
                    Error::Storage(format!("Failed to load finalized block {id}: {error}"))
                })?
                .ok_or(Error::HeaderIdNotFound(id))?;

            let header = block.header();
            if header.id() != id || header.parent() != parent || header.slot() <= slot {
                return Err(Error::InvalidBlock(format!(
                    "Unexpected header for finalized block {id}"
                )));
            }

            slot = header.slot();
            let leader_proof = header.leader_proof();
            let uncle_slots = block.uncle_headers().slots();
            let update = cryptarchia
                .ledger
                .prepare_update(
                    id,
                    parent,
                    slot,
                    &leader_proof.entropy(),
                    *leader_proof.voucher_cm(),
                    &uncle_slots,
                    block.transactions_iter().cloned(),
                )?
                .verify_batch_proofs()?;

            cryptarchia.ledger.commit_update(update);
            cryptarchia.ledger.prune_state_at(&parent);

            if id == progress.lib {
                cryptarchia.consensus = lb_cryptarchia_engine::Cryptarchia::from_lib(
                    id,
                    parent,
                    Arc::new(cryptarchia.consensus.era_schedule().clone()),
                    state,
                    slot,
                    progress.lib_height,
                    uncle_slots,
                );
            }

            parent = id;
        }

        Ok(())
    }

    /// Creates [`Cryptarchia`] with the recovered LIB as its only block.
    ///
    /// A non-genesis LIB gets its parent from storage, so that header
    /// traversals can continue from storage past LIB.
    ///
    /// # Errors
    ///
    /// Returns an error if the parent of a non-genesis LIB is not found in
    /// storage.
    async fn cryptarchia_from_recovered_lib(
        recovery_state: &LibCheckpoint,
        era_schedule: Arc<EraScheduledConfig>,
        state: State,
        storage: &StorageApi<Tx>,
    ) -> Result<Cryptarchia, Error> {
        let lib_id = recovery_state.lib;
        let genesis_id = recovery_state.genesis_id;
        if lib_id == genesis_id {
            return Ok(Cryptarchia::from_genesis(
                genesis_id,
                recovery_state.lib_ledger_state.clone(),
                era_schedule,
                state,
            ));
        }

        let lib_parent = storage
            .get_block_parent(&lib_id)
            .await
            .ok_or(Error::ParentIdNotFound(lib_id))?;
        Ok(Cryptarchia::from_lib(
            lib_id,
            lib_parent,
            recovery_state.lib_ledger_state.clone(),
            genesis_id,
            era_schedule,
            state,
            recovery_state.lib_block_slot,
            recovery_state.lib_block_length,
            recovery_state.lib_block_uncle_slots.clone(),
        ))
    }
}
