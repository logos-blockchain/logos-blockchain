//! The chain service and its operations, shared by all [`crate::phases`].

pub mod phases;

use core::fmt::Debug;
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use futures::{
    Stream, StreamExt as _,
    future::join_all,
    stream::{self, FuturesUnordered},
};
use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_chain_broadcast_service::{BlockBroadcastMsg, BlockInfo};
use lb_core::{
    block::{Block, TxInBlock, UncleReference, Uncles, genesis::GenesisBlock},
    era::{ForkDigest, ForkFingerprint},
    header::{Header, HeaderId},
    mantle::{
        OpRef, TxHash,
        ledger::verification_mode::StandardMode,
        traits::{Hashable, MantleTx, PreverifiedMantleTransaction, SignedMantleTx, StorageSize},
        transactions::states::Preverified,
    },
    sdp::{Declaration, DeclarationId, ServiceType},
};
use lb_cryptarchia_engine::{Epoch, EraSchedule, PrunedBlocks, Slot, State};
use lb_cryptarchia_sync::{BlocksUnavailableReason, ProviderResponse, TipResponseFailureReason};
use lb_ledger::config::{config_for_slot, stake_distribution_snapshot};
use lb_log_targets::diagnostic::BLEND_REACHABILITY;
use lb_network_service::message::ChainSyncEvent;
use lb_storage_service::api::{StorageApi, decode_stored_block};
use lb_time::era::EraTimingSchedule;
use lb_time_service::{Clock, SlotTick};
use lb_utils::tokio::task::spawn_blocking;
use overwatch::{
    DynError,
    services::{relay::InboundRelay, state::StateUpdater},
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::{
    runtime::Handle,
    sync::{broadcast, mpsc, oneshot, watch},
};
use tracing::{debug, error, info, instrument, trace, warn};

use crate::{
    AppliedBlock, BlendDeclarationStatus, BlendRewards, BlendStatus, BlockWithVerifiedHeader,
    ChainServiceInfo, ConsensusMsg, Cryptarchia, CryptarchiaConsensusState, EpochStateQueryResult,
    Error, LOG_TARGET, LastRound, LibUpdate, LotteryWin, MissingUncle, MissingUncles,
    ProcessedBlockEvent, PrunedBlocksInfo, Query, TryApplyBlockOutcome,
    bootstrap::state::{BootstrapEntry, last_online, last_round_known_blocks, offline_longer_than},
    metrics,
    notifier::ChainOnlineNotifier,
    relays::{BroadcastRelay, CryptarchiaConsensusRelays},
    sync::block_provider::BlockProvider,
    verified::{BlockToApply, StatelessVerifiedBlockHeader, StoredBlock, VerifiedBlockHeader},
};

pub struct ProcessBlockOutcome<Tx> {
    pub pruned_blocks: PrunedBlocks<HeaderId>,
    pub reorged_block_ids: Vec<HeaderId>,
    pub reorged_txs: Vec<TxInBlock<Tx>>,
    pub newly_canonical_txs: HashMap<TxHash, Slot>,
}

/// Where the outcome of applying a block goes.
type ApplyBlockReply<Tx> = oneshot::Sender<Result<AppliedBlock<Tx>, Error>>;

/// Where the outcome of verifying a header goes.
type VerifyHeaderReply = oneshot::Sender<Result<VerifiedBlockHeader, Error>>;

/// A change to the chain. It is worked out on a copy of the chain, which
/// replaces the chain when the change is done, so changes go one at a time.
enum ChainJob<Tx> {
    ApplyBlock {
        block: Box<BlockWithVerifiedHeader<Tx>>,
        reply_channel: ApplyBlockReply<Tx>,
    },
    /// Verifies a header after rebuilding the ledger states it needs, which
    /// are kept only if the header is valid.
    VerifyHeader {
        header: Box<Header>,
        uncles: Box<Uncles>,
        reply_channel: VerifyHeaderReply,
    },
}

/// What became of a chain job off the service loop, for the loop to finish.
enum ChainJobOutcome<Tx> {
    ApplyBlock(BlockPreparation<Tx>),
    VerifyHeader {
        /// The chain with the rebuilt ledger states.
        candidate: Cryptarchia,
        result: Result<VerifiedBlockHeader, Error>,
        reply_channel: VerifyHeaderReply,
    },
}

/// What became of a block off the service loop, for the loop to finish.
struct BlockPreparation<Tx> {
    prepared: Result<PreparedBlock<Tx>, Error>,
    /// The stale blocks that are yet to be removed from storage.
    storage_blocks_to_remove: HashSet<HeaderId>,
    /// The immutable index entries that are yet to be stored.
    immutable_blocks_to_index: BTreeMap<Slot, HeaderId>,
    reply_channel: ApplyBlockReply<Tx>,
}

/// A block that passed verification on a copy of the chain, which holds the
/// block's changes until it's committed.
struct VerifiedBlock<Tx> {
    block: Block<Tx>,
    candidate: Cryptarchia,
    /// What applying the block changed, but for its events, which are in
    /// `encoded_events`.
    applied: TryApplyBlockOutcome,
    /// The block and its events, encoded as they are stored.
    encoded_block: Bytes,
    encoded_events: Bytes,
    /// The hashes of the block's transactions.
    tx_hashes: Vec<TxHash>,
}

/// A verified and stored block, with all it takes to commit it.
struct PreparedBlock<Tx> {
    candidate: Cryptarchia,
    block_id: HeaderId,
    block_slot: Slot,
    schedule_fingerprint: ForkFingerprint,
    tx_count: usize,
    /// Whether the block descends from the LIB it was admitted under. Only
    /// such a block is announced to the new-block subscribers: any other is in
    /// the tree only for Uncle Selection.
    descends_from_lib: bool,
    outcome: ProcessBlockOutcome<Tx>,
}

// Source tips normally leave this map when they pass the LIB. These small
// limits also protect the diagnostic path during a long LIB stall.
const MAX_QUERY_SOURCES_PER_TIP: usize = 8;
const MAX_QUERY_SOURCE_TIPS: usize = 64;

/// How many chain jobs wait for the one underway, and how many queries are
/// served off the loop at once, before the service stops taking messages. Its
/// senders then wait on the relay, as when it served each message in full.
const MAX_QUEUED_JOBS: usize = 16;
const MAX_PENDING_QUERIES: usize = 64;

/// Shared implementation for the live and the snapshot declaration queries.
/// The live queries read the tip's registry. The finalized queries read the
/// SDP snapshot the tip's chain holds for the epoch of the clock's slot: the
/// registry at the last block of epoch `n − 2`. The test fixture exercises
/// these same methods, so a query cannot bypass that selection.
trait SdpQuerySource {
    type Declaration: Clone;

    fn tip_state_id(&self) -> HeaderId;
    fn live_declarations_at(&self, state_id: HeaderId)
    -> HashMap<DeclarationId, Self::Declaration>;
    /// The declaration `id` in the snapshot that `state_id` holds for the
    /// epoch of `slot`.
    fn snapshot_declaration_at(
        &self,
        state_id: HeaderId,
        slot: Slot,
        id: &DeclarationId,
    ) -> Option<Self::Declaration>;
    /// The declarations of `service_type` in the snapshot that `state_id`
    /// holds for the epoch of `slot`.
    fn snapshot_declarations_at(
        &self,
        state_id: HeaderId,
        slot: Slot,
        service_type: ServiceType,
    ) -> Option<HashMap<DeclarationId, Self::Declaration>>;

    fn live_sdp_declarations(&self) -> HashMap<DeclarationId, Self::Declaration> {
        self.live_declarations_at(self.tip_state_id())
    }

    fn finalized_sdp_declaration(
        &self,
        slot: Slot,
        id: &DeclarationId,
    ) -> Option<Self::Declaration> {
        self.snapshot_declaration_at(self.tip_state_id(), slot, id)
    }

    fn finalized_sdp_declarations(
        &self,
        slot: Slot,
        service_type: ServiceType,
    ) -> Option<HashMap<DeclarationId, Self::Declaration>> {
        self.snapshot_declarations_at(self.tip_state_id(), slot, service_type)
    }
}

impl SdpQuerySource for Cryptarchia {
    type Declaration = Declaration;

    fn tip_state_id(&self) -> HeaderId {
        self.tip()
    }

    fn live_declarations_at(
        &self,
        state_id: HeaderId,
    ) -> HashMap<DeclarationId, Self::Declaration> {
        self.ledger.state(&state_id).map_or_default(|ledger_state| {
            ledger_state
                .mantle_ledger()
                .sdp
                .declarations()
                .iter()
                .flat_map(|(_, declarations)| {
                    declarations
                        .iter()
                        .map(|(id, declaration)| (*id, declaration.clone()))
                })
                .collect()
        })
    }

    fn snapshot_declaration_at(
        &self,
        state_id: HeaderId,
        slot: Slot,
        id: &DeclarationId,
    ) -> Option<Self::Declaration> {
        self.snapshot_at(state_id, slot)?
            .get_declaration(id)
            .cloned()
    }

    fn snapshot_declarations_at(
        &self,
        state_id: HeaderId,
        slot: Slot,
        service_type: ServiceType,
    ) -> Option<HashMap<DeclarationId, Self::Declaration>> {
        let registry = self.snapshot_at(state_id, slot)?;
        let declarations = registry.get_declarations_by_service(service_type)?;
        Some(
            declarations
                .iter()
                .map(|(id, declaration)| (*id, declaration.clone()))
                .collect(),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EpochStateQuerySource {
    requested_epoch: Epoch,
    requested_slot: Slot,
    source_tip_slot: Slot,
    source_lib_id: HeaderId,
    source_lib_slot: Slot,
}

#[derive(Default)]
struct EpochStateQuerySourceTracker {
    sources_by_tip: HashMap<HeaderId, Vec<EpochStateQuerySource>>,
}

impl EpochStateQuerySourceTracker {
    fn record(&mut self, source_tip_id: HeaderId, source: EpochStateQuerySource) {
        let sources = self.sources_by_tip.entry(source_tip_id).or_default();
        if !sources.contains(&source) {
            sources.push(source);
            if sources.len() > MAX_QUERY_SOURCES_PER_TIP {
                sources.remove(0);
            }
        }
        self.enforce_tip_limit();
    }

    fn take_for_tip(&mut self, tip_id: &HeaderId) -> Option<Vec<EpochStateQuerySource>> {
        self.sources_by_tip.remove(tip_id)
    }

    fn retire_behind_lib(&mut self, lib_slot: Slot) {
        self.sources_by_tip.retain(|_, sources| {
            sources.retain(|source| source.source_tip_slot > lib_slot);
            !sources.is_empty()
        });
    }

    fn enforce_tip_limit(&mut self) {
        while self.sources_by_tip.len() > MAX_QUERY_SOURCE_TIPS {
            let oldest_source_tip = self
                .sources_by_tip
                .iter()
                .min_by_key(|(_, sources)| {
                    sources.iter().map(|source| source.source_tip_slot).max()
                })
                .map(|(source_tip_id, _)| *source_tip_id);
            let Some(oldest_source_tip) = oldest_source_tip else {
                break;
            };
            self.sources_by_tip.remove(&oldest_source_tip);
        }
    }
}

/// The chain service in the phase `P`.
pub struct Service<Phase, Tx> {
    phase: Phase,
    cryptarchia: Cryptarchia,
    inbound_relay: InboundRelay<ConsensusMsg<Tx>>,
    state_updater: StateUpdater<Option<CryptarchiaConsensusState>>,
    fork_digests: Arc<EraSchedule<ForkDigest>>,
    new_block_subscription_sender: broadcast::Sender<ProcessedBlockEvent>,
    lib_subscription_sender: broadcast::Sender<LibUpdate>,
    chain_online_notifier: ChainOnlineNotifier,
    current_slot: Slot,
    storage_blocks_to_remove: HashSet<HeaderId>,
    /// The immutable index entries a write failed to store, retried with the
    /// next block.
    immutable_blocks_to_index: BTreeMap<Slot, HeaderId>,
    relays: CryptarchiaConsensusRelays<Tx>,
    sync_blocks_provider: BlockProvider<Tx>,
    slot_timer: lb_time_service::EpochSlotTickStream,
    /// The slot timing of each era, to read the clock's slot.
    timing: EraTimingSchedule,
    /// The node's clock, which the time service corrects.
    clock: Clock,
    /// `T_offline`.
    offline_limit: Duration,
    /// What the skip of the Prolonged Bootstrap Period reads.
    bootstrap_entry: BootstrapEntry,
    prolonged_bootstrap_period: Duration,
    /// The last round that the switch to the Online rule waits for, if any.
    last_round: watch::Sender<Option<LastRound>>,
    epoch_state_query_sources: EpochStateQuerySourceTracker,
    genesis_block: Box<GenesisBlock>,
    /// The chain job underway, if any, which the service loop polls along with
    /// its other inputs.
    job_underway: Option<Pin<Box<dyn Future<Output = ChainJobOutcome<Tx>> + Send>>>,
    /// The chain jobs waiting for it.
    queued_jobs: VecDeque<ChainJob<Tx>>,
    /// The queries waiting on storage, which the service loop polls along with
    /// its other inputs.
    pending_queries: FuturesUnordered<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl<Phase, Tx> Service<Phase, Tx>
where
    Phase: phases::Phase,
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
{
    /// Move to the `NextPhase`, carrying all the shared ingredients over.
    fn with_phase<NextPhase>(self, phase: NextPhase) -> Service<NextPhase, Tx> {
        Service {
            phase,
            cryptarchia: self.cryptarchia,
            inbound_relay: self.inbound_relay,
            state_updater: self.state_updater,
            fork_digests: self.fork_digests,
            new_block_subscription_sender: self.new_block_subscription_sender,
            lib_subscription_sender: self.lib_subscription_sender,
            chain_online_notifier: self.chain_online_notifier,
            current_slot: self.current_slot,
            storage_blocks_to_remove: self.storage_blocks_to_remove,
            immutable_blocks_to_index: self.immutable_blocks_to_index,
            relays: self.relays,
            sync_blocks_provider: self.sync_blocks_provider,
            slot_timer: self.slot_timer,
            timing: self.timing,
            clock: self.clock,
            offline_limit: self.offline_limit,
            bootstrap_entry: self.bootstrap_entry,
            prolonged_bootstrap_period: self.prolonged_bootstrap_period,
            last_round: self.last_round,
            epoch_state_query_sources: self.epoch_state_query_sources,
            genesis_block: self.genesis_block,
            job_underway: self.job_underway,
            queued_jobs: self.queued_jobs,
            pending_queries: self.pending_queries,
        }
    }

    /// Moves the clock to the slot of the node's clock, or to the slot of
    /// `tick` if that is later. A tick after a suspension can carry a slot
    /// that the clock has passed.
    fn follow_clock(&mut self, tick: &SlotTick) {
        self.current_slot = self
            .timing
            .slot_at(self.clock.now())
            .map_or(tick.slot, |slot| slot.max(tick.slot));
    }

    /// Whether the node under the Online rule has been offline for longer than
    /// `T_offline` at the clock's slot.
    fn offline_too_long(&self) -> bool {
        !self.cryptarchia.is_bootstrapping()
            && offline_longer_than(
                &self.timing,
                last_online(
                    self.cryptarchia.tip_branch().slot(),
                    self.cryptarchia.switched_to_online_at,
                ),
                self.current_slot,
                self.offline_limit,
            )
    }

    /// Whether the service takes messages, or leaves them on the relay until
    /// its queues have room.
    fn takes_messages(&self) -> bool {
        self.queued_jobs.len() < MAX_QUEUED_JOBS && self.pending_queries.len() < MAX_PENDING_QUERIES
    }

    /// Apply a block whose header is verified to the chain, once the blocks
    /// ahead of it are through, and reply with the result.
    ///
    /// A block's verification and storage round trips are polled along with
    /// the service loop's other inputs, so it goes on serving queries and slot
    /// ticks meanwhile, and the verification, which checks the block's proofs
    /// and writes its nullifier trees to the store, runs on the blocking pool.
    /// They work on a copy of the chain that replaces it when the block is
    /// committed, so blocks go one at a time: of two prepared side by side, one
    /// would be lost.
    fn apply_block(
        &mut self,
        block: BlockWithVerifiedHeader<Tx>,
        reply_channel: ApplyBlockReply<Tx>,
    ) {
        self.queued_jobs.push_back(ChainJob::ApplyBlock {
            block: Box::new(block),
            reply_channel,
        });
        self.prepare_next_job();
    }

    fn prepare_next_job(&mut self) {
        if self.job_underway.is_some() {
            return;
        }
        let Some(job) = self.queued_jobs.pop_front() else {
            return;
        };
        let candidate = self.cryptarchia.clone();
        let storage = self.relays.storage().clone();
        self.job_underway = Some(match job {
            ChainJob::ApplyBlock {
                block,
                reply_channel,
            } => self.prepare_block_job(candidate, *block, storage, reply_channel),
            ChainJob::VerifyHeader {
                header,
                uncles,
                reply_channel,
            } => self.prepare_header_job(candidate, header, uncles, storage, reply_channel),
        });
    }

    /// Verifies `header` on `candidate`, rebuilding the ledger states it needs
    /// after the checks that need none.
    fn prepare_header_job(
        &self,
        mut candidate: Cryptarchia,
        header: Box<Header>,
        uncles: Box<Uncles>,
        storage: StorageApi<Tx>,
        reply_channel: VerifyHeaderReply,
    ) -> Pin<Box<dyn Future<Output = ChainJobOutcome<Tx>> + Send>> {
        let current_slot = self.current_slot;
        Box::pin(async move {
            let (candidate, result) =
                spawn_blocking("logos/chain/header-verification-blocking", move || {
                    let result = StatelessVerifiedBlockHeader::new(
                        *header,
                        *uncles,
                        &candidate,
                        current_slot,
                    )
                    .and_then(|header| {
                        restore_ledger_state(
                            &mut candidate,
                            header.header().parent(),
                            &storage,
                            &Handle::current(),
                        )?;
                        header.verify(&candidate)
                    });
                    (candidate, result)
                })
                .await
                .expect("Header verification should not fail");
            ChainJobOutcome::VerifyHeader {
                candidate,
                result,
                reply_channel,
            }
        })
    }

    fn prepare_block_job(
        &self,
        candidate: Cryptarchia,
        block: BlockWithVerifiedHeader<Tx>,
        storage: StorageApi<Tx>,
        reply_channel: ApplyBlockReply<Tx>,
    ) -> Pin<Box<dyn Future<Output = ChainJobOutcome<Tx>> + Send>> {
        let blocks_to_remove = self.storage_blocks_to_remove.clone();
        let index_to_retry = self.immutable_blocks_to_index.clone();
        Box::pin(async move {
            let prepared = prepare_block(candidate, block, &storage).await;
            // The commits that left these blocks stale are behind: nothing
            // served holds them anymore.
            let storage_blocks_to_remove =
                delete_stale_blocks_from_storage(core::iter::empty(), &blocks_to_remove, &storage)
                    .await;
            // The block stored its own immutable index with its data.
            let immutable_blocks_to_index =
                store_immutable_blocks_index(BTreeMap::new(), &index_to_retry, &storage).await;
            ChainJobOutcome::ApplyBlock(BlockPreparation {
                prepared,
                storage_blocks_to_remove,
                immutable_blocks_to_index,
                reply_channel,
            })
        })
    }

    /// Finish the chain job underway, and move on to the next.
    async fn finish_job(&mut self, outcome: ChainJobOutcome<Tx>) {
        self.commit_finished_job(outcome).await;
        self.prepare_next_job();
    }

    /// Finish the chain job underway, without moving on to the next.
    async fn commit_finished_job(&mut self, outcome: ChainJobOutcome<Tx>) {
        self.job_underway = None;
        match outcome {
            ChainJobOutcome::ApplyBlock(preparation) => self.finish_block(preparation).await,
            ChainJobOutcome::VerifyHeader {
                candidate,
                result,
                reply_channel,
            } => {
                if result.is_ok() {
                    self.cryptarchia = candidate;
                }
                reply_channel.send(result).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send header verification result through channel");
                });
            }
        }
    }

    /// Commit the block that has been prepared.
    async fn finish_block(&mut self, preparation: BlockPreparation<Tx>) {
        let BlockPreparation {
            prepared,
            storage_blocks_to_remove,
            immutable_blocks_to_index,
            reply_channel,
        } = preparation;
        self.storage_blocks_to_remove = storage_blocks_to_remove;
        self.immutable_blocks_to_index = immutable_blocks_to_index;
        self.commit_block_and_reply(prepared, reply_channel).await;
    }

    /// Commit a prepared block to the chain and reply with the result.
    async fn commit_block_and_reply(
        &mut self,
        prepared: Result<PreparedBlock<Tx>, Error>,
        reply_channel: ApplyBlockReply<Tx>,
    ) {
        match prepared {
            Ok(prepared) => {
                let outcome = self.commit_block_and_update_state(prepared).await;
                reply_channel
                    .send(Ok(AppliedBlock {
                        tip: self.cryptarchia.tip(),
                        newly_canonical_txs: outcome.newly_canonical_txs,
                        reorged_txs: outcome.reorged_txs,
                        lib_slot: self.cryptarchia.lib_branch().slot(),
                    }))
                    .unwrap_or_else(|_| {
                        error!(target: LOG_TARGET, "Could not send process block result through channel");
                    });
            }
            Err(e) => {
                log_process_block_error(&e);
                // Drop ledger states that the preceding VerifyHeader rebuilt.
                if self.cryptarchia.is_bootstrapping() {
                    self.cryptarchia.keep_recent_ledger_states();
                }
                reply_channel.send(Err(e)).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send process block error through channel");
                });
            }
        }
    }

    /// Commit a prepared block and update the service state accordingly.
    async fn commit_block_and_update_state(
        &mut self,
        prepared: PreparedBlock<Tx>,
    ) -> ProcessBlockOutcome<Tx> {
        let previous_lib_slot = self.cryptarchia.lib_branch().slot();
        let schedule_fingerprint = prepared.schedule_fingerprint;
        let outcome = commit_block(
            &mut self.cryptarchia,
            prepared,
            self.relays.broadcast_relay(),
            &self.new_block_subscription_sender,
            &self.lib_subscription_sender,
        )
        .await;
        // Here rather than in `commit_block`, so that the blocks replayed
        // from storage at startup are not counted twice.
        metrics::emit_block_schedule_fingerprint_metric(schedule_fingerprint);

        self.log_epoch_state_query_sources_became_stale(
            outcome
                .reorged_block_ids
                .iter()
                .copied()
                .chain(outcome.pruned_blocks.stale_blocks().copied()),
        );
        if self.cryptarchia.lib_branch().slot() > previous_lib_slot {
            self.retire_epoch_state_query_sources_behind_lib();
        }

        // Removed from storage with the next block's preparation, once the
        // chain without them is committed: the one served until then
        // still holds them, and the loop needn't wait on storage
        // meanwhile.
        self.storage_blocks_to_remove
            .extend(outcome.pruned_blocks.stale_blocks().copied());

        self.record_recovery_state();

        outcome
    }

    fn log_epoch_state_query_sources_became_stale(
        &mut self,
        stale_block_ids: impl IntoIterator<Item = HeaderId>,
    ) {
        let canonical_tip = self.cryptarchia.tip_branch();
        let mut reported_source_tips = HashSet::new();

        for stale_block_id in stale_block_ids {
            if !reported_source_tips.insert(stale_block_id) {
                continue;
            }
            let Some(query_sources) = self.epoch_state_query_sources.take_for_tip(&stale_block_id)
            else {
                continue;
            };

            for query_source in query_sources {
                debug!(
                    target: LOG_TARGET,
                    diagnostic = BLEND_REACHABILITY,
                    event = "epoch_state_query_source_became_stale",
                    requested_epoch = u32::from(query_source.requested_epoch),
                    requested_slot = u64::from(query_source.requested_slot),
                    source_tip_id = %stale_block_id,
                    source_lib_id = %query_source.source_lib_id,
                    source_lib_slot = u64::from(query_source.source_lib_slot),
                    stale_at_slot = u64::from(self.current_slot),
                    canonical_tip_id = %canonical_tip.id(),
                    "Epoch-state query source tip became non-canonical"
                );
            }
        }
    }

    fn retire_epoch_state_query_sources_behind_lib(&mut self) {
        let lib_slot = self.cryptarchia.lib_branch().slot();
        self.epoch_state_query_sources.retire_behind_lib(lib_slot);
    }

    /// Serve a read-only query. Available in every phase. A query that has to
    /// wait for storage is answered by a future the service loop polls along
    /// with its other inputs.
    ///
    /// Queries see the committed chain only. One that comes while a block is
    /// being prepared is answered without it, as the block joins the chain
    /// only once it's committed.
    #[expect(clippy::too_many_lines, reason = "TODO: refactor into funcs")]
    fn process_query(&mut self, query: Query) {
        match query {
            Query::Info { reply_channel } => {
                reply_channel
                    .send(ChainServiceInfo {
                        cryptarchia_info: self.cryptarchia.info(),
                        phase: Phase::TAG,
                    })
                    .unwrap_or_else(|e| {
                        error!(target: LOG_TARGET, "Could not send consensus info through channel: {:?}", e);
                    });
            }
            Query::GetGenesisBlock { reply_channel } => {
                reply_channel
                    .send((*self.genesis_block).clone())
                    .unwrap_or_else(|_| {
                        error!(target: LOG_TARGET, "Could not send genesis block through channel");
                    });
            }
            Query::HighestBlock { reply_channel } => {
                let highest = self.cryptarchia.highest_branch();
                reply_channel
                    .send((highest.id(), highest.slot()))
                    .unwrap_or_else(|e| {
                        error!(target: LOG_TARGET, "Could not send the highest block through channel: {:?}", e);
                    });
            }
            Query::NewBlockSubscribe { sender } => {
                sender
                    .send(self.new_block_subscription_sender.subscribe())
                    .unwrap_or_else(|_| {
                        error!(target: LOG_TARGET, "Could not subscribe to new block channel");
                    });
            }
            Query::LibSubscribe { sender } => {
                sender
                    .send(self.lib_subscription_sender.subscribe())
                    .unwrap_or_else(|_| {
                        error!(target: LOG_TARGET, "Could not subscribe to LIB updates channel");
                    });
            }
            Query::GetHeaders {
                from_descendant,
                to_ancestor,
                reply_channel,
            } => {
                // default to tip block if not present
                let from_descendant = from_descendant.unwrap_or_else(|| self.cryptarchia.tip());
                // default to LIB block if not present
                let to_ancestor = to_ancestor.unwrap_or_else(|| self.cryptarchia.lib());

                let stream = get_block_ids(
                    &self.cryptarchia,
                    from_descendant,
                    to_ancestor,
                    self.relays.storage().clone(),
                );
                reply_channel.send(stream).unwrap_or_else(
                    |_| error!(target: LOG_TARGET, "could not send block stream through channel"),
                );
            }
            Query::GetLedgerState {
                block_id,
                reply_channel,
            } => {
                let ledger_state = self.cryptarchia.ledger.state(&block_id).cloned();
                reply_channel.send(ledger_state).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send ledger state through channel");
                });
            }
            Query::HasBlock {
                block_id,
                reply_channel,
            } => {
                let has_block = self.cryptarchia.has_block(&block_id);
                reply_channel.send(has_block).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send block presence through channel");
                });
            }
            Query::GetLedgerConfigAtSlot {
                slot,
                reply_channel,
            } => {
                reply_channel
                    .send(config_for_slot(self.cryptarchia.ledger.era_schedule(), slot).clone())
                    .unwrap_or_else(|_| {
                        error!(target: LOG_TARGET, "Could not send ledger config through channel");
                    });
            }
            Query::GetSdpDeclarations { reply_channel } => {
                let declarations = self.cryptarchia.live_sdp_declarations();
                reply_channel.send(declarations).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send SDP declarations through channel");
                });
            }
            Query::GetFinalizedSdpDeclaration {
                declaration_id,
                reply_channel,
            } => {
                let declaration = self
                    .cryptarchia
                    .finalized_sdp_declaration(self.current_slot, &declaration_id);
                reply_channel.send(declaration).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send finalized SDP declaration through channel");
                });
            }
            Query::GetFinalizedSdpDeclarations {
                service_type,
                reply_channel,
            } => {
                let declarations = self
                    .cryptarchia
                    .finalized_sdp_declarations(self.current_slot, service_type);
                reply_channel.send(declarations).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send finalized SDP declarations through channel");
                });
            }
            Query::GetSdpSnapshot { reply_channel } => {
                let tip = self.cryptarchia.tip();
                let declarations =
                    self.cryptarchia
                        .ledger
                        .state(&tip)
                        .map_or_default(|ledger_state| {
                            ledger_state
                                .epoch_state()
                                .active_declarations
                                .iter()
                                .flat_map(|(_, declarations)| {
                                    declarations
                                        .iter()
                                        .map(|(id, declaration)| (*id, declaration.clone()))
                                })
                                .collect()
                        });
                reply_channel.send(declarations).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send SDP snapshot through channel");
                });
            }
            Query::GetBlendRewards {
                declaration_id,
                reply_channel,
            } => {
                let rewards = self.blend_rewards(&declaration_id);
                reply_channel.send(rewards).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send Blend rewards through channel");
                });
            }
            Query::GetBlendStatus {
                declaration_id,
                reply_channel,
            } => {
                let status = self.blend_status(declaration_id.as_ref());
                reply_channel.send(status).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send Blend status through channel");
                });
            }
            Query::GetEpochState {
                slot,
                reply_channel,
            } => {
                let result = self.cryptarchia.epoch_state_for_slot(slot);
                reply_channel.send(result).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send epoch state through channel");
                });
            }
            Query::GetEpochStateWithSource {
                slot,
                reply_channel,
            } => {
                let result = self.cryptarchia.epoch_state_for_slot_with_source(slot);
                if let Ok(query_result) = &result {
                    self.track_epoch_state_query_source(query_result);
                    log_epoch_state_query(query_result);
                }
                reply_channel.send(result).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send epoch state through channel");
                });
            }
            Query::GetBlockEvents { id, reply_channel } => {
                let storage = self.relays.storage().clone();
                self.pending_queries.push(Box::pin(async move {
                    let events = storage.get_block_events(&id).await;
                    reply_channel.send(events).unwrap_or_else(|_| {
                        error!(target: LOG_TARGET, "Could not send block events through channel");
                    });
                }));
            }
            Query::VerifyHeader {
                header,
                uncles,
                reply_channel,
            } => {
                let needs_rebuild = self.cryptarchia.has_block(&header.parent())
                    && self.cryptarchia.ledger.state(&header.parent()).is_none();
                if needs_rebuild {
                    // Rebuilding ledger states changes the chain, so it is
                    // done as a chain job.
                    self.queued_jobs.push_back(ChainJob::VerifyHeader {
                        header,
                        uncles,
                        reply_channel,
                    });
                    self.prepare_next_job();
                    return;
                }
                // The header's leader proof and its uncles' take a while to
                // check, so they're checked on the blocking pool, against the
                // chain as it is now.
                let cryptarchia = self.cryptarchia.clone();
                let current_slot = self.current_slot;
                self.pending_queries.push(Box::pin(async move {
                    let result = spawn_blocking(
                        "logos/chain/header-verification-blocking",
                        move || {
                            StatelessVerifiedBlockHeader::new(
                                *header,
                                *uncles,
                                &cryptarchia,
                                current_slot,
                            )?
                            .verify(&cryptarchia)
                        },
                    )
                    .await
                    .expect("Header verification should not fail");
                    reply_channel.send(result).unwrap_or_else(|_| {
                        error!(target: LOG_TARGET, "Could not send header verification result through channel");
                    });
                }));
            }
            Query::SelectUncles {
                parent,
                slot,
                message_traversal,
                reply_channel,
            } => {
                let uncles = self.select_uncles(parent, slot, message_traversal);
                reply_channel.send(uncles).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send uncles through channel");
                });
            }
            Query::SubscribeChainOnline { sender } => {
                sender
                    .send(self.chain_online_notifier.subscribe())
                    .unwrap_or_else(|_| {
                        error!(target: LOG_TARGET, "Could not subscribe to new block channel");
                    });
            }
            Query::SubscribeLastRound { sender } => {
                sender
                    .send(self.last_round.subscribe())
                    .unwrap_or_else(|_| {
                        error!(target: LOG_TARGET, "Could not subscribe to the last round");
                    });
            }
            Query::LastRoundKnownBlocks { reply_channel } => {
                reply_channel
                    .send(last_round_known_blocks(
                        &self.cryptarchia.consensus,
                        &self.timing,
                        self.offline_limit,
                    ))
                    .unwrap_or_else(|_| {
                        error!(target: LOG_TARGET, "Could not send the known blocks of the last round");
                    });
            }
            Query::AdmitsBlockAt {
                slot,
                reply_channel,
            } => {
                reply_channel
                    .send(self.cryptarchia.consensus.admits_block_at(slot))
                    .unwrap_or_else(|_| {
                        error!(target: LOG_TARGET, "Could not send whether rule 7 admits a slot through channel");
                    });
            }
            Query::BestTip { reply_channel } => {
                let best_tip = self.cryptarchia.consensus.best_tip().id();
                reply_channel.send(best_tip).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send the best tip through channel");
                });
            }
            Query::MissingUncles { reply_channel } => {
                let missing_uncles = self.missing_uncles();
                self.pending_queries.push(Box::pin(async move {
                    reply_channel
                        .send(missing_uncles.await)
                        .unwrap_or_else(|_| {
                            error!(target: LOG_TARGET, "Could not send the missing uncles through channel");
                        });
                }));
            }
            Query::UncleDownloadStops {
                block,
                uncle,
                candidate,
                candidate_parent,
                candidate_slot,
                reply_channel,
            } => {
                reply_channel
                    .send(self.cryptarchia.consensus.uncle_download_stops(
                        &block,
                        &uncle,
                        &candidate,
                        &candidate_parent,
                        candidate_slot,
                    ))
                    .unwrap_or_else(|_| {
                        error!(target: LOG_TARGET, "Could not send whether an uncle download stops through channel");
                    });
            }
        }
    }

    /// The missing uncles of the engine, each with the parent and the lottery
    /// win of its block. An entry whose block cannot be read from storage is
    /// left out.
    /// The missing uncles, as the tree holds them now. The lottery wins of
    /// their blocks are read from storage in the returned future.
    fn missing_uncles(&self) -> impl Future<Output = MissingUncles> + Send + 'static {
        let consensus = &self.cryptarchia.consensus;
        let missing = consensus
            .missing_uncles()
            .into_iter()
            .map(|(block, uncle)| {
                let block_parent = consensus
                    .branches()
                    .get(&block)
                    .expect("a block with a missing uncle is in the tree")
                    .parent();
                (block, block_parent, uncle)
            })
            .collect::<Vec<_>>();
        let storage = self.relays.storage().clone();
        async move {
            let mut wins = HashMap::new();
            let mut entries = Vec::new();
            for (block, block_parent, uncle) in missing {
                let lottery_win = if let Some(win) = wins.get(&block) {
                    *win
                } else {
                    let Ok(Some(stored)) = storage.try_get_block(&block).await else {
                        warn!(target: LOG_TARGET, ?block, "could not read a block with a missing uncle from storage");
                        continue;
                    };
                    let header = stored.header();
                    let win = LotteryWin {
                        slot: header.slot(),
                        entropy: header.leader_proof().entropy(),
                    };
                    wins.insert(block, win);
                    win
                };
                entries.push(MissingUncle {
                    block,
                    block_parent,
                    lottery_win,
                    uncle,
                });
            }
            MissingUncles { entries }
        }
    }

    fn track_epoch_state_query_source(&mut self, query_result: &EpochStateQueryResult) {
        let query_source = EpochStateQuerySource {
            requested_epoch: query_result.requested_epoch,
            requested_slot: query_result.requested_slot,
            source_tip_slot: query_result.source_tip_slot,
            source_lib_id: query_result.source_lib_id,
            source_lib_slot: query_result.source_lib_slot,
        };
        self.epoch_state_query_sources
            .record(query_result.source_tip_id, query_source);
    }

    /// The Blend rewards at the tip of the declaration `declaration_id`
    fn blend_rewards(&self, declaration_id: &DeclarationId) -> Option<BlendRewards> {
        let tip = self.cryptarchia.tip();
        let ledger_state = self.cryptarchia.ledger.state(&tip)?;
        let sdp_ledger = ledger_state.mantle_ledger().sdp_ledger();
        let declaration = sdp_ledger.get_declaration(declaration_id)?;
        Some(BlendRewards {
            note_pk: declaration.note_pk,
            estimate: sdp_ledger.blend_reward_estimate(&declaration.provider_id),
        })
    }

    fn blend_status(&self, declaration_id: Option<&DeclarationId>) -> Option<BlendStatus> {
        let ledger_state = {
            let tip = self.cryptarchia.tip();
            self.cryptarchia.ledger.state(&tip)?
        };
        let epoch_state = ledger_state.epoch_state();
        let declaration = {
            let sdp_ledger = ledger_state.mantle_ledger().sdp_ledger();
            declaration_id.and_then(|declaration_id| {
                let declaration = sdp_ledger.get_declaration(declaration_id)?;
                let in_snapshot = epoch_state
                    .active_declarations
                    .for_service(&ServiceType::BlendNetwork)
                    .is_some_and(|declarations| declarations.contains_key(declaration_id));
                Some(BlendDeclarationStatus {
                    declaration: declaration.clone(),
                    is_in_snapshot: in_snapshot,
                    estimate: sdp_ledger.blend_reward_estimate(&declaration.provider_id),
                })
            })
        };
        Some(BlendStatus {
            epoch: epoch_state.epoch,
            declaration_status: declaration,
        })
    }

    /// Selects uncles for a new block extending `parent` at `slot`, at most as
    /// many as the era of `slot` allows, with `message_traversal` as `T_M` in
    /// slots. Fails if `parent` is not in the block tree.
    fn select_uncles(
        &self,
        parent: HeaderId,
        slot: Slot,
        message_traversal: u64,
    ) -> Result<Uncles, Error> {
        let Some(parent_branch) = self.cryptarchia.consensus.branches().get(&parent) else {
            return Err(Error::ParentNotInTree(parent));
        };

        let uncles = self
            .cryptarchia
            .consensus
            .select_uncles(parent_branch, slot, message_traversal)
            .into_iter()
            .map(|candidate| UncleReference::new(candidate.id(), candidate.slot()))
            .collect();

        let max_uncles = self
            .cryptarchia
            .ledger
            .era_schedule()
            .at_slot(slot)
            .parameters
            .consensus_config
            .max_uncles();
        Ok(Uncles::try_new(uncles, max_uncles)
            .expect("at most as many uncles as the era allows are selected"))
    }

    /// Records that `broadcast` holds for `block`, and persists it if it is
    /// new. Replies whether `block` is in the tree.
    pub(crate) fn mark_broadcast(&mut self, block: HeaderId, reply_channel: oneshot::Sender<bool>) {
        if self.cryptarchia.consensus.mark_broadcast(block) {
            self.record_recovery_state();
        } else {
            debug!(target: LOG_TARGET, ?block, "broadcast not recorded: block already recorded or not in the tree");
        }
        reply_channel
            .send(self.cryptarchia.has_block(&block))
            .unwrap_or_else(|_| {
                error!(target: LOG_TARGET, "Could not send whether a broadcast block is in the tree through channel");
            });
    }

    /// Switches the chain to the Bootstrap rule, tells the subscribers, which
    /// stops the leader, and stores the record.
    fn take_bootstrap_rule(mut self) -> Self {
        // The node continues as a restart that loaded the Online rule, with
        // the tip and the clock of the switch. The operator's flag governs
        // only the start it was given for.
        self.bootstrap_entry = BootstrapEntry {
            loaded_rule: Some(State::Online),
            force_bootstrap: false,
            tip_slot: self.cryptarchia.tip_branch().slot(),
            clock: self.current_slot,
            switched_to_online_at: self.cryptarchia.switched_to_online_at,
        };
        self.cryptarchia = self.cryptarchia.bootstrap();
        info!(target: LOG_TARGET, slot = ?self.current_slot, "chain switched to bootstrapping");
        self.chain_online_notifier.notify(false);
        self.record_recovery_state();
        self
    }

    /// Ends the hold of Commit that a start under the Online rule sets, and
    /// runs Commit. Prunes the stale blocks from storage, and stores the
    /// record. A no-op if Commit is not held.
    async fn release_commit(mut self) -> Self {
        if !self.cryptarchia.consensus.commit_held() {
            return self;
        }
        let (cryptarchia, pruned_blocks, immutable_blocks_to_index) = release_commit(
            self.cryptarchia,
            &self.immutable_blocks_to_index,
            self.relays.storage(),
        )
        .await;
        self.cryptarchia = cryptarchia;
        self.immutable_blocks_to_index = immutable_blocks_to_index;
        info!(target: LOG_TARGET, lib = ?self.cryptarchia.lib(), "Commit released");
        self.storage_blocks_to_remove = delete_stale_blocks_from_storage(
            pruned_blocks.stale_blocks().copied(),
            &self.storage_blocks_to_remove,
            self.relays.storage(),
        )
        .await;
        self.record_recovery_state();
        self
    }

    /// Record the current service state.
    fn record_recovery_state(&self) {
        persist_recovery_state(
            &self.cryptarchia,
            self.storage_blocks_to_remove.clone(),
            self.immutable_blocks_to_index.clone(),
            &self.fork_digests,
            &self.state_updater,
        );
    }
}

fn log_epoch_state_query(result: &EpochStateQueryResult) {
    if !tracing::enabled!(target: LOG_TARGET, tracing::Level::TRACE) {
        return;
    }
    let returned_active_declaration_count = result
        .epoch_state
        .active_declarations
        .iter()
        .map(|(_, declarations)| declarations.len())
        .sum::<usize>();

    trace!(
        target: LOG_TARGET,
        diagnostic = BLEND_REACHABILITY,
        event = "epoch_state_query",
        requested_slot = u64::from(result.requested_slot),
        requested_epoch = u32::from(result.requested_epoch),
        source_tip_id = %result.source_tip_id,
        source_tip_slot = u64::from(result.source_tip_slot),
        source_tip_height = result.source_tip_height,
        source_lib_id = %result.source_lib_id,
        source_lib_slot = u64::from(result.source_lib_slot),
        returned_epoch = u32::from(result.epoch_state.epoch),
        returned_nonce = ?result.epoch_state.nonce,
        returned_aged_eligible_root = ?result.epoch_state.eligible_root(),
        returned_lottery_0 = ?result.epoch_state.lottery_0,
        returned_lottery_1 = ?result.epoch_state.lottery_1,
        returned_blend_pow_difficulty = ?result.epoch_state.blend_pow_difficulty,
        returned_active_declaration_count,
        "Epoch state synthesized from chain tip"
    );
}

fn log_canonical_tsi_transition<Tx>(cryptarchia: &Cryptarchia, block: &Block<Tx>) {
    let parent_id = block.header().parent();
    let source_block_id = block.header().id();
    let (Some(parent_state), Some(committed_state)) = (
        cryptarchia.ledger.state(&parent_id),
        cryptarchia.ledger.state(&source_block_id),
    ) else {
        return;
    };
    let from_epoch = parent_state.epoch_state().epoch;
    let to_epoch = committed_state.epoch_state().epoch;
    if from_epoch == to_epoch {
        return;
    }

    let skipped_epochs = u32::from(to_epoch)
        .saturating_sub(u32::from(from_epoch))
        .saturating_sub(1);
    info!(
        target: LOG_TARGET,
        diagnostic = BLEND_REACHABILITY,
        event = "tsi_epoch_committed",
        canonical = true,
        from_epoch = u32::from(from_epoch),
        to_epoch = u32::from(to_epoch),
        skipped_epochs,
        source_block_slot = u64::from(block.header().slot()),
        source_block_id = %source_block_id,
        old_total_stake = parent_state.epoch_state().total_stake,
        new_total_stake = committed_state.epoch_state().total_stake,
        "Canonical TSI epoch state committed"
    );
}

fn log_canonical_sdp_activity<Tx>(cryptarchia: &Cryptarchia, parent_id: HeaderId, block: &Block<Tx>)
where
    Tx: MantleTx,
{
    let (Some(parent_state), Some(committed_state)) = (
        cryptarchia.ledger.state(&parent_id),
        cryptarchia.ledger.state(&block.header().id()),
    ) else {
        return;
    };

    for tx in block.transactions_iter() {
        for op in tx.op_refs_iter() {
            let OpRef::SDPActive(active) = op else {
                continue;
            };
            let Some(previous_declaration) = parent_state
                .mantle_ledger()
                .sdp_ledger()
                .get_declaration(&active.declaration_id)
            else {
                continue;
            };
            let Some(new_declaration) = committed_state
                .mantle_ledger()
                .sdp_ledger()
                .get_declaration(&active.declaration_id)
            else {
                continue;
            };
            let inactivity_period =
                config_for_slot(cryptarchia.ledger.era_schedule(), block.header().slot())
                    .sdp_config
                    .service_params
                    .get(&new_declaration.service_type)
                    .map_or(0, |params| {
                        params.inactivity_period.into_inner().into_inner()
                    });

            info!(
                target: LOG_TARGET,
                diagnostic = BLEND_REACHABILITY,
                event = "sdp_activity_committed",
                canonical = true,
                provider_id = ?new_declaration.provider_id,
                declaration_id = %active.declaration_id,
                proof_epoch = u32::from(active.metadata.origin_epoch()),
                tx_id = %tx.hash(),
                block_id = %block.header().id(),
                block_slot = u64::from(block.header().slot()),
                epoch = u32::from(committed_state.epoch_state().epoch),
                previous_active_epoch = u32::from(previous_declaration.active),
                new_active_epoch = u32::from(new_declaration.active),
                active_until_epoch = u32::from(new_declaration.active).saturating_add(inactivity_period),
                "Canonical SDP activity committed"
            );
        }
    }
}

#[expect(
    clippy::cognitive_complexity,
    reason = "Snapshot diagnostics keep the frozen decision fields together."
)]
fn log_blend_snapshot_provider_decisions(
    target_epoch: Epoch,
    snapshot_slot: Slot,
    active_declarations: &lb_core::sdp::Declarations,
    source_declarations: &lb_core::sdp::Declarations,
    summary_event: &'static str,
    provider_event: &'static str,
) {
    let Some(all_blend_declarations) = source_declarations.for_service(&ServiceType::BlendNetwork)
    else {
        return;
    };
    let active_blend_declarations = active_declarations.for_service(&ServiceType::BlendNetwork);

    if tracing::enabled!(target: LOG_TARGET, tracing::Level::DEBUG) {
        let active_provider_ids: Vec<_> = active_blend_declarations.map_or_default(|active| {
            active
                .values()
                .map(|declaration| format!("{:?}", declaration.provider_id))
                .collect()
        });
        debug!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = summary_event,
            canonical = true,
            epoch = u32::from(target_epoch),
            snapshot_slot = u64::from(snapshot_slot),
            active_blend_declaration_count = active_blend_declarations.map_or(0, HashMap::len),
            active_provider_ids = ?active_provider_ids,
            "Canonical frozen active Blend declarations snapshot"
        );
    }

    for (declaration_id, declaration) in all_blend_declarations {
        let snapshot_declaration =
            active_blend_declarations.and_then(|active| active.get(declaration_id));
        match snapshot_declaration {
            Some(snapshot_declaration) => {
                trace!(
                    target: LOG_TARGET,
                    diagnostic = BLEND_REACHABILITY,
                    event = provider_event,
                    canonical = true,
                    target_epoch = u32::from(target_epoch),
                    snapshot_slot = u64::from(snapshot_slot),
                    provider_id = ?snapshot_declaration.provider_id,
                    declaration_id = %declaration_id,
                    snapshot_active_epoch = u32::from(snapshot_declaration.active),
                    snapshot_withdraw_at = ?snapshot_declaration.withdraw_at.map(u32::from),
                    frozen_included = true,
                    "Canonical frozen Blend provider snapshot decision"
                );
            }
            None => {
                // The frozen EpochState retains only included declarations. The
                // historical active fields for an excluded provider are
                // therefore unavailable here and must not be
                // reconstructed from the current
                // ledger declaration.
                trace!(
                    target: LOG_TARGET,
                    diagnostic = BLEND_REACHABILITY,
                    event = provider_event,
                    canonical = true,
                    target_epoch = u32::from(target_epoch),
                    snapshot_slot = u64::from(snapshot_slot),
                    provider_id = ?declaration.provider_id,
                    declaration_id = %declaration_id,
                    frozen_included = false,
                    "Canonical frozen Blend provider snapshot decision"
                );
            }
        }
    }
}

fn log_canonical_blend_snapshots<Tx>(cryptarchia: &Cryptarchia, block: &Block<Tx>) {
    let parent_id = block.header().parent();
    let source_block_id = block.header().id();
    let (Some(parent_state), Some(committed_state)) = (
        cryptarchia.ledger.state(&parent_id),
        cryptarchia.ledger.state(&source_block_id),
    ) else {
        return;
    };

    if parent_id == cryptarchia.genesis_id {
        log_blend_snapshot_provider_decisions(
            Epoch::new(0),
            0.into(),
            &committed_state.epoch_state().active_declarations,
            &parent_state.mantle_ledger().sdp_ledger().declarations(),
            "blend_genesis_snapshot",
            "blend_genesis_snapshot_provider_decision",
        );
        log_blend_snapshot_provider_decisions(
            Epoch::new(1),
            0.into(),
            &committed_state.next_epoch_state().active_declarations,
            &parent_state.mantle_ledger().sdp_ledger().declarations(),
            "blend_genesis_snapshot",
            "blend_genesis_snapshot_provider_decision",
        );
    }

    for epoch_state in [
        committed_state.epoch_state(),
        committed_state.next_epoch_state(),
    ] {
        let target_epoch = epoch_state.epoch;
        if target_epoch <= Epoch::new(1) {
            continue;
        }
        let snapshot_slot = stake_distribution_snapshot(
            cryptarchia.ledger.era_schedule(),
            target_epoch
                .into_inner()
                .try_into()
                .expect("Non-genesis epoch checked."),
        );
        if parent_state.slot() < snapshot_slot && committed_state.slot() >= snapshot_slot {
            log_blend_snapshot_provider_decisions(
                target_epoch,
                snapshot_slot,
                &epoch_state.active_declarations,
                &parent_state.mantle_ledger().sdp_ledger().declarations(),
                "blend_canonical_snapshot",
                "blend_canonical_snapshot_provider_decision",
            );
        }
    }
}

/// Try to add a [`Block`] to [`Cryptarchia`].
///
/// A [`Block`] is only added if it's valid.
/// Otherwise, the [`Cryptarchia`] is unchanged and an error is returned.
pub async fn process_block<Tx, Block>(
    cryptarchia: &mut Cryptarchia,
    block: Block,
    relays: &CryptarchiaConsensusRelays<Tx>,
    new_block_subscription_sender: &broadcast::Sender<ProcessedBlockEvent>,
    lib_broadcaster: &broadcast::Sender<LibUpdate>,
) -> Result<ProcessBlockOutcome<Tx>, Error>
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
    Block: BlockToApply<Tx> + Send + 'static,
{
    let prepared = prepare_block(cryptarchia.clone(), block, relays.storage()).await?;
    Ok(commit_block(
        cryptarchia,
        prepared,
        relays.broadcast_relay(),
        new_block_subscription_sender,
        lib_broadcaster,
    )
    .await)
}

/// Apply `block` to `candidate`, a copy of the chain, which is what verifies
/// the block, proofs included. It's CPU work and blocking writes of the
/// block's nullifier trees to the store, and it can take a while.
#[expect(clippy::allow_attributes_without_reason)]
#[instrument(
    target = LOG_TARGET,
    level = "debug",
    skip(candidate, block),
    fields(block_id = %block.as_block().header().id(), tx_count = block.as_block().transactions_iter().count())
)]
fn verify_block<Tx, Block>(
    mut candidate: Cryptarchia,
    block: Block,
) -> Result<VerifiedBlock<Tx>, Error>
where
    Tx: PreverifiedMantleTransaction + StorageSize + Clone + BinaryEncode + Hashable<Hash = TxHash>,
    Block: BlockToApply<Tx>,
{
    debug!(target: LOG_TARGET, "Received proposal with ID: {:?}", block.as_block().header().id());
    let mut applied = candidate.try_apply_block_with_state_retention(&block)?;
    let block: lb_core::block::Block<Tx> = block.into();
    // What storing and committing the block take is worked out here too, off
    // the service's task: the block and its events encoded, and the hashes of
    // its transactions.
    let encoded_events = Bytes::try_from(std::mem::take(&mut applied.events))
        .map_err(|e| Error::Storage(format!("Failed to encode block events: {e}")))?;
    Ok(VerifiedBlock {
        encoded_block: Bytes::from(block.encode_to_vec()),
        encoded_events,
        tx_hashes: block.transactions_iter().map(Hashable::hash).collect(),
        block,
        candidate,
        applied,
    })
}

/// All it takes to apply `block` to `candidate`, a copy of the chain, short of
/// committing it: verifying the block, storing it, and reading the blocks that
/// a reorg brings in and takes out.
#[expect(clippy::allow_attributes_without_reason)]
#[instrument(
    target = LOG_TARGET,
    level = "debug",
    skip(candidate, block, storage),
    fields(block_id = %block.as_block().header().id(), tx_count = block.as_block().transactions_iter().count())
)]
async fn prepare_block<Tx, Block>(
    candidate: Cryptarchia,
    block: Block,
    storage: &StorageApi<Tx>,
) -> Result<PreparedBlock<Tx>, Error>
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
    Block: BlockToApply<Tx> + Send + 'static,
{
    let prev_lib = candidate.lib();
    let replay_storage = storage.clone();
    let VerifiedBlock {
        block,
        candidate,
        applied:
            TryApplyBlockOutcome {
                pruned_blocks,
                reorged_blocks,
                newly_canonical_blocks,
                descends_from_lib,
                ..
            },
        encoded_block,
        encoded_events,
        tx_hashes,
    } = spawn_blocking("logos/chain/block-verification-blocking", move || {
        let mut candidate = candidate;
        restore_ledger_state(
            &mut candidate,
            block.as_block().header().parent(),
            &replay_storage,
            &Handle::current(),
        )?;
        verify_block(candidate, block)
    })
    .await
    .expect("Block verification should not fail")?;

    let header = block.header().clone();
    let tx_count = block.transactions_iter().count();

    let immutable_blocks = immutable_blocks_index(
        &pruned_blocks,
        Some(prev_lib),
        candidate.lib(),
        candidate.consensus.lib_branch().slot(),
    );

    storage
        .store_block_data(
            header.id(),
            header.parent(),
            encoded_block,
            encoded_events,
            immutable_blocks,
        )
        .await
        .map_err(|e| Error::Storage(format!("Failed to store block data: {e}")))?;

    let newly_canonical =
        newly_canonical_blocks_by_id(block, &newly_canonical_blocks, storage).await;
    log_newly_canonical_blocks(&candidate, &newly_canonical_blocks, &newly_canonical);
    let (candidate, pruned_blocks) = prune_ledger_states(candidate, pruned_blocks).await;

    // The block's own transactions were hashed along with its verification.
    let mut newly_canonical_txs = HashMap::new();
    for (block_id, canonical_block) in &newly_canonical {
        let slot = canonical_block.header().slot();
        if *block_id == header.id() {
            newly_canonical_txs.extend(tx_hashes.iter().map(|hash| (*hash, slot)));
        } else {
            newly_canonical_txs.extend(
                canonical_block
                    .transactions_iter()
                    .map(|tx| (tx.hash(), slot)),
            );
        }
    }
    let reorged_txs = reorged_txs(reorged_blocks.iter(), &newly_canonical_txs, storage)
        .await
        .collect();

    Ok(PreparedBlock {
        candidate,
        block_id: header.id(),
        block_slot: header.slot(),
        schedule_fingerprint: header.schedule_fingerprint(),
        tx_count,
        descends_from_lib,
        outcome: ProcessBlockOutcome {
            pruned_blocks,
            reorged_block_ids: reorged_blocks.iter().copied().collect(),
            reorged_txs,
            newly_canonical_txs,
        },
    })
}

/// Replace `cryptarchia` with the copy a block was prepared on, which has to be
/// a copy of `cryptarchia` as it stands now, and tell the block's subscribers.
#[expect(clippy::allow_attributes_without_reason)]
#[instrument(
    target = LOG_TARGET,
    level = "debug",
    skip_all,
    fields(block_id = %block_id, tx_count = tx_count)
)]
async fn commit_block<Tx>(
    cryptarchia: &mut Cryptarchia,
    PreparedBlock {
        candidate,
        block_id,
        block_slot,
        tx_count,
        descends_from_lib,
        outcome,
        ..
    }: PreparedBlock<Tx>,
    broadcast_relay: &BroadcastRelay,
    new_block_subscription_sender: &broadcast::Sender<ProcessedBlockEvent>,
    lib_broadcaster: &broadcast::Sender<LibUpdate>,
) -> ProcessBlockOutcome<Tx> {
    let prev_lib = cryptarchia.lib();
    let new_lib = candidate.lib();

    *cryptarchia = candidate;
    metrics::emit_block_transactions_metric(tx_count);

    if descends_from_lib {
        let processed_block_event = {
            let tip = cryptarchia.tip_branch();
            let lib = cryptarchia.lib_branch();
            ProcessedBlockEvent {
                block_id,
                block_slot,
                tip: tip.id(),
                tip_slot: tip.slot(),
                lib: lib.id(),
                lib_slot: lib.slot(),
            }
        };
        if let Err(e) = new_block_subscription_sender.send(processed_block_event) {
            debug!(target: LOG_TARGET, "No new-block subscribers to notify: {e}");
        }
    }

    if prev_lib != new_lib {
        log_lib_advanced(
            &prev_lib,
            &new_lib,
            outcome.pruned_blocks.stale_blocks().count(),
            outcome.pruned_blocks.immutable_blocks().len(),
            outcome.reorged_block_ids.len(),
        );

        let height = cryptarchia
            .consensus
            .branches()
            .get(&cryptarchia.lib())
            .expect("LIB branch not available")
            .length();
        let block_info = BlockInfo {
            height,
            header_id: new_lib,
        };

        if let Err(e) = broadcast_finalized_block(broadcast_relay, block_info).await {
            warn!(target: LOG_TARGET, "Failed to notify finalized-block subscribers: {e}");
        }

        let lib_update = LibUpdate {
            new_lib: cryptarchia.lib(),
            pruned_blocks: PrunedBlocksInfo {
                stale_blocks: outcome.pruned_blocks.stale_blocks().copied().collect(),
                immutable_blocks: outcome.pruned_blocks.immutable_blocks().clone(),
            },
        };

        if let Err(e) = lib_broadcaster.send(lib_update) {
            warn!(target: LOG_TARGET, "No LIB-update subscribers to notify: {e}");
        }
    }

    outcome
}

/// Rebuilds the ledger state of `block` if it is not in memory.
///
/// It replays stored blocks on top of the closest ancestor whose ledger state
/// is in memory. It blocks on storage, and the replay writes the nullifier
/// trees of the blocks to the store, so it must run on a blocking thread of
/// `runtime`.
pub fn restore_ledger_state<Tx>(
    cryptarchia: &mut Cryptarchia,
    block: HeaderId,
    storage: &StorageApi<Tx>,
    runtime: &Handle,
) -> Result<(), Error>
where
    Tx: PreverifiedMantleTransaction + StorageSize + Clone + BinaryDecode<Context = u32>,
{
    if cryptarchia.ledger.state(&block).is_some() {
        return Ok(());
    }
    let Some(branch) = cryptarchia.consensus.branches().get(&block) else {
        return Ok(());
    };
    let window_len = cryptarchia.consensus.blocks_with_kept_states(branch).len();

    let mut blocks_to_replay = Vec::new();
    let mut ancestor = block;
    while cryptarchia.ledger.state(&ancestor).is_none() {
        blocks_to_replay.push(ancestor);
        ancestor = runtime
            .block_on(storage.get_block_parent(&ancestor))
            .ok_or(Error::ParentIdNotFound(ancestor))?;
    }
    debug!(
        target: LOG_TARGET, ?block, from = ?ancestor,
        "Rebuilding a ledger state by replaying {} stored blocks", blocks_to_replay.len()
    );

    let mut previous = None;
    for (depth, id) in blocks_to_replay.into_iter().enumerate().rev() {
        let stored_block = runtime
            .block_on(StoredBlock::load(storage, &id))
            .map_err(|error| Error::Storage(format!("Failed to load block {id}: {error}")))?
            .ok_or(Error::HeaderIdNotFound(id))?;
        let update = stored_block.prepare_verified_update(cryptarchia)?;
        cryptarchia.ledger.commit_update(update)?;

        // `previous` is one block deeper than `id`.
        if let Some(previous) = previous.replace(id)
            && depth.saturating_add(1) >= window_len
        {
            cryptarchia.ledger.remove_state(&previous);
        }
    }

    Ok(())
}
/// Blocks of `block_ids`, loaded from storage.
async fn load_blocks<'a, Tx>(
    block_ids: impl Iterator<Item = &'a HeaderId>,
    storage: &StorageApi<Tx>,
) -> impl Iterator<Item = Block<Tx>>
where
    Tx: Hashable<Hash = TxHash> + StorageSize + BinaryDecode<Context = u32> + Send + 'static,
{
    let stored: Vec<(HeaderId, Bytes)> = join_all(block_ids.map(async move |block_id| {
        let bytes = storage.get_block_bytes(block_id).await.ok().flatten();
        if bytes.is_none() {
            warn!(target: LOG_TARGET, %block_id, "Could not load a block from storage");
        }
        bytes.map(|bytes| (*block_id, bytes))
    }))
    .await
    .into_iter()
    .flatten()
    .collect();
    if stored.is_empty() {
        return Vec::new().into_iter();
    }

    // Decoding a block checks every transaction in it, so it runs on the
    // blocking pool.
    spawn_blocking("logos/chain/block-decoding-blocking", move || {
        stored
            .into_iter()
            .filter_map(|(block_id, bytes)| {
                decode_stored_block(&bytes)
                    .inspect_err(|error| {
                        warn!(target: LOG_TARGET, %block_id, %error, "Could not decode a stored block");
                    })
                    .ok()
            })
            .collect::<Vec<_>>()
    })
    .await
    .expect("Block decoding should not fail")
    .into_iter()
}

/// The `newly_canonical_blocks` by ID, as loaded from storage.
///
/// `applied_block` is taken as it is if it's among them. This saves a storage
/// read in the common case where it extends the tip, which is the only newly
/// canonical block then.
async fn newly_canonical_blocks_by_id<Tx>(
    applied_block: Block<Tx>,
    newly_canonical_blocks: &[HeaderId],
    storage: &StorageApi<Tx>,
) -> HashMap<HeaderId, Block<Tx>>
where
    Tx: Hashable<Hash = TxHash> + StorageSize + BinaryDecode<Context = u32> + Send + 'static,
{
    let applied_block_id = applied_block.header().id();
    let mut blocks = load_blocks(
        newly_canonical_blocks
            .iter()
            .filter(move |block_id| **block_id != applied_block_id),
        storage,
    )
    .await
    .map(|block| (block.header().id(), block))
    .collect::<HashMap<_, _>>();
    if newly_canonical_blocks.contains(&applied_block_id) {
        blocks.insert(applied_block_id, applied_block);
    }
    blocks
}

/// Transactions carried by `reorged_blocks` that are not in
/// `newly_canonical_txs`, each with the slot of the block carrying it.
///
/// The newly canonical blocks often carry the same transactions as the reorged
/// blocks. Those transactions are still canonical.
async fn reorged_txs<'a, Tx>(
    reorged_blocks: impl Iterator<Item = &'a HeaderId>,
    newly_canonical_txs: &HashMap<TxHash, Slot>,
    storage: &StorageApi<Tx>,
) -> impl Iterator<Item = TxInBlock<Tx>>
where
    Tx: Hashable<Hash = TxHash>
        + StorageSize
        + Serialize
        + DeserializeOwned
        + BinaryEncode
        + BinaryDecode<Context = u32>
        + Clone
        + Eq
        + Send
        + Sync
        + 'static,
{
    load_blocks(reorged_blocks, storage)
        .await
        .flat_map(|block| {
            let slot = block.header().slot();
            block
                .into_transactions()
                .into_iter()
                .map(move |tx| TxInBlock { tx, slot })
        })
        .filter(move |reorged| !newly_canonical_txs.contains_key(&reorged.tx.hash()))
}

fn log_newly_canonical_blocks<Tx>(
    cryptarchia: &Cryptarchia,
    newly_canonical_blocks: &[HeaderId],
    blocks: &HashMap<HeaderId, Block<Tx>>,
) where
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
{
    if !tracing::enabled!(target: LOG_TARGET, tracing::Level::INFO) {
        return;
    }

    for block_id in newly_canonical_blocks {
        let Some(canonical_block) = blocks.get(block_id) else {
            warn!(
                target: LOG_TARGET,
                diagnostic = BLEND_REACHABILITY,
                event = "canonical_diagnostic_block_unavailable",
                block_id = %block_id,
                "Could not load a newly canonical block for diagnostics"
            );
            continue;
        };
        log_canonical_sdp_activity(
            cryptarchia,
            canonical_block.header().parent(),
            canonical_block,
        );
        log_canonical_blend_snapshots(cryptarchia, canonical_block);
        log_canonical_tsi_transition(cryptarchia, canonical_block);
    }
}

/// Returns block IDs from descendant (inclusive) to ancestor
/// (inclusive) in child-to-parent order.
///
/// First tries to find blocks from memory. If any block is missing from
/// memory, it falls back to loading all subsequent blocks from storage.
pub fn get_block_ids<Tx>(
    cryptarchia: &Cryptarchia,
    from_descendant: HeaderId,
    to_ancestor: HeaderId,
    storage: StorageApi<Tx>,
) -> Pin<Box<dyn Stream<Item = Result<HeaderId, Error>> + Send>>
where
    Tx: 'static,
{
    let branches = cryptarchia.consensus.branches();

    let mut in_memory = Vec::new();
    let mut current = from_descendant;
    while let Some(branch) = branches.get(&current) {
        in_memory.push(Ok(branch.id()));

        if branch.id() == to_ancestor {
            // All blocks are found in memory. Return immediately
            return Box::pin(stream::iter(in_memory));
        }
        if current == branch.parent() {
            debug!(target: LOG_TARGET, ?to_ancestor, "reached genesis while looking for ancestor from memory");
            // Return collected blocks and an error since we couldn't reach
            // `to_ancestor`.
            return Box::pin(stream::iter(in_memory).chain(stream::once(async move {
                Err(Error::ParentIdNotFound(current))
            })));
        }

        current = branch.parent();
    }

    let storage_stream =
        stream::once(async move { load_block_ids_from_storage(current, to_ancestor, storage) })
            .flatten();
    Box::pin(stream::iter(in_memory).chain(storage_stream))
}

/// Retrieves the block IDs from descendant (inclusive) to ancestor
/// (inclusive) from the storage, in child-to-parent order.
///
/// This is implemented here, and not as a method of `StorageApi`, to
/// simplify the panic and error message handling.
#[expect(closure_returning_async_block, reason = "required by try_unfold")]
pub fn load_block_ids_from_storage<Tx>(
    from_descendant: HeaderId,
    to_ancestor: HeaderId,
    storage: StorageApi<Tx>,
) -> impl Stream<Item = Result<HeaderId, Error>> {
    // Yield `from_descendant` first since we already know it,
    // and yield subsequent parents by loading them from storage lazily.
    stream::once(async move { Ok(from_descendant) }).chain(stream::try_unfold(
            (from_descendant, storage),
            move |(current, storage)| async move {
                if current == to_ancestor {
                    // Reached `to_ancestor`. Terminate the stream
                    return Ok(None);
                }

                let parent = storage
                    .get_block_parent(&current)
                    .await
                    .ok_or(Error::ParentIdNotFound(current))?;

                if parent == current {
                    debug!(target: LOG_TARGET, ?to_ancestor, "reached genesis while looking for ancestor from storage");
                    // Terminate the stream with an error since we couldn't reach `to_ancestor`.
                    return Err(Error::ParentIdNotFound(current));
                }

                debug!(
                    target: LOG_TARGET, ?current, ?parent,
                    "loaded block parent from storage",
                );
                Ok(Some((parent, (parent, storage))))
            },
        ))
}

/// Remove the stale blocks from the storage layer.
///
/// Also, this removes the `additional_blocks` from the storage
/// layer. These blocks might belong to previous pruning operations and
/// that failed to be removed from the storage for some reason.
///
/// This function returns any block that fails to be deleted from the
/// storage layer.
pub async fn delete_stale_blocks_from_storage<Tx>(
    stale_blocks: impl Iterator<Item = HeaderId> + Send,
    additional_blocks: &HashSet<HeaderId>,
    storage: &StorageApi<Tx>,
) -> HashSet<HeaderId> {
    let blocks = stale_blocks
        .chain(additional_blocks.iter().copied())
        .collect::<HashSet<_>>();
    if blocks.is_empty() {
        return blocks;
    }

    match storage.remove_blocks(blocks.iter().copied()).await {
        Ok(()) => {
            debug!(target: LOG_TARGET, "Deleted {} stale block(s) from storage.", blocks.len());
            HashSet::new()
        }
        // We retain the blocks that failed to be deleted.
        Err(e) => {
            error!(target: LOG_TARGET, "Could not delete {} stale block(s) from storage: {e}", blocks.len());
            blocks
        }
    }
}

/// Builds the index of immutable block IDs, including the new LIB if needed.
/// If `prev_lib` is None, always includes the new LIB.
/// If `prev_lib` is Some, only includes new LIB if it changed.
fn immutable_blocks_index(
    pruned_blocks: &PrunedBlocks<HeaderId>,
    prev_lib: Option<HeaderId>,
    new_lib: HeaderId,
    new_lib_slot: Slot,
) -> BTreeMap<Slot, HeaderId> {
    let mut immutable_blocks = pruned_blocks.immutable_blocks().clone();
    // The new LIB is also immutable and should be immediately queryable by
    // slot. prune_immutable_blocks() only returns blocks older than the new
    // LIB, so we explicitly add the new LIB here.
    if prev_lib.is_none_or(|prev| prev != new_lib) {
        immutable_blocks.insert(new_lib_slot, new_lib);
    }

    immutable_blocks
}

/// Stores the immutable index of `immutable_blocks` together with `failed`,
/// the entries earlier writes failed to store. Returns the entries to retry:
/// none once the write succeeds, all of them otherwise.
pub async fn store_immutable_blocks_index<Tx>(
    immutable_blocks: BTreeMap<Slot, HeaderId>,
    failed: &BTreeMap<Slot, HeaderId>,
    storage: &StorageApi<Tx>,
) -> BTreeMap<Slot, HeaderId> {
    let mut entries = failed.clone();
    entries.extend(immutable_blocks);
    if entries.is_empty() {
        return entries;
    }
    match storage.store_immutable_block_ids(entries.clone()).await {
        Ok(()) => BTreeMap::new(),
        Err(error) => {
            error!(
                target: LOG_TARGET,
                %error,
                entries = entries.len(),
                "failed to store immutable block IDs, retried with the next block"
            );
            entries
        }
    }
}

/// Switches `cryptarchia` to online at the slot `clock` and finalizes the
/// blocks it prunes: their immutable index first, then the anchor of the new
/// LIB. A restart replays the
/// chain above the anchor, so a stop between the two writes switches again and
/// indexes the blocks again. Returns the index entries to retry, as
/// [`store_immutable_blocks_index`] does: the ledger is finalized either way.
pub async fn go_online<Tx>(
    cryptarchia: Cryptarchia,
    clock: Slot,
    failed_index: &BTreeMap<Slot, HeaderId>,
    storage: &StorageApi<Tx>,
) -> (
    Cryptarchia,
    PrunedBlocks<HeaderId>,
    BTreeMap<Slot, HeaderId>,
) {
    let (mut cryptarchia, pruned_blocks) = cryptarchia.online();
    cryptarchia.switched_to_online_at = Some(clock);
    finalize_pruned_blocks(cryptarchia, pruned_blocks, failed_index, storage).await
}

/// Ends the hold of Commit on `cryptarchia`, runs Commit, and finalizes the
/// blocks it prunes, as [`go_online`] does.
pub async fn release_commit<Tx>(
    cryptarchia: Cryptarchia,
    failed_index: &BTreeMap<Slot, HeaderId>,
    storage: &StorageApi<Tx>,
) -> (
    Cryptarchia,
    PrunedBlocks<HeaderId>,
    BTreeMap<Slot, HeaderId>,
) {
    let (cryptarchia, pruned_blocks) = cryptarchia.release_commit();
    finalize_pruned_blocks(cryptarchia, pruned_blocks, failed_index, storage).await
}

/// Finalizes the blocks a move of the LIB outside a block prunes: their
/// immutable index first, then the anchor of the new LIB.
async fn finalize_pruned_blocks<Tx>(
    cryptarchia: Cryptarchia,
    pruned_blocks: PrunedBlocks<HeaderId>,
    failed_index: &BTreeMap<Slot, HeaderId>,
    storage: &StorageApi<Tx>,
) -> (
    Cryptarchia,
    PrunedBlocks<HeaderId>,
    BTreeMap<Slot, HeaderId>,
) {
    let immutable_blocks = immutable_blocks_index(
        &pruned_blocks,
        None,
        cryptarchia.lib(),
        cryptarchia.lib_branch().slot(),
    );
    let failed_index = store_immutable_blocks_index(immutable_blocks, failed_index, storage).await;
    let (cryptarchia, pruned_blocks) = prune_ledger_states(cryptarchia, pruned_blocks).await;
    (cryptarchia, pruned_blocks, failed_index)
}

/// Prunes the ledger states of the `pruned_blocks` from `cryptarchia`, on the
/// blocking pool: it writes the nullifier trees and the LIB state to the store,
/// and finalizing the stretch of blocks going online prunes can take a while.
async fn prune_ledger_states(
    mut cryptarchia: Cryptarchia,
    pruned_blocks: PrunedBlocks<HeaderId>,
) -> (Cryptarchia, PrunedBlocks<HeaderId>) {
    spawn_blocking("logos/chain/ledger-pruning-blocking", move || {
        cryptarchia.prune_ledger_states(&pruned_blocks);
        if cryptarchia.is_bootstrapping() {
            cryptarchia.keep_recent_ledger_states();
        }
        (cryptarchia, pruned_blocks)
    })
    .await
    .expect("Ledger pruning should not fail")
}

async fn broadcast_finalized_block(
    broadcast_relay: &BroadcastRelay,
    block_info: BlockInfo,
) -> Result<(), DynError> {
    broadcast_relay
        .send(BlockBroadcastMsg::BroadcastFinalizedBlock(block_info))
        .await
        .map_err(DynError::from)
}

/// Update and persist `CryptarchiaConsensusState`.
pub fn persist_recovery_state(
    cryptarchia: &Cryptarchia,
    storage_blocks_to_remove: HashSet<HeaderId>,
    immutable_blocks_to_index: BTreeMap<Slot, HeaderId>,
    fork_digests: &EraSchedule<ForkDigest>,
    state_updater: &StateUpdater<Option<CryptarchiaConsensusState>>,
) {
    match CryptarchiaConsensusState::from_cryptarchia_and_unpruned_blocks(
        cryptarchia,
        storage_blocks_to_remove,
        immutable_blocks_to_index,
        fork_digests,
    ) {
        Ok(state) => {
            state_updater.update(Some(state));
        }
        Err(e) => {
            error!(target: LOG_TARGET, "Failed to update state: {}", e);
        }
    }
}

/// Ignores the end of a last round in a phase that requests none.
fn ignore_last_round_done() {
    debug!(target: LOG_TARGET, "ignoring LastRoundDone: no last round requested");
}

// TODO: use `send_chain_sync_rejection` for both, after checking callers
async fn reject_chain_sync_event(event: ChainSyncEvent) {
    debug!(target: LOG_TARGET, "rejecting chainsync event");
    match event {
        ChainSyncEvent::BlocksRequest { reply_sender, .. } => {
            let response = ProviderResponse::Unavailable {
                reason: BlocksUnavailableReason::Unknown,
            };
            if let Err(err) = reply_sender.send(response).await {
                error!(target: LOG_TARGET, %err, "failed to send chain sync response");
            }
        }
        ChainSyncEvent::TipRequest { reply_sender } => {
            send_chain_sync_rejection(reply_sender).await;
        }
    }
}

async fn send_chain_sync_rejection<ResponseType>(
    sender: mpsc::Sender<ProviderResponse<ResponseType, TipResponseFailureReason>>,
) {
    let response = ProviderResponse::Unavailable {
        reason: TipResponseFailureReason::NodeNotOnline,
    };
    if let Err(err) = sender.send(response).await {
        error!(target: LOG_TARGET, %err, "failed to send chain sync response");
    }
}

fn log_process_block_error(error: &Error) {
    let error_msg = format!("Failed to process block: {error:?}");
    if matches!(error, Error::FutureBlock { .. }) {
        trace!(target: LOG_TARGET, "{}", error_msg);
    } else {
        error!(target: LOG_TARGET, "{}", error_msg);
    }
}

fn log_lib_advanced(
    prev_lib: &HeaderId,
    new_lib: &HeaderId,
    stale_blocks_count: usize,
    immutable_blocks_count: usize,
    reorged_blocks_count: usize,
) {
    if stale_blocks_count == 0 && immutable_blocks_count == 1 && reorged_blocks_count == 0 {
        trace!(
            target: LOG_TARGET,
            "LIB advanced from {prev_lib:?} to {new_lib:?}; stale_blocks={stale_blocks_count}, immutable_blocks={immutable_blocks_count}, reorged_blocks={reorged_blocks_count}",
        );
    } else {
        debug!(
            target: LOG_TARGET,
            "LIB advanced from {prev_lib:?} to {new_lib:?}; stale_blocks={stale_blocks_count}, immutable_blocks={immutable_blocks_count}, reorged_blocks={reorged_blocks_count}",
        );
    }
}

#[cfg(test)]
mod tests {
    use std::{iter, sync::mpsc as std_mpsc};

    use futures::channel::mpsc as slot_tick_channel;
    use lb_core::mantle::{Note, SignedOps};
    use lb_cryptarchia_engine::Era;
    use lb_cryptarchia_sync::AdditionalBlocks;
    use lb_groth16::Fr;
    use lb_storage_service::StorageMsg;
    use overwatch::services::relay::{OutboundRelay, Relay};
    use tempfile::TempDir;
    use time::OffsetDateTime;
    use tokio::{
        runtime::{Builder, Runtime},
        task::JoinHandle,
        time::{sleep, timeout},
    };

    use super::{
        phases::{Following, InitialBlockDownload, PhaseTag, ProlongedBootstrapPeriod},
        *,
    };
    use crate::{
        CryptarchiaInfo,
        states::LastEngineState,
        sync::config::BlockProviderConfig,
        tests::{
            LeaderWallet, genesis_block_with, genesis_cryptarchia, genesis_cryptarchia_on,
            ledger_config, note, note_with_key, single_era, spawn_storage_service, try_build_block,
            uncle_entry,
        },
    };

    const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
    /// The slot of the tests' clock: long enough that the wall time does not
    /// move the clock while a test runs.
    const TEST_SLOT: Duration = Duration::from_secs(3600);
    /// No test is offline for longer, unless it sets its own.
    const TEST_OFFLINE_LIMIT: Duration = Duration::MAX;
    /// Long enough for the service to get through what it was sent.
    const SETTLE_TIME: Duration = Duration::from_millis(100);

    type TestTx = SignedOps<Preverified, StandardMode>;
    type TestBlock = Block<TestTx>;

    /// A test's end of a running [`Service`].
    struct ServiceHandle {
        relay: OutboundRelay<ConsensusMsg<TestTx>>,
        slot_ticks: slot_tick_channel::Sender<SlotTick>,
        _storage: Option<(JoinHandle<()>, TempDir)>,
    }

    impl ServiceHandle {
        async fn send(&self, message: ConsensusMsg<TestTx>) {
            assert!(self.relay.send(message).await.is_ok());
        }

        async fn apply(
            &self,
            block: TestBlock,
        ) -> oneshot::Receiver<Result<AppliedBlock<TestTx>, Error>> {
            let (reply_channel, reply) = oneshot::channel();
            assert!(
                self.relay
                    .send(ConsensusMsg::ApplyBlock {
                        block: Box::new(BlockWithVerifiedHeader::new_unchecked(block)),
                        reply_channel,
                    })
                    .await
                    .is_ok()
            );
            reply
        }

        async fn info(&self) -> CryptarchiaInfo {
            let (reply_channel, reply) = oneshot::channel();
            assert!(
                self.relay
                    .send(Query::Info { reply_channel }.into())
                    .await
                    .is_ok()
            );
            replied(reply).await.cryptarchia_info
        }

        async fn ledger_state(&self, block_id: HeaderId) -> Option<lb_ledger::LedgerState> {
            let (reply_channel, reply) = oneshot::channel();
            self.send(
                Query::GetLedgerState {
                    block_id,
                    reply_channel,
                }
                .into(),
            )
            .await;
            replied(reply).await
        }

        /// The fork choice rule and the phase.
        async fn rule_and_phase(&self) -> (State, PhaseTag) {
            let (reply_channel, reply) = oneshot::channel();
            assert!(
                self.relay
                    .send(Query::Info { reply_channel }.into())
                    .await
                    .is_ok()
            );
            let info = replied(reply).await;
            (info.cryptarchia_info.state, info.phase)
        }

        fn tick(&mut self, slot: Slot) {
            self.slot_ticks
                .try_send(SlotTick {
                    era: Era::genesis(),
                    epoch: Epoch::new(0),
                    slot,
                })
                .unwrap();
        }
    }

    async fn replied<T>(reply: oneshot::Receiver<T>) -> T {
        timeout(REPLY_TIMEOUT, reply)
            .await
            .expect("the service should reply in time")
            .unwrap()
    }

    fn service_in<Phase>(
        phase: Phase,
        cryptarchia: Cryptarchia,
        current_slot: Slot,
        prolonged_bootstrap_period: Duration,
    ) -> (Service<Phase, TestTx>, ServiceHandle) {
        let (storage_tx, storage_rx) = mpsc::channel(16);
        let (service, handle) = service_on_storage(
            storage_tx,
            phase,
            cryptarchia,
            current_slot,
            prolonged_bootstrap_period,
        );
        let handle = ServiceHandle {
            _storage: Some(spawn_storage_service(storage_rx)),
            ..handle
        };
        (service, handle)
    }

    /// A [`Service`] whose storage is whatever answers `storage_tx`.
    fn service_on_storage<Phase>(
        storage_tx: mpsc::Sender<StorageMsg>,
        phase: Phase,
        cryptarchia: Cryptarchia,
        current_slot: Slot,
        prolonged_bootstrap_period: Duration,
    ) -> (Service<Phase, TestTx>, ServiceHandle) {
        let Relay {
            inbound_relay,
            outbound_relay,
            ..
        } = Relay::new(16);
        let (slot_ticks, slot_timer) = slot_tick_channel::channel(16);
        let (broadcast_tx, _) = mpsc::channel(16);
        let (time_tx, _) = mpsc::channel(16);
        let storage = StorageApi::new(OutboundRelay::new(storage_tx));
        let service = Service {
            phase,
            inbound_relay,
            state_updater: StateUpdater::new(Arc::new(watch::channel(None).0)),
            fork_digests: Arc::new(
                cryptarchia
                    .ledger
                    .era_schedule()
                    .map(|_| ForkDigest::from([0; 32])),
            ),
            new_block_subscription_sender: broadcast::channel(16).0,
            lib_subscription_sender: broadcast::channel(16).0,
            chain_online_notifier: ChainOnlineNotifier::new(*cryptarchia.consensus.state()),
            current_slot,
            storage_blocks_to_remove: HashSet::new(),
            immutable_blocks_to_index: BTreeMap::new(),
            relays: CryptarchiaConsensusRelays::new(
                OutboundRelay::new(broadcast_tx),
                storage.clone(),
                OutboundRelay::new(time_tx),
            ),
            sync_blocks_provider: BlockProvider::new(
                storage,
                BlockProviderConfig {
                    batch_size: 1.try_into().unwrap(),
                },
            ),
            slot_timer: Box::pin(slot_timer),
            timing: test_timing(),
            clock: Clock::system(),
            offline_limit: TEST_OFFLINE_LIMIT,
            bootstrap_entry: BootstrapEntry::at_start(None, false, current_slot, current_slot),
            prolonged_bootstrap_period,
            last_round: watch::channel(None).0,
            epoch_state_query_sources: EpochStateQuerySourceTracker::default(),
            genesis_block: Box::new(genesis_block_with(&[])),
            job_underway: None,
            queued_jobs: VecDeque::new(),
            pending_queries: FuturesUnordered::new(),
            cryptarchia,
        };
        let handle = ServiceHandle {
            relay: outbound_relay,
            slot_ticks,
            _storage: None,
        };
        (service, handle)
    }

    /// Two blocks in a row on top of `chain`.
    fn two_blocks(chain: &Cryptarchia, note: &Note, secret_key: Fr) -> (TestBlock, TestBlock) {
        let block_on = |chain: &Cryptarchia, start_slot| {
            let tip = chain.tip();
            try_build_block(chain, tip, note, secret_key, start_slot, Uncles::empty())
                .expect("should find a winning slot")
                .0
        };
        let first = block_on(chain, Slot::new(1));
        let mut chain = chain.clone();
        chain
            .try_apply_block(first.clone(), first.header().slot())
            .unwrap();
        let second = block_on(&chain, first.header().slot().strict_add(1.into()));
        (first, second)
    }

    /// The slot timing of the tests: slots of [`TEST_SLOT`], with the wall
    /// time halfway through the slot `wall_slot`.
    fn test_timing_at(wall_slot: u32) -> EraTimingSchedule {
        let genesis = OffsetDateTime::now_utc() - TEST_SLOT * wall_slot - TEST_SLOT / 2;
        EraSchedule::new(
            genesis,
            lb_time::era::EraTiming {
                slot_duration: TEST_SLOT,
                epoch_length: core::num::NonZero::new(100).unwrap(),
            },
            lb_time::era::EraEntriesAfterGenesis::empty(),
        )
        .unwrap()
    }

    fn test_timing() -> EraTimingSchedule {
        test_timing_at(0)
    }

    /// The service following `chain`, which switched to the Online rule at
    /// the slot `switched`, with `T_offline` of `offline_slots` slots and the
    /// wall time in the slot `wall_slot`. Also returns the subscription to the
    /// rule and the stored records.
    fn following(
        chain: Cryptarchia,
        switched: u64,
        offline_slots: u32,
        wall_slot: u32,
    ) -> (
        Service<Following, TestTx>,
        ServiceHandle,
        watch::Receiver<bool>,
        watch::Receiver<Option<CryptarchiaConsensusState>>,
    ) {
        let (mut service, handle) = service_in(
            Following,
            online_since(chain, switched),
            Slot::new(switched),
            Duration::from_millis(50),
        );
        offline_after(&mut service, offline_slots, wall_slot);
        let (records, records_rx) = watch::channel(None);
        service.state_updater = StateUpdater::new(Arc::new(records));
        let online = service.chain_online_notifier.subscribe();
        (service, handle, online, records_rx)
    }

    /// `chain` under the Online rule, switched to it at the slot `switched`.
    fn online_since(chain: Cryptarchia, switched: u64) -> Cryptarchia {
        let (chain, _) = chain.online();
        Cryptarchia {
            switched_to_online_at: Some(Slot::new(switched)),
            ..chain
        }
    }

    /// Sets `service` offline once its clock is more than `offline_slots`
    /// slots past the last time it was online, with the wall time in the slot
    /// `wall_slot`.
    fn offline_after(service: &mut Service<Following, TestTx>, offline_slots: u32, wall_slot: u32) {
        service.timing = test_timing_at(wall_slot);
        service.offline_limit = TEST_SLOT * offline_slots;
    }

    /// The record stored last.
    fn last_record(
        records: &watch::Receiver<Option<CryptarchiaConsensusState>>,
    ) -> LastEngineState {
        records
            .borrow()
            .as_ref()
            .and_then(|state| state.last_engine_state.clone())
            .expect("a record is stored")
    }

    #[tokio::test]
    async fn a_node_offline_for_longer_than_t_offline_switches_to_bootstrap() {
        let (_, note) = note();
        let (service, mut handle, online, records) = following(genesis_cryptarchia(note), 5, 10, 0);
        tokio::spawn(async move {
            service
                .process_following()
                .await
                .process_initial_block_download()
                .await;
        });

        handle.tick(Slot::new(15));
        sleep(SETTLE_TIME).await;
        assert_eq!(
            handle.rule_and_phase().await,
            (State::Online, PhaseTag::Following),
            "offline for exactly T_offline"
        );
        assert!(*online.borrow());

        handle.tick(Slot::new(16));
        sleep(SETTLE_TIME).await;
        assert_eq!(
            handle.rule_and_phase().await,
            (State::Bootstrapping, PhaseTag::InitialBlockDownload)
        );
        assert!(!*online.borrow(), "the leader is told to stop");
        assert_eq!(
            last_record(&records),
            LastEngineState {
                state: State::Bootstrapping,
                switched_to_online_at: Some(Slot::new(5)),
            }
        );
    }

    /// A halt: no block since the switch to the Online rule.
    #[tokio::test]
    async fn a_switch_later_than_the_tip_keeps_the_node_online() {
        let (_, note) = note();
        let (service, mut handle, ..) = following(genesis_cryptarchia(note), 20, 10, 0);
        tokio::spawn(async move {
            service
                .process_following()
                .await
                .process_initial_block_download()
                .await;
        });

        handle.tick(Slot::new(30));
        sleep(SETTLE_TIME).await;
        assert_eq!(
            handle.rule_and_phase().await,
            (State::Online, PhaseTag::Following),
            "the tip is 30 slots old, the switch 10"
        );

        handle.tick(Slot::new(31));
        sleep(SETTLE_TIME).await;
        assert_eq!(handle.rule_and_phase().await.0, State::Bootstrapping);
    }

    /// After a suspension, the first tick can carry a slot the wall time has
    /// passed.
    #[tokio::test]
    async fn a_tick_behind_the_wall_time_is_read_at_the_wall_time() {
        let (_, note) = note();
        let (service, mut handle, ..) = following(genesis_cryptarchia(note), 5, 10, 30);
        tokio::spawn(async move {
            service
                .process_following()
                .await
                .process_initial_block_download()
                .await;
        });

        handle.tick(Slot::new(6));
        sleep(SETTLE_TIME).await;
        assert_eq!(
            handle.rule_and_phase().await,
            (State::Bootstrapping, PhaseTag::InitialBlockDownload)
        );
    }

    /// The clock's slot is read from the clock the time service corrects, not
    /// from the system time.
    #[tokio::test]
    async fn the_clock_is_read_with_the_time_service_offset() {
        let (_, note) = note();
        let (mut service, mut handle, ..) = following(genesis_cryptarchia(note), 5, 10, 0);
        let offset = time::Duration::try_from(TEST_SLOT * 30).unwrap();
        service.clock = Clock::new(watch::channel(offset).1);
        tokio::spawn(async move {
            service
                .process_following()
                .await
                .process_initial_block_download()
                .await;
        });

        handle.tick(Slot::new(6));
        sleep(SETTLE_TIME).await;
        assert_eq!(
            handle.rule_and_phase().await,
            (State::Bootstrapping, PhaseTag::InitialBlockDownload),
            "the clock is 30 slots ahead of the system time"
        );
    }

    #[tokio::test]
    async fn the_node_switches_back_to_online_after_ibd_and_the_pbp() {
        let (_, note) = note();
        let (service, mut handle, mut online, records) =
            following(genesis_cryptarchia(note), 5, 10, 0);
        let mut last_round = service.last_round.subscribe();
        tokio::spawn(async move {
            service
                .process_following()
                .await
                .process_initial_block_download()
                .await
                .process_prolonged_bootstrap_period()
                .await
                .process_following()
                .await;
        });

        handle.tick(Slot::new(16));
        timeout(REPLY_TIMEOUT, online.wait_for(|online| !online))
            .await
            .expect("the chain switches to bootstrapping")
            .unwrap();

        handle.send(ConsensusMsg::IbdCompleted).await;
        timeout(REPLY_TIMEOUT, last_round.wait_for(Option::is_some))
            .await
            .expect("the last round is requested")
            .unwrap();
        handle.send(ConsensusMsg::LastRoundDone).await;
        timeout(REPLY_TIMEOUT, online.wait_for(|online| *online))
            .await
            .expect("the chain switches back to online")
            .unwrap();
        sleep(SETTLE_TIME).await;
        assert_eq!(
            handle.rule_and_phase().await,
            (State::Online, PhaseTag::Following)
        );
        assert_eq!(
            last_record(&records),
            LastEngineState {
                state: State::Online,
                switched_to_online_at: Some(Slot::new(16)),
            }
        );
    }

    /// A node with a Prolonged Bootstrap Period of an hour and a `T_offline`
    /// of 10 slots, after it switched to the Bootstrap rule while running, with
    /// the tip `beyond_k` slots further behind the clock than `K` of the era of
    /// the tip, and then completed IBD. `flagged_start` sets the operator's
    /// flag at the start. Returns its handle, whether it is under the Online
    /// rule, the last round it requests and its LIB.
    async fn bootstrapping_after_a_drop(
        beyond_k: u64,
        flagged_start: bool,
    ) -> (
        ServiceHandle,
        watch::Receiver<bool>,
        watch::Receiver<Option<LastRound>>,
        HeaderId,
    ) {
        let (_, note) = note();
        let chain =
            genesis_cryptarchia_on(note, single_era(ledger_config(100.try_into().unwrap())));
        let k = lb_cryptarchia_engine::finality_parameters_at(
            chain.consensus.era_schedule(),
            Slot::genesis(),
            |config| config,
        )
        .finality_window
        .get();
        // The tip is genesis. At the clock, the switch to the Online rule lies
        // 11 slots behind, more than `T_offline` of 10.
        let clock = k + beyond_k;
        let lib = chain.consensus.lib();
        let (mut service, mut handle, mut online, _) = following(chain, clock - 11, 10, 0);
        service.prolonged_bootstrap_period = Duration::from_secs(3600);
        service.bootstrap_entry.force_bootstrap = flagged_start;
        let last_round = service.last_round.subscribe();
        tokio::spawn(async move {
            service
                .process_following()
                .await
                .process_initial_block_download()
                .await
                .process_prolonged_bootstrap_period()
                .await
                .process_following()
                .await;
        });

        handle.tick(Slot::new(clock));
        timeout(REPLY_TIMEOUT, online.wait_for(|online| !online))
            .await
            .expect("the chain switches to bootstrapping")
            .unwrap();
        handle.send(ConsensusMsg::IbdCompleted).await;
        (handle, online, last_round, lib)
    }

    /// Whether a node is under the Online rule soon after IBD, as
    /// [`bootstrapping_after_a_drop`] sets it up, if it ends at once the last
    /// round it requests.
    async fn online_soon_after_a_drop(beyond_k: u64, flagged_start: bool) -> bool {
        let (handle, online, mut last_round, _) =
            bootstrapping_after_a_drop(beyond_k, flagged_start).await;
        if timeout(SETTLE_TIME, last_round.wait_for(Option::is_some))
            .await
            .is_ok_and(|requested| requested.is_ok())
        {
            handle.send(ConsensusMsg::LastRoundDone).await;
        }
        sleep(SETTLE_TIME).await;
        *online.borrow()
    }

    #[tokio::test]
    async fn the_switch_to_the_online_rule_waits_for_the_last_round() {
        let (handle, mut online, mut last_round, lib) = bootstrapping_after_a_drop(0, false).await;
        let requested = *timeout(REPLY_TIMEOUT, last_round.wait_for(Option::is_some))
            .await
            .expect("the skipped period requests the last round")
            .unwrap();
        assert_eq!(
            requested,
            Some(LastRound {
                recorded: lib,
                offline_limit: TEST_SLOT * 10,
            }),
            "no block lies K behind the tip, so the LIB is recorded"
        );
        sleep(SETTLE_TIME).await;
        assert!(
            !*online.borrow(),
            "under the Bootstrap rule until the round ends"
        );

        handle.send(ConsensusMsg::LastRoundDone).await;
        timeout(REPLY_TIMEOUT, online.wait_for(|online| *online))
            .await
            .expect("the end of the round switches to the Online rule")
            .unwrap();
        assert_eq!(
            *last_round.borrow(),
            None,
            "the round is no longer requested"
        );
    }

    #[tokio::test]
    async fn the_end_of_a_round_not_requested_is_ignored() {
        let (handle, online, last_round, _) = bootstrapping_after_a_drop(1, false).await;
        handle.send(ConsensusMsg::LastRoundDone).await;
        sleep(SETTLE_TIME).await;
        assert_eq!(*last_round.borrow(), None, "the period runs");
        assert!(!*online.borrow());
    }

    #[tokio::test]
    async fn a_drop_with_the_tip_at_most_k_behind_skips_the_period() {
        assert!(online_soon_after_a_drop(0, false).await);
    }

    #[tokio::test]
    async fn a_drop_after_a_start_with_the_operator_flag_skips_the_period() {
        assert!(online_soon_after_a_drop(0, true).await);
    }

    #[tokio::test]
    async fn a_drop_with_the_tip_more_than_k_behind_runs_the_period() {
        assert!(!online_soon_after_a_drop(1, false).await);
    }

    /// The chain at genesis under the Online rule with Commit held, as a start
    /// under the Online rule sets it, at `k = 1`. Also returns `count` blocks
    /// in a row on top of genesis, and the chain with them applied, which
    /// still holds Commit.
    fn held_online_chain(count: usize) -> (Cryptarchia, Vec<TestBlock>, Cryptarchia) {
        // A fixed key, so that the blocks win the same slots on every run. The
        // blocks are built with the genesis aged path, which holds only for
        // wins before slot 200. Key 1's 12 wins all fall before then,
        // the last at slot 117.
        let (secret_key, note) = note_with_key(Fr::from(1u64));
        let (start, _) = genesis_cryptarchia_on(
            note,
            single_era(ledger_config(core::num::NonZero::<u32>::MIN)),
        )
        .online();
        let start = Cryptarchia {
            consensus: start.consensus.hold_commit(),
            ..start
        };
        let mut built = start.clone();
        let mut blocks = Vec::new();
        let mut next_slot = Slot::new(1);
        for _ in 0..count {
            let (block, _) = try_build_block(
                &built,
                built.tip(),
                &note,
                secret_key,
                next_slot,
                Uncles::empty(),
            )
            .expect("should find a winning slot");
            let slot = block.header().slot();
            next_slot = slot.strict_add(1.into());
            built.try_apply_block(block.clone(), slot).unwrap();
            blocks.push(block);
        }
        assert_eq!(built.lib(), start.lib(), "Commit is held");
        (start, blocks, built)
    }

    /// The LIB Commit sets on the local chain of `chain`.
    fn commit_point(chain: &Cryptarchia) -> HeaderId {
        chain.consensus.clone().release_commit().0.lib()
    }

    /// RFC-532's restart with no IBD peer, from a record stored during IBD:
    /// the chain service takes the skip of IBD, and runs Commit before any
    /// further block.
    #[tokio::test]
    async fn a_start_that_skipped_ibd_runs_commit_before_any_block() {
        let (start, _, built) = held_online_chain(12);
        let commit_point = commit_point(&built);
        assert_ne!(commit_point, start.lib());
        let (mut service, handle) = service_in(
            InitialBlockDownload::new(true),
            built,
            Slot::new(100),
            Duration::ZERO,
        );
        let (records, records_rx) = watch::channel(None);
        service.state_updater = StateUpdater::new(Arc::new(records));
        tokio::spawn(async move {
            service
                .process_initial_block_download()
                .await
                .process_prolonged_bootstrap_period()
                .await
                .process_following()
                .await;
        });

        sleep(SETTLE_TIME).await;
        assert_eq!(handle.info().await.lib, commit_point);
        assert_eq!(
            records_rx.borrow().as_ref().map(|record| record.lib),
            Some(commit_point),
            "the record holds the LIB of the release"
        );
    }

    #[tokio::test]
    async fn a_start_under_the_online_rule_holds_commit_until_ibd_completes() {
        let (start, blocks, built) = held_online_chain(12);
        let (genesis, commit_point) = (start.lib(), commit_point(&built));
        assert_ne!(commit_point, genesis);
        let (service, handle) = service_in(
            InitialBlockDownload::new(false),
            start,
            Slot::new(100),
            Duration::ZERO,
        );
        tokio::spawn(async move {
            service
                .process_initial_block_download()
                .await
                .process_prolonged_bootstrap_period()
                .await
                .process_following()
                .await;
        });

        for block in blocks {
            assert!(replied(handle.apply(block).await).await.is_ok());
        }
        let info = handle.info().await;
        assert_eq!((info.tip, info.lib), (built.tip(), genesis));

        handle.send(ConsensusMsg::IbdCompleted).await;
        sleep(SETTLE_TIME).await;
        assert_eq!(
            handle.rule_and_phase().await,
            (State::Online, PhaseTag::Following)
        );
        assert_eq!(handle.info().await.lib, commit_point);
    }

    /// A start under the Online rule whose tip lies more than `T_offline`
    /// behind the clock during IBD takes the Bootstrap rule then, and IBD's
    /// end runs no Commit. The later switch to the Online rule runs it.
    #[tokio::test]
    async fn an_online_start_offline_for_too_long_during_ibd_takes_the_bootstrap_rule() {
        let (start, _, built) = held_online_chain(12);
        let (genesis, commit_point) = (start.lib(), commit_point(&built));
        let tip_slot = built.tip_branch().slot().into_inner();
        let (mut service, mut handle) = service_in(
            InitialBlockDownload::new(false),
            built,
            Slot::new(tip_slot),
            Duration::ZERO,
        );
        service.timing = test_timing_at(0);
        service.offline_limit = TEST_SLOT * 10;
        let (records, records_rx) = watch::channel(None);
        service.state_updater = StateUpdater::new(Arc::new(records));
        let mut online = service.chain_online_notifier.subscribe();
        let mut last_round = service.last_round.subscribe();
        tokio::spawn(async move {
            service
                .process_initial_block_download()
                .await
                .process_prolonged_bootstrap_period()
                .await
                .process_following()
                .await;
        });

        handle.tick(Slot::new(tip_slot + 10));
        sleep(SETTLE_TIME).await;
        assert_eq!(
            handle.rule_and_phase().await,
            (State::Online, PhaseTag::InitialBlockDownload),
            "offline for exactly T_offline"
        );

        handle.tick(Slot::new(tip_slot + 11));
        timeout(REPLY_TIMEOUT, online.wait_for(|online| !online))
            .await
            .expect("the chain switches to bootstrapping")
            .unwrap();
        assert_eq!(
            handle.rule_and_phase().await,
            (State::Bootstrapping, PhaseTag::InitialBlockDownload)
        );
        assert_eq!(last_record(&records_rx).state, State::Bootstrapping);

        handle.send(ConsensusMsg::IbdCompleted).await;
        timeout(REPLY_TIMEOUT, last_round.wait_for(Option::is_some))
            .await
            .expect("the period of no length ends, and the last round is requested")
            .unwrap();
        assert_eq!(handle.info().await.lib, genesis, "no Commit at IBD's end");

        handle.send(ConsensusMsg::LastRoundDone).await;
        timeout(REPLY_TIMEOUT, online.wait_for(|online| *online))
            .await
            .expect("the end of the round switches to the Online rule")
            .unwrap();
        assert_eq!(handle.info().await.lib, commit_point);
    }

    /// Switching to the Bootstrap rule changes the chain, and a block underway
    /// would undo that by replacing it with the copy it was prepared on.
    #[test]
    fn switching_to_bootstrap_waits_for_the_block_underway() {
        runtime().block_on(async {
            let (secret_key, note) = note();
            let chain = genesis_cryptarchia(note);
            let (block, _) = two_blocks(&chain, &note, secret_key);
            assert!(block.header().slot() < Slot::new(50));
            let block_id = block.header().id();
            let (service, mut handle, ..) = following(chain, 50, 10, 0);
            tokio::spawn(async move {
                service
                    .process_following()
                    .await
                    .process_initial_block_download()
                    .await;
            });
            let release = hold_block_verification();

            let applied = handle.apply(block).await;
            sleep(SETTLE_TIME).await;
            handle.tick(Slot::new(61));
            sleep(SETTLE_TIME).await;
            assert_eq!(
                handle.rule_and_phase().await,
                (State::Online, PhaseTag::Following)
            );

            drop(release);
            assert!(replied(applied).await.is_ok());
            sleep(SETTLE_TIME).await;
            assert_eq!(
                handle.rule_and_phase().await,
                (State::Bootstrapping, PhaseTag::InitialBlockDownload),
                "the tick is checked once the block is committed, with no further tick"
            );
            assert_eq!(handle.info().await.tip, block_id);
        });
    }

    /// A tick that comes while a block is underway is checked once that block
    /// is committed, before the next queued block starts.
    #[tokio::test]
    async fn a_tick_during_a_block_is_checked_before_the_next_queued_block() {
        let (secret_key, note) = note();
        let chain = genesis_cryptarchia(note);
        let (first, second) = two_blocks(&chain, &note, secret_key);
        assert!(first.header().slot() < Slot::new(50));
        let first_id = first.header().id();
        let (storage_tx, mut storage_rx) = mpsc::channel(16);
        let (mut service, mut handle) = service_on_storage(
            storage_tx,
            Following,
            online_since(chain, 50),
            Slot::new(50),
            Duration::from_millis(50),
        );
        offline_after(&mut service, 10, 0);
        tokio::spawn(async move {
            service
                .process_following()
                .await
                .process_initial_block_download()
                .await;
        });
        let stored = async |storage_rx: &mut mpsc::Receiver<StorageMsg>| {
            let request = timeout(REPLY_TIMEOUT, storage_rx.recv()).await.unwrap();
            let Some(StorageMsg::StoreBlockData { response_tx, .. }) = request else {
                panic!("the block should be stored");
            };
            response_tx
        };

        let applied_first = handle.apply(first).await;
        let applied_second = handle.apply(second).await;
        let first_stored = stored(&mut storage_rx).await;
        handle.tick(Slot::new(61));
        sleep(SETTLE_TIME).await;
        assert_eq!(
            handle.rule_and_phase().await,
            (State::Online, PhaseTag::Following)
        );

        first_stored.send(Ok(())).unwrap();
        assert!(replied(applied_first).await.is_ok());
        let second_stored = stored(&mut storage_rx).await;
        assert_eq!(
            handle.rule_and_phase().await,
            (State::Bootstrapping, PhaseTag::InitialBlockDownload),
            "switched before the second block is through"
        );
        assert_eq!(handle.info().await.tip, first_id);

        second_stored.send(Ok(())).unwrap();
        assert!(
            replied(applied_second).await.is_ok(),
            "the queued block goes on"
        );
    }

    /// A runtime whose only blocking thread [`hold_block_verification`] can
    /// take.
    fn runtime() -> Runtime {
        Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap()
    }

    /// Takes the only blocking thread until the returned sender is dropped, so
    /// that no block can get verified.
    fn hold_block_verification() -> std_mpsc::Sender<()> {
        let (release, held) = std_mpsc::channel();
        spawn_blocking("test/hold", move || held.recv());
        release
    }

    #[test]
    fn the_service_goes_on_while_a_block_is_verified() {
        runtime().block_on(async {
            let (secret_key, note) = note();
            let chain = genesis_cryptarchia(note);
            let genesis = chain.tip();
            let (first, second) = two_blocks(&chain, &note, secret_key);
            let (second_id, second_slot) = (second.header().id(), second.header().slot());
            let (service, mut handle) =
                service_in(Following, chain, first.header().slot(), Duration::ZERO);
            tokio::spawn(service.process_following());
            let release = hold_block_verification();

            let first_applied = handle.apply(first).await;
            let second_applied = handle.apply(second).await;

            assert_eq!(handle.info().await.tip, genesis);
            // The second block would be from the future without this tick.
            handle.tick(second_slot);
            sleep(SETTLE_TIME).await;

            drop(release);
            assert!(replied(first_applied).await.is_ok());
            // On top of the first: the two went one after the other.
            assert_eq!(replied(second_applied).await.unwrap().tip, second_id);
        });
    }

    #[test]
    fn a_block_that_fails_verification_lets_the_next_one_through() {
        runtime().block_on(async {
            let (secret_key, note) = note();
            let chain = genesis_cryptarchia(note);
            let (first, second) = two_blocks(&chain, &note, secret_key);
            let first_id = first.header().id();
            let (service, handle) =
                service_in(Following, chain, second.header().slot(), Duration::ZERO);
            tokio::spawn(service.process_following());
            let release = hold_block_verification();

            // The parent of the second block is yet to come.
            let refused = handle.apply(second).await;
            let applied = handle.apply(first).await;

            drop(release);
            assert!(matches!(
                replied(refused).await,
                Err(Error::ParentMissing { .. })
            ));
            assert_eq!(replied(applied).await.unwrap().tip, first_id);
        });
    }

    /// While bootstrapping, a header on a block whose ledger state was removed
    /// is verified after the state is rebuilt, and the rebuilt state is kept.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_header_is_verified_after_rebuilding_the_state_of_its_parent() {
        // k=1
        // G - b1 - b2 - b3 - ... - bn
        //           \
        //            f3
        let (secret_key, note) = note();
        let chain = genesis_cryptarchia_on(note, single_era(ledger_config(1.try_into().unwrap())));
        let (blocks, at_b2, wallet) = chain_past_the_window_of_b3(&chain, &note, secret_key);
        let (b2, tip) = (blocks[1].header().id(), blocks.last().unwrap().header());
        let (f3, _) = wallet
            .try_build_block(&at_b2, b2, tip.slot().strict_add(1.into()), Uncles::empty())
            .unwrap();
        let tip = tip.id();

        let (service, handle) = service_in(Following, chain, f3.header().slot(), Duration::ZERO);
        tokio::spawn(service.process_following());
        for block in blocks {
            let applied = handle.apply(block).await;
            assert!(replied(applied).await.is_ok());
        }
        assert!(handle.ledger_state(b2).await.is_none());

        let (reply_channel, verified) = oneshot::channel();
        handle
            .send(
                Query::VerifyHeader {
                    header: Box::new(f3.header().clone()),
                    uncles: Box::new(Uncles::empty()),
                    reply_channel,
                }
                .into(),
            )
            .await;
        assert!(replied(verified).await.is_ok());

        assert!(handle.ledger_state(b2).await.is_some());
        assert_eq!(handle.info().await.tip, tip);
    }

    /// While bootstrapping, a header that fails the checks needing no ledger
    /// state is rejected without rebuilding the state of its parent.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_header_of_an_applied_block_rebuilds_no_state() {
        // k=1
        // G - b1 - b2 - b3 - ... - bn
        let (secret_key, note) = note();
        let chain = genesis_cryptarchia_on(note, single_era(ledger_config(1.try_into().unwrap())));
        let (blocks, _, _) = chain_past_the_window_of_b3(&chain, &note, secret_key);
        let (b1, b2) = (blocks[0].header().id(), blocks[1].header().clone());
        let current_slot = blocks.last().unwrap().header().slot();

        let (service, handle) = service_in(Following, chain, current_slot, Duration::ZERO);
        tokio::spawn(service.process_following());
        for block in blocks {
            let applied = handle.apply(block).await;
            assert!(replied(applied).await.is_ok());
        }
        assert!(handle.ledger_state(b1).await.is_none());

        let (reply_channel, verified) = oneshot::channel();
        handle
            .send(
                Query::VerifyHeader {
                    header: Box::new(b2),
                    uncles: Box::new(Uncles::empty()),
                    reply_channel,
                }
                .into(),
            )
            .await;
        assert!(matches!(
            replied(verified).await,
            Err(Error::AlreadyApplied(_))
        ));
        assert!(handle.ledger_state(b1).await.is_none());
    }

    /// Builds on `chain`, with `k = 1`, blocks `b1`, `b2`, ... up to a tip
    /// whose base candidate is `b3` or newer, so that keeping the recent
    /// ledger states drops those of `b1` and `b2`. Returns them with `chain`
    /// at `b2` and the wallet of their leader.
    fn chain_past_the_window_of_b3(
        chain: &Cryptarchia,
        note: &Note,
        secret_key: Fr,
    ) -> (
        Vec<Block<SignedOps<Preverified, StandardMode>>>,
        Cryptarchia,
        LeaderWallet,
    ) {
        let mut wallet = LeaderWallet::new(*note, secret_key);
        let mut local = chain.clone();
        let mut blocks: Vec<Block<SignedOps<Preverified, StandardMode>>> = Vec::new();
        let mut at_b2 = None;
        // The LIB candidate of the tip is its parent.
        while blocks.len() < 4
            || blocks[2].header().slot().into_inner().saturating_add(
                local
                    .consensus
                    .widest_uncle_window(blocks[blocks.len() - 2].header().slot()),
            ) > blocks[blocks.len() - 2].header().slot().into_inner()
        {
            let tip = local.tip_branch();
            let (block, _) = wallet
                .try_build_block(
                    &local,
                    tip.id(),
                    tip.slot().strict_add(1.into()),
                    Uncles::empty(),
                )
                .unwrap();
            let (_, _, events) = local
                .try_apply_block(block.clone(), block.header().slot())
                .unwrap();
            wallet.apply(&local, &block, &events);
            if blocks.len() == 1 {
                at_b2 = Some(local.clone());
            }
            blocks.push(block);
        }
        (blocks, at_b2.unwrap(), wallet)
    }

    #[tokio::test]
    async fn a_query_waiting_on_storage_leaves_the_service_free() {
        let (_, note) = note();
        let chain = genesis_cryptarchia(note);
        let genesis = chain.tip();
        let (storage_tx, mut storage_rx) = mpsc::channel(16);
        let (service, handle) = service_on_storage(
            storage_tx,
            Following,
            chain,
            Slot::genesis(),
            Duration::ZERO,
        );
        tokio::spawn(service.process_following());

        let (reply_channel, events) = oneshot::channel();
        handle
            .send(
                Query::GetBlockEvents {
                    id: genesis,
                    reply_channel,
                }
                .into(),
            )
            .await;
        let request = timeout(REPLY_TIMEOUT, storage_rx.recv()).await.unwrap();
        let Some(StorageMsg::GetBlockEvents { response_tx, .. }) = request else {
            panic!("the events should be read");
        };

        assert_eq!(handle.info().await.tip, genesis);

        response_tx.send(None).unwrap();
        assert!(replied(events).await.is_none());
    }

    #[tokio::test]
    async fn serving_chain_sync_leaves_the_service_free() {
        let (_, note) = note();
        let chain = genesis_cryptarchia(note);
        let genesis = chain.tip();
        let (storage_tx, mut storage_rx) = mpsc::channel(16);
        let (service, handle) = service_on_storage(
            storage_tx,
            Following,
            chain,
            Slot::genesis(),
            Duration::ZERO,
        );
        tokio::spawn(service.process_following());

        let (reply_sender, mut reply) = mpsc::channel(1);
        handle
            .send(ConsensusMsg::ChainSync(ChainSyncEvent::BlocksRequest {
                target_block: HeaderId::from([9; 32]),
                requester_tip: genesis,
                latest_immutable_block: genesis,
                additional_blocks: AdditionalBlocks::empty(),
                reply_sender,
            }))
            .await;
        let lookup = timeout(REPLY_TIMEOUT, storage_rx.recv())
            .await
            .unwrap()
            .expect("the blocks should be looked up");

        assert_eq!(handle.info().await.tip, genesis);

        // A storage that can't answer: the request is turned down.
        drop(lookup);
        tokio::spawn(async move { while storage_rx.recv().await.is_some() {} });
        assert!(matches!(
            timeout(REPLY_TIMEOUT, reply.recv()).await.unwrap(),
            Some(ProviderResponse::Unavailable { .. })
        ));
    }

    /// A parent with no candidates gets no uncles, and a parent missing from
    /// the tree gets an error, so the leader can tell the two apart.
    #[tokio::test]
    async fn uncles_are_selected_only_for_a_parent_in_the_tree() {
        let (_, note) = note();
        let chain = genesis_cryptarchia(note);
        let genesis = chain.tip();
        let missing = HeaderId::from([9; 32]);
        let (service, handle) = service_in(Following, chain, Slot::genesis(), Duration::ZERO);
        tokio::spawn(service.process_following());
        let select = async |parent| {
            let (reply_channel, uncles) = oneshot::channel();
            handle
                .send(
                    Query::SelectUncles {
                        parent,
                        slot: Slot::new(1),
                        message_traversal: 0,
                        reply_channel,
                    }
                    .into(),
                )
                .await;
            replied(uncles).await
        };

        assert_eq!(
            select(genesis)
                .await
                .expect("the parent is in the tree")
                .len(),
            0
        );
        assert!(matches!(
            select(missing).await,
            Err(Error::ParentNotInTree(parent)) if parent == missing
        ));
    }

    /// The uncle has a slot of its own: a block can't take as an uncle one in
    /// a slot its chain has filled. It is broadcast, and `T_M` is 0.
    #[tokio::test]
    async fn a_fork_off_an_ancestor_is_offered_as_an_uncle() {
        let (secret_key, note) = note();
        let chain = genesis_cryptarchia(note);
        let genesis = chain.tip();
        let block_from = |start_slot| {
            try_build_block(
                &chain,
                genesis,
                &note,
                secret_key,
                start_slot,
                Uncles::empty(),
            )
            .expect("should find a winning slot")
            .0
        };
        let uncle = block_from(Slot::new(1));
        let parent = block_from(uncle.header().slot().strict_add(1.into()));
        let (parent_id, next_slot) = (
            parent.header().id(),
            parent.header().slot().strict_add(1.into()),
        );
        let (service, handle) =
            service_in(Following, chain, parent.header().slot(), Duration::ZERO);
        tokio::spawn(service.process_following());
        assert!(replied(handle.apply(parent).await).await.is_ok());
        assert!(replied(handle.apply(uncle.clone()).await).await.is_ok());
        let (reply_channel, in_tree) = oneshot::channel();
        handle
            .send(ConsensusMsg::MarkBroadcast {
                block: uncle.header().id(),
                reply_channel,
            })
            .await;
        assert!(replied(in_tree).await);

        let (reply_channel, uncles) = oneshot::channel();
        handle
            .send(
                Query::SelectUncles {
                    parent: parent_id,
                    slot: next_slot,
                    message_traversal: 0,
                    reply_channel,
                }
                .into(),
            )
            .await;

        assert_eq!(
            replied(uncles)
                .await
                .expect("the parent is in the tree")
                .iter()
                .collect::<Vec<_>>(),
            [&uncle_entry(&uncle)]
        );
    }

    /// Storing is the one round trip a block on the tip takes.
    #[tokio::test]
    async fn the_service_goes_on_while_a_block_is_stored() {
        let (secret_key, note) = note();
        let chain = genesis_cryptarchia(note);
        let genesis = chain.tip();
        let (block, _) = two_blocks(&chain, &note, secret_key);
        let block_id = block.header().id();
        let (storage_tx, mut storage_rx) = mpsc::channel(16);
        let (service, handle) = service_on_storage(
            storage_tx,
            Following,
            chain,
            block.header().slot(),
            Duration::ZERO,
        );
        tokio::spawn(service.process_following());

        let applied = handle.apply(block).await;
        let request = timeout(REPLY_TIMEOUT, storage_rx.recv()).await.unwrap();
        let Some(StorageMsg::StoreBlockData { response_tx, .. }) = request else {
            panic!("the block should be stored first");
        };

        assert_eq!(handle.info().await.tip, genesis);

        response_tx.send(Ok(())).unwrap();
        assert_eq!(replied(applied).await.unwrap().tip, block_id);
        assert!(storage_rx.try_recv().is_err());
    }

    /// Blocks a commit left stale go from storage with the next block's
    /// preparation, by when the chain without them is committed. That
    /// block's commit doesn't wait on storage.
    #[tokio::test]
    async fn blocks_left_to_delete_go_with_the_next_block() {
        let (secret_key, note) = note();
        let chain = genesis_cryptarchia(note);
        let (block, _) = two_blocks(&chain, &note, secret_key);
        let block_id = block.header().id();
        let (storage_tx, mut storage_rx) = mpsc::channel(16);
        let (mut service, handle) = service_on_storage(
            storage_tx,
            Following,
            chain,
            block.header().slot(),
            Duration::ZERO,
        );
        service
            .storage_blocks_to_remove
            .insert(HeaderId::from([1; 32]));
        let mut committed = service.new_block_subscription_sender.subscribe();
        tokio::spawn(service.process_following());

        let applied = handle.apply(block).await;
        let request = timeout(REPLY_TIMEOUT, storage_rx.recv()).await.unwrap();
        let Some(StorageMsg::StoreBlockData { response_tx, .. }) = request else {
            panic!("the block should be stored first");
        };
        response_tx.send(Ok(())).unwrap();
        let request = timeout(REPLY_TIMEOUT, storage_rx.recv()).await.unwrap();
        let Some(StorageMsg::RemoveBlocks {
            header_ids,
            response_tx,
        }) = request
        else {
            panic!("the blocks left to delete should be deleted next");
        };
        assert_eq!(header_ids, [HeaderId::from([1; 32])]);
        response_tx.send(Ok(())).unwrap();

        assert_eq!(replied(applied).await.unwrap().tip, block_id);
        assert_eq!(committed.try_recv().unwrap().block_id, block_id);
    }

    /// The stale block and the one left from before, for a storage that answers
    /// `reply` to deleting them, and what the deletion leaves to remove.
    async fn deletion_answered_with(
        reply: Result<(), String>,
    ) -> (HeaderId, HeaderId, HashSet<HeaderId>) {
        let (storage_tx, mut storage_rx) = mpsc::channel(1);
        let storage = StorageApi::<TestTx>::new(OutboundRelay::new(storage_tx));
        tokio::spawn(async move {
            let Some(StorageMsg::RemoveBlocks { response_tx, .. }) = storage_rx.recv().await else {
                panic!("the blocks should be removed");
            };
            response_tx.send(reply).unwrap();
        });
        let (stale, left_from_before) = (HeaderId::from([1; 32]), HeaderId::from([2; 32]));

        let remaining = delete_stale_blocks_from_storage(
            iter::once(stale),
            &HashSet::from([left_from_before]),
            &storage,
        )
        .await;
        (stale, left_from_before, remaining)
    }

    #[tokio::test]
    async fn deleted_blocks_are_forgotten() {
        let (_, _, remaining) = deletion_answered_with(Ok(())).await;

        assert_eq!(remaining, HashSet::new());
    }

    #[tokio::test]
    async fn blocks_that_could_not_be_deleted_are_kept_for_later() {
        let (stale, left_from_before, remaining) =
            deletion_answered_with(Err("storage failure".to_owned())).await;

        assert_eq!(remaining, HashSet::from([stale, left_from_before]));
    }

    #[tokio::test]
    async fn nothing_to_delete_leaves_storage_alone() {
        let (storage_tx, mut storage_rx) = mpsc::channel(1);
        let storage = StorageApi::<TestTx>::new(OutboundRelay::new(storage_tx));

        delete_stale_blocks_from_storage(iter::empty(), &HashSet::new(), &storage).await;

        assert!(storage_rx.try_recv().is_err());
    }

    /// Going online changes the chain, and the block would undo that by
    /// replacing it with the copy it was prepared on.
    #[test]
    fn going_online_waits_for_the_block_underway() {
        runtime().block_on(async {
            let (secret_key, note) = note();
            let chain = genesis_cryptarchia(note);
            let (block, _) = two_blocks(&chain, &note, secret_key);
            let block_id = block.header().id();
            let bootstrap_period = Duration::from_millis(50);
            let (service, handle) = service_in(
                ProlongedBootstrapPeriod,
                chain,
                block.header().slot(),
                bootstrap_period,
            );
            tokio::spawn(async move {
                service
                    .process_prolonged_bootstrap_period()
                    .await
                    .process_following()
                    .await;
            });
            let release = hold_block_verification();

            let applied = handle.apply(block).await;
            sleep(bootstrap_period * 4).await;
            handle.send(ConsensusMsg::LastRoundDone).await;
            sleep(SETTLE_TIME).await;
            assert_eq!(handle.info().await.state, State::Bootstrapping);

            drop(release);
            assert!(replied(applied).await.is_ok());
            sleep(SETTLE_TIME).await;
            let info = handle.info().await;
            assert_eq!(info.state, State::Online);
            assert_eq!(info.tip, block_id);
        });
    }

    type SdpQueryFixtureRegistry = HashMap<ServiceType, HashMap<DeclarationId, &'static str>>;

    /// The live registry of each state, and the snapshot each state holds for
    /// the epoch of a slot.
    struct SdpQueryFixture {
        tip: HeaderId,
        live: HashMap<HeaderId, SdpQueryFixtureRegistry>,
        snapshots: HashMap<(HeaderId, Slot), SdpQueryFixtureRegistry>,
    }

    impl SdpQuerySource for SdpQueryFixture {
        type Declaration = &'static str;

        fn tip_state_id(&self) -> HeaderId {
            self.tip
        }

        fn live_declarations_at(
            &self,
            state_id: HeaderId,
        ) -> HashMap<DeclarationId, Self::Declaration> {
            self.live
                .get(&state_id)
                .into_iter()
                .flat_map(HashMap::values)
                .flat_map(|declarations| declarations.iter())
                .map(|(id, declaration)| (*id, *declaration))
                .collect()
        }

        fn snapshot_declaration_at(
            &self,
            state_id: HeaderId,
            slot: Slot,
            id: &DeclarationId,
        ) -> Option<Self::Declaration> {
            self.snapshots
                .get(&(state_id, slot))?
                .values()
                .find_map(|declarations| declarations.get(id).copied())
        }

        fn snapshot_declarations_at(
            &self,
            state_id: HeaderId,
            slot: Slot,
            service_type: ServiceType,
        ) -> Option<HashMap<DeclarationId, Self::Declaration>> {
            self.snapshots
                .get(&(state_id, slot))?
                .get(&service_type)
                .cloned()
        }
    }

    /// The live query reads the tip's registry. The finalized queries read
    /// the snapshot the tip holds for the epoch of the clock's slot, not the
    /// tip's registry and not the LIB's. Missing values stay absent, while an
    /// existing empty service registry stays successful.
    #[test]
    fn finalized_sdp_queries_read_the_snapshot_of_the_clock_slot() {
        let id = DeclarationId([9; 32]);
        let tip_id = HeaderId::from([2; 32]);
        let lib_id = HeaderId::from([1; 32]);
        let clock = Slot::from(40);
        let registry = |declaration| {
            HashMap::from([(
                ServiceType::BlendNetwork,
                HashMap::from([(id, declaration)]),
            )])
        };
        let source = SdpQueryFixture {
            tip: tip_id,
            live: HashMap::from([
                (tip_id, registry("tip declaration B")),
                (lib_id, registry("LIB declaration C")),
            ]),
            snapshots: HashMap::from([
                ((tip_id, clock), registry("snapshot declaration A")),
                ((lib_id, clock), registry("LIB snapshot declaration D")),
            ]),
        };

        assert_eq!(
            source.live_sdp_declarations().get(&id),
            Some(&"tip declaration B"),
            "the live declaration query returns the tip's registry"
        );
        assert_eq!(
            source.finalized_sdp_declaration(clock, &id),
            Some("snapshot declaration A"),
            "the finalized by-ID query returns the tip's snapshot"
        );
        assert_eq!(
            source.finalized_sdp_declarations(clock, ServiceType::BlendNetwork),
            Some(HashMap::from([(id, "snapshot declaration A")]))
        );
        assert_eq!(
            source.finalized_sdp_declaration(clock, &DeclarationId([8; 32])),
            None,
            "a missing declaration is an absence/error, not an empty result"
        );
        let missing_service_source = SdpQueryFixture {
            tip: tip_id,
            live: HashMap::new(),
            snapshots: HashMap::from([((tip_id, clock), HashMap::new())]),
        };
        assert_eq!(
            missing_service_source.finalized_sdp_declarations(clock, ServiceType::BlendNetwork),
            None,
            "a missing service registry is an absence/error"
        );
        let empty_service_source = SdpQueryFixture {
            tip: tip_id,
            live: HashMap::new(),
            snapshots: HashMap::from([(
                (tip_id, clock),
                HashMap::from([(ServiceType::BlendNetwork, HashMap::new())]),
            )]),
        };
        assert_eq!(
            empty_service_source.finalized_sdp_declarations(clock, ServiceType::BlendNetwork),
            Some(HashMap::<DeclarationId, &'static str>::new()),
            "an existing service with no declarations is distinct from absence"
        );
    }

    #[test]
    fn epoch_state_query_sources_are_bounded_and_retired_after_lib() {
        let source_tip_id = HeaderId::from([1; 32]);
        let source_lib_id = HeaderId::from([2; 32]);
        let mut tracker = EpochStateQuerySourceTracker::default();

        for requested_slot in (0u32..).take(MAX_QUERY_SOURCES_PER_TIP + 1) {
            tracker.record(
                source_tip_id,
                EpochStateQuerySource {
                    requested_epoch: Epoch::new(requested_slot),
                    requested_slot: u64::from(requested_slot).into(),
                    source_tip_slot: 10.into(),
                    source_lib_id,
                    source_lib_slot: 9.into(),
                },
            );
        }

        let sources = tracker
            .take_for_tip(&source_tip_id)
            .expect("source tip should be tracked");
        assert_eq!(sources.len(), MAX_QUERY_SOURCES_PER_TIP);
        assert_eq!(sources[0].requested_slot, 1.into());

        tracker.record(
            source_tip_id,
            EpochStateQuerySource {
                requested_epoch: Epoch::new(1),
                requested_slot: 1.into(),
                source_tip_slot: 10.into(),
                source_lib_id,
                source_lib_slot: 9.into(),
            },
        );
        tracker.retire_behind_lib(10.into());
        assert!(tracker.take_for_tip(&source_tip_id).is_none());
    }
}
