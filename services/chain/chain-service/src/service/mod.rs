//! The chain service and its operations, shared by all [`crate::phases`].

pub mod phases;

use core::fmt::Debug;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    pin::Pin,
    time::Duration,
};

use futures::{Stream, StreamExt as _, future::join_all, stream};
use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_chain_broadcast_service::{BlockBroadcastMsg, BlockInfo};
use lb_core::{
    block::{Block, SignedHeader, TxInBlock, UncleHeaders},
    header::HeaderId,
    mantle::{
        OpRef, TxHash,
        ledger::verification_mode::StandardMode,
        traits::{Hashable, MantleTx, PreverifiedMantleTransaction, SignedMantleTx, StorageSize},
        transactions::states::Preverified,
    },
    sdp::{Declaration, DeclarationId, ServiceType},
};
use lb_cryptarchia_engine::{Epoch, PrunedBlocks, Slot};
use lb_cryptarchia_sync::{BlocksUnavailableReason, ProviderResponse, TipResponseFailureReason};
use lb_ledger::config::{config_for_slot, stake_distribution_snapshot};
use lb_log_targets::diagnostic::BLEND_REACHABILITY;
use lb_network_service::message::ChainSyncEvent;
use lb_storage_service::api::StorageApi;
use overwatch::{DynError, services::relay::InboundRelay};
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{debug, error, info, instrument, trace, warn};

use crate::{
    AppliedBlock, BlendDeclarationStatus, BlendRewards, BlendStatus, BlockWithVerifiedHeader,
    ChainServiceInfo, ConsensusMsg, Cryptarchia, EpochStateQueryResult, Error, LOG_TARGET,
    LibUpdate, ProcessedBlockEvent, PrunedBlocksInfo, Query, metrics,
    notifier::ChainOnlineNotifier,
    relays::{BroadcastRelay, CryptarchiaConsensusRelays},
    states::RecoveryRecorder,
    sync::block_provider::BlockProvider,
};

pub struct ProcessBlockOutcome<Tx> {
    pub pruned_blocks: PrunedBlocks<HeaderId>,
    pub reorged_block_ids: Vec<HeaderId>,
    pub reorged_txs: Vec<TxInBlock<Tx>>,
    pub newly_canonical_txs: HashMap<TxHash, Slot>,
}

// Source tips normally leave this map when they pass the LIB. These small
// limits also protect the diagnostic path during a long LIB stall.
const MAX_QUERY_SOURCES_PER_TIP: usize = 8;
const MAX_QUERY_SOURCE_TIPS: usize = 64;

/// Shared implementation for the live-tip and finalized-LIB declaration
/// queries. The test fixture exercises these same methods against two state
/// snapshots, so a query cannot accidentally bypass the tip/LIB selection.
trait SdpQuerySource {
    type Declaration: Clone;

    fn tip_state_id(&self) -> HeaderId;
    fn lib_state_id(&self) -> HeaderId;
    fn live_declarations_at(&self, state_id: HeaderId)
    -> HashMap<DeclarationId, Self::Declaration>;
    fn finalized_declaration_at(
        &self,
        state_id: HeaderId,
        id: &DeclarationId,
    ) -> Option<Self::Declaration>;
    fn finalized_declarations_at(
        &self,
        state_id: HeaderId,
        service_type: ServiceType,
    ) -> Option<HashMap<DeclarationId, Self::Declaration>>;

    fn live_sdp_declarations(&self) -> HashMap<DeclarationId, Self::Declaration> {
        self.live_declarations_at(self.tip_state_id())
    }

    fn finalized_sdp_declaration(&self, id: &DeclarationId) -> Option<Self::Declaration> {
        self.finalized_declaration_at(self.lib_state_id(), id)
    }

    fn finalized_sdp_declarations(
        &self,
        service_type: ServiceType,
    ) -> Option<HashMap<DeclarationId, Self::Declaration>> {
        self.finalized_declarations_at(self.lib_state_id(), service_type)
    }
}

impl SdpQuerySource for Cryptarchia {
    type Declaration = Declaration;

    fn tip_state_id(&self) -> HeaderId {
        self.tip()
    }

    fn lib_state_id(&self) -> HeaderId {
        self.lib()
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

    fn finalized_declaration_at(
        &self,
        state_id: HeaderId,
        id: &DeclarationId,
    ) -> Option<Self::Declaration> {
        self.ledger
            .state(&state_id)?
            .mantle_ledger()
            .sdp
            .get_declaration(id)
            .cloned()
    }

    fn finalized_declarations_at(
        &self,
        state_id: HeaderId,
        service_type: ServiceType,
    ) -> Option<HashMap<DeclarationId, Self::Declaration>> {
        let declarations = self
            .ledger
            .state(&state_id)?
            .mantle_ledger()
            .sdp
            .get_declarations_by_service(service_type)?;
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
pub struct Service<Phase, Tx>
where
    Phase: phases::Phase,
    Tx: PreverifiedMantleTransaction + Clone + Eq + Debug,
{
    phase: Phase,
    cryptarchia: Cryptarchia,
    inbound_relay: InboundRelay<ConsensusMsg<Tx>>,
    recovery_recorder: RecoveryRecorder,
    new_block_subscription_sender: broadcast::Sender<ProcessedBlockEvent>,
    lib_subscription_sender: broadcast::Sender<LibUpdate>,
    chain_online_notifier: ChainOnlineNotifier,
    current_slot: Slot,
    storage_blocks_to_remove: HashSet<HeaderId>,
    relays: CryptarchiaConsensusRelays<Tx>,
    sync_blocks_provider: BlockProvider<Tx>,
    slot_timer: lb_time_service::EpochSlotTickStream,
    state_recording_timer: tokio::time::Interval,
    prolonged_bootstrap_period: Duration,
    epoch_state_query_sources: EpochStateQuerySourceTracker,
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
    fn with_phase<NextPhase: phases::Phase>(self, phase: NextPhase) -> Service<NextPhase, Tx> {
        Service {
            phase,
            cryptarchia: self.cryptarchia,
            inbound_relay: self.inbound_relay,
            recovery_recorder: self.recovery_recorder,
            new_block_subscription_sender: self.new_block_subscription_sender,
            lib_subscription_sender: self.lib_subscription_sender,
            chain_online_notifier: self.chain_online_notifier,
            current_slot: self.current_slot,
            storage_blocks_to_remove: self.storage_blocks_to_remove,
            relays: self.relays,
            sync_blocks_provider: self.sync_blocks_provider,
            slot_timer: self.slot_timer,
            state_recording_timer: self.state_recording_timer,
            prolonged_bootstrap_period: self.prolonged_bootstrap_period,
            epoch_state_query_sources: self.epoch_state_query_sources,
        }
    }

    /// Apply a block whose header is verified to the chain and reply with the
    /// result.
    async fn apply_block_and_reply(
        &mut self,
        block: BlockWithVerifiedHeader<Tx>,
        reply_channel: oneshot::Sender<Result<AppliedBlock<Tx>, Error>>,
    ) {
        match self.process_block_and_update_state(block).await {
            Ok(outcome) => {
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
                reply_channel.send(Err(e)).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send process block error through channel");
                });
            }
        }
    }

    /// Process a block and update the service state accordingly.
    ///
    /// On error, the service state is not mutated.
    async fn process_block_and_update_state(
        &mut self,
        block: BlockWithVerifiedHeader<Tx>,
    ) -> Result<ProcessBlockOutcome<Tx>, Error> {
        let previous_lib_slot = self.cryptarchia.lib_branch().slot();
        let outcome = process_block(
            &mut self.cryptarchia,
            block,
            &self.relays,
            &self.new_block_subscription_sender,
            &self.lib_subscription_sender,
            Some((&mut self.recovery_recorder, &self.storage_blocks_to_remove)),
        )
        .await?;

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

        self.storage_blocks_to_remove = delete_stale_blocks_from_storage(
            outcome.pruned_blocks.stale_blocks().copied(),
            &self.storage_blocks_to_remove,
            self.relays.storage(),
        )
        .await;

        Ok(outcome)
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

    /// Serve a read-only query. Available in every phase.
    #[expect(clippy::too_many_lines, reason = "TODO: refactor into funcs")]
    async fn process_query(&mut self, query: Query) {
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
                let declaration = self.cryptarchia.finalized_sdp_declaration(&declaration_id);
                reply_channel.send(declaration).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send finalized SDP declaration through channel");
                });
            }
            Query::GetFinalizedSdpDeclarations {
                service_type,
                reply_channel,
            } => {
                let declarations = self.cryptarchia.finalized_sdp_declarations(service_type);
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
                let events = self
                    .relays
                    .storage()
                    .get_block_events(&id)
                    .await
                    .map_err(|error| {
                        warn!(
                            target: LOG_TARGET,
                            block_id = %id,
                            %error,
                            "Failed to load block events"
                        );
                        Error::Storage(format!("Failed to load events for block {id}: {error}"))
                    });
                reply_channel.send(events).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send block events through channel");
                });
            }
            Query::VerifyHeader {
                header,
                uncle_headers,
                signature,
                reply_channel,
            } => {
                let result = self.cryptarchia.verify_header(
                    *header,
                    *uncle_headers,
                    *signature,
                    self.current_slot,
                );
                reply_channel.send(result).unwrap_or_else(|_| {
                    error!(target: LOG_TARGET, "Could not send header verification result through channel");
                });
            }
            Query::SelectUncles {
                parent,
                slot,
                reply_channel,
            } => {
                let uncles = self.select_uncles(parent, slot).await;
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
            zk_id: declaration.zk_id,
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
    /// many as the era of `slot` allows.
    async fn select_uncles(&self, parent: HeaderId, slot: Slot) -> UncleHeaders {
        let Some(parent_branch) = self.cryptarchia.consensus.branches().get(&parent) else {
            return UncleHeaders::empty();
        };

        let mut uncles = Vec::new();
        for candidate in self
            .cryptarchia
            .consensus
            .select_uncles(parent_branch, slot)
        {
            // Every block accepted into the block tree is persisted, so a
            // candidate must be loadable. Even if not, a proposal is still
            // valid with fewer uncles.
            let block = match self.relays.storage().try_get_block(&candidate.id()).await {
                Ok(Some(block)) => block,
                Ok(None) => {
                    error!(target: LOG_TARGET, candidate = ?candidate.id(), "uncle candidate not found in storage");
                    continue;
                }
                Err(error) => {
                    error!(target: LOG_TARGET, candidate = ?candidate.id(), %error, "failed to load uncle candidate");
                    continue;
                }
            };
            uncles.push(SignedHeader::new(
                block.header().clone(),
                *block.signature(),
            ));
        }

        let max_uncles = self
            .cryptarchia
            .ledger
            .era_schedule()
            .at_slot(slot)
            .parameters
            .consensus_config
            .max_uncles();
        UncleHeaders::try_new(uncles, max_uncles)
            .expect("at most as many uncles as the era allows are selected")
    }

    /// Record the current service state.
    pub(crate) async fn record_recovery_state(&mut self) {
        if let Err(error) = self
            .store_recovery_state(BTreeMap::new(), self.storage_blocks_to_remove.clone())
            .await
        {
            error!(target: LOG_TARGET, %error, "Failed to record chain recovery state");
        }
    }

    async fn store_recovery_state(
        &mut self,
        immutable_blocks: BTreeMap<Slot, HeaderId>,
        storage_blocks_to_remove: HashSet<HeaderId>,
    ) -> Result<(), Error> {
        let (recovery_writes, checkpoint_lib_height) = self
            .recovery_recorder
            .prepare(&self.cryptarchia, storage_blocks_to_remove)
            .await?;

        self.relays
            .storage()
            .store_immutable_block_ids_and_recovery(immutable_blocks, recovery_writes)
            .await
            .map_err(|error| {
                Error::Storage(format!("Failed to store chain recovery state: {error}"))
            })?;

        self.recovery_recorder.mark_committed(checkpoint_lib_height);

        Ok(())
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
        returned_aged_utxo_root = ?result.epoch_state.utxo_merkle_root(),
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
#[expect(clippy::allow_attributes_without_reason)]
#[instrument(
    target = LOG_TARGET,
    level = "debug",
    skip(cryptarchia, block, relays, new_block_subscription_sender, lib_broadcaster, recovery),
    fields(block_id = %block.header().id(), tx_count = block.transactions_iter().count())
)]
pub async fn process_block<Tx>(
    cryptarchia: &mut Cryptarchia,
    block: BlockWithVerifiedHeader<Tx>,
    relays: &CryptarchiaConsensusRelays<Tx>,
    new_block_subscription_sender: &broadcast::Sender<ProcessedBlockEvent>,
    lib_broadcaster: &broadcast::Sender<LibUpdate>,
    recovery: Option<(&mut RecoveryRecorder, &HashSet<HeaderId>)>,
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
{
    debug!(target: LOG_TARGET, "Received proposal with ID: {:?}", block.header().id());
    let header = block.header().clone();
    let prev_lib = cryptarchia.lib();

    let mut candidate = cryptarchia.clone();
    let applied = candidate.try_apply_block_with_state_retention(&block)?;
    let block = Block::from(block);
    let new_lib = candidate.lib();

    let tx_count = block.transactions_iter().count();

    let immutable_blocks = immutable_blocks_index(
        &applied.pruned_blocks,
        Some(prev_lib),
        new_lib,
        candidate.consensus.lib_branch().slot(),
    );

    let (recovery_writes, checkpoint_lib_height) = match &recovery {
        Some((recorder, pending)) => {
            let mut pending = (*pending).clone();
            pending.extend(applied.pruned_blocks.stale_blocks().copied());

            recorder.prepare(&candidate, pending).await?
        }
        None => (Vec::new(), None),
    };

    relays
        .storage()
        .store_block_data_and_recovery(
            header.id(),
            header.parent(),
            block.clone(),
            applied.events,
            immutable_blocks,
            recovery_writes,
        )
        .await
        .map_err(|e| Error::Storage(format!("Failed to store block data: {e}")))?;

    if let Some((recorder, _)) = recovery {
        recorder.mark_committed(checkpoint_lib_height);
    }

    log_newly_canonical_blocks(
        &candidate,
        &block,
        &applied.newly_canonical_blocks,
        relays.storage(),
    )
    .await;
    candidate.prune_ledger_states(applied.pruned_blocks.all());
    *cryptarchia = candidate;
    metrics::emit_block_transactions_metric(tx_count);

    let processed_block_event = {
        let tip = cryptarchia.tip_branch();
        let lib = cryptarchia.lib_branch();
        ProcessedBlockEvent {
            block_id: header.id(),
            block_slot: header.slot(),
            tip: tip.id(),
            tip_slot: tip.slot(),
            lib: lib.id(),
            lib_slot: lib.slot(),
        }
    };
    if let Err(e) = new_block_subscription_sender.send(processed_block_event) {
        debug!(target: LOG_TARGET, "No new-block subscribers to notify: {e}");
    }

    if prev_lib != new_lib {
        log_lib_advanced(
            &prev_lib,
            &new_lib,
            applied.pruned_blocks.stale_blocks().count(),
            applied.pruned_blocks.immutable_blocks().len(),
            applied.reorged_blocks.len(),
        );

        notify_lib_update(
            cryptarchia,
            &applied.pruned_blocks,
            relays.broadcast_relay(),
            lib_broadcaster,
        )
        .await;
    }

    let newly_canonical_txs: HashMap<_, _> =
        newly_canonical_txs(&block, &applied.newly_canonical_blocks, relays.storage())
            .await
            .collect();
    let reorged_txs = reorged_txs(
        applied.reorged_blocks.iter(),
        &newly_canonical_txs,
        relays.storage(),
    )
    .await;

    Ok(ProcessBlockOutcome {
        pruned_blocks: applied.pruned_blocks,
        reorged_block_ids: applied.reorged_blocks.iter().copied().collect(),
        reorged_txs: reorged_txs.collect(),
        newly_canonical_txs,
    })
}

/// Read stored blocks for the transaction update, skipping unavailable bodies.
async fn load_blocks<'a, Tx>(
    block_ids: impl Iterator<Item = &'a HeaderId>,
    storage: &StorageApi<Tx>,
) -> impl Iterator<Item = Block<Tx>>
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
    join_all(block_ids.map(async move |block_id| {
        match storage.try_get_block(block_id).await {
            Ok(Some(block)) => Some(block),
            Ok(None) => {
                warn!(target: LOG_TARGET, %block_id, "Block not found in storage for transaction update");
                None
            }
            Err(error) => {
                error!(target: LOG_TARGET, %block_id, %error, "Failed to read block for transaction update");
                None
            }
        }
    }))
    .await
    .into_iter()
    .flatten()
}

/// Tx hashes carried by `newly_canonical_blocks`, each with the slot of the
/// block carrying it.
///
/// If `applied_block` is among the `newly_canonical_blocks`, its txs are loaded
/// from `applied_block` instead of storage. This saves a storage read in the
/// common case where the applied block extends the tip, which is the only newly
/// canonical block then.
async fn newly_canonical_txs<Tx>(
    applied_block: &Block<Tx>,
    newly_canonical_blocks: &[HeaderId],
    storage: &StorageApi<Tx>,
) -> impl Iterator<Item = (TxHash, Slot)>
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
    // Gather txs from all newly canonical blocks except `applied_block`.
    let applied_block_id = applied_block.header().id();
    let early_txs = load_blocks(
        newly_canonical_blocks
            .iter()
            .filter(move |block_id| **block_id != applied_block_id),
        storage,
    )
    .await
    .flat_map(|block| {
        let slot = block.header().slot();
        block
            .into_transactions()
            .into_iter()
            .map(move |tx| (tx.hash(), slot))
    });

    // Gather txs from `applied_block` if it's among the newly canonical blocks.
    let applied_slot = applied_block.header().slot();
    let applied_txs = newly_canonical_blocks
        .contains(&applied_block_id)
        .then(|| applied_block.transactions_iter())
        .into_iter()
        .flatten()
        .map(move |tx| (tx.hash(), applied_slot));

    // Return all gathered txs.
    early_txs.chain(applied_txs)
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

async fn log_newly_canonical_blocks<Tx>(
    cryptarchia: &Cryptarchia,
    applied_block: &Block<Tx>,
    newly_canonical_blocks: &[HeaderId],
    storage: &StorageApi<Tx>,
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
        let canonical_block = if *block_id == applied_block.header().id() {
            Some(applied_block.clone())
        } else {
            match storage.try_get_block(block_id).await {
                Ok(block) => block,
                Err(error) => {
                    warn!(
                        target: LOG_TARGET,
                        diagnostic = BLEND_REACHABILITY,
                        event = "canonical_diagnostic_block_unavailable",
                        %block_id,
                        %error,
                        "Could not read a newly canonical block for diagnostics"
                    );
                    continue;
                }
            }
        };
        let Some(canonical_block) = canonical_block else {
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
            &canonical_block,
        );
        log_canonical_blend_snapshots(cryptarchia, &canonical_block);
        log_canonical_tsi_transition(cryptarchia, &canonical_block);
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
) -> impl Stream<Item = Result<HeaderId, Error>>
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
{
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
                    .map_err(|source| Error::StorageRead {
                        context: format!("Failed to load parent of block {current}"),
                        source,
                    })?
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
) -> HashSet<HeaderId>
where
    Tx: Clone
        + Eq
        + Serialize
        + DeserializeOwned
        + BinaryEncode
        + BinaryDecode<Context = u32>
        + Hashable<Hash = TxHash>
        + StorageSize,
{
    match delete_blocks_from_storage(
        stale_blocks.chain(additional_blocks.iter().copied()),
        storage,
    )
    .await
    {
        // No blocks failed to be deleted.
        Ok(()) => HashSet::new(),
        // We retain the blocks that failed to be deleted.
        Err(failed_blocks) => failed_blocks
            .into_iter()
            .map(|(block_id, _)| block_id)
            .collect(),
    }
}

/// Send a bulk blocks deletion request to the storage adapter.
///
/// If no request fails, the method returns `Ok()`.
/// If any request fails, the header ID and the generated error for each
/// failing request are collected and returned as part of the `Err`
/// result.
async fn delete_blocks_from_storage<Headers, Tx>(
    block_headers: Headers,
    storage: &StorageApi<Tx>,
) -> Result<(), Vec<(HeaderId, DynError)>>
where
    Headers: Iterator<Item = HeaderId> + Send,
    Tx: Clone
        + Eq
        + Serialize
        + DeserializeOwned
        + BinaryEncode
        + BinaryDecode<Context = u32>
        + Hashable<Hash = TxHash>
        + StorageSize,
{
    let blocks_to_delete = block_headers.collect::<Vec<_>>();
    let block_deletion_outcomes = blocks_to_delete.iter().copied().zip(
        storage
            .remove_blocks(blocks_to_delete.iter().copied())
            .await,
    );

    let errors: Vec<_> = block_deletion_outcomes
        .filter_map(|(block_id, outcome)| match outcome {
            Ok(Some(_)) => {
                debug!(
                    target: LOG_TARGET,
                    "Block {block_id:#?} successfully deleted from storage."
                );
                None
            }
            Ok(None) => {
                trace!(
                    target: LOG_TARGET,
                    "Block {block_id:#?} was not found in storage."
                );
                None
            }
            Err(e) => {
                error!(
                    target: LOG_TARGET,
                    "Error deleting block {block_id:#?} from storage: {e}."
                );
                Some((block_id, e))
            }
        })
        .collect();

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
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

async fn notify_lib_update(
    cryptarchia: &Cryptarchia,
    pruned_blocks: &PrunedBlocks<HeaderId>,
    broadcast_relay: &BroadcastRelay,
    lib_broadcaster: &broadcast::Sender<LibUpdate>,
) {
    let new_lib = cryptarchia.lib();
    let finalized_block = BlockInfo {
        height: cryptarchia.lib_branch().length(),
        header_id: new_lib,
    };

    if let Err(error) = broadcast_relay
        .send(BlockBroadcastMsg::BroadcastFinalizedBlock(finalized_block))
        .await
    {
        warn!(target: LOG_TARGET, "Failed to notify finalized-block subscribers: {error}");
    }

    let lib_update = LibUpdate {
        new_lib,
        pruned_blocks: PrunedBlocksInfo {
            stale_blocks: pruned_blocks.stale_blocks().copied().collect(),
            immutable_blocks: pruned_blocks.immutable_blocks().clone(),
        },
    };

    if let Err(error) = lib_broadcaster.send(lib_update) {
        warn!(target: LOG_TARGET, "No LIB-update subscribers to notify: {error}");
    }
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
    use std::{num::NonZeroUsize, sync::Arc};

    use bytes::Bytes;
    use lb_core::{era::ForkDigest, events::Events, mantle::SignedOps};
    use lb_storage_service::StorageMsg;
    use lb_time_service::backends::SystemTimeBackend;
    use overwatch::services::relay::{OutboundRelay, Relay};

    use super::*;
    use crate::{
        BlockProviderConfig, CryptarchiaConsensus, DEFAULT_CHECKPOINT_INTERVAL_BLOCKS,
        LibCheckpoint,
        api::{ApiError, CryptarchiaServiceApi},
        tests::{TestRuntimeServiceId, genesis_cryptarchia, spawn_storage_service, utxo},
    };

    #[tokio::test]
    async fn block_events_query_distinguishes_missing_and_corrupt_records() {
        type Tx = SignedOps<Preverified, StandardMode>;
        type Chain = CryptarchiaConsensus<Tx, SystemTimeBackend, TestRuntimeServiceId>;

        let id = HeaderId::from([1; 32]);
        let (_, leader_utxo) = utxo();
        let cryptarchia = genesis_cryptarchia(leader_utxo);
        let fork_digests = Arc::new(
            cryptarchia
                .ledger
                .era_schedule()
                .map(|_| ForkDigest::new([0; 32])),
        );
        let checkpoint = LibCheckpoint::from_cryptarchia_and_unpruned_blocks(
            &cryptarchia,
            HashSet::new(),
            &fork_digests,
        )
        .unwrap();
        let recovery_recorder = RecoveryRecorder::new(
            &checkpoint,
            fork_digests,
            DEFAULT_CHECKPOINT_INTERVAL_BLOCKS,
        );
        let chain_online_notifier = ChainOnlineNotifier::new(*cryptarchia.state());

        let (storage_tx, storage_rx) = mpsc::channel(1);
        let (_storage_task, _db_dir) = spawn_storage_service(storage_rx);
        let storage_relay = OutboundRelay::new(storage_tx);
        let storage = StorageApi::new(storage_relay.clone());
        let sync_blocks_provider = BlockProvider::new(
            storage.clone(),
            BlockProviderConfig {
                batch_size: NonZeroUsize::MIN,
            },
        );
        let (broadcast_tx, _broadcast_rx) = mpsc::channel(1);
        let (time_tx, _time_rx) = mpsc::channel(1);
        let relays = CryptarchiaConsensusRelays::new(
            OutboundRelay::new(broadcast_tx),
            storage,
            OutboundRelay::new(time_tx),
        );

        let relay = Relay::new(1);
        let api = CryptarchiaServiceApi::<Chain>::new(relay.outbound_relay);
        let mut service = Service {
            phase: phases::Following,
            cryptarchia,
            inbound_relay: relay.inbound_relay,
            recovery_recorder,
            new_block_subscription_sender: broadcast::channel(1).0,
            lib_subscription_sender: broadcast::channel(1).0,
            chain_online_notifier,
            current_slot: Slot::genesis(),
            storage_blocks_to_remove: HashSet::new(),
            relays,
            sync_blocks_provider,
            slot_timer: Box::pin(stream::pending()),
            state_recording_timer: tokio::time::interval(Duration::from_secs(1)),
            prolonged_bootstrap_period: Duration::ZERO,
            epoch_state_query_sources: EpochStateQuerySourceTracker::default(),
        };
        let chain_task = tokio::spawn(async move {
            for _ in 0..3 {
                let Some(ConsensusMsg::Query(query)) = service.inbound_relay.recv().await else {
                    panic!("expected a chain query");
                };
                service.process_query(query).await;
            }
        });
        let store_events = async |events: Bytes| {
            let (response_tx, reply) = oneshot::channel();
            storage_relay
                .send(StorageMsg::StoreBlockDataAndRecovery {
                    header_id: id,
                    parent_id: HeaderId::from([0; 32]),
                    block: Bytes::new(),
                    events,
                    immutable_ids: BTreeMap::new(),
                    recovery_writes: Vec::new(),
                    response_tx,
                })
                .await
                .unwrap();
            reply.await.unwrap().unwrap();
        };

        assert!(api.get_block_events(id).await.unwrap().is_none());

        store_events(Bytes::try_from(Events::new()).unwrap()).await;
        assert!(api.get_block_events(id).await.unwrap().unwrap().is_empty());

        let corrupt = Bytes::new();
        let decode_error = Events::try_from(corrupt.clone()).unwrap_err();
        store_events(corrupt).await;

        let error = api.get_block_events(id).await.unwrap_err();
        assert!(matches!(error, ApiError::Storage(reason)
                if reason == format!("Failed to load events for block {id}: {decode_error}")));
        chain_task.await.unwrap();
    }

    type SdpQueryFixtureStates =
        HashMap<HeaderId, HashMap<ServiceType, HashMap<DeclarationId, &'static str>>>;

    struct SdpQueryFixture {
        tip: HeaderId,
        lib: HeaderId,
        states: SdpQueryFixtureStates,
    }

    impl SdpQuerySource for SdpQueryFixture {
        type Declaration = &'static str;

        fn tip_state_id(&self) -> HeaderId {
            self.tip
        }

        fn lib_state_id(&self) -> HeaderId {
            self.lib
        }

        fn live_declarations_at(
            &self,
            state_id: HeaderId,
        ) -> HashMap<DeclarationId, Self::Declaration> {
            self.states
                .get(&state_id)
                .into_iter()
                .flat_map(HashMap::values)
                .flat_map(|declarations| declarations.iter())
                .map(|(id, declaration)| (*id, *declaration))
                .collect()
        }

        fn finalized_declaration_at(
            &self,
            state_id: HeaderId,
            id: &DeclarationId,
        ) -> Option<Self::Declaration> {
            self.states
                .get(&state_id)?
                .values()
                .find_map(|declarations| declarations.get(id).copied())
        }

        fn finalized_declarations_at(
            &self,
            state_id: HeaderId,
            service_type: ServiceType,
        ) -> Option<HashMap<DeclarationId, Self::Declaration>> {
            self.states.get(&state_id)?.get(&service_type).cloned()
        }
    }

    /// The same declaration query methods used by `Cryptarchia` read TIP for
    /// live queries and LIB for finalized queries. Missing values stay absent,
    /// while an existing empty service registry stays successful.
    #[test]
    fn finalized_sdp_queries_are_distinct_from_tip_registry_queries() {
        let id = DeclarationId([9; 32]);
        let tip_id = HeaderId::from([2; 32]);
        let lib_id = HeaderId::from([1; 32]);
        let source = SdpQueryFixture {
            tip: tip_id,
            lib: lib_id,
            states: HashMap::from([
                (
                    tip_id,
                    HashMap::from([(
                        ServiceType::BlendNetwork,
                        HashMap::from([(id, "tip declaration B")]),
                    )]),
                ),
                (
                    lib_id,
                    HashMap::from([(
                        ServiceType::BlendNetwork,
                        HashMap::from([(id, "finalized declaration A")]),
                    )]),
                ),
            ]),
        };

        assert_eq!(
            source.live_sdp_declarations().get(&id),
            Some(&"tip declaration B"),
            "the live declaration query returns TIP state B"
        );
        assert_eq!(
            source.finalized_sdp_declaration(&id),
            Some("finalized declaration A"),
            "the finalized by-ID query returns LIB state A"
        );
        assert_eq!(
            source.finalized_sdp_declarations(ServiceType::BlendNetwork),
            Some(HashMap::from([(id, "finalized declaration A")]))
        );
        assert_eq!(
            source.finalized_sdp_declaration(&DeclarationId([8; 32])),
            None,
            "a missing declaration is an absence/error, not an empty result"
        );
        let missing_service_source = SdpQueryFixture {
            tip: tip_id,
            lib: lib_id,
            states: HashMap::from([(lib_id, HashMap::new())]),
        };
        assert_eq!(
            missing_service_source.finalized_sdp_declarations(ServiceType::BlendNetwork),
            None,
            "a missing service registry is an absence/error"
        );
        let empty_service_source = SdpQueryFixture {
            tip: tip_id,
            lib: lib_id,
            states: HashMap::from([(
                lib_id,
                HashMap::from([(ServiceType::BlendNetwork, HashMap::new())]),
            )]),
        };
        assert_eq!(
            empty_service_source.finalized_sdp_declarations(ServiceType::BlendNetwork),
            Some(HashMap::<DeclarationId, &'static str>::new()),
            "an existing service with no declarations is distinct from absence"
        );
    }

    #[test]
    fn epoch_state_query_sources_are_bounded_and_retired_after_lib() {
        let source_tip_id = HeaderId::from([1; 32]);
        let source_lib_id = HeaderId::from([2; 32]);
        let mut tracker = EpochStateQuerySourceTracker::default();

        for requested_slot in 0..=MAX_QUERY_SOURCES_PER_TIP {
            tracker.record(
                source_tip_id,
                EpochStateQuerySource {
                    requested_epoch: Epoch::new(requested_slot as u32),
                    requested_slot: (requested_slot as u64).into(),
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
