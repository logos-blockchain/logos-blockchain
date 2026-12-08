pub mod api;
mod blend;
mod kms;
mod leadership;
mod mempool;
mod metrics;
mod relays;
mod tx_selection;
mod wallet;

use core::fmt::Debug;
use std::{fmt::Display, pin::Pin, sync::Arc};

use futures::{Stream, StreamExt as _, stream};
use lb_blend_service::message::proposal_diagnostic_timestamp_unix_ms;
use lb_chain_network_service::api::{ChainNetworkServiceApi, ChainNetworkServiceData};
use lb_chain_service::{
    Epoch,
    api::{CryptarchiaServiceApi, CryptarchiaServiceData},
};
use lb_core::{
    block::{Block, BlockTransactions, Error as BlockError, UncleHeaders},
    era::ForkFingerprint,
    header::HeaderId,
    mantle::{
        OpRef, SignedOps,
        ledger::verification_mode::StandardMode,
        traits::{Hashable, MantleTx, SignedMantleTx, StorageSize},
        transactions::{hash::TxHash, states::Preverified},
    },
    proofs::leader_proof::{Groth16LeaderProof, LeaderPrivate, LeaderProof as _},
    sdp::blend::PolEpochState,
};
use lb_cryptarchia_engine::{EraSchedule, Slot};
use lb_key_management_system_service::{api::KmsServiceApi, keys::Ed25519Key};
use lb_ledger::{
    ConsensusExcludedKeys, LedgerState,
    config::{EraScheduledConfig, config_for_slot},
};
use lb_log_targets::{chain, diagnostic::BLEND_REACHABILITY};
use lb_services_utils::{
    overwatch::{RecoveryData, RecoveryOperator, StorageRecoverySettings},
    wait_until_services_are_ready,
};
use lb_storage_service::{StorageService, recovery::StorageRecoveryBackend};
use lb_time_service::{SlotTick, TimeService, TimeServiceMessage, api::TimeServiceApi};
use lb_tx_service::{
    TxMempoolService,
    backend::{MemPool, RecoverableMempool},
    network::NetworkAdapter as MempoolNetworkAdapter,
    storage::MempoolStorageAdapter,
};
use lb_utils::tokio::task::spawn;
use lb_wallet_service::api::{WalletApi, WalletApiError};
use overwatch::{
    DynError, OpaqueServiceResourcesHandle,
    services::{AsServiceId, ServiceCore, ServiceData, relay::OutboundRelay, state::ServiceState},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::ReceiverStream;
use tracing::{Level, debug, error, info, instrument, span, trace};
use tracing_futures::Instrument as _;
use tx_selection::{TransactionSelection, select_transactions};

pub use crate::wallet::LeaderWalletConfig;
use crate::{
    blend::BlendAdapter,
    kms::PreloadKmsService,
    leadership::{SlotContext, build_proof_for, fetch_slot_context, search_for_winning_slots},
    mempool::{MempoolAdapter as _, adapter::MempoolAdapter},
    relays::CryptarchiaConsensusRelays,
};

fn log_sdp_activity_selected_for_proposal<Tx>(block: &Block<Tx>, ledger_state: &LedgerState)
where
    Tx: MantleTx,
{
    for (tx, active) in block.transactions_iter().flat_map(|tx| {
        tx.op_refs_iter().filter_map(move |op| match op {
            OpRef::SDPActive(active) => Some((tx, active)),
            _ => None,
        })
    }) {
        let provider_id = ledger_state
            .mantle_ledger()
            .sdp_ledger()
            .get_declaration(&active.declaration_id)
            .map(|declaration| declaration.provider_id);
        tracing::debug!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = "sdp_activity_selected_for_proposal",
            tx_id = %tx.hash(),
            provider_id = ?provider_id,
            declaration_id = %active.declaration_id,
            proof_epoch = u32::from(active.metadata.origin_epoch()),
            proposal_block_id = %block.header().id(),
            proposal_slot = u64::from(block.header().slot()),
            "Selected SDP activity transaction for proposal"
        );
    }
}

/// The per-subscriber stream of per-epoch winning slots. Each item carries the
/// state used to construct its stream and that epoch's stream of winning slots.
///
/// `Send` but not `Sync`: each item carries a [`WinningPolSlotStream`] of
/// `Send`-only per-slot futures (see [`WinningSlotFuture`]), so the handoff is
/// not `Sync`.
pub type WinningPolEpochSlotsStream =
    Pin<Box<dyn Stream<Item = WinningPolEpochSlots> + Send + Unpin>>;

pub struct WinningPolEpochSlots {
    pub epoch: Epoch,
    pub state: PolEpochState,
    pub slots: WinningPolSlotStream,
}

/// A single slot's leadership-proof work: a future resolving to that slot's
/// leadership private inputs if it is a winning slot, or `None` otherwise.
///
/// Boxed `Send` (not `Sync`): the KMS adapter is `#[async_trait]`, so the
/// futures it awaits are `Send`-only, which makes this future `!Sync`.
pub type WinningSlotFuture = Pin<Box<dyn Future<Output = Option<LeaderPrivate>> + Send>>;

/// A lazy stream of one epoch's per-slot leadership-proof work: one
/// [`WinningSlotFuture`] per slot in the epoch's range. The consumer drives the
/// futures and filters out the non-winning (`None`) slots.
pub type WinningPolSlotStream = Pin<Box<dyn Stream<Item = WinningSlotFuture> + Send + Unpin>>;

/// Number of epochs to buffer for late subscribers to the winning `PoL` slots
/// stream. Subscribers will almost certainly consume each epoch at some point,
/// so `2` is already a safe value for the buffer.
const WINNING_POL_EPOCH_HANDOFF_BUFFER_SIZE: usize = 2;
const SERVICE_ID: &str = "ChainLeader";

pub(crate) const LOG_TARGET: &str = chain::leader::ROOT;

#[derive(Debug, Error)]
pub enum Error {
    #[error("Ledger error: {0}")]
    Ledger(#[from] lb_ledger::LedgerError<HeaderId>),
    #[error("Consensus error: {0}")]
    Consensus(#[from] lb_cryptarchia_engine::Error<HeaderId>),
    #[error("Storage error: {0}")]
    Storage(String),
    #[error("Could not fetch block transactions: {0}")]
    FetchBlockTransactions(#[source] DynError),
    #[error("Failed to create valid block during proposal: {0}")]
    BlockCreation(#[from] BlockError),
    #[error("Wallet API error: {0}")]
    Wallet(#[from] Box<WalletApiError>),
    #[error("Mempool error: {0}")]
    Mempool(#[source] DynError),
    #[error("Chain service error: {0}")]
    ChainService(#[from] lb_chain_service::api::ApiError),
    #[error("Ledger state not found for {0:?}")]
    LedgerStateNotFound(HeaderId),
}

impl From<WalletApiError> for Error {
    fn from(error: WalletApiError) -> Self {
        Self::Wallet(Box::new(error))
    }
}

pub enum LeaderMsg {
    /// Subscribe to a stream of this node's winning `PoL` slots.
    ///
    /// The reply is a stream of per-epoch handoffs: one item per epoch, each
    /// carrying that epoch's lazy stream of winning slots. A dedicated
    /// background task scans the current epoch from the subscribe slot onward
    /// (and each later epoch in full).
    PotentialWinningPolEpochSlotStreamSubscribe {
        sender: oneshot::Sender<WinningPolEpochSlotsStream>,
    },
    Claim {
        sender: oneshot::Sender<Result<TxHash, Error>>,
    },
}

impl Debug for LeaderMsg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PotentialWinningPolEpochSlotStreamSubscribe { .. } => {
                f.write_str("PotentialWinningPolEpochSlotStreamSubscribe")
            }
            Self::Claim { .. } => f.write_str("Claim"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LeaderSettings {
    /// The ledger config and the fork fingerprint of every era.
    pub era_schedule: Arc<EraSchedule<(lb_ledger::Config, ForkFingerprint)>>,
    pub consensus_excluded_keys: ConsensusExcludedKeys,
    pub wallet_config: LeaderWalletConfig,
    pub recovery_data: RecoveryData,
}

impl StorageRecoverySettings for LeaderSettings {
    const RECOVERY_KEY_SUFFIX: &'static [u8] = b"chain-leader";

    fn recovery_data(&self) -> &RecoveryData {
        &self.recovery_data
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaderState {
    /// The schedule fingerprint the leader last reported: on its first start
    /// that of the era in progress, and from the first slot of the epoch after
    /// the one it starts in that of the last era of the schedule.
    pub last_reported_fingerprint: Option<ForkFingerprint>,
}

impl ServiceState for LeaderState {
    type Settings = LeaderSettings;
    type Error = core::convert::Infallible;

    fn from_settings(_settings: &Self::Settings) -> Result<Self, Self::Error> {
        Ok(Self::default())
    }
}

#[expect(clippy::allow_attributes_without_reason)]
pub struct CryptarchiaLeader<
    BlendService,
    Mempool,
    MempoolNetAdapter,
    TimeBackend,
    CryptarchiaService,
    ChainNetwork,
    Wallet,
    RuntimeServiceId,
> where
    BlendService: lb_blend_service::ServiceComponents,
    Mempool: RecoverableMempool<BlockId = HeaderId, Key = TxHash>,
    Mempool::Storage: MempoolStorageAdapter<RuntimeServiceId> + Clone + Send + Sync,
    Mempool::RecoveryState: Serialize + DeserializeOwned,
    Mempool::Settings: Clone,
    Mempool::Item: Clone + Eq + Debug + 'static,
    Mempool::Item: SignedMantleTx<Preverified, StandardMode>,
    MempoolNetAdapter:
        MempoolNetworkAdapter<RuntimeServiceId, Payload = Mempool::Item, Key = Mempool::Key>,
    <MempoolNetAdapter as MempoolNetworkAdapter<RuntimeServiceId>>::Settings: Send + Sync,
    TimeBackend: lb_time_service::backends::TimeBackend,
    TimeBackend::Settings: Clone + Send + Sync + 'static,
    CryptarchiaService: CryptarchiaServiceData,
    ChainNetwork: ChainNetworkServiceData,
    Wallet: lb_wallet_service::api::WalletServiceData,
{
    service_resources_handle: OpaqueServiceResourcesHandle<Self, RuntimeServiceId>,
    state: LeaderState,
}

impl<
    BlendService,
    Mempool,
    MempoolNetAdapter,
    TimeBackend,
    CryptarchiaService,
    ChainNetwork,
    Wallet,
    RuntimeServiceId,
> ServiceData
    for CryptarchiaLeader<
        BlendService,
        Mempool,
        MempoolNetAdapter,
        TimeBackend,
        CryptarchiaService,
        ChainNetwork,
        Wallet,
        RuntimeServiceId,
    >
where
    BlendService: lb_blend_service::ServiceComponents,
    Mempool: RecoverableMempool<BlockId = HeaderId, Key = TxHash>,
    Mempool::RecoveryState: Serialize + DeserializeOwned,
    Mempool::Storage: MempoolStorageAdapter<RuntimeServiceId> + Clone + Send + Sync,
    Mempool::Settings: Clone,
    Mempool::Item: SignedMantleTx<Preverified, StandardMode> + Clone + Eq + Debug,
    MempoolNetAdapter:
        MempoolNetworkAdapter<RuntimeServiceId, Payload = Mempool::Item, Key = Mempool::Key>,
    <MempoolNetAdapter as MempoolNetworkAdapter<RuntimeServiceId>>::Settings: Send + Sync,
    TimeBackend: lb_time_service::backends::TimeBackend,
    TimeBackend::Settings: Clone + Send + Sync + 'static,
    CryptarchiaService: CryptarchiaServiceData,
    ChainNetwork: ChainNetworkServiceData,
    Wallet: lb_wallet_service::api::WalletServiceData,
{
    type Settings = LeaderSettings;
    type State = LeaderState;
    type StateOperator =
        RecoveryOperator<StorageRecoveryBackend<Self::State, Self::Settings, RuntimeServiceId>>;
    type Message = LeaderMsg;
}

#[async_trait::async_trait]
impl<
    BlendService,
    Mempool,
    MempoolNetAdapter,
    TimeBackend,
    CryptarchiaService,
    ChainNetwork,
    Wallet,
    RuntimeServiceId,
> ServiceCore<RuntimeServiceId>
    for CryptarchiaLeader<
        BlendService,
        Mempool,
        MempoolNetAdapter,
        TimeBackend,
        CryptarchiaService,
        ChainNetwork,
        Wallet,
        RuntimeServiceId,
    >
where
    BlendService: ServiceData<
            Message = lb_blend_service::message::ProxyServiceMessage<
                lb_blend_service::message::ServiceMessage<BlendService::NodeId>,
            >,
        > + lb_blend_service::ServiceComponents<NodeId: Send + Sync>
        + Send
        + 'static,
    Mempool: MemPool<Item = SignedOps<Preverified, StandardMode>>
        + RecoverableMempool<BlockId = HeaderId, Key = TxHash>
        + Send
        + Sync
        + 'static,
    Mempool::Storage: MempoolStorageAdapter<RuntimeServiceId> + Clone + Send + Sync,
    Mempool::RecoveryState: Serialize + DeserializeOwned,
    Mempool::Settings: Clone + Send + Sync + 'static,
    Mempool::Item: Hashable<Hash = Mempool::Key>
        + Debug
        + Clone
        + Eq
        + Serialize
        + DeserializeOwned
        + Send
        + Sync
        + Unpin
        + 'static,
    Mempool::Item: SignedMantleTx<Preverified, StandardMode>,
    MempoolNetAdapter: MempoolNetworkAdapter<RuntimeServiceId, Payload = Mempool::Item, Key = Mempool::Key>
        + Send
        + Sync
        + 'static,
    <MempoolNetAdapter as MempoolNetworkAdapter<RuntimeServiceId>>::Settings: Send + Sync,
    TimeBackend: lb_time_service::backends::TimeBackend,
    TimeBackend::Settings: Clone + Send + Sync + 'static,
    CryptarchiaService: CryptarchiaServiceData<Tx = Mempool::Item> + 'static,
    ChainNetwork: ChainNetworkServiceData<Tx = Mempool::Item>,
    Wallet: lb_wallet_service::api::WalletServiceData + 'static,
    RuntimeServiceId: Debug
        + Clone
        + Send
        + Sync
        + Display
        + 'static
        + AsServiceId<Self>
        + AsServiceId<BlendService>
        + AsServiceId<StorageService<RuntimeServiceId>>
        + AsServiceId<
            TxMempoolService<
                MempoolNetAdapter,
                Mempool,
                Mempool::Storage,
                TimeBackend,
                RuntimeServiceId,
            >,
        >
        + AsServiceId<TimeService<TimeBackend, RuntimeServiceId>>
        + AsServiceId<CryptarchiaService>
        + AsServiceId<ChainNetwork>
        + AsServiceId<Wallet>
        + AsServiceId<PreloadKmsService<RuntimeServiceId>>,
{
    fn init(
        service_resources_handle: OpaqueServiceResourcesHandle<Self, RuntimeServiceId>,
        initial_state: Self::State,
    ) -> Result<Self, DynError> {
        Ok(Self {
            service_resources_handle,
            state: initial_state,
        })
    }

    #[expect(clippy::too_many_lines, reason = "TODO: Address this at some point.")]
    async fn run(mut self) -> Result<(), DynError> {
        // Create the API wrapper for chain service communication
        let cryptarchia_api = CryptarchiaServiceApi::<CryptarchiaService>::from_overwatch_handle(
            &self.service_resources_handle.overwatch_handle,
        )
        .await;

        wait_until_services_are_ready!(
            &self.service_resources_handle.overwatch_handle,
            None,
            TxMempoolService<_, _, _, _, _>,
            TimeService<_, _>,
            PreloadKmsService<_>,
            CryptarchiaService,
            ChainNetwork,
            BlendService,
            Wallet
        )
        .await?;

        // Wait until the chain becomes Online mode.
        // We should not propose blocks while the chain is in Bootstrapping
        // mode.
        info!(target: LOG_TARGET, "Waiting for chain to become online");
        cryptarchia_api
            .wait_until_chain_becomes_online()
            .await
            .expect("Waiting for chain to be online should succeed");
        info!(target: LOG_TARGET, "Chain is online. Starting block proposals.");

        // Only the chain service is needed before the chain is online: the
        // rest is set up once the leader starts proposing.
        let mut relays = CryptarchiaConsensusRelays::from_service_resources_handle::<
            Self,
            TimeBackend,
            CryptarchiaService,
        >(&self.service_resources_handle)
        .await;

        let chain_network_api = ChainNetworkServiceApi::<ChainNetwork>::new(
            self.service_resources_handle
                .overwatch_handle
                .relay::<ChainNetwork>()
                .await
                .expect("Failed to estabilish connection with ChainNetwork"),
        );

        let LeaderSettings {
            era_schedule,
            consensus_excluded_keys,
            wallet_config,
            ..
        } = self
            .service_resources_handle
            .settings_handle
            .notifier()
            .get_updated_settings();

        let wallet_api = WalletApi::<Wallet, RuntimeServiceId>::new(
            self.service_resources_handle
                .overwatch_handle
                .relay::<Wallet>()
                .await?,
        );

        let kms_api = KmsServiceApi::<PreloadKmsService<RuntimeServiceId>, RuntimeServiceId>::new(
            self.service_resources_handle
                .overwatch_handle
                .relay::<PreloadKmsService<_>>()
                .await
                .expect("Relay with KMS service should be available."),
        );

        let blend_adapter = BlendAdapter::<BlendService>::new(relays.blend_relay().clone());

        let (current_slot_tick, mut slot_timer, mut era_transition_ends) = {
            let time_service_api =
                TimeServiceApi::<TimeService<TimeBackend, RuntimeServiceId>>::new(
                    &self.service_resources_handle.overwatch_handle,
                )
                .await?;
            let (current_slot_tick, slot_timer) =
                time_service_api.subscribe_to_epoch_slots().await?;
            let era_transition_ends = time_service_api.subscribe_to_era_transition_ends().await?;
            (current_slot_tick, slot_timer, era_transition_ends)
        };
        let (mut current_era, starting_epoch) = (current_slot_tick.era, current_slot_tick.epoch);

        let schedule_fingerprint = era_schedule
            .iter()
            .next_back()
            .expect("A schedule has at least its genesis era.")
            .parameters
            .1;
        let state_updater = self.service_resources_handle.state_updater.clone();
        let mut current_fork_or_schedule_fingerprint =
            self.state.last_reported_fingerprint.unwrap_or_else(|| {
                let in_progress = era_schedule.at_slot(current_slot_tick.slot).parameters.1;
                state_updater.update(Some(LeaderState {
                    last_reported_fingerprint: Some(in_progress),
                }));
                in_progress
            });
        if current_fork_or_schedule_fingerprint != schedule_fingerprint {
            info!(
                target: LOG_TARGET,
                %current_fork_or_schedule_fingerprint,
                %schedule_fingerprint,
                "Reporting the node's schedule fingerprint when the next epoch begins"
            );
        }
        let era_schedule = Arc::new(era_schedule.map(|era| era.parameters.0.clone()));

        self.service_resources_handle.status_updater.notify_ready();
        info!(
            target: LOG_TARGET,
            "Service '{}' is ready.",
            <RuntimeServiceId as AsServiceId<Self>>::SERVICE_ID
        );

        let async_loop = async {
            loop {
                tokio::select! {
                    Some(SlotTick { era, slot, epoch }) = slot_timer.next() => {
                        trace!(target: LOG_TARGET, "Received SlotTick for slot {}, ep {}", u64::from(slot), u32::from(epoch));
                        if era > current_era {
                            relays.mempool_adapter_mut().rotate_era(era).await;
                            current_era = era;
                        }
                        if epoch > starting_epoch && current_fork_or_schedule_fingerprint != schedule_fingerprint {
                            current_fork_or_schedule_fingerprint = schedule_fingerprint;
                            state_updater.update(Some(LeaderState {
                                last_reported_fingerprint: Some(schedule_fingerprint),
                            }));
                            info!(
                                target: LOG_TARGET,
                                %schedule_fingerprint,
                                "Reporting the node's schedule fingerprint"
                            );
                        }
                        let Some(SlotContext { wallet_tip, epoch_state, eligible_aged, .. }) =
                            fetch_slot_context(&cryptarchia_api, &wallet_api, &consensus_excluded_keys, slot).await
                        else {
                            error!(target: LOG_TARGET, "Failed to fetch epoch context for slot {slot:?}");
                            continue;
                        };
                        tracing::debug!(
                            target: LOG_TARGET,
                            event = "leader_eligible_notes",
                            path = "block_production",
                            slot = ?slot,
                            epoch = ?epoch,
                            note_count = eligible_aged.len(),
                            total_value = eligible_aged.iter().map(|note| note.utxo.note.value).sum::<u64>(),
                            "Eligible notes for block production"
                        );

                        // The block-proposal proof must prove the winning note is still
                        // unspent, so it needs the latest tip ledger state (fetched per slot).
                        let tip_state = match cryptarchia_api.get_ledger_state(wallet_tip).await {
                            Ok(Some(state)) => state,
                            Ok(None) => {
                                error!(target: LOG_TARGET, "Ledger state not found for tip {wallet_tip:?}");
                                continue;
                            }
                            Err(e) => {
                                error!(target: LOG_TARGET, "Failed to get ledger state for tip: {e}");
                                continue;
                            }
                        };

                        let latest_tree = tip_state.latest_utxos();
                        let proof = match build_proof_for(
                            &eligible_aged,
                            latest_tree,
                            &epoch_state,
                            slot,
                            &wallet_api,
                            &kms_api,
                        )
                        .await
                        {
                            Ok(proof) => proof,
                            Err(e) => {
                                error!(
                                    target: LOG_TARGET,
                                    diagnostic = BLEND_REACHABILITY,
                                    event = "leadership_proof_failure",
                                    epoch = u32::from(era_schedule.epoch_for_slot(slot)),
                                    slot = u64::from(slot),
                                    error = %e,
                                    "Failed to build leadership proof"
                                );
                                continue;
                            }
                        };

                        if let Some((proof, signing_key)) = proof {
                            // TODO: spawn as a separate task?
                            match Self::propose_block(
                                wallet_tip,
                                slot,
                                current_fork_or_schedule_fingerprint,
                                proof,
                                &signing_key,
                                &cryptarchia_api,
                                &relays,
                                tip_state,
                                &era_schedule,
                            )
                            .await
                            {
                                Ok(block) => {
                                    Self::apply_and_publish_block_proposal(block, &chain_network_api, &blend_adapter).await;
                                }
                                Err(e) => {
                                    metrics::consensus_proposals_create_failed("propose_block");
                                    error!(target: LOG_TARGET, "{e}");
                                }
                            }
                        }
                    }

                    Some(transition_end) = era_transition_ends.next() => {
                        relays.mempool_adapter_mut().complete_era_transition(transition_end.era()).await;
                    }

                    Some(msg) = self.service_resources_handle.inbound_relay.next() => {
                        Self::handle_inbound_message(msg, &cryptarchia_api, &wallet_api, &kms_api, relays.time_relay(), &era_schedule, &consensus_excluded_keys, &wallet_config, relays.mempool_adapter()).await;
                    }
                }
            }
        };

        // It sucks to use `SERVICE_ID` when we have `<RuntimeServiceId as
        // AsServiceId<Self>>::SERVICE_ID`.
        // Somehow it just does not let us use it.
        //
        // Hypothesis:
        // 1. Probably related to too many generics.
        // 2. It seems `span` requires a `const` string literal.
        async_loop
            .instrument(span!(target: LOG_TARGET, Level::TRACE, SERVICE_ID))
            .await;

        Ok(())
    }
}

impl<
    BlendService,
    Mempool,
    MempoolNetAdapter,
    TimeBackend,
    CryptarchiaService,
    ChainNetwork,
    Wallet,
    RuntimeServiceId,
>
    CryptarchiaLeader<
        BlendService,
        Mempool,
        MempoolNetAdapter,
        TimeBackend,
        CryptarchiaService,
        ChainNetwork,
        Wallet,
        RuntimeServiceId,
    >
where
    BlendService: ServiceData<
            Message = lb_blend_service::message::ProxyServiceMessage<
                lb_blend_service::message::ServiceMessage<BlendService::NodeId>,
            >,
        > + lb_blend_service::ServiceComponents<NodeId: Send + Sync>
        + Send
        + 'static,
    Mempool: MemPool<Item = SignedOps<Preverified, StandardMode>>
        + RecoverableMempool<BlockId = HeaderId, Key = TxHash>
        + Send
        + Sync
        + 'static,
    Mempool::RecoveryState: Serialize + DeserializeOwned,
    Mempool::Settings: Clone + Send + Sync + 'static,
    Mempool::Item: SignedMantleTx<Preverified, StandardMode, Hash = Mempool::Key>
        + Debug
        + Clone
        + Eq
        + Serialize
        + DeserializeOwned
        + Send
        + Sync
        + 'static,
    MempoolNetAdapter:
        MempoolNetworkAdapter<RuntimeServiceId, Payload = Mempool::Item, Key = Mempool::Key>,
    MempoolNetAdapter: MempoolNetworkAdapter<RuntimeServiceId, Payload = Mempool::Item, Key = Mempool::Key>
        + Send
        + Sync
        + 'static,
    <MempoolNetAdapter as MempoolNetworkAdapter<RuntimeServiceId>>::Settings: Send + Sync,
    <Mempool as MemPool>::Storage: MempoolStorageAdapter<RuntimeServiceId> + Clone + Send + Sync,
    TimeBackend: lb_time_service::backends::TimeBackend,
    TimeBackend::Settings: Clone + Send + Sync,
    CryptarchiaService: CryptarchiaServiceData<Tx = Mempool::Item> + 'static,
    ChainNetwork: ChainNetworkServiceData<Tx = Mempool::Item>,
    Wallet: lb_wallet_service::api::WalletServiceData + 'static,
    RuntimeServiceId: Debug
        + Display
        + Sync
        + Send
        + 'static
        + AsServiceId<Wallet>
        + AsServiceId<PreloadKmsService<RuntimeServiceId>>,
{
    #[instrument(
        target = LOG_TARGET,
        level = "debug",
        skip(
            relays,
            ledger_state,
            era_schedule,
            cryptarchia_api,
            proof,
            signing_key
        )
    )]
    #[expect(clippy::too_many_arguments, reason = "Need all args")]
    async fn propose_block(
        parent: HeaderId,
        slot: Slot,
        schedule_fingerprint: ForkFingerprint,
        proof: Groth16LeaderProof,
        signing_key: &Ed25519Key,
        cryptarchia_api: &CryptarchiaServiceApi<CryptarchiaService>,
        relays: &CryptarchiaConsensusRelays<
            BlendService,
            Mempool,
            MempoolNetAdapter,
            RuntimeServiceId,
        >,
        mut ledger_state: LedgerState,
        era_schedule: &EraScheduledConfig,
    ) -> Result<Block<Mempool::Item>, Error> {
        let txs_stream = relays
            .mempool_adapter()
            .get_mempool_view([0; 32].into())
            .await
            .map_err(Error::FetchBlockTransactions)?;

        let tx_stream: Pin<Box<_>> = Box::pin(txs_stream);

        let uncle_headers = cryptarchia_api
            .select_uncles(parent, slot)
            .await
            .unwrap_or_else(|err| {
                error!(target: LOG_TARGET, ?slot, %err, "failed to select uncles");
                // A proposal without uncles is still valid
                UncleHeaders::empty()
            });

        (ledger_state, _) = ledger_state.clone().try_apply_header::<HeaderId>(
            slot,
            &proof.entropy(),
            *proof.voucher_cm(),
            &uncle_headers.slots(),
            era_schedule,
        )?;
        // Collect all candidate transactions up front so the ones that fail can
        // be retried across multiple rounds.
        let TransactionSelection {
            ledger_state,
            selected_txs,
            invalid_tx_hashes,
        } = select_transactions(ledger_state, tx_stream.collect().await, era_schedule);

        if !invalid_tx_hashes.is_empty()
            && let Err(e) = relays
                .mempool_adapter()
                .remove_transactions(&invalid_tx_hashes)
                .await
        {
            error!(target: LOG_TARGET, "Failed to remove invalid transactions from mempool: {e:?}");
        }

        let valid_tx_stream = stream::iter(selected_txs);
        let config = config_for_slot(era_schedule, slot);
        let txs = txs_for_block(
            valid_tx_stream,
            config.max_transactions,
            config.max_transactions_size,
        )
        .await;

        let block = Block::create(
            parent,
            slot,
            schedule_fingerprint,
            uncle_headers,
            proof,
            txs,
            config.max_transactions_size,
            signing_key,
        )?;
        debug!(
            target: LOG_TARGET,
            event = "leader_proposal_created",
            timestamp_unix_ms = proposal_diagnostic_timestamp_unix_ms(),
            block_id = %block.header().id(),
            slot = u64::from(block.header().slot()),
            "Created local block proposal"
        );
        if tracing::enabled!(Level::DEBUG) {
            log_sdp_activity_selected_for_proposal(&block, &ledger_state);
        }

        info!(
            target: LOG_TARGET,
            "proposed block {:?} with {} transactions ({} removed)",
            block.header().id(),
            block.transactions_iter().len(),
            invalid_tx_hashes.len()
        );

        Ok(block)
    }

    /// Apply our own proposed block to the chain and publish it to the blend
    /// network.
    async fn apply_and_publish_block_proposal(
        block: Block<Mempool::Item>,
        chain_network_api: &ChainNetworkServiceApi<ChainNetwork>,
        blend_adapter: &BlendAdapter<BlendService>,
    ) {
        if let Err(e) = chain_network_api
            .apply_block_and_reconcile_mempool(block.clone())
            .await
        {
            error!(target: LOG_TARGET, "Failed to apply our own proposed block {:?}: {e:?}", block.header().id());
            return;
        }

        if cfg!(feature = "testing-disable-proposal-publish") {
            tracing::warn!(target: LOG_TARGET, "proposal publishing is disabled by the `testing-disable-proposal-publish` feature");
        } else {
            blend_adapter.publish_proposal(block.to_proposal()).await;
        }

        metrics::consensus_proposals_created_local();
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "All handles are required to serve the winning-slot subscription off the main loop."
    )]
    async fn handle_inbound_message(
        msg: LeaderMsg,
        cryptarchia: &CryptarchiaServiceApi<CryptarchiaService>,
        wallet: &WalletApi<Wallet, RuntimeServiceId>,
        kms: &KmsServiceApi<PreloadKmsService<RuntimeServiceId>, RuntimeServiceId>,
        time_relay: &OutboundRelay<TimeServiceMessage>,
        era_schedule: &Arc<EraScheduledConfig>,
        consensus_excluded_keys: &ConsensusExcludedKeys,
        config: &LeaderWalletConfig,
        mempool: &MempoolAdapter<Mempool::Item>,
    ) {
        match msg {
            LeaderMsg::Claim { sender } => {
                Self::handle_claim_message(cryptarchia, wallet, config, mempool, sender).await;
            }
            LeaderMsg::PotentialWinningPolEpochSlotStreamSubscribe { sender } => {
                // Spawn a dedicated, off-main-loop task that scans winning
                // slots for this subscriber and streams them
                // in, with the bounded channel providing
                // backpressure.
                let (epoch_handoff_sender, epoch_handoff_receiver) =
                    mpsc::channel(WINNING_POL_EPOCH_HANDOFF_BUFFER_SIZE);
                spawn(
                    "logos/chain/winning-slot-scanner",
                    search_for_winning_slots(
                        (*cryptarchia).clone(),
                        (*wallet).clone(),
                        (*kms).clone(),
                        (*time_relay).clone(),
                        Arc::clone(era_schedule),
                        consensus_excluded_keys.clone(),
                        epoch_handoff_sender,
                    ),
                );
                let stream: WinningPolEpochSlotsStream =
                    Box::pin(ReceiverStream::new(epoch_handoff_receiver));
                if sender.send(stream).is_err() {
                    error!(target: LOG_TARGET, "Could not send winning PoL epoch slots stream to subscriber.");
                }
            }
        }
    }

    async fn handle_claim_message(
        cryptarchia: &CryptarchiaServiceApi<CryptarchiaService>,
        wallet: &WalletApi<Wallet, RuntimeServiceId>,
        config: &LeaderWalletConfig,
        mempool: &MempoolAdapter<Mempool::Item>,
        resp_tx: oneshot::Sender<Result<TxHash, Error>>,
    ) {
        let result = Self::build_and_submit_claim_tx(cryptarchia, wallet, mempool, config).await;
        if resp_tx.send(result).is_err() {
            error!(target: LOG_TARGET, "Failed to send claim response");
        }
    }

    async fn build_and_submit_claim_tx(
        cryptarchia: &CryptarchiaServiceApi<CryptarchiaService>,
        wallet: &WalletApi<Wallet, RuntimeServiceId>,
        mempool: &MempoolAdapter<Mempool::Item>,
        config: &LeaderWalletConfig,
    ) -> Result<TxHash, Error> {
        let (tip, ledger_state) = Self::get_tip_ledger_state(cryptarchia).await?;

        let reward_amount = ledger_state.mantle_ledger().leader_reward_amount();
        let signed_tx = wallet
            .build_leader_claim_tx(
                tip,
                *ledger_state.mantle_ledger().vouchers_snapshot_root(),
                reward_amount,
                config.funding_pk,
                config.max_tx_fee,
            )
            .await?
            .response;
        let tx_hash = signed_tx.hash();

        mempool.post_tx(signed_tx).await.map_err(Error::Mempool)?;
        Ok(tx_hash)
    }

    async fn get_tip_ledger_state(
        cryptarchia: &CryptarchiaServiceApi<CryptarchiaService>,
    ) -> Result<(HeaderId, LedgerState), Error> {
        let tip = cryptarchia.info().await?.cryptarchia_info.tip;
        let ledger_state = cryptarchia
            .get_ledger_state(tip)
            .await?
            .ok_or(Error::LedgerStateNotFound(tip))?;
        Ok((tip, ledger_state))
    }
}

/// Select transactions for a block, truncating the stream at the first
/// transaction that trips the era's limits: `max_transactions` transactions,
/// taking at most `max_transactions_size` bytes.
async fn txs_for_block<Tx, S>(
    mut txs: S,
    max_transactions: u16,
    max_transactions_size: u32,
) -> BlockTransactions<Tx>
where
    Tx: StorageSize,
    S: Stream<Item = Tx> + Unpin,
{
    let mut block_transactions_size: usize = 0;
    let mut selected_txs = Vec::new();

    while selected_txs.len() < usize::from(max_transactions) {
        let Some(tx) = txs.next().await else {
            break;
        };

        let tx_size = tx.storage_size();
        let Some(next_block_transactions_size) = block_transactions_size.checked_add(tx_size)
        else {
            break;
        };

        if next_block_transactions_size > max_transactions_size as usize {
            break;
        }

        selected_txs.push(tx);
        block_transactions_size = next_block_transactions_size;
    }

    BlockTransactions::try_new(selected_txs, max_transactions)
        .expect("No more transactions than the era allows are selected.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone)]
    struct TestTx {
        size: usize,
    }

    impl StorageSize for TestTx {
        fn storage_size(&self) -> usize {
            self.size
        }
    }

    /// The most transactions the tests' blocks may hold.
    const MAX_TRANSACTIONS: u16 = 1024;
    /// The most bytes the tests' blocks' transactions may take.
    const MAX_TRANSACTIONS_SIZE: u32 = 2 * 1024 * 1024;
    /// [`MAX_TRANSACTIONS_SIZE`], as transaction sizes are counted.
    const MAX_SIZE: usize = MAX_TRANSACTIONS_SIZE as usize;

    #[tokio::test]
    async fn block_tx_selection_respects_transaction_count_limit() {
        let txs = stream::iter(vec![TestTx { size: 1 }; usize::from(MAX_TRANSACTIONS) + 1]);

        let selected = txs_for_block(txs, MAX_TRANSACTIONS, MAX_TRANSACTIONS_SIZE).await;

        assert_eq!(selected.len(), usize::from(MAX_TRANSACTIONS));
    }

    #[tokio::test]
    async fn block_tx_selection_respects_block_size_limit() {
        let txs = stream::iter(vec![
            TestTx { size: MAX_SIZE / 2 },
            TestTx { size: MAX_SIZE / 2 },
            TestTx { size: 1 },
        ]);

        let selected = txs_for_block(txs, MAX_TRANSACTIONS, MAX_TRANSACTIONS_SIZE).await;
        let selected_size: usize = selected.iter().map(StorageSize::storage_size).sum();

        assert_eq!(selected.len(), 2);
        assert_eq!(selected_size, MAX_SIZE);
    }

    #[tokio::test]
    async fn block_tx_selection_stops_at_first_transaction_that_does_not_fit() {
        // The middle transaction does not fit alongside the first, so selection
        // must stop there and must not pull the third (which would fit on its
        // own) ahead of it — doing so could drop a dependency of the third.
        let txs = stream::iter(vec![
            TestTx { size: 10 },
            TestTx { size: MAX_SIZE },
            TestTx { size: 10 },
        ]);

        let selected = txs_for_block(txs, MAX_TRANSACTIONS, MAX_TRANSACTIONS_SIZE).await;

        assert_eq!(selected.len(), 1);
        assert_eq!(selected.as_slice()[0].storage_size(), 10);
    }

    #[tokio::test]
    async fn block_tx_selection_stops_at_leading_oversized_transaction() {
        // A transaction larger than the whole block can never fit. Selection
        // stops at it rather than skipping past to later transactions, which
        // may depend on it. (In practice such transactions are filtered
        // out before reaching here, but the prefix invariant must hold
        // regardless.)
        let txs = stream::iter(vec![TestTx { size: MAX_SIZE + 1 }, TestTx { size: 1 }]);

        let selected = txs_for_block(txs, MAX_TRANSACTIONS, MAX_TRANSACTIONS_SIZE).await;

        assert!(selected.is_empty());
    }
}
