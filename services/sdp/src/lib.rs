pub mod activity_submission;
pub mod api;
mod intent;
pub mod mempool;
mod metrics;
pub mod state;
pub mod status;
pub mod wallet;

use std::fmt::{Debug, Display};

use async_trait::async_trait;
use futures::future::{BoxFuture, OptionFuture};
use lb_chain_service::{
    ChainServiceInfo, Epoch, ProcessedBlockEvent,
    api::{CryptarchiaServiceApi, CryptarchiaServiceData},
};
use lb_core::{
    header::HeaderId,
    mantle::{
        SignedOps, Value,
        gas::GasCost,
        ledger::verification_mode::StandardMode,
        notes::{NoteCommitment, NoteNullifier},
        traits::Hashable as _,
        transactions::{MantleTxBuilder, TxHash, states::Preverified},
    },
    sdp::{
        ActiveMessage, ActivityMetadata, Declaration, DeclarationId, Locators, Nonce, ProviderId,
        ServiceType,
    },
};
use lb_key_management_system_keys::keys::ZkPublicKey;
use lb_ledger::{Intent, IntentStatus, LedgerState};
use lb_log_targets::{diagnostic::BLEND_REACHABILITY, sdp};
use lb_services_utils::overwatch::{RecoveryData, RecoveryOperator, StorageRecoverySettings};
use overwatch::{
    DynError, OpaqueServiceResourcesHandle,
    services::{AsServiceId, ServiceCore, ServiceData},
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::oneshot;
use tokio_stream::{
    StreamExt as _,
    wrappers::{BroadcastStream, errors::BroadcastStreamRecvError},
};
use tracing::{debug, error, info, trace, warn};

use crate::{
    activity_submission::{ActivityProofReport, ActivityProofSubmissionError, ActivitySubmission},
    intent::IntentTracker,
    mempool::SdpMempoolAdapter,
    state::{SdpState, SdpStateStorage},
    status::SdpBlendStatus,
    wallet::{SdpWalletAdapter, SdpWalletConfig, SdpWalletError},
};
pub use crate::{api::SdpServiceApi, intent::Config as ActiveMessageTrackerConfig};

const LOG_TARGET: &str = sdp::ROOT;

#[derive(Debug, Error)]
pub enum SdpError {
    #[error("Declaration {0:?} not found in ledger")]
    DeclarationNotFound(DeclarationId),

    #[error("Ledger state not found for block {0:?}")]
    LedgerStateNotFound(HeaderId),

    #[error("Chain API error: {0}")]
    ChainApi(#[from] DynError),
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DeclarationConfig {
    pub provider_id: ProviderId,
    pub zk_id: ZkPublicKey,
    pub locators: Locators,
    pub service_type: ServiceType,
}

impl DeclarationConfig {
    #[must_use]
    pub fn id(&self) -> DeclarationId {
        DeclarationId::derive(self.service_type, self.zk_id)
    }
}

// What the node asks to declare; the wallet funds the `amount` stake and
// builds the `DeclarationMessage`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclarationRequest {
    pub service_type: ServiceType,
    pub locators: Locators,
    pub provider_id: ProviderId,
    pub zk_id: ZkPublicKey,
    // The keys of the service note and of the rewards. The node can only
    // withdraw the declaration when its wallet holds the `note_pk`.
    pub note_pk: ZkPublicKey,
    pub note_stake_pk: ZkPublicKey,
    pub amount: Value,
}

impl DeclarationRequest {
    #[must_use]
    pub fn id(&self) -> DeclarationId {
        DeclarationId::derive(self.service_type, self.zk_id)
    }
}

impl From<&DeclarationRequest> for DeclarationConfig {
    fn from(request: &DeclarationRequest) -> Self {
        Self {
            provider_id: request.provider_id,
            zk_id: request.zk_id,
            locators: request.locators.clone(),
            service_type: request.service_type,
        }
    }
}

/// A provider's ID and `zk_id` in a service.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderIdentity {
    pub service_type: ServiceType,
    pub provider_id: ProviderId,
    pub zk_id: ZkPublicKey,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SdpSettings {
    /// The node's provider identity, from its keys.
    pub provider_identity: ProviderIdentity,
    pub wallet_config: SdpWalletConfig,
    pub active_message_tracker: intent::Config,
    #[serde(skip)]
    pub recovery_data: RecoveryData,
}

impl StorageRecoverySettings for SdpSettings {
    const RECOVERY_KEY_SUFFIX: &'static [u8] = b"sdp";

    fn recovery_data(&self) -> &RecoveryData {
        &self.recovery_data
    }
}

/// Runtime declaration info fetched from ledger on startup.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuntimeDeclaration {
    pub id: DeclarationId,
    pub zk_id: ZkPublicKey,
    pub service_note: NoteCommitment,
    pub nonce: Nonce,
    pub tip: HeaderId,
}

#[derive(Clone, Copy, Debug)]
pub struct SdpStatus {
    pub participation: Option<Participation>,
    pub last_activity_proof_report: Option<ActivityProofReport>,
}

/// What a transaction submission came to. Submissions prove, so they run beside
/// the service loop rather than in it, and they come back to it through this.
enum Submission {
    Declaration {
        declaration_id: DeclarationId,
        result: Result<TxHash, DynError>,
        reply_channel: oneshot::Sender<Result<SdpSubmission, DynError>>,
    },
    Activity {
        activity: Activity,
        submission: ActivityOutcome,
        reply_channel: Option<oneshot::Sender<Result<SdpSubmission, DynError>>>,
    },
    ActivityResubmission {
        epoch: Epoch,
        submission: ActivityOutcome,
    },
    Withdrawal {
        declaration_id: DeclarationId,
        result: Result<TxHash, DynError>,
        reply_channel: oneshot::Sender<Result<SdpSubmission, DynError>>,
    },
}

/// Expired proofs are skipped before funding, so they have no submission
/// result to report or retry.
enum ActivityOutcome {
    /// Carries the notes funding the tracked activity's transaction, which
    /// the expired activity doesn't replace, so they aren't released.
    Expired {
        previous_funding: Vec<NoteNullifier>,
    },
    Attempted(Result<SubmittedActivity, ActivityProofSubmissionError>),
}

/// An activity transaction in the mempool.
struct SubmittedActivity {
    submission: ActivitySubmission,
    /// The notes the wallet reserved to fund the transaction.
    funding: Vec<NoteNullifier>,
}

type PendingSubmission<'adapters> = BoxFuture<'adapters, Submission>;

const fn next_message_nonce(current_ledger_nonce: Nonce) -> Option<Nonce> {
    current_ledger_nonce.checked_next()
}

#[derive(Clone, Debug)]
struct RuntimeDeclarationContext {
    declaration: RuntimeDeclaration,
    chain_epoch: u32,
    chain_slot: u64,
    provider_id: ProviderId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SdpSubmission {
    pub declaration_id: DeclarationId,
    pub tx_id: Option<TxHash>,
}

impl SdpSubmission {
    #[must_use]
    pub const fn submitted(declaration_id: DeclarationId, tx_id: TxHash) -> Self {
        Self {
            declaration_id,
            tx_id: Some(tx_id),
        }
    }
}

#[derive(Debug)]
pub enum SdpMessage {
    PostDeclaration {
        declaration: Box<DeclarationRequest>,
        reply_channel: oneshot::Sender<Result<SdpSubmission, DynError>>,
    },
    PostActivity {
        metadata: ActivityMetadata, // DA/Blend specific metadata
        reply_channel: Option<oneshot::Sender<Result<SdpSubmission, DynError>>>,
    },
    PostWithdrawal {
        declaration_id: DeclarationId,
        reply_channel: oneshot::Sender<Result<SdpSubmission, DynError>>,
    },
    GetStatus {
        reply_channel: oneshot::Sender<SdpStatus>,
    },
    GetBlendStatus {
        reply_channel: oneshot::Sender<Result<SdpBlendStatus, DynError>>,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum Participation {
    Live(DeclarationId),
    Withdrawn(DeclarationId),
}

impl Participation {
    const fn of(id: DeclarationId, declaration: &Declaration) -> Self {
        if declaration.withdraw_at.is_some() {
            Self::Withdrawn(id)
        } else {
            Self::Live(id)
        }
    }

    #[must_use]
    pub const fn declaration_id(&self) -> DeclarationId {
        match self {
            Self::Live(id) | Self::Withdrawn(id) => *id,
        }
    }

    #[must_use]
    pub const fn live(&self) -> Option<DeclarationId> {
        match self {
            Self::Live(id) => Some(*id),
            Self::Withdrawn(_) => None,
        }
    }
}

pub struct SdpService<MempoolAdapter, WalletAdapter, ChainService, StateStorage, RuntimeServiceId>
where
    ChainService: CryptarchiaServiceData,
    StateStorage: SdpStateStorage<RuntimeServiceId>,
{
    service_resources_handle: OpaqueServiceResourcesHandle<Self, RuntimeServiceId>,
    provider_identity: ProviderIdentity,
    wallet_config: SdpWalletConfig,
    active_message_tracker_config: intent::Config,
    active_message_tracker: Option<IntentTracker<Activity, CryptarchiaServiceApi<ChainService>>>,
    /// Activity message restored from the previous run, to be tracked again.
    restored_activity: Option<Activity>,
    last_activity_proof_report: Option<ActivityProofReport>,
    /// The fee of the last activity proof submitted.
    last_activity_fee: Option<GasCost>,
    /// The notes the wallet reserved to fund the last activity transaction
    /// submitted. The wallet holds them until the transaction is included or
    /// their reservation expires, so they are released once the transaction
    /// is given up on: when its activity is resubmitted or replaced.
    activity_funding: Vec<NoteNullifier>,
    _phantom: std::marker::PhantomData<(ChainService, StateStorage)>,
}

impl<MempoolAdapter, WalletAdapter, ChainService, StateStorage, RuntimeServiceId> ServiceData
    for SdpService<MempoolAdapter, WalletAdapter, ChainService, StateStorage, RuntimeServiceId>
where
    ChainService: CryptarchiaServiceData,
    StateStorage: SdpStateStorage<RuntimeServiceId>,
{
    type Settings = SdpSettings;
    type State = SdpState;
    type StateOperator = RecoveryOperator<StateStorage>;
    type Message = SdpMessage;
}

#[async_trait]
impl<MempoolAdapter, WalletAdapter, ChainService, StateStorage, RuntimeServiceId>
    ServiceCore<RuntimeServiceId>
    for SdpService<MempoolAdapter, WalletAdapter, ChainService, StateStorage, RuntimeServiceId>
where
    MempoolAdapter:
        SdpMempoolAdapter<Tx = SignedOps<Preverified, StandardMode>> + Send + Sync + 'static,
    WalletAdapter: SdpWalletAdapter + Send + Sync + 'static,
    ChainService:
        CryptarchiaServiceData<Tx = SignedOps<Preverified, StandardMode>> + Send + Sync + 'static,
    StateStorage: SdpStateStorage<RuntimeServiceId> + Send + Sync,
    RuntimeServiceId: Debug
        + AsServiceId<Self>
        + AsServiceId<MempoolAdapter::MempoolService>
        + AsServiceId<WalletAdapter::WalletService>
        + AsServiceId<ChainService>
        + Clone
        + Display
        + Send
        + Sync
        + 'static,
{
    fn init(
        service_resources_handle: OpaqueServiceResourcesHandle<Self, RuntimeServiceId>,
        initial_state: Self::State,
    ) -> Result<Self, DynError> {
        let settings = service_resources_handle
            .settings_handle
            .notifier()
            .get_updated_settings();

        Ok(Self {
            provider_identity: settings.provider_identity,
            service_resources_handle,
            wallet_config: settings.wallet_config,
            active_message_tracker_config: settings.active_message_tracker,
            active_message_tracker: None,
            restored_activity: initial_state.pending_activity,
            last_activity_proof_report: initial_state.last_activity_proof_report,
            last_activity_fee: initial_state.last_activity_fee,
            activity_funding: Vec::new(),
            _phantom: std::marker::PhantomData,
        })
    }

    async fn run(mut self) -> Result<(), DynError> {
        let mempool_relay = self
            .service_resources_handle
            .overwatch_handle
            .relay::<MempoolAdapter::MempoolService>()
            .await?;
        let mempool_adapter = MempoolAdapter::new(mempool_relay);

        let wallet_relay = self
            .service_resources_handle
            .overwatch_handle
            .relay::<WalletAdapter::WalletService>()
            .await?;
        let wallet_adapter = WalletAdapter::new(wallet_relay);

        let chain_api = CryptarchiaServiceApi::<ChainService>::from_overwatch_handle(
            &self.service_resources_handle.overwatch_handle,
        )
        .await;

        self.restore_active_message_tracker(&chain_api).await;

        // Wrapped so that lag on the broadcast channel surfaces as an item
        // rather than being dropped by a `select!` pattern.
        let mut new_blocks = BroadcastStream::new(chain_api.subscribe_new_blocks().await?);
        // The submission of the message being handled. The next message waits
        // for it: what that one does can depend on what this one comes to, so
        // requests take effect in the order they come.
        let mut submission: Option<PendingSubmission<'_>> = None;
        // The resubmission of the tracked activity, which leaves the state
        // alone and so runs beside the rest. There's one at a time, and it's
        // dropped once its activity is no longer tracked, so that a superseded
        // activity can't reach the mempool.
        let mut resubmission: Option<(Activity, PendingSubmission<'_>)> = None;

        self.service_resources_handle.status_updater.notify_ready();
        info!(
            target: LOG_TARGET,
            "Service '{}' is ready.",
            <RuntimeServiceId as AsServiceId<Self>>::SERVICE_ID
        );

        loop {
            self.drop_superseded(&mut resubmission);
            tokio::select! {
                Some(msg) = self.service_resources_handle.inbound_relay.recv(), if submission.is_none() => {
                    submission = self.handle_message(msg, &wallet_adapter, &mempool_adapter, &chain_api).await;
                }
                Some(finished) = OptionFuture::from(submission.as_mut()) => {
                    submission = None;
                    self.finish_submission(finished, &chain_api);
                }
                Some(finished) = OptionFuture::from(resubmission.as_mut().map(|(_, resubmitting)| resubmitting)) => {
                    resubmission = None;
                    self.finish_submission(finished, &chain_api);
                }
                Some(event) = new_blocks.next() => match event {
                    Ok(event) => {
                        if let Some(activity) = self.handle_new_block(event).await {
                            if resubmission.is_none() {
                                resubmission = Some(self.resubmit(activity, &wallet_adapter, &mempool_adapter, &chain_api));
                            } else {
                                trace!(target: LOG_TARGET, "the active message is being resubmitted already");
                            }
                        }
                    }
                    // The tracker only needs the latest tip, so a skipped
                    // event costs nothing but is worth knowing about.
                    Err(BroadcastStreamRecvError::Lagged(skipped)) => {
                        warn!(target: LOG_TARGET, skipped, "SDP service fell behind the new-block stream");
                    }
                },
            }
        }
    }
}

impl<MempoolAdapter, WalletAdapter, ChainService, StateStorage, RuntimeServiceId>
    SdpService<MempoolAdapter, WalletAdapter, ChainService, StateStorage, RuntimeServiceId>
where
    MempoolAdapter:
        SdpMempoolAdapter<Tx = SignedOps<Preverified, StandardMode>> + Send + Sync + 'static,
    WalletAdapter: SdpWalletAdapter + Send + Sync + 'static,
    ChainService:
        CryptarchiaServiceData<Tx = SignedOps<Preverified, StandardMode>> + Send + Sync + 'static,
    StateStorage: SdpStateStorage<RuntimeServiceId> + Send + Sync,
    RuntimeServiceId: Debug
        + AsServiceId<Self>
        + AsServiceId<MempoolAdapter::MempoolService>
        + AsServiceId<ChainService>
        + Clone
        + Display
        + Send
        + Sync
        + 'static,
{
    async fn handle_message<'adapters>(
        &mut self,
        msg: SdpMessage,
        wallet_adapter: &'adapters WalletAdapter,
        mempool_adapter: &'adapters MempoolAdapter,
        chain_api: &'adapters CryptarchiaServiceApi<ChainService>,
    ) -> Option<PendingSubmission<'adapters>> {
        match msg {
            SdpMessage::PostActivity {
                metadata,
                reply_channel,
            } => {
                metrics::activity_posts_total();

                self.handle_post_activity(
                    metadata,
                    wallet_adapter,
                    mempool_adapter,
                    chain_api,
                    reply_channel,
                )
                .await
            }
            SdpMessage::PostDeclaration {
                declaration,
                reply_channel,
            } => {
                metrics::declarations_total();

                let declaration_id = declaration.id();
                let wallet_config = self.wallet_config.clone();
                Some(Box::pin(async move {
                    let result = Self::submit_declaration(
                        declaration,
                        wallet_adapter,
                        mempool_adapter,
                        &wallet_config,
                    )
                    .await;
                    Submission::Declaration {
                        declaration_id,
                        result,
                        reply_channel,
                    }
                }))
            }
            SdpMessage::PostWithdrawal {
                declaration_id,
                reply_channel,
            } => {
                metrics::withdrawals_total();

                let wallet_config = self.wallet_config.clone();
                Some(Box::pin(async move {
                    let result = Self::submit_withdrawal(
                        declaration_id,
                        wallet_adapter,
                        mempool_adapter,
                        chain_api,
                        &wallet_config,
                    )
                    .await;
                    Submission::Withdrawal {
                        declaration_id,
                        result,
                        reply_channel,
                    }
                }))
            }
            SdpMessage::GetStatus { reply_channel } => {
                let status = SdpStatus {
                    participation: self.participation(chain_api).await,
                    last_activity_proof_report: self.last_activity_proof_report,
                };
                if reply_channel.send(status).is_err() {
                    error!(target: LOG_TARGET, "Failed to send status response.");
                }
                None
            }
            SdpMessage::GetBlendStatus { reply_channel } => {
                let status = self.blend_status(chain_api).await;
                if reply_channel.send(status).is_err() {
                    error!(target: LOG_TARGET, "Failed to send Blend status response.");
                }
                None
            }
        }
    }

    async fn blend_status(
        &self,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) -> Result<SdpBlendStatus, DynError> {
        let participation = self.participation(chain_api).await;
        let declaration_id = participation.map(|participation| participation.declaration_id());
        let Some(chain_status) = chain_api.get_blend_status(declaration_id).await? else {
            return Err("Ledger state not found for the tip".into());
        };
        Ok(SdpBlendStatus::new(
            participation,
            self.last_activity_proof_report,
            self.last_activity_fee,
            chain_status,
        ))
    }

    /// The node's declaration in the ledger at the tip, if any.
    async fn participation(
        &self,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) -> Option<Participation> {
        self.find_declaration(chain_api)
            .await
            .inspect_err(
                |err| warn!(target: LOG_TARGET, %err, "Could not look up the node's declaration"),
            )
            .ok()
            .flatten()
    }

    /// Looks the declaration up by provider ID, which keys at most one per
    /// service.
    async fn find_declaration(
        &self,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) -> Result<Option<Participation>, DynError> {
        let tip = chain_api.info().await?.cryptarchia_info.tip;
        let Some(ledger_state) = chain_api.get_ledger_state(tip).await? else {
            return Err(format!("Ledger state not found for tip {tip:?}").into());
        };
        let sdp_ledger = ledger_state.mantle_ledger().sdp_ledger();
        let ProviderIdentity {
            service_type,
            provider_id,
            zk_id,
        } = self.provider_identity;
        let Some((id, declaration)) = sdp_ledger
            .get_provider_index_by_service(service_type)
            .and_then(|index| index.get(&provider_id))
            .and_then(|id| Some((*id, sdp_ledger.get_declaration(id)?)))
        else {
            return Ok(None);
        };
        if declaration.zk_id != zk_id {
            error!(target: LOG_TARGET, ?provider_id, declaration_id = ?id, "The declaration of the node's provider ID has another zk_id than the node");
            return Ok(None);
        }
        Ok(Some(Participation::of(id, declaration)))
    }

    /// Records what a submission came to and only then replies to it, so that
    /// a caller that's been replied to finds the service up to date.
    fn finish_submission(
        &mut self,
        submission: Submission,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) {
        match submission {
            Submission::Declaration {
                declaration_id,
                result,
                reply_channel,
            } => {
                let response = result.map(|tx_id| SdpSubmission::submitted(declaration_id, tx_id));
                Self::reply(Some(reply_channel), response, "post declaration");
            }
            Submission::Activity {
                activity,
                submission,
                reply_channel,
            } => {
                let submission = match submission {
                    ActivityOutcome::Attempted(submission) => submission,
                    ActivityOutcome::Expired { previous_funding } => {
                        // the tracked activity's transaction is still pending;
                        // a resubmission may have funded another one meanwhile
                        self.activity_funding.extend(previous_funding);
                        Self::reply(
                            reply_channel,
                            Err("Activity proof expired".into()),
                            "post activity",
                        );
                        return;
                    }
                };

                let declaration_id = activity.declaration_id;
                let submission = self.keep_activity_funding(submission);
                self.record_activity_submission(activity.metadata.origin_epoch(), submission);
                let tip = submission.ok().map(|ActivitySubmission { tip, .. }| tip);

                if self
                    .active_message_tracker
                    .replace(IntentTracker::new(
                        activity,
                        self.active_message_tracker_config.clone(),
                        tip,
                        chain_api.clone(),
                    ))
                    .is_some()
                {
                    debug!(target: LOG_TARGET, "active message tracker replaced");
                }
                self.update_state();

                Self::reply(
                    reply_channel,
                    submission
                        .map(|ActivitySubmission { tx_id, .. }| {
                            SdpSubmission::submitted(declaration_id, tx_id)
                        })
                        .map_err(|_| DynError::from("Failed to submit activity transaction")),
                    "post activity",
                );
            }
            Submission::ActivityResubmission { epoch, submission } => match submission {
                ActivityOutcome::Attempted(result) => {
                    let result = self.keep_activity_funding(result);
                    self.record_activity_submission(epoch, result);
                }
                ActivityOutcome::Expired { .. } => {
                    // `drop_superseded` cancels retries for replaced trackers.
                    self.active_message_tracker = None;
                    self.update_state();
                }
            },
            Submission::Withdrawal {
                declaration_id,
                result,
                reply_channel,
            } => {
                if result.is_ok() {
                    self.active_message_tracker = None;
                    self.update_state();
                }
                let response = result.map(|tx_id| SdpSubmission::submitted(declaration_id, tx_id));
                Self::reply(Some(reply_channel), response, "post withdrawal");
            }
        }
    }

    /// Keeps the notes funding the activity transaction submitted, to release
    /// them if the transaction is given up on.
    fn keep_activity_funding(
        &mut self,
        submitted: Result<SubmittedActivity, ActivityProofSubmissionError>,
    ) -> Result<ActivitySubmission, ActivityProofSubmissionError> {
        submitted.map(
            |SubmittedActivity {
                 submission,
                 funding,
             }| {
                self.activity_funding = funding;
                submission
            },
        )
    }

    /// Records the outcome of an activity proof submission for
    /// [`SdpMessage::GetStatus`].
    fn record_activity_submission(
        &mut self,
        epoch: Epoch,
        submission: Result<ActivitySubmission, ActivityProofSubmissionError>,
    ) {
        self.last_activity_proof_report = Some(ActivityProofReport { epoch, submission });
        if let Ok(ActivitySubmission { fee, .. }) = submission {
            self.last_activity_fee = Some(fee);
        }
        self.update_state();
    }

    /// Lets the tracker check the active message against the new tip, and
    /// comes to the activity if it's to be resubmitted.
    async fn handle_new_block(&mut self, event: ProcessedBlockEvent) -> Option<Activity> {
        let Some(tracker) = self.active_message_tracker.as_mut() else {
            trace!(target: LOG_TARGET, "no active message tracker exists");
            return None;
        };

        match tracker.handle_tip(event.tip, event.lib).await {
            Ok(outcome) => self.handle_active_message_tracker_outcome(outcome),
            Err(err) => {
                error!(target: LOG_TARGET, %err, "active message tracker failed to handle tip");
                None
            }
        }
    }

    fn handle_active_message_tracker_outcome(
        &mut self,
        outcome: intent::Outcome<Activity>,
    ) -> Option<Activity> {
        match outcome {
            intent::Outcome::StatusChecked {
                intent: activity,
                status,
            } => Self::handle_active_message_status(activity, status),
            intent::Outcome::WaitingforMoreTipChanges => {
                trace!(target: LOG_TARGET, "active message tracker waiting for more tip changes before status check");
                None
            }
            intent::Outcome::Finalized => {
                debug!(target: LOG_TARGET, "active message intent has been finalized in the LIB: dropping the tracker");
                self.active_message_tracker = None;
                // the transaction spent them
                self.activity_funding.clear();
                self.update_state();
                None
            }
        }
    }

    fn handle_active_message_status(activity: Activity, status: IntentStatus) -> Option<Activity> {
        match status {
            IntentStatus::NotApplied => {
                trace!(target: LOG_TARGET, "active message status: not applied in the tip ledger: it's due for resubmission");
                Some(activity)
            }
            IntentStatus::Applied => {
                trace!(target: LOG_TARGET, "active message status: applied in the tip ledger: keep tracking it");
                None
            }
        }
    }

    /// Submits the tracked `activity` again, which the tip ledger hasn't
    /// applied.
    ///
    /// The notes funding the previous transaction are released: the ledger
    /// hasn't applied it, and the wallet would otherwise hold them until their
    /// reservation expires, which may leave it nothing to fund the
    /// resubmission with. An expired activity is dropped without funding, and
    /// its notes are released too.
    fn resubmit<'adapters>(
        &mut self,
        activity: Activity,
        wallet_adapter: &'adapters WalletAdapter,
        mempool_adapter: &'adapters MempoolAdapter,
        chain_api: &'adapters CryptarchiaServiceApi<ChainService>,
    ) -> (Activity, PendingSubmission<'adapters>) {
        let wallet_config = self.wallet_config.clone();
        let previous_funding = std::mem::take(&mut self.activity_funding);
        let resubmitting = activity.clone();
        (
            activity,
            Box::pin(async move {
                let epoch = resubmitting.metadata.origin_epoch();
                let mut submission = Self::submit_activity(
                    resubmitting,
                    previous_funding,
                    wallet_adapter,
                    mempool_adapter,
                    chain_api,
                    &wallet_config,
                )
                .await;
                // the expired activity is dropped along with its transaction
                if let ActivityOutcome::Expired { previous_funding } = &mut submission {
                    wallet_adapter
                        .release_notes(std::mem::take(previous_funding))
                        .await;
                }
                Submission::ActivityResubmission { epoch, submission }
            }),
        )
    }

    /// Drops `resubmission` if its activity is no longer tracked: a newer one
    /// replaced it, or it was withdrawn or finalized.
    fn drop_superseded(&self, resubmission: &mut Option<(Activity, PendingSubmission<'_>)>) {
        let tracked = self
            .active_message_tracker
            .as_ref()
            .map(IntentTracker::intent);
        if resubmission
            .as_ref()
            .is_some_and(|(activity, _)| tracked != Some(activity))
        {
            debug!(target: LOG_TARGET, "dropping the resubmission of an active message that is no longer tracked");
            *resubmission = None;
        }
    }

    /// Attempt to restore declaration state from the ledger on startup.
    ///
    /// If a `declaration_id` is configured, fetches the full declaration info
    /// (including current nonce) from the ledger. This ensures the service
    /// continues with the correct nonce after a restart.
    async fn try_fetch_runtime_declaration(
        declaration_id: DeclarationId,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) -> Result<RuntimeDeclarationContext, SdpError> {
        Self::fetch_declaration_from_ledger(chain_api, declaration_id)
            .await?
            .map_or_else(
                || {
                    warn!(target: LOG_TARGET, ?declaration_id, "Declaration not found in ledger");
                    Err(SdpError::DeclarationNotFound(declaration_id))
                },
                |declaration| {
                    info!(
                        target: LOG_TARGET,
                        {
                            declaration.declaration.id = ?declaration.declaration.id,
                            declaration.declaration.nonce = ?declaration.declaration.nonce,
                        },
                        "Loaded declaration from ledger"
                    );
                    Ok(declaration)
                },
            )
    }

    /// Fetch declaration info from the ledger via chain service.
    async fn fetch_declaration_from_ledger(
        chain_api: &CryptarchiaServiceApi<ChainService>,
        declaration_id: DeclarationId,
    ) -> Result<Option<RuntimeDeclarationContext>, DynError> {
        // Get current chain info to find the tip
        let ChainServiceInfo {
            cryptarchia_info, ..
        } = chain_api.info().await?;
        let tip = cryptarchia_info.tip;
        debug!(
            target: LOG_TARGET,
            "Fetching declaration state for {declaration_id:?} from ledger tip {tip:?}"
        );

        // Get ledger state at tip
        let Some(ledger_state) = chain_api.get_ledger_state(tip).await? else {
            return Err(format!("Ledger state not found for tip {tip:?}").into());
        };

        // Look up the declaration in the SDP ledger
        let sdp_ledger = ledger_state.mantle_ledger().sdp_ledger();
        let Some(declaration) = sdp_ledger.get_declaration(&declaration_id) else {
            return Ok(None);
        };

        Ok(Some(RuntimeDeclarationContext {
            declaration: RuntimeDeclaration {
                id: declaration_id,
                zk_id: declaration.zk_id,
                service_note: declaration.service_note,
                nonce: declaration.nonce,
                tip,
            },
            chain_epoch: u32::from(ledger_state.epoch_state().epoch),
            chain_slot: u64::from(ledger_state.slot()),
            provider_id: declaration.provider_id,
        }))
    }

    fn reply(
        reply_channel: Option<oneshot::Sender<Result<SdpSubmission, DynError>>>,
        response: Result<SdpSubmission, DynError>,
        request: &str,
    ) {
        let Some(reply_channel) = reply_channel else {
            return;
        };
        if reply_channel.send(response).is_err() {
            tracing::error!(target: LOG_TARGET, "Failed to send {request} response");
        }
    }

    #[expect(
        clippy::cognitive_complexity,
        reason = "TODO: address this in a dedicated refactor"
    )]
    async fn submit_declaration(
        declaration: Box<DeclarationRequest>,
        wallet_adapter: &WalletAdapter,
        mempool_adapter: &MempoolAdapter,
        wallet_config: &SdpWalletConfig,
    ) -> Result<TxHash, DynError> {
        let tx_builder = MantleTxBuilder::new();
        let declaration_id = declaration.id();
        let provider_id = declaration.provider_id;
        let zk_id = declaration.zk_id;

        debug!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = "sdp_declaration_submission_requested",
            provider_id = ?provider_id,
            declaration_id = ?declaration_id,
            zk_id = ?zk_id,
            "Requested SDP declaration transaction submission"
        );

        let signed_tx = match wallet_adapter
            .declare_tx(tx_builder, *declaration, wallet_config)
            .await
        {
            Ok(tx) => tx,
            Err(e) => {
                error!(target: LOG_TARGET, "Failed to create declaration transaction: {:?}", e);
                metrics::declaration_tx_failures_total();
                return Err(e.into());
            }
        };

        let tx_id = signed_tx.hash();
        debug!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = "sdp_declaration_tx_created",
            provider_id = ?provider_id,
            declaration_id = ?declaration_id,
            zk_id = ?zk_id,
            tx_id = ?tx_id,
            "Created SDP declaration transaction"
        );

        if let Err(e) = mempool_adapter.post_tx(signed_tx).await {
            error!(target: LOG_TARGET, "Failed to post declaration to mempool: {:?}", e);
            metrics::declaration_mempool_failures_total();
            return Err(e.into());
        }

        info!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = "sdp_declaration_submitted",
            provider_id = ?provider_id,
            declaration_id = ?declaration_id,
            zk_id = ?zk_id,
            tx_id = ?tx_id,
            "Submitted SDP declaration transaction"
        );

        metrics::declaration_success_total();
        Ok(tx_id)
    }

    async fn handle_post_activity<'adapters>(
        &mut self,
        metadata: ActivityMetadata,
        wallet_adapter: &'adapters WalletAdapter,
        mempool_adapter: &'adapters MempoolAdapter,
        chain_api: &'adapters CryptarchiaServiceApi<ChainService>,
        reply_channel: Option<oneshot::Sender<Result<SdpSubmission, DynError>>>,
    ) -> Option<PendingSubmission<'adapters>> {
        let Some(Participation::Live(declaration_id)) = self.participation(chain_api).await else {
            tracing::error!(target: LOG_TARGET, "No declaration_id set. Cannot post activity without declaration.");
            Self::reply(
                reply_channel,
                Err(DynError::from(
                    "No declaration_id set. Cannot post activity without declaration.",
                )),
                "post activity",
            );
            return None;
        };

        let activity = Activity {
            declaration_id,
            metadata,
        };

        let wallet_config = self.wallet_config.clone();
        // Released once the activity is known to replace the one tracked.
        let previous_funding = std::mem::take(&mut self.activity_funding);
        Some(Box::pin(async move {
            let submission = Self::submit_activity(
                activity.clone(),
                previous_funding,
                wallet_adapter,
                mempool_adapter,
                chain_api,
                &wallet_config,
            )
            .await;
            Submission::Activity {
                activity,
                submission,
                reply_channel,
            }
        }))
    }

    /// Checks the window for both the initial submission and every retry
    /// before the wallet reserves notes for the transaction.
    ///
    /// `previous_funding`, the notes funding the tracked activity's
    /// transaction, is released unless the activity is expired: an expired
    /// activity replaces nothing, so they're handed back in
    /// [`ActivityOutcome::Expired`].
    async fn submit_activity(
        activity: Activity,
        previous_funding: Vec<NoteNullifier>,
        wallet_adapter: &WalletAdapter,
        mempool_adapter: &MempoolAdapter,
        chain_api: &CryptarchiaServiceApi<ChainService>,
        wallet_config: &SdpWalletConfig,
    ) -> ActivityOutcome {
        trace!(
            target: LOG_TARGET,
            epoch = ?activity.metadata.submission_epoch(),
            "submitting activity message"
        );

        let Ok(context) =
            Self::try_fetch_runtime_declaration(activity.declaration_id, chain_api).await
        else {
            error!(target: LOG_TARGET, "Can't find declaration. Cannot post activity without declaration.");
            wallet_adapter.release_notes(previous_funding).await;
            return ActivityOutcome::Attempted(Err(
                ActivityProofSubmissionError::DeclarationNotFound,
            ));
        };

        if Self::is_expired_at(&activity, &context) {
            return ActivityOutcome::Expired { previous_funding };
        }
        wallet_adapter.release_notes(previous_funding).await;

        ActivityOutcome::Attempted(
            Self::fund_and_post_activity(
                activity,
                context,
                wallet_adapter,
                mempool_adapter,
                wallet_config,
            )
            .await,
        )
    }

    /// Whether `activity` is expired at the chain epoch of `context`.
    fn is_expired_at(activity: &Activity, context: &RuntimeDeclarationContext) -> bool {
        let expired = activity.is_expired(context.chain_epoch.into());
        if expired {
            debug!(
                target: LOG_TARGET,
                submission_epoch = ?activity.metadata.submission_epoch(),
                chain_epoch = context.chain_epoch,
                "Skipping expired activity proof"
            );
        }
        expired
    }

    /// Funds and posts the activity after checking its submission window.
    #[expect(
        clippy::cognitive_complexity,
        clippy::too_many_lines,
        reason = "TODO: address this in a dedicated refactor"
    )]
    async fn fund_and_post_activity(
        activity: Activity,
        context: RuntimeDeclarationContext,
        wallet_adapter: &WalletAdapter,
        mempool_adapter: &MempoolAdapter,
        wallet_config: &SdpWalletConfig,
    ) -> Result<SubmittedActivity, ActivityProofSubmissionError> {
        let RuntimeDeclarationContext {
            declaration,
            chain_epoch,
            chain_slot,
            provider_id,
        } = context;

        let Some(nonce) = next_message_nonce(declaration.nonce) else {
            error!(target: LOG_TARGET, "SDP nonce sequence exhausted; cannot post activity");
            return Err(ActivityProofSubmissionError::TransactionBuildFailed);
        };

        let proof_epoch = u32::from(activity.metadata.origin_epoch());

        debug!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = "sdp_activity_submission_requested",
            proof_epoch,
            chain_epoch,
            chain_slot,
            provider_id = ?provider_id,
            zk_id = ?declaration.zk_id,
            declaration_id = %declaration.id,
            "Requested SDP activity transaction submission"
        );

        let active_message = ActiveMessage {
            declaration_id: declaration.id,
            nonce,
            metadata: activity.metadata,
        };

        let tx_builder = MantleTxBuilder::new();

        let (signed_tx, fee, funding) = match wallet_adapter
            .active_tx(tx_builder, active_message, wallet_config)
            .await
        {
            Ok(tx) => tx,
            Err(e) => {
                error!(
                    target: LOG_TARGET,
                    diagnostic = BLEND_REACHABILITY,
                    event = "sdp_activity_tx_failed",
                    proof_epoch,
                    chain_epoch,
                    chain_slot,
                    provider_id = ?provider_id,
                    zk_id = ?declaration.zk_id,
                    declaration_id = ?declaration.id,
                    stage = "create",
                    error = %e,
                    "Failed to create SDP activity transaction"
                );
                metrics::activity_tx_failures_total();
                if matches!(e, SdpWalletError::Funding(_)) {
                    return Err(ActivityProofSubmissionError::FundingFailed);
                }
                return Err(ActivityProofSubmissionError::TransactionBuildFailed);
            }
        };

        let tx_id = signed_tx.hash();
        debug!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = "sdp_activity_tx_created",
            proof_epoch,
            chain_epoch,
            chain_slot,
            provider_id = ?provider_id,
            zk_id = ?declaration.zk_id,
            declaration_id = %declaration.id,
            tx_id = %tx_id,
            "Created SDP activity transaction"
        );

        if let Err(e) = mempool_adapter.post_tx(signed_tx).await {
            error!(
                target: LOG_TARGET,
                diagnostic = BLEND_REACHABILITY,
                event = "sdp_activity_tx_failed",
                proof_epoch,
                chain_epoch,
                chain_slot,
                provider_id = ?provider_id,
                zk_id = ?declaration.zk_id,
                declaration_id = ?declaration.id,
                stage = "submit",
                tx_id = ?tx_id,
                error = %e,
                "Failed to submit SDP activity transaction"
            );
            metrics::activity_mempool_failures_total();
            wallet_adapter.release_notes(funding).await;
            return Err(ActivityProofSubmissionError::MempoolRejected);
        }

        info!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = "sdp_activity_tx_submitted",
            proof_epoch,
            chain_epoch,
            chain_slot,
            provider_id = ?provider_id,
            zk_id = ?declaration.zk_id,
            declaration_id = %declaration.id,
            tx_id = %tx_id,
            "Submitted SDP activity transaction"
        );
        metrics::activity_success_total();
        Ok(SubmittedActivity {
            submission: ActivitySubmission {
                tip: declaration.tip,
                tx_id,
                fee,
            },
            funding,
        })
    }

    async fn submit_withdrawal(
        declaration_id: DeclarationId,
        wallet_adapter: &WalletAdapter,
        mempool_adapter: &MempoolAdapter,
        chain_api: &CryptarchiaServiceApi<ChainService>,
        wallet_config: &SdpWalletConfig,
    ) -> Result<TxHash, DynError> {
        let Ok(RuntimeDeclarationContext { declaration, .. }) =
            Self::try_fetch_runtime_declaration(declaration_id, chain_api).await
        else {
            error!(target: LOG_TARGET, "Can't find declaration. Cannot post activity without declaration.");
            metrics::withdrawal_validation_failures_total();
            return Err(DynError::from(
                "Can't find declaration. Cannot post withdrawal without declaration.",
            ));
        };

        let tx_builder = MantleTxBuilder::new();

        // A withdrawal carries no nonce: it is valid while no withdrawal is
        // scheduled.
        let signed_tx = match wallet_adapter
            .withdraw_tx(tx_builder, &declaration, wallet_config)
            .await
        {
            Ok(tx) => tx,
            Err(e) => {
                error!(target: LOG_TARGET, "Failed to create withdrawal transaction: {:?}", e);
                metrics::withdrawal_tx_failures_total();
                return Err(e.into());
            }
        };

        let tx_id = signed_tx.hash();

        if let Err(e) = mempool_adapter.post_tx(signed_tx).await {
            error!(target: LOG_TARGET, "Failed to post withdrawal to mempool: {:?}", e);
            metrics::withdrawal_mempool_failures_total();
            return Err(e.into());
        }

        metrics::withdrawal_success_total();
        Ok(tx_id)
    }

    /// Tracks the active message restored from the previous run again,
    /// unless it belongs to another declaration or its submission epoch has
    /// already passed.
    async fn restore_active_message_tracker(
        &mut self,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) {
        let Some(activity) = self.restored_activity.take() else {
            return;
        };

        match self
            .validate_restored_active_message(&activity, chain_api)
            .await
        {
            Ok(()) => {
                debug!(target: LOG_TARGET, "creating tracker for the restored active message");
                self.active_message_tracker = Some(IntentTracker::new(
                    activity,
                    self.active_message_tracker_config.clone(),
                    None,
                    chain_api.clone(),
                ));
            }
            Err(reason) => {
                warn!(target: LOG_TARGET, %reason, "dropping the stale restored active message");
                self.update_state();
            }
        }
    }

    async fn validate_restored_active_message(
        &self,
        activity: &Activity,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) -> Result<(), DynError> {
        let tip_epoch = self.fetch_tip_epoch(chain_api).await?;
        let live_declaration_id = self
            .participation(chain_api)
            .await
            .and_then(|participation| participation.live());
        Ok(activity.validate(live_declaration_id, tip_epoch)?)
    }

    async fn fetch_tip_epoch(
        &self,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) -> Result<Epoch, DynError> {
        let tip = chain_api.info().await?.cryptarchia_info.tip;
        let ledger_state = chain_api
            .get_ledger_state(tip)
            .await?
            .ok_or_else(|| format!("ledger state not found for tip {tip:?}"))?;
        Ok(ledger_state.epoch_state().epoch)
    }

    /// Updates/persists the service state.
    fn update_state(&self) {
        let pending_activity = self
            .active_message_tracker
            .as_ref()
            .map(|tracker| tracker.intent().clone());
        self.service_resources_handle
            .state_updater
            .update(Some(SdpState::new(
                pending_activity,
                self.last_activity_proof_report,
                self.last_activity_fee,
            )));
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activity {
    declaration_id: DeclarationId,
    metadata: ActivityMetadata,
}

impl Intent for Activity {
    type Error = IntentStatusCheckFailed;

    /// The intent of an active message is to refresh the `Declaration::active`
    /// field.
    fn status(&self, ledger: &LedgerState) -> Result<IntentStatus, Self::Error> {
        let declaration = ledger
            .mantle_ledger()
            .sdp_ledger()
            .get_declaration(&self.declaration_id)
            .ok_or_else(|| IntentStatusCheckFailed("declaration not exist".to_owned()))?;

        if self.is_applied(declaration.active, declaration.nonce) {
            Ok(IntentStatus::Applied)
        } else {
            Ok(IntentStatus::NotApplied)
        }
    }
}

impl Activity {
    /// Returns whether the ledger has accepted an activity message for the
    /// submission epoch or a later one.
    ///
    /// A genesis declaration starts with `active = 2`. Only an accepted
    /// activity message advances the nonce sequence from zero.
    fn is_applied(&self, active: Epoch, nonce: Nonce) -> bool {
        nonce.sequence() > 0 && active >= self.metadata.submission_epoch()
    }

    /// Returns whether the chain tip has passed the proof's submission epoch.
    ///
    /// Blend can send a proof while the tip is still in the previous epoch.
    /// Both live submissions and recovery use the tip epoch, so a lagging
    /// node can still fund a proof after the local clock has passed the
    /// submission epoch.
    fn is_expired(&self, tip_epoch: Epoch) -> bool {
        self.metadata.submission_epoch() < tip_epoch
    }

    /// Validates [`Activity`] against `declaration_id` and `tip_epoch`.
    ///
    /// If the activity has a different declaration ID or has the submission
    /// epoch older than the `tip_epoch`, this function returns an error.
    ///
    /// This can be used to check whether an active message restored from
    /// the service state is still valid.
    fn validate(
        &self,
        declaration_id: Option<DeclarationId>,
        tip_epoch: Epoch,
    ) -> Result<(), InvalidActiveMessageError> {
        if Some(self.declaration_id) != declaration_id {
            return Err(InvalidActiveMessageError::AnotherDeclaration);
        }

        if self.is_expired(tip_epoch) {
            return Err(InvalidActiveMessageError::Stale {
                submission_epoch: self.metadata.submission_epoch(),
                tip_epoch,
            });
        }

        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
enum InvalidActiveMessageError {
    #[error("active message belongs to another declaration")]
    AnotherDeclaration,
    #[error(
        "active message is stale: submission_epoch({submission_epoch:?}) < tip_epoch({tip_epoch:?})"
    )]
    Stale {
        submission_epoch: Epoch,
        tip_epoch: Epoch,
    },
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct IntentStatusCheckFailed(String);

#[async_trait]
impl<ChainService> intent::LedgerStateProvider for CryptarchiaServiceApi<ChainService>
where
    ChainService: CryptarchiaServiceData<Tx: Send> + Send + Sync,
{
    type Error = lb_chain_service::api::ApiError;

    async fn get(&self, block: HeaderId) -> Result<Option<LedgerState>, Self::Error> {
        Ok(self.get_ledger_state(block).await?)
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use lb_blend_proofs::{quota::VerifiedProofOfQuota, selection::VerifiedProofOfSelection};
    use lb_core::sdp::{Locator, SNAPSHOT_FINALIZATION_DELAY, blend::ActivityProof};
    use lb_groth16::Fr;
    use lb_key_management_system_keys::keys::{Ed25519Key, Ed25519PublicKey};

    use super::*;

    const DECLARATION_ID: DeclarationId = DeclarationId([1; 32]);

    #[test]
    fn declaration_config_comes_from_the_request() {
        let request = DeclarationRequest {
            service_type: ServiceType::BlendNetwork,
            locators: Locator::from_str("/ip4/1.1.1.1/udp/3000").unwrap().into(),
            provider_id: ProviderId(Ed25519PublicKey::from_bytes(&[10; 32]).unwrap()),
            zk_id: ZkPublicKey::new(Fr::from(2u64)),
            note_pk: ZkPublicKey::new(Fr::from(3u64)),
            note_stake_pk: ZkPublicKey::new(Fr::from(4u64)),
            amount: 1_000,
        };
        let config = DeclarationConfig::from(&request);
        assert_eq!(
            (config.service_type, config.provider_id, config.zk_id),
            (request.service_type, request.provider_id, request.zk_id)
        );
    }

    #[test]
    fn genesis_declaration_has_no_applied_activity() {
        let nonce = Nonce::new(Epoch::new(0), 0);

        assert!(!activity(0).is_applied(SNAPSHOT_FINALIZATION_DELAY, nonce));
        assert!(!activity(1).is_applied(SNAPSHOT_FINALIZATION_DELAY, nonce));
    }

    #[test]
    fn applied_activity_must_reach_the_submission_epoch() {
        let nonce = Nonce::new(Epoch::new(0), 1);
        let proof = activity(1);

        assert!(!proof.is_applied(Epoch::new(1), nonce));
        assert!(proof.is_applied(Epoch::new(2), nonce));
        assert!(proof.is_applied(Epoch::new(3), nonce));
    }

    #[test]
    fn activity_expires_only_after_its_submission_epoch() {
        let proof = activity(1);

        assert!(!proof.is_expired(Epoch::new(1)));
        assert!(!proof.is_expired(Epoch::new(2)));
        assert!(proof.is_expired(Epoch::new(3)));
    }

    #[test]
    fn restored_active_message_of_another_declaration_is_invalid() {
        let activity = activity(1);
        assert!(matches!(
            activity.validate(Some(DeclarationId([2; 32])), 2.into()),
            Err(InvalidActiveMessageError::AnotherDeclaration)
        ));
        assert!(matches!(
            activity.validate(None, 2.into()),
            Err(InvalidActiveMessageError::AnotherDeclaration)
        ));
    }

    #[test]
    fn stale_restored_active_message_is_invalid() {
        let activity = activity(1);
        assert_eq!(activity.metadata.submission_epoch(), Epoch::new(2));
        assert!(matches!(
            activity.validate(Some(DECLARATION_ID), 3.into()),
            Err(InvalidActiveMessageError::Stale { .. })
        ));
    }

    #[test]
    fn restored_active_message_not_older_than_tip_epoch_is_valid() {
        let activity = activity(1);
        assert_eq!(activity.metadata.submission_epoch(), Epoch::new(2));
        activity.validate(Some(DECLARATION_ID), 2.into()).unwrap();
        // the tip epoch lags behind the submission epoch
        activity.validate(Some(DECLARATION_ID), 1.into()).unwrap();
    }

    #[test]
    fn next_message_nonce_continues_from_recovered_ledger_declaration() {
        assert_eq!(
            next_message_nonce(Nonce::new(Epoch::new(10), 41)),
            Some(Nonce::new(Epoch::new(10), 42))
        );
    }

    fn activity(proof_epoch: u32) -> Activity {
        Activity {
            declaration_id: DECLARATION_ID,
            metadata: ActivityMetadata::Blend(Box::new(ActivityProof {
                epoch: proof_epoch.into(),
                signing_key: Ed25519Key::from_bytes(&[0; _]).public_key(),
                proof_of_quota: VerifiedProofOfQuota::from_bytes_unchecked([0; _]).into(),
                proof_of_selection: VerifiedProofOfSelection::from_bytes_unchecked([0; _]).into(),
            })),
        }
    }
}
