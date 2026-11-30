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
use lb_chain_service::{
    ChainServiceInfo, Epoch, ProcessedBlockEvent,
    api::{CryptarchiaServiceApi, CryptarchiaServiceData},
};
use lb_core::{
    header::HeaderId,
    mantle::{
        NoteId, SignedOps,
        gas::GasCost,
        ledger::verification_mode::StandardMode,
        traits::Hashable as _,
        transactions::{MantleTxBuilder, TxHash, states::Preverified},
    },
    sdp::{
        ActiveMessage, ActivityMetadata, Declaration, DeclarationId, DeclarationMessage, Locators,
        Nonce, ProviderId, ServiceType, WithdrawMessage,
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
    /// The ID a declaration of this provider gets under the rules in force
    /// today. A declaration made under the rules of releases 0.3.1 to 0.3.6
    /// keeps the ID those gave it, so this is only what the ledger keys the
    /// declaration by if it was not made under them:
    /// [`ProviderIdentity::find_on_ledger`] tells.
    #[must_use]
    pub fn id(&self) -> DeclarationId {
        DeclarationId::derive(self.service_type, self.zk_id)
    }

    /// Who this provider is, whatever its locators.
    #[must_use]
    pub const fn identity(&self) -> ProviderIdentity {
        ProviderIdentity {
            service_type: self.service_type,
            provider_id: self.provider_id,
            zk_id: self.zk_id,
        }
    }
}

/// Who a provider of a service is.
///
/// It is what a declaration of the provider keeps for as long as it lives,
/// whichever rules it was made under and whatever ID they gave it. The
/// locators are not part of it: a provider may change them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderIdentity {
    pub service_type: ServiceType,
    pub provider_id: ProviderId,
    pub zk_id: ZkPublicKey,
}

impl ProviderIdentity {
    /// The ID the ledger keys this provider's declaration by, among
    /// `declarations`, which are those of its service: the declaration with
    /// its provider ID and its `zk_id`.
    ///
    /// Several declarations of one provider are told apart by a scheduled
    /// withdrawal and by their locators: a declaration that is not being
    /// withdrawn comes first, then one with the `preferred_locators`, then
    /// the latest one. With `live_only`, a declaration being withdrawn is not
    /// found at all.
    #[must_use]
    pub fn find_on_ledger<'a>(
        &self,
        declarations: impl IntoIterator<Item = (&'a DeclarationId, &'a Declaration)>,
        preferred_locators: Option<&Locators>,
        live_only: bool,
    ) -> Option<DeclarationId> {
        declarations
            .into_iter()
            .filter(|(_, declaration)| {
                declaration.service_type == self.service_type
                    && declaration.provider_id == self.provider_id
                    && declaration.zk_id == self.zk_id
                    && !(live_only && declaration.withdraw_at.is_some())
            })
            .max_by_key(|(_, declaration)| {
                (
                    declaration.withdraw_at.is_none(),
                    preferred_locators.is_some_and(|locators| declaration.locators == *locators),
                    declaration.created,
                )
            })
            .map(|(id, _)| *id)
    }
}

impl From<&DeclarationMessage> for DeclarationConfig {
    fn from(message: &DeclarationMessage) -> Self {
        Self {
            provider_id: message.provider_id,
            zk_id: message.zk_id,
            locators: message.locators.clone(),
            service_type: message.service_type,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SdpSettings {
    pub declaration: Option<DeclarationConfig>,
    /// Who the node is as a provider, from the keys it holds, when it holds
    /// them: a node with no `declaration` then finds the one it made through
    /// the API of an earlier release, whose recovery state is not read.
    #[serde(skip)]
    pub own_provider: Option<ProviderIdentity>,
    pub wallet_config: SdpWalletConfig,
    pub active_message_tracker: intent::Config,
    #[serde(skip)]
    pub recovery_data: RecoveryData,
}

impl SdpSettings {
    #[must_use]
    pub fn declaration_id(&self) -> Option<DeclarationId> {
        self.declaration.as_ref().map(DeclarationConfig::id)
    }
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
    pub service_note_id: NoteId,
    pub nonce: Nonce,
    pub tip: HeaderId,
}

#[derive(Clone, Copy, Debug)]
pub struct SdpStatus {
    pub participation: Option<Participation>,
    pub last_activity_proof_report: Option<ActivityProofReport>,
}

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
        declaration: Box<DeclarationMessage>,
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
    SetCurrentDeclarationId {
        declaration_id: Option<DeclarationId>,
        reply_channel: oneshot::Sender<Result<(), SdpError>>,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum Participation {
    Live(DeclarationId),
    Withdrawn(DeclarationId),
}

impl Participation {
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
    participation: Option<Participation>,
    /// The provider whose declaration the live participation was guessed
    /// from, by [`DeclarationConfig::id`]: the configured one, or the one
    /// last declared through this service. The ledger may key its
    /// declaration by another ID, which is then read from the ledger.
    declared_provider: Option<DeclarationConfig>,
    /// Who the node is as a provider, from the keys it holds.
    own_provider: Option<ProviderIdentity>,
    /// Whether a node with no participation takes up the live declaration of
    /// [`Self::own_provider`] it finds in the ledger. Not once the operator
    /// has cleared the participation.
    adopt_own_declaration: bool,
    wallet_config: SdpWalletConfig,
    active_message_tracker_config: intent::Config,
    active_message_tracker: Option<IntentTracker<Activity, CryptarchiaServiceApi<ChainService>>>,
    /// Activity message restored from the previous run, to be tracked again.
    restored_activity: Option<Activity>,
    last_activity_proof_report: Option<ActivityProofReport>,
    /// The fee of the last activity proof submitted.
    last_activity_fee: Option<GasCost>,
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

        let participation = initial_state
            .updated
            .and(initial_state.participation)
            .or_else(|| settings.declaration_id().map(Participation::Live));

        Ok(Self {
            participation,
            declared_provider: settings.declaration,
            own_provider: settings.own_provider,
            adopt_own_declaration: true,
            service_resources_handle,
            wallet_config: settings.wallet_config,
            active_message_tracker_config: settings.active_message_tracker,
            active_message_tracker: None,
            restored_activity: initial_state.pending_activity,
            last_activity_proof_report: initial_state.last_activity_proof_report,
            last_activity_fee: initial_state.last_activity_fee,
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

        // The stored blocks only: the chain may still be far behind, so the
        // declaration is looked for again whenever it is needed.
        self.resolve_declared_provider(&chain_api).await;
        self.validate_initial_declaration_status(&chain_api).await?;
        self.restore_active_message_tracker(&chain_api).await;

        // Wrapped so that lag on the broadcast channel surfaces as an item
        // rather than being dropped by a `select!` pattern.
        let mut new_blocks = BroadcastStream::new(chain_api.subscribe_new_blocks().await?);

        self.service_resources_handle.status_updater.notify_ready();
        info!(
            target: LOG_TARGET,
            "Service '{}' is ready.",
            <RuntimeServiceId as AsServiceId<Self>>::SERVICE_ID
        );

        loop {
            tokio::select! {
                Some(msg) = self.service_resources_handle.inbound_relay.recv() => {
                    self.handle_message(msg, &wallet_adapter, &mempool_adapter, &chain_api).await;
                }
                Some(event) = new_blocks.next() => match event {
                    Ok(event) => {
                        self.handle_new_block(event, &wallet_adapter, &mempool_adapter, &chain_api).await;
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
    async fn handle_message(
        &mut self,
        msg: SdpMessage,
        wallet_adapter: &WalletAdapter,
        mempool_adapter: &MempoolAdapter,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) {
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
                .await;
            }
            SdpMessage::PostDeclaration {
                declaration,
                reply_channel,
            } => {
                metrics::declarations_total();

                self.handle_post_declaration(
                    declaration,
                    wallet_adapter,
                    mempool_adapter,
                    reply_channel,
                )
                .await;
            }
            SdpMessage::PostWithdrawal {
                declaration_id,
                reply_channel,
            } => {
                metrics::withdrawals_total();

                self.handle_post_withdrawal(
                    declaration_id,
                    wallet_adapter,
                    mempool_adapter,
                    chain_api,
                    reply_channel,
                )
                .await;
            }
            SdpMessage::GetStatus { reply_channel } => {
                self.resolve_declared_provider(chain_api).await;
                if reply_channel.send(self.status()).is_err() {
                    error!(target: LOG_TARGET, "Failed to send status response.");
                }
            }
            SdpMessage::GetBlendStatus { reply_channel } => {
                self.resolve_declared_provider(chain_api).await;
                let status = self.blend_status(chain_api).await;
                if reply_channel.send(status).is_err() {
                    error!(target: LOG_TARGET, "Failed to send Blend status response.");
                }
            }
            SdpMessage::SetCurrentDeclarationId {
                declaration_id,
                reply_channel,
            } => {
                self.handle_set_current_declaration_id(declaration_id, reply_channel, chain_api)
                    .await;
            }
        }
    }

    async fn blend_status(
        &self,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) -> Result<SdpBlendStatus, DynError> {
        let declaration_id = self
            .participation
            .map(|participation| participation.declaration_id());
        let Some(chain_status) = chain_api.get_blend_status(declaration_id).await? else {
            return Err("Ledger state not found for the tip".into());
        };
        Ok(SdpBlendStatus::new(
            self.participation,
            self.last_activity_proof_report,
            self.last_activity_fee,
            chain_status,
        ))
    }

    #[must_use]
    const fn status(&self) -> SdpStatus {
        SdpStatus {
            participation: self.participation,
            last_activity_proof_report: self.last_activity_proof_report,
        }
    }

    async fn handle_new_block(
        &mut self,
        event: ProcessedBlockEvent,
        wallet_adapter: &WalletAdapter,
        mempool_adapter: &MempoolAdapter,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) {
        let Some(tracker) = self.active_message_tracker.as_mut() else {
            trace!(target: LOG_TARGET, "no active message tracker exists");
            return;
        };

        match tracker.handle_tip(event.tip, event.lib).await {
            Ok(outcome) => {
                self.handle_active_message_tracker_outcome(
                    outcome,
                    wallet_adapter,
                    mempool_adapter,
                    chain_api,
                )
                .await;
            }
            Err(err) => {
                error!(target: LOG_TARGET, %err, "active message tracker failed to handle tip");
            }
        }
    }

    async fn handle_active_message_tracker_outcome(
        &mut self,
        outcome: intent::Outcome<Activity>,
        wallet_adapter: &WalletAdapter,
        mempool_adapter: &MempoolAdapter,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) {
        match outcome {
            intent::Outcome::StatusChecked {
                intent: activity,
                status,
            } => {
                self.handle_active_message_status(
                    activity,
                    status,
                    wallet_adapter,
                    mempool_adapter,
                    chain_api,
                )
                .await;
            }
            intent::Outcome::WaitingforMoreTipChanges => {
                trace!(target: LOG_TARGET, "active message tracker waiting for more tip changes before status check");
            }
            intent::Outcome::Finalized => {
                debug!(target: LOG_TARGET, "active message intent has been finalized in the LIB: dropping the tracker");
                self.active_message_tracker = None;
                self.update_state();
            }
        }
    }

    async fn handle_active_message_status(
        &mut self,
        activity: Activity,
        status: IntentStatus,
        wallet_adapter: &WalletAdapter,
        mempool_adapter: &MempoolAdapter,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) {
        match status {
            IntentStatus::NotApplied => {
                trace!(target: LOG_TARGET, "active message status: not applied in the tip ledger: resubmitting it");
                self.handle_submit_activity(activity, wallet_adapter, mempool_adapter, chain_api)
                    .await;
            }
            IntentStatus::Applied => {
                trace!(target: LOG_TARGET, "active message status: applied in the tip ledger: keep tracking it");
            }
        }
    }

    /// Points the participation at the ID the ledger keys the node's
    /// declaration by, when the node cannot know it otherwise.
    ///
    /// That is in two cases:
    /// - The live participation is a guess, [`DeclarationConfig::id`], from the
    ///   declared provider. The guess is the ID of a declaration made under the
    ///   rules in force today, but a declaration made under the rules of
    ///   releases 0.3.1 to 0.3.6 keeps the ID those gave it, which covers the
    ///   locators it was made with.
    /// - The node has no participation, but holds the keys of a provider: it
    ///   may have declared through the API of an earlier release, whose
    ///   recovery state is not read.
    ///
    /// In both, the declaration is found in the ledger at the tip by the
    /// identity of its provider. Once found, the participation is neither a
    /// guess nor missing, and the ledger is not searched again.
    ///
    /// Nothing changes while the ledger at the tip holds no such declaration:
    /// the node may still be syncing, the declaration may not be in a block
    /// yet, or the node may not be a provider.
    async fn resolve_declared_provider(&mut self, chain_api: &CryptarchiaServiceApi<ChainService>) {
        let (identity, locators, guessed_id) = match self.participation {
            Some(Participation::Live(guessed_id)) => {
                let Some(provider) = self
                    .declared_provider
                    .as_ref()
                    .filter(|provider| provider.id() == guessed_id)
                else {
                    return;
                };
                (
                    provider.identity(),
                    Some(provider.locators.clone()),
                    Some(guessed_id),
                )
            }
            None if self.adopt_own_declaration => {
                let Some(identity) = self.own_provider else {
                    return;
                };
                (identity, None, None)
            }
            Some(Participation::Withdrawn(_)) | None => return,
        };

        let found = match Self::find_declaration(
            &identity,
            locators.as_ref(),
            guessed_id,
            chain_api,
        )
        .await
        {
            Ok(found) => found,
            Err(err) => {
                warn!(target: LOG_TARGET, %err, "Could not look for the node's declaration in the ledger");
                return;
            }
        };
        let Some(declaration_id) = found.filter(|id| Some(*id) != guessed_id) else {
            return;
        };

        info!(
            target: LOG_TARGET,
            provider_id = ?identity.provider_id,
            zk_id = ?identity.zk_id,
            ?guessed_id,
            ?declaration_id,
            "Found the node's declaration in the ledger by the identity of its provider: using the ID the ledger keys it by"
        );
        self.participation = Some(Participation::Live(declaration_id));
        self.update_state();
    }

    /// The ID the ledger at the tip keys the declaration of `identity` by:
    /// `guessed_id` if there is one and the ledger has it, else that of the
    /// declaration with that identity, if any. With no guess, the node is
    /// not known to take part, and only a declaration that is not being
    /// withdrawn is found.
    async fn find_declaration(
        identity: &ProviderIdentity,
        preferred_locators: Option<&Locators>,
        guessed_id: Option<DeclarationId>,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) -> Result<Option<DeclarationId>, DynError> {
        let tip = chain_api.info().await?.cryptarchia_info.tip;
        let Some(ledger_state) = chain_api.get_ledger_state(tip).await? else {
            return Err(format!("Ledger state not found for tip {tip:?}").into());
        };
        let sdp_ledger = ledger_state.mantle_ledger().sdp_ledger();
        if let Some(guessed_id) = guessed_id
            && sdp_ledger.get_declaration(&guessed_id).is_some()
        {
            return Ok(Some(guessed_id));
        }
        Ok(sdp_ledger
            .get_declarations_by_service(identity.service_type)
            .and_then(|declarations| {
                identity.find_on_ledger(declarations, preferred_locators, guessed_id.is_none())
            }))
    }

    /// Attempt to restore declaration state from the ledger on startup.
    ///
    /// If a `declaration_id` is configured, fetches the full declaration info
    /// (including current nonce) from the ledger. This ensures the service
    /// continues with the correct nonce after a restart.
    async fn try_fetch_runtime_declaration(
        &self,
        declaration_id: DeclarationId,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) -> Result<RuntimeDeclarationContext, SdpError> {
        self.fetch_declaration_from_ledger(chain_api, declaration_id)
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
        &self,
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
                service_note_id: declaration.service_note_id,
                nonce: declaration.nonce,
                tip,
            },
            chain_epoch: u32::from(ledger_state.epoch_state().epoch),
            chain_slot: u64::from(ledger_state.slot()),
            provider_id: declaration.provider_id,
        }))
    }

    async fn validate_initial_declaration_status(
        &self,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) -> Result<(), DynError> {
        let Some(Participation::Live(declaration_id)) = self.participation else {
            return Ok(());
        };

        match self
            .try_fetch_runtime_declaration(declaration_id, chain_api)
            .await
        {
            Ok(_) => Ok(()),
            Err(e) => match e {
                SdpError::ChainApi(err) => {
                    error!(target: LOG_TARGET, "Chain API error during declaration resolution: {err}");
                    Err(err)
                }
                SdpError::DeclarationNotFound(id) => {
                    warn!(
                        target: LOG_TARGET,
                        declaration_id = ?id,
                        "Declaration not found in ledger"
                    );
                    Ok(())
                }
                SdpError::LedgerStateNotFound(tip) => {
                    error!(target: LOG_TARGET, "Could not find ledger state for tip {tip:?}");
                    Err(format!("Missing ledger state at {tip:?}").into())
                }
            },
        }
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
    async fn handle_post_declaration(
        &mut self,
        declaration: Box<DeclarationMessage>,
        wallet_adapter: &WalletAdapter,
        mempool_adapter: &MempoolAdapter,
        reply_channel: oneshot::Sender<Result<SdpSubmission, DynError>>,
    ) {
        let tx_builder = MantleTxBuilder::new();
        let declaration_id = declaration.id();
        let provider_id = declaration.provider_id;
        let zk_id = declaration.zk_id;
        let declared_provider = DeclarationConfig::from(declaration.as_ref());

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
            .declare_tx(tx_builder, *declaration, &self.wallet_config)
            .await
        {
            Ok(tx) => tx,
            Err(e) => {
                error!(target: LOG_TARGET, "Failed to create declaration transaction: {:?}", e);
                metrics::declaration_tx_failures_total();
                Self::reply(Some(reply_channel), Err(e.into()), "post declaration");
                return;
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
            Self::reply(Some(reply_channel), Err(e.into()), "post declaration");
            return;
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
        Self::reply(
            Some(reply_channel),
            Ok(SdpSubmission::submitted(declaration_id, tx_id)),
            "post declaration",
        );

        self.participation = Some(Participation::Live(declaration_id));
        self.declared_provider = Some(declared_provider);
        self.update_state();
    }

    async fn handle_post_activity(
        &mut self,
        metadata: ActivityMetadata,
        wallet_adapter: &WalletAdapter,
        mempool_adapter: &MempoolAdapter,
        chain_api: &CryptarchiaServiceApi<ChainService>,
        reply_channel: Option<oneshot::Sender<Result<SdpSubmission, DynError>>>,
    ) {
        self.resolve_declared_provider(chain_api).await;
        let Some(Participation::Live(declaration_id)) = self.participation else {
            tracing::error!(target: LOG_TARGET, "No declaration_id set. Cannot post activity without declaration.");
            Self::reply(
                reply_channel,
                Err(DynError::from(
                    "No declaration_id set. Cannot post activity without declaration.",
                )),
                "post activity",
            );
            return;
        };

        let activity = Activity {
            declaration_id,
            metadata,
        };

        let submission = self
            .handle_submit_activity(activity.clone(), wallet_adapter, mempool_adapter, chain_api)
            .await;

        Self::reply(
            reply_channel,
            submission.map_or_else(
                || Err(DynError::from("Failed to submit activity transaction")),
                |ActivitySubmission { tx_id, .. }| {
                    Ok(SdpSubmission::submitted(declaration_id, tx_id))
                },
            ),
            "post activity",
        );

        let tip = submission.map(|ActivitySubmission { tip, .. }| tip);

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
    }

    /// Submits `activity` and records the outcome for
    /// [`SdpMessage::GetStatus`].
    async fn handle_submit_activity(
        &mut self,
        activity: Activity,
        wallet_adapter: &WalletAdapter,
        mempool_adapter: &MempoolAdapter,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) -> Option<ActivitySubmission> {
        let epoch = activity.metadata.origin_epoch();
        let submission = self
            .try_submit_activity(activity, wallet_adapter, mempool_adapter, chain_api)
            .await;

        self.last_activity_proof_report = Some(ActivityProofReport { epoch, submission });
        if let Ok(ActivitySubmission { fee, .. }) = submission {
            self.last_activity_fee = Some(fee);
        }
        self.update_state();

        submission.ok()
    }

    #[expect(
        clippy::cognitive_complexity,
        clippy::too_many_lines,
        reason = "TODO: address this in a dedicated refactor"
    )]
    async fn try_submit_activity(
        &self,
        activity: Activity,
        wallet_adapter: &WalletAdapter,
        mempool_adapter: &MempoolAdapter,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) -> Result<ActivitySubmission, ActivityProofSubmissionError> {
        trace!(
            target: LOG_TARGET,
            epoch = ?activity.metadata.submission_epoch(),
            "submitting activity message"
        );

        let Ok(RuntimeDeclarationContext {
            declaration,
            chain_epoch,
            chain_slot,
            provider_id,
        }) = self
            .try_fetch_runtime_declaration(activity.declaration_id, chain_api)
            .await
        else {
            error!(target: LOG_TARGET, "Can't find declaration. Cannot post activity without declaration.");
            return Err(ActivityProofSubmissionError::DeclarationNotFound);
        };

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

        let (signed_tx, fee) = match wallet_adapter
            .active_tx(tx_builder, active_message, &self.wallet_config)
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
        Ok(ActivitySubmission {
            tip: declaration.tip,
            tx_id,
            fee,
        })
    }

    #[expect(
        clippy::cognitive_complexity,
        reason = "TODO: address this in a dedicated refactor"
    )]
    async fn handle_post_withdrawal(
        &mut self,
        declaration_id: DeclarationId,
        wallet_adapter: &WalletAdapter,
        mempool_adapter: &MempoolAdapter,
        chain_api: &CryptarchiaServiceApi<ChainService>,
        reply_channel: oneshot::Sender<Result<SdpSubmission, DynError>>,
    ) {
        let Ok(RuntimeDeclarationContext { declaration, .. }) = self
            .try_fetch_runtime_declaration(declaration_id, chain_api)
            .await
        else {
            error!(target: LOG_TARGET, "Can't find declaration. Cannot post activity without declaration.");
            metrics::withdrawal_validation_failures_total();
            Self::reply(
                Some(reply_channel),
                Err(DynError::from(
                    "Can't find declaration. Cannot post withdrawal without declaration.",
                )),
                "post withdrawal",
            );
            return;
        };

        let Some(nonce) = next_message_nonce(declaration.nonce) else {
            error!(target: LOG_TARGET, "SDP nonce sequence exhausted; cannot post withdrawal");
            metrics::withdrawal_validation_failures_total();
            Self::reply(
                Some(reply_channel),
                Err(DynError::from("Can't bump nonce")),
                "post withdrawal",
            );
            return;
        };

        let withdraw_message = WithdrawMessage::Master {
            declaration_id,
            nonce,
        };

        let tx_builder = MantleTxBuilder::new();

        let signed_tx = match wallet_adapter
            .withdraw_tx(tx_builder, withdraw_message, &self.wallet_config)
            .await
        {
            Ok(tx) => tx,
            Err(e) => {
                error!(target: LOG_TARGET, "Failed to create withdrawal transaction: {:?}", e);
                metrics::withdrawal_tx_failures_total();
                Self::reply(Some(reply_channel), Err(e.into()), "post withdrawal");
                return;
            }
        };
        let tx_id = signed_tx.hash();

        if let Err(e) = mempool_adapter.post_tx(signed_tx).await {
            error!(target: LOG_TARGET, "Failed to post withdrawal to mempool: {:?}", e);
            metrics::withdrawal_mempool_failures_total();
            Self::reply(Some(reply_channel), Err(e.into()), "post withdrawal");
            return;
        }

        metrics::withdrawal_success_total();

        Self::reply(
            Some(reply_channel),
            Ok(SdpSubmission::submitted(declaration_id, tx_id)),
            "post withdrawal",
        );

        self.participation = Some(Participation::Withdrawn(declaration_id));
        self.active_message_tracker = None;
        self.update_state();
    }

    async fn handle_set_current_declaration_id(
        &mut self,
        declaration_id: Option<DeclarationId>,
        reply_channel: oneshot::Sender<Result<(), SdpError>>,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) {
        let result = self
            .set_current_declaration_id(declaration_id, chain_api)
            .await;

        if let Err(e) = reply_channel.send(result) {
            error!(target: LOG_TARGET, "Failed to send response for set declaration: {e:?}");
        }
    }

    async fn set_current_declaration_id(
        &mut self,
        declaration_id: Option<DeclarationId>,
        chain_api: &CryptarchiaServiceApi<ChainService>,
    ) -> Result<(), SdpError> {
        let validated_declaration_id = match declaration_id {
            Some(id) => self
                .try_fetch_runtime_declaration(id, chain_api)
                .await
                .map(|_| Some(id))?,
            None => None,
        };

        self.participation = validated_declaration_id.map(Participation::Live);
        // An operator who cleared the participation does not want the node's
        // own declaration taken up again behind their back.
        self.adopt_own_declaration = validated_declaration_id.is_some();
        self.update_state();

        Ok(())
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
            .participation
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
                self.participation,
                pending_activity,
                self.last_activity_proof_report,
                self.last_activity_fee,
            )));
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

        // Check if the `active` field has been refreshed.
        if declaration.active >= self.metadata.submission_epoch() {
            Ok(IntentStatus::Applied)
        } else {
            Ok(IntentStatus::NotApplied)
        }
    }
}

impl Activity {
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

        let submission_epoch = self.metadata.submission_epoch();
        if submission_epoch < tip_epoch {
            return Err(InvalidActiveMessageError::Stale {
                submission_epoch,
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
    use lb_blend_proofs::{quota::VerifiedProofOfQuota, selection::VerifiedProofOfSelection};
    use lb_core::sdp::blend::ActivityProof;
    use lb_key_management_system_keys::keys::Ed25519Key;

    use super::*;

    const DECLARATION_ID: DeclarationId = DeclarationId([1; 32]);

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

    #[test]
    fn declaration_of_earlier_releases_is_found_by_the_identity_of_its_provider() {
        let message = DeclarationMessage::sample();
        let provider = DeclarationConfig::from(&message);
        let declaration = Declaration::new_legacy(Epoch::new(3), &message);
        let ledger_id = declaration.id();
        assert_ne!(ledger_id, provider.id());

        assert_eq!(
            provider.identity().find_on_ledger(
                [(&ledger_id, &declaration)],
                Some(&provider.locators),
                false
            ),
            Some(ledger_id)
        );
    }

    #[test]
    fn declaration_is_found_from_the_keys_of_its_provider_alone() {
        let message = DeclarationMessage::sample();
        let declaration = Declaration::new_legacy(Epoch::new(3), &message);
        let ledger_id = declaration.id();
        let identity = ProviderIdentity {
            service_type: message.service_type,
            provider_id: message.provider_id,
            zk_id: message.zk_id,
        };

        assert_eq!(
            identity.find_on_ledger([(&ledger_id, &declaration)], None, true),
            Some(ledger_id)
        );
    }

    #[test]
    fn declaration_being_withdrawn_is_not_taken_up_by_a_node_that_does_not_take_part() {
        let message = DeclarationMessage::sample();
        let provider = DeclarationConfig::from(&message);
        let withdrawing = Declaration {
            withdraw_at: Some(Epoch::new(9)),
            ..Declaration::new_legacy(Epoch::new(3), &message)
        };
        let ledger_id = withdrawing.id();

        assert_eq!(
            provider
                .identity()
                .find_on_ledger([(&ledger_id, &withdrawing)], None, true),
            None
        );
        assert_eq!(
            provider
                .identity()
                .find_on_ledger([(&ledger_id, &withdrawing)], None, false),
            Some(ledger_id)
        );
    }

    #[test]
    fn declaration_is_found_whatever_the_configured_locators() {
        let message = DeclarationMessage::sample();
        let declaration = Declaration::new_legacy(Epoch::new(3), &message);
        let ledger_id = declaration.id();
        let provider = DeclarationConfig {
            locators: other_locators(),
            ..DeclarationConfig::from(&message)
        };

        assert_eq!(
            provider.identity().find_on_ledger(
                [(&ledger_id, &declaration)],
                Some(&provider.locators),
                false
            ),
            Some(ledger_id)
        );
    }

    #[test]
    fn declaration_of_another_provider_is_not_found() {
        let message = DeclarationMessage::sample();
        let provider = DeclarationConfig::from(&message);

        let another_provider_id = DeclarationMessage {
            provider_id: ProviderId(Ed25519Key::from_bytes(&[7; 32]).public_key()),
            ..message.clone()
        };
        let another_zk_id = DeclarationMessage {
            zk_id: ZkPublicKey::zero(),
            ..message
        };
        for other in [another_provider_id, another_zk_id] {
            let declaration = Declaration::new_legacy(Epoch::new(3), &other);
            assert_eq!(
                provider.identity().find_on_ledger(
                    [(&declaration.id(), &declaration)],
                    Some(&provider.locators),
                    false
                ),
                None
            );
        }
    }

    #[test]
    fn declaration_that_is_not_being_withdrawn_is_preferred() {
        let message = DeclarationMessage::sample();
        let provider = DeclarationConfig::from(&message);

        // Declared with the configured locators, and being withdrawn.
        let withdrawing = Declaration {
            withdraw_at: Some(Epoch::new(9)),
            ..Declaration::new_legacy(Epoch::new(3), &message)
        };
        // Declared again since, with other locators.
        let live = Declaration::new_legacy(
            Epoch::new(5),
            &DeclarationMessage {
                locators: other_locators(),
                ..message
            },
        );
        let (withdrawing_id, live_id) = (withdrawing.id(), live.id());
        assert_ne!(withdrawing_id, live_id);

        assert_eq!(
            provider.identity().find_on_ledger(
                [(&withdrawing_id, &withdrawing), (&live_id, &live)],
                Some(&provider.locators),
                false
            ),
            Some(live_id)
        );
    }

    fn other_locators() -> Locators {
        "/ip4/127.0.0.1/udp/3999/quic-v1"
            .parse::<lb_core::sdp::Locator>()
            .unwrap()
            .into()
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
