pub mod api;
mod states;

use std::{collections::HashMap, num::NonZero};

use async_trait::async_trait;
use bytes::Bytes;
use futures::{StreamExt as _, TryStreamExt as _};
use lb_binary_codec::canonical::BinaryDecode;
use lb_chain_service::{
    ChainServiceInfo, LibUpdate,
    api::{CryptarchiaServiceApi, CryptarchiaServiceData},
};
use lb_core::{
    block::Block,
    era::ForkDigest,
    events::Events,
    header::HeaderId,
    mantle::{
        NoteId, Op, OpProof, SignedOps, TxHash, Utxo, Value, VerificationError,
        gas::{GasCost, GasOverflow, GasProfile},
        ledger::{Inputs, verification_mode::StandardMode},
        ops::{
            NoOpProof, OpRef, ZkAndEd25519Proof,
            channel::{ChannelId, config::ChannelConfigOp, inscribe::InscriptionOp},
            leader_claim::{
                LeaderClaimOp, RewardsRoot, VoucherCm, VoucherNullifier, VoucherSecret,
            },
            sdp::{SDPActiveOp, SDPDeclareOp, SDPWithdrawOp},
        },
        traits::{Hashable as _, MantleTx, SignedMantleTx, StorageSize},
        transactions::{
            MantleTxBuilder, OpProofs, TxBuilderError, states::Preverified,
            tx_list::ops::OpsContext,
        },
    },
    proofs::leader_claim_proof::{Groth16LeaderClaimProof, LeaderClaimPrivate, LeaderClaimPublic},
    sdp::DeclarationId,
};
use lb_key_management_system_service::{
    api::{KmsServiceApi, KmsServiceData},
    backend::{KMSBackend, preload::PreloadKMSBackend},
    keys::{
        ED25519_PUBLIC_KEY_SIZE, Ed25519Key, Ed25519PublicKey, KeyOperators, PayloadEncoding,
        SignatureEncoding, ZkPublicKey, ZkPublicKeys, ZkSignature, secured_key::SecuredKey,
    },
    operators::zk::voucher::UnsafeVoucherOperator,
};
use lb_ledger::{LedgerState, UtxoTree};
use lb_log_targets::wallet;
use lb_mmr::MerklePath;
use lb_services_utils::{
    overwatch::{RecoveryData, RecoveryOperator, StorageRecoverySettings},
    wait_until_services_are_ready,
};
use lb_storage_service::{api::StorageApi, recovery::StorageRecoveryBackend};
use lb_time::era::{EpochLength, EraSchedule};
use lb_time_service::{EraEvent, TimeService, api::TimeServiceApi};
use lb_utils::{bounded::BoundedError, tokio::task::spawn_blocking};
use lb_wallet::{WalletBalance, WalletBlock, WalletError};
use overwatch::{
    DynError, OpaqueServiceResourcesHandle,
    services::{AsServiceId, ServiceCore, ServiceData},
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::{
    sync::{oneshot, oneshot::Sender},
    task::JoinError,
};
use tokio_stream::wrappers::{BroadcastStream, errors::BroadcastStreamRecvError};
use tracing::{debug, error, info, trace, warn};

use crate::states::{RecoveryState, ServiceState, Wallet};

type KmsBackend = PreloadKMSBackend;
type KeyId = <KmsBackend as KMSBackend>::KeyId;

const LOG_TARGET: &str = wallet::SERVICE;

#[derive(Debug, thiserror::Error)]
pub enum WalletServiceError {
    #[error("Ledger state corresponding to block {0} not found")]
    LedgerStateNotFound(HeaderId),

    #[error("Wallet state corresponding to block {0} not found")]
    FailedToFetchWalletStateForBlock(HeaderId),

    #[error("Failed to apply historical block {0} to wallet")]
    FailedToApplyBlock(HeaderId),

    #[error("Block {0} not found in storage")]
    BlockNotFoundInStorage(HeaderId),

    #[error(transparent)]
    WalletError(#[from] WalletError),

    #[error("The wallet's saved state is of block {saved}, not of the chain's LIB, {lib}")]
    SavedStateNotAtLib { saved: HeaderId, lib: HeaderId },

    #[error("KMS API error: {0}")]
    KmsApi(DynError),

    #[error("Cryptarchia API error: {0}")]
    CryptarchiaApi(#[from] lb_chain_service::api::ApiError),

    #[error("Channel {0:?} is missing state in ledger")]
    MissingChannelState(ChannelId),

    #[error("Declaration {0:?} is missing in ledger")]
    MissingDeclaration(DeclarationId),

    #[error("Service note {0:?} is missing in ledger")]
    MissingServiceNote(NoteId),

    #[error("Input note {0:?} is missing in ledger")]
    MissingInputNote(NoteId),

    #[error(transparent)]
    TxBuilder(#[from] TxBuilderError),

    #[error(transparent)]
    GasOverflow(#[from] GasOverflow),

    #[error("Transaction fee exceeded the configured max fee. tx_fee={tx_fee} > max_fee={max_fee}")]
    TxFeeExceedsMaxFee { max_fee: GasCost, tx_fee: GasCost },

    #[error("PoC generation failed: {0:?}")]
    PoCGenerationFailed(#[from] lb_core::proofs::leader_claim_proof::Error),

    #[error(transparent)]
    MerklePathWitness(#[from] lb_core::proofs::MerklePathWitnessError),

    #[error("No claimable voucher found")]
    NoClaimableVoucher,

    #[error("Voucher not found for the nullifier")]
    VoucherNotFound(VoucherNullifier),

    #[error("Merkle path not found for voucher_cm: {0:?}")]
    VoucherMerklePathNotFound(VoucherCm),

    #[error("blocking task failed: {0}")]
    TaskJoin(#[from] JoinError),

    #[error("Failed to fetch Channel Withdraw proof for op index {0} from the TxBuilder")]
    ChannelMultiSigProofNotFound(usize),

    #[error(transparent)]
    BoundedError(#[from] BoundedError),

    #[error(transparent)]
    VerificationError(#[from] VerificationError),
    #[error("Failed to generated signature for weak public key {}", hex::encode(.0))]
    InvalidSigner([u8; ED25519_PUBLIC_KEY_SIZE]),
}

#[derive(Debug)]
pub enum WalletMsg {
    GetBalance {
        tip: Option<HeaderId>,
        pk: ZkPublicKey,
        resp_tx: Sender<Result<TipResponse<Option<WalletBalance>>, WalletServiceError>>,
    },
    FundTx {
        tip: Option<HeaderId>,
        tx_builder: MantleTxBuilder,
        change_pk: ZkPublicKey,
        funding_pks: Vec<ZkPublicKey>,
        /// Percentage of the final mandatory fee reserved as a priority-fee
        /// reserve; only the unused reserve becomes the effective tip.
        priority_fee_percent: u64,
        resp_tx: Sender<Result<TipResponse<MantleTxBuilder>, WalletServiceError>>,
    },
    BuildLeaderClaimTx {
        tip: HeaderId,
        rewards_root: RewardsRoot,
        reward_amount: Value,
        funding_pk: ZkPublicKey,
        max_tx_fee: GasCost,
        resp_tx:
            Sender<Result<TipResponse<SignedOps<Preverified, StandardMode>>, WalletServiceError>>,
    },
    SignTx {
        tip: Option<HeaderId>,
        tx_builder: MantleTxBuilder,
        resp_tx:
            Sender<Result<TipResponse<SignedOps<Preverified, StandardMode>>, WalletServiceError>>,
    },
    SignTxWithEd25519 {
        tx_hash: TxHash,
        pk: <Ed25519Key as SecuredKey>::PublicKey,
        resp_tx: Sender<Result<<Ed25519Key as SecuredKey>::Signature, WalletServiceError>>,
    },
    SignTxWithZk {
        tx_hash: TxHash,
        pks: ZkPublicKeys,
        resp_tx: Sender<Result<ZkSignature, WalletServiceError>>,
    },
    GetLeaderAgedNotes {
        parent: HeaderId,
        /// Aged UTXO set of the epoch the caller leads in.
        aged_utxos: UtxoTree,
        resp_tx: Sender<Result<TipResponse<Vec<UtxoWithKeyId>>, WalletServiceError>>,
    },
    GetLeaderAgedNotesInfo {
        tip: Option<HeaderId>,
        resp_tx: Sender<Result<TipResponse<LeaderAgedNotesInfo>, WalletServiceError>>,
    },
    GenerateNewVoucherSecret {
        resp_tx: Sender<Result<VoucherCm, WalletServiceError>>,
    },
    GetClaimableVouchers {
        tip: Option<HeaderId>,
        resp_tx: Sender<Result<TipResponse<ClaimableVouchersInfo>, WalletServiceError>>,
    },
    GetKnownAddresses {
        resp_tx: Sender<Result<Vec<ZkPublicKey>, WalletServiceError>>,
    },
    GetTxContext {
        block_id: Option<HeaderId>,
        resp_tx: Sender<Result<OpsContext, WalletServiceError>>,
    },
}

#[derive(Debug)]
pub struct TipResponse<R> {
    pub tip: HeaderId,
    pub response: R,
}

#[derive(Debug)]
pub struct UtxoWithKeyId {
    pub utxo: Utxo,
    pub key_id: KeyId,
}

struct LeaderClaimTx {
    signed_tx: SignedOps<Preverified, StandardMode>,
    voucher_nullifier: VoucherNullifier,
    funded_notes: Vec<NoteId>,
}

struct LeaderClaimTxRequest {
    tip: HeaderId,
    /// The fork digest the claim is signed under.
    fork_digest: Option<ForkDigest>,
    /// What the era of that fork digest charges, which the claim is funded for.
    gas_profile: GasProfile,
    rewards_root: RewardsRoot,
    reward_amount: Value,
    funding_pk: ZkPublicKey,
    max_tx_fee: GasCost,
}

#[derive(Debug)]
pub struct ClaimableVoucherInfo {
    pub commitment: VoucherCm,
    pub nullifier: VoucherNullifier,
}

/// The vouchers a wallet can claim right now, and what they are worth.
#[derive(Debug)]
pub struct ClaimableVouchersInfo {
    /// Vouchers with a proven path at the queried tip and no claim already in
    /// flight. Vouchers reserved by a pending claim are excluded.
    pub vouchers: Vec<ClaimableVoucherInfo>,
    /// What a single voucher pays out at the queried tip.
    ///
    /// The ledger splits the claimable reward pool evenly across every
    /// unclaimed voucher on the chain, so this is the same for each of
    /// `vouchers` and it moves as other leaders claim or as a new epoch adds
    /// to the pool. It is a snapshot, not a guarantee of what a claim
    /// submitted now will settle for.
    pub reward_amount: Value,
    /// `reward_amount` times the number of claimable `vouchers`: what this
    /// wallet could claim in total at the queried tip.
    pub total_claimable: Value,
}

impl ClaimableVouchersInfo {
    const fn new(vouchers: Vec<ClaimableVoucherInfo>, reward_amount: Value) -> Self {
        let total_claimable = reward_amount.saturating_mul(vouchers.len() as Value);
        Self {
            vouchers,
            reward_amount,
            total_claimable,
        }
    }
}

/// One wallet-owned UTXO old enough to take part in the leadership lottery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaderAgedNoteInfo {
    pub note_id: NoteId,
    pub value: Value,
    /// The wallet address holding the note.
    pub public_key: ZkPublicKey,
}

/// The wallet's UTXOs that are eligible to lead at a given tip.
///
/// A note is eligible when it is present in the epoch's aged UTXO snapshot —
/// the same stake distribution the leadership proof is built against — and its
/// public key is one the wallet holds a key for. An empty `notes` means this
/// node cannot win a slot at that tip: either it owns no notes, or none of
/// them have aged into the current epoch's snapshot yet.
///
/// The set is reported unfiltered. The leader service additionally skips the
/// UTXOs of the keys in `consensus_excluded_keys`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaderAgedNotesInfo {
    pub notes: Vec<LeaderAgedNoteInfo>,
    /// Total value staked across `notes`, saturating.
    pub total_value: Value,
}

impl LeaderAgedNotesInfo {
    /// Number of eligible notes.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.notes.len()
    }
}

impl From<Vec<UtxoWithKeyId>> for LeaderAgedNotesInfo {
    fn from(utxos: Vec<UtxoWithKeyId>) -> Self {
        Self::from_iter(utxos.iter().map(|UtxoWithKeyId { utxo, .. }| utxo))
    }
}

impl<'a> FromIterator<&'a Utxo> for LeaderAgedNotesInfo {
    fn from_iter<I: IntoIterator<Item = &'a Utxo>>(utxos: I) -> Self {
        let mut total_value: Value = 0;
        let notes = utxos
            .into_iter()
            .map(|utxo| {
                total_value = total_value.saturating_add(utxo.note.value);
                LeaderAgedNoteInfo {
                    note_id: utxo.id(),
                    value: utxo.note.value,
                    public_key: utxo.note.pk,
                }
            })
            .collect();
        Self { notes, total_value }
    }
}

impl WalletMsg {
    /// Returns [`HeaderId`] of the tip if the message is associated
    /// with a specific tip.
    #[must_use]
    pub const fn tip(&self) -> Option<HeaderId> {
        match self {
            Self::GetBalance { tip, .. }
            | Self::FundTx { tip, .. }
            | Self::SignTx { tip, .. }
            | Self::GetLeaderAgedNotesInfo { tip, .. }
            | Self::GetClaimableVouchers { tip, .. }
            | Self::GetTxContext { block_id: tip, .. } => *tip,
            Self::BuildLeaderClaimTx { tip, .. } => Some(*tip),
            Self::GetLeaderAgedNotes { parent, .. } => Some(*parent),
            Self::SignTxWithEd25519 { .. }
            | Self::SignTxWithZk { .. }
            | Self::GenerateNewVoucherSecret { .. }
            | Self::GetKnownAddresses { .. } => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct WalletServiceSettings {
    pub known_keys: HashMap<KeyId, ZkPublicKey>,
    pub voucher_master_key_id: KeyId,
    pub recovery_data: RecoveryData,
    /// How much LIB progress a pending note reservation survives before being
    /// evicted. Notes funded into in-flight transactions are excluded from
    /// funding until they are observed spent in a block or this many immutable
    /// blocks have passed since the reservation.
    pub pending_note_expiry_blocks: u64,
    pub era_schedule: ServiceEraSchedule,
}

pub type ServiceEraSchedule = EraSchedule<WalletEraSettings>;

#[derive(Clone, Debug)]
pub struct WalletEraSettings {
    pub epoch_length: NonZero<u64>,
    pub security_param: NonZero<u32>,
    /// The fork digest of the era, which the transactions the wallet signs in
    /// it carry.
    pub fork_digest: Option<ForkDigest>,
    /// What the era's Operations cost, which the wallet funds transactions for.
    pub gas_profile: GasProfile,
}

impl EpochLength for WalletEraSettings {
    fn epoch_length(&self) -> NonZero<u64> {
        self.epoch_length
    }
}

#[must_use]
pub const fn default_pending_note_expiry_blocks() -> u64 {
    10
}

impl StorageRecoverySettings for WalletServiceSettings {
    const RECOVERY_KEY_SUFFIX: &'static [u8] = b"wallet";

    fn recovery_data(&self) -> &RecoveryData {
        &self.recovery_data
    }
}

pub struct WalletService<Kms, Cryptarchia, Tx, TimeBackend, RuntimeServiceId> {
    service_resources_handle: OpaqueServiceResourcesHandle<Self, RuntimeServiceId>,
    initial_state: RecoveryState,
    _marker: std::marker::PhantomData<(Kms, Cryptarchia, Tx, TimeBackend)>,
}

impl<Kms, Cryptarchia, Tx, TimeBackend, RuntimeServiceId> ServiceData
    for WalletService<Kms, Cryptarchia, Tx, TimeBackend, RuntimeServiceId>
{
    type Settings = WalletServiceSettings;
    type State = RecoveryState;
    type StateOperator =
        RecoveryOperator<StorageRecoveryBackend<Self::State, Self::Settings, RuntimeServiceId>>;
    type Message = WalletMsg;
}

#[async_trait]
impl<Kms, Cryptarchia, Tx, TimeBackend, RuntimeServiceId> ServiceCore<RuntimeServiceId>
    for WalletService<Kms, Cryptarchia, Tx, TimeBackend, RuntimeServiceId>
where
    Kms: KmsServiceData<Backend = KmsBackend> + Send + Sync,
    Tx: SignedMantleTx<Preverified, StandardMode>
        + Send
        + Sync
        + Clone
        + Eq
        + Serialize
        + DeserializeOwned
        + BinaryDecode<Context = lb_core::mantle::transactions::TxDecodeContext>
        + StorageSize
        + 'static,
    Cryptarchia: CryptarchiaServiceData<Tx = Tx>,
    TimeBackend: lb_time_service::backends::TimeBackend + Send + Sync + 'static,
    TimeBackend::Settings: Clone + Send + Sync + 'static,
    RuntimeServiceId: AsServiceId<Self>
        + AsServiceId<Cryptarchia>
        + AsServiceId<lb_storage_service::StorageService<RuntimeServiceId>>
        + AsServiceId<Kms>
        + AsServiceId<TimeService<TimeBackend, RuntimeServiceId>>
        + std::fmt::Debug
        + std::fmt::Display
        + Clone
        + Send
        + Sync
        + 'static,
{
    fn init(
        service_resources_handle: OpaqueServiceResourcesHandle<Self, RuntimeServiceId>,
        initial_state: Self::State,
    ) -> Result<Self, DynError> {
        Ok(Self {
            service_resources_handle,
            initial_state,
            _marker: std::marker::PhantomData,
        })
    }

    async fn run(mut self) -> Result<(), DynError> {
        let Self {
            mut service_resources_handle,
            ..
        } = self;

        wait_until_services_are_ready!(
            &service_resources_handle.overwatch_handle,
            None,
            lb_storage_service::StorageService<_>,
            Kms,
            TimeService<_, _>,
            Cryptarchia
        )
        .await?;

        let settings = service_resources_handle
            .settings_handle
            .notifier()
            .get_updated_settings();

        let storage =
            StorageApi::<Tx>::from_overwatch_handle(&service_resources_handle.overwatch_handle)
                .await?;

        // Create the API wrapper for cleaner communication
        let cryptarchia_api = CryptarchiaServiceApi::<Cryptarchia>::from_overwatch_handle(
            &service_resources_handle.overwatch_handle,
        )
        .await;

        // Create KMS API for transaction signing
        let kms = KmsServiceApi::<Kms, RuntimeServiceId>::new(
            service_resources_handle
                .overwatch_handle
                .relay::<Kms>()
                .await?,
        );

        // Query chain service for current state using the API
        let ChainServiceInfo {
            cryptarchia_info, ..
        } = cryptarchia_api.info().await?;

        info!(
            target: LOG_TARGET,
            tip = ?cryptarchia_info.tip,
            lib = ?cryptarchia_info.lib,
            slot = ?cryptarchia_info.slot,
            "Wallet connecting to chain"
        );

        // Subscribe to block updates using the API. Wrapped so that lag on the
        // broadcast channel surfaces as an item rather than being dropped by a
        // `select!` pattern.
        let mut new_blocks = BroadcastStream::new(cryptarchia_api.subscribe_new_blocks().await?);

        // Subscribe to LIB updates for wallet state pruning
        let mut lib_updates = BroadcastStream::new(cryptarchia_api.subscribe_lib_updates().await?);

        // Initialize wallet from LIB and LIB LedgerState
        let lib = cryptarchia_info.lib;

        // Fetch the ledger state at LIB using the API
        let lib_ledger = cryptarchia_api
            .get_ledger_state(lib)
            .await?
            .ok_or(WalletServiceError::LedgerStateNotFound(lib))?;

        let mut state = Self::state_at_lib(
            self.initial_state,
            &settings,
            (lib, &lib_ledger),
            (&storage, &cryptarchia_api),
            &service_resources_handle.state_updater,
        )
        .await?;
        let voucher_master_key_id = settings.voucher_master_key_id;
        let voucher_source = VoucherSource {
            kms: &kms,
            master_key_id: &voucher_master_key_id,
        };

        // Before any block is applied: a voucher is recovered from the block
        // that carries it.
        Self::start_voucher_lookahead(&mut state, &voucher_source).await;

        Self::backfill_missing_blocks(
            cryptarchia_info.tip,
            &mut state,
            &storage,
            &cryptarchia_api,
            &settings.era_schedule,
            &voucher_source,
        )
        .await?;

        // The transactions the wallet signs carry the fork digest of the era
        // the clock is in, and are funded for what that era charges: they can
        // only land in it or in a later one, even while the tip is older.
        let (current_era, mut era_ticks) =
            TimeServiceApi::<TimeService<TimeBackend, RuntimeServiceId>>::new(
                &service_resources_handle.overwatch_handle,
            )
            .await?
            .subscribe_to_eras()
            .await?;
        let mut era_in_force = settings.era_schedule.get(current_era).unwrap();

        service_resources_handle.status_updater.notify_ready();
        info!(target: LOG_TARGET, "Wallet service is ready and subscribed to blocks");

        loop {
            tokio::select! {
                Some(msg) = service_resources_handle.inbound_relay.recv() => {
                    Box::pin(Self::handle_wallet_message(msg, &mut state, &voucher_master_key_id, &storage, &cryptarchia_api, &kms, &settings.era_schedule, era_in_force.parameters)).await;
                }
                Some(EraEvent::NewEra { era: new_era, .. }) = era_ticks.next() => {
                    if new_era > era_in_force.era {
                        era_in_force = settings.era_schedule.get(new_era).unwrap();
                    }
                }
                // A skipped block shows up as an unknown parent on the next
                // one and is backfilled from there; the log line is what tells
                // an operator why the wallet fell behind.
                Some(event) = new_blocks.next() => match event {
                    Ok(event) => Self::handle_new_block(event.block_id, &mut state, &storage, &cryptarchia_api, &settings.era_schedule, &voucher_source).await,
                    Err(BroadcastStreamRecvError::Lagged(skipped)) => warn_lagged("new-block", skipped),
                },
                Some(lib_update) = lib_updates.next() => match lib_update {
                    Ok(lib_update) => Self::handle_lib_update(&lib_update, &storage, &mut state, &cryptarchia_api, &settings.era_schedule, &voucher_source).await,
                    Err(BroadcastStreamRecvError::Lagged(skipped)) => warn_lagged("LIB", skipped),
                },
            }
        }
    }
}

/// What deriving a voucher takes: the KMS, and the key vouchers derive from.
struct VoucherSource<'a, Kms, RuntimeServiceId>
where
    Kms: KmsServiceData,
{
    kms: &'a KmsServiceApi<Kms, RuntimeServiceId>,
    master_key_id: &'a KeyId,
}

/// The wallet fell `skipped` items behind one of its chain subscriptions. Only
/// the latest LIB matters, and a skipped block is backfilled from the next one,
/// so this is a diagnostic rather than an error.
fn warn_lagged(stream: &str, skipped: u64) {
    warn!(target: LOG_TARGET, stream, skipped, "Wallet fell behind a chain subscription");
}

impl<Kms, Cryptarchia, Tx, TimeBackend, RuntimeServiceId>
    WalletService<Kms, Cryptarchia, Tx, TimeBackend, RuntimeServiceId>
where
    Kms: KmsServiceData<Backend = KmsBackend>,
    Tx: SignedMantleTx<Preverified, StandardMode>
        + Send
        + Sync
        + Clone
        + Eq
        + Serialize
        + DeserializeOwned
        + BinaryDecode<Context = lb_core::mantle::transactions::TxDecodeContext>
        + StorageSize
        + 'static,
    Cryptarchia: CryptarchiaServiceData<Tx = Tx> + Send + 'static,
    RuntimeServiceId:
        AsServiceId<Cryptarchia> + AsServiceId<Kms> + std::fmt::Debug + std::fmt::Display + Sync,
{
    async fn msg_tip_or_latest(
        msg_tip: Option<HeaderId>,
        cryptarchia: &CryptarchiaServiceApi<Cryptarchia>,
    ) -> Result<HeaderId, WalletServiceError> {
        if let Some(tip) = msg_tip {
            Ok(tip)
        } else {
            let ChainServiceInfo {
                cryptarchia_info, ..
            } = cryptarchia.info().await?;
            Ok(cryptarchia_info.tip)
        }
    }

    async fn ledger_state_at(
        tip: HeaderId,
        cryptarchia: &CryptarchiaServiceApi<Cryptarchia>,
    ) -> Result<LedgerState, WalletServiceError> {
        cryptarchia
            .get_ledger_state(tip)
            .await?
            .ok_or(WalletServiceError::LedgerStateNotFound(tip))
    }

    #[expect(clippy::too_many_lines, reason = "TODO: Address this at some point.")]
    #[expect(
        clippy::cognitive_complexity,
        reason = "TODO: address this in a dedicated refactor"
    )]
    #[expect(
        clippy::too_many_arguments,
        reason = "A message reads the wallet's state, its services and the era in force"
    )]
    async fn handle_wallet_message(
        msg: WalletMsg,
        state: &mut ServiceState<'_>,
        voucher_master_key_id: &KeyId,
        storage: &StorageApi<Tx>,
        cryptarchia: &CryptarchiaServiceApi<Cryptarchia>,
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
        era_schedule: &ServiceEraSchedule,
        era_settings: &WalletEraSettings,
    ) {
        let voucher_source = VoucherSource {
            kms,
            master_key_id: voucher_master_key_id,
        };
        if let Err(err) = Self::backfill_if_not_in_sync(
            msg.tip(),
            state,
            storage,
            cryptarchia,
            era_schedule,
            &voucher_source,
        )
        .await
        {
            warn!(
                target: LOG_TARGET,
                err = ?err,
                "Failed backfilling wallet to message tip; continuing to process the message {msg:?}"
            );
        }

        match msg {
            WalletMsg::GetBalance { tip, pk, resp_tx } => {
                Self::handle_get_balance(tip, pk, resp_tx, state.wallet(), cryptarchia).await;
            }
            WalletMsg::FundTx {
                tip,
                tx_builder,
                change_pk,
                funding_pks,
                priority_fee_percent,
                resp_tx,
            } => {
                let tip = match Self::msg_tip_or_latest(tip, cryptarchia).await {
                    Ok(tip) => tip,
                    Err(err) => {
                        Self::send_err(resp_tx, err);
                        return;
                    }
                };

                // Fetch the tx context (gas prices) fresh at fund time. It is
                // tip-dependent, so a builder handed to us earlier must be
                // funded against the current context rather
                // than a stale one.
                let context = match Self::ledger_state_at(tip, cryptarchia).await {
                    Ok(ledger) => ledger.tx_context(era_settings.gas_profile),
                    Err(err) => {
                        Self::send_err(resp_tx, err);
                        return;
                    }
                };

                let funded = match state.fund_tx(
                    tip,
                    &tx_builder,
                    change_pk,
                    funding_pks,
                    &context,
                    priority_fee_percent,
                ) {
                    Ok(funded) => funded,
                    Err(err) => {
                        Self::send_err(resp_tx, WalletServiceError::from(err));
                        return;
                    }
                };

                let funded_notes: Vec<NoteId> =
                    funded.notes_consumed_or_used_in_service().collect();
                state.reserve_pending_notes(funded_notes.iter().copied());

                if resp_tx
                    .send(Ok(TipResponse {
                        tip,
                        response: funded,
                    }))
                    .is_err()
                {
                    state.release_pending_notes(funded_notes);
                    debug!(target: LOG_TARGET, "Failed to respond to FundTx");
                }
            }
            WalletMsg::BuildLeaderClaimTx {
                tip,
                rewards_root,
                reward_amount,
                funding_pk,
                max_tx_fee,
                resp_tx,
            } => {
                let ledger = match Self::ledger_state_at(tip, cryptarchia).await {
                    Ok(ledger) => ledger,
                    Err(err) => {
                        Self::send_err(resp_tx, err);
                        return;
                    }
                };
                let request = LeaderClaimTxRequest {
                    tip,
                    fork_digest: era_settings.fork_digest,
                    gas_profile: era_settings.gas_profile,
                    rewards_root,
                    reward_amount,
                    funding_pk,
                    max_tx_fee,
                };
                // Pinned to keep the future off the stack: `LedgerState` is
                // passed by value and grew past the `clippy::large_futures`
                // threshold, by 720 bytes for `PoW` and 112 for the uncle
                // slots.
                // TODO: consider passing it by reference so we can remove
                // `Box::pin`.
                let response = Box::pin(Self::build_leader_claim_tx(
                    request,
                    ledger,
                    era_schedule,
                    state,
                    kms,
                ))
                .await;

                match response {
                    Ok(built_tx) => {
                        let voucher_nullifier = built_tx.voucher_nullifier;
                        let funded_notes = built_tx.funded_notes;
                        if resp_tx
                            .send(Ok(TipResponse {
                                tip,
                                response: built_tx.signed_tx,
                            }))
                            .is_err()
                        {
                            state.release_claim_reservation(voucher_nullifier);
                            state.release_pending_notes(funded_notes);
                            debug!(target: LOG_TARGET, "Failed to respond to BuildLeaderClaimTx");
                        }
                    }
                    Err(err) => {
                        if resp_tx.send(Err(err)).is_err() {
                            debug!(target: LOG_TARGET, "Failed to respond to BuildLeaderClaimTx");
                        }
                    }
                }
            }
            WalletMsg::SignTx {
                tip,
                tx_builder,
                resp_tx,
            } => {
                let tip = match Self::msg_tip_or_latest(tip, cryptarchia).await {
                    Ok(tip) => tip,
                    Err(err) => {
                        Self::send_err(resp_tx, err);
                        return;
                    }
                };

                let ledger = match Self::ledger_state_at(tip, cryptarchia).await {
                    Ok(ledger) => ledger,
                    Err(err) => {
                        Self::send_err(resp_tx, err);
                        return;
                    }
                };

                let funded_notes: Vec<NoteId> =
                    tx_builder.notes_consumed_or_used_in_service().collect();

                let resp = Self::sign_tx(
                    tx_builder,
                    era_settings.fork_digest,
                    tip,
                    ledger,
                    kms,
                    state.wallet(),
                )
                .await
                .map(|signed_tx| TipResponse {
                    tip,
                    response: signed_tx,
                });

                let signing_failed = resp.is_err();
                let response_delivered = resp_tx.send(resp).is_ok();

                if signing_failed || !response_delivered {
                    state.release_pending_notes(funded_notes);
                }

                if !response_delivered {
                    debug!(target: LOG_TARGET, "Failed to respond to SignTx");
                }
            }
            WalletMsg::SignTxWithEd25519 {
                tx_hash,
                pk,
                resp_tx,
            } => {
                let result = Self::sign_ed25519(tx_hash, pk, kms).await;
                if resp_tx.send(result).is_err() {
                    debug!(target: LOG_TARGET, "Failed to respond to SignTxWithEd25519");
                }
            }
            WalletMsg::SignTxWithZk {
                tx_hash,
                pks,
                resp_tx,
            } => {
                let result = Self::sign_zksig(tx_hash, pks, kms).await;
                if resp_tx.send(result).is_err() {
                    debug!(target: LOG_TARGET, "Failed to respond to SignTxWithZk");
                }
            }
            WalletMsg::GetLeaderAgedNotes {
                parent,
                aged_utxos,
                resp_tx,
            } => {
                let response = Self::leader_aged_notes_at(parent, &aged_utxos, state.wallet());
                if resp_tx.send(response).is_err() {
                    debug!(target: LOG_TARGET, "Failed to respond to GetLeaderAgedNotes");
                }
            }
            WalletMsg::GetLeaderAgedNotesInfo { tip, resp_tx } => {
                let response = async {
                    let tip = Self::msg_tip_or_latest(tip, cryptarchia).await?;
                    let aged_utxos = Self::ledger_state_at(tip, cryptarchia)
                        .await?
                        .epoch_state()
                        .utxos
                        .clone();
                    Self::leader_aged_notes_at(tip, &aged_utxos, state.wallet())
                }
                .await
                .map(|TipResponse { tip, response }| TipResponse {
                    tip,
                    response: LeaderAgedNotesInfo::from(response),
                });
                if resp_tx.send(response).is_err() {
                    debug!(target: LOG_TARGET, "Failed to respond to GetLeaderAgedNotesInfo");
                }
            }
            WalletMsg::GenerateNewVoucherSecret { resp_tx } => {
                Self::generate_new_voucher_secret(
                    state,
                    voucher_master_key_id.clone(),
                    kms,
                    resp_tx,
                )
                .await;
                Self::keep_voucher_lookahead(state, &voucher_source).await;
            }
            WalletMsg::GetClaimableVouchers { tip, resp_tx } => {
                Self::get_claimable_vouchers(tip, resp_tx, state, cryptarchia).await;
            }
            WalletMsg::GetKnownAddresses { resp_tx } => {
                Self::get_known_addresses(state.wallet(), resp_tx);
            }
            WalletMsg::GetTxContext { block_id, resp_tx } => {
                Self::get_tx_context(block_id, resp_tx, cryptarchia, era_settings.gas_profile)
                    .await;
            }
        }
    }

    async fn handle_get_balance(
        tip: Option<HeaderId>,
        pk: ZkPublicKey,
        resp_tx: Sender<Result<TipResponse<Option<WalletBalance>>, WalletServiceError>>,
        wallet: &Wallet,
        cryptarchia: &CryptarchiaServiceApi<Cryptarchia>,
    ) {
        let tip = match Self::msg_tip_or_latest(tip, cryptarchia).await {
            Ok(tip) => tip,
            Err(err) => {
                Self::send_err(resp_tx, err);
                return;
            }
        };

        let resp = wallet
            .balance(tip, pk)
            .map_err(WalletServiceError::WalletError)
            .map(|balance| TipResponse {
                tip,
                response: balance,
            });

        if resp_tx.send(resp).is_err() {
            debug!(target: LOG_TARGET, "Failed to respond to GetBalance");
        }
    }

    async fn sign_inscription(
        tx_hash: TxHash,
        inscribe_op: &InscriptionOp,
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
    ) -> Result<OpProof, WalletServiceError> {
        let Ok(validated_public_key) = Ed25519PublicKey::try_from(inscribe_op.signer) else {
            return Err(WalletServiceError::InvalidSigner(
                inscribe_op.signer.to_bytes(),
            ));
        };
        let ed25519_sig = Self::sign_ed25519(tx_hash, validated_public_key, kms).await?;
        Ok(OpProof::Ed25519Sig(ed25519_sig))
    }

    async fn sign_channel_deposit(
        tx_hash: TxHash,
        note_ids: Inputs,
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
        ledger: &LedgerState,
    ) -> Result<OpProof, WalletServiceError> {
        let input_pks = Self::resolve_note_input_pks(ledger, note_ids.into_inner())?;
        let zk_sig = Self::sign_zksig(tx_hash, input_pks, kms).await?;

        Ok(OpProof::ZkSig(zk_sig))
    }

    async fn sign_channel_set_key(
        tx_hash: TxHash,
        set_keys_op: &ChannelConfigOp,
        ledger: &LedgerState,
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
    ) -> Result<OpProof, WalletServiceError> {
        let channel = ledger
            .mantle_ledger()
            .channels()
            .channel_state(&set_keys_op.channel())
            .ok_or(WalletServiceError::MissingChannelState(
                set_keys_op.channel(),
            ))?;

        let authorized_key = channel.accredited_keys[0]; // First key is authorized key (guaranteed non-empty)
        let Ok(validated_public_key) = Ed25519PublicKey::try_from(authorized_key) else {
            return Err(WalletServiceError::InvalidSigner(authorized_key.to_bytes()));
        };
        let ed25519_sig = Self::sign_ed25519(tx_hash, validated_public_key, kms).await?;

        Ok(OpProof::Ed25519Sig(ed25519_sig))
    }

    async fn sign_sdp_declare(
        tx_hash: TxHash,
        declare_op: &SDPDeclareOp,
        ledger: &LedgerState,
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
    ) -> Result<OpProof, WalletServiceError> {
        // For a new declaration, the note is still in the UTXOs (not yet
        // locked). We look it up from the UTXO set to get the public
        // key for signing.
        let utxo_tree = ledger.latest_utxos();
        debug!(
            target: LOG_TARGET,
            "SDPDeclare: Looking for note_id={}, utxo_tree has {} UTXOs",
            hex::encode(declare_op.service_note_id.as_bytes()),
            utxo_tree.size()
        );
        let note = utxo_tree
            .utxos()
            .get(&declare_op.service_note_id)
            .map(|(utxo, _)| utxo.note)
            .ok_or(WalletServiceError::MissingServiceNote(
                declare_op.service_note_id,
            ))?;

        let zk_sig = Self::sign_zksig(tx_hash, [note.pk, declare_op.zk_id], kms).await?;
        let ed25519_sig = Self::sign_ed25519(tx_hash, declare_op.provider_id.0, kms).await?;

        let proof = ZkAndEd25519Proof {
            zk_sig,
            ed25519_sig,
        };
        Ok(OpProof::ZkAndEd25519Sigs(proof))
    }

    async fn sign_sdp_withdraw(
        tx_hash: TxHash,
        withdraw_op: &SDPWithdrawOp,
        ledger: &LedgerState,
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
    ) -> Result<OpProof, WalletServiceError> {
        let declaration = ledger
            .mantle_ledger()
            .sdp_ledger()
            .get_declaration(&withdraw_op.declaration_id())
            .ok_or(WalletServiceError::MissingDeclaration(
                withdraw_op.declaration_id(),
            ))?;

        let service_note = ledger
            .mantle_ledger()
            .service_notes()
            .get(&declaration.service_note_id)
            .ok_or(WalletServiceError::MissingServiceNote(
                declaration.service_note_id,
            ))?;

        let zk_sig = Self::sign_zksig(tx_hash, [service_note.pk, declaration.zk_id], kms).await?;

        Ok(OpProof::ZkSig(zk_sig))
    }

    async fn sign_sdp_active(
        tx_hash: TxHash,
        active_op: &SDPActiveOp,
        ledger: &LedgerState,
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
    ) -> Result<OpProof, WalletServiceError> {
        let declaration = ledger
            .mantle_ledger()
            .sdp_ledger()
            .get_declaration(&active_op.declaration_id)
            .ok_or(WalletServiceError::MissingDeclaration(
                active_op.declaration_id,
            ))?;

        let zk_sig = Self::sign_zksig(tx_hash, [declaration.zk_id], kms).await?;

        Ok(OpProof::ZkSig(zk_sig))
    }

    async fn sign_leader_claim(
        tx_hash: TxHash,
        leader_claim_op: &LeaderClaimOp,
        tip: HeaderId,
        wallet: &Wallet,
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
    ) -> Result<OpProof, WalletServiceError> {
        let (voucher_master_key_id, voucher_index) = wallet
            .get_voucher_by_nullifier(&leader_claim_op.voucher_nullifier)
            .ok_or(WalletServiceError::VoucherNotFound(
                leader_claim_op.voucher_nullifier,
            ))?;
        let voucher_secret =
            Self::derive_voucher_from_kms(kms, voucher_master_key_id.clone(), *voucher_index)
                .await?;

        let voucher_cm = VoucherCm::from_secret(voucher_secret);
        let path = wallet
            .voucher_path_snapshot(tip, &voucher_cm)
            .map_err(WalletServiceError::WalletError)?
            .ok_or(WalletServiceError::VoucherMerklePathNotFound(voucher_cm))?;
        let rewards_root = leader_claim_op.rewards_root;

        // TODO: This should happen in KMS
        let poc = spawn_blocking("logos/wallet/leader-claim-proof-blocking", move || {
            Self::generate_poc(voucher_secret, &path, rewards_root, tx_hash)
        })
        .await??;

        Ok(OpProof::PoC(poc))
    }

    async fn sign_transfer(
        tx_hash: TxHash,
        note_ids: Inputs,
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
        ledger: &LedgerState,
    ) -> Result<OpProof, WalletServiceError> {
        let input_pks = Self::resolve_note_input_pks(ledger, note_ids.into_inner())?;
        let zk_sig = Self::sign_zksig(tx_hash, input_pks, kms).await?;

        Ok(OpProof::ZkSig(zk_sig))
    }

    async fn sign_tx(
        tx_builder: MantleTxBuilder,
        fork_digest: Option<ForkDigest>,
        tip: HeaderId,
        tip_leader: LedgerState,
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
        wallet: &Wallet,
    ) -> Result<SignedOps<Preverified, StandardMode>, WalletServiceError> {
        // TODO: Maybe Unverified?
        // Extract input public keys before building the transaction
        let mut channel_multi_sig_proofs = tx_builder.channel_multi_sig_proofs().clone();
        let mantle_tx = tx_builder.clone().build(fork_digest)?;
        let tx_hash = mantle_tx.hash();

        let mut op_proofs = OpProofs::empty();
        for (i, op) in mantle_tx.op_refs().into_iter().enumerate() {
            let op_proof = match op {
                OpRef::ChannelInscribe(inscribe_op) => {
                    Self::sign_inscription(tx_hash, inscribe_op, kms).await?
                }
                OpRef::ChannelConfig(set_keys_op) => {
                    Self::sign_channel_set_key(tx_hash, set_keys_op, &tip_leader, kms).await?
                }
                OpRef::ChannelDeposit(deposit_op) => {
                    Self::sign_channel_deposit(tx_hash, deposit_op.inputs.clone(), kms, &tip_leader)
                        .await?
                }
                OpRef::ChannelWithdraw(_) | OpRef::ChannelTransfer(_) => {
                    let proof = channel_multi_sig_proofs
                        .remove(&i)
                        .ok_or(WalletServiceError::ChannelMultiSigProofNotFound(i))?;
                    OpProof::ChannelMultiSigProof(proof)
                }
                OpRef::SDPDeclare(declare_op) => {
                    Self::sign_sdp_declare(tx_hash, declare_op, &tip_leader, kms).await?
                }
                OpRef::SDPWithdraw(withdraw_op) => {
                    Self::sign_sdp_withdraw(tx_hash, withdraw_op, &tip_leader, kms).await?
                }
                OpRef::SDPActive(active_op) => {
                    Self::sign_sdp_active(tx_hash, active_op, &tip_leader, kms).await?
                }
                OpRef::LeaderClaim(claim_op) => {
                    Self::sign_leader_claim(tx_hash, claim_op, tip, wallet, kms).await?
                }
                OpRef::Transfer(transfer_op) => {
                    Self::sign_transfer(tx_hash, transfer_op.inputs.clone(), kms, &tip_leader)
                        .await?
                }
                OpRef::ClaimPowReward(_) => OpProof::None(NoOpProof),
            };
            op_proofs.try_push(op_proof)?;
        }

        let signed_mantle_tx = SignedOps::from_parts(mantle_tx, op_proofs)
            .expect("SignedOps should be valid with the provided proofs.")
            .preverify()
            .expect("Preverification should not fail.");

        Ok(signed_mantle_tx)
    }

    async fn sign_ed25519(
        tx_hash: TxHash,
        pk: <Ed25519Key as SecuredKey>::PublicKey,
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
    ) -> Result<<Ed25519Key as SecuredKey>::Signature, WalletServiceError> {
        // Use hex-encoded public key as key_id for now
        let key_id = hex::encode(pk.as_bytes());

        let payload = PayloadEncoding::Ed25519(Bytes::copy_from_slice(tx_hash.as_signing_bytes()));
        let signature = kms
            .sign(key_id, payload)
            .await
            .map_err(WalletServiceError::KmsApi)?;

        let SignatureEncoding::Ed25519(ed25519_sig) = signature else {
            return Err(WalletServiceError::KmsApi(
                "Expected Ed25519 signature".into(),
            ));
        };

        Ok(ed25519_sig)
    }

    async fn sign_zksig(
        tx_hash: TxHash,
        pks: impl IntoIterator<Item = ZkPublicKey>,
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
    ) -> Result<ZkSignature, WalletServiceError> {
        let pks = ZkPublicKeys::try_from_iter(pks)?;
        // Use hex-encoded public key as key_id for now
        let key_ids: Vec<_> = pks
            .into_iter()
            .map(|pk| hex::encode(lb_groth16::fr_to_bytes(&pk.into_inner())))
            .collect();

        let payload = PayloadEncoding::Zk(tx_hash.to_fr());
        let signature = kms
            .sign_multiple(key_ids, payload)
            .await
            .map_err(WalletServiceError::KmsApi)?;

        let SignatureEncoding::Zk(zk_sig) = signature else {
            return Err(WalletServiceError::KmsApi(
                "Expected ZkSig signature".into(),
            ));
        };

        Ok(zk_sig)
    }

    fn resolve_note_input_pks(
        ledger: &LedgerState,
        note_ids: impl IntoIterator<Item = NoteId>,
    ) -> Result<Vec<ZkPublicKey>, WalletServiceError> {
        note_ids
            .into_iter()
            .map(|note_id| {
                ledger
                    .latest_utxos()
                    .utxos()
                    .get(&note_id)
                    .map(|(utxo, _)| utxo.note.pk)
                    .ok_or(WalletServiceError::MissingInputNote(note_id))
            })
            .collect()
    }

    fn generate_poc(
        voucher_secret: VoucherSecret,
        path: &MerklePath,
        rewards_root: RewardsRoot,
        tx_hash: TxHash,
    ) -> Result<Groth16LeaderClaimProof, WalletServiceError> {
        Ok(Groth16LeaderClaimProof::prove(
            LeaderClaimPrivate::try_new(
                LeaderClaimPublic {
                    voucher_nullifier: VoucherNullifier::from_secret(voucher_secret).into(),
                    voucher_root: rewards_root.into(),
                    mantle_tx_hash: tx_hash.to_fr(),
                },
                path,
                voucher_secret,
            )?,
        )?)
    }

    /// Resolves the wallet-owned UTXOs that are unspent at `parent` and in
    /// `aged_utxos`, paired with the key ids needed to build a leadership
    /// proof for them.
    fn leader_aged_notes_at(
        parent: HeaderId,
        aged_utxos: &UtxoTree,
        wallet: &Wallet,
    ) -> Result<TipResponse<Vec<UtxoWithKeyId>>, WalletServiceError> {
        let wallet_state = wallet.wallet_state_at(parent).map_err(|err| {
            error!(target: LOG_TARGET, err = ?err, "Failed to fetch wallet state");
            WalletServiceError::FailedToFetchWalletStateForBlock(parent)
        })?;

        let aged_utxos = aged_utxos.utxos();
        let eligible_utxos = wallet_state
            .utxos
            .iter()
            .filter(|(note_id, _)| aged_utxos.contains_key(note_id))
            .filter_map(|(_, utxo)| {
                wallet
                    .known_keys()
                    .get(&utxo.note.pk)
                    .map(|key_id| UtxoWithKeyId {
                        utxo: *utxo,
                        key_id: key_id.clone(),
                    })
            })
            .collect();

        Ok(TipResponse {
            tip: parent,
            response: eligible_utxos,
        })
    }

    /// Derive a new voucher via KMS and store it in [`Wallet`].
    async fn generate_new_voucher_secret(
        state: &mut ServiceState<'_>,
        master_key_id: KeyId,
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
        resp_tx: Sender<Result<VoucherCm, WalletServiceError>>,
    ) {
        let index = state.next_new_voucher_index();
        let secret = match Self::derive_voucher_from_kms(kms, master_key_id.clone(), index).await {
            Ok(secret) => secret,
            Err(err) => {
                Self::send_err(resp_tx, err);
                return;
            }
        };
        let cm = VoucherCm::from_secret(secret);
        let nf = VoucherNullifier::from_secret(secret);

        state.add_next_known_voucher(cm, nf, master_key_id);

        if let Err(e) = resp_tx.send(Ok(cm)) {
            debug!(target: LOG_TARGET, "Failed to send voucher secret: {e:?}");
        }
    }

    /// Derives the vouchers the wallet is to look for in the blocks it
    /// applies: those it would issue next. See
    /// [`ServiceState::missing_voucher_lookahead`].
    async fn extend_voucher_lookahead(
        state: &mut ServiceState<'_>,
        source: &VoucherSource<'_, Kms, RuntimeServiceId>,
    ) -> Result<(), WalletServiceError> {
        for index in state.missing_voucher_lookahead() {
            let secret =
                Self::derive_voucher_from_kms(source.kms, source.master_key_id.clone(), index)
                    .await?;
            state.add_voucher_to_lookahead(
                VoucherCm::from_secret(secret),
                VoucherNullifier::from_secret(secret),
                source.master_key_id.clone(),
                index,
            );
        }
        Ok(())
    }

    /// [`Self::extend_voucher_lookahead`], as the wallet starts. A failure is
    /// retried once the vouchers looked for change.
    async fn start_voucher_lookahead(
        state: &mut ServiceState<'_>,
        source: &VoucherSource<'_, Kms, RuntimeServiceId>,
    ) {
        if let Err(err) = Self::extend_voucher_lookahead(state, source).await {
            warn!(
                target: LOG_TARGET,
                err = ?err,
                "Failed to derive the vouchers to look for in blocks: those issued before this \
                 wallet's state may not be recovered"
            );
        }
    }

    /// [`Self::extend_voucher_lookahead`], after the vouchers looked for
    /// changed: one was issued, or recovered from a block. A failure is retried
    /// on the next change.
    async fn keep_voucher_lookahead(
        state: &mut ServiceState<'_>,
        source: &VoucherSource<'_, Kms, RuntimeServiceId>,
    ) {
        if state.missing_voucher_lookahead().is_empty() {
            return;
        }
        if let Err(err) = Self::extend_voucher_lookahead(state, source).await {
            debug!(target: LOG_TARGET, err = ?err, "Failed to derive the vouchers to look for in blocks");
        }
    }

    /// Derive voucher secret from KMS given master key and index.
    // TODO: Use secure KMS operator that returns `VoucherCm` and
    // `VoucherNullifier`
    async fn derive_voucher_from_kms(
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
        key_id: KeyId,
        index: u64,
    ) -> Result<VoucherSecret, WalletServiceError> {
        let (output_tx, output_rx) = oneshot::channel();
        kms.execute(
            key_id,
            KeyOperators::Zk(Box::new(UnsafeVoucherOperator::new(
                index.into(),
                output_tx,
            ))),
        )
        .await
        .map_err(|error| WalletServiceError::KmsApi(Box::new(error)))?;

        Ok(output_rx
            .await
            .map_err(|_| {
                WalletServiceError::KmsApi("KMS API did not respond with voucher_cm".into())
            })?
            .into())
    }

    async fn build_leader_claim_tx(
        request: LeaderClaimTxRequest,
        ledger: LedgerState,
        era_schedule: &ServiceEraSchedule,
        state: &mut ServiceState<'_>,
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
    ) -> Result<LeaderClaimTx, WalletServiceError> {
        let security_param = era_schedule
            .at_slot(ledger.slot())
            .parameters
            .security_param;
        let voucher_nullifier =
            Self::reserve_claimable_voucher(state, request.tip, security_param, &ledger)?
                .ok_or(WalletServiceError::NoClaimableVoucher)?;

        let result =
            Self::build_reserved_leader_claim_tx(request, voucher_nullifier, ledger, state, kms)
                .await;

        if result.is_err() {
            state.release_claim_reservation(voucher_nullifier);
        }

        result.map(|(signed_tx, funded_notes)| LeaderClaimTx {
            signed_tx,
            voucher_nullifier,
            funded_notes,
        })
    }

    fn reserve_claimable_voucher(
        state: &mut ServiceState<'_>,
        tip: HeaderId,
        security_param: NonZero<u32>,
        ledger: &LedgerState,
    ) -> Result<Option<VoucherNullifier>, WalletServiceError> {
        let claimable_vouchers = state.claimable_vouchers(tip, |nf| {
            ledger.mantle_ledger().leaders.nullifiers().contains(nf)
        })?;

        match (
            claimable_vouchers.available.into_iter().next(),
            claimable_vouchers.pending.len(),
        ) {
            (Some(voucher), _) => {
                state.reserve_claim(voucher.nullifier, security_param);

                debug!(
                    target: LOG_TARGET,
                    nf = ?voucher.nullifier,
                    cm = ?voucher.commitment,
                    "Found and reserved claimable voucher"
                );

                Ok(Some(voucher.nullifier))
            }
            (None, pending_count) if pending_count > 0 => {
                debug!(
                    target: LOG_TARGET,
                    "No available vouchers: {pending_count} are pending"
                );
                Ok(None)
            }
            (None, _) => Ok(None),
        }
    }

    async fn get_claimable_vouchers(
        tip: Option<HeaderId>,
        resp_tx: Sender<Result<TipResponse<ClaimableVouchersInfo>, WalletServiceError>>,
        state: &ServiceState<'_>,
        cryptarchia: &CryptarchiaServiceApi<Cryptarchia>,
    ) {
        let tip = match Self::msg_tip_or_latest(tip, cryptarchia).await {
            Ok(tip) => tip,
            Err(err) => {
                Self::send_err(resp_tx, err);
                return;
            }
        };

        // The per-voucher payout is a property of the ledger at `tip`, not of
        // the wallet, and it is the same figure the leader claim transaction
        // is built with.
        let ledger = match Self::ledger_state_at(tip, cryptarchia).await {
            Ok(ledger_state) => ledger_state,
            Err(err) => {
                Self::send_err(resp_tx, err);
                return;
            }
        };

        let reward_amount = ledger.mantle_ledger().leader_reward_amount();
        let response = state
            .claimable_vouchers(tip, |nf| {
                ledger.mantle_ledger().leaders.nullifiers().contains(nf)
            })
            .map(|vouchers| TipResponse {
                tip,
                response: ClaimableVouchersInfo::new(
                    vouchers
                        .available
                        .into_iter()
                        .map(|voucher| ClaimableVoucherInfo {
                            commitment: voucher.commitment,
                            nullifier: voucher.nullifier,
                        })
                        .collect(),
                    reward_amount,
                ),
            });

        if resp_tx.send(response).is_err() {
            debug!(target: LOG_TARGET, "Failed to respond to GetClaimableVouchers");
        }
    }

    async fn build_reserved_leader_claim_tx(
        request: LeaderClaimTxRequest,
        voucher_nullifier: VoucherNullifier,
        ledger: LedgerState,
        state: &mut ServiceState<'_>,
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
    ) -> Result<(SignedOps<Preverified, StandardMode>, Vec<NoteId>), WalletServiceError> {
        let context = ledger.tx_context(request.gas_profile);
        let tx_builder = MantleTxBuilder::new().push_op(Op::LeaderClaim(LeaderClaimOp {
            rewards_root: request.rewards_root,
            voucher_nullifier,
            pk: request.funding_pk,
        }))?;

        let funded_tx_builder = state.fund_tx(
            request.tip,
            &tx_builder,
            request.funding_pk,
            [request.funding_pk],
            &context,
            0,
        )?;

        let funded_notes: Vec<NoteId> = funded_tx_builder
            .notes_consumed_or_used_in_service()
            .collect();
        state.reserve_pending_notes(funded_notes.iter().copied());

        match Self::sign_funded_leader_claim_tx(request, funded_tx_builder, ledger, state, kms)
            .await
        {
            Ok(signed_tx) => Ok((signed_tx, funded_notes)),
            Err(err) => {
                state.release_pending_notes(funded_notes);
                Err(err)
            }
        }
    }

    async fn sign_funded_leader_claim_tx(
        request: LeaderClaimTxRequest,
        funded_tx_builder: MantleTxBuilder,
        ledger: LedgerState,
        state: &ServiceState<'_>,
        kms: &KmsServiceApi<Kms, RuntimeServiceId>,
    ) -> Result<SignedOps<Preverified, StandardMode>, WalletServiceError> {
        let context = ledger.tx_context(request.gas_profile);
        let net_balance = funded_tx_builder.net_balance();
        let gas_cost = funded_tx_builder.minimum_gas_cost(&context)?;
        debug!(
            target: LOG_TARGET,
            net_balance,
            gas_cost = ?gas_cost,
            reward_amount = request.reward_amount,
            n_inputs = funded_tx_builder.ledger_inputs().len(),
            "leader claim tx builder state after funding"
        );

        let tx_fee = funded_tx_builder.tx_fee()?;
        if tx_fee > request.max_tx_fee {
            return Err(WalletServiceError::TxFeeExceedsMaxFee {
                max_fee: request.max_tx_fee,
                tx_fee,
            });
        }

        Self::sign_tx(
            funded_tx_builder,
            request.fork_digest,
            request.tip,
            ledger,
            kms,
            state.wallet(),
        )
        .await
    }

    /// The wallet as it starts, at `lib`, the chain's LIB: built from the
    /// LIB's ledger state and what its saved state holds.
    async fn state_at_lib<'updater>(
        saved: RecoveryState,
        settings: &WalletServiceSettings,
        (lib, lib_ledger): (HeaderId, &LedgerState),
        (storage, cryptarchia_api): (&StorageApi<Tx>, &CryptarchiaServiceApi<Cryptarchia>),
        updater: &'updater overwatch::services::state::StateUpdater<Option<RecoveryState>>,
    ) -> Result<ServiceState<'updater>, WalletServiceError> {
        let saved =
            Self::saved_state_at_lib(saved, lib, storage, cryptarchia_api, &settings.era_schedule)
                .await?;
        ServiceState::new(saved, settings, lib, lib_ledger, updater)
    }

    /// The wallet's saved state, with its vouchers brought forward from the
    /// block they were saved at to `lib`, the chain's LIB.
    ///
    /// The wallet is built at the LIB, from the LIB's ledger state. That holds
    /// its notes, but not the Merkle paths of its vouchers, which the saved
    /// state has as of the block it was saved at. The paths are brought to the
    /// LIB over the blocks in between, of which only the vouchers matter here.
    /// That is no block when the wallet was saved at the LIB.
    ///
    /// Fails if the LIB is not a descendant of the block the state was saved
    /// at.
    async fn saved_state_at_lib(
        saved: RecoveryState,
        lib: HeaderId,
        storage: &StorageApi<Tx>,
        cryptarchia_api: &CryptarchiaServiceApi<Cryptarchia>,
        era_schedule: &ServiceEraSchedule,
    ) -> Result<RecoveryState, WalletServiceError> {
        let Some(saved_at) = saved.saved_at() else {
            return Ok(saved);
        };
        // From the LIB back to the block the state was saved at, included.
        let headers = cryptarchia_api
            .get_headers(Some(lib), Some(saved_at))
            .await
            .map_err(WalletServiceError::CryptarchiaApi)?
            .try_collect::<Vec<_>>()
            .await?;
        let mut blocks_since = Vec::with_capacity(headers.len());
        for header_id in headers.into_iter().rev().filter(|id| *id != saved_at) {
            let block = Self::load_block(header_id, storage).await?;
            // Only the vouchers of these blocks are used, but a wallet block
            // cannot be built without the events of its transactions: a
            // leader claim with no event is a panic.
            let events = Self::load_block_events(header_id, storage).await;
            blocks_since.push(WalletBlock::from_block(
                &block,
                era_schedule.epoch_for_slot(block.header().slot()),
                &events,
            ));
        }
        Ok(saved.with_vouchers_at(lib, &blocks_since)?)
    }

    async fn backfill_if_not_in_sync(
        tip: Option<HeaderId>,
        state: &mut ServiceState<'_>,
        storage: &StorageApi<Tx>,
        cryptarchia: &CryptarchiaServiceApi<Cryptarchia>,
        era_schedule: &ServiceEraSchedule,
        voucher_source: &VoucherSource<'_, Kms, RuntimeServiceId>,
    ) -> Result<(), WalletServiceError> {
        let tip = Self::msg_tip_or_latest(tip, cryptarchia).await?;

        if state.wallet().has_processed_block(tip) {
            // We are already in sync with `tip`.
            return Ok(());
        }

        // The caller knows a more recent tip than the wallet.
        // To resolve this, we do a JIT backfill to try to sync the wallet with
        // cryptarchia. If we still have not caught up after the backfill, we
        // return an error to the caller
        Self::backfill_missing_blocks(
            tip,
            state,
            storage,
            cryptarchia,
            era_schedule,
            voucher_source,
        )
        .await?;

        if state.wallet().has_processed_block(tip) {
            Ok(())
        } else {
            error!(target: LOG_TARGET, "Failed to backfill wallet to {tip}");
            Err(WalletServiceError::FailedToFetchWalletStateForBlock(tip))
        }
    }

    #[expect(
        clippy::cognitive_complexity,
        reason = "TODO: address this in a dedicated refactor"
    )]
    async fn handle_new_block(
        header_id: HeaderId,
        state: &mut ServiceState<'_>,
        storage: &StorageApi<Tx>,
        cryptarchia_api: &CryptarchiaServiceApi<Cryptarchia>,
        era_schedule: &ServiceEraSchedule,
        voucher_source: &VoucherSource<'_, Kms, RuntimeServiceId>,
    ) {
        let Ok(block) = Self::load_block(header_id, storage).await.inspect_err(|e| {
            error!(
                target: LOG_TARGET,
                block_id = ?header_id,
                err = %e,
                "Failed to fetch new block and ledger for wallet"
            );
        }) else {
            return;
        };

        let events = Self::load_block_events(header_id, storage).await;
        let wallet_block = WalletBlock::from_block(
            &block,
            era_schedule.epoch_for_slot(block.header().slot()),
            &events,
        );
        match state.apply_block(&wallet_block) {
            Ok(()) => {
                trace!(target: LOG_TARGET, block_id = ?wallet_block.id, "Applied block to wallet");
                Self::keep_voucher_lookahead(state, voucher_source).await;
            }
            Err(WalletError::UnknownBlock(block_id)) => {
                debug!(
                    target: LOG_TARGET,
                    block_id = ?block_id,
                    "Missing block in wallet, backfilling"
                );
                if let Err(e) = Self::backfill_missing_blocks(
                    wallet_block.id,
                    state,
                    storage,
                    cryptarchia_api,
                    era_schedule,
                    voucher_source,
                )
                .await
                {
                    error!(
                        target: LOG_TARGET,
                        block_id = ?header_id,
                        err = %e,
                        "Failed to backfill missing block to wallet"
                    );
                }
            }
            Err(e) => {
                error!(
                    target: LOG_TARGET,
                    err = %e,
                    "unexexpected error while applying block to wallet"
                );
            }
        }
    }

    async fn load_block(
        header_id: HeaderId,
        storage: &StorageApi<Tx>,
    ) -> Result<Block<Tx>, WalletServiceError> {
        storage
            .get_block(&header_id)
            .await
            .ok_or(WalletServiceError::BlockNotFoundInStorage(header_id))
    }

    async fn load_block_events(header_id: HeaderId, storage: &StorageApi<Tx>) -> Events {
        storage
            .get_block_events(&header_id)
            .await
            .unwrap_or_else(|| {
                warn!(
                    target: LOG_TARGET,
                    block_id = ?header_id,
                    "Failed to load block events for wallet"
                );
                Events::new()
            })
    }

    async fn handle_lib_update(
        lib_update: &LibUpdate,
        storage: &StorageApi<Tx>,
        state: &mut ServiceState<'_>,
        cryptarchia_api: &CryptarchiaServiceApi<Cryptarchia>,
        era_schedule: &ServiceEraSchedule,
        voucher_source: &VoucherSource<'_, Kms, RuntimeServiceId>,
    ) {
        log_lib_update(lib_update);

        // The wallet's frontier can lag the chain's LIB: during bootstrap the
        // engine jumps the LIB (e.g. on switch-to-online) without broadcasting
        // intermediate updates, so `new_lib` may be a block the wallet never
        // applied. Backfill up to it first, mirroring `handle_new_block`, so
        // the subsequent `advance_lib` finds the `WalletState` it
        // needs.
        if !state.wallet().has_processed_block(lib_update.new_lib) {
            debug!(
                target: LOG_TARGET,
                new_lib = ?lib_update.new_lib,
                "Wallet missing new LIB block, backfilling before advancing LIB"
            );
            if let Err(e) = Self::backfill_missing_blocks(
                lib_update.new_lib,
                state,
                storage,
                cryptarchia_api,
                era_schedule,
                voucher_source,
            )
            .await
            {
                error!(
                    target: LOG_TARGET,
                    new_lib = ?lib_update.new_lib,
                    err = %e,
                    "Failed to backfill wallet to new LIB; skipping LIB advance"
                );
                return;
            }
        }

        // Prefer authoritative finalized consensus membership.
        // If that state is unavailable, preserve LIB progress using
        // the existing immutable-block reconciliation mechanism.
        let ledger = match Self::ledger_state_at(lib_update.new_lib, cryptarchia_api).await {
            Ok(ledger) => Some(ledger),
            Err(err) => {
                warn!(
                    target: LOG_TARGET,
                    new_lib = ?lib_update.new_lib,
                    err = %err,
                    "Finalized ledger unavailable; using immutable blocks"
                );
                None
            }
        };

        let fallback_nullifiers = if ledger.is_none() {
            Self::collect_claimed_nullifiers_from_blocks(
                lib_update.pruned_blocks.immutable_blocks.values(),
                storage,
            )
            .await
            .into_iter()
            .collect::<std::collections::HashSet<_>>()
        } else {
            std::collections::HashSet::new()
        };

        let new_immutable_blocks_count = lib_update.pruned_blocks.immutable_blocks.len() as u64;

        state.advance_lib(
            lib_update.new_lib,
            lib_update.pruned_blocks.all(),
            new_immutable_blocks_count,
            |nf| match &ledger {
                Some(ledger) => ledger.mantle_ledger().leaders.nullifiers().contains(nf),
                None => fallback_nullifiers.contains(nf),
            },
        );
    }

    async fn collect_claimed_nullifiers_from_blocks(
        blocks: impl Iterator<Item = &HeaderId>,
        storage: &StorageApi<Tx>,
    ) -> Vec<VoucherNullifier> {
        let immutable_blocks: Vec<Block<Tx>> = futures::stream::iter(blocks)
            .filter_map(async |header_id| storage.get_block(header_id).await)
            .collect::<Vec<_>>()
            .await;

        immutable_blocks
            .into_iter()
            .flat_map(|block: Block<Tx>| block.into_transactions().into_iter())
            .collect::<Vec<_>>() // Need to collect to avoid lifetime issues
            .iter()
            .flat_map(MantleTx::op_refs)
            .filter_map(|op| {
                if let OpRef::LeaderClaim(claim_op) = op {
                    Some(claim_op.voucher_nullifier)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
    }

    #[expect(
        clippy::cognitive_complexity,
        reason = "TODO: address this in a dedicated refactor"
    )]
    async fn backfill_missing_blocks(
        tip: HeaderId,
        state: &mut ServiceState<'_>,
        storage: &StorageApi<Tx>,
        cryptarchia_api: &CryptarchiaServiceApi<Cryptarchia>,
        era_schedule: &ServiceEraSchedule,
        voucher_source: &VoucherSource<'_, Kms, RuntimeServiceId>,
    ) -> Result<(), WalletServiceError> {
        debug!(
            target: LOG_TARGET,
            from_tip = ?tip,
            to_state_lib = ?state.lib(),
            "backfilling missing blocks"
        );

        // Fetch block IDs in [state.lib, tip]
        let missing_headers = cryptarchia_api
            .get_headers(Some(tip), Some(state.lib()))
            .await
            .map_err(WalletServiceError::CryptarchiaApi)
            .inspect_err(|e| {
                error!(
                    target: LOG_TARGET,
                    block_id = ?tip,
                    err = %e,
                    "Failed to fetch missing headers for backfill"
                );
            })?
            .try_collect::<Vec<_>>()
            .await?;

        if !missing_headers.is_empty() {
            debug!(
                target: LOG_TARGET,
                "Backfilling wallet to tip {tip:?} with {} missing headers",
                missing_headers.len()
            );
        }

        // Load/apply blocks in order from `state.lib` to `tip`
        for header_id in missing_headers.into_iter().rev() {
            if state.wallet().has_processed_block(header_id) {
                debug!(
                    target: LOG_TARGET,
                    "Skipping already processed wallet block {header_id:?}"
                );
                continue;
            }

            let block = Self::load_block(header_id, storage).await?;
            let events = Self::load_block_events(header_id, storage).await;
            let wallet_block = WalletBlock::from_block(
                &block,
                era_schedule.epoch_for_slot(block.header().slot()),
                &events,
            );

            if let Err(e) = state.apply_block(&wallet_block) {
                error!(
                    target: LOG_TARGET,
                    block_id = ?header_id,
                    err = %e,
                    "Failed to apply backfill block to wallet"
                );
                return Err(WalletServiceError::FailedToApplyBlock(header_id));
            }
            // Before the next block, which may carry the voucher after the
            // ones looked for so far.
            Self::keep_voucher_lookahead(state, voucher_source).await;
        }

        Ok(())
    }

    fn send_err<T: std::fmt::Debug>(
        tx: Sender<Result<T, WalletServiceError>>,
        err: WalletServiceError,
    ) {
        if let Err(msg) = tx.send(Err(err)) {
            debug!(target: LOG_TARGET, msg = ?msg, "Wallet failed to send error response");
        }
    }

    fn get_known_addresses(
        wallet: &Wallet,
        tx: Sender<Result<Vec<ZkPublicKey>, WalletServiceError>>,
    ) {
        let response: Vec<_> = wallet.known_keys().keys().copied().collect();
        if let Err(e) = tx.send(Ok(response)) {
            debug!(target: LOG_TARGET, err = ?e, "Failed to send known addresses response");
        }
    }

    async fn get_tx_context(
        block_id: Option<HeaderId>,
        resp_tx: Sender<Result<OpsContext, WalletServiceError>>,
        cryptarchia: &CryptarchiaServiceApi<Cryptarchia>,
        gas_profile: GasProfile,
    ) {
        let block_id = match Self::msg_tip_or_latest(block_id, cryptarchia).await {
            Ok(block_id) => block_id,
            Err(error) => {
                Self::send_err(resp_tx, error);
                return;
            }
        };

        let ledger_state = match Self::ledger_state_at(block_id, cryptarchia).await {
            Ok(ledger_state) => ledger_state,
            Err(err) => {
                Self::send_err(resp_tx, err);
                return;
            }
        };

        let context = ledger_state.tx_context(gas_profile);
        if let Err(e) = resp_tx.send(Ok(context)) {
            debug!(target: LOG_TARGET, err = ?e, "Failed to send gas context response");
        }
    }
}

fn log_lib_update(lib_update: &LibUpdate) {
    let stale_blocks_count = lib_update.pruned_blocks.stale_blocks.len();
    let immutable_blocks_count = lib_update.pruned_blocks.immutable_blocks.len();
    if stale_blocks_count == 0 && immutable_blocks_count == 1 {
        trace!(
            target: LOG_TARGET,
            new_lib = ?lib_update.new_lib,
            stale_blocks_count,
            immutable_blocks_count,
            "Received LIB update"
        );
    } else {
        debug!(
            target: LOG_TARGET,
            new_lib = ?lib_update.new_lib,
            stale_blocks_count,
            immutable_blocks_count,
            "Received LIB update"
        );
    }
}
