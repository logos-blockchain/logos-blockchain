use std::{
    collections::HashSet,
    sync::{Arc, OnceLock},
};

use lb_chain_service::Epoch;
use lb_core::{
    header::HeaderId,
    mantle::{
        Note, SignedOps, Value,
        gas::GasCost,
        ledger::verification_mode::StandardMode,
        note_set::{NoteSetIndex, NoteSetNullifier},
        notes::NoteCommitment,
        ops::channel::ChannelId,
        transactions::{
            MantleTxBuilder, ReservationId, TxBuilderError, hash::TxHash, states::Preverified,
            tx_list::ops::OpsContext,
        },
    },
};
use lb_groth16::Fr;
use lb_key_management_system_service::keys::{Ed25519Key, ZkPublicKey, secured_key::SecuredKey};
use lb_utils::bounded::BoundedError;
use lb_wallet::{KnownNote, OwnedNote, WalletBalance};
use overwatch::{
    overwatch::OverwatchHandle,
    services::{
        AsServiceId, ServiceData,
        relay::{OutboundRelay, OutboundRelayError},
    },
};
use tokio::{
    runtime::Handle,
    sync::{
        mpsc,
        oneshot::{self, error::RecvError},
    },
};

use crate::{
    AgedNote, ChannelStep, ChannelStepRequest, ChannelWithdrawal, LeaderAgedNotesInfo,
    ProvenFunding, ReservationHandoff, SignedTransaction, TipResponse, WalletMsg,
    WalletServiceError, WalletServiceSettings,
};

#[derive(Debug, thiserror::Error)]
pub enum WalletApiError {
    #[error("Failed to relay message: {0}")]
    RelaySend(#[from] Box<OutboundRelayError<WalletMsg>>),
    #[error("Failed to recv message from wallet: {0}")]
    RelayRecv(#[from] RecvError),
    #[error(transparent)]
    Wallet(#[from] WalletServiceError),
    #[error(transparent)]
    TxBuilderError(#[from] TxBuilderError),
    #[error(transparent)]
    BoundedError(#[from] BoundedError),
}

impl From<OutboundRelayError<WalletMsg>> for WalletApiError {
    fn from(value: OutboundRelayError<WalletMsg>) -> Self {
        Self::RelaySend(Box::new(value))
    }
}

pub trait WalletServiceData:
    ServiceData<Settings = WalletServiceSettings, Message = WalletMsg>
{
    type Kms;
    type Cryptarchia;
    type Tx;
}

impl<Kms, Cryptarchia, Tx, TimeBackend, RuntimeServiceId> WalletServiceData
    for crate::WalletService<Kms, Cryptarchia, Tx, TimeBackend, RuntimeServiceId>
{
    type Kms = Kms;
    type Cryptarchia = Cryptarchia;
    type Tx = Tx;
}

pub struct WalletApi<Wallet, RuntimeServiceId>
where
    Wallet: WalletServiceData,
{
    relay: OutboundRelay<Wallet::Message>,
    cleanup: Arc<OnceLock<mpsc::UnboundedSender<CleanupRequest>>>,
    _id: std::marker::PhantomData<RuntimeServiceId>,
}

impl<Wallet, RuntimeServiceId> Clone for WalletApi<Wallet, RuntimeServiceId>
where
    Wallet: WalletServiceData,
{
    fn clone(&self) -> Self {
        Self {
            relay: self.relay.clone(),
            cleanup: Arc::clone(&self.cleanup),
            _id: std::marker::PhantomData,
        }
    }
}

#[derive(Default)]
struct CleanupRequest {
    reservation_ids: Vec<ReservationId>,
    cancelled_handoffs: Vec<ReservationId>,
}

impl CleanupRequest {
    fn extend(&mut self, mut other: Self) {
        self.reservation_ids.append(&mut other.reservation_ids);
        self.cancelled_handoffs
            .append(&mut other.cancelled_handoffs);
    }
}

/// Tracks reservation capabilities an operation must abandon if it fails.
///
/// The caller explicitly records the capabilities this scope is responsible
/// for. If the operation fails or is cancelled, the scope queues their cleanup.
/// A successful operation retains them for the caller to return or deliver.
pub struct ReservationScope {
    cleanup: Option<mpsc::UnboundedSender<CleanupRequest>>,
    reservation_ids: Vec<ReservationId>,
    retained: bool,
}

impl ReservationScope {
    /// Track the builder's current reservation capabilities for cleanup if
    /// this scope fails. After funding returns a builder with transferred
    /// capabilities, pass that builder to replace the superseded claims.
    pub fn track_builder(&mut self, builder: &MantleTxBuilder) {
        self.reservation_ids = builder.reservation_ids().collect();
    }

    /// Add a capability returned separately from its builder, such as the
    /// `reservation_id` returned by a signing or proving operation.
    pub fn track_reservation(&mut self, reservation_id: ReservationId) {
        if !self.reservation_ids.contains(&reservation_id) {
            self.reservation_ids.push(reservation_id);
        }
    }
}

impl Drop for ReservationScope {
    fn drop(&mut self) {
        if self.retained || self.reservation_ids.is_empty() {
            return;
        }
        let request = CleanupRequest {
            reservation_ids: std::mem::take(&mut self.reservation_ids),
            cancelled_handoffs: Vec::new(),
        };
        if self
            .cleanup
            .as_ref()
            .is_none_or(|sender| sender.send(request).is_err())
        {
            tracing::warn!(target: crate::LOG_TARGET, "Reservation cleanup queue is unavailable");
        }
    }
}

struct HandoffGuard {
    handoff: ReservationHandoff,
    cleanup: Option<mpsc::UnboundedSender<CleanupRequest>>,
}

impl HandoffGuard {
    async fn receive<T>(
        &self,
        rx: oneshot::Receiver<Result<T, WalletServiceError>>,
    ) -> Result<T, WalletApiError> {
        let response = rx.await??;
        self.handoff.complete();
        Ok(response)
    }
}

impl Drop for HandoffGuard {
    fn drop(&mut self) {
        if self.handoff.cancel_and_notify()
            && self.cleanup.as_ref().is_none_or(|sender| {
                sender
                    .send(CleanupRequest {
                        reservation_ids: Vec::new(),
                        cancelled_handoffs: vec![self.handoff.owner],
                    })
                    .is_err()
            })
        {
            tracing::warn!(target: crate::LOG_TARGET, "Cancelled handoff cleanup could not be queued");
        }
    }
}

/// The notes `after` spends that `before`, the builder it was built from, does
/// not: the inputs a split or a funding added.
#[must_use]
pub fn added_nullifiers(
    before: &MantleTxBuilder,
    after: &MantleTxBuilder,
) -> Vec<NoteSetNullifier> {
    let before = before
        .note_set_nullifiers_consumed()
        .collect::<HashSet<_>>();
    after
        .note_set_nullifiers_consumed()
        .filter(|nullifier| !before.contains(nullifier))
        .collect()
}

impl<Wallet, RuntimeServiceId> WalletApi<Wallet, RuntimeServiceId>
where
    Wallet: WalletServiceData,
    RuntimeServiceId: AsServiceId<Wallet> + std::fmt::Debug + std::fmt::Display + Sync,
{
    fn cleanup_sender(&self) -> Option<mpsc::UnboundedSender<CleanupRequest>> {
        if let Some(sender) = self.cleanup.get() {
            return Some(sender.clone());
        }

        let runtime = Handle::try_current().ok()?;
        let relay = self.relay.clone();
        let sender = self.cleanup.get_or_init(|| {
            let (sender, mut receiver) = mpsc::unbounded_channel::<CleanupRequest>();
            runtime.spawn(async move {
                while let Some(mut request) = receiver.recv().await {
                    while let Ok(next) = receiver.try_recv() {
                        request.extend(next);
                    }
                    request.reservation_ids.sort_unstable_by_key(|id| id.as_bytes().to_owned());
                    request.reservation_ids.dedup();
                    request.cancelled_handoffs.sort_unstable_by_key(|id| id.as_bytes().to_owned());
                    request.cancelled_handoffs.dedup();
                    if request.reservation_ids.is_empty() && request.cancelled_handoffs.is_empty() {
                        continue;
                    }
                    if let Err(err) = relay
                        .send(WalletMsg::CleanupReservations {
                            reservation_ids: request.reservation_ids,
                            cancelled_handoffs: request.cancelled_handoffs,
                        })
                        .await
                    {
                        tracing::warn!(target: crate::LOG_TARGET, ?err, "Wallet reservation cleanup relay closed");
                    }
                }
            });
            sender
        });
        Some(sender.clone())
    }

    fn reservation_handoff(&self) -> HandoffGuard {
        let handoff = ReservationHandoff::new();
        HandoffGuard {
            handoff,
            cleanup: self.cleanup_sender(),
        }
    }

    /// Run an operation while tracking capabilities it is responsible for.
    /// The closure must call [`ReservationScope::track_builder`] or
    /// [`ReservationScope::track_reservation`] for those capabilities. On
    /// failure or cancellation, the scope queues their cleanup. On success,
    /// it retains them, so the caller should return or deliver the relevant
    /// capabilities with the result.
    pub async fn with_reservations<T, E>(
        &self,
        operation: impl AsyncFnOnce(&mut ReservationScope) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut scope = ReservationScope {
            cleanup: self.cleanup_sender(),
            reservation_ids: Vec::new(),
            retained: false,
        };
        let result = operation(&mut scope).await;
        if result.is_ok() {
            scope.retained = true;
        }
        result
    }

    #[must_use]
    pub fn new(relay: OutboundRelay<Wallet::Message>) -> Self {
        Self {
            relay,
            cleanup: Arc::new(OnceLock::new()),
            _id: std::marker::PhantomData,
        }
    }

    pub async fn get_known_addresses(&self) -> Result<Vec<ZkPublicKey>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        self.relay
            .send(WalletMsg::GetKnownAddresses { resp_tx })
            .await?;
        Ok(rx.await??)
    }

    #[must_use]
    pub async fn from_overwatch_handle(handle: &OverwatchHandle<RuntimeServiceId>) -> Self {
        let relay = handle.relay::<Wallet>().await.unwrap();
        Self::new(relay)
    }

    pub async fn get_balance(
        &self,
        tip: Option<HeaderId>,
        pk: ZkPublicKey,
    ) -> Result<TipResponse<Option<WalletBalance>>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();

        self.relay
            .send(WalletMsg::GetBalance { tip, pk, resp_tx })
            .await?;

        Ok(rx.await??)
    }

    /// Fund a transaction, reserving `priority_fee_percent` percent of its
    /// final mandatory fee as a priority reserve, or the fee margin of the
    /// wallet configuration if `None`. The mandatory fee includes
    /// execution and storage cost; only the unused reserve becomes an
    /// effective priority tip. The percentage is not capped at 100. A
    /// `max_tx_fee` cuts the reserve down so the whole fee stays within it,
    /// never below the mandatory fee.
    ///
    /// If funding fails before ownership transfers, the original builder's
    /// reservations remain valid until explicitly released or expired. Keep a
    /// copy of the builder to retry. Successful funding transfers ownership;
    /// subsequent requests must use the returned builder instead.
    pub async fn fund_tx(
        &self,
        tip: Option<HeaderId>,
        tx_builder: MantleTxBuilder,
        change_pk: ZkPublicKey,
        funding_pks: Vec<ZkPublicKey>,
        priority_fee_percent: Option<u64>,
        max_tx_fee: Option<GasCost>,
    ) -> Result<TipResponse<MantleTxBuilder>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        let handoff = self.reservation_handoff();

        self.relay
            .send(WalletMsg::FundTx {
                handoff: handoff.handoff.clone(),
                tip,
                tx_builder,
                change_pk,
                funding_pks,
                priority_fee_percent,
                max_tx_fee,
                resp_tx,
            })
            .await?;

        handoff.receive(rx).await
    }

    /// The built Operations and the proof of their funding Transfer, `None`
    /// when the builder does not fund them.
    pub async fn prove_funding(
        &self,
        tip: Option<HeaderId>,
        tx_builder: MantleTxBuilder,
    ) -> Result<TipResponse<ProvenFunding>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        let handoff = self.reservation_handoff();

        self.relay
            .send(WalletMsg::ProveFunding {
                handoff: handoff.handoff.clone(),
                tip,
                tx_builder,
                resp_tx,
            })
            .await?;

        handoff.receive(rx).await
    }

    /// Pushes a Transfer giving `owner` a note of exactly `value`, which a
    /// later Operation of the transaction can spend.
    pub async fn prepare_exact_note(
        &self,
        tip: Option<HeaderId>,
        tx_builder: MantleTxBuilder,
        value: Value,
        owner: ZkPublicKey,
        funding_pks: Vec<ZkPublicKey>,
    ) -> Result<TipResponse<(MantleTxBuilder, KnownNote)>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        let handoff = self.reservation_handoff();

        self.relay
            .send(WalletMsg::PrepareExactNote {
                handoff: handoff.handoff.clone(),
                tip,
                tx_builder,
                value,
                owner,
                funding_pks,
                resp_tx,
            })
            .await?;

        handoff.receive(rx).await
    }

    pub async fn owned_note(
        &self,
        tip: Option<HeaderId>,
        note_set: NoteSetIndex,
        commitment: NoteCommitment,
    ) -> Result<TipResponse<Option<OwnedNote>>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();

        self.relay
            .send(WalletMsg::OwnedNote {
                tip,
                note_set,
                commitment,
                resp_tx,
            })
            .await?;

        Ok(rx.await??)
    }

    pub async fn generate_reward_key(&self) -> Result<ZkPublicKey, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        self.relay
            .send(WalletMsg::GenerateRewardKey { resp_tx })
            .await?;
        Ok(rx.await??)
    }

    // A leader reward note of `value` under `public_key`, with a private random
    // nonce, for a block about to be built. The wallet keeps it only once it is
    // passed to `track_leader_reward`.
    pub async fn new_leader_reward(
        &self,
        value: Value,
        public_key: ZkPublicKey,
    ) -> Result<Note, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        self.relay
            .send(WalletMsg::NewLeaderReward {
                value,
                public_key,
                resp_tx,
            })
            .await?;
        Ok(rx.await??)
    }

    // Keeps `note`, the leader reward note of a block about to be published,
    // returning once the persisted state of the wallet knows it.
    pub async fn track_leader_reward(&self, note: Note) -> Result<(), WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        self.relay
            .send(WalletMsg::TrackLeaderReward { note, resp_tx })
            .await?;
        Ok(rx.await??)
    }

    pub async fn import_note(
        &self,
        note: Note,
        note_set: NoteSetIndex,
    ) -> Result<KnownNote, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        self.relay
            .send(WalletMsg::ImportNote {
                note,
                note_set,
                resp_tx,
            })
            .await?;
        Ok(rx.await??)
    }

    /// A step spending the channel notes of the wallet, with its proof.
    pub async fn prove_channel_step(
        &self,
        tip: Option<HeaderId>,
        request: ChannelStepRequest,
    ) -> Result<TipResponse<ChannelStep>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        let handoff = self.reservation_handoff();
        self.relay
            .send(WalletMsg::ProveChannelStep {
                handoff: handoff.handoff.clone(),
                tip,
                request,
                resp_tx,
            })
            .await?;
        handoff.receive(rx).await
    }

    /// A withdrawal of the channel notes `notes` of the wallet, each released
    /// as a ledger note of the same value and key.
    pub async fn channel_withdrawal(
        &self,
        tip: Option<HeaderId>,
        channel_id: ChannelId,
        notes: Vec<NoteCommitment>,
    ) -> Result<TipResponse<ChannelWithdrawal>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        let handoff = self.reservation_handoff();
        self.relay
            .send(WalletMsg::ChannelWithdrawal {
                handoff: handoff.handoff.clone(),
                tip,
                channel_id,
                notes,
                resp_tx,
            })
            .await?;
        handoff.receive(rx).await
    }

    /// The ledger set root every spend from `tip` names. See
    /// [`lb_wallet::Wallet::spend_root`].
    pub async fn spend_root(
        &self,
        tip: Option<HeaderId>,
    ) -> Result<TipResponse<Fr>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        self.relay
            .send(WalletMsg::SpendRoot { tip, resp_tx })
            .await?;
        Ok(rx.await??)
    }

    /// Releases the notes of `nullifiers`, which the wallet reserved for a
    /// split or a funding of a transaction that will not be submitted, so
    /// that they fund the next request. Only reservations owned by the
    /// builder's current claims are released. If the release does not reach
    /// the wallet, the notes stay reserved until their reservation expires.
    pub async fn release_pending_notes(
        &self,
        builder: &MantleTxBuilder,
        nullifiers: Vec<NoteSetNullifier>,
    ) {
        if let Err(err) = self
            .relay
            .send(WalletMsg::ReleasePendingNotes {
                nullifiers,
                reservation_ids: builder.reservation_ids().collect(),
            })
            .await
        {
            tracing::warn!(
                target: crate::LOG_TARGET,
                ?err,
                "Failed to release the pending notes of a transaction"
            );
        }
    }

    /// Request release of all inputs owned by a reservation capability.
    /// Returns whether that capability currently owns any input.
    pub async fn release_reservation(
        &self,
        reservation_id: ReservationId,
    ) -> Result<bool, WalletApiError> {
        Ok(self
            .release_reservations(vec![reservation_id])
            .await?
            .first()
            .copied()
            .unwrap_or(false))
    }

    /// Release complete reservation groups in one service request. The result
    /// corresponds to each input capability; unknown and stale IDs return
    /// `false` without affecting other groups.
    pub async fn release_reservations(
        &self,
        reservation_ids: Vec<ReservationId>,
    ) -> Result<Vec<bool>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        self.relay
            .send(WalletMsg::ReleaseReservation {
                reservation_ids,
                resp_tx,
            })
            .await?;
        Ok(rx.await?)
    }

    pub async fn get_tx_context(
        &self,
        block_id: Option<HeaderId>,
    ) -> Result<OpsContext, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        self.relay
            .send(WalletMsg::GetTxContext { block_id, resp_tx })
            .await?;
        Ok(rx.await??)
    }

    /// The signed transfer of `amount` to `recipient_pk`, and the note it
    /// creates for the sender to hand over.
    pub async fn transfer_funds(
        &self,
        tip: Option<HeaderId>,
        change_pk: ZkPublicKey,
        funding_pks: Vec<ZkPublicKey>,
        recipient_pk: ZkPublicKey,
        amount: Value,
    ) -> Result<
        TipResponse<(
            SignedOps<Preverified, StandardMode>,
            Note,
            Vec<ReservationId>,
        )>,
        WalletApiError,
    > {
        self.with_reservations(async move |scope| {
            let note = Note::new(amount, crate::random_nonce(), recipient_pk);
            if self.get_known_addresses().await?.contains(&recipient_pk) {
                self.import_note(note, NoteSetIndex::Ledger).await?;
            }
            let mantle_tx_builder = MantleTxBuilder::new().add_ledger_output(note)?;
            let funded_tx_builder = self
                .fund_tx(tip, mantle_tx_builder, change_pk, funding_pks, None, None)
                .await?;
            scope.track_builder(&funded_tx_builder.response);
            let mut reservation_ids = funded_tx_builder
                .response
                .reservation_ids()
                .collect::<Vec<_>>();
            let TipResponse { tip, response } = self
                .sign_tx(Some(funded_tx_builder.tip), funded_tx_builder.response)
                .await?;
            if let Some(reservation_id) = response.reservation_id {
                scope.track_reservation(reservation_id);
                reservation_ids.push(reservation_id);
            }
            Ok(TipResponse {
                tip,
                response: (response.transaction, note, reservation_ids),
            })
        })
        .await
    }

    pub async fn sign_tx(
        &self,
        tip: Option<HeaderId>,
        tx_builder: MantleTxBuilder,
    ) -> Result<TipResponse<SignedTransaction>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        let handoff = self.reservation_handoff();

        self.relay
            .send(WalletMsg::SignTx {
                handoff: handoff.handoff.clone(),
                tip,
                tx_builder,
                resp_tx,
            })
            .await?;

        handoff.receive(rx).await
    }

    pub async fn sign_tx_with_ed25519(
        &self,
        tx_hash: TxHash,
        pk: <Ed25519Key as SecuredKey>::PublicKey,
    ) -> Result<<Ed25519Key as SecuredKey>::Signature, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();

        self.relay
            .send(WalletMsg::SignTxWithEd25519 {
                tx_hash,
                pk,
                resp_tx,
            })
            .await?;

        Ok(rx.await??)
    }

    /// Returns the wallet's notes that are unspent at `tip`, or at the current
    /// tip when `tip` is `None`, and in the aged snapshot of `epoch`, the epoch
    /// the caller leads in.
    pub async fn get_leader_aged_notes(
        &self,
        tip: Option<HeaderId>,
        epoch: Epoch,
    ) -> Result<TipResponse<Vec<AgedNote>>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();

        self.relay
            .send(WalletMsg::GetLeaderAgedNotes {
                tip,
                epoch,
                resp_tx,
            })
            .await?;

        Ok(rx.await??)
    }

    /// Reports which of the wallet's notes are old enough to take part in the
    /// leadership lottery at `tip`, or at the current tip when `tip` is
    /// `None`, along with the total value they stake.
    ///
    /// Unlike [`Self::get_leader_aged_notes`], this does not expose the key
    /// ids, so it is the variant to use for external reporting (HTTP, FFI).
    pub async fn get_leader_aged_notes_info(
        &self,
        tip: Option<HeaderId>,
    ) -> Result<TipResponse<LeaderAgedNotesInfo>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();

        self.relay
            .send(WalletMsg::GetLeaderAgedNotesInfo { tip, resp_tx })
            .await?;

        Ok(rx.await??)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fmt::{self, Display, Formatter},
        thread,
    };

    use lb_core::mantle::{
        notes::NoteNullifier,
        ops::channel::ChannelKeyIndex,
        transactions::{GasPrices, tx_list::ops::OpsGasContext},
    };
    use overwatch::services::state::{NoOperator, NoState};

    use super::*;
    use crate::tests::GAS_PROFILE;

    struct DummyWallet;

    impl ServiceData for DummyWallet {
        type Settings = WalletServiceSettings;
        type State = NoState<Self::Settings>;
        type StateOperator = NoOperator<Self::State>;
        type Message = WalletMsg;
    }

    impl WalletServiceData for DummyWallet {
        type Kms = ();
        type Cryptarchia = ();
        type Tx = ();
    }

    #[derive(Debug)]
    struct TestRuntimeServiceId;

    impl AsServiceId<DummyWallet> for TestRuntimeServiceId {
        const SERVICE_ID: Self = Self;
    }

    impl Display for TestRuntimeServiceId {
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
            write!(f, "TestRuntimeServiceId")
        }
    }

    #[test]
    fn added_inputs_compare_note_sets_as_well_as_nullifiers() {
        use lb_core::mantle::{
            Op,
            notes::OutputCommitments,
            ops::{sdp::SDPWithdrawOp, transfer::TransferOp},
        };
        let nullifier = NoteNullifier(Fr::from(7u64));
        let before = MantleTxBuilder::new()
            .push_op(Op::SDPWithdraw(SDPWithdrawOp {
                service_note_nullifier: nullifier,
                ..SDPWithdrawOp::sample()
            }))
            .unwrap();
        let after = before
            .clone()
            .push_op(Op::Transfer(TransferOp::new(
                [nullifier].into(),
                OutputCommitments::default(),
                Fr::from(1u64),
                0,
            )))
            .unwrap();
        assert_eq!(
            added_nullifiers(&before, &after),
            vec![NoteSetNullifier::Ledger(nullifier)]
        );
    }

    #[tokio::test]
    async fn get_tx_context_round_trips_through_wallet_api() {
        let expected_block_id = HeaderId::from([7u8; 32]);
        let expected_channel_id = ChannelId::from([9u8; 32]);
        let expected_threshold: ChannelKeyIndex = 2;
        let expected_gas_prices = GasPrices::new(3, 7);

        let (msg_sender, mut msg_receiver) = mpsc::channel(1);
        tokio::spawn(async move {
            while let Some(msg) = msg_receiver.recv().await {
                if let WalletMsg::GetTxContext { block_id, resp_tx } = msg {
                    assert_eq!(block_id, Some(expected_block_id));
                    let context = OpsContext {
                        gas_context: OpsGasContext::new(
                            std::iter::once((expected_channel_id, expected_threshold)).collect(),
                            expected_gas_prices,
                            GAS_PROFILE,
                        ),
                    };
                    drop(resp_tx.send(Ok(context)));
                    break;
                }
            }
        });

        let api =
            WalletApi::<DummyWallet, TestRuntimeServiceId>::new(OutboundRelay::new(msg_sender));
        let context = api
            .get_tx_context(Some(expected_block_id))
            .await
            .expect("gas context should round-trip through the wallet API");

        assert_eq!(
            context
                .gas_context
                .configuration_threshold(&expected_channel_id),
            Some(expected_threshold)
        );
        assert_eq!(
            context
                .gas_context
                .configuration_threshold(&ChannelId::from([1u8; 32])),
            None
        );
    }

    #[tokio::test]
    async fn reservation_scope_batches_cleanup_and_survives_drop_outside_runtime() {
        let (msg_sender, mut msg_receiver) = mpsc::channel(1);
        let api =
            WalletApi::<DummyWallet, TestRuntimeServiceId>::new(OutboundRelay::new(msg_sender));
        let builder = MantleTxBuilder::new().with_reservation_id([7; 32]);
        let failed: Result<(), ()> = api
            .with_reservations(async |scope| {
                scope.track_builder(&builder);
                Err(())
            })
            .await;
        assert!(failed.is_err());
        let Some(WalletMsg::CleanupReservations {
            reservation_ids, ..
        }) = msg_receiver.recv().await
        else {
            panic!("expected a reservation release request");
        };
        assert_eq!(reservation_ids, vec![ReservationId::from_bytes([7; 32])]);

        let builder = MantleTxBuilder::new().with_reservation_id([6; 32]);
        let scope = ReservationScope {
            cleanup: api.cleanup_sender(),
            reservation_ids: builder.reservation_ids().collect(),
            retained: false,
        };
        thread::spawn(move || drop(scope)).join().unwrap();
        let Some(WalletMsg::CleanupReservations {
            reservation_ids, ..
        }) = msg_receiver.recv().await
        else {
            panic!("expected cleanup from outside the runtime");
        };
        assert_eq!(reservation_ids, vec![ReservationId::from_bytes([6; 32])]);

        let builder = MantleTxBuilder::new().with_reservation_id([8; 32]);
        api.with_reservations(async |scope| {
            scope.track_builder(&builder);
            Ok::<_, ()>(())
        })
        .await
        .unwrap();
        assert!(matches!(
            msg_receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn cancellation_of_scoped_operation_releases_tracked_reservations() {
        let (msg_sender, mut msg_receiver) = mpsc::channel(2);
        let api =
            WalletApi::<DummyWallet, TestRuntimeServiceId>::new(OutboundRelay::new(msg_sender));
        let builder = MantleTxBuilder::new().with_reservation_id([0x29; 32]);
        let (entered_tx, entered_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            api.with_reservations(async move |scope| {
                scope.track_builder(&builder);
                let _ = entered_tx.send(());
                std::future::pending::<Result<(), ()>>().await
            })
            .await
        });

        entered_rx.await.unwrap();
        task.abort();
        drop(task.await);

        let Some(WalletMsg::CleanupReservations {
            reservation_ids,
            cancelled_handoffs,
        }) = msg_receiver.recv().await
        else {
            panic!("cancelled operation must release its tracked claims");
        };
        assert_eq!(reservation_ids, vec![ReservationId::from_bytes([0x29; 32])]);
        assert_eq!(cancelled_handoffs.len(), 0);
    }

    #[tokio::test]
    async fn queued_cleanup_is_not_lost_under_wallet_relay_backpressure() {
        let (msg_sender, mut msg_receiver) = mpsc::channel(1);
        let api = WalletApi::<DummyWallet, TestRuntimeServiceId>::new(OutboundRelay::new(
            msg_sender.clone(),
        ));
        let (resp_tx, _resp_rx) = oneshot::channel();
        msg_sender
            .send(WalletMsg::GetKnownAddresses { resp_tx })
            .await
            .unwrap();
        let owner = ReservationId::from_bytes([0x44; 32]);
        let scope = ReservationScope {
            cleanup: api.cleanup_sender(),
            reservation_ids: vec![owner],
            retained: false,
        };
        drop(scope);

        assert!(matches!(
            msg_receiver.recv().await,
            Some(WalletMsg::GetKnownAddresses { .. })
        ));
        let Some(WalletMsg::CleanupReservations {
            reservation_ids, ..
        }) = msg_receiver.recv().await
        else {
            panic!("queued cleanup must be delivered after relay backpressure clears");
        };
        assert_eq!(reservation_ids, vec![owner]);
    }

    #[tokio::test]
    async fn release_reservations_batches_live_and_stale_capabilities() {
        let (msg_sender, mut msg_receiver) = mpsc::channel(1);
        let api =
            WalletApi::<DummyWallet, TestRuntimeServiceId>::new(OutboundRelay::new(msg_sender));
        let live = ReservationId::from_bytes([1; 32]);
        let stale = ReservationId::from_bytes([2; 32]);
        let release =
            tokio::spawn(async move { api.release_reservations(vec![live, stale]).await });
        let Some(WalletMsg::ReleaseReservation {
            reservation_ids,
            resp_tx,
        }) = msg_receiver.recv().await
        else {
            panic!("expected one batched release request");
        };
        assert_eq!(reservation_ids, vec![live, stale]);
        resp_tx.send(vec![true, false]).unwrap();
        assert_eq!(release.await.unwrap().unwrap(), vec![true, false]);
    }

    #[tokio::test]
    async fn cancellation_after_response_enqueue_notifies_wallet_cleanup() {
        let (msg_sender, mut msg_receiver) = mpsc::channel(4);
        let api =
            WalletApi::<DummyWallet, TestRuntimeServiceId>::new(OutboundRelay::new(msg_sender));
        let key = ZkPublicKey::new(Fr::from(1u64));
        let task = tokio::spawn(async move {
            api.fund_tx(None, MantleTxBuilder::new(), key, vec![key], None, None)
                .await
        });
        let Some(WalletMsg::FundTx {
            handoff,
            tx_builder,
            resp_tx,
            ..
        }) = msg_receiver.recv().await
        else {
            panic!("expected funding");
        };
        assert!(handoff.acquired());
        resp_tx
            .send(Ok(TipResponse {
                tip: HeaderId::from([0; 32]),
                response: tx_builder.with_reservation_id(handoff.owner),
            }))
            .unwrap();
        task.abort();
        drop(task.await);
        let Some(WalletMsg::CleanupReservations {
            cancelled_handoffs, ..
        }) = msg_receiver.recv().await
        else {
            panic!("expected cancellation cleanup");
        };
        assert_eq!(cancelled_handoffs, vec![handoff.owner]);
    }

    #[tokio::test]
    async fn cancelled_queued_signing_and_proving_handoffs_are_not_delivered() {
        use lb_core::{era::ForkDigest, mantle::transactions::OpProofs};

        for proving in [false, true] {
            for acquired in [false, true] {
                let (msg_sender, mut msg_receiver) = mpsc::channel(4);
                let api = WalletApi::<DummyWallet, TestRuntimeServiceId>::new(OutboundRelay::new(
                    msg_sender,
                ));
                let task = tokio::spawn(async move {
                    if proving {
                        drop(api.prove_funding(None, MantleTxBuilder::new()).await);
                    } else {
                        drop(api.sign_tx(None, MantleTxBuilder::new()).await);
                    }
                });
                let message = msg_receiver.recv().await.unwrap();
                let ops = MantleTxBuilder::new()
                    .build(ForkDigest::new([0x11; 32]))
                    .unwrap();
                let handoff = match message {
                    WalletMsg::SignTx {
                        handoff, resp_tx, ..
                    } => {
                        if acquired {
                            assert!(handoff.acquired());
                        }
                        let transaction = SignedOps::from_parts(ops, OpProofs::empty())
                            .unwrap()
                            .preverify()
                            .unwrap();
                        assert!(
                            resp_tx
                                .send(Ok(TipResponse {
                                    tip: HeaderId::from([0; 32]),
                                    response: SignedTransaction {
                                        transaction,
                                        reservation_id: acquired.then_some(handoff.owner)
                                    },
                                }))
                                .is_ok()
                        );
                        handoff
                    }
                    WalletMsg::ProveFunding {
                        handoff, resp_tx, ..
                    } => {
                        if acquired {
                            assert!(handoff.acquired());
                        }
                        assert!(
                            resp_tx
                                .send(Ok(TipResponse {
                                    tip: HeaderId::from([0; 32]),
                                    response: ProvenFunding {
                                        ops,
                                        proof: None,
                                        reservation_id: acquired.then_some(handoff.owner)
                                    },
                                }))
                                .is_ok()
                        );
                        handoff
                    }
                    _ => panic!("expected signing or proving"),
                };
                task.abort();
                drop(task.await);
                assert!(handoff.cancelled());
                let Some(WalletMsg::CleanupReservations {
                    cancelled_handoffs, ..
                }) = msg_receiver.recv().await
                else {
                    panic!("expected cancellation reconciliation for every queued response");
                };
                assert_eq!(cancelled_handoffs, vec![handoff.owner]);
                assert!(handoff.cancelled());
            }
        }
    }

    #[tokio::test]
    async fn cancellation_before_acquisition_cannot_claim_an_existing_reservation() {
        let (msg_sender, mut msg_receiver) = mpsc::channel(4);
        let api =
            WalletApi::<DummyWallet, TestRuntimeServiceId>::new(OutboundRelay::new(msg_sender));
        let key = ZkPublicKey::new(Fr::from(1u64));
        let task = tokio::spawn(async move {
            api.fund_tx(None, MantleTxBuilder::new(), key, vec![key], None, None)
                .await
        });
        let Some(WalletMsg::FundTx { handoff, .. }) = msg_receiver.recv().await else {
            panic!("expected funding");
        };
        task.abort();
        drop(task.await);
        assert!(!handoff.acquired());
        let Some(WalletMsg::CleanupReservations {
            cancelled_handoffs, ..
        }) = msg_receiver.recv().await
        else {
            panic!("expected cancellation notification before service dispatch");
        };
        assert_eq!(cancelled_handoffs, vec![handoff.owner]);
    }

    #[tokio::test]
    async fn cancelling_transfer_during_signing_releases_the_funded_claim() {
        use std::time::Duration;

        use tokio::time::timeout;

        let (msg_sender, mut msg_receiver) = mpsc::channel(8);
        let api =
            WalletApi::<DummyWallet, TestRuntimeServiceId>::new(OutboundRelay::new(msg_sender));
        let key = ZkPublicKey::new(Fr::from(1u64));
        let task =
            tokio::spawn(async move { api.transfer_funds(None, key, vec![key], key, 1).await });
        let Some(WalletMsg::GetKnownAddresses { resp_tx }) = msg_receiver.recv().await else {
            panic!("expected addresses")
        };
        resp_tx.send(Ok(Vec::new())).unwrap();
        let Some(WalletMsg::FundTx {
            tx_builder,
            resp_tx,
            ..
        }) = msg_receiver.recv().await
        else {
            panic!("expected funding")
        };
        resp_tx
            .send(Ok(TipResponse {
                tip: HeaderId::from([0; 32]),
                response: tx_builder.with_reservation_id([9; 32]),
            }))
            .unwrap();
        let Some(WalletMsg::SignTx {
            handoff: sign_handoff,
            resp_tx: pending_signing,
            ..
        }) = msg_receiver.recv().await
        else {
            panic!("expected signing")
        };
        task.abort();
        drop(task.await);
        let mut released_funded = false;
        let mut cancelled_sign = false;
        while !released_funded || !cancelled_sign {
            let Some(WalletMsg::CleanupReservations {
                reservation_ids,
                cancelled_handoffs,
            }) = timeout(Duration::from_secs(5), msg_receiver.recv())
                .await
                .unwrap()
            else {
                panic!("expected batched cancellation cleanup")
            };
            released_funded |= reservation_ids.contains(&ReservationId::from_bytes([9; 32]));
            cancelled_sign |= cancelled_handoffs.contains(&sign_handoff.owner);
        }
        drop(pending_signing);
    }

    #[tokio::test]
    async fn transfer_funds_is_funded_with_the_configured_fee_margin() {
        let (msg_sender, mut msg_receiver) = mpsc::channel(1);
        let margin = tokio::spawn(async move {
            while let Some(msg) = msg_receiver.recv().await {
                match msg {
                    WalletMsg::GetKnownAddresses { resp_tx } => drop(resp_tx.send(Ok(Vec::new()))),
                    WalletMsg::FundTx {
                        priority_fee_percent,
                        ..
                    } => return priority_fee_percent,
                    _ => {}
                }
            }
            panic!("the transfer should be funded");
        });

        let api =
            WalletApi::<DummyWallet, TestRuntimeServiceId>::new(OutboundRelay::new(msg_sender));
        let key = ZkPublicKey::new(Fr::from(1u64));
        // The funding request is answered by no one, so the transfer fails.
        drop(api.transfer_funds(None, key, vec![key], key, 1).await);

        assert_eq!(margin.await.unwrap(), None);
    }
}
