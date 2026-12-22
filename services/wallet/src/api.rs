use std::collections::HashSet;

use lb_chain_service::Epoch;
use lb_core::{
    header::HeaderId,
    mantle::{
        Note, Op, OpProof, SignedOps, Value,
        gas::GasCost,
        ledger::verification_mode::StandardMode,
        note_set::NoteSetIndex,
        notes::{NoteCommitment, NoteNullifier},
        ops::{
            channel::{ChannelId, inscribe::Inscription},
            inscribe::InscribeOp,
        },
        transactions::{
            MantleTxBuilder, Ops, TxBuilderError, hash::TxHash, states::Preverified,
            tx_list::ops::OpsContext,
        },
    },
};
use lb_groth16::Fr;
use lb_key_management_system_service::keys::{Ed25519Key, ZkPublicKey, secured_key::SecuredKey};
use lb_note_encryption::{DeliveryMessage, delivery_inscription};
use lb_utils::bounded::BoundedError;
use lb_wallet::{KnownNote, OwnedNote, WalletBalance, address::Address, delivery::deliver};
use overwatch::{
    overwatch::OverwatchHandle,
    services::{
        AsServiceId, ServiceData,
        relay::{OutboundRelay, OutboundRelayError},
    },
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use tokio::sync::oneshot::{self, error::RecvError};

use crate::{
    AgedNote, ChannelStep, ChannelStepRequest, ChannelWithdrawal, LeaderAgedNotesInfo, TipResponse,
    WalletMsg, WalletServiceError, WalletServiceSettings,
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

/// A signed transfer to an address, with what the sender keeps and hands over
/// for the note it creates.
pub struct TransferTo {
    pub transaction: SignedOps<Preverified, StandardMode>,
    /// The note the transfer creates. The sender keeps it, to deliver it
    /// again if the recipient asks.
    pub note: Note,
    /// The delivery message of the note, when the address holds the
    /// encryption key of its recipient.
    pub delivery: Option<DeliveryMessage>,
}

/// A note delivered again to its recipient.
pub struct Redelivery {
    pub note: Note,
    /// A new delivery message of the note, when the address holds the
    /// encryption key of its recipient.
    pub delivery: Option<DeliveryMessage>,
}

// The delivery message of `note` for `recipient`, when its address holds an
// encryption key.
fn delivery_of(note: &Note, recipient: &Address) -> Option<DeliveryMessage> {
    recipient
        .encryption_key
        .as_ref()
        .map(|encryption_key| deliver(note, encryption_key, &mut UnwrapErr(SysRng)))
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
    _id: std::marker::PhantomData<RuntimeServiceId>,
}

impl<Wallet, RuntimeServiceId> Clone for WalletApi<Wallet, RuntimeServiceId>
where
    Wallet: WalletServiceData,
{
    fn clone(&self) -> Self {
        Self {
            relay: self.relay.clone(),
            _id: std::marker::PhantomData,
        }
    }
}

/// The notes `after` spends that `before`, the builder it was built from, does
/// not: the inputs a split or a funding added.
#[must_use]
pub fn added_nullifiers(before: &MantleTxBuilder, after: &MantleTxBuilder) -> Vec<NoteNullifier> {
    let before = before.nullifiers_consumed().collect::<HashSet<_>>();
    after
        .nullifiers_consumed()
        .filter(|nullifier| !before.contains(nullifier))
        .collect()
}

impl<Wallet, RuntimeServiceId> WalletApi<Wallet, RuntimeServiceId>
where
    Wallet: WalletServiceData,
    RuntimeServiceId: AsServiceId<Wallet> + std::fmt::Debug + std::fmt::Display + Sync,
{
    #[must_use]
    pub const fn new(relay: OutboundRelay<Wallet::Message>) -> Self {
        Self {
            relay,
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

        self.relay
            .send(WalletMsg::FundTx {
                tip,
                tx_builder,
                change_pk,
                funding_pks,
                priority_fee_percent,
                max_tx_fee,
                resp_tx,
            })
            .await?;

        Ok(rx.await??)
    }

    /// The built Operations and the proof of their funding Transfer, `None`
    /// when the builder does not fund them.
    pub async fn prove_funding(
        &self,
        tip: Option<HeaderId>,
        tx_builder: MantleTxBuilder,
    ) -> Result<TipResponse<(Ops, Option<OpProof>)>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();

        self.relay
            .send(WalletMsg::ProveFunding {
                tip,
                tx_builder,
                resp_tx,
            })
            .await?;

        Ok(rx.await??)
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

        self.relay
            .send(WalletMsg::PrepareExactNote {
                tip,
                tx_builder,
                value,
                owner,
                funding_pks,
                resp_tx,
            })
            .await?;

        Ok(rx.await??)
    }

    pub async fn owned_note(
        &self,
        tip: Option<HeaderId>,
        commitment: NoteCommitment,
    ) -> Result<TipResponse<Option<OwnedNote>>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();

        self.relay
            .send(WalletMsg::OwnedNote {
                tip,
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

    /// The address a sender pays `public_key` at, a key of this wallet.
    pub async fn address(&self, public_key: ZkPublicKey) -> Result<Address, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        self.relay
            .send(WalletMsg::GetAddress {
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
        self.relay
            .send(WalletMsg::ProveChannelStep {
                tip,
                request,
                resp_tx,
            })
            .await?;
        Ok(rx.await??)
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
        self.relay
            .send(WalletMsg::ChannelWithdrawal {
                tip,
                channel_id,
                notes,
                resp_tx,
            })
            .await?;
        Ok(rx.await??)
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
    /// that they fund the next request. A caller only releases the notes
    /// its own request reserved, since a reservation is keyed by the note
    /// alone. If the release does not reach the wallet, the notes stay
    /// reserved until their reservation expires.
    pub async fn release_pending_notes(&self, nullifiers: Vec<NoteNullifier>) {
        if let Err(err) = self
            .relay
            .send(WalletMsg::ReleasePendingNotes { nullifiers })
            .await
        {
            tracing::warn!(
                target: crate::LOG_TARGET,
                ?err,
                "Failed to release the pending notes of a transaction"
            );
        }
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
    ) -> Result<TipResponse<(SignedOps<Preverified, StandardMode>, Note)>, WalletApiError> {
        let note = Note::new(amount, crate::random_nonce(), recipient_pk);
        let TipResponse { tip, response } = self
            .transfer_note(tip, change_pk, funding_pks, note, None)
            .await?;
        Ok(TipResponse {
            tip,
            response: (response, note),
        })
    }

    // The signed transfer creating `note` in the ledger note set. It commits
    // to `delivery`, the delivery message of the note, in an inscribe.
    async fn transfer_note(
        &self,
        tip: Option<HeaderId>,
        change_pk: ZkPublicKey,
        funding_pks: Vec<ZkPublicKey>,
        note: Note,
        delivery: Option<&DeliveryMessage>,
    ) -> Result<TipResponse<SignedOps<Preverified, StandardMode>>, WalletApiError> {
        if self.get_known_addresses().await?.contains(&note.public_key) {
            self.import_note(note, NoteSetIndex::Ledger).await?;
        }
        let mantle_tx_builder = match delivery {
            Some(delivery) => MantleTxBuilder::new().push_op(Op::Inscribe(InscribeOp {
                inscription: Inscription::try_new(
                    delivery_inscription(core::slice::from_ref(delivery)).to_vec(),
                    u32::MAX,
                )?,
            }))?,
            None => MantleTxBuilder::new(),
        }
        .add_ledger_output(note)?;
        let funded_tx_builder = self
            .fund_tx(tip, mantle_tx_builder, change_pk, funding_pks, None, None)
            .await?;
        self.sign_tx(Some(funded_tx_builder.tip), funded_tx_builder.response)
            .await
    }

    /// The signed transfer of `amount` to `recipient`, and the delivery
    /// message of the note it creates, for the sender to hand over or
    /// publish. There is none when the address holds no encryption key: the
    /// sender then gives the recipient the note by other means.
    ///
    /// The transfer commits to the delivery message in an inscribe, so that
    /// whoever carries the message can check it against the transaction.
    ///
    /// The note takes the public key of the recipient as staking key, unless
    /// the recipient named another to the sender, given as `staking_key`. The
    /// wallet keeps the note, so that [`Self::redeliver`] delivers it again.
    pub async fn transfer_funds_to(
        &self,
        tip: Option<HeaderId>,
        change_pk: ZkPublicKey,
        funding_pks: Vec<ZkPublicKey>,
        recipient: &Address,
        staking_key: Option<ZkPublicKey>,
        amount: Value,
    ) -> Result<TipResponse<TransferTo>, WalletApiError> {
        let note = Note {
            stake_public_key: staking_key.unwrap_or(recipient.public_key),
            ..Note::new(amount, crate::random_nonce(), recipient.public_key)
        };
        let delivery = delivery_of(&note, recipient);
        let TipResponse {
            tip,
            response: transaction,
        } = self
            .transfer_note(tip, change_pk, funding_pks, note, delivery.as_ref())
            .await?;
        self.record_sent_note(note).await?;
        Ok(TipResponse {
            tip,
            response: TransferTo {
                transaction,
                note,
                delivery,
            },
        })
    }

    // Keeps `note`, which the wallet created for someone else.
    async fn record_sent_note(&self, note: Note) -> Result<(), WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        self.relay
            .send(WalletMsg::RecordSentNote { note, resp_tx })
            .await?;
        Ok(rx.await??)
    }

    /// Delivers again the note of `commitment`, which the wallet created for
    /// `recipient`: a delivery was lost, or wrongly encrypted. The message is
    /// a new encryption of the same note. `None` when the wallet holds no
    /// such note, or holds it for another public key.
    pub async fn redeliver(
        &self,
        commitment: NoteCommitment,
        recipient: &Address,
    ) -> Result<Option<Redelivery>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        self.relay
            .send(WalletMsg::SentNote {
                commitment,
                resp_tx,
            })
            .await?;
        Ok(rx
            .await??
            .filter(|note| note.public_key == recipient.public_key)
            .map(|note| Redelivery {
                note,
                delivery: delivery_of(&note, recipient),
            }))
    }

    /// Rebuilds the wallet over the whole chain, with the notes it knows and
    /// the delivery messages it keeps: it finds the notes it learnt after
    /// their block left the states the wallet holds.
    pub async fn rescan(&self) -> Result<(), WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        self.relay.send(WalletMsg::Rescan { resp_tx }).await?;
        Ok(rx.await??)
    }

    /// Names a staking key the wallet asked a sender to use in place of its
    /// public key, so that the wallet owns the notes delivered under it.
    pub async fn name_staking_key(&self, staking_key: ZkPublicKey) -> Result<(), WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        self.relay
            .send(WalletMsg::NameStakingKey {
                staking_key,
                resp_tx,
            })
            .await?;
        Ok(rx.await??)
    }

    /// Hands the wallet the delivery messages of notes paid to it, and tells
    /// how many it keeps. The wallet opens a message when a block appends its
    /// commitment.
    pub async fn import_delivery_messages(
        &self,
        messages: Vec<DeliveryMessage>,
    ) -> Result<usize, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();
        self.relay
            .send(WalletMsg::ImportDeliveryMessages { messages, resp_tx })
            .await?;
        Ok(rx.await?)
    }

    pub async fn sign_tx(
        &self,
        tip: Option<HeaderId>,
        tx_builder: MantleTxBuilder,
    ) -> Result<TipResponse<SignedOps<Preverified, StandardMode>>, WalletApiError> {
        let (resp_tx, rx) = oneshot::channel();

        self.relay
            .send(WalletMsg::SignTx {
                tip,
                tx_builder,
                resp_tx,
            })
            .await?;

        Ok(rx.await??)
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
    use std::fmt::{self, Display, Formatter};

    use lb_core::mantle::{
        ops::channel::ChannelKeyIndex,
        transactions::{GasPrices, tx_list::ops::OpsGasContext},
    };
    use overwatch::services::state::{NoOperator, NoState};
    use tokio::sync::mpsc;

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
