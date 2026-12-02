use lb_core::{
    header::HeaderId,
    mantle::{
        Note, SignedOps, Value,
        gas::GasCost,
        ledger::verification_mode::StandardMode,
        notes::NoteCommitment,
        ops::{
            ZkTransferProof,
            channel::{
                ChannelId,
                deposit::Metadata,
                inscribe::{Inscription, Step, serde_inscription},
            },
        },
        transactions::{ReservationId, hash::TxHash, states::Unverified},
    },
};
use lb_key_management_system_keys::keys::ZkPublicKey;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub struct ChannelDepositRequestBody {
    pub tip: Option<HeaderId>,
    pub channel_id: ChannelId,
    pub amount: Value,
    /// The key the deposited note is paid to in the channel.
    pub holder_public_key: ZkPublicKey,
    pub metadata: Metadata,
    /// A wallet-owned key included in `funding_public_keys`.
    pub change_public_key: ZkPublicKey,
    pub funding_public_keys: Vec<ZkPublicKey>,
    pub max_tx_fee: GasCost,
}

/// A signed channel deposit that has not been submitted.
///
/// Persist this whole response before publishing `transaction` through
/// `/mempool/add/tx`. If submission needs retrying, submit the same saved
/// transaction again.
/// Release capabilities only when permanently abandoning an unsubmitted
/// transaction. Retain them after successful or uncertain submission.
/// Server-side response construction does not guarantee client receipt;
/// reservations expire after LIB progress, by default 10 immutable blocks.
#[derive(Serialize, Deserialize)]
pub struct ChannelPrepareDepositResponseBody<Tx = SignedOps<Unverified, StandardMode>> {
    pub hash: TxHash,
    pub transaction: Tx,
    /// Wallet-local capabilities for abandoning this prepared deposit's
    /// reservations. Use them only with the wallet that prepared the deposit.
    #[serde(default)]
    pub reservation_ids: Vec<ReservationId>,
    /// The note paid to the holder in the channel. A holder whose wallet is not
    /// this node's imports it to withdraw it.
    pub holder_note: Note,
}

/// A withdrawal of channel notes this node's wallet holds. Each is released
/// as a ledger note of the same value and key once the withdrawal is due.
#[derive(Serialize, Deserialize)]
pub struct ChannelWithdrawRequestBody {
    pub tip: Option<HeaderId>,
    pub channel_id: ChannelId,
    /// The channel notes to withdraw.
    pub notes: Vec<NoteCommitment>,
    /// A wallet-owned key included in `funding_public_keys`.
    pub change_public_key: ZkPublicKey,
    pub funding_public_keys: Vec<ZkPublicKey>,
    pub max_tx_fee: GasCost,
}

#[derive(Serialize, Deserialize)]
pub struct ChannelWithdrawResponseBody {
    pub hash: TxHash,
    /// The ledger notes the withdrawal releases, in the order of `notes`.
    pub outputs: Vec<Note>,
}

/// A step built from the notes this node's wallet holds in the channel.
#[derive(Serialize, Deserialize)]
pub struct ChannelStepRequestBody {
    pub tip: Option<HeaderId>,
    pub channel_id: ChannelId,
    /// The commitments the channel's buffer holds when the mini-block of the
    /// step starts, in order: the outputs of the earlier channel operations
    /// of the transaction and of the earlier mini-blocks of the inscription,
    /// as the sequencer fixed them. The step is proven at that position and
    /// may spend the ones the wallet knows the opening of. Leave it empty for
    /// a mini-block that starts on an empty buffer.
    #[serde(default)]
    pub appended: Vec<NoteCommitment>,
    /// The channel notes the step creates.
    pub payments: Vec<ChannelPayment>,
    #[serde(with = "serde_inscription")]
    pub inscription: Inscription,
    pub change_public_key: ZkPublicKey,
    pub holder_public_keys: Vec<ZkPublicKey>,
}

#[derive(Serialize, Deserialize)]
pub struct ChannelPayment {
    pub public_key: ZkPublicKey,
    pub value: Value,
}

/// The step and its proof, for the sequencer of the channel to inscribe in
/// a mini-block that starts behind the `appended` commitments of the request.
#[derive(Serialize, Deserialize)]
pub struct ChannelStepResponseBody {
    pub tip: HeaderId,
    pub step: Step,
    pub proof: ZkTransferProof,
    /// A wallet-local capability. Attach it only when the builder will be
    /// funded, signed, or proven by the wallet that issued it. A sequencer
    /// using another wallet includes the step without this capability; the
    /// issuing wallet continues to manage its own reservation.
    /// Release it only on permanent abandonment. Successful response
    /// construction does not guarantee client receipt. LIB-based expiry is
    /// the fallback.
    pub reservation_id: ReservationId,
    /// The openings of the notes the step creates, the change last. A payee
    /// whose wallet is not this node's imports its note to spend it.
    pub outputs: Vec<Note>,
}
