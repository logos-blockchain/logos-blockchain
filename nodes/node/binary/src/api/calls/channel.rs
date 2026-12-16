use lb_api_common::bodies::channel::{
    ChannelDepositRequestBody, ChannelPrepareDepositResponseBody, ChannelStepRequestBody,
    ChannelStepResponseBody, ChannelWithdrawRequestBody, ChannelWithdrawResponseBody,
};
use lb_core::{
    header::HeaderId,
    mantle::{
        Note, Op, Value,
        channel::ChannelState,
        gas::GasCost,
        notes::NonceRandomness,
        ops::channel::{
            ChannelId,
            deposit::{DepositOp, Metadata},
        },
        traits::Hashable as _,
        transactions::{MantleTxBuilder, builder::ZkTransferOpening},
    },
};
use lb_groth16::{AdditiveGroup as _, Fr, fr_from_mod_bytes};
use lb_key_management_system_service::keys::ZkPublicKey;
use lb_wallet::KnownNote;
use lb_wallet_service::{
    ChannelStepRequest, TipResponse,
    api::{WalletApi, added_nullifiers},
};

use super::{
    Error, Handle,
    cryptarchia::ledger_state,
    mempool,
    wallet::{check_funded_tx_fee, wallet_api},
};
use crate::{
    RuntimeServiceId, ValidatedTx, WalletService, generic_services::sdp::wallet::split_root,
};

async fn find_state(handle: &Handle, id: ChannelId) -> Result<Option<ChannelState>, Error> {
    Ok(ledger_state(handle)
        .await?
        .mantle_ledger()
        .channels()
        .channel_state(&id)
        .cloned())
}

pub async fn state(handle: &Handle, id: ChannelId) -> Result<ChannelState, Error> {
    find_state(handle, id)
        .await?
        .ok_or_else(|| Error::NotFound("Channel not found".into()))
}

/// Builds a channel step and proves it.
pub async fn step(
    handle: &Handle,
    request: ChannelStepRequestBody,
) -> Result<ChannelStepResponseBody, Error> {
    // A step spends at least one note, so it has to move some value.
    if request.payments.iter().all(|payment| payment.value == 0) {
        return Err(Error::InvalidInput("A channel step must pay a note".into()));
    }
    let step = ChannelStepRequest {
        channel_id: request.channel_id,
        appended: request.appended,
        payments: request
            .payments
            .into_iter()
            .map(|payment| (payment.public_key, payment.value))
            .collect(),
        inscription: request.inscription,
        change_pk: request.change_public_key,
        holder_pks: request.holder_public_keys,
    };
    let TipResponse { tip, response } = wallet_api(handle)
        .await?
        .prove_channel_step(request.tip, step)
        .await?;
    Ok(ChannelStepResponseBody {
        tip,
        step: response.step,
        proof: response.proof,
        outputs: response.outputs,
    })
}

/// How a deposit is funded from this node's wallet.
pub struct DepositFunding {
    pub tip: Option<HeaderId>,
    pub change_public_key: ZkPublicKey,
    /// The first key owns the note the deposit spends.
    pub funding_public_keys: Vec<ZkPublicKey>,
    /// `None` funds the fee without a cap.
    pub max_tx_fee: Option<GasCost>,
}

/// Builds and signs a transaction that spends a note of exactly `amount` in
/// the op `spend` makes, without submitting it.
///
/// The wallet splits the note off the funding notes, `spend` builds the op
/// from the root the split proves against and the split note, then the wallet
/// funds the fee and signs. The notes a failing request reserved are released.
pub(super) async fn prepare_exact_spend<Spent>(
    handle: &Handle,
    funding: DepositFunding,
    amount: Value,
    spend: impl AsyncFnOnce(
        &WalletApi<WalletService, RuntimeServiceId>,
        Fr,
        KnownNote,
    ) -> Result<(Spent, Op, ZkTransferOpening), Error>,
) -> Result<(Spent, ValidatedTx), Error> {
    let wallet = wallet_api(handle).await?;

    let owner = *funding
        .funding_public_keys
        .first()
        .ok_or_else(|| Error::InvalidInput("no funding public key".into()))?;
    let TipResponse {
        tip: split_tip,
        response: (split_builder, exact),
    } = wallet
        .prepare_exact_note(
            funding.tip,
            MantleTxBuilder::new(),
            amount,
            owner,
            funding.funding_public_keys.clone(),
        )
        .await?;
    // The wallet holds the notes of the split until the transaction spends
    // them, so a request that fails before funding releases them.
    let spent = async {
        let commitment_merkle_root = split_root(&split_builder).map_err(Error::Internal)?;
        let (spent, op, opening) = spend(&wallet, commitment_merkle_root, exact).await?;
        let tx_builder = split_builder
            .clone()
            .push_op_with_opening(op, opening)
            .map_err(|error| Error::InvalidInput(error.to_string()))?;
        Ok::<_, Error>((spent, tx_builder))
    }
    .await;
    let (spent, tx_builder) = match spent {
        Ok(spent) => spent,
        Err(error) => {
            let split_notes = split_builder.nullifiers_consumed().collect();
            wallet.release_pending_notes(split_notes).await;
            return Err(error);
        }
    };
    // A funding that fails releases the notes of `tx_builder` in the wallet.
    let TipResponse {
        tip,
        response: funded_tx_builder,
    } = wallet
        .fund_tx(
            // The split names the spend root of this tip.
            Some(split_tip),
            tx_builder.clone(),
            funding.change_public_key,
            funding.funding_public_keys,
            None,
            funding.max_tx_fee,
        )
        .await?;

    if let Some(max_tx_fee) = funding.max_tx_fee {
        let reserved = added_nullifiers(&tx_builder, &funded_tx_builder)
            .into_iter()
            .chain(split_builder.nullifiers_consumed())
            .collect();
        check_funded_tx_fee(&wallet, &funded_tx_builder, max_tx_fee, reserved).await?;
    }

    let transaction = wallet.sign_tx(Some(tip), funded_tx_builder).await?.response;
    Ok((spent, transaction))
}

/// A deposit of `amount` into a channel, paid to a fresh note of
/// `holder_public_key`.
pub struct Deposit {
    pub channel_id: ChannelId,
    pub amount: Value,
    pub holder_public_key: ZkPublicKey,
    pub metadata: Metadata,
    pub funding: DepositFunding,
}

impl From<ChannelDepositRequestBody> for Deposit {
    fn from(request: ChannelDepositRequestBody) -> Self {
        Self {
            channel_id: request.channel_id,
            amount: request.amount,
            holder_public_key: request.holder_public_key,
            metadata: request.metadata,
            funding: DepositFunding {
                tip: request.tip,
                change_public_key: request.change_public_key,
                funding_public_keys: request.funding_public_keys,
                max_tx_fee: Some(request.max_tx_fee),
            },
        }
    }
}

/// Builds and signs a deposit without submitting it. The caller saves the
/// holder note before publishing the transaction.
pub async fn prepare_deposit(
    handle: &Handle,
    request: Deposit,
) -> Result<ChannelPrepareDepositResponseBody<ValidatedTx>, Error> {
    let Deposit {
        channel_id,
        amount,
        holder_public_key,
        metadata,
        funding,
    } = request;
    let (holder_note, transaction) = prepare_exact_spend(
        handle,
        funding,
        amount,
        async |wallet, commitment_merkle_root, exact| {
            // The holder note takes the nonce the ZkTransfer derives.
            let opening = ZkTransferOpening::new(
                vec![exact.note],
                vec![Note::new(amount, Fr::ZERO, holder_public_key)],
                &[exact.nullifier],
                NonceRandomness(fr_from_mod_bytes(&rand::random::<[u8; 32]>())),
            );
            let holder_note = opening.outputs[0];
            // The wallet adopts the holder note when it owns the holder key.
            if wallet
                .get_known_addresses()
                .await?
                .contains(&holder_public_key)
                && let Ok(note_set) = ledger_state(handle)
                    .await?
                    .mantle_ledger()
                    .channels()
                    .note_set_index(channel_id)
            {
                wallet.import_note(holder_note, note_set).await?;
            }
            let deposit = DepositOp {
                channel_id,
                inputs: [exact.nullifier].into(),
                commitment_merkle_root,
                outputs: [holder_note.commitment()].into(),
                excess_value: 0,
                metadata,
            };
            Ok((holder_note, Op::ChannelDeposit(deposit), opening))
        },
    )
    .await?;
    Ok(ChannelPrepareDepositResponseBody {
        hash: transaction.hash(),
        transaction,
        holder_note,
    })
}

/// Funds, signs and submits the withdrawal of `request.notes` from a channel.
pub async fn withdraw(
    handle: &Handle,
    request: ChannelWithdrawRequestBody,
) -> Result<ChannelWithdrawResponseBody, Error> {
    let wallet = wallet_api(handle).await?;

    let TipResponse {
        tip: spend_tip,
        response: withdrawal,
    } = wallet
        .channel_withdrawal(request.tip, request.channel_id, request.notes)
        .await?;
    let outputs = withdrawal.opening.outputs.clone();
    let tx_builder = MantleTxBuilder::new()
        .push_op_with_opening(Op::ChannelWithdraw(withdrawal.op), withdrawal.opening)
        .map_err(|error| Error::InvalidInput(error.to_string()))?;
    // The withdrawal names the channel root of this tip. A funding that fails
    // releases the notes of `tx_builder` in the wallet.
    let TipResponse {
        tip,
        response: funded_tx_builder,
    } = wallet
        .fund_tx(
            Some(spend_tip),
            tx_builder.clone(),
            request.change_public_key,
            request.funding_public_keys,
            None,
            Some(request.max_tx_fee),
        )
        .await?;
    let reserved = added_nullifiers(&tx_builder, &funded_tx_builder);
    check_funded_tx_fee(&wallet, &funded_tx_builder, request.max_tx_fee, reserved).await?;

    let signed_tx = wallet.sign_tx(Some(tip), funded_tx_builder).await?.response;
    let hash = signed_tx.hash();
    mempool::add_tx(handle, signed_tx).await?;

    Ok(ChannelWithdrawResponseBody { hash, outputs })
}
