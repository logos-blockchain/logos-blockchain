use lb_api_common::bodies::wallet::{
    aged_notes::{LeaderAgedNoteResponseBody, LeaderAgedNotesResponseBody},
    balance::WalletBalanceResponseBody,
    delivery::{
        WalletAddressResponseBody, WalletImportDeliveryMessagesRequestBody,
        WalletImportDeliveryMessagesResponseBody, WalletRedeliverRequestBody,
        WalletRedeliverResponseBody, WalletTransferFundsToAddressRequestBody,
        WalletTransferFundsToAddressResponseBody,
    },
    fund::{WalletFundRequestBody, WalletFundResponseBody},
    sign::{WalletSignTxEd25519RequestBody, WalletSignTxEd25519ResponseBody},
    transfer_funds::{WalletPrepareTransferResponseBody, WalletTransferFundsRequestBody},
};
use lb_core::{
    header::HeaderId,
    mantle::{
        Note, gas::GasCost, note_set::NoteSetIndex, notes::NoteNullifier, traits::Hashable as _,
        transactions::MantleTxBuilder,
    },
};
use lb_key_management_system_service::keys::ZkPublicKey;
use lb_note_encryption::DeliveryMessage;
use lb_wallet::address::{Address, Network};
use lb_wallet_service::{
    TipResponse,
    api::{TransferTo, WalletApi, WalletApiError, added_nullifiers},
};

use super::{Error, Handle, mempool};
use crate::{RuntimeServiceId, ValidatedTx, WalletService};

// The network the addresses of this node are for. Nothing names the
// network of a node yet, and none of them is mainnet.
const ADDRESS_NETWORK: Network = Network::Other;

impl From<WalletApiError> for Error {
    fn from(error: WalletApiError) -> Self {
        match error {
            WalletApiError::RelaySend(_) | WalletApiError::RelayRecv(_) => {
                Self::unavailable(error.to_string())
            }
            _ => Self::internal(error.to_string()),
        }
    }
}

pub(super) async fn wallet_api(
    handle: &Handle,
) -> Result<WalletApi<WalletService, RuntimeServiceId>, Error> {
    Ok(WalletApi::new(handle.relay::<WalletService>().await?))
}

pub(super) fn check_max_tx_fee(tx_fee: GasCost, max_tx_fee: GasCost) -> Result<(), Error> {
    if tx_fee > max_tx_fee {
        return Err(Error::internal(format!(
            "tx_fee({tx_fee}) exceeds max_tx_fee({max_tx_fee})"
        )));
    }
    Ok(())
}

/// Rejects a funded transaction whose fee exceeds `max_tx_fee`, releasing
/// `reserved`, the notes this request reserved for it. A funding capped at
/// `max_tx_fee` exceeds it only when its mandatory fee does.
pub(super) async fn check_funded_tx_fee(
    wallet: &WalletApi<WalletService, RuntimeServiceId>,
    funded: &MantleTxBuilder,
    max_tx_fee: GasCost,
    reserved: Vec<NoteNullifier>,
) -> Result<(), Error> {
    let checked = funded
        .tx_fee()
        .map_err(Error::internal)
        .and_then(|tx_fee| check_max_tx_fee(tx_fee, max_tx_fee));
    if checked.is_err() {
        wallet.release_pending_notes(reserved).await;
    }
    checked
}

pub async fn known_addresses(handle: &Handle) -> Result<Vec<ZkPublicKey>, Error> {
    Ok(wallet_api(handle).await?.get_known_addresses().await?)
}

pub async fn balance(
    handle: &Handle,
    tip: Option<HeaderId>,
    address: ZkPublicKey,
) -> Result<WalletBalanceResponseBody, Error> {
    let TipResponse { tip, response } = wallet_api(handle).await?.get_balance(tip, address).await?;
    let balance = response.ok_or_else(|| {
        Error::NotFound("The requested address could not be found in the wallet".into())
    })?;
    Ok(WalletBalanceResponseBody {
        tip,
        balance: balance.balance,
        notes: balance.notes,
        pending_notes: balance.pending,
        address,
    })
}

pub async fn leader_aged_notes(
    handle: &Handle,
    tip: Option<HeaderId>,
) -> Result<LeaderAgedNotesResponseBody, Error> {
    let TipResponse { tip, response } = wallet_api(handle)
        .await?
        .get_leader_aged_notes_info(tip)
        .await?;
    Ok(LeaderAgedNotesResponseBody {
        tip,
        count: response.count(),
        total_value: response.total_value,
        notes: response
            .notes
            .into_iter()
            .map(|note| LeaderAgedNoteResponseBody {
                commitment: note.commitment,
                note_set: note.note_set,
                value: note.value,
                public_key: note.public_key,
            })
            .collect(),
    })
}

/// Builds and signs a transfer without submitting it. The caller saves the
/// recipient note before publishing the transaction.
pub async fn prepare_transfer(
    handle: &Handle,
    request: WalletTransferFundsRequestBody,
) -> Result<WalletPrepareTransferResponseBody<ValidatedTx>, Error> {
    let (transaction, recipient_note) = wallet_api(handle)
        .await?
        .transfer_funds(
            request.tip,
            request.change_public_key,
            request.funding_public_keys,
            request.recipient_public_key,
            request.amount,
        )
        .await?
        .response;
    Ok(WalletPrepareTransferResponseBody {
        hash: transaction.hash(),
        transaction,
        recipient_note,
    })
}

pub async fn sign_tx_ed25519(
    handle: &Handle,
    request: WalletSignTxEd25519RequestBody,
) -> Result<WalletSignTxEd25519ResponseBody, Error> {
    let sig = wallet_api(handle)
        .await?
        .sign_tx_with_ed25519(request.tx_hash, request.pk)
        .await?;
    Ok(WalletSignTxEd25519ResponseBody { sig })
}

/// Funds the transaction in `request` and proves the fee transfer it adds,
/// leaving every other op for the caller to sign.
pub async fn fund(
    handle: &Handle,
    request: WalletFundRequestBody,
) -> Result<WalletFundResponseBody, Error> {
    let wallet = wallet_api(handle).await?;
    let TipResponse {
        tip,
        response: funded_tx_builder,
    } = wallet
        .fund_tx(
            request.tip,
            request.tx_builder.clone(),
            request.change_public_key,
            request.funding_public_keys,
            Some(request.priority_fee_percent),
            Some(request.max_tx_fee),
        )
        .await?;

    // The inputs of the caller's own ops may be reserved by another request,
    // so only the notes the funding added are released.
    let reserved = added_nullifiers(&request.tx_builder, &funded_tx_builder);
    check_funded_tx_fee(&wallet, &funded_tx_builder, request.max_tx_fee, reserved).await?;

    let (funded_tx, transfer_proof) = wallet
        .prove_funding(Some(tip), funded_tx_builder)
        .await?
        .response;

    Ok(WalletFundResponseBody {
        tip,
        funded_tx,
        transfer_proof,
    })
}

/// Registers `note` in `note_set`; the wallet adopts it once its commitment
/// is appended.
pub async fn import_note(handle: &Handle, note: Note, note_set: NoteSetIndex) -> Result<(), Error> {
    wallet_api(handle)
        .await?
        .import_note(note, note_set)
        .await?;
    Ok(())
}

fn decode_address(address: &str) -> Result<Address, Error> {
    Address::decode(address, ADDRESS_NETWORK)
        .map_err(|error| Error::InvalidInput(error.to_string()))
}

/// The address senders pay `public_key` at, a key of the wallet.
pub async fn address(
    handle: &Handle,
    public_key: ZkPublicKey,
) -> Result<WalletAddressResponseBody, Error> {
    let address = wallet_api(handle).await?.address(public_key).await?;
    Ok(WalletAddressResponseBody {
        address: address.encode(ADDRESS_NETWORK),
    })
}

/// Transfers funds to an address and submits the transfer to the mempool,
/// giving the delivery message of the note it pays.
pub async fn transfer_funds_to_address(
    handle: &Handle,
    request: WalletTransferFundsToAddressRequestBody,
) -> Result<WalletTransferFundsToAddressResponseBody, Error> {
    let recipient = decode_address(&request.recipient_address)?;
    let TransferTo {
        transaction,
        note,
        delivery,
    } = wallet_api(handle)
        .await?
        .transfer_funds_to(
            request.tip,
            request.change_public_key,
            request.funding_public_keys,
            &recipient,
            request.recipient_stake_public_key,
            request.amount,
        )
        .await?
        .response;

    let hash = transaction.hash();
    mempool::add_tx(handle, transaction).await?;

    Ok(WalletTransferFundsToAddressResponseBody {
        hash,
        recipient_note: delivery.is_none().then_some(note),
        delivery_message: delivery.map(|message| hex::encode(message.to_bytes())),
    })
}

/// Hands the wallet the delivery messages of notes paid to it, which it opens
/// once a block appends their commitment.
pub async fn import_delivery_messages(
    handle: &Handle,
    request: WalletImportDeliveryMessagesRequestBody,
) -> Result<WalletImportDeliveryMessagesResponseBody, Error> {
    let messages = request
        .messages
        .iter()
        .map(|message| DeliveryMessage::from_bytes(&hex::decode(message).ok()?))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| {
            Error::InvalidInput("A delivery message is the hex of its 1208 bytes".to_owned())
        })?;
    let kept = wallet_api(handle)
        .await?
        .import_delivery_messages(messages)
        .await?;
    Ok(WalletImportDeliveryMessagesResponseBody { kept })
}

/// Delivers again a note the wallet paid, to the address of its recipient.
pub async fn redeliver_note(
    handle: &Handle,
    request: WalletRedeliverRequestBody,
) -> Result<WalletRedeliverResponseBody, Error> {
    let recipient = decode_address(&request.recipient_address)?;
    let redelivery = wallet_api(handle)
        .await?
        .redeliver(request.commitment, &recipient)
        .await?
        .ok_or_else(|| Error::NotFound("The wallet holds no such note for this address".into()))?;
    Ok(WalletRedeliverResponseBody {
        recipient_note: redelivery.delivery.is_none().then_some(redelivery.note),
        delivery_message: redelivery
            .delivery
            .map(|message| hex::encode(message.to_bytes())),
    })
}

/// Names a staking key the wallet asked a sender to use in place of its
/// public key.
pub async fn name_staking_key(handle: &Handle, staking_key: ZkPublicKey) -> Result<(), Error> {
    wallet_api(handle)
        .await?
        .name_staking_key(staking_key)
        .await?;
    Ok(())
}

/// Rebuilds the wallet over the chain, from the genesis block.
pub async fn rescan(handle: &Handle) -> Result<(), Error> {
    wallet_api(handle).await?.rescan().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_tx_fee_rejects_only_a_mandatory_fee_above_it() {
        let mandatory_fee = GasCost::new(794);

        // A funding capped at `max_tx_fee` pays at most `max_tx_fee`.
        check_max_tx_fee(mandatory_fee, mandatory_fee)
            .expect("a fee at max_tx_fee should be accepted");
        let error = check_max_tx_fee(mandatory_fee, GasCost::new(793))
            .expect_err("a mandatory fee above max_tx_fee should be rejected");
        assert!(error.to_string().contains("exceeds max_tx_fee"));
    }
}
