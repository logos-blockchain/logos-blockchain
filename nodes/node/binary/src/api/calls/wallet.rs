use futures::{Stream, StreamExt as _, future::ready};
use lb_api_common::bodies::wallet::{
    aged_notes::{LeaderAgedNoteResponseBody, LeaderAgedNotesResponseBody},
    balance::WalletBalanceResponseBody,
    fund::{WalletFundRequestBody, WalletFundResponseBody},
    known_addresses::{KnownAddressKind as KnownAddressKindBody, KnownAddressResponseBody},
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
use lb_log_targets::api;
use lb_wallet_service::{
    KnownAddress, KnownAddressKind, LeaderReward, TipResponse,
    api::{WalletApi, WalletApiError, added_nullifiers},
};
use tokio_stream::wrappers::{BroadcastStream, errors::BroadcastStreamRecvError};
use tracing::warn;

use super::{Error, Handle};
use crate::{RuntimeServiceId, ValidatedTx, WalletService};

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
        return Err(Error::InvalidInput(format!(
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

pub async fn known_addresses_labeled(
    handle: &Handle,
) -> Result<Vec<KnownAddressResponseBody>, Error> {
    Ok(wallet_api(handle)
        .await?
        .get_known_addresses_labeled()
        .await?
        .into_iter()
        .map(known_address_body)
        .collect())
}

const fn known_address_body(address: KnownAddress) -> KnownAddressResponseBody {
    KnownAddressResponseBody {
        public_key: address.public_key,
        kind: known_address_kind_body(address.kind),
    }
}

const fn known_address_kind_body(kind: KnownAddressKind) -> KnownAddressKindBody {
    match kind {
        KnownAddressKind::Account => KnownAddressKindBody::Account,
        KnownAddressKind::PowReward => KnownAddressKindBody::PowReward,
    }
}

/// The leader rewards this node's wallet gets from now on.
/// A reward in a block that is later orphaned is still sent.
pub async fn leader_rewards_stream(
    handle: &Handle,
) -> Result<impl Stream<Item = LeaderReward> + Send + use<>, Error> {
    let rewards = wallet_api(handle).await?.subscribe_leader_rewards().await?;
    Ok(BroadcastStream::new(rewards).filter_map(|reward| ready(received_reward(&reward))))
}

fn received_reward(
    reward: &Result<LeaderReward, BroadcastStreamRecvError>,
) -> Option<LeaderReward> {
    match reward {
        Ok(reward) => Some(*reward),
        Err(BroadcastStreamRecvError::Lagged(skipped)) => {
            warn!(target: api::http::MANTLE, skipped, "Leader rewards stream fell behind");
            None
        }
    }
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

#[cfg(test)]
mod tests {
    use lb_core::mantle::notes::NoteCommitment;
    use lb_groth16::Fr;

    use super::*;

    #[test]
    fn known_address_kind_body_maps_each_kind() {
        assert_eq!(
            known_address_kind_body(KnownAddressKind::Account),
            KnownAddressKindBody::Account
        );
        assert_eq!(
            known_address_kind_body(KnownAddressKind::PowReward),
            KnownAddressKindBody::PowReward
        );
    }

    #[test]
    fn known_address_body_keeps_the_key_and_its_kind() {
        let body = known_address_body(KnownAddress {
            public_key: ZkPublicKey::new(Fr::from(4u64)),
            kind: KnownAddressKind::PowReward,
        });

        assert_eq!(
            body,
            KnownAddressResponseBody {
                public_key: ZkPublicKey::new(Fr::from(4u64)),
                kind: KnownAddressKindBody::PowReward,
            }
        );
    }

    #[test]
    fn received_reward_passes_a_reward() {
        let reward = LeaderReward {
            block_id: HeaderId::from([1; 32]),
            slot: 2u64.into(),
            value: 3,
            commitment: NoteCommitment(Fr::from(4u64)),
        };

        assert_eq!(
            received_reward(&Ok(reward)),
            Some(LeaderReward {
                block_id: HeaderId::from([1; 32]),
                slot: 2u64.into(),
                value: 3,
                commitment: NoteCommitment(Fr::from(4u64)),
            })
        );
    }

    #[test]
    fn received_reward_drops_a_lag() {
        assert_eq!(
            received_reward(&Err(BroadcastStreamRecvError::Lagged(5))),
            None
        );
    }

    #[test]
    fn max_tx_fee_rejects_only_a_mandatory_fee_above_it() {
        let mandatory_fee = GasCost::new(794);

        // A funding capped at `max_tx_fee` pays at most `max_tx_fee`.
        check_max_tx_fee(mandatory_fee, mandatory_fee)
            .expect("a fee at max_tx_fee should be accepted");
        let error = check_max_tx_fee(mandatory_fee, GasCost::new(793))
            .expect_err("a mandatory fee above max_tx_fee should be rejected");
        assert!(matches!(&error, Error::InvalidInput(_)));
        assert!(error.to_string().contains("exceeds max_tx_fee"));
    }
}
