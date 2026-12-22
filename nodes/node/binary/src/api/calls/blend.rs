use lb_binary_codec::canonical::BinaryDecode as _;
use lb_blend_service::message::{
    CoreStatus, DataPayload, NetworkInfo, ProxyServiceMessage, ServiceMessage,
};
use lb_chain_service::{BlendRewards, Epoch};
use lb_core::{
    mantle::{TxHash, Value, traits::Hashable as _},
    sdp::{Locator, WITHDRAWAL_UNLOCK_DELAY},
};
use lb_network_service::backends::libp2p::PeerId;
use lb_sdp_service::{
    SdpMessage, SdpSubmission, api::Error as SdpApiError, status::SdpBlendStatus,
};
use serde::Serialize;

use super::{
    Error, Handle,
    cryptarchia::{chain_api, online_info},
    ensure_ready, request, sdp,
};
use crate::{BlendService, ValidatedTx};

pub async fn info(handle: &Handle) -> Result<Option<NetworkInfo<PeerId>>, Error> {
    request::<BlendService, _>(handle, |reply| {
        ServiceMessage::GetNetworkInfo { reply }.into()
    })
    .await
}

impl From<SdpApiError> for Error {
    fn from(error: SdpApiError) -> Self {
        match error {
            SdpApiError::RelaySend(_) | SdpApiError::RelayReceive(_) => Self::unavailable(error),
            SdpApiError::Other(_) => Self::internal(error),
        }
    }
}

/// Joins the Blend network as a core node, staking `amount` or, when `None`,
/// the minimum stake of the era of the tip. The node's wallet funds the stake.
pub async fn join_network(
    handle: &Handle,
    locator: Locator,
    amount: Option<Value>,
) -> Result<SdpSubmission, Error> {
    let amount = match amount {
        Some(amount) => amount,
        None => min_stake(handle).await?,
    };
    Ok(
        request::<BlendService, _>(handle, |reply| ProxyServiceMessage::JoinAsCore {
            locator,
            amount,
            reply,
        })
        .await??,
    )
}

async fn min_stake(handle: &Handle) -> Result<Value, Error> {
    let chain = chain_api(handle).await;
    let slot = chain.info().await?.cryptarchia_info.slot;
    Ok(chain
        .get_ledger_config(slot)
        .await?
        .sdp_config
        .min_stake
        .threshold)
}

/// Sends a transaction through the Blend network without adding it to this
/// node's own mempool.
///
/// Returns the transaction's id. Getting one back means the transaction was
/// accepted for blending, not that it was sent.
pub async fn disperse_transaction(
    handle: &Handle,
    transaction: ValidatedTx,
) -> Result<TxHash, Error> {
    // Encoded the same way the mempool gossips transactions, so that whichever
    // node exits this one decodes what it expects.
    let payload = DataPayload::from_transaction(&transaction);

    // Refused right away if it is larger than a payload body of the current
    // epoch.
    request::<BlendService, _>(handle, |reply| ProxyServiceMessage::Blend {
        payload,
        reply,
    })
    .await?
    .map_err(Error::internal)?;

    Ok(transaction.hash())
}

/// The ids of the transactions this node is still waiting on a `PoW` solution
/// for.
///
/// Only those: once a transaction has been encapsulated it is in the
/// scheduler's hands, waiting for a release round, and no longer reported here.
// TODO: Have Blend hand back transactions rather than bytes, so that this can
// report their ids without decoding them again.
pub async fn pending_transactions(handle: &Handle) -> Result<Vec<TxHash>, Error> {
    request::<BlendService, _>(handle, |reply| {
        ServiceMessage::GetPendingTransactions { reply }.into()
    })
    .await?
    .iter()
    .map(|encoded_transaction| {
        // These are transactions this node encoded itself on the way in, so
        // a decoding failure here is this node disagreeing with itself.
        Ok(ValidatedTx::decode_all(encoded_transaction, &u32::MAX)
            .map_err(Error::internal)?
            .hash())
    })
    .collect()
}

/// Estimates this node's Blend reward for the epoch being paid out.
///
/// A withdrawn declaration still earns until its `withdraw_at`.
///
/// # Errors
///
/// Fails right away if the chain is not `Online`, and with
/// [`Error::NotFound`] if the node has no Blend declaration.
pub async fn rewards(handle: &Handle) -> Result<BlendRewards, Error> {
    online_info(handle).await?;
    let participation = sdp::status(handle)
        .await?
        .participation
        .ok_or_else(|| Error::NotFound("The node has no Blend declaration.".into()))?;
    chain_api(handle)
        .await
        .get_blend_rewards(participation.declaration_id())
        .await?
        .ok_or_else(|| Error::NotFound("The node has no Blend declaration in the ledger.".into()))
}

/// The node's Blend status.
#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub sdp: SdpBlendStatus,
    /// `None` when not a core node.
    pub core: Option<CoreStatus>,
}

/// Gets this node's Blend status: core or edge, its declaration and its
/// activity proof for the activity epoch.
///
/// # Errors
///
/// Fails right away if the chain is not `Online`.
pub async fn status(handle: &Handle) -> Result<Status, Error> {
    ensure_ready::<BlendService>(handle).await?;
    online_info(handle).await?;
    ensure_ready::<sdp::SdpService>(handle).await?;
    let sdp = request::<sdp::SdpService, _>(handle, |reply_channel| SdpMessage::GetBlendStatus {
        reply_channel,
    })
    .await??;
    let core = request::<BlendService, _>(handle, |reply| {
        ServiceMessage::GetCoreStatus { reply }.into()
    })
    .await?;
    Ok(Status { sdp, core })
}

pub struct Withdrawal {
    pub tx_hash: TxHash,
    pub unlocks_at_epoch: Epoch,
}

/// Withdraws this node's Blend declaration, leaving the core set.
///
/// # Errors
///
/// Fails right away if the chain is not `Online`, and with
/// [`Error::NotFound`] if the node has no live declaration.
pub async fn withdraw(handle: &Handle) -> Result<Withdrawal, Error> {
    let tip_slot = online_info(handle).await?.slot;
    let current_epoch = chain_api(handle)
        .await
        .get_epoch_state(tip_slot)
        .await?
        .map_err(Error::internal)?
        .epoch;

    let declaration_id = sdp::status(handle)
        .await?
        .participation
        .and_then(|participation| participation.live())
        .ok_or_else(|| {
            Error::NotFound("The node has no live Blend declaration to withdraw.".into())
        })?;
    let tx_hash = sdp::submit_withdrawal(handle, declaration_id)
        .await?
        .tx_id
        .ok_or_else(|| Error::internal("The withdrawal was not submitted."))?;

    Ok(Withdrawal {
        tx_hash,
        unlocks_at_epoch: current_epoch.strict_add(WITHDRAWAL_UNLOCK_DELAY),
    })
}
