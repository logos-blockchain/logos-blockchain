use std::fmt::{Debug, Display};

use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_blend_service::message::{
    CoreStatus, DataPayload, NetworkInfo, ProxyServiceMessage, ServiceMessage,
};
use lb_chain_service::{
    BlendRewards, State,
    api::{CryptarchiaServiceApi, CryptarchiaServiceData},
};
use lb_core::{mantle::Value, sdp::Locator};
use lb_key_management_system_keys::keys::ZkPublicKey;
use lb_network_service::backends::libp2p::PeerId;
use lb_sdp_service::{
    SdpService, SdpServiceApi, SdpSubmission, mempool::SdpMempoolAdapter, state::SdpStateStorage,
    status,
};
use overwatch::{
    overwatch::OverwatchHandle,
    services::{AsServiceId, ServiceData},
};
use serde::Serialize;
use tokio::sync::oneshot;

use crate::http::DynError;

pub async fn blend_info<BlendService, RuntimeServiceId>(
    handle: &OverwatchHandle<RuntimeServiceId>,
) -> Result<Option<NetworkInfo<PeerId>>, DynError>
where
    BlendService: ServiceData<Message = ProxyServiceMessage<ServiceMessage<PeerId>>>,
    RuntimeServiceId: AsServiceId<BlendService> + Debug + Sync + Display + 'static,
{
    let relay = handle.relay::<BlendService>().await?;
    let (sender, receiver) = oneshot::channel();

    relay
        .send(ServiceMessage::GetNetworkInfo { reply: sender }.into())
        .await
        .map_err(|error| DynError::from(error.to_string()))?;

    receiver.await.map_err(|e| Box::new(e) as DynError)
}

pub async fn blend_zk_id<BlendService, RuntimeServiceId>(
    handle: &OverwatchHandle<RuntimeServiceId>,
) -> Result<ZkPublicKey, DynError>
where
    BlendService: ServiceData<Message = ProxyServiceMessage<ServiceMessage<PeerId>>>,
    RuntimeServiceId: AsServiceId<BlendService> + Debug + Sync + Display + 'static,
{
    let relay = handle.relay::<BlendService>().await?;
    let (sender, receiver) = oneshot::channel();

    relay
        .send(ProxyServiceMessage::GetZkId { reply: sender })
        .await
        .map_err(|error| DynError::from(error.to_string()))?;

    receiver.await.map_err(|e| Box::new(e) as DynError)
}

/// This node's core status, or `None` when it is not a core node.
pub async fn blend_core_status<BlendService, RuntimeServiceId>(
    handle: &OverwatchHandle<RuntimeServiceId>,
) -> Result<Option<CoreStatus>, DynError>
where
    BlendService: ServiceData<Message = ProxyServiceMessage<ServiceMessage<PeerId>>>,
    RuntimeServiceId: AsServiceId<BlendService> + Debug + Sync + Display + 'static,
{
    let relay = handle.relay::<BlendService>().await?;
    let (sender, receiver) = oneshot::channel();

    relay
        .send(ServiceMessage::GetCoreStatus { reply: sender }.into())
        .await
        .map_err(|error| DynError::from(error.to_string()))?;

    receiver.await.map_err(|error| Box::new(error) as DynError)
}

#[derive(Debug, thiserror::Error)]
pub enum JoinError {
    #[error(transparent)]
    Sdp(#[from] lb_sdp_service::api::Error),
    #[error(transparent)]
    Relay(DynError),
}

pub async fn blend_join_network<BlendService, RuntimeServiceId>(
    handle: &OverwatchHandle<RuntimeServiceId>,
    locator: Locator,
    amount: Value,
) -> Result<SdpSubmission, JoinError>
where
    BlendService: ServiceData<Message = ProxyServiceMessage<ServiceMessage<PeerId>>>,
    RuntimeServiceId: AsServiceId<BlendService> + Debug + Sync + Display + 'static,
{
    let relay = handle
        .relay::<BlendService>()
        .await
        .map_err(|error| JoinError::Relay(Box::new(error)))?;
    let (sender, receiver) = oneshot::channel();

    relay
        .send(ProxyServiceMessage::JoinAsCore {
            locator,
            amount,
            reply: sender,
        })
        .await
        .map_err(|error| JoinError::Relay(DynError::from(error.to_string())))?;

    let result = receiver
        .await
        .map_err(|error| JoinError::Relay(Box::new(error)))??;

    Ok(result)
}

/// Sends a transaction through the Blend network without adding it to this
/// node's own mempool.
///
/// Returns the transaction's id. Getting one back means the transaction was
/// accepted for blending, not that it was sent.
pub async fn blend_transaction<BlendService, Transaction, Id, RuntimeServiceId>(
    handle: &OverwatchHandle<RuntimeServiceId>,
    transaction: Transaction,
    id: impl Fn(&Transaction) -> Id,
) -> Result<Id, DynError>
where
    BlendService: ServiceData<Message = ProxyServiceMessage<ServiceMessage<PeerId>>>,
    Transaction: BinaryEncode,
    RuntimeServiceId: AsServiceId<BlendService> + Debug + Sync + Display + 'static,
{
    // Encoded the same way the mempool gossips transactions, so that whichever
    // node exits this one decodes what it expects.
    let payload = DataPayload::from_transaction(&transaction);
    let relay = handle.relay::<BlendService>().await?;

    // Refused right away if it is larger than a payload body of the current
    // epoch.
    let (reply, accepted) = oneshot::channel();
    relay
        .send(ProxyServiceMessage::Blend { payload, reply })
        .await
        .map_err(|error| DynError::from(error.to_string()))?;
    accepted.await??;

    Ok(id(&transaction))
}

/// The ids of the transactions this node is still waiting on a `PoW` solution
/// for.
///
/// Only those: once a transaction has been encapsulated it is in the
/// scheduler's hands, waiting for a release round, and no longer reported here.
// TODO: Have Blend hand back transactions rather than bytes, so that this can
// report their ids without decoding them again.
pub async fn blend_pending_transactions<BlendService, Transaction, Id, RuntimeServiceId>(
    handle: &OverwatchHandle<RuntimeServiceId>,
    id: impl Fn(&Transaction) -> Id,
) -> Result<Vec<Id>, DynError>
where
    BlendService: ServiceData<Message = ProxyServiceMessage<ServiceMessage<PeerId>>>,
    Transaction: BinaryDecode<Context = u32>,
    RuntimeServiceId: AsServiceId<BlendService> + Debug + Sync + Display + 'static,
{
    let relay = handle.relay::<BlendService>().await?;
    let (sender, receiver) = oneshot::channel();

    relay
        .send(ServiceMessage::GetPendingTransactions { reply: sender }.into())
        .await
        .map_err(|error| DynError::from(error.to_string()))?;

    receiver
        .await
        .map_err(Box::new)?
        .iter()
        .map(|encoded_transaction| {
            // These are transactions this node encoded itself on the way in, so
            // a decoding failure here is this node disagreeing with itself.
            Ok(id(&Transaction::decode_all(
                encoded_transaction,
                &u32::MAX,
            )?))
        })
        .collect()
}

/// Gets this node's Blend rewards at the tip.
///
/// # Errors
///
/// Fails right away if the chain is not `Online`, and if the node has no Blend
/// declaration in the ledger.
pub async fn blend_rewards<
    MempoolAdapter,
    WalletAdapter,
    ChainService,
    StateStorage,
    RuntimeServiceId,
>(
    handle: &OverwatchHandle<RuntimeServiceId>,
) -> Result<BlendRewards, DynError>
where
    MempoolAdapter: SdpMempoolAdapter + Send + Sync + 'static,
    ChainService: CryptarchiaServiceData<Tx: Send> + Send + Sync + 'static,
    StateStorage: SdpStateStorage<RuntimeServiceId>,
    RuntimeServiceId: Send
        + Sync
        + Debug
        + Display
        + 'static
        + AsServiceId<ChainService>
        + AsServiceId<
            SdpService<MempoolAdapter, WalletAdapter, ChainService, StateStorage, RuntimeServiceId>,
        >,
{
    let chain_api = CryptarchiaServiceApi::<ChainService>::from_overwatch_handle(handle).await;
    if chain_api.info().await?.cryptarchia_info.state != State::Online {
        return Err(DynError::from("The node is not online yet."));
    }

    let sdp_api = SdpServiceApi::<
        SdpService<MempoolAdapter, WalletAdapter, ChainService, StateStorage, RuntimeServiceId>,
    >::from_overwatch_handle(handle)
    .await;
    let sdp_status = sdp_api.get_status().await?;
    let Some(participation) = sdp_status.participation else {
        return Err(DynError::from("The node has no Blend declaration."));
    };

    let rewards = chain_api
        .get_blend_rewards(participation.declaration_id())
        .await?
        .ok_or_else(|| DynError::from("The node has no Blend declaration in the ledger."))?;
    Ok(rewards)
}

/// The node's Blend status.
#[derive(Debug, Clone, Serialize)]
pub struct BlendStatus {
    pub sdp: status::SdpBlendStatus,
    /// `None` when not a core node.
    pub core: Option<CoreStatus>,
}

/// Gets this node's Blend status: core or edge, its declaration and its
/// activity proof for the activity epoch.
///
/// # Errors
///
/// Fails right away if the chain is not `Online`.
pub async fn blend_status<
    MempoolAdapter,
    WalletAdapter,
    ChainService,
    StateStorage,
    BlendService,
    RuntimeServiceId,
>(
    handle: &OverwatchHandle<RuntimeServiceId>,
) -> Result<BlendStatus, DynError>
where
    MempoolAdapter: SdpMempoolAdapter + Send + Sync + 'static,
    ChainService: CryptarchiaServiceData<Tx: Send> + Send + Sync + 'static,
    StateStorage: SdpStateStorage<RuntimeServiceId>,
    BlendService: ServiceData<Message = ProxyServiceMessage<ServiceMessage<PeerId>>>,
    RuntimeServiceId: Send
        + Sync
        + Debug
        + Display
        + 'static
        + AsServiceId<ChainService>
        + AsServiceId<BlendService>
        + AsServiceId<
            SdpService<MempoolAdapter, WalletAdapter, ChainService, StateStorage, RuntimeServiceId>,
        >,
{
    let chain_api = CryptarchiaServiceApi::<ChainService>::from_overwatch_handle(handle).await;
    if chain_api.info().await?.cryptarchia_info.state != State::Online {
        return Err(DynError::from("The node is not online yet."));
    }

    let sdp_api = SdpServiceApi::<
        SdpService<MempoolAdapter, WalletAdapter, ChainService, StateStorage, RuntimeServiceId>,
    >::from_overwatch_handle(handle)
    .await;
    let status = sdp_api.get_blend_status().await?;

    let core_status = blend_core_status::<BlendService, RuntimeServiceId>(handle).await?;

    Ok(BlendStatus {
        sdp: status,
        core: core_status,
    })
}
