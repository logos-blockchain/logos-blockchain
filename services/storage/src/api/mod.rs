pub mod requests;

use std::{
    collections::BTreeMap,
    fmt::{Debug, Display},
    marker::PhantomData,
    num::NonZeroUsize,
    ops::RangeInclusive,
};

use bytes::Bytes;
use futures::{StreamExt as _, future::join_all, stream::BoxStream};
use lb_binary_codec::{
    bincode::{DeserializeOp as _, SerializeOp as _},
    canonical::{BinaryDecode, BinaryEncode, DecodeError},
};
use lb_core::{
    block::Block,
    events::Events,
    header::HeaderId,
    mantle::{
        TxHash,
        traits::{Hashable, StorageSize},
    },
};
use lb_cryptarchia_engine::Slot;
use overwatch::{
    DynError,
    overwatch::{OverwatchHandle, errors::Error as OverwatchError},
    services::{AsServiceId, relay::OutboundRelay},
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::oneshot;

use crate::{KeyValuePair, StorageMsg, StorageService};

/// Typed API for the storage service.
pub struct StorageApi<Tx = ()> {
    relay: OutboundRelay<StorageMsg>,
    transaction: PhantomData<fn() -> Tx>,
}

impl<Tx> Clone for StorageApi<Tx> {
    fn clone(&self) -> Self {
        Self {
            relay: self.relay.clone(),
            transaction: PhantomData,
        }
    }
}

impl<Tx> StorageApi<Tx> {
    #[must_use]
    pub const fn new(relay: OutboundRelay<StorageMsg>) -> Self {
        Self {
            relay,
            transaction: PhantomData,
        }
    }

    /// Connect to storage through the Overwatch handle. Use [`Self::new`] when
    /// a relay is already available.
    pub async fn from_overwatch_handle<RuntimeServiceId>(
        handle: &OverwatchHandle<RuntimeServiceId>,
    ) -> Result<Self, OverwatchError>
    where
        RuntimeServiceId: AsServiceId<StorageService<RuntimeServiceId>> + Debug + Display + Sync,
    {
        handle
            .relay::<StorageService<RuntimeServiceId>>()
            .await
            .map(Self::new)
    }

    pub async fn store<Value: Serialize>(&self, key: Bytes, value: Value) -> Result<(), DynError> {
        let value = value.to_bytes()?;
        self.request(|response_tx| StorageMsg::Store {
            key,
            value,
            response_tx,
        })
        .await?
        .map_err(Into::into)
    }

    pub async fn load<Value: DeserializeOwned>(
        &self,
        key: Bytes,
    ) -> Result<Option<Value>, DynError> {
        let bytes = self
            .request(|reply_channel| StorageMsg::Load { key, reply_channel })
            .await?;
        Ok(bytes.map(|bytes| Value::from_bytes(&bytes).expect("Failed to decode stored value")))
    }

    /// Check for a transaction body without decoding it.
    ///
    /// Returns an error when storage cannot complete the read.
    pub async fn contains_transaction(&self, hash: TxHash) -> Result<bool, DynError> {
        let bytes = self
            .request(|reply_channel| StorageMsg::Load {
                key: hash.into(),
                reply_channel,
            })
            .await?;
        Ok(bytes.is_some())
    }

    async fn request<Reply>(
        &self,
        message: impl FnOnce(oneshot::Sender<Reply>) -> StorageMsg,
    ) -> Result<Reply, DynError> {
        Ok(self.enqueue_request(message).await?.await?)
    }

    async fn enqueue_request<Reply>(
        &self,
        message: impl FnOnce(oneshot::Sender<Reply>) -> StorageMsg,
    ) -> Result<oneshot::Receiver<Reply>, DynError> {
        let (sender, receiver) = oneshot::channel();
        self.relay.send(message(sender)).await?;
        Ok(receiver)
    }

    /// Return the stored block bytes.
    pub async fn get_block_bytes(&self, id: &HeaderId) -> Result<Option<Bytes>, DynError> {
        self.request(|response_tx| StorageMsg::GetBlock {
            header_id: *id,
            response_tx,
        })
        .await
    }

    pub async fn get_block_parent(&self, id: &HeaderId) -> Option<HeaderId> {
        self.optional_request(|response_tx| StorageMsg::GetBlockParent {
            header_id: *id,
            response_tx,
        })
        .await
    }

    pub async fn get_block_events(&self, id: &HeaderId) -> Option<Events> {
        let bytes = self
            .optional_request(|response_tx| StorageMsg::GetBlockEvents {
                header_id: *id,
                response_tx,
            })
            .await?;
        Events::try_from(bytes)
            .inspect_err(|error| {
                tracing::error!(%error, "Failed to convert block events loaded from storage");
            })
            .ok()
    }

    async fn optional_request<Reply>(
        &self,
        message: impl FnOnce(oneshot::Sender<Option<Reply>>) -> StorageMsg,
    ) -> Option<Reply> {
        let (sender, receiver) = oneshot::channel();
        self.relay.send(message(sender)).await.unwrap();
        receiver.await.unwrap_or_else(|error| {
            tracing::error!(%error, "Failed to receive response from storage relay");
            None
        })
    }

    pub async fn get_immutable_block_id(&self, slot: Slot) -> Result<Option<HeaderId>, DynError> {
        self.request(|response_tx| StorageMsg::GetImmutableBlockId { slot, response_tx })
            .await
    }

    /// Atomically store immutable block IDs and already encoded recovery data.
    pub async fn store_immutable_block_ids_and_recovery(
        &self,
        ids: BTreeMap<Slot, HeaderId>,
        recovery_writes: Vec<KeyValuePair>,
    ) -> Result<(), DynError> {
        self.request(
            |response_tx| StorageMsg::StoreImmutableBlockIdsAndRecovery {
                ids,
                recovery_writes,
                response_tx,
            },
        )
        .await?
        .map_err(Into::into)
    }

    pub async fn scan_immutable_block_ids(
        &self,
        slot_range: RangeInclusive<Slot>,
        limit: NonZeroUsize,
        descending: bool,
    ) -> Result<Vec<HeaderId>, DynError> {
        self.request(|response_tx| {
            if descending {
                StorageMsg::ScanImmutableBlockIdsReverse {
                    slot_range,
                    limit,
                    response_tx,
                }
            } else {
                StorageMsg::ScanImmutableBlockIds {
                    slot_range,
                    limit,
                    response_tx,
                }
            }
        })
        .await
    }

    pub async fn remove_transactions(&self, hashes: &[TxHash]) -> Result<(), DynError>
    where
        Tx: Hashable<Hash: Into<TxHash>>,
    {
        self.enqueue_remove_transactions(hashes).await?.await
    }

    /// Enqueue a transaction delete and return a future for the storage
    /// result.
    pub async fn enqueue_remove_transactions(
        &self,
        hashes: &[TxHash],
    ) -> Result<impl Future<Output = Result<(), DynError>> + Send + Sync + 'static, DynError>
    where
        Tx: Hashable<Hash: Into<TxHash>>,
    {
        let response = self
            .enqueue_request(|response_tx| StorageMsg::RemoveTransactions {
                tx_hashes: hashes.to_vec(),
                response_tx,
            })
            .await?;

        Ok(async move { response.await?.map_err(Into::into) })
    }
}

impl<Tx: Serialize + Hashable<Hash: Into<TxHash>>> StorageApi<Tx> {
    /// Store an item under its externally supplied transaction hash.
    pub async fn store_transaction(&self, hash: TxHash, transaction: Tx) -> Result<(), DynError> {
        self.enqueue_transaction(hash, transaction).await?.await
    }

    /// Enqueue a transaction write and return a future for the storage result.
    pub async fn enqueue_transaction(
        &self,
        hash: TxHash,
        transaction: Tx,
    ) -> Result<impl Future<Output = Result<(), DynError>> + Send + Sync + 'static, DynError> {
        let transactions = [(hash, transaction.to_bytes()?)].into();
        let response = self
            .enqueue_request(|response_tx| StorageMsg::StoreTransactions {
                transactions,
                response_tx,
            })
            .await?;

        Ok(async move { response.await?.map_err(Into::into) })
    }
}

impl<Tx> StorageApi<Tx>
where
    Tx: BinaryEncode + Hashable<Hash = TxHash> + StorageSize,
{
    /// Atomically stores the canonical block bytes served by chain sync,
    /// block events, immutable block IDs, and already encoded recovery data.
    pub async fn store_block_data_and_recovery(
        &self,
        header_id: HeaderId,
        parent_id: HeaderId,
        block: Block<Tx>,
        events: Events,
        immutable_ids: BTreeMap<Slot, HeaderId>,
        recovery_writes: Vec<KeyValuePair>,
    ) -> Result<(), DynError> {
        let block = Bytes::from(block.encode_to_vec());
        let events = Bytes::try_from(events)?;

        self.request(|response_tx| StorageMsg::StoreBlockDataAndRecovery {
            header_id,
            parent_id,
            block,
            events,
            immutable_ids,
            recovery_writes,
            response_tx,
        })
        .await?
        .map_err(Into::into)
    }
}

impl<Tx> StorageApi<Tx>
where
    Tx: BinaryDecode<Context = u32> + Hashable<Hash = TxHash> + StorageSize,
{
    pub async fn get_block(&self, id: &HeaderId) -> Option<Block<Tx>> {
        let bytes = self
            .optional_request(|response_tx| StorageMsg::GetBlock {
                header_id: *id,
                response_tx,
            })
            .await?;
        decode_stored_block(&bytes).ok()
    }

    /// Read and verify a block, returning storage and decoding errors.
    pub async fn try_get_block(&self, id: &HeaderId) -> Result<Option<Block<Tx>>, DynError> {
        self.get_block_bytes(id)
            .await?
            .map(|bytes| decode_stored_block(&bytes))
            .transpose()
            .map_err(Into::into)
    }

    pub async fn remove_block(&self, id: HeaderId) -> Result<Option<Block<Tx>>, DynError> {
        let bytes = self
            .request(|response_tx| StorageMsg::RemoveBlock {
                header_id: id,
                response_tx,
            })
            .await?;
        bytes
            .map(|bytes| decode_stored_block(&bytes))
            .transpose()
            .map_err(Into::into)
    }

    pub async fn remove_blocks(
        &self,
        ids: impl Iterator<Item = HeaderId>,
    ) -> impl Iterator<Item = Result<Option<Block<Tx>>, DynError>> {
        join_all(ids.map(|id| self.remove_block(id)))
            .await
            .into_iter()
    }
}

/// Decodes a block this node stored. The node checked its blocks against
/// their era before storing them, so they are read under the most uncles,
/// transaction bytes, transactions and inscription bytes the maximums' types
/// allow, as they're assumed to be within the era's limits.
fn decode_stored_block<Tx>(bytes: &[u8]) -> Result<Block<Tx>, DecodeError>
where
    Tx: BinaryDecode<Context = u32> + Hashable<Hash = TxHash> + StorageSize,
{
    Block::decode_all(bytes, &(u8::MAX, u32::MAX, (u16::MAX, u32::MAX)))
}

impl<Tx: Serialize + Hashable<Hash = TxHash>> StorageApi<Tx> {
    pub async fn store_transactions(&self, transactions: Vec<Tx>) -> Result<(), DynError> {
        let transactions = transactions
            .into_iter()
            .map(|tx| tx.to_bytes().map(|bytes| (tx.hash(), bytes)))
            .collect::<Result<_, _>>()?;
        self.request(|response_tx| StorageMsg::StoreTransactions {
            transactions,
            response_tx,
        })
        .await?
        .map_err(Into::into)
    }
}

impl<Tx: DeserializeOwned + Hashable<Hash: Into<TxHash>> + Send + 'static> StorageApi<Tx> {
    pub async fn get_transactions(
        &self,
        hashes: Vec<TxHash>,
    ) -> Result<BoxStream<'static, Tx>, DynError> {
        Ok(self
            .try_get_transactions(hashes)
            .await?
            .filter_map(async |result| result.ok())
            .boxed())
    }

    /// Like [`Self::get_transactions`], but yields decode errors instead of
    /// skipping them.
    pub async fn try_get_transactions(
        &self,
        hashes: Vec<TxHash>,
    ) -> Result<BoxStream<'static, Result<Tx, DynError>>, DynError> {
        let stream = self
            .request(|response_tx| StorageMsg::GetTransactions {
                tx_hashes: hashes,
                response_tx,
            })
            .await?;
        Ok(stream
            .map(|bytes| Tx::from_bytes(&bytes).map_err(Into::into))
            .boxed())
    }
}
