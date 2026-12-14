pub mod requests;
mod wallet;

use std::{
    collections::{BTreeMap, HashMap},
    fmt::{Debug, Display},
    marker::PhantomData,
    num::NonZeroUsize,
    ops::RangeInclusive,
};

use bytes::Bytes;
use futures::{StreamExt as _, TryStreamExt as _, stream::BoxStream};
use lb_binary_codec::{
    bincode::{DeserializeOp as _, SerializeOp as _},
    canonical::{BinaryDecode, DecodeError},
};
use lb_core::{
    block::Block,
    events::Events,
    header::{Header, HeaderId},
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

use crate::{LOG_TARGET, StorageMsg, StorageService};

#[derive(Debug, thiserror::Error)]
pub enum StorageApiError {
    #[error("Storage service is unavailable: {0}")]
    Unavailable(#[source] DynError),
    #[error(transparent)]
    ReplyDropped(#[from] oneshot::error::RecvError),
    #[error("{0}")]
    Backend(String),
    #[error(transparent)]
    Decode(#[from] DecodeError),
}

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

#[expect(
    clippy::multiple_inherent_impl,
    reason = "Wallet storage operations are grouped in the wallet API module"
)]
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

    /// Removes blocks and all that's stored for them, in one write. Blocks that
    /// aren't there make no difference.
    pub async fn remove_blocks<Ids>(&self, ids: Ids) -> Result<(), DynError>
    where
        Ids: IntoIterator<Item = HeaderId>,
    {
        let header_ids = ids.into_iter().collect();
        self.request(|response_tx| StorageMsg::RemoveBlocks {
            header_ids,
            response_tx,
        })
        .await?
        .map_err(Into::into)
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

    /// Writes every entry atomically, replying once the database write
    /// finishes.
    pub async fn bulk_store_confirmed(&self, items: HashMap<Bytes, Bytes>) -> Result<(), DynError> {
        self.request(|reply_channel| StorageMsg::BulkStoreConfirmed {
            items,
            reply_channel,
        })
        .await?
        .map_err(Into::into)
    }

    pub async fn load<Value: DeserializeOwned>(
        &self,
        key: Bytes,
    ) -> Result<Option<Value>, DynError> {
        let bytes = self
            .read(|reply_channel| StorageMsg::Load { key, reply_channel })
            .await?;

        bytes
            .map(|bytes| Value::from_bytes(&bytes))
            .transpose()
            .map_err(Into::into)
    }

    /// Loads and decodes the values stored under `prefix`.
    pub async fn load_prefix<Value: DeserializeOwned>(
        &self,
        prefix: Bytes,
    ) -> Result<Vec<Value>, DynError> {
        let values = self
            .read(|reply_channel| StorageMsg::LoadPrefix {
                prefix,
                start_key: None,
                end_key: None,
                limit: None,
                reply_channel,
            })
            .await?;
        values
            .into_iter()
            .map(|bytes| Value::from_bytes(&bytes).map_err(Into::into))
            .collect()
    }

    /// Check for a transaction body without decoding it.
    ///
    /// Returns an error when storage cannot complete the read.
    pub async fn contains_transaction(&self, hash: TxHash) -> Result<bool, DynError> {
        let bytes = self
            .read(|reply_channel| StorageMsg::Load {
                key: hash.into(),
                reply_channel,
            })
            .await?;
        Ok(bytes.is_some())
    }

    async fn request<Reply>(
        &self,
        message: impl FnOnce(oneshot::Sender<Reply>) -> StorageMsg,
    ) -> Result<Reply, StorageApiError> {
        Ok(self.enqueue_request(message).await?.await?)
    }

    async fn enqueue_request<Reply>(
        &self,
        message: impl FnOnce(oneshot::Sender<Reply>) -> StorageMsg,
    ) -> Result<oneshot::Receiver<Reply>, StorageApiError> {
        let (sender, receiver) = oneshot::channel();
        self.relay
            .send(message(sender))
            .await
            .map_err(|error| StorageApiError::Unavailable(error.into()))?;

        Ok(receiver)
    }

    async fn read<Reply>(
        &self,
        message: impl FnOnce(oneshot::Sender<Result<Reply, String>>) -> StorageMsg,
    ) -> Result<Reply, StorageApiError> {
        self.request(message)
            .await?
            .map_err(StorageApiError::Backend)
    }

    /// Return the stored block bytes.
    pub async fn get_block_bytes(&self, id: &HeaderId) -> Result<Option<Bytes>, StorageApiError> {
        self.read(|response_tx| StorageMsg::GetBlock {
            header_id: *id,
            response_tx,
        })
        .await
    }

    /// Read the header of a stored block. The header leads the block's
    /// encoding, so the rest is left undecoded, its transactions unchecked.
    pub async fn try_get_block_header(&self, id: &HeaderId) -> Result<Option<Header>, DynError> {
        self.get_block_bytes(id)
            .await?
            .map(|bytes| Header::decode(&bytes, &()).map(|(_, header)| header))
            .transpose()
            .map_err(Into::into)
    }

    pub async fn get_block_parent(
        &self,
        id: &HeaderId,
    ) -> Result<Option<HeaderId>, StorageApiError> {
        self.read(|response_tx| StorageMsg::GetBlockParent {
            header_id: *id,
            response_tx,
        })
        .await
    }

    pub async fn get_block_events(&self, id: &HeaderId) -> Result<Option<Events>, DynError> {
        let bytes = self
            .read(|response_tx| StorageMsg::GetBlockEvents {
                header_id: *id,
                response_tx,
            })
            .await?;

        bytes.map(Events::try_from).transpose().map_err(Into::into)
    }

    pub async fn get_immutable_block_id(&self, slot: Slot) -> Result<Option<HeaderId>, DynError> {
        self.read(|response_tx| StorageMsg::GetImmutableBlockId { slot, response_tx })
            .await
            .map_err(Into::into)
    }

    pub async fn store_immutable_block_ids(
        &self,
        ids: BTreeMap<Slot, HeaderId>,
    ) -> Result<(), DynError> {
        self.request(|response_tx| StorageMsg::StoreImmutableBlockIds { ids, response_tx })
            .await?
            .map_err(Into::into)
    }

    pub async fn scan_immutable_block_ids(
        &self,
        slot_range: RangeInclusive<Slot>,
        limit: NonZeroUsize,
        descending: bool,
    ) -> Result<Vec<HeaderId>, DynError> {
        self.read(|response_tx| {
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
        .map_err(Into::into)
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

    /// Stores `block`, a block in its canonical encoding, the one chain sync
    /// serves, with its `events`, encoded. Encoding a block takes time, so the
    /// caller does it where that's no trouble.
    pub async fn store_block_data(
        &self,
        id: HeaderId,
        parent_id: HeaderId,
        block: Bytes,
        events: Bytes,
        immutable_ids: BTreeMap<Slot, HeaderId>,
    ) -> Result<(), DynError> {
        self.request(|response_tx| StorageMsg::StoreBlockData {
            header_id: id,
            parent_id,
            block,
            events,
            immutable_ids,
            response_tx,
        })
        .await?
        .map_err(Into::into)
    }
}

impl<Tx: Serialize + Hashable<Hash: Into<TxHash>>> StorageApi<Tx> {
    /// Store items under their externally supplied transaction hashes, in one
    /// write.
    pub async fn store_keyed_transactions<Transactions>(
        &self,
        transactions: Transactions,
    ) -> Result<(), DynError>
    where
        Transactions: IntoIterator<Item = (TxHash, Tx)>,
    {
        self.enqueue_store_transactions(transactions).await?.await
    }

    /// Enqueues one batch and returns a future for its database result.
    pub async fn enqueue_store_transactions<Transactions>(
        &self,
        transactions: Transactions,
    ) -> Result<impl Future<Output = Result<(), DynError>> + Send + Sync + 'static, DynError>
    where
        Transactions: IntoIterator<Item = (TxHash, Tx)>,
    {
        let transactions = transactions
            .into_iter()
            .map(|(hash, transaction)| transaction.to_bytes().map(|bytes| (hash, bytes)))
            .collect::<Result<_, _>>()?;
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
    Tx: BinaryDecode<Context = u32> + Hashable<Hash = TxHash> + StorageSize,
{
    /// Read and decode a stored block.
    ///
    /// Returns `None` if the block is missing. Read and decode failures are
    /// logged and also return `None`. Use [`Self::try_get_block`] to receive
    /// these failures as errors.
    pub async fn get_block(&self, id: &HeaderId) -> Option<Block<Tx>> {
        match self.try_get_block(id).await {
            Ok(block) => block,
            Err(error) => {
                tracing::warn!(block_id = %id, %error, "Failed to read stored block");
                None
            }
        }
    }

    /// Read and decode a stored block.
    ///
    /// Returns `Ok(None)` if the block is missing.
    ///
    /// # Errors
    ///
    /// Returns an error if storage is unavailable, the read fails, or the
    /// stored block cannot be decoded.
    pub async fn try_get_block(&self, id: &HeaderId) -> Result<Option<Block<Tx>>, StorageApiError> {
        self.get_block_bytes(id)
            .await?
            .map(|bytes| decode_stored_block(&bytes))
            .transpose()
            .map_err(Into::into)
    }
}

/// Decodes a block this node stored.
///
/// The node checked its blocks against their era before storing them, so they
/// are read under the most uncles, transaction bytes, transactions and
/// inscription bytes the maximums' types allow, as they're assumed to be
/// within the era's limits.
pub fn decode_stored_block<Tx>(bytes: &[u8]) -> Result<Block<Tx>, DecodeError>
where
    Tx: BinaryDecode<Context = u32> + Hashable<Hash = TxHash> + StorageSize,
{
    Block::decode_all(bytes, &(u8::MAX, u32::MAX, (u16::MAX, u32::MAX)))
}

impl<Tx: Serialize + Hashable<Hash = TxHash>> StorageApi<Tx> {
    pub async fn store_transactions(&self, transactions: Vec<Tx>) -> Result<(), DynError> {
        self.store_keyed_transactions(transactions.into_iter().map(|tx| (tx.hash(), tx)))
            .await
    }
}

impl<Tx: DeserializeOwned + Hashable<Hash: Into<TxHash>> + Send + 'static> StorageApi<Tx> {
    /// Stream readable transactions, skipping failures reported by
    /// [`Self::try_get_transactions`].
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

    /// Stream transactions in request order, omitting missing keys and
    /// yielding read and decode failures as errors.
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
            .map(|result| {
                let bytes = result?;
                Ok::<_, DynError>(Tx::from_bytes(&bytes)?)
            })
            .inspect_err(|error| {
                tracing::warn!(target: LOG_TARGET, %error, "Failed to read stored transaction");
            })
            .boxed())
    }
}
