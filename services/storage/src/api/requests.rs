use std::{
    collections::{BTreeMap, HashMap},
    fmt::{Debug, Formatter},
    num::NonZeroUsize,
    ops::RangeInclusive,
    pin::Pin,
};

use bytes::Bytes;
use futures::Stream;
use lb_core::{header::HeaderId, mantle::TxHash};
use lb_cryptarchia_engine::Slot;
use tokio::sync::oneshot::Sender;

use crate::{backend::StorageTransaction, rocksdb::Transaction};

/// Messages accepted by the storage service.
pub enum StorageMsg {
    Load {
        key: Bytes,
        reply_channel: Sender<Option<Bytes>>,
    },
    LoadPrefix {
        prefix: Bytes,
        start_key: Option<Bytes>,
        end_key: Option<Bytes>,
        limit: Option<NonZeroUsize>,
        reply_channel: Sender<Vec<Bytes>>,
    },
    Store {
        key: Bytes,
        value: Bytes,
    },
    /// A [`Self::Store`] answered once the value is written, with the result of
    /// the write.
    StoreConfirmed {
        key: Bytes,
        value: Bytes,
        reply_channel: Sender<Result<(), String>>,
    },
    /// One atomic batch, answered once all entries have been written.
    BulkStoreConfirmed {
        items: HashMap<Bytes, Bytes>,
        reply_channel: Sender<Result<(), String>>,
    },
    Remove {
        key: Bytes,
        reply_channel: Sender<Option<Bytes>>,
    },
    Execute {
        transaction: Transaction,
        reply_channel: Sender<<Transaction as StorageTransaction>::Result>,
    },

    GetBlock {
        header_id: HeaderId,
        response_tx: Sender<Option<Bytes>>,
    },
    StoreBlockData {
        header_id: HeaderId,
        parent_id: HeaderId,
        block: Bytes,
        events: Bytes,
        immutable_ids: BTreeMap<Slot, HeaderId>,
        response_tx: Sender<Result<(), String>>,
    },
    RemoveBlocks {
        header_ids: Vec<HeaderId>,
        response_tx: Sender<Result<(), String>>,
    },
    GetBlockParent {
        header_id: HeaderId,
        response_tx: Sender<Option<HeaderId>>,
    },
    GetBlockEvents {
        header_id: HeaderId,
        response_tx: Sender<Option<Bytes>>,
    },
    StoreImmutableBlockIds {
        ids: BTreeMap<Slot, HeaderId>,
        response_tx: Sender<Result<(), String>>,
    },
    /// Removes the immutable block ids at the slots after `slot`.
    RemoveImmutableBlockIdsAfter {
        slot: Slot,
        response_tx: Sender<Result<(), String>>,
    },
    GetImmutableBlockId {
        slot: Slot,
        response_tx: Sender<Option<HeaderId>>,
    },
    ScanImmutableBlockIds {
        slot_range: RangeInclusive<Slot>,
        limit: NonZeroUsize,
        response_tx: Sender<Vec<HeaderId>>,
    },
    ScanImmutableBlockIdsReverse {
        slot_range: RangeInclusive<Slot>,
        limit: NonZeroUsize,
        response_tx: Sender<Vec<HeaderId>>,
    },
    StoreTransactions {
        transactions: HashMap<TxHash, Bytes>,
    },
    GetTransactions {
        tx_hashes: Vec<TxHash>,
        response_tx: Sender<Pin<Box<dyn Stream<Item = Bytes> + Send>>>,
    },
    RemoveTransactions {
        tx_hashes: Vec<TxHash>,
    },
}

impl StorageMsg {
    /// Whether the request leaves the database as it found it.
    pub(crate) const fn is_read(&self) -> bool {
        match self {
            Self::Load { .. }
            | Self::LoadPrefix { .. }
            | Self::GetBlock { .. }
            | Self::GetBlockParent { .. }
            | Self::GetBlockEvents { .. }
            | Self::GetImmutableBlockId { .. }
            | Self::ScanImmutableBlockIds { .. }
            | Self::ScanImmutableBlockIdsReverse { .. }
            | Self::GetTransactions { .. } => true,
            Self::Store { .. }
            | Self::StoreConfirmed { .. }
            | Self::BulkStoreConfirmed { .. }
            | Self::Remove { .. }
            | Self::Execute { .. }
            | Self::StoreBlockData { .. }
            | Self::RemoveBlocks { .. }
            | Self::StoreImmutableBlockIds { .. }
            | Self::RemoveImmutableBlockIdsAfter { .. }
            | Self::StoreTransactions { .. }
            | Self::RemoveTransactions { .. } => false,
        }
    }
}

impl Debug for StorageMsg {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Load { key, .. } => {
                write!(f, "Load {{ {key:?} }}")
            }
            Self::LoadPrefix {
                prefix,
                start_key,
                end_key,
                limit,
                ..
            } => {
                write!(
                    f,
                    "LoadPrefix {{ {prefix:?} {start_key:?}, {end_key:?}, limit: {limit:?} }}"
                )
            }
            Self::Store { key, value } => {
                write!(f, "Store {{ {key:?}, {value:?}}}")
            }
            Self::StoreConfirmed { key, value, .. } => {
                write!(f, "StoreConfirmed {{ {key:?}, {value:?}}}")
            }
            Self::BulkStoreConfirmed { items, .. } => f
                .debug_struct("BulkStoreConfirmed")
                .field("entries", &items.len())
                .finish(),
            Self::Remove { key, .. } => {
                write!(f, "Remove {{ {key:?} }}")
            }
            Self::Execute { .. } => write!(f, "Execute transaction"),
            Self::GetBlock { .. } => write!(f, "GetBlock {{ .. }}"),
            Self::StoreBlockData { .. } => write!(f, "StoreBlockData {{ .. }}"),
            Self::RemoveBlocks { .. } => write!(f, "RemoveBlocks {{ .. }}"),
            Self::GetBlockParent { .. } => write!(f, "GetBlockParent {{ .. }}"),
            Self::GetBlockEvents { .. } => write!(f, "GetBlockEvents {{ .. }}"),
            Self::StoreImmutableBlockIds { .. } => write!(f, "StoreImmutableBlockIds {{ .. }}"),
            Self::RemoveImmutableBlockIdsAfter { slot, .. } => {
                write!(f, "RemoveImmutableBlockIdsAfter {{ {slot:?} }}")
            }
            Self::GetImmutableBlockId { .. } => write!(f, "GetImmutableBlockId {{ .. }}"),
            Self::ScanImmutableBlockIds { .. } => write!(f, "ScanImmutableBlockIds {{ .. }}"),
            Self::ScanImmutableBlockIdsReverse { .. } => {
                write!(f, "ScanImmutableBlockIdsReverse {{ .. }}")
            }
            Self::StoreTransactions { .. } => write!(f, "StoreTransactions {{ .. }}"),
            Self::GetTransactions { .. } => write!(f, "GetTransactions {{ .. }}"),
            Self::RemoveTransactions { .. } => write!(f, "RemoveTransactions {{ .. }}"),
        }
    }
}
