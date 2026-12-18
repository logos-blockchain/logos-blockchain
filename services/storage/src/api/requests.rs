use std::{
    collections::{BTreeMap, HashMap},
    fmt::{Debug, Formatter},
    num::NonZeroUsize,
    ops::RangeInclusive,
};

use bytes::Bytes;
use futures::stream::BoxStream;
use lb_core::{header::HeaderId, mantle::TxHash};
use lb_cryptarchia_engine::Slot;
use tokio::sync::oneshot::Sender;

use crate::{backend::StorageTransaction, health::StorageHealth, rocksdb::Transaction};

/// Messages accepted by the storage service.
pub enum StorageMsg {
    GetStorageHealth {
        reply_channel: Sender<StorageHealth>,
    },
    Load {
        key: Bytes,
        reply_channel: Sender<Result<Option<Bytes>, String>>,
    },
    LoadPrefix {
        prefix: Bytes,
        start_key: Option<Bytes>,
        end_key: Option<Bytes>,
        limit: Option<NonZeroUsize>,
        reply_channel: Sender<Result<Vec<Bytes>, String>>,
    },
    Store {
        key: Bytes,
        value: Bytes,
        response_tx: Sender<Result<(), String>>,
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
        response_tx: Sender<Result<Option<Bytes>, String>>,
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
        response_tx: Sender<Result<Option<HeaderId>, String>>,
    },
    GetBlockEvents {
        header_id: HeaderId,
        response_tx: Sender<Result<Option<Bytes>, String>>,
    },
    StoreImmutableBlockIds {
        ids: BTreeMap<Slot, HeaderId>,
        response_tx: Sender<Result<(), String>>,
    },
    GetImmutableBlockId {
        slot: Slot,
        response_tx: Sender<Result<Option<HeaderId>, String>>,
    },
    ScanImmutableBlockIds {
        slot_range: RangeInclusive<Slot>,
        limit: NonZeroUsize,
        response_tx: Sender<Result<Vec<HeaderId>, String>>,
    },
    ScanImmutableBlockIdsReverse {
        slot_range: RangeInclusive<Slot>,
        limit: NonZeroUsize,
        response_tx: Sender<Result<Vec<HeaderId>, String>>,
    },
    StoreTransactions {
        transactions: HashMap<TxHash, Bytes>,
        response_tx: Sender<Result<(), String>>,
    },
    GetTransactions {
        tx_hashes: Vec<TxHash>,
        response_tx: Sender<BoxStream<'static, Result<Bytes, String>>>,
    },
    RemoveTransactions {
        tx_hashes: Vec<TxHash>,
        response_tx: Sender<Result<(), String>>,
    },
}

impl StorageMsg {
    /// Whether the request leaves the database as it found it.
    pub(crate) const fn is_read(&self) -> bool {
        match self {
            Self::GetStorageHealth { .. }
            | Self::Load { .. }
            | Self::LoadPrefix { .. }
            | Self::GetBlock { .. }
            | Self::GetBlockParent { .. }
            | Self::GetBlockEvents { .. }
            | Self::GetImmutableBlockId { .. }
            | Self::ScanImmutableBlockIds { .. }
            | Self::ScanImmutableBlockIdsReverse { .. }
            | Self::GetTransactions { .. } => true,
            Self::Store { .. }
            | Self::BulkStoreConfirmed { .. }
            | Self::Remove { .. }
            | Self::Execute { .. }
            | Self::StoreBlockData { .. }
            | Self::RemoveBlocks { .. }
            | Self::StoreImmutableBlockIds { .. }
            | Self::StoreTransactions { .. }
            | Self::RemoveTransactions { .. } => false,
        }
    }
}

impl Debug for StorageMsg {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GetStorageHealth { .. } => write!(f, "GetStorageHealth"),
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
            Self::Store { key, value, .. } => {
                write!(f, "Store {{ {key:?}, {value:?}}}")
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
