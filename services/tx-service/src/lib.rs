pub mod backend;
mod metrics;
pub mod network;
pub mod storage;
pub mod tx;

use std::{
    collections::HashMap,
    fmt::{Debug, Error, Formatter},
    pin::Pin,
};

use backend::{MempoolError, Status};
use futures::Stream;
use lb_core::{block::TxInBlock, mantle::transactions::hash::PrefixedKey};
use lb_cryptarchia_engine::Slot;
use tokio::sync::{broadcast, oneshot::Sender};
pub use tx::{service::TxMempoolService, settings::TxMempoolSettings};

/// A stream of the transactions some reference prefixes match.
pub type TxsByPrefix<Tx> = Pin<Box<dyn Stream<Item = Tx> + Send>>;

pub enum MempoolMsg<BlockId, Payload, Item, Key>
where
    Key: PrefixedKey,
{
    Add {
        payload: Payload,
        key: Key,
        reply_channel: Sender<Result<(), MempoolError>>,
    },
    /// Get a stream of the pending transactions, in admission order.
    View {
        ancestor_hint: BlockId,
        reply_channel: Sender<Pin<Box<dyn Stream<Item = Item> + Send>>>,
    },
    /// Get a stream of the mature pending transactions, in admission order:
    /// those block building may select.
    BlockBuildingView {
        ancestor_hint: BlockId,
        reply_channel: Sender<Pin<Box<dyn Stream<Item = Item> + Send>>>,
    },
    /// Get a stream of the transactions whose hash starts with any of
    /// `prefixes`, each one once, for one proposal's references to take a
    /// single round trip.
    ///
    /// No policy is applied here: what a non-unique match means is a consensus
    /// question, so it belongs to the consumer, as does telling the matches of
    /// each prefix apart.
    GetTransactionsByPrefixes {
        prefixes: Vec<Key::Prefix>,
        reply_channel: Sender<Result<TxsByPrefix<Item>, MempoolError>>,
    },
    /// Retire the items that block building found inapplicable.
    Remove { ids: Vec<Key> },
    /// The canonical chain was updated, either by growing with a new block or
    /// by a reorg.
    ///
    /// - `entered`: items carried by the blocks that entered the canonical
    ///   chain, each mapped to the slot of the block carrying it. They are
    ///   retired, and remain available for reference resolution until that
    ///   block becomes immutable.
    /// - `reorged`: items carried by the blocks that left the canonical chain
    ///   and not by the blocks now in it, each with the slot of the block
    ///   carrying it. They are no longer retained as included, and are admitted
    ///   again unless they are older than the TTL. Empty when the chain only
    ///   grows.
    CanonicalChainUpdated {
        entered: HashMap<Key, Slot>,
        reorged: Vec<TxInBlock<Item>>,
    },
    /// The chain processed `block_id` at `slot`, and its latest immutable
    /// block is at `lib_slot`.
    ProcessedBlock {
        block_id: BlockId,
        slot: Slot,
        lib_slot: Slot,
    },
    Metrics {
        reply_channel: Sender<MempoolMetrics>,
    },
    Status {
        items: Vec<Key>,
        reply_channel: Sender<Vec<Status>>,
    },
    SubscribeToAccepted {
        reply_channel: Sender<broadcast::Receiver<Item>>,
    },
}

impl<BlockId, Payload, Item, Key> Debug for MempoolMsg<BlockId, Payload, Item, Key>
where
    BlockId: Debug,
    Payload: Debug,
    Item: Debug,
    Key: Debug + PrefixedKey<Prefix: Debug>,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), Error> {
        match self {
            Self::View { ancestor_hint, .. } => {
                write!(f, "MempoolMsg::View {{ ancestor_hint: {ancestor_hint:?} }}")
            }
            Self::BlockBuildingView { ancestor_hint, .. } => {
                write!(
                    f,
                    "MempoolMsg::BlockBuildingView {{ ancestor_hint: {ancestor_hint:?} }}"
                )
            }
            Self::GetTransactionsByPrefixes { prefixes, .. } => {
                write!(
                    f,
                    "MempoolMsg::GetTransactionsByPrefixes{{prefixes: {prefixes:?}}}"
                )
            }
            Self::Add { payload, .. } => write!(f, "MempoolMsg::Add{{payload: {payload:?}}}"),
            Self::Remove { ids } => write!(f, "MempoolMsg::Prune{{ids: {ids:?}}}"),
            Self::CanonicalChainUpdated { entered, reorged } => write!(
                f,
                "MempoolMsg::CanonicalChainUpdated{{entered: {entered:?}, reorged: {reorged:?}}}"
            ),
            Self::ProcessedBlock {
                block_id,
                slot,
                lib_slot,
            } => write!(
                f,
                "MempoolMsg::ProcessedBlock{{block_id: {block_id:?}, slot: {slot:?}, lib_slot: {lib_slot:?}}}"
            ),
            Self::Metrics { .. } => write!(f, "MempoolMsg::Metrics"),
            Self::Status { items, .. } => write!(f, "MempoolMsg::Status{{items: {items:?}}}"),
            Self::SubscribeToAccepted { .. } => write!(f, "MempoolMsg::SubscribeToAccepted"),
        }
    }
}

#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(serde::Serialize, serde::Deserialize)]
pub struct MempoolMetrics {
    pub pending_items: usize,
    pub last_item_timestamp: u64,
}
