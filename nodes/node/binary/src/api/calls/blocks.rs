use std::{fmt::Display, num::NonZeroUsize};

use futures::{Stream, StreamExt as _, TryStreamExt as _};
use lb_chain_broadcast_service::{BlockBroadcastMsg, BlockInfo};
use lb_chain_service::{CryptarchiaInfo, ProcessedBlockEvent, Slot};
use lb_core::{
    block::Block,
    events::Events,
    header::HeaderId,
    mantle::{
        traits::{Hashable, StorageSize, hashable},
        transactions::hash::TxHash,
    },
};
use lb_storage_service::api::StorageApi;
use lb_utils::num::LosslessFrom as _;
use serde::Serialize;
use tokio_stream::wrappers::BroadcastStream;

use super::{
    DynError, Error, Handle,
    cryptarchia::{self, chain_api},
    request,
};
use crate::{BlockBroadcastService, UnvalidatedTx};

/// A block along with the current chain state (tip and LIB) at the time it was
/// processed. This allows clients to track the canonical chain without needing
/// to poll /cryptarchia/info.
pub struct BlockWithChainState<Tx> {
    /// The processed block.
    pub block: Block<Tx>,
    /// The current canonical tip after processing this block.
    pub tip: HeaderId,
    pub tip_slot: Slot,
    /// The current Last Irreversible Block after processing this block.
    pub lib: HeaderId,
    pub lib_slot: Slot,
}

pub async fn lib_block_stream(
    handle: &Handle,
) -> Result<impl Stream<Item = Result<BlockInfo, DynError>> + Send + Sync + use<>, Error> {
    let broadcast_receiver = request::<BlockBroadcastService, _>(handle, |result_sender| {
        BlockBroadcastMsg::SubscribeToFinalizedBlocks { result_sender }
    })
    .await?;
    let stream =
        BroadcastStream::new(broadcast_receiver).map(|result| result.map_err(DynError::from));

    Ok(stream)
}

/// A transaction with its hash beside it, as `id`.
#[derive(Serialize)]
#[serde(rename = "SignedMantleTx")]
#[derive(Clone)]
pub struct TxWithId {
    id: TxHash,
    #[serde(flatten)]
    tx: UnvalidatedTx,
}

impl Hashable for TxWithId {
    //noinspection RsTypeCheck: The type is correct, but the linter is confused
    // by the closure.
    const HASHER: hashable::Hasher<Self> = |tx| <UnvalidatedTx as Hashable>::HASHER(&tx.tx);
    type Hash = <UnvalidatedTx as Hashable>::Hash;

    fn as_signing(&self) -> Vec<u8> {
        self.tx.as_signing()
    }
}

impl StorageSize for TxWithId {
    fn storage_size(&self) -> usize {
        self.tx.storage_size()
    }
}

/// The blocks the node processes, forks included, each transaction carrying
/// its hash as `id`.
pub async fn get_new_blocks_with_tx_ids_stream(
    handle: &Handle,
) -> Result<impl Stream<Item = Block<TxWithId>> + Send + use<>, Error> {
    Ok(get_new_blocks_stream(handle).await?.map(|event| {
        let block = event.block;
        let transactions = block.transactions().map_ref(|tx| TxWithId {
            id: tx.hash(),
            tx: tx.clone(),
        });
        Block::reconstruct(
            block.header().clone(),
            block.uncle_headers().clone(),
            transactions,
        )
    }))
}

async fn get_processed_blocks_event_stream(
    handle: &Handle,
) -> Result<impl Stream<Item = Result<ProcessedBlockEvent, DynError>> + Send + Sync + use<>, Error>
{
    let new_blocks_receiver = chain_api(handle).await.subscribe_new_blocks().await?;

    let processed_blocks_stream =
        BroadcastStream::new(new_blocks_receiver).map(|item| item.map_err(DynError::from));

    Ok(processed_blocks_stream)
}

pub async fn get_new_blocks_stream(
    handle: &Handle,
) -> Result<impl Stream<Item = BlockWithChainState<UnvalidatedTx>> + Send + use<>, Error> {
    let processed_blocks_stream = get_processed_blocks_event_stream(handle).await?;

    let storage = StorageApi::<UnvalidatedTx>::from_overwatch_handle(handle).await?;

    let new_blocks_stream = processed_blocks_stream.filter_map(move |event| {
        let storage = storage.clone();
        async move {
            let event = event.ok()?;
            let block = storage.get_block(&event.block_id).await?;
            Some(BlockWithChainState {
                block,
                tip: event.tip,
                tip_slot: event.tip_slot,
                lib: event.lib,
                lib_slot: event.lib_slot,
            })
        }
    });

    Ok(new_blocks_stream)
}

async fn get_immutable_block_ids_in_slot_range(
    storage: &StorageApi<UnvalidatedTx>,
    slot_from: Slot,
    slot_to: Slot,
    limit: NonZeroUsize,
    descending: bool,
) -> Result<Vec<HeaderId>, Error> {
    storage
        .scan_immutable_block_ids(slot_from..=slot_to, limit, descending)
        .await
        .map_err(Error::Internal)
}

/// The blocks of `header_ids`, IDs from the immutable index.
///
/// Fails if a block can't be read: a caller can't tell one left out from a slot
/// with no block. The genesis block is left out, as it's indexed but not kept
/// in storage.
async fn load_blocks_with_chain_state_by_ids(
    storage: &StorageApi<UnvalidatedTx>,
    header_ids: Vec<HeaderId>,
    chain_info: &CryptarchiaInfo,
    blocks_limit: usize,
) -> Result<Vec<BlockWithChainState<UnvalidatedTx>>, Error> {
    let mut blocks = Vec::with_capacity(header_ids.len().min(blocks_limit));
    for header_id in header_ids {
        let Some(block) = storage.try_get_block(&header_id).await? else {
            if storage.get_immutable_block_id(Slot::genesis()).await? == Some(header_id) {
                continue;
            }
            return Err(Error::internal(format!(
                "missing block body for indexed header {header_id}"
            )));
        };
        blocks.push(BlockWithChainState {
            block,
            tip: chain_info.tip,
            tip_slot: chain_info.slot,
            lib: chain_info.lib,
            lib_slot: chain_info.lib_slot,
        });
        if blocks.len() == blocks_limit {
            break;
        }
    }

    Ok(blocks)
}

fn validate_blocks_slot_range(
    slot_from: Slot,
    slot_to: Slot,
    immutable_only: bool,
    chain_info: &CryptarchiaInfo,
) -> Result<(), BlockSlotRangeError> {
    if slot_to < slot_from {
        return Err(BlockSlotRangeError::InvalidRange { slot_from, slot_to });
    }
    if immutable_only {
        if slot_to > chain_info.lib_slot {
            return Err(BlockSlotRangeError::SlotToExceedsLibSlot {
                slot_to,
                lib_slot: chain_info.lib_slot,
            });
        }
    } else if slot_to > chain_info.slot {
        return Err(BlockSlotRangeError::SlotToExceedsTipSlot {
            slot_to,
            tip_slot: chain_info.slot,
        });
    }

    Ok(())
}

async fn fetch_and_load_mutable_blocks(
    handle: &Handle,
    storage: &StorageApi<UnvalidatedTx>,
    chain_info: &CryptarchiaInfo,
    slot_from: Slot,
    slot_to: Slot,
    remaining: usize,
    descending: bool,
) -> Result<Vec<BlockWithChainState<UnvalidatedTx>>, Error> {
    let limit = remaining;
    if limit == 0 {
        return Ok(Vec::new());
    }

    let mut blocks = Vec::with_capacity(limit.min(1024));
    let mut current_id = chain_info.tip;
    let gated_slot_from = slot_from.max(chain_info.lib_slot.strict_add(1.into()));
    if gated_slot_from > slot_to {
        return Ok(Vec::new());
    }
    let mut retried = false;

    loop {
        // This function only serves the mutable window. Once we hit LIB we are
        // below the requested mutable range and should stop without
        // loading the body.
        if current_id == chain_info.lib {
            break;
        }

        let Some(block) = storage.get_block(&current_id).await else {
            if retried {
                return Err(Error::internal(format!(
                    "canonical chain inconsistency: missing block {current_id} while traversing \
                    mutable chain anchored at LIB {}",
                    chain_info.lib
                )));
            }

            // Retry once from the latest tip if the original tip is not yet
            // available. The original LIB remains the anchor for
            // this request.
            let refreshed_info = cryptarchia::info(handle).await?;
            current_id = refreshed_info.cryptarchia_info.tip;
            retried = true;
            blocks.clear();
            continue;
        };

        let header = block.header();
        let slot = header.slot();
        let parent_id = header.parent_block();

        if slot < gated_slot_from {
            break;
        }

        if slot <= slot_to {
            blocks.push(BlockWithChainState {
                block,
                tip: chain_info.tip,
                tip_slot: chain_info.slot,
                lib: chain_info.lib,
                lib_slot: chain_info.lib_slot,
            });

            if descending && blocks.len() == limit {
                break;
            }
        }

        // Defensive guard against malformed/self-parenting headers.
        if parent_id == current_id {
            return Err(Error::internal(format!(
                "canonical chain inconsistency: block {current_id} at slot {slot:?} is its own\
                 parent before anchored LIB {}",
                chain_info.lib
            )));
        }
        current_id = parent_id;
    }

    if !descending {
        blocks.reverse();
        blocks.truncate(limit);
    }

    Ok(blocks)
}

async fn fetch_and_load_immutable_blocks(
    storage: &StorageApi<UnvalidatedTx>,
    chain_info: &CryptarchiaInfo,
    slot_from: Slot,
    immutable_slot_to: Slot,
    remaining: usize,
    descending: bool,
) -> Result<Vec<BlockWithChainState<UnvalidatedTx>>, Error> {
    let limit = NonZeroUsize::new(remaining.saturating_mul(2).max(1))
        .expect("remaining is positive while fetching immutable blocks");
    let header_ids = get_immutable_block_ids_in_slot_range(
        storage,
        slot_from,
        immutable_slot_to,
        limit,
        descending,
    )
    .await?;

    load_blocks_with_chain_state_by_ids(storage, header_ids, chain_info, remaining).await
}

pub(super) async fn get_blocks_in_slot_range_with_snapshot(
    handle: &Handle,
    slot_from: Slot,
    slot_to: Slot,
    descending: bool,
    blocks_limit: NonZeroUsize,
    immutable_only: bool,
    chain_info: &CryptarchiaInfo,
) -> Result<Vec<BlockWithChainState<UnvalidatedTx>>, Error> {
    validate_blocks_slot_range(slot_from, slot_to, immutable_only, chain_info)
        .map_err(|error| Error::InvalidInput(error.to_string()))?;

    let storage = StorageApi::<UnvalidatedTx>::from_overwatch_handle(handle).await?;

    let mut blocks = Vec::with_capacity(blocks_limit.get().min(1024));
    let mut remaining = blocks_limit.get();

    let immutable_slot_to = slot_to.min(chain_info.lib_slot);
    let has_immutable_range = slot_from <= immutable_slot_to;
    // Mutable window starts strictly above LIB; LIB itself is served via
    // immutable index.
    let mutable_slot_from = (chain_info.lib_slot.strict_add(1.into())).max(slot_from);
    let has_mutable_range = !immutable_only && mutable_slot_from <= slot_to;

    let fetch_mutable = |remaining: usize, descending: bool| {
        let storage = storage.clone();
        async move {
            fetch_and_load_mutable_blocks(
                handle,
                &storage,
                chain_info,
                mutable_slot_from,
                slot_to,
                remaining,
                descending,
            )
            .await
        }
    };

    let fetch_immutable = |remaining: usize, descending: bool| {
        let storage = storage.clone();
        async move {
            fetch_and_load_immutable_blocks(
                &storage,
                chain_info,
                slot_from,
                immutable_slot_to,
                remaining,
                descending,
            )
            .await
        }
    };

    if descending {
        if remaining > 0 && has_mutable_range {
            let mutable_blocks = fetch_mutable(remaining, true).await?;
            remaining = remaining.saturating_sub(mutable_blocks.len());
            blocks.extend(mutable_blocks);
        }

        if remaining > 0 && has_immutable_range {
            let immutable_blocks = fetch_immutable(remaining, true).await?;
            blocks.extend(immutable_blocks);
        }
    } else {
        if remaining > 0 && has_immutable_range {
            let immutable_blocks = fetch_immutable(remaining, false).await?;
            remaining = remaining.saturating_sub(immutable_blocks.len());
            blocks.extend(immutable_blocks);
        }

        if remaining > 0 && has_mutable_range {
            let mutable_blocks = fetch_mutable(remaining, false).await?;
            blocks.extend(mutable_blocks);
        }
    }

    Ok(blocks)
}

fn slot_range_limit(slot_from: Slot, slot_to: Slot) -> Option<NonZeroUsize> {
    slot_to
        .into_inner()
        .checked_sub(slot_from.into_inner())
        .and_then(|diff| diff.checked_add(1))
        .map(usize::lossless_from)
        .and_then(NonZeroUsize::new)
}

/// Fetch immutable blocks in range
///
/// # Parameters
///
/// - `handle`: A reference to the `OverwatchHandle` to interact with the
///   runtime and storage service.
/// - `from_slot`: A non-zero starting slot (inclusive) indicating the starting
///   point of the desired slot range.
/// - `to_slot`: A non-zero ending slot (inclusive) indicating the endpoint of
///   the desired slot range. If the range spans across the LIB block, only
///   blocks up to LIB will be returned.
///
/// # Returns
///
/// If successful, returns a `Vec` containing the immutable blocks for the
/// specified slot range.
pub async fn get_immutable_blocks(
    handle: &Handle,
    from_slot: Slot,
    to_slot: Slot,
) -> Result<Vec<Block<UnvalidatedTx>>, Error> {
    if to_slot < from_slot {
        return Err(Error::InvalidInput(
            "to_slot must be greater or equal to from_slot".into(),
        ));
    }

    let chain_info = cryptarchia::info(handle).await?.cryptarchia_info;
    if from_slot > chain_info.lib_slot {
        return Ok(Vec::new());
    }

    let slot_to = to_slot.min(chain_info.lib_slot);
    let blocks_limit = slot_range_limit(from_slot, slot_to)
        .ok_or_else(|| Error::InvalidInput("legacy immutable block range is too large".into()))?;
    let blocks = get_blocks_in_slot_range_with_snapshot(
        handle,
        from_slot,
        slot_to,
        false,
        blocks_limit,
        true,
        &chain_info,
    )
    .await?;

    Ok(blocks.into_iter().map(|block| block.block).collect())
}

/// Fetch a single block by its header ID.
///
/// # Arguments
///
/// - `handle`: A reference to the `OverwatchHandle` to interact with the
///   runtime and storage service.
/// - `header_id`: The `HeaderId` of the block to fetch.
///
/// # Returns
///
/// The block, or [`Error::NotFound`] if no block has the given header ID.
pub async fn get_block(
    handle: &Handle,
    header_id: HeaderId,
) -> Result<Block<UnvalidatedTx>, Error> {
    StorageApi::<UnvalidatedTx>::from_overwatch_handle(handle)
        .await?
        .try_get_block(&header_id)
        .await?
        .ok_or_else(|| Error::NotFound("Block not found".into()))
}

/// Fetch a single transaction by its hash.
///
/// # Returns
///
/// The transaction, or [`Error::NotFound`] if none has the given hash.
pub async fn get_transaction(handle: &Handle, tx_hash: TxHash) -> Result<UnvalidatedTx, Error> {
    StorageApi::<UnvalidatedTx>::from_overwatch_handle(handle)
        .await?
        .try_get_transactions(vec![tx_hash])
        .await?
        .try_next()
        .await?
        .ok_or_else(|| Error::NotFound("Transaction not found".into()))
}

/// The events of one block, or [`Error::NotFound`] if no block has the given
/// header ID.
pub async fn get_block_events(handle: &Handle, header_id: HeaderId) -> Result<Events, Error> {
    chain_api(handle)
        .await
        .get_block_events(header_id)
        .await?
        .ok_or_else(|| Error::NotFound("Block not found".into()))
}

const HEADERS_LIMIT: usize = 512;

pub async fn get_headers(
    handle: &Handle,
    from_descendant: Option<HeaderId>,
    to_ancestor: Option<HeaderId>,
) -> Result<Vec<HeaderId>, Error> {
    let chain_api = chain_api(handle).await;
    let stream = chain_api.get_headers(from_descendant, to_ancestor).await?;
    Ok(stream.take(HEADERS_LIMIT).try_collect().await?)
}

#[derive(Debug, thiserror::Error)]
pub enum BlockSlotRangeError {
    InvalidRange { slot_from: Slot, slot_to: Slot },
    SlotToExceedsLibSlot { slot_to: Slot, lib_slot: Slot },
    SlotToExceedsTipSlot { slot_to: Slot, tip_slot: Slot },
}

impl Display for BlockSlotRangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRange { slot_from, slot_to } => {
                write!(
                    f,
                    "slot_to must be greater than or equal to slot_from: slot_from={slot_from:?}, \
                    slot_to={slot_to:?}"
                )
            }
            Self::SlotToExceedsLibSlot { slot_to, lib_slot } => {
                write!(
                    f,
                    "slot_to must be <= lib_slot when immutable_only=true: slot_to={slot_to:?}, \
                    lib_slot={lib_slot:?}"
                )
            }
            Self::SlotToExceedsTipSlot { slot_to, tip_slot } => {
                write!(
                    f,
                    "slot_to must be <= tip_slot: slot_to={slot_to:?}, tip_slot={tip_slot:?}"
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, path::Path};

    use axum::{
        body::BodyDataStream,
        response::{IntoResponse as _, Response},
    };
    use http::StatusCode;
    use lb_binary_codec::canonical::BinaryEncode as _;
    use lb_chain_service::State;
    use lb_core::{
        block::{BlockTransactions, UncleHeaders},
        era::ForkFingerprint,
        proofs::leader_proof::Groth16LeaderProof,
    };
    use lb_storage_service::{StorageService, rocksdb::RocksBackendSettings};
    use lb_utils::yaml::{OnUnknownKeys, deserialize_value_at_path};
    use overwatch::{
        derive_services,
        overwatch::{Overwatch, OverwatchRunner, Shutdown},
    };
    use serde_json::json;
    use tempfile::TempDir;

    use super::*;
    use crate::{
        UserConfig,
        api::{
            calls::blocks_range::build_blocks_stream, responses::ndjson::from_checked_stream,
            serializers::blocks::ApiProcessedBlockEventOwned,
        },
        config::{DeploymentSettings, RunConfig},
        run_node_from_config,
    };

    const GENESIS: [u8; 32] = [0xb0; 32];

    #[derive_services(panic_policy = Shutdown)]
    struct TestServices {
        storage: StorageService<RuntimeServiceId>,
    }

    /// Stores the final chain of a block at each of `slots`, without the bodies
    /// of those at `lost`, and indexes it as the chain service does.
    async fn store_chain(
        storage: &StorageApi<UnvalidatedTx>,
        slots: &[u64],
        lost: &[u64],
    ) -> Vec<(Slot, HeaderId)> {
        let mut blocks = vec![(Slot::genesis(), HeaderId::from(GENESIS))];
        for &slot in slots {
            let parent = blocks.last().unwrap().1;
            let block = Block::<UnvalidatedTx>::create(
                parent,
                slot.into(),
                ForkFingerprint::new([0; 2]),
                UncleHeaders::empty(),
                Groth16LeaderProof::genesis(),
                BlockTransactions::empty(),
                usize::MAX,
            )
            .unwrap();
            let id = block.header().id();
            if !lost.contains(&slot) {
                storage
                    .store_block_data(
                        id,
                        parent,
                        block.encode_to_vec().into(),
                        Events::new().try_into().unwrap(),
                        BTreeMap::new(),
                    )
                    .await
                    .unwrap();
            }
            blocks.push((slot.into(), id));
        }
        storage
            .store_immutable_block_ids(blocks.iter().copied().collect())
            .await
            .unwrap();
        blocks
    }

    /// A final chain in a storage of its own, indexed as the chain service
    /// indexes it: genesis too, whose body isn't kept.
    struct FinalChain {
        storage: StorageApi<UnvalidatedTx>,
        blocks: Vec<(Slot, HeaderId)>,
        _services: Overwatch<RuntimeServiceId>,
        _db: TempDir,
    }

    impl FinalChain {
        /// The chain of a block at each of `slots`, without the bodies of those
        /// at `lost`.
        async fn new(slots: &[u64], lost: &[u64]) -> Self {
            let db = TempDir::new().unwrap();
            let services = OverwatchRunner::<TestServices>::run(
                TestServicesServiceSettings {
                    storage: RocksBackendSettings {
                        db_path: db.path().join("db"),
                        read_only: false,
                        column_family: None,
                    },
                },
                Some(tokio::runtime::Handle::current()),
            )
            .unwrap();
            let handle = services.handle();
            let ids = handle.retrieve_service_ids().await.unwrap();
            handle.start_service_sequence(ids).await.unwrap();
            let storage = StorageApi::new(
                handle
                    .relay::<StorageService<RuntimeServiceId>>()
                    .await
                    .unwrap(),
            );

            let blocks = store_chain(&storage, slots, lost).await;
            Self {
                storage,
                blocks,
                _services: services,
                _db: db,
            }
        }

        /// The slots of the blocks served in the range.
        async fn read(
            &self,
            range: std::ops::RangeInclusive<u64>,
            limit: usize,
            descending: bool,
        ) -> Result<Vec<u64>, Error> {
            let &(lib_slot, lib) = self.blocks.last().unwrap();
            let chain_info = CryptarchiaInfo {
                lib,
                lib_slot,
                tip: lib,
                slot: lib_slot,
                height: self.blocks.len() as u64,
                state: State::Online,
            };
            let blocks = fetch_and_load_immutable_blocks(
                &self.storage,
                &chain_info,
                (*range.start()).into(),
                (*range.end()).into(),
                limit,
                descending,
            )
            .await?;
            Ok(blocks
                .iter()
                .map(|block| block.block.header().slot().into_inner())
                .collect())
        }
    }

    /// A final chain in the storage of the node's own runtime, the only service
    /// of it that is started: the chunked range reads through the node's
    /// `Handle`, which only that runtime has.
    struct NodeChain {
        handle: Handle,
        info: CryptarchiaInfo,
        blocks: Vec<(Slot, HeaderId)>,
        _node: Overwatch<crate::RuntimeServiceId>,
        _state: TempDir,
    }

    impl NodeChain {
        /// See [`store_chain`].
        async fn new(slots: &[u64], lost: &[u64]) -> Self {
            let state = TempDir::new().unwrap();
            let configs = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
            let mut user: UserConfig = deserialize_value_at_path(
                &configs.join("standalone-node-config.yaml"),
                OnUnknownKeys::Fail,
            )
            .unwrap();
            user.state.base_folder = state.path().to_owned();
            let deployment: DeploymentSettings = deserialize_value_at_path(
                &configs.join("standalone-deployment-config.yaml"),
                OnUnknownKeys::Fail,
            )
            .unwrap();
            let chain_id = deployment.chain_id();
            let fork_digests = deployment.fork_digests();
            let node = run_node_from_config(
                RunConfig { user, deployment },
                Some(tokio::runtime::Handle::current()),
            )
            .unwrap();
            node.handle()
                .start_service::<crate::StorageService>()
                .await
                .unwrap();
            let handle = Handle::new(node.handle().clone(), chain_id, fork_digests);

            let storage = StorageApi::from_overwatch_handle(&handle).await.unwrap();
            let blocks = store_chain(&storage, slots, lost).await;
            let &(lib_slot, lib) = blocks.last().unwrap();
            Self {
                handle,
                info: CryptarchiaInfo {
                    lib,
                    lib_slot,
                    tip: lib,
                    slot: lib_slot,
                    height: blocks.len() as u64,
                    state: State::Online,
                },
                blocks,
                _node: node,
                _state: state,
            }
        }

        fn id_at(&self, slot: u64) -> HeaderId {
            let (_, id) = self.blocks.iter().find(|(s, _)| *s == slot.into()).unwrap();
            *id
        }

        /// The response to a range of slots 10 to 40 in chunks of one block, as
        /// the handler makes it.
        async fn respond(&self, descending: bool) -> Response {
            let (from, to) = (Slot::new(10), Slot::new(40));
            let first_chunk = match get_blocks_in_slot_range_with_snapshot(
                &self.handle,
                from,
                to,
                descending,
                NonZeroUsize::MIN,
                true,
                &self.info,
            )
            .await
            {
                Ok(first_chunk) => first_chunk,
                Err(error) => return error.into_response(),
            };
            assert_eq!(first_chunk.len(), 1);
            let stream = build_blocks_stream(
                self.handle.clone(),
                self.info.clone(),
                first_chunk,
                from,
                to,
                descending,
                Some(Slot::new(if descending { 39 } else { 11 })),
                3,
                1,
                true,
            );
            from_checked_stream(stream.map(|block| {
                block
                    .map(ApiProcessedBlockEventOwned::from)
                    .map_err(DynError::from)
            }))
        }
    }

    async fn next_id(body: &mut BodyDataStream) -> serde_json::Value {
        let line = body.next().await.unwrap().unwrap();
        let mut event: serde_json::Value = serde_json::from_slice(&line).unwrap();
        event["block"]["header"]["id"].take()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn checked_chunked_storage_range_preserves_errors() {
        for descending in [false, true] {
            let mut slots = [10, 20, 30, 40];
            if descending {
                slots.reverse();
            }

            // Whole: every block, in order, then a clean end.
            let chain = NodeChain::new(&[10, 20, 30, 40], &[]).await;
            let response = chain.respond(descending).await;
            assert_eq!(response.status(), StatusCode::OK);
            let mut body = response.into_body().into_data_stream();
            for slot in slots {
                assert_eq!(next_id(&mut body).await, json!(chain.id_at(slot)));
            }
            assert!(body.next().await.is_none());

            // A body lost in the first chunk: no headers are out yet, so the
            // request itself fails.
            let chain = NodeChain::new(&[10, 20, 30, 40], &[slots[0]]).await;
            let response = chain.respond(descending).await;
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

            // A body lost in a later chunk: the blocks before it, then an error
            // in place of a clean end, and nothing after it.
            for lost in 1..slots.len() {
                let chain = NodeChain::new(&[10, 20, 30, 40], &[slots[lost]]).await;
                let response = chain.respond(descending).await;
                assert_eq!(response.status(), StatusCode::OK);
                let mut body = response.into_body().into_data_stream();
                for slot in &slots[..lost] {
                    assert_eq!(next_id(&mut body).await, json!(chain.id_at(*slot)));
                }
                let error = body.next().await.unwrap().unwrap_err().to_string();
                let id = chain.id_at(slots[lost]).to_string();
                assert!(error.contains(&id), "{error}");
                assert!(body.next().await.is_none());
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_range_holds_every_block_indexed_in_it() {
        let chain = FinalChain::new(&[10, 20, 30, 40], &[]).await;
        assert_eq!(
            chain.read(10..=40, 100, false).await.unwrap(),
            [10, 20, 30, 40]
        );
        assert_eq!(chain.read(11..=39, 100, false).await.unwrap(), [20, 30]);
        assert_eq!(
            chain.read(10..=40, 100, true).await.unwrap(),
            [40, 30, 20, 10]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_range_with_no_block_is_empty() {
        // Whatever is lost around it.
        for lost in [&[][..], &[20, 30]] {
            let chain = FinalChain::new(&[10, 20, 30, 40], lost).await;
            assert_eq!(
                chain.read(21..=29, 100, false).await.unwrap(),
                Vec::<u64>::new()
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_lost_body_fails_the_ranges_it_is_in() {
        for lost in [10, 20, 40] {
            let chain = FinalChain::new(&[10, 20, 30, 40], &[lost]).await;
            // In the middle, at either end, alone, and in both orders.
            for range in [1..=40, lost..=40, 10..=lost, lost..=lost] {
                for descending in [false, true] {
                    let error = chain
                        .read(range.clone(), 100, descending)
                        .await
                        .unwrap_err();
                    let id = chain.blocks.iter().find(|(slot, _)| *slot == lost.into());
                    assert!(
                        matches!(&error, Error::Internal(error) if error.to_string().contains(&id.unwrap().1.to_string())),
                        "slot {lost} lost, slots {range:?}: {error:?}"
                    );
                }
            }
            assert_eq!(chain.read(30..=30, 100, false).await.unwrap(), [30]);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_body_lost_past_the_limit_does_not_matter() {
        let chain = FinalChain::new(&[10, 20, 30, 40], &[30]).await;
        assert_eq!(chain.read(1..=40, 2, false).await.unwrap(), [10, 20]);
        assert_eq!(chain.read(1..=40, 1, true).await.unwrap(), [40]);
        chain.read(1..=40, 3, false).await.unwrap_err();
        chain.read(1..=40, 2, true).await.unwrap_err();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn genesis_is_left_out_of_a_range() {
        let chain = FinalChain::new(&[10, 20], &[]).await;
        for limit in [1, 2, 100] {
            let expected = &[10, 20][..limit.min(2)];
            assert_eq!(chain.read(0..=20, limit, false).await.unwrap(), expected);
        }
        assert_eq!(chain.read(0..=20, 100, true).await.unwrap(), [20, 10]);
        assert_eq!(
            chain.read(0..=0, 100, false).await.unwrap(),
            Vec::<u64>::new()
        );
    }
}
