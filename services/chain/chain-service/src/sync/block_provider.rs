use std::{
    collections::{HashSet, VecDeque},
    fmt::Debug,
    num::NonZeroUsize,
    ops::RangeInclusive,
};

use bytes::Bytes;
use futures::{stream, stream::BoxStream};
use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_core::{
    block::Block,
    header::HeaderId,
    mantle::{
        TxHash,
        traits::{Hashable, StorageSize},
    },
};
use lb_cryptarchia_engine::{Branch, Slot};
use lb_cryptarchia_sync::{BlocksProviderResponse, BlocksUnavailableReason, ProviderResponse};
use lb_log_targets::chain;
use lb_storage_service::api::StorageApi;
use overwatch::DynError;
use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;
use tokio::sync::mpsc::Sender;
use tracing::{debug, error};

use crate::sync::config::BlockProviderConfig;

const LOG_TARGET: &str = chain::service::sync::BLOCK_PROVIDER;

#[derive(Debug, Error, Clone)]
pub enum GetBlocksError {
    #[error("Storage error: {0}")]
    Storage(String),
    #[error("Block not found in storage for header {0:?}")]
    BlockNotFound(HeaderId),
    #[error("Failed to find start block")]
    StartBlockNotFound,
    #[error("Invalid state: {0}")]
    InvalidState(String),
    #[error("Failed to send to channel: {0}")]
    SendError(String),
}

#[derive(Debug, Clone)]
struct BlockInfo {
    id: HeaderId,
    slot: Slot,
    location: BlockLocation,
}

#[derive(Debug, Clone, Eq, PartialEq)]
enum BlockLocation {
    Engine,
    Storage,
}

pub struct BlockProvider<Tx> {
    storage: StorageApi<Tx>,
    config: BlockProviderConfig,
}

impl<Tx> BlockProvider<Tx> {
    #[must_use]
    pub const fn new(storage: StorageApi<Tx>, config: BlockProviderConfig) -> Self {
        Self { storage, config }
    }
}

impl<Tx> BlockProvider<Tx>
where
    Tx: DeserializeOwned
        + BinaryEncode
        + BinaryDecode<Context = u32>
        + Hashable<Hash = TxHash>
        + StorageSize,
    Tx: Serialize + Clone + Eq + Send + Sync + 'static,
{
    /// Creates a block stream that leads from one of the [`known_blocks`]
    /// to the [`target_block`], and sends it to the [`reply_sender`].
    pub async fn reply_with_blocks(
        &self,
        cryptarchia: &lb_cryptarchia_engine::Cryptarchia<HeaderId>,
        target_block: HeaderId,
        known_blocks: &HashSet<HeaderId>,
        reply_sender: Sender<BlocksProviderResponse>,
    ) {
        debug!(
            target: LOG_TARGET,
            "Providing blocks:
            target_block={target_block:?},
            known_blocks={known_blocks:?},"
        );

        match self
            .block_stream(target_block, known_blocks, cryptarchia)
            .await
        {
            Ok(stream) => {
                let response = ProviderResponse::Available(stream);
                if let Err(e) = reply_sender.send(response).await {
                    error!(target: LOG_TARGET, "Failed to send blocks stream: {e}");
                }
            }
            Err(e) => {
                let reason = e.downcast_ref::<GetBlocksError>().map_or_else(
                    || {
                        error!(
                            target: LOG_TARGET,
                            "Failed to create a block stream: {e:?}"
                        );
                        BlocksUnavailableReason::Unknown
                    },
                    |err| match err {
                        GetBlocksError::BlockNotFound(id) => {
                            BlocksUnavailableReason::BlockNotFound(*id)
                        }
                        GetBlocksError::StartBlockNotFound => {
                            BlocksUnavailableReason::StartBlockNotFound
                        }
                        other => {
                            error!(target: LOG_TARGET, "Failed to create a block stream: {other}");
                            BlocksUnavailableReason::Unknown
                        }
                    },
                );
                Self::reply_with_error(reason, reply_sender).await;
            }
        }
    }

    /// Creates a block stream that leads from one of the [`known_blocks`]
    /// to the [`target_block`], in parent-to-child order.
    ///
    /// The stream includes at most `batch_size` blocks.
    /// The stream may or may not reach the [`target_block`].
    ///
    /// In any error case, [`GetBlocksError`] is returned.
    /// If the [`target_block`] is not found in the engine and the storage,
    /// [`GetBlocksError::BlockNotFound`] is returned.
    /// If none of the [`known_blocks`] is found in the engine and the storage,
    /// [`GetBlocksError::StartBlockNotFound`] is returned.
    async fn block_stream(
        &self,
        target_block: HeaderId,
        known_blocks: &HashSet<HeaderId>,
        cryptarchia: &lb_cryptarchia_engine::Cryptarchia<HeaderId>,
    ) -> Result<BoxStream<'static, Result<Bytes, DynError>>, DynError> {
        let path = self
            .find_path(cryptarchia, target_block, known_blocks)
            .await?;

        if let (Some(start_block), Some(end_block)) = (path.first(), path.last()) {
            debug!(
                target: LOG_TARGET,
                "Prepared block stream from {:?} to {:?} with {} path entries",
                start_block,
                end_block,
                path.len()
            );
        }

        let stream = self.stream_blocks_from_path(path);
        Ok(stream)
    }

    /// Creates a stream from a computed path of block IDs
    fn stream_blocks_from_path(
        &self,
        path: Vec<HeaderId>,
    ) -> BoxStream<'static, Result<Bytes, DynError>> {
        // Skip a block already known to the requester.
        let path = path.into_iter().skip(1);

        Box::pin(stream::try_unfold(
            (path, self.storage.clone()),
            async |(mut path, storage)| {
                let Some(id) = path.next() else {
                    return Ok::<_, DynError>(None);
                };
                let bytes = Self::load_block_bytes(id, &storage)
                    .await?
                    .ok_or(GetBlocksError::BlockNotFound(id))?;

                Ok(Some((bytes, (path, storage))))
            },
        ))
    }

    /// Finds the path from one of the known blocks to the target block
    async fn find_path(
        &self,
        cryptarchia: &lb_cryptarchia_engine::Cryptarchia<HeaderId>,
        target_block: HeaderId,
        known_blocks: &HashSet<HeaderId>,
    ) -> Result<Vec<HeaderId>, GetBlocksError> {
        let target_info = self.find_target_block(cryptarchia, target_block).await?;

        // Every block in the engine descends from the LIB, so it also has
        // every immutable block below the LIB as an ancestor.
        if target_info.location == BlockLocation::Storage
            && target_info.slot < cryptarchia.lib_branch().slot()
            && known_blocks
                .iter()
                .any(|id| cryptarchia.branches().get(id).is_some())
        {
            return Ok(vec![target_info.id]);
        }

        let start_info = self
            .find_optimal_start_block(cryptarchia, known_blocks, &target_info)
            .await?;

        self.compute_path_between_endpoints(cryptarchia, start_info, target_info)
            .await
    }

    /// Locates the target block and determines its slot and location
    async fn find_target_block(
        &self,
        cryptarchia: &lb_cryptarchia_engine::Cryptarchia<HeaderId>,
        target_block: HeaderId,
    ) -> Result<BlockInfo, GetBlocksError> {
        if let Some(target_branch) = cryptarchia.branches().get(&target_block) {
            return Ok(BlockInfo {
                id: target_block,
                slot: target_branch.slot(),
                location: BlockLocation::Engine,
            });
        }

        if let Some(target_storage_block) = self.load_immutable_block(target_block).await? {
            return Ok(BlockInfo {
                id: target_block,
                slot: target_storage_block.header().slot(),
                location: BlockLocation::Storage,
            });
        }

        Err(GetBlocksError::BlockNotFound(target_block))
    }

    /// Finds the optimal starting block from the given [`known_blocks`]
    /// for building a block stream that leads to the target block
    /// indicated by [`target_info`].
    ///
    /// This function first tries to find the optimal starting block
    /// from the engine, if the target block and some of the
    /// [`known_blocks`] are present in the engine.
    /// If not, it returns the most recent block among the [`known_blocks`]
    /// stored as immutable blocks in the storage.
    ///
    /// In any error case, [`GetBlocksError`] is returned.
    /// If the [`target_block`] is not found in the engine and the storage,
    /// [`GetBlocksError::BlockNotFound`] is returned.
    /// If none of the [`known_blocks`] is found in the engine and the storage,
    /// [`GetBlocksError::StartBlockNotFound`] is returned.
    async fn find_optimal_start_block(
        &self,
        cryptarchia: &lb_cryptarchia_engine::Cryptarchia<HeaderId>,
        known_blocks: &HashSet<HeaderId>,
        target_info: &BlockInfo,
    ) -> Result<BlockInfo, GetBlocksError> {
        if target_info.location == BlockLocation::Engine
            && let Some(start_info) =
                Self::find_optimal_start_block_from_engine(cryptarchia, known_blocks, target_info)?
        {
            return Ok(start_info);
        }

        self.find_optimal_start_block_from_storage(known_blocks)
            .await?
            .ok_or(GetBlocksError::StartBlockNotFound)
    }

    fn find_optimal_start_block_from_engine(
        cryptarchia: &lb_cryptarchia_engine::Cryptarchia<HeaderId>,
        known_blocks: &HashSet<HeaderId>,
        target_info: &BlockInfo,
    ) -> Result<Option<BlockInfo>, GetBlocksError> {
        let target_block = cryptarchia
            .branches()
            .get(&target_info.id)
            .ok_or(GetBlocksError::BlockNotFound(target_info.id))?;

        if let Some(lca) = Self::max_lca(cryptarchia, target_block, known_blocks) {
            return Ok(Some(BlockInfo {
                id: lca.id(),
                slot: lca.slot(),
                location: BlockLocation::Engine,
            }));
        }

        Ok(None)
    }

    async fn find_optimal_start_block_from_storage(
        &self,
        known_blocks: &HashSet<HeaderId>,
    ) -> Result<Option<BlockInfo>, GetBlocksError> {
        if let Some(immutable_block) = self
            .find_max_slot_immutable_block(known_blocks.iter().copied())
            .await?
        {
            return Ok(Some(BlockInfo {
                id: immutable_block.header().id(),
                slot: immutable_block.header().slot(),
                location: BlockLocation::Storage,
            }));
        }

        // Check if the genesis block is stored as immutable
        let maybe_genesis = self.find_immutable_genesis_block().await;

        if let Ok(Some(genesis_block_id)) = &maybe_genesis
            && !known_blocks.contains(&genesis_block_id.id)
        {
            return Ok(None);
        }

        maybe_genesis
    }

    async fn find_immutable_genesis_block(&self) -> Result<Option<BlockInfo>, GetBlocksError> {
        let genesis_block_id = self
            .scan_immutable_block_ids(
                Slot::genesis()..=Slot::genesis(),
                NonZeroUsize::new(1).expect("NonZeroUsize should be > 0"),
            )
            .await?
            .into_iter()
            .next()
            .ok_or(GetBlocksError::StartBlockNotFound)?;

        Ok(Some(BlockInfo {
            id: genesis_block_id,
            slot: Slot::genesis(),
            location: BlockLocation::Storage,
        }))
    }

    async fn compute_path_between_endpoints(
        &self,
        cryptarchia: &lb_cryptarchia_engine::Cryptarchia<HeaderId>,
        start_info: BlockInfo,
        target_info: BlockInfo,
    ) -> Result<Vec<HeaderId>, GetBlocksError> {
        // A later immutable known block has the immutable target as an ancestor.
        // The target is the common starting block and will be skipped in the stream.
        if start_info.location == BlockLocation::Storage
            && target_info.location == BlockLocation::Storage
            && start_info.slot > target_info.slot
        {
            return Ok(vec![target_info.id]);
        }

        // Add 1 because we remove first(known block) from the path
        let limit = self
            .config
            .batch_size
            .checked_add(1)
            .expect("batch_size + 1 must not overflow");

        match start_info.location {
            BlockLocation::Engine => {
                Self::compute_path_from_engine(cryptarchia, start_info.id, target_info.id, limit)
                    .map(Into::into)
            }

            BlockLocation::Storage => {
                self.compute_path_from_storage_and_engine(
                    cryptarchia,
                    start_info.slot,
                    target_info.id,
                    target_info.slot,
                    limit,
                )
                .await
            }
        }
    }

    fn compute_path_from_engine(
        cryptarchia: &lb_cryptarchia_engine::Cryptarchia<HeaderId>,
        start_block: HeaderId,
        target_block: HeaderId,
        limit: NonZeroUsize,
    ) -> Result<VecDeque<HeaderId>, GetBlocksError> {
        let mut path = VecDeque::new();
        let branches = cryptarchia.branches();

        let mut current = target_block;
        loop {
            path.push_front(current);

            if path.len() > limit.get() {
                path.pop_back();
            }

            if current == start_block {
                return Ok(path);
            }

            match branches.get(&current).map(Branch::parent) {
                Some(parent) => {
                    if parent == current {
                        return Err(GetBlocksError::InvalidState(format!(
                            "Genesis block reached before reaching start_block: {start_block:?}"
                        )));
                    }
                    current = parent;
                }
                None => {
                    return Err(GetBlocksError::InvalidState(format!(
                        "Couldn't reach start_block: {start_block:?}"
                    )));
                }
            }
        }
    }

    /// Builds a list of block IDs using storage scan + engine path when needed
    async fn compute_path_from_storage_and_engine(
        &self,
        cryptarchia: &lb_cryptarchia_engine::Cryptarchia<HeaderId>,
        start_block_slot: Slot,
        target_block: HeaderId,
        target_block_slot: Slot,
        limit: NonZeroUsize,
    ) -> Result<Vec<HeaderId>, GetBlocksError> {
        let mut storage_path = self
            .scan_immutable_block_ids(start_block_slot..=target_block_slot, limit)
            .await?;

        if let Some(last_id) = storage_path.last()
            && *last_id == target_block
        {
            return Ok(storage_path);
        }

        let Some(remaining_limit) = NonZeroUsize::new(limit.get() - storage_path.len()) else {
            // If the limit is reached, return the storage path as is
            return Ok(storage_path);
        };

        let engine_path = Self::compute_path_from_engine(
            cryptarchia,
            cryptarchia.lib(),
            target_block,
            remaining_limit,
        )?;

        storage_path.extend(engine_path.iter());

        Ok(storage_path)
    }

    fn max_lca(
        cryptarchia: &lb_cryptarchia_engine::Cryptarchia<HeaderId>,
        target_branch: &Branch<HeaderId>,
        known_blocks: &HashSet<HeaderId>,
    ) -> Option<Branch<HeaderId>> {
        let branches = cryptarchia.branches();
        known_blocks
            .iter()
            .filter_map(|known| {
                let known_branch = branches.get(known)?;
                branches.lca(known_branch, target_branch)
            })
            .max_by_key(|branch| branch.length())
            .cloned()
    }

    async fn find_max_slot_immutable_block(
        &self,
        ids: impl Iterator<Item = HeaderId>,
    ) -> Result<Option<Block<Tx>>, GetBlocksError> {
        Ok(self
            .load_immutable_blocks(ids)
            .await?
            .iter()
            .max_by_key(|block| block.header().slot())
            .cloned())
    }

    async fn load_immutable_blocks(
        &self,
        ids: impl Iterator<Item = HeaderId>,
    ) -> Result<Vec<Block<Tx>>, GetBlocksError> {
        let mut blocks = Vec::new();
        for id in ids {
            if let Some(block) = self.load_immutable_block(id).await? {
                blocks.push(block);
            }
        }

        Ok(blocks)
    }

    /// Loads an immutable block by its ID from the storage.
    /// If the block is not found, or if it is not stored as immutable,
    /// returns [`None`].
    async fn load_immutable_block(
        &self,
        id: HeaderId,
    ) -> Result<Option<Block<Tx>>, GetBlocksError> {
        let Some(block) = Self::load_block(id, &self.storage).await? else {
            return Ok(None);
        };

        match self
            .storage
            .get_immutable_block_id(block.header().slot())
            .await
            .map_err(|error| GetBlocksError::Storage(error.to_string()))?
        {
            Some(immutable_id) if immutable_id == id => Ok(Some(block)),
            Some(_) | None => Ok(None),
        }
    }

    async fn load_block(
        id: HeaderId,
        storage: &StorageApi<Tx>,
    ) -> Result<Option<Block<Tx>>, GetBlocksError> {
        storage
            .try_get_block(&id)
            .await
            .map_err(|error| GetBlocksError::Storage(error.to_string()))
    }

    async fn load_block_bytes(
        id: HeaderId,
        storage: &StorageApi<Tx>,
    ) -> Result<Option<Bytes>, GetBlocksError> {
        storage
            .get_block_bytes(&id)
            .await
            .map_err(|error| GetBlocksError::Storage(error.to_string()))
    }

    async fn scan_immutable_block_ids(
        &self,
        slot_range: RangeInclusive<Slot>,
        limit: NonZeroUsize,
    ) -> Result<Vec<HeaderId>, GetBlocksError> {
        self.storage
            .scan_immutable_block_ids(slot_range, limit, false)
            .await
            .map_err(|error| GetBlocksError::Storage(error.to_string()))
    }

    async fn reply_with_error(
        reason: BlocksUnavailableReason,
        reply_sender: Sender<BlocksProviderResponse>,
    ) {
        if let BlocksUnavailableReason::BlockNotFound(target) = &reason {
            error!(
                target: LOG_TARGET,
                ?target,
                "Failed to create a block stream: requested target block is unavailable"
            );
        } else {
            error!(target: LOG_TARGET, reason = %reason, "Failed to create a block stream");
        }

        if let Err(e) = reply_sender
            .send(ProviderResponse::Unavailable { reason })
            .await
            .map_err(|_| GetBlocksError::SendError("Failed to send error response".to_owned()))
        {
            error!(target: LOG_TARGET, "Failed to send error response: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, num::NonZero};

    use futures::StreamExt as _;
    use lb_core::{
        block::{BlockTransactions, UncleHeaders},
        crypto::ZkHasher,
        events::Events,
        mantle::{
            Note,
            ledger::{Utxo, verification_mode::StandardMode},
            ops::leader_claim::VoucherCm,
            transactions::{Ops, SignedOps, states::Unverified},
        },
        proofs::leader_proof::{LeaderPrivate, LeaderPublic},
    };
    use lb_cryptarchia_engine::{Config, UncleSlots};
    use lb_groth16::Fr;
    use lb_key_management_system_keys::keys::{Ed25519Key, UnsecuredZkKey};
    use lb_storage_service::{StorageMsg, StorageService, rocksdb::RocksBackendSettings};
    use lb_utils::math::ProperFraction;
    use lb_utxotree::UtxoTree;
    use overwatch::{
        derive_services,
        overwatch::{OverwatchRunner, Shutdown},
        services::relay::OutboundRelay,
    };
    use tempfile::TempDir;
    use tokio::{
        runtime::Handle,
        sync::{mpsc, oneshot},
    };

    use super::*;

    #[tokio::test]
    async fn test_only_engine_path() {
        let mut env = TestEnv::new().await;

        let ids = env.setup_chain_with_blocks(10).await;
        let known_blocks = HashSet::from([ids[1], ids[3], ids[6]]);
        let target_block = *ids.last().unwrap();

        // Should start from the most recent known block (ids[6]) but skip it in
        // result
        let expected = ids[7..=9].to_vec();
        env.retrieve_and_validate_blocks(target_block, &known_blocks, &expected)
            .await;
    }

    #[tokio::test]
    async fn test_only_storage_path() {
        let env = TestEnv::new().await;

        let ids = env.create_storage_only_blocks(8).await;

        let known_blocks = HashSet::from([ids[2]]);
        let target_block = ids[6];
        let expected = ids[3..=6].to_vec();

        env.retrieve_and_validate_blocks(target_block, &known_blocks, &expected)
            .await;
    }

    #[tokio::test]
    async fn test_immutable_target_with_known_immutable_descendant() {
        let env = TestEnv::new().await;
        let ids = env.create_storage_only_blocks(3).await;

        for known_blocks in [HashSet::from([ids[2]]), HashSet::from([ids[0], ids[2]])] {
            let mut stream = env
                .provider
                .block_stream(ids[1], &known_blocks, &env.cryptarchia)
                .await
                .expect("A known immutable descendant should yield an available stream");

            assert!(stream.next().await.is_none());
        }
    }

    #[tokio::test]
    async fn test_immutable_target_with_known_in_memory_descendant() {
        let mut env = TestEnv::new().await;
        let ids = env.setup_chain_with_blocks(4).await;
        env.cryptarchia = env.cryptarchia.online().0;

        let parent = ids[3];
        let slot = Slot::from(5);
        let descendant = env
            .build_block_with_parent(parent, slot)
            .expect("The descendant block should be valid");
        let descendant_id = descendant.header().id();
        env.cryptarchia
            .receive_block(descendant_id, parent, slot, UncleSlots::default())
            .expect("The descendant should be in the engine");
        env.store_block_only(&descendant, descendant_id).await;

        let mut stream = env
            .provider
            .block_stream(ids[0], &HashSet::from([descendant_id]), &env.cryptarchia)
            .await
            .expect("A known descendant of the LIB should yield an available stream");

        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn test_storage_stream_reports_missing_block() {
        let env = TestEnv::new().await;
        let ids = env.create_storage_only_blocks(4).await;
        let mut stream = env
            .provider
            .block_stream(ids[3], &HashSet::from([ids[0]]), &env.cryptarchia)
            .await
            .expect("The immutable index should provide the block path");

        env.provider
            .storage
            .remove_block(ids[2])
            .await
            .expect("Removing the block should succeed")
            .expect("The block should exist before removal");

        assert!(matches!(stream.next().await, Some(Ok(_))));
        let error = stream
            .next()
            .await
            .expect("The missing block should yield a stream item")
            .expect_err("The missing block should produce an error");
        assert!(matches!(
            error.downcast_ref::<GetBlocksError>(),
            Some(GetBlocksError::BlockNotFound(id)) if *id == ids[2]
        ));
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn test_storage_block_at_immutable_slot_must_match_immutable_id() {
        let env = TestEnv::new().await;

        let ids = env.create_storage_only_blocks(3).await;
        let stale_block = env
            .build_block_with_parent(ids[0], Slot::from(3))
            .expect("stale block should be valid");

        let stale_block_id = stale_block.header().id();
        assert_ne!(stale_block_id, ids[2]);

        env.store_block_only(&stale_block, stale_block_id).await;

        let known_blocks = HashSet::from([ids[0]]);
        env.test_error_scenario(
            stale_block_id,
            &known_blocks,
            BlocksUnavailableReason::BlockNotFound(stale_block_id),
        )
        .await;
    }

    #[tokio::test]
    async fn test_storage_to_engine_hybrid_path() {
        let mut env = TestEnv::new().await;

        let storage_blocks = env.create_storage_only_blocks(5).await;
        let engine_blocks = env.create_engine_only_blocks(3).await;

        let known_blocks = HashSet::from([storage_blocks[2]]);
        let target_block = engine_blocks[1];

        let expected = vec![
            storage_blocks[3],
            storage_blocks[4],
            engine_blocks[0],
            engine_blocks[1],
        ];

        env.retrieve_and_validate_blocks(target_block, &known_blocks, &expected)
            .await;
    }

    #[tokio::test]
    async fn test_error_target_not_found() {
        let mut env = TestEnv::new().await;
        let ids = env.setup_chain_with_blocks(5).await;

        let known_blocks = HashSet::from([ids[0]]);
        let fake_target = HeaderId::from([99u8; 32]);

        env.test_error_scenario(
            fake_target,
            &known_blocks,
            BlocksUnavailableReason::BlockNotFound(fake_target),
        )
        .await;
    }

    #[tokio::test]
    async fn test_error_known_blocks_not_found() {
        let mut env = TestEnv::new().await;
        let ids = env.setup_chain_with_blocks(5).await;

        let fake_known = HashSet::from([HeaderId::from([98u8; 32]), HeaderId::from([97u8; 32])]);
        let target_block = ids[4];

        env.test_error_scenario(
            target_block,
            &fake_known,
            BlocksUnavailableReason::StartBlockNotFound,
        )
        .await;
    }

    #[tokio::test]
    async fn test_error_all_blocks_nonexistent() {
        let env = TestEnv::new().await;

        let fake_target_block = HeaderId::from([88u8; 32]);
        let known_blocks = HashSet::from([HeaderId::from([99u8; 32])]);

        env.test_error_scenario(
            fake_target_block,
            &known_blocks,
            BlocksUnavailableReason::BlockNotFound(fake_target_block),
        )
        .await;
    }

    #[tokio::test]
    async fn test_path_length_limit() {
        let mut env = TestEnv::new().await;

        let long_chain = env.setup_chain_with_blocks(TEST_BATCH_SIZE.get() + 1).await;

        let known_blocks = HashSet::from([long_chain[0]]);
        let target_block = *long_chain.last().unwrap();

        let retrieved_blocks = env
            .retrieve_blocks_from_provider(target_block, &known_blocks)
            .await;

        assert_eq!(
            retrieved_blocks.len(),
            TEST_BATCH_SIZE.get(),
            "Retrieved blocks should not exceed batch_size minus the skipped known block"
        );
    }

    const TEST_BATCH_SIZE: NonZeroUsize =
        NonZeroUsize::new(1000).expect("TEST_BATCH_SIZE must be non-zero");

    #[derive_services(panic_policy = Shutdown)]
    pub struct TestServices {
        pub storage: StorageService<RuntimeServiceId>,
    }

    type TestBlock = (
        Block<SignedOps<Unverified, StandardMode>>,
        HeaderId,
        HeaderId,
        Slot,
    );

    #[expect(dead_code, reason = "Fix in a separate PR")]
    struct TestEnv {
        service: overwatch::overwatch::Overwatch<RuntimeServiceId>,
        storage_relay: OutboundRelay<StorageMsg>,
        cryptarchia: lb_cryptarchia_engine::Cryptarchia<HeaderId>,
        proof: lb_core::proofs::leader_proof::Groth16LeaderProof,
        provider: BlockProvider<SignedOps<Unverified, StandardMode>>,
    }

    impl TestEnv {
        async fn new() -> Self {
            let (service, storage_relay) = Self::setup_storage().await;
            let cryptarchia = Self::new_cryptarchia(
                HeaderId::from([0; 32]),
                ProperFraction::new(1, 10.try_into().unwrap()).unwrap(),
            );
            let proof = Self::make_test_proof(&cryptarchia);
            let provider = BlockProvider::new(
                StorageApi::new(storage_relay.clone()),
                BlockProviderConfig {
                    batch_size: TEST_BATCH_SIZE,
                },
            );

            Self {
                service,
                storage_relay,
                cryptarchia,
                proof,
                provider,
            }
        }

        async fn setup_storage() -> (
            overwatch::overwatch::Overwatch<RuntimeServiceId>,
            OutboundRelay<StorageMsg>,
        ) {
            let temp_path = TempDir::new().unwrap();
            let service = OverwatchRunner::<TestServices>::run(
                TestServicesServiceSettings {
                    storage: RocksBackendSettings {
                        db_path: temp_path.path().to_path_buf(),
                        read_only: false,
                        column_family: None,
                    },
                },
                Some(Handle::current()),
            )
            .unwrap();

            let service_ids = service.handle().retrieve_service_ids().await.unwrap();
            service
                .handle()
                .start_service_sequence(service_ids)
                .await
                .unwrap();

            let storage_relay = service
                .handle()
                .relay::<StorageService<RuntimeServiceId>>()
                .await
                .expect("Relay connection with StorageService should succeed");

            (service, storage_relay)
        }

        fn create_block_sequence(&self, count: usize, slot_offset: u64) -> Vec<TestBlock> {
            let mut blocks = Vec::new();
            let mut prev_header = HeaderId::from([0u8; 32]);

            for i in 0..count {
                // Genesis slot is not allowed for normal blocks
                let slot = Slot::from(slot_offset + (i + 1) as u64);
                let block = self
                    .build_block_with_parent(prev_header, slot)
                    .expect("Failed to build block with parent");
                let header_id = block.header().id();

                blocks.push((block, header_id, prev_header, slot));
                prev_header = header_id;
            }

            blocks
        }

        async fn setup_chain_with_blocks(&mut self, count: usize) -> Vec<HeaderId> {
            let blocks = self.create_block_sequence(count, 0);
            let mut ids = Vec::new();

            for (block, header_id, prev_header, slot) in blocks {
                self.add_block(&block, header_id, prev_header, slot).await;
                ids.push(header_id);
            }

            ids
        }

        async fn create_storage_only_blocks(&self, count: usize) -> Vec<HeaderId> {
            let blocks = self.create_block_sequence(count, 0);
            let mut ids = Vec::new();

            for (block, header_id, _prev_header, slot) in blocks {
                self.store_block_in_storage(&block, header_id, slot).await;
                ids.push(header_id);
            }

            ids
        }

        async fn create_engine_only_blocks(&mut self, count: usize) -> Vec<HeaderId> {
            let blocks = self.create_block_sequence(count, 100);
            let mut ids = Vec::new();

            for (i, (block, header_id, prev_header, slot)) in blocks.iter().enumerate() {
                if i == 0 {
                    self.cryptarchia = Self::new_cryptarchia(
                        *header_id,
                        self.cryptarchia
                            .era_schedule()
                            .genesis()
                            .parameters
                            .slot_activation_coeff(),
                    );
                }

                if i > 0 {
                    self.cryptarchia
                        .receive_block(*header_id, *prev_header, *slot, UncleSlots::default())
                        .expect("Failed to add block to cryptarchia");
                }

                // Store in storage but NOT as immutable storage
                self.store_block_only(block, *header_id).await;
                ids.push(*header_id);
            }

            ids
        }

        fn build_block_with_parent(
            &self,
            prev_header: HeaderId,
            slot: Slot,
        ) -> Option<Block<SignedOps<Unverified, StandardMode>>> {
            let dummy_signing_key = Ed25519Key::from_bytes(&[1u8; 32]);
            Block::create(
                prev_header,
                slot,
                UncleHeaders::empty(),
                self.proof.clone(),
                BlockTransactions::empty(),
                u32::MAX,
                &dummy_signing_key,
            )
            .ok()
        }

        async fn add_block(
            &mut self,
            block: &Block<SignedOps<Unverified, StandardMode>>,
            header_id: HeaderId,
            prev_header: HeaderId,
            slot: Slot,
        ) {
            self.cryptarchia
                .receive_block(header_id, prev_header, slot, UncleSlots::default())
                .expect("Failed to add block to cryptarchia");

            self.store_block_in_storage(block, header_id, slot).await;
        }

        async fn store_block_only(
            &self,
            block: &Block<SignedOps<Unverified, StandardMode>>,
            header_id: HeaderId,
        ) {
            let parent_id = block.header().parent();
            let (sender, receiver) = oneshot::channel();

            self.storage_relay
                .send(StorageMsg::StoreBlockDataAndRecovery {
                    header_id,
                    parent_id,
                    block: Bytes::from(block.encode_to_vec()),
                    events: Events::new().try_into().unwrap(),
                    immutable_ids: BTreeMap::new(),
                    recovery_writes: Vec::new(),
                    response_tx: sender,
                })
                .await
                .expect("Failed to store block");

            receiver
                .await
                .expect("Failed to receive store block response")
                .expect("Failed to store block");
        }

        async fn store_block_in_storage(
            &self,
            block: &Block<SignedOps<Unverified, StandardMode>>,
            header_id: HeaderId,
            slot: Slot,
        ) {
            // Store block
            self.store_block_only(block, header_id).await;
            let (sender, receiver) = oneshot::channel();

            // Mark as immutable
            self.storage_relay
                .send(StorageMsg::StoreImmutableBlockIdsAndRecovery {
                    ids: BTreeMap::from([(slot, header_id)]),
                    recovery_writes: Vec::new(),
                    response_tx: sender,
                })
                .await
                .expect("Failed to store immutable block id");

            receiver
                .await
                .expect("Failed to receive store immutable block id response")
                .expect("Failed to store immutable block id");
        }

        async fn retrieve_blocks_from_provider(
            &self,
            target_block: HeaderId,
            known_blocks: &HashSet<HeaderId>,
        ) -> Vec<HeaderId> {
            let (tx, mut rx) = mpsc::channel(1);

            self.provider
                .reply_with_blocks(&self.cryptarchia, target_block, known_blocks, tx)
                .await;

            let mut blocks = Vec::new();
            if let Some(ProviderResponse::Available(mut stream)) = rx.recv().await {
                while let Some(res) = &stream.next().await {
                    if let Ok(bytes) = &res {
                        let block: Block<SignedOps<Unverified, StandardMode>> =
                            Block::decode_all(bytes, &(u8::MAX, u32::MAX, (u16::MAX, u32::MAX)))
                                .unwrap();
                        blocks.push(block.header().id());
                    } else {
                        break;
                    }
                }
            }
            blocks
        }

        async fn retrieve_and_validate_blocks(
            &self,
            target_block: HeaderId,
            known_blocks: &HashSet<HeaderId>,
            expected_blocks: &[HeaderId],
        ) {
            let retrieved_blocks = self
                .retrieve_blocks_from_provider(target_block, known_blocks)
                .await;

            assert_eq!(
                retrieved_blocks, expected_blocks,
                "Retrieved blocks should match expected blocks in order"
            );
        }

        async fn test_error_scenario(
            &self,
            target_block: HeaderId,
            known_blocks: &HashSet<HeaderId>,
            expected_reason: BlocksUnavailableReason,
        ) {
            let (tx, mut rx) = mpsc::channel(1);
            self.provider
                .reply_with_blocks(&self.cryptarchia, target_block, known_blocks, tx)
                .await;

            let (error_occurred, actual_outcome) = if let Some(response) = rx.recv().await {
                match response {
                    ProviderResponse::Unavailable { reason } => {
                        (reason == expected_reason, format!("Unavailable({reason})"))
                    }
                    ProviderResponse::Available(mut stream) => match stream.next().await {
                        Some(Ok(bytes)) => {
                            let block = Block::<Ops>::decode_all(
                                &bytes,
                                &(u8::MAX, u32::MAX, (u16::MAX, u32::MAX)),
                            )
                            .unwrap();
                            (
                                false,
                                format!("Available(first_block={:?})", block.header().id()),
                            )
                        }
                        Some(Err(err)) => (false, format!("Available(first_err={err})")),
                        None => (false, "Available(empty_stream)".to_owned()),
                    },
                }
            } else {
                (false, "No response received".to_owned())
            };

            assert!(
                error_occurred,
                "Expected {expected_reason} but got {actual_outcome}",
            );
        }

        fn make_test_proof(
            cryptarchia: &lb_cryptarchia_engine::Cryptarchia<HeaderId>,
        ) -> lb_core::proofs::leader_proof::Groth16LeaderProof {
            let leader_sk = UnsecuredZkKey::zero();
            let utxo = Utxo {
                op_id: [1u8; 32],
                output_index: 0,
                note: Note::new(1000, leader_sk.to_public_key()),
            };
            let utxo_tree = UtxoTree::<_, _, ZkHasher>::new().insert(utxo.id(), utxo).0;
            let utxo_tree_root = utxo_tree.root();
            let utxo_merkle_path = utxo_tree.path(&utxo.id()).expect("note must exist in tree");
            let (lottery_0, lottery_1) = cryptarchia
                .era_schedule()
                .genesis()
                .parameters
                .lottery_constants()
                .compute_lottery_values(1000);

            // We grind the nonce here to find a winning PoL
            let public_inputs = {
                let mut nonce = 0;
                while nonce < 1000 {
                    let inputs = LeaderPublic::new(
                        utxo_tree_root,
                        utxo_tree_root,
                        Fr::from(nonce),
                        0,
                        lottery_0,
                        lottery_1,
                    );

                    if inputs.check_winning(utxo.note.value, *utxo.id().as_fr(), *leader_sk.as_fr())
                    {
                        break;
                    }

                    nonce += 1;
                }
                LeaderPublic::new(
                    utxo_tree_root,
                    utxo_tree_root,
                    Fr::from(nonce),
                    0,
                    lottery_0,
                    lottery_1,
                )
            };

            let private_inputs = LeaderPrivate::new(
                public_inputs,
                utxo,
                &utxo_merkle_path, // aged path
                &utxo_merkle_path, // latest path
                *leader_sk.as_fr(),
                &Ed25519Key::from_bytes(&[1u8; 32]).public_key(),
            );

            lb_core::proofs::leader_proof::Groth16LeaderProof::prove(
                private_inputs,
                VoucherCm::default(),
            )
            .expect("Proof generation should succeed")
        }

        fn new_cryptarchia(
            lib: HeaderId,
            slot_activation_coeff: ProperFraction,
        ) -> lb_cryptarchia_engine::Cryptarchia<HeaderId> {
            <lb_cryptarchia_engine::Cryptarchia<_>>::from_lib(
                lib,
                lib,
                crate::tests::single_consensus_era(Config::new(
                    NonZero::new(1).unwrap(),
                    slot_activation_coeff,
                    1f64.try_into().expect("1 > 0"),
                    12.try_into().unwrap(),
                    4,
                )),
                lb_cryptarchia_engine::State::Bootstrapping,
                0.into(),
                0,
                UncleSlots::default(),
            )
        }
    }
}
