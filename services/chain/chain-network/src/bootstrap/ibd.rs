use std::{
    collections::{HashMap, HashSet},
    fmt::Debug,
    hash::Hash,
    marker::PhantomData,
    time::Duration,
};

use backon::{ExponentialBuilder, Retryable as _};
use futures::{
    StreamExt as _,
    future::{join_all, try_join_all},
};
use lb_chain_service::api::{CryptarchiaServiceApi, CryptarchiaServiceData};
use lb_core::{
    block::Block,
    header::HeaderId,
    mantle::{
        ledger::verification_mode::StandardMode,
        traits::{SignedMantleTx, StorageSize},
        transactions::{hash::TxHash, states::Preverified},
    },
};
use lb_cryptarchia_sync::TipResponse;
use lb_log_targets::chain;
use lb_tx_service::backend::RecoverableMempool;
use overwatch::DynError;
use tracing::{debug, error, info, trace, warn};

use crate::{
    Error as ChainError, IbdConfig, OrphanConfig,
    ingestion::UncleDownloadStart,
    mempool::adapter::MempoolAdapter,
    network::{NetworkAdapter, ended_with_its_era},
    sync::{local_tips::LocalTips, orphan_handler::OrphanBlocksDownloader},
};

const LOG_TARGET: &str = chain::network::bootstrap::IBD;

pub trait IbdBlockProcessor<B> {
    /// The known blocks of the local tree, which each request for blocks
    /// reads when it is built.
    fn local_tips(&self) -> LocalTips;
    async fn process_block(&mut self, block: B) -> Result<(), Error>;
    async fn has_processed_block(&self, header: HeaderId) -> Result<bool, Error>;
    /// Downloads the uncles that the node lacks, as Downloading Uncles
    /// defines.
    fn download_missing_uncles(&mut self);
}

pub struct ChainNetworkIbdBlockProcessor<Cryptarchia, Mempool>
where
    Cryptarchia: CryptarchiaServiceData,
    Mempool:
        RecoverableMempool<BlockId = HeaderId, Key = TxHash, Item = Cryptarchia::Tx> + Send + Sync,
{
    pub cryptarchia: CryptarchiaServiceApi<Cryptarchia>,
    pub mempool_adapter: MempoolAdapter<Mempool::Item>,
    pub uncle_downloads: UncleDownloadStart,
}

impl<Cryptarchia, Mempool> IbdBlockProcessor<Block<Cryptarchia::Tx>>
    for ChainNetworkIbdBlockProcessor<Cryptarchia, Mempool>
where
    Cryptarchia: CryptarchiaServiceData,
    Cryptarchia::Tx: SignedMantleTx<Preverified, StandardMode> + StorageSize + Debug + Clone + Send,
    Mempool:
        RecoverableMempool<BlockId = HeaderId, Key = TxHash, Item = Cryptarchia::Tx> + Send + Sync,
{
    fn local_tips(&self) -> LocalTips {
        LocalTips::of(self.cryptarchia.clone())
    }

    async fn process_block(&mut self, block: Block<Cryptarchia::Tx>) -> Result<(), Error> {
        crate::apply_block_and_reconcile_mempool(block, &self.cryptarchia, &self.mempool_adapter)
            .await
            .map_err(Error::from)
    }

    async fn has_processed_block(&self, block_id: HeaderId) -> Result<bool, Error> {
        Ok(self.cryptarchia.has_block(block_id).await?)
    }

    fn download_missing_uncles(&mut self) {
        self.uncle_downloads.start();
    }
}

/// Initial Block Download.
///
/// Each round, IBD fetches the chain tip from every configured peer in
/// parallel, enqueues every fetched tip that is not yet in the local tree as
/// an orphan into the [`OrphanBlocksDownloader`], drains the downloader, then
/// re-fetches. IBD completes once every fetched tip is in the local tree or
/// has been given up on after `tip_download_max_attempts` rounds, and fails
/// if that leaves no tip in the local tree.
///
/// The orphan downloader fans out across connected and discovered peers,
/// so block downloads themselves are not restricted to the configured IBD
/// peer set.
pub struct InitialBlockDownload<NetAdapter, BlockProcessor, RuntimeServiceId> {
    block_processor: BlockProcessor,
    network: NetAdapter,
    _phantom: PhantomData<RuntimeServiceId>,
}

impl<NetAdapter, BlockProcessor, RuntimeServiceId>
    InitialBlockDownload<NetAdapter, BlockProcessor, RuntimeServiceId>
{
    pub const fn new(block_processor: BlockProcessor, network: NetAdapter) -> Self {
        Self {
            block_processor,
            network,
            _phantom: PhantomData,
        }
    }
}

impl<NetAdapter, BlockProcessor, RuntimeServiceId>
    InitialBlockDownload<NetAdapter, BlockProcessor, RuntimeServiceId>
where
    NetAdapter: NetworkAdapter<RuntimeServiceId> + Clone + Send + Sync + 'static,
    NetAdapter::PeerId: Copy + Clone + Eq + Hash + Debug + Send + Sync + Unpin + 'static,
    NetAdapter::Block: Clone + Debug + Send + Sync + Unpin + 'static,
    BlockProcessor: IbdBlockProcessor<NetAdapter::Block> + Send + Sync,
    RuntimeServiceId: Send + Sync + 'static,
{
    /// Runs IBD against the configured peers.
    ///
    /// # Returns
    /// - [`BlockProcessor`] if IBD caught up to every reachable IBD peer's tip.
    /// - [`Error::AllPeersFailed`] if no IBD peer returned a tip.
    pub async fn run(
        mut self,
        config: IbdConfig<NetAdapter::PeerId>,
        orphan_config: &OrphanConfig,
    ) -> Result<BlockProcessor, Error> {
        if config.peers.is_empty() {
            warn!(target: LOG_TARGET, "Skipping IBD as no peers are configured");
            return Ok(self.block_processor);
        }

        info!(
            target: LOG_TARGET,
            "Starting Initial Block Download with {} peers",
            config.peers.len()
        );

        self.download_blocks(config, orphan_config).await?;
        Ok(self.block_processor)
    }

    /// Start downloading blocks:
    /// 1. Fetch tips from configured peers
    /// 2. Enqueue tips into orphan downloader
    /// 3. Drain orphan downloader, downloading/applying blocks.
    /// 4. Start the downloads of the missing uncles.
    /// 5. Repeat 1~4 until all tips are present in the local tree or given up
    ///    on, failing with [`Error::AllTipsAbandoned`] if none is present
    ///
    /// Between each round, sleep for `config.round_delay` to not overload the
    /// configured peers with tip requests if the block downloads have been
    /// rejected from all peers immediately. Also, this delay gives the node
    /// time to discover new peers.
    async fn download_blocks(
        &mut self,
        config: IbdConfig<NetAdapter::PeerId>,
        orphan_config: &OrphanConfig,
    ) -> Result<(), Error> {
        let mut downloader = OrphanBlocksDownloader::new(
            self.network.clone(),
            self.block_processor.local_tips(),
            config
                .peers
                .len()
                .try_into()
                .expect("IBD peer set shouldn't be empty in this function"),
            orphan_config.max_rejected_cache_size,
        );

        let mut attempts: HashMap<HeaderId, usize> = HashMap::new();
        let mut given_up: HashSet<HeaderId> = HashSet::new();
        loop {
            let (synced, unsynced_tips) = self.collect_tips(&config).await?;
            attempts.retain(|tip, _| unsynced_tips.contains(tip));
            given_up.retain(|tip| unsynced_tips.contains(tip));
            let retryable_tips: HashSet<HeaderId> = unsynced_tips
                .iter()
                .copied()
                .filter(|tip| {
                    let attempt = attempts.entry(*tip).or_default();
                    if *attempt < config.tip_download_max_attempts {
                        *attempt += 1;
                        return true;
                    }
                    if given_up.insert(*tip) {
                        error!(target: LOG_TARGET, "giving up on tip {tip:?}: not downloaded after {attempt} rounds");
                    }
                    false
                })
                .collect();
            if retryable_tips.is_empty() {
                return finish(synced, unsynced_tips.len());
            }
            enqueue_tips(&mut downloader, retryable_tips);

            self.drain_downloader(&mut downloader).await;

            self.block_processor.download_missing_uncles();

            tokio::time::sleep(config.round_delay).await;
        }
    }

    /// Pulls every block from the orphan downloader, applying each to the
    /// block processor. Returns once the downloader has nothing more to yield.
    #[expect(clippy::cognitive_complexity, reason = "for readability")]
    async fn drain_downloader(
        &mut self,
        downloader: &mut OrphanBlocksDownloader<NetAdapter, RuntimeServiceId>,
    ) {
        debug!(target: LOG_TARGET, "draining downloads");

        // Use `timeout` because `downloader.next()` can stall forever if a
        // download fails and leaves the queue empty.
        // The timeout lets us re-check `should_poll` and exit cleanly in that
        // case. Also, the timeout is useful to give the node time for
        // peer discovery before starting the next IBD round.
        // TODO: improve `OrphanBlocksDownloader` to simplify this.
        while downloader.should_poll() {
            match tokio::time::timeout(Duration::from_secs(1), downloader.next()).await {
                Ok(Some(block)) => match self.block_processor.process_block(block).await {
                    Ok(()) => {}
                    Err(Error::BlockProcessing(ChainError::Cryptarchia(
                        lb_chain_service::api::ApiError::AlreadyApplied(header_id),
                    ))) => {
                        debug!(target: LOG_TARGET, ?header_id, "block already applied; continuing");
                    }
                    Err(err) => {
                        warn!(target: LOG_TARGET, ?err, "failed to process block; cancelling the download");
                        downloader.cancel_active_download();
                    }
                },
                Ok(None) => {
                    debug!(target: LOG_TARGET, "orphan downloader returned None; re-checking should_poll");
                }
                Err(_) => {
                    trace!(target: LOG_TARGET, "drain timed out; re-checking should_poll");
                }
            }
        }
    }

    /// Fetches tips from the configured peers and returns how many are in the
    /// local tree, and those that are not yet. Returns
    /// [`Error::AllPeersFailed`] if no peer responded across every retry
    /// attempt.
    async fn collect_tips(
        &self,
        config: &IbdConfig<NetAdapter::PeerId>,
    ) -> Result<(usize, HashSet<HeaderId>), Error> {
        debug!(target: LOG_TARGET, "collecting unsynced tips from {} peers", config.peers.len());

        let tips = fetch_tips_with_retry(&self.network, config)
            .await
            .inspect_err(
                |_| error!(target: LOG_TARGET, "no configured peer returned a tip this round"),
            )?;

        let fetched = tips.len();
        let unsynced_tips: HashSet<HeaderId> = try_join_all(tips.into_iter().map(async |tip| {
            self.block_processor
                .has_processed_block(tip)
                .await
                .map(|processed| (!processed).then_some(tip))
        }))
        .await?
        .into_iter()
        .flatten()
        .collect();
        Ok((fetched - unsynced_tips.len(), unsynced_tips))
    }
}

/// Calls [`fetch_tips`] with exponential backoff to not overload the configured
/// peers.
///
/// Returns `Ok` with the first non-empty batch, or [`AllPeersFailed`] once
/// every retry attempt produced nothing.
///
/// Retry lives at this batch level (not per-fetch), so a slow peer's backoff
/// doesn't block IBD from moving on to fetch next tips from the fast peers.
async fn fetch_tips_with_retry<NetAdapter, RuntimeServiceId>(
    network: &NetAdapter,
    config: &IbdConfig<NetAdapter::PeerId>,
) -> Result<HashSet<HeaderId>, AllPeersFailed>
where
    NetAdapter: NetworkAdapter<RuntimeServiceId> + Sync,
    NetAdapter::PeerId: Copy + Clone + Eq + Hash + Debug + Send + Sync,
    RuntimeServiceId: Sync,
{
    // A closure is needed for `backon::Retryable.retry()` that spawns a fresh
    // future per attempt.
    (|| fetch_tips(network, config.peers.iter().copied()))
        .retry(
            ExponentialBuilder::default()
                .with_min_delay(config.tips_fetch_min_delay)
                .with_max_delay(config.tips_fetch_max_delay)
                .with_max_times(config.tips_fetch_max_attempts)
                .with_jitter(),
        )
        .notify(|_, delay| debug!(target: LOG_TARGET, "tip fetch returned no tips; retrying in {delay:?}"))
        .await
}

/// Concurrently asks every peer for its current chain tip. Returns `Ok` with
/// the tips of the peers that responded, or [`AllPeersFailed`] if none did.
/// Per-peer failures are warn-logged and dropped.
async fn fetch_tips<NetAdapter, RuntimeServiceId, I>(
    network: &NetAdapter,
    peers: I,
) -> Result<HashSet<HeaderId>, AllPeersFailed>
where
    NetAdapter: NetworkAdapter<RuntimeServiceId> + Sync,
    NetAdapter::PeerId: Copy + Debug + Send + Sync,
    RuntimeServiceId: Sync,
    I: IntoIterator<Item = NetAdapter::PeerId>,
{
    let tips: HashSet<HeaderId> = join_all(peers.into_iter().map(async |peer| {
        let result: Result<HeaderId, DynError> = loop {
            match network.request_tip(peer).await {
                Ok(TipResponse::Tip { tip, .. }) => break Ok(tip),
                Ok(TipResponse::Failure(reason)) => break Err(DynError::from(reason)),
                Err(e) if ended_with_its_era(&e) => {
                    debug!(target: LOG_TARGET, "the tip request to {peer:?} ended with its era; sending it again");
                }
                Err(e) => break Err(e),
            }
        };
        result
            .inspect_err(|e| warn!(target: LOG_TARGET, "failed to fetch tip from {peer:?}: {e}"))
            .ok()
    }))
    .await
    .into_iter()
    .flatten()
    .collect();
    if tips.is_empty() {
        Err(AllPeersFailed)
    } else {
        Ok(tips)
    }
}

/// Ends IBD with `synced` tips in the local tree and `abandoned` given up on:
/// fails if no tip is in the local tree.
fn finish(synced: usize, abandoned: usize) -> Result<(), Error> {
    if synced == 0 {
        error!(target: LOG_TARGET, "IBD failed: gave up on all {abandoned} configured peer tips");
        return Err(Error::AllTipsAbandoned);
    }
    if abandoned == 0 {
        info!(target: LOG_TARGET, "IBD complete: all {synced} configured peer tips are present in the local tree");
    } else {
        warn!(target: LOG_TARGET, "IBD complete: {synced} configured peer tips are present in the local tree, {abandoned} given up on");
    }
    Ok(())
}

fn enqueue_tips<NetAdapter, RuntimeServiceId>(
    downloader: &mut OrphanBlocksDownloader<NetAdapter, RuntimeServiceId>,
    tips: HashSet<HeaderId>,
) where
    NetAdapter: NetworkAdapter<RuntimeServiceId> + Clone + Send + Sync + 'static,
    RuntimeServiceId: Send + Sync,
{
    for tip in tips {
        if let Err(e) = downloader.enqueue_orphan(tip, None) {
            debug!(target: LOG_TARGET, "failed to enqueue tip {tip:?}: {e}");
        } else {
            debug!(target: LOG_TARGET, "enqueued tip {tip:?} for download");
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Cryptarchia(#[from] lb_chain_service::api::ApiError),
    #[error(transparent)]
    AllPeersFailed(#[from] AllPeersFailed),
    #[error("Block processing failed: {0}")]
    BlockProcessing(#[from] ChainError),
    #[error("No configured peer tip could be downloaded")]
    AllTipsAbandoned,
}

#[derive(Debug, thiserror::Error)]
#[error("All peers failed")]
pub struct AllPeersFailed;

#[cfg(test)]
pub mod tests {
    use core::future::ready;
    use std::{
        iter::empty,
        num::{NonZero, NonZeroU32, NonZeroU64, NonZeroUsize},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use futures::stream;
    use lb_blend_primitives::time::RoundCount;
    use lb_core::{
        block::Proposal,
        era::{AcceptedForkDigests, ForkDigest},
        mantle::{
            GenesisParameters, GenesisTime,
            gas::{Gas, GasProfile},
        },
        sdp::{MinStake, ServiceParameters, ServiceType},
    };
    use lb_cryptarchia_engine::{EpochConfig, Era, Slot};
    use lb_cryptarchia_sync::{AdditionalBlocks, ChainSyncError, ChainSyncErrorKind};
    use lb_groth16::{AdditiveGroup as _, Fr};
    use lb_ledger::{
        LedgerState,
        config::{
            BlendPoWConfig, EmaSmoothing, EraScheduledConfig, ModulusShift, PoWConfig, PowFeeShare,
            RewardPoWConfig,
        },
        mantle::sdp::{ServiceRewardsParameters, rewards},
    };
    use lb_network_service::{
        backends::{NetworkBackend, libp2p::PeerId},
        message::{BackendNetworkMsg, ChainSyncEvent},
    };
    use lb_time::era::{EpochLength, EraEntriesAfterGenesis, EraSchedule, EraTiming};
    use lb_utils::math::{NonNegativeU32Ratio, PositiveU32Ratio, ProperU32Fraction};
    use overwatch::{overwatch::OverwatchHandle, services::relay::OutboundRelay};
    use tokio_stream::wrappers::{BroadcastStream, ReceiverStream};

    use super::*;
    use crate::{network::BoxedStream, sync::local_tips::KnownTips};

    #[tokio::test]
    async fn no_peers_configured() {
        let block_processor = InitialBlockDownload::new(
            MockBlockProcessor::new(),
            MockNetworkAdapter::<()>::new(Vec::new()),
        )
        .run(config(HashSet::new()), &orphan_config())
        .await
        .unwrap();

        let cryptarchia = block_processor.cryptarchia;

        // The Cryptarchia remains unchanged.
        assert_eq!(cryptarchia.lib(), [GENESIS_ID; 32].into());
        assert_eq!(cryptarchia.tip(), [GENESIS_ID; 32].into());
    }

    #[tokio::test]
    async fn single_peer() {
        let peer = BlockProvider::new(
            vec![
                Block::genesis(),
                Block::new(1, GENESIS_ID, 1, 1),
                Block::new(2, 1, 2, 2),
            ],
            Ok(Block::new(2, 1, 2, 2)),
        );
        let block_processor = run_ibd(
            HashMap::from([(NodeId(0), peer.clone())]),
            [NodeId(0)].into(),
        )
        .await
        .unwrap();

        let cryptarchia = block_processor.cryptarchia;

        assert!(peer.chain.iter().all(|b| cryptarchia.has_block(&b.id)));
    }

    #[tokio::test]
    async fn multiple_peers() {
        let peer0 = BlockProvider::new(
            vec![
                Block::genesis(),
                Block::new(1, GENESIS_ID, 1, 1),
                Block::new(2, 1, 2, 2),
            ],
            Ok(Block::new(2, 1, 2, 2)),
        );
        let peer1 = BlockProvider::new(
            vec![
                Block::genesis(),
                Block::new(3, GENESIS_ID, 3, 1),
                Block::new(4, 3, 4, 2),
                Block::new(5, 4, 5, 3),
            ],
            Ok(Block::new(5, 4, 5, 3)),
        );
        let block_processor = run_ibd(
            HashMap::from([(NodeId(0), peer0.clone()), (NodeId(1), peer1.clone())]),
            [NodeId(0), NodeId(1)].into(),
        )
        .await
        .unwrap();

        let cryptarchia = block_processor.cryptarchia;

        assert!(peer0.chain.iter().all(|b| cryptarchia.has_block(&b.id)));
        assert!(peer1.chain.iter().all(|b| cryptarchia.has_block(&b.id)));
    }

    /// If all configured peers fail to return a tip, [`Error::AllPeersFailed`]
    /// is returned.
    #[tokio::test]
    async fn all_peers_fail_tip() {
        let peer0 = BlockProvider::new(vec![Block::genesis()], Err(()));
        let peer1 = BlockProvider::new(vec![Block::genesis()], Err(()));
        let result = run_ibd(
            HashMap::from([(NodeId(0), peer0), (NodeId(1), peer1)]),
            [NodeId(0), NodeId(1)].into(),
        )
        .await;

        assert!(matches!(result, Err(Error::AllPeersFailed(_))));
    }

    /// A tip request dropped at the end of its era is sent again at once, and
    /// spends no attempt.
    #[tokio::test]
    async fn a_tip_request_that_ends_with_its_era_is_sent_again() {
        let tip = Block::new(1, GENESIS_ID, 1, 1);
        let peer = BlockProvider::new(vec![Block::genesis(), tip.clone()], Ok(tip.clone()));
        peer.era_ended_tips.store(1, Ordering::SeqCst);
        let network = MockNetworkAdapter::<()>::new(vec![(NodeId(0), peer.clone())]);
        let config = IbdConfig {
            tips_fetch_max_attempts: 0,
            ..config([NodeId(0)].into())
        };

        let tips = fetch_tips_with_retry(&network, &config)
            .await
            .expect("the tip comes on the request sent again");

        assert_eq!(tips, HashSet::from([tip.id]));
        assert_eq!(peer.era_ended_tips.load(Ordering::SeqCst), 0);
    }

    /// If only some peers return a tip, IBD proceeds with the ones that did.
    #[tokio::test]
    async fn one_peer_fails_tip() {
        let peer0 = BlockProvider::new(vec![Block::genesis()], Err(()));
        let peer1 = BlockProvider::new(
            vec![
                Block::genesis(),
                Block::new(1, GENESIS_ID, 1, 1),
                Block::new(2, 1, 2, 2),
            ],
            Ok(Block::new(2, 1, 2, 2)),
        );
        let block_processor = run_ibd(
            HashMap::from([(NodeId(0), peer0), (NodeId(1), peer1.clone())]),
            [NodeId(0), NodeId(1)].into(),
        )
        .await
        .unwrap();

        let cryptarchia = block_processor.cryptarchia;
        assert!(peer1.chain.iter().all(|b| cryptarchia.has_block(&b.id)));
    }

    /// If every peer's tip is already in the local tree, IBD finishes
    /// immediately without enqueueing anything.
    #[tokio::test]
    async fn all_tips_already_local() {
        let peer = BlockProvider::new(vec![Block::genesis()], Ok(Block::genesis()));
        let block_processor = run_ibd(HashMap::from([(NodeId(0), peer)]), [NodeId(0)].into())
            .await
            .unwrap();

        let cryptarchia = block_processor.cryptarchia;
        assert_eq!(cryptarchia.tip(), [GENESIS_ID; 32].into());
    }

    /// A peer that streams a block whose parent is unknown to the consensus
    /// triggers `process_block` to fail, which must in turn call
    /// `cancel_active_download` on the orphan downloader. The IBD retries that
    /// tip `tip_download_max_attempts` times, then gives up on it and, with no
    /// other tip, fails.
    #[tokio::test]
    async fn block_apply_error_triggers_cancel() {
        let invalid_chain = vec![
            Block::genesis(),
            Block::new(1, GENESIS_ID, 1, 1),
            // Parent (id=100) is not in the consensus, so process_block errors.
            Block::new(2, 100, 2, 2),
        ];
        let peer = BlockProvider::new(invalid_chain, Ok(Block::new(2, 100, 2, 2)));

        let processor = MockBlockProcessor::new();
        let failures = Arc::clone(&processor.process_block_failures);
        let ibd = InitialBlockDownload::new(
            processor,
            MockNetworkAdapter::<()>::new(vec![(NodeId(0), peer)]),
        );

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            ibd.run(config([NodeId(0)].into()), &orphan_config()),
        )
        .await
        .expect("IBD test timed out");

        assert!(matches!(result, Err(Error::AllTipsAbandoned)));
        assert_eq!(failures.load(Ordering::SeqCst), 2);
    }

    /// One peer is stuck on a tip that can't be downloaded while another's tip
    /// keeps advancing: IBD gives up on the stuck tip and completes once the
    /// advancing one is synced.
    #[tokio::test]
    async fn stuck_peer_does_not_block_an_advancing_one() {
        let stuck = BlockProvider::new(
            vec![Block::genesis(), Block::new(9, 100, 2, 2)],
            Ok(Block::new(9, 100, 2, 2)),
        );
        let chain = vec![
            Block::genesis(),
            Block::new(1, GENESIS_ID, 1, 1),
            Block::new(2, 1, 2, 2),
            Block::new(3, 2, 3, 3),
        ];
        let healthy = BlockProvider::with_tips(
            chain.clone(),
            vec![
                Ok(Block::new(1, GENESIS_ID, 1, 1)),
                Ok(Block::new(2, 1, 2, 2)),
                Ok(Block::new(3, 2, 3, 3)),
            ],
        );
        let block_processor = run_ibd(
            HashMap::from([(NodeId(0), stuck), (NodeId(1), healthy)]),
            [NodeId(0), NodeId(1)].into(),
        )
        .await
        .unwrap();

        let cryptarchia = block_processor.cryptarchia;
        assert!(chain.iter().all(|b| cryptarchia.has_block(&b.id)));
        assert!(!cryptarchia.has_block(&[9; 32].into()));
    }

    /// Multi-round flow: round 1 syncs the peer's first reported tip, round 2
    /// picks up the peer's advanced tip, round 3 sees the tip in local tree
    /// and completes IBD.
    #[tokio::test]
    async fn tip_advances_between_rounds() {
        let chain = vec![
            Block::genesis(),
            Block::new(1, GENESIS_ID, 1, 1),
            Block::new(2, 1, 2, 2),
        ];
        let peer = BlockProvider::with_tips(
            chain.clone(),
            vec![
                Ok(Block::new(1, GENESIS_ID, 1, 1)),
                Ok(Block::new(2, 1, 2, 2)),
            ],
        );
        let block_processor = run_ibd(HashMap::from([(NodeId(0), peer)]), [NodeId(0)].into())
            .await
            .unwrap();

        let cryptarchia = block_processor.cryptarchia;
        assert!(chain.iter().all(|b| cryptarchia.has_block(&b.id)));
    }

    /// The peer streams a chain whose prefix is shared with the local ledger
    /// (up to a fork point) and whose suffix is the peer's own fork:
    ///
    /// ```text
    ///   G--A--B--C--D          (local tip)
    ///         \
    ///          E--F--H         (remote tip)
    ///   |<--->|
    ///   overlapped
    /// ```
    ///
    /// Since `local_tip=D` is not on the peer's chain, the peer streams from
    /// `A`, so `A` and `B` come back as `AlreadyApplied`.
    /// IBD must skip those and keep the stream flowing so the remote fork
    /// `[E, F, H]` gets applied instead of cancelling on the first duplicate.
    #[tokio::test]
    async fn already_applied_prefix_does_not_cancel_download() {
        let local_a = Block::new(1, GENESIS_ID, 1, 1);
        let local_b = Block::new(2, 1, 2, 2);
        let local_c = Block::new(3, 2, 3, 3);
        let local_d = Block::new(4, 3, 4, 4);
        let remote_e = Block::new(5, 2, 3, 3);
        let remote_f = Block::new(6, 5, 4, 4);
        let remote_h = Block::new(7, 6, 5, 5);
        let remote_chain = vec![
            Block::genesis(),
            local_a.clone(),
            local_b.clone(),
            remote_e.clone(),
            remote_f.clone(),
            remote_h.clone(),
        ];

        let mut processor = MockBlockProcessor::new();
        for block in [&local_a, &local_b, &local_c, &local_d] {
            processor.process_block(block.clone()).await.unwrap();
        }

        let peer = BlockProvider::new(remote_chain, Ok(remote_h.clone()));
        let ibd = InitialBlockDownload::new(
            processor,
            MockNetworkAdapter::<()>::new(vec![(NodeId(0), peer)]),
        );
        let block_processor = tokio::time::timeout(
            Duration::from_secs(5),
            ibd.run(config([NodeId(0)].into()), &orphan_config()),
        )
        .await
        .expect("IBD test timed out")
        .expect("IBD should complete");

        let cryptarchia = block_processor.cryptarchia;
        assert!(
            [&remote_e, &remote_f, &remote_h]
                .iter()
                .all(|b| cryptarchia.has_block(&b.id)),
        );
    }

    /// A round downloads the uncles the node lacks after its blocks, so IBD
    /// ends with the uncles of the chain it downloaded.
    #[tokio::test]
    async fn a_round_downloads_the_missing_uncles_of_its_blocks() {
        // g - b1(2) - b2(3, uncles=[u])
        //  \- u(1), which no IBD download delivers
        let uncle = Block::new(9, GENESIS_ID, 1, 1);
        let b1 = Block::new(1, GENESIS_ID, 2, 1);
        let b2 = Block::new(2, 1, 3, 2).with_uncle(&uncle);
        let peer = BlockProvider::new(vec![Block::genesis(), b1, b2.clone()], Ok(b2.clone()));
        let mut processor = MockBlockProcessor::new();
        processor.uncle_source = vec![uncle.clone()];
        let ibd = InitialBlockDownload::new(
            processor,
            MockNetworkAdapter::<()>::new(vec![(NodeId(0), peer)]),
        );
        let processor = tokio::time::timeout(
            Duration::from_secs(5),
            ibd.run(config([NodeId(0)].into()), &orphan_config()),
        )
        .await
        .expect("IBD test timed out")
        .expect("IBD should complete");

        assert!(
            processor.cryptarchia.has_block(&uncle.id),
            "the uncle is downloaded"
        );
        assert_eq!(
            processor.cryptarchia.consensus.tip(),
            b2.id,
            "with its uncle, the chain is adopted"
        );
    }

    /// Each request of a download of IBD sends the `best_tip()` read when it
    /// is built, not the tip of `c_loc`, nor a value kept from an earlier
    /// request.
    #[tokio::test]
    async fn a_download_sends_the_best_tip_as_its_local_tip() {
        // b1 references the missing u(1), so `best_tip()` is b1 while `c_loc`
        // stays at genesis.
        let mut processor = MockBlockProcessor::new();
        let b1 = Block::new(1, GENESIS_ID, 4, 1);
        let missing = lb_cryptarchia_engine::UncleEntry {
            id: [9; 32].into(),
            slot: 1.into(),
        };
        processor
            .cryptarchia
            .consensus
            .receive_block(b1.id, b1.parent, b1.slot, &[missing])
            .unwrap();
        assert_eq!(processor.cryptarchia.consensus.tip(), Block::genesis().id);
        assert_eq!(processor.cryptarchia.consensus.best_tip().id(), b1.id);

        // The peer sends one block per response: c1, then c2, then c3. Once
        // applied, c1 becomes `c_loc` and `best_tip()`, then c2 does. The c
        // chain precedes b1 in slots, so it also wins the density comparison
        // that bootstrapping makes once it is more than `k` blocks past the
        // fork.
        let c1 = Block::new(2, GENESIS_ID, 1, 1);
        let c2 = Block::new(3, 2, 2, 2);
        let c3 = Block::new(4, 3, 3, 3);
        let peer = BlockProvider::new(
            vec![Block::genesis(), c1.clone(), c2.clone(), c3.clone()],
            Ok(c3),
        );
        let network = MockNetworkAdapter::<()>::new(vec![(NodeId(0), peer)]).with_batch(1);
        let local_tips = Arc::clone(&network.local_tips);
        let ibd = InitialBlockDownload::new(processor, network);
        tokio::time::timeout(
            Duration::from_secs(5),
            ibd.run(config([NodeId(0)].into()), &orphan_config()),
        )
        .await
        .expect("IBD test timed out")
        .expect("IBD should complete");

        assert_eq!(*local_tips.lock().unwrap(), [b1.id, c1.id, c2.id]);
    }

    /// First round succeeds (peer returns a tip we sync), second round the
    /// peer goes dark. Since the synced tip is already local, the only
    /// remaining peer fails tip fetch -> `AllPeersFailed`.
    #[tokio::test]
    async fn all_peers_go_dark_after_first_round() {
        let chain = vec![Block::genesis(), Block::new(1, GENESIS_ID, 1, 1)];
        let peer =
            BlockProvider::with_tips(chain, vec![Ok(Block::new(1, GENESIS_ID, 1, 1)), Err(())]);
        let result = run_ibd(HashMap::from([(NodeId(0), peer)]), [NodeId(0)].into()).await;
        assert!(matches!(result, Err(Error::AllPeersFailed(_))));
    }

    async fn run_ibd(
        providers: HashMap<NodeId, BlockProvider>,
        peers: HashSet<NodeId>,
    ) -> Result<MockBlockProcessor, Error> {
        let provider_list = providers.into_iter().collect();
        let ibd = InitialBlockDownload::new(
            MockBlockProcessor::new(),
            MockNetworkAdapter::<()>::new(provider_list),
        );
        tokio::time::timeout(
            Duration::from_secs(5),
            ibd.run(config(peers), &orphan_config()),
        )
        .await
        .expect("IBD test timed out")
    }

    struct MockBlockProcessor {
        cryptarchia: lb_chain_service::Cryptarchia,
        process_block_failures: Arc<AtomicUsize>,
        /// The blocks a download of a missing uncle finds.
        uncle_source: Vec<Block>,
        /// The known blocks of `cryptarchia`, as of its last change.
        tips: Arc<std::sync::Mutex<KnownTips>>,
    }

    impl MockBlockProcessor {
        fn new() -> Self {
            let processor = Self {
                cryptarchia: new_cryptarchia(),
                process_block_failures: Arc::new(AtomicUsize::new(0)),
                uncle_source: Vec::new(),
                tips: Arc::new(std::sync::Mutex::new(KnownTips {
                    best_tip: [GENESIS_ID; 32].into(),
                    lib: [GENESIS_ID; 32].into(),
                })),
            };
            processor.refresh_tips();
            processor
        }

        fn refresh_tips(&self) {
            *self.tips.lock().unwrap() = KnownTips {
                best_tip: self.cryptarchia.consensus.best_tip().id(),
                lib: self.cryptarchia.info().lib,
            };
        }
    }

    impl IbdBlockProcessor<Block> for MockBlockProcessor {
        fn local_tips(&self) -> LocalTips {
            self.refresh_tips();
            let tips = Arc::clone(&self.tips);
            LocalTips::new(move || ready(Ok(*tips.lock().unwrap())))
        }

        fn process_block(&mut self, block: Block) -> impl Future<Output = Result<(), Error>> {
            if self.cryptarchia.has_block(&block.id) {
                return ready(Err(Error::BlockProcessing(ChainError::Cryptarchia(
                    lb_chain_service::api::ApiError::AlreadyApplied(block.id),
                ))));
            }

            let result = self
                .cryptarchia
                .consensus
                .receive_block(block.id, block.parent, block.slot, &block.uncles)
                .map_err(|e| {
                    self.process_block_failures.fetch_add(1, Ordering::SeqCst);
                    Error::BlockProcessing(ChainError::InvalidBlock(format!(
                        "Consensus error: {e:?}"
                    )))
                })
                .map(|_| ());
            self.refresh_tips();
            ready(result)
        }

        fn has_processed_block(
            &self,
            header: HeaderId,
        ) -> impl Future<Output = Result<bool, Error>> {
            ready(Ok(self.cryptarchia.has_block(&header)))
        }

        fn download_missing_uncles(&mut self) {
            for (_, entry) in self.cryptarchia.consensus.missing_uncles() {
                if let Some(uncle) = self.uncle_source.iter().find(|block| block.id == entry.id) {
                    self.cryptarchia
                        .consensus
                        .receive_block(uncle.id, uncle.parent, uncle.slot, &uncle.uncles)
                        .expect("the uncle applies");
                }
            }
            self.refresh_tips();
        }
    }

    #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
    struct NodeId(usize);

    fn config(peers: HashSet<NodeId>) -> IbdConfig<NodeId> {
        IbdConfig {
            peers,
            tips_fetch_max_attempts: 3,
            tips_fetch_min_delay: Duration::from_millis(250),
            tips_fetch_max_delay: Duration::from_secs(1),
            round_delay: Duration::from_secs(1),
            tip_download_max_attempts: 2,
        }
    }

    fn orphan_config() -> OrphanConfig {
        OrphanConfig {
            max_orphan_cache_size: 10.try_into().unwrap(),
            max_rejected_cache_size: 0,
        }
    }

    const GENESIS_ID: u8 = 0;

    #[derive(Clone, Debug, PartialEq)]
    struct Block {
        id: HeaderId,
        parent: HeaderId,
        slot: Slot,
        height: u64,
        uncles: Vec<lb_cryptarchia_engine::UncleEntry<HeaderId>>,
    }

    impl Block {
        fn new(id: u8, parent: u8, slot: u64, height: u64) -> Self {
            Self {
                id: [id; 32].into(),
                parent: [parent; 32].into(),
                slot: slot.into(),
                height,
                uncles: Vec::new(),
            }
        }

        fn with_uncle(mut self, uncle: &Self) -> Self {
            self.uncles.push(lb_cryptarchia_engine::UncleEntry {
                id: uncle.id,
                slot: uncle.slot,
            });
            self
        }

        fn genesis() -> Self {
            Self {
                id: [GENESIS_ID; 32].into(),
                parent: [GENESIS_ID; 32].into(),
                slot: Slot::genesis(),
                height: 0,
                uncles: Vec::new(),
            }
        }
    }

    /// Mock peer that owns a fixed chain and a sequence of tip responses.
    ///
    /// `request_tip` consumes the sequence one element per call (saturating at
    /// the last), letting a test simulate a peer whose tip advances or goes
    /// dark between IBD rounds.
    #[derive(Clone)]
    struct BlockProvider {
        chain: Vec<Block>,
        tips: Vec<Result<Block, ()>>,
        tip_call_count: Arc<AtomicUsize>,
        /// How many tip requests, first, end with their era.
        era_ended_tips: Arc<AtomicUsize>,
    }

    impl BlockProvider {
        fn new(chain: Vec<Block>, tip: Result<Block, ()>) -> Self {
            Self::with_tips(chain, vec![tip])
        }

        fn with_tips(chain: Vec<Block>, tips: Vec<Result<Block, ()>>) -> Self {
            assert!(!tips.is_empty(), "tip sequence must be non-empty");
            Self {
                chain,
                tips,
                tip_call_count: Arc::new(AtomicUsize::new(0)),
                era_ended_tips: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn next_tip(&self) -> Result<Block, ()> {
            let idx = self.tip_call_count.fetch_add(1, Ordering::SeqCst);
            let pos = idx.min(self.tips.len() - 1);
            self.tips[pos].clone()
        }

        fn stream_to_target(
            &self,
            target: HeaderId,
            known_blocks: &HashSet<HeaderId>,
        ) -> Option<Vec<Block>> {
            let target_pos = self.chain.iter().position(|b| b.id == target)?;
            let start_pos = self.chain[..=target_pos]
                .iter()
                .rposition(|block| known_blocks.contains(&block.id))
                .map_or(0, |pos| pos + 1);
            Some(self.chain[start_pos..=target_pos].to_vec())
        }
    }

    /// Mock adapter that holds an ordered list of [`BlockProvider`]s. The
    /// order is deterministic so that `request_blocks_from_peers` picks the
    /// first provider that owns the target block in the same way across runs.
    #[derive(Clone)]
    struct MockNetworkAdapter<RuntimeServiceId> {
        providers: Arc<[(NodeId, BlockProvider)]>,
        /// The local tip of each request for blocks, in order.
        local_tips: Arc<std::sync::Mutex<Vec<HeaderId>>>,
        /// The most blocks a response holds.
        batch: usize,
        _phantom: PhantomData<RuntimeServiceId>,
    }

    impl<RuntimeServiceId> MockNetworkAdapter<RuntimeServiceId> {
        fn new(providers: Vec<(NodeId, BlockProvider)>) -> Self {
            Self {
                providers: providers.into(),
                local_tips: Arc::default(),
                batch: usize::MAX,
                _phantom: PhantomData,
            }
        }

        const fn with_batch(mut self, batch: usize) -> Self {
            self.batch = batch;
            self
        }
    }

    #[async_trait::async_trait]
    impl<RuntimeServiceId> NetworkAdapter<RuntimeServiceId> for MockNetworkAdapter<RuntimeServiceId>
    where
        RuntimeServiceId: Send + Sync + 'static,
    {
        type Backend = MockNetworkBackend<RuntimeServiceId>;
        type Settings = ();
        type PeerId = NodeId;
        type Block = Block;
        type Proposal = Proposal;

        async fn new(
            _settings: Self::Settings,
            _current_era: Era,
            _network_relay: OutboundRelay<BackendNetworkMsg<Self::Backend, RuntimeServiceId>>,
        ) -> Self {
            unimplemented!()
        }

        async fn rotate_era(&mut self, _era: Era) {}

        async fn complete_era_transition(&mut self, _ended_era: Era) {}

        async fn proposals_stream(&self) -> Result<BoxedStream<Self::Proposal>, DynError> {
            unimplemented!()
        }

        async fn chainsync_events_stream(&self) -> Result<BoxedStream<ChainSyncEvent>, DynError> {
            unimplemented!()
        }

        async fn request_tip(&self, peer: Self::PeerId) -> Result<TipResponse, DynError> {
            let provider = self
                .providers
                .iter()
                .find_map(|(id, p)| (*id == peer).then_some(p))
                .expect("test setup: peer must exist in providers");
            if provider
                .era_ended_tips
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(Box::new(ChainSyncError::new(
                    PeerId::random(),
                    ChainSyncErrorKind::EraEnded,
                )));
            }
            let tip = provider.next_tip();
            match tip {
                Ok(tip) => Ok(TipResponse::Tip {
                    tip: tip.id,
                    slot: tip.slot,
                    height: tip.height,
                }),
                Err(()) => Err(DynError::from("cannot provide tip")),
            }
        }

        async fn connected_peers(&self) -> Vec<Self::PeerId> {
            Vec::new()
        }

        async fn sample_tips(&self, _max_peers: usize) -> BoxedStream<TipResponse> {
            Box::new(stream::empty())
        }

        async fn request_blocks_from_peer(
            &self,
            _peer: Self::PeerId,
            _target_block: HeaderId,
            _local_tip: HeaderId,
            _latest_immutable_block: HeaderId,
            _additional_blocks: AdditionalBlocks,
        ) -> Result<BoxedStream<Result<(HeaderId, Self::Block), DynError>>, DynError> {
            unimplemented!()
        }

        async fn request_blocks_from_peers(
            &self,
            target_block: HeaderId,
            local_tip: HeaderId,
            latest_immutable_block: HeaderId,
            additional_blocks: AdditionalBlocks,
        ) -> Result<BoxedStream<Result<(HeaderId, Self::Block), DynError>>, DynError> {
            self.local_tips.lock().unwrap().push(local_tip);
            let mut known_blocks: HashSet<HeaderId> = additional_blocks.iter().copied().collect();
            known_blocks.insert(local_tip);
            known_blocks.insert(latest_immutable_block);

            let blocks = self
                .providers
                .iter()
                .find_map(|(_, p)| p.stream_to_target(target_block, &known_blocks))
                .ok_or_else(|| DynError::from(format!("no peer has target {target_block:?}")))?;

            let items = blocks
                .into_iter()
                .take(self.batch)
                .map(|b| Ok((b.id, b)))
                .collect::<Vec<_>>();
            Ok(Box::new(tokio_stream::iter(items)))
        }
    }

    /// A mock network backend that does nothing.
    pub struct MockNetworkBackend<RuntimeServiceId> {
        _phantom: PhantomData<RuntimeServiceId>,
    }

    #[async_trait::async_trait]
    impl<RuntimeServiceId> NetworkBackend<RuntimeServiceId> for MockNetworkBackend<RuntimeServiceId>
    where
        RuntimeServiceId: Send + Sync,
    {
        type Settings = ();
        type Message = ();
        type PubSubEvent = ();
        type ChainSyncEvent = ();

        fn new(
            _config: Self::Settings,
            _current_era: Era,
            _overwatch_handle: OverwatchHandle<RuntimeServiceId>,
        ) -> Self {
            unimplemented!()
        }

        async fn process(&self, _msg: Self::Message) {
            unimplemented!()
        }

        async fn rotate_era(&mut self, _era: Era) {
            unimplemented!()
        }

        async fn complete_era_transition(&mut self, _ended_era: Era) {
            unimplemented!()
        }

        async fn subscribe_to_pubsub(
            &mut self,
            _topics: HashSet<String>,
        ) -> BroadcastStream<Self::PubSubEvent> {
            unimplemented!()
        }

        async fn subscribe_to_chainsync(&mut self) -> ReceiverStream<Self::ChainSyncEvent> {
            unimplemented!()
        }
    }

    fn new_cryptarchia() -> lb_chain_service::Cryptarchia {
        let ledger_config = ledger_config();
        lb_chain_service::Cryptarchia::from_genesis(
            [GENESIS_ID; 32].into(),
            LedgerState::from_notes(empty(), &ledger_config, &genesis_parameters()),
            single_era(ledger_config),
            lb_cryptarchia_engine::State::Bootstrapping,
        )
        .unwrap()
    }

    /// `config` as the only era, from genesis.
    fn single_era(config: lb_ledger::Config) -> Arc<EraScheduledConfig> {
        Arc::new(
            EraSchedule::new(
                time::OffsetDateTime::UNIX_EPOCH,
                EraTiming {
                    slot_duration: Duration::from_secs(1),
                    epoch_length: EpochLength::epoch_length(&config),
                },
                EraEntriesAfterGenesis::empty(),
            )
            .expect("a single era resolves")
            .map(move |_| config.clone()),
        )
    }

    /// A reward config with claiming disabled, standing in for a real
    /// deployment config in tests.
    fn disabled_reward_config() -> RewardPoWConfig {
        RewardPoWConfig::new(
            ModulusShift::new::<26>(),
            EmaSmoothing::new(9, NonZeroU64::new(10).unwrap()).unwrap(),
            NonZeroU64::new(100).unwrap(),
            0,
            NonZeroU64::MIN,
            PowFeeShare::new(0, NonZeroU64::MIN).unwrap(),
            NonZeroU64::new(100).unwrap(),
        )
        .unwrap()
    }

    /// The costs of the deployments' current gas profile.
    const GAS_PROFILE: GasProfile = GasProfile {
        transfer: Gas::new(10),
        channel_config: Gas::new(24),
        channel_inscribe: Gas::new(26),
        channel_deposit: Gas::new(26),
        channel_withdraw: Gas::new(33),
        sdp_declare: Gas::new(1693),
        sdp_withdraw: Gas::new(0),
        sdp_active: Gas::new(15117),
        claim_pow_reward: Gas::new(1506),
        kilobyte: Gas::new(30),
        note_set: Gas::new(8961),
        proof: Gas::new(4177),
        root: Gas::new(2332),
        buffered: Gas::new(60),
        nullifier: Gas::new(1758),
        commitment: Gas::new(58),
        signature: Gas::new(557),
        user_step: Gas::new(28),
    };

    #[must_use]
    /// The genesis parameters of a test chain: the supply cap and the genesis
    /// gas prices of the deployments.
    fn genesis_parameters() -> GenesisParameters {
        GenesisParameters {
            chain_id: "test".to_owned().try_into().unwrap(),
            start_time: GenesisTime::new(0),
            epoch_nonce: Fr::ZERO,
            max_supply: 10_000_000_000_000_000_000,
            pow_reward_pool: 0,
            rewards_reserve: 1_000_000_000_000_000_000,
            storage_gas_price: 1_000_000_000.try_into().unwrap(),
            execution_gas_price: 1_000_000_000.try_into().unwrap(),
        }
    }

    /// The block rewards of the specification, on the supply cap of the
    /// deployments and a block every 30 seconds.
    const BLOCK_REWARDS: lb_ledger::config::BlockRewardsConfig =
        lb_ledger::config::BlockRewardsConfig::new(
            lb_ledger::config::BlockRewardsParameters {
                max_emission_rate: ProperU32Fraction::new(1, NonZero::new(100).unwrap()).unwrap(),
                min_emission_rate: NonNegativeU32Ratio::new(0, NonZero::new(1).unwrap()),
                stake_target: ProperU32Fraction::new(3, NonZero::new(10).unwrap()).unwrap(),
                pooled_fees_target: NonNegativeU32Ratio::new(1, NonZero::new(1).unwrap()),
                stake_deviation_weight: NonNegativeU32Ratio::new(1, NonZero::new(4).unwrap()),
                pooled_fees_weight: NonNegativeU32Ratio::new(1, NonZero::new(1).unwrap()),
                pooled_fees_window: NonZero::new(120).unwrap(),
                blend_share: ProperU32Fraction::new(6, NonZero::new(10).unwrap()).unwrap(),
            },
            10_000_000_000_000_000_000,
            NonZero::new(1).unwrap(),
            ProperU32Fraction::new(1, NonZero::new(30).unwrap()).unwrap(),
        )
        .unwrap();

    fn ledger_config() -> lb_ledger::Config {
        let epoch_config = EpochConfig {
            epoch_stake_distribution_stabilization: NonZero::new(1).unwrap(),
            epoch_period_nonce_buffer: NonZero::new(1).unwrap(),
            epoch_period_nonce_stabilization: NonZero::new(1).unwrap(),
        };
        let consensus_config = lb_cryptarchia_engine::Config::new(
            NonZero::new(1).unwrap(),
            lb_cryptarchia_engine::SlotActivationCoeff::new(1, 10.try_into().unwrap()).unwrap(),
            NonZero::new(30).unwrap(),
            1,
            PositiveU32Ratio::ONE,
            NonZero::new(12).unwrap(),
            4,
        )
        .unwrap();
        let epoch_length = epoch_config.epoch_length(
            consensus_config.security_param(),
            consensus_config.slot_activation_coeff(),
        );

        lb_ledger::Config {
            epoch_config,
            consensus_config,
            sdp_config: lb_ledger::mantle::sdp::Config {
                service_params: Arc::new(
                    [(
                        ServiceType::BlendNetwork,
                        ServiceParameters {
                            inactivity_period: 20.try_into().unwrap(),
                        },
                    )]
                    .into(),
                ),
                service_rewards_params: ServiceRewardsParameters {
                    blend: rewards::blend::RewardsParameters {
                        rounds_per_epoch: RoundCount::new(epoch_length),
                        message_frequency_per_round: PositiveU32Ratio::new(1, NonZeroU32::MIN)
                            .unwrap(),
                        cover_replication_factor: 0,
                        num_blend_layers: NonZeroUsize::new(3).unwrap(),
                        minimum_network_size: NonZeroUsize::new(1).unwrap(),
                        data_message_quotas: lb_core::blend::DataMessageQuotas::new(
                            NonZeroUsize::new(3).unwrap(),
                            0,
                        )
                        .unwrap(),
                        activity_threshold_sensitivity: 1,
                    },
                },
                min_stake: MinStake { threshold: 1 },
            },
            max_transactions: 1024,
            max_transactions_size: 2 * 1024 * 1024,
            max_op_data_size: 2 * 1024 * 1024 * 7 / 8,
            root_window: 1024,
            channel_withdraw_delay: 86_400.into(),
            execution_market: lb_ledger::config::ExecutionMarketConfig {
                max_gas_per_block: lb_ledger::config::MaxGasPerBlock::new(3_137_798).unwrap(),
                fee_adjustment_rate: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperU32Fraction::new(9, 10.try_into().unwrap()).unwrap(),
            },
            storage_market: lb_ledger::config::StorageMarketConfig {
                max_adjustment_factor: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperU32Fraction::new(1, 2.try_into().unwrap()).unwrap(),
            },
            block_rewards: BLOCK_REWARDS,
            gas_profile: GAS_PROFILE,
            pow_config: PoWConfig {
                blend: BlendPoWConfig {
                    base_difficulty: ModulusShift::new::<19>(),
                    damping_den_offset: 0,
                    damping_num: 1.try_into().unwrap(),
                    max_step: 1.try_into().unwrap(),
                    target_transactions_per_block: 1.try_into().unwrap(),
                },
                reward: disabled_reward_config(),
            },
            accepted_fork_digests: AcceptedForkDigests::new(vec![ForkDigest::new([0x11; 32])]),
        }
    }
}
