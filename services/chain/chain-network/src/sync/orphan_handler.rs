use std::{
    collections::HashMap,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Instant,
};

use futures::{Stream, StreamExt as _};
use lb_core::header::HeaderId;
use lb_cryptarchia_engine::Era;
use lb_cryptarchia_sync::AdditionalBlocks;
use overwatch::DynError;
use tracing::{debug, error, warn};

use crate::{
    metrics,
    network::{BoxedStream, NetworkAdapter},
    sync::{LOG_TARGET, rejected_blocks::RejectedBlocks},
};

type PendingNetworkRequest<Block> =
    Pin<Box<dyn Future<Output = Result<ActiveDownload<Block>, DynError>> + Send>>;

/// State of the orphan blocks downloader
#[expect(
    clippy::large_enum_variant,
    reason = "A downloader holds one state, so the size of `Downloading` is not worth an allocation per download."
)]
pub enum DownloaderState<Block> {
    /// No active download, no pending request
    Idle,
    /// Starting a new download (pending network request)
    Requesting(PendingNetworkRequest<Block>),
    /// Actively streaming blocks from the network
    Downloading(ActiveDownload<Block>),
}

/// Fetches blocks for orphan blocks by requesting their ancestors from the
/// network.
pub struct OrphanBlocksDownloader<NetAdapter, RuntimeServiceId>
where
    NetAdapter: NetworkAdapter<RuntimeServiceId>,
{
    /// Queue of blocks waiting to be fetched
    pending_orphans_queue: HashMap<HeaderId, OrphanInfo>,
    /// Network interface
    network_adapter: NetAdapter,
    /// Current state of the downloader with associated data
    state: DownloaderState<NetAdapter::Block>,
    /// Maximum number of orphans to queue
    max_pending_orphans: NonZeroUsize,
    /// Negative cache of block IDs the orphan pipeline should skip
    /// (known-invalid or older-than-LIB).
    rejected_blocks: RejectedBlocks,
    /// Waker to notify when new work is available
    waker: Option<Waker>,
    _phantom: std::marker::PhantomData<RuntimeServiceId>,
}

/// Information about an orphan block that needs to be downloaded
#[derive(Clone, Debug)]
pub struct OrphanInfo {
    /// The orphan block ID we're fetching ancestors for
    orphan_id: HeaderId,
    /// The orphan block's parent, when known to the enqueueing caller.
    /// `None` for orphans enqueued from a peer-polled tip where the parent is
    /// not yet known locally.
    parent_id: Option<HeaderId>,
    /// Local tip
    tip: HeaderId,
    /// The latest immutable block
    lib: HeaderId,
    /// The ancestors of the local tip that the first request lists as known
    tip_ancestors: AdditionalBlocks,
}

impl OrphanInfo {
    const fn new(
        block_id: HeaderId,
        parent_id: Option<HeaderId>,
        local_tip: HeaderId,
        lib: HeaderId,
        tip_ancestors: AdditionalBlocks,
    ) -> Self {
        Self {
            orphan_id: block_id,
            parent_id,
            tip: local_tip,
            lib,
            tip_ancestors,
        }
    }
}

pub struct ActiveDownload<Block> {
    /// Original orphan information
    orphan_info: OrphanInfo,
    /// Last block ID received (used to continue fetching)
    last_block_id: Option<HeaderId>,
    /// Active stream of blocks from the network
    block_stream: Option<BoxedStream<Result<(HeaderId, Block), DynError>>>,
    /// Total number of blocks received for this orphan
    total_blocks_received: usize,
    /// Time when the current orphan download attempt started.
    download_started_at: Instant,
}

impl<Block> ActiveDownload<Block> {
    fn new(
        orphan_info: OrphanInfo,
        block_stream: BoxedStream<Result<(HeaderId, Block), DynError>>,
        download_started_at: Instant,
    ) -> Self {
        Self {
            orphan_info,
            last_block_id: None,
            block_stream: Some(block_stream),
            total_blocks_received: 0,
            download_started_at,
        }
    }

    const fn orphan_block_id(&self) -> HeaderId {
        self.orphan_info.orphan_id
    }
}

impl<NetAdapter, RuntimeServiceId> OrphanBlocksDownloader<NetAdapter, RuntimeServiceId>
where
    NetAdapter: NetworkAdapter<RuntimeServiceId> + Send + Sync + Clone + 'static,
{
    pub fn new(
        network_adapter: NetAdapter,
        max_pending_orphans: NonZeroUsize,
        max_rejected_cache_size: usize,
    ) -> Self {
        Self {
            pending_orphans_queue: HashMap::new(),
            network_adapter,
            state: DownloaderState::Idle,
            max_pending_orphans,
            rejected_blocks: RejectedBlocks::new(max_rejected_cache_size),
            waker: None,
            _phantom: std::marker::PhantomData,
        }
    }

    pub async fn rotate_era(&mut self, era: Era) {
        self.network_adapter.rotate_era(era).await;
    }

    pub async fn complete_era_transition(&mut self, ended_era: Era) {
        self.network_adapter
            .complete_era_transition(ended_era)
            .await;
    }

    /// Marks a block as rejected so the orphan pipeline will refuse to
    /// re-enqueue it (or any descendant whose parent is this block) and will
    /// drop it if it surfaces from the queue later.
    pub fn insert_rejected_block(&mut self, block_id: HeaderId) {
        self.rejected_blocks.insert(block_id);
    }

    #[expect(
        clippy::cognitive_complexity,
        reason = "TODO: address this in a dedicated refactor"
    )]
    pub fn enqueue_orphan(
        &mut self,
        block_id: HeaderId,
        parent_id: Option<HeaderId>, // `None` if the caller knows only `block_id`
        current_tip: HeaderId,
        lib: HeaderId,
        tip_ancestors: AdditionalBlocks,
    ) -> Result<(), OrphanEnqueueError> {
        if self
            .rejected_blocks
            .contains_block_or_parent(&block_id, parent_id.as_ref())
        {
            debug!(
                target: LOG_TARGET, ?block_id, ?parent_id,
                "Orphan block (or its parent) is in the rejected cache, skipping enqueue"
            );
            self.insert_rejected_block(block_id);
            metrics::orphan_blocks_enqueue_rejected_total();
            return Err(OrphanEnqueueError::Rejected);
        }

        if let DownloaderState::Downloading(download) = &self.state
            && download.orphan_block_id() == block_id
        {
            debug!(target: LOG_TARGET, ?block_id, "Orphan block is already being downloaded, skipping enqueue");
            return Err(OrphanEnqueueError::AlreadyDownloading);
        }

        if self.pending_orphans_queue.contains_key(&block_id) {
            debug!(target: LOG_TARGET, ?block_id, "Orphan block is already in the queue, skipping enqueue");
            return Err(OrphanEnqueueError::AlreadyInQueue);
        }

        // If the parent is already queued, replace it with this descendant.
        // Doing this before the capacity check is safe because this removes
        // the parent from the queue, if any.
        if let Some(parent_id) = parent_id
            && self.pending_orphans_queue.contains_key(&parent_id)
        {
            debug!(
                target: LOG_TARGET,
                ?block_id, ?parent_id,
                "replacing queued parent orphan with descendant"
            );
            self.remove_orphan(&parent_id);
            metrics::orphan_blocks_replaced_total();
        }

        if self.pending_orphans_queue.len() >= self.max_pending_orphans.get() {
            warn!(
                target: LOG_TARGET,
                queue_size_limit = self.max_pending_orphans.get(),
                cur_queue_size = self.pending_orphans_queue.len(),
                ?block_id,
                "Orphan block ignored due to queue size limit"
            );

            metrics::orphan_blocks_queue_full_total();
            return Err(OrphanEnqueueError::QueueFull {
                limit: self.max_pending_orphans,
            });
        }

        self.pending_orphans_queue.insert(
            block_id,
            OrphanInfo::new(block_id, parent_id, current_tip, lib, tip_ancestors),
        );
        debug!(
            target: LOG_TARGET,
            ?block_id, ?current_tip, ?lib, queue_size = self.pending_orphans_queue.len(),
            "Orphan block enqueued for sync"
        );

        metrics::orphan_blocks_enqueued_total();
        metrics::orphan_blocks_pending(self.pending_orphans_queue.len());

        if let Some(waker) = &self.waker {
            waker.wake_by_ref();
        }
        Ok(())
    }

    fn dequeue_next_orphan(&mut self) -> Option<OrphanInfo> {
        loop {
            let block_id = self.pending_orphans_queue.keys().next().copied()?;
            let orphan_info = self.remove_orphan(&block_id)?;
            if self
                .rejected_blocks
                .contains_block_or_parent(&block_id, orphan_info.parent_id.as_ref())
            {
                debug!(
                    target: LOG_TARGET, ?block_id, parent_id = ?orphan_info.parent_id,
                    "dropping queued orphan: block (or its parent) is in the rejected cache"
                );
                self.insert_rejected_block(block_id);
                metrics::orphan_blocks_dequeue_rejected_total();
                continue;
            }
            return Some(orphan_info);
        }
    }

    async fn request_blocks_stream(
        network: NetAdapter,
        orphan_info: OrphanInfo,
        known_blocks: AdditionalBlocks,
        download_started_at: Instant,
    ) -> Result<ActiveDownload<NetAdapter::Block>, DynError> {
        // `request_blocks_from_peers` fans out to multiple peers in parallel.
        // So, we don't do retry. A single try with multiple peers is enough.
        // It's better to drain the orphan queue quicker.
        match network
            .request_blocks_from_peers(
                orphan_info.orphan_id,
                orphan_info.tip,
                orphan_info.lib,
                known_blocks,
            )
            .await
        {
            Ok(stream) => Ok(ActiveDownload::new(
                orphan_info,
                stream,
                download_started_at,
            )),
            Err(err) => {
                metrics::orphan_observe_parent_fetch_err();
                Err(err)
            }
        }
    }

    pub fn remove_orphan(&mut self, block_id: &HeaderId) -> Option<OrphanInfo> {
        let maybe_orphan_info = self.pending_orphans_queue.remove(block_id);
        if let Some(orphan_info) = &maybe_orphan_info {
            debug!(
                target: LOG_TARGET,
                ?orphan_info, queue_size = self.pending_orphans_queue.len(),
                "Orphan block removed from queue"
            );
            metrics::orphan_blocks_removed_total();
            metrics::orphan_blocks_pending(self.pending_orphans_queue.len());
        }
        maybe_orphan_info
    }

    pub fn cancel_active_download(&mut self) {
        if let DownloaderState::Downloading(download) = &mut self.state {
            let orphan_id = download.orphan_block_id();
            self.remove_orphan(&orphan_id);
            self.state = DownloaderState::Idle;
            metrics::orphan_blocks_pending(self.pending_orphans_queue.len());
        }

        if let Some(waker) = &self.waker {
            waker.wake_by_ref();
        }
    }

    pub fn should_poll(&self) -> bool {
        !self.pending_orphans_queue.is_empty() || !matches!(self.state, DownloaderState::Idle)
    }

    fn get_next_stream_input(&mut self) -> Option<(OrphanInfo, AdditionalBlocks)> {
        if let DownloaderState::Downloading(ActiveDownload {
            orphan_info,
            last_block_id: Some(last_block_id),
            ..
        }) = &mut self.state
        {
            let orphan_info = orphan_info.clone();
            let last_block_id = *last_block_id;
            return Some((orphan_info, AdditionalBlocks::from(last_block_id)));
        }

        self.dequeue_next_orphan().map(|orphan_info| {
            let tip_ancestors = orphan_info.tip_ancestors.clone();
            (orphan_info, tip_ancestors)
        })
    }
}

impl<NetAdapter, RuntimeServiceId> Stream for OrphanBlocksDownloader<NetAdapter, RuntimeServiceId>
where
    NetAdapter: NetworkAdapter<RuntimeServiceId> + Send + Sync + Clone + 'static,
    RuntimeServiceId: Send + Sync + 'static,
{
    type Item = NetAdapter::Block;

    #[expect(
        clippy::too_many_lines,
        reason = "state machine logic kept in one place for readability; refactor can follow separately"
    )]
    #[expect(
        clippy::cognitive_complexity,
        reason = "TODO: address this in a dedicated refactor"
    )]
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.waker = Some(cx.waker().clone());

        match &mut self.state {
            DownloaderState::Idle => {
                let Some((orphan_info, known_blocks)) = self.get_next_stream_input() else {
                    return Poll::Pending;
                };

                debug!(target: LOG_TARGET, ?orphan_info, ?known_blocks, "Starting new orphan block download");
                let request_blocks_stream_fut = Self::request_blocks_stream(
                    self.network_adapter.clone(),
                    orphan_info,
                    known_blocks,
                    Instant::now(),
                );

                self.state = DownloaderState::Requesting(Box::pin(request_blocks_stream_fut));

                cx.waker().wake_by_ref();
                Poll::Pending
            }
            DownloaderState::Requesting(request) => match request.as_mut().poll(cx) {
                Poll::Ready(Ok(download)) => {
                    self.state = DownloaderState::Downloading(download);

                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Poll::Ready(Err(e)) => {
                    error!(target: LOG_TARGET, "Error while starting download: {e}");
                    self.state = DownloaderState::Idle;

                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Poll::Pending => Poll::Pending,
            },
            DownloaderState::Downloading(download) => {
                let Some(block_stream) = download.block_stream.as_mut() else {
                    self.state = DownloaderState::Idle;
                    return Poll::Pending;
                };

                match block_stream.poll_next_unpin(cx) {
                    Poll::Ready(Some(Ok((block_id, block)))) => {
                        download.last_block_id = Some(block_id);
                        download.total_blocks_received = download
                            .total_blocks_received
                            .checked_add(1)
                            .expect("Block count overflow");

                        metrics::orphan_blocks_received_total();

                        if download.orphan_info.orphan_id == block_id {
                            debug!(
                                target: LOG_TARGET,
                                ?block_id,
                                total_blocks_received = download.total_blocks_received,
                                "Sync for orphan block completed"
                            );
                            metrics::orphan_observe_parent_fetch_ok(
                                download.download_started_at.elapsed(),
                            );
                            self.state = DownloaderState::Idle;
                        }

                        self.remove_orphan(&block_id);

                        cx.waker().wake_by_ref();
                        Poll::Ready(Some(block))
                    }
                    Poll::Ready(Some(Err(e))) => {
                        error!(target: LOG_TARGET, "Error while fetching blocks: {e}");

                        self.state = DownloaderState::Idle;
                        metrics::orphan_blocks_fetch_failed_total();

                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                    Poll::Ready(None) => {
                        download.block_stream = None;

                        if let Some(last_block_id) = download.last_block_id {
                            let orphan_info = download.orphan_info.clone();
                            let known_blocks = AdditionalBlocks::from(last_block_id);
                            let download_started_at = download.download_started_at;

                            debug!(
                                target: LOG_TARGET, ?orphan_info, ?known_blocks,
                                "Previous stream ended, requesting next stream for remaining blocks"
                            );

                            let request_blocks_stream_fut = Self::request_blocks_stream(
                                self.network_adapter.clone(),
                                orphan_info,
                                known_blocks,
                                download_started_at,
                            );

                            self.state =
                                DownloaderState::Requesting(Box::pin(request_blocks_stream_fut));

                            cx.waker().wake_by_ref();
                        } else {
                            debug!(
                                target: LOG_TARGET,
                                orphan_info = ?download.orphan_info,
                                "No blocks received for this orphan, ending sync"
                            );
                            let orphan_id = download.orphan_block_id();
                            self.remove_orphan(&orphan_id);

                            self.state = DownloaderState::Idle;
                            metrics::orphan_blocks_fetch_failed_total();
                            metrics::orphan_blocks_pending(self.pending_orphans_queue.len());
                        }

                        Poll::Pending
                    }
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }
}

impl<NetAdapter, RuntimeServiceId> Unpin for OrphanBlocksDownloader<NetAdapter, RuntimeServiceId> where
    NetAdapter: NetworkAdapter<RuntimeServiceId>
{
}

#[derive(Debug, thiserror::Error)]
pub enum OrphanEnqueueError {
    #[error("queue is full: limit={limit}")]
    QueueFull { limit: NonZeroUsize },
    #[error("orphan block is already being downloaded")]
    AlreadyDownloading,
    #[error("orphan block is already in the queue")]
    AlreadyInQueue,
    #[error("orphan block (or its parent) is in the rejected cache")]
    Rejected,
}

#[cfg(test)]
mod tests {
    use std::{
        pin,
        sync::{Arc, Mutex},
        time::Duration,
    };

    use futures::stream;
    use lb_cryptarchia_sync::TipResponse;
    use lb_network_service::{
        backends::mock::Mock,
        message::{BackendNetworkMsg, ChainSyncEvent},
    };
    use overwatch::services::relay::OutboundRelay;
    use tokio::time::timeout;

    use super::*;

    type TestBlock = HeaderId;
    type OrphanResults = Vec<Result<TestBlock, String>>;

    fn create_downloader() -> OrphanBlocksDownloader<MockNetworkAdapter, usize> {
        let network = MockNetworkAdapter::new();
        OrphanBlocksDownloader::new(network, ORPHAN_CACHE_SIZE, REJECTED_CACHE_SIZE)
    }

    fn create_downloader_with_responses<T>(
        chain: &[TestBlock],
        orphan_configs: Vec<(usize, Vec<T>)>,
    ) -> OrphanBlocksDownloader<MockNetworkAdapter, usize>
    where
        T: IntoBlockResult + Clone,
    {
        let mut network = MockNetworkAdapter::new();

        for (orphan_index, response_sequences) in orphan_configs {
            let orphan_id = chain[orphan_index];
            let mut last_block_id = None;

            for (i, responses) in response_sequences.iter().enumerate() {
                let block_results = responses.clone().into_block_result(chain);
                let known_block = if i == 0 { None } else { last_block_id };

                let next_last_block_id = block_results
                    .last()
                    .and_then(|result| result.as_ref().map_or(None, |block| Some(*block)));

                network = network.with_stream(orphan_id, known_block, block_results);

                last_block_id = next_last_block_id;
            }
        }

        OrphanBlocksDownloader::new(network, ORPHAN_CACHE_SIZE, REJECTED_CACHE_SIZE)
    }

    trait IntoBlockResult {
        fn into_block_result(self, chain: &[TestBlock]) -> Vec<Result<TestBlock, String>>;
    }

    impl IntoBlockResult for Vec<usize> {
        fn into_block_result(self, chain: &[TestBlock]) -> Vec<Result<TestBlock, String>> {
            self.iter().map(|&i| Ok(chain[i])).collect()
        }
    }

    impl IntoBlockResult for Vec<Result<TestBlock, String>> {
        fn into_block_result(self, _chain: &[TestBlock]) -> Vec<Result<TestBlock, String>> {
            self
        }
    }

    impl IntoBlockResult for &[usize] {
        fn into_block_result(self, chain: &[TestBlock]) -> Vec<Result<TestBlock, String>> {
            self.iter().map(|&i| Ok(chain[i])).collect()
        }
    }

    /// Collects up to `expected_count` blocks from `stream`, stopping early if
    /// the stream ends or 100ms pass.
    async fn collect_next_blocks<S>(
        stream: &mut Pin<&mut S>,
        expected_count: usize,
    ) -> Vec<TestBlock>
    where
        S: Stream<Item = TestBlock>,
    {
        let mut blocks = Vec::new();

        match timeout(Duration::from_millis(100), async {
            for _ in 0..expected_count {
                match stream.next().await {
                    Some(block) => blocks.push(block),
                    None => break,
                }
            }
        })
        .await
        {
            Err(_) | Ok(()) => blocks,
        }
    }

    fn create_chain(size: usize) -> Vec<TestBlock> {
        (0..=u8::MAX)
            .cycle()
            .take(size)
            .map(|i| HeaderId::from([i; 32]))
            .collect()
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Request {
        target: HeaderId,
        local_tip: HeaderId,
        lib: HeaderId,
        additional_blocks: AdditionalBlocks,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    struct ResponseKey {
        orphan_id: HeaderId,
        known_block: Option<HeaderId>,
    }

    #[derive(Clone)]
    struct MockNetworkAdapter {
        requests: Arc<Mutex<Vec<Request>>>,
        responses: Arc<Mutex<HashMap<ResponseKey, OrphanResults>>>,
    }

    impl Unpin for MockNetworkAdapter {}

    impl MockNetworkAdapter {
        fn new() -> Self {
            Self {
                requests: Arc::new(Mutex::new(Vec::new())),
                responses: Arc::new(Mutex::new(HashMap::new())),
            }
        }

        fn with_stream(
            self,
            orphan_id: HeaderId,
            known_block: Option<HeaderId>,
            responses: Vec<Result<TestBlock, String>>,
        ) -> Self {
            let key = ResponseKey {
                orphan_id,
                known_block,
            };
            self.responses.lock().unwrap().insert(key, responses);
            self
        }
    }

    #[async_trait::async_trait]
    impl<RuntimeServiceId> NetworkAdapter<RuntimeServiceId> for MockNetworkAdapter {
        type Backend = Mock;
        type Settings = ();
        type PeerId = ();
        type Block = TestBlock;
        type Proposal = ();

        async fn new(
            _settings: Self::Settings,
            _current_era: Era,
            _network_relay: OutboundRelay<BackendNetworkMsg<Self::Backend, RuntimeServiceId>>,
        ) -> Self {
            Self::new()
        }

        async fn rotate_era(&mut self, _era: Era) {}

        async fn complete_era_transition(&mut self, _ended_era: Era) {}

        async fn proposals_stream(&self) -> Result<BoxedStream<Self::Proposal>, DynError> {
            unimplemented!()
        }

        async fn chainsync_events_stream(&self) -> Result<BoxedStream<ChainSyncEvent>, DynError> {
            unimplemented!()
        }

        async fn request_tip(&self, _peer: Self::PeerId) -> Result<TipResponse, DynError> {
            unimplemented!()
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
            let request = Request {
                target: target_block,
                local_tip,
                lib: latest_immutable_block,
                additional_blocks: additional_blocks.clone(),
            };

            self.requests.lock().unwrap().push(request);

            let key = ResponseKey {
                orphan_id: target_block,
                known_block: additional_blocks.iter().next().copied(),
            };

            let Some(blocks) = self.responses.lock().unwrap().remove(&key) else {
                return Err("No response for this request".into());
            };
            let stream = stream::iter(blocks)
                .map(|result| result.map(|block| (block, block)).map_err(Into::into))
                .boxed();
            Ok(Box::new(stream))
        }
    }

    const ORPHAN_CACHE_SIZE: NonZeroUsize =
        NonZeroUsize::new(5).expect("ORPHAN_CACHE_SIZE must be non-zero");

    const REJECTED_CACHE_SIZE: usize = 16;

    const TEST_TIP: [u8; 32] = [10u8; 32];
    const TEST_LIB: [u8; 32] = [11u8; 32];

    #[tokio::test]
    async fn test_disabled_rejected_cache_is_noop() {
        // capacity = 0 disables the cache: inserts and lookups must be no-ops.
        let network = MockNetworkAdapter::new();
        let mut downloader: OrphanBlocksDownloader<_, usize> =
            OrphanBlocksDownloader::new(network, ORPHAN_CACHE_SIZE, 0);

        let block: HeaderId = [1u8; 32].into();
        downloader.insert_rejected_block(block);

        // Even though we just "inserted", the disabled cache should not block
        // the enqueue.
        downloader
            .enqueue_orphan(
                block,
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();
        assert!(downloader.pending_orphans_queue.contains_key(&block));
    }

    #[tokio::test]
    async fn test_enqueue_rejects_block_in_rejected_cache() {
        let mut downloader = create_downloader();
        let block: HeaderId = [1u8; 32].into();

        downloader.insert_rejected_block(block);

        assert!(matches!(
            downloader.enqueue_orphan(
                block,
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty()
            ),
            Err(OrphanEnqueueError::Rejected)
        ));
        assert!(downloader.pending_orphans_queue.is_empty());
    }

    #[tokio::test]
    async fn test_enqueue_rejects_block_whose_parent_is_in_rejected_cache() {
        let mut downloader = create_downloader();
        let parent: HeaderId = [1u8; 32].into();
        let child: HeaderId = [2u8; 32].into();

        downloader.insert_rejected_block(parent);

        assert!(matches!(
            downloader.enqueue_orphan(
                child,
                Some(parent),
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty()
            ),
            Err(OrphanEnqueueError::Rejected)
        ));
        assert!(downloader.pending_orphans_queue.is_empty());
    }

    #[tokio::test]
    async fn test_dequeue_skips_rejected_blocks() {
        let chain = create_chain(4);
        // Stream covers only block index 3 (chain[3]); the other two enqueued
        // orphans get marked rejected after being enqueued.
        // Those two should be skipped at dequeue time.
        let mut downloader =
            create_downloader_with_responses(&chain, vec![(3, vec![vec![0, 1, 2, 3]])]);
        downloader
            .enqueue_orphan(
                chain[0],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();
        downloader.insert_rejected_block(chain[0]);
        downloader
            .enqueue_orphan(
                chain[1],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();
        downloader.insert_rejected_block(chain[1]);
        downloader
            .enqueue_orphan(
                chain[3],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        let mut downloader = pin::pin!(downloader);
        let received_blocks = collect_next_blocks(&mut downloader, 4).await;
        assert_eq!(&received_blocks, &chain[0..=3]);

        // Only one request should have fired — the one for the non-rejected
        // orphan. The two rejected entries are dropped at dequeue.
        let requests = downloader
            .as_mut()
            .get_mut()
            .network_adapter
            .requests
            .lock()
            .unwrap()
            .clone();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].target, chain[3]);
    }

    #[tokio::test]
    async fn test_orphan_cache_limit() {
        let mut downloader = create_downloader();

        let mut added_orphans = Vec::new();
        for i in (0..=u8::MAX)
            .cycle()
            .take(downloader.max_pending_orphans.get())
        {
            let orphan = [i; 32].into();
            downloader
                .enqueue_orphan(
                    orphan,
                    None,
                    TEST_TIP.into(),
                    TEST_LIB.into(),
                    AdditionalBlocks::empty(),
                )
                .unwrap();
            added_orphans.push(orphan);
        }

        for orphan in &added_orphans {
            assert!(
                downloader
                    .pending_orphans_queue
                    .iter()
                    .any(|(key, _)| *key == *orphan)
            );
        }

        let extra_orphan = [255u8; 32].into();
        assert!(matches!(
            downloader.enqueue_orphan(
                extra_orphan,
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty()
            ),
            Err(OrphanEnqueueError::QueueFull { .. })
        ));

        assert_eq!(
            downloader.pending_orphans_queue.len(),
            downloader.max_pending_orphans.get()
        );

        assert!(
            !downloader
                .pending_orphans_queue
                .iter()
                .any(|(key, _)| *key == extra_orphan)
        );
    }

    #[tokio::test]
    async fn test_enqueue_replaces_queued_parent_with_descendant() {
        let mut downloader = create_downloader();

        let parent: HeaderId = [1u8; 32].into();
        let child: HeaderId = [2u8; 32].into();

        downloader
            .enqueue_orphan(
                parent,
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();
        assert!(downloader.pending_orphans_queue.contains_key(&parent));

        downloader
            .enqueue_orphan(
                child,
                Some(parent),
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        assert!(!downloader.pending_orphans_queue.contains_key(&parent));
        assert!(downloader.pending_orphans_queue.contains_key(&child));
        assert_eq!(downloader.pending_orphans_queue.len(), 1);
    }

    #[tokio::test]
    async fn test_enqueue_replaces_queued_parent_when_cache_is_full() {
        let mut downloader = create_downloader();

        let mut added_orphans = Vec::new();
        for i in (0..=u8::MAX)
            .cycle()
            .take(downloader.max_pending_orphans.get())
        {
            let orphan: HeaderId = [i; 32].into();
            downloader
                .enqueue_orphan(
                    orphan,
                    None,
                    TEST_TIP.into(),
                    TEST_LIB.into(),
                    AdditionalBlocks::empty(),
                )
                .unwrap();
            added_orphans.push(orphan);
        }

        let descendant: HeaderId = [255u8; 32].into();
        let parent_in_queue = added_orphans[0];

        downloader
            .enqueue_orphan(
                descendant,
                Some(parent_in_queue),
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        assert!(
            !downloader
                .pending_orphans_queue
                .contains_key(&parent_in_queue)
        );
        assert!(downloader.pending_orphans_queue.contains_key(&descendant));
        assert_eq!(
            downloader.pending_orphans_queue.len(),
            downloader.max_pending_orphans.get()
        );
    }

    #[tokio::test]
    async fn test_enqueue_with_unqueued_parent_does_not_replace() {
        let mut downloader = create_downloader();

        let other: HeaderId = [1u8; 32].into();
        let child: HeaderId = [2u8; 32].into();
        let absent_parent: HeaderId = [99u8; 32].into();

        downloader
            .enqueue_orphan(
                other,
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        downloader
            .enqueue_orphan(
                child,
                Some(absent_parent),
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        assert!(downloader.pending_orphans_queue.contains_key(&other));
        assert!(downloader.pending_orphans_queue.contains_key(&child));
        assert_eq!(downloader.pending_orphans_queue.len(), 2);
    }

    #[tokio::test]
    async fn test_enqueue_does_not_replace_active_download_parent() {
        let ancestor: HeaderId = [0u8; 32].into();
        let parent: HeaderId = [1u8; 32].into();
        let descendant: HeaderId = [99u8; 32].into();

        // Mock the download for `parent` to stream back [ancestor, parent].
        // Two blocks let us drive one poll (yielding `ancestor`) while the
        // download stays in `Downloading` waiting for `parent`.
        let network =
            MockNetworkAdapter::new().with_stream(parent, None, vec![Ok(ancestor), Ok(parent)]);
        let downloader = OrphanBlocksDownloader::<_, usize>::new(
            network,
            ORPHAN_CACHE_SIZE,
            REJECTED_CACHE_SIZE,
        );
        let mut downloader = pin::pin!(downloader);

        downloader
            .as_mut()
            .get_mut()
            .enqueue_orphan(
                parent,
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        // Drive one poll: `ancestor` is yielded, `parent`'s download is active.
        assert_eq!(downloader.next().await, Some(ancestor));
        assert!(matches!(
            downloader.as_mut().get_mut().state,
            DownloaderState::Downloading(_)
        ));

        // Enqueueing a descendant whose parent is the active download must not
        // disturb it — the descendant is queued normally, no replacement fires.
        downloader
            .as_mut()
            .get_mut()
            .enqueue_orphan(
                descendant,
                Some(parent),
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        let downloader_ref = downloader.as_mut().get_mut();
        assert!(
            downloader_ref
                .pending_orphans_queue
                .contains_key(&descendant)
        );
        assert_eq!(downloader_ref.pending_orphans_queue.len(), 1);
        if let DownloaderState::Downloading(download) = &downloader_ref.state {
            assert_eq!(download.orphan_block_id(), parent);
        } else {
            panic!("expected active download to remain in Downloading state");
        }
    }

    #[tokio::test]
    async fn test_orphans_with_middle_errors() {
        let chain = create_chain(8);

        let mut downloader = create_downloader_with_responses(
            &chain,
            vec![
                (
                    2,
                    vec![vec![
                        Ok(chain[0]),
                        Ok(chain[1]),
                        Err("Network error".to_owned()),
                        Ok(chain[2]),
                    ]],
                ),
                (
                    6,
                    vec![vec![
                        Ok(chain[5]),
                        Ok(chain[6]),
                        Err("Network error".to_owned()),
                        Ok(chain[7]),
                    ]],
                ),
            ],
        );
        downloader
            .enqueue_orphan(
                chain[2],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();
        downloader
            .enqueue_orphan(
                chain[6],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        let mut downloader = pin::pin!(downloader);
        let received_blocks = collect_next_blocks(&mut downloader, 6).await;

        let first_block = received_blocks.first().unwrap();
        let is_orphan_2_first = *first_block == chain[0];

        let expected = if is_orphan_2_first {
            &[chain[0..=1].to_vec(), chain[5..=6].to_vec()].concat()
        } else {
            &[chain[5..=6].to_vec(), chain[0..=1].to_vec()].concat()
        };
        assert_eq!(&received_blocks, expected);
    }

    #[tokio::test]
    async fn test_multiple_orphans() {
        let chain = create_chain(10);

        let mut downloader = create_downloader_with_responses(
            &chain,
            vec![(2, vec![vec![0, 1, 2]]), (7, vec![vec![5, 6, 7]])],
        );

        downloader
            .enqueue_orphan(
                chain[2],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();
        downloader
            .enqueue_orphan(
                chain[7],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        let mut downloader = pin::pin!(downloader);
        let received_blocks = collect_next_blocks(&mut downloader, 6).await;

        let first_block = received_blocks.first().unwrap();
        let is_orphan_2_first = *first_block == chain[0];

        let expected = if is_orphan_2_first {
            &[chain[0..=2].to_vec(), chain[5..=7].to_vec()].concat()
        } else {
            &[chain[5..=7].to_vec(), chain[0..=2].to_vec()].concat()
        };
        assert_eq!(&received_blocks, expected);
    }

    #[tokio::test]
    async fn test_following_request() {
        let chain = create_chain(5);

        let mut downloader =
            create_downloader_with_responses(&chain, vec![(4, vec![vec![0, 1, 2], vec![3, 4]])]);

        downloader
            .enqueue_orphan(
                chain[4],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        let mut downloader = pin::pin!(downloader);
        let received_blocks = collect_next_blocks(&mut downloader, 5).await;

        assert_eq!(&received_blocks, &chain);
    }

    #[tokio::test]
    async fn test_first_request_lists_tip_ancestors() {
        let chain = create_chain(5);
        let ancestor: HeaderId = [20u8; 32].into();
        let tip_ancestors =
            AdditionalBlocks::try_from([ancestor, [21u8; 32].into()]).expect("two ancestors fit");

        let network = MockNetworkAdapter::new()
            .with_stream(
                chain[4],
                Some(ancestor),
                vec![Ok(chain[0]), Ok(chain[1]), Ok(chain[2])],
            )
            .with_stream(chain[4], Some(chain[2]), vec![Ok(chain[3]), Ok(chain[4])]);
        let mut downloader: OrphanBlocksDownloader<_, usize> =
            OrphanBlocksDownloader::new(network, ORPHAN_CACHE_SIZE, REJECTED_CACHE_SIZE);

        downloader
            .enqueue_orphan(
                chain[4],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                tip_ancestors.clone(),
            )
            .unwrap();

        let mut downloader = pin::pin!(downloader);
        let received_blocks = collect_next_blocks(&mut downloader, 5).await;
        assert_eq!(&received_blocks, &chain);

        // The first request lists the tip ancestors, the next one the latest
        // downloaded block.
        let requests = downloader
            .as_mut()
            .get_mut()
            .network_adapter
            .requests
            .lock()
            .unwrap();
        let additional_blocks: Vec<_> = requests
            .iter()
            .map(|request| request.additional_blocks.clone())
            .collect();
        assert_eq!(
            additional_blocks,
            vec![tip_ancestors, AdditionalBlocks::from(chain[2])]
        );
        drop(requests);
    }

    #[tokio::test]
    async fn test_multiple_streams() {
        let chain = create_chain(10);

        let mut downloader = create_downloader_with_responses(
            &chain,
            vec![(9, vec![vec![0, 1, 2], vec![3, 4, 5], Vec::<usize>::new()])],
        );

        downloader
            .enqueue_orphan(
                chain[9],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        let mut downloader = pin::pin!(downloader);

        let received_blocks = collect_next_blocks(&mut downloader, 10).await;

        let received_ids: Vec<_> = received_blocks.iter().collect();
        let expected_ids: Vec<_> = chain[0..6].iter().collect();
        assert_eq!(received_ids, expected_ids);

        let requests = downloader
            .as_mut()
            .get_mut()
            .network_adapter
            .requests
            .lock()
            .unwrap();
        assert_eq!(requests.len(), 3);

        drop(requests);
    }

    #[tokio::test]
    async fn test_cancel_active_stream_while_processing() {
        let chain = create_chain(10);

        let mut downloader = create_downloader_with_responses(
            &chain,
            vec![(2, vec![vec![0, 1, 2]]), (7, vec![vec![5, 6, 7]])],
        );

        downloader
            .enqueue_orphan(
                chain[2],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();
        downloader
            .enqueue_orphan(
                chain[7],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        let mut received_blocks = Vec::new();
        let mut downloader = pin::pin!(downloader);

        if let Some(block) = downloader.next().await {
            received_blocks.push(block);
        }

        let downloader_mut = downloader.as_mut().get_mut();
        downloader_mut.cancel_active_download();

        let additional_blocks = collect_next_blocks(&mut downloader, 3).await;
        received_blocks.extend(additional_blocks);

        assert_eq!(received_blocks.len(), 4);

        let is_orphan_1_first = received_blocks[0] == chain[0];

        if is_orphan_1_first {
            assert_eq!(received_blocks[0], chain[0]);
            assert_eq!(received_blocks[1], chain[5]);
            assert_eq!(received_blocks[2], chain[6]);
            assert_eq!(received_blocks[3], chain[7]);
        } else {
            assert_eq!(received_blocks[0], chain[5]);
            assert_eq!(received_blocks[1], chain[0]);
            assert_eq!(received_blocks[2], chain[1]);
            assert_eq!(received_blocks[3], chain[2]);
        }
    }

    #[tokio::test]
    async fn test_add_duplicate_orphan_while_streaming() {
        let chain = create_chain(5);

        let mut downloader =
            create_downloader_with_responses(&chain, vec![(4, vec![vec![0, 1, 2, 3, 4]])]);

        downloader
            .enqueue_orphan(
                chain[4],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        let mut downloader = pin::pin!(downloader);

        if downloader.next().await.is_some() {
            assert!(matches!(
                downloader.as_mut().get_mut().enqueue_orphan(
                    chain[4],
                    None,
                    [20u8; 32].into(),
                    [21u8; 32].into(),
                    AdditionalBlocks::empty()
                ),
                Err(OrphanEnqueueError::AlreadyDownloading)
            ));

            assert!(
                !downloader
                    .as_mut()
                    .get_mut()
                    .pending_orphans_queue
                    .contains_key(&chain[4])
            );

            assert!(matches!(
                downloader.as_mut().get_mut().state,
                DownloaderState::Downloading(_)
            ));
            if let DownloaderState::Downloading(download) = &downloader.as_mut().get_mut().state {
                assert_eq!(download.orphan_block_id(), chain[4]);
            }
        }
    }

    #[tokio::test]
    async fn test_cancel_orphan_during_streaming() {
        let chain = create_chain(8);

        let mut downloader = create_downloader_with_responses(
            &chain,
            vec![(3, vec![vec![0, 1, 2, 3]]), (7, vec![vec![4, 5, 6, 7]])],
        );

        downloader
            .enqueue_orphan(
                chain[3],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();
        downloader
            .enqueue_orphan(
                chain[7],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        let mut received_blocks = Vec::new();
        let mut downloader = pin::pin!(downloader);

        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        if let Poll::Ready(Some(block)) = downloader.as_mut().poll_next(&mut cx) {
            received_blocks.push(block);

            downloader.as_mut().get_mut().cancel_active_download();
        }

        let additional_blocks = collect_next_blocks(&mut downloader, 4).await;
        received_blocks.extend(additional_blocks);

        let is_from_orphan1 = received_blocks[0] == chain[0];
        let expected_blocks = if is_from_orphan1 {
            &chain[0..=3]
        } else {
            &chain[4..=7]
        };

        assert_eq!(&received_blocks, expected_blocks);
    }

    #[tokio::test]
    async fn test_add_orphan_after_idle() {
        let chain = create_chain(6);

        let mut downloader = create_downloader_with_responses(
            &chain,
            vec![(2, vec![vec![0, 1, 2]]), (5, vec![vec![3, 4, 5]])],
        );

        downloader
            .enqueue_orphan(
                chain[2],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        let mut downloader = pin::pin!(downloader);

        let first_batch = collect_next_blocks(&mut downloader, 3).await;
        let expected = &chain[0..=2];
        assert_eq!(&first_batch, expected);

        downloader
            .as_mut()
            .get_mut()
            .enqueue_orphan(
                chain[5],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        let second_batch = collect_next_blocks(&mut downloader, 3).await;
        let expected = &chain[3..=5];
        assert_eq!(&second_batch, expected);

        let all_blocks: Vec<_> = first_batch.into_iter().chain(second_batch).collect();
        assert_eq!(&all_blocks, &chain);
    }

    #[tokio::test]
    async fn test_stop_at_orphan_block() {
        let chain = create_chain(5);
        let mut downloader =
            create_downloader_with_responses(&chain, vec![(2, vec![vec![0, 1, 2, 3, 4]])]);

        downloader
            .enqueue_orphan(
                chain[2],
                None,
                TEST_TIP.into(),
                TEST_LIB.into(),
                AdditionalBlocks::empty(),
            )
            .unwrap();

        let mut downloader = pin::pin!(downloader);
        let received_blocks = collect_next_blocks(&mut downloader, 3).await;

        assert_eq!(&received_blocks, &chain[0..=2]);

        assert!(matches!(
            downloader.as_mut().get_mut().state,
            DownloaderState::Idle
        ));
    }
}
