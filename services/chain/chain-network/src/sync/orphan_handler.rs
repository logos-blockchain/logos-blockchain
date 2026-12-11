use std::{
    collections::HashMap,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

use futures::{Stream, StreamExt as _};
use lb_core::header::HeaderId;
use lb_cryptarchia_sync::AdditionalBlocks;
use overwatch::DynError;
use tokio::time::{Instant, Sleep, sleep_until};
use tracing::{debug, error, warn};

use crate::{
    metrics,
    network::{BoxedStream, NetworkAdapter, is_recoverable_download_error},
    sync::{LOG_TARGET, rejected_blocks::RejectedBlocks},
};

// Each attempt can already try several peers. Allow six replacements, with
// delays of 1, 2, 4, 8, 16 and 16 seconds, to give routing and peers time to
// recover without continuously requesting the same ancestry.
const MAX_RETRIES: u32 = 6;

type BlockStream<Block> = BoxedStream<Result<(HeaderId, Block), DynError>>;
type PendingNetworkRequest<Block> =
    Pin<Box<dyn Future<Output = Result<BlockStream<Block>, DynError>> + Send>>;

#[expect(
    clippy::large_enum_variant,
    reason = "Keep one request context inline and avoid allocating it on every attempt"
)]
enum DownloaderState<Block> {
    Idle,
    Requesting(OrphanInfo, PendingNetworkRequest<Block>),
    Downloading(Box<ActiveDownload<Block>>),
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
    retry_network_failures: bool,
    retry_sleep: Option<Pin<Box<Sleep>>>,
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
    last_applied_block_id: Option<HeaderId>,
    download_started_at: Option<Instant>,
    retries: u32,
    retry_at: Option<Instant>,
}

impl OrphanInfo {
    const fn new(
        block_id: HeaderId,
        parent_id: Option<HeaderId>,
        local_tip: HeaderId,
        lib: HeaderId,
    ) -> Self {
        Self {
            orphan_id: block_id,
            parent_id,
            tip: local_tip,
            lib,
            last_applied_block_id: None,
            download_started_at: None,
            retries: 0,
            retry_at: None,
        }
    }
}

struct ActiveDownload<Block> {
    orphan_info: OrphanInfo,
    /// Continuation advertised when this stream was opened.
    requested_progress: Option<HeaderId>,
    /// Latest yielded block awaiting the caller's processing result.
    last_received_block_id: Option<HeaderId>,
    block_stream: BlockStream<Block>,
    total_blocks_received: usize,
}

impl<Block> ActiveDownload<Block> {
    fn new(orphan_info: OrphanInfo, block_stream: BlockStream<Block>) -> Self {
        Self {
            requested_progress: orphan_info.last_applied_block_id,
            orphan_info,
            last_received_block_id: None,
            block_stream,
            total_blocks_received: 0,
        }
    }

    const fn orphan_block_id(&self) -> HeaderId {
        self.orphan_info.orphan_id
    }
}

impl<NetAdapter, RuntimeServiceId> OrphanBlocksDownloader<NetAdapter, RuntimeServiceId>
where
    NetAdapter: NetworkAdapter<RuntimeServiceId> + Send + Sync + Clone + 'static,
    NetAdapter::Block: Clone + Send + Sync + 'static,
    RuntimeServiceId: Send + Sync + 'static,
{
    pub fn new(
        network_adapter: NetAdapter,
        max_pending_orphans: NonZeroUsize,
        max_rejected_cache_size: usize,
    ) -> Self {
        Self::new_inner(
            network_adapter,
            max_pending_orphans,
            max_rejected_cache_size,
            false,
        )
    }

    /// Creates the long-lived downloader used after initial block download.
    /// Recoverable network failures requeue the original orphan with backoff.
    pub fn new_for_runtime_orphans(
        network_adapter: NetAdapter,
        max_pending_orphans: NonZeroUsize,
        max_rejected_cache_size: usize,
    ) -> Self {
        Self::new_inner(
            network_adapter,
            max_pending_orphans,
            max_rejected_cache_size,
            true,
        )
    }

    fn new_inner(
        network_adapter: NetAdapter,
        max_pending_orphans: NonZeroUsize,
        max_rejected_cache_size: usize,
        retry_network_failures: bool,
    ) -> Self {
        Self {
            pending_orphans_queue: HashMap::new(),
            network_adapter,
            retry_network_failures,
            retry_sleep: None,
            state: DownloaderState::Idle,
            max_pending_orphans,
            rejected_blocks: RejectedBlocks::new(max_rejected_cache_size),
            waker: None,
            _phantom: std::marker::PhantomData,
        }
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

        if self.active_orphan() == Some(block_id) {
            debug!(target: LOG_TARGET, ?block_id, "Orphan block is already being downloaded, skipping enqueue");
            return Err(OrphanEnqueueError::AlreadyDownloading);
        }

        if self.pending_orphans_queue.contains_key(&block_id) {
            debug!(target: LOG_TARGET, ?block_id, "Orphan block is already in the queue, skipping enqueue");
            return Err(OrphanEnqueueError::AlreadyInQueue);
        }

        // Coalesce fresh queue entries. A scheduled retry owns its progress
        // and budget until the parent is applied or its retry policy ends.
        // Doing this before the capacity check is safe because this removes
        // the parent from the queue, if any.
        if let Some(parent_id) = parent_id
            && self
                .pending_orphans_queue
                .get(&parent_id)
                .is_some_and(|parent| parent.retry_at.is_none())
        {
            debug!(
                target: LOG_TARGET,
                ?block_id, ?parent_id,
                "replacing queued parent orphan with descendant"
            );
            self.remove_orphan(&parent_id);
            metrics::orphan_blocks_replaced_total();
        }

        // Reserve a pending slot for active runtime work so recovery can
        // requeue it even when other orphans reach capacity.
        let occupied = self.pending_orphans_queue.len()
            + usize::from(self.retry_network_failures && self.active_orphan().is_some());
        if occupied >= self.max_pending_orphans.get() {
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
            OrphanInfo::new(block_id, parent_id, current_tip, lib),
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

    fn active_orphan(&self) -> Option<HeaderId> {
        match &self.state {
            DownloaderState::Idle => None,
            DownloaderState::Requesting(orphan, _) => Some(orphan.orphan_id),
            DownloaderState::Downloading(download) => Some(download.orphan_block_id()),
        }
    }

    fn dequeue_next_orphan(&mut self, cx: &mut Context<'_>) -> Option<OrphanInfo> {
        let now = Instant::now();
        loop {
            let ready_id = self
                .pending_orphans_queue
                .iter()
                .find_map(|(id, orphan)| orphan.retry_at.is_none_or(|at| at <= now).then_some(*id));
            let Some(block_id) = ready_id else {
                if let Some(deadline) = self
                    .pending_orphans_queue
                    .values()
                    .filter_map(|orphan| orphan.retry_at)
                    .min()
                {
                    let sleep = self
                        .retry_sleep
                        .get_or_insert_with(|| Box::pin(sleep_until(deadline)));
                    if sleep.deadline() != deadline {
                        sleep.as_mut().reset(deadline);
                    }
                    if sleep.as_mut().poll(cx).is_ready() {
                        cx.waker().wake_by_ref();
                    }
                }
                return None;
            };
            let orphan = self.remove_orphan(&block_id)?;
            if !self.is_rejected(&orphan) {
                self.retry_sleep = None;
                return Some(orphan);
            }

            debug!(target: LOG_TARGET, ?block_id, parent_id = ?orphan.parent_id,
                "dropping queued orphan: block (or its parent) is in the rejected cache");
            self.insert_rejected_block(block_id);
            metrics::orphan_blocks_dequeue_rejected_total();
        }
    }

    fn is_rejected(&mut self, orphan: &OrphanInfo) -> bool {
        self.rejected_blocks
            .contains_block_or_parent(&orphan.orphan_id, orphan.parent_id.as_ref())
    }

    fn retry_orphan(&mut self, mut orphan: OrphanInfo, error: &DynError) {
        if !self.retry_network_failures
            || !is_recoverable_download_error(error)
            || self.is_rejected(&orphan)
        {
            return;
        }
        if orphan.retries == MAX_RETRIES {
            warn!(target: LOG_TARGET, orphan_id = ?orphan.orphan_id, "Orphan download retry limit reached");
            return;
        }

        let delay = Duration::from_secs(1 << orphan.retries.min(4));
        orphan.retry_at = Some(Instant::now() + delay);
        orphan.retries += 1;
        debug!(target: LOG_TARGET, orphan_id = ?orphan.orphan_id, retry = orphan.retries, ?delay,
            "Requeueing interrupted orphan download");
        self.pending_orphans_queue.insert(orphan.orphan_id, orphan);
        metrics::orphan_blocks_pending(self.pending_orphans_queue.len());
    }

    fn start_request(&mut self, mut orphan: OrphanInfo) {
        let network = self.network_adapter.clone();
        let additional_blocks = orphan
            .last_applied_block_id
            .map_or_else(AdditionalBlocks::empty, AdditionalBlocks::from);
        orphan.download_started_at.get_or_insert_with(Instant::now);
        let OrphanInfo {
            orphan_id,
            tip,
            lib,
            ..
        } = orphan;
        debug!(target: LOG_TARGET, ?orphan, ?additional_blocks, "Starting orphan block download");
        let request = Box::pin(async move {
            network
                .request_blocks_from_peers(orphan_id, tip, lib, additional_blocks)
                .await
        });
        self.state = DownloaderState::Requesting(orphan, request);
    }

    /// Removes the given orphan, including an opening request or a queued
    /// retry.
    pub fn remove_orphan(&mut self, block_id: &HeaderId) -> Option<OrphanInfo> {
        if self.active_orphan() == Some(*block_id) {
            self.state = DownloaderState::Idle;
            if let Some(waker) = &self.waker {
                waker.wake_by_ref();
            }
        }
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
        if let Some(orphan_id) = self.active_orphan() {
            self.remove_orphan(&orphan_id);
        }
    }

    /// Uses an applied or already-applied block as continuation context and
    /// retires any queued download for that block.
    pub fn mark_last_block_applied(&mut self) {
        if let DownloaderState::Downloading(download) = &mut self.state
            && let Some(block_id) = download.last_received_block_id.take()
        {
            download.orphan_info.last_applied_block_id = Some(block_id);
            self.remove_orphan(&block_id);
        }
    }

    pub fn should_poll(&self) -> bool {
        !self.pending_orphans_queue.is_empty() || !matches!(self.state, DownloaderState::Idle)
    }
}

impl<NetAdapter, RuntimeServiceId> Stream for OrphanBlocksDownloader<NetAdapter, RuntimeServiceId>
where
    NetAdapter: NetworkAdapter<RuntimeServiceId> + Send + Sync + Clone + 'static,
    NetAdapter::Block: Clone + Send + Sync + 'static,
    RuntimeServiceId: Send + Sync + 'static,
{
    type Item = NetAdapter::Block;

    #[expect(
        clippy::cognitive_complexity,
        reason = "Keep the downloader state transitions together"
    )]
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.waker = Some(cx.waker().clone());

        match &mut self.state {
            DownloaderState::Idle => {
                if let Some(orphan) = self.dequeue_next_orphan(cx) {
                    self.start_request(orphan);
                    cx.waker().wake_by_ref();
                }
            }
            DownloaderState::Requesting(orphan, request) => match request.as_mut().poll(cx) {
                Poll::Ready(Ok(stream)) => {
                    let download = ActiveDownload::new(orphan.clone(), stream);
                    self.state = DownloaderState::Downloading(Box::new(download));
                    cx.waker().wake_by_ref();
                }
                Poll::Ready(Err(error)) => {
                    error!(target: LOG_TARGET, "Error while starting download: {error}");
                    metrics::orphan_observe_parent_fetch_err();
                    let orphan = orphan.clone();
                    self.state = DownloaderState::Idle;
                    self.retry_orphan(orphan, &error);
                    cx.waker().wake_by_ref();
                }
                Poll::Pending => {}
            },
            DownloaderState::Downloading(download) => {
                match download.block_stream.poll_next_unpin(cx) {
                    Poll::Ready(Some(Ok((block_id, block)))) => {
                        download.last_received_block_id = Some(block_id);
                        download.total_blocks_received = download
                            .total_blocks_received
                            .checked_add(1)
                            .expect("Block count overflow");
                        metrics::orphan_blocks_received_total();

                        if download.orphan_block_id() == block_id {
                            debug!(target: LOG_TARGET, ?block_id,
                            total_blocks_received = download.total_blocks_received,
                            "Sync for orphan block completed");
                            metrics::orphan_observe_parent_fetch_ok(
                                download
                                    .orphan_info
                                    .download_started_at
                                    .expect("request started")
                                    .elapsed(),
                            );
                            self.remove_orphan(&block_id);
                        }

                        cx.waker().wake_by_ref();
                        return Poll::Ready(Some(block));
                    }
                    Poll::Ready(Some(Err(error))) => {
                        error!(target: LOG_TARGET, "Error while fetching blocks: {error}");
                        metrics::orphan_blocks_fetch_failed_total();
                        let orphan = download.orphan_info.clone();
                        self.state = DownloaderState::Idle;
                        self.retry_orphan(orphan, &error);
                        cx.waker().wake_by_ref();
                    }
                    Poll::Ready(None) => {
                        let orphan = download.orphan_info.clone();
                        let made_progress =
                            orphan.last_applied_block_id != download.requested_progress;
                        self.state = DownloaderState::Idle;
                        if made_progress {
                            self.start_request(orphan);
                        } else {
                            debug!(target: LOG_TARGET, ?orphan, "No new blocks applied, ending orphan sync");
                            metrics::orphan_blocks_fetch_failed_total();
                        }
                        cx.waker().wake_by_ref();
                    }
                    Poll::Pending => {}
                }
            }
        }
        Poll::Pending
    }
}

impl<NetAdapter, RuntimeServiceId> Unpin for OrphanBlocksDownloader<NetAdapter, RuntimeServiceId>
where
    NetAdapter: NetworkAdapter<RuntimeServiceId>,
    NetAdapter::Block: Clone + Send + Sync + 'static,
    RuntimeServiceId: Send + Sync + 'static,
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
        collections::VecDeque,
        pin,
        sync::{Arc, Mutex},
    };

    use futures::stream;
    use lb_binary_codec::canonical::DecodeError;
    use lb_cryptarchia_engine::Era;
    use lb_cryptarchia_sync::TipResponse;
    use lb_network_service::{
        backends::mock::Mock,
        message::{BackendNetworkMsg, ChainSyncEvent},
    };
    use overwatch::services::relay::OutboundRelay;
    use tokio::time::timeout;

    use super::*;

    type TestBlock = HeaderId;
    type OrphanResults = Vec<Result<TestBlock, TestStreamError>>;
    type MockResponses = HashMap<ResponseKey, VecDeque<Result<OrphanResults, TestStreamError>>>;

    #[derive(Clone, Debug, thiserror::Error)]
    enum TestStreamError {
        #[error("{0}")]
        Message(String),
        #[error("unexpected end of response stream")]
        UnexpectedEof,
        #[error("invalid block encoding")]
        Decode,
    }

    impl TestStreamError {
        fn into_dyn_error(self) -> DynError {
            match self {
                Self::Message(message) => Box::new(std::io::Error::other(message)),
                Self::Decode => Box::new(DecodeError::unknown_discriminant::<u64>(0)),
                Self::UnexpectedEof => {
                    Box::new(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))
                }
            }
        }
    }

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
        fn into_block_result(self, chain: &[TestBlock]) -> OrphanResults;
    }

    impl IntoBlockResult for Vec<usize> {
        fn into_block_result(self, chain: &[TestBlock]) -> OrphanResults {
            self.iter().map(|&i| Ok(chain[i])).collect()
        }
    }

    impl IntoBlockResult for Vec<Result<TestBlock, String>> {
        fn into_block_result(self, _chain: &[TestBlock]) -> OrphanResults {
            self.into_iter()
                .map(|result| result.map_err(TestStreamError::Message))
                .collect()
        }
    }

    impl IntoBlockResult for &[usize] {
        fn into_block_result(self, chain: &[TestBlock]) -> OrphanResults {
            self.iter().map(|&i| Ok(chain[i])).collect()
        }
    }

    /// Collects up to `expected_count` blocks from `stream`, stopping early if
    /// the stream ends or 100ms pass.
    async fn collect_next_blocks(
        stream: &mut Pin<&mut OrphanBlocksDownloader<MockNetworkAdapter, usize>>,
        expected_count: usize,
    ) -> Vec<TestBlock> {
        let mut blocks = Vec::new();

        match timeout(Duration::from_millis(100), async {
            for _ in 0..expected_count {
                match stream.next().await {
                    Some(block) => {
                        stream.as_mut().get_mut().mark_last_block_applied();
                        blocks.push(block);
                    }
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
        (0..size).map(|i| HeaderId::from([i as u8; 32])).collect()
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
        responses: Arc<Mutex<MockResponses>>,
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
            responses: OrphanResults,
        ) -> Self {
            self.with_response(orphan_id, known_block, Ok(responses))
        }

        fn with_response(
            self,
            orphan_id: HeaderId,
            known_block: Option<HeaderId>,
            response: Result<OrphanResults, TestStreamError>,
        ) -> Self {
            let key = ResponseKey {
                orphan_id,
                known_block,
            };
            self.responses
                .lock()
                .unwrap()
                .entry(key)
                .or_default()
                .push_back(response);
            self
        }
    }

    #[async_trait::async_trait]
    impl<RuntimeServiceId: Send + Sync> NetworkAdapter<RuntimeServiceId> for MockNetworkAdapter {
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
        ) -> Result<BlockStream<Self::Block>, DynError> {
            unimplemented!()
        }

        async fn request_blocks_from_peers(
            &self,
            target_block: HeaderId,
            local_tip: HeaderId,
            latest_immutable_block: HeaderId,
            additional_blocks: AdditionalBlocks,
        ) -> Result<BlockStream<Self::Block>, DynError> {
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

            let response = self
                .responses
                .lock()
                .unwrap()
                .get_mut(&key)
                .and_then(VecDeque::pop_front)
                .ok_or("No response for this request")?;
            let blocks = response.map_err(TestStreamError::into_dyn_error)?;
            Ok(Box::new(stream::iter(blocks).map(|result| {
                result
                    .map(|block| (block, block))
                    .map_err(TestStreamError::into_dyn_error)
            })))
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
            .enqueue_orphan(block, None, TEST_TIP.into(), TEST_LIB.into())
            .unwrap();
        assert!(downloader.pending_orphans_queue.contains_key(&block));
    }

    #[tokio::test]
    async fn test_enqueue_rejects_block_in_rejected_cache() {
        let mut downloader = create_downloader();
        let block: HeaderId = [1u8; 32].into();

        downloader.insert_rejected_block(block);

        assert!(matches!(
            downloader.enqueue_orphan(block, None, TEST_TIP.into(), TEST_LIB.into()),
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
            downloader.enqueue_orphan(child, Some(parent), TEST_TIP.into(), TEST_LIB.into()),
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
            .enqueue_orphan(chain[0], None, TEST_TIP.into(), TEST_LIB.into())
            .unwrap();
        downloader.insert_rejected_block(chain[0]);
        downloader
            .enqueue_orphan(chain[1], None, TEST_TIP.into(), TEST_LIB.into())
            .unwrap();
        downloader.insert_rejected_block(chain[1]);
        downloader
            .enqueue_orphan(chain[3], None, TEST_TIP.into(), TEST_LIB.into())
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
        for i in 0..downloader.max_pending_orphans.get() {
            let orphan = [i as u8; 32].into();
            downloader
                .enqueue_orphan(orphan, None, TEST_TIP.into(), TEST_LIB.into())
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
            downloader.enqueue_orphan(extra_orphan, None, TEST_TIP.into(), TEST_LIB.into()),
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
            .enqueue_orphan(parent, None, TEST_TIP.into(), TEST_LIB.into())
            .unwrap();
        assert!(downloader.pending_orphans_queue.contains_key(&parent));

        downloader
            .enqueue_orphan(child, Some(parent), TEST_TIP.into(), TEST_LIB.into())
            .unwrap();

        assert!(!downloader.pending_orphans_queue.contains_key(&parent));
        assert!(downloader.pending_orphans_queue.contains_key(&child));
        assert_eq!(downloader.pending_orphans_queue.len(), 1);
    }

    #[tokio::test]
    async fn test_enqueue_replaces_queued_parent_when_cache_is_full() {
        let mut downloader = create_downloader();

        let mut added_orphans = Vec::new();
        for i in 0..downloader.max_pending_orphans.get() {
            let orphan: HeaderId = [i as u8; 32].into();
            downloader
                .enqueue_orphan(orphan, None, TEST_TIP.into(), TEST_LIB.into())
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
            .enqueue_orphan(other, None, TEST_TIP.into(), TEST_LIB.into())
            .unwrap();

        downloader
            .enqueue_orphan(child, Some(absent_parent), TEST_TIP.into(), TEST_LIB.into())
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
            .enqueue_orphan(parent, None, TEST_TIP.into(), TEST_LIB.into())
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
            .enqueue_orphan(descendant, Some(parent), TEST_TIP.into(), TEST_LIB.into())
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
            .enqueue_orphan(chain[2], None, TEST_TIP.into(), TEST_LIB.into())
            .unwrap();
        downloader
            .enqueue_orphan(chain[6], None, TEST_TIP.into(), TEST_LIB.into())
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
            .enqueue_orphan(chain[2], None, TEST_TIP.into(), TEST_LIB.into())
            .unwrap();
        downloader
            .enqueue_orphan(chain[7], None, TEST_TIP.into(), TEST_LIB.into())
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
            .enqueue_orphan(chain[4], None, TEST_TIP.into(), TEST_LIB.into())
            .unwrap();

        let mut downloader = pin::pin!(downloader);
        let received_blocks = collect_next_blocks(&mut downloader, 5).await;

        assert_eq!(&received_blocks, &chain);
    }

    #[tokio::test]
    async fn test_multiple_streams() {
        let chain = create_chain(10);

        let mut downloader = create_downloader_with_responses(
            &chain,
            vec![(9, vec![vec![0, 1, 2], vec![3, 4, 5], Vec::<usize>::new()])],
        );

        downloader
            .enqueue_orphan(chain[9], None, TEST_TIP.into(), TEST_LIB.into())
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
            .enqueue_orphan(chain[2], None, TEST_TIP.into(), TEST_LIB.into())
            .unwrap();
        downloader
            .enqueue_orphan(chain[7], None, TEST_TIP.into(), TEST_LIB.into())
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
            .enqueue_orphan(chain[4], None, TEST_TIP.into(), TEST_LIB.into())
            .unwrap();

        let mut downloader = pin::pin!(downloader);

        if downloader.next().await.is_some() {
            assert!(matches!(
                downloader.as_mut().get_mut().enqueue_orphan(
                    chain[4],
                    None,
                    [20u8; 32].into(),
                    [21u8; 32].into()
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
            .enqueue_orphan(chain[3], None, TEST_TIP.into(), TEST_LIB.into())
            .unwrap();
        downloader
            .enqueue_orphan(chain[7], None, TEST_TIP.into(), TEST_LIB.into())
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
            .enqueue_orphan(chain[2], None, TEST_TIP.into(), TEST_LIB.into())
            .unwrap();

        let mut downloader = pin::pin!(downloader);

        let first_batch = collect_next_blocks(&mut downloader, 3).await;
        let expected = &chain[0..=2];
        assert_eq!(&first_batch, expected);

        downloader
            .as_mut()
            .get_mut()
            .enqueue_orphan(chain[5], None, TEST_TIP.into(), TEST_LIB.into())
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
            .enqueue_orphan(chain[2], None, TEST_TIP.into(), TEST_LIB.into())
            .unwrap();

        let mut downloader = pin::pin!(downloader);
        let received_blocks = collect_next_blocks(&mut downloader, 3).await;

        assert_eq!(&received_blocks, &chain[0..=2]);

        assert!(matches!(
            downloader.as_mut().get_mut().state,
            DownloaderState::Idle
        ));
    }

    fn runtime_downloader(
        network: &MockNetworkAdapter,
        orphan: HeaderId,
        parent: HeaderId,
    ) -> OrphanBlocksDownloader<MockNetworkAdapter, usize> {
        let mut downloader = OrphanBlocksDownloader::new_for_runtime_orphans(
            network.clone(),
            ORPHAN_CACHE_SIZE,
            REJECTED_CACHE_SIZE,
        );
        downloader
            .enqueue_orphan(orphan, Some(parent), TEST_TIP.into(), TEST_LIB.into())
            .unwrap();
        downloader
    }

    async fn next_runtime_block(
        mut downloader: Pin<&mut OrphanBlocksDownloader<MockNetworkAdapter, usize>>,
    ) -> TestBlock {
        let block = timeout(Duration::from_secs(60), downloader.next())
            .await
            .expect("orphan download should make progress")
            .unwrap();
        downloader.as_mut().get_mut().mark_last_block_applied();
        block
    }

    fn assert_requests(
        network: &MockNetworkAdapter,
        orphan: HeaderId,
        expected_progress: &[Option<HeaderId>],
    ) {
        let requests = network.requests.lock().unwrap();
        assert_eq!(requests.len(), expected_progress.len());
        for (request, progress) in requests.iter().zip(expected_progress) {
            assert_eq!(request.target, orphan);
            assert_eq!(request.local_tip, TEST_TIP.into());
            assert_eq!(request.lib, TEST_LIB.into());
            assert_eq!(
                request.additional_blocks,
                progress.map_or_else(AdditionalBlocks::empty, AdditionalBlocks::from)
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn runtime_orphan_recovers_after_request_start_failure() {
        let chain = create_chain(4);
        let orphan = chain[3];
        let network = MockNetworkAdapter::new()
            .with_response(orphan, None, Err(TestStreamError::UnexpectedEof))
            .with_stream(orphan, None, vec![Ok(orphan)]);
        let mut downloader = pin::pin!(runtime_downloader(&network, orphan, chain[2]));

        assert_eq!(next_runtime_block(downloader.as_mut()).await, orphan);
        assert_requests(&network, orphan, &[None, None]);
    }

    #[tokio::test(start_paused = true)]
    async fn runtime_orphan_recovers_from_current_stream_interruption_without_progress() {
        let chain = create_chain(4);
        let orphan = chain[3];
        let network = MockNetworkAdapter::new()
            .with_stream(orphan, None, vec![Err(TestStreamError::UnexpectedEof)])
            .with_stream(orphan, None, vec![Ok(orphan)]);
        let mut downloader = pin::pin!(runtime_downloader(&network, orphan, chain[2]));

        assert_eq!(next_runtime_block(downloader.as_mut()).await, orphan);
        assert_requests(&network, orphan, &[None, None]);
    }

    #[tokio::test(start_paused = true)]
    async fn runtime_orphan_preserves_acknowledged_progress_across_multiple_failures() {
        let chain = create_chain(5);
        let [first, parent, orphan] = [chain[2], chain[3], chain[4]];
        let network = MockNetworkAdapter::new()
            .with_stream(
                orphan,
                None,
                vec![Ok(first), Err(TestStreamError::UnexpectedEof)],
            )
            .with_response(orphan, Some(first), Err(TestStreamError::UnexpectedEof))
            .with_stream(
                orphan,
                Some(first),
                vec![
                    Ok(parent),
                    Err(TestStreamError::Message("connection reset".to_owned())),
                ],
            )
            .with_stream(orphan, Some(parent), vec![Ok(orphan)]);
        let mut downloader = pin::pin!(runtime_downloader(&network, orphan, parent));

        for block in [first, parent, orphan] {
            assert_eq!(next_runtime_block(downloader.as_mut()).await, block);
        }
        assert_requests(
            &network,
            orphan,
            &[None, Some(first), Some(first), Some(parent)],
        );
    }

    #[tokio::test(start_paused = true)]
    async fn rejected_received_block_is_not_used_as_continuation() {
        let chain = create_chain(5);
        let [applied, rejected, orphan] = [chain[1], chain[2], chain[4]];
        let network = MockNetworkAdapter::new()
            .with_stream(
                orphan,
                None,
                vec![
                    Ok(applied),
                    Ok(rejected),
                    Err(TestStreamError::UnexpectedEof),
                ],
            )
            .with_stream(orphan, Some(applied), vec![Ok(orphan)]);
        let mut downloader = pin::pin!(runtime_downloader(&network, orphan, chain[3]));

        assert_eq!(next_runtime_block(downloader.as_mut()).await, applied);
        assert_eq!(downloader.next().await, Some(rejected));
        downloader.insert_rejected_block(rejected);

        assert_eq!(next_runtime_block(downloader.as_mut()).await, orphan);
        assert_requests(&network, orphan, &[None, Some(applied)]);
    }

    #[tokio::test(start_paused = true)]
    async fn runtime_orphan_completes_without_replacement() {
        let chain = create_chain(4);
        let [parent, orphan] = [chain[2], chain[3]];
        let network =
            MockNetworkAdapter::new().with_stream(orphan, None, vec![Ok(parent), Ok(orphan)]);
        let mut downloader = pin::pin!(runtime_downloader(&network, orphan, parent));

        for block in [parent, orphan] {
            assert_eq!(next_runtime_block(downloader.as_mut()).await, block);
        }
        assert!(
            timeout(Duration::from_secs(60), downloader.next())
                .await
                .is_err()
        );
        assert!(!downloader.should_poll());
        assert_requests(&network, orphan, &[None]);
    }

    #[tokio::test(start_paused = true)]
    async fn runtime_orphan_does_not_retry_invalid_responses() {
        let chain = create_chain(4);
        let orphan = chain[3];
        for response in [
            Err(TestStreamError::Decode),
            Ok(vec![Err(TestStreamError::Decode)]),
        ] {
            let network = MockNetworkAdapter::new().with_response(orphan, None, response);
            let mut downloader = pin::pin!(runtime_downloader(&network, orphan, chain[2]));

            assert!(
                timeout(Duration::from_secs(60), downloader.next())
                    .await
                    .is_err()
            );
            assert!(!downloader.should_poll());
            assert_requests(&network, orphan, &[None]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_or_rejected_runtime_orphans_are_not_retried() {
        let chain = create_chain(4);
        let [parent, orphan] = [chain[2], chain[3]];
        for cancel in [true, false] {
            let network = MockNetworkAdapter::new().with_stream(
                orphan,
                None,
                vec![Ok(parent), Err(TestStreamError::UnexpectedEof)],
            );
            let mut downloader = pin::pin!(runtime_downloader(&network, orphan, parent));
            assert_eq!(next_runtime_block(downloader.as_mut()).await, parent);
            assert!(
                timeout(Duration::from_millis(10), downloader.next())
                    .await
                    .is_err()
            );
            if cancel {
                downloader.remove_orphan(&orphan);
            } else {
                downloader.insert_rejected_block(parent);
            }
            assert!(
                timeout(Duration::from_secs(60), downloader.next())
                    .await
                    .is_err()
            );
            assert!(!downloader.should_poll());
            assert_requests(&network, orphan, &[None]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn queued_retry_is_retired_only_after_another_download_applies_the_block() {
        let chain = create_chain(6);
        let [applied, orphan, other] = [chain[1], chain[3], chain[5]];

        for accepted in [false, true] {
            let network = MockNetworkAdapter::new()
                .with_stream(
                    orphan,
                    None,
                    vec![Ok(applied), Err(TestStreamError::UnexpectedEof)],
                )
                .with_stream(orphan, Some(applied), vec![Ok(orphan)])
                .with_stream(other, None, vec![Ok(orphan), Ok(other)]);
            let mut downloader = pin::pin!(runtime_downloader(&network, orphan, chain[2]));

            assert_eq!(next_runtime_block(downloader.as_mut()).await, applied);
            assert!(
                timeout(Duration::from_millis(10), downloader.next())
                    .await
                    .is_err()
            );
            downloader
                .enqueue_orphan(other, None, TEST_TIP.into(), TEST_LIB.into())
                .unwrap();

            assert_eq!(downloader.next().await, Some(orphan));
            if accepted {
                downloader.mark_last_block_applied();
                assert_eq!(next_runtime_block(downloader.as_mut()).await, other);
                assert!(
                    timeout(Duration::from_secs(60), downloader.next())
                        .await
                        .is_err()
                );
                assert!(!downloader.should_poll());
                assert_eq!(network.requests.lock().unwrap().len(), 2);
            } else {
                downloader.cancel_active_download();
                assert_eq!(next_runtime_block(downloader.as_mut()).await, orphan);
                let requests = network.requests.lock().unwrap();
                assert_eq!(requests.len(), 3);
                assert_eq!(requests[2].target, orphan);
                assert_eq!(
                    requests[2].additional_blocks,
                    AdditionalBlocks::from(applied)
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_descendant_does_not_replace_an_orphan_waiting_to_retry() {
        let chain = create_chain(5);
        let [applied, orphan, descendant] = [chain[1], chain[3], chain[4]];
        let network = MockNetworkAdapter::new()
            .with_stream(
                orphan,
                None,
                vec![Ok(applied), Err(TestStreamError::UnexpectedEof)],
            )
            .with_stream(orphan, Some(applied), vec![Ok(orphan)])
            .with_stream(descendant, None, vec![Ok(chain[2])]);
        let mut downloader = pin::pin!(runtime_downloader(&network, orphan, chain[2]));

        assert_eq!(next_runtime_block(downloader.as_mut()).await, applied);
        let interrupted_at = Instant::now();
        assert!(
            timeout(Duration::from_millis(10), downloader.next())
                .await
                .is_err()
        );
        downloader
            .enqueue_orphan(descendant, Some(orphan), TEST_TIP.into(), TEST_LIB.into())
            .unwrap();

        assert_eq!(downloader.next().await, Some(chain[2]));
        downloader.cancel_active_download();
        assert_eq!(next_runtime_block(downloader.as_mut()).await, orphan);
        assert!(interrupted_at.elapsed() >= Duration::from_secs(1));

        let requests = network.requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[1].target, descendant);
        assert_eq!(requests[2].target, orphan);
        assert_eq!(
            requests[2].additional_blocks,
            AdditionalBlocks::from(applied)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn persistent_failure_is_paced_and_does_not_block_other_orphans() {
        let chain = create_chain(6);
        let [unreachable, other] = [chain[3], chain[5]];
        let network = MockNetworkAdapter::new().with_stream(other, None, vec![Ok(other)]);
        let mut downloader = pin::pin!(runtime_downloader(&network, unreachable, chain[2]));

        assert!(
            timeout(Duration::from_millis(10), downloader.next())
                .await
                .is_err()
        );
        assert_requests(&network, unreachable, &[None]);
        assert!(matches!(
            downloader.enqueue_orphan(unreachable, None, TEST_TIP.into(), TEST_LIB.into()),
            Err(OrphanEnqueueError::AlreadyInQueue)
        ));

        downloader
            .enqueue_orphan(other, Some(chain[4]), TEST_TIP.into(), TEST_LIB.into())
            .unwrap();
        let before = Instant::now();
        assert_eq!(next_runtime_block(downloader.as_mut()).await, other);
        assert_eq!(Instant::now(), before);
        assert!(
            timeout(Duration::from_secs(60), downloader.next())
                .await
                .is_err()
        );
        assert!(!downloader.should_poll());

        let requests = network.requests.lock().unwrap();
        assert_eq!(requests[1].target, other);
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.target == unreachable)
                .count(),
            7
        );
    }

    #[tokio::test(start_paused = true)]
    async fn runtime_orphan_reserves_capacity_for_pending_recovery() {
        let chain = create_chain(6);
        let [parent, orphan, other] = [chain[2], chain[3], chain[5]];
        let network = MockNetworkAdapter::new()
            .with_stream(
                orphan,
                None,
                vec![Ok(parent), Err(TestStreamError::UnexpectedEof)],
            )
            .with_stream(orphan, Some(parent), vec![Ok(orphan)]);
        let mut downloader = OrphanBlocksDownloader::<_, usize>::new_for_runtime_orphans(
            network.clone(),
            NonZeroUsize::MIN,
            REJECTED_CACHE_SIZE,
        );
        downloader
            .enqueue_orphan(orphan, Some(parent), TEST_TIP.into(), TEST_LIB.into())
            .unwrap();
        let mut downloader = pin::pin!(downloader);

        assert_eq!(next_runtime_block(downloader.as_mut()).await, parent);
        assert!(matches!(
            downloader.enqueue_orphan(other, Some(chain[4]), TEST_TIP.into(), TEST_LIB.into()),
            Err(OrphanEnqueueError::QueueFull { .. })
        ));
        assert_eq!(next_runtime_block(downloader.as_mut()).await, orphan);
        assert_requests(&network, orphan, &[None, Some(parent)]);
    }
}
