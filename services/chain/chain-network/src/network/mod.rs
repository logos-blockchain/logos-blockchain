pub mod adapters;

use std::{
    collections::VecDeque,
    pin::Pin,
    task::{Context, Poll},
};

use futures::{
    FutureExt as _, Stream, StreamExt as _,
    future::{self, BoxFuture},
    stream::FuturesUnordered,
};
use lb_core::header::HeaderId;
use lb_cryptarchia_engine::Era;
use lb_cryptarchia_sync::{AdditionalBlocks, TipResponse};
use lb_network_service::{
    backends::NetworkBackend,
    message::{BackendNetworkMsg, ChainSyncEvent},
};
use overwatch::{DynError, services::relay::OutboundRelay};

pub(crate) type BoxedStream<T> = Box<dyn Stream<Item = T> + Send + Unpin>;

/// The blocks a peer streams in answer to a download request.
pub(crate) type BlockStream<Block> = BoxedStream<Result<(HeaderId, Block), DynError>>;

/// A download request to one peer, resolving to its block stream once the
/// peer has accepted the request.
pub type PeerBlocksRequest<Block> = BoxFuture<'static, Result<BlockStream<Block>, DynError>>;

/// The number of peers a download request is open at, at a time.
const OPEN_PEERS: usize = 2;

/// A peer's response whose first item is a block: that block, and the rest of
/// the response.
pub struct Candidate<Block> {
    pub first_block: (HeaderId, Block),
    pub rest: BlockStream<Block>,
}

/// A download request sent to a list of peers two at a time, in list order.
///
/// A peer fails if it cannot be reached, rejects the request, or answers with
/// an error or no block as its first item. Each time a peer fails, the request
/// is sent to the next peer of the list. The stream yields each response whose
/// first item is a block, in the order those first blocks arrive, and ends
/// once every peer has failed or been yielded. Dropping it closes the streams
/// of the peers still open.
pub struct DownloadCandidates<Block> {
    waiting: VecDeque<PeerBlocksRequest<Block>>,
    open: FuturesUnordered<BoxFuture<'static, Result<Candidate<Block>, DynError>>>,
}

impl<Block: Send + 'static> DownloadCandidates<Block> {
    #[must_use]
    pub fn new(requests: impl IntoIterator<Item = PeerBlocksRequest<Block>>) -> Self {
        Self {
            waiting: requests.into_iter().collect(),
            open: FuturesUnordered::new(),
        }
    }

    /// A request open at a single peer that has already answered with
    /// `stream`.
    #[must_use]
    pub fn from_stream(stream: BlockStream<Block>) -> Self {
        Self::new([future::ready(Ok(stream)).boxed()])
    }

    /// Whether every selected peer has failed or been used.
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.waiting.is_empty() && self.open.is_empty()
    }

    fn open_next_peers(&mut self) {
        while self.open.len() < OPEN_PEERS {
            let Some(request) = self.waiting.pop_front() else {
                return;
            };
            self.open.push(first_block(request).boxed());
        }
    }
}

async fn first_block<Block>(
    request: PeerBlocksRequest<Block>,
) -> Result<Candidate<Block>, DynError> {
    let mut stream = request.await?;
    match stream.next().await {
        Some(Ok(first_block)) => Ok(Candidate {
            first_block,
            rest: stream,
        }),
        Some(Err(err)) => Err(err),
        None => Err("the response holds no block".into()),
    }
}

impl<Block: Send + 'static> Stream for DownloadCandidates<Block> {
    type Item = Candidate<Block>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            self.open_next_peers();
            match self.open.poll_next_unpin(cx) {
                Poll::Ready(Some(Ok(candidate))) => return Poll::Ready(Some(candidate)),
                Poll::Ready(Some(Err(err))) => {
                    tracing::debug!(target: lb_log_targets::chain::network::SYNC, "peer failed a block download request: {err}");
                }
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

#[async_trait::async_trait]
pub trait NetworkAdapter<RuntimeServiceId> {
    type Backend: NetworkBackend<RuntimeServiceId> + 'static;
    type Settings: Clone + 'static;
    type PeerId;
    type Block: Send + 'static;
    type Proposal;

    async fn new(
        settings: Self::Settings,
        current_era: Era,
        network_relay: OutboundRelay<BackendNetworkMsg<Self::Backend, RuntimeServiceId>>,
    ) -> Self;

    async fn rotate_era(&mut self, era: Era);
    async fn complete_era_transition(&mut self, ended_era: Era);

    async fn proposals_stream(&self) -> Result<BoxedStream<Self::Proposal>, DynError>;

    async fn chainsync_events_stream(&self) -> Result<BoxedStream<ChainSyncEvent>, DynError>;

    async fn request_tip(&self, peer: Self::PeerId) -> Result<TipResponse, DynError>;

    /// Sample up to `max_peers` currently-connected peers and request their
    /// chain tip via tip requests, concurrently. The returned stream yields
    /// each successful response as it resolves; per-peer failures are
    /// dropped.
    ///
    /// Used by the proactive tip-polling lag watchdog.
    async fn sample_tips(&self, max_peers: usize) -> BoxedStream<TipResponse>;

    async fn request_blocks_from_peer(
        &self,
        peer: Self::PeerId,
        target_block: HeaderId,
        local_tip: HeaderId,
        latest_immutable_block: HeaderId,
        additional_blocks: AdditionalBlocks,
    ) -> Result<BoxedStream<Result<(HeaderId, Self::Block), DynError>>, DynError>;

    /// Sends a download request to the selected peers two at a time. Fails if
    /// no peer can be selected.
    async fn request_blocks_from_peers(
        &self,
        target_block: HeaderId,
        local_tip: HeaderId,
        latest_immutable_block: HeaderId,
        additional_blocks: AdditionalBlocks,
    ) -> Result<DownloadCandidates<Self::Block>, DynError>;
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use futures::stream;

    use super::*;

    type TestBlock = u8;

    fn id(n: u8) -> HeaderId {
        [n; 32].into()
    }

    /// A peer that answers after `delay` with `items`, and counts in `opened`
    /// when the request is sent to it.
    fn peer(
        opened: &Arc<AtomicUsize>,
        delay: Duration,
        items: Vec<Result<u8, &'static str>>,
    ) -> PeerBlocksRequest<TestBlock> {
        let opened = Arc::clone(opened);
        async move {
            opened.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(delay).await;
            let items = items
                .into_iter()
                .map(|item| item.map(|n| (id(n), n)).map_err(DynError::from));
            let stream: BlockStream<TestBlock> = Box::new(stream::iter(items));
            Ok(stream)
        }
        .boxed()
    }

    /// A peer that cannot be reached.
    fn unreachable_peer(opened: &Arc<AtomicUsize>) -> PeerBlocksRequest<TestBlock> {
        let opened = Arc::clone(opened);
        async move {
            opened.fetch_add(1, Ordering::SeqCst);
            Err(DynError::from("unreachable"))
        }
        .boxed()
    }

    #[tokio::test]
    async fn request_is_open_at_two_peers_at_a_time() {
        let opened = Arc::new(AtomicUsize::new(0));
        let slow = Duration::from_secs(60);
        let mut candidates = DownloadCandidates::new([
            peer(&opened, slow, vec![Ok(1)]),
            peer(&opened, slow, vec![Ok(2)]),
            peer(&opened, slow, vec![Ok(3)]),
        ]);

        assert!(
            tokio::time::timeout(Duration::from_millis(50), candidates.next())
                .await
                .is_err()
        );
        assert_eq!(opened.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn answering_peers_leave_the_rest_unopened() {
        let opened = Arc::new(AtomicUsize::new(0));
        let mut candidates = DownloadCandidates::new([
            peer(&opened, Duration::ZERO, vec![Ok(1)]),
            peer(&opened, Duration::ZERO, vec![Ok(2)]),
            peer(&opened, Duration::ZERO, vec![Ok(3)]),
        ]);

        assert!(candidates.next().await.is_some());
        assert_eq!(opened.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn silent_peer_delays_nothing() {
        let opened = Arc::new(AtomicUsize::new(0));
        let mut candidates = DownloadCandidates::new([
            peer(&opened, Duration::from_secs(60), vec![Ok(1)]),
            peer(&opened, Duration::ZERO, vec![Ok(2)]),
        ]);

        let candidate = tokio::time::timeout(Duration::from_millis(50), candidates.next())
            .await
            .expect("the answering peer is not held up by the silent one")
            .unwrap();
        assert_eq!(candidate.first_block, (id(2), 2));
    }

    #[tokio::test]
    async fn timed_out_peers_pass_the_request_on() {
        let opened = Arc::new(AtomicUsize::new(0));
        // A peer that times out before its first block: its response fails
        // once the response timeout passes.
        let timed_out = Duration::from_millis(30);
        let mut candidates = DownloadCandidates::new([
            peer(&opened, timed_out, vec![Err("timeout")]),
            peer(&opened, timed_out, vec![Err("timeout")]),
            peer(&opened, Duration::ZERO, vec![Ok(3)]),
            peer(&opened, Duration::ZERO, vec![Ok(4)]),
        ]);

        assert!(
            tokio::time::timeout(Duration::from_millis(10), candidates.next())
                .await
                .is_err()
        );
        assert_eq!(opened.load(Ordering::SeqCst), 2);
        let candidate = candidates.next().await.unwrap();
        assert!([3, 4].contains(&candidate.first_block.1));
        assert_eq!(opened.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn failed_peer_is_replaced_by_the_next_one() {
        let opened = Arc::new(AtomicUsize::new(0));
        let mut candidates = DownloadCandidates::new([
            unreachable_peer(&opened),
            peer(&opened, Duration::ZERO, vec![Err("failure")]),
            peer(&opened, Duration::ZERO, vec![]),
            peer(&opened, Duration::ZERO, vec![Ok(4), Ok(5)]),
        ]);

        let candidate = candidates.next().await.expect("the fourth peer answers");
        assert_eq!(candidate.first_block, (id(4), 4));
        let rest = candidate.rest.map(Result::unwrap).collect::<Vec<_>>().await;
        assert_eq!(rest, vec![(id(5), 5)]);
        assert_eq!(opened.load(Ordering::SeqCst), 4);
        assert!(candidates.next().await.is_none());
    }

    #[tokio::test]
    async fn responses_are_yielded_as_their_first_blocks_arrive() {
        let opened = Arc::new(AtomicUsize::new(0));
        let mut candidates = DownloadCandidates::new([
            peer(&opened, Duration::from_millis(50), vec![Ok(1)]),
            peer(&opened, Duration::ZERO, vec![Ok(2)]),
            peer(&opened, Duration::ZERO, vec![Ok(3)]),
        ]);

        let firsts = vec![
            candidates.next().await.unwrap().first_block.1,
            candidates.next().await.unwrap().first_block.1,
            candidates.next().await.unwrap().first_block.1,
        ];
        assert_eq!(firsts, vec![2, 3, 1]);
        assert!(candidates.next().await.is_none());
    }

    #[tokio::test]
    async fn every_peer_failing_ends_the_candidates() {
        let opened = Arc::new(AtomicUsize::new(0));
        let mut candidates =
            DownloadCandidates::new([unreachable_peer(&opened), unreachable_peer(&opened)]);

        assert!(candidates.next().await.is_none());
        assert_eq!(opened.load(Ordering::SeqCst), 2);
    }
}
