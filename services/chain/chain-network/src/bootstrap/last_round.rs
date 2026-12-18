//! The last round before the switch to the Online rule.

use std::{
    collections::{BTreeSet, HashSet},
    fmt::Debug,
    hash::Hash,
    iter::once,
    marker::PhantomData,
    time::Duration,
};

use futures::{StreamExt as _, future::join_all};
use lb_chain_service::{
    LastRound,
    api::{ApiError, CryptarchiaServiceApi, CryptarchiaServiceData},
};
use lb_core::{
    block::Block,
    header::HeaderId,
    mantle::{
        ledger::verification_mode::StandardMode,
        traits::{SignedMantleTx, StorageSize},
        transactions::states::Preverified,
    },
};
use lb_cryptarchia_sync::{AdditionalBlocks, TipResponse};
use lb_log_targets::chain;
use tokio::{
    pin,
    sync::watch,
    time::{Instant, sleep, sleep_until},
};
use tracing::{debug, info};

use crate::{
    Error as ChainError,
    ingestion::UncleDownloadStart,
    mempool::adapter::MempoolAdapter,
    network::{NetworkAdapter, ended_with_its_era},
};

const LOG_TARGET: &str = chain::network::bootstrap::IBD;

/// The local block tree, as the last round reads and extends it.
pub trait RoundChain<B> {
    /// `best_tip()`, the LIB, and whether `missing_uncles()` returns an entry.
    async fn state(&self) -> Result<RoundChainState, ApiError>;
    async fn has_block(&self, block: HeaderId) -> Result<bool, ApiError>;
    /// The latest blocks of the local chain whose slots lie at least
    /// `T_offline`, `s_gen` and `K` behind the slot of its tip, where each
    /// exists.
    async fn blocks_behind_tip(&self) -> Result<Vec<HeaderId>, ApiError>;
    /// Adds `block` to the block tree, and returns whether it is valid. A block
    /// that the tree holds already is valid.
    async fn apply_block(&self, block: B) -> bool;
    /// Starts the downloads of the uncles that the node lacks.
    fn download_missing_uncles(&self);
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub struct RoundChainState {
    pub best_tip: HeaderId,
    pub lib: HeaderId,
    pub lacks_uncles: bool,
}

/// The block tree of chain-service, which ingestion downloads the missing
/// uncles of.
pub struct ChainNetworkRoundChain<Cryptarchia>
where
    Cryptarchia: CryptarchiaServiceData,
{
    pub cryptarchia: CryptarchiaServiceApi<Cryptarchia>,
    pub mempool_adapter: MempoolAdapter<Cryptarchia::Tx>,
    pub uncle_downloads: UncleDownloadStart,
}

impl<Cryptarchia> RoundChain<Block<Cryptarchia::Tx>> for ChainNetworkRoundChain<Cryptarchia>
where
    Cryptarchia: CryptarchiaServiceData,
    Cryptarchia::Tx: SignedMantleTx<Preverified, StandardMode> + StorageSize + Debug + Clone + Send,
{
    async fn state(&self) -> Result<RoundChainState, ApiError> {
        let lib = self.cryptarchia.info().await?.cryptarchia_info.lib;
        let best_tip = self.cryptarchia.best_tip().await?;
        let missing = self.cryptarchia.missing_uncles().await?;
        Ok(RoundChainState {
            best_tip,
            lib,
            lacks_uncles: !missing.entries.is_empty(),
        })
    }

    async fn has_block(&self, block: HeaderId) -> Result<bool, ApiError> {
        Ok(self.cryptarchia.get_ledger_state(block).await?.is_some())
    }

    async fn blocks_behind_tip(&self) -> Result<Vec<HeaderId>, ApiError> {
        self.cryptarchia.last_round_known_blocks().await
    }

    async fn apply_block(&self, block: Block<Cryptarchia::Tx>) -> bool {
        match crate::apply_block_and_reconcile_mempool(
            block,
            &self.cryptarchia,
            &self.mempool_adapter,
        )
        .await
        {
            Ok(()) | Err(ChainError::Cryptarchia(ApiError::AlreadyApplied(_))) => true,
            Err(error) => {
                debug!(target: LOG_TARGET, %error, "an invalid block in the last round");
                false
            }
        }
    }

    fn download_missing_uncles(&self) {
        self.uncle_downloads.start();
    }
}

/// Runs `round`: handles every IBD peer, and every other peer connected when
/// the round starts, in parallel, until the handling of each has ended.
pub async fn run<Net, Chain, RuntimeServiceId>(
    network: &Net,
    chain: &Chain,
    ibd_peers: &HashSet<Net::PeerId>,
    round: LastRound,
    round_delay: Duration,
) where
    Net: NetworkAdapter<RuntimeServiceId> + Sync,
    Net::PeerId: Copy + Eq + Hash + Debug + Send + Sync,
    Chain: RoundChain<Net::Block> + Sync,
    RuntimeServiceId: Sync,
{
    let start = Instant::now();
    let mut peers = ibd_peers.clone();
    peers.extend(network.connected_peers().await);
    info!(target: LOG_TARGET, peers = peers.len(), "running the last round");
    let handling = Handling {
        network,
        chain,
        recorded: round.recorded,
        round_delay,
        _runtime: PhantomData,
    };
    join_all(
        peers.into_iter().map(|peer| {
            handling.handle(peer, ibd_peers.contains(&peer), start, round.offline_limit)
        }),
    )
    .await;
    info!(target: LOG_TARGET, "the last round ended");
}

/// What the handling of every peer of a round shares.
struct Handling<'a, Net, Chain, RuntimeServiceId> {
    network: &'a Net,
    chain: &'a Chain,
    /// The block recorded when the Prolonged Bootstrap Period started.
    recorded: HeaderId,
    /// `T_round`.
    round_delay: Duration,
    _runtime: PhantomData<RuntimeServiceId>,
}

impl<Net, Chain, RuntimeServiceId> Handling<'_, Net, Chain, RuntimeServiceId>
where
    Net: NetworkAdapter<RuntimeServiceId> + Sync,
    Net::PeerId: Copy + Eq + Hash + Debug + Send + Sync,
    Chain: RoundChain<Net::Block> + Sync,
    RuntimeServiceId: Sync,
{
    /// Handles `peer` until its tip is in the tree and no uncle is missing, or
    /// until `offline_limit` has passed since `start`. For an IBD peer, it
    /// counts from the last block that counts instead, if that is later.
    async fn handle(&self, peer: Net::PeerId, ibd: bool, start: Instant, offline_limit: Duration) {
        let (last_counted, _) = watch::channel(start);
        let catch_up = self.catch_up(peer, &last_counted);
        pin!(catch_up);
        loop {
            let since = if ibd { *last_counted.borrow() } else { start };
            tokio::select! {
                () = &mut catch_up => return,
                () = sleep_until(since + offline_limit) => {
                    if !ibd || *last_counted.borrow() == since {
                        debug!(target: LOG_TARGET, ?peer, "T_offline passed: the handling of the peer ends");
                        return;
                    }
                }
            }
        }
    }

    /// Repeats the steps of the round for `peer` until its tip is in the tree
    /// and no uncle is missing. Sets `last_counted` when a block counts.
    async fn catch_up(&self, peer: Net::PeerId, last_counted: &watch::Sender<Instant>) {
        // The valid blocks the peer delivered in the round, and the last of
        // them that an earlier download delivered.
        let mut delivered = HashSet::new();
        let mut last_delivered = None;
        loop {
            if let Some(tip) = self.tip_of(peer).await {
                if self.caught_up(tip).await {
                    return;
                }
                if let Some(last) = self
                    .download(peer, tip, last_delivered, &mut delivered, last_counted)
                    .await
                {
                    last_delivered = Some(last);
                }
                self.chain.download_missing_uncles();
            }
            sleep(self.round_delay).await;
        }
    }

    async fn tip_of(&self, peer: Net::PeerId) -> Option<HeaderId> {
        loop {
            match self.network.request_tip(peer).await {
                Ok(TipResponse::Tip { tip, .. }) => return Some(tip),
                Ok(TipResponse::Failure(reason)) => {
                    debug!(target: LOG_TARGET, ?peer, ?reason, "no tip from the peer");
                    return None;
                }
                // Not a failed request: it is sent again at once, over the
                // era in force.
                Err(error) if ended_with_its_era(&error) => {
                    debug!(target: LOG_TARGET, ?peer, "the tip request ended with its era; sending it again");
                }
                Err(error) => {
                    debug!(target: LOG_TARGET, ?peer, %error, "no tip from the peer");
                    return None;
                }
            }
        }
    }

    /// Whether `tip` is in the tree and no uncle is missing.
    async fn caught_up(&self, tip: HeaderId) -> bool {
        matches!(self.chain.has_block(tip).await, Ok(true))
            && matches!(self.chain.state().await, Ok(state) if !state.lacks_uncles)
    }

    /// Downloads the blocks up to `tip` from `peer`, as Downloading Blocks
    /// defines, and returns the last valid block the peer delivered. `earlier`
    /// is the last valid block it delivered in an earlier download of the
    /// round. A valid block not in `delivered` counts: it joins `delivered`
    /// and sets `last_counted`.
    async fn download(
        &self,
        peer: Net::PeerId,
        tip: HeaderId,
        earlier: Option<HeaderId>,
        delivered: &mut HashSet<HeaderId>,
        last_counted: &watch::Sender<Instant>,
    ) -> Option<HeaderId> {
        let named = match earlier {
            Some(block) => vec![block],
            None => self.chain.blocks_behind_tip().await.unwrap_or_default(),
        };
        let mut last_valid = None;
        let mut latest_downloaded = None;
        loop {
            if self.chain.has_block(tip).await.unwrap_or_default() {
                return last_valid;
            }
            let Ok(state) = self.chain.state().await else {
                return last_valid;
            };
            let additional = additional_blocks(self.recorded, &named, latest_downloaded);
            let mut blocks = match self
                .network
                .request_blocks_from_peer(peer, tip, state.best_tip, state.lib, additional)
                .await
            {
                Ok(blocks) => blocks,
                // Not a failed request: it is sent again at once, over the era
                // in force.
                Err(error) if ended_with_its_era(&error) => continue,
                Err(_) => return last_valid,
            };
            let mut received = false;
            let mut era_ended = false;
            while let Some(item) = blocks.next().await {
                let (block_id, block) = match item {
                    Ok(item) => item,
                    // Not a failed request: the download goes on at once from
                    // the latest downloaded block, over the era in force.
                    Err(error) if ended_with_its_era(&error) => {
                        era_ended = true;
                        break;
                    }
                    // Only "NoMoreBlocks" ends a response cleanly. A response
                    // that stops before it is a failed request.
                    Err(_) => return last_valid,
                };
                received = true;
                latest_downloaded = Some(block_id);
                if !self.chain.apply_block(block).await {
                    return last_valid;
                }
                last_valid = Some(block_id);
                if delivered.insert(block_id) {
                    last_counted.send_replace(Instant::now());
                }
                if block_id == tip {
                    return last_valid;
                }
            }
            if !received && !era_ended {
                return last_valid;
            }
        }
    }
}

/// The blocks a request names in `KnownBlocks.additional_blocks`, each once:
/// `recorded`, `named`, and the latest block that the download delivered.
fn additional_blocks(
    recorded: HeaderId,
    named: &[HeaderId],
    latest_downloaded: Option<HeaderId>,
) -> AdditionalBlocks {
    let blocks: BTreeSet<_> = once(recorded)
        .chain(named.iter().copied())
        .chain(latest_downloaded)
        .collect();
    AdditionalBlocks::try_from(blocks)
        .expect("the recorded block, three named blocks and the latest downloaded block fit")
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{HashMap, VecDeque},
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use futures::{FutureExt as _, stream};
    use lb_core::block::Proposal;
    use lb_cryptarchia_engine::Era;
    use lb_cryptarchia_sync::{ChainSyncError, ChainSyncErrorKind, TipResponseFailureReason};
    use lb_network_service::{
        backends::libp2p::PeerId,
        message::{BackendNetworkMsg, ChainSyncEvent},
    };
    use overwatch::{DynError, services::relay::OutboundRelay};

    use super::*;
    use crate::{bootstrap::ibd::tests::MockNetworkBackend, network::BoxedStream};

    /// `T_offline`.
    const OFFLINE_LIMIT: Duration = Duration::from_secs(10);
    /// `T_round`.
    const ROUND_DELAY: Duration = Duration::from_secs(1);

    fn id(byte: u8) -> HeaderId {
        [byte; 32].into()
    }

    #[derive(Default)]
    struct MockPeer {
        /// The tips it returns, in turn. It keeps returning the last one.
        tips: VecDeque<HeaderId>,
        /// The blocks of each response to a request for a target, in turn. It
        /// keeps returning the last one.
        responses: HashMap<HeaderId, VecDeque<Vec<HeaderId>>>,
        /// The time it takes to deliver each block.
        delay: Duration,
        /// Whether each response stops with an error after its blocks.
        stops: bool,
        /// How many tip requests, first, end with their era.
        era_ended_tips: usize,
        /// How many tip requests, after those, fail.
        failed_tips: usize,
        /// How many requests for blocks, first, end with their era before a
        /// response.
        era_ended_requests: usize,
        /// How many responses, first, end with their era after their blocks.
        era_ended_responses: usize,
    }

    #[derive(Default)]
    struct MockNetworkState {
        peers: HashMap<u8, MockPeer>,
        connected: Vec<u8>,
        tip_requests: HashSet<u8>,
        /// When each tip request came, in order.
        tip_request_times: Vec<Instant>,
        /// The additional blocks each request names, in order.
        requests: Vec<BTreeSet<HeaderId>>,
        /// The best tip and the LIB each request sends, in order.
        known: Vec<(HeaderId, HeaderId)>,
        /// When each request came, in order.
        request_times: Vec<Instant>,
    }

    #[derive(Clone, Default)]
    struct MockNetwork(Arc<Mutex<MockNetworkState>>);

    impl MockNetwork {
        fn with_peer(self, id: u8, peer: MockPeer) -> Self {
            self.0.lock().unwrap().peers.insert(id, peer);
            self
        }

        fn state(&self) -> std::sync::MutexGuard<'_, MockNetworkState> {
            self.0.lock().unwrap()
        }
    }

    fn era_ended() -> DynError {
        Box::new(ChainSyncError::new(
            PeerId::random(),
            ChainSyncErrorKind::EraEnded,
        ))
    }

    /// Takes one from `count`, if it is not 0.
    fn take_one(count: &mut usize) -> bool {
        count.checked_sub(1).map(|left| *count = left).is_some()
    }

    fn next<T: Clone>(queue: &mut VecDeque<T>) -> Option<T> {
        if queue.len() > 1 {
            queue.pop_front()
        } else {
            queue.front().cloned()
        }
    }

    #[async_trait::async_trait]
    impl NetworkAdapter<()> for MockNetwork {
        type Backend = MockNetworkBackend<()>;
        type Settings = ();
        type PeerId = u8;
        type Block = HeaderId;
        type Proposal = Proposal;

        async fn new(
            _settings: Self::Settings,
            _current_era: Era,
            _network_relay: OutboundRelay<BackendNetworkMsg<Self::Backend, ()>>,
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
            let mut state = self.state();
            state.tip_requests.insert(peer);
            state.tip_request_times.push(Instant::now());
            let peer = state.peers.get_mut(&peer).ok_or("unknown peer")?;
            let reply = if take_one(&mut peer.era_ended_tips) {
                Err(era_ended())
            } else if take_one(&mut peer.failed_tips) {
                return Ok(TipResponse::Failure(TipResponseFailureReason::Unknown));
            } else {
                next(&mut peer.tips).ok_or_else(|| DynError::from("no tip"))
            };
            drop(state);
            let tip = reply?;
            Ok(TipResponse::Tip {
                tip,
                slot: 0.into(),
                height: 0,
            })
        }

        async fn sample_tips(&self, _max_peers: usize) -> BoxedStream<TipResponse> {
            unimplemented!()
        }

        async fn connected_peers(&self) -> Vec<Self::PeerId> {
            self.state().connected.clone()
        }

        async fn request_blocks_from_peer(
            &self,
            peer: Self::PeerId,
            target_block: HeaderId,
            local_tip: HeaderId,
            latest_immutable_block: HeaderId,
            additional_blocks: AdditionalBlocks,
        ) -> Result<BoxedStream<Result<(HeaderId, Self::Block), DynError>>, DynError> {
            let mut state = self.state();
            state.requests.push(additional_blocks.into());
            state.known.push((local_tip, latest_immutable_block));
            state.request_times.push(Instant::now());
            let peer = state.peers.get_mut(&peer).ok_or("unknown peer")?;
            if take_one(&mut peer.era_ended_requests) {
                return Err(era_ended());
            }
            let blocks = peer
                .responses
                .get_mut(&target_block)
                .and_then(next)
                .unwrap_or_default();
            let delay = peer.delay;
            let stop = if take_one(&mut peer.era_ended_responses) {
                Some(Err(era_ended()))
            } else {
                peer.stops
                    .then(|| Err(DynError::from("the response stopped")))
            };
            drop(state);
            let items = blocks.into_iter().map(Ok).chain(stop);
            Ok(Box::new(Box::pin(stream::iter(items).then(
                move |item: Result<HeaderId, DynError>| {
                    sleep(delay).map(move |()| item.map(|block| (block, block)))
                },
            ))))
        }

        async fn request_blocks_from_peers(
            &self,
            _target_block: HeaderId,
            _local_tip: HeaderId,
            _latest_immutable_block: HeaderId,
            _additional_blocks: AdditionalBlocks,
        ) -> Result<BoxedStream<Result<(HeaderId, Self::Block), DynError>>, DynError> {
            unimplemented!()
        }
    }

    /// A tree that holds every block it is given, and lacks uncles until it
    /// has been asked `lacks_uncles_for` times to download them.
    #[derive(Default)]
    struct MockChain {
        tree: Mutex<HashSet<HeaderId>>,
        applied: Mutex<Vec<HeaderId>>,
        behind_tip: Vec<HeaderId>,
        lacks_uncles_for: usize,
        uncle_downloads: AtomicUsize,
        /// The best tip and the LIB `state` returns: `id(0)` for both if none.
        tips: Option<(HeaderId, HeaderId)>,
    }

    impl MockChain {
        fn holding(blocks: impl IntoIterator<Item = HeaderId>) -> Self {
            Self {
                tree: Mutex::new(blocks.into_iter().collect()),
                ..Self::default()
            }
        }

        fn applied(&self) -> Vec<HeaderId> {
            self.applied.lock().unwrap().clone()
        }
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the methods of the trait are async"
    )]
    impl RoundChain<HeaderId> for MockChain {
        async fn state(&self) -> Result<RoundChainState, ApiError> {
            let (best_tip, lib) = self.tips.unwrap_or_else(|| (id(0), id(0)));
            Ok(RoundChainState {
                best_tip,
                lib,
                lacks_uncles: self.uncle_downloads.load(Ordering::SeqCst) < self.lacks_uncles_for,
            })
        }

        async fn has_block(&self, block: HeaderId) -> Result<bool, ApiError> {
            Ok(self.tree.lock().unwrap().contains(&block))
        }

        async fn blocks_behind_tip(&self) -> Result<Vec<HeaderId>, ApiError> {
            Ok(self.behind_tip.clone())
        }

        async fn apply_block(&self, block: HeaderId) -> bool {
            self.tree.lock().unwrap().insert(block);
            self.applied.lock().unwrap().push(block);
            true
        }

        fn download_missing_uncles(&self) {
            self.uncle_downloads.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Runs a round with `recorded` and the IBD peers `ibd_peers`, and returns
    /// how long it took.
    async fn run_round(
        network: &MockNetwork,
        chain: &MockChain,
        ibd_peers: &[u8],
        recorded: HeaderId,
    ) -> Duration {
        let start = Instant::now();
        tokio::time::timeout(
            OFFLINE_LIMIT * 100,
            run(
                network,
                chain,
                &ibd_peers.iter().copied().collect(),
                LastRound {
                    recorded,
                    offline_limit: OFFLINE_LIMIT,
                },
                ROUND_DELAY,
            ),
        )
        .await
        .expect("the round ends");
        start.elapsed()
    }

    /// A peer whose tip is `tip` and that delivers `blocks` for it, each
    /// after `delay`.
    fn delivering(tip: HeaderId, blocks: Vec<HeaderId>, delay: Duration) -> MockPeer {
        MockPeer {
            tips: VecDeque::from([tip]),
            responses: HashMap::from([(tip, VecDeque::from([blocks]))]),
            delay,
            ..MockPeer::default()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_round_handles_the_ibd_peers_and_the_connected_peers() {
        let network = MockNetwork::default()
            .with_peer(1, delivering(id(0), Vec::new(), Duration::ZERO))
            .with_peer(2, delivering(id(0), Vec::new(), Duration::ZERO));
        network.state().connected = vec![2];
        run_round(&network, &MockChain::holding([id(0)]), &[1], id(0)).await;
        assert_eq!(network.state().tip_requests, HashSet::from([1, 2]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_withholding_its_blocks_is_cut_off_t_offline_after_the_start() {
        for ibd in [true, false] {
            let network =
                MockNetwork::default().with_peer(1, delivering(id(9), Vec::new(), Duration::ZERO));
            network.state().connected = vec![1];
            let ibd_peers: &[u8] = if ibd { &[1] } else { &[] };
            let took = run_round(&network, &MockChain::holding([id(0)]), ibd_peers, id(0)).await;
            assert_eq!(took, OFFLINE_LIMIT, "an IBD peer: {ibd}");
        }
    }

    // A peer that delivers the five blocks up to its tip, one every 6 s.
    fn delivering_slowly() -> MockNetwork {
        let blocks = (1..=5).map(id).collect();
        MockNetwork::default().with_peer(1, delivering(id(5), blocks, Duration::from_secs(6)))
    }

    #[tokio::test(start_paused = true)]
    async fn an_ibd_peer_is_handled_while_it_keeps_delivering() {
        let chain = MockChain::holding([id(0)]);
        let took = run_round(&delivering_slowly(), &chain, &[1], id(0)).await;
        assert_eq!(chain.applied(), (1..=5).map(id).collect::<Vec<_>>());
        assert_eq!(
            took,
            Duration::from_secs(31),
            "the last block at 30 s, and its tip requested again after T_round"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_is_not_an_ibd_peer_is_cut_off_while_it_delivers() {
        let network = delivering_slowly();
        network.state().connected = vec![1];
        let chain = MockChain::holding([id(0)]);
        let took = run_round(&network, &chain, &[], id(0)).await;
        assert_eq!(
            chain.applied(),
            [id(1)],
            "the second block would come at 12 s"
        );
        assert_eq!(took, OFFLINE_LIMIT);
    }

    #[tokio::test(start_paused = true)]
    async fn each_request_sends_the_best_tip_and_the_lib_it_reads() {
        let network =
            MockNetwork::default().with_peer(1, delivering(id(9), vec![id(9)], Duration::ZERO));
        let chain = MockChain {
            tips: Some((id(7), id(0))),
            ..MockChain::holding([id(0)])
        };
        run_round(&network, &chain, &[1], id(0)).await;
        let known = network.state().known.clone();
        assert!(!known.is_empty(), "the round requests blocks");
        assert!(
            known.iter().all(|&sent| sent == (id(7), id(0))),
            "every request sends the best tip and the LIB: {known:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_block_delivered_again_does_not_count() {
        // Block 1, which the tree holds, counts at 6 s. The peer delivers it
        // again at 12 s, which does not count, and never delivers its tip.
        let network = MockNetwork::default()
            .with_peer(1, delivering(id(9), vec![id(1)], Duration::from_secs(6)));
        let chain = MockChain::holding([id(0), id(1)]);
        let took = run_round(&network, &chain, &[1], id(0)).await;
        assert_eq!(took, Duration::from_secs(6) + OFFLINE_LIMIT);
    }

    #[tokio::test(start_paused = true)]
    async fn a_response_that_stops_ends_the_download() {
        // The peer delivers blocks 1 and 2, one every second, and its
        // response stops at 3 s, before its tip.
        let network = MockNetwork::default().with_peer(
            1,
            MockPeer {
                stops: true,
                ..delivering(id(5), vec![id(1), id(2)], Duration::from_secs(1))
            },
        );
        let chain = MockChain::holding([id(0)]);
        run_round(&network, &chain, &[1], id(0)).await;
        assert_eq!(chain.applied()[..2], [id(1), id(2)]);
        let times = network.state().request_times.clone();
        assert_eq!(
            times[1] - times[0],
            Duration::from_secs(3) + ROUND_DELAY,
            "the peer is asked again after T_round, not as soon as its response stops"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_tip_request_is_sent_again_after_t_round() {
        let network = MockNetwork::default().with_peer(
            1,
            MockPeer {
                failed_tips: 2,
                ..delivering(id(1), vec![id(1)], Duration::ZERO)
            },
        );
        let chain = MockChain::holding([id(0)]);
        let took = run_round(&network, &chain, &[1], id(0)).await;
        assert_eq!(
            chain.applied(),
            vec![id(1)],
            "the failures do not end the handling"
        );
        let times = network.state().tip_request_times.clone();
        assert_eq!(
            times.len(),
            4,
            "two failures, the tip, and the tip once caught up"
        );
        assert!(
            times
                .windows(2)
                .take(2)
                .all(|pair| pair[1] - pair[0] >= ROUND_DELAY),
            "each failed request waits T_round: {times:?}"
        );
        assert!(took < OFFLINE_LIMIT);
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_failing_every_tip_request_is_handled_until_t_offline() {
        let network = MockNetwork::default().with_peer(
            1,
            MockPeer {
                failed_tips: usize::MAX,
                ..delivering(id(1), vec![id(1)], Duration::ZERO)
            },
        );
        let chain = MockChain::holding([id(0)]);
        let took = run_round(&network, &chain, &[1], id(0)).await;
        assert_eq!(took, OFFLINE_LIMIT);
        assert_eq!(chain.applied(), Vec::<HeaderId>::new());
        assert!(
            network.state().tip_request_times.len() > 2,
            "the tip is requested again after each failure"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_tip_request_that_ends_with_its_era_is_sent_again_at_once() {
        // The tip is in the tree, so the handling ends once it arrives.
        let network = MockNetwork::default().with_peer(
            1,
            MockPeer {
                era_ended_tips: 1,
                ..delivering(id(0), Vec::new(), Duration::ZERO)
            },
        );
        let took = run_round(&network, &MockChain::holding([id(0)]), &[1], id(0)).await;
        assert_eq!(
            took,
            Duration::ZERO,
            "the tip is not requested again after T_round"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_blocks_request_that_ends_with_its_era_is_sent_again_at_once() {
        // The request ends with its era before its response, or its response
        // ends with it before a block. The next response delivers the blocks.
        let before_the_response = MockPeer {
            era_ended_requests: 1,
            ..delivering(id(2), vec![id(1), id(2)], Duration::ZERO)
        };
        let before_a_block = MockPeer {
            responses: HashMap::from([(id(2), VecDeque::from([Vec::new(), vec![id(1), id(2)]]))]),
            era_ended_responses: 1,
            ..delivering(id(2), Vec::new(), Duration::ZERO)
        };
        for peer in [before_the_response, before_a_block] {
            let network = MockNetwork::default().with_peer(1, peer);
            let chain = MockChain::holding([id(0)]);
            let took = run_round(&network, &chain, &[1], id(0)).await;
            assert_eq!(chain.applied(), [id(1), id(2)]);
            let times = network.state().request_times.clone();
            assert_eq!(times.len(), 2);
            assert_eq!(
                times[1], times[0],
                "the request is sent again at once, not after T_round"
            );
            assert_eq!(
                took, ROUND_DELAY,
                "the tip is requested again after T_round"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_response_that_ends_with_its_era_goes_on_from_its_latest_block() {
        // The peer delivers block 1 at 1 s, and its response ends with its
        // era at 2 s. Its next responses are empty, and it never delivers its
        // tip.
        let network = MockNetwork::default().with_peer(
            1,
            MockPeer {
                tips: VecDeque::from([id(9)]),
                responses: HashMap::from([(id(9), VecDeque::from([vec![id(1)], Vec::new()]))]),
                delay: Duration::from_secs(1),
                era_ended_responses: 1,
                ..MockPeer::default()
            },
        );
        let chain = MockChain::holding([id(0)]);
        let took = run_round(&network, &chain, &[1], id(0)).await;
        assert_eq!(chain.applied(), [id(1)]);
        let state = network.state();
        assert!(
            state.requests[1].contains(&id(1)),
            "the next request names the latest downloaded block"
        );
        assert_eq!(
            state.request_times[1] - state.request_times[0],
            Duration::from_secs(2),
            "the next request comes as the response ends, not after T_round"
        );
        assert_eq!(
            took,
            Duration::from_secs(1) + OFFLINE_LIMIT,
            "only block 1 counts, at 1 s: the end of the era at 2 s does not"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_handling_of_a_peer_waits_for_the_missing_uncles() {
        let network =
            MockNetwork::default().with_peer(1, delivering(id(0), Vec::new(), Duration::ZERO));
        let chain = MockChain {
            lacks_uncles_for: 2,
            ..MockChain::holding([id(0)])
        };
        let took = run_round(&network, &chain, &[1], id(0)).await;
        assert_eq!(chain.uncle_downloads.load(Ordering::SeqCst), 2);
        assert_eq!(
            took,
            ROUND_DELAY * 2,
            "the tip is held, and the uncles after two steps"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn each_request_names_the_known_blocks_once() {
        // The peer delivers block 1, then block 2 up to its first tip, and
        // then blocks 3 and 4 up to its next tip.
        let network = MockNetwork::default().with_peer(
            1,
            MockPeer {
                tips: VecDeque::from([id(2), id(4)]),
                responses: HashMap::from([
                    (id(2), VecDeque::from([vec![id(1)], vec![id(2)]])),
                    (id(4), VecDeque::from([vec![id(3), id(4)]])),
                ]),
                delay: Duration::ZERO,
                ..MockPeer::default()
            },
        );
        let recorded = id(100);
        let chain = MockChain {
            behind_tip: vec![recorded, id(101), id(102)],
            ..MockChain::holding([id(0)])
        };
        run_round(&network, &chain, &[1], recorded).await;
        assert_eq!(
            network.state().requests,
            [
                BTreeSet::from([recorded, id(101), id(102)]),
                BTreeSet::from([recorded, id(101), id(102), id(1)]),
                BTreeSet::from([recorded, id(2)]),
            ],
            "the recorded block and the blocks behind the tip, then the latest \
             downloaded block too, then the last block of the earlier download"
        );
    }
}
