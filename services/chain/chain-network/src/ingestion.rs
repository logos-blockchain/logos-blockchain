//! Applies blocks one at a time, in a future the service polls along with its
//! other inputs, so that however long a block takes, the service keeps taking
//! in what peers and other services send it.

use core::{convert::Infallible, fmt::Debug, future, pin::Pin, time::Duration};
use std::time::Instant;

use futures::{
    FutureExt as _, StreamExt as _,
    future::{BoxFuture, OptionFuture},
};
use lb_chain_service::{
    BlockWithVerifiedHeader,
    api::{ApiError, CryptarchiaServiceApi, CryptarchiaServiceData},
};
use lb_core::{
    block::{Block, BlockLimits, Proposal},
    header::HeaderId,
    mantle::{
        ledger::verification_mode::StandardMode,
        traits::{SignedMantleTx, StorageSize},
        transactions::states::Preverified,
    },
};
use lb_cryptarchia_engine::{Era, EraSchedule};
use tokio::sync::{mpsc, oneshot};
use tracing::{Level, debug, error, info, trace, warn};

use crate::{
    DoNotProcessBlock, Error, LOG_TARGET, apply_block_and_reconcile_mempool, apply_block_to_chain,
    apply_block_with_verified_header_and_reconcile_mempool, is_recoverable_apply_error,
    mark_broadcast,
    mempool::{MempoolAdapter as _, adapter::MempoolAdapter},
    metrics,
    network::NetworkAdapter,
    reconcile_mempool, reconstruct_block_from_proposal, should_process_block,
    sync::{
        orphan_handler::OrphanBlocksDownloader,
        tip_poll::PolledTip,
        uncle_downloader::{UncleDownloadOutcome, UncleDownloads, UncleEvent},
        unmarked_broadcasts::{self, UnmarkedBroadcasts},
    },
};

/// How many received proposals wait for ingestion. They're dropped past this,
/// so that a flood of them can't hold anything else up. Catching up on a
/// dropped one is the same as on one that gossip never delivered.
const MAX_QUEUED_PROPOSALS: usize = 64;

/// The chain leader waits for each of its blocks, so few are ever queued. While
/// this many are, the service leaves its messages on its relay.
const MAX_QUEUED_LOCAL_BLOCKS: usize = 4;

const MAX_QUEUED_POLLED_TIPS: usize = 32;

/// Where a block came from, which sets what a failed apply means for it.
#[derive(Clone, Copy)]
enum BlockSource {
    Proposal { started_at: Instant },
    OrphanDownload,
}

/// A block of this node's, and who waits to hear how applying it went.
struct LocalBlock<Tx> {
    block: Block<Tx>,
    resp: oneshot::Sender<Result<(), Error>>,
}

enum EraChange {
    Started(Era),
    TransitionEnded(Era),
}

/// What peers send, and what chain recovery takes in: the inputs that take
/// turns.
enum NetworkInput<Tx> {
    Proposal(Proposal),
    PolledTip(PolledTip),
    Orphan(Block<Tx>),
    Uncle(UncleEvent<Tx>),
}

/// A block from the network being checked, and, if it came as a proposal, its
/// header verified and the block rebuilt from the mempool. That changes
/// nothing, so it can run while other blocks are applied.
type Preparation<Tx> = BoxFuture<'static, Prepared<Tx>>;

/// What a [`Preparation`] comes to.
enum Prepared<Tx> {
    /// A proposal's block, its header verified and the block rebuilt, ready to
    /// apply.
    Proposal(BlockWithVerifiedHeader<Tx>),
    /// A downloaded block ready to apply.
    Orphan(Block<Tx>),
    /// A proposal whose header failed verification, which the orphan
    /// downloader hears of as of a block that failed to apply.
    Unverified { block_id: HeaderId, error: Error },
    /// A block that rule 7 refuses whatever its parent, which the orphan
    /// downloader isn't to fetch again.
    OutsideUncleWindow(HeaderId),
    /// A block in the block tree already.
    InTree(HeaderId),
    /// A proposal that couldn't be rebuilt.
    Skipped,
}

/// What ingestion needs to download missing uncles.
pub struct UncleSettings<NetAdapter> {
    pub network: NetAdapter,
    /// The wait before a failed download is repeated the first time:
    /// `T_round`.
    pub first_wait: Duration,
    /// The longest wait before a failed download is repeated, in each era.
    pub wait_caps: EraSchedule<Duration>,
    /// The era in force.
    pub era: Era,
}

/// Block ingestion, as seen by the service, which hands it inputs without ever
/// waiting on it: ingestion makes progress only while the service polls it.
pub struct IngestionHandle<Tx> {
    local_blocks: mpsc::Sender<LocalBlock<Tx>>,
    proposals: mpsc::Sender<Proposal>,
    polled_tips: mpsc::Sender<PolledTip>,
    /// Unbounded, as there are two era changes per era.
    era_changes: mpsc::UnboundedSender<EraChange>,
    download_uncles: mpsc::Sender<()>,
}

impl<Tx> IngestionHandle<Tx> {
    /// Queues `proposal` for ingestion, unless too many are queued already.
    pub fn enqueue_proposal(&self, proposal: Proposal) {
        if let Err(error) = self.proposals.try_send(proposal) {
            warn!(target: LOG_TARGET, %error, "Dropping a block proposal");
            metrics::consensus_proposals_ignored_total("ingestion_queue_full", "network");
        }
    }

    /// Whether a local block can be queued now.
    pub fn has_room_for_local_block(&self) -> bool {
        self.local_blocks.capacity() > 0
    }

    /// Queues the node's own `block`, which
    /// [`has_room_for_local_block`](Self::has_room_for_local_block) has made
    /// sure there's room for.
    pub fn apply_local_block(&self, block: Block<Tx>, resp: oneshot::Sender<Result<(), Error>>) {
        if let Err(error) = self.local_blocks.try_send(LocalBlock { block, resp }) {
            error!(target: LOG_TARGET, %error, "Dropping a local block");
        }
    }

    pub fn polled_tips(&self) -> mpsc::Sender<PolledTip> {
        self.polled_tips.clone()
    }

    pub fn rotate_era(&self, era: Era) {
        self.report_era_change(EraChange::Started(era));
    }

    pub fn complete_era_transition(&self, ended_era: Era) {
        self.report_era_change(EraChange::TransitionEnded(ended_era));
    }

    fn report_era_change(&self, change: EraChange) {
        if self.era_changes.send(change).is_err() {
            error!(target: LOG_TARGET, "Block ingestion is gone: dropping an era change");
        }
    }

    /// Reports that the initial block download completed, which starts the
    /// downloads of missing uncles.
    pub fn ibd_completed(&self) {
        start_uncle_downloads(&self.download_uncles);
    }

    /// What starts the downloads of missing uncles, for each round of the
    /// initial block download.
    pub fn uncle_download_start(&self) -> UncleDownloadStart {
        UncleDownloadStart(self.download_uncles.clone())
    }
}

/// Starts the downloads of missing uncles: the step of a round of the initial
/// block download that follows its block downloads.
#[derive(Clone)]
pub struct UncleDownloadStart(mpsc::Sender<()>);

impl UncleDownloadStart {
    /// Starts the downloads of the missing uncles. They run while ingestion
    /// is polled, one at a time, as Downloading Uncles defines.
    pub fn start(&self) {
        start_uncle_downloads(&self.0);
    }
}

fn start_uncle_downloads(download_uncles: &mpsc::Sender<()>) {
    // A start already queued covers this one.
    if download_uncles.try_send(()) == Err(mpsc::error::TrySendError::Closed(())) {
        error!(target: LOG_TARGET, "Block ingestion is gone: dropping a start of the uncle downloads");
    }
}

struct Inputs<Tx> {
    local_blocks: mpsc::Receiver<LocalBlock<Tx>>,
    proposals: mpsc::Receiver<Proposal>,
    polled_tips: mpsc::Receiver<PolledTip>,
    era_changes: mpsc::UnboundedReceiver<EraChange>,
    download_uncles: mpsc::Receiver<()>,
}

struct Senders<Tx> {
    local_blocks: mpsc::Sender<LocalBlock<Tx>>,
    proposals: mpsc::Sender<Proposal>,
    polled_tips: mpsc::Sender<PolledTip>,
    era_changes: mpsc::UnboundedSender<EraChange>,
    download_uncles: mpsc::Sender<()>,
}

fn channels<Tx>() -> (Senders<Tx>, Inputs<Tx>) {
    let (local_blocks_tx, local_blocks) = mpsc::channel(MAX_QUEUED_LOCAL_BLOCKS);
    let (proposals_tx, proposals) = mpsc::channel(MAX_QUEUED_PROPOSALS);
    let (polled_tips_tx, polled_tips) = mpsc::channel(MAX_QUEUED_POLLED_TIPS);
    let (era_changes_tx, era_changes) = mpsc::unbounded_channel();
    let (download_uncles_tx, download_uncles) = mpsc::channel(1);
    (
        Senders {
            local_blocks: local_blocks_tx,
            proposals: proposals_tx,
            polled_tips: polled_tips_tx,
            era_changes: era_changes_tx,
            download_uncles: download_uncles_tx,
        },
        Inputs {
            local_blocks,
            proposals,
            polled_tips,
            era_changes,
            download_uncles,
        },
    )
}

pub struct BlockIngestion<Cryptarchia, NetAdapter, RuntimeServiceId>
where
    Cryptarchia: CryptarchiaServiceData,
    NetAdapter: NetworkAdapter<RuntimeServiceId>,
{
    cryptarchia: CryptarchiaServiceApi<Cryptarchia>,
    mempool: MempoolAdapter<Cryptarchia::Tx>,
    orphan_downloader: Pin<Box<OrphanBlocksDownloader<NetAdapter, RuntimeServiceId>>>,
    /// What a block of each era may hold, which a proposal of the era is
    /// rebuilt under.
    block_limits: EraSchedule<BlockLimits>,
    network: NetAdapter,
    /// The proposals received on the broadcasting channel whose block is not
    /// in the block tree yet.
    unmarked: UnmarkedBroadcasts,
    uncle_downloads: UncleDownloads<Cryptarchia::Tx>,
    uncle_wait_caps: EraSchedule<Duration>,
    era: Era,
    /// Whether the initial block download completed, after which missing
    /// uncles are downloaded.
    downloads_uncles: bool,
}

impl<Cryptarchia, NetAdapter, RuntimeServiceId>
    BlockIngestion<Cryptarchia, NetAdapter, RuntimeServiceId>
where
    Cryptarchia: CryptarchiaServiceData,
    Cryptarchia::Tx: SignedMantleTx<Preverified, StandardMode>
        + StorageSize
        + Debug
        + Clone
        + Send
        + Sync
        + 'static,
    NetAdapter: NetworkAdapter<RuntimeServiceId, Block = Block<Cryptarchia::Tx>>
        + Clone
        + Send
        + Sync
        + 'static,
    RuntimeServiceId: Send + Sync + 'static,
{
    pub fn new(
        cryptarchia: CryptarchiaServiceApi<Cryptarchia>,
        mempool: MempoolAdapter<Cryptarchia::Tx>,
        orphan_downloader: OrphanBlocksDownloader<NetAdapter, RuntimeServiceId>,
        block_limits: EraSchedule<BlockLimits>,
        uncles: UncleSettings<NetAdapter>,
    ) -> Self {
        Self {
            cryptarchia,
            mempool,
            orphan_downloader: Box::pin(orphan_downloader),
            block_limits,
            network: uncles.network,
            unmarked: UnmarkedBroadcasts::new(unmarked_broadcasts::CAPACITY),
            uncle_downloads: UncleDownloads::new(uncles.first_wait),
            uncle_wait_caps: uncles.wait_caps,
            era: uncles.era,
            downloads_uncles: false,
        }
    }

    /// The handle the service hands inputs over with, and ingestion itself,
    /// which the service polls along with its other inputs and which never
    /// ends.
    pub fn start(
        self,
    ) -> (
        IngestionHandle<Cryptarchia::Tx>,
        impl Future<Output = Infallible> + Send,
    ) {
        let (
            Senders {
                local_blocks,
                proposals,
                polled_tips,
                era_changes,
                download_uncles,
            },
            inputs,
        ) = channels();
        let handle = IngestionHandle {
            local_blocks,
            proposals,
            polled_tips,
            era_changes,
            download_uncles,
        };
        (handle, self.run(inputs))
    }

    /// Takes the node's own blocks first: they've won a slot, which is lost if
    /// they aren't published soon. Era changes come next. What peers send and
    /// chain recovery take turns after them, so that neither can hold the other
    /// up for good.
    ///
    /// A proposal and a downloaded block are checked, and the proposal
    /// verified and rebuilt, side by side and while everything else keeps
    /// going, so a slow rebuild holds up neither the node's own blocks nor
    /// chain recovery. Only applying a block takes its turn. The next proposal
    /// waits for the one being prepared, and the next downloaded block for its
    /// own, so blocks are still applied one at a time, and those from one
    /// source in the order they're taken. The blocks of a download of a
    /// missing uncle take their turns with what peers send, and are applied
    /// as they come.
    async fn run(mut self, mut inputs: Inputs<Cryptarchia::Tx>) -> Infallible {
        let mut proposal: Option<Preparation<Cryptarchia::Tx>> = None;
        let mut orphan: Option<Preparation<Cryptarchia::Tx>> = None;
        loop {
            let (take_proposal, take_orphan) = (proposal.is_none(), orphan.is_none());
            tokio::select! {
                biased;

                Some(LocalBlock { block, resp }) = inputs.local_blocks.recv() => {
                    Self::apply_local_block(block, resp, &self.cryptarchia, &self.mempool).await;
                }

                Some(change) = inputs.era_changes.recv() => self.follow_era(change).await,

                Some(()) = inputs.download_uncles.recv() => {
                    // Each round of the initial block download starts them,
                    // and its completion. The blocks applied before a restart
                    // can have missing uncles too.
                    self.downloads_uncles = true;
                    self.schedule_uncles(None).await;
                }

                Some(prepared) = OptionFuture::from(proposal.as_mut()) => {
                    proposal = None;
                    self.apply_prepared(prepared).await;
                }

                Some(prepared) = OptionFuture::from(orphan.as_mut()) => {
                    orphan = None;
                    self.apply_prepared(prepared).await;
                }

                input = Self::next_network_input(
                    &mut inputs.proposals,
                    &mut inputs.polled_tips,
                    &mut self.orphan_downloader,
                    &mut self.uncle_downloads,
                    take_proposal,
                    take_orphan,
                ) => match input {
                    NetworkInput::Proposal(received) => {
                        self.remember_proposal(&received).await;
                        proposal = Some(self.prepare_proposal(received));
                    }
                    NetworkInput::PolledTip(polled) => self.enqueue_polled_tip(polled),
                    NetworkInput::Orphan(block) => orphan = Some(self.prepare_orphan(block)),
                    NetworkInput::Uncle(UncleEvent::Block(block)) => self.apply_uncle_block(block).await,
                    NetworkInput::Uncle(UncleEvent::Ended(outcome)) => {
                        self.uncle_download_ended(outcome).await;
                    }
                    NetworkInput::Uncle(UncleEvent::WaitEnded) => self.schedule_uncles(None).await,
                },
            }
        }
    }

    /// The next proposal, polled tip, downloaded orphan or event of the
    /// uncle downloads, picked at random among those ready. Proposals are
    /// taken only if `take_proposal`, and downloaded orphans only if
    /// `take_orphan`.
    async fn next_network_input(
        proposals: &mut mpsc::Receiver<Proposal>,
        polled_tips: &mut mpsc::Receiver<PolledTip>,
        orphan_downloader: &mut Pin<Box<OrphanBlocksDownloader<NetAdapter, RuntimeServiceId>>>,
        uncle_downloads: &mut UncleDownloads<Cryptarchia::Tx>,
        take_proposal: bool,
        take_orphan: bool,
    ) -> NetworkInput<Cryptarchia::Tx> {
        tokio::select! {
            Some(proposal) = proposals.recv(), if take_proposal => NetworkInput::Proposal(proposal),
            Some(polled) = polled_tips.recv() => NetworkInput::PolledTip(polled),
            Some(block) = orphan_downloader.next(), if take_orphan && orphan_downloader.should_poll() => {
                NetworkInput::Orphan(block)
            }
            event = uncle_downloads.next_event() => NetworkInput::Uncle(event),
            // Their senders are gone only as the service stops.
            else => future::pending().await,
        }
    }

    fn orphan_downloader(&mut self) -> &mut OrphanBlocksDownloader<NetAdapter, RuntimeServiceId> {
        self.orphan_downloader.as_mut().get_mut()
    }

    async fn follow_era(&mut self, change: EraChange) {
        match change {
            EraChange::Started(era) => {
                self.era = era;
                self.orphan_downloader().rotate_era(era).await;
                self.mempool.rotate_era(era).await;
            }
            EraChange::TransitionEnded(ended_era) => {
                self.orphan_downloader()
                    .complete_era_transition(ended_era)
                    .await;
                self.mempool.complete_era_transition(ended_era).await;
            }
        }
    }

    /// Starts checking `proposal`, verifying its header and rebuilding its
    /// block.
    fn prepare_proposal(&self, proposal: Proposal) -> Preparation<Cryptarchia::Tx> {
        metrics::consensus_proposals_received_total("network");

        let block_limits = *self
            .block_limits
            .at_slot(proposal.header().slot())
            .parameters;
        let cryptarchia = self.cryptarchia.clone();
        let mempool = self.mempool.clone();
        async move {
            let block_id = proposal.header().id();
            match should_process_block(&cryptarchia, block_id, proposal.header().slot()).await {
                Ok(()) => {}
                Err(DoNotProcessBlock::OutsideUncleWindow) => {
                    metrics::consensus_proposals_ignored_total("outside_uncle_window", "network");
                    return Prepared::OutsideUncleWindow(block_id);
                }
                Err(DoNotProcessBlock::AlreadyApplied) => {
                    metrics::consensus_proposals_ignored_total("already_processed", "network");
                    return Prepared::InTree(block_id);
                }
            }

            // Verify the whole header before any mempool scanning.
            let header = match cryptarchia
                .verify_header(proposal.header().clone(), proposal.uncles().clone())
                .await
                .map_err(Error::from)
            {
                Ok(header) => header,
                // Applied since it was checked, as a downloaded block.
                Err(Error::Cryptarchia(ApiError::AlreadyApplied(_))) => {
                    metrics::consensus_proposals_ignored_total("already_processed", "network");
                    return Prepared::InTree(block_id);
                }
                Err(error) => {
                    metrics::consensus_observe_proposal_reconstruct_err("network", &error);
                    return Prepared::Unverified { block_id, error };
                }
            };

            let reconstruct_started_at = Instant::now();
            match reconstruct_block_from_proposal(
                header,
                proposal.mempool_transactions(),
                block_limits,
                &mempool,
            )
            .await
            {
                Ok(block) => {
                    metrics::consensus_observe_proposal_reconstruct_ok(
                        reconstruct_started_at.elapsed(),
                    );
                    Prepared::Proposal(block)
                }
                Err(e) => {
                    metrics::consensus_observe_proposal_reconstruct_err("network", &e);
                    error!(
                        target: LOG_TARGET,
                        "Failed to reconstruct block from proposal: {:?}",
                        e
                    );
                    // Deliberately not recorded against `block_id`. Failing to
                    // resolve a reference says the transaction has not reached
                    // *this* mempool, not that the block is invalid; the same
                    // block may arrive in full through chain synchronisation
                    // and must then be judged on its merits.
                    Prepared::Skipped
                }
            }
        }
        .boxed()
    }

    /// Starts checking whether a downloaded block is still to be applied.
    fn prepare_orphan(&self, block: Block<Cryptarchia::Tx>) -> Preparation<Cryptarchia::Tx> {
        let cryptarchia = self.cryptarchia.clone();
        async move {
            let header_id = block.header().id();
            debug!(
                target: LOG_TARGET,
                "Processing block from orphan downloader: {header_id:?}"
            );

            match should_process_block(&cryptarchia, header_id, block.header().slot()).await {
                Ok(()) => Prepared::Orphan(block),
                Err(DoNotProcessBlock::OutsideUncleWindow) => {
                    Prepared::OutsideUncleWindow(header_id)
                }
                Err(DoNotProcessBlock::AlreadyApplied) => Prepared::InTree(header_id),
            }
        }
        .boxed()
    }

    async fn apply_prepared(&mut self, prepared: Prepared<Cryptarchia::Tx>) {
        match prepared {
            Prepared::Proposal(block) => {
                log_received_block(block.transactions_iter());
                let block_id = block.header().id();
                let started_at = Instant::now();
                let result = apply_block_with_verified_header_and_reconcile_mempool(
                    block,
                    &self.cryptarchia,
                    &self.mempool,
                )
                .await;
                if self.finish_applying(result, block_id, BlockSource::Proposal { started_at }) {
                    self.block_added(block_id).await;
                }
            }
            Prepared::Orphan(block) => {
                log_received_block(block.transactions_iter());
                self.apply_block(block, BlockSource::OrphanDownload).await;
            }
            Prepared::Unverified { block_id, error } => {
                self.handle_proposal_processing_error(error, block_id);
            }
            Prepared::OutsideUncleWindow(block_id) => {
                self.unmarked.take(&block_id);
                self.orphan_downloader().insert_rejected_block(block_id);
            }
            Prepared::InTree(block_id) => self.mark_if_broadcast(block_id).await,
            Prepared::Skipped => {}
        }
    }

    /// Remembers that `proposal` was received on the broadcasting channel,
    /// until its block is in the block tree. Forgets the proposals of slots
    /// that rule 7 refuses whatever their parent.
    async fn remember_proposal(&mut self, proposal: &Proposal) {
        let header = proposal.header();
        self.unmarked.insert(header.id(), header.slot());
        while let Some(oldest) = self.unmarked.oldest_slot() {
            match self.cryptarchia.admits_block_at(oldest).await {
                Ok(true) => break,
                Ok(false) => self.unmarked.drop_slot(oldest),
                Err(error) => {
                    error!(target: LOG_TARGET, %error, "Failure when checking the uncle window of the local LIB");
                    break;
                }
            }
        }
    }

    /// Records `broadcast` for `block`, which is in the block tree, if its
    /// proposal was received.
    async fn mark_if_broadcast(&mut self, block: HeaderId) {
        if self.unmarked.take(&block) {
            mark_broadcast(&self.cryptarchia, block).await;
        }
    }

    /// Follows `block` being added to the block tree: records `broadcast` for
    /// it if its proposal was received, and downloads the next missing uncle.
    async fn block_added(&mut self, block: HeaderId) {
        self.mark_if_broadcast(block).await;
        self.schedule_uncles(None).await;
    }

    /// Applies `block`, of the running download of a missing uncle.
    async fn apply_uncle_block(&mut self, block: Block<Cryptarchia::Tx>) {
        log_received_block(block.transactions_iter());
        let block_id = block.header().id();
        let result =
            apply_block_and_reconcile_mempool(block, &self.cryptarchia, &self.mempool).await;
        let outcome = match result {
            Ok(()) => {
                trace!(target: LOG_TARGET, {
                    counter.consensus_processed_blocks = 1
                }, "Processed consensus block");
                self.mark_if_broadcast(block_id).await;
                self.uncle_downloads.block_applied(block_id)
            }
            Err(Error::Cryptarchia(ApiError::AlreadyApplied(_))) => {
                self.uncle_downloads.block_applied(block_id)
            }
            Err(error) => {
                debug!(target: LOG_TARGET, ?block_id, %error, "Error processing a block of an uncle download");
                if !is_recoverable_apply_error(&error) {
                    self.orphan_downloader().insert_rejected_block(block_id);
                }
                self.uncle_downloads.block_failed()
            }
        };
        match outcome {
            Some(outcome) => self.uncle_download_ended(outcome).await,
            None => self.schedule_uncles(None).await,
        }
    }

    async fn uncle_download_ended(&mut self, outcome: UncleDownloadOutcome) {
        let failed = (!outcome.succeeded).then_some(outcome.entry);
        self.schedule_uncles(failed.as_ref()).await;
    }

    /// Starts the download of the next missing uncle, once the initial block
    /// download completed. `failed` is an entry whose download just failed.
    async fn schedule_uncles(&mut self, failed: Option<&lb_chain_service::MissingUncle>) {
        if !self.downloads_uncles {
            return;
        }
        let cap = self
            .uncle_wait_caps
            .get(self.era)
            .unwrap_or_else(|| self.uncle_wait_caps.genesis())
            .parameters;
        self.uncle_downloads
            .schedule::<Cryptarchia, NetAdapter, RuntimeServiceId>(
                failed,
                *cap,
                &self.cryptarchia,
                &self.network,
            )
            .await;
    }

    /// Applies the node's own `block` and replies as soon as it's in the chain,
    /// as it is to be published soon. The mempool follows it after the reply.
    async fn apply_local_block(
        block: Block<Cryptarchia::Tx>,
        resp: oneshot::Sender<Result<(), Error>>,
        cryptarchia: &CryptarchiaServiceApi<Cryptarchia>,
        mempool: &MempoolAdapter<Cryptarchia::Tx>,
    ) {
        let (result, applied) = match apply_block_to_chain(block, cryptarchia).await {
            Ok(applied) => (Ok(()), Some(applied)),
            Err(error) => (Err(error), None),
        };
        if let Err(send_err) = resp.send(result) {
            error!(
                target: LOG_TARGET,
                "Failed to send ApplyBlockAndReconcileMempool response: {:?}", send_err
            );
        }
        if let Some((applied, block_id, block_slot)) = applied {
            reconcile_mempool(applied, block_id, block_slot, mempool).await;
        }
    }

    /// Applies a block and handles the outcome.
    async fn apply_block(&mut self, block: Block<Cryptarchia::Tx>, source: BlockSource) {
        let block_id = block.header().id();
        let result =
            apply_block_and_reconcile_mempool(block, &self.cryptarchia, &self.mempool).await;
        if self.finish_applying(result, block_id, source) {
            self.block_added(block_id).await;
        }
    }

    /// Handles the outcome of applying a block. Returns whether the block was
    /// added to the block tree.
    fn finish_applying(
        &mut self,
        result: Result<(), Error>,
        block_id: HeaderId,
        source: BlockSource,
    ) -> bool {
        match result {
            // A proposal and a downloaded block are prepared side by side, so
            // the same block can come both ways, and the second to be applied
            // finds it in the chain. That says nothing against the rest of a
            // download.
            Err(Error::Cryptarchia(ApiError::AlreadyApplied(_))) => {
                debug!(target: LOG_TARGET, ?block_id, "Block applied already");
                false
            }
            result => {
                let added = result.is_ok();
                self.finish_block(result, block_id, source);
                added
            }
        }
    }

    fn finish_block(&mut self, result: Result<(), Error>, block_id: HeaderId, source: BlockSource) {
        match (source, result) {
            (BlockSource::Proposal { started_at }, Ok(())) => {
                metrics::consensus_observe_apply_block_ok(started_at.elapsed());
                self.orphan_downloader().remove_orphan(&block_id);
                trace!(target: LOG_TARGET, {
                    counter.consensus_processed_blocks = 1
                }, "Processed consensus block");
            }
            (BlockSource::Proposal { .. }, Err(err)) => {
                metrics::consensus_observe_apply_block_err(&err);
                self.handle_proposal_processing_error(err, block_id);
            }
            (BlockSource::OrphanDownload, Ok(())) => {
                trace!(target: LOG_TARGET, {
                    counter.consensus_processed_blocks = 1
                }, "Processed consensus block");
            }
            (BlockSource::OrphanDownload, Err(e)) => {
                error!(target: LOG_TARGET, "Error processing orphan downloader block: {e:?}");
                if !is_recoverable_apply_error(&e) {
                    self.orphan_downloader().insert_rejected_block(block_id);
                }
                self.orphan_downloader().cancel_active_download();
            }
        }
    }

    #[expect(
        clippy::cognitive_complexity,
        reason = "Keep proposal error handling in one match."
    )]
    fn handle_proposal_processing_error(&mut self, err: Error, block_id: HeaderId) {
        match err {
            Error::Cryptarchia(ApiError::ParentMissing { parent, .. }) => {
                debug!(
                    target: LOG_TARGET, ?block_id, ?parent,
                    "Parent block missing. Trying to enqueue block for orphan processing",
                );
                if let Err(e) = self
                    .orphan_downloader()
                    .enqueue_orphan(block_id, Some(parent))
                {
                    error!(
                        target: LOG_TARGET, %e, ?block_id, ?parent,
                        "Failed to enqueue block for orphan processing",
                    );
                }
            }
            Error::Cryptarchia(ApiError::FutureBlock {
                block_slot,
                current_slot,
            }) => {
                debug!(
                    target: LOG_TARGET, ?block_id, ?block_slot, ?current_slot,
                    "Dropping block from a future slot; it is fetched again once a descendant arrives",
                );
            }
            err => {
                error!(
                    target: LOG_TARGET, %err, ?block_id,
                    "Error processing block from proposal",
                );
                if !is_recoverable_apply_error(&err) {
                    self.orphan_downloader().insert_rejected_block(block_id);
                }
            }
        }
    }

    /// Hand a tip discovered by the watchdog to the orphan downloader and
    /// record the outcome.
    fn enqueue_polled_tip(&mut self, polled: PolledTip) {
        let PolledTip { tip, height, local } = polled;
        match self.orphan_downloader().enqueue_orphan(tip, None) {
            Ok(()) => {
                info!(
                    target: LOG_TARGET,
                    ?tip, height, local_height = local.height,
                    "tip poll: enqueued peer tip for catch-up"
                );
                metrics::tip_poll_enqueued_total();
            }
            Err(e) => {
                debug!(target: LOG_TARGET, %e, ?tip, "tip poll: did not enqueue polled tip");
            }
        }
    }
}

/// Records a received block's transaction count and content size: the encoded
/// size of its transactions, which takes a walk over them, so only when the
/// records are taken.
fn log_received_block<'tx, Tx, Transactions>(transactions: Transactions)
where
    Tx: StorageSize + 'tx,
    Transactions: ExactSizeIterator<Item = &'tx Tx>,
{
    if !tracing::enabled!(target: LOG_TARGET, Level::TRACE) {
        return;
    }
    let count = transactions.len();
    let content_size: usize = transactions.map(StorageSize::storage_size).sum();

    trace!(target: LOG_TARGET, {
        counter.received_blocks = 1,
        transactions = count,
        bytes = content_size
    }, "Received block");
    trace!(target: LOG_TARGET, {
        histogram.received_blocks_data = content_size,
        transactions = count,
    }, "Recorded received block size");
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{HashMap, HashSet},
        num::{NonZero, NonZeroUsize},
        sync::{Arc, Mutex},
    };

    use lb_chain_service::{
        AppliedBlock, ChainServiceInfo, ConsensusMsg, CryptarchiaInfo, Error as ChainError,
        LotteryWin, MissingUncle, MissingUncles, PhaseTag, Query, VerifiedBlockHeader,
    };
    use lb_core::{
        block::BlockTransactionReferences,
        mantle::{SignedOps, TxHash, transactions::hash::TxHashPrefix},
    };
    use lb_cryptarchia_engine::{Slot, State, UncleEntry};
    use lb_groth16::Fr;
    use lb_time::era::{EraEntriesAfterGenesis, EraTiming};
    use lb_tx_service::MempoolMsg;
    use lb_utils::tokio::task::{CancellableHandle, spawn};
    use overwatch::services::{
        ServiceData,
        relay::{InboundRelay, Relay},
        state::{NoOperator, NoState},
    };
    use tokio::time::timeout;

    use super::*;
    use crate::{
        bootstrap::last_round::{ChainNetworkRoundChain, RoundChain as _, RoundChainState},
        sync::{local_tips::LocalTips, orphan_handler::OrphanEnqueueError},
        tests::{NoopNetworkAdapter, block, child},
    };

    const REPLY_TIMEOUT: Duration = Duration::from_secs(10);

    type Tx = SignedOps<Preverified, StandardMode>;
    type Ingestion = BlockIngestion<Chain, NoopNetworkAdapter<Block<Tx>>, usize>;
    type HeaderCheckReply = oneshot::Sender<Result<VerifiedBlockHeader, ChainError>>;

    struct Chain;

    impl ServiceData for Chain {
        type Settings = ();
        type State = NoState<()>;
        type StateOperator = NoOperator<Self::State>;
        type Message = ConsensusMsg<Tx>;
    }

    /// The chain service's end of the relay.
    struct StubChain(InboundRelay<ConsensusMsg<Tx>>);

    impl StubChain {
        /// The next block whose header is checked, which is the first step of
        /// applying a block, and where the check's answer goes. Other requests
        /// go unanswered, which ingestion takes as nothing being against the
        /// block until its header is checked.
        async fn next_header_check(&mut self) -> (HeaderId, HeaderCheckReply) {
            loop {
                let request = timeout(REPLY_TIMEOUT, self.0.recv()).await.unwrap();
                if let Some(ConsensusMsg::Query(Query::VerifyHeader {
                    header,
                    reply_channel,
                    ..
                })) = request
                {
                    return (header.id(), reply_channel);
                }
            }
        }
    }

    struct Started {
        chain: StubChain,
        ingestion: Ingestion,
        /// The mempool's end of the relay.
        mempool: InboundRelay<MempoolMsg<HeaderId, Tx, Tx, TxHash>>,
    }

    /// Ingestion, whose orphan downloader gets `download` for whatever it
    /// asks.
    fn started(download: Vec<(HeaderId, Block<Tx>)>) -> Started {
        let Relay {
            inbound_relay: chain,
            outbound_relay: chain_relay,
            ..
        } = Relay::new(16);
        let Relay {
            inbound_relay: mempool,
            outbound_relay: mempool_relay,
            ..
        } = Relay::new(16);
        let ingestion = BlockIngestion::new(
            CryptarchiaServiceApi::new(chain_relay),
            MempoolAdapter::new(mempool_relay),
            OrphanBlocksDownloader::new(
                NoopNetworkAdapter::new(download),
                LocalTips::fixed(genesis(), genesis()),
                NonZeroUsize::MIN,
                1,
            ),
            block_limits(),
            uncle_settings(NoopNetworkAdapter::new(Vec::new())),
        );
        Started {
            chain: StubChain(chain),
            ingestion,
            mempool,
        }
    }

    /// A single era.
    fn one_era() -> EraSchedule<EraTiming> {
        let timing = EraTiming {
            slot_duration: Duration::from_secs(1),
            epoch_length: NonZero::new(100).unwrap(),
        };
        EraSchedule::new(
            time::OffsetDateTime::UNIX_EPOCH,
            timing,
            EraEntriesAfterGenesis::empty(),
        )
        .unwrap()
    }

    /// A single era, whose blocks may hold anything.
    fn block_limits() -> EraSchedule<BlockLimits> {
        one_era().map(|_| BlockLimits {
            max_uncles: u8::MAX,
            max_transactions: u16::MAX,
            max_transactions_size: usize::MAX,
        })
    }

    /// The wait before a failed uncle download is repeated the first time.
    const UNCLE_FIRST_WAIT: Duration = Duration::from_secs(1);

    /// Uncle downloads over `network`.
    fn uncle_settings(
        network: NoopNetworkAdapter<Block<Tx>>,
    ) -> UncleSettings<NoopNetworkAdapter<Block<Tx>>> {
        UncleSettings {
            network,
            first_wait: UNCLE_FIRST_WAIT,
            wait_caps: one_era().map(|_| Duration::from_secs(1)),
            era: Era::genesis(),
        }
    }

    #[tokio::test]
    async fn a_local_block_goes_ahead_of_queued_proposals() {
        let Started {
            mut chain,
            ingestion,
            mempool: _mempool,
        } = started(Vec::new());
        let (
            Senders {
                local_blocks,
                proposals,
                ..
            },
            inputs,
        ) = channels();
        let proposal = block::<Tx>(1);
        let local = block(2);
        let local_id = local.header().id();

        proposals.try_send(proposal.to_proposal()).unwrap();
        let (resp, _result) = oneshot::channel();
        assert!(
            local_blocks
                .try_send(LocalBlock { block: local, resp })
                .is_ok()
        );
        let _task: CancellableHandle<Infallible> =
            spawn("test/ingestion", ingestion.run(inputs)).into();

        assert_eq!(chain.next_header_check().await.0, local_id);
    }

    /// The node's own block doesn't wait for a proposal whose header the chain
    /// service is still verifying.
    #[tokio::test]
    async fn a_local_block_goes_ahead_of_a_proposal_being_verified() {
        let Started {
            mut chain,
            ingestion,
            mempool: _mempool,
        } = started(Vec::new());
        let (
            Senders {
                local_blocks,
                proposals,
                ..
            },
            inputs,
        ) = channels();
        let proposal = block::<Tx>(1);
        let proposal_id = proposal.header().id();
        let local = block(2);
        let local_id = local.header().id();
        let _task: CancellableHandle<Infallible> =
            spawn("test/ingestion", ingestion.run(inputs)).into();

        proposals.try_send(proposal.to_proposal()).unwrap();
        let (checked, _verification) = chain.next_header_check().await;
        assert_eq!(checked, proposal_id);

        let (resp, _result) = oneshot::channel();
        assert!(
            local_blocks
                .try_send(LocalBlock { block: local, resp })
                .is_ok()
        );
        assert_eq!(chain.next_header_check().await.0, local_id);
    }

    /// Chain recovery goes on while the chain service is still verifying a
    /// proposal's header.
    #[tokio::test]
    async fn recovery_goes_on_while_a_proposal_is_being_verified() {
        let orphan = block::<Tx>(2);
        let orphan_id = orphan.header().id();
        let Started {
            mut chain,
            ingestion,
            mempool: _mempool,
        } = started(vec![(orphan_id, orphan)]);
        let (
            Senders {
                proposals,
                polled_tips,
                ..
            },
            inputs,
        ) = channels();
        let proposal = block::<Tx>(1);
        let proposal_id = proposal.header().id();
        let _task: CancellableHandle<Infallible> =
            spawn("test/ingestion", ingestion.run(inputs)).into();

        proposals.try_send(proposal.to_proposal()).unwrap();
        let (checked, _verification) = chain.next_header_check().await;
        assert_eq!(checked, proposal_id);

        polled_tips.try_send(polled_tip(orphan_id)).unwrap();
        assert_eq!(chain.next_header_check().await.0, orphan_id);
    }

    /// A peer's tip at `tip`, as the tip poller hands it over.
    fn polled_tip(tip: HeaderId) -> PolledTip {
        let genesis = HeaderId::from([0; 32]);
        PolledTip {
            tip,
            height: 1,
            local: CryptarchiaInfo {
                lib: genesis,
                lib_slot: Slot::genesis(),
                tip: genesis,
                slot: Slot::genesis(),
                height: 0,
                state: State::Online,
            },
        }
    }

    /// Proposals that never let up still leave chain recovery its turns.
    #[tokio::test]
    async fn proposals_that_keep_coming_leave_recovery_its_turn() {
        let (
            Senders {
                proposals,
                polled_tips,
                ..
            },
            mut inputs,
        ) = channels::<Tx>();
        let mut orphan_downloader = Box::pin(OrphanBlocksDownloader::new(
            NoopNetworkAdapter::new(Vec::new()),
            LocalTips::fixed(genesis(), genesis()),
            NonZeroUsize::MIN,
            1,
        ));
        let mut uncle_downloads = UncleDownloads::new(Duration::from_secs(1));
        let proposal = block::<Tx>(1).to_proposal();
        while proposals.try_send(proposal.clone()).is_ok() {}
        polled_tips
            .try_send(polled_tip(HeaderId::from([1; 32])))
            .unwrap();

        let tip_taken = async {
            loop {
                match Ingestion::next_network_input(
                    &mut inputs.proposals,
                    &mut inputs.polled_tips,
                    &mut orphan_downloader,
                    &mut uncle_downloads,
                    true,
                    true,
                )
                .await
                {
                    NetworkInput::PolledTip(_) => break,
                    NetworkInput::Proposal(_) => proposals.try_send(proposal.clone()).unwrap(),
                    NetworkInput::Orphan(_) | NetworkInput::Uncle(_) => {}
                }
            }
        };

        timeout(REPLY_TIMEOUT, tip_taken)
            .await
            .expect("The polled tip should get its turn.");
    }

    /// What [`FakeChain`] holds and has been asked.
    #[derive(Default)]
    struct FakeChainState {
        tree: HashSet<HeaderId>,
        /// The blocks `broadcast` was recorded for, in order.
        marked: Vec<HeaderId>,
        /// The blocks whose header was verified.
        verified: Vec<HeaderId>,
        /// The missing uncles, until they are in `tree`.
        missing: Vec<MissingUncle>,
        missing_uncles_queries: usize,
        mempool_requests: usize,
        /// What the `BestTip` query answers: the latest block applied, if any.
        best_tip: Option<HeaderId>,
    }

    /// A chain service that keeps a set of blocks: it verifies a header and
    /// applies a block if its parent is in the set, and rule 7 admits the
    /// slots from `admits_from` on.
    #[derive(Clone)]
    struct FakeChain(Arc<Mutex<FakeChainState>>);

    impl FakeChain {
        fn state(&self) -> std::sync::MutexGuard<'_, FakeChainState> {
            self.0.lock().unwrap()
        }

        async fn until(&self, done: impl Fn(&FakeChainState) -> bool + Send + Sync) {
            timeout(REPLY_TIMEOUT, async {
                while !done(&self.state()) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("The chain should reach the expected state.");
        }
    }

    /// How [`FakeChain`] in `state` answers `request`.
    fn answer(state: &mut FakeChainState, request: ConsensusMsg<Tx>, admits_from: Slot) {
        match request {
            ConsensusMsg::Query(Query::AdmitsBlockAt {
                slot,
                reply_channel,
            }) => reply_channel.send(slot >= admits_from).unwrap_or_default(),
            ConsensusMsg::Query(Query::GetLedgerState { reply_channel, .. }) => {
                reply_channel.send(None).unwrap_or_default();
            }
            ConsensusMsg::Query(Query::VerifyHeader {
                header,
                uncles,
                reply_channel,
            }) => {
                let id = header.id();
                state.verified.push(id);
                let reply = if state.tree.contains(&id) {
                    Err(ChainError::AlreadyApplied(id))
                } else if state.tree.contains(&header.parent()) {
                    Ok(VerifiedBlockHeader::new_unchecked(*header, *uncles))
                } else {
                    Err(parent_missing(header.parent()))
                };
                reply_channel.send(reply).unwrap_or_default();
            }
            ConsensusMsg::ApplyBlock {
                block,
                reply_channel,
            } => {
                let (id, parent) = (block.header().id(), block.header().parent());
                let reply = if state.tree.contains(&id) {
                    Err(ChainError::AlreadyApplied(id))
                } else if !state.tree.contains(&parent) {
                    Err(parent_missing(parent))
                } else {
                    state.tree.insert(id);
                    state.best_tip = Some(id);
                    Ok(AppliedBlock {
                        tip: id,
                        newly_canonical_txs: HashMap::new(),
                        reorged_txs: Vec::new(),
                        lib_slot: Slot::genesis(),
                    })
                };
                reply_channel.send(reply).unwrap_or_default();
            }
            ConsensusMsg::MarkBroadcast {
                block,
                reply_channel,
            } => {
                let in_tree = state.tree.contains(&block);
                if in_tree {
                    state.marked.push(block);
                }
                reply_channel.send(in_tree).unwrap_or_default();
            }
            ConsensusMsg::Query(Query::MissingUncles { reply_channel }) => {
                state.missing_uncles_queries += 1;
                let tree = state.tree.clone();
                state
                    .missing
                    .retain(|entry| !tree.contains(&entry.uncle.id));
                reply_channel
                    .send(MissingUncles {
                        entries: state.missing.clone(),
                    })
                    .unwrap_or_default();
            }
            ConsensusMsg::Query(Query::UncleDownloadStops { reply_channel, .. }) => {
                reply_channel.send(false).unwrap_or_default();
            }
            ConsensusMsg::Query(Query::BestTip { reply_channel }) => {
                reply_channel
                    .send(state.best_tip.unwrap_or_else(genesis))
                    .unwrap_or_default();
            }
            ConsensusMsg::Query(Query::Info { reply_channel }) => {
                reply_channel
                    .send(ChainServiceInfo {
                        cryptarchia_info: polled_tip(genesis()).local,
                        phase: PhaseTag::Following,
                    })
                    .unwrap_or_default();
            }
            _ => {}
        }
    }

    fn genesis() -> HeaderId {
        HeaderId::from([0; 32])
    }

    fn parent_missing(parent: HeaderId) -> ChainError {
        ChainError::ParentMissing {
            parent,
            info: Box::new(polled_tip(genesis()).local),
        }
    }

    /// Ingestion with a [`FakeChain`] holding `tree` and genesis, whose
    /// orphan downloader gets `orphans` and whose uncle downloads get
    /// `uncles` for whatever they ask. The mempool holds nothing.
    fn with_fake_chain(
        tree: &[HeaderId],
        admits_from: Slot,
        orphans: Vec<(HeaderId, Block<Tx>)>,
        uncles: Vec<(HeaderId, Block<Tx>)>,
    ) -> (FakeChain, Ingestion, Vec<CancellableHandle<()>>) {
        with_fake_chain_and_uncle_network(
            tree,
            admits_from,
            orphans,
            NoopNetworkAdapter::new(uncles),
        )
    }

    /// [`with_fake_chain`], with `uncle_network` serving the uncle downloads.
    fn with_fake_chain_and_uncle_network(
        tree: &[HeaderId],
        admits_from: Slot,
        orphans: Vec<(HeaderId, Block<Tx>)>,
        uncle_network: NoopNetworkAdapter<Block<Tx>>,
    ) -> (FakeChain, Ingestion, Vec<CancellableHandle<()>>) {
        let Relay {
            inbound_relay: mut chain_inbound,
            outbound_relay: chain_relay,
            ..
        } = Relay::new(16);
        let Relay {
            inbound_relay: mut mempool,
            outbound_relay: mempool_relay,
            ..
        } = Relay::new(16);
        let chain = FakeChain(Arc::new(Mutex::new(FakeChainState {
            tree: tree.iter().copied().chain([genesis()]).collect(),
            ..FakeChainState::default()
        })));
        let serving = chain.clone();
        let chain_task = spawn("test/chain", async move {
            while let Some(request) = chain_inbound.recv().await {
                answer(&mut serving.state(), request, admits_from);
            }
        })
        .into();
        // The mempool drops every request, so that a proposal that
        // references a transaction is not rebuilt.
        let counting = chain.clone();
        let mempool_task = spawn("test/mempool", async move {
            while mempool.recv().await.is_some() {
                counting.state().mempool_requests += 1;
            }
        })
        .into();
        let ingestion = BlockIngestion::new(
            CryptarchiaServiceApi::new(chain_relay),
            MempoolAdapter::new(mempool_relay),
            OrphanBlocksDownloader::new(
                NoopNetworkAdapter::new(orphans),
                LocalTips::fixed(genesis(), genesis()),
                NonZeroUsize::MIN,
                1,
            ),
            block_limits(),
            uncle_settings(uncle_network),
        );
        (chain, ingestion, vec![chain_task, mempool_task])
    }

    /// A proposal for `block` that references a transaction the mempool
    /// doesn't hold, so that it is not rebuilt.
    fn unrebuildable_proposal(block: &Block<Tx>) -> Proposal {
        let mut proposal = block.clone().to_proposal();
        proposal.references.mempool_transactions =
            BlockTransactionReferences::new_unchecked(vec![TxHashPrefix([1; 16])]);
        proposal
    }

    /// A proposal that arrives before its parent is marked once it is applied
    /// from the orphan path.
    #[tokio::test]
    async fn a_proposal_before_its_parent_is_marked_once_applied_as_an_orphan() {
        let parent = block::<Tx>(1);
        let parent_id = parent.header().id();
        let proposed = child::<Tx>(parent_id, 2);
        let proposed_id = proposed.header().id();
        let (chain, ingestion, _tasks) = with_fake_chain(
            &[],
            Slot::genesis(),
            vec![(parent_id, parent), (proposed_id, proposed.clone())],
            Vec::new(),
        );
        let (senders, inputs) = channels();
        let _task: CancellableHandle<Infallible> =
            spawn("test/ingestion", ingestion.run(inputs)).into();

        senders.proposals.try_send(proposed.to_proposal()).unwrap();

        chain
            .until(|state| state.marked.contains(&proposed_id))
            .await;
        assert!(chain.state().tree.contains(&parent_id));
        assert_eq!(chain.state().marked, vec![proposed_id]);
    }

    /// A proposal whose block is in the block tree already, as the initial
    /// block download applied it, is marked.
    #[tokio::test]
    async fn a_proposal_of_a_block_in_the_tree_is_marked() {
        let applied = block::<Tx>(1);
        let applied_id = applied.header().id();
        let (chain, ingestion, _tasks) =
            with_fake_chain(&[applied_id], Slot::genesis(), Vec::new(), Vec::new());
        let (senders, inputs) = channels();
        let _task: CancellableHandle<Infallible> =
            spawn("test/ingestion", ingestion.run(inputs)).into();

        senders.proposals.try_send(applied.to_proposal()).unwrap();

        chain
            .until(|state| state.marked.contains(&applied_id))
            .await;
        assert_eq!(chain.state().marked, vec![applied_id]);
    }

    /// The block `holder` at slot 3 on `B1` holds the entry of `uncle`, a
    /// block at slot 2 on genesis that the node doesn't have.
    struct MissingUncleCase {
        tree: Vec<HeaderId>,
        uncle: Block<Tx>,
        entry: MissingUncle,
    }

    fn missing_uncle_case() -> MissingUncleCase {
        let b1 = block::<Tx>(1);
        let holder = child::<Tx>(b1.header().id(), 3);
        let uncle = block::<Tx>(2);
        let entry = MissingUncle {
            block: holder.header().id(),
            block_parent: b1.header().id(),
            lottery_win: LotteryWin {
                slot: Slot::new(3),
                entropy: Fr::default(),
            },
            uncle: UncleEntry {
                id: uncle.header().id(),
                slot: Slot::new(2),
            },
        };
        MissingUncleCase {
            tree: vec![b1.header().id(), holder.header().id()],
            uncle,
            entry,
        }
    }

    /// A proposal skipped as not rebuilt, then fetched as an uncle, is marked.
    #[tokio::test]
    async fn a_proposal_not_rebuilt_then_fetched_as_an_uncle_is_marked() {
        let MissingUncleCase { tree, uncle, entry } = missing_uncle_case();
        let uncle_id = uncle.header().id();
        let (chain, ingestion, _tasks) = with_fake_chain(
            &tree,
            Slot::genesis(),
            Vec::new(),
            vec![(uncle_id, uncle.clone())],
        );
        chain.state().missing.push(entry);
        let (senders, inputs) = channels();
        let _task: CancellableHandle<Infallible> =
            spawn("test/ingestion", ingestion.run(inputs)).into();

        senders
            .proposals
            .try_send(unrebuildable_proposal(&uncle))
            .unwrap();
        chain.until(|state| state.mempool_requests > 0).await;
        assert!(!chain.state().tree.contains(&uncle_id));
        senders.download_uncles.try_send(()).unwrap();

        chain.until(|state| state.marked.contains(&uncle_id)).await;
        assert_eq!(chain.state().marked, vec![uncle_id]);
    }

    /// After the initial block download, a block added with a missing uncle
    /// starts the download of that uncle.
    #[tokio::test]
    async fn a_block_added_after_ibd_starts_the_download_of_its_missing_uncle() {
        let MissingUncleCase { tree, uncle, entry } = missing_uncle_case();
        let uncle_id = uncle.header().id();
        let holder = child::<Tx>(tree[0], 3);
        let holder_id = holder.header().id();
        assert_eq!(holder_id, entry.block);
        let (chain, ingestion, _tasks) = with_fake_chain(
            &tree[..1],
            Slot::genesis(),
            Vec::new(),
            vec![(uncle_id, uncle)],
        );
        let (senders, inputs) = channels();
        let _task: CancellableHandle<Infallible> =
            spawn("test/ingestion", ingestion.run(inputs)).into();
        senders.download_uncles.try_send(()).unwrap();
        chain.until(|state| state.missing_uncles_queries > 0).await;

        chain.state().missing.push(entry);
        senders.proposals.try_send(holder.to_proposal()).unwrap();

        timeout(
            Duration::from_secs(5),
            chain.until(|state| state.tree.contains(&uncle_id)),
        )
        .await
        .expect("the added block starts the download of its uncle");
        assert!(chain.state().tree.contains(&holder_id));
    }

    /// A report of blocks added outside ingestion downloads their missing
    /// uncles.
    #[tokio::test]
    async fn a_report_of_blocks_added_elsewhere_downloads_their_missing_uncles() {
        let MissingUncleCase { tree, uncle, entry } = missing_uncle_case();
        let uncle_id = uncle.header().id();
        let (chain, ingestion, _tasks) =
            with_fake_chain(&tree, Slot::genesis(), Vec::new(), vec![(uncle_id, uncle)]);
        let (senders, inputs) = channels();
        let _task: CancellableHandle<Infallible> =
            spawn("test/ingestion", ingestion.run(inputs)).into();
        senders.download_uncles.try_send(()).unwrap();
        chain.until(|state| state.missing_uncles_queries > 0).await;

        chain.state().missing.push(entry);
        senders.download_uncles.try_send(()).unwrap();
        chain.until(|state| state.tree.contains(&uncle_id)).await;
    }

    /// An uncle fetched but never received as a proposal is not marked.
    #[tokio::test]
    async fn an_uncle_never_received_as_a_proposal_is_not_marked() {
        let MissingUncleCase { tree, uncle, entry } = missing_uncle_case();
        let uncle_id = uncle.header().id();
        let (chain, ingestion, _tasks) =
            with_fake_chain(&tree, Slot::genesis(), Vec::new(), vec![(uncle_id, uncle)]);
        chain.state().missing.push(entry);
        let (senders, inputs) = channels();
        let _task: CancellableHandle<Infallible> =
            spawn("test/ingestion", ingestion.run(inputs)).into();

        senders.download_uncles.try_send(()).unwrap();

        // The missing uncles are read again once the download ends, which is
        // after the uncle's broadcast would be recorded.
        chain
            .until(|state| state.tree.contains(&uncle_id) && state.missing_uncles_queries >= 2)
            .await;
        assert_eq!(chain.state().marked, Vec::<HeaderId>::new());
    }

    /// A request for an uncle targets the uncle, and names the parent of the
    /// block that holds its entry and the latest block an earlier response
    /// delivered.
    #[tokio::test]
    async fn an_uncle_request_names_the_parent_of_its_block_and_the_latest_download() {
        // g - b1(1) - holder(4, uncles=[uncle])
        //  \- a(2) - uncle(3), both missing
        let b1 = block::<Tx>(1);
        let holder = child::<Tx>(b1.header().id(), 4);
        let a = block::<Tx>(2);
        let uncle = child::<Tx>(a.header().id(), 3);
        let (a_id, uncle_id) = (a.header().id(), uncle.header().id());
        let network =
            NoopNetworkAdapter::new(vec![(a_id, a), (uncle_id, uncle)]).ending_after_a_block(1);
        let known_blocks = Arc::clone(&network.known_blocks);
        let targets = Arc::clone(&network.targets);
        let (chain, ingestion, _tasks) = with_fake_chain_and_uncle_network(
            &[b1.header().id(), holder.header().id()],
            Slot::genesis(),
            Vec::new(),
            network,
        );
        chain.state().missing.push(MissingUncle {
            block: holder.header().id(),
            block_parent: b1.header().id(),
            lottery_win: LotteryWin {
                slot: Slot::new(4),
                entropy: Fr::default(),
            },
            uncle: UncleEntry {
                id: uncle_id,
                slot: Slot::new(3),
            },
        });
        let (senders, inputs) = channels();
        let _task: CancellableHandle<Infallible> =
            spawn("test/ingestion", ingestion.run(inputs)).into();

        senders.download_uncles.try_send(()).unwrap();

        chain.until(|state| state.tree.contains(&uncle_id)).await;
        let named: Vec<HashSet<HeaderId>> = known_blocks
            .lock()
            .unwrap()
            .iter()
            .map(|blocks| blocks.iter().copied().collect())
            .collect();
        assert_eq!(
            named,
            [
                HashSet::from([b1.header().id()]),
                HashSet::from([b1.header().id(), a_id])
            ],
            "the first request names the parent of the holder, the next also the block delivered"
        );
        assert_eq!(
            *targets.lock().unwrap(),
            [uncle_id, uncle_id],
            "each request targets the uncle"
        );
    }

    /// Each request of an uncle download sends the `best_tip()` read when it
    /// is built: the request for the next batch sends the block the first
    /// batch made the best tip.
    #[tokio::test]
    async fn an_uncle_request_sends_the_best_tip_read_when_it_is_built() {
        // g - b1(1) - holder(4, uncles=[uncle])
        //  \- a(2) - uncle(3), both missing
        let b1 = block::<Tx>(1);
        let holder = child::<Tx>(b1.header().id(), 4);
        let a = block::<Tx>(2);
        let uncle = child::<Tx>(a.header().id(), 3);
        let (a_id, uncle_id) = (a.header().id(), uncle.header().id());
        let network =
            NoopNetworkAdapter::new(vec![(a_id, a), (uncle_id, uncle)]).ending_after_a_block(1);
        let local_tips = Arc::clone(&network.local_tips);
        let (chain, ingestion, _tasks) = with_fake_chain_and_uncle_network(
            &[b1.header().id(), holder.header().id()],
            Slot::genesis(),
            Vec::new(),
            network,
        );
        chain.state().missing.push(MissingUncle {
            block: holder.header().id(),
            block_parent: b1.header().id(),
            lottery_win: LotteryWin {
                slot: Slot::new(4),
                entropy: Fr::default(),
            },
            uncle: UncleEntry {
                id: uncle_id,
                slot: Slot::new(3),
            },
        });
        let (senders, inputs) = channels();
        let _task: CancellableHandle<Infallible> =
            spawn("test/ingestion", ingestion.run(inputs)).into();

        senders.download_uncles.try_send(()).unwrap();

        chain.until(|state| state.tree.contains(&uncle_id)).await;
        assert_eq!(*local_tips.lock().unwrap(), [genesis(), a_id]);
    }

    /// An uncle download that ends with its era, before a response and then
    /// within one, has not failed: it is requested again at once, and the
    /// uncle arrives without the wait before a repeated download. The time is
    /// paused, so that only that wait advances it past `UNCLE_FIRST_WAIT`.
    #[tokio::test(start_paused = true)]
    async fn an_uncle_download_that_ends_with_its_era_goes_on_at_once() {
        let MissingUncleCase { tree, uncle, entry } = missing_uncle_case();
        let uncle_id = uncle.header().id();
        let (chain, ingestion, _tasks) = with_fake_chain_and_uncle_network(
            &tree,
            Slot::genesis(),
            Vec::new(),
            NoopNetworkAdapter::new(vec![(uncle_id, uncle)]).ending_with_their_era(1, 1),
        );
        chain.state().missing.push(entry);
        let (senders, inputs) = channels();
        let _task: CancellableHandle<Infallible> =
            spawn("test/ingestion", ingestion.run(inputs)).into();
        let started = tokio::time::Instant::now();

        senders.download_uncles.try_send(()).unwrap();

        chain.until(|state| state.tree.contains(&uncle_id)).await;
        assert!(
            started.elapsed() < UNCLE_FIRST_WAIT,
            "the uncle came after {:?}",
            started.elapsed()
        );
    }

    /// An uncle download whose response ends without the uncle, and not with
    /// its era, has failed: the uncle is requested again only after the wait
    /// before a repeated download. The time is paused, so that only that wait
    /// advances it past `UNCLE_FIRST_WAIT`.
    #[tokio::test(start_paused = true)]
    async fn an_uncle_download_that_ends_without_the_uncle_waits_before_the_next_request() {
        let MissingUncleCase { tree, uncle, entry } = missing_uncle_case();
        let uncle_id = uncle.header().id();
        let (chain, ingestion, _tasks) = with_fake_chain_and_uncle_network(
            &tree,
            Slot::genesis(),
            Vec::new(),
            NoopNetworkAdapter::new(vec![(uncle_id, uncle)]).ending_without_a_block(1),
        );
        chain.state().missing.push(entry);
        let (senders, inputs) = channels();
        let _task: CancellableHandle<Infallible> =
            spawn("test/ingestion", ingestion.run(inputs)).into();
        let started = tokio::time::Instant::now();

        senders.download_uncles.try_send(()).unwrap();

        chain.until(|state| state.tree.contains(&uncle_id)).await;
        assert!(
            started.elapsed() >= UNCLE_FIRST_WAIT,
            "the uncle came after {:?}",
            started.elapsed()
        );
    }

    /// The chain service admits the slots from 5 on, as it does when the
    /// uncle window of its LIB starts there, and has no block between
    /// genesis and the LIB. A block at slot 6 on genesis, below the LIB, is
    /// applied both as a proposal and as a download.
    #[tokio::test]
    async fn a_block_inside_the_uncle_window_is_applied() {
        let proposed = block::<Tx>(6);
        let downloaded = block::<Tx>(7);
        let (chain, mut ingestion, _tasks) =
            with_fake_chain(&[], Slot::new(5), Vec::new(), Vec::new());

        let prepared = ingestion
            .prepare_proposal(proposed.clone().to_proposal())
            .await;
        assert!(matches!(prepared, Prepared::Proposal(_)));
        ingestion.apply_prepared(prepared).await;
        let prepared = ingestion.prepare_orphan(downloaded.clone()).await;
        assert!(matches!(prepared, Prepared::Orphan(_)));
        ingestion.apply_prepared(prepared).await;

        assert!(chain.state().tree.contains(&proposed.header().id()));
        assert!(chain.state().tree.contains(&downloaded.header().id()));
    }

    /// A block at slot 4, which rule 7 refuses whatever its parent, is
    /// dropped both as a proposal and as a download, and the orphan
    /// downloader doesn't fetch it again.
    #[tokio::test]
    async fn a_block_outside_the_uncle_window_is_dropped_and_not_fetched_again() {
        let old = block::<Tx>(4);
        let old_id = old.header().id();
        let (chain, mut ingestion, _tasks) =
            with_fake_chain(&[], Slot::new(5), Vec::new(), Vec::new());

        let prepared = ingestion.prepare_proposal(old.clone().to_proposal()).await;
        assert!(matches!(prepared, Prepared::OutsideUncleWindow(id) if id == old_id));
        ingestion.apply_prepared(prepared).await;
        let prepared = ingestion.prepare_orphan(old).await;
        assert!(matches!(prepared, Prepared::OutsideUncleWindow(id) if id == old_id));
        ingestion.apply_prepared(prepared).await;

        assert!(matches!(
            ingestion.orphan_downloader().enqueue_orphan(old_id, None),
            Err(OrphanEnqueueError::Rejected)
        ));
        assert_eq!(chain.state().verified, Vec::<HeaderId>::new());
        assert!(!chain.state().tree.contains(&old_id));
    }

    /// The last round reads the best tip and the LIB of chain-service, and
    /// whether it lacks an uncle.
    #[tokio::test]
    async fn the_last_round_reads_the_best_tip_the_lib_and_the_missing_uncles() {
        let Relay {
            inbound_relay: mut chain_inbound,
            outbound_relay: chain_relay,
            ..
        } = Relay::new(16);
        let Relay {
            outbound_relay: mempool_relay,
            ..
        } = Relay::new(16);
        let best_tip = HeaderId::from([7; 32]);
        let chain = FakeChain(Arc::new(Mutex::new(FakeChainState {
            tree: HashSet::from([genesis(), best_tip]),
            best_tip: Some(best_tip),
            missing: vec![MissingUncle {
                block: best_tip,
                block_parent: genesis(),
                lottery_win: LotteryWin {
                    slot: Slot::new(2),
                    entropy: Fr::default(),
                },
                uncle: UncleEntry {
                    id: HeaderId::from([8; 32]),
                    slot: Slot::new(1),
                },
            }],
            ..FakeChainState::default()
        })));
        let serving = chain.clone();
        let _chain_task: CancellableHandle<()> = spawn("test/chain", async move {
            while let Some(request) = chain_inbound.recv().await {
                answer(&mut serving.state(), request, Slot::genesis());
            }
        })
        .into();
        let round_chain = ChainNetworkRoundChain::<Chain> {
            cryptarchia: CryptarchiaServiceApi::new(chain_relay),
            mempool_adapter: MempoolAdapter::new(mempool_relay),
            uncle_downloads: UncleDownloadStart(mpsc::channel(1).0),
        };

        assert_eq!(
            round_chain.state().await.unwrap(),
            RoundChainState {
                best_tip,
                lib: genesis(),
                lacks_uncles: true,
            }
        );
    }
}
