//! Downloads missing uncles, as Downloading Uncles defines. A download hands
//! over its blocks one at a time, to be applied where every other block is.

use core::{fmt::Debug, pin::Pin, time::Duration};
use std::time::Instant;

use futures::{
    StreamExt as _,
    stream::{self, BoxStream},
};
use lb_chain_service::{
    LotteryWin, MissingUncle,
    api::{CryptarchiaServiceApi, CryptarchiaServiceData},
};
use lb_core::{
    block::Block,
    header::HeaderId,
    mantle::{
        ledger::verification_mode::StandardMode, traits::SignedMantleTx,
        transactions::states::Preverified,
    },
};
use lb_cryptarchia_sync::AdditionalBlocks;
use overwatch::DynError;
use tokio::time::{Sleep, sleep_until};
use tracing::{debug, error};

use crate::{
    network::{BoxedStream, NetworkAdapter, ended_with_its_era},
    sync::{
        LOG_TARGET,
        local_tips::LocalTips,
        uncle_schedule::{Entry, UncleSchedule},
    },
};

/// The downloads of missing uncles: at most one runs at a time, in the order
/// of an [`UncleSchedule`].
pub struct UncleDownloads<Tx> {
    schedule: UncleSchedule<LotteryWin>,
    active: Option<Active<Tx>>,
    wait: Option<Pin<Box<Sleep>>>,
}

/// The running download.
struct Active<Tx> {
    entry: MissingUncle,
    blocks: BoxStream<'static, Block<Tx>>,
}

/// What [`UncleDownloads::next_event`] waits for.
pub enum UncleEvent<Tx> {
    /// The next block of the running download, to apply. The outcome is
    /// reported with [`UncleDownloads::block_applied`] or
    /// [`UncleDownloads::block_failed`].
    Block(Block<Tx>),
    /// The running download ended before its uncle was applied.
    Ended(UncleDownloadOutcome),
    /// The earliest wait before a repeated download ended.
    WaitEnded,
}

/// How a download of a missing uncle ended.
pub struct UncleDownloadOutcome {
    pub entry: MissingUncle,
    /// Whether the uncle was applied.
    pub succeeded: bool,
}

impl<Tx> UncleDownloads<Tx>
where
    Tx: Send + 'static,
{
    /// `first_wait` is the wait before a failed download is repeated the
    /// first time: `T_round`.
    #[must_use]
    pub fn new(first_wait: Duration) -> Self {
        Self {
            schedule: UncleSchedule::new(first_wait),
            active: None,
            wait: None,
        }
    }

    /// Completes with the next block of the running download, when it ends,
    /// or when the earliest wait ends. Never completes if there is neither a
    /// download nor a wait.
    pub async fn next_event(&mut self) -> UncleEvent<Tx> {
        let Self { active, wait, .. } = self;
        tokio::select! {
            block = async { active.as_mut().expect("a download is running").blocks.next().await }, if active.is_some() => {
                block.map_or_else(
                    || UncleEvent::Ended(Self::end(active, false)),
                    UncleEvent::Block,
                )
            }
            () = async { wait.as_mut().expect("a wait is set").await }, if wait.is_some() => {
                *wait = None;
                UncleEvent::WaitEnded
            }
            else => core::future::pending().await,
        }
    }

    /// Records that `block`, the last block of the running download, is in
    /// the block tree. Returns the outcome if this ends the download: if
    /// `block` is the uncle.
    pub fn block_applied(&mut self, block: HeaderId) -> Option<UncleDownloadOutcome> {
        let active = self.active.as_ref()?;
        (block == active.entry.uncle.id).then(|| Self::end(&mut self.active, true))
    }

    /// Records that the last block of the running download failed to be
    /// applied. This ends the download.
    pub fn block_failed(&mut self) -> Option<UncleDownloadOutcome> {
        self.active
            .is_some()
            .then(|| Self::end(&mut self.active, false))
    }

    fn end(active: &mut Option<Active<Tx>>, succeeded: bool) -> UncleDownloadOutcome {
        let Active { entry, .. } = active.take().expect("a download is running");
        UncleDownloadOutcome { entry, succeeded }
    }

    /// Starts the download of the next missing uncle, unless one is running,
    /// and sets the wait until the earliest repetition.
    ///
    /// `failed` is an entry whose download just failed. `cap` is the longest
    /// wait: `f⁻¹` slots of the era in force.
    pub async fn schedule<Cryptarchia, NetAdapter, RuntimeServiceId>(
        &mut self,
        failed: Option<&MissingUncle>,
        cap: Duration,
        cryptarchia: &CryptarchiaServiceApi<Cryptarchia>,
        network: &NetAdapter,
    ) where
        Cryptarchia: CryptarchiaServiceData<Tx = Tx> + 'static,
        Tx: SignedMantleTx<Preverified, StandardMode> + Debug + Clone + Sync,
        NetAdapter:
            NetworkAdapter<RuntimeServiceId, Block = Block<Tx>> + Clone + Send + Sync + 'static,
        RuntimeServiceId: 'static,
    {
        let missing = match cryptarchia.missing_uncles().await {
            Ok(missing) => missing,
            Err(error) => {
                error!(target: LOG_TARGET, %error, "Failed to read the missing uncles");
                return;
            }
        };
        let entries = missing.entries.iter().map(entry).collect::<Vec<_>>();
        let now = Instant::now();
        if let Some(failed) = failed {
            self.schedule.failed(&entry(failed), &entries, now, cap);
        }
        if self.active.is_none()
            && let Some(index) = self.schedule.next(&entries, now)
        {
            let next = missing.entries[index].clone();
            debug!(target: LOG_TARGET, block = ?next.block, uncle = ?next.uncle.id, "downloading a missing uncle");
            self.active = Some(Active {
                blocks: uncle_blocks::<Cryptarchia, NetAdapter, RuntimeServiceId>(
                    next.clone(),
                    network.clone(),
                    cryptarchia.clone(),
                ),
                entry: next,
            });
        }
        self.wait = self
            .schedule
            .next_deadline(now)
            .map(|deadline| Box::pin(sleep_until(deadline.into())));
    }
}

const fn entry(missing: &MissingUncle) -> Entry<LotteryWin> {
    Entry {
        block: missing.block,
        win: missing.lottery_win,
        uncle: missing.uncle,
    }
}

/// A response to a request for blocks.
type BlocksResponse<Tx> = BoxedStream<Result<(HeaderId, Block<Tx>), DynError>>;

/// Where a download of an uncle is.
struct Download<Cryptarchia: CryptarchiaServiceData, NetAdapter> {
    entry: MissingUncle,
    /// The known blocks each request sends.
    local_tips: LocalTips,
    network: NetAdapter,
    cryptarchia: CryptarchiaServiceApi<Cryptarchia>,
    /// The response being read.
    blocks: Option<BlocksResponse<Cryptarchia::Tx>>,
    /// Whether the response being read returned a block.
    received: bool,
    latest_downloaded: Option<HeaderId>,
}

/// The blocks of a download of the uncle of `entry`, with the parent of its
/// block as a known block, so that a response starts after the fork point of
/// the uncle. Each request also sends the `best_tip()` and the LIB read when it
/// is built.
///
/// The blocks end before a block outside the window of the uncle, and when a
/// request returns no block or fails.
fn uncle_blocks<Cryptarchia, NetAdapter, RuntimeServiceId>(
    entry: MissingUncle,
    network: NetAdapter,
    cryptarchia: CryptarchiaServiceApi<Cryptarchia>,
) -> BoxStream<'static, Block<Cryptarchia::Tx>>
where
    Cryptarchia: CryptarchiaServiceData + 'static,
    Cryptarchia::Tx:
        SignedMantleTx<Preverified, StandardMode> + Debug + Clone + Send + Sync + 'static,
    NetAdapter:
        NetworkAdapter<RuntimeServiceId, Block = Block<Cryptarchia::Tx>> + Send + Sync + 'static,
    RuntimeServiceId: 'static,
{
    let download = Download {
        entry,
        local_tips: LocalTips::of(cryptarchia.clone()),
        network,
        cryptarchia,
        blocks: None,
        received: false,
        latest_downloaded: None,
    };
    stream::unfold(
        download,
        next_block::<Cryptarchia, NetAdapter, RuntimeServiceId>,
    )
    .boxed()
}

async fn next_block<Cryptarchia, NetAdapter, RuntimeServiceId>(
    mut download: Download<Cryptarchia, NetAdapter>,
) -> Option<(Block<Cryptarchia::Tx>, Download<Cryptarchia, NetAdapter>)>
where
    Cryptarchia: CryptarchiaServiceData,
    Cryptarchia::Tx: SignedMantleTx<Preverified, StandardMode> + Debug + Clone + Send,
    NetAdapter: NetworkAdapter<RuntimeServiceId, Block = Block<Cryptarchia::Tx>> + Send + Sync,
{
    let uncle = download.entry.uncle.id;
    loop {
        if download.blocks.is_none() {
            if has_block(&download.cryptarchia, uncle).await {
                return None;
            }
            let known_blocks = AdditionalBlocks::try_from_iter(
                core::iter::once(download.entry.block_parent).chain(download.latest_downloaded),
            )
            .expect("two known blocks are within the limit");
            let tips = match download.local_tips.read().await {
                Ok(tips) => tips,
                Err(error) => {
                    error!(target: LOG_TARGET, ?uncle, %error, "uncle download failed to read the local tips");
                    return None;
                }
            };
            match download
                .network
                .request_blocks_from_peers(uncle, tips.best_tip, tips.lib, known_blocks)
                .await
            {
                Ok(blocks) => {
                    download.blocks = Some(blocks);
                    download.received = false;
                }
                Err(error) => {
                    if !goes_on_after(uncle, &error, "request") {
                        return None;
                    }
                    continue;
                }
            }
        }
        let blocks = download.blocks.as_mut().expect("a response is being read");
        match blocks.next().await {
            Some(Ok((id, block))) => {
                download.received = true;
                download.latest_downloaded = Some(id);
                let header = block.header();
                if download_stops(
                    &download.entry,
                    id,
                    header.parent(),
                    header.slot(),
                    &download.cryptarchia,
                )
                .await
                {
                    return None;
                }
                return Some((block, download));
            }
            Some(Err(error)) => {
                if !goes_on_after(uncle, &error, "response") {
                    return None;
                }
                download.blocks = None;
            }
            None if download.received => download.blocks = None,
            None => return None,
        }
    }
}

/// Whether the download of `uncle` goes on after its `step`, a request or a
/// response, ended with `error`. It goes on, requested again at once under the
/// era in force, if the step ended with its era: that is not a failed
/// download.
fn goes_on_after(uncle: HeaderId, error: &DynError, step: &str) -> bool {
    if ended_with_its_era(error) {
        debug!(target: LOG_TARGET, ?uncle, "the uncle download {step} ended with its era; requesting again");
        true
    } else {
        debug!(target: LOG_TARGET, ?uncle, %error, "uncle download {step} failed");
        false
    }
}

/// Whether the download of `entry` stops before it adds `block`, which
/// extends `parent` at `slot`.
async fn download_stops<Cryptarchia>(
    entry: &MissingUncle,
    block: HeaderId,
    parent: HeaderId,
    slot: lb_cryptarchia_engine::Slot,
    cryptarchia: &CryptarchiaServiceApi<Cryptarchia>,
) -> bool
where
    Cryptarchia: CryptarchiaServiceData,
    Cryptarchia::Tx: SignedMantleTx<Preverified, StandardMode> + Debug + Clone + Send,
{
    match cryptarchia
        .uncle_download_stops(entry, block, parent, slot)
        .await
    {
        Ok(stops) => {
            if stops {
                debug!(target: LOG_TARGET, uncle = ?entry.uncle.id, ?block, "uncle download stops outside the window of the uncle");
            }
            stops
        }
        Err(error) => {
            error!(target: LOG_TARGET, uncle = ?entry.uncle.id, %error, "could not check an uncle download");
            true
        }
    }
}

async fn has_block<Cryptarchia>(
    cryptarchia: &CryptarchiaServiceApi<Cryptarchia>,
    id: HeaderId,
) -> bool
where
    Cryptarchia: CryptarchiaServiceData,
    Cryptarchia::Tx: SignedMantleTx<Preverified, StandardMode> + Debug + Clone + Send,
{
    matches!(cryptarchia.get_ledger_state(id).await, Ok(Some(_)))
}
