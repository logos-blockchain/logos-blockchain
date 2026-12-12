use core::fmt::{self, Debug};

use futures::{StreamExt as _, future::OptionFuture};
use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_core::mantle::{
    ledger::verification_mode::StandardMode,
    traits::{PreverifiedMantleTransaction, SignedMantleTx, StorageSize},
    transactions::states::Preverified,
};
use serde::{Serialize, de::DeserializeOwned};
use tracing::info;

use super::{Phase, PhaseTag, ProlongedBootstrapPeriod};
use crate::{
    ConsensusMsg, LOG_TARGET,
    service::{Service, ignore_last_round_done, reject_chain_sync_event},
};

/// `InitialBlockDownload` phase: Apply blocks until IBD completes.
pub struct InitialBlockDownload {
    /// Whether IBD has been skipped during `AwaitingGenesisTime`,
    /// in which case the phase is a no-op.
    ibd_skipped: bool,
}

impl InitialBlockDownload {
    pub(crate) const fn new(ibd_skipped: bool) -> Self {
        Self { ibd_skipped }
    }
}

impl Phase for InitialBlockDownload {
    const TAG: PhaseTag = PhaseTag::InitialBlockDownload;
}

impl Debug for InitialBlockDownload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Self::TAG.fmt(f)
    }
}

impl<Tx> Service<InitialBlockDownload, Tx>
where
    Tx: PreverifiedMantleTransaction
        + SignedMantleTx<Preverified, StandardMode>
        + StorageSize
        + Debug
        + Clone
        + Eq
        + Serialize
        + DeserializeOwned
        + BinaryEncode
        + BinaryDecode<Context = u32>
        + Send
        + Sync
        + Unpin
        + 'static,
{
    /// Runs the phase until IBD completes.
    /// A no-op if IBD has been already skipped during previous phases.
    pub async fn process_initial_block_download(mut self) -> Service<ProlongedBootstrapPeriod, Tx> {
        info!(target: LOG_TARGET, "entering {:?} phase", self.phase);

        if self.phase.ibd_skipped {
            info!(target: LOG_TARGET, "IBD has been already skipped: finishing {:?} phase", self.phase);
            return self.with_phase(ProlongedBootstrapPeriod);
        }

        self.run_event_loop().await;
        self.with_phase(ProlongedBootstrapPeriod)
    }

    async fn run_event_loop(&mut self) {
        loop {
            tokio::select! {
                Some(msg) = self.inbound_relay.next(), if self.takes_messages() => match msg {
                    ConsensusMsg::Query(query) => {
                        self.process_query(query);
                    }
                    ConsensusMsg::ApplyBlock { block, reply_channel } => {
                        self.apply_block(*block, reply_channel);
                    }
                    ConsensusMsg::ChainSync(event) => reject_chain_sync_event(event).await,
                    ConsensusMsg::MarkBroadcast {
                        block,
                        reply_channel,
                    } => self.mark_broadcast(block, reply_channel),
                    ConsensusMsg::IbdCompleted => {
                        info!(target: LOG_TARGET, "IBD completed: finishing {:?} phase", self.phase);
                        return;
                    }
                    ConsensusMsg::LastRoundDone => ignore_last_round_done(),
                },
                Some(preparation) = OptionFuture::from(self.job_underway.as_mut()) => {
                    self.finish_job(preparation).await;
                }
                Some(()) = self.pending_queries.next() => {}
                Some(tick) = self.slot_timer.next() => self.follow_clock(&tick),
            }
        }
    }
}
