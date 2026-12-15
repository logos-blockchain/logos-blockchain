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
    /// Runs the phase until IBD completes, or not at all if IBD has been
    /// already skipped during previous phases. Then ends the hold of Commit
    /// that a start under the Online rule sets.
    pub async fn process_initial_block_download(mut self) -> Service<ProlongedBootstrapPeriod, Tx> {
        info!(target: LOG_TARGET, "entering {:?} phase", self.phase);

        if self.phase.ibd_skipped {
            info!(target: LOG_TARGET, "IBD has been already skipped: finishing {:?} phase", self.phase);
        } else {
            self = self.run_event_loop().await;
        }
        self = self.release_commit().await;
        // The queued jobs go on after the release.
        self.prepare_next_job();
        self.with_phase(ProlongedBootstrapPeriod)
    }

    /// Runs until IBD completes and no job is underway. Takes the Bootstrap
    /// rule at a slot tick once the node has been offline for longer than
    /// `T_offline`, as Following does.
    async fn run_event_loop(mut self) -> Self {
        // A tick that came while a job was underway, whose check waits for
        // that job's end, as in Following.
        let mut check_after_commit = false;
        // The release of Commit changes the chain, which a job underway
        // would undo when it ends.
        let mut completed = false;
        loop {
            if completed && self.job_underway.is_none() {
                return self;
            }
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
                        completed = true;
                    }
                    ConsensusMsg::LastRoundDone => ignore_last_round_done(),
                },
                Some(outcome) = OptionFuture::from(self.job_underway.as_mut()) => {
                    self.commit_finished_job(outcome).await;
                    if core::mem::take(&mut check_after_commit) && self.offline_too_long() {
                        self = self.take_bootstrap_rule();
                    }
                    if !completed {
                        self.prepare_next_job();
                    }
                }
                Some(()) = self.pending_queries.next() => {}
                Some(tick) = self.slot_timer.next() => {
                    self.follow_clock(&tick);
                    if self.job_underway.is_some() {
                        check_after_commit = true;
                    } else if self.offline_too_long() {
                        self = self.take_bootstrap_rule();
                    }
                }
            }
        }
    }
}
