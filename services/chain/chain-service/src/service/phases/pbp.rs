use core::{
    fmt::{self, Debug},
    time::Duration,
};

use futures::{StreamExt as _, future::OptionFuture};
use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_core::{
    header::HeaderId,
    mantle::{
        ledger::verification_mode::StandardMode,
        traits::{PreverifiedMantleTransaction, SignedMantleTx, StorageSize},
        transactions::states::Preverified,
    },
};
use serde::{Serialize, de::DeserializeOwned};
use tracing::{debug, info};

use super::{Following, Phase, PhaseTag};
use crate::{
    ConsensusMsg, LOG_TARGET, LastRound,
    service::{
        Service, delete_stale_blocks_from_storage, go_online, ignore_last_round_done,
        reject_chain_sync_event,
    },
};

/// `ProlongedBootstrapPeriod` phase: Apply blocks until PBP is over.
/// A no-op if `Cryptarchia` was initialized as online.
pub struct ProlongedBootstrapPeriod;

impl Phase for ProlongedBootstrapPeriod {
    const TAG: PhaseTag = PhaseTag::ProlongedBootstrapPeriod;
}

impl Debug for ProlongedBootstrapPeriod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Self::TAG.fmt(f)
    }
}

impl<Tx> Service<ProlongedBootstrapPeriod, Tx>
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
    /// Runs the phase until PBP is over,
    /// and then switches `Cryptarchia` to online.
    /// A no-op if `Cryptarchia` was initialized as online.
    pub async fn process_prolonged_bootstrap_period(mut self) -> Service<Following, Tx> {
        info!(target: LOG_TARGET, "entering {:?} phase", self.phase);

        if !self.cryptarchia.is_bootstrapping() {
            info!(target: LOG_TARGET, "chain is already not in bootstrapping state: finishing {:?} phase", self.phase);
            return self.with_phase(Following);
        }

        // The block that the last round before the switch names to its peers.
        let recorded = self
            .cryptarchia
            .consensus
            .block_k_behind_tip()
            .unwrap_or_else(|| self.cryptarchia.consensus.lib());
        let period = self.period();
        self.run_event_loop(period, recorded).await;

        info!(target: LOG_TARGET, "Last round ended: switching chain to online");
        self.last_round.send_replace(None);
        self = self.switch_to_online().await;
        self.record_recovery_state();

        self.with_phase(Following)
    }

    /// The length of the period: none if the node skips it.
    fn period(&self) -> Duration {
        if self
            .bootstrap_entry
            .skips_prolonged_bootstrap_period(self.cryptarchia.consensus.era_schedule(), |config| {
                config
            })
        {
            info!(target: LOG_TARGET, entry = ?self.bootstrap_entry, "skipping the Prolonged Bootstrap Period");
            return Duration::ZERO;
        }
        self.prolonged_bootstrap_period
    }

    /// Runs until `period` has passed, the last round it then requests with
    /// `recorded` has ended, and no job is underway.
    async fn run_event_loop(&mut self, period: Duration, recorded: HeaderId) {
        let mut pbp_timer = Box::pin(tokio::time::sleep(period));
        let mut round_requested = false;
        let mut round_ended = false;
        loop {
            // Going online changes the chain, which a job underway would
            // undo when it ends.
            if round_ended && self.job_underway.is_none() {
                return;
            }
            tokio::select! {
                () = pbp_timer.as_mut(), if !round_requested => {
                    self.request_last_round(recorded);
                    round_requested = true;
                },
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
                        debug!(target: LOG_TARGET, "ignoring IbdCompleted: already in {:?} phase", self.phase);
                    }
                    ConsensusMsg::LastRoundDone if round_requested => round_ended = true,
                    ConsensusMsg::LastRoundDone => ignore_last_round_done(),
                },
                Some(outcome) = OptionFuture::from(self.job_underway.as_mut()) => {
                    self.finish_job(outcome).await;
                }
                Some(()) = self.pending_queries.next() => {}
                Some(tick) = self.slot_timer.next() => self.follow_clock(&tick),
            }
        }
    }

    /// Requests the last round before the switch to the Online rule, which
    /// names `recorded` to the peers.
    fn request_last_round(&self, recorded: HeaderId) {
        info!(target: LOG_TARGET, ?recorded, "Prolonged Bootstrap Period completed: running the last round");
        self.last_round.send_replace(Some(LastRound {
            recorded,
            offline_limit: self.offline_limit,
        }));
    }

    /// Switch `Cryptarchia` to online, notify subscribers,
    /// and prune the stale part of the chain from memory and storage.
    async fn switch_to_online(mut self) -> Self {
        let (cryptarchia, pruned_blocks, immutable_blocks_to_index) = go_online(
            self.cryptarchia,
            self.current_slot,
            &self.immutable_blocks_to_index,
            self.relays.storage(),
        )
        .await;
        self.cryptarchia = cryptarchia;
        self.immutable_blocks_to_index = immutable_blocks_to_index;
        info!(target: LOG_TARGET, "chain switched to online");

        self.chain_online_notifier.notify(true);

        self.storage_blocks_to_remove = delete_stale_blocks_from_storage(
            pruned_blocks.stale_blocks().copied(),
            &self.storage_blocks_to_remove,
            self.relays.storage(),
        )
        .await;

        self
    }
}
