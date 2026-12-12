use core::fmt::{self, Debug};
use std::collections::HashSet;

use futures::{StreamExt as _, future::OptionFuture};
use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_core::mantle::{
    ledger::verification_mode::StandardMode,
    traits::{PreverifiedMantleTransaction, SignedMantleTx, StorageSize},
    transactions::states::Preverified,
};
use lb_cryptarchia_engine::State;
use lb_cryptarchia_sync::{ProviderResponse, TipResponse};
use lb_network_service::message::ChainSyncEvent;
use serde::{Serialize, de::DeserializeOwned};
use tracing::{debug, error, info, trace};

use super::{InitialBlockDownload, Phase, PhaseTag};
use crate::{
    ConsensusMsg, LOG_TARGET,
    bootstrap::state::BootstrapEntry,
    service::{Service, ignore_last_round_done},
};

/// `Following` phase: Follow the chain in real time, until the node has been
/// offline for longer than `T_offline`.
pub struct Following;

impl Phase for Following {
    const TAG: PhaseTag = PhaseTag::Following;
}

impl Debug for Following {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Self::TAG.fmt(f)
    }
}

impl<Tx> Service<Following, Tx>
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
    /// Runs the phase until the node has been offline for longer than
    /// `T_offline` at a slot tick, and then switches the chain to the
    /// Bootstrap rule and goes back to IBD.
    pub async fn process_following(mut self) -> Service<InitialBlockDownload, Tx> {
        info!(target: LOG_TARGET, "entering {:?} phase", self.phase);

        // A tick that came while a block was underway, whose check waits for
        // that block's commit: switching changes the chain, which the block
        // would undo on commit, as it replaces the chain with the copy it was
        // prepared on.
        let mut check_after_commit = false;
        loop {
            tokio::select! {
                Some(msg) = self.inbound_relay.next(), if self.takes_messages() => match msg {
                    ConsensusMsg::Query(query) => {
                        self.process_query(query);
                    }
                    ConsensusMsg::ApplyBlock { block, reply_channel } => {
                        self.apply_block(*block, reply_channel);
                    }
                    ConsensusMsg::ChainSync(event) => {
                        self.handle_chainsync_event(event);
                    }
                    ConsensusMsg::MarkBroadcast {
                        block,
                        reply_channel,
                    } => self.mark_broadcast(block, reply_channel),
                    ConsensusMsg::IbdCompleted => {
                        debug!(target: LOG_TARGET, "ignoring IbdCompleted: already in {:?} phase", self.phase);
                    }
                    ConsensusMsg::LastRoundDone => ignore_last_round_done(),
                },
                Some(outcome) = OptionFuture::from(self.job_underway.as_mut()) => {
                    self.commit_finished_job(outcome).await;
                    // Checked before the next queued job starts.
                    if core::mem::take(&mut check_after_commit) && self.offline_too_long() {
                        return self.switch_to_bootstrap();
                    }
                    self.prepare_next_job();
                }
                Some(()) = self.pending_queries.next() => {}
                Some(tick) = self.slot_timer.next() => {
                    self.follow_clock(&tick);
                    if self.job_underway.is_some() {
                        check_after_commit = true;
                    } else if self.offline_too_long() {
                        return self.switch_to_bootstrap();
                    }
                }
            }
        }
    }

    /// Switches the chain to the Bootstrap rule, tells the subscribers, which
    /// stops the leader, and stores the record.
    fn switch_to_bootstrap(mut self) -> Service<InitialBlockDownload, Tx> {
        // The node continues as a restart that loaded the Online rule, with
        // the tip and the clock of the switch. The operator's flag governs
        // only the start it was given for.
        self.bootstrap_entry = BootstrapEntry {
            loaded_rule: Some(State::Online),
            force_bootstrap: false,
            tip_slot: self.cryptarchia.tip_branch().slot(),
            clock: self.current_slot,
            switched_to_online_at: self.cryptarchia.switched_to_online_at,
        };
        self.cryptarchia = self.cryptarchia.bootstrap();
        info!(target: LOG_TARGET, slot = ?self.current_slot, "chain switched to bootstrapping");
        self.chain_online_notifier.notify(false);
        self.record_recovery_state();
        // The queued jobs go on, under the Bootstrap rule.
        self.prepare_next_job();
        self.with_phase(InitialBlockDownload::new(false))
    }

    /// Serve a chainsync request from a peer.
    ///
    /// Blocks are served by a future the service loop polls along with its
    /// other inputs, from the block tree as it is when the request comes. The
    /// protocol caps how many are served at once.
    fn handle_chainsync_event(&self, event: ChainSyncEvent) {
        match event {
            ChainSyncEvent::BlocksRequest {
                target_block,
                requester_tip,
                latest_immutable_block,
                additional_blocks,
                reply_sender,
            } => {
                let known_blocks = vec![requester_tip, latest_immutable_block]
                    .into_iter()
                    .chain(additional_blocks)
                    .collect::<HashSet<_>>();

                let blocks_provider = self.sync_blocks_provider.clone();
                let block_tree = self.cryptarchia.consensus.clone();
                self.pending_queries.push(Box::pin(async move {
                    blocks_provider
                        .reply_with_blocks(&block_tree, target_block, &known_blocks, reply_sender)
                        .await;
                }));
            }
            ChainSyncEvent::TipRequest { reply_sender } => {
                let tip = self.cryptarchia.tip_branch();
                let response = ProviderResponse::Available(TipResponse::Tip {
                    tip: tip.id(),
                    slot: tip.slot(),
                    height: tip.length(),
                });

                trace!(target: LOG_TARGET, ?response, "sending tip response");
                // The channel is the request's own, with room for its one
                // reply.
                if let Err(err) = reply_sender.try_send(response) {
                    error!(target: LOG_TARGET, %err, "failed to send tip header");
                }
            }
        }
    }
}
