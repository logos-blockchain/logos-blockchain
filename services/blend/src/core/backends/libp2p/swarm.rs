use core::{num::NonZeroUsize, ops::Deref, pin::Pin};
use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use futures::{Stream, StreamExt as _, future::OptionFuture, stream::FuturesUnordered};
use lb_blend::{
    message::encap::{
        ProofsVerifier as ProofsVerifierTrait,
        validated::EncapsulatedMessageWithVerifiedPublicHeader,
    },
    network::core::{
        NetworkBehaviourEvent,
        with_core::{
            behaviour::{
                ConnectionUpgradeFailureReason, Event as CoreToCoreEvent,
                blacklist::BlacklistReason,
            },
            error::SendError,
        },
        with_edge::behaviour::Event as CoreToEdgeEvent,
    },
};
use lb_chain_service::Epoch;
use lb_libp2p::{DialError, DialErrorExt as _, DialOpts, SwarmEvent, system_dns_config};
use lb_log_targets::diagnostic::BLEND_REACHABILITY;
use libp2p::{
    Multiaddr, PeerId, Swarm, SwarmBuilder,
    identity::Keypair,
    swarm::{ConnectionId, dial_opts::PeerCondition},
};
use tokio::{
    sync::{broadcast, mpsc, oneshot},
    time::sleep,
};

use crate::{
    core::backends::{
        BackendEpochInfo,
        libp2p::{
            LOG_TARGET, Libp2pBlendBackendEraSettings, Libp2pBlendBackendSettings,
            behaviour::{BlendBehaviour, BlendBehaviourEvent, network_config},
        },
    },
    message::{CoreInfo, NetworkInfo},
    metrics,
};

/// Cooldown before re-dialing the entire membership after every eligible peer
/// has been tried and failed in a single cycle. Without it, a node that cannot
/// reach any peer — e.g. one locked out after an epoch transition because all
/// peers are already at their maximum peering degree — would re-dial the whole
/// (rejecting) membership at event-loop speed, wasting CPU and flooding logs.
const FULL_MEMBERSHIP_RETRY_DELAY: Duration = Duration::from_mins(1);

#[derive(Debug)]
pub enum BlendSwarmMessage<ProofsVerifier> {
    Publish {
        message: Box<EncapsulatedMessageWithVerifiedPublicHeader>,
        epoch: Epoch,
    },
    StartNewEpoch {
        new_epoch_info: BackendEpochInfo<PeerId, ProofsVerifier>,
        new_era_settings: Option<Box<Libp2pBlendBackendEraSettings>>,
    },
    CompleteEpochTransition,
    GetNetworkInfo {
        reply: oneshot::Sender<Option<NetworkInfo<PeerId>>>,
    },
}

pub struct DialAttempt {
    /// Address of peer being dialed.
    address: Multiaddr,
    /// The number of the attempt in flight, or of the next one while the peer
    /// backs off.
    attempt_number: NonZeroUsize,
}

/// Where dialing a core peer stands in the current epoch.
///
/// A peer has at most one, so it cannot be dialed twice at once, nor dialed
/// while it has been given up on.
pub enum PeerDialState {
    /// A dial is in flight on `connection_id`, until the connection fails or
    /// its Blend handshake settles.
    InFlight {
        attempt: DialAttempt,
        connection_id: ConnectionId,
    },
    /// The last attempt failed, and the next one waits out a backoff. Only its
    /// pending retry moves the peer on.
    BackingOff(DialAttempt),
    /// The peer ran out of dial attempts. It is dialed again once no other
    /// peer is left to try and the full-membership retry fires.
    Exhausted,
    /// The dial failed for a reason that retrying cannot fix. The peer is not
    /// dialed again this epoch.
    Unrecoverable,
}

impl PeerDialState {
    /// Whether the peer is being dialed, or waiting out a backoff between two
    /// attempts.
    #[must_use]
    pub const fn is_under_active_dialing(&self) -> bool {
        matches!(self, Self::InFlight { .. } | Self::BackingOff(_))
    }
}

#[cfg(test)]
impl DialAttempt {
    pub const fn address(&self) -> &Multiaddr {
        &self.address
    }

    pub const fn attempt_number(&self) -> NonZeroUsize {
        self.attempt_number
    }
}

type PendingRetries = FuturesUnordered<Pin<Box<dyn Future<Output = PeerId> + Send>>>;
type FullMembershipRetry = Option<Pin<Box<dyn Future<Output = ()> + Send>>>;

pub struct BlendSwarm<Rng, ProofsVerifier>
where
    ProofsVerifier: ProofsVerifierTrait + Clone + Send + Sync + 'static,
{
    swarm: Swarm<BlendBehaviour<ProofsVerifier>>,
    swarm_messages_receiver: mpsc::Receiver<BlendSwarmMessage<ProofsVerifier>>,
    incoming_message_sender:
        broadcast::Sender<(EncapsulatedMessageWithVerifiedPublicHeader, Epoch)>,
    current_epoch_info: BackendEpochInfo<PeerId, ProofsVerifier>,
    rng: Rng,
    max_dial_attempts_per_connection: NonZeroUsize,
    /// Where dialing each peer stands in this epoch. A peer without an entry
    /// is free to be dialed.
    peer_dials: HashMap<PeerId, PeerDialState>,
    pending_retries: PendingRetries,
    pending_full_membership_retry: FullMembershipRetry,
    minimum_network_size: NonZeroUsize,
    /// Periodic timer that re-runs peering-degree maintenance to keep the
    /// number of healthy peers at or above the minimum.
    peering_degree_check_clock: Pin<Box<dyn Stream<Item = ()> + Send>>,
}

pub struct SwarmParams<'settings, Rng, ProofsVerifier> {
    pub settings: &'settings Libp2pBlendBackendSettings,
    /// The settings of the era of the current epoch.
    pub era_settings: &'settings Libp2pBlendBackendEraSettings,
    pub keypair: Keypair,
    /// The QUIC receive window. The transport is built once, when the swarm
    /// starts, so the window is sized for the era that needs the largest (see
    /// [`connection_receive_window`]).
    pub receive_window_size: u32,
    pub current_epoch_info: BackendEpochInfo<PeerId, ProofsVerifier>,
    pub rng: Rng,
    pub swarm_message_receiver: mpsc::Receiver<BlendSwarmMessage<ProofsVerifier>>,
    pub incoming_message_sender:
        broadcast::Sender<(EncapsulatedMessageWithVerifiedPublicHeader, Epoch)>,
    pub minimum_network_size: NonZeroUsize,
}

#[derive(Clone, Copy)]
enum LogLevel {
    Debug,
    Trace,
}

impl<Rng, ProofsVerifier> BlendSwarm<Rng, ProofsVerifier>
where
    Rng: rand::Rng,
    ProofsVerifier: ProofsVerifierTrait + Clone + Send + Sync + 'static,
{
    pub(super) fn new(
        SwarmParams {
            settings,
            era_settings,
            keypair,
            receive_window_size: receive_window,
            current_epoch_info,
            rng,
            swarm_message_receiver: swarm_messages_receiver,
            incoming_message_sender,
            minimum_network_size,
        }: SwarmParams<'_, Rng, ProofsVerifier>,
    ) -> Self {
        let listening_address = settings.listening_address.clone();
        let local_peer_id = keypair.public().to_peer_id();
        // The read share only pushes back on a neighbour if the transport stops
        // accepting what it is not being read. libp2p-quic's default receive
        // window is 10 MB per stream, which at Blend's frame size is some five
        // hundred unread messages — twenty-five rounds of share — so a node
        // would go on absorbing at full rate long after it stopped reading. The
        // window is instead sized to a few rounds of one connection's
        // share: enough that a neighbour sending at the rate the
        // protocol expects never stalls, and that the `η` rounds it may
        // hold a message for are not spent waiting on flow control.
        let (dns_config, dns_options) = system_dns_config();
        let mut swarm = SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_quic_config(|mut quic| {
                quic.max_stream_data = receive_window;
                // A Blend connection carries one substream in each direction,
                // and only the inbound one is read under a share.
                quic.max_connection_data = receive_window.saturating_mul(2);
                quic
            })
            .with_dns_config(dns_config, dns_options)
            .with_behaviour(|_| {
                BlendBehaviour::new(
                    era_settings,
                    local_peer_id,
                    (
                        current_epoch_info.membership.clone(),
                        current_epoch_info.epoch,
                    ),
                    current_epoch_info.proofs_verifier.clone(),
                )
            })
            .expect("Blend Behaviour should be built")
            .with_swarm_config(|cfg| {
                // The idle timeout starts ticking once there are no active
                // streams on a connection. We want the
                // connection to be closed as soon as
                // all streams are dropped.
                cfg.with_idle_connection_timeout(Duration::ZERO)
            })
            .build();

        tracing::info!(target: LOG_TARGET, "Blend core swarm started with local peer id: {:?} and listening address: {listening_address:?}", swarm.local_peer_id());

        swarm.listen_on(listening_address).unwrap_or_else(|e| {
            panic!("Failed to listen on Blend network: {e:?}");
        });

        let mut self_instance = Self {
            swarm,
            swarm_messages_receiver,
            incoming_message_sender,
            current_epoch_info,
            rng,
            max_dial_attempts_per_connection: settings.max_dial_attempts_per_peer,
            peer_dials: HashMap::with_capacity(era_settings.target_peering_degree.get()),
            pending_retries: FuturesUnordered::new(),
            pending_full_membership_retry: None,
            minimum_network_size,
            peering_degree_check_clock: settings.peering_degree_check_clock(),
        };

        self_instance.check_and_dial_new_peers();

        self_instance
    }

    /// Dial random peers from the membership list,
    /// excluding the peers with a negotiated connection in the ongoing epoch,
    /// the peers with a dial entry (being dialed, or given up on), the peers
    /// the behaviour refuses (blacklisted, or closed for not being live less
    /// than `W` rounds ago), and any extra peers specified in `except`.
    fn dial_random_peers_except(&mut self, amount: usize, except: &HashSet<PeerId>) {
        // Nothing to do when the peering degree is already satisfied.
        if amount == 0 {
            return;
        }

        let negotiated_peers = self.behaviour().blend.with_core().negotiated_peers().keys();

        // We need to clone else we would not be able to call `self.dial` below,
        // which requires access to `&mut self`.
        let current_membership = self.current_epoch_info.membership.clone();

        let exclude_peers: HashSet<PeerId> = negotiated_peers
            // A refused peer would only have its connection refused, at this dial
            // and at every one after until its refusal is over.
            .chain(self.swarm.behaviour().blend.with_core().refused_peers())
            // A peer part way through a handshake already holds a degree slot,
            // so dialing it would take a second one until the two connections
            // are resolved against each other.
            .chain(
                self.swarm
                    .behaviour()
                    .blend
                    .with_core()
                    .peers_with_handshake_in_progress(),
            )
            .chain(self.peer_dials.keys())
            .chain(except.iter())
            .copied()
            .collect();

        tracing::trace!(target: LOG_TARGET, amount, ?except, ?exclude_peers, "Dialing random peers");

        let mut peers_to_dial = current_membership
            .filter_and_choose_remote_nodes(&mut self.rng, amount, &exclude_peers)
            .map(|peer| (peer.id, peer.address.clone()))
            .peekable();

        let no_more_peers_to_dial = peers_to_dial.peek().is_none();

        // When no membership peer is eligible to be dialed but we still have
        // peers we gave up on earlier in this dial cycle (the exhausted
        // ones, or `except`), we want to clear that memory and retry
        // the whole membership from scratch. Rather than doing so
        // immediately — which spins at event-loop speed when every peer
        // keeps rejecting us (e.g. a node locked out after an epoch
        // transition because all peers are already at their
        // maximum peering degree) — we schedule a single delayed retry. When
        // there are none, there is genuinely nobody left to dial
        // (everyone is already negotiated, in-flight, or blocked), so
        // we stop. Peers abandoned as unrecoverable count as "tried
        // this cycle" too: without them a membership made entirely of
        // undialable peers would look like "nobody left to dial" and
        // stop silently.
        let gave_up_on_peers = !except.is_empty()
            || self
                .peer_dials
                .values()
                .any(|peer| !peer.is_under_active_dialing());
        if no_more_peers_to_dial && gave_up_on_peers {
            self.schedule_full_membership_retry();
            return;
        }

        for (peer_id, peer_address) in peers_to_dial {
            self.dial(peer_id, peer_address);
        }
    }

    /// Schedule a delayed re-dial of the entire membership, used when every
    /// eligible peer has already been tried and failed in the current cycle.
    /// Only one retry is kept pending at a time; when it fires, the peering
    /// degree is re-checked and dialing starts over from scratch (with the
    /// exhausted peers eligible again).
    fn schedule_full_membership_retry(&mut self) {
        if self.pending_full_membership_retry.is_some() {
            // A retry is already pending; don't stack another.
            return;
        }
        tracing::debug!(
            target: LOG_TARGET,
            "All eligible peers have been tried this cycle. Scheduling a retry from scratch in {} seconds.",
            FULL_MEMBERSHIP_RETRY_DELAY.as_secs()
        );
        self.pending_full_membership_retry = Some(Box::pin(async {
            sleep(FULL_MEMBERSHIP_RETRY_DELAY).await;
        }));
    }

    /// Drop a peer that can never be dialed successfully and immediately look
    /// for a replacement, instead of retrying it with exponential backoff.
    ///
    /// The peer stays excluded for the rest of the epoch, until a new epoch
    /// rebuilds the membership.
    fn abandon_peer(&mut self, peer_id: PeerId, error: &DialError) {
        self.peer_dials
            .insert(peer_id, PeerDialState::Unrecoverable);
        tracing::debug!(
            target: LOG_TARGET,
            "Unrecoverable dial failure for peer {peer_id:?}: {error}. Not retrying; excluding it for this epoch and dialing another peer."
        );
        self.check_and_dial_new_peers();
    }

    fn check_and_dial_new_peers(&mut self) {
        self.check_and_dial_new_peers_except(&HashSet::new());
    }

    /// It tries to dial the specified peer, unless the peer has a dial entry
    /// already: a peer is dialed at most once at a time, and not at all once it
    /// has been given up on.
    fn dial(&mut self, peer_id: PeerId, address: Multiaddr) {
        if self.peer_dials.contains_key(&peer_id) {
            tracing::trace!(target: LOG_TARGET, "Not dialing peer {peer_id:?}, which has a dial entry already.");
            return;
        }
        tracing::trace!(target: LOG_TARGET, "Dialing peer {peer_id:?} at address {address:?}.");
        self.start_dial_attempt(
            peer_id,
            DialAttempt {
                address,
                attempt_number: 1.try_into().unwrap(),
            },
        );
    }

    /// Dial `peer_id` for `attempt`, which is then in flight until its
    /// connection fails or its handshake settles.
    fn start_dial_attempt(&mut self, peer_id: PeerId, attempt: DialAttempt) {
        let dial_opts = DialOpts::peer_id(peer_id)
            .addresses(vec![attempt.address.clone()])
            // We use `Always` since we want to be able to dial a peer even if we already have
            // an established connection with it that belongs to the previous epoch.
            .condition(PeerCondition::Always)
            .build();
        let connection_id = dial_opts.connection_id();
        if let Err(e) = self.swarm.dial(dial_opts) {
            tracing::error!(target: LOG_TARGET, "Failed to dial peer {peer_id:?}: {e:?}");
            // `Swarm::dial` rejects some dials synchronously (our own id, no
            // address, a behaviour refusing it). They carry the same
            // recoverable/unrecoverable distinction as an asynchronous
            // `OutgoingConnectionError` and must be classified identically.
            self.handle_dial_error(peer_id, attempt, &e);
            return;
        }
        self.peer_dials.insert(
            peer_id,
            PeerDialState::InFlight {
                attempt,
                connection_id,
            },
        );
    }

    /// Handle the failure of a dial attempt, which has been taken out of the
    /// map of dials.
    fn handle_dial_error(&mut self, peer_id: PeerId, attempt: DialAttempt, error: &DialError) {
        // A permanent failure is not worth a backoff ladder: drop the
        // peer for this epoch and spend the dial budget on another one.
        if error.is_recoverable() {
            self.retry_or_give_up(peer_id, attempt);
        } else {
            self.abandon_peer(peer_id, error);
        }
    }

    /// Retry a dial attempt that failed for a reason worth retrying, after an
    /// exponential backoff, or give up on the peer and dial another one
    /// instead.
    ///
    /// While it backs off, the peer keeps its entry in the map of dials, so
    /// that no other dial picks it in the meantime, and a delayed future is
    /// pushed into `pending_retries`. When the future fires, `execute_retry`
    /// will re-check the peering degree before actually dialing. A peer that
    /// has reached the maximum attempts is set aside as exhausted instead, and
    /// a refused one is dropped.
    fn retry_or_give_up(&mut self, peer_id: PeerId, attempt: DialAttempt) {
        // Blacklisting a peer closes the connection this node was still shaking
        // hands on, and a connection with a refused peer is refused once
        // established, both of which surface here as a dial failure. Do not
        // retry with that peer anymore.
        if self.is_peer_refused(&peer_id) {
            tracing::debug!(target: LOG_TARGET, "Not retrying refused peer {peer_id:?}. Dialing another peer instead.");
            self.check_and_dial_new_peers();
            return;
        }
        let new_attempt_number = attempt.attempt_number.checked_add(1).unwrap();
        if new_attempt_number > self.max_dial_attempts_per_connection {
            tracing::debug!(target: LOG_TARGET, "Maximum attempts ({}) reached for peer {peer_id:?}. Re-dialing stopped.", self.max_dial_attempts_per_connection);
            self.peer_dials.insert(peer_id, PeerDialState::Exhausted);
            self.check_and_dial_new_peers();
            return;
        }
        let delay = {
            // `2^(n - 1)` seconds before attempt `n`, the delay doubling with
            // each retry. A delay of 2^63 seconds already means no
            // retry, so it grows no further and the shift never
            // overflows.
            let doublings = new_attempt_number
                .get()
                .strict_sub(1)
                .min((u64::BITS as usize).strict_sub(1));
            Duration::from_secs(1 << doublings)
        };
        tracing::debug!(
            target: LOG_TARGET,
            "Scheduling retry {new_attempt_number} for peer {peer_id:?} in {} seconds.",
            delay.as_secs()
        );
        self.peer_dials.insert(
            peer_id,
            PeerDialState::BackingOff(DialAttempt {
                attempt_number: new_attempt_number,
                ..attempt
            }),
        );
        self.pending_retries.push(Box::pin(async move {
            sleep(delay).await;
            peer_id
        }));
    }

    #[cfg(test)]
    pub fn dial_peer_at_addr(&mut self, peer_id: PeerId, address: Multiaddr) {
        self.dial(peer_id, address);
    }

    /// Called when a pending retry fires. Re-checks peering degree before
    /// actually dialing, so we don't waste a slot on a peer we no longer need.
    #[expect(
        clippy::cognitive_complexity,
        reason = "TODO: Address in a dedicated refactor"
    )]
    fn execute_retry(&mut self, peer_id: PeerId) {
        // Only a peer backing off has a retry pending, and only the retry moves
        // it on.
        let Some(PeerDialState::BackingOff(attempt)) = self.peer_dials.remove(&peer_id) else {
            return;
        };
        let core = self.swarm.behaviour().blend.with_core();
        // The peer may have connected to this node, or started to, while this
        // retry was sleeping.
        if core.negotiated_peers().contains_key(&peer_id)
            || core
                .peers_with_handshake_in_progress()
                .any(|pending| *pending == peer_id)
        {
            tracing::debug!(
                target: LOG_TARGET,
                "Dropping retry for peer {peer_id:?}: it has connected to this node since the retry was scheduled."
            );
            return;
        }
        // The peer may have been refused while this retry was sleeping.
        if self.is_peer_refused(&peer_id) {
            tracing::debug!(
                target: LOG_TARGET,
                "Dropping retry for peer {peer_id:?}: it has been refused since the retry was scheduled. Dialing another peer instead."
            );
            self.check_and_dial_new_peers();
            return;
        }
        // The other dials may have made up the shortfall in the meantime.
        if self.connections_to_dial() == 0 {
            tracing::debug!(
                target: LOG_TARGET,
                "Skipping retry for peer {peer_id:?}: no further connection is needed, counting the other dials under way."
            );
            return;
        }
        tracing::debug!(
            target: LOG_TARGET,
            "Executing backoff retry for peer {peer_id:?} (attempt {}).",
            attempt.attempt_number
        );
        self.start_dial_attempt(peer_id, attempt);
    }

    /// Dial new peers, if necessary, to maintain the peering degree.
    /// We aim to have at least the peering degree number of "healthy" peers.
    fn check_and_dial_new_peers_except(&mut self, except: &HashSet<PeerId>) {
        tracing::trace!(target: LOG_TARGET, ?except, "Checking if we need to dial new peers");

        let membership_size = self.current_epoch_info.membership.size();
        if membership_size < self.minimum_network_size.get() {
            tracing::warn!(target: LOG_TARGET, "Not dialing any peers because set of core nodes is smaller than the minimum network size. {membership_size} < {}", self.minimum_network_size.get());
            return;
        }
        let connections_to_establish = self.connections_to_dial();
        self.dial_random_peers_except(connections_to_establish, except);
    }

    fn handle_disconnected_peer(&mut self, peer_id: PeerId) {
        tracing::trace!(target: LOG_TARGET, "Peer {peer_id} disconnected.");
        self.check_and_dial_new_peers_except(&HashSet::from([peer_id]));
    }

    // Report metrics and log. Re-connections are handled once the blacklisted
    // peer is actually disconnected.
    fn handle_blacklisted_peer(&self, peer_id: PeerId, reason: BlacklistReason) {
        tracing::debug!(target: LOG_TARGET, "Blacklisted peer {peer_id:?} for reason {reason:?}.");
        metrics::core_peer_blacklisted(reason);
        self.report_blacklist_size();
    }

    fn report_blacklist_size(&self) {
        metrics::core_blacklist_size(
            self.swarm
                .behaviour()
                .blend
                .with_core()
                .blacklisted_peers()
                .count(),
        );
    }

    fn collect_network_info(&self) -> NetworkInfo<PeerId> {
        let core_behaviour = self.swarm.behaviour().blend.with_core();
        let current_epoch_peers = core_behaviour
            .negotiated_peers()
            .keys()
            .map(|peer_id| (*peer_id, !core_behaviour.is_peer_unhealthy(peer_id)))
            .collect();
        let old_epoch_peers = core_behaviour
            .old_epoch_peer_ids()
            .map(|peers| peers.copied().collect());
        let core_info = CoreInfo {
            current_epoch_peers,
            old_epoch_peers,
        };
        NetworkInfo {
            node_id: *self.swarm.local_peer_id(),
            core_info: Some(core_info),
        }
    }

    fn handle_blend_core_behaviour_event(&mut self, blend_event: CoreToCoreEvent) {
        match blend_event {
            lb_blend::network::core::with_core::behaviour::Event::Message { message, sender, epoch } => {
                // Forward message received from node to all other core nodes.
                self.forward_received_core_message(&message, sender, epoch);
                // Bubble up to service for decapsulation and delaying.
                self.report_message_to_service(*message, epoch, metrics::InboundMessageType::Core);
            }
            lb_blend::network::core::with_core::behaviour::Event::PeerDisconnected(peer_id) => {
                self.handle_disconnected_peer(peer_id);
            }
            lb_blend::network::core::with_core::behaviour::Event::PeerBlacklisted { peer, reason } => {
                self.handle_blacklisted_peer(peer, reason);
            }
            lb_blend::network::core::with_core::behaviour::Event::OutboundConnectionUpgradeFailed { peer, reason } => {
                match reason {
                    reason @ (ConnectionUpgradeFailureReason::ConnectionFailure
                    | ConnectionUpgradeFailureReason::HandshakeTimedOut) => {
                        Self::log_blend_peer_negotiation_failure(
                            self.current_epoch_info.epoch,
                            peer,
                            &reason,
                            "Outbound Blend peer connection failed",
                            LogLevel::Debug,
                        );
                        // If this is the dial in flight to the peer, we retry it, or, once we run out of dial attempts, try to connect to another random peer that we are not yet connected to.
                        if let Some(attempt) = self.take_in_flight_dial(peer, None) {
                            self.retry_or_give_up(peer, attempt);
                        }
                    }
                    upgrade_error @ (ConnectionUpgradeFailureReason::DuplicateConnection | ConnectionUpgradeFailureReason::MaximumPeeringDegreeReached | ConnectionUpgradeFailureReason::ReverseDirectionPreferred | ConnectionUpgradeFailureReason::Refused) => {
                        Self::log_blend_peer_negotiation_failure(
                            self.current_epoch_info.epoch,
                            peer,
                            &upgrade_error,
                            "Outbound connection upgrade failed; trying with a different peer if necessary",
                            LogLevel::Trace,
                        );
                        if self.take_in_flight_dial(peer, None).is_some() {
                            self.check_and_dial_new_peers_except(&HashSet::from([peer]));
                        }
                    }
                }
            }
            lb_blend::network::core::with_core::behaviour::Event::OutboundConnectionUpgradeSucceeded(peer_id) => {
                // The connection is kept whether or not this node tracks a dial in flight to the peer.
                if self.take_in_flight_dial(peer_id, None).is_none() {
                    tracing::trace!(target: LOG_TARGET, "Outbound connection upgrade succeeded for peer {peer_id:?}, which has no dial in flight. Keeping the connection.");
                }
            }
            lb_blend::network::core::with_core::behaviour::Event::InboundConnectionUpgradeFailed { peer, reason } => {
                Self::log_blend_peer_negotiation_failure(
                    self.current_epoch_info.epoch,
                    peer,
                    &reason,
                    "Inbound Blend peer connection upgrade failed",
                    LogLevel::Trace,
                );
            }
            lb_blend::network::core::with_core::behaviour::Event::InboundConnectionUpgradeSucceeded(peer_id) => {
                tracing::trace!(target: LOG_TARGET, "Inbound connection upgrade succeeded for {peer_id:?}");
            }
        }
    }

    #[expect(
        clippy::cognitive_complexity,
        reason = "TODO: address this in a dedicated refactor"
    )]
    fn handle_event(&mut self, event: SwarmEvent<BlendBehaviourEvent<ProofsVerifier>>) {
        match event {
            SwarmEvent::ConnectionEstablished { peer_id, .. }
            | SwarmEvent::ConnectionClosed { peer_id, .. } => {
                // Blacklist entries expire silently, so the size is re-reported
                // whenever a connection comes or goes.
                self.report_blacklist_size();
                let negotiated_count = self
                    .swarm
                    .behaviour()
                    .blend
                    .with_core()
                    .num_negotiated_peers();
                let connected_count = self.swarm.connected_peers().count();
                tracing::trace!(target: LOG_TARGET, "New connection or disconnection with peer {peer_id:?}. Number of core peers currently negotiated: {negotiated_count}. Number of peers currently connected: {connected_count}.");
                metrics::core_peers_negotiated(negotiated_count);
            }
            SwarmEvent::Behaviour(BlendBehaviourEvent::Blend(NetworkBehaviourEvent::WithCore(
                e,
            ))) => {
                self.handle_blend_core_behaviour_event(e);
            }
            SwarmEvent::Behaviour(BlendBehaviourEvent::Blend(NetworkBehaviourEvent::WithEdge(
                e,
            ))) => {
                self.handle_blend_edge_behaviour_event(e);
            }
            // In case we fail to dial a peer, we retry. If the maximum number of trials is reached,
            // we re-evaluate the healthy connections and open a new one if needed, ignoring the
            // peer that we just failed to dial.
            SwarmEvent::OutgoingConnectionError {
                peer_id,
                connection_id,
                error,
            } => {
                tracing::warn!(
                    target: LOG_TARGET,
                    "Dialing error for peer: {peer_id:?} on connection: {connection_id:?}. Error: {error:?}"
                );
                // We don't retry if `peer_id` is `None` or if we've achieved
                // the maximum number of retries for this peer.
                let Some(peer_id) = peer_id else {
                    self.check_and_dial_new_peers();
                    return;
                };

                // Only the dial on this very connection failed: an error about
                // another one is stale, e.g. from a dial of the previous epoch
                // failing after this one dialed the peer again.
                let Some(current_epoch_attempt) =
                    self.take_in_flight_dial(peer_id, Some(connection_id))
                else {
                    tracing::debug!(target: LOG_TARGET, "Received a dial error for peer {peer_id:?} on connection {connection_id:?}, which is not the dial in flight to it. No retry will be performed.");
                    return;
                };
                self.handle_dial_error(peer_id, current_epoch_attempt, &error);
            }
            _ => {
                tracing::trace!(target: LOG_TARGET, "Received event from blend network that will be ignored: {event:?}.");
            }
        }
    }

    fn handle_swarm_message(&mut self, msg: BlendSwarmMessage<ProofsVerifier>) {
        match msg {
            BlendSwarmMessage::Publish { message, epoch } => {
                self.handle_publish_swarm_message(&message, epoch);
            }
            BlendSwarmMessage::StartNewEpoch {
                new_epoch_info,
                new_era_settings,
            } => {
                self.current_epoch_info = new_epoch_info;
                if let Some(new_era_settings) = &new_era_settings {
                    self.minimum_network_size = new_era_settings.minimum_network_size;
                }
                let new_era = new_era_settings.map(|new_era| {
                    (
                        network_config(&new_era),
                        new_era.protocol_name.clone().into_inner(),
                    )
                });
                self.swarm.behaviour_mut().blend.start_new_epoch(
                    (
                        self.current_epoch_info.membership.clone(),
                        self.current_epoch_info.epoch,
                    ),
                    self.current_epoch_info.proofs_verifier.clone(),
                    new_era
                        .as_ref()
                        .map(|(config, protocol_name)| (config, protocol_name.clone())),
                );
                self.peer_dials.clear();
                self.pending_retries.clear();
                self.pending_full_membership_retry = None;
                self.check_and_dial_new_peers();
            }
            BlendSwarmMessage::CompleteEpochTransition => {
                self.swarm.behaviour_mut().blend.finish_epoch_transition();
            }
            BlendSwarmMessage::GetNetworkInfo { reply } => {
                let info = self.collect_network_info();
                drop(reply.send(Some(info)));
            }
        }
    }

    pub(crate) async fn run(mut self) -> ! {
        loop {
            self.poll_next_internal().await;
        }
    }

    async fn poll_next_internal(&mut self) {
        self.poll_next_and_match(|_| false).await;
    }

    async fn poll_next_and_match<Predicate>(
        &mut self,
        swarm_event_match_predicate: Predicate,
    ) -> bool
    where
        Predicate: Fn(&SwarmEvent<BlendBehaviourEvent<ProofsVerifier>>) -> bool,
    {
        tokio::select! {
            Some(msg) = self.swarm_messages_receiver.recv() => {
                self.handle_swarm_message(msg);
                false
            }
            Some(event) = self.swarm.next() => {
                let predicate_matched = swarm_event_match_predicate(&event);
                self.handle_event(event);
                predicate_matched
            }
            Some(peer_id) = self.pending_retries.next() => {
                self.execute_retry(peer_id);
                false
            }
            Some(()) = self.peering_degree_check_clock.next() => {
                tracing::trace!(target: LOG_TARGET, "Periodic peering-degree maintenance: re-checking healthy peer count.");
                self.check_and_dial_new_peers();
                false
            }
            Some(()) = OptionFuture::from(self.pending_full_membership_retry.as_mut()) => {
                self.pending_full_membership_retry = None;
                tracing::debug!(target: LOG_TARGET, "Cooldown elapsed: retrying to dial the full membership from scratch.");
                self.peer_dials.retain(|_, dial| !matches!(dial, PeerDialState::Exhausted));
                self.check_and_dial_new_peers();
                false
            }
        }
    }

    #[cfg(test)]
    pub async fn poll_next(&mut self) {
        self.poll_next_internal().await;
    }

    #[cfg(test)]
    pub async fn poll_next_until<Predicate>(&mut self, swarm_event_match_predicate: Predicate)
    where
        Predicate: Fn(&SwarmEvent<BlendBehaviourEvent<ProofsVerifier>>) -> bool + Copy,
    {
        loop {
            if self.poll_next_and_match(swarm_event_match_predicate).await {
                break;
            }
        }
    }

    #[cfg(test)]
    #[expect(clippy::too_many_arguments, reason = "necessary for testing")]
    pub fn new_test<BehaviourConstructor, PeeringDegreeCheckClock>(
        identity: &Keypair,
        behaviour_constructor: BehaviourConstructor,
        swarm_messages_receiver: mpsc::Receiver<BlendSwarmMessage<ProofsVerifier>>,
        incoming_message_sender: broadcast::Sender<(
            EncapsulatedMessageWithVerifiedPublicHeader,
            Epoch,
        )>,
        current_epoch_info: BackendEpochInfo<PeerId, ProofsVerifier>,
        rng: Rng,
        max_dial_attempts_per_connection: NonZeroUsize,
        minimum_network_size: NonZeroUsize,
        peering_degree_check_clock: PeeringDegreeCheckClock,
    ) -> Self
    where
        BehaviourConstructor: FnOnce(
            PeerId,
            lb_blend::scheduling::membership::Membership<PeerId>,
        ) -> BlendBehaviour<ProofsVerifier>,
        PeeringDegreeCheckClock: Stream<Item = ()> + Send + 'static,
    {
        use crate::test_utils::memory_test_swarm;

        let membership = current_epoch_info.membership.clone();
        Self {
            incoming_message_sender,
            current_epoch_info,
            max_dial_attempts_per_connection,
            peer_dials: HashMap::new(),
            pending_retries: FuturesUnordered::new(),
            pending_full_membership_retry: None,
            rng,
            swarm: memory_test_swarm(
                identity,
                membership,
                Duration::from_secs(1),
                behaviour_constructor,
            ),
            swarm_messages_receiver,
            minimum_network_size,
            peering_degree_check_clock: Box::pin(peering_degree_check_clock),
        }
    }
}

impl<Rng, ProofsVerifier> BlendSwarm<Rng, ProofsVerifier>
where
    ProofsVerifier: ProofsVerifierTrait + Clone + Send + Sync + 'static,
{
    /// Whether the behaviour currently refuses connections with the peer.
    fn is_peer_refused(&self, peer_id: &PeerId) -> bool {
        self.swarm
            .behaviour()
            .blend
            .with_core()
            .is_peer_refused(peer_id)
    }

    fn log_blend_peer_negotiation_failure(
        epoch: Epoch,
        peer_id: PeerId,
        reason: &ConnectionUpgradeFailureReason,
        tag: &str,
        level: LogLevel,
    ) {
        match level {
            LogLevel::Debug => tracing::debug!(
                target: LOG_TARGET,
                diagnostic = BLEND_REACHABILITY,
                event = "blend_peer_negotiation_failure",
                epoch = u32::from(epoch),
                peer_id = ?peer_id,
                reason = ?reason,
                tag
            ),
            LogLevel::Trace => tracing::trace!(
                target: LOG_TARGET,
                diagnostic = BLEND_REACHABILITY,
                event = "blend_peer_negotiation_failure",
                epoch = u32::from(epoch),
                peer_id = ?peer_id,
                reason = ?reason,
                tag
            ),
        }
    }

    fn log_blend_send_failure(epoch: Epoch, error: &SendError, tag: &str) {
        match error {
            SendError::NoPeers => tracing::warn!(
                target: LOG_TARGET,
                diagnostic = BLEND_REACHABILITY,
                event = "blend_send_failure",
                epoch = u32::from(epoch),
                error = ?error,
                tag
            ),
            SendError::DuplicateMessage | SendError::InvalidEpoch => tracing::trace!(
                target: LOG_TARGET,
                diagnostic = BLEND_REACHABILITY,
                event = "blend_send_failure",
                epoch = u32::from(epoch),
                error = ?error,
                tag
            ),
        }
    }

    #[cfg(test)]
    pub const fn peer_dials(&self) -> &HashMap<PeerId, PeerDialState> {
        &self.peer_dials
    }

    #[cfg(test)]
    pub fn pending_retries_count(&self) -> usize {
        self.pending_retries.len()
    }

    #[cfg(test)]
    pub const fn has_pending_full_membership_retry(&self) -> bool {
        self.pending_full_membership_retry.is_some()
    }

    /// Take the dial in flight to `peer_id` out of the map of dials, for an
    /// event about it.
    ///
    /// Given the connection the event is about, only the dial on that
    /// connection is taken: an event about another connection with the peer is
    /// stale, hence discarded. Any other entry, a peer backing off or given up
    /// on, is left as it is.
    fn take_in_flight_dial(
        &mut self,
        peer_id: PeerId,
        event_connection_id: Option<ConnectionId>,
    ) -> Option<DialAttempt> {
        match self.peer_dials.remove(&peer_id) {
            Some(PeerDialState::InFlight {
                attempt,
                connection_id,
            }) if event_connection_id.is_none_or(|id| id == connection_id) => Some(attempt),
            Some(other) => {
                self.peer_dials.insert(peer_id, other);
                None
            }
            None => None,
        }
    }

    fn publish_received_edge_message(
        &mut self,
        msg: &EncapsulatedMessageWithVerifiedPublicHeader,
        epoch: Epoch,
    ) {
        if let Err(e) = self
            .swarm
            .behaviour_mut()
            .blend
            .with_core_mut()
            .publish_message_with_validated_header(msg, epoch)
        {
            // `InvalidEpoch` is expected: the message is verified off-task, so
            // its epoch can stop being served before the outcome
            // comes back.
            match &e {
                SendError::InvalidEpoch => {
                    tracing::trace!(target: LOG_TARGET, "Dropping message received from an edge node for epoch {epoch:?}, which is no longer served.");
                }
                error => {
                    Self::log_blend_send_failure(
                        epoch,
                        error,
                        "Failed to publish message to blend network",
                    );
                    if matches!(error, SendError::NoPeers) {
                        metrics::outbound_publish_err();
                    }
                }
            }
        } else {
            metrics::outbound_publish_ok();
        }
    }

    fn forward_received_core_message(
        &mut self,
        msg: &EncapsulatedMessageWithVerifiedPublicHeader,
        except: PeerId,
        epoch: Epoch,
    ) {
        if let Err(e) = self
            .swarm
            .behaviour_mut()
            .blend
            .with_core_mut()
            .forward_message_with_verified_public_header(msg, except, epoch)
        {
            // If we have a single connection, then we will always hit the
            // `NoPeers` error. In this case it's ok not to log such
            // error, since this function is only
            // called on FORWARDED messages, not on PUBLISHED ones, for which we
            // want to know if that is the issue. `InvalidEpoch` is
            // expected too: verification runs off this task, so the
            // epoch transition the message belonged to can complete
            // before the result comes back.
            if !matches!(e, SendError::NoPeers | SendError::InvalidEpoch) {
                Self::log_blend_send_failure(
                    epoch,
                    &e,
                    "Failed to forward message to blend network",
                );
            }
        } else {
            metrics::outbound_forward_ok();
        }
    }

    fn report_message_to_service(
        &self,
        msg: EncapsulatedMessageWithVerifiedPublicHeader,
        epoch: Epoch,
        message_type: metrics::InboundMessageType,
    ) {
        tracing::trace!(
            target: LOG_TARGET,
            "Received message from a peer: {msg:?} from epoch {epoch:?} of type {message_type:?}."
        );

        if self.incoming_message_sender.send((msg, epoch)).is_err() {
            tracing::trace!(target: LOG_TARGET, "Failed to send incoming message to channel. No active listeners yet.");
            metrics::inbound_message_err(message_type);
        } else {
            metrics::inbound_message_ok();
        }
    }

    /// How many more peers to dial, on top of the dials in flight or backing
    /// off.
    fn connections_to_dial(&self) -> usize {
        self.swarm
            .behaviour()
            .blend
            .with_core()
            .connections_to_open(
                self.peer_dials
                    .iter()
                    .filter(|(_, dial)| dial.is_under_active_dialing())
                    .map(|(peer_id, _)| peer_id),
            )
    }

    fn handle_blend_edge_behaviour_event(&mut self, blend_event: CoreToEdgeEvent) {
        match blend_event {
            lb_blend::network::core::with_edge::behaviour::Event::Message { message, epoch } => {
                // The epoch is the one the message was verified under, which is
                // not necessarily the current one, so it is
                // used for both the peers it goes to and the
                // processor the service decapsulates it with.
                // Forward message received from edge node to all the core
                // nodes.
                self.publish_received_edge_message(&message, epoch);
                // Bubble up to service for decapsulation and delaying.
                self.report_message_to_service(message, epoch, metrics::InboundMessageType::Edge);
            }
        }
    }

    fn handle_publish_swarm_message(
        &mut self,
        msg: &EncapsulatedMessageWithVerifiedPublicHeader,
        intended_epoch: Epoch,
    ) {
        if let Err(e) = self
            .swarm
            .behaviour_mut()
            .blend
            .with_core_mut()
            .publish_message_with_validated_header(msg, intended_epoch)
        {
            Self::log_blend_send_failure(
                intended_epoch,
                &e,
                "Failed to publish message to blend network",
            );
            if matches!(&e, SendError::NoPeers) {
                metrics::outbound_publish_err();
            }
        } else {
            metrics::outbound_publish_ok();
        }
    }
}

// We implement `Deref` so we are able to call swarm methods on our own swarm.
impl<Rng, ProofsVerifier> Deref for BlendSwarm<Rng, ProofsVerifier>
where
    ProofsVerifier: ProofsVerifierTrait + Clone + Send + Sync + 'static,
{
    type Target = Swarm<BlendBehaviour<ProofsVerifier>>;

    fn deref(&self) -> &Self::Target {
        &self.swarm
    }
}

#[cfg(test)]
// We implement `DerefMut` only for tests, since we do not want to give people a
// chance to bypass our API.
impl<Rng, ProofsVerifier> core::ops::DerefMut for BlendSwarm<Rng, ProofsVerifier>
where
    ProofsVerifier: ProofsVerifierTrait + Clone + Send + Sync + 'static,
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.swarm
    }
}
