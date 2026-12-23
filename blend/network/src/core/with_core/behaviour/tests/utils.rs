use core::{
    iter::repeat_n,
    num::{NonZeroU64, NonZeroUsize},
    time::Duration,
};
use std::{
    collections::{HashMap, VecDeque},
    iter::repeat_with,
    sync::Arc,
};

use async_trait::async_trait;
use futures::{StreamExt as _, select};
use lb_blend_membership::{Membership, Node};
use lb_blend_message::{crypto::key_ext::Ed25519SecretKeyExt as _, encap::MessageLayout};
use lb_blend_primitives::time::{Round, RoundClock, RoundCount};
use lb_key_management_system_keys::keys::{Ed25519PublicKey, UnsecuredEd25519Key};
use lb_libp2p::{NetworkBehaviour, SwarmEvent};
use libp2p::{
    Multiaddr, PeerId, Swarm,
    identity::{PublicKey, ed25519},
    swarm::ConnectionId,
};
use libp2p_swarm_test::SwarmExt as _;
use tokio::time::timeout;

use crate::core::{
    poq_verification::PendingPoQVerifications,
    tests::utils::{PAYLOAD_BODY_SIZE, PROTOCOL_NAME, TestProofsVerifier, TestSwarm},
    with_core::behaviour::{
        Behaviour, ConnectionDirection, Event, PendingUpgrade, RemotePeerConnectionDetails,
        blacklist::PeerBlacklist,
        liveness::{NotLiveRefusals, PeerLivenessMap},
        message_cache::MessageCache,
    },
};

/// The behaviour under test, with the `PoQ` verifier the tests use.
pub type TestBehaviour = Behaviour<TestProofsVerifier>;

/// Generates `count` nodes with randomly generated identities and empty
/// addresses.
pub fn new_nodes_with_empty_address(
    count: usize,
) -> (impl Iterator<Item = ed25519::Keypair>, Vec<Node<PeerId>>) {
    let mut identities: Vec<ed25519::Keypair> = repeat_with(ed25519::Keypair::generate)
        .take(count)
        .collect();
    identities.sort_by_key(|id| PeerId::from(PublicKey::from(id.public())));

    let nodes = identities
        .iter()
        .map(|identity| Node {
            id: PublicKey::from(identity.public()).into(),
            address: Multiaddr::empty(),
            public_key: Ed25519PublicKey::from_bytes(&identity.public().to_bytes())
                .expect("must be a valid ed25519 public key"),
        })
        .collect::<Vec<_>>();

    (identities.into_iter(), nodes)
}

/// `Φ_CC` the tests build behaviours with unless they say otherwise.
pub const PEERING_DEGREE: NonZeroUsize = NonZeroUsize::new(4).expect("must be non-zero");

/// `Φ_CC + 1`: the most connections a test behaviour holds at once.
pub const MAXIMUM_PEERS: usize = PEERING_DEGREE.get() + 1;

/// The most connections a test behaviour accepts, which is what is left of the
/// maximum once the dial-out floor is reserved.
pub const MAXIMUM_ACCEPTED_PEERS: usize = MAXIMUM_PEERS - (PEERING_DEGREE.get() - 2);

pub struct BehaviourBuilder {
    local_public_key: ed25519::PublicKey,
    membership: Option<Membership<PeerId>>,
    round_duration_in_seconds: Option<NonZeroU64>,
    liveness_window_in_rounds: Option<RoundCount>,
    handshake_deadline_in_rounds: Option<RoundCount>,
    handshakes_in_progress: Option<usize>,
    peering_degree: Option<NonZeroUsize>,
    connection_share_per_round: Option<NonZeroUsize>,
    existing_connections: Option<(usize, usize)>,
    minimum_network_size: Option<NonZeroUsize>,
    num_blend_layers: Option<NonZeroUsize>,
    proofs_verifier: TestProofsVerifier,
}

impl BehaviourBuilder {
    pub fn new(identity: &ed25519::Keypair) -> Self {
        Self {
            local_public_key: identity.public(),
            membership: None,
            round_duration_in_seconds: None,
            liveness_window_in_rounds: None,
            handshake_deadline_in_rounds: None,
            handshakes_in_progress: None,
            peering_degree: None,
            connection_share_per_round: None,
            existing_connections: None,
            minimum_network_size: None,
            num_blend_layers: None,
            proofs_verifier: TestProofsVerifier::accepting(),
        }
    }

    /// Makes the behaviour reject the `PoQ` of every message it receives.
    pub const fn with_rejecting_proofs_verifier(mut self) -> Self {
        self.proofs_verifier = TestProofsVerifier::rejecting();
        self
    }

    pub fn with_membership(mut self, nodes: &[Node<PeerId>]) -> Self {
        self.membership = Some(Membership::new(
            nodes,
            &Ed25519PublicKey::from_bytes(&self.local_public_key.to_bytes())
                .expect("must be a valid ed25519 public key"),
        ));
        self
    }

    pub fn with_handshake_deadline_in_rounds(mut self, rounds: RoundCount) -> Self {
        self.handshake_deadline_in_rounds = Some(rounds);
        self
    }

    pub fn with_liveness(
        mut self,
        round_duration_in_seconds: NonZeroU64,
        window_in_rounds: RoundCount,
    ) -> Self {
        self.round_duration_in_seconds = Some(round_duration_in_seconds);
        self.liveness_window_in_rounds = Some(window_in_rounds);
        self
    }

    pub fn with_existing_connections(mut self, accepted: usize, dialed: usize) -> Self {
        self.existing_connections = Some((accepted, dialed));
        self
    }

    pub fn with_handshakes_in_progress(mut self, count: usize) -> Self {
        self.handshakes_in_progress = Some(count);
        self
    }

    /// Sets `r₁`: the messages a connection may carry in a round, in each
    /// direction.
    pub fn with_connection_share_per_round(mut self, share: NonZeroUsize) -> Self {
        self.connection_share_per_round = Some(share);
        self
    }

    pub fn with_peering_degree(mut self, peering_degree: NonZeroUsize) -> Self {
        self.peering_degree = Some(peering_degree);
        self
    }

    pub fn with_minimum_network_size(mut self, minimum_network_size: usize) -> Self {
        self.minimum_network_size = Some(minimum_network_size.try_into().unwrap());
        self
    }

    pub fn with_num_blend_layers(mut self, num_blend_layers: usize) -> Self {
        self.num_blend_layers = Some(num_blend_layers.try_into().unwrap());
        self
    }

    pub fn build(self) -> TestBehaviour {
        let existing_connections = self.existing_connections;
        let round_duration = self
            .round_duration_in_seconds
            .unwrap_or_else(|| 1.try_into().unwrap());
        // A window long enough that no connection in a test goes stale by
        // accident. Tests that exercise liveness set their own.
        let liveness_window = self
            .liveness_window_in_rounds
            .unwrap_or_else(|| RoundCount::new(NonZeroU64::new(1_000_000).unwrap()));
        let mut behaviour = Behaviour {
            negotiated_peers: HashMap::new(),
            connections_waiting_upgrade: HashMap::new(),
            events: VecDeque::new(),
            waker: None,
            current_epoch_info: (
                self.membership
                    .unwrap_or_else(|| Membership::new_without_local(&[])),
                0.into(),
            ),
            target_peering_degree: self.peering_degree.unwrap_or(PEERING_DEGREE),
            local_peer_id: PublicKey::from(self.local_public_key).into(),
            protocol_name: PROTOCOL_NAME,
            minimum_network_size: self
                .minimum_network_size
                .unwrap_or_else(|| 1usize.try_into().unwrap()),
            message_layout: MessageLayout {
                num_blend_layers: self
                    .num_blend_layers
                    .unwrap_or_else(|| 3.try_into().unwrap()),
                payload_body_size: PAYLOAD_BODY_SIZE,
            },
            old_epoch: None,
            connection_share_per_round: self
                .connection_share_per_round
                .unwrap_or(NonZeroUsize::new(1_000).unwrap()),
            send_deadline: RoundCount::new(NonZeroU64::new(2).unwrap()),
            handshake_deadline: self
                .handshake_deadline_in_rounds
                .unwrap_or_else(|| RoundCount::new(NonZeroU64::new(2).unwrap())),
            handshake_upgrade_timeout: Duration::from_mins(1),
            round_clock: RoundClock::new(round_duration),
            liveness: PeerLivenessMap::new(liveness_window),
            current_round: Round::from(0),
            message_cache: MessageCache::new(),
            proofs_verifier: Arc::new(self.proofs_verifier),
            pending_poq_verifications: PendingPoQVerifications::new(),
            below_target_degree_since: None,
            blacklist: PeerBlacklist::new(
                self.peering_degree
                    .unwrap_or(PEERING_DEGREE)
                    .checked_mul(NonZeroUsize::new(2).unwrap())
                    .unwrap(),
                liveness_window,
            ),
            not_live_refusals: NotLiveRefusals::new(liveness_window),
        };

        for index in 0..self.handshakes_in_progress.unwrap_or(0) {
            behaviour.connections_waiting_upgrade.insert(
                (
                    PeerId::random(),
                    ConnectionId::new_unchecked(index.strict_add(2_000)),
                ),
                PendingUpgrade {
                    direction: ConnectionDirection::Incoming,
                    started_at: behaviour.current_round,
                },
            );
        }

        if let Some((accepted, dialed)) = existing_connections {
            let now = behaviour.round_clock.current_round();
            behaviour.current_round = now;
            let roles = repeat_n(ConnectionDirection::Incoming, accepted)
                .chain(repeat_n(ConnectionDirection::Outgoing, dialed));
            for (index, role) in roles.enumerate() {
                let peer_id = PeerId::random();
                behaviour.negotiated_peers.insert(
                    peer_id,
                    RemotePeerConnectionDetails {
                        direction: role,
                        connection_id: ConnectionId::new_unchecked(index.strict_add(1_000)),
                    },
                );
                behaviour.liveness.start_or_resume_observing(peer_id);
            }
        }

        behaviour
    }
}

#[async_trait]
pub trait SwarmExt: libp2p_swarm_test::SwarmExt {
    async fn connect_and_wait_for_upgrade<ListenerBehaviour>(
        &mut self,
        other: &mut Swarm<ListenerBehaviour>,
    ) where
        ListenerBehaviour: NetworkBehaviour<ToSwarm = Event> + Send;
}

#[async_trait]
impl SwarmExt for Swarm<TestBehaviour> {
    async fn connect_and_wait_for_upgrade<ListenerBehaviour>(
        &mut self,
        listener: &mut Swarm<ListenerBehaviour>,
    ) where
        ListenerBehaviour: NetworkBehaviour<ToSwarm = Event> + Send,
    {
        self.connect(listener).await;
        let mut inbound_conn_upgraded = false;
        let mut outbound_conn_upgraded = false;
        loop {
            select! {
                swarm_event = self.select_next_some() => {
                    if let SwarmEvent::Behaviour(Event::OutboundConnectionUpgradeSucceeded(peer_id)) = swarm_event && peer_id == *listener.local_peer_id() {
                        outbound_conn_upgraded = true;
                        if inbound_conn_upgraded {
                            return;
                        }
                    }
                }
                swarm_event = listener.select_next_some() => {
                    if let SwarmEvent::Behaviour(Event::InboundConnectionUpgradeSucceeded(peer_id)) = swarm_event && peer_id == *self.local_peer_id() {
                        inbound_conn_upgraded = true;
                        if outbound_conn_upgraded {
                            return;
                        }
                    }
                }
            }
        }
    }
}

/// Drives both swarms until the listener upgrades an inbound connection with
/// the dialer, giving up after `patience`.
pub async fn wait_for_upgrade(
    dialer: &mut TestSwarm<TestBehaviour>,
    listener: &mut TestSwarm<TestBehaviour>,
    patience: Duration,
) -> bool {
    let dialer_peer_id = *dialer.local_peer_id();
    timeout(patience, async {
        loop {
            select! {
                _ = dialer.select_next_some() => {}
                event = listener.select_next_some() => {
                    if let SwarmEvent::Behaviour(Event::InboundConnectionUpgradeSucceeded(peer)) = event
                        && peer == dialer_peer_id
                    {
                        return;
                    }
                }
            }
        }
    })
    .await
    .is_ok()
}

pub fn build_memberships<Behaviour: NetworkBehaviour>(
    swarms: &[&TestSwarm<Behaviour>],
) -> Vec<Membership<PeerId>> {
    let nodes = swarms
        .iter()
        .map(|swarm| Node {
            id: *swarm.local_peer_id(),
            address: Multiaddr::empty(),
            public_key: UnsecuredEd25519Key::generate_with_chacha_rng().public_key(),
        })
        .collect::<Vec<_>>();
    nodes
        .iter()
        .map(|node| Membership::new(&nodes, &node.public_key))
        .collect()
}
