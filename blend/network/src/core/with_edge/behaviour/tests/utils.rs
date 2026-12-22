use core::{
    num::{NonZeroU64, NonZeroUsize},
    time::Duration,
};
use std::{
    collections::{HashSet, VecDeque},
    sync::Arc,
};

use async_trait::async_trait;
use futures::StreamExt as _;
use lb_blend_membership::{Membership, Node};
use lb_blend_message::encap::MessageLayout;
use lb_blend_primitives::time::RoundClock;
use lb_key_management_system_keys::keys::{ED25519_PUBLIC_KEY_SIZE, Ed25519PublicKey};
use lb_libp2p::SwarmEvent;
use libp2p::{Multiaddr, PeerId, Stream, Swarm};
use libp2p_stream::Behaviour as StreamBehaviour;
use libp2p_swarm_test::SwarmExt as _;

use crate::core::{
    admission::RoundShare,
    poq_verification::PendingPoQVerifications,
    tests::utils::{PAYLOAD_BODY_SIZE, PROTOCOL_NAME, TestProofsVerifier},
    with_edge::behaviour::{Behaviour, Event as BehaviourEvent},
};

/// The behaviour under test, with the `PoQ` verifier the tests use.
pub type TestBehaviour = Behaviour<TestProofsVerifier>;

pub struct BehaviourBuilder {
    core_peer_ids: Vec<PeerId>,
    max_incoming_connections: Option<NonZeroUsize>,
    accepts_per_round: Option<NonZeroUsize>,
    round_duration_in_seconds: Option<NonZeroU64>,
    timeout: Option<Duration>,
    minimum_network_size: Option<NonZeroUsize>,
    num_blend_layers: Option<NonZeroUsize>,
    proofs_verifier: TestProofsVerifier,
}

impl BehaviourBuilder {
    pub fn new(core_peer_id: PeerId) -> Self {
        Self {
            core_peer_ids: vec![core_peer_id],
            max_incoming_connections: None,
            accepts_per_round: None,
            round_duration_in_seconds: None,
            timeout: None,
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

    pub fn with_num_blend_layers(mut self, num_blend_layers: usize) -> Self {
        self.num_blend_layers = Some(num_blend_layers.try_into().unwrap());
        self
    }

    pub fn with_max_incoming_connections(mut self, max_incoming_connections: usize) -> Self {
        self.max_incoming_connections = Some(max_incoming_connections.try_into().unwrap());
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn with_accepts_per_round(mut self, accepts_per_round: NonZeroUsize) -> Self {
        self.accepts_per_round = Some(accepts_per_round);
        self
    }

    pub fn with_round_duration_in_seconds(mut self, round_duration_in_seconds: NonZeroU64) -> Self {
        self.round_duration_in_seconds = Some(round_duration_in_seconds);
        self
    }

    pub fn with_minimum_network_size(mut self, minimum_network_size: usize) -> Self {
        self.minimum_network_size = Some(minimum_network_size.try_into().unwrap());
        self
    }

    pub fn build(self) -> TestBehaviour {
        let current_membership = Membership::new_without_local(
            self.core_peer_ids
                .into_iter()
                .map(|edge_peer_id| Node {
                    address: Multiaddr::empty(),
                    id: edge_peer_id,
                    public_key: Ed25519PublicKey::from_bytes(&[1; ED25519_PUBLIC_KEY_SIZE])
                        .unwrap(),
                })
                .collect::<Vec<_>>()
                .as_ref(),
        );
        let round_clock = RoundClock::new(
            self.round_duration_in_seconds
                .unwrap_or(NonZeroU64::new(1).unwrap()),
        );
        Behaviour {
            events: VecDeque::new(),
            waker: None,
            current_membership,
            current_epoch: 0.into(),
            proofs_verifier: Arc::new(self.proofs_verifier),
            pending_poq_verifications: PendingPoQVerifications::new(),
            connection_timeout: self.timeout.unwrap_or(Duration::from_secs(1)),
            upgraded_edge_peers: HashSet::new(),
            max_incoming_connections: self
                .max_incoming_connections
                .unwrap_or(NonZeroUsize::new(100).unwrap()),
            accept_share: RoundShare::new(
                self.accepts_per_round
                    .unwrap_or(NonZeroUsize::new(1_000).unwrap()),
                round_clock.current_round(),
            ),
            round_clock,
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
        }
    }
}

#[async_trait]
pub trait StreamBehaviourExt: libp2p_swarm_test::SwarmExt {
    async fn connect_and_upgrade_to_blend(&mut self, other: &mut Swarm<TestBehaviour>) -> Stream;
}

#[async_trait]
impl StreamBehaviourExt for Swarm<StreamBehaviour> {
    async fn connect_and_upgrade_to_blend(&mut self, other: &mut Swarm<TestBehaviour>) -> Stream {
        // We connect and return the stream preventing it from being dropped so
        // the blend node does not close the connection with an EOF
        // error.
        self.connect(other).await;
        let stream = self
            .behaviour_mut()
            .new_control()
            .open_stream(*other.local_peer_id(), PROTOCOL_NAME)
            .await
            .unwrap();

        loop {
            let event = other.next().await.unwrap();
            if let SwarmEvent::Behaviour(BehaviourEvent::NegotiatedConnection { peer }) = event
                && peer == *self.local_peer_id()
            {
                break;
            }
        }

        stream
    }
}
