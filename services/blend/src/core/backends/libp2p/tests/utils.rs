use core::{
    num::{NonZeroU64, NonZeroUsize},
    pin::Pin,
    time::Duration,
};
use std::iter::repeat_with;

use async_trait::async_trait;
use futures::{Stream, StreamExt as _, stream::pending};
use lb_blend::{
    message::{
        crypto::{key_ext::Ed25519SecretKeyExt as _, proofs::PoQVerificationInputsMinusSigningKey},
        encap::{
            MessageLayout, ProofsVerifier, validated::EncapsulatedMessageWithVerifiedPublicHeader,
        },
    },
    network::core::{
        CommonConfig, Config, NetworkBehaviour, with_core::behaviour::Config as CoreToCoreConfig,
        with_edge::behaviour::Config as CoreToEdgeConfig,
    },
    primitives::time::RoundCount,
    proofs::{
        quota::{ProofOfQuota, VerifiedProofOfQuota},
        selection::{ProofOfSelection, VerifiedProofOfSelection, inputs::VerifyInputs},
    },
    scheduling::membership::{Membership, Node},
};
use lb_chain_service::Epoch;
use lb_key_management_system_service::keys::UnsecuredEd25519Key;
use lb_libp2p::{Protocol, SwarmEvent};
use libp2p::{Multiaddr, PeerId, Swarm, core::transport::ListenerId, identity::Keypair};
use libp2p_swarm_test::SwarmExt as _;
use rand_chacha::ChaCha20Rng;
use tokio::{
    sync::{broadcast, mpsc},
    time::Interval,
};
use tokio_stream::wrappers::IntervalStream;

use crate::{
    core::backends::{
        BackendEpochInfo,
        libp2p::{BlendSwarm, behaviour::BlendBehaviour, swarm::BlendSwarmMessage},
    },
    test_utils::{PAYLOAD_BODY_SIZE, PROTOCOL_NAME},
};

/// A `PoQ` verifier for the swarm tests, which accepts every proof it is
/// handed.
///
/// What a node does with a *failed* verification is decided by the behaviour,
/// so it is tested there rather than here.
#[derive(Debug, Clone, Copy)]
pub struct TestProofsVerifier;

impl ProofsVerifier for TestProofsVerifier {
    type Error = ();

    fn new(_public_inputs: PoQVerificationInputsMinusSigningKey) -> Self {
        Self
    }

    fn verify_proof_of_quota(
        &self,
        proof: ProofOfQuota,
        _signing_key: &lb_key_management_system_service::keys::Ed25519PublicKey,
    ) -> Result<VerifiedProofOfQuota, Self::Error> {
        Ok(VerifiedProofOfQuota::from_proof_of_quota_unchecked(proof))
    }

    fn verify_proof_of_selection(
        &self,
        proof: ProofOfSelection,
        _inputs: &VerifyInputs,
    ) -> Result<VerifiedProofOfSelection, Self::Error> {
        Ok(VerifiedProofOfSelection::from_proof_of_selection_unchecked(
            proof,
        ))
    }
}

pub type InnerSwarm = BlendSwarm<ChaCha20Rng, TestProofsVerifier>;

pub struct TestSwarm {
    pub swarm: InnerSwarm,
    pub swarm_message_sender: mpsc::Sender<BlendSwarmMessage<TestProofsVerifier>>,
    pub incoming_message_receiver:
        broadcast::Receiver<(EncapsulatedMessageWithVerifiedPublicHeader, Epoch)>,
}

/// Generates `count` nodes with randomly generated identities and empty
/// addresses.
pub fn new_nodes_with_empty_address(
    count: usize,
) -> (impl Iterator<Item = Keypair>, Vec<Node<PeerId>>) {
    let ids: Vec<Keypair> = repeat_with(Keypair::generate_ed25519).take(count).collect();
    let nodes = ids
        .iter()
        .map(|identity| Node {
            id: identity.public().into(),
            address: Multiaddr::empty(),
            public_key: UnsecuredEd25519Key::generate_with_chacha_rng().public_key(),
        })
        .collect::<Vec<_>>();
    (ids.into_iter(), nodes)
}

/// Updates the address of the node with the given `peer_id`.
pub fn update_nodes(nodes: &mut [Node<PeerId>], peer_id: &PeerId, addr: Multiaddr) {
    for node in nodes.iter_mut() {
        if &node.id == peer_id {
            node.address = addr;
            break;
        }
    }
}

pub fn build_membership(
    nodes: &[Node<PeerId>],
    local_peer_id: Option<PeerId>,
) -> Membership<PeerId> {
    nodes
        .iter()
        .find(|node| Some(node.id) == local_peer_id)
        .map(|node| node.public_key)
        .map_or_else(
            || Membership::new_without_local(nodes),
            |local_public_key| Membership::new(nodes, &local_public_key),
        )
}

pub struct SwarmBuilder {
    identity: Keypair,
    public_info: BackendEpochInfo<PeerId, TestProofsVerifier>,
    max_dial_attempts: Option<NonZeroUsize>,
    peering_degree_check_clock: Option<Pin<Box<dyn Stream<Item = ()> + Send>>>,
}

impl SwarmBuilder {
    pub fn new(identity: Keypair, membership: &[Node<PeerId>]) -> Self {
        let public_info = BackendEpochInfo {
            membership: build_membership(membership, Some(identity.public().into())),
            epoch: 1.into(),
            proofs_verifier: TestProofsVerifier,
        };
        Self {
            identity,
            public_info,
            max_dial_attempts: None,
            peering_degree_check_clock: None,
        }
    }

    pub fn with_max_dial_attempts(mut self, max_dial_attempts: NonZeroUsize) -> Self {
        self.max_dial_attempts = Some(max_dial_attempts);
        self
    }

    pub fn with_peering_degree_check_interval(mut self, interval: Interval) -> Self {
        self.peering_degree_check_clock = Some(IntervalStream::new(interval).map(|_| ()).boxed());
        self
    }

    pub fn build<BehaviourConstructor>(
        self,
        behaviour_constructor: BehaviourConstructor,
    ) -> TestSwarm
    where
        BehaviourConstructor:
            FnOnce(PeerId, Membership<PeerId>) -> BlendBehaviour<TestProofsVerifier>,
    {
        let (swarm_message_sender, swarm_message_receiver) = mpsc::channel(100);
        let (incoming_message_sender, incoming_message_receiver) = broadcast::channel(100);

        let swarm = BlendSwarm::new_test(
            &self.identity,
            behaviour_constructor,
            swarm_message_receiver,
            incoming_message_sender,
            self.public_info,
            rand::make_rng::<ChaCha20Rng>(),
            self.max_dial_attempts
                .unwrap_or_else(|| 3usize.try_into().unwrap()),
            1usize.try_into().unwrap(),
            self.peering_degree_check_clock
                .unwrap_or_else(|| Box::pin(pending())),
        );

        TestSwarm {
            swarm,
            swarm_message_sender,
            incoming_message_receiver,
        }
    }
}

pub fn test_peering_degree() -> NonZeroUsize {
    NonZeroUsize::new(4).unwrap()
}

pub struct BlendBehaviourBuilder {
    peer_id: PeerId,
    membership: Membership<PeerId>,
    peering_degree: Option<NonZeroUsize>,
    liveness_window_in_rounds: Option<RoundCount>,
    proofs_verifier: TestProofsVerifier,
}

impl BlendBehaviourBuilder {
    pub fn new(peer_id: PeerId, membership: Membership<PeerId>) -> Self {
        Self {
            peer_id,
            membership,
            peering_degree: None,
            liveness_window_in_rounds: None,
            proofs_verifier: TestProofsVerifier,
        }
    }

    /// Sets `Φ_CC`, which must be within the range the specification allows.
    pub fn with_peering_degree(mut self, peering_degree: NonZeroUsize) -> Self {
        self.peering_degree = Some(peering_degree);
        self
    }

    pub fn with_liveness_window_in_rounds(mut self, window_in_rounds: RoundCount) -> Self {
        self.liveness_window_in_rounds = Some(window_in_rounds);
        self
    }

    pub fn build(self) -> BlendBehaviour<TestProofsVerifier> {
        let peering_degree = self.peering_degree.unwrap_or_else(test_peering_degree);

        BlendBehaviour {
            blend: NetworkBehaviour::new(
                &Config {
                    common: CommonConfig {
                        minimum_network_size: 1.try_into().unwrap(),
                        message_layout: MessageLayout {
                            num_blend_layers: 3.try_into().unwrap(),
                            payload_body_size: PAYLOAD_BODY_SIZE,
                        },
                        round_duration_in_seconds: 1.try_into().unwrap(),
                    },
                    with_core: CoreToCoreConfig {
                        connection_share_per_round: NonZeroUsize::new(1_000).unwrap(),
                        send_deadline_in_rounds: RoundCount::new(NonZeroU64::new(2).unwrap()),
                        handshake_deadline_in_rounds: RoundCount::new(NonZeroU64::new(2).unwrap()),
                        target_peering_degree: peering_degree,
                        // Long enough that no connection in a test goes stale
                        // by accident.
                        liveness_window_in_rounds: self.liveness_window_in_rounds.unwrap_or_else(
                            || RoundCount::new(u64::from(u32::MAX).try_into().unwrap()),
                        ),
                    },
                    with_edge: CoreToEdgeConfig {
                        connection_timeout: Duration::from_secs(1),
                        max_incoming_connections: NonZeroUsize::new(300).unwrap(),
                        accepted_connections_per_round: NonZeroUsize::new(1_000).unwrap(),
                    },
                },
                (self.membership, 1.into()),
                self.proofs_verifier,
                self.peer_id,
                PROTOCOL_NAME,
            ),
        }
    }
}

#[async_trait]
pub trait SwarmExt: libp2p_swarm_test::SwarmExt {
    async fn listen_and_return_membership_entry(
        &mut self,
        addr: Option<Multiaddr>,
    ) -> (Node<PeerId>, ListenerId);
}

#[async_trait]
impl SwarmExt for Swarm<BlendBehaviour<TestProofsVerifier>> {
    async fn listen_and_return_membership_entry(
        &mut self,
        addr: Option<Multiaddr>,
    ) -> (Node<PeerId>, ListenerId) {
        let memory_addr_listener_id = self
            .listen_on(addr.unwrap_or_else(|| Protocol::Memory(0).into()))
            .unwrap();

        // block until we are actually listening
        let address = self
            .wait(|event| match event {
                SwarmEvent::NewListenAddr {
                    address,
                    listener_id,
                } => (listener_id == memory_addr_listener_id).then_some(address),
                other => {
                    panic!("Unexpected event while waiting for `NewListenAddr`: {other:?}")
                }
            })
            .await;
        (
            Node {
                address,
                id: *self.local_peer_id(),
                public_key: UnsecuredEd25519Key::generate_with_chacha_rng().public_key(),
            },
            memory_addr_listener_id,
        )
    }
}
