use core::{
    num::{NonZeroU64, NonZeroUsize},
    time::Duration,
};
use std::{
    fmt::{Debug, Display},
    sync::Arc,
};

use async_trait::async_trait;
use futures::{StreamExt as _, stream};
use lb_blend::{
    message::encap::validated::EncapsulatedMessageWithVerifiedPublicHeader,
    primitives::time::RoundCount,
    scheduling::{
        epoch::EpochEventStream,
        membership::Membership,
        message_blend::provers::{
            BlendLayerProof, ProofsGeneratorSettings, WinningPolInfoStream,
            leader_and_pow::LeaderAndPowProofsGenerator,
        },
        stream::UninitializedFirstReadyStream,
    },
};
use lb_core::blend::DataMessageQuotas;
use lb_key_management_system_service::keys::UnsecuredEd25519Key;
use overwatch::overwatch::{OverwatchHandle, commands::OverwatchCommand};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use rayon::ThreadPoolBuilder;
use tokio::{sync::mpsc, task::JoinHandle};
use tokio_stream::wrappers::ReceiverStream;

use crate::{
    core::settings::EraCoverTrafficSettings,
    edge::{
        backends::BlendBackend, handlers::Error, run, settings::EdgeServiceEraSettings,
        tests::test_blend_epoch_state,
    },
    epoch_info::PolInfoProvider,
    message::ServiceMessage,
    settings::{EraTimingSettings, RuntimeComponents, max_data_message_delay_in_rounds},
    test_utils::{
        PAYLOAD_BODY_SIZE,
        crypto::mock_blend_proof,
        dispatcher::{TestBroadcastingChannel, TestPayloadDispatcher},
        epoch::OncePolStreamProvider,
        era::single_era,
        membership::key,
    },
};

/// The round these tests run on, which is the shortest a deployment may use.
///
/// The tests that sit through a whole delivery deadline are not slow for it:
/// they run on a paused clock, which jumps to the next timer the moment every
/// task is idle.
pub const TEST_ROUND_IN_SECONDS: NonZeroU64 = NonZeroU64::new(1).unwrap();

/// `ß_c` for the tests.
const TEST_BLEND_LAYERS: NonZeroUsize = NonZeroUsize::new(1).unwrap();
/// `∆max` for the tests: the rounds a blend node may hold a message for.
const TEST_MAX_BLEND_DELAY: RoundCount = RoundCount::new(NonZeroU64::new(5).unwrap());

/// `T_D` for the tests, in rounds: the very derivation the service makes from
/// the two settings above, so the tests wait exactly as long as the code they
/// exercise and the two cannot drift apart. Pick a different deadline by
/// changing one of those, never by restating this.
pub const TEST_DELIVERY_DEADLINE: RoundCount = max_data_message_delay_in_rounds(
    TEST_BLEND_LAYERS,
    TEST_MAX_BLEND_DELAY,
    RoundCount::new(NonZeroU64::new(2).unwrap()),
);

pub struct MockLeaderProofsGenerator;

#[async_trait]
impl LeaderAndPowProofsGenerator for MockLeaderProofsGenerator {
    fn new(
        _settings: ProofsGeneratorSettings,
        _winning_pol_info_stream: WinningPolInfoStream,
    ) -> Self {
        Self
    }

    async fn get_next_leader_proof(&mut self) -> Option<BlendLayerProof> {
        Some(mock_blend_proof())
    }

    async fn get_next_pow_proof(&mut self) -> Option<BlendLayerProof> {
        Some(mock_blend_proof())
    }
}

/// What [`spawn_run`] hands back: the running service, the channels that drive
/// it, and both sides of its exit door.
pub struct RunningEdgeService {
    pub handle: JoinHandle<Result<(), Error>>,
    pub epochs: mpsc::Sender<Membership<NodeId>>,
    pub messages: mpsc::Sender<ServiceMessage<NodeId>>,
    pub blended_to: mpsc::Receiver<NodeId>,
    pub broadcasting_channel: TestBroadcastingChannel,
}

pub async fn spawn_run(
    local_node: NodeId,
    minimal_network_size: usize,
    initial_membership: Option<Membership<NodeId>>,
) -> RunningEdgeService {
    spawn_run_with_pol::<OncePolStreamProvider>(
        local_node,
        minimal_network_size,
        initial_membership,
        false,
    )
    .await
}

/// [`spawn_run`] for a node whose operator has turned the direct broadcast off.
pub async fn spawn_run_without_direct_broadcast(
    local_node: NodeId,
    minimal_network_size: usize,
    initial_membership: Option<Membership<NodeId>>,
) -> RunningEdgeService {
    spawn_run_with_pol::<OncePolStreamProvider>(
        local_node,
        minimal_network_size,
        initial_membership,
        true,
    )
    .await
}

/// [`spawn_run`], with the source of this epoch's secret `PoL` info left to the
/// caller — a test that needs to hold it back picks
/// [`GatedPolStreamProvider`](crate::test_utils::epoch::GatedPolStreamProvider).
pub async fn spawn_run_with_pol<PolProvider>(
    local_node: NodeId,
    minimal_network_size: usize,
    initial_membership: Option<Membership<NodeId>>,
    abstain_on_failure: bool,
) -> RunningEdgeService
where
    PolProvider: PolInfoProvider<usize, Stream: Unpin + Send> + Send + 'static,
{
    let (epoch_sender, epoch_receiver) = mpsc::channel(1);
    let (msg_sender, msg_receiver) = mpsc::channel(1);
    let (node_id_sender, node_id_receiver) = mpsc::channel(1);

    if let Some(initial_membership) = initial_membership {
        epoch_sender
            .send(initial_membership)
            .await
            .expect("channel opened");
    }

    let epoch_stream = ReceiverStream::new(epoch_receiver)
        .map(|membership| test_blend_epoch_state(0.into(), membership));

    let (settings, local) = settings(local_node, minimal_network_size);
    let (payload_dispatcher, broadcasting_channel) = TestPayloadDispatcher::new();
    let join_handle = tokio::spawn(async move {
        let (current_epoch_info, remaining_epoch_stream) =
            UninitializedFirstReadyStream::new(epoch_stream)
                .first()
                .await
                .expect("The current epoch info must be available.");
        Box::pin(run::<
            TestBackend,
            _,
            MockLeaderProofsGenerator,
            TestPayloadDispatcher,
            PolProvider,
            _,
        >(
            current_epoch_info,
            EpochEventStream::new(remaining_epoch_stream, Duration::ZERO),
            stream::pending(),
            ReceiverStream::new(msg_receiver),
            local_node,
            single_era(settings),
            node_id_sender,
            local,
            abstain_on_failure,
            payload_dispatcher,
            &overwatch_handle(),
            || {},
        ))
        .await
    });

    RunningEdgeService {
        handle: join_handle,
        epochs: epoch_sender,
        messages: msg_sender,
        blended_to: node_id_receiver,
        broadcasting_channel,
    }
}

/// The edge service's settings in an era, for these tests, and the
/// [`LocalNode`] of the node `local_id`.
pub fn settings(
    local_id: NodeId,
    minimum_network_size: usize,
) -> (EdgeServiceEraSettings<()>, RuntimeComponents) {
    (
        EdgeServiceEraSettings {
            time: EraTimingSettings {
                rounds_per_epoch: RoundCount::new(NonZeroU64::new(1).unwrap()),
                round_duration_in_seconds: TEST_ROUND_IN_SECONDS,
                core_handshake_deadline_in_rounds: RoundCount::new(NonZeroU64::new(2).unwrap()),
                network_absorption_in_rounds: RoundCount::new(NonZeroU64::new(2).unwrap()),
                rounds_per_observation_window: RoundCount::new(NonZeroU64::new(1).unwrap()),
                epoch_transition_period: Duration::from_secs(1),
            },
            num_blend_layers: TEST_BLEND_LAYERS,
            payload_body_size: PAYLOAD_BODY_SIZE,
            max_blend_delay_in_rounds: TEST_MAX_BLEND_DELAY,
            minimum_network_size: NonZeroUsize::new(minimum_network_size).unwrap(),
            cover: EraCoverTrafficSettings::default(),
            data_message_quotas: DataMessageQuotas::new(TEST_BLEND_LAYERS, 0).unwrap(),
            backend: (),
        },
        RuntimeComponents {
            non_ephemeral_signing_key: key(local_id).0,
            pow_mining_pool: Arc::new(ThreadPoolBuilder::new().build().unwrap()),
        },
    )
}

pub type NodeIdSender = mpsc::Sender<NodeId>;

pub struct TestBackend {
    membership: Membership<NodeId>,
    sender: NodeIdSender,
}

#[async_trait::async_trait]
impl<RuntimeServiceId> BlendBackend<NodeId, RuntimeServiceId> for TestBackend
where
    NodeId: Clone,
    RuntimeServiceId: Debug + Sync + Display,
{
    type Settings = NodeIdSender;
    type EraSettings = ();

    fn new<Rng>(
        settings: Self::Settings,
        (): Self::EraSettings,
        _: OverwatchHandle<RuntimeServiceId>,
        membership: Membership<NodeId>,
        _: Rng,
        _: UnsecuredEd25519Key,
    ) -> Self
    where
        Rng: rand::Rng + Send + 'static,
    {
        Self {
            membership,
            sender: settings,
        }
    }

    fn shutdown(self) {}

    async fn send(&self, _: EncapsulatedMessageWithVerifiedPublicHeader) {
        let node_id = self
            .membership
            .choose_remote_nodes(&mut UnwrapErr(SysRng), 1)
            .next()
            .expect("Membership should not be empty")
            .id;
        self.sender.send(node_id).await.unwrap();
    }
}

pub fn overwatch_handle() -> OverwatchHandle<usize> {
    let (sender, _) = mpsc::channel::<OverwatchCommand<usize>>(1);
    OverwatchHandle::new(tokio::runtime::Handle::current(), sender)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct NodeId(pub u8);

impl From<NodeId> for [u8; 32] {
    fn from(id: NodeId) -> Self {
        [id.0; 32]
    }
}
