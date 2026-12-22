use core::{cell::RefCell, num::NonZeroU32};
use std::{
    num::{NonZeroU64, NonZeroUsize},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use futures::{Stream, StreamExt as _, stream, stream::BoxStream};
use lb_blend::{
    message::{
        crypto::{key_ext::Ed25519SecretKeyExt as _, proofs::PoQVerificationInputsMinusSigningKey},
        encap::{ProofsVerifier, validated::EncapsulatedMessageWithVerifiedPublicHeader},
        reward,
    },
    primitives::time::RoundCount,
    proofs::{
        quota::{
            ProofOfQuota, VerifiedProofOfQuota,
            inputs::prove::{
                private::ProofOfLeadershipQuotaInputs,
                public::{CoreInputs, LeaderInputs, PowInputs},
            },
        },
        selection::{ProofOfSelection, VerifiedProofOfSelection, inputs::VerifyInputs},
    },
    scheduling::{
        membership::Membership,
        message_blend::{
            crypto::EpochCryptographicProcessorSettings,
            provers::{
                BlendLayerProof, ProofsGeneratorSettings, WinningPolInfoStream,
                core_leader_and_pow::CoreLeaderAndPowProofsGenerator,
            },
        },
        message_scheduler::{self, epoch_info::EpochInfo as SchedulerEpochInfo},
    },
};
use lb_chain_service::Epoch;
use lb_core::{blend::DataMessageQuotas, crypto::ZkHash};
use lb_cryptarchia_engine::Era;
use lb_groth16::{AdditiveGroup as _, Fr, fr_from_bytes_unchecked, fr_to_bytes};
use lb_key_management_system_service::keys::{Ed25519PublicKey, UnsecuredEd25519Key};
use lb_network_service::{backends::NetworkBackend, message::BackendNetworkMsg};
use lb_poq::{CorePathAndSelectors, KeyIndex};
use lb_sdp_service::SdpMessage;
use lb_utils::math::PositiveU32Ratio;
use overwatch::{
    overwatch::{OverwatchHandle, commands::OverwatchCommand},
    services::{ServiceData, relay::OutboundRelay, state::StateUpdater},
};
use rand::SeedableRng as _;
use rand_chacha::ChaCha20Rng;
use rayon::ThreadPoolBuilder;
use tokio::sync::{broadcast, mpsc, watch};
use tokio_stream::wrappers::{BroadcastStream, ReceiverStream};

use crate::{
    core::{
        backends::{BackendEpochInfo, BlendBackend},
        dispatcher::PayloadDispatcher,
        kms::KmsPoQAdapter,
        processor::CoreCryptographicProcessor,
        settings::{
            CoreServiceEraSettings as BlendConfig, EraCoverTrafficSettings,
            EraMessageDelayerSettings, EraSchedulerSettings,
        },
        state::RecoveryServiceState,
        tests::RuntimeServiceId,
    },
    epoch::CoreEpochPublicInfo,
    message::{DataPayload, NetworkInfo},
    settings::{EraTimingSettings, RuntimeComponents},
    test_utils,
    test_utils::{
        PAYLOAD_BODY_SIZE,
        mocks::{TestChainNetworkService, TestMempoolService},
    },
};

pub type NodeId = [u8; 32];

/// Creates a membership with the given size and returns it along with the
/// private key of the local node.
pub fn new_membership(size: u8) -> (Membership<NodeId>, UnsecuredEd25519Key) {
    let ids = (0..size).map(|i| [i; 32]).collect::<Vec<_>>();
    let local_id = *ids.first().unwrap();
    (
        test_utils::membership::membership(&ids, local_id),
        test_utils::membership::key(local_id).0,
    )
}

/// The key ID the tests' ZK identity is stored under.
pub const ZK_KEY_ID: &str = "test-key";

/// Creates a [`BlendConfig`] with the given parameters and reasonable defaults
/// for the rest, and the [`LocalNode`] of the node holding
/// `local_private_key`.
pub fn settings(
    local_private_key: UnsecuredEd25519Key,
    minimum_network_size: NonZeroUsize,
    data_replication_factor: usize,
) -> (BlendConfig, RuntimeComponents) {
    (
        BlendConfig {
            scheduler: EraSchedulerSettings {
                cover: EraCoverTrafficSettings {
                    message_frequency_per_round: PositiveU32Ratio::new(1, NonZeroU32::MIN).unwrap(),
                    replication_factor: 0,
                },
                delayer: EraMessageDelayerSettings {
                    maximum_release_delay_in_rounds: RoundCount::new(1.try_into().unwrap()),
                },
            },
            time: timing_settings(),
            num_blend_layers: NonZeroUsize::MIN,
            payload_body_size: PAYLOAD_BODY_SIZE,
            minimum_network_size,
            data_message_quotas: DataMessageQuotas::new(NonZeroUsize::MIN, data_replication_factor)
                .unwrap(),
            activity_threshold_sensitivity: 1,
        },
        RuntimeComponents {
            non_ephemeral_signing_key: local_private_key,
            pow_mining_pool: Arc::new(ThreadPoolBuilder::new().build().unwrap()),
        },
    )
}

/// The seed every test's release delayer is built from.
const RELEASE_DELAY_SEED: u64 = 1;

/// A release delayer that draws the same delays on every run.
///
/// `initialize` takes this rather than drawing from entropy so that how many
/// rounds a message waits is a fixed property of a test rather than a fresh
/// draw each time. Note what this does *not* buy: the delay is in whole rounds
/// (`release_delayer` picks from `[1, max]`, never zero), so it fixes which
/// round a message goes out on, not how that round falls against events driven
/// from elsewhere — an epoch rotation arriving over a channel, say. A test that
/// depends on such an ordering needs more than this.
pub fn seeded_release_delay_rng() -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(RELEASE_DELAY_SEED)
}

pub fn timing_settings() -> EraTimingSettings {
    EraTimingSettings {
        core_handshake_deadline_in_rounds: RoundCount::new(2.try_into().unwrap()),
        network_absorption_in_rounds: RoundCount::new(2.try_into().unwrap()),
        rounds_per_epoch: RoundCount::new(10.try_into().unwrap()),
        round_duration_in_seconds: 1.try_into().unwrap(),
        rounds_per_observation_window: RoundCount::new(5.try_into().unwrap()),
        epoch_transition_period: Duration::from_secs(1),
    }
}

pub fn scheduler_settings(
    timing_settings: &EraTimingSettings,
    num_blend_layers: NonZeroUsize,
) -> message_scheduler::Settings {
    message_scheduler::Settings {
        maximum_release_delay_in_rounds: RoundCount::new(NonZeroU64::try_from(1).unwrap()),
        round_duration: Duration::from_secs(timing_settings.round_duration_in_seconds.get()),
        rounds_per_epoch: timing_settings.rounds_per_epoch,
        num_blend_layers,
    }
}

const CHANNEL_SIZE: usize = 10;

pub fn new_stream<Item>() -> (impl Stream<Item = Item> + Unpin, mpsc::Sender<Item>) {
    let (sender, receiver) = mpsc::channel(CHANNEL_SIZE);
    (ReceiverStream::new(receiver), sender)
}

pub struct TestBlendBackend {
    // To notify tests about events occurring within the backend.
    event_sender: broadcast::Sender<TestBlendBackendEvent>,
}

#[async_trait]
impl<NodeId, Rng, ProofsVerifier> BlendBackend<NodeId, Rng, ProofsVerifier, RuntimeServiceId>
    for TestBlendBackend
where
    NodeId: Send + 'static,
    ProofsVerifier: Send + 'static,
{
    type Settings = ();

    fn new(
        (): Self::Settings,
        _current_era: Era,
        _overwatch_handle: OverwatchHandle<RuntimeServiceId>,
        _current_epoch_info: BackendEpochInfo<NodeId, ProofsVerifier>,
        _rng: Rng,
        _non_ephemeral_signing_key: UnsecuredEd25519Key,
    ) -> Self {
        let (event_sender, _) = broadcast::channel(CHANNEL_SIZE);
        Self { event_sender }
    }

    fn shutdown(self) {}
    async fn publish(
        &self,
        _msg: EncapsulatedMessageWithVerifiedPublicHeader,
        intended_epoch: Epoch,
    ) {
        note_outgoing_message();
        note_published_epoch(intended_epoch);
    }

    async fn rotate_epoch(
        &mut self,
        new_epoch_info: BackendEpochInfo<NodeId, ProofsVerifier>,
        _new_era: Option<Era>,
    ) {
        // Notify tests that the backend rotated to a new epoch, carrying the
        // new epoch and membership size so tests can assert the new
        // membership was propagated to the backend.
        let BackendEpochInfo {
            membership, epoch, ..
        } = new_epoch_info;
        // Ignore send errors: not all tests subscribe to backend events, and
        // `rotate_epoch` is also called right before a retirement (no
        // subscriber).
        let _ = self.event_sender.send(TestBlendBackendEvent::EpochRotated {
            epoch,
            membership_size: membership.size(),
        });
    }

    async fn complete_epoch_transition(&mut self) {
        // Notify tests that the backend completed the epoch transition.
        self.event_sender
            .send(TestBlendBackendEvent::EpochTransitionCompleted)
            .unwrap();
    }

    fn listen_to_incoming_messages(
        &mut self,
    ) -> Pin<Box<dyn Stream<Item = (EncapsulatedMessageWithVerifiedPublicHeader, Epoch)> + Send>>
    {
        unimplemented!()
    }

    async fn network_info(&self) -> Option<NetworkInfo<NodeId>> {
        unimplemented!()
    }
}

impl TestBlendBackend {
    /// Subscribes to backend test events.
    pub fn subscribe_to_events(&self) -> broadcast::Receiver<TestBlendBackendEvent> {
        self.event_sender.subscribe()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestBlendBackendEvent {
    EpochTransitionCompleted,
    /// Emitted when the backend is rotated to a new epoch.
    EpochRotated {
        epoch: Epoch,
        membership_size: usize,
    },
}

/// Waits for the given event to be received on the provided channel.
/// All other events are ignored.
///
/// It panics if the channel is lagged or closed.
pub async fn wait_for_blend_backend_event(
    receiver: &mut broadcast::Receiver<TestBlendBackendEvent>,
    event: TestBlendBackendEvent,
) {
    loop {
        let received_event = receiver
            .recv()
            .await
            .expect("channel shouldn't be closed or lagged");
        if received_event == event {
            return;
        }
    }
}

thread_local! {
    /// Installed by [`record_outgoing_messages`] for the duration of a test.
    static OUTGOING_MESSAGES: RefCell<Option<mpsc::UnboundedSender<()>>> =
        const { RefCell::new(None) };

    /// Installed by [`published_epochs_recorder`] for the duration of a test.
    static PUBLISHED_EPOCHS: RefCell<Option<mpsc::UnboundedSender<Epoch>>> =
        const { RefCell::new(None) };
}

/// Starts recording every message the service sends onwards, whether it goes
/// to a Blend peer through the backend or to a local service through the
/// dispatcher.
pub fn outgoing_messages_recorder() -> mpsc::UnboundedReceiver<()> {
    let (sender, receiver) = mpsc::unbounded_channel();
    OUTGOING_MESSAGES.with_borrow_mut(|recorder| *recorder = Some(sender));
    receiver
}

fn note_outgoing_message() {
    OUTGOING_MESSAGES.with_borrow(|recorder| {
        if let Some(sender) = recorder.as_ref() {
            let _ = sender.send(());
        }
    });
}

/// Records the epoch each message is published under, which is what tells a
/// transitioning epoch's release apart from the current one's. Separate from
/// [`outgoing_messages_recorder`], which also counts payloads handed to the
/// local dispatcher and so has no epoch to report.
pub fn published_epochs_recorder() -> mpsc::UnboundedReceiver<Epoch> {
    let (sender, receiver) = mpsc::unbounded_channel();
    PUBLISHED_EPOCHS.with_borrow_mut(|recorder| *recorder = Some(sender));
    receiver
}

fn note_published_epoch(intended_epoch: Epoch) {
    PUBLISHED_EPOCHS.with_borrow(|recorder| {
        if let Some(sender) = recorder.as_ref() {
            let _ = sender.send(intended_epoch);
        }
    });
}

pub struct TestPayloadDispatcher;

#[async_trait]
impl<RuntimeServiceId> PayloadDispatcher<RuntimeServiceId> for TestPayloadDispatcher
where
    RuntimeServiceId: 'static,
{
    type Backend = TestNetworkBackend;
    type ChainNetworkService = TestChainNetworkService<RuntimeServiceId>;
    type MempoolService = TestMempoolService<RuntimeServiceId>;
    type Settings = ();

    fn new(
        _network_relay: OutboundRelay<BackendNetworkMsg<Self::Backend, RuntimeServiceId>>,
        _mempool_relay: OutboundRelay<<Self::MempoolService as ServiceData>::Message>,
        _chain_network_relay: OutboundRelay<<Self::ChainNetworkService as ServiceData>::Message>,
        (): Self::Settings,
        _current_era: Era,
    ) -> Self {
        Self
    }

    async fn rotate_era(&mut self, _era: Era) {}

    async fn complete_era_transition(&mut self, _ended_era: Era) {}

    async fn dispatch(&self, _payload: DataPayload, _era: Era) {
        note_outgoing_message();
    }

    async fn observe_broadcasts(&self) -> BoxStream<'static, DataPayload> {
        stream::empty().boxed()
    }
}

pub struct TestNetworkBackend {
    pubsub_sender: broadcast::Sender<()>,
}

#[async_trait]
impl<RuntimeServiceId> NetworkBackend<RuntimeServiceId> for TestNetworkBackend {
    type Settings = ();
    type Message = ();
    type PubSubEvent = ();
    type ChainSyncEvent = ();

    fn new(
        _config: Self::Settings,
        _current_era: Era,
        _overwatch_handle: OverwatchHandle<RuntimeServiceId>,
    ) -> Self {
        let (pubsub_sender, _) = broadcast::channel(CHANNEL_SIZE);
        Self { pubsub_sender }
    }

    async fn process(&self, _msg: Self::Message) {}

    async fn rotate_era(&mut self, _era: Era) {}

    async fn complete_era_transition(&mut self, _ended_era: Era) {}

    async fn subscribe_to_pubsub(
        &mut self,
        _: std::collections::HashSet<String>,
    ) -> BroadcastStream<Self::PubSubEvent> {
        BroadcastStream::new(self.pubsub_sender.subscribe())
    }

    async fn subscribe_to_chainsync(&mut self) -> ReceiverStream<Self::ChainSyncEvent> {
        ReceiverStream::new(mpsc::channel(CHANNEL_SIZE).1)
    }
}

#[expect(clippy::type_complexity, reason = "a test utility")]
pub fn dummy_overwatch_resources<BackendSettings, NetworkSettings, RuntimeServiceId>() -> (
    OverwatchHandle<RuntimeServiceId>,
    mpsc::Receiver<OverwatchCommand<RuntimeServiceId>>,
    StateUpdater<Option<RecoveryServiceState<BackendSettings, NetworkSettings>>>,
    watch::Receiver<Option<RecoveryServiceState<BackendSettings, NetworkSettings>>>,
) {
    let (cmd_sender, cmd_receiver) = mpsc::channel(CHANNEL_SIZE);
    let handle =
        OverwatchHandle::<RuntimeServiceId>::new(tokio::runtime::Handle::current(), cmd_sender);
    let (state_sender, state_receiver) = watch::channel(None);
    let state_updater = StateUpdater::<
        Option<RecoveryServiceState<BackendSettings, NetworkSettings>>,
    >::new(Arc::new(state_sender));

    (handle, cmd_receiver, state_updater, state_receiver)
}

pub fn new_crypto_processor<CorePoQGenerator>(
    settings: EpochCryptographicProcessorSettings,
    epoch_info: &CoreEpochPublicInfo<NodeId>,
    core_poq_generator: CorePoQGenerator,
) -> CoreCryptographicProcessor<
    NodeId,
    CorePoQGenerator,
    MockCoreAndLeaderProofsGenerator,
    MockProofsVerifier,
> {
    CoreCryptographicProcessor::new(
        epoch_info.membership.clone(),
        settings,
        PoQVerificationInputsMinusSigningKey {
            core: epoch_info.poq_core_public_inputs,
            leader: epoch_info.poq_leadership_public_inputs,
            pow: PowInputs::disabled(),
        },
        core_poq_generator,
        epoch_info.epoch,
    )
}

/// The [`BackendEpochInfo`] the service hands to the backend for an epoch,
/// including the `PoQ` verifier the backend uses to check received messages.
pub fn backend_epoch_info(
    public_info: &CoreEpochPublicInfo<NodeId>,
) -> BackendEpochInfo<NodeId, MockProofsVerifier> {
    BackendEpochInfo {
        membership: public_info.membership.clone(),
        epoch: public_info.epoch,
        proofs_verifier: MockProofsVerifier::new(PoQVerificationInputsMinusSigningKey {
            core: public_info.poq_core_public_inputs,
            leader: public_info.poq_leadership_public_inputs,
            pow: PowInputs::disabled(),
        }),
    }
}

pub fn new_epoch_info(
    epoch: Epoch,
    membership: Membership<NodeId>,
    settings: &BlendConfig,
) -> CoreEpochPublicInfo<NodeId> {
    let core_quota = settings.epoch_core_quota(NonZeroUsize::new(membership.size()).unwrap());
    CoreEpochPublicInfo {
        poq_pow_public_inputs: PowInputs::disabled(),
        epoch,
        membership,
        poq_core_public_inputs: CoreInputs {
            zk_root: ZkHash::ZERO,
            quota: core_quota,
        },
        poq_leadership_public_inputs: LeaderInputs {
            pol_eligible_aged: ZkHash::ZERO,
            pol_epoch_nonce: fr_from_bytes_unchecked(&epoch.into_inner().to_le_bytes()),
            message_quota: settings.data_message_quotas.leadership(),
            lottery_0: Fr::ZERO,
            lottery_1: Fr::ZERO,
            pol_window_first_slot: 0,
            pol_window_last_slot: 0,
        },
    }
}

/// Dummy secret `PoL` leadership inputs, for tests that exercise the
/// secret/public epoch-info coordination without needing valid proofs.
pub fn dummy_pol_private_inputs() -> ProofOfLeadershipQuotaInputs {
    ProofOfLeadershipQuotaInputs {
        slot: 1,
        note_value: 1,
        note_nonce: ZkHash::ZERO,
        commitment_aged_path_and_selectors: [(ZkHash::ZERO, false); _],
        low_leaf_aged_nullifier: ZkHash::ZERO,
        low_leaf_aged_next_nullifier: ZkHash::ZERO,
        low_leaf_aged_path_and_selectors: [(ZkHash::ZERO, false); _],
        set_aged_path_and_selectors: [(ZkHash::ZERO, false); _],
        nullifier_key: ZkHash::ZERO,
        staking_secret_key: ZkHash::ZERO,
    }
}

pub fn scheduler_epoch_info(public_info: &CoreEpochPublicInfo<NodeId>) -> SchedulerEpochInfo {
    SchedulerEpochInfo {
        core_quota: public_info.poq_core_public_inputs.quota,
        epoch: public_info.epoch,
    }
}

pub fn reward_epoch_info(public_info: &CoreEpochPublicInfo<NodeId>) -> reward::EpochInfo {
    reward::EpochInfo::new(
        public_info.epoch,
        &public_info.poq_leadership_public_inputs.pol_epoch_nonce,
        public_info
            .membership
            .size()
            .try_into()
            .expect("num_core_nodes must fit into u64"),
        public_info.poq_core_public_inputs.quota,
        1,
    )
}

thread_local! {
    /// Records the epochs for which [`MockCoreAndLeaderProofsGenerator::set_epoch_private`]
    /// was called, so tests can assert that the secret `PoL` info was applied to
    /// the expected generator. Reliable because `#[tokio::test]` uses a
    /// single-threaded runtime, so the value is test-isolated.
    static SET_EPOCH_PRIVATE_CALLS: RefCell<Vec<Epoch>> = const { RefCell::new(Vec::new()) };
}

/// Clears the record of `set_epoch_private` calls. Call before the code under
/// test to isolate the calls of interest.
pub fn reset_set_epoch_private_calls() {
    SET_EPOCH_PRIVATE_CALLS.with(|calls| calls.borrow_mut().clear());
}

/// Returns the epochs for which `set_epoch_private` has been called since the
/// last reset, in call order.
pub fn recorded_set_epoch_private_calls() -> Vec<Epoch> {
    SET_EPOCH_PRIVATE_CALLS.with(|calls| calls.borrow().clone())
}

pub struct MockCoreAndLeaderProofsGenerator(ZkHash);

#[async_trait]
impl<CorePoQGenerator> CoreLeaderAndPowProofsGenerator<CorePoQGenerator>
    for MockCoreAndLeaderProofsGenerator
{
    fn new(
        settings: ProofsGeneratorSettings,
        _starting_key_index: KeyIndex,
        _core_proof_of_quota_generator: CorePoQGenerator,
    ) -> Self {
        Self(settings.public_inputs.leader.pol_epoch_nonce)
    }

    fn set_epoch_private(&mut self, _: WinningPolInfoStream, target_epoch: Epoch) {
        SET_EPOCH_PRIVATE_CALLS.with(|calls| calls.borrow_mut().push(target_epoch));
    }

    async fn get_next_core_proof(&mut self) -> Option<BlendLayerProof> {
        Some(epoch_based_dummy_proofs(self.0))
    }

    async fn get_next_leader_proof(&mut self) -> Option<BlendLayerProof> {
        Some(epoch_based_dummy_proofs(self.0))
    }

    async fn get_next_pow_proof(&mut self) -> Option<BlendLayerProof> {
        Some(epoch_based_dummy_proofs(self.0))
    }
}

#[derive(Debug, Clone)]
pub struct MockProofsVerifier(ZkHash);

thread_local! {
    /// The number of proofs of quota every [`MockProofsVerifier`] of this
    /// thread has verified.
    static POQ_VERIFICATIONS: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

impl MockProofsVerifier {
    /// Returns the number of proofs of quota verified on this thread since the
    /// last call, and resets it.
    pub fn take_poq_verifications() -> u64 {
        POQ_VERIFICATIONS.with(|count| count.replace(0))
    }
}

impl ProofsVerifier for MockProofsVerifier {
    type Error = ();

    fn new(public_inputs: PoQVerificationInputsMinusSigningKey) -> Self {
        Self(public_inputs.leader.pol_epoch_nonce)
    }

    fn verify_proof_of_quota(
        &self,
        proof: ProofOfQuota,
        _signing_key: &Ed25519PublicKey,
    ) -> Result<VerifiedProofOfQuota, Self::Error> {
        POQ_VERIFICATIONS.with(|count| count.set(count.get() + 1));
        let expected_proof = epoch_based_dummy_proofs(self.0).proof_of_quota;
        if proof == expected_proof {
            Ok(expected_proof)
        } else {
            Err(())
        }
    }

    fn verify_proof_of_selection(
        &self,
        proof: ProofOfSelection,
        _inputs: &VerifyInputs,
    ) -> Result<VerifiedProofOfSelection, Self::Error> {
        let expected_proof = epoch_based_dummy_proofs(self.0).proof_of_selection;
        if proof == expected_proof {
            Ok(expected_proof)
        } else {
            Err(())
        }
    }
}

pub fn epoch_based_dummy_proofs(epoch: ZkHash) -> BlendLayerProof {
    let epoch_bytes = fr_to_bytes(&epoch);
    BlendLayerProof {
        proof_of_quota: VerifiedProofOfQuota::from_bytes_unchecked({
            let mut bytes = [0u8; _];
            bytes[..epoch_bytes.len()].copy_from_slice(&epoch_bytes);
            bytes
        }),
        proof_of_selection: VerifiedProofOfSelection::from_bytes_unchecked({
            let mut bytes = [0u8; _];
            bytes[..epoch_bytes.len()].copy_from_slice(&epoch_bytes);
            bytes
        }),
        ephemeral_signing_key: UnsecuredEd25519Key::generate_with_chacha_rng(),
    }
}

pub struct MockKmsAdapter;

impl<RuntimeServiceId> KmsPoQAdapter<RuntimeServiceId> for MockKmsAdapter {
    type CorePoQGenerator = ();
    // Required by the Blend core service.
    type KeyId = String;

    fn core_poq_generator(
        &self,
        _key_id: Self::KeyId,
        _core_path_and_selectors: Box<CorePathAndSelectors>,
    ) -> Self::CorePoQGenerator {
    }
}

pub fn sdp_relay() -> (OutboundRelay<SdpMessage>, mpsc::Receiver<SdpMessage>) {
    let (sender, receiver) = mpsc::channel(10);
    (OutboundRelay::new(sender), receiver)
}
