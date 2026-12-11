use std::{
    fmt::{Debug, Display},
    hash::Hash,
    marker::PhantomData,
};

use async_trait::async_trait;
use futures::{StreamExt as _, stream::FuturesUnordered};
pub use lb_blend::message::{crypto::proofs::RealProofsVerifier, encap::ProofsVerifier};
use lb_blend::scheduling::{
    epoch::{EpochEvent, EpochEventStream},
    stream::UninitializedFirstReadyStream,
};
use lb_chain_service::api::{CryptarchiaServiceApi, CryptarchiaServiceData};
use lb_core::{
    mantle::Value,
    sdp::{Locator, ProviderId, ServiceType},
};
use lb_groth16::fr_to_bytes;
use lb_key_management_system_service::{
    api::KmsServiceApi,
    keys::{Ed25519PublicKey, PublicKeyEncoding, ZkPublicKey},
};
use lb_log_targets::blend;
use lb_network_service::NetworkService;
use lb_sdp_service::{
    DeclarationRequest, SdpMessage, SdpServiceApi, SdpSubmission, api::Error as SdpError,
};
use lb_services_utils::wait_until_services_are_ready;
use lb_time_service::TimeService;
use lb_wallet_service::api::{WalletApi, WalletServiceData};
use overwatch::{
    DynError, OpaqueServiceResourcesHandle,
    services::{
        AsServiceId, ServiceCore, ServiceData,
        resources::ServiceResourcesHandle,
        state::{NoOperator, NoState},
    },
};
use tracing::{debug, error, info};

use crate::{
    api::ApiError,
    broadcast::service_components::ServiceComponents as BroadcastServiceComponents,
    core::{
        dispatcher::PayloadDispatcher as PayloadDispatcherTrait,
        service_components::{
            ChainNetworkOfService, MempoolOfService, NetworkBackendOfService,
            ServiceComponents as CoreServiceComponents,
        },
    },
    edge::service_components::ServiceComponents as EdgeServiceComponents,
    kms::PreloadKmsService,
    membership::node_id,
    message::{ProxyServiceMessage, ServiceMessage},
    mode::ModeMembership,
    orchestrator::Instance,
    settings::OrchestratorSettings,
};

pub mod api;
pub mod broadcast;
pub mod core;
pub mod delivery;
pub mod edge;
pub mod epoch;
pub mod epoch_info;
pub mod membership;
pub mod message;
pub(crate) mod metrics;
pub mod settings;

mod kms;
mod mode;
mod orchestrator;
mod pending;
mod service_components;
pub use self::{mode::Mode, service_components::ServiceComponents};

#[cfg(test)]
mod test_utils;

const LOG_TARGET: &str = blend::service::ROOT;

pub struct BlendService<
    CoreService,
    EdgeService,
    BroadcastService,
    SdpService,
    WalletService,
    RuntimeServiceId,
> where
    CoreService: ServiceData + CoreServiceComponents<RuntimeServiceId>,
    EdgeService: EdgeServiceComponents,
{
    service_resources_handle: OpaqueServiceResourcesHandle<Self, RuntimeServiceId>,
    _phantom: PhantomData<(
        CoreService,
        EdgeService,
        BroadcastService,
        SdpService,
        WalletService,
    )>,
}

impl<CoreService, EdgeService, BroadcastService, SdpService, WalletService, RuntimeServiceId>
    ServiceData
    for BlendService<
        CoreService,
        EdgeService,
        BroadcastService,
        SdpService,
        WalletService,
        RuntimeServiceId,
    >
where
    CoreService: ServiceData + CoreServiceComponents<RuntimeServiceId>,
    EdgeService: EdgeServiceComponents,
{
    type Settings = OrchestratorSettings;
    type State = NoState<Self::Settings>;
    type StateOperator = NoOperator<Self::State>;
    type Message = ProxyServiceMessage<CoreService::Message>;
}

#[expect(
    clippy::too_many_lines,
    reason = "One linear bootstrap, then the mode loop."
)]
#[async_trait]
impl<CoreService, EdgeService, BroadcastService, SdpService, WalletService, RuntimeServiceId>
    ServiceCore<RuntimeServiceId>
    for BlendService<
        CoreService,
        EdgeService,
        BroadcastService,
        SdpService,
        WalletService,
        RuntimeServiceId,
    >
where
    CoreService: ServiceData<Message = ServiceMessage<CoreService::NodeId>>
        + CoreServiceComponents<
            RuntimeServiceId,
            PayloadDispatcher: PayloadDispatcherTrait<RuntimeServiceId> + Send + Sync + 'static,
            NodeId: Clone + Debug + Hash + Eq + Send + Sync + node_id::TryFrom + 'static,
        > + Send
        + 'static,
    // The core and edge services are tied to the same message type, so a node
    // cannot be wired up with two modes that answer different requests.
    EdgeService: ServiceData<Message = CoreService::Message>
        + EdgeServiceComponents<
            ChainService: CryptarchiaServiceData<Tx: Send>,
            TimeBackend: lb_time_service::backends::TimeBackend + Send,
        > + Send
        + 'static,
    BroadcastService: ServiceData<Message = CoreService::Message>
        + BroadcastServiceComponents<
            ChainService = <EdgeService as EdgeServiceComponents>::ChainService,
            TimeBackend = <EdgeService as EdgeServiceComponents>::TimeBackend,
        > + Send
        + 'static,
    SdpService: ServiceData<Message = SdpMessage> + Send,
    WalletService: WalletServiceData + Send,
    RuntimeServiceId: AsServiceId<Self>
        + AsServiceId<CoreService>
        + AsServiceId<EdgeService>
        + AsServiceId<BroadcastService>
        + AsServiceId<<EdgeService as EdgeServiceComponents>::ChainService>
        + AsServiceId<
            TimeService<<EdgeService as EdgeServiceComponents>::TimeBackend, RuntimeServiceId>,
        > + AsServiceId<PreloadKmsService<RuntimeServiceId>>
        + AsServiceId<
            NetworkService<
                NetworkBackendOfService<CoreService, RuntimeServiceId>,
                <EdgeService as EdgeServiceComponents>::TimeBackend,
                RuntimeServiceId,
            >,
        > + AsServiceId<MempoolOfService<CoreService, RuntimeServiceId>>
        + AsServiceId<ChainNetworkOfService<CoreService, RuntimeServiceId>>
        + AsServiceId<SdpService>
        + AsServiceId<WalletService>
        + Debug
        + Display
        + Clone
        + Send
        + Sync
        + Unpin
        + 'static,
{
    fn init(
        service_resources_handle: OpaqueServiceResourcesHandle<Self, RuntimeServiceId>,
        _initial_state: Self::State,
    ) -> Result<Self, DynError> {
        Ok(Self {
            service_resources_handle,
            _phantom: PhantomData,
        })
    }

    async fn run(mut self) -> Result<(), DynError> {
        let Self {
            service_resources_handle:
                ServiceResourcesHandle {
                    ref mut inbound_relay,
                    ref overwatch_handle,
                    ref settings_handle,
                    ref status_updater,
                    ..
                },
            ..
        } = self;

        let OrchestratorSettings {
            non_ephemeral_signing_key_id,
            zk_secret_key_kms_id,
            era_schedule,
        } = settings_handle.notifier().get_updated_settings();

        wait_until_services_are_ready!(
            &overwatch_handle,
            None,
            PreloadKmsService<_>,
            <EdgeService as EdgeServiceComponents>::ChainService,
            SdpService
        )
        .await?;

        let sdp_service_api =
            SdpServiceApi::<SdpService>::from_overwatch_handle(overwatch_handle).await;
        let wallet_api = WalletApi::<WalletService, RuntimeServiceId>::new(
            overwatch_handle.relay::<WalletService>().await?,
        );

        let kms = KmsServiceApi::<PreloadKmsService<_>, RuntimeServiceId>::new(
            overwatch_handle.relay::<PreloadKmsService<_>>().await?,
        );

        let zk_id = kms::zk_id(&kms, zk_secret_key_kms_id.clone()).await;
        // The public key of the notes of the same key, which its wallet spends.
        let PublicKeyEncoding::Zk(zk_public_key) = Box::pin(kms.public_key(zk_secret_key_kms_id))
            .await
            .expect("ZK public key for provided ID should be stored in KMS.")
        else {
            panic!("Key with specified ID is not a ZK key.");
        };

        let PublicKeyEncoding::Ed25519(non_ephemeral_signing_key_public) =
            Box::pin(kms.public_key(non_ephemeral_signing_key_id))
                .await
                .expect("KMS does not have key with the specified ID.")
        else {
            panic!("Non-ephemeral signing key must be an Ed25519 key");
        };

        // Wait until the chain becomes Online mode before subscribing to
        // memberships. Chain service provides the correct epoch state
        // only after the chain becomes Online.
        let chain_api =
            CryptarchiaServiceApi::<<EdgeService as EdgeServiceComponents>::ChainService>::from_overwatch_handle(
                overwatch_handle,
            )
            .await;
        info!(target: LOG_TARGET, "Waiting for chain to become Online mode");
        chain_api
            .wait_until_chain_becomes_online()
            .await
            .expect("Waiting for chain to be online should succeed");
        info!(target: LOG_TARGET, "Chain is now Online.");

        let membership_with_epoch_number_stream = membership::chain::subscribe::<
            <EdgeService as EdgeServiceComponents>::ChainService,
            CoreService::NodeId,
            <EdgeService as EdgeServiceComponents>::TimeBackend,
            RuntimeServiceId,
        >(
            overwatch_handle,
            non_ephemeral_signing_key_public,
            // We don't need to generate secret zk info in the orchestrator service, so we
            // ignore the secret key at this level.
            None,
            "blend_orchestrator_service",
        )
        .await
        // We take only the epoch and its membership from the epoch stream since the
        // proxy service does not need anything else.
        .map(|(epoch_state, membership_info)| (epoch_state.epoch, membership_info));
        let ((epoch, membership_info), remaining_membership_stream) =
            UninitializedFirstReadyStream::new(membership_with_epoch_number_stream)
                .first()
                .await
                .expect("The current epoch state must be ready");
        let mut remaining_membership_stream = EpochEventStream::new(
            remaining_membership_stream,
            era_schedule
                .at_epoch(epoch)
                .parameters
                .epoch_transition_period,
        );

        info!(
            target: LOG_TARGET,
            members = membership_info.membership.size(),
            "current membership is ready",
        );

        // The mode of an epoch follows from its membership and the minimum
        // network size of its era.
        let mut era_minimum_network_size =
            era_schedule.at_epoch(epoch).parameters.minimum_network_size;
        // Submitted payloads are checked against the payload body size of the
        // era of the current epoch.
        let mut era_payload_body_size = era_schedule.at_epoch(epoch).parameters.payload_body_size;
        let mut instance =
            Instance::<CoreService, EdgeService, BroadcastService, RuntimeServiceId>::new(
                ModeMembership::resolve(membership_info, era_minimum_network_size).mode(),
                overwatch_handle,
            )
            .await?;

        status_updater.notify_ready();
        info!(
            target: LOG_TARGET,
            "Service '{}' is ready.",
            <RuntimeServiceId as AsServiceId<Self>>::SERVICE_ID
        );

        // A declaration takes a proof, so the loop polls declarations along
        // with its other inputs, for payloads not to wait for them.
        let mut declarations = FuturesUnordered::new();

        loop {
            tokio::select! {
                Some(epoch_event) = remaining_membership_stream.next() => {
                    debug!(target: LOG_TARGET, ?epoch_event, "received epoch event");
                    let epoch_event = match epoch_event {
                        EpochEvent::NewEpoch((epoch, membership_info)) => {
                            let era_settings = era_schedule.at_epoch(epoch).parameters;
                            era_minimum_network_size = era_settings.minimum_network_size;
                            era_payload_body_size = era_settings.payload_body_size;
                            // The transition out of this epoch lasts its era's period. For same-era epoch events, this is a no-op.
                            remaining_membership_stream.set_transition_period(era_settings.epoch_transition_period);
                            EpochEvent::NewEpoch(membership_info)
                        }
                        EpochEvent::TransitionPeriodExpired => EpochEvent::TransitionPeriodExpired,
                    };
                    instance = instance
                        .handle_epoch_event(epoch_event, overwatch_handle, era_minimum_network_size)
                        .await?;
                },
                Some(message) = inbound_relay.next() => {
                    match message {
                        ProxyServiceMessage::JoinAsCore { locator, amount, reply } => {
                            if declarations.is_empty() {
                                let declaration = submit_blend_sdp_declaration(
                                    &sdp_service_api,
                                    &wallet_api,
                                    locator,
                                    amount,
                                    non_ephemeral_signing_key_public,
                                    zk_id,
                                    zk_public_key,
                                );
                                declarations.push(async move {
                                    reply.send(declaration.await).unwrap_or_else(|e| {
                                        debug!(target: LOG_TARGET, "Failed to send JoinAsCore reply: {e:?}");
                                    });
                                });
                            } else {
                                // SDP takes declarations one at a time anyway: one more
                                // would only wait in line.
                                let busy = SdpError::Other("a declaration is already under way".into());
                                reply.send(Err(busy)).unwrap_or_else(|e| {
                                    debug!(target: LOG_TARGET, "Failed to send JoinAsCore reply: {e:?}");
                                });
                            }
                        },
                        ProxyServiceMessage::GetZkId { reply } => {
                            reply.send(zk_id).unwrap_or_else(|e| {
                                debug!(target: LOG_TARGET, "Failed to send GetZkId reply: {e:?}");
                            });
                        },
                        ProxyServiceMessage::Blend { payload, reply } => {
                            let processing_result = match payload.validate_size(era_payload_body_size) {
                                Ok(()) => instance
                                    .handle_inbound_message(ServiceMessage::Blend(payload))
                                    .await
                                    .map_err(|e| {
                                        error!(target: LOG_TARGET, "Failed to handle inbound message: {e:?}");
                                        ApiError::CommsFailure(format!("{e} while handing a payload to Blend"))
                                    }),
                                Err(error) => Err(error.into()),
                            };
                            reply.send(processing_result).unwrap_or_else(|e| {
                                debug!(target: LOG_TARGET, "Failed to send Blend reply: {e:?}");
                            });
                        },
                        ProxyServiceMessage::Inner(inner_message) => {
                            if let Err(e) = instance.handle_inbound_message(inner_message).await {
                                error!(target: LOG_TARGET, "Failed to handle inbound message: {e:?}");
                            }
                        },
                    }
                },
                Some(()) = declarations.next() => {},
            }
        }
    }
}

async fn submit_blend_sdp_declaration<SdpService, WalletService, RuntimeServiceId>(
    sdp_service_api: &SdpServiceApi<SdpService>,
    wallet_api: &WalletApi<WalletService, RuntimeServiceId>,
    locator: Locator,
    amount: Value,
    non_ephemeral_signing_key_public: Ed25519PublicKey,
    zk_id: ZkPublicKey,
    note_pk: ZkPublicKey,
) -> Result<SdpSubmission, SdpError>
where
    SdpService: ServiceData<Message = SdpMessage>,
    WalletService: WalletServiceData,
    RuntimeServiceId: AsServiceId<WalletService> + Debug + Display + Sync,
{
    let known_addresses = wallet_api
        .get_known_addresses()
        .await
        .map_err(DynError::from)?;
    if !known_addresses.contains(&note_pk) {
        let key = hex::encode(fr_to_bytes(note_pk.as_fr()));
        return Err(SdpError::Other(
            format!(
                "Blend note key {key} is missing from the node wallet. Add it to \
                 `wallet.known_keys` before joining as core."
            )
            .into(),
        ));
    }

    tracing::info!(
        target: LOG_TARGET,
        "Submitting Blend service declaration to SDP with locator {locator:?} and stake {amount}",
    );
    let sdp_declaration = DeclarationRequest {
        locators: locator.into(),
        provider_id: ProviderId(non_ephemeral_signing_key_public),
        service_type: ServiceType::BlendNetwork,
        zk_id,
        // The public key of the notes of the Blend key, which the node holds, so
        // its wallet can withdraw and spend the rewards; it is also the staking
        // key, the wallet staking with its nullifier key.
        note_pk,
        note_stake_pk: note_pk,
        amount,
    };
    sdp_service_api.post_declaration(sdp_declaration).await
}

#[cfg(test)]
mod tests {
    use std::fmt::{self, Formatter};

    use lb_groth16::Fr;
    use lb_wallet_service::{KnownAddress, KnownAddressKind, WalletMsg, WalletService};
    use overwatch::services::relay::OutboundRelay;
    use tokio::sync::mpsc;

    use super::*;

    #[derive(Debug)]
    struct TestRuntime;

    impl Display for TestRuntime {
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
            f.write_str("TestRuntime")
        }
    }

    type TestWallet = WalletService<(), (), (), (), TestRuntime>;

    impl AsServiceId<TestWallet> for TestRuntime {
        const SERVICE_ID: Self = Self;
    }

    struct TestSdp;

    impl ServiceData for TestSdp {
        type Settings = ();
        type State = NoState<Self::Settings>;
        type StateOperator = NoOperator<Self::State>;
        type Message = SdpMessage;
    }

    #[tokio::test]
    async fn blend_join_requires_the_wallet_to_track_the_note_key() {
        let tracked_key = ZkPublicKey::new(Fr::from(1u64));
        let untracked_key = ZkPublicKey::new(Fr::from(2u64));
        let zk_id = ZkPublicKey::new(Fr::from(3u64));
        let provider_key = Ed25519PublicKey::from_bytes(&[10; 32]).unwrap();
        let locator: Locator = "/ip4/127.0.0.1/udp/3000".parse().unwrap();

        let (wallet_sender, mut wallet_receiver) = mpsc::channel(1);
        let wallet_api =
            WalletApi::<TestWallet, TestRuntime>::new(OutboundRelay::new(wallet_sender));
        let wallet_task = tokio::spawn(async move {
            while let Some(WalletMsg::GetKnownAddresses { resp_tx }) = wallet_receiver.recv().await
            {
                resp_tx
                    .send(Ok(vec![KnownAddress {
                        public_key: tracked_key,
                        kind: KnownAddressKind::Account,
                    }]))
                    .unwrap();
            }
        });

        let (sdp_sender, mut sdp_receiver) = mpsc::channel(1);
        let sdp_api = SdpServiceApi::<TestSdp>::new(OutboundRelay::new(sdp_sender));
        let sdp_task = tokio::spawn(async move {
            let Some(SdpMessage::PostDeclaration {
                declaration,
                reply_channel,
            }) = sdp_receiver.recv().await
            else {
                panic!("expected a declaration");
            };
            let submission = SdpSubmission {
                declaration_id: declaration.id(),
                tx_id: None,
            };
            reply_channel.send(Ok(submission)).unwrap();

            declaration
        });

        let error = submit_blend_sdp_declaration(
            &sdp_api,
            &wallet_api,
            locator.clone(),
            1_000,
            provider_key,
            zk_id,
            untracked_key,
        )
        .await
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains(&hex::encode(fr_to_bytes(untracked_key.as_fr())))
        );

        let submission = submit_blend_sdp_declaration(
            &sdp_api,
            &wallet_api,
            locator,
            1_000,
            provider_key,
            zk_id,
            tracked_key,
        )
        .await
        .unwrap();

        let declaration = sdp_task.await.unwrap();
        assert_eq!(declaration.note_pk, tracked_key);
        assert_eq!(declaration.note_stake_pk, tracked_key);
        assert_eq!(submission.declaration_id, declaration.id());

        drop(wallet_api);
        wallet_task.await.unwrap();
    }
}
