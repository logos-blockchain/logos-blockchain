mod command;
pub mod config;
pub(crate) mod swarm;

pub use lb_libp2p::{
    PeerId,
    libp2p::gossipsub::{Message, TopicHash},
};
use lb_log_targets::network_service;
use lb_time::Era;
use lb_utils::tokio::task::spawn_on;
use overwatch::overwatch::handle::OverwatchHandle;
use rand::rngs::ChaCha20Rng;
use tokio::sync::{broadcast, broadcast::Sender, mpsc};
use tokio_stream::wrappers::BroadcastStream;

use self::swarm::SwarmHandler;
pub use self::{
    command::{
        ChainSyncCommand, Command, Dial, DiscoveryCommand, Libp2pInfo, NetworkCommand,
        PubSubCommand,
    },
    config::{Libp2pConfig, Libp2pEraConfig},
    swarm::ChainSyncDownload,
};
use super::NetworkBackend;
use crate::message::ChainSyncEvent;

const LOG_TARGET: &str = network_service::backends::libp2p::ROOT;

pub struct Libp2p {
    pubsub_events_tx: Sender<Message>,
    chainsync_events_tx: Sender<ChainSyncEvent>,
    commands_tx: mpsc::Sender<Command>,
}
const BUFFER_SIZE: usize = 64;

#[async_trait::async_trait]
impl<RuntimeServiceId> NetworkBackend<RuntimeServiceId> for Libp2p {
    type Settings = Libp2pConfig;
    type Message = Command;
    type PubSubEvent = Message;
    type ChainSyncEvent = ChainSyncEvent;

    fn new(
        config: Self::Settings,
        current_era: Era,
        overwatch_handle: OverwatchHandle<RuntimeServiceId>,
    ) -> Self {
        let rng: ChaCha20Rng = rand::make_rng();
        let (commands_tx, commands_rx) = mpsc::channel(BUFFER_SIZE);

        let (pubsub_events_tx, _) = broadcast::channel(BUFFER_SIZE);
        let (chainsync_events_tx, _) = broadcast::channel(BUFFER_SIZE);

        let initial_peers = config.initial_peers.clone();

        let mut swarm_handler = SwarmHandler::new(
            config,
            current_era,
            commands_tx.clone(),
            commands_rx,
            pubsub_events_tx.clone(),
            chainsync_events_tx.clone(),
            rng,
        );

        spawn_on(
            overwatch_handle.runtime(),
            "logos/network/libp2p-swarm",
            async move {
                swarm_handler.run(initial_peers).await;
            },
        );

        Self {
            pubsub_events_tx,
            chainsync_events_tx,
            commands_tx,
        }
    }

    async fn process(&self, msg: Self::Message) {
        if let Err(e) = self.commands_tx.send(msg).await {
            tracing::error!(
                target: LOG_TARGET,
                "failed to send command to logos-blockchain-libp2p: {e:?}"
            );
        }
    }

    async fn rotate_era(&mut self, era: Era) {
        if let Err(e) = self.commands_tx.send(Command::StartNewEra(era)).await {
            tracing::error!(
                target: LOG_TARGET,
                "failed to send command to logos-blockchain-libp2p: {e:?}"
            );
        }
    }

    async fn complete_era_transition(&mut self, ended_era: Era) {
        if let Err(e) = self
            .commands_tx
            .send(Command::CompleteEraTransition(ended_era))
            .await
        {
            tracing::error!(
                target: LOG_TARGET,
                "failed to send command to logos-blockchain-libp2p: {e:?}"
            );
        }
    }

    async fn subscribe_to_pubsub(&mut self) -> BroadcastStream<Self::PubSubEvent> {
        BroadcastStream::new(self.pubsub_events_tx.subscribe())
    }

    async fn subscribe_to_chainsync(&mut self) -> BroadcastStream<Self::ChainSyncEvent> {
        BroadcastStream::new(self.chainsync_events_tx.subscribe())
    }
}
