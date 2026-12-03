use std::collections::HashMap;

use lb_core::{block::Block, mantle::transactions::TxEra};
use lb_cryptarchia_engine::time::EraSchedule;
use lb_libp2p::{
    ChainSyncSettings, IdentifySettings, KademliaSettings, SwarmConfig, config::CachingSettings,
    protocol_name::ProtocolScope,
};
use lb_network_service::{
    backends::libp2p::config::{Libp2pConfig, Libp2pEraConfig},
    config::NetworkConfig,
};
use libp2p::gossipsub::{IdentTopic, TopicHash};

use crate::{
    ValidatedTx,
    config::{deployment::EraDefinition, network::serde::Config},
};

pub mod serde;

/// Libp2p network config: the user-provided configuration, completed with the
/// protocol names derived from the deployment.
pub struct ServiceConfig {
    pub user: Config,
}

impl ServiceConfig {
    /// The settings of the network service on the chain that starts from the
    /// genesis block `genesis_id`: the user's, and in each era of `eras` the
    /// era's fork digest, chain sync protocol, largest block and topics.
    #[must_use]
    pub fn into_network_service_settings(
        self,
        chain: &ProtocolScope,
        eras: &EraSchedule<EraDefinition>,
    ) -> NetworkConfig<Libp2pConfig> {
        let user = self.user;
        NetworkConfig {
            backend: Libp2pConfig {
                initial_peers: user.backend.initial_peers,
                inner: SwarmConfig {
                    host: user.backend.swarm.host,
                    port: user.backend.swarm.port,
                    node_key: user.backend.swarm.node_key,
                    kad_protocol_name: chain.to_stream_protocol_with_name("kad"),
                    identify_protocol_name: chain.to_stream_protocol_with_name("identify"),
                    gossipsub_config: user.backend.swarm.gossipsub.into(),
                    kademlia_config: KademliaSettings {
                        caching: Some(
                            user.backend
                                .swarm
                                .kademlia
                                .cache_size
                                .map_or(CachingSettings::Disabled, |max_peers| {
                                    CachingSettings::Enabled { max_peers }
                                }),
                        ),
                        replication_factor: user.backend.swarm.kademlia.replication_factor,
                        parallelism: user.backend.swarm.kademlia.parallelism,
                        disjoint_query_paths: user.backend.swarm.kademlia.disjoint_query_paths,
                        max_packet_size: user.backend.swarm.kademlia.max_packet_size,
                        kbucket_inserts: user
                            .backend
                            .swarm
                            .kademlia
                            .kbucket_inserts
                            .map(Into::into),
                        periodic_bootstrap_interval: user
                            .backend
                            .swarm
                            .kademlia
                            .periodic_bootstrap_interval,
                        query_timeout: user.backend.swarm.kademlia.query_timeout,
                    },
                    identify_config: IdentifySettings {
                        agent_version: user.backend.swarm.identify.agent_version,
                        cache_size: user.backend.swarm.identify.cache_size,
                        hide_listen_addrs: user.backend.swarm.identify.hide_listen_addrs,
                        interval: user.backend.swarm.identify.interval,
                        push_listen_addr_updates: user
                            .backend
                            .swarm
                            .identify
                            .push_listen_addr_updates,
                    },
                    chain_sync_config: ChainSyncSettings {
                        peer_response_timeout: user.backend.swarm.chain_sync.peer_response_timeout,
                        max_inbound_requests: user.backend.swarm.chain_sync.max_inbound_requests,
                        inbound_download_stream_timeout: user
                            .backend
                            .swarm
                            .chain_sync
                            .inbound_download_stream_timeout,
                    },
                    nat_config: user.backend.swarm.nat.into(),
                    connection_limits_config: user.backend.swarm.connection_limits.into(),
                },
                era_schedule: eras.map(|era| {
                    let parameters = era.parameters.ruleset.parameters();
                    let fork = ProtocolScope::Fork(era.parameters.fork_digest);
                    // Chain sync serves a block in the encoding it is stored
                    // in, that of releases 0.3.1 to 0.3.6 in a legacy era.
                    let tx_era = if era.parameters.ruleset.is_legacy() {
                        TxEra::Legacy
                    } else {
                        TxEra::Master
                    };
                    Libp2pEraConfig {
                        fork_digest: era.parameters.fork_digest,
                        chain_sync_protocol_name: fork.to_stream_protocol_with_name("chainsync"),
                        chain_sync_max_block_size: Block::<ValidatedTx>::max_wire_size(
                            parameters.cryptarchia.block_limits(),
                            tx_era,
                        ),
                        max_data_size_by_topic: max_data_size_by_topic(
                            &fork.to_string_with_name("mempool"),
                            &fork.to_string_with_name("cryptarchia"),
                            parameters.cryptarchia.max_transactions_size as usize,
                            parameters.cryptarchia.max_proposal_size(),
                        ),
                    }
                }),
            },
        }
    }
}

/// The data limits of an era's topics, whose largest transaction takes
/// `max_transaction_size` bytes and largest block proposal
/// `max_proposal_size` bytes.
fn max_data_size_by_topic(
    transaction_topic: &str,
    proposal_topic: &str,
    max_transaction_size: usize,
    max_proposal_size: usize,
) -> HashMap<TopicHash, usize> {
    let mut limits: HashMap<TopicHash, usize> = HashMap::new();
    for (topic, required) in [
        (transaction_topic, max_transaction_size),
        (proposal_topic, max_proposal_size),
    ] {
        let topic = IdentTopic::new(topic).hash();
        limits
            .entry(topic)
            .and_modify(|existing| *existing = (*existing).max(required))
            .or_insert(required);
    }
    limits
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use lb_core::block::{BlockLimits, Proposal};
    use lb_libp2p::{
        PeerId,
        behaviour::gossipsub::configure_topic_size_limits,
        gossipsub::{self, RawMessage},
        identity::{self, ed25519},
    };

    use super::max_data_size_by_topic;

    /// The most bytes a transaction of the tests' era may take.
    const MAX_TRANSACTION_SIZE: usize = 2 * 1024 * 1024;

    /// The largest proposal of an era that allows four uncles.
    fn max_proposal_size() -> usize {
        Proposal::max_encoded_size(BlockLimits {
            max_uncles: 4,
            max_transactions: 1024,
            max_transactions_size: MAX_TRANSACTION_SIZE as u32,
        })
    }

    #[test]
    fn shared_application_topics_use_the_largest_data_limit() {
        let topic = "/shared/application/topic";
        let limits =
            max_data_size_by_topic(topic, topic, MAX_TRANSACTION_SIZE, max_proposal_size());
        let topic_hash = gossipsub::IdentTopic::new(topic).hash();

        assert_eq!(
            limits.get(&topic_hash),
            Some(&MAX_TRANSACTION_SIZE.max(max_proposal_size()))
        );
    }

    #[test]
    fn production_payload_maxima_fit_the_author_envelopes() {
        let node_key = ed25519::SecretKey::generate();
        let keypair = identity::Keypair::from(ed25519::Keypair::from(node_key));
        let author = PeerId::from(keypair.public());
        let limits = [
            (
                "/logos-blockchain-standalone-local/mempool/1.0.0",
                MAX_TRANSACTION_SIZE,
            ),
            (
                "/logos-blockchain-standalone-local/cryptarchia/1.0.0",
                max_proposal_size(),
            ),
        ];

        let config = configure_topic_size_limits(
            gossipsub::Config::default(),
            author,
            limits
                .iter()
                .map(|(topic, max_data_size)| {
                    (gossipsub::IdentTopic::new(*topic).hash(), *max_data_size)
                })
                .collect::<HashMap<_, _>>(),
        )
        .unwrap();

        for (topic, max_payload_size) in limits {
            let topic_hash = gossipsub::IdentTopic::new(topic).hash();
            let raw_message = RawMessage {
                source: Some(author),
                data: vec![0; max_payload_size],
                sequence_number: Some(u64::MAX),
                topic: topic_hash.clone(),
                signature: None,
                key: None,
                validated: true,
            };

            assert_eq!(
                config.max_transmit_size_for_topic(&topic_hash),
                raw_message.raw_protobuf_len()
            );
            let config = gossipsub::ConfigBuilder::from(config.clone())
                .validation_mode(gossipsub::ValidationMode::None)
                .build()
                .unwrap();
            let mut behaviour =
                gossipsub::Behaviour::<
                    gossipsub::IdentityTransform,
                    gossipsub::AllowAllSubscriptionFilter,
                >::new(gossipsub::MessageAuthenticity::Author(author), config)
                .unwrap();
            assert!(!matches!(
                behaviour.publish(gossipsub::IdentTopic::new(topic), vec![0; max_payload_size]),
                Err(gossipsub::PublishError::MessageTooLarge)
            ));
        }
    }
}
