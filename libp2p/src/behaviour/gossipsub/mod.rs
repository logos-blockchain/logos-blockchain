use std::{collections::HashMap, error::Error, hash::BuildHasher};

use blake2::{Blake2b, Digest as _, digest::consts::U32};
use lb_utils::net::MAX_WIRE_MESSAGE_SIZE;
use libp2p::{PeerId, gossipsub};

pub mod swarm_ext;

/// The most bytes of subscriptions and control messages the node accepts in one
/// RPC: libp2p's default, which earlier releases enforce too.
const MAX_CONTROL_MESSAGE_SIZE: usize = 16 * 1024;

/// The most message IDs the node advertises to a peer in one IHAVE, and asks a
/// peer for in one heartbeat: few enough for the IHAVE and the IWANT to fit in
/// [`MAX_CONTROL_MESSAGE_SIZE`]. libp2p doesn't keep them within it
/// (libp2p/rust-libp2p#6667), and peers reject an RPC that isn't.
const MAX_CONTROL_MESSAGE_IDS: usize = 400;

/// The gossipsub behaviour of a node publishing as `author`: `config` with the
/// payload limits of [`configure_topic_size_limits`] and the settings every
/// node shares.
pub(crate) fn new_behaviour(
    config: gossipsub::Config,
    author: PeerId,
    max_data_size_by_topic: HashMap<gossipsub::TopicHash, usize>,
) -> Result<gossipsub::Behaviour, Box<dyn Error + Send + Sync>> {
    let config = configure_topic_size_limits(config, author, max_data_size_by_topic)?;
    let config = gossipsub::ConfigBuilder::from(config)
        .validation_mode(gossipsub::ValidationMode::None)
        .message_id_fn(compute_message_id)
        // This is only the fallback for topics without an explicit
        // application-data limit; known topics retain their overrides.
        .max_transmit_size(MAX_WIRE_MESSAGE_SIZE)
        .max_control_messages_sent(MAX_CONTROL_MESSAGE_IDS)
        .max_control_message_size(MAX_CONTROL_MESSAGE_SIZE)
        .build()?;
    Ok(gossipsub::Behaviour::new(
        gossipsub::MessageAuthenticity::Author(author),
        config,
    )?)
}

/// Adds application payload limits to a Gossipsub config.
///
/// Gossipsub applies its per-topic limit differently on the send and receive
/// paths: outbound publish compares transformed data directly with the
/// configured limit, while inbound decoding compares the encoded protobuf
/// Message size. The current behaviour publishes with
/// `MessageAuthenticity::Author`, so the configured limit is derived from the
/// actual unsigned `RawMessage` representation containing the author, sequence
/// number, data, and raw topic. The supplied maximum is the size of already
/// serialized application data; this layer does not know which application
/// serializer produced it.
/// The node currently derives that author from its configured Ed25519 identity
/// and publishes unsigned messages without signature or key fields. Changes to
/// the authentication mode, signing, identity representation, public-key
/// inclusion, or data transform require revisiting this envelope calculation.
pub fn configure_topic_size_limits<S>(
    config: gossipsub::Config,
    author: PeerId,
    max_data_size_by_topic: HashMap<gossipsub::TopicHash, usize, S>,
) -> Result<gossipsub::Config, gossipsub::ConfigBuilderError>
where
    S: BuildHasher,
{
    let mut builder = gossipsub::ConfigBuilder::from(config);
    for (topic, max_data_size) in max_data_size_by_topic {
        let transmit_size = gossipsub_message_size(&topic, &author, max_data_size);
        builder.max_transmit_size_for_topic(transmit_size, topic);
    }

    builder.build()
}

fn gossipsub_message_size(
    topic: &gossipsub::TopicHash,
    author: &PeerId,
    max_data_size: usize,
) -> usize {
    gossipsub::RawMessage {
        source: Some(*author),
        data: vec![0; max_data_size],
        sequence_number: Some(u64::MAX),
        topic: topic.clone(),
        signature: None,
        key: None,
        validated: true,
    }
    .raw_protobuf_len()
}

/// Computes Blake2b-256 over the topic's byte length as a little-endian
/// `u64`, the topic bytes, and the payload. Including the topic scopes
/// deduplication to a single topic even though GossipSub shares its cache.
#[must_use]
pub fn compute_message_id(message: &gossipsub::Message) -> gossipsub::MessageId {
    let topic = message.topic.as_str().as_bytes();
    let mut hasher = Blake2b::<U32>::new();
    hasher.update((topic.len() as u64).to_le_bytes());
    hasher.update(topic);
    hasher.update(&message.data);
    gossipsub::MessageId::from(hasher.finalize().to_vec())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use futures::StreamExt as _;
    use lb_core::era::ForkDigest;
    use libp2p::{
        Swarm,
        gossipsub::{ConfigBuilder, MessageAuthenticity, PublishError, ValidationMode},
        swarm::SwarmEvent,
    };
    use libp2p_swarm_test::SwarmExt as _;
    use tokio::time::timeout;

    use super::*;
    use crate::protocol_name::ProtocolScope;

    fn author() -> PeerId {
        PeerId::random()
    }

    #[test]
    fn message_ids_are_scoped_to_topic() {
        let message = gossipsub::Message {
            source: None,
            data: b"hello".to_vec(),
            sequence_number: None,
            topic: gossipsub::IdentTopic::new("updates").hash(),
        };
        let message_id = compute_message_id(&message);
        let same_topic = gossipsub::Message {
            source: Some(author()),
            sequence_number: Some(1),
            ..message.clone()
        };
        let other_topic = gossipsub::Message {
            topic: gossipsub::IdentTopic::new("announcements").hash(),
            ..message
        };

        assert_eq!(message_id, compute_message_id(&same_topic));
        assert_ne!(message_id, compute_message_id(&other_topic));
    }

    #[test]
    fn topic_limit_is_derived_from_serialized_application_data_size() {
        let author = PeerId::random();
        let topic = gossipsub::IdentTopic::new("shared").hash();
        let max_data_size = 1024;
        let config = configure_topic_size_limits(
            gossipsub::Config::default(),
            author,
            HashMap::from([(topic.clone(), max_data_size)]),
        )
        .unwrap();

        assert_eq!(
            config.max_transmit_size_for_topic(&topic),
            gossipsub_message_size(&topic, &author, max_data_size)
        );
    }

    #[test]
    fn topic_limit_is_not_restricted_by_the_default_maximum() {
        let author = PeerId::random();
        let topic = gossipsub::IdentTopic::new("shared").hash();
        let max_data_size = MAX_WIRE_MESSAGE_SIZE;
        let config = configure_topic_size_limits(
            gossipsub::Config::default(),
            author,
            HashMap::from([(topic.clone(), max_data_size)]),
        )
        .unwrap();

        assert!(config.max_transmit_size_for_topic(&topic) > max_data_size);
    }

    #[test]
    fn gossipsub_rejects_payloads_over_the_topic_limit() {
        let author = author();
        let topic = "transactions";
        let topic_hash = gossipsub::IdentTopic::new(topic).hash();
        let config = configure_topic_size_limits(
            gossipsub::Config::default(),
            author,
            HashMap::from([(topic_hash.clone(), 512)]),
        )
        .unwrap();
        let topic_limit = config.max_transmit_size_for_topic(&topic_hash);
        let config = ConfigBuilder::from(config)
            .validation_mode(ValidationMode::None)
            .build()
            .unwrap();
        let mut behaviour = gossipsub::Behaviour::<
            gossipsub::IdentityTransform,
            gossipsub::AllowAllSubscriptionFilter,
        >::new(MessageAuthenticity::Author(author), config)
        .unwrap();

        assert!(matches!(
            behaviour.publish(gossipsub::IdentTopic::new(topic), vec![0; topic_limit + 1]),
            Err(PublishError::MessageTooLarge)
        ));
    }

    #[tokio::test]
    async fn peers_accept_the_largest_ihave_the_node_sends() {
        // The longest topic the node gossips on.
        let topic = gossipsub::IdentTopic::new(
            ProtocolScope::Fork(ForkDigest::from([0; 32])).to_string_with_name("cryptarchia"),
        );
        // Without a mesh the relay forwards nothing: the receiver gets the
        // messages only by asking for those the relay advertises.
        let config = ConfigBuilder::default()
            .mesh_n(0)
            .mesh_n_low(0)
            .mesh_n_high(0)
            .mesh_outbound_min(0)
            .heartbeat_initial_delay(Duration::from_millis(100))
            .heartbeat_interval(Duration::from_millis(100))
            .build()
            .unwrap();
        let new_swarm = || -> Swarm<gossipsub::Behaviour> {
            Swarm::new_ephemeral_tokio(|keypair| {
                new_behaviour(
                    config.clone(),
                    keypair.public().to_peer_id(),
                    HashMap::new(),
                )
                .unwrap()
            })
        };
        let (mut publisher, mut relay, mut receiver) = (new_swarm(), new_swarm(), new_swarm());
        relay.listen().with_memory_addr_external().await;
        publisher.connect(&mut relay).await;
        receiver.connect(&mut relay).await;
        for swarm in [&mut publisher, &mut relay, &mut receiver] {
            swarm.behaviour_mut().subscribe(&topic).unwrap();
        }

        let (relay_id, receiver_id) = (*relay.local_peer_id(), *receiver.local_peer_id());
        let subscribed = |event: SwarmEvent<gossipsub::Event>, peer: PeerId| {
            matches!(
                event,
                SwarmEvent::Behaviour(gossipsub::Event::Subscribed { peer_id, .. }) if peer_id == peer
            )
        };
        timeout(Duration::from_secs(10), async {
            let (mut relay_subscribed, mut receiver_subscribed) = (false, false);
            while !(relay_subscribed && receiver_subscribed) {
                tokio::select! {
                    event = publisher.select_next_some() => {
                        relay_subscribed |= subscribed(event, relay_id);
                    }
                    event = relay.select_next_some() => {
                        receiver_subscribed |= subscribed(event, receiver_id);
                    }
                    _ = receiver.select_next_some() => {}
                }
            }
        })
        .await
        .expect("The publisher and the relay should learn their peers' subscriptions");

        // Their 32-byte IDs alone fill the control message limit of an RPC.
        for message in 0..MAX_CONTROL_MESSAGE_SIZE / 32 {
            publisher
                .behaviour_mut()
                .publish(topic.clone(), message.to_be_bytes())
                .unwrap();
        }
        let mut received = 0;
        let fetched = timeout(Duration::from_secs(10), async {
            while received < MAX_CONTROL_MESSAGE_IDS {
                tokio::select! {
                    _ = publisher.select_next_some() => {}
                    _ = relay.select_next_some() => {}
                    event = receiver.select_next_some() => {
                        if matches!(event, SwarmEvent::Behaviour(gossipsub::Event::Message { .. })) {
                            received += 1;
                        }
                    }
                }
            }
        })
        .await;
        assert!(
            fetched.is_ok(),
            "The receiver fetched {received} of the messages the relay advertised"
        );
    }
}
