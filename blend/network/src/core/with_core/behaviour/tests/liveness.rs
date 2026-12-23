use core::{iter, num::NonZeroU64, time::Duration};

use futures::StreamExt as _;
use lb_blend_primitives::time::RoundCount;
use lb_libp2p::SwarmEvent;
use libp2p::{
    Multiaddr, PeerId,
    core::ConnectedPoint,
    identity::ed25519,
    swarm::{ConnectionClosed, ConnectionId, FromSwarm, NetworkBehaviour as _},
};
use libp2p_swarm_test::SwarmExt as _;
use test_log::test;
use tokio::{
    select,
    time::{sleep, timeout},
};

use crate::core::{
    tests::utils::{TestEncapsulatedMessage, TestSwarm, drive_for},
    with_core::behaviour::{
        ConnectionDirection, Event, RemotePeerConnectionDetails,
        liveness::PeerState,
        tests::utils::{
            BehaviourBuilder, PEERING_DEGREE, SwarmExt as _, new_nodes_with_empty_address,
            wait_for_upgrade,
        },
    },
};

const ROUND: NonZeroU64 = NonZeroU64::new(1).unwrap();
const WINDOW_IN_ROUNDS: RoundCount = RoundCount::new(NonZeroU64::new(3).unwrap());

/// A longer round for the window-extension test, so the margin on either side
/// of its assertion is more than half a second rather than a scheduling
/// artefact.
const LONG_ROUND: NonZeroU64 = NonZeroU64::new(2).unwrap();
const LONG_WINDOW_IN_ROUNDS: RoundCount = RoundCount::new(NonZeroU64::new(4).unwrap());

const WINDOW: Duration = Duration::from_secs(ROUND.get() * WINDOW_IN_ROUNDS.get());

#[test(tokio::test)]
async fn a_connection_that_delivers_nothing_is_closed() {
    let (mut identities, nodes) = new_nodes_with_empty_address(2);
    // Only the node under observation runs a window short enough to run out
    // here.
    let mut silent_swarm = TestSwarm::new(&identities.next().unwrap(), |id| {
        BehaviourBuilder::new(id).with_membership(&nodes).build()
    });
    let mut listening_swarm = TestSwarm::new(&identities.next().unwrap(), |id| {
        BehaviourBuilder::new(id)
            .with_membership(&nodes)
            .with_liveness(ROUND, WINDOW_IN_ROUNDS)
            .build()
    });

    listening_swarm.listen().with_memory_addr_external().await;
    silent_swarm
        .connect_and_wait_for_upgrade(&mut listening_swarm)
        .await;

    // One message, so the connection is a working one that then falls silent
    // rather than one that never carried anything.
    silent_swarm
        .behaviour_mut()
        .publish_message_with_validated_header_to_current_epoch(
            TestEncapsulatedMessage::new(b"one").as_ref(),
        )
        .unwrap();
    loop {
        select! {
            _ = silent_swarm.select_next_some() => {}
            listening_event = listening_swarm.select_next_some() => {
                if matches!(listening_event, SwarmEvent::Behaviour(Event::Message { .. })) {
                    break;
                }
            }
        }
    }

    // From here neither side sends anything, so the observation window runs
    // out.
    let mut closed = false;
    let timeout = sleep(WINDOW.checked_mul(5).unwrap());
    tokio::pin!(timeout);
    loop {
        select! {
            () = &mut timeout => break,
            listening_event = listening_swarm.select_next_some() => {
                if let SwarmEvent::ConnectionClosed { peer_id, .. } = listening_event
                    && peer_id == *silent_swarm.local_peer_id()
                {
                    closed = true;
                    break;
                }
            }
            _ = silent_swarm.select_next_some() => {}
        }
    }

    assert!(
        closed,
        "the observing node should have closed the connection once its window ran out"
    );
    assert!(
        !listening_swarm
            .behaviour()
            .negotiated_peers()
            .contains_key(silent_swarm.local_peer_id()),
        "a peer whose connection was closed should not still be negotiated"
    );
}

/// A neighbour closed as not live is refused for `W` rounds, and then let back
/// in with its count started over: it settles afresh, rather than being read
/// as not live, and closed, at the next round.
#[test(tokio::test)]
async fn a_neighbour_closed_as_not_live_is_refused_for_a_window_then_settles_afresh() {
    let (mut identities, nodes) = new_nodes_with_empty_address(2);
    let mut silent_swarm = TestSwarm::new(&identities.next().unwrap(), |id| {
        BehaviourBuilder::new(id).with_membership(&nodes).build()
    });
    let mut listening_swarm = TestSwarm::new(&identities.next().unwrap(), |id| {
        BehaviourBuilder::new(id)
            .with_membership(&nodes)
            .with_liveness(ROUND, WINDOW_IN_ROUNDS)
            .build()
    });
    let silent_peer = *silent_swarm.local_peer_id();

    let (listening_address, _) = listening_swarm.listen().with_memory_addr_external().await;
    silent_swarm
        .connect_and_wait_for_upgrade(&mut listening_swarm)
        .await;

    // Nothing is ever sent, so the window runs out and the connection is
    // closed.
    timeout(WINDOW.checked_mul(5).unwrap(), async {
        loop {
            select! {
                listening_event = listening_swarm.select_next_some() => {
                    if let SwarmEvent::ConnectionClosed { peer_id, .. } = listening_event
                        && peer_id == silent_peer
                    {
                        return;
                    }
                }
                _ = silent_swarm.select_next_some() => {}
            }
        }
    })
    .await
    .expect("the observing node should have closed the connection once its window ran out");
    assert!(
        listening_swarm.behaviour().is_peer_refused(&silent_peer),
        "a neighbour closed as not live must be refused"
    );
    assert!(
        listening_swarm
            .behaviour()
            .blacklisted_peers()
            .next()
            .is_none(),
        "falling silent is not attributable, so the refusal must not be a blacklisting"
    );

    silent_swarm.dial(listening_address.clone()).unwrap();
    assert!(
        !wait_for_upgrade(
            &mut silent_swarm,
            &mut listening_swarm,
            WINDOW.checked_div(2).unwrap()
        )
        .await,
        "a neighbour closed as not live must not be let back in before its window has passed"
    );

    // A dial placed within the window is refused once and never retried, so the
    // wait has to come first.
    drive_for(&mut silent_swarm, &mut listening_swarm, WINDOW).await;
    silent_swarm.dial(listening_address).unwrap();
    assert!(
        wait_for_upgrade(
            &mut silent_swarm,
            &mut listening_swarm,
            Duration::from_secs(5)
        )
        .await,
        "the refusal must end once its window has passed"
    );
    assert_eq!(
        listening_swarm
            .behaviour()
            .liveness
            .current_peer_state(&silent_peer),
        Some(PeerState::Settling),
        "the neighbour resumed the window it had spent, so it would be closed again at the next round"
    );
}

/// A neighbour that drops the connection itself resumes its count when it
/// comes back, so it cannot earn a fresh window by reconnecting: the count
/// starts over only when this node closes the connection for not being live.
#[test(tokio::test)]
async fn a_neighbour_that_disconnects_itself_resumes_its_count() {
    let mut behaviour = BehaviourBuilder::new(&ed25519::Keypair::generate())
        .with_liveness(ROUND, WINDOW_IN_ROUNDS)
        .build();
    let (peer, connection_id) = (PeerId::random(), ConnectionId::new_unchecked(1));
    behaviour.negotiated_peers.insert(
        peer,
        RemotePeerConnectionDetails {
            direction: ConnectionDirection::Incoming,
            connection_id,
        },
    );
    behaviour.liveness.start_or_resume_observing(peer);

    // Connected for all but the last round of its window, delivering nothing,
    // and then gone.
    for _ in 1..WINDOW_IN_ROUNDS.get() {
        behaviour
            .liveness
            .enter_new_round_with_peers(iter::once(&peer));
    }
    behaviour.on_swarm_event(FromSwarm::ConnectionClosed(ConnectionClosed {
        peer_id: peer,
        connection_id,
        endpoint: &ConnectedPoint::Listener {
            local_addr: Multiaddr::empty(),
            send_back_addr: Multiaddr::empty(),
        },
        cause: None,
        remaining_established: 0,
    }));
    assert!(
        !behaviour.is_peer_refused(&peer),
        "a neighbour that left of its own accord must not be refused"
    );

    // Back, it has only the one round of grace it had left.
    behaviour.liveness.start_or_resume_observing(peer);
    behaviour
        .liveness
        .enter_new_round_with_peers(iter::once(&peer));
    assert_eq!(
        behaviour.liveness.current_peer_state(&peer),
        Some(PeerState::Silent),
        "reconnecting earned the neighbour a fresh window"
    );
}

/// A neighbour that delivers keeps its place: the window is measured from its
/// last delivery, not from when the connection came up.
///
/// What the test arranges, in the observing node's rounds of `LONG_ROUND`
/// seconds against a window of `LONG_WINDOW_IN_ROUNDS`. The window is counted
/// in rounds spent connected, which here is every round, since the connection
/// is held throughout:
///
/// ```text
/// time     round   what happens
/// 0s       0       connection negotiated; on the grace alone it falls silent at round 4
/// 6s       3       a message is delivered, so the window now runs to round 7
/// 6s-10s   3-5     no close may be observed, and this spans round 4, where the grace ran out
/// 10s      5       still negotiated, three rounds short of the window it earned
/// ```
#[test(tokio::test)]
async fn a_delivered_message_extends_the_window() {
    let (mut identities, nodes) = new_nodes_with_empty_address(2);
    let mut talking_swarm = TestSwarm::new(&identities.next().unwrap(), |id| {
        BehaviourBuilder::new(id).with_membership(&nodes).build()
    });
    let mut listening_swarm = TestSwarm::new(&identities.next().unwrap(), |id| {
        BehaviourBuilder::new(id)
            .with_membership(&nodes)
            .with_liveness(LONG_ROUND, LONG_WINDOW_IN_ROUNDS)
            .build()
    });

    listening_swarm.listen().with_memory_addr_external().await;
    talking_swarm
        .connect_and_wait_for_upgrade(&mut listening_swarm)
        .await;

    // Round 3: far enough into the grace that the window this delivery earns
    // reaches well past where the grace alone would have run out.
    let deadline = sleep(Duration::from_secs(LONG_ROUND.get().strict_mul(3)));
    tokio::pin!(deadline);
    loop {
        select! {
            () = &mut deadline => break,
            _ = talking_swarm.select_next_some() => {}
            _ = listening_swarm.select_next_some() => {}
        }
    }
    talking_swarm
        .behaviour_mut()
        .publish_message_with_validated_header_to_current_epoch(
            TestEncapsulatedMessage::new(b"still here").as_ref(),
        )
        .unwrap();

    // Rounds 3 to 5: past round 4, where the grace would have run out, and well
    // short of round 7, where the window the delivery earned runs out.
    let deadline = sleep(Duration::from_secs(LONG_ROUND.get().strict_mul(2)));
    tokio::pin!(deadline);
    loop {
        select! {
            () = &mut deadline => break,
            listening_event = listening_swarm.select_next_some() => {
                assert!(
                    !matches!(listening_event, SwarmEvent::ConnectionClosed { .. }),
                    "a connection that delivered a message must not be closed on the grace window alone"
                );
            }
            _ = talking_swarm.select_next_some() => {}
        }
    }

    assert!(
        listening_swarm
            .behaviour()
            .negotiated_peers()
            .contains_key(talking_swarm.local_peer_id()),
        "the connection should still be negotiated"
    );
}

/// A node below the connections the protocol asks it to hold is one a
/// partition or an eclipse would be working towards, so the spec asks that the
/// period be recorded. Recording it means noticing when it starts and when it
/// ends, rather than restating it every round for as long as it lasts.
#[test(tokio::test)]
async fn the_period_below_the_target_degree_is_tracked_from_start_to_end() {
    let mut behaviour = BehaviourBuilder::new(&ed25519::Keypair::generate()).build();

    behaviour.check_and_report_low_peering_degree();
    let entered = behaviour
        .below_target_degree_since
        .expect("a node holding no connections at all is below the floor");

    // The period continues rather than starting again on every round that
    // passes within it.
    behaviour.current_round = behaviour.current_round.saturating_add(RoundCount::new(
        NonZeroU64::new(5).expect("must be non-zero"),
    ));
    behaviour.check_and_report_low_peering_degree();
    assert_eq!(
        behaviour.below_target_degree_since,
        Some(entered),
        "the period restarted instead of continuing"
    );

    // Enough live connections, of which enough are this node's own, ends it.
    let mut peering = BehaviourBuilder::new(&ed25519::Keypair::generate())
        .with_existing_connections(1, PEERING_DEGREE.get().strict_sub(2))
        .build();
    peering.check_and_report_low_peering_degree();
    assert_eq!(
        peering.below_target_degree_since, None,
        "a node holding what the protocol asks for was reported as below it"
    );
}
