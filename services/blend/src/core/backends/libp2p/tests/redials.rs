use core::{
    num::{NonZeroU64, NonZeroUsize},
    time::Duration,
};

use lb_blend::{
    message::encap::{MessageLayout, encapsulated_message_encoded_size},
    primitives::time::RoundCount,
    scheduling::membership::Membership,
};
use lb_libp2p::{DialOpts, Protocol, SwarmEvent};
use libp2p::{Multiaddr, PeerId, swarm::dial_opts::PeerCondition};
use test_log::test;
use tokio::{
    select,
    time::{self, sleep, sleep_until},
};

use crate::{
    core::backends::{
        BackendEpochInfo,
        libp2p::{
            core_swarm_test_utils::{SwarmExt as _, new_nodes_with_empty_address, update_nodes},
            swarm::{BlendSwarmMessage, PeerDialState},
            tests::utils::{
                BlendBehaviourBuilder, SwarmBuilder, TestProofsVerifier, TestSwarm,
                build_membership, test_peering_degree,
            },
        },
    },
    test_utils::PAYLOAD_BODY_SIZE,
};

#[test(tokio::test)]
async fn core_redial_same_peer() {
    let (mut identities, peer_ids) = new_nodes_with_empty_address(1);
    let TestSwarm {
        swarm: mut dialing_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &peer_ids)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());

    let random_peer_id = PeerId::random();
    let empty_multiaddr: Multiaddr = Protocol::Memory(0).into();
    dialing_swarm.dial_peer_at_addr(random_peer_id, empty_multiaddr.clone());

    // After dial, the first attempt should be in flight.
    let Some(PeerDialState::InFlight {
        attempt: dial_attempt_1,
        ..
    }) = dialing_swarm.peer_dials().get(&random_peer_id)
    else {
        panic!("the first attempt should be in flight");
    };
    assert_eq!(*dial_attempt_1.address(), empty_multiaddr);
    assert_eq!(dial_attempt_1.attempt_number(), 1.try_into().unwrap());

    // Poll through all 3 dial attempts (each fails with
    // OutgoingConnectionError).
    for failed_attempt in 1..=3usize {
        dialing_swarm
            .poll_next_until(|event| {
                let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                    return false;
                };
                *peer_id == Some(random_peer_id)
            })
            .await;
        // Between errors, the failed peer backs off, with the number of its
        // next attempt.
        let next_attempt = match dialing_swarm.peer_dials().get(&random_peer_id) {
            Some(PeerDialState::BackingOff(dial_attempt)) => {
                Some(dial_attempt.attempt_number().get())
            }
            _ => None,
        };
        assert_eq!(
            next_attempt,
            (failed_attempt < 3).then_some(failed_attempt.strict_add(1))
        );
    }

    // All attempts exhausted, and since there is no other peer, no new peer is
    // dialed.
    assert!(matches!(
        dialing_swarm.peer_dials().get(&random_peer_id),
        Some(PeerDialState::Exhausted)
    ));
    assert!(
        !dialing_swarm
            .peer_dials()
            .values()
            .any(PeerDialState::is_under_active_dialing)
    );
}

#[test(tokio::test)]
async fn core_redial_different_peer_after_redial_limit() {
    let (mut identities, mut nodes) = new_nodes_with_empty_address(2);
    let TestSwarm {
        swarm: mut listening_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());
    let (listening_node, _) = listening_swarm
        .listen_and_return_membership_entry(None)
        .await;
    update_nodes(&mut nodes, &listening_node.id, listening_node.address);

    // Build dialing swarm with the listening info of the listening swarm.
    let TestSwarm {
        swarm: mut dialing_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());
    let dialing_peer_id = *dialing_swarm.local_peer_id();

    // Dial a random peer on a random address, which should fail after the
    // maximum number of attempts, after which the dialing swarm should
    // connect to the listening swarm.
    dialing_swarm.dial_peer_at_addr(PeerId::random(), Protocol::Memory(0).into());

    // Allow enough time for backoff retries to complete (2s + 4s + margin).
    loop {
        select! {
            () = sleep(Duration::from_secs(10)) => {
                break;
            }
            () = dialing_swarm.poll_next() => {}
            () = listening_swarm.poll_next() => {}
        }
    }

    assert!(
        !dialing_swarm
            .peer_dials()
            .values()
            .any(PeerDialState::is_under_active_dialing)
    );
    assert!(
        dialing_swarm
            .behaviour()
            .blend
            .with_core()
            .negotiated_peers()
            .contains_key(&listening_node.id)
    );
    assert_eq!(
        dialing_swarm.behaviour().blend.with_core().num_live_peers(),
        1
    );
    assert!(
        listening_swarm
            .behaviour()
            .blend
            .with_core()
            .negotiated_peers()
            .contains_key(&dialing_peer_id)
    );
}

/// Verifies that retries use exponential backoff by measuring the elapsed time
/// between consecutive connection errors.
#[test(tokio::test)]
async fn core_redial_uses_exponential_backoff() {
    let (mut identities, peer_ids) = new_nodes_with_empty_address(1);
    let TestSwarm {
        swarm: mut dialing_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &peer_ids)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());

    let random_peer_id = PeerId::random();
    dialing_swarm.dial_peer_at_addr(random_peer_id, Protocol::Memory(0).into());

    // Wait for the first error (no backoff on the initial dial).
    dialing_swarm
        .poll_next_until(|event| {
            let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                return false;
            };
            *peer_id == Some(random_peer_id)
        })
        .await;

    // After the error, the peer should back off while a retry is pending.
    assert!(matches!(
        dialing_swarm.peer_dials().get(&random_peer_id),
        Some(PeerDialState::BackingOff(_))
    ));
    assert_eq!(dialing_swarm.pending_retries_count(), 1);

    // Measure the delay until the second error. With exponential backoff, the
    // retry (attempt 2) is delayed by 2^1 = 2 seconds.
    let before_second_error = time::Instant::now();
    dialing_swarm
        .poll_next_until(|event| {
            let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                return false;
            };
            *peer_id == Some(random_peer_id)
        })
        .await;
    let first_backoff = before_second_error.elapsed();
    assert!(first_backoff >= Duration::from_secs(2),);

    // Measure the delay until the third error. The retry (attempt 3) should be
    // delayed by 2^2 = 4 seconds.
    let before_third_error = time::Instant::now();
    dialing_swarm
        .poll_next_until(|event| {
            let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                return false;
            };
            *peer_id == Some(random_peer_id)
        })
        .await;
    let second_backoff = before_third_error.elapsed();
    assert!(second_backoff >= Duration::from_secs(4),);
}

/// Verifies that a peer that ran out of dial attempts is not dialed again, even
/// when the next dial is triggered by something other than its own failure,
/// such as the periodic peering-degree check.
#[test(tokio::test)]
async fn core_remembers_exhausted_peers_across_dial_triggers() {
    // Create 2 membership nodes: 1 local (the dialing swarm) + 1 remote
    // unreachable, at a dialable memory address with no listener behind it.
    let (mut identities, mut nodes) = new_nodes_with_empty_address(2);
    let unreachable_peer = nodes[1].id;
    update_nodes(&mut nodes, &unreachable_peer, Protocol::Memory(0).into());
    let TestSwarm {
        swarm: mut dialing_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes)
        // Use max_dial_attempts=1 to avoid backoff delays.
        .with_max_dial_attempts(1.try_into().unwrap())
        // Periodic checks, starting once the dial below has failed.
        .with_peering_degree_check_interval(time::interval_at(
            time::Instant::now()
                .checked_add(Duration::from_millis(500))
                .unwrap(),
            Duration::from_millis(500),
        ))
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());

    dialing_swarm.dial_peer_at_addr(unreachable_peer, Protocol::Memory(0).into());

    // Let the peer fail its single dial attempt.
    dialing_swarm
        .poll_next_until(|event| {
            let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                return false;
            };
            *peer_id == Some(unreachable_peer)
        })
        .await;

    // Several periodic checks fire in the meantime, and none may dial the peer
    // again.
    let another_attempt = time::timeout(
        Duration::from_secs(2),
        dialing_swarm.poll_next_until(|event| {
            let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                return false;
            };
            *peer_id == Some(unreachable_peer)
        }),
    )
    .await;
    assert!(
        another_attempt.is_err(),
        "a peer that ran out of dial attempts must not be dialed again before the full-membership retry"
    );
}

/// While a peer backs off between dial attempts, it is still the dial that
/// makes up the shortfall: the periodic peering-degree check must neither dial
/// it afresh nor open a dial to another peer on top of it.
#[test(tokio::test)]
async fn core_periodic_check_leaves_backing_off_dial_alone() {
    // Create 3 membership nodes: 1 local + 2 remote unreachable, at dialable
    // memory addresses with no listener behind them.
    let (mut identities, mut nodes) = new_nodes_with_empty_address(3);
    let (unreachable_peer_1, unreachable_peer_2) = (nodes[1].id, nodes[2].id);
    update_nodes(&mut nodes, &unreachable_peer_1, Protocol::Memory(0).into());
    update_nodes(&mut nodes, &unreachable_peer_2, Protocol::Memory(0).into());
    let TestSwarm {
        swarm: mut dialing_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes)
        // Periodic checks, starting once the dial below has failed and well before
        // its retry, which waits 2 seconds.
        .with_peering_degree_check_interval(time::interval_at(
            time::Instant::now()
                .checked_add(Duration::from_millis(300))
                .unwrap(),
            Duration::from_millis(300),
        ))
        // `Φ_CC = 2`, so the node has a single connection to open.
        .build(|id, membership| {
            BlendBehaviourBuilder::new(id, membership)
                .with_peering_degree(2.try_into().unwrap())
                .build()
        });

    dialing_swarm.dial_peer_at_addr(unreachable_peer_1, Protocol::Memory(0).into());
    dialing_swarm
        .poll_next_until(|event| {
            let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                return false;
            };
            *peer_id == Some(unreachable_peer_1)
        })
        .await;

    // Let a few periodic checks fire while the first peer backs off.
    let deadline = time::Instant::now()
        .checked_add(Duration::from_secs(1))
        .unwrap();
    loop {
        select! {
            () = sleep_until(deadline) => break,
            () = dialing_swarm.poll_next() => {}
        }
    }

    assert_eq!(
        dialing_swarm.peer_dials().keys().collect::<Vec<_>>(),
        [&unreachable_peer_1],
        "a periodic check dialed another peer on top of the one backing off"
    );
    assert!(
        matches!(
            dialing_swarm.peer_dials().get(&unreachable_peer_1),
            Some(PeerDialState::BackingOff(dial_attempt)) if dial_attempt.attempt_number().get() == 2
        ),
        "a periodic check dialed the backing-off peer afresh"
    );
    assert_eq!(dialing_swarm.pending_retries_count(), 1);
}

/// A dial error is held against the dial it belongs to only. One about another
/// connection with the same peer, like that of a dial of the previous epoch
/// failing after this one dialed the peer again, must not count as a failed
/// attempt of the dial in flight.
#[test(tokio::test)]
async fn core_ignores_dial_errors_about_other_connections() {
    let (mut identities, peer_ids) = new_nodes_with_empty_address(1);
    let TestSwarm {
        swarm: mut dialing_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &peer_ids)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());

    let random_peer_id = PeerId::random();
    let unreachable_address: Multiaddr = Protocol::Memory(0).into();
    // A dial the swarm does not track, as it no longer tracks those of the
    // previous epoch, and one that it does.
    (*dialing_swarm)
        .dial(
            DialOpts::peer_id(random_peer_id)
                .addresses(vec![unreachable_address.clone()])
                .condition(PeerCondition::Always)
                .build(),
        )
        .unwrap();
    dialing_swarm.dial_peer_at_addr(random_peer_id, unreachable_address);

    // Both dials fail.
    for _ in 0..2 {
        dialing_swarm
            .poll_next_until(|event| {
                let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                    return false;
                };
                *peer_id == Some(random_peer_id)
            })
            .await;
    }

    assert!(
        matches!(
            dialing_swarm.peer_dials().get(&random_peer_id),
            Some(PeerDialState::BackingOff(dial_attempt)) if dial_attempt.attempt_number().get() == 2
        ),
        "the error of the untracked dial counted as a failed attempt of the tracked one"
    );
    assert_eq!(dialing_swarm.pending_retries_count(), 1);
}

/// An unrecoverable dial error about a connection other than the dial in
/// flight, like that of a dial of the previous epoch, must not cost the peer
/// the rest of this epoch.
#[test(tokio::test)]
async fn core_ignores_unrecoverable_dial_errors_about_other_connections() {
    let (mut identities, peer_ids) = new_nodes_with_empty_address(2);

    // A real listening swarm whose address we pair with the wrong identity.
    let TestSwarm {
        swarm: mut listening_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &peer_ids)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());
    let (listening_node, _) = listening_swarm
        .listen_and_return_membership_entry(None)
        .await;
    tokio::spawn(async move { listening_swarm.run().await });

    let TestSwarm {
        swarm: mut dialing_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &peer_ids)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());

    // A dial the swarm does not track, as it no longer tracks those of the
    // previous epoch.
    let wrong_peer_id = PeerId::random();
    (*dialing_swarm)
        .dial(
            DialOpts::peer_id(wrong_peer_id)
                .addresses(vec![listening_node.address])
                .condition(PeerCondition::Always)
                .build(),
        )
        .unwrap();

    dialing_swarm
        .poll_next_until(|event| {
            let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                return false;
            };
            *peer_id == Some(wrong_peer_id)
        })
        .await;

    assert!(
        dialing_swarm.peer_dials().get(&wrong_peer_id).is_none(),
        "an error about a dial the swarm does not track gave up on the peer"
    );
}

/// A retry is there to reach a peer this node could not reach. If the peer has
/// connected to this node in the meantime, the retry is dropped instead of
/// dialing it a second time.
#[test(tokio::test)]
async fn core_drops_retry_to_a_peer_that_connected_in_the_meantime() {
    let (mut identities, nodes) = new_nodes_with_empty_address(2);

    let TestSwarm {
        swarm: mut remote_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());
    let remote_peer_id = *remote_swarm.local_peer_id();

    let TestSwarm {
        swarm: mut dialing_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());
    let (dialing_node, _) = dialing_swarm.listen_and_return_membership_entry(None).await;

    // The node fails to reach the remote at the address it has for it...
    dialing_swarm.dial_peer_at_addr(remote_peer_id, Protocol::Memory(0).into());
    dialing_swarm
        .poll_next_until(|event| {
            let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                return false;
            };
            *peer_id == Some(remote_peer_id)
        })
        .await;
    assert!(matches!(
        dialing_swarm.peer_dials().get(&remote_peer_id),
        Some(PeerDialState::BackingOff(_))
    ));

    // ...and the remote connects to the node while the node backs off from it.
    remote_swarm.dial_peer_at_addr(dialing_node.id, dialing_node.address);

    // Drive both swarms past the retry, which is due 2 seconds after the
    // failure.
    let deadline = time::Instant::now()
        .checked_add(Duration::from_secs(3))
        .unwrap();
    loop {
        select! {
            () = sleep_until(deadline) => break,
            () = dialing_swarm.poll_next() => {}
            () = remote_swarm.poll_next() => {}
        }
    }

    assert!(
        dialing_swarm
            .behaviour()
            .blend
            .with_core()
            .negotiated_peers()
            .contains_key(&remote_peer_id),
        "setup precondition: the remote should have connected to the node"
    );
    assert!(
        dialing_swarm.peer_dials().get(&remote_peer_id).is_none(),
        "the retry dialed a peer that had connected to the node in the meantime"
    );
    assert_eq!(dialing_swarm.pending_retries_count(), 0);
}

/// Verifies that when all peers have been tried and failed in a cycle, the node
/// does not immediately re-dial the whole membership (which would spin at
/// event-loop speed against peers that keep rejecting us). Instead it schedules
/// a single delayed retry from scratch; when the cooldown elapses,
/// `check_and_dial_new_peers` re-dials the membership with the exhausted peers
/// eligible again.
#[test(tokio::test)]
async fn core_schedules_delayed_retry_when_all_peers_exhausted() {
    // Create 3 membership nodes: 1 local + 2 remote unreachable.
    let (mut identities, nodes) = new_nodes_with_empty_address(3);
    let TestSwarm {
        swarm: mut dialing_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes)
        .with_max_dial_attempts(1.try_into().unwrap())
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());

    let unreachable_peer_1 = nodes[1].id;
    dialing_swarm.dial_peer_at_addr(unreachable_peer_1, Protocol::Memory(0).into());

    // Fail the first peer.
    dialing_swarm
        .poll_next_until(|event| {
            let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                return false;
            };
            *peer_id == Some(unreachable_peer_1)
        })
        .await;

    // The second peer should now be being dialed.
    let second_peer = *dialing_swarm
        .peer_dials()
        .iter()
        .find(|(_, dial)| dial.is_under_active_dialing())
        .map(|(peer_id, _)| peer_id)
        .expect("should have an ongoing dial");
    assert_ne!(unreachable_peer_1, second_peer);

    // Fail the second peer.
    dialing_swarm
        .poll_next_until(|event| {
            let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                return false;
            };
            *peer_id == Some(second_peer)
        })
        .await;

    // Both peers have been tried this cycle. Instead of an immediate re-dial, a
    // single delayed retry-from-scratch should be scheduled, with no dial in
    // flight in the meantime.
    assert!(
        !dialing_swarm
            .peer_dials()
            .values()
            .any(PeerDialState::is_under_active_dialing),
        "No immediate re-dial should happen; the retry from scratch is delayed"
    );
    assert!(
        dialing_swarm.has_pending_full_membership_retry(),
        "A delayed retry-from-scratch should be scheduled after all peers have been tried"
    );
}

/// When a new epoch rotation occurs, pending backoff retries should be
/// discarded along with ongoing dials.
#[test(tokio::test)]
async fn core_epoch_rotation_clears_pending_retries() {
    let (mut identities, peer_ids) = new_nodes_with_empty_address(1);
    let TestSwarm {
        swarm: mut dialing_swarm,
        swarm_message_sender,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &peer_ids)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());

    let random_peer_id = PeerId::random();
    dialing_swarm.dial_peer_at_addr(random_peer_id, Protocol::Memory(0).into());

    // Poll until the first dial fails -> retry queued.
    dialing_swarm
        .poll_next_until(|event| {
            let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                return false;
            };
            *peer_id == Some(random_peer_id)
        })
        .await;
    assert_eq!(dialing_swarm.pending_retries_count(), 1);

    // Trigger a new epoch via the swarm message channel.
    let new_epoch_info = BackendEpochInfo {
        membership: Membership::new_without_local(&[]),
        epoch: 2.into(),
        proofs_verifier: TestProofsVerifier,
    };
    swarm_message_sender
        .send(BlendSwarmMessage::StartNewEpoch {
            new_epoch_info,
            new_era_settings: None,
        })
        .await
        .unwrap();
    dialing_swarm.poll_next().await;

    // Epoch rotation should have cleared both the dials and pending retries.
    assert!(dialing_swarm.peer_dials().is_empty());
    assert_eq!(dialing_swarm.pending_retries_count(), 0);
}

/// Reproduces the peering-degree maintenance bug at an epoch boundary.
///
/// Epochs are independent: when a node enters a new epoch it rebuilds its peer
/// set from scratch and should keep dialing until it reaches the *minimum*
/// peering degree. Here the new epoch's membership has one reachable peer and
/// two unreachable ones, with a minimum peering degree of 2. The reachable peer
/// negotiates (healthy = 1), the two unreachable peers exhaust their dial
/// attempts, and the node then stops dialing entirely — stranded one peer below
/// the configured minimum until the *next* epoch.
///
/// Root cause: in `dial_random_peers_except`, the "retry everything from
/// scratch" reset is gated on `except.len() == membership.size() - 1`, but a
/// successfully negotiated peer is excluded via the separate `negotiated_peers`
/// set rather than via `except`. So once any peer negotiates, `except` can only
/// ever reach `size - 2`, the reset never fires, and the node gives up below
/// the minimum.
#[test(tokio::test)]
async fn core_does_not_give_up_below_minimum_peering_degree() {
    let peering_degree = test_peering_degree();
    // `Φ_CC - 1`: the fewest live connections the node settles for.
    let min_peering_degree = peering_degree.get() - 1;

    // 4 membership nodes: [0] reachable listener, [1] local dialer, [2]/[3]
    // unreachable.
    let (mut identities, mut nodes) = new_nodes_with_empty_address(4);

    // The single reachable peer: a real listening swarm.
    let TestSwarm {
        swarm: mut reachable_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes).build(|id, membership| {
        BlendBehaviourBuilder::new(id, membership)
            .with_peering_degree(peering_degree)
            .build()
    });
    let (reachable_node, _) = reachable_swarm
        .listen_and_return_membership_entry(None)
        .await;
    update_nodes(&mut nodes, &reachable_node.id, reachable_node.address);

    // Two unreachable peers: dialable memory addresses with no listener behind
    // them, so every dial attempt fails with a transport error.
    let unreachable_addr: Multiaddr = Protocol::Memory(0).into();
    let (unreachable_1, unreachable_2) = (nodes[2].id, nodes[3].id);
    update_nodes(&mut nodes, &unreachable_1, unreachable_addr.clone());
    update_nodes(&mut nodes, &unreachable_2, unreachable_addr);

    // The node under test.
    let TestSwarm {
        swarm: mut dialing_swarm,
        swarm_message_sender,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes)
        .with_max_dial_attempts(1.try_into().unwrap())
        .build(|id, membership| {
            BlendBehaviourBuilder::new(id, membership)
                .with_peering_degree(peering_degree)
                .build()
        });

    // Enter a new epoch: this triggers the new-epoch peering logic, which dials
    // peers to reach the minimum degree.
    let new_membership = build_membership(&nodes, Some(*dialing_swarm.local_peer_id()));
    swarm_message_sender
        .send(BlendSwarmMessage::StartNewEpoch {
            new_epoch_info: BackendEpochInfo {
                membership: new_membership,
                epoch: 2.into(),
                proofs_verifier: TestProofsVerifier,
            },
            new_era_settings: None,
        })
        .await
        .unwrap();

    // Drive both swarms for a fixed window: the reachable peer connects and the
    // two unreachable peers fail. A node below the minimum peering degree keeps
    // retrying, so the swarm never goes quiet — we therefore run until a fixed
    // deadline (NOT until quiescence, which would never arrive) and then
    // inspect the steady state. The deadline is computed once; recreating
    // `sleep` each iteration would reset the timer and loop forever.
    let deadline = time::Instant::now()
        .checked_add(Duration::from_secs(3))
        .unwrap();
    loop {
        select! {
            () = sleep_until(deadline) => break,
            () = dialing_swarm.poll_next() => {}
            () = reachable_swarm.poll_next() => {}
        }
    }

    let healthy = dialing_swarm.behaviour().blend.with_core().num_live_peers();
    let ongoing = dialing_swarm
        .peer_dials()
        .values()
        .filter(|dial| dial.is_under_active_dialing())
        .count();
    let pending = dialing_swarm.pending_retries_count();
    let full_retry = dialing_swarm.has_pending_full_membership_retry();

    // Sanity: the reachable peer connected, so we are genuinely one short of
    // the minimum (not simply failing to connect to anyone).
    assert_eq!(
        healthy, 1,
        "setup precondition: the single reachable peer should have negotiated"
    );

    // Regression guard: a node below the minimum peering degree must not give
    // up — it must still be trying to reach the minimum, whether via an
    // ongoing dial, a pending per-peer retry, or a scheduled
    // retry-from-scratch. Before the fix it ended with none of these,
    // stranded at degree 1 < 2 until the next epoch.
    assert!(
        healthy >= min_peering_degree || ongoing > 0 || pending > 0 || full_retry,
        "node gave up below the minimum peering degree: healthy={healthy} < {min_peering_degree}, \
         ongoing_dials={ongoing}, pending_retries={pending}, full_membership_retry={full_retry} — \
         it will stay stranded until the next epoch"
    );
}

/// The periodic peering-degree maintenance task must dial peers to reach the
/// minimum degree even when nothing else triggers a dial — no `StartNewEpoch`,
/// no dial failure, no disconnection. Here the node starts quiescent and below
/// degree (`new_test` performs no initial dial and we send no message), so the
/// ONLY thing that can make it connect to the reachable peer is the maintenance
/// tick.
#[test(tokio::test)]
async fn core_maintenance_task_dials_to_maintain_peering_degree() {
    let (mut identities, mut nodes) = new_nodes_with_empty_address(2);

    // The reachable peer: a real listening swarm.
    let TestSwarm {
        swarm: mut reachable_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());
    let (reachable_node, _) = reachable_swarm
        .listen_and_return_membership_entry(None)
        .await;
    update_nodes(&mut nodes, &reachable_node.id, reachable_node.address);

    // The node under test: a short maintenance interval. No initial dial is
    // triggered (new_test does not dial, and we send no StartNewEpoch).
    let TestSwarm {
        swarm: mut dialing_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes)
        .with_peering_degree_check_interval(time::interval(Duration::from_millis(200)))
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());

    // Precondition: the node is idle and below the (default) minimum degree of
    // 1.
    assert!(dialing_swarm.peer_dials().is_empty());
    assert_eq!(
        dialing_swarm.behaviour().blend.with_core().num_live_peers(),
        0
    );

    // Drive both swarms until a fixed deadline. The only thing that can
    // initiate a dial is the periodic maintenance tick; once it fires it
    // must connect to the reachable peer.
    let deadline = time::Instant::now()
        .checked_add(Duration::from_secs(2))
        .unwrap();
    loop {
        select! {
            () = sleep_until(deadline) => break,
            () = dialing_swarm.poll_next() => {}
            () = reachable_swarm.poll_next() => {}
        }
    }

    assert!(
        dialing_swarm
            .behaviour()
            .blend
            .with_core()
            .negotiated_peers()
            .contains_key(&reachable_node.id),
        "the maintenance task should have dialed and negotiated with the reachable peer"
    );
}

/// When a retry fires but the peering degree is already satisfied (because
/// another peer connected in the meantime), the retry should be skipped.
#[test(tokio::test)]
async fn core_retry_skipped_when_peering_degree_satisfied() {
    let (mut identities, mut nodes) = new_nodes_with_empty_address(2);

    // First swarm: the one that will listen and successfully connect.
    let TestSwarm {
        swarm: mut listening_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());
    let (listening_node, _) = listening_swarm
        .listen_and_return_membership_entry(None)
        .await;
    let listening_node_id = listening_node.id;
    let listening_node_address = listening_node.address.clone();
    update_nodes(&mut nodes, &listening_node.id, listening_node.address);

    // Second swarm: the dialer with knowledge of both peers.
    let TestSwarm {
        swarm: mut dialing_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());

    // Dial an unreachable peer first. This will fail and schedule a retry.
    let unreachable_peer = PeerId::random();
    dialing_swarm.dial_peer_at_addr(unreachable_peer, Protocol::Memory(0).into());

    // Poll until the first dial fails and a retry is pending.
    dialing_swarm
        .poll_next_until(|event| {
            let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                return false;
            };
            *peer_id == Some(unreachable_peer)
        })
        .await;
    assert_eq!(dialing_swarm.pending_retries_count(), 1);

    // Now also dial the listening peer, which should succeed and satisfy the
    // minimum peering degree (1).
    dialing_swarm.dial_peer_at_addr(listening_node_id, listening_node_address);

    // Poll both swarms until the connection is established, then wait for the
    // backoff retry to fire. The retry for the unreachable peer should be
    // skipped because peering degree is already satisfied.
    loop {
        select! {
            () = sleep(Duration::from_secs(5)) => {
                break;
            }
            () = dialing_swarm.poll_next() => {}
            () = listening_swarm.poll_next() => {}
        }
    }

    // The unreachable peer's retry was skipped (peering degree was satisfied),
    // so it should not be dialed again.
    assert!(
        !dialing_swarm
            .peer_dials()
            .get(&unreachable_peer)
            .is_some_and(PeerDialState::is_under_active_dialing)
    );
    // The pending retries queue should have been drained.
    assert_eq!(dialing_swarm.pending_retries_count(), 0);
    // Peering degree should be satisfied.
    assert!(dialing_swarm.behaviour().blend.with_core().num_live_peers() >= 1);
}

#[test(tokio::test)]
async fn core_does_not_retry_unrecoverable_dial_failure() {
    let (mut identities, peer_ids) = new_nodes_with_empty_address(2);

    // A real listening swarm whose address we pair with the wrong identity.
    let TestSwarm {
        swarm: mut listening_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &peer_ids)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());
    let (listening_node, _) = listening_swarm
        .listen_and_return_membership_entry(None)
        .await;
    tokio::spawn(async move { listening_swarm.run().await });

    let TestSwarm {
        swarm: mut dialing_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &peer_ids)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());

    let wrong_peer_id = PeerId::random();
    dialing_swarm.dial_peer_at_addr(wrong_peer_id, listening_node.address.clone());

    dialing_swarm
        .poll_next_until(|event| {
            let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                return false;
            };
            *peer_id == Some(wrong_peer_id)
        })
        .await;

    assert!(
        matches!(
            dialing_swarm.peer_dials().get(&wrong_peer_id),
            Some(PeerDialState::Unrecoverable)
        ),
        "a wrong-peer-id failure must mark the peer unusable for this epoch"
    );

    // The first backoff would be 2^1 = 2s; no further attempt may occur.
    let no_second_attempt = time::timeout(
        Duration::from_secs(4),
        dialing_swarm.poll_next_until(|event| {
            let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                return false;
            };
            *peer_id == Some(wrong_peer_id)
        }),
    )
    .await;
    assert!(
        no_second_attempt.is_err(),
        "an unrecoverable dial failure must not be retried"
    );
}

/// Blacklisting a peer drops every connection this node holds with it, and a
/// connection dropped part way through its handshake reaches the swarm as a
/// failed dial. Answering that with the backoff ladder spends the whole ladder
/// on a peer this node has just decided it wants nothing to do with: every rung
/// is a dial the behaviour refuses, and every rung is time the peering degree
/// spends a connection short, when a replacement was available all along.
#[test(tokio::test)]
async fn core_does_not_retry_a_blacklisted_peer() {
    let (mut identities, nodes) = new_nodes_with_empty_address(2);

    let TestSwarm {
        swarm: mut offender,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());
    let (offender_node, _) = offender.listen_and_return_membership_entry(None).await;
    let offender_id = offender_node.id;

    let TestSwarm {
        swarm: mut victim, ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());
    let (victim_node, _) = victim.listen_and_return_membership_entry(None).await;
    let victim_id = victim_node.id;

    // The offender is the one to open the connection, which leaves the victim's
    // own dial bookkeeping untouched by the setup: the retry it must not
    // schedule later then has nothing to hide behind.
    offender.dial_peer_at_addr(victim_id, victim_node.address);

    // A message of the right length that decodes into nothing, which is an
    // offence its sender cannot blame on the network.
    let layout = MessageLayout {
        num_blend_layers: NonZeroUsize::new(3).unwrap(),
        payload_body_size: PAYLOAD_BODY_SIZE,
    };
    let undecodable_message = vec![0xAB; encapsulated_message_encoded_size(layout).get()];
    time::timeout(Duration::from_secs(10), async {
        while !victim
            .behaviour()
            .blend
            .with_core()
            .blacklisted_peers()
            .any(|peer| *peer == offender_id)
        {
            // Lands once the connection is up; until then there is no peer to
            // send it to.
            let _: Result<(), _> = offender
                .behaviour_mut()
                .blend
                .with_core_mut()
                .force_send_serialized_message_to_peer_at_epoch(
                    &undecodable_message,
                    victim_id,
                    1.into(),
                );
            select! {
                () = offender.poll_next() => {}
                () = victim.poll_next() => {}
            }
        }
    })
    .await
    .expect("a message that decodes into nothing must cost its sender the victim's trust");

    assert_eq!(
        victim.pending_retries_count(),
        0,
        "the setup left a retry behind, so the assertion below would prove nothing"
    );
    tokio::spawn(async move { offender.run().await });

    // The behaviour refuses a blacklisted peer once the transport has
    // connected, which is the same shape of failure as a dropped handshake:
    // an outgoing connection error the swarm has to decide what to do
    // about.
    victim.dial_peer_at_addr(offender_id, offender_node.address);
    time::timeout(
        Duration::from_secs(10),
        victim.poll_next_until(|event| {
            let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                return false;
            };
            *peer_id == Some(offender_id)
        }),
    )
    .await
    .expect("the dial at a blacklisted peer must fail");

    assert_eq!(
        victim.pending_retries_count(),
        0,
        "the swarm queued a retry at a peer it refuses to speak to, instead of dialing a replacement"
    );
    assert!(
        victim.peer_dials().get(&offender_id).is_none(),
        "the refused dial must not be left among the dials either"
    );
}

/// A peer closed for not being live is refused for `W` rounds, so the draw of
/// the peers to dial skips it until then: dialing it would only have the
/// connection refused, at that draw and at every one after it. Once the
/// refusal is over, it is dialed like any other peer.
#[test(tokio::test)]
async fn core_does_not_dial_a_peer_refused_for_not_being_live() {
    let (mut identities, mut nodes) = new_nodes_with_empty_address(2);

    // A peer that accepts the connection and then delivers nothing over it.
    let TestSwarm {
        swarm: mut silent_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes)
        .build(|id, membership| BlendBehaviourBuilder::new(id, membership).build());
    let (silent_node, _) = silent_swarm.listen_and_return_membership_entry(None).await;
    let silent_peer = silent_node.id;
    update_nodes(&mut nodes, &silent_peer, silent_node.address);
    tokio::spawn(async move { silent_swarm.run().await });

    // The node under test checks its peering degree often, so its first check
    // dials the silent peer, the only one there is, and every later check
    // would dial it again.
    let TestSwarm {
        swarm: mut dialing_swarm,
        ..
    } = SwarmBuilder::new(identities.next().unwrap(), &nodes)
        .with_peering_degree_check_interval(time::interval(Duration::from_millis(200)))
        .build(|id, membership| {
            BlendBehaviourBuilder::new(id, membership)
                .with_liveness_window_in_rounds(RoundCount::new(NonZeroU64::new(3).unwrap()))
                .build()
        });

    time::timeout(
        Duration::from_secs(10),
        dialing_swarm.poll_next_until(|event| {
            let SwarmEvent::ConnectionClosed { peer_id, .. } = event else {
                return false;
            };
            *peer_id == silent_peer
        }),
    )
    .await
    .expect("the silent peer should have been closed once its window ran out");
    assert!(
        dialing_swarm
            .behaviour()
            .blend
            .with_core()
            .is_peer_refused(&silent_peer)
    );

    // Its connection would be refused on establishment, which reaches the
    // swarm as a dial error.
    let dial_while_refused = time::timeout(
        Duration::from_secs(1),
        dialing_swarm.poll_next_until(|event| {
            let SwarmEvent::OutgoingConnectionError { peer_id, .. } = event else {
                return false;
            };
            *peer_id == Some(silent_peer)
        }),
    )
    .await;
    assert!(
        dial_while_refused.is_err(),
        "a refused peer was dialed, only to have its connection refused"
    );

    time::timeout(
        Duration::from_secs(5),
        dialing_swarm.poll_next_until(|event| {
            let SwarmEvent::ConnectionEstablished { peer_id, .. } = event else {
                return false;
            };
            *peer_id == silent_peer
        }),
    )
    .await
    .expect("the peer should have been dialed again once its refusal was over");
}
