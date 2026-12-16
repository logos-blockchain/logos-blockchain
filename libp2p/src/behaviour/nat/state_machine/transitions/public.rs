use lb_log_targets::libp2p as lb_log_targets_libp2p;

use crate::behaviour::nat::state_machine::{
    Command, CommandTx, OnEvent, State, event::Event, states::Public,
};

const LOG_TARGET: &str = lb_log_targets_libp2p::behaviour::nat::state_machine::PUBLIC;

/// The `Public` state represents a state where the node's address is known and
/// confirmed to be publicly reachable. In this state, the address is
/// periodically tested by the `autonat` client to ensure it remains valid. If
/// the address is found to be unreachable, the swarm stops advertising it and
/// the state machine transitions to the `TestIfPublic` state to re-evaluate the
/// node's reachability. When the default gateway changes and faces one of the
/// node's listen addresses, the swarm stops advertising the address as well,
/// and the state machine transitions to the `TryMapAddress` state to map that
/// listen address. The address stays if it is that listen address itself, as
/// then no NAT stands between the node and the gateway. The node still maps
/// that address, as the new gateway may block incoming connections until asked
/// to open the port. A failed mapping leaves the state as it is: it shows that
/// the gateway does not open ports on request, not that the address is
/// unreachable.
impl OnEvent for State<Public> {
    fn on_event(self: Box<Self>, event: Event, command_tx: &CommandTx) -> Box<dyn OnEvent> {
        match event {
            Event::AutonatClientTestOk(addr) if self.state.address() == &addr => {
                command_tx.force_send(Command::ScheduleAutonatClientTest(addr));
                self
            }
            Event::AutonatClientTestFailed(addr) if self.state.address() == &addr => {
                command_tx.force_send(Command::ExternalAddrExpired(addr));
                self.boxed(Public::into_test_if_public)
            }
            Event::DefaultGatewayChanged {
                local_address: Some(addr),
                ..
            } if self.state.address() != &addr => {
                command_tx.force_send(Command::ExternalAddrExpired(self.state.address().clone()));
                command_tx.force_send(Command::MapAddress(addr));
                self.boxed(Public::into_try_map_address)
            }
            Event::DefaultGatewayChanged {
                local_address: Some(addr),
                ..
            } => {
                command_tx.force_send(Command::MapAddress(addr));
                self
            }
            Event::NewExternalMappedAddress {
                local_address,
                external_address,
            } if self.state.address() == &local_address
                && self.state.address() != &external_address =>
            {
                command_tx.force_send(Command::ExternalAddrExpired(self.state.address().clone()));
                command_tx.force_send(Command::NewExternalAddrCandidate(external_address.clone()));
                self.boxed(|state| state.into_test_if_mapped_public(external_address))
            }
            Event::AutonatClientTestOk(addr) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    "State<Public>: ignoring autonat success for {} (expected {}).",
                    addr,
                    self.state.address(),
                );
                self
            }
            Event::AutonatClientTestFailed(addr) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    "State<Public>: Ignoring failed autonat test for mismatched address {} (expected {}).",
                    addr,
                    self.state.address(),
                );
                self
            }
            _ => self,
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc::{error::TryRecvError, unbounded_channel};

    use super::Command;
    use crate::behaviour::nat::state_machine::{
        StateMachine,
        states::{Public, TestIfMappedPublic, TestIfPublic, TryMapAddress},
        transitions::fixtures::{
            ADDR, ADDR_1, all_events, autonat_failed, autonat_failed_address_mismatch, autonat_ok,
            autonat_ok_address_mismatch, default_gateway_changed, mapping_ok_new_external_address,
        },
    };

    #[test]
    fn autonat_ok_event_causes_scheduling_new_test() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        state_machine.inner = Some(Public::for_test(ADDR.clone()));
        let event = autonat_ok();
        state_machine.on_test_event(event);
        assert_eq!(
            state_machine.inner.as_ref().unwrap(),
            &Public::for_test(ADDR.clone())
        );
        assert_eq!(
            rx.try_recv(),
            Ok(Command::ScheduleAutonatClientTest(ADDR.clone()))
        );
    }

    #[test]
    fn autonat_client_failed_expires_address_and_causes_transition_to_test_if_public() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        // Local address ADDR_1, confirmed address ADDR
        state_machine.inner = Some(Public::for_test_with_addrs(ADDR_1.clone(), ADDR.clone()));
        let event = autonat_failed();
        state_machine.on_test_event(event);
        assert_eq!(
            state_machine.inner.as_ref().unwrap(),
            &TestIfPublic::for_test(ADDR_1.clone())
        );
        assert_eq!(
            rx.try_recv(),
            Ok(Command::ExternalAddrExpired(ADDR.clone()))
        );
    }

    #[test]
    fn address_mismatch_in_autonat_ok_event_is_ignored() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        state_machine.inner = Some(Public::for_test(ADDR.clone()));
        state_machine.on_test_event(autonat_ok_address_mismatch());
        assert_eq!(
            state_machine.inner.as_ref().unwrap(),
            &Public::for_test(ADDR.clone())
        );
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn address_mismatch_in_autonat_failed_event_is_ignored() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        state_machine.inner = Some(Public::for_test(ADDR.clone()));
        state_machine.on_test_event(autonat_failed_address_mismatch());
        assert_eq!(
            state_machine.inner.as_ref().unwrap(),
            &Public::for_test(ADDR.clone())
        );
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn default_gateway_changed_event_expires_address_and_causes_transition_to_try_map_address() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        // Local address ADDR, confirmed address ADDR_1
        state_machine.inner = Some(Public::for_test_with_addrs(ADDR.clone(), ADDR_1.clone()));
        state_machine.on_test_event(default_gateway_changed());
        assert_eq!(
            state_machine.inner.as_ref().unwrap(),
            &TryMapAddress::for_test(ADDR.clone())
        );
        assert_eq!(
            rx.try_recv(),
            Ok(Command::ExternalAddrExpired(ADDR_1.clone()))
        );
        assert_eq!(rx.try_recv(), Ok(Command::MapAddress(ADDR.clone())));
    }

    #[test]
    fn default_gateway_changed_event_facing_confirmed_address_maps_it_without_expiring_it() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        // The new gateway faces ADDR, which is the confirmed address itself.
        state_machine.inner = Some(Public::for_test(ADDR.clone()));
        state_machine.on_test_event(default_gateway_changed());
        assert_eq!(
            state_machine.inner.as_ref().unwrap(),
            &Public::for_test(ADDR.clone())
        );
        assert_eq!(rx.try_recv(), Ok(Command::MapAddress(ADDR.clone())));
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn mapping_to_new_address_expires_address_and_causes_transition_to_test_if_mapped_public() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        // The new gateway maps the confirmed address ADDR to ADDR_1.
        state_machine.inner = Some(Public::for_test(ADDR.clone()));
        state_machine.on_test_event(mapping_ok_new_external_address());
        assert_eq!(
            state_machine.inner.as_ref().unwrap(),
            &TestIfMappedPublic::for_test(ADDR.clone(), ADDR_1.clone())
        );
        assert_eq!(
            rx.try_recv(),
            Ok(Command::ExternalAddrExpired(ADDR.clone()))
        );
        assert_eq!(
            rx.try_recv(),
            Ok(Command::NewExternalAddrCandidate(ADDR_1.clone()))
        );
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn other_events_are_ignored() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        state_machine.inner = Some(Public::for_test(ADDR.clone()));

        let mut other_events = all_events();
        other_events.remove(&autonat_ok());
        other_events.remove(&autonat_ok_address_mismatch());
        other_events.remove(&autonat_failed());
        other_events.remove(&autonat_failed_address_mismatch());
        other_events.remove(&default_gateway_changed());
        other_events.remove(&mapping_ok_new_external_address());

        for event in other_events {
            state_machine.on_test_event(event);
            assert_eq!(
                state_machine.inner.as_ref().unwrap(),
                &Public::for_test(ADDR.clone())
            );
            assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
        }
    }
}
