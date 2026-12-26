use lb_log_targets::libp2p as lb_log_targets_libp2p;

use crate::behaviour::nat::state_machine::{
    Command, CommandTx, OnEvent, State, event::Event, states::TryMapAddress,
};

const LOG_TARGET: &str = lb_log_targets_libp2p::behaviour::nat::state_machine::TRY_MAP_ADDRESS;

/// The `TryMapAddress` state is responsible for attempting to map the address
/// to a public-facing address on the NAT-box. If the mapping is successful, it
/// transitions to the `TestIfMappedPublic` state to verify if the mapped
/// address is indeed public. If the mapping fails, it transitions to the
/// `Private` state. A change of the default gateway ends the mapping in
/// progress: the state machine maps the listen address that faces the new
/// gateway instead, or transitions to the `Private` state if there is none. If
/// the address mapper resolves a different local address than the one
/// currently tracked, the state machine adopts that mapper result so it can
/// move forward instead of panicking. If `AutoNAT` reaches an address
/// meanwhile, the node is reachable as it is: the state machine confirms that
/// address and transitions to the `Public` state.
impl OnEvent for State<TryMapAddress> {
    fn on_event(self: Box<Self>, event: Event, command_tx: &CommandTx) -> Box<dyn OnEvent> {
        match event {
            Event::AutonatClientTestOk(addr) => {
                tracing::debug!(
                    target: LOG_TARGET,
                    "State<TryMapAddress>: AutoNAT reached {addr}, confirming it and promoting to Public.",
                );
                command_tx.confirm_external_address(&addr);
                self.boxed(|state| state.into_public(addr))
            }
            Event::NewExternalMappedAddress {
                local_address,
                external_address,
            } => {
                tracing::debug!(
                    target: LOG_TARGET,
                    "State<TryMapAddress>: Mapping succeeded for {local_address} (was tracking {}), transitioning to TestIfMappedPublic with {external_address}.",
                    self.state.addr_to_map(),
                );
                command_tx.force_send(Command::NewExternalAddrCandidate(external_address.clone()));
                self.boxed(|state| {
                    state
                        .retarget(local_address)
                        .into_test_if_mapped_public(external_address)
                })
            }
            Event::AddressMappingFailed(addr) => {
                tracing::debug!(
                    target: LOG_TARGET,
                    "State<TryMapAddress>: Mapping failed for {addr} (was tracking {}), transitioning to Private.",
                    self.state.addr_to_map(),
                );
                self.boxed(|state| state.retarget(addr).into_private())
            }
            Event::DefaultGatewayChanged { local_address, .. } => {
                if let Some(addr) = local_address {
                    command_tx.force_send(Command::MapAddress(addr));
                    self
                } else {
                    self.boxed(TryMapAddress::into_private)
                }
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
        states::{Private, Public, TestIfMappedPublic, TryMapAddress},
        transitions::fixtures::{
            ADDR, ADDR_1, all_events, autonat_ok, autonat_ok_address_mismatch,
            default_gateway_changed, default_gateway_changed_no_local_address, mapping_failed,
            mapping_failed_address_mismatch, mapping_ok, mapping_ok_address_mismatch,
            mapping_ok_new_external_address,
        },
    };

    #[test]
    fn autonat_ok_event_confirms_address_and_causes_transition_to_public() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        state_machine.inner = Some(TryMapAddress::for_test(ADDR.clone()));
        state_machine.on_test_event(autonat_ok_address_mismatch());
        assert_eq!(
            state_machine.inner.as_ref().unwrap(),
            &Public::for_test_with_addrs(ADDR.clone(), ADDR_1.clone())
        );
        assert_eq!(
            rx.try_recv(),
            Ok(Command::ExternalAddrConfirmed(ADDR_1.clone()))
        );
        assert_eq!(
            rx.try_recv(),
            Ok(Command::ScheduleAutonatClientTest(ADDR_1.clone()))
        );
    }

    #[test]
    fn new_external_mapped_address_event_causes_transition_to_test_if_mapped_public() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        state_machine.inner = Some(TryMapAddress::for_test(ADDR.clone()));
        let event = mapping_ok();
        state_machine.on_test_event(event);
        assert_eq!(
            state_machine.inner.as_ref().unwrap(),
            &TestIfMappedPublic::for_test(ADDR.clone(), ADDR.clone())
        );
        assert_eq!(
            rx.try_recv(),
            Ok(Command::NewExternalAddrCandidate(ADDR.clone()))
        );
    }

    #[test]
    fn address_mapping_failed_causes_transition_to_private() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        state_machine.inner = Some(TryMapAddress::for_test(ADDR.clone()));
        let event = mapping_failed();
        state_machine.on_test_event(event);
        assert_eq!(
            state_machine.inner.as_ref().unwrap(),
            &Private::for_test(ADDR.clone())
        );
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn address_mapping_failed_address_mismatch_transitions_to_private_for_failed_address() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        state_machine.inner = Some(TryMapAddress::for_test(ADDR.clone()));
        let event = mapping_failed_address_mismatch();
        state_machine.on_test_event(event);
        assert_eq!(
            state_machine.inner.as_ref().unwrap(),
            &Private::for_test(ADDR_1.clone())
        );
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn mapping_success_address_mismatch_transitions_to_test_if_mapped_public() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        state_machine.inner = Some(TryMapAddress::for_test(ADDR.clone()));
        let event = mapping_ok_address_mismatch();
        state_machine.on_test_event(event);
        assert_eq!(
            state_machine.inner.as_ref().unwrap(),
            &TestIfMappedPublic::for_test(ADDR_1.clone(), ADDR.clone())
        );
        assert_eq!(
            rx.try_recv(),
            Ok(Command::NewExternalAddrCandidate(ADDR.clone()))
        );
    }

    #[test]
    fn default_gateway_changed_event_stays_in_try_map_address() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        state_machine.inner = Some(TryMapAddress::for_test(ADDR.clone()));
        let event = default_gateway_changed();
        state_machine.on_test_event(event);
        assert_eq!(
            state_machine.inner.as_ref().unwrap(),
            &TryMapAddress::for_test(ADDR.clone())
        );
        assert_eq!(rx.try_recv(), Ok(Command::MapAddress(ADDR.clone())));
    }

    #[test]
    fn default_gateway_changed_event_without_local_address_causes_transition_to_private() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        state_machine.inner = Some(TryMapAddress::for_test(ADDR.clone()));
        state_machine.on_test_event(default_gateway_changed_no_local_address());
        assert_eq!(
            state_machine.inner.as_ref().unwrap(),
            &Private::for_test(ADDR.clone())
        );
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn other_events_are_ignored() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        state_machine.inner = Some(TryMapAddress::for_test(ADDR.clone()));

        let mut other_events = all_events();
        other_events.remove(&autonat_ok());
        other_events.remove(&autonat_ok_address_mismatch());
        other_events.remove(&mapping_ok());
        other_events.remove(&mapping_ok_address_mismatch());
        other_events.remove(&mapping_ok_new_external_address());
        other_events.remove(&mapping_failed());
        other_events.remove(&mapping_failed_address_mismatch());
        other_events.remove(&default_gateway_changed());
        other_events.remove(&default_gateway_changed_no_local_address());
        other_events.remove(&mapping_failed_address_mismatch());

        for event in other_events {
            state_machine.on_test_event(event);
            assert_eq!(
                state_machine.inner.as_ref().unwrap(),
                &TryMapAddress::for_test(ADDR.clone())
            );
            assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
        }
    }
}
