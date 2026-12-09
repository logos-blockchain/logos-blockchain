use crate::behaviour::nat::state_machine::{
    CommandTx, OnEvent, State, event::Event, states::Uninitialized,
};

/// The `Uninitialized` state is the starting point of the NAT state machine. In
/// this state, the state machine is waiting for a listening address
/// to be provided: the first one on the network interface that holds the
/// default route, the only kind the default gateway can map. Once it receives
/// it, it transitions to the `TestIfPublic` state to verify if the node is
/// public or not. A node without such an address can still be reachable: if
/// `AutoNAT` reaches one of its addresses first, the state machine confirms it
/// and transitions to the `Public` state.
impl OnEvent for State<Uninitialized> {
    fn on_event(self: Box<Self>, event: Event, command_tx: &CommandTx) -> Box<dyn OnEvent> {
        match event {
            Event::NewListenAddress(addr) => self.boxed(|state| state.into_test_if_public(addr)),
            Event::AutonatClientTestOk(addr) => {
                command_tx.confirm_external_address(&addr);
                self.boxed(|state| state.into_public(addr))
            }
            _ => self,
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc::{error::TryRecvError, unbounded_channel};

    use crate::behaviour::nat::state_machine::{
        Command, StateMachine,
        states::{Public, TestIfPublic, Uninitialized},
        transitions::fixtures::{
            ADDR, all_events, autonat_ok, autonat_ok_address_mismatch, new_listen_address,
        },
    };

    #[test]
    fn new_listen_address_event_causes_transition() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        let event = new_listen_address();
        state_machine.on_test_event(event);
        assert_eq!(
            state_machine.inner.as_ref().unwrap(),
            &TestIfPublic::for_test(ADDR.clone())
        );
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn autonat_ok_event_confirms_address_and_causes_transition_to_public() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        state_machine.on_test_event(autonat_ok());
        assert_eq!(
            state_machine.inner.as_ref().unwrap(),
            &Public::for_test(ADDR.clone())
        );
        assert_eq!(
            rx.try_recv(),
            Ok(Command::ExternalAddrConfirmed(ADDR.clone()))
        );
        assert_eq!(
            rx.try_recv(),
            Ok(Command::ScheduleAutonatClientTest(ADDR.clone()))
        );
    }

    #[test]
    fn other_events_are_ignored() {
        let (tx, mut rx) = unbounded_channel();
        let mut state_machine = StateMachine::new(tx);
        let mut other_events = all_events();
        other_events.remove(&new_listen_address());
        other_events.remove(&autonat_ok());
        other_events.remove(&autonat_ok_address_mismatch());
        for event in other_events {
            state_machine.on_test_event(event);
            assert_eq!(
                state_machine.inner.as_ref().unwrap(),
                &Uninitialized::for_test()
            );
            assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
        }
    }
}
