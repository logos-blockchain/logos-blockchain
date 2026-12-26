use std::{fmt::Debug, net::Ipv4Addr};

use libp2p::{Multiaddr, multiaddr::Protocol};
use tokio::sync::mpsc::UnboundedSender;

mod event;
mod states;
// #[cfg(test)]
// mod tests;
mod transitions;

use event::Event;
use states::Uninitialized;

/// Commands that can be issued by the state machine to `NatBehaviour`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    ScheduleAutonatClientTest(Multiaddr),
    MapAddress(Multiaddr),
    NewExternalAddrCandidate(Multiaddr),
    ExternalAddrConfirmed(Multiaddr),
    ExternalAddrExpired(Multiaddr),
}

#[derive(Debug)]
pub struct StateMachine {
    inner: Option<Box<dyn OnEvent>>,
    command_tx: CommandTx,
}

impl StateMachine {
    pub fn new(command_tx: UnboundedSender<Command>) -> Self {
        Self {
            inner: Some(Box::new(State::<Uninitialized>::new())),
            command_tx: command_tx.into(),
        }
    }

    pub fn on_event<E>(&mut self, event: E)
    where
        E: TryInto<Event, Error = ()>,
    {
        match event.try_into() {
            // Ignore unrecognized events
            Err(()) => {}
            // Peers can only get the node's own local addresses tested, and
            // reaching one says nothing about whether the node is public. So
            // the state machine confirms it for local peers and goes on
            // looking for a public address.
            Ok(Event::AutonatClientTestOk(addr)) if is_local(&addr) => {
                self.command_tx
                    .force_send(Command::ExternalAddrConfirmed(addr));
            }
            Ok(event) => {
                let current_state = self.inner.take().expect("State to be Some");
                self.inner = Some(current_state.on_event(event, &self.command_tx));
            }
        }
    }
}

/// Whether `address` is at an IPv4 address that is not globally reachable.
fn is_local(address: &Multiaddr) -> bool {
    matches!(address.iter().next(), Some(Protocol::Ip4(ip)) if !is_global(ip))
}

/// `Ipv4Addr::is_global`, which is unstable, with multicast excluded too.
pub(super) const fn is_global(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    !(a == 0
        || ip.is_private()
        // Shared address space, 100.64.0.0/10.
        || (a == 100 && b & 0b1100_0000 == 0b0100_0000)
        || ip.is_loopback()
        || ip.is_link_local()
        // IETF protocol assignments, 192.0.0.0/24, but for the two global ones.
        || (a == 192 && b == 0 && c == 0 && d != 9 && d != 10)
        || ip.is_documentation()
        // Benchmarking, 198.18.0.0/15.
        || (a == 198 && b & 0xfe == 18)
        // Multicast, reserved and broadcast, 224.0.0.0/3.
        || a >= 224)
}

#[derive(Debug, Clone, PartialEq)]
struct State<S> {
    pub state: S,
}

#[derive(Debug, Clone)]
struct CommandTx {
    tx: UnboundedSender<Command>,
}

impl From<UnboundedSender<Command>> for CommandTx {
    fn from(tx: UnboundedSender<Command>) -> Self {
        Self { tx }
    }
}

impl CommandTx {
    fn force_send(&self, command: Command) {
        self.tx.send(command).expect("Channel not to be closed");
    }

    /// Has the swarm advertise `address` and schedules its retest.
    fn confirm_external_address(&self, address: &Multiaddr) {
        self.force_send(Command::ExternalAddrConfirmed(address.clone()));
        self.force_send(Command::ScheduleAutonatClientTest(address.clone()));
    }
}

trait OnEvent: Debug + Send {
    fn on_event(self: Box<Self>, event: Event, command_tx: &CommandTx) -> Box<dyn OnEvent>;
}

impl<S> State<S> {
    fn boxed<T, C>(self, next_state_ctor: C) -> Box<State<T>>
    where
        C: FnOnce(S) -> T,
    {
        let Self { state } = self;
        Box::new(State {
            state: next_state_ctor(state),
        })
    }
}
