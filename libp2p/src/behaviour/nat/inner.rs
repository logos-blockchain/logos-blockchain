use std::{
    net::Ipv4Addr,
    task::{Context, Poll},
    time::Duration,
};

use either::Either;
use futures::{
    FutureExt as _,
    future::{BoxFuture, Fuse, OptionFuture},
};
use lb_log_targets::libp2p as lb_log_targets_libp2p;
use libp2p::{
    Multiaddr, PeerId, autonat,
    core::{Endpoint, transport::PortUse},
    multiaddr::Protocol,
    swarm::{
        ConnectionDenied, ConnectionId, ExpiredListenAddr, FromSwarm, NetworkBehaviour,
        NewExternalAddrCandidate, NewListenAddr, THandler, THandlerInEvent, THandlerOutEvent,
        ToSwarm,
    },
};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::{
    behaviour::nat::{
        address_mapper,
        address_mapper::{AddressMapperBehaviour, NatMapper, protocols::ProtocolManager},
        gateway_monitor::{
            GatewayDetector, GatewayMonitor, GatewayMonitorEvent, SystemGatewayDetector,
        },
        state_machine::{Command, StateMachine, is_global},
    },
    config::TraversalSettings,
};

type Task = BoxFuture<'static, Multiaddr>;

const LOG_TARGET: &str = lb_log_targets_libp2p::behaviour::nat::INNER;

pub struct InnerNatBehaviour<Rng, Mapper, Detector>
where
    Rng: rand::Rng + 'static,
{
    /// `AutoNAT` client behaviour which is used to confirm if addresses of our
    /// node are indeed publicly reachable.
    autonat_client_behaviour: autonat::v2::client::Behaviour<Rng>,
    /// The address mapper behaviour is used to map the node's addresses at the
    /// default gateway using one of the protocols: `PCP`, `NAT-PMP`,
    /// `UPNP-IGD`.
    address_mapper_behaviour: AddressMapperBehaviour<Mapper>,
    /// Gateway monitor that periodically checks for gateway address changes
    /// and triggers re-mapping when the gateway changes.
    gateway_monitor: GatewayMonitor<Detector>,
    /// The state machine reacts to events from the swarm and from the
    /// sub-behaviours of the `InnerNatBehaviour` and issues commands to the
    /// `InnerNatBehaviour`.
    state_machine: StateMachine,
    /// Commands issued by the state machine are received through this end of
    /// the channel.
    command_rx: UnboundedReceiver<Command>,
    /// Used to schedule "re-tests" for already confirmed external addresses via
    /// the `autonat_client_behaviour`. Unused outside of the states that
    /// require periodic maintenance.
    next_autonat_client_tick: Fuse<OptionFuture<Task>>,
    /// Interval for the above ticker.
    autonat_client_tick_interval: Duration,
    /// The swarm's listen addresses, in the order the swarm reported them.
    listen_addresses: Vec<Multiaddr>,
}

pub type NatBehaviour<Rng> = InnerNatBehaviour<Rng, ProtocolManager, SystemGatewayDetector>;

impl<Rng: rand::Rng + 'static> NatBehaviour<Rng> {
    pub fn new(rng: Rng, settings: &TraversalSettings) -> Self {
        let address_mapper_behaviour =
            AddressMapperBehaviour::<ProtocolManager>::new(settings.mapping);

        let gateway_monitor =
            GatewayMonitor::<SystemGatewayDetector>::new(settings.gateway_monitor);

        Self::create(rng, settings, address_mapper_behaviour, gateway_monitor)
    }
}

impl<Rng, Mapper, Detector> InnerNatBehaviour<Rng, Mapper, Detector>
where
    Rng: rand::Rng + 'static,
{
    fn create(
        rng: Rng,
        settings: &TraversalSettings,
        address_mapper_behaviour: AddressMapperBehaviour<Mapper>,
        gateway_monitor: GatewayMonitor<Detector>,
    ) -> Self {
        let autonat_config = settings.autonat.to_libp2p_config();
        let autonat_client_tick_interval = settings
            .autonat
            .retest_successful_external_addresses_interval;

        let autonat_client_behaviour = autonat::v2::client::Behaviour::new(rng, autonat_config);

        let (command_tx, command_rx) = tokio::sync::mpsc::unbounded_channel();
        let state_machine = StateMachine::new(command_tx);

        Self {
            autonat_client_behaviour,
            address_mapper_behaviour,
            gateway_monitor,
            state_machine,
            command_rx,
            next_autonat_client_tick: OptionFuture::default().fuse(),
            autonat_client_tick_interval,
            listen_addresses: Vec::new(),
        }
    }
}

impl<Rng, Mapper, Detector> InnerNatBehaviour<Rng, Mapper, Detector>
where
    Rng: rand::Rng + 'static,
    Detector: GatewayDetector,
{
    /// The first listen address on the network interface that holds the
    /// default route, the only kind of address that the default gateway can
    /// map. With an unspecified listen IP, the swarm reports one listen address
    /// per interface, usually loopback first.
    fn gateway_facing_listen_address(&self) -> Option<&Multiaddr> {
        let interface_addresses = Detector::default_interface_addresses()
            .inspect_err(|e| {
                tracing::warn!(target: LOG_TARGET, "Failed to find the default interface: {e}");
            })
            .ok()?;
        first_address_on(&self.listen_addresses, &interface_addresses)
    }
}

impl<Rng, Mapper, Detector> InnerNatBehaviour<Rng, Mapper, Detector>
where
    Rng: rand::Rng + 'static,
    Mapper: NatMapper + 'static,
    Detector: GatewayDetector + 'static,
{
    /// Carries out a `command` of the state machine and returns the part of it
    /// that is up to the swarm, if any.
    fn on_command(
        &mut self,
        command: Command,
    ) -> Option<ToSwarm<<Self as NetworkBehaviour>::ToSwarm, THandlerInEvent<Self>>> {
        match command {
            Command::ScheduleAutonatClientTest(addr) => {
                self.next_autonat_client_tick = OptionFuture::from(Some(
                    tokio::time::sleep(self.autonat_client_tick_interval)
                        .map(|()| addr)
                        .boxed(),
                ))
                .fuse();
                None
            }
            Command::MapAddress(addr) => {
                self.address_mapper_behaviour.map_address(addr);
                None
            }
            // The node's own mapped address skips the filter for the candidates
            // that peers report.
            Command::NewExternalAddrCandidate(addr) => {
                self.autonat_client_behaviour
                    .on_swarm_event(FromSwarm::NewExternalAddrCandidate(
                        NewExternalAddrCandidate { addr: &addr },
                    ));
                None
            }
            Command::ExternalAddrConfirmed(addr) => {
                tracing::debug!(target: LOG_TARGET, "Confirming external address {addr}");
                Some(ToSwarm::ExternalAddrConfirmed(addr))
            }
            Command::ExternalAddrExpired(addr) => Some(ToSwarm::ExternalAddrExpired(addr)),
        }
    }
}

/// The first of `listen_addresses` whose IP is one of `interface_addresses`.
fn first_address_on<'listen>(
    listen_addresses: &'listen [Multiaddr],
    interface_addresses: &[Ipv4Addr],
) -> Option<&'listen Multiaddr> {
    listen_addresses.iter().find(|address| {
        matches!(address.iter().next(), Some(Protocol::Ip4(ip)) if interface_addresses.contains(&ip))
    })
}

/// Whether `candidate`, an address at which a peer reports seeing this node,
/// can be one: one of `listen_addresses` with its IP replaced, by one of the
/// node's own or by a global IP. A NAT in between can also have rewritten the
/// port of a global one.
fn is_plausible_candidate(candidate: &Multiaddr, listen_addresses: &[Multiaddr]) -> bool {
    let Some(Protocol::Ip4(ip)) = candidate.iter().next() else {
        return false;
    };
    let is_own_ip = listen_addresses
        .iter()
        .any(|address| address.iter().next() == Some(Protocol::Ip4(ip)));
    if !is_own_ip && !is_global(ip) {
        return false;
    }
    let comparable = |protocol| match protocol {
        Protocol::Udp(_) if !is_own_ip => Protocol::Udp(0),
        Protocol::Tcp(_) if !is_own_ip => Protocol::Tcp(0),
        protocol => protocol,
    };

    listen_addresses.iter().any(|address| {
        let mut protocols = address.iter();
        matches!(protocols.next(), Some(Protocol::Ip4(_)))
            && protocols
                .map(comparable)
                // Compare only protocol type, ignoring the port, which a NAT can rewrite.
                .eq(candidate.iter().skip(1).map(comparable))
    })
}

impl<Rng, Mapper, Detector> NetworkBehaviour for InnerNatBehaviour<Rng, Mapper, Detector>
where
    Rng: rand::Rng + 'static,
    Mapper: NatMapper + 'static,
    Detector: GatewayDetector + 'static,
{
    type ConnectionHandler =
        <autonat::v2::client::Behaviour as NetworkBehaviour>::ConnectionHandler;

    type ToSwarm = Either<
        <autonat::v2::client::Behaviour as NetworkBehaviour>::ToSwarm,
        address_mapper::Event,
    >;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.autonat_client_behaviour
            .handle_pending_inbound_connection(connection_id, local_addr, remote_addr)
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.autonat_client_behaviour
            .handle_established_inbound_connection(connection_id, peer, local_addr, remote_addr)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.autonat_client_behaviour
            .handle_pending_outbound_connection(
                connection_id,
                maybe_peer,
                addresses,
                effective_role,
            )
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.autonat_client_behaviour
            .handle_established_outbound_connection(
                connection_id,
                peer,
                addr,
                role_override,
                port_use,
            )
    }

    fn on_swarm_event(&mut self, event: FromSwarm<'_>) {
        match event {
            FromSwarm::NewListenAddr(NewListenAddr { addr, .. }) => {
                self.listen_addresses.push(addr.clone());
                // The state machine only tracks the address it can map.
                if self.gateway_facing_listen_address() == Some(addr) {
                    self.state_machine.on_event(event);
                }
            }
            FromSwarm::ExpiredListenAddr(ExpiredListenAddr { addr, .. }) => {
                self.listen_addresses
                    .retain(|listen_address| listen_address != addr);
            }
            // Peers report these, so the client tests only those that can be
            // the node's.
            FromSwarm::NewExternalAddrCandidate(NewExternalAddrCandidate { addr })
                if !is_plausible_candidate(addr, &self.listen_addresses) =>
            {
                tracing::debug!(
                    target: LOG_TARGET,
                    "Not testing implausible external address candidate {addr}"
                );
                return;
            }
            _ => {}
        }

        self.autonat_client_behaviour.on_swarm_event(event);
    }

    fn on_connection_handler_event(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.autonat_client_behaviour
            .on_connection_handler_event(peer_id, connection_id, event);
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        loop {
            if let Poll::Ready(to_swarm) = self.autonat_client_behaviour.poll(cx) {
                match to_swarm {
                    // The client confirms every address it reaches. The state
                    // machine confirms only the one it adopts, on the test
                    // result that follows.
                    ToSwarm::ExternalAddrConfirmed(_) => continue,
                    ToSwarm::GenerateEvent(event) => {
                        // Forward all autonat results to the state machine
                        // unconditionally. The state machine decides which
                        // tested addresses matter in its current state.
                        self.state_machine.on_event(&event);
                        return Poll::Ready(ToSwarm::GenerateEvent(Either::Left(event)));
                    }
                    to_swarm => return Poll::Ready(to_swarm.map_out(Either::Left)),
                }
            }

            if let Poll::Ready(to_swarm) = self.address_mapper_behaviour.poll(cx) {
                if let ToSwarm::GenerateEvent(event) = &to_swarm {
                    self.state_machine.on_event(event);
                }

                return Poll::Ready(to_swarm.map_out(Either::Right).map_in(Either::Right));
            }

            if let Poll::Ready(Some(_addr)) = self.next_autonat_client_tick.poll_unpin(cx) {
                // TODO: This is a placeholder for the missing API of the
                // autonat client
                // self.autonat_client_behaviour.retest_address(addr);
            }

            if let Poll::Ready(Some(event)) = self.gateway_monitor.poll(cx) {
                match event {
                    GatewayMonitorEvent::GatewayChanged {
                        old_gateway,
                        new_gateway,
                    } => {
                        tracing::info!(
                            target: LOG_TARGET,
                            "Gateway changed from {old_gateway:?} to {new_gateway:?}, triggering address re-mapping",
                        );

                        // The mapping is the old gateway's: drop it before the
                        // state machine reacts, so that no result of it reaches
                        // the state machine after the change.
                        self.address_mapper_behaviour.stop();

                        let local_address = self.gateway_facing_listen_address().cloned();
                        self.state_machine.on_event(
                            &address_mapper::Event::DefaultGatewayChanged {
                                old_gateway,
                                new_gateway,
                                local_address,
                            },
                        );
                    }
                }
                continue;
            }

            if let Poll::Ready(Some(command)) = self.command_rx.poll_recv(cx) {
                if let Some(to_swarm) = self.on_command(command) {
                    return Poll::Ready(to_swarm);
                }
                continue;
            }

            return Poll::Pending;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::{Cell, RefCell},
        net::IpAddr,
        sync::Arc,
        task::Waker,
    };

    use libp2p::core::transport::ListenerId;
    use rand::{SeedableRng as _, rngs::StdRng};
    use tokio::{sync::Notify, time};

    use super::*;
    use crate::{
        behaviour::nat::address_mapper::errors::AddressMapperError,
        config::{GatewaySettings, NatMappingSettings},
    };

    #[test]
    fn first_listen_address_on_the_default_interface_is_selected() {
        // What the swarm reports for an unspecified listen IP: loopback first,
        // then a bridge, then the interface that holds the default route.
        let listen_addresses: Vec<Multiaddr> = [
            "/ip4/127.0.0.1/udp/3000/quic-v1",
            "/ip4/172.17.0.1/udp/3000/quic-v1",
            "/ip4/192.168.1.10/udp/3000/quic-v1",
        ]
        .map(|address| address.parse().unwrap())
        .into();

        assert_eq!(
            first_address_on(&listen_addresses, &[Ipv4Addr::new(192, 168, 1, 10)]),
            Some(&listen_addresses[2])
        );
        assert_eq!(first_address_on(&listen_addresses, &[]), None);
    }

    #[test]
    fn only_listen_addresses_at_global_or_own_ips_are_plausible_candidates() {
        let listen_addresses: Vec<Multiaddr> = [
            "/ip4/127.0.0.1/udp/3000/quic-v1",
            "/ip4/192.168.1.10/udp/3000/quic-v1",
        ]
        .map(|address| address.parse().unwrap())
        .into();

        for candidate in [
            "/ip4/1.2.3.4/udp/3000/quic-v1",
            // A NAT rewrote the port.
            "/ip4/1.2.3.4/udp/3001/quic-v1",
            "/ip4/192.168.1.10/udp/3000/quic-v1",
            "/ip4/127.0.0.1/udp/3000/quic-v1",
        ] {
            assert!(
                is_plausible_candidate(&candidate.parse().unwrap(), &listen_addresses),
                "{candidate}"
            );
        }

        for candidate in [
            // Not shaped like a listen address.
            "/ip4/1.2.3.4/tcp/3000",
            "/ip4/1.2.3.4/udp/3000/quic-v1/p2p-circuit",
            "/ip6/2001:4860::1/udp/3000/quic-v1",
            "/dns4/example.com/udp/3000/quic-v1",
            // No NAT sits between a peer and the node's own IP.
            "/ip4/192.168.1.10/udp/3001/quic-v1",
            // Another host's private IP.
            "/ip4/192.168.1.11/udp/3000/quic-v1",
            // Not globally reachable.
            "/ip4/0.1.2.3/udp/3000/quic-v1",
            "/ip4/100.64.0.1/udp/3000/quic-v1",
            "/ip4/169.254.0.1/udp/3000/quic-v1",
            "/ip4/192.0.0.1/udp/3000/quic-v1",
            "/ip4/198.18.0.1/udp/3000/quic-v1",
            "/ip4/203.0.113.1/udp/3000/quic-v1",
            "/ip4/224.0.0.1/udp/3000/quic-v1",
            "/ip4/255.255.255.255/udp/3000/quic-v1",
        ] {
            assert!(
                !is_plausible_candidate(&candidate.parse().unwrap(), &listen_addresses),
                "{candidate}"
            );
        }
    }

    const OLD_GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
    const OLD_INTERFACE: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
    const NEW_GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const NEW_INTERFACE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 10);
    /// An interface that the node does not listen on.
    const UNLISTENED_INTERFACE: Ipv4Addr = Ipv4Addr::new(172, 16, 0, 10);
    const EXTERNAL_ADDRESS: &str = "/ip4/1.2.3.4/udp/3000/quic-v1";

    thread_local! {
        /// The default gateway and the address of the interface that faces it.
        static NETWORK: Cell<(Ipv4Addr, Ipv4Addr)> =
            const { Cell::new((OLD_GATEWAY, OLD_INTERFACE)) };
        /// How the gateway answers the mapping requests to come.
        static ANSWER: Cell<Answer> = const { Cell::new(Answer::Mapped) };
        /// The local addresses of the mapping requests, in order.
        static REQUESTS: RefCell<Vec<Multiaddr>> = const { RefCell::new(Vec::new()) };
        /// Notified whenever the node looks up the default gateway.
        static GATEWAY_LOOKUP: Arc<Notify> = Arc::new(Notify::new());
    }

    /// How the gateway answers a mapping request.
    #[derive(Clone, Copy)]
    enum Answer {
        /// It maps the address at once.
        Mapped,
        /// It refuses at once.
        Refused,
        /// It maps the address when the node next looks up the default
        /// gateway: in the poll that notices a gateway change, after the
        /// address mapper's turn.
        MappedOnGatewayLookup,
    }

    struct MockDetector;

    impl GatewayDetector for MockDetector {
        fn detect() -> Result<IpAddr, String> {
            GATEWAY_LOOKUP.with(|lookup| lookup.notify_waiters());
            Ok(NETWORK.get().0.into())
        }

        fn default_interface_addresses() -> Result<Vec<Ipv4Addr>, String> {
            Ok(vec![NETWORK.get().1])
        }
    }

    struct MockMapper;

    #[async_trait::async_trait]
    impl NatMapper for MockMapper {
        async fn map_address(
            address: &Multiaddr,
            _settings: NatMappingSettings,
        ) -> Result<Multiaddr, AddressMapperError> {
            REQUESTS.with_borrow_mut(|requests| requests.push(address.clone()));
            match ANSWER.get() {
                Answer::Mapped => {}
                Answer::Refused => {
                    return Err(AddressMapperError::PortMappingFailed(
                        "Mock refusal".to_owned(),
                    ));
                }
                Answer::MappedOnGatewayLookup => {
                    let lookup = GATEWAY_LOOKUP.with(Arc::clone);
                    lookup.notified().await;
                }
            }
            Ok(EXTERNAL_ADDRESS.parse().unwrap())
        }
    }

    type TestBehaviour = InnerNatBehaviour<StdRng, MockMapper, MockDetector>;

    /// What the address mapper is doing for the listen address on the old
    /// network when the default gateway changes.
    #[derive(Debug, Clone, Copy)]
    enum MapperState {
        /// Nothing: the state machine is testing whether the address is public.
        Idle,
        /// Waiting for the gateway to map the address.
        Mapping,
        /// Keeping up the mapping, whose external address `AutoNAT` reached.
        Active,
        /// Waiting to retry the mapping that the gateway refused.
        WaitRetry,
    }

    const MAPPER_STATES: [MapperState; 4] = [
        MapperState::Idle,
        MapperState::Mapping,
        MapperState::Active,
        MapperState::WaitRetry,
    ];

    fn listen_address(ip: Ipv4Addr) -> Multiaddr {
        Multiaddr::empty()
            .with(Protocol::Ip4(ip))
            .with(Protocol::Udp(3000))
            .with(Protocol::QuicV1)
    }

    /// The event of a mapping of `local_address`.
    fn mapped(local_address: Multiaddr) -> address_mapper::Event {
        address_mapper::Event::NewExternalMappedAddress {
            local_address,
            external_address: EXTERNAL_ADDRESS.parse().unwrap(),
        }
    }

    /// Polls `behaviour` until it is pending and returns the events of the
    /// address mapper meanwhile.
    fn poll_mapper_events(behaviour: &mut TestBehaviour) -> Vec<address_mapper::Event> {
        let mut cx = Context::from_waker(Waker::noop());
        let mut events = Vec::new();
        while let Poll::Ready(to_swarm) = behaviour.poll(&mut cx) {
            if let ToSwarm::GenerateEvent(Either::Right(event)) = to_swarm {
                events.push(event);
            }
        }
        events
    }

    /// Settings under which the node notices a gateway change before the
    /// address mapper retries a mapping that the gateway refused.
    fn traversal_settings() -> TraversalSettings {
        TraversalSettings {
            gateway_monitor: GatewaySettings {
                check_interval: Duration::from_secs(1),
            },
            ..TraversalSettings::default()
        }
    }

    /// A behaviour on the old network, listening on an address there and on
    /// one at `NEW_INTERFACE`, whose address mapper is in `mapper_state` for
    /// the former.
    fn behaviour_with(mapper_state: MapperState) -> TestBehaviour {
        NETWORK.set((OLD_GATEWAY, OLD_INTERFACE));
        let settings = traversal_settings();
        let mut behaviour = InnerNatBehaviour::create(
            StdRng::seed_from_u64(0),
            &settings,
            AddressMapperBehaviour::new(settings.mapping),
            GatewayMonitor::new(settings.gateway_monitor),
        );
        for address in [listen_address(OLD_INTERFACE), listen_address(NEW_INTERFACE)] {
            behaviour.on_swarm_event(FromSwarm::NewListenAddr(NewListenAddr {
                listener_id: ListenerId::next(),
                addr: &address,
            }));
        }

        let answer = match mapper_state {
            MapperState::Idle => return behaviour,
            MapperState::Mapping => Answer::MappedOnGatewayLookup,
            MapperState::Active => Answer::Mapped,
            MapperState::WaitRetry => Answer::Refused,
        };
        ANSWER.set(answer);
        // The state machine learns of the gateway, and has the address mapped.
        behaviour
            .state_machine
            .on_event(&address_mapper::Event::DefaultGatewayChanged {
                old_gateway: None,
                new_gateway: OLD_GATEWAY.into(),
                local_address: Some(listen_address(OLD_INTERFACE)),
            });
        let events = poll_mapper_events(&mut behaviour);
        assert_eq!(REQUESTS.take(), [listen_address(OLD_INTERFACE)]);

        if matches!(mapper_state, MapperState::Active) {
            assert_eq!(events, [mapped(listen_address(OLD_INTERFACE))]);
            behaviour
                .state_machine
                .on_event(&autonat::v2::client::Event {
                    tested_addr: EXTERNAL_ADDRESS.parse().unwrap(),
                    bytes_sent: 0,
                    server: PeerId::random(),
                    result: Ok(()),
                });
            poll_mapper_events(&mut behaviour);
        }
        behaviour
    }

    /// Moves the node to the network of `gateway`, on the interface at
    /// `interface`, where the gateway maps addresses at once. Returns the
    /// events of the address mapper from the change on, for long enough to
    /// renew or retry the old mapping.
    async fn change_network(
        behaviour: &mut TestBehaviour,
        gateway: Ipv4Addr,
        interface: Ipv4Addr,
    ) -> Vec<address_mapper::Event> {
        NETWORK.set((gateway, interface));
        ANSWER.set(Answer::Mapped);
        let settings = traversal_settings();
        time::advance(settings.gateway_monitor.check_interval).await;
        let mut events = poll_mapper_events(behaviour);
        time::advance(Duration::from_secs(
            settings.mapping.lease_duration_seconds.get().into(),
        ))
        .await;
        events.extend(poll_mapper_events(behaviour));
        events
    }

    #[tokio::test(start_paused = true)]
    async fn gateway_change_maps_only_the_listen_address_facing_the_new_gateway() {
        for mapper_state in MAPPER_STATES {
            let mut behaviour = behaviour_with(mapper_state);

            let events = change_network(&mut behaviour, NEW_GATEWAY, NEW_INTERFACE).await;

            assert_eq!(
                events,
                [mapped(listen_address(NEW_INTERFACE))],
                "{mapper_state:?}"
            );
            let requests = REQUESTS.take();
            assert!(
                requests
                    .iter()
                    .all(|address| address == &listen_address(NEW_INTERFACE)),
                "{mapper_state:?}: {requests:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn gateway_change_without_listen_address_facing_the_new_gateway_stops_mapping() {
        for mapper_state in MAPPER_STATES {
            let mut behaviour = behaviour_with(mapper_state);

            let events = change_network(&mut behaviour, NEW_GATEWAY, UNLISTENED_INTERFACE).await;

            assert!(events.is_empty(), "{mapper_state:?}: {events:?}");
            let requests = REQUESTS.take();
            assert!(requests.is_empty(), "{mapper_state:?}: {requests:?}");
        }
    }
}
