use std::task::{Context, Poll};

use either::Either;
use libp2p::{
    Multiaddr, PeerId, autonat,
    core::{Endpoint, transport::PortUse},
    swarm::{
        ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, NewListenAddr, THandler,
        THandlerInEvent, THandlerOutEvent, ToSwarm,
        behaviour::toggle::{Toggle, ToggleConnectionHandler},
    },
};

mod address_mapper;
mod gateway_monitor;
mod inner;
mod state_machine;

use crate::{
    behaviour::nat::inner::{InnerNatBehaviour, NatBehaviour},
    config::NatSettings,
};

/// This behaviour is responsible for confirming that the addresses of the node
/// are publicly reachable.
pub struct Behaviour<Rng: rand::Rng + 'static> {
    /// The static public listen address is passed through this variable to
    /// the `poll()` method. Unused if the node is not configured with a static
    /// public IP address.
    static_listen_addr: Option<Multiaddr>,
    /// Provides dynamic NAT-status detection, NAT-status improvement (via
    /// address mapping on the NAT-box), and periodic maintenance capabilities.
    /// Disabled if the node is configured with a static public IP address.
    inner_behaviour: Toggle<NatBehaviour<Rng>>,
}

impl<Rng: rand::Rng + 'static> Behaviour<Rng> {
    pub fn new(rng: Rng, nat_config: &NatSettings) -> Self {
        match nat_config {
            NatSettings::Static { external_address } => Self {
                static_listen_addr: Some(external_address.clone()),
                inner_behaviour: Toggle::from(None),
            },
            NatSettings::Traversal(traversal_settings) => Self {
                static_listen_addr: None,
                inner_behaviour: Toggle::from(Some(InnerNatBehaviour::new(
                    rng,
                    traversal_settings,
                ))),
            },
        }
    }
}

impl<Rng: rand::Rng + 'static> NetworkBehaviour for Behaviour<Rng> {
    type ConnectionHandler = ToggleConnectionHandler<
        <autonat::v2::client::Behaviour<Rng> as NetworkBehaviour>::ConnectionHandler,
    >;

    type ToSwarm = Either<
        <autonat::v2::client::Behaviour<Rng> as NetworkBehaviour>::ToSwarm,
        address_mapper::Event,
    >;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.inner_behaviour.handle_pending_inbound_connection(
            connection_id,
            local_addr,
            remote_addr,
        )
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner_behaviour.handle_established_inbound_connection(
            connection_id,
            peer,
            local_addr,
            remote_addr,
        )
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.inner_behaviour.handle_pending_outbound_connection(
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
        self.inner_behaviour.handle_established_outbound_connection(
            connection_id,
            peer,
            addr,
            role_override,
            port_use,
        )
    }

    fn on_swarm_event(&mut self, event: FromSwarm<'_>) {
        if let Some(inner_behaviour) = self.inner_behaviour.as_mut() {
            inner_behaviour.on_swarm_event(event);
        } else if let FromSwarm::NewListenAddr(NewListenAddr { addr, .. }) = event {
            self.static_listen_addr = Some(addr.clone());
        }
    }

    fn on_connection_handler_event(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.inner_behaviour
            .on_connection_handler_event(peer_id, connection_id, event);
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        if let Some(addr) = self.static_listen_addr.take() {
            return Poll::Ready(ToSwarm::ExternalAddrConfirmed(addr));
        }

        if let Poll::Ready(to_swarm) = self.inner_behaviour.poll(cx) {
            return Poll::Ready(to_swarm);
        }

        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use libp2p::{Swarm, identify, identity, swarm::SwarmEvent};
    use libp2p_swarm_test::SwarmExt as _;
    use rand::{SeedableRng as _, rngs::StdRng};
    use tokio::time::timeout;
    use tracing_subscriber::{EnvFilter, fmt::TestWriter};

    use super::*;
    use crate::config::AutonatClientSettings;

    #[derive(NetworkBehaviour)]
    pub struct Client {
        nat: Behaviour<StdRng>,
        identify: identify::Behaviour,
    }

    impl Client {
        pub fn new(public_key: identity::PublicKey) -> Self {
            let settings = NatSettings::Traversal(crate::config::TraversalSettings {
                autonat: AutonatClientSettings {
                    probe_interval: Some(Duration::from_millis(10)),
                    ..Default::default()
                },
                ..Default::default()
            });

            let rng = StdRng::seed_from_u64(1);
            let nat = Behaviour::new(rng, &settings);
            let identify =
                identify::Behaviour::new(identify::Config::new("/unittest".into(), public_key));
            Self { nat, identify }
        }
    }

    #[derive(NetworkBehaviour)]
    pub struct Server {
        autonat_server: autonat::v2::server::Behaviour<StdRng>,
        identify: identify::Behaviour,
    }

    impl Server {
        pub fn new(public_key: identity::PublicKey) -> Self {
            let rng = StdRng::seed_from_u64(2);
            let autonat_server = autonat::v2::server::Behaviour::new(rng);
            let identify =
                identify::Behaviour::new(identify::Config::new("/unittest".into(), public_key));
            Self {
                autonat_server,
                identify,
            }
        }
    }

    async fn new_swarm_with_tcp<B, F>(behaviour_fn: F) -> (Swarm<B>, Multiaddr)
    where
        B: NetworkBehaviour + Send,
        B::ToSwarm: std::fmt::Debug,
        F: FnOnce(identity::PublicKey) -> B,
    {
        let mut swarm = Swarm::new_ephemeral_tokio(|keypair| behaviour_fn(keypair.public()));
        swarm
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();

        let addr = swarm
            .wait(|e| match e {
                SwarmEvent::NewListenAddr { address, .. } => Some(address),
                _ => None,
            })
            .await;

        (swarm, addr)
    }

    #[tokio::test]
    async fn test_external_address_is_confirmed_by_autonat_server() {
        const TIMEOUT: Duration = Duration::from_millis(500);
        drop(
            tracing_subscriber::fmt()
                .with_env_filter(EnvFilter::from_default_env())
                .compact()
                .with_writer(TestWriter::default())
                .try_init(),
        );

        let (mut client, client_addr) = new_swarm_with_tcp(Client::new).await;
        let (mut server, server_addr) = new_swarm_with_tcp(Server::new).await;

        client.dial(server_addr).unwrap();

        let client_addr_clone = client_addr.clone();

        let client_task = timeout(TIMEOUT, async move {
            let autonat::v2::client::Event {
                tested_addr,
                result,
                ..
            } = client
                .wait(|e| match e {
                    SwarmEvent::Behaviour(ClientEvent::Nat(Either::Left(event))) => Some(event),
                    _ => None,
                })
                .await;

            assert_eq!(tested_addr, client_addr);
            assert!(result.is_ok());

            // The state machine confirms the address on the test result.
            let confirmed = client
                .wait(|e| match e {
                    SwarmEvent::ExternalAddrConfirmed { address } => Some(address),
                    _ => None,
                })
                .await;

            assert_eq!(confirmed, tested_addr);
        });

        // The server reports its test before its answer reaches the client, so
        // it is polled until the end of the test: a dropped server closes the
        // connection, and the client would never get its result.
        let (server_event_sender, server_event) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let event = server
                .wait(|e| match e {
                    SwarmEvent::Behaviour(ServerEvent::AutonatServer(event)) => Some(event),
                    _ => None,
                })
                .await;
            drop(server_event_sender.send(event));
            server.loop_on_next().await;
        });

        let server_task = timeout(TIMEOUT, async move {
            let autonat::v2::server::Event {
                tested_addr,
                result,
                ..
            } = server_event
                .await
                .expect("the server should report its test");

            assert_eq!(tested_addr, client_addr_clone);
            assert!(result.is_ok());
        });

        let (client_result, server_result) = tokio::join!(client_task, server_task);
        client_result.expect("No timeout");
        server_result.expect("No timeout");
    }

    #[test]
    fn test_static_address() {
        let addr: Multiaddr = "/ip4/192.0.2.1/udp/8080/quic-v1".parse().unwrap();
        let settings = NatSettings::Static {
            external_address: addr.clone(),
        };

        let rng = StdRng::seed_from_u64(3);
        let mut behavior = Behaviour::new(rng, &settings);

        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);

        match behavior.poll(&mut cx) {
            Poll::Ready(ToSwarm::ExternalAddrConfirmed(confirmed_addr)) => {
                assert_eq!(confirmed_addr, addr);
            }
            other => panic!("Expected ExternalAddrConfirmed, got: {other:?}"),
        }

        match behavior.poll(&mut cx) {
            Poll::Pending => {}
            other @ Poll::Ready(_) => {
                panic!("Expected Pending after static address consumed, got: {other:?}")
            }
        }
    }
}
