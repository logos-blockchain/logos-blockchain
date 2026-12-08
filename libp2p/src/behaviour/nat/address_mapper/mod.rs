pub mod errors;
pub mod protocols;

use std::{
    convert::Infallible,
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use futures::{FutureExt as _, future::BoxFuture};
use lb_log_targets::libp2p as lb_log_targets_libp2p;
use lb_utils::math::PositiveF64;
use libp2p::{
    PeerId,
    core::{Endpoint, Multiaddr, transport::PortUse},
    swarm::{
        ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerOutEvent,
        ToSwarm, dummy::ConnectionHandler,
    },
};
pub use protocols::NatMapper;
use tokio::time::{self, Sleep};

use crate::{
    behaviour::nat::address_mapper::errors::AddressMapperError, config::NatMappingSettings,
};

const LOG_TARGET: &str = lb_log_targets_libp2p::behaviour::nat::address_mapper::ROOT;

type MappingFuture = BoxFuture<'static, Result<Multiaddr, AddressMapperError>>;

/// What polling a state leads to.
enum Step {
    /// The state waits for its future or timer, which wakes the task.
    Pending(State),
    /// The state has an event for the swarm, which polls the behaviour again
    /// after it.
    Ready(ToSwarm<Event, Infallible>, State),
    /// The state gave way to one that has not been polled yet, so nothing
    /// would wake the task for it.
    Next(State),
}

trait StateTrait {
    fn poll<Mapper: NatMapper>(self, cx: &mut Context<'_>, settings: &NatMappingSettings) -> Step;
}

/// Events emitted by the NAT address mapper
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Event {
    /// Address mapping failed for the given local address
    AddressMappingFailed(Multiaddr),
    /// The default gateway has changed
    DefaultGatewayChanged {
        /// Previous gateway address
        old_gateway: Option<IpAddr>,
        /// New gateway address
        new_gateway: IpAddr,
        /// Local address that needs to be re-mapped (if available)
        local_address: Option<Multiaddr>,
    },
    /// The local address has changed
    LocalAddressChanged(Multiaddr),
    /// A new external address mapping has been successfully established
    NewExternalMappedAddress {
        /// The original local address that was mapped
        local_address: Multiaddr,
        /// The external address that was successfully mapped
        external_address: Multiaddr,
    },
}

/// Represents the current state of NAT address mapping
enum State {
    /// No NAT mapping is currently active or in progress.
    Idle(IdleState),

    /// NAT mapping is being established or renewed.
    Mapping(MappingState),

    /// NAT mapping is active and being monitored for renewal.
    Active(ActiveState),

    /// Waiting to retry after a failed mapping attempt.
    WaitRetry(WaitRetry),
}

/// No NAT mapping is currently active or in progress.
#[derive(Debug)]
struct IdleState;

/// NAT mapping is being established or renewed.
struct MappingState {
    /// Local address being mapped.
    local_address: Multiaddr,
    /// Future for the mapping operation.
    future: MappingFuture,
    /// Whether this is the initial mapping (vs renewal).
    is_initial: bool,
    /// Number of retry attempts made.
    retry_count: u32,
}

/// NAT mapping is active and being monitored for renewal.
#[derive(Debug)]
struct ActiveState {
    /// Local address that is currently mapped.
    local_address: Multiaddr,
    /// Timer for when to renew the mapping.
    renewal_timer: Pin<Box<Sleep>>,
}

/// Waiting to retry after a failed mapping attempt.
#[derive(Debug)]
struct WaitRetry {
    /// Local address to retry mapping.
    local_address: Multiaddr,
    /// Timer for when to retry.
    retry_timer: Pin<Box<Sleep>>,
    /// Number of retry attempts made so far.
    retry_count: u32,
}

impl StateTrait for IdleState {
    fn poll<Mapper: NatMapper>(
        self,
        _cx: &mut Context<'_>,
        _settings: &NatMappingSettings,
    ) -> Step {
        Step::Pending(State::Idle(self))
    }
}

impl StateTrait for MappingState {
    fn poll<Mapper: NatMapper>(
        mut self,
        cx: &mut Context<'_>,
        settings: &NatMappingSettings,
    ) -> Step {
        match self.future.poll_unpin(cx) {
            Poll::Ready(Ok(external)) => Self::handle_success(self, external, settings),
            Poll::Ready(Err(error)) => Self::handle_failure(self, &error, settings),
            Poll::Pending => Step::Pending(State::Mapping(self)),
        }
    }
}

impl MappingState {
    fn handle_success(self, external_address: Multiaddr, settings: &NatMappingSettings) -> Step {
        tracing::info!(
            target: LOG_TARGET,
            local_address = %self.local_address,
            %external_address,
            "NAT mapping established"
        );

        let local_address = self.local_address.clone();
        let new_state = State::active(
            local_address.clone(),
            settings.lease_duration,
            settings.renewal_delay_fraction,
        );

        if self.is_initial {
            Step::Ready(
                ToSwarm::GenerateEvent(Event::NewExternalMappedAddress {
                    local_address,
                    external_address,
                }),
                new_state,
            )
        } else {
            Step::Next(new_state)
        }
    }

    fn handle_failure(self, error: &AddressMapperError, settings: &NatMappingSettings) -> Step {
        tracing::warn!(
            target: LOG_TARGET,
            local_address = %self.local_address,
            %error,
            self.retry_count,
            "NAT mapping failed"
        );

        if self.retry_count < settings.max_retries {
            Step::Next(State::wait_retry(
                self.local_address,
                self.retry_count,
                Box::pin(time::sleep(settings.retry_interval)),
            ))
        } else {
            Step::Ready(
                ToSwarm::GenerateEvent(Event::AddressMappingFailed(self.local_address)),
                State::Idle(IdleState),
            )
        }
    }
}

impl StateTrait for ActiveState {
    fn poll<Mapper: NatMapper>(
        mut self,
        cx: &mut Context<'_>,
        settings: &NatMappingSettings,
    ) -> Step {
        if self.renewal_timer.poll_unpin(cx).is_ready() {
            Step::Next(State::mapping::<Mapper>(
                self.local_address,
                *settings,
                false,
                0,
            ))
        } else {
            Step::Pending(State::Active(self))
        }
    }
}

impl StateTrait for WaitRetry {
    fn poll<Mapper: NatMapper>(self, cx: &mut Context<'_>, settings: &NatMappingSettings) -> Step {
        let mut retry_timer = self.retry_timer;
        if retry_timer.poll_unpin(cx).is_ready() {
            Step::Next(State::mapping::<Mapper>(
                self.local_address,
                *settings,
                false,
                self.retry_count + 1,
            ))
        } else {
            Step::Pending(State::wait_retry(
                self.local_address,
                self.retry_count,
                retry_timer,
            ))
        }
    }
}

impl StateTrait for State {
    fn poll<Mapper: NatMapper>(self, cx: &mut Context<'_>, settings: &NatMappingSettings) -> Step {
        match self {
            Self::Idle(state) => state.poll::<Mapper>(cx, settings),
            Self::Mapping(state) => state.poll::<Mapper>(cx, settings),
            Self::Active(state) => state.poll::<Mapper>(cx, settings),
            Self::WaitRetry(state) => state.poll::<Mapper>(cx, settings),
        }
    }
}

impl State {
    fn mapping<Mapper: NatMapper>(
        address: Multiaddr,
        settings: NatMappingSettings,
        is_initial: bool,
        retry_count: u32,
    ) -> Self {
        tracing::debug!(
            target: LOG_TARGET,
            %address,
            is_initial,
            retry_count,
            "Starting NAT mapping"
        );

        let local_address = address.clone();
        let future = async move { Mapper::map_address(&local_address, settings).await }.boxed();

        Self::Mapping(MappingState {
            local_address: address,
            future,
            is_initial,
            retry_count,
        })
    }

    fn active(
        local_address: Multiaddr,
        lease_duration: Duration,
        renewal_delay_fraction: PositiveF64,
    ) -> Self {
        let renewal_delay =
            Duration::from_secs_f64(lease_duration.as_secs_f64() * renewal_delay_fraction.get());

        Self::Active(ActiveState {
            local_address,
            renewal_timer: Box::pin(time::sleep(renewal_delay)),
        })
    }

    const fn wait_retry(
        local_address: Multiaddr,
        retry_count: u32,
        retry_timer: Pin<Box<Sleep>>,
    ) -> Self {
        Self::WaitRetry(WaitRetry {
            local_address,
            retry_timer,
            retry_count,
        })
    }
}

/// Network behaviour for managing NAT address mapping
pub struct AddressMapperBehaviour<Mapper> {
    /// Current state of the NAT mapping
    state: State,
    /// Configuration settings for NAT mapping
    settings: NatMappingSettings,
    _phantom: std::marker::PhantomData<Mapper>,
}

impl<Mapper> AddressMapperBehaviour<Mapper>
where
    Mapper: NatMapper,
{
    /// Creates a new address mapper behaviour with the given settings
    pub const fn new(settings: NatMappingSettings) -> Self {
        Self {
            state: State::Idle(IdleState),
            settings,
            _phantom: std::marker::PhantomData,
        }
    }

    /// Attempts to map the given local address to an external address
    ///
    /// Returns an error if mapping is already in progress for a different
    /// address. If the same address is already mapped, this is a no-op.
    pub fn try_map_address(&mut self, address: Multiaddr) -> Result<(), AddressMapperError> {
        match &self.state {
            State::Idle(_) => {
                self.state = State::mapping::<Mapper>(address, self.settings, true, 0);
                Ok(())
            }
            State::Mapping(_) | State::WaitRetry(_) => {
                Err(AddressMapperError::MappingAlreadyInProgress)
            }
            State::Active(active_state) => {
                if active_state.local_address == address {
                    return Ok(());
                }

                tracing::info!(
                    target: LOG_TARGET,
                    old = %active_state.local_address,
                    new = %address,
                    "Replacing active mapping with new address"
                );
                self.state = State::mapping::<Mapper>(address, self.settings, true, 0);

                Ok(())
            }
        }
    }
}

impl<Mapper> NetworkBehaviour for AddressMapperBehaviour<Mapper>
where
    Mapper: NatMapper,
{
    type ConnectionHandler = ConnectionHandler;
    type ToSwarm = Event;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(ConnectionHandler)
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(ConnectionHandler)
    }

    fn on_swarm_event(&mut self, _: FromSwarm<'_>) {}

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        _: THandlerOutEvent<Self>,
    ) {
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ToSwarm<Event, Infallible>> {
        loop {
            let state = std::mem::replace(&mut self.state, State::Idle(IdleState));
            match state.poll::<Mapper>(cx, &self.settings) {
                Step::Pending(state) => {
                    self.state = state;
                    return Poll::Pending;
                }
                Step::Ready(event, state) => {
                    self.state = state;
                    return Poll::Ready(event);
                }
                Step::Next(state) => self.state = state,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        task::{Wake, Waker},
    };

    use futures::future::poll_fn;

    use super::*;

    const MOCK_EXTERNAL_ADDRESS: &str = "/ip4/203.0.113.1/tcp/12345";

    thread_local! {
        static CALL_COUNT: AtomicUsize = const { AtomicUsize::new(0) };
    }

    struct MockMapper;

    impl MockMapper {
        fn reset_mapping_attempts_count() {
            CALL_COUNT.with(|c| c.store(0, Ordering::SeqCst));
        }

        fn get_mapping_attempts_count() -> usize {
            CALL_COUNT.with(|c| c.load(Ordering::SeqCst))
        }
    }

    struct FailingMockMapper;

    impl FailingMockMapper {
        fn reset_mapping_attempts_count() {
            CALL_COUNT.with(|c| c.store(0, Ordering::SeqCst));
        }

        fn get_mapping_attempts_count() -> usize {
            CALL_COUNT.with(|c| c.load(Ordering::SeqCst))
        }
    }

    #[async_trait::async_trait]
    impl NatMapper for MockMapper {
        async fn map_address(
            _address: &Multiaddr,
            _settings: NatMappingSettings,
        ) -> Result<Multiaddr, AddressMapperError> {
            CALL_COUNT.with(|c| c.fetch_add(1, Ordering::SeqCst));
            Ok(MOCK_EXTERNAL_ADDRESS.parse().unwrap())
        }
    }

    #[async_trait::async_trait]
    impl NatMapper for FailingMockMapper {
        async fn map_address(
            _address: &Multiaddr,
            _settings: NatMappingSettings,
        ) -> Result<Multiaddr, AddressMapperError> {
            CALL_COUNT.with(|c| c.fetch_add(1, Ordering::SeqCst));
            Err(AddressMapperError::PortMappingFailed(
                "Mock mapping failure".into(),
            ))
        }
    }

    /// Records whether the task was woken.
    #[derive(Default)]
    struct WakeFlag(AtomicBool);

    impl WakeFlag {
        fn take(&self) -> bool {
            self.0.swap(false, Ordering::SeqCst)
        }
    }

    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    async fn poll_until_active<Mapper: NatMapper>(
        behaviour: &mut AddressMapperBehaviour<Mapper>,
    ) -> bool {
        time::timeout(Duration::from_secs(1), async {
            loop {
                poll_fn(|cx| {
                    drop(behaviour.poll(cx));
                    Poll::Ready(())
                })
                .await;

                if matches!(behaviour.state, State::Active { .. }) {
                    return;
                }

                time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok()
    }

    #[tokio::test]
    async fn test_successful_mapping() {
        let mut behaviour =
            AddressMapperBehaviour::<MockMapper>::new(NatMappingSettings::default());

        let address: Multiaddr = "/ip4/192.168.1.100/tcp/8080".parse().unwrap();

        behaviour.try_map_address(address.clone()).unwrap();

        let event = poll_fn(|cx| match behaviour.poll(cx) {
            Poll::Ready(ToSwarm::GenerateEvent(e)) => Poll::Ready(Some(e)),
            _ => Poll::Ready(None),
        })
        .await;

        let external_address: Multiaddr = MOCK_EXTERNAL_ADDRESS.parse().unwrap();
        assert!(
            matches!(event, Some(Event::NewExternalMappedAddress { external_address: external, local_address: local }) if external == external_address && local == address)
        );
    }

    #[tokio::test]
    async fn test_renewal() {
        time::pause();
        MockMapper::reset_mapping_attempts_count();

        let settings = NatMappingSettings {
            lease_duration: Duration::from_secs(2),
            ..Default::default()
        };

        let mut behaviour = AddressMapperBehaviour::<MockMapper>::new(settings);
        let address: Multiaddr = "/ip4/192.168.1.100/tcp/8080".parse().unwrap();
        let woken = Arc::new(WakeFlag::default());
        let waker = Waker::from(Arc::clone(&woken));
        let mut cx = Context::from_waker(&waker);

        behaviour.try_map_address(address).unwrap();

        assert!(behaviour.poll(&mut cx).is_ready());
        assert!(behaviour.poll(&mut cx).is_pending());
        assert!(matches!(behaviour.state, State::Active { .. }));
        assert_eq!(MockMapper::get_mapping_attempts_count(), 1);

        // The renewal is due after 1.6 s (80% of the lease). Polls before then
        // must not push it back.
        for _ in 0..3 {
            time::advance(Duration::from_millis(500)).await;
            assert!(behaviour.poll(&mut cx).is_pending());
            assert!(matches!(behaviour.state, State::Active { .. }));
        }
        assert!(!woken.take());

        time::advance(Duration::from_millis(200)).await;
        assert!(woken.take());

        // A single poll renews the mapping and waits for the next renewal.
        assert!(behaviour.poll(&mut cx).is_pending());
        assert!(matches!(behaviour.state, State::Active { .. }));
        assert_eq!(MockMapper::get_mapping_attempts_count(), 2);

        time::advance(Duration::from_millis(1700)).await;
        assert!(woken.take());
    }

    #[tokio::test]
    async fn test_cant_map_while_mapping() {
        let behaviour = AddressMapperBehaviour::<MockMapper>::new(NatMappingSettings::default());
        let address1: Multiaddr = "/ip4/192.168.1.100/tcp/8080".parse().unwrap();
        let address2: Multiaddr = "/ip4/192.168.1.101/tcp/8081".parse().unwrap();

        let mut behaviour = AddressMapperBehaviour {
            state: State::mapping::<MockMapper>(address1, behaviour.settings, true, 0),
            ..behaviour
        };

        let result = behaviour.try_map_address(address2);
        assert!(matches!(
            result,
            Err(AddressMapperError::MappingAlreadyInProgress)
        ));
    }

    #[tokio::test]
    async fn test_replace_active_mapping() {
        MockMapper::reset_mapping_attempts_count();

        let mut behaviour =
            AddressMapperBehaviour::<MockMapper>::new(NatMappingSettings::default());

        let address1: Multiaddr = "/ip4/192.168.1.100/tcp/8080".parse().unwrap();
        let address2: Multiaddr = "/ip4/192.168.1.101/tcp/8081".parse().unwrap();

        behaviour.try_map_address(address1).unwrap();

        assert!(poll_until_active(&mut behaviour).await);
        assert_eq!(MockMapper::get_mapping_attempts_count(), 1);

        behaviour.try_map_address(address2.clone()).unwrap();

        let event = poll_fn(|cx| match behaviour.poll(cx) {
            Poll::Ready(ToSwarm::GenerateEvent(e)) => Poll::Ready(Some(e)),
            _ => Poll::Ready(None),
        })
        .await;

        assert!(matches!(
            event,
            Some(Event::NewExternalMappedAddress { .. })
        ));
        assert_eq!(MockMapper::get_mapping_attempts_count(), 2);
    }

    #[tokio::test]
    async fn test_same_address_while_active() {
        MockMapper::reset_mapping_attempts_count();

        let mut behaviour =
            AddressMapperBehaviour::<MockMapper>::new(NatMappingSettings::default());
        let address: Multiaddr = "/ip4/192.168.1.100/tcp/8080".parse().unwrap();

        behaviour.try_map_address(address.clone()).unwrap();

        assert!(poll_until_active(&mut behaviour).await);
        assert_eq!(MockMapper::get_mapping_attempts_count(), 1);

        let result = behaviour.try_map_address(address);
        assert!(result.is_ok());

        poll_fn(|cx| {
            drop(behaviour.poll(cx));
            Poll::Ready(())
        })
        .await;

        assert_eq!(MockMapper::get_mapping_attempts_count(), 1);
    }

    #[tokio::test]
    async fn test_retry_full_cycle() {
        time::pause();
        FailingMockMapper::reset_mapping_attempts_count();

        let settings = NatMappingSettings {
            max_retries: 2,
            ..Default::default()
        };

        let mut behaviour = AddressMapperBehaviour::<FailingMockMapper>::new(settings);
        let address: Multiaddr = "/ip4/192.168.1.100/tcp/8080".parse().unwrap();
        let woken = Arc::new(WakeFlag::default());
        let waker = Waker::from(Arc::clone(&woken));
        let mut cx = Context::from_waker(&waker);

        behaviour.try_map_address(address.clone()).unwrap();

        // Each failed attempt but the last waits for a retry, which wakes the
        // task when it is due.
        for attempts in 1..=2 {
            assert!(behaviour.poll(&mut cx).is_pending());
            assert!(matches!(behaviour.state, State::WaitRetry(_)));
            assert_eq!(FailingMockMapper::get_mapping_attempts_count(), attempts);

            time::advance(Duration::from_secs(35)).await;
            assert!(woken.take());
        }

        assert!(matches!(
            behaviour.poll(&mut cx),
            Poll::Ready(ToSwarm::GenerateEvent(Event::AddressMappingFailed(addr))) if addr == address
        ));
        assert_eq!(FailingMockMapper::get_mapping_attempts_count(), 3);
        assert!(matches!(behaviour.state, State::Idle(_)));
    }
}
