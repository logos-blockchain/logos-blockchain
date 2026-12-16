use std::{
    net::{IpAddr, Ipv4Addr},
    pin::Pin,
    task::{Context, Poll},
};

use futures::FutureExt as _;
use lb_log_targets::libp2p as lb_log_targets_libp2p;

use crate::config::GatewaySettings;

const LOG_TARGET: &str = lb_log_targets_libp2p::behaviour::nat::GATEWAY_MONITOR;

/// Events emitted by the gateway monitor
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayMonitorEvent {
    /// Gateway address has changed
    GatewayChanged {
        /// Previous gateway address
        old_gateway: Option<IpAddr>,
        /// New gateway address
        new_gateway: IpAddr,
    },
}

pub trait GatewayDetector: Send + Sync {
    /// Detect the current gateway address
    fn detect() -> Result<IpAddr, String>;

    /// The IPv4 addresses of the network interface that holds the default
    /// route, i.e. the local addresses that the default gateway can map.
    fn default_interface_addresses() -> Result<Vec<Ipv4Addr>, String>;
}

/// System gateway detector that uses the OS's routing table to find the default
/// gateway.
///
/// This detector queries the system's network configuration to identify the
/// current default gateway IP address, which is typically the router or NAT
/// device that provides internet connectivity.
pub struct SystemGatewayDetector;

impl GatewayDetector for SystemGatewayDetector {
    fn detect() -> Result<IpAddr, String> {
        let gateway = netdev::get_default_gateway()
            .map_err(|e| format!("Failed to get default gateway: {e}"))?;
        gateway
            .ipv4
            .first()
            .map(|addr| IpAddr::V4(*addr))
            .or_else(|| gateway.ipv6.first().map(|addr| IpAddr::V6(*addr)))
            .ok_or_else(|| "Gateway has no IP address".to_owned())
    }

    fn default_interface_addresses() -> Result<Vec<Ipv4Addr>, String> {
        let interface = netdev::get_default_interface()
            .map_err(|e| format!("Failed to get default interface: {e}"))?;
        Ok(interface
            .ipv4
            .iter()
            .map(netdev::ipnet::Ipv4Net::addr)
            .collect())
    }
}

/// Gateway monitoring behavior that periodically checks for gateway changes
pub struct GatewayMonitor<Detector> {
    /// Configuration settings
    settings: GatewaySettings,
    /// Current gateway address (if known)
    current_gateway: Option<IpAddr>,
    /// Timer for periodic gateway checks
    check_timer: Pin<Box<tokio::time::Sleep>>,
    _detector: std::marker::PhantomData<Detector>,
}

impl<Detector: GatewayDetector> GatewayMonitor<Detector> {
    pub fn new(settings: GatewaySettings) -> Self {
        let check_timer = Box::pin(tokio::time::sleep(settings.check_interval));

        let mut monitor = Self {
            settings,
            current_gateway: None,
            check_timer,
            _detector: std::marker::PhantomData,
        };

        tracing::debug!(
            target: LOG_TARGET,
            "Starting gateway monitoring with {:?}s interval",
            monitor.settings.check_interval
        );

        if let Some(gateway) = Self::detect_gateway() {
            tracing::info!(target: LOG_TARGET, "Initial gateway detected: {gateway}");
            monitor.current_gateway = Some(gateway);
        }

        monitor
    }

    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<GatewayMonitorEvent>> {
        while self.check_timer.as_mut().poll_unpin(cx).is_ready() {
            self.check_timer = Box::pin(tokio::time::sleep(self.settings.check_interval));

            if let Some(event) = self.check_gateway() {
                return Poll::Ready(Some(event));
            }
        }

        Poll::Pending
    }

    fn detect_gateway() -> Option<IpAddr> {
        match Detector::detect() {
            Ok(gateway) => Some(gateway),
            Err(e) => {
                tracing::warn!(target: LOG_TARGET, "Failed to detect gateway: {e}");
                None
            }
        }
    }

    fn check_gateway(&mut self) -> Option<GatewayMonitorEvent> {
        let new_gateway = Self::detect_gateway()?;

        match self.current_gateway {
            Some(old_gateway) if old_gateway != new_gateway => {
                tracing::info!(
                    target: LOG_TARGET,
                    "Gateway address changed from {old_gateway} to {new_gateway}"
                );

                self.current_gateway = Some(new_gateway);

                Some(GatewayMonitorEvent::GatewayChanged {
                    old_gateway: Some(old_gateway),
                    new_gateway,
                })
            }
            None => {
                self.current_gateway = Some(new_gateway);

                Some(GatewayMonitorEvent::GatewayChanged {
                    old_gateway: None,
                    new_gateway,
                })
            }
            _ => None,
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
        time::Duration,
    };

    use tokio::time::timeout;

    use super::*;

    struct MockDetector;

    thread_local! {
        static CHANGE_COUNTER: AtomicUsize = const { AtomicUsize::new(0) };
    }

    impl GatewayDetector for MockDetector {
        fn detect() -> Result<IpAddr, String> {
            let count = CHANGE_COUNTER.with(|c| c.fetch_add(1, Ordering::SeqCst));
            if count == 0 {
                Ok("192.168.1.1".parse().unwrap())
            } else {
                Ok("192.168.1.254".parse().unwrap())
            }
        }

        fn default_interface_addresses() -> Result<Vec<Ipv4Addr>, String> {
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn test_gateway_changes() {
        tokio::time::pause();

        let mut monitor = GatewayMonitor::<MockDetector>::new(GatewaySettings::default());

        assert_eq!(
            monitor.current_gateway,
            Some("192.168.1.1".parse().unwrap())
        );

        tokio::time::advance(GatewaySettings::default().check_interval).await;

        timeout(Duration::from_secs(10), async {
            loop {
                if let Some(GatewayMonitorEvent::GatewayChanged { .. }) =
                    futures::future::poll_fn(|cx| monitor.poll(cx)).await
                {
                    return;
                }
            }
        })
        .await
        .unwrap();

        assert_eq!(
            monitor.current_gateway,
            Some("192.168.1.254".parse().unwrap())
        );
    }

    /// Finds the initial gateway once more before it changes.
    struct UnchangedOnceDetector;

    thread_local! {
        static UNCHANGED_ONCE_COUNTER: AtomicUsize = const { AtomicUsize::new(0) };
    }

    impl GatewayDetector for UnchangedOnceDetector {
        fn detect() -> Result<IpAddr, String> {
            let count = UNCHANGED_ONCE_COUNTER.with(|c| c.fetch_add(1, Ordering::SeqCst));
            if count < 2 {
                Ok("192.168.1.1".parse().unwrap())
            } else {
                Ok("192.168.1.254".parse().unwrap())
            }
        }

        fn default_interface_addresses() -> Result<Vec<Ipv4Addr>, String> {
            Ok(Vec::new())
        }
    }

    #[derive(Default)]
    struct WakeFlag(AtomicBool);

    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn check_without_change_wakes_the_task_for_the_next_one() {
        let settings = GatewaySettings::default();
        let mut monitor = GatewayMonitor::<UnchangedOnceDetector>::new(settings);
        let woken = Arc::new(WakeFlag::default());
        let waker = Waker::from(Arc::clone(&woken));
        let mut cx = Context::from_waker(&waker);

        assert_eq!(monitor.poll(&mut cx), Poll::Pending);
        tokio::time::advance(settings.check_interval).await;
        assert!(woken.0.swap(false, Ordering::SeqCst));

        // The first check finds the initial gateway.
        assert_eq!(monitor.poll(&mut cx), Poll::Pending);
        tokio::time::advance(settings.check_interval).await;
        assert!(woken.0.swap(false, Ordering::SeqCst));

        assert_eq!(
            monitor.poll(&mut cx),
            Poll::Ready(Some(GatewayMonitorEvent::GatewayChanged {
                old_gateway: Some("192.168.1.1".parse().unwrap()),
                new_gateway: "192.168.1.254".parse().unwrap(),
            }))
        );
    }
}
