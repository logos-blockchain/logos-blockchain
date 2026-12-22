use std::time::Duration;

use libp2p::autonat::v2::client::Config;

/// `AutoNAT` configuration options.
/// When a value is None, the libp2p defaults are used.
#[derive(Debug, Clone, Copy, Default)]
pub struct Settings {
    /// How many candidates we will test at most.
    pub max_candidates: Option<usize>,

    /// The interval at which we will attempt to confirm candidates as external
    /// addresses, only used for new candidates.
    pub probe_interval: Option<Duration>,

    /// The interval at which we will retest successful external addresses.
    /// This is used to ensure that the external address is still valid and
    /// reachable.
    pub retest_successful_external_addresses_interval: Duration,
}

impl Settings {
    #[must_use]
    pub fn to_libp2p_config(&self) -> Config {
        let mut config = Config::default();

        // Apply only the settings that were specified, leaving libp2p defaults
        // for the rest
        if let Some(max_candidates) = self.max_candidates {
            config = config.with_max_candidates(max_candidates);
        }

        if let Some(probe_interval) = self.probe_interval {
            config = config.with_probe_interval(probe_interval);
        }

        config
    }
}
