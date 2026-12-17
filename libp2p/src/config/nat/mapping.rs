use std::time::Duration;

use lb_utils::math::PositiveF64;

const DEFAULT_RENEWAL_DELAY_FRACTION: f64 = 0.8;

#[derive(Debug, Clone, Copy)]
pub struct Settings {
    pub timeout: Duration,
    pub lease_duration: Duration,
    pub max_retries: u32,
    pub renewal_delay_fraction: PositiveF64,
    pub retry_interval: Duration,
}

const fn default_timeout() -> Duration {
    Duration::from_secs(1)
}

const fn default_lifetime() -> Duration {
    Duration::from_hours(2)
}

const fn default_max_retries() -> u32 {
    3
}

fn default_renewal_delay_fraction() -> PositiveF64 {
    PositiveF64::try_from(DEFAULT_RENEWAL_DELAY_FRACTION).expect("0.8 is positive")
}

const fn default_retry_interval() -> Duration {
    Duration::from_secs(30)
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            timeout: default_timeout(),
            lease_duration: default_lifetime(),
            max_retries: default_max_retries(),
            renewal_delay_fraction: default_renewal_delay_fraction(),
            retry_interval: default_retry_interval(),
        }
    }
}
