use std::{num::NonZeroU32, time::Duration};

use lb_utils::math::PositiveF64;

#[derive(Debug, Clone, Copy)]
pub struct Settings {
    pub timeout: Duration,
    pub lease_duration_seconds: NonZeroU32,
    pub max_retries: usize,
    pub renewal_delay_fraction: PositiveF64,
    pub retry_interval: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(1),
            lease_duration_seconds: u32::try_from(Duration::from_hours(2).as_secs())
                .expect("2 hours fits in a u64")
                .try_into()
                .expect("2 hours is a positive number of seconds"),
            max_retries: 3,
            renewal_delay_fraction: PositiveF64::try_from(0.8).expect("0.8 is positive"),
            retry_interval: Duration::from_secs(30),
        }
    }
}
