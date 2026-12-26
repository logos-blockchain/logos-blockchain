use std::time::Duration;

/// Configuration for gateway monitoring
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// How often to check for gateway address changes
    pub check_interval: Duration,
}

const fn default_check_interval() -> Duration {
    Duration::from_mins(5)
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            check_interval: default_check_interval(),
        }
    }
}
