use core::{
    num::{NonZeroU64, NonZeroUsize},
    time::Duration,
};

use lb_chain_service::DEFAULT_CHECKPOINT_INTERVAL_BLOCKS;
use lb_utils::bounded_duration::{MinimalBoundedDuration, SECOND};
use serde::{Deserialize, Serialize};
use serde_with::serde_as;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub bootstrap: BootstrapConfig,
    pub sync: SyncConfig,
    /// Finalized blocks between full ledger checkpoints. Larger values reduce
    /// disk writes and increase the amount of replay on restart.
    pub checkpoint_interval_blocks: NonZeroU64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bootstrap: BootstrapConfig::default(),
            sync: SyncConfig::default(),
            checkpoint_interval_blocks: DEFAULT_CHECKPOINT_INTERVAL_BLOCKS,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(default)]
pub struct SyncConfig {
    pub block_provider: BlockProviderConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct BlockProviderConfig {
    /// Upper bound on blocks returned per blocks request handled by
    /// the chain-service `BlockProvider`.
    pub batch_size: NonZeroUsize,
}

impl Default for BlockProviderConfig {
    fn default() -> Self {
        Self {
            batch_size: NonZeroUsize::new(1000).unwrap(),
        }
    }
}

#[serde_as]
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct BootstrapConfig {
    #[serde_as(as = "MinimalBoundedDuration<0, SECOND>")]
    pub prolonged_bootstrap_period: Duration,
    pub force_bootstrap: bool,
    pub offline_grace_period: OfflineGracePeriodConfig,
    /// While bootstrapping, the ledger states are kept in memory only for the
    /// local chain and this many other forks, the highest ones. The states of
    /// the other forks are rebuilt from stored blocks when needed.
    pub max_forks_with_states_in_memory: usize,
}

impl Default for BootstrapConfig {
    fn default() -> Self {
        Self {
            prolonged_bootstrap_period: Duration::from_hours(1),
            force_bootstrap: bool::default(),
            offline_grace_period: OfflineGracePeriodConfig::default(),
            max_forks_with_states_in_memory: 16,
        }
    }
}

#[serde_as]
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct OfflineGracePeriodConfig {
    /// Maximum duration a node can be offline before forcing bootstrap mode
    #[serde_as(as = "MinimalBoundedDuration<0, SECOND>")]
    pub grace_period: Duration,
    /// Interval at which to record the current timestamp and engine state
    #[serde_as(as = "MinimalBoundedDuration<0, SECOND>")]
    pub state_recording_interval: Duration,
}

impl Default for OfflineGracePeriodConfig {
    fn default() -> Self {
        Self {
            grace_period: Duration::from_mins(20),
            state_recording_interval: Duration::from_mins(1),
        }
    }
}
