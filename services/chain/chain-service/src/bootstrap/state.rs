use std::time::SystemTime;

use lb_core::header::HeaderId;
use lb_log_targets::chain;
use tracing::warn;

use crate::{BootstrapConfig, OfflineGracePeriodConfig, states::LastEngineState};

const LOG_TARGET: &str = chain::service::bootstrap::OFFLINE_GRACE_PERIOD;

pub fn choose_engine_state(
    lib_id: HeaderId,
    genesis_id: HeaderId,
    config: &BootstrapConfig,
    last_engine_state: Option<&LastEngineState>,
) -> lb_cryptarchia_engine::State {
    if lib_id == genesis_id || config.force_bootstrap {
        return lb_cryptarchia_engine::State::Bootstrapping;
    }

    // TODO: Implement other criteria for bootstrapping
    //       - Checkpoint: https://github.com/logos-blockchain/logos-blockchain/issues/1454
    last_engine_state.map_or_else(
        || {
            warn!(
                target: LOG_TARGET,
                "No recorded engine state to measure the offline duration, so bootstrapping",
            );
            lb_cryptarchia_engine::State::Bootstrapping
        },
        |last_state| check_offline_grace_period(last_state, &config.offline_grace_period),
    )
}

fn check_offline_grace_period(
    last_state: &LastEngineState,
    config: &OfflineGracePeriodConfig,
) -> lb_cryptarchia_engine::State {
    let now = SystemTime::now();
    match now.duration_since(last_state.timestamp) {
        Ok(elapsed) => {
            if elapsed > config.grace_period {
                // Node has been offline longer than grace period, force
                // bootstrap
                lb_cryptarchia_engine::State::Bootstrapping
            } else {
                // Within grace period, use the last known state
                last_state.state
            }
        }
        Err(e) => {
            warn!(
                target: LOG_TARGET,
                "Offline duration measurement failed. Be conservative and bootstrap: now:{now:?}, last_state_timestamp:{:?}, error:{e:?}",
                last_state.timestamp,
            );
            lb_cryptarchia_engine::State::Bootstrapping
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn with_genesis_lib() {
        let state = choose_engine_state([0u8; 32].into(), [0u8; 32].into(), &config(false), None);
        assert_eq!(state, lb_cryptarchia_engine::State::Bootstrapping);
    }

    #[test]
    fn without_last_state() {
        let state = choose_engine_state([3u8; 32].into(), [0u8; 32].into(), &config(false), None);
        assert_eq!(state, lb_cryptarchia_engine::State::Bootstrapping);
    }

    #[test]
    fn with_force_bootstrap() {
        let state = choose_engine_state([3u8; 32].into(), [0u8; 32].into(), &config(true), None);
        assert_eq!(state, lb_cryptarchia_engine::State::Bootstrapping);
    }

    #[test]
    fn with_offline_grace_period_exceeded() {
        let last_state = LastEngineState {
            timestamp: SystemTime::now() - Duration::from_mins(30),
            state: lb_cryptarchia_engine::State::Online,
        };
        let state = choose_engine_state(
            [3u8; 32].into(),
            [0u8; 32].into(),
            &config(false),
            Some(&last_state),
        );
        assert_eq!(state, lb_cryptarchia_engine::State::Bootstrapping);
    }

    #[test]
    fn with_offline_grace_period_not_exceeded() {
        let last_state = LastEngineState {
            timestamp: SystemTime::now() - Duration::from_mins(10),
            state: lb_cryptarchia_engine::State::Online,
        };
        let state = choose_engine_state(
            [3u8; 32].into(),
            [0u8; 32].into(),
            &config(false),
            Some(&last_state),
        );
        assert_eq!(state, lb_cryptarchia_engine::State::Online);
    }

    #[test]
    fn with_last_state_bootstrapping() {
        let last_state = LastEngineState {
            timestamp: SystemTime::now() - Duration::from_mins(5),
            state: lb_cryptarchia_engine::State::Bootstrapping,
        };
        let state = choose_engine_state(
            [3u8; 32].into(),
            [0u8; 32].into(),
            &config(false),
            Some(&last_state),
        );
        assert_eq!(state, lb_cryptarchia_engine::State::Bootstrapping);
    }

    fn config(force_bootstrap: bool) -> BootstrapConfig {
        BootstrapConfig {
            prolonged_bootstrap_period: Duration::ZERO,
            force_bootstrap,
            offline_grace_period: OfflineGracePeriodConfig {
                grace_period: Duration::from_mins(20),
                state_recording_interval: Duration::from_mins(1),
            },
            max_forks_with_states_in_memory: 16,
        }
    }
}
