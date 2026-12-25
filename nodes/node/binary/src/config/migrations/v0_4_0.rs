//! 0.4.0 → the next release.
//!
//! The offline grace period's `state_recording_interval` is gone: the chain
//! record is saved after each block, not on a timer.

use serde_yaml::Value;

const OFFLINE_GRACE_PERIOD: &[&str] = &[
    "cryptarchia",
    "service",
    "bootstrap",
    "offline_grace_period",
];

pub fn migrate(config: &mut Value) {
    if let Some(offline_grace_period) = OFFLINE_GRACE_PERIOD
        .iter()
        .try_fold(config, |value, key| value.get_mut(*key))
        .and_then(Value::as_mapping_mut)
    {
        offline_grace_period.remove("state_recording_interval");
    }
}
