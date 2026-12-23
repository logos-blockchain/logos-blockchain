use core::{num::NonZeroUsize, time::Duration};

use lb_key_management_system_service::{backend::preload::KeyId, keys::ZkPublicKey};
use lb_libp2p::Multiaddr;
use serde::{Deserialize, Serialize};
use serde_with::serde_as;

use crate::config::kms::serde::public_key;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub backend: BackendConfig,
    pub zk: ZkSettings,
}

#[serde_as]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct BackendConfig {
    pub listening_address: Multiaddr,
    pub max_dial_attempts_per_peer: NonZeroUsize,
    // `no_default`: `serde_as` would otherwise default a missing `Option` to
    // `None` instead of the container's `Default`.
    #[serde_as(
        as = "Option<lb_utils::bounded_duration::MinimalBoundedDuration<1, lb_utils::bounded_duration::SECOND>>",
        no_default
    )]
    pub peering_degree_check_interval: Option<Duration>,
}

impl BackendConfig {
    #[must_use]
    pub const fn default_port() -> u16 {
        3400
    }

    /// # Panics
    ///
    /// This function will panic if the constructed multiaddr string is invalid.
    #[must_use]
    pub fn default_listening_address(port: u16) -> Multiaddr {
        format!("/ip4/0.0.0.0/udp/{port}/quic-v1")
            .parse()
            .expect("Valid multiaddr structure")
    }
}

impl Default for BackendConfig {
    fn default() -> Self {
        Self {
            listening_address: Self::default_listening_address(Self::default_port()),
            max_dial_attempts_per_peer: NonZeroUsize::new(3).unwrap(),
            peering_degree_check_interval: Some(Duration::from_mins(1)),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ZkSettings {
    #[serde(
        rename = "public_key",
        deserialize_with = "public_key::<ZkPublicKey, _>"
    )]
    pub secret_key_kms_id: KeyId,
}
