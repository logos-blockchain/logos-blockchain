use core::{num::NonZero, time::Duration};

use lb_binary_codec::canonical::BinaryEncode;
use serde::{Deserialize, Serialize};

use crate::config::deployment::{InvalidDeployment, ensure};

pub(crate) mod codec;

/// The time a block proposal takes to reach every node once it leaves the
/// Blend network.
pub const BROADCAST_DELAY: Duration = Duration::from_secs(5);

#[derive(Serialize, Deserialize, Debug, Clone, BinaryEncode)]
pub struct Settings {
    /// How long a pending transaction may stay in the mempool before it is
    /// retired.
    pub transaction_ttl_in_seconds: NonZero<u64>,
    /// How long a retired transaction stays resolvable after its age reaches
    /// the TTL.
    pub retirement_grace_in_seconds: NonZero<u64>,
}

impl Settings {
    /// Checks that a transaction's TTL and its retirement grace, which the
    /// mempool adds up, fit a `u64` number of seconds together.
    pub(super) fn validate(&self) -> Result<(), InvalidDeployment> {
        let (ttl, grace) = (
            self.transaction_ttl_in_seconds,
            self.retirement_grace_in_seconds,
        );
        ensure!(
            ttl.checked_add(grace.get()).is_some(),
            "A transaction TTL of {ttl} seconds and a retirement grace of {grace} seconds must \
             add up to a `u64` number of seconds."
        );
        Ok(())
    }

    #[must_use]
    pub const fn transaction_ttl(&self) -> Duration {
        Duration::from_secs(self.transaction_ttl_in_seconds.get())
    }

    #[must_use]
    pub const fn retirement_grace(&self) -> Duration {
        Duration::from_secs(self.retirement_grace_in_seconds.get())
    }
}
