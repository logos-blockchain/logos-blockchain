use core::num::NonZeroUsize;
use std::num::NonZeroU128;

use lb_blend_primitives::time::RoundCount;
use lb_blend_proofs::quota::Quota;
use lb_groth16::CircuitIntegerOutOfRange;
use lb_utils::math::{NonNegativeU32Ratio, PositiveU32Ratio};
use serde::{Deserialize, Serialize};

/// `Q_C`: the messaging allowance of a single core node for one epoch, or why
/// it does not fit the width the `PoQ` circuit allows.
///
/// The spec requires the parameters to satisfy `C * ß_c > 0`, which the
/// argument types carry: `message_frequency_per_round` is positive and
/// `num_blend_layers` is non-zero, so `Q_C >= 1` for every epoch.
pub fn core_quota(
    rounds_per_epoch: RoundCount,
    message_frequency_per_round: PositiveU32Ratio,
    num_blend_layers: NonZeroUsize,
    cover_replication_factor: usize,
    membership_size: NonZeroUsize,
) -> Result<Quota, CircuitIntegerOutOfRange> {
    let NonNegativeU32Ratio {
        numerator,
        denominator,
    } = message_frequency_per_round.get();

    // `C * (ß_c + R_c * ß_c)`: the blending operations of the cover messages
    // the core nodes are expected to generate during an epoch, `C` being the
    // rounds of the epoch times `F_c`, replications included. Kept over the
    // denominator of `F_c`, so that `C` is exact: the ceiling below would add
    // one to a product a rounding pushed past the whole number it equals.
    let blending_operations = u128::from(rounds_per_epoch.get())
        .checked_mul(u128::from(numerator))
        .and_then(|operations| operations.checked_mul(num_blend_layers.get() as u128))
        .and_then(|operations| operations.checked_mul(cover_replication_factor as u128 + 1));
    let shares = NonZeroU128::from(denominator)
        .get()
        .checked_mul(membership_size.get() as u128)
        .and_then(NonZeroU128::new);

    // `Q_c = ceil(C * (ß_c + R_c * ß_c) / N)`. Operations past a `u128`, or no
    // node to share them, leave a quota no circuit holds.
    let quota = blending_operations
        .zip(shares)
        .and_then(|(operations, shares)| u64::try_from(operations.div_ceil(shares.get())).ok())
        .unwrap_or(u64::MAX);
    quota.try_into()
}

/// The quotas of an era's data messages, checked to fit the width the `PoQ`
/// circuit allows when built: `Q_L = ß_c · (1 + R_D)`, a leader's for an epoch,
/// and `Q_W = ß_c`, the one a proof of work buys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataMessageQuotas {
    replication_factor: usize,
    leadership: Quota,
    pow: Quota,
}

impl DataMessageQuotas {
    /// The quotas of data messages blended `num_blend_layers` times and
    /// replicated `replication_factor` times, unless the leadership quota,
    /// the larger, does not fit the `PoQ` circuit.
    pub fn new(
        num_blend_layers: NonZeroUsize,
        replication_factor: usize,
    ) -> Result<Self, CircuitIntegerOutOfRange> {
        // Operations past a `usize` leave a quota no circuit holds either.
        let leadership = replication_factor
            .checked_add(1)
            .and_then(|copies| num_blend_layers.get().checked_mul(copies))
            .map_or(u64::MAX, |operations| operations as u64);
        Ok(Self {
            replication_factor,
            leadership: Quota::try_new(leadership)?,
            pow: Quota::try_new(num_blend_layers.get() as u64)?,
        })
    }

    /// `Q_L = ß_c · (1 + R_D)`: the blending operations of the data messages a
    /// leader sends in an epoch, each copy of its proposal included.
    #[must_use]
    pub const fn leadership(&self) -> Quota {
        self.leadership
    }

    /// `Q_W = ß_c`: the blending operations of one data message, which one
    /// proof of work buys. Unlike `Q_L`, it counts no replication.
    #[must_use]
    pub const fn pow(&self) -> Quota {
        self.pow
    }

    /// `1 + R_D`: the copies a data message is sent in.
    #[must_use]
    pub const fn copies(&self) -> NonZeroUsize {
        NonZeroUsize::MIN
            .checked_add(self.replication_factor)
            .expect("The copies of a data message fit a `usize`, as `Q_L` does.")
    }
}

#[cfg(test)]
mod tests {
    use core::num::NonZeroUsize;
    use std::num::{NonZeroU32, NonZeroU64};

    use lb_blend_primitives::time::RoundCount;
    use lb_blend_proofs::quota::Quota;
    use lb_utils::math::PositiveU32Ratio;

    use super::core_quota;

    /// The quota of `rounds_per_epoch` rounds of one cover message each, over
    /// 3 blending operations, shared by 10 nodes.
    fn quota_of(rounds_per_epoch: u64, cover_replication_factor: usize) -> Option<u64> {
        core_quota(
            RoundCount::new(NonZeroU64::new(rounds_per_epoch).unwrap()),
            PositiveU32Ratio::new(1, NonZeroU32::MIN).unwrap(),
            NonZeroUsize::new(3).unwrap(),
            cover_replication_factor,
            NonZeroUsize::new(10).unwrap(),
        )
        .ok()
        .map(Quota::get)
    }

    #[test]
    fn each_replication_adds_the_quota_of_the_cover_messages_again() {
        assert_eq!(quota_of(100, 0), Some(30));
        assert_eq!(quota_of(100, 1), Some(60));
        assert_eq!(quota_of(100, 2), Some(90));
    }

    #[test]
    fn a_quota_past_the_width_of_the_poq_circuit_is_refused() {
        // The most rounds whose quota fits: 3 of it for every 10 rounds.
        let rounds_per_epoch = Quota::MAX / 3 * 10;

        assert_eq!(quota_of(rounds_per_epoch, 0), Some(Quota::MAX));
        assert_eq!(quota_of(rounds_per_epoch, 1), None);
    }

    /// 100 rounds at 7 cover messages per 100 rounds are 7 messages, which a
    /// double makes 7.000000000000001, and its ceiling 8.
    #[test]
    fn the_cover_messages_of_an_epoch_are_counted_exactly() {
        let quota = core_quota(
            RoundCount::new(NonZeroU64::new(100).unwrap()),
            PositiveU32Ratio::new(7, NonZeroU32::new(100).unwrap()).unwrap(),
            NonZeroUsize::MIN,
            0,
            NonZeroUsize::new(1).unwrap(),
        )
        .ok()
        .map(Quota::get);

        assert_eq!(quota, Some(7));
    }
}
