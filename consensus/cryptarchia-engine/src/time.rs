use core::num::{NonZero, NonZeroU32, NonZeroU64};

pub use lb_time::{
    Epoch, Slot,
    era::{Era, EraEntryView, EraSchedule},
};
use lb_utils::math::NonNegativeU32Ratio;

use crate::config::{SlotActivationCoeff, base_period_length};

#[derive(Copy, Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EpochConfig {
    // The stake distribution is always taken at the beginning of the previous epoch.
    // This parameters controls how many slots to wait for it to be stabilized
    // The value is computed as epoch_stake_distribution_stabilization * int(floor(k / f))
    pub epoch_stake_distribution_stabilization: NonZero<u8>,
    // This parameter controls how many slots we wait after the stake distribution
    // snapshot has stabilized to take the nonce snapshot.
    pub epoch_period_nonce_buffer: NonZero<u8>,
    // This parameter controls how many slots we wait for the nonce snapshot to be considered
    // stabilized
    pub epoch_period_nonce_stabilization: NonZero<u8>,
}

impl EpochConfig {
    /// The base periods of the first two phases, after which an epoch
    /// snapshots the nonce and the total stake of the next.
    #[must_use]
    pub fn base_periods_before_snapshot(&self) -> NonZeroU64 {
        NonZeroU64::from(self.epoch_stake_distribution_stabilization)
            .checked_add(NonZeroU64::from(self.epoch_period_nonce_buffer).get())
            .expect("Two `u8` phases span at most 510 base periods.")
    }

    /// The base periods of an epoch, the sum of its three phases.
    #[must_use]
    pub fn base_periods(&self) -> NonZeroU64 {
        self.base_periods_before_snapshot()
            .checked_add(NonZeroU64::from(self.epoch_period_nonce_stabilization).get())
            .expect("Three `u8` phases span at most 765 base periods.")
    }

    /// `L`, the slots of an epoch under `k` and `f`: its base periods times
    /// `⌊k/f⌋`, unless they number `2^64` or more, which no era allows.
    #[must_use]
    pub fn try_epoch_length(
        &self,
        security_param: NonZeroU32,
        slot_activation_coeff: SlotActivationCoeff,
    ) -> Option<NonZeroU64> {
        self.base_periods()
            .checked_mul(base_period_length(security_param, slot_activation_coeff))
    }

    /// `L`, the slots of an epoch under `k` and `f`: its base periods times
    /// `⌊k/f⌋`.
    ///
    /// # Panics
    ///
    /// If the epoch spans `2^64` slots or more, which no era allows: see
    /// [`Self::try_epoch_length`].
    #[must_use]
    pub fn epoch_length(
        &self,
        security_param: NonZeroU32,
        slot_activation_coeff: SlotActivationCoeff,
    ) -> NonZeroU64 {
        self.try_epoch_length(security_param, slot_activation_coeff)
            .expect("An era's epoch spans fewer than `2^64` slots.")
    }

    /// `N_b = ⌊L·f⌋`: the number of blocks an epoch of `L` slots is expected to
    /// produce.
    #[must_use]
    pub fn expected_blocks_per_epoch(
        &self,
        security_param: NonZeroU32,
        slot_activation_coeff: SlotActivationCoeff,
    ) -> NonZeroU64 {
        let NonNegativeU32Ratio {
            numerator,
            denominator,
        } = slot_activation_coeff.ratio();
        let epoch_length = self
            .epoch_length(security_param, slot_activation_coeff)
            .get();
        let (numerator, denominator) = (u64::from(numerator), NonZeroU64::from(denominator));
        // `⌊L·f_num/f_den⌋` without the product `L·f_num`, which can pass
        // `u64::MAX`: both terms stay below `L`, and the remainder's product
        // below `f_den·f_num`, a product of two `u32`s.
        let blocks = (epoch_length / denominator)
            .strict_mul(numerator)
            .strict_add((epoch_length % denominator).strict_mul(numerator) / denominator);
        NonZero::new(blocks).expect("an epoch expects at least `3k/2` blocks")
    }
}

#[cfg(test)]
mod tests {
    use core::num::NonZeroU128;

    use super::*;

    const fn epoch_config(phases: [u8; 3]) -> EpochConfig {
        EpochConfig {
            epoch_stake_distribution_stabilization: NonZero::new(phases[0]).unwrap(),
            epoch_period_nonce_buffer: NonZero::new(phases[1]).unwrap(),
            epoch_period_nonce_stabilization: NonZero::new(phases[2]).unwrap(),
        }
    }

    fn coeff(numerator: u32, denominator: u32) -> SlotActivationCoeff {
        SlotActivationCoeff::new(numerator, denominator.try_into().unwrap()).unwrap()
    }

    #[test]
    fn test_expected_blocks_per_epoch_is_ten_k() {
        // k = 10, f = 1/5: a base period is 50 slots and the standard 3/3/4
        // split makes the epoch ten of them.
        let epoch_config = epoch_config([3, 3, 4]);
        let k = NonZero::new(10).unwrap();
        assert_eq!(
            epoch_config.epoch_length(k, coeff(1, 5)),
            NonZero::new(500).unwrap()
        );
        assert_eq!(
            epoch_config.expected_blocks_per_epoch(k, coeff(1, 5)),
            NonZero::new(100).unwrap()
        );
    }

    /// The fewest blocks: one-period phases, `k = 1`, and values of `f` whose
    /// base period of `⌊1/f⌋` slots loses most to the floor.
    #[test]
    fn an_epoch_expects_at_least_one_block() {
        let epoch_config = epoch_config([1, 1, 1]);
        let k = NonZero::new(1).unwrap();
        for ((numerator, denominator), blocks) in [
            ((1, u32::MAX), 3),
            ((1, 1000), 3),
            ((1, 2), 3),
            ((3, 5), 1),
            ((51, 100), 1),
            ((999, 1000), 2),
        ] {
            assert_eq!(
                epoch_config
                    .expected_blocks_per_epoch(k, coeff(numerator, denominator))
                    .get(),
                blocks,
                "f = {numerator}/{denominator}"
            );
        }
    }

    /// An epoch of `(2^32 − 1)^2` slots, `255 · ⌊(2^32 − 1) · 50,529,027 / 3⌋`,
    /// whose length times the numerator of `f` passes `u64::MAX`.
    #[test]
    fn the_expected_blocks_of_a_long_epoch_are_exact() {
        let epoch_config = epoch_config([85; 3]);
        let k = NonZeroU32::MAX;
        let f = coeff(3, 50_529_027);
        let epoch_length = epoch_config.epoch_length(k, f).get();
        assert_eq!(epoch_length, u64::from(u32::MAX) * u64::from(u32::MAX));
        let ratio = f.ratio();
        let expected = u128::from(epoch_length) * u128::from(ratio.numerator)
            / NonZeroU128::from(ratio.denominator);
        assert_eq!(
            NonZeroU128::from(epoch_config.expected_blocks_per_epoch(k, f)).get(),
            expected
        );
    }

    /// `255 · 1,722,007,169 · 42,009,217 = 2^64 − 1` slots fit a `u64`, and
    /// `4 · 2^31 · 2^31 = 2^64` do not.
    #[test]
    fn an_epoch_of_2_to_the_64_slots_has_no_length() {
        assert_eq!(
            epoch_config([85; 3])
                .try_epoch_length(NonZero::new(1_722_007_169).unwrap(), coeff(1, 42_009_217))
                .map(NonZeroU64::get),
            Some(u64::MAX)
        );
        assert_eq!(
            epoch_config([1, 1, 2])
                .try_epoch_length(NonZero::new(1 << 31).unwrap(), coeff(1, 1 << 31)),
            None
        );
    }
}
