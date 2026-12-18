use std::num::NonZero;

use lb_pol::LotteryConstants;
use lb_utils::math::{NonNegativeF64, NonNegativeRatio, ProperFraction};

use crate::{EraSchedule, Slot};

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Config {
    /// The `k` parameter in the Common Prefix property.
    /// Blocks deeper than k are generally considered stable and forks deeper
    /// than that trigger the additional fork selection rule, which is
    /// however only expected to be used during bootstrapping.
    security_param: NonZero<u32>,
    /// `f`, the rate of occupied slots
    slot_activation_coeff: ProperFraction,
    /// `K`, the slots a block must lie behind the tip of the local chain
    /// before Commit can make it immutable.
    finality_window: NonZero<u64>,
    /// `φ`, the occupied slots that must follow a block before Commit can make
    /// it immutable.
    finality_floor: u64,
    stake_inference_learning_rate: NonNegativeF64,
    /// `W`, the width of the uncle reference window in expected
    /// block-intervals. At least 1, so that `w(B) ≥ 1`: with `w(B) = 0`, rule
    /// 7 of Block Header Validation would refuse every block, a child of the
    /// LIB included, and fork pruning would prune the forks from the LIB.
    uncle_reference_window_in_block: NonZero<u32>,
    /// The most uncles a block may reference.
    max_uncles: u8,
    /// Lottery approximation constants computed from `slot_activation_coeff`
    #[serde(skip)]
    lottery_constants: LotteryConstants,
}

impl<'de> serde::Deserialize<'de> for Config {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(serde::Deserialize)]
        struct RawConfig {
            security_param: NonZero<u32>,
            slot_activation_coeff: ProperFraction,
            finality_window: NonZero<u64>,
            finality_floor: u64,
            stake_inference_learning_rate: NonNegativeF64,
            uncle_reference_window_in_block: NonZero<u32>,
            max_uncles: u8,
        }

        let raw = RawConfig::deserialize(deserializer)?;

        Ok(Self {
            security_param: raw.security_param,
            slot_activation_coeff: raw.slot_activation_coeff,
            finality_window: raw.finality_window,
            finality_floor: raw.finality_floor,
            stake_inference_learning_rate: raw.stake_inference_learning_rate,
            uncle_reference_window_in_block: raw.uncle_reference_window_in_block,
            max_uncles: raw.max_uncles,
            lottery_constants: LotteryConstants::new(raw.slot_activation_coeff),
        })
    }
}

impl Config {
    #[must_use]
    pub fn new(
        security_param: NonZero<u32>,
        slot_activation_coeff: ProperFraction,
        finality_window: NonZero<u64>,
        finality_floor: u64,
        stake_inference_learning_rate: NonNegativeF64,
        uncle_reference_window_in_block: NonZero<u32>,
        max_uncles: u8,
    ) -> Self {
        Self {
            security_param,
            slot_activation_coeff,
            finality_window,
            finality_floor,
            stake_inference_learning_rate,
            uncle_reference_window_in_block,
            max_uncles,
            lottery_constants: LotteryConstants::new(slot_activation_coeff),
        }
    }

    /// The most uncles a block may reference.
    #[must_use]
    pub const fn max_uncles(&self) -> u8 {
        self.max_uncles
    }

    /// `W * f^-1`, the maximum number of slots by which the parent of a
    /// referenced uncle may precede the block referencing it. At least `W`, as
    /// `f < 1`.
    #[must_use]
    pub const fn uncle_reference_window_in_slot(&self) -> u64 {
        average_slots_for_blocks(
            self.uncle_reference_window_in_block,
            self.slot_activation_coeff,
        )
        .get()
    }

    /// Whether `slots` is `W * f^-1` or more, compared without rounding.
    #[must_use]
    pub const fn reaches_uncle_reference_window(&self, slots: u64) -> bool {
        let NonNegativeRatio {
            numerator,
            denominator,
        } = self.slot_activation_coeff.get();
        let window_times_denominator =
            self.uncle_reference_window_in_block.get() as u128 * denominator.get() as u128;
        slots as u128 * numerator as u128 >= window_times_denominator
    }

    #[must_use]
    pub const fn security_param(&self) -> NonZero<u32> {
        self.security_param
    }

    #[must_use]
    pub const fn slot_activation_coeff(&self) -> ProperFraction {
        self.slot_activation_coeff
    }

    /// `K`, the finality window, in slots.
    #[must_use]
    pub const fn finality_window(&self) -> NonZero<u64> {
        self.finality_window
    }

    /// `φ`, the finality floor, in occupied slots.
    #[must_use]
    pub const fn finality_floor(&self) -> u64 {
        self.finality_floor
    }

    /// `K`, `φ` and `s_gen` of this era.
    #[must_use]
    pub const fn finality_parameters(&self) -> FinalityParameters {
        FinalityParameters {
            finality_window: self.finality_window,
            finality_floor: self.finality_floor,
            s_gen: self.s_gen(),
        }
    }

    #[must_use]
    pub const fn lottery_constants(&self) -> &LotteryConstants {
        &self.lottery_constants
    }

    #[must_use]
    pub const fn base_period_length(&self) -> NonZero<u64> {
        base_period_length(self.security_param, self.slot_activation_coeff)
    }

    /// `s = 3⌊k/f⌋`: sufficient slots such that `k` blocks have been produced
    /// with high probability.
    #[must_use]
    pub const fn slot_security_param(&self) -> NonZero<u64> {
        self.base_period_length()
            .saturating_mul(NonZero::new(3).expect("3 is non-zero"))
    }

    #[must_use]
    pub const fn stake_inference_learning_rate(&self) -> f64 {
        self.stake_inference_learning_rate.get()
    }

    /// sufficient time measured in slots to measure the density of block
    /// production with enough statistical significance.
    #[must_use]
    pub const fn s_gen(&self) -> NonZero<u64> {
        NonZero::new(genesis_density_window(
            self.security_param,
            self.slot_activation_coeff,
        ))
        .expect("s_gen with proper configuration should never be zero")
    }
}

/// `⌊k/4f⌋`: the slots [`Config::s_gen`] measures block density over, which a
/// configuration must keep above zero.
///
/// Computed in integers, as `⌊k · f_den / (4 · f_num)⌋`: a double can fall just
/// short of the whole number the quotient equals, and its floor then loses a
/// slot.
#[must_use]
pub const fn genesis_density_window(
    security_param: NonZero<u32>,
    slot_activation_coeff: ProperFraction,
) -> u64 {
    let NonNegativeRatio {
        numerator,
        denominator,
    } = slot_activation_coeff.get();
    (security_param.get() as u64 * denominator.get() as u64) / (4 * numerator as u64)
}

#[must_use]
pub const fn base_period_length(
    security_param: NonZero<u32>,
    slot_activation_coeff: ProperFraction,
) -> NonZero<u64> {
    average_slots_for_blocks(security_param, slot_activation_coeff)
}

/// `⌊n/f⌋`: the slots in which `n` blocks are expected.
///
/// Computed in integers, as `⌊n · f_den / f_num⌋`: a double can fall just
/// short of the whole number the quotient equals, and its floor then loses a
/// slot.
#[must_use]
pub const fn average_slots_for_blocks(
    num_blocks: NonZero<u32>,
    slot_activation_coeff: ProperFraction,
) -> NonZero<u64> {
    let NonNegativeRatio {
        numerator,
        denominator,
    } = slot_activation_coeff.get();
    // Below 1, `f` spreads each block over at least one slot.
    NonZero::new((num_blocks.get() as u64 * denominator.get() as u64) / numerator as u64)
        .expect("a block takes at least one slot when `f` is below 1")
}

/// `N_b`: the number of blocks an epoch of `epoch_length` slots is expected to
/// produce, `epoch_length * f`.
///
/// For the standard 3/3/4 phase split this works out to `10k`: the epoch spans
/// ten base periods and a base period is `k / f` slots. It is therefore never a
/// free parameter — anything that needs a per-epoch block count derives it from
/// the schedule rather than carrying its own copy.
///
/// # Panics
///
/// If an epoch is too short to expect a block, since such a chain produces no
/// blocks at all.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    reason = "Below 1, `f` keeps the quotient below `epoch_length`, a `u64`."
)]
pub const fn expected_blocks_per_epoch(
    epoch_length: u64,
    slot_activation_coeff: ProperFraction,
) -> NonZero<u64> {
    let NonNegativeRatio {
        numerator,
        denominator,
    } = slot_activation_coeff.get();
    // Widened so the multiplication cannot wrap: `epoch_length` spans the whole
    // of `u64` and the numerator the whole of `u32`.
    let blocks = (epoch_length as u128 * numerator as u128) / denominator.get() as u128;
    NonZero::new(blocks as u64)
        .expect("expected_blocks_per_epoch with proper configuration should never be zero")
}

/// `K`, `φ` and `s_gen` of one era.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalityParameters {
    /// `K`, in slots.
    pub finality_window: NonZero<u64>,
    /// `φ`, in occupied slots.
    pub finality_floor: u64,
    /// `s_gen = ⌊k/4f⌋`, in slots.
    pub s_gen: NonZero<u64>,
}

/// `K`, `φ` and `s_gen` of the era of `slot` in `era_schedule`. A rule that
/// measures `K` or `s_gen` slots between two slots passes the earlier of them.
/// `config` reads the consensus config of an era.
#[must_use]
pub fn finality_parameters_at<Parameters>(
    era_schedule: &EraSchedule<Parameters>,
    slot: Slot,
    config: impl Fn(&Parameters) -> &Config,
) -> FinalityParameters {
    config(era_schedule.at_slot(slot).parameters).finality_parameters()
}

/// `w(B)` of a block `B` of `slot`: the largest uncle reference window, in
/// slots, over the era of `slot` and every later era of `era_schedule`.
/// `config` reads the consensus config of an era.
#[must_use]
pub fn widest_uncle_window<Parameters>(
    era_schedule: &EraSchedule<Parameters>,
    slot: Slot,
    config: impl Fn(&Parameters) -> &Config,
) -> u64 {
    let first_slot = era_schedule.at_slot(slot).first_slot;
    era_schedule
        .iter()
        .filter(|era| era.first_slot >= first_slot)
        .map(|era| config(era.parameters).uncle_reference_window_in_slot())
        .max()
        .expect("The era of `slot` is in the schedule.")
}

#[cfg(test)]
mod tests {
    use std::ops::Mul as _;

    use super::*;

    #[test]
    fn test_config() {
        let config = Config::new(
            NonZero::new(10).unwrap(),
            ProperFraction::new(1, 5.try_into().unwrap()).unwrap(),
            NonZero::new(150).unwrap(),
            10,
            0.1.try_into().unwrap(),
            NonZero::new(12).unwrap(),
            4,
        );
        assert_eq!(config.security_param(), NonZero::new(10).unwrap());
        assert_eq!(config.base_period_length(), NonZero::new(50).unwrap());
        assert_eq!(config.slot_security_param(), NonZero::new(150).unwrap());
        assert_eq!(config.uncle_reference_window_in_slot(), 60);
        assert_eq!(config.s_gen(), NonZero::new(12).unwrap());
        assert_eq!(
            config.stake_inference_learning_rate().mul(10.0).floor() as u64,
            1,
        );
    }

    /// `k = 12` and `f = 1/75`: `k/f` is 900 and `k/4f` is 225, which a double
    /// makes 899.9999999999999 and 224.99999999999997, and their floors 899 and
    /// 224.
    #[test]
    fn the_base_period_and_s_gen_are_exact() {
        let config = Config::new(
            NonZero::new(12).unwrap(),
            ProperFraction::new(1, 75.try_into().unwrap()).unwrap(),
            NonZero::new(2_700).unwrap(),
            12,
            0.1.try_into().unwrap(),
            NonZero::new(12).unwrap(),
            4,
        );
        assert_eq!(config.base_period_length(), NonZero::new(900).unwrap());
        assert_eq!(config.s_gen(), NonZero::new(225).unwrap());
    }

    #[test]
    fn test_expected_blocks_per_epoch_is_ten_k() {
        // k = 10, f = 1/5: a base period is 50 slots and the standard 3/3/4
        // split makes the epoch ten of them.
        let slot_activation_coeff = ProperFraction::new(1, 5.try_into().unwrap()).unwrap();
        let epoch_length =
            10 * base_period_length(NonZero::new(10).unwrap(), slot_activation_coeff).get();
        assert_eq!(
            expected_blocks_per_epoch(epoch_length, slot_activation_coeff),
            NonZero::new(100).unwrap(),
        );
    }
}
