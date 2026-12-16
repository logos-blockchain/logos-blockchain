use std::num::NonZero;

use lb_pol::LotteryConstants;
use lb_utils::math::{NonNegativeRatio, PositiveRatio, ProperFraction};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Config {
    /// `k`, the number of blocks from which `s_gen` is derived.
    security_param: NonZero<u32>,
    /// `f`, the rate of occupied slots
    slot_activation_coeff: ProperFraction,
    stake_inference: StakeInferenceParams,
    /// `W`, the width of the uncle reference window in expected
    /// block-intervals.
    uncle_reference_window_in_block: u32,
    /// The most uncles a block may reference.
    max_uncles: u8,
    /// `K`, the slots a block must lie behind the local tip to become
    /// immutable.
    finality_window: NonZero<u64>,
    /// `φ`, the occupied slots that must follow a block for it to become
    /// immutable.
    finality_floor: u64,
    /// Lottery approximation constants computed from `slot_activation_coeff`
    #[serde(skip)]
    lottery_constants: LotteryConstants,
}

/// The parameters of the total stake inference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StakeInferenceParams {
    /// `beta`, the share of the measured error each inference corrects.
    pub learning_rate: PositiveRatio,
    /// `gamma`, the least share of the current estimate the next one keeps.
    pub retained_share: ProperFraction,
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
            stake_inference: StakeInferenceParams,
            uncle_reference_window_in_block: u32,
            max_uncles: u8,
            finality_window: NonZero<u64>,
            finality_floor: u64,
        }

        let raw = RawConfig::deserialize(deserializer)?;

        Ok(Self {
            security_param: raw.security_param,
            slot_activation_coeff: raw.slot_activation_coeff,
            stake_inference: raw.stake_inference,
            uncle_reference_window_in_block: raw.uncle_reference_window_in_block,
            max_uncles: raw.max_uncles,
            finality_window: raw.finality_window,
            finality_floor: raw.finality_floor,
            lottery_constants: LotteryConstants::new(raw.slot_activation_coeff),
        })
    }
}

impl Config {
    #[must_use]
    pub fn new(
        security_param: NonZero<u32>,
        slot_activation_coeff: ProperFraction,
        stake_inference: StakeInferenceParams,
        uncle_reference_window_in_block: u32,
        max_uncles: u8,
        finality_window: NonZero<u64>,
        finality_floor: u64,
    ) -> Self {
        Self {
            security_param,
            slot_activation_coeff,
            stake_inference,
            uncle_reference_window_in_block,
            max_uncles,
            finality_window,
            finality_floor,
            lottery_constants: LotteryConstants::new(slot_activation_coeff),
        }
    }

    /// The most uncles a block may reference.
    #[must_use]
    pub const fn max_uncles(&self) -> u8 {
        self.max_uncles
    }

    /// `W * f^-1`, the maximum number of slots by which the parent of a
    /// referenced uncle may precede the block referencing it.
    ///
    /// Zero when `W` is zero, which disables uncle references.
    #[must_use]
    pub const fn uncle_reference_window_in_slot(&self) -> u64 {
        match NonZero::new(self.uncle_reference_window_in_block) {
            Some(window) => average_slots_for_blocks(window, self.slot_activation_coeff).get(),
            None => 0,
        }
    }

    #[must_use]
    pub const fn security_param(&self) -> NonZero<u32> {
        self.security_param
    }

    /// `K`, the slots a block must lie behind the local tip to become
    /// immutable.
    #[must_use]
    pub const fn finality_window(&self) -> NonZero<u64> {
        self.finality_window
    }

    /// `φ`, the occupied slots that must follow a block for it to become
    /// immutable.
    #[must_use]
    pub const fn finality_floor(&self) -> u64 {
        self.finality_floor
    }

    #[must_use]
    pub const fn slot_activation_coeff(&self) -> ProperFraction {
        self.slot_activation_coeff
    }

    #[must_use]
    pub const fn lottery_constants(&self) -> &LotteryConstants {
        &self.lottery_constants
    }

    #[must_use]
    pub const fn stake_inference(&self) -> StakeInferenceParams {
        self.stake_inference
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config() {
        let config = config(10, 5, 12);
        assert_eq!(config.security_param(), NonZero::new(10).unwrap());
        assert_eq!(config.uncle_reference_window_in_slot(), 60);
        assert_eq!(config.s_gen(), NonZero::new(12).unwrap());
        assert_eq!(config.stake_inference(), stake_inference());
    }

    /// `k = 12` and `f = 1/75`: `k/4f` is 225, which a double makes
    /// 224.99999999999997, and its floor 224.
    #[test]
    fn s_gen_is_exact() {
        assert_eq!(config(12, 75, 12).s_gen(), NonZero::new(225).unwrap());
    }

    #[test]
    fn test_zero_uncle_reference_window() {
        assert_eq!(config(10, 5, 0).uncle_reference_window_in_slot(), 0);
    }

    #[test]
    fn test_expected_blocks_per_epoch_is_six_k_f() {
        // K = 50, f = 1/5: the 4/2 split makes the epoch 300 slots.
        let slot_activation_coeff = ProperFraction::new(1, 5.try_into().unwrap()).unwrap();
        assert_eq!(
            expected_blocks_per_epoch(6 * 50, slot_activation_coeff),
            NonZero::new(60).unwrap(),
        );
    }

    fn config(k: u32, f_inverse: u32, uncle_reference_window_in_block: u32) -> Config {
        Config::new(
            NonZero::new(k).unwrap(),
            ProperFraction::new(1, f_inverse.try_into().unwrap()).unwrap(),
            stake_inference(),
            uncle_reference_window_in_block,
            4,
            NonZero::new(50).unwrap(),
            0,
        )
    }

    fn stake_inference() -> StakeInferenceParams {
        StakeInferenceParams {
            learning_rate: PositiveRatio::new(1, 2.try_into().unwrap()).unwrap(),
            retained_share: ProperFraction::new(3, 4.try_into().unwrap()).unwrap(),
        }
    }
}
