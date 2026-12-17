use core::{
    num::{NonZero, NonZeroU32, NonZeroU64},
    ops::Deref,
};

use lb_binary_codec::canonical::{BinaryEncode, codec_fixtures};
use lb_pol::LotteryConstants;
use lb_utils::math::{NonNegativeU32Ratio, PositiveU32Ratio, ProperU32Fraction};

/// `f`, the slot activation coefficient.
///
/// Above 0, so that some slots are occupied, and below 1, so that the lottery's
/// `ln(1 - f)` is finite. A consensus config also keeps it below `1 - 1/e`
/// (see [`InvalidConsensusConfig::LotteryOutOfField`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, BinaryEncode)]
#[serde(try_from = "NonNegativeU32Ratio", into = "NonNegativeU32Ratio")]
pub struct SlotActivationCoeff(ProperU32Fraction);

impl SlotActivationCoeff {
    /// `numerator / denominator`, if it lies strictly between 0 and 1.
    #[must_use]
    pub const fn new(numerator: u32, denominator: NonZeroU32) -> Option<Self> {
        match ProperU32Fraction::new(numerator, denominator) {
            Some(fraction) => Some(Self(fraction)),
            None => None,
        }
    }

    #[must_use]
    pub const fn get(self) -> ProperU32Fraction {
        self.0
    }

    /// The numerator and the denominator of `f`.
    #[must_use]
    pub const fn ratio(self) -> NonNegativeU32Ratio {
        self.0.get()
    }
}

impl Deref for SlotActivationCoeff {
    type Target = ProperU32Fraction;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl TryFrom<NonNegativeU32Ratio> for SlotActivationCoeff {
    type Error = String;

    fn try_from(coeff: NonNegativeU32Ratio) -> Result<Self, Self::Error> {
        let NonNegativeU32Ratio {
            numerator,
            denominator,
        } = coeff;
        Self::new(numerator, denominator).ok_or_else(|| {
            format!(
                "The slot activation coefficient {numerator}/{denominator} must be above 0 and \
                 below 1."
            )
        })
    }
}

impl From<SlotActivationCoeff> for NonNegativeU32Ratio {
    fn from(coeff: SlotActivationCoeff) -> Self {
        coeff.ratio()
    }
}

codec_fixtures!(
    SlotActivationCoeff,
    encode_only,
    SlotActivationCoeff::new(16, NonZeroU32::new(17).unwrap()).unwrap() => "1000000011000000"
);

/// Why [`Config::new`] refuses a consensus config.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidConsensusConfig {
    /// The Genesis density window, `s_gen = ⌊k/4f⌋`, holds no slot: the fork
    /// choice would compare chains over no slots at all.
    #[error(
        "The Genesis density window `s_gen = ⌊k/4f⌋` holds no slot at k = {security_param} and \
         f = {}/{}.",
        slot_activation_coeff.ratio().numerator,
        slot_activation_coeff.ratio().denominator
    )]
    EmptyGenesisDensityWindow {
        security_param: NonZeroU32,
        slot_activation_coeff: SlotActivationCoeff,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Config {
    /// The `k` parameter in the Common Prefix property.
    /// Blocks deeper than k are generally considered stable and forks deeper
    /// than that trigger the additional fork selection rule, which is
    /// however only expected to be used during bootstrapping.
    security_param: NonZeroU32,
    /// `f`, the rate of occupied slots
    slot_activation_coeff: SlotActivationCoeff,
    /// `β`, the learning rate of the total stake inference.
    stake_inference_learning_rate: PositiveU32Ratio,
    /// `W`, the width of the uncle reference window in expected
    /// block-intervals.
    uncle_reference_window_in_block: u32,
    /// The most uncles a block may reference.
    max_uncles: u8,
    /// `s_gen = ⌊k/4f⌋`, which [`Config::new`] refuses to be zero.
    #[serde(skip)]
    s_gen: NonZeroU64,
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
            security_param: NonZeroU32,
            slot_activation_coeff: SlotActivationCoeff,
            stake_inference_learning_rate: PositiveU32Ratio,
            uncle_reference_window_in_block: u32,
            max_uncles: u8,
        }

        let raw = RawConfig::deserialize(deserializer)?;
        Self::new(
            raw.security_param,
            raw.slot_activation_coeff,
            raw.stake_inference_learning_rate,
            raw.uncle_reference_window_in_block,
            raw.max_uncles,
        )
        .map_err(serde::de::Error::custom)
    }
}

impl Config {
    #[must_use]
    pub fn new(
        security_param: NonZeroU32,
        slot_activation_coeff: SlotActivationCoeff,
        stake_inference_learning_rate: PositiveU32Ratio,
        uncle_reference_window_in_block: u32,
        max_uncles: u8,
    ) -> Result<Self, InvalidConsensusConfig> {
        let s_gen = NonZero::new(genesis_density_window(
            security_param,
            slot_activation_coeff,
        ))
        .ok_or(InvalidConsensusConfig::EmptyGenesisDensityWindow {
            security_param,
            slot_activation_coeff,
        })?;
        Ok(Self {
            security_param,
            slot_activation_coeff,
            stake_inference_learning_rate,
            uncle_reference_window_in_block,
            max_uncles,
            s_gen,
            lottery_constants: LotteryConstants::new(slot_activation_coeff),
        })
    }

    /// The most uncles a block may reference.
    #[must_use]
    pub const fn max_uncles(&self) -> u8 {
        self.max_uncles
    }

    /// `⌊W/f⌋`, the maximum number of slots by which the parent of a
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
    pub const fn security_param(&self) -> NonZeroU32 {
        self.security_param
    }

    #[must_use]
    pub const fn slot_activation_coeff(&self) -> SlotActivationCoeff {
        self.slot_activation_coeff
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
    pub const fn stake_inference_learning_rate(&self) -> PositiveU32Ratio {
        self.stake_inference_learning_rate
    }

    /// `s_gen = ⌊k/4f⌋`: sufficient time measured in slots to measure the
    /// density of block production with enough statistical significance.
    #[must_use]
    pub const fn s_gen(&self) -> NonZeroU64 {
        self.s_gen
    }
}

/// `⌊0.6k⌋`, the upper bound on uncle reference window (`W` blocks).
///
/// Keeping the uncle reference window within the finalization window ensures
/// the parent of any uncle a block may reference is still above LIB.
#[must_use]
pub fn max_allowed_uncle_reference_window_in_block(security_param: NonZero<u32>) -> u32 {
    // Widen `k` to `u64` first, because `6k` can overflow `u32`.
    let k = NonZeroU64::from(security_param);
    u32::try_from(k.get() * 6 / 10).expect("floor(0.6k) <= k, so it fits in u32")
}

/// `⌊k/4f⌋`: the slots [`Config::s_gen`] measures block density over, which
/// [`Config::new`] keeps above zero.
///
/// Computed in integers, as `⌊k · f_den / (4 · f_num)⌋`: a double can fall just
/// short of the whole number the quotient equals, and its floor then loses a
/// slot. Both products fit a `u64`, being at most a `u32` times a `u32` and
/// four times a `u32`.
const fn genesis_density_window(
    security_param: NonZeroU32,
    slot_activation_coeff: SlotActivationCoeff,
) -> u64 {
    let NonNegativeU32Ratio {
        numerator,
        denominator,
    } = slot_activation_coeff.ratio();
    (security_param.get() as u64 * denominator.get() as u64) / (4 * numerator as u64)
}

/// `⌊k/f⌋`, the slots of a base period: the slots in which `k` blocks are
/// expected.
#[must_use]
pub const fn base_period_length(
    security_param: NonZeroU32,
    slot_activation_coeff: SlotActivationCoeff,
) -> NonZeroU64 {
    average_slots_for_blocks(security_param, slot_activation_coeff)
}

/// `⌊n/f⌋`: the slots in which `n` blocks are expected.
///
/// Computed in integers, as `⌊n · f_den / f_num⌋`: a double can fall just
/// short of the whole number the quotient equals, and its floor then loses a
/// slot.
#[must_use]
pub const fn average_slots_for_blocks(
    num_blocks: NonZeroU32,
    slot_activation_coeff: SlotActivationCoeff,
) -> NonZeroU64 {
    let NonNegativeU32Ratio {
        numerator,
        denominator,
    } = slot_activation_coeff.ratio();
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

#[cfg(test)]
mod tests {
    use super::*;

    const LEARNING_RATE: PositiveU32Ratio =
        PositiveU32Ratio::new(1, NonZero::new(10).unwrap()).unwrap();

    fn coeff(numerator: u32, denominator: u32) -> SlotActivationCoeff {
        SlotActivationCoeff::new(numerator, denominator.try_into().unwrap()).unwrap()
    }

    #[test]
    fn test_config() {
        let config =
            Config::new(NonZero::new(10).unwrap(), coeff(1, 5), LEARNING_RATE, 12, 4).unwrap();
        assert_eq!(config.security_param(), NonZero::new(10).unwrap());
        assert_eq!(config.base_period_length(), NonZero::new(50).unwrap());
        assert_eq!(config.slot_security_param(), NonZero::new(150).unwrap());
        assert_eq!(config.uncle_reference_window_in_slot(), 60);
        assert_eq!(config.s_gen(), NonZero::new(12).unwrap());
        assert_eq!(config.stake_inference_learning_rate(), LEARNING_RATE);
    }

    /// Settings whose `k/f` and `k/4f` a double falls short of, so that its
    /// floor loses a slot: 899.9999999999999 and 224.99999999999997 at
    /// `k = 12` and `f = 1/75`, and 196559.99999999997 and 49139.99999999999
    /// at the `k = 2160` and `f = 1/91` of the total stake inference.
    #[test]
    fn the_base_period_and_s_gen_are_exact() {
        for (security_param, f_inverse, base_period, s_gen) in
            [(12, 75, 900, 225), (2160, 91, 196_560, 49_140)]
        {
            let config = Config::new(
                NonZero::new(security_param).unwrap(),
                coeff(1, f_inverse),
                LEARNING_RATE,
                12,
                4,
            )
            .unwrap();
            assert_eq!(
                config.base_period_length(),
                NonZero::new(base_period).unwrap(),
                "k={security_param}, f=1/{f_inverse}"
            );
            assert_eq!(
                config.s_gen(),
                NonZero::new(s_gen).unwrap(),
                "k={security_param}, f=1/{f_inverse}"
            );
        }
    }

    /// `k = 1` and `f = 1/2`: `⌊k/4f⌋` is zero.
    #[test]
    fn an_empty_genesis_density_window_is_refused() {
        assert_eq!(
            Config::new(NonZero::new(1).unwrap(), coeff(1, 2), LEARNING_RATE, 0, 4),
            Err(InvalidConsensusConfig::EmptyGenesisDensityWindow {
                security_param: NonZero::new(1).unwrap(),
                slot_activation_coeff: coeff(1, 2),
            })
        );
    }

    /// The bounds of `f`: above 0 and below 1.
    #[test]
    fn the_slot_activation_coeff_is_bounded() {
        for (numerator, denominator) in [(0, 1), (1, 1), (2, 1), (u32::MAX, u32::MAX)] {
            assert!(
                SlotActivationCoeff::new(numerator, denominator.try_into().unwrap()).is_none(),
                "{numerator}/{denominator}"
            );
        }
        for (numerator, denominator) in [
            (1, 2),
            (1, 1001),
            (999, 1000),
            (1, u32::MAX),
            (u32::MAX - 1, u32::MAX),
        ] {
            assert!(
                SlotActivationCoeff::new(numerator, denominator.try_into().unwrap()).is_some(),
                "{numerator}/{denominator}"
            );
        }
    }

    #[test]
    fn test_max_allowed_uncle_reference_window_in_block() {
        for (k, expected) in [
            (1, 0),
            (2, 1),
            (3, 1),
            (4, 2),
            (5, 3),
            (10, 6),
            (30, 18),
            (120, 72),
            (u32::MAX, 2_576_980_377),
        ] {
            assert_eq!(
                max_allowed_uncle_reference_window_in_block(NonZero::new(k).unwrap()),
                expected,
                "k={k}"
            );
        }
    }

    #[test]
    fn test_zero_uncle_reference_window() {
        let config =
            Config::new(NonZero::new(10).unwrap(), coeff(1, 5), LEARNING_RATE, 0, 4).unwrap();
        assert_eq!(config.uncle_reference_window_in_slot(), 0);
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
