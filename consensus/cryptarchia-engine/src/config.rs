use core::{
    num::{NonZero, NonZeroU32, NonZeroU64},
    ops::Deref,
};

use lb_binary_codec::canonical::{BinaryEncode, codec_fixtures};
use lb_pol::LotteryConstants;
use lb_utils::math::{NonNegativeU32Ratio, PositiveU32Ratio, ProperU32Fraction};

use crate::{EraSchedule, Slot};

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
    /// The finalization window, `s = 3⌊k/f⌋`, spans `2^64` slots or more, which
    /// no era allows: its epochs, of at least three base periods, span fewer.
    #[error(
        "The finalization window `s = 3⌊k/f⌋` spans 2^64 slots or more at k = {security_param} \
         and f = {}/{}.",
        slot_activation_coeff.ratio().numerator,
        slot_activation_coeff.ratio().denominator
    )]
    FinalizationWindowOverflow {
        security_param: NonZeroU32,
        slot_activation_coeff: SlotActivationCoeff,
    },
    /// `f` is `1 - 1/e`, about 0.632, or more: at an inferred total stake of
    /// 1, the leadership lottery's `t₀ = ⌊-p·ln(1 - f)⌋` is then no element of
    /// the scalar field.
    #[error(
        "The leadership lottery's `t₀ = ⌊-p·ln(1 - f)⌋` at an inferred total stake of 1 does not \
         fit the scalar field at f = {}/{}: f must be below 1 - 1/e, about 0.632.",
        slot_activation_coeff.ratio().numerator,
        slot_activation_coeff.ratio().denominator
    )]
    LotteryOutOfField {
        slot_activation_coeff: SlotActivationCoeff,
    },
}

/// The base periods of the finalization window, `s = 3⌊k/f⌋`.
const FINALIZATION_WINDOW_BASE_PERIODS: NonZeroU64 = NonZeroU64::new(3).unwrap();

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Config {
    /// The `k` parameter in the Common Prefix property.
    /// Blocks deeper than k are generally considered stable and forks deeper
    /// than that trigger the additional fork selection rule, which is
    /// however only expected to be used during bootstrapping.
    security_param: NonZeroU32,
    /// `f`, the rate of occupied slots
    slot_activation_coeff: SlotActivationCoeff,
    /// `K`, the slots a block must lie behind the tip of the local chain
    /// before Commit can make it immutable.
    finality_window: NonZero<u64>,
    /// `φ`, the occupied slots that must follow a block before Commit can make
    /// it immutable.
    finality_floor: u64,
    /// `β`, the learning rate of the total stake inference.
    stake_inference_learning_rate: PositiveU32Ratio,
    /// `W`, the width of the uncle reference window in expected
    /// block-intervals. At least 1, so that `w(B) ≥ 1`: with `w(B) = 0`, rule
    /// 7 of Block Header Validation would refuse every block, a child of the
    /// LIB included, and fork pruning would prune the forks from the LIB.
    uncle_reference_window_in_block: NonZero<u32>,
    /// The most uncles a block may reference.
    max_uncles: u8,
    /// `s = 3⌊k/f⌋`, which [`Config::new`] refuses to pass `u64::MAX`.
    #[serde(skip)]
    slot_security_param: NonZeroU64,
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
            finality_window: NonZero<u64>,
            finality_floor: u64,
            stake_inference_learning_rate: PositiveU32Ratio,
            uncle_reference_window_in_block: NonZero<u32>,
            max_uncles: u8,
        }

        let raw = RawConfig::deserialize(deserializer)?;
        Self::new(
            raw.security_param,
            raw.slot_activation_coeff,
            raw.finality_window,
            raw.finality_floor,
            raw.stake_inference_learning_rate,
            raw.uncle_reference_window_in_block,
            raw.max_uncles,
        )
        .map_err(serde::de::Error::custom)
    }
}

impl Config {
    /// The consensus config of `k`, `f`, the learning rate, `W` and the most
    /// uncles a block may reference, unless its Genesis density window holds no
    /// slot, its finalization window does not fit a `u64`, or its lottery
    /// values do not fit the scalar field.
    pub fn new(
        security_param: NonZeroU32,
        slot_activation_coeff: SlotActivationCoeff,
        finality_window: NonZero<u64>,
        finality_floor: u64,
        stake_inference_learning_rate: PositiveU32Ratio,
        uncle_reference_window_in_block: NonZero<u32>,
        max_uncles: u8,
    ) -> Result<Self, InvalidConsensusConfig> {
        let slot_security_param = base_period_length(security_param, slot_activation_coeff)
            .checked_mul(FINALIZATION_WINDOW_BASE_PERIODS)
            .ok_or(InvalidConsensusConfig::FinalizationWindowOverflow {
                security_param,
                slot_activation_coeff,
            })?;
        let s_gen = NonZero::new(genesis_density_window(
            security_param,
            slot_activation_coeff,
        ))
        .ok_or(InvalidConsensusConfig::EmptyGenesisDensityWindow {
            security_param,
            slot_activation_coeff,
        })?;
        let lottery_constants = LotteryConstants::new(slot_activation_coeff.get()).ok_or(
            InvalidConsensusConfig::LotteryOutOfField {
                slot_activation_coeff,
            },
        )?;
        Ok(Self {
            security_param,
            slot_activation_coeff,
            finality_window,
            finality_floor,
            stake_inference_learning_rate,
            uncle_reference_window_in_block,
            max_uncles,
            slot_security_param,
            s_gen,
            lottery_constants,
        })
    }

    /// The most uncles a block may reference.
    #[must_use]
    pub const fn max_uncles(&self) -> u8 {
        self.max_uncles
    }

    /// `⌊W/f⌋`, the maximum number of slots by which the parent of a
    /// referenced uncle may precede the block referencing it. At least `W`, as
    /// `f < 1`.
    #[must_use]
    pub const fn uncle_reference_window_in_slot(&self) -> u64 {
        slots_for_blocks(
            self.uncle_reference_window_in_block.get(),
            self.slot_activation_coeff,
        )
    }

    /// Whether `slots` is `W * f^-1` or more, compared without rounding.
    #[must_use]
    pub const fn reaches_uncle_reference_window(&self, slots: u64) -> bool {
        let NonNegativeU32Ratio {
            numerator,
            denominator,
        } = self.slot_activation_coeff.ratio();
        let window_times_denominator =
            self.uncle_reference_window_in_block.get() as u128 * denominator.get() as u128;
        slots as u128 * numerator as u128 >= window_times_denominator
    }

    #[must_use]
    pub const fn security_param(&self) -> NonZeroU32 {
        self.security_param
    }

    #[must_use]
    pub const fn slot_activation_coeff(&self) -> SlotActivationCoeff {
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
    pub fn base_period_length(&self) -> NonZeroU64 {
        base_period_length(self.security_param, self.slot_activation_coeff)
    }

    /// `s = 3⌊k/f⌋`: sufficient slots such that `k` blocks have been produced
    /// with high probability.
    #[must_use]
    pub const fn slot_security_param(&self) -> NonZeroU64 {
        self.slot_security_param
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
pub fn base_period_length(
    security_param: NonZeroU32,
    slot_activation_coeff: SlotActivationCoeff,
) -> NonZeroU64 {
    average_slots_for_blocks(security_param, slot_activation_coeff)
}

/// `⌊n/f⌋`: the slots in which `n` blocks are expected.
///
/// At least `n`, as `f` is below 1, and at most `n · f_den`, as `f` is at least
/// `1/f_den`: a product of two `u32`s, which a `u64` fits.
#[must_use]
pub fn average_slots_for_blocks(
    num_blocks: NonZeroU32,
    slot_activation_coeff: SlotActivationCoeff,
) -> NonZeroU64 {
    let NonNegativeU32Ratio {
        numerator,
        denominator,
    } = slot_activation_coeff.ratio();
    let beyond_num_blocks = u64::from(num_blocks.get()) * u64::from(denominator.get() - numerator)
        / u64::from(numerator);
    NonZeroU64::from(num_blocks)
        .checked_add(beyond_num_blocks)
        .expect("`n/f` slots, at most `n * f_den`, a product of two `u32`s, fit a `u64`.")
}

/// `⌊n/f⌋`, in integers: `n · f_den / f_num`, a product of two `u32`s, which
/// fits a `u64`.
const fn slots_for_blocks(num_blocks: u32, slot_activation_coeff: SlotActivationCoeff) -> u64 {
    let NonNegativeU32Ratio {
        numerator,
        denominator,
    } = slot_activation_coeff.ratio();
    num_blocks as u64 * denominator.get() as u64 / numerator as u64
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
    use super::*;

    const LEARNING_RATE: PositiveU32Ratio =
        PositiveU32Ratio::new(1, NonZero::new(10).unwrap()).unwrap();

    fn coeff(numerator: u32, denominator: u32) -> SlotActivationCoeff {
        SlotActivationCoeff::new(numerator, denominator.try_into().unwrap()).unwrap()
    }

    #[test]
    fn test_config() {
        let config = Config::new(
            NonZero::new(10).unwrap(),
            coeff(1, 5),
            NonZero::new(150).unwrap(),
            10,
            LEARNING_RATE,
            NonZero::new(12).unwrap(),
            4,
        )
        .unwrap();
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
                NonZero::new(3 * base_period).unwrap(),
                security_param.into(),
                LEARNING_RATE,
                NonZero::new(12).unwrap(),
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
            Config::new(
                NonZero::new(1).unwrap(),
                coeff(1, 2),
                NonZero::new(1).unwrap(),
                1,
                LEARNING_RATE,
                NonZero::new(12).unwrap(),
                4
            ),
            Err(InvalidConsensusConfig::EmptyGenesisDensityWindow {
                security_param: NonZero::new(1).unwrap(),
                slot_activation_coeff: coeff(1, 2),
            })
        );
    }

    /// `3⌊k/f⌋` at its largest, `2^64 − 1`, with `k = 3,570,783,445` and
    /// `f = 1/1,722,007,169`, is accepted. At the widest `k` and the lowest `f`
    /// it is three times `(2^32 − 1)^2`, which passes `u64::MAX`.
    #[test]
    fn a_finalization_window_beyond_a_u64_is_refused() {
        let config = Config::new(
            NonZero::new(3_570_783_445).unwrap(),
            coeff(1, 1_722_007_169),
            NonZero::new(1).unwrap(),
            1,
            LEARNING_RATE,
            NonZero::new(12).unwrap(),
            4,
        )
        .unwrap();
        assert_eq!(config.slot_security_param().get(), u64::MAX);

        assert_eq!(
            Config::new(
                NonZeroU32::MAX,
                coeff(1, u32::MAX),
                NonZero::new(1).unwrap(),
                1,
                LEARNING_RATE,
                NonZero::new(12).unwrap(),
                4
            ),
            Err(InvalidConsensusConfig::FinalizationWindowOverflow {
                security_param: NonZeroU32::MAX,
                slot_activation_coeff: coeff(1, u32::MAX),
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

    /// The widest `k` and the lowest `f`: `⌊k/f⌋` takes its largest value,
    /// `(2^32 − 1)^2`, exactly.
    #[test]
    fn the_largest_base_period_is_exact() {
        assert_eq!(
            base_period_length(NonZeroU32::MAX, coeff(1, u32::MAX)).get(),
            u64::from(u32::MAX) * u64::from(u32::MAX)
        );
    }
}
