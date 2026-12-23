use std::{
    num::{NonZeroU32, NonZeroU64},
    ops::Deref,
    sync::LazyLock,
};

use astro_float::{BigFloat, Consts, Radix, RoundingMode, Sign};
use lb_binary_codec::canonical::{BinaryEncode, codec_fixtures};
use lb_groth16::Fr;
use lb_utils::math::{NonNegativeU32Ratio, ProperU32Fraction};
use num_bigint::BigUint;
use num_traits::{CheckedSub as _, Num as _};
use serde::{Deserialize, Serialize};

/// The BN254 scalar field order,
///
/// The value is defined in [Proof of Leadership spec](https://lip.logos.co/blockchain/raw/cryptarchia-proof-of-leadership.html)
pub static P: LazyLock<BigUint> = LazyLock::new(|| {
    BigUint::from_str_radix(
        "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001",
        16,
    )
    .expect("P constant should parse")
});

/// `⌊(1 - 1/e) · 2^96⌋`.
const ONE_MINUS_INVERSE_E: u128 = 0xa1d2_a727_4c43_20e5_4521_387d;

/// `f`, the slot activation coefficient.
///
/// Above 0, so that some slots are occupied, and below `1 - 1/e`, about 0.632,
/// so that the lottery values of every inferred total stake are elements of the
/// scalar field (see [`LotteryConstants::new`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, BinaryEncode)]
#[serde(try_from = "NonNegativeU32Ratio", into = "NonNegativeU32Ratio")]
pub struct SlotActivationCoeff(ProperU32Fraction);

impl SlotActivationCoeff {
    /// `numerator / denominator`, if it lies above 0 and below `1 - 1/e`.
    #[must_use]
    pub const fn new(numerator: u32, denominator: NonZeroU32) -> Option<Self> {
        // No fraction of two `u32`s lies within `2^-64` of `1 - 1/e`, so its 96
        // bits decide exactly.
        let below_bound =
            (numerator as u128) << 96 < (denominator.get() as u128).strict_mul(ONE_MINUS_INVERSE_E);
        match ProperU32Fraction::new(numerator, denominator) {
            Some(fraction) if below_bound => Some(Self(fraction)),
            _ => None,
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
                 below 1 - 1/e, about 0.632."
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
    SlotActivationCoeff::new(16, NonZeroU32::new(30).unwrap()).unwrap() => "100000001e000000"
);

/// Lottery approximation constants used for computing t₀ and t₁.
///
/// `f` keeps `t₀_constant`, and so `t₁_constant`, below `p`: the lottery values
/// of every inferred total stake are then field elements.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct LotteryConstants {
    t0_constant: BigUint,
    t1_constant: BigUint,
}

impl LotteryConstants {
    const PRECISION: usize = 512;
    const ROUNDING_MODE: RoundingMode = RoundingMode::ToEven;

    /// Computes the lottery approximation constants with 512 bits of precision.
    ///
    /// Formulas:
    /// - t₀_constant = floor(p * (-ln(1-f)))
    /// - t₁_constant = floor(p * ln²(1-f) / 2)
    ///
    /// Where `p` is the BN254 scalar field order and `f` is the slot activation
    /// coefficient.
    ///
    /// At an inferred total stake of 1, the least there is, `t₀` is
    /// `t₀_constant` itself, which must then be below `p`: `-ln(1-f)` below 1,
    /// so `f` below `1 - 1/e`. That also keeps `t₁_constant` below `p/2`, and
    /// the threshold `v·(t₀ + t₁·v)` rising until a note holds all the stake.
    ///
    /// The calculations are defined in the [Proof of Leadership spec](https://lip.logos.co/blockchain/raw/cryptarchia-proof-of-leadership.html).
    #[expect(clippy::doc_markdown, reason = "math formulas")]
    #[must_use]
    pub fn new(f: SlotActivationCoeff) -> Self {
        let mut cc = Consts::new().expect("memory allocation should succeed");

        let p = Self::p_as_bigfloat(&mut cc);

        // f = f_numerator / f_denominator (exact rational arithmetic)
        let f_num = BigFloat::from_u32(f.numerator, Self::PRECISION);
        let f_den = BigFloat::from_u32(f.denominator.get(), Self::PRECISION);
        let f = f_num.div(&f_den, Self::PRECISION, Self::ROUNDING_MODE);

        // -ln(1-f)
        let one = BigFloat::from_u32(1, Self::PRECISION);
        let one_minus_f = one.sub(&f, Self::PRECISION, Self::ROUNDING_MODE);
        let ln_one_minus_f = one_minus_f.ln(Self::PRECISION, Self::ROUNDING_MODE, &mut cc);
        let neg_ln = ln_one_minus_f.neg();

        // t₀_constant = floor(p * (-ln(1-f)))
        let t0_constant = Self::floor_bigfloat(
            &p.mul(&neg_ln, Self::PRECISION, Self::ROUNDING_MODE),
            &mut cc,
        );

        // ln²(1-f)
        let ln_sq = ln_one_minus_f.mul(&ln_one_minus_f, Self::PRECISION, Self::ROUNDING_MODE);

        // p * ln²(1-f)
        let t1_float = p.mul(&ln_sq, Self::PRECISION, Self::ROUNDING_MODE);

        // t₁_constant = floor(p * ln²(1-f) / 2)
        let two = BigFloat::from_u32(2, Self::PRECISION);
        let t1_constant = Self::floor_bigfloat(
            &t1_float.div(&two, Self::PRECISION, Self::ROUNDING_MODE),
            &mut cc,
        );

        Self {
            t0_constant,
            t1_constant,
        }
    }

    /// Convert [`P`] (BN254 field order) to [`BigFloat`].
    fn p_as_bigfloat(cc: &mut Consts) -> BigFloat {
        // Use decimal to avoid any hex 'e' vs exponent ambiguity
        BigFloat::parse(
            P.to_str_radix(10).as_str(),
            Radix::Dec,
            Self::PRECISION,
            Self::ROUNDING_MODE,
            cc,
        )
    }

    /// Floor a non-negative integer-valued [`BigFloat`] to [`BigUint`]
    fn floor_bigfloat(val: &BigFloat, cc: &mut Consts) -> BigUint {
        // Floor the value first
        let floored = val.floor();
        if floored.is_zero() {
            return BigUint::ZERO;
        }

        // Since astro-float doesn't provide direct BigUint conversion,
        // we extract hex digits and reconstruct the BigUint.
        //
        // - digits: mantissa as hex digits (0-15 each)
        // - exp: num of digits before decimal points
        let (sign, digits, exp) = floored
            .convert_to_radix(Radix::Hex, RoundingMode::None, cc)
            .expect("floored BigFloat should convert to hex");
        assert_eq!(sign, Sign::Pos, "floored BigFloat should be positive");

        // Negative exponent means value < 1, which floors to 0
        let exp = usize::try_from(exp).unwrap_or(0);

        // Build BigUint by processing each hex digit left-to-right.
        // Each hex digit represents 4 bits, so we shift left by 4
        // and add the digit value (or 0 if beyond mantissa length).
        let mut result = BigUint::ZERO;
        for i in 0..exp {
            result <<= 4;
            if i < digits.len() {
                result += u64::from(digits[i]);
            }
        }
        result
    }

    /// Computes the lottery values t₀ and t₁ for a given total stake.
    pub fn compute_lottery_values(&self, total_stake: NonZeroU64) -> (Fr, Fr) {
        // The divisors are a `NonZeroU64` and its square, so neither is zero.
        let total_stake = BigUint::from(total_stake.get());

        let lottery_0 = &self.t0_constant / &total_stake;
        let lottery_1 = P
            .checked_sub(&(&self.t1_constant / &total_stake.pow(2)))
            .expect("t1_constant is below p, as f is below 1 - 1/e.");
        (lottery_0.into(), lottery_1.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coeff(numerator: u32, denominator: u32) -> SlotActivationCoeff {
        SlotActivationCoeff::new(numerator, denominator.try_into().unwrap()).unwrap()
    }

    #[test]
    fn the_slot_activation_coeff_is_above_0_and_below_1_minus_1_over_e() {
        for (numerator, denominator) in [(0, 1), (633, 1000), (1, 1), (2, 1), (u32::MAX, u32::MAX)]
        {
            assert_eq!(
                SlotActivationCoeff::new(numerator, denominator.try_into().unwrap()),
                None,
                "{numerator}/{denominator}"
            );
        }
        for (numerator, denominator) in [(1, u32::MAX), (1, 30), (632, 1000)] {
            assert!(
                SlotActivationCoeff::new(numerator, denominator.try_into().unwrap()).is_some(),
                "{numerator}/{denominator}"
            );
        }
    }

    /// The closest fractions of two `u32`s to `1 - 1/e`. At the one below it,
    /// the lottery values of an inferred total stake of 1 are the constants,
    /// unreduced. The one above it is refused: its `t₀_constant` is at least
    /// `p`.
    #[test]
    fn the_lottery_leaves_the_field_at_the_bound_of_f() {
        let constants = LotteryConstants::new(coeff(536_326_704, 848_456_353));
        let (lottery_0, lottery_1) = constants.compute_lottery_values(NonZeroU64::MIN);
        assert_eq!(BigUint::from(lottery_0), constants.t0_constant);
        assert_eq!(BigUint::from(lottery_1), &*P - &constants.t1_constant);

        let (numerator, denominator) = (2_422_397_521, 3_832_176_453.try_into().unwrap());
        assert_eq!(SlotActivationCoeff::new(numerator, denominator), None);
        let above = SlotActivationCoeff(ProperU32Fraction::new(numerator, denominator).unwrap());
        assert!(LotteryConstants::new(above).t0_constant >= *P);
    }

    #[test]
    fn test_compute_lottery_constants() {
        let constants = LotteryConstants::new(coeff(1, 30));
        assert_eq!(
            constants.t0_constant,
            BigUint::from_str_radix(
                "1a3fb997fd5838f2a1585ee090a95c88129ab25cc4d2e2d28f1a95f81d85465",
                16,
            )
            .unwrap(),
        );
        assert_eq!(
            constants.t1_constant,
            BigUint::from_str_radix(
                "71e790b4199113a9a00298d823c5716ddac764a110a45fe3b770bbb3e8a57",
                16,
            )
            .unwrap()
        );

        let constants = LotteryConstants::new(coeff(1, 10));
        assert_eq!(
            constants.t0_constant,
            BigUint::from_str_radix(
                "5193d04d01fb16d1b9c55677fc83950d1cf88207f4a5756431fde6db9ab1768",
                16,
            )
            .unwrap(),
        );
        assert_eq!(
            constants.t1_constant,
            BigUint::from_str_radix(
                "44c2a290c72d4dc7d6e514a4b9683cc6e7c15e64f0f59482ec7d3f5906784a",
                16,
            )
            .unwrap()
        );
    }

    #[test]
    fn test_compute_lottery_values() {
        let constants = LotteryConstants::new(coeff(1, 30));
        let (lottery_0, lottery_1) =
            constants.compute_lottery_values(NonZeroU64::new(1000).unwrap());

        assert_eq!(
            lottery_0,
            BigUint::from_str_radix(
                "6b83fe55f9383508b9bbe2d335e8e78d9c133ce0554b4f251b0ca3b6be8c",
                16,
            )
            .unwrap()
            .into(),
        );
        assert_eq!(
            lottery_1,
            BigUint::from_str_radix(
                "30644e7269c19af80558c2b75767747a6fa9f2beb0e87df2e51121184e5e6c17",
                16,
            )
            .unwrap()
            .into(),
        );
    }

    #[test]
    fn floor_bigfloat() {
        let mut cc = Consts::new().unwrap();

        assert_eq!(
            LotteryConstants::floor_bigfloat(
                &BigFloat::from_u64(0, LotteryConstants::PRECISION),
                &mut cc
            ),
            BigUint::ZERO
        );
        assert_eq!(
            LotteryConstants::floor_bigfloat(
                &BigFloat::from_u32(42, LotteryConstants::PRECISION),
                &mut cc
            ),
            BigUint::from(42u32)
        );
        assert_eq!(
            LotteryConstants::floor_bigfloat(
                &make_bigfloat("123456789012345678901234567890", &mut cc),
                &mut cc
            ),
            BigUint::parse_bytes(b"123456789012345678901234567890", 10).unwrap()
        );
        assert_eq!(
            LotteryConstants::floor_bigfloat(&make_bigfloat("99.999", &mut cc), &mut cc),
            BigUint::from(99u32)
        );
        assert_eq!(
            LotteryConstants::floor_bigfloat(&make_bigfloat("0.999", &mut cc), &mut cc),
            BigUint::ZERO
        );
    }

    fn make_bigfloat(val: &str, cc: &mut Consts) -> BigFloat {
        BigFloat::parse(
            val,
            Radix::Dec,
            LotteryConstants::PRECISION,
            RoundingMode::None,
            cc,
        )
    }
}
