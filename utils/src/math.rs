use core::{num::NonZeroU64, ops::Deref};
use std::num::NonZeroU32;

#[derive(Clone, Copy, PartialEq, PartialOrd, Debug, ::serde::Serialize, ::serde::Deserialize)]
pub struct FiniteF64(#[serde(deserialize_with = "serde::deserialize")] f64);

/// A wrapper around [`f64`] that guarantees the value is neither infinite nor
/// NaN.
impl FiniteF64 {
    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }
}

impl Deref for FiniteF64 {
    type Target = f64;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl TryFrom<f64> for FiniteF64 {
    type Error = ();

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        if value.is_finite() {
            Ok(Self(value))
        } else {
            Err(())
        }
    }
}

/// A wrapper around [`FiniteF64`] that guarantees the value is >= 0.0 with its
/// sign bit clear: negative zero is refused, so that zero has a single
/// representation.
#[derive(Clone, Copy, PartialEq, PartialOrd, Debug, ::serde::Serialize, ::serde::Deserialize)]
pub struct NonNegativeF64(#[serde(deserialize_with = "serde::deserialize_non_negative")] FiniteF64);

impl NonNegativeF64 {
    #[must_use]
    pub const fn get(self) -> f64 {
        self.0.get()
    }
}

impl Deref for NonNegativeF64 {
    type Target = f64;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl TryFrom<f64> for NonNegativeF64 {
    type Error = ();

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        FiniteF64::try_from(value)?.try_into()
    }
}

impl TryFrom<FiniteF64> for NonNegativeF64 {
    type Error = ();

    fn try_from(value: FiniteF64) -> Result<Self, Self::Error> {
        if value.0.is_sign_positive() {
            Ok(Self(value))
        } else {
            Err(())
        }
    }
}

/// A wrapper around [`NonNegativeF64`] that guarantees the value is > 0.0
#[derive(Clone, Copy, PartialEq, PartialOrd, Debug, ::serde::Serialize, ::serde::Deserialize)]
pub struct PositiveF64(#[serde(deserialize_with = "serde::deserialize_positive")] NonNegativeF64);

impl PositiveF64 {
    #[must_use]
    pub const fn get(self) -> f64 {
        self.0.get()
    }
}

impl Deref for PositiveF64 {
    type Target = f64;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl TryFrom<f64> for PositiveF64 {
    type Error = ();

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        let non_negative = NonNegativeF64::try_from(value)?;
        Self::try_from(non_negative)
    }
}

impl TryFrom<NonNegativeF64> for PositiveF64 {
    type Error = ();

    fn try_from(value: NonNegativeF64) -> Result<Self, Self::Error> {
        if value.get() == 0.0 {
            Err(())
        } else {
            Ok(Self(value))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
pub struct NonNegativeU64Ratio {
    pub numerator: u64,
    pub denominator: NonZeroU64,
}

impl NonNegativeU64Ratio {
    /// One whole: `1/1`.
    pub const ONE: Self = Self {
        numerator: 1,
        denominator: NonZeroU64::MIN,
    };

    #[must_use]
    pub const fn new(numerator: u64, denominator: NonZeroU64) -> Option<Self> {
        if fits_in_f64(numerator) {
            Some(Self {
                numerator,
                denominator,
            })
        } else {
            None
        }
    }

    /// An approximation for display and statistics: protocol arithmetic uses
    /// the numerator and the denominator.
    #[must_use]
    pub const fn as_f64(&self) -> f64 {
        #[expect(
            clippy::cast_precision_loss,
            reason = "Constructor checks if the numerator fits in f64."
        )]
        {
            self.numerator as f64 / self.denominator.get() as f64
        }
    }
}

/// Whether `value` converts to an `f64` without rounding.
#[must_use]
const fn fits_in_f64(value: u64) -> bool {
    value == 0 || (value >> value.trailing_zeros()) < (1 << f64::MANTISSA_DIGITS)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
pub struct NonNegativeU32Ratio {
    pub numerator: u32,
    pub denominator: NonZeroU32,
}

impl NonNegativeU32Ratio {
    /// One whole: `1/1`.
    pub const ONE: Self = Self::new(1, NonZeroU32::MIN);

    #[must_use]
    pub const fn new(numerator: u32, denominator: NonZeroU32) -> Self {
        Self {
            numerator,
            denominator,
        }
    }

    /// An approximation for display and statistics: protocol arithmetic uses
    /// the numerator and the denominator.
    #[must_use]
    pub const fn as_f64(&self) -> f64 {
        self.numerator as f64 / self.denominator.get() as f64
    }
}

/// A fraction strictly between 0 and 1: a proper fraction other than zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
#[serde(try_from = "NonNegativeU64Ratio", into = "NonNegativeU64Ratio")]
pub struct ProperU64Fraction(NonNegativeU64Ratio);

impl ProperU64Fraction {
    /// `numerator / denominator`, if it lies strictly between 0 and 1.
    #[must_use]
    pub const fn new(numerator: u64, denominator: NonZeroU64) -> Option<Self> {
        if numerator == 0 || numerator >= denominator.get() {
            return None;
        }
        if let Some(inner) = NonNegativeU64Ratio::new(numerator, denominator) {
            Some(Self(inner))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn get(self) -> NonNegativeU64Ratio {
        self.0
    }
}

impl Deref for ProperU64Fraction {
    type Target = NonNegativeU64Ratio;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl TryFrom<NonNegativeU64Ratio> for ProperU64Fraction {
    type Error = String;

    fn try_from(ratio: NonNegativeU64Ratio) -> Result<Self, Self::Error> {
        let NonNegativeU64Ratio {
            numerator,
            denominator,
        } = ratio;
        Self::new(numerator, denominator)
            .ok_or_else(|| format!("{numerator}/{denominator} must lie strictly between 0 and 1."))
    }
}

impl From<ProperU64Fraction> for NonNegativeU64Ratio {
    fn from(fraction: ProperU64Fraction) -> Self {
        fraction.0
    }
}

/// A fraction strictly between 0 and 1: a proper fraction other than zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
#[serde(try_from = "NonNegativeU32Ratio", into = "NonNegativeU32Ratio")]
pub struct ProperU32Fraction(NonNegativeU32Ratio);

impl ProperU32Fraction {
    /// `numerator / denominator`, if it lies strictly between 0 and 1.
    #[must_use]
    pub const fn new(numerator: u32, denominator: NonZeroU32) -> Option<Self> {
        if numerator == 0 || numerator >= denominator.get() {
            return None;
        }
        Some(Self(NonNegativeU32Ratio::new(numerator, denominator)))
    }

    #[must_use]
    pub const fn get(self) -> NonNegativeU32Ratio {
        self.0
    }
}

impl Deref for ProperU32Fraction {
    type Target = NonNegativeU32Ratio;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl TryFrom<NonNegativeU32Ratio> for ProperU32Fraction {
    type Error = String;

    fn try_from(ratio: NonNegativeU32Ratio) -> Result<Self, Self::Error> {
        let NonNegativeU32Ratio {
            numerator,
            denominator,
        } = ratio;
        Self::new(numerator, denominator)
            .ok_or_else(|| format!("{numerator}/{denominator} must lie strictly between 0 and 1."))
    }
}

impl From<ProperU32Fraction> for NonNegativeU32Ratio {
    fn from(fraction: ProperU32Fraction) -> Self {
        fraction.0
    }
}

/// A ratio strictly above 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
#[serde(try_from = "NonNegativeU64Ratio", into = "NonNegativeU64Ratio")]
pub struct PositiveU64Ratio(NonNegativeU64Ratio);

impl PositiveU64Ratio {
    /// `numerator / denominator`, if it lies above 0.
    #[must_use]
    pub const fn new(numerator: u64, denominator: NonZeroU64) -> Option<Self> {
        if numerator == 0 {
            return None;
        }
        if let Some(inner) = NonNegativeU64Ratio::new(numerator, denominator) {
            Some(Self(inner))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn get(self) -> NonNegativeU64Ratio {
        self.0
    }
}

impl TryFrom<NonNegativeU64Ratio> for PositiveU64Ratio {
    type Error = String;

    fn try_from(ratio: NonNegativeU64Ratio) -> Result<Self, Self::Error> {
        let NonNegativeU64Ratio {
            numerator,
            denominator,
        } = ratio;
        Self::new(numerator, denominator)
            .ok_or_else(|| format!("{numerator}/{denominator} must lie above 0."))
    }
}

impl From<PositiveU64Ratio> for NonNegativeU64Ratio {
    fn from(ratio: PositiveU64Ratio) -> Self {
        ratio.0
    }
}

/// A ratio strictly above 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
#[serde(try_from = "NonNegativeU32Ratio", into = "NonNegativeU32Ratio")]
pub struct PositiveU32Ratio(NonNegativeU32Ratio);

impl PositiveU32Ratio {
    /// One whole: `1/1`.
    pub const ONE: Self = Self(NonNegativeU32Ratio::ONE);

    /// `numerator / denominator`, if it lies above 0.
    #[must_use]
    pub const fn new(numerator: u32, denominator: NonZeroU32) -> Option<Self> {
        if numerator == 0 {
            return None;
        }
        Some(Self(NonNegativeU32Ratio::new(numerator, denominator)))
    }

    #[must_use]
    pub const fn get(self) -> NonNegativeU32Ratio {
        self.0
    }
}

impl TryFrom<NonNegativeU32Ratio> for PositiveU32Ratio {
    type Error = String;

    fn try_from(ratio: NonNegativeU32Ratio) -> Result<Self, Self::Error> {
        let NonNegativeU32Ratio {
            numerator,
            denominator,
        } = ratio;
        Self::new(numerator, denominator)
            .ok_or_else(|| format!("{numerator}/{denominator} must lie above 0."))
    }
}

impl From<PositiveU32Ratio> for NonNegativeU32Ratio {
    fn from(ratio: PositiveU32Ratio) -> Self {
        ratio.0
    }
}

mod serde {
    use serde::Deserialize as _;

    use crate::math::{FiniteF64, NonNegativeF64, PositiveF64};

    pub(super) fn deserialize<'de, Deserializer>(
        deserializer: Deserializer,
    ) -> Result<f64, Deserializer::Error>
    where
        Deserializer: serde::Deserializer<'de>,
    {
        let inner = f64::deserialize(deserializer)?;
        NonNegativeF64::try_from(inner).map_err(|()| {
            serde::de::Error::custom("Deserialized f64 does not contain a valid value.")
        })?;
        Ok(inner)
    }

    pub(super) fn deserialize_non_negative<'de, Deserializer>(
        deserializer: Deserializer,
    ) -> Result<FiniteF64, Deserializer::Error>
    where
        Deserializer: serde::Deserializer<'de>,
    {
        let inner = FiniteF64::deserialize(deserializer)?;
        NonNegativeF64::try_from(inner)
            .map_err(|()| serde::de::Error::custom("Deserialized f64 must be non-negative."))?;
        Ok(inner)
    }

    pub(super) fn deserialize_positive<'de, Deserializer>(
        deserializer: Deserializer,
    ) -> Result<NonNegativeF64, Deserializer::Error>
    where
        Deserializer: serde::Deserializer<'de>,
    {
        let inner = NonNegativeF64::deserialize(deserializer)?;
        PositiveF64::try_from(inner)
            .map_err(|()| serde::de::Error::custom("Deserialized f64 must be positive."))?;
        Ok(inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finite_basic() {
        assert!(FiniteF64::try_from(0.0).is_ok());
        assert!(FiniteF64::try_from(1.0).is_ok());
        assert!(FiniteF64::try_from(-1.0).is_ok());
        assert!(FiniteF64::try_from(f64::INFINITY).is_err());
        assert!(FiniteF64::try_from(f64::NAN).is_err());
    }

    #[test]
    fn non_negative_basic() {
        assert!(NonNegativeF64::try_from(0.0).is_ok());
        assert!(NonNegativeF64::try_from(1.0).is_ok());
        assert!(NonNegativeF64::try_from(-0.1).is_err());
        assert!(NonNegativeF64::try_from(-0.0).is_err());
    }

    #[test]
    fn positive_basic() {
        assert!(PositiveF64::try_from(0.1).is_ok());
        assert!(PositiveF64::try_from(0.0).is_err());
        assert!(PositiveF64::try_from(-1.0).is_err());
    }

    #[test]
    fn proper_fraction_basic() {
        assert!(ProperU32Fraction::new(1, 2.try_into().unwrap()).is_some());
        assert!(ProperU32Fraction::new(0, 2.try_into().unwrap()).is_none());
        assert!(ProperU32Fraction::new(2, 2.try_into().unwrap()).is_none());
        assert!(ProperU32Fraction::new(3, 2.try_into().unwrap()).is_none());
    }

    mod serde_tests {
        use ::serde::Deserialize;

        use super::*;

        #[derive(Debug, Deserialize)]
        struct Finite {
            value: FiniteF64,
        }
        #[derive(Debug, Deserialize)]
        struct NonNegative {
            value: NonNegativeF64,
        }
        #[derive(Debug, Deserialize)]
        struct Positive {
            value: PositiveF64,
        }
        #[derive(Debug, Deserialize)]
        struct Fraction {
            value: ProperU32Fraction,
        }

        #[test]
        fn deser_finite() {
            let ok: Finite = serde_json::from_str(r#"{"value": 0.1}"#).unwrap();
            assert!((*ok.value - 0.1).abs() < f64::EPSILON);

            assert!(serde_json::from_str::<Finite>(r#"{"value": 0.0}"#).is_ok());
            assert!(serde_json::from_str::<Finite>(r#"{"value": -1.0}"#).is_err());
        }

        #[test]
        fn deser_non_negativef64() {
            let ok: NonNegative = serde_json::from_str(r#"{"value": 0.1}"#).unwrap();
            assert!((*ok.value - 0.1).abs() < f64::EPSILON);

            assert!(serde_json::from_str::<NonNegative>(r#"{"value": 0.0}"#).is_ok());
            assert!(serde_json::from_str::<NonNegative>(r#"{"value": -0.0}"#).is_err());
            assert!(serde_json::from_str::<NonNegative>(r#"{"value": -1.0}"#).is_err());
        }

        #[test]
        fn deser_positivef64() {
            let ok: Positive = serde_json::from_str(r#"{"value": 0.1}"#).unwrap();
            assert!((*ok.value - 0.1).abs() < f64::EPSILON);

            assert!(serde_json::from_str::<Positive>(r#"{"value": 0.0}"#).is_err());
            assert!(serde_json::from_str::<Positive>(r#"{"value": -1.0}"#).is_err());
        }

        #[test]
        fn deser_proper_fraction() {
            let ok: Fraction =
                serde_json::from_str(r#"{"value": {"numerator": 1, "denominator": 8}}"#).unwrap();
            assert_eq!(
                ok.value,
                ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap()
            );

            for (numerator, denominator) in [(0, 8), (8, 8)] {
                let json = format!(
                    r#"{{"value": {{"numerator": {numerator}, "denominator": {denominator}}}}}"#
                );
                assert!(serde_json::from_str::<Fraction>(&json).is_err());
            }
        }
    }
}
