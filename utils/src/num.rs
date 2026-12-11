//! Integer conversions that are lossless on the targets the workspace supports,
//! and conversions to floats that say they round.
//!
//! `std` converts between `usize` and the fixed-width integers only through
//! [`TryFrom`] (apart from `u8` and `u16` into `usize`), because `usize` is 16
//! or 32 bits wide on some targets. The workspace only supports 64-bit targets,
//! which the check below enforces at compile time. There `usize` is exactly as
//! wide as `u64`, so the conversions in this module never fail and need no
//! error handling.

use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

#[cfg(not(target_pointer_width = "64"))]
compile_error!(
    "Only 64-bit targets are supported: the workspace relies on `usize` being exactly as wide as `u64`."
);

/// A conversion that is lossless on 64-bit targets, which `std` only offers
/// through [`TryFrom`].
pub trait LosslessFrom<T> {
    /// Converts `value` without losing any information.
    fn lossless_from(value: T) -> Self;
}

/// The counterpart of [`LosslessFrom`], as [`Into`] is of [`From`].
pub trait LosslessInto<T> {
    /// Converts `self` without losing any information.
    fn lossless_into(self) -> T;
}

impl<T, U> LosslessInto<U> for T
where
    U: LosslessFrom<T>,
{
    fn lossless_into(self) -> U {
        U::lossless_from(self)
    }
}

impl LosslessFrom<u64> for usize {
    fn lossless_from(value: u64) -> Self {
        // Both types are 8 bytes wide, or this would not compile.
        Self::from_le_bytes(value.to_le_bytes())
    }
}

impl LosslessFrom<u32> for usize {
    fn lossless_from(value: u32) -> Self {
        Self::lossless_from(u64::from(value))
    }
}

impl LosslessFrom<usize> for u64 {
    fn lossless_from(value: usize) -> Self {
        // Both types are 8 bytes wide, or this would not compile.
        Self::from_le_bytes(value.to_le_bytes())
    }
}

impl LosslessFrom<NonZeroU64> for usize {
    fn lossless_from(value: NonZeroU64) -> Self {
        Self::lossless_from(u64::from(value))
    }
}

impl LosslessFrom<usize> for u128 {
    fn lossless_from(value: usize) -> Self {
        Self::from(u64::lossless_from(value))
    }
}

impl LosslessFrom<usize> for i128 {
    fn lossless_from(value: usize) -> Self {
        Self::from(u64::lossless_from(value))
    }
}

impl LosslessFrom<NonZeroU64> for NonZeroUsize {
    fn lossless_from(value: NonZeroU64) -> Self {
        // `value - 1` cannot underflow, and `1 + (value - 1)` cannot overflow.
        Self::MIN.saturating_add(usize::lossless_from(value.get() - 1))
    }
}

impl LosslessFrom<NonZeroU32> for NonZeroUsize {
    fn lossless_from(value: NonZeroU32) -> Self {
        Self::lossless_from(NonZeroU64::from(value))
    }
}

impl LosslessFrom<NonZeroUsize> for NonZeroU64 {
    fn lossless_from(value: NonZeroUsize) -> Self {
        // `value - 1` cannot underflow, and `1 + (value - 1)` cannot overflow.
        Self::MIN.saturating_add(u64::lossless_from(value.get() - 1))
    }
}

/// A conversion to the nearest value of a float type, for statistics and
/// display.
///
/// An [`f64`] holds every integer up to 2^53 and rounds larger ones to the
/// nearest value it holds, ties to even, as an `as` cast does silently.
/// Protocol arithmetic, which every node must compute alike, stays in
/// integers.
pub trait RoundingFrom<T> {
    /// Converts `value` to the nearest value `Self` holds.
    fn rounding_from(value: T) -> Self;
}

impl RoundingFrom<u64> for f64 {
    fn rounding_from(value: u64) -> Self {
        let [b0, b1, b2, b3, b4, b5, b6, b7] = value.to_be_bytes();
        let high = Self::from(u32::from_be_bytes([b0, b1, b2, b3]));
        let low = Self::from(u32::from_be_bytes([b4, b5, b6, b7]));
        // `high · 2^32 + low` is `value`, and `mul_add` rounds only once: to
        // the double nearest `value`, ties to even.
        high.mul_add(Self::from(u32::MAX) + 1.0, low)
    }
}

impl RoundingFrom<usize> for f64 {
    fn rounding_from(value: usize) -> Self {
        Self::rounding_from(u64::lossless_from(value))
    }
}

#[cfg(test)]
mod tests {
    use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

    use super::{LosslessFrom as _, LosslessInto as _, RoundingFrom as _};

    #[test]
    fn integers_convert_without_loss() {
        for value in [0, 1, u64::from(u32::MAX), u64::MAX - 1, u64::MAX] {
            let converted = usize::lossless_from(value);
            assert_eq!(
                u64::lossless_from(converted),
                value,
                "{value} must round-trip"
            );
            assert_eq!(
                u128::lossless_from(converted),
                u128::from(value),
                "{value} must widen to u128"
            );
            assert_eq!(
                i128::lossless_from(converted),
                i128::from(value),
                "{value} must widen to i128"
            );
        }
        assert_eq!(
            usize::lossless_from(u32::MAX),
            usize::MAX >> 32,
            "u32::MAX must fit"
        );
        let into: usize = 7u64.lossless_into();
        assert_eq!(into, 7, "lossless_into must mirror lossless_from");
    }

    #[test]
    fn non_zero_integers_convert_without_loss() {
        for value in [
            NonZeroU64::MIN,
            NonZeroU64::MIN.saturating_add(1),
            NonZeroU64::MAX,
        ] {
            let converted = NonZeroUsize::lossless_from(value);
            assert_eq!(
                NonZeroU64::lossless_from(converted),
                value,
                "{value} must round-trip"
            );
        }
        assert_eq!(
            NonZeroUsize::lossless_from(NonZeroU32::MAX).get(),
            usize::MAX >> 32,
            "NonZeroU32::MAX must fit"
        );
        assert_eq!(
            usize::lossless_from(NonZeroU64::MAX),
            usize::MAX,
            "NonZeroU64::MAX must fit a usize"
        );
    }

    #[test]
    fn integers_round_to_the_nearest_double() {
        let two_to_the_53 = 9_007_199_254_740_992.0;
        for (value, expected) in [
            (0, 0.0),
            (1, 1.0),
            (u64::from(u32::MAX), 4_294_967_295.0),
            (1 << 32, 4_294_967_296.0),
            ((1 << 53) - 1, two_to_the_53 - 1.0),
            (1 << 53, two_to_the_53),
            // Halfway between two doubles: to the one with an even mantissa.
            ((1 << 53) + 1, two_to_the_53),
            ((1 << 53) + 3, two_to_the_53 + 4.0),
            // 2^64: no u64 reaches it, but it is the double nearest u64::MAX.
            (u64::MAX, 4_294_967_296.0 * 4_294_967_296.0),
        ] {
            assert_eq!(
                f64::rounding_from(value).to_bits(),
                f64::to_bits(expected),
                "{value}"
            );
            assert_eq!(
                f64::rounding_from(usize::lossless_from(value)).to_bits(),
                f64::to_bits(expected),
                "{value} as a usize"
            );
        }
    }
}
