//! A lossless conversion from `u64` into `usize` on the targets the workspace
//! supports, and conversions to floats that say they round.
//!
//! `std` converts `u32` and `u64` into `usize` only through [`TryFrom`],
//! because `usize` is 16 or 32 bits wide on some targets. The workspace only
//! supports 64-bit targets, which `logos-blockchain-target-guard` enforces at
//! compile time. There `usize` is exactly as wide as `u64`, so these
//! conversions never fail and need no error handling.
//!
//! Only `u64` needs this module: an `as` cast from it trips
//! `cast_possible_truncation`. An `as` cast from `u32` into `usize`, or from
//! `usize` into `u64`, `u128` or `i128`, loses no information on those
//! targets, trips none of the `cast_*` lints, and also works in `const` code.
//! [`LosslessFrom`] is not implemented for them, so that they are only written
//! one way.

/// A conversion into `usize` that is lossless on 64-bit targets, which `std`
/// only offers through [`TryFrom`].
pub trait LosslessFrom<T> {
    /// Converts `value` without losing any information.
    fn lossless_from(value: T) -> Self;
}

impl LosslessFrom<u64> for usize {
    fn lossless_from(value: u64) -> Self {
        // Both types are 8 bytes wide, or this would not compile.
        Self::from_le_bytes(value.to_le_bytes())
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
        Self::rounding_from(value as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::{LosslessFrom as _, RoundingFrom as _};

    #[test]
    fn integers_convert_without_loss() {
        for value in [0, 1, u64::from(u32::MAX), u64::MAX - 1, u64::MAX] {
            assert_eq!(
                usize::lossless_from(value) as u64,
                value,
                "{value} must round-trip"
            );
        }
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
