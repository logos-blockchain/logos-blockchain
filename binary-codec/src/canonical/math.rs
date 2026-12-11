use core::num::NonZero;

use lb_utils::math::{NonNegativeRatio, PositiveRatio, ProperFraction};

use super::{BinaryEncode, codec_fixtures};

// A ratio: its numerator, then its denominator.
impl BinaryEncode for NonNegativeRatio {
    fn encoded_length(&self) -> usize {
        self.numerator.encoded_length() + self.denominator.encoded_length()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        self.numerator.encode_into(out);
        self.denominator.encode_into(out);
    }
}

codec_fixtures!(
    NonNegativeRatio,
    encode_only,
    NonNegativeRatio::new(1, NonZero::<u32>::new(2).unwrap()) => "0100000002000000"
);

// A fraction: the ratio it is.
impl BinaryEncode for ProperFraction {
    fn encoded_length(&self) -> usize {
        self.get().encoded_length()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        self.get().encode_into(out);
    }
}

codec_fixtures!(ProperFraction, encode_only, ProperFraction::new(1, 2.try_into().unwrap()).unwrap() => "0100000002000000");

// A positive ratio: the ratio it is.
impl BinaryEncode for PositiveRatio {
    fn encoded_length(&self) -> usize {
        self.get().encoded_length()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        self.get().encode_into(out);
    }
}

codec_fixtures!(PositiveRatio, encode_only, PositiveRatio::new(3, 2.try_into().unwrap()).unwrap() => "0300000002000000");
