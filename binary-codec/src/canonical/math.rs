use core::num::NonZero;

use lb_utils::math::{NonNegativeU32Ratio, PositiveU32Ratio, ProperU32Fraction};

use super::{BinaryEncode, codec_fixtures};

// A ratio: its numerator, then its denominator.
impl BinaryEncode for NonNegativeU32Ratio {
    fn encoded_length(&self) -> usize {
        self.numerator
            .encoded_length()
            .strict_add(self.denominator.encoded_length())
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        self.numerator.encode_into(out);
        self.denominator.encode_into(out);
    }
}

codec_fixtures!(
    NonNegativeU32Ratio,
    encode_only,
    NonNegativeU32Ratio::new(1, NonZero::<u32>::new(2).unwrap()) => "0100000002000000"
);

// A fraction: the ratio it is.
impl BinaryEncode for ProperU32Fraction {
    fn encoded_length(&self) -> usize {
        self.get().encoded_length()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        self.get().encode_into(out);
    }
}

codec_fixtures!(ProperU32Fraction, encode_only, ProperU32Fraction::new(1, 2.try_into().unwrap()).unwrap() => "0100000002000000");

// A positive ratio: the ratio it is.
impl BinaryEncode for PositiveU32Ratio {
    fn encoded_length(&self) -> usize {
        self.get().encoded_length()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        self.get().encode_into(out);
    }
}

codec_fixtures!(PositiveU32Ratio, encode_only, PositiveU32Ratio::new(3, 2.try_into().unwrap()).unwrap() => "0300000002000000");
