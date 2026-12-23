mod circuit_integer;
mod curve;
mod from_json_error;
mod proof;
pub use proof::{COMPRESSED_PROOF_SIZE, CompressSize, CompressedProof};
mod protocol;
mod public_input;

mod modulus_shift;
pub mod serde;
pub(crate) mod utils;
mod verification_key;
mod verifier;

#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

use std::error::Error;

pub use ark_bn254::{Bn254, Fr};
pub use ark_ff::{AdditiveGroup, Field};
use ark_ff::{BigInteger as _, PrimeField as _};
pub use circuit_integer::{CircuitInteger, CircuitIntegerOutOfRange};
pub use modulus_shift::{ModulusShift, ModulusShiftOutOfRange};
use num_bigint::BigUint;
pub use verification_key::CompressedVerificationKey;
pub use verifier::{VerificationError, groth16_batch_verify, groth16_verify};

pub const GROTH16_SAFE_BYTES_SIZE: usize = 31;

impl CompressSize for Bn254 {
    type G1CompressedSize = generic_array::typenum::U32;
    type G2CompressedSize = generic_array::typenum::U64;
}

pub type Groth16Proof = proof::Proof<Bn254>;
pub type CompressedGroth16Proof = CompressedProof<Bn254>;
pub type Groth16ProofJsonDeser = proof::ProofJsonDeser;
pub type Groth16VerificationKey = verification_key::VerificationKey<Bn254>;
pub type CompressedGroth16VerificationKey = CompressedVerificationKey<Bn254>;
pub type Groth16PreparedVerificationKey = verification_key::PreparedVerificationKey<Bn254>;
pub type Groth16VerificationKeyJsonDeser = verification_key::VerificationKeyJsonDeser;
pub type Groth16AlphaBeta = ark_bn254::Fq12;
pub type Groth16Input = public_input::Input<Bn254>;
pub type Groth16InputDeser = public_input::InputDeser;

/// The fixed-width byte representation used for a field element.
pub const FR_BYTES_SIZE: usize = 32;

pub type FrBytes = [u8; FR_BYTES_SIZE];

#[must_use]
pub fn fr_to_bytes(fr: &Fr) -> FrBytes {
    (*fr)
        .into_bigint()
        .to_bytes_le()
        .try_into()
        .expect("Bn254 Fr to bytes should fit in 32 bytes")
}

#[derive(Debug, thiserror::Error)]
#[error("Parsed bytes are bigger than the modulus, got {parsed_bytes}, expected {modulus}")]
pub struct FrFromBytesError {
    pub parsed_bytes: String,
    pub modulus: String,
}

pub fn fr_from_bytes(fr: &[u8]) -> Result<Fr, impl Error + use<>> {
    let n = BigUint::from_bytes_le(fr);
    if n >= fr_modulus() {
        return Err(FrFromBytesError {
            parsed_bytes: n.to_string(),
            modulus: fr_modulus().to_string(),
        });
    }
    Ok(n.into())
}

#[must_use]
pub fn fr_from_mod_bytes(bytes: &[u8]) -> Fr {
    let n = BigUint::from_bytes_le(bytes);
    // The modulus is not zero, so the remainder cannot panic.
    let n: BigUint = n % fr_modulus();
    n.into()
}

/// The scalar field modulus `p`.
#[must_use]
pub fn fr_modulus() -> BigUint {
    Fr::MODULUS.into()
}

/// Convert into `Fr`, capping at `p - 1` instead of reducing modulo `p`.
#[must_use]
pub fn fr_from_biguint_saturating(value: BigUint) -> Fr {
    // The modulus is above one, so the subtraction cannot go below zero.
    let max = fr_modulus() - 1u8;
    value.min(max).into()
}

/// Reduces the little-endian integer `fr` modulo `p`, as [`fr_from_mod_bytes`]
/// does. To draw a random value, use [`fr_random`].
#[must_use]
pub fn fr_from_bytes_unchecked(fr: &[u8]) -> Fr {
    BigUint::from_bytes_le(fr).into()
}

/// A field element sampled uniformly from `[0, p-1]`.
///
/// Reducing 256 random bits modulo `p` would not be uniform: `2^256` is `5p`
/// plus a remainder, so the residues inside that remainder, 29% of the field,
/// have six preimages against the other five and would come up a fifth more
/// often. Resampling instead of reducing removes the bias, and masking the draw
/// first is what makes that cheap: `p` lies between `2^253` and `2^254`, so a
/// full-width draw lands below `p` only 19% of the time — over five draws per
/// value — whereas clearing the two bits above `2^254` excludes no value of the
/// field and raises that to 76%, about a third of an extra draw.
#[must_use]
pub fn fr_random<Rng>(rng: &mut Rng) -> Fr
where
    Rng: rand_core::Rng + ?Sized,
{
    loop {
        let mut bytes = [0u8; FR_BYTES_SIZE];
        rng.fill_bytes(&mut bytes);
        // `from_random_bytes` clears the two bits above the 254 the modulus
        // fits in, and rejects anything at or above the modulus.
        if let Some(value) = Fr::from_random_bytes(&bytes) {
            return value;
        }
    }
}

#[cfg(test)]
mod tests {
    use core::convert::Infallible;

    use ark_bn254::Fr;
    use ark_ff::{BigInteger as _, Field as _, PrimeField as _};
    use num_bigint::BigUint;
    use rand_core::TryRng;

    use crate::{FR_BYTES_SIZE, FrBytes, fr_from_bytes, fr_random, fr_to_bytes};

    /// Hands out the given draws in order.
    struct ScriptedRng(std::vec::IntoIter<FrBytes>);

    impl TryRng for ScriptedRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            panic!("the sampler only fills bytes");
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            panic!("the sampler only fills bytes");
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            dst.copy_from_slice(&self.0.next().expect("the test scripts every draw"));
            Ok(())
        }
    }

    #[test]
    fn fr_to_from_bytes() {
        let value: Fr = BigUint::from(1_234_567_890_123_456_789u64).into();
        let bytes = fr_to_bytes(&value);
        let value2 = fr_from_bytes(&bytes).unwrap();
        assert_eq!(value, value2);
    }

    #[test]
    fn fr_random_draws_until_a_masked_draw_is_below_the_modulus() {
        let modulus: FrBytes = Fr::MODULUS.to_bytes_le().try_into().unwrap();
        let mut largest_with_top_bits = fr_to_bytes(&-Fr::ONE);
        *largest_with_top_bits.last_mut().unwrap() |= 0b1100_0000;
        let mut rng = ScriptedRng(
            vec![
                // Masked to `2^254 - 1`, which is above the modulus.
                [0xFF; FR_BYTES_SIZE],
                // The modulus itself.
                modulus,
                // Masked to `p - 1`, the largest field element.
                largest_with_top_bits,
            ]
            .into_iter(),
        );

        assert_eq!(
            fr_random(&mut rng),
            -Fr::ONE,
            "the first draw below the modulus after masking must be returned"
        );
        assert!(rng.0.next().is_none(), "every draw must have been taken");
    }
}
