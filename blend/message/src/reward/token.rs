use blake2::{
    Blake2bVar,
    digest::{Update as _, VariableOutput as _},
};
use lb_blend_proofs::{
    quota::VerifiedProofOfQuota,
    selection::{PROOF_OF_SELECTION_SIZE, VerifiedProofOfSelection},
};
use lb_key_management_system_keys::keys::Ed25519PublicKey;
use serde::{Deserialize, Serialize};

use crate::reward::epoch::EpochRandomness;

/// A blending token consisting of a proof of quota and a proof of selection.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlendingToken {
    signing_key: Ed25519PublicKey,
    proof_of_quota: VerifiedProofOfQuota,
    proof_of_selection: VerifiedProofOfSelection,
}

impl BlendingToken {
    #[must_use]
    pub const fn new(
        signing_key: Ed25519PublicKey,
        proof_of_quota: VerifiedProofOfQuota,
        proof_of_selection: VerifiedProofOfSelection,
    ) -> Self {
        Self {
            signing_key,
            proof_of_quota,
            proof_of_selection,
        }
    }

    /// Computes the Hamming distance between this blending token and the next
    /// epoch randomness.
    ///
    /// The token is hashed through the secret selection randomness of its
    /// proof of selection only, the part of the token its holder cannot vary:
    /// the proof of quota can be re-randomized and the same quota can be
    /// proven for another signing key, so each token has a single digest.
    /// See <https://lip.logos.co/blockchain/raw/blend-protocol.html#activity-proof>.
    #[must_use]
    pub fn hamming_distance(
        &self,
        token_count_byte_len: u64,
        next_epoch_randomness: EpochRandomness,
    ) -> HammingDistance {
        let selection_randomness =
            <[u8; PROOF_OF_SELECTION_SIZE]>::from(self.proof_of_selection.as_ref());
        let token_hash = hash(&selection_randomness, token_count_byte_len as usize);
        let epoch_randomness_hash = hash(
            &next_epoch_randomness.as_bytes(),
            token_count_byte_len as usize,
        );

        HammingDistance::new(&token_hash, &epoch_randomness_hash)
    }

    #[must_use]
    pub const fn signing_key(&self) -> &Ed25519PublicKey {
        &self.signing_key
    }

    pub(crate) const fn proof_of_quota(&self) -> &VerifiedProofOfQuota {
        &self.proof_of_quota
    }

    pub(crate) const fn proof_of_selection(&self) -> &VerifiedProofOfSelection {
        &self.proof_of_selection
    }
}

/// Compute blake-2b hash of `input`, producing `output_size` bytes.
///
/// If `output_size` is greater than the maximum supported size, it will be
/// reduced to that maximum.
/// If `output_size` is zero, an empty vector will be returned.
fn hash(input: &[u8], output_size: usize) -> Vec<u8> {
    let output_size = output_size.min(Blake2bVar::MAX_OUTPUT_SIZE);
    let mut hasher = Blake2bVar::new(output_size).expect("output size should be valid");
    hasher.update(input);
    let mut output = vec![0u8; output_size];
    hasher.finalize_variable(&mut output).unwrap();
    output
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HammingDistance(u64);

impl HammingDistance {
    pub const MAX: Self = Self(u64::MAX);

    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }

    /// Computes the Hamming distance between two byte slices.
    /// (i.e. the number of differing bits)
    ///
    /// If the slices have different lengths, the extra bytes in the longer
    /// slice are silently ignored.
    #[must_use]
    pub fn new(a: &[u8], b: &[u8]) -> Self {
        Self(
            a.iter()
                .zip(b)
                .map(|(x, y)| u64::from((x ^ y).count_ones()))
                .sum(),
        )
    }
}

impl From<u64> for HammingDistance {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

#[cfg(test)]
mod tests {
    use lb_blend_proofs::quota::PROOF_OF_QUOTA_SIZE;
    use lb_groth16::{Field as _, Fr};
    use lb_key_management_system_keys::keys::Ed25519Key;

    use super::*;

    #[test]
    fn test_hamming_distance() {
        assert_eq!(
            HammingDistance::new(&[0b1010_1010, 0b1100_1100], &[0b1010_1010, 0b1100_1100]),
            0.into(),
        );
        assert_eq!(
            HammingDistance::new(&[0b1010_1010, 0b1100_1100], &[0b0101_0101, 0b0011_0011]),
            16.into()
        );
        assert_eq!(
            HammingDistance::new(&[0b1111_1111, 0b1111_1111], &[0b0000_0000]),
            8.into()
        );
        assert_eq!(HammingDistance::new(&[], &[]), 0.into());
    }

    #[test]
    fn test_hash() {
        let input = b"test data";

        // Check if the output length matches the requested size.
        let output = hash(input, 3);
        assert_eq!(output.len(), 3);

        // Check if `hash` is deterministic.
        assert_eq!(output, hash(input, 3));

        // An empty output if the request size is zero.
        assert_eq!(hash(input, 0), b"");

        // Output shouldn't be longer than the maximum size.
        let output = hash(input, Blake2bVar::MAX_OUTPUT_SIZE.checked_add(1).unwrap());
        assert_eq!(output.len(), Blake2bVar::MAX_OUTPUT_SIZE);
    }

    #[test]
    fn test_blending_token_hamming_distance() {
        let token = blending_token(1, 1, 2);
        assert_eq!(token.hamming_distance(1, Fr::ONE.into()), 4.into());
    }

    #[test]
    fn test_blending_token_hamming_distance_depends_only_on_selection_randomness() {
        let expected = HammingDistance::new(
            &hash(&[2; PROOF_OF_SELECTION_SIZE], 4),
            &hash(&EpochRandomness::from(Fr::ONE).as_bytes(), 4),
        );
        assert_eq!(
            blending_token(1, 1, 2).hamming_distance(4, Fr::ONE.into()),
            expected
        );
        assert_eq!(
            blending_token(3, 4, 2).hamming_distance(4, Fr::ONE.into()),
            expected
        );
    }

    fn blending_token(
        signing_key: u8,
        proof_of_quota: u8,
        proof_of_selection: u8,
    ) -> BlendingToken {
        BlendingToken {
            signing_key: Ed25519Key::from_bytes(&[signing_key; _]).public_key(),
            proof_of_quota: VerifiedProofOfQuota::from_bytes_unchecked(
                [proof_of_quota; PROOF_OF_QUOTA_SIZE],
            ),
            proof_of_selection: VerifiedProofOfSelection::from_bytes_unchecked(
                [proof_of_selection; PROOF_OF_SELECTION_SIZE],
            ),
        }
    }
}
