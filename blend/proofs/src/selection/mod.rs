use core::{fmt::Debug, num::NonZeroUsize};
use std::sync::LazyLock;

use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_blend_crypto::pseudo_random_sized_bytes;
use lb_groth16::{fr_from_bytes, fr_from_bytes_unchecked, fr_to_bytes};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{ZkCompressExt as _, ZkHash, selection::inputs::VerifyInputs};

pub mod inputs;

#[cfg(test)]
mod tests;

pub const PROOF_OF_SELECTION_SIZE: usize = size_of::<ProofOfSelection>();
const DOMAIN_SEPARATION_TAG: [u8; 9] = *b"BlendNode";

#[derive(Debug, Error)]
pub enum Error {
    #[error("Index mismatch. Expected {expected:?}, provided {provided}.")]
    IndexMismatch {
        // `Some` if the provided index is less than the membership size, `None` otherwise, since
        // we skip computing the expected index if the provided one would fail regardless of the
        // calculated value because it's too large.
        expected: Option<usize>,
        provided: usize,
    },
    #[error("Key nullifier mismatch. Expected {expected}, provided {provided}.")]
    KeyNullifierMismatch { expected: ZkHash, provided: ZkHash },
    #[error("Invalid input: {0}.")]
    InvalidInput(Box<dyn core::error::Error>),
    #[error("Proof of Selection verification failed.")]
    Verification,
}

/// A Proof of Selection as described in the Blend spec: <https://lip.logos.co/blockchain/raw/blend-protocol.html#proof-of-selection>.
#[derive(Clone, Debug, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, BinaryDecode)]
#[decode(try_from = "[u8; PROOF_OF_SELECTION_SIZE]")]
pub struct ProofOfSelection {
    #[serde(with = "lb_groth16::serde::serde_fr")]
    selection_randomness: ZkHash,
}

impl ProofOfSelection {
    /// Returns the index the Proof of Selection refers to, for the provided
    /// membership size.
    #[must_use]
    pub fn expected_index(&self, membership_size: NonZeroUsize) -> usize {
        // Condition 1: https://lip.logos.co/blockchain/raw/blend-protocol.html#proof-of-selection
        let selection_randomness_bytes = fr_to_bytes(&self.selection_randomness);
        let pseudo_random_output = usize::from_le_bytes(pseudo_random_sized_bytes::<8>(
            &DOMAIN_SEPARATION_TAG,
            &selection_randomness_bytes,
        ));
        pseudo_random_output % membership_size
    }

    pub fn verify(
        self,
        VerifyInputs {
            expected_node_index,
            key_nullifier,
            total_membership_size,
        }: &VerifyInputs,
    ) -> Result<VerifiedProofOfSelection, Error> {
        if *expected_node_index >= total_membership_size.get() {
            return Err(Error::IndexMismatch {
                expected: None,
                provided: *expected_node_index,
            });
        }
        let final_index = self.expected_index(*total_membership_size);
        if final_index != *expected_node_index {
            return Err(Error::IndexMismatch {
                expected: Some(final_index),
                provided: *expected_node_index,
            });
        }

        // Condition 2: https://lip.logos.co/blockchain/raw/blend-protocol.html#proof-of-selection
        let calculated_key_nullifier =
            derive_key_nullifier_from_secret_selection_randomness(self.selection_randomness);
        if calculated_key_nullifier != *key_nullifier {
            return Err(Error::KeyNullifierMismatch {
                expected: calculated_key_nullifier,
                provided: *key_nullifier,
            });
        }

        Ok(VerifiedProofOfSelection(self))
    }
}

impl PartialEq<VerifiedProofOfSelection> for ProofOfSelection {
    fn eq(&self, other: &VerifiedProofOfSelection) -> bool {
        *self == other.0
    }
}

impl From<&ProofOfSelection> for [u8; PROOF_OF_SELECTION_SIZE] {
    fn from(proof: &ProofOfSelection) -> Self {
        fr_to_bytes(&proof.selection_randomness)
    }
}

impl TryFrom<[u8; PROOF_OF_SELECTION_SIZE]> for ProofOfSelection {
    type Error = Box<dyn std::error::Error>;

    fn try_from(value: [u8; PROOF_OF_SELECTION_SIZE]) -> Result<Self, Self::Error> {
        Ok(Self {
            selection_randomness: fr_from_bytes(&value).map_err(Box::new)?,
        })
    }
}

impl BinaryEncode for ProofOfSelection {
    fn encoded_length(&self) -> usize {
        PROOF_OF_SELECTION_SIZE
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&<[u8; _]>::from(self));
    }
}

/// A verified Proof of Selection.
#[derive(Clone, Debug, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, BinaryEncode)]
pub struct VerifiedProofOfSelection(ProofOfSelection);

impl VerifiedProofOfSelection {
    #[must_use]
    pub const fn new(selection_randomness: ZkHash) -> Self {
        Self(ProofOfSelection {
            selection_randomness,
        })
    }

    /// Returns the index the Proof of Selection refers to, for the provided
    /// membership size.
    #[must_use]
    pub fn expected_index(&self, membership_size: NonZeroUsize) -> usize {
        self.0.expected_index(membership_size)
    }

    #[must_use]
    pub fn from_bytes_unchecked(bytes: [u8; PROOF_OF_SELECTION_SIZE]) -> Self {
        Self(ProofOfSelection {
            selection_randomness: fr_from_bytes_unchecked(&bytes),
        })
    }

    #[must_use]
    pub const fn into_inner(self) -> ProofOfSelection {
        self.0
    }

    #[must_use]
    pub const fn from_proof_of_selection_unchecked(proof: ProofOfSelection) -> Self {
        Self(proof)
    }
}

impl From<VerifiedProofOfSelection> for ProofOfSelection {
    fn from(value: VerifiedProofOfSelection) -> Self {
        value.0
    }
}

impl AsRef<ProofOfSelection> for VerifiedProofOfSelection {
    fn as_ref(&self) -> &ProofOfSelection {
        &self.0
    }
}

impl PartialEq<ProofOfSelection> for VerifiedProofOfSelection {
    fn eq(&self, other: &ProofOfSelection) -> bool {
        self.0 == *other
    }
}

const KEY_NULLIFIER_DERIVATION_DOMAIN_SEPARATION_TAG: [u8; 16] = *b"KEY_NULLIFIER_V1";
static KEY_NULLIFIER_DERIVATION_DOMAIN_SEPARATION_TAG_FR: LazyLock<ZkHash> = LazyLock::new(|| {
    fr_from_bytes(&KEY_NULLIFIER_DERIVATION_DOMAIN_SEPARATION_TAG[..]).expect(
        "DST for key nullifier derivation from secret selection randomness must be correct.",
    )
});
// As per Proof of Quota spec: <https://lip.logos.co/blockchain/raw/proof-of-quota.html#constraints>.
#[must_use]
pub fn derive_key_nullifier_from_secret_selection_randomness(
    secret_selection_randomness: ZkHash,
) -> ZkHash {
    [
        *KEY_NULLIFIER_DERIVATION_DOMAIN_SEPARATION_TAG_FR,
        secret_selection_randomness,
    ]
    .compress()
}
