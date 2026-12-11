use core::num::{NonZeroU64, NonZeroUsize};

use educe::Educe;
use lb_blend_proofs::selection::inputs::VerifyInputs;
use lb_cryptarchia_engine::Epoch;
use lb_utils::num::LosslessInto as _;
use serde::Serialize;
use tracing::debug;

use crate::{
    encap::ProofsVerifier as ProofsVerifierTrait,
    reward::{
        LOG_TARGET,
        token::{BlendingToken, HammingDistance},
    },
};

/// An activity proof for an epoch, made of the blending token
/// that has the smallest Hamming distance satisfying the activity threshold.
#[derive(Educe, Serialize)]
#[educe(Debug)]
pub struct ActivityProof {
    epoch: Epoch,
    #[educe(Debug(ignore))]
    token: BlendingToken,
}

impl ActivityProof {
    #[must_use]
    pub const fn new(epoch: Epoch, token: BlendingToken) -> Self {
        Self { epoch, token }
    }

    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    #[must_use]
    pub const fn token(&self) -> &BlendingToken {
        &self.token
    }

    pub fn verify_and_build<ProofsVerifier>(
        proof: &lb_core::sdp::blend::ActivityProof,
        verifier: &ProofsVerifier,
        node_index: usize,
        membership_size: NonZeroUsize,
    ) -> Result<Self, ProofsVerifier::Error>
    where
        ProofsVerifier: ProofsVerifierTrait,
    {
        let proof_of_quota =
            verifier.verify_proof_of_quota(proof.proof_of_quota, &proof.signing_key)?;
        let proof_of_selection = verifier.verify_proof_of_selection(
            proof.proof_of_selection,
            &VerifyInputs {
                expected_node_index: node_index,
                total_membership_size: membership_size,
                key_nullifier: proof.proof_of_quota.key_nullifier(),
            },
        )?;

        Ok(Self::new(
            proof.epoch,
            BlendingToken::new(proof.signing_key, proof_of_quota, proof_of_selection),
        ))
    }
}

/// Computes the activity threshold, which is the expected maximum Hamming
/// distance from any blending token in an epoch to the next epoch
/// randomness.
pub fn activity_threshold(
    token_count_bit_len: usize,
    network_size_bit_len: usize,
    // Sensitivity parameter to control the lottery winning conditions.
    activity_threshold_sensitivity: u64,
) -> HammingDistance {
    debug!(
        target: LOG_TARGET,
        "Calculating activity threshold: token_count_bit_len={token_count_bit_len}, network_size_repr_bit_len={network_size_bit_len}, activity_threshold_sensitivity={activity_threshold_sensitivity}"
    );

    token_count_bit_len
        .saturating_sub(network_size_bit_len)
        .saturating_sub(activity_threshold_sensitivity.lossless_into())
        .into()
}

impl From<&ActivityProof> for lb_core::sdp::blend::ActivityProof {
    fn from(proof: &ActivityProof) -> Self {
        Self {
            epoch: proof.epoch,
            signing_key: *proof.token.signing_key(),
            proof_of_quota: (*proof.token.proof_of_quota()).into(),
            proof_of_selection: (*proof.token.proof_of_selection()).into(),
        }
    }
}
