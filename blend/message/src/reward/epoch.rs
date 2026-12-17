use core::{
    fmt::{self, Debug, Formatter},
    num::NonZeroUsize,
};

use lb_binary_codec::canonical::BinaryEncode;
use lb_blend_proofs::quota::Quota;
use lb_core::crypto::ZkHash;
use lb_cryptarchia_engine::Epoch;
use lb_groth16::Fr;
use lb_log_targets::{blend, diagnostic::BLEND_REACHABILITY};
use serde::{Deserialize, Serialize};

use crate::reward::{BlendingToken, activity, token::HammingDistance};

const LOG_TARGET: &str = blend::message::REWARD;

/// Epoch-specific information to compute an activity proof.
pub struct EpochInfo {
    pub(crate) epoch: Epoch,
    pub(crate) epoch_randomness: EpochRandomness,
    pub(crate) token_evaluation: BlendingTokenEvaluation,
}

impl EpochInfo {
    #[must_use]
    pub fn new(
        epoch: Epoch,
        pol_epoch_nonce: &ZkHash,
        num_core_nodes: u64,
        node_core_quota: Quota,
        activity_threshold_sensitivity: usize,
    ) -> Self {
        let epoch_randomness = (*pol_epoch_nonce).into();
        let token_evaluation = BlendingTokenEvaluation::new(
            node_core_quota,
            num_core_nodes,
            activity_threshold_sensitivity,
        );

        Self {
            epoch,
            epoch_randomness,
            token_evaluation,
        }
    }

    #[must_use]
    pub const fn epoch_randomness(&self) -> EpochRandomness {
        self.epoch_randomness
    }
}

/// Parameters to evaluate a blending token for an epoch.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlendingTokenEvaluation {
    token_count_byte_len: usize,
    activity_threshold: HammingDistance,
}

impl BlendingTokenEvaluation {
    #[must_use]
    pub fn new(
        node_core_quota: Quota,
        num_core_nodes: NonZeroUsize,
        activity_threshold_sensitivity: usize,
    ) -> Self {
        let expected_token_count_bit_len = token_count_bit_len(node_core_quota, num_core_nodes);
        let activity_threshold = activity_threshold(
            expected_token_count_bit_len,
            num_core_nodes,
            activity_threshold_sensitivity,
        );

        Self {
            token_count_byte_len: expected_token_count_bit_len.div_ceil(8),
            activity_threshold,
        }
    }

    /// Calculate the Hamming distance of the given blending token to the next
    /// epoch randomness, and return it only if it is not larger than the
    /// activity threshold.
    #[must_use]
    pub fn evaluate(
        &self,
        token: &BlendingToken,
        next_epoch_randomness: EpochRandomness,
    ) -> Option<HammingDistance> {
        let evaluation = self.evaluate_token(token, next_epoch_randomness);
        evaluation
            .satisfies_activity_threshold
            .then_some(evaluation.distance)
    }

    /// Evaluates a token once and retains both the distance and the threshold
    /// decision for callers that need to select a proof and report that same
    /// decision.
    #[must_use]
    pub(super) fn evaluate_token(
        &self,
        token: &BlendingToken,
        next_epoch_randomness: EpochRandomness,
    ) -> TokenEvaluation {
        let distance = self.distance(token, next_epoch_randomness);
        let satisfies_activity_threshold = distance <= self.activity_threshold;
        tracing::trace!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = "blend_activity_token_distance",
            signing_key = ?token.signing_key(),
            hamming_distance = distance.value(),
            activity_threshold = self.activity_threshold.value(),
            satisfies_activity_threshold,
            "Evaluated blending token for activity proof"
        );

        TokenEvaluation {
            distance,
            satisfies_activity_threshold,
        }
    }

    #[must_use]
    pub fn distance(
        &self,
        token: &BlendingToken,
        next_epoch_randomness: EpochRandomness,
    ) -> HammingDistance {
        token.hamming_distance(self.token_count_byte_len, next_epoch_randomness)
    }

    #[must_use]
    pub const fn activity_threshold(&self) -> HammingDistance {
        self.activity_threshold
    }
}

#[derive(Debug, Copy, Clone)]
pub(super) struct TokenEvaluation {
    pub(super) distance: HammingDistance,
    pub(super) satisfies_activity_threshold: bool,
}

/// Deterministic unbiased randomness for an epoch.
#[derive(Copy, Clone, PartialEq, Eq, Serialize, Deserialize, BinaryEncode)]
pub struct EpochRandomness(#[serde(with = "lb_groth16::serde::serde_fr")] Fr);

impl Debug for EpochRandomness {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "EpochRandomness({})", hex::encode(self.encode()))
    }
}

impl From<Fr> for EpochRandomness {
    fn from(value: Fr) -> Self {
        Self(value)
    }
}

/// The number of bits that can represent the maximum number of blending
/// tokens generated during a single epoch: `⌈log2(Q · N + 1)⌉` for a core quota
/// `Q` and `N` core nodes.
///
/// That is the bit width of `Q · N`, which is computed exactly: the product of
/// two `u64`s fits a `u128`.
#[must_use]
pub fn token_count_bit_len(node_core_quota: Quota, num_core_nodes: NonZeroUsize) -> usize {
    let total_core_quota = u128::from(node_core_quota.get()) * num_core_nodes.get() as u128;
    total_core_quota.bit_width() as usize
}

/// The activity threshold for `N` core nodes, with the network size taking
/// `⌈log2(N + 1)⌉` bits: the bit width of `N`.
#[must_use]
pub fn activity_threshold(
    token_count_bit_len: usize,
    num_core_nodes: NonZeroUsize,
    activity_threshold_sensitivity: usize,
) -> HammingDistance {
    activity::activity_threshold(
        token_count_bit_len,
        num_core_nodes.bit_width().get() as usize,
        activity_threshold_sensitivity,
    )
}

#[cfg(test)]
mod tests {
    use lb_blend_proofs::{quota::VerifiedProofOfQuota, selection::VerifiedProofOfSelection};
    use lb_groth16::AdditiveGroup as _;
    use lb_key_management_system_keys::keys::Ed25519Key;

    use super::*;

    #[test]
    fn test_activity_threshold() {
        let network_size = 127;
        let token_count_bit_len = 10;
        let threshold = activity_threshold(token_count_bit_len, network_size, 1);
        // 10 - log2(127+1) - 1
        assert_eq!(threshold, 2.into());

        let network_size = 0;
        let token_count_bit_len = 10;
        let threshold = activity_threshold(token_count_bit_len, network_size, 1).unwrap();
        // 10 - log2(0+1) - 1
        assert_eq!(threshold, 9.into());

        let network_size = 127;
        let token_count_bit_len = 0;
        let threshold = activity_threshold(token_count_bit_len, network_size, 1);
        // 0 - log2(127+1) - 1 (by saturated_sub)
        assert_eq!(threshold, 0.into());
    }

    #[test]
    fn test_token_count_bit_len() {
        let core_quota: Quota = Quota::new::<5>();
        let num_core_nodes = 2;
        // ceil(log2(10 + 1))
        assert_eq!(token_count_bit_len(core_quota, num_core_nodes), 4);

        let core_quota: Quota = Quota::ZERO;
        // ceil(log2(0 + 1))
        assert_eq!(token_count_bit_len(core_quota, num_core_nodes), 0);
    }

    /// `⌈log2(x + 1)⌉` steps up right after each power of two, and is exact
    /// for totals a double cannot hold.
    #[test]
    fn test_token_count_bit_len_is_exact() {
        let core_quota: Quota = Quota::new::<1>();
        for (num_core_nodes, expected) in [
            (NonZeroUsize::new(1).unwrap(), 1),
            (NonZeroUsize::new(2).unwrap(), 2),
            (NonZeroUsize::new(3).unwrap(), 2),
            (NonZeroUsize::new(4).unwrap(), 3),
            (NonZeroUsize::new((1 << 53) - 1).unwrap(), 53),
            (NonZeroUsize::new(1 << 53).unwrap(), 54),
            (NonZeroUsize::new((1 << 53) + 1).unwrap(), 54),
            (NonZeroUsize::new(u64::MAX.try_into().unwrap()).unwrap(), 64),
        ] {
            assert_eq!(token_count_bit_len(core_quota, num_core_nodes), expected);
        }
    }

    #[test]
    fn test_activity_threshold_with_a_network_size_a_double_cannot_hold() {
        // 128 - log2(2^63 + 1) - 0
        assert_eq!(
            activity_threshold(128, (1 << 63).try_into().unwrap(), 0),
            64.into()
        );
    }

    #[test]
    fn test_token_evaluation() {
        let evaluation =
            BlendingTokenEvaluation::new(Quota::new::<2000>(), NonZeroUsize::new(2).unwrap(), 1);
        // token_count_bit_len = ceil(log2((2000*2) + 1)) = 12
        // token_count_byte_len = ceil(token_count_bit_len / 8) = 2
        assert_eq!(evaluation.token_count_byte_len, 2);
        // token_count_bit_len - ceil(log2(2+1)) - 1 = 9
        assert_eq!(evaluation.activity_threshold, 9.into());

        let maybe_distance = evaluation.evaluate(
            &BlendingToken::new(
                Ed25519Key::from_bytes(&[0; _]).public_key(),
                VerifiedProofOfQuota::from_bytes_unchecked([0; _]),
                VerifiedProofOfSelection::from_bytes_unchecked([0; _]),
            ),
            EpochRandomness::from(Fr::ZERO),
        );
        assert_eq!(maybe_distance, Some(0.into()));

        let maybe_distance = evaluation.evaluate(
            &BlendingToken::new(
                Ed25519Key::from_bytes(&[0; _]).public_key(),
                VerifiedProofOfQuota::from_bytes_unchecked([0; _]),
                VerifiedProofOfSelection::from_bytes_unchecked([0; _]),
            ),
            EpochRandomness::from(ZkHash::from(9)),
        );
        assert_eq!(maybe_distance, None);
    }
}
