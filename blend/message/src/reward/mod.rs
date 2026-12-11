mod activity;
mod epoch;
mod token;

use std::collections::HashSet;

pub use activity::ActivityProof;
pub use epoch::EpochInfo;
use lb_cryptarchia_engine::Epoch;
use lb_log_targets::{blend, diagnostic::BLEND_REACHABILITY};
use serde::{Deserialize, Serialize};
pub use token::{BlendingToken, HammingDistance};

use crate::reward::epoch::TokenEvaluation;
pub use crate::reward::epoch::{BlendingTokenEvaluation, EpochRandomness};

const LOG_TARGET: &str = blend::message::REWARD;

#[derive(Debug)]
struct ActivityTokenEvaluationDiagnostic {
    proof_epoch: u32,
    activity_threshold: u64,
    candidate_hamming_distances: Vec<u64>,
}

impl ActivityTokenEvaluationDiagnostic {
    fn new(collector: &OldEpochBlendingTokenCollector) -> Option<Self> {
        tracing::enabled!(target: LOG_TARGET, tracing::Level::DEBUG).then(|| Self {
            proof_epoch: u32::from(collector.collector.epoch()),
            activity_threshold: collector
                .collector
                .token_evaluation
                .activity_threshold()
                .value(),
            candidate_hamming_distances: Vec::new(),
        })
    }

    fn record(&mut self, evaluation: TokenEvaluation) {
        self.candidate_hamming_distances
            .push(evaluation.distance.value());
    }

    fn log(self, activity_proof_generated: bool) {
        let candidate_blending_token_count = self.candidate_hamming_distances.len();
        tracing::debug!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = "blend_activity_token_evaluation",
            proof_epoch = self.proof_epoch,
            candidate_blending_token_count,
            activity_threshold = self.activity_threshold,
            candidate_hamming_distances = ?self.candidate_hamming_distances,
            activity_proof_generated,
            "Evaluated Blend activity tokens"
        );
    }
}

/// Holds blending tokens collected during a single epoch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochBlendingTokenCollector {
    epoch: Epoch,
    token_evaluation: BlendingTokenEvaluation,
    tokens: HashSet<BlendingToken>,
}

impl EpochBlendingTokenCollector {
    #[must_use]
    pub fn new(epoch_info: &EpochInfo) -> Self {
        Self {
            epoch: epoch_info.epoch,
            token_evaluation: epoch_info.token_evaluation,
            tokens: HashSet::new(),
        }
    }

    pub fn collect(&mut self, token: BlendingToken) {
        self.tokens.insert(token);
    }

    #[must_use]
    pub fn rotate_epoch(
        self,
        new_epoch_info: &EpochInfo,
    ) -> (Self, OldEpochBlendingTokenCollector) {
        let new_collector = Self::new(new_epoch_info);
        let old_collector = OldEpochBlendingTokenCollector {
            collector: self,
            next_epoch_randomness: new_epoch_info.epoch_randomness(),
        };
        (new_collector, old_collector)
    }

    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    #[must_use]
    pub const fn tokens(&self) -> &HashSet<BlendingToken> {
        &self.tokens
    }
}

/// Holds blending tokens collected during the old epoch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OldEpochBlendingTokenCollector {
    collector: EpochBlendingTokenCollector,
    next_epoch_randomness: EpochRandomness,
}

impl OldEpochBlendingTokenCollector {
    pub fn collect(&mut self, token: BlendingToken) {
        self.collector.collect(token);
    }

    /// Computes an activity proof for this epoch by consuming tokens.
    ///
    /// It returns `None` if there was no blending token satisfying the
    /// activity threshold calculated.
    #[must_use]
    pub fn compute_activity_proof(self) -> Option<ActivityProof> {
        // Find the blending token with the smallest Hamming distance,
        // which is <= activity threshold.
        let mut diagnostic = ActivityTokenEvaluationDiagnostic::new(&self);
        let winning_activity_proof_with_distance = self
            .collector
            .tokens
            .into_iter()
            .filter_map(|token| {
                let evaluation = self
                    .collector
                    .token_evaluation
                    .evaluate_token(&token, self.next_epoch_randomness);
                if let Some(diagnostic) = &mut diagnostic {
                    diagnostic.record(evaluation);
                }
                evaluation
                    .satisfies_activity_threshold
                    .then_some((token, evaluation.distance))
            })
            .min_by_key(|(_, distance)| *distance)
            .map(|(token, distance)| (ActivityProof::new(self.collector.epoch, token), distance));

        if let Some(diagnostic) = diagnostic {
            diagnostic.log(winning_activity_proof_with_distance.is_some());
        }

        let (winning_activity_proof, distance) = winning_activity_proof_with_distance?;

        tracing::trace!(
            target: LOG_TARGET,
            "Computed activity proof for epoch {}: {winning_activity_proof:?} with Hamming distance {distance:?}",
            self.collector.epoch,
        );

        Some(winning_activity_proof)
    }

    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.collector.epoch()
    }

    #[cfg(any(test, feature = "unsafe-test-functions"))]
    #[must_use]
    pub const fn tokens(&self) -> &HashSet<BlendingToken> {
        self.collector.tokens()
    }
}

#[cfg(test)]
mod tests {
    use core::num::{NonZeroU64, NonZeroUsize};

    use lb_blend_proofs::{
        quota::{PROOF_OF_QUOTA_SIZE, Quota, VerifiedProofOfQuota},
        selection::{PROOF_OF_SELECTION_SIZE, VerifiedProofOfSelection},
    };
    use lb_core::crypto::ZkHash;
    use lb_key_management_system_keys::keys::Ed25519Key;
    use lb_utils::num::LosslessInto;

    use super::*;

    #[test_log::test(test)]
    fn test_blending_token_collector() {
        let num_core_nodes = NonZeroUsize::new(2).unwrap();
        let core_quota = Quota::new::<15>();
        let epoch_info = EpochInfo::new(1.into(), &ZkHash::from(1), num_core_nodes, core_quota, 1);
        let mut tokens = EpochBlendingTokenCollector::new(&epoch_info);
        assert!(tokens.tokens().is_empty());

        // Insert `total_core_quota-1` tokens.
        let total_core_quota = core_quota
            .get()
            .checked_mul(num_core_nodes.get().lossless_into())
            .unwrap();
        let mut i = 0;
        for _ in 0..(total_core_quota.checked_sub(1).unwrap()) {
            let signing_key: u8 = i.try_into().unwrap();
            let proof: u8 = i.try_into().unwrap();
            let token = blending_token(signing_key, proof, proof);
            tokens.collect(token.clone());
            assert!(tokens.tokens().contains(&token));
            i += 1;
        }

        // Prepare a new epoch info.
        let epoch_info = EpochInfo::new(2.into(), &ZkHash::from(2), num_core_nodes, core_quota, 1);
        let (_, mut tokens) = tokens.rotate_epoch(&epoch_info);

        // Insert one more tokens.
        // Now,`total_core_quota` tokens have been collected.
        // So, we can expect that always one of them can be picked as an
        // activity proof.
        let signing_key: u8 = i.try_into().unwrap();
        let proof: u8 = i.try_into().unwrap();
        let token = blending_token(signing_key, proof, proof);
        tokens.collect(token.clone());
        assert!(tokens.tokens().contains(&token));

        // Compute an activity proof
        let candidates = tokens.tokens().clone();
        let proof = tokens.compute_activity_proof().unwrap();
        assert!(candidates.contains(proof.token()));
    }

    fn blending_token(
        signing_key: u8,
        proof_of_quota: u8,
        proof_of_selection: u8,
    ) -> BlendingToken {
        BlendingToken::new(
            Ed25519Key::from_bytes(&[signing_key; _]).public_key(),
            VerifiedProofOfQuota::from_bytes_unchecked([proof_of_quota; PROOF_OF_QUOTA_SIZE]),
            VerifiedProofOfSelection::from_bytes_unchecked(
                [proof_of_selection; PROOF_OF_SELECTION_SIZE],
            ),
        )
    }
}
