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

    fn log(self, activity_proof_generated: bool, within_activity_threshold: bool) {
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
            within_activity_threshold,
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

    /// Computes an activity proof for this epoch by consuming tokens: the
    /// blending token with the smallest Hamming distance to the next epoch
    /// randomness, whether or not that distance is within the activity
    /// threshold.
    ///
    /// It returns `None` only if no blending token was collected.
    #[must_use]
    pub fn compute_activity_proof(self) -> Option<ActivityProof> {
        let mut diagnostic = ActivityTokenEvaluationDiagnostic::new(&self);
        let closest_token_with_evaluation = self
            .collector
            .tokens
            .into_iter()
            .map(|token| {
                let evaluation = self
                    .collector
                    .token_evaluation
                    .evaluate_token(&token, self.next_epoch_randomness);
                if let Some(diagnostic) = &mut diagnostic {
                    diagnostic.record(evaluation);
                }
                (token, evaluation)
            })
            .min_by_key(|(_, evaluation)| evaluation.distance);

        if let Some(diagnostic) = diagnostic {
            diagnostic.log(
                closest_token_with_evaluation.is_some(),
                closest_token_with_evaluation
                    .as_ref()
                    .is_some_and(|(_, evaluation)| evaluation.satisfies_activity_threshold),
            );
        }

        let (token, evaluation) = closest_token_with_evaluation?;
        let activity_proof = ActivityProof::new(self.collector.epoch, token);

        tracing::trace!(
            target: LOG_TARGET,
            "Computed activity proof for epoch {}: {activity_proof:?} with Hamming distance {:?}, within the activity threshold: {}",
            self.collector.epoch,
            evaluation.distance,
            evaluation.satisfies_activity_threshold,
        );

        Some(activity_proof)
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
    use core::num::NonZeroUsize;

    use lb_blend_proofs::{
        quota::{PROOF_OF_QUOTA_SIZE, Quota, VerifiedProofOfQuota},
        selection::{PROOF_OF_SELECTION_SIZE, VerifiedProofOfSelection},
    };
    use lb_core::crypto::ZkHash;
    use lb_key_management_system_keys::keys::Ed25519Key;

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
            .checked_mul(num_core_nodes.get() as u64)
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

    #[test]
    fn a_node_whose_tokens_all_exceed_the_threshold_still_produces_a_proof() {
        // One core node with a quota of one: the activity threshold is
        // ceil(log2(1+1)) - ceil(log2(1+1)) - 1, clamped at 0.
        let num_core_nodes = NonZeroUsize::new(1).unwrap();
        let epoch_info = EpochInfo::new(
            1.into(),
            &ZkHash::from(1),
            num_core_nodes,
            Quota::new::<1>(),
            1,
        );
        let next_epoch_info = EpochInfo::new(
            2.into(),
            &ZkHash::from(2),
            num_core_nodes,
            Quota::new::<1>(),
            1,
        );
        let token_evaluation = epoch_info.token_evaluation;
        assert_eq!(token_evaluation.activity_threshold(), 0.into());
        let (_, mut tokens) =
            EpochBlendingTokenCollector::new(&epoch_info).rotate_epoch(&next_epoch_info);

        let candidates: Vec<BlendingToken> = (1..=4).map(|i| blending_token(i, i, i)).collect();
        for token in &candidates {
            let evaluation =
                token_evaluation.evaluate_token(token, next_epoch_info.epoch_randomness());
            assert!(
                !evaluation.satisfies_activity_threshold,
                "every token must lie beyond the activity threshold"
            );
            tokens.collect(token.clone());
        }
        let closest_distance = candidates
            .iter()
            .map(|token| token_evaluation.distance(token, next_epoch_info.epoch_randomness()))
            .min()
            .unwrap();

        let proof = tokens
            .compute_activity_proof()
            .expect("a node with tokens must produce a proof");
        assert_eq!(proof.epoch(), 1);
        assert!(candidates.contains(proof.token()));
        assert_eq!(
            token_evaluation.distance(proof.token(), next_epoch_info.epoch_randomness()),
            closest_distance
        );
    }

    #[test]
    fn no_collected_token_gives_no_proof() {
        let num_core_nodes = NonZeroUsize::new(1).unwrap();
        let epoch_info = EpochInfo::new(
            1.into(),
            &ZkHash::from(1),
            num_core_nodes,
            Quota::new::<1>(),
            1,
        );
        let next_epoch_info = EpochInfo::new(
            2.into(),
            &ZkHash::from(2),
            num_core_nodes,
            Quota::new::<1>(),
            1,
        );
        let (_, tokens) =
            EpochBlendingTokenCollector::new(&epoch_info).rotate_epoch(&next_epoch_info);

        assert!(tokens.compute_activity_proof().is_none());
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
