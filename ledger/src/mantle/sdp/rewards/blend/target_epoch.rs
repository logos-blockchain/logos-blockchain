use std::{cmp::Ordering, collections::HashMap, iter::once, num::NonZeroU64};

use lb_blend_message::{
    encap::ProofsVerifier as ProofsVerifierTrait,
    reward::{BlendingTokenEvaluation, HammingDistance},
};
use lb_core::{
    mantle::{Value, notes::Note},
    sdp::{ProviderId, ServiceType},
};
use lb_cryptarchia_engine::Epoch;
use lb_key_management_system_keys::keys::ZkPublicKey;
use rpds::{HashTrieMapSync, HashTrieSetSync};
use tracing::debug;

use crate::mantle::sdp::rewards::{
    Error, RewardKeys,
    blend::{LOG_TARGET, current_epoch::CurrentEpochState},
    distribute_rewards,
};

/// The immutable state of the target epoch for which rewards are being
/// calculated. The target epoch is `E-1` if `E` is the current epoch.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TargetEpochState<ProofsVerifier> {
    /// The target epoch
    epoch: Epoch,
    /// The providers in the target epoch (their public keys and indices).
    providers: HashTrieMapSync<ProviderId, (ZkPublicKey, u64)>,
    /// The keys the rewards of each provider are created under.
    reward_keys: HashTrieMapSync<ProviderId, RewardKeys>,
    /// The minimum network size of the era the target epoch belongs to.
    minimum_network_size: NonZeroU64,
    /// Parameters for evaluating activity proofs in the target epoch
    token_evaluation: BlendingTokenEvaluation,
    /// Verifier for `PoQ` and `PoSel` in the target epoch.
    proof_verifier: ProofsVerifier,
    /// Epoch incomes stabilized from epoch `E-1`
    epoch_income: Value,
}

impl<ProofsVerifier> TargetEpochState<ProofsVerifier> {
    pub const fn new(
        epoch: Epoch,
        providers: HashTrieMapSync<ProviderId, (ZkPublicKey, u64)>,
        reward_keys: HashTrieMapSync<ProviderId, RewardKeys>,
        minimum_network_size: NonZeroU64,
        token_evaluation: BlendingTokenEvaluation,
        proof_verifier: ProofsVerifier,
        epoch_income: Value,
    ) -> Self {
        Self {
            epoch,
            providers,
            reward_keys,
            minimum_network_size,
            token_evaluation,
            proof_verifier,
            epoch_income,
        }
    }

    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub const fn epoch_income(&self) -> Value {
        self.epoch_income
    }

    pub fn providers(&self) -> impl Iterator<Item = (&ProviderId, &(ZkPublicKey, u64))> {
        self.providers.iter()
    }

    fn num_providers(&self) -> u64 {
        self.providers
            .size()
            .try_into()
            .expect("number of providers must fit in u64")
    }
}

impl<ProofsVerifier> TargetEpochState<ProofsVerifier>
where
    ProofsVerifier: ProofsVerifierTrait,
{
    /// Verifies the `PoQ` and `PoSel` of an activity proof, whatever its
    /// Hamming distance.
    ///
    /// It returns the provider's `zk_id` and, for a true activity proof (one
    /// within the activity threshold), its Hamming distance.
    pub fn verify_proof(
        &self,
        provider_id: &ProviderId,
        proof: &lb_core::sdp::blend::ActivityProof,
        current_epoch_state: &CurrentEpochState,
    ) -> Result<(ZkPublicKey, Option<HammingDistance>), Error> {
        if proof.epoch != self.epoch {
            return Err(Error::InvalidEpoch {
                expected: self.epoch,
                got: proof.epoch,
            });
        }

        let num_providers = self.num_providers();
        assert!(
            num_providers >= self.minimum_network_size.get(),
            "number of providers must be >= minimum_network_size"
        );
        let &(zk_id, index) = self
            .providers
            .get(provider_id)
            .ok_or_else(|| Error::UnknownProvider(Box::new(*provider_id)))?;

        let verified_proof = lb_blend_message::reward::ActivityProof::verify_and_build(
            proof,
            &self.proof_verifier,
            index,
            num_providers,
        )
        .map_err(|_| Error::InvalidProof)?;

        tracing::trace!(
            target: LOG_TARGET,
            "Verifying activity proof {:?} with epoch randomness: {:?}",
            verified_proof.token().signing_key(),
            current_epoch_state.epoch_randomness()
        );
        let true_proof_distance = self.token_evaluation.evaluate(
            verified_proof.token(),
            current_epoch_state.epoch_randomness(),
        );

        Ok((zk_id, true_proof_distance))
    }
}

/// Tracks activity proofs submitted for the target epoch whose rewards are
/// being calculated. The target epoch is `E-1` if `E` is the current epoch.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TargetEpochTracker {
    /// Collecting proofs submitted by providers in the target epoch, with the
    /// Hamming distance of each true proof. A proof beyond the activity
    /// threshold is held, with `None`, only to reject a duplicate.
    submitted_proofs: HashTrieMapSync<ProviderId, (ZkPublicKey, Option<HammingDistance>)>,
    /// The number of true proofs.
    true_proofs: u64,
    /// Tracking the minimum Hamming distance among true proofs.
    min_hamming_distance: MinHammingDistance,
}

impl Default for TargetEpochTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl TargetEpochTracker {
    pub fn new() -> Self {
        Self {
            submitted_proofs: HashTrieMapSync::new_sync(),
            true_proofs: 0,
            min_hamming_distance: MinHammingDistance::new(),
        }
    }

    pub fn insert(
        &self,
        provider_id: ProviderId,
        epoch: Epoch,
        zk_id: ZkPublicKey,
        true_proof_distance: Option<HammingDistance>,
    ) -> Result<Self, Error> {
        if self.submitted_proofs.contains_key(&provider_id) {
            return Err(Error::DuplicateActiveMessage {
                epoch,
                provider_id: Box::new(provider_id),
            });
        }

        debug!(
            target: LOG_TARGET,
            target_epoch = %epoch,
            ?provider_id,
            ?zk_id,
            ?true_proof_distance,
            "activity proof inserted into target epoch tracker"
        );

        let submitted_proofs = self
            .submitted_proofs
            .insert(provider_id, (zk_id, true_proof_distance));
        let Some(hamming_distance) = true_proof_distance else {
            return Ok(Self {
                submitted_proofs,
                ..self.clone()
            });
        };
        Ok(Self {
            submitted_proofs,
            true_proofs: self.true_proofs + 1,
            min_hamming_distance: self
                .min_hamming_distance
                .with_update(hamming_distance, provider_id),
        })
    }

    fn base_reward(
        &self,
        epoch_income: Value,
        premium_providers: &HashTrieSetSync<ProviderId>,
    ) -> Option<Value> {
        let shares = self.true_proofs + premium_providers.size() as u64;
        epoch_income.checked_div(shares)
    }

    /// What `provider_id` would be paid if the target epoch were finalized
    /// with the proofs submitted so far.
    #[must_use]
    pub fn estimate<ProofsVerifier>(
        &self,
        target_epoch_state: &TargetEpochState<ProofsVerifier>,
        provider_id: &ProviderId,
    ) -> RewardEstimate {
        let in_activity_epoch = target_epoch_state.providers.contains_key(provider_id);
        let submitted_proof = self.submitted_proofs.get(provider_id);
        let did_submit_proof = submitted_proof.is_some();
        let is_true_proof = submitted_proof.is_some_and(|(_, distance)| distance.is_some());
        let premium_providers = &self.min_hamming_distance.providers;
        let is_premium = premium_providers.contains(provider_id);
        let base_reward = self
            .base_reward(target_epoch_state.epoch_income(), premium_providers)
            .unwrap_or(0);
        let estimated_reward = match (is_true_proof, is_premium) {
            (false, _) => 0,
            (true, false) => base_reward,
            (true, true) => base_reward * 2,
        };

        let network = Network {
            size: target_epoch_state.num_providers(),
            proofs: self.true_proofs,
        };

        RewardEstimate {
            activity_epoch: target_epoch_state.epoch(),
            pool: target_epoch_state.epoch_income(),
            network,
            in_activity_epoch,
            did_submit_proof,
            is_premium,
            estimated_reward,
        }
    }

    pub fn finalize<ProofsVerifier>(
        &self,
        target_epoch_state: &TargetEpochState<ProofsVerifier>,
    ) -> (Self, Vec<Note>) {
        // Identify premium providers with the minimum Hamming distance
        let premium_providers = &self.min_hamming_distance.providers;

        let Some(base_reward) =
            self.base_reward(target_epoch_state.epoch_income(), premium_providers)
        else {
            debug!(
                target: LOG_TARGET,
                target_epoch = %target_epoch_state.epoch(),
                epoch_income = target_epoch_state.epoch_income(),
                "target epoch tracker finalized with no true activity proofs. no rewards to distribute",
            );
            return (Self::new(), vec![]);
        };

        // Calculate reward for each provider
        let mut rewards = HashMap::new();
        for (provider_id, (zk_id, _)) in self
            .submitted_proofs
            .iter()
            .filter(|(_, (_, true_proof_distance))| true_proof_distance.is_some())
        {
            let reward = if premium_providers.contains(provider_id) {
                base_reward * 2
            } else {
                base_reward
            };
            let keys = *target_epoch_state
                .reward_keys
                .get(provider_id)
                .expect("a provider with a proof is a provider of the target epoch");
            rewards.insert(*zk_id, (reward, keys));
        }

        debug!(
            target: LOG_TARGET,
            target_epoch = %target_epoch_state.epoch(),
            submitted_proofs = self.submitted_proofs.size(),
            true_proofs = self.true_proofs,
            premium_providers = premium_providers.size(),
            epoch_income = target_epoch_state.epoch_income(),
            base_reward,
            reward_receivers = rewards.len(),
            "target epoch tracker finalized with activity proofs",
        );

        (
            Self::new(),
            distribute_rewards(
                rewards,
                target_epoch_state.epoch(),
                ServiceType::BlendNetwork,
            ),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Network {
    /// Number of core nodes in the activity epoch
    pub size: u64,
    /// Number of true activity proofs submitted: those within the activity
    /// threshold, which share the reward
    pub proofs: u64,
}

/// A provider's estimated Blend reward for the activity epoch, based on the
/// proofs submitted so far
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RewardEstimate {
    /// The epoch the reward is for, when the blending was done
    pub activity_epoch: Epoch,
    /// The activity epoch's network
    pub network: Network,
    /// Blend income to be split
    pub pool: Value,
    /// Whether the provider was in the activity epoch, and so can earn from it
    pub in_activity_epoch: bool,
    /// Whether the ledger holds the provider's activity proof, true or not.
    /// Only a true one earns a reward
    pub did_submit_proof: bool,
    /// Whether the provider earns the double reward
    pub is_premium: bool,
    /// What the provider would be paid
    pub estimated_reward: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MinHammingDistance {
    min_distance: HammingDistance,
    providers: HashTrieSetSync<ProviderId>,
}

impl MinHammingDistance {
    fn new() -> Self {
        Self {
            min_distance: HammingDistance::MAX,
            providers: HashTrieSetSync::new_sync(),
        }
    }

    /// Creates a new [`MinHammingDistance`] updated with the given distance and
    /// provider.
    fn with_update(&self, distance: HammingDistance, provider: ProviderId) -> Self {
        match distance.cmp(&self.min_distance) {
            Ordering::Less => Self {
                min_distance: distance,
                providers: once(provider).collect(),
            },
            Ordering::Equal => Self {
                min_distance: distance,
                providers: self.providers.insert(provider),
            },
            Ordering::Greater => self.clone(),
        }
    }
}
