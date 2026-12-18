mod current_epoch;
mod target_epoch;

use std::{fmt::Debug, num::NonZeroU64, ops::RangeInclusive};

use lb_blend_message::{
    encap::ProofsVerifier as ProofsVerifierTrait, reward::BlendingTokenEvaluation,
};
use lb_blend_proofs::quota::{
    Quota,
    inputs::prove::public::{LeaderInputs, PowInputs},
};
use lb_core::{
    blend::core_quota,
    mantle::{Value, notes::Note},
    sdp::{ActivityMetadata, ProviderId, ServiceParameters},
};
use lb_cryptarchia_engine::Slot;
use lb_log_targets::ledger;
use lb_utils::math::PositiveRatio;
pub use target_epoch::{Network, RewardEstimate};
use tracing::debug;

use crate::{
    EpochState,
    mantle::sdp::rewards::{
        Error,
        blend::{
            current_epoch::{CurrentEpochState, CurrentEpochTracker, CurrentEpochTrackerOutput},
            target_epoch::{TargetEpochState, TargetEpochTracker},
        },
    },
};

const LOG_TARGET: &str = ledger::mantle::sdp::rewards::BLEND;

/// Tracks Blend rewards based on activity proofs submitted by providers.
/// Activity proofs for the epoch `E-1` must be submitted during epoch `E`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Rewards<ProofsVerifier> {
    /// State before the first target epoch is finalized, or if the target
    /// epoch has less than the minimum required number of declarations.
    /// No activity messages are accepted in this state.
    WithoutTargetEpoch {
        current_epoch_state: CurrentEpochState,
        current_epoch_tracker: CurrentEpochTracker,
    },
    /// State after a new target epoch `E-1` is finalized.
    /// This tracks activity proofs for the target epoch `E-1` submitted
    /// during the current epoch `E`.
    WithTargetEpoch {
        target_epoch_state: TargetEpochState<ProofsVerifier>,
        target_epoch_tracker: Box<TargetEpochTracker>,
        current_epoch_state: CurrentEpochState,
        current_epoch_tracker: CurrentEpochTracker,
    },
}

impl<ProofsVerifier> super::Rewards for Rewards<ProofsVerifier>
where
    ProofsVerifier: ProofsVerifierTrait + Clone + Debug + PartialEq + Send + Sync,
{
    type Params = RewardsParameters;

    fn update_active(
        &self,
        provider_id: ProviderId,
        metadata: &ActivityMetadata,
    ) -> Result<Self, Error> {
        match self {
            Self::WithoutTargetEpoch { .. } => {
                // Reject all activity messages.
                debug!(
                    target: LOG_TARGET,
                    ?provider_id,
                    "rejecting activity proof because target epoch is not set",
                );
                Err(Error::TargetEpochNotSet)
            }
            Self::WithTargetEpoch {
                target_epoch_state,
                target_epoch_tracker,
                current_epoch_state,
                current_epoch_tracker,
            } => {
                debug!(
                    target: LOG_TARGET,
                    ?provider_id,
                    target_epoch = %target_epoch_state.epoch(),
                    current_epoch = %current_epoch_state.epoch(),
                    "verifying activity proof",
                );

                let ActivityMetadata::Blend(proof) = metadata;

                let (zk_id, true_proof_distance) =
                    target_epoch_state.verify_proof(&provider_id, proof, current_epoch_state)?;

                let target_epoch_tracker = target_epoch_tracker.insert(
                    provider_id,
                    target_epoch_state.epoch(),
                    zk_id,
                    true_proof_distance,
                )?;

                Ok(Self::WithTargetEpoch {
                    target_epoch_state: target_epoch_state.clone(),
                    target_epoch_tracker: Box::new(target_epoch_tracker),
                    current_epoch_state: current_epoch_state.clone(),
                    current_epoch_tracker: current_epoch_tracker.clone(),
                })
            }
        }
    }

    fn update_epoch(
        &self,
        last_epoch_state: &EpochState,
        next_epoch_state: &EpochState,
        next_epoch_slots: &RangeInclusive<Slot>,
        _config: &ServiceParameters,
        last_params: &Self::Params,
        params: &Self::Params,
    ) -> (Self, Vec<Note>) {
        match self {
            Self::WithoutTargetEpoch {
                current_epoch_state,
                current_epoch_tracker,
            } => (
                Self::from_current_epoch_tracker_output(
                    current_epoch_tracker.finalize(
                        current_epoch_state,
                        last_epoch_state,
                        next_epoch_state,
                        next_epoch_slots,
                        last_params,
                        params,
                    ),
                    TargetEpochTracker::new(),
                ),
                Vec::new(),
            ),
            Self::WithTargetEpoch {
                target_epoch_state,
                target_epoch_tracker,
                current_epoch_state,
                current_epoch_tracker,
            } => {
                let (target_epoch_tracker, rewards) =
                    target_epoch_tracker.finalize(target_epoch_state);

                let new_state = Self::from_current_epoch_tracker_output(
                    current_epoch_tracker.finalize(
                        current_epoch_state,
                        last_epoch_state,
                        next_epoch_state,
                        next_epoch_slots,
                        last_params,
                        params,
                    ),
                    target_epoch_tracker,
                );

                (new_state, rewards)
            }
        }
    }

    fn add_income(&self, income: Value) -> Self {
        match self {
            Self::WithoutTargetEpoch {
                current_epoch_state,
                current_epoch_tracker,
            } => Self::WithoutTargetEpoch {
                current_epoch_state: current_epoch_state.clone(),
                current_epoch_tracker: current_epoch_tracker.add_block_rewards(income),
            },
            Self::WithTargetEpoch {
                target_epoch_state,
                target_epoch_tracker,
                current_epoch_state,
                current_epoch_tracker,
            } => Self::WithTargetEpoch {
                target_epoch_state: target_epoch_state.clone(),
                target_epoch_tracker: target_epoch_tracker.clone(),
                current_epoch_state: current_epoch_state.clone(),
                current_epoch_tracker: current_epoch_tracker.add_block_rewards(income),
            },
        }
    }

    fn pending_income(&self) -> Value {
        match self {
            Self::WithoutTargetEpoch {
                current_epoch_tracker,
                ..
            }
            | Self::WithTargetEpoch {
                current_epoch_tracker,
                ..
            } => current_epoch_tracker.epoch_income(),
        }
    }
}

impl<ProofsVerifier> Rewards<ProofsVerifier> {
    /// The reward estimate for `provider_id` in the epoch being paid out, or
    /// `None` while no epoch is being paid out, such as when the target epoch
    /// had fewer providers than the minimum network size.
    #[must_use]
    pub fn estimate(&self, provider_id: &ProviderId) -> Option<RewardEstimate> {
        match self {
            Self::WithoutTargetEpoch { .. } => None,
            Self::WithTargetEpoch {
                target_epoch_state,
                target_epoch_tracker,
                ..
            } => Some(target_epoch_tracker.estimate(target_epoch_state, provider_id)),
        }
    }

    /// Create a new uninitialized [`Rewards`] that doesn't accept activity
    /// messages until the first epoch update.
    #[must_use]
    pub fn new(
        settings: &RewardsParameters,
        epoch_state: &EpochState,
        epoch_slots: &RangeInclusive<Slot>,
    ) -> Self {
        let current_epoch_state = CurrentEpochState::new(epoch_state, epoch_slots, settings);
        let current_epoch_tracker = CurrentEpochTracker::new();
        Self::WithoutTargetEpoch {
            current_epoch_state,
            current_epoch_tracker,
        }
    }

    fn from_current_epoch_tracker_output(
        current_epoch_output: CurrentEpochTrackerOutput<ProofsVerifier>,
        target_epoch_tracker: TargetEpochTracker,
    ) -> Self {
        match current_epoch_output {
            CurrentEpochTrackerOutput::WithTargetEpoch {
                target_epoch_state,
                current_epoch_state,
                current_epoch_tracker,
            } => Self::WithTargetEpoch {
                target_epoch_state,
                target_epoch_tracker: Box::new(target_epoch_tracker),
                current_epoch_state,
                current_epoch_tracker,
            },
            CurrentEpochTrackerOutput::WithoutTargetEpoch {
                current_epoch_state,
                current_epoch_tracker,
            } => Self::WithoutTargetEpoch {
                current_epoch_state,
                current_epoch_tracker,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RewardsParameters {
    pub rounds_per_epoch: NonZeroU64,
    pub message_frequency_per_round: PositiveRatio,
    pub cover_replication_factor: u64,
    pub num_blend_layers: NonZeroU64,
    pub data_replication_factor: u64,
    pub minimum_network_size: NonZeroU64,
    pub activity_threshold_sensitivity: u64,
}

impl RewardsParameters {
    fn core_quota_and_token_evaluation(
        &self,
        num_core_nodes: u64,
    ) -> Result<(Quota, BlendingTokenEvaluation), lb_blend_message::reward::Error> {
        let core_quota = core_quota(
            self.rounds_per_epoch,
            self.message_frequency_per_round,
            self.num_blend_layers,
            self.cover_replication_factor,
            num_core_nodes as usize,
        )
        .expect("The deployment checks that the Core Quota fits the `PoQ` circuit.");
        Ok((
            core_quota,
            BlendingTokenEvaluation::new(
                core_quota,
                num_core_nodes,
                self.activity_threshold_sensitivity,
            )?,
        ))
    }

    fn encapsulations_per_message(&self) -> Quota {
        let num_blend_layers = self.num_blend_layers.get();
        Quota::try_new(num_blend_layers + (num_blend_layers * self.data_replication_factor))
            .expect("Quota must fit within the width the `PoQ` circuit allows.")
    }

    fn leader_inputs(
        &self,
        epoch_state: &EpochState,
        epoch_slots: &RangeInclusive<Slot>,
    ) -> LeaderInputs {
        LeaderInputs {
            pol_eligible_aged: epoch_state.eligible_root(),
            pol_epoch_nonce: epoch_state.nonce,
            message_quota: self.encapsulations_per_message(),
            lottery_0: epoch_state.lottery_0,
            lottery_1: epoch_state.lottery_1,
            pol_window_first_slot: epoch_slots.start().into_inner(),
            pol_window_last_slot: epoch_slots.end().into_inner(),
        }
    }

    /// The epoch's proof of work public inputs: the threshold the chain fixed
    /// for this epoch, and `Q_W = ß_max`, so one solution buys one message.
    ///
    /// `Q_W` is `ß_max` alone, unlike the leadership quota, which the spec
    /// defines as `ß_D + ß_D · R_D`. Every `PoQ` carries the `PoW` inputs as
    /// public inputs whichever branch it proves, so a verifier that computed
    /// this differently from the provers would reject every proof — including
    /// core-branch activity proofs — wherever the replication factor is
    /// non-zero.
    fn pow_inputs(&self, epoch_state: &EpochState) -> PowInputs {
        let pow_quota = Quota::try_new(self.num_blend_layers.get())
            .expect("PoW Quota must fit within the width the `PoQ` circuit allows.");
        PowInputs {
            pow_blend_difficulty: epoch_state.blend_pow_difficulty,
            pow_quota,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, convert::Infallible, num::NonZeroU32};

    use lb_blend_message::{
        crypto::proofs::PoQVerificationInputsMinusSigningKey,
        reward::{BlendingToken, HammingDistance},
    };
    use lb_blend_proofs::{
        quota::{ProofOfQuota, VerifiedProofOfQuota},
        selection::{ProofOfSelection, VerifiedProofOfSelection, inputs::VerifyInputs},
    };
    use lb_core::{
        crypto::ZkHash,
        sdp::{ServiceType, blend},
    };
    use lb_groth16::{AdditiveGroup as _, Field as _, Fr};
    use lb_key_management_system_keys::keys::{Ed25519Key, Ed25519PublicKey};

    use super::*;
    use crate::mantle::sdp::{
        rewards::{
            Rewards as _,
            test_utils::{
                create_epoch_state, create_provider_id, create_service_parameters,
                new_epoch_state_with_same_snapshot,
            },
        },
        test_utils::epoch_slots,
    };

    fn create_blend_rewards_params(
        rounds_per_epoch: u64,
        minimum_network_size: u64,
    ) -> RewardsParameters {
        RewardsParameters {
            rounds_per_epoch: rounds_per_epoch.try_into().unwrap(),
            message_frequency_per_round: PositiveRatio::new(1, NonZeroU32::MIN).unwrap(),
            cover_replication_factor: 0,
            num_blend_layers: NonZeroU64::new(3).unwrap(),
            minimum_network_size: minimum_network_size.try_into().unwrap(),
            data_replication_factor: 0,
            activity_threshold_sensitivity: 1,
        }
    }

    fn new_proof_of_quota_unchecked(byte: u8) -> ProofOfQuota {
        VerifiedProofOfQuota::from_bytes_unchecked([byte; _]).into()
    }

    fn new_signing_key(byte: u8) -> Ed25519PublicKey {
        Ed25519Key::from_bytes(&[byte; _]).public_key()
    }

    fn new_proof_of_selection_unchecked(byte: u8) -> ProofOfSelection {
        VerifiedProofOfSelection::from_bytes_unchecked([byte; _]).into()
    }

    fn new_activity_proof(epoch: u32, byte: u8) -> ActivityMetadata {
        ActivityMetadata::Blend(Box::new(blend::ActivityProof {
            epoch: epoch.into(),
            proof_of_quota: new_proof_of_quota_unchecked(byte),
            signing_key: new_signing_key(byte),
            proof_of_selection: new_proof_of_selection_unchecked(byte),
        }))
    }

    /// No reward should be calculated after epoch 0, since it is the first
    /// epoch. The reward for epoch 0 is calculated at epoch transition 1->2.
    #[test]
    fn test_blend_no_reward_calculated_after_epoch0() {
        // Create epoch0 with providers
        let params = create_blend_rewards_params(86_400, 1);
        let epoch0 = create_epoch_state(
            &[create_provider_id(1), create_provider_id(2)],
            ServiceType::BlendNetwork,
            0.into(),
            Fr::ZERO,
        );

        // Create a reward tracker based on epoch0
        let rewards_tracker = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        );
        assert!(matches!(
            rewards_tracker,
            Rewards::WithoutTargetEpoch { .. } // No target epoch yet since epoch 0 is the 1st
        ));

        // Update epoch from 0 to 1
        let epoch1 = new_epoch_state_with_same_snapshot(1, 1, &epoch0);
        let (rewards_tracker, rewards) = rewards_tracker.update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &create_service_parameters(),
            &params,
            &params,
        );
        assert!(matches!(rewards_tracker, Rewards::WithTargetEpoch { .. }));

        // No rewards should be returned yet because epoch0 just ended,
        // and the reward calculation for the epoch0 just began.
        assert_eq!(rewards.len(), 0);
    }

    /// No reward should be returned if no activity proofs for epoch 0
    /// have been submitted during epoch 1.
    #[test]
    fn test_rewards_with_no_activity_proofs() {
        // Create a reward tracker, and update epoch from 0 to 1.
        let config = create_service_parameters();
        let params = create_blend_rewards_params(86_400, 1);
        let epoch0 = create_epoch_state(
            &[create_provider_id(1), create_provider_id(2)],
            ServiceType::BlendNetwork,
            0.into(),
            Fr::ZERO,
        );
        let epoch1 = new_epoch_state_with_same_snapshot(1, 1, &epoch0);
        let (rewards_tracker, _) = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        )
        .update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &params,
            &params,
        );

        // Update epoch from 1 to 2 without any activity proofs submitted.
        let epoch2 = new_epoch_state_with_same_snapshot(2, 2, &epoch1);
        let (_, rewards) = rewards_tracker.update_epoch(
            &epoch1,
            &epoch2,
            &epoch_slots(epoch2.epoch()),
            &config,
            &params,
            &params,
        );
        assert_eq!(rewards.len(), 0);
    }

    #[test]
    fn estimate_is_none_while_no_epoch_is_being_paid_out() {
        let params = create_blend_rewards_params(86_400, 1);
        let epoch0 = create_epoch_state(
            &[create_provider_id(1), create_provider_id(2)],
            ServiceType::BlendNetwork,
            0.into(),
            Fr::ZERO,
        );
        let rewards_tracker = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        );

        assert_eq!(rewards_tracker.estimate(&create_provider_id(1)), None);
    }

    #[test]
    fn estimate_for_a_provider_outside_the_target_epoch_is_zero() {
        let config = create_service_parameters();
        let params = create_blend_rewards_params(86_400, 1);
        let epoch0 = create_epoch_state(
            &[create_provider_id(1), create_provider_id(2)],
            ServiceType::BlendNetwork,
            0.into(),
            Fr::ZERO,
        );
        let epoch1 = new_epoch_state_with_same_snapshot(1, 1, &epoch0);
        let (rewards_tracker, _) = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        )
        .add_income(1000)
        .update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &params,
            &params,
        );

        let estimate = rewards_tracker
            .estimate(&create_provider_id(3))
            .expect("an epoch is being paid out");
        assert!(!estimate.did_submit_proof);
        assert_eq!(estimate.estimated_reward, 0);
    }

    // Rewards should be calculated correctly at epoch transition 1->2
    // based on the activity proofs for epoch 0 during epoch 1.
    // Providers who submitted a valid activity message must receive rewards,
    // and providers who didn't submit any message should receive no rewards.
    #[test]
    fn test_rewards_calculation() {
        let provider1 = create_provider_id(1);
        let provider2 = create_provider_id(2);
        let provider3 = create_provider_id(3);
        let provider4 = create_provider_id(4);

        // Create a reward tracker, accumulate epoch income during epoch 0,
        // and update epoch from 0 to 1.
        let config = create_service_parameters();
        let params = create_blend_rewards_params(86_400, 1);
        let epoch0 = create_epoch_state(
            &[provider1, provider2, provider3, provider4],
            ServiceType::BlendNetwork,
            0.into(),
            Fr::ZERO,
        );
        let epoch1 = new_epoch_state_with_same_snapshot(1, 1, &epoch0);
        let (rewards_tracker, _) = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        )
        .add_income(1000)
        .update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &params,
            &params,
        );

        // provider1 submits an activity proof
        let rewards_tracker = rewards_tracker
            .update_active(provider1, &new_activity_proof(0, 1))
            .unwrap();

        // provider2 submits an activity proof, which has the minimum
        // Hamming distance among all proofs.
        let rewards_tracker = rewards_tracker
            .update_active(provider2, &new_activity_proof(0, 5))
            .unwrap();

        // provider3 submits an activity proof, the same one as provider1's.
        let rewards_tracker = rewards_tracker
            .update_active(provider3, &new_activity_proof(0, 1))
            .unwrap();

        // provider4 doesn't submit an activity proof.

        let estimates: HashMap<ProviderId, RewardEstimate> =
            [provider1, provider2, provider3, provider4]
                .into_iter()
                .map(|provider_id| {
                    let estimate = rewards_tracker
                        .estimate(&provider_id)
                        .expect("an epoch is being paid out");
                    (provider_id, estimate)
                })
                .collect();

        // Update epoch from 1 to 2.
        let epoch2 = new_epoch_state_with_same_snapshot(2, 2, &epoch1);
        let (_, reward_utxos) = rewards_tracker.update_epoch(
            &epoch1,
            &epoch2,
            &epoch_slots(epoch2.epoch()),
            &config,
            &params,
            &params,
        );

        assert_eq!(reward_utxos.len(), 3); // except provider4

        let Rewards::WithTargetEpoch {
            target_epoch_state, ..
        } = rewards_tracker
        else {
            panic!("rewards_tracker should be in Initialized state");
        };
        let zk_id_to_provider_id = target_epoch_state
            .providers()
            .map(|(provider_id, (zk_id, _))| (*zk_id, *provider_id))
            .collect::<HashMap<_, _>>();
        let rewards: HashMap<ProviderId, u64> = reward_utxos
            .iter()
            .map(|note| {
                let provider_id = zk_id_to_provider_id
                    .get(&note.public_key)
                    .expect("provider should exist");
                (*provider_id, note.value)
            })
            .collect();

        // Provider2 gets double rewards compared to provider1 and provider3.
        assert_eq!(
            *rewards.get(&provider2).unwrap(),
            rewards.get(&provider1).unwrap() * 2
        );
        assert_eq!(
            *rewards.get(&provider2).unwrap(),
            rewards.get(&provider3).unwrap() * 2
        );
        // Provider4 should get no rewards.
        assert_eq!(rewards.get(&provider4), None);

        for (provider_id, estimate) in &estimates {
            assert_eq!(estimate.activity_epoch, 0);
            assert_eq!(estimate.did_submit_proof, *provider_id != provider4);
            assert_eq!(estimate.is_premium, *provider_id == provider2);
            assert_eq!(
                estimate.estimated_reward,
                rewards.get(provider_id).copied().unwrap_or(0)
            );

            let network = &estimate.network;
            assert_eq!(network.size, 4);
            assert_eq!(network.proofs, 3);
        }
    }

    // Any activity message with a duplicate epoch number must be rejected.
    #[test]
    fn test_blend_duplicate_active_messages() {
        let provider1 = create_provider_id(1);

        // Create a reward tracker, and update epoch from 0 to 1.
        let config = create_service_parameters();
        let params = create_blend_rewards_params(86_400, 1);
        let epoch0 =
            create_epoch_state(&[provider1], ServiceType::BlendNetwork, 0.into(), Fr::ZERO);
        let epoch1 = new_epoch_state_with_same_snapshot(1, 1, &epoch0);
        let (rewards_tracker, _) = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        )
        .update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &params,
            &params,
        );

        // provider1 submits an activity proof.
        let rewards_tracker = rewards_tracker
            .update_active(
                provider1,
                &ActivityMetadata::Blend(Box::new(blend::ActivityProof {
                    epoch: 0.into(),
                    proof_of_quota: new_proof_of_quota_unchecked(1),
                    signing_key: new_signing_key(1),
                    proof_of_selection: new_proof_of_selection_unchecked(1),
                })),
            )
            .unwrap();

        // provider1 submits another activity proof in the same epoch,
        // which should error.
        let err = rewards_tracker
            .update_active(
                provider1,
                &ActivityMetadata::Blend(Box::new(blend::ActivityProof {
                    epoch: 0.into(),
                    proof_of_quota: new_proof_of_quota_unchecked(2),
                    signing_key: new_signing_key(1),
                    proof_of_selection: new_proof_of_selection_unchecked(2),
                })),
            )
            .unwrap_err();
        assert_eq!(
            err,
            Error::DuplicateActiveMessage {
                epoch: 0.into(),
                provider_id: Box::new(provider1)
            }
        );
    }

    /// Any activity message with an epoch number different from the target
    /// epoch must be rejected.
    #[test]
    fn test_blend_invalid_epoch() {
        let provider1 = create_provider_id(1);

        // Create a reward tracker, and update epoch from 0 to 1.
        let config = create_service_parameters();
        let params = create_blend_rewards_params(86_400, 1);
        let epoch0 =
            create_epoch_state(&[provider1], ServiceType::BlendNetwork, 0.into(), Fr::ZERO);
        let epoch1 = new_epoch_state_with_same_snapshot(1, 1, &epoch0);
        let (rewards_tracker, _) = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        )
        .update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &params,
            &params,
        );

        // provider1 submits an activity proof with invalid epoch.
        let err = rewards_tracker
            .update_active(
                provider1,
                &ActivityMetadata::Blend(Box::new(blend::ActivityProof {
                    epoch: 99.into(),
                    proof_of_quota: new_proof_of_quota_unchecked(1),
                    signing_key: new_signing_key(1),
                    proof_of_selection: new_proof_of_selection_unchecked(1),
                })),
            )
            .unwrap_err();
        assert_eq!(
            err,
            Error::InvalidEpoch {
                expected: 0.into(),
                got: 99.into()
            }
        );

        // No reward should be calculated after epoch 1.
        let epoch2 = new_epoch_state_with_same_snapshot(2, 2, &epoch1);
        let (_, rewards) = rewards_tracker.update_epoch(
            &epoch1,
            &epoch2,
            &epoch_slots(epoch2.epoch()),
            &config,
            &params,
            &params,
        );
        assert_eq!(rewards.len(), 0);
    }

    /// An activity message from a provider that is not in the target epoch's
    /// snapshot must be rejected.
    #[test]
    fn test_blend_active_message_from_unknown_provider() {
        let provider1 = create_provider_id(1);
        let unknown = create_provider_id(2);

        let config = create_service_parameters();
        let params = create_blend_rewards_params(86_400, 1);
        // Only provider1 is in the snapshot.
        let epoch0 =
            create_epoch_state(&[provider1], ServiceType::BlendNetwork, 0.into(), Fr::ZERO);
        let epoch1 = new_epoch_state_with_same_snapshot(1, 1, &epoch0);
        let (rewards_tracker, _) = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        )
        .update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &params,
            &params,
        );

        // `unknown` was never declared, so target_epoch_state.providers
        // does not contain it.
        let err = rewards_tracker
            .update_active(
                unknown,
                &ActivityMetadata::Blend(Box::new(blend::ActivityProof {
                    epoch: 0.into(),
                    proof_of_quota: new_proof_of_quota_unchecked(1),
                    signing_key: new_signing_key(1),
                    proof_of_selection: new_proof_of_selection_unchecked(1),
                })),
            )
            .unwrap_err();
        assert!(matches!(err, Error::UnknownProvider(_)));
    }

    // If the SDP snapshot of the target epoch has fewer providers than the
    // minimum network size, all activity messages for the epoch must be
    // rejected, and no rewards should be calculated at the next epoch
    // transition.
    #[test]
    fn test_blend_network_too_small() {
        let provider1 = create_provider_id(1);

        // Create a reward tracker, and update epoch from 0 to 1.
        let config = create_service_parameters();
        // Set minimum network size to 2
        let params = create_blend_rewards_params(86_400, 2);
        let epoch0 =
            create_epoch_state(&[provider1], ServiceType::BlendNetwork, 0.into(), Fr::ZERO);
        let epoch1 = new_epoch_state_with_same_snapshot(1, 1, &epoch0);
        let (rewards_tracker, _) = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        )
        .update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &params,
            &params,
        );
        assert!(matches!(
            rewards_tracker,
            Rewards::WithoutTargetEpoch { .. }
        ));

        // provider1 submits an activity proof, but it should be rejected
        // since the network is too small.
        let err = rewards_tracker
            .update_active(
                provider1,
                &ActivityMetadata::Blend(Box::new(blend::ActivityProof {
                    epoch: 0.into(),
                    proof_of_quota: new_proof_of_quota_unchecked(1),
                    signing_key: new_signing_key(1),
                    proof_of_selection: new_proof_of_selection_unchecked(1),
                })),
            )
            .unwrap_err();
        assert_eq!(err, Error::TargetEpochNotSet);

        // No reward should be calculated after epoch 1.
        let epoch2 = new_epoch_state_with_same_snapshot(2, 2, &epoch1);
        let (_, rewards) = rewards_tracker.update_epoch(
            &epoch1,
            &epoch2,
            &epoch_slots(epoch2.epoch()),
            &config,
            &params,
            &params,
        );
        assert_eq!(rewards.len(), 0);
    }

    /// When the network shrinks below `minimum_network_size` between epochs
    /// E->E+1, the rewards state transitions from `WithTargetEpoch` to
    /// `WithoutTargetEpoch`.
    /// Rewards for epoch E-1 (proven during epoch E) are still
    /// distributed, but no note pays the income accumulated during epoch E
    /// because no eligible validator set can be formed for it: it stays in
    /// `blend_rewards_closed` until the next epoch returns it to
    /// `rewards_reserve`.
    #[test]
    fn test_blend_network_shrinking() {
        let provider1 = create_provider_id(1);
        let provider2 = create_provider_id(2);

        let config = create_service_parameters();
        // minimum_network_size = 2
        let params = create_blend_rewards_params(86_400, 2);

        // Epoch 0: 2 providers — meets minimum.
        let epoch0 = create_epoch_state(
            &[provider1, provider2],
            ServiceType::BlendNetwork,
            0.into(),
            Fr::ZERO,
        );

        // Accumulate income during epoch 0 (funds future target epoch 0).
        let epoch0_income: Value = 1000;
        let rewards_tracker = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        )
        .add_income(epoch0_income);

        // Transition 0 → 1 with shrunk snapshot:
        // - WithoutTargetEpoch → WithTargetEpoch (for epoch 0)
        let epoch1 = create_epoch_state(
            &[provider1], // less than minimum network size 2
            ServiceType::BlendNetwork,
            1.into(),
            Fr::ONE,
        );
        let (rewards_tracker, rewards) = rewards_tracker.update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &params,
            &params,
        );
        assert!(
            rewards.is_empty(),
            "first transition should not produce rewards yet"
        );
        assert!(matches!(rewards_tracker, Rewards::WithTargetEpoch { .. }));

        // During epoch 1: provider1 submits a proof for target epoch 0,
        // and additional income accumulates (for future target epoch 1,
        // which no note will pay because of minimum network size).
        let rewards_tracker = rewards_tracker
            .update_active(
                provider1,
                &ActivityMetadata::Blend(Box::new(blend::ActivityProof {
                    epoch: 0.into(),
                    proof_of_quota: new_proof_of_quota_unchecked(1),
                    signing_key: new_signing_key(1),
                    proof_of_selection: new_proof_of_selection_unchecked(1),
                })),
            )
            .unwrap();
        let epoch1_income: Value = 500;
        let rewards_tracker = rewards_tracker.add_income(epoch1_income);
        assert_eq!(rewards_tracker.pending_income(), epoch1_income);

        // Transition 1 → 2: WithTargetEpoch → WithoutTargetEpoch
        // because epoch 1 snapshot has only 1 provider.
        let epoch2 = new_epoch_state_with_same_snapshot(2, 2, &epoch1);
        let (rewards_tracker, rewards) = rewards_tracker.update_epoch(
            &epoch1,
            &epoch2,
            &epoch_slots(epoch2.epoch()),
            &config,
            &params,
            &params,
        );
        assert!(matches!(
            rewards_tracker,
            Rewards::WithoutTargetEpoch { .. }
        ));
        assert_eq!(rewards_tracker.pending_income(), 0);

        // Rewards for epoch0 activities must be distributed.
        assert_eq!(rewards.len(), 1); // only for provider 1
        let total_paid: Value = rewards.iter().map(|note| note.value).sum();
        assert_eq!(total_paid, epoch0_income);
    }

    /// When the network grows from below minimum size to meeting minimum size
    /// between epochs E->E+1, the reward tracker should start accepting
    /// activity messages for epoch E during epoch E+1, and calculate
    /// rewards at the next epoch transition.
    #[test]
    fn test_blend_network_growing() {
        let provider1 = create_provider_id(1);
        let provider2 = create_provider_id(2);

        let config = create_service_parameters();
        // minimum_network_size = 2
        let params = create_blend_rewards_params(86_400, 2);

        // Epoch 0: 1 provider — less than minimum.
        let epoch0 =
            create_epoch_state(&[provider1], ServiceType::BlendNetwork, 0.into(), Fr::ZERO);

        // Create rewards tracker
        let rewards_tracker = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        );

        // Transition 0 → 1 with grown snapshot:
        // - WithoutTargetEpoch → WithoutTargetEpoch (for epoch 0)
        let epoch1 = create_epoch_state(
            &[provider1, provider2], // meets minimum
            ServiceType::BlendNetwork,
            1.into(),
            Fr::ONE,
        );
        let (rewards_tracker, rewards) = rewards_tracker.update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &params,
            &params,
        );
        assert!(
            rewards.is_empty(),
            "first transition should not produce rewards yet"
        );
        assert!(matches!(
            rewards_tracker,
            Rewards::WithoutTargetEpoch { .. }
        ));

        // Accumulate income during epoch 1 (funds future target epoch 1).
        let epoch1_income: Value = 1000;
        let rewards_tracker = rewards_tracker.add_income(epoch1_income);

        // Transition 1 -> 2:
        // - WithoutTargetEpoch -> WithTargetEpoch (for epoch 1)
        let epoch2 = new_epoch_state_with_same_snapshot(2, 2, &epoch1);
        let (rewards_tracker, rewards) = rewards_tracker.update_epoch(
            &epoch1,
            &epoch2,
            &epoch_slots(epoch2.epoch()),
            &config,
            &params,
            &params,
        );
        assert!(matches!(rewards_tracker, Rewards::WithTargetEpoch { .. }));
        assert!(
            rewards.is_empty(),
            "epoch0 snapshot was smaller than minimum network size"
        );

        // Provider1 submits an activity message for epoch1 during epoch2.
        let rewards_tracker = rewards_tracker
            .update_active(
                provider1,
                &ActivityMetadata::Blend(Box::new(blend::ActivityProof {
                    epoch: 1.into(),
                    proof_of_quota: new_proof_of_quota_unchecked(1),
                    signing_key: new_signing_key(1),
                    proof_of_selection: new_proof_of_selection_unchecked(1),
                })),
            )
            .unwrap();

        // Transition 2 -> 3, and reward for provider1 is distributed
        let epoch3 = new_epoch_state_with_same_snapshot(3, 3, &epoch2);
        let (_, rewards) = rewards_tracker.update_epoch(
            &epoch2,
            &epoch3,
            &epoch_slots(epoch3.epoch()),
            &config,
            &params,
            &params,
        );
        assert_eq!(rewards.len(), 1); // only for provider 1
        let total_paid: Value = rewards.iter().map(|note| note.value).sum();
        assert_eq!(total_paid, epoch1_income);
    }

    /// `update_epoch` must panic if `last` and `next` are the same epoch.
    /// It should be called only when the epoch advances, as defined in the
    /// [`crate::mantle::sdp::rewards::Rewards`] trait.
    #[test]
    #[should_panic(expected = "must be greater than")]
    fn test_blend_update_epoch_panics_on_same_epoch() {
        let config = create_service_parameters();
        let params = create_blend_rewards_params(86_400, 1);
        let epoch0 = create_epoch_state(
            &[create_provider_id(1)],
            ServiceType::BlendNetwork,
            0.into(),
            Fr::ZERO,
        );
        drop(
            Rewards::<AlwaysSuccessProofsVerifier>::new(
                &params,
                &epoch0,
                &epoch_slots(epoch0.epoch()),
            )
            .update_epoch(
                &epoch0,
                &epoch0,
                &epoch_slots(epoch0.epoch()),
                &config,
                &params,
                &params,
            ),
        );
    }

    /// `update_epoch` must panic if `last` and `next` are the same epoch.
    /// It should be called only when the epoch advances, as defined in the
    /// [`crate::mantle::sdp::rewards::Rewards`] trait.
    #[test]
    #[should_panic(expected = "must be greater than")]
    fn test_blend_update_epoch_panics_on_decreasing_epoch() {
        let config = create_service_parameters();
        let params = create_blend_rewards_params(86_400, 1);
        let epoch0 = create_epoch_state(
            &[create_provider_id(1)],
            ServiceType::BlendNetwork,
            0.into(),
            Fr::ZERO,
        );
        let epoch1 = new_epoch_state_with_same_snapshot(1, 1, &epoch0);
        let (rewards_tracker, _) = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        )
        .update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &params,
            &params,
        );
        // Now try to "go back" from epoch 1 to epoch 0.
        drop(rewards_tracker.update_epoch(
            &epoch1,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
            &config,
            &params,
            &params,
        ));
    }

    /// On a multi-epoch jump, `update_epoch` must transition to
    /// `WithoutTargetEpoch` (rejecting upcoming activity messages), because
    /// it is too late to accept activity messages for the last epoch and
    /// we cannot verify activity proofs for the skipped epochs.
    #[test]
    fn test_blend_multi_epoch_jump() {
        let provider1 = create_provider_id(1);
        let config = create_service_parameters();
        let params = create_blend_rewards_params(86_400, 1);

        // Accumulate income during epoch 0 (funds future target epoch 0),
        // and update epoch from 0 to 1.
        let epoch0_income: Value = 1000;
        let epoch0 =
            create_epoch_state(&[provider1], ServiceType::BlendNetwork, 0.into(), Fr::ZERO);
        let epoch1 = new_epoch_state_with_same_snapshot(1, 1, &epoch0);
        let (rewards_tracker, _) = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        )
        .add_income(epoch0_income)
        .update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &params,
            &params,
        );

        // Submit activity message for epoch 0 during epoch 1.
        let rewards_tracker = rewards_tracker
            .update_active(
                provider1,
                &ActivityMetadata::Blend(Box::new(blend::ActivityProof {
                    epoch: 0.into(),
                    proof_of_quota: new_proof_of_quota_unchecked(1),
                    signing_key: new_signing_key(1),
                    proof_of_selection: new_proof_of_selection_unchecked(1),
                })),
            )
            .unwrap();

        // Jump from epoch 1 directly to epoch 3 (skipping epoch 2).
        let epoch3 = new_epoch_state_with_same_snapshot(3, 3, &epoch1);
        let (new_state, rewards) = rewards_tracker.update_epoch(
            &epoch1,
            &epoch3,
            &epoch_slots(epoch3.epoch()),
            &config,
            &params,
            &params,
        );

        // Rewards earned during epoch 1 must be distributed from epoch 0's
        // income pool.
        assert_eq!(rewards.len(), 1);
        let total_paid: Value = rewards.iter().map(|note| note.value).sum();
        assert_eq!(total_paid, epoch0_income);

        // No new target epoch is set up.
        assert!(matches!(new_state, Rewards::WithoutTargetEpoch { .. }));

        // Activity messages are rejected in WithoutTargetEpoch.
        let err = new_state
            .update_active(
                provider1,
                &ActivityMetadata::Blend(Box::new(blend::ActivityProof {
                    epoch: 1.into(),
                    proof_of_quota: new_proof_of_quota_unchecked(1),
                    signing_key: new_signing_key(1),
                    proof_of_selection: new_proof_of_selection_unchecked(1),
                })),
            )
            .unwrap_err();
        assert_eq!(err, Error::TargetEpochNotSet);
    }

    #[test]
    fn test_pending_income_holds_the_income_of_the_current_epoch() {
        let provider1 = create_provider_id(1);
        let config = create_service_parameters();
        let params = create_blend_rewards_params(86_400, 1);
        let epoch0 =
            create_epoch_state(&[provider1], ServiceType::BlendNetwork, 0.into(), Fr::ZERO);
        let rewards_tracker = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        )
        .add_income(1001);
        assert_eq!(rewards_tracker.pending_income(), 1001);

        let epoch1 = new_epoch_state_with_same_snapshot(1, 1, &epoch0);
        let (rewards_tracker, rewards) = rewards_tracker.update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &params,
            &params,
        );
        assert_eq!(rewards, []);
        assert_eq!(rewards_tracker.pending_income(), 0);
        let rewards_tracker = rewards_tracker
            .update_active(
                provider1,
                &ActivityMetadata::Blend(Box::new(blend::ActivityProof {
                    epoch: 0.into(),
                    proof_of_quota: new_proof_of_quota_unchecked(1),
                    signing_key: new_signing_key(1),
                    proof_of_selection: new_proof_of_selection_unchecked(1),
                })),
            )
            .unwrap()
            .add_income(7);
        assert_eq!(rewards_tracker.pending_income(), 7);

        let epoch2 = new_epoch_state_with_same_snapshot(2, 2, &epoch1);
        let (rewards_tracker, rewards) = rewards_tracker.update_epoch(
            &epoch1,
            &epoch2,
            &epoch_slots(epoch2.epoch()),
            &config,
            &params,
            &params,
        );
        // One provider, base and premium: floor(1001 / 2) * 2 = 1000; the
        // remainder 1 is not paid.
        assert_eq!(
            rewards.iter().map(|note| note.value).collect::<Vec<_>>(),
            vec![1000]
        );
        assert_eq!(rewards_tracker.pending_income(), 0);
    }

    /// An activity message with a Hamming distance larger than the activity
    /// threshold is accepted, but earns no reward and is not counted.
    #[test]
    fn test_blend_proof_distance_larger_than_activity_threshold() {
        let provider1 = create_provider_id(1);

        // Create a reward tracker, accumulate epoch income during epoch 0,
        // and update epoch from 0 to 1.
        let config = create_service_parameters();
        let params = create_blend_rewards_params(10, 1);
        let epoch0 = create_epoch_state(
            &[provider1],
            ServiceType::BlendNetwork,
            0.into(),
            ZkHash::from(9999),
        );
        let epoch1 = new_epoch_state_with_same_snapshot(1, 1, &epoch0);
        let (rewards_tracker, _) = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        )
        .add_income(1000)
        .update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &params,
            &params,
        );

        // provider1 submits an activity proof whose distance is larger than
        // the activity threshold.
        let (distance, threshold) = token_distance_and_threshold(&params, 1, 6, &epoch1);
        assert!(distance > threshold);
        let rewards_tracker = rewards_tracker
            .update_active(provider1, &new_activity_proof(0, 6))
            .expect("a proof beyond the activity threshold is accepted");

        let estimate = rewards_tracker
            .estimate(&provider1)
            .expect("an epoch is being paid out");
        assert!(estimate.did_submit_proof);
        assert!(!estimate.is_premium);
        assert_eq!(estimate.estimated_reward, 0);
        assert_eq!(estimate.network.proofs, 0);

        // A second message from provider1 is still a duplicate.
        let err = rewards_tracker
            .update_active(provider1, &new_activity_proof(0, 6))
            .unwrap_err();
        assert_eq!(
            err,
            Error::DuplicateActiveMessage {
                epoch: 0.into(),
                provider_id: Box::new(provider1)
            }
        );

        // No reward should be calculated after epoch 1.
        let epoch2 = new_epoch_state_with_same_snapshot(2, 2, &epoch1);
        let (_, rewards) = rewards_tracker.update_epoch(
            &epoch1,
            &epoch2,
            &epoch_slots(epoch2.epoch()),
            &config,
            &params,
            &params,
        );
        assert_eq!(rewards.len(), 0);
    }

    /// A proof beyond the activity threshold, beside a true one, is counted
    /// neither in the base reward nor in the premium set.
    #[test]
    fn false_proof_beside_a_true_one_is_not_counted() {
        let provider1 = create_provider_id(1);
        let provider2 = create_provider_id(2);
        let (true_byte, false_byte) = (TRUE_PROOF_BYTE, FALSE_PROOF_BYTE);

        let config = create_service_parameters();
        let params = create_blend_rewards_params(10, 1);
        let epoch0 = create_epoch_state(
            &[provider1, provider2],
            ServiceType::BlendNetwork,
            0.into(),
            Fr::ZERO,
        );
        let epoch1 = new_epoch_state_with_same_snapshot(1, 1, &epoch0);
        let (rewards_tracker, _) = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        )
        .add_income(1000)
        .update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &params,
            &params,
        );

        let (true_distance, threshold) =
            token_distance_and_threshold(&params, 2, true_byte, &epoch1);
        let (false_distance, _) = token_distance_and_threshold(&params, 2, false_byte, &epoch1);
        assert!(true_distance <= threshold);
        assert!(false_distance > threshold);

        // provider2 submits the false proof first, then provider1 the true one.
        let rewards_tracker = rewards_tracker
            .update_active(provider2, &new_activity_proof(0, false_byte))
            .unwrap()
            .update_active(provider1, &new_activity_proof(0, true_byte))
            .unwrap();

        let estimate1 = rewards_tracker.estimate(&provider1).unwrap();
        let estimate2 = rewards_tracker.estimate(&provider2).unwrap();
        // B = 1, P = 1: R = 1000 / 2.
        assert_eq!(estimate1.network.proofs, 1);
        assert!(estimate1.is_premium);
        assert_eq!(estimate1.estimated_reward, 1000);
        assert!(estimate2.did_submit_proof);
        assert!(!estimate2.is_premium);
        assert_eq!(estimate2.estimated_reward, 0);

        let epoch2 = new_epoch_state_with_same_snapshot(2, 2, &epoch1);
        let (_, reward_notes) = rewards_tracker.update_epoch(
            &epoch1,
            &epoch2,
            &epoch_slots(epoch2.epoch()),
            &config,
            &params,
            &params,
        );
        let Rewards::WithTargetEpoch {
            target_epoch_state, ..
        } = rewards_tracker
        else {
            panic!("an epoch is being paid out");
        };
        let zk_id1 = target_epoch_state
            .providers()
            .find_map(|(provider_id, (zk_id, _))| (*provider_id == provider1).then_some(*zk_id))
            .unwrap();
        assert_eq!(reward_notes.len(), 1);
        assert_eq!(reward_notes[0].public_key, zk_id1);
        assert_eq!(reward_notes[0].value, 1000);
    }

    /// The reward of an epoch is calculated under the parameters of the era
    /// of that epoch, not those of the era of the block that carries the
    /// active message or distributes the reward.
    #[test]
    fn reward_is_calculated_under_the_era_of_its_epoch() {
        let provider1 = create_provider_id(1);
        let config = create_service_parameters();
        // Under `epoch0_era` the proof is true; under `later_era` it is not.
        let epoch0_era = create_blend_rewards_params(86_400, 1);
        let later_era = create_blend_rewards_params(10, 1);

        let epoch0 =
            create_epoch_state(&[provider1], ServiceType::BlendNetwork, 0.into(), Fr::ZERO);
        let epoch1 = new_epoch_state_with_same_snapshot(1, 1, &epoch0);
        let (distance, epoch0_threshold) = token_distance_and_threshold(&epoch0_era, 1, 6, &epoch1);
        let (_, later_threshold) = token_distance_and_threshold(&later_era, 1, 6, &epoch1);
        assert!(distance <= epoch0_threshold);
        assert!(distance > later_threshold);

        let (rewards_tracker, _) = Rewards::<AlwaysSuccessProofsVerifier>::new(
            &epoch0_era,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        )
        .add_income(1000)
        .update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &epoch0_era,
            &later_era,
        );
        let rewards_tracker = rewards_tracker
            .update_active(provider1, &new_activity_proof(0, 6))
            .unwrap();

        let epoch2 = new_epoch_state_with_same_snapshot(2, 2, &epoch1);
        let (_, reward_notes) = rewards_tracker.update_epoch(
            &epoch1,
            &epoch2,
            &epoch_slots(epoch2.epoch()),
            &config,
            &later_era,
            &later_era,
        );
        // B = 1, P = 1: the only provider is paid the whole income.
        assert_eq!(reward_notes.len(), 1);
        assert_eq!(reward_notes[0].value, 1000);
    }

    /// Bytes of a test activity proof (see [`new_activity_proof`]) that is
    /// true, and one that is not, for `create_blend_rewards_params(10, _)` with
    /// two providers and epoch randomness 1. The tests that use them assert
    /// it.
    const TRUE_PROOF_BYTE: u8 = 3;
    const FALSE_PROOF_BYTE: u8 = 6;

    /// The Hamming distance of the token of `new_activity_proof(_, byte)` to
    /// the randomness of `next_epoch`, and the activity threshold, under
    /// `params` with `num_providers`.
    fn token_distance_and_threshold(
        params: &RewardsParameters,
        num_providers: u64,
        byte: u8,
        next_epoch: &EpochState,
    ) -> (HammingDistance, HammingDistance) {
        let (_, evaluation) = params
            .core_quota_and_token_evaluation(num_providers)
            .unwrap();
        let token = BlendingToken::new(
            new_signing_key(byte),
            VerifiedProofOfQuota::from_bytes_unchecked([byte; _]),
            VerifiedProofOfSelection::from_bytes_unchecked([byte; _]),
        );
        (
            evaluation.distance(&token, (*next_epoch.nonce()).into()),
            evaluation.activity_threshold(),
        )
    }

    /// Any activity message with invalid PoQ/PoSel must be rejected.
    #[test]
    fn test_blend_invalid_proofs() {
        let provider1 = create_provider_id(1);

        // Create a reward tracker, and update epoch from 0 to 1.
        let config = create_service_parameters();
        let params = create_blend_rewards_params(1000, 1);
        let epoch0 =
            create_epoch_state(&[provider1], ServiceType::BlendNetwork, 0.into(), Fr::ZERO);
        let epoch1 = new_epoch_state_with_same_snapshot(1, 1, &epoch0);
        let (rewards_tracker, _) = Rewards::<AlwaysFailureProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        )
        .update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &params,
            &params,
        );

        // provider1 submits an activity proof, but PoQ/PoSel verification
        // fails.
        let err = rewards_tracker
            .update_active(
                provider1,
                &ActivityMetadata::Blend(Box::new(blend::ActivityProof {
                    epoch: 0.into(),
                    proof_of_quota: new_proof_of_quota_unchecked(1),
                    signing_key: new_signing_key(1),
                    proof_of_selection: new_proof_of_selection_unchecked(1),
                })),
            )
            .unwrap_err();
        assert_eq!(err, Error::InvalidProof);

        // No reward should be calculated after epoch 1.
        let epoch2 = new_epoch_state_with_same_snapshot(2, 2, &epoch1);
        let (_, rewards) = rewards_tracker.update_epoch(
            &epoch1,
            &epoch2,
            &epoch_slots(epoch2.epoch()),
            &config,
            &params,
            &params,
        );
        assert_eq!(rewards.len(), 0);
    }

    /// Check that the new proof verifier in the reward tracker is created
    /// at an epoch transition and replaces the old one.
    #[test]
    fn test_blend_proof_verifier_after_epoch_update() {
        // Create a reward tracker, and update epoch from 0 to 1.
        let provider = create_provider_id(1);
        let config = create_service_parameters();
        let params = create_blend_rewards_params(1000, 1);
        let epoch0 = create_epoch_state(
            &[provider],
            ServiceType::BlendNetwork,
            0.into(),
            // Set 0 to epoch nonce, to make a proof verifier that always fails.
            Fr::ZERO,
        );
        let epoch1 = new_epoch_state_with_same_snapshot(1, 1, &epoch0);
        let (rewards_tracker, _) = Rewards::<ZeroNonceFailureProofsVerifier>::new(
            &params,
            &epoch0,
            &epoch_slots(epoch0.epoch()),
        )
        .update_epoch(
            &epoch0,
            &epoch1,
            &epoch_slots(epoch1.epoch()),
            &config,
            &params,
            &params,
        );

        // provider submits an activity proof, but rejected due to
        // ZeroNonceFailureProofsVerifier
        let err = rewards_tracker
            .update_active(
                provider,
                &ActivityMetadata::Blend(Box::new(blend::ActivityProof {
                    epoch: 0.into(),
                    proof_of_quota: new_proof_of_quota_unchecked(1),
                    signing_key: new_signing_key(1),
                    proof_of_selection: new_proof_of_selection_unchecked(1),
                })),
            )
            .unwrap_err();
        assert_eq!(err, Error::InvalidProof);

        // Update epoch from 1 to 2
        let epoch2 = new_epoch_state_with_same_snapshot(2, 2, &epoch1);
        let (rewards_tracker, _) = rewards_tracker.update_epoch(
            &epoch1,
            &epoch2,
            &epoch_slots(epoch2.epoch()),
            &config,
            &params,
            &params,
        );

        // provider submits an activity proof again, and it should be accepted
        // since the proof verifier should be updated after epoch
        // update.
        rewards_tracker
            .update_active(
                provider,
                &ActivityMetadata::Blend(Box::new(blend::ActivityProof {
                    epoch: 1.into(),
                    proof_of_quota: new_proof_of_quota_unchecked(1),
                    signing_key: new_signing_key(1),
                    proof_of_selection: new_proof_of_selection_unchecked(1),
                })),
            )
            .unwrap();
    }

    #[derive(Debug, Clone, PartialEq)]
    struct AlwaysSuccessProofsVerifier;

    impl ProofsVerifierTrait for AlwaysSuccessProofsVerifier {
        type Error = Infallible;

        fn new(_public_inputs: PoQVerificationInputsMinusSigningKey) -> Self {
            Self
        }

        fn verify_proof_of_quota(
            &self,
            proof: ProofOfQuota,
            _signing_key: &Ed25519PublicKey,
        ) -> Result<VerifiedProofOfQuota, Self::Error> {
            Ok(VerifiedProofOfQuota::from_bytes_unchecked((&proof).into()))
        }

        fn verify_proof_of_selection(
            &self,
            proof: ProofOfSelection,
            _inputs: &VerifyInputs,
        ) -> Result<VerifiedProofOfSelection, Self::Error> {
            Ok(VerifiedProofOfSelection::from_bytes_unchecked(
                (&proof).into(),
            ))
        }
    }

    #[derive(Debug, Clone, PartialEq)]
    struct AlwaysFailureProofsVerifier;

    impl ProofsVerifierTrait for AlwaysFailureProofsVerifier {
        type Error = ();

        fn new(_public_inputs: PoQVerificationInputsMinusSigningKey) -> Self {
            Self
        }

        fn verify_proof_of_quota(
            &self,
            _proof: ProofOfQuota,
            _signing_key: &Ed25519PublicKey,
        ) -> Result<VerifiedProofOfQuota, Self::Error> {
            Err(())
        }

        fn verify_proof_of_selection(
            &self,
            _proof: ProofOfSelection,
            _inputs: &VerifyInputs,
        ) -> Result<VerifiedProofOfSelection, Self::Error> {
            Err(())
        }
    }

    #[derive(Debug, Clone, PartialEq)]
    struct ZeroNonceFailureProofsVerifier(bool);

    impl ProofsVerifierTrait for ZeroNonceFailureProofsVerifier {
        type Error = ();

        fn new(public_inputs: PoQVerificationInputsMinusSigningKey) -> Self {
            // Fail only if pol_epoch_nonce is ZERO
            Self(public_inputs.leader.pol_epoch_nonce != Fr::ZERO)
        }

        fn verify_proof_of_quota(
            &self,
            proof: ProofOfQuota,
            _signing_key: &Ed25519PublicKey,
        ) -> Result<VerifiedProofOfQuota, Self::Error> {
            if self.0 {
                Ok(VerifiedProofOfQuota::from_bytes_unchecked((&proof).into()))
            } else {
                Err(())
            }
        }

        fn verify_proof_of_selection(
            &self,
            proof: ProofOfSelection,
            _inputs: &VerifyInputs,
        ) -> Result<VerifiedProofOfSelection, Self::Error> {
            if self.0 {
                Ok(VerifiedProofOfSelection::from_bytes_unchecked(
                    (&proof).into(),
                ))
            } else {
                Err(())
            }
        }
    }
}
