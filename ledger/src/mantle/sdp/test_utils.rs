//! Test-only helpers shared between `mantle::sdp::tests` and the outer
//! [`crate::LedgerState`] tests in `lib.rs`.

use std::ops::RangeInclusive;

use lb_blend_crypto::merkle::MerkleTree;
use lb_blend_message::reward::{BlendingToken, BlendingTokenEvaluation};
use lb_blend_proofs::{
    quota::{
        Quota, VerifiedProofOfQuota,
        inputs::prove::{
            PrivateInputs, PublicInputs,
            private::ProofOfCoreQuotaInputs,
            public::{CoreInputs, LeaderInputs, PowInputs},
        },
    },
    selection::VerifiedProofOfSelection,
};
use lb_core::{blend::core_quota, sdp::blend::ActivityProof};
use lb_cryptarchia_engine::{Epoch, Slot};
use lb_key_management_system_keys::keys::{Ed25519Key, ZkKey, kdf_public_key};

use crate::{EpochState, mantle::sdp::rewards::blend::RewardsParameters};

const SINGLE_NODE_SNAPSHOT_SIZE: usize = 1;

/// The slots of `epoch` in the tests of the rewards, whose epochs hold 100
/// slots.
pub fn epoch_slots(epoch: Epoch) -> RangeInclusive<Slot> {
    let first_slot = u64::from(epoch.into_inner()) * 100;
    Slot::new(first_slot)..=Slot::new(first_slot + 99)
}

/// Generates an activity proof with a real `PoQ` + `PoSel` that the
/// `rewards` module will accept for the single-provider snapshot used
/// in these tests, and that earns a reward.
///
/// Grinds `message_release_index` until the resulting blending token's
/// Hamming distance falls within the activity threshold.
//
// TODO: Remove this after making `SdpLedger` generic over `Rewards`,
//       which requires extensive changes across multiple crates.
pub fn generate_activity_proof(
    provider_zk_key: &ZkKey,
    target_epoch_state: &EpochState,
    target_epoch_slots: &RangeInclusive<Slot>,
    current_epoch_state: &EpochState,
    blend_params: &RewardsParameters,
) -> ActivityProof {
    grind_activity_proof(
        provider_zk_key,
        target_epoch_state,
        target_epoch_slots,
        current_epoch_state,
        blend_params,
        true,
    )
}

/// Like [`generate_activity_proof`], but grinds for a blending token whose
/// Hamming distance is beyond the activity threshold: the `rewards` module
/// accepts it, but it earns no reward.
pub fn generate_activity_proof_beyond_threshold(
    provider_zk_key: &ZkKey,
    target_epoch_state: &EpochState,
    target_epoch_slots: &RangeInclusive<Slot>,
    current_epoch_state: &EpochState,
    blend_params: &RewardsParameters,
) -> ActivityProof {
    grind_activity_proof(
        provider_zk_key,
        target_epoch_state,
        target_epoch_slots,
        current_epoch_state,
        blend_params,
        false,
    )
}

fn grind_activity_proof(
    provider_zk_key: &ZkKey,
    target_epoch_state: &EpochState,
    target_epoch_slots: &RangeInclusive<Slot>,
    current_epoch_state: &EpochState,
    blend_params: &RewardsParameters,
    within_activity_threshold: bool,
) -> ActivityProof {
    let activity_epoch = target_epoch_state.epoch();
    let zk_id = kdf_public_key(provider_zk_key.as_fr());
    // Build a Merkle tree with a single leaf corresponding to the provider's
    // zk_id. This function works only for single-provider snapshots.
    let merkle_tree = MerkleTree::new(vec![zk_id.into_inner()]).unwrap();
    let core_path_and_selectors = merkle_tree.get_proof_for_key(&zk_id.into_inner()).unwrap();

    let quota = core_quota(
        blend_params.rounds_per_epoch,
        blend_params.message_frequency_per_round,
        blend_params.num_blend_layers,
        blend_params.cover_replication_factor,
        SINGLE_NODE_SNAPSHOT_SIZE,
    )
    .expect("Core Quota must fit within the width the `PoQ` circuit allows.");
    let num_blend_layers = blend_params.num_blend_layers.get();
    let message_quota = Quota::try_new(
        num_blend_layers + (num_blend_layers * blend_params.data_replication_factor),
    )
    .expect("Leader Quota must fit within the width the `PoQ` circuit allows.");
    // Match `RewardsParameters::leader_inputs(target_epoch_state, ..)`: the
    // target snapshot's `proof_verifier` was constructed with these values,
    // so any proof must reproduce them exactly.
    let leader_inputs = LeaderInputs {
        pol_eligible_aged: target_epoch_state.eligible_root(),
        pol_epoch_nonce: *target_epoch_state.nonce(),
        message_quota,
        lottery_0: target_epoch_state.lottery_0,
        lottery_1: target_epoch_state.lottery_1,
        pol_window_first_slot: target_epoch_slots.start().into_inner(),
        pol_window_last_slot: target_epoch_slots.end().into_inner(),
    };
    let core_inputs = CoreInputs {
        zk_root: merkle_tree.root(),
        quota,
    };
    let token_evaluation = BlendingTokenEvaluation::new(
        quota,
        SINGLE_NODE_SNAPSHOT_SIZE as u64,
        blend_params.activity_threshold_sensitivity,
    )
    .unwrap();
    // `current_epoch_state.nonce()` equals
    // `current_epoch_state.epoch_randomness()` in the rewards module.
    let epoch_randomness = (*current_epoch_state.nonce()).into();

    // Ephemeral signing key (separate from the provider's identity key —
    // matches production behaviour where proofs use ephemeral keys).
    let ephemeral = Ed25519Key::from_bytes(&[7u8; 32]);
    let public_inputs = PublicInputs {
        signing_key: ephemeral.public_key().into_inner(),
        core: core_inputs,
        leader: leader_inputs,
        // Match `RewardsParameters::pow_inputs(target_epoch_state)` for the
        // same reason as the leader inputs above: the verifier is built from
        // the target snapshot, so the proof must reproduce its `PoW` inputs
        // exactly, even though this proof takes the core branch.
        pow: PowInputs {
            pow_blend_difficulty: target_epoch_state.blend_pow_difficulty,
            pow_quota: message_quota,
        },
    };
    for message_release_index in public_inputs.core.quota.values_range() {
        let private_inputs = PrivateInputs::new_proof_of_core_quota_inputs(
            message_release_index,
            ProofOfCoreQuotaInputs {
                core_path_and_selectors,
                core_sk: *provider_zk_key.as_fr(),
            },
        );
        let Ok((poq, secret_selection_randomness)) =
            VerifiedProofOfQuota::new(&public_inputs, private_inputs)
        else {
            continue;
        };
        let posel = VerifiedProofOfSelection::new(secret_selection_randomness);
        let token = BlendingToken::new(ephemeral.public_key(), poq, posel);
        if token_evaluation
            .evaluate(&token, epoch_randomness)
            .is_some()
            == within_activity_threshold
        {
            return ActivityProof {
                epoch: activity_epoch,
                signing_key: ephemeral.public_key(),
                proof_of_quota: poq.into(),
                proof_of_selection: posel.into(),
            };
        }
    }
    unreachable!("failed to grind message_release_index")
}
