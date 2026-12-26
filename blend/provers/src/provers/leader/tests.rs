use core::time::Duration;
use std::sync::Arc;

use futures::stream::repeat;
use lb_blend_proofs::{quota::Quota, selection::inputs::VerifyInputs};
use lb_cryptarchia_engine::Epoch;
use rayon::ThreadPoolBuilder;
use test_log::test;
use tokio::time::timeout;

use crate::provers::{
    ProofsGeneratorSettings,
    leader::{LeaderProofsGenerator as _, RealLeaderProofsGenerator},
    test_utils::{
        poq_public_inputs_from_epoch_public_inputs_and_signing_key, valid_proof_of_leader_inputs,
    },
};

#[test(tokio::test)]
async fn proof_generation() {
    let leadership_quota = Quota::new::<15>();
    let (public_inputs, private_inputs) = valid_proof_of_leader_inputs(leadership_quota);

    let mut leader_proofs_generator = RealLeaderProofsGenerator::new(
        ProofsGeneratorSettings {
            local_node_index: None,
            membership_size: 1.try_into().unwrap(),
            public_inputs,
            encapsulation_layers: 1.try_into().unwrap(),
            epoch: Epoch::new(0),
            pow_mining_pool: Arc::new(ThreadPoolBuilder::new().build().unwrap()),
        },
        // Each winning slot yields `message_quota` (= `leadership_quota`) proofs; a
        // repeated slot stream keeps the generator supplied across messages.
        Box::pin(repeat(private_inputs)),
    );

    for _ in 0..leadership_quota.get() {
        let proof = leader_proofs_generator.get_next_proof().await.unwrap();
        let verified_proof_of_quota = proof
            .proof_of_quota
            .into_inner()
            .verify(&poq_public_inputs_from_epoch_public_inputs_and_signing_key(
                (public_inputs, proof.ephemeral_signing_key.public_key()),
            ))
            .unwrap();
        proof
            .proof_of_selection
            .into_inner()
            .verify(&VerifyInputs {
                // Membership of 1 -> only a single index can be included
                expected_node_index: 0,
                key_nullifier: verified_proof_of_quota.key_nullifier(),
                total_membership_size: 1.try_into().unwrap(),
            })
            .unwrap();
    }

    // Next proof should still return `Some` since leadership proofs do not have
    // a maximum cap.
    timeout(
        Duration::from_secs(20),
        leader_proofs_generator.get_next_proof(),
    )
    .await
    .unwrap();
}
