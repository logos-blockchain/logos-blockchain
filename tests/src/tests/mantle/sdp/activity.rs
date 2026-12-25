use std::{
    collections::HashMap,
    num::NonZero,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use lb_blend_primitives::time::RoundCount;
use lb_common_http_client::Slot;
use lb_config::consensus::LEPTA_PER_LOGOS;
use lb_core::{
    mantle::Value,
    sdp::{Declaration, NumberOfEpochs, ProviderId, ServiceType},
};
use lb_key_management_system_service::keys::ZkPublicKey;
use lb_node::config::{RunConfig, deployment::era::ruleset::v1::cryptarchia::EpochConfig};
use lb_testing_framework::{
    DeploymentBuilder, LbcEnv, NodeHttpClient, TopologyConfig as TfTopologyConfig,
    configs::deployment::SdpFundingConfig,
};
use lb_utils::math::NonNegativeU32Ratio;
use logos_blockchain_tests::{
    common::manual_cluster::{
        ManualNodeLayout, start_local_manual_cluster_with_layout, wait_for_nodes_tip_slot,
    },
    cucumber::defaults::E2E_ARTIFACTS_DIR,
};
use testing_framework_core::scenario::{DynError, StartedNode};
use tokio::time::sleep;

const NODE_COUNT: usize = 2;

/// End-to-end test for blend SDP activity proofs:
///
/// 1. Spawn two validators with blend declarations in the genesis transaction.
/// 2. Wait past `inactivity_period` so that any activity messages produced by
///    the nodes have to refresh the `active` field on the declarations.
/// 3. Verify that each declaration's `active` epoch has advanced past its
///    initial value, proving that the nodes automatically submitted valid
///    activity messages that the ledger accepted.
#[tokio::test]
async fn sdp_blend_activity() {
    let slots_per_epoch = Arc::new(AtomicU64::new(0));
    let (_base, nodes) = start_local_manual_cluster_with_layout(
        "sdp-blend-activity",
        "mantle-sdp",
        DeploymentBuilder::new(
            // Each node's leader stake is split across 20 notes, so that each
            // note holds α_i = 1/(20·NODE_COUNT) of the stake. Each note must
            // keep c·α_i ≤ 0.25, with c = −ln(1 − f), at every total stake
            // estimate D the run reaches. At f = 3/5 and two nodes that holds
            // while D ≥ (c/10)·D_true = 0.092·D_true. Otherwise the node's
            // second-order lottery wins less often than f, and the stake
            // inference lowers D without end. Re-derive the count when f or
            // the node count changes.
            TfTopologyConfig::with_node_numbers(NODE_COUNT)
                .with_test_context(Some("sdp_blend_activity".to_owned()))
                .with_sdp_funding_config(
                    SdpFundingConfig::new(SDP_FUNDING_VALUE_PER_NODE, SDP_FUNDING_NOTES_PER_NODE)
                        .with_leader_notes_per_node(NonZero::new(20).unwrap()),
                ),
        ),
        NODE_COUNT,
        ManualNodeLayout::SelectNodeSeed(0),
        {
            let slots_per_epoch = Arc::clone(&slots_per_epoch);
            move |config| Ok::<_, DynError>(test_config(config, &slots_per_epoch))
        },
        Some(PathBuf::from(E2E_ARTIFACTS_DIR)),
    )
    .await;
    let slots_per_epoch = slots_per_epoch.load(Ordering::Relaxed);

    let node0 = &nodes[0];
    let node1 = &nodes[1];

    // Verify both nodes have blend declarations from genesis.
    let declarations = wait_for_declarations(&node0.client, Duration::from_secs(30)).await;
    assert_eq!(
        declarations.len(),
        NODE_COUNT,
        "genesis should include declarations for all nodes, but got {}",
        declarations.len()
    );

    // Snapshot each provider's wallet initial balance, under the public key of
    // its service note, which its rewards are paid to.
    let provider_note_pks: Vec<ZkPublicKey> = declarations.values().map(|d| d.note_pk).collect();
    let initial_balances = collect_provider_balances(&nodes, &provider_note_pks).await;

    // Wait past `inactivity_period` so any activity messages produced by the
    // nodes have to refresh the `active` field on the declarations.
    let initial_active_epoch = declarations.values().next().unwrap().active;
    let target_epoch = initial_active_epoch
        .strict_add(INACTIVITY_PERIOD)
        .strict_add(NumberOfEpochs::new(2)); // +1 margin
    let target_slot = u64::from(u32::from(target_epoch)) * slots_per_epoch;
    // The clock is past genesis, so it reaches `target_slot` within as many
    // one-second slots. A block follows within 11 more slots but with chance
    // (1 − f)^11 = 0.4^11 = 4.2·10⁻⁵, at the rate f = 3/5 of the two nodes.
    wait_for_nodes_tip_slot(
        &[&node0.client, &node1.client],
        Slot::new(target_slot),
        Duration::from_secs(target_slot + 11),
    )
    .await;

    // Each declaration's `active` epoch must have advanced past its initial
    // value, proving activity messages were submitted and accepted.
    let declarations_after = wait_for_declarations(&node0.client, Duration::from_secs(30)).await;

    // Check if at least one declaration is still present because blocks may
    // have been produced by only one nodes by coincidence
    assert!(
        !declarations_after.is_empty(),
        "At least one blend declaration should survive past the inactivity window. Activity proofs may not have been submitted/accepted"
    );

    // Check that the survived declarations have the refreshed `active` epoch.
    for (provider_id, declaration) in declarations_after {
        let old_active = declarations.get(&provider_id).unwrap().active;
        let new_active = declaration.active;
        assert!(
            new_active > old_active,
            "Declaration must have the refreshed `active` epoch number larger than the initial one ({old_active:?}), but got {new_active:?}"
        );
    }

    // At least one provider's wallet balance must have grown.
    let final_balances = collect_provider_balances(&nodes, &provider_note_pks).await;
    let anyone_paid = provider_note_pks.iter().any(|note_pk| {
        let before = initial_balances.get(note_pk).copied().unwrap_or(0);
        let after = final_balances.get(note_pk).copied().unwrap_or(0);
        after > before
    });
    assert!(
        anyone_paid,
        "expected at least one provider's wallet balance to grow; no reward UTXOs were credited",
    );
}

/// What each provider's SDP wallet holds at genesis.
const SDP_FUNDING_VALUE_PER_NODE: u64 = 10_000 * LEPTA_PER_LOGOS;
/// The notes it is split into. An activity transaction holds its funding note
/// until it is included or given up on, and reward notes alone cannot pay an
/// activity fee at the genesis storage gas price, so with a single note the
/// provider could not fund the next activity while one is still pending.
const SDP_FUNDING_NOTES_PER_NODE: usize = 8;

/// Long enough for a node on a small CI runner to apply and propose blocks in
/// real time, so its activity proofs land within their target epoch.
const SLOT_DURATION_IN_SECONDS: u64 = 2;

const INACTIVITY_PERIOD: NumberOfEpochs = NumberOfEpochs::new(2);

fn test_config(mut config: RunConfig, slots_per_epoch: &AtomicU64) -> RunConfig {
    config
        .deployment
        .update_genesis_era_parameters(|parameters| {
            parameters.time.slot_duration_in_seconds = SLOT_DURATION_IN_SECONDS.try_into().unwrap();

            // Set the epoch length not too long to speed up the test,
            // but also not too short because we want blend nodes to collect
            // blend tokens every epoch to keep their declarations
            // alive.
            // f = 3/5 stays below 1 − 1/e, which the lottery needs. Phases
            // (6, 1, 6) make a 78-slot epoch, where `2·T_M + n = 2·5 + 23 = 33`
            // slots fit below `K = 6·⌊k/f⌋ − 1 = 35`.
            parameters.cryptarchia.epoch_config = EpochConfig {
                epoch_stake_distribution_stabilization: 6.try_into().unwrap(),
                epoch_period_nonce_buffer: 1.try_into().unwrap(),
                // A longer window to settle the epoch nonce, so both nodes
                // agree on it before they prove their activity with it.
                epoch_period_nonce_stabilization: 6.try_into().unwrap(),
            };
            parameters.cryptarchia.security_param = NonZero::new(4).unwrap();
            parameters.cryptarchia.slot_activation_coeff =
                NonNegativeU32Ratio::new(3, 5.try_into().unwrap())
                    .try_into()
                    .unwrap();
            // ⌊4/f⌋ = 6 slots: above `T_M = 2 · (1 + 1) + 1 = 5`, and within
            // the 36-slot Lottery Constants Finalization phase.
            parameters.cryptarchia.uncle_reference_window_in_block = 4.try_into().unwrap();
            parameters.blend.common.network_absorption_in_rounds =
                RoundCount::new(1.try_into().unwrap());

            // Set a small inactivity period so the inactivity window is short
            // enough for the test to observe `active` being refreshed quickly.
            let blend_params = &mut parameters.cryptarchia.sdp_config.service_params
                [ServiceType::BlendNetwork as usize];
            blend_params.inactivity_period = INACTIVITY_PERIOD.try_into().unwrap();

            // Shorten Blend delay to speed up the test
            parameters
                .blend
                .core
                .scheduler
                .delayer
                .maximum_release_delay_in_rounds = RoundCount::new(1.try_into().unwrap());
            // Set num_blend_layers to NODE_COUNT (instead of 1) to increase
            // the probability that all nodes can collect a blend token from
            // a single blend message.
            parameters.blend.common.num_blend_layers = NODE_COUNT.try_into().unwrap();
            lb_testing_framework::fit_finality_window(parameters);
        })
        .expect("The changed deployment must be valid.");

    slots_per_epoch.store(
        config
            .deployment
            .genesis_era_parameters()
            .cryptarchia
            .slots_per_epoch()
            .get(),
        Ordering::Relaxed,
    );

    config
}

/// For each key, ask every node for the wallet balance.
async fn collect_provider_balances(
    nodes: &[StartedNode<LbcEnv>],
    zk_ids: &[ZkPublicKey],
) -> HashMap<ZkPublicKey, Value> {
    let mut balances = HashMap::new();
    for &zk_id in zk_ids {
        for node in nodes {
            if let Ok(response) = node.client.wallet_balance(zk_id, None).await {
                balances.insert(zk_id, response.balance);
                break;
            }
        }
    }
    balances
}

async fn wait_for_declarations(
    node: &NodeHttpClient,
    duration: Duration,
) -> HashMap<ProviderId, Declaration> {
    tokio::time::timeout(duration, async {
        loop {
            if let Ok(declarations) = node.get_sdp_declarations().await {
                return declarations
                    .into_values()
                    .map(|declaration| (declaration.provider_id, declaration))
                    .collect();
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("SDP declarations should become available")
}

#[test]
fn its_deployment_is_valid() {
    let config = test_config(
        logos_blockchain_tests::common::deployment_check::first_node_run_config(
            lb_testing_framework::TopologyConfig::with_node_numbers(1),
        ),
        &AtomicU64::new(0),
    );
    logos_blockchain_tests::common::deployment_check::print_uncle_window("sdp_activity", &config);
}
