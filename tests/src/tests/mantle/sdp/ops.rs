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
use lb_common_http_client::Error;
use lb_config::consensus::LEPTA_PER_LOGOS;
use lb_core::{
    mantle::Value,
    sdp::{Declaration, DeclarationId, Locator, NumberOfEpochs, ServiceType},
};
use lb_node::config::{
    RunConfig,
    deployment::era::ruleset::v1::{blend::MinimumNetworkSize, cryptarchia::EpochConfig},
};
use lb_sdp_service::DeclarationRequest;
use lb_testing_framework::{
    DeploymentBuilder, LbcNodeConfig, NodeHttpClient, TopologyConfig as TfTopologyConfig,
    configs::{
        deployment::SdpFundingConfig,
        wallet::{WalletAccount, WalletConfig},
    },
};
use lb_utils::math::NonNegativeU32Ratio;
use logos_blockchain_tests::{
    common::{
        chain::wait_for_transactions_inclusion,
        manual_cluster::{
            LocalManualClusterHarnessBase, build_local_manual_cluster,
            wait_for_height as wait_for_manual_cluster_height, wait_for_spend_depth,
            wait_for_tip_slot,
        },
    },
    cucumber::defaults::E2E_ARTIFACTS_DIR,
};
use testing_framework_core::scenario::{DynError, StartNodeOptions};
use tokio::time::{sleep, timeout};

/// High-level SDP flow covered by this E2E:
/// - submit a `Declare` transaction backed by an unused genesis note and wait
///   for inclusion;
/// - submit a `Withdraw` transaction, wait for the finalization delay and check
///   that the declaration disappears.
///
/// Note: Activity testing requires the blend service to generate real proofs,
/// which happens automatically for nodes that are declared as blend providers.
/// This test focuses on declare/withdraw flow which doesn't require blend
/// proofs.
#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "Manual-cluster startup futures are large in these integration tests; boxing would not improve readability"
)]
async fn sdp_ops_e2e() {
    let (_cluster, _node0_name, node0, min_stake, slots_per_epoch) =
        start_sdp_manual_cluster("sdp-ops").await;

    let inclusion_timeout = Duration::from_mins(1);

    // The node's wallet funds the stake with an exact note and its KMS holds
    // the provider key, so the new declaration reuses node-0's provider and
    // zk keys with another locator. The SDP binds each id to one stored
    // declaration per service, so node-0's genesis declaration is withdrawn
    // and removed first.
    let existing = wait_for_sdp_declarations(&node0, Duration::from_secs(30))
        .await
        .expect("fetching SDP declarations should succeed");
    let (genesis_declaration_id, genesis_declaration) = existing
        .into_iter()
        .next()
        .expect("node-0 should be declared at genesis");
    withdraw_and_wait_for_removal(
        &node0,
        genesis_declaration_id,
        inclusion_timeout,
        slots_per_epoch,
    )
    .await;
    let provider_id = genesis_declaration.provider_id;
    let locator: Locator = "/ip4/127.0.0.1/tcp/9100"
        .parse()
        .expect("Valid locator multiaddr");

    let declaration = DeclarationRequest {
        service_type: ServiceType::BlendNetwork,
        locators: locator.into(),
        provider_id,
        zk_id: genesis_declaration.zk_id,
        // The keys of the genesis service note, which the node's wallet holds.
        note_pk: genesis_declaration.note_pk,
        note_stake_pk: genesis_declaration.note_stake_pk,
        amount: min_stake,
    };
    let declaration_id = declaration.id();

    let declare_hash = node0
        .post_declaration(&declaration)
        .await
        .expect("submit declare transaction")
        .tx_id
        .expect("the declaration should be submitted");

    assert!(
        wait_for_transactions_inclusion(&node0, &[declare_hash], inclusion_timeout).await,
        "declare transaction should be included"
    );

    let declaration_created = get_declaration_by_id(&node0, &declaration_id)
        .await
        .expect("API must succeed")
        .expect("declaration should appear after submission");
    assert_eq!(declaration_created.provider_id, provider_id);

    // Submit a withdraw tx as soon as the change of the declaration can fund
    // it.
    wait_for_spend_depth(&node0, inclusion_timeout).await;
    withdraw_and_wait_for_removal(&node0, declaration_id, inclusion_timeout, slots_per_epoch).await;
}

async fn withdraw_and_wait_for_removal(
    node: &NodeHttpClient,
    declaration_id: DeclarationId,
    inclusion_timeout: Duration,
    slots_per_epoch: u64,
) {
    // The node's wallet spends the service note.
    let withdraw_hash = node
        .post_withdrawal(declaration_id)
        .await
        .expect("submit withdraw transaction")
        .tx_id
        .expect("the withdrawal should be submitted");

    assert!(
        wait_for_transactions_inclusion(node, &[withdraw_hash], inclusion_timeout).await,
        "withdraw transaction should be included"
    );

    let withdraw_epoch = get_declaration_by_id(node, &declaration_id)
        .await
        .expect("API must succeed")
        .expect("declaration must still exist until the snapshot finalization delay has passed")
        .withdraw_at
        .expect("withdraw_at must be set after withdraw tx is accepted");

    // Wait until the `withdraw_at + 1` epoch has started: in its first block
    // the service note is unlocked and the declaration is removed.
    wait_for_tip_slot(
        node,
        (u64::from(
            withdraw_epoch
                .strict_add(NumberOfEpochs::new(2))
                .into_inner(),
        ) * slots_per_epoch)
            .into(),
        Duration::from_mins(3),
    )
    .await
    .expect("timed out to wait until the snapshot finalization delay passes after withdraw");

    // Check that the declaration has been removed
    assert!(
        !node
            .get_sdp_declarations()
            .await
            .unwrap()
            .contains_key(&declaration_id)
    );
}

/// Test that SDP declaration is correctly restored after validator restart.
///
/// This test verifies that after restart, the validator finds the same
/// declaration in the ledger, as its Blend status shows.
#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "Manual-cluster startup futures are large in these integration tests; boxing would not improve readability"
)]
async fn sdp_declaration_restoration_e2e() {
    let (cluster_harness, node0_name, node0, ..) =
        start_sdp_manual_cluster("sdp-declaration-restoration").await;

    let declarations = node0
        .get_sdp_declarations()
        .await
        .expect("fetching SDP declarations should succeed");
    assert!(
        !declarations.is_empty(),
        "validators should have declarations from genesis"
    );

    let initial_declaration = declarations.values().next().unwrap().clone();
    let target_service_note = initial_declaration.service_note;

    let declaration_id = wait_for_blend_declaration_id(&node0, Duration::from_mins(1))
        .await
        .expect("node should find its declaration before restart");

    cluster_harness
        .cluster()
        .restart_node(&node0_name)
        .await
        .expect("manual cluster node should restart successfully");

    sleep(Duration::from_secs(5)).await;

    let post_restart_declarations = cluster_harness
        .cluster()
        .node_client(&node0_name)
        .expect("restarted node client should be available")
        .get_sdp_declarations()
        .await
        .expect("fetching post-restart SDP declarations should succeed");
    assert!(
        !post_restart_declarations.is_empty(),
        "declarations should be visible after restart"
    );

    let restored_declaration = post_restart_declarations
        .values()
        .find(|d| d.service_note == target_service_note)
        .expect("original declaration should still exist after restart");

    assert_eq!(
        restored_declaration.service_type, initial_declaration.service_type,
        "service type should be preserved after restart"
    );
    assert_eq!(
        restored_declaration.zk_id, initial_declaration.zk_id,
        "zk_id should be preserved after restart"
    );

    let restarted_node0 = cluster_harness
        .cluster()
        .node_client(&node0_name)
        .expect("restarted node client should be available");
    let restored_declaration_id =
        wait_for_blend_declaration_id(&restarted_node0, Duration::from_mins(1))
            .await
            .expect("node should find its declaration after restart");
    assert_eq!(
        restored_declaration_id, declaration_id,
        "node should find the same declaration after restart"
    );
}

/// The ID of the node's declaration in its Blend status, once it is there.
async fn wait_for_blend_declaration_id(
    node: &NodeHttpClient,
    duration: Duration,
) -> Option<serde_json::Value> {
    timeout(duration, async {
        loop {
            if let Ok(status) = node.get_blend_status().await
                && let Some(id) = status
                    .pointer("/sdp/declaration/id")
                    .filter(|id| !id.is_null())
            {
                break id.clone();
            }

            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .ok()
}

async fn get_declaration_by_id(
    node: &NodeHttpClient,
    declaration_id: &DeclarationId,
) -> Result<Option<Declaration>, Error> {
    Ok(node.get_sdp_declarations().await?.remove(declaration_id))
}

async fn wait_for_sdp_declarations(
    node: &NodeHttpClient,
    duration: Duration,
) -> Option<HashMap<DeclarationId, Declaration>> {
    timeout(duration, async {
        loop {
            if let Ok(declarations) = node.get_sdp_declarations().await {
                break declarations;
            }

            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .ok()
}

#[expect(
    clippy::large_futures,
    reason = "Manual-cluster startup futures are large in this integration-test helper; boxing would not improve readability"
)]
async fn start_sdp_manual_cluster(
    test_name: &str,
) -> (
    LocalManualClusterHarnessBase,
    String,
    NodeHttpClient,
    Value,
    u64,
) {
    let slots_per_epoch = Arc::new(AtomicU64::new(0));
    let min_stake = Arc::new(AtomicU64::new(0));
    let funding_wallet = WalletAccount::deterministic(0, 2_000_000 * LEPTA_PER_LOGOS, false)
        .expect("funding wallet should build");

    let spare_wallet = WalletAccount::deterministic(1, 100, false)
        .expect("spare service-note wallet should build");

    let cluster_harness = build_local_manual_cluster(
        test_name,
        "tf-sdp",
        // The leader's stake is split across 20 notes, so that each note holds
        // α_i = 1/20 of it. Each note must keep c·α_i ≤ 0.25, with
        // c = −ln(1 − f), at every total stake estimate D the run reaches. At
        // f = 3/5 that holds while D ≥ (c/5)·D_true = 0.183·D_true. Otherwise
        // the node's second-order lottery wins less often than f, and the
        // stake inference lowers D without end. Re-derive the count when f or
        // the node count changes.
        DeploymentBuilder::new(
            TfTopologyConfig::with_node_numbers(1).with_sdp_funding_config(
                SdpFundingConfig::default().with_leader_notes_per_node(NonZero::new(20).unwrap()),
            ),
        )
        .with_wallet_config(WalletConfig::new(vec![
            funding_wallet.clone(),
            spare_wallet.clone(),
        ]))
        .with_test_context(test_name),
        Some(PathBuf::from(E2E_ARTIFACTS_DIR)),
    );

    let node0_persist_dir = cluster_harness.scenario_base_dir().join("node-0");

    let node0 = cluster_harness
        .cluster()
        .start_node_with(
            "node-0",
            StartNodeOptions::default()
                .with_persist_dir(node0_persist_dir)
                .create_patch({
                    let slots_per_epoch = Arc::clone(&slots_per_epoch);
                    let min_stake = Arc::clone(&min_stake);
                    move |mut config: LbcNodeConfig| {
                        config.run_config = patch_sdp_manual_cluster_config(config.run_config);
                        slots_per_epoch.store(
                            config
                                .deployment
                                .genesis_era_parameters()
                                .cryptarchia
                                .slots_per_epoch()
                                .get(),
                            Ordering::Relaxed,
                        );
                        min_stake.store(
                            config
                                .deployment
                                .genesis_era_parameters()
                                .cryptarchia
                                .sdp_config
                                .min_stake
                                .threshold,
                            Ordering::Relaxed,
                        );
                        Ok::<_, DynError>(config)
                    }
                }),
        )
        .await
        .expect("starting node-0 should succeed");

    cluster_harness
        .cluster()
        .wait_network_ready()
        .await
        .expect("manual cluster should become ready");

    wait_for_manual_cluster_height(&node0.client, 1, Duration::from_mins(2))
        .await
        .expect("node-0 should produce the first block");

    let node0_name = node0.name;
    let node0_client = node0.client;

    (
        cluster_harness,
        node0_name,
        node0_client,
        min_stake.load(Ordering::Relaxed),
        slots_per_epoch.load(Ordering::Relaxed),
    )
}

fn patch_sdp_manual_cluster_config(mut config: RunConfig) -> RunConfig {
    config
        .user
        .cryptarchia
        .service
        .bootstrap
        .prolonged_bootstrap_period = Duration::ZERO;
    config
        .deployment
        .update_genesis_era_parameters(|parameters| {
            parameters.time.slot_duration_in_seconds = 1.try_into().unwrap();
            // k = 3, the least with `s_gen = ⌊k/4f⌋ = 1` slot at f = 3/5.
            parameters.cryptarchia.security_param = NonZero::new(3).unwrap();
            // f = 3/5 stays below 1 − 1/e, which the lottery needs. `2·T_M + n
            // = 2·3 + 23 = 29` slots fit below `K = 7·⌊k/f⌋ − 1 =
            // 34`, in a 75-slot epoch.
            parameters.cryptarchia.slot_activation_coeff =
                NonNegativeU32Ratio::new(3, 5.try_into().unwrap())
                    .try_into()
                    .unwrap();
            parameters.blend.common.network_absorption_in_rounds =
                RoundCount::new(1.try_into().unwrap());
            // ⌊3/f⌋ = 5 slots: above `T_M = 1 · (1 + 1) + 1 = 3`, and within
            // the 35-slot Lottery Constants Finalization phase.
            parameters.cryptarchia.uncle_reference_window_in_block = 3.try_into().unwrap();
            parameters.cryptarchia.epoch_config = EpochConfig {
                epoch_stake_distribution_stabilization: 7.try_into().unwrap(),
                epoch_period_nonce_buffer: 1.try_into().unwrap(),
                epoch_period_nonce_stabilization: 7.try_into().unwrap(),
            };
            parameters.cryptarchia.learning_rate =
                NonNegativeU32Ratio::new(1, 2.try_into().unwrap())
                    .try_into()
                    .unwrap();

            let service_params = &mut parameters.cryptarchia.sdp_config.service_params
                [ServiceType::BlendNetwork as usize];
            service_params.inactivity_period = 10.try_into().unwrap();

            parameters.blend.common.num_blend_layers = 1.try_into().unwrap();
            parameters.blend.common.minimum_network_size = MinimumNetworkSize::new(2).unwrap();
            parameters
                .blend
                .core
                .scheduler
                .delayer
                .maximum_release_delay_in_rounds = RoundCount::new(1.try_into().unwrap());
            lb_testing_framework::fit_finality_window(parameters);
        })
        .expect("The changed deployment must be valid.");

    config
}

#[test]
fn its_deployment_is_valid() {
    let config = patch_sdp_manual_cluster_config(
        logos_blockchain_tests::common::deployment_check::first_node_run_config(
            lb_testing_framework::TopologyConfig::with_node_numbers(1),
        ),
    );
    logos_blockchain_tests::common::deployment_check::print_uncle_window("sdp_ops", &config);
}
