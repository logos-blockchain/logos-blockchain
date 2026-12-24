//! Verify that the proactive tip-poll lag watchdog can prevent permanent
//! forks when publishing proposals to the blend network doesn't work
//! for some reason.
//!
//! Each node signs for Blend with a fresh key that no declaration lists, so it
//! runs Blend in edge mode, and no node runs the declared core nodes. An edge
//! node hands its proposals only to core nodes, never routing one through
//! itself as a core node can, and with `abstain_on_failure` it drops the ones
//! it couldn't deliver instead of broadcasting them. No proposal leaves the
//! node that made it.
//!
//! Each node therefore grows its local chain with blocks proposed by itself,
//! until the watchdog triggers catch-up downloads.
//! This test confirms that all nodes eventually converge on a common tip
//! through the watchdog's tip-polling and catch-up downloads.
//!
//! Run locally:
//!
//! ```text
//! cargo build -p logos-blockchain-node --release
//! LOGOS_BLOCKCHAIN_NODE_BIN=$(pwd)/target/release/logos-blockchain-node \
//!   cargo test -p logos-blockchain-tests \
//!   --test test_cryptarchia_tip_poll_self_heal -- --nocapture
//! ```

use std::{num::NonZeroU64, path::PathBuf, time::Duration};

use futures::stream::{self, StreamExt as _};
use lb_blend_primitives::time::RoundCount;
use lb_core::sdp::ServiceType;
use lb_key_management_system_service::keys::{Ed25519Key, Key};
use lb_node::config::{RunConfig, deployment::era::ruleset::v1::cryptarchia::EpochConfig};
use lb_testing_framework::{DeploymentBuilder, LbcEnv, TopologyConfig as TfTopologyConfig};
use lb_utils::math::NonNegativeU32Ratio;
use logos_blockchain_tests::{
    common::{
        key_id_for_preload_backend,
        manual_cluster::{
            LocalManualClusterHarnessBase, ManualNodeLayout, start_local_manual_cluster_with_layout,
        },
    },
    cucumber::defaults::E2E_ARTIFACTS_DIR,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use serial_test::serial;
use testing_framework_core::scenario::{DynError, StartedNode};

#[tokio::test]
#[serial]
async fn silent_cluster_converges_via_tip_poll() {
    let (_base, nodes) = start_silent_cluster("silent_cluster_converges_via_tip_poll").await;
    wait_for_tip_convergence(&nodes, Duration::from_mins(10)).await;
    assert_no_blend_core_node(&nodes).await;
}

const NODE_COUNT: usize = 4;
/// Longer than the test runs: its epochs last 100 one-second slots.
const BLEND_INACTIVITY_PERIOD_IN_EPOCHS: u32 = 100;

async fn start_silent_cluster(
    test_name: &str,
) -> (LocalManualClusterHarnessBase, Vec<StartedNode<LbcEnv>>) {
    start_local_manual_cluster_with_layout(
        test_name,
        "tip-poll-self-heal",
        DeploymentBuilder::new(
            TfTopologyConfig::with_node_numbers(NODE_COUNT)
                .with_test_context(Some(test_name.to_owned())),
        ),
        NODE_COUNT,
        ManualNodeLayout::SelectNodeSeed(0),
        |cfg| Ok::<_, DynError>(config(cfg)),
        Some(PathBuf::from(E2E_ARTIFACTS_DIR)),
    )
    .await
}

fn config(mut config: RunConfig) -> RunConfig {
    config
        .deployment
        .update_genesis_era_parameters(|parameters| {
            parameters.time.slot_duration_in_seconds = 1.try_into().unwrap();
            parameters.cryptarchia.security_param = 5.try_into().unwrap();
            // `K = 5·⌊k/f⌋ − 1 = 49` slots, so that `2·T_M + n = 2·5 + 30 = 40`
            // slots fit below it.
            parameters.cryptarchia.epoch_config = EpochConfig {
                epoch_stake_distribution_stabilization: 5.try_into().unwrap(),
                epoch_period_nonce_buffer: 3.try_into().unwrap(),
                epoch_period_nonce_stabilization: 5.try_into().unwrap(),
            };
            // `⌊W·f⁻¹⌋` slots above `T_M` and within the Lottery Constants
            // Finalization phase.
            parameters.cryptarchia.uncle_reference_window_in_block = 3.try_into().unwrap();
            // No proposal leaves its node: the shorter Blend timing only keeps
            // `T_M` below the 6-slot window.
            parameters.blend.common.num_blend_layers = 1.try_into().unwrap();
            parameters
                .blend
                .core
                .scheduler
                .delayer
                .maximum_release_delay_in_rounds = RoundCount::new(1.try_into().unwrap());
            // Fast block production to speed up the test
            parameters.cryptarchia.slot_activation_coeff =
                NonNegativeU32Ratio::new(1, 2.try_into().unwrap())
                    .try_into()
                    .unwrap();
            // Below the minimum network size, Blend broadcasts proposals
            // directly instead of running in edge mode.
            let minimum_network_size = parameters.blend.common.minimum_network_size.inner();
            assert!(
                minimum_network_size.get() <= NODE_COUNT,
                "edge mode needs {minimum_network_size} declared Blend nodes, more than the \
                 cluster's {NODE_COUNT}",
            );
            // No node uses a declared Blend key, so nothing reports activity
            // for the declarations, which would then expire mid-test.
            parameters.cryptarchia.sdp_config.service_params[ServiceType::BlendNetwork as usize]
                .inactivity_period = BLEND_INACTIVITY_PERIOD_IN_EPOCHS.try_into().unwrap();
            lb_testing_framework::fit_finality_window(parameters);
        })
        .expect("The changed deployment must be valid.");
    // A Blend signing key that no declaration lists puts the node in edge mode.
    let blend_signing_key = Key::Ed25519(Ed25519Key::generate(&mut UnwrapErr(SysRng)));
    let blend_signing_key_id = key_id_for_preload_backend(&blend_signing_key);
    config
        .user
        .kms
        .backend
        .keys
        .insert(blend_signing_key_id.clone(), blend_signing_key);
    config
        .user
        .blend
        .set_non_ephemeral_signing_key_id(blend_signing_key_id);
    // We disable the fallback so we can test the watchdog's tip-polling and
    // catch-up downloads.
    config.user.blend.abstain_on_failure = true;
    config
        .user
        .cryptarchia
        .service
        .bootstrap
        .prolonged_bootstrap_period = Duration::ZERO;
    // Aggressive watchdog to speed up the test
    config
        .user
        .cryptarchia
        .network
        .sync
        .tip_poll
        .lag_threshold_blocks = NonZeroU64::new(1).unwrap();
    // Catch-up downloads must reach as many peers as possible to speed up the
    // test
    let network = &mut config.user.cryptarchia.network.network;
    network.max_connected_peers_to_try_download = NODE_COUNT;
    network.max_discovered_peers_to_try_download = NODE_COUNT;

    config
}

const MIN_HEIGHT_TO_WAIT: u64 = 20;
const POLL_INTERVAL: Duration = Duration::from_millis(500);

async fn wait_for_tip_convergence(nodes: &[StartedNode<LbcEnv>], timeout: Duration) {
    let work = async {
        let mut tick: u32 = 0;
        loop {
            if let Some(infos) = collect_infos(nodes).await {
                let node0_tip = infos[0].tip;
                let node0_height = infos[0].height;
                let all_at_min_height = infos.iter().all(|info| info.height >= MIN_HEIGHT_TO_WAIT);
                let all_share_tip = infos.iter().all(|info| info.tip == node0_tip);

                if all_at_min_height && all_share_tip {
                    println!(
                        "converged: all {NODE_COUNT} nodes agree on tip {node0_tip:?} at height {node0_height}",
                    );
                    return;
                }

                if tick.is_multiple_of(10) {
                    let summary = infos
                        .iter()
                        .enumerate()
                        .map(|(i, info)| {
                            format!("n{i}=h{}/s{}", info.height, info.slot.into_inner())
                        })
                        .collect::<Vec<_>>()
                        .join(" | ");
                    println!("waiting on tip convergence: {summary}");
                }
                tick = tick.wrapping_add(1);
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    };

    tokio::time::timeout(timeout, work)
        .await
        .unwrap_or_else(|_| panic!("nodes did not converge on a shared tip within {timeout:?}"));
}

async fn collect_infos(
    nodes: &[StartedNode<LbcEnv>],
) -> Option<Vec<lb_chain_service::CryptarchiaInfo>> {
    let infos = stream::iter(nodes)
        .then(async |node| node.client.consensus_info().await.ok())
        .collect::<Vec<_>>()
        .await;
    infos.into_iter().collect::<Option<Vec<_>>>().map(|infos| {
        infos
            .into_iter()
            .map(|info| info.cryptarchia_info)
            .collect()
    })
}

/// A node in Blend core mode could route a proposal through itself alone and
/// broadcast it, so the nodes could converge without the watchdog. The API
/// reports edge and broadcast mode alike; the minimum network size check in
/// [`config`] rules broadcast mode out.
async fn assert_no_blend_core_node(nodes: &[StartedNode<LbcEnv>]) {
    for (index, node) in nodes.iter().enumerate() {
        let info = node
            .client
            .blend_info()
            .await
            .expect("the Blend info request should succeed")
            .unwrap_or_else(|| panic!("node {index} reports no Blend network info"));
        assert!(
            info.core_info.is_none(),
            "node {index} runs Blend in core mode"
        );
    }
}

#[test]
fn its_deployment_is_valid() {
    let config = config(
        logos_blockchain_tests::common::deployment_check::first_node_run_config(
            lb_testing_framework::TopologyConfig::with_node_numbers(1),
        ),
    );
    logos_blockchain_tests::common::deployment_check::print_uncle_window(
        "tip_poll_self_heal",
        &config,
    );
}
