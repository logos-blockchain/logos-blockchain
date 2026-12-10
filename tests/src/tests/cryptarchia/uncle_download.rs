//! A node that joins late downloads the uncles referenced near the tip of the
//! chain, and adopts the chain. Its initial block download fetches the chain
//! only, not the forks those uncles lie on.
//!
//! Run locally:
//!
//! ```text
//! cargo build -p logos-blockchain-node --release --features testing
//! LOGOS_BLOCKCHAIN_NODE_BIN=$(pwd)/target/release/logos-blockchain-node \
//!   cargo test -p logos-blockchain-tests --test test_cryptarchia_uncle_download \
//!   -- --nocapture
//! ```

use std::{path::PathBuf, time::Duration};

use lb_core::{block::UncleReference, header::HeaderId};
use lb_node::config::RunConfig;
use lb_testing_framework::{
    DeploymentBuilder, LbcNodeConfig, NodeHttpClient, TopologyConfig as TfTopologyConfig,
};
use lb_utils::math::NonNegativeRatio;
use logos_blockchain_tests::{
    common::manual_cluster::{ManualNodeLayout, start_local_manual_cluster_with_layout},
    cucumber::defaults::E2E_ARTIFACTS_DIR,
};
use serial_test::serial;
use testing_framework_core::scenario::{DynError, PeerSelection, StartNodeOptions};

/// The nodes of the deployment. All but the last start at once.
const NODE_COUNT: usize = 3;
const LATE_NODE: usize = NODE_COUNT - 1;
/// How many blocks below the tip are searched for uncle entries.
const SEARCH_DEPTH: usize = 3;
const WAIT_FOR_ENTRY: Duration = Duration::from_mins(10);
const WAIT_FOR_UNCLES: Duration = Duration::from_mins(5);
const POLL_INTERVAL: Duration = Duration::from_millis(500);

#[tokio::test]
#[serial]
async fn late_node_downloads_the_uncles_near_the_tip() {
    let test_name = "late_node_downloads_the_uncles_near_the_tip";
    let (base, nodes) = start_local_manual_cluster_with_layout(
        test_name,
        "uncle-download",
        DeploymentBuilder::new(
            TfTopologyConfig::with_node_numbers(NODE_COUNT)
                .with_test_context(Some(test_name.to_owned())),
        ),
        LATE_NODE,
        ManualNodeLayout::SelectNodeSeed(0),
        |run_config| Ok::<_, DynError>(config(run_config)),
        Some(PathBuf::from(E2E_ARTIFACTS_DIR)),
    )
    .await;

    let (block, height, uncles) = wait_for_uncle_entries_near_tip(&nodes[0].client).await;
    println!("block {block:?} at height {height} references {uncles:?}");

    let late = Box::pin(
        base.cluster().start_node_with(
            &format!("node-{LATE_NODE}"),
            StartNodeOptions::default()
                .with_peers(PeerSelection::Named(vec![nodes[0].name.clone()]))
                .with_persist_dir(base.scenario_base_dir().join(format!("node-{LATE_NODE}")))
                .create_patch(|mut node_config: LbcNodeConfig| {
                    node_config.run_config = config(node_config.run_config);
                    Ok(node_config)
                }),
        ),
    )
    .await
    .expect("the late node should start");

    wait_for_blocks_and_height(&late.client, &uncles, height).await;
}

fn config(mut config: RunConfig) -> RunConfig {
    config
        .deployment
        .update_genesis_era_parameters(|parameters| {
            parameters.time.slot_duration_in_seconds = 1.try_into().unwrap();
            // The late node needs the uncles referenced in the last `k` blocks
            // of the chain. A larger `k` leaves it time to start and sync.
            parameters.cryptarchia.security_param = 20.try_into().unwrap();
            // Frequent blocks, so that forks are frequent too.
            parameters.cryptarchia.slot_activation_coeff =
                NonNegativeRatio::new(1, 2.try_into().unwrap())
                    .try_into()
                    .unwrap();
            // `⌊W·f⁻¹⌋ = 36` slots: above `T_M`, 17 slots in this topology, and
            // within the Lottery Constants Finalization phase of 160 slots.
            parameters.cryptarchia.uncle_reference_window_in_block = 18;
        })
        .expect("The changed deployment must be valid.");
    config
        .user
        .cryptarchia
        .service
        .bootstrap
        .prolonged_bootstrap_period = Duration::ZERO;
    config
}

/// Waits until one of the `SEARCH_DEPTH` blocks below the tip of `node`
/// references uncles, and returns that block, the height of the tip, and the
/// uncles.
async fn wait_for_uncle_entries_near_tip(node: &NodeHttpClient) -> (HeaderId, u64, Vec<HeaderId>) {
    let work = async {
        loop {
            if let Some(found) = uncle_entries_near_tip(node).await {
                return found;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    };
    tokio::time::timeout(WAIT_FOR_ENTRY, work)
        .await
        .unwrap_or_else(|_| panic!("no block referenced an uncle within {WAIT_FOR_ENTRY:?}"))
}

async fn uncle_entries_near_tip(node: &NodeHttpClient) -> Option<(HeaderId, u64, Vec<HeaderId>)> {
    let info = node.consensus_info().await.ok()?.cryptarchia_info;
    let mut id = info.tip;
    for _ in 0..SEARCH_DEPTH {
        let block = node.block(&id).await.ok()??;
        if !block.uncles.is_empty() {
            let uncles = block.uncles.iter().map(UncleReference::block_id).collect();
            return Some((id, info.height, uncles));
        }
        id = block.header.parent_block;
    }
    None
}

/// Waits until `node` holds every block of `blocks` and its tip is at
/// `height` or above.
async fn wait_for_blocks_and_height(node: &NodeHttpClient, blocks: &[HeaderId], height: u64) {
    let work = async {
        loop {
            if holds_blocks_at_height(node, blocks, height).await {
                return;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    };
    tokio::time::timeout(WAIT_FOR_UNCLES, work)
        .await
        .unwrap_or_else(|_| {
            panic!(
                "the late node did not hold {blocks:?} with its tip at height {height} or above \
                 within {WAIT_FOR_UNCLES:?}"
            )
        });
}

async fn holds_blocks_at_height(node: &NodeHttpClient, blocks: &[HeaderId], height: u64) -> bool {
    let Ok(info) = node.consensus_info().await else {
        return false;
    };
    if info.cryptarchia_info.height < height {
        return false;
    }
    for block in blocks {
        if !matches!(node.block(block).await, Ok(Some(_))) {
            return false;
        }
    }
    true
}

#[test]
fn its_deployment_is_valid() {
    let config = config(
        logos_blockchain_tests::common::deployment_check::first_node_run_config(
            lb_testing_framework::TopologyConfig::with_node_numbers(1),
        ),
    );
    logos_blockchain_tests::common::deployment_check::print_uncle_window("uncle_download", &config);
}
