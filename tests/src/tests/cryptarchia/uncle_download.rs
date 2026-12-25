//! A node that joins late adopts the chain of the other nodes only once it
//! holds the uncles that the chain's blocks reference. It catches up by
//! downloading the chain, not the forks those uncles lie on, so it adopts the
//! chain after it downloads them.
//!
//! `k` is larger than the chain grows during the test, so no block has `k`
//! descendants, and no block's entries are exempt from being valid.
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
use lb_utils::math::NonNegativeU32Ratio;
use logos_blockchain_tests::{
    common::manual_cluster::{ManualNodeLayout, start_local_manual_cluster_with_layout},
    cucumber::defaults::E2E_ARTIFACTS_DIR,
};
use serial_test::serial;
use testing_framework_core::scenario::{DynError, PeerSelection, StartNodeOptions};

/// The nodes of the deployment. All but the last start at once.
const NODE_COUNT: usize = 3;
const LATE_NODE: usize = NODE_COUNT - 1;
/// The referencing block is searched this many blocks below the tip and
/// deeper, so that a reorganisation is unlikely to remove it.
const MIN_DEPTH: u64 = 4;
/// The deepest block below the tip searched for uncle entries.
const MAX_DEPTH: u64 = 12;
const WAIT_FOR_ENTRY: Duration = Duration::from_mins(10);
const WAIT_FOR_ADOPTION: Duration = Duration::from_mins(5);
const POLL_INTERVAL: Duration = Duration::from_secs(1);

#[tokio::test]
#[serial]
async fn late_node_adopts_the_chain_once_it_downloads_its_uncles() {
    let test_name = "late_node_adopts_the_chain_once_it_downloads_its_uncles";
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

    let referencing = wait_for_uncle_entries(&nodes[0].client).await;
    println!(
        "before the late node starts, block {:?} at height {} references {:?}",
        referencing.block, referencing.height, referencing.uncles
    );
    let join_height = nodes[0]
        .client
        .consensus_info()
        .await
        .expect("node 0 should report its chain")
        .cryptarchia_info
        .height;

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

    let shared = wait_for_shared_chain(&nodes[0].client, &late.client, join_height).await;
    let referencing = referencing_blocks(&late.client, shared, join_height).await;
    println!(
        "the late node adopted the chain through {shared:?} at height {join_height}, whose blocks reference {referencing:?}"
    );
    assert!(
        !referencing.is_empty(),
        "inconclusive: no block of the shared chain up to height {join_height} references an \
         uncle"
    );
    for (block, uncles) in &referencing {
        for uncle in uncles {
            assert!(
                matches!(late.client.block(uncle).await, Ok(Some(_))),
                "the late node adopted {block:?} without its uncle {uncle:?}"
            );
        }
    }
}

fn config(mut config: RunConfig) -> RunConfig {
    config
        .deployment
        .update_genesis_era_parameters(|parameters| {
            parameters.time.slot_duration_in_seconds = 1.try_into().unwrap();
            // No block gets `k` descendants during the test, so the entries
            // of every block must be valid for its chain to be adopted.
            parameters.cryptarchia.security_param = 1000.try_into().unwrap();
            // Frequent blocks, so that forks are frequent too.
            parameters.cryptarchia.slot_activation_coeff =
                NonNegativeU32Ratio::new(1, 2.try_into().unwrap())
                    .try_into()
                    .unwrap();
            // `⌊W·f⁻¹⌋ = 36` slots: above `T_M`, 17 slots in this topology, and
            // within the Lottery Constants Finalization phase.
            parameters.cryptarchia.uncle_reference_window_in_block = 18.try_into().unwrap();
            lb_testing_framework::fit_finality_window(parameters);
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

/// A block of the chain that references uncles.
struct Referencing {
    block: HeaderId,
    height: u64,
    uncles: Vec<HeaderId>,
}

/// Waits until a block between `MIN_DEPTH` and `MAX_DEPTH` blocks below the
/// tip of `node` references uncles, and returns it.
async fn wait_for_uncle_entries(node: &NodeHttpClient) -> Referencing {
    let work = async {
        loop {
            if let Some(found) = uncle_entries_below_tip(node).await {
                return found;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    };
    tokio::time::timeout(WAIT_FOR_ENTRY, work)
        .await
        .unwrap_or_else(|_| panic!("no block referenced an uncle within {WAIT_FOR_ENTRY:?}"))
}

async fn uncle_entries_below_tip(node: &NodeHttpClient) -> Option<Referencing> {
    let info = node.consensus_info().await.ok()?.cryptarchia_info;
    let mut id = info.tip;
    for depth in 0..=MAX_DEPTH {
        let block = node.block(&id).await.ok()??;
        if depth >= MIN_DEPTH && !block.uncles.is_empty() {
            return Some(Referencing {
                block: id,
                height: info.height.checked_sub(depth)?,
                uncles: block.uncles.iter().map(UncleReference::block_id).collect(),
            });
        }
        id = block.header.parent_block;
    }
    None
}

/// Waits until the chain of `late` holds the block that the chain of `node`
/// holds at `height`, and returns that block.
async fn wait_for_shared_chain(
    node: &NodeHttpClient,
    late: &NodeHttpClient,
    height: u64,
) -> HeaderId {
    let mut last_heights = (None, None);
    let work = async {
        loop {
            let late_block = block_of_chain_at(late, height, &mut last_heights.0).await;
            let node_block = block_of_chain_at(node, height, &mut last_heights.1).await;
            if let (Some(late_block), Some(node_block)) = (late_block, node_block)
                && late_block == node_block
            {
                return late_block;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    };
    let shared = tokio::time::timeout(WAIT_FOR_ADOPTION, work).await;
    let (late_height, node_height) = last_heights;
    shared.unwrap_or_else(|_| {
        panic!(
            "the chain of the late node did not reach the block of node 0's chain at height \
             {height} within {WAIT_FOR_ADOPTION:?}; the tip of the late node was last at height \
             {late_height:?}, that of node 0 at {node_height:?}"
        )
    })
}

/// The block at `height` on the chain of the tip of `node`, if the tip is at
/// `height` or above. Records the height of the tip in `tip_height`.
async fn block_of_chain_at(
    node: &NodeHttpClient,
    height: u64,
    tip_height: &mut Option<u64>,
) -> Option<HeaderId> {
    let info = node.consensus_info().await.ok()?.cryptarchia_info;
    *tip_height = Some(info.height);
    let mut id = info.tip;
    for _ in height..info.height {
        id = node.block(&id).await.ok()??.header.parent_block;
    }
    (info.height >= height).then_some(id)
}

/// The blocks of the chain of `block`, at `height`, that reference uncles,
/// with the uncles they reference.
async fn referencing_blocks(
    node: &NodeHttpClient,
    block: HeaderId,
    height: u64,
) -> Vec<(HeaderId, Vec<HeaderId>)> {
    let mut referencing = Vec::new();
    let mut id = block;
    for _ in 0..height {
        let block = node
            .block(&id)
            .await
            .ok()
            .flatten()
            .expect("the late node should hold the blocks of its chain");
        if !block.uncles.is_empty() {
            referencing.push((
                id,
                block.uncles.iter().map(UncleReference::block_id).collect(),
            ));
        }
        id = block.header.parent_block;
    }
    referencing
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
