use std::{num::NonZero, path::PathBuf, time::Duration};

use lb_api_common::bodies::wallet::{
    balance::WalletBalanceResponseBody, transfer_funds::WalletTransferFundsRequestBody,
};
use lb_blend_primitives::time::RoundCount;
use lb_config::consensus::LEPTA_PER_LOGOS;
use lb_groth16::fr_to_bytes;
use lb_key_management_system_service::keys::ZkPublicKey;
use lb_node::config::{RunConfig, deployment::era::ruleset::v1::cryptarchia::EpochConfig};
use lb_testing_framework::{
    DeploymentBuilder, LbcEnv, NodeHttpClient, TopologyConfig as TfTopologyConfig,
    configs::wallet::{WalletAccount, WalletConfig},
};
use lb_utils::math::NonNegativeU32Ratio;
use logos_blockchain_tests::{
    common::manual_cluster::{
        LocalManualClusterHarnessBase, ManualNodeLayout, api_url,
        start_local_manual_cluster_with_layout,
    },
    cucumber::defaults::E2E_ARTIFACTS_DIR,
};
use testing_framework_core::scenario::{DynError, StartedNode};
use tokio::time::{sleep, timeout};

const NODE_COUNT: usize = 1;

/// The leader reward is a note of each block, whose key the header hides; the
/// leader records it under its funding key and its wallet adopts it, also
/// across a restart.
#[tokio::test]
async fn leader_rewards_reach_the_leader_wallet() {
    let (base, nodes, leader_funding_pk, payer_pk) =
        setup_test_nodes("leader_rewards_reach_the_leader_wallet").await;
    let node = &nodes[0];
    let before = wallet_balance(&node.client, leader_funding_pk)
        .await
        .balance;
    // The genesis total stake is above its target, so the reserve releases
    // nothing and the block reward is what the pooled fees pay: a
    // transaction funds it, from another key so the fee does not come out
    // of the balance it should grow.
    node.client
        .transfer_funds(WalletTransferFundsRequestBody {
            tip: None,
            change_public_key: payer_pk,
            funding_public_keys: vec![payer_pk],
            recipient_public_key: payer_pk,
            amount: 1,
        })
        .await
        .expect("the transfer should be submitted");
    wait_for_balance_above(
        &node.client,
        leader_funding_pk,
        before,
        Duration::from_mins(3),
    )
    .await;

    // The notes of the blocks above the LIB are not in the state the wallet
    // restarts from: it adopts them again from the openings it persisted.
    let held = wallet_balance(&node.client, leader_funding_pk).await.notes;
    let cluster = base.cluster();
    cluster
        .restart_node(&node.name)
        .await
        .expect("the node should restart");
    cluster
        .wait_node_ready(&node.name)
        .await
        .expect("the node should become ready after its restart");
    let client = cluster
        .node_client(&node.name)
        .expect("the client of the node should be available after its restart");
    timeout(Duration::from_mins(1), async {
        loop {
            let notes = wallet_balance(&client, leader_funding_pk).await.notes;
            if held.keys().all(|commitment| notes.contains_key(commitment)) {
                return;
            }
            sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("the wallet should hold its reward notes again after the restart");
}

async fn wallet_balance(node: &NodeHttpClient, pk: ZkPublicKey) -> WalletBalanceResponseBody {
    let pk_hex = hex::encode(fr_to_bytes(&pk.into()));
    let response = reqwest::Client::new()
        .get(api_url(node, &format!("wallet/{pk_hex}/balance")))
        .send()
        .await
        .expect("balance request should not fail");
    assert!(
        response.status().is_success(),
        "balance request should succeed, got status: {}",
        response.status()
    );
    response
        .json()
        .await
        .expect("balance response should be valid JSON")
}

async fn wait_for_balance_above(
    node: &NodeHttpClient,
    pk: ZkPublicKey,
    before: u64,
    duration: Duration,
) {
    timeout(duration, async {
        while wallet_balance(node, pk).await.balance <= before {
            sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the leader's wallet balance should grow above {before}"));
}

fn test_config(mut config: RunConfig, leader_funding_pk: ZkPublicKey) -> RunConfig {
    config
        .deployment
        .update_genesis_era_parameters(|parameters| {
            parameters.time.slot_duration_in_seconds = 1.try_into().unwrap();
            // `K = 10·⌊k/f⌋ − 1 = 39` slots, so that `2·T_M + n = 2·3 + 30 =
            // 36` slots fit below it.
            parameters.cryptarchia.epoch_config = EpochConfig {
                epoch_stake_distribution_stabilization: 10.try_into().unwrap(),
                epoch_period_nonce_buffer: 1.try_into().unwrap(),
                epoch_period_nonce_stabilization: 10.try_into().unwrap(),
            };
            parameters.cryptarchia.security_param = NonZero::new(2).unwrap();
            parameters.cryptarchia.slot_activation_coeff =
                NonNegativeU32Ratio::new(1, 2.try_into().unwrap())
                    .try_into()
                    .unwrap();
            parameters.blend.common.num_blend_layers = 1.try_into().unwrap();
            parameters
                .blend
                .core
                .scheduler
                .delayer
                .maximum_release_delay_in_rounds = RoundCount::new(1.try_into().unwrap());
            parameters.blend.common.network_absorption_in_rounds =
                RoundCount::new(1.try_into().unwrap());
            // 4 slots: above `T_M = 1 · (1 + 1) + 1 = 3`, and within the
            // 40-slot Lottery Constants Finalization phase.
            parameters.cryptarchia.uncle_reference_window_in_block = 2.try_into().unwrap();
            lb_testing_framework::fit_finality_window(parameters);
        })
        .expect("The changed deployment must be valid.");
    config.user.cryptarchia.leader.wallet.funding_pk = leader_funding_pk;

    config
}

async fn setup_test_nodes(
    test_context: &str,
) -> (
    LocalManualClusterHarnessBase,
    Vec<StartedNode<LbcEnv>>,
    ZkPublicKey,
    ZkPublicKey,
) {
    let (wallet_config, leader_funding_pk, payer_pk) = leader_funding_wallet_config();
    let (base, nodes) = start_local_manual_cluster_with_layout(
        "leader-claim",
        "mantle-leader",
        DeploymentBuilder::new(
            TfTopologyConfig::with_node_numbers(NODE_COUNT)
                .with_allow_multiple_genesis_tokens(true)
                .with_test_context(Some(test_context.to_owned())),
        )
        .with_wallet_config(wallet_config),
        NODE_COUNT,
        ManualNodeLayout::SelectNodeSeed(0),
        move |config| Ok::<_, DynError>(test_config(config, leader_funding_pk)),
        Some(PathBuf::from(E2E_ARTIFACTS_DIR)),
    )
    .await;

    (base, nodes, leader_funding_pk, payer_pk)
}

fn leader_funding_wallet_config() -> (WalletConfig, ZkPublicKey, ZkPublicKey) {
    let account = WalletAccount::deterministic(42, 100_000 * LEPTA_PER_LOGOS, false)
        .expect("leader funding account should be valid");
    let funding_pk = account.public_key();
    let payer = WalletAccount::deterministic(43, 100_000 * LEPTA_PER_LOGOS, false)
        .expect("payer account should be valid");
    let payer_pk = payer.public_key();
    let accounts = (0..3)
        .map(|idx| {
            WalletAccount::new(
                format!("leader-funding-{idx}"),
                account.secret_key.clone(),
                100_000 * LEPTA_PER_LOGOS,
                false,
            )
            .expect("leader funding account should be valid")
        })
        .chain([payer])
        .collect();

    (WalletConfig::new(accounts), funding_pk, payer_pk)
}

#[test]
fn its_deployment_is_valid() {
    let config = test_config(
        logos_blockchain_tests::common::deployment_check::first_node_run_config(
            lb_testing_framework::TopologyConfig::with_node_numbers(1),
        ),
        leader_funding_wallet_config().1,
    );
    logos_blockchain_tests::common::deployment_check::print_uncle_window("leader", &config);
}
