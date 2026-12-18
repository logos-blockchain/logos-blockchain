use std::{num::NonZero, path::PathBuf, time::Duration};

use lb_api_common::bodies::{
    wallet::fund::{WalletFundRequestBody, WalletFundResponseBody},
    zk_channel::{ZkChannelDepositRequestBody, ZkChannelPrepareDepositResponseBody},
};
use lb_config::consensus::LEPTA_PER_LOGOS;
use lb_core::mantle::{
    Op, OpProof, SignedOps,
    channel::{ChannelState, ZkChannelData},
    gas::GasCost,
    notes::NoteCommitment,
    ops::{
        NoOpProof,
        channel::{ChannelId, MsgId, inscribe::Inscription},
        zk_channel::{
            create::ZkChannelCreateOp,
            inscribe::ZkChannelInscribeOp,
            prove::{ZkChannelProveOp, ZkChannelProveProof},
        },
    },
    traits::Hashable as _,
    transactions::{MantleTxBuilder, OpProofs, Ops},
    zk_channel::{
        STF_PUBLIC_INPUTS, StfProof, StfPublicInputs, ZkChannelConfig, ZkChannelVerificationKey,
        ZkData,
    },
};
use lb_groth16::{
    CompressedGroth16Proof, Fr,
    test_utils::{TestProvingKey, sum_square_prove, sum_square_setup},
};
use lb_key_management_system_service::keys::{Ed25519Key, ZkPublicKey};
use lb_node::config::{RunConfig, deployment::era::ruleset::v1::cryptarchia::EpochConfig};
use lb_testing_framework::{
    DeploymentBuilder, NodeHttpClient, TopologyConfig as TfTopologyConfig,
    configs::wallet::{WalletAccount, WalletConfig},
};
use lb_utils::math::NonNegativeRatio;
use logos_blockchain_tests::{
    common::{
        mantle_tx::{wait_for_spendable_note, wait_for_tx_inclusion},
        manual_cluster::{
            ManualNodeLayout, start_local_manual_cluster_with_layout, wait_for_nodes_height,
            wait_for_spendable,
        },
    },
    cucumber::defaults::E2E_ARTIFACTS_DIR,
};
use serial_test::serial;
use testing_framework_core::scenario::DynError;
use tokio::time::{sleep, timeout};

/// Generous cap on the fees of these small transactions at genesis gas prices.
const MAX_ZK_CHANNEL_TX_FEE: u64 = 20_000 * LEPTA_PER_LOGOS;
/// Covers the fees of the test with a wide margin, while staying small next to
/// the leader notes.
const FEE_NOTE_AMOUNT: u64 = 50_000 * LEPTA_PER_LOGOS;
const DEPOSIT_AMOUNT: u64 = 1;

/// End-to-end test for the life of a ZK channel:
///
/// 1. Create a ZK channel under the key of a test STF circuit and inscribe a
///    state transition, in one transaction the node's wallet funds.
/// 2. Deposit into the ZK channel through POST `/zk-channel/prepare-deposit`;
///    the deposit waits in the ZK channel.
/// 3. Post the step of the inscription, minting the deposit, with an STF proof
///    bound to the hash of its funded transaction.
/// 4. The ZK channel has its next state root, no pending deposit and no
///    unproven inscription.
#[tokio::test]
#[serial]
async fn zk_channel_create_inscribe_deposit_and_prove() {
    let (wallet_config, funding_pk) = zk_channel_wallet_config();
    let (_base, nodes) = start_local_manual_cluster_with_layout(
        "zk-channel-lifecycle",
        "mantle-zk-channel",
        DeploymentBuilder::new(
            TfTopologyConfig::with_node_numbers(2)
                .with_allow_multiple_genesis_tokens(true)
                .with_test_context(Some("zk_channel_lifecycle".to_owned())),
        )
        .with_wallet_config(wallet_config),
        2,
        ManualNodeLayout::SelectNodeSeed(0),
        |config| Ok::<_, DynError>(zk_channel_test_config(config)),
        Some(PathBuf::from(E2E_ARTIFACTS_DIR)),
    )
    .await;
    let node = &nodes[0].client;
    wait_for_nodes_height(
        nodes
            .iter()
            .map(|node| &node.client)
            .collect::<Vec<_>>()
            .as_slice(),
        3,
        Duration::from_mins(5),
    )
    .await;
    let mut block_stream = node.blocks_stream().await.unwrap();

    // 1. The ZK channel and its first inscription.
    let (stf_key, stf_proving_key) = sum_square_setup::<STF_PUBLIC_INPUTS>(1);
    let signing_key = Ed25519Key::from_bytes(&[11u8; 32]);
    let create = ZkChannelCreateOp {
        zk_channel: ChannelId::from([11u8; 32]),
        parent: MsgId::root(),
        config: ZkChannelConfig {
            keys: [signing_key.public_key()].into(),
            posting_timeframe: 10.into(),
            posting_timeout: 10.into(),
            verification_key: ZkChannelVerificationKey::try_from(&stf_key)
                .expect("the test key should be a valid ZK channel key"),
        },
        state_root: Fr::from(1u64),
    };
    let zk_channel_id = create.zk_channel;
    let inscription = ZkChannelInscribeOp {
        zk_channel: zk_channel_id,
        inscription: Inscription::new_unchecked(b"ZK channel state transition".to_vec()),
        parent: create.parent,
        signer: signing_key.public_key(),
    };
    let tx_builder = MantleTxBuilder::new()
        .push_op(Op::ZkChannelCreate(create.clone()))
        .expect("ZK channel creation should fit")
        .push_op(Op::ZkChannelInscribe(inscription))
        .expect("ZK channel inscription should fit");
    let (ops, transfer_proof) = fund(node, tx_builder, funding_pk).await;
    let tx_hash = ops.hash();
    let change = funding_change(&ops);
    let signed_tx = SignedOps::from_parts(
        ops,
        OpProofs::from([
            OpProof::None(NoOpProof),
            OpProof::Ed25519Sig(signing_key.sign_payload(tx_hash.as_signing_bytes())),
            transfer_proof,
        ]),
    )
    .expect("the ZK channel creation should be valid");
    node.submit_transaction(&signed_tx)
        .await
        .expect("the ZK channel creation should be submitted");
    wait_for_tx_inclusion(&mut block_stream, tx_hash, "ZK channel creation").await;
    let tip = wait_for_spendable_note(node, funding_pk, change).await;

    // 2. A deposit, waiting in the ZK channel.
    let ZkChannelPrepareDepositResponseBody {
        hash: deposit_tx_hash,
        transaction,
        deposit_id,
    } = node
        .prepare_zk_channel_deposit(ZkChannelDepositRequestBody {
            tip: Some(tip),
            zk_channel_id,
            amount: DEPOSIT_AMOUNT,
            intent: Fr::from(5u64),
            inscription: Inscription::new_unchecked(b"mint to Alice".to_vec()),
            change_public_key: funding_pk,
            funding_public_keys: vec![funding_pk],
            max_tx_fee: GasCost::new(MAX_ZK_CHANNEL_TX_FEE),
        })
        .await
        .expect("the ZK channel deposit should be prepared");
    node.submit_transaction(&transaction)
        .await
        .expect("the ZK channel deposit should be submitted");
    wait_for_tx_inclusion(&mut block_stream, deposit_tx_hash, "ZK channel deposit").await;

    // The tip the node answers from may lag the block that carries the
    // deposit.
    let zk_state = wait_for_zk_channel(node, zk_channel_id, |zk_channel| {
        zk_channel.deposits.contains_key(&deposit_id)
    })
    .await;
    assert_eq!(
        zk_state
            .deposits
            .get(&deposit_id)
            .map(|deposit| deposit.value),
        Some(DEPOSIT_AMOUNT)
    );
    let &(inscription_id, inscription_slot) = zk_state
        .unproven
        .peek()
        .expect("the inscription should wait for its step");

    // 3. The step of the inscription, minting the deposit.
    let step = ZkChannelProveOp {
        zk_channel: zk_channel_id,
        inscription_id,
        deposits: [deposit_id].into(),
        transfers: [].into(),
        state_root: Fr::from(2u64),
        stf_slot: inscription_slot,
        next_config: None,
    };
    let tx_builder = MantleTxBuilder::new()
        .push_op(Op::ZkChannelProve(step.clone()))
        .expect("the step should fit");
    let (ops, transfer_proof) = fund(node, tx_builder, funding_pk).await;
    let tx_hash = ops.hash();
    let stf_proof = stf_proof(
        &stf_proving_key,
        &StfPublicInputs {
            state_root: zk_state.state_root,
            next_state_root: step.state_root,
            config_root: zk_state.config_root,
            next_config_root: zk_state.config_root,
            inscription_id: step.msg(),
            inscription_slot,
            stf_slot: step.stf_slot,
            tx_hash: tx_hash.to_fr(),
        },
    );
    let signed_tx = SignedOps::from_parts(
        ops,
        OpProofs::from([
            OpProof::ZkChannelProve(ZkChannelProveProof {
                transfer_proofs: Vec::new(),
                stf_proof,
            }),
            transfer_proof,
        ]),
    )
    .expect("the step should be valid");
    node.submit_transaction(&signed_tx)
        .await
        .expect("the step should be submitted");
    wait_for_tx_inclusion(&mut block_stream, tx_hash, "ZK channel step").await;

    // 4. The ZK channel after its step.
    let zk_state = wait_for_zk_channel(node, zk_channel_id, |zk_channel| {
        zk_channel.unproven.is_empty()
    })
    .await;
    assert_eq!(zk_state.state_root, step.state_root);
    assert!(zk_state.deposits.is_empty());
    assert_eq!(zk_state.unproven.peek(), None);
}

// Funds `tx_builder` from `funding_pk`, returning its operations and the proof
// of its fee transfer.
async fn fund(
    node: &NodeHttpClient,
    tx_builder: MantleTxBuilder,
    funding_pk: ZkPublicKey,
) -> (Ops, OpProof) {
    // The notes of the funding key are spendable only once deep enough.
    wait_for_spendable(node, funding_pk, Duration::from_mins(2)).await;
    let WalletFundResponseBody {
        funded_tx,
        transfer_proof,
        ..
    } = node
        .fund_tx(WalletFundRequestBody {
            tip: None,
            tx_builder,
            change_public_key: funding_pk,
            funding_public_keys: vec![funding_pk],
            max_tx_fee: GasCost::new(MAX_ZK_CHANNEL_TX_FEE),
            priority_fee_percent: 0,
        })
        .await
        .expect("the transaction should be funded");
    (
        funded_tx,
        transfer_proof.expect("funding at non-zero gas prices should add a transfer"),
    )
}

fn funding_change(ops: &Ops) -> NoteCommitment {
    let Some(Op::Transfer(funding)) = ops.last() else {
        panic!("a funded transaction should end with its fee transfer");
    };
    *funding
        .outputs
        .last()
        .expect("the fee transfer should return change")
}

// Waits for the ZK channel state at the node's tip to satisfy `ready`, and
// returns it.
async fn wait_for_zk_channel(
    node: &NodeHttpClient,
    zk_channel_id: ChannelId,
    ready: impl Fn(&ZkData) -> bool + Sync,
) -> ZkData {
    timeout(Duration::from_mins(1), async {
        loop {
            let zk_channel = node
                .channel_state(zk_channel_id)
                .await
                .expect("the ZK channel state request should succeed");
            if let Some(ChannelState::ZkChannel(ZkChannelData {
                zk_state: zk_channel,
                ..
            })) = zk_channel
                && ready(&zk_channel)
            {
                return zk_channel;
            }
            sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("timed out waiting for the ZK channel state")
}

fn stf_proof(proving_key: &TestProvingKey, public: &StfPublicInputs) -> StfProof {
    let proof = sum_square_prove(proving_key, public.to_array(), 2);
    StfProof::new(CompressedGroth16Proof::try_from(&proof).expect("the STF proof should compress"))
}

fn zk_channel_wallet_config() -> (WalletConfig, ZkPublicKey) {
    let deposit_note = WalletAccount::deterministic(0, DEPOSIT_AMOUNT, false)
        .expect("deposit wallet should be valid");
    let fee_note = WalletAccount::new(
        "zk-channel-fee-note".to_owned(),
        deposit_note.secret_key.clone(),
        FEE_NOTE_AMOUNT,
        false,
    )
    .expect("fee wallet should be valid");
    let funding_pk = deposit_note.public_key();
    (WalletConfig::new(vec![deposit_note, fee_note]), funding_pk)
}

/// How long the node may take to answer a request. Preparing the ZK channel
/// deposit proves it and its funding, which on a small CI runner busy with the
/// nodes of the test outlasts the default.
const API_TIMEOUT: Duration = Duration::from_mins(2);

fn zk_channel_test_config(mut config: RunConfig) -> RunConfig {
    config.user.api.backend.timeout = API_TIMEOUT;
    config
        .deployment
        .update_genesis_era_parameters(|parameters| {
            parameters.time.slot_duration_in_seconds = 1.try_into().unwrap();
            parameters.cryptarchia.security_param = NonZero::new(3).unwrap();
            parameters.cryptarchia.slot_activation_coeff =
                NonNegativeRatio::new(1, 2.try_into().unwrap())
                    .try_into()
                    .unwrap();
            // `⌊W·f⁻¹⌋` slots above `T_M` and within the Lottery Constants
            // Finalization phase.
            parameters.cryptarchia.uncle_reference_window_in_block = 9.try_into().unwrap();
            // One Blend layer, with release delay and network absorption of one
            // round: `T_M = 1 · (1 + 1) + 1 = 3` slots. With `K = 7·⌊k/f⌋ − 1
            // = 41` slots, `2·T_M + n = 2·3 + 30 = 36` slots fit below it.
            parameters.blend.common.num_blend_layers = 1.try_into().unwrap();
            parameters
                .blend
                .core
                .scheduler
                .delayer
                .maximum_release_delay_in_rounds = 1.try_into().unwrap();
            parameters.blend.common.network_absorption_in_rounds = 1.try_into().unwrap();
            parameters.cryptarchia.epoch_config = EpochConfig {
                epoch_stake_distribution_stabilization: 7.try_into().unwrap(),
                epoch_period_nonce_buffer: 3.try_into().unwrap(),
                epoch_period_nonce_stabilization: 7.try_into().unwrap(),
            };
            lb_testing_framework::fit_finality_window(parameters);
        })
        .expect("The changed deployment must be valid.");
    config
}

#[test]
fn its_deployment_is_valid() {
    let config = zk_channel_test_config(
        logos_blockchain_tests::common::deployment_check::first_node_run_config(
            lb_testing_framework::TopologyConfig::with_node_numbers(1),
        ),
    );
    logos_blockchain_tests::common::deployment_check::print_uncle_window("zk_channel", &config);
}
