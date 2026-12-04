use std::{num::NonZero, path::PathBuf, time::Duration};

use lb_chain_service::Slot;
use lb_config::consensus::UNITS_PER_LGO;
use lb_core::mantle::{
    Op, OpProof, SignedOps,
    gas::GasCost,
    notes::NoteCommitment,
    ops::{
        NoOpProof, ZkTransferProof,
        channel::{L2Id, MsgId, inscribe::Inscription},
        zone::{
            create::ZoneCreateOp,
            inscribe::ZoneInscribeOp,
            prove::{ZoneProveOp, ZoneProveProof},
        },
    },
    traits::Hashable as _,
    transactions::{MantleTxBuilder, OpProofs, Ops},
    zone::{STF_PUBLIC_INPUTS, ZoneConfig, ZoneState, ZoneVerificationKey},
};
use lb_groth16::{
    CompressedGroth16Proof, Fr,
    test_utils::{TestProvingKey, sum_square_prove, sum_square_setup},
};
use lb_http_api_common::bodies::{
    wallet::fund::{WalletFundRequestBody, WalletFundResponseBody},
    zone::{ZoneDepositRequestBody, ZonePrepareDepositResponseBody},
};
use lb_key_management_system_service::keys::{Ed25519Key, ZkPublicKey};
use lb_node::config::RunConfig;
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
const MAX_ZONE_TX_FEE: u64 = 20_000 * UNITS_PER_LGO;
/// Covers the fees of the test with a wide margin, while staying small next to
/// the leader notes.
const FEE_NOTE_AMOUNT: u64 = 50_000 * UNITS_PER_LGO;
const DEPOSIT_AMOUNT: u64 = 1;

/// End-to-end test for the life of a zone:
///
/// 1. Create a zone under the key of a test STF circuit and inscribe a state
///    transition, in one transaction the node's wallet funds.
/// 2. Deposit into the zone through POST `/zone/prepare-deposit`; the deposit
///    waits in the zone.
/// 3. Post the step of the inscription, minting the deposit, with an STF proof
///    bound to the hash of its funded transaction.
/// 4. The zone has its next state root, no pending deposit and no unproven
///    inscription.
#[tokio::test]
#[serial]
async fn zone_create_inscribe_deposit_and_prove() {
    let (wallet_config, funding_pk) = zone_wallet_config();
    let (_base, nodes) = start_local_manual_cluster_with_layout(
        "zone-lifecycle",
        "mantle-zone",
        DeploymentBuilder::new(
            TfTopologyConfig::with_node_numbers(2)
                .with_allow_multiple_genesis_tokens(true)
                .with_test_context(Some("zone_lifecycle".to_owned())),
        )
        .with_wallet_config(wallet_config),
        2,
        ManualNodeLayout::SelectNodeSeed(0),
        |config| Ok::<_, DynError>(zone_test_config(config)),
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

    // 1. The zone and its first inscription.
    let (stf_key, stf_proving_key) = sum_square_setup::<STF_PUBLIC_INPUTS>(1);
    let signing_key = Ed25519Key::from_bytes(&[11u8; 32]);
    let create = ZoneCreateOp {
        zone: L2Id::from([11u8; 32]),
        parent: MsgId::root(),
        config: ZoneConfig {
            keys: [signing_key.public_key()].into(),
            posting_timeframe: 10.into(),
            posting_timeout: 10.into(),
            verification_key: ZoneVerificationKey::try_from(&stf_key)
                .expect("the test key should be a valid zone key"),
        },
        state_root: Fr::from(1u64),
    };
    let zone_id = create.zone;
    let inscription = ZoneInscribeOp {
        zone: zone_id,
        inscription: Inscription::new_unchecked(b"zone state transition".to_vec()),
        parent: create.parent,
        signer: signing_key.public_key(),
    };
    let tx_builder = MantleTxBuilder::new()
        .push_op(Op::ZoneCreate(create.clone()))
        .expect("zone creation should fit")
        .push_op(Op::ZoneInscribe(inscription))
        .expect("zone inscription should fit");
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
    .expect("the zone creation should be valid");
    node.submit_transaction(&signed_tx)
        .await
        .expect("the zone creation should be submitted");
    wait_for_tx_inclusion(&mut block_stream, tx_hash, "zone creation").await;
    let tip = wait_for_spendable_note(node, funding_pk, change).await;

    // 2. A deposit, waiting in the zone.
    let ZonePrepareDepositResponseBody {
        hash: deposit_tx_hash,
        transaction,
        deposit_id,
    } = node
        .prepare_zone_deposit(ZoneDepositRequestBody {
            tip: Some(tip),
            zone_id,
            amount: DEPOSIT_AMOUNT,
            intent: Fr::from(5u64),
            inscription: Inscription::new_unchecked(b"mint to Alice".to_vec()),
            change_public_key: funding_pk,
            funding_public_keys: vec![funding_pk],
            max_tx_fee: GasCost::new(MAX_ZONE_TX_FEE),
        })
        .await
        .expect("the zone deposit should be prepared");
    node.submit_transaction(&transaction)
        .await
        .expect("the zone deposit should be submitted");
    wait_for_tx_inclusion(&mut block_stream, deposit_tx_hash, "zone deposit").await;

    // The tip the node answers from may lag the block that carries the
    // deposit.
    let zone_state = wait_for_zone(node, zone_id, |zone| {
        zone.deposits.contains_key(&deposit_id)
    })
    .await;
    assert_eq!(
        zone_state
            .deposits
            .get(&deposit_id)
            .map(|deposit| deposit.value),
        Some(DEPOSIT_AMOUNT)
    );
    let &(inscription_id, inscription_slot) = zone_state
        .unproven
        .peek()
        .expect("the inscription should wait for its step");

    // 3. The step of the inscription, minting the deposit.
    let step = ZoneProveOp {
        zone: zone_id,
        inscription_id,
        deposits: [deposit_id].into(),
        transfers: [].into(),
        state_root: Fr::from(2u64),
        stf_slot: inscription_slot,
        next_config: None,
    };
    let tx_builder = MantleTxBuilder::new()
        .push_op(Op::ZoneProve(step.clone()))
        .expect("the step should fit");
    let (ops, transfer_proof) = fund(node, tx_builder, funding_pk).await;
    let tx_hash = ops.hash();
    let stf_proof = stf_proof(
        &stf_proving_key,
        [
            zone_state.state_root,
            step.state_root,
            zone_state.config_root,
            zone_state.config_root,
            step.msg(),
            slot_fr(inscription_slot),
            slot_fr(step.stf_slot),
            tx_hash.to_fr(),
        ],
    );
    let signed_tx = SignedOps::from_parts(
        ops,
        OpProofs::from([
            OpProof::ZoneProve(ZoneProveProof {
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
    wait_for_tx_inclusion(&mut block_stream, tx_hash, "zone step").await;

    // 4. The zone after its step.
    let zone_state = wait_for_zone(node, zone_id, |zone| zone.unproven.is_empty()).await;
    assert_eq!(zone_state.state_root, step.state_root);
    assert!(zone_state.deposits.is_empty());
    assert_eq!(zone_state.unproven.peek(), None);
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
            max_tx_fee: GasCost::new(MAX_ZONE_TX_FEE),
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

// Waits for the zone state at the node's tip to satisfy `ready`, and returns
// it.
async fn wait_for_zone(
    node: &NodeHttpClient,
    zone_id: L2Id,
    ready: impl Fn(&ZoneState) -> bool + Sync,
) -> ZoneState {
    timeout(Duration::from_mins(1), async {
        loop {
            let zone = node
                .channel_state(zone_id)
                .await
                .expect("the zone state request should succeed")
                .and_then(|zone| zone.zone);
            if let Some(zone) = zone
                && ready(&zone)
            {
                return zone;
            }
            sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("timed out waiting for the zone state")
}

fn stf_proof(proving_key: &TestProvingKey, public: [Fr; STF_PUBLIC_INPUTS]) -> ZkTransferProof {
    let proof = sum_square_prove(proving_key, public, 2);
    ZkTransferProof::new(
        CompressedGroth16Proof::try_from(&proof).expect("the STF proof should compress"),
    )
}

fn slot_fr(slot: Slot) -> Fr {
    Fr::from(slot.into_inner())
}

fn zone_wallet_config() -> (WalletConfig, ZkPublicKey) {
    let deposit_note = WalletAccount::deterministic(0, DEPOSIT_AMOUNT, false)
        .expect("deposit wallet should be valid");
    let fee_note = WalletAccount::new(
        "zone-fee-note".to_owned(),
        deposit_note.secret_key.clone(),
        FEE_NOTE_AMOUNT,
        false,
    )
    .expect("fee wallet should be valid");
    let funding_pk = deposit_note.public_key();
    (WalletConfig::new(vec![deposit_note, fee_note]), funding_pk)
}

fn zone_test_config(mut config: RunConfig) -> RunConfig {
    config
        .deployment
        .update_genesis_era_parameters(|parameters| {
            parameters.time.slot_duration_in_seconds = 1.try_into().unwrap();
            parameters.cryptarchia.security_param = NonZero::new(3).unwrap();
            parameters.cryptarchia.slot_activation_coeff =
                NonNegativeRatio::new(1, 2.try_into().unwrap())
                    .try_into()
                    .unwrap();
            parameters.cryptarchia.uncle_reference_window_in_block = 1;
        })
        .expect("The changed deployment must be valid.");
    config
}
