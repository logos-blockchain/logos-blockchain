use lb_binary_codec::canonical::BinaryEncode as _;
use lb_groth16::COMPRESSED_PROOF_SIZE;
use lb_key_management_system_keys::keys::ED25519_SIGNATURE_SIZE;

use crate::{
    mantle::{
        OpRef,
        gas::ThresholdSource as _,
        ops::{ChannelInscribeProof, zk_channel::prove::ZkChannelProveProof},
        transactions::{
            thresholds::TxGasState,
            tx_list::{OpRefs, ops::OpsGasContext},
        },
    },
    proofs::channel_multi_sig_proof::codec::calculate_channel_multi_sig_proof_byte_size,
};

/// Predicts the minimum encoded size of the transaction once signed.
///
/// Proof sizes are fixed per op type or dictated by the channel thresholds
/// the ledger enforces, a channel-creating `ChannelConfig` being verified
/// against a threshold of 0.
#[must_use]
pub fn minimum_signed_transaction_size(op_refs: &OpRefs<'_>, context: &OpsGasContext) -> usize {
    let encoded_ops_size = op_refs.encoded_length();

    let (_, ops_proofs_size) = op_refs.iter().fold(
        (TxGasState::new(context), 0usize),
        |(mut thresholds, total), op| {
            let proof_size = match op {
                // ChannelInscribeOpProof = Ed25519Signature *ZkTransfer
                OpRef::ChannelInscribe(operation) => {
                    ChannelInscribeProof::encoded_length_for(operation)
                }

                // ZkChannelProveOpProof = *ZkTransfer Groth16Proof
                OpRef::ZkChannelProve(operation) => {
                    ZkChannelProveProof::encoded_length_for(operation)
                }

                // ChannelMultiSigProof
                //
                // The ledger enforces exactly `configuration_threshold` proofs,
                // which is 0 for a channel that does not exist yet.
                OpRef::ChannelConfig(operation) => calculate_channel_multi_sig_proof_byte_size(
                    thresholds.configuration_threshold(&operation.channel()),
                ),

                // ZkTransferAndEd25519SigProof = ZkTransfer Ed25519Signature
                OpRef::SDPDeclare(_) | OpRef::SDPWithdraw(_) => {
                    COMPRESSED_PROOF_SIZE + ED25519_SIGNATURE_SIZE
                }

                // Ed25519SigProof = Ed25519Signature
                OpRef::SDPActive(_) | OpRef::ZkChannelInscribe(_) => ED25519_SIGNATURE_SIZE,

                // ZkTransferProof = ZkTransfer = Groth16Proof
                OpRef::Transfer(_)
                | OpRef::ChannelDeposit(_)
                | OpRef::ChannelWithdraw(_)
                | OpRef::ZkChannelDeposit(_) => COMPRESSED_PROOF_SIZE,

                OpRef::ClaimPowReward(_) | OpRef::ZkChannelCreate(_) => 0, // no proof
            };
            thresholds.apply(*op);
            (thresholds, total.strict_add(proof_size))
        },
    );

    encoded_ops_size.strict_add(ops_proofs_size)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use ark_ff::{AdditiveGroup as _, Field as _};
    use lb_binary_codec::canonical::{
        BinaryDecode as _, CodecExamples as _, DecodeError, decode_fixture_hex,
    };
    use lb_groth16::Fr;
    use lb_key_management_system_keys::keys::Ed25519Signature;
    use lb_utils::bounded::BoundedError;

    use super::*;
    use crate::mantle::{
        Op, OpProof,
        fixtures::{
            ops::op_values::{
                CHANNEL_CONFIG, CHANNEL_CONFIG_HEX, CHANNEL_WITHDRAW, CHANNEL_WITHDRAW_HEX,
                CLAIM_POW_REWARD, CLAIM_POW_REWARD_HEX, DEPOSIT, DEPOSIT_HEX, EMPTY_COLUMN_HEX,
                FORK_DIGEST, FORK_DIGEST_HEX, INSCRIPTION, INSCRIPTION_HEX,
                INSCRIPTION_PAYLOAD_HEX, SDP_ACTIVE, SDP_ACTIVE_HEX, SDP_DECLARE, SDP_DECLARE_HEX,
                SDP_WITHDRAW, SDP_WITHDRAW_HEX, TRANSFER, TRANSFER_HEX, ZK_CHANNEL_CREATE,
                ZK_CHANNEL_CREATE_PAYLOAD_HEX, ZK_CHANNEL_DEPOSIT, ZK_CHANNEL_DEPOSIT_PAYLOAD_HEX,
                ZK_CHANNEL_INSCRIBE, ZK_CHANNEL_INSCRIBE_PAYLOAD_HEX, ZK_CHANNEL_PROVE,
                ZK_CHANNEL_PROVE_PAYLOAD_HEX,
            },
            proofs::proof_values::{
                CHANNEL_INSCRIBE_PROOF, CHANNEL_INSCRIBE_PROOF_HEX, ED25519_SIG_HEX,
                ZK_AND_ED25519_SIGS_HEX, ZK_TRANSFER, ZK_TRANSFER_HEX,
            },
        },
        gas::test_utils::GAS_PROFILE,
        ledger::verification_mode::StandardMode,
        notes::{InputNullifiers, NoteCommitment, NoteNullifier, OutputCommitments},
        ops::{
            ZkTransferProof,
            channel::{
                ChannelId,
                deposit::Metadata,
                inscribe::{Inscription, InscriptionOp, MiniBlock, Step},
            },
            op_proof::samples::SampleProof as _,
            transfer::TransferOp,
        },
        transactions::{GasPrices, OpProofs, Ops, SignedOps, TxList, states::Unverified},
    };

    // Both the empty and single-operation transactions have a one-byte count.
    const TRANSACTION_PREFIX_BYTES: usize = FORK_DIGEST_HEX.len() / 2 + EMPTY_COLUMN_HEX.len() / 2;

    fn context(configuration_thresholds: HashMap<ChannelId, u16>) -> OpsGasContext {
        OpsGasContext::new(configuration_thresholds, GasPrices::new(0, 0), GAS_PROFILE)
    }

    #[test]
    fn minimum_signed_transaction_size_matches_fixtures() {
        let gas_context = context([(CHANNEL_CONFIG.channel(), 2)].into());
        for fixture in SignedOps::<Unverified, StandardMode>::fixtures() {
            assert_eq!(
                minimum_signed_transaction_size(&fixture.value.op_refs(), &gas_context),
                fixture.bytes.len(),
            );
        }
    }

    #[test]
    fn minimum_signed_transaction_size_counts_each_proof_type() {
        let gas_context = context(HashMap::new());
        // An operation without a full vector is its opcode and its payload.
        let zk_channel_op_bytes = |payload_hex: &str| 1 + payload_hex.len() / 2;
        for (op, op_bytes, proof_bytes) in [
            (
                Op::Transfer(TRANSFER.clone()),
                TRANSFER_HEX.len() / 2,
                ZK_TRANSFER_HEX.len() / 2,
            ),
            (
                Op::ChannelConfig(CHANNEL_CONFIG.clone()),
                CHANNEL_CONFIG_HEX.len() / 2,
                2,
            ),
            (
                Op::ChannelInscribe(INSCRIPTION.clone()),
                INSCRIPTION_HEX.len() / 2,
                CHANNEL_INSCRIBE_PROOF_HEX.len() / 2,
            ),
            (
                Op::ChannelDeposit(DEPOSIT.clone()),
                DEPOSIT_HEX.len() / 2,
                ZK_TRANSFER_HEX.len() / 2,
            ),
            (
                Op::ChannelWithdraw(CHANNEL_WITHDRAW.clone()),
                CHANNEL_WITHDRAW_HEX.len() / 2,
                ZK_TRANSFER_HEX.len() / 2,
            ),
            (
                Op::SDPDeclare(SDP_DECLARE.clone()),
                SDP_DECLARE_HEX.len() / 2,
                ZK_AND_ED25519_SIGS_HEX.len() / 2,
            ),
            (
                Op::SDPWithdraw(SDP_WITHDRAW.clone()),
                SDP_WITHDRAW_HEX.len() / 2,
                ZK_AND_ED25519_SIGS_HEX.len() / 2,
            ),
            (
                Op::SDPActive(SDP_ACTIVE.clone()),
                SDP_ACTIVE_HEX.len() / 2,
                ED25519_SIG_HEX.len() / 2,
            ),
            (
                Op::ClaimPowReward(CLAIM_POW_REWARD.clone()),
                CLAIM_POW_REWARD_HEX.len() / 2,
                0,
            ),
            (
                Op::ZkChannelCreate(ZK_CHANNEL_CREATE.clone()),
                zk_channel_op_bytes(ZK_CHANNEL_CREATE_PAYLOAD_HEX),
                0,
            ),
            (
                Op::ZkChannelInscribe(ZK_CHANNEL_INSCRIBE.clone()),
                zk_channel_op_bytes(ZK_CHANNEL_INSCRIBE_PAYLOAD_HEX),
                ED25519_SIG_HEX.len() / 2,
            ),
            (
                Op::ZkChannelDeposit(ZK_CHANNEL_DEPOSIT.clone()),
                zk_channel_op_bytes(ZK_CHANNEL_DEPOSIT_PAYLOAD_HEX),
                ZK_TRANSFER_HEX.len() / 2,
            ),
            // One ZK transfer for its one transfer, and the proof of its state
            // transition.
            (
                Op::ZkChannelProve(ZK_CHANNEL_PROVE.clone()),
                zk_channel_op_bytes(ZK_CHANNEL_PROVE_PAYLOAD_HEX),
                2 * ZK_TRANSFER_HEX.len() / 2,
            ),
        ] {
            let tx = Ops::new(FORK_DIGEST, [op]);
            assert_eq!(
                minimum_signed_transaction_size(&tx.by_ref(), &gas_context),
                TRANSACTION_PREFIX_BYTES + op_bytes + proof_bytes,
                "operation {:?}",
                tx.iter().next().unwrap(),
            );
        }
    }

    #[test]
    fn minimum_signed_transaction_size_uses_thresholds_in_operation_order() {
        let channel = CHANNEL_CONFIG.channel();
        let inscribe = Op::ChannelInscribe(InscriptionOp {
            channel_id: channel,
            ..INSCRIPTION.clone()
        });
        let config = Op::ChannelConfig(CHANNEL_CONFIG.clone());

        // A multisig has a two-byte count and 66 bytes per indexed signature.
        // The configuration fixture sets the configuration threshold to 2, and
        // an inscription leaves the thresholds as they are.
        for (context, config_before) in [
            (context(HashMap::new()), 0),
            (context([(channel, 3)].into()), 3),
        ] {
            let mut expected_size = TRANSACTION_PREFIX_BYTES;
            let mut tx = Ops::new(FORK_DIGEST, TxList::empty());
            for (operation, op_hex, proof_bytes) in [
                (
                    inscribe.clone(),
                    INSCRIPTION_HEX,
                    CHANNEL_INSCRIBE_PROOF_HEX.len() / 2,
                ),
                (config.clone(), CHANNEL_CONFIG_HEX, 2 + config_before * 66),
                (
                    inscribe.clone(),
                    INSCRIPTION_HEX,
                    CHANNEL_INSCRIBE_PROOF_HEX.len() / 2,
                ),
                (config.clone(), CHANNEL_CONFIG_HEX, 2 + 2 * 66),
            ] {
                tx.try_push(operation).unwrap();
                expected_size += op_hex.len() / 2 + proof_bytes;
                assert_eq!(
                    minimum_signed_transaction_size(&tx.by_ref(), &context),
                    expected_size,
                    "operation {}",
                    tx.len()
                );
            }
        }
    }

    #[test]
    fn minimum_signed_transaction_size_tracks_large_variable_payloads() {
        const LARGE_PAYLOAD_SIZE: usize = 1_835_008;
        let gas_context = context(HashMap::new());
        let fixed_bytes = TRANSACTION_PREFIX_BYTES
            + (INSCRIPTION_HEX.len()
                + DEPOSIT_HEX.len()
                + CHANNEL_INSCRIBE_PROOF_HEX.len()
                + ZK_TRANSFER_HEX.len())
                / 2
            - INSCRIPTION.inscription.len()
            - DEPOSIT.metadata.len();
        for (inscription_size, metadata_size) in [
            (0, 0),
            (256, 0),
            (0, 256),
            (LARGE_PAYLOAD_SIZE, 17),
            (17, LARGE_PAYLOAD_SIZE),
        ] {
            let inscription = InscriptionOp {
                inscription: Inscription::new_unchecked(vec![0xAB; inscription_size]),
                ..INSCRIPTION.clone()
            };
            let mut deposit = DEPOSIT.clone();
            deposit.metadata = Metadata::new_unchecked(vec![0xCD; metadata_size]);
            let ops = Ops::new(
                FORK_DIGEST,
                [
                    Op::ChannelInscribe(inscription),
                    Op::ChannelDeposit(deposit),
                ],
            );
            let expected_size = fixed_bytes + inscription_size + metadata_size;
            let case =
                format!("inscription size {inscription_size}, metadata size {metadata_size}");
            assert_eq!(
                minimum_signed_transaction_size(&ops.by_ref(), &gas_context),
                expected_size,
                "predicted size for {case}",
            );

            let proofs = OpProofs::from([
                OpProof::ChannelInscribe(CHANNEL_INSCRIBE_PROOF.clone()),
                OpProof::ZkTransfer(*ZK_TRANSFER),
            ]);
            let tx = SignedOps::<Unverified, StandardMode>::from_parts(ops, proofs).unwrap();
            let encoded = tx.encode();
            assert_eq!(encoded.len(), expected_size, "encoded size for {case}");
            let decoded = SignedOps::decode_all(&encoded, &u32::MAX)
                .unwrap_or_else(|error| panic!("decoding failed for {case}: {error}"));
            assert!(decoded == tx, "decoded transaction differs for {case}");
        }
    }

    #[test]
    fn minimum_size_counts_one_zk_transfer_per_step() {
        let step = Step {
            inputs: [NoteNullifier(Fr::ONE)].into(),
            outputs: OutputCommitments::default(),
            commitment_merkle_root: Fr::ZERO,
            inscription: Inscription::default(),
        };
        let ops = Ops::new(
            FORK_DIGEST,
            [Op::ChannelInscribe(InscriptionOp {
                mini_blocks: [MiniBlock::from([step.clone(), step])].into(),
                ..InscriptionOp::sample()
            })],
        );
        let proof = ChannelInscribeProof::new(
            Ed25519Signature::zero(),
            vec![ZkTransferProof::sample(), ZkTransferProof::sample()],
        );
        let signed = SignedOps::<Unverified, StandardMode>::from_parts(
            ops.clone(),
            OpProofs::from([OpProof::ChannelInscribe(proof)]),
        )
        .unwrap();
        assert_eq!(
            minimum_signed_transaction_size(
                &ops.by_ref(),
                &OpsGasContext::new(HashMap::new(), GasPrices::new(0, 0), GAS_PROFILE)
            ),
            signed.encode().len()
        );
    }

    #[test]
    fn transaction_operation_count_accepts_a_full_one_byte_column() {
        let op = Op::ClaimPowReward(CLAIM_POW_REWARD.clone());
        let max_count = usize::from(u8::MAX);
        let mut operations = TxList::try_from(vec![op.clone(); max_count]).unwrap();
        assert_eq!(
            operations.try_push(op),
            Err(BoundedError::TooManyItems {
                count: max_count + 1,
                max: max_count
            }),
        );
        let tx = Ops::new(FORK_DIGEST, operations);
        let prefix = decode_fixture_hex(FORK_DIGEST_HEX);
        assert!(matches!(
            Ops::decode_all(&prefix, &0),
            Err(DecodeError::UnexpectedEnd { .. })
        ));
        let mut wire = prefix;
        wire.push(u8::MAX);
        assert!(matches!(
            Ops::decode_all(&wire, &0),
            Err(DecodeError::UnexpectedEnd { .. })
        ));
        wire.extend(decode_fixture_hex(CLAIM_POW_REWARD_HEX).repeat(max_count));
        assert_eq!(Ops::decode_all(&wire, &0).unwrap(), tx);
        assert_eq!(tx.encode_to_vec(), wire);
    }

    #[test]
    fn transfer_accepts_full_one_byte_input_and_output_columns() {
        let count = usize::from(u8::MAX);
        let inputs =
            InputNullifiers::try_from_iter((0..u8::MAX).map(|i| NoteNullifier(Fr::from(i))))
                .unwrap();
        let outputs =
            OutputCommitments::try_from(vec![NoteCommitment(Fr::from(3u64)); count]).unwrap();
        let transfer = TransferOp::new(inputs, outputs, Fr::ZERO, 0);
        let mut wire = vec![u8::MAX];
        for index in 0..u8::MAX {
            let mut nullifier = [0; 32];
            nullifier[0] = index;
            wire.extend_from_slice(&nullifier);
        }
        wire.push(u8::MAX);
        let mut commitment = [0; 32];
        commitment[0] = 3;
        wire.extend(commitment.repeat(count));
        // The commitment Merkle root and the excess value.
        wire.extend([0; 32 + 8]);
        assert_eq!(TransferOp::decode_all(&wire, &()).unwrap(), transfer);
        assert_eq!(transfer.encode_to_vec(), wire);

        let tx = Ops::new(FORK_DIGEST, [Op::Transfer(transfer)]);
        assert_eq!(
            minimum_signed_transaction_size(&tx.by_ref(), &context(HashMap::new())),
            TRANSACTION_PREFIX_BYTES + 1 + wire.len() + ZK_TRANSFER_HEX.len() / 2,
        );
    }

    // The era limit used for these direct operation checks.
    const MAX_INSCRIPTION_SIZE: u32 = 1_024;

    #[test]
    fn test_decode_reject_oversized_inscription() {
        let mut wire = vec![0x42; 32];
        wire.extend_from_slice(&(MAX_INSCRIPTION_SIZE + 1).to_le_bytes());
        assert!(matches!(
            InscriptionOp::decode_all(&wire, &MAX_INSCRIPTION_SIZE),
            Err(DecodeError::LengthOutOfBounds {
                len: 1_025,
                max: 1_024,
                ..
            }),
        ));
    }

    #[test]
    fn test_decode_accept_max_inscription_size() {
        // The era limit holds the inscription and the inscriptions of its
        // steps together.
        let steps_inscriptions = INSCRIPTION.inscriptions_len() - INSCRIPTION.inscription.len();
        let data = vec![0x42; MAX_INSCRIPTION_SIZE as usize - steps_inscriptions];
        let mut wire = decode_fixture_hex(INSCRIPTION_PAYLOAD_HEX);
        // Replace the length and payload between the channel and parent IDs.
        wire.splice(
            32..36 + INSCRIPTION.inscription.len(),
            u32::try_from(data.len())
                .unwrap()
                .to_le_bytes()
                .into_iter()
                .chain(data.iter().copied()),
        );
        let inscription = InscriptionOp {
            inscription: Inscription::new_unchecked(data),
            ..INSCRIPTION.clone()
        };
        assert_eq!(
            InscriptionOp::decode_all(&wire, &MAX_INSCRIPTION_SIZE).unwrap(),
            inscription,
        );
    }
}
