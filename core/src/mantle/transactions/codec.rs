use lb_binary_codec::canonical::BinaryEncode as _;
use lb_groth16::COMPRESSED_PROOF_SIZE;
use lb_key_management_system_keys::keys::ED25519_SIGNATURE_SIZE;

use crate::{
    mantle::{
        OpRef,
        gas::ThresholdSource as _,
        transactions::{
            thresholds::RunningThresholds,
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
        (RunningThresholds::new(context), 0),
        |(mut thresholds, total), op| {
            let proof_size = match op {
                // Ed25519SigProof = Ed25519Signature
                OpRef::ChannelInscribe(_) => ED25519_SIGNATURE_SIZE,

                // ChannelMultiSigProof
                //
                // The ledger enforces exactly `configuration_threshold` proofs,
                // which is 0 for a channel that does not exist yet.
                OpRef::ChannelConfig(operation) => calculate_channel_multi_sig_proof_byte_size(
                    thresholds.configuration_threshold(&operation.channel()),
                ),

                // ZkAndEd25519SigsProof = ZkSignature Ed25519Signature
                OpRef::SDPDeclare(_) => COMPRESSED_PROOF_SIZE + ED25519_SIGNATURE_SIZE,

                // ZkSigProof = ZkSignature = ProofOfClaimProof = Groth16
                OpRef::SDPWithdraw(_)
                | OpRef::SDPActive(_)
                | OpRef::LeaderClaim(_)
                | OpRef::Transfer(_)
                | OpRef::ChannelDeposit(_) => COMPRESSED_PROOF_SIZE,

                // ChannelMultiSigProof
                OpRef::ChannelWithdraw(operation) => calculate_channel_multi_sig_proof_byte_size(
                    thresholds.transfer_threshold(&operation.channel_id),
                ),

                // ChannelMultiSigProof
                OpRef::ChannelTransfer(operation) => calculate_channel_multi_sig_proof_byte_size(
                    thresholds.transfer_threshold(&operation.channel_id),
                ),

                OpRef::ClaimPowReward(_) => 0, // no proof
            };
            thresholds.apply(*op);
            (thresholds, total + proof_size)
        },
    );

    encoded_ops_size + ops_proofs_size
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use lb_binary_codec::canonical::{
        BinaryDecode as _, CodecExamples as _, DecodeError, decode_fixture_hex,
    };
    use lb_groth16::Fr;
    use lb_utils::bounded::BoundedError;

    use super::*;
    use crate::mantle::{
        Note, NoteId, Op, OpProof,
        fixtures::{
            ops::op_values::{
                CHANNEL_CONFIG, CHANNEL_CONFIG_HEX, CHANNEL_TRANSFER, CHANNEL_TRANSFER_HEX,
                CHANNEL_WITHDRAW, CHANNEL_WITHDRAW_HEX, CLAIM_POW_REWARD, CLAIM_POW_REWARD_HEX,
                DEPOSIT, DEPOSIT_HEX, EMPTY_COLUMN_HEX, FORK_DIGEST, FORK_DIGEST_HEX, INSCRIPTION,
                INSCRIPTION_HEX, INSCRIPTION_PAYLOAD_HEX, LEADER_CLAIM, LEADER_CLAIM_HEX,
                SDP_ACTIVE, SDP_ACTIVE_HEX, SDP_DECLARE, SDP_DECLARE_HEX, SDP_WITHDRAW,
                SDP_WITHDRAW_HEX, TRANSFER, TRANSFER_HEX,
            },
            proofs::proof_values::{
                ED25519_SIG, ED25519_SIG_HEX, POC_HEX, ZK_AND_ED25519_SIGS_HEX, ZK_SIG, ZK_SIG_HEX,
            },
        },
        gas::test_utils::GAS_PROFILE,
        ledger::{BoundedInputs, BoundedOutputs, Outputs, verification_mode::StandardMode},
        ops::{
            channel::{
                channel_transfer::ChannelTransferOp,
                deposit::Metadata,
                inscribe::{Inscription, InscriptionOp},
                withdraw::ChannelWithdrawOp,
            },
            transfer::TransferOp,
        },
        transactions::{GasPrices, OpProofs, Ops, SignedOps, TxList, states::Unverified},
    };

    // Both the empty and single-operation transactions have a one-byte count.
    const TRANSACTION_PREFIX_BYTES: usize = FORK_DIGEST_HEX.len() / 2 + EMPTY_COLUMN_HEX.len() / 2;

    #[test]
    fn minimum_signed_transaction_size_matches_fixtures() {
        let gas_context = OpsGasContext::new(
            [CHANNEL_WITHDRAW.channel_id, CHANNEL_TRANSFER.channel_id]
                .map(|channel| (channel, 2))
                .into(),
            [(CHANNEL_CONFIG.channel(), 2)].into(),
            GasPrices::new(0, 0),
            GAS_PROFILE,
        );
        for fixture in SignedOps::<Unverified, StandardMode>::fixtures() {
            assert_eq!(
                minimum_signed_transaction_size(&fixture.value.op_refs(), &gas_context),
                fixture.bytes.len(),
            );
        }
    }

    #[test]
    fn minimum_signed_transaction_size_counts_each_proof_type() {
        let gas_context = OpsGasContext::new(
            [
                (CHANNEL_WITHDRAW.channel_id, 1),
                (CHANNEL_TRANSFER.channel_id, 2),
            ]
            .into(),
            HashMap::new(),
            GasPrices::new(0, 0),
            GAS_PROFILE,
        );
        for (op, op_hex, proof_bytes) in [
            (
                Op::Transfer(TRANSFER.clone()),
                TRANSFER_HEX,
                ZK_SIG_HEX.len() / 2,
            ),
            (
                Op::ChannelConfig(CHANNEL_CONFIG.clone()),
                CHANNEL_CONFIG_HEX,
                2,
            ),
            (
                Op::ChannelInscribe(INSCRIPTION.clone()),
                INSCRIPTION_HEX,
                ED25519_SIG_HEX.len() / 2,
            ),
            (
                Op::ChannelDeposit(DEPOSIT.clone()),
                DEPOSIT_HEX,
                ZK_SIG_HEX.len() / 2,
            ),
            (
                Op::ChannelWithdraw(CHANNEL_WITHDRAW.clone()),
                CHANNEL_WITHDRAW_HEX,
                2 + 66,
            ),
            (
                Op::ChannelTransfer(CHANNEL_TRANSFER.clone()),
                CHANNEL_TRANSFER_HEX,
                2 + 2 * 66,
            ),
            (
                Op::SDPDeclare(SDP_DECLARE.clone()),
                SDP_DECLARE_HEX,
                ZK_AND_ED25519_SIGS_HEX.len() / 2,
            ),
            (
                Op::SDPWithdraw(*SDP_WITHDRAW),
                SDP_WITHDRAW_HEX,
                ZK_SIG_HEX.len() / 2,
            ),
            (
                Op::SDPActive(SDP_ACTIVE.clone()),
                SDP_ACTIVE_HEX,
                ZK_SIG_HEX.len() / 2,
            ),
            (
                Op::LeaderClaim(LEADER_CLAIM.clone()),
                LEADER_CLAIM_HEX,
                POC_HEX.len() / 2,
            ),
            (
                Op::ClaimPowReward(CLAIM_POW_REWARD.clone()),
                CLAIM_POW_REWARD_HEX,
                0,
            ),
        ] {
            let tx = Ops::new(FORK_DIGEST, [op]);
            assert_eq!(
                minimum_signed_transaction_size(&tx.by_ref(), &gas_context),
                TRANSACTION_PREFIX_BYTES + op_hex.len() / 2 + proof_bytes,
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
        let withdraw = Op::ChannelWithdraw(ChannelWithdrawOp {
            channel_id: channel,
            ..CHANNEL_WITHDRAW.clone()
        });
        let transfer = Op::ChannelTransfer(ChannelTransferOp {
            channel_id: channel,
            ..CHANNEL_TRANSFER.clone()
        });
        let config = Op::ChannelConfig(CHANNEL_CONFIG.clone());

        // A multisig has a two-byte count and 66 bytes per indexed signature.
        // The configuration fixture sets the configuration and transfer
        // thresholds to 2 and 22.
        let cases = [
            (
                OpsGasContext::new(
                    HashMap::new(),
                    HashMap::new(),
                    GasPrices::new(0, 0),
                    GAS_PROFILE,
                ),
                1,
                1,
            ),
            (
                OpsGasContext::new(
                    [(channel, 3)].into(),
                    [(channel, 4)].into(),
                    GasPrices::new(0, 0),
                    GAS_PROFILE,
                ),
                3,
                4,
            ),
        ];
        for (context, transfer_before, config_before) in cases {
            let mut expected_size = TRANSACTION_PREFIX_BYTES;
            let mut tx = Ops::new(FORK_DIGEST, TxList::empty());
            for (operation, op_hex, proof_bytes) in [
                (inscribe.clone(), INSCRIPTION_HEX, ED25519_SIG_HEX.len() / 2),
                (
                    withdraw.clone(),
                    CHANNEL_WITHDRAW_HEX,
                    2 + transfer_before * 66,
                ),
                (config.clone(), CHANNEL_CONFIG_HEX, 2 + config_before * 66),
                (transfer.clone(), CHANNEL_TRANSFER_HEX, 2 + 22 * 66),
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
        let gas_context = OpsGasContext::new(
            HashMap::new(),
            HashMap::new(),
            GasPrices::new(0, 0),
            GAS_PROFILE,
        );
        let fixed_bytes = TRANSACTION_PREFIX_BYTES
            + (INSCRIPTION_HEX.len()
                + DEPOSIT_HEX.len()
                + ED25519_SIG_HEX.len()
                + ZK_SIG_HEX.len())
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
                OpProof::Ed25519Sig(*ED25519_SIG),
                OpProof::ZkSig(ZK_SIG.clone()),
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
        let note = Note::new(2, Fr::from(3u64).into());
        let inputs =
            BoundedInputs::try_from_iter((0..u8::MAX).map(|i| NoteId(Fr::from(u64::from(i)))))
                .unwrap();
        let outputs = BoundedOutputs::from([note; u8::MAX as usize]);
        let transfer = TransferOp::new(inputs.into(), Outputs::new(outputs));
        let mut wire = vec![u8::MAX];
        for index in 0..u8::MAX {
            let mut note_id = [0; 32];
            note_id[0] = index;
            wire.extend_from_slice(&note_id);
        }
        wire.push(u8::MAX);
        let note_bytes = decode_fixture_hex(
            "02000000000000000300000000000000000000000000000000000000000000000000000000000000",
        );
        wire.extend(note_bytes.repeat(count));
        assert_eq!(TransferOp::decode_all(&wire, &()).unwrap(), transfer);
        assert_eq!(transfer.encode_to_vec(), wire);

        let context = OpsGasContext::new(
            HashMap::new(),
            HashMap::new(),
            GasPrices::new(0, 0),
            GAS_PROFILE,
        );
        let tx = Ops::new(FORK_DIGEST, [Op::Transfer(transfer)]);
        assert_eq!(
            minimum_signed_transaction_size(&tx.by_ref(), &context),
            TRANSACTION_PREFIX_BYTES + 1 + wire.len() + ZK_SIG_HEX.len() / 2,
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
        let data = vec![0x42; MAX_INSCRIPTION_SIZE as usize];
        let mut wire = decode_fixture_hex(INSCRIPTION_PAYLOAD_HEX);
        // Replace the length and payload between the channel and parent IDs.
        wire.splice(
            32..36 + INSCRIPTION.inscription.len(),
            MAX_INSCRIPTION_SIZE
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
