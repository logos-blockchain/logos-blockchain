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
    use std::{collections::HashMap, num::NonZero};

    use ark_ff::AdditiveGroup as _;
    use lb_binary_codec::canonical::{BinaryDecode as _, DecodeError};
    use lb_blend_proofs::{
        quota::{PROOF_OF_QUOTA_SIZE, VerifiedProofOfQuota},
        selection::VerifiedProofOfSelection,
    };
    use lb_groth16::{CompressedGroth16Proof, Fr};
    use lb_key_management_system_keys::keys::{Ed25519Key, Ed25519Signature, ZkKey, ZkPublicKey};
    use lb_utils::bounded::BoundedError;
    use multiaddr::Multiaddr;
    use num_bigint::BigUint;

    use super::*;
    use crate::{
        mantle::{
            Note, NoteId, Op, OpProof, Utxo,
            fixtures::{ops::op_values::FORK_DIGEST, proofs::proof_values::ZK_SIG},
            gas::test_utils::GAS_PROFILE,
            ledger::{
                BoundedInputs, BoundedOutputs, Inputs, Outputs, verification_mode::StandardMode,
            },
            ops::{
                ZkAndEd25519Proof,
                channel::{
                    ChannelId, MsgId,
                    config::ChannelConfigOp,
                    deposit::{DepositOp, Metadata},
                    inscribe::{Inscription, InscriptionOp},
                    withdraw::ChannelWithdrawOp,
                },
                leader_claim::{LeaderClaimOp, RewardsRoot, VoucherNullifier},
                sdp::{SDPActiveOp, SDPDeclareOp, SDPWithdrawOp},
                transfer::TransferOp,
            },
            traits::{Hashable as _, MantleTx as _},
            transactions::{GasPrices, OpProofs, SignedOps, TxList, tx_list::Ops},
        },
        proofs::{
            channel_multi_sig_proof::{ChannelMultiSigProof, IndexedSignatures},
            leader_claim_proof::Groth16LeaderClaimProof,
        },
        sdp::{
            ActivityMetadata, DeclarationId, Locator, MAX_LOCATOR_BYTE_SIZE, Nonce, ProviderId,
            ServiceType, blend::ActivityProof,
        },
    };

    fn dbg_test_vector(actual: &str, expected: &str) {
        println!("{:32} {:32}", "actual", "expected");
        for (actual_chunk, expected_chunk) in actual
            .chars()
            .collect::<Vec<_>>()
            .chunks(32)
            .map(String::from_iter)
            .zip(
                expected
                    .chars()
                    .collect::<Vec<_>>()
                    .chunks(32)
                    .map(String::from_iter),
            )
        {
            println!(
                "{actual_chunk:32} {expected_chunk:32} {}",
                if actual_chunk == expected_chunk {
                    "same"
                } else {
                    "different"
                }
            );
        }
    }

    #[test]
    fn test_decode_signed_mantle_tx_with_inscribe() {
        let signing_key = Ed25519Key::from_bytes(&[4u8; 32]);
        let tx = Ops::new(
            FORK_DIGEST,
            [Op::ChannelInscribe(InscriptionOp {
                channel_id: ChannelId::from([0xAA; 32]),
                inscription: Inscription::new_unchecked(b"hello".to_vec()),
                parent: MsgId::from([0xBB; 32]),
                signer: signing_key.public_key().into_unverified(),
            })],
        );

        let tx_hash = tx.hash();
        let inscribe_sig =
            OpProof::Ed25519Sig(signing_key.sign_payload(tx_hash.as_signing_bytes()));
        let op_proofs = OpProofs::from([inscribe_sig]);
        let signed_tx = SignedOps::<_, StandardMode>::from_parts(tx, op_proofs).unwrap();

        #[expect(
            clippy::string_add,
            reason = "Recommended String::push_str does not support chaining"
        )]
        let test_vector = String::new()
            + "1111111111111111111111111111111111111111111111111111111111111111" // ForkDigest (32Byte)
            + "01"                                                               // OpCount
            + "11"                                                               // OpCode
            + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" // ChannelID (32Byte)
            + "05000000"                                                         // InscriptionLength
            + "68656c6c6f"                                                       // Inscription
            + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" // Parent (32Byte)
            + "ca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c" // Signer (32Byte)
            + "8f88bb21e98b642d9407ec6d7502ba3e383d31e22e042c1427e999cc824e46a4" // Signature (64Byte)
            + "887c4fa622d60790c3c4162eb51e3a06ba21ef6d389a37c6ad8f315e6b218206";

        // ENCODING
        let encoded = hex::encode(signed_tx.encode());
        if encoded != test_vector {
            dbg_test_vector(&encoded, &test_vector);
            assert_eq!(encoded, test_vector);
        }

        // DECODING
        let test_vector_bytes = hex::decode(test_vector).unwrap();
        let (remaining, decoded_tx) = SignedOps::decode(&test_vector_bytes, &u32::MAX).unwrap();
        assert_eq!(remaining, b"");
        assert_eq!(decoded_tx, signed_tx);
    }
    #[test]
    fn test_decode_signed_mantle_tx_with_multiple_ops() {
        let signing_key = Ed25519Key::from_bytes(&[4u8; 32]);
        let tx = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![
                Op::ChannelInscribe(InscriptionOp {
                    channel_id: ChannelId::from([0x11; 32]),
                    inscription: Inscription::new_unchecked(b"first".to_vec()),
                    parent: MsgId::from([0x00; 32]),
                    signer: signing_key.public_key().into_unverified(),
                }),
                Op::ChannelConfig(
                    ChannelConfigOp::new(
                        ChannelId::from([0x22; 32]),
                        MsgId::from([0x33; 32]),
                        signing_key.public_key().into(),
                        1.into(),
                        2.into(),
                        NonZero::<u16>::MIN,
                        NonZero::new(4).unwrap(),
                    )
                    .unwrap(),
                ),
            ]),
        );

        let tx_hash = tx.hash();
        let sig = signing_key.sign_payload(tx_hash.as_signing_bytes());

        // ChannelConfig creates the channel just-in-time, so no signatures are
        // required for validation — empty proof is well-formed.
        let config_proof = ChannelMultiSigProof::empty();

        // Encode and decode roundtrip test (no hardcoded test vector since
        // signatures are deterministic)
        let op_proofs = OpProofs::from([
            OpProof::Ed25519Sig(sig),
            OpProof::ChannelMultiSigProof(config_proof),
        ]);
        let signed_tx = SignedOps::<_, StandardMode>::from_parts(tx, op_proofs).unwrap();

        let encoded = signed_tx.encode();
        let (remaining, decoded_tx) = SignedOps::decode(&encoded, &u32::MAX).unwrap();
        assert_eq!(remaining, b"");
        assert_eq!(decoded_tx, signed_tx);
    }

    #[tokio::test]
    async fn test_large_payload_encoding_decoding() {
        // Test payload sizes from 512kB up to 2MiB in 512kB increments
        const MAX_SIZE: usize = 2 * 1024 * 1024;
        const CHUNK_SIZE: usize = MAX_SIZE / 10;

        let signing_key = Ed25519Key::from_bytes(&[1; 32]);

        let mut tasks = Vec::new();

        for payload_size in (CHUNK_SIZE..=MAX_SIZE).step_by(CHUNK_SIZE) {
            let signing_key = signing_key.clone();

            let task = tokio::task::spawn(async move {
                let large_inscription = Inscription::new_unchecked(vec![0xAB; payload_size]);

                let inscribe_op = InscriptionOp {
                    channel_id: ChannelId::from([0xAA; 32]),
                    inscription: large_inscription,
                    parent: MsgId::from([0xBB; 32]),
                    signer: signing_key.public_key().into_unverified(),
                };

                let tx = Ops::new(
                    FORK_DIGEST,
                    TxList::new_unchecked(vec![Op::ChannelInscribe(inscribe_op)]),
                );

                let tx_hash = tx.hash();
                let op_sig = signing_key.sign_payload(tx_hash.as_signing_bytes());
                let op_proofs = OpProofs::from([OpProof::Ed25519Sig(op_sig)]);
                let signed_ops = SignedOps::<_, StandardMode>::from_parts(tx, op_proofs).unwrap();

                let encoded = signed_ops.encode();

                let gas_context = OpsGasContext::new(
                    HashMap::new(),
                    HashMap::new(),
                    GasPrices::new(0, 0),
                    GAS_PROFILE,
                );
                let predicted_size =
                    minimum_signed_transaction_size(&signed_ops.op_refs(), &gas_context);
                assert_eq!(
                    predicted_size,
                    encoded.len(),
                    "Size mismatch at payload size {payload_size}",
                );

                let (remaining, decoded_tx) = SignedOps::decode(&encoded, &u32::MAX)
                    .unwrap_or_else(|_| panic!("Failed to decode at payload size {payload_size}"));

                assert!(
                    remaining.is_empty(),
                    "Unexpected remaining bytes at payload size {payload_size}",
                );
                assert_eq!(
                    decoded_tx, signed_ops,
                    "Roundtrip mismatch at payload size {payload_size}",
                );
            });

            tasks.push(task);
        }

        // Wait for all tasks to complete
        for task in tasks {
            task.await.unwrap();
        }
    }

    #[test]
    fn test_encode_decode_roundtrip_with_transfer() {
        // Create a MantleTx with ledger inputs and outputs
        let pk = ZkPublicKey::from(BigUint::from(42u64));
        let note = Note::new(1000, pk);
        let note_id = NoteId(BigUint::from(123u64).into());
        let transfer_op =
            TransferOp::new(BoundedInputs::from(note_id).into(), Outputs::new([note]));

        let original_tx = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![Op::Transfer(transfer_op)]),
        );

        // Encode
        let encoded = original_tx.encode();

        // Decode
        let (remaining, decoded_tx) = Ops::decode(&encoded, &u32::MAX).unwrap();

        // Verify
        assert_eq!(remaining, b"");
        assert_eq!(original_tx, decoded_tx);
    }

    #[test]
    fn test_minimum_signed_mantle_tx_size_empty_tx() {
        // Create an empty MantleTx
        let mantle_tx = Ops::new(FORK_DIGEST, TxList::new_unchecked(vec![]));

        // Predict size
        let gas_context = OpsGasContext::new(
            HashMap::new(),
            HashMap::new(),
            GasPrices::new(0, 0),
            GAS_PROFILE,
        );
        let predicted_size = minimum_signed_transaction_size(&mantle_tx.op_refs(), &gas_context);

        // Create a signed tx and encode it to get actual size
        let op_proofs = OpProofs::empty();
        let signed_tx = SignedOps::<_, StandardMode>::from_parts(mantle_tx, op_proofs).unwrap();
        let encoded = signed_tx.encode();
        let actual_size = encoded.len();

        assert_eq!(predicted_size, actual_size);
    }

    #[test]
    fn test_minimum_signed_mantle_tx_size_with_inscribe() {
        let signing_key = Ed25519Key::from_bytes(&[1; 32]);
        let inscribe_op = InscriptionOp {
            channel_id: ChannelId::from([0xAA; 32]),
            inscription: Inscription::new_unchecked(b"hello world".to_vec()),
            parent: MsgId::from([0xBB; 32]),
            signer: signing_key.public_key().into_unverified(),
        };

        let mantle_tx = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![Op::ChannelInscribe(inscribe_op)]),
        );

        // Predict size
        let gas_context = OpsGasContext::new(
            HashMap::new(),
            HashMap::new(),
            GasPrices::new(0, 0),
            GAS_PROFILE,
        );
        let predicted_size = minimum_signed_transaction_size(&mantle_tx.op_refs(), &gas_context);

        // Create a signed tx and encode it to get actual size
        let tx_hash = mantle_tx.hash();
        let op_sig = signing_key.sign_payload(tx_hash.as_signing_bytes());
        let op_proofs = OpProofs::from([OpProof::Ed25519Sig(op_sig)]);
        let signed_tx = SignedOps::<_, StandardMode>::from_parts(mantle_tx, op_proofs).unwrap();
        let encoded = signed_tx.encode();
        let actual_size = encoded.len();

        assert_eq!(predicted_size, actual_size);
    }

    #[test]
    fn test_minimum_signed_mantle_tx_size_with_set_keys() {
        let signing_key1 = Ed25519Key::from_bytes(&[1; 32]);
        let signing_key2 = Ed25519Key::from_bytes(&[2; 32]);
        let signing_key3 = Ed25519Key::from_bytes(&[3; 32]);

        let config_op = ChannelConfigOp::new(
            ChannelId::from([0xFF; 32]),
            MsgId::from([0xAA; 32]),
            [
                signing_key1.public_key(),
                signing_key2.public_key(),
                signing_key3.public_key(),
            ]
            .into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
            NonZero::<u16>::MIN,
        )
        .unwrap();

        let mantle_tx = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![Op::ChannelConfig(config_op)]),
        );

        // Predict size
        let gas_context = OpsGasContext::new(
            HashMap::new(),
            HashMap::new(),
            GasPrices::new(0, 0),
            GAS_PROFILE,
        );
        let predicted_size = minimum_signed_transaction_size(&mantle_tx.op_refs(), &gas_context);

        // Create a signed tx and encode it to get the actual size.
        // New channel → empty proof (no signatures required for just-in-time
        // create).
        let config_proof = ChannelMultiSigProof::empty();
        let op_proofs = OpProofs::from([OpProof::ChannelMultiSigProof(config_proof)]);
        let signed_tx = SignedOps::<_, StandardMode>::from_parts(mantle_tx, op_proofs).unwrap();
        let encoded = signed_tx.encode();
        let actual_size = encoded.len();

        assert_eq!(predicted_size, actual_size);
    }

    #[test]
    fn test_minimum_signed_mantle_tx_size_with_sdp_declare() {
        let signing_key = Ed25519Key::from_bytes(&[1; 32]);
        let zk_sk = ZkKey::zero();
        let locator1: Multiaddr = "/ip4/127.0.0.1/tcp/8080".parse().unwrap();
        let locator2: Multiaddr = "/ip6/::1/tcp/9090".parse().unwrap();

        let service_note_sk = ZkKey::from(BigUint::from(1u64));
        let service_note = Utxo {
            op_id: [1u8; 32],
            output_index: 12,
            note: Note {
                value: 500,
                pk: service_note_sk.to_public_key(),
            },
        };
        let sdp_declare_op = SDPDeclareOp {
            service_type: ServiceType::BlendNetwork,
            locators: vec![
                Locator::new_unchecked(locator1),
                Locator::new_unchecked(locator2),
            ]
            .try_into()
            .unwrap(),
            provider_id: ProviderId(signing_key.public_key()),
            zk_id: zk_sk.to_public_key(),
            service_note_id: service_note.id(),
        };

        let mantle_tx = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![Op::SDPDeclare(sdp_declare_op)]),
        );

        // Predict size
        let gas_context = OpsGasContext::new(
            HashMap::new(),
            HashMap::new(),
            GasPrices::new(0, 0),
            GAS_PROFILE,
        );
        let predicted_size = minimum_signed_transaction_size(&mantle_tx.op_refs(), &gas_context);

        // Create a signed tx and encode it to get actual size
        let tx_hash = mantle_tx.hash();
        let proof = ZkAndEd25519Proof {
            zk_sig: ZkKey::multi_sign(&[service_note_sk, zk_sk], &tx_hash.to_fr()).unwrap(),
            ed25519_sig: Ed25519Signature::from_bytes(&[0u8; 64]),
        };
        let op_proofs = OpProofs::from([OpProof::ZkAndEd25519Sigs(proof)]);
        let signed_tx = SignedOps::<_, StandardMode>::from_parts(mantle_tx, op_proofs).unwrap();
        let encoded = signed_tx.encode();
        let actual_size = encoded.len();

        assert_eq!(predicted_size, actual_size);
    }

    #[test]
    fn test_minimum_signed_mantle_tx_size_with_sdp_withdraw() {
        let sdp_withdraw_op = SDPWithdrawOp {
            declaration_id: DeclarationId([0x11; 32]),
            nonce: Nonce::new(0.into(), 42),
        };

        let mantle_tx = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![Op::SDPWithdraw(sdp_withdraw_op)]),
        );

        let tx_hash = mantle_tx.hash();

        // Predict size
        let gas_context = OpsGasContext::new(
            HashMap::new(),
            HashMap::new(),
            GasPrices::new(0, 0),
            GAS_PROFILE,
        );
        let predicted_size = minimum_signed_transaction_size(&mantle_tx.op_refs(), &gas_context);

        // Create a signed tx and encode it to get actual size
        let op_proofs = OpProofs::from([OpProof::ZkSig(
            ZkKey::multi_sign(&[ZkKey::zero()], &tx_hash.to_fr()).unwrap(),
        )]);
        let signed_tx = SignedOps::<_, StandardMode>::from_parts(mantle_tx, op_proofs).unwrap();
        let encoded = signed_tx.encode();
        let actual_size = encoded.len();

        assert_eq!(predicted_size, actual_size);
    }

    #[test]
    fn test_minimum_signed_mantle_tx_size_with_sdp_active() {
        let signing_key = Ed25519Key::from_bytes(&[1u8; 32]);
        let blend_proof = ActivityProof {
            epoch: 42.into(),
            signing_key: signing_key.public_key(),
            proof_of_quota: VerifiedProofOfQuota::from_bytes_unchecked([0u8; PROOF_OF_QUOTA_SIZE])
                .into(),
            proof_of_selection: VerifiedProofOfSelection::from_bytes_unchecked([0u8; 32]).into(),
        };

        let metadata = ActivityMetadata::Blend(Box::new(blend_proof));

        let sdp_active_op = SDPActiveOp {
            declaration_id: DeclarationId([0x22; 32]),
            nonce: Nonce::new(0.into(), 99),
            metadata,
        };

        let mantle_tx = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![Op::SDPActive(sdp_active_op)]),
        );

        let gas_context = OpsGasContext::new(
            HashMap::new(),
            HashMap::new(),
            GasPrices::new(0, 0),
            GAS_PROFILE,
        );
        let predicted_size = minimum_signed_transaction_size(&mantle_tx.op_refs(), &gas_context);

        let tx_hash = mantle_tx.hash();
        let op_proofs = OpProofs::from([OpProof::ZkSig(
            ZkKey::multi_sign(&[ZkKey::zero()], &tx_hash.to_fr()).unwrap(),
        )]);
        let signed_tx = SignedOps::<_, StandardMode>::from_parts(mantle_tx, op_proofs).unwrap();

        let encoded = signed_tx.encode();
        let actual_size = encoded.len();

        assert_eq!(predicted_size, actual_size);
    }

    #[test]
    fn test_minimum_signed_mantle_tx_size_with_multiple_ops() {
        let signing_key = Ed25519Key::from_bytes(&[1; 32]);

        let inscribe_op = InscriptionOp {
            channel_id: ChannelId::from([0xAA; 32]),
            inscription: Inscription::new_unchecked(b"test".to_vec()),
            parent: MsgId::from([0xBB; 32]),
            signer: signing_key.public_key().into_unverified(),
        };

        let config_op = ChannelConfigOp::new(
            ChannelId::from([0xCC; 32]),
            MsgId::from([0xDD; 32]),
            signing_key.public_key().into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
            NonZero::<u16>::MIN,
        )
        .unwrap();

        let blend_proof = ActivityProof {
            epoch: u32::MAX.into(),
            signing_key: signing_key.public_key(),
            proof_of_quota: VerifiedProofOfQuota::from_bytes_unchecked([0u8; PROOF_OF_QUOTA_SIZE])
                .into(),
            proof_of_selection: VerifiedProofOfSelection::from_bytes_unchecked([0u8; 32]).into(),
        };

        let sdp_active_op = SDPActiveOp {
            declaration_id: DeclarationId([0x33; 32]),
            nonce: Nonce::new(0.into(), 55),
            metadata: ActivityMetadata::Blend(Box::new(blend_proof)),
        };

        let mantle_tx = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![
                Op::ChannelInscribe(inscribe_op),
                Op::ChannelConfig(config_op),
                Op::SDPActive(sdp_active_op),
            ]),
        );

        // Predict size
        let gas_context = OpsGasContext::new(
            HashMap::new(),
            HashMap::new(),
            GasPrices::new(0, 0),
            GAS_PROFILE,
        );
        let predicted_size = minimum_signed_transaction_size(&mantle_tx.op_refs(), &gas_context);

        let tx_hash = mantle_tx.hash();
        let op_sig = signing_key.sign_payload(tx_hash.as_signing_bytes());
        // Create a signed tx and encode it to get the actual size.
        // ChannelConfig creates the channel here, so its proof has no
        // signatures.
        let config_proof = ChannelMultiSigProof::empty();
        let op_proofs = OpProofs::from([
            OpProof::Ed25519Sig(op_sig),
            OpProof::ChannelMultiSigProof(config_proof),
            OpProof::ZkSig(ZkKey::zero().sign_payload(&tx_hash.to_fr()).unwrap()),
        ]);
        let signed_tx = SignedOps::<_, StandardMode>::from_parts(mantle_tx, op_proofs).unwrap();
        let encoded = signed_tx.encode();
        let actual_size = encoded.len();

        assert_eq!(predicted_size, actual_size);
    }

    #[test]
    fn test_minimum_signed_mantle_tx_size_with_ledger_inputs_outputs() {
        let pk1 = ZkPublicKey::from(BigUint::from(100u64));
        let pk2 = ZkPublicKey::from(BigUint::from(200u64));

        let note1 = Note::new(1000, pk1);
        let note2 = Note::new(2000, pk2);

        let note_id1 = NoteId(BigUint::from(111u64).into());
        let note_id2 = NoteId(BigUint::from(222u64).into());
        let note_id3 = NoteId(BigUint::from(333u64).into());

        let transfer_op = TransferOp::new(
            BoundedInputs::try_from_iter([note_id1, note_id2, note_id3])
                .unwrap()
                .into(),
            Outputs::new([note1, note2]),
        );

        let mantle_tx = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![Op::Transfer(transfer_op)]),
        );

        // Predict size
        let gas_context = OpsGasContext::new(
            HashMap::new(),
            HashMap::new(),
            GasPrices::new(0, 0),
            GAS_PROFILE,
        );
        let predicted_size = minimum_signed_transaction_size(&mantle_tx.op_refs(), &gas_context);

        // Create a signed tx and encode it to get actual size
        let op_proofs =
            OpProofs::from([OpProof::ZkSig(ZkKey::multi_sign(&[], &Fr::ZERO).unwrap())]);
        let signed_tx = SignedOps::<_, StandardMode>::from_parts(mantle_tx, op_proofs).unwrap();
        let encoded = signed_tx.encode();
        let actual_size = encoded.len();

        assert_eq!(predicted_size, actual_size);
    }

    #[test]
    fn test_minimum_signed_mantle_tx_size_complex_scenario() {
        let signing_key1 = Ed25519Key::from_bytes(&[1; 32]);
        let signing_key2 = Ed25519Key::from_bytes(&[2; 32]);

        let inscribe_op = InscriptionOp {
            channel_id: ChannelId::from([0x11; 32]),
            inscription: Inscription::new_unchecked(
                b"complex test inscription with more data".to_vec(),
            ),
            parent: MsgId::from([0x22; 32]),
            signer: signing_key1.public_key().into_unverified(),
        };

        let config_op = ChannelConfigOp::new(
            ChannelId::from([0x33; 32]),
            MsgId::from([0x44; 32]),
            [signing_key1.public_key(), signing_key2.public_key()].into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
            NonZero::<u16>::MIN,
        )
        .unwrap();

        let service_note_sk = ZkKey::from(BigUint::from(1u64));
        let transfer_op = TransferOp {
            inputs: BoundedInputs::from(NoteId(BigUint::from(777u64).into())).into(),
            outputs: Outputs::new([Note::new(5000, service_note_sk.to_public_key())]),
        };

        let locator: Multiaddr = "/dns4/example.com/tcp/443".parse().unwrap();
        let zk_sk = ZkKey::zero();
        let sdp_declare_op = SDPDeclareOp {
            service_type: ServiceType::BlendNetwork,
            locators: Locator::new_unchecked(locator).into(),
            provider_id: ProviderId(signing_key1.public_key()),
            zk_id: zk_sk.to_public_key(),
            service_note_id: transfer_op
                .outputs
                .utxo_by_index(0, &transfer_op)
                .unwrap()
                .id(),
        };

        let mantle_tx = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![
                Op::ChannelInscribe(inscribe_op),
                Op::ChannelConfig(config_op),
                Op::SDPDeclare(sdp_declare_op),
                Op::Transfer(transfer_op),
            ]),
        );

        // Predict size
        let gas_context = OpsGasContext::new(
            HashMap::new(),
            HashMap::new(),
            GasPrices::new(0, 0),
            GAS_PROFILE,
        );
        let predicted_size = minimum_signed_transaction_size(&mantle_tx.op_refs(), &gas_context);

        // Create a signed tx and encode it to get the actual size.
        // ChannelConfig creates the channel here, so its proof has no
        // signatures.
        let tx_hash = mantle_tx.hash();
        let op_ed25519_sig = signing_key1.sign_payload(tx_hash.as_signing_bytes());
        let config_proof = ChannelMultiSigProof::empty();
        let zk_and_ed25519_proof = ZkAndEd25519Proof {
            zk_sig: ZkKey::multi_sign(&[service_note_sk, zk_sk], &tx_hash.to_fr()).unwrap(),
            ed25519_sig: op_ed25519_sig,
        };
        let op_proofs = OpProofs::from([
            OpProof::Ed25519Sig(op_ed25519_sig),
            OpProof::ChannelMultiSigProof(config_proof),
            OpProof::ZkAndEd25519Sigs(zk_and_ed25519_proof),
            OpProof::ZkSig(ZkKey::multi_sign(&[], &Fr::ZERO).unwrap()),
        ]);
        let signed_tx = SignedOps::<_, StandardMode>::from_parts(mantle_tx, op_proofs).unwrap();
        let encoded = signed_tx.encode();
        let actual_size = encoded.len();

        assert_eq!(predicted_size, actual_size);
    }

    #[test]
    fn test_minimum_signed_mantle_tx_size_with_leader_claim() {
        let leader_claim_op = LeaderClaimOp {
            rewards_root: RewardsRoot::default(),
            voucher_nullifier: VoucherNullifier::default(),
            pk: ZkPublicKey::from(BigUint::from(0u64)),
        };

        let mantle_tx = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![Op::LeaderClaim(leader_claim_op)]),
        );

        let empty_gas_context = OpsGasContext::new(
            HashMap::new(),
            HashMap::new(),
            GasPrices::new(0, 0),
            GAS_PROFILE,
        );
        let predicted_size =
            minimum_signed_transaction_size(&mantle_tx.op_refs(), &empty_gas_context);

        let poc_proof =
            Groth16LeaderClaimProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128]));

        // Construct directly to skip proof verification (dummy proof won't
        // verify)
        let op_proofs = OpProofs::from([OpProof::PoC(poc_proof)]);
        let signed_tx = SignedOps::<_, StandardMode>::from_parts(mantle_tx, op_proofs).unwrap();

        let encoded = signed_tx.encode();
        assert_eq!(predicted_size, encoded.len());
    }

    #[test]
    fn test_encode_decode_leader_claim_op() {
        let leader_claim_op = LeaderClaimOp {
            rewards_root: RewardsRoot::default(),
            voucher_nullifier: VoucherNullifier::default(),
            pk: ZkPublicKey::from(BigUint::from(0u64)),
        };
        let op = Op::LeaderClaim(leader_claim_op);

        let encoded = op.encode();
        let (remaining, decoded_op) = Op::decode(&encoded, &u32::MAX).unwrap();
        assert_eq!(remaining, b"");
        assert_eq!(decoded_op, op);
    }

    #[test]
    fn test_encode_decode_channel_withdraw_tx() {
        let signing_key = Ed25519Key::from_bytes(&[21u8; 32]);
        let mantle_tx = Ops::new(
            FORK_DIGEST,
            TxList::new_unchecked(vec![Op::ChannelWithdraw(ChannelWithdrawOp {
                channel_id: ChannelId::from([0xAB; 32]),
                inputs: BoundedInputs::try_from_iter([
                    NoteId(BigUint::from(100u64).into()),
                    NoteId(BigUint::from(200u64).into()),
                ])
                .unwrap()
                .into(),
            })]),
        );
        let tx_hash = mantle_tx.hash();
        let proof = ChannelMultiSigProof::new(IndexedSignatures::from((
            0,
            signing_key.sign_payload(tx_hash.as_signing_bytes()),
        )));
        let op_proofs = OpProofs::from([OpProof::ChannelMultiSigProof(proof)]);
        let signed_tx = SignedOps::<_, StandardMode>::from_parts(mantle_tx, op_proofs).unwrap();

        let encoded = signed_tx.encode();
        let (remaining, decoded_tx) =
            SignedOps::<_, StandardMode>::decode(&encoded, &u32::MAX).unwrap();

        assert_eq!(remaining, b"");
        assert_eq!(decoded_tx, signed_tx);
    }

    // ==============================================================================
    // Security Tests - Memory Over-Allocation Protection
    // ==============================================================================

    /// The most bytes the era the tests decode under allows an inscription.
    const MAX_INSCRIPTION_SIZE: u32 = 1_024;

    #[test]
    fn channel_payload_limits_propagate_through_signed_transaction_decoding() {
        const LIMIT: u32 = 1_835_008;
        let signer = Ed25519Key::from_bytes(&[4; 32]);
        for size in [0, 1, LIMIT as usize - 1, LIMIT as usize, LIMIT as usize + 1] {
            let inscription = InscriptionOp {
                inscription: Inscription::new_unchecked(vec![0x42; size]),
                ..InscriptionOp::sample()
            };
            let deposit = DepositOp {
                metadata: Metadata::new_unchecked(vec![0x42; size]),
                ..DepositOp::sample()
            };
            for (op, proof) in [
                (
                    Op::ChannelInscribe(inscription),
                    OpProof::Ed25519Sig(signer.sign_payload(&[0; 32])),
                ),
                (Op::ChannelDeposit(deposit), OpProof::ZkSig(ZK_SIG.clone())),
            ] {
                let tx = SignedOps::<_, StandardMode>::from_parts(
                    Ops::new(FORK_DIGEST, [op]),
                    OpProofs::from([proof]),
                )
                .unwrap();
                let encoded = tx.encode();
                let decoded = SignedOps::<_, StandardMode>::decode(&encoded, &LIMIT);
                if size <= LIMIT as usize {
                    let (remaining, decoded) = decoded.unwrap();
                    assert_eq!(remaining, b"");
                    assert_eq!(decoded, tx);
                } else {
                    assert!(matches!(
                        decoded,
                        Err(DecodeError::LengthOutOfBounds { .. })
                    ));
                }
            }
        }
    }

    #[test]
    fn channel_payload_prefixes_are_checked_before_reading_payloads() {
        const LIMIT: u32 = 1_835_008;
        let deposit = DepositOp::sample();
        let inputs = deposit.inputs.encode_to_vec();
        for length in [LIMIT + 1, u32::MAX] {
            let mut inscription = vec![0; 32];
            inscription.extend_from_slice(&length.to_le_bytes());
            assert!(matches!(
                InscriptionOp::decode(&inscription, &LIMIT),
                Err(DecodeError::LengthOutOfBounds { .. })
            ));

            let mut metadata = vec![0; 32];
            metadata.extend_from_slice(&inputs);
            metadata.extend_from_slice(&length.to_le_bytes());
            assert!(matches!(
                DepositOp::decode(&metadata, &LIMIT),
                Err(DecodeError::LengthOutOfBounds { .. })
            ));
        }
        let mut inscription = vec![0; 32];
        inscription.extend_from_slice(&4u32.to_le_bytes());
        inscription.extend_from_slice(&[1, 2]);
        assert!(matches!(
            InscriptionOp::decode(&inscription, &LIMIT),
            Err(DecodeError::UnexpectedEnd { .. })
        ));
        let mut metadata = vec![0; 32];
        metadata.extend_from_slice(&inputs);
        metadata.extend_from_slice(&4u32.to_le_bytes());
        metadata.extend_from_slice(&[1, 2]);
        assert!(matches!(
            DepositOp::decode(&metadata, &LIMIT),
            Err(DecodeError::UnexpectedEnd { .. })
        ));
    }

    #[test]
    fn activity_metadata_is_tagged_and_independent_of_channel_limit() {
        use crate::mantle::fixtures::ops::op_values::SDP_ACTIVE;

        let metadata = &SDP_ACTIVE.metadata;
        let encoded = metadata.encode_to_vec();
        assert_eq!(encoded.len(), 229);
        assert_eq!(encoded[0], 1);
        let ActivityMetadata::Blend(proof) = metadata;
        assert_eq!(&encoded[1..5], &proof.epoch.encode_to_vec());
        assert_eq!(&encoded[5..37], &proof.signing_key.encode_to_vec());
        assert_eq!(&encoded[37..197], &proof.proof_of_quota.encode_to_vec());
        assert_eq!(
            &encoded[197..229],
            &proof.proof_of_selection.encode_to_vec()
        );
        for end in 0..encoded.len() {
            assert!(ActivityMetadata::decode(&encoded[..end], &()).is_err());
        }
        let mut unknown = encoded.clone();
        unknown[0] = 2;
        assert!(ActivityMetadata::decode(&unknown, &()).is_err());
        let mut weak_key = encoded;
        weak_key[5..37].fill(0);
        weak_key[5] = 1;
        assert!(ActivityMetadata::decode(&weak_key, &()).is_err());

        let op = Op::SDPActive(SDP_ACTIVE.clone());
        let bytes = op.encode_to_vec();
        let (remaining, decoded) = Op::decode(&bytes, &0).unwrap();
        assert_eq!(remaining, b"");
        assert_eq!(decoded, op);
    }

    #[test]
    fn test_decode_reject_oversized_inscription() {
        // Create a malicious input with inscription_len = MAX_INSCRIPTION_SIZE
        // + 1
        let mut malicious_input = Vec::new();

        // ChannelId (32 bytes)
        malicious_input.extend_from_slice(&[0x42; 32]);

        // Inscription length (u32) - exceeds MAX_INSCRIPTION_SIZE
        let oversized_len = MAX_INSCRIPTION_SIZE + 1;
        malicious_input.extend_from_slice(&oversized_len.to_le_bytes());

        // We don't need to include the actual inscription data because
        // the decoder should reject it before trying to read that much

        // Try to decode - should fail with TooLarge error
        let result = InscriptionOp::decode(&malicious_input, &MAX_INSCRIPTION_SIZE);
        assert!(result.is_err(), "Should reject oversized inscription");

        // Verify it fails with the right error kind
        assert!(
            matches!(result, Err(DecodeError::LengthOutOfBounds { .. })),
            "Expected LengthOutOfBounds error",
        );
    }

    #[test]
    fn test_encode_reject_excessive_op_count() {
        let ops = vec![
            Op::ChannelConfig(
                ChannelConfigOp::new(
                    ChannelId::from([0x22; 32]),
                    MsgId::from([0x33; 32]),
                    Ed25519Key::from_bytes(&[1; 32]).public_key().into(),
                    0.into(),
                    0.into(),
                    NonZero::<u16>::MIN,
                    NonZero::<u16>::MIN,
                )
                .unwrap()
            );
            u8::MAX as usize + 1
        ];

        let result = TxList::try_from(ops).map(|ops| Ops::new(FORK_DIGEST, ops));
        assert_eq!(
            result,
            Err(BoundedError::TooManyItems {
                count: u8::MAX as usize + 1,
                max: u8::MAX as usize
            })
        );
    }

    #[test]
    fn test_decode_accept_max_op_count() {
        // Test that op_count = MAX_OP_COUNT is accepted
        // (though it will fail later due to missing op data, which is fine for
        // this test)
        let valid_input = vec![u8::MAX];

        // Should not fail with TooLarge error (will fail with incomplete data)
        let result = Ops::decode(&valid_input, &u32::MAX);
        if let Err(err) = result {
            assert!(
                !matches!(err, DecodeError::LengthOutOfBounds { .. }),
                "Should not reject at u8::MAX",
            );
        }
    }

    #[test]
    fn test_decode_accept_max_inscription_size() {
        // Test that we can decode an inscription at exactly
        // MAX_INSCRIPTION_SIZE
        let mut valid_input = Vec::new();

        // ChannelId (32 bytes)
        valid_input.extend_from_slice(&[0x42; 32]);

        // Inscription length (u32) - exactly MAX_INSCRIPTION_SIZE
        valid_input.extend_from_slice(&MAX_INSCRIPTION_SIZE.to_le_bytes());

        // Inscription data (MAX_INSCRIPTION_SIZE bytes)
        valid_input.extend_from_slice(&vec![0x01; MAX_INSCRIPTION_SIZE as usize]);

        // Parent MsgId (32 bytes)
        valid_input.extend_from_slice(&[0x43; 32]);

        // Signer Ed25519PublicKey (32 bytes)
        let sk = Ed25519Key::from_bytes(&[0x44; 32]);
        let pk = sk.public_key();
        valid_input.extend_from_slice(&pk.to_bytes());

        // Should succeed (though signature validation might fail later)
        let result = InscriptionOp::decode(&valid_input, &MAX_INSCRIPTION_SIZE);
        assert!(
            result.is_ok(),
            "Should accept inscription at MAX_INSCRIPTION_SIZE: {result:?}",
        );

        let (_, inscription_op) = result.unwrap();
        assert_eq!(
            inscription_op.inscription.len(),
            MAX_INSCRIPTION_SIZE as usize
        );
    }

    #[test]
    fn test_decode_reject_zero_key_count() {
        // An empty key set cannot be built, so write the encoding by hand: the
        // channel id and the parent, then a zero key count.
        let mut encoded_config_op = [0x22; 32].to_vec();
        encoded_config_op.extend_from_slice(&[0x33; 32]);
        encoded_config_op.extend_from_slice(&0u16.encode());

        let err = ChannelConfigOp::decode(&encoded_config_op, &()).unwrap_err();
        assert!(matches!(err, DecodeError::LengthOutOfBounds { len: 0, .. }));
    }

    #[test]
    fn test_decode_accept_max_key_count() {
        // Test that key_count = MAX_KEY_COUNT is accepted
        let mut valid_input = Vec::new();

        // ChannelId (32 bytes)
        valid_input.extend_from_slice(&[0x42; 32]);

        // Parent MsgId (32 bytes)
        valid_input.extend_from_slice(&[0x43; 32]);

        // KeyCount = MAX_KEY_COUNT
        valid_input.extend_from_slice(&u16::MAX.encode());

        // Add MAX_KEY_COUNT Ed25519 public keys (each 32 bytes)
        for i in 0..u16::MAX {
            let key_input = {
                let mut input = i.to_le_bytes().to_vec();
                input.resize(32, 0);
                input
            };
            let sk = Ed25519Key::from_bytes(&key_input.try_into().unwrap());
            let pk = sk.public_key();
            valid_input.extend_from_slice(&pk.to_bytes());
        }

        // Posting Timeframe and Posting Timeout (4 bytes each)
        valid_input.extend_from_slice(&[0; 8]);

        // Configuration and Transfer Thresholds (2 bytes each)
        valid_input.extend_from_slice(&1u16.encode());
        valid_input.extend_from_slice(&1u16.encode());

        let result = ChannelConfigOp::decode(&valid_input, &());
        assert!(result.is_ok(), "Should accept max key count: {result:?}");

        let (_, set_keys_op) = result.unwrap();
        assert_eq!(set_keys_op.keys().len(), u16::MAX as usize);
    }

    #[test]
    fn test_decode_reject_oversized_locator() {
        // Create a malicious input with oversized locator
        let mut malicious_input = Vec::new();

        // ServiceType (1 byte)
        malicious_input.push(0x00);

        // LocatorCount (1 byte) - just 1 locator
        malicious_input.push(1);

        let oversized_len = (MAX_LOCATOR_BYTE_SIZE + 1) as u16;
        malicious_input.extend_from_slice(&oversized_len.to_le_bytes());

        // Add the oversized data
        malicious_input.extend_from_slice(&vec![0x01; MAX_LOCATOR_BYTE_SIZE + 1]);

        // ... rest of SDPDeclare fields ...

        let result = SDPDeclareOp::decode(&malicious_input, &());
        assert!(
            matches!(result, Err(DecodeError::LengthOutOfBounds { .. })),
            "Should reject at `MAX_LOCATOR_BYTE_SIZE + 1`",
        );
    }

    #[test]
    fn test_decode_accept_max_locator_size() {
        // Create a malicious input with oversized locator
        let mut malicious_input = Vec::new();

        // ServiceType (1 byte)
        malicious_input.push(0x00);

        // LocatorCount (1 byte) - just 1 locator
        malicious_input.push(1);

        let oversized_len = MAX_LOCATOR_BYTE_SIZE as u16;
        malicious_input.extend_from_slice(&oversized_len.to_le_bytes());

        // Add the oversized data
        malicious_input.extend_from_slice(&vec![0x01; MAX_LOCATOR_BYTE_SIZE]);

        // ... rest of SDPDeclare fields ...

        let result = SDPDeclareOp::decode(&malicious_input, &());
        if let Err(ref err) = result {
            assert!(
                !matches!(err, DecodeError::LengthOutOfBounds { .. }),
                "Should not reject at `MAX_LOCATOR_BYTE_SIZE`",
            );
        }
        assert!(result.is_err(), "Should reject invalid declaration");
    }

    #[test]
    fn decode_reject_invalid_locator() {
        let invalid_locator: Multiaddr = "/ip4/0.0.0.0/udp/3000/quic-v1"
            .parse()
            .expect("locator should parse as multiaddr");
        let op = SDPDeclareOp {
            service_type: ServiceType::BlendNetwork,
            locators: Locator::new_unchecked(invalid_locator).into(),
            provider_id: ProviderId(Ed25519Key::from_bytes(&[1; 32]).public_key()),
            zk_id: ZkKey::zero().to_public_key(),
            service_note_id: NoteId(BigUint::from(111u64).into()),
        };

        let encoded = op.encode();
        let result = SDPDeclareOp::decode(&encoded, &());

        assert!(
            matches!(result, Err(DecodeError::InvalidValue { .. })),
            "Expected an invalid-value error for invalid locator",
        );
    }

    #[test]
    fn test_encode_decode_max_inputs() {
        let inputs = (0..u8::MAX).map(|index| NoteId(BigUint::from(index).into()));
        let inputs: Inputs = BoundedInputs::try_from_iter(inputs).unwrap().into();

        // Encode should succeed
        let encoded = inputs.encode();
        assert!(
            !encoded.is_empty(),
            "Encoding max input count should produce some output"
        );

        // Decode should succeed and produce the same number of inputs
        let result = BoundedInputs::decode(&encoded, &());
        assert!(result.is_ok(), "Should decode max input count");
        let (_, decoded_inputs) = result.unwrap();
        assert_eq!(
            decoded_inputs.len(),
            u8::MAX as usize,
            "Decoded input count should match max"
        );
    }

    #[test]
    fn test_encode_decode_max_outputs() {
        let note = Note::new(1000, ZkPublicKey::from(BigUint::from(42u64)));
        let outputs = [note; u8::MAX as usize];
        let outputs = BoundedOutputs::from(outputs);

        // Encode should succeed
        let encoded = outputs.encode();
        assert!(
            !encoded.is_empty(),
            "Encoding max output count should produce some output"
        );

        // Decode should succeed and produce the same number of outputs
        let result = BoundedOutputs::decode(&encoded, &());
        assert!(result.is_ok(), "Should decode max output count");
        let (_, decoded_outputs) = result.unwrap();
        assert_eq!(
            decoded_outputs.len(),
            u8::MAX as usize,
            "Decoded output count should match max"
        );
    }

    #[test]
    fn test_accept_max_input_output_counts() {
        // Test that input_count = MAX_INPUT_COUNT works
        let mut valid_input = Vec::new();
        valid_input.push(u8::MAX);

        // Add MAX_INPUT_COUNT distinct field elements (each 32 bytes, little
        // endian)
        for index in 0..u8::MAX {
            let mut note_id = [0x01; 32];
            note_id[0] = index;
            valid_input.extend_from_slice(&note_id);
        }

        let result = BoundedInputs::decode(&valid_input, &());
        assert!(result.is_ok(), "Should accept max input count");
        let (_, inputs) = result.unwrap();
        assert_eq!(inputs.len(), u8::MAX as usize);

        // Test that output_count = MAX_OUTPUT_COUNT works
        let mut valid_output = u8::MAX.to_le_bytes().to_vec();

        // Add MAX_OUTPUT_COUNT notes (each: 8 bytes value + 32 bytes key)
        for _ in 0..u8::MAX {
            valid_output.extend_from_slice(&42u64.to_le_bytes()); // value
            valid_output.extend_from_slice(&[0x02; 32]); // public key
        }

        let result = BoundedOutputs::decode(&valid_output, &());
        assert!(result.is_ok(), "Should accept max output count");
        let (_, outputs) = result.unwrap();
        assert_eq!(outputs.len(), u8::MAX as usize);
    }
}
