use std::borrow::Cow;

use ark_ff::AdditiveGroup as _;
use lb_binary_codec::canonical::{CodecFixtures, decode_fixture_hex};
use lb_groth16::{CompressedGroth16Proof, Fr};
use lb_key_management_system_keys::keys::{
    Ed25519Key, Ed25519Signature, UnverifiedEd25519PublicKey, ZkSignature,
};

use crate::mantle::{
    NoteId, Op, OpProof,
    fixtures::{
        ops::op_values::{
            ALL_OPS_COLUMN_HEX, CHANNEL_CONFIG, CHANNEL_TRANSFER, CHANNEL_WITHDRAW,
            CLAIM_POW_REWARD, DEPOSIT, FORK_DIGEST, FORK_DIGEST_HEX, INSCRIPTION, LEADER_CLAIM,
            SDP_ACTIVE, SDP_DECLARE, SDP_WITHDRAW, TRANSFER,
        },
        proofs::proof_values::{
            CHANNEL_MULTI_SIG, CHANNEL_MULTI_SIG_HEX, ED25519_SIG, ED25519_SIG_HEX, POC, POC_HEX,
            ZK_AND_ED25519_SIGS, ZK_AND_ED25519_SIGS_HEX, ZK_SIG, ZK_SIG_HEX,
        },
    },
    ledger::{BoundedInputs, Outputs, verification_mode::VerificationMode},
    ops::{
        NoOpProof, SignedOp, SignedOperation,
        channel::{
            ChannelId, MsgId,
            inscribe::{Inscription, InscriptionOp},
        },
        transfer::TransferOp,
    },
    traits::Hashable as _,
    transactions::{
        OpProofs, Ops, SignedOps, TxList,
        states::{Unverified, VerificationState},
    },
};

impl<State: VerificationState, Mode: VerificationMode> lb_binary_codec::canonical::sealed::Sealed
    for SignedOps<State, Mode>
{
}

const SIGNED_INSCRIPTION_HEX: &str = concat!(
    "1111111111111111111111111111111111111111111111111111111111111111", // fork digest
    "01",                                                               // operation count
    "11",                                                               // inscription discriminant
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // channel
    "05000000",                                                         // payload length
    "68656c6c6f",                                                       // payload
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", // parent
    "ca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c", // signer
    "8f88bb21e98b642d9407ec6d7502ba3e383d31e22e042c1427e999cc824e46a4", // signature
    "887c4fa622d60790c3c4162eb51e3a06ba21ef6d389a37c6ad8f315e6b218206",
);

fn signed_inscription<State: VerificationState, Mode: VerificationMode>() -> SignedOps<State, Mode>
{
    let key = Ed25519Key::from_bytes(&[4; 32]);
    let ops = Ops::new(
        FORK_DIGEST,
        [Op::ChannelInscribe(InscriptionOp {
            channel_id: ChannelId::from([0xAA; 32]),
            inscription: Inscription::new_unchecked(b"hello".to_vec()),
            parent: MsgId::from([0xBB; 32]),
            signer: key.public_key().into_unverified(),
        })],
    );
    let proof = OpProof::Ed25519Sig(key.sign_payload(ops.hash().as_signing_bytes()));
    SignedOps::<Unverified, Mode>::from_parts(ops, OpProofs::from([proof]))
        .unwrap()
        .into_state_trusted()
}

const TWO_OPS_HEX: &str = concat!(
    // Fork digest.
    "1111111111111111111111111111111111111111111111111111111111111111",
    // Count. One, for both columns.
    "02",
    // Op 0: Transfer.
    "00",                                                               // code
    "01",                                                               // one input
    "0000000000000000000000000000000000000000000000000000000000000000", // NoteId
    "00",                                                               // no outputs
    // Op 1: ChannelInscribe.
    "11",                                                               // code
    "0000000000000000000000000000000000000000000000000000000000000000", // channel_id
    "00000000",                                                         // empty inscription
    "0000000000000000000000000000000000000000000000000000000000000000", // parent
    "0101010101010101010101010101010101010101010101010101010101010101", // signer
    // Proof 0: ZkSignature, for op 0.
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    // Proof 1: Ed25519Signature, for op 1.
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
);

fn two_ops<State: VerificationState, Mode: VerificationMode>() -> SignedOps<State, Mode> {
    let transfer = SignedOperation::<TransferOp, Unverified, Mode>::new(
        TransferOp {
            inputs: BoundedInputs::from(NoteId(Fr::ZERO)).into(),
            outputs: Outputs::empty(),
        },
        ZkSignature::new(CompressedGroth16Proof::from_bytes(&[0xAAu8; 128])),
    );
    let inscription = SignedOperation::<InscriptionOp, Unverified, Mode>::new(
        InscriptionOp {
            channel_id: ChannelId::from([0u8; 32]),
            inscription: Inscription::default(),
            parent: MsgId::root(),
            signer: UnverifiedEd25519PublicKey::from_bytes(&[1u8; 32]).unwrap(),
        },
        Ed25519Signature::from_bytes(&[0xBBu8; 64]),
    );

    SignedOps {
        fork_digest: FORK_DIGEST,
        ops: TxList::from([
            SignedOp::Transfer(transfer.into_state_trusted()),
            SignedOp::ChannelInscribe(inscription.into_state_trusted()),
        ]),
    }
}

fn all_ops_hex() -> String {
    [
        FORK_DIGEST_HEX,
        ALL_OPS_COLUMN_HEX,
        ZK_SIG_HEX,
        CHANNEL_MULTI_SIG_HEX,
        ED25519_SIG_HEX,
        ZK_SIG_HEX,
        CHANNEL_MULTI_SIG_HEX,
        CHANNEL_MULTI_SIG_HEX,
        ZK_AND_ED25519_SIGS_HEX,
        ZK_SIG_HEX,
        ZK_SIG_HEX,
        POC_HEX,
    ]
    .concat()
}

fn all_ops<State: VerificationState, Mode: VerificationMode>() -> SignedOps<State, Mode> {
    macro_rules! signed {
        ($variant:ident, $op:ident, $proof:expr) => {
            SignedOp::$variant(SignedOperation::new($op.clone(), $proof).into_state_trusted())
        };
    }

    let ops = TxList::from([
        signed!(Transfer, TRANSFER, ZK_SIG.clone()),
        signed!(ChannelConfig, CHANNEL_CONFIG, CHANNEL_MULTI_SIG.clone()),
        signed!(ChannelInscribe, INSCRIPTION, *ED25519_SIG),
        signed!(ChannelDeposit, DEPOSIT, ZK_SIG.clone()),
        signed!(ChannelWithdraw, CHANNEL_WITHDRAW, CHANNEL_MULTI_SIG.clone()),
        signed!(ChannelTransfer, CHANNEL_TRANSFER, CHANNEL_MULTI_SIG.clone()),
        signed!(SDPDeclare, SDP_DECLARE, ZK_AND_ED25519_SIGS.clone()),
        signed!(SDPWithdraw, SDP_WITHDRAW, ZK_SIG.clone()),
        signed!(SDPActive, SDP_ACTIVE, ZK_SIG.clone()),
        signed!(LeaderClaim, LEADER_CLAIM, POC.clone()),
        signed!(ClaimPowReward, CLAIM_POW_REWARD, NoOpProof),
    ]);
    SignedOps {
        fork_digest: FORK_DIGEST,
        ops,
    }
}

impl<State: VerificationState, Mode: VerificationMode> lb_binary_codec::canonical::CodecExamples
    for SignedOps<State, Mode>
{
    fn fixtures() -> CodecFixtures<Self> {
        [
            lb_binary_codec::canonical::CodecFixture {
                value: Self {
                    fork_digest: FORK_DIGEST,
                    ops: TxList::empty(),
                },
                bytes: Cow::Owned(decode_fixture_hex(&format!("{FORK_DIGEST_HEX}00"))),
            },
            lb_binary_codec::canonical::CodecFixture {
                value: two_ops(),
                bytes: Cow::Owned(decode_fixture_hex(TWO_OPS_HEX)),
            },
            lb_binary_codec::canonical::CodecFixture {
                value: all_ops(),
                bytes: Cow::Owned(decode_fixture_hex(&all_ops_hex())),
            },
            lb_binary_codec::canonical::CodecFixture {
                value: signed_inscription(),
                bytes: Cow::Owned(decode_fixture_hex(SIGNED_INSCRIPTION_HEX)),
            },
        ]
        .into()
    }
}

#[cfg(test)]
mod tests {
    use lb_binary_codec::canonical::{BinaryDecode as _, DecodeError, decode_fixture_hex};

    use super::TWO_OPS_HEX;
    use crate::mantle::{
        ledger::verification_mode::StandardMode,
        transactions::{SignedOps, states::Unverified},
    };

    #[test]
    fn codec_fixtures_round_trip() {
        lb_binary_codec::canonical::assert_codec_fixtures_with::<
            SignedOps<Unverified, StandardMode>,
            _,
        >(|| u32::MAX);
    }

    #[test]
    fn signed_operations_reject_truncated_proofs() {
        let wire = decode_fixture_hex(TWO_OPS_HEX);
        // Cut the transfer proof short, then cut the inscription signature
        // short.
        for missing in [65, 1] {
            assert!(matches!(
                SignedOps::<Unverified, StandardMode>::decode_all(
                    &wire[..wire.len() - missing],
                    &0
                ),
                Err(DecodeError::UnexpectedEnd { .. })
            ));
        }
    }
}
