use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode, DecodeError};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[cfg(any(test, feature = "test-utils"))]
use crate::mantle::OpProof;
#[cfg(any(test, feature = "test-utils"))]
use crate::mantle::ops::op_proof::samples::sample_proof_for;
use crate::{
    crypto::{Digest as _, Hash, Hasher},
    mantle::{
        ledger::ProvableOperation as _,
        ops::{
            OPERATION_ID_V1, OpRef,
            channel::{
                channel_transfer::ChannelTransferOp, config::ChannelConfigOp, deposit::DepositOp,
                inscribe::InscriptionOp, withdraw::ChannelWithdrawOp,
            },
            internal::{OpDe, OpSer},
            leader_claim::LeaderClaimOp,
            pow::ClaimPowRewardOp,
            sdp::{SDPActiveOp, SDPDeclareOp, SDPWithdrawOp},
            transfer::TransferOp,
        },
        transactions::TxDecodeContext,
    },
};

pub trait OpId {
    fn op_id(&self) -> Hash {
        let mut encoded_bytes = OPERATION_ID_V1.clone();
        encoded_bytes.extend(self.op_bytes());
        Hasher::digest(&encoded_bytes).into()
    }

    fn op_bytes(&self) -> Vec<u8>;
}

impl<T: OpId> OpId for &T {
    fn op_id(&self) -> Hash {
        (*self).op_id()
    }

    fn op_bytes(&self) -> Vec<u8> {
        (*self).op_bytes()
    }
}

/// Core set of supported Mantle operations.
///
/// This type serves as the public-facing representation of [`OpSer`] and
/// [`OpDe`], delegating default serialization and deserialization to them.
///
/// Serialization and deserialization share a single [`serde_::OpWire`] wire
/// shape, which carries an `opcode` tag used to identify the correct variant.
/// Due to limitations in [`bincode`] and [`serde`]'s `#[serde(untagged)]`
/// enums, binary deserialization is routed through [`decode_op`] instead.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Op {
    ChannelInscribe(InscriptionOp),
    ChannelConfig(ChannelConfigOp),
    ChannelDeposit(DepositOp),
    ChannelWithdraw(ChannelWithdrawOp),
    ChannelTransfer(ChannelTransferOp),
    SDPDeclare(SDPDeclareOp),
    SDPWithdraw(SDPWithdrawOp),
    SDPActive(SDPActiveOp),
    LeaderClaim(LeaderClaimOp),
    Transfer(TransferOp),
    ClaimPowReward(ClaimPowRewardOp),
}

/// Delegates serialization through the [`OpInternal`] representation.
impl Serialize for Op {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            let op_ser = OpSer::from(self);
            op_ser.serialize(serializer)
        } else {
            let bytes = self.encode();
            serializer.serialize_bytes(&bytes)
        }
    }
}

/// Delegates deserialization through the [`OpDe`] representation.
///
/// If the deserializer is non-human-readable it falls back into custom
/// decoding via [`decode_op`]. Otherwise, it deserializes via [`OpDe`]'s
/// default behaviour.
impl<'de> Deserialize<'de> for Op {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            OpDe::deserialize(deserializer).map(Self::from)
        } else {
            let bytes = <Vec<u8>>::deserialize(deserializer)?;
            Self::decode(&bytes, &TxDecodeContext::UNBOUNDED)
                .map(|(_, op)| op)
                .map_err(serde::de::Error::custom)
        }
    }
}

// Op = Opcode OpPayload
impl BinaryEncode for Op {
    fn encoded_length(&self) -> usize {
        self.by_ref().encoded_length()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        self.by_ref().encode_into(out);
    }
}

impl BinaryDecode for Op {
    /// The layout of the transaction the Operation is decoded from, and the
    /// most bytes of data it may carry in the era it is decoded under.
    type Context = TxDecodeContext;

    fn decode<'input>(
        input: &'input [u8],
        context: &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let max_op_data_size = &context.max_op_data_size;
        let (input, opcode) = u8::decode(input, &())?;

        match opcode {
            InscriptionOp::CODE => InscriptionOp::decode(input, max_op_data_size)
                .map(|(rest, op)| (rest, Self::ChannelInscribe(op))),
            ChannelConfigOp::CODE => ChannelConfigOp::decode(input, &context.era)
                .map(|(rest, op)| (rest, Self::ChannelConfig(op))),
            DepositOp::CODE => DepositOp::decode(input, &context.max_deposit_metadata_size())
                .map(|(rest, op)| (rest, Self::ChannelDeposit(op))),
            ChannelWithdrawOp::CODE => ChannelWithdrawOp::decode(input, &())
                .map(|(rest, op)| (rest, Self::ChannelWithdraw(op))),
            ChannelTransferOp::CODE => ChannelTransferOp::decode(input, &())
                .map(|(rest, op)| (rest, Self::ChannelTransfer(op))),
            SDPDeclareOp::CODE => {
                SDPDeclareOp::decode(input, &()).map(|(rest, op)| (rest, Self::SDPDeclare(op)))
            }
            SDPWithdrawOp::CODE => SDPWithdrawOp::decode(input, &context.era)
                .map(|(rest, op)| (rest, Self::SDPWithdraw(op))),
            SDPActiveOp::CODE => {
                SDPActiveOp::decode(input, &()).map(|(rest, op)| (rest, Self::SDPActive(op)))
            }
            LeaderClaimOp::CODE => {
                LeaderClaimOp::decode(input, &()).map(|(rest, op)| (rest, Self::LeaderClaim(op)))
            }
            TransferOp::CODE => {
                TransferOp::decode(input, &()).map(|(rest, op)| (rest, Self::Transfer(op)))
            }
            ClaimPowRewardOp::CODE => ClaimPowRewardOp::decode(input, &())
                .map(|(rest, op)| (rest, Self::ClaimPowReward(op))),
            other => Err(DecodeError::unknown_discriminant::<Self>(u64::from(other))),
        }
    }
}

impl Op {
    #[must_use]
    pub fn by_ref(&self) -> OpRef<'_> {
        self.into()
    }

    #[must_use]
    pub fn as_str(&self) -> &'static str {
        self.by_ref().as_str()
    }

    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn sample_proof(&self) -> OpProof {
        match self {
            Self::ChannelInscribe(op) => sample_proof_for(op),
            Self::ChannelConfig(op) => sample_proof_for(op),
            Self::ChannelDeposit(op) => sample_proof_for(op),
            Self::ChannelWithdraw(op) => sample_proof_for(op),
            Self::ChannelTransfer(op) => sample_proof_for(op),
            Self::SDPDeclare(op) => sample_proof_for(op),
            Self::SDPWithdraw(op) => sample_proof_for(op),
            Self::SDPActive(op) => sample_proof_for(op),
            Self::LeaderClaim(op) => sample_proof_for(op),
            Self::Transfer(op) => sample_proof_for(op),
            Self::ClaimPowReward(op) => sample_proof_for(op),
        }
    }
}

macro_rules! impl_from_operation {
    ($($variant:ident => $operation:ident),* $(,)?) => {
        $(
            impl From<$operation> for Op {
                fn from(op: $operation) -> Self {
                    Self::$variant(op)
                }
            }
        )*
    };
}

impl_from_operation! {
    ChannelInscribe => InscriptionOp,
    ChannelConfig => ChannelConfigOp,
    ChannelDeposit => DepositOp,
    ChannelWithdraw => ChannelWithdrawOp,
    ChannelTransfer => ChannelTransferOp,
    SDPDeclare => SDPDeclareOp,
    SDPWithdraw => SDPWithdrawOp,
    SDPActive => SDPActiveOp,
    LeaderClaim => LeaderClaimOp,
    Transfer => TransferOp,
    ClaimPowReward => ClaimPowRewardOp,
}

#[cfg(test)]
mod tests {
    use lb_binary_codec::canonical::{BinaryDecode as _, BinaryEncode as _};

    use crate::mantle::{
        Op, OpProof,
        fixtures::ops::op_values::TRANSFER,
        ledger::ProvableOperation as _,
        ops::{channel::config::ChannelConfigOp, transfer::TransferOp},
        transactions::{Ops, TxDecodeContext},
    };

    #[test]
    fn serialize_to_json_tags_the_payload_with_the_opcode() {
        let op = Op::Transfer(TRANSFER.clone());
        let encoded_op = serde_json::to_value(&op).expect("the human-readable arm serializes");

        assert_eq!(
            encoded_op.get("opcode").expect("the json has an opcode"),
            &serde_json::json!(TransferOp::CODE)
        );
    }

    #[test]
    fn serialize_to_binary_leads_the_payload_with_the_opcode() {
        let op = Op::Transfer(TRANSFER.clone());
        let envelope = bincode::serialize(&op).expect("the binary arm serializes");
        let encoded_op = &envelope[size_of::<u64>()..];

        assert_eq!(encoded_op.first(), Some(&TransferOp::CODE));
    }

    #[test]
    fn deserialize_from_json_selects_the_variant_matching_the_opcode() {
        let op = Op::Transfer(TRANSFER.clone());
        let encoded_op = serde_json::to_value(&op).expect("the human-readable arm serializes");
        let decoded_op =
            serde_json::from_value::<Op>(encoded_op).expect("the human-readable arm deserializes");

        assert!(matches!(decoded_op, Op::Transfer(_)));
    }

    #[test]
    fn deserialize_from_binary_reads_the_encoded_operation() {
        let op = Op::Transfer(TRANSFER.clone());
        let encoded_op = bincode::serialize(&op).expect("the binary arm serializes");
        let decoded_op =
            bincode::deserialize::<Op>(&encoded_op).expect("the binary arm deserializes");

        assert!(matches!(decoded_op, Op::Transfer(_)));
    }

    /// Audit #374: a channel configuration is decoded under the era of its
    /// transaction, so a legacy-era one may keep a configuration threshold
    /// above the number of keys, as releases 0.3.1 to 0.3.6 accept.
    #[test]
    fn decode_reads_a_channel_configuration_under_the_era_of_its_transaction() {
        // The sample's two keys cannot reach a configuration threshold of 3,
        // the first of the two thresholds that close the encoding.
        let mut encoded = Op::ChannelConfig(ChannelConfigOp::sample()).encode_to_vec();
        let configuration_threshold = encoded.len() - 4;
        encoded[configuration_threshold..configuration_threshold + 2]
            .copy_from_slice(&3u16.to_le_bytes());

        assert!(Op::decode_all(&encoded, &TxDecodeContext::UNBOUNDED).is_err());
        let op = Op::decode_all(&encoded, &TxDecodeContext::UNBOUNDED_LEGACY)
            .expect("a legacy-era transaction may carry the configuration");
        assert_eq!(op.encode_to_vec(), encoded);
    }

    #[expect(clippy::match_same_arms, reason = "Clarity")]
    fn does_proof_match(op: &Op, op_proof: &OpProof) -> bool {
        match op {
            Op::ChannelInscribe(_) => matches!(op_proof, OpProof::Ed25519Sig(_)),
            Op::ChannelConfig(_) => matches!(op_proof, OpProof::ChannelMultiSigProof(_)),
            Op::ChannelDeposit(_) => matches!(op_proof, OpProof::ZkSig(_)),
            Op::ChannelWithdraw(_) => matches!(op_proof, OpProof::ChannelMultiSigProof(_)),
            Op::ChannelTransfer(_) => matches!(op_proof, OpProof::ChannelMultiSigProof(_)),
            Op::SDPDeclare(_) => matches!(op_proof, OpProof::ZkAndEd25519Sigs(_)),
            Op::SDPWithdraw(_) => matches!(op_proof, OpProof::ZkSig(_)),
            Op::SDPActive(_) => matches!(op_proof, OpProof::ZkSig(_)),
            Op::LeaderClaim(_) => matches!(op_proof, OpProof::PoC(_)),
            Op::Transfer(_) => matches!(op_proof, OpProof::ZkSig(_)),
            Op::ClaimPowReward(_) => matches!(op_proof, OpProof::None(_)),
        }
    }

    #[test]
    fn sample_proof_matches_the_kind_each_op_requires() {
        for op in &Ops::sample() {
            let proof = op.sample_proof();

            assert!(
                does_proof_match(op, &proof),
                "{} got the wrong proof kind: {proof:?}",
                op.as_str()
            );
        }
    }
}
