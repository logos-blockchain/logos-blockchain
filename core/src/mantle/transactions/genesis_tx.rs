use core::{
    fmt::{self, Display, Formatter},
    num::NonZero,
};

use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_groth16::Fr;
use lb_key_management_system_keys::keys::ZkPublicKey;
use lb_utils::bounded::{BoundedString, BoundedVec, UpperBoundedVec};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{
    crypto::{Digest as _, Hash, Hasher},
    era::ForkDigest,
    mantle::{
        ledger::{Value, verification_mode::GenesisMode},
        notes::{self, MAX_NOTE_LIST_LEN},
        ops::{
            Op, OpId as _, OpRef, SignedOp, SignedOperation,
            channel::{ChannelId, GENESIS_CHANNEL_ID, MsgId, inscribe::InscriptionOp},
            sdp::SDPDeclareOp,
        },
        traits::{GenesisTx as GenesisTxTrait, Hashable, MantleTx, genesis::GenesisOps, hashable},
        transactions::{
            MAX_OPS_PER_TX, OpRefs, SignedOps,
            hash::TxHash,
            states::{Preverified, Unverified},
        },
    },
};

/// The genesis transaction structure is always:
/// `ChannelInscribe` (genesis parameters) + `ChannelInscribe` (distribution) +
/// zero or more `SDPDeclareOp`. With maximum operations bounded in `Ops`.
pub const GENESIS_REQUIRED_OPS: usize = 2;
pub const MAX_GENESIS_DECLARATIONS: usize = MAX_OPS_PER_TX - GENESIS_REQUIRED_OPS; // 253
pub type GenesisDeclarations = UpperBoundedVec<
    SignedOperation<SDPDeclareOp, Preverified, GenesisMode>,
    MAX_GENESIS_DECLARATIONS,
>;

// An initial note as the distribution inscription publishes it.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, BinaryEncode, BinaryDecode,
)]
pub struct GenesisAllocation {
    pub value: Value,
    pub public_key: ZkPublicKey,
}

impl GenesisAllocation {
    // The initial note at `index` of the distribution inscription of op_id
    // `distribution_op_id`, its nonce derived as the ledger derives the nonce
    // of every note it creates. That inscription names the Cryptarchia
    // inscription as its parent, so no other Operation shares its op_id.
    #[must_use]
    pub fn note(&self, distribution_op_id: &Hash, index: usize) -> notes::Note {
        notes::Note::new(
            self.value,
            notes::derive_note_nonce(distribution_op_id, index, self.value, &self.public_key),
            self.public_key,
        )
    }
}

// The count is one byte.
pub type Distribution = UpperBoundedVec<GenesisAllocation, MAX_NOTE_LIST_LEN>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisTx {
    signed_ops: SignedOps<Preverified, GenesisMode>,
    genesis_parameters: GenesisParameters,
    distribution: Distribution,
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum Error {
    #[error("Genesis transaction must have gas price of zero")]
    InvalidGenesisGasPrice,
    #[error("Genesis block cannot contain this op: {0:?}")]
    UnsupportedGenesisOp(Vec<(usize, &'static str)>),
    #[error("Genesis transaction must have the Cryptarchia inscription as its first operation")]
    MissingInscription,
    #[error("Invalid genesis inscription: {0:?}")]
    InvalidInscription(Box<Op>), // TODO: Consider adding explanation
    #[error("Invalid genesis parameters inscription: {0}")]
    InvalidGenesisParameters(String),
    #[error("Too many operations in genesis transaction: {count}")]
    TooManyOps { count: usize },
    #[error("Genesis transaction must have the distribution inscription as its second operation")]
    MissingDistributionInscription,
    #[error("Invalid distribution inscription: {0}")]
    InvalidDistribution(String),
    #[error("Genesis declaration at operation {index} has inputs")]
    DeclarationWithInputs { index: usize },
    #[error("The genesis transaction carries the fork digest {0} instead of zero")]
    UnexpectedForkDigest(ForkDigest),
}

impl GenesisTx {
    /// The fork digest of the genesis transaction: 32 zero bytes, since every
    /// fork digest hashes the genesis block.
    pub const FORK_DIGEST: ForkDigest = ForkDigest::new([0; 32]);

    pub fn from_tx(signed_ops: SignedOps<Preverified, GenesisMode>) -> Result<Self, Error> {
        if signed_ops.fork_digest != Self::FORK_DIGEST {
            return Err(Error::UnexpectedForkDigest(signed_ops.fork_digest));
        }
        // Genesis transactions must contain the Cryptarchia inscription and the
        // distribution inscription, then may contain SDP declarations
        let (genesis_parameters, distribution) = match signed_ops.op_refs().as_slice() {
            [
                OpRef::ChannelInscribe(inscription),
                OpRef::ChannelInscribe(distribution),
                rest @ ..,
            ] => {
                let genesis_parameters = valid_genesis_inscription(inscription)?;
                let distribution = valid_distribution_inscription(inscription, distribution)?;

                let unsupported_ops = rest
                    .iter()
                    .enumerate()
                    .filter(|(_, op)| !matches!(op, OpRef::SDPDeclare(_)))
                    .map(|(index, op)| (index.strict_add(GENESIS_REQUIRED_OPS), op.as_str())) // The offset accounts for both inscriptions
                    .collect::<Vec<_>>();

                if !unsupported_ops.is_empty() {
                    return Err(Error::UnsupportedGenesisOp(unsupported_ops));
                }

                // Genesis Validation Exemptions 3: the declarations must have
                // no inputs.
                for (index, op) in rest.iter().enumerate() {
                    if matches!(op, OpRef::SDPDeclare(declaration) if !declaration.inputs.is_empty())
                    {
                        return Err(Error::DeclarationWithInputs {
                            index: index.strict_add(GENESIS_REQUIRED_OPS),
                        });
                    }
                }

                (genesis_parameters, distribution)
            }
            [OpRef::ChannelInscribe(_), ..] => {
                return Err(Error::MissingDistributionInscription);
            }
            _ => return Err(Error::MissingInscription),
        };

        Ok(Self {
            signed_ops,
            genesis_parameters,
            distribution,
        })
    }

    #[must_use]
    pub fn inscription(&self) -> &SignedOperation<InscriptionOp, Preverified, GenesisMode> {
        match self.signed_ops.first() {
            Some(SignedOp::ChannelInscribe(signed_operation)) => signed_operation,
            _ => unreachable!("GenesisTx always has a valid inscription as first op"),
        }
    }

    #[must_use]
    pub fn distribution_inscription(
        &self,
    ) -> &SignedOperation<InscriptionOp, Preverified, GenesisMode> {
        match self.signed_ops.get(1) {
            Some(SignedOp::ChannelInscribe(signed_operation)) => signed_operation,
            _ => unreachable!("GenesisTx always has a valid distribution inscription as second op"),
        }
    }

    #[must_use]
    pub const fn distribution(&self) -> &Distribution {
        &self.distribution
    }

    pub fn sdp_declarations(
        &self,
    ) -> impl Iterator<Item = &SignedOperation<SDPDeclareOp, Preverified, GenesisMode>> {
        self.signed_ops
            .inner()
            .iter()
            .skip(GENESIS_REQUIRED_OPS)
            .filter_map(|op| {
                if let SignedOp::SDPDeclare(signed_operation) = op {
                    Some(signed_operation)
                } else {
                    None
                }
            })
    }
}

fn valid_genesis_inscription(inscription: &InscriptionOp) -> Result<GenesisParameters, Error> {
    if inscription.parent != MsgId::root() {
        return Err(Error::InvalidInscription(Box::new(Op::ChannelInscribe(
            inscription.clone(),
        ))));
    }

    if inscription.channel_id != ChannelId::from([0; 32]) {
        return Err(Error::InvalidInscription(Box::new(Op::ChannelInscribe(
            inscription.clone(),
        ))));
    }

    if inscription.signer.as_bytes() != &[0; 32] {
        return Err(Error::InvalidInscription(Box::new(Op::ChannelInscribe(
            inscription.clone(),
        ))));
    }

    if !inscription.mini_blocks.is_empty() {
        return Err(Error::InvalidInscription(Box::new(Op::ChannelInscribe(
            inscription.clone(),
        ))));
    }

    GenesisParameters::decode_all(inscription.inscription.as_ref(), &())
        .map_err(|e| Error::InvalidGenesisParameters(format!("Decoding error: {e}")))
}

// The distribution inscription of Cryptarchia Initialization in the genesis
// spec: on the genesis channel, by the null key, chained to the genesis
// parameters inscription, publishing the value and public key of every initial
// note.
fn valid_distribution_inscription(
    parameters: &InscriptionOp,
    inscription: &InscriptionOp,
) -> Result<Distribution, Error> {
    if inscription.channel_id != GENESIS_CHANNEL_ID
        || inscription.signer.as_bytes() != &[0; 32]
        || inscription.parent != parameters.id()
        || !inscription.mini_blocks.is_empty()
    {
        return Err(Error::InvalidInscription(Box::new(Op::ChannelInscribe(
            inscription.clone(),
        ))));
    }

    let (rest, distribution) = Distribution::decode(inscription.inscription.as_ref(), &())
        .map_err(|e| Error::InvalidDistribution(format!("Decoding error: {e}")))?;
    if !rest.is_empty() {
        return Err(Error::InvalidDistribution(
            "Trailing bytes after the distribution".to_owned(),
        ));
    }

    Ok(distribution)
}

impl Hashable for GenesisTx {
    //noinspection RsTypeCheck: The type is correct, but the linter is confused
    // by the closure.
    const HASHER: hashable::Hasher<Self> = |tx| TxHash(Hasher::digest(tx.as_signing()).into());
    type Hash = TxHash;

    fn as_signing(&self) -> Vec<u8> {
        self.signed_ops.as_signing()
    }
}

impl MantleTx for GenesisTx {
    fn fork_digest(&self) -> ForkDigest {
        self.signed_ops.fork_digest
    }

    fn op_refs(&self) -> OpRefs<'_> {
        self.signed_ops.op_refs()
    }

    fn op_refs_iter(&self) -> impl Iterator<Item = OpRef<'_>> {
        self.signed_ops.op_refs_iter()
    }
}

impl GenesisTxTrait for GenesisTx {
    fn into_genesis_ops(self) -> GenesisOps {
        let mut signed_ops = self.signed_ops.into_iter();

        let inscription = match signed_ops.next() {
            Some(SignedOp::ChannelInscribe(signed_operation)) => signed_operation,
            _ => unreachable!("GenesisTx always has a valid inscription as first op"),
        }
        .into_state();

        let distribution_inscription = match signed_ops.next() {
            Some(SignedOp::ChannelInscribe(signed_operation)) => signed_operation,
            _ => unreachable!("GenesisTx always has a valid distribution inscription as second op"),
        }
        .into_state();

        let declarations = {
            let declarations_vec = signed_ops
                .filter_map(|signed_op| {
                    if let SignedOp::SDPDeclare(signed_operation) = signed_op {
                        Some(signed_operation)
                    } else {
                        None
                    }
                })
                .collect();
            GenesisDeclarations::new_unchecked(declarations_vec)
        };

        GenesisOps {
            inscription,
            distribution_inscription,
            declarations,
        }
    }

    fn genesis_parameters(&self) -> GenesisParameters {
        self.genesis_parameters.clone()
    }

    fn initial_notes(&self) -> Vec<notes::Note> {
        let distribution_op_id = self.distribution_inscription().operation().op_id();
        self.distribution
            .iter()
            .enumerate()
            .map(|(index, allocation)| allocation.note(&distribution_op_id, index))
            .collect()
    }
}

impl Serialize for GenesisTx {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        // Skip self.genesis_parameters and self.distribution as they are
        // parsed from the inscription ops
        self.signed_ops.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for GenesisTx {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let tx =
            SignedOps::<Unverified, GenesisMode>::deserialize(deserializer)?.into_state_trusted();
        Self::from_tx(tx).map_err(serde::de::Error::custom)
    }
}

pub const MAX_CHAIN_ID_SIZE: usize = u8::MAX as usize;
type ChainIdBoundedVec = BoundedVec<u8, 1, MAX_CHAIN_ID_SIZE>;
/// A chain ID is a UTF-8 string whose byte length is bounded to
/// `[1, MAX_CHAIN_ID_SIZE]`. The length invariant is owned by [`Bounded`];
/// the UTF-8 and domain rules live on [`ChainId`] below.
type ChainIdBoundedString = BoundedString<1, MAX_CHAIN_ID_SIZE>;

#[derive(
    Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, BinaryDecode,
)]
#[serde(transparent)]
#[decode(try_from = "ChainIdBoundedVec")]
pub struct ChainId(ChainIdBoundedString);

impl ChainId {
    #[must_use]
    pub const fn new_unchecked(addr: String) -> Self {
        Self(BoundedString::new_unchecked(addr))
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0.into_inner()
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.as_inner().len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.as_inner().is_empty()
    }
}

impl Display for ChainId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl AsRef<str> for ChainId {
    fn as_ref(&self) -> &str {
        self.0.as_inner().as_str()
    }
}

impl AsRef<[u8]> for ChainId {
    fn as_ref(&self) -> &[u8] {
        self.0.as_inner().as_bytes()
    }
}

impl TryFrom<String> for ChainId {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let bounded_chain_id =
            ChainIdBoundedString::try_from(value).map_err(|e| format!("Invalid chain ID: {e}"))?;

        Ok(Self(bounded_chain_id))
    }
}

impl TryFrom<Vec<u8>> for ChainId {
    type Error = String;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        let string = String::from_utf8(value).map_err(|e| format!("Invalid UTF-8 string: {e}"))?;
        Self::try_from(string)
    }
}

impl<const MIN: usize, const MAX: usize> TryFrom<BoundedVec<u8, MIN, MAX>> for ChainId {
    type Error = String;

    fn try_from(value: BoundedVec<u8, MIN, MAX>) -> Result<Self, Self::Error> {
        const {
            assert!(MIN >= 1, "Min size cannot be less than 1.");
            assert!(
                MAX <= MAX_CHAIN_ID_SIZE,
                "Max size cannot be greater than MAX_CHAIN_ID_SIZE."
            );
        }
        Self::try_from(value.into_inner())
    }
}

impl BinaryEncode for ChainId {
    fn encoded_length(&self) -> usize {
        self.0.to_vec().encoded_length()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        self.0.to_vec().encode_into(out);
    }
}

/// Time at which the chain should start. u32 suffices: we only need the
/// positive half of the i64 Unix timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, BinaryEncode, BinaryDecode)]
pub struct GenesisTime(u32);

impl GenesisTime {
    #[must_use]
    pub const fn new(seconds_since_epoch: u32) -> Self {
        Self(seconds_since_epoch)
    }

    /// Seconds since the Unix epoch, the unit a Unix timestamp is defined in.
    #[must_use]
    pub const fn unix_timestamp(self) -> u32 {
        self.0
    }
}

impl From<GenesisTime> for OffsetDateTime {
    fn from(value: GenesisTime) -> Self {
        Self::from_unix_timestamp(i64::from(value.0))
            .expect("u32 unix timestamp is always a valid OffsetDateTime")
    }
}

impl TryFrom<OffsetDateTime> for GenesisTime {
    type Error = String;
    fn try_from(dt: OffsetDateTime) -> Result<Self, Self::Error> {
        u32::try_from(dt.unix_timestamp())
            .map(Self)
            .map_err(|_| format!("datetime {dt:?} does not fit in u32"))
    }
}

/// The parameters of a chain, encoded as an inscription in its genesis block.
#[derive(Debug, Clone, PartialEq, Eq, BinaryEncode, BinaryDecode)]
pub struct GenesisParameters {
    pub chain_id: ChainId,
    pub start_time: GenesisTime,
    pub epoch_nonce: Fr,
    /// `S_cap`: the most tokens the chain will ever hold. The block rewards
    /// scale with it.
    pub max_supply: Value,
    /// The balance the `PoW` reward pool starts with, five thousandths of the
    /// cap in the genesis spec.
    pub pow_reward_pool: Value,
    /// `B_0`: the balance the rewards reserve starts with, `I_max · S_cap · Y`
    /// in the block rewards spec.
    pub rewards_reserve: Value,
    /// `P_STR(0)`: the storage gas price of the first epoch. The market moves
    /// the price by a fraction of itself, so a zero price would stay zero.
    pub storage_gas_price: NonZero<u64>,
    /// The execution base fee of the first block. The
    /// market moves the fee by a fraction of itself, so a zero fee would stay
    /// zero.
    pub execution_gas_price: NonZero<u64>,
}

#[cfg(test)]
mod tests {
    use lb_binary_codec::canonical::DecodeError;
    use lb_groth16::{AdditiveGroup as _, CompressedGroth16Proof, Field as _};
    use lb_key_management_system_keys::keys::{
        Ed25519Key, Ed25519PublicKey, Ed25519Signature, UnverifiedEd25519PublicKey,
    };
    use num_bigint::BigUint;

    use super::*;
    use crate::{
        mantle::{
            Note, OpProof,
            notes::{InputNullifiers, NoteNullifier, OutputCommitments},
            ops::{
                ChannelInscribeProof, ZkTransferProof,
                channel::inscribe::{Inscription, MiniBlock, MiniBlocks, Step},
            },
            transactions::{OpProofs, Ops, TxList},
        },
        sdp::{Locator, ProviderId, ServiceType},
    };

    fn inscription_op(
        channel_id: ChannelId,
        genesis_parameters: &GenesisParameters,
        parent: MsgId,
        signer: UnverifiedEd25519PublicKey,
    ) -> InscriptionOp {
        InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(genesis_parameters.encode_to_vec()),
            parent,
            signer,
            mini_blocks: MiniBlocks::default(),
        }
    }

    fn genesis_parameters() -> GenesisParameters {
        GenesisParameters {
            chain_id: "test".to_owned().try_into().unwrap(),
            start_time: GenesisTime::new(1000),
            epoch_nonce: Fr::ZERO,
            max_supply: 1000,
            pow_reward_pool: 5,
            rewards_reserve: 100,
            storage_gas_price: NonZero::<u64>::MIN,
            execution_gas_price: NonZero::<u64>::MIN,
        }
    }

    fn sdp_declare_op(
        note_to_use: Note,
        zk_id_value: u8,
        verifying_key: Ed25519PublicKey,
    ) -> SDPDeclareOp {
        SDPDeclareOp {
            service_type: ServiceType::BlendNetwork,
            inputs: InputNullifiers::default(),
            commitment_merkle_root: Fr::ZERO,
            amount: note_to_use.value,
            zk_id: ZkPublicKey::new(BigUint::from(zk_id_value).into()),
            note_pk: ZkPublicKey::new(BigUint::from(zk_id_value).into()),
            note_stake_pk: ZkPublicKey::new(BigUint::from(zk_id_value).into()),
            provider_id: ProviderId(verifying_key),
            locators: "/ip4/1.1.1.1/udp/3000".parse::<Locator>().unwrap().into(),
        }
    }

    // Helper function to create a test note
    fn create_test_note(value: Value, nonce: u64) -> Note {
        Note::new(
            value,
            Fr::from(nonce),
            ZkPublicKey::from(BigUint::from(123u64)),
        )
    }

    fn allocation(value: Value, key: u64) -> GenesisAllocation {
        GenesisAllocation {
            value,
            public_key: ZkPublicKey::new(Fr::from(key)),
        }
    }

    fn allocations() -> [GenesisAllocation; 1] {
        [allocation(1000, 123)]
    }

    fn parameters_op() -> InscriptionOp {
        inscription_op(
            GENESIS_CHANNEL_ID,
            &genesis_parameters(),
            MsgId::root(),
            UnverifiedEd25519PublicKey::from_bytes(&[0; 32]).unwrap(),
        )
    }

    fn distribution_op(
        parameters: &InscriptionOp,
        allocations: &[GenesisAllocation],
    ) -> InscriptionOp {
        InscriptionOp {
            channel_id: GENESIS_CHANNEL_ID,
            inscription: Inscription::new_unchecked(
                Distribution::try_from_iter(allocations.iter().copied())
                    .unwrap()
                    .encode_to_vec(),
            ),
            parent: parameters.id(),
            signer: UnverifiedEd25519PublicKey::from_bytes(&[0; 32]).unwrap(),
            mini_blocks: MiniBlocks::default(),
        }
    }

    fn inscription_proof() -> OpProof {
        OpProof::ChannelInscribe(ChannelInscribeProof::without_steps(Ed25519Signature::zero()))
    }

    // Helper function to create a basic signed transaction
    // Genesis transactions don't need verified proofs for Blob/Inscription ops
    fn create_trusted_tx(
        ops: Vec<Op>,
        op_proofs_vec: Vec<OpProof>,
    ) -> SignedOps<Preverified, GenesisMode> {
        let mantle_tx = Ops::new(GenesisTx::FORK_DIGEST, TxList::new_unchecked(ops));
        let mut op_proofs = OpProofs::new_unchecked(Vec::new());
        for proof in op_proofs_vec {
            op_proofs.try_push(proof).unwrap();
        }
        SignedOps::from_parts_trusted(mantle_tx, op_proofs).unwrap()
    }
    #[test]
    fn test_inscription_fields() {
        // check inscription with channel id [1; 32] fails
        let c = inscription_op(
            ChannelId::from([1; 32]),
            &genesis_parameters(),
            MsgId::root(),
            UnverifiedEd25519PublicKey::from_bytes(&[0; 32]).unwrap(),
        );
        let tx = create_trusted_tx(
            vec![
                Op::ChannelInscribe(c.clone()),
                Op::ChannelInscribe(distribution_op(&c, &allocations())),
            ],
            vec![inscription_proof(), inscription_proof()],
        );
        assert!(matches!(
            GenesisTx::from_tx(tx),
            Err(Error::InvalidInscription(_))
        ));

        // check inscription with non-root parent fails
        let c = inscription_op(
            ChannelId::from([0; 32]),
            &genesis_parameters(),
            MsgId::from([1; 32]),
            UnverifiedEd25519PublicKey::from_bytes(&[0; 32]).unwrap(),
        );
        let tx = create_trusted_tx(
            vec![
                Op::ChannelInscribe(c.clone()),
                Op::ChannelInscribe(distribution_op(&c, &allocations())),
            ],
            vec![inscription_proof(), inscription_proof()],
        );
        assert!(matches!(
            GenesisTx::from_tx(tx),
            Err(Error::InvalidInscription(_))
        ));

        // check inscription with non-zero signer fails
        let c = inscription_op(
            ChannelId::from([0; 32]),
            &genesis_parameters(),
            MsgId::root(),
            UnverifiedEd25519PublicKey::from_bytes(&[1; 32]).unwrap(),
        );
        let tx = create_trusted_tx(
            vec![
                Op::ChannelInscribe(c.clone()),
                Op::ChannelInscribe(distribution_op(&c, &allocations())),
            ],
            vec![inscription_proof(), inscription_proof()],
        );
        assert!(matches!(
            GenesisTx::from_tx(tx),
            Err(Error::InvalidInscription(_))
        ));

        // check valid inscription passes
        let c = inscription_op(
            ChannelId::from([0; 32]),
            &genesis_parameters(),
            MsgId::root(),
            UnverifiedEd25519PublicKey::from_bytes(&[0; 32]).unwrap(),
        );
        let tx = create_trusted_tx(
            vec![
                Op::ChannelInscribe(c.clone()),
                Op::ChannelInscribe(distribution_op(&c, &allocations())),
            ],
            vec![inscription_proof(), inscription_proof()],
        );
        assert!(GenesisTx::from_tx(tx).is_ok());
    }

    #[test]
    fn from_tx_rejects_a_fork_digest_other_than_zero() {
        let parameters = parameters_op();
        let mut tx = create_trusted_tx(
            vec![
                Op::ChannelInscribe(parameters.clone()),
                Op::ChannelInscribe(distribution_op(&parameters, &allocations())),
            ],
            vec![inscription_proof(), inscription_proof()],
        );
        tx.fork_digest = ForkDigest::new([1; 32]);

        assert_eq!(
            GenesisTx::from_tx(tx),
            Err(Error::UnexpectedForkDigest(ForkDigest::new([1; 32])))
        );
    }

    #[test]
    fn test_genesis_inscription_ops() {
        let c = parameters_op();
        let d = distribution_op(&c, &allocations());

        // Test cases: (operations, expected_error)
        let test_cases = [
            // no inscription -> error
            (vec![], Some(Error::MissingInscription)),
            // no distribution inscription -> error
            (
                vec![Op::ChannelInscribe(c.clone())],
                Some(Error::MissingDistributionInscription),
            ),
            // both inscriptions -> ok
            (
                vec![
                    Op::ChannelInscribe(c.clone()),
                    Op::ChannelInscribe(d.clone()),
                ],
                None,
            ),
            // a third inscription -> error
            (
                vec![
                    Op::ChannelInscribe(c.clone()),
                    Op::ChannelInscribe(d),
                    Op::ChannelInscribe(c),
                ],
                Some(Error::UnsupportedGenesisOp(vec![(2, "ChannelInscribe")])),
            ),
        ];

        // Execute all test cases
        for (ops, expected_err) in test_cases {
            let ops_proofs = ops.iter().map(Op::sample_proof).collect::<Vec<_>>();
            let tx = create_trusted_tx(ops, ops_proofs);
            let result = GenesisTx::from_tx(tx);
            match expected_err {
                Some(expected) => assert_eq!(result, Err(expected)),
                None => assert!(result.is_ok()),
            }
        }
    }

    #[test]
    fn test_genesis_sdp_ops() {
        let c = parameters_op();
        let d = distribution_op(&c, &allocations());
        let verifying_key = Ed25519Key::from_bytes(&[1; _]).public_key();
        let utxo1 = create_test_note(1000, 0);
        let utxo2 = create_test_note(2000, 1);
        let sdp_declare_op_helper = |note_to_use: Note, zk_id_value: u8| {
            sdp_declare_op(note_to_use, zk_id_value, verifying_key)
        };

        // Test cases: (operations, expected_error)
        let test_cases = [
            // SDP without inscription
            (
                vec![Op::SDPDeclare(sdp_declare_op_helper(utxo1, 0))],
                Some(Error::MissingInscription),
            ),
            // SDP without distribution inscription
            (
                vec![
                    Op::ChannelInscribe(c.clone()),
                    Op::SDPDeclare(sdp_declare_op_helper(utxo1, 0)),
                ],
                Some(Error::MissingDistributionInscription),
            ),
            // Valid SDP combinations
            (
                vec![
                    Op::ChannelInscribe(c.clone()),
                    Op::ChannelInscribe(d.clone()),
                    Op::SDPDeclare(sdp_declare_op_helper(utxo1, 0)),
                ],
                None,
            ),
            (
                vec![
                    Op::ChannelInscribe(c),
                    Op::ChannelInscribe(d),
                    Op::SDPDeclare(sdp_declare_op_helper(utxo1, 0)),
                    Op::SDPDeclare(sdp_declare_op_helper(utxo2, 1)),
                ],
                None,
            ),
        ];

        // Execute all test cases
        for (ops, expected_err) in test_cases {
            let ops_proofs = ops.iter().map(Op::sample_proof).collect::<Vec<_>>();
            let tx = create_trusted_tx(ops, ops_proofs);
            let result = GenesisTx::from_tx(tx);
            match expected_err {
                Some(expected) => assert_eq!(result, Err(expected)),
                None => assert!(result.is_ok()),
            }
        }
    }

    #[test]
    fn test_genesis_tx_serde() {
        // Create a genesis transaction with inscription (no signature proof
        // required)
        let c = parameters_op();
        let signed_mantle_tx = create_trusted_tx(
            vec![
                Op::ChannelInscribe(c.clone()),
                Op::ChannelInscribe(distribution_op(&c, &allocations())),
            ],
            vec![inscription_proof(), inscription_proof()],
        );
        let genesis_tx = GenesisTx::from_tx(signed_mantle_tx).expect("Valid genesis transaction");

        // Serialize to JSON
        let json_str = serde_json::to_string(&genesis_tx).expect("Serialization should succeed");

        // Deserialize from JSON
        let deserialized: GenesisTx = serde_json::from_str(&json_str).unwrap();

        // Verify they're equal
        assert_eq!(genesis_tx, deserialized);
    }

    #[test]
    fn test_genesis_time_boundaries() {
        // The u32::MAX unix timestamp is the largest value `GenesisTime`
        // accepts.
        let max = OffsetDateTime::from_unix_timestamp(i64::from(u32::MAX)).unwrap();
        assert_eq!(
            GenesisTime::try_from(max).unwrap(),
            GenesisTime::new(u32::MAX)
        );

        // One second past u32::MAX must be rejected.
        let overflow = OffsetDateTime::from_unix_timestamp(i64::from(u32::MAX) + 1).unwrap();
        assert!(GenesisTime::try_from(overflow).is_err());

        // Pre-epoch (negative) must be rejected.
        let pre_epoch = OffsetDateTime::from_unix_timestamp(-1).unwrap();
        assert!(GenesisTime::try_from(pre_epoch).is_err());
    }

    #[test]
    fn test_genesis_parameters_decode_errors() {
        // A single byte is a complete 1-byte chain_id length prefix of 0, which
        // is below the chain_id minimum length of 1.
        assert!(matches!(
            GenesisParameters::decode(&[0; 1], &()).unwrap_err(),
            DecodeError::LengthOutOfBounds { .. }
        ));

        // Genuinely too short: not even the length prefix can be read.
        assert!(matches!(
            GenesisParameters::decode(&[], &()).unwrap_err(),
            DecodeError::UnexpectedEnd { .. }
        ));

        // Wrong length (chain_id_len says 100 but only a few bytes follow)
        let mut bad = vec![0; 48];
        bad[0] = 100; // chain_id_len = 100
        assert!(matches!(
            GenesisParameters::decode(&bad, &()).unwrap_err(),
            DecodeError::UnexpectedEnd { .. }
        ));

        // Invalid UTF-8 chain_id. The chain_id bytes begin right after its
        // single-byte length prefix, so index 1 is the first UTF-8 byte.
        let mut encoded = genesis_parameters().encode_to_vec();
        encoded[1] = 0xFF; // corrupt the first chain_id UTF-8 byte
        assert!(matches!(
            GenesisParameters::decode(&encoded, &()).unwrap_err(),
            DecodeError::InvalidValue { .. }
        ));
    }

    // The example of Cryptarchia Parameters in the genesis spec, followed by a
    // supply cap of 10^10 LOGOS, a PoW reward pool of 5 * 10^7 LOGOS, a rewards
    // reserve of 10^9 LOGOS and genesis gas prices of 1 LOGOS: the inscription
    // decodes to exactly the eight parameters.
    #[test]
    fn genesis_parameters_decode_the_spec_example() {
        let inscription = hex::decode(
            "186c6f676f732d626c6f636b636861696e2d6d61696e6e6574030f5c69abcdef1234567890abcdef1234567890abcdef1234567890abcdef12345678000000e8890423c78a0000c52ebca2b100000064a7b3b6e00d00ca9a3b0000000000ca9a3b00000000",
        )
        .unwrap();
        let parameters = GenesisParameters::decode_all(&inscription, &()).unwrap();

        assert_eq!(
            parameters.chain_id,
            ChainId::try_from("logos-blockchain-mainnet".to_owned()).unwrap()
        );
        assert_eq!(parameters.start_time, GenesisTime::new(1_767_640_835));
        assert_eq!(parameters.max_supply, 10_000_000_000_000_000_000);
        assert_eq!(parameters.pow_reward_pool, 50_000_000_000_000_000);
        assert_eq!(parameters.rewards_reserve, 1_000_000_000_000_000_000);
        assert_eq!(parameters.storage_gas_price.get(), 1_000_000_000);
        assert_eq!(parameters.execution_gas_price.get(), 1_000_000_000);
        assert_eq!(
            hex::encode(parameters.encode_to_vec()),
            hex::encode(inscription)
        );
    }
    #[test]
    fn test_genesis_tx_genesis_parameters() {
        let param = genesis_parameters();
        let c = inscription_op(
            ChannelId::from([0; 32]),
            &param,
            MsgId::root(),
            UnverifiedEd25519PublicKey::from_bytes(&[0; 32]).unwrap(),
        );
        let tx = create_trusted_tx(
            vec![
                Op::ChannelInscribe(c.clone()),
                Op::ChannelInscribe(distribution_op(&c, &allocations())),
            ],
            vec![inscription_proof(), inscription_proof()],
        );
        let genesis_tx = GenesisTx::from_tx(tx).unwrap();
        assert_eq!(genesis_tx.genesis_parameters(), param);
    }

    // Genesis Validation Exemptions 3: the declarations must have no inputs.
    #[test]
    fn from_tx_rejects_a_declaration_with_inputs() {
        let verifying_key = Ed25519Key::from_bytes(&[1; _]).public_key();
        let with_inputs = SDPDeclareOp {
            inputs: [NoteNullifier(Fr::ONE)].into(),
            ..sdp_declare_op(create_test_note(1000, 0), 1, verifying_key)
        };
        let without_inputs = SDPDeclareOp {
            inputs: InputNullifiers::default(),
            ..sdp_declare_op(create_test_note(1000, 0), 0, verifying_key)
        };
        let c = parameters_op();
        let d = distribution_op(&c, &allocations());
        let ops = vec![
            Op::ChannelInscribe(c),
            Op::ChannelInscribe(d),
            Op::SDPDeclare(without_inputs),
            Op::SDPDeclare(with_inputs),
        ];
        let ops_proofs = ops.iter().map(Op::sample_proof).collect::<Vec<_>>();

        assert_eq!(
            GenesisTx::from_tx(create_trusted_tx(ops, ops_proofs)),
            Err(Error::DeclarationWithInputs { index: 3 })
        );
    }
    #[test]
    fn into_genesis_ops_splits_the_inscriptions_and_the_declarations() {
        let verifying_key = Ed25519Key::from_bytes(&[1; _]).public_key();
        let utxo = create_test_note(1000, 0);
        let declare_op = sdp_declare_op(utxo, 0, verifying_key);
        let inscribe_op = inscription_op(
            ChannelId::from([0; 32]),
            &genesis_parameters(),
            MsgId::root(),
            UnverifiedEd25519PublicKey::from_bytes(&[0; 32]).unwrap(),
        );
        let distribution = distribution_op(&inscribe_op, &allocations());
        let tx = create_trusted_tx(
            vec![
                Op::ChannelInscribe(inscribe_op.clone()),
                Op::ChannelInscribe(distribution.clone()),
                Op::SDPDeclare(declare_op.clone()),
            ],
            vec![
                OpProof::ChannelInscribe(ChannelInscribeProof::without_steps(
                    Ed25519Signature::zero(),
                )),
                inscription_proof(),
                Op::SDPDeclare(declare_op.clone()).sample_proof(),
            ],
        );
        let genesis_tx = GenesisTx::from_tx(tx).expect("the genesis transaction is well formed");

        let genesis_ops = genesis_tx.into_genesis_ops();

        assert_eq!(genesis_ops.inscription.operation(), &inscribe_op);
        assert_eq!(
            genesis_ops.distribution_inscription.operation(),
            &distribution
        );
        assert_eq!(
            genesis_ops
                .declarations
                .iter()
                .map(SignedOperation::operation)
                .collect::<Vec<_>>(),
            vec![&declare_op]
        );
    }

    #[test]
    fn distribution_encodes_the_count_then_each_value_and_key() {
        let distribution =
            Distribution::try_from_iter([allocation(1000, 7), allocation(2000, 8)]).unwrap();
        assert_eq!(
            hex::encode(distribution.encode_to_vec()),
            "02e8030000000000000700000000000000000000000000000000000000000000000000000000000000d0070000000000000800000000000000000000000000000000000000000000000000000000000000"
        );
    }

    #[test]
    fn initial_notes_take_nonces_derived_from_the_distribution_inscription() {
        let allocations: Vec<GenesisAllocation> =
            (1..=9u64).map(|i| allocation(100 * i, i)).collect();
        let cryptarchia = parameters_op();
        let distribution = distribution_op(&cryptarchia, &allocations);
        let tx = create_trusted_tx(
            vec![
                Op::ChannelInscribe(cryptarchia),
                Op::ChannelInscribe(distribution.clone()),
            ],
            vec![inscription_proof(), inscription_proof()],
        );
        let genesis_tx = GenesisTx::from_tx(tx).expect("the distribution decodes");
        assert_eq!(genesis_tx.distribution().as_slice(), allocations.as_slice());
        // More than the eight outputs of a ZkTransfer, each nonce derived as
        // the ledger derives the nonce of every note it creates.
        let op_id = distribution.op_id();
        assert_eq!(
            genesis_tx.initial_notes(),
            allocations
                .iter()
                .enumerate()
                .map(|(index, allocation)| Note::new(
                    allocation.value,
                    notes::derive_note_nonce(
                        &op_id,
                        index,
                        allocation.value,
                        &allocation.public_key
                    ),
                    allocation.public_key,
                ))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn from_tx_rejects_a_malformed_distribution_inscription() {
        let allocations = [allocation(1000, 7), allocation(2000, 8)];
        let cryptarchia = parameters_op();
        let from_tx = |distribution: InscriptionOp| {
            GenesisTx::from_tx(create_trusted_tx(
                vec![
                    Op::ChannelInscribe(cryptarchia.clone()),
                    Op::ChannelInscribe(distribution),
                ],
                vec![inscription_proof(), inscription_proof()],
            ))
        };
        let matching = || distribution_op(&cryptarchia, &allocations);

        assert!(from_tx(matching()).is_ok());
        let mut trailing = matching();
        trailing.inscription =
            Inscription::new_unchecked([trailing.inscription.as_slice(), &[0u8]].concat());
        assert!(matches!(
            from_tx(trailing),
            Err(Error::InvalidDistribution(_))
        ));
        let orphan = InscriptionOp {
            parent: MsgId::root(),
            ..matching()
        };
        assert!(matches!(from_tx(orphan), Err(Error::InvalidInscription(_))));
    }

    #[test]
    fn from_tx_rejects_trailing_parameter_bytes_and_genesis_steps() {
        let mut trailing = parameters_op();
        trailing.inscription =
            Inscription::new_unchecked([trailing.inscription.as_slice(), &[0u8]].concat());
        let tx = create_trusted_tx(
            vec![
                Op::ChannelInscribe(trailing.clone()),
                Op::ChannelInscribe(distribution_op(&trailing, &allocations())),
            ],
            vec![inscription_proof(), inscription_proof()],
        );
        assert!(matches!(
            GenesisTx::from_tx(tx),
            Err(Error::InvalidGenesisParameters(_))
        ));

        let step = Step {
            inputs: [NoteNullifier(Fr::ONE)].into(),
            outputs: OutputCommitments::default(),
            commitment_merkle_root: Fr::ZERO,
            inscription: Inscription::default(),
        };
        let with_step = InscriptionOp {
            mini_blocks: [MiniBlock::from([step])].into(),
            ..parameters_op()
        };
        let tx = create_trusted_tx(
            vec![
                Op::ChannelInscribe(with_step.clone()),
                Op::ChannelInscribe(distribution_op(&with_step, &allocations())),
            ],
            vec![
                OpProof::ChannelInscribe(ChannelInscribeProof::new(
                    Ed25519Signature::zero(),
                    vec![ZkTransferProof::new(CompressedGroth16Proof::from_bytes(
                        &[0u8; 128],
                    ))],
                )),
                inscription_proof(),
            ],
        );
        assert!(matches!(
            GenesisTx::from_tx(tx),
            Err(Error::InvalidInscription(_))
        ));
    }
}
