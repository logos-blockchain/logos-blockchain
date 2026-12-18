use core::fmt::{self, Debug, Formatter};

use ark_ff::PrimeField as _;
use blake2::Digest as _;
#[cfg(test)]
use lb_binary_codec::bincode::SerializeOp as _;
use lb_binary_codec::{
    bincode::BoundedSerializeOp,
    canonical::{BinaryDecode, BinaryEncode, DecodeError},
};
use lb_cryptarchia_engine::Slot;
use lb_groth16::Fr;
use serde::{Deserialize, Serialize};

mod fixtures;

use crate::{
    crypto::Hasher,
    era::ForkFingerprint,
    mantle::{Value, notes::NoteCommitment, transactions::GenesisTx},
    proofs::leader_proof::{Groth16LeaderProof, LeaderProof, LeaderPublic},
    utils::{display_hex_bytes_newtype, serde_bytes_newtype},
};

pub const HEADER_BINCODE_SIZE: usize = <Slot as BoundedSerializeOp>::MAX_ENCODED_SIZE
    + <ForkFingerprint as BoundedSerializeOp>::MAX_ENCODED_SIZE
    + <HeaderId as BoundedSerializeOp>::MAX_ENCODED_SIZE
    + <ContentId as BoundedSerializeOp>::MAX_ENCODED_SIZE
    + <Groth16LeaderProof as BoundedSerializeOp>::MAX_ENCODED_SIZE;

#[derive(Clone, Eq, PartialEq, Copy, Hash, PartialOrd, Ord, BinaryEncode, BinaryDecode)]
pub struct HeaderId([u8; 32]);

impl HeaderId {
    /// The fixed-size canonical representation of a header identifier.
    pub const CANONICAL_ENCODED_SIZE: usize = 32;
}

impl Debug for HeaderId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "HeaderId({})", hex::encode(self.0))
    }
}

#[derive(Clone, Eq, PartialEq, Copy, Hash, BinaryEncode, BinaryDecode)]
pub struct ContentId([u8; 32]);

impl ContentId {
    /// The fixed-size canonical representation of a content identifier.
    pub const CANONICAL_ENCODED_SIZE: usize = 32;
}

impl Debug for ContentId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "ContentId({})", hex::encode(self.0))
    }
}

#[derive(Clone, Eq, PartialEq, Copy)]
pub struct Nonce([u8; 32]);

impl Debug for Nonce {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "Nonce({})", hex::encode(self.0))
    }
}

/// A block header.
///
/// Its canonical encoding is its fields in this order, with no version byte:
/// `slot (8B LE) || schedule_fingerprint (2B) || parent_block (32B) ||
/// body_root (32B) || proof_of_leadership (200B)`, 274 bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, BinaryEncode, BinaryDecode)]
pub struct Header {
    // The first field, which must never change across eras. A node reads the slot
    // to learn which era's rules parse the rest of the header.
    slot: Slot,
    schedule_fingerprint: ForkFingerprint,
    parent_block: HeaderId,
    body_root: ContentId,
    proof_of_leadership: Groth16LeaderProof,
}

impl Header {
    /// The fixed-size canonical representation of a header.
    pub const CANONICAL_ENCODED_SIZE: usize = Slot::CANONICAL_ENCODED_SIZE
        + ForkFingerprint::CANONICAL_ENCODED_SIZE
        + HeaderId::CANONICAL_ENCODED_SIZE
        + ContentId::CANONICAL_ENCODED_SIZE
        + Groth16LeaderProof::CANONICAL_ENCODED_SIZE;

    /// Reads the slot the encoded header `input` opens with, leaving the rest
    /// undecoded.
    pub fn peek_slot(input: &[u8]) -> Result<Slot, DecodeError> {
        Slot::peek_decode(input, &())
    }

    #[must_use]
    pub const fn parent(&self) -> HeaderId {
        self.parent_block
    }

    #[must_use]
    pub fn id(&self) -> HeaderId {
        block_id(
            &self.parent_block,
            self.slot,
            self.schedule_fingerprint,
            &self.body_root,
            &self.proof_of_leadership.reward_commitment(),
            self.proof_of_leadership.reward_value(),
            &self.proof_of_leadership.entropy(),
        )
    }

    // The `msg` the proof of leadership of the header is bound to.
    #[must_use]
    pub fn pol_msg(&self) -> Fr {
        pol_msg(&self.id())
    }

    #[must_use]
    pub const fn leader_proof(&self) -> &Groth16LeaderProof {
        &self.proof_of_leadership
    }

    #[must_use]
    pub const fn body_root(&self) -> &ContentId {
        &self.body_root
    }

    #[must_use]
    pub const fn slot(&self) -> Slot {
        self.slot
    }

    /// The schedule fingerprint the block's proposer reports: the fingerprint
    /// of the fork of the next era in its schedule, or of the era of the
    /// block's slot when it schedules no later era, which shows which schedule
    /// it runs up to that era, or, in the epoch the proposer starts in, the
    /// one that the schedule it reported from before gives. No rule reads it.
    #[must_use]
    pub const fn schedule_fingerprint(&self) -> ForkFingerprint {
        self.schedule_fingerprint
    }

    #[must_use]
    pub const fn parent_block(&self) -> HeaderId {
        self.parent_block
    }

    #[must_use]
    pub const fn new(
        parent_block: HeaderId,
        body_root: ContentId,
        slot: Slot,
        schedule_fingerprint: ForkFingerprint,
        proof_of_leadership: Groth16LeaderProof,
    ) -> Self {
        Self {
            slot,
            schedule_fingerprint,
            parent_block,
            body_root,
            proof_of_leadership,
        }
    }

    #[must_use]
    pub fn genesis(tx: &GenesisTx) -> Self {
        Self::new(
            HeaderId([0; 32]),
            crate::block::body_root(&crate::block::Uncles::empty(), &[tx]),
            Slot::genesis(),
            ForkFingerprint::GENESIS,
            Groth16LeaderProof::genesis(),
        )
    }
}

impl LeaderProof for Header {
    fn verify(&self, public_inputs: &LeaderPublic) -> bool {
        self.proof_of_leadership
            .verify(public_inputs, self.pol_msg())
    }

    fn verify_genesis(&self) -> bool {
        self.proof_of_leadership.verify_genesis()
    }

    fn entropy(&self) -> Fr {
        self.proof_of_leadership.entropy()
    }

    fn reward_commitment(&self) -> NoteCommitment {
        self.proof_of_leadership.reward_commitment()
    }

    fn reward_value(&self) -> Value {
        self.proof_of_leadership.reward_value()
    }
}

// What a block ID hashes after its `BLOCK_ID_V1` tag: every field of the header
// but the proof, left out since a Groth16 proof can be re-randomized, and the
// outputs of the proof, in the order the specification lists them. That is not
// the order of the header on the wire. The ID is the hash of the canonical
// encoding of this preimage, as it was of the header's before the proof was
// bound to the block ID.
#[derive(Debug, BinaryEncode)]
struct BlockIdPreimage {
    parent_block: HeaderId,
    slot: Slot,
    schedule_fingerprint: ForkFingerprint,
    body_root: ContentId,
    reward_commitment: NoteCommitment,
    reward_value: Value,
    entropy_contribution: Fr,
}

// The block ID of a header. It takes the fields of the header rather than the
// header, since a leader computes it before proving: it knows the entropy
// contribution and the reward commitment, outputs of its proof, by then.
#[must_use]
pub fn block_id(
    parent_block: &HeaderId,
    slot: Slot,
    schedule_fingerprint: ForkFingerprint,
    body_root: &ContentId,
    reward_commitment: &NoteCommitment,
    reward_value: Value,
    entropy_contribution: &Fr,
) -> HeaderId {
    let preimage = BlockIdPreimage {
        parent_block: *parent_block,
        slot,
        schedule_fingerprint,
        body_root: *body_root,
        reward_commitment: *reward_commitment,
        reward_value,
        entropy_contribution: *entropy_contribution,
    };
    let mut h = Hasher::new();
    h.update(b"BLOCK_ID_V1");
    h.update(preimage.encode());
    HeaderId(h.finalize().into())
}

// The `msg` the proof of leadership of a block is bound to: its block ID
// reduced modulo p.
#[must_use]
pub fn pol_msg(block_id: &HeaderId) -> Fr {
    Fr::from_le_bytes_mod_order(&block_id.0)
}

impl From<[u8; 32]> for HeaderId {
    fn from(id: [u8; 32]) -> Self {
        Self(id)
    }
}

impl From<HeaderId> for [u8; 32] {
    fn from(id: HeaderId) -> Self {
        id.0
    }
}

impl TryFrom<&[u8]> for HeaderId {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        if slice.len() != 32 {
            return Err(Error::InvalidHeaderIdSize(slice.len()));
        }
        let mut id = [0u8; 32];
        id.copy_from_slice(slice);
        Ok(Self::from(id))
    }
}

impl AsRef<[u8]> for HeaderId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8; 32]> for ContentId {
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

impl AsRef<[u8; 32]> for Nonce {
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for ContentId {
    fn from(id: [u8; 32]) -> Self {
        Self(id)
    }
}

impl From<ContentId> for [u8; 32] {
    fn from(id: ContentId) -> Self {
        id.0
    }
}

display_hex_bytes_newtype!(HeaderId);
display_hex_bytes_newtype!(ContentId);
display_hex_bytes_newtype!(Nonce);

serde_bytes_newtype!(HeaderId, 32);
serde_bytes_newtype!(ContentId, 32);
serde_bytes_newtype!(Nonce, 32);

impl BoundedSerializeOp for HeaderId {
    type Bytes = [u8; 32];
}

impl BoundedSerializeOp for ContentId {
    type Bytes = [u8; 32];
}

impl BoundedSerializeOp for Nonce {
    type Bytes = [u8; 32];
}

impl BoundedSerializeOp for Header {
    type Bytes = [u8; HEADER_BINCODE_SIZE];
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Invalid header id size: {0}")]
    InvalidHeaderIdSize(usize),
}

#[test]
fn test_serde() {
    use lb_binary_codec::bincode::{DeserializeOp as _, SerializeOp as _};
    let header = HeaderId([0; 32]);
    assert_eq!(
        HeaderId::from_bytes(
            &header
                .to_bytes()
                .expect("HeaderId should be able to be serialized")
        )
        .unwrap(),
        HeaderId([0; 32])
    );
}

#[test]
fn fixed_size_bincode_serialization_matches_for_header_types() {
    use lb_binary_codec::canonical::CodecExamples as _;

    let header_id = HeaderId([0x11; 32]);
    let content_id = ContentId([0x22; 32]);
    let nonce = Nonce([0x33; 32]);

    for (ordinary, bounded) in [
        (
            header_id.to_bytes().unwrap(),
            header_id.to_bounded_bytes().unwrap().to_vec(),
        ),
        (
            content_id.to_bytes().unwrap(),
            content_id.to_bounded_bytes().unwrap().to_vec(),
        ),
        (
            nonce.to_bytes().unwrap(),
            nonce.to_bounded_bytes().unwrap().to_vec(),
        ),
    ] {
        assert_eq!(ordinary.len(), 32);
        assert_eq!(ordinary.as_ref(), bounded.as_slice());
    }

    let header = Header::fixtures().into_iter().next().unwrap().value;
    let ordinary = header.to_bytes().unwrap();
    let bounded = header.to_bounded_bytes().unwrap();
    assert_eq!(ordinary.len(), HEADER_BINCODE_SIZE);
    assert_eq!(bounded.as_ref(), ordinary.as_ref());
}

#[test]
fn fixed_header_byte_types_borrow_their_stored_bytes() {
    let content_id = ContentId([0x22; 32]);
    let nonce = Nonce([0x33; 32]);

    assert_eq!(content_id.as_ref(), &content_id.0);
    assert_eq!(nonce.as_ref(), &nonce.0);
    assert!(std::ptr::eq(content_id.as_ref(), &raw const content_id.0));
    assert!(std::ptr::eq(nonce.as_ref(), &raw const nonce.0));
}

#[test]
fn test_serde_json_roundtrip() {
    let header = HeaderId([0xAB; 32]);
    let json = serde_json::to_string(&header).unwrap();

    assert_eq!(json, format!("\"{}\"", "ab".repeat(32)));
    assert_eq!(serde_json::from_str::<HeaderId>(&json).unwrap(), header);
}

#[test]
fn test_serde_json_rejects_oversized_hex() {
    let json = format!("\"{}\"", "ab".repeat(33));
    assert!(serde_json::from_str::<HeaderId>(&json).is_err());
}

#[test]
fn block_id_matches_the_spec_vector_and_leaves_out_the_proof() {
    // The inputs and the `block_id` of the block ID vector of the Cryptarchia
    // protocol specification (1.6.0), its `body_root` given as it lists it.
    let body_root = ContentId(
        hex::decode("4287950a06e4729b6e312124f9843dd3799a47fa0ddd6e37434d4a340b715b48")
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let header = |proof_byte: u8| {
        Header::new(
            HeaderId([0x11; 32]),
            body_root,
            Slot::from(42u64),
            ForkFingerprint::new([0x88, 0x99]),
            Groth16LeaderProof::from_parts(
                lb_pol::PoLProof::from_bytes(&[proof_byte; 128]),
                Fr::from(0x5555u64),
                NoteCommitment(Fr::from(0x4444u64)),
                0x6666,
            ),
        )
    };
    assert_eq!(
        hex::encode(header(0x22).id().0),
        "1208934877ba3a3d4af618a651b58ace851560d1482fcd6375595a25d954df1f"
    );
    assert_eq!(header(0x22).id(), header(0x23).id());
    // The proof is bound to the block ID, reduced modulo p.
    assert_eq!(
        header(0x22).pol_msg(),
        Fr::from_le_bytes_mod_order(&header(0x22).id().0)
    );
}

#[test]
fn header_proof_verifies_only_against_its_own_pol_msg() {
    let parent_block = HeaderId([0x11; 32]);
    let body_root = ContentId([0x22; 32]);
    // The witness helper proves at slot 0.
    let slot = Slot::from(0u64);
    let reward = crate::mantle::Note::new(
        0x66,
        Fr::from(0x55u64),
        lb_key_management_system_keys::keys::ZkPublicKey::new(Fr::from(0x44u64)),
    );
    let (public, private) = crate::proofs::leader_proof::test_utils::note_set_leader_inputs(
        Fr::from(7u64),
        1000,
        Fr::from(11u64),
        <Fr as lb_groth16::AdditiveGroup>::ZERO,
        &reward,
    );
    let fingerprint = ForkFingerprint::new([0x88, 0x99]);
    // The block ID covers the entropy contribution, set before proving.
    let id = block_id(
        &parent_block,
        slot,
        fingerprint,
        &body_root,
        &reward.commitment(),
        reward.value,
        &private.entropy_contribution(),
    );
    let proof = Groth16LeaderProof::prove(private.with_msg(pol_msg(&id))).unwrap();
    assert_eq!(
        Header::new(parent_block, body_root, slot, fingerprint, proof.clone()).id(),
        id
    );

    assert!(Header::new(parent_block, body_root, slot, fingerprint, proof.clone()).verify(&public));
    assert!(
        !Header::new(
            parent_block,
            ContentId([0x23; 32]),
            slot,
            fingerprint,
            proof.clone()
        )
        .verify(&public)
    );
    // The proof is bound to the schedule fingerprint, through the block ID.
    assert!(
        !Header::new(
            parent_block,
            body_root,
            slot,
            ForkFingerprint::new([0x99, 0x88]),
            proof.clone()
        )
        .verify(&public)
    );
    let redirected = Groth16LeaderProof::from_parts(
        *proof.proof(),
        proof.entropy(),
        NoteCommitment(Fr::from(0x45u64)),
        reward.value,
    );
    assert!(!Header::new(parent_block, body_root, slot, fingerprint, redirected).verify(&public));
    let overpaid = Groth16LeaderProof::from_parts(
        *proof.proof(),
        proof.entropy(),
        reward.commitment(),
        reward.value + 1,
    );
    assert!(!Header::new(parent_block, body_root, slot, fingerprint, overpaid).verify(&public));
}

#[test]
fn header_wire_starts_with_the_slot() {
    use lb_binary_codec::canonical::CodecExamples as _;

    let header = Header::fixtures().into_iter().next().unwrap().value;
    let bytes = header.encode_to_vec();
    assert_eq!(bytes.len(), 274);
    assert_eq!(bytes.len(), Header::CANONICAL_ENCODED_SIZE);
    assert_eq!(bytes[..8], 42u64.to_le_bytes());
    assert_eq!(Header::decode_all(&bytes, &()).unwrap(), header);
}

#[test]
fn peek_slot_reads_the_slot_at_the_start() {
    use lb_binary_codec::canonical::CodecExamples as _;

    let header = Header::fixtures().into_iter().next().unwrap().value;
    assert_eq!(header.slot(), Slot::from(42u64));
    let bytes = header.encode_to_vec();

    assert_eq!(Header::peek_slot(&bytes), Ok(Slot::from(42u64)));
    assert!(Header::peek_slot(&bytes[..7]).is_err());
}

/// The schedule fingerprint follows the slot, in the order it is carried: it
/// takes bytes 8 and 9 of the encoded header, so that a reader finds it
/// without decoding the rest.
#[test]
fn schedule_fingerprint_follows_the_slot_and_round_trips() {
    let header = Header::new(
        HeaderId([0x11; 32]),
        ContentId([0x22; 32]),
        Slot::from(42u64),
        ForkFingerprint::new([0x88, 0x99]),
        Groth16LeaderProof::genesis(),
    );

    let encoded = header.encode_to_vec();

    assert_eq!(encoded[..8], 42u64.to_le_bytes());
    assert_eq!(encoded[8..10], [0x88, 0x99]);
    assert_eq!(encoded[10..42], [0x11; 32]);
    assert_eq!(Header::decode_all(&encoded, &()).unwrap(), header);
}

/// Body-root / `HeaderId` test-vector generator.
///
/// This module does not assert library behaviour: it *emits* reference test
/// vectors for the block `body_root` computation and the resulting
/// [`HeaderId`], so that alternative implementations (e.g. the nim
/// implementation) can be checked for conformance against the canonical Rust
/// encoding.
///
/// It emits five vectors:
/// - **empty block**: tx root of a block with no transactions (`Merkle([]) ==
///   [0u8; 32]`);
/// - **one tx per op kind**: a block whose transactions each carry a single
///   operation, one per distinct mantle [`Op`] variant; for it we print every
///   leaf (`tx_hash`) and the resulting tx root;
/// - **`body_root` without uncles**: over an empty `uncles` list and the
///   previous tx root;
/// - **`body_root` with uncles**: the same tx root over two uncle entries,
///   naming two headers;
/// - **`HeaderId`**: a header reusing the `body_root` without uncles, with a
///   fixed parent, slot, schedule fingerprint and a deterministic genesis proof
///   of leadership, for which we print the inputs and the resulting `HeaderId`.
///
/// `transaction_root = Merkle(blake2b256(b"MANTLE_TXHASH_V1" || tx_bytes)
/// leaves)`, where the Merkle tree pads the leaf set to the next power of two
/// with all-zero leaves and hashes inner nodes as `blake2b256(left || right)`.
///
/// `body_root = blake2b256( b"BODY_ROOT_V1" || uncles ||
/// transactions_root )`, where `uncles` is the list encoding: a 1-byte
/// little-endian element count followed by that many fixed 40-byte entries,
/// each a block ID and a little-endian slot.
///
/// `HeaderId (block_id) = blake2b256( b"BLOCK_ID_V1" || parent_block (32B) ||
/// slot_le (8B) || schedule_fingerprint (2B) || body_root (32B) ||
/// reward_commitment (32B) || reward_value_le (8B) || entropy_contribution
/// (32B) )`, the canonical encoding of the block ID preimage. The proof is left
/// out, and the preimage absorbs `reward_commitment` and `reward_value` before
/// `entropy_contribution`, which is not the header's wire order.
///
/// The test is `#[ignore]`d so it is skipped by `cargo test --all-features`.
/// Run it on demand with:
/// `cargo test -p logos-blockchain-core body_root_test_vectors -- --ignored
/// --nocapture`
#[cfg(test)]
mod body_root_test_vectors {
    use lb_groth16::fr_to_bytes;

    use super::*;
    use crate::{
        block::{UncleReference, Uncles},
        mantle::{
            fixtures::ops::op_values::FORK_DIGEST,
            traits::{Hashable, hashable},
            transactions::{Ops, TxHash},
        },
        utils::merkle,
    };

    /// The uncle maximum of the vectors' era.
    const VECTOR_MAX_UNCLES: u8 = 4;

    /// The leaves of the specification's transactions, one per Operation kind
    /// (Test Vectors of the Cryptarchia protocol).
    const SPEC_LEAVES: [&str; 13] = [
        "36ce055ae0d91575f18c7f35f061a6fd839702478f96fc247a3c83c50faa3813",
        "a44520e1a56c2d8a9e93a3c2ddbc39b4c5c36e699d909330a2faf59f24834bd7",
        "d569973b7959089b96cb0a632bc5481b67a72e9eddcebf982298dd3f52f4e6f9",
        "f8c8967627542e133d25f382d2ae0a24a7b57a235064df5e49b7807a98e9a589",
        "7534412a583e309a1f4e91f6050e4c5b6b6711f3ed835d6c3a9318499a19499b",
        "b00b7cd71b6fd2052340288ec411eddde96bb8b2b14a4e284bf992a95ca7e100",
        "f9f54199046c1cea768da390dea5d7cb609b9b79f3807b16e5b46855f42b5a08",
        "6c92ea8b434c2be4c6d4de85f1d846207600c2ee067c4e07a769902e61e37e88",
        "29ceacfb451e4b4fb7971e57508751e9f7f0ab624e40ab5feb710f54cf67f8ec",
        "2c6cc09407399e6d78d5ca2b5ea6e3a1cb76b4b5edd7441caef28986adc3f11b",
        "3a6113661ef6084375376599d1c56fa81be273d4c3a82fd43eba8ebed9ca624b",
        "3baa307a56c7be039c83843e4ddf70cd8e9ab9c1259bf982d2dec9e29c881e6e",
        "decfa2ccf3441f0fea77a42e2af47a49045261bd4b3d0c89eda8017e9cbb04a0",
    ];

    /// The encodings of `uncle_header(0x66)` and `uncle_header(0x77)`. They pin
    /// the node's header encoding. The specification lists no header vector.
    const UNCLE_HEADERS: [&str; 2] = [
        concat!(
            "6600000000000000",
            "6768",
            "6666666666666666666666666666666666666666666666666666666666666666",
            "6666666666666666666666666666666666666666666666666666666666666666",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "edf692d95cbdde46ddda5ef7d422436779445c5e66006a42761e1f12efde0018",
            "c212f3aeb785e49712e7a9353349aaf1255dfb31b7bf60723a480d9293938e19",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "6600000000000000000000000000000000000000000000000000000000000000",
            "6600000000000000000000000000000000000000000000000000000000000000",
            "6600000000000000",
        ),
        concat!(
            "7700000000000000",
            "7879",
            "7777777777777777777777777777777777777777777777777777777777777777",
            "7777777777777777777777777777777777777777777777777777777777777777",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "edf692d95cbdde46ddda5ef7d422436779445c5e66006a42761e1f12efde0018",
            "c212f3aeb785e49712e7a9353349aaf1255dfb31b7bf60723a480d9293938e19",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "7700000000000000000000000000000000000000000000000000000000000000",
            "7700000000000000000000000000000000000000000000000000000000000000",
            "7700000000000000",
        ),
    ];

    /// A transaction that hashes to a given leaf, which stands for one of the
    /// specification's transactions.
    #[derive(Clone, Copy, Debug)]
    struct LeafTx([u8; 32]);

    impl Hashable for LeafTx {
        const HASHER: hashable::Hasher<Self> = |transaction| TxHash::from(transaction.0);
        type Hash = TxHash;

        fn as_signing(&self) -> Vec<u8> {
            self.0.to_vec()
        }
    }

    /// A header built from `byte`, but for its schedule fingerprint: the two
    /// bytes that follow `byte`, neither a palindrome nor a match for the runs
    /// around it, so that a fingerprint written at the wrong offset or in the
    /// wrong order changes the vector.
    fn uncle_header(byte: u8) -> Header {
        Header::new(
            HeaderId([byte; 32]),
            ContentId([byte; 32]),
            Slot::from(u64::from(byte)),
            ForkFingerprint::new([byte + 1, byte + 2]),
            Groth16LeaderProof::from_parts(
                // `[1]G1`, `[1]G2`, `[1]G1`, real points whose flags are clear.
                lb_pol::PoLProof::try_from_bytes(
                    &hex::decode(concat!(
                        "0100000000000000000000000000000000000000000000000000000000000000",
                        "edf692d95cbdde46ddda5ef7d422436779445c5e66006a42761e1f12efde0018",
                        "c212f3aeb785e49712e7a9353349aaf1255dfb31b7bf60723a480d9293938e19",
                        "0100000000000000000000000000000000000000000000000000000000000000",
                    ))
                    .unwrap()
                    .try_into()
                    .unwrap(),
                )
                .unwrap(),
                Fr::from(u64::from(byte)),
                NoteCommitment(Fr::from(u64::from(byte))),
                u64::from(byte),
            ),
        )
    }

    /// The entry of the header [`uncle_header`] builds from `byte`.
    fn uncle(byte: u8) -> UncleReference {
        let header = uncle_header(byte);
        UncleReference::new(header.id(), header.slot())
    }

    /// Generates (and prints) the `body_root` / `HeaderId` test vectors.
    /// Ignored by default so it never runs under `cargo test --all-features`;
    /// invoke explicitly with `--ignored --nocapture` to regenerate the
    /// vectors.
    #[test]
    #[ignore = "generates body_root/HeaderId test vectors on demand; run with --ignored --nocapture"]
    fn generate_body_root_test_vectors() {
        println!();
        println!(
            "transactions_root = Merkle( blake2b256(b\"MANTLE_TXHASH_V1\" || tx_bytes) leaves )"
        );
        println!("body_root  = blake2b256( b\"BODY_ROOT_V1\" || uncles || transactions_root )");
        println!(
            "block_id   = blake2b256( b\"BLOCK_ID_V1\" || parent_block || slot_le || \
             schedule_fingerprint || body_root || reward_commitment || reward_value_le || \
             entropy_contribution )"
        );

        // 1. Empty block: no transactions.
        let empty: Vec<Ops> = vec![];
        println!("================================================================");
        println!("vector 1  : empty block (0 transactions)");
        println!(
            "{:20}: {}",
            "transactions_root",
            hex::encode(merkle::calculate_transactions_root(&empty))
        );

        // 2. One transaction per operation kind (one op each), labelled by that
        //    operation's name.
        let txs_with_names: Vec<(&'static str, Ops)> = Ops::sample()
            .into_iter()
            .map(|op| (op.as_str(), Ops::new(FORK_DIGEST, [op])))
            .collect();
        let txs: Vec<Ops> = txs_with_names.iter().map(|(_, tx)| tx.clone()).collect();
        println!("================================================================");
        println!(
            "vector 2  : one transaction per op kind ({} transactions)",
            txs.len()
        );
        for (i, (name, tx)) in txs_with_names.iter().enumerate() {
            println!("leaf[{i}]   : {} (op: {})", hex::encode(tx.hash().0), name);
        }
        println!(
            "{:20}: {}",
            "transactions_root",
            hex::encode(merkle::calculate_transactions_root(&txs))
        );

        // 3. `body_root` over vector 2's transactions and no uncles. This is
        //    the value vector 5's header carries.
        let body_root = crate::block::body_root(&Uncles::empty(), &txs);
        println!("================================================================");
        println!("vector 3  : body_root without uncles, over vector 2's transactions");
        println!("{:20}: 00 (empty list)", "uncles");
        println!("{:20}: {}", "body_root", hex::encode(body_root.0));

        // 4. The same transactions with two uncle entries. Nothing downstream
        //    consumes this vector; it is here so that another implementation
        //    can check its `uncles` encoding.
        let uncles = Uncles::try_new(vec![uncle(0x66), uncle(0x77)], VECTOR_MAX_UNCLES).unwrap();
        println!("================================================================");
        println!("vector 4  : body_root with 2 uncles, over vector 2's transactions");
        println!("{:20}: {:02x}", "uncle_count", uncles.len());
        for (index, uncle) in uncles.iter().enumerate() {
            println!(
                "{:20}: {}",
                format!("uncles[{index}]"),
                hex::encode(uncle.encode_to_vec())
            );
        }
        println!(
            "{:20}: {}",
            "body_root",
            hex::encode(crate::block::body_root(&uncles, &txs).0)
        );

        // 5. HeaderId reusing vector 3's body_root. Every field is given a
        //    distinct value so that a field-transposition bug in another
        //    implementation cannot be masked by shared bytes. The proof is a
        //    synthetic (non-verifying) proof built only to exercise the hash.
        let parent_block = HeaderId([0x11u8; 32]);
        let slot = Slot::from(42u64);
        // A value no other field of the vector contains.
        let schedule_fingerprint = ForkFingerprint::new([0x88, 0x99]);
        let proof = Groth16LeaderProof::from_parts(
            lb_pol::PoLProof::from_bytes(&[0x22u8; 128]),
            Fr::from(0x5555u64),                 // entropy_contribution
            NoteCommitment(Fr::from(0x4444u64)), // reward_commitment
            0x6666,                              // reward_value
        );
        let header = Header::new(parent_block, body_root, slot, schedule_fingerprint, proof);
        let header_id = header.id();

        // Self-check: recompute the preimage from the public accessors and make
        // sure it matches `Header::id()` (the exact byte layout is documented
        // in the module-level comment).
        let proof = header.leader_proof();
        let mut h = Hasher::new();
        h.update(b"BLOCK_ID_V1");
        h.update(parent_block.0);
        h.update(slot.to_le_bytes());
        h.update(header.schedule_fingerprint());
        h.update(body_root.0);
        h.update(fr_to_bytes(&proof.reward_commitment().0));
        h.update(proof.reward_value().to_le_bytes());
        h.update(fr_to_bytes(&proof.entropy()));
        let manual: [u8; 32] = h.finalize().into();
        assert_eq!(
            manual, header_id.0,
            "manual preimage must match Header::id()"
        );

        println!("================================================================");
        // Field labels match the names in the `block_id`/`Header`
        // specification.
        println!("vector 5  : HeaderId (block_id) reusing vector 3's body_root");
        println!("{:20}: {}", "parent_block", hex::encode(parent_block.0));
        println!("{:20}: {}", "slot", u64::from(slot));
        println!("{:20}: {}", "schedule_fingerprint", schedule_fingerprint);
        println!("{:20}: {}", "body_root", hex::encode(body_root.0));
        // proof_of_leadership fields (here, the deterministic genesis proof).
        let reward_commitment = hex::encode(fr_to_bytes(&proof.reward_commitment().0));
        println!("{:20}: {reward_commitment}", "reward_commitment");
        println!("{:20}: {}", "reward_value", proof.reward_value());
        let entropy_contribution = hex::encode(fr_to_bytes(&proof.entropy()));
        println!("{:20}: {entropy_contribution}", "entropy_contribution");
        println!("{:20}: {}", "block_id", hex::encode(header_id.0));
        println!("================================================================");
    }

    #[test]
    fn uncle_header_encoding_matches_the_pinned_bytes() {
        for (byte, encoded) in [0x66, 0x77].into_iter().zip(UNCLE_HEADERS) {
            let header = uncle_header(byte);
            assert_eq!(hex::encode(header.encode_to_vec()), encoded);
            assert_eq!(
                Header::decode_all(&hex::decode(encoded).unwrap(), &()).unwrap(),
                header
            );
        }
    }

    /// The two-entry vector is checked from the specification's entry bytes in
    /// `block::tests::body_root_matches_the_two_entry_vector`.
    #[test]
    fn body_root_matches_the_spec_vectors() {
        let txs: Vec<LeafTx> = SPEC_LEAVES
            .iter()
            .map(|leaf| LeafTx(hex::decode(leaf).unwrap().try_into().unwrap()))
            .collect();
        assert_eq!(
            hex::encode(merkle::calculate_transactions_root(&txs)),
            "8725387724b3777c48ee176f774a14e6e73c95059c53dbf37cff174f654262a4"
        );
        assert_eq!(
            hex::encode(crate::block::body_root(&Uncles::empty(), &txs).0),
            "4287950a06e4729b6e312124f9843dd3799a47fa0ddd6e37434d4a340b715b48"
        );
    }

    /// The node's own sample transactions, one per Operation kind, which are
    /// not the specification's: these values pin the node's encoding, not the
    /// specification.
    #[test]
    fn body_root_of_the_node_sample_transactions() {
        let txs: Vec<Ops> = Ops::sample()
            .into_iter()
            .map(|op| Ops::new(FORK_DIGEST, [op]))
            .collect();
        assert_eq!(
            hex::encode(merkle::calculate_transactions_root(&txs)),
            "e866ea12df660b0a6d74e5e8da07e2103970c524fde791295ff11dc7f9124648"
        );
        assert_eq!(
            hex::encode(crate::block::body_root(&Uncles::empty(), &txs).0),
            "7771f3628978b382ec26956746f5125af4359abb0f90601b762a4374f742f0f9"
        );
        let uncles = Uncles::try_new(vec![uncle(0x66), uncle(0x77)], VECTOR_MAX_UNCLES).unwrap();
        assert_eq!(
            hex::encode(crate::block::body_root(&uncles, &txs).0),
            "1cc1dc00b20dbef782866cc97c5f35b0fa3ae89f9a461a717b0d6f1ac6883d25"
        );
    }
}
