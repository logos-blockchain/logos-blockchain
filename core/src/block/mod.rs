mod deser;
mod fixtures;
pub mod genesis;
mod uncle;

use core::fmt::Debug;

use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode, DecodeError};
use lb_cryptarchia_engine::Slot;
use lb_utils::bounded::{BoundedError, UpperRuntimeBoundedVec};
use serde::{Deserialize, Serialize};
pub use uncle::{UncleReference, Uncles};

use crate::{
    crypto::{Digest as _, Hasher},
    era::ForkFingerprint,
    header::{ContentId, Header, HeaderId},
    mantle::{
        traits::{Hashable, StorageSize},
        transactions::hash::{TxHash, TxHashPrefix},
    },
    proofs::leader_proof::Groth16LeaderProof,
    utils::merkle,
};

pub type BlockNumber = u64;

/// The most uncles, transactions and transaction bytes the era of a block
/// allows: what the block, or a proposal of it, is built and decoded under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockLimits {
    /// The most uncles a block may reference.
    pub max_uncles: u8,
    /// The most transactions a block may hold.
    pub max_transactions: u16,
    /// The most bytes a block's transactions may take in their canonical
    /// encoding, their count aside. Not the size of the whole block.
    pub max_transactions_size: u32,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Failed to verify header alone: {0}")]
    Header(#[from] HeaderError),
    #[error("Body root mismatch: calculated body does not match header")]
    BodyRootMismatch,
    #[error(transparent)]
    BoundedError(#[from] BoundedError),
    #[error("Total storage size {size} exceeds maximum of {max} bytes")]
    ContentTooBig { size: usize, max: usize },
}

/// Why a header fails the checks that need the header alone.
#[derive(Debug, thiserror::Error)]
pub enum HeaderError {
    #[error("Expected a non-genesis slot")]
    GenesisSlot,
    #[error("Expected a slot after the parent's slot")]
    SlotNotAfterParent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, BinaryEncode)]
pub struct Proposal {
    pub header: Header,
    pub uncles: Uncles,
    pub references: References,
}

impl BinaryDecode for Proposal {
    /// The limits of the era of the proposal's slot.
    type Context = BlockLimits;

    fn decode<'input>(
        input: &'input [u8],
        limits: &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (input, header) = Header::decode(input, &())?;
        let (input, uncles) = Uncles::decode(input, &limits.max_uncles)?;
        let (input, references) = References::decode(input, &limits.max_transactions)?;
        Ok((
            input,
            Self {
                header,
                uncles,
                references,
            },
        ))
    }
}

/// Transaction-hash prefixes referenced by a block proposal, at most as many as
/// the era of the proposal allows transactions.
pub type BlockTransactionReferences = UpperRuntimeBoundedVec<TxHashPrefix, u16>;

/// References to transactions that are included in a block proposal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, BinaryEncode)]
pub struct References {
    /// Bounded hashes of the transactions that are included in the block
    /// proposal.
    pub mempool_transactions: BlockTransactionReferences,
}

impl BinaryDecode for References {
    /// The most transactions the era of the proposal allows, which decoding
    /// holds the count to.
    type Context = u16;

    fn decode<'input>(
        input: &'input [u8],
        max_transactions: &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (input, mempool_transactions) =
            BlockTransactionReferences::decode(input, &(*max_transactions, ()))?;
        Ok((
            input,
            Self {
                mempool_transactions,
            },
        ))
    }
}

impl References {
    /// The largest canonical encoding of the references of a proposal whose
    /// era allows `max_transactions`.
    #[must_use]
    pub const fn max_encoded_size(max_transactions: u16) -> usize {
        size_of::<u16>() + max_transactions as usize * TxHashPrefix::CANONICAL_ENCODED_SIZE
    }

    /// Constructs a `References` instance from a list of transactions,
    /// extracting their hashes.
    #[must_use]
    pub(crate) fn from_block_transactions<Tx>(transactions: &BlockTransactions<Tx>) -> Self
    where
        Tx: Hashable<Hash = TxHash>,
    {
        Self {
            mempool_transactions: transactions
                .map_ref(|transaction| Tx::hash(transaction).prefix()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(bound(serialize = "Tx: Clone + Serialize"))]
pub struct Block<Tx> {
    header: Header,
    uncles: Uncles,
    transactions: BlockTransactions<Tx>,
}

impl<'de, Tx> Deserialize<'de> for Block<Tx>
where
    Tx: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawBlock<Tx> {
            header: Header,
            uncles: Uncles,
            transactions: BlockTransactions<Tx>,
        }

        let raw = RawBlock::<Tx>::deserialize(deserializer)?;

        // Serde reads blocks a node serves through its API, already checked
        // against their era by that node, so it holds them to no era.
        Ok(Self::reconstruct(raw.header, raw.uncles, raw.transactions))
    }
}

impl<Tx> BinaryEncode for Block<Tx>
where
    Tx: BinaryEncode + Hashable<Hash = TxHash> + StorageSize,
{
    fn encoded_length(&self) -> usize {
        let Self {
            header,
            uncles,
            transactions,
        } = self;

        header.encoded_length() + uncles.encoded_length() + transactions.encoded_length()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        let Self {
            header,
            uncles,
            transactions,
        } = self;

        header.encode_into(out);
        uncles.encode_into(out);
        transactions.encode_into(out);
    }
}

// Decoding only holds the block to the limits of its era, as [`Block`]
// represents a block that is not verified yet.
impl<Tx> BinaryDecode for Block<Tx>
where
    Tx: BinaryDecode + Hashable<Hash = TxHash> + StorageSize,
{
    /// The most uncles the era of the block's slot allows, the most bytes that
    /// era allows the block's transactions, then the context of its
    /// transactions: the most transactions that era allows, with the
    /// transactions' own context.
    type Context = (u8, u32, (u16, Tx::Context));

    fn decode<'input>(
        input: &'input [u8],
        (max_uncles, max_transactions_size, transactions_context): &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (input, header) = Header::decode(input, &())?;
        let (input, uncles) = Uncles::decode(input, max_uncles)?;
        let (input, transactions) = BlockTransactions::<Tx>::decode(input, transactions_context)?;
        Self::validate_total_transactions_size(&transactions, *max_transactions_size)
            .map_err(|error| DecodeError::invalid_value::<Self>(error.to_string()))?;
        Ok((input, Self::reconstruct(header, uncles, transactions)))
    }
}

impl Proposal {
    /// Maximum canonical encoded size of a block proposal whose era has
    /// `limits`.
    ///
    /// The bound is composed from the maxima owned by each component rather
    /// than being an unexplained total. It describes the canonical encoding,
    /// not the configured-bincode representation.
    #[must_use]
    pub const fn max_encoded_size(limits: BlockLimits) -> usize {
        Header::CANONICAL_ENCODED_SIZE
            + Uncles::max_encoded_size(limits.max_uncles)
            + References::max_encoded_size(limits.max_transactions)
    }

    #[must_use]
    pub const fn header(&self) -> &Header {
        &self.header
    }

    #[must_use]
    pub const fn uncles(&self) -> &Uncles {
        &self.uncles
    }

    #[must_use]
    pub const fn references(&self) -> &References {
        &self.references
    }

    /// The reference prefixes carried by this proposal, in block order.
    #[must_use]
    pub fn mempool_transactions(&self) -> &[TxHashPrefix] {
        &self.references.mempool_transactions
    }
}

/// Validated transaction payload for blocks: at most as many transactions as
/// the era of the block allows.
///
/// The count is checked against the era's maximum, a `u16`, when the
/// transactions are built or decoded. Serde reads them without an era, under
/// the largest maximum of the type.
pub type BlockTransactions<Tx> = UpperRuntimeBoundedVec<Tx, u16>;

impl<Tx> Block<Tx> {
    /// A block of `slot` carrying its leader's `schedule_fingerprint`, whose
    /// era allows its transactions `max_transactions_size` bytes.
    pub fn create(
        parent_block: HeaderId,
        slot: Slot,
        schedule_fingerprint: ForkFingerprint,
        uncles: Uncles,
        proof_of_leadership: Groth16LeaderProof,
        transactions: BlockTransactions<Tx>,
        max_transactions_size: u32,
    ) -> Result<Self, Error>
    where
        Tx: Hashable<Hash = TxHash> + StorageSize,
    {
        // 1. Non-genesis blocks only
        if slot == Slot::genesis() {
            return Err(HeaderError::GenesisSlot.into());
        }

        // 3. Body root & header
        let header = Header::new(
            parent_block,
            body_root(&uncles, transactions.as_slice()),
            slot,
            schedule_fingerprint,
            proof_of_leadership,
        );

        // 5. New block
        let block = Self {
            header,
            uncles,
            transactions,
        };

        // 6. Size is ok
        Self::validate_total_transactions_size(&block.transactions, max_transactions_size)?;

        Ok(block)
    }

    /// Assembles a block from its parts, without checking that they belong
    /// together.
    #[must_use]
    pub const fn reconstruct(
        header: Header,
        uncles: Uncles,
        transactions: BlockTransactions<Tx>,
    ) -> Self {
        Self {
            header,
            uncles,
            transactions,
        }
    }

    /// Maximum canonical encoded size of a block whose era has `limits`: its
    /// transactions take at most `limits.max_transactions_size` bytes besides
    /// their count.
    #[must_use]
    pub const fn max_encoded_size(limits: BlockLimits) -> usize {
        Header::CANONICAL_ENCODED_SIZE
            + Uncles::max_encoded_size(limits.max_uncles)
            + size_of::<u16>()
            + limits.max_transactions_size as usize
    }

    pub fn validate_total_transactions_size(
        transactions: &[Tx],
        max_transactions_size: u32,
    ) -> Result<usize, Error>
    where
        Tx: Hashable<Hash = TxHash> + StorageSize,
    {
        let max = max_transactions_size as usize;
        let mut total = 0usize;

        for item in transactions {
            total = total
                .checked_add(item.storage_size())
                .ok_or(Error::ContentTooBig {
                    size: usize::MAX,
                    max,
                })?;

            if total > max {
                return Err(Error::ContentTooBig { size: total, max });
            }
        }

        Ok(total)
    }

    pub fn validate_body_root(
        header: &Header,
        uncles: &Uncles,
        transactions: &[Tx],
    ) -> Result<(), Error>
    where
        Tx: Hashable<Hash = TxHash>,
    {
        if header.body_root() != &body_root(uncles, transactions) {
            return Err(Error::BodyRootMismatch);
        }

        Ok(())
    }

    #[must_use]
    pub const fn header(&self) -> &Header {
        &self.header
    }

    #[must_use]
    pub const fn uncles(&self) -> &Uncles {
        &self.uncles
    }

    pub fn transactions_iter(&self) -> impl ExactSizeIterator<Item = &Tx> + '_ {
        self.transactions.as_slice().iter()
    }

    #[must_use]
    pub const fn transactions(&self) -> &BlockTransactions<Tx> {
        &self.transactions
    }

    #[must_use]
    pub fn into_transactions(self) -> Vec<Tx> {
        self.transactions.into_inner()
    }

    #[must_use]
    pub fn to_proposal(self) -> Proposal
    where
        Tx: Hashable<Hash = TxHash>,
    {
        Proposal {
            header: self.header,
            uncles: self.uncles,
            references: References::from_block_transactions(&self.transactions),
        }
    }
}

/// A transaction carried by a block, with the slot of that block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxInBlock<Tx> {
    pub tx: Tx,
    pub slot: Slot,
}

/// Verifies `header` without a ledger state: a slot after the genesis slot and
/// after `parent_slot`.
///
/// This does not check `body_root` because it commits to a body this function
/// does not have. It should be checked separately by the caller.
pub fn verify_header_statelessly(header: &Header, parent_slot: Slot) -> Result<(), HeaderError> {
    if header.slot() == Slot::genesis() {
        return Err(HeaderError::GenesisSlot);
    }
    if header.slot() <= parent_slot {
        return Err(HeaderError::SlotNotAfterParent);
    }
    Ok(())
}

/// The commitment to a block body: its uncle entries and its txs
#[must_use]
pub fn body_root<Tx: Hashable<Hash = TxHash>>(uncles: &Uncles, transactions: &[Tx]) -> ContentId {
    let mut h = Hasher::new();
    h.update(b"BODY_ROOT_V1");
    h.update(uncles.encode_to_vec());
    h.update(merkle::calculate_transactions_root(transactions));
    ContentId::from(<[u8; 32]>::from(h.finalize()))
}

#[cfg(test)]
mod tests {
    use std::iter;

    use lb_groth16::{AdditiveGroup as _, Fr};
    use lb_key_management_system_keys::keys::ZkPublicKey;

    use super::*;
    use crate::mantle::{
        fixtures::ops::op_values::FORK_DIGEST,
        notes::NoteCommitment,
        traits::hashable,
        transactions::{Ops, TxList},
    };

    /// The most uncles the tests' blocks may reference.
    pub const TEST_MAX_UNCLES: u8 = 4;
    /// The most transactions the tests' blocks may hold.
    pub const TEST_MAX_TRANSACTIONS: u16 = 1024;
    /// The most bytes the tests' blocks' transactions may take.
    pub const TEST_MAX_TRANSACTIONS_SIZE: u32 = 2 * 1024 * 1024;
    /// The schedule fingerprint the tests' blocks carry.
    pub const TEST_SCHEDULE_FINGERPRINT: ForkFingerprint = ForkFingerprint::new([0x88, 0x99]);

    pub fn create_proof() -> Groth16LeaderProof {
        let (_, private_inputs) = crate::proofs::leader_proof::test_utils::note_set_leader_inputs(
            Fr::from(7u64),
            1000,
            Fr::from(11u64),
            Fr::ZERO,
            &crate::mantle::Note::new(0, Fr::ZERO, ZkPublicKey::zero()),
        );
        Groth16LeaderProof::prove(private_inputs).expect("Proof generation should succeed")
    }

    fn create_tx(count: usize) -> Vec<Ops> {
        iter::repeat_with(|| Ops::new(FORK_DIGEST, TxList::new_unchecked(vec![])))
            .take(count)
            .collect()
    }

    #[derive(Clone, Copy, Debug)]
    struct IndexedTestMantleTx {
        index: u8,
    }

    impl Hashable for IndexedTestMantleTx {
        const HASHER: hashable::Hasher<Self> = |transaction| TxHash::from([transaction.index; 32]);
        type Hash = TxHash;

        fn as_signing(&self) -> Vec<u8> {
            vec![self.index]
        }
    }

    impl StorageSize for IndexedTestMantleTx {
        fn storage_size(&self) -> usize {
            1
        }
    }

    #[test]
    fn test_block_transaction_count_validation() {
        let parent_block = [0u8; 32].into();
        let slot = Slot::from(42u64);
        let proof_of_leadership = create_proof();

        let transactions = BlockTransactions::empty();
        let _valid_block: Block<Ops> = Block::create(
            parent_block,
            slot,
            TEST_SCHEDULE_FINGERPRINT,
            Uncles::empty(),
            proof_of_leadership.clone(),
            transactions,
            TEST_MAX_TRANSACTIONS_SIZE,
        )
        .expect("Valid block should be created");

        let transactions = BlockTransactions::try_new(
            create_tx(usize::from(TEST_MAX_TRANSACTIONS)),
            TEST_MAX_TRANSACTIONS,
        )
        .unwrap();
        let _valid_block: Block<Ops> = Block::create(
            parent_block,
            slot,
            TEST_SCHEDULE_FINGERPRINT,
            Uncles::empty(),
            proof_of_leadership,
            transactions,
            TEST_MAX_TRANSACTIONS_SIZE,
        )
        .expect("Valid block should be created");

        let invalid_transaction_inputs_result = BlockTransactions::<Ops>::try_new(
            create_tx(usize::from(TEST_MAX_TRANSACTIONS) + 1),
            TEST_MAX_TRANSACTIONS,
        );

        assert!(invalid_transaction_inputs_result.is_err());
        let error = invalid_transaction_inputs_result.unwrap_err();

        match error {
            BoundedError::TooManyItems { count, max } => {
                assert_eq!(count, usize::from(TEST_MAX_TRANSACTIONS) + 1);
                assert_eq!(max, usize::from(TEST_MAX_TRANSACTIONS));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn proposal_references_preserve_transaction_hash_prefixes_and_order() {
        let parent_block = [0u8; 32].into();
        let transactions = BlockTransactions::<IndexedTestMantleTx>::try_new(
            vec![
                IndexedTestMantleTx { index: 1 },
                IndexedTestMantleTx { index: 2 },
                IndexedTestMantleTx { index: 3 },
            ],
            TEST_MAX_TRANSACTIONS,
        )
        .unwrap();
        let expected_prefixes: Vec<_> = transactions
            .iter()
            .map(|transaction| IndexedTestMantleTx::hash(transaction).prefix())
            .collect();

        let proposal = Block::create(
            parent_block,
            Slot::from(42u64),
            TEST_SCHEDULE_FINGERPRINT,
            Uncles::empty(),
            create_proof(),
            transactions,
            TEST_MAX_TRANSACTIONS_SIZE,
        )
        .unwrap()
        .to_proposal();

        assert_eq!(
            proposal.mempool_transactions(),
            expected_prefixes.as_slice()
        );
    }

    #[test]
    fn proposal_accepts_maximum_transaction_references() {
        let parent_block = [0u8; 32].into();
        let block = Block::create(
            parent_block,
            Slot::from(42u64),
            TEST_SCHEDULE_FINGERPRINT,
            Uncles::empty(),
            create_proof(),
            BlockTransactions::<Ops>::try_new(
                create_tx(usize::from(TEST_MAX_TRANSACTIONS)),
                TEST_MAX_TRANSACTIONS,
            )
            .unwrap(),
            TEST_MAX_TRANSACTIONS_SIZE,
        )
        .unwrap();

        let proposal = block.to_proposal();

        assert_eq!(
            proposal.mempool_transactions().len(),
            usize::from(TEST_MAX_TRANSACTIONS)
        );
    }

    #[derive(Clone, Copy, Debug)]
    struct TestMantleTx<const SIZE: usize>;

    impl<const SIZE: usize> Hashable for TestMantleTx<SIZE> {
        //noinspection RsTypeCheck: The type is correct, but the linter is
        // confused by the closure.
        const HASHER: hashable::Hasher<Self> = |_tx| TxHash::from([0u8; 32]);
        type Hash = TxHash;

        fn as_signing(&self) -> Vec<u8> {
            vec![0u8]
        }
    }

    impl<const SIZE: usize> StorageSize for TestMantleTx<SIZE> {
        fn storage_size(&self) -> usize {
            SIZE
        }
    }

    #[test]
    fn test_block_transaction_size_validation() {
        let parent_block = [0u8; 32].into();
        let slot = Slot::from(42u64);
        let proof_of_leadership = create_proof();

        let transactions = BlockTransactions::empty();
        let _valid_block: Block<Ops> = Block::create(
            parent_block,
            slot,
            TEST_SCHEDULE_FINGERPRINT,
            Uncles::empty(),
            proof_of_leadership.clone(),
            transactions,
            TEST_MAX_TRANSACTIONS_SIZE,
        )
        .expect("Valid block should be created");

        let transactions: BlockTransactions<TestMantleTx<{ TEST_MAX_TRANSACTIONS_SIZE as usize }>> =
            BlockTransactions::try_new(
                vec![TestMantleTx::<{ TEST_MAX_TRANSACTIONS_SIZE as usize }>],
                TEST_MAX_TRANSACTIONS,
            )
            .unwrap();
        let _valid_block = Block::create(
            parent_block,
            slot,
            TEST_SCHEDULE_FINGERPRINT,
            Uncles::empty(),
            proof_of_leadership.clone(),
            transactions,
            TEST_MAX_TRANSACTIONS_SIZE,
        )
        .expect("Valid block should be created");

        let oversized: BlockTransactions<
            TestMantleTx<{ TEST_MAX_TRANSACTIONS_SIZE as usize + 1 }>,
        > = BlockTransactions::try_new(
            vec![TestMantleTx::<{ TEST_MAX_TRANSACTIONS_SIZE as usize + 1 }>],
            TEST_MAX_TRANSACTIONS,
        )
        .unwrap();
        let invalid_transaction_inputs_result = Block::create(
            parent_block,
            slot,
            TEST_SCHEDULE_FINGERPRINT,
            Uncles::empty(),
            proof_of_leadership,
            oversized,
            TEST_MAX_TRANSACTIONS_SIZE,
        );

        assert!(invalid_transaction_inputs_result.is_err());
        let error = invalid_transaction_inputs_result.unwrap_err();

        match error {
            Error::ContentTooBig { size, max } => {
                assert_eq!(size, TEST_MAX_TRANSACTIONS_SIZE as usize + 1);
                assert_eq!(max, TEST_MAX_TRANSACTIONS_SIZE as usize);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn test_create_rejects_genesis_slot() {
        let parent_block = [0u8; 32].into();
        let proof = create_proof();

        // Build a syntactically valid non-genesis block first.
        let txs = BlockTransactions::<Ops>::empty();
        let block_result = Block::create(
            parent_block,
            Slot::from(0u64),
            TEST_SCHEDULE_FINGERPRINT,
            Uncles::empty(),
            proof,
            txs,
            TEST_MAX_TRANSACTIONS_SIZE,
        )
        .unwrap_err();

        assert!(matches!(
            block_result,
            Error::Header(HeaderError::GenesisSlot)
        ));
    }

    #[test]
    fn test_header_rejects_genesis_slot() {
        let parent_block = [0u8; 32].into();
        let proof = create_proof();

        // Create a valid NON-genesis block first so we can reuse its body root.
        let valid = Block::create(
            parent_block,
            Slot::from(1u64),
            TEST_SCHEDULE_FINGERPRINT,
            Uncles::empty(),
            proof.clone(),
            BlockTransactions::<Ops>::empty(),
            TEST_MAX_TRANSACTIONS_SIZE,
        )
        .expect("valid non-genesis block");

        // Rebuild the header at the genesis slot.
        let genesis_header = Header::new(
            parent_block,
            *valid.header().body_root(),
            Slot::genesis(),
            TEST_SCHEDULE_FINGERPRINT,
            proof,
        );

        let err = verify_header_statelessly(&genesis_header, Slot::genesis())
            .expect_err("genesis slot must be rejected");

        assert!(matches!(err, HeaderError::GenesisSlot));
    }

    #[test]
    fn test_header_rejects_slot_not_after_parent() {
        let block = Block::create(
            [0u8; 32].into(),
            Slot::from(42u64),
            TEST_SCHEDULE_FINGERPRINT,
            Uncles::empty(),
            create_proof(),
            BlockTransactions::<Ops>::empty(),
            TEST_MAX_TRANSACTIONS_SIZE,
        )
        .expect("Valid block should be created");

        verify_header_statelessly(block.header(), Slot::from(41u64))
            .expect("a slot after the parent's slot is valid");
        for parent_slot in [42u64, 43] {
            let err = verify_header_statelessly(block.header(), Slot::from(parent_slot))
                .expect_err("a slot not after the parent's slot must be rejected");
            assert!(matches!(err, HeaderError::SlotNotAfterParent));
        }
    }

    /// The maximum-size proposal of an era matches the era's size bound.
    #[test]
    fn maximum_proposal_matches_the_specified_size() {
        use lb_binary_codec::canonical::BinaryEncode as _;

        let proof = create_proof();
        let uncles = (0..TEST_MAX_UNCLES)
            .map(|slot| uncle(slot, u64::from(slot)))
            .collect();
        let proposal = Block::create(
            [0u8; 32].into(),
            Slot::from(42u64),
            TEST_SCHEDULE_FINGERPRINT,
            Uncles::try_new(uncles, TEST_MAX_UNCLES).unwrap(),
            proof,
            BlockTransactions::<Ops>::try_new(
                create_tx(usize::from(TEST_MAX_TRANSACTIONS)),
                TEST_MAX_TRANSACTIONS,
            )
            .unwrap(),
            TEST_MAX_TRANSACTIONS_SIZE,
        )
        .expect("valid block")
        .to_proposal();

        let max_size = Proposal::max_encoded_size(BlockLimits {
            max_uncles: TEST_MAX_UNCLES,
            max_transactions: TEST_MAX_TRANSACTIONS,
            max_transactions_size: TEST_MAX_TRANSACTIONS_SIZE,
        });
        assert_eq!(proposal.encoded_length(), max_size);
        assert_eq!(proposal.encode().len(), max_size);
        // Under 4 uncles, the size Blend pads every payload to.
        assert_eq!(max_size, 16_821);
    }

    #[test]
    fn maximum_proposal_size_follows_the_header() {
        let limits = BlockLimits {
            max_uncles: TEST_MAX_UNCLES,
            max_transactions: TEST_MAX_TRANSACTIONS,
            max_transactions_size: TEST_MAX_TRANSACTIONS_SIZE,
        };
        assert_eq!(
            Uncles::max_encoded_size(TEST_MAX_UNCLES),
            1 + usize::from(TEST_MAX_UNCLES) * UncleReference::CANONICAL_ENCODED_SIZE
        );
        // 274 byte header, 4 uncle entries, 1024 references.
        assert_eq!(
            Proposal::max_encoded_size(limits),
            274 + 1 + 4 * 40 + 16_386
        );
        assert_eq!(Groth16LeaderProof::CANONICAL_ENCODED_SIZE, 200);
        assert_eq!(Header::CANONICAL_ENCODED_SIZE, 274);
        assert_eq!(Proposal::max_encoded_size(limits), 16_821);
    }

    /// The Block ID covers the schedule fingerprint, and the proof of
    /// leadership is bound to the Block ID: a copy of a header that carries
    /// another fingerprint is another block, which the proof of the original
    /// does not prove.
    #[test]
    fn changing_the_schedule_fingerprint_changes_the_id_and_the_pol_msg() {
        let block = Block::create(
            [0u8; 32].into(),
            Slot::from(42u64),
            TEST_SCHEDULE_FINGERPRINT,
            Uncles::empty(),
            Groth16LeaderProof::from_parts(
                lb_pol::PoLProof::from_bytes(&[0x22u8; _]),
                Fr::from(0x5555u64),
                NoteCommitment(Fr::from(0x4444u64)),
                0x6666,
            ),
            BlockTransactions::<Ops>::empty(),
            TEST_MAX_TRANSACTIONS_SIZE,
        )
        .expect("valid block");
        let header = block.header();

        let changed = Header::new(
            header.parent_block(),
            *header.body_root(),
            header.slot(),
            ForkFingerprint::new([0x99, 0x88]),
            header.leader_proof().clone(),
        );

        assert_ne!(changed.id(), header.id());
        assert_ne!(changed.pol_msg(), header.pol_msg());
    }

    /// The smallest proposal, with no uncle and no reference: the header, the
    /// count of the uncles and the count of the references.
    #[test]
    fn minimum_proposal_matches_the_specified_size() {
        use lb_binary_codec::canonical::BinaryEncode as _;

        let proposal = block_with_uncles(Uncles::empty(), create_proof()).to_proposal();
        assert_eq!(proposal.encode().len(), 274 + 1 + 2);
        assert_eq!(proposal.encode().len(), 277);
    }

    /// An entry is its block ID then its slot, in 40 bytes.
    #[test]
    fn uncle_reference_encodes_block_id_then_slot() {
        use lb_binary_codec::canonical::BinaryEncode as _;

        let entry = UncleReference::new(HeaderId::from([0xab; 32]), Slot::from(0x0102u64));
        let mut expected = vec![0xab; 32];
        expected.extend_from_slice(&0x0102u64.to_le_bytes());
        assert_eq!(*entry.encode(), *expected);
        assert_eq!(UncleReference::CANONICAL_ENCODED_SIZE, 40);
        assert_eq!(Uncles::max_encoded_size(4), 161);
    }

    /// The `body_root` vector with two entries of the protocol's Test Vectors.
    #[test]
    fn body_root_matches_the_two_entry_vector() {
        use lb_binary_codec::canonical::BinaryEncode as _;

        let entry = |encoded: &str| {
            let bytes = hex::decode(encoded).unwrap();
            let id: [u8; 32] = bytes[..32].try_into().unwrap();
            let slot = u64::from_le_bytes(bytes[32..].try_into().unwrap());
            let entry = UncleReference::new(HeaderId::from(id), Slot::from(slot));
            assert_eq!(hex::encode(entry.encode()), encoded);
            entry
        };
        let uncles = Uncles::try_new(
            vec![
                entry(
                    "62146e1c23813799d7922496b9291ed7371a7993a52b93e2cfd5df2ba2a753d16600000000000000",
                ),
                entry(
                    "3da8c63599fec7727069f38987a889156792cb36c0c44ea09bcd009208ab764c7700000000000000",
                ),
            ],
            TEST_MAX_UNCLES,
        )
        .unwrap();
        let mut h = Hasher::new();
        h.update(b"BODY_ROOT_V1");
        h.update(uncles.encode_to_vec());
        h.update(
            <[u8; 32]>::try_from(
                hex::decode("8725387724b3777c48ee176f774a14e6e73c95059c53dbf37cff174f654262a4")
                    .unwrap(),
            )
            .unwrap(),
        );
        assert_eq!(
            hex::encode(<[u8; 32]>::from(h.finalize())),
            "ad63af1969f78874e6a080e97d17c68285ec5879b46079d896ba1b57bdcd7ac2"
        );
    }

    #[test]
    fn body_root_accepts_carried_uncles() {
        let proof = create_proof();
        let uncles = Uncles::try_new(vec![uncle(1, 1), uncle(2, 2)], TEST_MAX_UNCLES).unwrap();

        let block = block_with_uncles(uncles, proof);
        Block::validate_body_root(&block.header, &block.uncles, &block.transactions)
            .expect("the carried entries are the ones the body root commits to");
    }

    #[test]
    fn body_root_rejects_dropped_uncle() {
        let proof = create_proof();
        let uncles = Uncles::try_new(vec![uncle(1, 1)], TEST_MAX_UNCLES).unwrap();
        let mut block = block_with_uncles(uncles, proof);

        block.uncles = Uncles::empty();

        assert!(matches!(
            Block::validate_body_root(&block.header, &block.uncles, &block.transactions),
            Err(Error::BodyRootMismatch)
        ));
    }

    #[test]
    fn body_root_rejects_substituted_uncle_id() {
        let proof = create_proof();
        let uncles = Uncles::try_new(vec![uncle(1, 1)], TEST_MAX_UNCLES).unwrap();
        let mut block = block_with_uncles(uncles, proof);

        // Same count and slot, but a different block ID than the one committed
        // to.
        block.uncles = Uncles::try_new(vec![uncle(2, 1)], TEST_MAX_UNCLES).unwrap();

        assert!(matches!(
            Block::validate_body_root(&block.header, &block.uncles, &block.transactions),
            Err(Error::BodyRootMismatch)
        ));
    }

    #[test]
    fn body_root_rejects_substituted_uncle_slot() {
        let proof = create_proof();
        let uncles = Uncles::try_new(vec![uncle(1, 1)], TEST_MAX_UNCLES).unwrap();
        let mut block = block_with_uncles(uncles, proof);

        // Same block ID, but a different slot than the one committed to.
        block.uncles = Uncles::try_new(vec![uncle(1, 2)], TEST_MAX_UNCLES).unwrap();

        assert!(matches!(
            Block::validate_body_root(&block.header, &block.uncles, &block.transactions),
            Err(Error::BodyRootMismatch)
        ));
    }

    #[test]
    fn body_root_rejects_reordered_uncles() {
        let proof = create_proof();
        let (first, second) = (uncle(1, 1), uncle(2, 2));
        let mut block = block_with_uncles(
            Uncles::try_new(vec![first, second], TEST_MAX_UNCLES).unwrap(),
            proof,
        );

        block.uncles = Uncles::try_new(vec![second, first], TEST_MAX_UNCLES).unwrap();

        assert!(matches!(
            Block::validate_body_root(&block.header, &block.uncles, &block.transactions),
            Err(Error::BodyRootMismatch)
        ));
    }

    fn uncle(id: u8, slot: u64) -> UncleReference {
        UncleReference::new(HeaderId::from([id; 32]), Slot::from(slot))
    }

    fn block_with_uncles(uncles: Uncles, proof: Groth16LeaderProof) -> Block<Ops> {
        Block::create(
            [0u8; 32].into(),
            Slot::from(42u64),
            TEST_SCHEDULE_FINGERPRINT,
            uncles,
            proof,
            BlockTransactions::empty(),
            TEST_MAX_TRANSACTIONS_SIZE,
        )
        .expect("block creation should succeed")
    }
}
