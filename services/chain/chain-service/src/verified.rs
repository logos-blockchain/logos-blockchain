//! Block Header Verification, and the types of what passed it.

use lb_binary_codec::canonical::BinaryDecode;
use lb_core::{
    block::{Block, BlockTransactions, Uncles, verify_header_statelessly},
    header::{Header, HeaderId},
    mantle::{
        TxHash,
        traits::{Hashable, PreverifiedMantleTransaction, StorageSize},
    },
    proofs::leader_proof::LeaderProof as _,
};
use lb_cryptarchia_engine::Slot;
use lb_ledger::{LedgerError, PreparedUpdate, VerifiedUpdate};
use lb_storage_service::api::StorageApi;
use overwatch::DynError;

use crate::{Cryptarchia, Error};

/// A header that passed Block Header Verification, with the uncles it was
/// verified with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBlockHeader {
    header: Header,
    uncles: Uncles,
}

impl VerifiedBlockHeader {
    /// Takes `header` with `uncles` as verified without verifying it, for
    /// tests that stand in for the chain service.
    #[cfg(feature = "test-utils")]
    #[must_use]
    pub const fn new_unchecked(header: Header, uncles: Uncles) -> Self {
        Self { header, uncles }
    }

    #[must_use]
    pub const fn header(&self) -> &Header {
        &self.header
    }

    #[must_use]
    pub const fn uncles(&self) -> &Uncles {
        &self.uncles
    }
}

/// A header that passed the checks of Block Header Verification that need no
/// ledger state.
///
/// [`Self::new`] and [`Self::verify`] together check the rules 4 to 8 of [Block Header Validation](https://lip.logos.co/blockchain/raw/cryptarchia-v1-protocol.html#block-header-validation),
/// the number of uncles, and the rules that need the header alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatelessVerifiedBlockHeader {
    header: Header,
    uncles: Uncles,
}

impl StatelessVerifiedBlockHeader {
    /// Checks `header` with `uncles` against the block tree of `cryptarchia`
    /// at `current_slot`.
    ///
    /// Returns [`Error::AlreadyApplied`] without checking it, if the block is
    /// already applied.
    pub(crate) fn new(
        header: Header,
        uncles: Uncles,
        cryptarchia: &Cryptarchia,
        current_slot: Slot,
    ) -> Result<Self, Error> {
        let id = header.id();
        if cryptarchia.has_block(&id) {
            return Err(Error::AlreadyApplied(id));
        }

        let Some(parent) = cryptarchia.consensus.branches().get(&header.parent()) else {
            if !cryptarchia.consensus.admits_block_at(header.slot()) {
                return Err(Error::OutsideUncleWindow(header.id()));
            }
            return Err(Error::ParentMissing {
                parent: header.parent(),
                info: Box::new(cryptarchia.info()),
            });
        };
        if !cryptarchia.consensus.admits_child_of(parent) {
            return Err(Error::OutsideUncleWindow(header.id()));
        }

        if header.slot() > current_slot {
            return Err(Error::FutureBlock {
                block_slot: header.slot(),
                current_slot,
            });
        }

        verify_header_statelessly(&header, parent.slot()).map_err(Error::InvalidHeader)?;
        cryptarchia.verify_uncle_count(&header, &uncles)?;

        Ok(Self { header, uncles })
    }

    #[must_use]
    pub(crate) const fn header(&self) -> &Header {
        &self.header
    }

    /// Verifies the proof of leadership of the block against the ledger state
    /// of its parent in `cryptarchia`.
    pub(crate) fn verify(self, cryptarchia: &Cryptarchia) -> Result<VerifiedBlockHeader, Error> {
        let Self { header, uncles } = self;

        let public_inputs = cryptarchia
            .ledger
            .leader_public(header.parent(), header.slot())
            .map_err(|err| match err {
                LedgerError::ParentNotFound(parent) => Error::ParentMissing {
                    parent,
                    info: Box::new(cryptarchia.info()),
                },
                LedgerError::InvalidSlot { parent, block } => Error::InvalidSlot { parent, block },
                err => Error::Ledger(err),
            })?;
        // The proof is bound to the block ID of `header`.
        if !header.verify(&public_inputs) {
            return Err(Error::InvalidLeaderProof);
        }

        Ok(VerifiedBlockHeader { header, uncles })
    }
}

/// A [`Block`] whose header passed Block Header Verification.
///
/// Its transactions are not verified yet. They are verified against the ledger
/// while the block is applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockWithVerifiedHeader<Tx>(Block<Tx>);

impl<Tx> BlockWithVerifiedHeader<Tx> {
    /// Assembles a block from `header` and `transactions`.
    ///
    /// # Errors
    ///
    /// Returns an error if the body root of `header` does not commit to its
    /// uncles and `transactions`. Whether `transactions` fit in the block's era
    /// is checked by the ledger when the block is applied.
    pub fn new(
        header: VerifiedBlockHeader,
        transactions: BlockTransactions<Tx>,
    ) -> Result<Self, lb_core::block::Error>
    where
        Tx: Hashable<Hash = TxHash>,
    {
        Block::validate_body_root(&header.header, &header.uncles, &transactions)?;
        Ok(Self(Block::reconstruct(
            header.header,
            header.uncles,
            transactions,
        )))
    }

    /// Takes `block` as verified without verifying it, for tests that need a
    /// [`BlockWithVerifiedHeader`] regardless of the chain.
    #[cfg(test)]
    pub(crate) const fn new_unchecked(block: Block<Tx>) -> Self {
        Self(block)
    }

    #[must_use]
    pub const fn header(&self) -> &Header {
        self.0.header()
    }

    #[must_use]
    pub const fn uncles(&self) -> &Uncles {
        self.0.uncles()
    }

    pub fn transactions_iter(&self) -> impl ExactSizeIterator<Item = &Tx> + '_ {
        self.0.transactions_iter()
    }

    /// Applies the block on top of its parent state, running the stateful
    /// checks of every operation. The deferred proofs are not verified yet.
    fn prepare_update(&self, cryptarchia: &Cryptarchia) -> Result<PreparedUpdate<HeaderId>, Error>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
    {
        let header = self.header();
        let leader_proof = header.leader_proof();
        cryptarchia
            .ledger
            .prepare_update(
                header.id(),
                header.parent(),
                header.slot(),
                &leader_proof.entropy(),
                leader_proof.reward_commitment(),
                leader_proof.reward_value(),
                &self.uncles().slots(),
                self.transactions_iter().cloned(),
            )
            .map_err(|e| match e {
                LedgerError::ParentNotFound(parent) => Error::ParentMissing {
                    parent,
                    info: Box::new(cryptarchia.info()),
                },
                e => Error::Ledger(e),
            })
    }
}

impl<Tx> BlockToApply<Tx> for BlockWithVerifiedHeader<Tx> {
    fn as_block(&self) -> &Block<Tx> {
        &self.0
    }

    /// Prepares an update on top of its parent state, and verifies batch
    /// proofs.
    fn prepare_verified_update(
        &self,
        cryptarchia: &Cryptarchia,
    ) -> Result<VerifiedUpdate<HeaderId>, Error>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
    {
        Ok(self.prepare_update(cryptarchia)?.verify_batch_proofs()?)
    }
}

impl<Tx> From<BlockWithVerifiedHeader<Tx>> for Block<Tx> {
    fn from(block: BlockWithVerifiedHeader<Tx>) -> Self {
        block.0
    }
}

/// A [`Block`] read from the storage of this node, which has been fully
/// verified by this node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredBlock<Tx>(BlockWithVerifiedHeader<Tx>);

impl<Tx> StoredBlock<Tx> {
    /// Reads the block `id` from `storage`, without verifying it.
    pub(crate) async fn load(
        storage: &StorageApi<Tx>,
        id: &HeaderId,
    ) -> Result<Option<Self>, DynError>
    where
        Tx: BinaryDecode<Context = u32> + Hashable<Hash = TxHash> + StorageSize,
    {
        Ok(storage
            .try_get_block(id)
            .await?
            .map(|block| Self(BlockWithVerifiedHeader(block))))
    }
}

impl<Tx> BlockToApply<Tx> for StoredBlock<Tx> {
    fn as_block(&self) -> &Block<Tx> {
        self.0.as_block()
    }

    /// Prepares an update on top of its parent state, with skipping batch proof
    /// verification.
    fn prepare_verified_update(
        &self,
        cryptarchia: &Cryptarchia,
    ) -> Result<VerifiedUpdate<HeaderId>, Error>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
    {
        Ok(self.0.prepare_update(cryptarchia)?.trust_batch_proofs())
    }
}

impl<Tx> From<StoredBlock<Tx>> for Block<Tx> {
    fn from(block: StoredBlock<Tx>) -> Self {
        block.0.into()
    }
}

/// A block that can be applied to [`Cryptarchia`].
pub trait BlockToApply<Tx>: Into<Block<Tx>> {
    fn as_block(&self) -> &Block<Tx>;

    /// Prepares an update on top of its parent state, and verifies batch
    /// proofs.
    fn prepare_verified_update(
        &self,
        cryptarchia: &Cryptarchia,
    ) -> Result<VerifiedUpdate<HeaderId>, Error>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone;
}
