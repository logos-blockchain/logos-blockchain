use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode, DecodeError};
use lb_cryptarchia_engine::{Slot, UncleEntry, UncleSlots};
use lb_utils::bounded::{BoundedError, UpperRuntimeBoundedVec};
use serde::{Deserialize, Serialize};

use crate::header::HeaderId;

/// The entries of the uncles referenced by a block, at most as many as the
/// era of the block allows.
///
/// The count is checked against the era's maximum, a `u8` like every era's
/// maximum, when the entries are built or decoded. Serde reads them without
/// an era, under the largest maximum allowed by the type used for length
/// prefix.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, BinaryEncode)]
pub struct Uncles(UpperRuntimeBoundedVec<UncleReference, u8>);

impl Uncles {
    /// The largest canonical encoding of the uncles of a block whose era
    /// allows `max_uncles`.
    #[must_use]
    pub const fn max_encoded_size(max_uncles: u8) -> usize {
        size_of::<u8>() + max_uncles as usize * UncleReference::CANONICAL_ENCODED_SIZE
    }

    /// The uncles of a block whose era allows `max_uncles`.
    pub fn try_new(entries: Vec<UncleReference>, max_uncles: u8) -> Result<Self, BoundedError> {
        UpperRuntimeBoundedVec::try_new(entries, max_uncles).map(Self)
    }

    #[must_use]
    pub const fn empty() -> Self {
        Self(UpperRuntimeBoundedVec::empty())
    }

    /// The slots the entries hold.
    #[must_use]
    pub fn slots(&self) -> UncleSlots {
        self.0.map_ref(|uncle| uncle.slot)
    }

    /// The entries, as the consensus engine records them.
    #[must_use]
    pub fn entries(&self) -> Vec<UncleEntry<HeaderId>> {
        self.0
            .iter()
            .map(|uncle| UncleEntry {
                id: uncle.block_id,
                slot: uncle.slot,
            })
            .collect()
    }

    pub fn ids(&self) -> impl Iterator<Item = HeaderId> {
        self.0.iter().map(|uncle| uncle.block_id)
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &UncleReference> {
        self.0.iter()
    }
}

impl BinaryDecode for Uncles {
    /// The most uncles the era of the block allows, which decoding holds the
    /// count to.
    type Context = u8;

    fn decode<'input>(
        input: &'input [u8],
        max_uncles: &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (rest, entries) = UpperRuntimeBoundedVec::decode(input, &(*max_uncles, ()))?;
        Ok((rest, Self(entries)))
    }
}

/// An entry naming an uncle of a block: the uncle's block ID and slot.
#[derive(
    Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize, BinaryEncode, BinaryDecode,
)]
pub struct UncleReference {
    block_id: HeaderId,
    slot: Slot,
}

impl UncleReference {
    /// The fixed-size canonical representation of an entry.
    pub const CANONICAL_ENCODED_SIZE: usize =
        HeaderId::CANONICAL_ENCODED_SIZE + Slot::CANONICAL_ENCODED_SIZE;

    #[must_use]
    pub const fn new(block_id: HeaderId, slot: Slot) -> Self {
        Self { block_id, slot }
    }

    #[must_use]
    pub const fn block_id(&self) -> HeaderId {
        self.block_id
    }

    #[must_use]
    pub const fn slot(&self) -> Slot {
        self.slot
    }
}
