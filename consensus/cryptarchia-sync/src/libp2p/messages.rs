use bytes::Bytes;
use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode, DecodeError, length_prefix_len};
use lb_core::header::HeaderId;
use lb_utils::bounded::UpperBoundedBTreeSet;
use zerocopy::{TryFromBytes, try_transmute};

use crate::{
    BlocksUnavailableReason, SerialisedBlock, TipResponse, libp2p::provider::MAX_ADDITIONAL_BLOCKS,
};

/// Maximum size of a `BlocksResponse` whose block takes at most
/// `max_block_size` bytes.
#[must_use]
pub const fn max_blocks_response_size(max_block_size: usize) -> usize {
    size_of::<u8>() + max_block_size
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestMessage {
    /// A request to download blocks.
    Blocks(BlocksRequest),
    /// A request to get the tip of the peer.
    Tip,
}

/// The tag of each [`RequestMessage`] variant on the wire.
#[derive(Clone, Copy, TryFromBytes)]
#[repr(u8)]
enum RequestMessageKind {
    Blocks = 0,
    Tip = 1,
}

impl BinaryEncode for RequestMessage {
    fn encoded_length(&self) -> usize {
        size_of::<u8>()
            + match self {
                Self::Blocks(request) => request.encoded_length(),
                Self::Tip => 0,
            }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        (self.kind() as u8).encode_into(out);
        match self {
            Self::Blocks(request) => request.encode_into(out),
            Self::Tip => {}
        }
    }
}

impl BinaryDecode for RequestMessage {
    type Context = ();

    fn decode<'input>(
        input: &'input [u8],
        (): &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (input, tag) = u8::decode(input, &())?;
        let kind: RequestMessageKind = try_transmute!(tag)
            .map_err(|_| DecodeError::unknown_discriminant::<Self>(u64::from(tag)))?;
        match kind {
            RequestMessageKind::Blocks => {
                let (input, request) = BlocksRequest::decode(input, &())?;
                Ok((input, Self::Blocks(request)))
            }
            RequestMessageKind::Tip => Ok((input, Self::Tip)),
        }
    }
}

impl RequestMessage {
    /// The size of the largest request: a blocks request listing the most
    /// additional blocks.
    pub const MAX_ENCODED_SIZE: usize = size_of::<u8>() // tag
        + BlocksRequest::MAX_ENCODED_SIZE;

    const fn kind(&self) -> RequestMessageKind {
        match self {
            Self::Blocks(_) => RequestMessageKind::Blocks,
            Self::Tip => RequestMessageKind::Tip,
        }
    }
}

/// A request to initiate block downloading from a peer.
#[derive(Debug, Clone, PartialEq, Eq, BinaryEncode, BinaryDecode)]
pub struct BlocksRequest {
    /// Return blocks up to `target_block`.
    pub target_block: HeaderId,
    /// The list of known blocks that the requester has.
    pub known_blocks: KnownBlocks,
}

/// The blocks, besides its tip and latest immutable block, that a requester
/// lists as known.
pub type AdditionalBlocks = UpperBoundedBTreeSet<HeaderId, MAX_ADDITIONAL_BLOCKS>;

/// A set of block identifiers the syncing peer already knows.
#[derive(Debug, Clone, PartialEq, Eq, BinaryEncode, BinaryDecode)]
pub struct KnownBlocks {
    /// The requester's canonical chain tip.
    pub local_tip: HeaderId,
    /// The latest immutable block.
    pub latest_immutable_block: HeaderId,
    /// The additional blocks that the requester has.
    pub additional_blocks: AdditionalBlocks,
}

impl KnownBlocks {
    /// The size of the largest known blocks: those listing the most additional
    /// blocks.
    const MAX_ENCODED_SIZE: usize = HeaderId::CANONICAL_ENCODED_SIZE // local_tip
        + HeaderId::CANONICAL_ENCODED_SIZE // latest_immutable_block
        + length_prefix_len::<MAX_ADDITIONAL_BLOCKS>()
        + MAX_ADDITIONAL_BLOCKS * HeaderId::CANONICAL_ENCODED_SIZE;
}

impl BlocksRequest {
    /// The size of the largest blocks request: one listing the most additional
    /// blocks.
    const MAX_ENCODED_SIZE: usize = HeaderId::CANONICAL_ENCODED_SIZE // target_block
        + KnownBlocks::MAX_ENCODED_SIZE;

    #[must_use]
    pub const fn new(
        target_block: HeaderId,
        local_tip: HeaderId,
        latest_immutable_block: HeaderId,
        additional_blocks: AdditionalBlocks,
    ) -> Self {
        Self {
            target_block,
            known_blocks: KnownBlocks {
                local_tip,
                latest_immutable_block,
                additional_blocks,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlocksResponse {
    /// A response containing a block. The block takes the rest of the message,
    /// which the frame's length prefix delimits.
    Block(SerialisedBlock),
    /// A response indicating that no more blocks are available.
    NoMoreBlocks,
    /// A response indicating that the request failed.
    Failure(BlocksUnavailableReason),
}

/// The tag of each [`BlocksResponse`] variant on the wire.
#[derive(Clone, Copy, TryFromBytes)]
#[repr(u8)]
enum BlocksResponseKind {
    Block = 0,
    NoMoreBlocks = 1,
    Failure = 2,
}

impl BlocksResponse {
    const fn kind(&self) -> BlocksResponseKind {
        match self {
            Self::Block(_) => BlocksResponseKind::Block,
            Self::NoMoreBlocks => BlocksResponseKind::NoMoreBlocks,
            Self::Failure(_) => BlocksResponseKind::Failure,
        }
    }
}

impl BinaryEncode for BlocksResponse {
    fn encoded_length(&self) -> usize {
        size_of::<u8>()
            + match self {
                Self::Block(block) => block.len(),
                Self::NoMoreBlocks => 0,
                Self::Failure(reason) => reason.encoded_length(),
            }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        (self.kind() as u8).encode_into(out);
        match self {
            Self::Block(block) => out.extend_from_slice(block),
            Self::NoMoreBlocks => {}
            Self::Failure(reason) => reason.encode_into(out),
        }
    }
}

impl BinaryDecode for BlocksResponse {
    type Context = ();

    fn decode<'input>(
        input: &'input [u8],
        (): &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (input, tag) = u8::decode(input, &())?;
        let kind: BlocksResponseKind = try_transmute!(tag)
            .map_err(|_| DecodeError::unknown_discriminant::<Self>(u64::from(tag)))?;
        match kind {
            BlocksResponseKind::Block => {
                let (block, rest) = input.split_at(input.len());
                Ok((rest, Self::Block(Bytes::copy_from_slice(block))))
            }
            BlocksResponseKind::NoMoreBlocks => Ok((input, Self::NoMoreBlocks)),
            BlocksResponseKind::Failure => {
                let (input, reason) = BlocksUnavailableReason::decode(input, &())?;
                Ok((input, Self::Failure(reason)))
            }
        }
    }
}

// These compile-time guards justify removing the former shared Chain Sync
// admission ceiling without making it runtime policy again.
const _: () = {
    assert!(
        RequestMessage::MAX_ENCODED_SIZE <= lb_utils::net::MAX_WIRE_MESSAGE_SIZE,
        "a request message must fit in a wire message"
    );
    assert!(
        TipResponse::MAX_ENCODED_SIZE <= lb_utils::net::MAX_WIRE_MESSAGE_SIZE,
        "a tip response must fit in a wire message"
    );
};

#[cfg(test)]
mod tests {
    use lb_binary_codec::canonical::BinaryEncode as _;
    use lb_core::{
        block::{Block, BlockLimits},
        header::HeaderId,
    };
    use lb_cryptarchia_engine::Slot;
    use lb_utils::bounded::UpperBoundedBTreeSet;

    use super::{BlocksRequest, BlocksResponse, RequestMessage, max_blocks_response_size};
    use crate::{
        BlocksUnavailableReason, TipResponse, TipResponseFailureReason,
        libp2p::provider::MAX_ADDITIONAL_BLOCKS,
    };

    /// The largest block of the test eras.
    const MAX_BLOCK_SIZE: usize = 1_024;

    #[test]
    fn request_bound_covers_the_maximum_known_block_set() {
        let request = RequestMessage::Blocks(BlocksRequest::new(
            HeaderId::from([0; 32]),
            HeaderId::from([1; 32]),
            HeaderId::from([2; 32]),
            UpperBoundedBTreeSet::try_from_iter(
                (3u8..)
                    .take(MAX_ADDITIONAL_BLOCKS)
                    .map(|index| HeaderId::from([index; 32])),
            )
            .unwrap(),
        ));

        assert_eq!(request.encoded_length(), RequestMessage::MAX_ENCODED_SIZE);
    }

    #[test]
    fn tip_bound_covers_every_tip_response() {
        let tip = TipResponse::Tip {
            tip: HeaderId::from([0; 32]),
            slot: Slot::new(u64::MAX),
            height: u64::MAX,
        };

        assert_eq!(tip.encoded_length(), TipResponse::MAX_ENCODED_SIZE);
        for reason in [
            TipResponseFailureReason::NodeNotOnline,
            TipResponseFailureReason::Unknown,
        ] {
            assert!(TipResponse::Failure(reason).encoded_length() <= TipResponse::MAX_ENCODED_SIZE);
        }
    }

    #[test]
    fn response_bound_includes_the_block_envelope() {
        let response = BlocksResponse::Block(bytes::Bytes::from(vec![0; MAX_BLOCK_SIZE]));

        assert_eq!(
            response.encoded_length(),
            max_blocks_response_size(MAX_BLOCK_SIZE)
        );
    }

    #[test]
    fn every_block_failure_reason_fits_the_response_bound() {
        // The smallest bound an era could set: the one of an era without uncles
        // or transaction bytes.
        let smallest_bound = max_blocks_response_size(Block::<()>::max_encoded_size(BlockLimits {
            max_uncles: 0,
            max_transactions: 0,
            max_transactions_size: 0,
        }));

        for reason in [
            BlocksUnavailableReason::BlockNotFound(HeaderId::from([0; 32])),
            BlocksUnavailableReason::StartBlockNotFound,
            BlocksUnavailableReason::Unknown,
        ] {
            assert!(BlocksResponse::Failure(reason).encoded_length() <= smallest_bound);
        }
    }
}
