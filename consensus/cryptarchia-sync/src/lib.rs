pub mod config;
mod libp2p;
pub use libp2p::messages::{AdditionalBlocks, BlocksRequest, max_blocks_response_size};
mod messages;
pub use messages::{SerialisedBlock, TipResponse, TipResponseFailureReason};
mod fixtures;

pub type DynError = Box<dyn std::error::Error + Send + Sync + 'static>;

use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode, DecodeError};
use thiserror::Error;
use zerocopy::{TryFromBytes, try_transmute};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BlocksUnavailableReason {
    #[error("Block not found ({0:?})")]
    BlockNotFound(HeaderId),
    #[error("Start block not found")]
    StartBlockNotFound,
    #[error("Unknown error")]
    Unknown,
}

/// The tag of each [`BlocksUnavailableReason`] variant on the wire.
#[derive(Clone, Copy, TryFromBytes)]
#[repr(u8)]
enum BlocksUnavailableReasonKind {
    BlockNotFound = 0,
    StartBlockNotFound = 1,
    Unknown = 2,
}

impl BlocksUnavailableReason {
    const fn kind(&self) -> BlocksUnavailableReasonKind {
        match self {
            Self::BlockNotFound(_) => BlocksUnavailableReasonKind::BlockNotFound,
            Self::StartBlockNotFound => BlocksUnavailableReasonKind::StartBlockNotFound,
            Self::Unknown => BlocksUnavailableReasonKind::Unknown,
        }
    }
}

impl BinaryEncode for BlocksUnavailableReason {
    fn encoded_length(&self) -> usize {
        size_of::<u8>()
            + match self {
                Self::BlockNotFound(block) => block.encoded_length(),
                Self::StartBlockNotFound | Self::Unknown => 0,
            }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        (self.kind() as u8).encode_into(out);
        match self {
            Self::BlockNotFound(block) => block.encode_into(out),
            Self::StartBlockNotFound | Self::Unknown => {}
        }
    }
}

impl BinaryDecode for BlocksUnavailableReason {
    type Context = ();

    fn decode<'input>(
        input: &'input [u8],
        (): &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (input, tag) = u8::decode(input, &())?;
        let kind: BlocksUnavailableReasonKind = try_transmute!(tag)
            .map_err(|_| DecodeError::unknown_discriminant::<Self>(u64::from(tag)))?;
        match kind {
            BlocksUnavailableReasonKind::BlockNotFound => {
                let (input, block) = HeaderId::decode(input, &())?;
                Ok((input, Self::BlockNotFound(block)))
            }
            BlocksUnavailableReasonKind::StartBlockNotFound => {
                Ok((input, Self::StartBlockNotFound))
            }
            BlocksUnavailableReasonKind::Unknown => Ok((input, Self::Unknown)),
        }
    }
}

#[derive(Debug, Clone)]
pub enum ProviderResponse<Response, Reason = String> {
    Available(Response),
    Unavailable { reason: Reason },
}

pub type TipProviderResponse = ProviderResponse<TipResponse, TipResponseFailureReason>;

pub type BlocksProviderResponse = ProviderResponse<
    BoxStream<'static, Result<SerialisedBlock, DynError>>,
    BlocksUnavailableReason,
>;

pub use config::Config;
use futures::stream::BoxStream;
pub use lb_core::header::HeaderId;
pub use libp2p::{
    behaviour::{Behaviour, BoxedStream, Event},
    errors::{ChainSyncError, ChainSyncErrorKind},
};
