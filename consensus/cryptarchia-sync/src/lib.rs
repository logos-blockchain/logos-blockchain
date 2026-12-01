pub mod config;
mod libp2p;
pub use libp2p::messages::{AdditionalBlocks, BlocksRequest, max_blocks_response_size};
mod messages;
pub use messages::{SerialisedBlock, TipResponse, TipResponseFailureReason};
mod fixtures;

pub type DynError = Box<dyn std::error::Error + Send + Sync + 'static>;

use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode, DecodeError};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BlocksUnavailableReason {
    #[error("Block not found ({0:?})")]
    BlockNotFound(HeaderId),
    #[error("Start block not found")]
    StartBlockNotFound,
    #[error("Unknown error")]
    Unknown,
}

const BLOCK_NOT_FOUND_TAG: u8 = 0;
const START_BLOCK_NOT_FOUND_TAG: u8 = 1;
const BLOCKS_UNKNOWN_TAG: u8 = 2;

impl BinaryEncode for BlocksUnavailableReason {
    fn encoded_length(&self) -> usize {
        match self {
            Self::BlockNotFound(block) => {
                BLOCK_NOT_FOUND_TAG.encoded_length() + block.encoded_length()
            }
            Self::StartBlockNotFound => START_BLOCK_NOT_FOUND_TAG.encoded_length(),
            Self::Unknown => BLOCKS_UNKNOWN_TAG.encoded_length(),
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::BlockNotFound(block) => {
                BLOCK_NOT_FOUND_TAG.encode_into(out);
                block.encode_into(out);
            }
            Self::StartBlockNotFound => START_BLOCK_NOT_FOUND_TAG.encode_into(out),
            Self::Unknown => BLOCKS_UNKNOWN_TAG.encode_into(out),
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
        match tag {
            BLOCK_NOT_FOUND_TAG => {
                let (input, block) = HeaderId::decode(input, &())?;
                Ok((input, Self::BlockNotFound(block)))
            }
            START_BLOCK_NOT_FOUND_TAG => Ok((input, Self::StartBlockNotFound)),
            BLOCKS_UNKNOWN_TAG => Ok((input, Self::Unknown)),
            other => Err(DecodeError::unknown_discriminant::<Self>(u64::from(other))),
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
