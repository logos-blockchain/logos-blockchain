use bytes::Bytes;
use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode, DecodeError};
use lb_core::header::HeaderId;
use lb_cryptarchia_engine::Slot;
use zerocopy::{TryFromBytes, try_transmute};

/// Blocks are serialized using logos-blockchain-core's wire format.
pub type SerialisedBlock = Bytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromBytes, BinaryDecode, thiserror::Error)]
#[repr(u8)]
#[decode(try_from = "u8")]
pub enum TipResponseFailureReason {
    #[error("node is not in online mode")]
    NodeNotOnline = 0,
    #[error("unknown error")]
    Unknown = 255,
}

impl BinaryEncode for TipResponseFailureReason {
    fn encoded_length(&self) -> usize {
        size_of::<Self>()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        (*self as u8).encode_into(out);
    }
}

impl TryFrom<u8> for TipResponseFailureReason {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        try_transmute!(value).map_err(|_| ())
    }
}

/// The wire response to a tip request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TipResponse {
    /// A success response.
    Tip(Tip),
    /// A response indicating that the request failed.
    Failure(TipResponseFailureReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tip {
    pub tip: HeaderId,
    pub slot: Slot,
    pub height: u64,
}

impl TipResponse {
    /// The size of the largest tip response: a tip, which is larger than every
    /// failure.
    pub(crate) const MAX_ENCODED_SIZE: usize = size_of::<u8>()
        + HeaderId::CANONICAL_ENCODED_SIZE
        + Slot::CANONICAL_ENCODED_SIZE
        + size_of::<u64>();

    const fn kind(&self) -> TipResponseKind {
        match self {
            Self::Tip(_) => TipResponseKind::Tip,
            Self::Failure(_) => TipResponseKind::Failure,
        }
    }
}

/// The tag of each [`TipResponse`] variant on the wire.
#[derive(Clone, Copy, TryFromBytes)]
#[repr(u8)]
enum TipResponseKind {
    Tip = 0,
    Failure = 1,
}

impl BinaryEncode for TipResponse {
    fn encoded_length(&self) -> usize {
        size_of::<u8>()
            + match self {
                Self::Tip(Tip { tip, slot, height }) => {
                    tip.encoded_length() + slot.encoded_length() + height.encoded_length()
                }
                Self::Failure(reason) => reason.encoded_length(),
            }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        (self.kind() as u8).encode_into(out);
        match self {
            Self::Tip(Tip { tip, slot, height }) => {
                tip.encode_into(out);
                slot.encode_into(out);
                height.encode_into(out);
            }
            Self::Failure(reason) => reason.encode_into(out),
        }
    }
}

impl BinaryDecode for TipResponse {
    type Context = ();

    fn decode<'input>(
        input: &'input [u8],
        (): &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (input, tag) = u8::decode(input, &())?;
        let kind: TipResponseKind = try_transmute!(tag)
            .map_err(|_| DecodeError::unknown_discriminant::<Self>(u64::from(tag)))?;
        match kind {
            TipResponseKind::Tip => {
                let (input, tip) = HeaderId::decode(input, &())?;
                let (input, slot) = Slot::decode(input, &())?;
                let (input, height) = u64::decode(input, &())?;
                Ok((input, Self::Tip(Tip { tip, slot, height })))
            }
            TipResponseKind::Failure => {
                let (input, reason) = TipResponseFailureReason::decode(input, &())?;
                Ok((input, Self::Failure(reason)))
            }
        }
    }
}
