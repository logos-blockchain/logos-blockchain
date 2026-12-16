use bytes::Bytes;
use lb_binary_codec::canonical::codec_fixtures;
use lb_core::header::HeaderId;
use lb_cryptarchia_engine::Slot;
use lb_utils::bounded::UpperBoundedBTreeSet;

use crate::{
    BlocksUnavailableReason, Tip, TipResponse, TipResponseFailureReason,
    libp2p::messages::{BlocksRequest, BlocksResponse, KnownBlocks, RequestMessage},
};

codec_fixtures!(
    TipResponseFailureReason,
    Self::NodeNotOnline => "00",
    Self::Unknown => "ff"
);

codec_fixtures!(
    TipResponse,
    Self::Tip(Tip {
        tip: HeaderId::from([1; 32]),
        slot: Slot::new(2),
        height: 3,
    }) => "00010101010101010101010101010101010101010101010101010101010101010102000000000000000300000000000000",
    Self::Failure(TipResponseFailureReason::NodeNotOnline) => "0100"
);

codec_fixtures!(
    BlocksUnavailableReason,
    Self::BlockNotFound(HeaderId::from([1; 32])) => "000101010101010101010101010101010101010101010101010101010101010101",
    Self::StartBlockNotFound => "01",
    Self::Unknown => "02"
);

codec_fixtures!(
    BlocksResponse,
    Self::Block(Bytes::from_static(&[1, 2, 3])) => "00010203",
    Self::NoMoreBlocks => "01",
    Self::Failure(BlocksUnavailableReason::Unknown) => "0202"
);

// The additional blocks are given out of order: they are encoded in increasing
// order.
codec_fixtures!(
    KnownBlocks,
    Self {
        local_tip: HeaderId::from([1; 32]),
        latest_immutable_block: HeaderId::from([2; 32]),
        additional_blocks: UpperBoundedBTreeSet::try_from([
            HeaderId::from([4; 32]),
            HeaderId::from([3; 32]),
        ])
        .unwrap(),
    } => "010101010101010101010101010101010101010101010101010101010101010102020202020202020202020202020202020202020202020202020202020202020203030303030303030303030303030303030303030303030303030303030303030404040404040404040404040404040404040404040404040404040404040404"
);

codec_fixtures!(
    BlocksRequest,
    Self::new(
        HeaderId::from([0; 32]),
        HeaderId::from([1; 32]),
        HeaderId::from([2; 32]),
        UpperBoundedBTreeSet::try_from([HeaderId::from([3; 32])]).unwrap(),
    ) => "000000000000000000000000000000000000000000000000000000000000000001010101010101010101010101010101010101010101010101010101010101010202020202020202020202020202020202020202020202020202020202020202010303030303030303030303030303030303030303030303030303030303030303"
);

codec_fixtures!(
    RequestMessage,
    Self::Blocks(BlocksRequest::new(
        HeaderId::from([0; 32]),
        HeaderId::from([1; 32]),
        HeaderId::from([2; 32]),
        UpperBoundedBTreeSet::default(),
    )) => "0000000000000000000000000000000000000000000000000000000000000000000101010101010101010101010101010101010101010101010101010101010101020202020202020202020202020202020202020202020202020202020202020200",
    Self::Tip => "01"
);
