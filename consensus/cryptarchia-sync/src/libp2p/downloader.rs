use core::pin::pin;

use futures::{
    future::{Either, select},
    stream,
};
use lb_log_targets::cryptarchia;
use lb_utils::tokio::stream::ReadAhead;
use libp2p::{PeerId, Stream, StreamProtocol};
use libp2p_stream::Control;
use tokio::{time, time::Duration};
use tracing::{debug, warn};

use crate::{
    BlocksRequest, TipResponse,
    libp2p::{
        behaviour::{BlocksResponseReader, BoxedStream, TipResponseReader},
        era_end::Reply,
        errors::{ChainSyncError, ChainSyncErrorKind},
        messages::{BlocksResponse, RequestMessage},
        packing::unpack_from_reader,
        utils::{self, open_stream, send_message},
    },
    messages::SerialisedBlock,
};

const LOG_TARGET: &str = cryptarchia::sync::libp2p::DOWNLOADER;

/// The maximum number of block bytes read ahead of the consumer of a
/// download. Reading ahead lets the providing peer finish the batch, and free
/// its download slot, while blocks are still being applied.
const DOWNLOAD_BUFFER_BYTES: usize = 64 * 1024 * 1024;

/// The maximum number of blocks read ahead of the consumer of a download.
/// Bounds blocks with little or no payload, which barely count towards
/// [`DOWNLOAD_BUFFER_BYTES`]. Fits a whole batch at the default provider
/// batch size (1000 blocks).
const DOWNLOAD_BUFFER_ITEMS: usize = 1024;

pub struct Downloader;

impl Downloader {
    pub async fn send_tip_request(
        peer_id: PeerId,
        control: &mut Control,
        protocol_name: StreamProtocol,
        reply_sender: Reply<Result<TipResponse, ChainSyncError>>,
    ) -> Result<TipResponseReader, ChainSyncError> {
        match send_request(peer_id, control, protocol_name, &RequestMessage::Tip).await {
            Ok(stream) => Ok(TipResponseReader::new(peer_id, stream, reply_sender)),
            Err(error) => {
                reply_sender.fail(&error);
                Err(error)
            }
        }
    }

    pub async fn send_blocks_request(
        peer_id: PeerId,
        mut control: Control,
        request: BlocksRequest,
        protocol_name: StreamProtocol,
        reply_sender: Reply<BoxedStream<Result<SerialisedBlock, ChainSyncError>>>,
    ) -> Result<BlocksResponseReader, ChainSyncError> {
        let blocks_request = RequestMessage::Blocks(request);
        match send_request(peer_id, &mut control, protocol_name, &blocks_request).await {
            Ok(stream) => Ok(BlocksResponseReader::new(peer_id, stream, reply_sender)),
            Err(error) => {
                reply_sender.fail(&error);
                Err(error)
            }
        }
    }

    pub async fn receive_tip_response(
        tip_response_reader: TipResponseReader,
        timeout: Duration,
    ) -> Result<(), ChainSyncError> {
        let TipResponseReader {
            mut stream,
            peer_id,
            reply_channel,
        } = tip_response_reader;
        let era_end = reply_channel.era_end();

        let response = time::timeout(
            timeout,
            unpack_from_reader::<TipResponse, _>(&mut stream, TipResponse::MAX_ENCODED_SIZE),
        )
        .await
        .map_err(|e| {
            warn!(target: LOG_TARGET, "Timeout while receiving tip from peer {}", peer_id);
            ChainSyncError::from((peer_id, e))
        })
        .and_then(|read| read.map_err(|e| ChainSyncError::from((peer_id, e))))
        .and_then(|response| match response {
            tip @ TipResponse::Tip { .. } => Ok(tip),
            TipResponse::Failure(reason) => Err(ChainSyncError {
                peer: peer_id,
                kind: ChainSyncErrorKind::RequestTipError(reason),
            }),
        })
        .map_err(|error| era_end.settle(error));

        if let Err(e) = reply_channel.send(response) {
            debug!(
                target: LOG_TARGET,
                "Tip requester dropped before receiving response from peer {peer_id}: {e:?}"
            );
        }

        utils::close_stream(peer_id, stream).await
    }

    /// Receives the blocks response from the peer and delivers it to the
    /// caller of `request_blocks` as a stream of blocks, each in a response of
    /// at most `max_response_size` bytes. The response frames are read lazily
    /// as the caller polls the stream.
    pub fn receive_blocks_response(
        blocks_response_reader: BlocksResponseReader,
        timeout: Duration,
        max_response_size: usize,
    ) -> Result<(), ChainSyncError> {
        let libp2p_stream = blocks_response_reader.stream;
        let peer_id = blocks_response_reader.peer_id;
        let reply_channel = blocks_response_reader.reply_channel;
        let era_end = reply_channel.era_end();

        #[expect(
            closure_returning_async_block,
            reason = "Signature expected by `try_unfold`"
        )]
        let stream = stream::try_unfold(
            (libp2p_stream, era_end),
            move |(mut stream, mut era_end)| async move {
                // A response still being read at the end of the transition
                // period of the era it was requested in ends there.
                let response = {
                    let ended = pin!(era_end.wait());
                    let read = pin!(time::timeout(
                        timeout,
                        unpack_from_reader(&mut stream, max_response_size)
                    ));
                    match select(ended, read).await {
                        Either::Left(((), _)) => None,
                        Either::Right((response, _)) => Some(response),
                    }
                };
                let Some(response) = response else {
                    return Err(ChainSyncError::new(peer_id, ChainSyncErrorKind::EraEnded));
                };

                match response {
                    Ok(Ok(BlocksResponse::Block(block))) => Ok(Some((block, (stream, era_end)))),
                    Ok(Ok(BlocksResponse::NoMoreBlocks)) => {
                        utils::close_stream(peer_id, stream).await?;
                        Ok(None)
                    }
                    Ok(Ok(BlocksResponse::Failure(reason))) => {
                        utils::close_stream(peer_id, stream).await?;

                        Err(ChainSyncError {
                            peer: peer_id,
                            kind: ChainSyncErrorKind::BlockProviderUnavailable(reason),
                        })
                    }
                    Ok(Err(e)) => {
                        drop(utils::close_stream(peer_id, stream).await);
                        Err(era_end.settle(ChainSyncError::from((peer_id, e))))
                    }
                    Err(e) => {
                        drop(utils::close_stream(peer_id, stream).await);
                        Err(era_end.settle(ChainSyncError::from((peer_id, e))))
                    }
                }
            },
        );

        let boxed_stream: BoxedStream<_> =
            Box::new(
                ReadAhead::<_, DOWNLOAD_BUFFER_BYTES, DOWNLOAD_BUFFER_ITEMS>::new(Box::pin(stream)),
            );
        reply_channel
            .send(boxed_stream)
            .map_err(|_| ChainSyncError {
                peer: peer_id,
                kind: ChainSyncErrorKind::ChannelSendError(
                    "Failed to send blocks stream".to_owned(),
                ),
            })
    }
}

/// Opens a stream to `peer_id` over `protocol_name` and sends `request` on it.
async fn send_request(
    peer_id: PeerId,
    control: &mut Control,
    protocol_name: StreamProtocol,
    request: &RequestMessage,
) -> Result<Stream, ChainSyncError> {
    let mut stream = open_stream(peer_id, control, protocol_name).await?;
    send_message(
        peer_id,
        &mut stream,
        request,
        RequestMessage::MAX_ENCODED_SIZE,
    )
    .await?;
    Ok(stream)
}
