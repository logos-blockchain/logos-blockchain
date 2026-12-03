use std::time::Duration;

use futures::{TryStreamExt as _, stream::BoxStream};
use lb_binary_codec::canonical::BinaryEncode;
use lb_log_targets::cryptarchia;
use libp2p::{PeerId, Stream as Libp2pStream};
use tokio::{sync::mpsc, time};
use tracing::{debug, error};

use crate::{
    BlocksProviderResponse, BlocksUnavailableReason, DynError, ProviderResponse,
    TipProviderResponse,
    libp2p::{
        errors::{ChainSyncError, ChainSyncErrorKind},
        messages::{BlocksResponse, RequestMessage},
        packing::unpack_from_reader,
        utils::{close_stream, send_message},
    },
    messages::{SerialisedBlock, TipResponse, TipResponseFailureReason},
};

const LOG_TARGET: &str = cryptarchia::sync::libp2p::PROVIDER;

pub const MAX_ADDITIONAL_BLOCKS: usize = 5;

pub struct Provider;

/// A request read from a stream a peer opened, and the stream to answer it on.
pub struct ReceivedRequest {
    pub peer_id: PeerId,
    pub stream: Libp2pStream,
    pub request: RequestMessage,
}

impl Provider {
    pub async fn receive_request(
        peer_id: PeerId,
        mut stream: Libp2pStream,
        timeout: Duration,
    ) -> Result<ReceivedRequest, ChainSyncError> {
        let request: RequestMessage = time::timeout(
            timeout,
            unpack_from_reader(&mut stream, RequestMessage::MAX_ENCODED_SIZE),
        )
        .await
        .map_err(|e| ChainSyncError::from((peer_id, e)))?
        .map_err(|e| ChainSyncError::from((peer_id, e)))?;

        Ok(ReceivedRequest {
            peer_id,
            stream,
            request,
        })
    }

    pub async fn provide_tip(
        mut reply_receiver: mpsc::Receiver<TipProviderResponse>,
        peer_id: PeerId,
        mut libp2p_stream: Libp2pStream,
    ) -> Result<(), ChainSyncError> {
        let response = reply_receiver.recv().await.unwrap_or_else(|| {
            debug!(target: LOG_TARGET, %peer_id, "no tip provider answered; replying unknown error");
            ProviderResponse::Unavailable {
                reason: TipResponseFailureReason::Unknown,
            }
        });

        let send_result = match response {
            ProviderResponse::Available(tip) => {
                send_message(
                    peer_id,
                    &mut libp2p_stream,
                    &tip,
                    TipResponse::MAX_ENCODED_SIZE,
                )
                .await
            }
            ProviderResponse::Unavailable { reason } => {
                let response = TipResponse::Failure(reason);
                send_message(
                    peer_id,
                    &mut libp2p_stream,
                    &response,
                    TipResponse::MAX_ENCODED_SIZE,
                )
                .await
            }
        };

        drop(close_stream(peer_id, libp2p_stream).await);

        send_result
    }

    /// Serves one block download request: the blocks the service answers with,
    /// each in a response of at most `max_response_size` bytes. The whole
    /// response, from waiting for the block provider until the stream is
    /// closed, is bounded by `stream_timeout`, and each write by
    /// `send_timeout`.
    pub async fn provide_blocks(
        reply_receiver: mpsc::Receiver<BlocksProviderResponse>,
        peer_id: PeerId,
        libp2p_stream: Libp2pStream,
        max_response_size: usize,
        send_timeout: Duration,
        stream_timeout: Duration,
    ) -> Result<(), ChainSyncError> {
        time::timeout(
            stream_timeout,
            Self::respond_to_blocks_request(
                reply_receiver,
                peer_id,
                libp2p_stream,
                max_response_size,
                send_timeout,
            ),
        )
        .await
        .map_err(|e| ChainSyncError::from((peer_id, e)))?
    }

    async fn respond_to_blocks_request(
        mut reply_receiver: mpsc::Receiver<BlocksProviderResponse>,
        peer_id: PeerId,
        mut libp2p_stream: Libp2pStream,
        max_response_size: usize,
        send_timeout: Duration,
    ) -> Result<(), ChainSyncError> {
        let response = reply_receiver.recv().await.unwrap_or_else(|| {
            debug!(target: LOG_TARGET, %peer_id, "no block provider answered; replying unknown error");
            ProviderResponse::Unavailable {
                reason: BlocksUnavailableReason::Unknown,
            }
        });

        match response {
            ProviderResponse::Available(stream) => {
                Self::send_blocks(
                    peer_id,
                    stream,
                    libp2p_stream,
                    max_response_size,
                    send_timeout,
                )
                .await
            }
            ProviderResponse::Unavailable { reason } => {
                let response = BlocksResponse::Failure(reason);
                send_message(peer_id, &mut libp2p_stream, &response, max_response_size).await?;
                drop(close_stream(peer_id, libp2p_stream).await);
                Ok(())
            }
        }
    }

    /// Sends every block of `stream` to the peer, each in a response of at
    /// most `max_response_size` bytes. Each write is bounded by
    /// `send_timeout`, so a peer that stops reading cannot hold the download
    /// slot indefinitely.
    async fn send_blocks(
        peer_id: PeerId,
        stream: BoxStream<'static, Result<SerialisedBlock, DynError>>,
        mut libp2p_stream: Libp2pStream,
        max_response_size: usize,
        send_timeout: Duration,
    ) -> Result<(), ChainSyncError> {
        let result = stream
            .map_err(|e| ChainSyncError {
                peer: peer_id,
                kind: ChainSyncErrorKind::BlockProviderError(format!(
                    "Failed to receive block from stream: {e}"
                )),
            })
            .try_fold(&mut libp2p_stream, async |stream, block| {
                let message = BlocksResponse::Block(block);
                send_message_with_timeout(
                    peer_id,
                    stream,
                    &message,
                    max_response_size,
                    send_timeout,
                )
                .await?;
                Ok(stream)
            })
            .await;

        let final_result = match result {
            Ok(_) => {
                let message = BlocksResponse::NoMoreBlocks;
                send_message_with_timeout(
                    peer_id,
                    &mut libp2p_stream,
                    &message,
                    max_response_size,
                    send_timeout,
                )
                .await
            }
            Err(e) => {
                error!(target: LOG_TARGET, "Failed to send blocks to peer {}: {}", peer_id, e);
                let message = BlocksResponse::Failure(BlocksUnavailableReason::Unknown);
                drop(
                    send_message_with_timeout(
                        peer_id,
                        &mut libp2p_stream,
                        &message,
                        max_response_size,
                        send_timeout,
                    )
                    .await,
                );
                Err(e)
            }
        };

        drop(close_stream(peer_id, libp2p_stream).await);

        final_result
    }
}

/// Sends a message of at most `max_bytes` bytes, giving up after `timeout`.
async fn send_message_with_timeout<M>(
    peer_id: PeerId,
    stream: &mut Libp2pStream,
    message: &M,
    max_bytes: usize,
    timeout: Duration,
) -> Result<(), ChainSyncError>
where
    M: BinaryEncode + Sync,
{
    time::timeout(timeout, send_message(peer_id, stream, message, max_bytes))
        .await
        .map_err(|e| ChainSyncError::from((peer_id, e)))?
}
