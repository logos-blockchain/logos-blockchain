use core::future::ready;
use std::{
    mem,
    task::{Context, Poll},
};

use educe::Educe;
use futures::{AsyncWriteExt as _, FutureExt as _, StreamExt as _, future::BoxFuture};
use lb_core::header::HeaderId;
use lb_log_targets::cryptarchia;
use libp2p::{
    Multiaddr, PeerId, Stream as Libp2pStream, Stream, StreamProtocol,
    core::{Endpoint, transport::PortUse},
    futures::stream::FuturesUnordered,
    swarm::{
        ConnectionDenied, ConnectionHandler, ConnectionId, FromSwarm, NetworkBehaviour,
        THandlerInEvent, ToSwarm,
    },
};
use libp2p_stream::{Behaviour as StreamBehaviour, Control, IncomingStreams};
use tokio::sync::{mpsc, mpsc::Sender, oneshot};
use tracing::{debug, error, warn};

use crate::{
    BlocksProviderResponse, BlocksRequest, TipProviderResponse,
    config::Config,
    libp2p::{
        behaviour::old_era::OldEra,
        downloader::Downloader,
        era_end::{EraEnding, Reply},
        errors::ChainSyncError,
        messages::{AdditionalBlocks, RequestMessage, max_blocks_response_size},
        provider::{Provider, ReceivedRequest},
    },
    messages::{SerialisedBlock, TipResponse},
};

mod old_era;

type SendingBlocksRequestFuture = BoxFuture<'static, Result<BlocksResponseReader, ChainSyncError>>;

type SendingTipRequestFuture = BoxFuture<'static, Result<TipResponseReader, ChainSyncError>>;

type ReceivingBlocksResponseFuture = BoxFuture<'static, Result<(), ChainSyncError>>;

type ReceivingTipResponseFuture = BoxFuture<'static, Result<(), ChainSyncError>>;

type SendingBlocksResponseFuture = BoxFuture<'static, Result<(), ChainSyncError>>;

type SendingTipResponseFuture = BoxFuture<'static, Result<(), ChainSyncError>>;

type ReceivingRequestFuture = BoxFuture<'static, Result<ReceivedRequest, ChainSyncError>>;

const LOG_TARGET: &str = cryptarchia::sync::libp2p::REQUESTS;

pub type BoxedStream<T> = Box<dyn futures::Stream<Item = T> + Send + Unpin>;

type ToSwarmEvent = ToSwarm<
    <Behaviour as NetworkBehaviour>::ToSwarm,
    <<Behaviour as NetworkBehaviour>::ConnectionHandler as ConnectionHandler>::FromBehaviour,
>;

/// Resources to read and deliver the response to a [`BlocksRequest`] just sent.
pub struct BlocksResponseReader {
    pub peer_id: PeerId,
    pub stream: Libp2pStream,
    pub reply_channel: Reply<BoxedStream<Result<SerialisedBlock, ChainSyncError>>>,
}

impl BlocksResponseReader {
    pub const fn new(
        peer_id: PeerId,
        stream: Stream,
        reply_channel: Reply<BoxedStream<Result<SerialisedBlock, ChainSyncError>>>,
    ) -> Self {
        Self {
            peer_id,
            stream,
            reply_channel,
        }
    }
}

/// Resources to read and deliver the response to a [`RequestMessage::Tip`] just
/// sent.
pub struct TipResponseReader {
    pub peer_id: PeerId,
    pub stream: Libp2pStream,
    pub reply_channel: Reply<Result<TipResponse, ChainSyncError>>,
}

impl TipResponseReader {
    pub const fn new(
        peer_id: PeerId,
        stream: Stream,
        reply_channel: Reply<Result<TipResponse, ChainSyncError>>,
    ) -> Self {
        Self {
            peer_id,
            stream,
            reply_channel,
        }
    }
}

#[derive(Clone, Educe)]
#[educe(Debug)]
pub enum Event {
    BlocksRequest {
        /// Return blocks up to `target_block`.
        target_block: HeaderId,
        /// The requester's canonical chain tip.
        requester_tip: HeaderId,
        /// The latest immutable block.
        latest_immutable_block: HeaderId,
        /// The list of additional blocks that the requester has.
        additional_blocks: AdditionalBlocks,
        /// Channel to send blocks to the service.
        #[educe(Debug(ignore))]
        reply_sender: Sender<BlocksProviderResponse>,
    },
    TipRequest {
        /// Channel to send the latest tip to the service.
        #[educe(Debug(ignore))]
        reply_sender: Sender<TipProviderResponse>,
    },
}

pub struct Behaviour {
    /// The stream behavior to handle actual networking.
    stream_behaviour: StreamBehaviour,
    /// The chain sync over the protocol spoken now.
    sync_protocol_state: SyncProtocolState,
    /// The chain sync over the protocol of the era before, until the end of
    /// its transition period.
    old_era: Option<OldEra>,
    /// Configuration for the behaviour.
    config: Config,
    /// The largest response that carries a block: one that carries the largest
    /// block of any era. Chain-sync is fork digest-bound, but it serves blocks
    /// of all eras, so the maximum needs to take that into account.
    max_blocks_response_size: usize,
}

/// The chain sync over one protocol: the streams of the protocol it accepts,
/// and the requests and responses under way on it.
struct SyncProtocolState {
    /// Control to open streams to peers.
    control: Control,
    /// A handle to listen to incoming stream requests.
    incoming_streams: IncomingStreams,
    /// The requests and responses under way on the protocol.
    ongoing_requests: OngoingRequests,
    /// Protocol name.
    protocol_name: StreamProtocol,
    /// Ends the requests sent over the protocol, at the end of its era's
    /// transition period.
    ending: EraEnding,
}

/// The requests and responses under way on one protocol, in either direction.
struct OngoingRequests {
    /// Futures for reading incoming requests. This is common to both tip and
    /// block because initially we don't know which request we receive over
    /// stream. After reading the request, we use dedicated `FuturesUnordered`,
    /// either `sending_blocks_responses` or `sending_tip_responses`.
    receiving_requests: FuturesUnordered<ReceivingRequestFuture>,
    /// Futures for sending block download requests. After the request is
    /// sent, the response is handled by `receiving_blocks_responses`.
    sending_blocks_requests: FuturesUnordered<SendingBlocksRequestFuture>,
    /// Futures for handing the blocks response of locally initiated block
    /// downloads to the requester, as a stream read lazily from the peer.
    receiving_blocks_responses: FuturesUnordered<ReceivingBlocksResponseFuture>,
    /// Futures for managing the progress of externally initiated block
    /// downloads.
    sending_blocks_responses: FuturesUnordered<SendingBlocksResponseFuture>,
    /// Futures for sending tip requests. After the request is
    /// sent, the response is handled by `receiving_tip_responses`.
    sending_tip_requests: FuturesUnordered<SendingTipRequestFuture>,
    /// Futures for managing the progress of locally initiated tip requests.
    receiving_tip_responses: FuturesUnordered<ReceivingTipResponseFuture>,
    /// Futures for managing the progress of externally initiated tip
    /// requests.
    sending_tip_responses: FuturesUnordered<SendingTipResponseFuture>,
    /// Futures for closing rejected incoming streams. Only pushed to by
    /// `reject_incoming_stream`.
    incoming_streams_to_close: FuturesUnordered<BoxFuture<'static, ()>>,
    /// Waker to notify the behaviour when `request_tip` or
    /// `request_blocks` is called.
    waker: Option<std::task::Waker>,
    /// Configuration for the behaviour.
    config: Config,
    /// The largest response that carries a block.
    max_blocks_response_size: usize,
}

impl Behaviour {
    /// A chain sync speaking `protocol_name` that carries blocks of up to
    /// `max_block_size` bytes in their canonical encoding: the largest block
    /// of any era of the chain, since a node syncs the blocks of every era.
    ///
    /// # Panics
    ///
    /// If a response carrying a block of `max_block_size` bytes is larger than
    /// the largest message the network carries.
    #[must_use]
    pub fn new(protocol_name: StreamProtocol, config: Config, max_block_size: usize) -> Self {
        let max_blocks_response_size = max_blocks_response_size(max_block_size);
        assert!(
            max_blocks_response_size <= lb_utils::net::MAX_WIRE_MESSAGE_SIZE,
            "A response carrying a block of {max_block_size} bytes is larger than the largest network message."
        );
        let stream_behaviour = StreamBehaviour::new();
        let sync_protocol_state = SyncProtocolState::new(
            stream_behaviour.new_control(),
            protocol_name,
            config.clone(),
            max_blocks_response_size,
        );
        Self {
            stream_behaviour,
            sync_protocol_state,
            old_era: None,
            config,
            max_blocks_response_size,
        }
    }

    /// Starts a new era, whose chain sync speaks `new_era_protocol_name`.
    ///
    /// The chain sync of the era before becomes the old era until
    /// [`Self::finish_era_transition`]: its protocol is refused from now on, but
    /// the requests and responses already under way on it run to completion,
    /// and every request started from now on goes over the new protocol. An old
    /// era still open by then is ended first: its transition period is over,
    /// and only the report of its end went missing.
    pub fn start_new_era(&mut self, new_era_protocol_name: StreamProtocol) {
        if new_era_protocol_name == self.sync_protocol_state.protocol_name {
            return;
        }
        if self.old_era.is_some() {
            warn!(
                target: LOG_TARGET,
                "The end of the previous era's transition period was never reported; ending it now"
            );
        }
        self.finish_era_transition();
        let previous_sync_state = mem::replace(
            &mut self.sync_protocol_state,
            SyncProtocolState::new(
                self.stream_behaviour.new_control(),
                new_era_protocol_name,
                self.config.clone(),
                self.max_blocks_response_size,
            ),
        );
        // Switch to the new sync protocol right away by notifying the waker to
        // poll the swarm.
        previous_sync_state.ongoing_requests.try_notify_waker();
        self.old_era = Some(OldEra::new(previous_sync_state));
    }

    /// Ends the transition period of the old era: the requests and responses
    /// still under way on its protocol are dropped. Each request not yet
    /// answered is answered with [`ChainSyncErrorKind::EraEnded`], and each
    /// response handed over and still being read ends with it. The
    /// connections stay open, since the new era's chain sync and the other
    /// protocols run over them too.
    ///
    /// [`ChainSyncErrorKind::EraEnded`]: crate::ChainSyncErrorKind::EraEnded
    pub fn finish_era_transition(&mut self) {
        if let Some(old_era) = self.old_era.take() {
            old_era.end();
        }
    }

    pub fn request_tip(
        &self,
        peer_id: PeerId,
        reply_sender: oneshot::Sender<Result<TipResponse, ChainSyncError>>,
    ) {
        self.sync_protocol_state.request_tip(peer_id, reply_sender);
    }

    pub fn request_blocks(
        &self,
        peer_id: PeerId,
        target_block: HeaderId,
        local_tip: HeaderId,
        latest_immutable_block: HeaderId,
        additional_blocks: AdditionalBlocks,
        reply_sender: oneshot::Sender<BoxedStream<Result<SerialisedBlock, ChainSyncError>>>,
    ) {
        self.sync_protocol_state.request_blocks(
            peer_id,
            target_block,
            local_tip,
            latest_immutable_block,
            additional_blocks,
            reply_sender,
        );
    }
}

impl SyncProtocolState {
    fn new(
        mut control: Control,
        protocol_name: StreamProtocol,
        config: Config,
        max_blocks_response_size: usize,
    ) -> Self {
        let incoming_streams = control
            .accept(protocol_name.clone())
            .expect("Failed to accept incoming streams for sync protocol");
        Self {
            control,
            incoming_streams,
            ongoing_requests: OngoingRequests::new(config, max_blocks_response_size),
            protocol_name,
            ending: EraEnding::new(),
        }
    }

    fn request_tip(
        &self,
        peer_id: PeerId,
        reply_sender: oneshot::Sender<Result<TipResponse, ChainSyncError>>,
    ) {
        let mut control = self.control.clone();
        let protocol_name = self.protocol_name.clone();
        let reply_sender = Reply::new(reply_sender, peer_id, self.ending.signal());

        self.ongoing_requests.sending_tip_requests.push(
            async move {
                Downloader::send_tip_request(peer_id, &mut control, protocol_name, reply_sender)
                    .await
            }
            .boxed(),
        );

        self.ongoing_requests.try_notify_waker();
    }

    fn request_blocks(
        &self,
        peer_id: PeerId,
        target_block: HeaderId,
        local_tip: HeaderId,
        latest_immutable_block: HeaderId,
        additional_blocks: AdditionalBlocks,
        reply_sender: oneshot::Sender<BoxedStream<Result<SerialisedBlock, ChainSyncError>>>,
    ) {
        let control = self.control.clone();
        let request = BlocksRequest::new(
            target_block,
            local_tip,
            latest_immutable_block,
            additional_blocks,
        );
        let protocol_name = self.protocol_name.clone();
        let reply_sender = Reply::new(reply_sender, peer_id, self.ending.signal());

        self.ongoing_requests.sending_blocks_requests.push(
            Downloader::send_blocks_request(peer_id, control, request, protocol_name, reply_sender)
                .boxed(),
        );

        self.ongoing_requests.try_notify_waker();
    }

    /// Polls the requests and responses under way, then the streams opened
    /// over the protocol.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ToSwarmEvent> {
        if let Poll::Ready(event) = self.ongoing_requests.poll(cx) {
            return Poll::Ready(event);
        }

        if let Poll::Ready(Some((peer_id, stream))) = self.incoming_streams.poll_next_unpin(cx) {
            self.ongoing_requests
                .handle_incoming_stream(peer_id, stream);
        }

        Poll::Pending
    }
}

impl OngoingRequests {
    fn new(config: Config, max_blocks_response_size: usize) -> Self {
        Self {
            receiving_blocks_responses: FuturesUnordered::new(),
            sending_blocks_responses: FuturesUnordered::new(),
            receiving_requests: FuturesUnordered::new(),
            incoming_streams_to_close: FuturesUnordered::new(),
            sending_blocks_requests: FuturesUnordered::new(),
            sending_tip_requests: FuturesUnordered::new(),
            receiving_tip_responses: FuturesUnordered::new(),
            sending_tip_responses: FuturesUnordered::new(),
            waker: None,
            config,
            max_blocks_response_size,
        }
    }

    fn handle_tip_request(&self, peer_id: PeerId, stream: Libp2pStream) -> Poll<ToSwarmEvent> {
        let (reply_sender, reply_receiver) = mpsc::channel(1);

        self.sending_tip_responses.push(
            async move { Provider::provide_tip(reply_receiver, peer_id, stream).await }.boxed(),
        );

        Poll::Ready(ToSwarm::GenerateEvent(Event::TipRequest { reply_sender }))
    }

    fn handle_blocks_request(
        &self,
        peer_id: PeerId,
        request: BlocksRequest,
        stream: Libp2pStream,
    ) -> Poll<ToSwarmEvent> {
        let (reply_sender, reply_receiver) = mpsc::channel(1);
        let max_response_size = self.max_blocks_response_size;

        self.sending_blocks_responses.push(
            Provider::provide_blocks(
                reply_receiver,
                peer_id,
                stream,
                max_response_size,
                self.config.peer_response_timeout,
                self.config.inbound_download_stream_timeout,
            )
            .boxed(),
        );

        Poll::Ready(ToSwarm::GenerateEvent(Event::BlocksRequest {
            target_block: request.target_block,
            requester_tip: request.known_blocks.local_tip,
            latest_immutable_block: request.known_blocks.latest_immutable_block,
            additional_blocks: request.known_blocks.additional_blocks,
            reply_sender,
        }))
    }

    fn handle_incoming_stream(&self, peer_id: PeerId, stream: Libp2pStream) {
        // Only requests still being read are limited here. Once the request
        // type is known, `admit_request` applies the per-type limits.
        if self.receiving_requests.len() >= self.config.max_inbound_requests.get() {
            self.reject_incoming_stream(stream, "too many pending incoming requests");
        } else {
            self.receiving_requests.push(
                Provider::receive_request(peer_id, stream, self.config.peer_response_timeout)
                    .boxed(),
            );
        }

        self.try_notify_waker();
    }

    /// Called once our tip request has been written to the peer. Starts
    /// receiving the tip response, which is delivered to the caller of
    /// `request_tip`.
    fn on_tip_request_sent(&self, tip_response_reader: TipResponseReader) {
        self.receiving_tip_responses.push(
            Downloader::receive_tip_response(
                tip_response_reader,
                self.config.peer_response_timeout,
            )
            .boxed(),
        );

        self.try_notify_waker();
    }

    /// Called once our blocks request has been written to the peer. Hands the
    /// caller of `request_blocks` a stream that receives the blocks response.
    fn on_blocks_request_sent(&self, blocks_response_reader: BlocksResponseReader) {
        self.receiving_blocks_responses.push(
            ready(Downloader::receive_blocks_response(
                blocks_response_reader,
                self.config.peer_response_timeout,
                self.max_blocks_response_size,
            ))
            .boxed(),
        );

        self.try_notify_waker();
    }

    /// Called once a peer's request has been received from its stream. Starts
    /// serving it and returns the event that asks the service for the
    /// response.
    fn on_request_received(&self, received_request: ReceivedRequest) -> Poll<ToSwarmEvent> {
        let ReceivedRequest {
            peer_id,
            stream,
            request,
        } = received_request;

        if let Err(reason) = self.admit_request(&request) {
            self.reject_incoming_stream(stream, reason);
            return Poll::Pending;
        }

        let event = match request {
            RequestMessage::Blocks(request) => self.handle_blocks_request(peer_id, request, stream),
            RequestMessage::Tip => self.handle_tip_request(peer_id, stream),
        };

        self.try_notify_waker();

        event
    }

    /// Decides whether a fully read inbound request should be served.
    fn admit_request(&self, request: &RequestMessage) -> Result<(), &'static str> {
        match request {
            RequestMessage::Blocks(_) => {
                if self.sending_blocks_responses.len() >= self.config.max_inbound_requests.get() {
                    return Err("too many concurrent download requests");
                }
                Ok(())
            }
            // Tip requests are cheap to serve, so they are never rejected.
            RequestMessage::Tip => Ok(()),
        }
    }

    fn reject_incoming_stream(&self, mut stream: Libp2pStream, reason: &str) {
        error!(target: LOG_TARGET, "Rejected incoming request: {reason}");

        self.incoming_streams_to_close.push(
            async move {
                drop(stream.close().await);
            }
            .boxed(),
        );

        self.try_notify_waker();
    }

    fn try_notify_waker(&self) {
        if let Some(waker) = &self.waker {
            waker.wake_by_ref();
        }
    }

    #[expect(
        clippy::cognitive_complexity,
        reason = "TODO: address this in a dedicated refactor"
    )]
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ToSwarmEvent> {
        self.waker = Some(cx.waker().clone());

        if self.incoming_streams_to_close.poll_next_unpin(cx) == Poll::Ready(Some(())) {
            debug!(target: LOG_TARGET, "Incoming stream closed");
        }

        if let Poll::Ready(Some(result)) = self.sending_blocks_requests.poll_next_unpin(cx) {
            match result {
                Ok(blocks_response_reader) => {
                    self.on_blocks_request_sent(blocks_response_reader);
                }
                Err(err) => {
                    error!(target: LOG_TARGET, %err, "failed to send a block download request");
                }
            }

            return Poll::Pending;
        }

        if let Poll::Ready(Some(result)) = self.sending_tip_requests.poll_next_unpin(cx) {
            match result {
                Ok(tip_response_reader) => {
                    self.on_tip_request_sent(tip_response_reader);
                }
                Err(err) => {
                    error!(target: LOG_TARGET, %err, "failed to send a tip request");
                }
            }

            return Poll::Pending;
        }

        if let Poll::Ready(Some(_)) = self.receiving_blocks_responses.poll_next_unpin(cx) {
            return Poll::Pending;
        }

        if let Poll::Ready(Some(_)) = self.receiving_tip_responses.poll_next_unpin(cx) {
            return Poll::Pending;
        }

        if let Poll::Ready(Some(result)) = self.sending_blocks_responses.poll_next_unpin(cx) {
            if let Err(e) = result {
                error!(target: LOG_TARGET, "Sending response failed: {}", e);
            }

            self.try_notify_waker();

            return Poll::Pending;
        }

        if let Poll::Ready(Some(result)) = self.sending_tip_responses.poll_next_unpin(cx) {
            if let Err(e) = result {
                error!(target: LOG_TARGET, "Sending response failed: {}", e);
            }

            self.try_notify_waker();
            return Poll::Pending;
        }

        if let Poll::Ready(Some(result)) = self.receiving_requests.poll_next_unpin(cx) {
            match result {
                Ok(received_request) => return self.on_request_received(received_request),
                Err(e) => {
                    error!(target: LOG_TARGET, "Error while processing incoming request: {}", e);
                }
            }
        }

        Poll::Pending
    }
}

impl NetworkBehaviour for Behaviour {
    type ConnectionHandler = <StreamBehaviour as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = Event;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.stream_behaviour.handle_pending_inbound_connection(
            connection_id,
            local_addr,
            remote_addr,
        )
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer_id: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<Self::ConnectionHandler, ConnectionDenied> {
        self.stream_behaviour.handle_established_inbound_connection(
            connection_id,
            peer_id,
            local_addr,
            remote_addr,
        )
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.stream_behaviour.handle_pending_outbound_connection(
            connection_id,
            maybe_peer,
            addresses,
            effective_role,
        )
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer_id: PeerId,
        addr: &Multiaddr,
        role_override: Endpoint,
        port: PortUse,
    ) -> Result<Self::ConnectionHandler, ConnectionDenied> {
        self.stream_behaviour
            .handle_established_outbound_connection(
                connection_id,
                peer_id,
                addr,
                role_override,
                port,
            )
    }

    fn on_swarm_event(&mut self, event: FromSwarm<'_>) {
        self.stream_behaviour.on_swarm_event(event);
    }

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        event: <Self::ConnectionHandler as ConnectionHandler>::ToBehaviour,
    ) {
        // The stream handler never reports events to its behaviour.
        match event {}
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        if let Poll::Ready(event) = self.sync_protocol_state.poll(cx) {
            return Poll::Ready(event);
        }

        if let Some(old_era) = &mut self.old_era
            && let Poll::Ready(event) = old_era.poll(cx)
        {
            return Poll::Ready(event);
        }

        if let Poll::Ready(ToSwarm::Dial { opts }) = self.stream_behaviour.poll(cx) {
            // If we dial, some outgoing task is created, poll again.
            cx.waker().wake_by_ref();
            return Poll::Ready(ToSwarm::Dial { opts });
        }

        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use std::{iter, time::Duration};

    use futures::StreamExt as _;
    use lb_core::{
        block::{Block, BlockLimits},
        header::HeaderId,
    };
    use lb_cryptarchia_engine::Slot;
    use libp2p::{Multiaddr, PeerId, StreamProtocol, Swarm, bytes::Bytes, swarm::SwarmEvent};
    use libp2p_swarm_test::SwarmExt as _;
    use rand::RngExt as _;
    use tokio::sync::{mpsc, oneshot};

    use crate::{
        AdditionalBlocks, BlocksProviderResponse, BlocksUnavailableReason, DynError,
        ProviderResponse, TipProviderResponse,
        TipResponse::Tip,
        TipResponseFailureReason,
        config::Config,
        libp2p::{
            behaviour::{Behaviour, BoxedStream, Event},
            errors::{ChainSyncError, ChainSyncErrorKind},
        },
        messages::{SerialisedBlock, TipResponse},
    };

    #[tokio::test]
    async fn test_block_sync_between_two_swarms() {
        let config = Config {
            peer_response_timeout: Duration::from_secs(1),
            max_inbound_requests: 4.try_into().unwrap(),
            inbound_download_stream_timeout: Duration::from_secs(120),
        };
        let (mut downloader_swarm, provider_peer_id) =
            start_provider_and_downloader(200, config).await;

        let reply_receivers = request_blocks(
            &mut downloader_swarm,
            1,
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            &AdditionalBlocks::empty(),
            provider_peer_id,
        );

        tokio::spawn(async move { downloader_swarm.loop_on_next().await });

        let (blocks, errors) = wait_block_messages(reply_receivers).await;

        assert_eq!(blocks.len(), 200);
        assert_eq!(errors.len(), 0);
    }

    #[tokio::test]
    async fn test_reject_excess_blocks_requests() {
        let config = Config {
            peer_response_timeout: Duration::from_secs(1),
            max_inbound_requests: 4.try_into().unwrap(),
            inbound_download_stream_timeout: Duration::from_secs(120),
        };
        let (mut downloader_swarm, provider_peer_id) =
            start_provider_and_downloader(1, config.clone()).await;

        let reply_receivers = request_blocks(
            &mut downloader_swarm,
            config.max_inbound_requests.get() + 1,
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            &AdditionalBlocks::empty(),
            provider_peer_id,
        );

        tokio::spawn(async move { downloader_swarm.loop_on_next().await });

        let (blocks, errors) = wait_block_messages(reply_receivers).await;

        assert_eq!(blocks.len(), config.max_inbound_requests.get());
        assert_eq!(errors.len(), 1);
    }

    #[tokio::test]
    async fn test_tip_request() {
        let config = Config {
            peer_response_timeout: Duration::from_secs(1),
            max_inbound_requests: 4.try_into().unwrap(),
            inbound_download_stream_timeout: Duration::from_secs(120),
        };
        let (mut downloader_swarm, provider_peer_id) =
            start_provider_and_downloader(0, config).await;

        let reply_receiver = request_tip(&mut downloader_swarm, provider_peer_id);

        tokio::spawn(async move { downloader_swarm.loop_on_next().await });

        let Tip { tip, slot, height } = reply_receiver.await.unwrap().unwrap() else {
            panic!("Expected a tip response");
        };

        assert_eq!(tip, HeaderId::from([0; 32]));
        assert_eq!(slot, Slot::from(0));
        assert_eq!(height, 0);
    }

    #[tokio::test]
    async fn test_get_tip_while_download_requests_are_full() {
        let config = Config {
            peer_response_timeout: Duration::from_secs(5),
            max_inbound_requests: 4.try_into().unwrap(),
            inbound_download_stream_timeout: Duration::from_secs(120),
        };
        let (provider_swarm, provider_peer_id, provider_addr) =
            setup_provider_swarm(config.clone());

        // Never answer download requests so they keep occupying all slots, but
        // report each one as it arrives.
        let (download_tx, mut download_rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut provider_swarm = provider_swarm;
            #[expect(
                clippy::collection_is_never_read,
                reason = "Holding the reply senders keeps the download requests pending."
            )]
            let mut pending_downloads = Vec::new();
            while let Some(event) = provider_swarm.next().await {
                match event {
                    SwarmEvent::Behaviour(Event::TipRequest { reply_sender }) => {
                        reply_sender
                            .send(StandardProvider { blocks_count: 0 }.handle_tip_request())
                            .await
                            .unwrap();
                    }
                    SwarmEvent::Behaviour(Event::BlocksRequest { reply_sender, .. }) => {
                        pending_downloads.push(reply_sender);
                        download_tx.send(()).unwrap();
                    }
                    _ => {}
                }
            }
        });

        let mut downloader_swarm =
            setup_downloader_and_connect(provider_addr, config.clone()).await;
        let streams = request_blocks(
            &mut downloader_swarm,
            config.max_inbound_requests.get(),
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            &AdditionalBlocks::empty(),
            provider_peer_id,
        );
        let tip_receiver = request_tip(&mut downloader_swarm, provider_peer_id);
        let excess_streams = request_blocks(
            &mut downloader_swarm,
            1,
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            &AdditionalBlocks::empty(),
            provider_peer_id,
        );

        tokio::spawn(async move { downloader_swarm.loop_on_next().await });

        tokio::time::timeout(Duration::from_secs(10), async move {
            // Exactly `max_inbound_requests` downloads reach the provider.
            for _ in 0..config.max_inbound_requests.get() {
                download_rx.recv().await.unwrap();
            }

            let Tip { tip, .. } = tip_receiver.await.unwrap().unwrap() else {
                panic!("Expected a tip response");
            };
            assert_eq!(tip, HeaderId::from([0; 32]));

            let (blocks, errors) = wait_block_messages(excess_streams).await;
            assert_eq!(blocks.len(), 0);
            assert_eq!(errors.len(), 1);
            assert!(download_rx.try_recv().is_err());
        })
        .await
        .expect("test timed out");

        drop(streams);
    }

    #[tokio::test]
    async fn test_timeout() {
        let config = Config {
            peer_response_timeout: Duration::from_secs(1),
            max_inbound_requests: 4.try_into().unwrap(),
            inbound_download_stream_timeout: Duration::from_secs(120),
        };
        let mut provider_swarm = new_swarm_with_quic(config.clone());
        let provider_swarm_peer_id = *provider_swarm.local_peer_id();

        let provider_addr: Multiaddr = format!(
            "/ip4/127.0.0.1/udp/{}/quic-v1",
            rand::rng().random_range(10000..60000)
        )
        .parse()
        .unwrap();

        provider_swarm.listen_on(provider_addr.clone()).unwrap();

        tokio::spawn(async move {
            while let Some(event) = provider_swarm.next().await {
                if let SwarmEvent::Behaviour(Event::BlocksRequest { .. }) = event {
                    tokio::time::sleep(Duration::from_secs(100)).await;
                }
            }
        });

        let mut downloader_swarm = new_swarm_with_quic(config);
        downloader_swarm.dial_and_wait(provider_addr).await;

        let reply_receivers = request_blocks(
            &mut downloader_swarm,
            1,
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            &AdditionalBlocks::empty(),
            provider_swarm_peer_id,
        );

        tokio::spawn(async move { downloader_swarm.loop_on_next().await });

        let (_blocks, errors) = wait_block_messages(reply_receivers).await;

        assert!(matches!(errors[0].kind, ChainSyncErrorKind::Timeout(_)));
    }

    #[tokio::test]
    async fn test_tip_request_rejection() {
        let config = Config {
            peer_response_timeout: Duration::from_secs(1),
            max_inbound_requests: 4.try_into().unwrap(),
            inbound_download_stream_timeout: Duration::from_secs(120),
        };
        let (mut downloader_swarm, provider_peer_id) = start_rejecting_provider(config).await;

        let reply_receiver = request_tip(&mut downloader_swarm, provider_peer_id);

        tokio::spawn(async move { downloader_swarm.loop_on_next().await });

        let result = reply_receiver.await.unwrap();
        let err = result.unwrap_err();
        assert!(matches!(err.kind, ChainSyncErrorKind::RequestTipError(_)));
    }

    #[tokio::test]
    async fn test_block_request_rejection() {
        let config = Config {
            peer_response_timeout: Duration::from_secs(1),
            max_inbound_requests: 4.try_into().unwrap(),
            inbound_download_stream_timeout: Duration::from_secs(120),
        };
        let (mut downloader_swarm, provider_peer_id) = start_rejecting_provider(config).await;

        let reply_receivers = request_blocks(
            &mut downloader_swarm,
            1,
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            &AdditionalBlocks::empty(),
            provider_peer_id,
        );

        tokio::spawn(async move { downloader_swarm.loop_on_next().await });

        let (blocks, errors) = wait_block_messages(reply_receivers).await;

        assert_eq!(blocks.len(), 0);
        assert_eq!(errors.len(), 1);
    }

    #[tokio::test]
    async fn test_block_stream_error_during_transmission() {
        let config = Config {
            peer_response_timeout: Duration::from_secs(1),
            max_inbound_requests: 4.try_into().unwrap(),
            inbound_download_stream_timeout: Duration::from_secs(120),
        };
        let (mut downloader_swarm, provider_peer_id) =
            start_provider_with_stream_error(config).await;

        let reply_receivers = request_blocks(
            &mut downloader_swarm,
            1,
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            &AdditionalBlocks::empty(),
            provider_peer_id,
        );

        tokio::spawn(async move { downloader_swarm.loop_on_next().await });

        let (blocks, errors) = wait_block_messages(reply_receivers).await;

        assert_eq!(blocks.len(), 1);
        assert_eq!(errors.len(), 1);
    }

    #[tokio::test]
    async fn test_new_era_over_open_connection() {
        let config = Config {
            peer_response_timeout: Duration::from_secs(1),
            max_inbound_requests: 4.try_into().unwrap(),
            inbound_download_stream_timeout: Duration::from_secs(120),
        };
        let (mut provider_swarm, provider_peer_id, mut downloader_swarm) =
            connect_provider_and_downloader(config).await;

        // Both peers start a new era, with a new protocol, after they
        // connected.
        let next_protocol = StreamProtocol::new("/tests/chain-sync/next");
        provider_swarm
            .behaviour_mut()
            .start_new_era(next_protocol.clone());
        downloader_swarm
            .behaviour_mut()
            .start_new_era(next_protocol);

        tokio::spawn(run_provider(
            provider_swarm,
            StandardProvider { blocks_count: 10 },
        ));

        let reply_receivers = request_blocks(
            &mut downloader_swarm,
            1,
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            &AdditionalBlocks::empty(),
            provider_peer_id,
        );

        tokio::spawn(async move { downloader_swarm.loop_on_next().await });

        let (blocks, errors) = tokio::time::timeout(
            Duration::from_secs(10),
            wait_block_messages(reply_receivers),
        )
        .await
        .expect("The download should go over the open connection");

        assert_eq!(blocks.len(), 10);
        assert_eq!(errors.len(), 0);
    }

    #[tokio::test]
    async fn test_old_era_request_under_way_is_served_during_the_transition() {
        let config = Config {
            peer_response_timeout: Duration::from_secs(1),
            max_inbound_requests: 4.try_into().unwrap(),
            inbound_download_stream_timeout: Duration::from_secs(120),
        };
        let (mut provider_swarm, provider_peer_id, mut downloader_swarm) =
            connect_provider_and_downloader(config).await;

        // The provider starts a new era once the request has reached it, and
        // only then answers it.
        tokio::spawn(async move {
            while let Some(event) = provider_swarm.next().await {
                if let SwarmEvent::Behaviour(Event::BlocksRequest { reply_sender, .. }) = event {
                    provider_swarm
                        .behaviour_mut()
                        .start_new_era(StreamProtocol::new("/tests/chain-sync/next"));
                    let response = StandardProvider { blocks_count: 10 }.handle_blocks_request(0);
                    tokio::spawn(async move {
                        reply_sender.send(response).await.unwrap();
                    });
                }
            }
        });

        let reply_receivers = request_blocks(
            &mut downloader_swarm,
            1,
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            &AdditionalBlocks::empty(),
            provider_peer_id,
        );

        tokio::spawn(async move { downloader_swarm.loop_on_next().await });

        let (blocks, errors) = tokio::time::timeout(
            Duration::from_secs(10),
            wait_block_messages(reply_receivers),
        )
        .await
        .expect("The request under way should be served");

        assert_eq!(blocks.len(), 10);
        assert_eq!(errors.len(), 0);
    }

    #[tokio::test]
    async fn test_old_era_protocol_is_refused_once_a_new_era_starts() {
        let config = Config {
            peer_response_timeout: Duration::from_secs(1),
            max_inbound_requests: 4.try_into().unwrap(),
            inbound_download_stream_timeout: Duration::from_secs(120),
        };
        let (mut provider_swarm, provider_peer_id, mut downloader_swarm) =
            connect_provider_and_downloader(config).await;

        // Only the provider starts a new era: the downloader still speaks the
        // protocol of the era before.
        provider_swarm
            .behaviour_mut()
            .start_new_era(StreamProtocol::new("/tests/chain-sync/next"));

        tokio::spawn(run_provider(
            provider_swarm,
            StandardProvider { blocks_count: 10 },
        ));

        let reply_receivers = request_blocks(
            &mut downloader_swarm,
            1,
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            &AdditionalBlocks::empty(),
            provider_peer_id,
        );

        tokio::spawn(async move { downloader_swarm.loop_on_next().await });

        let (blocks, errors) = wait_block_messages(reply_receivers).await;

        assert_eq!(blocks.len(), 0);
        assert_eq!(errors.len(), 1);
    }

    /// The era the tests' chain sync moves to.
    const NEXT_ERA_PROTOCOL: StreamProtocol = StreamProtocol::new("/tests/chain-sync/next");

    type Command = Box<dyn FnOnce(&mut Behaviour) + Send>;

    /// Polls `swarm`, and runs each command sent on the returned channel on
    /// its behaviour, until the channel is dropped. The swarm is dropped then,
    /// as at a shutdown.
    fn drive(mut swarm: Swarm<Behaviour>) -> mpsc::UnboundedSender<(Command, oneshot::Sender<()>)> {
        let (commands, mut received) = mpsc::unbounded_channel::<(Command, oneshot::Sender<()>)>();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = swarm.select_next_some() => {}
                    command = received.recv() => {
                        let Some((command, done)) = command else {
                            return;
                        };
                        command(swarm.behaviour_mut());
                        done.send(()).unwrap();
                    }
                }
            }
        });
        commands
    }

    /// Runs `command` on the behaviour of a swarm [`drive`] polls.
    async fn run_on(
        commands: &mpsc::UnboundedSender<(Command, oneshot::Sender<()>)>,
        command: impl FnOnce(&mut Behaviour) + Send + 'static,
    ) {
        let (done, ran) = oneshot::channel();
        commands.send((Box::new(command), done)).unwrap();
        ran.await.unwrap();
    }

    /// Starts the next era, and ends the transition period of the era before.
    async fn end_the_era(commands: &mpsc::UnboundedSender<(Command, oneshot::Sender<()>)>) {
        run_on(commands, |behaviour| {
            behaviour.start_new_era(NEXT_ERA_PROTOCOL);
            behaviour.finish_era_transition();
        })
        .await;
    }

    /// A provider that serves 10 blocks, one every 200 ms, and its tip after
    /// 3 s.
    async fn run_slow_provider(mut provider_swarm: Swarm<Behaviour>) {
        while let Some(event) = provider_swarm.next().await {
            match event {
                SwarmEvent::Behaviour(Event::BlocksRequest { reply_sender, .. }) => {
                    let response: BlocksProviderResponse = ProviderResponse::Available(
                        futures::stream::iter(0..10)
                            .then(async |_| {
                                tokio::time::sleep(Duration::from_millis(200)).await;
                                Ok(Bytes::from_static(&[0; 32]))
                            })
                            .boxed(),
                    );
                    tokio::spawn(async move { reply_sender.send(response).await.unwrap() });
                }
                SwarmEvent::Behaviour(Event::TipRequest { reply_sender }) => {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        // The requester may have dropped the request by now.
                        drop(
                            reply_sender
                                .send(StandardProvider { blocks_count: 0 }.handle_tip_request())
                                .await,
                        );
                    });
                }
                _ => {}
            }
        }
    }

    fn era_end_config() -> Config {
        Config {
            peer_response_timeout: Duration::from_secs(5),
            max_inbound_requests: 4.try_into().unwrap(),
            inbound_download_stream_timeout: Duration::from_secs(120),
        }
    }

    fn request_all_blocks(
        downloader_swarm: &mut Swarm<Behaviour>,
        provider_peer_id: PeerId,
    ) -> oneshot::Receiver<BoxedStream<Result<SerialisedBlock, ChainSyncError>>> {
        request_blocks(
            downloader_swarm,
            1,
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            HeaderId::from([0; 32]),
            &AdditionalBlocks::empty(),
            provider_peer_id,
        )
        .pop()
        .unwrap()
    }

    /// Reads `stream` to its end: the blocks it delivers, and its errors.
    async fn read_to_end(
        stream: &mut BoxedStream<Result<SerialisedBlock, ChainSyncError>>,
    ) -> (usize, Vec<ChainSyncError>) {
        let mut blocks = 0;
        let mut errors = Vec::new();
        while let Some(item) = tokio::time::timeout(Duration::from_secs(10), stream.next())
            .await
            .expect("the stream ends or yields within 10 s")
        {
            match item {
                Ok(_) => blocks += 1,
                Err(error) => errors.push(error),
            }
        }
        (blocks, errors)
    }

    #[tokio::test]
    async fn a_response_still_read_ends_with_its_era() {
        let (provider_swarm, provider_peer_id, mut downloader_swarm) =
            connect_provider_and_downloader(era_end_config()).await;
        tokio::spawn(run_slow_provider(provider_swarm));
        let reply = request_all_blocks(&mut downloader_swarm, provider_peer_id);
        let commands = drive(downloader_swarm);
        let mut stream = reply.await.expect("the response is handed over");
        for _ in 0..2 {
            assert!(matches!(stream.next().await, Some(Ok(_))));
        }

        end_the_era(&commands).await;
        let (blocks, errors) = read_to_end(&mut stream).await;

        assert!(blocks < 8, "{blocks} more blocks were read");
        assert_eq!(errors.len(), 1);
        assert!(errors[0].is_era_ended(), "{:?}", errors[0].kind);
    }

    #[tokio::test]
    async fn a_blocks_request_not_answered_ends_with_its_era() {
        let (provider_swarm, provider_peer_id, mut downloader_swarm) =
            connect_provider_and_downloader(era_end_config()).await;
        tokio::spawn(run_slow_provider(provider_swarm));
        let reply = request_all_blocks(&mut downloader_swarm, provider_peer_id);
        // Before the swarm sends the request.
        downloader_swarm
            .behaviour_mut()
            .start_new_era(NEXT_ERA_PROTOCOL);
        downloader_swarm.behaviour_mut().finish_era_transition();
        let _commands = drive(downloader_swarm);

        let mut stream = reply.await.expect("the request is answered");
        let (blocks, errors) = read_to_end(&mut stream).await;

        assert_eq!(blocks, 0);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].is_era_ended(), "{:?}", errors[0].kind);
    }

    #[tokio::test]
    async fn a_tip_request_not_answered_ends_with_its_era() {
        let (provider_swarm, provider_peer_id, mut downloader_swarm) =
            connect_provider_and_downloader(era_end_config()).await;
        tokio::spawn(run_slow_provider(provider_swarm));
        let mut reply = request_tip(&mut downloader_swarm, provider_peer_id);
        let commands = drive(downloader_swarm);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(reply.try_recv().is_err(), "the tip comes after 3 s");

        end_the_era(&commands).await;
        let error = reply
            .await
            .expect("the request is answered")
            .expect_err("the era ended");

        assert!(error.is_era_ended(), "{:?}", error.kind);
    }

    /// A shutdown drops the requests under way as before: their channels
    /// close.
    #[tokio::test]
    async fn a_request_not_answered_at_a_shutdown_is_dropped() {
        let (provider_swarm, provider_peer_id, mut downloader_swarm) =
            connect_provider_and_downloader(era_end_config()).await;
        tokio::spawn(run_slow_provider(provider_swarm));
        let mut reply = request_tip(&mut downloader_swarm, provider_peer_id);
        let commands = drive(downloader_swarm);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(reply.try_recv().is_err(), "the tip comes after 3 s");

        drop(commands);

        assert!(
            tokio::time::timeout(Duration::from_secs(10), reply)
                .await
                .expect("the channel closes")
                .is_err()
        );
    }

    /// A provider that serves 10 blocks, one every 200 ms, and runs the
    /// commands it receives.
    fn run_commanded_provider(
        mut provider_swarm: Swarm<Behaviour>,
    ) -> mpsc::UnboundedSender<(Command, oneshot::Sender<()>)> {
        let (provider_commands, mut received) =
            mpsc::unbounded_channel::<(Command, oneshot::Sender<()>)>();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    event = provider_swarm.select_next_some() => {
                        if let SwarmEvent::Behaviour(Event::BlocksRequest { reply_sender, .. }) = event {
                            let response: BlocksProviderResponse = ProviderResponse::Available(
                                futures::stream::iter(0..10)
                                    .then(async |_| {
                                        tokio::time::sleep(Duration::from_millis(200)).await;
                                        Ok(Bytes::from_static(&[0; 32]))
                                    })
                                    .boxed(),
                            );
                            tokio::spawn(async move { reply_sender.send(response).await.unwrap() });
                        }
                    }
                    Some((command, done)) = received.recv() => {
                        command(provider_swarm.behaviour_mut());
                        done.send(()).unwrap();
                    }
                }
            }
        });
        provider_commands
    }

    /// The provider ending its era's transition period first, while the
    /// requester's is open, ends the response with its era.
    #[tokio::test]
    async fn a_response_the_provider_ends_first_ends_with_its_era() {
        let (provider_swarm, provider_peer_id, mut downloader_swarm) =
            connect_provider_and_downloader(era_end_config()).await;
        let provider_commands = run_commanded_provider(provider_swarm);
        let reply = request_all_blocks(&mut downloader_swarm, provider_peer_id);
        let commands = drive(downloader_swarm);
        let mut stream = reply.await.expect("the response is handed over");
        for _ in 0..2 {
            assert!(matches!(stream.next().await, Some(Ok(_))));
        }

        run_on(&commands, |behaviour| {
            behaviour.start_new_era(NEXT_ERA_PROTOCOL);
        })
        .await;
        end_the_era(&provider_commands).await;
        let (blocks, errors) = read_to_end(&mut stream).await;

        assert!(blocks < 8, "{blocks} more blocks were read");
        assert_eq!(errors.len(), 1);
        assert!(errors[0].is_era_ended(), "{:?}", errors[0].kind);

        // Sent again, it goes over the new era's protocol, the only one the
        // provider still serves.
        let (resend, resent) = oneshot::channel();
        run_on(&commands, move |behaviour| {
            behaviour.request_blocks(
                provider_peer_id,
                HeaderId::from([0; 32]),
                HeaderId::from([0; 32]),
                HeaderId::from([0; 32]),
                AdditionalBlocks::empty(),
                resend,
            );
        })
        .await;
        let mut stream = resent.await.expect("the response is handed over");
        let (blocks, errors) = read_to_end(&mut stream).await;

        assert_eq!(blocks, 10);
        assert!(errors.is_empty(), "{errors:?}");
    }

    /// A tip request that times out while the requester's transition period is
    /// open ended with its era.
    #[tokio::test]
    async fn a_tip_request_that_times_out_in_the_transition_ends_with_its_era() {
        let config = Config {
            peer_response_timeout: Duration::from_secs(1),
            ..era_end_config()
        };
        let (provider_swarm, provider_peer_id, mut downloader_swarm) =
            connect_provider_and_downloader(config).await;
        tokio::spawn(run_slow_provider(provider_swarm));
        let reply = request_tip(&mut downloader_swarm, provider_peer_id);
        let commands = drive(downloader_swarm);
        run_on(&commands, |behaviour| {
            behaviour.start_new_era(NEXT_ERA_PROTOCOL);
        })
        .await;

        let error = tokio::time::timeout(Duration::from_secs(10), reply)
            .await
            .expect("the request ends within 10 s")
            .expect("the request is answered")
            .expect_err("the tip comes after 3 s");

        assert!(error.is_era_ended(), "{:?}", error.kind);
    }

    /// A response that stops while the requester's era is in force has failed,
    /// whatever ended it.
    #[tokio::test]
    async fn a_response_that_stops_in_its_era_fails() {
        let (provider_swarm, provider_peer_id, mut downloader_swarm) =
            connect_provider_and_downloader(era_end_config()).await;
        let provider_commands = run_commanded_provider(provider_swarm);
        let reply = request_all_blocks(&mut downloader_swarm, provider_peer_id);
        let _commands = drive(downloader_swarm);
        let mut stream = reply.await.expect("the response is handed over");
        for _ in 0..2 {
            assert!(matches!(stream.next().await, Some(Ok(_))));
        }

        end_the_era(&provider_commands).await;
        let (blocks, errors) = read_to_end(&mut stream).await;

        assert!(blocks < 8, "{blocks} more blocks were read");
        assert_eq!(errors.len(), 1);
        assert!(!errors[0].is_era_ended(), "{:?}", errors[0].kind);
    }

    #[tokio::test]
    async fn test_stalled_download_frees_provider_slot() {
        // A single download slot, and enough block bytes that the provider
        // can't finish sending unless the downloader keeps reading.
        let config = Config {
            peer_response_timeout: Duration::from_secs(1),
            max_inbound_requests: 1.try_into().unwrap(),
            inbound_download_stream_timeout: Duration::from_secs(120),
        };
        let blocks_count = 400;
        let (provider_swarm, provider_peer_id, provider_addr) =
            setup_provider_swarm(config.clone());
        tokio::spawn(run_provider(
            provider_swarm,
            LargeBlocksProvider {
                blocks_count,
                block_size: 64 * 1024,
            },
        ));
        let mut downloader_swarm = setup_downloader_and_connect(provider_addr, config).await;
        let request = |swarm: &mut Swarm<Behaviour>| {
            request_blocks(
                swarm,
                1,
                HeaderId::from([0; 32]),
                HeaderId::from([0; 32]),
                HeaderId::from([0; 32]),
                &AdditionalBlocks::empty(),
                provider_peer_id,
            )
        };

        // Start a download that is never consumed.
        let _stalled = request(&mut downloader_swarm);
        drop(
            tokio::time::timeout(Duration::from_secs(3), async {
                while downloader_swarm.next().await.is_some() {}
            })
            .await,
        );

        let streams = request(&mut downloader_swarm);
        tokio::spawn(async move { downloader_swarm.loop_on_next().await });

        let (blocks, errors) = wait_block_messages(streams).await;

        assert_eq!(blocks.len(), blocks_count);
        assert_eq!(errors.len(), 0);
    }

    #[tokio::test]
    async fn test_slow_consumer_frees_provider_slot() {
        // A single download slot, and more block bytes than the transport
        // buffers, so the provider only finishes early if the downloader reads
        // ahead of its consumer.
        let config = Config {
            peer_response_timeout: Duration::from_secs(1),
            max_inbound_requests: 1.try_into().unwrap(),
            inbound_download_stream_timeout: Duration::from_secs(120),
        };
        let blocks_count = 400;
        let (provider_swarm, provider_peer_id, provider_addr) =
            setup_provider_swarm(config.clone());
        tokio::spawn(run_provider(
            provider_swarm,
            LargeBlocksProvider {
                blocks_count,
                block_size: 64 * 1024,
            },
        ));
        let request = |swarm: &mut Swarm<Behaviour>| {
            request_blocks(
                swarm,
                1,
                HeaderId::from([0; 32]),
                HeaderId::from([0; 32]),
                HeaderId::from([0; 32]),
                &AdditionalBlocks::empty(),
                provider_peer_id,
            )
        };

        // Consume a download slower than the provider sends it, but faster
        // than the provider's send timeout.
        let mut slow_swarm =
            setup_downloader_and_connect(provider_addr.clone(), config.clone()).await;
        let slow_streams = request(&mut slow_swarm);
        tokio::spawn(async move { slow_swarm.loop_on_next().await });
        let slow_download = tokio::spawn(async move {
            let mut stream = slow_streams.into_iter().next().unwrap().await.unwrap();
            let mut blocks = 0;
            while let Some(block) = stream.next().await {
                block.unwrap();
                blocks += 1;
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            blocks
        });

        // Well before the slow consumer is done, the slot is free again.
        tokio::time::sleep(Duration::from_secs(3)).await;
        let mut downloader_swarm = setup_downloader_and_connect(provider_addr, config).await;
        let streams = request(&mut downloader_swarm);
        tokio::spawn(async move { downloader_swarm.loop_on_next().await });

        let (blocks, errors) = wait_block_messages(streams).await;

        assert_eq!(blocks.len(), blocks_count);
        assert_eq!(errors.len(), 0);
        assert_eq!(slow_download.await.unwrap(), blocks_count);
    }

    /// If a download request reads each block within `peer_response_timeout`,
    /// but slowly enough to hold the stream, it is cut aff after
    /// `inbound_download_stream_timeout`, so the provider's slot can be
    /// freed to serve a next request.
    #[tokio::test]
    async fn test_inbound_download_stream_timeout_frees_provider_slot() {
        // The provider sends more block bytes than the downloader's read-ahead
        // and the transport buffers, so it can only send as fast as the
        // requester consumes.
        let config = Config {
            peer_response_timeout: Duration::from_secs(1),
            max_inbound_requests: 1.try_into().unwrap(),
            inbound_download_stream_timeout: Duration::from_secs(2),
        };
        let (provider_swarm, provider_peer_id, provider_addr) =
            setup_provider_swarm(config.clone());
        tokio::spawn(run_provider(
            provider_swarm,
            LargeBlocksProvider {
                blocks_count: 60,
                block_size: BLOCK_LIMITS.max_transactions_size as usize,
            },
        ));
        let request = |swarm: &mut Swarm<Behaviour>| {
            request_blocks(
                swarm,
                1,
                HeaderId::from([0; 32]),
                HeaderId::from([0; 32]),
                HeaderId::from([0; 32]),
                &AdditionalBlocks::empty(),
                provider_peer_id,
            )
        };

        // Consume a download one block per 500ms (< `peer_response_timeout`).
        // The whole download would take ~30s (>
        // `inbound_download_stream_timeout`).
        let mut slow_swarm =
            setup_downloader_and_connect(provider_addr.clone(), config.clone()).await;
        let slow_streams = request(&mut slow_swarm);
        tokio::spawn(async move { slow_swarm.loop_on_next().await });
        tokio::spawn(async move {
            let mut stream = slow_streams.into_iter().next().unwrap().await.unwrap();
            while stream.next().await.is_some() {
                tokio::time::sleep(config.peer_response_timeout / 2).await;
            }
        });

        // After `inbound_download_stream_timeout`, the slot is free again.
        // So, a new download should succeed.
        tokio::time::sleep(config.inbound_download_stream_timeout + Duration::from_secs(1)).await;
        let mut downloader_swarm = setup_downloader_and_connect(provider_addr, config).await;
        let streams = request(&mut downloader_swarm);
        tokio::spawn(async move { downloader_swarm.loop_on_next().await });

        let mut stream = streams.into_iter().next().unwrap().await.unwrap();
        assert!(matches!(stream.next().await, Some(Ok(_))));
    }

    /// A provider and a downloader connected to each other, neither of them
    /// polled since.
    async fn connect_provider_and_downloader(
        config: Config,
    ) -> (Swarm<Behaviour>, PeerId, Swarm<Behaviour>) {
        let (mut provider_swarm, provider_peer_id, provider_addr) =
            setup_provider_swarm(config.clone());
        provider_swarm.add_external_address(provider_addr);

        let mut downloader_swarm = new_swarm_with_quic(config);
        downloader_swarm.connect(&mut provider_swarm).await;

        (provider_swarm, provider_peer_id, downloader_swarm)
    }

    async fn setup_downloader_and_connect(
        provider_addr: Multiaddr,
        config: Config,
    ) -> Swarm<Behaviour> {
        let mut downloader_swarm = new_swarm_with_quic(config);
        downloader_swarm.dial_and_wait(provider_addr).await;
        downloader_swarm
    }

    trait ProviderBehavior: Send + 'static {
        fn handle_tip_request(&self) -> TipProviderResponse;
        fn handle_blocks_request(&self, blocks_count: usize) -> BlocksProviderResponse;
    }

    struct StandardProvider {
        blocks_count: usize,
    }

    impl ProviderBehavior for StandardProvider {
        fn handle_tip_request(&self) -> TipProviderResponse {
            ProviderResponse::Available(Tip {
                tip: HeaderId::from([0; 32]),
                slot: Slot::from(0),
                height: 0,
            })
        }

        fn handle_blocks_request(&self, _requested: usize) -> BlocksProviderResponse {
            ProviderResponse::Available(
                futures::stream::iter(
                    iter::repeat_with(|| Bytes::from_static(&[0; 32]))
                        .take(self.blocks_count)
                        .map(Ok),
                )
                .boxed(),
            )
        }
    }

    struct LargeBlocksProvider {
        blocks_count: usize,
        block_size: usize,
    }

    impl ProviderBehavior for LargeBlocksProvider {
        fn handle_tip_request(&self) -> TipProviderResponse {
            ProviderResponse::Unavailable {
                reason: TipResponseFailureReason::NodeNotOnline,
            }
        }

        fn handle_blocks_request(&self, _requested: usize) -> BlocksProviderResponse {
            let block = Bytes::from(vec![0; self.block_size]);
            ProviderResponse::Available(
                futures::stream::iter(iter::repeat_n(block, self.blocks_count).map(Ok)).boxed(),
            )
        }
    }

    struct RejectingProvider;

    impl ProviderBehavior for RejectingProvider {
        fn handle_tip_request(&self) -> TipProviderResponse {
            ProviderResponse::Unavailable {
                reason: TipResponseFailureReason::NodeNotOnline,
            }
        }

        fn handle_blocks_request(&self, _requested: usize) -> BlocksProviderResponse {
            ProviderResponse::Unavailable {
                reason: BlocksUnavailableReason::Unknown,
            }
        }
    }

    struct ErrorStreamProvider {
        success_count: usize,
    }

    impl ProviderBehavior for ErrorStreamProvider {
        fn handle_tip_request(&self) -> TipProviderResponse {
            ProviderResponse::Available(Tip {
                tip: HeaderId::from([0; 32]),
                slot: Slot::from(0),
                height: 0,
            })
        }

        fn handle_blocks_request(&self, _requested: usize) -> BlocksProviderResponse {
            let success_count = self.success_count;
            ProviderResponse::Available(
                futures::stream::iter((0..50).map(move |i| {
                    if i < success_count {
                        Ok(Bytes::from_static(&[0; 32]))
                    } else {
                        Err(DynError::from(std::io::Error::other(
                            "Simulated storage failure",
                        )))
                    }
                }))
                .boxed(),
            )
        }
    }

    async fn run_provider<B: ProviderBehavior>(mut provider_swarm: Swarm<Behaviour>, behavior: B) {
        while let Some(event) = provider_swarm.next().await {
            match event {
                SwarmEvent::Behaviour(Event::TipRequest { reply_sender }) => {
                    reply_sender
                        .send(behavior.handle_tip_request())
                        .await
                        .unwrap();
                }
                SwarmEvent::Behaviour(Event::BlocksRequest { reply_sender, .. }) => {
                    let response = behavior.handle_blocks_request(0);
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        reply_sender.send(response).await.unwrap();
                    });
                }
                _ => {}
            }
        }
    }

    async fn start_provider_and_downloader(
        blocks_count: usize,
        config: Config,
    ) -> (Swarm<Behaviour>, PeerId) {
        let (provider_swarm, provider_peer_id, provider_addr) =
            setup_provider_swarm(config.clone());

        tokio::spawn(run_provider(
            provider_swarm,
            StandardProvider { blocks_count },
        ));

        let downloader_swarm = setup_downloader_and_connect(provider_addr, config).await;
        (downloader_swarm, provider_peer_id)
    }

    async fn start_rejecting_provider(config: Config) -> (Swarm<Behaviour>, PeerId) {
        let (provider_swarm, provider_peer_id, provider_addr) =
            setup_provider_swarm(config.clone());

        tokio::spawn(run_provider(provider_swarm, RejectingProvider));

        let downloader_swarm = setup_downloader_and_connect(provider_addr, config).await;
        (downloader_swarm, provider_peer_id)
    }

    async fn start_provider_with_stream_error(config: Config) -> (Swarm<Behaviour>, PeerId) {
        let (provider_swarm, provider_peer_id, provider_addr) =
            setup_provider_swarm(config.clone());

        tokio::spawn(run_provider(
            provider_swarm,
            ErrorStreamProvider { success_count: 1 },
        ));

        let downloader_swarm = setup_downloader_and_connect(provider_addr, config).await;
        (downloader_swarm, provider_peer_id)
    }

    #[cfg(test)]
    fn setup_provider_swarm(config: Config) -> (Swarm<Behaviour>, PeerId, Multiaddr) {
        let mut provider_swarm = new_swarm_with_quic(config);
        let provider_peer_id = *provider_swarm.local_peer_id();

        let provider_addr: Multiaddr = format!(
            "/ip4/127.0.0.1/udp/{}/quic-v1",
            rand::rng().random_range(10000..60000)
        )
        .parse()
        .unwrap();

        provider_swarm.listen_on(provider_addr.clone()).unwrap();

        (provider_swarm, provider_peer_id, provider_addr)
    }

    fn request_blocks(
        downloader_swarm: &mut Swarm<Behaviour>,
        syncs_count: usize,
        target_block: HeaderId,
        local_tip: HeaderId,
        latest_immutable_block: HeaderId,
        additional_blocks: &AdditionalBlocks,
        peer_id: PeerId,
    ) -> Vec<oneshot::Receiver<BoxedStream<Result<SerialisedBlock, ChainSyncError>>>> {
        let mut reply_receivers = Vec::new();
        for _ in 0..syncs_count {
            let (reply_sender, reply_receiver) = oneshot::channel();
            reply_receivers.push(reply_receiver);
            downloader_swarm.behaviour_mut().request_blocks(
                peer_id,
                target_block,
                local_tip,
                latest_immutable_block,
                additional_blocks.clone(),
                reply_sender,
            );
        }

        reply_receivers
    }

    fn request_tip(
        downloader_swarm: &mut Swarm<Behaviour>,
        peer_id: PeerId,
    ) -> oneshot::Receiver<Result<TipResponse, ChainSyncError>> {
        let (reply_sender, reply_receiver) = oneshot::channel();
        downloader_swarm
            .behaviour_mut()
            .request_tip(peer_id, reply_sender);
        reply_receiver
    }

    async fn wait_block_messages(
        reply_receivers: Vec<
            oneshot::Receiver<BoxedStream<Result<SerialisedBlock, ChainSyncError>>>,
        >,
    ) -> (Vec<SerialisedBlock>, Vec<ChainSyncError>) {
        let mut blocks = Vec::new();
        let mut errors = Vec::new();

        for reply_receiver in reply_receivers {
            let mut stream = match reply_receiver.await {
                Ok(stream) => stream,
                Err(e) => {
                    errors.push(ChainSyncError {
                        peer: PeerId::random(),
                        kind: ChainSyncErrorKind::ChannelReceiveError(e.to_string()),
                    });
                    continue;
                }
            };

            while let Some(result) = stream.next().await {
                match result {
                    Ok(block) => {
                        blocks.push(block);
                    }
                    Err(e) => errors.push(e),
                }
            }
        }
        (blocks, errors)
    }

    /// The limits of the tests' blocks: 4 uncles, and 2 MiB of transactions.
    const BLOCK_LIMITS: BlockLimits = BlockLimits {
        max_uncles: 4,
        max_transactions: 1024,
        max_transactions_size: 2 * 1024 * 1024,
    };

    fn new_swarm_with_quic(config: Config) -> Swarm<Behaviour> {
        let keypair = libp2p::identity::Keypair::generate_ed25519();
        libp2p::SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_quic()
            .with_dns()
            .unwrap()
            .with_behaviour(|_| {
                Behaviour::new(
                    StreamProtocol::new("/tests/chain-sync"),
                    config,
                    Block::<()>::max_encoded_size(BLOCK_LIMITS),
                )
            })
            .unwrap()
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(10)))
            .build()
    }
}
