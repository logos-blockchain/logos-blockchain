use std::{collections::HashMap, sync::Arc};

use futures::{Stream, StreamExt as _, TryStreamExt as _};
pub use lb_api_common::{EraTiming, TimeInfo};
use lb_api_common::{
    MAX_BLOCKS_STREAM_BLOCKS, MAX_BLOCKS_STREAM_CHUNK_SIZE,
    bodies::{
        blend::JoinBlendRequestBody,
        chain::{ChainForkResponseBody, ChainIdResponseBody},
        channel::{
            ChannelDepositRequestBody, ChannelPrepareDepositResponseBody, ChannelStepRequestBody,
            ChannelStepResponseBody, ChannelWithdrawRequestBody, ChannelWithdrawResponseBody,
        },
        mantle::{GasPricesResponseBody, LimitsResponseBody},
        wallet::{
            aged_notes::LeaderAgedNotesResponseBody,
            balance::WalletBalanceResponseBody,
            fund::{WalletFundRequestBody, WalletFundResponseBody},
            import::WalletImportNoteRequestBody,
            transfer_funds::{WalletPrepareTransferResponseBody, WalletTransferFundsRequestBody},
        },
        zk_channel::{ZkChannelDepositRequestBody, ZkChannelPrepareDepositResponseBody},
    },
    default_max_body_size,
    paths::{
        BLEND_DISPERSE_TRANSACTION, BLEND_JOIN_NETWORK, BLEND_PENDING_TRANSACTIONS, BLOCK_EVENTS,
        BLOCKS, BLOCKS_DETAIL, BLOCKS_RANGE_STREAM, BLOCKS_STREAM, CHAIN_FORK, CHAIN_ID, CHANNEL,
        CHANNEL_PREPARE_DEPOSIT, CHANNEL_STEP, CHANNEL_WITHDRAW, CRYPTARCHIA_INFO,
        CRYPTARCHIA_LIB_STREAM, LEADER_AGED_NOTES, MANTLE_GAS_PRICES, MANTLE_LIMITS,
        MANTLE_SDP_FINALIZED_DECLARATION, MANTLE_SDP_FINALIZED_DECLARATIONS, MEMPOOL_ADD_TX,
        NODE_VERSION, SDP_POST_DECLARATION, TIME_INFO, ZK_CHANNEL_PREPARE_DEPOSIT,
        wallet::{BALANCE, FUND, IMPORT_NOTE, TRANSACTIONS_PREPARE_TRANSFER_FUNDS},
    },
    queries::BlocksStreamQuery,
};
pub use lb_chain_broadcast_service::BlockInfo;
pub use lb_chain_service::{ChainServiceInfo, CryptarchiaInfo, PhaseTag, Slot, State};
use lb_core::{
    era::{ForkDigest, ForkFingerprint},
    header::{ContentId, HeaderId},
    mantle::{
        SignedOps, channel::ChannelState, ledger::verification_mode::StandardMode,
        ops::channel::ChannelId, transactions::states::Unverified,
    },
    proofs::leader_proof::Groth16LeaderProof,
    sdp::{Declaration, DeclarationId, ServiceType},
};
pub use lb_core::{
    events::{Event, Events, TxEventPayload},
    mantle::transactions::genesis_tx::ChainId,
};
use lb_groth16::fr_to_bytes;
use lb_key_management_system_keys::keys::ZkPublicKey;
use lb_log_targets::http_client;
use lb_sdp_service::DeclarationRequest;
pub use lb_sdp_service::SdpSubmission;
use lb_utils::net::MAX_WIRE_MESSAGE_SIZE;
use lb_version::BuildVersionInfo;
use log::warn;
use reqwest::{Client, ClientBuilder, RequestBuilder, StatusCode, Url};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio_util::{
    bytes::BytesMut,
    codec::{Decoder, FramedRead, LinesCodec, LinesCodecError},
    io::StreamReader,
};

const LOG_TARGET: &str = http_client::ROOT;

/// Client-side header representation matching the server's
/// `ApiHeaderSerializer`.
#[derive(Clone, Debug, Deserialize)]
pub struct ApiHeader {
    pub id: HeaderId,
    pub parent_block: HeaderId,
    pub slot: Slot,
    pub schedule_fingerprint: ForkFingerprint,
    pub body_root: ContentId,
    pub proof_of_leadership: Groth16LeaderProof,
}

/// Client-side block representation matching the server's `ApiBlockSerializer`.
/// Note: The server omits the signature field.
#[derive(Clone, Debug, Deserialize)]
pub struct ApiBlock {
    pub header: ApiHeader,
    pub uncle_headers: Vec<ApiHeader>,
    pub transactions: Vec<SignedOps<Unverified, StandardMode>>,
}

/// Processed block event from the block stream.
/// Matches the server's `ApiProcessedBlockEvent`.
#[derive(Clone, Debug, Deserialize)]
pub struct ProcessedBlockEvent {
    pub block: ApiBlock,
    pub tip: HeaderId,
    pub tip_slot: Slot,
    pub lib: HeaderId,
    pub lib_slot: Slot,
}

#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("Internal server error: {0}")]
    Server(String),
    /// A status other than success or an internal server error, or a success
    /// whose body could not be read.
    #[error("Unexpected response: {0}")]
    UnexpectedResponse(String),
    #[error("Failed to execute request: {0}")]
    Client(String),
    #[error(transparent)]
    Request(#[from] reqwest::Error),
    #[error(transparent)]
    Url(#[from] url::ParseError),
}

#[derive(Clone)]
pub struct BasicAuthCredentials {
    username: String,
    password: Option<String>,
}

impl BasicAuthCredentials {
    #[must_use]
    pub const fn new(username: String, password: Option<String>) -> Self {
        Self { username, password }
    }
}

#[derive(Clone)]
pub struct CommonHttpClient {
    client: Arc<Client>,
    basic_auth: Option<BasicAuthCredentials>,
}

impl CommonHttpClient {
    fn is_channel_not_found(body: &str) -> bool {
        body.to_ascii_lowercase().contains("channel not found")
    }

    #[must_use]
    pub fn new(basic_auth: Option<BasicAuthCredentials>) -> Self {
        let initial_stream_window_size: u32 =
            u32::try_from(6 * default_max_body_size() / 10).unwrap_or(4 * 1025);
        let client = ClientBuilder::new()
            .http2_initial_stream_window_size(initial_stream_window_size)
            .build()
            .expect("Client from default settings should be able to build");
        Self {
            client: Arc::new(client),
            basic_auth,
        }
    }

    pub async fn post<Req, Res>(&self, request_url: Url, request_body: &Req) -> Result<Res, Error>
    where
        Req: Serialize + ?Sized + Send + Sync,
        Res: DeserializeOwned + Send + Sync,
    {
        let request = self.client.post(request_url).json(request_body);
        self.execute_request::<Res>(request).await
    }

    pub async fn get<Req, Res>(
        &self,
        request_url: Url,
        request_body: Option<&Req>,
    ) -> Result<Res, Error>
    where
        Req: Serialize + ?Sized + Send + Sync,
        Res: DeserializeOwned + Send + Sync,
    {
        let mut request = self.client.get(request_url);
        if let Some(request_body) = request_body {
            request = request.json(request_body);
        }
        self.execute_request::<Res>(request).await
    }

    pub async fn put<Req, Res>(
        &self,
        request_url: Url,
        request_body: Option<&Req>,
    ) -> Result<Res, Error>
    where
        Req: Serialize + ?Sized + Send + Sync,
        Res: DeserializeOwned + Send + Sync,
    {
        let mut request = self.client.put(request_url);
        if let Some(request_body) = request_body {
            request = request.json(request_body);
        }
        self.execute_request::<Res>(request).await
    }

    async fn execute_request<Res: DeserializeOwned>(
        &self,
        mut request: RequestBuilder,
    ) -> Result<Res, Error> {
        if let Some(basic_auth) = &self.basic_auth {
            request = request.basic_auth(&basic_auth.username, basic_auth.password.as_deref());
        }

        let response = request.send().await.map_err(Error::Request)?;
        let status = response.status();
        let body = response.text().await.map_err(Error::Request)?;

        match status {
            StatusCode::OK | StatusCode::CREATED => serde_json::from_str(&body)
                .map_err(|e| Error::UnexpectedResponse(format!("failed to parse it: {e}"))),
            StatusCode::INTERNAL_SERVER_ERROR => Err(Error::Server(body)),
            _ => Err(Error::UnexpectedResponse(format!("[{status}]: {body}"))),
        }
    }

    pub async fn get_lib_stream(
        &self,
        base_url: Url,
    ) -> Result<impl Stream<Item = BlockInfo> + use<>, Error> {
        let request_url = base_url
            .join(CRYPTARCHIA_LIB_STREAM.trim_start_matches('/'))
            .map_err(Error::Url)?;
        let response = self.send_stream_request(request_url).await?;
        Ok(ndjson_events(response))
    }

    pub async fn get_block_by_id(
        &self,
        base_url: Url,
        id: HeaderId,
    ) -> Result<Option<ApiBlock>, Error> {
        #[expect(
            clippy::literal_string_with_formatting_args,
            reason = "Literal axum route placeholder, not a format argument."
        )]
        let path = BLOCKS_DETAIL
            .trim_start_matches('/')
            .replace("{id}", &id.to_string());
        let request_url = base_url.join(path.as_str()).map_err(Error::Url)?;

        let mut request = self.client.get(request_url);
        if let Some(basic_auth) = &self.basic_auth {
            request = request.basic_auth(&basic_auth.username, basic_auth.password.as_deref());
        }

        let response = request.send().await.map_err(Error::Request)?;
        let status = response.status();
        let body = response.text().await.map_err(Error::Request)?;

        match status {
            StatusCode::OK => serde_json::from_str::<ApiBlock>(&body)
                .map(Some)
                .map_err(|e| Error::Server(format!("Failed to parse response: {e}"))),
            StatusCode::NOT_FOUND => Ok(None),
            StatusCode::INTERNAL_SERVER_ERROR => Err(Error::Server(body)),
            _ => Err(Error::Server(format!(
                "Unexpected response [{status}]: {body}",
            ))),
        }
    }

    /// Get the events emitted by execution of a block by its id.
    pub async fn get_block_events(
        &self,
        base_url: Url,
        id: HeaderId,
    ) -> Result<Option<Events>, Error> {
        #[expect(
            clippy::literal_string_with_formatting_args,
            reason = "Literal axum route placeholder, not a format argument."
        )]
        let path = BLOCK_EVENTS
            .trim_start_matches('/')
            .replace("{id}", &id.to_string());
        let request_url = base_url.join(path.as_str()).map_err(Error::Url)?;

        let mut request = self.client.get(request_url);
        if let Some(basic_auth) = &self.basic_auth {
            request = request.basic_auth(&basic_auth.username, basic_auth.password.as_deref());
        }

        let response = request.send().await.map_err(Error::Request)?;
        let status = response.status();
        let body = response.text().await.map_err(Error::Request)?;

        match status {
            StatusCode::OK => serde_json::from_str::<Events>(&body)
                .map(Some)
                .map_err(|e| Error::Server(format!("Failed to parse response: {e}"))),
            StatusCode::NOT_FOUND => Ok(None),
            StatusCode::INTERNAL_SERVER_ERROR => Err(Error::Server(body)),
            _ => Err(Error::Server(format!(
                "Unexpected response [{status}]: {body}",
            ))),
        }
    }

    /// Get one declaration from finalized (LIB) SDP state.
    pub async fn get_finalized_sdp_declaration(
        &self,
        base_url: Url,
        declaration_id: DeclarationId,
    ) -> Result<Option<Declaration>, Error> {
        let path = MANTLE_SDP_FINALIZED_DECLARATION
            .trim_start_matches('/')
            .replace(":declaration_id", &declaration_id.to_string());
        let request_url = base_url.join(path.as_str()).map_err(Error::Url)?;

        let mut request = self.client.get(request_url);
        if let Some(basic_auth) = &self.basic_auth {
            request = request.basic_auth(&basic_auth.username, basic_auth.password.as_deref());
        }

        let response = request.send().await.map_err(Error::Request)?;
        let status = response.status();
        let body = response.text().await.map_err(Error::Request)?;

        match status {
            StatusCode::OK => serde_json::from_str::<Declaration>(&body)
                .map(Some)
                .map_err(|e| Error::Server(format!("Failed to parse response: {e}"))),
            StatusCode::NOT_FOUND => Ok(None),
            StatusCode::INTERNAL_SERVER_ERROR => Err(Error::Server(body)),
            _ => Err(Error::Server(format!(
                "Unexpected response [{status}]: {body}",
            ))),
        }
    }

    /// Get every declaration for a service from finalized (LIB) SDP state.
    pub async fn get_finalized_sdp_declarations(
        &self,
        base_url: Url,
        service_type: ServiceType,
    ) -> Result<Option<HashMap<DeclarationId, Declaration>>, Error> {
        let service_discriminant = u8::from(service_type);
        let path = MANTLE_SDP_FINALIZED_DECLARATIONS
            .trim_start_matches('/')
            .replace(":service_type", &service_discriminant.to_string());
        let request_url = base_url.join(path.as_str()).map_err(Error::Url)?;

        let mut request = self.client.get(request_url);
        if let Some(basic_auth) = &self.basic_auth {
            request = request.basic_auth(&basic_auth.username, basic_auth.password.as_deref());
        }

        let response = request.send().await.map_err(Error::Request)?;
        let status = response.status();
        let body = response.text().await.map_err(Error::Request)?;

        match status {
            StatusCode::OK => serde_json::from_str::<HashMap<DeclarationId, Declaration>>(&body)
                .map(Some)
                .map_err(|e| Error::Server(format!("Failed to parse response: {e}"))),
            StatusCode::NOT_FOUND => Ok(None),
            StatusCode::INTERNAL_SERVER_ERROR => Err(Error::Server(body)),
            _ => Err(Error::Server(format!(
                "Unexpected response [{status}]: {body}",
            ))),
        }
    }

    pub async fn post_transaction<Tx>(&self, base_url: Url, transaction: Tx) -> Result<(), Error>
    where
        Tx: Serialize + Send + Sync,
    {
        let request_url = base_url
            .join(MEMPOOL_ADD_TX.trim_start_matches('/'))
            .map_err(Error::Url)?;
        self.post(request_url, &transaction).await
    }

    /// Send a transaction through the Blend network, without adding it to the
    /// node's own mempool.
    ///
    /// The node it is submitted to never gossips the transaction itself — that
    /// would say where it came from — so it reaches the network blended, and
    /// comes back to this node's mempool like any other transaction once
    /// whichever node exits it gossips it on.
    ///
    /// Returns the transaction's id.
    pub async fn blend_transaction<Tx, Id>(
        &self,
        base_url: Url,
        transaction: Tx,
    ) -> Result<Id, Error>
    where
        Tx: Serialize + Send + Sync,
        Id: for<'de> Deserialize<'de> + Send + Sync,
    {
        let request_url = base_url
            .join(BLEND_DISPERSE_TRANSACTION.trim_start_matches('/'))
            .map_err(Error::Url)?;
        self.post(request_url, &transaction).await
    }

    /// The ids of the transactions the node is still waiting on a `PoW`
    /// solution for before it can blend them.
    pub async fn blend_pending_transactions<Id>(&self, base_url: Url) -> Result<Vec<Id>, Error>
    where
        Id: for<'de> Deserialize<'de> + Send + Sync,
    {
        let request_url = base_url
            .join(BLEND_PENDING_TRANSACTIONS.trim_start_matches('/'))
            .map_err(Error::Url)?;
        self.get::<(), _>(request_url, None).await
    }

    /// Post a service declaration to the SDP endpoint.
    ///
    /// Returns the declaration id and the id of the transaction posted to the
    /// mempool.
    pub async fn post_declaration(
        &self,
        base_url: Url,
        declaration: &DeclarationRequest,
    ) -> Result<SdpSubmission, Error> {
        let request_url = base_url
            .join(SDP_POST_DECLARATION.trim_start_matches('/'))
            .map_err(Error::Url)?;
        self.post(request_url, declaration).await
    }

    /// Get the version and build provenance of the node.
    pub async fn get_node_version(&self, base_url: Url) -> Result<BuildVersionInfo, Error> {
        let request_url = base_url
            .join(NODE_VERSION.trim_start_matches('/'))
            .map_err(Error::Url)?;
        self.get::<(), BuildVersionInfo>(request_url, None).await
    }

    /// Get the chain ID the node runs on. Fixed by the node's deployment
    /// settings, so the value never changes for a given node.
    pub async fn chain_id(&self, base_url: Url) -> Result<ChainId, Error> {
        let request_url = base_url
            .join(CHAIN_ID.trim_start_matches('/'))
            .map_err(Error::Url)?;
        self.get::<(), ChainIdResponseBody>(request_url, None)
            .await
            .map(|body| body.chain_id)
    }

    pub async fn chain_fork(&self, base_url: Url) -> Result<ForkDigest, Error> {
        let request_url = base_url
            .join(CHAIN_FORK.trim_start_matches('/'))
            .map_err(Error::Url)?;
        self.get::<(), ChainForkResponseBody>(request_url, None)
            .await
            .map(|body| body.fork_digest)
    }

    /// Get consensus info (tip, height, etc.)
    pub async fn consensus_info(&self, base_url: Url) -> Result<ChainServiceInfo, Error> {
        let request_url = base_url
            .join(CRYPTARCHIA_INFO.trim_start_matches('/'))
            .map_err(Error::Url)?;
        self.get::<(), ChainServiceInfo>(request_url, None).await
    }

    /// Get the gas prices from the ledger state at `tip`, or at the current
    /// tip when `tip` is `None`.
    pub async fn gas_prices(
        &self,
        base_url: Url,
        tip: Option<HeaderId>,
    ) -> Result<GasPricesResponseBody, Error> {
        let mut request_url = base_url
            .join(MANTLE_GAS_PRICES.trim_start_matches('/'))
            .map_err(Error::Url)?;

        if let Some(t) = tip {
            request_url
                .query_pairs_mut()
                .append_pair("tip", &t.to_string());
        }

        self.get::<(), GasPricesResponseBody>(request_url, None)
            .await
    }

    /// Get what a transaction must fit in the era of the node's current slot.
    /// What a transaction must fit in the era of `slot`, or of the node's
    /// current slot.
    pub async fn limits(
        &self,
        base_url: Url,
        slot: Option<Slot>,
    ) -> Result<LimitsResponseBody, Error> {
        let mut request_url = base_url
            .join(MANTLE_LIMITS.trim_start_matches('/'))
            .map_err(Error::Url)?;
        if let Some(slot) = slot {
            request_url
                .query_pairs_mut()
                .append_pair("slot", &u64::from(slot).to_string());
        }
        self.get::<(), LimitsResponseBody>(request_url, None).await
    }

    /// Get time service info derived from deployment settings.
    pub async fn time_info(&self, base_url: Url) -> Result<TimeInfo, Error> {
        let request_url = base_url
            .join(TIME_INFO.trim_start_matches('/'))
            .map_err(Error::Url)?;
        self.get::<(), TimeInfo>(request_url, None).await
    }

    /// Prepare a signed deposit without submitting it.
    ///
    /// Durably save the whole reply before publishing its `transaction` with
    /// [`Self::post_transaction`]. Retry submission with that saved
    /// transaction.
    pub async fn prepare_channel_deposit(
        &self,
        base_url: Url,
        body: ChannelDepositRequestBody,
    ) -> Result<ChannelPrepareDepositResponseBody, Error> {
        let request_url = base_url
            .join(CHANNEL_PREPARE_DEPOSIT.trim_start_matches('/'))
            .map_err(Error::Url)?;

        self.post(request_url, &body).await
    }

    /// Prepare a signed ZK channel deposit without submitting it.
    ///
    /// Durably save the whole reply before publishing its `transaction` with
    /// [`Self::post_transaction`]. Retry submission with that saved
    /// transaction.
    pub async fn prepare_zk_channel_deposit(
        &self,
        base_url: Url,
        body: ZkChannelDepositRequestBody,
    ) -> Result<ZkChannelPrepareDepositResponseBody, Error> {
        let request_url = base_url
            .join(ZK_CHANNEL_PREPARE_DEPOSIT.trim_start_matches('/'))
            .map_err(Error::Url)?;

        self.post(request_url, &body).await
    }

    /// Get channel state for a specific channel id.
    pub async fn channel_state(
        &self,
        base_url: Url,
        channel_id: ChannelId,
    ) -> Result<Option<ChannelState>, Error> {
        let path = CHANNEL
            .trim_start_matches('/')
            .replace("{id}", &hex::encode(channel_id.as_ref()));
        let request_url = base_url.join(path.as_str()).map_err(Error::Url)?;

        let mut request = self.client.get(request_url);
        if let Some(basic_auth) = &self.basic_auth {
            request = request.basic_auth(&basic_auth.username, basic_auth.password.as_deref());
        }

        let response = request.send().await.map_err(Error::Request)?;
        let status = response.status();
        let body = response.text().await.map_err(Error::Request)?;

        match status {
            StatusCode::OK => serde_json::from_str::<ChannelState>(&body)
                .map(Some)
                .map_err(|e| Error::Server(format!("Failed to parse response: {e}"))),
            StatusCode::NOT_FOUND => Ok(None),
            StatusCode::INTERNAL_SERVER_ERROR if Self::is_channel_not_found(&body) => Ok(None),
            StatusCode::INTERNAL_SERVER_ERROR => Err(Error::Server(body)),
            _ if Self::is_channel_not_found(&body) => Ok(None),
            _ => Err(Error::Server(format!(
                "Unexpected response [{status}]: {body}",
            ))),
        }
    }

    /// Get immutable blocks in a slot range.
    pub async fn get_immutable_blocks(
        &self,
        base_url: Url,
        slot_from: u64,
        slot_to: u64,
    ) -> Result<Vec<ApiBlock>, Error> {
        let mut request_url = base_url
            .join(BLOCKS.trim_start_matches('/'))
            .map_err(Error::Url)?;
        request_url
            .query_pairs_mut()
            .append_pair("slot_from", &slot_from.to_string())
            .append_pair("slot_to", &slot_to.to_string());
        self.get::<(), Vec<ApiBlock>>(request_url, None).await
    }

    /// Subscribe to the processed blocks stream.
    /// Each event contains the block, current tip, and current LIB.
    pub async fn get_blocks_stream(
        &self,
        base_url: Url,
    ) -> Result<impl Stream<Item = ProcessedBlockEvent> + use<>, Error> {
        let request_url = base_url
            .join(BLOCKS_STREAM.trim_start_matches('/'))
            .map_err(Error::Url)?;
        let response = self.send_stream_request(request_url).await?;
        Ok(ndjson_events(response))
    }

    /// Build the request URL for the `get_blocks_range_stream` method with the
    /// given parameters.
    pub fn build_blocks_range_stream_request_url(
        base_url: &Url,
        params: &BlocksStreamQuery,
    ) -> Result<Url, Error> {
        let mut request_url = base_url
            .join(BLOCKS_RANGE_STREAM.trim_start_matches('/'))
            .map_err(Error::Url)?;
        params.append_to_url(&mut request_url);
        Ok(request_url)
    }

    /// Opens a streaming response at `request_url`; a non-OK status is an
    /// error carrying the response body.
    async fn send_stream_request(&self, request_url: Url) -> Result<reqwest::Response, Error> {
        let mut request = self.client.get(request_url);
        if let Some(basic_auth) = &self.basic_auth {
            request = request.basic_auth(&basic_auth.username, basic_auth.password.as_deref());
        }

        let response = request.send().await.map_err(Error::Request)?;
        let status = response.status();
        let response_url = response.url().clone();

        if status != StatusCode::OK {
            let body = response.text().await.map_err(Error::Request)?;
            return match status {
                StatusCode::INTERNAL_SERVER_ERROR => {
                    Err(Error::Server(format!("{body} [{response_url}]")))
                }
                _ => Err(Error::Server(format!(
                    "Unexpected response [{status}] at [{response_url}]: {body}"
                ))),
            };
        }

        Ok(response)
    }

    // Helper function to validate inputs for block streaming methods.
    fn verify_inputs(
        blocks_limit: Option<std::num::NonZero<usize>>,
        slot_from: Option<u64>,
        slot_to: Option<u64>,
        server_batch_size: Option<std::num::NonZero<usize>>,
    ) -> Result<(), Error> {
        if let Some(blocks) = blocks_limit
            && blocks > MAX_BLOCKS_STREAM_BLOCKS
        {
            return Err(Error::Client(format!(
                "'blocks_limit' must be <= {MAX_BLOCKS_STREAM_BLOCKS}, got {blocks}"
            )));
        }
        if let Some(size) = server_batch_size
            && size > MAX_BLOCKS_STREAM_CHUNK_SIZE
        {
            return Err(Error::Client(format!(
                "'server_batch_size' must be <= {MAX_BLOCKS_STREAM_CHUNK_SIZE}, got {size}"
            )));
        }
        if let (Some(slot_from), Some(slot_to)) = (slot_from, slot_to)
            && slot_from > slot_to
        {
            return Err(Error::Client(format!(
                "'slot_from' must be <= 'slot_to', got slot_from={slot_from}, slot_to={slot_to}"
            )));
        }

        Ok(())
    }

    /// Stream processed blocks in a slot-bounded window.
    ///
    /// Legacy lossy decoding; prefer `get_blocks_range_stream_checked` for
    /// completeness-sensitive consumers.
    ///
    /// `server_batch_size` lets callers request smaller chunks; the server
    /// still enforces its own upper bound.
    pub async fn get_blocks_range_stream(
        &self,
        base_url: Url,
        params: BlocksStreamQuery,
    ) -> Result<impl Stream<Item = ProcessedBlockEvent> + use<>, Error> {
        let request_url = Self::build_blocks_range_stream_request_url(&base_url, &params)?;
        Self::verify_inputs(
            params.blocks_limit,
            params.slot_from,
            params.slot_to,
            params.server_batch_size,
        )?;
        let response = self.send_stream_request(request_url).await?;
        Ok(ndjson_events(response))
    }

    /// Checked bounded range. Unlike the legacy range adapter, decoding or
    /// body failures are terminal errors. A consumer must not commit range
    /// completeness until the stream ends without error.
    pub async fn get_blocks_range_stream_checked(
        &self,
        base_url: Url,
        params: BlocksStreamQuery,
    ) -> Result<impl Stream<Item = Result<ProcessedBlockEvent, Error>> + use<>, Error> {
        let request_url = Self::build_blocks_range_stream_request_url(&base_url, &params)?;
        Self::verify_inputs(
            params.blocks_limit,
            params.slot_from,
            params.slot_to,
            params.server_batch_size,
        )?;
        let response = self.send_stream_request(request_url).await?;
        Ok(ndjson_checked_lines(
            response.bytes_stream().map_err(std::io::Error::other),
            MAX_NDJSON_LINE_BYTES,
        ))
    }

    /// Get the balance for a specific `ZkPublicKey`.
    pub async fn get_wallet_balance(
        &self,
        base_url: Url,
        zk_pk: ZkPublicKey,
        tip: Option<HeaderId>,
    ) -> Result<WalletBalanceResponseBody, Error> {
        let key_id = hex::encode(fr_to_bytes(zk_pk.as_fr()));
        let mut request_url = base_url
            .join(&BALANCE.replace("{public_key}", &key_id))
            .map_err(Error::Url)?;

        if let Some(t) = tip {
            request_url
                .query_pairs_mut()
                .append_pair("tip", &t.to_string());
        }

        self.get::<(), WalletBalanceResponseBody>(request_url, None)
            .await
    }

    /// Get the wallet notes that are aged enough to take part in the
    /// leadership lottery at `tip`, or at the current tip when `tip` is
    /// `None`. An empty `notes` means the node cannot win a slot.
    pub async fn get_leader_aged_notes(
        &self,
        base_url: Url,
        tip: Option<HeaderId>,
    ) -> Result<LeaderAgedNotesResponseBody, Error> {
        let mut request_url = base_url
            .join(LEADER_AGED_NOTES.trim_start_matches('/'))
            .map_err(Error::Url)?;

        if let Some(t) = tip {
            request_url
                .query_pairs_mut()
                .append_pair("tip", &t.to_string());
        }

        self.get::<(), LeaderAgedNotesResponseBody>(request_url, None)
            .await
    }

    /// Prepare a signed transfer without submitting it.
    ///
    /// Durably save the whole reply before publishing its `transaction` with
    /// [`Self::post_transaction`]. Retry submission with that saved
    /// transaction.
    pub async fn prepare_transfer_funds(
        &self,
        base_url: Url,
        body: WalletTransferFundsRequestBody,
    ) -> Result<WalletPrepareTransferResponseBody, Error> {
        let request_url = base_url
            .join(TRANSACTIONS_PREPARE_TRANSFER_FUNDS.trim_start_matches('/'))
            .map_err(Error::Url)?;

        self.post(request_url, &body).await
    }

    /// Post a request to fund a transaction from the node's wallet.
    ///
    /// The node adds fee inputs and change from its own wallet, reserving the
    /// request's percentage-based priority-fee reserve, then signs only the
    /// appended fee transfer and returns the funded (still unsigned)
    /// transaction together with the transfer proof.
    pub async fn fund_tx(
        &self,
        base_url: Url,
        body: WalletFundRequestBody,
    ) -> Result<WalletFundResponseBody, Error> {
        let request_url = base_url
            .join(FUND.trim_start_matches('/'))
            .map_err(Error::Url)?;

        self.post(request_url, &body).await
    }

    /// Withdraw channel notes the node's wallet holds to the ledger.
    pub async fn channel_withdraw(
        &self,
        base_url: Url,
        body: ChannelWithdrawRequestBody,
    ) -> Result<ChannelWithdrawResponseBody, Error> {
        let request_url = base_url
            .join(CHANNEL_WITHDRAW.trim_start_matches('/'))
            .map_err(Error::Url)?;

        self.post(request_url, &body).await
    }

    /// Request a step built and proven from the notes the node's wallet holds
    /// in a channel.
    pub async fn channel_step(
        &self,
        base_url: Url,
        body: ChannelStepRequestBody,
    ) -> Result<ChannelStepResponseBody, Error> {
        let request_url = base_url
            .join(CHANNEL_STEP.trim_start_matches('/'))
            .map_err(Error::Url)?;

        self.post(request_url, &body).await
    }

    /// Post a note paid to the node's wallet, so that the wallet can spend it.
    pub async fn import_note(
        &self,
        base_url: Url,
        body: WalletImportNoteRequestBody,
    ) -> Result<(), Error> {
        let request_url = base_url
            .join(IMPORT_NOTE.trim_start_matches('/'))
            .map_err(Error::Url)?;

        self.post(request_url, &body).await
    }

    /// Post a request via an SDP declaration to join the blend network and
    /// returns its declaration ID and the id of the transaction posted to the
    /// mempool if successful.
    pub async fn join_blend_network(
        &self,
        base_url: &Url,
        body: JoinBlendRequestBody,
    ) -> Result<SdpSubmission, Error> {
        let request_url = base_url
            .join(BLEND_JOIN_NETWORK.trim_start_matches('/'))
            .map_err(Error::Url)?;

        self.post(request_url, &body).await
    }
}

/// NDJSON event upper bound; margin above the largest serialized event. The
/// client knows no era, so it allows a block as large as the largest network
/// message.
const MAX_NDJSON_LINE_BYTES: usize = MAX_WIRE_MESSAGE_SIZE * 3 / 2;
const LOG_LINE_PREVIEW_CHARS: usize = 256;

/// The events of an NDJSON response body, one per line.
fn ndjson_events<T: DeserializeOwned>(response: reqwest::Response) -> impl Stream<Item = T> {
    ndjson_lines(response.bytes_stream().map_err(std::io::Error::other))
}

/// The events of an NDJSON byte stream, one per line, however the bytes are
/// chunked. A line that fails to decode is logged and skipped.
fn ndjson_lines<T, B, S>(byte_stream: S) -> impl Stream<Item = T>
where
    T: DeserializeOwned,
    B: tokio_util::bytes::Buf,
    S: Stream<Item = Result<B, std::io::Error>>,
{
    let reader = StreamReader::new(byte_stream);
    let codec = LinesCodec::new_with_max_length(MAX_NDJSON_LINE_BYTES);
    let lines = FramedRead::new(reader, codec);

    lines.filter_map(async |line_result| match line_result {
        Ok(line) => {
            if line.is_empty() {
                return None;
            }

            match serde_json::from_str::<T>(&line) {
                Ok(event) => Some(event),
                Err(err) => {
                    let preview: String = line.chars().take(LOG_LINE_PREVIEW_CHARS).collect();
                    warn!(
                        target: LOG_TARGET,
                        "NDJSON stream JSON decode failed: {err}; line_preview={preview:?}"
                    );
                    None
                }
            }
        }
        Err(err) => {
            warn!(target: LOG_TARGET, "NDJSON stream line decode failed: {err}");
            None
        }
    })
}

/// The server terminates every record with a newline. `LinesCodec` otherwise
/// accepts an unterminated last record at EOF, even if a response was cut off.
struct CheckedLinesCodec(LinesCodec);

impl Decoder for CheckedLinesCodec {
    type Item = String;
    type Error = LinesCodecError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        self.0.decode(src)
    }

    fn decode_eof(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        match self.decode(src)? {
            Some(line) => Ok(Some(line)),
            None if src.is_empty() => Ok(None),
            None => Err(std::io::Error::other("unterminated NDJSON range record").into()),
        }
    }
}

fn ndjson_checked_lines<T, B, S>(
    byte_stream: S,
    max_line_bytes: usize,
) -> impl Stream<Item = Result<T, Error>>
where
    T: DeserializeOwned,
    B: tokio_util::bytes::Buf,
    S: Stream<Item = Result<B, std::io::Error>>,
{
    let reader = StreamReader::new(byte_stream);
    let lines = FramedRead::new(
        reader,
        CheckedLinesCodec(LinesCodec::new_with_max_length(max_line_bytes)),
    );
    let lines = lines.map(|line| {
        let line =
            line.map_err(|err| Error::UnexpectedResponse(format!("NDJSON range framing: {err}")))?;
        serde_json::from_str(&line)
            .map_err(|err| Error::UnexpectedResponse(format!("NDJSON range JSON: {err}")))
    });
    futures::stream::unfold(Some(Box::pin(lines)), async |state| {
        let mut lines = state?;
        let item = lines.next().await?;
        let state = item.is_ok().then_some(lines);
        Some((item, state))
    })
}

#[cfg(test)]
mod tests {
    use futures::{StreamExt as _, stream};
    use serde::Deserialize;

    use super::{Error, ndjson_checked_lines, ndjson_lines};

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct Event {
        n: u32,
    }

    /// The events decoded from a body delivered in `chunks`.
    async fn events(chunks: &'static [&'static [u8]]) -> Vec<u32> {
        ndjson_lines::<Event, _, _>(stream::iter(
            chunks.iter().map(|chunk| Ok::<_, std::io::Error>(*chunk)),
        ))
        .map(|event| event.n)
        .collect()
        .await
    }

    async fn checked_events(
        chunks: Vec<Result<&'static [u8], std::io::Error>>,
        limit: usize,
    ) -> Vec<Result<Event, Error>> {
        ndjson_checked_lines(stream::iter(chunks), limit)
            .collect()
            .await
    }

    #[tokio::test]
    async fn checked_range_accepts_chunk_splits_and_clean_eof() {
        let events = checked_events(vec![Ok(b"{\"n\""), Ok(b":1}\n{\"n\":2}\n")], 64).await;
        assert_eq!(
            events.into_iter().map(|e| e.unwrap().n).collect::<Vec<_>>(),
            [1, 2]
        );
    }

    #[tokio::test]
    async fn legacy_adapter_silently_completes_prefix_after_transport_error() {
        let chunks = stream::iter([
            Ok(b"{\"n\":1}\n".as_slice()),
            Err(std::io::Error::other("missing next block")),
        ]);
        let events = ndjson_lines::<Event, _, _>(chunks)
            .collect::<Vec<_>>()
            .await;
        assert_eq!(events, [Event { n: 1 }]);
    }

    #[tokio::test]
    async fn checked_range_reports_terminal_transport_error() {
        let events = checked_events(
            vec![
                Ok(b"{\"n\":1}\n"),
                Err(std::io::Error::other("missing block")),
                Ok(b"{\"n\":2}\n"),
            ],
            64,
        )
        .await;
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].as_ref().unwrap().n, 1);
        assert!(events[1].is_err());
    }

    #[tokio::test]
    async fn checked_range_stops_without_polling_source_after_error() {
        use futures::FutureExt as _;
        let chunks = stream::iter([Ok(b"bad json\n".as_slice())]).chain(stream::pending());
        let stream = ndjson_checked_lines::<Event, _, _>(chunks, 64);
        futures::pin_mut!(stream);
        assert!(stream.next().await.unwrap().is_err());
        assert!(stream.next().now_or_never().unwrap().is_none());
    }

    #[tokio::test]
    async fn checked_range_rejects_bad_json_overlong_and_unterminated_records() {
        for (chunk, limit) in [
            (b"bad json\n{\"n\":2}\n".as_slice(), 64),
            (b"{\"n\":2222222222}\n".as_slice(), 12),
            (b"{\"n\":2}".as_slice(), 64),
        ] {
            let events = checked_events(vec![Ok(b"{\"n\":1}\n"), Ok(chunk)], limit).await;
            assert_eq!(events.len(), 2);
            assert_eq!(events[0].as_ref().unwrap().n, 1);
            assert!(events[1].is_err());
        }
    }

    #[tokio::test]
    async fn an_event_split_across_chunks_is_decoded() {
        assert_eq!(events(&[b"{\"n\"", b":1}\n"]).await, [1]);
    }

    #[tokio::test]
    async fn events_sharing_a_chunk_are_each_decoded() {
        assert_eq!(
            events(&[b"{\"n\":1}\n{\"n\":2}\n{\"n\"", b":3}\n"]).await,
            [1, 2, 3]
        );
    }

    #[tokio::test]
    async fn an_undecodable_line_is_skipped() {
        assert_eq!(
            events(&[b"{\"n\":1}\nnot json\n\n{\"n\":2}\n"]).await,
            [1, 2]
        );
    }
}
