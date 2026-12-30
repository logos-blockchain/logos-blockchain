use std::{collections::HashMap, net::SocketAddr, pin::Pin, time::Duration};

use common_http_client::{
    ApiBlock, BasicAuthCredentials, CommonHttpClient, Error, Events, ProcessedBlockEvent,
};
use futures::Stream;
use lb_api_common::{
    TimeInfo,
    bodies::{
        blend::JoinBlendRequestBody,
        channel::{
            ChannelStepRequestBody, ChannelStepResponseBody, ChannelWithdrawRequestBody,
            ChannelWithdrawResponseBody,
        },
        mantle::{GasPricesResponseBody, LimitsResponseBody},
        wallet::{
            aged_notes::LeaderAgedNotesResponseBody,
            balance::WalletBalanceResponseBody,
            fund::{WalletFundRequestBody, WalletFundResponseBody},
            transfer_funds::{WalletPrepareTransferResponseBody, WalletTransferFundsRequestBody},
        },
        zk_channel::{ZkChannelDepositRequestBody, ZkChannelPrepareDepositResponseBody},
    },
    paths::{
        BLEND_NETWORK_INFO, BLEND_STATUS, DIAL_PEER, MANTLE_METRICS, MANTLE_SDP_DECLARATIONS,
        MEMPOOL_VIEW, NETWORK_INFO, POW_CLAIM, POW_CLAIMABLE_REWARDS, POW_START_MINING, POW_STATUS,
        POW_STOP_MINING, SDP_POST_WITHDRAWAL,
    },
    queries::BlocksStreamQuery,
};
use lb_blend_service::message::NetworkInfo as BlendNetworkInfo;
use lb_chain_service::{ChainServiceInfo, Slot};
use lb_core::{
    era::ForkDigest,
    header::HeaderId,
    mantle::{
        SignedOps, Value,
        channel::ChannelState,
        ledger::verification_mode::StandardMode,
        ops::channel::ChannelId,
        transactions::{genesis_tx::ChainId, hash::TxHash, states::VerificationState},
    },
    sdp::{Declaration, DeclarationId, Locator},
};
use lb_key_management_system_service::keys::ZkPublicKey;
use lb_libp2p::{Multiaddr, PeerId};
use lb_network_service::backends::libp2p::Libp2pInfo;
use lb_sdp_service::{DeclarationRequest, SdpSubmission};
use lb_tx_service::MempoolMetrics;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

/// How long a `PoW` claim request may take. The node proves one `ZkTransfer`
/// per four claims, so a batch the size of a Blend payload holds a couple of
/// dozen proofs. A request that gives up early is no cheaper: the node still
/// builds and publishes that claim, and a retry queues another one behind it.
const POW_CLAIM_TIMEOUT: Duration = Duration::from_mins(2);

/// How long a request may take when the node proves a transaction before it
/// answers. On a small CI runner busy with the nodes of the test, this outlasts
/// the timeout of the other requests.
pub const PROVING_REQUEST_TIMEOUT: Duration = Duration::from_mins(2);

/// Like [`PROVING_REQUEST_TIMEOUT`], for a request that usually takes a single
/// proof.
const SINGLE_PROOF_REQUEST_TIMEOUT: Duration = Duration::from_mins(1);

#[derive(Clone)]
pub struct NodeHttpClient {
    base_url: Url,
    http_client: CommonHttpClient,
    /// Default timeout for all requests
    timeout: Duration,
}

impl NodeHttpClient {
    #[must_use]
    pub fn new(base_addr: SocketAddr) -> Self {
        let base_url = Url::parse(&format!("http://{base_addr}"))
            .expect("SocketAddr should always render as a valid URL host:port");

        Self::from_url(base_url)
    }

    #[must_use]
    pub fn from_url(base_url: Url) -> Self {
        Self::from_url_with_basic_auth(base_url, None)
    }

    #[must_use]
    pub fn from_url_with_basic_auth(
        base_url: Url,
        basic_auth: Option<BasicAuthCredentials>,
    ) -> Self {
        Self {
            base_url,
            http_client: CommonHttpClient::new(basic_auth),
            timeout: Duration::from_secs(15),
        }
    }

    /// The chain ID the node was deployed on.
    pub async fn chain_id(&self) -> Result<ChainId, Error> {
        self.with_timeout(
            "Chain ID request",
            self.http_client.chain_id(self.base_url.clone()),
        )
        .await
    }

    /// The fork digest of the era the node's clock is in, which a
    /// transaction signed now carries.
    pub async fn chain_fork(&self) -> Result<ForkDigest, Error> {
        self.with_timeout(
            "Chain fork request",
            self.http_client.chain_fork(self.base_url.clone()),
        )
        .await
    }

    /// The wallet notes aged enough to take part in the leadership lottery.
    /// Empty when this node cannot currently win a slot.
    pub async fn leader_aged_notes(
        &self,
        tip: Option<HeaderId>,
    ) -> Result<LeaderAgedNotesResponseBody, Error> {
        self.with_timeout(
            "Leader aged notes request",
            self.http_client
                .get_leader_aged_notes(self.base_url.clone(), tip),
        )
        .await
    }

    pub async fn consensus_info(&self) -> Result<ChainServiceInfo, Error> {
        self.with_timeout(
            "Consensus info request",
            self.http_client.consensus_info(self.base_url.clone()),
        )
        .await
    }

    pub async fn time_info(&self) -> Result<TimeInfo, Error> {
        self.with_timeout(
            "Time info request",
            self.http_client.time_info(self.base_url.clone()),
        )
        .await
    }

    pub async fn gas_prices(&self, tip: Option<HeaderId>) -> Result<GasPricesResponseBody, Error> {
        self.with_timeout(
            "Gas prices request",
            self.http_client.gas_prices(self.base_url.clone(), tip),
        )
        .await
    }

    pub async fn limits(&self, slot: Option<Slot>) -> Result<LimitsResponseBody, Error> {
        self.with_timeout(
            "Limits request",
            self.http_client.limits(self.base_url.clone(), slot),
        )
        .await
    }

    pub async fn network_info(&self) -> Result<Libp2pInfo, Error> {
        self.network_info_at(self.base_url.clone()).await
    }

    pub async fn block(&self, id: &HeaderId) -> Result<Option<ApiBlock>, Error> {
        self.with_timeout(
            "Get block by ID request",
            self.http_client.get_block_by_id(self.base_url.clone(), *id),
        )
        .await
    }

    pub async fn block_events(&self, id: &HeaderId) -> Result<Option<Events>, Error> {
        self.with_timeout(
            "Block events request",
            self.http_client
                .get_block_events(self.base_url.clone(), *id),
        )
        .await
    }

    pub async fn wallet_balance(
        &self,
        zk_pk: ZkPublicKey,
        tip: Option<HeaderId>,
    ) -> Result<WalletBalanceResponseBody, Error> {
        self.with_timeout(
            "Wallet balance request",
            self.http_client
                .get_wallet_balance(self.base_url.clone(), zk_pk, tip),
        )
        .await
    }

    pub async fn blend_info(&self) -> Result<Option<BlendNetworkInfo<PeerId>>, Error> {
        let request_url = Self::join_path(&self.base_url, BLEND_NETWORK_INFO)?;

        self.with_timeout(
            "Blend info request",
            self.http_client
                .get::<(), Option<BlendNetworkInfo<PeerId>>>(request_url, None),
        )
        .await
    }

    pub async fn mantle_metrics(&self) -> Result<MempoolMetrics, Error> {
        let request_url = Self::join_path(&self.base_url, MANTLE_METRICS)?;

        self.with_timeout(
            "Mantle metrics request",
            self.http_client
                .get::<(), MempoolMetrics>(request_url, None),
        )
        .await
    }

    /// Opens a processed-block stream from the node HTTP API.
    pub async fn blocks_stream(
        &self,
    ) -> Result<Pin<Box<dyn Stream<Item = ProcessedBlockEvent> + Send + '_>>, Error> {
        let stream = self
            .with_timeout(
                "Blocks stream request",
                self.http_client.get_blocks_stream(self.base_url.clone()),
            )
            .await?;

        Ok(Box::pin(stream))
    }

    /// Opens a processed-block stream from the node HTTP API with a limited
    /// range.
    pub async fn blocks_range_stream(
        &self,
        params: BlocksStreamQuery,
    ) -> Result<Pin<Box<dyn Stream<Item = ProcessedBlockEvent> + Send + '_>>, Error> {
        let stream = self
            .with_timeout(
                "Blocks range stream request",
                self.http_client
                    .get_blocks_range_stream(self.base_url.clone(), params),
            )
            .await?;

        Ok(Box::pin(stream))
    }

    /// Opens the bounded range with terminal body and decode errors.
    pub async fn blocks_range_stream_checked(
        &self,
        params: BlocksStreamQuery,
    ) -> Result<Pin<Box<dyn Stream<Item = Result<ProcessedBlockEvent, Error>> + Send + '_>>, Error>
    {
        let stream = self
            .with_timeout(
                "Checked blocks range stream request",
                self.http_client
                    .get_blocks_range_stream_checked(self.base_url.clone(), params),
            )
            .await?;

        Ok(Box::pin(stream))
    }

    pub async fn submit_transaction<State>(
        &self,
        tx: &SignedOps<State, StandardMode>,
    ) -> Result<(), Error>
    where
        State: VerificationState + Send + Sync + Clone + 'static,
    {
        self.with_timeout(
            "Submit transaction request",
            self.http_client
                .post_transaction(self.base_url.clone(), tx.clone()),
        )
        .await
    }

    pub async fn blend_transaction<State>(
        &self,
        tx: SignedOps<State, StandardMode>,
    ) -> Result<TxHash, Error>
    where
        State: VerificationState + Send + Sync + Clone + 'static,
    {
        self.with_timeout(
            "Blend transaction request",
            self.http_client
                .blend_transaction(self.base_url.clone(), tx),
        )
        .await
    }

    pub async fn blend_pending_transactions(&self) -> Result<Vec<TxHash>, Error> {
        self.with_timeout(
            "Blend pending transactions request",
            self.http_client
                .blend_pending_transactions(self.base_url.clone()),
        )
        .await
    }

    /// Prepare and submit a transfer for integration tests.
    ///
    /// This helper keeps the complete prepared reply in memory between the
    /// two HTTP requests, then returns it after submission succeeds.
    pub async fn transfer_funds(
        &self,
        body: WalletTransferFundsRequestBody,
    ) -> Result<WalletPrepareTransferResponseBody, Error> {
        let response = Self::with_timeout_of(
            "Prepare transfer funds request",
            SINGLE_PROOF_REQUEST_TIMEOUT,
            self.http_client
                .prepare_transfer_funds(self.base_url.clone(), body),
        )
        .await?;
        self.submit_transaction(&response.transaction).await?;
        Ok(response)
    }

    pub async fn fund_tx(
        &self,
        body: WalletFundRequestBody,
    ) -> Result<WalletFundResponseBody, Error> {
        Self::with_timeout_of(
            "Fund transaction request",
            SINGLE_PROOF_REQUEST_TIMEOUT,
            self.http_client.fund_tx(self.base_url.clone(), body),
        )
        .await
    }

    pub async fn channel_step(
        &self,
        body: ChannelStepRequestBody,
    ) -> Result<ChannelStepResponseBody, Error> {
        Self::with_timeout_of(
            "Channel step request",
            PROVING_REQUEST_TIMEOUT,
            self.http_client.channel_step(self.base_url.clone(), body),
        )
        .await
    }

    /// The state of the channel `id`, of either kind, `None` when there is
    /// none.
    pub async fn channel_state(&self, id: ChannelId) -> Result<Option<ChannelState>, Error> {
        self.with_timeout(
            "Channel state request",
            self.http_client.channel_state(self.base_url.clone(), id),
        )
        .await
    }

    /// Prepares a signed ZK channel deposit, without submitting it.
    pub async fn prepare_zk_channel_deposit(
        &self,
        body: ZkChannelDepositRequestBody,
    ) -> Result<ZkChannelPrepareDepositResponseBody, Error> {
        Self::with_timeout_of(
            "Prepare ZK channel deposit request",
            PROVING_REQUEST_TIMEOUT,
            self.http_client
                .prepare_zk_channel_deposit(self.base_url.clone(), body),
        )
        .await
    }

    pub async fn channel_withdraw(
        &self,
        body: ChannelWithdrawRequestBody,
    ) -> Result<ChannelWithdrawResponseBody, Error> {
        Self::with_timeout_of(
            "Channel withdraw request",
            PROVING_REQUEST_TIMEOUT,
            self.http_client
                .channel_withdraw(self.base_url.clone(), body),
        )
        .await
    }

    pub async fn get_blend_status(&self) -> Result<serde_json::Value, Error> {
        let request_url = Self::join_path(&self.base_url, BLEND_STATUS)?;

        self.with_timeout(
            "Blend status request",
            self.http_client
                .get::<(), serde_json::Value>(request_url, None),
        )
        .await
    }

    pub async fn get_sdp_declarations(&self) -> Result<HashMap<DeclarationId, Declaration>, Error> {
        self.get_sdp_declarations_at(self.base_url.clone()).await
    }

    /// Posts a declaration the node's wallet funds and proves.
    pub async fn post_declaration(
        &self,
        declaration: &DeclarationRequest,
    ) -> Result<SdpSubmission, Error> {
        Self::with_timeout_of(
            "SDP declaration request",
            PROVING_REQUEST_TIMEOUT,
            self.http_client
                .post_declaration(self.base_url.clone(), declaration),
        )
        .await
    }

    /// Withdraws a declaration; the node's wallet spends its service note.
    pub async fn post_withdrawal(
        &self,
        declaration_id: DeclarationId,
    ) -> Result<SdpSubmission, Error> {
        let request_url = Self::join_path(&self.base_url, SDP_POST_WITHDRAWAL)?;

        Self::with_timeout_of(
            "SDP withdrawal request",
            PROVING_REQUEST_TIMEOUT,
            self.http_client.post(request_url, &declaration_id),
        )
        .await
    }

    pub async fn get_finalized_sdp_declaration(
        &self,
        declaration_id: DeclarationId,
    ) -> Result<Option<Declaration>, Error> {
        self.with_timeout(
            "Finalized SDP declaration request",
            self.http_client
                .get_finalized_sdp_declaration(self.base_url.clone(), declaration_id),
        )
        .await
    }

    pub async fn get_finalized_sdp_declarations(
        &self,
        service_type: lb_core::sdp::ServiceType,
    ) -> Result<Option<HashMap<DeclarationId, Declaration>>, Error> {
        self.with_timeout(
            "Finalized SDP declarations request",
            self.http_client
                .get_finalized_sdp_declarations(self.base_url.clone(), service_type),
        )
        .await
    }

    pub async fn test_mempool_view(&self) -> Result<Vec<TxHash>, Error> {
        let request_url = Self::join_path(&self.base_url, MEMPOOL_VIEW)?;

        self.http_client
            .get::<(), Vec<TxHash>>(request_url, None)
            .await
    }

    pub async fn dial_peer(&self, addr: Multiaddr) -> Result<PeerId, Error> {
        let request_url = Self::join_path(&self.base_url, DIAL_PEER)?;

        self.with_timeout(
            "Dial peer request",
            self.http_client
                .post::<_, PeerId>(request_url, &DialPeerRequestBody { addr }),
        )
        .await
    }

    /// Turns on `PoW` mining on the node. Mining stays off until this is
    /// called and is not persisted across restarts.
    pub async fn start_mining(&self) -> Result<(), Error> {
        let request_url = Self::join_path(&self.base_url, POW_START_MINING)?;

        self.with_timeout(
            "Start PoW mining request",
            self.http_client.put::<(), ()>(request_url, None),
        )
        .await
    }

    /// Turns off `PoW` mining on the node.
    pub async fn stop_mining(&self) -> Result<(), Error> {
        let request_url = Self::join_path(&self.base_url, POW_STOP_MINING)?;

        self.with_timeout(
            "Stop PoW mining request",
            self.http_client.put::<(), ()>(request_url, None),
        )
        .await
    }

    /// Submits the mined-but-unclaimed `PoW` rewards as a single reward-claim
    /// transaction paid to `claim_address`, returning its hash. Returns `None`
    /// when there is nothing to claim yet.
    ///
    /// A `None` address defers to the node's auto-claim configuration, which
    /// fails when the node has no target below its threshold.
    pub async fn claim_pow_rewards(
        &self,
        claim_address: Option<ZkPublicKey>,
    ) -> Result<Option<TxHash>, Error> {
        let request_url = Self::join_path(&self.base_url, POW_CLAIM)?;
        let body = PowClaimRequestBody { claim_address };

        let response: PowClaimResponseBody = Self::with_timeout_of(
            "PoW claim request",
            POW_CLAIM_TIMEOUT,
            self.http_client
                .post::<PowClaimRequestBody, PowClaimResponseBody>(request_url, &body),
        )
        .await?;

        Ok(response.tx_hash)
    }

    /// Returns how many mined `PoW` tickets are currently claimable. Uses the
    /// same service inbound-relay path as start/stop mining, so it also probes
    /// whether that path is being serviced under a mining flood.
    pub async fn pow_claimable_tickets(&self) -> Result<usize, Error> {
        let request_url = Self::join_path(&self.base_url, POW_CLAIMABLE_REWARDS)?;

        let response: PowClaimableRewardsBody = self
            .with_timeout(
                "PoW claimable rewards request",
                self.http_client
                    .get::<(), PowClaimableRewardsBody>(request_url, None),
            )
            .await?;

        Ok(response.claimable_tickets)
    }

    /// Returns the runtime state of the node's `PoW` service.
    pub async fn pow_status(&self) -> Result<PowStatusBody, Error> {
        let request_url = Self::join_path(&self.base_url, POW_STATUS)?;

        self.with_timeout(
            "PoW status request",
            self.http_client.get::<(), PowStatusBody>(request_url, None),
        )
        .await
    }

    #[must_use]
    pub const fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Fetches network info from one explicit base URL.
    async fn network_info_at(&self, base_url: Url) -> Result<Libp2pInfo, Error> {
        let request_url = Self::join_path(&base_url, NETWORK_INFO)?;

        self.with_timeout(
            "Network info request",
            self.http_client.get::<(), Libp2pInfo>(request_url, None),
        )
        .await
    }

    /// Fetches testing-only SDP declarations from one explicit base URL.
    async fn get_sdp_declarations_at(
        &self,
        base_url: Url,
    ) -> Result<HashMap<DeclarationId, Declaration>, Error> {
        let request_url = Self::join_path(&base_url, MANTLE_SDP_DECLARATIONS)?;

        self.with_timeout(
            "SDP declarations request",
            self.http_client
                .get::<(), HashMap<DeclarationId, Declaration>>(request_url, None),
        )
        .await
    }

    fn with_timeout<T, F>(
        &self,
        operation_name: &str,
        operation: F,
    ) -> impl Future<Output = Result<T, Error>>
    where
        F: Future<Output = Result<T, Error>>,
    {
        Self::with_timeout_of(operation_name, self.timeout, operation)
    }

    async fn with_timeout_of<T, F>(
        operation_name: &str,
        operation_timeout: Duration,
        operation: F,
    ) -> Result<T, Error>
    where
        F: Future<Output = Result<T, Error>>,
    {
        timeout(operation_timeout, operation)
            .await
            .unwrap_or_else(|_| {
                Err(Error::Server(format!(
                    "{operation_name} timed out after {operation_timeout:?}"
                )))
            })
    }

    /// Joins one static API path against a base URL.
    fn join_path(base_url: &Url, path: &str) -> Result<Url, Error> {
        base_url
            .join(path.trim_start_matches('/'))
            .map_err(Error::Url)
    }

    pub async fn join_blend_network(
        &self,
        locator: Locator,
        amount: Option<Value>,
    ) -> Result<SdpSubmission, Error> {
        self.http_client
            .join_blend_network(&self.base_url, JoinBlendRequestBody { locator, amount })
            .await
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DialPeerRequestBody {
    addr: Multiaddr,
}

/// Mirrors the node's `PoWClaimRequestBody`: the key the claimed rewards are
/// paid to, or `null` to defer to the node's auto-claim configuration.
#[derive(Clone, Debug, Serialize)]
struct PowClaimRequestBody {
    claim_address: Option<ZkPublicKey>,
}

/// Mirrors the node's `PoWClaimResponseBody`: the hash of the submitted
/// reward-claim transaction, or `null` when there was nothing to claim.
#[derive(Clone, Debug, Deserialize)]
struct PowClaimResponseBody {
    tx_hash: Option<TxHash>,
}

/// Subset of the node's `PoWStatus` we assert on.
#[derive(Clone, Debug, Deserialize)]
pub struct PowStatusBody {
    pub is_mining: bool,
    pub auto_claim: PowAutoClaimStatusBody,
}

/// Subset of the node's `AutoClaimStatus` we assert on.
#[derive(Clone, Debug, Deserialize)]
pub struct PowAutoClaimStatusBody {
    pub is_armed: bool,
}

/// Subset of the node's `ClaimableRewardsInfo` we assert on.
#[derive(Clone, Debug, Deserialize)]
struct PowClaimableRewardsBody {
    claimable_tickets: usize,
}
