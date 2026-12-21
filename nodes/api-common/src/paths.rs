pub const MANTLE_METRICS: &str = "/mantle/metrics";
pub const MANTLE_STATUS: &str = "/mantle/status";
pub const MANTLE_SDP_DECLARATIONS: &str = "/mantle/sdp/declarations";
pub const MANTLE_SDP_SNAPSHOT: &str = "/mantle/sdp/snapshot";
pub const MANTLE_SDP_FINALIZED_DECLARATION: &str =
    "/mantle/sdp/finalized/declaration/{declaration_id}";
pub const MANTLE_SDP_FINALIZED_DECLARATIONS: &str =
    "/mantle/sdp/finalized/declarations/{service_type}";
pub const MANTLE_GAS_PRICES: &str = "/mantle/gas-prices";
pub const MANTLE_LIMITS: &str = "/mantle/limits";
pub const CHAIN_ID: &str = "/chain/id";
pub const CHAIN_FORK: &str = "/chain/fork";
pub const CRYPTARCHIA_INFO: &str = "/cryptarchia/info";
pub const CRYPTARCHIA_HEADERS: &str = "/cryptarchia/headers";
pub const CRYPTARCHIA_LIB_STREAM: &str = "/cryptarchia/lib-stream";
pub const TIME_INFO: &str = "/time/info";
pub const NETWORK_INFO: &str = "/network/info";
pub const BLEND_NETWORK_INFO: &str = "/blend/info";
pub const BLEND_JOIN_NETWORK: &str = "/blend/join";
pub const BLEND_REWARDS: &str = "/blend/rewards";
pub const BLEND_STATUS: &str = "/blend/status";
pub const BLEND_DISPERSE_TRANSACTION: &str = "/blend/transactions/disperse";
pub const BLEND_PENDING_TRANSACTIONS: &str = "/blend/transactions/pending";
pub const MEMPOOL_ADD_TX: &str = "/mempool/add/tx";
pub const CHANNEL: &str = "/channel/{id}";
pub const CHANNEL_PREPARE_DEPOSIT: &str = "/channel/prepare-deposit";
pub const CHANNEL_STEP: &str = "/channel/step";
pub const CHANNEL_WITHDRAW: &str = "/channel/withdraw";
pub const ZK_CHANNEL_PREPARE_DEPOSIT: &str = "/zk-channel/prepare-deposit";
pub const SDP_POST_DECLARATION: &str = "/sdp/declaration";
pub const SDP_POST_ACTIVITY: &str = "/sdp/activity";
pub const SDP_POST_WITHDRAWAL: &str = "/sdp/withdrawal";
pub const NODE_VERSION: &str = "/version";
pub const POW_START_MINING: &str = "/pow/mining/start";
pub const POW_STOP_MINING: &str = "/pow/mining/stop";
pub const POW_START_AUTO_CLAIM: &str = "/pow/auto-claim/start";
pub const POW_STOP_AUTO_CLAIM: &str = "/pow/auto-claim/stop";
pub const POW_CLAIM: &str = "/pow/claim";
pub const POW_CLAIMABLE_REWARDS: &str = "/pow/rewards/claimable";
pub const POW_STATUS: &str = "/pow/status";
pub const LEADER_AGED_NOTES: &str = "/leader/aged-notes";

// TODO: change prefix to `/chain` since `Block` is defined outside of
// Cryptarchia
pub const BLOCKS: &str = "/cryptarchia/blocks";
pub const BLOCKS_RANGE_STREAM: &str = "/cryptarchia/blocks_range";
pub const BLOCKS_DETAIL: &str = "/cryptarchia/blocks/{id}";
pub const BLOCK_EVENTS: &str = "/cryptarchia/blocks/{id}/events";
pub const BLOCKS_STREAM: &str = "/cryptarchia/events/blocks/stream";

pub const TRANSACTION: &str = "/cryptarchia/transaction/{id}";

pub mod wallet {
    pub const BALANCE: &str = "/wallet/{public_key}/balance";
    pub const TRANSACTIONS_PREPARE_TRANSFER_FUNDS: &str =
        "/wallet/transactions/prepare-transfer-funds";
    pub const SIGN_TX_ED25519: &str = "/wallet/sign/ed25519";
    pub const FUND: &str = "/wallet/fund";
    pub const IMPORT_NOTE: &str = "/wallet/notes/import";
    pub const ADDRESS: &str = "/wallet/{public_key}/address";
    pub const TRANSACTIONS_TRANSFER_FUNDS_TO_ADDRESS: &str =
        "/wallet/transactions/transfer-funds-to-address";
    pub const IMPORT_DELIVERY_MESSAGES: &str = "/wallet/delivery-messages/import";
    pub const REDELIVER_NOTE: &str = "/wallet/notes/redeliver";
    pub const NAME_STAKING_KEY: &str = "/wallet/staking-keys/name";
    pub const RESCAN: &str = "/wallet/rescan";
}

pub mod admin {
    pub const TRACING_FILTER: &str = "/admin/tracing/filter";
}

pub const DIAL_PEER: &str = "/network/dial_peer";
pub const MEMPOOL_VIEW: &str = "/mempool/view";
