use lb_core::{
    era::{ForkDigest, ForkFingerprint},
    mantle::transactions::genesis_tx::ChainId,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// The chain this node runs on.
///
/// The chain ID is fixed by the node's deployment settings, so this body is
/// constant for the lifetime of the process.
#[derive(Serialize, Deserialize)]
pub struct ChainIdResponseBody {
    pub chain_id: ChainId,
}

/// The node's forks: the digest of the one its clock is in, and the fingerprint
/// of the last one it schedules.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct ChainForkResponseBody {
    pub fork_digest: ForkDigest,
    pub schedule_fingerprint: ForkFingerprint,
}
