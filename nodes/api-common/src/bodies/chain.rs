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

/// The node's forks.
///
/// `fork_digest` is the digest of the fork of the era the node's clock is in.
/// `schedule_fingerprint` is the node's schedule fingerprint: the fingerprint
/// of the fork of the next era it schedules, or of the era its clock is in
/// when it schedules no later era.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct ChainForkResponseBody {
    pub fork_digest: ForkDigest,
    pub schedule_fingerprint: ForkFingerprint,
}
