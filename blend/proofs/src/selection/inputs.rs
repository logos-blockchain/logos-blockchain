use core::num::NonZeroUsize;

use crate::ZkHash;

/// Set of inputs required to verify a Proof of Selection.
#[derive(Debug, Clone, Copy)]
pub struct VerifyInputs {
    pub expected_node_index: usize,
    pub total_membership_size: NonZeroUsize,
    pub key_nullifier: ZkHash,
}
