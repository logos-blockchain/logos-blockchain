use lb_utils::bounded::BoundedError;

use crate::mantle::{
    channel::Error as ChannelError,
    ops::{
        channel::{ChannelId, ChannelKeyIndex},
        sdp::SdpError,
    },
};

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum VerificationError {
    #[error("Channel {channel_id} could not be found")]
    ChannelNotFound { channel_id: ChannelId },
    #[error("Key {key_index} could not be found in channel {channel_id}")]
    KeyNotFound {
        channel_id: ChannelId,
        key_index: ChannelKeyIndex,
    },
    #[error(
        "Not enough signatures in ChannelMultiSigProof at index {op_index}: got {actual}, required {required}"
    )]
    ChannelMultiSigProofNotEnoughSignatures {
        op_index: usize,
        actual: usize,
        required: ChannelKeyIndex,
    },
    #[error(
        "Invalid signature in ChannelMultiSigProof at index {op_index} for signature index {signature_index}"
    )]
    ChannelMultiSigProofInvalidSignature {
        op_index: usize,
        signature_index: usize,
    },
    #[error("Channel verification error: {0}")]
    ChannelVerificationError(#[from] crate::mantle::channel::Error),
    #[error("Transfer verification error: {0}")]
    TransferVerificationError(#[from] crate::mantle::ops::transfer::TransferError),
    #[error("Inscribe verification error: {0}")]
    InscribeError(#[from] crate::mantle::ops::inscribe::InscribeError),
    #[error("SDP verification error: {0}")]
    SDPVerificationError(#[from] SdpError),
    #[error("ClaimPoWReward verification error: {0}")]
    ClaimPowRewardError(#[from] crate::mantle::ops::pow::ClaimPowRewardError),
    #[error(transparent)]
    BoundsError(#[from] BoundedError),
}

impl VerificationError {
    /// Whether an Operation proof failed, rather than the Operations reading
    /// the state. Block Header Validation: the block ID commits to the
    /// Operations and not to their proofs, so such a failure condemns one copy
    /// of a block and not its ID.
    #[must_use]
    pub const fn is_operation_proof_failure(&self) -> bool {
        matches!(
            self,
            Self::ChannelMultiSigProofNotEnoughSignatures { .. }
                | Self::ChannelMultiSigProofInvalidSignature { .. }
                | Self::ChannelVerificationError(
                    ChannelError::InvalidSignature
                        | ChannelError::InvalidSignatureIndex { .. }
                        | ChannelError::ThresholdUnmet { .. }
                        | ChannelError::StepProofCount { .. }
                        | ChannelError::ZkChannelTransferProofCount { .. }
                        | ChannelError::InvalidStfProof { .. }
                        | ChannelError::StfProof(_)
                )
                | Self::SDPVerificationError(SdpError::InvalidEddsaSignature)
        )
    }

    #[must_use]
    pub const fn is_store_failure(&self) -> bool {
        match self {
            Self::ChannelVerificationError(err) => err.is_store_failure(),
            Self::TransferVerificationError(err) => err.is_store_failure(),
            Self::SDPVerificationError(err) => err.is_store_failure(),
            Self::ClaimPowRewardError(err) => err.is_store_failure(),
            Self::ChannelNotFound { .. }
            | Self::KeyNotFound { .. }
            | Self::ChannelMultiSigProofNotEnoughSignatures { .. }
            | Self::ChannelMultiSigProofInvalidSignature { .. }
            | Self::InscribeError(_)
            | Self::BoundsError(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use lb_cryptarchia_engine::Slot;

    use super::*;
    use crate::mantle::zk_channel::StfProofError;

    /// The proofs of a ZK channel step travel in the proofs of its transaction,
    /// which its hash does not cover: like the other proof failures, they
    /// condemn one copy of a block, not its ID.
    #[test]
    fn zk_channel_step_proof_failures_are_operation_proof_failures() {
        let zk_channel = ChannelId::from([0; 32]);
        for error in [
            ChannelError::InvalidStfProof { zk_channel },
            ChannelError::StfProof(StfProofError::Expansion),
            ChannelError::ZkChannelTransferProofCount {
                transfers: 1,
                proofs: 0,
            },
            ChannelError::StepProofCount {
                steps: 1,
                proofs: 0,
            },
        ] {
            assert!(
                VerificationError::ChannelVerificationError(error.clone())
                    .is_operation_proof_failure(),
                "{error}"
            );
        }
    }

    /// A failure of what the transaction hash covers condemns the block.
    #[test]
    fn operation_failures_are_not_operation_proof_failures() {
        for error in [
            VerificationError::ChannelVerificationError(ChannelError::StfSlotAhead {
                stf_slot: Slot::new(2),
                block_slot: Slot::new(1),
            }),
            VerificationError::ChannelVerificationError(ChannelError::DepositOverflow),
            VerificationError::SDPVerificationError(SdpError::InvalidNonceSequence {
                nonce_sequence: 1,
                declaration_sequence: 1,
            }),
        ] {
            assert!(!error.is_operation_proof_failure(), "{error}");
        }
    }
}
