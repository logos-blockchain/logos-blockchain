pub mod active;
pub mod declare;
pub mod withdraw;

pub use active::{SDPActiveExecutionContext, SDPActiveValidationContext};
pub use declare::{SDPDeclareExecutionContext, SDPDeclareVerificationContext};
use lb_cryptarchia_engine::Epoch;
use lb_zktransfer::ZkTransferInputsError;
use thiserror::Error;
pub use withdraw::{SDPWithdrawExecutionContext, SDPWithdrawValidationContext};

use crate::{
    mantle::{Value, note_set::NoteSetError},
    sdp::{
        ActivityError, Declaration, DeclarationId, Nonce, ProviderId, ServiceType, StakeThreshold,
    },
};

pub type SDPDeclareOp = crate::sdp::DeclarationMessage;
pub type SDPWithdrawOp = crate::sdp::WithdrawMessage;
pub type SDPActiveOp = crate::sdp::ActiveMessage;

impl From<crate::sdp::InvalidProviderSignature> for SdpError {
    fn from(_: crate::sdp::InvalidProviderSignature) -> Self {
        Self::InvalidEddsaSignature
    }
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum SdpError {
    #[error("Invalid SDP declare EDDSA signature")]
    InvalidEddsaSignature,
    #[error("Duplicate sdp declaration id: {0:?}")]
    DuplicateDeclaration(DeclarationId),
    #[error("Duplicate provider_id within service {service_type:?}: {provider_id:?}")]
    DuplicateProviderId {
        service_type: ServiceType,
        provider_id: Box<ProviderId>,
    },
    #[error(
        "Service {service_type:?} already registers its maximum of {max_declarations} declarations"
    )]
    RegistryFull {
        service_type: ServiceType,
        max_declarations: usize,
    },
    #[error("Sdp declaration id could not be found: {0:?}")]
    DeclarationNotFound(DeclarationId),
    #[error(
        "SDP declaration ID mismatch: operation_declaration_id={operation_declaration_id:?}, supplied_declaration_id={supplied_declaration_id:?}"
    )]
    DeclarationIdMismatch {
        operation_declaration_id: DeclarationId,
        supplied_declaration_id: DeclarationId,
    },
    #[error("Service type could not be found: {0:?}")]
    ServiceNotFound(ServiceType),
    #[error(
        "Sdp declaration has been already scheduled to be withdrawn: {declaration_id:?} at epoch {withdraw_at:?}"
    )]
    DeclarationWithdrawn {
        declaration_id: DeclarationId,
        withdraw_at: Epoch,
    },
    #[error(
        "Invalid SDP nonce lifecycle: nonce_lifecycle_epoch={nonce_lifecycle_epoch:?}, declaration_created_epoch={declaration_created_epoch:?}"
    )]
    InvalidNonceLifecycle {
        nonce_lifecycle_epoch: Epoch,
        declaration_created_epoch: Epoch,
    },
    #[error(
        "Invalid SDP nonce sequence: nonce_sequence={nonce_sequence}, declaration_sequence={declaration_sequence}"
    )]
    InvalidNonceSequence {
        nonce_sequence: u32,
        declaration_sequence: u32,
    },
    #[error("A genesis SDP declaration must have no inputs")]
    GenesisDeclarationWithInputs,
    #[error(transparent)]
    NoteSet(#[from] NoteSetError),
    #[error(transparent)]
    ZkTransferInputs(#[from] ZkTransferInputsError),
    #[error("Declared amount {amount} is below the minimum stake {threshold}")]
    AmountBelowMinStake {
        amount: Value,
        threshold: StakeThreshold,
    },
    #[error("The ZkTransfer of the declaration does not verify")]
    InvalidZkTransfer,
    #[error("The service rejects the reported activity: {0}")]
    RejectedActivity(ActivityError),
}

impl SdpError {
    #[must_use]
    pub const fn is_store_failure(&self) -> bool {
        match self {
            Self::NoteSet(err) => err.is_store_failure(),
            Self::InvalidEddsaSignature
            | Self::DuplicateDeclaration(_)
            | Self::DuplicateProviderId { .. }
            | Self::RegistryFull { .. }
            | Self::DeclarationNotFound(_)
            | Self::DeclarationIdMismatch { .. }
            | Self::ServiceNotFound(_)
            | Self::DeclarationWithdrawn { .. }
            | Self::InvalidNonceLifecycle { .. }
            | Self::InvalidNonceSequence { .. }
            | Self::GenesisDeclarationWithInputs
            | Self::ZkTransferInputs(_)
            | Self::AmountBelowMinStake { .. }
            | Self::InvalidZkTransfer
            | Self::RejectedActivity(_) => false,
        }
    }
}

/// Ensures a caller-supplied declaration is the one named by the operation.
fn validate_declaration_id(
    operation_declaration_id: DeclarationId,
    declaration: &Declaration,
) -> Result<(), SdpError> {
    let supplied_declaration_id = declaration.id();
    if operation_declaration_id != supplied_declaration_id {
        return Err(SdpError::DeclarationIdMismatch {
            operation_declaration_id,
            supplied_declaration_id,
        });
    }

    Ok(())
}

/// Validates the lifecycle and monotonic sequence carried by an Active or
/// Withdraw nonce against the declaration it targets.
fn validate_nonce(candidate: Nonce, declaration: &Declaration) -> Result<(), SdpError> {
    let nonce_lifecycle_epoch = candidate.lifecycle_epoch();
    if nonce_lifecycle_epoch != declaration.created {
        return Err(SdpError::InvalidNonceLifecycle {
            nonce_lifecycle_epoch,
            declaration_created_epoch: declaration.created,
        });
    }

    let nonce_sequence = candidate.sequence();
    let declaration_sequence = declaration.nonce.sequence();
    if nonce_sequence <= declaration_sequence {
        return Err(SdpError::InvalidNonceSequence {
            nonce_sequence,
            declaration_sequence,
        });
    }

    Ok(())
}
