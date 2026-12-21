use crate::mantle::{
    VerificationError,
    batch::DeferredProofs,
    ledger::verification_mode::{StandardMode, VerificationMode},
    ops::{
        OpProofRef, OpRef, SignedOperation,
        channel::{
            config::{ChannelConfigOp, ChannelConfigValidationContext},
            deposit::{DepositOp, DepositValidationContext},
            inscribe::{
                InscriptionOp, InscriptionPreverificationContext, InscriptionValidationContext,
            },
            withdraw::{ChannelWithdrawOp, WithdrawValidationContext},
        },
        inscribe::InscribeOp,
        pow::{ClaimPoWRewardVerificationContext, ClaimPowRewardOp},
        sdp::{
            SDPActiveOp, SDPActiveValidationContext, SDPDeclareOp, SDPDeclareVerificationContext,
            SDPWithdrawOp, SDPWithdrawValidationContext, declare::SDPDeclarePreverificationContext,
        },
        transfer::{TransferOp, TransferValidationContext},
        zk_channel::{
            create::{ZkChannelCreateOp, ZkChannelCreateValidationContext},
            deposit::{ZkChannelDepositOp, ZkChannelDepositValidationContext},
            inscribe::{
                ZkChannelInscribeOp, ZkChannelInscribePreverificationContext,
                ZkChannelInscribeValidationContext,
            },
            prove::{ZkChannelProveOp, ZkChannelProveValidationContext},
        },
    },
    transactions::{
        OperationVerificationHelper,
        hash::TxHashView,
        states::{Preverified, Unverified, VerificationState, Verified},
    },
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedOp<State, Mode> {
    ChannelInscribe(SignedOperation<InscriptionOp, State, Mode>),
    ChannelConfig(SignedOperation<ChannelConfigOp, State, Mode>),
    ChannelDeposit(SignedOperation<DepositOp, State, Mode>),
    ChannelWithdraw(SignedOperation<ChannelWithdrawOp, State, Mode>),
    SDPDeclare(SignedOperation<SDPDeclareOp, State, Mode>),
    SDPWithdraw(SignedOperation<SDPWithdrawOp, State, Mode>),
    SDPActive(SignedOperation<SDPActiveOp, State, Mode>),
    Transfer(SignedOperation<TransferOp, State, Mode>),
    ClaimPowReward(SignedOperation<ClaimPowRewardOp, State, Mode>),
    ZkChannelCreate(SignedOperation<ZkChannelCreateOp, State, Mode>),
    ZkChannelInscribe(SignedOperation<ZkChannelInscribeOp, State, Mode>),
    ZkChannelDeposit(SignedOperation<ZkChannelDepositOp, State, Mode>),
    ZkChannelProve(SignedOperation<ZkChannelProveOp, State, Mode>),
    Inscribe(SignedOperation<InscribeOp, State, Mode>),
}

impl<State, Mode: VerificationMode> SignedOp<State, Mode> {
    #[must_use]
    pub fn operation(&self) -> OpRef<'_> {
        match self {
            Self::ChannelInscribe(signed_operation) => signed_operation.operation().into(),
            Self::ChannelConfig(signed_operation) => signed_operation.operation().into(),
            Self::ChannelDeposit(signed_operation) => signed_operation.operation().into(),
            Self::ChannelWithdraw(signed_operation) => signed_operation.operation().into(),
            Self::SDPDeclare(signed_operation) => signed_operation.operation().into(),
            Self::SDPWithdraw(signed_operation) => signed_operation.operation().into(),
            Self::SDPActive(signed_operation) => signed_operation.operation().into(),
            Self::Transfer(signed_operation) => signed_operation.operation().into(),
            Self::ClaimPowReward(signed_operation) => signed_operation.operation().into(),
            Self::ZkChannelCreate(signed_operation) => signed_operation.operation().into(),
            Self::ZkChannelInscribe(signed_operation) => signed_operation.operation().into(),
            Self::ZkChannelDeposit(signed_operation) => signed_operation.operation().into(),
            Self::ZkChannelProve(signed_operation) => signed_operation.operation().into(),
            Self::Inscribe(signed_operation) => signed_operation.operation().into(),
        }
    }

    #[must_use]
    pub fn proof(&self) -> OpProofRef<'_> {
        match self {
            Self::ChannelInscribe(signed_operation) => signed_operation.proof().into(),
            Self::ChannelConfig(signed_operation) => signed_operation.proof().into(),
            Self::ChannelDeposit(signed_operation) => signed_operation.proof().into(),
            Self::ChannelWithdraw(signed_operation) => signed_operation.proof().into(),
            Self::SDPDeclare(signed_operation) => signed_operation.proof().into(),
            Self::SDPWithdraw(signed_operation) => signed_operation.proof().into(),
            Self::SDPActive(signed_operation) => signed_operation.proof().into(),
            Self::Transfer(signed_operation) => signed_operation.proof().into(),
            Self::ClaimPowReward(signed_operation) => signed_operation.proof().into(),
            Self::ZkChannelCreate(signed_operation) => signed_operation.proof().into(),
            Self::ZkChannelInscribe(signed_operation) => signed_operation.proof().into(),
            Self::ZkChannelDeposit(signed_operation) => signed_operation.proof().into(),
            Self::ZkChannelProve(signed_operation) => signed_operation.proof().into(),
            Self::Inscribe(signed_operation) => signed_operation.proof().into(),
        }
    }

    /// Converts any variant of `SignedOp<State, Mode>` into a
    /// `SignedOp<NewState, Mode>` without performing any verification.
    ///
    /// This function is intended for
    /// [`GenesisTx`](crate::mantle::transactions::genesis_tx::GenesisTx) and
    /// testing purposes only.
    #[must_use]
    #[doc(hidden)]
    pub(crate) fn into_state_trusted<NewState: VerificationState>(
        self,
    ) -> SignedOp<NewState, Mode> {
        match self {
            Self::ChannelInscribe(signed_operation) => signed_operation.into_state().into(),
            Self::ChannelConfig(signed_operation) => signed_operation.into_state().into(),
            Self::ChannelDeposit(signed_operation) => signed_operation.into_state().into(),
            Self::ChannelWithdraw(signed_operation) => signed_operation.into_state().into(),
            Self::SDPDeclare(signed_operation) => signed_operation.into_state().into(),
            Self::SDPWithdraw(signed_operation) => signed_operation.into_state().into(),
            Self::SDPActive(signed_operation) => signed_operation.into_state().into(),
            Self::Transfer(signed_operation) => signed_operation.into_state().into(),
            Self::ClaimPowReward(signed_operation) => signed_operation.into_state().into(),
            Self::ZkChannelCreate(signed_operation) => signed_operation.into_state().into(),
            Self::ZkChannelInscribe(signed_operation) => signed_operation.into_state().into(),
            Self::ZkChannelDeposit(signed_operation) => signed_operation.into_state().into(),
            Self::ZkChannelProve(signed_operation) => signed_operation.into_state().into(),
            Self::Inscribe(signed_operation) => signed_operation.into_state().into(),
        }
    }
}

impl SignedOp<Unverified, StandardMode> {
    // TODO: Might drop proofs after verification.
    //  This is carried over from the original code.
    pub(crate) fn into_preverified(
        self,
        tx_hash_view: &TxHashView,
    ) -> Result<SignedOp<Preverified, StandardMode>, VerificationError> {
        match self {
            Self::ChannelInscribe(op) => {
                let context = InscriptionPreverificationContext { tx_hash_view };
                op.into_preverified(&context)
                    .map(SignedOp::from)
                    .map_err(VerificationError::ChannelVerificationError)
            }
            Self::ChannelConfig(op) => op
                .into_preverified(&())
                .map(SignedOp::from)
                .map_err(VerificationError::ChannelVerificationError),
            Self::ChannelDeposit(op) => op
                .into_preverified(&())
                .map(SignedOp::from)
                .map_err(VerificationError::ChannelVerificationError),
            Self::ChannelWithdraw(op) => op
                .into_preverified(&())
                .map(SignedOp::from)
                .map_err(VerificationError::ChannelVerificationError),
            Self::SDPDeclare(op) => {
                let context = SDPDeclarePreverificationContext { tx_hash_view };
                op.into_preverified(&context)
                    .map(SignedOp::from)
                    .map_err(VerificationError::SDPVerificationError)
            }
            Self::SDPWithdraw(op) => op
                .into_preverified(&())
                .map(SignedOp::from)
                .map_err(VerificationError::SDPVerificationError),
            Self::SDPActive(op) => op
                .into_preverified(&())
                .map(SignedOp::from)
                .map_err(VerificationError::SDPVerificationError),
            Self::Transfer(op) => op
                .into_preverified(&())
                .map(SignedOp::from)
                .map_err(VerificationError::TransferVerificationError),
            Self::ClaimPowReward(op) => op
                .into_preverified(&())
                .map(SignedOp::from)
                .map_err(VerificationError::ClaimPowRewardError),
            Self::ZkChannelCreate(op) => op
                .into_preverified(&())
                .map(SignedOp::from)
                .map_err(VerificationError::ChannelVerificationError),
            Self::ZkChannelDeposit(op) => op
                .into_preverified(&())
                .map(SignedOp::from)
                .map_err(VerificationError::ChannelVerificationError),
            Self::ZkChannelProve(op) => op
                .into_preverified(&())
                .map(SignedOp::from)
                .map_err(VerificationError::ChannelVerificationError),
            Self::ZkChannelInscribe(op) => {
                let context = ZkChannelInscribePreverificationContext { tx_hash_view };
                op.into_preverified(&context)
                    .map(SignedOp::from)
                    .map_err(VerificationError::ChannelVerificationError)
            }
            Self::Inscribe(op) => op
                .into_preverified(&())
                .map(SignedOp::from)
                .map_err(VerificationError::InscribeError),
        }
    }
}

type VerifyFailure = (SignedOp<Preverified, StandardMode>, VerificationError);
fn map_verify_failure<SignedOperation, Error>(
    (signed_operation, error): (SignedOperation, Error),
) -> VerifyFailure
where
    SignedOperation: Into<SignedOp<Preverified, StandardMode>>,
    Error: Into<VerificationError>,
{
    (signed_operation.into(), error.into())
}

impl SignedOp<Preverified, StandardMode> {
    #[expect(
        clippy::result_large_err,
        reason = "Err returns the original operation and the error. Might address later."
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "The match arms are long due to the validation context construction. Split later."
    )]
    pub(crate) fn into_verified(
        self,
        // Unused, no Operation reads its index.
        _op_index: usize,
        tx_hash_view: &TxHashView,
        helper: &impl OperationVerificationHelper,
        deferred_proofs: &mut DeferredProofs,
    ) -> Result<SignedOp<Verified, StandardMode>, (Self, VerificationError)> {
        match self {
            Self::ChannelInscribe(op) => {
                let channel_inscribe_context = InscriptionValidationContext {
                    channels: helper.get_channels(),
                    note_sets: helper.get_note_sets(),
                    tx_notes: helper.get_tx_notes(),
                    block_slot: helper.get_block_slot(),
                    block_number: helper.get_block_number(),
                };
                op.into_verified_deferred(&channel_inscribe_context, deferred_proofs)
                    .map(Into::into)
                    .map_err(map_verify_failure)
            }
            Self::ChannelConfig(op) => {
                let channel_config_context = ChannelConfigValidationContext {
                    channels: helper.get_channels(),
                    tx_hash_view,
                };
                op.into_verified(&channel_config_context)
                    .map(Into::into)
                    .map_err(map_verify_failure)
            }
            Self::ChannelDeposit(op) => {
                let channel_deposit_context = DepositValidationContext {
                    channels: helper.get_channels(),
                    note_sets: helper.get_note_sets(),
                    tx_notes: helper.get_tx_notes(),
                    block_number: helper.get_block_number(),
                    tx_hash_view,
                };
                op.into_verified_deferred(&channel_deposit_context, deferred_proofs)
                    .map(Into::into)
                    .map_err(map_verify_failure)
            }
            Self::ChannelWithdraw(op) => {
                let channel_withdraw_context = WithdrawValidationContext {
                    channels: helper.get_channels(),
                    note_sets: helper.get_note_sets(),
                    tx_notes: helper.get_tx_notes(),
                    block_number: helper.get_block_number(),
                    tx_hash_view,
                };
                op.into_verified_deferred(&channel_withdraw_context, deferred_proofs)
                    .map(Into::into)
                    .map_err(map_verify_failure)
            }
            Self::SDPDeclare(op) => {
                let declarations =
                    match helper.get_declarations_by_service(op.operation().service_type) {
                        Ok(declarations) => declarations,
                        Err(error) => return Err(map_verify_failure((op, error))),
                    };
                let provider_index =
                    match helper.get_provider_index_by_service(op.operation().service_type) {
                        Ok(provider_index) => provider_index,
                        Err(error) => return Err(map_verify_failure((op, error))),
                    };
                let context = SDPDeclareVerificationContext {
                    note_sets: helper.get_note_sets(),
                    tx_notes: helper.get_tx_notes(),
                    block_number: helper.get_block_number(),
                    tx_hash_view,
                    declarations,
                    provider_index,
                    min_stake: helper.get_min_stake(),
                };
                op.into_verified_deferred(&context, deferred_proofs)
                    .map(Into::into)
                    .map_err(map_verify_failure)
            }
            Self::SDPWithdraw(op) => {
                let declaration = match helper.get_declaration_by_id(&op.operation().declaration_id)
                {
                    Ok(declaration) => declaration,
                    Err(error) => return Err(map_verify_failure((op, error))),
                };
                let context = SDPWithdrawValidationContext {
                    declaration,
                    epoch: helper.get_epoch(),
                    note_sets: helper.get_note_sets(),
                    tx_hash_view,
                };
                op.into_verified_deferred(&context, deferred_proofs)
                    .map(Into::into)
                    .map_err(map_verify_failure)
            }
            Self::SDPActive(op) => {
                let declaration = match helper.get_declaration_by_id(&op.operation().declaration_id)
                {
                    Ok(declaration) => declaration,
                    Err(error) => return Err(map_verify_failure((op, error))),
                };
                let context = SDPActiveValidationContext {
                    declaration,
                    tx_hash_view,
                    epoch: helper.get_epoch(),
                    helper,
                };
                op.into_verified(&context)
                    .map(Into::into)
                    .map_err(map_verify_failure)
            }
            Self::Transfer(op) => {
                let context = TransferValidationContext {
                    note_sets: helper.get_note_sets(),
                    tx_notes: helper.get_tx_notes(),
                    block_number: helper.get_block_number(),
                    tx_hash_view,
                };
                op.into_verified_deferred(&context, deferred_proofs)
                    .map(Into::into)
                    .map_err(map_verify_failure)
            }
            Self::ClaimPowReward(op) => {
                let context = ClaimPoWRewardVerificationContext {
                    current_block_slot: helper.get_block_slot(),
                    reward_difficulty: helper.get_pow_reward_difficulty(),
                    pow_nullifiers: helper.get_pow_nullifiers(),
                    epoch_pow_reward: helper.get_epoch_pow_reward(),
                    epoch_reward_pool: helper.get_pow_reward_pool(),
                    blocks_slot: helper.get_blocks_slot(),
                    slot_windows: helper.get_pow_slot_windows(),
                };
                op.into_verified(&context)
                    .map(Into::into)
                    .map_err(map_verify_failure)
            }
            Self::ZkChannelCreate(op) => {
                let context = ZkChannelCreateValidationContext {
                    channels: helper.get_channels(),
                };
                op.into_verified(&context)
                    .map(Into::into)
                    .map_err(map_verify_failure)
            }
            Self::ZkChannelProve(op) => {
                let context = ZkChannelProveValidationContext {
                    channels: helper.get_channels(),
                    note_sets: helper.get_note_sets(),
                    block_slot: helper.get_block_slot(),
                    tx_hash_view,
                };
                op.into_verified_deferred(&context, deferred_proofs)
                    .map(Into::into)
                    .map_err(map_verify_failure)
            }
            Self::ZkChannelDeposit(op) => {
                let context = ZkChannelDepositValidationContext {
                    channels: helper.get_channels(),
                    note_sets: helper.get_note_sets(),
                    tx_notes: helper.get_tx_notes(),
                    block_number: helper.get_block_number(),
                    tx_hash_view,
                };
                op.into_verified_deferred(&context, deferred_proofs)
                    .map(Into::into)
                    .map_err(map_verify_failure)
            }
            Self::ZkChannelInscribe(op) => {
                let context = ZkChannelInscribeValidationContext {
                    channels: helper.get_channels(),
                    block_slot: helper.get_block_slot(),
                };
                op.into_verified(&context)
                    .map(Into::into)
                    .map_err(map_verify_failure)
            }
            Self::Inscribe(op) => op
                .into_verified(&())
                .map(Into::into)
                .map_err(map_verify_failure),
        }
    }
}

macro_rules! impl_from_signed_operation {
    ($($op:ty => $variant:ident),* $(,)?) => {
        $(
            impl<State: VerificationState, Mode: VerificationMode>
                From<SignedOperation<$op, State, Mode>> for SignedOp<State, Mode>
            {
                fn from(op: SignedOperation<$op, State, Mode>) -> Self {
                    Self::$variant(op)
                }
            }
        )*
    };
}

impl_from_signed_operation! {
    InscriptionOp => ChannelInscribe,
    ChannelConfigOp => ChannelConfig,
    DepositOp => ChannelDeposit,
    ChannelWithdrawOp => ChannelWithdraw,
    SDPDeclareOp => SDPDeclare,
    SDPWithdrawOp => SDPWithdraw,
    SDPActiveOp => SDPActive,
    TransferOp => Transfer,
    ClaimPowRewardOp => ClaimPowReward,
    ZkChannelCreateOp => ZkChannelCreate,
    ZkChannelInscribeOp => ZkChannelInscribe,
    ZkChannelDepositOp => ZkChannelDeposit,
    ZkChannelProveOp => ZkChannelProve,
    InscribeOp => Inscribe,
}

macro_rules! impl_try_from_op_and_proof {
    ($($variant:ident => $op:ty),* $(,)?) => {
        impl<Mode: VerificationMode> TryFrom<(
            crate::mantle::ops::Op,
            crate::mantle::ops::OpProof
        )> for SignedOp<Unverified, Mode> {
            type Error = crate::mantle::ops::signed_op_error::OpProofMismatch;

            fn try_from((op, op_proof): (crate::mantle::ops::Op, crate::mantle::ops::OpProof)) -> Result<Self, Self::Error> {
                match op {
                    $(
                        crate::mantle::ops::Op::$variant(operation) => {
                            match <$op as crate::mantle::ledger::ProvableOperation>::Proof::try_from(op_proof) {
                                Ok(proof) => Ok(SignedOperation::new(operation, proof).into()),
                                Err(actual_proof) => Err(Self::Error::new(crate::mantle::ops::Op::$variant(operation), actual_proof)),
                            }
                        }
                    )*
                }
            }
        }
    };
}

impl_try_from_op_and_proof! {
    ChannelInscribe => InscriptionOp,
    ChannelConfig => ChannelConfigOp,
    ChannelDeposit => DepositOp,
    ChannelWithdraw => ChannelWithdrawOp,
    SDPDeclare => SDPDeclareOp,
    SDPWithdraw => SDPWithdrawOp,
    SDPActive => SDPActiveOp,
    Transfer => TransferOp,
    ClaimPowReward => ClaimPowRewardOp,
    ZkChannelCreate => ZkChannelCreateOp,
    ZkChannelInscribe => ZkChannelInscribeOp,
    ZkChannelDeposit => ZkChannelDepositOp,
    ZkChannelProve => ZkChannelProveOp,
    Inscribe => InscribeOp,
}

#[cfg(test)]
mod tests {
    use lb_cryptarchia_engine::Epoch;
    use lb_key_management_system_keys::keys::Ed25519Signature;

    use super::{DeferredProofs, SignedOp, TransferOp, Unverified};
    use crate::{
        mantle::{
            Op, OpProof, TxHash, VerificationError,
            channel::Channels,
            ledger::{ProvableOperation, verification_mode::StandardMode},
            ops::{
                NoOpProof, SignedOperation,
                op_proof::samples::SampleProof as _,
                sdp::{SDPActiveOp, SDPWithdrawOp, SdpError},
            },
            transactions::{
                hash::TxHashView, verification_helper::test_utils::TestOperationVerificationHelper,
            },
        },
        sdp::{DeclarationId, Nonce},
    };

    type UnverifiedOp = SignedOp<Unverified, StandardMode>;

    fn verify_without_declaration(operation: UnverifiedOp) -> VerificationError {
        let tx_hash_view = TxHashView::from(TxHash::from([9u8; 32]));
        let preverified = operation
            .into_preverified(&tx_hash_view)
            .expect("SDP preverification accepts these operations");
        let helper = TestOperationVerificationHelper::new(Channels::new(), []);
        let mut deferred_proofs = DeferredProofs::new();

        preverified
            .into_verified(0, &tx_hash_view, &helper, &mut deferred_proofs)
            .unwrap_err()
            .1
    }

    #[test]
    fn try_from_mismatched_proof_returns_the_parts() {
        let op = Op::Transfer(TransferOp::sample());
        let proof = OpProof::None(NoOpProof);

        let Err(error) = UnverifiedOp::try_from((op.clone(), proof.clone())) else {
            panic!("{} accepted a {proof:?}", op.as_str());
        };

        assert_eq!(error.operation(), &op);
        assert_eq!(error.actual_proof(), &proof);
    }

    #[test]
    fn sdp_active_with_unknown_declaration_fails_during_signed_op_verification() {
        let declaration_id = DeclarationId([0xA5; 32]);
        let operation = SDPActiveOp {
            declaration_id,
            nonce: Nonce::new(Epoch::from(0), 1),
            ..SDPActiveOp::sample()
        };
        let proof = Ed25519Signature::zero();
        let signed_operation =
            SignedOperation::<_, Unverified, StandardMode>::new(operation, proof).into();

        assert_eq!(
            verify_without_declaration(signed_operation),
            VerificationError::SDPVerificationError(SdpError::DeclarationNotFound(declaration_id))
        );
    }

    #[test]
    fn sdp_withdraw_with_unknown_declaration_fails_during_signed_op_verification() {
        let declaration_id = DeclarationId([0xA5; 32]);
        let operation = SDPWithdrawOp {
            declaration_id,
            ..SDPWithdrawOp::sample()
        };
        let proof = <SDPWithdrawOp as ProvableOperation>::Proof::sample();
        let signed_operation =
            SignedOperation::<_, Unverified, StandardMode>::new(operation, proof).into();

        assert_eq!(
            verify_without_declaration(signed_operation),
            VerificationError::SDPVerificationError(SdpError::DeclarationNotFound(declaration_id))
        );
    }
}
