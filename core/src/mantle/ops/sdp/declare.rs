use lb_binary_codec::canonical::BinaryEncode as _;
use lb_cryptarchia_engine::Epoch;

use super::{SDPDeclareOp, SdpError};
use crate::{
    block::BlockNumber,
    events::TxEvent,
    mantle::{
        batch::DeferredZkTransfer,
        gas::{Gas, GasOverflow, GasProfile, OpGasCalculator, OpGasContext},
        ledger::{
            Declarations, ExecutableOperation, PreverifiableOperation, ProvableOperation,
            ProviderIndex, VerifiableOperation,
            verification_mode::{GenesisMode, StandardMode, VerificationMode},
        },
        note_set::{NoteSets, TxNoteState},
        ops::{OpId, SignedOperation, ZkAndEd25519Proof, zk_transfer::defer_zk_transfer},
        transactions::{
            hash::TxHashView,
            states::{Preverified, Unverified, Verified},
        },
    },
    sdp::{Declaration, MinStake},
};

trait SDPDeclareValidationExt {
    fn validate(
        &self,
        declarations: &Declarations,
        provider_index: &ProviderIndex,
        min_stake: MinStake,
    ) -> Result<(), SdpError>;

    fn execute(
        &self,
        context: SDPDeclareExecutionContext,
    ) -> Result<(SDPDeclareExecutionContext, Vec<TxEvent>), SdpError>;
}

impl SDPDeclareValidationExt for SDPDeclareOp {
    fn validate(
        &self,
        declarations: &Declarations,
        provider_index: &ProviderIndex,
        min_stake: MinStake,
    ) -> Result<(), SdpError> {
        // Check that the declaration doesn't already exist
        if declarations.contains_key(&self.id()) {
            return Err(SdpError::DuplicateDeclaration(self.id()));
        }
        validate_service_scoped_uniqueness(self, provider_index)?;

        let max_declarations = self.service_type.max_declarations();
        if declarations.size() >= max_declarations {
            return Err(SdpError::RegistryFull {
                service_type: self.service_type,
                max_declarations,
            });
        }

        // Ensure the stake is sufficient for joining the service.
        if self.amount < min_stake.threshold {
            return Err(SdpError::AmountBelowMinStake {
                amount: self.amount,
                threshold: min_stake.threshold,
            });
        }

        Ok(())
    }

    fn execute(
        &self,
        mut context: SDPDeclareExecutionContext,
    ) -> Result<(SDPDeclareExecutionContext, Vec<TxEvent>), SdpError> {
        let declaration_id = self.id();
        let declaration = Declaration::new(context.epoch, self);
        context.declarations.insert_mut(declaration_id, declaration);
        context
            .provider_index
            .insert_mut(self.provider_id, declaration_id);

        // Spend the inputs from the ledger set and add the service note to the
        // SDP set
        let ledger = context
            .note_sets
            .ledger()
            .clone()
            .execute_spending(self.inputs.as_slice())?;
        let sdp = context
            .note_sets
            .sdp()
            .clone()
            .execute_adding(&[self.service_note().commitment()])?;
        context.note_sets = context.note_sets.update_ledger(ledger).update_sdp(sdp);

        Ok((context, Vec::new()))
    }
}

/// The declaration-ID lookup enforces `zk_id` uniqueness; this index enforces
/// `provider_id` uniqueness without scanning the service's declarations.
fn validate_service_scoped_uniqueness(
    op: &SDPDeclareOp,
    provider_index: &ProviderIndex,
) -> Result<(), SdpError> {
    if provider_index.contains_key(&op.provider_id) {
        return Err(SdpError::DuplicateProviderId {
            service_type: op.service_type,
            provider_id: Box::new(op.provider_id),
        });
    }
    Ok(())
}

pub struct SDPDeclarePreverificationContext<'a> {
    pub tx_hash_view: &'a TxHashView,
}

pub struct SDPDeclareVerificationContext<'a> {
    pub note_sets: &'a NoteSets,
    pub tx_notes: &'a TxNoteState,
    pub block_number: BlockNumber,
    pub tx_hash_view: &'a TxHashView,
    pub declarations: &'a Declarations,
    pub provider_index: &'a ProviderIndex,
    pub min_stake: &'a MinStake,
}

pub struct SDPDeclareGenesisValidationContext<'a> {
    pub declarations: &'a Declarations,
    pub provider_index: &'a ProviderIndex,
    pub min_stake: &'a MinStake,
}

pub struct SDPDeclareExecutionContext {
    pub note_sets: NoteSets,
    pub epoch: Epoch,
    pub declarations: Declarations,
    pub provider_index: ProviderIndex,
}

impl OpId for SDPDeclareOp {
    fn op_bytes(&self) -> Vec<u8> {
        self.encode_to_vec()
    }
}

impl ProvableOperation for SDPDeclareOp {
    type Proof = ZkAndEd25519Proof;
    const CODE: u8 = 0x20;
}

impl OpGasCalculator for SDPDeclareOp {
    // The Operation, plus its signature and the spend of its notes into the
    // service note.
    fn execution_gas(
        &self,
        profile: &GasProfile,
        _context: &impl OpGasContext,
    ) -> Result<Gas, GasOverflow> {
        profile
            .sdp_declare
            .checked_add(profile.signature)?
            .checked_add(profile.spend_gas(self.inputs.len(), 1)?)
    }
}

impl PreverifiableOperation<StandardMode>
    for SignedOperation<SDPDeclareOp, Unverified, StandardMode>
{
    type Context<'a> = SDPDeclarePreverificationContext<'a>;
    type Error = SdpError;

    fn preverify(&self, context: &Self::Context<'_>) -> Result<(), Self::Error> {
        self.operation()
            .preverify(context.tx_hash_view, &self.proof().ed25519_sig)
    }
}

impl VerifiableOperation<StandardMode>
    for SignedOperation<SDPDeclareOp, Preverified, StandardMode>
{
    type DeferredProof = DeferredZkTransfer;
    type Context<'a> = SDPDeclareVerificationContext<'a>;
    type Error = SdpError;

    fn verify(&self, context: &Self::Context<'_>) -> Result<Self::DeferredProof, Self::Error> {
        let operation = self.operation();

        SDPDeclareValidationExt::validate(
            operation,
            context.declarations,
            context.provider_index,
            *context.min_stake,
        )?;

        // Validate the inputs against the ledger note set
        let tx_commitment_root = context.tx_notes.spendable_root(
            context.note_sets.ledger(),
            operation.inputs.as_slice(),
            &operation.commitment_merkle_root,
            context.block_number,
        )?;

        // Defer the proof verification so that the caller can batch it.
        // Ed25519 verification is done by `preverify`. The declaration creates
        // no output in the ledger set: its excess is the stake.
        Ok(defer_zk_transfer(
            &self.proof().zk_proof,
            &operation.inputs,
            &[],
            operation.amount,
            tx_commitment_root,
            *context.tx_hash_view.as_fr(),
        )?)
    }
}

impl VerifiableOperation<GenesisMode> for SignedOperation<SDPDeclareOp, Preverified, GenesisMode> {
    type DeferredProof = ();
    type Context<'a> = SDPDeclareGenesisValidationContext<'a>;
    type Error = SdpError;

    fn verify(&self, context: &Self::Context<'_>) -> Result<Self::DeferredProof, Self::Error> {
        let operation = self.operation();

        SDPDeclareValidationExt::validate(
            operation,
            context.declarations,
            context.provider_index,
            *context.min_stake,
        )?;

        // Genesis Validation Exemptions 1 and 3: a declaration must have no
        // inputs, so there is no spendability to check, and neither its
        // ZkTransfer nor its signature is verified.
        if !operation.inputs.is_empty() {
            return Err(SdpError::GenesisDeclarationWithInputs);
        }

        Ok(())
    }
}

impl<Mode: VerificationMode> ExecutableOperation for SignedOperation<SDPDeclareOp, Verified, Mode> {
    type Context<'a> = SDPDeclareExecutionContext;
    type Error = SdpError;

    fn execute<'a>(
        &self,
        context: Self::Context<'a>,
    ) -> Result<(Self::Context<'a>, Vec<TxEvent>), Self::Error> {
        SDPDeclareValidationExt::execute(self.operation(), context)
    }
}

#[cfg(test)]
mod tests {
    use lb_cryptarchia_engine::Epoch;
    use lb_groth16::{AdditiveGroup as _, Field as _, Fr, Groth16Input};
    use lb_key_management_system_keys::keys::{Ed25519Key, ZkKey, ZkPublicKey};
    use num_bigint::BigUint;

    use super::{
        GenesisMode, MinStake, PreverifiableOperation as _, Preverified, ProvableOperation,
        SDPDeclareExecutionContext, SDPDeclareGenesisValidationContext, SDPDeclareOp,
        SDPDeclarePreverificationContext, SDPDeclareVerificationContext, SdpError, SignedOperation,
        StandardMode, TxHashView, Unverified, VerifiableOperation as _, Verified,
        ZkAndEd25519Proof, validate_service_scoped_uniqueness,
    };
    use crate::{
        mantle::{
            TxHash,
            batch::DeferredZkTransfer,
            gas::{
                Gas, OpGasCalculator as _,
                test_utils::{FixedThresholds, GAS_PROFILE},
            },
            ledger::{Declarations, ProviderIndex},
            note_set::{CommitmentMmr, NoteSet, NoteSetError, NoteSetIndex, NoteSets, TxNoteState},
            notes::{
                self, NoteCommitment, NoteNullifier, derive_note_nonce, derive_note_nullifier,
            },
            ops::{ZkTransferProof, op_proof::samples::SampleProof as _},
        },
        sdp::{Declaration, ServiceType, StakeThreshold},
    };

    fn nullifier(n: u64) -> NoteNullifier {
        NoteNullifier(Fr::from(n))
    }

    // The ledger set holds the commitment 1, recorded at the end of block 0.
    fn note_sets() -> NoteSets {
        let ledger = NoteSets::new()
            .ledger()
            .clone()
            .execute_adding(&[NoteCommitment(Fr::from(1u64))])
            .unwrap();
        NoteSets::new()
            .update_ledger(ledger)
            .end_block(0, 1024)
            .unwrap()
    }

    fn root() -> Fr {
        note_sets().ledger().commitment_root()
    }

    fn declare_op(provider_sk: u8, zk_sk: u64, locator: &str) -> SDPDeclareOp {
        SDPDeclareOp {
            service_type: ServiceType::BlendNetwork,
            locators: vec![locator.parse().unwrap()].try_into().unwrap(),
            provider_id: Ed25519Key::from_bytes(&[provider_sk; 32])
                .public_key()
                .into(),
            zk_id: ZkKey::from(BigUint::from(zk_sk)).to_public_key(),
            note_pk: ZkKey::from(BigUint::from(zk_sk)).to_public_key(),
            note_stake_pk: ZkKey::from(BigUint::from(zk_sk)).to_public_key(),
            inputs: [nullifier(2)].into(),
            commitment_merkle_root: root(),
            amount: 10_000,
        }
    }

    /// Two declarations in the same service sharing the same `provider_id`
    /// (different `zk_id` and locators) must be rejected by the SDP
    /// per-service uniqueness check.
    #[test]
    fn rejects_duplicate_provider_id_within_service() {
        let declare_a = declare_op(1, 1, "/ip4/1.1.1.1/udp/3000");
        let declare_b = declare_op(1, 2, "/ip4/2.2.2.2/udp/3000");

        let provider_index =
            ProviderIndex::new_sync().insert(declare_a.provider_id, declare_a.id());

        assert!(matches!(
            validate_service_scoped_uniqueness(&declare_b, &provider_index),
            Err(SdpError::DuplicateProviderId { .. })
        ));
    }

    /// The declaration ID itself is the per-service `zk_id` uniqueness key.
    #[test]
    fn same_service_and_zk_id_produce_the_same_declaration_id() {
        let declare_a = declare_op(1, 1, "/ip4/1.1.1.1/udp/3000");
        let declare_b = declare_op(2, 1, "/ip4/2.2.2.2/udp/3000");

        assert_eq!(declare_a.id(), declare_b.id());
    }

    mod standard_mode {
        use lb_zktransfer::ZkTransferInputsError;

        use super::*;
        use crate::sdp::DeclarationId;

        fn tx_hash_view() -> TxHashView {
            TxHashView::from(TxHash::from([11u8; 32]))
        }

        fn verify_against(
            operation: SDPDeclareOp,
            zk_proof: ZkTransferProof,
            declarations: &Declarations,
            threshold: StakeThreshold,
            note_sets: &NoteSets,
        ) -> Result<DeferredZkTransfer, SdpError> {
            verify_in_tx(
                operation,
                zk_proof,
                declarations,
                threshold,
                note_sets,
                &TxNoteState::new(),
            )
        }

        fn verify_in_tx(
            operation: SDPDeclareOp,
            zk_proof: ZkTransferProof,
            declarations: &Declarations,
            threshold: StakeThreshold,
            note_sets: &NoteSets,
            tx_notes: &TxNoteState,
        ) -> Result<DeferredZkTransfer, SdpError> {
            preverified(operation, zk_proof, &tx_hash_view()).verify(
                &SDPDeclareVerificationContext {
                    note_sets,
                    tx_notes,
                    block_number: 1,
                    tx_hash_view: &tx_hash_view(),
                    declarations,
                    provider_index: &ProviderIndex::new_sync(),
                    min_stake: &MinStake { threshold },
                },
            )
        }

        fn verify_declaration(operation: SDPDeclareOp) -> Result<DeferredZkTransfer, SdpError> {
            verify_against(
                operation,
                ZkTransferProof::sample(),
                &Declarations::new_sync(),
                0,
                &note_sets(),
            )
        }

        fn preverified(
            operation: SDPDeclareOp,
            zk_proof: ZkTransferProof,
            tx_hash_view: &TxHashView,
        ) -> SignedOperation<SDPDeclareOp, Preverified, StandardMode> {
            let ed25519_sig =
                Ed25519Key::from_bytes(&[1; 32]).sign_payload(tx_hash_view.as_bytes().as_ref());

            SignedOperation::<_, Unverified, StandardMode>::new(
                operation,
                ZkAndEd25519Proof::new(zk_proof, ed25519_sig),
            )
            .into_preverified(&SDPDeclarePreverificationContext { tx_hash_view })
            .expect("the provider key signed this transaction hash")
        }

        #[test]
        fn preverify_rejects_a_signature_over_another_transaction() {
            let signing_key = Ed25519Key::from_bytes(&[1; 32]);
            let signed_view = TxHashView::from(TxHash::from([11u8; 32]));
            let other_view = TxHashView::from(TxHash::from([12u8; 32]));

            let signed_operation = SignedOperation::<_, Unverified, StandardMode>::new(
                declare_op(1, 1, "/ip4/1.1.1.1/udp/3000"),
                ZkAndEd25519Proof::new(
                    ZkTransferProof::sample(),
                    signing_key.sign_payload(signed_view.as_bytes().as_ref()),
                ),
            );

            assert_eq!(
                signed_operation.preverify(&SDPDeclarePreverificationContext {
                    tx_hash_view: &signed_view
                }),
                Ok(())
            );
            assert_eq!(
                signed_operation.preverify(&SDPDeclarePreverificationContext {
                    tx_hash_view: &other_view
                }),
                Err(SdpError::InvalidEddsaSignature)
            );
        }

        #[test]
        fn verify_rejects_a_declaration_that_is_already_registered() {
            let operation = declare_op(1, 1, "/ip4/1.1.1.1/udp/3000");
            let declaration_id = operation.id();
            let declarations = Declarations::new_sync()
                .insert(declaration_id, Declaration::new(Epoch::new(0), &operation));

            assert_eq!(
                verify_against(
                    operation,
                    ZkTransferProof::sample(),
                    &declarations,
                    0,
                    &note_sets()
                )
                .unwrap_err(),
                SdpError::DuplicateDeclaration(declaration_id)
            );
        }

        #[test]
        fn verify_rejects_a_declaration_into_a_full_registry() {
            let operation = declare_op(1, 1, "/ip4/1.1.1.1/udp/3000");
            let verify = |declarations: &Declarations| {
                verify_against(
                    operation.clone(),
                    ZkTransferProof::sample(),
                    declarations,
                    0,
                    &note_sets(),
                )
            };
            let max_declarations = ServiceType::BlendNetwork.max_declarations();
            let registered =
                Declaration::new(Epoch::new(0), &declare_op(2, 2, "/ip4/2.2.2.2/udp/3000"));
            let mut declarations = Declarations::new_sync();
            for index in 1..max_declarations {
                let mut id = [0; 32];
                id[..size_of::<usize>()].copy_from_slice(&index.to_le_bytes());
                declarations.insert_mut(DeclarationId(id), registered.clone());
            }

            verify(&declarations).expect("the registry has room for one more declaration");

            declarations.insert_mut(DeclarationId([0xff; 32]), registered);
            assert_eq!(
                verify(&declarations).unwrap_err(),
                SdpError::RegistryFull {
                    service_type: ServiceType::BlendNetwork,
                    max_declarations,
                }
            );
        }

        #[test]
        fn verify_accepts_a_well_formed_declaration() {
            verify_against(
                declare_op(1, 1, "/ip4/1.1.1.1/udp/3000"),
                ZkTransferProof::sample(),
                &Declarations::new_sync(),
                0,
                &note_sets(),
            )
            .expect("a well-formed declaration is accepted");
        }

        #[test]
        fn verify_defers_the_zk_transfer_public_inputs() {
            let deferred = verify_declaration(declare_op(1, 1, "/ip4/1.1.1.1/udp/3000")).unwrap();
            let public = deferred.inputs();
            assert_eq!(
                public.inputs.map(Groth16Input::into_inner),
                [Fr::from(2u64), Fr::ZERO, Fr::ZERO, Fr::ZERO]
            );
            assert_eq!(
                public.inputs_active.map(Groth16Input::into_inner),
                [Fr::ONE, Fr::ZERO, Fr::ZERO, Fr::ZERO]
            );
            assert_eq!(
                public.outputs_active.map(Groth16Input::into_inner),
                [Fr::ZERO; 8]
            );
            assert_eq!(public.excess_value.into_inner(), Fr::from(10_000u64));
            assert_eq!(public.tx_commitment_root.into_inner(), root());
            assert_eq!(public.msg.into_inner(), *tx_hash_view().as_fr());
        }

        #[test]
        fn verify_extends_the_referenced_root_with_the_buffer() {
            let mut tx_notes = TxNoteState::new();
            tx_notes.buffer_outputs(NoteSetIndex::Ledger, &[NoteCommitment(Fr::from(4u64))]);
            let deferred = verify_in_tx(
                declare_op(1, 1, "/ip4/1.1.1.1/udp/3000"),
                ZkTransferProof::sample(),
                &Declarations::new_sync(),
                0,
                &note_sets(),
                &tx_notes,
            )
            .unwrap();
            let expected = CommitmentMmr::new()
                .push(NoteCommitment(Fr::from(1u64)))
                .unwrap()
                .push(NoteCommitment(Fr::from(4u64)))
                .unwrap()
                .frontier_root();
            assert_eq!(deferred.inputs().tx_commitment_root.into_inner(), expected);
        }

        #[test]
        fn verify_rejects_an_unknown_root() {
            let operation = SDPDeclareOp {
                commitment_merkle_root: Fr::from(5u64),
                ..declare_op(1, 1, "/ip4/1.1.1.1/udp/3000")
            };
            assert_eq!(
                verify_declaration(operation).unwrap_err(),
                SdpError::NoteSet(NoteSetError::UnknownRoot(Fr::from(5u64)))
            );
        }

        #[test]
        fn verify_rejects_a_spent_input() {
            let sets = note_sets();
            let spent = sets
                .ledger()
                .clone()
                .execute_spending(&[nullifier(2)])
                .unwrap();
            let sets = sets.update_ledger(spent);
            assert_eq!(
                verify_against(
                    declare_op(1, 1, "/ip4/1.1.1.1/udp/3000"),
                    ZkTransferProof::sample(),
                    &Declarations::new_sync(),
                    0,
                    &sets
                )
                .unwrap_err(),
                SdpError::NoteSet(NoteSetError::AlreadySpent(nullifier(2)))
            );
        }

        #[test]
        fn verify_rejects_more_than_four_inputs() {
            let operation = SDPDeclareOp {
                inputs: [
                    nullifier(2),
                    nullifier(3),
                    nullifier(4),
                    nullifier(5),
                    nullifier(6),
                ]
                .into(),
                ..declare_op(1, 1, "/ip4/1.1.1.1/udp/3000")
            };
            assert_eq!(
                verify_declaration(operation).unwrap_err(),
                SdpError::ZkTransferInputs(ZkTransferInputsError::TooManyInputs(5))
            );
        }

        #[test]
        fn verify_rejects_an_amount_below_the_minimum_stake() {
            assert_eq!(
                verify_against(
                    declare_op(1, 1, "/ip4/1.1.1.1/udp/3000"),
                    ZkTransferProof::sample(),
                    &Declarations::new_sync(),
                    10_001,
                    &note_sets()
                )
                .unwrap_err(),
                SdpError::AmountBelowMinStake {
                    amount: 10_000,
                    threshold: 10_001
                }
            );
        }

        #[test]
        fn verify_accepts_an_amount_exactly_meeting_the_minimum_stake() {
            verify_against(
                declare_op(1, 1, "/ip4/1.1.1.1/udp/3000"),
                ZkTransferProof::sample(),
                &Declarations::new_sync(),
                10_000,
                &note_sets(),
            )
            .expect("an amount exactly meeting the minimum stake is accepted");
        }

        #[test]
        fn verify_builds_the_public_inputs_a_real_proof_satisfies() {
            let secret_key = Fr::from(1u64);
            let input = notes::Note::new(
                1_000,
                Fr::from(11u64),
                ZkKey::new(secret_key).to_public_key(),
            );
            let (mmr, path) = CommitmentMmr::new()
                .push_with_paths(input.commitment(), &mut [])
                .unwrap();
            let ledger = NoteSets::new()
                .ledger()
                .clone()
                .execute_adding(&[input.commitment()])
                .unwrap();
            let sets = NoteSets::new()
                .update_ledger(ledger)
                .end_block(0, 1024)
                .unwrap();
            let root = mmr.frontier_root();
            let nullifier =
                derive_note_nullifier(&input.commitment(), &ZkKey::new(secret_key).nullifier_key());
            let proof = crate::mantle::ops::transfer::test_utils::prove_transfer(
                &[(input, secret_key, path)],
                &[],
                root,
                *tx_hash_view().as_fr(),
            );
            let staking = |amount| SDPDeclareOp {
                inputs: [nullifier].into(),
                commitment_merkle_root: root,
                amount,
                ..declare_op(1, 1, "/ip4/1.1.1.1/udp/3000")
            };

            let deferred = verify_against(
                staking(1_000),
                ZkTransferProof::new(proof),
                &Declarations::new_sync(),
                0,
                &sets,
            )
            .unwrap();
            assert!(lb_zktransfer::verify(deferred.proof(), deferred.inputs()).unwrap());

            let deferred = verify_against(
                staking(999),
                ZkTransferProof::new(proof),
                &Declarations::new_sync(),
                0,
                &sets,
            )
            .unwrap();
            assert!(!lb_zktransfer::verify(deferred.proof(), deferred.inputs()).unwrap());
        }

        fn verified(
            operation: SDPDeclareOp,
        ) -> SignedOperation<SDPDeclareOp, Verified, StandardMode> {
            SignedOperation::<_, Unverified, StandardMode>::new(
                operation,
                <SDPDeclareOp as ProvableOperation>::Proof::sample(),
            )
            .into_state_trusted()
        }

        #[test]
        fn execute_spends_the_inputs_and_adds_the_service_note() {
            let operation = SDPDeclareOp::sample();
            let op_id: [u8; 32] =
                hex::decode("3bde3b9b04ed242ca887f6f8139e317acf9fe0d8a6237f92e048bc0447bc9b64")
                    .unwrap()
                    .try_into()
                    .unwrap();
            let note_pk = ZkPublicKey::from(Fr::from(48u64));
            let expected = notes::Note {
                stake_public_key: ZkPublicKey::from(Fr::from(62u64)),
                ..notes::Note::new(45, derive_note_nonce(&op_id, 0, 45, &note_pk), note_pk)
            };
            assert_eq!(operation.service_note(), expected);

            let (context, events) = verified(operation.clone())
                .execute(SDPDeclareExecutionContext {
                    note_sets: NoteSets::new(),
                    epoch: Epoch::new(4),
                    declarations: Declarations::new_sync(),
                    provider_index: ProviderIndex::new_sync(),
                })
                .expect("the input is unspent");

            let empty_root = NoteSet::empty().commitment_root();
            let ledger = context.note_sets.ledger();
            assert!(ledger.contains_nullifier(&nullifier(26)).unwrap());
            assert_eq!(ledger.commitment_root(), empty_root);
            assert_eq!(
                context.note_sets.sdp().commitment_root(),
                CommitmentMmr::new()
                    .push(expected.commitment())
                    .unwrap()
                    .frontier_root()
            );
            let declaration = context.declarations.get(&operation.id()).unwrap();
            assert_eq!(declaration.service_note, expected.commitment());
            assert_eq!(declaration.created, Epoch::new(4));
            assert_eq!(events, []);
        }

        #[test]
        fn sdp_declare_op_execution_gas_does_not_scale_with_the_threshold() {
            // 1 input, the service note, nothing buffered:
            // 1693 + 557 + 4177 + 1758 + 58
            for threshold in [0, 1, 3] {
                assert_eq!(
                    SDPDeclareOp::sample().execution_gas(&GAS_PROFILE, &FixedThresholds(threshold)),
                    Ok(Gas::new(8_243))
                );
            }
        }
    }

    mod genesis_mode {
        use lb_key_management_system_keys::keys::Ed25519Signature;

        use super::*;

        fn genesis_declaration() -> SDPDeclareOp {
            SDPDeclareOp {
                inputs: notes::InputNullifiers::default(),
                commitment_merkle_root: CommitmentMmr::new().frontier_root(),
                ..declare_op(1, 1, "/ip4/1.1.1.1/udp/3000")
            }
        }

        fn genesis_verify(
            operation: SDPDeclareOp,
            declarations: &Declarations,
            provider_index: &ProviderIndex,
            threshold: StakeThreshold,
        ) -> Result<(), SdpError> {
            SignedOperation::<_, Unverified, GenesisMode>::new(
                operation,
                ZkAndEd25519Proof {
                    zk_proof: ZkTransferProof::sample(),
                    ed25519_sig: Ed25519Signature::zero(),
                },
            )
            .into_state_trusted::<Preverified>()
            .verify(&SDPDeclareGenesisValidationContext {
                declarations,
                provider_index,
                min_stake: &MinStake { threshold },
            })
        }

        // Genesis Validation Exemptions 1 and 3: no input, and a placeholder
        // ZkTransfer and signature that nothing verifies.
        #[test]
        fn genesis_verify_accepts_a_declaration_without_inputs_or_valid_proofs() {
            assert_eq!(
                genesis_verify(
                    genesis_declaration(),
                    &Declarations::new_sync(),
                    &ProviderIndex::new_sync(),
                    0
                ),
                Ok(())
            );
        }

        // Genesis Validation Exemptions 3: a nullifier given at Genesis could
        // not be tied to a note.
        #[test]
        fn genesis_verify_rejects_a_declaration_with_inputs() {
            let operation = SDPDeclareOp {
                inputs: [nullifier(2)].into(),
                ..genesis_declaration()
            };
            assert_eq!(
                genesis_verify(
                    operation,
                    &Declarations::new_sync(),
                    &ProviderIndex::new_sync(),
                    0
                ),
                Err(SdpError::GenesisDeclarationWithInputs)
            );
        }

        #[test]
        fn genesis_execution_spends_nothing_and_adds_the_service_note() {
            let operation = genesis_declaration();
            let (context, events) = SignedOperation::<_, Unverified, GenesisMode>::new(
                operation.clone(),
                <SDPDeclareOp as ProvableOperation>::Proof::sample(),
            )
            .into_state_trusted::<Verified>()
            .execute(SDPDeclareExecutionContext {
                note_sets: NoteSets::new(),
                epoch: Epoch::new(0),
                declarations: Declarations::new_sync(),
                provider_index: ProviderIndex::new_sync(),
            })
            .expect("a genesis declaration consumes no note");

            assert_eq!(events, []);
            assert_eq!(
                context.note_sets.ledger().nullifier_root().unwrap(),
                NoteSets::new().ledger().nullifier_root().unwrap()
            );
            assert_eq!(
                context.note_sets.sdp().commitment_root(),
                CommitmentMmr::new()
                    .push(operation.service_note().commitment())
                    .unwrap()
                    .frontier_root()
            );
            assert_eq!(
                context
                    .declarations
                    .get(&operation.id())
                    .unwrap()
                    .service_note,
                operation.service_note().commitment()
            );
        }
    }
}
