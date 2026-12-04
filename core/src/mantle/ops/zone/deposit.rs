use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode, DecodeError};
use lb_groth16::{Fr, serde::serde_fr};
use serde::{Deserialize, Serialize};

use crate::{
    block::BlockNumber,
    events::TxEvent,
    mantle::{
        batch::DeferredZkTransfer,
        channel::{ChannelsAndZones, Error, L2State},
        gas::{Gas, GasOverflow, GasProfile, OpGasCalculator, OpGasContext},
        ledger::{
            ExecutableOperation, PreverifiableOperation, ProvableOperation, Value,
            VerifiableOperation,
            verification_mode::{StandardMode, VerificationMode},
        },
        note_set::{NoteSetIndex, NoteSets, TxNoteState},
        notes::InputNullifiers,
        ops::{
            OpId, SignedOperation, ZkTransferProof,
            channel::{
                L2Id,
                inscribe::{Inscription, serde_inscription},
            },
            zk_transfer::{defer_zk_transfer, preverify_zk_transfer},
        },
        transactions::{
            hash::TxHashView,
            states::{Preverified, Unverified, Verified},
        },
        zone::{PendingDeposit, ZoneState},
    },
};

/// `ZONE_DEPOSIT`: deposits value into a zone.
///
/// It spends notes of the ledger note set and creates none: it records a
/// pending deposit of its value and intent under its `op_id`, until a step of
/// the zone mints it.
///
/// The ledger never refunds a deposit: the STF of the zone decides when it
/// takes it in.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, BinaryEncode)]
pub struct ZoneDepositOp {
    pub zone: L2Id,
    /// The ledger notes the deposit spends.
    pub inputs: InputNullifiers,
    /// A root of the ledger note set at one of the last `ROOT_WINDOW` blocks.
    #[serde(with = "serde_fr")]
    pub commitment_merkle_root: Fr,
    /// The excess of the inputs over the deposited value, which pays fees.
    pub excess_value: Value,
    /// The value deposited.
    pub value: Value,
    /// The hash of what the depositor expects from the zone.
    #[serde(with = "serde_fr")]
    pub intent: Fr,
    /// The zone message of the deposit, which `intent` can commit to.
    #[serde(with = "serde_inscription")]
    pub inscription: Inscription,
}

impl BinaryDecode for ZoneDepositOp {
    /// The most bytes the era the deposit is decoded under allows its
    /// inscription.
    type Context = u32;

    fn decode<'input>(
        input: &'input [u8],
        max_op_data_size: &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (rest, zone) = L2Id::decode(input, &())?;
        let (rest, inputs) = InputNullifiers::decode(rest, &())?;
        let (rest, commitment_merkle_root) = Fr::decode(rest, &())?;
        let (rest, excess_value) = Value::decode(rest, &())?;
        let (rest, value) = Value::decode(rest, &())?;
        let (rest, intent) = Fr::decode(rest, &())?;
        let (rest, inscription) = Inscription::decode(rest, &(*max_op_data_size, ()))?;
        Ok((
            rest,
            Self {
                zone,
                inputs,
                commitment_merkle_root,
                excess_value,
                value,
                intent,
                inscription,
            },
        ))
    }
}

impl ZoneDepositOp {
    /// What the inputs cover: the deposited value and the excess value.
    pub fn spent_value(&self) -> Result<Value, Error> {
        self.excess_value
            .checked_add(self.value)
            .ok_or(Error::DepositOverflow)
    }

    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn sample() -> Self {
        use crate::mantle::fixtures::ops::op_values::ZONE_DEPOSIT;

        ZONE_DEPOSIT.clone()
    }
}

impl OpId for ZoneDepositOp {
    fn op_bytes(&self) -> Vec<u8> {
        self.encode_to_vec()
    }
}

impl ProvableOperation for ZoneDepositOp {
    type Proof = ZkTransferProof;
    const CODE: u8 = 0x42;
}

impl OpGasCalculator for ZoneDepositOp {
    // What a channel deposit without outputs costs: the Operation, plus the
    // spend of its notes.
    fn execution_gas(
        &self,
        profile: &GasProfile,
        _context: &impl OpGasContext,
    ) -> Result<Gas, GasOverflow> {
        profile
            .channel_deposit
            .checked_add(profile.spend_gas(self.inputs.len(), 0)?)
    }
}

pub struct ZoneDepositValidationContext<'a> {
    pub channels: &'a ChannelsAndZones,
    pub note_sets: &'a NoteSets,
    pub tx_notes: &'a TxNoteState,
    pub block_number: BlockNumber,
    pub tx_hash_view: &'a TxHashView,
}

pub struct ZoneDepositExecutionContext<'a> {
    pub channels: ChannelsAndZones,
    pub note_sets: NoteSets,
    pub tx_notes: &'a mut TxNoteState,
}

impl PreverifiableOperation<StandardMode>
    for SignedOperation<ZoneDepositOp, Unverified, StandardMode>
{
    type Context<'a> = ();
    type Error = Error;

    // The inputs fit the ZkTransfer circuit, and the inputs can cover the
    // deposited value and the excess value together.
    fn preverify(&self, _context: &Self::Context<'_>) -> Result<(), Self::Error> {
        let operation = self.operation();
        preverify_zk_transfer::<Error>(&operation.inputs, 0)?;
        operation.spent_value().map(|_| ())
    }
}

impl VerifiableOperation<StandardMode>
    for SignedOperation<ZoneDepositOp, Preverified, StandardMode>
{
    type DeferredProof = DeferredZkTransfer;
    type Context<'a> = ZoneDepositValidationContext<'a>;
    type Error = Error;

    // The zone exists, is not the null channel and is of kind `ZONE`, the
    // inputs are spendable in the ledger note set, and their owner proves they
    // cover the deposited value and the excess value, bound to the
    // transaction.
    fn verify(&self, context: &Self::Context<'_>) -> Result<Self::DeferredProof, Self::Error> {
        let operation = self.operation();
        context.channels.zone(operation.zone)?;

        let tx_commitment_root = context.tx_notes.spendable_root(
            context.note_sets.ledger(),
            operation.inputs.as_slice(),
            &operation.commitment_merkle_root,
            context.block_number,
        )?;

        Ok(defer_zk_transfer(
            self.proof(),
            &operation.inputs,
            [],
            operation.spent_value()?,
            tx_commitment_root,
            *context.tx_hash_view.as_fr(),
        )?)
    }
}

impl<Mode: VerificationMode> ExecutableOperation
    for SignedOperation<ZoneDepositOp, Verified, Mode>
{
    type Context<'a> = ZoneDepositExecutionContext<'a>;
    type Error = Error;

    // The inputs are spent in the ledger note set, and the deposit waits in the
    // zone under its `op_id`.
    fn execute<'a>(
        &self,
        mut context: Self::Context<'a>,
    ) -> Result<(Self::Context<'a>, Vec<TxEvent>), Self::Error> {
        let operation = self.operation();
        let (zone, zone_state) = context.channels.zone(operation.zone)?;
        let zone_state = ZoneState {
            deposits: zone_state.deposits.insert(
                operation.op_id(),
                PendingDeposit {
                    value: operation.value,
                    intent: operation.intent,
                },
            ),
            ..zone_state.clone()
        };
        let zone = L2State {
            zone: Some(zone_state),
            ..zone.clone()
        };

        context.note_sets = context.note_sets.execute_transfer(
            context.tx_notes,
            NoteSetIndex::Ledger,
            operation.inputs.as_slice(),
            NoteSetIndex::Ledger,
            &[],
        )?;
        context.channels.channels = context.channels.channels.insert(operation.zone, zone);
        Ok((context, Vec::new()))
    }
}

#[cfg(test)]
mod tests {
    use lb_cryptarchia_engine::Slot;
    use lb_groth16::{AdditiveGroup as _, Field as _};
    use lb_key_management_system_keys::keys::Ed25519Key;

    use super::*;
    use crate::mantle::{
        TxHash,
        channel::L2Kind,
        fixtures::ops::op_values::{ZONE_DEPOSIT, ZONE_DEPOSIT_OP_ID_HEX},
        gas::test_utils::{FixedThresholds, GAS_PROFILE},
        note_set::NoteSetError,
        notes::{NoteCommitment, NoteNullifier},
        ops::{
            channel::{NULL_CHANNEL_ID, UnverifiedChannelKeys},
            op_proof::samples::SampleProof as _,
            zone::create::ZoneCreateOp,
        },
        zone::test_utils::create_zone,
    };

    fn zone_id() -> L2Id {
        L2Id::from([0x46; 32])
    }

    fn channel_id() -> L2Id {
        L2Id::from([1; 32])
    }

    // A zone and a channel, the ledger set holding commitment 1, recorded at
    // the end of block 0.
    fn state() -> (ChannelsAndZones, NoteSets) {
        let (channels, note_sets) = create_zone(
            ChannelsAndZones::new(),
            NoteSets::new(),
            zone_id(),
            &ZoneCreateOp::sample().config,
        );
        let keys = UnverifiedChannelKeys::from(
            Ed25519Key::from_bytes(&[15; 32])
                .public_key()
                .into_unverified(),
        );
        let (channels, note_sets) =
            channels.create_channel(channel_id(), Slot::from(0u64), keys, note_sets);
        let ledger = note_sets
            .ledger()
            .clone()
            .execute_adding(&[NoteCommitment(Fr::ONE)])
            .unwrap();
        (
            channels,
            note_sets.update_ledger(ledger).end_block(0, 1024).unwrap(),
        )
    }

    fn deposit() -> ZoneDepositOp {
        ZoneDepositOp {
            zone: zone_id(),
            inputs: [NoteNullifier(Fr::from(2u64))].into(),
            commitment_merkle_root: state().1.ledger().commitment_root(),
            ..ZoneDepositOp::sample()
        }
    }

    fn tx_hash_view() -> TxHashView {
        TxHashView::from(TxHash::from([9u8; 32]))
    }

    fn verify(
        operation: ZoneDepositOp,
        channels: &ChannelsAndZones,
        note_sets: &NoteSets,
    ) -> Result<DeferredZkTransfer, Error> {
        SignedOperation::<_, Unverified, StandardMode>::new(operation, ZkTransferProof::sample())
            .into_preverified(&())?
            .verify(&ZoneDepositValidationContext {
                channels,
                note_sets,
                tx_notes: &TxNoteState::new(),
                block_number: 1,
                tx_hash_view: &tx_hash_view(),
            })
    }

    #[test]
    fn op_id_is_the_spec_vector() {
        assert_eq!(hex::encode(ZONE_DEPOSIT.op_id()), ZONE_DEPOSIT_OP_ID_HEX);
    }

    #[test]
    fn gas_is_that_of_a_channel_deposit_without_outputs() {
        // 1 input, no output: 26 + 4177 + 1758
        assert_eq!(
            ZoneDepositOp::sample().execution_gas(&GAS_PROFILE, &FixedThresholds(2)),
            Ok(Gas::new(5_961))
        );
    }

    #[test]
    fn preverify_rejects_a_deposit_and_excess_overflowing_a_u64() {
        let operation = ZoneDepositOp {
            excess_value: Value::MAX,
            value: 1,
            ..deposit()
        };
        let (channels, note_sets) = state();
        assert_eq!(
            verify(operation, &channels, &note_sets).unwrap_err(),
            Error::DepositOverflow
        );
    }

    #[test]
    fn verify_rejects_a_channel_and_the_null_channel() {
        let (channels, note_sets) = state();
        let on = |zone| ZoneDepositOp { zone, ..deposit() };
        assert_eq!(
            verify(on(channel_id()), &channels, &note_sets).unwrap_err(),
            Error::WrongKind {
                channel_id: channel_id(),
                expected: L2Kind::Zone,
                actual: L2Kind::Channel,
            }
        );
        assert_eq!(
            verify(on(NULL_CHANNEL_ID), &channels, &note_sets).unwrap_err(),
            Error::NullChannel
        );
    }

    #[test]
    fn verify_defers_a_transfer_covering_the_deposit_and_the_excess() {
        let (channels, note_sets) = state();
        let operation = deposit();
        let deferred = verify(operation.clone(), &channels, &note_sets).unwrap();
        let public = deferred.inputs();
        assert_eq!(public.inputs[0].into_inner(), Fr::from(2u64));
        assert_eq!(public.outputs[0].into_inner(), Fr::ZERO);
        assert_eq!(
            public.excess_value.into_inner(),
            Fr::from(operation.excess_value + operation.value)
        );
        assert_eq!(
            public.tx_commitment_root.into_inner(),
            note_sets.ledger().commitment_root()
        );
        assert_eq!(public.msg.into_inner(), *tx_hash_view().as_fr());
    }

    #[test]
    fn verify_rejects_a_spent_ledger_input() {
        let (channels, note_sets) = state();
        let input = NoteNullifier(Fr::from(2u64));
        let spent = note_sets
            .ledger()
            .clone()
            .execute_spending(&[input])
            .unwrap();
        let note_sets = note_sets.update_ledger(spent);
        assert_eq!(
            verify(deposit(), &channels, &note_sets).unwrap_err(),
            Error::NoteSet(NoteSetError::AlreadySpent(input))
        );
    }

    #[test]
    fn execute_spends_the_inputs_and_records_the_deposit_under_its_op_id() {
        let (channels, note_sets) = state();
        let operation = deposit();
        let root = note_sets.ledger().commitment_root();
        let signed: SignedOperation<_, Verified, StandardMode> =
            SignedOperation::new(operation.clone(), ZkTransferProof::sample()).into_state_trusted();
        let mut tx_notes = TxNoteState::new();
        let (context, events) = signed
            .execute(ZoneDepositExecutionContext {
                channels,
                note_sets,
                tx_notes: &mut tx_notes,
            })
            .unwrap();

        assert_eq!(events, []);
        let ledger = context.note_sets.ledger();
        assert!(ledger.contains_nullifier(&operation.inputs[0]).unwrap());
        assert_eq!(ledger.commitment_root(), root);
        let (_, zone) = context.channels.zone(zone_id()).unwrap();
        assert_eq!(
            zone.deposits.get(&operation.op_id()),
            Some(&PendingDeposit {
                value: operation.value,
                intent: operation.intent,
            })
        );
        assert_eq!(zone.deposits.size(), 1);
        assert!(zone.unproven.is_empty());
    }
}
