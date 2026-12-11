use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode, DecodeError};
use lb_groth16::{Fr, serde::serde_fr};
use serde::{Deserialize, Serialize};

use crate::{
    block::BlockNumber,
    events::{TxEvent, TxEventPayload},
    mantle::{
        batch::DeferredZkTransfer,
        channel::{ChannelState, Channels, Error, ZkChannelData},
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
                ChannelId,
                inscribe::{Inscription, serde_inscription},
            },
            zk_transfer::{defer_zk_transfer, preverify_zk_transfer},
        },
        transactions::{
            hash::{TxHash, TxHashView},
            states::{Preverified, Unverified, Verified},
        },
        zk_channel::{PendingDeposit, ZkData},
    },
};

/// `ZK_CHANNEL_DEPOSIT`: deposits value into a ZK channel.
///
/// It spends notes of the ledger note set and creates none: it records a
/// pending deposit of its value and intent under its `op_id`, until a step of
/// the ZK channel mints it.
///
/// The ledger never refunds a deposit: the STF of the ZK channel decides when
/// it takes it in.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, BinaryEncode)]
pub struct ZkChannelDepositOp {
    pub zk_channel: ChannelId,
    /// The ledger notes the deposit spends.
    pub inputs: InputNullifiers,
    /// A root of the ledger note set at one of the last `ROOT_WINDOW` blocks.
    #[serde(with = "serde_fr")]
    pub commitment_merkle_root: Fr,
    /// The excess of the inputs over the deposited value, which pays fees.
    pub excess_value: Value,
    /// The value deposited.
    pub value: Value,
    /// The hash of what the depositor expects from the ZK channel.
    #[serde(with = "serde_fr")]
    pub intent: Fr,
    /// The ZK channel message of the deposit, which `intent` can commit to.
    #[serde(with = "serde_inscription")]
    pub inscription: Inscription,
}

impl BinaryDecode for ZkChannelDepositOp {
    /// The most bytes the era the deposit is decoded under allows its
    /// inscription.
    type Context = u32;

    fn decode<'input>(
        input: &'input [u8],
        max_op_data_size: &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (rest, zk_channel) = ChannelId::decode(input, &())?;
        let (rest, inputs) = InputNullifiers::decode(rest, &())?;
        let (rest, commitment_merkle_root) = Fr::decode(rest, &())?;
        let (rest, excess_value) = Value::decode(rest, &())?;
        let (rest, value) = Value::decode(rest, &())?;
        let (rest, intent) = Fr::decode(rest, &())?;
        let (rest, inscription) = Inscription::decode(rest, &(*max_op_data_size, ()))?;
        Ok((
            rest,
            Self {
                zk_channel,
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

impl ZkChannelDepositOp {
    /// What the inputs cover: the deposited value and the excess value.
    pub fn spent_value(&self) -> Result<Value, Error> {
        self.excess_value
            .checked_add(self.value)
            .ok_or(Error::DepositOverflow)
    }
}

impl OpId for ZkChannelDepositOp {
    fn op_bytes(&self) -> Vec<u8> {
        self.encode_to_vec()
    }
}

impl ProvableOperation for ZkChannelDepositOp {
    type Proof = ZkTransferProof;
    const CODE: u8 = 0x42;
}

impl OpGasCalculator for ZkChannelDepositOp {
    /// What a channel deposit without outputs costs: the Operation, plus the
    /// spend of its notes.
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

pub struct ZkChannelDepositValidationContext<'a> {
    pub channels: &'a Channels,
    pub note_sets: &'a NoteSets,
    pub tx_notes: &'a TxNoteState,
    pub block_number: BlockNumber,
    pub tx_hash_view: &'a TxHashView,
}

pub struct ZkChannelDepositExecutionContext<'a> {
    pub channels: Channels,
    pub note_sets: NoteSets,
    pub tx_notes: &'a mut TxNoteState,
    pub tx_hash: TxHash,
}

impl PreverifiableOperation<StandardMode>
    for SignedOperation<ZkChannelDepositOp, Unverified, StandardMode>
{
    type Context<'a> = ();
    type Error = Error;

    /// The inputs fit the `ZkTransfer` circuit, and the inputs can cover the
    /// deposited value and the excess value together.
    fn preverify(&self, _context: &Self::Context<'_>) -> Result<(), Self::Error> {
        let operation = self.operation();
        preverify_zk_transfer::<Self::Error>(&operation.inputs, 0)?;
        operation.spent_value().map(|_| ())
    }
}

impl VerifiableOperation<StandardMode>
    for SignedOperation<ZkChannelDepositOp, Preverified, StandardMode>
{
    type DeferredProof = DeferredZkTransfer;
    type Context<'a> = ZkChannelDepositValidationContext<'a>;
    type Error = Error;

    /// The ZK channel exists, is not the genesis channel and is of kind
    /// `ZK_CHANNEL`, the inputs are spendable in the ledger note set, and
    /// their owner proves they cover the deposited value and the excess
    /// value, bound to the transaction.
    fn verify(&self, context: &Self::Context<'_>) -> Result<Self::DeferredProof, Self::Error> {
        let operation = self.operation();
        context.channels.zk_channel_data(operation.zk_channel)?;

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
    for SignedOperation<ZkChannelDepositOp, Verified, Mode>
{
    type Context<'a> = ZkChannelDepositExecutionContext<'a>;
    type Error = Error;

    /// The inputs are spent in the ledger note set, and the deposit waits in
    /// the ZK channel under its `op_id`, which an event announces with the
    /// inscription its sequencers build the step from.
    fn execute<'a>(
        &self,
        mut context: Self::Context<'a>,
    ) -> Result<(Self::Context<'a>, Vec<TxEvent>), Self::Error> {
        let operation = self.operation();
        let channel = context.channels.zk_channel_data(operation.zk_channel)?;
        let zk_state = ZkData {
            deposits: channel.zk_state.deposits.insert(
                operation.op_id(),
                PendingDeposit {
                    value: operation.value,
                    intent: operation.intent,
                },
            ),
            ..channel.zk_state.clone()
        };
        let zk_channel = ZkChannelData {
            base: channel.base.clone(),
            zk_state,
        };

        context.note_sets = context.note_sets.execute_transfer(
            context.tx_notes,
            NoteSetIndex::Ledger,
            operation.inputs.as_slice(),
            NoteSetIndex::Ledger,
            &[],
        )?;
        context.channels.channels = context
            .channels
            .channels
            .insert(operation.zk_channel, ChannelState::ZkChannel(zk_channel));
        let events = vec![TxEvent::new(
            context.tx_hash,
            operation.op_id(),
            TxEventPayload::ZkChannelDeposit {
                zk_channel: operation.zk_channel,
                value: operation.value,
                intent: operation.intent,
                inscription: operation.inscription.clone(),
            },
        )];
        Ok((context, events))
    }
}

#[cfg(test)]
mod tests {
    use lb_cryptarchia_engine::Slot;
    use lb_groth16::{AdditiveGroup as _, Field as _};
    use lb_key_management_system_keys::keys::Ed25519Key;

    use super::*;
    use crate::mantle::{
        channel::ChannelKind,
        gas::test_utils::{FixedThresholds, GAS_PROFILE},
        note_set::NoteSetError,
        notes::{NoteCommitment, NoteNullifier},
        ops::{
            channel::{GENESIS_CHANNEL_ID, MsgId, UnverifiedChannelKeys},
            op_proof::samples::SampleProof as _,
        },
        zk_channel::test_utils::{create_zk_channel, sample_config},
    };

    fn zk_channel_id() -> ChannelId {
        ChannelId::from([0x46; 32])
    }

    fn channel_id() -> ChannelId {
        ChannelId::from([1; 32])
    }

    /// A ZK channel and a channel of kind `CHANNEL`, the ledger set holding
    /// commitment 1, recorded at the end of block 0.
    fn state() -> (Channels, NoteSets) {
        let (channels, note_sets) = create_zk_channel(
            Channels::new(),
            NoteSets::new(),
            zk_channel_id(),
            MsgId::root(),
            &sample_config([Ed25519Key::from_bytes(&[15; 32]).public_key()].into()),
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

    /// A deposit of 0x4a to the ZK channel of `state()`, with an excess of
    /// 0x49, spending a note under the ledger root of `state()`.
    fn deposit() -> ZkChannelDepositOp {
        ZkChannelDepositOp {
            zk_channel: zk_channel_id(),
            inputs: [NoteNullifier(Fr::from(2u64))].into(),
            commitment_merkle_root: state().1.ledger().commitment_root(),
            excess_value: 0x49,
            value: 0x4a,
            intent: Fr::from(0x4bu64),
            inscription: Inscription::new_unchecked(b"zone-deposit-inscription".to_vec()),
        }
    }

    fn tx_hash_view() -> TxHashView {
        TxHashView::from(TxHash::from([9u8; 32]))
    }

    fn verify(
        operation: ZkChannelDepositOp,
        channels: &Channels,
        note_sets: &NoteSets,
    ) -> Result<DeferredZkTransfer, Error> {
        SignedOperation::<_, Unverified, StandardMode>::new(operation, ZkTransferProof::sample())
            .into_preverified(&())?
            .verify(&ZkChannelDepositValidationContext {
                channels,
                note_sets,
                tx_notes: &TxNoteState::new(),
                block_number: 1,
                tx_hash_view: &tx_hash_view(),
            })
    }

    /// 1 input and no output cost 26 + 4177 + 1758.
    #[test]
    fn gas_is_that_of_a_channel_deposit_without_outputs() {
        assert_eq!(
            deposit().execution_gas(&GAS_PROFILE, &FixedThresholds(2)),
            Ok(Gas::new(5_961))
        );
    }

    #[test]
    fn preverify_rejects_a_deposit_and_excess_overflowing_a_u64() {
        let operation = ZkChannelDepositOp {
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
    fn verify_rejects_a_channel_and_the_genesis_channel() {
        let (channels, note_sets) = state();
        let on = |zk_channel| ZkChannelDepositOp {
            zk_channel,
            ..deposit()
        };
        assert_eq!(
            verify(on(channel_id()), &channels, &note_sets).unwrap_err(),
            Error::WrongKind {
                channel_id: channel_id(),
                expected: ChannelKind::ZkChannel,
                actual: ChannelKind::Channel,
            }
        );
        assert_eq!(
            verify(on(GENESIS_CHANNEL_ID), &channels, &note_sets).unwrap_err(),
            Error::GenesisChannel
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
    fn execute_spends_the_inputs_and_records_the_deposit_under_its_op_id_with_an_event() {
        let (channels, note_sets) = state();
        let operation = deposit();
        let root = note_sets.ledger().commitment_root();
        let signed: SignedOperation<_, Verified, StandardMode> =
            SignedOperation::new(operation.clone(), ZkTransferProof::sample()).into_state_trusted();
        let mut tx_notes = TxNoteState::new();
        let tx_hash = TxHash::from([9u8; 32]);
        let (context, events) = signed
            .execute(ZkChannelDepositExecutionContext {
                channels,
                note_sets,
                tx_notes: &mut tx_notes,
                tx_hash,
            })
            .unwrap();

        assert_eq!(
            events,
            [TxEvent::new(
                tx_hash,
                operation.op_id(),
                TxEventPayload::ZkChannelDeposit {
                    zk_channel: operation.zk_channel,
                    value: operation.value,
                    intent: operation.intent,
                    inscription: operation.inscription.clone(),
                },
            )]
        );
        let ledger = context.note_sets.ledger();
        assert!(ledger.contains_nullifier(&operation.inputs[0]).unwrap());
        assert_eq!(ledger.commitment_root(), root);
        let zk_channel = &context
            .channels
            .zk_channel_data(zk_channel_id())
            .unwrap()
            .zk_state;
        assert_eq!(
            zk_channel.deposits.get(&operation.op_id()),
            Some(&PendingDeposit {
                value: operation.value,
                intent: operation.intent,
            })
        );
        assert_eq!(zk_channel.deposits.size(), 1);
        assert!(zk_channel.unproven.is_empty());
    }
}
