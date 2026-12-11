use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode, DecodeError};
use lb_cryptarchia_engine::Slot;
use lb_key_management_system_keys::keys::{Ed25519PublicKey, Ed25519Signature};
use serde::{Deserialize, Serialize};

use crate::{
    events::TxEvent,
    mantle::{
        channel::{ChannelData, ChannelState, Channels, Error, ZkChannelData},
        gas::{Gas, GasOverflow, GasProfile, OpGasCalculator, OpGasContext},
        ledger::{
            ExecutableOperation, PreverifiableOperation, ProvableOperation, VerifiableOperation,
            verification_mode::{StandardMode, VerificationMode},
        },
        ops::{
            OpId, SignedOperation,
            channel::{
                ChannelId, MsgId,
                inscribe::{Inscription, serde_inscription},
            },
        },
        transactions::{
            hash::TxHashView,
            states::{Preverified, Unverified, Verified},
        },
        zk_channel::ZkData,
    },
};

/// `ZK_CHANNEL_INSCRIBE`: writes the data of a state transition to a ZK
/// channel, extending its tip. The inscription joins the unproven inscriptions
/// of the ZK channel, which its steps prove in that order.
///
/// The ledger does not read the data: the STF reads it through the `op_id` of
/// the inscription, which its proof takes as a public input.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, BinaryEncode)]
pub struct ZkChannelInscribeOp {
    pub zk_channel: ChannelId,
    #[serde(with = "serde_inscription")]
    pub inscription: Inscription,
    /// The tip of the ZK channel the inscription extends.
    pub parent: MsgId,
    /// The sequencer on duty, who signs the transaction.
    pub signer: Ed25519PublicKey,
}

impl BinaryDecode for ZkChannelInscribeOp {
    /// The most bytes the era the inscription is decoded under allows it.
    type Context = u32;

    fn decode<'input>(
        input: &'input [u8],
        max_op_data_size: &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (rest, zk_channel) = ChannelId::decode(input, &())?;
        let (rest, inscription) = Inscription::decode(rest, &(*max_op_data_size, ()))?;
        let (rest, parent) = MsgId::decode(rest, &())?;
        let (rest, signer) = Ed25519PublicKey::decode(rest, &())?;
        Ok((
            rest,
            Self {
                zk_channel,
                inscription,
                parent,
                signer,
            },
        ))
    }
}

impl ZkChannelInscribeOp {
    /// The `op_id` of the inscription: the tip it leaves the ZK channel at,
    /// which the next inscription of the ZK channel names as its parent and
    /// the step proving it names in its `inscription_id`.
    #[must_use]
    pub fn id(&self) -> MsgId {
        MsgId::from(self.op_id())
    }
}

impl OpId for ZkChannelInscribeOp {
    fn op_bytes(&self) -> Vec<u8> {
        self.encode_to_vec()
    }
}

impl ProvableOperation for ZkChannelInscribeOp {
    type Proof = Ed25519Signature;
    const CODE: u8 = 0x41;
}

impl OpGasCalculator for ZkChannelInscribeOp {
    // What a channel inscription without steps costs: the Operation and its
    // signature.
    fn execution_gas(
        &self,
        profile: &GasProfile,
        _context: &impl OpGasContext,
    ) -> Result<Gas, GasOverflow> {
        profile.channel_inscribe.checked_add(profile.signature)
    }
}

pub struct ZkChannelInscribePreverificationContext<'a> {
    pub tx_hash_view: &'a TxHashView,
}

pub struct ZkChannelInscribeValidationContext<'a> {
    pub channels: &'a Channels,
    pub block_slot: Slot,
}

pub struct ZkChannelInscribeExecutionContext {
    pub channels: Channels,
    pub block_slot: Slot,
}

impl PreverifiableOperation<StandardMode>
    for SignedOperation<ZkChannelInscribeOp, Unverified, StandardMode>
{
    type Context<'a> = ZkChannelInscribePreverificationContext<'a>;
    type Error = Error;

    // The signer signs the transaction. The inscription fits the era, as its
    // decoding checked.
    fn preverify(&self, context: &Self::Context<'_>) -> Result<(), Self::Error> {
        self.operation()
            .signer
            .verify(context.tx_hash_view.as_bytes(), self.proof())
            .map_err(|_error| Error::InvalidSignature)
    }
}

impl VerifiableOperation<StandardMode>
    for SignedOperation<ZkChannelInscribeOp, Preverified, StandardMode>
{
    type DeferredProof = ();
    type Context<'a> = ZkChannelInscribeValidationContext<'a>;
    type Error = Error;

    // The ZK channel exists, is not the genesis channel and is of kind
    // `ZK_CHANNEL`, the signer is the sequencer the round-robin designates,
    // and the inscription follows the tip of the ZK channel.
    fn verify(&self, context: &Self::Context<'_>) -> Result<Self::DeferredProof, Self::Error> {
        let operation = self.operation();
        let zk_channel = &context.channels.zk_channel_data(operation.zk_channel)?.base;

        if operation.signer.into_unverified() != *zk_channel.accredited_key(context.block_slot) {
            return Err(Error::UnauthorizedSigner {
                channel_id: operation.zk_channel,
                signer: format!("{:?}", operation.signer),
            });
        }

        if operation.parent != zk_channel.tip_message {
            return Err(Error::InvalidParent {
                channel_id: operation.zk_channel,
                parent: operation.parent.into(),
                actual: zk_channel.tip_message.into(),
            });
        }
        Ok(())
    }
}

impl<Mode: VerificationMode> ExecutableOperation
    for SignedOperation<ZkChannelInscribeOp, Verified, Mode>
{
    type Context<'a> = ZkChannelInscribeExecutionContext;
    type Error = Error;

    // The sequencer rotates, the inscription becomes the tip of the ZK channel,
    // and its `op_id` joins the unproven inscriptions with the slot of its
    // block, which its step takes as a public input.
    fn execute<'a>(
        &self,
        mut context: Self::Context<'a>,
    ) -> Result<(Self::Context<'a>, Vec<TxEvent>), Self::Error> {
        let operation = self.operation();
        let channel = context.channels.zk_channel_data(operation.zk_channel)?;
        let (tip_sequencer, tip_sequencer_starting_slot) =
            channel.base.round_robin(context.block_slot);
        let zk_channel = ZkChannelData {
            base: ChannelData {
                tip_message: operation.id(),
                tip_slot: context.block_slot,
                tip_sequencer,
                tip_sequencer_starting_slot,
                ..channel.base.clone()
            },
            zk_state: ZkData {
                unproven: channel
                    .zk_state
                    .unproven
                    .push_back((operation.op_id(), context.block_slot)),
                ..channel.zk_state.clone()
            },
        };
        context.channels.channels = context
            .channels
            .channels
            .insert(operation.zk_channel, ChannelState::ZkChannel(zk_channel));
        Ok((context, Vec::new()))
    }
}

#[cfg(test)]
mod tests {
    use lb_groth16::Fr;
    use lb_key_management_system_keys::keys::Ed25519Key;

    use super::*;
    use crate::mantle::{
        TxHash,
        channel::ChannelKind,
        gas::test_utils::{FixedThresholds, GAS_PROFILE},
        note_set::NoteSets,
        ops::channel::{GENESIS_CHANNEL_ID, UnverifiedChannelKeys, VerifiedChannelKeys},
        zk_channel::{
            ZkChannelKey,
            test_utils::{sample_config, sample_key},
        },
    };

    const SEQUENCER: [u8; 32] = [15; 32];

    /// An inscription of `SEQUENCER` to the ZK channel `[0x44; 32]`, extending
    /// `[0x45; 32]`.
    fn operation() -> ZkChannelInscribeOp {
        ZkChannelInscribeOp {
            zk_channel: ChannelId::from([0x44; 32]),
            inscription: Inscription::new_unchecked(b"zone-inscription".to_vec()),
            parent: MsgId::from([0x45; 32]),
            signer: Ed25519Key::from_bytes(&SEQUENCER).public_key(),
        }
    }

    fn tx_hash_view() -> TxHashView {
        TxHashView::from(TxHash::from([9u8; 32]))
    }

    /// The ZK channel of `operation()`, with its parent as tip and its signer
    /// as the only sequencer, and a channel under `[1; 32]`.
    fn channels() -> Channels {
        channels_with([operation().signer].into())
    }

    /// The ZK channel of `operation()`, with its parent as tip and `keys` as
    /// its sequencers, and a channel under `[1; 32]`.
    fn channels_with(keys: VerifiedChannelKeys) -> Channels {
        let operation = operation();
        let config = sample_config(keys);
        let zk_channel = ZkData::new(
            ZkChannelKey::new(sample_key()).unwrap(),
            Fr::from(0u64),
            config.root(),
        );
        let (channels, note_sets) = Channels::new().create_zk_channel(
            operation.zk_channel,
            Slot::from(0u64),
            operation.parent,
            &config,
            zk_channel,
            NoteSets::new(),
        );
        let keys = UnverifiedChannelKeys::new_unchecked(vec![operation.signer.into_unverified()]);
        channels
            .create_channel(ChannelId::from([1; 32]), Slot::from(0u64), keys, note_sets)
            .0
    }

    fn preverified(
        operation: ZkChannelInscribeOp,
        signer: &Ed25519Key,
    ) -> Result<SignedOperation<ZkChannelInscribeOp, Preverified, StandardMode>, Error> {
        let tx_hash_view = tx_hash_view();
        let signature = signer.sign_payload(tx_hash_view.as_bytes().as_ref());
        SignedOperation::<_, Unverified, StandardMode>::new(operation, signature).into_preverified(
            &ZkChannelInscribePreverificationContext {
                tx_hash_view: &tx_hash_view,
            },
        )
    }

    fn verify(operation: ZkChannelInscribeOp, channels: &Channels) -> Result<(), Error> {
        preverified(operation, &Ed25519Key::from_bytes(&SEQUENCER))?.verify(
            &ZkChannelInscribeValidationContext {
                channels,
                block_slot: Slot::from(1u64),
            },
        )
    }

    fn execute(operation: ZkChannelInscribeOp, channels: Channels, slot: u64) -> Channels {
        let signed: SignedOperation<_, Verified, StandardMode> = SignedOperation::new(
            operation,
            Ed25519Key::from_bytes(&SEQUENCER).sign_payload(b"unchecked"),
        )
        .into_state_trusted();
        let (context, events) = signed
            .execute(ZkChannelInscribeExecutionContext {
                channels,
                block_slot: Slot::from(slot),
            })
            .unwrap();
        assert_eq!(events, []);
        context.channels
    }

    #[test]
    fn gas_is_that_of_a_channel_inscription_without_steps() {
        assert_eq!(
            operation().execution_gas(&GAS_PROFILE, &FixedThresholds(2)),
            GAS_PROFILE
                .channel_inscribe
                .checked_add(GAS_PROFILE.signature)
        );
    }

    #[test]
    fn preverify_rejects_a_signature_by_another_key() {
        assert_eq!(
            preverified(operation(), &Ed25519Key::from_bytes(&[16; 32])).map(|_| ()),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn verify_accepts_the_sequencer_on_duty_extending_the_tip() {
        assert_eq!(verify(operation(), &channels()), Ok(()));
    }

    #[test]
    fn verify_rejects_another_parent() {
        let operation = ZkChannelInscribeOp {
            parent: MsgId::root(),
            ..operation()
        };
        assert!(matches!(
            verify(operation, &channels()),
            Err(Error::InvalidParent { .. })
        ));
    }

    #[test]
    fn verify_rejects_a_signer_the_zk_channel_does_not_accredit() {
        let signer = Ed25519Key::from_bytes(&[16; 32]);
        let operation = ZkChannelInscribeOp {
            signer: signer.public_key(),
            ..operation()
        };
        let result = preverified(operation, &signer).and_then(|signed| {
            signed.verify(&ZkChannelInscribeValidationContext {
                channels: &channels(),
                block_slot: Slot::from(1u64),
            })
        });
        assert!(matches!(result, Err(Error::UnauthorizedSigner { .. })));
    }

    // With a posting timeframe and timeout of 1 slot, each slot after the tip
    // passes the turn to the next sequencer, and an accredited key is refused
    // off its turn.
    #[test]
    fn verify_accepts_only_the_accredited_key_on_duty() {
        let sequencer = Ed25519Key::from_bytes(&SEQUENCER);
        let next = Ed25519Key::from_bytes(&[16; 32]);
        let channels = channels_with([sequencer.public_key(), next.public_key()].into());
        let verify_by = |signer: &Ed25519Key, slot: u64| {
            let operation = ZkChannelInscribeOp {
                signer: signer.public_key(),
                ..operation()
            };
            preverified(operation, signer)?.verify(&ZkChannelInscribeValidationContext {
                channels: &channels,
                block_slot: Slot::from(slot),
            })
        };

        assert_eq!(verify_by(&next, 1), Ok(()));
        assert!(matches!(
            verify_by(&sequencer, 1),
            Err(Error::UnauthorizedSigner { .. })
        ));
        assert_eq!(verify_by(&sequencer, 2), Ok(()));
        assert!(matches!(
            verify_by(&next, 2),
            Err(Error::UnauthorizedSigner { .. })
        ));
    }

    #[test]
    fn verify_rejects_a_channel_the_genesis_channel_and_a_missing_zk_channel() {
        let on = |zk_channel| ZkChannelInscribeOp {
            zk_channel,
            ..operation()
        };
        let channel = ChannelId::from([1; 32]);
        assert_eq!(
            verify(on(channel), &channels()),
            Err(Error::WrongKind {
                channel_id: channel,
                expected: ChannelKind::ZkChannel,
                actual: ChannelKind::Channel,
            })
        );
        assert_eq!(
            verify(on(GENESIS_CHANNEL_ID), &channels()),
            Err(Error::GenesisChannel)
        );
        let missing = ChannelId::from([2; 32]);
        assert_eq!(
            verify(on(missing), &channels()),
            Err(Error::ChannelNotFound {
                channel_id: missing
            })
        );
    }

    #[test]
    fn execute_extends_the_tip_and_queues_each_inscription_with_its_slot() {
        let first = operation();
        let channels = execute(first.clone(), channels(), 3);
        let second = ZkChannelInscribeOp {
            parent: first.id(),
            inscription: Inscription::new_unchecked(b"next".to_vec()),
            ..first
        };
        let channels = execute(second.clone(), channels, 5);

        let channel = channels.zk_channel_data(first.zk_channel).unwrap();
        assert_eq!(channel.base.tip_message, second.id());
        assert_eq!(channel.base.tip_slot, Slot::from(5u64));
        assert_eq!(
            channel
                .zk_state
                .unproven
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            [
                (first.op_id(), Slot::from(3u64)),
                (second.op_id(), Slot::from(5u64))
            ]
        );
        assert!(channel.zk_state.deposits.is_empty());
    }
}
