use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode, DecodeError};
use lb_cryptarchia_engine::Slot;
use lb_key_management_system_keys::keys::{Ed25519PublicKey, Ed25519Signature};
use serde::{Deserialize, Serialize};

use crate::{
    events::TxEvent,
    mantle::{
        channel::{ChannelsAndZones, Error, L2State},
        gas::{Gas, GasOverflow, GasProfile, OpGasCalculator, OpGasContext},
        ledger::{
            ExecutableOperation, PreverifiableOperation, ProvableOperation, VerifiableOperation,
            verification_mode::{StandardMode, VerificationMode},
        },
        ops::{
            OpId, SignedOperation,
            channel::{
                L2Id, MsgId,
                inscribe::{Inscription, serde_inscription},
                inscription_id,
            },
        },
        transactions::{
            hash::TxHashView,
            states::{Preverified, Unverified, Verified},
        },
        zone::ZoneState,
    },
};

/// `ZONE_INSCRIBE`: writes the data of a state transition to a zone, extending
/// its tip. The inscription joins the unproven inscriptions of the zone, which
/// its steps prove in that order.
///
/// The ledger does not read the data: the STF reads it through the `op_id` of
/// the inscription, which its proof takes as a public input.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, BinaryEncode)]
pub struct ZoneInscribeOp {
    pub zone: L2Id,
    #[serde(with = "serde_inscription")]
    pub inscription: Inscription,
    /// The tip of the zone the inscription extends.
    pub parent: MsgId,
    /// The sequencer on duty, who signs the transaction.
    pub signer: Ed25519PublicKey,
}

impl BinaryDecode for ZoneInscribeOp {
    /// The most bytes the era the inscription is decoded under allows it.
    type Context = u32;

    fn decode<'input>(
        input: &'input [u8],
        max_op_data_size: &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (rest, zone) = L2Id::decode(input, &())?;
        let (rest, inscription) = Inscription::decode(rest, &(*max_op_data_size, ()))?;
        let (rest, parent) = MsgId::decode(rest, &())?;
        let (rest, signer) = Ed25519PublicKey::decode(rest, &())?;
        Ok((
            rest,
            Self {
                zone,
                inscription,
                parent,
                signer,
            },
        ))
    }
}

impl ZoneInscribeOp {
    /// The tip the inscription leaves the zone at, as a channel inscription
    /// does.
    #[must_use]
    pub fn id(&self) -> MsgId {
        inscription_id(&self.encode())
    }

    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn sample() -> Self {
        use crate::mantle::fixtures::ops::op_values::ZONE_INSCRIBE;

        ZONE_INSCRIBE.clone()
    }
}

impl OpId for ZoneInscribeOp {
    fn op_bytes(&self) -> Vec<u8> {
        self.encode_to_vec()
    }
}

impl ProvableOperation for ZoneInscribeOp {
    type Proof = Ed25519Signature;
    const CODE: u8 = 0x41;
}

impl OpGasCalculator for ZoneInscribeOp {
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

pub struct ZoneInscribePreverificationContext<'a> {
    pub tx_hash_view: &'a TxHashView,
}

pub struct ZoneInscribeValidationContext<'a> {
    pub channels: &'a ChannelsAndZones,
    pub block_slot: Slot,
}

pub struct ZoneInscribeExecutionContext {
    pub channels: ChannelsAndZones,
    pub block_slot: Slot,
}

impl PreverifiableOperation<StandardMode>
    for SignedOperation<ZoneInscribeOp, Unverified, StandardMode>
{
    type Context<'a> = ZoneInscribePreverificationContext<'a>;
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
    for SignedOperation<ZoneInscribeOp, Preverified, StandardMode>
{
    type DeferredProof = ();
    type Context<'a> = ZoneInscribeValidationContext<'a>;
    type Error = Error;

    // The zone exists, is not the null channel and is of kind `ZONE`, the
    // signer is the sequencer the round-robin designates, and the inscription
    // follows the tip of the zone.
    fn verify(&self, context: &Self::Context<'_>) -> Result<Self::DeferredProof, Self::Error> {
        let operation = self.operation();
        let (zone, _) = context.channels.zone(operation.zone)?;

        let sequencer = zone.round_robin(context.block_slot).0 as usize;
        if operation.signer.into_unverified() != zone.accredited_keys[sequencer] {
            return Err(Error::UnauthorizedSigner {
                channel_id: operation.zone,
                signer: format!("{:?}", operation.signer),
            });
        }

        if operation.parent != zone.tip_message {
            return Err(Error::InvalidParent {
                channel_id: operation.zone,
                parent: operation.parent.into(),
                actual: zone.tip_message.into(),
            });
        }
        Ok(())
    }
}

impl<Mode: VerificationMode> ExecutableOperation
    for SignedOperation<ZoneInscribeOp, Verified, Mode>
{
    type Context<'a> = ZoneInscribeExecutionContext;
    type Error = Error;

    // The sequencer rotates, the inscription becomes the tip of the zone, and
    // its `op_id` joins the unproven inscriptions with the slot of its block,
    // which its step takes as a public input.
    fn execute<'a>(
        &self,
        mut context: Self::Context<'a>,
    ) -> Result<(Self::Context<'a>, Vec<TxEvent>), Self::Error> {
        let operation = self.operation();
        let (zone, zone_state) = context.channels.zone(operation.zone)?;
        let (tip_sequencer, tip_sequencer_starting_slot) = zone.round_robin(context.block_slot);
        let zone_state = ZoneState {
            unproven: zone_state
                .unproven
                .push_back((operation.op_id(), context.block_slot)),
            ..zone_state.clone()
        };
        let zone = L2State {
            tip_message: operation.id(),
            tip_slot: context.block_slot,
            tip_sequencer,
            tip_sequencer_starting_slot,
            zone: Some(zone_state),
            ..zone.clone()
        };
        context.channels.channels = context.channels.channels.insert(operation.zone, zone);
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
        channel::L2Kind,
        fixtures::ops::op_values::{ZONE_INSCRIBE, ZONE_INSCRIBE_OP_ID_HEX},
        gas::test_utils::{FixedThresholds, GAS_PROFILE},
        note_set::NoteSets,
        ops::{
            channel::{NULL_CHANNEL_ID, UnverifiedChannelKeys},
            zone::create::ZoneCreateOp,
        },
        zone::{ZoneConfig, ZoneKey, test_utils::sample_key},
    };

    const SEQUENCER: [u8; 32] = [15; 32];

    fn tx_hash_view() -> TxHashView {
        TxHashView::from(TxHash::from([9u8; 32]))
    }

    // The channels and zones with the zone of the sample inscription, its
    // parent as tip and the sample signer as its only sequencer, and a channel
    // under `[1; 32]`.
    fn channels() -> ChannelsAndZones {
        let operation = ZoneInscribeOp::sample();
        let config = ZoneConfig {
            keys: [operation.signer].into(),
            ..ZoneCreateOp::sample().config
        };
        let zone = ZoneState::new(
            ZoneKey::new(sample_key()).unwrap(),
            Fr::from(0u64),
            config.root(),
        );
        let (channels, note_sets) = ChannelsAndZones::new().create_zone(
            operation.zone,
            Slot::from(0u64),
            operation.parent,
            &config,
            zone,
            NoteSets::new(),
        );
        let keys = UnverifiedChannelKeys::new_unchecked(vec![operation.signer.into_unverified()]);
        channels
            .create_channel(L2Id::from([1; 32]), Slot::from(0u64), keys, note_sets)
            .0
    }

    fn preverified(
        operation: ZoneInscribeOp,
        signer: &Ed25519Key,
    ) -> Result<SignedOperation<ZoneInscribeOp, Preverified, StandardMode>, Error> {
        let tx_hash_view = tx_hash_view();
        let signature = signer.sign_payload(tx_hash_view.as_bytes().as_ref());
        SignedOperation::<_, Unverified, StandardMode>::new(operation, signature).into_preverified(
            &ZoneInscribePreverificationContext {
                tx_hash_view: &tx_hash_view,
            },
        )
    }

    fn verify(operation: ZoneInscribeOp, channels: &ChannelsAndZones) -> Result<(), Error> {
        preverified(operation, &Ed25519Key::from_bytes(&SEQUENCER))?.verify(
            &ZoneInscribeValidationContext {
                channels,
                block_slot: Slot::from(1u64),
            },
        )
    }

    fn execute(
        operation: ZoneInscribeOp,
        channels: ChannelsAndZones,
        slot: u64,
    ) -> ChannelsAndZones {
        let signed: SignedOperation<_, Verified, StandardMode> = SignedOperation::new(
            operation,
            Ed25519Key::from_bytes(&SEQUENCER).sign_payload(b"unchecked"),
        )
        .into_state_trusted();
        let (context, events) = signed
            .execute(ZoneInscribeExecutionContext {
                channels,
                block_slot: Slot::from(slot),
            })
            .unwrap();
        assert_eq!(events, []);
        context.channels
    }

    #[test]
    fn op_id_is_the_spec_vector() {
        assert_eq!(hex::encode(ZONE_INSCRIBE.op_id()), ZONE_INSCRIBE_OP_ID_HEX);
    }

    #[test]
    fn gas_is_that_of_a_channel_inscription_without_steps() {
        assert_eq!(
            ZoneInscribeOp::sample().execution_gas(&GAS_PROFILE, &FixedThresholds(2)),
            GAS_PROFILE
                .channel_inscribe
                .checked_add(GAS_PROFILE.signature)
        );
    }

    #[test]
    fn preverify_rejects_a_signature_by_another_key() {
        assert_eq!(
            preverified(ZoneInscribeOp::sample(), &Ed25519Key::from_bytes(&[16; 32])).map(|_| ()),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn verify_accepts_the_sequencer_on_duty_extending_the_tip() {
        assert_eq!(verify(ZoneInscribeOp::sample(), &channels()), Ok(()));
    }

    #[test]
    fn verify_rejects_another_parent() {
        let operation = ZoneInscribeOp {
            parent: MsgId::root(),
            ..ZoneInscribeOp::sample()
        };
        assert!(matches!(
            verify(operation, &channels()),
            Err(Error::InvalidParent { .. })
        ));
    }

    #[test]
    fn verify_rejects_a_signer_the_zone_does_not_accredit() {
        let signer = Ed25519Key::from_bytes(&[16; 32]);
        let operation = ZoneInscribeOp {
            signer: signer.public_key(),
            ..ZoneInscribeOp::sample()
        };
        let result = preverified(operation, &signer).and_then(|signed| {
            signed.verify(&ZoneInscribeValidationContext {
                channels: &channels(),
                block_slot: Slot::from(1u64),
            })
        });
        assert!(matches!(result, Err(Error::UnauthorizedSigner { .. })));
    }

    #[test]
    fn verify_rejects_a_channel_the_null_channel_and_a_missing_zone() {
        let on = |zone| ZoneInscribeOp {
            zone,
            ..ZoneInscribeOp::sample()
        };
        let channel = L2Id::from([1; 32]);
        assert_eq!(
            verify(on(channel), &channels()),
            Err(Error::WrongKind {
                channel_id: channel,
                expected: L2Kind::Zone,
                actual: L2Kind::Channel,
            })
        );
        assert_eq!(
            verify(on(NULL_CHANNEL_ID), &channels()),
            Err(Error::NullChannel)
        );
        let missing = L2Id::from([2; 32]);
        assert_eq!(
            verify(on(missing), &channels()),
            Err(Error::ChannelNotFound {
                channel_id: missing
            })
        );
    }

    #[test]
    fn execute_extends_the_tip_and_queues_each_inscription_with_its_slot() {
        let first = ZoneInscribeOp::sample();
        let channels = execute(first.clone(), channels(), 3);
        let second = ZoneInscribeOp {
            parent: first.id(),
            inscription: Inscription::new_unchecked(b"next".to_vec()),
            ..first
        };
        let channels = execute(second.clone(), channels, 5);

        let (zone, zone_state) = channels.zone(first.zone).unwrap();
        assert_eq!(zone.tip_message, second.id());
        assert_eq!(zone.tip_slot, Slot::from(5u64));
        assert_eq!(
            zone_state.unproven.iter().copied().collect::<Vec<_>>(),
            [
                (first.op_id(), Slot::from(3u64)),
                (second.op_id(), Slot::from(5u64))
            ]
        );
        assert!(zone_state.deposits.is_empty());
    }
}
