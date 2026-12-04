use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_cryptarchia_engine::Slot;
use lb_groth16::{Fr, serde::serde_fr};
use serde::{Deserialize, Serialize};

use crate::{
    events::TxEvent,
    mantle::{
        channel::{ChannelsAndZones, Error},
        gas::{Gas, GasOverflow, GasProfile, OpGasCalculator, OpGasContext, ZONE_KEY_GAS},
        ledger::{
            ExecutableOperation, PreverifiableOperation, ProvableOperation, VerifiableOperation,
            verification_mode::{StandardMode, VerificationMode},
        },
        note_set::NoteSets,
        ops::{
            NoOpProof, OpId, SignedOperation,
            channel::{L2Id, MsgId},
        },
        transactions::states::{Preverified, Unverified, Verified},
        zone::{ZoneConfig, ZoneKey, ZoneState},
    },
};

/// `ZONE_CREATE`: creates a zone, under an id no channel or zone holds, with
/// its configuration and its initial state root. Anyone can create a zone.
///
/// The creator chooses the parent of the zone, its first tip, which the first
/// `ZONE_INSCRIBE` of the zone names as its parent, so a zone can continue a
/// lineage it already has.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, BinaryEncode, BinaryDecode)]
pub struct ZoneCreateOp {
    pub zone: L2Id,
    pub parent: MsgId,
    pub config: ZoneConfig,
    #[serde(with = "serde_fr")]
    pub state_root: Fr,
}

impl ZoneCreateOp {
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn sample() -> Self {
        use lb_key_management_system_keys::keys::Ed25519Key;

        use crate::mantle::zone::test_utils::sample_key;

        Self {
            zone: L2Id::from([0x40u8; 32]),
            parent: MsgId::from([0x3fu8; 32]),
            config: ZoneConfig {
                keys: [Ed25519Key::from_bytes(&[0x41; 32]).public_key()].into(),
                posting_timeframe: 0x41.into(),
                posting_timeout: 0x42.into(),
                verification_key: sample_key(),
            },
            state_root: Fr::from(0x43u64),
        }
    }
}

impl OpId for ZoneCreateOp {
    fn op_bytes(&self) -> Vec<u8> {
        self.encode_to_vec()
    }
}

impl ProvableOperation for ZoneCreateOp {
    type Proof = NoOpProof;
    const CODE: u8 = 0x40;
}

impl OpGasCalculator for ZoneCreateOp {
    fn execution_gas(
        &self,
        _profile: &GasProfile,
        _context: &impl OpGasContext,
    ) -> Result<Gas, GasOverflow> {
        Ok(ZONE_KEY_GAS)
    }
}

pub struct ZoneCreateValidationContext<'a> {
    pub channels: &'a ChannelsAndZones,
}

pub struct ZoneCreateExecutionContext {
    pub channels: ChannelsAndZones,
    pub note_sets: NoteSets,
    pub block_slot: Slot,
}

impl PreverifiableOperation<StandardMode>
    for SignedOperation<ZoneCreateOp, Unverified, StandardMode>
{
    type Context<'a> = ();
    type Error = Error;

    // The keys of the configuration are non-empty and bounded by their
    // decoding. Every point of the verification key must be on its curve, in
    // its prime order subgroup and not the point at infinity, since an invalid
    // point would make the STF proofs of the zone unsound.
    fn preverify(&self, _context: &Self::Context<'_>) -> Result<(), Self::Error> {
        self.operation().config.verification_key.to_groth16()?;
        Ok(())
    }
}

impl VerifiableOperation<StandardMode>
    for SignedOperation<ZoneCreateOp, Preverified, StandardMode>
{
    type DeferredProof = ();
    type Context<'a> = ZoneCreateValidationContext<'a>;
    type Error = Error;

    // No channel or zone exists under the id of the zone, the null channel
    // included.
    fn verify(&self, context: &Self::Context<'_>) -> Result<Self::DeferredProof, Self::Error> {
        let zone = self.operation().zone;
        if context.channels.channel_state(&zone).is_some() {
            return Err(Error::AlreadyExists { id: zone });
        }
        Ok(())
    }
}

impl<Mode: VerificationMode> ExecutableOperation for SignedOperation<ZoneCreateOp, Verified, Mode> {
    type Context<'a> = ZoneCreateExecutionContext;
    type Error = Error;

    fn execute<'a>(
        &self,
        mut context: Self::Context<'a>,
    ) -> Result<(Self::Context<'a>, Vec<TxEvent>), Self::Error> {
        let operation = self.operation();
        let key = ZoneKey::new(operation.config.verification_key.clone())?;
        let zone = ZoneState::new(key, operation.state_root, operation.config.root());
        (context.channels, context.note_sets) = context.channels.create_zone(
            operation.zone,
            context.block_slot,
            operation.parent,
            &operation.config,
            zone,
            context.note_sets,
        );
        Ok((context, Vec::new()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mantle::{
        channel::L2Kind,
        fixtures::ops::op_values::{ZONE_CREATE, ZONE_CREATE_OP_ID_HEX},
        gas::test_utils::{FixedThresholds, GAS_PROFILE},
        note_set::{NoteSet, TypedNoteSet},
        ops::{
            Op,
            channel::{NULL_CHANNEL_ID, UnverifiedChannelKeys},
            op_proof::samples::SampleProof as _,
        },
        zone::{ZoneKeyError, ZoneVerificationKey, test_utils::sample_key},
    };

    // The channels and zones with a channel under `id`.
    fn with_channel(id: L2Id) -> ChannelsAndZones {
        let keys = UnverifiedChannelKeys::new_unchecked(
            ZoneCreateOp::sample()
                .config
                .keys
                .iter()
                .map(|key| key.into_unverified())
                .collect(),
        );
        ChannelsAndZones::new()
            .create_channel(id, Slot::from(0u64), keys, NoteSets::new())
            .0
    }

    fn preverified(
        operation: ZoneCreateOp,
    ) -> Result<SignedOperation<ZoneCreateOp, Preverified, StandardMode>, Error> {
        SignedOperation::<_, Unverified, StandardMode>::new(operation, NoOpProof::sample())
            .into_preverified(&())
    }

    fn verify(operation: ZoneCreateOp, channels: &ChannelsAndZones) -> Result<(), Error> {
        preverified(operation)?.verify(&ZoneCreateValidationContext { channels })
    }

    #[test]
    fn op_id_is_the_spec_vector() {
        assert_eq!(hex::encode(ZONE_CREATE.op_id()), ZONE_CREATE_OP_ID_HEX);
    }

    #[test]
    fn decode_reads_the_spec_vector() {
        let operation = ZoneCreateOp::sample();
        let decoded = ZoneCreateOp::decode_all(&operation.encode(), &()).unwrap();
        assert_eq!(decoded, operation);
        assert_eq!(Op::ZoneCreate(operation).encode()[0], 0x40);
    }

    #[test]
    fn gas_is_the_zone_key_gas() {
        assert_eq!(
            ZoneCreateOp::sample().execution_gas(&GAS_PROFILE, &FixedThresholds(2)),
            Ok(ZONE_KEY_GAS)
        );
    }

    #[test]
    fn verify_accepts_a_free_id_and_rejects_a_taken_one() {
        let operation = ZoneCreateOp::sample();
        assert_eq!(verify(operation.clone(), &ChannelsAndZones::new()), Ok(()));

        assert_eq!(
            verify(operation.clone(), &with_channel(operation.zone)),
            Err(Error::AlreadyExists { id: operation.zone })
        );
    }

    #[test]
    fn verify_rejects_the_null_channel_which_exists_from_genesis() {
        let channels = with_channel(NULL_CHANNEL_ID);
        let operation = ZoneCreateOp {
            zone: NULL_CHANNEL_ID,
            ..ZoneCreateOp::sample()
        };
        assert_eq!(
            verify(operation, &channels),
            Err(Error::AlreadyExists {
                id: NULL_CHANNEL_ID
            })
        );
    }

    #[test]
    fn preverify_rejects_a_key_point_off_its_curve() {
        // An x of 0 with the flags clear is canonical but not on G1.
        let mut bytes = sample_key().to_bytes();
        bytes[..32].fill(0);
        let mut operation = ZoneCreateOp::sample();
        operation.config.verification_key = ZoneVerificationKey::try_from_bytes(&bytes).unwrap();
        assert_eq!(
            preverified(operation).map(|_| ()),
            Err(Error::ZoneKey(ZoneKeyError::InvalidPoint))
        );
    }

    #[test]
    fn execute_creates_the_zone_with_its_note_set_and_parent_as_its_tip() {
        let operation = ZoneCreateOp::sample();
        let block_slot = Slot::from(7u64);
        let signed: SignedOperation<_, Verified, StandardMode> =
            SignedOperation::new(operation.clone(), NoOpProof::sample()).into_state_trusted();

        let (context, events) = signed
            .execute(ZoneCreateExecutionContext {
                channels: ChannelsAndZones::new(),
                note_sets: NoteSets::new(),
                block_slot,
            })
            .unwrap();

        assert_eq!(events, []);
        let zone = context.channels.channel_state(&operation.zone).unwrap();
        assert_eq!(zone.kind, L2Kind::Zone);
        assert_eq!(zone.tip_message, operation.parent);
        assert_eq!(zone.config_tip_hash, MsgId::root());
        assert_eq!(zone.tip_slot, block_slot);
        assert_eq!(zone.tip_sequencer_starting_slot, block_slot);
        assert_eq!(zone.posting_timeframe, operation.config.posting_timeframe);
        assert_eq!(zone.posting_timeout, operation.config.posting_timeout);
        assert_eq!(zone.accredited_keys.len(), operation.config.keys.len());
        let key = ZoneKey::new(operation.config.verification_key.clone()).unwrap();
        assert_eq!(
            zone.zone,
            Some(ZoneState::new(
                key,
                operation.state_root,
                operation.config.root()
            ))
        );
        assert_eq!(
            context
                .note_sets
                .channel(&operation.zone)
                .cloned()
                .map(TypedNoteSet::into_inner),
            Some(NoteSet::empty())
        );
        assert_eq!(
            context.channels.note_set_index(operation.zone),
            Err(Error::WrongKind {
                channel_id: operation.zone,
                expected: L2Kind::Channel,
                actual: L2Kind::Zone,
            })
        );
    }
}
