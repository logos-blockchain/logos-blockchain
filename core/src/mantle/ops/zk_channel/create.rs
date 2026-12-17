use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_cryptarchia_engine::Slot;
use lb_groth16::{Fr, serde::serde_fr};
use serde::{Deserialize, Serialize};

use crate::{
    events::TxEvent,
    mantle::{
        channel::{Channels, Error, posting_timeout_within_timeframe},
        gas::{Gas, GasOverflow, GasProfile, OpGasCalculator, OpGasContext, ZK_CHANNEL_KEY_GAS},
        ledger::{
            ExecutableOperation, PreverifiableOperation, ProvableOperation, VerifiableOperation,
            verification_mode::{StandardMode, VerificationMode},
        },
        note_set::NoteSets,
        ops::{
            NoOpProof, OpId, SignedOperation,
            channel::{ChannelId, MsgId},
        },
        transactions::states::{Preverified, Unverified, Verified},
        zk_channel::{ZkChannelConfig, ZkChannelKey, ZkData},
    },
};

/// `ZK_CHANNEL_CREATE`: creates a ZK channel, under an id no channel or ZK
/// channel holds, with its configuration and its initial state root. Anyone can
/// create a ZK channel.
///
/// The creator chooses the parent of the ZK channel, its first tip, which the
/// first `ZK_CHANNEL_INSCRIBE` of the ZK channel names as its parent, so a ZK
/// channel can continue a lineage it already has.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, BinaryEncode, BinaryDecode)]
pub struct ZkChannelCreateOp {
    pub zk_channel: ChannelId,
    pub parent: MsgId,
    pub config: ZkChannelConfig,
    #[serde(with = "serde_fr")]
    pub state_root: Fr,
}

impl OpId for ZkChannelCreateOp {
    fn op_bytes(&self) -> Vec<u8> {
        self.encode_to_vec()
    }
}

impl ProvableOperation for ZkChannelCreateOp {
    type Proof = NoOpProof;
    const CODE: u8 = 0x40;
}

impl OpGasCalculator for ZkChannelCreateOp {
    fn execution_gas(
        &self,
        _profile: &GasProfile,
        _context: &impl OpGasContext,
    ) -> Result<Gas, GasOverflow> {
        Ok(ZK_CHANNEL_KEY_GAS)
    }
}

pub struct ZkChannelCreateValidationContext<'a> {
    pub channels: &'a Channels,
}

pub struct ZkChannelCreateExecutionContext {
    pub channels: Channels,
    pub note_sets: NoteSets,
    pub block_slot: Slot,
}

impl PreverifiableOperation<StandardMode>
    for SignedOperation<ZkChannelCreateOp, Unverified, StandardMode>
{
    type Context<'a> = ();
    type Error = Error;

    // The keys of the configuration are non-empty and bounded by their
    // decoding. Every point of the verification key must be on its curve, in
    // its prime order subgroup and not the point at infinity, since an invalid
    // point would make the STF proofs of the ZK channel unsound. The posting
    // timeout must not exceed the posting timeframe when both are non-zero.
    fn preverify(&self, _context: &Self::Context<'_>) -> Result<(), Self::Error> {
        let config = &self.operation().config;
        if !posting_timeout_within_timeframe(&config.posting_timeframe, &config.posting_timeout) {
            return Err(Error::InvalidChannelConfig);
        }
        config.verification_key.to_groth16()?;
        Ok(())
    }
}

impl VerifiableOperation<StandardMode>
    for SignedOperation<ZkChannelCreateOp, Preverified, StandardMode>
{
    type DeferredProof = ();
    type Context<'a> = ZkChannelCreateValidationContext<'a>;
    type Error = Error;

    // No channel exists under the id of the ZK channel, the genesis channel
    // included.
    fn verify(&self, context: &Self::Context<'_>) -> Result<Self::DeferredProof, Self::Error> {
        let zk_channel = self.operation().zk_channel;
        if context.channels.channel_state(&zk_channel).is_some() {
            return Err(Error::AlreadyExists { id: zk_channel });
        }
        Ok(())
    }
}

impl<Mode: VerificationMode> ExecutableOperation
    for SignedOperation<ZkChannelCreateOp, Verified, Mode>
{
    type Context<'a> = ZkChannelCreateExecutionContext;
    type Error = Error;

    fn execute<'a>(
        &self,
        mut context: Self::Context<'a>,
    ) -> Result<(Self::Context<'a>, Vec<TxEvent>), Self::Error> {
        let operation = self.operation();
        let key = ZkChannelKey::new(operation.config.verification_key.clone())?;
        let zk_channel = ZkData::new(key, operation.state_root, operation.config.root());
        (context.channels, context.note_sets) = context.channels.create_zk_channel(
            operation.zk_channel,
            context.block_slot,
            operation.parent,
            &operation.config,
            zk_channel,
            context.note_sets,
        );
        Ok((context, Vec::new()))
    }
}

#[cfg(test)]
mod tests {
    use lb_key_management_system_keys::keys::Ed25519Key;

    use super::*;
    use crate::mantle::{
        channel::{ChannelKind, ChannelState, ZkChannelData},
        gas::test_utils::{FixedThresholds, GAS_PROFILE},
        note_set::{NoteSet, TypedNoteSet},
        ops::{
            Op,
            channel::{GENESIS_CHANNEL_ID, UnverifiedChannelKeys},
            op_proof::samples::SampleProof as _,
        },
        zk_channel::{
            ZkChannelKeyError, ZkChannelVerificationKey,
            test_utils::{sample_config, sample_key},
        },
    };

    /// A ZK channel under `[0x40; 32]`, continuing `[0x3f; 32]`, with one
    /// sequencer.
    fn operation() -> ZkChannelCreateOp {
        ZkChannelCreateOp {
            zk_channel: ChannelId::from([0x40; 32]),
            parent: MsgId::from([0x3f; 32]),
            config: sample_config([Ed25519Key::from_bytes(&[0x41; 32]).public_key()].into()),
            state_root: Fr::from(0x43u64),
        }
    }

    // The channels, with a channel of kind `CHANNEL` under `id`.
    fn with_channel(id: ChannelId) -> Channels {
        let keys = UnverifiedChannelKeys::new_unchecked(
            operation()
                .config
                .keys
                .iter()
                .map(|key| key.into_unverified())
                .collect(),
        );
        Channels::new()
            .create_channel(id, Slot::from(0u64), keys, NoteSets::new())
            .0
    }

    fn preverified(
        operation: ZkChannelCreateOp,
    ) -> Result<SignedOperation<ZkChannelCreateOp, Preverified, StandardMode>, Error> {
        SignedOperation::<_, Unverified, StandardMode>::new(operation, NoOpProof::sample())
            .into_preverified(&())
    }

    fn verify(operation: ZkChannelCreateOp, channels: &Channels) -> Result<(), Error> {
        preverified(operation)?.verify(&ZkChannelCreateValidationContext { channels })
    }

    #[test]
    fn decode_reads_what_encode_writes() {
        let operation = operation();
        let decoded = ZkChannelCreateOp::decode_all(&operation.encode(), &()).unwrap();
        assert_eq!(decoded, operation);
        assert_eq!(Op::ZkChannelCreate(operation).encode()[0], 0x40);
    }

    #[test]
    fn gas_is_the_zk_channel_key_gas() {
        assert_eq!(
            operation().execution_gas(&GAS_PROFILE, &FixedThresholds(2)),
            Ok(ZK_CHANNEL_KEY_GAS)
        );
    }

    #[test]
    fn verify_accepts_a_free_id_and_rejects_a_taken_one() {
        let operation = operation();
        assert_eq!(verify(operation.clone(), &Channels::new()), Ok(()));

        assert_eq!(
            verify(operation.clone(), &with_channel(operation.zk_channel)),
            Err(Error::AlreadyExists {
                id: operation.zk_channel
            })
        );
    }

    #[test]
    fn verify_rejects_the_genesis_channel_which_exists_from_genesis() {
        let channels = with_channel(GENESIS_CHANNEL_ID);
        let operation = ZkChannelCreateOp {
            zk_channel: GENESIS_CHANNEL_ID,
            ..operation()
        };
        assert_eq!(
            verify(operation, &channels),
            Err(Error::AlreadyExists {
                id: GENESIS_CHANNEL_ID
            })
        );
    }

    #[test]
    fn preverify_rejects_a_key_point_off_its_curve() {
        // An x of 0 with the flags clear is canonical but not on G1.
        let mut bytes = sample_key().to_bytes();
        bytes[..32].fill(0);
        let mut operation = operation();
        operation.config.verification_key =
            ZkChannelVerificationKey::try_from_bytes(&bytes).unwrap();
        assert_eq!(
            preverified(operation).map(|_| ()),
            Err(Error::ZkChannelKey(ZkChannelKeyError::InvalidPoint))
        );
    }

    #[test]
    fn preverify_rejects_a_posting_timeout_above_the_posting_timeframe() {
        let with_posting = |posting_timeframe: u32, posting_timeout: u32| {
            let mut operation = operation();
            operation.zk_channel = ChannelId::from([0u8; 32]);
            operation.config.posting_timeframe = posting_timeframe.into();
            operation.config.posting_timeout = posting_timeout.into();
            preverified(operation).map(|_| ())
        };
        assert_eq!(with_posting(10, 11), Err(Error::InvalidChannelConfig));
        for (posting_timeframe, posting_timeout) in [(10, 10), (0, 11), (10, 0), (0, 0)] {
            assert_eq!(with_posting(posting_timeframe, posting_timeout), Ok(()));
        }
    }

    #[test]
    fn execute_creates_the_zk_channel_with_its_note_set_and_parent_as_its_tip() {
        let operation = operation();
        let block_slot = Slot::from(7u64);
        let signed: SignedOperation<_, Verified, StandardMode> =
            SignedOperation::new(operation.clone(), NoOpProof::sample()).into_state_trusted();

        let (context, events) = signed
            .execute(ZkChannelCreateExecutionContext {
                channels: Channels::new(),
                note_sets: NoteSets::new(),
                block_slot,
            })
            .unwrap();

        assert_eq!(events, []);
        let Some(ChannelState::ZkChannel(ZkChannelData {
            base,
            zk_state: zk_channel,
        })) = context.channels.channel_state(&operation.zk_channel)
        else {
            panic!("the ZK channel exists, of kind ZK_CHANNEL");
        };
        assert_eq!(base.tip_message, operation.parent);
        assert_eq!(base.config_tip_hash, MsgId::root());
        assert_eq!(base.tip_slot, block_slot);
        assert_eq!(base.tip_sequencer_starting_slot, block_slot);
        assert_eq!(base.posting_timeframe, operation.config.posting_timeframe);
        assert_eq!(base.posting_timeout, operation.config.posting_timeout);
        assert_eq!(base.accredited_keys.len(), operation.config.keys.len());
        let key = ZkChannelKey::new(operation.config.verification_key.clone()).unwrap();
        assert_eq!(
            *zk_channel,
            ZkData::new(key, operation.state_root, operation.config.root())
        );
        assert_eq!(
            context
                .note_sets
                .channel(&operation.zk_channel)
                .cloned()
                .map(TypedNoteSet::into_inner),
            Some(NoteSet::empty())
        );
        assert_eq!(
            context.channels.note_set_index(operation.zk_channel),
            Err(Error::WrongKind {
                channel_id: operation.zk_channel,
                expected: ChannelKind::Channel,
                actual: ChannelKind::ZkChannel,
            })
        );
    }
}
