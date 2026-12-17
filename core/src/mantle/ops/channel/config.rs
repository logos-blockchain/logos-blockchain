use std::{num::NonZero, sync::Arc};

use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_cryptarchia_engine::Slot;
#[cfg(any(test, feature = "test-utils"))]
use lb_key_management_system_keys::keys::Ed25519Key;
use serde::{Deserialize, Serialize};

use super::{ChannelId, GENESIS_CHANNEL_ID, MsgId};
use crate::{
    events::TxEvent,
    mantle::{
        Value,
        channel::{
            ChannelKind, ChannelState, Channels, Error, SlotTimeframe, SlotTimeout,
            posting_timeout_within_timeframe,
        },
        gas::{Gas, GasOverflow, GasProfile, OpGasCalculator, OpGasContext},
        ledger::{
            ExecutableOperation, PreverifiableOperation, ProvableOperation, VerifiableOperation,
            verification_mode::{StandardMode, VerificationMode},
        },
        note_set::NoteSets,
        ops::{
            OpId, SignedOperation,
            channel::{UnverifiedChannelKeys, VerifiedChannelKeys},
        },
        transactions::{
            hash::TxHashView,
            states::{Preverified, Unverified, Verified},
        },
    },
    proofs::channel_multi_sig_proof::ChannelMultiSigProof,
};

/// A channel configuration.
///
/// Only a well-formed configuration can be built: the threshold is non-zero and
/// does not exceed the number of accredited keys, which also keeps the key set
/// non-empty, and the posting timeout does not exceed the posting timeframe
/// when both are non-zero. [`Self::new`] checks this, and so do the canonical
/// decoding and the serde deserialization.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, BinaryEncode, BinaryDecode)]
#[serde(try_from = "ChannelConfigFields")]
#[decode(try_from = "ChannelConfigFields")]
pub struct ChannelConfigOp {
    channel: ChannelId,
    parent: MsgId,
    // This op is not used in genesis, so we can force channel updates to only use valid (e.g.,
    // non-weak) public keys.
    keys: VerifiedChannelKeys,
    posting_timeframe: SlotTimeframe,
    posting_timeout: SlotTimeout,
    configuration_threshold: NonZero<u16>,
}

impl ChannelConfigOp {
    /// Builds a channel configuration.
    ///
    /// Returns [`Error::InvalidChannelConfig`] if the configuration threshold
    /// exceeds the number of accredited keys, or if the posting timeout exceeds
    /// the posting timeframe while both are non-zero.
    pub fn new(
        channel: ChannelId,
        parent: MsgId,
        keys: VerifiedChannelKeys,
        posting_timeframe: SlotTimeframe,
        posting_timeout: SlotTimeout,
        configuration_threshold: NonZero<u16>,
    ) -> Result<Self, Error> {
        // The configuration threshold must be reachable with the accredited
        // keys, otherwise the channel would be locked out of any future
        // reconfiguration.
        if usize::from(configuration_threshold.get()) > keys.len() {
            return Err(Error::InvalidChannelConfig);
        }
        if !posting_timeout_within_timeframe(&posting_timeframe, &posting_timeout) {
            return Err(Error::InvalidChannelConfig);
        }
        Ok(Self {
            channel,
            parent,
            keys,
            posting_timeframe,
            posting_timeout,
            configuration_threshold,
        })
    }

    #[must_use]
    pub const fn channel(&self) -> ChannelId {
        self.channel
    }

    #[must_use]
    pub const fn parent(&self) -> MsgId {
        self.parent
    }

    #[must_use]
    pub const fn keys(&self) -> &VerifiedChannelKeys {
        &self.keys
    }

    #[must_use]
    pub const fn posting_timeframe(&self) -> &SlotTimeframe {
        &self.posting_timeframe
    }

    #[must_use]
    pub const fn posting_timeout(&self) -> &SlotTimeout {
        &self.posting_timeout
    }

    #[must_use]
    pub const fn configuration_threshold(&self) -> NonZero<u16> {
        self.configuration_threshold
    }

    /// The `op_id` of the operation: the configuration tip it leaves its
    /// channel at, which the next configuration of the channel names as its
    /// parent.
    #[must_use]
    pub fn id(&self) -> MsgId {
        MsgId(self.op_id())
    }

    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn sample() -> Self {
        Self {
            channel: ChannelId::from([7u8; 32]),
            parent: MsgId::root(),
            keys: [
                Ed25519Key::from_bytes(&[8; 32]).public_key(),
                Ed25519Key::from_bytes(&[9; 32]).public_key(),
            ]
            .into(),
            posting_timeframe: SlotTimeframe::from(11u32),
            posting_timeout: SlotTimeout::from(10u32),
            configuration_threshold: NonZero::new(2).unwrap(),
        }
    }
}

/// The fields of a [`ChannelConfigOp`] as they are read. Deserializing and
/// decoding both build the configuration from them with
/// [`ChannelConfigOp::new`], so both reject what it rejects.
///
/// Public only because the codec of [`ChannelConfigOp`] names it: its fields
/// keep it from being built outside this crate.
#[derive(Debug, Eq, PartialEq, Deserialize, BinaryDecode)]
#[serde(rename = "ChannelConfigOp")]
pub struct ChannelConfigFields {
    pub(crate) channel: ChannelId,
    pub(crate) parent: MsgId,
    pub(crate) keys: VerifiedChannelKeys,
    pub(crate) posting_timeframe: SlotTimeframe,
    pub(crate) posting_timeout: SlotTimeout,
    pub(crate) configuration_threshold: NonZero<u16>,
}

impl TryFrom<ChannelConfigFields> for ChannelConfigOp {
    type Error = Error;

    fn try_from(
        ChannelConfigFields {
            channel,
            parent,
            keys,
            posting_timeframe,
            posting_timeout,
            configuration_threshold,
        }: ChannelConfigFields,
    ) -> Result<Self, Self::Error> {
        Self::new(
            channel,
            parent,
            keys,
            posting_timeframe,
            posting_timeout,
            configuration_threshold,
        )
    }
}

pub struct ChannelConfigValidationContext<'a> {
    pub channels: &'a Channels,
    pub tx_hash_view: &'a TxHashView,
}

pub struct ChannelConfigExecutionContext {
    pub channels: Channels,
    pub note_sets: NoteSets,
    pub block_slot: Slot,
}

impl OpId for ChannelConfigOp {
    fn op_bytes(&self) -> Vec<u8> {
        self.encode_to_vec()
    }
}

impl ProvableOperation for ChannelConfigOp {
    type Proof = ChannelMultiSigProof;
    const CODE: u8 = 0x10;
}

impl OpGasCalculator for ChannelConfigOp {
    // The Operation, plus one signature check per key the threshold in force
    // requires.
    fn execution_gas(
        &self,
        profile: &GasProfile,
        thresholds: &impl OpGasContext,
    ) -> Result<Gas, GasOverflow> {
        profile
            .signature
            .checked_mul(Value::from(
                thresholds.configuration_threshold(&self.channel),
            ))?
            .checked_add(profile.channel_config)
    }
}

impl PreverifiableOperation<StandardMode>
    for SignedOperation<ChannelConfigOp, Unverified, StandardMode>
{
    type Context<'a> = ();
    type Error = Error;

    fn preverify(&self, _context: &Self::Context<'_>) -> Result<(), Self::Error> {
        // Nothing to check: an ill-formed configuration cannot be built or
        // decoded.
        Ok(())
    }
}

impl VerifiableOperation<StandardMode>
    for SignedOperation<ChannelConfigOp, Preverified, StandardMode>
{
    type DeferredProof = ();
    type Context<'a> = ChannelConfigValidationContext<'a>;
    type Error = Error;

    fn verify(&self, context: &Self::Context<'_>) -> Result<Self::DeferredProof, Self::Error> {
        let operation = self.operation();
        let proof = self.proof();

        // Check that the indexes are unique and there is the same number of
        // proof and index. This is enforced by the proof structure that
        // enforces it.

        // The genesis channel only takes the genesis inscriptions
        if operation.channel == GENESIS_CHANNEL_ID {
            return Err(Error::GenesisChannel);
        }

        if let Some(state) = context.channels.channel_state(&operation.channel) {
            // A configuration configures a channel, never a ZK channel
            let ChannelState::Channel(channel) = state else {
                return Err(Error::WrongKind {
                    channel_id: operation.channel,
                    expected: ChannelKind::Channel,
                    actual: state.kind(),
                });
            };

            // Check the configuration extends the last configuration of the
            // channel
            if operation.parent != channel.config_tip_hash {
                return Err(Error::InvalidParent {
                    channel_id: operation.channel,
                    parent: operation.parent.into(),
                    actual: channel.config_tip_hash.into(),
                });
            }

            // Check there is enough signatures
            let signatures = proof.signatures();
            if signatures.len() != channel.configuration_threshold as usize {
                return Err(Error::ThresholdUnmet {
                    channel_id: operation.channel,
                    threshold: channel.configuration_threshold,
                    actual: proof.signatures().len(),
                });
            }

            // Check the signatures. Don't defer this because ed25519
            // verification is cheap.
            for (index, signature) in signatures {
                if channel
                    .accredited_keys
                    .get(*index as usize)
                    .ok_or_else(|| Error::InvalidSignatureIndex {
                        channel_id: operation.channel,
                        sequencers: channel.accredited_keys.len(),
                        index: *index,
                    })?
                    .verify(context.tx_hash_view.as_bytes(), signature)
                    .is_err()
                {
                    return Err(Error::InvalidSignature);
                }
            }
        } else {
            // Checked that the parent is ZERO because channel doesn't exist
            if operation.parent != MsgId::root() {
                return Err(Error::InvalidParent {
                    channel_id: operation.channel,
                    parent: operation.parent.into(),
                    actual: MsgId::root().into(),
                });
            }

            // No key is accredited yet, so the threshold to verify against is 0
            let signatures = proof.signatures();
            if !signatures.is_empty() {
                return Err(Error::ThresholdUnmet {
                    channel_id: operation.channel,
                    threshold: 0,
                    actual: signatures.len(),
                });
            }
        }

        Ok(())
    }
}

impl<Mode: VerificationMode> ExecutableOperation
    for SignedOperation<ChannelConfigOp, Verified, Mode>
{
    type Context<'a> = ChannelConfigExecutionContext;
    type Error = Error;

    fn execute<'a>(
        &self,
        mut context: Self::Context<'a>,
    ) -> Result<(Self::Context<'a>, Vec<TxEvent>), Self::Error> {
        let operation = self.operation();

        // if the channel doesn't exist, create it otherwise just update the
        // config
        let keys = UnverifiedChannelKeys::new_unchecked(
            operation.keys.iter().map(|k| k.into_unverified()).collect(),
        );
        (context.channels, context.note_sets) = context.channels.create_if_not_exists(
            operation.channel,
            context.block_slot,
            keys.clone(),
            context.note_sets,
        );
        let Some(ChannelState::Channel(channel)) =
            context.channels.channels.get_mut(&operation.channel)
        else {
            unreachable!("the channel exists once created, and verification rejects a ZK channel");
        };
        channel.accredited_keys = Arc::new(keys);
        channel.configuration_threshold = operation.configuration_threshold.get();
        channel.tip_sequencer = 0;
        channel.tip_sequencer_starting_slot = context.block_slot;
        channel.posting_timeframe = operation.posting_timeframe.clone();
        channel.posting_timeout = operation.posting_timeout.clone();
        channel.tip_slot = context.block_slot;
        channel.config_tip_hash = operation.id();
        Ok((context, Vec::new()))
    }
}

#[cfg(test)]
mod tests {
    use lb_binary_codec::{
        bincode::{DeserializeOp as _, SerializeOp as _},
        canonical::{DecodeError, decode_fixture_hex},
    };

    use super::*;
    use crate::mantle::{
        TxHash,
        channel::ChannelData,
        fixtures::ops::op_values::CHANNEL_CONFIG_PAYLOAD_HEX,
        gas::test_utils::{FixedThresholds, GAS_PROFILE},
        note_set::{NoteSet, TypedNoteSet},
        ops::channel::verification::test_utils::create_channel_multi_sig_proof,
        transactions::tx_list::signed_ops::test_utils::{
            make_channel_state, make_zk_channel_state,
        },
    };

    fn channels(
        channel_id: ChannelId,
        configuration_threshold: u16,
        keys: UnverifiedChannelKeys,
    ) -> Channels {
        let mut channels = Channels::new();
        channels.channels.insert_mut(
            channel_id,
            ChannelState::Channel(ChannelData {
                configuration_threshold,
                ..make_channel_state(Some(keys))
            }),
        );
        channels
    }

    fn preverified(
        operation: ChannelConfigOp,
        proof: ChannelMultiSigProof,
    ) -> SignedOperation<ChannelConfigOp, Preverified, StandardMode> {
        SignedOperation::<_, Unverified, StandardMode>::new(operation, proof)
            .into_preverified(&())
            .expect("preverify accepts a well-formed configuration")
    }

    fn genesis_config_op(channel: ChannelId) -> ChannelConfigOp {
        ChannelConfigOp {
            channel,
            parent: MsgId::root(),
            keys: Ed25519Key::from_bytes(&[1; 32]).public_key().into(),
            posting_timeframe: 0.into(),
            posting_timeout: 0.into(),
            configuration_threshold: NonZero::<u16>::MIN,
        }
    }

    // Audit #136: nothing constrained this proof, so the same block id could
    // carry two bodies priced differently.
    #[test]
    fn genesis_config_rejects_a_non_empty_proof() {
        let op = genesis_config_op(ChannelId::from([1u8; 32]));
        let tx_hash = TxHash::from([7u8; 32]);
        let tx_hash_view = TxHashView::new(tx_hash);
        let context = ChannelConfigValidationContext {
            channels: &Channels::new(),
            tx_hash_view: &tx_hash_view,
        };
        let signer = Ed25519Key::from_bytes(&[2; 32]);
        let proof = create_channel_multi_sig_proof(&tx_hash, &[&signer]);
        let signed_operation = SignedOperation::<_, Unverified, StandardMode>::new(op, proof)
            .into_preverified(&())
            .unwrap();

        assert!(matches!(
            signed_operation.verify(&context),
            Err(Error::ThresholdUnmet {
                threshold: 0,
                actual: 1,
                ..
            })
        ));
    }

    #[test]
    fn genesis_config_accepts_an_empty_proof() {
        let op = genesis_config_op(ChannelId::from([1u8; 32]));
        let tx_hash_view = TxHashView::new(TxHash::from([7u8; 32]));
        let context = ChannelConfigValidationContext {
            channels: &Channels::new(),
            tx_hash_view: &tx_hash_view,
        };
        let proof = ChannelMultiSigProof::empty();
        let signed_operation = SignedOperation::<_, Unverified, StandardMode>::new(op, proof)
            .into_preverified(&())
            .unwrap();

        assert!(signed_operation.verify(&context).is_ok());
    }

    #[test]
    fn verify_rejects_the_genesis_channel() {
        let op = genesis_config_op(GENESIS_CHANNEL_ID);
        let tx_hash_view = TxHashView::new(TxHash::from([7u8; 32]));
        let context = ChannelConfigValidationContext {
            channels: &Channels::new(),
            tx_hash_view: &tx_hash_view,
        };
        let signed_operation =
            SignedOperation::<_, Unverified, StandardMode>::new(op, ChannelMultiSigProof::empty())
                .into_preverified(&())
                .unwrap();

        assert_eq!(
            signed_operation.verify(&context),
            Err(Error::GenesisChannel)
        );
    }

    #[test]
    fn verify_rejects_a_zk_channel() {
        let op = genesis_config_op(ChannelId::from([1u8; 32]));
        let mut channels = Channels::new();
        channels.channels.insert_mut(
            op.channel,
            ChannelState::ZkChannel(make_zk_channel_state(make_channel_state(None))),
        );
        let tx_hash_view = TxHashView::new(TxHash::from([7u8; 32]));
        let context = ChannelConfigValidationContext {
            channels: &channels,
            tx_hash_view: &tx_hash_view,
        };
        let channel_id = op.channel;
        let signed_operation =
            SignedOperation::<_, Unverified, StandardMode>::new(op, ChannelMultiSigProof::empty())
                .into_preverified(&())
                .unwrap();

        assert_eq!(
            signed_operation.verify(&context),
            Err(Error::WrongKind {
                channel_id,
                expected: ChannelKind::Channel,
                actual: ChannelKind::ZkChannel,
            })
        );
    }

    fn with_keys_and_configuration_threshold(
        keys: VerifiedChannelKeys,
        configuration_threshold: u16,
    ) -> Result<ChannelConfigOp, Error> {
        let sample = ChannelConfigOp::sample();
        ChannelConfigOp::new(
            sample.channel,
            sample.parent,
            keys,
            sample.posting_timeframe,
            sample.posting_timeout,
            NonZero::new(configuration_threshold).unwrap(),
        )
    }

    fn with_configuration_threshold(
        configuration_threshold: u16,
    ) -> Result<ChannelConfigOp, Error> {
        with_keys_and_configuration_threshold(
            ChannelConfigOp::sample().keys,
            configuration_threshold,
        )
    }

    #[test]
    fn new_rejects_an_empty_accredited_key_set() {
        assert_eq!(
            with_keys_and_configuration_threshold(VerifiedChannelKeys::new_unchecked(vec![]), 1),
            Err(Error::InvalidChannelConfig)
        );
    }

    #[test]
    fn new_rejects_a_configuration_threshold_above_the_key_count() {
        assert_eq!(
            with_configuration_threshold(3),
            Err(Error::InvalidChannelConfig)
        );
    }

    #[test]
    fn new_accepts_a_configuration_threshold_up_to_the_key_count() {
        for configuration_threshold in [1, 2] {
            let operation = with_configuration_threshold(configuration_threshold).unwrap();
            assert_eq!(
                operation.configuration_threshold().get(),
                configuration_threshold
            );
        }
    }

    fn with_posting(
        posting_timeframe: u32,
        posting_timeout: u32,
    ) -> Result<ChannelConfigOp, Error> {
        let sample = ChannelConfigOp::sample();
        ChannelConfigOp::new(
            ChannelId::from([0u8; 32]),
            sample.parent,
            sample.keys,
            posting_timeframe.into(),
            posting_timeout.into(),
            sample.configuration_threshold,
        )
    }

    #[test]
    fn new_rejects_a_posting_timeout_above_the_posting_timeframe() {
        assert_eq!(with_posting(10, 11), Err(Error::InvalidChannelConfig));
        for (posting_timeframe, posting_timeout) in [(10, 10), (0, 11), (10, 0), (0, 0)] {
            assert!(with_posting(posting_timeframe, posting_timeout).is_ok());
        }
    }

    /// The fixture encoding with its trailing threshold replaced.
    fn encoding_with_threshold(configuration_threshold: u16) -> Vec<u8> {
        let mut encoded = decode_fixture_hex(CHANNEL_CONFIG_PAYLOAD_HEX);
        let threshold = encoded.len() - 2;
        encoded.truncate(threshold);
        encoded.extend_from_slice(&configuration_threshold.to_le_bytes());
        encoded
    }

    #[test]
    fn decode_checks_the_key_count_before_reading_keys() {
        let mut wire = decode_fixture_hex(CHANNEL_CONFIG_PAYLOAD_HEX);
        // The channel and parent IDs precede the two-byte key count.
        wire.truncate(65);
        assert!(matches!(
            ChannelConfigOp::decode_all(&wire, &()),
            Err(DecodeError::UnexpectedEnd { needed: 1, .. })
        ));

        wire[64] = 0;
        wire.push(0);
        assert!(matches!(
            ChannelConfigOp::decode_all(&wire, &()),
            Err(DecodeError::LengthOutOfBounds { len: 0, min: 1, .. })
        ));

        wire[64..66].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(matches!(
            ChannelConfigOp::decode_all(&wire, &()),
            Err(DecodeError::UnexpectedEnd { .. })
        ));
    }

    #[test]
    fn decode_rejects_a_zero_threshold() {
        assert!(matches!(
            ChannelConfigOp::decode_all(&encoding_with_threshold(0), &()),
            Err(DecodeError::InvalidValue { .. })
        ));
    }

    #[test]
    fn decode_rejects_a_configuration_threshold_above_the_key_count() {
        assert!(matches!(
            ChannelConfigOp::decode_all(&encoding_with_threshold(3), &()),
            Err(DecodeError::InvalidValue { .. })
        ));
    }

    #[test]
    fn deserialize_rejects_what_new_rejects() {
        let json = serde_json::to_value(ChannelConfigOp::sample()).unwrap();
        assert_eq!(
            serde_json::from_value::<ChannelConfigOp>(json.clone()).unwrap(),
            ChannelConfigOp::sample()
        );

        for value in [0, 3] {
            let mut invalid = json.clone();
            invalid["configuration_threshold"] = value.into();
            assert!(serde_json::from_value::<ChannelConfigOp>(invalid).is_err());
        }
    }

    #[test]
    fn bincode_deserialize_rejects_a_configuration_threshold_above_the_key_count() {
        let operation = ChannelConfigOp::sample();
        let valid = operation.to_bytes().unwrap();
        assert_eq!(ChannelConfigOp::from_bytes(&valid).unwrap(), operation);

        let invalid = ChannelConfigOp {
            configuration_threshold: NonZero::new(3).unwrap(),
            ..operation
        }
        .to_bytes()
        .unwrap();
        assert!(ChannelConfigOp::from_bytes(&invalid).is_err());
    }

    #[test]
    fn verify_accepts_an_unregistered_channel_without_checking_signatures() {
        let signed_operation = preverified(
            ChannelConfigOp::sample(),
            ChannelMultiSigProof::sample_with_signatures(0),
        );

        assert!(
            signed_operation
                .verify(&ChannelConfigValidationContext {
                    channels: &Channels::new(),
                    tx_hash_view: &TxHashView::from(TxHash::from([9u8; 32])),
                })
                .is_ok()
        );
    }

    #[test]
    fn verify_rejects_a_signature_count_below_the_threshold() {
        let operation = ChannelConfigOp::sample();
        let channel_id = operation.channel;
        let key = Ed25519Key::from_bytes(&[0; 32]);
        let tx_hash = TxHash::from([9u8; 32]);

        let signed_operation =
            preverified(operation, create_channel_multi_sig_proof(&tx_hash, &[&key]));

        assert_eq!(
            signed_operation
                .verify(&ChannelConfigValidationContext {
                    channels: &channels(
                        channel_id,
                        2,
                        UnverifiedChannelKeys::new_unchecked(vec![
                            key.public_key().into_unverified()
                        ])
                    ),
                    tx_hash_view: &TxHashView::from(tx_hash),
                })
                .unwrap_err(),
            Error::ThresholdUnmet {
                channel_id,
                threshold: 2,
                actual: 1,
            }
        );
    }

    #[test]
    fn verify_rejects_a_signature_index_outside_the_accredited_keys() {
        let operation = ChannelConfigOp::sample();
        let channel_id = operation.channel;
        let accredited = Ed25519Key::from_bytes(&[0; 32]);
        let outsider = Ed25519Key::from_bytes(&[1; 32]);
        let tx_hash = TxHash::from([9u8; 32]);

        let signed_operation = preverified(
            operation,
            create_channel_multi_sig_proof(&tx_hash, &[&accredited, &outsider]),
        );

        assert_eq!(
            signed_operation
                .verify(&ChannelConfigValidationContext {
                    channels: &channels(
                        channel_id,
                        2,
                        UnverifiedChannelKeys::new_unchecked(vec![
                            accredited.public_key().into_unverified()
                        ])
                    ),
                    tx_hash_view: &TxHashView::from(tx_hash),
                })
                .unwrap_err(),
            Error::InvalidSignatureIndex {
                channel_id,
                sequencers: 1,
                index: 1,
            }
        );
    }

    #[test]
    fn verify_rejects_a_signature_from_a_key_the_channel_does_not_accredit() {
        let operation = ChannelConfigOp::sample();
        let channel_id = operation.channel;
        let signing_key = Ed25519Key::from_bytes(&[0; 32]);
        let accredited_key = Ed25519Key::from_bytes(&[1; 32]);
        let signed_hash = TxHash::from([9u8; 32]);

        let signed_operation = preverified(
            operation,
            create_channel_multi_sig_proof(&signed_hash, &[&signing_key]),
        );
        let channels = channels(
            channel_id,
            1,
            UnverifiedChannelKeys::new_unchecked(vec![
                accredited_key.public_key().into_unverified(),
            ]),
        );

        assert_eq!(
            signed_operation
                .verify(&ChannelConfigValidationContext {
                    channels: &channels,
                    tx_hash_view: &TxHashView::from(signed_hash),
                })
                .unwrap_err(),
            Error::InvalidSignature
        );
    }

    #[test]
    fn verify_rejects_signatures_over_another_transaction() {
        let operation = ChannelConfigOp::sample();
        let channel_id = operation.channel;
        let key = Ed25519Key::from_bytes(&[0; 32]);
        let signed_hash = TxHash::from([9u8; 32]);
        let other_hash = TxHash::from([10u8; 32]);

        let signed_operation = preverified(
            operation,
            create_channel_multi_sig_proof(&signed_hash, &[&key]),
        );
        let channels = channels(
            channel_id,
            1,
            UnverifiedChannelKeys::new_unchecked(vec![key.public_key().into_unverified()]),
        );

        assert!(
            signed_operation
                .verify(&ChannelConfigValidationContext {
                    channels: &channels,
                    tx_hash_view: &TxHashView::from(signed_hash),
                })
                .is_ok()
        );
        assert_eq!(
            signed_operation
                .verify(&ChannelConfigValidationContext {
                    channels: &channels,
                    tx_hash_view: &TxHashView::from(other_hash),
                })
                .unwrap_err(),
            Error::InvalidSignature
        );
    }

    fn configured_state(operation: &ChannelConfigOp, block_slot: Slot) -> ChannelState {
        ChannelState::Channel(ChannelData {
            accredited_keys: Arc::new(UnverifiedChannelKeys::new_unchecked(
                operation.keys.iter().map(|k| k.into_unverified()).collect(),
            )),
            configuration_threshold: operation.configuration_threshold.get(),
            tip_message: MsgId::root(),
            config_tip_hash: operation.id(),
            tip_slot: block_slot,
            tip_sequencer: 0,
            tip_sequencer_starting_slot: block_slot,
            posting_timeframe: operation.posting_timeframe.clone(),
            posting_timeout: operation.posting_timeout.clone(),
        })
    }

    #[test]
    fn execute_creates_a_channel_the_ledger_does_not_hold_yet() {
        let operation = ChannelConfigOp::sample();
        let channel_id = operation.channel;
        let block_slot = Slot::from(7u64);
        let expected = configured_state(&operation, block_slot);

        let signed_operation: SignedOperation<_, _, StandardMode> =
            SignedOperation::new(operation, ChannelMultiSigProof::sample_with_signatures(1))
                .into_state_trusted();

        let (context, events) = signed_operation
            .execute(ChannelConfigExecutionContext {
                channels: Channels::new(),
                note_sets: NoteSets::new(),
                block_slot,
            })
            .expect("configuring a channel never fails");

        assert_eq!(context.channels.channel_state(&channel_id), Some(&expected));
        assert_eq!(
            context
                .note_sets
                .channel(&channel_id)
                .cloned()
                .map(TypedNoteSet::into_inner),
            Some(NoteSet::empty())
        );
        assert_eq!(events, []);
    }

    #[test]
    fn execute_replaces_every_field_of_an_existing_channel() {
        let operation = ChannelConfigOp::sample();
        let channel_id = operation.channel;
        let block_slot = Slot::from(7u64);
        let expected = configured_state(&operation, block_slot);

        let mut channels = Channels::new();
        channels.channels.insert_mut(
            channel_id,
            ChannelState::Channel(ChannelData {
                tip_sequencer: 5,
                tip_sequencer_starting_slot: Slot::from(1u64),
                tip_slot: Slot::from(2u64),
                configuration_threshold: 99,
                ..make_channel_state(Some(UnverifiedChannelKeys::new_unchecked(vec![
                    Ed25519Key::from_bytes(&[42; 32])
                        .public_key()
                        .into_unverified(),
                ])))
            }),
        );

        let signed_operation: SignedOperation<_, _, StandardMode> =
            SignedOperation::new(operation, ChannelMultiSigProof::sample_with_signatures(1))
                .into_state_trusted();

        let (context, events) = signed_operation
            .execute(ChannelConfigExecutionContext {
                channels,
                note_sets: NoteSets::new(),
                block_slot,
            })
            .expect("configuring a channel never fails");

        assert_eq!(context.channels.channel_state(&channel_id), Some(&expected));
        assert_eq!(events, []);
    }

    #[test]
    fn channel_config_op_execution_gas_scales_with_the_threshold() {
        // 24 + 557 * threshold
        for (threshold, expected) in [(1, 581), (2, 1_138), (3, 1_695)] {
            assert_eq!(
                crate::mantle::OpRef::from(&ChannelConfigOp::sample())
                    .execution_gas(&GAS_PROFILE, &FixedThresholds(threshold)),
                Ok(Gas::new(expected))
            );
        }
    }

    #[test]
    fn channel_config_op_execution_gas_is_its_base_cost_against_an_unknown_channel() {
        assert_eq!(
            ChannelConfigOp::sample().execution_gas(&GAS_PROFILE, &FixedThresholds(0)),
            Ok(Gas::new(24))
        );
    }
}
