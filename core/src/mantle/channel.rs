use std::sync::Arc;

use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_cryptarchia_engine::Slot;
use lb_key_management_system_keys::keys::UnverifiedEd25519PublicKey;
use lb_zktransfer::ZkTransferInputsError;
use serde::{Deserialize, Serialize};

use crate::{
    events::TxEvent,
    mantle::{
        gas::ThresholdSource,
        ledger::verification_mode::GenesisMode,
        note_set::{NoteSetError, NoteSetIndex, NoteSets, TxNoteState},
        notes::NoteNullifier,
        ops::{
            SignedOperation,
            channel::{
                ChannelId, ChannelKeyIndex, GENESIS_CHANNEL_ID, MsgId, UnverifiedChannelKeys,
                inscribe::{InscriptionExecutionContext, InscriptionOp},
            },
        },
        transactions::states::Verified,
        zk_channel::{StfProofError, ZkChannelConfig, ZkChannelKeyError, ZkData},
    },
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Hash, BinaryEncode, BinaryDecode)]
pub struct SlotTimeframe(u32);

impl From<u32> for SlotTimeframe {
    fn from(slot: u32) -> Self {
        Self(slot)
    }
}

impl From<SlotTimeframe> for u32 {
    fn from(slot: SlotTimeframe) -> Self {
        slot.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Hash, BinaryEncode, BinaryDecode)]
pub struct SlotTimeout(u32);

impl From<u32> for SlotTimeout {
    fn from(slot: u32) -> Self {
        Self(slot)
    }
}

impl From<SlotTimeout> for u32 {
    fn from(slot: SlotTimeout) -> Self {
        slot.0
    }
}

// When both are non-zero, the timeout must not exceed the timeframe, otherwise
// the round-robin would move the turn back to an earlier key. A timeout of 0
// passes since it is at most any timeframe.
pub(crate) const fn posting_timeout_within_timeframe(
    posting_timeframe: &SlotTimeframe,
    posting_timeout: &SlotTimeout,
) -> bool {
    posting_timeframe.0 == 0 || posting_timeout.0 <= posting_timeframe.0
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum Error {
    #[error("Invalid parent {parent:?} for channel {channel_id:?}, expected {actual:?}")]
    InvalidParent {
        channel_id: ChannelId,
        parent: [u8; 32],
        actual: [u8; 32],
    },
    #[error("Unauthorized signer {signer:?} for channel {channel_id:?}")]
    UnauthorizedSigner {
        channel_id: ChannelId,
        signer: String,
    },
    #[error("Invalid signer")]
    InvalidSigner,
    #[error("Invalid signature")]
    InvalidSignature,
    #[error(
        "Invalid signature index {index:?} for channel {channel_id:?} which has {sequencers:?} sequencers"
    )]
    InvalidSignatureIndex {
        channel_id: ChannelId,
        sequencers: usize,
        index: ChannelKeyIndex,
    },
    #[error("Channel {channel_id:?} not found")]
    ChannelNotFound { channel_id: ChannelId },
    #[error("The Channel Config isn't well-formed")]
    InvalidChannelConfig,
    #[error(
        "Invalid number of signatures (treshold:?) for channel {channel_id:?}, expected {actual:?}"
    )]
    ThresholdUnmet {
        channel_id: ChannelId,
        threshold: u16,
        actual: usize,
    },
    #[error("No Operation acts on the genesis channel, whose inscriptions are those of Genesis")]
    GenesisChannel,
    #[error("A channel already exists under {id:?}")]
    AlreadyExists { id: ChannelId },
    #[error(transparent)]
    ZkChannelKey(#[from] ZkChannelKeyError),
    #[error("{channel_id:?} is a {actual:?}, the Operation acts on a {expected:?}")]
    WrongKind {
        channel_id: ChannelId,
        expected: ChannelKind,
        actual: ChannelKind,
    },
    #[error(transparent)]
    NoteSet(#[from] NoteSetError),
    #[error(transparent)]
    ZkTransferInputs(#[from] ZkTransferInputsError),
    #[error("The inscription carries {proofs} step proofs for {steps} steps")]
    StepProofCount { steps: usize, proofs: usize },
    #[error("Note {0:?} is consumed by two steps of the inscription")]
    StepDoubleSpend(NoteNullifier),
    #[error("The deposited values overflow a u64")]
    DepositOverflow,
    #[error("The step carries {proofs} transfer proofs for {transfers} transfers")]
    ZkChannelTransferProofCount { transfers: usize, proofs: usize },
    #[error(
        "The step of {zk_channel:?} names {inscription_id:?}, not its oldest unproven inscription"
    )]
    NotOldestInscription {
        zk_channel: ChannelId,
        inscription_id: [u8; 32],
    },
    #[error("The step mints the deposit {0:?} twice")]
    DuplicateDeposit([u8; 32]),
    #[error("The deposit {0:?} is not pending in the ZK channel")]
    DepositNotPending([u8; 32]),
    #[error("Note {0:?} is consumed by two transfers of the step")]
    ZkChannelDoubleSpend(NoteNullifier),
    #[error("The STF slot {stf_slot:?} of the step is after its block slot {block_slot:?}")]
    StfSlotAhead { stf_slot: Slot, block_slot: Slot },
    #[error("The step of {zk_channel:?} carries a next configuration with its current config root")]
    UnchangedZkChannelConfig { zk_channel: ChannelId },
    #[error("The STF proof of the step of {zk_channel:?} is invalid")]
    InvalidStfProof { zk_channel: ChannelId },
    #[error(transparent)]
    StfProof(#[from] StfProofError),
}

impl Error {
    #[must_use]
    pub const fn is_store_failure(&self) -> bool {
        match self {
            Self::NoteSet(err) => err.is_store_failure(),
            Self::InvalidParent { .. }
            | Self::UnauthorizedSigner { .. }
            | Self::InvalidSigner
            | Self::InvalidSignature
            | Self::InvalidSignatureIndex { .. }
            | Self::ChannelNotFound { .. }
            | Self::InvalidChannelConfig
            | Self::ThresholdUnmet { .. }
            | Self::GenesisChannel
            | Self::AlreadyExists { .. }
            | Self::ZkChannelKey(_)
            | Self::WrongKind { .. }
            | Self::ZkTransferInputs(_)
            | Self::StepProofCount { .. }
            | Self::StepDoubleSpend(_)
            | Self::DepositOverflow
            | Self::ZkChannelTransferProofCount { .. }
            | Self::NotOldestInscription { .. }
            | Self::DuplicateDeposit(_)
            | Self::DepositNotPending(_)
            | Self::ZkChannelDoubleSpend(_)
            | Self::StfSlotAhead { .. }
            | Self::UnchangedZkChannelConfig { .. }
            | Self::InvalidStfProof { .. }
            | Self::StfProof(_) => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Channels {
    pub channels: rpds::HashTrieMapSync<ChannelId, ChannelState>,
}

/// The kind of a channel, `CHANNEL` or `ZK_CHANNEL`, fixed at its creation: the
/// variant of its [`ChannelState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChannelKind {
    Channel,
    ZkChannel,
}

/// The state of an entry of [`Channels`], of the kind it was created with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChannelState {
    Channel(ChannelData),
    ZkChannel(ZkChannelData),
}

/// The state of a ZK channel: what every channel keeps, and what only a ZK
/// channel keeps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkChannelData {
    pub base: ChannelData,
    pub zk_state: ZkData,
}

/// The configuration, ordering and sequencing every channel keeps, whatever its
/// kind. The note set of an entry is the one of its id,
/// `NoteSetIndex::Channel(id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelData {
    // We cannot use verified Ed25519 public keys here because genesis creates a channel with a key
    // of all `0`s, which would otherwise fail to deserialize here.
    // Channel Configuration
    pub accredited_keys: Arc<UnverifiedChannelKeys>, // keys.len() <= ChannelKeyIndex::MAX
    pub configuration_threshold: u16,                /* indicating how many keys are required to
                                                      * update
                                                      * the
                                                      * configuration */

    // Message Ordering
    pub tip_message: MsgId,     // last message of the channel
    pub config_tip_hash: MsgId, // last configuration of the channel

    // Decentralized Sequencing
    pub tip_slot: Slot,
    pub tip_sequencer: u16, /* indicating the actual sequencer position in the list of
                             * accredited keys */
    pub tip_sequencer_starting_slot: Slot,
    pub posting_timeframe: SlotTimeframe, // number of slots (0 = infinity)
    pub posting_timeout: SlotTimeout,     // number of slots (0 = no timeout)
}

impl Default for Channels {
    fn default() -> Self {
        Self::new()
    }
}

impl ThresholdSource for Channels {
    fn configuration_threshold(&self, channel: &ChannelId) -> ChannelKeyIndex {
        self.channels
            .get(channel)
            .map_or(0, |state| state.data().configuration_threshold)
    }
}

impl Channels {
    /// The genesis channel, which exists before Genesis with the null key as
    /// its only accredited key and the first channel note set, then the two
    /// genesis inscriptions extending it.
    pub fn from_genesis(
        signed_operations: [SignedOperation<InscriptionOp, Verified, GenesisMode>; 2],
        note_sets: NoteSets,
    ) -> Result<(Self, NoteSets, Vec<TxEvent>), Error> {
        let null_key =
            UnverifiedEd25519PublicKey::from_bytes(&[0; 32]).expect("the null key is 32 bytes");
        let (channels, note_sets) = Self::new().create_channel(
            GENESIS_CHANNEL_ID,
            Slot::default(),
            UnverifiedChannelKeys::from(null_key),
            note_sets,
        );
        // `GenesisTx` checked the genesis channel, the null key, the parent
        // chain and the absence of steps.
        let mut tx_notes = TxNoteState::new();
        let mut context = InscriptionExecutionContext {
            channels,
            note_sets,
            tx_notes: &mut tx_notes,
            block_slot: Slot::default(),
        };
        let mut all_events = Vec::new();
        for signed_operation in signed_operations {
            let (result, events) = signed_operation
                .execute(context)
                .map_err(|(_signed_operation, error)| error)?;
            context = result;
            all_events.extend(events);
        }
        Ok((context.channels, context.note_sets, all_events))
    }

    #[must_use]
    pub fn new() -> Self {
        Self {
            channels: rpds::HashTrieMapSync::new_sync(),
        }
    }

    /// The entry under `id`, of any kind.
    #[must_use]
    pub fn channel_state(&self, id: &ChannelId) -> Option<&ChannelState> {
        self.channels.get(id)
    }

    /// The state of the channel a channel Operation acts on: one that exists,
    /// is not the genesis channel and is of kind `CHANNEL`.
    pub fn channel_data(&self, channel_id: ChannelId) -> Result<&ChannelData, Error> {
        match self.state(channel_id)? {
            ChannelState::Channel(channel) => Ok(channel),
            state @ ChannelState::ZkChannel(_) => Err(Error::WrongKind {
                channel_id,
                expected: ChannelKind::Channel,
                actual: state.kind(),
            }),
        }
    }

    /// The state of the ZK channel a ZK channel Operation acts on: one that
    /// exists, is not the genesis channel and is of kind `ZK_CHANNEL`.
    pub fn zk_channel_data(&self, zk_channel_id: ChannelId) -> Result<&ZkChannelData, Error> {
        match self.state(zk_channel_id)? {
            ChannelState::ZkChannel(zk_channel) => Ok(zk_channel),
            state @ ChannelState::Channel(_) => Err(Error::WrongKind {
                channel_id: zk_channel_id,
                expected: ChannelKind::ZkChannel,
                actual: state.kind(),
            }),
        }
    }

    // The entry an Operation of a user acts on: one that exists and is not the
    // genesis channel.
    fn state(&self, id: ChannelId) -> Result<&ChannelState, Error> {
        if id == GENESIS_CHANNEL_ID {
            return Err(Error::GenesisChannel);
        }
        self.channel_state(&id)
            .ok_or(Error::ChannelNotFound { channel_id: id })
    }

    /// The note set of the channel a channel Operation acts on, see
    /// [`Self::channel_data`].
    pub fn note_set_index(&self, channel_id: ChannelId) -> Result<NoteSetIndex, Error> {
        self.channel_data(channel_id)?;
        Ok(NoteSetIndex::Channel(channel_id))
    }

    /// Creates the channel, with `keys` and a note set of its own, unless it
    /// already exists.
    #[must_use]
    pub fn create_if_not_exists(
        self,
        channel_id: ChannelId,
        block_slot: Slot,
        keys: UnverifiedChannelKeys,
        note_sets: NoteSets,
    ) -> (Self, NoteSets) {
        if self.channel_state(&channel_id).is_some() {
            return (self, note_sets);
        }
        self.create_channel(channel_id, block_slot, keys, note_sets)
    }

    #[must_use]
    pub fn create_channel(
        mut self,
        channel_id: ChannelId,
        block_slot: Slot,
        keys: UnverifiedChannelKeys,
        note_sets: NoteSets,
    ) -> (Self, NoteSets) {
        let note_sets = note_sets.with_channel(channel_id);
        self.channels = self.channels.insert(
            channel_id,
            ChannelState::Channel(ChannelData {
                accredited_keys: Arc::new(keys),
                configuration_threshold: 1,
                tip_message: MsgId::root(),
                config_tip_hash: MsgId::root(),
                tip_slot: block_slot,
                tip_sequencer: 0,
                tip_sequencer_starting_slot: block_slot,
                posting_timeframe: 0.into(),
                posting_timeout: 0.into(),
            }),
        );
        (self, note_sets)
    }

    /// Creates the ZK channel, with a note set of its own, under `config`: the
    /// accredited keys and rotation parameters of the configuration,
    /// `zk_channel` as its ZK channel state, and `parent` as its tip, which
    /// its first inscription names.
    #[must_use]
    pub fn create_zk_channel(
        mut self,
        zk_channel_id: ChannelId,
        block_slot: Slot,
        parent: MsgId,
        config: &ZkChannelConfig,
        zk_state: ZkData,
        note_sets: NoteSets,
    ) -> (Self, NoteSets) {
        let note_sets = note_sets.with_channel(zk_channel_id);
        // Stored unverified, as the keys of every channel are.
        let keys = config.keys.map_ref(|key| key.into_unverified());
        self.channels = self.channels.insert(
            zk_channel_id,
            ChannelState::ZkChannel(ZkChannelData {
                base: ChannelData {
                    accredited_keys: Arc::new(keys),
                    configuration_threshold: 1,
                    tip_message: parent,
                    config_tip_hash: MsgId::root(),
                    tip_slot: block_slot,
                    tip_sequencer: 0,
                    tip_sequencer_starting_slot: block_slot,
                    posting_timeframe: config.posting_timeframe.clone(),
                    posting_timeout: config.posting_timeout.clone(),
                },
                zk_state,
            }),
        );
        (self, note_sets)
    }
}

impl ChannelState {
    #[must_use]
    pub const fn kind(&self) -> ChannelKind {
        match self {
            Self::Channel(_) => ChannelKind::Channel,
            Self::ZkChannel(_) => ChannelKind::ZkChannel,
        }
    }

    /// The configuration, ordering and sequencing of the entry, whatever its
    /// kind.
    #[must_use]
    pub const fn data(&self) -> &ChannelData {
        match self {
            Self::Channel(base) | Self::ZkChannel(ZkChannelData { base, .. }) => base,
        }
    }
}

impl ChannelData {
    /// The key accredited to inscribe at `block_slot`: the one of the
    /// sequencer whose turn it is, see [`Self::round_robin`].
    #[must_use]
    pub fn accredited_key(&self, block_slot: Slot) -> &UnverifiedEd25519PublicKey {
        &self.accredited_keys[self.round_robin(block_slot).0 as usize]
    }

    // Returns the new sequencer index and its starting slot
    #[must_use]
    pub fn round_robin(&self, block_slot: Slot) -> (u16, Slot) {
        let elapsed_slot_since_last_tip = block_slot.saturating_sub(self.tip_slot).into_inner();
        let tip_sequencer_duration = block_slot
            .saturating_sub(self.tip_sequencer_starting_slot)
            .into_inner();
        let posting_timeframe = u64::from(self.posting_timeframe.0);
        let posting_timeout = u64::from(self.posting_timeout.0);
        let num_sequencers = self.accredited_keys.len() as u64; // bounded by ChannelKeyIndex::MAX
        let tip_sequencer = u64::from(self.tip_sequencer);
        let is_timed_out = elapsed_slot_since_last_tip >= posting_timeout && posting_timeout != 0;
        let sequencers_timed_out = elapsed_slot_since_last_tip.checked_div(posting_timeout); // None if posting_timeout == 0
        let timeframe_elapsed = tip_sequencer_duration.checked_div(posting_timeframe); // None if timeframe == 0

        // Timeout-based rotation takes priority when timed out.
        // Falls back to timeframe-based rotation, then to the current
        // sequencer.
        let index = sequencers_timed_out
            .filter(|_| is_timed_out)
            .or(timeframe_elapsed)
            .map_or(self.tip_sequencer, |slot| {
                ((tip_sequencer + slot) % num_sequencers) as u16
            });

        // Starting slot mirrors the same priority.
        let starting_slot = sequencers_timed_out
            .filter(|_| is_timed_out)
            .map(|sequencers_timed_out| {
                self.tip_slot
                    .strict_add((sequencers_timed_out * posting_timeout).into())
            })
            .or_else(|| {
                timeframe_elapsed.map(|timeframe_elapsed| {
                    self.tip_sequencer_starting_slot
                        .strict_add((timeframe_elapsed * posting_timeframe).into())
                })
            })
            .unwrap_or(self.tip_sequencer_starting_slot);
        (index, starting_slot)
    }

    /// The first slot after `slot` at which [`Self::round_robin`] can change
    /// hands. Before the timeout rotation is active: the next timeframe
    /// multiple from the tip sequencer's starting slot, or the slot the
    /// timeout kicks in, whichever comes first. Once it is active only the
    /// timeout grid from the tip slot moves the turn. `None` when neither
    /// period is set.
    #[must_use]
    pub fn next_round_robin_boundary(&self, slot: Slot) -> Option<Slot> {
        let current = slot.into_inner();
        let next_on_grid = |anchor: Slot, period: u32| -> Option<u64> {
            if period == 0 {
                return None;
            }
            let (anchor, period) = (anchor.into_inner(), u64::from(period));
            let periods_elapsed = current.saturating_sub(anchor) / period;
            anchor.checked_add(periods_elapsed.checked_add(1)?.checked_mul(period)?)
        };
        let by_timeout = next_on_grid(self.tip_slot, self.posting_timeout.0);
        let timed_out = self.posting_timeout.0 != 0
            && current.saturating_sub(self.tip_slot.into_inner())
                >= u64::from(self.posting_timeout.0);
        if timed_out {
            return by_timeout.map(Slot::from);
        }
        let by_timeframe = next_on_grid(self.tip_sequencer_starting_slot, self.posting_timeframe.0);
        by_timeframe
            .into_iter()
            .chain(by_timeout)
            .min()
            .map(Slot::from)
    }
}

#[cfg(test)]
mod tests {
    use lb_groth16::Fr;
    use lb_key_management_system_keys::keys::Ed25519Key;

    use super::*;
    use crate::mantle::{
        note_set::{NoteSet, TypedNoteSet},
        zk_channel::{ZkChannelKey, test_utils::sample_key},
    };

    fn test_public_key(seed: u8) -> UnverifiedEd25519PublicKey {
        Ed25519Key::from_bytes(&[seed; 32])
            .public_key()
            .into_unverified()
    }

    fn make_channel(
        tip_slot: u64,
        tip_sequencer: u16,
        tip_sequencer_starting_slot: u64,
        posting_timeframe: u32,
        posting_timeout: u32,
        num_keys: u8,
    ) -> ChannelData {
        ChannelData {
            tip_slot: Slot::new(tip_slot),
            tip_sequencer,
            tip_sequencer_starting_slot: Slot::new(tip_sequencer_starting_slot),
            posting_timeframe: SlotTimeframe(posting_timeframe),
            posting_timeout: SlotTimeout(posting_timeout),
            accredited_keys: UnverifiedChannelKeys::try_from(
                (0..num_keys).map(test_public_key).collect::<Vec<_>>(),
            )
            .unwrap()
            .into(),
            configuration_threshold: 0,
            tip_message: MsgId::root(),
            config_tip_hash: MsgId::root(),
        }
    }

    #[test]
    fn create_channel_gives_each_channel_the_next_note_set() {
        let keys = UnverifiedChannelKeys::from(test_public_key(1));
        let (channels, note_sets) = Channels::new().create_channel(
            GENESIS_CHANNEL_ID,
            Slot::new(3),
            keys.clone(),
            NoteSets::new(),
        );
        let (channels, note_sets) = channels.create_channel(
            ChannelId::from([2u8; 32]),
            Slot::new(3),
            keys.clone(),
            note_sets,
        );

        for channel_id in [GENESIS_CHANNEL_ID, ChannelId::from([2u8; 32])] {
            assert_eq!(
                note_sets
                    .channel(&channel_id)
                    .cloned()
                    .map(TypedNoteSet::into_inner),
                Some(NoteSet::empty())
            );
        }
        assert!(note_sets.channel(&ChannelId::from([3u8; 32])).is_none());
        assert_eq!(
            channels.channel_state(&ChannelId::from([2u8; 32])),
            Some(&ChannelState::Channel(ChannelData {
                accredited_keys: Arc::new(keys),
                configuration_threshold: 1,
                tip_message: MsgId::root(),
                config_tip_hash: MsgId::root(),
                tip_slot: Slot::new(3),
                tip_sequencer: 0,
                tip_sequencer_starting_slot: Slot::new(3),
                posting_timeframe: 0.into(),
                posting_timeout: 0.into(),
            }))
        );
    }

    #[test]
    fn channel_operations_act_on_an_existing_channel_other_than_genesis() {
        let keys = UnverifiedChannelKeys::from(test_public_key(1));
        let channel_id = ChannelId::from([2u8; 32]);
        let zk_channel_id = ChannelId::from([4u8; 32]);
        let (channels, note_sets) = Channels::new().create_channel(
            GENESIS_CHANNEL_ID,
            Slot::new(0),
            keys.clone(),
            NoteSets::new(),
        );
        let (mut channels, _) = channels.create_channel(channel_id, Slot::new(0), keys, note_sets);
        let zk_channel = ChannelState::ZkChannel(ZkChannelData {
            base: channels.channel_data(channel_id).cloned().unwrap(),
            zk_state: ZkData::new(
                ZkChannelKey::new(sample_key()).unwrap(),
                Fr::from(1u64),
                Fr::from(2u64),
            ),
        });
        channels.channels.insert_mut(zk_channel_id, zk_channel);

        assert_eq!(
            channels.note_set_index(channel_id),
            Ok(NoteSetIndex::Channel(channel_id))
        );
        assert_eq!(
            channels.note_set_index(GENESIS_CHANNEL_ID),
            Err(Error::GenesisChannel)
        );
        assert_eq!(
            channels.note_set_index(ChannelId::from([3u8; 32])),
            Err(Error::ChannelNotFound {
                channel_id: ChannelId::from([3u8; 32])
            })
        );
        assert_eq!(
            channels.note_set_index(zk_channel_id),
            Err(Error::WrongKind {
                channel_id: zk_channel_id,
                expected: ChannelKind::Channel,
                actual: ChannelKind::ZkChannel,
            })
        );
    }

    // 1. Infinite timeframe (timeframe=0): sequencer holds indefinitely unless
    //    timed out
    #[test]
    fn infinite_timeframe_no_timeout_stays_forever() {
        let channel = make_channel(100, 2, 80, 0, 0, 5);
        assert_eq!(channel.round_robin(100.into()), (2, 80.into()));
        assert_eq!(channel.round_robin(999_999.into()), (2, 80.into()));
    }

    #[test]
    fn infinite_timeframe_not_yet_timed_out() {
        let channel = make_channel(100, 1, 90, 0, 50, 4);
        assert_eq!(channel.round_robin(130.into()), (1, 90.into()));
    }

    #[test]
    fn infinite_timeframe_timed_out() {
        let channel = make_channel(100, 1, 90, 0, 50, 4);
        assert_eq!(channel.round_robin(150.into()), (2, 150.into()));
    }

    #[test]
    fn infinite_timeframe_multiple_timeouts() {
        let channel = make_channel(100, 1, 90, 0, 50, 4);
        assert_eq!(channel.round_robin(220.into()), (3, 200.into()));
    }

    #[test]
    fn next_boundary_none_without_periods() {
        let channel = make_channel(100, 2, 80, 0, 0, 5);
        assert_eq!(channel.next_round_robin_boundary(100.into()), None);
    }

    #[test]
    fn next_boundary_follows_timeout_grid_from_tip_slot() {
        let channel = make_channel(100, 1, 90, 0, 50, 4);
        assert_eq!(
            channel.next_round_robin_boundary(100.into()),
            Some(150.into())
        );
        assert_eq!(
            channel.next_round_robin_boundary(149.into()),
            Some(150.into())
        );
        assert_eq!(
            channel.next_round_robin_boundary(150.into()),
            Some(200.into())
        );
    }

    #[test]
    fn next_boundary_follows_timeframe_grid_from_starting_slot() {
        let channel = make_channel(100, 0, 95, 10, 0, 3);
        assert_eq!(
            channel.next_round_robin_boundary(100.into()),
            Some(105.into())
        );
        assert_eq!(
            channel.next_round_robin_boundary(105.into()),
            Some(115.into())
        );
    }

    #[test]
    fn next_boundary_ignores_the_timeframe_grid_once_timed_out() {
        // timeframe grid 3, 8, 13, 18, 23, 28, 33; timeout kicks in at 22 and
        // then rotates at 34, 46, ...
        let channel = make_channel(10, 0, 3, 5, 12, 4);
        assert_eq!(
            channel.next_round_robin_boundary(18.into()),
            Some(22.into())
        );
        assert_eq!(
            channel.next_round_robin_boundary(21.into()),
            Some(22.into())
        );
        assert_eq!(
            channel.next_round_robin_boundary(22.into()),
            Some(34.into())
        );
        assert_eq!(
            channel.next_round_robin_boundary(33.into()),
            Some(34.into())
        );
    }

    /// Every reported boundary is the first slot where `round_robin` moves,
    /// and every move is reported by the slot before it.
    #[test]
    fn next_boundary_matches_round_robin_transitions() {
        let channels = [
            make_channel(100, 1, 90, 0, 50, 4),
            make_channel(100, 0, 95, 10, 0, 3),
            make_channel(100, 0, 95, 10, 7, 3),
            make_channel(100, 2, 100, 3, 8, 2),
            make_channel(10, 0, 3, 5, 12, 4),
        ];
        for channel in &channels {
            for slot in 10u64..200 {
                let boundary = channel
                    .next_round_robin_boundary(slot.into())
                    .unwrap()
                    .into_inner();
                let here = channel.round_robin(slot.into());
                for between in slot..boundary {
                    assert_eq!(channel.round_robin(between.into()), here, "slot {between}");
                }
                if channel.round_robin((slot + 1).into()) != here {
                    assert_eq!(boundary, slot + 1, "transition after slot {slot}");
                }
            }
        }
    }

    // 2. Normal timeframe rotation (no timeout triggered)
    #[test]
    fn timeframe_rotation_same_slot_no_advance() {
        let channel = make_channel(100, 0, 100, 10, 0, 3);
        assert_eq!(channel.round_robin(100.into()), (0, 100.into()));
    }

    #[test]
    fn timeframe_rotation_within_first_frame() {
        let channel = make_channel(100, 0, 100, 10, 0, 3);
        assert_eq!(channel.round_robin(105.into()), (0, 100.into()));
    }

    #[test]
    fn timeframe_rotation_exact_boundary() {
        let channel = make_channel(100, 0, 100, 10, 0, 3);
        assert_eq!(channel.round_robin(110.into()), (1, 110.into()));
    }

    #[test]
    fn timeframe_rotation_multiple_frames() {
        let channel = make_channel(100, 0, 100, 10, 0, 4);
        assert_eq!(channel.round_robin(125.into()), (2, 120.into()));
    }

    #[test]
    fn timeframe_rotation_wraps_around() {
        let channel = make_channel(100, 2, 100, 10, 0, 3);
        assert_eq!(channel.round_robin(110.into()), (0, 110.into()));
    }

    #[test]
    fn timeframe_rotation_full_cycle() {
        // 3 keys, 3 rotations => back to the same sequencer
        let channel = make_channel(100, 1, 100, 10, 0, 3);
        assert_eq!(channel.round_robin(130.into()), (1, 130.into()));
    }

    #[test]
    fn timeframe_rotation_starting_slot_offset() {
        let channel = make_channel(100, 0, 95, 10, 0, 3);
        assert_eq!(channel.round_robin(105.into()), (1, 105.into()));
    }

    // 3. Timed out sequencers
    #[test]
    fn timeout_exact_boundary() {
        let channel = make_channel(100, 0, 100, 10, 20, 4);
        assert_eq!(channel.round_robin(120.into()), (1, 120.into()));
    }

    #[test]
    fn timeout_skips_multiple_unresponsive_sequencers() {
        let channel = make_channel(100, 0, 100, 5, 10, 4);
        assert_eq!(channel.round_robin(135.into()), (3, 130.into()));
    }

    #[test]
    fn timeout_wraps_past_end_of_key_list() {
        let channel = make_channel(100, 2, 100, 5, 10, 3);
        assert_eq!(channel.round_robin(120.into()), (1, 120.into()));
    }

    #[test]
    fn timeout_wraps_full_cycle() {
        let channel = make_channel(100, 0, 100, 5, 10, 3);
        assert_eq!(channel.round_robin(130.into()), (0, 130.into()));
    }

    // 4. No timeout (timeout=0)
    #[test]
    fn no_timeout_rotates_by_timeframe_even_after_long_absence() {
        let channel = make_channel(100, 0, 100, 10, 0, 3);
        assert_eq!(channel.round_robin(1100.into()), (1, 1100.into()));
    }

    // 5. Just below the timeout threshold
    #[test]
    fn just_below_timeout_uses_timeframe_branch() {
        let channel = make_channel(100, 0, 100, 10, 20, 4);
        assert_eq!(channel.round_robin(119.into()), (1, 110.into()));
    }

    // 6. Single sequencer
    #[test]
    fn single_key_always_index_zero() {
        let channel = make_channel(100, 0, 100, 10, 20, 1);
        assert_eq!(channel.round_robin(100.into()).0, 0);
        assert_eq!(channel.round_robin(115.into()).0, 0);
        assert_eq!(channel.round_robin(130.into()).0, 0);
    }

    // 7. Two sequencers
    #[test]
    fn two_sequencers_alternate() {
        let channel = make_channel(100, 0, 100, 5, 0, 2);
        assert_eq!(channel.round_robin(100.into()).0, 0);
        assert_eq!(channel.round_robin(104.into()).0, 0);
        assert_eq!(channel.round_robin(105.into()).0, 1);
        assert_eq!(channel.round_robin(109.into()).0, 1);
        assert_eq!(channel.round_robin(110.into()).0, 0);
    }

    // 8. 50 sequencers
    #[test]
    fn fifty_sequencers_rotate_and_wrap() {
        let channel = make_channel(0, 0, 0, 5, 0, 50);

        // After 5 slots => sequencer 1
        assert_eq!(channel.round_robin(5.into()).0, 1);
        // After 5*49 = 245 slots => sequencer 49 (last)
        assert_eq!(channel.round_robin(245.into()).0, 49);
        // After 5*50 = 250 slots => wrap back to 0
        assert_eq!(channel.round_robin(250.into()).0, 0);
        // After 5*73 = 365 slots => (0+73)%50 = 23
        assert_eq!(channel.round_robin(365.into()).0, 23);
    }

    #[test]
    fn fifty_sequencers_cascading_timeouts() {
        let channel = make_channel(1000, 10, 1000, 5, 3, 50);
        assert_eq!(channel.round_robin(1090.into()), (40, 1090.into()));
    }

    // 9. State transition: after timeout, new sequencer gets a fresh baseline
    #[test]
    fn after_timeout_new_sequencer_gets_fresh_starting_slot() {
        let channel = make_channel(110, 1, 110, 15, 10, 3);
        assert_eq!(channel.round_robin(125.into()), (2, 120.into()));
        assert_eq!(channel.round_robin(135.into()), (0, 130.into()));
    }

    // 10. Zero elapsed (block_slot == tip_slot)
    #[test]
    fn zero_elapsed_no_change() {
        let channel = make_channel(100, 3, 95, 10, 20, 5);
        assert_eq!(channel.round_robin(100.into()), (3, 95.into()));
    }
}
