use lb_cryptarchia_engine::{Epoch, Slot};
use lb_key_management_system_keys::keys::UnverifiedEd25519PublicKey;
use rpds::HashTrieMapSync;

use crate::{
    block::BlockNumber,
    crypto::Hash,
    mantle::{
        VerificationError,
        channel::ChannelsAndZones,
        ledger::{Declarations, ProviderIndex},
        note_set::{NoteSets, TxNoteState},
        ops::{
            channel::{ChannelKeyIndex, L2Id},
            pow::{PowNullifier, PowReward, PowSlotWindows, PowTarget},
            sdp::SdpError,
        },
    },
    sdp::{ActivityMetadata, Declaration, DeclarationId, MinStake, ServiceType},
};

pub trait OperationVerificationHelper {
    fn get_channels(&self) -> &ChannelsAndZones;

    fn get_note_sets(&self) -> &NoteSets;

    /// The buffers and roots the previous Operations of the transaction left.
    fn get_tx_notes(&self) -> &TxNoteState;

    fn get_block_number(&self) -> BlockNumber;

    fn get_declarations_by_service(
        &self,
        service: ServiceType,
    ) -> Result<&Declarations, VerificationError>;

    fn get_declarations_by_id(
        &self,
        id: &DeclarationId,
    ) -> Result<&Declarations, VerificationError>;

    fn get_provider_index_by_service(
        &self,
        service: ServiceType,
    ) -> Result<&ProviderIndex, VerificationError>;

    fn get_declaration_by_id(&self, id: &DeclarationId) -> Result<&Declaration, VerificationError> {
        self.get_declarations_by_id(id)?
            .get(id)
            .ok_or(VerificationError::SDPVerificationError(
                SdpError::DeclarationNotFound(*id),
            ))
    }

    /// Checks the activity an active message from `declaration` reports in
    /// `metadata` against the rewards of the declaration's service, which
    /// record it when the message is executed.
    fn check_activity(
        &self,
        declaration: &Declaration,
        metadata: &ActivityMetadata,
    ) -> Result<(), SdpError>;

    fn get_min_stake(&self) -> &MinStake;

    fn get_epoch(&self) -> Epoch;

    fn get_block_slot(&self) -> Slot;

    fn get_key_from_channel_at_index(
        &self,
        channel_id: &L2Id,
        key_index: &ChannelKeyIndex,
    ) -> Result<UnverifiedEd25519PublicKey, VerificationError>;

    // `PoW` claim validation inputs, one per
    // [`ClaimPoWRewardVerificationContext`] field. The current block slot comes
    // from [`Self::get_block_slot`].
    //
    // [`ClaimPoWRewardVerificationContext`]: crate::mantle::ops::pow::ClaimPoWRewardVerificationContext

    /// `d_reward`: the reward difficulty a puzzle ticket must be strictly
    /// below.
    fn get_pow_reward_difficulty(&self) -> PowTarget;

    /// Nullifiers of already-claimed `PoW` solutions.
    fn get_pow_nullifiers(&self) -> &HashTrieMapSync<PowNullifier, Slot>;

    /// `sigma_e`: reward amount per claim for the current epoch.
    fn get_epoch_pow_reward(&self) -> PowReward;

    /// `R_PoW`: current balance of the `PoW` reward pool.
    fn get_pow_reward_pool(&self) -> PowReward;

    /// Slots of the blocks a claim may anchor to, keyed by block hash;
    /// used for the window-of-acceptance check.
    fn get_blocks_slot(&self) -> HashTrieMapSync<Hash, Slot>;

    /// Acceptance window, in slots, of the claims anchored to the blocks of
    /// each era.
    fn get_pow_slot_windows(&self) -> PowSlotWindows;
}

#[cfg(test)]
pub mod test_utils {
    use std::collections::HashMap;

    use lb_cryptarchia_engine::{Epoch, Slot};
    use lb_key_management_system_keys::keys::UnverifiedEd25519PublicKey;
    use rpds::HashTrieMapSync;

    use crate::{
        block::BlockNumber,
        crypto::Hash,
        mantle::{
            VerificationError,
            channel::ChannelsAndZones,
            ledger::{Declarations, ProviderIndex},
            note_set::{NoteSets, TxNoteState},
            ops::{
                channel::{ChannelKeyIndex, L2Id},
                pow::{
                    PowNullifier, PowReward, PowSlotWindows, PowTarget, test_utils::slot_windows,
                },
                sdp::SdpError,
            },
            transactions::OperationVerificationHelper,
        },
        sdp::{ActivityMetadata, Declaration, DeclarationId, MinStake, ServiceType},
    };

    pub struct TestOperationVerificationHelper {
        channels: ChannelsAndZones,
        keys: HashMap<(L2Id, ChannelKeyIndex), UnverifiedEd25519PublicKey>,
        note_sets: NoteSets,
        tx_notes: TxNoteState,
        block_number: BlockNumber,
        declarations: Declarations,
        provider_index: ProviderIndex,
        min_stake: MinStake,
        epoch: Epoch,
        block_slot: Slot,
        pow_reward_difficulty: PowTarget,
        pow_nullifiers: HashTrieMapSync<PowNullifier, Slot>,
        epoch_pow_reward: PowReward,
        pow_reward_pool: PowReward,
        blocks_slot: HashTrieMapSync<Hash, Slot>,
        pow_slot_windows: PowSlotWindows,
    }

    impl TestOperationVerificationHelper {
        #[must_use]
        pub fn new(
            channels: ChannelsAndZones,
            keys: impl IntoIterator<Item = ((L2Id, ChannelKeyIndex), UnverifiedEd25519PublicKey)>,
        ) -> Self {
            Self {
                channels,
                keys: keys.into_iter().collect(),
                note_sets: NoteSets::new(),
                tx_notes: TxNoteState::new(),
                block_number: 0,
                declarations: Declarations::new_sync(),
                provider_index: ProviderIndex::new_sync(),
                min_stake: MinStake { threshold: 0 },
                epoch: Epoch::from(0u32),
                block_slot: Slot::from(0u64),
                pow_reward_difficulty: PowTarget::default(),
                pow_nullifiers: HashTrieMapSync::new_sync(),
                epoch_pow_reward: 0,
                pow_reward_pool: 0,
                blocks_slot: HashTrieMapSync::new_sync(),
                pow_slot_windows: slot_windows(100, []),
            }
        }

        #[must_use]
        pub const fn with_block_slot(mut self, slot: Slot) -> Self {
            self.block_slot = slot;
            self
        }

        #[must_use]
        pub const fn with_pow_reward_difficulty(mut self, difficulty: PowTarget) -> Self {
            self.pow_reward_difficulty = difficulty;
            self
        }

        #[must_use]
        pub const fn with_pow_rewards(
            mut self,
            epoch_pow_reward: PowReward,
            pow_reward_pool: PowReward,
        ) -> Self {
            self.epoch_pow_reward = epoch_pow_reward;
            self.pow_reward_pool = pow_reward_pool;
            self
        }

        #[must_use]
        pub fn with_pow_nullifiers(
            mut self,
            nullifiers: HashTrieMapSync<PowNullifier, Slot>,
        ) -> Self {
            self.pow_nullifiers = nullifiers;
            self
        }

        #[must_use]
        pub const fn with_epoch(mut self, epoch: Epoch) -> Self {
            self.epoch = epoch;
            self
        }

        #[must_use]
        pub fn with_blocks_slot(
            mut self,
            blocks_slot: impl IntoIterator<Item = (Hash, Slot)>,
        ) -> Self {
            self.blocks_slot = blocks_slot.into_iter().collect();
            self
        }

        #[must_use]
        pub fn with_note_sets(mut self, note_sets: NoteSets) -> Self {
            self.note_sets = note_sets;
            self
        }

        #[must_use]
        pub fn with_tx_notes(mut self, tx_notes: TxNoteState) -> Self {
            self.tx_notes = tx_notes;
            self
        }

        #[must_use]
        pub const fn with_block_number(mut self, block_number: BlockNumber) -> Self {
            self.block_number = block_number;
            self
        }
    }

    impl OperationVerificationHelper for TestOperationVerificationHelper {
        fn get_channels(&self) -> &ChannelsAndZones {
            &self.channels
        }

        fn get_note_sets(&self) -> &NoteSets {
            &self.note_sets
        }

        fn get_tx_notes(&self) -> &TxNoteState {
            &self.tx_notes
        }

        fn get_block_number(&self) -> BlockNumber {
            self.block_number
        }

        fn get_declarations_by_service(
            &self,
            _service: ServiceType,
        ) -> Result<&Declarations, VerificationError> {
            Ok(&self.declarations)
        }

        fn get_declarations_by_id(
            &self,
            _id: &DeclarationId,
        ) -> Result<&Declarations, VerificationError> {
            Ok(&self.declarations)
        }

        fn get_provider_index_by_service(
            &self,
            _service: ServiceType,
        ) -> Result<&ProviderIndex, VerificationError> {
            Ok(&self.provider_index)
        }

        fn get_declaration_by_id(
            &self,
            id: &DeclarationId,
        ) -> Result<&Declaration, VerificationError> {
            self.declarations
                .get(id)
                .ok_or(VerificationError::SDPVerificationError(
                    SdpError::DeclarationNotFound(*id),
                ))
        }

        fn check_activity(
            &self,
            _declaration: &Declaration,
            _metadata: &ActivityMetadata,
        ) -> Result<(), SdpError> {
            Ok(())
        }

        fn get_min_stake(&self) -> &MinStake {
            &self.min_stake
        }

        fn get_epoch(&self) -> Epoch {
            self.epoch
        }

        fn get_block_slot(&self) -> Slot {
            self.block_slot
        }

        fn get_key_from_channel_at_index(
            &self,
            channel_id: &L2Id,
            key_index: &ChannelKeyIndex,
        ) -> Result<UnverifiedEd25519PublicKey, VerificationError> {
            self.keys.get(&(*channel_id, *key_index)).copied().ok_or(
                VerificationError::KeyNotFound {
                    channel_id: *channel_id,
                    key_index: *key_index,
                },
            )
        }

        fn get_pow_reward_difficulty(&self) -> PowTarget {
            self.pow_reward_difficulty
        }

        fn get_pow_nullifiers(&self) -> &HashTrieMapSync<PowNullifier, Slot> {
            &self.pow_nullifiers
        }

        fn get_epoch_pow_reward(&self) -> PowReward {
            self.epoch_pow_reward
        }

        fn get_pow_reward_pool(&self) -> PowReward {
            self.pow_reward_pool
        }

        fn get_blocks_slot(&self) -> HashTrieMapSync<Hash, Slot> {
            self.blocks_slot.clone()
        }

        fn get_pow_slot_windows(&self) -> PowSlotWindows {
            self.pow_slot_windows.clone()
        }
    }
}
