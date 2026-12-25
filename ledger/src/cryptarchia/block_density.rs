use std::ops::RangeInclusive;

use lb_cryptarchia_engine::{Epoch, Slot, UncleSlots};
use rpds::HashTrieSetSync;

use crate::{
    Config,
    config::{EraScheduledConfig, config_for_epoch},
};

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct BlockDensity {
    period_range: RangeInclusive<Slot>,
    /// The distinct slots occupied by the blocks of the chain and the uncles
    /// they reference, within the period.
    occupied_slots: HashTrieSetSync<Slot>,
}

impl BlockDensity {
    pub fn new(epoch: Epoch, eras: &EraScheduledConfig) -> Self {
        Self::of_epoch_starting_at(
            eras.starting_slot_for_epoch(epoch),
            config_for_epoch(eras, epoch),
        )
    }

    pub fn from_genesis_config(config: &Config) -> Self {
        Self::of_epoch_starting_at(Slot::genesis(), config)
    }

    fn of_epoch_starting_at(first_slot: Slot, config: &Config) -> Self {
        Self {
            period_range: Self::compute_period_range(first_slot, config),
            occupied_slots: HashTrieSetSync::new_sync(),
        }
    }

    /// The range of slots used to compute the block density of the epoch that
    /// starts at `first_slot` under `config`: the slots before the epoch
    /// snapshots the total stake of the next epoch.
    ///
    /// If epoch length is 100 slots, and epoch phases are 3/3/4 slots,
    /// the block density for epoch 2 will be computed during [200, 259],
    /// which is the Stake Distribution Snapshot + Buffer phases of epoch 2.
    fn compute_period_range(first_slot: Slot, config: &Config) -> RangeInclusive<Slot> {
        let snapshot_slot_for_next_epoch = config.next_epoch_snapshot(first_slot);
        let start = snapshot_slot_for_next_epoch
            .checked_sub(config.total_stake_inference_period().get().into())
            .expect("The inference period lies within the epoch.");
        let end = snapshot_slot_for_next_epoch
            .checked_sub(1.into())
            .expect("The snapshot is past the first slot of the epoch.");
        start..=end
    }

    /// Marks the slots occupied by a block and the uncles it references.
    ///
    /// Skipped entirely if the block itself is outside the period, so that
    /// the blocks after the period cannot alter the density with the uncles
    /// they reference, even if the uncles are in the window.
    ///
    /// A slot occupied more than once is counted once.
    pub fn mark_occupied_slots(&mut self, block_slot: Slot, uncle_slots: &UncleSlots) {
        if !self.period_range.contains(&block_slot) {
            return;
        }
        self.occupied_slots.insert_mut(block_slot);
        for uncle_slot in uncle_slots.iter() {
            if self.period_range.contains(uncle_slot) {
                self.occupied_slots.insert_mut(*uncle_slot);
            }
        }
    }

    pub fn current_block_density(&self) -> u64 {
        self.occupied_slots.size() as u64
    }

    #[cfg(test)]
    pub const fn period_range(&self) -> &RangeInclusive<Slot> {
        &self.period_range
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, num::NonZeroU32, sync::Arc};

    use lb_blend_primitives::time::RoundCount;
    use lb_core::{era::AcceptedForkDigests, sdp::MinStake};
    use lb_groth16::ModulusShift;
    use lb_utils::math::{NonNegativeU32Ratio, PositiveU32Ratio, ProperU32Fraction};

    use super::*;
    use crate::{
        mantle::sdp::{ServiceRewardsParameters, rewards::blend::RewardsParameters},
        test_utils::{FORK_DIGEST, single_era},
    };

    #[test]
    fn test_initial_block_density_is_zero() {
        let density = BlockDensity::new(0.into(), &single_era(config()));
        assert_eq!(density.period_range(), &(0.into()..=59.into()));
        assert_eq!(density.current_block_density(), 0);
    }

    #[test]
    fn test_mark_occupied_slots() {
        let mut density = BlockDensity::new(1.into(), &single_era(config()));
        assert_eq!(density.period_range(), &(100.into()..=159.into()));
        density.mark_occupied_slots(Slot::from(100), &UncleSlots::default());
        assert_eq!(density.current_block_density(), 1);
        density.mark_occupied_slots(Slot::from(159), &UncleSlots::default());
        assert_eq!(density.current_block_density(), 2);
        // slot order doesn't matter
        density.mark_occupied_slots(Slot::from(140), &UncleSlots::default());
        assert_eq!(density.current_block_density(), 3);
        // blocks outside the period are ignored
        density.mark_occupied_slots(Slot::from(95), &UncleSlots::default());
        assert_eq!(density.current_block_density(), 3);
        density.mark_occupied_slots(Slot::from(160), &UncleSlots::default());
        assert_eq!(density.current_block_density(), 3);
    }

    #[test]
    fn test_mark_occupied_slots_with_uncles() {
        let mut density = BlockDensity::new(1.into(), &single_era(config()));
        assert_eq!(density.period_range(), &(100.into()..=159.into()));

        // A block and its uncles are marked together.
        density.mark_occupied_slots(
            Slot::from(110),
            &UncleSlots::try_new(vec![Slot::from(105)], 4).unwrap(),
        );
        assert_eq!(density.current_block_density(), 2);

        // A slot occupied more than once is counted once:
        // slot 105 by another uncle, and slot 110 by an uncle of another block.
        density.mark_occupied_slots(
            Slot::from(120),
            &UncleSlots::try_new(vec![Slot::from(105), Slot::from(110)], 4).unwrap(),
        );
        assert_eq!(density.current_block_density(), 3);

        // Uncle slots outside the period are ignored.
        density.mark_occupied_slots(
            Slot::from(130),
            &UncleSlots::try_new(vec![Slot::from(99)], 4).unwrap(),
        );
        assert_eq!(density.current_block_density(), 4);

        // A block outside the period is skipped entirely, even if its uncles
        // are within the period (late references).
        density.mark_occupied_slots(
            Slot::from(160),
            &UncleSlots::try_new(vec![Slot::from(150)], 4).unwrap(),
        );
        assert_eq!(density.current_block_density(), 4);
    }

    fn config() -> Config {
        Config {
            epoch_config: lb_cryptarchia_engine::EpochConfig {
                epoch_stake_distribution_stabilization: 3.try_into().unwrap(),
                epoch_period_nonce_buffer: 3.try_into().unwrap(),
                epoch_period_nonce_stabilization: 4.try_into().unwrap(),
            },
            consensus_config: lb_cryptarchia_engine::Config::new(
                5.try_into().unwrap(),
                lb_cryptarchia_engine::SlotActivationCoeff::new(1, 2.try_into().unwrap()).unwrap(),
                30.try_into().unwrap(),
                5,
                PositiveU32Ratio::ONE,
                12.try_into().unwrap(),
                4,
            )
            .unwrap(),
            // not used in the tests
            sdp_config: crate::mantle::sdp::Config {
                service_params: Arc::new(HashMap::new()),
                service_rewards_params: ServiceRewardsParameters {
                    blend: RewardsParameters {
                        rounds_per_epoch: RoundCount::new(10.try_into().unwrap()),
                        message_frequency_per_round: PositiveU32Ratio::new(1, NonZeroU32::MIN)
                            .unwrap(),
                        cover_replication_factor: 0,
                        num_blend_layers: 3.try_into().unwrap(),
                        minimum_network_size: 1.try_into().unwrap(),
                        data_message_quotas: lb_core::blend::DataMessageQuotas::new(
                            3.try_into().unwrap(),
                            0,
                        )
                        .unwrap(),
                        activity_threshold_sensitivity: 1,
                    },
                },
                min_stake: MinStake { threshold: 1 },
            },
            max_transactions: 1024,
            max_transactions_size: 2 * 1024 * 1024,
            max_op_data_size: 2 * 1024 * 1024 * 7 / 8,
            root_window: 1024,
            channel_withdraw_delay: 86_400.into(),
            execution_market: crate::config::ExecutionMarketConfig {
                max_gas_per_block: crate::config::MaxGasPerBlock::new(3_137_798).unwrap(),
                fee_adjustment_rate: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperU32Fraction::new(9, 10.try_into().unwrap()).unwrap(),
            },
            storage_market: crate::config::StorageMarketConfig {
                max_adjustment_factor: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperU32Fraction::new(1, 2.try_into().unwrap()).unwrap(),
            },
            block_rewards: crate::config::BlockRewardsConfig::new(
                crate::config::BlockRewardsParameters {
                    max_emission_rate: ProperU32Fraction::new(1, 100.try_into().unwrap()).unwrap(),
                    min_emission_rate: NonNegativeU32Ratio::new(0, 1.try_into().unwrap()),
                    stake_target: ProperU32Fraction::new(3, 10.try_into().unwrap()).unwrap(),
                    pooled_fees_target: NonNegativeU32Ratio::new(1, 1.try_into().unwrap()),
                    stake_deviation_weight: NonNegativeU32Ratio::new(1, 4.try_into().unwrap()),
                    pooled_fees_weight: NonNegativeU32Ratio::new(1, 1.try_into().unwrap()),
                    pooled_fees_window: 120.try_into().unwrap(),
                    blend_share: ProperU32Fraction::new(6, 10.try_into().unwrap()).unwrap(),
                },
                10_000_000_000_000_000_000,
                1.try_into().unwrap(),
                ProperU32Fraction::new(1, 30.try_into().unwrap()).unwrap(),
            )
            .unwrap(),
            gas_profile: crate::cryptarchia::tests::GAS_PROFILE,
            pow_config: crate::config::PoWConfig {
                blend: crate::config::BlendPoWConfig {
                    base_difficulty: ModulusShift::new::<19>(),
                    target_transactions_per_block: 1.try_into().unwrap(),
                    max_step: 1.try_into().unwrap(),
                    damping_num: 1.try_into().unwrap(),
                    damping_den_offset: 0,
                },
                reward: crate::cryptarchia::tests::disabled_reward_config(),
            },
            accepted_fork_digests: AcceptedForkDigests::new(vec![FORK_DIGEST]),
        }
    }
}
