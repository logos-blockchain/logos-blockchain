use std::num::{NonZeroI128, NonZeroU64};

use lb_cryptarchia_engine::Epoch;
use lb_log_targets::{diagnostic::BLEND_REACHABILITY, ledger};

use crate::config::{EraScheduledConfig, config_for_epoch};

const LOG_TARGET: &str = ledger::cryptarchia::STAKE;

pub const PRECISION: u64 = 1000;

#[derive(Copy, Clone)]
pub struct StakeInference {
    learning_rate: f64,
    min_total_stake_estimate: NonZeroU64,
    slot_activation_coefficient: f64,
    period: u64,
}

impl StakeInference {
    /// The inference closing `epoch`: it measures the block density of `epoch`
    /// with the slot activation coefficient and the period of the era of
    /// `epoch`, and infers the total stake of the epoch after it with the
    /// learning rate and the minimum total stake estimate of the era of that
    /// epoch.
    pub fn after_epoch(eras: &EraScheduledConfig, epoch: Epoch) -> Self {
        let measured = config_for_epoch(eras, epoch);
        let inferred = config_for_epoch(eras, epoch.strict_add(1.into()));
        Self {
            learning_rate: inferred.consensus_config.stake_inference_learning_rate(),
            min_total_stake_estimate: inferred.min_total_stake_estimate,
            slot_activation_coefficient: measured.consensus_config.slot_activation_coeff().as_f64(),
            period: measured.total_stake_inference_period(),
        }
    }

    pub const fn period(&self) -> u64 {
        self.period
    }

    pub fn total_stake_inference<const PRECISION: u64>(
        &self,
        total_stake_estimate: u64,
        measured_block_density: u64,
    ) -> u64 {
        let learning_rate_with_precision: u64 =
            f64::trunc(self.learning_rate * PRECISION as f64) as u64;
        let slot_activation_coefficient_with_precision: i128 =
            (self.slot_activation_coefficient * PRECISION as f64).trunc() as i128;
        let total_stake_estimate_with_precision: i128 =
            i128::from(total_stake_estimate) * i128::from(PRECISION);
        let measured_block_density_with_precision: i128 =
            i128::from(measured_block_density) * i128::from(PRECISION);
        let expected_density_with_precision: i128 =
            i128::from(self.period()) * slot_activation_coefficient_with_precision;
        let density_difference_with_precision: i128 =
            expected_density_with_precision - measured_block_density_with_precision;
        let slot_activation_error_with_precision: i128 = total_stake_estimate_with_precision
            * density_difference_with_precision
            / expected_density_with_precision;
        let correction: i128 = (i128::from(learning_rate_with_precision)
            * slot_activation_error_with_precision)
            / i128::from(PRECISION);
        let new_total_stake_estimate =
            (total_stake_estimate_with_precision - correction) / i128::from(PRECISION);

        tracing::trace!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = "tsi_calculated",
            old_total_stake = total_stake_estimate,
            new_total_stake = new_total_stake_estimate,
            measured_density = measured_block_density,
            expected_density = expected_density_with_precision / i128::from(PRECISION),
            learning_rate = self.learning_rate,
            period = self.period(),
            "TSI update"
        );

        // Never below `MIN_TOTAL_STAKE_ESTIMATE`, whatever the measured
        // density.
        new_total_stake_estimate
            .max(NonZeroI128::from(self.min_total_stake_estimate).get())
            .try_into()
            .expect("After precision it should fit in a u64")
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, num::NonZeroU32, sync::Arc};

    use lb_core::{era::AcceptedForkDigests, sdp::MinStake};
    use lb_groth16::ModulusShift;
    use lb_utils::math::{NonNegativeRatio, PositiveRatio, ProperFraction};

    use super::*;
    use crate::{
        Config,
        mantle::sdp::{ServiceRewardsParameters, rewards::blend},
        test_utils::{FORK_DIGEST, single_era},
    };

    const SECURITY_PARAM: u32 = 10;
    const LEARNING_RATE: f64 = 1f64;

    #[test]
    fn test_total_stake_inference_zero_block_density() {
        let config = Config {
            min_total_stake_estimate: NonZeroU64::new(200).unwrap(),
            ..config(ProperFraction::new(1, 2.try_into().unwrap()).unwrap())
        };
        let inference = StakeInference::after_epoch(&single_era(config), Epoch::genesis());
        let total_stake_estimate = 1000u64;
        let period_block_density = 0u64;

        let result = inference
            .total_stake_inference::<PRECISION>(total_stake_estimate, period_block_density);

        // With no occupied slot and a learning rate of 1 the estimate would
        // drop to 0: it stops at the floor instead.
        assert_eq!(result, 200);
    }

    #[test]
    fn test_total_stake_inference_high_block_density() {
        let config = config(ProperFraction::new(1, 2.try_into().unwrap()).unwrap());
        let inference = StakeInference::after_epoch(&single_era(config), Epoch::genesis());
        let total_stake_estimate = 1000u64;
        let measured_block_density = expected_density(&inference) * 2;

        let result = inference
            .total_stake_inference::<PRECISION>(total_stake_estimate, measured_block_density);

        // total stake should decrease because blocks more than expected were
        // produced
        assert!(
            result > total_stake_estimate,
            "result({result}) must be > total_stake_estimate({total_stake_estimate})"
        );
    }

    #[test]
    fn test_total_stake_inference_exact_block_density() {
        let config = config(ProperFraction::new(1, 2.try_into().unwrap()).unwrap());
        let inference = StakeInference::after_epoch(&single_era(config), Epoch::genesis());
        let total_stake_estimate = 1000u64;
        let measured_block_density = expected_density(&inference);

        let result = inference
            .total_stake_inference::<PRECISION>(total_stake_estimate, measured_block_density);

        // total stake shouldn't change because the measured density matches the
        // expected one
        assert_eq!(result, total_stake_estimate);
    }

    #[test]
    fn test_total_stake_inference_intermediate_block_density() {
        let config = config(ProperFraction::new(1, 2.try_into().unwrap()).unwrap());
        let inference = StakeInference::after_epoch(&single_era(config), Epoch::genesis());
        let total_stake_estimate = 1000u64;
        let measured_block_density = expected_density(&inference) / 2;

        let result = inference
            .total_stake_inference::<PRECISION>(total_stake_estimate, measured_block_density);

        // With intermediate density, result should be between 0 and
        // total_stake_estimate
        assert!(
            result < total_stake_estimate,
            "result({result}) must be < total_stake_estimate({total_stake_estimate})"
        );
    }

    #[test]
    fn test_total_stake_inference_very_high_stake() {
        let config = config(ProperFraction::new(1, 2.try_into().unwrap()).unwrap());
        let inference = StakeInference::after_epoch(&single_era(config), Epoch::genesis());
        let total_stake_estimate = u64::MAX; //maximum stake supported is half
        let measured_block_density = expected_density(&inference) / 2;

        let result = inference
            .total_stake_inference::<PRECISION>(total_stake_estimate, measured_block_density);

        // Should handle large numbers without overflow
        assert!(
            result <= total_stake_estimate,
            "result({result}) must be <= total_stake_estimate({total_stake_estimate})"
        );
    }

    fn config(slot_activation_coeff: ProperFraction) -> Config {
        Config {
            epoch_config: lb_cryptarchia_engine::EpochConfig {
                epoch_stake_distribution_stabilization: 3.try_into().unwrap(),
                epoch_period_nonce_buffer: 3.try_into().unwrap(),
                epoch_period_nonce_stabilization: 4.try_into().unwrap(),
            },
            consensus_config: lb_cryptarchia_engine::Config::new(
                SECURITY_PARAM.try_into().unwrap(),
                slot_activation_coeff,
                LEARNING_RATE.try_into().unwrap(),
                12.try_into().unwrap(),
                4,
            ),
            // Not used in the tests
            sdp_config: crate::mantle::sdp::Config {
                service_params: Arc::new(HashMap::new()),
                service_rewards_params: ServiceRewardsParameters {
                    blend: blend::RewardsParameters {
                        rounds_per_epoch: 10.try_into().unwrap(),
                        message_frequency_per_round: PositiveRatio::new(1, NonZeroU32::MIN)
                            .unwrap(),
                        cover_replication_factor: 0,
                        num_blend_layers: 1.try_into().unwrap(),
                        data_replication_factor: 0,
                        minimum_network_size: 1.try_into().unwrap(),
                        activity_threshold_sensitivity: 1,
                    },
                },
                min_stake: MinStake { threshold: 0 },
            },
            max_transactions: 1024,
            max_transactions_size: 2 * 1024 * 1024,
            max_op_data_size: 2 * 1024 * 1024 * 7 / 8,
            root_window: 1024,
            min_total_stake_estimate: NonZeroU64::MIN,
            channel_withdraw_delay: 86_400.into(),
            execution_market: crate::config::ExecutionMarketConfig {
                max_gas_per_block: crate::config::MaxGasPerBlock::new(3_137_798).unwrap(),
                fee_adjustment_rate: ProperFraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperFraction::new(9, 10.try_into().unwrap()).unwrap(),
            },
            storage_market: crate::config::StorageMarketConfig {
                max_adjustment_factor: ProperFraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperFraction::new(1, 2.try_into().unwrap()).unwrap(),
            },
            block_rewards: crate::config::BlockRewardsConfig::new(
                crate::config::BlockRewardsParameters {
                    max_emission_rate: ProperFraction::new(1, 100.try_into().unwrap()).unwrap(),
                    min_emission_rate: NonNegativeRatio::new(0, 1.try_into().unwrap()),
                    stake_target: ProperFraction::new(3, 10.try_into().unwrap()).unwrap(),
                    pooled_fees_target: NonNegativeRatio::new(1, 1.try_into().unwrap()),
                    stake_deviation_weight: NonNegativeRatio::new(1, 4.try_into().unwrap()),
                    pooled_fees_weight: NonNegativeRatio::new(1, 1.try_into().unwrap()),
                    pooled_fees_window: 120.try_into().unwrap(),
                    blend_share: ProperFraction::new(6, 10.try_into().unwrap()).unwrap(),
                },
                10_000_000_000_000_000_000,
                1.try_into().unwrap(),
                ProperFraction::new(1, 30.try_into().unwrap()).unwrap(),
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

    fn expected_density(inference: &StakeInference) -> u64 {
        (inference.period() as f64 * inference.slot_activation_coefficient).floor() as u64
    }
}
