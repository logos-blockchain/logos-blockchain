use std::num::NonZeroU64;

use lb_cryptarchia_engine::{Epoch, SlotActivationCoeff};
use lb_log_targets::{diagnostic::BLEND_REACHABILITY, ledger};
use lb_utils::math::{NonNegativeU32Ratio, ProperU32Fraction};
use num_bigint::BigUint;

use crate::config::{EraScheduledConfig, config_for_epoch};

const LOG_TARGET: &str = ledger::cryptarchia::STAKE;

#[derive(Copy, Clone)]
pub struct StakeInference {
    learning_rate: ProperU32Fraction,
    slot_activation_coefficient: SlotActivationCoeff,
    period: NonZeroU64,
}

impl StakeInference {
    /// The inference closing `epoch`: it measures the block density of `epoch`
    /// with the slot activation coefficient and the period of the era of
    /// `epoch`, and infers the total stake of the epoch after it with the
    /// learning rate of the era of that epoch.
    pub fn after_epoch(eras: &EraScheduledConfig, epoch: Epoch) -> Self {
        let measured = config_for_epoch(eras, epoch);
        let inferred = config_for_epoch(eras, epoch.strict_add(1.into()));
        Self {
            learning_rate: inferred.consensus_config.stake_inference_learning_rate(),
            slot_activation_coefficient: measured.consensus_config.slot_activation_coeff(),
            period: measured.total_stake_inference_period(),
        }
    }

    /// The estimate of the next epoch, from the estimate `D` of the epoch
    /// measured and the `M` distinct occupied slots counted over its
    /// observation period of `T` slots:
    ///
    /// `min(max(⌊D · ((β_den − β_num) · f_num · T + β_num · f_den · M) /
    /// (β_den · f_num · T)⌋, 1), 2^64 − 1)`
    ///
    /// with `β` the learning rate and `f` the slot activation coefficient. The
    /// correction stands over a single denominator, so that only the last
    /// division rounds. The numerator reaches 193 bits, so it is computed in
    /// unbounded integers.
    pub fn total_stake_inference(
        &self,
        total_stake_estimate: NonZeroU64,
        measured_block_density: u64,
    ) -> NonZeroU64 {
        let NonNegativeU32Ratio {
            numerator: beta_num,
            denominator: beta_den,
        } = self.learning_rate.get();
        let NonNegativeU32Ratio {
            numerator: f_num,
            denominator: f_den,
        } = self.slot_activation_coefficient.ratio();
        // `f_num · T`: the period scaled by the numerator of `f`.
        let scaled_period = BigUint::from(f_num) * self.period.get();
        let numerator = BigUint::from(total_stake_estimate.get())
            * (&scaled_period * beta_den.get().strict_sub(beta_num)
                + BigUint::from(beta_num) * f_den.get() * measured_block_density);
        let denominator = scaled_period * beta_den.get();
        let new_total_stake_estimate = u64::try_from(numerator / denominator)
            .map_or(NonZeroU64::MAX, |estimate| {
                NonZeroU64::new(estimate).unwrap_or(NonZeroU64::MIN)
            });

        tracing::trace!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = "tsi_calculated",
            old_total_stake = total_stake_estimate,
            new_total_stake = new_total_stake_estimate,
            measured_density = measured_block_density,
            learning_rate = ?self.learning_rate.get(),
            slot_activation_coeff = ?self.slot_activation_coefficient.ratio(),
            period = self.period.get(),
            "TSI update"
        );

        new_total_stake_estimate
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, num::NonZeroU32, sync::Arc};

    use lb_blend_primitives::time::RoundCount;
    use lb_core::{era::AcceptedForkDigests, sdp::MinStake};
    use lb_groth16::ModulusShift;
    use lb_utils::math::PositiveU32Ratio;

    use super::*;
    use crate::{
        Config,
        mantle::sdp::{ServiceRewardsParameters, rewards::blend},
        test_utils::{FORK_DIGEST, single_era},
    };

    /// `k`, with the `f` below and the 3/3/4 epoch phases of [`config`], the
    /// reference settings of the specification: a period of `6⌊k/f⌋ = 388,800`
    /// slots, of which `f · PERIOD = 12,960` are expected to be occupied.
    const SECURITY_PARAM: u32 = 2160;
    const SLOT_ACTIVATION_COEFF_DENOMINATOR: u32 = 30;
    const PERIOD: u64 = 388_800;
    const EXPECTED_DENSITY: u64 = 12_960;
    /// An estimate large enough that a correction of it is not lost to the
    /// final division.
    const ESTIMATE: NonZeroU64 = NonZeroU64::new(3_000_000_000_000_000_000).unwrap();

    /// The period and the density it expects, which the cases below are
    /// written against.
    #[test]
    fn the_reference_settings_expect_f_times_the_period_occupied() {
        let inference = inference(rate(9, 10));

        assert_eq!(inference.period.get(), PERIOD);
        assert_eq!(
            inference.period.get() / u64::from(SLOT_ACTIVATION_COEFF_DENOMINATOR),
            EXPECTED_DENSITY
        );
    }

    #[test]
    fn a_period_of_the_expected_density_leaves_the_estimate_unchanged() {
        let inference = inference(rate(9, 10));

        assert_eq!(
            inference.total_stake_inference(ESTIMATE, EXPECTED_DENSITY),
            ESTIMATE
        );
    }

    /// Twice the expected density corrects the estimate by `β` of itself.
    #[test]
    fn a_denser_period_raises_the_estimate_in_proportion() {
        let inference = inference(rate(9, 10));

        assert_eq!(
            inference
                .total_stake_inference(ESTIMATE, EXPECTED_DENSITY * 2)
                .get(),
            ESTIMATE.get() / 10 * 19
        );
    }

    /// An empty period leaves `1 - β` of the estimate. The largest `β` leaves
    /// `1/(2^32 - 1)` of it: `2^32 + 1` of `u64::MAX`.
    #[test]
    fn an_empty_period_leaves_a_share_of_the_estimate() {
        for (learning_rate, estimate, left) in [
            (rate(1, 2), ESTIMATE, ESTIMATE.get() / 2),
            (rate(9, 10), ESTIMATE, ESTIMATE.get() / 10),
            (
                rate(u32::MAX - 1, u32::MAX),
                NonZeroU64::MAX,
                u64::from(u32::MAX) + 2,
            ),
        ] {
            assert_eq!(
                inference(learning_rate)
                    .total_stake_inference(estimate, 0)
                    .get(),
                left,
                "{learning_rate:?}"
            );
        }
    }

    /// A tenth of 1 rounds down to 0, below the minimum of 1.
    #[test]
    fn an_empty_period_leaves_an_estimate_of_at_least_one() {
        let inference = inference(rate(9, 10));

        assert_eq!(
            inference.total_stake_inference(NonZeroU64::MIN, 0),
            NonZeroU64::MIN
        );
    }

    /// `u64::MAX · (1 + 9/10 · 1/12,960)` exceeds a `u64`.
    #[test]
    fn an_estimate_beyond_a_u64_is_clamped() {
        let inference = inference(rate(9, 10));

        assert_eq!(
            inference.total_stake_inference(NonZeroU64::MAX, EXPECTED_DENSITY + 1),
            NonZeroU64::MAX
        );
    }

    /// A learning rate below a thousandth, which truncating it to thousandths
    /// made 0, freezing the estimate: an empty period now keeps 1000/1001 of
    /// it.
    #[test]
    fn a_learning_rate_below_a_thousandth_still_corrects_the_estimate() {
        let inference = inference(rate(1, 1001));

        assert_eq!(
            inference.total_stake_inference(ESTIMATE, 0).get(),
            u64::try_from(u128::from(ESTIMATE.get()) * 1000 / 1001).unwrap()
        );
    }

    fn rate(numerator: u32, denominator: u32) -> ProperU32Fraction {
        ProperU32Fraction::new(numerator, denominator.try_into().unwrap()).unwrap()
    }

    /// The inference of the reference settings at a learning rate.
    fn inference(learning_rate: ProperU32Fraction) -> StakeInference {
        StakeInference::after_epoch(&single_era(config(learning_rate)), Epoch::genesis())
    }

    fn config(learning_rate: ProperU32Fraction) -> Config {
        Config {
            epoch_config: lb_cryptarchia_engine::EpochConfig {
                epoch_stake_distribution_stabilization: 3.try_into().unwrap(),
                epoch_period_nonce_buffer: 3.try_into().unwrap(),
                epoch_period_nonce_stabilization: 4.try_into().unwrap(),
            },
            consensus_config: lb_cryptarchia_engine::Config::new(
                SECURITY_PARAM.try_into().unwrap(),
                SlotActivationCoeff::new(1, SLOT_ACTIVATION_COEFF_DENOMINATOR.try_into().unwrap())
                    .unwrap(),
                learning_rate,
                12.try_into().unwrap(),
                4,
            )
            .unwrap(),
            // Not used in the tests
            sdp_config: crate::mantle::sdp::Config {
                service_params: Arc::new(HashMap::new()),
                service_rewards_params: ServiceRewardsParameters {
                    blend: blend::RewardsParameters {
                        rounds_per_epoch: RoundCount::new(10.try_into().unwrap()),
                        message_frequency_per_round: PositiveU32Ratio::new(1, NonZeroU32::MIN)
                            .unwrap(),
                        cover_replication_factor: 0,
                        num_blend_layers: 1.try_into().unwrap(),
                        data_message_quotas: lb_core::blend::DataMessageQuotas::new(
                            1.try_into().unwrap(),
                            0,
                        )
                        .unwrap(),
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
                    pooled_fees_target: PositiveU32Ratio::ONE,
                    stake_deviation_weight: PositiveU32Ratio::new(1, 4.try_into().unwrap())
                        .unwrap(),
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
                    base_difficulty: ModulusShift::new::<19>().try_into().unwrap(),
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
