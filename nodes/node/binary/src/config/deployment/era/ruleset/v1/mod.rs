use core::time::Duration;

use lb_ledger::mantle::sdp::rewards::blend::RewardsParameters;
use serde::{Deserialize, Serialize};

use crate::config::deployment::{InvalidDeployment, ensure};

pub mod blend;
pub mod cryptarchia;
pub mod mempool;
pub mod time;

use self::{
    blend::{DerivedSettings as BlendDerivedSettings, Settings as BlendDeploymentSettings},
    cryptarchia::Settings as CryptarchiaDeploymentSettings,
    mempool::Settings as MempoolDeploymentSettings,
    time::Settings as TimeDeploymentSettings,
};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Parameters {
    pub blend: BlendDeploymentSettings,
    pub cryptarchia: CryptarchiaDeploymentSettings,
    pub time: TimeDeploymentSettings,
    pub mempool: MempoolDeploymentSettings,
}

impl Parameters {
    /// Checks the values of the era's parameters, each alone and together, and
    /// against those of the era before it, `previous`, if there is one: the
    /// values the specifications rule out, and those the node could not run
    /// with. Refuses the first found invalid, and gives the values derived from
    /// the parameters that only valid ones have.
    pub(super) fn validate(
        &self,
        previous: Option<&Self>,
    ) -> Result<DerivedParameters, InvalidDeployment> {
        let blend_payload_body_size = self
            .cryptarchia
            .validate(previous.map(|previous| &previous.cryptarchia))?;
        let blend = self.blend.validate(
            self.cryptarchia.slots_per_epoch(),
            self.cryptarchia.average_slots_per_block(),
            self.time.slot_duration_in_seconds,
        )?;
        self.mempool.validate()?;
        self.validate_transaction_maturity()?;
        Ok(DerivedParameters {
            blend,
            blend_payload_body_size,
        })
    }

    /// Checks that a transaction matures while it is pending and while a block
    /// may still include its `PoW` reward claim: the transaction maturity must
    /// be shorter than the transaction TTL, and than the acceptance window of
    /// a claim. The mempool keeps a claim for a grace of twice its window, so
    /// the check on the window also keeps that grace longer than the maturity.
    fn validate_transaction_maturity(&self) -> Result<(), InvalidDeployment> {
        let maturity = self.transaction_maturity().as_secs();
        let ttl = self.mempool.transaction_ttl_in_seconds.get();
        ensure!(
            maturity < ttl,
            "The transaction maturity, {maturity} seconds, must be shorter than the transaction \
             TTL, {ttl} seconds. Otherwise a transaction is retired before it is mature."
        );
        let window = self.cryptarchia.pow_config.reward.slot_window().get();
        let slot_duration = self.time.slot_duration_in_seconds.get();
        ensure!(
            u128::from(maturity) < u128::from(window) * u128::from(slot_duration),
            "The transaction maturity, {maturity} seconds, must be shorter than the acceptance \
             window of a `PoW` reward claim, {window} slots of {slot_duration} seconds. \
             Otherwise a claim never matures while a block may still include it."
        );
        Ok(())
    }

    #[must_use]
    pub const fn blend_round_duration(&self) -> Duration {
        self.blend.round_duration(&self.time.slot_duration())
    }

    /// The transaction maturity, `T_M + BROADCAST_DELAY`: the age at which the
    /// mempool offers a pending transaction to block building.
    #[must_use]
    pub const fn transaction_maturity(&self) -> Duration {
        // A round lasts a whole number of seconds (see
        // [`Self::blend_round_duration`]).
        let message_traversal = Duration::from_secs(
            self.blend_round_duration()
                .as_secs()
                .saturating_mul(self.blend.message_traversal_in_rounds().get()),
        );
        message_traversal.saturating_add(mempool::BROADCAST_DELAY)
    }

    /// The parameters Blend rewards are computed with in the era, by the
    /// values `derived` from these parameters.
    #[must_use]
    pub fn blend_reward_params(&self, derived: &DerivedParameters) -> RewardsParameters {
        self.blend.rewards_params(&self.cryptarchia, &derived.blend)
    }
}

/// The values an era runs with that its parameters give only once checked:
/// computed when the deployment loads, which refuses an era that cannot run
/// with them.
#[derive(Debug, Clone, Copy)]
pub struct DerivedParameters {
    blend: BlendDerivedSettings,
    blend_payload_body_size: u16,
}

impl DerivedParameters {
    #[must_use]
    pub const fn blend(&self) -> &BlendDerivedSettings {
        &self.blend
    }

    /// The size of the body of every Blend payload of the era: its largest
    /// proposal, as Blend pads every message to it.
    #[must_use]
    pub const fn blend_payload_body_size(&self) -> u16 {
        self.blend_payload_body_size
    }
}

#[cfg(test)]
mod tests {
    use core::{
        num::{NonZero, NonZeroU32},
        time::Duration,
    };

    use lb_blend::primitives::time::RoundCount;
    use lb_core::mantle::gas::Gas;
    use lb_cryptarchia_engine::SlotActivationCoeff;
    use lb_groth16::ModulusShift;
    use lb_pow_service::single_claim_tx_size;
    use lb_utils::math::NonNegativeU32Ratio;

    use super::{
        DerivedParameters, Parameters,
        blend::{MinimumNetworkSize, TargetPeeringDegree},
        cryptarchia::LearningRate,
    };
    use crate::config::{DeploymentSettings, deployment::InvalidDeployment};

    fn parameters() -> Parameters {
        DeploymentSettings::default()
            .genesis_era_parameters()
            .clone()
    }

    /// Validates the default parameters with `change`, as a genesis era.
    fn validate(
        change: impl FnOnce(&mut Parameters),
    ) -> Result<DerivedParameters, InvalidDeployment> {
        let mut parameters = parameters();
        change(&mut parameters);
        parameters.validate(None)
    }

    /// Sets the acceptance window of a `PoW` reward claim to `slots` slots.
    fn set_slot_window(parameters: &mut Parameters, slots: u64) {
        let mut fields = serde_yaml::to_value(&parameters.cryptarchia.pow_config.reward).unwrap();
        fields["slot_window"] = slots.into();
        parameters.cryptarchia.pow_config.reward = serde_yaml::from_value(fields).unwrap();
    }

    /// Why the default parameters with `change` are refused, as a genesis era.
    fn rejection(change: impl FnOnce(&mut Parameters)) -> String {
        validate(change).unwrap_err().to_string()
    }

    /// The default era matures a transaction at 10 seconds, so a TTL of 10
    /// seconds retires it as it matures.
    #[test]
    fn a_transaction_maturity_as_long_as_the_ttl_is_refused() {
        let reason = rejection(|parameters| {
            parameters.mempool.transaction_ttl_in_seconds = NonZero::new(10).unwrap();
        });

        assert!(
            reason.contains("must be shorter than the transaction TTL, 10 seconds"),
            "{reason}"
        );
        validate(|parameters| {
            parameters.mempool.transaction_ttl_in_seconds = NonZero::new(11).unwrap();
        })
        .unwrap();
    }

    /// One blending layer holding a message 1 round, and 2 sendings of 147
    /// rounds each, take 295 rounds of one second: with the broadcast delay, a
    /// transaction matures at 300 seconds, the default acceptance window of
    /// 300 slots.
    #[test]
    fn a_transaction_maturity_as_long_as_the_claim_acceptance_window_is_refused() {
        let reason = rejection(|parameters| {
            parameters.blend.common.network_absorption_in_rounds =
                RoundCount::new(NonZero::new(147).unwrap());
        });

        assert!(
            reason.contains("must be shorter than the acceptance window of a `PoW` reward claim"),
            "{reason}"
        );
        validate(|parameters| {
            parameters.blend.common.network_absorption_in_rounds =
                RoundCount::new(NonZero::new(146).unwrap());
        })
        .unwrap();
    }

    /// 3 blending layers holding a message 3 rounds each, and 4 sendings of 2
    /// rounds each, take 17 rounds of one second: with the 5 seconds a block
    /// proposal takes to reach every node, a transaction matures at 22 seconds.
    #[test]
    fn a_transaction_matures_at_the_message_traversal_time_and_the_broadcast_delay() {
        let mut parameters = parameters();
        parameters.time.slot_duration_in_seconds = NonZero::new(1).unwrap();
        parameters.blend.common.num_blend_layers = NonZero::new(3).unwrap();
        parameters.blend.common.network_absorption_in_rounds =
            RoundCount::new(NonZero::new(2).unwrap());
        parameters
            .blend
            .core
            .scheduler
            .delayer
            .maximum_release_delay_in_rounds = RoundCount::new(NonZero::new(3).unwrap());

        assert_eq!(parameters.blend.message_traversal_in_rounds().get(), 17);
        assert_eq!(parameters.transaction_maturity(), Duration::from_secs(22));
    }

    fn ratio(numerator: u32, denominator: u32) -> NonNegativeU32Ratio {
        NonNegativeU32Ratio::new(numerator, NonZero::new(denominator).unwrap())
    }

    fn coeff(numerator: u32, denominator: u32) -> SlotActivationCoeff {
        ratio(numerator, denominator).try_into().unwrap()
    }

    /// The default parameters with `k`, `f = 1/f_inverse` and `W` replaced.
    fn parameters_with(security_param: u32, f_inverse: u32, window: u32) -> Parameters {
        let mut parameters = parameters();
        let cryptarchia = &mut parameters.cryptarchia;
        cryptarchia.security_param = NonZero::new(security_param).unwrap();
        cryptarchia.slot_activation_coeff = coeff(1, f_inverse);
        cryptarchia.uncle_reference_window_in_block = window;
        parameters
    }

    /// The default parameters with `k`, `f = 1/f_inverse` and every epoch
    /// phase replaced, and a `W` of 0.
    fn parameters_with_epoch(security_param: u32, f_inverse: u32, phases: [u8; 3]) -> Parameters {
        let mut parameters = parameters_with(security_param, f_inverse, 0);
        let epoch_config = &mut parameters.cryptarchia.epoch_config;
        let [stabilization, buffer, nonce_stabilization] =
            phases.map(|phase| NonZero::new(phase).unwrap());
        epoch_config.epoch_stake_distribution_stabilization = stabilization;
        epoch_config.epoch_period_nonce_buffer = buffer;
        epoch_config.epoch_period_nonce_stabilization = nonce_stabilization;
        parameters
    }

    #[test]
    fn the_slot_activation_coeff_is_above_0_and_below_1() {
        for (numerator, denominator) in [(0, 1), (1, 1), (3, 2)] {
            assert!(SlotActivationCoeff::try_from(ratio(numerator, denominator)).is_err());
        }
        for (numerator, denominator) in [(1, 1001), (999, 1000)] {
            assert!(SlotActivationCoeff::try_from(ratio(numerator, denominator)).is_ok());
        }
    }

    #[test]
    fn the_learning_rate_is_above_0_and_at_most_2() {
        for (numerator, denominator) in [(0, 1), (3, 1), (5, 2), (u32::MAX, u32::MAX / 2)] {
            assert_eq!(
                LearningRate::try_from(ratio(numerator, denominator)),
                Err(format!(
                    "The learning rate {numerator}/{denominator} must be above 0 and at most 2."
                ))
            );
        }
        // The last case holds the bound to a `u64`: `2 · 3_000_000_000` is past
        // a `u32`, so comparing the parts as `u32`s refuses this valid rate.
        for (numerator, denominator) in [
            (1, 1_000_000),
            (1, 2),
            (2, 1),
            (u32::MAX - 1, u32::MAX / 2),
            (4_000_000_000, 3_000_000_000),
        ] {
            assert!(LearningRate::try_from(ratio(numerator, denominator)).is_ok());
        }
    }

    #[test]
    fn values_at_the_bounds_are_accepted() {
        validate(|parameters| {
            parameters.cryptarchia.security_param = NonZero::new(30).unwrap();
            parameters.cryptarchia.uncle_reference_window_in_block = 18;
        })
        .unwrap();
        // The largest `f` of a denominator of 1000 below `1 - 1/e`.
        validate(|parameters| parameters.cryptarchia.slot_activation_coeff = coeff(632, 1000))
            .unwrap();
        validate(|parameters| {
            parameters.cryptarchia.learning_rate = ratio(2, 1).try_into().unwrap();
        })
        .unwrap();
        for degree in [3, 5] {
            validate(|parameters| {
                parameters.blend.core.target_peering_degree =
                    TargetPeeringDegree::new(degree).unwrap();
            })
            .unwrap();
        }
        // An Operation may cost as much as a block consumes.
        validate(|parameters| {
            let max_gas_per_block = parameters.cryptarchia.execution_market.max_gas_per_block;
            parameters.cryptarchia.gas_profile.sdp_active = Gas::from(max_gas_per_block);
        })
        .unwrap();
        // 1,373 bytes with 4 uncles, then 16 per transaction: 65,533 bytes.
        validate(|parameters| {
            parameters.cryptarchia.max_uncles = 4;
            parameters.cryptarchia.max_transactions = NonZero::new(4_010).unwrap();
        })
        .unwrap();
        // 1,373 bytes with 4 uncles besides the transactions, in a response
        // framed by 1 more: 16 MiB.
        validate(|parameters| {
            parameters.cryptarchia.max_uncles = 4;
            parameters.cryptarchia.max_transactions_size = 16_775_842;
        })
        .unwrap();
        // A block may hold a PoW reward claim and nothing more.
        validate(|parameters| {
            parameters.cryptarchia.max_transactions_size =
                u32::try_from(single_claim_tx_size()).unwrap();
        })
        .unwrap();
        // 9,000 rounds shared by 2 nodes, 233 blending operations per message:
        // 1,048,500 of the 1,048,575 a `Quota` holds. Its message traversal
        // matures a transaction at 706 seconds, within a window of 707 slots.
        validate(|parameters| {
            parameters.blend.common.num_blend_layers = NonZero::new(233).unwrap();
            set_slot_window(parameters, 707);
        })
        .unwrap();
        // At a peering degree of 4, `⌊2V/3⌋` reaches 5.
        validate(|parameters| {
            parameters.blend.core.target_peering_degree = TargetPeeringDegree::new(4).unwrap();
            parameters.blend.core.verification_rate_per_second = NonZero::new(8).unwrap();
        })
        .unwrap();
        // k = 10 and f = 1/20: s = 600 slots, a fifth of which is 120 slots, 6
        // blocks of the next era at its f of 1/20.
        parameters_with(30, 20, 6)
            .validate(Some(&parameters_with(10, 20, 6)))
            .unwrap();
        // p/2^237 = 99,106, the smallest base difficulty of at least 2^16.
        validate(|parameters| {
            parameters.cryptarchia.pow_config.blend.base_difficulty = ModulusShift::new::<237>();
        })
        .unwrap();
        // Blend damping exponents of 1/4 and 4/4.
        for (damping_num, damping_den_offset) in [(1, 3), (4, 0)] {
            validate(|parameters| {
                let blend = &mut parameters.cryptarchia.pow_config.blend;
                blend.damping_num = NonZeroU32::new(damping_num).unwrap();
                blend.damping_den_offset = damping_den_offset;
            })
            .unwrap();
        }
    }

    #[test]
    fn a_core_quota_past_the_poq_circuit_is_refused() {
        // 9,000 rounds shared by 2 nodes, 234 blending operations per message.
        let reason = rejection(|parameters| {
            parameters.blend.common.num_blend_layers = NonZero::new(234).unwrap();
        });
        assert!(
            reason.contains("value 1053000 does not fit in 20 bits"),
            "{reason}"
        );
    }

    #[test]
    fn a_slot_activation_coeff_of_1_minus_1_over_e_or_more_is_refused() {
        // `1 - 1/e` is about 0.63212.
        let reason = rejection(|parameters| {
            parameters.cryptarchia.slot_activation_coeff = coeff(633, 1000);
        });
        assert!(
            reason.contains("at f = 633/1000: f must be below 1 - 1/e"),
            "{reason}"
        );
    }

    #[test]
    fn a_genesis_density_window_without_slots_is_refused() {
        // ⌊k/4f⌋ = ⌊1/2⌋.
        let reason = rejection(|parameters| {
            parameters.cryptarchia.security_param = NonZero::new(1).unwrap();
            parameters.cryptarchia.slot_activation_coeff = coeff(1, 2);
        });
        assert!(reason.contains("s_gen"), "{reason}");
    }

    #[test]
    fn an_epoch_length_of_2_to_the_64_is_refused() {
        // 4 · 2^31 · 2^31 = 2^64, whose finalization window, 3 · 2^62, still
        // fits a `u64`.
        let reason = parameters_with_epoch(1 << 31, 1 << 31, [1, 1, 2])
            .validate(None)
            .unwrap_err()
            .to_string();
        assert!(
            reason.contains("The epoch length of 18446744073709551616 slots must be below 2^64.")
                && reason.contains("at k = 2147483648 and f = 1/2147483648."),
            "{reason}"
        );
    }

    #[test]
    fn an_epoch_length_of_2_to_the_64_minus_1_is_accepted() {
        // 255 · 1,722,007,169 · 42,009,217 = 2^64 − 1. Only the cryptarchia
        // section is checked: Blend's core quota refuses an epoch this long.
        parameters_with_epoch(1_722_007_169, 42_009_217, [85, 85, 85])
            .cryptarchia
            .validate(None)
            .unwrap();
    }

    /// `⌊3k/5⌋`, up to the widest `k`, whose `3k` overflows a `u32`.
    #[test]
    fn the_widest_uncle_reference_window_is_three_fifths_of_k_rounded_down() {
        for (security_param, widest) in [
            (1, 0),
            (2, 1),
            (3, 1),
            (4, 2),
            (5, 3),
            (10, 6),
            (30, 18),
            (120, 72),
            (u32::MAX, 2_576_980_377),
        ] {
            let mut parameters = parameters();
            parameters.cryptarchia.security_param = NonZero::new(security_param).unwrap();
            assert_eq!(
                parameters.cryptarchia.widest_uncle_reference_window(),
                widest,
                "k = {security_param}"
            );
        }
    }

    #[test]
    fn an_uncle_reference_window_wider_than_three_fifths_of_k_is_refused() {
        let reason = rejection(|parameters| {
            parameters.cryptarchia.security_param = NonZero::new(30).unwrap();
            parameters.cryptarchia.uncle_reference_window_in_block = 19;
        });
        assert!(reason.contains("of 19 blocks is wider than"), "{reason}");
    }

    #[test]
    fn an_uncle_reference_window_wider_than_a_fifth_of_the_previous_finalization_window_is_refused()
    {
        // k = 10 and f = 1/20: s = 600 slots, a fifth of which is 120 slots, 6
        // blocks of the next era at its f of 1/20. Its 7 blocks span 140.
        let reason = parameters_with(30, 20, 7)
            .validate(Some(&parameters_with(10, 20, 6)))
            .unwrap_err()
            .to_string();
        assert!(
            reason.contains(
                "window of 140 slots is wider than a fifth of the previous era's finalization \
                 window, 600 slots"
            ),
            "{reason}"
        );
    }

    #[test]
    fn the_same_uncle_reference_window_is_refused_at_a_lower_f() {
        // The 6 blocks that span a fifth of the previous era's 600 slots at an
        // f of 1/20 span 240 at the next era's f of 1/40.
        let reason = parameters_with(30, 40, 6)
            .validate(Some(&parameters_with(10, 20, 6)))
            .unwrap_err()
            .to_string();
        assert!(
            reason.contains(
                "window of 240 slots is wider than a fifth of the previous era's finalization \
                 window, 600 slots"
            ),
            "{reason}"
        );
    }

    #[test]
    fn an_operation_costing_more_than_a_block_consumes_is_refused() {
        let reason = rejection(|parameters| {
            let max_gas_per_block = parameters.cryptarchia.execution_market.max_gas_per_block;
            parameters.cryptarchia.gas_profile.sdp_active =
                Gas::new(u64::from(max_gas_per_block) + 1);
        });
        assert!(
            reason.contains("The execution gas of an SDP activity"),
            "{reason}"
        );
    }

    #[test]
    fn a_largest_proposal_beyond_a_blend_payload_is_refused() {
        // 1,373 bytes with 4 uncles, then 16 per transaction: 65,549 bytes.
        let reason = rejection(|parameters| {
            parameters.cryptarchia.max_uncles = 4;
            parameters.cryptarchia.max_transactions = NonZero::new(4_011).unwrap();
        });
        assert!(
            reason.contains("65549 bytes with 4 uncles and 4011 transactions"),
            "{reason}"
        );
    }

    #[test]
    fn a_largest_block_beyond_a_chain_sync_message_is_refused() {
        // 1,373 bytes with 4 uncles besides the transactions, in a response
        // framed by 1 more: 16 MiB and a byte.
        let reason = rejection(|parameters| {
            parameters.cryptarchia.max_uncles = 4;
            parameters.cryptarchia.max_transactions_size = 16_775_843;
        });
        assert!(
            reason.contains("16777216 bytes with 4 uncles and 16775843 bytes of transactions"),
            "{reason}"
        );
    }

    #[test]
    fn a_block_too_small_for_a_pow_reward_claim_is_refused() {
        let reason = rejection(|parameters| {
            parameters.cryptarchia.max_transactions_size =
                u32::try_from(single_claim_tx_size()).unwrap() - 1;
        });
        assert!(
            reason.contains("A block whose transactions take at most"),
            "{reason}"
        );
    }

    #[test]
    fn a_blend_damping_denominator_above_4_is_refused() {
        // The last three overflow a `u32`, which is refused without a panic. A
        // wrapping sum of the last would be 1.
        for (damping_num, damping_den_offset) in
            [(1, 4), (5, 0), (1, u32::MAX), (u32::MAX, 1), (2, u32::MAX)]
        {
            let reason = rejection(|parameters| {
                let blend = &mut parameters.cryptarchia.pow_config.blend;
                blend.damping_num = NonZeroU32::new(damping_num).unwrap();
                blend.damping_den_offset = damping_den_offset;
            });
            assert!(
                reason.contains(&format!(
                    "`BLEND_DAMPING_DEN`, {damping_num} + {damping_den_offset}, must be at most 4."
                )),
                "{reason}"
            );
        }
    }

    #[test]
    fn a_blend_base_difficulty_below_2_to_the_16_is_refused() {
        let reason = rejection(|parameters| {
            parameters.cryptarchia.pow_config.blend.base_difficulty = ModulusShift::new::<238>();
        });
        assert!(
            reason.contains(
                "`BLEND_DIFFICULTY_BASE`, p/2^238 = 49553, must be at least 2^16 and at most p - 1."
            ),
            "{reason}"
        );
    }

    #[test]
    fn a_blend_peering_degree_outside_3_to_5_is_refused() {
        for degree in [2, 6] {
            let reason = TargetPeeringDegree::try_from(degree).unwrap_err();
            assert!(
                reason.contains(&format!("peering degree, {degree}, must be in 3..=5")),
                "{reason}"
            );
        }
    }

    #[test]
    fn a_blend_verification_rate_without_a_message_per_connection_is_refused() {
        // At a peering degree of 4, `⌊2V/3⌋` is 4.
        let reason = rejection(|parameters| {
            parameters.blend.core.target_peering_degree = TargetPeeringDegree::new(4).unwrap();
            parameters.blend.core.verification_rate_per_second = NonZero::new(7).unwrap();
        });
        assert!(
            reason.contains("at least one message per connection per round"),
            "{reason}"
        );
    }

    #[test]
    fn a_blend_leadership_quota_past_the_poq_circuit_is_refused() {
        // 1 blending operation per message, sent in 2²⁰ copies.
        let reason = rejection(|parameters| {
            parameters.blend.common.num_blend_layers = NonZero::new(1).unwrap();
            parameters.blend.common.data_replication_factor = 1 << 20;
        });
        assert!(
            reason.contains("value 1048577 does not fit in 20 bits"),
            "{reason}"
        );
    }

    #[test]
    fn a_blend_edge_node_send_deadline_beyond_a_timeout_is_refused() {
        // 2⁶⁴ − 1 rounds of 2 seconds.
        let reason = rejection(|parameters| {
            parameters.time.slot_duration_in_seconds = NonZero::new(2).unwrap();
            parameters.blend.core.edge_node_send_deadline_in_rounds =
                RoundCount::new(NonZero::<u64>::MAX);
        });
        assert!(
            reason.contains("`T_E`, 18446744073709551615 rounds of 2 seconds, overflows"),
            "{reason}"
        );
    }

    #[test]
    fn a_blend_message_traversal_beyond_a_u64_number_of_rounds_is_refused() {
        // 2⁶³ blending layers, each taking at least 2 rounds.
        let reason = rejection(|parameters| {
            parameters.blend.common.num_blend_layers = NonZero::new(1 << 63).unwrap();
        });
        assert!(reason.contains("must be below `u64::MAX`"), "{reason}");
    }

    #[test]
    fn a_blend_epoch_transition_period_beyond_a_u64_number_of_seconds_is_refused() {
        // At least 2 slots of 2⁶³ seconds.
        let reason = rejection(|parameters| {
            parameters.time.slot_duration_in_seconds = NonZero::new(1 << 63).unwrap();
        });
        assert!(
            reason.contains("The epoch transition period") && reason.contains("overflows"),
            "{reason}"
        );
    }

    #[test]
    fn a_blend_minimum_network_size_below_2_does_not_deserialize() {
        for size in ["0", "1"] {
            let error = serde_yaml::from_str::<MinimumNetworkSize>(size)
                .unwrap_err()
                .to_string();
            assert!(error.contains("must be at least 2"), "{error}");
        }
    }

    #[test]
    fn a_transaction_ttl_and_grace_beyond_a_u64_number_of_seconds_is_refused() {
        let reason = rejection(|parameters| {
            parameters.mempool.transaction_ttl_in_seconds = NonZero::<u64>::MAX;
        });
        assert!(
            reason.contains("must add up to a `u64` number of seconds"),
            "{reason}"
        );
    }
}
