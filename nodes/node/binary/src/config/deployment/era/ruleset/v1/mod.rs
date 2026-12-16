use core::time::Duration;

use lb_ledger::mantle::sdp::rewards::blend::RewardsParameters;
use serde::{Deserialize, Serialize};

use crate::config::deployment::InvalidDeployment;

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
        Ok(DerivedParameters {
            blend,
            blend_payload_body_size,
        })
    }

    #[must_use]
    pub const fn blend_round_duration(&self) -> Duration {
        self.blend.round_duration(&self.time.slot_duration())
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
    use core::num::{NonZero, NonZeroU32};

    use lb_blend::primitives::time::RoundCount;
    use lb_core::mantle::gas::Gas;
    use lb_pow_service::single_claim_tx_size;
    use lb_utils::math::NonNegativeU32Ratio;

    use super::{Parameters, cryptarchia::SlotActivationCoeff};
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

    /// Why the default parameters with `change` are refused, as a genesis era.
    fn rejection(change: impl FnOnce(&mut Parameters)) -> String {
        validate(change).unwrap_err().to_string()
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
    fn values_at_the_bounds_are_accepted() {
        validate(|parameters| {
            parameters.cryptarchia.security_param = NonZero::new(30).unwrap();
            parameters.cryptarchia.uncle_reference_window_in_block = 18;
        })
        .unwrap();
        for coefficient in [coeff(1, 1000), coeff(999, 1000)] {
            validate(|parameters| parameters.cryptarchia.slot_activation_coeff = coefficient)
                .unwrap();
        }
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
        // 1,378 bytes with 4 uncles, then 16 per transaction: 65,522 bytes.
        validate(|parameters| {
            parameters.cryptarchia.max_uncles = 4;
            parameters.cryptarchia.max_transactions = NonZero::new(4_009).unwrap();
        })
        .unwrap();
        // 1,378 bytes with 4 uncles besides the transactions, in a response
        // framed by 1 more: 16 MiB.
        validate(|parameters| {
            parameters.cryptarchia.max_uncles = 4;
            parameters.cryptarchia.max_transactions_size = 16_775_837;
        })
        .unwrap();
        // A block may hold a PoW reward claim and nothing more.
        validate(|parameters| {
            parameters.cryptarchia.max_transactions_size =
                u32::try_from(single_claim_tx_size()).unwrap();
        })
        .unwrap();
        // 9,000 rounds shared by 2 nodes, 233 blending operations per message:
        // 1,048,500 of the 1,048,575 a `Quota` holds.
        validate(|parameters| {
            parameters.blend.common.num_blend_layers = NonZero::new(233).unwrap();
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
    fn a_genesis_density_window_without_slots_is_refused() {
        // ⌊k/4f⌋ = ⌊1/2⌋.
        let reason = rejection(|parameters| {
            parameters.cryptarchia.security_param = NonZero::new(1).unwrap();
            parameters.cryptarchia.slot_activation_coeff = coeff(1, 2);
        });
        assert!(reason.contains("s_gen"), "{reason}");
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
        // 1,378 bytes with 4 uncles, then 16 per transaction: 65,538 bytes.
        let reason = rejection(|parameters| {
            parameters.cryptarchia.max_uncles = 4;
            parameters.cryptarchia.max_transactions = NonZero::new(4_010).unwrap();
        });
        assert!(
            reason.contains("65538 bytes with 4 uncles and 4010 transactions"),
            "{reason}"
        );
    }

    #[test]
    fn a_largest_block_beyond_a_chain_sync_message_is_refused() {
        // 1,378 bytes with 4 uncles besides the transactions, in a response
        // framed by 1 more: 16 MiB and a byte.
        let reason = rejection(|parameters| {
            parameters.cryptarchia.max_uncles = 4;
            parameters.cryptarchia.max_transactions_size = 16_775_838;
        });
        assert!(
            reason.contains("16777216 bytes with 4 uncles and 16775838 bytes of transactions"),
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
    fn a_blend_damping_denominator_beyond_a_u32_is_refused() {
        let reason = rejection(|parameters| {
            let blend = &mut parameters.cryptarchia.pow_config.blend;
            blend.damping_num = NonZeroU32::MAX;
            blend.damping_den_offset = 1;
        });
        assert!(reason.contains("damping exponent"), "{reason}");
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
