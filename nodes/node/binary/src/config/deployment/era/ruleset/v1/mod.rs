use core::time::Duration;

use lb_ledger::mantle::sdp::rewards::blend::RewardsParameters;
use serde::{Deserialize, Serialize};

use crate::config::deployment::{InvalidDeployment, ensure};

pub mod blend;
pub mod cryptarchia;
pub mod mempool;
pub mod time;

use self::{
    blend::Settings as BlendDeploymentSettings,
    cryptarchia::Settings as CryptarchiaDeploymentSettings,
    mempool::Settings as MempoolDeploymentSettings, time::Settings as TimeDeploymentSettings,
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
    /// with. Refuses the first found invalid.
    pub(super) fn validate(&self, previous: Option<&Self>) -> Result<(), InvalidDeployment> {
        self.cryptarchia
            .validate(previous.map(|previous| &previous.cryptarchia))?;
        self.blend.validate(
            self.cryptarchia.slots_per_epoch(),
            &self.time.slot_duration(),
        )?;

        // Uncle selection waits `T_M` slots for a candidate, so a window of at
        // most `T_M` slots holds none. A Blend round
        // lasts a slot (`blend_round_duration`), so `T_M` in rounds is `T_M` in
        // slots.
        let window = self.cryptarchia.uncle_reference_window_in_slot();
        let message_traversal = self.blend.message_traversal_rounds();
        ensure!(
            window > message_traversal,
            "The uncle reference window of {window} slots is not longer than the message \
             traversal time T_M, {message_traversal} slots."
        );
        Ok(())
    }

    #[must_use]
    pub const fn blend_round_duration(&self) -> Duration {
        self.blend.round_duration(&self.time.slot_duration())
    }

    #[must_use]
    pub fn blend_reward_params(&self) -> RewardsParameters {
        self.blend.rewards_params(&self.cryptarchia, &self.time)
    }
}

#[cfg(test)]
mod tests {
    use core::num::{NonZero, NonZeroU32};

    use lb_core::mantle::gas::Gas;
    use lb_pow_service::single_claim_tx_size;
    use lb_utils::math::NonNegativeRatio;

    use super::{Parameters, cryptarchia::SlotActivationCoeff};
    use crate::config::{DeploymentSettings, deployment::InvalidDeployment};

    fn parameters() -> Parameters {
        DeploymentSettings::default()
            .genesis_era_parameters()
            .clone()
    }

    /// Validates the default parameters with `change`, as a genesis era.
    fn validate(change: impl FnOnce(&mut Parameters)) -> Result<(), InvalidDeployment> {
        let mut parameters = parameters();
        change(&mut parameters);
        parameters.validate(None)
    }

    /// Why the default parameters with `change` are refused, as a genesis era.
    fn rejection(change: impl FnOnce(&mut Parameters)) -> String {
        validate(change).unwrap_err().to_string()
    }

    fn ratio(numerator: u32, denominator: u32) -> NonNegativeRatio {
        NonNegativeRatio::new(numerator, NonZero::new(denominator).unwrap())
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
        cryptarchia.uncle_reference_window_in_block = NonZero::new(window).unwrap();
        parameters
    }

    #[test]
    fn the_slot_activation_coeff_is_below_1_and_at_least_the_inference_precision() {
        for (numerator, denominator) in [(0, 1), (1, 1), (3, 2), (1, 1001)] {
            assert!(SlotActivationCoeff::try_from(ratio(numerator, denominator)).is_err());
        }
        for (numerator, denominator) in [(1, 1000), (999, 1000)] {
            assert!(SlotActivationCoeff::try_from(ratio(numerator, denominator)).is_ok());
        }
    }

    #[test]
    fn values_at_the_bounds_are_accepted() {
        // k = 30 and f = 1/30: the Lottery Constants Finalization phase is
        // 4 · 900 = 3,600 slots, which 120 blocks span.
        validate(|parameters| {
            parameters.cryptarchia.uncle_reference_window_in_block = NonZero::new(120).unwrap();
        })
        .unwrap();
        // At f = 1/6, one block spans 6 slots, one more than `T_M`.
        validate(|parameters| {
            parameters.cryptarchia.slot_activation_coeff = coeff(1, 6);
            parameters.cryptarchia.uncle_reference_window_in_block = NonZero::new(1).unwrap();
        })
        .unwrap();
        for coefficient in [coeff(1, 1000), coeff(999, 1000)] {
            validate(|parameters| parameters.cryptarchia.slot_activation_coeff = coefficient)
                .unwrap();
        }
        for degree in [3, 5] {
            validate(|parameters| {
                parameters.blend.core.target_peering_degree = NonZero::new(degree).unwrap();
            })
            .unwrap();
        }
        // An Operation may cost as much as a block consumes.
        validate(|parameters| {
            let max_gas_per_block = parameters.cryptarchia.execution_market.max_gas_per_block;
            parameters.cryptarchia.gas_profile.sdp_active = Gas::from(max_gas_per_block);
        })
        .unwrap();
        // 437 bytes with 4 uncles, then 16 per transaction: 65,525 bytes.
        validate(|parameters| {
            parameters.cryptarchia.max_uncles = 4;
            parameters.cryptarchia.max_transactions = NonZero::new(4_068).unwrap();
        })
        .unwrap();
        // 437 bytes with 4 uncles besides the transactions, in a response
        // framed by 1 more: 16 MiB.
        validate(|parameters| {
            parameters.cryptarchia.max_uncles = 4;
            parameters.cryptarchia.max_transactions_size = 16_776_778;
        })
        .unwrap();
        // A block may hold a PoW reward claim and nothing more.
        validate(|parameters| {
            parameters.cryptarchia.max_transactions_size = single_claim_tx_size() as u32;
        })
        .unwrap();
        // 9,000 rounds shared by 2 nodes, 233 blending operations per message:
        // 1,048,500 of the 1,048,575 a `Quota` holds. `T_M` is then 701 slots,
        // within the 3,600 that 120 blocks span.
        validate(|parameters| {
            parameters.blend.common.num_blend_layers = NonZero::new(233).unwrap();
            parameters.cryptarchia.uncle_reference_window_in_block = NonZero::new(120).unwrap();
        })
        .unwrap();
        // At a peering degree of 4, `⌊2V/3⌋` reaches 5.
        validate(|parameters| {
            parameters.blend.core.target_peering_degree = NonZero::new(4).unwrap();
            parameters.blend.core.verification_rate_per_second = NonZero::new(8).unwrap();
        })
        .unwrap();
        // The previous era's phase is 2,400 slots, which 120 blocks span.
        parameters_with(60, 20, 120)
            .validate(Some(&parameters_with(30, 20, 12)))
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
    fn an_uncle_reference_window_beyond_the_lottery_constants_finalization_phase_is_refused() {
        // 121 blocks span 3,630 slots at f = 1/30.
        let reason = rejection(|parameters| {
            parameters.cryptarchia.uncle_reference_window_in_block = NonZero::new(121).unwrap();
        });
        assert!(
            reason.contains(
                "window of 3630 slots is longer than the era's Lottery Constants Finalization \
                 phase, 3600 slots"
            ),
            "{reason}"
        );
    }

    #[test]
    fn an_uncle_reference_window_beyond_the_previous_lottery_constants_finalization_phase_is_refused()
     {
        // Within the era's own phase of 4,800 slots, but not the previous
        // era's.
        let reason = parameters_with(60, 20, 121)
            .validate(Some(&parameters_with(30, 20, 12)))
            .unwrap_err()
            .to_string();
        assert!(
            reason.contains(
                "window of 2420 slots is longer than the previous era's Lottery Constants \
                 Finalization phase, 2400 slots"
            ),
            "{reason}"
        );
    }

    #[test]
    fn the_same_uncle_reference_window_is_refused_at_a_lower_f() {
        // 61 blocks span 1,220 slots at f = 1/20, but 2,440 at f = 1/40.
        parameters_with(30, 20, 61)
            .validate(Some(&parameters_with(30, 20, 12)))
            .unwrap();
        let reason = parameters_with(30, 40, 61)
            .validate(Some(&parameters_with(30, 20, 12)))
            .unwrap_err()
            .to_string();
        assert!(
            reason.contains("window of 2440 slots is longer than the previous era's"),
            "{reason}"
        );
    }

    #[test]
    fn an_uncle_reference_window_within_the_message_traversal_time_is_refused() {
        // `T_M = 1 · (2 + 1) + 2 = 5`, and one block spans f⁻¹ slots.
        let with_window_of = |slots| {
            validate(|parameters| {
                parameters.cryptarchia.slot_activation_coeff = coeff(1, slots);
                parameters.cryptarchia.uncle_reference_window_in_block = NonZero::new(1).unwrap();
            })
        };
        let reason = with_window_of(5).unwrap_err().to_string();
        assert!(
            reason.contains(
                "window of 5 slots is not longer than the message traversal time T_M, 5 slots"
            ),
            "{reason}"
        );
        with_window_of(6).unwrap();
    }

    /// `W` is at least 1 by its type, so a record with `W = 0` does not parse.
    #[test]
    fn a_zero_uncle_reference_window_is_refused() {
        let with_window = |window: u32| {
            let mut record = serde_yaml::to_value(parameters()).unwrap();
            record["cryptarchia"]["uncle_reference_window_in_block"] = window.into();
            serde_yaml::from_value::<Parameters>(record)
        };
        assert!(with_window(0).is_err());
        assert!(with_window(1).is_ok());
    }

    #[test]
    fn the_widest_uncle_reference_window_is_the_widest_accepted() {
        for (numerator, denominator) in [(1, 20), (1, 30), (3, 40), (2, 7)] {
            let mut parameters = parameters();
            parameters.cryptarchia.slot_activation_coeff = coeff(numerator, denominator);
            let widest = parameters.cryptarchia.widest_uncle_reference_window();
            parameters.cryptarchia.uncle_reference_window_in_block = NonZero::new(widest).unwrap();
            parameters.validate(None).unwrap();
            parameters.cryptarchia.uncle_reference_window_in_block =
                NonZero::new(widest + 1).unwrap();
            parameters.validate(None).unwrap_err();
        }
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
        // 437 bytes with 4 uncles, then 16 per transaction: 65,541 bytes.
        let reason = rejection(|parameters| {
            parameters.cryptarchia.max_uncles = 4;
            parameters.cryptarchia.max_transactions = NonZero::new(4_069).unwrap();
        });
        assert!(
            reason.contains("65541 bytes with 4 uncles and 4069 transactions"),
            "{reason}"
        );
    }

    #[test]
    fn a_largest_block_beyond_a_chain_sync_message_is_refused() {
        // 437 bytes with 4 uncles besides the transactions, in a response
        // framed by 1 more: 16 MiB and a byte.
        let reason = rejection(|parameters| {
            parameters.cryptarchia.max_uncles = 4;
            parameters.cryptarchia.max_transactions_size = 16_776_779;
        });
        assert!(
            reason.contains("16777216 bytes with 4 uncles and 16776779 bytes of transactions"),
            "{reason}"
        );
    }

    #[test]
    fn a_block_too_small_for_a_pow_reward_claim_is_refused() {
        let reason = rejection(|parameters| {
            parameters.cryptarchia.max_transactions_size = single_claim_tx_size() as u32 - 1;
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
    fn a_blend_peering_degree_above_5_is_refused() {
        let reason = rejection(|parameters| {
            parameters.blend.core.target_peering_degree = NonZero::new(6).unwrap();
        });
        assert!(
            reason.contains("peering degree, 6, must be in 3..=5"),
            "{reason}"
        );
    }

    #[test]
    fn a_blend_verification_rate_without_a_message_per_connection_is_refused() {
        // At a peering degree of 4, `⌊2V/3⌋` is 4.
        let reason = rejection(|parameters| {
            parameters.blend.core.target_peering_degree = NonZero::new(4).unwrap();
            parameters.blend.core.verification_rate_per_second = NonZero::new(7).unwrap();
        });
        assert!(
            reason.contains("at least one message per connection per round"),
            "{reason}"
        );
    }

    #[test]
    fn a_blend_edge_node_send_deadline_beyond_a_timeout_is_refused() {
        let reason = rejection(|parameters| {
            parameters.blend.core.edge_node_send_deadline_in_rounds = NonZero::<u64>::MAX;
        });
        assert!(reason.contains("`T_E` must fit"), "{reason}");
    }
}
