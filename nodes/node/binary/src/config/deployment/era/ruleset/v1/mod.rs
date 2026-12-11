use core::time::Duration;

use lb_ledger::mantle::sdp::rewards::blend::RewardsParameters;
use serde::{Deserialize, Serialize};

use crate::config::deployment::InvalidDeployment;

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
        )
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

    use super::{
        Parameters,
        cryptarchia::{LearningRate, SlotActivationCoeff},
    };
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
    fn the_slot_activation_coeff_is_below_1() {
        for (numerator, denominator) in [(0, 1), (1, 1), (3, 2)] {
            assert!(SlotActivationCoeff::try_from(ratio(numerator, denominator)).is_err());
        }
        for (numerator, denominator) in [(1, 1001), (999, 1000)] {
            assert!(SlotActivationCoeff::try_from(ratio(numerator, denominator)).is_ok());
        }
    }

    #[test]
    fn the_learning_rate_is_above_0_and_at_most_2() {
        for (numerator, denominator) in [(0, 1), (3, 1), (5, 2)] {
            assert!(LearningRate::try_from(ratio(numerator, denominator)).is_err());
        }
        // The last case holds the bound to `u64`: `2 · 3_000_000_000` is past
        // a `u32`, so comparing the parts as `u32` refuses this valid rate.
        for (numerator, denominator) in [
            (1, 1_000_000),
            (1, 2),
            (2, 1),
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
        validate(|parameters| parameters.cryptarchia.slot_activation_coeff = coeff(999, 1000))
            .unwrap();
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
        // 1,803 bytes with 4 uncles, then 16 per transaction: 65,531 bytes.
        validate(|parameters| {
            parameters.cryptarchia.max_uncles = 4;
            parameters.cryptarchia.max_transactions = NonZero::new(3_983).unwrap();
        })
        .unwrap();
        // 1,803 bytes with 4 uncles besides the transactions, in a response
        // framed by 1 more: 16 MiB.
        validate(|parameters| {
            parameters.cryptarchia.max_uncles = 4;
            parameters.cryptarchia.max_transactions_size = 16_775_412;
        })
        .unwrap();
        // A block may hold a PoW reward claim and nothing more.
        validate(|parameters| {
            parameters.cryptarchia.max_transactions_size = single_claim_tx_size() as u32;
        })
        .unwrap();
        // 6,000 rounds shared by 2 nodes, 349 blending operations per message:
        // 1,047,000 of the 1,048,575 a `Quota` holds.
        validate(|parameters| {
            parameters.blend.common.num_blend_layers = NonZero::new(349).unwrap();
        })
        .unwrap();
        // At a peering degree of 4, `⌊2V/3⌋` reaches 5.
        validate(|parameters| {
            parameters.blend.core.target_peering_degree = NonZero::new(4).unwrap();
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
        // 6,000 rounds shared by 2 nodes, 350 blending operations per message.
        let reason = rejection(|parameters| {
            parameters.blend.common.num_blend_layers = NonZero::new(350).unwrap();
        });
        assert!(
            reason.contains("value 1050000 does not fit in 20 bits"),
            "{reason}"
        );
    }

    #[test]
    fn a_core_quota_past_the_poq_circuit_is_refused_when_the_epoch_outlasts_2_to_the_64_seconds() {
        // 765 · 2,808,083 · 4,293,568,058 = 2^63 + 26,902 slots of 2 seconds:
        // an epoch below 2^64 slots, whose duration in seconds is not. Its
        // 2^63 + 26,902 rounds shared by 2 nodes give a quota of
        // 2^62 + 13,451.
        let mut parameters = parameters_with_epoch(2_808_083, 4_293_568_058, [255, 255, 255]);
        parameters.time.slot_duration_in_seconds = NonZero::new(2).unwrap();
        let reason = parameters.validate(None).unwrap_err().to_string();
        assert!(
            reason.contains(
                "The core quota of a network of 2 nodes must fit the `PoQ` circuit: value \
                 4611686018427401355 does not fit in 20 bits"
            ),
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
        // 4 · 2^31 · 2^31 = 2^64, which a saturating product would report as
        // 2^64 − 1, an epoch length below the bound.
        let reason = parameters_with_epoch(1 << 31, 1 << 31, [1, 1, 2])
            .validate(None)
            .unwrap_err()
            .to_string();
        assert!(
            reason.contains("The epoch length of 18446744073709551616 slots"),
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
        // 1,803 bytes with 4 uncles, then 16 per transaction: 65,547 bytes.
        let reason = rejection(|parameters| {
            parameters.cryptarchia.max_uncles = 4;
            parameters.cryptarchia.max_transactions = NonZero::new(3_984).unwrap();
        });
        assert!(
            reason.contains("65547 bytes with 4 uncles and 3984 transactions"),
            "{reason}"
        );
    }

    #[test]
    fn a_largest_block_beyond_a_chain_sync_message_is_refused() {
        // 1,803 bytes with 4 uncles besides the transactions, in a response
        // framed by 1 more: 16 MiB and a byte.
        let reason = rejection(|parameters| {
            parameters.cryptarchia.max_uncles = 4;
            parameters.cryptarchia.max_transactions_size = 16_775_413;
        });
        assert!(
            reason.contains("16777216 bytes with 4 uncles and 16775413 bytes of transactions"),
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
