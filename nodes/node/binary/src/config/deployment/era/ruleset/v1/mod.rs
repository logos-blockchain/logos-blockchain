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

        let finality_floor = self.cryptarchia.finality_floor_in_slots;
        ensure!(
            self.cryptarchia
                .finality_floor_is_derived(message_traversal),
            "The finality floor of {finality_floor} slots is not the value that Finality Floor \
             derives from the finality window, f and T_M."
        );
        Ok(())
    }

    /// `φ` as Finality Floor derives it from the era's `K`, `f` and `T_M`. A
    /// Blend round lasts a slot, so `T_M` in rounds is `T_M` in slots.
    #[must_use]
    pub fn derived_finality_floor(&self) -> u64 {
        self.cryptarchia
            .derived_finality_floor(self.blend.message_traversal_rounds())
    }

    /// `n` of the offline grace period's lower bound `2·T_M + n` slots: the
    /// least whole number with `(1 − f)^n ≤ ε`. `None` if `2·T_M + n` slots
    /// are not shorter than the finality window `K`, so that no offline grace
    /// period fits the era.
    #[must_use]
    pub fn slots_until_a_win(&self) -> Option<u64> {
        let limit = (self.cryptarchia.finality_window_in_slots.get() - 1)
            .checked_sub(self.blend.message_traversal_rounds().checked_mul(2)?)?;
        cryptarchia::slots_until_a_win(self.cryptarchia.slot_activation_coeff.get(), limit)
    }

    /// The shortest offline grace period of the era, `2·T_M + n` slots (see
    /// [`Self::slots_until_a_win`]). `None` if no offline grace period fits
    /// the era.
    #[must_use]
    pub fn shortest_offline_grace_period(&self) -> Option<u64> {
        let n = self.slots_until_a_win()?;
        Some(2 * self.blend.message_traversal_rounds() + n)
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
    use core::num::{NonZero, NonZeroU32, NonZeroU64};
    use std::collections::BTreeMap;

    use lb_core::mantle::gas::Gas;
    use lb_pow_service::single_claim_tx_size;
    use lb_utils::math::{NonNegativeRatio, ProperFraction};

    use super::{
        Parameters,
        cryptarchia::{self, SlotActivationCoeff},
    };
    use crate::config::{
        DeploymentSettings,
        deployment::{InvalidDeployment, era::ruleset::EraRuleset},
    };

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

    /// Sets `K` to the widest the phases allow and `φ` to the derived value,
    /// after `k`, `f`, the phases or `T_M` change.
    fn fit_finality_window(parameters: &mut Parameters) {
        parameters.cryptarchia.finality_window_in_slots =
            parameters.cryptarchia.widest_finality_window();
        fit_finality_floor(parameters);
    }

    /// Sets `φ` to the value Finality Floor derives, after `K`, `f` or `T_M`
    /// change.
    fn fit_finality_floor(parameters: &mut Parameters) {
        parameters.cryptarchia.finality_floor_in_slots = parameters.derived_finality_floor();
    }

    /// The default parameters with `k`, `f = 1/f_inverse` and `W` replaced,
    /// and the widest `K`.
    fn parameters_with(security_param: u32, f_inverse: u32, window: u32) -> Parameters {
        let mut parameters = parameters_with_unfitted_floor(security_param, f_inverse, window);
        fit_finality_floor(&mut parameters);
        parameters
    }

    /// [`parameters_with`], with `φ` left as it is.
    fn parameters_with_unfitted_floor(
        security_param: u32,
        f_inverse: u32,
        window: u32,
    ) -> Parameters {
        let mut parameters = parameters();
        let cryptarchia = &mut parameters.cryptarchia;
        cryptarchia.security_param = NonZero::new(security_param).unwrap();
        cryptarchia.slot_activation_coeff = coeff(1, f_inverse);
        cryptarchia.uncle_reference_window_in_block = NonZero::new(window).unwrap();
        cryptarchia.finality_window_in_slots = cryptarchia.widest_finality_window();
        parameters
    }

    /// Builds the parameters of an era with the given epoch, for the window
    /// tests.
    fn parameters_with_epoch(security_param: u32, f_inverse: u32, phases: [u8; 3]) -> Parameters {
        let mut parameters = parameters_with_unfitted_floor(security_param, f_inverse, 1);
        let epoch_config = &mut parameters.cryptarchia.epoch_config;
        let [stabilization, buffer, nonce_stabilization] =
            phases.map(|phase| NonZero::new(phase).unwrap());
        epoch_config.epoch_stake_distribution_stabilization = stabilization;
        epoch_config.epoch_period_nonce_buffer = buffer;
        epoch_config.epoch_period_nonce_stabilization = nonce_stabilization;
        parameters.cryptarchia.finality_window_in_slots =
            parameters.cryptarchia.widest_finality_window();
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
            fit_finality_window(parameters);
        })
        .unwrap();
        for coefficient in [coeff(1, 1000), coeff(999, 1000)] {
            validate(|parameters| {
                parameters.cryptarchia.slot_activation_coeff = coefficient;
                fit_finality_window(parameters);
            })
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
        // 76,500 rounds shared by 2 nodes, 27 blending operations per message:
        // 1,032,750 of the 1,048,575 a `Quota` holds. `T_M` is then 83 slots,
        // within the 3,600 that 120 blocks span.
        validate(|parameters| {
            parameters.blend.common.num_blend_layers = NonZero::new(27).unwrap();
            parameters.cryptarchia.uncle_reference_window_in_block = NonZero::new(120).unwrap();
            fit_finality_floor(parameters);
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
        // 76,500 rounds shared by 2 nodes, 28 blending operations per message.
        let reason = rejection(|parameters| {
            parameters.blend.common.num_blend_layers = NonZero::new(28).unwrap();
        });
        assert!(
            reason.contains("value 1071000 does not fit in 20 bits"),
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
        // 1,231 blocks span 36,930 slots at f = 1/30.
        let reason = rejection(|parameters| {
            parameters.cryptarchia.uncle_reference_window_in_block = NonZero::new(1_231).unwrap();
        });
        assert!(
            reason.contains(
                "window of 36930 slots is longer than the era's Lottery Constants Finalization \
                 phase, 36900 slots"
            ),
            "{reason}"
        );
    }

    #[test]
    fn an_uncle_reference_window_beyond_the_previous_lottery_constants_finalization_phase_is_refused()
     {
        // Within the era's own phase of 49,200 slots, but not the previous
        // era's.
        let reason = parameters_with(60, 20, 1_231)
            .validate(Some(&parameters_with(30, 20, 12)))
            .unwrap_err()
            .to_string();
        assert!(
            reason.contains(
                "window of 24620 slots is longer than the previous era's Lottery Constants \
                 Finalization phase, 24600 slots"
            ),
            "{reason}"
        );
    }

    #[test]
    fn the_same_uncle_reference_window_is_refused_at_a_lower_f() {
        // 616 blocks span 12,320 slots at f = 1/20, but 24,640 at f = 1/40.
        parameters_with(30, 20, 616)
            .validate(Some(&parameters_with(30, 20, 12)))
            .unwrap();
        let reason = parameters_with(30, 40, 616)
            .validate(Some(&parameters_with(30, 20, 12)))
            .unwrap_err()
            .to_string();
        assert!(
            reason.contains("window of 24640 slots is longer than the previous era's"),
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
                fit_finality_window(parameters);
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
            fit_finality_window(&mut parameters);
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

    /// The specification's reference record for Finality Floor: `K` slots at
    /// `f = 1/f_inverse` and `T_M` slots give `φ`. Every test at the reference
    /// reads it from here.
    struct ReferenceFinality {
        finality_window: u64,
        finality_floor: u64,
        f_inverse: u32,
        message_traversal: u64,
    }

    const REFERENCE_FINALITY: ReferenceFinality = ReferenceFinality {
        finality_window: 36_000,
        finality_floor: 1_001,
        f_inverse: 30,
        message_traversal: 17,
    };

    /// Every shipped era record, by its file.
    fn shipped_records() -> Vec<(&'static str, Parameters)> {
        let schedule = |yaml: &str| {
            let EraRuleset::V1(parameters) = serde_yaml::from_str(yaml).unwrap();
            parameters
        };
        let template = |yaml: &str| {
            let mut eras: BTreeMap<u64, EraRuleset> = serde_yaml::from_str(yaml).unwrap();
            let EraRuleset::V1(parameters) = eras.remove(&0).unwrap();
            parameters
        };
        vec![
            (
                "nodes/node/binary/src/config/deployment/era/schedule/0.yaml",
                schedule(include_str!("../../schedule/0.yaml")),
            ),
            (
                "nodes/node/era/schedule/0.yaml",
                schedule(include_str!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../era/schedule/0.yaml"
                ))),
            ),
            (
                "deployment/ceremony/genesis/standalone/deployment-template.yaml",
                template(include_str!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../../deployment/ceremony/genesis/standalone/deployment-template.yaml"
                ))),
            ),
            (
                "deployment/ceremony/genesis/devnet/deployment-template.yaml",
                template(include_str!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../../deployment/ceremony/genesis/devnet/deployment-template.yaml"
                ))),
            ),
            (
                "deployment/ceremony/genesis/testnet/deployment-template.yaml",
                template(include_str!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../../deployment/ceremony/genesis/testnet/deployment-template.yaml"
                ))),
            ),
        ]
    }

    #[test]
    fn the_reference_finality_floor_follows_from_its_finality_window() {
        let (finality_window, f, message_traversal, finality_floor) = (
            REFERENCE_FINALITY.finality_window,
            1.0 / f64::from(REFERENCE_FINALITY.f_inverse),
            REFERENCE_FINALITY.message_traversal,
            REFERENCE_FINALITY.finality_floor,
        );
        assert_eq!(
            cryptarchia::finality_floor(finality_window, f, message_traversal),
            finality_floor
        );
        assert_only_floor_accepted(finality_window, f, message_traversal, finality_floor);
    }

    /// A round lasts one slot, so `T_M` in rounds is `T_M` in slots.
    #[test]
    fn each_shipped_finality_floor_follows_from_its_record() {
        for (file, record) in shipped_records() {
            let NonNegativeRatio {
                numerator,
                denominator,
            } = record.cryptarchia.slot_activation_coeff.get().get();
            let (finality_window, f, message_traversal, finality_floor) = (
                record.cryptarchia.finality_window_in_slots.get(),
                f64::from(numerator) / f64::from(denominator.get()),
                record.blend.message_traversal_rounds(),
                record.cryptarchia.finality_floor_in_slots,
            );
            assert_eq!(
                cryptarchia::finality_floor(finality_window, f, message_traversal),
                finality_floor,
                "{file}"
            );
            assert_only_floor_accepted(finality_window, f, message_traversal, finality_floor);
        }
    }

    fn proper_fraction(numerator: u32, denominator: u32) -> ProperFraction {
        ProperFraction::new(numerator, NonZero::new(denominator).unwrap()).unwrap()
    }

    /// `n` is exact where `1/(1 − f)` is a power of ten, at which a float
    /// logarithm can land on either side of a whole number.
    #[test]
    fn slots_until_a_win_is_exact_at_the_ties() {
        assert_eq!(
            cryptarchia::slots_until_a_win(proper_fraction(9, 10), u64::MAX),
            Some(9)
        );
        assert_eq!(
            cryptarchia::slots_until_a_win(proper_fraction(999, 1000), u64::MAX),
            Some(3)
        );
    }

    #[test]
    fn slots_until_a_win_is_the_least_n_with_no_win_at_most_epsilon() {
        for (f, n) in [
            (proper_fraction(1, 2), 30),
            (proper_fraction(1, 10), 197),
            (proper_fraction(1, 30), 612),
        ] {
            assert_eq!(
                cryptarchia::slots_until_a_win(f, u64::MAX),
                Some(n),
                "{f:?}"
            );
            assert_eq!(cryptarchia::slots_until_a_win(f, n), Some(n), "{f:?}");
            assert_eq!(cryptarchia::slots_until_a_win(f, n - 1), None, "{f:?}");
        }
    }

    /// `ρ = rate_num / rate_den` pays 97% of the `PoW` reward pool across two
    /// weeks: `1 − 0.03^(epoch seconds / 1,209,600)`, to the nearest
    /// thousandth.
    #[test]
    fn each_shipped_pow_payout_rate_follows_from_its_epoch() {
        for (file, record) in shipped_records() {
            let epoch_seconds = record.cryptarchia.slots_per_epoch() as f64
                * record.time.slot_duration().as_secs_f64();
            let thousandths = (1000.0 * (1.0 - 0.03f64.powf(epoch_seconds / 1_209_600.0))).round();
            let reward = &record.cryptarchia.pow_config.reward;
            assert_eq!(
                reward.rate_num as f64 * 1000.0,
                thousandths * reward.rate_den.get() as f64,
                "{file}"
            );
        }
    }

    /// Asserts that the two-point check accepts `finality_floor` and refuses
    /// the values next to it.
    fn assert_only_floor_accepted(
        finality_window: u64,
        f: f64,
        message_traversal: u64,
        finality_floor: u64,
    ) {
        let accepts = |n| cryptarchia::is_finality_floor(finality_window, f, message_traversal, n);
        let case = format!("K {finality_window}, f {f}, T_M {message_traversal}");
        assert!(accepts(finality_floor), "{case}: φ {finality_floor}");
        assert!(!accepts(finality_floor + 1), "{case}: φ + 1");
        if let Some(below) = finality_floor.checked_sub(1) {
            assert!(!accepts(below), "{case}: φ − 1");
        }
    }

    #[test]
    fn the_two_point_check_accepts_exactly_the_derived_finality_floor() {
        for finality_window in [100, 1_000, 10_000, 36_000, 75_600] {
            for f_inverse in [2, 20, 30] {
                for message_traversal in [3, 5, 17] {
                    let f = 1.0 / f64::from(f_inverse);
                    assert_only_floor_accepted(
                        finality_window,
                        f,
                        message_traversal,
                        cryptarchia::finality_floor(finality_window, f, message_traversal),
                    );
                }
            }
        }
    }

    #[test]
    fn each_shipped_record_is_accepted() {
        for (file, record) in shipped_records() {
            record
                .validate(None)
                .unwrap_or_else(|error| panic!("{file}: {error}"));
        }
    }

    #[test]
    fn a_finality_window_shorter_than_twice_the_genesis_density_window_is_refused() {
        // k = 30 and f = 1/30: `s_gen = ⌊k/4f⌋ = 225`.
        let with_finality_window = |slots| {
            validate(|parameters| {
                parameters.cryptarchia.finality_window_in_slots = NonZeroU64::new(slots).unwrap();
                fit_finality_floor(parameters);
            })
        };
        let reason = with_finality_window(449).unwrap_err().to_string();
        assert!(
            reason.contains(
                "The finality window of 449 slots is shorter than twice the Genesis density \
                 window, 2\u{b7}225 slots"
            ),
            "{reason}"
        );
        with_finality_window(450).unwrap();
    }

    #[test]
    fn a_finality_window_as_long_as_a_waiting_phase_is_refused() {
        // k = 30 and f = 1/30: the Stake Distribution Snapshot phase is
        // 41 · 900 = 36,900 slots, and 42 · 900 = 37,800 slots the Lottery
        // Constants Finalization phase.
        let with_finality_window = |slots, nonce_stabilization| {
            validate(|parameters| {
                let cryptarchia = &mut parameters.cryptarchia;
                cryptarchia.finality_window_in_slots = NonZeroU64::new(slots).unwrap();
                cryptarchia.epoch_config.epoch_period_nonce_stabilization =
                    NonZero::new(nonce_stabilization).unwrap();
                fit_finality_floor(parameters);
            })
        };
        let reason = with_finality_window(36_900, 42).unwrap_err().to_string();
        assert!(
            reason.contains(
                "The Stake Distribution Snapshot phase of 36900 slots does not last longer than \
                 the finality window of 36900 slots"
            ),
            "{reason}"
        );
        with_finality_window(36_899, 42).unwrap();
        // The Lottery Constants Finalization phase is then 2 · 900 = 1,800
        // slots.
        let reason = with_finality_window(1_800, 2).unwrap_err().to_string();
        assert!(
            reason.contains(
                "The Lottery Constants Finalization phase of 1800 slots does not last longer \
                 than the finality window of 1800 slots"
            ),
            "{reason}"
        );
        with_finality_window(1_799, 2).unwrap();
    }

    #[test]
    fn the_widest_finality_window_is_the_widest_accepted() {
        for (security_param, f_inverse, phases) in [
            (30, 30, [3, 3, 4]),
            (30, 30, [3, 3, 2]),
            (8, 2, [3, 3, 4]),
            (3, 10, [1, 1, 1]),
            (120, 30, [3, 3, 4]),
        ] {
            let mut parameters = parameters_with_epoch(security_param, f_inverse, phases);
            parameters.cryptarchia.uncle_reference_window_in_block =
                NonZero::new(parameters.cryptarchia.widest_uncle_reference_window()).unwrap();
            fit_finality_floor(&mut parameters);
            parameters.validate(None).unwrap();
            parameters.cryptarchia.finality_window_in_slots = parameters
                .cryptarchia
                .finality_window_in_slots
                .checked_add(1)
                .unwrap();
            fit_finality_floor(&mut parameters);
            let reason = parameters.validate(None).unwrap_err().to_string();
            assert!(
                reason.contains("does not last longer than the finality window"),
                "{reason}"
            );
        }
    }

    #[test]
    fn a_finality_floor_other_than_the_derived_one_is_refused() {
        let mut parameters = parameters();
        let derived = parameters.derived_finality_floor();
        assert!(
            derived > 0,
            "the default record derives a floor of {derived} slots"
        );
        parameters.validate(None).unwrap();
        for finality_floor in [derived - 1, derived + 1] {
            parameters.cryptarchia.finality_floor_in_slots = finality_floor;
            let reason = parameters.validate(None).unwrap_err().to_string();
            assert!(
                reason.contains(&format!(
                    "The finality floor of {finality_floor} slots is not the value that Finality \
                     Floor derives from the finality window, f and T_M."
                )),
                "{reason}"
            );
        }
    }
}
