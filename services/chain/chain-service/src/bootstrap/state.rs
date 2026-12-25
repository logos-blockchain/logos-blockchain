use std::time::Duration;

use lb_core::header::HeaderId;
use lb_cryptarchia_engine::{Cryptarchia, EraSchedule, Slot, State, finality_parameters_at};
use lb_ledger::config::EraScheduledConfig;
use lb_log_targets::chain;
use lb_time::era::EraTimingSchedule;
use tracing::{info, warn};

use crate::states::LastEngineState;

const LOG_TARGET: &str = chain::service::bootstrap::OFFLINE_GRACE_PERIOD;

/// What a start knows when it sets the fork choice rule.
pub struct Start<'a> {
    /// Whether the operator set the Bootstrap rule.
    pub force_bootstrap: bool,
    /// The stored record: `None` at a start without one.
    pub record: Option<&'a LastEngineState>,
    /// Whether a start without a record starts from a checkpoint block rather
    /// than from the Genesis block.
    pub from_checkpoint: bool,
    /// The slot of the tip of the loaded `c_loc`.
    pub tip_slot: Slot,
    /// The slot of the clock.
    pub clock: Slot,
    /// `T_offline`.
    pub offline_limit: Duration,
    /// The eras, for `K` of the Genesis era.
    pub eras: &'a EraScheduledConfig,
    /// The eras, for the time at which a slot starts.
    pub timing: &'a EraTimingSchedule,
}

/// The fork choice rule a start sets, and the slot at which the node last
/// switched to the Online rule.
pub fn choose_engine_state(start: &Start<'_>) -> (State, Option<Slot>) {
    let switched = start.record.and_then(|record| record.switched_to_online_at);
    if start.force_bootstrap {
        return (State::Bootstrapping, switched);
    }
    let Some(record) = start.record else {
        let finality_window = finality_parameters_at(start.eras, Slot::genesis(), |config| {
            &config.consensus_config
        })
        .finality_window;
        if start.from_checkpoint || start.clock.into_inner() >= finality_window.get() {
            return (State::Bootstrapping, None);
        }
        return (State::Online, Some(start.clock));
    };
    if record.state.is_bootstrapping() {
        return (State::Bootstrapping, switched);
    }
    let last_online = last_online(start.tip_slot, switched);
    if start.clock < last_online {
        warn!(
            target: LOG_TARGET, clock = ?start.clock, tip = ?start.tip_slot, ?switched,
            "the clock is before the tip or the switch to the Online rule, so bootstrapping",
        );
        return (State::Bootstrapping, switched);
    }
    if offline_longer_than(start.timing, last_online, start.clock, start.offline_limit) {
        return (State::Bootstrapping, switched);
    }
    (State::Online, switched)
}

/// What the skip of the Prolonged Bootstrap Period reads, as it was when the
/// node last set or switched to the Bootstrap rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootstrapEntry {
    /// The fork choice rule the node loaded: the stored record's at a start,
    /// `None` without one, and the Online rule at a switch while running.
    pub loaded_rule: Option<State>,
    /// Whether the operator set the Bootstrap rule.
    pub force_bootstrap: bool,
    /// The slot of the tip of the loaded `c_loc`.
    pub tip_slot: Slot,
    /// The slot of the clock.
    pub clock: Slot,
    /// The slot at which the node last switched to the Online rule.
    pub switched_to_online_at: Option<Slot>,
}

impl BootstrapEntry {
    /// The entry of a start that loaded `record` and the tip at `tip_slot`.
    #[must_use]
    pub fn at_start(
        record: Option<&LastEngineState>,
        force_bootstrap: bool,
        tip_slot: Slot,
        clock: Slot,
    ) -> Self {
        Self {
            loaded_rule: record.map(|record| record.state),
            force_bootstrap,
            tip_slot,
            clock,
            switched_to_online_at: record.and_then(|record| record.switched_to_online_at),
        }
    }

    /// Whether the node skips the Prolonged Bootstrap Period. `config` reads
    /// the consensus config of an era of `eras`.
    pub fn skips_prolonged_bootstrap_period<Parameters>(
        &self,
        eras: &EraSchedule<Parameters>,
        config: impl Fn(&Parameters) -> &lb_cryptarchia_engine::Config,
    ) -> bool {
        if self.loaded_rule != Some(State::Online) || self.force_bootstrap {
            return false;
        }
        if self.clock < self.tip_slot
            || self
                .switched_to_online_at
                .is_some_and(|switched| self.clock < switched)
        {
            return false;
        }
        let k = finality_parameters_at(eras, self.tip_slot, config)
            .finality_window
            .get();
        self.clock
            .into_inner()
            .saturating_sub(self.tip_slot.into_inner())
            <= k
    }
}

/// The later of the slot of the tip and the slot of the last switch to the
/// Online rule.
pub fn last_online(tip_slot: Slot, switched_to_online_at: Option<Slot>) -> Slot {
    switched_to_online_at.map_or(tip_slot, |slot| slot.max(tip_slot))
}

/// Whether the time from the start of the slot `last_online` to the start of
/// the slot `clock` exceeds `offline_limit`. Each slot counts with the slot
/// duration of its era.
pub fn offline_longer_than(
    timing: &EraTimingSchedule,
    last_online: Slot,
    clock: Slot,
    offline_limit: Duration,
) -> bool {
    let offline = timing.time_of(clock) - timing.time_of(last_online);
    let too_long = offline > offline_limit;
    if too_long {
        info!(
            target: LOG_TARGET, %offline, limit = ?offline_limit,
            "offline longer than allowed, so bootstrapping",
        );
    }
    too_long
}

/// The latest blocks of `chain` whose slots lie at least `T_offline`, `s_gen`
/// and `K` behind the slot of its tip, where each exists. `T_offline` counts
/// each slot with the slot duration of its era. `s_gen` and `K` are those of
/// the era of the block.
pub fn last_round_known_blocks(
    chain: &Cryptarchia<HeaderId>,
    timing: &EraTimingSchedule,
    offline_limit: Duration,
) -> Vec<HeaderId> {
    let s_gen = |slot| finality_parameters_at(chain.era_schedule(), slot, |config| config).s_gen;
    [
        chain.latest_block_behind_tip(|slot, tip_slot| {
            timing.time_of(tip_slot) - timing.time_of(slot) >= offline_limit
        }),
        chain.latest_block_behind_tip(|slot, tip_slot| {
            tip_slot.into_inner() - slot.into_inner() >= s_gen(slot).get()
        }),
        chain.block_k_behind_tip(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

#[cfg(test)]
mod tests {
    use std::num::NonZero;

    use lb_cryptarchia_engine::State::{Bootstrapping, Online};
    use lb_time::era::{EraEntriesAfterGenesis, EraTiming};
    use lb_utils::math::PositiveU32Ratio;
    use time::OffsetDateTime;

    use super::*;
    use crate::tests::{ledger_config, schedule};

    /// `T_offline`.
    const OFFLINE_LIMIT: Duration = Duration::from_secs(20);

    // `K` of the Genesis era, and of the era from epoch 1 (slot 100).
    const GENESIS_K: u64 = 150;
    const LATER_K: u64 = 30;

    // An era of 100-slot epochs with `K` slots.
    fn era_with_k(k: u64) -> lb_ledger::Config {
        era_with(NonZero::<u32>::MIN, k)
    }

    // An era of 100-slot epochs with security parameter `k`, `f` of 1/10, so
    // `s_gen` of `⌊2.5 k⌋` slots, and `K` slots.
    fn era_with(security_param: NonZero<u32>, finality_window: u64) -> lb_ledger::Config {
        let mut config = ledger_config(NonZero::<u32>::MIN);
        config.consensus_config = lb_cryptarchia_engine::Config::new(
            security_param,
            lb_cryptarchia_engine::SlotActivationCoeff::new(1, 10.try_into().unwrap()).unwrap(),
            NonZero::new(finality_window).unwrap(),
            0,
            PositiveU32Ratio::ONE,
            NonZero::<u32>::MIN,
            0,
        )
        .unwrap();
        config
    }

    // The Genesis era, then a later era from epoch 1 whose slots last twice as
    // long and whose `K` is shorter.
    fn eras() -> (std::sync::Arc<EraScheduledConfig>, EraTimingSchedule) {
        let eras = schedule(era_with_k(GENESIS_K), [(1, era_with_k(LATER_K))]);
        assert_eq!(
            eras.at_slot(Slot::new(100)).first_slot,
            Slot::new(100),
            "the later era starts at slot 100"
        );
        let timing = |seconds| EraTiming {
            slot_duration: Duration::from_secs(seconds),
            epoch_length: NonZero::new(100).unwrap(),
        };
        let timing = EraSchedule::new(
            OffsetDateTime::UNIX_EPOCH,
            timing(1),
            EraEntriesAfterGenesis::try_from_iter([(NonZero::<u32>::MIN, timing(2))]).unwrap(),
        )
        .unwrap();
        (eras, timing)
    }

    // The local chain on `eras` with a block at each slot up to `tip_slot`.
    fn chain_up_to(eras: &EraScheduledConfig, tip_slot: u8) -> Cryptarchia<HeaderId> {
        let id = |slot: u8| HeaderId::from([slot; 32]);
        let mut chain = Cryptarchia::from_lib(
            id(0),
            id(0),
            std::sync::Arc::new(eras.map(|era| era.parameters.consensus_config.clone())),
            Bootstrapping,
            Slot::genesis(),
            0,
            &[],
        );
        for slot in 1..=tip_slot {
            chain
                .receive_block(id(slot), id(slot - 1), Slot::new(slot.into()), &[])
                .unwrap();
        }
        chain
    }

    #[test]
    fn the_last_round_names_the_blocks_t_offline_s_gen_and_k_behind_the_tip() {
        // Slots of 1 s until slot 100 and of 2 s after. `s_gen` is 2 and `K`
        // 150 in the Genesis era, and 7 and 30 from slot 100. `T_offline` is
        // 20 s.
        let (_, timing) = eras();
        let eras = schedule(
            era_with(NonZero::<u32>::MIN, GENESIS_K),
            [(1, era_with(NonZero::new(3).unwrap(), LATER_K))],
        );
        let s_gen = |slot: u64| {
            finality_parameters_at(&eras, Slot::new(slot), |era| &era.consensus_config).s_gen
        };
        assert_eq!((s_gen(99).get(), s_gen(100).get()), (2, 7));
        let known = |tip_slot| {
            last_round_known_blocks(&chain_up_to(&eras, tip_slot), &timing, OFFLINE_LIMIT)
        };
        let id = |slot: u8| HeaderId::from([slot; 32]);

        assert_eq!(
            known(105),
            [id(90), id(99)],
            "slot 90 starts 20 s before slot 105; 105 - 99 >= s_gen of slot 99; \
             no block lies its K behind"
        );
        assert_eq!(
            known(140),
            [id(130), id(133), id(110)],
            "slot 130 starts 20 s before slot 140; 140 - 133 is s_gen and \
             140 - 110 is K of their era"
        );
    }

    fn record(state: State, switched_to_online_at: Option<u64>) -> LastEngineState {
        LastEngineState {
            state,
            switched_to_online_at: switched_to_online_at.map(Slot::new),
        }
    }

    // The rule a start sets with `record`, at `clock`, with the tip at
    // `tip_slot`.
    fn choose(
        force_bootstrap: bool,
        record: Option<&LastEngineState>,
        from_checkpoint: bool,
        tip_slot: u64,
        clock: u64,
    ) -> (State, Option<Slot>) {
        let (eras, timing) = eras();
        choose_engine_state(&Start {
            force_bootstrap,
            record,
            from_checkpoint,
            tip_slot: Slot::new(tip_slot),
            clock: Slot::new(clock),
            offline_limit: OFFLINE_LIMIT,
            eras: &eras,
            timing: &timing,
        })
    }

    /// A start that loaded the Online rule, without the operator's flag, with
    /// the tip at `tip_slot` and the clock at `clock`.
    fn online_entry(tip_slot: u64, clock: u64) -> BootstrapEntry {
        BootstrapEntry {
            loaded_rule: Some(Online),
            force_bootstrap: false,
            tip_slot: Slot::new(tip_slot),
            clock: Slot::new(clock),
            switched_to_online_at: None,
        }
    }

    fn skips(entry: BootstrapEntry) -> bool {
        let (eras, _) = eras();
        entry.skips_prolonged_bootstrap_period(&eras, |config| &config.consensus_config)
    }

    #[test]
    fn the_period_is_skipped_while_the_tip_lies_at_most_k_behind_the_clock() {
        assert!(skips(online_entry(10, 10 + GENESIS_K)));
        assert!(!skips(online_entry(10, 11 + GENESIS_K)));
    }

    #[test]
    fn the_period_reads_k_of_the_era_of_the_tip() {
        // The tip in the Genesis era, the clock in the later era.
        assert!(skips(online_entry(90, 90 + GENESIS_K)));
        assert!(!skips(online_entry(90, 91 + GENESIS_K)));
        // The tip in the later era.
        assert!(skips(online_entry(120, 120 + LATER_K)));
        assert!(!skips(online_entry(120, 121 + LATER_K)));
    }

    #[test]
    fn the_period_is_not_skipped_without_a_loaded_online_rule() {
        let entry = online_entry(10, 20);
        assert!(skips(entry));
        assert!(!skips(BootstrapEntry {
            loaded_rule: Some(Bootstrapping),
            ..entry
        }));
        assert!(!skips(BootstrapEntry {
            loaded_rule: None,
            ..entry
        }));
    }

    #[test]
    fn the_period_is_not_skipped_with_the_operator_flag() {
        assert!(!skips(BootstrapEntry {
            force_bootstrap: true,
            ..online_entry(10, 20)
        }));
    }

    #[test]
    fn the_period_is_not_skipped_with_the_clock_before_the_tip() {
        assert!(skips(online_entry(50, 50)));
        assert!(!skips(online_entry(50, 49)));
    }

    #[test]
    fn the_period_is_not_skipped_with_the_clock_before_the_switch() {
        let at_switch = |clock| BootstrapEntry {
            switched_to_online_at: Some(Slot::new(30)),
            ..online_entry(10, clock)
        };
        assert!(skips(at_switch(30)));
        assert!(!skips(at_switch(29)));
    }

    #[test]
    fn a_start_reads_the_loaded_record() {
        assert_eq!(
            BootstrapEntry::at_start(
                Some(&record(Online, Some(7))),
                true,
                Slot::new(9),
                Slot::new(11)
            ),
            BootstrapEntry {
                loaded_rule: Some(Online),
                force_bootstrap: true,
                tip_slot: Slot::new(9),
                clock: Slot::new(11),
                switched_to_online_at: Some(Slot::new(7)),
            }
        );
        assert_eq!(
            BootstrapEntry::at_start(None, false, Slot::new(9), Slot::new(11)).loaded_rule,
            None
        );
    }

    #[test]
    fn the_time_offline_counts_each_slot_with_the_duration_of_its_era() {
        let (_, timing) = eras();
        // Slots 90 to 100 last 1 s, and slots from 100 on 2 s.
        assert!(!offline_longer_than(
            &timing,
            Slot::new(90),
            Slot::new(105),
            OFFLINE_LIMIT
        ));
        assert!(offline_longer_than(
            &timing,
            Slot::new(90),
            Slot::new(106),
            OFFLINE_LIMIT
        ));
    }

    #[test]
    fn the_operator_sets_the_bootstrap_rule() {
        let online = record(Online, Some(10));
        assert_eq!(
            choose(true, Some(&online), false, 10, 10),
            (Bootstrapping, Some(Slot::new(10)))
        );
        assert_eq!(choose(true, None, false, 0, 0), (Bootstrapping, None));
    }

    #[test]
    fn a_start_without_a_record_from_a_checkpoint_bootstraps() {
        assert_eq!(choose(false, None, true, 0, 0), (Bootstrapping, None));
    }

    #[test]
    fn a_start_without_a_record_from_genesis_is_online_before_k() {
        assert_eq!(
            choose(false, None, false, 0, GENESIS_K - 1),
            (Online, Some(Slot::new(GENESIS_K - 1)))
        );
        assert_eq!(
            choose(false, None, false, 0, GENESIS_K),
            (Bootstrapping, None)
        );
    }

    #[test]
    fn a_start_from_genesis_reads_k_of_the_genesis_era() {
        // Past `K` of the era of the clock, before `K` of the Genesis era.
        let clock = 100 + LATER_K;
        assert!(clock < GENESIS_K);
        assert_eq!(
            choose(false, None, false, 0, clock),
            (Online, Some(Slot::new(clock)))
        );
    }

    #[test]
    fn a_restart_under_the_bootstrap_rule_bootstraps() {
        let bootstrapping = record(Bootstrapping, Some(10));
        assert_eq!(
            choose(false, Some(&bootstrapping), false, 10, 10),
            (Bootstrapping, Some(Slot::new(10)))
        );
    }

    #[test]
    fn a_restart_with_the_clock_before_the_tip_bootstraps() {
        let online = record(Online, Some(40));
        assert_eq!(
            choose(false, Some(&online), false, 50, 49),
            (Bootstrapping, Some(Slot::new(40)))
        );
        assert_eq!(
            choose(false, Some(&online), false, 50, 50),
            (Online, Some(Slot::new(40)))
        );
    }

    #[test]
    fn a_restart_with_the_clock_before_the_switch_bootstraps() {
        let online = record(Online, Some(60));
        assert_eq!(
            choose(false, Some(&online), false, 50, 59),
            (Bootstrapping, Some(Slot::new(60)))
        );
        assert_eq!(
            choose(false, Some(&online), false, 50, 60),
            (Online, Some(Slot::new(60)))
        );
    }

    #[test]
    fn a_restart_offline_longer_than_t_offline_bootstraps() {
        // The tip is later than the switch, and is the slot the time runs from.
        let online = record(Online, Some(5));
        assert_eq!(
            choose(false, Some(&online), false, 10, 30),
            (Online, Some(Slot::new(5)))
        );
        assert_eq!(
            choose(false, Some(&online), false, 10, 31),
            (Bootstrapping, Some(Slot::new(5)))
        );
        // The switch is later than the tip.
        let online = record(Online, Some(10));
        assert_eq!(
            choose(false, Some(&online), false, 5, 30),
            (Online, Some(Slot::new(10)))
        );
        assert_eq!(
            choose(false, Some(&online), false, 5, 31),
            (Bootstrapping, Some(Slot::new(10)))
        );
    }

    #[test]
    fn the_time_offline_is_read_in_the_slot_duration_of_each_era() {
        // Slot 94 starts at 94 s. Slot 107 starts at 114 s and slot 108 at
        // 116 s, in 2 s slots from slot 100 at 100 s.
        let online = record(Online, Some(94));
        assert_eq!(
            choose(false, Some(&online), false, 94, 107),
            (Online, Some(Slot::new(94)))
        );
        assert_eq!(
            choose(false, Some(&online), false, 94, 108),
            (Bootstrapping, Some(Slot::new(94)))
        );
    }
}
