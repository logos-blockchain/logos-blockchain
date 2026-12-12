use std::time::Duration;

use lb_cryptarchia_engine::{Slot, State, finality_parameters_at};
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

#[cfg(test)]
mod tests {
    use std::num::NonZero;

    use lb_cryptarchia_engine::State::{Bootstrapping, Online};
    use lb_time::era::{EraEntriesAfterGenesis, EraSchedule, EraTiming};
    use lb_utils::math::ProperFraction;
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
        let mut config = ledger_config(NonZero::<u32>::MIN);
        config.consensus_config = lb_cryptarchia_engine::Config::new(
            NonZero::<u32>::MIN,
            ProperFraction::new(1, 10.try_into().unwrap()).unwrap(),
            NonZero::new(k).unwrap(),
            0,
            1f64.try_into().expect("1 > 0"),
            NonZero::<u32>::MIN,
            0,
        );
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
