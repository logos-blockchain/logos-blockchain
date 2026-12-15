//! The schedule fingerprint the leader reports in the headers it proposes, as
//! [Readiness] describes.
//!
//! [Readiness]: https://lip.logos.co/blockchain/raw/bedrock-eras.html#readiness

use lb_chain_service::Epoch;
use lb_core::era::ForkFingerprint;
use lb_cryptarchia_engine::EraSchedule;

/// The node's schedule fingerprint in `epoch`, with `fork_fingerprints` the
/// fingerprint of the fork of every era of its schedule: that of the next era,
/// the first that has not begun in `epoch`, or, when the schedule holds no
/// later era, that of the era of `epoch`, its last.
///
/// The fork digest of an era covers the eras before it and none after it, so
/// the fingerprint does not depend on the eras the schedule holds after the
/// next. A node of an older release whose schedule ends with that era reports
/// the same fingerprint, and so counts the nodes of newer releases among those
/// ready for the era. An era begins at the first slot of an epoch, so the
/// fingerprint changes only there.
#[must_use]
pub fn schedule_fingerprint_in(
    fork_fingerprints: &EraSchedule<ForkFingerprint>,
    epoch: Epoch,
) -> ForkFingerprint {
    let next_era_or_last = fork_fingerprints
        .iter()
        .find(|era| era.first_epoch > epoch)
        .or_else(|| fork_fingerprints.iter().next_back())
        .expect("A schedule has at least its genesis era.");
    *next_era_or_last.parameters
}

/// The schedule fingerprint a leader reports in the headers it proposes.
///
/// The leader changes the fingerprint it reports only at the first slot of an
/// epoch, across restarts. In every epoch after the one it starts in, it
/// reports the node's schedule fingerprint ([`schedule_fingerprint_in`]),
/// which changes when an era begins. In the epoch it starts in, it keeps
/// reporting the fingerprint it reported before, which differs when the node
/// is updated to a release that changes the next era of its schedule. Every
/// node whose schedule changes within an epoch then switches at the same slot,
/// so the share of the blocks that carry a fingerprint steps once for all of
/// them, rather than at the restart of each, where the step would show the
/// stake of the node that restarted.
///
/// A leader switches only at the start of an epoch it runs through: one that
/// starts again after the epoch it was to switch at has begun, without having
/// switched, switches at the start of the epoch after the one it starts in. A
/// leader that has never reported a fingerprint takes that of the fork in
/// force as the one it reported before: the fingerprint that every node whose
/// schedule holds no era after the one in force reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportedScheduleFingerprint {
    /// The fingerprint of the fork of every era of the node's schedule.
    fork_fingerprints: EraSchedule<ForkFingerprint>,
    /// The node's schedule fingerprint in the epoch the leader is in.
    scheduled: ForkFingerprint,
    /// The fingerprint the leader reports.
    reported: ForkFingerprint,
    /// The epoch from whose first slot the leader reports the node's schedule
    /// fingerprint: the one after the epoch it started in. `None` past the
    /// last epoch the node can count, which never begins.
    switch_epoch: Option<Epoch>,
}

impl ReportedScheduleFingerprint {
    /// What a leader that starts in `epoch` reports, with `fork_fingerprints`
    /// the fingerprint of the fork of every era of the node's schedule, and
    /// `last_reported` the last fingerprint it reported from its schedule,
    /// kept across restarts, if any.
    #[must_use]
    pub fn starting_in(
        epoch: Epoch,
        fork_fingerprints: EraSchedule<ForkFingerprint>,
        last_reported: Option<ForkFingerprint>,
    ) -> Self {
        let in_force = *fork_fingerprints.at_epoch(epoch).parameters;
        Self {
            scheduled: schedule_fingerprint_in(&fork_fingerprints, epoch),
            reported: last_reported.unwrap_or(in_force),
            switch_epoch: epoch.into_inner().checked_add(1).map(Epoch::new),
            fork_fingerprints,
        }
    }

    /// Moves the leader to `epoch`: from the first slot of the epoch after the
    /// one it started in, it reports the node's schedule fingerprint in the
    /// epoch it is in.
    pub fn advance_to(&mut self, epoch: Epoch) {
        self.scheduled = schedule_fingerprint_in(&self.fork_fingerprints, epoch);
        if self
            .switch_epoch
            .is_some_and(|switch_epoch| epoch >= switch_epoch)
        {
            self.reported = self.scheduled;
        }
    }

    /// The fingerprint the leader reports in the headers it proposes.
    #[must_use]
    pub const fn reported(&self) -> ForkFingerprint {
        self.reported
    }

    /// The node's schedule fingerprint in the epoch the leader is in, which it
    /// reports from the first slot of the epoch after the one it started in.
    #[must_use]
    pub const fn scheduled(&self) -> ForkFingerprint {
        self.scheduled
    }

    /// The fingerprint to keep across restarts: the node's schedule
    /// fingerprint, once the leader reports it. `None` while the leader
    /// reports another one, so that what was kept stays and a restart does not
    /// bring the switch forward.
    #[must_use]
    pub fn fingerprint_to_keep(&self) -> Option<ForkFingerprint> {
        (self.reported == self.scheduled).then_some(self.reported)
    }
}

#[cfg(test)]
mod tests {
    use core::{iter::once, num::NonZero, time::Duration};

    use lb_time::era::{EraEntriesAfterGenesis, EraTiming};
    use time::OffsetDateTime;

    use super::*;

    /// The fingerprints of the forks of the eras of a schedule.
    const ERA_0: ForkFingerprint = ForkFingerprint::new([0x00, 0x01]);
    const ERA_1: ForkFingerprint = ForkFingerprint::new([0x10, 0x11]);
    const ERA_2: ForkFingerprint = ForkFingerprint::new([0x20, 0x21]);
    /// The fingerprint a node reported before an update that changed the next
    /// era of its schedule.
    const PREVIOUS: ForkFingerprint = ForkFingerprint::new([0x11, 0x22]);

    fn epoch(epoch: u32) -> Epoch {
        Epoch::new(epoch)
    }

    /// A schedule whose genesis era has the fork fingerprint `genesis`, and
    /// whose later eras begin at the epochs `later` lists, with theirs.
    fn schedule(
        genesis: ForkFingerprint,
        later: &[(u32, ForkFingerprint)],
    ) -> EraSchedule<ForkFingerprint> {
        let timing = EraTiming {
            slot_duration: Duration::from_secs(1),
            epoch_length: NonZero::new(10).unwrap(),
        };
        let after_genesis = EraEntriesAfterGenesis::try_from_iter(
            later
                .iter()
                .map(|&(first_epoch, _)| (NonZero::new(first_epoch).unwrap(), timing)),
        )
        .unwrap();
        let fingerprints: Vec<_> = once(genesis)
            .chain(later.iter().map(|&(_, fingerprint)| fingerprint))
            .collect();
        EraSchedule::new(OffsetDateTime::UNIX_EPOCH, timing, after_genesis)
            .unwrap()
            .map(|era| fingerprints[usize::from(era.era.into_inner())])
    }

    /// A schedule in whose first epochs era 1 is pending, from epoch 100, and
    /// era 2 after it, from epoch 200.
    fn two_pending_eras() -> EraSchedule<ForkFingerprint> {
        schedule(ERA_0, &[(100, ERA_1), (200, ERA_2)])
    }

    #[test]
    fn the_schedule_fingerprint_is_that_of_the_next_era() {
        let schedule = two_pending_eras();
        assert_eq!(schedule_fingerprint_in(&schedule, epoch(0)), ERA_1);
        assert_eq!(schedule_fingerprint_in(&schedule, epoch(99)), ERA_1);
        // Era 1 begins, and era 2 is the next.
        assert_eq!(schedule_fingerprint_in(&schedule, epoch(100)), ERA_2);
        assert_eq!(schedule_fingerprint_in(&schedule, epoch(199)), ERA_2);
    }

    #[test]
    fn a_schedule_that_holds_no_later_era_reports_the_era_in_force() {
        let schedule = two_pending_eras();
        assert_eq!(schedule_fingerprint_in(&schedule, epoch(200)), ERA_2);
        assert_eq!(schedule_fingerprint_in(&schedule, epoch(u32::MAX)), ERA_2);

        let genesis_only = self::schedule(ERA_0, &[]);
        assert_eq!(schedule_fingerprint_in(&genesis_only, epoch(0)), ERA_0);
        assert_eq!(schedule_fingerprint_in(&genesis_only, epoch(7)), ERA_0);
    }

    #[test]
    fn eras_after_the_next_do_not_change_the_schedule_fingerprint() {
        // A newer release keeps the eras of an older one, and adds one.
        let older = schedule(ERA_0, &[(100, ERA_1)]);
        let newer = two_pending_eras();
        for epoch in [epoch(0), epoch(99)] {
            assert_eq!(schedule_fingerprint_in(&older, epoch), ERA_1);
            assert_eq!(schedule_fingerprint_in(&newer, epoch), ERA_1);
        }
        // Once era 1 begins, only the newer release schedules an era after it.
        assert_eq!(schedule_fingerprint_in(&older, epoch(100)), ERA_1);
        assert_eq!(schedule_fingerprint_in(&newer, epoch(100)), ERA_2);
    }

    #[test]
    fn an_unchanged_schedule_is_reported_from_the_start() {
        let mut fingerprint =
            ReportedScheduleFingerprint::starting_in(epoch(7), two_pending_eras(), Some(ERA_1));
        assert_eq!(fingerprint.reported(), ERA_1);
        assert_eq!(fingerprint.fingerprint_to_keep(), Some(ERA_1));

        fingerprint.advance_to(epoch(8));
        assert_eq!(fingerprint.reported(), ERA_1);
    }

    #[test]
    fn a_changed_schedule_is_reported_from_the_first_slot_of_the_next_epoch() {
        let mut fingerprint =
            ReportedScheduleFingerprint::starting_in(epoch(7), two_pending_eras(), Some(PREVIOUS));
        assert_eq!(fingerprint.reported(), PREVIOUS);
        assert_eq!(fingerprint.scheduled(), ERA_1);
        assert_eq!(fingerprint.fingerprint_to_keep(), None);

        // Every slot left of the epoch the leader started in.
        fingerprint.advance_to(epoch(7));
        assert_eq!(fingerprint.reported(), PREVIOUS);
        assert_eq!(fingerprint.fingerprint_to_keep(), None);

        fingerprint.advance_to(epoch(8));
        assert_eq!(fingerprint.reported(), ERA_1);
        assert_eq!(fingerprint.fingerprint_to_keep(), Some(ERA_1));

        fingerprint.advance_to(epoch(9));
        assert_eq!(fingerprint.reported(), ERA_1);
    }

    #[test]
    fn a_restart_within_the_epoch_keeps_the_previous_fingerprint_until_the_epoch_ends() {
        let before_restart =
            ReportedScheduleFingerprint::starting_in(epoch(7), two_pending_eras(), Some(PREVIOUS));
        // Nothing new is kept, so the restart finds the previous fingerprint.
        let kept = before_restart.fingerprint_to_keep().or(Some(PREVIOUS));

        let mut after_restart =
            ReportedScheduleFingerprint::starting_in(epoch(7), two_pending_eras(), kept);
        assert_eq!(after_restart.reported(), PREVIOUS);

        after_restart.advance_to(epoch(8));
        assert_eq!(after_restart.reported(), ERA_1);
    }

    #[test]
    fn a_switch_is_kept_across_a_restart() {
        let mut before_restart =
            ReportedScheduleFingerprint::starting_in(epoch(7), two_pending_eras(), Some(PREVIOUS));
        before_restart.advance_to(epoch(8));

        let after_restart = ReportedScheduleFingerprint::starting_in(
            epoch(8),
            two_pending_eras(),
            before_restart.fingerprint_to_keep(),
        );
        assert_eq!(after_restart.reported(), ERA_1);
    }

    #[test]
    fn a_leader_that_was_stopped_when_it_was_to_switch_switches_at_the_next_epoch_start() {
        // Started in epoch 7, to switch at epoch 8, and stopped before that.
        // Started again in epoch 9, it keeps the previous fingerprint for the
        // rest of the epoch, rather than switching at its restart.
        let mut fingerprint =
            ReportedScheduleFingerprint::starting_in(epoch(9), two_pending_eras(), Some(PREVIOUS));
        assert_eq!(fingerprint.reported(), PREVIOUS);

        fingerprint.advance_to(epoch(10));
        assert_eq!(fingerprint.reported(), ERA_1);
    }

    #[test]
    fn a_leader_that_never_reported_one_reports_the_fork_in_force_until_the_next_epoch() {
        let mut fingerprint =
            ReportedScheduleFingerprint::starting_in(epoch(7), two_pending_eras(), None);
        assert_eq!(fingerprint.reported(), ERA_0);
        // The fork in force is not kept: a leader that restarts in a later era
        // takes the fork in force then.
        assert_eq!(fingerprint.fingerprint_to_keep(), None);

        fingerprint.advance_to(epoch(8));
        assert_eq!(fingerprint.reported(), ERA_1);
        assert_eq!(fingerprint.fingerprint_to_keep(), Some(ERA_1));
    }

    #[test]
    fn a_leader_that_never_reported_one_and_schedules_no_new_era_reports_it_from_the_start() {
        let fingerprint =
            ReportedScheduleFingerprint::starting_in(epoch(7), schedule(ERA_0, &[]), None);
        assert_eq!(fingerprint.reported(), ERA_0);
        assert_eq!(fingerprint.fingerprint_to_keep(), Some(ERA_0));
    }

    #[test]
    fn a_leader_that_starts_in_the_last_epoch_it_can_count_never_switches() {
        let mut fingerprint = ReportedScheduleFingerprint::starting_in(
            epoch(u32::MAX),
            two_pending_eras(),
            Some(PREVIOUS),
        );
        fingerprint.advance_to(epoch(u32::MAX));
        assert_eq!(fingerprint.reported(), PREVIOUS);
        assert_eq!(fingerprint.fingerprint_to_keep(), None);
    }

    #[test]
    fn the_leader_switches_to_the_era_after_the_next_at_the_first_slot_of_the_next_era() {
        let mut fingerprint =
            ReportedScheduleFingerprint::starting_in(epoch(98), two_pending_eras(), Some(ERA_1));
        fingerprint.advance_to(epoch(99));
        assert_eq!(fingerprint.reported(), ERA_1);

        // Era 1 begins, and era 2 is the next.
        fingerprint.advance_to(epoch(100));
        assert_eq!(fingerprint.reported(), ERA_2);
        assert_eq!(fingerprint.fingerprint_to_keep(), Some(ERA_2));

        // Era 2 begins, and the schedule holds no later era.
        fingerprint.advance_to(epoch(200));
        assert_eq!(fingerprint.reported(), ERA_2);
    }

    #[test]
    fn a_leader_whose_schedule_ends_with_the_era_that_begins_keeps_reporting_it() {
        let mut fingerprint = ReportedScheduleFingerprint::starting_in(
            epoch(98),
            schedule(ERA_0, &[(100, ERA_1)]),
            Some(ERA_1),
        );
        fingerprint.advance_to(epoch(100));
        assert_eq!(fingerprint.reported(), ERA_1);
        assert_eq!(fingerprint.fingerprint_to_keep(), Some(ERA_1));
    }

    #[test]
    fn a_leader_that_keeps_its_previous_fingerprint_into_an_era_switches_to_the_next_one() {
        // Updated in the last epoch before era 1 begins.
        let mut fingerprint =
            ReportedScheduleFingerprint::starting_in(epoch(99), two_pending_eras(), Some(PREVIOUS));
        assert_eq!(fingerprint.reported(), PREVIOUS);

        // It never reports the fingerprint of era 1, which has begun.
        fingerprint.advance_to(epoch(100));
        assert_eq!(fingerprint.reported(), ERA_2);
    }

    #[test]
    fn a_leader_restarted_after_an_era_began_keeps_its_last_fingerprint_until_the_next_epoch() {
        // Stopped while era 1 was pending, and started again once it had begun.
        let mut fingerprint =
            ReportedScheduleFingerprint::starting_in(epoch(105), two_pending_eras(), Some(ERA_1));
        assert_eq!(fingerprint.reported(), ERA_1);
        assert_eq!(fingerprint.scheduled(), ERA_2);
        assert_eq!(fingerprint.fingerprint_to_keep(), None);

        fingerprint.advance_to(epoch(106));
        assert_eq!(fingerprint.reported(), ERA_2);
    }
}
