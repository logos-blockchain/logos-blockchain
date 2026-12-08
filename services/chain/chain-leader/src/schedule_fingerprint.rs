//! The schedule fingerprint the leader reports in the headers it proposes, as
//! [Readiness] describes.
//!
//! [Readiness]: https://lip.logos.co/blockchain/raw/bedrock-eras.html#readiness

use lb_chain_service::Epoch;
use lb_core::era::ForkFingerprint;

/// The schedule fingerprint a leader reports in the headers it proposes.
///
/// A node's schedule fingerprint is that of the last fork in its schedule,
/// whose era need not have begun. When its schedule changes, as when the node
/// is updated to a release that schedules a new era, the leader keeps
/// reporting the fingerprint it reported before until the next epoch begins,
/// across restarts, and reports the new one from the first slot of that epoch.
/// Every node whose schedule changes within an epoch then switches at the same
/// slot, so the share of the blocks that carry a fingerprint steps once for all
/// of them, rather than at the restart of each, where the step would show the
/// stake of the node that restarted.
///
/// A leader switches only at the start of an epoch it runs through: one that
/// starts again after the epoch it was to switch at has begun, without having
/// switched, switches at the start of the epoch after the one it starts in. A
/// leader that has never reported a fingerprint takes that of the fork in
/// force as the one it reported before: the fingerprint that every node whose
/// schedule ends with the era in force reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportedScheduleFingerprint {
    /// The fingerprint of the node's schedule.
    scheduled: ForkFingerprint,
    /// The fingerprint the leader reports.
    reported: ForkFingerprint,
    /// The epoch from whose first slot the leader reports `scheduled`: the one
    /// after the epoch it started in. `None` past the last epoch the node can
    /// count, which never begins.
    switch_epoch: Option<Epoch>,
}

impl ReportedScheduleFingerprint {
    /// What a leader that starts in `epoch` reports, with `scheduled` the
    /// fingerprint of its schedule, `last_reported` the last fingerprint it
    /// reported from its schedule, kept across restarts, if any, and
    /// `in_force` the fingerprint of the fork in force.
    #[must_use]
    pub fn starting_in(
        epoch: Epoch,
        scheduled: ForkFingerprint,
        last_reported: Option<ForkFingerprint>,
        in_force: ForkFingerprint,
    ) -> Self {
        Self {
            scheduled,
            reported: last_reported.unwrap_or(in_force),
            switch_epoch: epoch.into_inner().checked_add(1).map(Epoch::new),
        }
    }

    /// Moves the leader to `epoch`: from the first slot of the epoch after the
    /// one it started in, it reports the fingerprint of its schedule.
    pub fn advance_to(&mut self, epoch: Epoch) {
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

    /// The fingerprint of the node's schedule, which the leader reports from
    /// the first slot of the epoch after the one it started in.
    #[must_use]
    pub const fn scheduled(&self) -> ForkFingerprint {
        self.scheduled
    }

    /// The fingerprint to keep across restarts: that of the node's schedule,
    /// once the leader reports it. `None` while the leader reports another
    /// one, so that what was kept stays and a restart does not bring the
    /// switch forward.
    #[must_use]
    pub fn fingerprint_to_keep(&self) -> Option<ForkFingerprint> {
        (self.reported == self.scheduled).then_some(self.reported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fingerprint of the schedule a node ran before an update.
    const PREVIOUS: ForkFingerprint = ForkFingerprint::new([0x11, 0x22]);
    /// The fingerprint of the schedule the update brings.
    const SCHEDULED: ForkFingerprint = ForkFingerprint::new([0x33, 0x44]);
    /// The fingerprint of the fork in force.
    const IN_FORCE: ForkFingerprint = ForkFingerprint::new([0x55, 0x66]);

    fn epoch(epoch: u32) -> Epoch {
        Epoch::new(epoch)
    }

    #[test]
    fn an_unchanged_schedule_is_reported_from_the_start() {
        let mut fingerprint = ReportedScheduleFingerprint::starting_in(
            epoch(7),
            SCHEDULED,
            Some(SCHEDULED),
            IN_FORCE,
        );
        assert_eq!(fingerprint.reported(), SCHEDULED);
        assert_eq!(fingerprint.fingerprint_to_keep(), Some(SCHEDULED));

        fingerprint.advance_to(epoch(8));
        assert_eq!(fingerprint.reported(), SCHEDULED);
    }

    #[test]
    fn a_changed_schedule_is_reported_from_the_first_slot_of_the_next_epoch() {
        let mut fingerprint =
            ReportedScheduleFingerprint::starting_in(epoch(7), SCHEDULED, Some(PREVIOUS), IN_FORCE);
        assert_eq!(fingerprint.reported(), PREVIOUS);
        assert_eq!(fingerprint.fingerprint_to_keep(), None);

        // Every slot left of the epoch the leader started in.
        fingerprint.advance_to(epoch(7));
        assert_eq!(fingerprint.reported(), PREVIOUS);
        assert_eq!(fingerprint.fingerprint_to_keep(), None);

        fingerprint.advance_to(epoch(8));
        assert_eq!(fingerprint.reported(), SCHEDULED);
        assert_eq!(fingerprint.fingerprint_to_keep(), Some(SCHEDULED));

        fingerprint.advance_to(epoch(9));
        assert_eq!(fingerprint.reported(), SCHEDULED);
    }

    #[test]
    fn a_restart_within_the_epoch_keeps_the_previous_fingerprint_until_the_epoch_ends() {
        let before_restart =
            ReportedScheduleFingerprint::starting_in(epoch(7), SCHEDULED, Some(PREVIOUS), IN_FORCE);
        // Nothing new is kept, so the restart finds the previous fingerprint.
        let kept = before_restart.fingerprint_to_keep().or(Some(PREVIOUS));

        let mut after_restart =
            ReportedScheduleFingerprint::starting_in(epoch(7), SCHEDULED, kept, IN_FORCE);
        assert_eq!(after_restart.reported(), PREVIOUS);

        after_restart.advance_to(epoch(8));
        assert_eq!(after_restart.reported(), SCHEDULED);
    }

    #[test]
    fn a_switch_is_kept_across_a_restart() {
        let mut before_restart =
            ReportedScheduleFingerprint::starting_in(epoch(7), SCHEDULED, Some(PREVIOUS), IN_FORCE);
        before_restart.advance_to(epoch(8));

        let after_restart = ReportedScheduleFingerprint::starting_in(
            epoch(8),
            SCHEDULED,
            before_restart.fingerprint_to_keep(),
            IN_FORCE,
        );
        assert_eq!(after_restart.reported(), SCHEDULED);
    }

    #[test]
    fn a_leader_that_was_stopped_when_it_was_to_switch_switches_at_the_next_epoch_start() {
        // Started in epoch 7, to switch at epoch 8, and stopped before that.
        // Started again in epoch 9, it keeps the previous fingerprint for the
        // rest of the epoch, rather than switching at its restart.
        let mut fingerprint =
            ReportedScheduleFingerprint::starting_in(epoch(9), SCHEDULED, Some(PREVIOUS), IN_FORCE);
        assert_eq!(fingerprint.reported(), PREVIOUS);

        fingerprint.advance_to(epoch(10));
        assert_eq!(fingerprint.reported(), SCHEDULED);
    }

    #[test]
    fn a_leader_that_never_reported_one_reports_the_fork_in_force_until_the_next_epoch() {
        let mut fingerprint =
            ReportedScheduleFingerprint::starting_in(epoch(7), SCHEDULED, None, IN_FORCE);
        assert_eq!(fingerprint.reported(), IN_FORCE);
        // The fork in force is not kept: a leader that restarts in a later era
        // takes the fork in force then.
        assert_eq!(fingerprint.fingerprint_to_keep(), None);

        fingerprint.advance_to(epoch(8));
        assert_eq!(fingerprint.reported(), SCHEDULED);
        assert_eq!(fingerprint.fingerprint_to_keep(), Some(SCHEDULED));
    }

    #[test]
    fn a_leader_that_never_reported_one_and_schedules_no_new_era_reports_it_from_the_start() {
        let fingerprint =
            ReportedScheduleFingerprint::starting_in(epoch(7), IN_FORCE, None, IN_FORCE);
        assert_eq!(fingerprint.reported(), IN_FORCE);
        assert_eq!(fingerprint.fingerprint_to_keep(), Some(IN_FORCE));
    }

    #[test]
    fn a_leader_that_starts_in_the_last_epoch_it_can_count_never_switches() {
        let mut fingerprint = ReportedScheduleFingerprint::starting_in(
            epoch(u32::MAX),
            SCHEDULED,
            Some(PREVIOUS),
            IN_FORCE,
        );
        fingerprint.advance_to(epoch(u32::MAX));
        assert_eq!(fingerprint.reported(), PREVIOUS);
        assert_eq!(fingerprint.fingerprint_to_keep(), None);
    }
}
