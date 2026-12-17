//! The schedule fingerprint the leader reports in the headers it proposes, as
//! [Readiness] describes.
//!
//! [Readiness]: https://lip.logos.co/blockchain/raw/bedrock-eras.html#readiness

use lb_chain_service::Epoch;
use lb_core::era::ForkFingerprint;
use lb_cryptarchia_engine::EraSchedule;
use serde::{Deserialize, Serialize};

/// A schedule as far as its schedule fingerprint goes: the first epoch and the
/// fingerprint of the fork of each of its eras, from its genesis era on.
///
/// The leader keeps the schedule it reports from across restarts, rather than
/// the fingerprint it reported last: the fingerprint depends on the epoch, and
/// changes by itself when an era begins, while the node is stopped too.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    try_from = "Vec<(Epoch, ForkFingerprint)>",
    into = "Vec<(Epoch, ForkFingerprint)>"
)]
pub struct FingerprintSchedule(Vec<(Epoch, ForkFingerprint)>);

impl FingerprintSchedule {
    /// The schedule fingerprint in `epoch`: the fingerprint of the fork of the
    /// next era, the first that has not begun in `epoch`, or, when the
    /// schedule holds no later era, that of the era of `epoch`, its last.
    ///
    /// The fork digest of an era covers no era after it, so the fingerprint
    /// does not depend on the eras the schedule holds after the next. A node of
    /// an older release whose schedule ends with that era reports the same
    /// fingerprint, and so counts the nodes of newer releases among those ready
    /// for the era. An era begins at the first slot of an epoch, so the
    /// fingerprint changes only there.
    #[must_use]
    pub fn fingerprint_in(&self, epoch: Epoch) -> ForkFingerprint {
        let (_, next_era_or_last) = self
            .0
            .iter()
            .find(|(first_epoch, _)| *first_epoch > epoch)
            .or_else(|| self.0.last())
            .expect("A schedule has at least its genesis era.");
        *next_era_or_last
    }

    /// The fingerprint of the fork of the era in force in `epoch`.
    #[must_use]
    pub fn in_force(&self, epoch: Epoch) -> ForkFingerprint {
        let (_, in_force) = self
            .0
            .iter()
            .rev()
            .find(|(first_epoch, _)| *first_epoch <= epoch)
            .expect("The genesis era begins at epoch 0.");
        *in_force
    }
}

impl From<&EraSchedule<ForkFingerprint>> for FingerprintSchedule {
    fn from(fork_fingerprints: &EraSchedule<ForkFingerprint>) -> Self {
        Self(
            fork_fingerprints
                .iter()
                .map(|era| (era.first_epoch, *era.parameters))
                .collect(),
        )
    }
}

/// Checks a schedule read back from storage as [`EraSchedule`] builds one: its
/// genesis era begins at epoch 0, and each era after the one before it.
impl TryFrom<Vec<(Epoch, ForkFingerprint)>> for FingerprintSchedule {
    type Error = &'static str;

    fn try_from(eras: Vec<(Epoch, ForkFingerprint)>) -> Result<Self, Self::Error> {
        if eras.first().map(|&(first_epoch, _)| first_epoch) != Some(Epoch::new(0)) {
            return Err("a schedule starts with its genesis era, at epoch 0");
        }
        if !eras.is_sorted_by(|(earlier, _), (later, _)| earlier < later) {
            return Err("the eras of a schedule begin at increasing epochs");
        }
        Ok(Self(eras))
    }
}

impl From<FingerprintSchedule> for Vec<(Epoch, ForkFingerprint)> {
    fn from(schedule: FingerprintSchedule) -> Self {
        schedule.0
    }
}

/// The schedule fingerprint a leader reports in the headers it proposes.
///
/// The leader changes the schedule it reports from only at the first slot of
/// an epoch, across restarts. In the epoch it starts in, it reports what the
/// schedule it kept gives ([`FingerprintSchedule`]), which differs from the
/// node's schedule fingerprint when the node is updated to a release that
/// changes the next era of its schedule. From the first slot of the next epoch,
/// it reports the node's schedule fingerprint, which changes when an era
/// begins. Every node whose schedule changes within an epoch then switches at
/// the same slot, so the share of the blocks that carry a fingerprint steps
/// once for all of them, rather than at the restart of each, where the step
/// would show the stake of the node that restarted.
///
/// The leader keeps a schedule rather than a fingerprint, so a leader that
/// starts again with the schedule it kept reports what the other nodes of that
/// schedule report, even in an era that began while it was stopped. When the
/// schedule it kept and the node's give the same fingerprint in the epoch it
/// starts in, it reports from the node's at once.
///
/// A leader switches only at the start of an epoch it runs through: one that
/// starts again after the epoch it was to switch at has begun, without having
/// switched, switches at the start of the epoch after the one it starts in. A
/// leader that has kept no schedule reports the fingerprint of the fork in
/// force until it switches: the fingerprint that every node whose schedule
/// holds no era after the one in force reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportedScheduleFingerprint {
    /// The node's schedule.
    schedule: FingerprintSchedule,
    /// The schedule the leader reported from before it started, kept across
    /// restarts, if any.
    kept: Option<FingerprintSchedule>,
    /// The epoch the leader is in.
    epoch: Epoch,
    /// The epoch from whose first slot the leader reports from the node's
    /// schedule: the one it started in, when the schedule it kept gives the
    /// same fingerprint there, or else the one after. `None` past the last
    /// epoch the node can count, which never begins.
    switch_epoch: Option<Epoch>,
}

impl ReportedScheduleFingerprint {
    /// What a leader that starts in `epoch` reports, with `fork_fingerprints`
    /// the fingerprint of the fork of every era of the node's schedule, and
    /// `kept` the schedule it reported from before, kept across restarts, if
    /// any.
    #[must_use]
    pub fn starting_in(
        epoch: Epoch,
        fork_fingerprints: &EraSchedule<ForkFingerprint>,
        kept: Option<FingerprintSchedule>,
    ) -> Self {
        let mut reported = Self {
            schedule: fork_fingerprints.into(),
            kept,
            epoch,
            switch_epoch: None,
        };
        reported.switch_epoch = if reported.kept_fingerprint() == reported.scheduled() {
            Some(epoch)
        } else {
            epoch.into_inner().checked_add(1).map(Epoch::new)
        };
        reported
    }

    /// Moves the leader to `epoch`: from the first slot of the epoch after the
    /// one it started in, it reports the node's schedule fingerprint in the
    /// epoch it is in.
    pub const fn advance_to(&mut self, epoch: Epoch) {
        self.epoch = epoch;
    }

    /// The fingerprint the leader reports in the headers it proposes.
    #[must_use]
    pub fn reported(&self) -> ForkFingerprint {
        if self.switched() {
            self.scheduled()
        } else {
            self.kept_fingerprint()
        }
    }

    /// The node's schedule fingerprint in the epoch the leader is in, which it
    /// reports from the first slot of the epoch after the one it started in.
    #[must_use]
    pub fn scheduled(&self) -> ForkFingerprint {
        self.schedule.fingerprint_in(self.epoch)
    }

    /// The schedule to keep across restarts: the node's, once the leader
    /// reports from it. `None` while the leader reports from another one, so
    /// that what was kept stays and a restart does not bring the switch
    /// forward.
    #[must_use]
    pub fn schedule_to_keep(&self) -> Option<&FingerprintSchedule> {
        self.switched().then_some(&self.schedule)
    }

    fn switched(&self) -> bool {
        self.switch_epoch
            .is_some_and(|switch_epoch| self.epoch >= switch_epoch)
    }

    /// What the schedule the leader kept gives in the epoch it is in, or the
    /// fingerprint of the fork in force if it kept none.
    fn kept_fingerprint(&self) -> ForkFingerprint {
        self.kept.as_ref().map_or_else(
            || self.schedule.in_force(self.epoch),
            |kept| kept.fingerprint_in(self.epoch),
        )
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
    /// The fingerprint of the fork of era 1 in a previous release, whose
    /// record of era 1 differs.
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

    /// The schedule of a previous release, whose record of era 1 differs.
    fn previous_release() -> EraSchedule<ForkFingerprint> {
        schedule(ERA_0, &[(100, PREVIOUS)])
    }

    /// The schedule of an older release, which ends with era 1.
    fn older_release() -> EraSchedule<ForkFingerprint> {
        schedule(ERA_0, &[(100, ERA_1)])
    }

    fn kept(schedule: &EraSchedule<ForkFingerprint>) -> FingerprintSchedule {
        schedule.into()
    }

    #[test]
    fn the_schedule_fingerprint_is_that_of_the_next_era() {
        let schedule = FingerprintSchedule::from(&two_pending_eras());
        assert_eq!(schedule.fingerprint_in(epoch(0)), ERA_1);
        assert_eq!(schedule.fingerprint_in(epoch(99)), ERA_1);
        // Era 1 begins, and era 2 is the next.
        assert_eq!(schedule.fingerprint_in(epoch(100)), ERA_2);
        assert_eq!(schedule.fingerprint_in(epoch(199)), ERA_2);
    }

    #[test]
    fn a_schedule_that_holds_no_later_era_reports_the_era_in_force() {
        let schedule = FingerprintSchedule::from(&two_pending_eras());
        assert_eq!(schedule.fingerprint_in(epoch(200)), ERA_2);
        assert_eq!(schedule.fingerprint_in(epoch(u32::MAX)), ERA_2);

        let genesis_only = FingerprintSchedule::from(&self::schedule(ERA_0, &[]));
        assert_eq!(genesis_only.fingerprint_in(epoch(0)), ERA_0);
        assert_eq!(genesis_only.fingerprint_in(epoch(7)), ERA_0);
    }

    #[test]
    fn eras_after_the_next_do_not_change_the_schedule_fingerprint() {
        // A newer release keeps the eras of an older one, and adds one.
        let older = FingerprintSchedule::from(&older_release());
        let newer = FingerprintSchedule::from(&two_pending_eras());
        for epoch in [epoch(0), epoch(99)] {
            assert_eq!(older.fingerprint_in(epoch), ERA_1);
            assert_eq!(newer.fingerprint_in(epoch), ERA_1);
        }
        // Once era 1 begins, only the newer release schedules an era after it.
        assert_eq!(older.fingerprint_in(epoch(100)), ERA_1);
        assert_eq!(newer.fingerprint_in(epoch(100)), ERA_2);
    }

    #[test]
    fn the_era_in_force_is_the_last_that_has_begun() {
        let schedule = FingerprintSchedule::from(&two_pending_eras());
        assert_eq!(schedule.in_force(epoch(0)), ERA_0);
        assert_eq!(schedule.in_force(epoch(99)), ERA_0);
        assert_eq!(schedule.in_force(epoch(100)), ERA_1);
        assert_eq!(schedule.in_force(epoch(u32::MAX)), ERA_2);
    }

    #[test]
    fn a_kept_schedule_is_read_back_only_as_a_schedule_builds_one() {
        let eras = |eras: &[(u32, ForkFingerprint)]| {
            eras.iter()
                .map(|&(first_epoch, fingerprint)| (epoch(first_epoch), fingerprint))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            FingerprintSchedule::try_from(eras(&[(0, ERA_0), (100, ERA_1), (200, ERA_2)])),
            Ok(FingerprintSchedule::from(&two_pending_eras()))
        );
        assert!(FingerprintSchedule::try_from(eras(&[])).is_err());
        assert!(FingerprintSchedule::try_from(eras(&[(1, ERA_0)])).is_err());
        assert!(
            FingerprintSchedule::try_from(eras(&[(0, ERA_0), (100, ERA_1), (100, ERA_2)])).is_err()
        );
        assert!(
            FingerprintSchedule::try_from(eras(&[(0, ERA_0), (200, ERA_1), (100, ERA_2)])).is_err()
        );
    }

    #[test]
    fn an_unchanged_schedule_is_reported_from_the_start() {
        let mut fingerprint = ReportedScheduleFingerprint::starting_in(
            epoch(7),
            &two_pending_eras(),
            Some(kept(&two_pending_eras())),
        );
        assert_eq!(fingerprint.reported(), ERA_1);
        assert_eq!(
            fingerprint.schedule_to_keep(),
            Some(&kept(&two_pending_eras()))
        );

        fingerprint.advance_to(epoch(8));
        assert_eq!(fingerprint.reported(), ERA_1);
    }

    #[test]
    fn a_changed_schedule_is_reported_from_the_first_slot_of_the_next_epoch() {
        let mut fingerprint = ReportedScheduleFingerprint::starting_in(
            epoch(7),
            &two_pending_eras(),
            Some(kept(&previous_release())),
        );
        assert_eq!(fingerprint.reported(), PREVIOUS);
        assert_eq!(fingerprint.scheduled(), ERA_1);
        assert_eq!(fingerprint.schedule_to_keep(), None);

        // Every slot left of the epoch the leader started in.
        fingerprint.advance_to(epoch(7));
        assert_eq!(fingerprint.reported(), PREVIOUS);
        assert_eq!(fingerprint.schedule_to_keep(), None);

        fingerprint.advance_to(epoch(8));
        assert_eq!(fingerprint.reported(), ERA_1);
        assert_eq!(
            fingerprint.schedule_to_keep(),
            Some(&kept(&two_pending_eras()))
        );

        fingerprint.advance_to(epoch(9));
        assert_eq!(fingerprint.reported(), ERA_1);
    }

    #[test]
    fn a_restart_within_the_epoch_keeps_the_previous_schedule_until_the_epoch_ends() {
        let before_restart = ReportedScheduleFingerprint::starting_in(
            epoch(7),
            &two_pending_eras(),
            Some(kept(&previous_release())),
        );
        // Nothing new is kept, so the restart finds the previous schedule.
        let kept_at_restart = before_restart
            .schedule_to_keep()
            .cloned()
            .or_else(|| Some(kept(&previous_release())));

        let mut after_restart = ReportedScheduleFingerprint::starting_in(
            epoch(7),
            &two_pending_eras(),
            kept_at_restart,
        );
        assert_eq!(after_restart.reported(), PREVIOUS);

        after_restart.advance_to(epoch(8));
        assert_eq!(after_restart.reported(), ERA_1);
    }

    #[test]
    fn a_switch_is_kept_across_a_restart() {
        let mut before_restart = ReportedScheduleFingerprint::starting_in(
            epoch(7),
            &two_pending_eras(),
            Some(kept(&previous_release())),
        );
        before_restart.advance_to(epoch(8));

        let after_restart = ReportedScheduleFingerprint::starting_in(
            epoch(8),
            &two_pending_eras(),
            before_restart.schedule_to_keep().cloned(),
        );
        assert_eq!(after_restart.reported(), ERA_1);
    }

    #[test]
    fn a_leader_that_was_stopped_when_it_was_to_switch_switches_at_the_next_epoch_start() {
        // Started in epoch 7, to switch at epoch 8, and stopped before that.
        // Started again in epoch 9, it keeps reporting from the previous
        // schedule for the rest of the epoch, rather than switching at its
        // restart.
        let mut fingerprint = ReportedScheduleFingerprint::starting_in(
            epoch(9),
            &two_pending_eras(),
            Some(kept(&previous_release())),
        );
        assert_eq!(fingerprint.reported(), PREVIOUS);

        fingerprint.advance_to(epoch(10));
        assert_eq!(fingerprint.reported(), ERA_1);
    }

    #[test]
    fn a_leader_that_kept_none_reports_the_fork_in_force_until_the_next_epoch() {
        let mut fingerprint =
            ReportedScheduleFingerprint::starting_in(epoch(7), &two_pending_eras(), None);
        assert_eq!(fingerprint.reported(), ERA_0);
        // Nothing is kept until the switch: a leader that restarts before it
        // reports the fork in force again.
        assert_eq!(fingerprint.schedule_to_keep(), None);

        fingerprint.advance_to(epoch(8));
        assert_eq!(fingerprint.reported(), ERA_1);
        assert_eq!(
            fingerprint.schedule_to_keep(),
            Some(&kept(&two_pending_eras()))
        );
    }

    #[test]
    fn a_leader_that_kept_none_and_schedules_no_new_era_reports_from_its_schedule_at_once() {
        let genesis_only = schedule(ERA_0, &[]);
        let fingerprint = ReportedScheduleFingerprint::starting_in(epoch(7), &genesis_only, None);
        assert_eq!(fingerprint.reported(), ERA_0);
        assert_eq!(fingerprint.schedule_to_keep(), Some(&kept(&genesis_only)));
    }

    #[test]
    fn a_leader_that_starts_in_the_last_epoch_it_can_count_never_switches() {
        let mut fingerprint = ReportedScheduleFingerprint::starting_in(
            epoch(u32::MAX),
            &two_pending_eras(),
            Some(kept(&previous_release())),
        );
        fingerprint.advance_to(epoch(u32::MAX));
        assert_eq!(fingerprint.reported(), PREVIOUS);
        assert_eq!(fingerprint.schedule_to_keep(), None);
    }

    #[test]
    fn the_leader_switches_to_the_era_after_the_next_at_the_first_slot_of_the_next_era() {
        let mut fingerprint = ReportedScheduleFingerprint::starting_in(
            epoch(98),
            &two_pending_eras(),
            Some(kept(&two_pending_eras())),
        );
        fingerprint.advance_to(epoch(99));
        assert_eq!(fingerprint.reported(), ERA_1);

        // Era 1 begins, and era 2 is the next.
        fingerprint.advance_to(epoch(100));
        assert_eq!(fingerprint.reported(), ERA_2);

        // Era 2 begins, and the schedule holds no later era.
        fingerprint.advance_to(epoch(200));
        assert_eq!(fingerprint.reported(), ERA_2);
    }

    #[test]
    fn a_leader_whose_schedule_ends_with_the_era_that_begins_keeps_reporting_it() {
        let mut fingerprint = ReportedScheduleFingerprint::starting_in(
            epoch(98),
            &older_release(),
            Some(kept(&older_release())),
        );
        fingerprint.advance_to(epoch(100));
        assert_eq!(fingerprint.reported(), ERA_1);
    }

    #[test]
    fn a_leader_that_keeps_its_previous_schedule_into_an_era_switches_to_the_next_one() {
        // Updated in the last epoch before era 1 begins.
        let mut fingerprint = ReportedScheduleFingerprint::starting_in(
            epoch(99),
            &two_pending_eras(),
            Some(kept(&previous_release())),
        );
        assert_eq!(fingerprint.reported(), PREVIOUS);

        // It never reports the fingerprint of era 1, which has begun.
        fingerprint.advance_to(epoch(100));
        assert_eq!(fingerprint.reported(), ERA_2);
    }

    #[test]
    fn a_leader_restarted_after_an_era_began_reports_what_its_schedule_gives_then() {
        // Stopped in epoch 99, while era 1 was pending, and started again with
        // the same release once era 1 had begun: it reports the fingerprint
        // of era 2 at once, as the other nodes of its schedule do since epoch
        // 100, rather than that of era 1 until epoch 106.
        let mut fingerprint = ReportedScheduleFingerprint::starting_in(
            epoch(105),
            &two_pending_eras(),
            Some(kept(&two_pending_eras())),
        );
        assert_eq!(fingerprint.reported(), ERA_2);
        assert_eq!(
            fingerprint.schedule_to_keep(),
            Some(&kept(&two_pending_eras()))
        );

        fingerprint.advance_to(epoch(106));
        assert_eq!(fingerprint.reported(), ERA_2);
    }

    #[test]
    fn a_leader_updated_after_an_era_began_reports_what_its_previous_schedule_gives_then() {
        // Updated once era 1 had begun, from the older release, which ends
        // with era 1, to one that schedules era 2 after it.
        let mut fingerprint = ReportedScheduleFingerprint::starting_in(
            epoch(105),
            &two_pending_eras(),
            Some(kept(&older_release())),
        );
        assert_eq!(fingerprint.reported(), ERA_1);
        assert_eq!(fingerprint.scheduled(), ERA_2);
        assert_eq!(fingerprint.schedule_to_keep(), None);

        fingerprint.advance_to(epoch(106));
        assert_eq!(fingerprint.reported(), ERA_2);
    }

    #[test]
    fn an_update_that_changes_no_fingerprint_yet_is_kept_at_once() {
        // Updated while era 1 is pending, from the older release to one that
        // adds era 2 after era 1: both report the fingerprint of era 1.
        let before_restart = ReportedScheduleFingerprint::starting_in(
            epoch(7),
            &two_pending_eras(),
            Some(kept(&older_release())),
        );
        assert_eq!(before_restart.reported(), ERA_1);
        assert_eq!(
            before_restart.schedule_to_keep(),
            Some(&kept(&two_pending_eras()))
        );

        // Stopped in the same epoch, and started again once era 1 had begun,
        // it reports the fingerprint of era 2 at once, as the nodes updated
        // with it do since epoch 100.
        let after_restart = ReportedScheduleFingerprint::starting_in(
            epoch(105),
            &two_pending_eras(),
            before_restart.schedule_to_keep().cloned(),
        );
        assert_eq!(after_restart.reported(), ERA_2);
    }
}
