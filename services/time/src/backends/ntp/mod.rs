pub mod async_client;

use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use futures::{Stream, StreamExt as _};
use lb_log_targets::time as log_targets_time;
use lb_time::{Slot, era::EraTimingSchedule};
use lb_utils::bounded_duration::{MinimalBoundedDuration, NANO};
use time::OffsetDateTime;
use tokio::{
    sync::watch,
    time::{MissedTickBehavior, interval},
};
use tokio_stream::wrappers::IntervalStream;

use crate::{
    Clock, EpochSlotTickStream, SlotTick,
    backends::{
        TimeBackend,
        common::slot_timer,
        ntp::async_client::{AsyncNTPClient, NTPClientSettings},
    },
    corrected,
};

const LOG_TARGET: &str = log_targets_time::ntp::ROOT;

#[serde_with::serde_as]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct NtpTimeBackendSettings {
    /// Ntp server address
    pub ntp_server: String,
    /// Ntp server settings
    pub ntp_client_settings: NTPClientSettings,
    /// Interval for the backend to contact the ntp server and update its time
    #[serde_as(as = "MinimalBoundedDuration<1, NANO>")]
    pub update_interval: Duration,
    /// The furthest the servers' time may be from the system clock for the
    /// backend to follow it. Beyond it, or when the servers do not agree on a
    /// time, the backend follows the system clock.
    #[serde_as(as = "MinimalBoundedDuration<1, NANO>")]
    pub max_offset: Duration,
}

#[derive(Clone, Debug)]
pub struct NtpTimeBackend {
    settings: NtpTimeBackendSettings,
    era_schedule: EraTimingSchedule,
    client: AsyncNTPClient,
}

impl TimeBackend for NtpTimeBackend {
    type Settings = NtpTimeBackendSettings;

    fn init(settings: Self::Settings, era_schedule: EraTimingSchedule) -> Self {
        let client = AsyncNTPClient::new(settings.ntp_client_settings);
        Self {
            settings,
            era_schedule,
            client,
        }
    }

    fn tick_stream(self) -> (SlotTick, EpochSlotTickStream, Clock) {
        let Self {
            settings,
            era_schedule,
            client,
        } = self;
        // compute the initial slot ticking stream
        let era_schedules = Arc::new(era_schedule);
        let current_time = OffsetDateTime::now_utc();
        let current_slot = era_schedules
            .slot_at(current_time)
            .unwrap_or(Slot::genesis());
        let (current_slot_tick, slot_timer) =
            slot_timer(Arc::clone(&era_schedules), current_time, current_slot);
        let (offset, clock_offset) = watch::channel(time::Duration::ZERO);
        (
            current_slot_tick,
            Pin::new(Box::new(NtpStream {
                readings: ntp_readings(client, &settings),
                era_schedules,
                slot_timer,
                last_emitted_slot: current_slot_tick.slot,
                max_offset: settings.max_offset,
                offset,
            })),
            Clock::new(clock_offset),
        )
    }
}

/// What a round of NTP requests told about the time, as an offset from the
/// system clock.
#[derive(Clone, Copy, Debug)]
struct NtpReading {
    /// The system clock when the round ended.
    system_time: OffsetDateTime,
    /// How far ahead of the system clock the servers' time was, or `None` if
    /// they did not agree on a time.
    offset: Option<time::Duration>,
}

type NtpReadingStream = Pin<Box<dyn Stream<Item = NtpReading> + Send + Sync + Unpin>>;

/// The time the NTP servers of `settings` tell through `client`, asked right
/// away and then at every update interval.
fn ntp_readings(client: AsyncNTPClient, settings: &NtpTimeBackendSettings) -> NtpReadingStream {
    let mut update_interval = interval(settings.update_interval);
    // if we miss a tick just try next one
    update_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    // contact the ntp server for first time sync right now
    let ntp_server = settings.ntp_server.clone();
    Pin::new(Box::new(
        IntervalStream::new(update_interval)
            .zip(futures::stream::repeat((client, ntp_server)))
            .then(move |(_, (client, ntp_server))| {
                Box::pin(async move {
                    let offset = client
                        .request_offset(ntp_server.clone())
                        .await
                        .inspect_err(|e| {
                            tracing::warn!(
                                target: LOG_TARGET,
                                "NTP sync failed from {ntp_server}, following the system clock: {e}"
                            );
                        })
                        .ok();
                    NtpReading {
                        system_time: OffsetDateTime::now_utc(),
                        offset,
                    }
                })
            }),
    ))
}

/// Stream that updates itself from the NTP servers at every update interval.
pub struct NtpStream {
    /// The time of the NTP servers, read at every update interval
    readings: NtpReadingStream,
    /// The chain's eras, which lay slots and epochs out in time.
    era_schedules: Arc<EraTimingSchedule>,
    /// `SlotTick` interval stream. This stream is replaced when an internal
    /// clock update happens.
    slot_timer: EpochSlotTickStream,
    /// `last_emitted` preserves externally visible monotonicity across NTP
    /// corrections, including backward corrections that must pause emission
    /// until corrected time catches up.
    last_emitted_slot: Slot,
    /// The furthest a reading may be from the system clock to be followed,
    /// rather than the system clock.
    max_offset: Duration,
    /// The offset from the system clock that the timer follows, for the
    /// node's [`Clock`].
    offset: watch::Sender<time::Duration>,
}
impl Stream for NtpStream {
    type Item = SlotTick;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // Try update time
        self.as_mut().handle_ntp_update(cx);
        // Poll from internal last updated `SlotTick` stream
        self.as_mut().poll_slot_timer(cx)
    }
}

impl NtpStream {
    /// Rebase the internal slot timer to the most recent NTP-derived slot.
    ///
    /// Policy:
    /// - Every round re-anchors the timer on the system clock, offset by the
    ///   servers' time when they agree on one within `max_offset` of it. A
    ///   round further from the system clock, or without agreement, re-anchors
    ///   the timer on the system clock itself. The timer then never strays
    ///   further than `max_offset` from the system clock, not even after the
    ///   host was suspended or its clock was corrected.
    /// - Backward NTP corrections never move `last_emitted_slot` backwards. We
    ///   replace the synthetic timer and pause emission until corrected time
    ///   reaches a slot strictly greater than the last emitted one.
    /// - Forward NTP corrections replace the synthetic timer and publish the
    ///   corrected slot at once, rather than at the next slot boundary. This
    ///   can skip intermediate slot numbers if NTP jumps ahead.
    ///
    /// The corrected slot leads the new timer either way:
    /// [`Self::poll_slot_timer`] emits only slots past the last emitted one,
    /// which is what tells the cases apart.
    fn handle_ntp_update(self: Pin<&mut Self>, cx: &mut Context<'_>) {
        let this = self.get_mut();

        let Poll::Ready(Some(NtpReading {
            system_time,
            offset,
        })) = this.readings.as_mut().poll_next_unpin(cx)
        else {
            return;
        };
        let offset = match offset {
            Some(offset) if offset.unsigned_abs() <= this.max_offset => offset,
            Some(offset) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    "Following the system clock, as the NTP time is {offset} off it, more than the \
                     {:?} allowed",
                    this.max_offset
                );
                time::Duration::ZERO
            }
            // The round that failed was reported where it ran.
            None => time::Duration::ZERO,
        };
        this.offset.send_replace(offset);
        let date = corrected(system_time, offset);

        let current_slot = this.era_schedules.slot_at(date).unwrap_or(Slot::genesis());
        let (current_slot_tick, new_slot_timer) =
            slot_timer(Arc::clone(&this.era_schedules), date, current_slot);
        let rebased_slot_timer =
            Box::pin(futures::stream::iter([current_slot_tick]).chain(new_slot_timer));

        if current_slot < this.last_emitted_slot {
            tracing::warn!(
                target: LOG_TARGET,
                "NTP resync moved backwards: computed_slot={current_slot:?}, \
                last_emitted_slot={:?}; pausing until NTP catches up",
                this.last_emitted_slot
            );
            this.slot_timer = rebased_slot_timer;
            return;
        }

        tracing::trace!(
            target: LOG_TARGET,
            "Applying NTP clock update for slot {current_slot:?}, {offset} off the system clock"
        );

        this.slot_timer = rebased_slot_timer;
    }

    // Emit only strictly increasing slots. After a backward NTP correction this
    // keeps the rebased timer paused until corrected time catches up; after a
    // forward correction it emits the corrected slot at once and resumes from
    // the new NTP-derived timeline, potentially skipping slots.
    fn poll_slot_timer(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<SlotTick>> {
        let this = self.as_mut().get_mut();
        loop {
            match this.slot_timer.as_mut().poll_next_unpin(cx) {
                // Clamp slot to never go backwards. The timer is polled again,
                // so that it wakes the task up for its next tick: a tick it has
                // just returned leaves no wake-up behind.
                Poll::Ready(Some(tick)) if tick.slot <= this.last_emitted_slot => {}
                Poll::Ready(Some(tick)) => {
                    this.last_emitted_slot = tick.slot;
                    return Poll::Ready(Some(tick));
                }
                other => return other,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZero;

    use lb_time::{
        Era,
        era::{EraEntriesAfterGenesis, EraSchedule, EraTiming},
    };

    use super::*;
    use crate::{
        EraEvent, EraTransitionEnd, TimeServiceEraSettings, era_events::EraTransitionsTracker,
    };

    /// The furthest a reading may be from the system clock in these tests:
    /// half of their 1 s slot, as by default.
    const MAX_OFFSET: Duration = Duration::from_millis(500);

    /// One era from the Unix epoch, with slots of 1 s in epochs of 3 slots.
    fn test_eras() -> EraTimingSchedule {
        EraTimingSchedule::new(
            OffsetDateTime::UNIX_EPOCH,
            EraTiming {
                slot_duration: Duration::from_secs(1),
                epoch_length: NonZero::new(3).unwrap(),
            },
            EraEntriesAfterGenesis::empty(),
        )
        .unwrap()
    }

    /// A reading of servers that agree with the system clock, `seconds` after
    /// the Unix epoch.
    fn reading_at(seconds: f64) -> NtpReading {
        NtpReading {
            system_time: OffsetDateTime::UNIX_EPOCH + time::Duration::seconds_f64(seconds),
            offset: Some(time::Duration::ZERO),
        }
    }

    enum MockNtpReadingStep {
        Yield(NtpReading),
        Pending,
    }

    struct MockNtpReadingStepStream {
        steps: Vec<MockNtpReadingStep>,
        idx: usize,
    }
    impl Stream for MockNtpReadingStepStream {
        type Item = NtpReading;
        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            if self.idx >= self.steps.len() {
                return Poll::Ready(None);
            }
            let poll = match self.steps.get(self.idx) {
                Some(MockNtpReadingStep::Yield(reading)) => Poll::Ready(Some(*reading)),
                Some(MockNtpReadingStep::Pending) => Poll::Pending,
                None => Poll::Ready(None),
            };
            self.idx += 1;
            poll
        }
    }

    // Mock slot_timer that always yields a SlotTick with the current slot
    struct MockSlotTimer {
        slot: Slot,
    }
    impl Stream for MockSlotTimer {
        type Item = SlotTick;
        fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            Poll::Ready(Some(SlotTick {
                era: Era::genesis(),
                epoch: 0.into(),
                slot: self.slot,
            }))
        }
    }

    struct MockSlotTimerSequence {
        slots: Vec<Slot>,
        idx: usize,
    }
    impl Stream for MockSlotTimerSequence {
        type Item = SlotTick;
        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            if self.idx < self.slots.len() {
                let slot = self.slots[self.idx];
                self.idx += 1;
                Poll::Ready(Some(SlotTick {
                    era: Era::genesis(),
                    epoch: 0.into(),
                    slot,
                }))
            } else {
                Poll::Pending
            }
        }
    }

    /// Helper to create and poll an `NtpStream` for a given test scenario.
    fn check_monotonic_slots(readings: Vec<NtpReading>, initial_slot: u64) {
        let poll_count = readings.len();
        let slot_timer = MockSlotTimer {
            slot: Slot::new(initial_slot),
        };
        let mut stream = NtpStream {
            readings: Box::pin(futures::stream::iter(readings)),
            era_schedules: Arc::new(test_eras()),
            slot_timer: Box::pin(slot_timer),
            last_emitted_slot: Slot::new(initial_slot),
            max_offset: MAX_OFFSET,
            offset: watch::channel(time::Duration::ZERO).0,
        };
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        let mut last_slot = initial_slot;
        for _ in 0..poll_count {
            if let Poll::Ready(Some(SlotTick { slot, .. })) =
                Pin::new(&mut stream).poll_next(&mut cx)
            {
                let slot_num = slot.into_inner();
                assert!(
                    slot_num >= last_slot,
                    "Slot regressed from {last_slot} to {slot_num}"
                );
                last_slot = slot_num;
            }
        }
    }

    fn ntp_data_set_backward_ntp_update() -> (Vec<NtpReading>, u64) {
        (
            [11.023, 12.047, 9.07, 13.093, 8.116, 14.14]
                .map(reading_at)
                .to_vec(),
            10,
        )
    }

    #[tokio::test]
    async fn test_monotonicity_on_backward_ntp_update() {
        // Simulate NTP readings that go back and forth around the initial slot
        let (readings, initial_slot) = ntp_data_set_backward_ntp_update();
        check_monotonic_slots(readings, initial_slot);
    }
    fn ntp_data_set_stalled_ntp() -> (Vec<NtpReading>, u64) {
        ([6.0, 6.023, 7.0, 7.047, 8.0].map(reading_at).to_vec(), 5)
    }

    #[tokio::test]
    async fn test_no_duplicate_slots_on_stalled_ntp() {
        let (readings, initial_slot) = ntp_data_set_stalled_ntp();
        check_monotonic_slots(readings, initial_slot);
    }

    fn ntp_data_set_forward_and_backward_jumps() -> (Vec<NtpReading>, u64) {
        (
            [10.0, 11.023, 9.047, 12.0, 8.0].map(reading_at).to_vec(),
            10,
        )
    }

    #[tokio::test]
    async fn test_forward_and_backward_jumps_ntp() {
        let (readings, initial_slot) = ntp_data_set_forward_and_backward_jumps();
        check_monotonic_slots(readings, initial_slot);
    }

    #[tokio::test(start_paused = true)]
    async fn test_backward_ntp_update_rebases_ahead_slot_stream() {
        let mut stream = NtpStream {
            readings: Box::pin(futures::stream::iter([reading_at(7.0)])),
            era_schedules: Arc::new(test_eras()),
            slot_timer: Box::pin(MockSlotTimerSequence {
                slots: vec![Slot::new(11)],
                idx: 0,
            }),
            last_emitted_slot: Slot::new(10),
            max_offset: MAX_OFFSET,
            offset: watch::channel(time::Duration::ZERO).0,
        };

        // Step 1: consume a backward NTP correction to slot 7.
        // Expected: the old synthetic `11` is discarded and nothing is emitted
        // yet.
        assert!(matches!(futures::poll!(stream.next()), Poll::Pending));

        // Step 2: corrected time has only reached synthetic slot 8.
        // Expected: still paused because 8 <= last_emitted_slot (10).
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(futures::poll!(stream.next()), Poll::Pending));

        // Step 3: corrected time has reached slot 9.
        // Expected: still paused because 9 <= 10.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(futures::poll!(stream.next()), Poll::Pending));

        // Step 4: corrected time has reached slot 10.
        // Expected: still paused because duplicates are suppressed (`<=
        // last_emitted_slot`).
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(futures::poll!(stream.next()), Poll::Pending));

        // Step 5: corrected time reaches slot 11.
        // Expected: emission resumes at the first slot strictly greater than
        // 10.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(
            futures::poll!(stream.next()),
            Poll::Ready(Some(SlotTick { slot, .. })) if slot == Slot::new(11)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_tick_does_not_stall_the_stream() {
        // After a backward correction, the timer catches up through slots 8 to
        // 10, which were already emitted. A tick it has just returned leaves no
        // wake-up behind, so the stream must poll it again rather than wait.
        let mut stream = NtpStream {
            readings: Box::pin(futures::stream::empty::<NtpReading>()),
            era_schedules: Arc::new(test_eras()),
            slot_timer: Box::pin(MockSlotTimerSequence {
                slots: [8, 9, 10, 11].map(Slot::new).to_vec(),
                idx: 0,
            }),
            last_emitted_slot: Slot::new(10),
            max_offset: MAX_OFFSET,
            offset: watch::channel(time::Duration::ZERO).0,
        };

        let tick = tokio::time::timeout(Duration::from_secs(10), stream.next()).await;
        assert!(
            matches!(tick, Ok(Some(SlotTick { slot, .. })) if slot == Slot::new(11)),
            "{tick:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_forward_ntp_update_skips_to_rebased_slot_stream() {
        let mut stream = NtpStream {
            readings: Box::pin(futures::stream::iter([reading_at(20.0)])),
            era_schedules: Arc::new(test_eras()),
            slot_timer: Box::pin(MockSlotTimerSequence {
                slots: vec![Slot::new(11)],
                idx: 0,
            }),
            last_emitted_slot: Slot::new(10),
            max_offset: MAX_OFFSET,
            offset: watch::channel(time::Duration::ZERO).0,
        };

        // Step 1: consume a forward NTP correction to slot 20.
        // Expected: the stale synthetic `11` is discarded and the corrected
        // slot 20 is emitted at once, skipping 11..19.
        assert!(matches!(
            futures::poll!(stream.next()),
            Poll::Ready(Some(SlotTick { slot, .. })) if slot == Slot::new(20)
        ));

        // Step 2: one slot later, the rebased timer reaches slot 21.
        // Expected: emission goes on along the rebased timeline.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(
            futures::poll!(stream.next()),
            Poll::Ready(Some(SlotTick { slot, .. })) if slot == Slot::new(21)
        ));
    }

    /// A round far from the system clock, such as a forged one 50 years ahead,
    /// or one whose servers did not agree on a time, re-anchors the timer on
    /// the system clock. The timer neither freezes until real time reaches a
    /// forged time, nor keeps lagging behind the system clock, as it does
    /// once the host resumes from a suspension.
    #[tokio::test(start_paused = true)]
    async fn a_rejected_or_failed_round_follows_the_system_clock() {
        let mut stream = NtpStream {
            readings: Box::pin(futures::stream::iter([
                NtpReading {
                    system_time: OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(20),
                    offset: Some(time::Duration::days(50 * 365)),
                },
                NtpReading {
                    system_time: OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(30),
                    offset: None,
                },
            ])),
            era_schedules: Arc::new(test_eras()),
            // The timer lags behind the system clock, which is at slot 20.
            slot_timer: Box::pin(MockSlotTimerSequence {
                slots: vec![Slot::new(11)],
                idx: 0,
            }),
            last_emitted_slot: Slot::new(10),
            max_offset: MAX_OFFSET,
            offset: watch::channel(time::Duration::ZERO).0,
        };

        // Step 1: consume the reading 50 years ahead.
        // Expected: the system clock's slot 20 is emitted, not the forged
        // time's nor the lagging timer's 11.
        assert!(matches!(
            futures::poll!(stream.next()),
            Poll::Ready(Some(SlotTick { slot, .. })) if slot == Slot::new(20)
        ));

        // Step 2: consume a failed round, with the system clock at slot 30.
        // Expected: the system clock's slot 30 is emitted.
        assert!(matches!(
            futures::poll!(stream.next()),
            Poll::Ready(Some(SlotTick { slot, .. })) if slot == Slot::new(30)
        ));

        // Step 3: one slot later, the rebased timer reaches slot 31.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(
            futures::poll!(stream.next()),
            Poll::Ready(Some(SlotTick { slot, .. })) if slot == Slot::new(31)
        ));
    }

    /// The node's clock is corrected by the offset the timer is rebased on:
    /// the servers' within `max_offset`, and none beyond it or after a failed
    /// round.
    #[tokio::test(start_paused = true)]
    async fn the_clock_follows_the_offset_the_timer_applies() {
        let reading = |seconds, offset| NtpReading {
            system_time: OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(seconds),
            offset,
        };
        let (offset, clock_offset) = watch::channel(time::Duration::ZERO);
        let mut stream = NtpStream {
            readings: Box::pin(futures::stream::iter([
                reading(20, Some(time::Duration::milliseconds(200))),
                reading(30, Some(time::Duration::days(50 * 365))),
                reading(40, Some(time::Duration::milliseconds(-300))),
                reading(50, None),
            ])),
            era_schedules: Arc::new(test_eras()),
            slot_timer: Box::pin(MockSlotTimerSequence {
                slots: Vec::new(),
                idx: 0,
            }),
            last_emitted_slot: Slot::new(10),
            max_offset: MAX_OFFSET,
            offset,
        };
        let clock = Clock::new(clock_offset);
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());

        for applied in [200, 0, -300, 0].map(time::Duration::milliseconds) {
            Pin::new(&mut stream).handle_ntp_update(&mut cx);
            let ahead = clock.now() - OffsetDateTime::now_utc();
            assert!(
                (ahead - applied).abs() < time::Duration::milliseconds(50),
                "the clock is {ahead} ahead of the system time, not {applied}"
            );
        }
    }

    /// A forward correction into a new era publishes the corrected slot at
    /// once, in the new era, so the era is not entered a slot late.
    #[tokio::test(start_paused = true)]
    async fn a_forward_correction_into_a_new_era_publishes_it_at_once() {
        // Era 1 starts at epoch 34, which is slot 102 with epochs of 3 slots.
        let timing = EraTiming {
            slot_duration: Duration::from_secs(1),
            epoch_length: NonZero::new(3).unwrap(),
        };
        let mut stream = NtpStream {
            readings: Box::pin(futures::stream::iter([reading_at(104.0)])),
            era_schedules: Arc::new(
                EraTimingSchedule::new(
                    OffsetDateTime::UNIX_EPOCH,
                    timing,
                    EraEntriesAfterGenesis::from((NonZero::new(34).unwrap(), timing)),
                )
                .unwrap(),
            ),
            slot_timer: Box::pin(MockSlotTimerSequence {
                slots: vec![],
                idx: 0,
            }),
            last_emitted_slot: Slot::new(99),
            max_offset: MAX_OFFSET,
            offset: watch::channel(time::Duration::ZERO).0,
        };

        assert!(matches!(
            futures::poll!(stream.next()),
            Poll::Ready(Some(SlotTick { era, slot, .. }))
                if slot == Slot::new(104) && era == Era::new(1)
        ));
    }

    /// The slot ticks, up to `last_slot`, of a stream whose system clock starts
    /// at slot 100 and keeps time, through era 1 starting at slot 102 and era
    /// 0's transition period ending at slot 105. Each of `readings` arrives the
    /// given milliseconds after the start, with the servers' offset from the
    /// system clock in milliseconds, or `None` for a round without agreement.
    /// Each tick comes with the milliseconds after the start at which it was
    /// emitted, and the era event it brought about.
    async fn ticks_through_an_era_change(
        readings: &[(u64, Option<i64>)],
        last_slot: u64,
    ) -> Vec<(u64, u64, Option<EraEvent>)> {
        let timing = EraTiming {
            slot_duration: Duration::from_secs(1),
            epoch_length: NonZero::new(3).unwrap(),
        };
        // Epoch 34 starts at slot 102.
        let schedule = EraSchedule::new(
            OffsetDateTime::UNIX_EPOCH,
            timing,
            EraEntriesAfterGenesis::from((NonZero::new(34).unwrap(), timing)),
        )
        .unwrap()
        .map(|era| TimeServiceEraSettings {
            timing: *era.parameters,
            transition_slots: 3,
        });
        let era_schedules = Arc::new(schedule.map(|era| era.parameters.timing));
        let start = tokio::time::Instant::now();
        let system_start = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(100);
        let (first_tick, slot_timer) =
            slot_timer(Arc::clone(&era_schedules), system_start, Slot::new(100));
        let readings = futures::stream::iter(readings.to_vec()).then(move |(at, offset)| {
            Box::pin(async move {
                tokio::time::sleep_until(start + Duration::from_millis(at)).await;
                NtpReading {
                    system_time: system_start + Duration::from_millis(at),
                    offset: offset.map(time::Duration::milliseconds),
                }
            })
        });
        let mut stream = NtpStream {
            readings: Box::pin(readings),
            era_schedules,
            slot_timer,
            last_emitted_slot: first_tick.slot,
            max_offset: MAX_OFFSET,
            offset: watch::channel(time::Duration::ZERO).0,
        };
        let mut eras = EraTransitionsTracker::new(first_tick, &schedule);
        let mut ticks = Vec::new();
        loop {
            let tick = stream.next().await.expect("the slot timer never ends");
            let at = u64::try_from(start.elapsed().as_millis()).unwrap();
            ticks.push((tick.slot.into_inner(), at, eras.advance(tick)));
            if tick.slot.into_inner() >= last_slot {
                return ticks;
            }
        }
    }

    /// The era events among `ticks`, each with the slot that brought it about.
    fn era_events(ticks: &[(u64, u64, Option<EraEvent>)]) -> Vec<(u64, EraEvent)> {
        ticks
            .iter()
            .filter_map(|(slot, _, event)| event.map(|event| (*slot, event)))
            .collect()
    }

    /// Era 1 starting at slot 102, and era 0's transition period ending at slot
    /// 105.
    fn era_change_events() -> Vec<(u64, EraEvent)> {
        vec![
            (
                102,
                EraEvent::NewEra {
                    era: Era::new(1),
                    first_slot: Slot::new(102),
                },
            ),
            (
                105,
                EraEvent::TransitionPeriodExpired(EraTransitionEnd {
                    era: Era::genesis(),
                }),
            ),
        ]
    }

    /// Readings further than the limit from the system clock, and rounds
    /// without agreement, leave the slots on the system clock: each slot ticks
    /// once, when the system clock starts it, and so does each era event.
    #[tokio::test(start_paused = true)]
    async fn readings_beyond_the_limit_leave_era_events_on_the_system_clock() {
        let ticks = ticks_through_an_era_change(
            &[
                (1_700, Some(2_000)),
                (3_200, Some(-2_000)),
                (4_600, Some(5_000)),
                (5_500, None),
            ],
            107,
        )
        .await;

        assert_eq!(
            ticks
                .iter()
                .map(|(slot, at, _)| (*slot, *at))
                .collect::<Vec<_>>(),
            (101..=107)
                .map(|slot| (slot, (slot - 100) * 1_000))
                .collect::<Vec<_>>()
        );
        assert_eq!(era_events(&ticks), era_change_events());
    }

    /// Readings that swing between the limit ahead of the system clock and the
    /// limit behind it keep each slot, and so each era event, within the limit
    /// of the system clock. Each slot ticks once, and a backward correction
    /// holds the next slot back by at most twice the limit.
    #[tokio::test(start_paused = true)]
    async fn readings_at_the_limit_keep_era_events_within_it() {
        let ticks = ticks_through_an_era_change(
            &[
                (1_600, Some(500)),
                (2_800, Some(-500)),
                (4_700, Some(500)),
                (5_900, Some(-500)),
            ],
            107,
        )
        .await;

        assert_eq!(
            ticks.iter().map(|(slot, ..)| *slot).collect::<Vec<_>>(),
            (101..=107).collect::<Vec<_>>()
        );
        assert!(
            ticks
                .iter()
                .all(|(slot, at, _)| at.abs_diff((slot - 100) * 1_000) <= 500),
            "{ticks:?}"
        );
        assert!(
            ticks
                .windows(2)
                .all(|pair| pair[1].1 - pair[0].1 <= 1_000 + 2 * 500),
            "{ticks:?}"
        );
        assert_eq!(era_events(&ticks), era_change_events());
    }

    #[tokio::test(start_paused = true)]
    async fn test_on_time_forward_on_time_backward_ntp_sequence() {
        let mut stream = NtpStream {
            readings: Box::pin(MockNtpReadingStepStream {
                steps: vec![
                    MockNtpReadingStep::Yield(reading_at(10.0)),
                    MockNtpReadingStep::Yield(reading_at(20.0)),
                    MockNtpReadingStep::Pending,
                    MockNtpReadingStep::Yield(reading_at(21.0)),
                    MockNtpReadingStep::Pending,
                    MockNtpReadingStep::Yield(reading_at(19.0)),
                    MockNtpReadingStep::Pending,
                    MockNtpReadingStep::Pending,
                    MockNtpReadingStep::Pending,
                    MockNtpReadingStep::Pending,
                ],
                idx: 0,
            }),
            era_schedules: Arc::new(test_eras()),
            slot_timer: Box::pin(MockSlotTimerSequence {
                slots: vec![Slot::new(11)],
                idx: 0,
            }),
            last_emitted_slot: Slot::new(10),
            max_offset: MAX_OFFSET,
            offset: watch::channel(time::Duration::ZERO).0,
        };

        // Step 1: consume an on-time NTP update for slot 10.
        // Expected: the timer is rebased to the same slot and still emits
        // nothing immediately.
        assert!(matches!(futures::poll!(stream.next()), Poll::Pending));

        // Step 2: consume a forward NTP update to slot 20.
        // Expected: the old synthetic `11` is discarded and the corrected slot
        // 20 is emitted at once.
        assert!(matches!(
            futures::poll!(stream.next()),
            Poll::Ready(Some(SlotTick { slot, .. })) if slot == Slot::new(20)
        ));

        // Step 3: no NTP update on this poll; one second of simulated time
        // passes. Expected: the rebased forward timer now emits slot
        // 21.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(
            futures::poll!(stream.next()),
            Poll::Ready(Some(SlotTick { slot, .. })) if slot == Slot::new(21)
        ));

        // Step 4: consume another on-time NTP update for slot 21.
        // Expected: the stream is rebased to 21 and does not duplicate slot 21
        // immediately.
        assert!(matches!(futures::poll!(stream.next()), Poll::Pending));

        // Step 5: no NTP update on this poll; one second of simulated time
        // passes. Expected: the rebased on-time timer emits slot 22.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(
            futures::poll!(stream.next()),
            Poll::Ready(Some(SlotTick { slot, .. })) if slot == Slot::new(22)
        ));

        // Step 6: consume a backward NTP update to slot 19.
        // Expected: no regression is emitted; the stream pauses at
        // last_emitted_slot = 22.
        assert!(matches!(futures::poll!(stream.next()), Poll::Pending));

        // Step 7: corrected time reaches slot 20.
        // Expected: still paused because 20 <= 22.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(futures::poll!(stream.next()), Poll::Pending));

        // Step 8: corrected time reaches slot 21.
        // Expected: still paused because 21 <= 22.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(futures::poll!(stream.next()), Poll::Pending));

        // Step 9: corrected time reaches slot 22.
        // Expected: still paused because duplicates are suppressed.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(futures::poll!(stream.next()), Poll::Pending));

        // Step 10: corrected time reaches slot 23.
        // Expected: emission resumes at the first slot strictly greater than
        // 22.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(
            futures::poll!(stream.next()),
            Poll::Ready(Some(SlotTick { slot, .. })) if slot == Slot::new(23)
        ));
    }

    #[tokio::test]
    async fn test_dummy_ntp_server_normal_poll() {
        // Custom settings with dummy NTP server and short interval
        let backend_settings = NtpTimeBackendSettings {
            ntp_server: "dummy.pool.ntp.org".to_owned(),
            ntp_client_settings: NTPClientSettings {
                timeout: Duration::from_secs(1),
                listening_interface: "127.0.0.1".parse().unwrap(),
            },
            update_interval: Duration::from_millis(1),
            max_offset: MAX_OFFSET,
        };
        poll_ntp_backend_stream(backend_settings, 25).await;
        // If we reach here, tick_stream handled polling and edge cases robustly
    }

    #[tokio::test]
    // Fast polling will pick up jitter from the real NTP server, testing
    // real-world monotonicity and robustness of the tick stream
    async fn test_real_ntp_server_fast_poll() {
        let backend_settings = NtpTimeBackendSettings {
            ntp_server: "pool.ntp.org:123".to_owned(),
            ntp_client_settings: NTPClientSettings {
                timeout: Duration::from_secs(2),
                listening_interface: "0.0.0.0".parse().unwrap(),
            },
            update_interval: Duration::from_millis(50),
            max_offset: MAX_OFFSET,
        };
        poll_ntp_backend_stream(backend_settings, 25).await;
        // If we reach here, tick_stream handled polling and edge cases robustly
    }

    async fn poll_ntp_backend_stream(backend_settings: NtpTimeBackendSettings, poll_count: u8) {
        let backend = NtpTimeBackend::init(backend_settings, test_eras());
        let (_initial_tick, mut stream, _) = backend.tick_stream();
        let mut previous_tick: Option<SlotTick> = None;
        for _ in 0..poll_count {
            let tick = stream.next().await;
            // println!("tick: {tick:?}");
            if let Some(current) = tick {
                if let Some(previous) = previous_tick {
                    assert!(current.slot.into_inner() > previous.slot.into_inner());
                    assert!(current.epoch.into_inner() >= previous.epoch.into_inner());
                }
                previous_tick = tick;
            }
        }
    }
}
