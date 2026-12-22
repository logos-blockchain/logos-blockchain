use core::{
    fmt::{self, Display, Formatter},
    num::NonZeroU64,
    task::Context,
    time::Duration,
};

use futures::Stream;
use lb_binary_codec::canonical::{BinaryEncode, codec_fixtures};
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at};

/// A round of the Blend clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Round(u64);

impl Round {
    #[must_use]
    pub const fn inner(&self) -> u64 {
        self.0
    }

    /// The number of whole rounds elapsed from `earlier` to `self`.
    #[must_use]
    pub const fn rounds_since(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }

    /// The round `rounds` later than this one.
    #[must_use]
    pub const fn saturating_add(self, rounds: RoundCount) -> Self {
        Self(self.0.saturating_add(rounds.get()))
    }
}

impl From<u64> for Round {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl Display for Round {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A non-zero number of rounds, for the windows and deadlines the protocol
/// defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, BinaryEncode)]
#[serde(transparent)]
pub struct RoundCount(NonZeroU64);

impl RoundCount {
    #[must_use]
    pub const fn new(rounds: NonZeroU64) -> Self {
        Self(rounds)
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

codec_fixtures!(RoundCount, encode_only, Self::new(NonZeroU64::MIN) => "0100000000000000");

impl Display for RoundCount {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

pub type RoundStream = Box<dyn Stream<Item = Round> + Send + Unpin>;

/// A round clock driven by a [`tokio::time::Interval`].
pub struct RoundClock {
    // We need a non-zero duration to be able to calculate the current round given a timestamp,
    // which involves dividing by the round duration.
    round_duration_in_seconds: NonZeroU64,
    start_time: Instant,
    first_round: Round,
    interval: Interval,
}

// Manual impl because `Interval` does not implement `Clone`.
impl Clone for RoundClock {
    fn clone(&self) -> Self {
        Self::new_starting_at(
            self.start_time,
            self.first_round,
            self.round_duration_in_seconds,
        )
    }
}

impl RoundClock {
    /// Starts a clock whose round `0` begins now.
    #[must_use]
    pub fn new(round_duration_in_seconds: NonZeroU64) -> Self {
        Self::new_starting_at(Instant::now(), Round(0), round_duration_in_seconds)
    }

    #[must_use]
    pub fn new_with_updated_round_duration(&self, round_duration_in_seconds: NonZeroU64) -> Self {
        Self::new_starting_at(
            Instant::now(),
            Round(self.current_round().0.saturating_add(1)),
            round_duration_in_seconds,
        )
    }

    /// Starts a clock whose round `first_round` begins at `start_time`.
    fn new_starting_at(
        start_time: Instant,
        first_round: Round,
        round_duration_in_seconds: NonZeroU64,
    ) -> Self {
        let round_duration = Duration::from_secs(round_duration_in_seconds.get());
        let mut interval = interval_at(
            start_time
                .checked_add(round_duration)
                .expect("Overflow when computing clock start time."),
            round_duration,
        );
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Self {
            round_duration_in_seconds,
            start_time,
            first_round,
            interval,
        }
    }

    /// How long each round of this clock lasts.
    #[must_use]
    pub const fn round_duration_in_seconds(&self) -> NonZeroU64 {
        self.round_duration_in_seconds
    }

    /// The round that now falls in.
    #[must_use]
    pub fn current_round(&self) -> Round {
        let elapsed = Instant::now().saturating_duration_since(self.start_time);
        Round(
            self.first_round
                .0
                .saturating_add(elapsed.as_secs() / self.round_duration_in_seconds),
        )
    }

    /// The round that now falls in, registering `cx` to be woken at the next
    /// round boundary.
    ///
    /// Callers should poll this before anything else they do, since for a task
    /// that is otherwise idle it is the only thing keeping it scheduled.
    pub fn poll_current(&mut self, cx: &mut Context<'_>) -> Round {
        // Drain the tick so the waker is registered for the next boundary. With
        // `Skip` there is at most one tick pending, so this loop runs at most
        // twice.
        while self.interval.poll_tick(cx).is_ready() {}
        self.current_round()
    }
}

#[cfg(test)]
mod tests {
    use core::{num::NonZeroU64, time::Duration};

    use tokio::time::{Instant, advance, pause};

    use crate::time::{Round, RoundClock, RoundCount};

    const ROUND_DURATION: Duration = Duration::from_secs(1);

    #[test]
    fn rounds_since_saturates_rather_than_wrapping() {
        assert_eq!(Round::from(2).rounds_since(Round::from(5)), 0);
        assert_eq!(Round::from(5).rounds_since(Round::from(2)), 3);
    }

    #[test]
    fn a_round_count_is_measured_in_the_same_unit_as_a_round_difference() {
        let window = RoundCount::new(NonZeroU64::new(30).unwrap());
        assert!(Round::from(29).rounds_since(Round::from(0)) < window.get());
        assert!(Round::from(30).rounds_since(Round::from(0)) >= window.get());
    }

    #[tokio::test]
    async fn round_advances_with_elapsed_time() {
        pause();
        let clock = RoundClock::new(ROUND_DURATION.as_secs().try_into().unwrap());
        let start = clock.current_round();

        advance(ROUND_DURATION).await;
        assert_eq!(clock.current_round().rounds_since(start), 1);

        advance(ROUND_DURATION * 4).await;
        assert_eq!(clock.current_round().rounds_since(start), 5);
    }

    #[tokio::test]
    async fn rounds_are_counted_from_elapsed_time_not_from_ticks() {
        pause();
        let clock = RoundClock::new(ROUND_DURATION.as_secs().try_into().unwrap());
        let start = clock.current_round();

        // Nothing polls the clock while ten rounds pass. A clock that counted
        // ticks would report one round; this one reports ten.
        advance(ROUND_DURATION * 10).await;

        assert_eq!(clock.current_round().rounds_since(start), 10);
    }

    #[tokio::test]
    async fn a_shared_origin_gives_two_clocks_the_same_rounds() {
        pause();
        let origin = Instant::now();
        let first = RoundClock::new_starting_at(
            origin,
            Round::from(0),
            ROUND_DURATION.as_secs().try_into().unwrap(),
        );
        advance(ROUND_DURATION / 3).await;
        let second = RoundClock::new_starting_at(
            origin,
            Round::from(0),
            ROUND_DURATION.as_secs().try_into().unwrap(),
        );

        advance(ROUND_DURATION * 3).await;

        assert_eq!(first.current_round(), second.current_round());
    }

    /// A clock continued with another round duration counts on from where the
    /// first one is, in rounds of its own duration.
    #[tokio::test]
    async fn a_continued_clock_carries_on_the_count_in_its_own_rounds() {
        pause();
        let clock = RoundClock::new(ROUND_DURATION.as_secs().try_into().unwrap());
        // Half way through round 3.
        advance(ROUND_DURATION * 3 + ROUND_DURATION / 2).await;

        let continued = clock
            .new_with_updated_round_duration((ROUND_DURATION.as_secs() * 2).try_into().unwrap());
        assert_eq!(
            continued.current_round(),
            Round::from(4),
            "the round after the current one begins at the switch"
        );

        advance(ROUND_DURATION).await;
        assert_eq!(continued.current_round(), Round::from(4));
        advance(ROUND_DURATION).await;
        assert_eq!(continued.current_round(), Round::from(5));
    }
}
