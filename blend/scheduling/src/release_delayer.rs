use core::mem;
use std::num::NonZeroU64;

use lb_blend_primitives::time::RoundCount;
use lb_log_targets::blend;
use rand::RngExt as _;
use tracing::trace;

use crate::message_scheduler::round_info::Round;

const LOG_TARGET: &str = blend::scheduling::DELAY;

/// A scheduler for delaying processed messages and batch them into release
/// rounds, as per the specification.
pub struct EpochProcessedMessageDelayer<Rng, ProcessedMessage> {
    /// The maximum delay, in terms of rounds, between two consecutive release
    /// rounds.
    maximum_release_delay_in_rounds: RoundCount,
    /// The next scheduled round to release the queued messages.
    next_release_round: Round,
    /// The random generator to select rounds for message releasing.
    rng: Rng,
    /// The messages temporarily queued by the scheduler in between release
    /// rounds.
    unreleased_messages: Vec<ProcessedMessage>,
}

impl<Rng, ProcessedMessage> EpochProcessedMessageDelayer<Rng, ProcessedMessage>
where
    Rng: rand::Rng,
{
    /// Initialize the scheduler with the required details.
    pub fn new(
        Settings {
            maximum_release_delay_in_rounds,
        }: Settings,
        mut rng: Rng,
    ) -> Self {
        trace!(target: LOG_TARGET, "Creating new release delayer with {maximum_release_delay_in_rounds} maximum delay (in rounds).");

        let next_release_round =
            schedule_next_release_round_offset(maximum_release_delay_in_rounds, &mut rng);
        Self {
            maximum_release_delay_in_rounds,
            next_release_round: next_release_round.get().into(),
            rng,
            unreleased_messages: Vec::new(),
        }
    }

    /// Returns the queued messages if the given new round is a release round.
    pub fn on_new_round(&mut self, new_round: Round) -> Option<Vec<ProcessedMessage>> {
        if new_round < self.next_release_round {
            trace!(target: LOG_TARGET, "Round {new_round} is not a release round.");
            return None;
        }
        self.next_release_round = calculate_next_release_round(
            new_round,
            self.maximum_release_delay_in_rounds,
            &mut self.rng,
        );
        trace!(target: LOG_TARGET, "Round {new_round} is a release round.");
        Some(mem::take(&mut self.unreleased_messages))
    }
}

impl<Rng, ProcessedMessage> EpochProcessedMessageDelayer<Rng, ProcessedMessage> {
    #[cfg(test)]
    pub const fn with_test_values(
        maximum_release_delay_in_rounds: RoundCount,
        next_release_round: Round,
        rng: Rng,
        unreleased_messages: Vec<ProcessedMessage>,
    ) -> Self {
        Self {
            maximum_release_delay_in_rounds,
            next_release_round,
            rng,
            unreleased_messages,
        }
    }

    #[cfg(any(test, feature = "unsafe-test-functions"))]
    pub fn unreleased_messages(&self) -> &[ProcessedMessage] {
        &self.unreleased_messages
    }

    /// Add a new message to the queue to be released at the next release round
    /// along with any other queued message.
    pub fn schedule_message(&mut self, message: ProcessedMessage) {
        self.unreleased_messages.push(message);
        trace!(target: LOG_TARGET, "New message scheduled. Pending message count: {}", self.unreleased_messages.len());
    }

    /// Get a reference to the stored rng.
    pub const fn rng(&self) -> &Rng {
        &self.rng
    }
}

fn calculate_next_release_round<Rng>(
    current_round: Round,
    maximum_release_delay_in_rounds: RoundCount,
    rng: &mut Rng,
) -> Round
where
    Rng: rand::Rng,
{
    let next_release_offset =
        schedule_next_release_round_offset(maximum_release_delay_in_rounds, rng);
    current_round
        .inner()
        .checked_add(next_release_offset.get())
        .expect("Overflow when scheduling next release round offset.")
        .into()
}

/// Calculates the random offset, in the range [1, `max`], from the current
/// round as the next release round.
fn schedule_next_release_round_offset<Rng>(
    maximum_release_delay_in_rounds: RoundCount,
    rng: &mut Rng,
) -> RoundCount
where
    Rng: rand::Rng,
{
    RoundCount::new(
        NonZeroU64::try_from(rng.random_range(1..=maximum_release_delay_in_rounds.get()))
            .expect("Randomly generated offset should be strictly positive."),
    )
}

/// The settings to initialize the release delayer scheduler.
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// The max number of rounds to wait between two release rounds, as per the
    /// specification.
    pub maximum_release_delay_in_rounds: RoundCount,
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use lb_blend_primitives::time::RoundCount;
    use rand_chacha::ChaCha20Rng;

    use crate::release_delayer::EpochProcessedMessageDelayer;

    #[test]
    fn poll_none_on_unscheduled_round() {
        let mut delayer = EpochProcessedMessageDelayer::<_, ()> {
            maximum_release_delay_in_rounds: RoundCount::new(
                NonZeroU64::new(3).expect("Non-zero usize"),
            ),
            next_release_round: 1u64.into(),
            rng: rand::make_rng::<ChaCha20Rng>(),
            unreleased_messages: vec![],
        };
        assert_eq!(delayer.on_new_round(0.into()), None);
        // Check that next release round has not changed.
        assert_eq!(delayer.next_release_round, 1u64.into());
    }

    #[test]
    fn poll_empty_on_scheduled_round_with_empty_queue() {
        let mut delayer = EpochProcessedMessageDelayer::<_, ()> {
            maximum_release_delay_in_rounds: RoundCount::new(
                NonZeroU64::new(3).expect("Non-zero usize"),
            ),
            next_release_round: 1u64.into(),
            rng: rand::make_rng::<ChaCha20Rng>(),
            unreleased_messages: vec![],
        };
        assert_eq!(delayer.on_new_round(1.into()), Some(vec![]));
        // Check that next release round has been updated with an offset in the
        // expected range [1, 3], so the new value must be in the range [2, 4].
        assert!((2..=4).contains(&delayer.next_release_round.inner()));
    }

    #[test]
    fn poll_non_empty_on_scheduled_round_with_non_empty_queue() {
        let mut delayer = EpochProcessedMessageDelayer::<_, ()> {
            maximum_release_delay_in_rounds: RoundCount::new(
                NonZeroU64::new(3).expect("Non-zero usize"),
            ),
            next_release_round: 1u64.into(),
            rng: rand::make_rng::<ChaCha20Rng>(),
            unreleased_messages: vec![()],
        };
        assert_eq!(delayer.on_new_round(1.into()), Some(vec![()]));
        // Check that next release round has been updated with an offset in the
        // expected range [1, 3], so the new value must be in the range [2, 4].
        assert!((2..=4).contains(&delayer.next_release_round.inner()));
    }

    #[test]
    fn add_message_to_queue() {
        let mut delayer = EpochProcessedMessageDelayer::<_, bool> {
            maximum_release_delay_in_rounds: RoundCount::new(
                NonZeroU64::new(3).expect("Non-zero usize"),
            ),
            next_release_round: 1u64.into(),
            rng: rand::make_rng::<ChaCha20Rng>(),
            unreleased_messages: vec![],
        };
        delayer.schedule_message(true);
        // Check that the new message was added to the queue.
        assert_eq!(delayer.unreleased_messages, vec![true]);
    }
}
