use core::{
    num::NonZeroU64,
    task::{Context, Poll},
    time::Duration,
};
use std::{
    sync::Arc,
    task::{Wake, Waker},
};

use futures::{StreamExt as _, task::noop_waker_ref};
use lb_blend_primitives::time::RoundCount;
use lb_blend_proofs::quota::Quota;
use lb_cryptarchia_engine::Epoch;
use rand_chacha::ChaCha20Rng;
use tokio_stream::iter;

use crate::{
    cover_traffic::EpochCoverTraffic,
    message_scheduler::{
        EpochMessageScheduler, OldEpochMessageScheduler, ProcessedMessageScheduler as _, Settings,
        epoch_info::EpochInfo,
        round_info::{Round, RoundInfo, RoundReleaseType},
    },
    release_delayer::EpochProcessedMessageDelayer,
};

#[tokio::test]
async fn no_substream_ready_and_no_data_messages() {
    let rng = rand::make_rng::<ChaCha20Rng>();
    let rounds = [Round::from(0)];
    let mut scheduler = EpochMessageScheduler::<_, (), ()>::with_test_values(
        // No cover messages to emit.
        EpochCoverTraffic::with_test_values(0, 1.into(), rng.clone(), 0),
        // Round `1` scheduled.
        EpochProcessedMessageDelayer::with_test_values(
            RoundCount::new(NonZeroU64::try_from(1).unwrap()),
            1u64.into(),
            rng,
            vec![],
        ),
        // Round clock
        Box::new(iter(rounds)),
        vec![],
    );
    let mut cx = Context::from_waker(noop_waker_ref());

    // We poll for round 0, which returns `Pending`, as per the default
    // scheduler configuration.
    assert!(scheduler.poll_next_unpin(&mut cx).is_pending());
}

#[tokio::test]
async fn no_substream_ready_with_data_messages() {
    let rng = rand::make_rng::<ChaCha20Rng>();
    let rounds = [Round::from(0)];
    let mut scheduler = EpochMessageScheduler::<_, (), u32>::with_test_values(
        // No cover messages to emit.
        EpochCoverTraffic::with_test_values(0, 1.into(), rng.clone(), 0),
        // Round `1` scheduled.
        EpochProcessedMessageDelayer::with_test_values(
            RoundCount::new(NonZeroU64::try_from(1).unwrap()),
            1u64.into(),
            rng,
            vec![],
        ),
        // Round clock
        Box::new(iter(rounds)),
        vec![1, 2],
    );
    let mut cx = Context::from_waker(noop_waker_ref());

    // We poll for round 0, which returns `Ready` since we have data messages to
    // return.
    assert_eq!(
        scheduler.poll_next_unpin(&mut cx),
        Poll::Ready(Some(RoundInfo {
            data_messages: vec![1, 2],
            release_type: None
        }))
    );
    // We test that the released data messages have been removed from the queue.
    assert_eq!(scheduler.data_messages, Vec::<u32>::new());
}

#[tokio::test]
async fn cover_traffic_substream_ready() {
    let rng = rand::make_rng::<ChaCha20Rng>();
    let rounds = [Round::from(0)];
    let mut scheduler = EpochMessageScheduler::<_, (), u32>::with_test_values(
        // 1 cover message over 1 round: guaranteed emission.
        EpochCoverTraffic::with_test_values(1, 1.into(), rng.clone(), 0),
        // Round `1` scheduled.
        EpochProcessedMessageDelayer::with_test_values(
            RoundCount::new(NonZeroU64::try_from(1).unwrap()),
            1u64.into(),
            rng,
            vec![],
        ),
        // Round clock
        Box::new(iter(rounds)),
        vec![1],
    );
    let mut cx = Context::from_waker(noop_waker_ref());

    // Poll for round 0, which should return a cover message.
    assert_eq!(
        scheduler.poll_next_unpin(&mut cx),
        Poll::Ready(Some(RoundInfo {
            data_messages: vec![1],
            release_type: Some(RoundReleaseType::OnlyCoverMessage)
        }))
    );
}

#[tokio::test]
async fn release_delayer_substream_ready() {
    let rng = rand::make_rng::<ChaCha20Rng>();
    let rounds = [Round::from(0)];
    let mut scheduler = EpochMessageScheduler::<_, u32, u32>::with_test_values(
        // No cover messages to emit.
        EpochCoverTraffic::with_test_values(0, 1.into(), rng.clone(), 0),
        // Round `0` scheduled.
        EpochProcessedMessageDelayer::with_test_values(
            RoundCount::new(NonZeroU64::try_from(1).unwrap()),
            0u64.into(),
            rng,
            vec![1],
        ),
        // Round clock
        Box::new(iter(rounds)),
        vec![2],
    );
    let mut cx = Context::from_waker(noop_waker_ref());

    // Poll for round 0, which should return the processed messages.
    assert_eq!(
        scheduler.poll_next_unpin(&mut cx),
        Poll::Ready(Some(RoundInfo {
            data_messages: vec![2],
            release_type: Some(RoundReleaseType::OnlyProcessedMessages(vec![1]))
        }))
    );
}

#[tokio::test]
async fn both_substreams_ready() {
    let rng = rand::make_rng::<ChaCha20Rng>();
    let rounds = [Round::from(0)];
    let mut scheduler = EpochMessageScheduler::<_, u32, ()>::with_test_values(
        // 1 cover message over 1 round: guaranteed emission.
        EpochCoverTraffic::with_test_values(1, 1.into(), rng.clone(), 0),
        // Round `0` scheduled.
        EpochProcessedMessageDelayer::with_test_values(
            RoundCount::new(NonZeroU64::try_from(1).unwrap()),
            0u64.into(),
            rng,
            vec![1],
        ),
        // Round clock
        Box::new(iter(rounds)),
        vec![],
    );
    let mut cx = Context::from_waker(noop_waker_ref());

    // Poll for round 0, which should return the processed messages and a cover
    // message.
    assert_eq!(
        scheduler.poll_next_unpin(&mut cx),
        Poll::Ready(Some(RoundInfo {
            data_messages: vec![],
            release_type: Some(RoundReleaseType::ProcessedAndCoverMessages(vec![1]))
        }))
    );
}

#[tokio::test]
async fn round_change() {
    let rng = rand::make_rng::<ChaCha20Rng>();
    let rounds = [
        Round::from(0),
        Round::from(1),
        Round::from(2),
        Round::from(3),
    ];
    let mut scheduler = EpochMessageScheduler::<_, (), u32>::with_test_values(
        // 2 cover messages over 2 remaining rounds: every round is guaranteed to be a
        // release round. After the first emission, a data message will cause the second
        // release to be skipped (threshold = 1/1 = 1.0).
        EpochCoverTraffic::with_test_values(2, 2.into(), rng.clone(), 0),
        // Round `3` scheduled.
        EpochProcessedMessageDelayer::with_test_values(
            RoundCount::new(NonZeroU64::try_from(1).unwrap()),
            3u64.into(),
            rng,
            vec![()],
        ),
        // Round clock
        Box::new(iter(rounds)),
        vec![],
    );
    let mut cx = Context::from_waker(noop_waker_ref());

    // Poll for round `0`: cover traffic emits (prob = 2/2 = 1.0), no processed
    // messages, no data messages.
    assert_eq!(
        scheduler.poll_next_unpin(&mut cx),
        Poll::Ready(Some(RoundInfo {
            data_messages: vec![],
            release_type: Some(RoundReleaseType::OnlyCoverMessage)
        }))
    );
    assert_eq!(scheduler.data_messages, Vec::<u32>::new());

    scheduler.queue_data_message_and_skip_cover_message(3);

    // Poll for round `1`: cover traffic release round (prob = 1/1 = 1.0) but
    // skipped due to unprocessed data message (threshold = 1/1 = 1.0, always
    // skips). Returns only the queued data message.
    assert_eq!(
        scheduler.poll_next_unpin(&mut cx),
        Poll::Ready(Some(RoundInfo {
            data_messages: vec![3],
            release_type: None
        }))
    );
    assert_eq!(scheduler.data_messages, Vec::<u32>::new());

    // Poll for round `2`: no cover (remaining_messages exhausted), no processed
    // messages, no data -> Pending.
    assert_eq!(scheduler.poll_next_unpin(&mut cx), Poll::Pending);

    // Poll for round `3`: processed messages released.
    assert_eq!(
        scheduler.poll_next_unpin(&mut cx),
        Poll::Ready(Some(RoundInfo {
            data_messages: vec![],
            release_type: Some(RoundReleaseType::OnlyProcessedMessages(vec![()]))
        }))
    );
    assert_eq!(scheduler.data_messages, Vec::<u32>::new());
}

#[tokio::test]
async fn rotate_epoch_leaves_queued_data_messages_with_the_old_epoch() {
    let rng = rand::make_rng::<ChaCha20Rng>();
    let rounds = [Round::from(0)];
    let scheduler = EpochMessageScheduler::<_, (), u32>::with_test_values(
        EpochCoverTraffic::with_test_values(0, 1.into(), rng.clone(), 0),
        EpochProcessedMessageDelayer::with_test_values(
            RoundCount::new(NonZeroU64::try_from(1).unwrap()),
            1u64.into(),
            rng,
            vec![],
        ),
        Box::new(iter(rounds)),
        // Data messages queued in the current epoch but not yet released.
        vec![1, 2],
    );

    // Rotating into a new epoch must not silently drop the queued data
    // messages, but it must not hand them to the new epoch either: they
    // carry the old epoch's `PoQ`, so publishing them under the new epoch's
    // number would get the proof rejected and this node closed as
    // malicious, and blacklisted.
    let (new_scheduler, old_scheduler) = scheduler.rotate_epoch(
        EpochInfo {
            core_quota: Quota::ONE,
            epoch: Epoch::new(0),
        },
        Settings::default(),
    );

    assert_eq!(new_scheduler.data_messages, Vec::<u32>::new());
    assert_eq!(old_scheduler.data_messages, vec![1, 2]);
}

/// Build an old-epoch scheduler whose round clock ticks once, yielding round
/// `0`.
fn old_epoch_scheduler(
    next_release_round: u64,
    unreleased_processed_messages: Vec<u32>,
    data_messages: Vec<u32>,
) -> OldEpochMessageScheduler<ChaCha20Rng, u32, u32> {
    let rounds = [Round::from(0)];
    OldEpochMessageScheduler {
        release_delayer: EpochProcessedMessageDelayer::with_test_values(
            RoundCount::new(NonZeroU64::try_from(1).unwrap()),
            next_release_round.into(),
            rand::make_rng::<ChaCha20Rng>(),
            unreleased_processed_messages,
        ),
        data_messages,
        round_clock: Box::new(iter(rounds)),
    }
}

#[tokio::test]
async fn old_epoch_releases_leftover_data_messages_on_a_non_release_round() {
    // Round `1` is scheduled for processed messages, so round `0` is not a
    // release round for them. The leftover data messages must still go out:
    // they are only deliverable while the old epoch's peers are still
    // around.
    let mut scheduler = old_epoch_scheduler(1, vec![], vec![1, 2]);
    let mut cx = Context::from_waker(noop_waker_ref());

    assert_eq!(
        scheduler.poll_next_unpin(&mut cx),
        Poll::Ready(Some(RoundInfo {
            data_messages: vec![1, 2],
            release_type: None
        }))
    );
    assert_eq!(scheduler.data_messages, Vec::<u32>::new());
}

#[tokio::test]
async fn old_epoch_is_pending_on_a_non_release_round_without_data_messages() {
    let mut scheduler = old_epoch_scheduler(1, vec![], vec![]);
    let mut cx = Context::from_waker(noop_waker_ref());

    assert!(scheduler.poll_next_unpin(&mut cx).is_pending());
}

#[tokio::test]
async fn old_epoch_releases_data_and_processed_messages_on_the_same_round() {
    // Round `0` is a release round for processed messages, and there are
    // leftover data messages queued as well. Both go out together, and
    // never as a cover release type: the old epoch generates no cover
    // traffic.
    let mut scheduler = old_epoch_scheduler(0, vec![1], vec![2]);
    let mut cx = Context::from_waker(noop_waker_ref());

    assert_eq!(
        scheduler.poll_next_unpin(&mut cx),
        Poll::Ready(Some(RoundInfo {
            data_messages: vec![2],
            release_type: Some(RoundReleaseType::OnlyProcessedMessages(vec![1]))
        }))
    );
    assert_eq!(scheduler.data_messages, Vec::<u32>::new());
}

#[tokio::test]
async fn every_round_reaches_both_components_in_order() {
    let rng = rand::make_rng::<ChaCha20Rng>();
    let rounds = (0u64..3).map(Round::from).collect::<Vec<_>>();
    let mut scheduler = EpochMessageScheduler::<_, u32, ()>::with_test_values(
        // One cover message per round.
        EpochCoverTraffic::with_test_values(3, 3.into(), rng.clone(), 0),
        // Every round is a release round.
        EpochProcessedMessageDelayer::with_test_values(
            RoundCount::new(NonZeroU64::try_from(1).unwrap()),
            0u64.into(),
            rng,
            vec![],
        ),
        Box::new(iter(rounds)),
        vec![],
    );
    let mut cx = Context::from_waker(noop_waker_ref());

    for message in 0..3 {
        scheduler.schedule_processed_message(message);
        assert_eq!(
            scheduler.poll_next_unpin(&mut cx),
            Poll::Ready(Some(RoundInfo {
                data_messages: vec![],
                release_type: Some(RoundReleaseType::ProcessedAndCoverMessages(vec![message]))
            }))
        );
    }
    assert_eq!(scheduler.poll_next_unpin(&mut cx), Poll::Ready(None));
}

/// Waker that does nothing, used to count its live clones.
struct CountedWaker;

#[expect(
    clippy::manual_noop_waker,
    reason = "Its `Arc` strong count tracks live clones."
)]
impl Wake for CountedWaker {
    fn wake(self: Arc<Self>) {}
}

#[tokio::test]
async fn repeated_pending_polls_do_not_accumulate_wakers() {
    let mut scheduler = EpochMessageScheduler::<_, (), ()>::new(
        EpochInfo {
            core_quota: Quota::ONE,
            epoch: Epoch::new(0),
        },
        rand::make_rng::<ChaCha20Rng>(),
        Settings {
            rounds_per_epoch: RoundCount::new(NonZeroU64::try_from(10).unwrap()),
            ..Settings::default()
        },
    );
    let counted = Arc::new(CountedWaker);
    let waker = Waker::from(Arc::clone(&counted));
    let mut cx = Context::from_waker(&waker);

    // The first round only starts after a full round duration.
    for _ in 0..10_000 {
        assert!(scheduler.poll_next_unpin(&mut cx).is_pending());
    }
    // Our two handles plus at most one waker held by the round clock.
    assert!(Arc::strong_count(&counted) <= 3);

    let mut old_scheduler = scheduler.consume();
    for _ in 0..10_000 {
        assert!(old_scheduler.poll_next_unpin(&mut cx).is_pending());
    }
    assert!(Arc::strong_count(&counted) <= 3);
}

#[tokio::test]
async fn old_epoch_scheduler_from_consume_keeps_receiving_rounds() {
    let scheduler = EpochMessageScheduler::<_, u32, ()>::new(
        EpochInfo {
            core_quota: Quota::ONE,
            epoch: Epoch::new(0),
        },
        rand::make_rng::<ChaCha20Rng>(),
        Settings {
            round_duration: Duration::from_millis(10),
            rounds_per_epoch: RoundCount::new(NonZeroU64::try_from(10).unwrap()),
            ..Settings::default()
        },
    );
    let mut old_scheduler = scheduler.consume();

    // Every round is a release round, so each message goes out in the next one.
    for message in 0..3 {
        old_scheduler.schedule_processed_message(message);
        assert_eq!(
            old_scheduler.next().await,
            Some(RoundInfo {
                data_messages: vec![],
                release_type: Some(RoundReleaseType::OnlyProcessedMessages(vec![message]))
            })
        );
    }
}
