use core::{num::NonZeroU64, time::Duration};

use futures::{Stream, StreamExt as _};
use tokio::time::Instant;

use crate::message::DataPayload;

pub const ROUND_IN_SECONDS: NonZeroU64 = NonZeroU64::new(1).unwrap();
pub const ROUND: Duration = Duration::from_secs(ROUND_IN_SECONDS.get());
pub const DEADLINE: NonZeroU64 = NonZeroU64::new(6).unwrap();
pub const DELIVERY_DEADLINE: Duration =
    Duration::from_secs(ROUND_IN_SECONDS.get().checked_mul(DEADLINE.get()).unwrap());

#[must_use]
pub fn proposal() -> DataPayload {
    DataPayload::BlockProposal(b"proposal".to_vec())
}

#[must_use]
pub fn transaction() -> DataPayload {
    DataPayload::Transaction(b"transaction".to_vec())
}

/// Turns the clock until `round`, collecting whatever expired on the way.
/// Rounds are counted from `start` rather than from now, so a test that
/// calls this several times does not accumulate an offset.
pub async fn until<Detection>(
    detection: &mut Detection,
    start: Instant,
    round: u64,
) -> Vec<DataPayload>
where
    Detection: Stream<Item = Vec<DataPayload>> + Unpin,
{
    let rounds = ROUND
        .checked_mul(u32::try_from(round).expect("The tests turn few rounds."))
        .unwrap();
    let stop = start.checked_add(rounds).unwrap();
    let mut expired = Vec::new();
    let _timed_out = tokio::time::timeout_at(stop, async {
        while let Some(batch) = detection.next().await {
            expired.extend(batch);
        }
    })
    .await;
    expired
}
