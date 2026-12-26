use core::{num::NonZero, time::Duration};
use std::collections::BTreeMap;

use time::UtcDateTime;

pub mod bodies;
pub mod paths;
pub mod queries;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct TimeInfo {
    /// When the chain started, i.e. the start of its genesis era, in RFC 3339.
    #[serde(with = "rfc3339_utc")]
    #[schema(value_type = String, format = DateTime)]
    pub genesis_time: UtcDateTime,
    pub current_slot: u64,
    pub current_epoch: u32,
    /// The chain's eras, keyed by the epoch each starts at: the first at
    /// genesis, epoch 0. The index of each item in iteration order represents
    /// the era number.
    pub era_timings: BTreeMap<u32, EraTiming>,
}

#[serde_with::serde_as]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct EraTiming {
    #[serde(rename = "slot_duration_ms")]
    #[serde_as(as = "serde_with::DurationMilliSeconds<u64>")]
    #[schema(value_type = u64)]
    pub slot_duration: Duration,
    #[schema(value_type = u64)]
    pub slots_per_epoch: NonZero<u64>,
}

/// A UTC date-time in RFC 3339, which `time` only provides for an
/// `OffsetDateTime`.
mod rfc3339_utc {
    use serde::{Deserializer, Serializer};
    use time::{OffsetDateTime, UtcDateTime};

    pub fn serialize<S>(datetime: &UtcDateTime, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        time::serde::rfc3339::serialize(&OffsetDateTime::from(*datetime), serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<UtcDateTime, D::Error>
    where
        D: Deserializer<'de>,
    {
        time::serde::rfc3339::deserialize(deserializer).map(OffsetDateTime::to_utc)
    }
}

/// This maximum blocks stream chunk size is a happy medium between performance
/// and memory use
pub const MAX_BLOCKS_STREAM_CHUNK_SIZE: NonZero<usize> = NonZero::new(1_000).unwrap();
/// This is a safe default chunk size for streaming blocks, allowing for
/// efficient delivery without overburdening the server or client.
pub const DEFAULT_BLOCKS_STREAM_CHUNK_SIZE: NonZero<usize> = NonZero::new(100).unwrap();
/// 200 years worth of blocks if 1 is produced every 10s
pub const MAX_BLOCKS_STREAM_BLOCKS: NonZero<usize> = NonZero::new(630_720_000).unwrap();
/// This is a safe default number of blocks to present the canonical chain
/// at the tip but not too much to overburden a client.
pub const DEFAULT_NUMBER_OF_BLOCKS_TO_STREAM: NonZero<usize> = NonZero::new(100).unwrap();

#[must_use]
pub const fn default_max_body_size() -> usize {
    // This has to allow for JSON object bytes, which is larger than the actual
    // payload data size. Typical JSON overhead for binary data:
    // - Base64 encoding: ~1.33× (33% increase).
    // - JSON structure (quotes, braces, commas): adds 10-20% typically.
    // - Combined realistic overhead: ~1.5-1.6× for Base64-encoded binary data
    //   in JSON.
    10 * 1024 * 1024
}
