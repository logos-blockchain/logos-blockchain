use std::{
    collections::BTreeMap,
    sync::{Mutex, PoisonError},
};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// The storage operation that attempted a database write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum WriteKind {
    Block,
    BlockRemoval,
    /// Standalone updates to the immutable block index.
    ImmutableIndex,
    TransactionStore,
    TransactionRemoval,
    /// Key/value writes, including service recovery snapshots.
    KeyValueStore,
    KeyRemoval,
}

/// The latest error for a write kind that has failed since its last success.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WriteFailure {
    pub write: WriteKind,
    pub error: String,
    /// When this write kind first failed in the current sequence of failures.
    #[serde(with = "time::serde::rfc3339")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = DateTime))]
    pub first_failed_at: OffsetDateTime,
    /// When the most recent write of this kind failed.
    #[serde(with = "time::serde::rfc3339")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = DateTime))]
    pub last_failed_at: OffsetDateTime,
}

/// Outstanding write failures observed since the storage service database
/// opened.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct StorageHealth {
    pub failing_writes: Vec<WriteFailure>,
}

#[derive(Default)]
pub(crate) struct HealthTracker {
    failures: Mutex<BTreeMap<WriteKind, WriteFailure>>,
}

impl HealthTracker {
    /// Records failures and clears the entry after a write of the same kind
    /// succeeds. Returns the database result so callers can report errors.
    pub(crate) fn record_write(
        &self,
        write: WriteKind,
        result: Result<(), rocksdb::Error>,
    ) -> Result<(), rocksdb::Error> {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);

        match &result {
            Ok(()) => {
                failures.remove(&write);
            }
            Err(error) => {
                let last_failed_at = OffsetDateTime::now_utc();
                let first_failed_at = failures
                    .get(&write)
                    .map_or(last_failed_at, |failure| failure.first_failed_at);
                failures.insert(
                    write,
                    WriteFailure {
                        write,
                        error: error.to_string(),
                        first_failed_at,
                        last_failed_at,
                    },
                );
            }
        }

        result
    }

    pub(crate) fn snapshot(&self) -> StorageHealth {
        let failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        StorageHealth {
            failing_writes: failures.values().cloned().collect(),
        }
    }
}
