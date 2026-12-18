use std::{
    collections::BTreeMap,
    io,
    path::Path,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

use lb_utils::tokio::task::spawn_blocking;
use rustix::fs::statvfs;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::time::sleep;
use tracing::warn;

use crate::{LOG_TARGET, metrics};

const DISK_CHECK_INTERVAL: Duration = Duration::from_secs(30);
const DISK_WARNING_INTERVAL: Duration = Duration::from_hours(1);
const LOW_DISK_SPACE_BYTES: u64 = 5 * 1024 * 1024 * 1024;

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

/// Space available to the node on the filesystem containing the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DiskSpace {
    pub available_bytes: u64,
    /// True when fewer than 5 GiB are available.
    pub is_low: bool,
    /// When the filesystem was last measured successfully.
    #[serde(with = "time::serde::rfc3339")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = DateTime))]
    pub checked_at: OffsetDateTime,
}

impl DiskSpace {
    fn new(available_bytes: u64) -> Self {
        Self {
            available_bytes,
            is_low: available_bytes < LOW_DISK_SPACE_BYTES,
            checked_at: OffsetDateTime::now_utc(),
        }
    }

    fn read(path: &Path) -> io::Result<Self> {
        let stats = statvfs(path)?;
        // Exclude blocks reserved for privileged processes.
        Ok(Self::new(stats.f_bavail.saturating_mul(stats.f_frsize)))
    }
}

/// Storage health reported independently of chain progress.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct StorageHealth {
    /// Outstanding write failures since the database opened.
    pub failing_writes: Vec<WriteFailure>,
    /// Sampled every 30 seconds. Null until the first check or if the last
    /// check failed.
    pub disk_space: Option<DiskSpace>,
}

#[derive(Default)]
pub(crate) struct HealthTracker {
    failures: Mutex<BTreeMap<WriteKind, WriteFailure>>,
    disk_space: Mutex<Option<DiskSpace>>,
}

enum DiskWarning {
    LowSpace(u64),
    CheckFailed(io::Error),
}

struct DiskMonitor<'a> {
    tracker: &'a HealthTracker,
    last_low: Option<Instant>,
    last_failure: Option<Instant>,
}

impl DiskMonitor<'_> {
    /// Publish every sample, even when a repeated warning is suppressed.
    fn record(&mut self, result: io::Result<DiskSpace>, now: Instant) -> Option<DiskWarning> {
        let sample = result.as_ref().ok().copied();
        metrics::storage_disk_available_bytes(sample.map(|space| space.available_bytes));
        *self
            .tracker
            .disk_space
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = sample;

        // Crossing the threshold repeatedly must not reset the hourly
        // reminder or hide an error checking disk space.
        let (last, warning) = match result {
            Ok(space) if space.is_low => (
                &mut self.last_low,
                DiskWarning::LowSpace(space.available_bytes),
            ),
            Ok(_) => return None,
            Err(error) => (&mut self.last_failure, DiskWarning::CheckFailed(error)),
        };
        if last.is_some_and(|time| now.duration_since(time) < DISK_WARNING_INTERVAL) {
            return None;
        }
        *last = Some(now);
        Some(warning)
    }
}

impl Drop for DiskMonitor<'_> {
    fn drop(&mut self) {
        // The observable gauge outlives the service.
        metrics::storage_disk_available_bytes(None);
    }
}

impl HealthTracker {
    const fn disk_monitor(&self) -> DiskMonitor<'_> {
        DiskMonitor {
            tracker: self,
            last_low: None,
            last_failure: None,
        }
    }

    /// Check immediately, then wait between checks so slow probes never
    /// overlap.
    pub(crate) async fn monitor_disk_space(&self, db_path: &Path) {
        let mut monitor = self.disk_monitor();
        loop {
            let path = db_path.to_owned();
            let result = spawn_blocking("logos/storage/disk-space", move || DiskSpace::read(&path))
                .await
                .map_err(io::Error::other)
                .flatten();

            match monitor.record(result, Instant::now()) {
                Some(DiskWarning::LowSpace(available_bytes)) => {
                    warn!(
                        target: LOG_TARGET,
                        available_bytes,
                        threshold_bytes = LOW_DISK_SPACE_BYTES,
                        "Low disk space on the database filesystem"
                    );
                }
                Some(DiskWarning::CheckFailed(error)) => {
                    warn!(target: LOG_TARGET, %error, "Could not check database disk space");
                }
                None => {}
            }
            sleep(DISK_CHECK_INTERVAL).await;
        }
    }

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
        let disk_space = *self
            .disk_space
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        StorageHealth {
            failing_writes: failures.values().cloned().collect(),
            disk_space,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_space_is_low_only_below_the_warning_threshold() {
        assert!(!DiskSpace::new(LOW_DISK_SPACE_BYTES).is_low);
        assert!(DiskSpace::new(LOW_DISK_SPACE_BYTES - 1).is_low);
        assert!(DiskSpace::new(0).is_low);
    }

    #[test]
    fn low_space_warns_hourly_despite_repeated_threshold_crossings() {
        let tracker = HealthTracker::default();
        let mut monitor = tracker.disk_monitor();
        let start = Instant::now();
        let mut check =
            |minutes, sample| monitor.record(Ok(sample), start + Duration::from_mins(minutes));
        let low = DiskSpace::new(1024);
        let recovered = DiskSpace::new(LOW_DISK_SPACE_BYTES);

        assert!(matches!(check(0, low), Some(DiskWarning::LowSpace(1024))));
        assert!(check(1, recovered).is_none());
        assert_eq!(tracker.snapshot().disk_space, Some(recovered));
        assert!(check(2, low).is_none());
        assert_eq!(tracker.snapshot().disk_space, Some(low));
        assert!(check(59, low).is_none());
        assert!(matches!(
            check(60, DiskSpace::new(0)),
            Some(DiskWarning::LowSpace(0))
        ));
        assert!(check(61, low).is_none());
    }

    #[test]
    fn failed_disk_check_clears_only_the_sample_until_the_next_success() {
        let now = OffsetDateTime::now_utc();
        let failure = WriteFailure {
            write: WriteKind::Block,
            error: "write failed".into(),
            first_failed_at: now,
            last_failed_at: now,
        };
        let tracker = HealthTracker {
            failures: Mutex::new(BTreeMap::from([(failure.write, failure.clone())])),
            ..Default::default()
        };
        let mut monitor = tracker.disk_monitor();
        let mut tick = Instant::now();
        let mut check = |result| {
            let warning = monitor.record(result, tick);
            tick += DISK_CHECK_INTERVAL;
            warning
        };
        let failed = || Err(io::Error::other("disk check failed"));

        assert!(matches!(
            check(Ok(DiskSpace::new(0))),
            Some(DiskWarning::LowSpace(0))
        ));
        assert!(matches!(check(failed()), Some(DiskWarning::CheckFailed(_))));
        let unavailable = tracker.snapshot();
        assert_eq!(unavailable.disk_space, None);
        assert_eq!(unavailable.failing_writes, [failure]);
        assert!(check(failed()).is_none());

        let recovered = DiskSpace::new(LOW_DISK_SPACE_BYTES);
        assert!(check(Ok(recovered)).is_none());
        assert_eq!(tracker.snapshot().disk_space, Some(recovered));
        assert_eq!(
            tracker.snapshot().failing_writes,
            unavailable.failing_writes
        );
    }
}
