use std::time::Instant;

use lb_tracing::{metric_observable_gauge_u64_clear, metric_observable_gauge_u64_set};

pub fn storage_disk_available_bytes(bytes: Option<u64>) {
    if let Some(bytes) = bytes {
        metric_observable_gauge_u64_set!(storage_disk_available_bytes, bytes);
    } else {
        metric_observable_gauge_u64_clear!(storage_disk_available_bytes);
    }
}

pub fn storage_request_failed() {
    lb_tracing::increase_counter_u64!(storage_request_failed_total, 1);
}

pub fn storage_observe_request_ok(started_at: Instant) {
    lb_tracing::metric_histogram_f64!(
        storage_request_duration_seconds,
        started_at.elapsed().as_secs_f64()
    );
}
