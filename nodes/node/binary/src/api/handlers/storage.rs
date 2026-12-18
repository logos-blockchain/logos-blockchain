use std::{
    fmt::{Debug, Display},
    time::Duration,
};

use axum::{Json, extract::State};
use lb_api_common::paths;
use lb_log_targets::node::api::ROOT;
use lb_storage_service::{StorageService, api::StorageApi, health::StorageHealth};
use overwatch::{overwatch::handle::OverwatchHandle, services::AsServiceId};
use tracing::debug;

use crate::api::{
    calls::{DynError, Handle},
    errors::{ApiError, ErrorBody},
};

const STORAGE_HEALTH_TIMEOUT: Duration = Duration::from_secs(5);

#[utoipa::path(
    get,
    path = paths::STORAGE_HEALTH,
    responses(
        (status = 200, description = "Outstanding write failures and available database disk space", body = StorageHealth),
        (status = 503, description = "Storage service did not return a health report", body = ErrorBody),
    )
)]
pub async fn storage_health(State(handle): State<Handle>) -> Result<Json<StorageHealth>, ApiError> {
    storage_health_response(&handle).await
}

async fn storage_health_response<RuntimeServiceId>(
    handle: &OverwatchHandle<RuntimeServiceId>,
) -> Result<Json<StorageHealth>, ApiError>
where
    RuntimeServiceId:
        Debug + Send + Sync + Display + 'static + AsServiceId<StorageService<RuntimeServiceId>>,
{
    tokio::time::timeout(STORAGE_HEALTH_TIMEOUT, async {
        let storage = StorageApi::<()>::from_overwatch_handle(handle).await?;
        storage.health().await
    })
    .await
    .map_err(DynError::from)
    .flatten()
    .map(Json)
    .map_err(|error| {
        debug!(target: ROOT, %error, "Could not query storage health");
        ApiError::ServiceUnavailable
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::{
        Router,
        body::{self, Body},
        http::{Request, StatusCode},
        routing::get,
    };
    use lb_api_common::paths::STORAGE_HEALTH;
    use lb_storage_service::{
        StorageService,
        api::StorageApi,
        backend::StorageBackend as _,
        health::{StorageHealth, WriteKind},
        rocksdb::{RocksBackend, RocksBackendSettings},
    };
    use overwatch::{
        derive_services,
        overwatch::{OverwatchRunner, Shutdown},
    };
    use tokio::{
        runtime::Handle,
        time::{sleep, timeout},
    };
    use tower::Service as _;

    use super::{OverwatchHandle, State, storage_health_response};

    #[derive_services(panic_policy = Shutdown)]
    struct StorageHealthServices {
        storage: StorageService<RuntimeServiceId>,
    }

    #[tokio::test]
    async fn storage_health_reports_failed_writes_and_returns_503_after_shutdown() {
        let directory = tempfile::tempdir().unwrap();
        let settings = RocksBackendSettings {
            db_path: directory.path().join("db"),
            read_only: false,
            column_family: None,
        };
        drop(RocksBackend::new(settings.clone()).unwrap());

        timeout(Duration::from_secs(15), async {
            let services = OverwatchRunner::<StorageHealthServices>::run(
                StorageHealthServicesServiceSettings {
                    storage: RocksBackendSettings {
                        read_only: true,
                        ..settings
                    },
                },
                Some(Handle::current()),
            )
            .unwrap();
            let handle = services.handle().clone();
            handle
                .start_service::<StorageService<RuntimeServiceId>>()
                .await
                .unwrap();

            let storage = StorageApi::<()>::from_overwatch_handle(&handle)
                .await
                .unwrap();
            // The first disk check runs independently of service startup.
            let sample = loop {
                if let Some(sample) = storage.health().await.unwrap().disk_space {
                    break sample;
                }
                sleep(Duration::from_millis(10)).await;
            };
            storage
                .store("health-test".into(), "value")
                .await
                .expect_err("the database should reject writes in read-only mode");

            let mut router = Router::new()
                .route(
                    STORAGE_HEALTH,
                    get(
                        async |State(handle): State<OverwatchHandle<RuntimeServiceId>>| {
                            storage_health_response(&handle).await
                        },
                    ),
                )
                .with_state(handle.clone());
            let request = || Request::get(STORAGE_HEALTH).body(Body::empty()).unwrap();
            let response = router.call(request()).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let health: StorageHealth = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(health.disk_space, Some(sample));
            let [failure] = health.failing_writes.as_slice() else {
                panic!("expected one failing write, got {health:?}");
            };
            assert_eq!(failure.write, WriteKind::KeyValueStore);
            assert_ne!(failure.error, "");
            assert_eq!(failure.first_failed_at, failure.last_failed_at);

            handle.shutdown().await.unwrap();
            services.wait_finished().await.unwrap();

            let response = router.call(request()).await.unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let bytes = body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
                serde_json::json!({ "code": 503, "message": "Service unavailable" })
            );
        })
        .await
        .expect("storage health test should finish");
    }
}
