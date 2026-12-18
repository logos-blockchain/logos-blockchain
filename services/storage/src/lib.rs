//! `RocksDB` storage service and its typed API.

pub mod api;
pub mod backend;
pub mod health;
mod metrics;
pub mod recovery;
pub mod rocksdb;

use std::{fmt::Display, sync::Arc, time::Instant};

pub use api::requests::StorageMsg;
use async_trait::async_trait;
use backend::StorageBackend as _;
use lb_log_targets::storage;
use lb_utils::tokio::task::spawn_blocking;
use overwatch::{
    DynError, OpaqueServiceResourcesHandle,
    services::{
        AsServiceId, ServiceCore, ServiceData,
        relay::InboundRelay,
        resources::ServiceResourcesHandle,
        state::{NoOperator, NoState},
    },
};
use tokio::sync::RwLock;

use crate::rocksdb::{RocksBackend, RocksBackendSettings, handle_request};

const LOG_TARGET: &str = storage::ROOT;

/// How many reads run at once. Each holds a blocking thread, and past this
/// requests wait in the relay, which pushes back on their senders.
const MAX_CONCURRENT_READS: u32 = 16;

/// Storage error
/// Errors that may happen when performing storage operations
#[derive(Debug, thiserror::Error)]
pub enum StorageServiceError {
    #[error("Couldn't send a reply [{message:?}]")]
    ReplyError { message: String },
    #[error("Storage backend error: {0}")]
    BackendError(Box<dyn std::error::Error + Send + Sync>),
}

/// Storage service backed by `RocksDB`.
pub struct StorageService<RuntimeServiceId> {
    backend: RocksBackend,
    service_resources_handle: OpaqueServiceResourcesHandle<Self, RuntimeServiceId>,
}

impl<RuntimeServiceId> StorageService<RuntimeServiceId> {
    pub fn handle_storage_message(msg: StorageMsg, backend: &RocksBackend) {
        let started_at = Instant::now();

        let result = handle_request(msg, backend);

        if let Err(err) = result {
            metrics::storage_request_failed();
            tracing::error!(target: LOG_TARGET, err = %err, "Storage request failed");
        } else {
            metrics::storage_observe_request_ok(started_at);
        }
    }

    /// Runs requests on the blocking pool, so that disk I/O holds neither an
    /// async worker nor the loop.
    ///
    /// Each request takes its turn from `turns` on arrival and holds it until
    /// it finishes: reads overlap, and a write runs alone. So writes land in
    /// arrival order, and a request sees every write that arrived before it.
    async fn serve(
        mut requests: InboundRelay<StorageMsg>,
        backend: RocksBackend,
        turns: Arc<RwLock<()>>,
    ) {
        while let Some(msg) = requests.recv().await {
            if msg.is_read() {
                Self::run_request(msg, backend.clone(), Arc::clone(&turns).read_owned().await);
            } else {
                Self::run_request(msg, backend.clone(), Arc::clone(&turns).write_owned().await);
            }
        }
    }

    fn run_request<Turn>(msg: StorageMsg, backend: RocksBackend, turn: Turn)
    where
        Turn: Send + 'static,
    {
        spawn_blocking("logos/storage/request-blocking", move || {
            Self::handle_storage_message(msg, &backend);
            drop(turn);
        });
    }
}

#[async_trait]
impl<RuntimeServiceId> ServiceCore<RuntimeServiceId> for StorageService<RuntimeServiceId>
where
    RuntimeServiceId: AsServiceId<Self> + Display + Send,
{
    fn init(
        service_resources_handle: OpaqueServiceResourcesHandle<Self, RuntimeServiceId>,
        _initial_state: Self::State,
    ) -> Result<Self, DynError> {
        Ok(Self {
            backend: RocksBackend::new(
                service_resources_handle
                    .settings_handle
                    .notifier()
                    .get_updated_settings(),
            )?,
            service_resources_handle,
        })
    }

    async fn run(mut self) -> Result<(), DynError> {
        let Self {
            backend,
            service_resources_handle:
                ServiceResourcesHandle {
                    inbound_relay,
                    status_updater,
                    ..
                },
        } = self;

        status_updater.notify_ready();
        tracing::info!(
            target: LOG_TARGET,
            "Service '{}' is ready.",
            <RuntimeServiceId as AsServiceId<Self>>::SERVICE_ID
        );

        let turns = Arc::new(RwLock::with_max_readers((), MAX_CONCURRENT_READS));
        tokio::select! {
            () = Self::serve(inbound_relay, backend.clone(), turns) => {}
            () = backend.monitor_disk_space() => {}
        }

        Ok(())
        // TODO: Implement `Drop` to finish pending transactions and close
        //  connections gracefully.
    }
}

impl<RuntimeServiceId> ServiceData for StorageService<RuntimeServiceId> {
    type Settings = RocksBackendSettings;
    type State = NoState<Self::Settings>;
    type StateOperator = NoOperator<Self::State>;
    type Message = StorageMsg;
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, time::Duration};

    use bytes::Bytes;
    use futures::{StreamExt as _, stream};
    use lb_binary_codec::bincode::{Error as CodecError, SerializeOp as _};
    use lb_core::{
        era::ForkDigest,
        header::HeaderId,
        mantle::{
            Op, TxHash, ops::channel::inscribe::InscriptionOp, traits::Hashable,
            transactions::tx_list::ops::Ops,
        },
    };
    use overwatch::services::relay::{OutboundRelay, Relay};
    use serde::{Deserialize, Serialize};
    use tempfile::TempDir;
    use tokio::{
        sync::oneshot,
        time::{sleep, timeout},
    };

    use super::*;
    use crate::api::StorageApi;

    /// Long enough for a request that isn't held back to have started.
    const SETTLE_TIME: Duration = Duration::from_millis(100);
    const REPLY_TIMEOUT: Duration = Duration::from_secs(10);

    struct RunningService {
        requests: OutboundRelay<StorageMsg>,
        backend: RocksBackend,
        turns: Arc<RwLock<()>>,
        _directory: TempDir,
    }

    impl RunningService {
        fn start() -> Self {
            let directory = TempDir::new().unwrap();
            let backend = RocksBackend::new(RocksBackendSettings {
                db_path: directory.path().into(),
                read_only: false,
                column_family: None,
            })
            .unwrap();
            Self::start_with_backend(directory, backend)
        }

        fn start_with_backend(directory: TempDir, backend: RocksBackend) -> Self {
            let Relay {
                inbound_relay,
                outbound_relay,
                ..
            } = Relay::new(16);
            let turns = Arc::new(RwLock::new(()));
            tokio::spawn(StorageService::<()>::serve(
                inbound_relay,
                backend.clone(),
                Arc::clone(&turns),
            ));

            Self {
                requests: outbound_relay,
                backend,
                turns,
                _directory: directory,
            }
        }

        async fn send_store(&self, value: &'static str) -> oneshot::Receiver<Result<(), String>> {
            let (response_tx, response) = oneshot::channel();
            self.requests
                .send(StorageMsg::Store {
                    key: "key".into(),
                    value: value.into(),
                    response_tx,
                })
                .await
                .unwrap();
            response
        }

        async fn send_load(&self) -> oneshot::Receiver<Result<Option<Bytes>, String>> {
            let (reply_channel, reply) = oneshot::channel();
            self.requests
                .send(StorageMsg::Load {
                    key: "key".into(),
                    reply_channel,
                })
                .await
                .unwrap();
            reply
        }
    }

    #[tokio::test]
    async fn reads_overlap() {
        let service = RunningService::start();
        let _slow_read = service.turns.read().await;

        let loaded = service.send_load().await;

        assert_eq!(
            timeout(REPLY_TIMEOUT, loaded).await.unwrap().unwrap(),
            Ok(None)
        );
    }

    #[tokio::test]
    async fn a_read_sees_the_writes_that_arrived_before_it() {
        let service = RunningService::start();
        // Holds the write back, so that the read arrives while it's pending.
        let slow_read = service.turns.read().await;

        let mut stored = service.send_store("value").await;
        let mut loaded = service.send_load().await;
        sleep(SETTLE_TIME).await;
        assert_eq!(stored.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        assert!(loaded.try_recv().is_err());

        drop(slow_read);
        timeout(REPLY_TIMEOUT, stored)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            timeout(REPLY_TIMEOUT, loaded).await.unwrap().unwrap(),
            Ok(Some("value".into()))
        );
    }

    #[tokio::test]
    async fn typed_load_distinguishes_missing_and_undecodable_values() {
        let service = RunningService::start();
        let storage = StorageApi::<()>::new(service.requests.clone());
        let key = Bytes::from_static(b"key");

        assert_eq!(storage.load::<u64>(key.clone()).await.unwrap(), None);

        service.send_store("").await.await.unwrap().unwrap();
        assert!(storage.load::<u64>(key.clone()).await.is_err());

        storage.store(key.clone(), 42u64).await.unwrap();
        assert_eq!(storage.load::<u64>(key).await.unwrap(), Some(42));
    }

    #[tokio::test]
    async fn typed_transaction_reads_preserve_backend_and_decode_failures() {
        #[derive(Debug, Deserialize, PartialEq, Serialize)]
        struct Transaction(TxHash);

        impl Hashable for Transaction {
            type Hash = TxHash;
            const HASHER: fn(&Self) -> TxHash = |transaction| transaction.0;

            fn as_signing(&self) -> Vec<u8> {
                self.0.0.to_vec()
            }
        }

        let transaction = Transaction(TxHash::from([1; 32]));
        let hashes = vec![
            transaction.hash(),
            TxHash::from([2; 32]),
            TxHash::from([3; 32]),
        ];
        let encoded = transaction.to_bytes().unwrap();

        let Relay {
            mut inbound_relay,
            outbound_relay,
            ..
        } = Relay::new(1);
        let storage = StorageApi::<Transaction>::new(outbound_relay);
        let storage_task = tokio::spawn(async move {
            let Some(StorageMsg::GetTransactions { response_tx, .. }) = inbound_relay.recv().await
            else {
                panic!("expected a transaction read");
            };
            let results = stream::iter([
                Ok(encoded),
                Err("database read failed".to_owned()),
                Ok(Bytes::new()),
            ]);
            assert!(response_tx.send(Box::pin(results)).is_ok());
        });

        let mut results = storage.try_get_transactions(hashes).await.unwrap();

        assert_eq!(results.next().await.unwrap().unwrap(), transaction);
        let backend_error = results.next().await.unwrap().unwrap_err();
        assert_eq!(backend_error.to_string(), "database read failed");
        let decode_error = results.next().await.unwrap().unwrap_err();
        assert!(decode_error.is::<CodecError>());
        assert!(results.next().await.is_none());

        storage_task.await.unwrap();
    }

    #[tokio::test]
    async fn block_events_distinguish_missing_and_undecodable_records() {
        let service = RunningService::start();
        let storage = StorageApi::<()>::new(service.requests.clone());
        let header_id = HeaderId::from([1; 32]);

        assert!(
            storage
                .get_block_events(&header_id)
                .await
                .unwrap()
                .is_none()
        );

        service
            .backend
            .store_block_data(
                header_id,
                HeaderId::from([0; 32]),
                Bytes::new(),
                Bytes::new(),
                BTreeMap::new(),
            )
            .unwrap();

        assert!(storage.get_block_events(&header_id).await.is_err());
    }

    #[tokio::test]
    async fn writes_land_in_arrival_order() {
        let service = RunningService::start();
        let (release, released) = oneshot::channel::<()>();
        let first_write = service.backend.txn(move |database| {
            released.blocking_recv().unwrap();
            database.put("key", "first")?;
            Ok(None)
        });
        let (reply_channel, _reply) = oneshot::channel();
        service
            .requests
            .send(StorageMsg::Execute {
                transaction: first_write,
                reply_channel,
            })
            .await
            .unwrap();

        let stored = service.send_store("second").await;
        let loaded = service.send_load().await;
        sleep(SETTLE_TIME).await;
        release.send(()).unwrap();

        timeout(REPLY_TIMEOUT, stored)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            timeout(REPLY_TIMEOUT, loaded).await.unwrap().unwrap(),
            Ok(Some("second".into()))
        );
    }

    #[tokio::test]
    async fn failed_writes_return_backend_errors_to_the_caller() {
        let directory = TempDir::new().unwrap();
        let settings = RocksBackendSettings {
            db_path: directory.path().into(),
            read_only: false,
            column_family: None,
        };
        drop(RocksBackend::new(settings.clone()).unwrap());
        let backend = RocksBackend::new(RocksBackendSettings {
            read_only: true,
            ..settings
        })
        .unwrap();
        let service = RunningService::start_with_backend(directory, backend);
        let api = StorageApi::new(service.requests.clone());
        let tx = Ops::new(
            ForkDigest::from([0; 32]),
            [Op::ChannelInscribe(InscriptionOp::sample())],
        );
        let hash = tx.hash();

        for result in [
            api.store("recovery/test".into(), "snapshot").await,
            api.store_keyed_transactions([(hash, tx.clone())]).await,
            api.store_transactions(vec![tx]).await,
            api.remove_transactions(&[hash]).await,
        ] {
            let error = result.unwrap_err().to_string();
            assert!(
                error.contains("read only mode"),
                "expected the read-only write error, got {error}"
            );
        }
    }

    // `blocking_recv` panics on an async task, and on a single thread the
    // release could not run while the request held the runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn a_slow_request_leaves_the_runtime_free() {
        let service = RunningService::start();
        let (release, released) = oneshot::channel::<()>();
        let transaction = service.backend.txn(move |_| {
            released.blocking_recv().unwrap();
            Ok(Some("done".into()))
        });
        let (reply_channel, reply) = oneshot::channel();
        service
            .requests
            .send(StorageMsg::Execute {
                transaction,
                reply_channel,
            })
            .await
            .unwrap();

        sleep(SETTLE_TIME).await;
        release.send(()).unwrap();

        assert_eq!(
            timeout(REPLY_TIMEOUT, reply)
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
            Some("done".into())
        );
    }
}
