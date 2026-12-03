use std::iter;

use rocksdb::MergeOperands;
use tempfile::TempDir;
use time::OffsetDateTime;
use tokio::sync::oneshot;

use super::*;
use crate::{StorageMsg, StorageServiceError};

#[test]
fn loads_prefix_entries() {
    let directory = TempDir::new().unwrap();
    let settings = RocksBackendSettings {
        db_path: directory.path().into(),
        read_only: false,
        column_family: None,
    };

    let writer = RocksBackend::new(settings.clone()).unwrap();
    writer
        .txn(|database| {
            database.put(b"recovery/one", b"one")?;
            database.put(b"recovery/two", b"two")?;
            database.put(b"unrelated", b"value")?;
            Ok(None)
        })
        .execute()
        .unwrap();
    drop(writer);

    let backend = RocksBackend::new(settings).unwrap();
    let database = Arc::downgrade(&backend.rocks);
    let entries = backend.load_prefix_entries(b"recovery/").unwrap();
    drop(backend);

    assert_eq!(
        entries.get(b"recovery/one".as_slice()),
        Some(&Bytes::from_static(b"one"))
    );
    assert!(database.upgrade().is_none());
    assert_eq!(
        entries.get(b"recovery/two".as_slice()),
        Some(&Bytes::from_static(b"two"))
    );
    assert_eq!(entries.get(b"unrelated".as_slice()), None);
}

#[test]
fn test_store_load_remove() -> Result<(), <RocksBackend as StorageBackend>::Error> {
    let temp_path = TempDir::new().unwrap();
    let sled_settings = RocksBackendSettings {
        db_path: temp_path.path().to_path_buf(),
        read_only: false,
        column_family: None,
    };
    let key = "foo";
    let value = "bar";

    let db: RocksBackend = RocksBackend::new(sled_settings)?;
    db.store(key.as_bytes().into(), value.as_bytes().into())?;
    let load_value = db.load(key.as_bytes())?;
    assert_eq!(load_value, Some(value.as_bytes().into()));
    let removed_value = db.remove(key.as_bytes())?;
    assert_eq!(removed_value, Some(value.as_bytes().into()));

    Ok(())
}

#[test]
fn test_load_prefix() {
    let backend = RocksBackend::new(RocksBackendSettings {
        db_path: TempDir::new().unwrap().path().to_path_buf(),
        read_only: false,
        column_family: None,
    })
    .unwrap();

    let prefix = b"foo/";

    // No data yet in the backend
    assert_eq!(
        backend.load_prefix(prefix, None, None, None).unwrap(),
        Vec::<Bytes>::new()
    );

    // No data with the prefix
    backend.store("boo/0".into(), "boo0".into()).unwrap();
    backend.store("zoo/0".into(), "zoo0".into()).unwrap();
    assert_eq!(
        backend.load_prefix(prefix, None, None, None).unwrap(),
        Vec::<Bytes>::new()
    );

    // Two data with the prefix
    // (Inserting in mixed order to test the sorted scan).
    backend.store("foo/7".into(), "foo7".into()).unwrap();
    backend.store("foo/0".into(), "foo0".into()).unwrap();
    assert_eq!(
        backend.load_prefix(prefix, None, None, None).unwrap(),
        vec![Bytes::from("foo0"), Bytes::from("foo7")]
    );
}

#[test]
fn test_load_prefix_range_limit() {
    let backend = RocksBackend::new(RocksBackendSettings {
        db_path: TempDir::new().unwrap().path().to_path_buf(),
        read_only: false,
        column_family: None,
    })
    .unwrap();
    backend.store("boo/0".into(), "boo0".into()).unwrap();
    backend.store("foo/0".into(), "foo0".into()).unwrap();
    backend.store("foo/1".into(), "foo1".into()).unwrap();
    backend.store("foo/3".into(), "foo3".into()).unwrap();
    backend.store("foo/4".into(), "foo4".into()).unwrap();
    backend.store("foo/9".into(), "foo9".into()).unwrap();
    backend.store("zoo/4".into(), "zoo4".into()).unwrap();

    // with start_key and end_key that exist
    assert_eq!(
        backend
            .load_prefix(b"foo/", Some(b"1"), Some(b"9"), None)
            .unwrap(),
        vec![
            Bytes::from("foo1"),
            Bytes::from("foo3"),
            Bytes::from("foo4"),
            Bytes::from("foo9")
        ]
    );

    // with start_key that doesn't exist
    assert_eq!(
        backend
            .load_prefix(b"foo/", Some(b"2"), Some(b"9"), None)
            .unwrap(),
        vec![
            Bytes::from("foo3"),
            Bytes::from("foo4"),
            Bytes::from("foo9")
        ]
    );

    // with end_key that doesn't exist
    assert_eq!(
        backend
            .load_prefix(b"foo/", Some(b"1"), Some(b"8"), None)
            .unwrap(),
        vec![
            Bytes::from("foo1"),
            Bytes::from("foo3"),
            Bytes::from("foo4"),
        ]
    );

    // with limit
    assert_eq!(
        backend
            .load_prefix(
                b"foo/",
                Some(b"1"),
                Some(b"9"),
                Some(NonZeroUsize::new(3).unwrap())
            )
            .unwrap(),
        vec![
            Bytes::from("foo1"),
            Bytes::from("foo3"),
            Bytes::from("foo4"),
        ]
    );
}

#[test]
fn test_load_prefix_reverse_range_limit() {
    let backend = RocksBackend::new(RocksBackendSettings {
        db_path: TempDir::new().unwrap().path().to_path_buf(),
        read_only: false,
        column_family: None,
    })
    .unwrap();
    backend.store("foo/0".into(), "foo0".into()).unwrap();
    backend.store("foo/1".into(), "foo1".into()).unwrap();
    backend.store("foo/3".into(), "foo3".into()).unwrap();
    backend.store("foo/4".into(), "foo4".into()).unwrap();
    backend.store("foo/9".into(), "foo9".into()).unwrap();

    assert_eq!(
        backend
            .load_prefix_reverse(b"foo/", Some(b"1"), Some(b"9"), None)
            .unwrap(),
        vec![
            Bytes::from("foo9"),
            Bytes::from("foo4"),
            Bytes::from("foo3"),
            Bytes::from("foo1")
        ]
    );

    assert_eq!(
        backend
            .load_prefix_reverse(
                b"foo/",
                Some(b"1"),
                Some(b"9"),
                Some(NonZeroUsize::new(2).unwrap())
            )
            .unwrap(),
        vec![Bytes::from("foo9"), Bytes::from("foo4")]
    );
}

#[test]
fn test_transaction() -> Result<(), <RocksBackend as StorageBackend>::Error> {
    let temp_path = TempDir::new().unwrap();

    let sled_settings = RocksBackendSettings {
        db_path: temp_path.path().to_path_buf(),
        read_only: false,
        column_family: None,
    };

    let db: RocksBackend = RocksBackend::new(sled_settings)?;
    let txn = db.txn(|db| {
        let key = "foo";
        let value = "bar";
        db.put(key, value)?;
        let result = db.get(key)?;
        db.delete(key)?;
        Ok(result.map(Into::into))
    });
    let result = db.execute(txn)??;
    assert_eq!(result, Some(b"bar".as_ref().into()));

    Ok(())
}

#[tokio::test]
async fn test_multi_readers_single_writer() -> Result<(), <RocksBackend as StorageBackend>::Error> {
    use tokio::sync::mpsc::channel;

    let temp_path = TempDir::new().unwrap();
    let path = temp_path.path().to_path_buf();
    let sled_settings = RocksBackendSettings {
        db_path: temp_path.path().to_path_buf(),
        read_only: false,
        column_family: None,
    };
    let key = "foo";
    let value = "bar";

    let db: RocksBackend = RocksBackend::new(sled_settings)?;

    let (tx, mut rx) = channel(5);
    // now let us spawn a few readers
    for _ in 0..5 {
        let p = path.clone();
        let tx = tx.clone();
        std::thread::spawn(move || {
            tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(async move {
                    let sled_settings = RocksBackendSettings {
                        db_path: p,
                        read_only: true,
                        column_family: None,
                    };
                    let key = "foo";

                    let db: RocksBackend = RocksBackend::new(sled_settings).unwrap();

                    while db.load(key.as_bytes()).unwrap().is_none() {
                        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
                    }

                    tx.send(()).await.unwrap();
                });
        });
    }

    db.store(key.as_bytes().into(), value.as_bytes().into())?;

    let mut recvs = 0;
    loop {
        if rx.recv().await.is_some() {
            recvs += 1;
            if recvs == 5 {
                break;
            }
        }
    }
    Ok(())
}

#[test]
fn store_block_data_stores_block_and_indexes() {
    let temp_dir = TempDir::new().unwrap();
    let backend = RocksBackend::new(RocksBackendSettings {
        db_path: temp_dir.path().to_path_buf(),
        read_only: false,
        column_family: None,
    })
    .unwrap();

    let header_id = HeaderId::from([1u8; 32]);
    let parent_id = HeaderId::from([0u8; 32]);
    let block = Bytes::from_static(b"block");
    let events = Bytes::from_static(b"events");
    let immutable_id = HeaderId::from([2u8; 32]);

    backend
        .store_block_data_and_recovery(
            header_id,
            parent_id,
            block.clone(),
            events.clone(),
            [(Slot::new(7), immutable_id)].into(),
            Vec::new(),
        )
        .unwrap();

    assert_eq!(backend.get_block(header_id).unwrap(), Some(block));
    assert_eq!(
        backend.get_block_parent(header_id).unwrap(),
        Some(parent_id)
    );
    assert_eq!(backend.get_block_events(header_id).unwrap(), Some(events));
    assert_eq!(
        backend.get_immutable_block_id(Slot::new(7)).unwrap(),
        Some(immutable_id)
    );
}

#[test]
fn chain_data_commits_recovery_writes_with_block_and_indexes() {
    let directory = TempDir::new().unwrap();
    let settings = RocksBackendSettings {
        db_path: directory.path().into(),
        read_only: false,
        column_family: None,
    };
    let backend = RocksBackend::new(settings.clone()).unwrap();

    let header_id = [1; 32].into();
    let parent_id = [2; 32].into();
    let slot = Slot::new(7);

    let progress_key = Bytes::from_static(b"recovery/cryptarchia-progress");
    let checkpoint_key = Bytes::from_static(b"recovery/cryptarchia");
    let progress = Bytes::from_static(b"tip and lib");
    let checkpoint = Bytes::from_static(b"ledger snapshot");
    let block = Bytes::from_static(b"block");
    let events = Bytes::from_static(b"events");

    let (response_tx, mut response_rx) = oneshot::channel();
    handle_request(
        StorageMsg::StoreBlockDataAndRecovery {
            header_id,
            parent_id,
            block: block.clone(),
            events: events.clone(),
            immutable_ids: [(slot, header_id)].into(),
            recovery_writes: vec![KeyValuePair {
                key: progress_key.clone(),
                value: progress.clone(),
            }],
            response_tx,
        },
        &backend,
    )
    .unwrap();

    assert_eq!(response_rx.try_recv(), Ok(Ok(())));

    let (response_tx, mut response_rx) = oneshot::channel();
    handle_request(
        StorageMsg::StoreImmutableBlockIdsAndRecovery {
            ids: BTreeMap::new(),
            recovery_writes: vec![KeyValuePair {
                key: checkpoint_key.clone(),
                value: checkpoint.clone(),
            }],
            response_tx,
        },
        &backend,
    )
    .unwrap();

    assert_eq!(response_rx.try_recv(), Ok(Ok(())));

    drop(backend);
    let reopened = RocksBackend::new(settings).unwrap();

    assert_eq!(reopened.get_block(header_id).unwrap(), Some(block));
    assert_eq!(
        reopened.get_block_parent(header_id).unwrap(),
        Some(parent_id)
    );
    assert_eq!(reopened.get_block_events(header_id).unwrap(), Some(events));
    assert_eq!(
        reopened.get_immutable_block_id(slot).unwrap(),
        Some(header_id)
    );

    assert_eq!(reopened.load(&progress_key).unwrap(), Some(progress));
    assert_eq!(reopened.load(&checkpoint_key).unwrap(), Some(checkpoint));
}

#[test]
fn chain_data_reports_read_only_write_failures() {
    let directory = TempDir::new().unwrap();
    let mut settings = RocksBackendSettings {
        db_path: directory.path().into(),
        read_only: false,
        column_family: None,
    };
    let backend = RocksBackend::new(settings.clone()).unwrap();

    let existing_id = [1; 32].into();
    let new_id = [2; 32].into();
    let existing_block = Bytes::from_static(b"existing block");
    let key = Bytes::from_static(b"recovery/cryptarchia-progress");
    let value = Bytes::from_static(b"existing recovery");
    let slot = Slot::new(7);

    backend
        .store_block_data_and_recovery(
            existing_id,
            [0; 32].into(),
            existing_block.clone(),
            Bytes::new(),
            [(slot, existing_id)].into(),
            vec![KeyValuePair {
                key: key.clone(),
                value: value.clone(),
            }],
        )
        .unwrap();

    drop(backend);

    settings.read_only = true;
    let read_only = RocksBackend::new(settings).unwrap();

    let (response_tx, mut response_rx) = oneshot::channel();
    let result = handle_request(
        StorageMsg::StoreBlockDataAndRecovery {
            header_id: new_id,
            parent_id: existing_id,
            block: Bytes::from_static(b"new block"),
            events: Bytes::new(),
            immutable_ids: [(slot, new_id)].into(),
            recovery_writes: vec![KeyValuePair {
                key: key.clone(),
                value: Bytes::from_static(b"new recovery"),
            }],
            response_tx,
        },
        &read_only,
    );

    assert!(result.is_err());
    assert!(response_rx.try_recv().unwrap().is_err());

    let (response_tx, mut response_rx) = oneshot::channel();
    let result = handle_request(
        StorageMsg::StoreImmutableBlockIdsAndRecovery {
            ids: [(slot, new_id)].into(),
            recovery_writes: vec![KeyValuePair {
                key: key.clone(),
                value: Bytes::from_static(b"new recovery"),
            }],
            response_tx,
        },
        &read_only,
    );

    assert!(result.is_err());
    assert!(response_rx.try_recv().unwrap().is_err());

    assert!(read_only.remove_block(existing_id).is_err());

    assert_eq!(
        read_only.get_block(existing_id).unwrap(),
        Some(existing_block)
    );
    assert_eq!(read_only.get_block(new_id).unwrap(), None);
    assert_eq!(
        read_only.get_immutable_block_id(slot).unwrap(),
        Some(existing_id)
    );
    assert_eq!(read_only.load(&key).unwrap(), Some(value));
}

#[test]
fn write_health_retains_the_block_error_when_its_reply_is_dropped() {
    let directory = TempDir::new().unwrap();
    let settings = RocksBackendSettings {
        db_path: directory.path().into(),
        read_only: false,
        column_family: None,
    };
    let writable = RocksBackend::new(settings.clone()).unwrap();
    let read_only = read_only_with_shared_write_health(&writable, settings);

    let store_block = |backend, response_tx| {
        handle_request(
            StorageMsg::StoreBlockDataAndRecovery {
                header_id: [1; 32].into(),
                parent_id: [0; 32].into(),
                block: Bytes::from_static(b"block"),
                events: Bytes::new(),
                immutable_ids: BTreeMap::new(),
                recovery_writes: Vec::new(),
                response_tx,
            },
            backend,
        )
    };

    assert_eq!(writable.write_health(), StorageHealth::default());
    let before_failure = OffsetDateTime::now_utc();
    let (response_tx, response_rx) = oneshot::channel();
    drop(response_rx);
    assert!(matches!(
        store_block(&read_only, response_tx),
        Err(StorageServiceError::BackendError(_))
    ));

    let (reply_channel, mut reply) = oneshot::channel();
    handle_request(StorageMsg::GetWriteHealth { reply_channel }, &writable).unwrap();
    let blocked = reply.try_recv().unwrap();
    let [failure] = blocked.failing_writes.as_slice() else {
        panic!("expected one block write failure, got {blocked:?}");
    };
    assert_eq!(failure.write, WriteKind::Block);
    assert!((before_failure..=OffsetDateTime::now_utc()).contains(&failure.first_failed_at));
    assert_eq!(failure.last_failed_at, failure.first_failed_at);

    let before_retry = OffsetDateTime::now_utc();
    let (response_tx, mut response_rx) = oneshot::channel();
    assert!(store_block(&read_only, response_tx).is_err());
    let backend_error = response_rx.try_recv().unwrap().unwrap_err();

    let still_blocked = writable.write_health();
    let [latest_failure] = still_blocked.failing_writes.as_slice() else {
        panic!("expected one block write failure, got {still_blocked:?}");
    };
    assert_ne!(latest_failure.error, "");
    assert_eq!(
        backend_error.strip_prefix("RocksDB error: "),
        Some(latest_failure.error.as_str())
    );
    assert_eq!(latest_failure.first_failed_at, failure.first_failed_at);
    assert!((before_retry..=OffsetDateTime::now_utc()).contains(&latest_failure.last_failed_at));

    let (reply_channel, reply) = oneshot::channel();
    drop(reply);
    handle_request(StorageMsg::GetWriteHealth { reply_channel }, &writable).unwrap();

    writable.store("unrelated".into(), "value".into()).unwrap();
    assert_eq!(writable.write_health(), still_blocked);

    let (response_tx, mut response_rx) = oneshot::channel();
    store_block(&writable, response_tx).unwrap();
    assert_eq!(response_rx.try_recv(), Ok(Ok(())));
    assert_eq!(writable.write_health(), StorageHealth::default());
}

#[test]
fn write_health_retains_failures_after_noop_writes() {
    let directory = TempDir::new().unwrap();
    let settings = RocksBackendSettings {
        db_path: directory.path().into(),
        read_only: false,
        column_family: None,
    };
    let writable = RocksBackend::new(settings.clone()).unwrap();
    writable.store("present".into(), "value".into()).unwrap();
    let read_only = read_only_with_shared_write_health(&writable, settings);

    let tx_hash = TxHash::default();
    let block_id = [1; 32].into();
    let transactions = || [(tx_hash, Bytes::from_static(b"transaction"))].into();
    assert!(read_only.store_transactions(transactions()).is_err());
    assert!(read_only.remove_transactions(&[tx_hash]).is_err());
    assert!(read_only.remove(b"present").is_err());
    assert!(read_only.store("present".into(), "updated".into()).is_err());
    assert!(read_only.remove_block(block_id).is_err());

    let blocked = writable.write_health();
    assert_eq!(blocked.failing_writes.len(), 5);
    for write in [
        WriteKind::BlockRemoval,
        WriteKind::TransactionStore,
        WriteKind::TransactionRemoval,
        WriteKind::KeyValueStore,
        WriteKind::KeyRemoval,
    ] {
        assert!(
            blocked
                .failing_writes
                .iter()
                .any(|failure| failure.write == write)
        );
    }

    writable.store_transactions(HashMap::new()).unwrap();
    writable.remove_transactions(&[]).unwrap();
    writable.bulk_store(iter::empty()).unwrap();
    assert_eq!(writable.remove(b"missing").unwrap(), None);
    assert_eq!(writable.write_health(), blocked);

    writable.store_transactions(transactions()).unwrap();
    writable.remove_transactions(&[tx_hash]).unwrap();
    writable.store("present".into(), "updated".into()).unwrap();
    assert!(writable.remove(b"present").unwrap().is_some());
    writable.remove_block(block_id).unwrap();
    assert_eq!(writable.write_health(), StorageHealth::default());
}

fn read_only_with_shared_write_health(
    writable: &RocksBackend,
    settings: RocksBackendSettings,
) -> RocksBackend {
    let mut read_only = RocksBackend::new(RocksBackendSettings {
        read_only: true,
        ..settings
    })
    .unwrap();
    // Two real handles exercise failure and recovery while retaining one
    // status.
    read_only.write_health = Arc::clone(&writable.write_health);
    read_only
}

#[test]
fn immutable_block_ids() {
    let temp_dir = TempDir::new().unwrap();
    let backend = RocksBackend::new(RocksBackendSettings {
        db_path: temp_dir.path().to_path_buf(),
        read_only: false,
        column_family: None,
    })
    .unwrap();

    // Store
    backend
        .store_immutable_block_ids_and_recovery(
            [(0.into(), [0u8; 32].into()), (1.into(), [1u8; 32].into())].into(),
            Vec::new(),
        )
        .unwrap();

    // Get
    assert_eq!(
        backend.get_immutable_block_id(0.into()).unwrap(),
        Some([0u8; 32].into())
    );
    assert_eq!(
        backend.get_immutable_block_id(1.into()).unwrap(),
        Some([1u8; 32].into())
    );

    // Scan
    assert_eq!(
        backend
            .scan_immutable_block_ids(
                RangeInclusive::new(0.into(), 1.into()),
                NonZeroUsize::new(2).unwrap()
            )
            .unwrap(),
        vec![[0u8; 32].into(), [1u8; 32].into()]
    );
    assert_eq!(
        backend
            .scan_immutable_block_ids(
                RangeInclusive::new(0.into(), 1.into()),
                NonZeroUsize::new(1).unwrap()
            )
            .unwrap(),
        vec![[0u8; 32].into()]
    );
    assert_eq!(
        backend
            .scan_immutable_block_ids(
                RangeInclusive::new(0.into(), 0.into()),
                NonZeroUsize::new(2).unwrap()
            )
            .unwrap(),
        vec![[0u8; 32].into()]
    );
    assert_eq!(
        backend
            .scan_immutable_block_ids(
                RangeInclusive::new(1.into(), 2.into()),
                NonZeroUsize::new(2).unwrap()
            )
            .unwrap(),
        vec![[1u8; 32].into()]
    );

    // Reverse scan
    assert_eq!(
        backend
            .scan_immutable_block_ids_reverse(
                RangeInclusive::new(0.into(), 1.into()),
                NonZeroUsize::new(2).unwrap()
            )
            .unwrap(),
        vec![[1u8; 32].into(), [0u8; 32].into()]
    );
    assert_eq!(
        backend
            .scan_immutable_block_ids_reverse(
                RangeInclusive::new(0.into(), 1.into()),
                NonZeroUsize::new(1).unwrap()
            )
            .unwrap(),
        vec![[1u8; 32].into()]
    );
}

#[tokio::test]
async fn test_transaction_basic_flow() {
    let temp_dir = TempDir::new().unwrap();
    let backend = RocksBackend::new(RocksBackendSettings {
        db_path: temp_dir.path().to_path_buf(),
        read_only: false,
        column_family: None,
    })
    .unwrap();

    let tx_hash = TxHash::default();
    let tx_bytes = Bytes::from(vec![0x01, 0x02, 0x03]);

    let mut transactions = HashMap::new();
    transactions.insert(tx_hash, tx_bytes.clone());
    backend.store_transactions(transactions).unwrap();

    let retrieved_stream = backend.get_transactions(iter::once(tx_hash).collect());
    let retrieved: Vec<_> = retrieved_stream.collect().await;
    assert_eq!(retrieved, vec![Ok(tx_bytes)]);

    backend.remove_transactions(&[tx_hash]).unwrap();

    let mut empty_stream = backend.get_transactions(iter::once(tx_hash).collect());
    assert_eq!(empty_stream.next().await, None);
}

#[tokio::test]
async fn transaction_reads_keep_backend_errors_in_order_and_skip_missing_keys() {
    let directory = TempDir::new().unwrap();
    let mut options = Options::default();
    options.create_if_missing(true);
    options.set_merge_operator_associative(
        "failing merge",
        |_: &[u8], _: Option<&[u8]>, _: &MergeOperands| None,
    );
    let backend = RocksBackend {
        rocks: Arc::new(DB::open(&options, directory.path()).unwrap()),
        write_health: Arc::default(),
    };

    let first = TxHash::from([1; 32]);
    let missing = TxHash::from([2; 32]);
    let unreadable = TxHash::from([3; 32]);
    let last = TxHash::from([4; 32]);
    backend
        .store_transactions(
            [
                (first, Bytes::from_static(b"first")),
                (unreadable, Bytes::from_static(b"original")),
                (last, Bytes::from_static(b"last")),
            ]
            .into(),
        )
        .unwrap();

    let key: Bytes = unreadable.into();
    backend.rocks.merge(&key, b"operand").unwrap();

    let (reply_channel, response) = oneshot::channel();
    assert!(matches!(
        handle_request(StorageMsg::Load { key, reply_channel }, &backend),
        Err(StorageServiceError::BackendError(_))
    ));
    assert!(
        response
            .await
            .unwrap()
            .unwrap_err()
            .contains("Merge operator failed")
    );

    let results = backend
        .get_transactions(vec![first, missing, unreadable, last])
        .collect::<Vec<_>>()
        .await;

    let [Ok(first), Err(error), Ok(last)] = results.as_slice() else {
        panic!("expected the stored transactions and the read error, got {results:?}");
    };
    assert_eq!(first, &Bytes::from_static(b"first"));
    assert!(error.contains("Merge operator failed"), "{error}");
    assert_eq!(last, &Bytes::from_static(b"last"));
}
