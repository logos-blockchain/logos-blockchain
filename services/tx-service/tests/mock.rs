use std::{
    collections::{BTreeMap, HashMap, HashSet},
    num::{NonZero, NonZeroU64},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use futures::{Stream, StreamExt as _, future, stream};
use indexmap::IndexMap;
use lb_binary_codec::bincode::{DeserializeOp as _, SerializeOp as _};
use lb_core::{
    block::TxInBlock,
    era::{AcceptedForkDigests, ForkDigest},
    header::HeaderId,
    mantle::{
        Op,
        ops::{
            channel::{
                deposit::{DepositOp, Metadata},
                inscribe::{Inscription, InscriptionOp},
            },
            pow::ClaimPowRewardOp,
        },
        traits::{Hashable as _, StorageSize as _},
        transactions::{
            hash::{PrefixedKey as _, TxHash, TxHashPrefix},
            tx_list::ops::Ops,
        },
    },
};
use lb_cryptarchia_engine::Slot;
use lb_network_service::{
    NetworkService,
    backends::mock::{Mock, MockBackendMessage, MockConfig, MockMessage},
    config::NetworkConfig,
    message::NetworkMsg,
};
use lb_services_utils::overwatch::{
    RecoveryData, recovery::operators::RecoveryBackend as RecoveryBackendTrait,
};
use lb_storage_service::{
    StorageMsg, StorageService,
    backend::StorageBackend as _,
    recovery::{StorageRecoveryBackend, load_recovery_data},
    rocksdb,
};
use lb_time::{
    Era,
    era::{EraEntriesAfterGenesis, EraSchedule, EraTiming},
};
use lb_time_service::{
    TimeService, TimeServiceEraSettings, TimeServiceSettings, backends::SystemTimeBackend,
};
use lb_tracing_service::{Tracing, TracingSettings};
use lb_utils::noop_service::NoService;
use logos_blockchain_tx_service::{
    MempoolMsg, TxMempoolSettings,
    backend::{
        AdmissionLimits, AdmissionTime, MemPool as _, Mempool, MempoolError, MempoolSettings,
        PoolRecoveryState, PowClaimEvictionSettings, QueuedWrite, RecoverableMempool as _, Status,
        TtlSettings,
    },
    network::adapters::mock::{
        MOCK_PUB_SUB_TOPIC, MOCK_TX_CONTENT_TOPIC, MockAdapter, mock_message,
    },
    storage::{
        BlockSlotLookup, MempoolStorageAdapter, WriteReply, adapters::rocksdb::RocksStorageAdapter,
    },
    tx::{service::GenericTxMempoolService, state::TxMempoolState},
};
use overwatch::{
    overwatch::{OverwatchRunner, Shutdown},
    services::{ServiceData, relay::OutboundRelay},
};
use overwatch_derive::*;
use tempfile::TempDir;
use time::OffsetDateTime;
use tokio::{
    sync::oneshot::{self, error::TryRecvError},
    time::timeout,
};

type MockRecoveryBackend = StorageRecoveryBackend<
    TxMempoolState<PoolRecoveryState<TxHash>, MempoolSettings, ()>,
    TxMempoolSettings<MempoolSettings, ()>,
    RuntimeServiceId,
>;

type MockMempoolService = GenericTxMempoolService<
    Mempool<HeaderId, Ops, RocksStorageAdapter<Ops, TxHash>, RuntimeServiceId>,
    MockAdapter<RuntimeServiceId>,
    MockRecoveryBackend,
    RocksStorageAdapter<Ops, TxHash>,
    SystemTimeBackend,
    RuntimeServiceId,
>;

/// A pool over the in-memory storage adapter, for tests that drive the pool
/// directly.
type InMemoryPool = Mempool<HeaderId, Ops, InMemoryStorageAdapter, RuntimeServiceId>;

#[derive_services(panic_policy = Shutdown)]
struct MockPoolNode {
    logging: Tracing<RuntimeServiceId>,
    network: NetworkService<Mock, SystemTimeBackend, RuntimeServiceId>,
    storage: StorageService<RuntimeServiceId>,
    mockpool: MockMempoolService,
    time: TimeService<SystemTimeBackend, RuntimeServiceId>,
    no_service: NoService,
}

/// The fork digest the transactions of these tests carry.
const FORK_DIGEST: ForkDigest = ForkDigest::new([0x11; 32]);

/// A transaction whose only op inscribes `payload`, so distinct payloads
/// give distinct transactions.
fn tx(payload: &str) -> Ops {
    inscribing(payload.as_bytes())
}

fn inscribing(bytes: &[u8]) -> Ops {
    Ops::new(
        FORK_DIGEST,
        [Op::ChannelInscribe(InscriptionOp {
            inscription: Inscription::new_unchecked(bytes.to_vec()),
            ..InscriptionOp::sample()
        })],
    )
}

/// A transaction claiming the `PoW` reward for a puzzle solved against
/// `anchor`.
fn claim_tx(anchor: HeaderId) -> Ops {
    Ops::new(
        FORK_DIGEST,
        [Op::ClaimPowReward(ClaimPowRewardOp {
            block_hash: anchor.into(),
            ..ClaimPowRewardOp::sample()
        })],
    )
}

fn sample_removed_tx() -> Ops {
    tx("removed-but-fetchable")
}

fn mock_pool_node_settings(
    predefined_messages: Vec<MockMessage>,
) -> (MockPoolNodeServiceSettings, TempDir) {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let db_path = temp_dir.path().join("test_db");

    (
        MockPoolNodeServiceSettings {
            network: NetworkConfig {
                backend: MockConfig {
                    predefined_messages,
                    duration: Duration::from_millis(100),
                    seed: 0,
                    version: 1,
                    weights: None,
                },
            },
            storage: rocksdb::RocksBackendSettings {
                db_path,
                read_only: false,
                column_family: None,
            },
            mockpool: TxMempoolSettings {
                pool: default_settings(),
                network_adapter: (),
                seen_items_subscription_channel_size: 64.try_into().unwrap(),
                recovery_data: RecoveryData::default(),
            },
            logging: TracingSettings::default(),
            // The network service and the mempool follow the eras of the clock.
            time: TimeServiceSettings {
                backend: (),
                era_schedule: era_schedule()
                    // A single era: no transition period ever opens.
                    .map(|era| TimeServiceEraSettings {
                        timing: *era.parameters,
                        transition_slots: 0,
                    }),
            },
            no_service: (),
        },
        temp_dir,
    )
}

fn run_with_mock_pool_node(
    predefined_messages: Vec<MockMessage>,
    run: impl FnOnce(MockPoolNodeServiceSettings, TempDir),
) {
    let (settings, temp_dir) = mock_pool_node_settings(predefined_messages);
    run(settings, temp_dir);
}

async fn submit_tx(
    mempool_outbound: &OutboundRelay<<MockMempoolService as ServiceData>::Message>,
    tx: Ops,
) -> oneshot::Receiver<Result<(), MempoolError>> {
    let (reply_channel, reply) = oneshot::channel();
    mempool_outbound
        .send(MempoolMsg::Add {
            key: tx.hash(),
            payload: tx,
            reply_channel,
        })
        .await
        .unwrap();

    reply
}

async fn add_tx(
    mempool_outbound: &OutboundRelay<<MockMempoolService as ServiceData>::Message>,
    tx: Ops,
) -> Result<(), MempoolError> {
    submit_tx(mempool_outbound, tx)
        .await
        .await
        .expect("mempool should reply to local add")
}

async fn statuses(
    mempool: &OutboundRelay<<MockMempoolService as ServiceData>::Message>,
    items: Vec<TxHash>,
) -> Vec<Status> {
    let (reply_channel, reply) = oneshot::channel();
    mempool
        .send(MempoolMsg::Status {
            items,
            reply_channel,
        })
        .await
        .unwrap();

    reply.await.expect("mempool should reply with statuses")
}

async fn pending_txs(
    mempool_outbound: &OutboundRelay<<MockMempoolService as ServiceData>::Message>,
) -> Vec<Ops> {
    let (reply_channel, reply) = oneshot::channel();
    mempool_outbound
        .send(MempoolMsg::View {
            ancestor_hint: [0; 32].into(),
            reply_channel,
        })
        .await
        .unwrap();

    reply
        .await
        .expect("mempool should reply to view")
        .collect::<Vec<_>>()
        .await
}

async fn txs_by_prefix(
    mempool_outbound: &OutboundRelay<<MockMempoolService as ServiceData>::Message>,
    prefix: TxHashPrefix,
) -> Vec<Ops> {
    txs_by_prefixes(mempool_outbound, vec![prefix]).await
}

async fn txs_by_prefixes(
    mempool_outbound: &OutboundRelay<<MockMempoolService as ServiceData>::Message>,
    prefixes: Vec<TxHashPrefix>,
) -> Vec<Ops> {
    let (reply_channel, reply) = oneshot::channel();
    mempool_outbound
        .send(MempoolMsg::GetTransactionsByPrefixes {
            prefixes,
            reply_channel,
        })
        .await
        .unwrap();

    reply
        .await
        .expect("mempool should reply to prefix lookup")
        .expect("prefix lookup should succeed")
        .collect::<Vec<_>>()
        .await
}

#[derive(Clone, Default)]
struct InMemoryStorageAdapter {
    items: Arc<Mutex<BTreeMap<TxHash, Ops>>>,
    /// How many writes went to storage.
    writes: Arc<AtomicUsize>,
    unreadable_items: Arc<Mutex<HashSet<TxHash>>>,
    undecodable_items: Arc<Mutex<HashSet<TxHash>>>,
    fail_next_remove: Arc<AtomicBool>,
    fail_next_store: Arc<AtomicBool>,
    /// Slots of the blocks "stored" alongside the transactions.
    block_slots: Arc<Mutex<HashMap<HeaderId, Slot>>>,
    /// Blocks whose lookup fails instead of answering.
    failing_blocks: Arc<Mutex<HashSet<HeaderId>>>,
}

impl InMemoryStorageAdapter {
    fn with_block(self, block_id: HeaderId, slot: u64) -> Self {
        self.block_slots
            .lock()
            .expect("in-memory storage adapter lock should not be poisoned")
            .insert(block_id, Slot::from(slot));
        self
    }

    fn with_failing_block(self, block_id: HeaderId) -> Self {
        self.failing_blocks
            .lock()
            .expect("in-memory storage adapter lock should not be poisoned")
            .insert(block_id);
        self
    }
}

#[derive(Clone, Default)]
struct FailingStorageAdapter;

#[async_trait]
impl MempoolStorageAdapter<RuntimeServiceId> for InMemoryStorageAdapter {
    type Item = Ops;
    type Key = TxHash;
    type BlockId = HeaderId;
    type Error = MempoolError;

    fn new(
        _: Era,
        _storage_relay: OutboundRelay<<StorageService<RuntimeServiceId> as ServiceData>::Message>,
    ) -> Self {
        Self::default()
    }

    async fn rotate_era(&mut self, _: Era) {}

    async fn complete_era_transition(&mut self, _ended_era: Era) {}

    async fn store_items<Items>(
        &mut self,
        items: Items,
    ) -> Result<WriteReply<Self::Error>, Self::Error>
    where
        Items: IntoIterator<Item = (Self::Key, Self::Item)> + Send,
        Items::IntoIter: Send,
    {
        self.writes.fetch_add(1, Ordering::SeqCst);
        if self.fail_next_store.swap(false, Ordering::Relaxed) {
            return Ok(Box::pin(future::ready(Err(MempoolError::StorageError(
                "store failed".into(),
            )))));
        }

        let mut storage = self
            .items
            .lock()
            .expect("in-memory storage adapter lock should not be poisoned");
        let mut undecodable = self.undecodable_items.lock().unwrap();
        for (key, item) in items {
            storage.insert(key, item);
            undecodable.remove(&key);
        }
        drop(undecodable);
        drop(storage);

        Ok(Box::pin(future::ready(Ok(()))))
    }

    async fn get_items(
        &self,
        keys: &[Self::Key],
    ) -> Result<Pin<Box<dyn Stream<Item = Self::Item> + Send>>, Self::Error> {
        let items = {
            let storage = self
                .items
                .lock()
                .expect("in-memory storage adapter lock should not be poisoned");
            let unreadable = self
                .unreadable_items
                .lock()
                .expect("in-memory storage adapter lock should not be poisoned");

            let undecodable = self.undecodable_items.lock().unwrap();
            keys.iter()
                .filter(|key| !unreadable.contains(*key) && !undecodable.contains(*key))
                .filter_map(|key| storage.get(key).cloned())
                .collect::<Vec<_>>()
        };

        Ok(Box::pin(stream::iter(items)))
    }

    async fn contains_item(&self, key: &Self::Key) -> Result<bool, Self::Error> {
        if self.unreadable_items.lock().unwrap().contains(key) {
            return Err(MempoolError::StorageError("test item read failure".into()));
        }

        Ok(self.items.lock().unwrap().contains_key(key))
    }

    async fn remove_items(
        &mut self,
        keys: &[Self::Key],
    ) -> Result<WriteReply<Self::Error>, Self::Error> {
        if self.fail_next_remove.swap(false, Ordering::Relaxed) {
            return Ok(Box::pin(future::ready(Err(MempoolError::StorageError(
                "delete failed".into(),
            )))));
        }

        for key in keys {
            self.items
                .lock()
                .expect("in-memory storage adapter lock should not be poisoned")
                .remove(key);
        }
        Ok(Box::pin(future::ready(Ok(()))))
    }

    async fn get_block_slots(
        &self,
        block_ids: &[Self::BlockId],
    ) -> BlockSlotLookup<Self::BlockId, Self::Error> {
        let known = self
            .block_slots
            .lock()
            .expect("in-memory storage adapter lock should not be poisoned")
            .clone();
        let failing = self
            .failing_blocks
            .lock()
            .expect("in-memory storage adapter lock should not be poisoned")
            .clone();
        let mut lookup = BlockSlotLookup::default();
        for block_id in block_ids {
            if failing.contains(block_id) {
                lookup.failed.push((
                    *block_id,
                    MempoolError::StorageError("test block lookup failure".to_owned()),
                ));
            } else if let Some(slot) = known.get(block_id) {
                lookup.slots.insert(*block_id, *slot);
            }
        }
        lookup
    }
}

#[async_trait]
impl MempoolStorageAdapter<RuntimeServiceId> for FailingStorageAdapter {
    type Item = Ops;
    type Key = TxHash;
    type BlockId = HeaderId;
    type Error = MempoolError;

    fn new(
        _: Era,
        _storage_relay: OutboundRelay<<StorageService<RuntimeServiceId> as ServiceData>::Message>,
    ) -> Self {
        Self
    }

    async fn rotate_era(&mut self, _: Era) {}

    async fn complete_era_transition(&mut self, _ended_era: Era) {}

    async fn store_items<Items>(
        &mut self,
        _items: Items,
    ) -> Result<WriteReply<Self::Error>, Self::Error>
    where
        Items: IntoIterator<Item = (Self::Key, Self::Item)> + Send,
        Items::IntoIter: Send,
    {
        Err(MempoolError::StorageError(
            "test storage failure".to_owned(),
        ))
    }

    async fn get_items(
        &self,
        _keys: &[Self::Key],
    ) -> Result<Pin<Box<dyn Stream<Item = Self::Item> + Send>>, Self::Error> {
        Ok(Box::pin(stream::empty()))
    }

    async fn contains_item(&self, _key: &Self::Key) -> Result<bool, Self::Error> {
        Err(MempoolError::StorageError("test storage failure".into()))
    }

    async fn remove_items(
        &mut self,
        _keys: &[Self::Key],
    ) -> Result<WriteReply<Self::Error>, Self::Error> {
        Ok(Box::pin(future::ready(Ok(()))))
    }

    async fn get_block_slots(
        &self,
        block_ids: &[Self::BlockId],
    ) -> BlockSlotLookup<Self::BlockId, Self::Error> {
        BlockSlotLookup {
            slots: HashMap::new(),
            failed: block_ids
                .iter()
                .map(|block_id| {
                    (
                        *block_id,
                        MempoolError::StorageError("test storage failure".to_owned()),
                    )
                })
                .collect(),
        }
    }
}

#[test]
fn test_mock_pool_recovery_state() {
    let recovery_state = PoolRecoveryState::<TxHash> {
        pending_items: IndexMap::new(),
        removed_items: BTreeMap::new(),
        included_in_canonical: HashMap::new(),
        last_item_timestamp: 1_234_567_890,
    };

    let serialized = recovery_state.to_bytes().expect("Should serialize");

    let deserialized: PoolRecoveryState<TxHash> =
        PoolRecoveryState::from_bytes(&serialized).expect("Should deserialize");

    assert_eq!(deserialized.pending_items, recovery_state.pending_items);
    assert_eq!(deserialized.removed_items, recovery_state.removed_items);
    assert_eq!(
        deserialized.last_item_timestamp,
        recovery_state.last_item_timestamp
    );
}

const TEST_TX_TTL: Duration = Duration::from_hours(1);

const TEST_RETIREMENT_GRACE: Duration = Duration::from_mins(10);

/// A TTL longer than any test runs, for the tests no tx may expire in.
const NO_EXPIRY: Duration = Duration::from_millis(u64::MAX / 4);

/// An expiry after an hour, no claim eviction, and every era accepting the
/// fork digest of the tests' transactions.
fn default_settings() -> MempoolSettings {
    ttl_settings(TEST_TX_TTL)
}

fn ttl_settings(tx_ttl: Duration) -> MempoolSettings {
    MempoolSettings {
        ttl: ttl_schedule(tx_ttl),
        pow_claim: None,
        accepted_fork_digests: accepted_fork_digests(),
        era_timing: None,
        admission: admission(),
    }
}

/// Every era of the tests retires a tx at `tx_ttl` and releases it
/// `TEST_RETIREMENT_GRACE` later.
fn ttl_schedule(tx_ttl: Duration) -> EraSchedule<TtlSettings> {
    era_schedule().map(|_| TtlSettings {
        tx_ttl,
        retirement_grace: TEST_RETIREMENT_GRACE,
    })
}

/// Every era of the tests accepts the fork digest their transactions carry.
fn accepted_fork_digests() -> EraSchedule<AcceptedForkDigests> {
    era_schedule().map(|_| AcceptedForkDigests::new(vec![FORK_DIGEST]))
}

/// The timing of the tests' eras: 1-second slots and 100-slot epochs.
const ERA_TIMING: EraTiming = EraTiming {
    slot_duration: Duration::from_secs(1),
    epoch_length: NonZero::new(100).unwrap(),
};

/// The single era the tests run in, of 100-slot epochs.
fn era_schedule() -> EraSchedule<EraTiming> {
    EraSchedule::new(
        OffsetDateTime::UNIX_EPOCH,
        ERA_TIMING,
        EraEntriesAfterGenesis::empty(),
    )
    .unwrap()
}

/// What the tests' era admits: 2 MiB transactions, whose Operations carry
/// seven eighths of that in data.
const ADMISSION_LIMITS: AdmissionLimits = AdmissionLimits {
    max_transaction_size: 2 * 1024 * 1024,
    max_op_data_size: 2 * 1024 * 1024 * 7 / 8,
};

fn admission() -> EraSchedule<AdmissionLimits> {
    era_schedule().map(|_| ADMISSION_LIMITS)
}

const TEST_SLOT_WINDOW: u64 = 10;

/// Settings with `PoW` claim eviction and a TTL no test reaches, so the TTL
/// cannot interfere. With a window of 10 and the grace of twice that, a claim
/// anchored at slot 100 is accepted through slot 110 and evicted from 131.
fn pow_claim_settings() -> MempoolSettings {
    MempoolSettings {
        ttl: ttl_schedule(NO_EXPIRY),
        pow_claim: Some(era_schedule().map(|_| PowClaimEvictionSettings {
            slot_window: NonZeroU64::new(TEST_SLOT_WINDOW).expect("non-zero"),
        })),
        accepted_fork_digests: accepted_fork_digests(),
        era_timing: None,
        admission: admission(),
    }
}

#[tokio::test]
async fn expired_tx_is_evicted_on_next_sweep() {
    let storage = InMemoryStorageAdapter::default();
    let mut pool = InMemoryPool::new(ttl_settings(TEST_TX_TTL), Era::genesis(), storage.clone());

    let old_tx = sample_removed_tx();
    let old_tx_id = old_tx.hash();
    let old_tx_prefix = old_tx_id.key_prefix();

    let fresh_tx = tx("fresh");
    let fresh_tx_id = fresh_tx.hash();

    pool.add_item(old_tx_id, old_tx.clone())
        .await
        .expect("old tx should be added");
    pool.add_item(fresh_tx_id, fresh_tx.clone())
        .await
        .expect("fresh tx should be added");

    let mut saved_state = pool.save();
    saved_state.pending_items.insert(old_tx_id, minutes_ago(65));
    let mut pool = InMemoryPool::recover(
        ttl_settings(TEST_TX_TTL),
        Era::genesis(),
        saved_state,
        storage,
    )
    .await;

    assert_eq!(pool.pending_item_count(), 2);
    assert_eq!(pool.status(&[old_tx_id]), vec![Status::Pending]);
    assert_eq!(
        pool.keys_by_prefix(&old_tx_prefix)
            .copied()
            .collect::<Vec<_>>(),
        vec![old_tx_id]
    );

    pool.remove(&[]).await;

    assert_eq!(pool.pending_item_count(), 1);
    assert_eq!(pool.status(&[old_tx_id]), vec![Status::Retained]);
    assert_eq!(pool.status(&[fresh_tx_id]), vec![Status::Pending]);
    // An evicted tx still resolves during its grace period.
    assert_eq!(
        pool.keys_by_prefix(&old_tx_prefix)
            .copied()
            .collect::<Vec<_>>(),
        vec![old_tx_id]
    );

    let pending_after_eviction = pool
        .view([0; 32].into())
        .await
        .expect("pending view should load")
        .collect::<Vec<_>>()
        .await;
    assert_eq!(pending_after_eviction, vec![fresh_tx]);

    let fetched_after_eviction = pool
        .get_items_by_keys([old_tx_id])
        .await
        .expect("evicted tx should still be fetchable during grace period")
        .collect::<Vec<_>>()
        .await;
    assert_eq!(fetched_after_eviction, vec![old_tx]);
}

#[tokio::test]
async fn a_tx_whose_fork_digest_the_era_in_force_does_not_accept_is_refused() {
    let mut pool = InMemoryPool::new(
        default_settings(),
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );
    let other_fork = ForkDigest::new([0x22; 32]);
    let tx = Ops::new(other_fork, [Op::ChannelInscribe(InscriptionOp::sample())]);
    let tx_id = tx.hash();

    let error = pool
        .add_item(tx_id, tx)
        .await
        .expect_err("the era in force does not accept the fork digest");

    assert!(matches!(
        error,
        MempoolError::UnacceptedForkDigest(fork_digest) if fork_digest == other_fork
    ));
    assert_eq!(pool.status(&[tx_id]), vec![Status::Unknown]);
}

#[tokio::test]
async fn the_pool_admits_the_fork_digests_of_the_era_it_rotates_to() {
    let next_fork = ForkDigest::new([0x22; 32]);
    let two_eras = EraSchedule::new(
        OffsetDateTime::UNIX_EPOCH,
        ERA_TIMING,
        EraEntriesAfterGenesis::try_from_iter([(NonZero::new(1).unwrap(), ERA_TIMING)]).unwrap(),
    )
    .unwrap();
    let mut pool = InMemoryPool::new(
        MempoolSettings {
            ttl: two_eras.map(|_| TtlSettings {
                tx_ttl: TEST_TX_TTL,
                retirement_grace: TEST_RETIREMENT_GRACE,
            }),
            accepted_fork_digests: two_eras.map(|era| {
                if era.era == Era::genesis() {
                    AcceptedForkDigests::new(vec![FORK_DIGEST])
                } else {
                    AcceptedForkDigests::new(vec![FORK_DIGEST, next_fork])
                }
            }),
            admission: two_eras.map(|_| ADMISSION_LIMITS),
            ..default_settings()
        },
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );
    let tx = Ops::new(next_fork, [Op::ChannelInscribe(InscriptionOp::sample())]);
    let tx_id = tx.hash();

    assert!(matches!(
        pool.add_item(tx_id, tx.clone()).await,
        Err(MempoolError::UnacceptedForkDigest(_))
    ));

    pool.rotate_era(Era::new(1)).await;

    pool.add_item(tx_id, tx)
        .await
        .expect("the next era accepts its own fork digest");
    assert_eq!(pool.status(&[tx_id]), vec![Status::Pending]);
}

#[tokio::test]
async fn deposit_metadata_beyond_the_era_limit_is_refused() {
    let mut pool = InMemoryPool::new(
        default_settings(),
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );
    let tx = Ops::new(
        FORK_DIGEST,
        [Op::ChannelDeposit(DepositOp {
            metadata: Metadata::new_unchecked(vec![b'x'; ADMISSION_LIMITS.max_op_data_size + 1]),
            ..DepositOp::sample()
        })],
    );

    let error = pool
        .add_item(tx.hash(), tx)
        .await
        .expect_err("the metadata is larger than the era allows");

    assert!(matches!(
        error,
        MempoolError::MetadataTooLarge { size, max }
            if max == ADMISSION_LIMITS.max_op_data_size && size == max + 1
    ));
}

#[tokio::test]
async fn an_inscription_beyond_the_era_limit_is_refused() {
    let mut pool = InMemoryPool::new(
        default_settings(),
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );
    let tx = inscribing(&vec![b'x'; ADMISSION_LIMITS.max_op_data_size + 1]);

    let error = pool
        .add_item(tx.hash(), tx)
        .await
        .expect_err("the inscription is larger than the era allows");

    assert!(matches!(
        error,
        MempoolError::InscriptionTooLarge { size, max }
            if max == ADMISSION_LIMITS.max_op_data_size && size == max + 1
    ));
}

#[tokio::test]
async fn inscription_and_step_data_count_together_for_admission() {
    const MAX_DATA_SIZE: usize = 64;
    let settings = MempoolSettings {
        admission: era_schedule().map(|_| AdmissionLimits {
            max_op_data_size: MAX_DATA_SIZE,
            ..ADMISSION_LIMITS
        }),
        ..default_settings()
    };
    let mut pool = InMemoryPool::new(settings, Era::genesis(), InMemoryStorageAdapter::default());

    let sample = InscriptionOp::sample_with_step();
    let step_data_size: usize = sample.steps().map(|step| step.inscription.len()).sum();
    let inscribing = |total_size| {
        Ops::new(
            FORK_DIGEST,
            [Op::ChannelInscribe(InscriptionOp {
                inscription: Inscription::new_unchecked(vec![b'x'; total_size - step_data_size]),
                ..sample.clone()
            })],
        )
    };

    let at_limit = inscribing(MAX_DATA_SIZE);
    pool.add_item(at_limit.hash(), at_limit)
        .await
        .expect("combined data at the era limit should be admitted");

    let over_limit = inscribing(MAX_DATA_SIZE + 1);
    let error = pool
        .add_item(over_limit.hash(), over_limit)
        .await
        .expect_err("step data puts the inscription over the era limit");
    assert!(matches!(
        error,
        MempoolError::InscriptionTooLarge { size, max }
            if max == MAX_DATA_SIZE && size == MAX_DATA_SIZE + 1
    ));
}

/// The pool holds a transaction to the era it is in, even one it admitted under
/// an earlier era.
#[tokio::test]
async fn the_pool_admits_under_the_era_it_is_in() {
    let tx = tx("admitted under the genesis era only");
    let size = tx.storage_size();
    let eras = EraSchedule::new(
        OffsetDateTime::UNIX_EPOCH,
        ERA_TIMING,
        EraEntriesAfterGenesis::try_from_iter([(NonZero::new(1).unwrap(), ERA_TIMING)]).unwrap(),
    )
    .unwrap();
    let settings = MempoolSettings {
        ttl: eras.map(|_| TtlSettings {
            tx_ttl: TEST_TX_TTL,
            retirement_grace: TEST_RETIREMENT_GRACE,
        }),
        pow_claim: None,
        accepted_fork_digests: eras.map(|_| AcceptedForkDigests::new(vec![FORK_DIGEST])),
        era_timing: None,
        admission: eras.map(|era| AdmissionLimits {
            max_transaction_size: if era.era == Era::genesis() {
                size
            } else {
                size - 1
            },
            ..ADMISSION_LIMITS
        }),
    };
    let mut pool = InMemoryPool::new(settings, Era::genesis(), InMemoryStorageAdapter::default());

    pool.add_item(tx.hash(), tx.clone())
        .await
        .expect("the genesis era admits the transaction");
    pool.rotate_era(Era::new(1)).await;
    let error = pool
        .add_item(tx.hash(), tx)
        .await
        .expect_err("the next era allows a byte less");

    assert!(matches!(
        error,
        MempoolError::ItemTooLarge { size: refused, max } if refused == size && max == size - 1
    ));
}

#[tokio::test]
async fn storage_failure_does_not_mark_tx_pending() {
    let mut pool = Mempool::<HeaderId, Ops, FailingStorageAdapter, RuntimeServiceId>::new(
        default_settings(),
        Era::genesis(),
        FailingStorageAdapter,
    );

    let tx = sample_removed_tx();
    let tx_id = tx.hash();

    let error = pool
        .add_item(tx_id, tx)
        .await
        .expect_err("storage failure should reject mempool add");

    assert!(matches!(error, MempoolError::StorageError(_)));
    assert_eq!(pool.pending_item_count(), 0);
    assert_eq!(pool.status(&[tx_id]), vec![Status::Unknown]);
    assert!(pool.save().pending_items.is_empty());
}

#[tokio::test]
async fn removed_items_are_not_pending_but_still_fetchable() {
    let storage = InMemoryStorageAdapter::default();
    let mut pool = InMemoryPool::new(default_settings(), Era::genesis(), storage.clone());

    let tx = sample_removed_tx();
    let tx_id = tx.hash();

    pool.add_item(tx_id, tx.clone())
        .await
        .expect("tx should be added");

    assert_eq!(pool.pending_item_count(), 1);
    assert_eq!(pool.status(&[tx_id]), vec![Status::Pending]);

    let pending_before_remove = pool
        .view([0; 32].into())
        .await
        .expect("pending view should load")
        .collect::<Vec<_>>()
        .await;

    assert_eq!(pending_before_remove, vec![tx.clone()]);

    pool.remove(&[tx_id]).await;

    assert_eq!(pool.pending_item_count(), 0);
    assert_eq!(pool.status(&[tx_id]), vec![Status::Retained]);

    let pending_after_remove = pool
        .view([0; 32].into())
        .await
        .expect("pending view should still work")
        .collect::<Vec<_>>()
        .await;
    assert_eq!(pending_after_remove, []);

    let fetched_after_remove = pool
        .get_items_by_keys([tx_id])
        .await
        .expect("removed tx should still be fetchable")
        .collect::<Vec<_>>()
        .await;
    assert_eq!(fetched_after_remove, vec![tx.clone()]);
}

#[tokio::test]
async fn removed_items_remain_fetchable_after_recovery() {
    let storage = InMemoryStorageAdapter::default();
    let mut pool = InMemoryPool::new(default_settings(), Era::genesis(), storage.clone());

    let tx = sample_removed_tx();
    let tx_id = tx.hash();

    pool.add_item(tx_id, tx.clone())
        .await
        .expect("tx should be added");
    pool.remove(&[tx_id]).await;

    let saved_state = pool.save();
    assert!(saved_state.pending_items.is_empty());
    assert!(saved_state.removed_items.contains_key(&tx_id));

    let recovered_pool =
        InMemoryPool::recover(default_settings(), Era::genesis(), saved_state, storage).await;

    assert_eq!(recovered_pool.pending_item_count(), 0);
    assert_eq!(recovered_pool.status(&[tx_id]), vec![Status::Retained]);
    assert_eq!(
        recovered_pool
            .keys_by_prefix(&tx_id.key_prefix())
            .copied()
            .collect::<Vec<_>>(),
        vec![tx_id],
        "a removed tx must still resolve after recovery"
    );

    let fetched_after_recovery = recovered_pool
        .get_items_by_keys([tx_id])
        .await
        .expect("removed tx should still be fetchable after recovery")
        .collect::<Vec<_>>()
        .await;
    assert_eq!(fetched_after_recovery, vec![tx]);
}

/// A removed tx keeps resolving until its age reaches the TTL plus the
/// retirement grace, so a competing proposal that references it can still be
/// reconstructed.
#[tokio::test]
async fn removed_tx_resolves_until_its_release_age() {
    let storage = InMemoryStorageAdapter::default();
    let mut pool = InMemoryPool::new(default_settings(), Era::genesis(), storage.clone());

    let tx = sample_removed_tx();
    let tx_id = tx.hash();
    pool.add_item(tx_id, tx.clone())
        .await
        .expect("tx should be added");
    pool.remove(&[tx_id]).await;

    assert_eq!(
        pool.keys_by_prefix(&tx_id.key_prefix())
            .copied()
            .collect::<Vec<_>>(),
        vec![tx_id]
    );

    // Backdate the admission past the release age, and trigger the pruning.
    let mut saved_state = pool.save();
    // Set the admission time to 0 (1970).
    *saved_state
        .removed_items
        .get_mut(&tx_id)
        .expect("tx should be removed") = 0;
    let mut pool =
        InMemoryPool::recover(default_settings(), Era::genesis(), saved_state, storage).await;
    // Trigger pruning removed items by calling `remove`
    pool.remove(&[]).await;

    // Check that the tx item (including prefix) has been pruned
    assert!(pool.keys_by_prefix(&tx_id.key_prefix()).next().is_none());
    assert!(!pool.save().removed_items.contains_key(&tx_id));
    assert_eq!(
        pool.get_items_by_keys([tx_id])
            .await
            .expect("storage lookup should succeed")
            .collect::<Vec<_>>()
            .await,
        vec![]
    );
}

/// A removed tx admitted again within its grace period is indexed once, so
/// its references stay unique.
#[tokio::test]
async fn readmitted_removed_tx_is_indexed_once() {
    let mut pool = InMemoryPool::new(
        default_settings(),
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );

    let tx = sample_removed_tx();
    let tx_id = tx.hash();
    pool.add_item(tx_id, tx.clone())
        .await
        .expect("tx should be added");
    pool.remove(&[tx_id]).await;
    pool.add_item(tx_id, tx)
        .await
        .expect("a removed tx should be admitted again");

    assert_eq!(pool.status(&[tx_id]), vec![Status::Pending]);
    assert_eq!(
        pool.keys_by_prefix(&tx_id.key_prefix())
            .copied()
            .collect::<Vec<_>>(),
        vec![tx_id]
    );
}

/// Removing a hash the pool does not hold, such as a transaction of a
/// downloaded block, records nothing: there is no body to keep or prune.
#[tokio::test]
async fn removing_a_tx_the_pool_never_held_records_nothing() {
    let mut pool = InMemoryPool::new(
        default_settings(),
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );

    let held = tx("held");
    let held_id = held.hash();
    pool.add_item(held_id, held)
        .await
        .expect("tx should be added");
    let unknown_id = tx("unknown").hash();

    pool.remove(&[unknown_id]).await;

    assert_eq!(pool.status(&[held_id]), vec![Status::Pending]);
    assert!(!pool.save().removed_items.contains_key(&unknown_id));
    assert!(
        pool.keys_by_prefix(&unknown_id.key_prefix())
            .next()
            .is_none()
    );
}

fn keys_with_prefix(pool: &InMemoryPool, key: TxHash) -> Vec<TxHash> {
    pool.keys_by_prefix(&key.key_prefix()).copied().collect()
}

async fn stored_items(pool: &InMemoryPool, key: TxHash) -> Vec<Ops> {
    pool.get_items_by_keys([key])
        .await
        .expect("storage lookup should succeed")
        .collect()
        .await
}

/// A tx carried by a canonical block stays resolvable until the block becomes
/// immutable, so a competing proposal that references it still reconstructs.
#[tokio::test]
async fn included_tx_resolves_until_its_block_is_immutable() {
    let mut pool = InMemoryPool::new(
        default_settings(),
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );
    let tx = tx("included");
    let tx_id = tx.hash();
    pool.add_item(tx_id, tx.clone())
        .await
        .expect("tx should be added");

    pool.on_canonical_chain_updated(HashMap::from([(tx_id, Slot::from(10u64))]), vec![])
        .await;

    assert_eq!(pool.status(&[tx_id]), vec![Status::Retained]);
    assert!(pool.save().included_in_canonical.contains_key(&tx_id));
    assert_eq!(keys_with_prefix(&pool, tx_id), vec![tx_id]);

    // The block is not immutable yet.
    pool.on_processed_block(HeaderId::from([1; 32]), Slot::from(11u64), Slot::from(9u64))
        .await;
    assert_eq!(keys_with_prefix(&pool, tx_id), vec![tx_id]);
    assert_eq!(stored_items(&pool, tx_id).await, vec![tx]);

    // The block becomes immutable.
    pool.on_processed_block(
        HeaderId::from([2; 32]),
        Slot::from(12u64),
        Slot::from(10u64),
    )
    .await;
    assert_eq!(keys_with_prefix(&pool, tx_id), vec![]);
    assert_eq!(stored_items(&pool, tx_id).await, vec![]);
    assert!(!pool.save().included_in_canonical.contains_key(&tx_id));
}

/// Hand `pool` the result of every write it queued, as the service does.
async fn settle_queued_writes(pool: &mut InMemoryPool) {
    for (write, result) in pool.take_queued_writes() {
        if result.await.is_err() {
            pool.on_write_failed(&write);
        }
    }
}

/// A pool holding `tx` as included at `slot`, with no write outstanding.
async fn pool_with_included_tx(
    storage: InMemoryStorageAdapter,
    tx: &Ops,
    slot: Slot,
) -> InMemoryPool {
    let mut pool = InMemoryPool::new(default_settings(), Era::genesis(), storage);
    pool.add_item(tx.hash(), tx.clone()).await.unwrap();
    pool.on_canonical_chain_updated(HashMap::from([(tx.hash(), slot)]), vec![])
        .await;
    settle_queued_writes(&mut pool).await;
    pool
}

#[tokio::test]
async fn admission_and_release_each_queue_one_write() {
    let tx = tx("queued writes");
    let tx_id = tx.hash();
    let lib_slot = Slot::from(10u64);
    let mut pool = InMemoryPool::new(
        default_settings(),
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );

    pool.add_item(tx_id, tx.clone()).await.unwrap();
    let queued = pool.take_queued_writes();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].0, QueuedWrite::Store(vec![tx_id]));

    pool.on_canonical_chain_updated(HashMap::from([(tx_id, lib_slot)]), vec![])
        .await;
    pool.on_processed_block(HeaderId::from([1; 32]), Slot::from(12u64), lib_slot)
        .await;
    let queued = pool.take_queued_writes();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].0, QueuedWrite::Delete(vec![tx_id]));
    assert!(pool.take_queued_writes().is_empty());
}

#[tokio::test]
async fn failed_store_drops_the_transaction() {
    let storage = InMemoryStorageAdapter::default();
    let mut pool = InMemoryPool::new(default_settings(), Era::genesis(), storage.clone());
    let tx = tx("never stored");
    let tx_id = tx.hash();

    storage.fail_next_store.store(true, Ordering::Relaxed);
    pool.add_item(tx_id, tx.clone()).await.unwrap();
    assert_eq!(pool.status(&[tx_id]), vec![Status::Pending]);

    settle_queued_writes(&mut pool).await;
    assert_eq!(pool.status(&[tx_id]), vec![Status::Unknown]);
    assert_eq!(pool.pending_item_count(), 0);
    assert_eq!(keys_with_prefix(&pool, tx_id), Vec::<TxHash>::new());
    assert!(!pool.save().pending_items.contains_key(&tx_id));

    processed_block(&mut pool, 12).await;
    assert!(pool.take_queued_writes().is_empty());

    pool.add_item(tx_id, tx.clone()).await.unwrap();
    settle_queued_writes(&mut pool).await;
    assert_eq!(pool.status(&[tx_id]), vec![Status::Pending]);
    assert_eq!(stored_items(&pool, tx_id).await, vec![tx]);
}

#[tokio::test]
async fn failed_store_drops_a_transaction_its_block_already_carries() {
    let storage = InMemoryStorageAdapter::default();
    let mut pool = InMemoryPool::new(default_settings(), Era::genesis(), storage.clone());
    let tx = tx("included before its store failed");
    let tx_id = tx.hash();

    storage.fail_next_store.store(true, Ordering::Relaxed);
    pool.add_item(tx_id, tx).await.unwrap();
    pool.on_canonical_chain_updated(HashMap::from([(tx_id, Slot::from(10u64))]), vec![])
        .await;
    assert_eq!(pool.status(&[tx_id]), vec![Status::Retained]);

    settle_queued_writes(&mut pool).await;
    assert_eq!(pool.status(&[tx_id]), vec![Status::Unknown]);
    assert_eq!(keys_with_prefix(&pool, tx_id), Vec::<TxHash>::new());
    assert!(!pool.save().included_in_canonical.contains_key(&tx_id));
}

#[tokio::test]
async fn failed_delete_is_retried_with_the_next_release() {
    let storage = InMemoryStorageAdapter::default();
    let tx = tx("deleted on the second try");
    let tx_id = tx.hash();
    let lib_slot = Slot::from(10u64);
    let mut pool = pool_with_included_tx(storage.clone(), &tx, lib_slot).await;

    storage.fail_next_remove.store(true, Ordering::Relaxed);
    pool.on_processed_block(HeaderId::from([1; 32]), Slot::from(12u64), lib_slot)
        .await;
    assert_eq!(pool.status(&[tx_id]), vec![Status::Unknown]);
    assert_eq!(keys_with_prefix(&pool, tx_id), Vec::<TxHash>::new());
    settle_queued_writes(&mut pool).await;
    assert_eq!(stored_items(&pool, tx_id).await, vec![tx]);

    pool.on_processed_block(HeaderId::from([2; 32]), Slot::from(13u64), lib_slot)
        .await;
    settle_queued_writes(&mut pool).await;
    assert_eq!(stored_items(&pool, tx_id).await, Vec::<Ops>::new());

    pool.on_processed_block(HeaderId::from([3; 32]), Slot::from(14u64), lib_slot)
        .await;
    assert!(pool.take_queued_writes().is_empty());
}

#[tokio::test]
async fn retried_delete_spares_a_transaction_admitted_again() {
    for result_arrives_before_readmission in [true, false] {
        let storage = InMemoryStorageAdapter::default();
        let tx = tx("admitted again after a failed delete");
        let tx_id = tx.hash();
        let lib_slot = Slot::from(10u64);
        let mut pool = pool_with_included_tx(storage.clone(), &tx, lib_slot).await;

        storage.fail_next_remove.store(true, Ordering::Relaxed);
        pool.on_processed_block(HeaderId::from([1; 32]), Slot::from(12u64), lib_slot)
            .await;
        if result_arrives_before_readmission {
            settle_queued_writes(&mut pool).await;
        }
        pool.add_item(tx_id, tx.clone()).await.unwrap();
        settle_queued_writes(&mut pool).await;

        pool.on_processed_block(HeaderId::from([2; 32]), Slot::from(13u64), lib_slot)
            .await;
        settle_queued_writes(&mut pool).await;
        assert_eq!(pool.status(&[tx_id]), vec![Status::Pending]);
        assert_eq!(stored_items(&pool, tx_id).await, vec![tx]);
    }
}

#[tokio::test]
async fn failed_delete_is_retried_when_readmission_also_fails() {
    let storage = InMemoryStorageAdapter::default();
    let tx = tx("readmission after a failed delete");
    let tx_id = tx.hash();
    let lib_slot = Slot::from(10u64);
    let mut pool = pool_with_included_tx(storage.clone(), &tx, lib_slot).await;

    storage.fail_next_remove.store(true, Ordering::Relaxed);
    pool.on_processed_block(HeaderId::from([1; 32]), Slot::from(12u64), lib_slot)
        .await;
    storage.fail_next_store.store(true, Ordering::Relaxed);
    pool.add_item(tx_id, tx.clone()).await.unwrap();

    let mut writes = pool.take_queued_writes().into_iter();
    assert_eq!(writes.len(), 2);
    let (delete, deleted) = writes.next().unwrap();
    let (store, stored) = writes.next().unwrap();
    assert_eq!(delete, QueuedWrite::Delete(vec![tx_id]));
    assert_eq!(store, QueuedWrite::Store(vec![tx_id]));

    assert!(deleted.await.is_err());
    pool.on_write_failed(&delete);
    processed_block(&mut pool, 13).await;
    assert_eq!(pool.status(&[tx_id]), vec![Status::Pending]);
    assert!(pool.take_queued_writes().is_empty());
    assert_eq!(stored_items(&pool, tx_id).await, std::slice::from_ref(&tx));

    assert!(stored.await.is_err());
    pool.on_write_failed(&store);
    assert_eq!(pool.status(&[tx_id]), vec![Status::Unknown]);

    processed_block(&mut pool, 14).await;
    settle_queued_writes(&mut pool).await;
    assert_eq!(stored_items(&pool, tx_id).await, Vec::<Ops>::new());
}

#[tokio::test]
async fn failed_reorg_batch_rolls_back_each_readmission() {
    let storage = InMemoryStorageAdapter::default();
    let slot = Slot::from(10u64);
    let retained = tx("reorged with its body already stored");
    let first = tx("first reorged with no body stored");
    let second = tx("second reorged with no body stored");
    let (retained_id, first_id, second_id) = (retained.hash(), first.hash(), second.hash());
    let mut pool = pool_with_included_tx(storage.clone(), &retained, slot).await;

    storage.fail_next_store.store(true, Ordering::Relaxed);
    let readmitted = pool
        .on_canonical_chain_updated(
            HashMap::new(),
            [retained.clone(), first.clone(), second.clone()]
                .into_iter()
                .map(|tx| TxInBlock { tx, slot })
                .collect(),
        )
        .await;
    assert_eq!(readmitted, [retained.clone(), first, second]);
    assert_eq!(
        pool.status(&[retained_id, first_id, second_id]),
        [Status::Pending, Status::Pending, Status::Pending]
    );

    let mut writes = pool.take_queued_writes();
    assert_eq!(writes.len(), 1, "the reorg should queue one batch");
    let (write, result) = writes.pop().unwrap();
    assert_eq!(
        write,
        QueuedWrite::Store(vec![retained_id, first_id, second_id])
    );
    assert!(result.await.is_err());
    pool.on_write_failed(&write);

    assert_eq!(
        pool.status(&[retained_id, first_id, second_id]),
        [Status::Unknown, Status::Unknown, Status::Unknown]
    );
    assert_eq!(stored_items(&pool, retained_id).await, [retained]);
    for key in [retained_id, first_id, second_id] {
        assert_eq!(keys_with_prefix(&pool, key), Vec::<TxHash>::new());
    }
}

#[tokio::test]
async fn readmitting_a_retained_transaction_rewrites_the_body() {
    let storage = InMemoryStorageAdapter::default();
    let tx = tx("retained, then admitted again");
    let tx_id = tx.hash();
    let slot = Slot::from(10u64);
    let mut pool = pool_with_included_tx(storage.clone(), &tx, slot).await;

    let readmitted = pool
        .on_canonical_chain_updated(
            HashMap::new(),
            vec![TxInBlock {
                tx: tx.clone(),
                slot,
            }],
        )
        .await;
    assert_eq!(readmitted, vec![tx.clone()]);
    assert_eq!(storage.writes.load(Ordering::SeqCst), 2);
    settle_queued_writes(&mut pool).await;
    assert_eq!(pool.status(&[tx_id]), [Status::Pending]);

    pool.remove(&[tx_id]).await;
    assert_eq!(pool.status(&[tx_id]), [Status::Retained]);
    storage.undecodable_items.lock().unwrap().insert(tx_id);

    let mut recovered = InMemoryPool::recover(
        default_settings(),
        Era::genesis(),
        pool.save(),
        storage.clone(),
    )
    .await;
    assert_eq!(recovered.status(&[tx_id]), [Status::Retained]);

    recovered.add_item(tx_id, tx.clone()).await.unwrap();
    assert_eq!(storage.writes.load(Ordering::SeqCst), 3);
    settle_queued_writes(&mut recovered).await;
    assert_eq!(recovered.status(&[tx_id]), [Status::Pending]);
    assert_eq!(stored_items(&recovered, tx_id).await, [tx]);
}

#[tokio::test]
async fn recovery_drops_a_confirmed_missing_body_and_preserves_unreadable_items() {
    let storage = InMemoryStorageAdapter::default();
    let mut pool = InMemoryPool::new(default_settings(), Era::genesis(), storage.clone());
    let pending = tx("stored pending transaction");
    let included = tx("stored included transaction");
    let missing = tx("snapshot taken before a failed store is handled");
    let unverified = tx("failed store with a presence check error");
    let (pending_id, included_id, missing_id, unverified_id) = (
        pending.hash(),
        included.hash(),
        missing.hash(),
        unverified.hash(),
    );

    pool.add_item(pending_id, pending.clone()).await.unwrap();
    pool.add_item(included_id, included.clone()).await.unwrap();
    pool.on_canonical_chain_updated(HashMap::from([(included_id, Slot::from(10u64))]), vec![])
        .await;
    settle_queued_writes(&mut pool).await;

    storage.fail_next_store.store(true, Ordering::Relaxed);
    pool.add_item(missing_id, missing.clone()).await.unwrap();
    assert_eq!(pool.status(&[missing_id]), [Status::Pending]);
    storage.fail_next_store.store(true, Ordering::Relaxed);
    pool.add_item(unverified_id, unverified.clone())
        .await
        .unwrap();
    let snapshot = pool.save();

    storage
        .unreadable_items
        .lock()
        .unwrap()
        .extend([included_id, unverified_id]);
    let mut recovered = InMemoryPool::recover(
        default_settings(),
        Era::genesis(),
        snapshot,
        storage.clone(),
    )
    .await;
    assert_eq!(
        recovered.status(&[pending_id, included_id, missing_id, unverified_id]),
        [
            Status::Pending,
            Status::Retained,
            Status::Unknown,
            Status::Pending
        ]
    );
    assert_eq!(keys_with_prefix(&recovered, pending_id), [pending_id]);
    assert_eq!(keys_with_prefix(&recovered, included_id), [included_id]);
    assert_eq!(
        keys_with_prefix(&recovered, missing_id),
        Vec::<TxHash>::new()
    );
    assert!(!recovered.save().pending_items.contains_key(&missing_id));

    assert!(matches!(
        recovered.add_item(unverified_id, unverified.clone()).await,
        Err(MempoolError::StorageError(_))
    ));
    assert_eq!(recovered.status(&[unverified_id]), [Status::Pending]);

    storage.unreadable_items.lock().unwrap().clear();
    assert!(matches!(
        recovered.add_item(included_id, included.clone()).await,
        Err(MempoolError::ExistingItem)
    ));
    assert_eq!(stored_items(&recovered, pending_id).await, [pending]);
    assert_eq!(stored_items(&recovered, included_id).await, [included]);

    recovered
        .add_item(missing_id, missing.clone())
        .await
        .unwrap();
    recovered
        .add_item(unverified_id, unverified.clone())
        .await
        .unwrap();
    settle_queued_writes(&mut recovered).await;
    assert_eq!(
        recovered.status(&[missing_id, unverified_id]),
        [Status::Pending, Status::Pending]
    );
    assert_eq!(stored_items(&recovered, missing_id).await, [missing]);
    assert_eq!(stored_items(&recovered, unverified_id).await, [unverified]);
}

#[tokio::test]
async fn an_undecodable_recovered_body_is_not_acknowledged_as_a_duplicate() {
    for (included, status) in [(false, Status::Pending), (true, Status::Retained)] {
        let storage = InMemoryStorageAdapter::default();
        let mut pool = InMemoryPool::new(default_settings(), Era::genesis(), storage.clone());
        let tx = tx("present but undecodable");
        let key = tx.hash();

        pool.add_item(key, tx.clone()).await.unwrap();
        if included {
            pool.on_canonical_chain_updated(HashMap::from([(key, Slot::from(10u64))]), vec![])
                .await;
        }
        settle_queued_writes(&mut pool).await;
        storage.undecodable_items.lock().unwrap().insert(key);

        let mut recovered = InMemoryPool::recover(
            default_settings(),
            Era::genesis(),
            pool.save(),
            storage.clone(),
        )
        .await;
        assert!(matches!(
            recovered.add_item(key, tx.clone()).await,
            Err(MempoolError::StorageError(_))
        ));
        assert_eq!(recovered.status(&[key]), [status]);
        assert!(recovered.take_queued_writes().is_empty());

        storage.undecodable_items.lock().unwrap().remove(&key);
        assert!(matches!(
            recovered.add_item(key, tx).await,
            Err(MempoolError::ExistingItem)
        ));
    }
}

/// A tx whose block left the canonical chain is admitted again.
#[tokio::test]
async fn reorged_tx_returns_to_pending() {
    let mut pool = InMemoryPool::new(
        default_settings(),
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );
    let tx = tx("reorged");
    let tx_id = tx.hash();
    pool.add_item(tx_id, tx.clone())
        .await
        .expect("tx should be added");
    pool.on_canonical_chain_updated(HashMap::from([(tx_id, Slot::from(10u64))]), vec![])
        .await;

    let readmitted = pool
        .on_canonical_chain_updated(
            HashMap::new(),
            vec![TxInBlock {
                tx: tx.clone(),
                slot: Slot::from(10u64),
            }],
        )
        .await;

    assert_eq!(readmitted, vec![tx]);
    assert_eq!(pool.status(&[tx_id]), vec![Status::Pending]);
    assert!(!pool.save().included_in_canonical.contains_key(&tx_id));
    assert_eq!(keys_with_prefix(&pool, tx_id), vec![tx_id]);
}

/// A reorged tx that is already pending stays pending, and is not returned as
/// admitted again, so it isn't broadcast twice.
#[tokio::test]
async fn reorged_tx_already_pending_is_not_readmitted() {
    let mut pool = InMemoryPool::new(
        default_settings(),
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );
    let tx = tx("reorged");
    let tx_id = tx.hash();
    // The pool didn't hold the tx when its block entered the canonical chain.
    pool.on_canonical_chain_updated(HashMap::from([(tx_id, Slot::from(10u64))]), vec![])
        .await;
    pool.add_item(tx_id, tx.clone())
        .await
        .expect("tx should be added");

    let readmitted = pool
        .on_canonical_chain_updated(
            HashMap::new(),
            vec![TxInBlock {
                tx,
                slot: Slot::from(10u64),
            }],
        )
        .await;

    assert_eq!(readmitted, vec![]);
    assert_eq!(pool.status(&[tx_id]), vec![Status::Pending]);
    assert!(!pool.save().removed_items.contains_key(&tx_id));
}

/// A claim that expired while its block was canonical is released at its
/// deadline, and refused if a reorg brings it back.
#[tokio::test]
async fn reorged_claim_past_its_deadline_is_not_admitted_again() {
    let anchor = HeaderId::from([1u8; 32]);
    let storage = InMemoryStorageAdapter::default().with_block(anchor, 100);
    let mut pool = InMemoryPool::new(pow_claim_settings(), Era::genesis(), storage);
    let claim = claim_tx(anchor);
    let claim_id = claim.hash();
    pool.add_item(claim_id, claim.clone())
        .await
        .expect("claim tx should be added");
    pool.on_canonical_chain_updated(HashMap::from([(claim_id, Slot::from(105u64))]), vec![])
        .await;
    // The claim's deadline is slot 131.
    processed_block(&mut pool, 131).await;

    let readmitted = pool
        .on_canonical_chain_updated(
            HashMap::new(),
            vec![TxInBlock {
                tx: claim,
                slot: Slot::from(10u64),
            }],
        )
        .await;

    assert_eq!(readmitted, vec![]);
    let state = pool.save();
    assert!(!state.included_in_canonical.contains_key(&claim_id));
    assert!(!state.removed_items.contains_key(&claim_id));
    assert_eq!(keys_with_prefix(&pool, claim_id), vec![]);
}

/// A tx carried by a canonical block is a duplicate at admission, so gossiping
/// it again doesn't return it to pending.
#[tokio::test]
async fn included_tx_is_a_duplicate_at_admission() {
    let mut pool = InMemoryPool::new(
        default_settings(),
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );
    let tx = tx("included");
    let tx_id = tx.hash();
    pool.add_item(tx_id, tx.clone())
        .await
        .expect("tx should be added");
    pool.on_canonical_chain_updated(HashMap::from([(tx_id, Slot::from(10u64))]), vec![])
        .await;

    let error = pool
        .add_item(tx_id, tx)
        .await
        .expect_err("an included tx must be a duplicate");

    assert!(matches!(error, MempoolError::ExistingItem));
    assert_eq!(pool.status(&[tx_id]), vec![Status::Retained]);
    assert!(pool.save().included_in_canonical.contains_key(&tx_id));
}

/// A tx retired earlier, e.g. as inapplicable, moves to `included_in_canonical`
/// once a canonical block carries it.
#[tokio::test]
async fn removed_tx_entering_the_canonical_chain_moves_to_included() {
    let mut pool = InMemoryPool::new(
        default_settings(),
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );
    let tx = tx("removed then included");
    let tx_id = tx.hash();
    pool.add_item(tx_id, tx).await.expect("tx should be added");
    pool.remove(&[tx_id]).await;

    pool.on_canonical_chain_updated(HashMap::from([(tx_id, Slot::from(10u64))]), vec![])
        .await;

    let state = pool.save();
    assert!(!state.removed_items.contains_key(&tx_id));
    assert_eq!(state.included_in_canonical[&tx_id].slot, Slot::from(10u64));
    assert_eq!(keys_with_prefix(&pool, tx_id), vec![tx_id]);
}

/// A tx carried by both a displaced block and an adopted one takes the slot of
/// the adopted block, so it is released when that block becomes immutable.
#[tokio::test]
async fn tx_carried_by_both_branches_takes_the_adopted_block_slot() {
    let mut pool = InMemoryPool::new(
        default_settings(),
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );
    let tx = tx("carried by both branches");
    let tx_id = tx.hash();
    pool.add_item(tx_id, tx).await.expect("tx should be added");
    pool.on_canonical_chain_updated(HashMap::from([(tx_id, Slot::from(10u64))]), vec![])
        .await;

    pool.on_canonical_chain_updated(HashMap::from([(tx_id, Slot::from(12u64))]), vec![])
        .await;

    assert_eq!(
        pool.save().included_in_canonical[&tx_id].slot,
        Slot::from(12u64)
    );
}

/// A tx the pool never held, e.g. from a downloaded block, has no body to
/// retain.
#[tokio::test]
async fn never_held_tx_entering_the_canonical_chain_is_not_retained() {
    let mut pool = InMemoryPool::new(
        default_settings(),
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );
    let tx_id = tx("unknown").hash();

    pool.on_canonical_chain_updated(HashMap::from([(tx_id, Slot::from(10u64))]), vec![])
        .await;

    assert!(pool.save().included_in_canonical.is_empty());
    assert_eq!(keys_with_prefix(&pool, tx_id), vec![]);
}

/// A restart keeps the included txs and their prefix index entries.
#[tokio::test]
async fn included_tx_remains_resolvable_after_recovery() {
    let storage = InMemoryStorageAdapter::default();
    let mut pool = InMemoryPool::new(default_settings(), Era::genesis(), storage.clone());
    let tx = tx("included");
    let tx_id = tx.hash();
    pool.add_item(tx_id, tx.clone())
        .await
        .expect("tx should be added");
    pool.on_canonical_chain_updated(HashMap::from([(tx_id, Slot::from(10u64))]), vec![])
        .await;

    let pool =
        InMemoryPool::recover(default_settings(), Era::genesis(), pool.save(), storage).await;

    assert!(pool.save().included_in_canonical.contains_key(&tx_id));
    assert_eq!(keys_with_prefix(&pool, tx_id), vec![tx_id]);
    assert_eq!(stored_items(&pool, tx_id).await, vec![tx]);
}

/// Admitting an item is too frequent to scan the retired ones for: an overdue
/// one waits for the sweep.
#[tokio::test]
async fn an_admission_leaves_retired_items_to_the_sweep() {
    let storage = InMemoryStorageAdapter::default();
    let mut pool = InMemoryPool::new(default_settings(), Era::genesis(), storage.clone());
    let retired = tx("retired");
    pool.add_item(retired.hash(), retired.clone())
        .await
        .expect("tx should be added");
    pool.remove(&[retired.hash()]).await;
    // Past its release age, which the release in `remove` did not see.
    let mut saved_state = pool.save();
    *saved_state
        .removed_items
        .get_mut(&retired.hash())
        .expect("tx should be removed") = 0;
    let mut pool =
        InMemoryPool::recover(default_settings(), Era::genesis(), saved_state, storage).await;

    let admitted = tx("admitted");
    pool.add_item(admitted.hash(), admitted)
        .await
        .expect("tx should be added");
    assert_eq!(
        keys_with_prefix(&pool, retired.hash()),
        vec![retired.hash()]
    );

    assert!(pool.release_retained().await);
    assert_eq!(keys_with_prefix(&pool, retired.hash()), vec![]);
    assert!(!pool.release_retained().await, "nothing left to release");
}

/// What a reorg brings back takes one write, however much of it there is.
#[tokio::test]
async fn reorged_items_are_stored_in_one_write() {
    let storage = InMemoryStorageAdapter::default();
    let mut pool = InMemoryPool::new(default_settings(), Era::genesis(), storage.clone());
    let reorged = vec![tx("first"), tx("second"), tx("third")];

    let readmitted = pool
        .on_canonical_chain_updated(
            HashMap::new(),
            reorged
                .iter()
                .cloned()
                .map(|tx| TxInBlock {
                    tx,
                    slot: Slot::from(10u64),
                })
                .collect(),
        )
        .await;

    assert_eq!(readmitted, reorged);
    assert_eq!(pool.pending_item_count(), reorged.len());
    assert_eq!(storage.writes.load(Ordering::SeqCst), 1);
}

/// A block that reorgs nothing has nothing to store.
#[tokio::test]
async fn an_update_without_reorged_items_stores_nothing() {
    let storage = InMemoryStorageAdapter::default();
    let mut pool = InMemoryPool::new(default_settings(), Era::genesis(), storage.clone());
    let included = tx("included");
    pool.add_item(included.hash(), included.clone())
        .await
        .expect("tx should be added");
    let writes = storage.writes.load(Ordering::SeqCst);

    let readmitted = pool
        .on_canonical_chain_updated(
            HashMap::from([(included.hash(), Slot::from(10u64))]),
            Vec::new(),
        )
        .await;

    assert_eq!(readmitted, vec![]);
    assert_eq!(storage.writes.load(Ordering::SeqCst), writes);
}

/// A transaction carried twice by the reorged blocks comes back once.
#[tokio::test]
async fn a_reorged_item_carried_twice_is_admitted_once() {
    let mut pool = InMemoryPool::new(
        default_settings(),
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );
    let item = tx("twice");
    let in_block = || TxInBlock {
        tx: item.clone(),
        slot: Slot::from(10u64),
    };

    let readmitted = pool
        .on_canonical_chain_updated(HashMap::new(), vec![in_block(), in_block()])
        .await;

    assert_eq!(readmitted, vec![item]);
    assert_eq!(pool.pending_item_count(), 1);
}

/// A tx retired long after its admission is released on the next prune, since
/// its release age counts from its admission, not from its retirement.
#[tokio::test]
async fn removed_tx_is_released_by_its_age_since_admission() {
    let (old, recent) = (tx("old"), tx("recent"));
    let mut pool = pool_with_admission_times(
        default_settings(),
        InMemoryStorageAdapter::default(),
        &[(&old, minutes_ago(71)), (&recent, minutes_ago(30))],
    )
    .await;
    pool.remove(&[old.hash(), recent.hash()]).await;

    // Trigger pruning removed items by calling `remove`
    pool.remove(&[]).await;

    assert_eq!(keys_with_prefix(&pool, old.hash()), vec![]);
    assert_eq!(keys_with_prefix(&pool, recent.hash()), vec![recent.hash()]);
}

/// A reorged tx older than the TTL is not admitted again. It stays retained,
/// so it still resolves until its release age.
#[tokio::test]
async fn reorged_tx_older_than_ttl_is_not_readmitted() {
    let tx = tx("old");
    let tx_id = tx.hash();
    let mut pool = pool_with_admission_times(
        ttl_settings(TEST_TX_TTL),
        InMemoryStorageAdapter::default(),
        &[(&tx, minutes_ago(65))],
    )
    .await;
    pool.on_canonical_chain_updated(HashMap::from([(tx_id, Slot::from(10u64))]), vec![])
        .await;

    let readmitted = pool
        .on_canonical_chain_updated(
            HashMap::new(),
            vec![TxInBlock {
                tx,
                slot: Slot::from(10u64),
            }],
        )
        .await;

    assert_eq!(readmitted, vec![]);
    assert_eq!(pool.status(&[tx_id]), vec![Status::Retained]);
    assert!(pool.save().removed_items.contains_key(&tx_id));
    assert_eq!(keys_with_prefix(&pool, tx_id), vec![tx_id]);
}

/// A reorged tx the pool never held is dated by the start of the slot of the
/// block carrying it, so one from a block older than the TTL is not admitted.
#[tokio::test]
async fn never_held_reorged_tx_is_dated_by_its_block_slot() {
    let (old, recent) = (tx("old"), tx("recent"));
    let mut pool = InMemoryPool::new(
        MempoolSettings {
            era_timing: Some(era_schedule()),
            ..ttl_settings(TEST_TX_TTL)
        },
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );
    // `era_schedule` starts at the Unix epoch with one-second slots.
    let current_slot = Slot::from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time should be after the unix epoch")
            .as_secs(),
    );

    let readmitted = pool
        .on_canonical_chain_updated(
            HashMap::new(),
            vec![
                TxInBlock {
                    tx: old,
                    slot: Slot::from(10u64),
                },
                TxInBlock {
                    tx: recent.clone(),
                    slot: current_slot,
                },
            ],
        )
        .await;

    assert_eq!(readmitted, vec![recent]);
}

/// A retired tx admitted again keeps its first admission time, and so its
/// position among the pending txs.
#[tokio::test]
async fn readmitted_tx_keeps_its_admission_time() {
    let (first, second) = (tx("first"), tx("second"));
    let (first_at, second_at) = (minutes_ago(2), minutes_ago(1));
    let mut pool = pool_with_admission_times(
        no_eviction_settings(),
        InMemoryStorageAdapter::default(),
        &[(&first, first_at), (&second, second_at)],
    )
    .await;
    pool.remove(&[first.hash()]).await;

    pool.add_item(first.hash(), first.clone())
        .await
        .expect("a retired tx should be admitted again");

    assert_eq!(
        pool.save().pending_items,
        IndexMap::from([(first.hash(), first_at), (second.hash(), second_at)])
    );
}

/// A tx whose block left the canonical chain is admitted again with its first
/// admission time.
#[tokio::test]
async fn reorged_tx_keeps_its_admission_time() {
    let (first, second) = (tx("first"), tx("second"));
    let (first_at, second_at) = (minutes_ago(2), minutes_ago(1));
    let mut pool = pool_with_admission_times(
        no_eviction_settings(),
        InMemoryStorageAdapter::default(),
        &[(&first, first_at), (&second, second_at)],
    )
    .await;
    pool.on_canonical_chain_updated(HashMap::from([(first.hash(), Slot::from(10u64))]), vec![])
        .await;

    pool.on_canonical_chain_updated(
        HashMap::new(),
        vec![TxInBlock {
            tx: first.clone(),
            slot: Slot::from(10u64),
        }],
    )
    .await;

    assert_eq!(
        pool.save().pending_items,
        IndexMap::from([(first.hash(), first_at), (second.hash(), second_at)])
    );
}

/// A retired tx keeps its admission time while it moves between
/// `removed_items` and `included_in_canonical`.
#[tokio::test]
async fn removed_tx_keeps_its_admission_time_through_inclusion_and_reorg() {
    let (first, second) = (tx("first"), tx("second"));
    let (first_at, second_at) = (minutes_ago(2), minutes_ago(1));
    let mut pool = pool_with_admission_times(
        no_eviction_settings(),
        InMemoryStorageAdapter::default(),
        &[(&first, first_at), (&second, second_at)],
    )
    .await;
    pool.remove(&[first.hash()]).await;
    pool.on_canonical_chain_updated(HashMap::from([(first.hash(), Slot::from(10u64))]), vec![])
        .await;

    pool.on_canonical_chain_updated(
        HashMap::new(),
        vec![TxInBlock {
            tx: first.clone(),
            slot: Slot::from(10u64),
        }],
    )
    .await;

    assert_eq!(
        pool.save().pending_items,
        IndexMap::from([(first.hash(), first_at), (second.hash(), second_at)])
    );
}

/// Readmission doesn't reset a tx's TTL clock.
#[tokio::test]
async fn readmission_does_not_reset_tx_ttl() {
    let tx = tx("expired");
    let tx_id = tx.hash();
    let settings = ttl_settings(TEST_TX_TTL);
    // Create mempool with a tx admitted 65 minutes ago, which is older than
    // the TTL but still within the retirement grace.
    let ancient_admission_time = minutes_ago(65);
    let mut pool = pool_with_admission_times(
        settings,
        InMemoryStorageAdapter::default(),
        &[(&tx, ancient_admission_time)],
    )
    .await;

    // Trigger the eviction. The tx is evicted.
    processed_block(&mut pool, 1).await;
    assert_eq!(pool.status(&[tx_id]), vec![Status::Retained]);

    // Reinsert the same tx with in grace period.
    // It's admitted, but with its original admission time.
    pool.add_item(tx_id, tx)
        .await
        .expect("a retired tx should be admitted again");
    assert_eq!(
        pool.save().pending_items,
        IndexMap::from([(tx_id, ancient_admission_time)])
    );

    // On the next eviction sweep, it is evicted again right away
    // because by its original admission time it is still older than TTL.
    processed_block(&mut pool, 2).await;
    assert_eq!(pool.status(&[tx_id]), vec![Status::Retained]);
}

/// The admission time of a retired tx survives recovery.
#[tokio::test]
async fn retained_admission_time_survives_recovery() {
    let storage = InMemoryStorageAdapter::default();
    let (first, second) = (tx("first"), tx("second"));
    let (first_at, second_at) = (minutes_ago(2), minutes_ago(1));
    let mut pool = pool_with_admission_times(
        no_eviction_settings(),
        storage.clone(),
        &[(&first, first_at), (&second, second_at)],
    )
    .await;
    pool.remove(&[first.hash()]).await;

    let mut pool =
        InMemoryPool::recover(no_eviction_settings(), Era::genesis(), pool.save(), storage).await;
    pool.add_item(first.hash(), first.clone())
        .await
        .expect("a retired tx should be admitted again");

    assert_eq!(
        pool.save().pending_items,
        IndexMap::from([(first.hash(), first_at), (second.hash(), second_at)])
    );
}

/// The admission time `minutes` minutes before now.
fn minutes_ago(minutes: u64) -> AdmissionTime {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time should be after the unix epoch");
    now.checked_sub(Duration::from_mins(minutes))
        .expect("now should be later than the unix epoch plus `minutes`")
        .as_millis() as AdmissionTime
}

/// Settings with no eviction, so only the tests' own operations retire txs.
fn no_eviction_settings() -> MempoolSettings {
    MempoolSettings {
        ttl: ttl_schedule(NO_EXPIRY),
        pow_claim: None,
        accepted_fork_digests: accepted_fork_digests(),
        era_timing: None,
        admission: admission(),
    }
}

/// Build a pool holding `txs` pending, admitted at the given timestamps.
async fn pool_with_admission_times(
    settings: MempoolSettings,
    storage: InMemoryStorageAdapter,
    txs: &[(&Ops, AdmissionTime)],
) -> InMemoryPool {
    let mut pool = InMemoryPool::new(settings.clone(), Era::genesis(), storage.clone());
    for (tx, _) in txs {
        pool.add_item(tx.hash(), (*tx).clone())
            .await
            .expect("tx should be added");
    }

    let mut saved_state = pool.save();
    saved_state.pending_items = txs
        .iter()
        .map(|(tx, admitted_at)| (tx.hash(), *admitted_at))
        .collect();
    Mempool::recover(settings, Era::genesis(), saved_state, storage).await
}

#[test]
fn the_mempool_keeps_answering_while_storage_holds_its_writes() {
    run_with_mock_pool_node(Vec::new(), |settings, directory| {
        let gate_db = rocksdb::RocksBackend::new(rocksdb::RocksBackendSettings {
            db_path: directory.path().join("gate_db"),
            ..settings.storage.clone()
        })
        .unwrap();
        let app = OverwatchRunner::<MockPoolNode>::run(settings, None).unwrap();

        app.runtime().handle().block_on(async {
            timeout(Duration::from_secs(10), async {
                let handle = app.handle();
                handle.start_all_services().await.unwrap();
                let mempool = handle.relay::<MockMempoolService>().await.unwrap();
                let storage = handle
                    .relay::<StorageService<RuntimeServiceId>>()
                    .await
                    .unwrap();

                let slot = Slot::from(10u64);
                let finalized = tx("released while storage is held");
                let finalized_hash = finalized.hash();
                add_tx(&mempool, finalized).await.unwrap();
                mempool
                    .send(MempoolMsg::CanonicalChainUpdated {
                        entered: HashMap::from([(finalized_hash, slot)]),
                        reorged: Vec::new(),
                    })
                    .await
                    .unwrap();

                let (entered_tx, entered) = oneshot::channel();
                let (release, released) = oneshot::channel::<()>();
                let (reply_channel, gate_reply) = oneshot::channel();

                // Execute holds the storage service's write turn. Dropping
                // release also unblocks it if the test exits early.
                storage
                    .send(StorageMsg::Execute {
                        transaction: gate_db.txn(move |_| {
                            entered_tx.send(()).unwrap();
                            released.blocking_recv().unwrap_or_default();
                            Ok(None)
                        }),
                        reply_channel,
                    })
                    .await
                    .unwrap();
                entered.await.unwrap();

                // A store, a delete and another store queue behind the held
                // write turn.
                let submitted = tx("submitted while storage is held");
                let mut reply = submit_tx(&mempool, submitted.clone()).await;
                let mut duplicate_reply = submit_tx(&mempool, submitted.clone()).await;
                mempool
                    .send(MempoolMsg::ProcessedBlock {
                        block_id: HeaderId::from([1; 32]),
                        slot: Slot::from(12u64),
                        lib_slot: slot,
                    })
                    .await
                    .unwrap();
                let reorged = tx("reorged while storage is held");
                mempool
                    .send(MempoolMsg::CanonicalChainUpdated {
                        entered: HashMap::new(),
                        reorged: vec![TxInBlock {
                            tx: reorged.clone(),
                            slot,
                        }],
                    })
                    .await
                    .unwrap();

                let answered = timeout(
                    Duration::from_secs(1),
                    statuses(
                        &mempool,
                        vec![finalized_hash, submitted.hash(), reorged.hash()],
                    ),
                )
                .await
                .expect("the mempool should answer while storage holds its writes");
                assert_eq!(
                    answered,
                    [Status::Unknown, Status::Pending, Status::Pending]
                );
                assert!(matches!(reply.try_recv(), Err(TryRecvError::Empty)));
                assert!(matches!(
                    duplicate_reply.try_recv(),
                    Err(TryRecvError::Empty)
                ));

                release.send(()).unwrap();
                assert!(gate_reply.await.unwrap().unwrap().is_none());
                reply.await.unwrap().unwrap();
                duplicate_reply.await.unwrap().unwrap();

                assert_eq!(pending_txs(&mempool).await, [submitted, reorged]);
                assert_eq!(
                    txs_by_prefix(&mempool, finalized_hash.prefix()).await,
                    Vec::<Ops>::new()
                );

                handle.shutdown().await.unwrap();
            })
            .await
            .expect("the mempool should not wait for the held writes");
        });
        app.blocking_wait_finished()
            .expect("No service should panic");
    });
}

#[test]
fn a_submission_burst_and_view_finish_after_a_full_storage_relay_drains() {
    run_with_mock_pool_node(Vec::new(), |settings, directory| {
        let gate_db = rocksdb::RocksBackend::new(rocksdb::RocksBackendSettings {
            db_path: directory.path().join("gate_db"),
            ..settings.storage.clone()
        })
        .unwrap();
        let app = OverwatchRunner::<MockPoolNode>::run(settings, None).unwrap();

        app.runtime().handle().block_on(async {
            timeout(Duration::from_secs(10), async {
                let handle = app.handle();
                handle.start_all_services().await.unwrap();
                let mempool = handle.relay::<MockMempoolService>().await.unwrap();
                let storage = handle
                    .relay::<StorageService<RuntimeServiceId>>()
                    .await
                    .unwrap();
                let sentinel = tx("already pending");
                add_tx(&mempool, sentinel.clone()).await.unwrap();

                let (entered_tx, entered) = oneshot::channel();
                let (release, released) = oneshot::channel::<()>();
                let (reply_channel, gate_reply) = oneshot::channel();
                storage
                    .send(StorageMsg::Execute {
                        transaction: gate_db.txn(move |_| {
                            entered_tx.send(()).unwrap();
                            released.blocking_recv().unwrap_or_default();
                            Ok(None)
                        }),
                        reply_channel,
                    })
                    .await
                    .unwrap();
                entered.await.unwrap();

                // A recovery save may already have queued behind Execute.
                // Fill until a send has to wait, regardless of who holds
                // the slot that storage has already taken out of the relay.
                let mut loads = Vec::new();
                loop {
                    let (reply_channel, reply) = oneshot::channel();
                    let load = StorageMsg::Load {
                        key: "storage relay filler".into(),
                        reply_channel,
                    };

                    let Ok(result) = timeout(Duration::from_millis(50), storage.send(load)).await
                    else {
                        break;
                    };
                    result.unwrap();
                    loads.push(reply);
                    assert!(
                        loads.len()
                            <= StorageService::<RuntimeServiceId>::SERVICE_RELAY_BUFFER_SIZE + 1,
                        "storage must stay behind the held write turn"
                    );
                }

                // One Add can be handled and the rest can fit in the
                // mempool relay even while storage backpressures the handler.
                let burst_size = MockMempoolService::SERVICE_RELAY_BUFFER_SIZE + 1;
                let (submitted, submissions) = oneshot::channel();
                let sender = tokio::spawn({
                    let mempool = mempool.clone();
                    async move {
                        let mut replies = Vec::with_capacity(burst_size);
                        for index in 0..burst_size {
                            let tx = tx(&format!("queued submission {index}"));
                            replies.push(submit_tx(&mempool, tx).await);
                        }

                        let mut view = std::pin::pin!(pending_txs(&mempool));
                        assert!(futures::poll!(view.as_mut()).is_pending());
                        submitted.send(replies).unwrap();
                        view.await
                    }
                });

                let mut replies = submissions.await.unwrap();
                let first_reply = replies.first_mut().unwrap();
                assert!(
                    timeout(Duration::from_millis(100), first_reply)
                        .await
                        .is_err(),
                    "the first Add should still be waiting for storage"
                );

                release.send(()).unwrap();
                assert!(gate_reply.await.unwrap().unwrap().is_none());
                for reply in loads {
                    assert!(reply.await.unwrap().unwrap().is_none());
                }

                for reply in replies {
                    reply
                        .await
                        .unwrap()
                        .expect("every unique add should succeed");
                }
                assert!(sender.await.unwrap().contains(&sentinel));
                assert_eq!(
                    statuses(&mempool, vec![sentinel.hash()]).await,
                    [Status::Pending]
                );

                handle.shutdown().await.unwrap();
            })
            .await
            .expect("storage, submissions, and View should complete after release");
        });
        app.blocking_wait_finished()
            .expect("No service should panic");
    });
}

#[test]
fn a_large_submission_batch_completes_and_shuts_down() {
    run_with_mock_pool_node(Vec::new(), |settings, _directory| {
        let app = OverwatchRunner::<MockPoolNode>::run(settings, None).unwrap();

        app.runtime().handle().block_on(async {
            timeout(Duration::from_secs(20), async {
                let handle = app.handle();
                handle.start_all_services().await.unwrap();
                let mempool = handle.relay::<MockMempoolService>().await.unwrap();
                let mut replies = Vec::new();

                for index in 0..1_000 {
                    replies
                        .push(submit_tx(&mempool, tx(&format!("batch transaction {index}"))).await);
                }
                for reply in replies {
                    reply
                        .await
                        .unwrap()
                        .expect("every unique add should succeed");
                }

                assert_eq!(pending_txs(&mempool).await.len(), 1_000);
                handle.shutdown().await.unwrap();
            })
            .await
            .expect("the admissions and shutdown should complete");
        });
        app.blocking_wait_finished()
            .expect("No service should panic");
    });
}

#[test]
fn a_failed_body_write_returns_an_error_to_the_submitter() {
    run_with_mock_pool_node(Vec::new(), |mut settings, _directory| {
        drop(rocksdb::RocksBackend::new(settings.storage.clone()).unwrap());
        settings.storage.read_only = true;
        let app = OverwatchRunner::<MockPoolNode>::run(settings, None).unwrap();

        app.runtime().handle().block_on(async {
            timeout(Duration::from_secs(10), async {
                let handle = app.handle();
                handle.start_all_services().await.unwrap();
                let mempool = handle.relay::<MockMempoolService>().await.unwrap();
                let network = handle
                    .relay::<NetworkService<Mock, SystemTimeBackend, RuntimeServiceId>>()
                    .await
                    .unwrap();

                let (reply_channel, subscription) = oneshot::channel();
                mempool
                    .send(MempoolMsg::SubscribeToAccepted { reply_channel })
                    .await
                    .unwrap();
                let mut accepted = subscription.await.unwrap();

                let (sender, subscription) = oneshot::channel();
                network
                    .send(NetworkMsg::SubscribeToPubSub {
                        topics: [MOCK_PUB_SUB_TOPIC.into()].into(),
                        sender,
                    })
                    .await
                    .unwrap();
                let mut gossip = subscription.await.unwrap();

                let submitted = tx("stored in a read-only database");
                let hash = submitted.hash();
                let error = add_tx(&mempool, submitted)
                    .await
                    .expect_err("a failed write should fail the Add request");

                assert!(matches!(error, MempoolError::StorageError(_)));
                assert_eq!(statuses(&mempool, vec![hash]).await, [Status::Unknown]);
                assert_eq!(pending_txs(&mempool).await, Vec::<Ops>::new());
                assert!(matches!(
                    accepted.try_recv(),
                    Err(tokio::sync::broadcast::error::TryRecvError::Empty)
                ));
                assert!(
                    timeout(Duration::from_millis(100), gossip.next())
                        .await
                        .is_err(),
                    "a submission with a failed write must not be gossiped"
                );

                handle.shutdown().await.unwrap();
            })
            .await
            .expect("a failed write should return to the submitter");
        });
        app.blocking_wait_finished()
            .expect("No service should panic");
    });
}

#[test]
fn local_submission_rejects_oversized_tx() {
    run_with_mock_pool_node(Vec::new(), |settings, _temp_dir| {
        let app = OverwatchRunner::<MockPoolNode>::run(settings, None)
            .map_err(|e| eprintln!("Error encountered: {e}"))
            .unwrap();

        drop(
            app.runtime()
                .handle()
                .block_on(app.handle().start_all_services()),
        );

        let mempool_outbound = app
            .runtime()
            .handle()
            .block_on(async { app.handle().relay::<MockMempoolService>().await.unwrap() });

        // Two inscriptions at the era's maximum add up past what a block of
        // the era carries.
        let max_inscription = Op::ChannelInscribe(InscriptionOp {
            inscription: Inscription::new_unchecked(vec![b'x'; ADMISSION_LIMITS.max_op_data_size]),
            ..InscriptionOp::sample()
        });
        let oversized_tx = Ops::new(FORK_DIGEST, [max_inscription.clone(), max_inscription]);

        let error = app
            .runtime()
            .handle()
            .block_on(add_tx(&mempool_outbound, oversized_tx))
            .expect_err("oversized tx should be rejected");

        assert!(matches!(
            error,
            MempoolError::ItemTooLarge { size, max }
                if max == ADMISSION_LIMITS.max_transaction_size && size > max
        ));

        assert_eq!(
            app.runtime()
                .handle()
                .block_on(pending_txs(&mempool_outbound)),
            []
        );

        drop(app.runtime().handle().block_on(app.handle().shutdown()));
        app.blocking_wait_finished()
            .expect("No service should panic");
    });
}

#[test]
fn mempool_view_preserves_receive_order() {
    run_with_mock_pool_node(Vec::new(), |settings, _temp_dir| {
        let app = OverwatchRunner::<MockPoolNode>::run(settings, None)
            .map_err(|e| eprintln!("Error encountered: {e}"))
            .unwrap();

        drop(
            app.runtime()
                .handle()
                .block_on(app.handle().start_all_services()),
        );

        let mempool_outbound = app
            .runtime()
            .handle()
            .block_on(async { app.handle().relay::<MockMempoolService>().await.unwrap() });

        let first_tx = tx("first");
        let second_tx = tx("second");

        let expected_txs = if first_tx.hash() < second_tx.hash() {
            vec![second_tx, first_tx]
        } else {
            vec![first_tx, second_tx]
        };

        for tx in &expected_txs {
            app.runtime()
                .handle()
                .block_on(add_tx(&mempool_outbound, tx.clone()))
                .expect("tx should be added");
        }

        let pending = app
            .runtime()
            .handle()
            .block_on(pending_txs(&mempool_outbound));

        assert_eq!(pending, expected_txs);

        drop(app.runtime().handle().block_on(app.handle().shutdown()));
        app.blocking_wait_finished()
            .expect("No service should panic");
    });
}

#[test]
fn test_mock_mempool() {
    let exist = Arc::new(AtomicBool::new(false));
    let exist2 = Arc::clone(&exist);

    let predefined_txs = [tx("This is foo"), tx("This is bar")];
    let predefined_messages = predefined_txs
        .iter()
        .map(|tx| mock_message(tx, 0))
        .collect::<Vec<_>>();

    run_with_mock_pool_node(predefined_messages, |settings, temp_dir| {
        let exp_txns: HashSet<TxHash> = predefined_txs.iter().map(Ops::hash).collect();
        let app = OverwatchRunner::<MockPoolNode>::run(settings, None)
            .map_err(|e| eprintln!("Error encountered: {e}"))
            .unwrap();
        let overwatch_handle = app.handle().clone();
        drop(
            app.runtime()
                .handle()
                .block_on(app.handle().start_all_services()),
        );

        app.spawn(async move {
            let network_outbound = overwatch_handle
                .relay::<NetworkService<_, _, _>>()
                .await
                .unwrap();
            let mempool_outbound = overwatch_handle
                .relay::<MockMempoolService>()
                .await
                .unwrap();

            // subscribe to the mock content topic
            network_outbound
                .send(NetworkMsg::Process(MockBackendMessage::RelaySubscribe {
                    topic: MOCK_TX_CONTENT_TOPIC.content_topic_name.to_string(),
                }))
                .await
                .unwrap();

            // try to wait all ops to be stored in mempool
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let (mtx, mrx) = oneshot::channel();
                mempool_outbound
                    .send(MempoolMsg::View {
                        ancestor_hint: [0; 32].into(),
                        reply_channel: mtx,
                    })
                    .await
                    .unwrap();

                let items: HashSet<TxHash> = mrx.await.unwrap().map(|tx| tx.hash()).collect().await;

                if items.len() == exp_txns.len() {
                    assert_eq!(exp_txns, items);
                    exist.store(true, Ordering::SeqCst);
                    break;
                }
            }
        });

        while !exist2.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(200));
        }

        drop(app.runtime().handle().block_on(app.handle().shutdown()));
        app.blocking_wait_finished()
            .expect("No service should panic");

        let recovery_data = load_recovery_data(rocksdb::RocksBackendSettings {
            db_path: temp_dir.path().join("test_db"),
            read_only: false,
            column_family: None,
        })
        .expect("Should load recovery data from storage.");
        let recovery_settings = TxMempoolSettings {
            pool: default_settings(),
            network_adapter: (),
            seen_items_subscription_channel_size: 64.try_into().unwrap(),
            recovery_data,
        };
        let recovered_state =
            <MockRecoveryBackend as RecoveryBackendTrait<RuntimeServiceId>>::load_state(
                &recovery_settings,
            )
            .expect("Should not fail to load the state.")
            .expect("Recovery state should exist.");
        assert_eq!(recovered_state.pool().unwrap().pending_items.len(), 2);
        assert!(recovered_state.pool().unwrap().last_item_timestamp > 0);
    });
}

/// One lookup covers all the prefixes it's given, a repeated one included.
#[test]
fn a_prefix_lookup_returns_each_match_once() {
    run_with_mock_pool_node(Vec::new(), |settings, _temp_dir| {
        let app = OverwatchRunner::<MockPoolNode>::run(settings, None)
            .map_err(|e| eprintln!("Error encountered: {e}"))
            .unwrap();
        drop(
            app.runtime()
                .handle()
                .block_on(app.handle().start_all_services()),
        );
        let mempool_outbound = app
            .runtime()
            .handle()
            .block_on(async { app.handle().relay::<MockMempoolService>().await.unwrap() });

        let (first, second) = (tx("first"), tx("second"));
        for tx in [&first, &second] {
            app.runtime()
                .handle()
                .block_on(add_tx(&mempool_outbound, tx.clone()))
                .expect("tx should be added");
        }

        let prefixes = vec![
            first.hash().key_prefix(),
            second.hash().key_prefix(),
            first.hash().key_prefix(),
        ];
        let mut found = app
            .runtime()
            .handle()
            .block_on(txs_by_prefixes(&mempool_outbound, prefixes))
            .iter()
            .map(Ops::hash)
            .collect::<Vec<_>>();
        found.sort_unstable();
        let mut expected = vec![first.hash(), second.hash()];
        expected.sort_unstable();
        assert_eq!(found, expected);
    });
}

/// The prefix index is derived state, so the risk is that it drifts out of
/// sync with the pending set. These drive the real service message end to end:
/// index lookup, storage fetch, stream.
#[test]
fn prefix_lookup_tracks_pending_and_removed_txs() {
    run_with_mock_pool_node(Vec::new(), |settings, _temp_dir| {
        let app = OverwatchRunner::<MockPoolNode>::run(settings, None)
            .map_err(|e| eprintln!("Error encountered: {e}"))
            .unwrap();

        drop(
            app.runtime()
                .handle()
                .block_on(app.handle().start_all_services()),
        );

        let mempool_outbound = app
            .runtime()
            .handle()
            .block_on(async { app.handle().relay::<MockMempoolService>().await.unwrap() });

        let tx = tx("indexed");
        let prefix = tx.hash().key_prefix();

        // Unknown prefix resolves to nothing.
        assert!(
            app.runtime()
                .handle()
                .block_on(txs_by_prefix(&mempool_outbound, prefix))
                .is_empty(),
            "a prefix with no transaction must resolve to no candidates"
        );

        app.runtime()
            .handle()
            .block_on(add_tx(&mempool_outbound, tx.clone()))
            .expect("tx should be added");

        assert_eq!(
            app.runtime()
                .handle()
                .block_on(txs_by_prefix(&mempool_outbound, prefix)),
            vec![tx.clone()],
            "an added transaction must be reachable through its hash prefix"
        );

        // A prefix that no transaction carries stays empty.
        let absent = TxHashPrefix([0xFFu8; _]);
        if absent != prefix {
            assert!(
                app.runtime()
                    .handle()
                    .block_on(txs_by_prefix(&mempool_outbound, absent))
                    .is_empty(),
                "an unrelated prefix must not pick up candidates"
            );
        }

        app.runtime().handle().block_on(async {
            mempool_outbound
                .send(MempoolMsg::Remove {
                    ids: vec![tx.hash()],
                })
                .await
                .unwrap();
        });

        // A removed transaction stays reachable during its grace period, so a
        // competing proposal that references it can still be reconstructed.
        assert_eq!(
            app.runtime()
                .handle()
                .block_on(txs_by_prefix(&mempool_outbound, prefix)),
            vec![tx],
            "a removed transaction must stay reachable through its prefix during its grace period"
        );

        drop(app.runtime().handle().block_on(app.handle().shutdown()));
        app.blocking_wait_finished()
            .expect("No service should panic");
    });
}

/// The pool drives the sweep from processed blocks, so an eviction test is a
/// sequence of block notifications around the claim's deadline.
async fn processed_block(pool: &mut InMemoryPool, slot: u64) {
    pool.on_processed_block(
        HeaderId::from([0xAB; 32]),
        Slot::from(slot),
        Slot::genesis(),
    )
    .await;
}

#[tokio::test]
async fn expired_claim_is_evicted_after_its_window_and_grace() {
    let anchor = HeaderId::from([1u8; 32]);
    let storage = InMemoryStorageAdapter::default().with_block(anchor, 100);
    let mut pool = InMemoryPool::new(pow_claim_settings(), Era::genesis(), storage);

    let claim = claim_tx(anchor);
    let claim_id = claim.hash();
    let plain = tx("plain");
    let plain_id = plain.hash();
    pool.add_item(claim_id, claim.clone())
        .await
        .expect("claim tx should be added");
    pool.add_item(plain_id, plain)
        .await
        .expect("plain tx should be added");

    // Accepted through slot 110, rejected from 111, evicted from 131.
    processed_block(&mut pool, 130).await;
    assert_eq!(pool.status(&[claim_id]), vec![Status::Pending]);

    processed_block(&mut pool, 131).await;
    assert_eq!(pool.status(&[claim_id]), vec![Status::Unknown]);
    assert_eq!(pool.status(&[plain_id]), vec![Status::Pending]);
    // An expired claim is released right away: no block can carry it anymore.
    assert_eq!(keys_with_prefix(&pool, claim_id), vec![]);
    assert_eq!(stored_items(&pool, claim_id).await, vec![]);
}

#[tokio::test]
async fn claim_that_arrives_expired_is_refused() {
    let anchor = HeaderId::from([1u8; 32]);
    let storage = InMemoryStorageAdapter::default().with_block(anchor, 100);
    let mut pool = InMemoryPool::new(pow_claim_settings(), Era::genesis(), storage);

    // The chain is already at the claim's deadline of slot 131.
    processed_block(&mut pool, 131).await;

    let claim = claim_tx(anchor);
    let claim_id = claim.hash();
    let error = pool
        .add_item(claim_id, claim)
        .await
        .expect_err("an expired claim must be refused");

    assert!(matches!(error, MempoolError::Expired));
    assert_eq!(pool.pending_item_count(), 0);
    assert_eq!(pool.status(&[claim_id]), vec![Status::Unknown]);
    assert!(pool.keys_by_prefix(&claim_id.key_prefix()).next().is_none());
    assert!(pool.save().pending_items.is_empty());

    let stored = pool
        .get_items_by_keys([claim_id])
        .await
        .expect("storage lookup should succeed")
        .collect::<Vec<_>>()
        .await;
    assert!(stored.is_empty(), "a refused claim must not reach storage");

    // One slot earlier it is still admitted, and then swept at the deadline.
    let storage = InMemoryStorageAdapter::default().with_block(anchor, 100);
    let mut pool = InMemoryPool::new(pow_claim_settings(), Era::genesis(), storage);
    processed_block(&mut pool, 130).await;
    pool.add_item(claim_id, claim_tx(anchor))
        .await
        .expect("a claim inside its grace must be admitted");
    assert_eq!(pool.status(&[claim_id]), vec![Status::Pending]);
    processed_block(&mut pool, 131).await;
    assert_eq!(pool.status(&[claim_id]), vec![Status::Unknown]);
}

#[tokio::test]
async fn claim_with_unknown_anchor_waits_for_its_block() {
    let anchor = HeaderId::from([1u8; 32]);
    let mut pool = InMemoryPool::new(
        pow_claim_settings(),
        Era::genesis(),
        InMemoryStorageAdapter::default(),
    );

    let claim = claim_tx(anchor);
    let claim_id = claim.hash();
    pool.add_item(claim_id, claim)
        .await
        .expect("claim tx should be added");

    // The chain is far past any plausible deadline, but the anchor is unknown.
    processed_block(&mut pool, 1_000).await;
    assert_eq!(pool.status(&[claim_id]), vec![Status::Pending]);

    // Once the anchor is processed its deadline resolves to slot 131, which
    // the chain already passed.
    pool.on_processed_block(anchor, Slot::from(100u64), Slot::genesis())
        .await;
    assert_eq!(pool.status(&[claim_id]), vec![Status::Unknown]);
}

/// A failed anchor lookup is logged and the claim parked, so the claims
/// whose anchors did resolve are still tracked and the failed one still
/// resolves once its block is reported processed.
#[tokio::test]
async fn failed_anchor_lookup_keeps_the_resolved_anchors() {
    let resolved = HeaderId::from([1u8; 32]);
    let failing = HeaderId::from([2u8; 32]);
    let storage = InMemoryStorageAdapter::default()
        .with_block(resolved, 100)
        .with_failing_block(failing);
    let mut pool = InMemoryPool::new(pow_claim_settings(), Era::genesis(), storage);

    let both = Ops::new(
        FORK_DIGEST,
        [
            Op::ClaimPowReward(ClaimPowRewardOp {
                block_hash: resolved.into(),
                ..ClaimPowRewardOp::sample()
            }),
            Op::ClaimPowReward(ClaimPowRewardOp {
                block_hash: failing.into(),
                ..ClaimPowRewardOp::sample()
            }),
        ],
    );
    let both_id = both.hash();
    let failing_only = claim_tx(failing);
    let failing_only_id = failing_only.hash();
    pool.add_item(both_id, both)
        .await
        .expect("a claim with a failed anchor lookup should still be added");
    pool.add_item(failing_only_id, failing_only)
        .await
        .expect("a claim with a failed anchor lookup should still be added");

    // The resolved anchor keeps its deadline of slot 131; the other claim
    // has no deadline until its block is processed.
    processed_block(&mut pool, 130).await;
    assert_eq!(
        pool.status(&[both_id, failing_only_id]),
        vec![Status::Pending, Status::Pending]
    );
    processed_block(&mut pool, 131).await;
    assert_eq!(
        pool.status(&[both_id, failing_only_id]),
        vec![Status::Unknown, Status::Pending]
    );
    processed_block(&mut pool, 1_000).await;
    assert_eq!(pool.status(&[failing_only_id]), vec![Status::Pending]);

    pool.on_processed_block(failing, Slot::from(100u64), Slot::genesis())
        .await;
    assert_eq!(pool.status(&[failing_only_id]), vec![Status::Unknown]);
}

/// A claim recovered from a restart expires at its deadline like any other.
#[tokio::test]
async fn recovered_claim_expires_at_its_deadline() {
    let anchor = HeaderId::from([1u8; 32]);
    let storage = InMemoryStorageAdapter::default().with_block(anchor, 100);
    let mut pool = InMemoryPool::new(pow_claim_settings(), Era::genesis(), storage.clone());
    let claim = claim_tx(anchor);
    let claim_id = claim.hash();
    pool.add_item(claim_id, claim)
        .await
        .expect("claim tx should be added");

    let mut pool =
        InMemoryPool::recover(pow_claim_settings(), Era::genesis(), pool.save(), storage).await;

    // The claim's deadline is slot 131.
    processed_block(&mut pool, 130).await;
    assert_eq!(pool.status(&[claim_id]), vec![Status::Pending]);
    processed_block(&mut pool, 131).await;
    assert_eq!(pool.status(&[claim_id]), vec![Status::Unknown]);
}

#[tokio::test]
async fn claim_eviction_is_disabled_without_settings() {
    let anchor = HeaderId::from([1u8; 32]);
    let storage = InMemoryStorageAdapter::default().with_block(anchor, 0);
    let mut pool = InMemoryPool::new(no_eviction_settings(), Era::genesis(), storage);

    let claim = claim_tx(anchor);
    let claim_id = claim.hash();
    pool.add_item(claim_id, claim)
        .await
        .expect("claim tx should be added");

    processed_block(&mut pool, u64::MAX).await;
    assert_eq!(pool.status(&[claim_id]), vec![Status::Pending]);
}

/// A retired claim stays resolvable until its deadline, and is released then:
/// no block can carry it anymore.
#[tokio::test]
async fn retired_claim_is_released_at_its_deadline() {
    for included in [false, true] {
        let anchor = HeaderId::from([1u8; 32]);
        let storage = InMemoryStorageAdapter::default().with_block(anchor, 100);
        let mut pool = InMemoryPool::new(pow_claim_settings(), Era::genesis(), storage);

        let claim = claim_tx(anchor);
        let claim_id = claim.hash();
        pool.add_item(claim_id, claim)
            .await
            .expect("claim tx should be added");
        if included {
            pool.on_canonical_chain_updated(
                HashMap::from([(claim_id, Slot::from(105u64))]),
                vec![],
            )
            .await;
        } else {
            pool.remove(&[claim_id]).await;
        }

        // The claim's deadline is slot 131.
        processed_block(&mut pool, 130).await;
        assert_eq!(keys_with_prefix(&pool, claim_id), vec![claim_id]);

        processed_block(&mut pool, 131).await;
        assert_eq!(keys_with_prefix(&pool, claim_id), vec![]);
        assert_eq!(stored_items(&pool, claim_id).await, vec![]);
        let state = pool.save();
        assert!(!state.removed_items.contains_key(&claim_id));
        assert!(!state.included_in_canonical.contains_key(&claim_id));
    }
}
