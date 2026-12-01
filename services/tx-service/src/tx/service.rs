/// Re-export for `OpenAPI`
#[cfg(feature = "openapi")]
pub mod openapi {
    pub use crate::backend::Status;
}

use std::{
    collections::{HashMap, VecDeque},
    fmt::{Debug, Display},
    marker::PhantomData,
    pin::Pin,
};

use futures::{StreamExt as _, future, stream::FuturesOrdered};
use lb_core::{
    block::TxInBlock,
    mantle::{traits::Hashable, transactions::hash::PrefixedKey},
};
use lb_cryptarchia_engine::Slot;
use lb_log_targets::mempool;
use lb_network_service::NetworkService;
use lb_services_utils::{
    overwatch::{RecoveryOperator, recovery::operators::RecoveryBackend as RecoveryBackendTrait},
    wait_until_services_are_ready,
};
use lb_storage_service::{StorageService, recovery::StorageRecoveryBackend};
use lb_time_service::{EraEvent, EraEventStream, TimeService, api::TimeServiceApi};
use lb_utils::tokio::task::spawn;
use overwatch::{
    OpaqueServiceResourcesHandle,
    services::{AsServiceId, ServiceCore, ServiceData},
};
use tokio::sync::{broadcast, oneshot};

use crate::{
    MempoolMetrics, MempoolMsg, TxsWithCommonPrefix,
    backend::{
        self, MemPool as MemPoolTrait, MempoolError, QueuedWrite, RecoverableMempool, WriteReply,
    },
    network::NetworkAdapter as NetworkAdapterTrait,
    storage::MempoolStorageAdapter,
    tx::{settings::TxMempoolSettings, state::TxMempoolState},
};

const LOG_TARGET: &str = mempool::SERVICE;

type AddReply = oneshot::Sender<Result<(), MempoolError>>;

struct LocalAdd<Key, Item> {
    key: Key,
    item: Item,
    reply: AddReply,
}

struct PendingWrite<Key, Item> {
    write: QueuedWrite<Key>,
    add_replies: Vec<AddReply>,
    local_item: Option<Item>,
}

/// The storage writes the pool has queued whose results are still to come.
///
/// Storage answers writes in the order it took them, so the next result
/// always belongs to the write at the front of `queued`.
struct QueuedWrites<Key, Item> {
    queued: VecDeque<PendingWrite<Key, Item>>,
    results: FuturesOrdered<WriteReply>,
}

impl<Key: PartialEq, Item> QueuedWrites<Key, Item> {
    fn new() -> Self {
        Self {
            queued: VecDeque::new(),
            results: FuturesOrdered::new(),
        }
    }

    /// Take over the writes the pool queued.
    fn collect(&mut self, writes: Vec<(QueuedWrite<Key>, WriteReply)>) {
        for (write, result) in writes {
            self.queued.push_back(PendingWrite {
                write,
                add_replies: Vec::new(),
                local_item: None,
            });
            self.results.push_back(result);
        }
    }

    fn settle_next(&mut self) -> PendingWrite<Key, Item> {
        self.queued
            .pop_front()
            .expect("A result always belongs to a queued write.")
    }

    fn latest_store(&mut self, key: &Key) -> Option<&mut PendingWrite<Key, Item>> {
        self.queued.iter_mut().rev().find(
            |pending| matches!(&pending.write, QueuedWrite::Store(queued_key) if queued_key == key),
        )
    }

    fn has_newer_store(&mut self, write: &QueuedWrite<Key>) -> bool {
        matches!(write, QueuedWrite::Store(key) if self.latest_store(key).is_some())
    }
}

type MempoolStateUpdater<Pool, NetworkAdapter, RuntimeServiceId> =
    overwatch::services::state::StateUpdater<
        Option<
            TxMempoolState<
                <Pool as RecoverableMempool>::RecoveryState,
                <Pool as MemPoolTrait>::Settings,
                <NetworkAdapter as NetworkAdapterTrait<RuntimeServiceId>>::Settings,
            >,
        >,
    >;

type TxMempoolRecoveryState<Pool, NetworkAdapter, RuntimeServiceId> = TxMempoolState<
    <Pool as RecoverableMempool>::RecoveryState,
    <Pool as MemPoolTrait>::Settings,
    <NetworkAdapter as NetworkAdapterTrait<RuntimeServiceId>>::Settings,
>;

type TxMempoolRecoverySettings<Pool, NetworkAdapter, RuntimeServiceId> = TxMempoolSettings<
    <Pool as MemPoolTrait>::Settings,
    <NetworkAdapter as NetworkAdapterTrait<RuntimeServiceId>>::Settings,
>;

type TxMempoolRecoveryBackend<Pool, NetworkAdapter, RuntimeServiceId> = StorageRecoveryBackend<
    TxMempoolRecoveryState<Pool, NetworkAdapter, RuntimeServiceId>,
    TxMempoolRecoverySettings<Pool, NetworkAdapter, RuntimeServiceId>,
    RuntimeServiceId,
>;

/// A tx mempool service that stores recovery state in its storage backend.
pub type TxMempoolService<
    MempoolNetworkAdapter,
    Pool,
    StorageAdapter,
    TimeBackend,
    RuntimeServiceId,
> = GenericTxMempoolService<
    Pool,
    MempoolNetworkAdapter,
    TxMempoolRecoveryBackend<Pool, MempoolNetworkAdapter, RuntimeServiceId>,
    StorageAdapter,
    TimeBackend,
    RuntimeServiceId,
>;

/// A generic tx mempool service which wraps around a mempool, a network
/// adapter, and a recovery backend.
///
/// `TimeBackend` is the backend of the time service whose eras the mempool and
/// the network service follow.
pub struct GenericTxMempoolService<
    Pool,
    NetworkAdapter,
    RecoveryBackend,
    StorageAdapter,
    TimeBackend,
    RuntimeServiceId,
> where
    Pool: MemPoolTrait<Storage = StorageAdapter> + RecoverableMempool + Send + Sync,
    Pool::Key: PrefixedKey,
    StorageAdapter: MempoolStorageAdapter<RuntimeServiceId> + Clone + Send + Sync,
    <Pool as MemPoolTrait>::Settings: Clone,
    NetworkAdapter: NetworkAdapterTrait<RuntimeServiceId> + Send + Sync,
    NetworkAdapter::Settings: Clone,
    RecoveryBackend: RecoveryBackendTrait<RuntimeServiceId> + Send + Sync,
{
    service_resources_handle: OpaqueServiceResourcesHandle<Self, RuntimeServiceId>,
    initial_state: <Self as ServiceData>::State,
    _phantom: PhantomData<(Pool, NetworkAdapter, RecoveryBackend, StorageAdapter)>,
}

impl<Pool, NetworkAdapter, RecoveryBackend, StorageAdapter, TimeBackend, RuntimeServiceId>
    GenericTxMempoolService<
        Pool,
        NetworkAdapter,
        RecoveryBackend,
        StorageAdapter,
        TimeBackend,
        RuntimeServiceId,
    >
where
    Pool: MemPoolTrait<Storage = StorageAdapter> + RecoverableMempool + Send + Sync,
    Pool::Key: PrefixedKey,
    StorageAdapter: MempoolStorageAdapter<RuntimeServiceId> + Clone + Send + Sync,
    <Pool as MemPoolTrait>::Settings: Clone,
    NetworkAdapter: NetworkAdapterTrait<RuntimeServiceId> + Send + Sync,
    NetworkAdapter::Settings: Clone,
    RecoveryBackend: RecoveryBackendTrait<RuntimeServiceId> + Send + Sync,
{
    pub const fn new(
        service_resources_handle: OpaqueServiceResourcesHandle<Self, RuntimeServiceId>,
        initial_state: <Self as ServiceData>::State,
    ) -> Self {
        Self {
            service_resources_handle,
            initial_state,
            _phantom: PhantomData,
        }
    }
}

impl<Pool, NetworkAdapter, RecoveryBackend, StorageAdapter, TimeBackend, RuntimeServiceId>
    ServiceData
    for GenericTxMempoolService<
        Pool,
        NetworkAdapter,
        RecoveryBackend,
        StorageAdapter,
        TimeBackend,
        RuntimeServiceId,
    >
where
    Pool: MemPoolTrait<Storage = StorageAdapter> + RecoverableMempool + Send + Sync,
    Pool::Key: PrefixedKey,
    StorageAdapter: MempoolStorageAdapter<RuntimeServiceId> + Clone + Send + Sync,
    <Pool as MemPoolTrait>::Settings: Clone,
    NetworkAdapter: NetworkAdapterTrait<RuntimeServiceId> + Send + Sync,
    NetworkAdapter::Settings: Clone,
    RecoveryBackend: RecoveryBackendTrait<RuntimeServiceId> + Send + Sync,
{
    type Settings = TxMempoolSettings<<Pool as MemPoolTrait>::Settings, NetworkAdapter::Settings>;
    type State = TxMempoolState<
        <Pool as RecoverableMempool>::RecoveryState,
        <Pool as MemPoolTrait>::Settings,
        NetworkAdapter::Settings,
    >;
    type StateOperator = RecoveryOperator<RecoveryBackend>;
    type Message = MempoolMsg<Pool::BlockId, Pool::Item, Pool::Item, Pool::Key>;
}

#[async_trait::async_trait]
impl<Pool, NetworkAdapter, RecoveryBackend, StorageAdapter, TimeBackend, RuntimeServiceId>
    ServiceCore<RuntimeServiceId>
    for GenericTxMempoolService<
        Pool,
        NetworkAdapter,
        RecoveryBackend,
        StorageAdapter,
        TimeBackend,
        RuntimeServiceId,
    >
where
    Pool: MemPoolTrait<Storage = StorageAdapter> + RecoverableMempool + Send + Sync,
    StorageAdapter: MempoolStorageAdapter<RuntimeServiceId> + Clone + Send + Sync,
    <Pool as RecoverableMempool>::RecoveryState: Debug + Send + Sync,
    Pool::Item: Hashable<Hash = Pool::Key> + Clone + Send + 'static,
    Pool::Key: PrefixedKey<Prefix: Send + Sync>,
    Pool::Settings: Clone + Sync + Send,
    NetworkAdapter: NetworkAdapterTrait<RuntimeServiceId, Payload = Pool::Item, Key = Pool::Key>
        + Clone
        + Send
        + Sync
        + 'static,
    NetworkAdapter::Settings: Clone + Send + Sync + 'static,
    RecoveryBackend: RecoveryBackendTrait<RuntimeServiceId> + Send + Sync,
    TimeBackend: lb_time_service::backends::TimeBackend,
    RuntimeServiceId: Display
        + Debug
        + Clone
        + Sync
        + Send
        + 'static
        + AsServiceId<Self>
        + AsServiceId<NetworkService<NetworkAdapter::Backend, TimeBackend, RuntimeServiceId>>
        + AsServiceId<StorageService<RuntimeServiceId>>
        + AsServiceId<TimeService<TimeBackend, RuntimeServiceId>>,
{
    fn init(
        service_resources_handle: OpaqueServiceResourcesHandle<Self, RuntimeServiceId>,
        initial_state: Self::State,
    ) -> Result<Self, overwatch::DynError> {
        tracing::trace!(
            target: LOG_TARGET,
            "Initializing TxMempoolService with initial state {:#?}",
            initial_state.pool
        );
        Ok(Self::new(service_resources_handle, initial_state))
    }

    async fn run(mut self) -> Result<(), overwatch::DynError> {
        let settings_handle = &self.service_resources_handle.settings_handle;
        let settings = settings_handle.notifier().get_updated_settings();

        let overwatch_handle = &self.service_resources_handle.overwatch_handle;

        // The pool, its storage and the network adapter start in the era the
        // clock is in, and follow the eras the clock enters after it.
        wait_until_services_are_ready!(
            &overwatch_handle,
            None,
            TimeService<TimeBackend, RuntimeServiceId>
        )
        .await?;

        let (current_era, mut era_events) =
            TimeServiceApi::<TimeService<TimeBackend, RuntimeServiceId>>::new(overwatch_handle)
                .await?
                .subscribe_to_eras()
                .await?;

        let storage_relay = overwatch_handle
            .relay::<StorageService<RuntimeServiceId>>()
            .await
            .expect("Storage service relay should be available");

        let storage_adapter = <StorageAdapter as MempoolStorageAdapter<RuntimeServiceId>>::new(
            current_era,
            storage_relay,
        );

        let pool_state = self.initial_state.pool.take();

        let mut pool = match pool_state {
            None => {
                <Pool as MemPoolTrait>::new(settings.pool.clone(), current_era, storage_adapter)
            }
            Some(recovered_pool_state) => {
                <Pool as RecoverableMempool>::recover(
                    settings.pool.clone(),
                    current_era,
                    recovered_pool_state,
                    storage_adapter,
                )
                .await
            }
        };

        let network_service_relay = overwatch_handle
            .relay::<NetworkService<_, _, _>>()
            .await
            .expect("Relay connection with NetworkService should succeed");

        let mut network_adapter = NetworkAdapter::new(
            settings_handle
                .notifier()
                .get_updated_settings()
                .network_adapter,
            current_era,
            network_service_relay,
        )
        .await;
        // Queue for network messages
        let mut network_items = network_adapter.payload_stream().await;

        self.service_resources_handle.status_updater.notify_ready();
        tracing::info!(
            target: LOG_TARGET,
            "Service '{}' is ready.",
            <RuntimeServiceId as AsServiceId<Self>>::SERVICE_ID
        );

        wait_until_services_are_ready!(
            &overwatch_handle,
            None,
            NetworkService<_, _, _>
        )
        .await?;

        let (accepted_items_channel_sender, _) =
            broadcast::channel(settings.seen_items_subscription_channel_size.get());

        self.run_event_loop(
            &mut pool,
            &mut network_adapter,
            &mut network_items,
            &mut era_events,
            &accepted_items_channel_sender,
        )
        .await
    }
}

impl<Pool, NetworkAdapter, RecoveryBackend, StorageAdapter, TimeBackend, RuntimeServiceId>
    GenericTxMempoolService<
        Pool,
        NetworkAdapter,
        RecoveryBackend,
        StorageAdapter,
        TimeBackend,
        RuntimeServiceId,
    >
where
    Pool: MemPoolTrait<Storage = StorageAdapter> + RecoverableMempool + Send + Sync,
    StorageAdapter: MempoolStorageAdapter<RuntimeServiceId> + Clone + Send + Sync,
    Pool::Item: Hashable<Hash = Pool::Key> + Clone + Send + 'static,
    Pool::Key: PrefixedKey<Prefix: Send + Sync>,
    Pool::Settings: Clone,
    NetworkAdapter:
        NetworkAdapterTrait<RuntimeServiceId, Payload = Pool::Item> + Clone + Send + Sync + 'static,
    NetworkAdapter::Settings: Clone + Send + 'static,
    RecoveryBackend: RecoveryBackendTrait<RuntimeServiceId> + Send + Sync,
    RuntimeServiceId: 'static,
{
    async fn run_event_loop(
        &mut self,
        pool: &mut Pool,
        network_adapter: &mut NetworkAdapter,
        network_items: &mut Box<dyn futures::Stream<Item = (Pool::Key, Pool::Item)> + Unpin + Send>,
        era_events: &mut EraEventStream,
        accepted_items_channel_sender: &broadcast::Sender<Pool::Item>,
    ) -> Result<(), overwatch::DynError>
    where
        Pool::Settings: Send + Sync,
        NetworkAdapter::Settings: Send + Sync,
    {
        let mut queued_writes = QueuedWrites::new();

        loop {
            let add_reply = match next_event(
                era_events,
                &mut self.service_resources_handle.inbound_relay,
                network_items,
                &mut queued_writes.results,
            )
            .await
            {
                Event::Era(era_event) => {
                    Self::handle_era_event(pool, network_adapter, era_event).await;
                    None
                }
                Event::WriteResult(result) => {
                    Self::handle_write_result(
                        pool,
                        &mut queued_writes,
                        result,
                        &self.service_resources_handle.state_updater,
                        network_adapter,
                        accepted_items_channel_sender,
                    );
                    None
                }
                Event::Inbound(Inbound::Relay(relay_msg)) => {
                    let state_updater = self.service_resources_handle.state_updater.clone();
                    Self::handle_mempool_message(
                        pool,
                        relay_msg,
                        state_updater,
                        accepted_items_channel_sender,
                    )
                    .await
                }
                Event::Inbound(Inbound::Network(key, item)) => {
                    Self::handle_network_item(
                        pool,
                        key,
                        item,
                        &self.service_resources_handle.state_updater,
                        accepted_items_channel_sender,
                    )
                    .await;
                    None
                }
            };

            queued_writes.collect(pool.take_queued_writes());

            if let Some(LocalAdd { key, item, reply }) = add_reply {
                if let Some(store) = queued_writes.latest_store(&key) {
                    store.local_item.get_or_insert(item);
                    store.add_replies.push(reply);
                } else {
                    Self::publish_local_add(item, network_adapter, accepted_items_channel_sender);
                    Self::reply_to_add(reply, Ok(()));
                }
            }
        }
    }

    /// Storage answered the write at the front of `queued_writes`.
    fn handle_write_result(
        pool: &mut Pool,
        queued_writes: &mut QueuedWrites<Pool::Key, Pool::Item>,
        result: Result<(), MempoolError>,
        state_updater: &MempoolStateUpdater<Pool, NetworkAdapter, RuntimeServiceId>,
        network_adapter: &NetworkAdapter,
        accepted_items_channel_sender: &broadcast::Sender<Pool::Item>,
    ) {
        let PendingWrite {
            write,
            add_replies,
            local_item,
        } = queued_writes.settle_next();
        let Err(error) = result else {
            // A later admission owns publication of the same transaction. A
            // released transaction can still receive its own store result.
            if let Some(item) = local_item
                && let QueuedWrite::Store(key) = &write
                && !queued_writes.has_newer_store(&write)
                && pool.status(std::slice::from_ref(key)) != [backend::Status::Unknown]
            {
                Self::publish_local_add(item, network_adapter, accepted_items_channel_sender);
            }

            for reply in add_replies {
                Self::reply_to_add(reply, Ok(()));
            }
            return;
        };

        tracing::warn!(target: LOG_TARGET, "Storage failed a write of the mempool: {error}");

        // A newer store decides the pool state, but each write answers its own
        // callers.
        if !queued_writes.has_newer_store(&write) {
            pool.on_write_failed(&write);
            state_updater.update(Some(<Pool as RecoverableMempool>::save(pool).into()));
        }

        let reason = match error {
            MempoolError::StorageError(reason) => reason,
            error => error.to_string(),
        };
        for reply in add_replies {
            Self::reply_to_add(reply, Err(MempoolError::StorageError(reason.clone())));
        }
    }

    async fn handle_era_event(
        pool: &mut Pool,
        network_adapter: &mut NetworkAdapter,
        era_event: EraEvent,
    ) {
        match era_event {
            EraEvent::NewEra { era, .. } => {
                pool.rotate_era(era).await;
                network_adapter.rotate_era(era).await;
            }
            EraEvent::TransitionPeriodExpired(transition_end) => {
                pool.complete_era_transition(transition_end.era()).await;
                network_adapter
                    .complete_era_transition(transition_end.era())
                    .await;
            }
        }
    }

    async fn handle_mempool_message(
        pool: &mut Pool,
        message: MempoolMsg<Pool::BlockId, Pool::Item, Pool::Item, Pool::Key>,
        state_updater: MempoolStateUpdater<Pool, NetworkAdapter, RuntimeServiceId>,
        accepted_items_channel_sender: &broadcast::Sender<Pool::Item>,
    ) -> Option<LocalAdd<Pool::Key, Pool::Item>>
    where
        Pool::Settings: Send + Sync,
        NetworkAdapter::Settings: Send + Sync,
    {
        match message {
            MempoolMsg::Add {
                payload,
                key,
                reply_channel,
            } => {
                return Self::handle_add_message(pool, key, payload, reply_channel, state_updater)
                    .await;
            }
            MempoolMsg::View {
                ancestor_hint,
                reply_channel,
            } => {
                Self::handle_view_message(pool, ancestor_hint, reply_channel).await;
            }
            MempoolMsg::GetTransactionsByPrefix {
                prefix,
                reply_channel,
            } => {
                let result = Self::get_transactions_by_prefix(pool, &prefix).await;

                if let Err(_e) = reply_channel.send(result) {
                    tracing::debug!(target: LOG_TARGET, "Failed to send prefix lookup reply");
                }
            }
            MempoolMsg::Remove { ids } => {
                pool.remove(&ids).await;
                state_updater.update(Some(<Pool as RecoverableMempool>::save(pool).into()));
            }
            MempoolMsg::CanonicalChainUpdated { entered, reorged } => {
                Self::handle_canonical_chain_updated_message(
                    pool,
                    entered,
                    reorged,
                    &state_updater,
                    accepted_items_channel_sender,
                )
                .await;
            }
            MempoolMsg::ProcessedBlock {
                block_id,
                slot,
                lib_slot,
            } => {
                pool.on_processed_block(block_id, slot, lib_slot).await;
                state_updater.update(Some(<Pool as RecoverableMempool>::save(pool).into()));
            }
            MempoolMsg::Metrics { reply_channel } => {
                Self::handle_metrics_message(pool, reply_channel);
            }
            MempoolMsg::Status {
                items,
                reply_channel,
            } => {
                Self::handle_status_message(pool, &items, reply_channel);
            }
            MempoolMsg::SubscribeToAccepted { reply_channel } => {
                if reply_channel
                    .send(accepted_items_channel_sender.subscribe())
                    .is_err()
                {
                    tracing::warn!(target: LOG_TARGET, "Subscriber hung up before it could be given the accepted-item stream.");
                }
            }
        }

        None
    }

    async fn handle_canonical_chain_updated_message(
        pool: &mut Pool,
        entered: HashMap<Pool::Key, Slot>,
        reorged: Vec<TxInBlock<Pool::Item>>,
        state_updater: &MempoolStateUpdater<Pool, NetworkAdapter, RuntimeServiceId>,
        accepted_items_channel_sender: &broadcast::Sender<Pool::Item>,
    ) where
        Pool::Settings: Send + Sync,
        NetworkAdapter::Settings: Send + Sync,
    {
        let readmitted = pool.on_canonical_chain_updated(entered, reorged).await;
        state_updater.update(Some(<Pool as RecoverableMempool>::save(pool).into()));

        // Txs admitted again after a reorg are not broadcast: every node
        // re-admits them from its own copy of the displaced blocks.
        for item in readmitted {
            Self::notify_about_accepted_item(accepted_items_channel_sender, item);
        }
    }

    async fn handle_add_message(
        pool: &mut Pool,
        key: Pool::Key,
        item: Pool::Item,
        reply_channel: AddReply,
        state_updater: MempoolStateUpdater<Pool, NetworkAdapter, RuntimeServiceId>,
    ) -> Option<LocalAdd<Pool::Key, Pool::Item>>
    where
        Pool::Settings: Send + Sync,
        NetworkAdapter::Settings: Send + Sync,
    {
        match pool.add_item(key.clone(), item.clone()).await {
            Ok(()) => {
                state_updater.update(Some(<Pool as RecoverableMempool>::save(pool).into()));
            }
            Err(MempoolError::ExistingItem) => {}
            Err(e) => {
                tracing::debug!(target: LOG_TARGET, "Could not add item to the pool: {e}");
                Self::reply_to_add(reply_channel, Err(e));
                return None;
            }
        }

        Some(LocalAdd {
            key,
            item,
            reply: reply_channel,
        })
    }

    async fn handle_view_message(
        pool: &Pool,
        ancestor_hint: Pool::BlockId,
        reply_channel: oneshot::Sender<Pin<Box<dyn futures::Stream<Item = Pool::Item> + Send>>>,
    ) {
        let pending_items = pool.pending_item_count();
        tracing::trace!(target: LOG_TARGET, pending_items, "Handling mempool View message");

        let items = pool
            .view(ancestor_hint)
            .await
            .unwrap_or_else(|_| Box::pin(futures::stream::iter(Vec::new())));

        if let Err(_e) = reply_channel.send(Box::pin(items)) {
            tracing::debug!(target: LOG_TARGET, "Failed to send view reply");
        }
    }

    fn handle_metrics_message(pool: &Pool, reply_channel: oneshot::Sender<MempoolMetrics>) {
        let info = MempoolMetrics {
            pending_items: pool.pending_item_count(),
            last_item_timestamp: pool.last_item_timestamp(),
        };

        if let Err(_e) = reply_channel.send(info) {
            tracing::debug!(target: LOG_TARGET, "Failed to send metrics reply");
        }
    }

    fn handle_status_message(
        pool: &Pool,
        items: &[Pool::Key],
        reply_channel: oneshot::Sender<Vec<backend::Status>>,
    ) {
        let statuses = pool.status(items);

        if let Err(_e) = reply_channel.send(statuses) {
            tracing::debug!(target: LOG_TARGET, "Failed to send status reply");
        }
    }

    /// Every transaction whose hash starts with `prefix`.
    ///
    /// The prefix index is consulted first, so the storage round-trip only
    /// covers keys that actually match. No policy is applied here: what a
    /// non-unique match means is a consensus question, so it belongs to the
    /// caller.
    async fn get_transactions_by_prefix(
        pool: &Pool,
        prefix: &<Pool::Key as PrefixedKey>::Prefix,
    ) -> Result<TxsWithCommonPrefix<Pool::Item>, MempoolError> {
        let keys: Vec<Pool::Key> = pool.keys_by_prefix(prefix).cloned().collect();

        pool.get_items_by_keys(keys)
            .await
            .map_err(|e| MempoolError::StorageError(format!("Failed to get items by keys: {e:?}")))
    }

    fn reply_to_add(reply_channel: AddReply, result: Result<(), MempoolError>) {
        if let Err(e) = reply_channel.send(result) {
            tracing::debug!(target: LOG_TARGET, "Failed to send add reply: {:?}", e);
        }
    }

    fn publish_local_add(
        item: Pool::Item,
        network_adapter: &NetworkAdapter,
        accepted_items_channel_sender: &broadcast::Sender<Pool::Item>,
    ) {
        Self::notify_about_accepted_item(accepted_items_channel_sender, item.clone());

        // Re-gossip local duplicates so leaders can pick them up.
        let network_adapter = network_adapter.clone();
        spawn("logos/mempool/transaction-broadcast", async move {
            network_adapter.send(item).await;
        });
    }

    fn notify_about_accepted_item(
        accepted_items_channel_sender: &broadcast::Sender<Pool::Item>,
        item: Pool::Item,
    ) {
        if accepted_items_channel_sender.receiver_count() > 0 {
            drop(accepted_items_channel_sender.send(item));
        }
    }

    async fn handle_network_item(
        pool: &mut Pool,
        key: Pool::Key,
        item: Pool::Item,
        state_updater: &MempoolStateUpdater<Pool, NetworkAdapter, RuntimeServiceId>,
        accepted_items_channel_sender: &broadcast::Sender<Pool::Item>,
    ) where
        Pool::Settings: Send + Sync,
        NetworkAdapter::Settings: Send + Sync,
    {
        let accepted_item = item.clone();
        if let Err(e) = pool.add_item(key, item).await {
            Self::handle_network_add_error(e);
            return;
        }
        Self::notify_about_accepted_item(accepted_items_channel_sender, accepted_item);

        tracing::trace!(
            target: LOG_TARGET,
            {
                counter.tx_mempool_pending_items = pool.pending_item_count(),
            },
            "mempool pending items updated"
        );

        state_updater.update(Some(<Pool as RecoverableMempool>::save(pool).into()));
    }

    fn handle_network_add_error(error: MempoolError) {
        match error {
            MempoolError::ExistingItem => {
                tracing::trace!(
                    target: LOG_TARGET,
                    "network item already exists in the mempool"
                );
            }
            MempoolError::Expired => {
                tracing::trace!(
                    target: LOG_TARGET,
                    "network item can no longer be included in a block"
                );
            }
            err => {
                tracing::debug!(
                    target: LOG_TARGET,
                    "could not add item to the pool due to: {err}"
                );
            }
        }
    }
}

/// An event of the mempool's event loop.
#[derive(Debug, PartialEq, Eq)]
enum Event<Msg, Key, Item, WriteResult> {
    Era(EraEvent),
    WriteResult(WriteResult),
    Inbound(Inbound<Msg, Key, Item>),
}

/// A relay message or network item reaching the mempool's event loop.
#[derive(Debug, PartialEq, Eq)]
enum Inbound<Msg, Key, Item> {
    Relay(Msg),
    Network(Key, Item),
}

/// The next event of the mempool's event loop.
///
/// An era event is returned before any relay message or network item, so as to
/// switch to a new era before processing them. It is safe to drain era events
/// first because they are not frequent.
///
/// The result of a storage write is returned before any relay message or
/// network item too, so that a failed write is undone before anything else
/// is handled.
async fn next_event<Msg, Key, Item, WriteResult>(
    era_events: &mut (impl futures::Stream<Item = EraEvent> + Unpin + ?Sized),
    inbound_relay: &mut (impl futures::Stream<Item = Msg> + Unpin + ?Sized),
    network_items: &mut (impl futures::Stream<Item = (Key, Item)> + Unpin + ?Sized),
    write_results: &mut (impl futures::Stream<Item = WriteResult> + Unpin + ?Sized),
) -> Event<Msg, Key, Item, WriteResult> {
    tokio::select! {
        biased; // to drain `era_events` first
        Some(era_event) = era_events.next() => Event::Era(era_event),
        Some(result) = write_results.next() => Event::WriteResult(result),
        inbound = next_inbound(inbound_relay, network_items) => Event::Inbound(inbound),
    }
}

/// The next relay message or network item, whichever arrives first, with no
/// priority between the two.
async fn next_inbound<Msg, Key, Item>(
    inbound_relay: &mut (impl futures::Stream<Item = Msg> + Unpin + ?Sized),
    network_items: &mut (impl futures::Stream<Item = (Key, Item)> + Unpin + ?Sized),
) -> Inbound<Msg, Key, Item> {
    tokio::select! {
        Some(msg) = inbound_relay.next() => Inbound::Relay(msg),
        Some((key, item)) = network_items.next() => Inbound::Network(key, item),
        // To avoid panic when both streams are closed, we await a pending future which never ends.
        else => future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use futures::{FutureExt as _, stream};
    use lb_time::Era;

    use super::*;

    fn new_era(era: u16) -> EraEvent {
        EraEvent::NewEra {
            era: Era::new(era),
            first_slot: Slot::from(u64::from(era) * 100),
        }
    }

    #[tokio::test]
    async fn every_arrived_era_event_comes_before_any_inbound() {
        // Era events must be read before any other inbound events.
        let num_era_events = 10usize;
        let mut era_events = stream::iter((1..=num_era_events as u16).map(new_era));
        let mut inbound_relay = stream::iter(["relay"]);
        let mut network_items = stream::iter([(1u8, "network")]);

        let mut write_results = stream::empty::<()>();

        let mut events = Vec::new();
        while let Some(event) = next_event(
            &mut era_events,
            &mut inbound_relay,
            &mut network_items,
            &mut write_results,
        )
        .now_or_never()
        {
            events.push(event);
        }

        assert_eq!(events.len(), num_era_events + 2);
        assert!(
            events[..num_era_events]
                .iter()
                .all(|event| matches!(event, Event::Era(_)))
        );
        assert!(
            events[num_era_events..]
                .iter()
                .all(|event| matches!(event, Event::Inbound(_)))
        );
    }

    #[tokio::test]
    async fn a_write_result_comes_after_era_events_and_before_any_inbound() {
        let mut era_events = stream::iter([new_era(1)]);
        let mut inbound_relay = stream::iter(["relay"]);
        let mut network_items = stream::iter([(1u8, "network")]);
        let mut write_results = stream::iter(["stored"]);

        let mut events = Vec::new();
        while let Some(event) = next_event(
            &mut era_events,
            &mut inbound_relay,
            &mut network_items,
            &mut write_results,
        )
        .now_or_never()
        {
            events.push(event);
        }

        assert_eq!(events.len(), 4);
        assert!(matches!(events[0], Event::Era(_)));
        assert_eq!(events[1], Event::WriteResult("stored"));
        assert!(
            events[2..]
                .iter()
                .all(|event| matches!(event, Event::Inbound(_)))
        );
    }

    #[test]
    fn the_last_queued_store_of_an_item_decides() {
        let stored = || -> WriteReply { Box::pin(future::ready(Ok(()))) };
        let mut writes = QueuedWrites::<u8, ()>::new();
        writes.collect(vec![(QueuedWrite::Store(1), stored())]);
        let (first_sender, mut first_reply) = oneshot::channel();
        writes
            .latest_store(&1)
            .unwrap()
            .add_replies
            .push(first_sender);

        writes.collect(vec![
            (QueuedWrite::Delete(vec![1]), stored()),
            (QueuedWrite::Store(2), stored()),
            (QueuedWrite::Store(1), stored()),
        ]);
        let (last_sender, mut last_reply) = oneshot::channel();
        writes
            .latest_store(&1)
            .unwrap()
            .add_replies
            .push(last_sender);

        let mut first = writes.settle_next();
        assert!(writes.has_newer_store(&first.write));
        first.add_replies.pop().unwrap().send(Ok(())).unwrap();
        first_reply.try_recv().unwrap().unwrap();
        assert!(matches!(
            last_reply.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));

        assert_eq!(writes.settle_next().write, QueuedWrite::Delete(vec![1]));
        assert_eq!(writes.settle_next().write, QueuedWrite::Store(2));

        let mut last = writes.settle_next();
        assert_eq!(last.write, QueuedWrite::Store(1));
        assert!(!writes.has_newer_store(&last.write));
        last.add_replies.pop().unwrap().send(Ok(())).unwrap();
        last_reply.try_recv().unwrap().unwrap();
    }
}
