/// Re-export for `OpenAPI`
#[cfg(feature = "openapi")]
pub mod openapi {
    pub use crate::backend::Status;
}

use std::{
    collections::{BTreeSet, HashMap},
    fmt::{Debug, Display},
    marker::PhantomData,
    mem,
    pin::Pin,
    time::Duration,
};

use futures::{StreamExt as _, future};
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
use tokio::{
    sync::{broadcast, oneshot},
    time::{MissedTickBehavior, interval},
};
use tokio_stream::wrappers::IntervalStream;

use crate::{
    MempoolMetrics, MempoolMsg, TxsByPrefix,
    backend::{self, MemPool as MemPoolTrait, MempoolError, QueuedWrite, RecoverableMempool},
    network::NetworkAdapter as NetworkAdapterTrait,
    storage::MempoolStorageAdapter,
    tx::{
        pending_writes::{AddReply, LocalAdds, PendingWrite, PendingWrites},
        settings::TxMempoolSettings,
        state::TxMempoolState,
    },
};

const LOG_TARGET: &str = mempool::SERVICE;

/// How often the pool releases what's due and persists its state, which take a
/// scan of the retired items and a copy of the pool: too much to do per
/// transaction.
///
/// A stop can therefore lose what the pool took in during the last interval:
/// Overwatch persists the last state it was given, then aborts the service
/// without notice, so there is no point at which to flush.
const HOUSEKEEPING_INTERVAL: Duration = Duration::from_millis(250);

struct LocalAdd<Key, Item> {
    key: Key,
    item: Item,
    reply: AddReply,
}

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
        let mut housekeeping_ticks = interval(HOUSEKEEPING_INTERVAL);
        housekeeping_ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut housekeeping_ticks = IntervalStream::new(housekeeping_ticks);
        let mut state_changed = false;
        let mut pending_writes = PendingWrites::new();

        loop {
            let local_add = match next_event(
                era_events,
                &mut housekeeping_ticks,
                &mut self.service_resources_handle.inbound_relay,
                network_items,
                &mut pending_writes.results,
            )
            .await
            {
                Event::Era(era_event) => {
                    Self::handle_era_event(pool, network_adapter, era_event).await;
                    None
                }
                Event::WriteResult(result) => {
                    state_changed |= Self::handle_write_result(
                        pool,
                        &mut pending_writes,
                        result,
                        network_adapter,
                        accepted_items_channel_sender,
                    );
                    None
                }
                Event::Housekeeping => {
                    state_changed |= pool.release_retained().await;
                    if mem::take(&mut state_changed) {
                        self.service_resources_handle
                            .state_updater
                            .update(Some(<Pool as RecoverableMempool>::save(pool).into()));
                    }
                    None
                }
                Event::Inbound(Inbound::Relay(relay_msg)) => {
                    Self::handle_mempool_message(
                        pool,
                        relay_msg,
                        &mut state_changed,
                        accepted_items_channel_sender,
                    )
                    .await
                }
                Event::Inbound(Inbound::Network(key, item)) => {
                    state_changed |=
                        Self::handle_network_item(pool, key, item, accepted_items_channel_sender)
                            .await;
                    None
                }
            };

            pending_writes.track(pool.take_queued_writes());

            if let Some(LocalAdd { key, item, reply }) = local_add {
                if let Some(store) = pending_writes.latest_store(&key) {
                    store
                        .local_adds
                        .entry(key)
                        .or_insert_with(|| LocalAdds {
                            item,
                            replies: Vec::new(),
                        })
                        .replies
                        .push(reply);
                } else {
                    // Re-gossip duplicates with no pending store.
                    Self::publish_local_add(item, network_adapter, accepted_items_channel_sender);
                    Self::reply_to_add(reply, Ok(()));
                }
            }
        }
    }

    fn handle_write_result(
        pool: &mut Pool,
        pending_writes: &mut PendingWrites<Pool::Key, Pool::Item>,
        result: Result<(), MempoolError>,
        network_adapter: &NetworkAdapter,
        accepted_items_channel_sender: &broadcast::Sender<Pool::Item>,
    ) -> bool {
        let PendingWrite {
            mut write,
            local_adds,
        } = pending_writes.settle_next();

        let Err(error) = result else {
            for (key, LocalAdds { item, replies }) in local_adds {
                // A later admission owns publication of this key.
                if !pending_writes.has_newer_store(&key)
                    && pool.status(&[key]) != [backend::Status::Unknown]
                {
                    Self::publish_local_add(item, network_adapter, accepted_items_channel_sender);
                }
                for reply in replies {
                    Self::reply_to_add(reply, Ok(()));
                }
            }
            return false;
        };

        tracing::warn!(target: LOG_TARGET, "Storage failed a write of the mempool: {error}");

        // A newer batch can supersede only some of the failed batch's keys.
        if let QueuedWrite::Store(keys) = &mut write {
            keys.retain(|key| !pending_writes.has_newer_store(key));
        }
        pool.on_write_failed(&write);

        let reason = match error {
            MempoolError::StorageError(reason) => reason,
            error => error.to_string(),
        };
        for adds in local_adds.into_values() {
            for reply in adds.replies {
                Self::reply_to_add(reply, Err(MempoolError::StorageError(reason.clone())));
            }
        }

        true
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
        state_changed: &mut bool,
        accepted_items_channel_sender: &broadcast::Sender<Pool::Item>,
    ) -> Option<LocalAdd<Pool::Key, Pool::Item>>
    where
        Pool::Settings: Send + Sync,
        NetworkAdapter::Settings: Send + Sync,
    {
        let changed = match message {
            MempoolMsg::Add {
                payload,
                key,
                reply_channel,
            } => {
                return Self::handle_add_message(pool, key, payload, reply_channel, state_changed)
                    .await;
            }
            MempoolMsg::View {
                ancestor_hint,
                reply_channel,
            } => {
                Self::handle_view_message(pool, ancestor_hint, reply_channel).await;
                false
            }
            MempoolMsg::GetTransactionsByPrefixes {
                prefixes,
                reply_channel,
            } => {
                let result = Self::get_transactions_by_prefixes(pool, &prefixes).await;

                if let Err(_e) = reply_channel.send(result) {
                    tracing::debug!(target: LOG_TARGET, "Failed to send prefix lookup reply");
                }
                false
            }
            MempoolMsg::Remove { ids } => {
                pool.remove(&ids).await;
                true
            }
            MempoolMsg::CanonicalChainUpdated { entered, reorged } => {
                Self::handle_canonical_chain_updated_message(
                    pool,
                    entered,
                    reorged,
                    accepted_items_channel_sender,
                )
                .await;
                true
            }
            MempoolMsg::ProcessedBlock {
                block_id,
                slot,
                lib_slot,
            } => {
                pool.on_processed_block(block_id, slot, lib_slot).await;
                true
            }
            MempoolMsg::Metrics { reply_channel } => {
                Self::handle_metrics_message(pool, reply_channel);
                false
            }
            MempoolMsg::Status {
                items,
                reply_channel,
            } => {
                Self::handle_status_message(pool, &items, reply_channel);
                false
            }
            MempoolMsg::SubscribeToAccepted { reply_channel } => {
                if reply_channel
                    .send(accepted_items_channel_sender.subscribe())
                    .is_err()
                {
                    tracing::warn!(target: LOG_TARGET, "Subscriber hung up before it could be given the accepted-item stream.");
                }
                false
            }
        };
        *state_changed |= changed;

        None
    }

    async fn handle_canonical_chain_updated_message(
        pool: &mut Pool,
        entered: HashMap<Pool::Key, Slot>,
        reorged: Vec<TxInBlock<Pool::Item>>,
        accepted_items_channel_sender: &broadcast::Sender<Pool::Item>,
    ) where
        Pool::Settings: Send + Sync,
        NetworkAdapter::Settings: Send + Sync,
    {
        let readmitted = pool.on_canonical_chain_updated(entered, reorged).await;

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
        reply: AddReply,
        state_changed: &mut bool,
    ) -> Option<LocalAdd<Pool::Key, Pool::Item>> {
        match pool.add_item(key.clone(), item.clone()).await {
            Ok(()) => *state_changed = true,
            Err(MempoolError::ExistingItem) => {}
            Err(error) => {
                tracing::debug!(target: LOG_TARGET, "Could not add item to the pool: {error}");
                Self::reply_to_add(reply, Err(error));
                return None;
            }
        }

        Some(LocalAdd { key, item, reply })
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

    /// Every transaction whose hash starts with any of `prefixes`.
    ///
    /// The prefix index is consulted first, so the storage round-trip only
    /// covers keys that actually match. A repeated prefix matches the same keys
    /// again, so they are gathered in a set: each is looked up once.
    async fn get_transactions_by_prefixes<'prefix, Prefixes>(
        pool: &Pool,
        prefixes: Prefixes,
    ) -> Result<TxsByPrefix<Pool::Item>, MempoolError>
    where
        Prefixes: IntoIterator<Item = &'prefix <Pool::Key as PrefixedKey>::Prefix>,
        <Pool::Key as PrefixedKey>::Prefix: 'prefix,
    {
        let keys = prefixes
            .into_iter()
            .flat_map(|prefix| pool.keys_by_prefix(prefix).cloned())
            .collect::<BTreeSet<_>>();

        pool.get_items_by_keys(keys)
            .await
            .map_err(|e| MempoolError::StorageError(format!("Failed to get items by keys: {e:?}")))
    }

    fn reply_to_add(reply: AddReply, result: Result<(), MempoolError>) {
        if let Err(error) = reply.send(result) {
            tracing::debug!(target: LOG_TARGET, "Failed to send add reply: {error:?}");
        }
    }

    fn publish_local_add(
        item: Pool::Item,
        network_adapter: &NetworkAdapter,
        accepted_items_channel_sender: &broadcast::Sender<Pool::Item>,
    ) {
        Self::notify_about_accepted_item(accepted_items_channel_sender, item.clone());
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

    /// Adds an item from the network, and tells whether it went into the pool.
    async fn handle_network_item(
        pool: &mut Pool,
        key: Pool::Key,
        item: Pool::Item,
        accepted_items_channel_sender: &broadcast::Sender<Pool::Item>,
    ) -> bool
    where
        Pool::Settings: Send + Sync,
        NetworkAdapter::Settings: Send + Sync,
    {
        let accepted_item = item.clone();
        if let Err(e) = pool.add_item(key, item).await {
            Self::handle_network_add_error(e);
            return false;
        }
        Self::notify_about_accepted_item(accepted_items_channel_sender, accepted_item);

        tracing::trace!(
            target: LOG_TARGET,
            {
                counter.tx_mempool_pending_items = pool.pending_item_count(),
            },
            "mempool pending items updated"
        );
        true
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
    /// Time to release what's due and persist the state.
    Housekeeping,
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
/// Handle ready write results before housekeeping saves the pool.
///
/// Housekeeping comes before inbound, for the same reason: it ticks too rarely
/// to hold up inbound, whereas behind inbound it would never run under load.
async fn next_event<Msg, Key, Item, WriteResult>(
    era_events: &mut (impl futures::Stream<Item = EraEvent> + Unpin + ?Sized),
    housekeeping_ticks: &mut (impl futures::Stream + Unpin + ?Sized),
    inbound_relay: &mut (impl futures::Stream<Item = Msg> + Unpin + ?Sized),
    network_items: &mut (impl futures::Stream<Item = (Key, Item)> + Unpin + ?Sized),
    write_results: &mut (impl futures::Stream<Item = WriteResult> + Unpin + ?Sized),
) -> Event<Msg, Key, Item, WriteResult> {
    tokio::select! {
        biased; // to drain `era_events` first
        Some(era_event) = era_events.next() => Event::Era(era_event),
        Some(result) = write_results.next() => Event::WriteResult(result),
        Some(_) = housekeeping_ticks.next() => Event::Housekeeping,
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
        let mut housekeeping_ticks = stream::pending::<()>();
        let mut inbound_relay = stream::iter(["relay"]);
        let mut network_items = stream::iter([(1u8, "network")]);

        let mut events = Vec::new();
        while let Some(event) = next_event(
            &mut era_events,
            &mut housekeeping_ticks,
            &mut inbound_relay,
            &mut network_items,
            &mut stream::empty::<()>(),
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
    async fn housekeeping_comes_after_era_events_and_ahead_of_inbound() {
        let mut era_events = stream::iter([new_era(1)]);
        let mut housekeeping_ticks = stream::iter([()]);
        // Inbound that never lets up, as under load.
        let mut inbound_relay = stream::repeat("relay");
        let mut network_items = stream::empty::<(u8, &str)>();
        let mut next = async || {
            next_event(
                &mut era_events,
                &mut housekeeping_ticks,
                &mut inbound_relay,
                &mut network_items,
                &mut stream::empty::<()>(),
            )
            .await
        };

        assert!(matches!(next().await, Event::Era(_)));
        assert_eq!(next().await, Event::Housekeeping);
        assert_eq!(next().await, Event::Inbound(Inbound::Relay("relay")));
    }

    #[tokio::test]
    async fn a_ready_write_result_precedes_housekeeping() {
        let event = next_event(
            &mut stream::empty(),
            &mut stream::iter([()]),
            &mut stream::repeat("relay"),
            &mut stream::empty::<(u8, &str)>(),
            &mut stream::iter(["stored"]),
        )
        .await;

        assert_eq!(event, Event::WriteResult("stored"));
    }
}
