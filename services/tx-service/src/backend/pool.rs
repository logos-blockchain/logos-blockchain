use std::{
    collections::{BTreeMap, HashMap, HashSet, hash_map::Entry},
    fmt::Debug,
    hash::Hash,
    pin::Pin,
    time::{SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use futures::{Stream, StreamExt as _};
use indexmap::{IndexMap, IndexSet};
use lb_core::{
    block::TxInBlock,
    era::AcceptedForkDigests,
    mantle::{
        OpRef,
        traits::{Hashable, MantleTx, StorageSize},
        transactions::hash::PrefixedKey,
    },
};
use lb_cryptarchia_engine::Slot;
use lb_log_targets::mempool;
use lb_time::{
    Era,
    era::{EraSchedule, EraTiming},
};
use serde::{Deserialize, Serialize};

use super::Status;
use crate::{
    backend::{
        AdmissionTime, MemPool, MempoolError, QueuedWrite, RecoverableMempool, WriteReply,
        evictor::Evictor,
        policy::{BlockSlots, EvictableTx as _, PowClaimEvictionSettings, TtlSettings},
    },
    metrics,
    storage::{BlockSlotLookup, MempoolStorageAdapter},
};

const LOG_TARGET: &str = mempool::POOL;

/// Settings for the [`Mempool`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MempoolSettings {
    /// The TTL and the retirement grace of every era: expiry and release
    /// follow those of the era in force.
    pub ttl: EraSchedule<TtlSettings>,
    /// Eviction of transactions carrying an expired `PoW` reward claim, with
    /// the settings of every era. `None` disables it.
    pub pow_claim: Option<EraSchedule<PowClaimEvictionSettings>>,
    /// The fork digests each era accepts: a transaction is admitted only if
    /// the era in force accepts the one it carries.
    pub accepted_fork_digests: EraSchedule<AcceptedForkDigests>,
    /// The slot timing of every era, to date a reorged transaction the pool
    /// never held by the start of the slot of the block carrying it. `None`
    /// dates it at its re-admission instead.
    pub era_timing: Option<EraSchedule<EraTiming>>,
    /// What a transaction must fit to be admitted, in every era: the pool
    /// admits each under the era it is in.
    pub admission: EraSchedule<AdmissionLimits>,
}

/// What a transaction must fit, in an era, for the pool to admit it: what a
/// block of the era could carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionLimits {
    /// The most bytes a transaction may take in its canonical encoding: all
    /// that a block's transactions may.
    pub max_transaction_size: usize,
    /// The most bytes of data an Operation may carry: an inscription, or a
    /// deposit's metadata.
    pub max_op_data_size: usize,
}

impl AdmissionLimits {
    /// Refuses `item` if it, or the data one of its Operations carries, is
    /// larger than the era allows.
    fn admit<Item>(&self, item: &Item) -> Result<(), MempoolError>
    where
        Item: MantleTx + StorageSize,
    {
        let size = item.storage_size();
        if size > self.max_transaction_size {
            return Err(MempoolError::ItemTooLarge {
                size,
                max: self.max_transaction_size,
            });
        }
        for op in item.op_refs_iter() {
            let (size, too_large): (usize, fn(usize, usize) -> MempoolError) = match op {
                OpRef::ChannelInscribe(inscription) => {
                    (inscription.inscriptions_len(), inscription_too_large)
                }
                OpRef::ZkChannelInscribe(inscription) => {
                    (inscription.inscription.len(), inscription_too_large)
                }
                OpRef::ZkChannelDeposit(deposit) => {
                    (deposit.inscription.len(), inscription_too_large)
                }
                OpRef::ChannelDeposit(deposit) => (deposit.metadata.len(), metadata_too_large),
                _ => continue,
            };
            if size > self.max_op_data_size {
                return Err(too_large(size, self.max_op_data_size));
            }
        }
        Ok(())
    }
}

const fn inscription_too_large(size: usize, max: usize) -> MempoolError {
    MempoolError::InscriptionTooLarge { size, max }
}

const fn metadata_too_large(size: usize, max: usize) -> MempoolError {
    MempoolError::MetadataTooLarge { size, max }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PoolRecoveryState<Key>
where
    Key: Hash + Eq + Ord,
{
    /// Pending item keys mapped to their admission timestamp in milliseconds,
    /// oldest first.
    pub pending_items: IndexMap<Key, AdmissionTime>,
    /// Retired item keys not carried by a canonical block (inapplicable or
    /// evicted), mapped to their admission timestamp in milliseconds.
    pub removed_items: BTreeMap<Key, AdmissionTime>,
    /// Retired item keys carried by a canonical block that is not yet
    /// immutable.
    #[serde(default)]
    pub included_in_canonical: HashMap<Key, IncludedItem>,
    pub last_item_timestamp: u64,
}

/// A retired item carried by a canonical block that is not yet immutable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncludedItem {
    /// Slot of the block carrying the item.
    pub slot: Slot,
    /// Admission timestamp in milliseconds, kept if the item is admitted
    /// again after a reorg.
    pub admitted_at: AdmissionTime,
}

/// Transactions are keyed by their hash.
pub type ItemKey<Item> = <Item as Hashable>::Hash;

/// An item that passed the pool's checks, to admit once it's stored.
struct Admitted<Item, BlockId>
where
    Item: Hashable,
{
    key: ItemKey<Item>,
    item: Item,
    block_slots: BlockSlots<BlockId>,
    timestamp: u64,
}

pub struct Mempool<BlockId, Item, Storage, RuntimeServiceId>
where
    Item: Hashable<Hash: PrefixedKey>,
{
    /// Pending items mapped to their admission timestamp in milliseconds,
    /// oldest first.
    pending_items: IndexMap<ItemKey<Item>, AdmissionTime>,
    /// Secondary index over [`Self::pending_items`],
    /// [`Self::included_in_canonical`] and [`Self::removed_items`], keyed
    /// by the hash prefix a block proposal would use to refer to a
    /// transaction. Retired transactions stay indexed until their bodies
    /// are deleted, so a competing proposal that references one still
    /// resolves.
    ///
    /// Buckets are plain vectors: a 128-bit prefix cannot be made to collide at
    /// any feasible cost, so every one holds a single key in practice. A set
    /// would cost a hash table per bucket to deduplicate keys that are already
    /// unique.
    by_prefix: HashMap<<ItemKey<Item> as PrefixedKey>::Prefix, Vec<ItemKey<Item>>>,
    /// Retired items not carried by a canonical block (inapplicable or
    /// evicted), mapped to their admission timestamp in milliseconds. They
    /// keep their prefix index entry and body until the evictor selects them
    /// for release, unlike [`Self::included_in_canonical`], which keeps them
    /// until the carrying block becomes immutable.
    removed_items: BTreeMap<ItemKey<Item>, AdmissionTime>,
    /// Retired items carried by a canonical block that is not yet immutable.
    /// They keep their prefix index entry and body until the block becomes
    /// immutable, since until then a competing block can carry them too.
    included_in_canonical: HashMap<ItemKey<Item>, IncludedItem>,
    /// Writes storage has queued whose results the service has not collected
    /// yet.
    queued_writes: Vec<(QueuedWrite<ItemKey<Item>>, WriteReply)>,
    /// Released items whose bodies storage failed to delete. They are deleted
    /// again when they are no longer held.
    failed_deletes: HashSet<ItemKey<Item>>,
    /// Entries whose bodies could not be checked during recovery.
    unverified_recovered_items: HashSet<ItemKey<Item>>,
    settings: MempoolSettings,
    last_item_timestamp: u64,
    evictor: Evictor<Item, BlockId>,
    /// The era the pool admits transactions under.
    era_in_force: Era,
    storage_adapter: Storage,
    _phantom: std::marker::PhantomData<(BlockId, Item, RuntimeServiceId)>,
}

impl<BlockId, Item, Storage, RuntimeServiceId> Debug
    for Mempool<BlockId, Item, Storage, RuntimeServiceId>
where
    BlockId: Debug,
    Item: Debug + Hashable<Hash: Debug + PrefixedKey<Prefix: Debug>>,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mempool")
            .field("pending_items", &self.pending_items)
            .field("by_prefix", &self.by_prefix)
            .field("removed_items", &self.removed_items)
            .field("included_in_canonical", &self.included_in_canonical)
            .field("last_item_timestamp", &self.last_item_timestamp)
            .field("storage_adapter", &"<StorageAdapter>")
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl<BlockId, Item, Storage, RuntimeServiceId> MemPool
    for Mempool<BlockId, Item, Storage, RuntimeServiceId>
where
    Item: Clone
        + Send
        + Sync
        + 'static
        + Serialize
        + for<'de> Deserialize<'de>
        + MantleTx
        + StorageSize,
    ItemKey<Item>: Ord + PrefixedKey<Prefix: Eq + Hash + Send + Sync>,
    BlockId: Hash
        + Eq
        + Copy
        + Debug
        + Send
        + Sync
        + 'static
        + Serialize
        + for<'de> Deserialize<'de>
        + From<[u8; 32]>,
    Storage: MempoolStorageAdapter<RuntimeServiceId, Key = ItemKey<Item>, Item = Item, BlockId = BlockId>
        + Send
        + Sync
        + 'static,
    Storage::Error: Debug + 'static,
    RuntimeServiceId: Send + Sync,
{
    type Settings = MempoolSettings;
    type Item = Item;
    type Key = ItemKey<Item>;
    type BlockId = BlockId;
    type Storage = Storage;

    fn new(settings: Self::Settings, current_era: Era, storage: Self::Storage) -> Self {
        Self {
            pending_items: IndexMap::new(),
            by_prefix: HashMap::new(),
            removed_items: BTreeMap::new(),
            included_in_canonical: HashMap::new(),
            queued_writes: Vec::new(),
            failed_deletes: HashSet::new(),
            unverified_recovered_items: HashSet::new(),
            last_item_timestamp: 0,
            evictor: Evictor::new(&settings),
            era_in_force: current_era,
            settings,
            storage_adapter: storage,
            _phantom: std::marker::PhantomData,
        }
    }

    async fn rotate_era(&mut self, era: Era) {
        self.era_in_force = era;
        self.storage_adapter.rotate_era(era).await;
    }

    async fn complete_era_transition(&mut self, ended_era: Era) {
        self.storage_adapter
            .complete_era_transition(ended_era)
            .await;
    }

    async fn add_item<I: Into<Self::Item> + Send>(
        &mut self,
        key: Self::Key,
        item: I,
    ) -> Result<(), MempoolError> {
        let admission = self.check_admission(key, item.into()).await?;
        self.store_body(key, &admission.item).await?;
        self.admit(admission);
        Ok(())
    }

    fn take_queued_writes(&mut self) -> Vec<(QueuedWrite<Self::Key>, WriteReply)> {
        std::mem::take(&mut self.queued_writes)
    }

    fn on_write_failed(&mut self, write: &QueuedWrite<Self::Key>) {
        match write {
            QueuedWrite::Store(keys) => {
                for key in keys {
                    self.forget_item(key);
                }
            }
            QueuedWrite::Delete(keys) => self.failed_deletes.extend(keys.iter().copied()),
        }
    }

    async fn view(
        &self,
        _ancestor_hint: BlockId,
    ) -> Result<Pin<Box<dyn Stream<Item = Self::Item> + Send>>, MempoolError> {
        self.get_items_by_keys(self.pending_items.keys().copied())
            .await
    }

    fn keys_by_prefix(
        &self,
        prefix: &<Self::Key as PrefixedKey>::Prefix,
    ) -> impl Iterator<Item = &Self::Key> + '_ {
        // Returns empty iterator if prefix is not found.
        self.by_prefix.get(prefix).into_iter().flatten()
    }

    async fn get_items_by_keys<I>(
        &self,
        keys: I,
    ) -> Result<Pin<Box<dyn Stream<Item = Self::Item> + Send>>, MempoolError>
    where
        I: IntoIterator<Item = Self::Key> + Send,
    {
        let ordered_keys = keys.into_iter().collect::<Vec<_>>();

        self.storage_adapter
            .get_items(&ordered_keys)
            .await
            .map_err(|e| MempoolError::StorageError(format!("{e:?}")))
    }

    async fn remove(&mut self, keys: &[Self::Key]) {
        self.retire(keys.iter().copied(), "removed");

        // Removals come from leaders dropping inapplicable transactions, so
        // they double as a trigger for eviction alongside processed-block
        // notifications.
        self.retire(
            self.evictor.select_retirements(
                current_timestamp_millis(),
                self.era_in_force,
                &self.pending_items,
            ),
            "evicted",
        );
        self.release_retained_internal().await;

        metrics::mempool_transactions_pending(self.pending_items.len());
    }

    async fn release_retained(&mut self) -> bool {
        self.release_retained_internal().await
    }

    async fn on_canonical_chain_updated(
        &mut self,
        entered: HashMap<Self::Key, Slot>,
        reorged: Vec<TxInBlock<Self::Item>>,
    ) -> Vec<Self::Item> {
        // A reorged tx leaves `included_in_canonical` to be admitted again
        // below. If it is too old, or its admission fails, it is retained in
        // `removed_items` like any other retired tx.
        for TxInBlock { tx: item, .. } in &reorged {
            let key = item.hash();
            if let Some(included) = self.included_in_canonical.remove(&key) {
                self.removed_items.insert(key, included.admitted_at);
            }
        }

        let mut count = 0usize;
        for (key, slot) in entered {
            let admitted_at = if let Some(admitted_at) = self.pending_items.shift_remove(&key) {
                count += 1;
                admitted_at
            } else if let Some(admitted_at) = self.removed_items.remove(&key) {
                admitted_at
            } else if let Some(included) = self.included_in_canonical.get(&key) {
                included.admitted_at
            } else {
                // The mempool never held the tx, so there is no body to retain.
                continue;
            };
            self.included_in_canonical
                .insert(key, IncludedItem { slot, admitted_at });
        }

        log_retired_items(count, "included", self.pending_items.len());
        metrics::mempool_transactions_removed(count);
        metrics::mempool_transactions_pending(self.pending_items.len());

        let now = current_timestamp_millis();
        let mut admitted = IndexMap::with_capacity(reorged.len());
        for TxInBlock { tx: item, slot } in reorged {
            let key = item.hash();
            if admitted.contains_key(&key) {
                continue;
            }

            // A tx whose age reached the TTL is not admitted again.
            let admitted_at = self
                .removed_items
                .get(&key)
                .copied()
                .or_else(|| self.slot_start(slot))
                .unwrap_or(now);
            if self.is_expired(admitted_at, now) {
                continue;
            }
            match self.check_admission(key, item).await {
                Ok(admission) => {
                    admitted.insert(key, admission);
                }
                // Already pending: the pool didn't hold it when its block
                // entered the canonical chain, and received it afterwards.
                Err(MempoolError::ExistingItem) => {}
                Err(error) => tracing::debug!(
                    target: LOG_TARGET,
                    "Could not admit a reorged item again: {error}"
                ),
            }
        }

        if admitted.is_empty() {
            return Vec::new();
        }

        // A transaction can have a different proof under the same key.
        // Store the bodies from the reorg together, including retained items.
        let items = admitted
            .iter()
            .map(|(&key, admission)| (key, admission.item.clone()));
        match self.storage_adapter.store_items(items).await {
            Ok(reply) => {
                let keys = admitted.keys().copied().collect();
                self.queue_write(QueuedWrite::Store(keys), reply);
            }
            Err(error) => {
                tracing::debug!(
                    target: LOG_TARGET,
                    "Could not store the reorged items admitted again: {error:?}"
                );
                return Vec::new();
            }
        }

        admitted
            .into_values()
            .map(|admission| {
                let item = admission.item.clone();
                self.admit(admission);
                item
            })
            .collect()
    }

    async fn on_processed_block(&mut self, block_id: BlockId, slot: Slot, lib_slot: Slot) {
        self.release_immutable(lib_slot).await;

        self.evictor.on_processed_block(&block_id, slot);

        let now = current_timestamp_millis();
        self.retire(
            self.evictor
                .select_retirements(now, self.era_in_force, &self.pending_items),
            "evicted",
        );
        self.release_retained().await;

        metrics::mempool_transactions_pending(self.pending_items.len());
    }

    fn pending_item_count(&self) -> usize {
        self.pending_items.len()
    }

    fn last_item_timestamp(&self) -> u64 {
        self.last_item_timestamp
    }

    fn status(&self, items: &[Self::Key]) -> Vec<Status> {
        items
            .iter()
            .map(|key| {
                if self.pending_items.contains_key(key) {
                    Status::Pending
                } else if self.removed_items.contains_key(key)
                    || self.included_in_canonical.contains_key(key)
                {
                    Status::Retained
                } else {
                    Status::Unknown
                }
            })
            .collect()
    }
}

#[async_trait]
impl<BlockId, Item, Storage, RuntimeServiceId> RecoverableMempool
    for Mempool<BlockId, Item, Storage, RuntimeServiceId>
where
    Item: Clone
        + Send
        + Sync
        + 'static
        + Serialize
        + for<'de> Deserialize<'de>
        + MantleTx
        + StorageSize,
    ItemKey<Item>:
        Ord + PrefixedKey<Prefix: Eq + Hash + Send + Sync> + Serialize + for<'de> Deserialize<'de>,
    BlockId: Hash
        + Eq
        + Copy
        + Debug
        + Send
        + Sync
        + 'static
        + Serialize
        + for<'de> Deserialize<'de>
        + From<[u8; 32]>,
    Storage: MempoolStorageAdapter<RuntimeServiceId, Key = ItemKey<Item>, Item = Item, BlockId = BlockId>
        + Send
        + Sync
        + 'static,
    Storage::Error: Debug + 'static,
    RuntimeServiceId: Send + Sync,
{
    type RecoveryState = PoolRecoveryState<ItemKey<Item>>;

    fn save(&self) -> Self::RecoveryState {
        PoolRecoveryState {
            pending_items: self.pending_items.clone(),
            removed_items: self.removed_items.clone(),
            included_in_canonical: self.included_in_canonical.clone(),
            last_item_timestamp: self.last_item_timestamp,
        }
    }

    async fn recover(
        settings: <Self as MemPool>::Settings,
        current_era: Era,
        state: Self::RecoveryState,
        storage: <Self as MemPool>::Storage,
    ) -> Self {
        // `by_prefix` is derived, so it is rebuilt rather than restored.
        let mut by_prefix: HashMap<<ItemKey<Item> as PrefixedKey>::Prefix, Vec<ItemKey<Item>>> =
            HashMap::with_capacity(
                state.pending_items.len()
                    + state.removed_items.len()
                    + state.included_in_canonical.len(),
            );
        for key in state
            .pending_items
            .keys()
            .chain(state.removed_items.keys())
            .chain(state.included_in_canonical.keys())
        {
            let bucket = by_prefix.entry(key.key_prefix()).or_default();
            if !bucket.contains(key) {
                bucket.push(*key);
            }
        }

        let mut pool = Self {
            pending_items: state.pending_items,
            by_prefix,
            removed_items: state.removed_items,
            included_in_canonical: state.included_in_canonical,
            queued_writes: Vec::new(),
            failed_deletes: HashSet::new(),
            unverified_recovered_items: HashSet::new(),
            last_item_timestamp: state.last_item_timestamp,
            evictor: Evictor::new(&settings),
            era_in_force: current_era,
            settings,
            storage_adapter: storage,
            _phantom: std::marker::PhantomData,
        };

        pool.restore_recovered_items().await;
        pool
    }
}

impl<BlockId, Item, Storage, RuntimeServiceId> Mempool<BlockId, Item, Storage, RuntimeServiceId>
where
    Item: Clone
        + Send
        + Sync
        + 'static
        + Serialize
        + for<'de> Deserialize<'de>
        + MantleTx
        + StorageSize,
    ItemKey<Item>: Ord + PrefixedKey<Prefix: Eq + Hash + Send + Sync>,
    BlockId: Hash
        + Eq
        + Copy
        + Debug
        + Send
        + Sync
        + 'static
        + Serialize
        + for<'de> Deserialize<'de>
        + From<[u8; 32]>,
    Storage: MempoolStorageAdapter<RuntimeServiceId, Key = ItemKey<Item>, Item = Item, BlockId = BlockId>
        + Send
        + Sync
        + 'static,
    Storage::Error: Debug + 'static,
    RuntimeServiceId: Send + Sync,
{
    /// The checks an item goes through before it's admitted.
    async fn check_admission(
        &mut self,
        key: ItemKey<Item>,
        item: Item,
    ) -> Result<Admitted<Item, BlockId>, MempoolError> {
        // A transaction no block of the era could carry is refused, whether it
        // is new or was admitted under an earlier era.
        self.settings
            .admission
            .get(self.era_in_force)
            .expect("The pool is only ever in a scheduled era.")
            .parameters
            .admit(&item)?;

        if self.unverified_recovered_items.contains(&key) {
            self.check_recovered_body(&key).await?;
        }

        if self.pending_items.contains_key(&key) || self.included_in_canonical.contains_key(&key) {
            return Err(MempoolError::ExistingItem);
        }

        let fork_digest = item.fork_digest();
        let accepted = self
            .settings
            .accepted_fork_digests
            .get(self.era_in_force)
            .is_some_and(|era| era.parameters.accepts(&fork_digest));
        if !accepted {
            return Err(MempoolError::UnacceptedForkDigest(fork_digest));
        }

        // By the time a transaction arrives the chain may already be past the
        // point where a block could include it; such a transaction is refused
        // rather than admitted and evicted on the next sweep.
        let timestamp = current_timestamp_millis();
        let block_slots = self.resolve_claim_anchors(&item).await;
        if self
            .evictor
            .is_expired(&item, timestamp, self.era_in_force, &block_slots)
        {
            return Err(MempoolError::Expired);
        }

        Ok(Admitted {
            key,
            item,
            block_slots,
            timestamp,
        })
    }

    /// Confirm a recovered body before accepting a duplicate submission.
    async fn check_recovered_body(&mut self, key: &ItemKey<Item>) -> Result<(), MempoolError> {
        let present = self
            .storage_adapter
            .contains_item(key)
            .await
            .map_err(|error| MempoolError::StorageError(format!("{error:?}")))?;
        if !present {
            self.forget_item(key);
            return Ok(());
        }

        // Readmission will replace the body. Leave it unverified until the
        // replacement has been queued in case admission fails in the meantime.
        if self.removed_items.contains_key(key) {
            return Ok(());
        }

        let mut items = self.get_items_by_keys([*key]).await?;
        if items.next().await.is_none_or(|item| item.hash() != *key) {
            return Err(MempoolError::StorageError(
                "Could not read the recovered transaction body".into(),
            ));
        }

        self.unverified_recovered_items.remove(key);
        Ok(())
    }

    /// Make a stored or queued item pending.
    fn admit(
        &mut self,
        Admitted {
            key,
            item,
            block_slots,
            timestamp,
        }: Admitted<Item, BlockId>,
    ) {
        // If `item` is admitted again after being retired, remove it from
        // `removed_items` and use the original admission time stored there.
        let removed_item = self.removed_items.remove(&key);
        let admitted_at = removed_item.unwrap_or(timestamp);
        self.unverified_recovered_items.remove(&key);
        self.index_by_prefix(&key);
        self.evictor
            .on_add(&key, &item, timestamp, self.era_in_force, &block_slots);
        let index = self.insert_pending(key, admitted_at);
        self.last_item_timestamp = timestamp;
        tracing::debug!(
            target: LOG_TARGET,
            admitted_at,
            index,
            readmission = removed_item.is_some(),
            pending_items = self.pending_items.len(),
            last_item_timestamp = self.last_item_timestamp,
            "Added item to mempool",
        );

        metrics::mempool_transactions_added();
        metrics::mempool_transactions_pending(self.pending_items.len());
    }

    /// Record `key` in the prefix index, under the prefix a block proposal
    /// would use to refer to it, unless it is already there.
    ///
    /// A retired transaction stays indexed during its grace period, so it is
    /// still there if it is admitted again within that period. Indexing it a
    /// second time would make the lookup return two keys, and resolution
    /// treats that as a non-unique reference.
    fn index_by_prefix(&mut self, key: &ItemKey<Item>) {
        let bucket = self.by_prefix.entry(key.key_prefix()).or_default();
        if !bucket.contains(key) {
            bucket.push(*key);
        }
    }

    /// Drop `key` from the prefix index, dropping the bucket with it once it
    /// holds nothing.
    fn unindex_by_prefix(&mut self, key: &ItemKey<Item>) {
        let Entry::Occupied(mut bucket) = self.by_prefix.entry(key.key_prefix()) else {
            return;
        };

        // Bucket order is irrelevant — only reference order matters, and that
        // comes from a block proposal — so a swap-remove is fine to avoid
        // shifting the remaining elements around.
        if let Some(position) = bucket.get().iter().position(|held| held == key) {
            bucket.get_mut().swap_remove(position);
        }

        if bucket.get().is_empty() {
            bucket.remove();
        }
    }

    /// Retire pending items that are inapplicable or evicted. Items carried by
    /// a canonical block go through `on_canonical_chain_updated` instead. The
    /// evictor keeps tracking a retired item until it is released, so a
    /// retained claim is still released at its deadline.
    ///
    /// A retired item keeps its prefix index entry, and its body, until
    /// [`Self::release_retained`] drops both once the evictor selects it for
    /// release.
    ///
    /// Items not in `pending_items` are ignored, such as ones the mempool
    /// doesn't hold (e.g. from a downloaded block).
    fn retire(&mut self, keys: impl IntoIterator<Item = ItemKey<Item>>, cause: &str) {
        let mut count = 0usize;
        for key in keys {
            let Some(admitted_at) = self.pending_items.shift_remove(&key) else {
                continue;
            };
            self.removed_items.insert(key, admitted_at);
            count += 1;
        }

        log_retired_items(count, cause, self.pending_items.len());
        metrics::mempool_transactions_removed(count);
    }

    fn forget_item(&mut self, key: &ItemKey<Item>) {
        if self.pending_items.shift_remove(key).is_some() {
            metrics::mempool_transactions_removed(1);
            metrics::mempool_transactions_pending(self.pending_items.len());
        }
        self.removed_items.remove(key);
        self.included_in_canonical.remove(key);
        self.unverified_recovered_items.remove(key);
        self.unindex_by_prefix(key);
        self.evictor.on_release(key);
    }

    /// Rebuild eviction tracking and remove snapshot entries without a body.
    async fn restore_recovered_items(&mut self) {
        let keys = self
            .pending_items
            .keys()
            .chain(self.removed_items.keys())
            .chain(self.included_in_canonical.keys())
            .copied()
            .collect::<Vec<_>>();
        let items = match self.storage_adapter.get_items(&keys).await {
            Ok(items) => items.collect::<Vec<_>>().await,
            Err(e) => {
                tracing::warn!(target: LOG_TARGET, "Failed to load recovered items: {e:?}");
                self.unverified_recovered_items.extend(keys);
                return;
            }
        };
        let now = current_timestamp_millis();
        let mut loaded = HashSet::with_capacity(items.len());
        for item in items {
            let key = item.hash();
            let block_slots = self.resolve_claim_anchors(&item).await;
            self.evictor
                .on_add(&key, &item, now, self.era_in_force, &block_slots);
            loaded.insert(key);
        }

        // A snapshot can include a failed write. The bulk load also omits
        // unreadable bodies, so confirm absence before dropping any entry.
        let mut missing = HashSet::new();
        for key in keys.into_iter().filter(|key| !loaded.contains(key)) {
            match self.storage_adapter.contains_item(&key).await {
                Ok(false) => {
                    missing.insert(key);
                }
                Ok(true) | Err(_) => {
                    self.unverified_recovered_items.insert(key);
                }
            }
        }
        if missing.is_empty() {
            return;
        }

        tracing::warn!(
            target: LOG_TARGET,
            "Dropping {} recovered items whose bodies are missing",
            missing.len()
        );
        self.pending_items.retain(|key, _| !missing.contains(key));
        self.removed_items.retain(|key, _| !missing.contains(key));
        self.included_in_canonical
            .retain(|key, _| !missing.contains(key));
        for key in &missing {
            self.unindex_by_prefix(key);
        }
    }

    /// Slots of the blocks the `PoW` reward claims in `item` are anchored
    /// to, for those storage already holds. The rest resolve once the chain
    /// reports the block processed; that includes anchors whose lookup
    /// failed, which are logged and left to that notification or the TTL.
    async fn resolve_claim_anchors(&self, item: &Item) -> BlockSlots<BlockId> {
        // Collected up front: the op iterator borrows `item` and is not `Send`.
        let anchors = item
            .pow_reward_claims()
            .map(|claim| BlockId::from(claim.block_hash))
            .collect::<IndexSet<_>>();
        if anchors.is_empty() {
            return BlockSlots::new();
        }
        let anchors = anchors.into_iter().collect::<Vec<_>>();
        let BlockSlotLookup { slots, failed } =
            self.storage_adapter.get_block_slots(&anchors).await;
        for (anchor, error) in failed {
            tracing::warn!(
                target: LOG_TARGET,
                "Failed to look up the anchor block of a PoW reward claim; \
                 the claim waits for the block to be processed: \
                 block_id={anchor:?}, error={error:?}"
            );
        }
        slots
    }

    /// Release the retired items the evictor selects for release, in
    /// [`Self::removed_items`] or [`Self::included_in_canonical`]. Returns
    /// whether any was released.
    async fn release_retained_internal(&mut self) -> bool {
        let mut releases = self.evictor.select_releases(
            current_timestamp_millis(),
            self.era_in_force,
            &self.removed_items,
            &self.included_in_canonical,
        );
        debug_assert!(
            releases
                .iter()
                .all(|key| self.removed_items.contains_key(key)
                    || self.included_in_canonical.contains_key(key)),
            "the evictor must only select retired items for release"
        );
        releases.extend(
            self.failed_deletes
                .iter()
                .filter(|key| !self.holds(key))
                .copied(),
        );

        if !self.delete_retained(&releases).await {
            return false;
        }
        for key in &releases {
            self.removed_items.remove(key);
            self.included_in_canonical.remove(key);
        }
        !releases.is_empty()
    }

    /// Queue the delete of the bodies of retired `keys`, drop them from the
    /// prefix index and stop tracking them for eviction. Returns `false`,
    /// leaving everything in place, if storage does not take the delete.
    async fn delete_retained(&mut self, keys: &[ItemKey<Item>]) -> bool {
        if keys.is_empty() {
            return true;
        }
        let reply = match self.storage_adapter.remove_items(keys).await {
            Ok(reply) => reply,
            Err(e) => {
                tracing::warn!(target: LOG_TARGET, "Failed to delete retired items from storage: {e:?}");
                return false;
            }
        };
        self.queue_write(QueuedWrite::Delete(keys.to_vec()), reply);
        for key in keys {
            self.failed_deletes.remove(key);
            self.unverified_recovered_items.remove(key);
            self.unindex_by_prefix(key);
            self.evictor.on_release(key);
        }
        true
    }

    /// Queue a body's write before admitting it, including retained
    /// readmissions.
    async fn store_body(&mut self, key: ItemKey<Item>, item: &Item) -> Result<(), MempoolError> {
        let reply = self
            .storage_adapter
            .store_items([(key, item.clone())])
            .await
            .map_err(|e| MempoolError::StorageError(format!("{e:?}")))?;
        self.queue_write(QueuedWrite::Store(vec![key]), reply);
        Ok(())
    }

    /// Keep the result of a write storage has queued for the service to
    /// collect.
    fn queue_write(
        &mut self,
        write: QueuedWrite<ItemKey<Item>>,
        reply: crate::storage::WriteReply<Storage::Error>,
    ) {
        self.queued_writes.push((
            write,
            Box::pin(async move {
                reply
                    .await
                    .map_err(|e| MempoolError::StorageError(format!("{e:?}")))
            }),
        ));
    }

    /// Whether the pool holds `key`, pending or retired.
    fn holds(&self, key: &ItemKey<Item>) -> bool {
        self.pending_items.contains_key(key)
            || self.removed_items.contains_key(key)
            || self.included_in_canonical.contains_key(key)
    }

    /// When `slot` starts, in milliseconds since the Unix epoch, if the slot
    /// timing is known.
    fn slot_start(&self, slot: Slot) -> Option<AdmissionTime> {
        let start = self.settings.era_timing.as_ref()?.checked_time_of(slot)?;
        u64::try_from(start.unix_timestamp_nanos() / 1_000_000).ok()
    }

    /// Whether an item admitted at `admitted_at` reached the TTL of the era in
    /// force at `now`.
    fn is_expired(&self, admitted_at: AdmissionTime, now: u64) -> bool {
        TtlSettings::of_era(&self.settings.ttl, self.era_in_force).is_expired(admitted_at, now)
    }

    /// Insert `key` into [`Self::pending_items`] at the position its
    /// admission timestamp gives it. A new item normally goes last; an item
    /// admitted again goes back among the items admitted around the same
    /// time. Returns the position.
    fn insert_pending(&mut self, key: ItemKey<Item>, admitted_at: AdmissionTime) -> usize {
        let index = self
            .pending_items
            .partition_point(|_, timestamp| *timestamp <= admitted_at);
        self.pending_items.shift_insert(index, key, admitted_at);
        index
    }

    /// Release the items carried by blocks that became immutable, since no
    /// competing block can carry them anymore.
    async fn release_immutable(&mut self, lib_slot: Slot) {
        let immutable_keys = self
            .included_in_canonical
            .iter()
            .filter(|(_, included)| included.slot <= lib_slot)
            .map(|(key, _)| *key)
            .collect::<Vec<_>>();

        if !self.delete_retained(&immutable_keys).await {
            return;
        }
        for key in immutable_keys {
            self.included_in_canonical.remove(&key);
        }
    }
}

fn current_timestamp_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn log_retired_items(count: usize, cause: &str, pending_items: usize) {
    if count == 0 {
        tracing::trace!(
            target: LOG_TARGET,
            "{cause}: 0 items from mempool; pending_items={pending_items}"
        );
    } else {
        tracing::debug!(
            target: LOG_TARGET,
            "{cause}: {count} items from mempool; pending_items={pending_items}"
        );
    }
}
