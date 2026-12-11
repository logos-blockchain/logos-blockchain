//! Pending ZK channel records at the last persisted LIB. Their writes share
//! the batch that advances the nullifier base and writes the checkpoint.

use std::{
    collections::{HashMap, hash_map::Entry},
    ops::Range,
};

use lb_binary_codec::bincode::{DeserializeOp as _, SerializeOp as _};
use lb_core::{
    crypto::Hash,
    mantle::{
        channel::{ChannelState, ZkChannelData},
        ops::channel::ChannelId,
        zk_channel::{PendingDeposit, PendingInscriptions},
    },
};
use lb_cryptarchia_engine::Slot;
use lb_kv_store::{Bytes, DynKvStore, KvStore as _, WriteBatch};
use rpds::HashTrieMapSync;
use serde::{Serialize, de::DeserializeOwned};

use crate::{LedgerError, LedgerState, nullifier_storage::storage_error};

// Format version 1 stores pending records separately from the LIB snapshot.
pub const CHECKPOINT_KEY: &[u8] = b"A\x01";
pub const PENDING_PREFIX: &[u8] = b"P";
const DEPOSITS: u8 = b'D';
// Big-endian indices order queue entries within their channel. Only additions
// and removals change those entries or the stored range of live indices.
const INSCRIPTIONS: u8 = b'I';
const INSCRIPTION_RANGE: u8 = b'R';

type Inscription = (Hash, Slot);

/// The changes made by one block, kept with its fork's ledger state until
/// finalization. Entries are kept in operation order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingChange {
    Deposit(ChannelId, Hash, Option<PendingDeposit>),
    Inscription(ChannelId, Option<Inscription>),
}

fn channel_prefix(kind: u8, channel: &ChannelId) -> Vec<u8> {
    let mut key = Vec::with_capacity(PENDING_PREFIX.len() + 1 + channel.as_ref().len());
    key.extend_from_slice(PENDING_PREFIX);
    key.push(kind);
    key.extend_from_slice(channel.as_ref());
    key
}

fn record_key(mut prefix: Vec<u8>, id: &[u8]) -> Vec<u8> {
    prefix.extend_from_slice(id);
    prefix
}

pub fn without_pending_records(state: &LedgerState) -> LedgerState {
    let live_channels = state.mantle_ledger.channels();
    let mut channels = live_channels.clone();
    for (id, channel) in &live_channels.channels {
        if let ChannelState::ZkChannel(channel) = channel
            && !(channel.zk_state.deposits.is_empty() && channel.zk_state.unproven.is_empty())
        {
            let mut channel = channel.clone();
            channel.zk_state.deposits = HashTrieMapSync::new_sync();
            channel.zk_state.unproven = PendingInscriptions::default();
            channels
                .channels
                .insert_mut(*id, ChannelState::ZkChannel(channel));
        }
    }
    let mut snapshot = state.clone();
    snapshot.mantle_ledger = snapshot.mantle_ledger.update_channels(channels);
    snapshot
}

// Seeds a checkpoint from the full LIB state. Pruning without saving a
// checkpoint can leave pending records from a previous LIB in the store.
pub fn seed_pending_records<Id>(
    state: &LedgerState,
    batch: &mut WriteBatch,
) -> Result<(), LedgerError<Id>> {
    batch.delete_prefix(Bytes::from_static(PENDING_PREFIX));
    for (id, channel) in &state.mantle_ledger.channels().channels {
        if let ChannelState::ZkChannel(channel) = channel {
            for (hash, deposit) in &channel.zk_state.deposits {
                put(
                    batch,
                    record_key(channel_prefix(DEPOSITS, id), hash),
                    deposit,
                )?;
            }
            let mut range = 0..0;
            for inscription in channel.zk_state.unproven.iter() {
                push_inscription(batch, id, &mut range, inscription)?;
            }
            if !range.is_empty() {
                put(batch, channel_prefix(INSCRIPTION_RANGE, id), &range)?;
            }
        }
    }
    Ok(())
}

pub fn apply_pending_changes<'a, Id>(
    store: &DynKvStore,
    changes: impl IntoIterator<Item = &'a PendingChange>,
    batch: &mut WriteBatch,
) -> Result<(), LedgerError<Id>> {
    let mut ranges = HashMap::new();
    for change in changes {
        match change {
            PendingChange::Deposit(channel, hash, deposit) => {
                let key = record_key(channel_prefix(DEPOSITS, channel), hash);
                if let Some(deposit) = deposit {
                    put(batch, key, deposit)?;
                } else {
                    batch.delete(key);
                }
            }
            PendingChange::Inscription(channel, inscription) => {
                let range = match ranges.entry(*channel) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => entry.insert(read_inscription_range(store, channel)?),
                };
                if let Some(inscription) = inscription {
                    push_inscription(batch, channel, range, inscription)?;
                } else {
                    let index = range.next().ok_or_else(|| invalid_range(channel))?;
                    batch.delete(record_key(
                        channel_prefix(INSCRIPTIONS, channel),
                        &index.to_be_bytes(),
                    ));
                }
            }
        }
    }
    for (channel, range) in ranges {
        let key = channel_prefix(INSCRIPTION_RANGE, &channel);
        if range.is_empty() {
            batch.delete(key);
        } else {
            put(batch, key, &range)?;
        }
    }
    Ok(())
}

fn push_inscription<Id>(
    batch: &mut WriteBatch,
    channel: &ChannelId,
    range: &mut Range<u64>,
    inscription: &Inscription,
) -> Result<(), LedgerError<Id>> {
    let index = range.end;
    range.end = index.checked_add(1).ok_or_else(|| invalid_range(channel))?;
    put(
        batch,
        record_key(channel_prefix(INSCRIPTIONS, channel), &index.to_be_bytes()),
        inscription,
    )
}

pub fn restore_pending_records<Id>(
    store: &DynKvStore,
    state: &mut LedgerState,
) -> Result<(), LedgerError<Id>> {
    let mut channels = state.mantle_ledger.channels().clone();
    for (id, channel) in &state.mantle_ledger.channels().channels {
        if let ChannelState::ZkChannel(channel) = channel {
            let restored = restore_channel(store, id, channel.clone())?;
            channels
                .channels
                .insert_mut(*id, ChannelState::ZkChannel(restored));
        }
    }
    state.mantle_ledger = state.mantle_ledger.clone().update_channels(channels);
    Ok(())
}

fn restore_channel<Id>(
    store: &DynKvStore,
    channel: &ChannelId,
    mut data: ZkChannelData,
) -> Result<ZkChannelData, LedgerError<Id>> {
    let prefix = channel_prefix(DEPOSITS, channel);
    for entry in store.scan_prefix(&prefix).map_err(storage_error)? {
        let hash = entry.key[prefix.len()..]
            .try_into()
            .map_err(|_| LedgerError::LibState(format!("invalid deposit key for {channel}")))?;
        data.zk_state
            .deposits
            .insert_mut(hash, decode(&entry.value)?);
    }
    let prefix = channel_prefix(INSCRIPTIONS, channel);
    let mut range = read_inscription_range(store, channel)?;
    // Validate the persisted positions in order and rebuild the live FIFO
    // using its own positions.
    data.zk_state.unproven = store
        .scan_prefix(&prefix)
        .map_err(storage_error)?
        .into_iter()
        .map(|entry| {
            let index = range.next().ok_or_else(|| invalid_range(channel))?;
            if entry.key[prefix.len()..] != index.to_be_bytes() {
                return Err(invalid_range(channel));
            }
            decode(&entry.value)
        })
        .collect::<Result<_, _>>()?;
    if !range.is_empty() {
        return Err(invalid_range(channel));
    }
    Ok(data)
}

fn read_inscription_range<Id>(
    store: &DynKvStore,
    channel: &ChannelId,
) -> Result<Range<u64>, LedgerError<Id>> {
    let key = channel_prefix(INSCRIPTION_RANGE, channel);
    let Some(bytes) = store.get(&key).map_err(storage_error)? else {
        return Ok(0..0);
    };
    let range: Range<u64> = decode(&bytes)?;
    if range.is_empty() {
        return Err(invalid_range(channel));
    }
    Ok(range)
}

fn invalid_range<Id>(channel: &ChannelId) -> LedgerError<Id> {
    LedgerError::LibState(format!("invalid pending inscription range for {channel}"))
}

fn put<Id>(
    batch: &mut WriteBatch,
    key: Vec<u8>,
    value: &impl Serialize,
) -> Result<(), LedgerError<Id>> {
    let bytes = value
        .to_bytes()
        .map_err(|err| LedgerError::LibState(err.to_string()))?;
    batch.put(key, bytes);
    Ok(())
}

fn decode<Id, T: DeserializeOwned>(bytes: &[u8]) -> Result<T, LedgerError<Id>> {
    T::from_bytes(bytes).map_err(|err| LedgerError::LibState(err.to_string()))
}

#[cfg(test)]
mod tests {
    use lb_core::mantle::{
        channel::Channels,
        note_set::NoteSets,
        ops::channel::MsgId,
        zk_channel::test_utils::{create_zk_channel, sample_config},
    };
    use lb_key_management_system_keys::keys::Ed25519Key;
    use lb_kv_store::{ErasedKv, MemKv};

    use super::*;

    #[test]
    fn zk_channel_checkpoint_rejects_invalid_inscription_records() {
        let channel = ChannelId::from([3; 32]);
        let keys = Ed25519Key::from_bytes(&[3; 32]).public_key().into();
        let (channels, _) = create_zk_channel(
            Channels::new(),
            NoteSets::new(),
            channel,
            MsgId::root(),
            &sample_config(keys),
        );
        let data = channels.zk_channel_data(channel).unwrap();
        let prefix = channel_prefix(INSCRIPTIONS, &channel);
        let key = |index: u64| record_key(prefix.clone(), &index.to_be_bytes());
        let value = ([7u8; 32], Slot::from(5u64)).to_bytes().unwrap();
        let invalid_value = Bytes::new();
        for (case, entries, error) in [
            (
                "missing position",
                vec![(key(3), &value)],
                invalid_range::<()>(&channel),
            ),
            (
                "unexpected position",
                vec![(key(3), &value), (key(4), &value), (key(5), &value)],
                invalid_range(&channel),
            ),
            (
                "malformed position",
                vec![(key(3), &value), (record_key(prefix.clone(), &[4]), &value)],
                invalid_range(&channel),
            ),
            (
                "malformed inscription",
                vec![(key(3), &value), (key(4), &invalid_value)],
                decode::<(), Inscription>(&invalid_value).unwrap_err(),
            ),
        ] {
            let store = ErasedKv::into_dyn(MemKv::new());
            let mut batch = WriteBatch::new();
            put::<()>(
                &mut batch,
                channel_prefix(INSCRIPTION_RANGE, &channel),
                &(3u64..5),
            )
            .unwrap();
            for (key, value) in entries {
                batch.put(key, value.clone());
            }
            store.write_batch(batch).unwrap();
            assert_eq!(
                restore_channel(&store, &channel, data.clone()),
                Err(error),
                "{case}"
            );
        }
    }
}
