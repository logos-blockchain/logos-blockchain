use std::{error::Error, num::NonZeroUsize, ops::RangeInclusive};

use bytes::Bytes;
use futures::stream::BoxStream;
use lb_core::{header::HeaderId, mantle::TxHash};
use lb_cryptarchia_engine::Slot;
use tokio::sync::oneshot::Sender;

use super::{ChainError, RocksBackend};
use crate::{
    StorageMsg, StorageServiceError,
    backend::{StorageBackend, StorageTransaction},
};

pub fn handle_request(msg: StorageMsg, backend: &RocksBackend) -> Result<(), StorageServiceError> {
    match msg {
        StorageMsg::Load { key, reply_channel } => handle_load(backend, &key, reply_channel),
        StorageMsg::LoadPrefix {
            prefix,
            start_key,
            end_key,
            limit,
            reply_channel,
        } => handle_load_prefix(
            backend,
            &prefix,
            start_key.as_deref(),
            end_key.as_deref(),
            limit,
            reply_channel,
        ),
        StorageMsg::Store {
            key,
            value,
            response_tx,
        } => report_write_result(backend.store(key, value), response_tx),
        StorageMsg::Remove { key, reply_channel } => handle_remove(backend, &key, reply_channel),
        StorageMsg::Execute {
            transaction,
            reply_channel,
        } => handle_execute(backend, transaction, reply_channel),

        StorageMsg::GetBlock {
            header_id,
            response_tx,
        } => handle_get_block(backend, header_id, response_tx),

        StorageMsg::StoreBlockDataAndRecovery {
            header_id,
            parent_id,
            block,
            events,
            immutable_ids,
            recovery_writes,
            response_tx,
        } => send_chain_write_result(
            backend.store_block_data_and_recovery(
                header_id,
                parent_id,
                block,
                events,
                immutable_ids,
                recovery_writes,
            ),
            response_tx,
        ),

        StorageMsg::RemoveBlock {
            header_id,
            response_tx,
        } => handle_remove_block(backend, header_id, response_tx),

        StorageMsg::GetBlockParent {
            header_id,
            response_tx,
        } => handle_get_block_parent(backend, header_id, response_tx),

        StorageMsg::GetBlockEvents {
            header_id,
            response_tx,
        } => handle_get_block_events(backend, header_id, response_tx),

        StorageMsg::StoreImmutableBlockIdsAndRecovery {
            ids,
            recovery_writes,
            response_tx,
        } => send_chain_write_result(
            backend.store_immutable_block_ids_and_recovery(ids, recovery_writes),
            response_tx,
        ),

        StorageMsg::GetImmutableBlockId { slot, response_tx } => {
            handle_get_immutable_block_id(backend, slot, response_tx)
        }

        StorageMsg::ScanImmutableBlockIds {
            slot_range,
            limit,
            response_tx,
        } => handle_scan_immutable_block_ids(backend, slot_range, limit, response_tx),

        StorageMsg::ScanImmutableBlockIdsReverse {
            slot_range,
            limit,
            response_tx,
        } => handle_scan_immutable_block_ids_reverse(backend, slot_range, limit, response_tx),

        StorageMsg::StoreTransactions {
            transactions,
            response_tx,
        } => report_write_result(backend.store_transactions(transactions), response_tx),

        StorageMsg::GetTransactions {
            tx_hashes,
            response_tx,
        } => handle_get_transactions(backend, tx_hashes, response_tx),

        StorageMsg::RemoveTransactions {
            tx_hashes,
            response_tx,
        } => report_write_result(backend.remove_transactions(&tx_hashes), response_tx),
    }
}

/// Replies with the read outcome and reports backend failures to the
/// request handler for logging and metrics.
fn send_read_result<T>(
    result: Result<T, impl Error + Send + Sync + 'static>,
    response_tx: Sender<Result<T, String>>,
    reply_error_message: impl FnOnce() -> String,
) -> Result<(), StorageServiceError> {
    match result {
        Ok(value) => response_tx
            .send(Ok(value))
            .map_err(|_| StorageServiceError::ReplyError {
                message: reply_error_message(),
            }),
        Err(error) => {
            drop(response_tx.send(Err(error.to_string())));

            Err(StorageServiceError::BackendError(error.into()))
        }
    }
}

/// Handle load message
fn handle_load(
    backend: &RocksBackend,
    key: &Bytes,
    reply_channel: Sender<Result<Option<Bytes>, String>>,
) -> Result<(), StorageServiceError> {
    send_read_result(backend.load(key), reply_channel, || format!("Load {key:?}"))
}

/// Handle load prefix message
fn handle_load_prefix(
    backend: &RocksBackend,
    prefix: &Bytes,
    start_key: Option<&[u8]>,
    end_key: Option<&[u8]>,
    limit: Option<NonZeroUsize>,
    reply_channel: Sender<Result<Vec<Bytes>, String>>,
) -> Result<(), StorageServiceError> {
    send_read_result(
        backend.load_prefix(prefix, start_key, end_key, limit),
        reply_channel,
        || format!("LoadPrefix {prefix:?}"),
    )
}

/// Handle remove message
fn handle_remove(
    backend: &RocksBackend,
    key: &Bytes,
    reply_channel: Sender<Option<Bytes>>,
) -> Result<(), StorageServiceError> {
    let result: Option<Bytes> = backend
        .remove(key)
        .map_err(|e| StorageServiceError::BackendError(e.into()))?;
    reply_channel
        .send(result)
        .map_err(|_| StorageServiceError::ReplyError {
            message: format!("Remove {key:?}"),
        })
}

/// Send the write result to the caller. Return it so `handle_storage_message`
/// can log failures and record metrics.
fn report_write_result(
    write_result: Result<(), impl Error + Send + Sync + 'static>,
    response_tx: Sender<Result<(), String>>,
) -> Result<(), StorageServiceError> {
    let caller_result = write_result.as_ref().copied().map_err(ToString::to_string);
    drop(response_tx.send(caller_result));

    write_result.map_err(|error| StorageServiceError::BackendError(error.into()))
}

/// Handle execute message
fn handle_execute(
    backend: &RocksBackend,
    transaction: <RocksBackend as StorageBackend>::Transaction,
    reply_channel: Sender<
        <<RocksBackend as StorageBackend>::Transaction as StorageTransaction>::Result,
    >,
) -> Result<(), StorageServiceError> {
    let result = backend
        .execute(transaction)
        .map_err(|e| StorageServiceError::BackendError(e.into()))?;
    reply_channel
        .send(result)
        .map_err(|_| StorageServiceError::ReplyError {
            message: "Execute transaction".to_owned(),
        })
}

fn handle_get_block(
    backend: &RocksBackend,
    header_id: HeaderId,
    response_tx: Sender<Result<Option<Bytes>, String>>,
) -> Result<(), StorageServiceError> {
    send_read_result(backend.get_block(header_id), response_tx, || {
        format!("Failed to send reply for get block request by header_id: {header_id}")
    })
}

fn send_chain_write_result(
    result: Result<(), ChainError>,
    response_tx: Sender<Result<(), String>>,
) -> Result<(), StorageServiceError> {
    let response = result.as_ref().map_err(ToString::to_string).copied();

    response_tx
        .send(response)
        .map_err(|_| StorageServiceError::ReplyError {
            message: "Failed to send reply for chain data write".to_owned(),
        })?;

    result.map_err(|error| StorageServiceError::BackendError(error.into()))
}

fn handle_get_block_parent(
    backend: &RocksBackend,
    header_id: HeaderId,
    response_tx: Sender<Result<Option<HeaderId>, String>>,
) -> Result<(), StorageServiceError> {
    send_read_result(backend.get_block_parent(header_id), response_tx, || {
        format!("Failed to send reply for get block parent request by header_id: {header_id}")
    })
}

fn handle_get_block_events(
    backend: &RocksBackend,
    header_id: HeaderId,
    response_tx: Sender<Result<Option<Bytes>, String>>,
) -> Result<(), StorageServiceError> {
    send_read_result(backend.get_block_events(header_id), response_tx, || {
        format!("Failed to send reply for get block events request by header_id: {header_id}")
    })
}

fn handle_remove_block(
    backend: &RocksBackend,
    header_id: HeaderId,
    response_tx: Sender<Option<Bytes>>,
) -> Result<(), StorageServiceError> {
    let result = backend
        .remove_block(header_id)
        .map_err(|e| StorageServiceError::BackendError(e.into()))?;
    response_tx
        .send(result)
        .map_err(|_| StorageServiceError::ReplyError {
            message: format!(
                "Failed to send reply for remove block request by header_id: {header_id}"
            ),
        })
}

fn handle_get_immutable_block_id(
    backend: &RocksBackend,
    slot: Slot,
    response_tx: Sender<Result<Option<HeaderId>, String>>,
) -> Result<(), StorageServiceError> {
    send_read_result(backend.get_immutable_block_id(slot), response_tx, || {
        format!("Failed to send reply for get_immutable_block_id request for slot:{slot:?}")
    })
}

fn handle_scan_immutable_block_ids(
    backend: &RocksBackend,
    slot_range: RangeInclusive<Slot>,
    limit: NonZeroUsize,
    response_tx: Sender<Result<Vec<HeaderId>, String>>,
) -> Result<(), StorageServiceError> {
    send_read_result(
        backend.scan_immutable_block_ids(slot_range, limit),
        response_tx,
        || "Failed to send reply for scan_immutable_block_ids request".into(),
    )
}

fn handle_scan_immutable_block_ids_reverse(
    backend: &RocksBackend,
    slot_range: RangeInclusive<Slot>,
    limit: NonZeroUsize,
    response_tx: Sender<Result<Vec<HeaderId>, String>>,
) -> Result<(), StorageServiceError> {
    send_read_result(
        backend.scan_immutable_block_ids_reverse(slot_range, limit),
        response_tx,
        || "Failed to send reply for scan_immutable_block_ids_reverse request".into(),
    )
}

fn handle_get_transactions(
    backend: &RocksBackend,
    tx_hashes: Vec<TxHash>,
    response_tx: Sender<BoxStream<'static, Result<Bytes, String>>>,
) -> Result<(), StorageServiceError> {
    let result = backend.get_transactions(tx_hashes);

    if response_tx.send(result).is_err() {
        return Err(StorageServiceError::ReplyError {
            message: "Failed to send reply for get transactions batch request".to_owned(),
        });
    }

    Ok(())
}
