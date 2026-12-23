use core::ptr;
use std::ffi::{CStr, CString, c_char};

use lb_api_common::bodies::wallet::{
    aged_notes::LeaderAgedNotesResponseBody,
    balance::WalletBalanceResponseBody,
    fund::{WalletFundRequestBody, WalletFundResponseBody},
    known_addresses::KnownAddressResponseBody,
    transfer_funds::WalletTransferFundsRequestBody,
};
use lb_c_macros::panic_to_error;
use lb_core::{
    header::HeaderId as CoreHeaderId,
    mantle::{
        Note, TxHash,
        note_set::NoteSetIndex,
        ops::channel::{ChannelId, deposit::Metadata, inscribe::Inscription},
        traits::Hashable as _,
    },
};
use lb_groth16::{Fr, fr_from_bytes, fr_to_bytes};
use lb_key_management_system_keys::keys::ZkPublicKey;
use lb_node::api::calls::{
    channel::{self, Deposit, DepositFunding},
    mempool, wallet,
    zk_channel::{self, ZkChannelDeposit as ZkChannelDepositRequest},
};

use crate::{
    LogosBlockchainNode,
    api::types::{
        hash::{Hash, HeaderId},
        known_addresses::{KnownAddressLabeled, KnownAddresses, KnownAddressesLabeled},
        leader_aged_notes::{LeaderAgedNote, LeaderAgedNotes, NoteSetKind},
        value::Value,
        wallet_notes::{WalletNote, WalletNotes},
    },
    errors::{OperationStatus, OperationStatusCode},
    result::{FfiStatusResult, StatusResult},
    return_error_if_null_pointer, unwrap_or_return_error,
};

pub(crate) fn get_known_addresses_sync(
    node: &LogosBlockchainNode,
) -> StatusResult<Vec<ZkPublicKey>> {
    node.call(
        "Failed to get known addresses",
        wallet::known_addresses(node.get_overwatch_handle()),
    )
}

pub type FfiKnownAddressesResult = FfiStatusResult<KnownAddresses>;

/// Retrieves the list of known wallet addresses from the Logos Blockchain node.
///
/// This function queries the wallet service for all known zero-knowledge public
/// keys (wallet addresses) and returns them as a C-compatible structure
/// containing an array of byte pointers.
///
/// # Arguments
///
/// - `node`: A non-null pointer to a [`LogosBlockchainNode`] instance from
///   which the known addresses will be retrieved.
///
/// # Returns
///
/// Returns a [`FfiKnownAddressesResult`] containing:
/// - On success: A [`KnownAddresses`] struct with an array of pointers to
///   32-byte address representations and the array length.
/// - On failure: An [`OperationStatus`] error indicating the reason for
///   failure.
///
/// # Errors
///
/// This function returns an error in the following cases:
/// - [`OperationStatusCode::NullPointer`](OperationStatusCode::NullPointer) if
///   the `node` pointer is null.
/// - [`OperationStatusCode::NotFound`](OperationStatusCode::NotFound) if the
///   wallet addresses cannot be retrieved from the wallet service.
///
/// # Safety
///
/// This function is unsafe because it:
/// - Dereferences the raw `node` pointer, which must be valid and properly
///   aligned.
/// - Returns raw pointers to heap-allocated memory that must be properly freed.
///
/// The caller must ensure:
/// - The `node` pointer is non-null and points to a valid
///   [`LogosBlockchainNode`] instance.
/// - The `node` pointer remains valid for the duration of this function call.
/// - The returned [`KnownAddresses`] is properly freed using
///   [`free_known_addresses`] to prevent memory leaks.
///
/// # Memory Management
///
/// This function allocates memory for:
/// - An array of pointers to 32-byte address data.
/// - Each individual 32-byte address array.
///
/// The caller **must** free this memory using the [`free_known_addresses`]
/// function when the addresses are no longer needed. Failure to do so will
/// result in memory leaks.
///
/// # Example
///
/// ```c
/// // C usage example
/// LogosBlockchainNode* node = create_node();
/// KnownAddressesResult result = get_known_addresses(node);
///
/// if (result.error.is_ok()) {
///     KnownAddresses addresses = result.value;
///     for (size_t i = 0; i < addresses.len; i++) {
///         uint8_t* address = addresses.addresses[i];
///         // Use the 32-byte address...
///     }
///     free_known_addresses(addresses);
/// }
/// ```
#[panic_to_error]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn get_known_addresses(
    node: *const LogosBlockchainNode,
) -> FfiKnownAddressesResult {
    return_error_if_null_pointer!(node);

    let node = unsafe { &*node };
    let addresses = unwrap_or_return_error!(get_known_addresses_sync(node));

    let address_pointers: Vec<*mut u8> = addresses
        .into_iter()
        .map(|pk| {
            let bytes = fr_to_bytes(pk.as_fr());
            Box::into_raw(Box::new(bytes)).cast::<u8>()
        })
        .collect();
    let len = address_pointers.len();
    let addresses_ptr = Box::leak(address_pointers.into_boxed_slice()).as_mut_ptr();

    FfiKnownAddressesResult::ok(KnownAddresses {
        addresses: addresses_ptr,
        len,
    })
}

/// Frees the memory allocated for a [`KnownAddresses`] structure.
///
/// This function deallocates all memory associated with a [`KnownAddresses`]
/// structure, including:
/// - The array of pointers to individual address data.
/// - Each individual 32-byte address array.
///
/// This function **must** be called to free the memory allocated by
/// [`get_known_addresses`] to prevent memory leaks.
///
/// # Arguments
///
/// - `addresses`: A [`KnownAddresses`] structure previously returned by
///   [`get_known_addresses`]. This structure will be consumed and all its
///   associated memory will be freed.
///
/// # Safety
///
/// This function is unsafe because it:
/// - Reconstructs `Vec` and `Box` types from raw pointers using
///   [`Vec::from_raw_parts`] and [`Box::from_raw`].
/// - Assumes the pointers in `addresses` were allocated by
///   [`get_known_addresses`].
///
/// The caller must ensure:
/// - The `addresses` parameter was obtained from [`get_known_addresses`].
/// - The `addresses` parameter has not been previously freed.
/// - No other references to the address data exist after this call.
/// - This function is called exactly once per [`KnownAddresses`] instance.
///
/// Violating these requirements will result in undefined behavior, including
/// double-free errors or use-after-free bugs.
///
/// # Example
///
/// ```c
/// // C usage example
/// LogosBlockchainNode* node = create_node();
/// KnownAddressesResult result = get_known_addresses(node);
///
/// if (result.error.is_ok()) {
///     KnownAddresses addresses = result.value;
///
///     // Use the addresses...
///     for (size_t i = 0; i < addresses.len; i++) {
///         uint8_t* address = addresses.addresses[i];
///         // Process the 32-byte address...
///     }
///
///     // Free the memory when done
///     free_known_addresses(addresses);
/// }
/// ```
///
/// The value must be passed back exactly as it was returned: its pointer and
/// length decide what is freed.
#[panic_to_error]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn free_known_addresses(addresses: KnownAddresses) -> OperationStatus {
    return_error_if_null_pointer!(addresses.addresses);
    let address_pointers = unsafe {
        Box::from_raw(ptr::slice_from_raw_parts_mut(
            addresses.addresses,
            addresses.len,
        ))
    };
    for address_pointer in address_pointers {
        // A null entry owns nothing. Skipping it rather than returning keeps
        // the entries after it from leaking.
        if address_pointer.is_null() {
            continue;
        }
        unsafe { drop(Box::from_raw(address_pointer.cast::<[u8; 32]>())) };
    }
    OperationStatus::OK
}

pub(crate) fn get_known_addresses_labeled_sync(
    node: &LogosBlockchainNode,
) -> StatusResult<Vec<KnownAddressResponseBody>> {
    node.call(
        "Failed to get labeled known addresses",
        wallet::known_addresses_labeled(node.get_overwatch_handle()),
    )
}

pub type FfiKnownAddressesLabeledResult = FfiStatusResult<KnownAddressesLabeled>;

/// Lists every key the wallet holds, as [`get_known_addresses`] does, each
/// with its kind: an account key or a proof-of-work reward key.
///
/// # Returns
///
/// A [`FfiKnownAddressesLabeledResult`] with the addresses on success, or an
/// [`OperationStatus`] error on failure. Public keys are in little-endian
/// format.
///
/// # Safety
///
/// `node` must be a valid pointer to a running [`LogosBlockchainNode`]. The
/// caller must free the returned [`KnownAddressesLabeled`] with
/// [`free_known_addresses_labeled`] exactly once.
#[panic_to_error]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn get_known_addresses_labeled(
    node: *const LogosBlockchainNode,
) -> FfiKnownAddressesLabeledResult {
    return_error_if_null_pointer!(node);
    let node = unsafe { &*node };
    let addresses = unwrap_or_return_error!(get_known_addresses_labeled_sync(node));
    FfiKnownAddressesLabeledResult::ok(known_addresses_labeled(addresses))
}

fn known_addresses_labeled(addresses: Vec<KnownAddressResponseBody>) -> KnownAddressesLabeled {
    if addresses.is_empty() {
        return KnownAddressesLabeled::zero();
    }
    let addresses: Vec<KnownAddressLabeled> = addresses
        .into_iter()
        .map(KnownAddressLabeled::from)
        .collect();
    let len = addresses.len();
    KnownAddressesLabeled {
        addresses: Box::leak(addresses.into_boxed_slice()).as_mut_ptr(),
        len,
    }
}

/// Frees the memory allocated for a [`KnownAddressesLabeled`] structure.
///
/// # Safety
///
/// The caller must only pass values returned by [`get_known_addresses_labeled`]
/// and must call this exactly once per result.
///
/// The value must be passed back exactly as it was returned: its pointer and
/// length decide what is freed.
#[panic_to_error]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn free_known_addresses_labeled(
    addresses: KnownAddressesLabeled,
) -> OperationStatus {
    if addresses.len == 0 {
        return OperationStatus::OK;
    }
    return_error_if_null_pointer!(addresses.addresses);
    let addresses = unsafe {
        Box::from_raw(ptr::slice_from_raw_parts_mut(
            addresses.addresses,
            addresses.len,
        ))
    };
    drop(addresses);
    OperationStatus::OK
}

/// Get the balance of a wallet address
///
/// This is a synchronous wrapper around [`WalletApi::get_balance`].
///
/// # Arguments
///
/// - `node`: A [`LogosBlockchainNode`] instance.
/// - `tip`: The header ID to query the balance at.
/// - `wallet_address`: The public key of the wallet address to query.
///
/// # Returns
///
/// A `Result` containing an [`Option<Value>`] on success, or an
/// [`OperationStatus`] error on failure.
pub(crate) fn get_balance_sync(
    node: &LogosBlockchainNode,
    tip: Option<CoreHeaderId>,
    wallet_address: ZkPublicKey,
) -> StatusResult<WalletBalanceResponseBody> {
    node.call(
        "Failed to get balance",
        wallet::balance(node.get_overwatch_handle(), tip, wallet_address),
    )
}

pub type FfiBalanceResult = FfiStatusResult<Value>;

/// Get the balance of a wallet address
///
/// # Arguments
///
/// - `node`: A non-null pointer to a [`LogosBlockchainNode`] instance.
/// - `wallet_address`: A non-null pointer to the 32-byte public key of the
///   wallet address to query.
/// - `optional_tip`: An optional pointer to the header ID to query the balance
///   at. If null, the current tip will be used.
///
/// # Returns
///
/// A [`FfiStatusResult`] containing the balance on success, or an
/// [`OperationStatus`] error on failure.
///
/// # Safety
///
/// This function is unsafe because it dereferences raw pointers. The caller
/// must ensure that all pointers are valid.
#[panic_to_error]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn get_balance(
    node: *const LogosBlockchainNode,
    wallet_address: *const u8,
    optional_tip: *const HeaderId,
) -> FfiBalanceResult {
    return_error_if_null_pointer!(node);
    return_error_if_null_pointer!(wallet_address);
    let node = unsafe { &*node };
    let tip = (!optional_tip.is_null()).then(|| CoreHeaderId::from(unsafe { *optional_tip }));
    let wallet_address_bytes = unsafe { std::slice::from_raw_parts(wallet_address, 32) };
    let wallet_address = unwrap_or_return_error!(
        fr_from_bytes(wallet_address_bytes)
            .map(ZkPublicKey::new)
            .map_err(|error| {
                OperationStatus::error(
                    OperationStatusCode::DynError,
                    format!("Invalid wallet address: {error:?}"),
                )
            })
    );

    let balance = unwrap_or_return_error!(get_balance_sync(node, tip, wallet_address));
    FfiBalanceResult::ok(balance.balance)
}

pub type FfiWalletNotesResult = FfiStatusResult<WalletNotes>;

/// Retrieves the spendable notes (UTXOs) of a wallet address.
///
/// # Arguments
///
/// - `node`: A non-null pointer to a [`LogosBlockchainNode`] instance.
/// - `wallet_address`: A non-null pointer to the 32-byte public key of the
///   wallet address to query.
/// - `optional_tip`: An optional pointer to the header ID to query at. If null,
///   the current tip will be used.
///
/// # Returns
///
/// A [`FfiWalletNotesResult`] containing the tip and the array of notes on
/// success, or an [`OperationStatus`] error on failure. Note commitments are in
/// little-endian format.
///
/// # Safety
///
/// This function is unsafe because it dereferences raw pointers. The caller
/// must ensure that all pointers are valid, and must free the returned
/// [`WalletNotes`] with [`free_wallet_notes`] exactly once.
#[panic_to_error]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn get_wallet_notes(
    node: *const LogosBlockchainNode,
    wallet_address: *const u8,
    optional_tip: *const HeaderId,
) -> FfiWalletNotesResult {
    return_error_if_null_pointer!(node);
    return_error_if_null_pointer!(wallet_address);
    let node = unsafe { &*node };
    let tip = (!optional_tip.is_null()).then(|| CoreHeaderId::from(unsafe { *optional_tip }));
    let wallet_address_bytes = unsafe { std::slice::from_raw_parts(wallet_address, 32) };
    let wallet_address = unwrap_or_return_error!(
        fr_from_bytes(wallet_address_bytes)
            .map(ZkPublicKey::new)
            .map_err(|error| {
                OperationStatus::error(
                    OperationStatusCode::DynError,
                    format!("Invalid wallet address: {error:?}"),
                )
            })
    );

    let balance = unwrap_or_return_error!(get_balance_sync(node, tip, wallet_address));
    let notes: Vec<WalletNote> = balance
        .notes
        .into_iter()
        .map(|(commitment, value)| WalletNote {
            commitment: fr_to_bytes(&commitment.0),
            value,
        })
        .collect();
    let len = notes.len();
    let notes_ptr = Box::leak(notes.into_boxed_slice()).as_mut_ptr();
    FfiWalletNotesResult::ok(WalletNotes {
        tip: balance.tip.into(),
        notes: notes_ptr,
        len,
    })
}

/// Gets the wallet notes that are aged enough to take part in the leadership
/// lottery.
///
/// This is a synchronous wrapper around
/// [`WalletApi::get_leader_aged_notes_info`].
///
/// # Arguments
///
/// - `node`: A [`LogosBlockchainNode`] instance.
/// - `tip`: The header ID to query at, or `None` for the current tip.
///
/// # Returns
///
/// A [`Result`] containing the resolved tip and the eligible UTXOs on success,
/// or an [`OperationStatus`] error on failure.
pub(crate) fn get_leader_aged_notes_sync(
    node: &LogosBlockchainNode,
    tip: Option<CoreHeaderId>,
) -> StatusResult<LeaderAgedNotesResponseBody> {
    node.call(
        "Failed to get leader aged notes",
        wallet::leader_aged_notes(node.get_overwatch_handle(), tip),
    )
}

pub type FfiLeaderAgedNotesResult = FfiStatusResult<LeaderAgedNotes>;

/// Reports which of the wallet's notes are old enough to take part in the
/// leadership lottery, i.e. whether this node can currently win a slot.
///
/// # Arguments
///
/// - `node`: A non-null pointer to a [`LogosBlockchainNode`] instance.
/// - `optional_tip`: An optional pointer to the header ID to query at. If null,
///   the current tip is used.
///
/// # Returns
///
/// A [`FfiLeaderAgedNotesResult`] containing the tip and the eligible notes on
/// success, or an [`OperationStatus`] error on failure. A successful result
/// with `len == 0` means the node has no eligible notes at that tip. Note
/// commitments and public keys are in little-endian format.
///
/// # Safety
///
/// This function is unsafe because it dereferences raw pointers. The caller
/// must ensure that all pointers are valid, and must free the returned
/// [`LeaderAgedNotes`] with [`free_leader_aged_notes`] exactly once.
#[panic_to_error]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn get_leader_aged_notes(
    node: *const LogosBlockchainNode,
    optional_tip: *const HeaderId,
) -> FfiLeaderAgedNotesResult {
    return_error_if_null_pointer!(node);
    let node = unsafe { &*node };
    let tip = (!optional_tip.is_null()).then(|| CoreHeaderId::from(unsafe { *optional_tip }));

    let response = unwrap_or_return_error!(get_leader_aged_notes_sync(node, tip));

    let notes: Vec<LeaderAgedNote> = response
        .notes
        .into_iter()
        .map(|note| LeaderAgedNote {
            commitment: fr_to_bytes(&note.commitment.0),
            note_set: note.note_set.into(),
            value: note.value,
            public_key: fr_to_bytes(&note.public_key.into()),
        })
        .collect();

    let len = notes.len();
    let notes_ptr = Box::leak(notes.into_boxed_slice()).as_mut_ptr();

    FfiLeaderAgedNotesResult::ok(LeaderAgedNotes {
        tip: response.tip.into(),
        notes: notes_ptr,
        len,
        total_value: response.total_value,
    })
}

/// Frees the memory allocated for a [`LeaderAgedNotes`] structure.
///
/// # Safety
///
/// This function is unsafe because it reconstructs a boxed slice from a raw
/// pointer. The caller must only pass values returned by
/// [`get_leader_aged_notes`] and must call this exactly once per result.
///
/// The value must be passed back exactly as it was returned: its pointer and
/// length decide what is freed.
#[panic_to_error]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn free_leader_aged_notes(notes: LeaderAgedNotes) -> OperationStatus {
    return_error_if_null_pointer!(notes.notes);
    let notes = unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(notes.notes, notes.len)) };
    drop(notes);
    OperationStatus::OK
}

/// Frees the memory allocated for a [`WalletNotes`] structure.
///
/// # Safety
///
/// This function is unsafe because it reconstructs a boxed slice from a raw
/// pointer. The caller must only pass values returned by [`get_wallet_notes`]
/// and must call this exactly once per result.
///
/// The value must be passed back exactly as it was returned: its pointer and
/// length decide what is freed.
#[panic_to_error]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn free_wallet_notes(notes: WalletNotes) -> OperationStatus {
    return_error_if_null_pointer!(notes.notes);
    let notes = unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(notes.notes, notes.len)) };
    drop(notes);
    OperationStatus::OK
}

#[repr(C)]
pub struct TransferFundsArguments {
    pub optional_tip: *const HeaderId,
    pub change_public_key: *const u8,
    pub funding_public_keys: *const *const u8,
    pub funding_public_keys_len: usize,
    pub recipient_public_key: *const u8,
    pub amount: u64,
}

impl TransferFundsArguments {
    /// Validates the arguments of the [`TransferFundsArguments`] struct.
    ///
    /// # Returns
    ///
    /// A `Result` indicating success or containing an [`OperationStatus`]
    /// error describing the first invalid argument found.
    ///
    /// # Safety
    ///
    /// This function is unsafe because it dereferences raw pointers. The caller
    /// must ensure that all pointers are valid.
    pub unsafe fn validate(&self) -> Result<(), OperationStatus> {
        if self.change_public_key.is_null() {
            return Err(OperationStatus::error(
                OperationStatusCode::NullPointer,
                "TransferFunds contains a null `change_public_key` pointer.",
            ));
        }
        if self.funding_public_keys.is_null() {
            return Err(OperationStatus::error(
                OperationStatusCode::NullPointer,
                "TransferFunds contains a null `funding_public_keys` pointer.",
            ));
        }

        for i in 0..self.funding_public_keys_len {
            let funding_public_key_pointer = unsafe { self.funding_public_keys.add(i) };
            let funding_public_key = unsafe { *funding_public_key_pointer };
            if funding_public_key.is_null() {
                return Err(OperationStatus::error(
                    OperationStatusCode::NullPointer,
                    format!("TransferFunds contains a null pointer at `funding_public_keys[{i}]`."),
                ));
            }
        }

        if self.recipient_public_key.is_null() {
            return Err(OperationStatus::error(
                OperationStatusCode::NullPointer,
                "TransferFunds contains a null `recipient_public_key` pointer.",
            ));
        }
        Ok(())
    }
}

/// Transfer funds from some addresses to another.
///
/// This is a synchronous wrapper around [`WalletApi::transfer_funds`].
///
/// This function does not validate the arguments. It assumes they have already
/// been validated.
///
/// # Arguments
///
/// - `node`: A [`LogosBlockchainNode`] instance.
/// - `tip`: The header ID at which to perform the transfer.
/// - `change_public_key`: The public key to receive any change from the
///   transaction.
/// - `funding_public_keys`: A vector of public keys to fund the transaction.
/// - `recipient_public_key`: The public key of the recipient.
/// - `amount`: The amount to transfer.
///
/// # Returns
///
/// A `Result` containing a [`SignedOps`] and the recipient [`Note`] it creates
/// on success, or an [`OperationStatus`] error on failure.
pub(crate) fn transfer_funds_sync(
    node: &LogosBlockchainNode,
    request: WalletTransferFundsRequestBody,
) -> StatusResult<(TxHash, Note)> {
    let prepared = node.call(
        "Failed to transfer funds",
        wallet::prepare_transfer(node.get_overwatch_handle(), request),
    )?;
    node.call(
        "Failed to add transaction to mempool",
        mempool::add_tx(node.get_overwatch_handle(), prepared.transaction),
    )?;
    Ok((prepared.hash, prepared.recipient_note))
}

#[repr(C)]
#[derive(Default)]
pub struct TransferFunds {
    /// The transaction hash, in little-endian format.
    pub hash: Hash,
    /// The recipient note's nonce, a little-endian field element.
    pub recipient_note_nonce: Hash,
}

pub type FfiTransferFundsResult = FfiStatusResult<TransferFunds>;

/// Transfer funds from some addresses to another.
///
/// # Arguments
///
/// - `node`: A non-null pointer to a [`LogosBlockchainNode`] instance.
/// - `arguments`: A non-null pointer to a [`TransferFundsArguments`] struct
///   containing the transaction arguments.
///
/// # Returns
///
/// A [`FfiTransferFundsResult`] containing a [`TransferFunds`] on success, or
/// an [`OperationStatus`] error on failure.
///
/// # Safety
///
/// This function is unsafe because it dereferences raw pointers. The caller
/// must ensure that all pointers are valid.
#[panic_to_error]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn transfer_funds(
    node: *const LogosBlockchainNode,
    arguments: *const TransferFundsArguments,
) -> FfiTransferFundsResult {
    return_error_if_null_pointer!(node);
    return_error_if_null_pointer!(arguments);
    let arguments = unsafe { &*arguments };
    unwrap_or_return_error!(unsafe { arguments.validate() });

    let change_public_key =
        unwrap_or_return_error!(unsafe { parse_public_key(arguments.change_public_key) });
    let funding_public_keys = {
        let funding_public_keys_pointers = unsafe {
            std::slice::from_raw_parts(
                arguments.funding_public_keys,
                arguments.funding_public_keys_len,
            )
        };
        unwrap_or_return_error!(
            funding_public_keys_pointers
                .iter()
                .map(|funding_public_key_pointer| unsafe {
                    parse_public_key(*funding_public_key_pointer)
                })
                .collect::<StatusResult<Vec<_>>>()
        )
    };
    let recipient_public_key =
        unwrap_or_return_error!(unsafe { parse_public_key(arguments.recipient_public_key) });
    let amount = Value::from(arguments.amount);

    let node = unsafe { &*node };
    let tip = (!arguments.optional_tip.is_null())
        .then(|| CoreHeaderId::from(unsafe { *arguments.optional_tip }));

    let (hash, recipient_note) = unwrap_or_return_error!(transfer_funds_sync(
        node,
        WalletTransferFundsRequestBody {
            tip,
            change_public_key,
            funding_public_keys,
            recipient_public_key,
            amount,
        },
    ));
    FfiTransferFundsResult::ok(TransferFunds {
        hash: hash.0,
        recipient_note_nonce: fr_to_bytes(&recipient_note.nonce),
    })
}

/// Parses a 32-byte little-endian buffer into a [`ZkPublicKey`].
///
/// Validates that the bytes encode a canonical field element (rather than
/// silently reducing modulo the field order), matching the parsing used by
/// [`get_balance`] and [`get_wallet_notes`].
///
/// # Safety
///
/// `pointer` must be non-null and point to at least 32 readable bytes.
pub(crate) unsafe fn parse_public_key(pointer: *const u8) -> StatusResult<ZkPublicKey> {
    let bytes = unsafe { std::slice::from_raw_parts(pointer, 32) };
    fr_from_bytes(bytes).map(ZkPublicKey::new).map_err(|error| {
        OperationStatus::error(
            OperationStatusCode::DynError,
            format!("Invalid public key: {error:?}"),
        )
    })
}

/// Parses a 32-byte little-endian buffer into a note nonce.
///
/// Bytes that don't encode a canonical field element are rejected.
///
/// # Safety
///
/// `pointer` must be non-null and point to at least 32 readable bytes.
unsafe fn parse_nonce(pointer: *const u8) -> StatusResult<Fr> {
    let bytes = unsafe { std::slice::from_raw_parts(pointer, 32) };
    fr_from_bytes(bytes).map_err(|error| {
        OperationStatus::error(
            OperationStatusCode::DynError,
            format!("Invalid nonce: {error:?}"),
        )
    })
}

/// Arguments for [`import_note`].
#[repr(C)]
pub struct ImportNoteArguments {
    /// The value of the note.
    pub value: u64,
    /// The 32-byte nonce of the note, which [`transfer_funds`] returns to the
    /// sender as `recipient_note_nonce`.
    pub nonce: *const u8,
    /// The 32-byte public key the note is paid to.
    /// The key must belong to this node's wallet.
    pub public_key: *const u8,
    /// Optional pointer to the 32-byte staking key of the note.
    /// If null, it is `public_key`, as in every note [`transfer_funds`]
    /// creates.
    pub optional_stake_public_key: *const u8,
    /// The kind of the note set holding the note, a [`NoteSetKind`] value:
    /// `Ledger` for a note [`transfer_funds`] creates.
    pub note_set_kind: u32,
    /// The 32-byte ID of the channel holding the note.
    /// Required if `note_set_kind` is `Channel`, ignored otherwise.
    pub channel_id: *const u8,
}

impl ImportNoteArguments {
    /// Validates that all required pointers are non-null.
    fn validate(&self) -> Result<(), OperationStatus> {
        if self.nonce.is_null() {
            return Err(OperationStatus::error(
                OperationStatusCode::NullPointer,
                "ImportNote contains a null `nonce` pointer.",
            ));
        }
        if self.public_key.is_null() {
            return Err(OperationStatus::error(
                OperationStatusCode::NullPointer,
                "ImportNote contains a null `public_key` pointer.",
            ));
        }
        if self.note_set_kind == NoteSetKind::Channel as u32 && self.channel_id.is_null() {
            return Err(OperationStatus::error(
                OperationStatusCode::NullPointer,
                "ImportNote contains a null `channel_id` pointer.",
            ));
        }
        Ok(())
    }

    /// The note the arguments describe.
    ///
    /// Its staking key is `public_key` unless `optional_stake_public_key` is
    /// given.
    ///
    /// # Safety
    ///
    /// [`Self::validate`] must have passed, and every non-null pointer must
    /// point to at least 32 readable bytes.
    unsafe fn note(&self) -> StatusResult<Note> {
        let nonce = unsafe { parse_nonce(self.nonce) }?;
        let public_key = unsafe { parse_public_key(self.public_key) }?;
        let mut note = Note::new(self.value, nonce, public_key);
        if !self.optional_stake_public_key.is_null() {
            note.stake_public_key = unsafe { parse_public_key(self.optional_stake_public_key) }?;
        }
        Ok(note)
    }

    /// The note set holding the note.
    ///
    /// # Safety
    ///
    /// [`Self::validate`] must have passed, and `channel_id`, when read, must
    /// point to at least 32 readable bytes.
    unsafe fn note_set(&self) -> StatusResult<NoteSetIndex> {
        Ok(match NoteSetKind::try_from(self.note_set_kind)? {
            NoteSetKind::Ledger => NoteSetIndex::Ledger,
            NoteSetKind::Sdp => NoteSetIndex::Sdp,
            NoteSetKind::Channel => {
                let channel_id = unsafe { *self.channel_id.cast::<[u8; 32]>() };
                NoteSetIndex::Channel(ChannelId::from(channel_id))
            }
        })
    }
}

/// Imports a note into the node's wallet.
///
/// This is a synchronous wrapper around [`wallet::import_note`].
///
/// # Arguments
///
/// - `node`: A [`LogosBlockchainNode`] instance.
/// - `note`: The note to import.
/// - `note_set`: The note set holding the note.
///
/// # Returns
///
/// `Ok(())` on success, or an [`OperationStatus`] error on failure.
pub(crate) fn import_note_sync(
    node: &LogosBlockchainNode,
    note: Note,
    note_set: NoteSetIndex,
) -> StatusResult<()> {
    node.call(
        "Failed to import the note",
        wallet::import_note(node.get_overwatch_handle(), note, note_set),
    )
}

/// Imports a note paid to this node's wallet by a transaction it did not build.
///
/// The wallet adopts the note when it applies the block that creates it, so
/// the note **must be imported before that block**. Importing it later also
/// succeeds, but the wallet does not see the note. Success doesn't mean that
/// the note exists.
///
/// # Arguments
///
/// - `node`: A non-null pointer to a [`LogosBlockchainNode`] instance.
/// - `arguments`: A non-null pointer to an [`ImportNoteArguments`].
///
/// # Returns
///
/// [`OperationStatus::OK`] once the wallet stored the note, or an
/// [`OperationStatus`] error on failure, such as a `public_key` that isn't one
/// of the wallet.
///
/// # Safety
///
/// This function is unsafe because it dereferences raw pointers. The caller
/// must ensure that all pointers are valid.
#[panic_to_error]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn import_note(
    node: *const LogosBlockchainNode,
    arguments: *const ImportNoteArguments,
) -> OperationStatus {
    return_error_if_null_pointer!(node);
    return_error_if_null_pointer!(arguments);
    let arguments = unsafe { &*arguments };
    unwrap_or_return_error!(arguments.validate());
    let note = unwrap_or_return_error!(unsafe { arguments.note() });
    let note_set = unwrap_or_return_error!(unsafe { arguments.note_set() });

    let node = unsafe { &*node };
    unwrap_or_return_error!(import_note_sync(node, note, note_set));
    OperationStatus::OK
}

pub type FfiChannelDepositResult = FfiStatusResult<Hash>;

/// Arguments for [`channel_deposit`].
///
/// The node's wallet splits a note of exactly `amount` from the notes of
/// `funding_public_key` (which owns them and any change), the deposit moves it
/// into the channel as a note of `holder_public_key`, and the wallet pays the
/// fees of the transaction from other notes of `funding_public_key`.
#[repr(C)]
pub struct ChannelDepositArguments {
    /// Optional pointer to the header ID to build against. If null, the current
    /// tip is used.
    pub optional_tip: *const HeaderId,
    /// The 32-byte channel ID to deposit into.
    pub channel_id: *const u8,
    /// The 32-byte public key funding the deposit and its fees (owns the
    /// funding notes and any change).
    pub funding_public_key: *const u8,
    /// The 32-byte public key holding the deposited note in the channel.
    pub holder_public_key: *const u8,
    /// The exact amount to deposit into the channel.
    pub amount: u64,
    /// Optional metadata bytes attached to the deposit. May be null iff
    /// `metadata_len` is 0.
    pub metadata: *const u8,
    pub metadata_len: usize,
}

impl ChannelDepositArguments {
    /// Validates that all required pointers are non-null.
    ///
    /// # Safety
    ///
    /// This function dereferences raw pointers.
    pub unsafe fn validate(&self) -> Result<(), OperationStatus> {
        if self.channel_id.is_null() {
            return Err(OperationStatus::error(
                OperationStatusCode::NullPointer,
                "ChannelDeposit contains a null `channel_id` pointer.",
            ));
        }
        if self.funding_public_key.is_null() {
            return Err(OperationStatus::error(
                OperationStatusCode::NullPointer,
                "ChannelDeposit contains a null `funding_public_key` pointer.",
            ));
        }
        if self.holder_public_key.is_null() {
            return Err(OperationStatus::error(
                OperationStatusCode::NullPointer,
                "ChannelDeposit contains a null `holder_public_key` pointer.",
            ));
        }
        if self.metadata.is_null() && self.metadata_len != 0 {
            return Err(OperationStatus::error(
                OperationStatusCode::NullPointer,
                "ChannelDeposit contains a null `metadata` pointer with non-zero length.",
            ));
        }
        if self.amount == 0 {
            return Err(OperationStatus::error(
                OperationStatusCode::RuntimeError,
                "ChannelDeposit `amount` must be greater than zero.",
            ));
        }
        Ok(())
    }
}

/// Builds, signs and submits a channel deposit of exactly `amount`.
///
/// This mirrors the node's `channel_deposit` HTTP handler: the wallet splits a
/// note of exactly `amount` from the notes of `funding_public_key` (change to
/// the same key), the [`DepositOp`] spends it to a note of `holder_public_key`,
/// and the wallet funds the fees of the transaction from other notes of
/// `funding_public_key`, with the priority reserve of its configuration. The
/// split and the deposit carry no excess, so the fees come from this funding
/// alone.
///
/// # Arguments
///
/// - `node`: A [`LogosBlockchainNode`] instance.
/// - `tip`: The header ID to split the note and sign against.
/// - `channel_id`: The channel to deposit into.
/// - `funding_public_key`: Owns the funding notes and the change, and pays the
///   fees.
/// - `holder_public_key`: Holds the deposited note.
/// - `amount`: The exact amount to deposit.
/// - `metadata`: Metadata attached to the deposit.
///
/// # Returns
///
/// A [`Result`] containing the submitted [`SignedOps`] on success, or
/// an [`OperationStatus`] error on failure.
pub(crate) fn channel_deposit_sync(
    node: &LogosBlockchainNode,
    tip: Option<CoreHeaderId>,
    channel_id: ChannelId,
    funding_public_key: ZkPublicKey,
    holder_public_key: ZkPublicKey,
    amount: Value,
    metadata: Metadata,
) -> StatusResult<TxHash> {
    let prepared = node.call(
        "Failed to deposit to channel",
        channel::prepare_deposit(
            node.get_overwatch_handle(),
            Deposit {
                channel_id,
                amount,
                holder_public_key,
                metadata,
                funding: DepositFunding {
                    tip,
                    change_public_key: funding_public_key,
                    funding_public_keys: vec![funding_public_key],
                    max_tx_fee: None,
                },
            },
        ),
    )?;
    node.call(
        "Failed to add transaction to mempool",
        mempool::add_tx(node.get_overwatch_handle(), prepared.transaction),
    )?;
    Ok(prepared.hash)
}

/// Submits an amount-based channel deposit.
///
/// The node's wallet splits a note of exactly `amount` from the funding notes,
/// so the channel receives exactly `amount`, held by `holder_public_key`, and
/// pays the fees of the transaction from other funding notes. A deposit the
/// funding notes cannot also pay the fees of fails, and releases the notes it
/// reserved.
///
/// # Arguments
///
/// - `node`: A non-null pointer to a [`LogosBlockchainNode`] instance.
/// - `arguments`: A non-null pointer to a [`ChannelDepositArguments`].
///
/// # Returns
///
/// A [`FfiChannelDepositResult`] containing the submitted transaction [`Hash`]
/// (little-endian) on success, or an [`OperationStatus`] error on failure.
///
/// # Safety
///
/// This function is unsafe because it dereferences raw pointers. The caller
/// must ensure that all pointers are valid.
#[panic_to_error]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn channel_deposit(
    node: *const LogosBlockchainNode,
    arguments: *const ChannelDepositArguments,
) -> FfiChannelDepositResult {
    return_error_if_null_pointer!(node);
    return_error_if_null_pointer!(arguments);
    let arguments = unsafe { &*arguments };
    unwrap_or_return_error!(unsafe { arguments.validate() });

    let channel_id = {
        let bytes = unsafe { std::slice::from_raw_parts(arguments.channel_id, 32) };
        let Ok(array): Result<[u8; 32], _> = bytes.try_into() else {
            return FfiChannelDepositResult::err(OperationStatus::error(
                OperationStatusCode::RuntimeError,
                "Invalid channel_id length.",
            ));
        };
        ChannelId::from(array)
    };
    let funding_public_key =
        unwrap_or_return_error!(unsafe { parse_public_key(arguments.funding_public_key) });
    let holder_public_key =
        unwrap_or_return_error!(unsafe { parse_public_key(arguments.holder_public_key) });
    let amount = Value::from(arguments.amount);

    let metadata_bytes = if arguments.metadata_len == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(arguments.metadata, arguments.metadata_len) }.to_vec()
    };
    let metadata = unwrap_or_return_error!(Metadata::try_new(metadata_bytes, u32::MAX).map_err(
        |error| {
            OperationStatus::error(
                OperationStatusCode::DynError,
                format!("Invalid metadata: {error:?}"),
            )
        }
    ));

    let node = unsafe { &*node };
    let tip = (!arguments.optional_tip.is_null())
        .then(|| CoreHeaderId::from(unsafe { *arguments.optional_tip }));

    let hash = unwrap_or_return_error!(channel_deposit_sync(
        node,
        tip,
        channel_id,
        funding_public_key,
        holder_public_key,
        amount,
        metadata,
    ));
    FfiChannelDepositResult::ok(hash.0)
}

/// A ZK channel deposit submitted by [`zk_channel_deposit`].
#[repr(C)]
#[derive(Default)]
pub struct ZkChannelDeposit {
    /// The hash of the submitted transaction.
    pub transaction_hash: Hash,
    /// The `op_id` of the deposit, which a step of the ZK channel lists to mint
    /// it.
    pub deposit_id: Hash,
}

pub type FfiZkChannelDepositResult = FfiStatusResult<ZkChannelDeposit>;

/// Arguments for [`zk_channel_deposit`].
///
/// The node's wallet splits a note of exactly `amount` from the notes of
/// `funding_public_key` (which owns them and any change), the deposit spends it
/// into the ZK channel, where it waits until a step of the ZK channel mints it,
/// and the wallet pays the fees of the transaction from other notes of
/// `funding_public_key`.
#[repr(C)]
pub struct ZkChannelDepositArguments {
    /// Optional pointer to the header ID to build against. If null, the current
    /// tip is used.
    pub optional_tip: *const HeaderId,
    /// The 32-byte ZK channel ID to deposit into.
    pub zk_channel_id: *const u8,
    /// The 32-byte public key funding the deposit and its fees (owns the
    /// funding notes and any change).
    pub funding_public_key: *const u8,
    /// The exact amount to deposit into the ZK channel.
    pub amount: u64,
    /// The 32-byte little-endian field element the depositor expects from the
    /// ZK channel, `intent`.
    pub intent: *const u8,
    /// The ZK channel message of the deposit, which `intent` can commit to. May
    /// be null iff `inscription_len` is 0.
    pub inscription: *const u8,
    pub inscription_len: usize,
}

impl ZkChannelDepositArguments {
    /// Validates that all required pointers are non-null.
    ///
    /// # Safety
    ///
    /// This function dereferences raw pointers.
    pub unsafe fn validate(&self) -> Result<(), OperationStatus> {
        if self.zk_channel_id.is_null() {
            return Err(OperationStatus::error(
                OperationStatusCode::NullPointer,
                "ZkChannelDeposit contains a null `zk_channel_id` pointer.",
            ));
        }
        if self.funding_public_key.is_null() {
            return Err(OperationStatus::error(
                OperationStatusCode::NullPointer,
                "ZkChannelDeposit contains a null `funding_public_key` pointer.",
            ));
        }
        if self.intent.is_null() {
            return Err(OperationStatus::error(
                OperationStatusCode::NullPointer,
                "ZkChannelDeposit contains a null `intent` pointer.",
            ));
        }
        if self.inscription.is_null() && self.inscription_len != 0 {
            return Err(OperationStatus::error(
                OperationStatusCode::NullPointer,
                "ZkChannelDeposit contains a null `inscription` pointer with non-zero length.",
            ));
        }
        if self.amount == 0 {
            return Err(OperationStatus::error(
                OperationStatusCode::RuntimeError,
                "ZkChannelDeposit `amount` must be greater than zero.",
            ));
        }
        Ok(())
    }
}

/// Builds, signs and submits a deposit of `amount` into a ZK channel, funded
/// by `funding_public_key`, which also receives the change.
///
/// This is a synchronous wrapper around
/// [`zk_channel::prepare_deposit`] that then submits the transaction.
///
/// # Returns
///
/// A [`Result`] containing the hash of the submitted transaction and the
/// deposit id on success, or an [`OperationStatus`] error on failure.
pub(crate) fn zk_channel_deposit_sync(
    node: &LogosBlockchainNode,
    tip: Option<CoreHeaderId>,
    zk_channel_id: ChannelId,
    funding_public_key: ZkPublicKey,
    amount: Value,
    intent: Fr,
    inscription: Inscription,
) -> StatusResult<(TxHash, Hash)> {
    let prepared = node.call(
        "Failed to deposit to ZK channel",
        zk_channel::prepare_deposit(
            node.get_overwatch_handle(),
            ZkChannelDepositRequest {
                zk_channel_id,
                amount,
                intent,
                inscription,
                funding: DepositFunding {
                    tip,
                    change_public_key: funding_public_key,
                    funding_public_keys: vec![funding_public_key],
                    max_tx_fee: None,
                },
            },
        ),
    )?;
    node.call(
        "Failed to add transaction to mempool",
        mempool::add_tx(node.get_overwatch_handle(), prepared.transaction),
    )?;
    Ok((prepared.hash, prepared.deposit_id))
}

/// Submits an amount-based ZK channel deposit.
///
/// The node's wallet splits a note of exactly `amount` from the funding notes,
/// so the ZK channel receives exactly `amount` once a step mints the deposit,
/// and pays the fees of the transaction from other funding notes. A deposit the
/// funding notes cannot also pay the fees of fails, and releases the notes it
/// reserved.
///
/// # Arguments
///
/// - `node`: A non-null pointer to a [`LogosBlockchainNode`] instance.
/// - `arguments`: A non-null pointer to a [`ZkChannelDepositArguments`].
///
/// # Returns
///
/// A [`FfiZkChannelDepositResult`] containing the submitted transaction
/// [`Hash`] (little-endian) and the `op_id` of the deposit on success, or an
/// [`OperationStatus`] error on failure.
///
/// # Safety
///
/// This function is unsafe because it dereferences raw pointers. The caller
/// must ensure that all pointers are valid.
#[panic_to_error]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zk_channel_deposit(
    node: *const LogosBlockchainNode,
    arguments: *const ZkChannelDepositArguments,
) -> FfiZkChannelDepositResult {
    return_error_if_null_pointer!(node);
    return_error_if_null_pointer!(arguments);
    let arguments = unsafe { &*arguments };
    unwrap_or_return_error!(unsafe { arguments.validate() });

    let zk_channel_id = {
        let bytes = unsafe { std::slice::from_raw_parts(arguments.zk_channel_id, 32) };
        let Ok(array): Result<[u8; 32], _> = bytes.try_into() else {
            return FfiZkChannelDepositResult::err(OperationStatus::error(
                OperationStatusCode::RuntimeError,
                "Invalid zk_channel_id length.",
            ));
        };
        ChannelId::from(array)
    };
    let funding_public_key =
        unwrap_or_return_error!(unsafe { parse_public_key(arguments.funding_public_key) });
    let intent = {
        let bytes = unsafe { std::slice::from_raw_parts(arguments.intent, 32) };
        unwrap_or_return_error!(fr_from_bytes(bytes).map_err(|error| {
            OperationStatus::error(
                OperationStatusCode::DynError,
                format!("Invalid intent: {error:?}"),
            )
        }))
    };
    let amount = Value::from(arguments.amount);

    let inscription_bytes = if arguments.inscription_len == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(arguments.inscription, arguments.inscription_len) }
            .to_vec()
    };
    let inscription = unwrap_or_return_error!(
        Inscription::try_new(inscription_bytes, u32::MAX).map_err(|error| {
            OperationStatus::error(
                OperationStatusCode::DynError,
                format!("Invalid inscription: {error:?}"),
            )
        })
    );

    let node = unsafe { &*node };
    let tip = (!arguments.optional_tip.is_null())
        .then(|| CoreHeaderId::from(unsafe { *arguments.optional_tip }));

    let (hash, deposit_id) = unwrap_or_return_error!(zk_channel_deposit_sync(
        node,
        tip,
        zk_channel_id,
        funding_public_key,
        amount,
        intent,
        inscription,
    ));
    FfiZkChannelDepositResult::ok(ZkChannelDeposit {
        transaction_hash: hash.0,
        deposit_id,
    })
}

/// Funds a transaction from the node's wallet.
///
/// This is a synchronous wrapper that mirrors the node's `POST /wallet/fund`
/// HTTP handler: it funds the request's transaction builder from
/// `funding_public_keys` (change to `change_public_key`) with its priority
/// reserve cut down to `max_tx_fee`, rejects it if the mandatory fee alone
/// exceeds `max_tx_fee`, and signs only the appended fee transfer. All other
/// ops are left unsigned for the caller to prove.
pub(crate) fn wallet_fund_tx_sync(
    node: &LogosBlockchainNode,
    request: WalletFundRequestBody,
) -> StatusResult<WalletFundResponseBody> {
    node.call(
        "Failed to fund tx",
        wallet::fund(node.get_overwatch_handle(), request),
    )
}

pub type FfiWalletFundResult = FfiStatusResult<*mut c_char>;

/// Funds a transaction from the node's wallet.
///
/// The node adds fee inputs and change from its own wallet, signs only the
/// appended fee transfer, and returns the funded — still unsigned —
/// transaction together with the transfer proof. The caller signs its own
/// ops over the funded transaction hash, assembles the proofs in op order
/// and submits the result via [`submit_signed_transaction`].
///
/// The request and response are JSON strings with the exact same schemas as
/// the node's `POST /wallet/fund` HTTP request and response bodies. The
/// optional `priority_fee_percent` field (default 0) is interpreted as a
/// percentage of the final mandatory fee, including execution and storage
/// cost. The rounded-up percentage is reserved as excess balance above that
/// fee; only the unused reserve is paid to the block producer as the effective
/// priority tip. The Zone SDK and TUI default to 12%, a practical reserve
/// intended to absorb normal fee movement, including approximately one
/// storage-market epoch increase at normal price levels. This is not a
/// protocol guarantee at very low prices or when execution fees also rise
/// materially; integer storage-price arithmetic can make 1 become 2.
///
/// # Arguments
///
/// - `node`: A non-null pointer to a [`LogosBlockchainNode`] instance.
/// - `request_json`: A non-null, NUL-terminated JSON encoding of the fund
///   request.
///
/// # Returns
///
/// A [`FfiWalletFundResult`] containing the JSON-encoded fund response on
/// success, or an [`OperationStatus`] error on failure.
///
/// # Safety
///
/// This function is unsafe because it dereferences raw pointers. The caller
/// must ensure that all pointers are valid.
///
/// # Memory Management
///
/// This function allocates the returned C string. The caller must free it
/// using the [`free_cstring`](crate::api::free_cstring) function.
#[panic_to_error]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_fund_tx(
    node: *const LogosBlockchainNode,
    request_json: *const c_char,
) -> FfiWalletFundResult {
    return_error_if_null_pointer!(node);
    return_error_if_null_pointer!(request_json);
    let node = unsafe { &*node };

    let request_json = match unsafe { CStr::from_ptr(request_json) }.to_str() {
        Ok(request_json) => request_json,
        Err(error) => {
            return FfiWalletFundResult::err(OperationStatus::error(
                OperationStatusCode::ValidationError,
                format!("Request is not valid UTF-8: {error}"),
            ));
        }
    };
    let request: WalletFundRequestBody = match serde_json::from_str(request_json) {
        Ok(request) => request,
        Err(error) => {
            return FfiWalletFundResult::err(OperationStatus::error(
                OperationStatusCode::ValidationError,
                format!("Failed to parse fund request: {error}"),
            ));
        }
    };

    let response = unwrap_or_return_error!(wallet_fund_tx_sync(node, request));

    let response_json = match serde_json::to_string(&response) {
        Ok(response_json) => response_json,
        Err(error) => {
            return FfiWalletFundResult::err(OperationStatus::error(
                OperationStatusCode::RuntimeError,
                format!("Failed to serialize fund response: {error}"),
            ));
        }
    };
    match CString::new(response_json) {
        Ok(response_json) => FfiWalletFundResult::ok(response_json.into_raw()),
        Err(error) => FfiWalletFundResult::err(OperationStatus::error(
            OperationStatusCode::RuntimeError,
            format!("Failed to create response CString: {error}"),
        )),
    }
}

pub type FfiSubmitTransactionResult = FfiStatusResult<Hash>;

/// Submits a signed transaction to the mempool.
///
/// Mirrors the node's `POST /mempool/add/tx` HTTP handler. The transaction is
/// a JSON string with the exact same schema as the HTTP request body — for
/// example, a transaction funded via [`wallet_fund_tx`] and completed with the
/// caller's op proofs.
///
/// # Arguments
///
/// - `node`: A non-null pointer to a [`LogosBlockchainNode`] instance.
/// - `signed_tx_json`: A non-null, NUL-terminated JSON encoding of the signed
///   transaction.
///
/// # Returns
///
/// A [`FfiSubmitTransactionResult`] containing the submitted transaction
/// [`Hash`] on success, or an [`OperationStatus`] error on failure.
///
/// # Safety
///
/// This function is unsafe because it dereferences raw pointers. The caller
/// must ensure that all pointers are valid.
#[panic_to_error]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn submit_signed_transaction(
    node: *const LogosBlockchainNode,
    signed_tx_json: *const c_char,
) -> FfiSubmitTransactionResult {
    return_error_if_null_pointer!(node);
    return_error_if_null_pointer!(signed_tx_json);
    let node = unsafe { &*node };

    let preverified_tx = {
        let signed_tx_json = match unsafe { CStr::from_ptr(signed_tx_json) }.to_str() {
            Ok(signed_tx_json) => signed_tx_json,
            Err(error) => {
                return FfiSubmitTransactionResult::err(OperationStatus::error(
                    OperationStatusCode::ValidationError,
                    format!("Transaction is not valid UTF-8: {error}"),
                ));
            }
        };
        match serde_json::from_str::<lb_node::ValidatedTx>(signed_tx_json) {
            Ok(preverified_tx) => preverified_tx,
            Err(error) => {
                return FfiSubmitTransactionResult::err(OperationStatus::error(
                    OperationStatusCode::ValidationError,
                    format!("Failed to parse signed transaction: {error}"),
                ));
            }
        }
    };

    let transaction_hash = preverified_tx.hash().0;
    unwrap_or_return_error!(node.call(
        "Failed to add transaction to mempool",
        mempool::add_tx(node.get_overwatch_handle(), preverified_tx),
    ));

    FfiSubmitTransactionResult::ok(transaction_hash)
}

#[cfg(test)]
mod tests {
    use lb_api_common::bodies::wallet::known_addresses::KnownAddressKind as KnownAddressKindBody;

    use super::*;
    use crate::{api::types::known_addresses::KnownAddressKind, errors::free_operation_status};

    const CHANNEL_ID: [u8; 32] = [7; 32];

    fn bytes(value: u64) -> [u8; 32] {
        fr_to_bytes(&Fr::from(value))
    }

    fn import_note_arguments(
        nonce: &[u8; 32],
        public_key: &[u8; 32],
        stake_public_key: Option<&[u8; 32]>,
        note_set_kind: u32,
    ) -> ImportNoteArguments {
        ImportNoteArguments {
            value: 5,
            nonce: nonce.as_ptr(),
            public_key: public_key.as_ptr(),
            optional_stake_public_key: stake_public_key.map_or(ptr::null(), |key| key.as_ptr()),
            note_set_kind,
            channel_id: CHANNEL_ID.as_ptr(),
        }
    }

    #[test]
    fn note_stakes_with_its_public_key_by_default() {
        let (nonce, public_key) = (bytes(1), bytes(2));
        let arguments =
            import_note_arguments(&nonce, &public_key, None, NoteSetKind::Ledger as u32);

        let note = unsafe { arguments.note() }.unwrap();

        let public_key = ZkPublicKey::new(Fr::from(2u64));
        assert_eq!(
            note,
            Note {
                value: 5,
                nonce: Fr::from(1u64),
                public_key,
                stake_public_key: public_key,
            }
        );
    }

    #[test]
    fn note_stakes_with_the_given_stake_public_key() {
        let (nonce, public_key, stake_public_key) = (bytes(1), bytes(2), bytes(3));
        let arguments = import_note_arguments(
            &nonce,
            &public_key,
            Some(&stake_public_key),
            NoteSetKind::Ledger as u32,
        );

        let note = unsafe { arguments.note() }.unwrap();

        assert_eq!(note.public_key, ZkPublicKey::new(Fr::from(2u64)));
        assert_eq!(note.stake_public_key, ZkPublicKey::new(Fr::from(3u64)));
    }

    #[test]
    fn note_set_follows_the_note_set_kind() {
        let (nonce, public_key) = (bytes(1), bytes(2));
        for (kind, note_set) in [
            (NoteSetKind::Ledger, NoteSetIndex::Ledger),
            (NoteSetKind::Sdp, NoteSetIndex::Sdp),
            (
                NoteSetKind::Channel,
                NoteSetIndex::Channel(ChannelId::from(CHANNEL_ID)),
            ),
        ] {
            let arguments = import_note_arguments(&nonce, &public_key, None, kind as u32);

            assert_eq!(unsafe { arguments.note_set() }.unwrap(), note_set);
        }
    }

    #[test]
    fn parse_nonce_reads_a_canonical_field_element() {
        let nonce = bytes(1);

        assert_eq!(
            unsafe { parse_nonce(nonce.as_ptr()) }.unwrap(),
            Fr::from(1u64)
        );
    }

    #[test]
    fn parse_nonce_refuses_a_non_canonical_field_element() {
        let nonce = [0xFF; 32];

        let error = unsafe { parse_nonce(nonce.as_ptr()) }.unwrap_err();

        assert_eq!(error.code, OperationStatusCode::DynError);
        unsafe { free_operation_status(error) };
    }

    #[test]
    fn validate_accepts_a_null_channel_id_outside_a_channel() {
        let (nonce, public_key) = (bytes(1), bytes(2));
        let mut arguments =
            import_note_arguments(&nonce, &public_key, None, NoteSetKind::Ledger as u32);
        arguments.channel_id = ptr::null();

        assert!(arguments.validate().is_ok());
    }

    #[test]
    fn validate_accepts_a_channel_with_its_channel_id() {
        let (nonce, public_key) = (bytes(1), bytes(2));
        let arguments =
            import_note_arguments(&nonce, &public_key, None, NoteSetKind::Channel as u32);

        assert!(arguments.validate().is_ok());
    }

    #[test]
    fn validate_refuses_a_null_nonce() {
        let (nonce, public_key) = (bytes(1), bytes(2));
        let mut arguments =
            import_note_arguments(&nonce, &public_key, None, NoteSetKind::Ledger as u32);
        arguments.nonce = ptr::null();

        let error = arguments.validate().unwrap_err();

        assert_eq!(error.code, OperationStatusCode::NullPointer);
        unsafe { free_operation_status(error) };
    }

    #[test]
    fn validate_refuses_a_null_public_key() {
        let (nonce, public_key) = (bytes(1), bytes(2));
        let mut arguments =
            import_note_arguments(&nonce, &public_key, None, NoteSetKind::Ledger as u32);
        arguments.public_key = ptr::null();

        let error = arguments.validate().unwrap_err();

        assert_eq!(error.code, OperationStatusCode::NullPointer);
        unsafe { free_operation_status(error) };
    }

    #[test]
    fn validate_refuses_a_channel_without_its_channel_id() {
        let (nonce, public_key) = (bytes(1), bytes(2));
        let mut arguments =
            import_note_arguments(&nonce, &public_key, None, NoteSetKind::Channel as u32);
        arguments.channel_id = ptr::null();

        let error = arguments.validate().unwrap_err();

        assert_eq!(error.code, OperationStatusCode::NullPointer);
        unsafe { free_operation_status(error) };
    }

    #[test]
    fn known_addresses_labeled_lists_each_address_in_order() {
        let addresses = known_addresses_labeled(vec![
            KnownAddressResponseBody {
                public_key: ZkPublicKey::new(Fr::from(1u64)),
                kind: KnownAddressKindBody::Account,
            },
            KnownAddressResponseBody {
                public_key: ZkPublicKey::new(Fr::from(2u64)),
                kind: KnownAddressKindBody::PowReward,
            },
        ]);

        let mut account = [0u8; 32];
        account[0] = 1;
        let mut pow_reward = [0u8; 32];
        pow_reward[0] = 2;
        let entries = unsafe { std::slice::from_raw_parts(addresses.addresses, addresses.len) };
        assert_eq!(
            entries,
            &[
                KnownAddressLabeled {
                    public_key: account,
                    kind: KnownAddressKind::Account,
                },
                KnownAddressLabeled {
                    public_key: pow_reward,
                    kind: KnownAddressKind::PowReward,
                },
            ]
        );
        assert!(unsafe { free_known_addresses_labeled(addresses) }.is_ok());
    }

    #[test]
    fn known_addresses_labeled_of_none_is_null() {
        let addresses = known_addresses_labeled(Vec::new());

        assert_eq!(addresses.len, 0);
        assert!(addresses.addresses.is_null());
    }

    #[test]
    fn free_known_addresses_labeled_of_none_is_ok() {
        assert!(unsafe { free_known_addresses_labeled(KnownAddressesLabeled::default()) }.is_ok());
    }

    #[test]
    fn free_known_addresses_labeled_reports_a_null_list_of_some_length() {
        let addresses = KnownAddressesLabeled {
            addresses: ptr::null_mut(),
            len: 1,
        };

        let status = unsafe { free_known_addresses_labeled(addresses) };
        assert!(!status.is_ok());
        unsafe { free_operation_status(status) };
    }
}
