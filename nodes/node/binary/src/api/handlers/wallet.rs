use axum::{
    Json,
    extract::{Path, Query, State},
    response::Response,
};
use lb_api_common::{
    bodies::wallet::{
        delivery::{
            WalletImportDeliveryMessagesRequestBody, WalletNameStakingKeyRequestBody,
            WalletRedeliverRequestBody, WalletTransferFundsToAddressRequestBody,
        },
        fund::WalletFundRequestBody,
        import::WalletImportNoteRequestBody,
        sign::WalletSignTxEd25519RequestBody,
        transfer_funds::WalletTransferFundsRequestBody,
    },
    paths,
};
use lb_core::header::HeaderId;
use lb_key_management_system_service::keys::ZkPublicKey;
use serde::Deserialize;

use crate::api::{
    calls::{Handle, wallet},
    errors::ErrorBody,
};

#[derive(Deserialize)]
pub struct TipQuery {
    tip: Option<HeaderId>,
}

#[utoipa::path(
get,
path = paths::wallet::BALANCE,
responses(
    (status = 200, description = "Get wallet balance"),
    (status = 500, description = "Internal server error", body = ErrorBody),
)
)]
pub async fn get_balance(
    State(handle): State<Handle>,
    Path(address): Path<ZkPublicKey>,
    Query(query): Query<TipQuery>,
) -> Response {
    make_request_and_return_response!(wallet::balance(&handle, query.tip, address))
}

#[utoipa::path(
get,
path = paths::LEADER_AGED_NOTES,
responses(
    (status = 200, description = "Get the wallet notes eligible to lead"),
    (status = 500, description = "Internal server error", body = ErrorBody),
)
)]
pub async fn get_leader_aged_notes(
    State(handle): State<Handle>,
    Query(query): Query<TipQuery>,
) -> Response {
    make_request_and_return_response!(wallet::leader_aged_notes(&handle, query.tip))
}

/// Builds and signs a transfer without submitting it. Save the whole response
/// before publishing `transaction` through `/mempool/add/tx`.
#[utoipa::path(
    post,
    path = paths::wallet::TRANSACTIONS_PREPARE_TRANSFER_FUNDS,
    responses(
        (status = 200, description = "Signed transfer and recipient opening; not submitted"),
        (status = 500, description = "Internal server error", body = ErrorBody),
    )
)]
pub async fn prepare_transfer_funds(
    State(handle): State<Handle>,
    Json(body): Json<WalletTransferFundsRequestBody>,
) -> Response {
    make_request_and_return_response!(wallet::prepare_transfer(&handle, body))
}

#[utoipa::path(
    post,
    path = paths::wallet::TRANSACTIONS_TRANSFER_FUNDS_TO_ADDRESS,
    responses(
        (status = 200, description = "Make transfer, with the delivery message of the note it pays"),
        (status = 400, description = "The recipient address is not valid", body = ErrorBody),
        (status = 500, description = "Internal server error", body = ErrorBody),
    )
)]
pub async fn post_transactions_transfer_funds_to_address(
    State(handle): State<Handle>,
    Json(body): Json<WalletTransferFundsToAddressRequestBody>,
) -> Response {
    make_request_and_return_response!(wallet::transfer_funds_to_address(&handle, body))
}

#[utoipa::path(
    post,
    path = paths::wallet::SIGN_TX_ED25519,
    responses(
        (status = 200, description = "Signed transaction"),
        (status = 500, description = "Internal server error", body = ErrorBody),
    )
)]
pub async fn sign_tx_ed25519(
    State(handle): State<Handle>,
    Json(req): Json<WalletSignTxEd25519RequestBody>,
) -> Response {
    make_request_and_return_response!(wallet::sign_tx_ed25519(&handle, req))
}

#[utoipa::path(
    post,
    path = paths::wallet::FUND,
    responses(
        (status = 200, description = "Funded transaction with fee transfer proof"),
        (status = 500, description = "Internal server error", body = ErrorBody),
    )
)]
pub async fn fund(
    State(handle): State<Handle>,
    Json(req): Json<WalletFundRequestBody>,
) -> Response {
    make_request_and_return_response!(wallet::fund(&handle, req))
}

#[utoipa::path(
    post,
    path = paths::wallet::IMPORT_NOTE,
    responses(
        (status = 200, description = "Note registered, adopted once its commitment is appended"),
        (status = 500, description = "Internal server error", body = ErrorBody),
    )
)]
pub async fn import_note(
    State(handle): State<Handle>,
    Json(req): Json<WalletImportNoteRequestBody>,
) -> Response {
    make_request_and_return_response!(wallet::import_note(&handle, req.note, req.note_set))
}

#[utoipa::path(
    get,
    path = paths::wallet::ADDRESS,
    responses(
        (status = 200, description = "The address senders pay this key of the wallet at"),
        (status = 500, description = "Internal server error", body = ErrorBody),
    )
)]
pub async fn get_address(
    State(handle): State<Handle>,
    Path(public_key): Path<ZkPublicKey>,
) -> Response {
    make_request_and_return_response!(wallet::address(&handle, public_key))
}

#[utoipa::path(
    post,
    path = paths::wallet::IMPORT_DELIVERY_MESSAGES,
    responses(
        (status = 200, description = "Delivery messages kept, opened once a block appends their commitment"),
        (status = 400, description = "A message is not a delivery message", body = ErrorBody),
        (status = 500, description = "Internal server error", body = ErrorBody),
    )
)]
pub async fn import_delivery_messages(
    State(handle): State<Handle>,
    Json(req): Json<WalletImportDeliveryMessagesRequestBody>,
) -> Response {
    make_request_and_return_response!(wallet::import_delivery_messages(&handle, req))
}

#[utoipa::path(
    post,
    path = paths::wallet::REDELIVER_NOTE,
    responses(
        (status = 200, description = "A note the wallet paid, delivered again"),
        (status = 400, description = "The recipient address is not valid", body = ErrorBody),
        (status = 404, description = "The wallet holds no such note for this address", body = ErrorBody),
        (status = 500, description = "Internal server error", body = ErrorBody),
    )
)]
pub async fn redeliver_note(
    State(handle): State<Handle>,
    Json(req): Json<WalletRedeliverRequestBody>,
) -> Response {
    make_request_and_return_response!(wallet::redeliver_note(&handle, req))
}

#[utoipa::path(
    post,
    path = paths::wallet::NAME_STAKING_KEY,
    responses(
        (status = 200, description = "Staking key named: the wallet owns the notes delivered under it"),
        (status = 500, description = "Internal server error", body = ErrorBody),
    )
)]
pub async fn name_staking_key(
    State(handle): State<Handle>,
    Json(req): Json<WalletNameStakingKeyRequestBody>,
) -> Response {
    make_request_and_return_response!(wallet::name_staking_key(&handle, req.staking_key))
}

#[utoipa::path(
    post,
    path = paths::wallet::RESCAN,
    responses(
        (status = 200, description = "Wallet rebuilt over the chain, from the genesis block"),
        (status = 500, description = "Internal server error", body = ErrorBody),
    )
)]
pub async fn rescan(State(handle): State<Handle>) -> Response {
    make_request_and_return_response!(wallet::rescan(&handle))
}
