use axum::{
    Json,
    extract::{Path, Query, State},
    response::Response,
};
use lb_api_common::{
    bodies::wallet::{
        fund::WalletFundRequestBody, import::WalletImportNoteRequestBody,
        sign::WalletSignTxEd25519RequestBody, transfer_funds::WalletTransferFundsRequestBody,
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
path = paths::wallet::KNOWN_ADDRESSES,
responses(
    (status = 200, description = "Get every key of the wallet, with its kind"),
    (status = 500, description = "Internal server error", body = ErrorBody),
)
)]
pub async fn get_known_addresses(State(handle): State<Handle>) -> Response {
    make_request_and_return_response!(wallet::known_addresses_labeled(&handle))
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
        (status = 400, description = "Required fee exceeds max_tx_fee", body = ErrorBody),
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
