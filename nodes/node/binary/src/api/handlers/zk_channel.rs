use axum::{Json, extract::State, response::Response};
use lb_api_common::{bodies::zk_channel::ZkChannelDepositRequestBody, paths};

use crate::api::{
    calls::{Handle, zk_channel},
    errors::ErrorBody,
};

/// Prepares a signed deposit of `amount` into a ZK channel, without submitting
/// it.
///
/// The wallet splits an exact note of `amount` off its funding notes, spends
/// it into the ZK channel, and funds the fee. Persist the whole response before
/// publishing `transaction` through `/mempool/add/tx`.
#[utoipa::path(
    post,
    path = paths::ZK_CHANNEL_PREPARE_DEPOSIT,
    responses(
        (status = 200, description = "Signed ZK channel deposit; not submitted"),
        (status = 400, description = "Required fee exceeds max_tx_fee", body = ErrorBody),
        (status = 500, description = "Internal server error", body = ErrorBody),
    )
)]
pub async fn prepare_zk_channel_deposit(
    State(handle): State<Handle>,
    Json(req): Json<ZkChannelDepositRequestBody>,
) -> Response {
    make_request_and_return_response!(zk_channel::prepare_deposit(&handle, req.into()))
}
