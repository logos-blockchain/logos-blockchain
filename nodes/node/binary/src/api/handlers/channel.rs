use axum::{
    Json,
    extract::{Path, State},
    response::Response,
};
use lb_api_common::{
    bodies::channel::{
        ChannelDepositRequestBody, ChannelStepRequestBody, ChannelWithdrawRequestBody,
    },
    paths,
};
use lb_core::mantle::ops::channel::ChannelId;

use crate::api::{
    calls::{Handle, channel},
    errors::ErrorBody,
};

#[utoipa::path(
    get,
    path = paths::CHANNEL,
    responses(
        (status = 200, description = "Channel state"),
        (status = 404, description = "Channel not found", body = ErrorBody),
        (status = 500, description = "Internal server error", body = ErrorBody),
    )
)]
pub async fn channel(State(handle): State<Handle>, Path(id): Path<ChannelId>) -> Response {
    make_request_and_return_response!(channel::state(&handle, id))
}

#[utoipa::path(
    post,
    path = paths::CHANNEL_STEP,
    responses(
        (status = 200, description = "A channel step with its proof"),
        (status = 400, description = "The step moves no value", body = ErrorBody),
        (status = 500, description = "Internal server error", body = ErrorBody),
    )
)]
pub async fn channel_step(
    State(handle): State<Handle>,
    Json(req): Json<ChannelStepRequestBody>,
) -> Response {
    make_request_and_return_response!(channel::step(&handle, req))
}

/// Builds and signs a deposit without submitting it. Save the whole response
/// before publishing `transaction` through `/mempool/add/tx`.
#[utoipa::path(
    post,
    path = paths::CHANNEL_PREPARE_DEPOSIT,
    responses(
        (status = 200, description = "Signed channel deposit and holder opening; not submitted"),
        (status = 400, description = "Required fee exceeds max_tx_fee", body = ErrorBody),
        (status = 500, description = "Internal server error", body = ErrorBody),
    )
)]
pub async fn prepare_channel_deposit(
    State(handle): State<Handle>,
    Json(req): Json<ChannelDepositRequestBody>,
) -> Response {
    make_request_and_return_response!(channel::prepare_deposit(&handle, req.into()))
}

#[utoipa::path(
    post,
    path = paths::CHANNEL_WITHDRAW,
    responses(
        (status = 200, description = "Submit a channel withdrawal"),
        (status = 400, description = "Required fee exceeds max_tx_fee", body = ErrorBody),
        (status = 500, description = "Internal server error", body = ErrorBody),
    )
)]
pub async fn channel_withdraw(
    State(handle): State<Handle>,
    Json(req): Json<ChannelWithdrawRequestBody>,
) -> Response {
    make_request_and_return_response!(channel::withdraw(&handle, req))
}
