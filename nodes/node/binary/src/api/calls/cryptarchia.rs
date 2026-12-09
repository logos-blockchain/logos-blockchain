use lb_api_common::bodies::{
    chain::ChainEpochResponseBody,
    mantle::{GasPricesResponseBody, LimitsResponseBody},
};
use lb_chain_service::{
    ChainServiceInfo, CryptarchiaInfo, Slot, State,
    api::{ApiError as ChainApiError, CryptarchiaServiceApi},
};
use lb_core::header::HeaderId;
use lb_ledger::LedgerState;
use lb_time_service::TimeServiceMessage;

use super::{Error, Handle, ensure_ready, request};
use crate::{CryptarchiaService, TimeService};

impl From<ChainApiError> for Error {
    fn from(error: ChainApiError) -> Self {
        match error {
            ChainApiError::CommsFailure(_) => Self::unavailable(error),
            _ => Self::internal(error),
        }
    }
}

pub(super) async fn chain_api(handle: &Handle) -> CryptarchiaServiceApi<CryptarchiaService> {
    CryptarchiaServiceApi::from_overwatch_handle(handle).await
}

/// The chain's info, once the chain is `Online`.
pub(super) async fn online_info(handle: &Handle) -> Result<CryptarchiaInfo, Error> {
    ensure_ready::<CryptarchiaService>(handle).await?;
    let info = chain_api(handle).await.info().await?.cryptarchia_info;
    if info.state != State::Online {
        return Err(Error::unavailable("The node is not online yet."));
    }
    Ok(info)
}

pub async fn info(handle: &Handle) -> Result<ChainServiceInfo, Error> {
    Ok(chain_api(handle).await.info().await?)
}

pub(crate) async fn ledger_state(handle: &Handle) -> Result<LedgerState, Error> {
    let chain_api = chain_api(handle).await;
    let tip = chain_api.info().await?.cryptarchia_info.tip;

    chain_api
        .get_ledger_state(tip)
        .await?
        .ok_or_else(|| Error::internal("ledger state for tip must exist"))
}

/// The gas prices at `tip`, or at the node's current tip when `None`.
pub async fn gas_prices(
    handle: &Handle,
    tip: Option<HeaderId>,
) -> Result<GasPricesResponseBody, Error> {
    let chain_api = chain_api(handle).await;
    let tip = match tip {
        Some(tip) => tip,
        None => chain_api.info().await?.cryptarchia_info.tip,
    };
    let gas_prices = chain_api
        .get_ledger_state(tip)
        .await?
        .ok_or_else(|| Error::NotFound("Ledger state not found for block".into()))?
        .get_gas_prices();
    Ok(GasPricesResponseBody {
        tip,
        execution_base_gas_price: gas_prices.execution_base_gas_price,
        storage_gas_price: gas_prices.storage_gas_price,
    })
}

/// What a transaction must fit in the era of `slot`, or of the node's current
/// slot when `None`.
pub async fn limits(handle: &Handle, slot: Option<Slot>) -> Result<LimitsResponseBody, Error> {
    let slot = match slot {
        Some(slot) => slot,
        None => {
            request::<TimeService, _>(handle, |sender| TimeServiceMessage::CurrentSlot { sender })
                .await?
                .slot
        }
    };
    let config = chain_api(handle).await.get_ledger_config(slot).await?;
    Ok(LimitsResponseBody {
        slot: slot.into(),
        max_transactions: config.max_transactions,
        max_transactions_size: config.max_transactions_size,
        max_op_data_size: config.max_op_data_size,
    })
}

/// The epoch of the node's current tip and that epoch's total active stake.
pub async fn epoch(handle: &Handle) -> Result<ChainEpochResponseBody, Error> {
    online_info(handle).await?;
    let state = ledger_state(handle).await?;
    let epoch_state = state.epoch_state();
    Ok(ChainEpochResponseBody {
        epoch: epoch_state.epoch().into_inner(),
        total_stake: epoch_state.total_stake(),
    })
}
