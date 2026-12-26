use lb_time::Slot;
use serde::Deserialize;
use utoipa::IntoParams;

#[derive(IntoParams)]
#[into_params(parameter_in = Query)]
#[derive(Deserialize)]
pub struct BlockRangeQuery {
    #[param(minimum = 0)]
    pub slot_from: Slot,
    #[param(minimum = 0)]
    pub slot_to: Slot,
}
