use std::convert::Infallible;

use lb_core::mantle::gas::GasCost;
pub use lb_services_utils::overwatch::recovery::operators::RecoveryBackend as SdpStateStorage;
use overwatch::services::state::ServiceState;
use serde::{Deserialize, Serialize};

use crate::{Activity, SdpSettings, activity_submission::ActivityProofReport};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SdpState {
    /// Activity message being tracked until it is finalized.
    pub pending_activity: Option<Activity>,
    /// The outcome of the last activity proof submitted.
    pub last_activity_proof_report: Option<ActivityProofReport>,
    /// The fee of the last activity proof submitted.
    pub last_activity_fee: Option<GasCost>,
}

impl SdpState {
    #[must_use]
    pub const fn new(
        pending_activity: Option<Activity>,
        last_activity_proof_report: Option<ActivityProofReport>,
        last_activity_fee: Option<GasCost>,
    ) -> Self {
        Self {
            pending_activity,
            last_activity_proof_report,
            last_activity_fee,
        }
    }
}

impl ServiceState for SdpState {
    type Settings = SdpSettings;
    type Error = Infallible;

    fn from_settings(_settings: &Self::Settings) -> Result<Self, Self::Error> {
        Ok(Self {
            pending_activity: None,
            last_activity_proof_report: None,
            last_activity_fee: None,
        })
    }
}
