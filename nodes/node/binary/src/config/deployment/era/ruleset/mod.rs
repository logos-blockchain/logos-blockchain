use core::{num::NonZero, time::Duration};

use lb_core::sdp::{InactivityPeriod, MinStake, ServiceType};
use lb_ledger::mantle::sdp::rewards::blend::RewardsParameters;
use serde::{Deserialize, Serialize};

use crate::config::deployment::InvalidDeployment;

pub mod v1;

/// The rules an era runs under, named by their version, with the values of
/// their parameters in the layout that version defines.
///
/// An era that only changes values keeps its ruleset. Before genesis, a change
/// of behaviour, parameters or encoding changes its ruleset in place, and test
/// networks restart from a new genesis.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum EraRuleset {
    V1(v1::Parameters),
}

impl EraRuleset {
    /// The ruleset's number, written ahead of its parameters in the era's
    /// digest. Only used for encoding the ruleset.
    #[must_use]
    pub(super) const fn version(&self) -> u16 {
        match self {
            Self::V1(_) => 1,
        }
    }

    /// Checks the era's parameters, alone and against those of the era before
    /// it, `previous`, if there is one, refusing the first value found
    /// invalid.
    pub(super) fn validate(&self, previous: Option<&Self>) -> Result<(), InvalidDeployment> {
        match self {
            Self::V1(parameters) => {
                parameters.validate(previous.map(|Self::V1(previous)| previous))
            }
        }
    }

    /// Whether an era of this ruleset refuses the transactions of the eras
    /// before it, coming after an era of the ruleset `previous`. An era whose
    /// ruleset changes how transactions are encoded or validated must.
    #[must_use]
    pub(crate) const fn refuses_earlier_transactions(&self, previous: &Self) -> bool {
        match (previous, self) {
            (Self::V1(_), Self::V1(_)) => false,
        }
    }

    /// How long each slot of the era lasts.
    #[must_use]
    pub const fn slot_duration(&self) -> Duration {
        match self {
            Self::V1(parameters) => parameters.time.slot_duration(),
        }
    }

    /// The number of slots in each epoch of the era.
    #[must_use]
    pub const fn epoch_length(&self) -> NonZero<u64> {
        match self {
            Self::V1(parameters) => NonZero::new(parameters.cryptarchia.slots_per_epoch())
                .expect("an epoch has at least one slot: its phases and base period are not zero"),
        }
    }

    #[must_use]
    pub fn blend_payload_body_size(&self) -> u16 {
        match self {
            Self::V1(parameters) => u16::try_from(parameters.cryptarchia.max_proposal_size())
                .expect("The era's checks keep its largest proposal within a Blend payload."),
        }
    }

    /// For how many of its slots the network keeps serving the era's protocols
    /// once the next era starts: Blend's epoch transition period, which the
    /// era's messages still in flight need to arrive.
    #[must_use]
    pub const fn era_transition_slots(&self) -> u64 {
        match self {
            Self::V1(parameters) => parameters
                .blend
                .epoch_transition_slots(parameters.cryptarchia.average_slots_per_block()),
        }
    }

    /// The least a node must stake to declare for a service in the era.
    #[must_use]
    pub const fn min_stake(&self) -> MinStake {
        match self {
            Self::V1(parameters) => parameters.cryptarchia.sdp_config.min_stake,
        }
    }

    /// How long a node of `service` can go without proving activity in the
    /// era, or `None` if the era has no parameters for `service`.
    #[must_use]
    pub fn inactivity_period(&self, service: ServiceType) -> Option<InactivityPeriod> {
        match self {
            Self::V1(parameters) => parameters
                .cryptarchia
                .sdp_config
                .service_params_by_type()
                .find(|(service_type, _)| *service_type == service)
                .map(|(_, service_parameters)| service_parameters.inactivity_period),
        }
    }

    /// The parameters Blend rewards are computed with in the era.
    #[must_use]
    pub fn blend_reward_params(&self) -> RewardsParameters {
        match self {
            Self::V1(parameters) => parameters.blend_reward_params(),
        }
    }
}
