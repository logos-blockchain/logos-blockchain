use lb_cryptarchia_engine::time::EraSchedule;
use lb_pow_service::{AutoClaimSettings, ClaimTarget, PoWEraSettings, PoWServiceSettings};
use lb_services_utils::overwatch::RecoveryData;

use crate::config::{
    deployment::{EraDefinition, era::ruleset::EraRuleset},
    pow::serde::Config,
};

pub mod serde;

pub struct ServiceConfig {
    pub user: Config,
}

impl ServiceConfig {
    #[must_use]
    pub fn into_pow_service_settings(
        self,
        claim_targets: Vec<ClaimTarget>,
        recovery_data: RecoveryData,
        eras: &EraSchedule<EraDefinition>,
    ) -> PoWServiceSettings {
        let (mining, start_on_boot) = self.user.mining.into_service_parts();
        PoWServiceSettings {
            mining,
            auto_claim: AutoClaimSettings {
                targets: claim_targets,
                tick: self.user.auto_claim.tick.into(),
            },
            start_on_boot,
            era_schedule: eras.map(|era| {
                let EraRuleset::V1(parameters) = &era.parameters.ruleset;
                let reward = &parameters.cryptarchia.pow_config.reward;
                PoWEraSettings {
                    slot_window: reward.slot_window(),
                    rewards_enabled: reward.rate_num() > 0,
                    max_claim_tx_size: usize::from(
                        era.parameters.derived.blend_payload_body_size(),
                    )
                    .min(parameters.cryptarchia.max_transactions_size as usize),
                    fork_digest: era.parameters.fork_digest,
                    gas_profile: parameters.cryptarchia.gas_profile,
                }
            }),
            recovery_data,
        }
    }
}
