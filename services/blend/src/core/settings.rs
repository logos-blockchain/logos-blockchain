use core::time::Duration;
use std::num::NonZeroUsize;

use lb_blend::{message::encap::MessageLayout, primitives::time::RoundCount};
use lb_core::blend::{DataMessageQuotas, core_quota};
use lb_cryptarchia_engine::EraSchedule;
use lb_key_management_system_service::backend::preload::KeyId;
use lb_poq::Quota;
use lb_services_utils::overwatch::{RecoveryData, StorageRecoverySettings};
use lb_utils::math::PositiveU32Ratio;

use crate::settings::{EraTimingSettings, delivery_deadline_in_rounds};

#[derive(Clone, Debug)]
pub struct CoreServiceSettings<BackendSettings, DispatcherSettings> {
    pub non_ephemeral_signing_key_id: KeyId,
    pub zk: ZkSettings,
    pub abstain_on_failure: bool,
    pub backend: BackendSettings,
    pub dispatcher: DispatcherSettings,
    pub era_schedule: EraSchedule<CoreServiceEraSettings>,
    pub recovery_data: RecoveryData,
}

/// The core service's settings in an era.
#[derive(Clone, Debug)]
pub struct CoreServiceEraSettings {
    pub scheduler: EraSchedulerSettings,
    pub time: EraTimingSettings,
    pub num_blend_layers: NonZeroUsize,
    pub payload_body_size: u16,
    pub minimum_network_size: NonZeroUsize,
    pub data_message_quotas: DataMessageQuotas,
    pub activity_threshold_sensitivity: usize,
}

impl CoreServiceEraSettings {
    /// The layout of the era's messages.
    #[must_use]
    pub const fn message_layout(&self) -> MessageLayout {
        MessageLayout {
            num_blend_layers: self.num_blend_layers,
            payload_body_size: self.payload_body_size,
        }
    }

    #[must_use]
    pub fn epoch_core_quota(&self, membership_size: NonZeroUsize) -> Quota {
        self.scheduler
            .cover
            .epoch_core_quota(self.num_blend_layers, &self.time, membership_size)
    }

    pub(super) const fn scheduler_settings(
        &self,
    ) -> lb_blend::scheduling::message_scheduler::Settings {
        lb_blend::scheduling::message_scheduler::Settings {
            maximum_release_delay_in_rounds: self.scheduler.delayer.maximum_release_delay_in_rounds,
            round_duration: Duration::from_secs(self.time.round_duration_in_seconds.get()),
            rounds_per_epoch: self.time.rounds_per_epoch,
            num_blend_layers: self.num_blend_layers,
        }
    }

    #[must_use]
    pub const fn delivery_deadline_in_rounds(&self) -> RoundCount {
        delivery_deadline_in_rounds(
            self.num_blend_layers,
            self.scheduler.delayer.maximum_release_delay_in_rounds,
            self.time.network_absorption_in_rounds,
        )
    }

    /// `T_M − η` as a duration: how long a sender waits for the payload of a
    /// data message released under these settings before treating it as lost.
    #[must_use]
    pub const fn delivery_deadline(&self) -> Duration {
        self.time.duration_of(self.delivery_deadline_in_rounds())
    }
}

impl<BackendSettings, DispatcherSettings> StorageRecoverySettings
    for CoreServiceSettings<BackendSettings, DispatcherSettings>
{
    const RECOVERY_KEY_SUFFIX: &'static [u8] = b"blend/core";

    fn recovery_data(&self) -> &RecoveryData {
        &self.recovery_data
    }
}

#[derive(Clone, Debug)]
pub struct EraSchedulerSettings {
    pub cover: EraCoverTrafficSettings,
    pub delayer: EraMessageDelayerSettings,
}

#[derive(Clone, Debug)]
pub struct EraCoverTrafficSettings {
    /// `F_c`: frequency at which cover messages are generated per round.
    pub message_frequency_per_round: PositiveU32Ratio,
    /// `R_c`: the redundancy of cover messages. A core node's quota, and so the
    /// cover messages it sends, grow to `1 + R_c` times what `F_c` gives.
    pub replication_factor: usize,
}

#[cfg(test)]
impl Default for EraCoverTrafficSettings {
    fn default() -> Self {
        Self {
            message_frequency_per_round: PositiveU32Ratio::new(1, core::num::NonZeroU32::MIN)
                .unwrap(),
            replication_factor: 0,
        }
    }
}

impl EraCoverTrafficSettings {
    #[must_use]
    pub(crate) fn epoch_core_quota(
        &self,
        num_blend_layers: NonZeroUsize,
        timings: &EraTimingSettings,
        membership_size: NonZeroUsize,
    ) -> Quota {
        core_quota(
            timings.rounds_per_epoch,
            self.message_frequency_per_round,
            num_blend_layers,
            self.replication_factor,
            membership_size,
        )
        .expect("The deployment checks that the Core Quota fits the `PoQ` circuit.")
    }
}

#[derive(Clone, Debug)]
pub struct EraMessageDelayerSettings {
    pub maximum_release_delay_in_rounds: RoundCount,
}

#[derive(Clone, Debug)]
pub struct ZkSettings {
    pub secret_key_kms_id: KeyId,
}
