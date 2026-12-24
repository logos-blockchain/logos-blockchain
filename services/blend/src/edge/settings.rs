use core::{num::NonZeroUsize, time::Duration};

use lb_blend::{message::encap::MessageLayout, primitives::time::RoundCount};
use lb_core::blend::DataMessageQuotas;
use lb_cryptarchia_engine::EraSchedule;
use lb_key_management_system_service::backend::preload::KeyId;

use crate::{
    core::settings::EraCoverTrafficSettings,
    settings::{EraTimingSettings, max_data_message_delay_in_rounds},
};

/// The edge service's settings: this node's own, the same in every era, the
/// settings of its backend and its dispatcher, which the node composes, and its
/// own settings in every era, its backend's included.
#[derive(Clone, Debug)]
pub struct EdgeServiceSettings<BackendSettings, BackendEraSettings, DispatcherSettings> {
    /// The non-ephemeral signing key (NSK) corresponding to the public key
    /// registered in the membership (SDP).
    pub non_ephemeral_signing_key_id: KeyId,
    pub abstain_on_failure: bool,
    pub backend: BackendSettings,
    pub dispatcher: DispatcherSettings,
    pub era_schedule: EraSchedule<EdgeServiceEraSettings<BackendEraSettings>>,
}

/// The edge service's settings in an era, its backend's included.
#[derive(Clone, Debug)]
pub struct EdgeServiceEraSettings<BackendEraSettings> {
    pub time: EraTimingSettings,
    /// `ß_c`: number of blending operations for each locally generated message.
    pub num_blend_layers: NonZeroUsize,
    pub payload_body_size: u16,
    pub minimum_network_size: NonZeroUsize,
    pub cover: EraCoverTrafficSettings,
    pub data_message_quotas: DataMessageQuotas,
    pub max_blend_delay_in_rounds: RoundCount,
    pub backend: BackendEraSettings,
}

impl<BackendEraSettings> EdgeServiceEraSettings<BackendEraSettings> {
    /// The layout of the era's messages.
    #[must_use]
    pub const fn message_layout(&self) -> MessageLayout {
        MessageLayout {
            num_blend_layers: self.num_blend_layers,
            payload_body_size: self.payload_body_size,
        }
    }

    #[must_use]
    pub const fn max_data_message_delay_in_rounds(&self) -> RoundCount {
        max_data_message_delay_in_rounds(
            self.num_blend_layers,
            self.max_blend_delay_in_rounds,
            self.time.network_absorption_in_rounds,
        )
    }

    /// `T_M` as a duration: how long the network has to deliver a data
    /// message released under these settings.
    #[must_use]
    pub const fn max_data_message_delay(&self) -> Duration {
        self.time
            .duration_of(self.max_data_message_delay_in_rounds())
    }
}
