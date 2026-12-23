//! The canonical encoding of the Blend era parameters.

use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

use lb_binary_codec::canonical::codec_fixtures;
use lb_blend::primitives::time::RoundCount;
use lb_utils::math::PositiveU32Ratio;

use super::{
    CommonSettings, CoreSettings, CoverReplicationFactor, CoverTrafficSettings,
    MessageDelayerSettings, MinimumNetworkSize, SchedulerSettings, Settings, TargetPeeringDegree,
    VerificationRate,
};

pub const fn fixture_settings() -> Settings {
    Settings {
        common: fixture_common_settings(),
        core: fixture_core_settings(),
    }
}

const fn fixture_common_settings() -> CommonSettings {
    CommonSettings {
        num_blend_layers: NonZeroUsize::new(1).unwrap(),
        minimum_network_size: fixture_minimum_network_size(),
        network_absorption_in_rounds: RoundCount::new(NonZeroU64::new(3).unwrap()),
        data_replication_factor: 4,
    }
}

const fn fixture_minimum_network_size() -> MinimumNetworkSize {
    MinimumNetworkSize::new(2).unwrap()
}

const fn fixture_core_settings() -> CoreSettings {
    CoreSettings {
        scheduler: scheduler_settings(),
        target_peering_degree: fixture_target_peering_degree(),
        verification_rate_per_second: fixture_verification_rate(),
        edge_node_send_deadline_in_rounds: RoundCount::new(NonZeroU64::new(9).unwrap()),
        core_handshake_deadline_in_rounds: RoundCount::new(NonZeroU64::new(10).unwrap()),
        expected_deliveries_per_observation_window: NonZeroUsize::new(11).unwrap(),
        activity_threshold_sensitivity: 12,
    }
}

const fn fixture_target_peering_degree() -> TargetPeeringDegree {
    TargetPeeringDegree::new(4).unwrap()
}

const fn fixture_verification_rate() -> VerificationRate {
    VerificationRate::new(8).unwrap()
}

const fn scheduler_settings() -> SchedulerSettings {
    SchedulerSettings {
        cover: cover_traffic_settings(),
        delayer: message_delayer_settings(),
    }
}

const fn cover_traffic_settings() -> CoverTrafficSettings {
    CoverTrafficSettings {
        message_frequency_per_round: PositiveU32Ratio::new(5, NonZeroU32::new(13).unwrap())
            .unwrap(),
        replication_factor: fixture_cover_replication_factor(),
    }
}

const fn fixture_cover_replication_factor() -> CoverReplicationFactor {
    CoverReplicationFactor::new(0).unwrap()
}

const fn message_delayer_settings() -> MessageDelayerSettings {
    MessageDelayerSettings {
        maximum_release_delay_in_rounds: RoundCount::new(NonZeroU64::new(6).unwrap()),
    }
}

pub const SETTINGS_HEX: &str = "
    0100000000000000 0200000000000000 0300000000000000 0400000000000000 05000000 0d000000 0000000000000000
    0600000000000000 0400000000000000 0800000000000000 0900000000000000 0a00000000000000
    0b00000000000000 0c00000000000000
";
const COMMON_SETTINGS_HEX: &str = "
    0100000000000000 0200000000000000 0300000000000000 0400000000000000
";
const CORE_SETTINGS_HEX: &str = "
    05000000 0d000000 0000000000000000 0600000000000000 0400000000000000 0800000000000000
    0900000000000000 0a00000000000000 0b00000000000000 0c00000000000000
";
const SCHEDULER_SETTINGS_HEX: &str = "05000000 0d000000 0000000000000000 0600000000000000";

codec_fixtures!(Settings, encode_only, fixture_settings() => SETTINGS_HEX);
codec_fixtures!(CommonSettings, encode_only, fixture_common_settings() => COMMON_SETTINGS_HEX);
codec_fixtures!(MinimumNetworkSize, encode_only, fixture_minimum_network_size() => "0200000000000000");
codec_fixtures!(CoreSettings, encode_only, fixture_core_settings() => CORE_SETTINGS_HEX);
codec_fixtures!(TargetPeeringDegree, encode_only, fixture_target_peering_degree() => "0400000000000000");
codec_fixtures!(VerificationRate, encode_only, fixture_verification_rate() => "0800000000000000");
codec_fixtures!(SchedulerSettings, encode_only, scheduler_settings() => SCHEDULER_SETTINGS_HEX);
codec_fixtures!(CoverTrafficSettings, encode_only, cover_traffic_settings() => "050000000d0000000000000000000000");
codec_fixtures!(CoverReplicationFactor, encode_only, fixture_cover_replication_factor() => "0000000000000000");
codec_fixtures!(MessageDelayerSettings, encode_only, message_delayer_settings() => "0600000000000000");
