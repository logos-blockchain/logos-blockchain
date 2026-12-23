use std::net::SocketAddr;

use lb_node::{
    UserConfig,
    config::{
        ApiConfig, CryptarchiaConfig, MempoolConfig, PoWConfig, SdpConfig, StorageConfig,
        WalletConfig, api::serde::AxumBackendSettings,
        cryptarchia::serde::RequiredValues as CryptarchiaConfigRequiredValues,
        sdp::serde::RequiredValues as SdpConfigRequiredValues, state::Config as StateConfig,
        wallet::serde::RequiredValues as WalletConfigRequiredValues,
    },
};

use crate::{
    GeneralConfig,
    kms::{FUNDING_KEY_ID, VOUCHER_MASTER_KEY_ID},
};

/// Builds the node user configuration from generated deployment material.
///
/// `GeneralConfig` is the neutral config-generation shape used by cfgsync,
/// test deployments, and release tooling. This conversion is the boundary
/// where that generated material becomes the node binary's `UserConfig`.
#[must_use]
pub fn create_node_user_config(config: GeneralConfig) -> UserConfig {
    let api_config = create_api_config(&config);
    let mut cryptarchia_config =
        CryptarchiaConfig::with_required_values(CryptarchiaConfigRequiredValues {
            funding_key_id: FUNDING_KEY_ID.to_owned(),
        });
    cryptarchia_config
        .service
        .bootstrap
        .prolonged_bootstrap_period = config.consensus_config.prolonged_bootstrap_period;

    let mut sdp_config = SdpConfig::with_required_values(SdpConfigRequiredValues {
        funding_key_id: FUNDING_KEY_ID.to_owned(),
    });
    sdp_config.declaration = config.sdp_config.declaration.map(Into::into);

    UserConfig {
        network: config.network_config,
        blend: config.blend_config.0,
        time: config.time_config,
        cryptarchia: cryptarchia_config,
        tracing: config.tracing_config.tracing_settings,
        api: api_config,
        storage: StorageConfig::default(),
        sdp: sdp_config,
        wallet: WalletConfig::with_required_values(WalletConfigRequiredValues {
            voucher_master_key_id: VOUCHER_MASTER_KEY_ID.to_owned(),
        }),
        // Mining defaults, auto-claim off: generated nodes mine and claim on
        // demand, naming the destination key on each claim request.
        pow: PoWConfig::default(),
        kms: config.kms_config,
        mempool: MempoolConfig::default(),
        state: StateConfig::default(),
    }
}

fn create_api_config(config: &GeneralConfig) -> ApiConfig {
    ApiConfig {
        backend: create_axum_backend_settings(config.api_config.address),
    }
}

fn create_axum_backend_settings(listen_address: SocketAddr) -> AxumBackendSettings {
    AxumBackendSettings {
        listen_address,
        max_concurrent_requests: 1000,
        ..Default::default()
    }
}
