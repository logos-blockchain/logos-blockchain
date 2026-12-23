use lb_config::kms::create_kms_config;
use lb_core::mantle::GenesisTime;
use lb_libp2p::Multiaddr;
use thiserror::Error;

use super::node_configs::{
    self, GeneralConfig as Config,
    consensus::{GeneralConsensusConfig, SHORT_PROLONGED_BOOTSTRAP_PERIOD},
    network::NetworkParams,
    sdp::GeneralSdpConfig,
    time::GeneralTimeConfig,
};

#[derive(Debug, Error)]
pub enum DynamicConfigBuildError {
    #[error("config generation requires at least one consensus config")]
    Consensus,
    #[error("config generation requires at least one blend config")]
    Blend,
    #[error("config generation requires at least one network config")]
    Network,
    #[error("config generation requires at least one api config")]
    Api,
    #[error("config generation requires at least one tracing config")]
    Tracing,
}

pub fn create_node_config_for_node(
    id: [u8; 32],
    network_port: u16,
    initial_peers: Vec<Multiaddr>,
    blend_port: u16,
    time_config: &GeneralTimeConfig,
    test_context: Option<&str>,
    genesis_time: GenesisTime,
) -> Result<Config, DynamicConfigBuildError> {
    let consensus_config = build_consensus_config_for_node(id, test_context, genesis_time)?;

    let blend_config = node_configs::blend::create_blend_configs(&[id], &[blend_port])
        .into_iter()
        .next()
        .ok_or(DynamicConfigBuildError::Blend)?;

    let mut network_config =
        node_configs::network::create_network_configs(&[id], &NetworkParams::default())
            .into_iter()
            .next()
            .ok_or(DynamicConfigBuildError::Network)?;
    network_config.backend.initial_peers = initial_peers;
    network_config.backend.swarm.port = network_port;

    let api_config = node_configs::api::create_api_configs(&[id])
        .into_iter()
        .next()
        .ok_or(DynamicConfigBuildError::Api)?;

    let tracing_config = node_configs::tracing::create_tracing_configs(&[id])
        .into_iter()
        .next()
        .ok_or(DynamicConfigBuildError::Tracing)?;

    let kms_config = create_kms_config(&id, &blend_config, &consensus_config);

    Ok(Config {
        consensus_config,
        network_config,
        blend_config,
        api_config,
        tracing_config,
        time_config: time_config.clone(),
        kms_config,
        sdp_config: GeneralSdpConfig { declaration: None },
    })
}

fn build_consensus_config_for_node(
    id: [u8; 32],
    test_context: Option<&str>,
    genesis_time: GenesisTime,
) -> Result<GeneralConsensusConfig, DynamicConfigBuildError> {
    let (mut configs, _) = node_configs::consensus::create_consensus_configs(
        &[id],
        SHORT_PROLONGED_BOOTSTRAP_PERIOD,
        test_context,
        genesis_time,
    );
    configs.pop().ok_or(DynamicConfigBuildError::Consensus)
}
