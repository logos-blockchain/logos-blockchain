use anyhow::Result;
use cfgsync_adapter::MaterializedArtifacts;
use cfgsync_artifacts::ArtifactFile;
use lb_core::{
    block::genesis::GenesisBlock,
    sdp::{Locator, ServiceType},
};
use lb_libp2p::{Multiaddr, Protocol};
use lb_node::config::deployment::DeploymentSettings;
use thiserror::Error;

use crate::{
    NodePlan,
    config::{
        deployment_settings_for_topology,
        node_configs::consensus::{
            BLEND_DECLARATION_AMOUNT, ProviderInfo, create_genesis_block_with_declarations,
        },
    },
    internal::DeploymentPlan,
};

#[derive(Debug, Error)]
pub enum ArtifactError {
    #[error("deployment plan is missing `genesis_tx`")]
    MissingGenesisBlock,
    #[error("runtime hostname count ({hostnames}) does not match node count ({nodes})")]
    HostnameCountMismatch { hostnames: usize, nodes: usize },
    #[error("node {node_index} blend address is missing a UDP port")]
    MissingBlendPort { node_index: usize },
    #[error("failed to serialize deployment settings from node run config: {source}")]
    SerializeDeployment {
        #[source]
        source: serde_yaml::Error,
    },
}

pub fn add_shared_deployment_file(
    topology: &DeploymentPlan,
    hostnames: &[String],
    materialized: &mut MaterializedArtifacts,
) -> Result<()> {
    if has_shared_file_path(materialized, "/deployment.yaml") {
        return Ok(());
    }

    let deployment_yaml = deployment_yaml(topology, hostnames)?;

    let mut shared = materialized.shared().clone();
    shared.files.push(ArtifactFile::new(
        "/deployment.yaml".to_owned(),
        deployment_yaml,
    ));

    *materialized = materialized.clone().with_shared(shared);

    Ok(())
}

fn has_shared_file_path(materialized: &MaterializedArtifacts, path: &str) -> bool {
    materialized
        .shared()
        .files
        .iter()
        .any(|file| file.path == path)
}

fn deployment_yaml(topology: &DeploymentPlan, hostnames: &[String]) -> Result<String> {
    let deployment = deployment_settings(topology, hostnames)?;

    serde_yaml::to_string(&deployment)
        .map_err(|source| ArtifactError::SerializeDeployment { source }.into())
}

fn deployment_settings(
    topology: &DeploymentPlan,
    hostnames: &[String],
) -> Result<DeploymentSettings> {
    let genesis_block: GenesisBlock = topology
        .config()
        .genesis_block
        .clone()
        .ok_or(ArtifactError::MissingGenesisBlock)?;

    let providers = collect_runtime_blend_providers(
        topology.nodes(),
        hostnames,
        topology.config().blend_core_nodes,
    )?;
    let transfer_op = genesis_block.genesis_tx().distribution().clone();
    let genesis_block = create_genesis_block_with_declarations(
        transfer_op,
        &providers,
        topology.config.test_context.as_deref(),
        topology.config().genesis_time(),
    );

    Ok(deployment_settings_for_topology(
        &genesis_block,
        topology.config(),
    ))
}

fn collect_runtime_blend_providers(
    nodes: &[NodePlan],
    hostnames: &[String],
    n_blend_core_nodes: usize,
) -> Result<Vec<ProviderInfo>> {
    if nodes.len() != hostnames.len() {
        return Err(ArtifactError::HostnameCountMismatch {
            hostnames: hostnames.len(),
            nodes: nodes.len(),
        }
        .into());
    }

    let mut providers = Vec::with_capacity(n_blend_core_nodes);

    for (index, (node, hostname)) in nodes
        .iter()
        .zip(hostnames.iter())
        .take(n_blend_core_nodes)
        .enumerate()
    {
        let port = blend_udp_port(node, index)?;
        let locator = runtime_blend_locator(hostname, port);
        let (_, provider_sk, zk_sk) = &node.general.blend_config;

        providers.push(ProviderInfo {
            service_type: ServiceType::BlendNetwork,
            provider_sk: provider_sk.clone(),
            zk_sk: zk_sk.clone(),
            locator,
            amount: BLEND_DECLARATION_AMOUNT,
        });
    }

    Ok(providers)
}

fn blend_udp_port(node: &NodePlan, node_index: usize) -> Result<u16> {
    node.general
        .blend_config
        .0
        .core
        .backend
        .listening_address
        .iter()
        .find_map(|protocol| match protocol {
            Protocol::Udp(port) => Some(port),
            _ => None,
        })
        .ok_or_else(|| ArtifactError::MissingBlendPort { node_index }.into())
}

fn runtime_blend_locator(hostname: &str, port: u16) -> Locator {
    let mut multiaddr = Multiaddr::empty();
    multiaddr.push(Protocol::Dns4(hostname.to_owned().into()));
    multiaddr.push(Protocol::Udp(port));
    multiaddr.push(Protocol::QuicV1);

    Locator::new_unchecked(multiaddr)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use lb_utils::math::ProperU32Fraction;

    use super::*;
    use crate::{
        config::deployment::{DeploymentBuilder, TopologyConfig},
        local::build_node_run_config,
    };

    #[test]
    fn cryptarchia_settings_are_shared_by_local_and_artifact_configs() {
        let topology = DeploymentBuilder::new(TopologyConfig::with_node_numbers(1))
            .with_security_param(NonZeroU32::new(20).unwrap())
            .with_slot_activation_coeff(1, NonZeroU32::new(2).unwrap())
            .build()
            .expect("topology should build");

        let local = build_node_run_config(&topology, &topology.nodes()[0], None)
            .expect("local config should build");
        let artifact = deployment_settings(&topology, &["node-0".to_owned()])
            .expect("artifact config should build");

        assert_eq!(
            local
                .deployment
                .genesis_era_parameters()
                .cryptarchia
                .security_param
                .get(),
            20
        );
        assert_eq!(
            artifact
                .genesis_era_parameters()
                .cryptarchia
                .security_param
                .get(),
            20
        );
        let expected_coefficient =
            ProperU32Fraction::new(1, NonZeroU32::new(2).expect("two is non-zero"))
                .expect("a half is a proper fraction");
        assert_eq!(
            local
                .deployment
                .genesis_era_parameters()
                .cryptarchia
                .slot_activation_coeff
                .get(),
            expected_coefficient
        );
        assert_eq!(
            artifact
                .genesis_era_parameters()
                .cryptarchia
                .slot_activation_coeff
                .get(),
            expected_coefficient
        );
    }
}
