//! Builds a test's node configuration without starting a node, so that a test
//! can check that its deployment is valid.

use lb_node::config::RunConfig;
use lb_testing_framework::{DeploymentBuilder, TopologyConfig, configs::build_node_run_config};

/// The configuration of the first node of the deployment that `topology`
/// plans. Building the plan validates the topology's deployment.
#[must_use]
pub fn first_node_run_config(topology: TopologyConfig) -> RunConfig {
    let plan = DeploymentBuilder::new(topology)
        .build()
        .expect("The deployment must build.");
    let node = plan.nodes().first().expect("The deployment has a node.");
    build_node_run_config(&plan, node, None).expect("The node's configuration must build.")
}

/// Prints the genesis era's uncle reference window and message traversal time
/// `T_M` of `config`'s deployment, in slots.
pub fn print_uncle_window(deployment: &str, config: &RunConfig) {
    let parameters = config.deployment.genesis_era_parameters();
    println!(
        "{deployment}: window {} slots, T_M {} slots",
        parameters.cryptarchia.uncle_reference_window_in_slot(),
        parameters.blend.message_traversal_rounds(),
    );
}

#[cfg(test)]
mod tests {
    use lb_testing_framework::TopologyConfig;

    use super::{first_node_run_config, print_uncle_window};

    #[test]
    fn the_default_deployment_is_valid() {
        print_uncle_window(
            "default",
            &first_node_run_config(TopologyConfig::with_node_numbers(1)),
        );
    }
}
