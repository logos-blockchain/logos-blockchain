use std::{convert::Infallible, future::Ready, path::PathBuf};

use lb_testing_framework::{LbcClusterBackend, LbcEnv, NodeHttpClient};
use testing_framework_core::scenario::{StartNodeOptions, StartedNode};

/// The k8s manual cluster's API. This build cannot run one, so every method
/// panics.
pub struct ManualCluster;

impl ManualCluster {
    pub const fn stop_all(&self) {
        panic!("the Kubernetes deployer needs the runner built with the `k8s` feature");
    }

    pub const fn start_node_with(
        &self,
        _name: &str,
        _options: StartNodeOptions<LbcEnv>,
    ) -> Ready<Result<StartedNode<LbcEnv>, Infallible>> {
        panic!("the Kubernetes deployer needs the runner built with the `k8s` feature");
    }

    pub const fn wait_node_ready(&self, _name: &str) -> Ready<Result<(), Infallible>> {
        panic!("the Kubernetes deployer needs the runner built with the `k8s` feature");
    }

    #[must_use]
    pub const fn node_client(&self, _name: &str) -> Option<NodeHttpClient> {
        panic!("the Kubernetes deployer needs the runner built with the `k8s` feature");
    }
}

#[must_use]
pub fn cluster_backend() -> LbcClusterBackend {
    panic!("the Kubernetes deployer needs the runner built with the `k8s` feature");
}

#[must_use]
pub fn feature_path() -> PathBuf {
    panic!("the Kubernetes deployer needs the runner built with the `k8s` feature");
}
