use std::path::PathBuf;

use lb_testing_framework::LbcClusterBackend;
pub use lb_testing_framework::LbcK8sManualCluster as ManualCluster;

#[must_use]
pub const fn cluster_backend() -> LbcClusterBackend {
    LbcClusterBackend::K8s
}

#[must_use]
pub fn feature_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("cucumber_tests/features_k8s")
}
