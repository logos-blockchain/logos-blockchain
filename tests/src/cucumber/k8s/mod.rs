//! The Kubernetes deployer.
//!
//! Its client libraries are large, so only the `k8s` feature builds it.
//! Without the feature, its items are stand-ins that panic, so the rest of
//! the runner compiles the same either way.

#[cfg(not(feature = "k8s"))]
mod disabled;
#[cfg(feature = "k8s")]
mod enabled;
#[cfg(feature = "k8s")]
mod steps;

#[cfg(not(feature = "k8s"))]
pub use disabled::{ManualCluster, cluster_backend, feature_path};
#[cfg(feature = "k8s")]
pub use enabled::{ManualCluster, cluster_backend, feature_path};
