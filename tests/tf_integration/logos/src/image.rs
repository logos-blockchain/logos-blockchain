use std::env;

use crate::env as tf_env;

const DEFAULT_LOCAL_COMPOSE_NODE_IMAGE: &str = "logos-blockchain-node-testing:local";
const DEFAULT_LOCAL_COMPOSE_BOOTSTRAP_IMAGE: &str = "logos-blockchain-cfgsync-testing:local";
const LOGOS_COMPOSE_NODE_IMAGE: &str = "LOGOS_BLOCKCHAIN_COMPOSE_NODE_IMAGE";
const LOGOS_COMPOSE_BOOTSTRAP_IMAGE: &str = "LOGOS_BLOCKCHAIN_COMPOSE_BOOTSTRAP_IMAGE";

pub fn resolve_compose_node_image() -> String {
    resolve_runner_image(LOGOS_COMPOSE_NODE_IMAGE, DEFAULT_LOCAL_COMPOSE_NODE_IMAGE)
}

pub fn resolve_compose_bootstrap_image() -> String {
    resolve_runner_image(
        LOGOS_COMPOSE_BOOTSTRAP_IMAGE,
        DEFAULT_LOCAL_COMPOSE_BOOTSTRAP_IMAGE,
    )
}

/// The image named by `key`, or else the testnet image, if either is set.
pub fn remote_image(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .or_else(tf_env::logos_blockchain_testnet_image)
}

fn resolve_runner_image(key: &str, default_local_image: &str) -> String {
    remote_image(key).unwrap_or_else(|| default_local_image.to_owned())
}
