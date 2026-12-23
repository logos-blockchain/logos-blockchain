use std::str::FromStr as _;

use lb_key_management_system_service::keys::{Ed25519Key, ZkKey};
use lb_libp2p::Multiaddr;
use lb_node::config::blend::serde as blend;
use num_bigint::BigUint;

use crate::kms::{BLEND_SIGNING_KEY_ID, BLEND_ZK_KEY_ID};

pub type GeneralBlendConfig = (blend::Config, Ed25519Key, ZkKey);

pub(crate) const DEFAULT_BLEND_LISTENING_HOST: &str = "127.0.0.1";

#[must_use]
pub fn create_blend_configs(ids: &[[u8; 32]], ports: &[u16]) -> Vec<GeneralBlendConfig> {
    create_blend_configs_with_listening_host(ids, DEFAULT_BLEND_LISTENING_HOST, ports)
}

#[must_use]
pub fn create_blend_configs_with_listening_host(
    ids: &[[u8; 32]],
    host: &str,
    ports: &[u16],
) -> Vec<GeneralBlendConfig> {
    ids.iter()
        .zip(ports)
        .map(|(id, port)| {
            let (private_key, secret_zk_key) = keys_from_id(id);
            let mut base_config = blend::Config::with_required_values(blend::RequiredValues {
                non_ephemeral_signing_key_id: BLEND_SIGNING_KEY_ID.to_owned(),
                secret_key_kms_id: BLEND_ZK_KEY_ID.to_owned(),
            });
            base_config.core.backend.listening_address = listening_address(host, *port);
            (base_config, private_key, secret_zk_key)
        })
        .collect()
}

pub(crate) fn keys_from_id(id: &[u8; 32]) -> (Ed25519Key, ZkKey) {
    let key = Ed25519Key::from_bytes(id);
    let zk_key = ZkKey::from(BigUint::from_bytes_le(key.public_key().as_bytes()));
    (key, zk_key)
}

pub(crate) fn listening_address(host: &str, port: u16) -> Multiaddr {
    Multiaddr::from_str(&format!("/ip4/{host}/udp/{port}/quic-v1")).unwrap()
}
