use lb_key_management_system_service::{
    backend::preload::{KeyId, PreloadKeyId as _},
    keys::Key,
};
use lb_node::config::{KmsConfig, kms::serde::PreloadKmsBackendSettings};

use crate::{blend::GeneralBlendConfig, consensus::GeneralConsensusConfig, network};

pub const BLEND_SIGNING_KEY_ID: &str = "blend-signing";
pub const BLEND_ZK_KEY_ID: &str = "blend-zk";
pub const NETWORK_KEY_ID: &str = "network";
pub const VOUCHER_MASTER_KEY_ID: &str = "voucher-master";
pub const FUNDING_KEY_ID: &str = "funding";

#[must_use]
pub fn key_id_for_preload_backend(key: &Key) -> KeyId {
    key.key_id()
}

#[must_use]
pub fn create_kms_config(
    id: &[u8; 32],
    (blend_conf, private_key, zk_secret_key): &GeneralBlendConfig,
    consensus: &GeneralConsensusConfig,
) -> KmsConfig {
    KmsConfig {
        backend: PreloadKmsBackendSettings {
            keys: [
                (NETWORK_KEY_ID.to_owned(), network::node_key(id).into()),
                (
                    blend_conf.non_ephemeral_signing_key_id.clone(),
                    private_key.clone().into(),
                ),
                (
                    blend_conf.core.zk.secret_key_kms_id.clone(),
                    zk_secret_key.clone().into(),
                ),
                (
                    VOUCHER_MASTER_KEY_ID.to_owned(),
                    consensus.known_key.clone().into(),
                ),
                (
                    FUNDING_KEY_ID.to_owned(),
                    consensus.funding_sk.clone().into(),
                ),
            ]
            .into_iter()
            .chain(consensus.other_keys.iter().map(|sk| {
                let key = Key::Zk(sk.clone());
                (key_id_for_preload_backend(&key), key)
            }))
            .collect(),
        },
        ..KmsConfig::default()
    }
}

#[must_use]
pub fn create_kms_configs(
    ids: &[[u8; 32]],
    blend_configs: &[GeneralBlendConfig],
    consensus_configs: &[GeneralConsensusConfig],
    shared_keys: Option<&[Key]>,
) -> Vec<KmsConfig> {
    let mut kms_configs: Vec<KmsConfig> = ids
        .iter()
        .zip(blend_configs)
        .zip(consensus_configs)
        .map(|((id, blend), consensus)| create_kms_config(id, blend, consensus))
        .collect();

    if let Some(shared_keys) = shared_keys {
        for key in shared_keys {
            let key_id = key_id_for_preload_backend(key);
            for kms in &mut kms_configs {
                kms.backend.keys.insert(key_id.clone(), key.clone());
            }
        }
    }

    kms_configs
}
