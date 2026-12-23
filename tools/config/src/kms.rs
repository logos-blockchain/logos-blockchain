use lb_key_management_system_service::{
    backend::preload::{KeyId, PreloadKeyId as _},
    keys::Key,
};
use lb_node::config::{KmsConfig, kms::serde::PreloadKmsBackendSettings};

use crate::{blend::GeneralBlendConfig, consensus::GeneralConsensusConfig};

pub const BLEND_SIGNING_KEY_ID: &str = "blend-signing";
pub const BLEND_ZK_KEY_ID: &str = "blend-zk";
pub const VOUCHER_MASTER_KEY_ID: &str = "voucher-master";
pub const FUNDING_KEY_ID: &str = "funding";

#[must_use]
pub fn key_id_for_preload_backend(key: &Key) -> KeyId {
    key.key_id()
}

#[must_use]
pub fn create_kms_config(
    (blend_conf, private_key, zk_secret_key): &GeneralBlendConfig,
    consensus: &GeneralConsensusConfig,
) -> KmsConfig {
    KmsConfig {
        backend: PreloadKmsBackendSettings {
            keys: [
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
            .into(),
        },
        ..KmsConfig::default()
    }
}

#[must_use]
pub fn create_kms_configs(
    blend_configs: &[GeneralBlendConfig],
    consensus_configs: &[GeneralConsensusConfig],
    shared_keys: Option<&[Key]>,
) -> Vec<KmsConfig> {
    let mut kms_configs: Vec<KmsConfig> = blend_configs
        .iter()
        .zip(consensus_configs)
        .map(|(blend, consensus)| create_kms_config(blend, consensus))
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
