use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use lb_key_management_system_service::{
    backend::preload::{KeyId, PreloadKeyId},
    keys::Key,
};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};

pub fn public_key<'de, P, D>(deserializer: D) -> Result<KeyId, D::Error>
where
    P: Deserialize<'de> + PreloadKeyId,
    D: Deserializer<'de>,
{
    P::deserialize(deserializer).map(|key| key.key_id())
}

pub fn by_public_key<'de, V, D>(deserializer: D) -> Result<HashMap<KeyId, V>, D::Error>
where
    V: Deserialize<'de> + PreloadKeyId,
    D: Deserializer<'de>,
{
    let map = HashMap::<KeyId, V>::deserialize(deserializer)?;
    if let Some((id, _)) = map.iter().find(|(id, value)| **id != value.key_id()) {
        return Err(D::Error::custom(format!(
            "`{id}` is not the public key of the key it names"
        )));
    }
    Ok(map)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// The keystore, relative to the user config file. When it exists, the
    /// node identity, the key ids, `wallet` and `kms` are populated from it and
    /// the user config only overrides them; without it the user config has to
    /// be complete.
    pub keystore: PathBuf,
    pub backend: PreloadKmsBackendSettings,
}

impl Config {
    #[must_use]
    pub fn keystore_path(&self, config_path: &Path) -> PathBuf {
        config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(&self.keystore)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            keystore: "keystore.yaml".into(),
            backend: PreloadKmsBackendSettings::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PreloadKmsBackendSettings {
    #[serde(deserialize_with = "by_public_key")]
    pub keys: HashMap<KeyId, Key>,
}

#[cfg(test)]
mod tests {
    use lb_key_management_system_service::{
        backend::preload::PreloadKeyId as _,
        keys::{Ed25519Key, Key, ZkKey},
    };
    use num_bigint::BigUint;
    use rand::{rand_core::UnwrapErr, rngs::SysRng};

    use crate::config::kms::serde::PreloadKmsBackendSettings;

    #[test]
    fn serde_keys_from_yaml() {
        let preloaded_keys = PreloadKmsBackendSettings {
            keys: [
                Key::Ed25519(Ed25519Key::generate(&mut UnwrapErr(SysRng))),
                Key::Zk(ZkKey::new(BigUint::from_bytes_le(&[1u8; 32]).into())),
            ]
            .map(|key| (key.key_id(), key))
            .into(),
        };

        let mut serialized_output = Vec::new();
        serde_yaml::to_writer(&mut serialized_output, &preloaded_keys).unwrap();

        let deserialized_keys: PreloadKmsBackendSettings =
            serde_yaml::from_slice(&serialized_output).unwrap();

        assert_eq!(preloaded_keys.keys.len(), deserialized_keys.keys.len());
        let original_key = preloaded_keys.keys.keys().next().unwrap();
        assert!(deserialized_keys.keys.contains_key(original_key));
    }

    #[test]
    fn a_key_is_named_by_its_public_key() {
        let error = serde_yaml::from_str::<PreloadKmsBackendSettings>(
            "keys: {aa: !Zk 1a66f6ab42521b1ac82784e2e2d3abd2fb49e5e3312a2b5fc2ef9d3ecf365c16}",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("`aa` is not the public key"), "{error}");
    }
}
