use std::{
    collections::HashMap,
    fs::File,
    io::Write as _,
    os::unix::fs::{MetadataExt as _, fchown},
    path::Path,
};

use anyhow::{Result, anyhow, bail};
use lb_key_management_system_service::{
    backend::preload::{KeyId, PreloadKeyId as _},
    keys::{Ed25519Key, Key, UnsecuredEd25519Key, UnsecuredZkKey, ZkKey},
};
use lb_utils::yaml::merge;
use num_bigint::BigUint;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use rustix::fs::{Mode, OFlags};
use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value, to_value};
use tempfile::NamedTempFile;
use thiserror::Error;

use crate::config::pow::serde::{ClaimTarget, default_claim_threshold};

const WARNING: &str = "Do not share your secret keys";

#[derive(Serialize, Deserialize, Hash, Eq, PartialEq, Clone, Debug)]
#[serde(transparent)]
pub struct KeyTitle(pub String);

impl KeyTitle {
    pub const BLEND_SIGNING: &str = "BlendSigning";
    pub const BLEND_ZK: &str = "BlendZk";
    pub const LEADER_FUNDING: &str = "LeaderFunding";
    pub const NETWORK_SWARM: &str = "NetworkSwarm";
    pub const POW_CLAIM: &str = "PoWClaim";
    pub const SDP_FUNDING: &str = "SdpFunding";
    pub const VOUCHER_MASTER: &str = "VoucherMaster";
    const LEGACY_VOUCHER_MASTER: &str = "VaucherMaster";
    pub const STAKE: &str = "Stake";

    pub const PREDEFINED_ED25519: [&'static str; 2] = [Self::BLEND_SIGNING, Self::NETWORK_SWARM];
    pub const PREDEFINED_ZK: [&'static str; 6] = [
        Self::BLEND_ZK,
        Self::LEADER_FUNDING,
        Self::POW_CLAIM,
        Self::SDP_FUNDING,
        Self::VOUCHER_MASTER,
        Self::STAKE,
    ];
}

impl<S: Into<String>> From<S> for KeyTitle {
    fn from(s: S) -> Self {
        Self(s.into())
    }
}

#[derive(Error, Debug)]
pub enum KeystoreError {
    #[error("Key for title '{0:?}' not found in keystore")]
    NotFound(KeyTitle),

    #[error("Ed25519 key expected for '{0:?}'")]
    Ed25519Expected(KeyTitle),

    #[error("Zk key expected for '{0:?}'")]
    ZkExpected(KeyTitle),
}

#[derive(Serialize, Deserialize)]
pub struct Keystore {
    // Convenience mapping for users to inspect when serialized.
    public_keys: HashMap<KeyTitle, KeyId>,
    secret_keys: HashMap<KeyTitle, Key>,

    #[serde(rename = "WARNING")]
    warning: String,
}

impl Keystore {
    /// Reads the keystore at `path`, refusing it when its group or others can
    /// access it.
    pub fn load(path: &Path) -> Result<Self> {
        let read_error =
            |error: std::io::Error| anyhow!("Failed to read keystore {}: {error}", path.display());

        let file = File::open(path).map_err(read_error)?;
        let stat = rustix::fs::fstat(&file).map_err(|errno| read_error(errno.into()))?;
        let mode = Mode::from_raw_mode(stat.st_mode);
        if mode.intersects(Mode::RWXG | Mode::RWXO) {
            bail!(
                "Other users can access keystore {path} (mode {mode:04o}). Restrict it to its \
                 owner with `chmod 600 '{path}'`.",
                path = path.display()
            );
        }
        let yaml = std::io::read_to_string(&file).map_err(read_error)?;
        let mut keystore: Self = serde_yaml::from_str(&yaml)?;
        if let Some((_, key)) = keystore.remove(KeyTitle::LEGACY_VOUCHER_MASTER) {
            keystore.set(KeyTitle::VOUCHER_MASTER, key);
        }
        Ok(keystore)
    }

    /// Writes the keystore to `path`. A new keystore is created for its owner
    /// only (mode 600). An existing one keeps its mode, which [`Self::load`]
    /// refuses unless only its owner can access it.
    pub fn save(&self, path: &Path) -> Result<()> {
        let yaml = serde_yaml::to_string(self)?;
        let file = rustix::fs::open(
            path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        File::from(file).write_all(yaml.as_bytes())?;
        Ok(())
    }

    /// Generates the public keys from the secret keys.
    fn derive_public_keys(&self) -> HashMap<KeyTitle, KeyId> {
        self.secret_keys
            .iter()
            .map(|(title, key)| (title.clone(), key.key_id()))
            .collect()
    }

    /// Derives the public keys again from the secret keys.
    ///
    /// # Returns
    ///
    /// Returns whether the public keys changed.
    fn refresh_public_keys(&mut self) -> bool {
        let new_public_keys = self.derive_public_keys();
        let changed = self.public_keys != new_public_keys;
        self.public_keys = new_public_keys;
        changed
    }

    /// Replaces the existing keystore at `path` at once, keeping its mode and
    /// owner.
    ///
    /// A failed write leaves the old keystore unchanged.
    fn replace(&self, path: &Path) -> Result<()> {
        // Resolve symlinks, so the rename replaces the real file.
        let path = path.canonicalize()?;

        // Refuse read-only, since a rename replaces even a read-only file.
        let metadata = path.metadata()?;
        if metadata.permissions().readonly() {
            bail!("it is read-only");
        }

        // Write a temporary file in the same directory, so the rename is
        // atomic.
        let directory = path
            .parent()
            .ok_or_else(|| anyhow!("{} has no directory", path.display()))?;
        let mut file = NamedTempFile::new_in(directory)?;
        file.write_all(serde_yaml::to_string(self)?.as_bytes())?;

        // Copy the owner and the mode, so the new file matches the old one.
        fchown(file.as_file(), Some(metadata.uid()), Some(metadata.gid()))?;
        file.as_file().set_permissions(metadata.permissions())?;

        // Flush to disk, so a crash after the rename can't leave an empty file.
        file.as_file().sync_all()?;

        // Rename over the old file, so it is either old or new, never partial.
        file.persist(&path)?;
        Ok(())
    }

    /// Updates the public keys.
    ///
    /// If they were changed, the keystore at `path` is replaced.
    ///
    /// # Returns
    ///
    /// Returns whether it wrote the keystore.
    pub fn refresh(&mut self, path: &Path) -> Result<bool> {
        if !self.refresh_public_keys() {
            return Ok(false);
        }
        self.replace(path)?;
        Ok(true)
    }

    /// The user config values derived from the predefined keys, as a sparse
    /// config mapping: the node identity, the key ids and public keys the
    /// services need, and every key for the KMS.
    pub fn config_values(&self) -> Result<Value> {
        let (_, node_key) = self.get_ed25519(KeyTitle::NETWORK_SWARM)?;
        let (blend_signing_key_id, _) = self.get_required(KeyTitle::BLEND_SIGNING)?;
        let (blend_zk_key_id, _) = self.get_required(KeyTitle::BLEND_ZK)?;
        let (_, leader_funding_key) = self.get_zk(KeyTitle::LEADER_FUNDING)?;
        let (_, sdp_funding_key) = self.get_zk(KeyTitle::SDP_FUNDING)?;
        let (voucher_master_key_id, _) = self.get_required(KeyTitle::VOUCHER_MASTER)?;
        let (_, pow_claim_key) = self.get_zk(KeyTitle::POW_CLAIM)?;

        let values = [
            (
                "network.backend.swarm.node_key",
                to_value(hex::encode(node_key.as_bytes()))?,
            ),
            (
                "blend.non_ephemeral_signing_key_id",
                to_value(blend_signing_key_id)?,
            ),
            (
                "blend.core.zk.secret_key_kms_id",
                to_value(blend_zk_key_id)?,
            ),
            (
                "cryptarchia.leader.wallet.funding_pk",
                to_value(leader_funding_key.to_public_key())?,
            ),
            (
                "sdp.wallet.funding_pk",
                to_value(sdp_funding_key.to_public_key())?,
            ),
            (
                "wallet.voucher_master_key_id",
                to_value(voucher_master_key_id)?,
            ),
            (
                "wallet.known_keys",
                to_value(
                    self.get_all_zk()
                        .map(|(id, key)| (id, key.to_public_key()))
                        .collect::<HashMap<_, _>>(),
                )?,
            ),
            (
                "kms.backend.keys",
                to_value(self.get_all().collect::<HashMap<_, _>>())?,
            ),
            (
                "pow.auto_claim.targets",
                to_value([ClaimTarget {
                    public_key: pow_claim_key.to_public_key(),
                    threshold: default_claim_threshold(),
                }])?,
            ),
        ];

        let mut config = Value::Mapping(Mapping::new());
        for (path, value) in values {
            merge(&mut config, nested(path, value));
        }
        Ok(config)
    }

    pub fn set(&mut self, name: impl Into<KeyTitle>, key: Key) {
        let key_name = name.into();
        self.public_keys.insert(key_name.clone(), key.key_id());
        self.secret_keys.insert(key_name, key);
    }

    #[must_use]
    pub fn get(&self, name: impl Into<KeyTitle>) -> Option<(KeyId, &Key)> {
        self.secret_keys
            .get_key_value(&name.into())
            .map(|(title, v)| (title.0.clone(), v))
    }

    fn get_required(&self, title: &str) -> Result<(KeyId, &Key), KeystoreError> {
        self.get(title)
            .ok_or_else(|| KeystoreError::NotFound(title.into()))
    }

    pub fn secret_keys(&self) -> impl Iterator<Item = &Key> {
        self.secret_keys.values()
    }

    pub fn get_all(&self) -> impl Iterator<Item = (KeyId, &Key)> {
        self.secret_keys
            .iter()
            .map(|(title, key)| (title.0.clone(), key))
    }

    pub fn get_ed25519(
        &self,
        title: impl Into<KeyTitle>,
    ) -> Result<(KeyId, UnsecuredEd25519Key), KeystoreError> {
        let title = title.into();
        let (key_id, generic_key) = self
            .get(title.clone())
            .ok_or_else(|| KeystoreError::NotFound(title.clone()))?;

        match generic_key {
            Key::Ed25519(inner_key) => Ok((key_id, inner_key.clone().into_unsecured())),
            Key::Zk(_) => Err(KeystoreError::Ed25519Expected(title)),
        }
    }

    pub fn get_zk(
        &self,
        title: impl Into<KeyTitle>,
    ) -> Result<(KeyId, UnsecuredZkKey), KeystoreError> {
        let title = title.into();
        let (id, generic_key) = self
            .get(title.clone())
            .ok_or_else(|| KeystoreError::NotFound(title.clone()))?;

        match generic_key {
            Key::Zk(inner_key) => Ok((id, inner_key.clone().into_unsecured())),
            Key::Ed25519(_) => Err(KeystoreError::ZkExpected(title)),
        }
    }

    pub fn get_all_zk(&self) -> impl Iterator<Item = (KeyId, UnsecuredZkKey)> + '_ {
        self.secret_keys
            .iter()
            .filter_map(|(title, generic_key)| match generic_key {
                Key::Zk(inner_key) => {
                    let unsecured = inner_key.clone().into_unsecured();
                    Some((title.0.clone(), unsecured))
                }
                Key::Ed25519(_) => None,
            })
    }

    pub fn generate_ed25519(&mut self, title: impl Into<KeyTitle>) -> (KeyId, UnsecuredEd25519Key) {
        let title = title.into();
        let secure_key = Ed25519Key::generate(&mut UnwrapErr(SysRng));
        let unsecured = secure_key.clone().into_unsecured();

        self.set(title.clone(), Key::Ed25519(secure_key));
        (title.0, unsecured)
    }

    pub fn generate_zk(&mut self, title: impl Into<KeyTitle>) -> (KeyId, UnsecuredZkKey) {
        let title = title.into();
        let secure_key = generate_zk_key_from_random_bytes();
        let unsecured = secure_key.clone().into_unsecured();

        self.set(title.clone(), Key::Zk(secure_key));
        (title.0, unsecured)
    }

    pub fn remove(&mut self, title: impl Into<KeyTitle>) -> Option<(KeyId, Key)> {
        let title = title.into();
        self.public_keys.remove(&title);
        self.secret_keys.remove(&title).map(|v| (title.0, v))
    }
}

impl Default for Keystore {
    fn default() -> Self {
        let mut keystore = Self {
            public_keys: HashMap::new(),
            secret_keys: HashMap::new(),
            warning: WARNING.to_owned(),
        };

        for title in KeyTitle::PREDEFINED_ED25519 {
            keystore.generate_ed25519(title);
        }

        for title in KeyTitle::PREDEFINED_ZK {
            keystore.generate_zk(title);
        }

        keystore
    }
}

fn nested(path: &str, value: Value) -> Value {
    path.rsplit('.').fold(value, |value, key| {
        Value::Mapping(Mapping::from_iter([(key.into(), value)]))
    })
}

fn generate_zk_key_from_random_bytes() -> ZkKey {
    let mut bytes = [0u8; 32];
    rand::Rng::fill_bytes(&mut UnwrapErr(SysRng), &mut bytes);
    ZkKey::from(BigUint::from_bytes_le(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_writes_a_keystore_only_its_owner_can_access() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keystore.yaml");

        Keystore::default().save(&path).unwrap();

        let mode = Mode::from_raw_mode(rustix::fs::stat(&path).unwrap().st_mode);
        assert_eq!(mode, Mode::RUSR | Mode::WUSR);
        Keystore::load(&path).unwrap();
    }

    #[test]
    fn load_renames_the_misspelt_voucher_master_title() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keystore.yaml");
        let mut keystore = Keystore::default();
        let (_, voucher_master) = keystore.remove(KeyTitle::VOUCHER_MASTER).unwrap();
        keystore.set(KeyTitle::LEGACY_VOUCHER_MASTER, voucher_master.clone());
        keystore.save(&path).unwrap();

        let loaded = Keystore::load(&path).unwrap();
        let (_, key) = loaded.get(KeyTitle::VOUCHER_MASTER).unwrap();
        assert_eq!(key.key_id(), voucher_master.key_id());
        assert!(loaded.get(KeyTitle::LEGACY_VOUCHER_MASTER).is_none());
    }

    #[test]
    fn load_refuses_a_keystore_its_group_or_others_can_access() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keystore.yaml");
        Keystore::default().save(&path).unwrap();

        for other in [
            Mode::RGRP,
            Mode::WGRP,
            Mode::XGRP,
            Mode::ROTH,
            Mode::WOTH,
            Mode::XOTH,
        ] {
            let mode = Mode::RUSR | Mode::WUSR | other;
            rustix::fs::chmod(&path, mode).unwrap();
            let Err(error) = Keystore::load(&path) else {
                panic!("a keystore of mode {mode:04o} was accepted");
            };
            assert!(
                error.to_string().contains(&format!("(mode {mode:04o})")),
                "{error}"
            );
        }

        rustix::fs::chmod(&path, Mode::RUSR).unwrap();
        Keystore::load(&path).unwrap();
    }

    fn stale_keystore() -> Keystore {
        let mut keystore = Keystore::default();
        keystore
            .public_keys
            .insert(KeyTitle::BLEND_ZK.into(), "stale".to_owned());
        keystore
    }

    fn mode(path: &Path) -> Mode {
        Mode::from_raw_mode(rustix::fs::stat(path).unwrap().st_mode)
    }

    #[test]
    fn derive_public_keys_gives_each_secret_key_its_own_under_its_title() {
        let keystore = Keystore::default();

        let public_keys = keystore.derive_public_keys();

        assert_eq!(public_keys.len(), keystore.secret_keys.len());
        for (title, key) in &keystore.secret_keys {
            assert_eq!(public_keys.get(title), Some(&key.key_id()));
        }
    }

    #[test]
    fn refresh_public_keys_replaces_out_of_date_ones_once() {
        let mut keystore = stale_keystore();
        keystore
            .public_keys
            .insert("Removed".into(), "stale".to_owned());

        assert!(keystore.refresh_public_keys());
        assert_eq!(keystore.public_keys, keystore.derive_public_keys());

        assert!(!keystore.refresh_public_keys());
    }

    #[test]
    fn replace_rewrites_the_keystore() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("keystore.yaml");
        Keystore::default().save(&path).unwrap();
        rustix::fs::chmod(&path, Mode::RWXU).unwrap();
        let keystore = Keystore::default();

        keystore.replace(&path).unwrap();

        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            serde_yaml::to_string(&keystore).unwrap()
        );
        assert_eq!(mode(&path), Mode::RWXU);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn replace_works_with_a_symlink() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("target.yaml");
        Keystore::default().save(&target).unwrap();
        let link = directory.path().join("keystore.yaml");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let keystore = Keystore::default();

        keystore.replace(&link).unwrap();

        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            serde_yaml::to_string(&keystore).unwrap()
        );
    }

    #[test]
    fn replace_refuses_a_read_only_keystore() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("keystore.yaml");
        Keystore::default().save(&path).unwrap();
        rustix::fs::chmod(&path, Mode::RUSR).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();

        assert!(Keystore::default().replace(&path).is_err());

        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn replace_refuses_a_missing_keystore() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("keystore.yaml");

        assert!(Keystore::default().replace(&path).is_err());

        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[test]
    fn refresh_writes_out_of_date_public_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keystore.yaml");
        let mut keystore = stale_keystore();
        keystore.save(&path).unwrap();

        assert!(keystore.refresh(&path).unwrap());

        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            serde_yaml::to_string(&keystore).unwrap()
        );
        assert_eq!(keystore.public_keys, keystore.derive_public_keys());
    }

    #[test]
    fn refresh_leaves_up_to_date_public_keys_unwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keystore.yaml");
        let mut keystore = Keystore::default();
        keystore.save(&path).unwrap();
        rustix::fs::chmod(&path, Mode::RUSR).unwrap();

        assert!(!keystore.refresh(&path).unwrap());
    }

    #[test]
    fn refresh_passes_on_a_failed_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keystore.yaml");
        let mut keystore = stale_keystore();
        keystore.save(&path).unwrap();
        rustix::fs::chmod(&path, Mode::RUSR).unwrap();

        assert!(keystore.refresh(&path).is_err());
    }
}
