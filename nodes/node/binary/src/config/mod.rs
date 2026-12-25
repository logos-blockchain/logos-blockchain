use std::{
    net::{IpAddr, SocketAddr, ToSocketAddrs as _},
    path::{Path, PathBuf},
};

use anyhow::{Result, anyhow, bail};
use clap::{Parser, ValueEnum, builder::OsStr};
use lb_core::sdp::{ProviderId, ServiceType};
use lb_groth16::fr_from_bytes;
use lb_key_management_system_service::{
    backend::preload::KeyId,
    keys::{Key, UnsecuredZkKey, ZkPublicKey, kdf_public_key},
};
use lb_libp2p::{Multiaddr, ed25519::SecretKey};
use lb_sdp_service::ProviderIdentity;
use lb_tracing::{
    filter::envfilter::{default_envfilter_config, parse_filter_directives},
    logging::local::{LogFormat, TextKind},
};
use lb_utils::{
    math::NonNegativeU32Ratio,
    yaml::{OnUnknownKeys, deserialize_from_value, deserialize_value_at_path, merge},
};
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};

pub use crate::config::{
    api::serde::Config as ApiConfig, blend::serde::Config as BlendConfig,
    cryptarchia::serde::Config as CryptarchiaConfig, deployment::DeploymentSettings,
    kms::serde::Config as KmsConfig, mempool::serde::Config as MempoolConfig,
    network::serde::Config as NetworkConfig, pow::serde::Config as PoWConfig,
    sdp::serde::Config as SdpConfig, state::Config as StateConfig,
    storage::serde::Config as StorageConfig, time::serde::Config as TimeConfig,
    tracing::serde::Config as TracingConfig, wallet::serde::Config as WalletConfig,
};
use crate::{
    api::settings::{CorsOrigin, HostName},
    config::{
        deployment::era::ruleset::EraRuleset,
        keystore::Keystore,
        migrations::{ConfigVersion, VERSION_KEY},
        network::serde::nat,
        tracing::serde::{
            filter::{EnvConfig, Layer},
            logger::{
                AppenderType, CompressionType, FileConfig, GelfConfig, RetentionType,
                RollingConfig, default_compression_threshold, default_max_files,
            },
        },
    },
};

pub mod api;
pub mod blend;
pub mod cryptarchia;
pub mod deployment;
pub mod keystore;
pub mod kms;
pub mod mempool;
pub mod migrations;
pub mod network;
pub mod pow;
pub mod sdp;
pub mod state;
pub mod storage;
pub mod time;
pub mod tracing;
pub mod wallet;

#[cfg(test)]
mod tests;

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct UserConfig {
    pub network: NetworkConfig,
    pub blend: BlendConfig,
    pub cryptarchia: CryptarchiaConfig,
    #[serde(default)]
    pub time: TimeConfig,
    pub sdp: SdpConfig,
    #[serde(default)]
    pub api: ApiConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub kms: KmsConfig,
    #[serde(default)]
    pub mempool: MempoolConfig,
    pub wallet: WalletConfig,
    /// Optional: an omitted section leaves mining on its defaults and
    /// auto-claim paying the keystore's `PoWClaim` key, or off without a
    /// keystore.
    #[serde(default)]
    pub pow: PoWConfig,
    #[serde(default)]
    pub tracing: TracingConfig,
    #[serde(default)]
    pub state: StateConfig,
}

/// `config` with this build's version as its first key, the way every config
/// the node writes starts.
pub(crate) fn with_version(config: Value) -> Value {
    let mut versioned = Mapping::new();
    versioned.insert(
        VERSION_KEY.into(),
        ConfigVersion::current().to_string().into(),
    );
    if let Value::Mapping(config) = config {
        versioned.extend(config);
    }
    Value::Mapping(versioned)
}

/// The part of `after` that differs from `before`, or `None` when nothing does.
pub(crate) fn changed_values(before: &Value, after: Value) -> Option<Value> {
    match (before, after) {
        (Value::Mapping(before), Value::Mapping(after)) => {
            let changed: Mapping = after
                .into_iter()
                .filter_map(|(key, value)| {
                    let value = match before.get(&key) {
                        Some(previous) => changed_values(previous, value)?,
                        None => value,
                    };
                    Some((key, value))
                })
                .collect();
            (!changed.is_empty()).then_some(Value::Mapping(changed))
        }
        (before, after) => (*before != after).then_some(after),
    }
}

pub struct RequiredValues {
    pub blend: BlendConfig,
    pub cryptarchia: CryptarchiaConfig,
    pub sdp: SdpConfig,
    pub wallet: WalletConfig,
}

impl UserConfig {
    /// Loads the user config at `path`.
    ///
    /// If a keystore exists (`keystore.yaml` next to the config, or
    /// `kms.keystore`), the node identity, the key ids, `wallet` and `kms`
    /// come from it, and the config only overrides them. Without a
    /// keystore, the config must be complete.
    ///
    /// It also upgrades old files:
    /// 1. Config: an old config is rewritten in the current format. The
    ///    original is kept as `<config>.<version>.bak` and the upgraded config,
    ///    with this build's version, written in its place.
    /// 2. Keystore: out-of-date public keys are updated.
    pub fn load(path: &Path) -> Result<Self> {
        let (config, upgraded_from, keystore_path, keystore) = Self::read_upgraded(path)?;
        if let Some(from) = upgraded_from {
            config.save_upgraded(path, from);
        }
        if let Some(keystore) = keystore {
            Self::refresh_keystore(keystore, &keystore_path);
        }
        Ok(config)
    }

    /// Loads the user config at `path` as [`Self::load`] does, upgraded but
    /// without writing anything.
    pub fn read(path: &Path) -> Result<Self> {
        Ok(Self::read_upgraded(path)?.0)
    }

    fn read_upgraded(
        path: &Path,
    ) -> Result<(Self, Option<ConfigVersion>, PathBuf, Option<Keystore>)> {
        let mut overrides = match deserialize_value_at_path(path, OnUnknownKeys::Fail)? {
            Value::Null => Value::Mapping(Mapping::new()),
            overrides => overrides,
        };
        let (keystore_path, keystore) = Self::keystore(path, &overrides)?;
        let upgraded_from = migrations::upgrade(&mut overrides, keystore.as_ref())?;
        let config = Self::load_overrides(path, overrides)?;
        Ok((config, upgraded_from, keystore_path, keystore))
    }

    /// The path of the keystore of the config at `path`, and the keystore when
    /// it exists.
    fn keystore(path: &Path, overrides: &Value) -> Result<(PathBuf, Option<Keystore>)> {
        let kms = overrides
            .get("kms")
            .cloned()
            .map_or_else(|| Ok(KmsConfig::default()), serde_yaml::from_value)?;
        let keystore_path = kms.keystore_path(path);
        let keystore = keystore_path
            .is_file()
            .then(|| Keystore::load(&keystore_path))
            .transpose()?;
        Ok((keystore_path, keystore))
    }

    /// Updates the public keys of the keystore at `path`, if they are out of
    /// date.
    ///
    /// A failure only prints a warning, since the node does not read them.
    fn refresh_keystore(mut keystore: Keystore, path: &Path) {
        match keystore.refresh(path) {
            Ok(true) => eprintln!("Updated the public keys of keystore {}.", path.display()),
            Ok(false) => {}
            Err(error) => eprintln!(
                "Warning: the public keys of keystore {} are out of date and could not be \
                 updated: {error}",
                path.display(),
            ),
        }
    }

    fn load_overrides(path: &Path, overrides: Value) -> Result<Self> {
        let (keystore_path, keystore) = Self::keystore(path, &overrides)?;
        let has_keystore = keystore.is_some();
        let mut config = match keystore {
            Some(keystore) => keystore.config_values()?,
            None => Value::Mapping(Mapping::new()),
        };
        merge(&mut config, overrides);
        deserialize_from_value(config, OnUnknownKeys::Fail).map_err(|error| {
            if has_keystore {
                anyhow!("{error}")
            } else {
                anyhow!("{error} (no keystore at {})", keystore_path.display())
            }
        })
    }

    /// Keeps the config at `path`, of version `from`, as `<path>.<from>.bak`
    /// (`.bak.<n>` when taken) and writes this config in its place: only what
    /// differs from the keystore and the defaults, as `config init` writes
    /// it, or all of it without a keystore. Failing to doesn't stop the
    /// node, which already runs on the upgraded config; it's retried on the
    /// next start.
    fn save_upgraded(&self, path: &Path, from: ConfigVersion) {
        let backup = (0..=u32::MAX)
            .map(|n| match n {
                0 => format!("{}.{from}.bak", path.display()),
                n => format!("{}.{from}.bak.{n}", path.display()),
            })
            .map(PathBuf::from)
            .find(|backup| !backup.exists())
            .expect("a free backup name");
        match self.write_upgraded(path, &backup) {
            Ok(()) => eprintln!(
                "Upgraded the {from} config {} to the {} format; the original is kept at {}.",
                path.display(),
                ConfigVersion::current(),
                backup.display(),
            ),
            Err(error) => eprintln!(
                "Running on an upgraded copy of the {from} config {}, which could not be rewritten: \
                 {error}",
                path.display(),
            ),
        }
    }

    fn write_upgraded(&self, path: &Path, backup: &Path) -> Result<()> {
        let config = serde_yaml::to_value(self)?;
        let keystore_path = self.kms.keystore_path(path);
        let sparse = if keystore_path.is_file() {
            let defaults: Self = deserialize_from_value(
                Keystore::load(&keystore_path)?.config_values()?,
                OnUnknownKeys::Fail,
            )?;
            changed_values(&serde_yaml::to_value(defaults)?, config).unwrap_or_default()
        } else {
            config
        };
        std::fs::copy(path, backup)?;
        std::fs::write(path, serde_yaml::to_string(&with_version(sparse))?)?;
        Ok(())
    }

    #[must_use]
    pub fn with_required_values(required_values: RequiredValues) -> Self {
        Self {
            blend: required_values.blend,
            cryptarchia: required_values.cryptarchia,
            sdp: required_values.sdp,
            wallet: required_values.wallet,

            api: ApiConfig::default(),
            // Mining defaults, auto-claim off: unattended claiming is opt-in
            // through `pow.auto_claim.targets`.
            pow: PoWConfig::default(),
            kms: KmsConfig::default(),
            mempool: MempoolConfig::default(),
            network: NetworkConfig::default(),
            state: StateConfig::default(),
            storage: StorageConfig::default(),
            time: TimeConfig::default(),
            tracing: TracingConfig::default(),
        }
    }

    /// The config as YAML with every secret replaced by `<secret>`: the node
    /// key, the KMS keys and the OTLP authorization headers.
    pub fn redacted(&self) -> serde_yaml::Result<Value> {
        const SECRET_FIELDS: [&str; 2] = ["node_key", "authorization_header"];

        fn redact(value: &mut Value) {
            match value {
                Value::Mapping(mapping) => {
                    for (key, value) in mapping.iter_mut() {
                        if key.as_str().is_some_and(|key| SECRET_FIELDS.contains(&key)) {
                            *value = "<secret>".into();
                        } else {
                            redact(value);
                        }
                    }
                }
                Value::Sequence(values) => values.iter_mut().for_each(redact),
                Value::Tagged(tagged) => redact(&mut tagged.value),
                _ => {}
            }
        }

        let mut config = serde_yaml::to_value(self)?;
        config["kms"]["backend"]["keys"] = "<secret>".into();
        redact(&mut config);
        Ok(config)
    }

    pub fn blend_provider_id(&self) -> Result<ProviderId, String> {
        let key_id = &self.blend.non_ephemeral_signing_key_id;
        let Some(key) = self.kms.backend.keys.get(key_id) else {
            return Err(format!(
                "Blend non-ephemeral signing key '{key_id}' not found in KMS"
            ));
        };
        let Key::Ed25519(secret_key) = key else {
            return Err("Blend non-ephemeral signing key must be Ed25519".to_owned());
        };
        Ok(ProviderId(secret_key.public_key()))
    }

    pub fn blend_provider_identity(&self) -> Result<ProviderIdentity, String> {
        Ok(ProviderIdentity {
            service_type: ServiceType::BlendNetwork,
            provider_id: self.blend_provider_id()?,
            zk_id: self.blend_zk_id()?,
        })
    }

    pub fn blend_zk_key(&self) -> Result<(String, ZkPublicKey), String> {
        let key_id = &self.blend.core.zk.secret_key_kms_id;
        let Some(key) = self.kms.backend.keys.get(key_id) else {
            return Err(format!("Blend ZK signing key '{key_id}' not found in KMS"));
        };
        let Key::Zk(secret_key) = key else {
            return Err("Blend ZK signing key must be Zk".to_owned());
        };
        Ok((key_id.to_owned(), secret_key.to_public_key()))
    }

    /// The `zk_id` of the Blend key, `zkhash(KDF, core_sk)`, which the node
    /// declares and proves in the Proof of Quota. It is not the public key of
    /// the notes of the key, which `blend_zk_key` gives.
    pub fn blend_zk_id(&self) -> Result<ZkPublicKey, String> {
        let key_id = &self.blend.core.zk.secret_key_kms_id;
        let Some(Key::Zk(secret_key)) = self.kms.backend.keys.get(key_id) else {
            return Err(format!("Blend ZK key '{key_id}' not found in KMS"));
        };
        Ok(kdf_public_key(secret_key.as_fr()))
    }
}

#[derive(ValueEnum, Clone, Debug, Default)]
pub enum LoggerLayerType {
    Gelf,
    File,
    #[default]
    Stdout,
    Stderr,
}

impl From<LoggerLayerType> for OsStr {
    fn from(value: LoggerLayerType) -> Self {
        match value {
            LoggerLayerType::Gelf => "Gelf".into(),
            LoggerLayerType::File => "File".into(),
            LoggerLayerType::Stderr => "Stderr".into(),
            LoggerLayerType::Stdout => "Stdout".into(),
        }
    }
}

#[derive(ValueEnum, Clone, Debug, Default)]
pub enum LogFileAppenderType {
    #[default]
    Simple,
    Rolling,
    RollingCompressed,
    RollingMaxFiles,
}

impl From<LogFileAppenderType> for OsStr {
    fn from(value: LogFileAppenderType) -> Self {
        match value {
            LogFileAppenderType::Simple => "Simple".into(),
            LogFileAppenderType::Rolling => "Rolling".into(),
            LogFileAppenderType::RollingCompressed => "RollingCompressed".into(),
            LogFileAppenderType::RollingMaxFiles => "RollingMaxFiles".into(),
        }
    }
}

#[derive(Parser, Debug, Default, Clone)]
pub struct LogArgs {
    /// Address for the Gelf backend
    #[clap(
        long = "log-addr",
        env = "LOG_ADDR",
        required_if_eq("backend", LoggerLayerType::Gelf)
    )]
    pub log_addr: Option<String>,

    /// Directory for the File backend
    #[clap(
        long = "log-dir",
        env = "LOG_DIR",
        required_if_eq("backend", LoggerLayerType::File)
    )]
    pub directory: Option<PathBuf>,

    /// Prefix for the File backend
    #[clap(
        long = "log-path",
        env = "LOG_PATH",
        required_if_eq("backend", LoggerLayerType::File)
    )]
    pub prefix: Option<PathBuf>,

    /// Backend type
    #[clap(long = "log-backend", env = "LOG_BACKEND", value_enum)]
    pub backend: Option<LoggerLayerType>,

    #[clap(long = "log-level", env = "LOG_LEVEL")]
    pub level: Option<String>,

    /// Per-target log filter directives, e.g.
    /// `libp2p_gossipsub=info,h2=warn`
    #[clap(long = "log-filter", env = "LOG_FILTER")]
    pub filter: Option<String>,

    #[clap(long = "log-file-appender", env = "LOG_APPENDER")]
    pub file_appender: Option<LogFileAppenderType>,

    #[clap(long = "log-max-files", env = "LOG_APPENDER_MAX_FILES")]
    pub max_files: Option<usize>,

    #[clap(long = "log-format", env = "LOG_FORMAT")]
    pub format: Option<CliLogFormat>,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum CliLogFormat {
    Text,
    TextNoAnsi,
    Json,
}

impl From<CliLogFormat> for LogFormat {
    fn from(cli_format: CliLogFormat) -> Self {
        match cli_format {
            CliLogFormat::Text => Self::Text(TextKind::Ansi),
            CliLogFormat::TextNoAnsi => Self::Text(TextKind::NoAnsi),
            CliLogFormat::Json => Self::Json,
        }
    }
}

#[derive(Parser, Debug, Default, Clone)]
pub struct NetworkArgs {
    #[clap(long = "net-host", env = "NET_HOST")]
    pub host: Option<IpAddr>,

    #[clap(long = "net-port", env = "NET_PORT")]
    pub port: Option<u16>,

    // TODO: Use either the raw bytes or the key type directly to delegate error handling to clap
    #[clap(long = "net-node-key", env = "NET_NODE_KEY", value_parser = parse_hex_ed25519_key)]
    pub node_key: Option<SecretKey>,

    /// External address for nodes with a known public IP (disables NAT
    /// traversal). Format: /ip4/<public-ip>/udp/<port>/quic-v1
    #[clap(long = "external-address")]
    pub external_address: Option<Multiaddr>,

    #[clap(
        long = "net-initial-peers",
        short = 'p',
        env = "NET_INITIAL_PEERS",
        num_args = 1..,
        value_delimiter = ','
    )]
    pub initial_peers: Option<Vec<Multiaddr>>,
}

#[derive(Parser, Debug, Default, Clone)]
pub struct BlendArgs {
    #[clap(long = "blend-addr", env = "BLEND_ADDR")]
    pub blend_addr: Option<Multiaddr>,

    #[clap(long = "blend-signing-key-id", env = "BLEND_SIGNING_KEY_ID")]
    pub blend_signing_key_id: Option<KeyId>,

    #[clap(long = "blend-secret-key-id", env = "BLEND_SECRET_KEY_ID")]
    pub blend_secret_key_id: Option<KeyId>,

    #[clap(
        long = "blend-abstain-on-failure",
        env = "BLEND_ABSTAIN_ON_FAILURE",
        default_value_t = false
    )]
    pub abstain_on_failure: bool,
}

#[derive(Parser, Debug, Default, Clone, Copy)]
pub struct CryptarchiaArgs {
    #[clap(
        long = "cryptarchia-funding-pk",
        env = "CRYPTARCHIA_FUNDING_PK",
        value_parser = parse_hex_public_key
    )]
    pub cryptarchia_funding_pk: Option<ZkPublicKey>,

    /// Disable Initial Block Download (IBD) by leaving the IBD peer list
    /// empty, regardless of any peers passed via `--net-initial-peers`/`-p`.
    #[clap(long = "skip-ibd", default_value_t = false)]
    pub skip_ibd: bool,
}

#[derive(Parser, Debug, Default, Clone, Copy)]
pub struct SdpArgs {
    #[clap(
        long = "sdp-funding-pk",
        env = "SDP_FUNDING_PK",
        value_parser = parse_hex_public_key
    )]
    pub sdp_funding_pk: Option<ZkPublicKey>,
}

#[derive(Parser, Debug, Default, Clone)]
pub struct ApiArgs {
    #[clap(long = "http-host", env = "HTTP_HOST")]
    pub addr: Option<SocketAddr>,

    #[clap(long = "http-cors-origin", env = "HTTP_CORS_ORIGIN")]
    pub cors_origins: Option<Vec<CorsOrigin>>,

    #[clap(long = "http-allowed-host", env = "HTTP_ALLOWED_HOST")]
    pub allowed_hosts: Option<Vec<HostName>>,
}

#[derive(Parser, Debug, Default, Clone)]
pub struct StateArgs {
    #[clap(long = "state-path", env = "STATE_PATH")]
    pub path: Option<PathBuf>,
}

#[derive(Parser, Debug, Clone)]
pub struct DeploymentArgs {
    #[clap(long = "deployment", env = "DEPLOYMENT")]
    pub custom_deployment_path: Option<PathBuf>,
}

pub fn update_tracing(tracing: &mut TracingConfig, tracing_args: LogArgs) -> Result<()> {
    let LogArgs {
        backend,
        log_addr: addr,
        directory,
        prefix,
        level,
        filter,
        file_appender,
        max_files,
        format,
    } = tracing_args;

    if let Some(cli_format) = format {
        tracing.logger.format = cli_format.into();
    }

    if let Some(backend_type) = backend {
        match backend_type {
            LoggerLayerType::Gelf => {
                tracing.logger.gelf = Some(GelfConfig {
                    addr: addr
                        .ok_or_else(|| anyhow!("Gelf backend requires an address."))?
                        .to_socket_addrs()?
                        .next()
                        .ok_or_else(|| anyhow!("Invalid gelf address"))?,
                });
            }
            LoggerLayerType::File => {
                let appender_type = match file_appender {
                    Some(LogFileAppenderType::Simple) | None => AppenderType::Simple,
                    Some(LogFileAppenderType::Rolling) => AppenderType::Rolling(RollingConfig {
                        retention: RetentionType::None,
                        ..RollingConfig::default()
                    }),
                    Some(LogFileAppenderType::RollingCompressed) => {
                        AppenderType::Rolling(RollingConfig {
                            retention: RetentionType::None,
                            compression: CompressionType::Gzip {
                                compression_threshold: default_compression_threshold(),
                            },
                            ..RollingConfig::default()
                        })
                    }
                    Some(LogFileAppenderType::RollingMaxFiles) => {
                        AppenderType::Rolling(RollingConfig {
                            retention: RetentionType::MaxFiles {
                                max_files: max_files.unwrap_or_else(default_max_files),
                            },
                            ..RollingConfig::default()
                        })
                    }
                };
                tracing.logger.file = Some(FileConfig {
                    directory: directory
                        .ok_or_else(|| anyhow!("File backend requires a directory."))?,
                    prefix,
                    appender_type,
                });
            }
            LoggerLayerType::Stdout => {
                tracing.logger.stdout = true;
            }
            LoggerLayerType::Stderr => {
                tracing.logger.stderr = true;
            }
        }
    } else if let Some(directory) = directory
        && let Some(file) = tracing.logger.file.as_mut()
    {
        // No backend switch requested: apply a standalone directory override to
        // the existing file logger (used by `init`/c-bindings config setup).
        file.directory = directory;
    }

    update_tracing_level_and_filter(tracing, level.as_deref(), filter.as_deref())?;

    Ok(())
}

pub fn update_tracing_level_and_filter(
    tracing: &mut TracingConfig,
    level: Option<&str>,
    filter: Option<&str>,
) -> Result<()> {
    if let Some(level) = level {
        tracing.level = level
            .parse()
            .map_err(|_| anyhow!("Invalid log level provided: {level}"))?;
    }

    if let Some(filter) = filter {
        tracing.filter = parse_log_filter_layer(filter)?;
    }

    Ok(())
}

/// Parses CLI/env filter overrides into the typed filter config form.
fn parse_log_filter_layer(raw: &str) -> Result<Layer> {
    let filters = parse_filter_directives(raw).map_err(|error| anyhow!(error))?;

    Ok(Layer::Env(EnvConfig { filters }))
}

/// Applies the built-in verbose filter policy only when no explicit filter was
/// configured.
pub fn apply_default_log_filter(tracing: &mut TracingConfig) {
    if !matches!(tracing.filter, Layer::None) {
        return;
    }

    if let Some(filter) = default_envfilter_config(tracing.level) {
        tracing.filter = Layer::Env(EnvConfig {
            filters: filter.filters,
        });
    }
}

pub fn update_network(network: &mut NetworkConfig, network_args: NetworkArgs) -> Result<()> {
    let NetworkArgs {
        host,
        port,
        node_key,
        external_address,
        initial_peers,
    } = network_args;

    if let Some(IpAddr::V4(h)) = host {
        network.backend.swarm.host = h;
    } else if host.is_some() {
        return Err(anyhow!("Unsupported ip version"));
    }

    if let Some(port) = port {
        network.backend.swarm.port = port;
    }

    if let Some(node_key) = node_key {
        network.backend.swarm.node_key = node_key;
    }

    if let Some(external_address) = external_address {
        network.backend.swarm.nat = nat::Config::Static { external_address };
    }

    if let Some(peers) = initial_peers {
        network.backend.initial_peers = peers;
    }

    Ok(())
}

pub fn update_blend(blend: &mut BlendConfig, blend_args: BlendArgs) {
    let BlendArgs {
        blend_addr,
        blend_signing_key_id,
        blend_secret_key_id,
        abstain_on_failure,
    } = blend_args;

    if abstain_on_failure {
        blend.abstain_on_failure();
    }

    if let Some(addr) = blend_addr {
        blend.set_listening_address(addr);
    }

    if let Some(key_id) = blend_signing_key_id {
        blend.set_non_ephemeral_signing_key_id(key_id);
    }

    if let Some(key_id) = blend_secret_key_id {
        blend.set_secret_zk_key_id(key_id);
    }
}

pub const fn update_cryptarchia(
    cryptarchia: &mut CryptarchiaConfig,
    cryptarchia_args: CryptarchiaArgs,
) {
    let CryptarchiaArgs {
        cryptarchia_funding_pk: funding_pk,
        ..
    } = cryptarchia_args;

    if let Some(pk) = funding_pk {
        cryptarchia.set_funding_pk(pk);
    }
}

/// Refuses a leader funding key the wallet does not track.
///
/// Leader rewards are paid to that key, and the wallet records a reward note
/// only under a key it tracks, so a node without it would lose every slot it
/// wins. Run on the final config, so that it covers the file, the keystore, the
/// CLI argument and the environment variable alike.
pub fn check_leader_funding_key(user_config: &UserConfig) -> Result<()> {
    let funding_pk = user_config.cryptarchia.leader.wallet.funding_pk;
    if user_config
        .wallet
        .known_keys
        .values()
        .any(|known_pk| *known_pk == funding_pk)
    {
        return Ok(());
    }
    let funding_pk = serde_yaml::to_string(&funding_pk)?;
    let funding_pk = funding_pk.trim();
    Err(anyhow!(
        "the leader funding key {funding_pk} (`cryptarchia.leader.wallet.funding_pk`, \
         `--cryptarchia-funding-pk` or `CRYPTARCHIA_FUNDING_PK`) is not in `wallet.known_keys`: \
         leader rewards are paid to it, and the node would lose every slot it wins"
    ))
}

/// Refuses a `PoW` auto-claim target that is not a key of the config's wallet.
///
/// The wallet reports no balance for a key it does not track, so such a target
/// would always look furthest below its threshold and absorb every claim. Run
/// on the final config, like [`check_leader_funding_key`]. A key the wallet
/// only registers at runtime, such as a reward key, is not in the config and
/// is refused as well.
pub fn check_pow_claim_targets(user_config: &UserConfig) -> Result<()> {
    let untracked = user_config
        .pow
        .auto_claim
        .targets
        .iter()
        .map(|target| target.public_key)
        .filter(|public_key| {
            !user_config
                .wallet
                .known_keys
                .values()
                .any(|known_pk| known_pk == public_key)
        })
        .map(|public_key| Ok(serde_yaml::to_string(&public_key)?.trim().to_owned()))
        .collect::<Result<Vec<_>>>()?;
    if untracked.is_empty() {
        return Ok(());
    }
    Err(anyhow!(
        "the PoW auto-claim targets {} (`pow.auto_claim.targets`) are not in \
         `wallet.known_keys`: a target must be a wallet key of the config, since the wallet \
         reports no balance for any other key and such a target would absorb every claim",
        untracked.join(", ")
    ))
}

/// Refuses an offline grace period `T_offline` that is not shorter than the
/// finality window `K` of every era, or shorter than `2·T_M + n` slots of
/// every era, at the era's slot duration.
///
/// Otherwise a fork built entirely while the node was offline can become
/// immutable at the restart, or a running node can switch to the Bootstrap
/// rule in an ordinary gap between blocks.
pub fn check_offline_grace_period(run_config: &RunConfig) -> Result<()> {
    let grace_period = run_config
        .user
        .cryptarchia
        .service
        .bootstrap
        .offline_grace_period
        .grace_period;
    for era in run_config.deployment.era_schedule().iter() {
        let EraRuleset::V1(parameters) = &era.parameters.ruleset;
        let finality_window = parameters.cryptarchia.finality_window_in_slots;
        let slot_duration = parameters.time.slot_duration();
        if grace_period.as_nanos() >= slot_duration.as_nanos() * u128::from(finality_window.get()) {
            bail!(
                "the offline grace period of {grace_period:?} \
                 (`cryptarchia.service.bootstrap.offline_grace_period.grace_period`) is not \
                 shorter than the finality window of era {}, {finality_window} slots of \
                 {slot_duration:?}: a fork built entirely while the node was offline could become \
                 immutable at the restart",
                era.era.into_inner()
            );
        }
        let message_traversal = parameters.blend.message_traversal_rounds();
        let NonNegativeU32Ratio {
            numerator,
            denominator,
        } = parameters.cryptarchia.slot_activation_coeff.ratio();
        let Some(n) = parameters.slots_until_a_win() else {
            bail!(
                "no offline grace period fits era {}: 2·T_M + n slots, with T_M \
                 {message_traversal} slots and n the least whole number with (1 − f)^n ≤ ε at f \
                 {numerator}/{denominator}, are not shorter than its finality window of \
                 {finality_window} slots",
                era.era.into_inner()
            );
        };
        let shortest = 2 * message_traversal + n;
        if grace_period.as_nanos() < slot_duration.as_nanos() * u128::from(shortest) {
            bail!(
                "the offline grace period of {grace_period:?} \
                 (`cryptarchia.service.bootstrap.offline_grace_period.grace_period`) is shorter \
                 than 2·T_M + n = {shortest} slots of {slot_duration:?} in era {}, with T_M \
                 {message_traversal} slots and n = {n} at f {numerator}/{denominator}: a running \
                 node could switch to the Bootstrap rule in an ordinary gap between blocks",
                era.era.into_inner()
            );
        }
    }
    Ok(())
}

pub const fn update_sdp(sdp: &mut SdpConfig, sdp_args: SdpArgs) {
    let SdpArgs {
        sdp_funding_pk: funding_pk,
    } = sdp_args;

    if let Some(pk) = funding_pk {
        sdp.set_funding_pk(pk);
    }
}

pub fn update_api(api: &mut ApiConfig, args: ApiArgs) {
    let ApiArgs {
        addr,
        cors_origins,
        allowed_hosts,
    } = args;

    if let Some(addr) = addr {
        api.backend.listen_address = addr;
    }

    if let Some(cors) = cors_origins {
        api.backend.cors_origins = cors;
    }

    if let Some(hosts) = allowed_hosts {
        api.backend.allowed_hosts = hosts;
    }
}

pub fn update_state(state: &mut StateConfig, args: StateArgs) {
    let StateArgs { path } = args;

    if let Some(path) = path {
        state.base_folder = path;
    }
}

/// Configuration for a running node. It is the combination of user-provided and
/// deployment-specific settings.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RunConfig {
    #[serde(flatten)]
    pub user: UserConfig,
    pub deployment: DeploymentSettings,
}

impl From<RunConfig> for UserConfig {
    fn from(value: RunConfig) -> Self {
        value.user
    }
}

pub fn parse_hex_public_key(key: &str) -> Result<ZkPublicKey, String> {
    let bytes = hex::decode(key).map_err(|e| format!("Failed to parse hex string: {e}"))?;

    let fr =
        fr_from_bytes(&bytes).map_err(|e| format!("Failed to deserialize Fr from bytes: {e}"))?;

    Ok(ZkPublicKey::new(fr))
}

pub fn parse_hex_zk_key(s: &str) -> Result<UnsecuredZkKey, String> {
    let bytes = hex::decode(s).map_err(|e| format!("Invalid hex string for ZK key: {e}"))?;

    let big_uint = BigUint::from_bytes_le(&bytes);

    Ok(UnsecuredZkKey::from(big_uint))
}

pub fn parse_hex_ed25519_key(key: &str) -> Result<SecretKey, String> {
    let mut key_bytes = hex::decode(key).map_err(|e| format!("Failed to parse hex string: {e}"))?;

    SecretKey::try_from_bytes(key_bytes.as_mut_slice())
        .map_err(|e| format!("Failed to deserialize ed25519 key from bytes: {e}"))
}
