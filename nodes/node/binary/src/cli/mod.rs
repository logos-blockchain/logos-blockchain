pub mod config;
pub mod get_peer_id;
pub mod keys;
pub mod participate;

use std::{
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU16,
    path::{Path, PathBuf},
};

use anyhow::{Result, anyhow, bail};
use clap::{Parser, Subcommand};
use lb_utils::yaml::{OnUnknownKeys, deserialize_value_at_path};
use libp2p::Multiaddr;

use crate::{
    cli::keys::{AddKeyArgs, GenerateKeyArgs, RemoveKeyArgs},
    config::{
        ApiArgs, BlendArgs, CryptarchiaArgs, DeploymentArgs, DeploymentSettings, LogArgs,
        NetworkArgs, RunConfig, SdpArgs, StateArgs, UserConfig, api::serde::AxumBackendSettings,
        apply_default_log_filter, blend::serde::core::BackendConfig as BlendCoreConfig,
        check_leader_funding_key, check_pow_claim_targets, network::serde::SwarmConfig, update_api,
        update_blend, update_cryptarchia, update_network, update_sdp, update_state, update_tracing,
    },
};

/// The same value the `/version` endpoint serves, rendered the way
/// `BuildVersionInfo`'s `Display` prints it.
fn long_version() -> String {
    lb_version::build_version_info().to_string()
}

#[derive(Parser, Debug)]
#[command(author, version, long_version = long_version(), about, long_about = None,
          args_conflicts_with_subcommands = true,
          subcommand_negates_reqs = true)]
pub struct CliArgs {
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Path for a yaml-encoded network config file
    config: Option<PathBuf>,
    /// Dry-run flag. If active, the binary will try to deserialize the config
    /// file and then exit.
    #[clap(long = "check-config", action)]
    check_config_only: bool,
    /// Print the effective config, with the keystore and every override
    /// applied and the secret keys redacted, and exit.
    #[clap(long = "show-config", action)]
    show_config: bool,
    /// Overrides log config.
    #[clap(flatten)]
    log: LogArgs,
    /// Overrides network config.
    #[clap(flatten)]
    network: NetworkArgs,
    /// Overrides blend config.
    #[clap(flatten)]
    blend: BlendArgs,
    /// Overrides cryptarchia config.
    #[clap(flatten)]
    cryptarchia: CryptarchiaArgs,
    /// Overrides sdp config.
    #[clap(flatten)]
    sdp: SdpArgs,
    /// Overrides http config.
    #[clap(flatten)]
    api: ApiArgs,
    #[clap(flatten)]
    deployment: DeploymentArgs,
    #[clap(flatten)]
    state: StateArgs,
}

impl CliArgs {
    #[must_use]
    pub fn user_config_path(&self) -> &Path {
        self.config
            .as_deref()
            .expect("config path is required when not using a subcommand")
    }

    #[must_use]
    pub const fn deployment_config_path(&self) -> &Option<PathBuf> {
        &self.deployment.custom_deployment_path
    }

    #[must_use]
    pub const fn dry_run(&self) -> bool {
        self.check_config_only
    }

    #[must_use]
    pub const fn show_config(&self) -> bool {
        self.show_config
    }
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Initialize a new user config, generating a keystore unless one exists
    InitConfig(Box<InitArgs>),
    /// Generate a new key of type.
    GenerateKey(Box<GenerateKeyArgs>),
    /// Add a key of type to a keystore.
    AddKey(Box<AddKeyArgs>),
    /// Remove a key with title from a keystore.
    RemoveKey(Box<RemoveKeyArgs>),
    /// Generate stakeholder.yaml and provider.yaml from a user config
    Participate(ParticipateArgs),
    /// Print the libp2p `PeerId` derived from the node key in a user config
    GetPeerId(GetPeerIdArgs),
}

#[derive(Parser, Debug)]
pub struct InitArgs {
    /// Output file path for the generated config.
    #[clap(long = "output", short = 'o', default_value = "user_config.yaml")]
    pub output: PathBuf,

    /// Keystore path, relative to the directory of --output. An existing
    /// keystore is reused, a missing one is generated.
    #[clap(long = "keystore", short = 'k', default_value = "keystore.yaml")]
    pub keystore: PathBuf,

    /// Overwrite an existing user config. The keystore is never overwritten.
    #[arg(long, default_value_t = false)]
    pub overwrite: bool,

    #[clap(flatten)]
    pub log: LogArgs,

    #[clap(flatten)]
    pub network: NetworkArgs,

    #[clap(flatten)]
    pub blend: BlendArgs,

    #[clap(flatten)]
    pub cryptarchia: CryptarchiaArgs,

    #[clap(flatten)]
    pub sdp: SdpArgs,

    #[clap(flatten)]
    pub api: ApiArgs,

    #[clap(flatten)]
    pub state: StateArgs,

    /// Name (or path, relative to the state folder) of the storage DB folder.
    #[clap(long = "storage-path")]
    pub storage_path: Option<PathBuf>,
}

/// Set of arguments for use in c-bindings crate.
#[derive(Debug)]
pub struct EmbeddedInitArgs {
    /// Trusted peers to bootstrap from (multiaddr format).
    /// If `--skip-ibd` is not set, peers whose multiaddrs include a `PeerId`
    /// are also used as IBD peers.
    pub initial_peers: Vec<Multiaddr>,

    /// Output file path for the generated config
    pub output: PathBuf,

    /// Network listen port
    pub net_port: u16,

    /// Blend listen port
    pub blend_port: u16,

    /// HTTP API listen address
    pub http_addr: SocketAddr,

    /// External address for nodes with a known public IP (disables NAT
    /// traversal). Format: /ip4/<public-ip>/udp/<port>/quic-v1
    pub external_address: Option<Multiaddr>,

    pub state_path: Option<PathBuf>,
    pub storage_path: Option<PathBuf>,
    pub logs_path: Option<PathBuf>,

    /// Disable Initial Block Download (IBD) by leaving the IBD peer list
    /// empty, regardless of any peers passed via `--initial-peers`/`-p`.
    pub skip_ibd: bool,

    /// Log filter directives to write into the generated config, e.g.
    /// `warn,logos_blockchain=debug,libp2p_gossipsub::behaviour=error`.
    pub log_filter: Option<String>,

    /// Keystore path, relative to the directory of `output`.
    /// Defaults to 'keystore.yaml'.
    pub kms_file: Option<PathBuf>,
}

impl From<EmbeddedInitArgs> for InitArgs {
    fn from(args: EmbeddedInitArgs) -> Self {
        let mut init_args = Self {
            output: args.output.clone(),
            ..Default::default()
        };
        if let Some(keystore) = args.kms_file {
            init_args.keystore = keystore;
        }

        init_args.log.filter.clone_from(&args.log_filter);
        init_args.network.port = Some(args.net_port);
        init_args
            .network
            .external_address
            .clone_from(&args.external_address);
        init_args.network.initial_peers = Some(args.initial_peers.clone());

        init_args.blend.blend_addr =
            Some(BlendCoreConfig::default_listening_address(args.blend_port));

        init_args.cryptarchia.skip_ibd = args.skip_ibd;
        init_args.api.addr = Some(args.http_addr);
        init_args.state.path.clone_from(&args.state_path);
        init_args.storage_path.clone_from(&args.storage_path);
        init_args.log.directory.clone_from(&args.logs_path);

        init_args
    }
}

impl Default for EmbeddedInitArgs {
    fn default() -> Self {
        Self {
            initial_peers: Vec::new(),
            output: PathBuf::from("user_config.yaml"),
            net_port: SwarmConfig::default_port(),
            blend_port: BlendCoreConfig::default_port(),
            http_addr: AxumBackendSettings::default_listening_address(
                AxumBackendSettings::default_port(),
            ),
            external_address: None,
            state_path: None,
            storage_path: None,
            logs_path: None,
            skip_ibd: false,
            log_filter: None,
            kms_file: None,
        }
    }
}

impl Default for InitArgs {
    fn default() -> Self {
        Self::parse_from::<Vec<String>, String>(vec![])
    }
}

#[derive(Parser, Debug)]
pub struct ParticipateArgs {
    /// Path to the user config YAML file
    #[arg(long, default_value = "user_config.yaml")]
    pub config: PathBuf,
    /// Output directory for `participation_data.yaml`
    #[arg(long, default_value = ".")]
    pub output: PathBuf,
    /// Node's public IPv4 address, required when the blend listening address
    /// is 0.0.0.0
    #[arg(long)]
    pub external_address: Option<Ipv4Addr>,
    /// Node's public blend port, required when the blend listening address
    /// uses port 0
    #[arg(long)]
    pub external_port: Option<NonZeroU16>,
}

#[derive(Parser, Debug)]
pub struct GetPeerIdArgs {
    /// Path to the user config YAML file
    #[arg(long, default_value = "user_config.yaml")]
    pub config: PathBuf,
}

/// Applies CLI overrides from `args` to `user_config` and returns a
/// `RunConfig` ready to start the node.
pub fn build_run_config(user_config: UserConfig, args: CliArgs) -> Result<RunConfig> {
    let run_config = apply_cli_args(user_config, args)?;
    check_leader_funding_key(&run_config.user)?;
    check_pow_claim_targets(&run_config.user)?;
    run_config.user.resolve_keys().map_err(|e| anyhow!(e))?;
    Ok(run_config)
}

pub(crate) fn refuse_removed_env_vars(is_set: impl Fn(&str) -> bool) -> Result<()> {
    for (removed, replacement) in [
        ("NET_NODE_KEY", "NET_NODE_KEY_ID"),
        ("CRYPTARCHIA_FUNDING_PK", "CRYPTARCHIA_FUNDING_KEY_ID"),
        ("SDP_FUNDING_PK", "SDP_FUNDING_KEY_ID"),
    ] {
        if is_set(removed) {
            bail!(
                "{removed} is no longer read: put the key in `kms.backend.keys` and name it with \
                 {replacement}"
            );
        }
    }
    Ok(())
}

fn apply_cli_args(mut user_config: UserConfig, args: CliArgs) -> Result<RunConfig> {
    let CliArgs {
        log: log_args,
        api: api_args,
        network: network_args,
        blend: blend_args,
        cryptarchia: cryptarchia_args,
        sdp: sdp_args,
        deployment: deployment_args,
        state: state_args,
        ..
    } = args;
    refuse_removed_env_vars(|name| std::env::var_os(name).is_some())?;
    update_tracing(&mut user_config.tracing, log_args)?;
    update_network(&mut user_config.network, network_args)?;
    update_blend(&mut user_config.blend, blend_args);
    update_cryptarchia(&mut user_config.cryptarchia, cryptarchia_args);
    update_sdp(&mut user_config.sdp, sdp_args);
    update_api(&mut user_config.api, api_args);
    update_state(&mut user_config.state, state_args);
    apply_default_log_filter(&mut user_config.tracing);

    let deployment_settings = match deployment_args.custom_deployment_path {
        None => DeploymentSettings::default(),
        Some(path) => deserialize_value_at_path::<DeploymentSettings>(&path, OnUnknownKeys::Fail)?,
    };

    Ok(RunConfig {
        deployment: deployment_settings,
        user: user_config,
    })
}

/// Builds a [`RunConfig`] applying only environment-variable overrides (no CLI
/// arguments) on top of `user_config`.
///
/// This mirrors the binary's env-override behaviour for embedders such as the
/// c-bindings, which never go through `CliArgs::parse()`. Every override group
/// flattened into [`CliArgs`] carries `#[clap(env = "...")]` attributes, so
/// parsing an argv containing only the program name populates them purely from
/// their environment variables (leaving `command`/`config` unset). The
/// resulting overrides are then folded onto `user_config` the way
/// [`build_run_config`] does, guaranteeing the bindings stay in lockstep with
/// the binary's supported env vars. An embedder starting a node calls
/// [`check_leader_funding_key`] and [`check_pow_claim_targets`] on the result;
/// a query reading the deployment has no use for those keys.
///
/// `try_parse_from` (rather than `parse_from`) is used so an invalid env value
/// returns an error instead of terminating the host process — required in an
/// FFI context.
pub fn build_run_config_from_env(user_config: UserConfig) -> Result<RunConfig> {
    let cli_args = CliArgs::try_parse_from(["lb-node"])?;
    apply_cli_args(user_config, cli_args)
}
