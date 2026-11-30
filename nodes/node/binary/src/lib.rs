pub mod api;
pub mod cli;
pub mod config;
pub mod generic_services;
pub mod global_allocators;
pub mod panic;

use color_eyre::eyre::{Result, eyre};
use lb_core::mantle::{
    ledger::verification_mode::StandardMode,
    transactions::{
        TxEra,
        states::{Preverified, Unverified},
    },
};
pub use lb_core::{
    header::HeaderId,
    mantle::{SignedOps, traits::Hashable, transactions::hash::TxHash},
};
pub use lb_network_service::backends::libp2p::Libp2p as NetworkBackend;
use lb_storage_service::recovery::load_recovery_data;
pub use lb_storage_service::{
    backend::{SerdeOp, StorageBackend},
    rocksdb::{RocksBackend, RocksBackendSettings},
};
pub use lb_system_sig_service::SystemSig;
use lb_time_service::backends::NtpTimeBackend;
pub use lb_tracing_service::Tracing;
use lb_tx_service::storage::adapters::RocksStorageAdapter;
pub use lb_tx_service::{
    network::adapters::libp2p::{
        Libp2pAdapter as MempoolNetworkAdapter, Settings as MempoolAdapterSettings,
        Settings as AdapterSettings,
    },
    tx::settings::TxMempoolSettings,
};
use overwatch::{
    DynError, derive_services,
    overwatch::{Error as OverwatchError, Overwatch, OverwatchRunner, Shutdown},
};
use tokio::runtime;

use crate::{
    api::backend::AxumBackend,
    config::{
        RunConfig, api::ServiceConfig as ApiConfig, blend::ServiceConfig as BlendConfig,
        cryptarchia::ServiceConfig as CryptarchiaConfig, kms::ServiceConfig as KmsConfig,
        mempool::ServiceConfig as MempoolConfig, network::ServiceConfig as NetworkConfig,
        pow::ServiceConfig as PoWConfig, sdp::ServiceConfig as SdpConfig,
        storage::ServiceConfig as StorageConfig, time::ServiceConfig as TimeConfig,
        wallet::ServiceConfig as WalletConfig,
    },
    generic_services::{SdpMempoolAdapter, SdpRecoveryBackend, SdpService, SdpWalletAdapter},
};
pub use crate::{
    cli::Command,
    config::{ApiArgs, LogArgs, NetworkArgs, UserConfig},
};

pub type Tx<State> = SignedOps<State, StandardMode>;
pub type ValidatedTx = Tx<Preverified>;
pub type UnvalidatedTx = Tx<Unverified>;

pub type TracingService = Tracing<RuntimeServiceId>;

pub(crate) type NetworkService =
    lb_network_service::NetworkService<NetworkBackend, NtpTimeBackend, RuntimeServiceId>;

pub(crate) type BlendCoreService = generic_services::blend::BlendCoreService<RuntimeServiceId>;
pub(crate) type BlendEdgeService = generic_services::blend::BlendEdgeService<RuntimeServiceId>;
pub(crate) type BlendBroadcastService =
    generic_services::blend::BlendBroadcastService<RuntimeServiceId>;
pub(crate) type BlendService = generic_services::blend::BlendService<RuntimeServiceId>;

pub(crate) type BlockBroadcastService =
    lb_chain_broadcast_service::BlockBroadcastService<RuntimeServiceId>;

pub(crate) type MempoolService = generic_services::TxMempoolService<RuntimeServiceId>;

pub(crate) type KeyManagementService = generic_services::KeyManagementService<RuntimeServiceId>;

pub(crate) type WalletService =
    generic_services::WalletService<CryptarchiaService, RuntimeServiceId>;

pub(crate) type CryptarchiaService = generic_services::CryptarchiaService<RuntimeServiceId>;

pub(crate) type ChainNetworkService = generic_services::ChainNetworkService<RuntimeServiceId>;

pub(crate) type CryptarchiaLeaderService = generic_services::CryptarchiaLeaderService<
    CryptarchiaService,
    ChainNetworkService,
    WalletService,
    RuntimeServiceId,
>;

pub type TimeService = generic_services::TimeService<RuntimeServiceId>;

pub type PoWService = generic_services::PoWService<RuntimeServiceId>;

pub type ApiService = lb_api_service::ApiService<
    AxumBackend<
        NtpTimeBackend,
        RocksStorageAdapter<ValidatedTx, TxHash>,
        SdpMempoolAdapter<RuntimeServiceId>,
        SdpWalletAdapter<RuntimeServiceId>,
        SdpRecoveryBackend<RuntimeServiceId>,
        CryptarchiaLeaderService,
    >,
    RuntimeServiceId,
>;

pub type StorageService = lb_storage_service::StorageService<RuntimeServiceId>;

pub type SystemSigService = SystemSig<RuntimeServiceId>;

#[derive_services(panic_policy = Shutdown)]
pub struct LogosBlockchain {
    network: NetworkService,
    blend: BlendService,
    blend_core: BlendCoreService,
    blend_edge: BlendEdgeService,
    blend_broadcast: BlendBroadcastService,
    mempool: MempoolService,
    cryptarchia: CryptarchiaService,
    chain_network: ChainNetworkService,
    cryptarchia_leader: CryptarchiaLeaderService,
    block_broadcast: BlockBroadcastService,
    sdp: SdpService<RuntimeServiceId>,
    pow: PoWService,
    time: TimeService,
    http: ApiService,
    storage: StorageService,
    system_sig: SystemSigService,
    key_management: KeyManagementService,
    wallet: WalletService,

    tracing: TracingService,
}

pub fn run_node_from_config(
    config: RunConfig,
    handle: Option<runtime::Handle>,
) -> Result<Overwatch<RuntimeServiceId>, DynError> {
    // Read before the deployment settings are consumed piecewise below. The
    // chain ID is fixed by the deployment, so the API backend is handed it up
    // front rather than querying a service for a value that cannot change.
    let chain_id = config.deployment.chain_id();

    let eras = config.deployment.era_schedule();

    report_unused_state(&config.user);
    // Read before the user settings are consumed piecewise below.
    let own_blend_provider = config
        .user
        .blend_provider_id()
        .ok()
        .zip(config.user.blend_zk_key().ok().map(|(_, zk_id)| zk_id));
    let storage_config = StorageConfig {
        user: config.user.storage,
    }
    .into_rocks_backend_settings(&config.user.state);

    let recovery_data = load_recovery_data(storage_config.clone())?;

    // Before any block is decoded: the slots of the legacy era, whose
    // transactions are in the legacy layout.
    TxEra::set_first_master_slot(config.deployment.first_master_slot());

    // Before any service starts: a deployment that changed an era the node has
    // already executed must not run on the state the node left.
    if let Some(tip_era) = lb_chain_service::saved_tip_era(&recovery_data)? {
        config.deployment.check_keeps_tip_era(tip_era)?;
    }

    let (blend_config, blend_core_config, blend_edge_config, blend_broadcast_config) =
        BlendConfig {
            user: config.user.blend,
        }
        .into_blend_services_settings(recovery_data.clone(), eras);

    let time_service_config = TimeConfig {
        user: config.user.time,
    }
    .into_time_service_settings(eras);

    let cryptarchia_config = CryptarchiaConfig {
        user: config.user.cryptarchia,
    };
    let chain_network_config = cryptarchia_config.into_chain_network_settings(eras);
    let (chain_service_config, chain_leader_config) = cryptarchia_config
        .into_cryptarchia_services_settings(
            eras,
            config.deployment.genesis_block(),
            &recovery_data,
        );

    let mempool_service_config = MempoolConfig {
        user: config.user.mempool,
    }
    .into_mempool_service_settings(eras, &recovery_data);

    let network_service_config = NetworkConfig {
        user: config.user.network,
    }
    .into_network_service_settings(&config.deployment.chain_scope(), eras);

    let wallet_config = WalletConfig {
        user: config.user.wallet,
    }
    .into_wallet_service_settings(recovery_data.clone(), eras);

    let kms_config = KmsConfig {
        user: config.user.kms,
    }
    .into();

    let sdp_config = SdpConfig {
        user: config.user.sdp,
    }
    .into_sdp_service_settings(own_blend_provider, recovery_data.clone());

    let pow_config = PoWConfig {
        user: config.user.pow,
    }
    .into_pow_service_settings(recovery_data, eras);

    let tracing_config = config::tracing::ServiceConfig {
        user: config.user.tracing,
    }
    .into();

    let api_config = ApiConfig {
        user: config.user.api,
        chain_id,
        fork_digests: eras
            .iter()
            .map(|era| era.parameters.tx_fork_digest())
            .collect(),
    };

    let http_config = api_config.backend_settings();

    let app = OverwatchRunner::<LogosBlockchain>::run(
        LogosBlockchainServiceSettings {
            network: network_service_config,
            blend: blend_config,
            blend_core: blend_core_config,
            blend_edge: blend_edge_config,
            blend_broadcast: blend_broadcast_config,
            block_broadcast: (),
            mempool: mempool_service_config,
            cryptarchia: chain_service_config,
            chain_network: chain_network_config,
            cryptarchia_leader: chain_leader_config,
            time: time_service_config,
            http: http_config,
            storage: storage_config,
            system_sig: (),
            key_management: kms_config,
            sdp: sdp_config,
            pow: pow_config,
            wallet: wallet_config,

            tracing: tracing_config,
        },
        handle,
    )
    .map_err(|e| eyre!("Error encountered: {}", e))?;
    Ok(app)
}

/// Tells of the DBs earlier releases left under the state folder. This build
/// does not read them: it syncs again into the DB of its own state version.
/// They are left in place, for a node going back to the release it was on.
fn report_unused_state(config: &UserConfig) {
    for earlier_db in config
        .storage
        .backend
        .earlier_db_paths(&config.state.base_folder)
    {
        if earlier_db.exists() {
            eprintln!(
                "The state at {} was written by an earlier release and is not used; it can be \
                 removed.",
                earlier_db.display()
            );
        }
    }
}

pub async fn get_services_to_start(
    app: &Overwatch<RuntimeServiceId>,
) -> Result<Vec<RuntimeServiceId>, OverwatchError> {
    let mut service_ids = app.handle().retrieve_service_ids().await?;

    // Exclude core, edge and broadcast blend services, which will be started
    // on demand by the blend orchestrator service.
    let blend_inner_service_ids = [
        RuntimeServiceId::BlendCore,
        RuntimeServiceId::BlendEdge,
        RuntimeServiceId::BlendBroadcast,
    ];
    service_ids.retain(|value| !blend_inner_service_ids.contains(value));

    // Start tracing first so the global subscriber is installed before the
    // rest of the node services spawn their long-running tasks.
    if let Some(index) = service_ids
        .iter()
        .position(|value| *value == RuntimeServiceId::Tracing)
    {
        let tracing = service_ids.remove(index);
        service_ids.insert(0, tracing);
    }

    Ok(service_ids)
}
