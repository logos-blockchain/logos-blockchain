use std::sync::Arc;

use lb_chain_network_service::network::adapters::libp2p::{
    LibP2pAdapterEraSettings, LibP2pAdapterSettings,
};
use lb_core::{block::genesis::GenesisBlock, sdp::ServiceParameters};
use lb_cryptarchia_engine::{EpochConfig, EraSchedule};
use lb_kv_store::KvStoreSettings;
use lb_ledger::mantle::sdp::ServiceRewardsParameters;
use lb_libp2p::{PeerId, protocol_name::ProtocolScope};
use lb_services_utils::overwatch::RecoveryData;

use crate::config::{
    cryptarchia::serde::Config,
    deployment::{EraDefinition, era::ruleset::EraRuleset},
    state::Config as StateConfig,
};

/// The folder of the nullifier store, in the state folder of the node, next to
/// the storage service's database.
pub const NULLIFIER_STORE_FOLDER: &str = "nullifiers";

pub mod serde;

pub struct ServiceConfig {
    pub user: Config,
}

impl ServiceConfig {
    /// The settings of the chain network: the user's, and in each era of `eras`
    /// the era's block proposal topic, uncle maximum and active slot
    /// coefficient.
    #[must_use]
    pub fn into_chain_network_settings(
        &self,
        eras: &EraSchedule<EraDefinition>,
    ) -> lb_chain_network_service::ChainNetworkSettings<PeerId, LibP2pAdapterSettings> {
        let network = self.user.network.clone();
        lb_chain_network_service::ChainNetworkSettings {
            bootstrap: lb_chain_network_service::BootstrapConfig {
                ibd: lb_chain_network_service::IbdConfig {
                    peers: network.bootstrap.ibd.peers,
                    tips_fetch_max_attempts: network.bootstrap.ibd.tips_fetch_max_attempts,
                    tips_fetch_min_delay: network.bootstrap.ibd.tips_fetch_min_delay,
                    tips_fetch_max_delay: network.bootstrap.ibd.tips_fetch_max_delay,
                    round_delay: network.bootstrap.ibd.round_delay,
                    tip_download_max_attempts: network.bootstrap.ibd.tip_download_max_attempts,
                },
            },
            network: LibP2pAdapterSettings {
                max_connected_peers_to_try_download: network
                    .network
                    .max_connected_peers_to_try_download,
                max_discovered_peers_to_try_download: network
                    .network
                    .max_discovered_peers_to_try_download,
                era_schedule: eras.map(|era| {
                    let EraRuleset::V1(parameters) = &era.parameters.ruleset;
                    LibP2pAdapterEraSettings {
                        topic: ProtocolScope::Fork(era.parameters.fork_digest)
                            .to_string_with_name("cryptarchia"),
                        block_limits: parameters.cryptarchia.block_limits(),
                        max_op_data_size: parameters.cryptarchia.max_op_data_size(),
                    }
                }),
            },
            sync: lb_chain_network_service::SyncConfig {
                orphan: lb_chain_network_service::OrphanConfig {
                    max_orphan_cache_size: network.sync.orphan.max_orphan_cache_size,
                    max_rejected_cache_size: network.sync.orphan.max_rejected_cache_size,
                },
                tip_poll: lb_chain_network_service::TipPollConfig {
                    enabled: network.sync.tip_poll.enabled,
                    lag_threshold_blocks: network.sync.tip_poll.lag_threshold_blocks,
                    max_peers_to_sample: network.sync.tip_poll.max_peers_to_sample,
                },
            },
            seen_items_subscription_channel_size: network
                .seen_items_subscription_channel_size
                .try_into()
                .unwrap(),
            era_schedule: eras.map(|era| {
                let EraRuleset::V1(parameters) = &era.parameters.ruleset;
                lb_chain_network_service::ChainNetworkEraSettings {
                    slot_activation_coeff: parameters.cryptarchia.slot_activation_coeff.get(),
                    slot_duration: parameters.time.slot_duration(),
                    block_limits: parameters.cryptarchia.block_limits(),
                }
            }),
        }
    }

    /// The settings of the chain service and the leader: the user's, the
    /// ledger config of every era of `eras`, which both share, the state each
    /// kept before the node stopped, in `recovery_data`, and for the leader
    /// the fingerprint of the fork of each era of `eras`, from which it takes
    /// the node's schedule fingerprint in every epoch. The chain service keeps
    /// its nullifier store in the state folder of `state`.
    #[must_use]
    pub fn into_cryptarchia_services_settings(
        self,
        eras: &EraSchedule<EraDefinition>,
        genesis_block: &GenesisBlock,
        recovery_data: &RecoveryData,
        state: &StateConfig,
    ) -> (
        lb_chain_service::CryptarchiaSettings,
        lb_chain_leader_service::LeaderSettings,
    ) {
        let user = self.user;
        let era_schedule = Arc::new(eras.map(|era| ledger_config_for_era(era.parameters)));
        let chain_service_settings = lb_chain_service::CryptarchiaSettings {
            bootstrap: lb_chain_service::BootstrapConfig {
                force_bootstrap: user.service.bootstrap.force_bootstrap,
                prolonged_bootstrap_period: user.service.bootstrap.prolonged_bootstrap_period,
                offline_grace_period: lb_chain_service::OfflineGracePeriodConfig {
                    grace_period: user.service.bootstrap.offline_grace_period.grace_period,
                    state_recording_interval: user
                        .service
                        .bootstrap
                        .offline_grace_period
                        .state_recording_interval,
                },
            },
            era_schedule: Arc::new(eras.map(|era| {
                (
                    ledger_config_for_era(era.parameters),
                    era.parameters.fork_digest,
                )
            })),
            recovery_data: recovery_data.clone(),
            starting_state: genesis_block.clone().into(),
            sync: lb_chain_service::SyncConfig {
                block_provider: lb_chain_service::BlockProviderConfig {
                    batch_size: user.service.sync.block_provider.batch_size,
                },
            },
            nullifier_store: KvStoreSettings {
                path: state.base_folder.join(NULLIFIER_STORE_FOLDER),
                sync_writes: false,
            },
        };
        let chain_leader_settings = lb_chain_leader_service::LeaderSettings {
            era_schedule,
            message_traversal: message_traversal_per_era(eras),
            fork_fingerprints: eras.map(|era| era.parameters.fork_digest.fingerprint()),
            wallet_config: lb_chain_leader_service::LeaderWalletConfig {
                funding_pk: user.leader.wallet.funding_pk,
            },
            recovery_data: recovery_data.clone(),
        };
        (chain_service_settings, chain_leader_settings)
    }
}

/// `T_M` of each era of `eras`, in slots, from the era's Blend record. A Blend
/// round lasts a slot, so `T_M` in rounds is `T_M` in slots.
pub(crate) fn message_traversal_per_era(eras: &EraSchedule<EraDefinition>) -> EraSchedule<u64> {
    eras.map(|era| {
        let EraRuleset::V1(parameters) = &era.parameters.ruleset;
        parameters.blend.message_traversal_rounds()
    })
}

/// The ledger config of an era.
pub(crate) fn ledger_config_for_era(era: &EraDefinition) -> lb_ledger::Config {
    let EraRuleset::V1(parameters) = &era.ruleset;
    let deployment = &parameters.cryptarchia;
    let blend_rewards_params = parameters.blend_reward_params();
    lb_ledger::Config {
        consensus_config: deployment.consensus_config(),
        max_transactions: deployment.max_transactions.get(),
        max_transactions_size: deployment.max_transactions_size,
        max_op_data_size: deployment.max_op_data_size(),
        root_window: deployment.root_window,
        channel_withdraw_delay: deployment.channel_withdraw_delay.get().into(),
        epoch_config: EpochConfig {
            epoch_period_nonce_buffer: deployment.epoch_config.epoch_period_nonce_buffer,
            epoch_period_nonce_stabilization: deployment
                .epoch_config
                .epoch_period_nonce_stabilization,
            epoch_stake_distribution_stabilization: deployment
                .epoch_config
                .epoch_stake_distribution_stabilization,
        },
        sdp_config: lb_ledger::mantle::sdp::Config {
            min_stake: deployment.sdp_config.min_stake,
            service_params: Arc::new(
                deployment
                    .sdp_config
                    .service_params_by_type()
                    .map(|(service_type, service_params)| {
                        (
                            service_type,
                            ServiceParameters {
                                inactivity_period: service_params.inactivity_period,
                            },
                        )
                    })
                    .collect(),
            ),
            service_rewards_params: ServiceRewardsParameters {
                blend: blend_rewards_params,
            },
        },
        pow_config: lb_ledger::config::PoWConfig {
            blend: lb_ledger::config::BlendPoWConfig {
                base_difficulty: deployment.pow_config.blend.base_difficulty,
                damping_den_offset: deployment.pow_config.blend.damping_den_offset,
                damping_num: deployment.pow_config.blend.damping_num,
                max_step: deployment.pow_config.blend.max_step,
                target_transactions_per_block: deployment
                    .pow_config
                    .blend
                    .target_transactions_per_block,
            },
            // Reused verbatim: the deployment mirror already holds the
            // validated ledger type.
            reward: deployment.pow_config.reward.clone(),
        },
        accepted_fork_digests: era.accepted_fork_digests.clone(),
        execution_market: deployment.execution_market,
        storage_market: deployment.storage_market,
        block_rewards: era.block_rewards,
        gas_profile: deployment.gas_profile,
    }
}
