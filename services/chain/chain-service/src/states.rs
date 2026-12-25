use std::collections::{BTreeMap, HashSet};

use lb_binary_codec::bincode::DeserializeOp as _;
use lb_core::{era::ForkDigest, header::HeaderId};
use lb_cryptarchia_engine::{EraSchedule, Slot};
use lb_services_utils::overwatch::{RecoveryData, recovery::StorageRecoverySettings as _};
use lb_storage_service::recovery::recovery_key;
use overwatch::{DynError, services::state::ServiceState};
use serde::{Deserialize, Serialize};

use crate::{Cryptarchia, CryptarchiaSettings, Error, StartingState};

/// The slot of the chain's tip, and the fork digest its era has under the
/// schedule the tip was applied with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TipEra {
    pub slot: Slot,
    pub fork_digest: ForkDigest,
}

impl TipEra {
    fn at(slot: Slot, fork_digests: &EraSchedule<ForkDigest>) -> Self {
        Self {
            slot,
            fork_digest: *fork_digests.at_slot(slot).parameters,
        }
    }
}

/// The tip era of the state the chain service last saved, if it saved one,
/// read from `recovery_data` without taking the state, which the service loads
/// when it starts.
///
/// # Errors
///
/// If the saved state cannot be read or decoded.
pub fn saved_tip_era(recovery_data: &RecoveryData) -> Result<Option<TipEra>, DynError> {
    let Some(bytes) = recovery_data.get(&recovery_key(CryptarchiaSettings::RECOVERY_KEY_SUFFIX))?
    else {
        return Ok(None);
    };
    let state = CryptarchiaConsensusState::from_bytes(&bytes).map_err(|error| {
        format!(
            "The saved chain state cannot be read ({error}). Remove the node's state and sync \
             again."
        )
    })?;
    Ok(Some(state.tip_era))
}

/// The record the chain service saves to restart from: after it sets the fork
/// choice rule at a start, after each block, and after it switches to the
/// Online rule.
///
/// It holds no ledger state: a restart starts from the
/// [`lb_ledger::LibState`] saved in the nullifier DB each time the LIB moves,
/// with the state of the base of the DB. The LIB saved here may be older.
#[derive(Clone, Serialize, Deserialize)]
pub struct CryptarchiaConsensusState {
    pub(crate) tip: HeaderId,
    /// The tips of the block tree.
    pub(crate) tips: Vec<HeaderId>,
    /// The blocks of the tree for which `broadcast` holds.
    pub(crate) broadcast: Vec<HeaderId>,
    pub(crate) tip_era: TipEra,
    pub(crate) lib: HeaderId,
    pub(crate) lib_block_length: u64,
    pub(crate) lib_block_slot: Slot,
    /// The uncle entries of the LIB, saved so that the engine restores the
    /// LIB as it held it before shutdown.
    pub(crate) lib_block_uncles: Vec<lb_cryptarchia_engine::UncleEntry<HeaderId>>,
    pub(crate) genesis_id: HeaderId,
    /// Set of blocks that have been pruned from the engine but have not yet
    /// been deleted from the persistence layer because of some unexpected
    /// error.
    pub(crate) storage_blocks_to_remove: HashSet<HeaderId>,
    /// The immutable index entries of finalized blocks a write failed to store.
    /// The anchor of the nullifier store may already be above them, so a
    /// restart, which replays the chain above the anchor, doesn't index them
    /// again: they are retried instead.
    pub(crate) immutable_blocks_to_index: BTreeMap<Slot, HeaderId>,
    /// The fork choice rule, and the slot at which the node last switched to
    /// the Online rule. `None` only in the state built from the settings: a
    /// start without a stored record.
    pub(crate) last_engine_state: Option<LastEngineState>,
}

impl CryptarchiaConsensusState {
    #[must_use]
    pub const fn tip(&self) -> HeaderId {
        self.tip
    }

    /// Re-create the [`CryptarchiaConsensusState`]
    /// given the cryptarchia engine and ledger state.
    ///
    /// Furthermore, it allows to specify blocks deleted from the cryptarchia
    /// engine (hence not tracked anymore) but that should be deleted from the
    /// persistence layer, and the immutable index entries still to store.
    pub(crate) fn from_cryptarchia_and_unpruned_blocks(
        cryptarchia: &Cryptarchia,
        storage_blocks_to_remove: HashSet<HeaderId>,
        immutable_blocks_to_index: BTreeMap<Slot, HeaderId>,
        fork_digests: &EraSchedule<ForkDigest>,
    ) -> Result<Self, DynError> {
        let lib = cryptarchia.consensus.lib_branch();
        if cryptarchia.ledger.state(&lib.id()).is_none() {
            return Err(DynError::from(
                "Ledger state associated with LIB not found, something is corrupted",
            ));
        }
        let lib_block_length = lib.length();
        let lib_block_slot = lib.slot();
        let lib_block_uncles = lib.uncles().map(|(entry, _)| entry).collect();

        let tip = cryptarchia.consensus.tip_branch();
        Ok(Self {
            tip: tip.id(),
            tips: cryptarchia
                .consensus
                .branches()
                .branches()
                .map(lb_cryptarchia_engine::Branch::id)
                .collect(),
            broadcast: cryptarchia.consensus.broadcast_blocks().copied().collect(),
            tip_era: TipEra::at(tip.slot(), fork_digests),
            lib: lib.id(),
            genesis_id: cryptarchia.genesis_id,
            lib_block_length,
            lib_block_slot,
            lib_block_uncles,
            storage_blocks_to_remove,
            immutable_blocks_to_index,
            last_engine_state: Some(LastEngineState {
                state: *cryptarchia.consensus.state(),
                switched_to_online_at: cryptarchia.switched_to_online_at,
            }),
        })
    }
}

impl ServiceState for CryptarchiaConsensusState {
    type Settings = CryptarchiaSettings;
    type Error = Error;

    fn from_settings(
        settings: &<Self as ServiceState>::Settings,
    ) -> Result<Self, <Self as ServiceState>::Error> {
        let StartingState::Genesis { genesis_block } = &settings.starting_state;
        let genesis_id = genesis_block.header().id();
        let (_, genesis_fork_digest) = settings.era_schedule.genesis().parameters;

        Ok(Self {
            tip: genesis_id,
            tips: vec![genesis_id],
            broadcast: Vec::new(),
            tip_era: TipEra {
                slot: Slot::genesis(),
                fork_digest: *genesis_fork_digest,
            },
            lib: genesis_id,
            lib_block_length: 0,
            lib_block_slot: Slot::default(),
            lib_block_uncles: Vec::new(),
            genesis_id,
            storage_blocks_to_remove: HashSet::new(),
            immutable_blocks_to_index: BTreeMap::new(),
            last_engine_state: None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastEngineState {
    pub state: lb_cryptarchia_engine::State,
    /// The slot at which the node last switched to the Online rule.
    pub switched_to_online_at: Option<Slot>,
}

#[cfg(test)]
mod tests {
    use std::{
        num::{NonZero, NonZeroU32, NonZeroU64, NonZeroUsize},
        sync::Arc,
        time::Duration,
    };

    use lb_binary_codec::bincode::SerializeOp as _;
    use lb_blend_primitives::time::RoundCount;
    use lb_core::{
        era::AcceptedForkDigests,
        sdp::{MinStake, ServiceParameters, ServiceType},
    };
    use lb_cryptarchia_engine::{State::Bootstrapping, UncleEntry};
    use lb_ledger::{
        config::{
            BlendPoWConfig, EmaSmoothing, ModulusShift, PoWConfig, PowFeeShare, RewardPoWConfig,
        },
        mantle::sdp::{ServiceRewardsParameters, rewards},
    };
    use lb_utils::math::{NonNegativeU32Ratio, PositiveU32Ratio, ProperU32Fraction};

    use super::*;
    use crate::{
        BlockProviderConfig, BootstrapConfig, OfflineGracePeriodConfig, SyncConfig,
        tests::{GAS_PROFILE, genesis_block_with, ledger_config, note, single_era},
    };

    const FORK_DIGEST: [u8; 32] = [0x22; 32];

    /// The same fork digest for every era of `eras`.
    fn fork_digests<Parameters>(eras: &EraSchedule<Parameters>) -> EraSchedule<ForkDigest> {
        eras.map(|_| ForkDigest::from(FORK_DIGEST))
    }

    /// A reward config with claiming disabled, standing in for a real
    /// deployment config in tests.
    fn disabled_reward_config() -> RewardPoWConfig {
        RewardPoWConfig::new(
            ModulusShift::new::<26>(),
            EmaSmoothing::new(9, NonZeroU64::new(10).unwrap()).unwrap(),
            NonZeroU64::new(100).unwrap(),
            0,
            NonZeroU64::MIN,
            PowFeeShare::new(0, NonZeroU64::MIN).unwrap(),
            NonZeroU64::new(100).unwrap(),
        )
        .unwrap()
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "Test function")]
    fn save_prunable_forks() {
        let genesis_header_id: HeaderId = [0; 32].into();
        // We don't prune fork stemming from the block before the current tip.
        let security_param: NonZero<u32> = 2.try_into().unwrap();
        let cryptarchia_engine_config = lb_cryptarchia_engine::Config::new(
            security_param,
            lb_cryptarchia_engine::SlotActivationCoeff::new(1, 10.try_into().unwrap()).unwrap(),
            NonZero::<u64>::from(security_param),
            security_param.get().into(),
            PositiveU32Ratio::ONE,
            NonZero::new(12).unwrap(),
            4,
        )
        .unwrap();
        let epoch_config = lb_cryptarchia_engine::EpochConfig {
            epoch_stake_distribution_stabilization: 1.try_into().unwrap(),
            epoch_period_nonce_buffer: 1.try_into().unwrap(),
            epoch_period_nonce_stabilization: 1.try_into().unwrap(),
        };
        let epoch_length = epoch_config.epoch_length(
            cryptarchia_engine_config.security_param(),
            cryptarchia_engine_config.slot_activation_coeff(),
        );

        let ledger_config = lb_ledger::Config {
            epoch_config,
            consensus_config: cryptarchia_engine_config,
            sdp_config: lb_ledger::mantle::sdp::Config {
                service_params: Arc::new(
                    [(
                        ServiceType::BlendNetwork,
                        ServiceParameters {
                            inactivity_period: 20.try_into().unwrap(),
                        },
                    )]
                    .into(),
                ),
                service_rewards_params: ServiceRewardsParameters {
                    blend: rewards::blend::RewardsParameters {
                        rounds_per_epoch: RoundCount::new(epoch_length),
                        message_frequency_per_round: PositiveU32Ratio::new(1, NonZeroU32::MIN)
                            .unwrap(),
                        cover_replication_factor: 0,
                        num_blend_layers: NonZeroUsize::new(3).unwrap(),
                        minimum_network_size: NonZeroUsize::new(1).unwrap(),
                        data_message_quotas: lb_core::blend::DataMessageQuotas::new(
                            NonZeroUsize::new(3).unwrap(),
                            0,
                        )
                        .unwrap(),
                        activity_threshold_sensitivity: 1,
                    },
                },
                min_stake: MinStake { threshold: 1 },
            },
            max_transactions: 1024,
            max_transactions_size: 2 * 1024 * 1024,
            max_op_data_size: 2 * 1024 * 1024 * 7 / 8,
            root_window: 1024,
            channel_withdraw_delay: 86_400.into(),
            execution_market: lb_ledger::config::ExecutionMarketConfig {
                max_gas_per_block: lb_ledger::config::MaxGasPerBlock::new(3_137_798).unwrap(),
                fee_adjustment_rate: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperU32Fraction::new(9, 10.try_into().unwrap()).unwrap(),
            },
            storage_market: lb_ledger::config::StorageMarketConfig {
                max_adjustment_factor: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperU32Fraction::new(1, 2.try_into().unwrap()).unwrap(),
            },
            block_rewards: lb_ledger::config::BlockRewardsConfig::new(
                lb_ledger::config::BlockRewardsParameters {
                    max_emission_rate: ProperU32Fraction::new(1, 100.try_into().unwrap()).unwrap(),
                    min_emission_rate: NonNegativeU32Ratio::new(0, 1.try_into().unwrap()),
                    stake_target: ProperU32Fraction::new(3, 10.try_into().unwrap()).unwrap(),
                    pooled_fees_target: NonNegativeU32Ratio::new(1, 1.try_into().unwrap()),
                    stake_deviation_weight: NonNegativeU32Ratio::new(1, 4.try_into().unwrap()),
                    pooled_fees_weight: NonNegativeU32Ratio::new(1, 1.try_into().unwrap()),
                    pooled_fees_window: 120.try_into().unwrap(),
                    blend_share: ProperU32Fraction::new(6, 10.try_into().unwrap()).unwrap(),
                },
                10_000_000_000_000_000_000,
                1.try_into().unwrap(),
                ProperU32Fraction::new(1, 30.try_into().unwrap()).unwrap(),
            )
            .unwrap(),
            gas_profile: GAS_PROFILE,
            pow_config: PoWConfig {
                blend: BlendPoWConfig {
                    base_difficulty: ModulusShift::new::<19>(),
                    damping_den_offset: 0,
                    damping_num: 1.try_into().unwrap(),
                    max_step: 1.try_into().unwrap(),
                    target_transactions_per_block: 1.try_into().unwrap(),
                },
                reward: disabled_reward_config(),
            },
            accepted_fork_digests: AcceptedForkDigests::new(vec![ForkDigest::new([0x11; 32])]),
        };

        let (cryptarchia_engine, pruned_blocks) = {
            // Boostrapping mode since we are pursposefully adding old forks to
            // test the recovery mechanism.
            let mut cryptarchia = lb_cryptarchia_engine::Cryptarchia::<_>::from_genesis(
                genesis_header_id,
                Arc::new(
                    single_era(ledger_config.clone())
                        .map(|era| era.parameters.consensus_config.clone()),
                ),
                Bootstrapping,
            );

            //      b4 - b5
            //    /
            // b0 - b1 - b2 - b3 == local chain tip
            //    \    \    \
            //      b6   b7   b8
            //
            // Add 3 more blocks to canonical chain. `b0`, `b1`, `b2`, and `b3`
            // represent the canonical chain now.
            cryptarchia
                .receive_block([1; 32].into(), genesis_header_id, 1.into(), &[])
                .expect("Block 1 to be added successfully on top of block 0.");
            cryptarchia
                .receive_block([2; 32].into(), [1; 32].into(), 2.into(), &[])
                .expect("Block 2 to be added successfully on top of block 1.");
            cryptarchia
                .receive_block([3; 32].into(), [2; 32].into(), 3.into(), &[])
                .expect("Block 3 to be added successfully on top of block 2.");
            // Add a 2-block fork from genesis
            cryptarchia
                .receive_block([4; 32].into(), genesis_header_id, 1.into(), &[])
                .expect("Block 4 to be added successfully on top of block 0.");
            cryptarchia
                .receive_block([5; 32].into(), [4; 32].into(), 2.into(), &[])
                .expect("Block 5 to be added successfully on top of block 4.");
            // Add a second single-block fork from genesis
            cryptarchia
                .receive_block([6; 32].into(), genesis_header_id, 1.into(), &[])
                .expect("Block 6 to be added successfully on top of block 0.");
            // Add a single-block fork from the block after genesis (block `1`)
            cryptarchia
                .receive_block([7; 32].into(), [1; 32].into(), 2.into(), &[])
                .expect("Block 7 to be added successfully on top of block 1.");
            // Add a single-block fork from the second block after genesis
            // (block `2`)
            cryptarchia
                .receive_block([8; 32].into(), [2; 32].into(), 3.into(), &[])
                .expect("Block 8 to be added successfully on top of block 2.");

            cryptarchia.online()
        };

        // Empty ledger state.
        let ledger_state = lb_ledger::Ledger::new(
            cryptarchia_engine.lib(),
            lb_ledger::LedgerState::from_notes(
                [],
                &ledger_config,
                &crate::tests::genesis_parameters(),
            ),
            single_era(ledger_config),
        )
        .unwrap();

        // Build [`CryptarchiaConsensusState`] with the pruned blocks.
        let pruned_stale_blocks = pruned_blocks
            .stale_blocks()
            .copied()
            .collect::<HashSet<_>>();
        let fork_digests = fork_digests(ledger_state.era_schedule());
        let recovery_state = CryptarchiaConsensusState::from_cryptarchia_and_unpruned_blocks(
            &Cryptarchia {
                ledger: ledger_state,
                consensus: cryptarchia_engine.clone(),
                genesis_id: genesis_header_id,
                switched_to_online_at: None,
            },
            pruned_stale_blocks.clone(),
            BTreeMap::new(),
            &fork_digests,
        )
        .unwrap();

        assert_eq!(recovery_state.tip, cryptarchia_engine.tip());
        assert_eq!(
            recovery_state.tip_era,
            TipEra {
                slot: cryptarchia_engine.tip_branch().slot(),
                fork_digest: ForkDigest::from(FORK_DIGEST),
            }
        );
        assert_eq!(recovery_state.lib, cryptarchia_engine.lib());
        assert_eq!(
            &recovery_state.storage_blocks_to_remove,
            &pruned_stale_blocks
        );
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "Test function")]
    fn restore_preserves_info() {
        let genesis_header_id: HeaderId = [0; 32].into();

        let security_param: NonZero<u32> = 2.try_into().unwrap();
        let cryptarchia_engine_config = lb_cryptarchia_engine::Config::new(
            security_param,
            lb_cryptarchia_engine::SlotActivationCoeff::new(1, 10.try_into().unwrap()).unwrap(),
            NonZero::<u64>::from(security_param),
            security_param.get().into(),
            PositiveU32Ratio::ONE,
            NonZero::new(12).unwrap(),
            4,
        )
        .unwrap();
        let epoch_config = lb_cryptarchia_engine::EpochConfig {
            epoch_stake_distribution_stabilization: 1.try_into().unwrap(),
            epoch_period_nonce_buffer: 1.try_into().unwrap(),
            epoch_period_nonce_stabilization: 1.try_into().unwrap(),
        };
        let epoch_length = epoch_config.epoch_length(
            cryptarchia_engine_config.security_param(),
            cryptarchia_engine_config.slot_activation_coeff(),
        );

        let ledger_config = lb_ledger::Config {
            epoch_config,
            consensus_config: cryptarchia_engine_config,
            sdp_config: lb_ledger::mantle::sdp::Config {
                service_params: Arc::new(
                    [(
                        ServiceType::BlendNetwork,
                        ServiceParameters {
                            inactivity_period: 20.try_into().unwrap(),
                        },
                    )]
                    .into(),
                ),
                service_rewards_params: ServiceRewardsParameters {
                    blend: rewards::blend::RewardsParameters {
                        rounds_per_epoch: RoundCount::new(epoch_length),
                        message_frequency_per_round: PositiveU32Ratio::new(1, NonZeroU32::MIN)
                            .unwrap(),
                        cover_replication_factor: 0,
                        num_blend_layers: NonZeroUsize::new(3).unwrap(),
                        minimum_network_size: NonZeroUsize::new(1).unwrap(),
                        data_message_quotas: lb_core::blend::DataMessageQuotas::new(
                            NonZeroUsize::new(3).unwrap(),
                            0,
                        )
                        .unwrap(),
                        activity_threshold_sensitivity: 1,
                    },
                },
                min_stake: MinStake { threshold: 1 },
            },
            max_transactions: 1024,
            max_transactions_size: 2 * 1024 * 1024,
            max_op_data_size: 2 * 1024 * 1024 * 7 / 8,
            root_window: 1024,
            channel_withdraw_delay: 86_400.into(),
            execution_market: lb_ledger::config::ExecutionMarketConfig {
                max_gas_per_block: lb_ledger::config::MaxGasPerBlock::new(3_137_798).unwrap(),
                fee_adjustment_rate: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperU32Fraction::new(9, 10.try_into().unwrap()).unwrap(),
            },
            storage_market: lb_ledger::config::StorageMarketConfig {
                max_adjustment_factor: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperU32Fraction::new(1, 2.try_into().unwrap()).unwrap(),
            },
            block_rewards: lb_ledger::config::BlockRewardsConfig::new(
                lb_ledger::config::BlockRewardsParameters {
                    max_emission_rate: ProperU32Fraction::new(1, 100.try_into().unwrap()).unwrap(),
                    min_emission_rate: NonNegativeU32Ratio::new(0, 1.try_into().unwrap()),
                    stake_target: ProperU32Fraction::new(3, 10.try_into().unwrap()).unwrap(),
                    pooled_fees_target: NonNegativeU32Ratio::new(1, 1.try_into().unwrap()),
                    stake_deviation_weight: NonNegativeU32Ratio::new(1, 4.try_into().unwrap()),
                    pooled_fees_weight: NonNegativeU32Ratio::new(1, 1.try_into().unwrap()),
                    pooled_fees_window: 120.try_into().unwrap(),
                    blend_share: ProperU32Fraction::new(6, 10.try_into().unwrap()).unwrap(),
                },
                10_000_000_000_000_000_000,
                1.try_into().unwrap(),
                ProperU32Fraction::new(1, 30.try_into().unwrap()).unwrap(),
            )
            .unwrap(),
            gas_profile: GAS_PROFILE,
            pow_config: PoWConfig {
                blend: BlendPoWConfig {
                    base_difficulty: ModulusShift::new::<19>(),
                    damping_den_offset: 0,
                    damping_num: 1.try_into().unwrap(),
                    max_step: 1.try_into().unwrap(),
                    target_transactions_per_block: 1.try_into().unwrap(),
                },
                reward: disabled_reward_config(),
            },
            accepted_fork_digests: AcceptedForkDigests::new(vec![ForkDigest::new([0x11; 32])]),
        };

        // Build a chain: b0 (genesis) - b1 - b2 - b3 - b4 - b5
        // With security_param=2, going online will advance LIB.
        let mut engine = lb_cryptarchia_engine::Cryptarchia::<HeaderId>::from_genesis(
            genesis_header_id,
            Arc::new(
                single_era(ledger_config.clone())
                    .map(|era| era.parameters.consensus_config.clone()),
            ),
            Bootstrapping,
        );
        let block_ids: Vec<HeaderId> = (1..=5u8).map(|i| [i; 32].into()).collect();
        let mut parent = genesis_header_id;
        for (i, &block_id) in block_ids.iter().enumerate() {
            let slot = (i as u64 + 1).into();
            // Entries the node cannot settle, on blocks that become immutable.
            let uncles = if i < 3 {
                vec![UncleEntry {
                    id: [0xee; 32].into(),
                    slot: Slot::from(i as u64),
                }]
            } else {
                Vec::new()
            };
            engine
                .receive_block(block_id, parent, slot, &uncles)
                .unwrap_or_else(|_| panic!("Block {block_id} should be added successfully"));
            parent = block_id;
        }

        // Go online to advance LIB past genesis.
        let (engine, _pruned) = engine.online();
        let lib_id = engine.lib();
        assert_ne!(
            lib_id, genesis_header_id,
            "LIB should have advanced past genesis"
        );

        // Build the full Cryptarchia (with ledger) to get info() before save,
        // its DB finalized at the LIB with the LIB state of the LIB.
        let original = Cryptarchia {
            consensus: engine.clone(),
            ledger: lb_ledger::Ledger::new_with_lib_state(
                lib_id,
                lb_ledger::LedgerState::from_notes(
                    [],
                    &ledger_config,
                    &crate::tests::genesis_parameters(),
                ),
                single_era(ledger_config.clone()),
                &crate::LibInfo::of(engine.lib_branch()),
            )
            .unwrap(),
            genesis_id: genesis_header_id,
            switched_to_online_at: Some(Slot::new(7)),
        };
        let info_before = original.info();

        // Save state (simulates what happens before shutdown).
        let saved_state = CryptarchiaConsensusState::from_cryptarchia_and_unpruned_blocks(
            &original,
            HashSet::new(),
            BTreeMap::new(),
            &fork_digests(original.ledger.era_schedule()),
        )
        .unwrap();
        let encoded_state = saved_state.to_bytes().unwrap();
        let saved_state = CryptarchiaConsensusState::from_bytes(&encoded_state).unwrap();
        assert_eq!(
            saved_state.last_engine_state,
            Some(LastEngineState {
                state: *engine.state(),
                switched_to_online_at: Some(Slot::new(7)),
            }),
            "the record keeps the rule and the slot of the switch to the Online rule"
        );

        // Restore (simulates initialize_cryptarchia on restart): a new
        // Cryptarchia from the LIB recorded in the LIB state of the DB.
        let eras = single_era(ledger_config);
        let mut restored = Cryptarchia::from_restored(
            lb_ledger::Ledger::restore(original.ledger.store(), Arc::clone(&eras))
                .unwrap()
                .expect("the store has a LIB state"),
            saved_state.genesis_id,
            *engine.state(),
        );
        assert_eq!(restored.lib(), saved_state.lib);

        // Check the restore LIB is the same as before.
        let restored_lib = restored.consensus.lib_branch();
        let original_lib = engine.lib_branch();
        assert_eq!(restored_lib.id(), original_lib.id());
        assert_eq!(restored_lib.parent(), original_lib.parent());
        assert_eq!(restored_lib.slot(), original_lib.slot());
        assert_eq!(restored_lib.length(), original_lib.length());
        assert_eq!(
            restored_lib.uncles().collect::<Vec<_>>(),
            original_lib.uncles().collect::<Vec<_>>()
        );

        // Replay blocks between LIB and tip (as initialize_cryptarchia does).
        // Walk from tip back to LIB to find the blocks to replay.
        let mut blocks_to_replay = Vec::new();
        let mut current = saved_state.tip;
        while current != saved_state.lib {
            let branch = engine.branches().get(&current).unwrap();
            blocks_to_replay.push((current, branch.slot()));
            current = branch.parent();
        }
        blocks_to_replay.reverse();
        for (block_id, slot) in blocks_to_replay {
            let branch = engine.branches().get(&block_id).unwrap();
            let parent_id = branch.parent();
            let uncles = branch.uncles().map(|(entry, _)| entry).collect::<Vec<_>>();
            restored
                .consensus
                .receive_block(block_id, parent_id, slot, &uncles)
                .unwrap_or_else(|_| panic!("Replay of {block_id} should succeed"));
            assert_eq!(
                restored.consensus.branches().get(&block_id).unwrap(),
                engine.branches().get(&block_id).unwrap()
            );
        }

        let info_after = restored.info();

        assert_eq!(info_before.tip, info_after.tip);
        assert_eq!(info_before.lib, info_after.lib);
        assert_eq!(info_before.slot, info_after.slot);
        assert_eq!(
            info_before.height, info_after.height,
            "Height must be preserved across restart: before={}, after={}",
            info_before.height, info_after.height
        );
    }

    #[test]
    fn genesis_block_query_returns_the_starting_block() {
        let (_, note) = note();
        let genesis = genesis_block_with(&[note]);
        let settings = CryptarchiaSettings {
            era_schedule: Arc::new(
                single_era(ledger_config(NonZero::new(1).unwrap()))
                    .map(|era| (era.parameters.clone(), ForkDigest::from(FORK_DIGEST))),
            ),
            starting_state: genesis.clone().into(),
            bootstrap: BootstrapConfig {
                prolonged_bootstrap_period: Duration::ZERO,
                force_bootstrap: false,
                offline_grace_period: OfflineGracePeriodConfig::default(),
            },
            sync: SyncConfig {
                block_provider: BlockProviderConfig {
                    batch_size: NonZeroUsize::MIN,
                },
            },
            recovery_data: RecoveryData::default(),
            nullifier_store: lb_kv_store::KvStoreSettings {
                path: std::path::PathBuf::from("unused"),
                sync_writes: false,
            },
        };
        let state = CryptarchiaConsensusState::from_settings(&settings).unwrap();
        assert_eq!(state.genesis_id, genesis.header().id());
        assert_eq!(state.tip(), genesis.header().id());
    }
}
