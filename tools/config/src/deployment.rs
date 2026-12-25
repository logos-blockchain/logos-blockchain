use core::num::{NonZero, NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize};

use lb_blend_primitives::time::RoundCount;
use lb_core::{
    block::genesis::GenesisBlock,
    mantle::gas::{Gas, GasProfile},
    sdp::NumberOfEpochs,
};
use lb_cryptarchia_engine::SlotActivationCoeff;
use lb_groth16::ModulusShift;
use lb_node::config::deployment::{
    DeploymentSettings, EraDeclarations,
    era::ruleset::{
        EraRuleset, v1,
        v1::{
            blend::{
                CommonSettings as BlendCommonSettings, CoreSettings as BlendCoreSettings,
                CoverReplicationFactor, CoverTrafficSettings, MessageDelayerSettings,
                MinimumNetworkSize, SchedulerSettings, Settings as BlendDeploymentSettings,
                TargetPeeringDegree,
            },
            cryptarchia::{
                BlockRewardsParameters, EmaSmoothing, EpochConfig, LearningRate, MaxGasPerBlock,
                PowFeeShare, ServiceParameters, Settings as CryptarchiaDeploymentSettings,
            },
            mempool::Settings as MempoolDeploymentSettings,
            time::Settings as TimeDeploymentSettings,
        },
    },
};
use lb_utils::math::{NonNegativeU32Ratio, PositiveU32Ratio, ProperU32Fraction};

use crate::time::{CONSENSUS_SLOT_TIME_VAR, DEFAULT_SLOT_TIME_IN_SECS};

/// `T_E`: the rounds an edge node is given to send its message.
const BLEND_EDGE_NODE_SEND_DEADLINE_IN_ROUNDS: RoundCount =
    RoundCount::new(NonZeroU64::new(1).unwrap());
/// `T_H`: the rounds a core handshake is given to complete.
const BLEND_CORE_HANDSHAKE_DEADLINE_IN_ROUNDS: RoundCount =
    RoundCount::new(NonZeroU64::new(2).unwrap());
/// `λ`: the messages a neighbour is expected to deliver to a node in one
/// observation window, which sizes the window with the peering degree.
const BLEND_EXPECTED_DELIVERIES_PER_OBSERVATION_WINDOW: NonZeroUsize =
    NonZeroUsize::new(60).unwrap();
/// `V`: the messages per second the slowest targeted node can verify.
const BLEND_VERIFICATION_RATE_PER_SECOND: NonZeroUsize = NonZeroUsize::new(156).unwrap();
/// `η`: the rounds a message spends crossing the network at one hop.
const BLEND_NETWORK_ABSORPTION_IN_ROUNDS: RoundCount = RoundCount::new(NonZeroU64::new(2).unwrap());
const BLEND_PEERING_DEGREE: TargetPeeringDegree = TargetPeeringDegree::new(4).unwrap();
const MINIMUM_BLEND_NETWORK_SIZE: MinimumNetworkSize = MinimumNetworkSize::new(2).unwrap();
const NUM_BLEND_LAYERS: NonZeroUsize = NonZeroUsize::new(3).unwrap();
const DATA_REPLICATION_FACTOR: usize = 0;

const COVER_MESSAGE_FREQUENCY_PER_ROUND: PositiveU32Ratio =
    PositiveU32Ratio::new(1, NonZeroU32::MIN).unwrap();
const COVER_REPLICATION_FACTOR: CoverReplicationFactor = CoverReplicationFactor::new(0).unwrap();
const MAXIMUM_RELEASE_DELAY_IN_ROUNDS: RoundCount = RoundCount::new(NonZeroU64::new(3).unwrap());
const ACTIVITY_THRESHOLD_SENSITIVITY: usize = 1;

const SECURITY_PARAM: u32 = 20;
const UNCLE_REFERENCE_WINDOW_IN_BLOCK: NonZeroU32 = NonZeroU32::new(12).unwrap();
const MAX_UNCLES: u8 = 4;
const MAX_TRANSACTIONS: NonZeroU16 = NonZeroU16::new(1024).unwrap();
const MAX_TRANSACTIONS_SIZE: u32 = 2 * 1024 * 1024;
const ROOT_WINDOW: u64 = 1024;
const CHANNEL_WITHDRAW_DELAY: NonZeroU64 = NonZeroU64::new(86_400).unwrap();
const SLOT_ACTIVATION_COEFF: SlotActivationCoeff =
    SlotActivationCoeff::new(1, NonZeroU32::new(10).unwrap()).unwrap();
const EPOCH_STAKE_DISTRIBUTION_STABILIZATION: u8 = 3;
const EPOCH_PERIOD_NONCE_BUFFER: u8 = 3;
const EPOCH_PERIOD_NONCE_STABILIZATION: u8 = 4;
// `K`: one slot shorter than the Stake Distribution Snapshot phase, 3·⌊k/f⌋ =
// 600 slots, the widest the waiting phases allow.
const FINALITY_WINDOW_IN_SLOTS: NonZeroU64 = NonZeroU64::new(599).unwrap();
// `φ`: the value Finality Floor derives from `K`, `f` and `T_M = 3·(3 + 2) + 2
// = 17` slots. The deployment's validation refuses any other value.
const FINALITY_FLOOR_IN_SLOTS: u64 = 20;

const SDP_INACTIVITY_PERIOD: NumberOfEpochs = NumberOfEpochs::new(2);
const MIN_STAKE_THRESHOLD: u64 = 1;
const LEARNING_RATE: LearningRate = LearningRate::new(1, NonZeroU32::new(10).unwrap()).unwrap();
const BLEND_POW_BASE_DIFFICULTY_EXPONENT: u32 = 19;
const BLEND_POW_TARGET_TXS_PER_BLOCK: u64 = 512;
const BLEND_POW_MAX_STEP: u64 = 2;
const BLEND_POW_DAMPING_NUM: u32 = 1;
const BLEND_POW_DAMPING_DEN_OFFSET: u32 = 1;

// Token-reward PoW parameters. Payout is disabled (`rate_num = 0`).
const REWARD_POW_MINIMUM_DIFFICULTY_EXPONENT: u32 = 19;
const REWARD_POW_EMA_SMOOTHING: EmaSmoothing =
    EmaSmoothing::new(9, NonZeroU64::new(10).unwrap()).unwrap();
const REWARD_POW_TARGET_CLAIMS_PER_BLOCK: NonZeroU64 = NonZeroU64::new(100).unwrap();
const REWARD_POW_RATE_NUM: u64 = 0;
const REWARD_POW_RATE_DEN: NonZeroU64 = NonZeroU64::MIN;
const REWARD_POW_FEE_SHARE: PowFeeShare =
    PowFeeShare::new(10, NonZeroU64::new(100).unwrap()).unwrap();
const REWARD_POW_SLOT_WINDOW: NonZeroU64 = NonZeroU64::new(100).unwrap();

/// `G_max`: the most execution gas a block may consume, whose half is the
/// target the execution base fee steers blocks towards.
const EXECUTION_MARKET_MAX_GAS_PER_BLOCK: MaxGasPerBlock = MaxGasPerBlock::new(3_137_798).unwrap();
/// `φ`: how fast the execution base fee follows demand.
const EXECUTION_MARKET_FEE_ADJUSTMENT_RATE: ProperU32Fraction =
    ProperU32Fraction::new(1, NonZeroU32::new(8).unwrap()).unwrap();
/// `q`: the weight of the previous average in the moving average of block
/// usage.
const EXECUTION_MARKET_EMA_SMOOTHING_FACTOR: ProperU32Fraction =
    ProperU32Fraction::new(9, NonZeroU32::new(10).unwrap()).unwrap();
/// `α`: the largest fraction by which the storage price moves in an epoch.
const STORAGE_MARKET_MAX_ADJUSTMENT_FACTOR: ProperU32Fraction =
    ProperU32Fraction::new(1, NonZeroU32::new(8).unwrap()).unwrap();
/// `β`: the weight of the latest epoch in the moving average of storage usage.
const STORAGE_MARKET_EMA_SMOOTHING_FACTOR: ProperU32Fraction =
    ProperU32Fraction::new(1, NonZeroU32::new(2).unwrap()).unwrap();
/// What each Operation costs, and the components of RFC-506 an Operation and a
/// transaction add for what they carry, as measured on a Raspberry Pi 5.
///
/// The schedule of the e2e deployment, which its clients price transactions
/// under.
pub const GAS_PROFILE: GasProfile = GasProfile {
    transfer: Gas::new(10),
    channel_config: Gas::new(24),
    channel_inscribe: Gas::new(26),
    channel_deposit: Gas::new(26),
    channel_withdraw: Gas::new(33),
    sdp_declare: Gas::new(1693),
    sdp_withdraw: Gas::new(0),
    sdp_active: Gas::new(15117),
    claim_pow_reward: Gas::new(1506),
    kilobyte: Gas::new(30),
    note_set: Gas::new(8961),
    proof: Gas::new(4177),
    root: Gas::new(2332),
    buffered: Gas::new(60),
    nullifier: Gas::new(1758),
    commitment: Gas::new(58),
    signature: Gas::new(557),
    user_step: Gas::new(28),
};
/// The block rewards of the specification: `I_max`, `I_min`, the stake target
/// and the target of the pooled fees as shares of the supply cap, `α_d`, `α_a`,
/// the window of the pooled fees, and the Blend nodes' share.
const BLOCK_REWARDS: BlockRewardsParameters = BlockRewardsParameters {
    max_emission_rate: ProperU32Fraction::new(1, NonZeroU32::new(100).unwrap()).unwrap(),
    min_emission_rate: NonNegativeU32Ratio::new(0, NonZeroU32::new(1).unwrap()),
    stake_target: ProperU32Fraction::new(3, NonZeroU32::new(10).unwrap()).unwrap(),
    pooled_fees_target: NonNegativeU32Ratio::new(1, NonZeroU32::new(1).unwrap()),
    stake_deviation_weight: NonNegativeU32Ratio::new(1, NonZeroU32::new(4).unwrap()),
    pooled_fees_weight: NonNegativeU32Ratio::new(1, NonZeroU32::new(1).unwrap()),
    pooled_fees_window: NonZeroU16::new(120).unwrap(),
    blend_share: ProperU32Fraction::new(6, NonZeroU32::new(10).unwrap()).unwrap(),
};
const TRANSACTION_TTL_IN_SECONDS: u64 = 60 * 60;
const RETIREMENT_GRACE_IN_SECONDS: u64 = 10 * 60;

#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "Deployment settings assembled in a single place for clarity."
)]
pub fn e2e_deployment_settings_with_genesis_block(
    genesis_block: &GenesisBlock,
) -> DeploymentSettings {
    let genesis_tx = genesis_block.genesis_tx();
    let slot_duration_in_secs = std::env::var(CONSENSUS_SLOT_TIME_VAR)
        .map_or(DEFAULT_SLOT_TIME_IN_SECS, |s| s.parse::<u64>().unwrap());

    DeploymentSettings::new(
        &EraDeclarations::new_genesis(EraRuleset::V1(v1::Parameters {
            blend: BlendDeploymentSettings {
                common: BlendCommonSettings {
                    minimum_network_size: MINIMUM_BLEND_NETWORK_SIZE,
                    num_blend_layers: NUM_BLEND_LAYERS,
                    network_absorption_in_rounds: BLEND_NETWORK_ABSORPTION_IN_ROUNDS,
                    data_replication_factor: DATA_REPLICATION_FACTOR,
                },
                core: BlendCoreSettings {
                    target_peering_degree: BLEND_PEERING_DEGREE,
                    verification_rate_per_second: BLEND_VERIFICATION_RATE_PER_SECOND,
                    edge_node_send_deadline_in_rounds: BLEND_EDGE_NODE_SEND_DEADLINE_IN_ROUNDS,
                    core_handshake_deadline_in_rounds: BLEND_CORE_HANDSHAKE_DEADLINE_IN_ROUNDS,
                    expected_deliveries_per_observation_window:
                        BLEND_EXPECTED_DELIVERIES_PER_OBSERVATION_WINDOW,
                    scheduler: SchedulerSettings {
                        cover: CoverTrafficSettings {
                            message_frequency_per_round: COVER_MESSAGE_FREQUENCY_PER_ROUND,
                            replication_factor: COVER_REPLICATION_FACTOR,
                        },
                        delayer: MessageDelayerSettings {
                            maximum_release_delay_in_rounds: MAXIMUM_RELEASE_DELAY_IN_ROUNDS,
                        },
                    },
                    activity_threshold_sensitivity: ACTIVITY_THRESHOLD_SENSITIVITY,
                },
            },
            cryptarchia: CryptarchiaDeploymentSettings {
                security_param: NonZero::new(SECURITY_PARAM).unwrap(),
                finality_window_in_slots: FINALITY_WINDOW_IN_SLOTS,
                finality_floor_in_slots: FINALITY_FLOOR_IN_SLOTS,
                uncle_reference_window_in_block: UNCLE_REFERENCE_WINDOW_IN_BLOCK,
                max_uncles: MAX_UNCLES,
                max_transactions: MAX_TRANSACTIONS,
                max_transactions_size: MAX_TRANSACTIONS_SIZE,
                root_window: ROOT_WINDOW,
                channel_withdraw_delay: CHANNEL_WITHDRAW_DELAY,
                slot_activation_coeff: SLOT_ACTIVATION_COEFF,
                epoch_config: EpochConfig {
                    epoch_stake_distribution_stabilization: NonZero::new(
                        EPOCH_STAKE_DISTRIBUTION_STABILIZATION,
                    )
                    .unwrap(),
                    epoch_period_nonce_buffer: NonZero::new(EPOCH_PERIOD_NONCE_BUFFER).unwrap(),
                    epoch_period_nonce_stabilization: NonZero::new(
                        EPOCH_PERIOD_NONCE_STABILIZATION,
                    )
                    .unwrap(),
                },
                sdp_config: v1::cryptarchia::SdpConfig {
                    service_params: [ServiceParameters {
                        inactivity_period: SDP_INACTIVITY_PERIOD.try_into().unwrap(),
                    }],
                    min_stake: lb_core::sdp::MinStake {
                        threshold: MIN_STAKE_THRESHOLD,
                    },
                },
                learning_rate: LEARNING_RATE,
                pow_config: v1::cryptarchia::PoWConfig {
                    blend: v1::cryptarchia::BlendPoWConfig {
                        base_difficulty: ModulusShift::new::<BLEND_POW_BASE_DIFFICULTY_EXPONENT>(),
                        target_transactions_per_block: NonZero::new(BLEND_POW_TARGET_TXS_PER_BLOCK)
                            .unwrap(),
                        max_step: NonZero::new(BLEND_POW_MAX_STEP).unwrap(),
                        damping_num: NonZero::new(BLEND_POW_DAMPING_NUM).unwrap(),
                        damping_den_offset: BLEND_POW_DAMPING_DEN_OFFSET,
                    },
                    reward: v1::cryptarchia::RewardPoWConfig::new(
                        ModulusShift::new::<REWARD_POW_MINIMUM_DIFFICULTY_EXPONENT>(),
                        REWARD_POW_EMA_SMOOTHING,
                        REWARD_POW_TARGET_CLAIMS_PER_BLOCK,
                        REWARD_POW_RATE_NUM,
                        REWARD_POW_RATE_DEN,
                        REWARD_POW_FEE_SHARE,
                        REWARD_POW_SLOT_WINDOW,
                    )
                    .expect("The e2e reward PoW parameters are valid."),
                },
                execution_market: v1::cryptarchia::ExecutionMarketConfig {
                    max_gas_per_block: EXECUTION_MARKET_MAX_GAS_PER_BLOCK,
                    fee_adjustment_rate: EXECUTION_MARKET_FEE_ADJUSTMENT_RATE,
                    ema_smoothing_factor: EXECUTION_MARKET_EMA_SMOOTHING_FACTOR,
                },
                storage_market: v1::cryptarchia::StorageMarketConfig {
                    max_adjustment_factor: STORAGE_MARKET_MAX_ADJUSTMENT_FACTOR,
                    ema_smoothing_factor: STORAGE_MARKET_EMA_SMOOTHING_FACTOR,
                },
                block_rewards: BLOCK_REWARDS,
                gas_profile: GAS_PROFILE,
            },
            time: TimeDeploymentSettings {
                slot_duration_in_seconds: NonZero::new(slot_duration_in_secs)
                    .expect("The slot duration cannot be zero seconds."),
            },
            mempool: MempoolDeploymentSettings {
                transaction_ttl_in_seconds: NonZero::new(TRANSACTION_TTL_IN_SECONDS).unwrap(),
                retirement_grace_in_seconds: NonZero::new(RETIREMENT_GRACE_IN_SECONDS).unwrap(),
            },
        })),
        GenesisBlock::genesis(genesis_tx.clone()),
    )
    .expect("The e2e deployment must be valid.")
}
