//! The fixtures of the canonical encoding of the cryptarchia era parameters.

use core::num::{NonZero, NonZeroU32, NonZeroU64};

use lb_binary_codec::canonical::codec_fixtures;
use lb_core::{
    mantle::gas::{Gas, GasProfile},
    sdp::{InactivityPeriod, MinStake, NumberOfEpochs},
};
use lb_cryptarchia_engine::SlotActivationCoeff;
use lb_groth16::ModulusShift;
use lb_utils::math::{NonNegativeU32Ratio, PositiveU32Ratio, ProperU32Fraction};

use super::{
    BlendPoWConfig, BlockRewardsParameters, EmaSmoothing, EpochConfig, ExecutionMarketConfig,
    MaxGasPerBlock, MaxTransactionsSize, PoWConfig, PowFeeShare, RewardPoWConfig, RootWindow,
    SdpConfig, ServiceParameters, Settings, StorageMarketConfig,
};

pub fn fixture_settings() -> Settings {
    Settings {
        epoch_config: fixture_epoch_config(),
        security_param: NonZeroU32::new(15).unwrap(),
        slot_activation_coeff: SlotActivationCoeff::new(16, NonZeroU32::new(30).unwrap()).unwrap(),
        learning_rate: ProperU32Fraction::new(18, NonZeroU32::new(72).unwrap()).unwrap(),
        uncle_reference_window_in_block: 19,
        max_uncles: 24,
        max_transactions: NonZero::new(52).unwrap(),
        max_transactions_size: fixture_max_transactions_size(),
        root_window: fixture_root_window(),
        channel_withdraw_delay: NonZeroU64::new(83).unwrap(),
        sdp_config: fixture_sdp_config(),
        pow_config: fixture_pow_config(),
        execution_market: ExecutionMarketConfig {
            max_gas_per_block: MaxGasPerBlock::new(43).unwrap(),
            fee_adjustment_rate: ProperU32Fraction::new(44, 45.try_into().unwrap()).unwrap(),
            ema_smoothing_factor: ProperU32Fraction::new(46, 47.try_into().unwrap()).unwrap(),
        },
        storage_market: StorageMarketConfig {
            max_adjustment_factor: ProperU32Fraction::new(48, 49.try_into().unwrap()).unwrap(),
            ema_smoothing_factor: ProperU32Fraction::new(50, 51.try_into().unwrap()).unwrap(),
        },
        block_rewards: BlockRewardsParameters {
            max_emission_rate: ProperU32Fraction::new(53, NonZeroU32::new(54).unwrap()).unwrap(),
            min_emission_rate: NonNegativeU32Ratio::new(55, NonZeroU32::new(56).unwrap()),
            stake_target: ProperU32Fraction::new(57, NonZeroU32::new(58).unwrap()).unwrap(),
            pooled_fees_target: PositiveU32Ratio::new(59, NonZeroU32::new(85).unwrap()).unwrap(),
            stake_deviation_weight: PositiveU32Ratio::new(86, NonZeroU32::new(87).unwrap())
                .unwrap(),
            pooled_fees_weight: NonNegativeU32Ratio::new(88, NonZeroU32::new(89).unwrap()),
            pooled_fees_window: NonZero::new(84).unwrap(),
            blend_share: ProperU32Fraction::new(90, NonZeroU32::new(91).unwrap()).unwrap(),
        },
        gas_profile: GasProfile {
            transfer: Gas::new(60),
            channel_config: Gas::new(62),
            channel_inscribe: Gas::new(63),
            channel_deposit: Gas::new(64),
            channel_withdraw: Gas::new(65),
            sdp_declare: Gas::new(66),
            sdp_withdraw: Gas::new(67),
            sdp_active: Gas::new(68),
            claim_pow_reward: Gas::new(69),
            kilobyte: Gas::new(70),
            note_set: Gas::new(71),
            proof: Gas::new(72),
            root: Gas::new(73),
            buffered: Gas::new(74),
            nullifier: Gas::new(75),
            commitment: Gas::new(76),
            signature: Gas::new(77),
            user_step: Gas::new(78),
        },
    }
}

/// 71 in the second byte: a size of 71 is below the smallest allowed.
fn fixture_max_transactions_size() -> MaxTransactionsSize {
    MaxTransactionsSize::new(71 << 8).unwrap()
}

const fn fixture_root_window() -> RootWindow {
    RootWindow::new(82).unwrap()
}

const fn fixture_epoch_config() -> EpochConfig {
    EpochConfig {
        epoch_stake_distribution_stabilization: NonZero::new(12).unwrap(),
        epoch_period_nonce_buffer: NonZero::new(13).unwrap(),
        epoch_period_nonce_stabilization: NonZero::new(14).unwrap(),
    }
}

fn fixture_sdp_config() -> SdpConfig {
    SdpConfig {
        service_params: [fixture_service_parameters()],
        min_stake: MinStake { threshold: 22 },
    }
}

fn fixture_service_parameters() -> ServiceParameters {
    ServiceParameters {
        inactivity_period: InactivityPeriod::new(NumberOfEpochs::new(20)).unwrap(),
    }
}

fn fixture_pow_config() -> PoWConfig {
    PoWConfig {
        blend: fixture_blend_pow_config(),
        reward: RewardPoWConfig::new(
            ModulusShift::new::<32>(),
            EmaSmoothing::new(33, NonZeroU64::new(34).unwrap()).unwrap(),
            NonZeroU64::new(35).unwrap(),
            36,
            NonZeroU64::new(37).unwrap(),
            PowFeeShare::new(39, NonZeroU64::new(40).unwrap()).unwrap(),
            NonZeroU64::new(41).unwrap(),
        )
        .unwrap(),
    }
}

fn fixture_blend_pow_config() -> BlendPoWConfig {
    BlendPoWConfig {
        base_difficulty: ModulusShift::new::<25>().try_into().unwrap(),
        target_transactions_per_block: NonZeroU64::new(26).unwrap(),
        max_step: NonZeroU64::new(27).unwrap(),
        damping_num: NonZeroU32::new(28).unwrap(),
        damping_den_offset: 29,
    }
}

pub const SETTINGS_HEX: &str = "
    0c 0d 0e 0f000000 10000000 1e000000 12000000 48000000 13000000 18 3400 00470000
    5200000000000000 5300000000000000 14000000
    1600000000000000 19000000 1a00000000000000
    1b00000000000000 1c000000 1d000000 20000000
    2100000000000000 2200000000000000 2300000000000000 2400000000000000 2500000000000000
    2700000000000000 2800000000000000 2900000000000000
    2b00000000000000 2c000000 2d000000 2e000000 2f000000 30000000 31000000 32000000 33000000
    35000000 36000000 37000000 38000000 39000000 3a000000 3b000000 55000000
    56000000 57000000 58000000 59000000 5400 5a000000 5b000000
    3c00000000000000 3e00000000000000 3f00000000000000 4000000000000000
    4100000000000000 4200000000000000 4300000000000000 4400000000000000 4500000000000000
    4600000000000000 4700000000000000 4800000000000000 4900000000000000 4a00000000000000
    4b00000000000000 4c00000000000000 4d00000000000000 4e00000000000000
";
const SDP_CONFIG_HEX: &str = "14000000 1600000000000000";
const POW_CONFIG_HEX: &str = "
    19000000 1a00000000000000 1b00000000000000 1c000000 1d000000 20000000 2100000000000000 2200000000000000 2300000000000000
    2400000000000000 2500000000000000 2700000000000000 2800000000000000 2900000000000000
";
const BLEND_POW_CONFIG_HEX: &str = "
    19000000 1a00000000000000 1b00000000000000 1c000000 1d000000
";

codec_fixtures!(Settings, encode_only, fixture_settings() => SETTINGS_HEX);
codec_fixtures!(MaxTransactionsSize, encode_only, fixture_max_transactions_size() => "00470000");
codec_fixtures!(RootWindow, encode_only, fixture_root_window() => "5200000000000000");
codec_fixtures!(EpochConfig, encode_only, fixture_epoch_config() => "0c0d0e");
codec_fixtures!(SdpConfig, encode_only, fixture_sdp_config() => SDP_CONFIG_HEX);
codec_fixtures!(ServiceParameters, encode_only, fixture_service_parameters() => "14000000");
codec_fixtures!(PoWConfig, encode_only, fixture_pow_config() => POW_CONFIG_HEX);
codec_fixtures!(BlendPoWConfig, encode_only, fixture_blend_pow_config() => BLEND_POW_CONFIG_HEX);
