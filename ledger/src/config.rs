use std::{
    num::{NonZero, NonZeroU16, NonZeroU32, NonZeroU64, NonZeroU128},
    ops::RangeInclusive,
};

use lb_binary_codec::canonical::{BinaryEncode, codec_fixtures};
use lb_core::{
    block::BlockNumber,
    era::AcceptedForkDigests,
    mantle::{
        Value,
        gas::{Gas, GasProfile},
        ops::pow::{PowSlotWindows, PowTarget},
    },
};
use lb_cryptarchia_engine::{Epoch, EraSchedule, Slot};
pub use lb_groth16::ModulusShift;
use lb_pol::LotteryConstants;
use lb_time::era::EpochLength;
use lb_utils::math::{NonNegativeU32Ratio, PositiveU32Ratio, ProperU32Fraction};

use crate::block_rewards::fraction_of_supply;

/// The config of every era: each block is applied under the config of the era
/// of its slot, and each epoch is settled under the config of its era.
pub type EraScheduledConfig = EraSchedule<Config>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub epoch_config: lb_cryptarchia_engine::EpochConfig,
    pub consensus_config: lb_cryptarchia_engine::Config,
    /// The most transactions a block may hold.
    pub max_transactions: u16,
    /// The most bytes a block's transactions may take in their canonical
    /// encoding.
    pub max_transactions_size: usize,
    /// The most bytes of data an Operation may carry: an inscription, or a
    /// deposit's metadata.
    pub max_op_data_size: u32,
    /// `ROOT_WINDOW`: how many blocks a commitment root stays referenceable
    /// once a block supersedes it.
    pub root_window: BlockNumber,
    /// `WITHDRAW_DELAY`: the slots between a channel withdrawal and its
    /// release.
    pub channel_withdraw_delay: Slot,
    pub sdp_config: crate::mantle::sdp::Config,
    pub pow_config: PoWConfig,
    pub accepted_fork_digests: AcceptedForkDigests,
    pub execution_market: ExecutionMarketConfig,
    pub storage_market: StorageMarketConfig,
    pub block_rewards: BlockRewardsConfig,
    pub gas_profile: GasProfile,
}

impl Config {
    #[must_use]
    pub const fn lottery_constants(&self) -> &LotteryConstants {
        self.consensus_config.lottery_constants()
    }

    #[must_use]
    pub fn base_period_length(&self) -> NonZeroU64 {
        self.consensus_config.base_period_length()
    }

    #[must_use]
    pub fn epoch_length(&self) -> u64 {
        EpochLength::epoch_length(self).get()
    }

    /// The slots of the genesis epoch, when this is the config of the genesis
    /// era.
    #[must_use]
    pub fn genesis_epoch_slots(&self) -> RangeInclusive<Slot> {
        Slot::genesis()..=Slot::new(self.epoch_length().strict_sub(1))
    }

    /// `N_b`: the number of blocks a full epoch is expected to produce.
    ///
    /// Deliberately derived rather than configured. It is fixed by the epoch
    /// schedule and the slot activation coefficient — it works out to `10k`
    /// for the standard 3/3/4 phase split — so a hand-set value that disagreed
    /// with them would silently mis-scale the per-claim `PoW` reward.
    #[must_use]
    pub fn expected_blocks_per_epoch(&self) -> NonZeroU64 {
        self.epoch_config.expected_blocks_per_epoch(
            self.consensus_config.security_param(),
            self.consensus_config.slot_activation_coeff(),
        )
    }

    /// Full denominator of the per-epoch payout rate:
    /// `rate_den * target_claims_per_block * expected_blocks_per_epoch`.
    ///
    /// Widened to `u128`: the first two factors are bounded to `u64` by
    /// [`RewardPoWConfig::new`], and the third is a `u64`, so the product fits
    /// but need not fit in a `u64`.
    #[must_use]
    pub fn claim_rate_denominator(&self) -> NonZeroU128 {
        let configured = self.pow_config.reward.claim_rate_scale();
        NonZeroU128::from(configured)
            .checked_mul(NonZeroU128::from(self.expected_blocks_per_epoch()))
            .expect("A `u64` times a `u64` fits a `u128`.")
    }

    /// The number of slots in Stake Distribution Snapshot + Buffer phases
    #[must_use]
    pub fn nonce_contribution_period(&self) -> NonZeroU64 {
        self.epoch_config
            .base_periods_before_snapshot()
            .checked_mul(self.base_period_length())
            .expect("Shorter than the epoch, which spans fewer than `2^64` slots in any era.")
    }

    /// The number of slots in Stake Distribution Snapshot + Buffer phases
    #[must_use]
    pub fn total_stake_inference_period(&self) -> NonZeroU64 {
        self.nonce_contribution_period()
    }

    /// The slot at which an epoch that starts at `first_slot` under this config
    /// snapshots the nonce and the total stake of the next epoch: the first
    /// slot of its last phase.
    ///
    /// If epoch length is 100 slots, and epoch phases are 3/3/4 slots, the
    /// epoch that starts at slot 100 snapshots them at slot 160.
    #[must_use]
    pub fn next_epoch_snapshot(&self, first_slot: Slot) -> Slot {
        Slot::new(
            first_slot
                .into_inner()
                .checked_add(self.nonce_contribution_period().get())
                .expect(
                    "The snapshot slot of an epoch fits a `u64`: no epoch runs ahead of the clock.",
                ),
        )
    }
}

impl EpochLength for Config {
    fn epoch_length(&self) -> NonZero<u64> {
        self.epoch_config.epoch_length(
            self.consensus_config.security_param(),
            self.consensus_config.slot_activation_coeff(),
        )
    }
}

/// The config of the era `slot` belongs to.
#[must_use]
pub fn config_for_slot(eras: &EraScheduledConfig, slot: Slot) -> &Config {
    eras.at_slot(slot).parameters
}

/// The config of the era `epoch` belongs to.
#[must_use]
pub fn config_for_epoch(eras: &EraScheduledConfig, epoch: Epoch) -> &Config {
    eras.at_epoch(epoch).parameters
}

/// The acceptance window, in slots, of the `PoW` reward claims anchored to the
/// blocks of each era.
#[must_use]
pub fn pow_slot_windows(eras: &EraScheduledConfig) -> PowSlotWindows {
    eras.map(|era| era.parameters.pow_config.reward.slot_window())
}

/// The slot at which the nonce for a given epoch is snapshotted
///
/// If epoch length is 100 slots, and epoch phases are 3/3/4 slots,
/// the nonce for epoch 1 will be snapshotted at slot 60, which is the 1st
/// slot of the last phase of epoch 0.
#[must_use]
pub fn nonce_snapshot(eras: &EraScheduledConfig, non_genesis_epoch: NonZeroU32) -> Slot {
    let previous_epoch = Epoch::new(non_genesis_epoch.get() - 1);
    config_for_epoch(eras, previous_epoch)
        .next_epoch_snapshot(eras.starting_slot_for_epoch(previous_epoch))
}

/// The slot at which the stake distribution for a given epoch is
/// snapshotted, i.e., the first slot of the previous epoch.
#[must_use]
pub fn stake_distribution_snapshot(
    eras: &EraScheduledConfig,
    non_genesis_epoch: NonZeroU32,
) -> Slot {
    eras.starting_slot_for_epoch(Epoch::new(non_genesis_epoch.get() - 1))
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct PoWConfig {
    pub blend: BlendPoWConfig,
    pub reward: RewardPoWConfig,
}

/// Deployment-configurable parameters for the token-reward `PoW` role.
///
/// Covers the reward-difficulty (`d_reward`) EMA controller, the per-epoch
/// payout rate, and the claim acceptance window. The pool the payout draws on
/// starts with what the genesis inscribes.
/// There is deliberately no `Default`: every value must be supplied by the
/// deployment configuration. A `rate_num` of `0` disables claiming entirely;
/// the shipped deployments enable it.
///
/// Built only through [`Self::new`], which checks the rules that span several
/// fields: a deployment config that breaks one is refused when it loads, and
/// the values derived from the fields cannot fail.
///
/// A node's era digest commits to these fields through their derived encoding,
/// in declaration order.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq, BinaryEncode)]
#[serde(try_from = "RewardPoWConfigFields", into = "RewardPoWConfigFields")]
pub struct RewardPoWConfig {
    /// `d_reward` floor, as the exponent `n` in `p / 2^n` — the same way
    /// [`BlendPoWConfig::base_difficulty`] states the Blend threshold. It is
    /// both the genesis difficulty and the minimum: the retarget controller
    /// never eases the target past it.
    ///
    /// Stated directly rather than derived: a difficulty is a fraction of the
    /// scalar field, and the retarget controller can only ever scale a target
    /// it is already given. Seeding it from a token amount cannot express a
    /// field-scale value, so the chain would start ~60 orders of magnitude
    /// too hard. Spec: 19.
    minimum_difficulty: ModulusShift,
    ema_smoothing: EmaSmoothing,
    /// `TARGET_CLAIMS_PER_BLOCK`: the reward claims per block the controller
    /// aims for, and a factor of the payout-rate denominator, since an epoch
    /// is expected to carry that many claims in each of its blocks. The
    /// remaining factor, the expected number of blocks per epoch, is derived
    /// from the consensus schedule — see [`Config::expected_blocks_per_epoch`].
    target_claims_per_block: NonZeroU64,
    /// Numerator of the per-epoch payout rate. `0` disables claiming.
    rate_num: u64,
    /// Denominator scale of the per-epoch payout rate.
    rate_den: NonZeroU64,
    pow_fee_share: PowFeeShare,
    /// Acceptance window, in slots: how far back a claim's anchor block (and
    /// its nullifier) may be from the current block.
    slot_window: NonZeroU64,
}

/// Wire representation of [`RewardPoWConfig`], each of its values by itself, as
/// a deployment config states them.
#[derive(serde::Serialize, serde::Deserialize)]
struct RewardPoWConfigFields {
    minimum_difficulty: ModulusShift,
    ema_smoothing_factor: u64,
    ema_smoothing_precision: NonZeroU64,
    target_claims_per_block: NonZeroU64,
    rate_num: u64,
    rate_den: NonZeroU64,
    pow_share: u64,
    share_den: NonZeroU64,
    slot_window: NonZeroU64,
}

impl TryFrom<RewardPoWConfigFields> for RewardPoWConfig {
    type Error = RewardPoWConfigError;

    fn try_from(fields: RewardPoWConfigFields) -> Result<Self, Self::Error> {
        let RewardPoWConfigFields {
            minimum_difficulty,
            ema_smoothing_factor,
            ema_smoothing_precision,
            target_claims_per_block,
            rate_num,
            rate_den,
            pow_share,
            share_den,
            slot_window,
        } = fields;
        let ema_smoothing = EmaSmoothing::new(ema_smoothing_factor, ema_smoothing_precision)
            .ok_or(RewardPoWConfigError::EmaSmoothingFactorNotBelowPrecision {
                factor: ema_smoothing_factor,
                precision: ema_smoothing_precision,
            })?;
        let pow_fee_share = PowFeeShare::new(pow_share, share_den).ok_or(
            RewardPoWConfigError::PowShareExceedsDenominator {
                pow_share,
                share_den,
            },
        )?;
        Self::new(
            minimum_difficulty,
            ema_smoothing,
            target_claims_per_block,
            rate_num,
            rate_den,
            pow_fee_share,
            slot_window,
        )
    }
}

impl From<RewardPoWConfig> for RewardPoWConfigFields {
    fn from(config: RewardPoWConfig) -> Self {
        let RewardPoWConfig {
            minimum_difficulty,
            ema_smoothing: EmaSmoothing { factor, precision },
            target_claims_per_block,
            rate_num,
            rate_den,
            pow_fee_share:
                PowFeeShare {
                    pow_share,
                    share_den,
                },
            slot_window,
        } = config;
        Self {
            minimum_difficulty,
            ema_smoothing_factor: factor,
            ema_smoothing_precision: precision,
            target_claims_per_block,
            rate_num,
            rate_den,
            pow_share,
            share_den,
            slot_window,
        }
    }
}

/// Invariant violations in a [`RewardPoWConfig`], surfaced at config-load time.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum RewardPoWConfigError {
    #[error("EMA smoothing factor ({factor}) must be below EMA smoothing precision ({precision})")]
    EmaSmoothingFactorNotBelowPrecision { factor: u64, precision: NonZeroU64 },
    #[error(
        "claim rate scale overflows u64: rate_den ({rate_den}) * \
         target_claims_per_block ({target_claims_per_block})"
    )]
    ClaimRateScaleOverflow {
        rate_den: NonZeroU64,
        target_claims_per_block: NonZeroU64,
    },
    #[error("PoW fee share ({pow_share}) must not exceed its denominator ({share_den})")]
    PowShareExceedsDenominator {
        pow_share: u64,
        share_den: NonZeroU64,
    },
    #[error(
        "reward target cap ({minimum_difficulty}) must be above the reward target floor \
         ({floor}), or the target can never move"
    )]
    TargetCapNotAboveFloor {
        minimum_difficulty: ModulusShift,
        floor: NonZeroU64,
    },
}

impl RewardPoWConfig {
    /// The config of these values, unless they break a rule that spans
    /// several of them.
    ///
    /// # Errors
    ///
    /// Returns [`RewardPoWConfigError`] if the reward target cap,
    /// `p / 2^minimum_difficulty`, is not above the floor `ema_smoothing`
    /// sets, or the configured part of the payout-rate denominator,
    /// `rate_den * target_claims_per_block`, overflows `u64`.
    pub fn new(
        minimum_difficulty: ModulusShift,
        ema_smoothing: EmaSmoothing,
        target_claims_per_block: NonZeroU64,
        rate_num: u64,
        rate_den: NonZeroU64,
        pow_fee_share: PowFeeShare,
        slot_window: NonZeroU64,
    ) -> Result<Self, RewardPoWConfigError> {
        // The retarget clamps between the floor and the cap, the genesis
        // target: at or below the floor, it would always return the cap.
        let floor = ema_smoothing.reward_target_floor();
        if PowTarget::from(minimum_difficulty) <= PowTarget::from(floor.get()) {
            return Err(RewardPoWConfigError::TargetCapNotAboveFloor {
                minimum_difficulty,
                floor,
            });
        }
        if rate_den.checked_mul(target_claims_per_block).is_none() {
            return Err(RewardPoWConfigError::ClaimRateScaleOverflow {
                rate_den,
                target_claims_per_block,
            });
        }
        Ok(Self {
            minimum_difficulty,
            ema_smoothing,
            target_claims_per_block,
            rate_num,
            rate_den,
            pow_fee_share,
            slot_window,
        })
    }

    #[must_use]
    pub const fn minimum_difficulty(&self) -> ModulusShift {
        self.minimum_difficulty
    }

    #[must_use]
    pub const fn ema_smoothing(&self) -> EmaSmoothing {
        self.ema_smoothing
    }

    #[must_use]
    pub const fn target_claims_per_block(&self) -> NonZeroU64 {
        self.target_claims_per_block
    }

    #[must_use]
    pub const fn rate_num(&self) -> u64 {
        self.rate_num
    }

    #[must_use]
    pub const fn slot_window(&self) -> NonZeroU64 {
        self.slot_window
    }

    /// `REWARD_TARGET_FLOOR`: the retarget never returns a target below this to
    /// prevent it from falling to a value it can never recover from.
    #[must_use]
    pub const fn reward_target_floor(&self) -> NonZeroU64 {
        self.ema_smoothing.reward_target_floor()
    }

    /// The configured factors of the payout-rate denominator:
    /// `rate_den * target_claims_per_block`. The remaining factor,
    /// `expected_blocks_per_epoch`, is derived from the consensus schedule and
    /// applied by [`Config::claim_rate_denominator`].
    #[must_use]
    pub const fn claim_rate_scale(&self) -> NonZeroU64 {
        self.rate_den
            .checked_mul(self.target_claims_per_block)
            .expect("rate_den * target_claims_per_block fits a u64, as new() checks.")
    }

    /// The share of a block's collected fees diverted to the `PoW` reward
    /// pool: `collected_fees * POW_SHARE / SHARE_DEN`, rounded down.
    #[must_use]
    pub(crate) fn pow_fee_share(&self, collected_fees: Value) -> Value {
        self.pow_fee_share.of(collected_fees)
    }
}

/// The encoding of the fixture below, one field per group.
const REWARD_POW_CONFIG_HEX: &str = "20000000 2100000000000000 2200000000000000 2300000000000000 2400000000000000 2500000000000000 2700000000000000 2800000000000000 2900000000000000";

codec_fixtures!(
    RewardPoWConfig,
    encode_only,
    RewardPoWConfig::new(
        ModulusShift::new::<32>(),
        EmaSmoothing::new(33, NonZeroU64::new(34).unwrap()).unwrap(),
        NonZeroU64::new(35).unwrap(),
        36,
        NonZeroU64::new(37).unwrap(),
        PowFeeShare::new(39, NonZeroU64::new(40).unwrap()).unwrap(),
        NonZeroU64::new(41).unwrap(),
    )
    .unwrap() => REWARD_POW_CONFIG_HEX
);

/// `F / P`: the EMA smoothing of the reward-difficulty retarget.
///
/// `F` is the weight the retarget gives the previous estimate, out of `P`.
/// Below 1, as `P - F`, the weight of the fresh observation, divides in
/// [`Self::reward_target_floor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, BinaryEncode)]
pub struct EmaSmoothing {
    /// `EMA_SMOOTHING_FACTOR`, `F`.
    factor: u64,
    /// `EMA_SMOOTHING_PRECISION`, `P`.
    precision: NonZeroU64,
}

impl EmaSmoothing {
    /// `factor / precision`, if `factor` is below `precision`.
    #[must_use]
    pub const fn new(factor: u64, precision: NonZeroU64) -> Option<Self> {
        if factor < precision.get() {
            Some(Self { factor, precision })
        } else {
            None
        }
    }

    #[must_use]
    pub const fn factor(self) -> u64 {
        self.factor
    }

    #[must_use]
    pub const fn precision(self) -> NonZeroU64 {
        self.precision
    }

    /// `P - F`: the weight of the fresh observation.
    #[must_use]
    pub const fn observation_weight(self) -> NonZeroU64 {
        NonZeroU64::new(self.precision.get().strict_sub(self.factor))
            .expect("P - F is never zero, as F is below P.")
    }

    /// `REWARD_TARGET_FLOOR = max(1, ⌈F / (P - F)⌉)`: the smallest target a
    /// block without claims strictly raises. With `F = 0`, `⌈F / (P - F)⌉`
    /// is 0, which defeats the floor's purpose, hence the minimum of 1.
    #[must_use]
    pub const fn reward_target_floor(self) -> NonZeroU64 {
        let floor = self.factor.div_ceil(self.observation_weight().get());
        match NonZeroU64::new(floor) {
            Some(floor) => floor,
            None => NonZeroU64::MIN,
        }
    }
}

codec_fixtures!(
    EmaSmoothing,
    encode_only,
    EmaSmoothing::new(33, NonZeroU64::new(34).unwrap()).unwrap() => "21000000000000002200000000000000"
);

/// `POW_SHARE / SHARE_DEN`: the share of each block's collected fees diverted
/// to the `PoW` reward pool, at most all of them. A `POW_SHARE` of `0`
/// disables the credit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, BinaryEncode)]
pub struct PowFeeShare {
    pow_share: u64,
    share_den: NonZeroU64,
}

impl PowFeeShare {
    /// `pow_share / share_den`, if `pow_share` does not exceed `share_den`.
    #[must_use]
    pub const fn new(pow_share: u64, share_den: NonZeroU64) -> Option<Self> {
        if pow_share <= share_den.get() {
            Some(Self {
                pow_share,
                share_den,
            })
        } else {
            None
        }
    }

    /// `⌊value * POW_SHARE / SHARE_DEN⌋`: at most `value`, as the share is at
    /// most 1.
    #[must_use]
    pub fn of(self, value: Value) -> Value {
        let share = u128::from(value).strict_mul(u128::from(self.pow_share))
            / NonZeroU128::from(self.share_den);
        Value::try_from(share).expect("A share of at most 1 of a Value fits a Value.")
    }
}

codec_fixtures!(
    PowFeeShare,
    encode_only,
    PowFeeShare::new(39, NonZeroU64::new(40).unwrap()).unwrap() => "27000000000000002800000000000000"
);

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct BlendPoWConfig {
    /// `BLEND_DIFFICULTY_BASE`: the threshold in effect at exactly the
    /// reference load, and the threshold the chain starts from.
    pub base_difficulty: BlendBaseDifficulty,
    pub target_transactions_per_block: NonZeroU64,
    pub max_step: NonZeroU64,
    pub damping_num: NonZeroU32,
    // The offset from the denominator from the numerator.
    // E.g. for a fraction of 1/2, `blend_damping_num` would be 1 and `blend_damping_den_offset`
    // would be 1.
    // For an integer number of steps, `blend_damping_den_offset` would be 0, so the fraction would
    // be `blend_damping_num`/`blend_damping_num`.
    pub damping_den_offset: u32,
}

impl BlendPoWConfig {
    /// The damping exponent `alpha = a / b <= 1`, as the pair `(a, b)`.
    ///
    /// Both are exponents applied to big integers, so they must stay small:
    /// the Proof of Work specification requires `1 <= a <= b <= 4`, so `alpha`
    /// is one of 1, 3/4, 2/3, 1/2, 1/3 and 1/4. `a <= b` holds by the unsigned
    /// offset, and the node refuses a deployment with an era whose `b` is
    /// above 4.
    #[must_use]
    pub const fn damping_exponent(&self) -> (u32, NonZeroU32) {
        let numerator = self.damping_num.get();
        let denominator = NonZeroU32::new(numerator.strict_add(self.damping_den_offset))
            .expect("Numerator is non-zero, so denominator must be non-zero as well since it's a non-negative offset from the numerator.");
        (numerator, denominator)
    }
}

/// The largest `n` whose `p / 2^n` is at least `2^16`, which takes 17 bits:
/// `p / 2^n` takes one at [`ModulusShift::MAX`], and one more with each step
/// down.
const MAX_BLEND_BASE_DIFFICULTY_SHIFT: u32 = ModulusShift::MAX - 16;

/// `BLEND_DIFFICULTY_BASE`, which must be at least `2^16` and at most `p - 1`:
/// a [`ModulusShift`] holds the upper bound.
///
/// A block holds fewer than `2^16` transactions, as
/// [`Config::max_transactions`] is a `u16`, and
/// [`BlendPoWConfig::target_transactions_per_block`] is at least 1, so the load
/// ratio is below `2^16`. With the damping exponent at most 1, the target
/// before the clamp is then at least 1. With a smaller base and a damping
/// exponent of 1, a load ratio above the base gives a target of 0 before the
/// clamp, and a run of such epochs can drive the Blend difficulty to 0, where
/// the clamp keeps it.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq, BinaryEncode)]
#[serde(try_from = "ModulusShift", into = "ModulusShift")]
pub struct BlendBaseDifficulty(ModulusShift);

impl BlendBaseDifficulty {
    /// `p / 2^n`, if it is at least `2^16`.
    #[must_use]
    pub const fn new(shift: ModulusShift) -> Option<Self> {
        if shift.get() <= MAX_BLEND_BASE_DIFFICULTY_SHIFT {
            Some(Self(shift))
        } else {
            None
        }
    }
}

impl TryFrom<ModulusShift> for BlendBaseDifficulty {
    type Error = String;

    fn try_from(shift: ModulusShift) -> Result<Self, Self::Error> {
        Self::new(shift).ok_or_else(|| {
            format!(
                "The Blend PoW base difficulty `BLEND_DIFFICULTY_BASE`, {shift} = {}, must be at \
                 least 2^16 and at most p - 1.",
                PowTarget::from(shift)
            )
        })
    }
}

impl From<BlendBaseDifficulty> for ModulusShift {
    fn from(base_difficulty: BlendBaseDifficulty) -> Self {
        base_difficulty.0
    }
}

impl From<BlendBaseDifficulty> for PowTarget {
    fn from(base_difficulty: BlendBaseDifficulty) -> Self {
        base_difficulty.0.into()
    }
}

codec_fixtures!(
    BlendBaseDifficulty,
    encode_only,
    BlendBaseDifficulty::new(ModulusShift::new::<25>()).unwrap() => "19000000"
);

/// `G_max`: the most execution gas a block may consume. At least 2, so that its
/// half, `G_target`, the usage the base fee steers blocks towards, is never
/// zero.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(try_from = "u64", into = "u64")]
pub struct MaxGasPerBlock(u64);

impl MaxGasPerBlock {
    /// `gas`, if it is at least 2.
    #[must_use]
    pub const fn new(gas: u64) -> Option<Self> {
        if gas >= 2 { Some(Self(gas)) } else { None }
    }

    /// `G_target`: half of the limit.
    #[must_use]
    pub(crate) const fn target(self) -> Gas {
        Gas::new(self.0 / 2)
    }
}

impl TryFrom<u64> for MaxGasPerBlock {
    type Error = String;

    fn try_from(gas: u64) -> Result<Self, Self::Error> {
        Self::new(gas).ok_or_else(|| {
            format!(
                "The max execution gas per block, {gas}, must be at least 2, so that its half, \
                 the target, is not zero."
            )
        })
    }
}

impl From<MaxGasPerBlock> for u64 {
    fn from(max_gas_per_block: MaxGasPerBlock) -> Self {
        max_gas_per_block.0
    }
}

impl From<MaxGasPerBlock> for Gas {
    fn from(max_gas_per_block: MaxGasPerBlock) -> Self {
        Self::new(max_gas_per_block.0)
    }
}

// A block's gas limit: the `u64` it counts.
impl BinaryEncode for MaxGasPerBlock {
    fn encoded_length(&self) -> usize {
        self.0.encoded_length()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        self.0.encode_into(out);
    }
}

codec_fixtures!(MaxGasPerBlock, encode_only, MaxGasPerBlock::new(43).unwrap() => "2b00000000000000");

/// The execution market of an era: how the execution base fee follows the
/// execution gas blocks consume, per the
/// [execution market](https://lip.logos.co/blockchain/raw/execution-market.html).
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionMarketConfig {
    /// `G_max`: the most execution gas a block may consume.
    pub max_gas_per_block: MaxGasPerBlock,
    /// `φ`: the fraction by which the base fee rises in a block whose average
    /// usage is twice the target, and falls in one whose average usage is
    /// zero.
    pub fee_adjustment_rate: ProperU32Fraction,
    /// `q`: the weight of the previous average in the moving average of the
    /// execution gas blocks consume.
    pub ema_smoothing_factor: ProperU32Fraction,
}

/// The storage market of an era: how the price of storage gas follows the
/// storage gas each epoch consumes, per the
/// [storage markets](https://lip.logos.co/blockchain/raw/storage-markets.html).
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageMarketConfig {
    /// `α`: the largest fraction by which the price moves in an epoch.
    pub max_adjustment_factor: ProperU32Fraction,
    /// `β`: the weight of the latest epoch in the moving average of the storage
    /// gas epochs consume.
    pub ema_smoothing_factor: ProperU32Fraction,
}

// The execution market's parameters: every field in declaration order. A
// node's era digest commits to them through this encoding.
impl BinaryEncode for ExecutionMarketConfig {
    fn encoded_length(&self) -> usize {
        let Self {
            max_gas_per_block,
            fee_adjustment_rate,
            ema_smoothing_factor,
        } = self;
        max_gas_per_block
            .encoded_length()
            .strict_add(fee_adjustment_rate.encoded_length())
            .strict_add(ema_smoothing_factor.encoded_length())
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        let Self {
            max_gas_per_block,
            fee_adjustment_rate,
            ema_smoothing_factor,
        } = self;
        max_gas_per_block.encode_into(out);
        fee_adjustment_rate.encode_into(out);
        ema_smoothing_factor.encode_into(out);
    }
}

/// The encoding of the fixture below, one field per group.
const EXECUTION_MARKET_CONFIG_HEX: &str = "2b00000000000000 2c000000 2d000000 2e000000 2f000000";

codec_fixtures!(
    ExecutionMarketConfig,
    encode_only,
    ExecutionMarketConfig {
        max_gas_per_block: MaxGasPerBlock::new(43).unwrap(),
        fee_adjustment_rate: ProperU32Fraction::new(44, 45.try_into().unwrap()).unwrap(),
        ema_smoothing_factor: ProperU32Fraction::new(46, 47.try_into().unwrap()).unwrap(),
    } => EXECUTION_MARKET_CONFIG_HEX
);

// The storage market's parameters: every field in declaration order. A node's
// era digest commits to them through this encoding.
impl BinaryEncode for StorageMarketConfig {
    fn encoded_length(&self) -> usize {
        let Self {
            max_adjustment_factor,
            ema_smoothing_factor,
        } = self;
        max_adjustment_factor
            .encoded_length()
            .strict_add(ema_smoothing_factor.encoded_length())
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        let Self {
            max_adjustment_factor,
            ema_smoothing_factor,
        } = self;
        max_adjustment_factor.encode_into(out);
        ema_smoothing_factor.encode_into(out);
    }
}

/// The encoding of the fixture below, one field per group.
const STORAGE_MARKET_CONFIG_HEX: &str = "30000000 31000000 32000000 33000000";

codec_fixtures!(
    StorageMarketConfig,
    encode_only,
    StorageMarketConfig {
        max_adjustment_factor: ProperU32Fraction::new(48, 49.try_into().unwrap()).unwrap(),
        ema_smoothing_factor: ProperU32Fraction::new(50, 51.try_into().unwrap()).unwrap(),
    } => STORAGE_MARKET_CONFIG_HEX
);

/// The block rewards an era states, per the
/// [block rewards](https://lip.logos.co/blockchain/raw/block-rewards.html).
///
/// They are the parameters of the specification that do not depend on how
/// often blocks come: [`BlockRewardsConfig::new`] derives the values of a block
/// from them, the supply cap, and the slot duration and slot activation
/// coefficient of the era.
///
/// A node's era digest commits to these fields through their derived encoding,
/// in declaration order.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq, BinaryEncode)]
pub struct BlockRewardsParameters {
    /// `I_max`: the largest share of the supply cap the reserve releases in a
    /// year.
    pub max_emission_rate: ProperU32Fraction,
    /// `I_min`: the share of the supply cap a year the release's weight adds to
    /// its response to the stake and the fees.
    pub min_emission_rate: NonNegativeU32Ratio,
    /// `D_0,target / S_cap`: the total stake the release steers towards, as a
    /// share of the supply cap.
    pub stake_target: ProperU32Fraction,
    /// `D_1,target / S_cap`: what the release measures the fees the window
    /// pooled against, as a share of the supply cap.
    pub pooled_fees_target: PositiveU32Ratio,
    /// `α_d`: how strongly the release responds to the shortfall of the stake
    /// from its target.
    pub stake_deviation_weight: PositiveU32Ratio,
    /// `α_a`: how strongly the release responds to the fees the window pooled.
    pub pooled_fees_weight: NonNegativeU32Ratio,
    /// `T`: the blocks whose pooled fees the window averages. An era that
    /// shrinks it drops the oldest blocks, and one that grows it starts the
    /// window over empty.
    pub pooled_fees_window: NonZeroU16,
    /// The Blend nodes' share of a reward, the leader taking the rest with the
    /// tips.
    pub blend_share: ProperU32Fraction,
}

/// The encoding of the fixture below, one field per group.
const BLOCK_REWARDS_PARAMETERS_HEX: &str = "35000000 36000000 37000000 38000000 39000000 3a000000 \
     3b000000 3d000000 3e000000 3f000000 40000000 41000000 3c00 42000000 43000000";

codec_fixtures!(
    BlockRewardsParameters,
    encode_only,
    BlockRewardsParameters {
        max_emission_rate: ProperU32Fraction::new(53, NonZeroU32::new(54).unwrap()).unwrap(),
        min_emission_rate: NonNegativeU32Ratio::new(55, NonZeroU32::new(56).unwrap()),
        stake_target: ProperU32Fraction::new(57, NonZeroU32::new(58).unwrap()).unwrap(),
        pooled_fees_target: PositiveU32Ratio::new(59, NonZeroU32::new(61).unwrap()).unwrap(),
        stake_deviation_weight: PositiveU32Ratio::new(62, NonZeroU32::new(63).unwrap()).unwrap(),
        pooled_fees_weight: NonNegativeU32Ratio::new(64, NonZeroU32::new(65).unwrap()),
        pooled_fees_window: NonZeroU16::new(60).unwrap(),
        blend_share: ProperU32Fraction::new(66, NonZeroU32::new(67).unwrap()).unwrap(),
    } => BLOCK_REWARDS_PARAMETERS_HEX
);

/// A block's release in full, `numerator / denominator` units wider than a
/// `NonNegativeU32Ratio`, whose `u32` numerator holds less than one release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmissionRatio {
    pub numerator: u64,
    pub denominator: NonZeroU64,
}

/// How each block of a chain is rewarded, per the
/// [block rewards](https://lip.logos.co/blockchain/raw/block-rewards.html): the
/// block rewards of an era on the supply cap of the chain.
///
/// A block's reward mixes a release from the rewards reserve with a payout from
/// the rewards pool: the further the stake falls short of its target, and the
/// more fees the window pooled, the more of it is release. The reward is split
/// between the Blend nodes and the block's leader.
///
/// Its values keep every step of a reward within an `i128`, for any fees the
/// supply cap allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRewardsConfig {
    /// `STAKE_TARGET`: the total stake the release steers towards.
    stake_target: Value,
    /// `A_SCALE`: the shortfall from the stake target at which a block's
    /// release is in full, and the scale of the release's weight `A_t` in a
    /// reward.
    emission_factor_scale: NonZeroU64,
    /// What `I_min` adds to the release's weight, on its scale.
    min_emission_offset: Value,
    /// `T`: the blocks whose pooled fees the window averages. An era that
    /// shrinks it drops the oldest blocks, and one that grows it starts the
    /// window over empty.
    pooled_fees_window: NonZeroU16,
    /// `FEE_AVG_NUMERATOR`: how much each unit of the fees pooled over the
    /// window adds to the release's weight.
    fee_average_numerator: u64,
    /// `I_max · S_cap · Δt / f`: a block's release in full.
    max_emission_per_block: EmissionRatio,
    /// The Blend nodes' share of a reward, the leader taking the rest with the
    /// tips.
    blend_share: ProperU32Fraction,
}

impl BlockRewardsConfig {
    /// The block rewards of `parameters` on a chain capped at `max_supply`,
    /// whose slots last `slot_duration` seconds and hold a block with
    /// probability `slot_activation_coeff`.
    ///
    /// With `Δt / f` the years a block takes, its values are, each rounded
    /// down:
    /// - `STAKE_TARGET = D_0,target`;
    /// - `A_SCALE = D_0,target · I_max / α_d`;
    /// - what `I_min` adds to the release's weight, `D_0,target · I_min / α_d`;
    /// - `FEE_AVG_NUMERATOR = (α_a / α_d) · (D_0,target / D_1,target) · f / (Δt
    ///   · T)`;
    /// - a block's release in full, `I_max · S_cap · Δt / f`.
    ///
    /// None if one of them does not fit, `A_SCALE` rounds down to zero, or a
    /// step of a reward could overflow an `i128` while the window pools at
    /// most `pooled_fees_window` times the cap.
    #[must_use]
    pub const fn new(
        parameters: BlockRewardsParameters,
        max_supply: Value,
        slot_duration: NonZeroU64,
        slot_activation_coeff: ProperU32Fraction,
    ) -> Option<Self> {
        let (
            Some(stake_target),
            Some(emission_factor_scale),
            Some(min_emission_offset),
            Some(fee_average_numerator),
            Some(max_emission_per_block),
        ) = (
            fraction_of_supply(parameters.stake_target, max_supply),
            emission_factor_scale(&parameters, max_supply),
            min_emission_offset(&parameters, max_supply),
            fee_average_numerator(&parameters, slot_duration, slot_activation_coeff.get()),
            max_emission_per_block(
                parameters.max_emission_rate,
                max_supply,
                slot_duration,
                slot_activation_coeff.get(),
            ),
        )
        else {
            return None;
        };
        let config = Self {
            stake_target,
            emission_factor_scale,
            min_emission_offset,
            pooled_fees_window: parameters.pooled_fees_window,
            fee_average_numerator,
            max_emission_per_block,
            blend_share: parameters.blend_share,
        };
        if config.fits_in_i128(max_supply) {
            Some(config)
        } else {
            None
        }
    }

    /// Whether no step of a reward overflows an `i128` while the window pools
    /// at most `pooled_fees_window` times `max_supply`.
    const fn fits_in_i128(&self, max_supply: Value) -> bool {
        let pooled_fees = (self.pooled_fees_window.get() as i128).strict_mul(max_supply as i128);
        let scale = self.emission_factor_scale.get() as i128;
        // The release's weight, its release and the pool's payout.
        let weight = match (self.fee_average_numerator as i128).checked_mul(pooled_fees) {
            Some(fees) => match fees.checked_add(self.stake_target as i128) {
                Some(weight) => weight.checked_add(self.min_emission_offset as i128),
                None => None,
            },
            None => None,
        };
        let release = (self.max_emission_per_block.numerator as i128).checked_mul(scale);
        let release_denominator =
            (self.max_emission_per_block.denominator.get() as i128).checked_mul(scale);
        let payout = scale.checked_mul(pooled_fees);
        weight.is_some() && release.is_some() && release_denominator.is_some() && payout.is_some()
    }

    /// `STAKE_TARGET`.
    #[must_use]
    pub const fn stake_target(&self) -> Value {
        self.stake_target
    }

    /// `A_SCALE`.
    #[must_use]
    pub const fn emission_factor_scale(&self) -> NonZeroU64 {
        self.emission_factor_scale
    }

    /// What `I_min` adds to the release's weight.
    #[must_use]
    pub const fn min_emission_offset(&self) -> Value {
        self.min_emission_offset
    }

    /// `T`.
    #[must_use]
    pub const fn pooled_fees_window(&self) -> NonZeroU16 {
        self.pooled_fees_window
    }

    /// `FEE_AVG_NUMERATOR`.
    #[must_use]
    pub const fn fee_average_numerator(&self) -> u64 {
        self.fee_average_numerator
    }

    /// A block's release in full.
    #[must_use]
    pub const fn max_emission_per_block(&self) -> EmissionRatio {
        self.max_emission_per_block
    }

    /// The Blend nodes' share of a reward.
    #[must_use]
    pub const fn blend_share(&self) -> ProperU32Fraction {
        self.blend_share
    }
}

/// The seconds of a year of 365 days, the time `I_max` and `I_min` are stated
/// over.
const SECONDS_PER_YEAR: u128 = 365 * 24 * 60 * 60;

/// `A_SCALE = D_0,target · I_max / α_d` of a chain capped at `max_supply`,
/// unless it does not fit or rounds down to zero.
const fn emission_factor_scale(
    parameters: &BlockRewardsParameters,
    max_supply: Value,
) -> Option<NonZeroU64> {
    let (share, rate, deviation) = (
        parameters.stake_target.get(),
        parameters.max_emission_rate.get(),
        parameters.stake_deviation_weight.get(),
    );
    match to_u64(quotient_of_products(
        &[
            max_supply as u128,
            share.numerator as u128,
            rate.numerator as u128,
            deviation.denominator.get() as u128,
        ],
        &[
            share.denominator.get() as u128,
            rate.denominator.get() as u128,
            deviation.numerator as u128,
        ],
    )) {
        Some(scale) => NonZeroU64::new(scale),
        None => None,
    }
}

/// What `I_min` adds to the release's weight on a chain capped at
/// `max_supply`, `D_0,target · I_min / α_d`, unless it does not fit.
const fn min_emission_offset(
    parameters: &BlockRewardsParameters,
    max_supply: Value,
) -> Option<Value> {
    let (share, rate, deviation) = (
        parameters.stake_target.get(),
        parameters.min_emission_rate,
        parameters.stake_deviation_weight.get(),
    );
    to_u64(quotient_of_products(
        &[
            max_supply as u128,
            share.numerator as u128,
            rate.numerator as u128,
            deviation.denominator.get() as u128,
        ],
        &[
            share.denominator.get() as u128,
            rate.denominator.get() as u128,
            deviation.numerator as u128,
        ],
    ))
}

/// `FEE_AVG_NUMERATOR = (α_a / α_d) · (D_0,target / D_1,target) · f / (Δt · T)`
/// of an era whose slots last `slot_duration` seconds and hold a block with
/// probability `slot_activation_coeff`, unless it does not fit.
const fn fee_average_numerator(
    parameters: &BlockRewardsParameters,
    slot_duration: NonZeroU64,
    slot_activation_coeff: NonNegativeU32Ratio,
) -> Option<u64> {
    let (average, deviation, share, target) = (
        parameters.pooled_fees_weight,
        parameters.stake_deviation_weight.get(),
        parameters.stake_target.get(),
        parameters.pooled_fees_target.get(),
    );
    to_u64(quotient_of_products(
        &[
            average.numerator as u128,
            deviation.denominator.get() as u128,
            share.numerator as u128,
            target.denominator.get() as u128,
            SECONDS_PER_YEAR,
            slot_activation_coeff.numerator as u128,
        ],
        &[
            average.denominator.get() as u128,
            deviation.numerator as u128,
            share.denominator.get() as u128,
            target.numerator as u128,
            slot_duration.get() as u128,
            slot_activation_coeff.denominator.get() as u128,
            parameters.pooled_fees_window.get() as u128,
        ],
    ))
}

/// `I_max · S_cap · Δt / f` in lowest terms: a block's release in full on a
/// chain capped at `max_supply` whose slots last `slot_duration` seconds and
/// hold a block with probability `slot_activation_coeff`, unless its terms do
/// not fit.
const fn max_emission_per_block(
    rate: ProperU32Fraction,
    max_supply: Value,
    slot_duration: NonZeroU64,
    slot_activation_coeff: NonNegativeU32Ratio,
) -> Option<EmissionRatio> {
    let rate = rate.get();
    let (Some(numerator), Some(denominator)) = (
        product(&[
            max_supply as u128,
            rate.numerator as u128,
            slot_duration.get() as u128,
            slot_activation_coeff.denominator.get() as u128,
        ]),
        product(&[
            rate.denominator.get() as u128,
            SECONDS_PER_YEAR,
            slot_activation_coeff.numerator as u128,
        ]),
    ) else {
        return None;
    };
    let divisor = gcd(numerator, denominator);
    match (
        to_u64(numerator.checked_div(divisor)),
        to_u64(denominator.checked_div(divisor)),
    ) {
        (Some(numerator), Some(denominator)) => match NonZeroU64::new(denominator) {
            Some(denominator) => Some(EmissionRatio {
                numerator,
                denominator,
            }),
            None => None,
        },
        _ => None,
    }
}

/// `value` as a `u64`, if there is one and it fits.
#[expect(
    clippy::cast_possible_truncation,
    reason = "The guard checks that the value fits."
)]
const fn to_u64(value: Option<u128>) -> Option<u64> {
    match value {
        Some(value) if value <= u64::MAX as u128 => Some(value as u64),
        _ => None,
    }
}

/// The product of `factors`, unless it overflows a `u128`.
const fn product(factors: &[u128]) -> Option<u128> {
    let mut product: u128 = 1;
    let mut index = 0;
    while index < factors.len() {
        product = match product.checked_mul(factors[index]) {
            Some(product) => product,
            None => return None,
        };
        index = index.strict_add(1);
    }
    Some(product)
}

/// The product of `numerators` over the product of `denominators`, rounded
/// down, unless a product overflows a `u128` or the denominators multiply to
/// zero.
const fn quotient_of_products(numerators: &[u128], denominators: &[u128]) -> Option<u128> {
    match (product(numerators), product(denominators)) {
        (Some(numerator), Some(denominator)) => numerator.checked_div(denominator),
        _ => None,
    }
}

/// The greatest common divisor of `a` and `b`, zero if both are.
const fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        (a, b) = (b, a.strict_rem(b));
    }
    a
}

#[cfg(test)]
mod tests {
    use std::{
        num::{NonZero, NonZeroU32, NonZeroU64, NonZeroU128, NonZeroUsize},
        sync::Arc,
    };

    use lb_blend_primitives::time::RoundCount;
    use lb_core::{
        era::AcceptedForkDigests,
        mantle::{Value, ops::pow::PowTarget},
        sdp::{MinStake, ServiceParameters, ServiceType},
    };
    use lb_cryptarchia_engine::EpochConfig;
    pub use lb_groth16::ModulusShift;
    use lb_utils::math::{NonNegativeU32Ratio, PositiveU32Ratio, ProperU32Fraction};

    use crate::{
        config::{
            BlendBaseDifficulty, BlendPoWConfig, EmaSmoothing, PoWConfig, PowFeeShare,
            RewardPoWConfig, RewardPoWConfigError, RewardPoWConfigFields, nonce_snapshot,
            stake_distribution_snapshot,
        },
        mantle::sdp::{ServiceRewardsParameters, rewards::blend::RewardsParameters},
        test_utils::{FORK_DIGEST, single_era},
    };

    /// The values of a reward config with claiming disabled, as a deployment
    /// config states them.
    fn disabled_reward_config_fields() -> RewardPoWConfigFields {
        RewardPoWConfigFields {
            minimum_difficulty: ModulusShift::new::<26>(),
            ema_smoothing_factor: 9,
            ema_smoothing_precision: NonZeroU64::new(10).unwrap(),
            target_claims_per_block: NonZeroU64::new(100).unwrap(),
            rate_num: 0,
            rate_den: NonZeroU64::MIN,
            pow_share: 0,
            share_den: NonZeroU64::MIN,
            slot_window: NonZeroU64::new(100).unwrap(),
        }
    }

    /// A reward config with claiming disabled, standing in for a real
    /// deployment config in tests that don't exercise the reward parameters.
    fn disabled_reward_config() -> RewardPoWConfig {
        RewardPoWConfig::try_from(disabled_reward_config_fields()).unwrap()
    }

    #[test]
    fn reward_config_rejects_ema_factor_above_precision() {
        assert_eq!(
            RewardPoWConfig::try_from(RewardPoWConfigFields {
                ema_smoothing_factor: 11,
                ..disabled_reward_config_fields()
            }),
            Err(RewardPoWConfigError::EmaSmoothingFactorNotBelowPrecision {
                factor: 11,
                precision: NonZeroU64::new(10).unwrap(),
            })
        );
    }

    #[test]
    fn reward_config_rejects_ema_factor_equal_to_precision() {
        // F == P leaves P - F at zero, so the reward target floor is undefined.
        assert_eq!(
            RewardPoWConfig::try_from(RewardPoWConfigFields {
                ema_smoothing_factor: 10,
                ..disabled_reward_config_fields()
            }),
            Err(RewardPoWConfigError::EmaSmoothingFactorNotBelowPrecision {
                factor: 10,
                precision: NonZeroU64::new(10).unwrap(),
            })
        );
    }

    #[test]
    fn reward_target_floor() {
        let reward_target_floor = |factor: u64, precision: u64| {
            EmaSmoothing::new(factor, NonZeroU64::new(precision).unwrap())
                .unwrap()
                .reward_target_floor()
                .get()
        };
        // As per spec: ceil(9 / (10-9)).
        assert_eq!(reward_target_floor(9, 10), 9);
        // ceil(7 / (10-7)).
        assert_eq!(reward_target_floor(7, 10), 3);
        // ceil(0 / (10-0)) is 0, so the floor is raised to 1.
        assert_eq!(reward_target_floor(0, 10), 1);
        // The largest factor below the largest precision: P - F is 1.
        assert_eq!(reward_target_floor(u64::MAX - 1, u64::MAX), u64::MAX - 1);
    }

    #[test]
    fn reward_config_rejects_pow_share_above_denominator() {
        assert_eq!(
            RewardPoWConfig::try_from(RewardPoWConfigFields {
                pow_share: 11,
                share_den: NonZeroU64::new(10).unwrap(),
                ..disabled_reward_config_fields()
            }),
            Err(RewardPoWConfigError::PowShareExceedsDenominator {
                pow_share: 11,
                share_den: NonZeroU64::new(10).unwrap(),
            })
        );
    }

    #[test]
    fn reward_config_accepts_pow_share_equal_to_denominator() {
        assert!(
            RewardPoWConfig::try_from(RewardPoWConfigFields {
                pow_share: 10,
                share_den: NonZeroU64::new(10).unwrap(),
                ..disabled_reward_config_fields()
            })
            .is_ok()
        );
    }

    #[test]
    fn pow_fee_share_never_exceeds_the_fees() {
        let share = |pow_share: u64, share_den: u64, fees: Value| {
            PowFeeShare::new(pow_share, NonZeroU64::new(share_den).unwrap())
                .unwrap()
                .of(fees)
        };
        // Rounded down.
        assert_eq!(share(1, 3, 10), 3);
        assert_eq!(share(0, 1, Value::MAX), 0);
        // All the fees, however many: the product is taken past `u64`.
        assert_eq!(share(u64::MAX, u64::MAX, Value::MAX), Value::MAX);
        assert_eq!(share(u64::MAX - 1, u64::MAX, Value::MAX), Value::MAX - 1);
    }

    #[test]
    fn reward_config_rejects_target_cap_not_above_floor() {
        // p / 2^253 is 1, below the floor of 9 that F/P = 9/10 sets.
        assert_eq!(
            RewardPoWConfig::try_from(RewardPoWConfigFields {
                minimum_difficulty: ModulusShift::new::<253>(),
                ..disabled_reward_config_fields()
            }),
            Err(RewardPoWConfigError::TargetCapNotAboveFloor {
                minimum_difficulty: ModulusShift::new::<253>(),
                floor: NonZeroU64::new(9).unwrap(),
            })
        );
    }

    #[test]
    fn reward_config_rejects_claim_rate_scale_overflow() {
        // rate_den * target_claims_per_block would exceed u64::MAX.
        assert_eq!(
            RewardPoWConfig::try_from(RewardPoWConfigFields {
                rate_den: NonZeroU64::MAX,
                target_claims_per_block: NonZeroU64::new(2).unwrap(),
                ..disabled_reward_config_fields()
            }),
            Err(RewardPoWConfigError::ClaimRateScaleOverflow {
                rate_den: NonZeroU64::MAX,
                target_claims_per_block: NonZeroU64::new(2).unwrap(),
            })
        );
    }

    /// `p/2^237` and `p/2^238` lie on either side of `2^16`, 65,536.
    #[test]
    fn the_blend_base_difficulty_is_at_least_2_to_the_16() {
        let smallest = BlendBaseDifficulty::try_from(ModulusShift::new::<237>()).unwrap();
        assert_eq!(PowTarget::from(smallest), PowTarget::from(99_106u64));

        let reason = BlendBaseDifficulty::try_from(ModulusShift::new::<238>()).unwrap_err();
        assert!(
            reason.contains(
                "`BLEND_DIFFICULTY_BASE`, p/2^238 = 49553, must be at least 2^16 and at most p - 1."
            ),
            "{reason}"
        );
    }

    #[test]
    fn deserialize_rejects_invalid_reward_config() {
        // The invariant check runs on deserialization, so an invalid config is
        // rejected at config-load time instead of panicking later. The values
        // are serialized from their plain fields (bypassing validation) to
        // emulate a hand-written deployment config.
        let json = serde_json::to_string(&RewardPoWConfigFields {
            ema_smoothing_factor: 11,
            ..disabled_reward_config_fields()
        })
        .expect("serialize");
        let error = serde_json::from_str::<RewardPoWConfig>(&json)
            .expect_err("invalid reward config must be rejected on deserialization");
        assert!(
            error.to_string().contains("EMA smoothing factor"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn deserialize_accepts_valid_reward_config() {
        let valid = disabled_reward_config();
        let json = serde_json::to_string(&valid).expect("serialize");
        let restored: RewardPoWConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(restored, valid);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "The test spells out a whole ledger config"
    )]
    fn epoch_snapshots() {
        let epoch_config = EpochConfig {
            epoch_stake_distribution_stabilization: NonZero::new(3u8).unwrap(),
            epoch_period_nonce_buffer: NonZero::new(3).unwrap(),
            epoch_period_nonce_stabilization: NonZero::new(4).unwrap(),
        };
        let consensus_config = lb_cryptarchia_engine::Config::new(
            NonZero::new(5).unwrap(),
            lb_cryptarchia_engine::SlotActivationCoeff::new(1, 2.try_into().unwrap()).unwrap(),
            ProperU32Fraction::new(9, 10.try_into().unwrap()).unwrap(),
            12,
            4,
        )
        .unwrap();
        let epoch_length = epoch_config.epoch_length(
            consensus_config.security_param(),
            consensus_config.slot_activation_coeff(),
        );

        let config = super::Config {
            epoch_config,
            consensus_config,
            sdp_config: crate::mantle::sdp::Config {
                service_params: Arc::new(
                    [(
                        ServiceType::BlendNetwork,
                        ServiceParameters {
                            inactivity_period: 2.try_into().unwrap(),
                        },
                    )]
                    .into(),
                ),
                service_rewards_params: ServiceRewardsParameters {
                    blend: RewardsParameters {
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
            execution_market: crate::config::ExecutionMarketConfig {
                max_gas_per_block: crate::config::MaxGasPerBlock::new(3_137_798).unwrap(),
                fee_adjustment_rate: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperU32Fraction::new(9, 10.try_into().unwrap()).unwrap(),
            },
            storage_market: crate::config::StorageMarketConfig {
                max_adjustment_factor: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperU32Fraction::new(1, 2.try_into().unwrap()).unwrap(),
            },
            block_rewards: crate::config::BlockRewardsConfig::new(
                crate::config::BlockRewardsParameters {
                    max_emission_rate: ProperU32Fraction::new(1, 100.try_into().unwrap()).unwrap(),
                    min_emission_rate: NonNegativeU32Ratio::new(0, 1.try_into().unwrap()),
                    stake_target: ProperU32Fraction::new(3, 10.try_into().unwrap()).unwrap(),
                    pooled_fees_target: PositiveU32Ratio::ONE,
                    stake_deviation_weight: PositiveU32Ratio::new(1, 4.try_into().unwrap())
                        .unwrap(),
                    pooled_fees_weight: NonNegativeU32Ratio::new(1, 1.try_into().unwrap()),
                    pooled_fees_window: 120.try_into().unwrap(),
                    blend_share: ProperU32Fraction::new(6, 10.try_into().unwrap()).unwrap(),
                },
                10_000_000_000_000_000_000,
                1.try_into().unwrap(),
                ProperU32Fraction::new(1, 30.try_into().unwrap()).unwrap(),
            )
            .unwrap(),
            gas_profile: crate::cryptarchia::tests::GAS_PROFILE,
            pow_config: PoWConfig {
                blend: BlendPoWConfig {
                    base_difficulty: ModulusShift::new::<19>().try_into().unwrap(),
                    damping_den_offset: 0,
                    damping_num: 1.try_into().unwrap(),
                    max_step: 1.try_into().unwrap(),
                    target_transactions_per_block: 1.try_into().unwrap(),
                },
                reward: disabled_reward_config(),
            },
            accepted_fork_digests: AcceptedForkDigests::new(vec![FORK_DIGEST]),
        };
        assert_eq!(config.epoch_length(), 100);
        let eras = single_era(config);
        let epoch_1 = NonZeroU32::new(1).unwrap();
        let epoch_2 = NonZeroU32::new(2).unwrap();
        assert_eq!(nonce_snapshot(&eras, epoch_1), 60.into());
        assert_eq!(nonce_snapshot(&eras, epoch_2), 160.into());
        assert_eq!(
            stake_distribution_snapshot(&eras, 1.try_into().unwrap()),
            0.into()
        );
        assert_eq!(
            stake_distribution_snapshot(&eras, 2.try_into().unwrap()),
            100.into()
        );
    }

    fn epoch_zero_test_config() -> super::Config {
        let epoch_config = EpochConfig {
            epoch_stake_distribution_stabilization: NonZero::new(3u8).unwrap(),
            epoch_period_nonce_buffer: NonZero::new(3).unwrap(),
            epoch_period_nonce_stabilization: NonZero::new(4).unwrap(),
        };
        let consensus_config = lb_cryptarchia_engine::Config::new(
            NonZero::new(5).unwrap(),
            lb_cryptarchia_engine::SlotActivationCoeff::new(1, 2.try_into().unwrap()).unwrap(),
            ProperU32Fraction::new(9, 10.try_into().unwrap()).unwrap(),
            12,
            4,
        )
        .unwrap();
        let epoch_length = epoch_config.epoch_length(
            consensus_config.security_param(),
            consensus_config.slot_activation_coeff(),
        );
        super::Config {
            epoch_config,
            consensus_config,
            sdp_config: crate::mantle::sdp::Config {
                service_params: Arc::new(
                    [(
                        ServiceType::BlendNetwork,
                        ServiceParameters {
                            inactivity_period: 2.try_into().unwrap(),
                        },
                    )]
                    .into(),
                ),
                service_rewards_params: ServiceRewardsParameters {
                    blend: RewardsParameters {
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
            execution_market: crate::config::ExecutionMarketConfig {
                max_gas_per_block: crate::config::MaxGasPerBlock::new(3_137_798).unwrap(),
                fee_adjustment_rate: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperU32Fraction::new(9, 10.try_into().unwrap()).unwrap(),
            },
            storage_market: crate::config::StorageMarketConfig {
                max_adjustment_factor: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperU32Fraction::new(1, 2.try_into().unwrap()).unwrap(),
            },
            block_rewards: crate::config::BlockRewardsConfig::new(
                crate::config::BlockRewardsParameters {
                    max_emission_rate: ProperU32Fraction::new(1, 100.try_into().unwrap()).unwrap(),
                    min_emission_rate: NonNegativeU32Ratio::new(0, 1.try_into().unwrap()),
                    stake_target: ProperU32Fraction::new(3, 10.try_into().unwrap()).unwrap(),
                    pooled_fees_target: PositiveU32Ratio::ONE,
                    stake_deviation_weight: PositiveU32Ratio::new(1, 4.try_into().unwrap())
                        .unwrap(),
                    pooled_fees_weight: NonNegativeU32Ratio::new(1, 1.try_into().unwrap()),
                    pooled_fees_window: 120.try_into().unwrap(),
                    blend_share: ProperU32Fraction::new(6, 10.try_into().unwrap()).unwrap(),
                },
                10_000_000_000_000_000_000,
                1.try_into().unwrap(),
                ProperU32Fraction::new(1, 30.try_into().unwrap()).unwrap(),
            )
            .unwrap(),
            gas_profile: crate::cryptarchia::tests::GAS_PROFILE,
            pow_config: PoWConfig {
                blend: BlendPoWConfig {
                    base_difficulty: ModulusShift::new::<19>().try_into().unwrap(),
                    damping_den_offset: 0,
                    damping_num: 1.try_into().unwrap(),
                    max_step: 1.try_into().unwrap(),
                    target_transactions_per_block: 1.try_into().unwrap(),
                },
                reward: disabled_reward_config(),
            },
            accepted_fork_digests: AcceptedForkDigests::new(vec![FORK_DIGEST]),
        }
    }

    #[test]
    fn expected_blocks_per_epoch_is_ten_k() {
        // k = 5 and f = 1/2, so the epoch spans 100 slots and half of them are
        // expected to carry a block — the `10k` the payout rate assumes.
        let config = epoch_zero_test_config();
        assert_eq!(config.epoch_length(), 100);
        assert_eq!(
            config.expected_blocks_per_epoch(),
            NonZeroU64::new(50).unwrap()
        );
        assert_eq!(
            u64::from(config.expected_blocks_per_epoch()),
            10 * u64::from(config.consensus_config.security_param().get())
        );
    }

    #[test]
    fn claim_rate_denominator_folds_in_the_derived_block_count() {
        let mut config = epoch_zero_test_config();
        config.pow_config.reward = RewardPoWConfig::try_from(RewardPoWConfigFields {
            rate_den: NonZeroU64::new(10).unwrap(),
            target_claims_per_block: NonZeroU64::new(3).unwrap(),
            ..disabled_reward_config_fields()
        })
        .unwrap();
        // rate_den * target_claims_per_block * expected_blocks_per_epoch.
        assert_eq!(
            config.claim_rate_denominator(),
            NonZeroU128::new(10 * 3 * 50).unwrap()
        );
    }

    #[test]
    fn slot_to_epoch() {
        let epoch_config = EpochConfig {
            epoch_stake_distribution_stabilization: NonZero::new(3u8).unwrap(),
            epoch_period_nonce_buffer: NonZero::new(3).unwrap(),
            epoch_period_nonce_stabilization: NonZero::new(4).unwrap(),
        };
        let consensus_config = lb_cryptarchia_engine::Config::new(
            NonZero::new(5).unwrap(),
            lb_cryptarchia_engine::SlotActivationCoeff::new(1, 2.try_into().unwrap()).unwrap(),
            ProperU32Fraction::new(9, 10.try_into().unwrap()).unwrap(),
            12,
            4,
        )
        .unwrap();
        let epoch_length = epoch_config.epoch_length(
            consensus_config.security_param(),
            consensus_config.slot_activation_coeff(),
        );

        let config = super::Config {
            epoch_config,
            consensus_config,
            sdp_config: crate::mantle::sdp::Config {
                service_params: Arc::new(
                    [(
                        ServiceType::BlendNetwork,
                        ServiceParameters {
                            inactivity_period: 2.try_into().unwrap(),
                        },
                    )]
                    .into(),
                ),
                service_rewards_params: ServiceRewardsParameters {
                    blend: RewardsParameters {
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
            execution_market: crate::config::ExecutionMarketConfig {
                max_gas_per_block: crate::config::MaxGasPerBlock::new(3_137_798).unwrap(),
                fee_adjustment_rate: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperU32Fraction::new(9, 10.try_into().unwrap()).unwrap(),
            },
            storage_market: crate::config::StorageMarketConfig {
                max_adjustment_factor: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperU32Fraction::new(1, 2.try_into().unwrap()).unwrap(),
            },
            block_rewards: crate::config::BlockRewardsConfig::new(
                crate::config::BlockRewardsParameters {
                    max_emission_rate: ProperU32Fraction::new(1, 100.try_into().unwrap()).unwrap(),
                    min_emission_rate: NonNegativeU32Ratio::new(0, 1.try_into().unwrap()),
                    stake_target: ProperU32Fraction::new(3, 10.try_into().unwrap()).unwrap(),
                    pooled_fees_target: PositiveU32Ratio::ONE,
                    stake_deviation_weight: PositiveU32Ratio::new(1, 4.try_into().unwrap())
                        .unwrap(),
                    pooled_fees_weight: NonNegativeU32Ratio::new(1, 1.try_into().unwrap()),
                    pooled_fees_window: 120.try_into().unwrap(),
                    blend_share: ProperU32Fraction::new(6, 10.try_into().unwrap()).unwrap(),
                },
                10_000_000_000_000_000_000,
                1.try_into().unwrap(),
                ProperU32Fraction::new(1, 30.try_into().unwrap()).unwrap(),
            )
            .unwrap(),
            gas_profile: crate::cryptarchia::tests::GAS_PROFILE,
            pow_config: PoWConfig {
                blend: BlendPoWConfig {
                    base_difficulty: ModulusShift::new::<19>().try_into().unwrap(),
                    damping_den_offset: 0,
                    damping_num: 1.try_into().unwrap(),
                    max_step: 1.try_into().unwrap(),
                    target_transactions_per_block: 1.try_into().unwrap(),
                },
                reward: disabled_reward_config(),
            },
            accepted_fork_digests: AcceptedForkDigests::new(vec![FORK_DIGEST]),
        };
        let eras = single_era(config);
        assert_eq!(eras.epoch_for_slot(1.into()), 0);
        assert_eq!(eras.epoch_for_slot(100.into()), 1);
        assert_eq!(eras.epoch_for_slot(101.into()), 1);
        assert_eq!(eras.epoch_for_slot(200.into()), 2);
    }
}
