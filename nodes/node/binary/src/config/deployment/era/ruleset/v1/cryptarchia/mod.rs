use core::num::{NonZero, NonZeroU16, NonZeroU32, NonZeroU64};

use lb_binary_codec::canonical::BinaryEncode;
use lb_core::{
    block::{Block, BlockLimits, BlockNumber, Proposal},
    mantle::{
        gas::{Gas, GasProfile},
        ops::pow::PowTarget,
    },
    sdp::{InactivityPeriod, MinStake, ServiceType},
};
use lb_cryptarchia_engine::{
    Config as ConsensusConfig, SlotActivationCoeff, average_slots_for_blocks, base_period_length,
};
use lb_groth16::ModulusShift;
use lb_libp2p::cryptarchia_sync::max_blocks_response_size;
use lb_pow_service::single_claim_tx_size;
use lb_utils::{
    math::{NonNegativeU32Ratio, PositiveU32Ratio},
    net::MAX_WIRE_MESSAGE_SIZE,
};
use lb_wallet_service::SPEND_ROOT_DEPTH;
use serde::{Deserialize, Serialize};

use crate::{
    ValidatedTx,
    config::deployment::{InvalidDeployment, ensure},
};

pub(crate) mod codec;

#[derive(Serialize, Deserialize, Debug, Clone, BinaryEncode)]
pub struct Settings {
    pub epoch_config: EpochConfig,
    pub security_param: NonZeroU32,
    pub slot_activation_coeff: SlotActivationCoeff,
    pub learning_rate: LearningRate,
    /// `W`, the uncle reference window in expected block-intervals.
    pub uncle_reference_window_in_block: u32,
    /// The most uncles a block may reference.
    pub max_uncles: u8,
    /// The most transactions a block may hold: at least one, or no block of
    /// the era could carry any.
    pub max_transactions: NonZeroU16,
    /// The most bytes a block's transactions may take in their canonical
    /// encoding.
    pub max_transactions_size: u32,
    /// `ROOT_WINDOW`: how many blocks a commitment root stays referenceable
    /// once a block supersedes it.
    pub root_window: BlockNumber,
    /// `WITHDRAW_DELAY`: the slots between a channel withdrawal and its
    /// release.
    pub channel_withdraw_delay: NonZeroU64,
    pub sdp_config: SdpConfig,
    pub pow_config: PoWConfig,
    pub execution_market: ExecutionMarketConfig,
    pub storage_market: StorageMarketConfig,
    pub block_rewards: BlockRewardsParameters,
    pub gas_profile: GasProfile,
}

impl Settings {
    /// Checks the cryptarchia settings of an era, alone and against those of
    /// the era before it, `previous`, if there is one, refusing the first value
    /// found invalid, and gives the size of the body of the era's Blend
    /// payloads: its largest proposal, which the checks fit in one.
    pub(super) fn validate(&self, previous: Option<&Self>) -> Result<u16, InvalidDeployment> {
        // Before anything reads the epoch length, which it expects to fit.
        self.validate_epoch_length()?;
        // Refuses a Genesis density window without slots now rather than at
        // the first fork choice, which measures block density over it.
        let consensus_config = self.consensus_config()?;

        let window = self.uncle_reference_window_in_block;
        let widest = self.widest_uncle_reference_window();
        ensure!(
            window <= widest,
            "The uncle reference window of {window} blocks is wider than ⌊0.6k⌋, {widest} blocks."
        );
        // While the latest immutable block still lies in the previous era, an
        // uncle's parent must not lie below it.
        if let Some(previous) = previous {
            let window = consensus_config.uncle_reference_window_in_slot();
            let finalization_window = previous.consensus_config()?.slot_security_param().get();
            ensure!(
                u128::from(window) * 5 <= u128::from(finalization_window),
                "The uncle reference window of {window} slots is wider than a fifth of the \
                 previous era's finalization window, {finalization_window} slots."
            );
        }

        let blend_payload_body_size = self.validate_sizes()?;
        self.validate_root_window()?;

        // A cost above what a block may consume could never be paid, by the
        // protocol's own Operations (reward claims, SDP activity) included.
        let max_gas_per_block = Gas::from(self.execution_market.max_gas_per_block);
        let GasProfile {
            transfer,
            channel_config,
            channel_inscribe,
            channel_deposit,
            channel_withdraw,
            sdp_declare,
            sdp_withdraw,
            sdp_active,
            claim_pow_reward,
            kilobyte,
            note_set,
            proof,
            root,
            buffered,
            nullifier,
            commitment,
            signature,
            user_step,
        } = self.gas_profile;
        for (operation, gas) in [
            ("a transfer", transfer),
            ("a channel configuration", channel_config),
            ("a channel inscription", channel_inscribe),
            ("a channel deposit", channel_deposit),
            ("a channel withdrawal", channel_withdraw),
            ("an SDP declaration", sdp_declare),
            ("an SDP withdrawal", sdp_withdraw),
            ("an SDP activity", sdp_active),
            ("a PoW reward claim", claim_pow_reward),
            ("a kilobyte of a transaction", kilobyte),
            ("a note set a transaction changes", note_set),
            ("a spend proof", proof),
            ("a commitment root extension", root),
            ("a buffered commitment a root extends over", buffered),
            ("a nullifier", nullifier),
            ("a commitment", commitment),
            ("a signature check", signature),
            ("a user step", user_step),
        ] {
            ensure!(
                gas <= max_gas_per_block,
                "The execution gas of {operation}, {}, exceeds the {} a block may consume, so no \
                 block could include it.",
                gas.into_inner(),
                max_gas_per_block.into_inner()
            );
        }

        let BlendPoWConfig {
            base_difficulty,
            damping_num,
            damping_den_offset,
            ..
        } = self.pow_config.blend;
        ensure!(
            damping_num
                .checked_add(damping_den_offset)
                .is_some_and(|damping_den| damping_den.get() <= MAX_BLEND_DAMPING_DEN),
            "The Blend PoW damping denominator `BLEND_DAMPING_DEN`, {damping_num} + \
             {damping_den_offset}, must be at most {MAX_BLEND_DAMPING_DEN}."
        );
        let base = PowTarget::from(base_difficulty);
        ensure!(
            base >= PowTarget::from(MIN_BLEND_DIFFICULTY_BASE),
            "The Blend PoW base difficulty `BLEND_DIFFICULTY_BASE`, {base_difficulty} = {base}, \
             must be at least 2^16 and at most p - 1."
        );
        self.validate_emission_rates()?;
        Ok(blend_payload_body_size)
    }

    /// Checks that the minimum emission rate is below the maximum. Otherwise
    /// the reserve releases its maximum at every stake up to the stake
    /// target, and the pool pays nothing there.
    fn validate_emission_rates(&self) -> Result<(), InvalidDeployment> {
        let NonNegativeU32Ratio {
            numerator: min_numerator,
            denominator: min_denominator,
        } = self.block_rewards.min_emission_rate;
        let NonNegativeU32Ratio {
            numerator: max_numerator,
            denominator: max_denominator,
        } = self.block_rewards.max_emission_rate.get();
        ensure!(
            u64::from(min_numerator) * u64::from(max_denominator.get())
                < u64::from(max_numerator) * u64::from(min_denominator.get()),
            "The minimum emission rate `I_min`, {min_numerator}/{min_denominator}, must be below \
             the maximum emission rate `I_max`, {max_numerator}/{max_denominator}."
        );
        Ok(())
    }

    /// Checks that an epoch of the era spans fewer than `2^64` slots: its
    /// length, the slots before its snapshot, and the finalization window then
    /// all fit a `u64`.
    fn validate_epoch_length(&self) -> Result<(), InvalidDeployment> {
        let epoch_config = lb_cryptarchia_engine::EpochConfig::from(self.epoch_config);
        if epoch_config
            .try_epoch_length(self.security_param, self.slot_activation_coeff)
            .is_some()
        {
            return Ok(());
        }
        let base_periods = epoch_config.base_periods();
        let base_period = base_period_length(self.security_param, self.slot_activation_coeff);
        let NonNegativeU32Ratio {
            numerator,
            denominator,
        } = self.slot_activation_coeff.ratio();
        Err(InvalidDeployment::new(format!(
            "The epoch length of {} slots must be below 2^64. It is {base_periods}·⌊k/f⌋ at k = \
             {} and f = {numerator}/{denominator}.",
            u128::from(base_periods.get()) * u128::from(base_period.get()),
            self.security_param
        )))
    }

    /// Checks that a transaction of the next block can still reference the root
    /// a wallet spends against, `SPEND_ROOT_DEPTH` blocks below its tip.
    fn validate_root_window(&self) -> Result<(), InvalidDeployment> {
        ensure!(
            self.root_window > SPEND_ROOT_DEPTH as BlockNumber,
            "The root window of {} blocks does not reach the root {SPEND_ROOT_DEPTH} blocks below \
             the tip that a wallet spends against.",
            self.root_window
        );
        Ok(())
    }

    /// Checks that the era's largest proposal fits a Blend payload and its
    /// largest block a chain sync message, and that a `PoW` reward claim fits
    /// both a payload and a block, and gives the size of that payload's body.
    fn validate_sizes(&self) -> Result<u16, InvalidDeployment> {
        // Blend pads every message of the era to its largest proposal, in a
        // payload whose size is a `u16`, and publishes reward claims in it.
        let max_proposal_size = self.max_proposal_size();
        let payload_body_size = u16::try_from(max_proposal_size).map_err(|_| {
            InvalidDeployment::new(format!(
                "The largest block proposal of the era, {max_proposal_size} bytes with {} uncles \
                 and {} transactions, does not fit a Blend payload of at most {} bytes.",
                self.max_uncles,
                self.max_transactions,
                u16::MAX
            ))
        })?;
        let claim_size = single_claim_tx_size();
        ensure!(
            claim_size <= usize::from(payload_body_size),
            "A Blend payload of {payload_body_size} bytes, the era's largest proposal, cannot \
             carry a PoW reward claim of {claim_size} bytes."
        );
        ensure!(
            claim_size <= self.max_transactions_size as usize,
            "A block whose transactions take at most {} bytes cannot carry a PoW reward claim of \
             {claim_size} bytes.",
            self.max_transactions_size
        );

        // A node syncs the era's blocks one per chain sync message.
        let max_block_size = self.max_block_size();
        ensure!(
            max_blocks_response_size(max_block_size) <= MAX_WIRE_MESSAGE_SIZE,
            "The largest block of the era, {max_block_size} bytes with {} uncles and {} bytes of \
             transactions, does not fit a chain sync message of at most {MAX_WIRE_MESSAGE_SIZE} \
             bytes.",
            self.max_uncles,
            self.max_transactions_size
        );
        Ok(payload_body_size)
    }

    /// `⌊0.6k⌋`: the widest uncle reference window `W` the era allows, in
    /// blocks, whose `W·f⁻¹` slots then span about a fifth of the slots a block
    /// takes to become immutable, so the parent of any uncle a block references
    /// stays above the latest immutable block.
    #[must_use]
    pub const fn widest_uncle_reference_window(&self) -> u32 {
        // `⌊3k/5⌋`, as `3⌊k/5⌋ + ⌊3(k mod 5)/5⌋`, which `3k` overflowing cannot
        // break.
        let k = self.security_param.get();
        k / 5 * 3 + k % 5 * 3 / 5
    }

    /// `L`, the slots of each epoch of the era: its base periods times
    /// `⌊k/f⌋`.
    #[must_use]
    pub fn slots_per_epoch(&self) -> NonZeroU64 {
        lb_cryptarchia_engine::EpochConfig::from(self.epoch_config)
            .epoch_length(self.security_param, self.slot_activation_coeff)
    }

    /// `⌊1/f⌋`, the slots in which a block is expected.
    #[must_use]
    pub fn average_slots_per_block(&self) -> u64 {
        average_slots_for_blocks(NonZeroU32::MIN, self.slot_activation_coeff).get()
    }

    /// The most uncles, transactions and transaction bytes a block of the era
    /// may hold.
    #[must_use]
    pub const fn block_limits(&self) -> BlockLimits {
        BlockLimits {
            max_uncles: self.max_uncles,
            max_transactions: self.max_transactions.get(),
            max_transactions_size: self.max_transactions_size as usize,
        }
    }

    /// The most bytes of data an Operation of the era may carry, an inscription
    /// or a deposit's metadata: seven eighths of what a block's transactions
    /// may, leaving room for the rest of its transaction.
    #[must_use]
    pub const fn max_op_data_size(&self) -> u32 {
        // `⌊7x/8⌋`, without the product overflowing.
        self.max_transactions_size - self.max_transactions_size.div_ceil(8)
    }

    /// The size of the largest block of the era: one that references as many
    /// uncles as the era allows, with transactions taking all the bytes it
    /// allows them.
    #[must_use]
    pub const fn max_block_size(&self) -> usize {
        Block::<ValidatedTx>::max_encoded_size(self.block_limits())
    }

    /// The size of the largest block proposal of the era: one that references
    /// as many uncles and transactions as the era allows.
    #[must_use]
    pub const fn max_proposal_size(&self) -> usize {
        Proposal::max_encoded_size(self.block_limits())
    }

    /// The era's consensus config, unless its Genesis density window, `s_gen
    /// = ⌊k/4f⌋`, holds no slot.
    pub fn consensus_config(&self) -> Result<ConsensusConfig, InvalidDeployment> {
        ConsensusConfig::new(
            self.security_param,
            self.slot_activation_coeff,
            self.learning_rate.get(),
            self.uncle_reference_window_in_block,
            self.max_uncles,
        )
        .map_err(|error| InvalidDeployment::new(error.to_string()))
    }
}

/// `β`, the learning rate of the total stake inference: the share of each
/// correction to the estimate that it applies.
///
/// Above 0, so that the inference can change the estimate, and at most 2, the
/// largest learning rate the stability condition of its analysis holds for at
/// every `f`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, BinaryEncode)]
#[serde(try_from = "NonNegativeU32Ratio", into = "NonNegativeU32Ratio")]
pub struct LearningRate(PositiveU32Ratio);

impl LearningRate {
    /// `numerator / denominator`, if it lies above 0 and at most 2.
    #[must_use]
    pub const fn new(numerator: u32, denominator: NonZeroU32) -> Option<Self> {
        // In a `u64`: twice a denominator near `u32::MAX` does not fit a `u32`.
        if numerator as u64 > 2 * denominator.get() as u64 {
            return None;
        }
        match PositiveU32Ratio::new(numerator, denominator) {
            Some(rate) => Some(Self(rate)),
            None => None,
        }
    }

    #[must_use]
    pub const fn get(self) -> PositiveU32Ratio {
        self.0
    }
}

impl TryFrom<NonNegativeU32Ratio> for LearningRate {
    type Error = String;

    fn try_from(rate: NonNegativeU32Ratio) -> Result<Self, Self::Error> {
        let NonNegativeU32Ratio {
            numerator,
            denominator,
        } = rate;
        Self::new(numerator, denominator).ok_or_else(|| {
            format!("The learning rate {numerator}/{denominator} must be above 0 and at most 2.")
        })
    }
}

impl From<LearningRate> for NonNegativeU32Ratio {
    fn from(rate: LearningRate) -> Self {
        rate.0.get()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, BinaryEncode)]
pub struct EpochConfig {
    // The stake distribution is always taken at the beginning of the previous epoch.
    // This parameters controls how many slots to wait for it to be stabilized
    // The value is computed as epoch_stake_distribution_stabilization * int(floor(k / f))
    pub epoch_stake_distribution_stabilization: NonZero<u8>,
    // This parameter controls how many slots we wait after the stake distribution
    // snapshot has stabilized to take the nonce snapshot.
    pub epoch_period_nonce_buffer: NonZero<u8>,
    // This parameter controls how many slots we wait for the nonce snapshot to be considered
    // stabilized
    pub epoch_period_nonce_stabilization: NonZero<u8>,
}

impl From<EpochConfig> for lb_cryptarchia_engine::EpochConfig {
    fn from(
        EpochConfig {
            epoch_stake_distribution_stabilization,
            epoch_period_nonce_buffer,
            epoch_period_nonce_stabilization,
        }: EpochConfig,
    ) -> Self {
        Self {
            epoch_stake_distribution_stabilization,
            epoch_period_nonce_buffer,
            epoch_period_nonce_stabilization,
        }
    }
}

// The same as `lb_ledger::mantle::sdp::Config`, minus the
// `service_rewards_params` values, which are taken from the Blend deployment
// config instead.
#[derive(Serialize, Deserialize, Debug, Clone, BinaryEncode)]
pub struct SdpConfig {
    /// The parameters of each service type, at the position of the byte the
    /// type encodes as, which is the order of [`ServiceType::VARIANTS`].
    pub service_params: [ServiceParameters; ServiceType::VARIANTS.len()],
    pub min_stake: MinStake,
}

impl SdpConfig {
    /// Each service type, with its parameters.
    pub fn service_params_by_type(
        &self,
    ) -> impl Iterator<Item = (ServiceType, &ServiceParameters)> {
        ServiceType::VARIANTS.into_iter().zip(&self.service_params)
    }
}

// The same as `lb_core::sdp::ServiceParameters`.
#[derive(Serialize, Deserialize, Debug, Clone, BinaryEncode)]
pub struct ServiceParameters {
    pub inactivity_period: InactivityPeriod,
}

// The same as `lb_ledger::config::PoWConfig`.
#[derive(Serialize, Deserialize, Debug, Clone, BinaryEncode)]
pub struct PoWConfig {
    pub blend: BlendPoWConfig,
    pub reward: RewardPoWConfig,
}

#[derive(Serialize, Deserialize, Debug, Clone, BinaryEncode)]
pub struct BlendPoWConfig {
    pub base_difficulty: ModulusShift,
    pub target_transactions_per_block: NonZeroU64,
    pub max_step: NonZeroU64,
    pub damping_num: NonZeroU32,
    pub damping_den_offset: u32,
}

/// The largest `BLEND_DAMPING_DEN`, here `damping_num + damping_den_offset`.
///
/// `BLEND_DAMPING_NUM` must be at least 1, and `BLEND_DAMPING_DEN` at least
/// `BLEND_DAMPING_NUM` and at most 4: the field types hold the first two
/// bounds. The Blend update raises the base difficulty to the power
/// `BLEND_DAMPING_DEN`, which no bound would let reach `2^32`.
const MAX_BLEND_DAMPING_DEN: u32 = 4;

/// The smallest `BLEND_DIFFICULTY_BASE`, which must be at least `2^16` and at
/// most `p - 1`: a [`ModulusShift`] holds the upper bound.
///
/// A block holds fewer than `2^16` transactions, as
/// [`Settings::max_transactions`] is a `u16`, and
/// `target_transactions_per_block` is at least 1, so the load ratio is below
/// `2^16`. With the damping exponent at most 1, the target before the clamp is
/// then at least 1. With a smaller base and a damping exponent of 1, a load
/// ratio above the base gives a target of 0 before the clamp, and a run of such
/// epochs can drive the Blend difficulty to 0, where the clamp keeps it.
const MIN_BLEND_DIFFICULTY_BASE: u64 = 1 << 16;

// The reward and market parameters are used verbatim, so the ledger types are
// reused directly: deserializing the deployment config runs their invariant
// checks, rejecting an invalid config at load time. `RewardPoWConfig::new` and
// the types of its fields check the reward parameters; the markets' field types
// refuse a rate outside (0, 1) and a gas limit without a target.
pub use lb_ledger::config::{
    BlockRewardsParameters, EmaSmoothing, ExecutionMarketConfig, MaxGasPerBlock, PowFeeShare,
    RewardPoWConfig, StorageMarketConfig,
};
