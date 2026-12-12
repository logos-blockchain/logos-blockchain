use core::{
    num::{NonZero, NonZeroU16, NonZeroU32, NonZeroU64, NonZeroU128},
    ops::Deref,
};

use lb_binary_codec::canonical::BinaryEncode;
use lb_core::{
    block::{Block, BlockLimits, BlockNumber, Proposal},
    mantle::gas::{Gas, GasProfile},
    sdp::{InactivityPeriod, MinStake, ServiceType},
};
use lb_cryptarchia_engine::{
    Config as ConsensusConfig, average_slots_for_blocks, base_period_length,
    expected_blocks_per_epoch, genesis_density_window, time::epoch_length,
};
use lb_groth16::ModulusShift;
use lb_ledger::cryptarchia::STAKE_INFERENCE_PRECISION;
use lb_libp2p::cryptarchia_sync::max_blocks_response_size;
use lb_pow_service::single_claim_tx_size;
use lb_utils::{
    math::{NonNegativeF64, NonNegativeRatio, ProperFraction},
    net::MAX_WIRE_MESSAGE_SIZE,
};
use lb_wallet_service::SPEND_ROOT_DEPTH;
use serde::{Deserialize, Serialize};
use strum::{EnumCount as _, IntoEnumIterator as _};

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
    pub learning_rate: NonNegativeF64,
    /// `W`, the uncle reference window in expected block-intervals.
    pub uncle_reference_window_in_block: NonZeroU32,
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
    /// found invalid.
    pub(super) fn validate(&self, previous: Option<&Self>) -> Result<(), InvalidDeployment> {
        // Now rather than at the first fork choice, which measures block
        // density over these slots.
        let (security_param, slot_activation_coeff) =
            (self.security_param, self.slot_activation_coeff.get());
        ensure!(
            genesis_density_window(security_param, slot_activation_coeff) > 0,
            "The Genesis density window `s_gen = ⌊k/4f⌋` holds no slot at k = {security_param} \
             and f = {}/{}.",
            slot_activation_coeff.numerator,
            slot_activation_coeff.denominator
        );

        // Otherwise the uncle of a valid entry can be won under an epoch state
        // other than that of the chain that references it.
        let window = self.uncle_reference_window_in_slot();
        let finalization = self.lottery_constants_finalization_slots();
        ensure!(
            window <= finalization,
            "The uncle reference window of {window} slots is longer than the era's Lottery \
             Constants Finalization phase, {finalization} slots."
        );
        if let Some(previous) = previous {
            let previous_finalization = previous.lottery_constants_finalization_slots();
            ensure!(
                window <= previous_finalization,
                "The uncle reference window of {window} slots is longer than the previous era's \
                 Lottery Constants Finalization phase, {previous_finalization} slots."
            );
        }

        self.validate_sizes()?;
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
            damping_num,
            damping_den_offset,
            ..
        } = self.pow_config.blend;
        ensure!(
            damping_num.checked_add(damping_den_offset).is_some(),
            "The denominator of the Blend PoW damping exponent, {damping_num} + \
             {damping_den_offset}, must fit in a u32."
        );
        self.pow_config.reward.validate().map_err(|error| {
            InvalidDeployment::new(format!("Invalid PoW reward parameters: {error}."))
        })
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
    /// both a payload and a block.
    fn validate_sizes(&self) -> Result<(), InvalidDeployment> {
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
            claim_size <= u64::from(payload_body_size),
            "A Blend payload of {payload_body_size} bytes, the era's largest proposal, cannot \
             carry a PoW reward claim of {claim_size} bytes."
        );
        ensure!(
            claim_size <= u64::from(self.max_transactions_size),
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
        Ok(())
    }

    /// `⌊W·f⁻¹⌋`: the uncle reference window of the era, in slots.
    #[must_use]
    pub fn uncle_reference_window_in_slot(&self) -> u64 {
        self.consensus_config().uncle_reference_window_in_slot()
    }

    /// The length in slots of the Lottery Constants Finalization phase, the
    /// last phase of the era's epochs.
    #[must_use]
    pub const fn lottery_constants_finalization_slots(&self) -> u64 {
        self.epoch_config.epoch_period_nonce_stabilization.get() as u64
            * base_period_length(self.security_param, self.slot_activation_coeff.get()).get()
    }

    /// The widest uncle reference window `W` the era's own Lottery Constants
    /// Finalization phase allows, in blocks: the largest `W` with `⌊W·f⁻¹⌋`
    /// at most the length of that phase.
    #[must_use]
    pub fn widest_uncle_reference_window(&self) -> u32 {
        let NonNegativeRatio {
            numerator,
            denominator,
        } = self.slot_activation_coeff.get().get();
        // `⌊W·d/n⌋ ≤ L` holds exactly when `W·d ≤ (L + 1)·n − 1`.
        let finalization = u128::from(self.lottery_constants_finalization_slots());
        let widest =
            ((finalization + 1) * u128::from(numerator) - 1) / NonZeroU128::from(denominator);
        u32::try_from(widest).unwrap_or(u32::MAX)
    }

    #[must_use]
    pub const fn slots_per_epoch(&self) -> u64 {
        epoch_length(
            self.epoch_config.epoch_stake_distribution_stabilization,
            self.epoch_config.epoch_period_nonce_buffer,
            self.epoch_config.epoch_period_nonce_stabilization,
            base_period_length(self.security_param, self.slot_activation_coeff.get()),
        )
    }

    #[must_use]
    pub const fn average_slots_per_block(&self) -> u64 {
        average_slots_for_blocks(
            NonZero::<u32>::new(1).expect("must be non-zero"),
            self.slot_activation_coeff.get(),
        )
        .get()
    }

    /// `N_b`: the number of blocks an epoch is expected to produce, derived
    /// from the schedule rather than configured. The `PoW` payout rate is
    /// denominated in it — see `lb_ledger::config::Config`.
    #[must_use]
    pub const fn expected_blocks_per_epoch(&self) -> NonZeroU64 {
        expected_blocks_per_epoch(self.slots_per_epoch(), self.slot_activation_coeff.get())
    }

    /// The most uncles, transactions and transaction bytes a block of the era
    /// may hold.
    #[must_use]
    pub const fn block_limits(&self) -> BlockLimits {
        BlockLimits {
            max_uncles: self.max_uncles,
            max_transactions: self.max_transactions.get(),
            max_transactions_size: self.max_transactions_size,
        }
    }

    /// The most bytes of data an Operation of the era may carry, an inscription
    /// or a deposit's metadata: seven eighths of what a block's transactions
    /// may, leaving room for the rest of its transaction.
    #[must_use]
    pub const fn max_op_data_size(&self) -> u32 {
        (self.max_transactions_size as u64 * 7 / 8) as u32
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

    #[must_use]
    pub fn consensus_config(&self) -> ConsensusConfig {
        ConsensusConfig::new(
            self.security_param,
            self.slot_activation_coeff.get(),
            self.learning_rate,
            self.uncle_reference_window_in_block,
            self.max_uncles,
        )
    }
}

/// `f`, the slot activation coefficient.
///
/// Below 1, so that the lottery's `ln(1 - f)` is finite, and at least the
/// inverse of the precision the total stake inference measures it with, so that
/// the expected density it divides by is not zero.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, BinaryEncode)]
#[serde(try_from = "NonNegativeRatio", into = "NonNegativeRatio")]
pub struct SlotActivationCoeff(ProperFraction);

impl SlotActivationCoeff {
    #[must_use]
    pub const fn get(self) -> ProperFraction {
        self.0
    }
}

impl Deref for SlotActivationCoeff {
    type Target = ProperFraction;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl TryFrom<NonNegativeRatio> for SlotActivationCoeff {
    type Error = String;

    fn try_from(coeff: NonNegativeRatio) -> Result<Self, Self::Error> {
        let NonNegativeRatio {
            numerator,
            denominator,
        } = coeff;
        match ProperFraction::new(numerator, denominator) {
            Some(fraction)
                if (coeff.as_f64() * STAKE_INFERENCE_PRECISION as f64).trunc() >= 1.0 =>
            {
                Ok(Self(fraction))
            }
            _ => Err(format!(
                "The slot activation coefficient {numerator}/{denominator} must be below 1, and \
                 at least 1/{STAKE_INFERENCE_PRECISION}, the precision the total stake \
                 inference measures it with."
            )),
        }
    }
}

impl From<SlotActivationCoeff> for NonNegativeRatio {
    fn from(coeff: SlotActivationCoeff) -> Self {
        coeff.0.get()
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

// The same as `lb_ledger::mantle::sdp::Config`, minus the
// `service_rewards_params` values, which are taken from the Blend deployment
// config instead.
#[derive(Serialize, Deserialize, Debug, Clone, BinaryEncode)]
pub struct SdpConfig {
    /// The parameters of each service type, at the position of the byte the
    /// type encodes as, which is the order [`ServiceType`] declares them in.
    pub service_params: [ServiceParameters; ServiceType::COUNT],
    pub min_stake: MinStake,
}

impl SdpConfig {
    /// Each service type, with its parameters.
    pub fn service_params_by_type(
        &self,
    ) -> impl Iterator<Item = (ServiceType, &ServiceParameters)> {
        ServiceType::iter().zip(&self.service_params)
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

// The reward parameters are used verbatim, so the ledger type is reused
// directly: deserializing the deployment config runs its invariant checks
// (`RewardPoWConfig::validate`), rejecting an invalid config at load time.
pub use lb_ledger::config::RewardPoWConfig;
// The markets' parameters are used verbatim too, so the ledger types are reused
// the same way: their field types refuse a rate outside (0, 1) and a gas limit
// without a target.
pub use lb_ledger::config::{
    BlockRewardsParameters, ExecutionMarketConfig, MaxGasPerBlock, StorageMarketConfig,
};
