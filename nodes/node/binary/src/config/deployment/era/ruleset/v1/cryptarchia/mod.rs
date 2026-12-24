use core::num::{NonZero, NonZeroU16, NonZeroU32, NonZeroU64, NonZeroU128};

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
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};

use crate::{
    ValidatedTx,
    config::deployment::{InvalidDeployment, ensure},
};

pub(crate) mod codec;

/// `1/ε` of Finality Floor, as an integer.
const FINALITY_FLOOR_INVERSE_EPSILON: u32 = 1_000_000_000;

/// `ε` of Finality Floor: the chance allowed that the chain misses the floor.
const FINALITY_FLOOR_EPSILON: f64 = 1.0 / FINALITY_FLOOR_INVERSE_EPSILON as f64;

/// `n` of the offline grace period's lower bound: the least whole number with
/// `(1 − f)^n ≤ ε`, or `None` if it exceeds `limit`.
///
/// `(1 − f)^n ≤ ε` holds exactly when `(1/ε)·(d − a)^n ≤ d^n` for `f = a/d`,
/// which this compares in integers.
#[must_use]
pub fn slots_until_a_win(f: SlotActivationCoeff, limit: u64) -> Option<u64> {
    let NonNegativeU32Ratio {
        numerator,
        denominator,
    } = f.ratio();
    let denominator = BigUint::from(denominator.get());
    let no_win = &denominator - BigUint::from(numerator);
    let mut lhs = BigUint::from(FINALITY_FLOOR_INVERSE_EPSILON);
    let mut rhs = BigUint::from(1u32);
    let mut n = 0;
    while lhs > rhs {
        if n == limit {
            return None;
        }
        lhs *= &no_win;
        rhs *= &denominator;
        n += 1;
    }
    Some(n)
}

/// Whether the chance that fewer than `n` blocks fit in `finality_window`
/// slots is at most `ε`, as Finality Floor computes it.
///
/// Each slot is won with chance `f`, and each block is delivered
/// `message_traversal` slots late. `n` blocks fit only if the slots left after
/// `n` delays hold at least `n` wins. `ln C(slots, i)` is built term by term,
/// in place of `lgamma`. The sum stops once it exceeds `ε`.
#[expect(
    clippy::suboptimal_flops,
    reason = "The specification's arithmetic, in its order."
)]
#[expect(
    clippy::cast_precision_loss,
    reason = "The slot counts are at most `K`, which no check keeps below 2^53 (`K` is bounded \
              only by the waiting phases, `validate_finality_window`). A count above 2^53 \
              rounds to the nearest `f64`, a relative error below 2^-53, and the loop takes one \
              step per counted block, so no such `K` reaches it in practice."
)]
fn blocks_fit(finality_window: u64, f: f64, message_traversal: u64, n: u64) -> bool {
    let Some(slots) = n
        .checked_mul(message_traversal)
        .and_then(|delays| finality_window.checked_sub(delays))
    else {
        return false;
    };
    if slots < n {
        return false;
    }
    let (ln_f, ln_not_f) = (f.ln(), (1.0 - f).ln());
    let mut ln_binomial = 0.0;
    let mut chance = 0.0;
    for i in 0..n {
        chance += (ln_binomial + i as f64 * ln_f + (slots - i) as f64 * ln_not_f).exp();
        if chance > FINALITY_FLOOR_EPSILON {
            return false;
        }
        ln_binomial += ((slots - i) as f64).ln() - ((i + 1) as f64).ln();
    }
    true
}

/// `finality_floor()` of Finality Floor: the largest `n` for which
/// [`blocks_fit`] holds.
///
/// [`blocks_fit`] holds at 0 and fails once `n` blocks no longer fit, above
/// `⌊K/(T_M + 1)⌋`. It fails for every `n` above one where it fails, so a
/// binary search finds the `n` the specification's linear search finds.
#[must_use]
pub fn finality_floor(finality_window: u64, f: f64, message_traversal: u64) -> u64 {
    let (mut holds, mut fails) = (0, finality_window / message_traversal.saturating_add(1) + 1);
    while fails - holds > 1 {
        let n = holds + (fails - holds) / 2;
        if blocks_fit(finality_window, f, message_traversal, n) {
            holds = n;
        } else {
            fails = n;
        }
    }
    holds
}

/// Whether `finality_floor` is the value [`finality_floor`] returns, checked
/// at `finality_floor` and the value above it alone.
#[must_use]
pub fn is_finality_floor(
    finality_window: u64,
    f: f64,
    message_traversal: u64,
    finality_floor: u64,
) -> bool {
    blocks_fit(finality_window, f, message_traversal, finality_floor)
        && finality_floor
            .checked_add(1)
            .is_none_or(|above| !blocks_fit(finality_window, f, message_traversal, above))
}

#[derive(Serialize, Deserialize, Debug, Clone, BinaryEncode)]
pub struct Settings {
    pub epoch_config: EpochConfig,
    pub security_param: NonZeroU32,
    pub slot_activation_coeff: SlotActivationCoeff,
    /// `K`, the finality window, in slots.
    pub finality_window_in_slots: NonZeroU64,
    /// `φ`, the finality floor, in occupied slots: the value Finality Floor
    /// derives from `K`, `f` and `T_M`.
    pub finality_floor_in_slots: u64,
    pub learning_rate: LearningRate,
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
    /// found invalid, and gives the size of the body of the era's Blend
    /// payloads: its largest proposal, which the checks fit in one.
    pub(super) fn validate(&self, previous: Option<&Self>) -> Result<u16, InvalidDeployment> {
        // Before anything reads the epoch length, which it expects to fit.
        self.validate_epoch_length()?;
        // Refuses a Genesis density window without slots now rather than at
        // the first fork choice, which measures block density over it.
        self.consensus_config()?;

        self.validate_finality_window()?;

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
        Ok(blend_payload_body_size)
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

    /// Checks the bounds Finality Window puts on `K` within the era: `2·s_gen ≤
    /// K`, and each epoch phase that waits for a value to finalize lasts longer
    /// than `K`.
    fn validate_finality_window(&self) -> Result<(), InvalidDeployment> {
        let finality_window = self.finality_window_in_slots.get();
        // Otherwise the Bootstrap rule compares densities before the two
        // windows of `s_gen` slots after the common ancestor have passed.
        let s_gen = self.consensus_config()?.s_gen().get();
        ensure!(
            u128::from(s_gen) * 2 <= u128::from(finality_window),
            "The finality window of {finality_window} slots is shorter than twice the Genesis \
             density window, 2·{s_gen} slots."
        );
        // Otherwise Commit cannot make the value the phase waits for final
        // within the phase.
        for (phase, phase_length) in self.waiting_phases() {
            ensure!(
                phase_length > finality_window,
                "The {phase} phase of {phase_length} slots does not last longer than the \
                 finality window of {finality_window} slots."
            );
        }
        Ok(())
    }

    /// The epoch phases that wait for a value to finalize, each with its length
    /// in slots: Stake Distribution Snapshot and Lottery Constants
    /// Finalization.
    fn waiting_phases(&self) -> [(&'static str, u64); 2] {
        let base_period = base_period_length(self.security_param, self.slot_activation_coeff).get();
        [
            (
                "Stake Distribution Snapshot",
                NonZeroU64::from(self.epoch_config.epoch_stake_distribution_stabilization)
                    .get()
                    .saturating_mul(base_period),
            ),
            (
                "Lottery Constants Finalization",
                self.lottery_constants_finalization_slots(),
            ),
        ]
    }

    /// The widest finality window `K` the era's waiting phases allow: one slot
    /// shorter than the shorter of them.
    #[must_use]
    pub fn widest_finality_window(&self) -> NonZeroU64 {
        let shortest = self
            .waiting_phases()
            .into_iter()
            .map(|(_, phase_length)| phase_length)
            .min()
            .expect("there are two waiting phases");
        NonZeroU64::new(shortest.saturating_sub(1)).unwrap_or(NonZeroU64::MIN)
    }

    /// `φ` as Finality Floor derives it from the era's `K` and `f`, with
    /// each block delivered `message_traversal` slots late.
    #[must_use]
    pub fn derived_finality_floor(&self, message_traversal: u64) -> u64 {
        finality_floor(
            self.finality_window_in_slots.get(),
            self.slot_activation_chance(),
            message_traversal,
        )
    }

    /// Whether the era's `φ` is the value Finality Floor derives from its `K`
    /// and `f`, with each block delivered `message_traversal` slots late.
    #[must_use]
    pub fn finality_floor_is_derived(&self, message_traversal: u64) -> bool {
        is_finality_floor(
            self.finality_window_in_slots.get(),
            self.slot_activation_chance(),
            message_traversal,
            self.finality_floor_in_slots,
        )
    }

    /// `f`, as Finality Floor reads it.
    fn slot_activation_chance(&self) -> f64 {
        let NonNegativeU32Ratio {
            numerator,
            denominator,
        } = self.slot_activation_coeff.ratio();
        f64::from(numerator) / f64::from(denominator.get())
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

    /// `⌊W·f⁻¹⌋`: the uncle reference window of the era, in slots.
    #[must_use]
    pub fn uncle_reference_window_in_slot(&self) -> u64 {
        average_slots_for_blocks(
            self.uncle_reference_window_in_block,
            self.slot_activation_coeff,
        )
        .get()
    }

    /// The length in slots of the Lottery Constants Finalization phase, the
    /// last phase of the era's epochs.
    #[must_use]
    pub fn lottery_constants_finalization_slots(&self) -> u64 {
        NonZeroU64::from(self.epoch_config.epoch_period_nonce_stabilization)
            .saturating_mul(base_period_length(
                self.security_param,
                self.slot_activation_coeff,
            ))
            .get()
    }

    /// The widest uncle reference window `W` the era's own Lottery Constants
    /// Finalization phase allows, in blocks: the largest `W` with `⌊W·f⁻¹⌋`
    /// at most the length of that phase.
    #[must_use]
    pub fn widest_uncle_reference_window(&self) -> u32 {
        let NonNegativeU32Ratio {
            numerator,
            denominator,
        } = self.slot_activation_coeff.ratio();
        // `⌊W·d/n⌋ ≤ L` holds exactly when `W·d ≤ (L + 1)·n − 1`.
        let finalization = u128::from(self.lottery_constants_finalization_slots());
        let widest =
            ((finalization + 1) * u128::from(numerator) - 1) / NonZeroU128::from(denominator);
        u32::try_from(widest).unwrap_or(u32::MAX)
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
            self.finality_window_in_slots,
            self.finality_floor_in_slots,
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
