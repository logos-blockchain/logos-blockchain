//! A simulation measuring whether uncle references mitigate the total stake
//! inference gap that forks open.
//!
//! The simulation artificially builds a block tree with multiple forks,
//! expecting that referencing uncles in those forks will bring the TSI closer
//! to the actual total stake.
//!
//! The real cryptarchia-engine and cryptarchia-ledger are used.
//! - engine: fork choice and uncle selection
//! - ledger: epoch transition and TSI
//!
//! Only the lottery and the fork pattern are modelled here: a slot is occupied
//! with the probability the current estimated stake implies, and a block
//! extends either the honest tip or, with probability `fork_rate`, a diverging
//! branch.
//!
//! The simulation is `#[ignore]`d because it is long-running.
//! Run it with `--nocapture` to see the tabled results:
//! ```
//! cargo test -p logos-blockchain-ledger tsi_simulation -- \
//!   --ignored --nocapture
//! ```

use std::{num::NonZero, sync::Arc};

use lb_core::{
    crypto::{Digest as _, Hasher},
    mantle::{
        Note, SignedOps, Value, gas::GasPrice, ledger::verification_mode::StandardMode,
        note_set::NoteSets, ops::channel::withdraw::PendingWithdrawals,
        transactions::states::Preverified,
    },
    proofs::leader_proof::LeaderProof as _,
    sdp::Declarations,
};
use lb_cryptarchia_engine::{Cryptarchia, Slot, State, UncleEntry, UncleSlots};
use lb_groth16::{AdditiveGroup as _, Fr};
use lb_key_management_system_keys::keys::ZkKey;
use lb_utils::{math::PositiveU32Ratio, num::RoundingFrom as _};
use num_bigint::BigUint;
use rand::{RngExt as _, SeedableRng as _, rngs::StdRng};

use crate::{
    Config, Ledger,
    block_rewards::BlockRewards,
    cryptarchia::{
        EpochState, LedgerState,
        block_density::BlockDensity,
        tests::{
            GENESIS_EXECUTION_GAS_PRICE, GENESIS_POW_REWARD_POOL, GENESIS_REWARDS_RESERVE,
            GENESIS_STORAGE_GAS_PRICE, computed_reward_value, config, generate_proof,
        },
    },
    mantle::sdp::SdpLedger,
    test_utils::single_era,
};

type HeaderId = [u8; 32];

const GENESIS: HeaderId = [0; 32];

// NOTE: Tune the following constants to simulate different scenarios.

/// `k`, large enough that a stake inference period holds a few hundred
/// occupied slots and the measured density is not dominated by noise.
const SECURITY_PARAM: u32 = 100;
/// `f`, as a `(numerator, denominator)` pair.
const SLOT_ACTIVATION_COEFF: (u32, u32) = (1, 10);
const UNCLE_REFERENCE_WINDOW_IN_BLOCK: NonZero<u32> = NonZero::new(12).unwrap();
/// Epochs to simulate. The inference is a multiplicative update, so a handful
/// of epochs is enough for the estimate to settle.
const EPOCHS: u64 = 6;
/// Probability that a diverging block extends a live fork rather than opening
/// a new one, which is what makes forks longer.
const FORK_EXTENSION_RATE: f64 = 0.3;
/// Deepest divergence from the honest tip, in blocks.
const MAX_FORK_DEPTH: u32 = 3;
/// The stake the inference is expected to converge back to, held in full by
/// the single leader the simulation runs with.
const TOTAL_STAKE: Value = 10_000;
const SEED: u64 = 0x5eed;

#[test]
#[ignore = "long-running simulation"]
fn uncle_references_mitigate_the_stake_inference_gap() {
    println!(
        "{:>9} {:>14} {:>13} {:>16} {:>11} {:>13} {:>15} {:>8}",
        "fork_rate",
        "uncle_enabled",
        "total_blocks",
        "blocks_on_forks",
        "uncle_refs",
        "actual_stake",
        "inferred_stake",
        "error"
    );
    for fork_rate in [0.0, 0.05, 0.1, 0.2, 0.4] {
        for uncle_enabled in [false, true] {
            let outcome = simulate(Scenario {
                fork_rate,
                uncle_enabled,
                seed: SEED,
            });
            println!(
                "{:>9.2} {:>14} {:>13} {:>16} {:>11} {:>13} {:>15} {:>+7.2}%",
                fork_rate,
                uncle_enabled,
                outcome.total_blocks,
                outcome.blocks_on_forks,
                outcome.uncle_refs,
                TOTAL_STAKE,
                outcome.inferred_total_stake,
                outcome.error() * 100.0
            );
        }
    }
}

#[derive(Clone, Copy)]
struct Scenario {
    /// Probability that a block extends something other than the honest tip.
    fork_rate: f64,
    /// Whether block proposers reference uncles.
    uncle_enabled: bool,
    seed: u64,
}

struct Outcome {
    inferred_total_stake: Value,
    total_blocks: usize, // on the honest chain and on the forks alike
    blocks_on_forks: usize,
    uncle_refs: usize,
}

impl Outcome {
    /// How far the inferred stake sits from [`TOTAL_STAKE`], negative when it
    /// underestimates.
    fn error(&self) -> f64 {
        let total_stake = f64::rounding_from(TOTAL_STAKE);
        (f64::rounding_from(self.inferred_total_stake) - total_stake) / total_stake
    }
}

fn simulate(scenario: Scenario) -> Outcome {
    let config = simulation_config();
    let utxo = leader_utxo();
    let mut ledger = genesis_ledger(&config, utxo);
    let mut engine = Cryptarchia::from_genesis(
        GENESIS,
        Arc::new(single_era(config.clone()).map(|era| era.parameters.consensus_config.clone())),
        State::Online,
    );
    let mut rng = StdRng::seed_from_u64(scenario.seed);
    let mut total_blocks = 0;
    let mut blocks_on_forks = 0;
    let mut uncle_refs = 0;

    for slot in 1..=config.epoch_length() * EPOCHS {
        let slot = Slot::from(slot);
        let estimate = current_estimated_total_stake(&ledger, &engine);
        if !slot_won(&config, estimate, &mut rng) {
            continue;
        }

        let parent = pick_parent(&engine, scenario.fork_rate, &mut rng);
        let uncles = select_uncles(&engine, parent, slot, scenario.uncle_enabled);

        total_blocks += 1;
        blocks_on_forks += usize::from(parent != engine.tip());
        uncle_refs += uncles.len();

        apply_block(&mut ledger, &mut engine, parent, slot, utxo, &uncles);
    }

    Outcome {
        inferred_total_stake: current_estimated_total_stake(&ledger, &engine),
        total_blocks,
        blocks_on_forks,
        uncle_refs,
    }
}

fn simulation_config() -> Config {
    let mut config = config();
    config.consensus_config = lb_cryptarchia_engine::Config::new(
        NonZero::new(SECURITY_PARAM).unwrap(),
        lb_cryptarchia_engine::SlotActivationCoeff::new(
            SLOT_ACTIVATION_COEFF.0,
            NonZero::new(SLOT_ACTIVATION_COEFF.1).unwrap(),
        )
        .unwrap(),
        NonZero::new(
            3 * u64::from(SECURITY_PARAM) * u64::from(SLOT_ACTIVATION_COEFF.1)
                / u64::from(SLOT_ACTIVATION_COEFF.0),
        )
        .unwrap(),
        SECURITY_PARAM.into(),
        PositiveU32Ratio::ONE,
        UNCLE_REFERENCE_WINDOW_IN_BLOCK,
        4,
    )
    .unwrap();
    config
}

/// The note of the only leader, holding [`TOTAL_STAKE`].
fn leader_utxo() -> Note {
    Note::new(
        TOTAL_STAKE,
        Fr::ZERO,
        ZkKey::from(BigUint::from(0u64)).to_public_key(),
    )
}

/// A ledger holding a single leader whose note is the entire stake.
fn genesis_ledger(config: &Config, leader_utxo: Note) -> Ledger<HeaderId> {
    let total_stake = leader_utxo.value;
    let (lottery_0, lottery_1) = config
        .lottery_constants()
        .compute_lottery_values(total_stake);
    let epoch_state = EpochState {
        epoch: 0.into(),
        nonce: Fr::ZERO,
        note_sets: NoteSets::new(),
        total_stake,
        lottery_0,
        lottery_1,
        active_declarations: Arc::new(Declarations::default()),
        sdp_registry: crate::mantle::sdp::SdpRegistry::default(),
        blend_pow_difficulty: Fr::ZERO,
    };
    let cryptarchia_ledger = LedgerState {
        note_sets: NoteSets::new(),
        pending_withdrawals: PendingWithdrawals::new(),
        nonce: Fr::ZERO,
        slot: 0.into(),
        next_epoch_state: EpochState {
            epoch: 1.into(),
            ..epoch_state.clone()
        },
        block_density: BlockDensity::from_genesis_config(config),
        epoch_state,
        block_rewards: BlockRewards::genesis(
            GENESIS_REWARDS_RESERVE,
            config.block_rewards.pooled_fees_window(),
        ),
        average_execution_gas: 0.into(),
        execution_base_fee: GasPrice::new(GENESIS_EXECUTION_GAS_PRICE.get()),
        storage_gas_ema: 0.into(),
        storage_gas_price: GasPrice::new(GENESIS_STORAGE_GAS_PRICE.get()),
        storage_gas_consumed_in_epoch: 0.into(),
    };
    let state = crate::LedgerState {
        block_number: 0,
        mantle_ledger: crate::mantle::LedgerState::new(
            config,
            GENESIS_POW_REWARD_POOL,
            cryptarchia_ledger.epoch_state(),
            &config.genesis_epoch_slots(),
        ),
        cryptarchia_ledger,
    };
    Ledger::new(GENESIS, state, Arc::new(single_era(config.clone()))).unwrap()
}

fn block_id(parent: HeaderId, slot: Slot) -> HeaderId {
    Hasher::new()
        .chain_update(parent)
        .chain_update(slot.to_le_bytes())
        .finalize()
        .into()
}

/// The total stake that the ledger currently infers, read from the honest tip.
fn current_estimated_total_stake(
    ledger: &Ledger<HeaderId>,
    engine: &Cryptarchia<HeaderId>,
) -> Value {
    ledger
        .state(&engine.tip())
        .expect("tip state")
        .cryptarchia_ledger
        .epoch_state
        .total_stake
}

/// Runs the lottery of the only leader, who holds [`TOTAL_STAKE`].
///
/// The winning probability is `1 - (1-f)^(v/S)`, where
/// - f: the slot activation coefficient
/// - v: the stake of a leader
/// - S: the estimated total stake
fn slot_won(config: &Config, total_stake_estimate: Value, rng: &mut StdRng) -> bool {
    let slot_activation_coeff = config.consensus_config.slot_activation_coeff().as_f64();
    let winning_prob = 1.0
        - (1.0 - slot_activation_coeff)
            .powf(f64::rounding_from(TOTAL_STAKE) / f64::rounding_from(total_stake_estimate));
    rng.random_bool(winning_prob)
}

/// Picks the parent of a new block: the honest tip, or a diverging one with
/// the probability `fork_rate`.
fn pick_parent(engine: &Cryptarchia<HeaderId>, fork_rate: f64, rng: &mut StdRng) -> HeaderId {
    if rng.random_bool(fork_rate) {
        diverging_parent(engine, rng)
    } else {
        engine.tip()
    }
}

/// Picks a parent of a new block: either the tip of a live fork, or
/// an ancestor of the honest tip, which opens a new fork.
fn diverging_parent(engine: &Cryptarchia<HeaderId>, rng: &mut StdRng) -> HeaderId {
    let fork_tips = engine.non_canonical_forks().collect::<Vec<_>>();
    if !fork_tips.is_empty() && rng.random_bool(FORK_EXTENSION_RATE) {
        return fork_tips[rng.random_range(0..fork_tips.len())].id();
    }
    let mut ancestor = engine.tip();
    for _ in 0..rng.random_range(1..=MAX_FORK_DEPTH) {
        let Some(branch) = engine.branches().get(&ancestor) else {
            break;
        };
        if branch.parent() == ancestor {
            // reached the genesis block
            break;
        }
        ancestor = branch.parent();
    }
    ancestor
}

/// Selects the uncles that a block extending `parent` at `slot` references,
/// or none if uncle referencing is disabled. Every block reaches every node at
/// once, so `T_M` is 0.
fn select_uncles(
    engine: &Cryptarchia<HeaderId>,
    parent: HeaderId,
    slot: Slot,
    uncle_enabled: bool,
) -> Vec<UncleEntry<HeaderId>> {
    if !uncle_enabled {
        return Vec::new();
    }
    engine
        .select_uncles(engine.branches().get(&parent).unwrap(), slot, 0)
        .into_iter()
        .map(|uncle| UncleEntry {
            id: uncle.id(),
            slot: uncle.slot(),
        })
        .collect()
}

/// Applies a block to both the ledger and the engine, and drops the ledger
/// states of the blocks that the engine pruned.
fn apply_block(
    ledger: &mut Ledger<HeaderId>,
    engine: &mut Cryptarchia<HeaderId>,
    parent: HeaderId,
    slot: Slot,
    leader_utxo: Note,
    uncles: &[UncleEntry<HeaderId>],
) {
    let uncle_slots =
        UncleSlots::try_new(uncles.iter().map(|uncle| uncle.slot).collect(), 4).unwrap();
    let block = apply_block_to_ledger(ledger, parent, slot, leader_utxo, &uncle_slots);
    let (pruned, _) = engine
        .receive_block(block, parent, slot, uncles)
        .expect("engine update");
    // Every block reaches every node at once: it is broadcast.
    engine.mark_broadcast(block);
    ledger
        .prune(engine.lib(), &pruned)
        .expect("the pruned states are removed");
}

/// Applies a block to the real ledger, by generating a dummy proof.
fn apply_block_to_ledger(
    ledger: &mut Ledger<HeaderId>,
    parent: HeaderId,
    slot: Slot,
    utxo: Note,
    uncle_slots: &UncleSlots,
) -> HeaderId {
    let parent_state = ledger
        .state(&parent)
        .expect("parent state")
        .clone()
        .cryptarchia_ledger
        .update_epoch_state::<HeaderId>(
            slot,
            &SdpLedger::new(0.into()),
            &crate::cryptarchia::tests::pow_state(),
            ledger.era_schedule(),
        )
        .expect("epoch state update");
    let id = block_id(parent, slot);
    let mut proof = generate_proof(&parent_state, &utxo, slot);
    proof.reward_value = computed_reward_value(ledger, parent, slot, &proof, uncle_slots, [])
        .expect("the reward of the block");
    // The ledger applies a header without verifying its proof of leadership,
    // so verify it here as Block Header Verification does.
    assert!(proof.verify(&ledger.leader_public(parent, slot).expect("leader public")));
    let update = ledger
        .prepare_update(
            id,
            parent,
            slot,
            &proof.entropy(),
            proof.reward_commitment(),
            proof.reward_value(),
            uncle_slots,
            std::iter::empty::<SignedOps<Preverified, StandardMode>>(),
        )
        .expect("ledger update")
        .verify_batch_proofs()
        .expect("batch proof verification");
    ledger.commit_update(update).unwrap();
    id
}
