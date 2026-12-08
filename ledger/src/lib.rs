pub mod config;
// The ledger is split into two modules:
// - `cryptarchia`: the base functionalities needed by the Cryptarchia consensus
//   algorithm, including a minimal UTxO model.
// - `mantle_ops`: our extensions in the form of Mantle operations, e.g. SDP.
pub mod cryptarchia;
mod gas_and_fees;
mod intent;
pub mod mantle;
mod update;

#[cfg(test)]
mod test_utils;

use std::{hash::Hash, sync::Arc};

pub use config::{Config, ConsensusExcludedKeys};
use cryptarchia::LedgerState as CryptarchiaLedger;
pub use cryptarchia::{EpochState, UtxoTree};
pub use gas_and_fees::GasAndFees;
pub use intent::{Intent, IntentStatus};
use lb_core::{
    block::BlockNumber,
    crypto::Hash as BlockHash,
    era::ForkDigest,
    events::{Events, HeaderEvent, TxEvent, TxEventPayload},
    mantle::{
        GenesisParameters, NoteId, Utxo, Value, VerificationError,
        batch::DeferredProofs,
        gas::{Gas, GasCost, GasOverflow, GasProfile},
        ledger::verification_mode::StandardMode,
        ops::{
            SignedOp,
            channel::{
                channel_transfer::ChannelTransferExecutionContext,
                deposit::DepositExecutionContext, withdraw::WithdrawExecutionContext,
            },
            leader_claim::{LeaderClaimExecutionContext, VoucherCm},
            pow::{ClaimPoWRewardExecutionContext, PowReward},
            sdp::{SDPActiveOp, SDPDeclareOp},
        },
        traits::{GenesisTx, PreverifiedMantleTransaction, StorageSize, genesis::GenesisOps},
        transactions::{
            GasPrices,
            hash::TxHash,
            states::Verified,
            tx_list::ops::{OpsContext, OpsGasContext},
        },
    },
    proofs::leader_proof::LeaderPublic,
};
use lb_cryptarchia_engine::{Slot, UncleSlots};
use lb_groth16::{AdditiveGroup as _, Fr};
use lb_log_targets::{diagnostic::BLEND_REACHABILITY, ledger};
use mantle::LedgerState as MantleLedger;
use rpds::HashTrieMapSync;
use thiserror::Error;

use crate::{
    config::{EraScheduledConfig, ExecutionMarketConfig, config_for_slot},
    mantle::helpers::MantleOperationVerificationHelper,
    update::{BatchVerifiedUpdate, PreparedUpdate},
};

const WINDOW_SIZE: usize = 120;
const LOG_TARGET: &str = ledger::ROOT;

// While individual notes are constrained to be `u64`, intermediate calculations
// may overflow, so we use `i128` to avoid that and to easily represent negative
// balances which may arise in special circumstances (e.g. rewards calculation).
pub type Balance = i128;

// What applying one transaction yields: the new state, the transaction balance,
// the execution gas its operations consumed, the events and the deferred
// proofs.
type AppliedTxOutcome = (LedgerState, Balance, Gas, Vec<TxEvent>, DeferredProofs);

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum LedgerError<Id> {
    #[error("Invalid block slot {block:?} for parent slot {parent:?}")]
    InvalidSlot { parent: Slot, block: Slot },
    #[error("Parent block could not be found: {0:?}")]
    ParentNotFound(Id),
    #[error("Invalid leader proof")]
    InvalidProof,
    #[error("Insufficient balance")]
    InsufficientBalance,
    #[error("Applying this transaction would cause a balance overflow")]
    BalanceOverflow,
    #[error("Unbalanced transaction, balance does not match fees")]
    UnbalancedTransaction,
    #[error(transparent)]
    GasOverflow(#[from] GasOverflow),
    #[error("Mantle error: {0}")]
    Mantle(#[from] mantle::Error),
    #[error("Inputs error: {0}")]
    Inputs(#[from] lb_core::mantle::ledger::InputsError),
    #[error("Mantle error: {0}")]
    Outputs(#[from] lb_core::mantle::ledger::OutputsError),
    #[error("Input note in genesis block: {0:?}")]
    InputInGenesis(NoteId),
    #[error("The first Transfer Operation is missing in genesis tx")]
    MissingTransferGenesis(),
    #[error("Fees don't cover the minimal execution base fee cost")]
    InsufficientExecutionFee,
    #[error("The execution gas of the transaction ({gas:?}) exceeds the block limit ({limit:?})")]
    TooMuchTransactionExecutionGas { gas: Gas, limit: Gas },
    #[error("The execution gas of the block ({gas:?}) exceeds the maximum limit ({limit:?})")]
    TooMuchExecutionGas { gas: Gas, limit: Gas },
    #[error("The block holds more transactions than the {max} its era allows")]
    TooManyTransactions { max: u16 },
    #[error("The block's transactions take {size} bytes, more than the {max} its era allows")]
    TransactionsTooLarge { size: usize, max: u32 },
    #[error("An Operation carries {size} bytes of data, more than the {max} its era allows")]
    OpDataTooLarge { size: usize, max: u32 },
    #[error("Storage fees aren't equal to the storage fee of the current epoch")]
    InvalidStoragePrice,
    #[error("Verification error: {0}")]
    VerificationError(#[from] VerificationError),
    #[error("The era of the block does not accept the fork digest {0} of the transaction")]
    UnacceptedForkDigest(ForkDigest),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Ledger<Id: Eq + Hash> {
    states: HashTrieMapSync<Id, LedgerState>,
    /// The config of every era: each block is applied under the config of the
    /// era of its slot, and each epoch is settled under the config of its era.
    era_schedule: Arc<EraScheduledConfig>,
}

impl<Id> Ledger<Id>
where
    Id: Eq + Hash + Copy,
{
    pub fn new(id: Id, mut state: LedgerState, era_schedule: Arc<EraScheduledConfig>) -> Self
    where
        Id: Into<BlockHash>,
    {
        // Record the root block among the recently seen blocks, so early
        // `PoW` reward claims can anchor to it. Later blocks are recorded
        // as they are applied in `try_update`.
        let slot = state.slot();
        state
            .mantle_ledger
            .add_seen_block(id.into(), slot, &era_schedule);
        Self {
            states: HashTrieMapSync::new_sync().insert(id, state),
            era_schedule,
        }
    }

    /// Prepare to add a new [`LedgerState`] by applying the given header
    /// components and transactions on top of the parent state.
    ///
    /// The header components must come from a header that passed Block Header
    /// Verification, since this does not verify the proof of leadership.
    ///
    /// On success, a new [`LedgerState`] is returned, which can then be
    /// committed by calling [`Self::commit_update`].
    #[expect(clippy::too_many_arguments, reason = "Need all args")]
    pub fn prepare_update<Tx>(
        &self,
        id: Id,
        parent_id: Id,
        slot: Slot,
        proof_entropy: &Fr,
        voucher_cm: VoucherCm,
        uncle_slots: &UncleSlots,
        txs: impl Iterator<Item = Tx>,
    ) -> Result<PreparedUpdate<Id>, LedgerError<Id>>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
        Id: Into<BlockHash>,
    {
        let parent_state = self
            .states
            .get(&parent_id)
            .ok_or(LedgerError::ParentNotFound(parent_id))?;

        let (new_state, events, deferred_proofs) = parent_state.clone().try_update(
            id,
            slot,
            proof_entropy,
            voucher_cm,
            uncle_slots,
            txs,
            &self.era_schedule,
        )?;

        Ok(PreparedUpdate::new(id, new_state, events, deferred_proofs))
    }

    /// Commits a new [`LedgerState`] created by [`Self::prepare_update`].
    pub fn commit_update(&mut self, update: BatchVerifiedUpdate<Id>) -> Events {
        self.states.insert_mut(update.id, update.state);
        update.events
    }

    pub fn state(&self, id: &Id) -> Option<&LedgerState> {
        self.states.get(id)
    }

    #[must_use]
    pub const fn era_schedule(&self) -> &Arc<EraScheduledConfig> {
        &self.era_schedule
    }

    /// Returns the public inputs that a `PoL` for a block at `slot` with
    /// `parent` must be verified against.
    pub fn leader_public(&self, parent: Id, slot: Slot) -> Result<LeaderPublic, LedgerError<Id>> {
        self.states
            .get(&parent)
            .ok_or(LedgerError::ParentNotFound(parent))?
            .leader_public(slot, &self.era_schedule)
    }

    /// Removes the state stored for the given block id.
    ///
    /// This function must be called only when the states being pruned won't be
    /// needed for any subsequent proof.
    ///
    /// ## Arguments
    ///
    /// The block ID to prune the state for.
    ///
    /// ## Returns
    ///
    /// `true` if the state was successfully removed, `false` otherwise.
    pub fn prune_state_at(&mut self, block: &Id) -> bool {
        self.states.remove_mut(block)
    }
}

/// A ledger state
///
/// NOTE: Most collection fields in this struct should use `rpds`
/// since we keep a copy of this state for each block.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct LedgerState {
    block_number: BlockNumber,
    cryptarchia_ledger: CryptarchiaLedger,
    mantle_ledger: MantleLedger,
}

impl LedgerState {
    #[expect(clippy::too_many_arguments, reason = "Need all args")]
    fn try_update<Tx, Id>(
        self,
        block_id: Id,
        slot: Slot,
        proof_entropy: &Fr,
        voucher_cm: VoucherCm,
        uncle_slots: &UncleSlots,
        txs: impl Iterator<Item = Tx>,
        eras: &EraScheduledConfig,
    ) -> Result<(Self, Events, DeferredProofs), LedgerError<Id>>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
        Id: Into<BlockHash>,
    {
        let (mut state, header_events) =
            self.try_apply_header(slot, proof_entropy, voucher_cm, uncle_slots, eras)?;
        // Record the applied block among the recently seen blocks `PoW`
        // claims may anchor to. This is the canonical apply path, where the
        // block's id is known — unlike a proposer's direct
        // `try_apply_header` call for a block still being built.
        let block_hash: BlockHash = block_id.into();
        state.mantle_ledger.add_seen_block(block_hash, slot, eras);
        // Count the block's transactions into the epoch totals the Blend `PoW`
        // difficulty is retargeted from, for the same reason as above: only a
        // block that is actually applied, contents included, belongs in the
        // epoch's average.
        let mut txs_in_block = 0u64;
        let (mut state, tx_events, deferred_proofs) = state.try_apply_block_contents::<_, _>(
            eras,
            txs.inspect(|_| txs_in_block = txs_in_block.saturating_add(1)),
        )?;
        state.mantle_ledger.pow.record_block_txs(txs_in_block);
        state.update_pow_reward_difficulty(
            // count all claimed rewards
            tx_events
                .iter()
                .filter(|TxEvent { payload, .. }| {
                    matches!(payload, TxEventPayload::PoWRewardClaimed { .. })
                })
                .count() as u64,
            config_for_slot(eras, slot),
        );
        let events = header_events
            .into_iter()
            .map(Into::into)
            .chain(tx_events.into_iter().map(Into::into))
            .collect::<Events>();
        Ok((state, events, deferred_proofs))
    }

    /// Apply header-related changed to the ledger state. These include
    /// leadership and in general any changes that not related to
    /// transactions that should be applied before that.
    ///
    /// Returns any [`HeaderEvent`]s emitted while processing the header.
    pub fn try_apply_header<Id>(
        self,
        slot: Slot,
        proof_entropy: &Fr,
        voucher_cm: VoucherCm,
        uncle_slots: &UncleSlots,
        eras: &EraScheduledConfig,
    ) -> Result<(Self, Vec<HeaderEvent>), LedgerError<Id>> {
        let last_epoch_state = self.cryptarchia_ledger.epoch_state().clone();
        let mut cryptarchia_ledger = self.cryptarchia_ledger.try_apply_header::<Id>(
            slot,
            proof_entropy,
            uncle_slots,
            // TODO: threading SDP here because EpochState is currently embedded in
            // CryptarchiaLedger.
            // In the future, we will pull EpochState up into LedgerState.
            &self.mantle_ledger.sdp,
            &self.mantle_ledger.pow,
            eras,
        )?;
        let (mantle_ledger, effect) = self.mantle_ledger.try_apply_header(
            &last_epoch_state,
            cryptarchia_ledger.epoch_state(),
            voucher_cm,
            eras,
        )?;

        // Insert reward UTXOs into the cryptarchia ledger
        for utxo in effect.reward_utxos {
            cryptarchia_ledger.utxos = cryptarchia_ledger.utxos.insert(utxo.id(), utxo).0;
        }

        Ok((
            Self {
                block_number: self
                    .block_number
                    .checked_add(1)
                    .expect("Logos blockchain lived long and prospered"),
                cryptarchia_ledger,
                mantle_ledger,
            },
            effect.events,
        ))
    }

    /// Returns the public inputs that a `PoL` for a block at `slot` must be
    /// verified against.
    pub fn leader_public<Id>(
        &self,
        slot: Slot,
        eras: &EraScheduledConfig,
    ) -> Result<LeaderPublic, LedgerError<Id>> {
        self.cryptarchia_ledger.leader_public(
            slot,
            &self.mantle_ledger.sdp,
            &self.mantle_ledger.pow,
            eras,
        )
    }

    #[must_use]
    pub const fn get_gas_prices(&self) -> GasPrices {
        GasPrices {
            execution_base_gas_price: *self.cryptarchia_ledger.execution_base_fee(),
            storage_gas_price: *self.cryptarchia_ledger.storage_gas_price(),
        }
    }

    /// total estimated stake and on the average of fees consumed per block over
    /// the last `BLOCK_REWARD_WINDOW_SIZE` blocks. See the block rewards
    /// specification: <https://lip.logos.co/blockchain/raw/block-rewards.html>
    fn compute_block_rewards<Id>(
        mut self,
        total_fee_burned: GasCost,
        total_fee_tip: GasCost,
        config: &Config,
    ) -> Result<Self, LedgerError<Id>> {
        let window_index = self.block_number as usize % WINDOW_SIZE;

        // Divert the PoW share of the collected fees to the PoW reward pool
        // before the rest is pooled for block rewards. See the proof of work
        // specification: <https://lip.logos.co/blockchain/raw/proof-of-work.html>
        let pow_refill = GasCost::from(
            config
                .pow_config
                .reward
                .pow_fee_share(total_fee_burned.into_inner()),
        );

        // First update the fee pooled in the block, excluding the PoW share
        self.cryptarchia_ledger
            .update_fee_window(window_index, total_fee_burned.checked_sub(pow_refill)?);

        // Then compute the block rewards, the leader's with the tips
        let (blend_reward, leader_reward) = config.block_rewards.rewards(
            self.cryptarchia_ledger.get_summed_fees(),
            self.cryptarchia_ledger
                .get_fee_from_index(window_index)
                .into_inner(),
            self.cryptarchia_ledger.epoch_state.total_stake,
        );
        let leader_reward = GasCost::from(leader_reward).checked_add(total_fee_tip)?;

        self.mantle_ledger.leaders = self
            .mantle_ledger
            .leaders
            .add_pending_rewards(leader_reward.into_inner());

        self.mantle_ledger.sdp.add_blend_income(blend_reward);
        self.mantle_ledger
            .pow
            .add_reward_refill_rewards(pow_refill.into_inner())
            .map_err(mantle::Error::from)?;

        Ok(self)
    }

    /// For each block received, execution base fees and average execution
    /// consumption are updated based on the total execution gas consumed in the
    /// block and the smoothed average consumption. This function updates the
    /// `average_execution_gas` and the `execution_base_fee` stored in the
    /// cryptarchia ledger. See the specification <https://lip.logos.co/blockchain/raw/execution-market.html>
    fn update_execution_market(
        self,
        block_execution_gas_consumed: Gas,
        market: &ExecutionMarketConfig,
    ) -> Self {
        Self {
            cryptarchia_ledger: self
                .cryptarchia_ledger
                .update_execution_market(block_execution_gas_consumed, market),
            ..self
        }
    }

    /// Accumulates the storage gas consumed by the block into the current
    /// epoch's counter, which drives the storage price update at the next
    /// epoch rotation.
    fn add_storage_gas_consumed<Id>(
        self,
        block_storage_gas_consumed: Gas,
    ) -> Result<Self, LedgerError<Id>> {
        Ok(Self {
            cryptarchia_ledger: self
                .cryptarchia_ledger
                .add_storage_gas_consumed(block_storage_gas_consumed)?,
            ..self
        })
    }

    /// Validates and applies one transaction to the current ledger state,
    /// under the era of its slot.
    ///
    /// Returns the updated state, gas and fees, emitted events, and
    /// deferred proof verifications. Block-wide accounting is not finalized.
    pub fn try_apply_transaction<Tx, Id>(
        self,
        eras: &EraScheduledConfig,
        tx: &Tx,
    ) -> Result<(Self, GasAndFees, Vec<TxEvent>, DeferredProofs), LedgerError<Id>>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
    {
        let (ledger_state, balance, execution_gas, events, deferred_proofs) =
            self.try_apply_tx_operations(eras, tx.clone())?;

        let gas_prices = ledger_state.get_gas_prices();
        let storage_gas = Gas::new(tx.storage_size() as u64);
        let execution_base_fees =
            GasCost::calculate(execution_gas, gas_prices.execution_base_gas_price)?;
        let permanent_storage_fees = GasCost::calculate(storage_gas, gas_prices.storage_gas_price)?;
        let total_gas_cost = execution_base_fees.checked_add(permanent_storage_fees)?;
        tracing::debug!(
            target: LOG_TARGET,
            balance,
            total_gas_cost = total_gas_cost.into_inner(),
            storage_gas_price = ?gas_prices.storage_gas_price,
            execution_gas_price = ?gas_prices.execution_base_gas_price,
            "tx balance check"
        );

        if balance < Balance::from(total_gas_cost.into_inner()) {
            return Err(LedgerError::InsufficientBalance);
        }

        let fee_burned = total_gas_cost;
        let fee_tip = GasCost::from(balance as Value).checked_sub(fee_burned)?;
        let gas_and_fees = GasAndFees {
            execution_gas,
            storage_gas,
            fee_burned,
            fee_tip,
        };

        Ok((ledger_state, gas_and_fees, events, deferred_proofs))
    }

    /// Applies all transactions in a block and finalizes block-wide
    /// accounting, under the era of the block's slot.
    ///
    /// Every block comes through here, so this is what holds all of them to
    /// the limits of their era: decoding only sees the ones that arrive whole,
    /// and a block rebuilt from a proposal or built by a leader takes its
    /// transactions from the mempool, decoded under the era that admitted them.
    pub fn try_apply_block_contents<Tx, Id>(
        mut self,
        eras: &EraScheduledConfig,
        txs: impl Iterator<Item = Tx>,
    ) -> Result<(Self, Vec<TxEvent>, DeferredProofs), LedgerError<Id>>
    where
        Tx: PreverifiedMantleTransaction + StorageSize + Clone,
    {
        let config = config_for_slot(eras, self.slot());
        let mut gas_and_fees = GasAndFees::default();
        let mut tx_events = Vec::new();
        let mut deferred_proofs = DeferredProofs::new();
        let mut transactions_size = 0usize;

        for (index, tx) in txs.enumerate() {
            if index >= usize::from(config.max_transactions) {
                return Err(LedgerError::TooManyTransactions {
                    max: config.max_transactions,
                });
            }
            transactions_size = transactions_size.saturating_add(tx.storage_size());
            if transactions_size > config.max_transactions_size as usize {
                return Err(LedgerError::TransactionsTooLarge {
                    size: transactions_size,
                    max: config.max_transactions_size,
                });
            }
            let (next_state, tx_gas_and_fees, events, deferred) =
                self.try_apply_transaction::<_, Id>(eras, &tx)?;
            gas_and_fees = gas_and_fees.checked_add::<Id>(
                tx_gas_and_fees,
                config.execution_market.max_gas_per_block.into(),
            )?;
            self = next_state;
            tx_events.extend(events);
            deferred_proofs.extend(deferred);
        }

        // Compute Block rewards and give tips
        self = self.compute_block_rewards(gas_and_fees.fee_burned, gas_and_fees.fee_tip, config)?;
        // Update Execution market state
        self = self.update_execution_market(gas_and_fees.execution_gas, &config.execution_market);
        // Accumulate storage gas consumed so the storage market can update the
        // price at the next epoch rotation.
        self = self.add_storage_gas_consumed(gas_and_fees.storage_gas)?;
        Ok((self, tx_events, deferred_proofs))
    }

    pub fn from_utxos(
        utxos: impl IntoIterator<Item = Utxo>,
        config: &Config,
        pow_reward_pool: PowReward,
        consensus_excluded_keys: &ConsensusExcludedKeys,
    ) -> Self {
        let cryptarchia_ledger =
            CryptarchiaLedger::from_utxos(utxos, config, consensus_excluded_keys, Fr::ZERO);
        let mantle_ledger =
            MantleLedger::new(config, pow_reward_pool, cryptarchia_ledger.epoch_state());
        // Seed the genesis epoch-state membership snapshots from the genesis
        // SDP ledger, which only exists after the mantle ledger is
        // built.
        let cryptarchia_ledger = cryptarchia_ledger.with_genesis_sdp(&mantle_ledger.sdp, config);
        Self {
            block_number: 0,
            cryptarchia_ledger,
            mantle_ledger,
        }
    }

    /// The ledger state a chain starts from: its genesis transaction applied
    /// under `config`, the genesis era's, with the genesis parameters it
    /// inscribes.
    pub fn from_genesis_tx<Id>(
        tx: impl GenesisTx,
        config: &Config,
    ) -> Result<(Self, Vec<TxEvent>), LedgerError<Id>> {
        let GenesisParameters {
            epoch_nonce,
            pow_reward_pool,
            consensus_excluded_keys,
            ..
        } = tx.genesis_parameters();
        let GenesisOps {
            transfer,
            inscription,
            declarations,
        } = tx.into_genesis_ops();
        let cryptarchia_ledger = CryptarchiaLedger::from_genesis_tx(
            &transfer,
            config,
            &consensus_excluded_keys,
            epoch_nonce,
        )?;
        let (mantle_ledger, events) = MantleLedger::from_genesis_tx(
            inscription,
            declarations,
            config,
            pow_reward_pool,
            cryptarchia_ledger.latest_utxos(),
            cryptarchia_ledger.epoch_state(),
        )?;
        // Seed the genesis epoch-state membership snapshots from the genesis
        // SDP ledger (which carries the genesis declarations applied
        // above).
        let cryptarchia_ledger = cryptarchia_ledger.with_genesis_sdp(&mantle_ledger.sdp, config);
        Ok((
            Self {
                block_number: 0,
                cryptarchia_ledger,
                mantle_ledger,
            },
            events,
        ))
    }

    #[must_use]
    pub const fn slot(&self) -> Slot {
        self.cryptarchia_ledger.slot()
    }

    #[must_use]
    pub const fn epoch_state(&self) -> &EpochState {
        self.cryptarchia_ledger.epoch_state()
    }

    #[must_use]
    pub const fn next_epoch_state(&self) -> &EpochState {
        self.cryptarchia_ledger.next_epoch_state()
    }

    /// Computes the epoch state for a given slot.
    ///
    /// This handles the case where epochs have been skipped (no blocks
    /// produced).
    ///
    /// Returns [`LedgerError::InvalidSlot`] if the slot is in the past before
    /// the current ledger state.
    pub fn epoch_state_for_slot<Id>(
        &self,
        slot: Slot,
        eras: &EraScheduledConfig,
    ) -> Result<EpochState, LedgerError<Id>> {
        self.cryptarchia_ledger.epoch_state_for_slot(
            slot,
            &self.mantle_ledger.sdp,
            &self.mantle_ledger.pow,
            eras,
        )
    }

    #[must_use]
    pub const fn latest_utxos(&self) -> &UtxoTree {
        self.cryptarchia_ledger.latest_utxos()
    }

    #[must_use]
    pub const fn aged_utxos(&self) -> &UtxoTree {
        self.cryptarchia_ledger.aged_utxos()
    }

    #[must_use]
    pub const fn mantle_ledger(&self) -> &MantleLedger {
        &self.mantle_ledger
    }

    /// What a transaction is priced against on top of this state, under
    /// `gas_profile`.
    #[must_use]
    pub fn tx_context(&self, gas_profile: GasProfile) -> OpsContext {
        OpsContext {
            gas_context: OpsGasContext::from_channels(
                self.mantle_ledger().channels(),
                self.get_gas_prices(),
                gas_profile,
            ),
            leader_reward_amount: self.mantle_ledger().leader_reward_amount(),
        }
    }

    fn log_sdp_declaration_evaluation(
        &self,
        op: &SDPDeclareOp,
        result: &MantleLedger,
        config: &Config,
    ) {
        if !tracing::enabled!(tracing::Level::TRACE) {
            return;
        }
        let Some(declaration) = result.sdp_ledger().get_declaration(&op.id()) else {
            return;
        };
        let inactivity_period = config
            .sdp_config
            .service_params
            .get(&declaration.service_type)
            .map_or(0, |parameters| {
                parameters.inactivity_period.into_inner().into_inner()
            });
        tracing::trace!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = "sdp_declaration_applied",
            evaluation_context = "candidate",
            canonical = false,
            provider_id = ?declaration.provider_id,
            declaration_id = ?op.id(),
            ledger_epoch = u32::from(self.cryptarchia_ledger.epoch_state().epoch),
            ledger_slot = u64::from(self.cryptarchia_ledger.slot()),
            initial_active_epoch = u32::from(declaration.active),
            inactivity_period,
            "Evaluated SDP declaration on a candidate block"
        );
    }

    fn log_sdp_activity_evaluation(
        &self,
        op: &SDPActiveOp,
        result: &MantleLedger,
        config: &Config,
        tx_hash: &TxHash,
        previous_active_epoch: Option<lb_cryptarchia_engine::Epoch>,
    ) {
        if !tracing::enabled!(tracing::Level::TRACE) {
            return;
        }
        let Some(new_declaration) = result.sdp_ledger().get_declaration(&op.declaration_id) else {
            return;
        };
        let slot = self.cryptarchia_ledger.slot();
        let epoch = self.cryptarchia_ledger.epoch_state().epoch;
        let inactivity_period = config
            .sdp_config
            .service_params
            .get(&new_declaration.service_type)
            .map_or(0, |parameters| {
                parameters.inactivity_period.into_inner().into_inner()
            });
        tracing::trace!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = "sdp_activity_applied",
            evaluation_context = "candidate",
            canonical = false,
            proof_epoch = u32::from(op.metadata.origin_epoch()),
            ledger_epoch = u32::from(epoch),
            ledger_slot = u64::from(slot),
            tx_id = %tx_hash,
            provider_id = ?new_declaration.provider_id,
            declaration_id = %op.declaration_id,
            previous_active_epoch = ?previous_active_epoch,
            new_active_epoch = ?new_declaration.active,
            active_until_epoch = u32::from(new_declaration.active).saturating_add(inactivity_period),
            "Evaluated SDP activity message on a candidate block"
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "This will be refactored in an upcoming PR."
    )]
    fn try_apply_op<Id>(
        mut self,
        signed_op: SignedOp<Verified, StandardMode>,
        config: &Config,
        tx_hash: &TxHash,
        mut balance: Balance,
        mut tx_events: Vec<TxEvent>,
    ) -> Result<(Self, Balance, Vec<TxEvent>), LedgerError<Id>> {
        match signed_op {
            SignedOp::ChannelInscribe(signed_operation) => {
                check_op_data_size(signed_operation.operation().inscription.len(), config)?;
                let (result, events) = self.mantle_ledger.try_apply_channel_inscription(
                    signed_operation,
                    self.cryptarchia_ledger.slot,
                )?;
                self.mantle_ledger = result;
                tx_events.extend(events);
            }
            SignedOp::ChannelConfig(signed_operation) => {
                let (result, events) = self
                    .mantle_ledger
                    .try_apply_channel_config(signed_operation, self.cryptarchia_ledger.slot)?;
                self.mantle_ledger = result;
                tx_events.extend(events);
            }
            SignedOp::ChannelDeposit(signed_operation) => {
                check_op_data_size(signed_operation.operation().metadata.len(), config)?;
                let channels = self.mantle_ledger.channels();
                let utxos = self.cryptarchia_ledger.latest_utxos();

                // Execute the Deposit
                let (result, events) = signed_operation
                    .execute(DepositExecutionContext {
                        channels: channels.clone(),
                        utxos: utxos.clone(),
                        tx_hash: *tx_hash,
                    })
                    .map_err(|(_signed_operation, error)| mantle::Error::Channel(error))?;
                self.mantle_ledger = self.mantle_ledger.update_channels(result.channels);
                self.cryptarchia_ledger = self.cryptarchia_ledger.update_utxos(result.utxos);
                tx_events.extend(events);
            }
            SignedOp::ChannelWithdraw(signed_operation) => {
                let channels = self.mantle_ledger.channels();

                let (result, events) = signed_operation
                    .execute(WithdrawExecutionContext {
                        channels: channels.clone(),
                        tx_hash: *tx_hash,
                    })
                    .map_err(|(_signed_operation, error)| mantle::Error::Channel(error))?;
                self.mantle_ledger = self.mantle_ledger.update_channels(result.channels);
                tx_events.extend(events);
            }
            SignedOp::ChannelTransfer(signed_operation) => {
                let channels = self.mantle_ledger.channels();
                let utxos = self.cryptarchia_ledger.latest_utxos();

                let context = ChannelTransferExecutionContext {
                    channels: channels.clone(),
                    utxos: utxos.clone(),
                    tx_hash: *tx_hash,
                };
                let (result, events) = signed_operation
                    .execute(context)
                    .map_err(|(_signed_operation, error)| mantle::Error::Channel(error))?;
                self.mantle_ledger = self.mantle_ledger.update_channels(result.channels);
                self.cryptarchia_ledger = self.cryptarchia_ledger.update_utxos(result.utxos);
                tx_events.extend(events);
            }
            SignedOp::SDPDeclare(signed_operation) => {
                let operation = signed_operation.operation().clone();
                let (mantle_ledger, events) = self.mantle_ledger.try_apply_sdp_declaration(
                    signed_operation,
                    self.cryptarchia_ledger.latest_utxos(),
                    config,
                )?;
                self.mantle_ledger = mantle_ledger;
                self.log_sdp_declaration_evaluation(&operation, &self.mantle_ledger, config);
                tx_events.extend(events);
            }
            SignedOp::SDPActive(signed_operation) => {
                let operation = signed_operation.operation().clone();
                let previous_active_epoch = tracing::enabled!(tracing::Level::TRACE).then(|| {
                    self.mantle_ledger
                        .sdp_ledger()
                        .get_declaration(&operation.declaration_id)
                        .map(|declaration| declaration.active)
                });
                let (mantle_ledger, events) = self
                    .mantle_ledger
                    .try_apply_sdp_active(signed_operation, config)?;
                self.mantle_ledger = mantle_ledger;
                self.log_sdp_activity_evaluation(
                    &operation,
                    &self.mantle_ledger,
                    config,
                    tx_hash,
                    previous_active_epoch.flatten(),
                );
                tx_events.extend(events);
            }
            SignedOp::SDPWithdraw(signed_operation) => {
                let (result, events) = self
                    .mantle_ledger
                    .try_apply_sdp_withdraw(signed_operation, config)?;
                self.mantle_ledger = result;
                tx_events.extend(events);
            }
            SignedOp::LeaderClaim(signed_operation) => {
                let (result, events) = signed_operation
                    .execute(LeaderClaimExecutionContext {
                        nullifiers: self.mantle_ledger.leaders.nullifiers_cloned(),
                        reward_amount: self.mantle_ledger.leaders.reward_amount(),
                        claimable_rewards: self.mantle_ledger.leaders.claimable_rewards(),
                        utxos: self.cryptarchia_ledger.latest_utxos().clone(),
                        tx_hash: *tx_hash,
                    })
                    .map_err(|(_signed_operation, error)| mantle::Error::LeaderClaim(error))?;
                self.mantle_ledger
                    .leaders
                    .update_nullifiers(result.nullifiers);
                self.cryptarchia_ledger = self.cryptarchia_ledger.update_utxos(result.utxos);

                self.mantle_ledger
                    .leaders
                    .update_rewards(result.claimable_rewards);
                tx_events.extend(events);
            }
            SignedOp::Transfer(signed_operation) => {
                let transfer_balance;
                let events;
                (self.cryptarchia_ledger, transfer_balance, events) = self
                    .cryptarchia_ledger
                    .try_apply_transfer(signed_operation)?;
                balance = balance
                    .checked_add(transfer_balance)
                    .ok_or(LedgerError::BalanceOverflow)?;
                tx_events.extend(events);
            }
            SignedOp::ClaimPowReward(signed_operation) => {
                let (result, events) = signed_operation
                    .execute(ClaimPoWRewardExecutionContext {
                        reward_pool: self.mantle_ledger.pow.reward_pool(),
                        // TODO: check correctness of epoch reward, as it should be from the op
                        // specified epoch
                        epoch_reward: self.mantle_ledger.pow.epoch_reward(),
                        nullifiers: self.mantle_ledger.pow.nullifiers().clone(),
                        tx_hash: *tx_hash,
                        utxos: self.cryptarchia_ledger.latest_utxos().clone(),
                        block_slots: self.mantle_ledger.pow.block_slots().clone(),
                    })
                    .map_err(|(_signed_operation, error)| mantle::Error::ClaimPow(error))?;
                self.mantle_ledger
                    .pow
                    .update_from_claim_execution_result(&result);
                self.cryptarchia_ledger = self.cryptarchia_ledger.update_utxos(result.utxos);
                tx_events.extend(events);
            }
        }

        Ok((self, balance, tx_events))
    }

    /// Applies a transaction to the ledger state, under the era of its slot.
    ///
    /// # Note
    ///
    /// Verification is interleaved with execution: each operation is verified
    /// against the current ledger state (via
    /// [`SignedOps::verified_ops`]) immediately before it is executed,
    /// so an operation may depend on state produced by earlier operations
    /// in the same transaction.
    ///
    /// # Returns
    ///
    /// On success, returns the updated ledger state, the net balance change of
    /// the transaction, and any events emitted during execution.
    ///
    /// If any operation fails verification or execution, returns a
    /// [`LedgerError`] describing the failure.
    fn try_apply_tx_operations<Tx, Id>(
        mut self,
        eras: &EraScheduledConfig,
        tx: Tx,
    ) -> Result<AppliedTxOutcome, LedgerError<Id>>
    where
        Tx: PreverifiedMantleTransaction,
    {
        let config = config_for_slot(eras, self.slot());
        let fork_digest = tx.fork_digest();
        if !config.accepted_fork_digests.accepts(&fork_digest) {
            return Err(LedgerError::UnacceptedForkDigest(fork_digest));
        }
        let mut verified_operations = tx.into_verified_operations();

        let mut balance: Balance = 0;
        let mut execution_gas = Gas::new(0);
        let mut tx_events = Vec::new();
        let mut deferred_proofs = DeferredProofs::new();

        loop {
            let helper = MantleOperationVerificationHelper::new(
                &self.mantle_ledger,
                &self.cryptarchia_ledger,
                eras,
            );

            let Some((remaining_verified_operations, signed_op)) = verified_operations
                .next(&helper, &mut deferred_proofs)
                .transpose()?
            else {
                // All operations have been processed, exit the loop.
                break;
            };
            verified_operations = remaining_verified_operations;

            // Price the operation against the state it was just verified
            // against, before executing it.
            execution_gas = execution_gas.checked_add(
                signed_op
                    .operation()
                    .execution_gas(&config.gas_profile, self.mantle_ledger.channels())?,
            )?;

            (self, balance, tx_events) = self.try_apply_op(
                signed_op,
                config,
                verified_operations.tx_hash_view().tx_hash(),
                balance,
                tx_events,
            )?;
        }

        Ok((self, balance, execution_gas, tx_events, deferred_proofs))
    }

    fn update_pow_reward_difficulty(&mut self, claims_in_block: u64, config: &Config) {
        self.mantle_ledger
            .pow
            .update_difficulty(claims_in_block, &config.pow_config.reward);
    }
}

/// Refuses `size` bytes of data in an Operation if the era of `config` allows
/// fewer.
const fn check_op_data_size<Id>(size: usize, config: &Config) -> Result<(), LedgerError<Id>> {
    let max = config.max_op_data_size;
    if size > max as usize {
        return Err(LedgerError::OpDataTooLarge { size, max });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::num::NonZero;

    use cryptarchia::tests::{GENESIS_POW_REWARD_POOL, config, generate_proof, utxo};
    use lb_core::{
        events::DepositNote,
        mantle::{
            Note, Op, OpProof, SignedOps,
            channel::Channels,
            gas::TxGasCalculator as _,
            ledger::{BoundedInputs, Inputs, Outputs, Utxos, VerifiableOperation as _},
            ops::{
                OpId as _, OpRef, SignedOperation,
                channel::{
                    ChannelId, MsgId,
                    channel_transfer::ChannelTransferOp,
                    config::ChannelConfigOp,
                    deposit::{DepositOp, Metadata},
                    inscribe::{Inscription, InscriptionOp},
                    withdraw::ChannelWithdrawOp,
                },
                leader_claim::{LeaderClaimError, LeaderClaimOp, LeaderClaimVerificationContext},
                sdp::SdpError,
                transfer::TransferOp,
            },
            traits::Hashable as _,
            transactions::{
                OpProofs, Ops, TxList,
                hash::TxHashView,
                states::{Preverified, Unverified},
            },
        },
        proofs::{
            channel_multi_sig_proof::{ChannelMultiSigProof, IndexedSignatures},
            leader_claim_proof::Groth16LeaderClaimProof,
            leader_proof::LeaderProof as _,
        },
        sdp::{ActivityError, ActivityMetadata, DeclarationId, Nonce},
    };
    use lb_cryptarchia_engine::Epoch;
    use lb_groth16::{CompressedGroth16Proof, Field as _};
    use lb_key_management_system_keys::keys::{
        Ed25519Key, Ed25519PublicKey, UnverifiedEd25519PublicKey, ZkKey, ZkPublicKey, ZkSignature,
    };
    use num_bigint::BigUint;

    use super::*;
    use crate::{
        config::ModulusShift,
        cryptarchia::tests::{
            apply_and_add_utxo, apply_and_add_utxo_and_declaration, declaration_in_snapshot,
            ledger, update_ledger, utxo_with_sk,
        },
        mantle::{leader::LeaderState, sdp::test_utils::generate_activity_proof},
        test_utils::{FORK_DIGEST, schedule, single_era},
    };

    fn create_test_keys() -> (Ed25519Key, Ed25519PublicKey) {
        create_test_keys_with_seed(0)
    }

    type HeaderId = [u8; 32];

    fn create_tx(
        inputs: Vec<NoteId>,
        outputs: Vec<Note>,
        sks: &[ZkKey],
    ) -> SignedOps<Unverified, StandardMode> {
        let transfer_op = TransferOp::new(
            Inputs::try_new(inputs).expect("Invalid inputs size"),
            Outputs::try_new(outputs).expect("Invalid outputs size"),
        );
        let mantle_tx = Ops::new(FORK_DIGEST, [Op::Transfer(transfer_op)]);
        let ops_proofs = OpProofs::from([OpProof::ZkSig(
            ZkKey::multi_sign(sks, &mantle_tx.hash().to_fr()).unwrap(),
        )]);
        SignedOps::from_parts(mantle_tx, ops_proofs).unwrap()
    }

    pub fn create_test_ledger() -> (Ledger<HeaderId>, HeaderId, Utxo) {
        let config = config();
        let utxo = utxo();
        let genesis_state = LedgerState::from_utxos(
            [utxo],
            &config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let ledger = Ledger::new([0; 32], genesis_state, Arc::new(single_era(config)));
        (ledger, [0; 32], utxo)
    }

    /// The genesis epoch-state active-declarations snapshots must be seeded
    /// from the genesis SDP ledger, not left as the empty default the
    /// cryptarchia genesis constructor initializes them with.
    #[test]
    fn genesis_seeds_epoch_state_sdp_from_mantle() {
        let config = config();
        let ledger = LedgerState::from_utxos(
            [utxo()],
            &config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );

        let expected_for_epoch_0 = ledger
            .mantle_ledger
            .sdp
            .active_declarations(0.into(), &config.sdp_config.service_params);
        let expected_for_epoch_1 = ledger
            .mantle_ledger
            .sdp
            .active_declarations(1.into(), &config.sdp_config.service_params);

        assert_eq!(
            *ledger.epoch_state().active_declarations,
            expected_for_epoch_0
        );
        assert_eq!(
            *ledger.next_epoch_state().active_declarations,
            expected_for_epoch_1
        );
    }

    fn create_test_keys_with_seed(seed: u8) -> (Ed25519Key, Ed25519PublicKey) {
        let signing_key = Ed25519Key::from_bytes(&[seed; 32]);
        let verifying_key = signing_key.public_key();
        (signing_key, verifying_key)
    }

    fn update_ledger_prices(ledger_state: &mut LedgerState, new_execution: u64, new_storage: u64) {
        ledger_state.cryptarchia_ledger = ledger_state
            .cryptarchia_ledger
            .clone()
            .set_storage_price(new_storage.into());
        ledger_state.cryptarchia_ledger = ledger_state
            .cryptarchia_ledger
            .clone()
            .set_execution_base_fee(new_execution.into());
    }

    enum Key {
        Ed25519(Ed25519Key),
        Zk(ZkKey),
        EmptyZk,
        MultiSequencer(ChannelMultiSigProof),
    }

    fn create_signed_tx(op: Op, signing_key: &Key) -> SignedOps<Preverified, StandardMode> {
        create_multi_signed_tx(vec![op], vec![signing_key])
    }

    fn create_multi_signed_tx(
        ops_vec: Vec<Op>,
        signing_keys: Vec<&Key>,
    ) -> SignedOps<Preverified, StandardMode> {
        let ops = Ops::new(FORK_DIGEST, TxList::new_unchecked(ops_vec));

        let tx_hash = ops.hash();
        let ops_proofs = signing_keys
            .into_iter()
            .zip(ops.iter())
            .map(|(key, _)| match key {
                Key::Ed25519(key) => {
                    OpProof::Ed25519Sig(key.sign_payload(tx_hash.as_signing_bytes()))
                }
                Key::Zk(key) => OpProof::ZkSig(
                    ZkKey::multi_sign(std::slice::from_ref(key), &tx_hash.to_fr()).unwrap(),
                ),
                Key::EmptyZk => OpProof::ZkSig(ZkKey::multi_sign(&[], &tx_hash.to_fr()).unwrap()),
                Key::MultiSequencer(proof) => OpProof::ChannelMultiSigProof(proof.clone()),
            })
            .collect::<Vec<_>>();
        let ops_proofs = OpProofs::new_unchecked(ops_proofs);
        SignedOps::from_parts(ops, ops_proofs)
            .unwrap()
            .preverify()
            .expect("Test transaction should have valid signatures")
    }

    fn create_channel(
        ledger_state: LedgerState,
        eras: &EraScheduledConfig,
        id: ChannelId,
        signing_key: &Ed25519Key,
        verifying_key: UnverifiedEd25519PublicKey,
    ) -> LedgerState {
        let tx = create_signed_tx(
            Op::ChannelInscribe(InscriptionOp {
                channel_id: id,
                inscription: Inscription::new_unchecked(vec![1, 2, 3, 4]),
                parent: MsgId::root(),
                signer: verifying_key,
            }),
            &Key::Ed25519(signing_key.clone()),
        );
        ledger_state
            .try_apply_tx_operations::<_, HeaderId>(eras, tx)
            .unwrap()
            .0
    }

    // A channel that does not exist yet accredits no key, so its configuration
    // is verified against a threshold of 0 and must carry an empty proof.
    fn create_genesis_config_tx(
        config_op: ChannelConfigOp,
    ) -> SignedOps<Preverified, StandardMode> {
        create_signed_tx(
            Op::ChannelConfig(config_op),
            &Key::MultiSequencer(ChannelMultiSigProof::empty()),
        )
    }

    fn create_config_tx(
        config_op: ChannelConfigOp,
        signing_key: &Ed25519Key,
    ) -> SignedOps<Preverified, StandardMode> {
        let ops = Ops::new(FORK_DIGEST, [Op::ChannelConfig(config_op.clone())]);
        let config_tx_hash = ops.hash();
        let config_proof = ChannelMultiSigProof::new(IndexedSignatures::from((
            0,
            signing_key.sign_payload(config_tx_hash.as_signing_bytes()),
        )));

        create_signed_tx(
            Op::ChannelConfig(config_op),
            &Key::MultiSequencer(config_proof),
        )
    }

    #[expect(clippy::too_many_arguments, reason = "test fn")]
    fn apply_and_add_utxo_and_activity(
        ledger: &mut Ledger<HeaderId>,
        parent: HeaderId,
        slot: impl Into<Slot>,
        target_epoch_state: &EpochState,
        utxo_proof: Utxo,
        utxo_add: Utxo,
        declaration_id: DeclarationId,
        zk_key: &ZkKey,
        nonce: Nonce,
    ) -> HeaderId {
        let id = apply_and_add_utxo(ledger, parent, slot, utxo_proof, utxo_add);
        let current_epoch_state = ledger
            .states
            .get(&id)
            .unwrap()
            .cryptarchia_ledger
            .epoch_state
            .clone();

        let config = ledger.era_schedule().genesis().parameters.clone();
        let active_op = SDPActiveOp {
            declaration_id,
            nonce,
            metadata: ActivityMetadata::Blend(Box::new(generate_activity_proof(
                zk_key,
                target_epoch_state,
                &current_epoch_state,
                &config.sdp_config.service_rewards_params.blend,
            ))),
        };
        let signed_operation = SignedOperation::new(
            active_op,
            ZkSignature::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
        )
        .into_state_trusted();

        let block_ledger = ledger.states.get_mut(&id).unwrap();
        block_ledger.mantle_ledger = block_ledger
            .mantle_ledger
            .clone()
            .try_apply_sdp_active(signed_operation, &config)
            .unwrap()
            .0;
        id
    }

    #[test]
    fn test_ledger_creation() {
        let (ledger, genesis_id, utxo) = create_test_ledger();

        let state = ledger.state(&genesis_id).unwrap();
        assert!(state.latest_utxos().contains(&utxo.id()));
        assert_eq!(state.slot(), 0.into());
    }

    #[test]
    fn test_ledger_try_update_with_transaction() {
        let (mut ledger, genesis_id, utxo) = create_test_ledger();
        let mut output_note = Note::new(1, ZkPublicKey::new(BigUint::from(1u8).into()));
        let sk = ZkKey::from(BigUint::from(0u8));
        // determine fees
        let ops = Ops::new(
            FORK_DIGEST,
            [Op::Transfer(TransferOp::new(
                Inputs::try_new(vec![utxo.id()]).unwrap(),
                Outputs::try_new(vec![output_note]).unwrap(),
            ))],
        );

        let gas_context = OpsGasContext::from_channels(
            &Channels::new(),
            GasPrices::default(),
            config().gas_profile,
        );
        let fees = ops.by_ref().total_gas_cost(&gas_context).unwrap();
        output_note.value = utxo.note.value - fees.into_inner();

        let tx = create_tx(vec![utxo.id()], vec![output_note], &[sk])
            .preverify()
            .unwrap();
        let output_utxo = if let OpRef::Transfer(transfer_op) = tx.op_refs().get(0).unwrap() {
            transfer_op.outputs.utxo_by_index(0, transfer_op).unwrap()
        } else {
            panic!("first op must be a transfer")
        };

        // Create a dummy proof (using same structure as in cryptarchia tests)

        let proof = generate_proof(
            &ledger.state(&genesis_id).unwrap().cryptarchia_ledger,
            &utxo,
            Slot::from(1u64),
        );

        let new_id = [1; 32];
        let update = ledger
            .prepare_update(
                new_id,
                genesis_id,
                Slot::from(1u64),
                &proof.entropy(),
                *proof.voucher_cm(),
                &UncleSlots::default(),
                std::iter::once(tx),
            )
            .unwrap()
            .verify_batch_proofs()
            .unwrap();
        let events = ledger.commit_update(update);
        assert!(events.is_empty());

        // Verify the transaction was applied
        let new_state = ledger.state(&new_id).unwrap();
        assert!(!new_state.latest_utxos().contains(&utxo.id()));

        // Verify output was created
        assert!(new_state.latest_utxos().contains(&output_utxo.id()));
    }

    #[test]
    fn test_channel_inscribe_operation() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_utxos(
            [utxo()],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([2; 32]);

        let inscribe_op = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![1, 2, 3, 4]),
            parent: MsgId::root(),
            signer: verifying_key.into_unverified(),
        };

        let tx = create_signed_tx(Op::ChannelInscribe(inscribe_op), &Key::Ed25519(signing_key));
        let result = state.try_apply_tx_operations::<_, HeaderId>(&eras, tx);
        assert!(result.is_ok());

        let (new_state, _, _, events, deferred_proofs) = result.unwrap();
        deferred_proofs.verify().unwrap();

        assert!(
            new_state
                .mantle_ledger
                .channels()
                .channels
                .contains_key(&channel_id)
        );
        assert_eq!(events, []);
    }

    #[test]
    fn a_block_is_held_to_the_transaction_limits_of_its_era() {
        let (signing_key, verifying_key) = create_test_keys();
        let tx = create_signed_tx(
            Op::ChannelInscribe(InscriptionOp {
                channel_id: ChannelId::from([2; 32]),
                inscription: Inscription::new_unchecked(vec![1, 2, 3, 4]),
                parent: MsgId::root(),
                signer: verifying_key.into_unverified(),
            }),
            &Key::Ed25519(signing_key),
        );
        let size = tx.storage_size();
        let apply_under = |test_config: Config| {
            LedgerState::from_utxos(
                [utxo()],
                &test_config,
                GENESIS_POW_REWARD_POOL,
                &ConsensusExcludedKeys::empty(),
            )
            .try_apply_block_contents::<_, HeaderId>(
                &single_era(test_config),
                std::iter::once(tx.clone()),
            )
            .err()
        };

        assert_eq!(
            apply_under(Config {
                max_transactions: 0,
                ..config()
            }),
            Some(LedgerError::TooManyTransactions { max: 0 })
        );
        assert_eq!(
            apply_under(Config {
                max_transactions_size: size as u32 - 1,
                ..config()
            }),
            Some(LedgerError::TransactionsTooLarge {
                size,
                max: size as u32 - 1,
            })
        );
    }

    /// A block rebuilt from a proposal takes its transactions from the mempool,
    /// which decoded them under the era that admitted them, so applying them is
    /// what holds their data to the era of the block.
    #[test]
    fn operation_data_is_held_to_the_limit_of_the_era_of_the_block() {
        let test_config = Config {
            max_op_data_size: 4,
            ..config()
        };
        let eras = single_era(test_config.clone());
        let (sk, utxo) = utxo_with_sk();
        let state = LedgerState::from_utxos(
            [utxo],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([4; 32]);
        // Inscribes the 4 bytes the era allows.
        let state = create_channel(
            state,
            &eras,
            channel_id,
            &signing_key,
            verifying_key.into_unverified(),
        );
        let refused = Some(LedgerError::OpDataTooLarge { size: 5, max: 4 });

        let inscription = create_signed_tx(
            Op::ChannelInscribe(InscriptionOp {
                channel_id: ChannelId::from([5; 32]),
                inscription: Inscription::new_unchecked(vec![1; 5]),
                parent: MsgId::root(),
                signer: verifying_key.into_unverified(),
            }),
            &Key::Ed25519(signing_key),
        );
        assert_eq!(
            state
                .clone()
                .try_apply_tx_operations::<_, HeaderId>(&eras, inscription)
                .err(),
            refused
        );

        let key = Key::Zk(sk);
        let deposit = |metadata_size| {
            create_multi_signed_tx(
                vec![Op::ChannelDeposit(DepositOp {
                    channel_id,
                    inputs: BoundedInputs::from(utxo.id()).into(),
                    metadata: Metadata::new_unchecked(vec![5; metadata_size]),
                })],
                vec![&key],
            )
        };
        assert!(
            state
                .clone()
                .try_apply_tx_operations::<_, HeaderId>(&eras, deposit(4))
                .is_ok()
        );
        assert_eq!(
            state
                .try_apply_tx_operations::<_, HeaderId>(&eras, deposit(5))
                .err(),
            refused
        );
    }

    #[test]
    fn block_operation_data_limits_follow_the_block_slot_across_eras() {
        use lb_binary_codec::canonical::{BinaryDecode as _, BinaryEncode as _};

        let large = Config {
            max_op_data_size: 8,
            ..config()
        };
        let small = Config {
            max_op_data_size: 4,
            ..large.clone()
        };
        let eras = schedule(large.clone(), [(1, small), (2, large.clone())]);
        let (sk, utxo) = utxo_with_sk();
        let mut state = LedgerState::from_utxos(
            [utxo],
            &large,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        update_ledger_prices(&mut state, 0, 0);
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([4; 32]);
        let state = create_channel(
            state,
            &eras,
            channel_id,
            &signing_key,
            verifying_key.into_unverified(),
        );
        let inscription = create_signed_tx(
            Op::ChannelInscribe(InscriptionOp {
                channel_id: ChannelId::from([5; 32]),
                inscription: Inscription::new_unchecked(vec![1; 5]),
                parent: MsgId::root(),
                signer: verifying_key.into_unverified(),
            }),
            &Key::Ed25519(signing_key),
        );
        let deposit = create_multi_signed_tx(
            vec![Op::ChannelDeposit(DepositOp {
                channel_id,
                inputs: BoundedInputs::from(utxo.id()).into(),
                metadata: Metadata::new_unchecked(vec![5; 5]),
            })],
            vec![&Key::Zk(sk)],
        );
        for (tx, expected_zk_proofs) in [(inscription, 0), (deposit, 1)] {
            let encoded = tx.encode_to_vec();
            assert!(SignedOps::<Preverified, StandardMode>::decode(&encoded, &4).is_err());
            let (remaining, tx) =
                SignedOps::<Preverified, StandardMode>::decode(&encoded, &8).unwrap();
            assert_eq!(remaining, b"");
            for (era, accepted) in [(0, true), (1, false), (2, true), (0, true)] {
                let mut at_slot = state.clone();
                at_slot.cryptarchia_ledger.slot =
                    eras.get(lb_time::Era::new(era)).unwrap().first_slot;
                let result = at_slot
                    .try_apply_block_contents::<_, HeaderId>(&eras, std::iter::once(tx.clone()));
                if accepted {
                    let (_, _, deferred_proofs) = result.unwrap_or_else(|error| {
                        panic!("transaction should apply in era {era}: {error:?}")
                    });
                    assert_eq!(deferred_proofs.zk_sigs().len(), expected_zk_proofs);
                    deferred_proofs.verify().unwrap_or_else(|error| {
                        panic!("proofs should verify in era {era}: {error:?}")
                    });
                } else {
                    assert_eq!(
                        result.err(),
                        Some(LedgerError::OpDataTooLarge { size: 5, max: 4 })
                    );
                }
            }
        }
    }

    #[test]
    fn test_channel_config_operation() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_utxos(
            [utxo()],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (_, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([3; 32]);

        let config_op = ChannelConfigOp::new(
            channel_id,
            MsgId::root(),
            verifying_key.into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
            NonZero::<u16>::MIN,
        )
        .unwrap();

        let tx = create_genesis_config_tx(config_op);
        let result = state.try_apply_tx_operations::<_, HeaderId>(&eras, tx);
        assert!(result.is_ok());

        let (new_state, _, _, events, deferred_proofs) = result.unwrap();
        deferred_proofs.verify().unwrap();

        assert!(
            new_state
                .mantle_ledger
                .channels()
                .channels
                .contains_key(&channel_id)
        );
        assert_eq!(
            *new_state
                .mantle_ledger
                .channels()
                .channels
                .get(&channel_id)
                .unwrap()
                .accredited_keys,
            verifying_key.into_unverified().into()
        );
        assert_eq!(events, []);
    }

    #[test]
    fn test_jit_config_requires_zero_parent() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_utxos(
            [utxo()],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (_, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([0u8; 32]);

        let config_with_parent = |parent| {
            ChannelConfigOp::new(
                channel_id,
                parent,
                verifying_key.into(),
                0.into(),
                0.into(),
                NonZero::<u16>::MIN,
                NonZero::<u16>::MIN,
            )
            .unwrap()
        };

        // The channel doesn't exist yet, so any parent but ZERO is dangling
        let dangling_config = config_with_parent(MsgId::from([1; 32]));
        let dangling_tx = create_genesis_config_tx(dangling_config);
        let result = state
            .clone()
            .try_apply_tx_operations::<_, HeaderId>(&eras, dangling_tx);
        assert!(matches!(
            result,
            Err(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(
                    mantle::channel::Error::InvalidParent { .. }
                )
            ))
        ));

        // The same configuration rooted at ZERO creates the channel
        let rooted_config = config_with_parent(MsgId::root());
        let rooted_tx = create_genesis_config_tx(rooted_config.clone());
        let new_state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, rooted_tx)
            .unwrap()
            .0;
        let channel = new_state
            .mantle_ledger
            .channels()
            .channels
            .get(&channel_id)
            .unwrap();
        assert_eq!(channel.config_tip_hash, rooted_config.id());
        assert_eq!(channel.tip_message, MsgId::root());
    }

    #[test]
    fn test_channel_config_valid_after_inscriptions() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let mut state = LedgerState::from_utxos(
            [utxo()],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([0u8; 32]);

        // Create the channel, its config tip stays ZERO
        let first_inscribe = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![1, 2, 3]),
            parent: MsgId::root(),
            signer: verifying_key.into_unverified(),
        };
        let mut tip = first_inscribe.id();
        let first_tx = create_signed_tx(
            Op::ChannelInscribe(first_inscribe),
            &Key::Ed25519(signing_key.clone()),
        );
        state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, first_tx)
            .unwrap()
            .0;

        // Sign a configuration against the current config tip
        let config_op = ChannelConfigOp::new(
            channel_id,
            MsgId::root(),
            verifying_key.into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
            NonZero::<u16>::MIN,
        )
        .unwrap();
        let config_tx = create_config_tx(config_op.clone(), &signing_key);

        // Inscriptions keep extending the channel, none of them moves the
        // config tip
        for byte in [4u8, 5, 6] {
            let inscribe = InscriptionOp {
                channel_id,
                inscription: Inscription::new_unchecked(vec![byte]),
                parent: tip,
                signer: verifying_key.into_unverified(),
            };
            tip = inscribe.id();
            let tx = create_signed_tx(
                Op::ChannelInscribe(inscribe),
                &Key::Ed25519(signing_key.clone()),
            );
            state = state
                .try_apply_tx_operations::<_, HeaderId>(&eras, tx)
                .unwrap()
                .0;
        }

        // The configuration is still valid and leaves the message tip untouched
        let new_state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, config_tx)
            .unwrap()
            .0;
        let channel = new_state
            .mantle_ledger
            .channels()
            .channels
            .get(&channel_id)
            .unwrap();
        assert_eq!(channel.config_tip_hash, config_op.id());
        assert_eq!(channel.tip_message, tip);
    }

    #[test]
    fn test_channel_config_rejected_after_later_config() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let mut state = LedgerState::from_utxos(
            [utxo()],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([0u8; 32]);

        let config_with = |parent, posting_timeframe: u32| {
            ChannelConfigOp::new(
                channel_id,
                parent,
                verifying_key.into(),
                posting_timeframe.into(),
                0.into(),
                NonZero::<u16>::MIN,
                NonZero::<u16>::MIN,
            )
            .unwrap()
        };

        // C1 creates the channel, C2 supersedes it
        let config1 = config_with(MsgId::root(), 0);
        let config1_tx = create_genesis_config_tx(config1.clone());
        state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, config1_tx.clone())
            .unwrap()
            .0;
        let config2 = config_with(config1.id(), 0);
        let config2_tx = create_config_tx(config2, &signing_key);
        state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, config2_tx)
            .unwrap()
            .0;

        // The superseded configuration cannot be re-included after a
        // reorganization abandons its block
        let result = state
            .clone()
            .try_apply_tx_operations::<_, HeaderId>(&eras, config1_tx);
        assert!(matches!(
            result,
            Err(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(
                    mantle::channel::Error::InvalidParent { .. }
                )
            ))
        ));

        // Neither can a sibling extending the same superseded parent
        let sibling = config_with(config1.id(), 1);
        let sibling_tx = create_config_tx(sibling, &signing_key);
        let result = state.try_apply_tx_operations::<_, HeaderId>(&eras, sibling_tx);
        assert!(matches!(
            result,
            Err(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(
                    mantle::channel::Error::InvalidParent { .. }
                )
            ))
        ));
    }

    #[test]
    fn test_inscription_valid_after_config() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let mut state = LedgerState::from_utxos(
            [utxo()],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([0u8; 32]);

        // Create the channel, the message tip is now I1
        let first_inscribe = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![1, 2, 3]),
            parent: MsgId::root(),
            signer: verifying_key.into_unverified(),
        };
        let first_tx = create_signed_tx(
            Op::ChannelInscribe(first_inscribe.clone()),
            &Key::Ed25519(signing_key.clone()),
        );
        state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, first_tx)
            .unwrap()
            .0;

        // A configuration keeping the signer accredited executes
        let config_op = ChannelConfigOp::new(
            channel_id,
            MsgId::root(),
            verifying_key.into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
            NonZero::<u16>::MIN,
        )
        .unwrap();
        let config_tx = create_config_tx(config_op.clone(), &signing_key);
        state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, config_tx)
            .unwrap()
            .0;

        // An inscription signed before the configuration still extends I1
        let second_inscribe = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![4, 5, 6]),
            parent: first_inscribe.id(),
            signer: verifying_key.into_unverified(),
        };
        let second_tx = create_signed_tx(
            Op::ChannelInscribe(second_inscribe.clone()),
            &Key::Ed25519(signing_key),
        );
        let new_state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, second_tx)
            .unwrap()
            .0;
        let channel = new_state
            .mantle_ledger
            .channels()
            .channels
            .get(&channel_id)
            .unwrap();
        assert_eq!(channel.tip_message, second_inscribe.id());
        assert_eq!(channel.config_tip_hash, config_op.id());
    }

    #[test]
    fn test_channel_deposit_operation() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let (sk, utxo) = utxo_with_sk();
        let mut ledger_state = LedgerState::from_utxos(
            [utxo],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([4; 32]);

        // First, create a channel by submitting an inscription
        ledger_state = create_channel(
            ledger_state,
            &eras,
            channel_id,
            &signing_key,
            verifying_key.into_unverified(),
        );
        assert!(
            ledger_state
                .mantle_ledger()
                .channels()
                .channels
                .contains_key(&channel_id)
        );

        // Submit a deposit operation
        let deposit = DepositOp {
            channel_id,
            inputs: BoundedInputs::from(utxo.id()).into(),
            metadata: Metadata::new_unchecked(vec![5, 6, 7, 8]),
        };
        let ops = vec![Op::ChannelDeposit(deposit.clone())];
        let tx = create_multi_signed_tx(ops, vec![&Key::Zk(sk)]);
        let tx_hash = tx.hash();
        let result = ledger_state.try_apply_tx_operations::<_, HeaderId>(&eras, tx);
        let (new_state, balance, _, events, deferred_proofs) = result.unwrap();
        deferred_proofs.verify().unwrap();

        // The deposited note is consumed and re-created as a channel note under
        // a new NoteId.
        let deposited = Utxo::new(deposit.op_id(), 0, utxo.note).id();
        assert!(!new_state.latest_utxos().contains(&utxo.id()));
        assert!(
            !new_state
                .mantle_ledger()
                .channels()
                .is_channel_note(&utxo.id())
        );
        assert!(new_state.latest_utxos().contains(&deposited));
        assert!(
            new_state
                .mantle_ledger()
                .channels()
                .is_channel_note(&deposited)
        );
        assert_eq!(balance, Balance::from(0));

        assert_eq!(events.len(), 1);
        let Some(TxEvent {
            tx_hash: event_tx_hash,
            op_id,
            payload:
                TxEventPayload::Deposit {
                    channel_id: event_channel_id,
                    amount,
                    metadata,
                    notes,
                },
        }) = events.iter().find(|event| {
            matches!(
                event,
                TxEvent {
                    payload: TxEventPayload::Deposit { .. },
                    ..
                }
            )
        })
        else {
            panic!("events should include deposit event")
        };
        assert_eq!(*event_tx_hash, tx_hash);
        assert_eq!(*op_id, deposit.op_id());
        assert_eq!(*event_channel_id, deposit.channel_id);
        assert_eq!(*amount, utxo.note.value);
        assert_eq!(*metadata, deposit.metadata);
        assert_eq!(
            notes.as_slice(),
            &[DepositNote {
                note_id: deposited,
                value: utxo.note.value,
                pk: utxo.note.pk,
            }]
        );
    }

    #[test]
    fn test_channel_withdraw_operation() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let (sk, utxo) = utxo_with_sk();
        let mut ledger_state = LedgerState::from_utxos(
            [utxo],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([9; 32]);

        ledger_state = create_channel(
            ledger_state,
            &eras,
            channel_id,
            &signing_key,
            verifying_key.into_unverified(),
        );

        // Deposit some funds into the channel
        let deposit = DepositOp {
            channel_id,
            inputs: BoundedInputs::from(utxo.id()).into(),
            metadata: Metadata::new_unchecked(vec![5, 6, 7, 8]),
        };
        let deposited = Utxo::new(deposit.op_id(), 0, utxo.note).id();
        let deposit_ops = vec![Op::ChannelDeposit(deposit)];
        let tx = create_multi_signed_tx(deposit_ops, vec![&Key::Zk(sk)]);
        ledger_state = ledger_state
            .try_apply_tx_operations::<_, HeaderId>(&eras, tx)
            .unwrap()
            .0;

        assert!(
            ledger_state
                .mantle_ledger
                .channels()
                .is_channel_note(&deposited)
        );

        // Withdraw the channel note, releasing it back to a regular note. It
        // keeps the NoteId the deposit gave it.
        let withdraw = ChannelWithdrawOp {
            channel_id,
            inputs: BoundedInputs::from(deposited).into(),
        };
        let withdraw_tx = Ops::new(FORK_DIGEST, [Op::ChannelWithdraw(withdraw)]);
        let withdraw_tx_hash = withdraw_tx.hash();
        let withdraw_proof = ChannelMultiSigProof::new(IndexedSignatures::from((
            0,
            signing_key.sign_payload(withdraw_tx_hash.as_signing_bytes()),
        )));

        let signed_tx = create_multi_signed_tx(
            withdraw_tx.to_vec(),
            vec![&Key::MultiSequencer(withdraw_proof)],
        );

        let result = ledger_state.try_apply_tx_operations::<_, HeaderId>(&eras, signed_tx);
        assert!(result.is_ok());

        let (new_state, tx_balance, _, events, deferred_proofs) = result.unwrap();
        deferred_proofs.verify().unwrap();

        assert_eq!(tx_balance, 0);
        // The note is released from the channel and remains spendable in the
        // ledger.
        assert!(
            !new_state
                .mantle_ledger()
                .channels()
                .is_channel_note(&deposited)
        );
        assert!(new_state.latest_utxos().contains(&deposited));
        assert_eq!(events, []);
    }

    // A transaction can create a channel, fund it and spend from it, so the fee
    // estimator has to follow the thresholds the transaction itself sets, not
    // only the ones the pre-transaction state holds.
    #[test]
    fn test_fee_estimate_covers_config_deposit_and_withdraw_in_one_tx() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let (sk, utxo) = utxo_with_sk();
        let ledger_state = LedgerState::from_utxos(
            [utxo],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([0u8; 32]);

        // The channel doesn't exist yet, so this configuration carries an empty
        // proof and accredits the key the withdraw is signed with.
        let config_op = ChannelConfigOp::new(
            channel_id,
            MsgId::root(),
            verifying_key.into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
            NonZero::<u16>::MIN,
        )
        .unwrap();
        let deposit = DepositOp {
            channel_id,
            inputs: BoundedInputs::from(utxo.id()).into(),
            metadata: Metadata::new_unchecked(vec![5, 6, 7, 8]),
        };
        let deposited = Utxo::new(deposit.op_id(), 0, utxo.note).id();
        let withdraw = ChannelWithdrawOp {
            channel_id,
            inputs: BoundedInputs::from(deposited).into(),
        };
        let ops = vec![
            Op::ChannelConfig(config_op),
            Op::ChannelDeposit(deposit),
            Op::ChannelWithdraw(withdraw),
        ];

        let tx_hash = Ops::new(FORK_DIGEST, TxList::new_unchecked(ops.clone())).hash();
        let genesis_key = Key::MultiSequencer(ChannelMultiSigProof::empty());
        let deposit_key = Key::Zk(sk);
        let withdraw_key = Key::MultiSequencer(ChannelMultiSigProof::new(IndexedSignatures::from(
            (0, signing_key.sign_payload(tx_hash.as_signing_bytes())),
        )));
        let tx = create_multi_signed_tx(ops, vec![&genesis_key, &deposit_key, &withdraw_key]);

        // The estimator only sees the state before the transaction, where the
        // channel does not exist yet.
        let prices = GasPrices::default();
        let gas_context = OpsGasContext::from_channels(
            ledger_state.mantle_ledger().channels(),
            prices.clone(),
            config().gas_profile,
        );
        let predicted = tx.op_refs().total_gas_cost(&gas_context).unwrap();

        let (_, tx_balance, execution_gas, _, deferred_proofs) = ledger_state
            .try_apply_tx_operations::<_, HeaderId>(&eras, tx.clone())
            .unwrap();
        deferred_proofs.verify().unwrap();
        assert_eq!(tx_balance, 0);

        let storage_gas = Gas::new(tx.storage_size() as u64);
        let charged = GasCost::calculate(execution_gas, prices.execution_base_gas_price)
            .unwrap()
            .checked_add(GasCost::calculate(storage_gas, prices.storage_gas_price).unwrap())
            .unwrap();

        assert_eq!(predicted, charged);
    }

    // An inscription creates the channel when it does not exist, so the config
    // following it is verified against a threshold of 1 rather than 0. Predict
    // 0 and the transaction is funded short and rejected.
    #[test]
    fn test_fee_estimate_covers_inscribe_then_config_in_one_tx() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_utxos(
            [utxo()],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([0u8; 32]);

        let inscribe_op = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![1, 2, 3]),
            parent: MsgId::root(),
            signer: verifying_key.into_unverified(),
        };
        let config_op = ChannelConfigOp::new(
            channel_id,
            MsgId::root(),
            verifying_key.into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
            NonZero::<u16>::MIN,
        )
        .unwrap();
        let ops = vec![
            Op::ChannelInscribe(inscribe_op),
            Op::ChannelConfig(config_op),
        ];

        let tx_hash = Ops::new(FORK_DIGEST, TxList::new_unchecked(ops.clone())).hash();
        let inscribe_key = Key::Ed25519(signing_key.clone());
        let config_key = Key::MultiSequencer(ChannelMultiSigProof::new(IndexedSignatures::from((
            0,
            signing_key.sign_payload(tx_hash.as_signing_bytes()),
        ))));
        let tx = create_multi_signed_tx(ops, vec![&inscribe_key, &config_key]);

        let prices = GasPrices::default();
        let gas_context = OpsGasContext::from_channels(
            state.mantle_ledger().channels(),
            prices.clone(),
            config().gas_profile,
        );
        let predicted = tx.op_refs().total_gas_cost(&gas_context).unwrap();

        let (_, _, execution_gas, _, deferred_proofs) = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, tx.clone())
            .unwrap();
        deferred_proofs.verify().unwrap();

        // The config is priced against the channel the inscription created.
        assert_eq!(execution_gas.into_inner(), 56 + 56);

        let storage_gas = Gas::new(tx.storage_size() as u64);
        let charged = GasCost::calculate(execution_gas, prices.execution_base_gas_price)
            .unwrap()
            .checked_add(GasCost::calculate(storage_gas, prices.storage_gas_price).unwrap())
            .unwrap();

        assert_eq!(predicted, charged);
    }

    // The inscription creates the channel, so the withdraw that follows is
    // priced against `DEFAULT_TRANSFER_THRESHOLD` rather than 0.
    #[test]
    fn test_fee_estimate_covers_inscribe_deposit_and_withdraw_in_one_tx() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let (sk, utxo) = utxo_with_sk();
        let ledger_state = LedgerState::from_utxos(
            [utxo],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([0u8; 32]);

        let inscribe_op = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![1, 2, 3]),
            parent: MsgId::root(),
            signer: verifying_key.into_unverified(),
        };
        let deposit = DepositOp {
            channel_id,
            inputs: BoundedInputs::from(utxo.id()).into(),
            metadata: Metadata::new_unchecked(vec![5, 6, 7, 8]),
        };
        let deposited = Utxo::new(deposit.op_id(), 0, utxo.note).id();
        let withdraw = ChannelWithdrawOp {
            channel_id,
            inputs: BoundedInputs::from(deposited).into(),
        };
        let ops = vec![
            Op::ChannelInscribe(inscribe_op),
            Op::ChannelDeposit(deposit),
            Op::ChannelWithdraw(withdraw),
        ];

        let tx_hash = Ops::new(FORK_DIGEST, TxList::new_unchecked(ops.clone())).hash();
        let inscribe_key = Key::Ed25519(signing_key.clone());
        let deposit_key = Key::Zk(sk);
        let withdraw_key = Key::MultiSequencer(ChannelMultiSigProof::new(IndexedSignatures::from(
            (0, signing_key.sign_payload(tx_hash.as_signing_bytes())),
        )));
        let tx = create_multi_signed_tx(ops, vec![&inscribe_key, &deposit_key, &withdraw_key]);

        let prices = GasPrices::default();
        let gas_context = OpsGasContext::from_channels(
            ledger_state.mantle_ledger().channels(),
            prices.clone(),
            config().gas_profile,
        );
        let predicted = tx.op_refs().total_gas_cost(&gas_context).unwrap();

        let (_, _, execution_gas, _, deferred_proofs) = ledger_state
            .try_apply_tx_operations::<_, HeaderId>(&eras, tx.clone())
            .unwrap();
        deferred_proofs.verify().unwrap();
        assert_eq!(execution_gas.into_inner(), 56 + 590 + 56);

        let storage_gas = Gas::new(tx.storage_size() as u64);
        let charged = GasCost::calculate(execution_gas, prices.execution_base_gas_price)
            .unwrap()
            .checked_add(GasCost::calculate(storage_gas, prices.storage_gas_price).unwrap())
            .unwrap();

        assert_eq!(predicted, charged);
    }

    // The same sequence, ending in a transfer rather than a withdraw.
    #[test]
    fn test_fee_estimate_covers_inscribe_deposit_and_transfer_in_one_tx() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let (sk, utxo) = utxo_with_sk();
        let ledger_state = LedgerState::from_utxos(
            [utxo],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([0u8; 32]);

        let inscribe_op = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![1, 2, 3]),
            parent: MsgId::root(),
            signer: verifying_key.into_unverified(),
        };
        let deposit = DepositOp {
            channel_id,
            inputs: BoundedInputs::from(utxo.id()).into(),
            metadata: Metadata::new_unchecked(vec![5, 6, 7, 8]),
        };
        let deposited = Utxo::new(deposit.op_id(), 0, utxo.note).id();
        let transfer = ChannelTransferOp {
            channel_id,
            inputs: BoundedInputs::from(deposited).into(),
            outputs: Outputs::try_new(vec![utxo.note]).unwrap(),
        };
        let ops = vec![
            Op::ChannelInscribe(inscribe_op),
            Op::ChannelDeposit(deposit),
            Op::ChannelTransfer(transfer),
        ];

        let tx_hash = Ops::new(FORK_DIGEST, TxList::new_unchecked(ops.clone())).hash();
        let inscribe_key = Key::Ed25519(signing_key.clone());
        let deposit_key = Key::Zk(sk);
        let transfer_key = Key::MultiSequencer(ChannelMultiSigProof::new(IndexedSignatures::from(
            (0, signing_key.sign_payload(tx_hash.as_signing_bytes())),
        )));
        let tx = create_multi_signed_tx(ops, vec![&inscribe_key, &deposit_key, &transfer_key]);

        let prices = GasPrices::default();
        let gas_context = OpsGasContext::from_channels(
            ledger_state.mantle_ledger().channels(),
            prices.clone(),
            config().gas_profile,
        );
        let predicted = tx.op_refs().total_gas_cost(&gas_context).unwrap();

        let (_, _, execution_gas, _, deferred_proofs) = ledger_state
            .try_apply_tx_operations::<_, HeaderId>(&eras, tx.clone())
            .unwrap();
        deferred_proofs.verify().unwrap();
        assert_eq!(execution_gas.into_inner(), 56 + 590 + 56);

        let storage_gas = Gas::new(tx.storage_size() as u64);
        let charged = GasCost::calculate(execution_gas, prices.execution_base_gas_price)
            .unwrap()
            .checked_add(GasCost::calculate(storage_gas, prices.storage_gas_price).unwrap())
            .unwrap();

        assert_eq!(predicted, charged);
    }

    #[test]
    fn test_channel_deposit_is_not_replayable_after_withdraw() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let (sk, utxo) = utxo_with_sk();
        let mut ledger_state = LedgerState::from_utxos(
            [utxo],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([9; 32]);

        ledger_state = create_channel(
            ledger_state,
            &eras,
            channel_id,
            &signing_key,
            verifying_key.into_unverified(),
        );

        let deposit = DepositOp {
            channel_id,
            inputs: BoundedInputs::from(utxo.id()).into(),
            metadata: Metadata::new_unchecked(vec![5, 6, 7, 8]),
        };
        let deposited = Utxo::new(deposit.op_id(), 0, utxo.note).id();
        let deposit_tx =
            create_multi_signed_tx(vec![Op::ChannelDeposit(deposit)], vec![&Key::Zk(sk)]);
        ledger_state = ledger_state
            .try_apply_tx_operations::<_, HeaderId>(&eras, deposit_tx.clone())
            .unwrap()
            .0;

        // Withdraw releases the channel note under the NoteId the deposit gave
        // it, so the original input never comes back to the ledger.
        let withdraw_tx = Ops::new(
            FORK_DIGEST,
            [Op::ChannelWithdraw(ChannelWithdrawOp {
                channel_id,
                inputs: BoundedInputs::from(deposited).into(),
            })],
        );
        let withdraw_proof = ChannelMultiSigProof::new(IndexedSignatures::from((
            0,
            signing_key.sign_payload(withdraw_tx.hash().as_signing_bytes()),
        )));
        let signed_withdraw = create_multi_signed_tx(
            withdraw_tx.to_vec(),
            vec![&Key::MultiSequencer(withdraw_proof)],
        );
        ledger_state = ledger_state
            .try_apply_tx_operations::<_, HeaderId>(&eras, signed_withdraw)
            .unwrap()
            .0;

        assert!(!ledger_state.latest_utxos().contains(&utxo.id()));

        // Replaying the signed deposit fails: its input no longer exists.
        let result = ledger_state.try_apply_tx_operations::<_, HeaderId>(&eras, deposit_tx);
        assert!(result.is_err());
    }

    #[test]
    fn test_channel_withdraw_invalid_helper_backed_proof_fails_on_apply() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let (sk, utxo) = utxo_with_sk();
        let mut ledger_state = LedgerState::from_utxos(
            [utxo],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([10; 32]);

        ledger_state = create_channel(
            ledger_state,
            &eras,
            channel_id,
            &signing_key,
            verifying_key.into_unverified(),
        );

        // Deposit some funds into the channel
        let deposit = DepositOp {
            channel_id,
            inputs: BoundedInputs::from(utxo.id()).into(),
            metadata: Metadata::empty(),
        };
        let deposited = Utxo::new(deposit.op_id(), 0, utxo.note).id();
        let deposit_ops = vec![Op::ChannelDeposit(deposit)];
        let tx = create_multi_signed_tx(deposit_ops, vec![&Key::Zk(sk)]);
        ledger_state = ledger_state
            .try_apply_tx_operations::<_, HeaderId>(&eras, tx)
            .unwrap()
            .0;
        // The deposit re-created the note as a channel note
        assert!(
            ledger_state
                .mantle_ledger()
                .channels()
                .is_channel_note(&deposited)
        );

        // Try to withdraw the channel note, but with an invalid proof
        let withdraw = ChannelWithdrawOp {
            channel_id,
            inputs: BoundedInputs::from(deposited).into(),
        };
        let wrong_key = Ed25519Key::from_bytes(&[42; 32]);
        let withdraw_tx = Ops::new(FORK_DIGEST, [Op::ChannelWithdraw(withdraw)]);
        let withdraw_tx_hash = withdraw_tx.hash();
        let invalid_proof = ChannelMultiSigProof::new(IndexedSignatures::from((
            0,
            wrong_key.sign_payload(withdraw_tx_hash.as_signing_bytes()),
        )));

        let signed_tx = create_multi_signed_tx(
            withdraw_tx.to_vec(),
            vec![&Key::MultiSequencer(invalid_proof), &Key::EmptyZk],
        );

        let err = ledger_state
            .clone()
            .try_apply_tx_operations::<_, HeaderId>(&eras, signed_tx)
            .err()
            .unwrap();
        assert_eq!(
            err,
            LedgerError::VerificationError(VerificationError::ChannelVerificationError(
                mantle::channel::Error::InvalidSignature
            ))
        );

        // The rejected withdraw left the note owned by the channel
        assert!(
            ledger_state
                .mantle_ledger()
                .channels()
                .is_channel_note(&deposited)
        );
    }

    #[test]
    fn test_invalid_parent_error() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let mut state = LedgerState::from_utxos(
            [utxo()],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (signing_key, verifying_key) = create_test_keys();
        let channel_id = ChannelId::from([5; 32]);

        // First, create a channel with one message
        let first_inscribe = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![1, 2, 3]),
            parent: MsgId::root(),
            signer: verifying_key.into_unverified(),
        };

        let first_tx = create_signed_tx(
            Op::ChannelInscribe(first_inscribe),
            &Key::Ed25519(signing_key.clone()),
        );
        state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, first_tx)
            .unwrap()
            .0;

        // Now try to add a message with wrong parent
        let wrong_parent = MsgId::from([99; 32]);
        let second_inscribe = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![4, 5, 6]),
            parent: wrong_parent,
            signer: verifying_key.into_unverified(),
        };

        let second_tx = create_signed_tx(
            Op::ChannelInscribe(second_inscribe),
            &Key::Ed25519(signing_key.clone()),
        );
        let result = state
            .clone()
            .try_apply_tx_operations::<_, HeaderId>(&eras, second_tx);
        assert!(matches!(
            result,
            Err(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(
                    mantle::channel::Error::InvalidParent { .. }
                )
            ))
        ));

        // Writing into an empty channel with a parent != MsgId::root() should
        // also fail
        let empty_channel_id = ChannelId::from([8; 32]);
        let empty_inscribe = InscriptionOp {
            channel_id: empty_channel_id,
            inscription: Inscription::new_unchecked(vec![7, 8, 9]),
            parent: MsgId::from([1; 32]), // non-root parent
            signer: verifying_key.into_unverified(),
        };

        let empty_tx = create_signed_tx(
            Op::ChannelInscribe(empty_inscribe),
            &Key::Ed25519(signing_key),
        );
        let empty_result = state.try_apply_tx_operations::<_, HeaderId>(&eras, empty_tx);
        assert!(matches!(
            empty_result,
            Err(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(
                    mantle::channel::Error::InvalidParent { .. }
                )
            ))
        ));
    }

    #[test]
    fn test_unauthorized_signer_error() {
        let test_config = config();
        let eras = single_era(test_config.clone());
        let mut state = LedgerState::from_utxos(
            [utxo()],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (signing_key, verifying_key) = create_test_keys();
        let (unauthorized_signing_key, unauthorized_verifying_key) = create_test_keys_with_seed(3);
        let channel_id = ChannelId::from([6; 32]);

        // First, create a channel with authorized signer
        let first_inscribe = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![1, 2, 3]),
            parent: MsgId::root(),
            signer: verifying_key.into_unverified(),
        };

        let correct_parent = first_inscribe.id();
        let first_tx = create_signed_tx(
            Op::ChannelInscribe(first_inscribe),
            &Key::Ed25519(signing_key),
        );
        state = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, first_tx)
            .unwrap()
            .0;

        // Now try to add a message with unauthorized signer
        let second_inscribe = InscriptionOp {
            channel_id,
            inscription: Inscription::new_unchecked(vec![4, 5, 6]),
            parent: correct_parent,
            signer: unauthorized_verifying_key.into_unverified(),
        };

        let second_tx = create_signed_tx(
            Op::ChannelInscribe(second_inscribe),
            &Key::Ed25519(unauthorized_signing_key),
        );
        let result = state.try_apply_tx_operations::<_, HeaderId>(&eras, second_tx);
        assert!(matches!(
            result,
            Err(LedgerError::VerificationError(
                VerificationError::ChannelVerificationError(
                    mantle::channel::Error::UnauthorizedSigner { .. }
                )
            ))
        ));
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "Test function")]
    fn test_multiple_operations_in_transaction() {
        // Create channel 1 by posting an inscription
        // Create channel 2 by posting an inscription
        // Change the keys for channel 1
        // Post another inscription in channel 1
        let test_config = config();
        let eras = single_era(test_config.clone());
        let state = LedgerState::from_utxos(
            [utxo()],
            &test_config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let (sk1, vk1) = create_test_keys_with_seed(1);
        let (sk2, vk2) = create_test_keys_with_seed(2);
        let (sk3, vk3) = create_test_keys_with_seed(3);
        let (_, vk4) = create_test_keys_with_seed(4);

        let channel1 = ChannelId::from([10; 32]);
        let channel2 = ChannelId::from([20; 32]);

        let inscribe_op1 = InscriptionOp {
            channel_id: channel1,
            inscription: Inscription::new_unchecked(vec![1, 2, 3]),
            parent: MsgId::root(),
            signer: vk1.into_unverified(),
        };

        let inscribe_op2 = InscriptionOp {
            channel_id: channel2,
            inscription: Inscription::new_unchecked(vec![4, 5, 6]),
            parent: MsgId::root(),
            signer: vk2.into_unverified(),
        };

        let config_op = ChannelConfigOp::new(
            channel1,
            MsgId::root(),
            [vk3, vk4].into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
            NonZero::<u16>::MIN,
        )
        .unwrap();

        let inscribe_op3 = InscriptionOp {
            channel_id: channel1,
            inscription: Inscription::new_unchecked(vec![7, 8, 9]),
            parent: inscribe_op1.id(),
            signer: vk3.into_unverified(),
        };

        let ops = vec![
            Op::ChannelInscribe(inscribe_op1),
            Op::ChannelInscribe(inscribe_op2),
            Op::ChannelConfig(config_op.clone()),
            Op::ChannelInscribe(inscribe_op3.clone()),
        ];
        let config_tx = Ops::new(FORK_DIGEST, TxList::new_unchecked(ops.clone()));
        let config_tx_hash = config_tx.hash();
        let config_proof = ChannelMultiSigProof::new(IndexedSignatures::from((
            0,
            sk1.sign_payload(config_tx_hash.as_signing_bytes()),
        )));

        let tx = create_multi_signed_tx(
            ops,
            vec![
                &Key::Ed25519(sk1),
                &Key::Ed25519(sk2),
                &Key::MultiSequencer(config_proof),
                &Key::Ed25519(sk3),
            ],
        );

        let result = state
            .try_apply_tx_operations::<_, HeaderId>(&eras, tx)
            .unwrap()
            .0;

        assert!(
            result
                .mantle_ledger
                .channels()
                .channels
                .contains_key(&channel1)
        );
        assert!(
            result
                .mantle_ledger
                .channels()
                .channels
                .contains_key(&channel2)
        );
        assert_eq!(
            result
                .mantle_ledger
                .channels()
                .channels
                .get(&channel1)
                .unwrap()
                .tip_message,
            inscribe_op3.id()
        );
        assert_eq!(
            result
                .mantle_ledger
                .channels()
                .channels
                .get(&channel1)
                .unwrap()
                .config_tip_hash,
            config_op.id()
        );
    }

    /// The Blend rewards refuse every activity until they have a target epoch,
    /// so an active message reporting one fails verification, before anything
    /// is executed.
    #[test]
    fn active_message_the_service_rewards_refuse_fails_verification() {
        let leader_utxo = utxo();
        let (_sdp_utxo_key, sdp_utxo) = utxo_with_sk();
        let config = config();
        let epoch_length = config.epoch_length();
        let (mut ledger, genesis) = ledger(&[leader_utxo, sdp_utxo], config);
        let (declared, declare, zk_key) = apply_and_add_utxo_and_declaration(
            &mut ledger,
            genesis,
            epoch_length,
            leader_utxo,
            utxo(),
            sdp_utxo,
        );

        let state = ledger.states[&declared].clone();
        let created = state
            .mantle_ledger
            .sdp_ledger()
            .get_declaration(&declare.id())
            .expect("the declaration was applied")
            .created;
        let epoch_state = state.cryptarchia_ledger.epoch_state.clone();
        let active_op = SDPActiveOp {
            declaration_id: declare.id(),
            nonce: Nonce::new(created, 1),
            metadata: ActivityMetadata::Blend(Box::new(generate_activity_proof(
                &zk_key,
                &epoch_state,
                &epoch_state,
                &ledger
                    .era_schedule()
                    .genesis()
                    .parameters
                    .sdp_config
                    .service_rewards_params
                    .blend,
            ))),
        };
        let tx = create_signed_tx(Op::SDPActive(active_op), &Key::Zk(zk_key));

        assert_eq!(
            state
                .try_apply_tx_operations::<_, HeaderId>(ledger.era_schedule(), tx)
                .err(),
            Some(LedgerError::VerificationError(
                VerificationError::SDPVerificationError(SdpError::RejectedActivity(
                    ActivityError::TargetEpochNotSet
                ))
            ))
        );
    }

    /// Tests the snapshot-finalization-delay scenario behind the
    /// `inactivity_period >= SNAPSHOT_FINALIZATION_DELAY` invariant:
    ///
    ///   - A declaration is created at epoch 3 — `active = created +
    ///     SNAPSHOT_FINALIZATION_DELAY = 5`.
    ///   - An activity message accepted at epoch 6 refreshes the live SDP's
    ///     `active` to 6.
    ///   - But the snapshot for epoch 7 was built at the 5→6 transition, before
    ///     the activity message landed. The snapshot sees the decl with
    ///     `active=5`, not 6.
    ///
    /// With `inactivity_period = SNAPSHOT_FINALIZATION_DELAY = 2`, the
    /// filter at epoch 7 is `5 + 2 ≥ 7` → INCLUDED. The decl survives the
    /// finalization-delay gap.
    #[test]
    fn snapshot_includes_decl_when_active_refresh_lags_finalization() {
        let leader_utxo = utxo();
        let (_sdp_utxo_key, sdp_utxo) = utxo_with_sk();
        let new_utxo_1 = utxo();
        let new_utxo_2 = utxo();
        let config = config();
        let epoch_length = config.epoch_length();
        let (mut ledger, genesis) = ledger(&[leader_utxo, sdp_utxo], config);

        // Declare at the first slot of epoch 3 — `active = 3 + 2 = 5`.
        let h_1 = update_ledger(&mut ledger, genesis, epoch_length, leader_utxo).unwrap();
        let h_2 = update_ledger(&mut ledger, h_1, 2 * epoch_length, leader_utxo).unwrap();
        let (h_3, declare, zk_key) = apply_and_add_utxo_and_declaration(
            &mut ledger,
            h_2,
            3 * epoch_length,
            leader_utxo,
            new_utxo_1,
            sdp_utxo,
        );

        // Advance to the first slot of epoch 6 and submit an Active message.
        // This sets the live SDP's `active` to 6.
        let h_4 = update_ledger(&mut ledger, h_3, 4 * epoch_length, leader_utxo).unwrap();
        let h_5 = update_ledger(&mut ledger, h_4, 5 * epoch_length, leader_utxo).unwrap();
        let epoch5 = ledger.states[&h_5].cryptarchia_ledger.epoch_state.clone();
        let h_6 = apply_and_add_utxo_and_activity(
            &mut ledger,
            h_5,
            6 * epoch_length,
            &epoch5,
            leader_utxo,
            new_utxo_2,
            declare.id(),
            &zk_key,
            Nonce::new(Epoch::new(3), 1),
        );

        // Advance to epoch 7. The snapshot for epoch 7 was built at the 5→6
        // transition, before the epoch-6 Active was applied.
        let h_7 = update_ledger(&mut ledger, h_6, 7 * epoch_length, leader_utxo).unwrap();
        assert_eq!(
            ledger.states[&h_7].cryptarchia_ledger.epoch_state.epoch,
            Epoch::new(7)
        );
        let decl = declaration_in_snapshot(&ledger, &h_7, &declare.id()).expect(
            "decl must be in the epoch-7 because inactivity_period >= SNAPSHOT_FINALIZATION_DELAY",
        );
        assert_eq!(
            decl.active,
            Epoch::new(5),
            "decl must have active=5 because the snapshot was taken at the end of epoch 5 before the activity message was accepted"
        );

        // Advance to epoch 8. The snapshot for epoch 8 was built at the 6→7
        // transition, after the epoch-6 Active was applied.
        let h_8 = update_ledger(&mut ledger, h_7, 8 * epoch_length, leader_utxo).unwrap();
        assert_eq!(
            ledger.states[&h_8].cryptarchia_ledger.epoch_state.epoch,
            Epoch::new(8)
        );
        let decl = declaration_in_snapshot(&ledger, &h_8, &declare.id()).expect(
            "decl must be in the epoch-7 because inactivity_period >= SNAPSHOT_FINALIZATION_DELAY",
        );
        assert_eq!(
            decl.active,
            Epoch::new(6),
            "decl must have active=6 because the snapshot was taken at the end of epoch 6 after the activity message was accepted"
        );
    }

    // TODO: Update this test to work with the new SDP API
    // This test needs to be rewritten to use the new SDP ledger API which no
    // longer exposes get_declaration() or uses declaration_id() methods.
    // #[test]
    // #[expect(clippy::, reason = "Test function.")]
    #[test]
    fn _test_sdp_withdraw_operation() {
        // This test has been disabled pending API updates
    }

    #[test]
    fn test_fee_rejection() {
        let utxo = utxo();
        let config = config();
        let eras = single_era(config.clone());
        let mut ledger = LedgerState::from_utxos(
            [utxo],
            &config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        update_ledger_prices(&mut ledger, 1, 1);

        let mut output_note = Note::new(1, ZkPublicKey::new(BigUint::from(0u8).into()));
        let sk = ZkKey::from(BigUint::from(0u8));
        let tx = create_tx(
            vec![utxo.id()],
            vec![output_note],
            std::slice::from_ref(&sk),
        );
        // Pays 2925 fees = 2705 execution base fee + 0 execution tip + 220
        // storage
        let gas_context = OpsGasContext::from_channels(
            &Channels::new(),
            ledger.get_gas_prices(),
            config.gas_profile,
        );
        let fees = tx.op_refs().total_gas_cost(&gas_context).unwrap();
        output_note.value = utxo.note.value - fees.into_inner();
        let tx = create_tx(vec![utxo.id()], vec![output_note], &[sk])
            .preverify()
            .unwrap();

        let result = ledger
            .clone()
            .try_apply_block_contents::<_, HeaderId>(&eras, std::iter::once(tx.clone()));
        // The `unwrap` should succeed because the user pays at least the base
        // fee of 2705
        let _apply_result = result.unwrap();

        ledger.cryptarchia_ledger = ledger.cryptarchia_ledger.set_execution_base_fee(10.into());

        let err = ledger
            .try_apply_block_contents::<_, HeaderId>(&eras, std::iter::once(tx))
            .err()
            .unwrap();
        // The transaction should be rejected because the price indicated for
        // execution doesn't cover the base fee that cost 27 050
        assert_eq!(err, LedgerError::InsufficientBalance);
    }

    #[test]
    fn a_transaction_whose_fork_digest_the_era_does_not_accept_is_rejected() {
        let utxo = utxo();
        let config = config();
        let ledger = LedgerState::from_utxos(
            [utxo],
            &config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        let other_fork = ForkDigest::new([0x22; 32]);
        let mantle_tx = Ops::new(
            other_fork,
            [Op::Transfer(TransferOp::new(
                Inputs::try_new(vec![utxo.id()]).unwrap(),
                Outputs::try_new(vec![]).unwrap(),
            ))],
        );
        let ops_proofs = OpProofs::from([OpProof::ZkSig(
            ZkKey::multi_sign(
                &[ZkKey::from(BigUint::from(0u8))],
                &mantle_tx.hash().to_fr(),
            )
            .unwrap(),
        )]);
        let tx = SignedOps::from_parts(mantle_tx, ops_proofs)
            .unwrap()
            .preverify()
            .unwrap();

        let err = ledger
            .try_apply_block_contents::<_, HeaderId>(&single_era(config), std::iter::once(tx))
            .err()
            .unwrap();
        assert_eq!(err, LedgerError::UnacceptedForkDigest(other_fork));
    }

    #[test]
    fn test_priority_fees_go_to_leader() {
        let utxo = utxo();
        let config = config();
        let eras = single_era(config.clone());
        let mut ledger = LedgerState::from_utxos(
            [utxo],
            &config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );

        let mut output_note = Note::new(1, ZkPublicKey::new(BigUint::from(0u8).into()));
        let sk = ZkKey::from(BigUint::from(0u8));
        let tx = create_tx(
            vec![utxo.id()],
            vec![output_note],
            std::slice::from_ref(&sk),
        );
        update_ledger_prices(&mut ledger, 1, 1);
        // The tx pays 794 fees = 590 execution base fee + 0 execution tip + 204
        // storage
        let gas_context = OpsGasContext::from_channels(
            &Channels::new(),
            ledger.get_gas_prices(),
            config.gas_profile,
        );
        let fees = tx.op_refs().total_gas_cost(&gas_context).unwrap();
        output_note.value = utxo.note.value - fees.into_inner();
        let tx = create_tx(
            vec![utxo.id()],
            vec![output_note],
            std::slice::from_ref(&sk),
        )
        .preverify()
        .unwrap();

        let result = ledger
            .clone()
            .try_apply_block_contents::<_, HeaderId>(&eras, std::iter::once(tx));
        // The `unwrap` should succeed because the user pays at least the base
        // fee of 794
        let (no_priority_fee_ledger, events, _) = result.unwrap();
        assert_eq!(events, []);

        // The tx ays 1794 fees = 590 execution base fee + 1000 execution tip +
        // 204 storage
        output_note.value = utxo.note.value - fees.into_inner() - 1000;
        let tx = create_tx(
            vec![utxo.id()],
            vec![output_note],
            std::slice::from_ref(&sk),
        )
        .preverify()
        .unwrap();

        let result = ledger.try_apply_block_contents::<_, HeaderId>(&eras, std::iter::once(tx));
        // The `unwrap` should succeed because the user pays at least the base
        // fee of 794
        let (priority_fee_ledger, events, _) = result.unwrap();

        assert_eq!(
            no_priority_fee_ledger
                .mantle_ledger
                .leaders
                .get_pending_rewards()
                + 1000,
            priority_fee_ledger
                .mantle_ledger
                .leaders
                .get_pending_rewards()
        );
        assert_eq!(events, []);
    }

    #[test]
    fn test_apply_contents_accumulates_storage_gas() {
        let utxo = utxo();
        let config = config();
        let eras = single_era(config.clone());
        let mut ledger = LedgerState::from_utxos(
            [utxo],
            &config,
            GENESIS_POW_REWARD_POOL,
            &ConsensusExcludedKeys::empty(),
        );
        update_ledger_prices(&mut ledger, 1, 1);

        // No outputs: the whole input covers the gas cost and the remainder is
        // tipped. We only assert on the storage counter, not the tip, so the
        // exact balance is irrelevant.
        let sk = ZkKey::from(BigUint::from(0u8));
        let tx = create_tx(vec![utxo.id()], vec![], std::slice::from_ref(&sk))
            .preverify()
            .unwrap();

        // The tx must consume a non-zero amount of storage gas for the check to
        // be meaningful.
        let storage_gas = Gas::new(tx.storage_size() as u64);
        assert!(storage_gas.into_inner() > 0);

        let (applied, _, _) = ledger
            .try_apply_block_contents::<_, HeaderId>(&eras, std::iter::once(tx))
            .unwrap();

        // Storage gas consumed by the tx should be accumulated in the ledger
        assert_eq!(
            applied.cryptarchia_ledger.storage_gas_consumed_in_epoch(),
            storage_gas
        );
    }

    #[test]
    fn test_leader_claim_operation() {
        let leaders = LeaderState::new();
        // Add 3 vouchers (blocks) at epoch 1
        let leaders = leaders.try_apply_header(1.into(), Fr::ZERO.into()).unwrap();
        let leaders = leaders.try_apply_header(1.into(), Fr::ONE.into()).unwrap();
        let leaders = leaders
            .try_apply_header(1.into(), Fr::from(2u64).into())
            .unwrap();
        // Advance to epoch 2 by adding a voucher (block)
        let mut leaders = leaders
            .try_apply_header(2.into(), Fr::from(3u64).into())
            .unwrap();
        // Set rewards to 300 which can be distributed to the 3 vouchers
        // collected so far (during epoch 1).
        leaders.update_rewards(300);

        // For each of the 3 vouchers, claim the reward.
        for nf in [Fr::ZERO, Fr::ONE, Fr::from(2u64)] {
            assert_eq!(leaders.reward_amount(), 100);
            let op = LeaderClaimOp {
                rewards_root: *leaders.vouchers_snapshot_root(),
                voucher_nullifier: nf.into(),
                pk: ZkPublicKey::zero(),
            };
            let signed_operation = SignedOperation::<_, _, StandardMode>::new(
                op,
                Groth16LeaderClaimProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
            )
            .into_state_trusted();
            // Skip `op.validate` in this test to avoid having to generate a
            // valid proof
            let (result, _events) = signed_operation
                .execute(LeaderClaimExecutionContext {
                    nullifiers: leaders.nullifiers_cloned(),
                    reward_amount: leaders.reward_amount(),
                    claimable_rewards: leaders.claimable_rewards(),
                    utxos: Utxos::new(),
                    tx_hash: TxHash::from([0u8; 32]),
                })
                .unwrap();
            leaders.update_nullifiers(result.nullifiers);
            leaders.update_rewards(result.claimable_rewards);

            assert_eq!(result.utxos.size(), 1);
            let (_, (utxo, _)) = result.utxos.utxos().iter().next().unwrap();
            assert_eq!(utxo.note.value, 100);
        }

        // All rewards have been claimed.
        assert_eq!(leaders.claimable_rewards(), 0);
    }

    #[test]
    fn test_duplicate_leader_claim_is_rejected() {
        let leaders = LeaderState::new();
        // Add a voucher (block) at epoch 1
        let leaders = leaders.try_apply_header(1.into(), Fr::ZERO.into()).unwrap();
        // Advance to epoch 2 by adding a voucher (block)
        let mut leaders = leaders.try_apply_header(2.into(), Fr::ONE.into()).unwrap();
        // Set rewards to 100 which can be distributed to the vouchers
        // collected so far (during epoch 1).
        leaders.update_rewards(100);

        // Claim the reward for the 1st voucher.
        let op = LeaderClaimOp {
            rewards_root: *leaders.vouchers_snapshot_root(),
            voucher_nullifier: Fr::ZERO.into(), // nf of the 1st voucher
            pk: ZkPublicKey::zero(),
        };
        let signed_operation = SignedOperation::<_, _, StandardMode>::new(
            op,
            Groth16LeaderClaimProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
        );
        let preverified_signed_operation = signed_operation.into_state_trusted::<Preverified>();
        let executable_signed_operation = preverified_signed_operation.clone().into_state_trusted();

        // Skip `op.validate` in this test to avoid having to generate a valid
        // proof
        let (result, _events) = executable_signed_operation
            .execute(LeaderClaimExecutionContext {
                nullifiers: leaders.nullifiers_cloned(),
                reward_amount: leaders.reward_amount(),
                claimable_rewards: leaders.claimable_rewards(),
                utxos: Utxos::new(),
                tx_hash: TxHash::from([0u8; 32]),
            })
            .unwrap();
        leaders.update_nullifiers(result.nullifiers);
        leaders.update_rewards(result.claimable_rewards);
        assert_eq!(result.utxos.size(), 1);
        let (_, (utxo, _)) = result.utxos.utxos().iter().next().unwrap();
        assert_eq!(utxo.note.value, 100);

        // Try to claim the reward using the same nullifier.
        let tx_hash = TxHash::from([0u8; 32]);
        let tx_hash_view = TxHashView::from(tx_hash);
        let err = preverified_signed_operation
            .verify(&LeaderClaimVerificationContext {
                nullifiers: leaders.nullifiers(),
                claimable_vouchers_root: leaders.vouchers_snapshot_root(),
                tx_hash_view: &tx_hash_view,
            })
            .err()
            .unwrap();
        assert_eq!(err, LeaderClaimError::DuplicatedVoucherNullifier);
    }

    mod pow {
        use std::num::NonZeroU64;

        use lb_core::mantle::ops::{
            NoOpProof,
            pow::{ClaimPowRewardError, ClaimPowRewardOp, PowTarget},
        };

        use super::*;
        use crate::config::RewardPoWConfig;

        /// A reward config with claiming disabled (`rate_num = 0`), standing in
        /// for a real deployment config.
        fn disabled_reward_config() -> RewardPoWConfig {
            RewardPoWConfig {
                minimum_difficulty: ModulusShift::new::<26>(),
                ema_smoothing_factor: 9,
                ema_smoothing_precision: NonZeroU64::new(10).expect("10 is non-zero"),
                target_claims_per_block: NonZeroU64::new(100).expect("100 is non-zero"),
                rate_num: 0,
                rate_den: NonZeroU64::MIN,
                pow_share: 0,
                share_den: NonZeroU64::MIN,
                slot_window: NonZeroU64::new(100).expect("100 is non-zero"),
            }
        }

        /// A payout rate of `1/100`: `sigma_e = pool / 100`, used to give the
        /// `PoW` state a nonzero per-claim reward in tests. The rate is `10`
        /// over `rate_den (1) * target_claims_per_block (100) *
        /// expected_blocks_per_epoch (10, derived from the test consensus
        /// schedule)`.
        fn test_pool_config() -> Config {
            let mut config = config();
            config.pow_config.reward = RewardPoWConfig {
                rate_num: 10,
                rate_den: NonZeroU64::MIN,
                ..disabled_reward_config()
            };
            config
        }

        /// A ledger state with a funded `PoW` pool (1000, `sigma_e` = 10) and
        /// a seeded reward difficulty.
        fn pow_ledger_state(reward_difficulty: u64) -> (LedgerState, Config) {
            let config = config();
            let mut state = LedgerState::from_utxos(
                [utxo()],
                &config,
                GENESIS_POW_REWARD_POOL,
                &ConsensusExcludedKeys::empty(),
            );
            state
                .mantle_ledger
                .pow
                .add_reward_refill_rewards(1_000)
                .unwrap();
            state
                .mantle_ledger
                .pow
                .add_rewards_to_pool(&test_pool_config())
                .unwrap();
            state
                .mantle_ledger
                .pow
                .set_reward_difficulty(PowTarget::from(reward_difficulty));
            (state, config)
        }

        fn claim_op() -> ClaimPowRewardOp {
            ClaimPowRewardOp {
                // The current epoch's randomness nonce, which for a fresh test
                // ledger built from genesis is the genesis nonce (`Fr::ZERO`).
                epoch_nonce: Fr::ZERO,
                block_hash: [1u8; 32],
                public_key: ZkPublicKey::new(Fr::from(42u64)),
            }
        }

        /// Read the reward difficulty of a block's committed state.
        fn difficulty_at(ledger: &Ledger<HeaderId>, id: HeaderId) -> PowTarget {
            ledger
                .state(&id)
                .expect("block state should exist")
                .mantle_ledger
                .pow
                .reward_difficulty()
        }

        #[test]
        fn difficulty_eases_on_each_applied_block_without_claims() {
            // The retarget runs in `try_update`, on the canonical block-apply
            // path, once the block's contents have applied successfully.
            // `PoWDifficultySettings`: q = 9/10, T = 100. An empty block is
            // the largest easing step, a factor of P/F = 10/9 per block:
            //   900 -> 10·100·900/(9·100) = 1000 -> 1000000/900 = 1111.
            let test_utxo = utxo();
            let (mut test_ledger, genesis) = ledger(&[test_utxo], config());
            test_ledger
                .states
                .get_mut(&genesis)
                .expect("genesis state should exist")
                .mantle_ledger
                .pow
                .set_reward_difficulty(PowTarget::from(900u64));

            let block_1 = update_ledger(&mut test_ledger, genesis, 1, test_utxo)
                .expect("empty block should apply");
            assert_eq!(
                difficulty_at(&test_ledger, block_1),
                PowTarget::from(1_000u64)
            );

            let block_2 = update_ledger(&mut test_ledger, block_1, 2, test_utxo)
                .expect("empty block should apply");
            assert_eq!(
                difficulty_at(&test_ledger, block_2),
                PowTarget::from(1_111u64)
            );
        }

        #[test]
        fn difficulty_hardens_when_claims_exceed_the_target() {
            // Exercises the `LedgerState` plumbing directly with a claim
            // count: 2T claims shrink the target,
            // 1000 -> 10·100·1000/(1·200 + 9·100) = 909.
            let (mut state, config) = pow_ledger_state(1_000);

            state.update_pow_reward_difficulty(200, &config);

            assert_eq!(
                state.mantle_ledger.pow.reward_difficulty(),
                PowTarget::from(909u64)
            );
        }

        #[test]
        fn difficulty_is_seeded_at_genesis_and_the_controller_can_move_it() {
            // Genesis seeds a nonzero initial difficulty (zero would be an
            // absorbing state for the controller, with no ticket ever able
            // to satisfy it). It is also the minimum difficulty: an empty
            // block (no claims) cannot ease the target past it. The per-block
            // retarget still moves it the other way: excess claims harden it.
            let test_utxo = utxo();
            let config = config();
            let (mut test_ledger, genesis) = ledger(&[test_utxo], config.clone());
            let genesis_difficulty = difficulty_at(&test_ledger, genesis);
            assert_ne!(genesis_difficulty, Fr::ZERO);

            let block_1 = update_ledger(&mut test_ledger, genesis, 1, test_utxo)
                .expect("empty block should apply");
            assert_eq!(difficulty_at(&test_ledger, block_1), genesis_difficulty);

            let mut state = test_ledger
                .state(&block_1)
                .expect("block state should exist")
                .clone();
            state.update_pow_reward_difficulty(u64::MAX, &config);
            let hardened = state.mantle_ledger.pow.reward_difficulty();
            assert!(
                BigUint::from_bytes_le(&lb_groth16::fr_to_bytes(&hardened))
                    < BigUint::from_bytes_le(&lb_groth16::fr_to_bytes(&genesis_difficulty))
            );
        }

        fn claim_tx() -> SignedOps<Preverified, StandardMode> {
            let mantle_tx = Ops::new(FORK_DIGEST, [Op::ClaimPowReward(claim_op())]);
            let op_proofs = OpProofs::from([OpProof::None(NoOpProof)]);
            SignedOps::from_parts(mantle_tx, op_proofs)
                .unwrap()
                .preverify()
                .expect("claim op with OpProof::None should pass preverification")
        }

        #[test]
        fn claim_tx_validation_rejects_disabled_rewards() {
            // End-to-end through `try_apply_tx_operations`: with `sigma_e`
            // forced to zero the claim fails the §5.6 safety
            // cutoff. This exercises the full wiring:
            // preverification, the stateful `ClaimPowReward` arm
            // and the helper-built context.
            let config = config();
            let mut state = LedgerState::from_utxos(
                [utxo()],
                &config,
                GENESIS_POW_REWARD_POOL,
                &ConsensusExcludedKeys::empty(),
            );
            // The default reward config disables claiming (`rate_num = 0`).
            state
                .mantle_ledger
                .pow
                .add_rewards_to_pool(&config)
                .unwrap();
            assert_eq!(state.mantle_ledger.pow.epoch_reward(), 0);

            let err = state
                .try_apply_tx_operations::<_, HeaderId>(&single_era(config), claim_tx())
                .err()
                .expect("claim should fail validation");

            assert!(matches!(
                err,
                LedgerError::VerificationError(VerificationError::ClaimPowRewardError(
                    ClaimPowRewardError::EmptyRewards
                ))
            ));
        }

        #[test]
        fn claim_tx_validation_rejects_unknown_anchor_block() {
            // With a funded pool the claim advances to the window-of-
            // acceptance check, which fails because the anchor block is not
            // among the ledger's recently seen blocks.
            let (state, config) = pow_ledger_state(1_000);

            let err = state
                .try_apply_tx_operations::<_, HeaderId>(&single_era(config), claim_tx())
                .err()
                .expect("claim should fail validation");

            assert!(matches!(
                err,
                LedgerError::VerificationError(VerificationError::ClaimPowRewardError(
                    ClaimPowRewardError::MissingBlock { block_id }
                )) if block_id == claim_op().block_hash
            ));
        }

        /// A funded state where `claim_tx()` passes full validation: max
        /// difficulty (every ticket wins) and the anchor block recorded as
        /// seen at the current slot.
        fn claim_accepting_state() -> (LedgerState, Config) {
            let (mut state, config) = pow_ledger_state(1_000);
            state
                .mantle_ledger
                .pow
                .set_reward_difficulty(-PowTarget::ONE);
            state
                .mantle_ledger
                .pow
                .add_seen_block_slots(claim_op().block_hash, Slot::from(0u64));
            (state, config)
        }

        #[test]
        fn claim_tx_end_to_end_pays_the_reward() {
            // The full §5.3 pipeline through `try_apply_tx_operations`:
            // preverification, helper-built validation context
            // (pool, window, epoch nonce, difficulty, double-claim)
            // and execution.
            let (state, config) = claim_accepting_state();
            let pool_before = state.mantle_ledger.pow.reward_pool();
            let epoch_reward = state.mantle_ledger.pow.epoch_reward();

            let (state, _balance, _, events, deferred_proofs) = state
                .try_apply_tx_operations::<_, HeaderId>(&single_era(config), claim_tx())
                .expect("claim should validate and execute");
            deferred_proofs.verify().unwrap();

            assert_eq!(
                state.mantle_ledger.pow.reward_pool(),
                pool_before - epoch_reward
            );
            assert!(
                state
                    .mantle_ledger
                    .pow
                    .nullifiers()
                    .contains_key(&claim_op().get_puzzle_ticket())
            );
            let expected_utxo = Utxo {
                op_id: claim_op().op_id(),
                output_index: 0,
                note: Note::new(epoch_reward, claim_op().public_key),
            };
            assert_eq!(
                state
                    .cryptarchia_ledger
                    .latest_utxos()
                    .get(&expected_utxo.id()),
                Some(expected_utxo)
            );
            assert_eq!(events.len(), 1);
            assert!(matches!(
                &events[0].payload,
                TxEventPayload::PoWRewardClaimed { .. }
            ));
        }

        #[test]
        fn claim_tx_double_claim_is_rejected() {
            // Replaying the same solution is caught by the nullifier check
            // during tx-level validation.
            let (state, config) = claim_accepting_state();
            let eras = single_era(config);
            let (state, _, _, _, deferred_proofs) = state
                .try_apply_tx_operations::<_, HeaderId>(&eras, claim_tx())
                .expect("first claim should succeed");
            deferred_proofs.verify().unwrap();

            let err = state
                .try_apply_tx_operations::<_, HeaderId>(&eras, claim_tx())
                .err()
                .expect("second claim should be rejected");

            assert!(matches!(
                err,
                LedgerError::VerificationError(VerificationError::ClaimPowRewardError(
                    ClaimPowRewardError::DoubleClaimed
                ))
            ));
        }

        #[test]
        fn a_claim_is_judged_under_the_window_of_the_era_of_its_anchor_block() {
            // Era 1, from epoch 2 (slot 200), shrinks the acceptance window
            // from 100 slots to 10.
            let era_0 = config();
            let mut era_1 = era_0.clone();
            era_1.pow_config.reward.slot_window = NonZeroU64::new(10).unwrap();
            let eras = schedule(era_0, [(2, era_1)]);
            // A block at slot 215, in epoch 2.
            let (mut state, _) = claim_accepting_state();
            state.cryptarchia_ledger.slot = Slot::from(215u64);
            state.cryptarchia_ledger.epoch_state.epoch = 2.into();
            let apply_claim = |state: &LedgerState, anchor_slot: u64, nonces: (Fr, Fr)| {
                let mut state = state.clone();
                state
                    .mantle_ledger
                    .pow
                    .add_seen_block_slots(claim_op().block_hash, Slot::from(anchor_slot));
                (
                    state.cryptarchia_ledger.previous_epoch_nonce,
                    state.cryptarchia_ledger.epoch_state.nonce,
                ) = nonces;
                state.try_apply_tx_operations::<_, HeaderId>(&eras, claim_tx())
            };

            // Whichever accepted nonce the claim carries.
            for nonces in [
                (claim_op().epoch_nonce, Fr::ONE),
                (Fr::ONE, claim_op().epoch_nonce),
            ] {
                // Anchored 55 slots back, in era 0: inside its window.
                assert!(apply_claim(&state, 160, nonces).is_ok());
                // Anchored 15 slots back, in era 1: outside its window.
                assert!(matches!(
                    apply_claim(&state, 200, nonces).err(),
                    Some(LedgerError::VerificationError(
                        VerificationError::ClaimPowRewardError(
                            ClaimPowRewardError::OutOfWindowSlot { .. }
                        )
                    ))
                ));
            }
        }

        #[test]
        fn shared_nonce_claim_uses_anchor_era_window_across_short_to_long_transition() {
            // Era 1 starts at slot 100 and grows the reward window from 10 to
            // 100 slots. Keep both accepted epoch nonces equal to the claim's
            // nonce so eligibility is determined by the anchor era.
            let mut era_0 = config();
            era_0.pow_config.reward.slot_window = NonZeroU64::new(10).unwrap();
            let mut era_1 = era_0.clone();
            era_1.pow_config.reward.slot_window = NonZeroU64::new(100).unwrap();
            let eras = schedule(era_0, [(1, era_1)]);
            let (initial_state, _) = claim_accepting_state();

            for (anchor, current, accepted) in [
                (95, 105, true),
                (95, 106, false),
                (101, 105, true),
                (101, 201, true),
                (101, 202, false),
            ] {
                let mut state = initial_state.clone();
                state.cryptarchia_ledger.slot = Slot::from(current);
                state.cryptarchia_ledger.epoch_state.epoch =
                    u32::try_from(current / 100).unwrap().into();
                state.cryptarchia_ledger.epoch_state.nonce = Fr::ZERO;
                state.cryptarchia_ledger.previous_epoch_nonce = Fr::ZERO;
                state
                    .mantle_ledger
                    .pow
                    .add_seen_block_slots(claim_op().block_hash, Slot::from(anchor));

                let result = state.try_apply_tx_operations::<_, HeaderId>(&eras, claim_tx());
                if accepted {
                    assert!(result.is_ok(), "anchor {anchor}, current {current}");
                } else {
                    assert!(
                        matches!(
                            result,
                            Err(LedgerError::VerificationError(
                                VerificationError::ClaimPowRewardError(
                                    ClaimPowRewardError::OutOfWindowSlot { .. }
                                )
                            ))
                        ),
                        "anchor {anchor}, current {current} should be out of window"
                    );
                }
            }
        }

        #[test]
        fn claim_execution_pays_the_reward_and_updates_the_ledger() {
            // The execution path (`try_apply_op`): the claim drains sigma_e
            // from the pool, records the nullifier, inserts the reward note
            // into the UTXO set and emits the claim event.
            let (mut state, config) = pow_ledger_state(1_000);
            // Execution reads the anchor block's slot from the seen-block
            // map (validation, skipped here, guarantees its presence), so
            // record it directly.
            state
                .mantle_ledger
                .pow
                .add_seen_block_slots(claim_op().block_hash, Slot::from(0u64));
            let pool_before = state.mantle_ledger.pow.reward_pool();
            let epoch_reward = state.mantle_ledger.pow.epoch_reward();
            let op = claim_op();
            let signed_operation =
                SignedOperation::<_, _, StandardMode>::new(op.clone(), NoOpProof)
                    .into_state_trusted();
            let tx_hash = TxHash::from([9u8; 32]);

            let (state, _balance, events) = state
                .try_apply_op::<HeaderId>(signed_operation.into(), &config, &tx_hash, 0, Vec::new())
                .expect("claim execution should succeed");

            assert_eq!(
                state.mantle_ledger.pow.reward_pool(),
                pool_before - epoch_reward
            );
            assert!(
                state
                    .mantle_ledger
                    .pow
                    .nullifiers()
                    .contains_key(&op.get_puzzle_ticket())
            );

            let expected_utxo = Utxo {
                op_id: op.op_id(),
                output_index: 0,
                note: Note::new(epoch_reward, op.public_key),
            };
            assert_eq!(
                state
                    .cryptarchia_ledger
                    .latest_utxos()
                    .get(&expected_utxo.id()),
                Some(expected_utxo)
            );

            assert_eq!(events.len(), 1);
            assert!(matches!(
                &events[0],
                TxEvent {
                    tx_hash: event_tx_hash,
                    payload: TxEventPayload::PoWRewardClaimed { .. },
                    ..
                } if *event_tx_hash == tx_hash
            ));
        }

        #[test]
        fn claim_execution_alone_has_no_double_claim_guard() {
            // `try_apply_op` is execute-only by design (like the other op
            // arms): the double-claim check lives in
            // `ClaimPowRewardOp::validate`, which `try_apply_tx_operations`
            // runs via `verify_stateful_op` before execution (see
            // `claim_tx_double_claim_is_rejected`). Calling the execution
            // path directly therefore pays the same solution twice — pinned
            // here to document that the guard lives in validation, not
            // execution.
            let (mut state, config) = pow_ledger_state(1_000);
            // Execution reads the anchor block's slot from the seen-block
            // map (validation, skipped here, guarantees its presence), so
            // record it directly.
            state
                .mantle_ledger
                .pow
                .add_seen_block_slots(claim_op().block_hash, Slot::from(0u64));
            let pool_before = state.mantle_ledger.pow.reward_pool();
            let epoch_reward = state.mantle_ledger.pow.epoch_reward();
            let op = claim_op();
            let signed_operation =
                SignedOperation::<_, _, StandardMode>::new(op, NoOpProof).into_state_trusted();

            let tx_hash = TxHash::from([9u8; 32]);

            let (state, _, _) = state
                .try_apply_op::<HeaderId>(
                    signed_operation.clone().into(),
                    &config,
                    &tx_hash,
                    0,
                    Vec::new(),
                )
                .expect("first claim should succeed");
            let (state, _, _) = state
                .try_apply_op::<HeaderId>(signed_operation.into(), &config, &tx_hash, 0, Vec::new())
                .expect("second claim currently also succeeds (no validation)");

            assert_eq!(
                state.mantle_ledger.pow.reward_pool(),
                pool_before - 2 * epoch_reward
            );
        }

        #[test]
        fn block_fees_refill_the_pow_pool_by_the_configured_share() {
            // A tenth of the collected fees is diverted to the PoW refill and
            // the rest is pooled for block rewards.
            let mut config = config();
            config.pow_config.reward.pow_share = 10;
            config.pow_config.reward.share_den = NonZeroU64::new(100).unwrap();
            let mut state = LedgerState::from_utxos(
                [utxo()],
                &config,
                GENESIS_POW_REWARD_POOL,
                &ConsensusExcludedKeys::empty(),
            );
            let pool_before = state.mantle_ledger.pow.reward_pool();

            state = state
                .compute_block_rewards::<HeaderId>(1_000.into(), 0.into(), &config)
                .expect("reward computation should succeed");

            // `from_utxos` starts at block number 0, so the fees land at window
            // index 0.
            assert_eq!(
                state.cryptarchia_ledger.get_fee_from_index(0),
                GasCost::from(900)
            );
            state
                .mantle_ledger
                .pow
                .add_rewards_to_pool(&test_pool_config())
                .unwrap();
            assert_eq!(state.mantle_ledger.pow.reward_pool(), pool_before + 100);
        }

        #[test]
        fn block_fees_do_not_refill_the_pow_pool_while_the_share_is_zero() {
            // With `pow_share = 0` every collected fee is pooled for block
            // rewards and nothing accrues to the PoW refill.
            let config = config();
            let mut state = LedgerState::from_utxos(
                [utxo()],
                &config,
                GENESIS_POW_REWARD_POOL,
                &ConsensusExcludedKeys::empty(),
            );
            let pool_before = state.mantle_ledger.pow.reward_pool();

            state = state
                .compute_block_rewards::<HeaderId>(1_000.into(), 0.into(), &config)
                .expect("reward computation should succeed");

            assert_eq!(
                state.cryptarchia_ledger.get_fee_from_index(0),
                GasCost::from(1_000)
            );
            state
                .mantle_ledger
                .pow
                .add_rewards_to_pool(&test_pool_config())
                .unwrap();
            assert_eq!(state.mantle_ledger.pow.reward_pool(), pool_before);
        }
    }
}
