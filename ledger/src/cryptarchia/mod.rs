mod block_density;
mod stake;
#[cfg(test)]
mod test;

use std::{
    num::{NonZeroU32, NonZeroU128},
    sync::{Arc, LazyLock},
};

use educe::Educe;
use lb_core::{
    block::BlockNumber,
    crypto::{ZkDigest, ZkHasher},
    events::TxEvent,
    mantle::{
        Value,
        gas::{Gas, GasOverflow, GasPrice},
        ledger::verification_mode::StandardMode,
        note_set::{NoteSetError, NoteSetUpdate, NoteSets, TxNoteState},
        notes::{self, NoteCommitment},
        ops::{
            SignedOperation,
            channel::withdraw::{PendingWithdrawal, PendingWithdrawals},
            pow::PowTarget,
            transfer::{TransferExecutionContext, TransferOp},
        },
        transactions::{GenesisParameters, states::Verified},
    },
    proofs::leader_proof::LeaderPublic,
    sdp::Declarations,
};
use lb_cryptarchia_engine::{Epoch, Slot, UncleSlots};
use lb_groth16::{Fr, fr_from_bytes};
use lb_log_targets::ledger;
use lb_utils::math::{NonNegativeU32Ratio, ProperU32Fraction};

use crate::{
    block_rewards::{BlockRewards, BlockRewardsError},
    config::{
        BlockRewardsConfig, EraScheduledConfig, ExecutionMarketConfig, StorageMarketConfig,
        config_for_epoch, nonce_snapshot, stake_distribution_snapshot,
    },
    cryptarchia::{block_density::BlockDensity, stake::StakeInference},
    mantle::{
        pow::{PowState, blend_difficulty::compute_epoch_blend_difficulty},
        sdp::{SdpLedger, SdpRegistry},
    },
};

const LOG_TARGET: &str = ledger::cryptarchia::ROOT;

use super::{Config, LedgerError, mantle};

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct EpochState {
    /// The epoch this snapshot is for
    pub epoch: Epoch,
    /// value of the ledger nonce after `epoch_period_nonce_buffer` slots from
    /// the beginning of the epoch
    #[serde(with = "lb_groth16::serde::serde_fr")]
    pub nonce: Fr,
    /// `d_blend`: the Blend `PoW` difficulty for this epoch.
    ///
    /// Set once per epoch from the transaction load of the last epoch that
    /// closed before the snapshot — the baseline divided down by the load, so
    /// a busier chain admits fewer `PoW`-backed Blend messages — and frozen at
    /// the same slot as [`Self::nonce`]. See
    /// [`compute_epoch_blend_difficulty`] for the controller.
    #[serde(with = "lb_groth16::serde::serde_fr")]
    pub blend_pow_difficulty: PowTarget,
    /// the note sets at the stake distribution snapshot
    pub note_sets: NoteSets,
    pub total_stake: Value,
    /// Lottery values computed based on `total_stake`
    #[serde(with = "lb_groth16::serde::serde_fr")]
    pub lottery_0: Fr,
    #[serde(with = "lb_groth16::serde::serde_fr")]
    pub lottery_1: Fr,
    /// Snapshot of the declarations that are active at the start of
    /// `self.epoch`, frozen at the same slot as the stake distribution
    /// (`stake_distribution_snapshot`).
    ///
    /// Held behind `Arc` because `EpochState` is cloned for every block in
    /// cryptarchia's per-branch state; the underlying map is immutable once
    /// frozen, so all clones can share it.
    ///
    /// TODO: This field reaches "up" into the mantle layer (`SdpLedger`), which
    /// is why the `&SdpLedger` is threaded through `update_from_ledger`,
    /// `update_epoch_state`, `try_apply_header`, and `epoch_state_for_slot`.
    /// That threading is scaffolding: long-term, `EpochState` should be lifted
    /// out of `cryptarchia` to sit alongside `cryptarchia_ledger` and
    /// `mantle_ledger` in the outer `LedgerState`, where the freeze can read
    /// both sub-ledgers directly and these `&SdpLedger` parameters disappear.
    pub active_declarations: Arc<Declarations>,
    /// The SDP registry, frozen at the same slot as
    /// [`Self::active_declarations`]: the registry at the last block before
    /// `stake_distribution_snapshot(self.epoch)`.
    pub sdp_registry: SdpRegistry,
}

impl EpochState {
    fn update_from_ledger(
        self,
        ledger: &LedgerState,
        sdp: &SdpLedger,
        pow: &PowState,
        eras: &EraScheduledConfig,
    ) -> Self {
        let config = config_for_epoch(eras, self.epoch);
        let non_genesis_epoch = NonZeroU32::new(self.epoch.into_inner())
            .expect("`ledger` precedes `self.epoch`, so it is not the genesis epoch");
        let nonce_snapshot_slot = nonce_snapshot(eras, non_genesis_epoch);
        let (nonce, blend_pow_difficulty) = if ledger.slot < nonce_snapshot_slot {
            // The Blend difficulty is snapshotted together with the nonce, and
            // reads the load of the last epoch to have closed — for a snapshot
            // taken during epoch `N - 1`, that is epoch `N - 2`. Both inputs
            // are fixed for the whole time the snapshot is open, so
            // recomputing on every block converges on one value instead of
            // stepping once per block.
            let blend_pow_difficulty = pow.last_closed_epoch_load().map_or(
                // No epoch has closed yet, so the schedule has not started:
                // epochs 0 and 1 sit at the baseline the chain started from.
                ledger.epoch_state.blend_pow_difficulty,
                |load| {
                    compute_epoch_blend_difficulty(
                        load,
                        ledger.epoch_state.blend_pow_difficulty,
                        &config.pow_config.blend,
                    )
                },
            );
            (ledger.nonce, blend_pow_difficulty)
        } else {
            (self.nonce, self.blend_pow_difficulty)
        };

        // The active-declarations snapshot is frozen at the same slot as the
        // stake distribution, so the two halves of the epoch's public info
        // stay consistent.
        let stake_snapshot_slot = stake_distribution_snapshot(eras, non_genesis_epoch);
        let (note_sets, active_declarations, sdp_registry) = if ledger.slot < stake_snapshot_slot {
            (
                ledger.note_sets.clone(),
                // Filter declarations active at the `self.epoch` from `SdpLedger`
                // regardless of when it was built.
                Arc::new(sdp.active_declarations(self.epoch, &config.sdp_config.service_params)),
                sdp.registry(),
            )
        } else {
            (self.note_sets, self.active_declarations, self.sdp_registry)
        };
        Self {
            epoch: self.epoch,
            nonce,
            blend_pow_difficulty,
            note_sets,
            total_stake: self.total_stake,
            lottery_0: self.lottery_0,
            lottery_1: self.lottery_1,
            active_declarations,
            sdp_registry,
        }
    }

    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    #[must_use]
    pub const fn nonce(&self) -> &Fr {
        &self.nonce
    }

    /// `d_blend`: the Blend `PoW` difficulty in effect for this epoch.
    #[must_use]
    pub const fn blend_pow_difficulty(&self) -> PowTarget {
        self.blend_pow_difficulty
    }

    #[must_use]
    pub const fn total_stake(&self) -> Value {
        self.total_stake
    }

    // C_LEAD: the eligible root when the stake distribution was frozen, at the
    // start of the previous epoch.
    #[must_use]
    pub fn eligible_root(&self) -> Fr {
        self.note_sets.eligible_root()
    }
}

/// Tracks bedrock transactions and minimal the state needed for consensus to
/// work.
///
/// NOTE: Most collection fields in this struct should use `rpds`
/// since we keep a copy of this state for each block.
#[derive(Educe, serde::Serialize, serde::Deserialize)]
#[educe(Clone, PartialEq)]
pub struct LedgerState {
    pub note_sets: NoteSets,
    // The channel and SDP withdrawals waiting for their due slot
    pub pending_withdrawals: PendingWithdrawals,
    // randomness contribution
    #[serde(with = "lb_groth16::serde::serde_fr")]
    pub nonce: Fr,
    pub slot: Slot,
    // rolling snapshot of the state for the next epoch, used for epoch transitions
    pub next_epoch_state: EpochState,
    pub epoch_state: EpochState,
    #[educe(PartialEq(ignore))]
    block_density: BlockDensity,
    // The block reward stocks and the window of pooled fees
    pub block_rewards: BlockRewards,
    // Smoothed Average Execution Gas used up to the last block
    average_execution_gas: Gas,
    // Execution Base Fee that are burned and minimum required to pay.
    execution_base_fee: GasPrice,
    // Exponential Moving Average Storage Gas used in the currect epoch
    storage_gas_ema: Gas,
    // Actual storage Gas price of the currect epoch
    storage_gas_price: GasPrice,
    // The amount of Storage Gas consumed in the current epoch
    storage_gas_consumed_in_epoch: Gas,
}

impl LedgerState {
    /// Synthesizes the epoch state for the given slot, given an era schedule.
    ///
    /// This function must be called before any other function that updates
    /// [`LedgerState`]. Otherwise, previously accumulated values (e.g. nonce
    /// and block density) will be lost.
    #[expect(
        clippy::too_many_lines,
        reason = "TODO: fix/refactor updating next_epoch_state"
    )]
    fn update_epoch_state<Id>(
        self,
        slot: Slot,
        sdp: &SdpLedger,
        pow: &PowState,
        eras: &EraScheduledConfig,
    ) -> Result<Self, LedgerError<Id>> {
        if slot <= self.slot {
            return Err(LedgerError::InvalidSlot {
                parent: self.slot,
                block: slot,
            });
        }

        let current_epoch = eras.epoch_for_slot(self.slot);
        let new_epoch = eras.epoch_for_slot(slot);

        // First, update the next epoch nonce using the ledger state
        // that was updated by the previous slot (block).
        // TODO: Refactor: Guarantee that `next_epoch_state` is always updated
        // whenever `LedgerState` is updated before Lottery Constants
        // Finalization period starts.
        let next_epoch_state = self
            .next_epoch_state
            .clone()
            .update_from_ledger(&self, sdp, pow, eras);

        // There are 3 cases to consider:
        // 1. We are in the same epoch as the parent state: Update the next
        //    epoch state
        // 2. We are in the next epoch: Use the next epoch state as the current
        //    epoch state and reset next epoch state
        // 3. We are in the next-next or later epoch (which mean that some
        //    epochs had no block): Use the parent state as the epoch state and
        //    reset next epoch state. Total stake should be adjusted with zero
        //    block density for skipped epochs. Storage Market is updated with 0
        //    storage gas used for skipped epochs.
        if current_epoch == new_epoch {
            // case 1)
            Ok(Self {
                slot,
                next_epoch_state,
                ..self
            })
        } else if new_epoch == current_epoch.strict_add(1.into()) {
            // case 2)

            // infer new total stake
            let total_stake = StakeInference::after_epoch(eras, current_epoch)
                .total_stake_inference(
                    self.epoch_state.total_stake,
                    self.block_density.current_block_density(),
                );
            let (lottery_0, lottery_1) = config_for_epoch(eras, new_epoch)
                .lottery_constants()
                .compute_lottery_values(total_stake);

            tracing::info!(
                target: LOG_TARGET,
                old_epoch = ?current_epoch,
                new_epoch = ?new_epoch,
                old_total_stake = self.epoch_state.total_stake,
                new_total_stake = total_stake,
                slot = ?slot,
                "epoch transition"
            );
            let block_density = BlockDensity::new(new_epoch, eras);
            // TODO: Refactor: Have the unified update logic for all fields in
            // `EpochState`. `epoch` and `utxos` are updated by
            // `EpochState::update_from_ledger`, but `total_stake`
            // and lottery values are updated here. This can be
            // error-prone.
            let epoch_state = EpochState {
                total_stake,
                lottery_0,
                lottery_1,
                ..next_epoch_state
            };
            let next_epoch_state_epoch = new_epoch.strict_add(1.into());
            let next_epoch_state = EpochState {
                epoch: next_epoch_state_epoch,
                nonce: self.nonce,
                // Carries the difficulty in effect until the retarget for the
                // next epoch is computed and frozen at its nonce snapshot.
                blend_pow_difficulty: epoch_state.blend_pow_difficulty,
                note_sets: self.note_sets.clone(),
                total_stake,
                lottery_0,
                lottery_1,
                // Filter declarations active at the `next_epoch_state_epoch`
                // from `SdpLedger` regardless of when it was built.
                active_declarations: Arc::new(
                    sdp.active_declarations(
                        next_epoch_state_epoch,
                        &config_for_epoch(eras, next_epoch_state_epoch)
                            .sdp_config
                            .service_params,
                    ),
                ),
                sdp_registry: sdp.registry(),
            };
            let (new_price, new_ema) = update_storage_market(
                self.storage_gas_price,
                self.storage_gas_consumed_in_epoch,
                self.storage_gas_ema,
                &config_for_epoch(eras, current_epoch).storage_market,
            );
            Ok(Self {
                slot,
                next_epoch_state,
                epoch_state,
                block_density,
                storage_gas_consumed_in_epoch: 0.into(),
                storage_gas_ema: new_ema,
                storage_gas_price: new_price,
                ..self
            })
        } else {
            // case 3)

            // First, infer total stake using block density of the current epoch
            let mut total_stake = StakeInference::after_epoch(eras, current_epoch)
                .total_stake_inference(
                    self.epoch_state.total_stake,
                    self.block_density.current_block_density(),
                );
            // Adjust total stake with zero block density for skipped epochs,
            // each measured under its era
            for skipped_epoch in u32::from(next_epoch_state.epoch())..u32::from(new_epoch) {
                total_stake = StakeInference::after_epoch(eras, Epoch::new(skipped_epoch))
                    .total_stake_inference(total_stake, 0);
            }
            let new_config = config_for_epoch(eras, new_epoch);
            let (lottery_0, lottery_1) = new_config
                .lottery_constants()
                .compute_lottery_values(total_stake);

            // Update Storage Market
            // First, using the current epoch
            let (mut new_price, mut new_ema) = update_storage_market(
                self.storage_gas_price,
                self.storage_gas_consumed_in_epoch,
                self.storage_gas_ema,
                &config_for_epoch(eras, current_epoch).storage_market,
            );
            // Then for the empty epochs, each under its era
            for skipped_epoch in u32::from(next_epoch_state.epoch())..u32::from(new_epoch) {
                (new_price, new_ema) = update_storage_market(
                    new_price,
                    0.into(),
                    new_ema,
                    &config_for_epoch(eras, Epoch::new(skipped_epoch)).storage_market,
                );
            }

            tracing::warn!(
                target: LOG_TARGET,
                old_epoch = ?current_epoch,
                new_epoch = ?new_epoch,
                epochs_skipped = new_epoch.strict_sub(current_epoch).strict_sub(1.into()).into_inner(),
                old_total_stake = self.epoch_state.total_stake,
                new_total_stake = total_stake,
                slot = ?slot,
                "skipped epochs"
            );
            let block_density = BlockDensity::new(new_epoch, eras);
            let epoch_state = EpochState {
                epoch: new_epoch,
                nonce: self.nonce,
                // Too many epochs were skipped for a snapshot to have been
                // taken for `new_epoch`, so the last known difficulty carries
                // over unretargeted, like the rest of the state does here.
                blend_pow_difficulty: self.epoch_state.blend_pow_difficulty,
                note_sets: self.note_sets.clone(),
                total_stake,
                lottery_0,
                lottery_1,
                // Filter declarations active at the `new_epoch`
                // from `SdpLedger` regardless of when it was built.
                active_declarations: Arc::new(
                    sdp.active_declarations(new_epoch, &new_config.sdp_config.service_params),
                ),
                sdp_registry: sdp.registry(),
            };
            let next_epoch_state_epoch = new_epoch.strict_add(1.into());
            let next_epoch_state = EpochState {
                epoch: next_epoch_state_epoch,
                nonce: self.nonce,
                blend_pow_difficulty: epoch_state.blend_pow_difficulty,
                note_sets: self.note_sets.clone(),
                total_stake,
                lottery_0,
                lottery_1,
                // Filter declarations active at the `next_epoch_state_epoch`
                // from `SdpLedger` regardless of when it was built.
                active_declarations: Arc::new(
                    sdp.active_declarations(
                        next_epoch_state_epoch,
                        &config_for_epoch(eras, next_epoch_state_epoch)
                            .sdp_config
                            .service_params,
                    ),
                ),
                sdp_registry: sdp.registry(),
            };
            Ok(Self {
                slot,
                next_epoch_state,
                epoch_state,
                block_density,
                storage_gas_consumed_in_epoch: 0.into(),
                storage_gas_ema: new_ema,
                storage_gas_price: new_price,
                ..self
            })
        }
    }

    #[must_use]
    pub fn update_execution_market(
        self,
        block_execution_gas_consumed: Gas,
        market: &ExecutionMarketConfig,
    ) -> Self {
        // First update the `average_execution_gas`:
        // `G_avg[s] = (1 - q)·G[s] + q·G_avg[s - 1]`.
        let (q_numerator, q_denominator) = ratio_parts(market.ema_smoothing_factor);
        let avg_numerator = (q_denominator.get() - q_numerator)
            * u128::from(block_execution_gas_consumed.into_inner())
            + q_numerator * u128::from(self.average_execution_gas.into_inner());
        let new_average_execution_gas: Gas = average_value(avg_numerator / q_denominator).into();

        // Then update the `execution_base_fee` using the new average:
        // `b[s + 1] = b[s]·(1 + φ·(G_avg[s] - G_target) / G_target)`.
        let (phi_numerator, phi_denominator) = ratio_parts(market.fee_adjustment_rate);
        let target = u128::from(market.max_gas_per_block.target().into_inner());
        let fee_numerator = u128::from(self.execution_base_fee.into_inner())
            * ((phi_denominator.get() - phi_numerator) * target
                + phi_numerator * u128::from(new_average_execution_gas.into_inner()));
        let new_base_fee =
            saturating_value(fee_numerator.div_ceil(phi_denominator.get() * target)).into();

        Self {
            average_execution_gas: new_average_execution_gas,
            execution_base_fee: new_base_fee,
            ..self
        }
    }

    /// Accumulates the storage gas consumed by an applied block into the
    /// current epoch's counter, which drives the storage price update at the
    /// next epoch rotation.
    pub fn add_storage_gas_consumed(self, storage_gas: Gas) -> Result<Self, GasOverflow> {
        Ok(Self {
            storage_gas_consumed_in_epoch: self
                .storage_gas_consumed_in_epoch
                .checked_add(storage_gas)?,
            ..self
        })
    }

    /// The leader public inputs that a `PoL` for a block at `slot` must verify
    /// against.
    fn leader_public_at(&self, slot: Slot, eras: &EraScheduledConfig) -> LeaderPublic {
        assert_eq!(
            eras.epoch_for_slot(slot),
            self.epoch_state.epoch,
            "the slot must be in the state's epoch"
        );
        LeaderPublic::new(
            self.epoch_state.eligible_root(),
            self.latest_note_sets().eligible_root(),
            self.epoch_state.nonce,
            slot.into(),
            self.epoch_state.lottery_0,
            self.epoch_state.lottery_1,
        )
    }

    /// Clones and updates the ledger state by applying each component of a
    /// block header.
    pub fn try_apply_header<Id>(
        self,
        slot: Slot,
        proof_entropy: &Fr,
        uncle_slots: &UncleSlots,
        sdp: &SdpLedger,
        pow: &PowState,
        eras: &EraScheduledConfig,
    ) -> Result<Self, LedgerError<Id>> {
        // First, synthesize epoch state for `slot` before update the ledger
        // state. Then, update the nonce. Finally, mark the occupied
        // slots since this function is called for a new block.
        Ok(self
            .update_epoch_state(slot, sdp, pow, eras)?
            .update_nonce(proof_entropy, slot)
            .mark_occupied_slots(slot, uncle_slots))
    }

    /// Applies the header of a block being proposed at `slot`, whose proof
    /// cannot exist before its body is fixed: the epoch state for `slot` and
    /// the occupied slots, without folding its entropy into the nonce, which
    /// the transactions of the block do not read. This state only selects
    /// them; the block is applied with its proof once built.
    pub fn try_apply_proposal_header<Id>(
        self,
        slot: Slot,
        uncle_slots: &UncleSlots,
        sdp: &SdpLedger,
        pow: &PowState,
        eras: &EraScheduledConfig,
    ) -> Result<Self, LedgerError<Id>> {
        Ok(self
            .update_epoch_state(slot, sdp, pow, eras)?
            .mark_occupied_slots(slot, uncle_slots))
    }

    /// Computes the public inputs that a `PoL` for a block at `slot` must be
    /// verified against, by synthesizing the epoch state for `slot`.
    pub fn leader_public<Id>(
        &self,
        slot: Slot,
        sdp: &SdpLedger,
        pow: &PowState,
        eras: &EraScheduledConfig,
    ) -> Result<LeaderPublic, LedgerError<Id>> {
        Ok(self
            .clone()
            .update_epoch_state(slot, sdp, pow, eras)?
            .leader_public_at(slot, eras))
    }

    pub fn try_apply_transfer<Id>(
        mut self,
        signed_operation: SignedOperation<TransferOp, Verified, StandardMode>,
        tx_notes: &mut TxNoteState,
    ) -> Result<(Self, Value, Vec<TxEvent>), LedgerError<Id>> {
        let excess = signed_operation.operation().excess_value;

        // Execute the transfer on the note sets
        let (result, events) = signed_operation
            .execute(TransferExecutionContext {
                note_sets: self.note_sets,
                tx_notes,
            })
            .map_err(|(_signed_operation, error)| mantle::Error::Transfer(error))?;
        self.note_sets = result.note_sets;
        Ok((self, excess, events))
    }

    fn update_nonce(self, contrib: &Fr, slot: Slot) -> Self {
        // constants and structure as defined in the Mantle spec:
        // https://lip.logos.co/blockchain/raw/cryptarchia-v1-protocol.html
        static EPOCH_NONCE_V1: LazyLock<Fr> =
            LazyLock::new(|| fr_from_bytes(b"EPOCH_NONCE_V1").unwrap());
        let mut hasher = ZkHasher::new();
        <ZkHasher as ZkDigest>::update(&mut hasher, &EPOCH_NONCE_V1);
        <ZkHasher as ZkDigest>::update(&mut hasher, &self.nonce);
        <ZkHasher as ZkDigest>::update(&mut hasher, contrib);
        <ZkHasher as ZkDigest>::update(&mut hasher, &Fr::from(u64::from(slot)));

        let nonce: Fr = hasher.finalize();
        Self { nonce, ..self }
    }

    fn mark_occupied_slots(self, slot: Slot, uncle_slots: &UncleSlots) -> Self {
        let mut block_density = self.block_density.clone();
        block_density.mark_occupied_slots(slot, uncle_slots);
        Self {
            block_density,
            ..self
        }
    }

    #[must_use]
    pub const fn slot(&self) -> Slot {
        self.slot
    }

    #[must_use]
    pub const fn epoch_state(&self) -> &EpochState {
        &self.epoch_state
    }

    #[must_use]
    pub const fn next_epoch_state(&self) -> &EpochState {
        &self.next_epoch_state
    }

    /// Seeds the genesis epoch-state snapshots with the genesis SDP ledger.
    ///
    /// At genesis the cryptarchia ledger is built before the mantle `SdpLedger`
    /// exists (the mantle ledger is derived from the cryptarchia epoch state),
    /// so the initial epoch states start with an empty active-declarations
    /// snapshot. Once the genesis `SdpLedger` is available, this seeds the
    /// active-declarations snapshot for epochs 0 and 1.
    #[must_use]
    pub fn with_genesis_sdp(mut self, sdp: &SdpLedger, config: &Config) -> Self {
        let service_params = &config.sdp_config.service_params;
        self.epoch_state.active_declarations =
            Arc::new(sdp.active_declarations(self.epoch_state.epoch, service_params));
        self.next_epoch_state.active_declarations =
            Arc::new(sdp.active_declarations(self.next_epoch_state.epoch, service_params));
        self.epoch_state.sdp_registry = sdp.registry();
        self.next_epoch_state.sdp_registry = sdp.registry();
        self
    }

    #[must_use]
    pub fn with_genesis_note_sets(self, note_sets: NoteSets) -> Self {
        // The sets after the genesis transaction, which epochs 0 and 1 snapshot
        // (C_LEAD, Initial Epoch State).
        Self {
            epoch_state: EpochState {
                note_sets: note_sets.clone(),
                ..self.epoch_state
            },
            next_epoch_state: EpochState {
                note_sets: note_sets.clone(),
                ..self.next_epoch_state
            },
            note_sets,
            ..self
        }
    }

    pub fn genesis_total_stake<Id>(
        distributed: impl IntoIterator<Item = Value>,
        declared_amounts: impl IntoIterator<Item = Value>,
    ) -> Result<Value, LedgerError<Id>> {
        // Initial Epoch State item 3: D is the total tokens distributed at
        // genesis, the amounts of the SDP_DECLARE Operations included.
        distributed
            .into_iter()
            .chain(declared_amounts)
            .try_fold(0, |sum: Value, value| sum.checked_add(value))
            .map(|stake| stake.max(1)) // TODO: Change total_stake to NonZeroU64: https://github.com/logos-blockchain/logos-blockchain/issues/2166
            .ok_or(LedgerError::BalanceOverflow)
    }

    #[must_use]
    pub fn update_note_sets(self, note_sets: NoteSets) -> Self {
        Self { note_sets, ..self }
    }

    // Block Execution step 4; returns the Blend share of the block reward and
    // the leader reward.
    pub fn distribute_block_reward<Id>(
        self,
        pooled_fees: Value,
        tips: Value,
        config: &BlockRewardsConfig,
    ) -> Result<(Self, Value, Value), LedgerError<Id>> {
        let (block_rewards, shares) = self.block_rewards.distribute_block_reward(
            pooled_fees,
            self.epoch_state.total_stake,
            config,
        )?;
        let leader_reward = shares
            .leader
            .checked_add(tips)
            .ok_or(BlockRewardsError::OutOfRange)?;
        Ok((
            Self {
                block_rewards,
                ..self
            },
            shares.blend,
            leader_reward,
        ))
    }

    // Block Execution step 4: the commitment of the leader reward note, which
    // the proof of leadership derives, enters the ledger note set.
    pub fn append_leader_reward<Id>(
        self,
        reward_commitment: NoteCommitment,
    ) -> Result<Self, LedgerError<Id>> {
        let ledger_set = self
            .note_sets
            .ledger()
            .clone()
            .execute_adding(&[reward_commitment])?;
        Ok(Self {
            note_sets: self.note_sets.update_ledger(ledger_set),
            ..self
        })
    }

    /// Block Execution step 1, at the first block of an epoch: the service
    /// rewards enter the ledger note set and are debited from
    /// `blend_rewards_closed`, what they do not use returns to
    /// `rewards_reserve`, and `blend_rewards_pending` moves into
    /// `blend_rewards_closed`.
    pub fn pay_service_rewards<Id>(
        self,
        reward_notes: &[notes::Note],
    ) -> Result<Self, LedgerError<Id>> {
        let paid = reward_notes
            .iter()
            .try_fold(0, |paid: Value, note| paid.checked_add(note.value))
            .ok_or(BlockRewardsError::OutOfRange)?;
        let block_rewards = self.block_rewards.settle_blend_rewards(paid)?;
        let commitments: Vec<_> = reward_notes.iter().map(notes::Note::commitment).collect();
        let ledger_set = self
            .note_sets
            .ledger()
            .clone()
            .execute_adding(&commitments)?;
        Ok(Self {
            note_sets: self.note_sets.update_ledger(ledger_set),
            block_rewards,
            ..self
        })
    }

    pub fn release_withdrawals(
        self,
        block_slot: Slot,
    ) -> Result<(Self, Vec<PendingWithdrawal>), NoteSetError> {
        let (pending_withdrawals, note_sets, released) = self
            .pending_withdrawals
            .release(self.note_sets, block_slot)?;
        Ok((
            Self {
                note_sets,
                pending_withdrawals,
                ..self
            },
            released,
        ))
    }

    #[must_use]
    pub const fn latest_note_sets(&self) -> &NoteSets {
        &self.note_sets
    }

    #[must_use]
    pub const fn aged_note_sets(&self) -> &NoteSets {
        &self.epoch_state.note_sets
    }

    pub fn end_block(
        self,
        block_number: BlockNumber,
        root_window: BlockNumber,
    ) -> Result<Self, NoteSetError> {
        Ok(Self {
            note_sets: self.note_sets.end_block(block_number, root_window)?,
            ..self
        })
    }

    pub fn end_block_with_updates(
        self,
        block_number: BlockNumber,
        root_window: BlockNumber,
    ) -> Result<(Self, Vec<NoteSetUpdate>), NoteSetError> {
        let (note_sets, updates) = self
            .note_sets
            .end_block_with_updates(block_number, root_window)?;
        Ok((Self { note_sets, ..self }, updates))
    }

    #[must_use]
    pub const fn execution_base_fee(&self) -> &GasPrice {
        &self.execution_base_fee
    }

    #[must_use]
    pub const fn storage_gas_price(&self) -> &GasPrice {
        &self.storage_gas_price
    }

    #[cfg(feature = "test-utils")]
    #[must_use]
    pub fn with_gas_prices(
        self,
        execution_base_fee: GasPrice,
        storage_gas_price: GasPrice,
    ) -> Self {
        Self {
            execution_base_fee,
            storage_gas_price,
            ..self
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) const fn storage_gas_consumed_in_epoch(&self) -> Gas {
        self.storage_gas_consumed_in_epoch
    }

    /// Synthesizes the epoch state for a given slot.
    ///
    /// This handles the case where epochs have been skipped (no blocks
    /// produced). Details can be found in [`Self::update_epoch_state`].
    ///
    /// Returns [`LedgerError::InvalidSlot`] if the slot is in the past before
    /// the current ledger state.
    pub fn epoch_state_for_slot<Id>(
        &self,
        slot: Slot,
        sdp: &SdpLedger,
        pow: &PowState,
        eras: &EraScheduledConfig,
    ) -> Result<EpochState, LedgerError<Id>> {
        Ok(self
            .clone()
            .update_epoch_state(slot, sdp, pow, eras)?
            .epoch_state()
            .clone())
    }

    // Mantle Ledger Initialization: the commitments of the initial notes,
    // created from the distribution inscription, are appended to the empty
    // ledger set.
    #[must_use]
    pub fn from_genesis_notes(
        initial_notes: &[notes::Note],
        total_stake: Value,
        config: &Config,
        parameters: &GenesisParameters,
    ) -> Self {
        Self::from_commitments(
            initial_notes.iter().map(notes::Note::commitment),
            total_stake,
            config,
            parameters,
        )
    }

    pub fn from_notes(
        notes: impl IntoIterator<Item = notes::Note>,
        config: &Config,
        parameters: &GenesisParameters,
    ) -> Self {
        let notes = notes.into_iter().collect::<Vec<_>>();
        let total_stake = notes.iter().map(|note| note.value).sum::<Value>().max(1); // TODO: Change total_stake to NonZeroU64: https://github.com/logos-blockchain/logos-blockchain/issues/2166
        Self::from_commitments(
            notes.iter().map(notes::Note::commitment),
            total_stake,
            config,
            parameters,
        )
    }

    fn from_commitments(
        commitments: impl IntoIterator<Item = NoteCommitment>,
        total_stake: Value,
        config: &Config,
        parameters: &GenesisParameters,
    ) -> Self {
        let nonce = parameters.epoch_nonce;
        let commitments = commitments.into_iter().collect::<Vec<_>>();
        let note_sets = NoteSets::new();
        let ledger_set = note_sets
            .ledger()
            .clone()
            .execute_adding(&commitments)
            .expect("genesis notes fit in the commitment MMR");
        let note_sets = note_sets
            .update_ledger(ledger_set)
            .end_block(0, config.root_window)
            .expect("a new tree is hashed without reading the store");
        let (lottery_0, lottery_1) = config
            .lottery_constants()
            .compute_lottery_values(total_stake);
        let slot = Slot::genesis();
        let block_density = BlockDensity::from_genesis_config(config);
        Self {
            note_sets: note_sets.clone(),
            pending_withdrawals: PendingWithdrawals::new(),
            nonce,
            slot,
            next_epoch_state: EpochState {
                epoch: 1.into(),
                nonce,
                blend_pow_difficulty: config.pow_config.blend.base_difficulty.into(),
                note_sets: note_sets.clone(),
                total_stake,
                lottery_0,
                lottery_1,
                active_declarations: Arc::new(Declarations::default()),
                sdp_registry: SdpRegistry::default(),
            },
            epoch_state: EpochState {
                epoch: 0.into(),
                nonce,
                blend_pow_difficulty: config.pow_config.blend.base_difficulty.into(),
                note_sets,
                total_stake,
                lottery_0,
                lottery_1,
                active_declarations: Arc::new(Declarations::default()),
                sdp_registry: SdpRegistry::default(),
            },
            block_density,
            // The genesis values of Block Rewards.
            block_rewards: BlockRewards::genesis(
                parameters.rewards_reserve,
                config.block_rewards.pooled_fees_window(),
            ),
            average_execution_gas: 0.into(),
            // The markets start at the prices the genesis inscribes.
            execution_base_fee: GasPrice::new(parameters.execution_gas_price.get()),
            storage_gas_ema: 0.into(),
            storage_gas_price: GasPrice::new(parameters.storage_gas_price.get()),
            storage_gas_consumed_in_epoch: 0.into(),
        }
    }
}

// This function upgrade the storage Gas price when a new epoch starts assuming
// the structure contains how much storage gas was consumed in the previous
// epoch according to <https://lip.logos.co/blockchain/raw/storage-markets.html>
fn update_storage_market(
    storage_gas_price: GasPrice,
    storage_gas_consumed_in_epoch: Gas,
    storage_gas_ema: Gas,
    market: &StorageMarketConfig,
) -> (GasPrice, Gas) {
    let previous_price = u128::from(storage_gas_price.into_inner());
    let total_storage_gas = u128::from(storage_gas_consumed_in_epoch.into_inner());
    let previous_ema = u128::from(storage_gas_ema.into_inner());

    // `T(s) = β·C(s) + (1 - β)·T(s - 1)`.
    let (beta_numerator, beta_denominator) = ratio_parts(market.ema_smoothing_factor);
    let new_ema: Gas = average_value(
        (beta_numerator * total_storage_gas
            + (beta_denominator.get() - beta_numerator) * previous_ema)
            / beta_denominator,
    )
    .into();
    let new_ema_unsigned = u128::from(new_ema.into_inner());
    // Hold the price while the effective target is zero (genesis / sustained
    // zero usage). Without this guard `comparator <= 7*ema` is `0 <= 0` (true),
    // wrongly taking the clamp-down branch and ratcheting the price down 12.5%
    // every zero-usage epoch instead of holding it at P_STR(0).
    if new_ema_unsigned == 0 {
        return (storage_gas_price, new_ema);
    }
    // The price follows usage against the target, by at most `α` either way.
    let (alpha_numerator, alpha_denominator) = ratio_parts(market.max_adjustment_factor);
    let (clamp_down, clamp_up) = (
        alpha_denominator.get() - alpha_numerator,
        alpha_denominator.get() + alpha_numerator,
    );
    let comparator = alpha_denominator.get() * total_storage_gas;
    let new_price = if comparator <= clamp_down * new_ema_unsigned {
        saturating_value((previous_price * clamp_down).div_ceil(alpha_denominator.get())).into()
    } else if comparator >= clamp_up * new_ema_unsigned {
        saturating_value((previous_price * clamp_up).div_ceil(alpha_denominator.get())).into()
    } else {
        saturating_value((previous_price * total_storage_gas).div_ceil(new_ema_unsigned)).into()
    };

    (new_price, new_ema)
}

/// Converts a market average to a [`Value`]: it lies between two [`Value`]s,
/// so it always fits.
fn average_value(value: u128) -> Value {
    Value::try_from(value).expect("A weighted average of two Values fits a Value.")
}

/// Converts a market price to a [`Value`], capping it at [`Value::MAX`] instead
/// of wrapping around.
fn saturating_value(value: u128) -> Value {
    Value::try_from(value).unwrap_or(Value::MAX)
}

/// The numerator and the denominator of `fraction`, as the integers the
/// markets compute with.
fn ratio_parts(fraction: ProperU32Fraction) -> (u128, NonZeroU128) {
    let NonNegativeU32Ratio {
        numerator,
        denominator,
    } = fraction.get();
    (u128::from(numerator), NonZeroU128::from(denominator))
}

#[expect(
    clippy::missing_fields_in_debug,
    reason = "No epoch info in debug output."
)]
impl core::fmt::Debug for LedgerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LedgerState")
            .field("nonce", &self.nonce)
            .field("slot", &self.slot)
            .finish()
    }
}

#[cfg(test)]
pub mod tests {
    use std::num::{NonZero, NonZeroU64, NonZeroUsize};

    use lb_blend_primitives::time::RoundCount;
    use lb_core::{
        crypto::{Digest as _, Hasher},
        era::AcceptedForkDigests,
        mantle::{
            GenesisTime, SignedOps,
            gas::GasProfile,
            note_set::CommitmentMmr,
            notes::{NoteNullifier, derive_note_nullifier},
            ops::{ZkAndEd25519Proof, ZkTransferProof, sdp::SDPDeclareOp},
            transactions::states::Preverified,
        },
        proofs::leader_proof::LeaderProof,
        sdp::{Declaration, DeclarationId, Locator, ServiceParameters, ServiceType},
    };
    use lb_cryptarchia_engine::EpochConfig;
    use lb_groth16::{AdditiveGroup as _, CompressedGroth16Proof, ModulusShift};
    use lb_key_management_system_keys::keys::{
        Ed25519Key, Ed25519Signature, ZkKey, ZkPublicKey, kdf_public_key,
    };
    use lb_utils::math::PositiveU32Ratio;
    use num_bigint::BigUint;
    use rand::Rng as _;

    use super::*;
    use crate::{
        Ledger,
        config::{BlockRewardsParameters, EmaSmoothing, PowFeeShare, RewardPoWConfig},
        mantle::{
            pow::tx_density::ClosedEpochLoad,
            sdp::{ServiceRewardsParameters, rewards},
        },
        test_utils::{FORK_DIGEST, schedule, single_era},
    };

    type HeaderId = [u8; 32];

    #[must_use]
    pub fn note_with_sk() -> (Fr, notes::Note) {
        let secret_key = Fr::from(1u64);
        let note = notes::Note::new(
            10_000,
            Fr::from(rand::rng().next_u64()),
            ZkKey::new(secret_key).to_public_key(),
        );
        (secret_key, note)
    }

    #[must_use]
    pub fn note() -> notes::Note {
        note_with_sk().1
    }

    pub struct DummyProof {
        pub public: LeaderPublic,
        pub reward_commitment: NoteCommitment,
        pub reward_value: Value,
    }

    impl LeaderProof for DummyProof {
        fn verify(&self, public_inputs: &LeaderPublic) -> bool {
            &self.public == public_inputs
        }

        fn verify_genesis(&self) -> bool {
            true
        }

        fn entropy(&self) -> Fr {
            // For dummy proof, return zero entropy
            Fr::from(0u8)
        }

        fn reward_commitment(&self) -> NoteCommitment {
            self.reward_commitment
        }

        fn reward_value(&self) -> Value {
            self.reward_value
        }
    }

    impl LedgerState {
        #[cfg(test)]
        #[must_use]
        pub fn set_execution_base_fee(self, new_execution_fee: GasPrice) -> Self {
            Self {
                execution_base_fee: new_execution_fee,
                ..self
            }
        }

        #[cfg(test)]
        #[must_use]
        pub fn set_storage_price(self, new_storage_price: GasPrice) -> Self {
            Self {
                storage_gas_price: new_storage_price,
                ..self
            }
        }
    }

    /// Advance both halves of the state the way applying a block does: the
    /// epoch state is synthesised first, reading the `PoW` state as it stands,
    /// then the `PoW` state closes the epoch just left and counts the block's
    /// transactions.
    fn apply_block(
        state: LedgerState,
        pow: &mut PowState,
        slot: u64,
        txs_in_block: u64,
        sdp: &SdpLedger,
        eras: &EraScheduledConfig,
    ) -> LedgerState {
        let previous_epoch_state = state.epoch_state().clone();
        let state = state
            .update_epoch_state::<HeaderId>(slot.into(), sdp, pow, eras)
            .unwrap();
        *pow = pow.apply_header(
            &previous_epoch_state,
            state.epoch_state(),
            config_for_epoch(eras, state.epoch_state().epoch),
        );
        pow.record_block_txs(txs_in_block);
        state
    }

    pub fn update_ledger(
        ledger: &mut Ledger<HeaderId>,
        parent: HeaderId,
        slot: impl Into<Slot>,
        utxo: notes::Note,
    ) -> Result<HeaderId, LedgerError<HeaderId>> {
        update_ledger_amended(ledger, parent, slot, utxo, |state| state)
    }

    /// Applies an empty block, then `amend` to its state before it is
    /// committed, as if the block held what `amend` does: a committed state is
    /// in the store, and cannot change anymore.
    pub fn update_ledger_amended(
        ledger: &mut Ledger<HeaderId>,
        parent: HeaderId,
        slot: impl Into<Slot>,
        utxo: notes::Note,
        amend: impl FnOnce(crate::LedgerState) -> crate::LedgerState,
    ) -> Result<HeaderId, LedgerError<HeaderId>> {
        let slot = slot.into();
        let ledger_state = ledger
            .state(&parent)
            .unwrap()
            .clone()
            .cryptarchia_ledger
            .update_epoch_state::<HeaderId>(
                slot,
                &SdpLedger::new(0.into()),
                &ledger.state(&parent).unwrap().mantle_ledger.pow,
                ledger.era_schedule(),
            )?;
        let id = make_id(parent, slot, utxo);
        let mut proof = generate_proof(&ledger_state, &utxo, slot);
        proof.reward_value =
            computed_reward_value(ledger, parent, slot, &proof, &UncleSlots::default(), [])?;
        // `PoL` must be verified before a header is applied to the ledger.
        if !proof.verify(&ledger.leader_public(parent, slot)?) {
            return Err(LedgerError::InvalidProof);
        }
        let mut update = ledger
            .prepare_update(
                id,
                parent,
                slot,
                &proof.entropy(),
                proof.reward_commitment(),
                proof.reward_value(),
                &UncleSlots::default(),
                std::iter::empty::<SignedOps<Preverified, StandardMode>>(),
            )?
            .verify_batch_proofs()
            .map_err(|_| LedgerError::InvalidProof)?;
        update.state = amend(update.state);

        ledger.commit_update(update)?;
        Ok(id)
    }

    // The state with `utxo` added to its ledger set.
    fn add_utxo(mut state: crate::LedgerState, utxo: notes::Note) -> crate::LedgerState {
        let note_sets = &state.cryptarchia_ledger.note_sets;
        let ledger_set = note_sets
            .ledger()
            .clone()
            .execute_adding(&[utxo.commitment()])
            .unwrap();
        state.cryptarchia_ledger.note_sets = note_sets
            .clone()
            .update_ledger(ledger_set)
            .end_block(state.block_number, 1024)
            .unwrap();
        state
    }

    fn make_id(parent: HeaderId, slot: impl Into<Slot>, utxo: notes::Note) -> HeaderId {
        Hasher::new()
            .chain_update(parent)
            .chain_update(slot.into().to_le_bytes())
            .chain_update(lb_groth16::fr_to_bytes(&utxo.commitment().0))
            .finalize()
            .into()
    }

    // produce a proof for a note
    #[must_use]
    pub fn generate_proof(
        ledger_state: &LedgerState,
        _utxo: &notes::Note,
        slot: Slot,
    ) -> DummyProof {
        DummyProof {
            public: LeaderPublic::new(
                ledger_state.epoch_state.eligible_root(),
                ledger_state.latest_note_sets().eligible_root(),
                ledger_state.epoch_state.nonce,
                slot.into(),
                ledger_state.epoch_state.lottery_0,
                ledger_state.epoch_state.lottery_1,
            ),
            reward_commitment: NoteCommitment(Fr::ZERO),
            reward_value: 0,
        }
    }

    // The reward value of the block of `txs` on `parent`, for its header to
    // carry.
    pub fn computed_reward_value(
        ledger: &Ledger<HeaderId>,
        parent: HeaderId,
        slot: Slot,
        proof: &DummyProof,
        uncle_slots: &UncleSlots,
        txs: impl IntoIterator<Item = SignedOps<Preverified, StandardMode>>,
    ) -> Result<Value, LedgerError<HeaderId>> {
        let eras = ledger.era_schedule();
        let (state, _) = ledger
            .state(&parent)
            .ok_or(LedgerError::ParentNotFound(parent))?
            .clone()
            .try_apply_header::<HeaderId>(slot, &proof.entropy(), uncle_slots, eras)?;
        let (state, gas_and_fees, _, _) =
            state.try_apply_block_transactions::<_, HeaderId>(eras, txs.into_iter())?;
        state.leader_reward(&gas_and_fees, eras)
    }

    #[must_use]
    pub fn config() -> Config {
        config_with_window(NonZero::new(12).unwrap())
    }

    /// [`config`] with the uncle window `W = window`: at `f = 1/10`,
    /// `10·window` slots.
    #[must_use]
    pub fn config_with_window(window: NonZero<u32>) -> Config {
        let mut service_params = std::collections::HashMap::new();
        service_params.insert(
            ServiceType::BlendNetwork,
            ServiceParameters {
                inactivity_period: 2.try_into().unwrap(),
            },
        );

        let epoch_config = EpochConfig {
            epoch_stake_distribution_stabilization: NonZero::new(3).unwrap(),
            epoch_period_nonce_buffer: NonZero::new(3).unwrap(),
            epoch_period_nonce_stabilization: NonZero::new(4).unwrap(),
        };
        let consensus_config = lb_cryptarchia_engine::Config::new(
            NonZero::new(1).unwrap(),
            lb_cryptarchia_engine::SlotActivationCoeff::new(1, 10.try_into().unwrap()).unwrap(),
            // `K = k` slots and `φ = k`: with a block in every slot, the LIB
            // lies `k` blocks below the tip.
            NonZero::new(1).unwrap(),
            1,
            PositiveU32Ratio::ONE,
            window,
            4,
        )
        .unwrap();
        let epoch_length = epoch_config.epoch_length(
            consensus_config.security_param(),
            consensus_config.slot_activation_coeff(),
        );

        Config {
            epoch_config,
            consensus_config,
            sdp_config: mantle::sdp::Config {
                service_params: Arc::new(service_params),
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
                min_stake: lb_core::sdp::MinStake { threshold: 1 },
            },
            // `alpha = 1/2`, `T_tx = 10`, `k = 4`, with a baseline that is a
            // perfect square so the reference load lands on it exactly.
            max_transactions: 1024,
            max_transactions_size: 2 * 1024 * 1024,
            max_op_data_size: 2 * 1024 * 1024 * 7 / 8,
            root_window: 1024,
            channel_withdraw_delay: 86_400.into(),
            execution_market: ExecutionMarketConfig {
                max_gas_per_block: crate::config::MaxGasPerBlock::new(3_137_798).unwrap(),
                fee_adjustment_rate: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperU32Fraction::new(9, 10.try_into().unwrap()).unwrap(),
            },
            storage_market: StorageMarketConfig {
                max_adjustment_factor: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperU32Fraction::new(1, 2.try_into().unwrap()).unwrap(),
            },
            block_rewards: BlockRewardsConfig::new(
                BlockRewardsParameters {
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
            pow_config: crate::config::PoWConfig {
                blend: crate::config::BlendPoWConfig {
                    base_difficulty: ModulusShift::new::<234>(),
                    target_transactions_per_block: NonZeroU64::new(10).unwrap(),
                    max_step: NonZeroU64::new(4).unwrap(),
                    damping_num: NonZeroU32::new(1).unwrap(),
                    damping_den_offset: 1,
                },
                reward: disabled_reward_config(),
            },
            accepted_fork_digests: AcceptedForkDigests::new(vec![FORK_DIGEST]),
        }
    }

    /// The balance the `PoW` reward pool of a test chain starts with.
    pub const GENESIS_POW_REWARD_POOL: lb_core::mantle::ops::pow::PowReward = 1_000_000_000;

    /// The supply cap of a test chain, that of the deployments.
    pub const MAX_SUPPLY: Value = 10_000_000_000_000_000_000;

    /// The balance the rewards reserve of a test chain starts with, that of the
    /// deployments.
    pub const GENESIS_REWARDS_RESERVE: Value = 1_000_000_000_000_000_000;

    /// What the distribution and the declarations of the genesis of a test
    /// chain hold together.
    pub const GENESIS_STAKE_SUPPLY: Value =
        MAX_SUPPLY - GENESIS_POW_REWARD_POOL - GENESIS_REWARDS_RESERVE;

    /// The storage gas price a test chain starts with, that of the
    /// deployments.
    pub const GENESIS_STORAGE_GAS_PRICE: NonZero<u64> = NonZero::new(800_000).unwrap();

    /// The execution base fee a test chain starts with, that of the
    /// deployments.
    pub const GENESIS_EXECUTION_GAS_PRICE: NonZero<u64> = NonZero::new(1).unwrap();

    /// The genesis parameters of a test chain.
    #[must_use]
    pub fn genesis_parameters() -> GenesisParameters {
        GenesisParameters {
            chain_id: "test".to_owned().try_into().unwrap(),
            start_time: GenesisTime::new(0),
            epoch_nonce: Fr::ZERO,
            max_supply: MAX_SUPPLY,
            pow_reward_pool: GENESIS_POW_REWARD_POOL,
            rewards_reserve: GENESIS_REWARDS_RESERVE,
            storage_gas_price: GENESIS_STORAGE_GAS_PRICE,
            execution_gas_price: GENESIS_EXECUTION_GAS_PRICE,
        }
    }

    /// The costs of the deployments' current gas profile.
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

    /// A reward config with claiming disabled, standing in for a real
    /// deployment config in tests that don't exercise the reward parameters.
    #[must_use]
    pub fn disabled_reward_config() -> RewardPoWConfig {
        reward_config(0, NO_POW_FEE_SHARE, REWARD_SLOT_WINDOW)
    }

    /// No collected fee diverted to the `PoW` reward pool.
    pub const NO_POW_FEE_SHARE: PowFeeShare = PowFeeShare::new(0, NonZeroU64::MIN).unwrap();

    /// The claim acceptance window of [`disabled_reward_config`].
    pub const REWARD_SLOT_WINDOW: NonZeroU64 = NonZeroU64::new(100).unwrap();

    /// [`disabled_reward_config`] with the values of a test.
    ///
    /// It pays `rate_num` per epoch over the denominator of
    /// [`crate::config::Config::claim_rate_denominator`], diverts
    /// `pow_fee_share` of the collected fees to the `PoW` reward pool and
    /// accepts claims within `slot_window` slots.
    #[must_use]
    pub fn reward_config(
        rate_num: u64,
        pow_fee_share: PowFeeShare,
        slot_window: NonZeroU64,
    ) -> RewardPoWConfig {
        RewardPoWConfig::new(
            ModulusShift::new::<26>(),
            EmaSmoothing::new(9, NonZeroU64::new(10).unwrap()).unwrap(),
            NonZeroU64::new(100).unwrap(),
            rate_num,
            NonZeroU64::MIN,
            pow_fee_share,
            slot_window,
        )
        .unwrap()
    }

    /// Genesis `PoW` state built from [`config`].
    #[must_use]
    pub fn pow_state() -> PowState {
        PowState::from_reward_pool_and_config(GENESIS_POW_REWARD_POOL, &config())
    }

    #[must_use]
    pub fn genesis_state(utxos: &[notes::Note]) -> LedgerState {
        LedgerState::from_notes(utxos.iter().copied(), &config(), &genesis_parameters())
    }

    fn full_ledger_state(cryptarchia_ledger: LedgerState, config: &Config) -> crate::LedgerState {
        let mantle_ledger = mantle::LedgerState::new(
            config,
            GENESIS_POW_REWARD_POOL,
            cryptarchia_ledger.epoch_state(),
            &config.genesis_epoch_slots(),
        );
        crate::LedgerState {
            block_number: 0,
            cryptarchia_ledger,
            mantle_ledger,
        }
    }

    #[must_use]
    pub fn ledger(utxos: &[notes::Note], config: Config) -> (Ledger<HeaderId>, HeaderId) {
        let genesis_state = genesis_state(utxos);
        (
            Ledger::new(
                [0; 32],
                full_ledger_state(genesis_state, &config),
                Arc::new(single_era(config)),
            )
            .unwrap(),
            [0; 32],
        )
    }

    pub fn apply_and_add_utxo(
        ledger: &mut Ledger<HeaderId>,
        parent: HeaderId,
        slot: impl Into<Slot>,
        utxo_proof: notes::Note,
        utxo_add: notes::Note,
    ) -> HeaderId {
        // we still don't have transactions, so the only way to add a commitment
        // to spendable utxos and test epoch snapshotting is by doing
        // this manually
        update_ledger_amended(ledger, parent, slot, utxo_proof, |state| {
            add_utxo(state, utxo_add)
        })
        .unwrap()
    }

    pub fn apply_and_add_utxo_and_declaration(
        ledger: &mut Ledger<HeaderId>,
        parent: HeaderId,
        slot: impl Into<Slot>,
        utxo_proof: notes::Note,
        utxo_add: notes::Note,
        (sdp_secret_key, sdp_utxo): (Fr, notes::Note),
    ) -> (HeaderId, SDPDeclareOp, ZkKey) {
        let mut zk_key = [0u8; 16];
        rand::rng().fill_bytes(&mut zk_key);
        let zk_key: ZkKey = fr_from_bytes(&zk_key).unwrap().into();
        let mut signing_key_bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut signing_key_bytes);
        let signing_key = Ed25519Key::from_bytes(&signing_key_bytes);
        let config = ledger.era_schedule().genesis().parameters.clone();
        let mut declared = None;
        let id = update_ledger_amended(ledger, parent, slot, utxo_proof, |state| {
            let mut state = add_utxo(state, utxo_add);
            let declare_op = SDPDeclareOp {
                service_type: ServiceType::BlendNetwork,
                locators: "/ip4/1.1.1.1/udp/3000".parse::<Locator>().unwrap().into(),
                provider_id: signing_key.public_key().into(),
                // The zk_id of the quota secret key, the service note under the
                // keys of the notes of the same key.
                zk_id: kdf_public_key(zk_key.as_fr()),
                note_pk: zk_key.to_public_key(),
                note_stake_pk: zk_key.to_public_key(),
                inputs: [derive_note_nullifier(
                    &sdp_utxo.commitment(),
                    &ZkKey::new(sdp_secret_key).nullifier_key(),
                )]
                .into(),
                commitment_merkle_root: state
                    .cryptarchia_ledger
                    .latest_note_sets()
                    .ledger()
                    .commitment_root(),
                amount: sdp_utxo.value,
            };

            let proof = ZkAndEd25519Proof {
                zk_proof: ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
                ed25519_sig: Ed25519Signature::zero(),
            };
            let signed_operation =
                SignedOperation::<_, _, StandardMode>::new(declare_op.clone(), proof)
                    .into_state_trusted();
            let (mantle_ledger, note_sets, _) = state
                .mantle_ledger
                .clone()
                .try_apply_sdp_declaration(
                    signed_operation,
                    state.cryptarchia_ledger.latest_note_sets().clone(),
                    &config,
                )
                .unwrap();
            state.mantle_ledger = mantle_ledger;
            state.cryptarchia_ledger = state.cryptarchia_ledger.clone().update_note_sets(note_sets);
            declared = Some(declare_op);
            state
        })
        .unwrap();

        (id, declared.expect("the block was amended"), zk_key)
    }

    fn assert_sdp_snapshot(
        ledger: &Ledger<HeaderId>,
        header_id: &HeaderId,
        snapshot_header_id: &HeaderId,
    ) {
        let epoch = ledger.states[header_id]
            .cryptarchia_ledger
            .epoch_state
            .epoch;
        let expected = ledger.states[snapshot_header_id]
            .mantle_ledger
            .sdp
            .active_declarations(epoch, &config().sdp_config.service_params);
        assert_eq!(
            *ledger.states[header_id]
                .cryptarchia_ledger
                .epoch_state
                .active_declarations,
            expected,
        );
    }

    fn assert_declaration_exists(
        ledger: &Ledger<HeaderId>,
        header_id: &HeaderId,
        declaration_id: &DeclarationId,
    ) {
        assert!(
            ledger.states[header_id]
                .mantle_ledger
                .sdp
                .get_declaration(declaration_id)
                .is_some()
        );
    }

    #[must_use]
    pub fn declaration_in_snapshot<'l>(
        ledger: &'l Ledger<HeaderId>,
        header_id: &HeaderId,
        declaration_id: &DeclarationId,
    ) -> Option<&'l Declaration> {
        ledger.states[header_id]
            .cryptarchia_ledger
            .epoch_state
            .active_declarations
            .for_service(&ServiceType::BlendNetwork)
            .and_then(|m| m.get(declaration_id))
    }

    /// The declaration in the SDP registry snapshot of the epoch state of
    /// `header_id`.
    pub fn declaration_in_registry_snapshot<'l>(
        ledger: &'l Ledger<HeaderId>,
        header_id: &HeaderId,
        declaration_id: &DeclarationId,
    ) -> Option<&'l Declaration> {
        ledger.states[header_id]
            .cryptarchia_ledger
            .epoch_state
            .sdp_registry
            .get_declaration(declaration_id)
    }

    #[test]
    fn storage_price_held_when_effective_target_is_zero() {
        // Failure case for the missing guard: with zero usage and a zero EMA
        // the effective target is 0, so the price must be HELD at
        // P_STR(0). Without the `effective_target == 0` guard, `8*0 <=
        // 7*0` takes the clamp-down branch and ratchets the price down
        // 12.5% (1000 -> 875) every zero-usage epoch.
        let market = config().storage_market;
        let price: GasPrice = 1000.into();
        let (new_price, new_ema) = update_storage_market(price, 0.into(), 0.into(), &market);
        assert_eq!(
            new_price, price,
            "price must hold while the effective target (EMA) is zero"
        );
        assert_eq!(new_ema, Gas::from(0));

        // Sanity: once there is a real (non-zero) EMA, the price still adjusts
        // — the guard only fires at a zero target. Zero usage against a
        // non-zero EMA clamps down as before.
        let (clamped, _) = update_storage_market(price, 0.into(), 800.into(), &market);
        assert_eq!(clamped, GasPrice::from(875), "non-zero target still clamps");
    }

    #[test]
    fn test_ledger_state_allow_leadership_utxo_reuse() {
        let utxo = note();
        let (mut ledger, genesis) = ledger(&[utxo], config());

        let h = update_ledger(&mut ledger, genesis, 1, utxo).unwrap();

        // reusing the same utxo for leadersip should be allowed
        update_ledger(&mut ledger, h, 2, utxo).unwrap();
    }

    #[test]
    fn test_epoch_transition() {
        let leader_utxos = std::iter::repeat_with(note).take(4).collect::<Vec<_>>();
        let (sdp_utxo_key_1, sdp_utxo_1) = note_with_sk();
        let (sdp_utxo_key_2, sdp_utxo_2) = note_with_sk();
        let genesis_utxos = leader_utxos
            .iter()
            .copied()
            .chain(std::iter::once(sdp_utxo_1))
            .chain(std::iter::once(sdp_utxo_2))
            .collect::<Vec<_>>();
        let new_utxo_1 = note();
        let new_utxo_2 = note();

        let config = config();
        assert_eq!(config.epoch_length(), 100);
        let (mut ledger, genesis) = ledger(&genesis_utxos, config);
        // block density slot range should be [0, 59]
        assert_eq!(
            ledger.states[&genesis]
                .cryptarchia_ledger
                .block_density
                .period_range(),
            &(0.into()..=59.into())
        );

        let h_1 = update_ledger(&mut ledger, genesis, 10, leader_utxos[0]).unwrap();
        assert_eq!(ledger.states[&h_1].cryptarchia_ledger.epoch_state.epoch, 0);

        let h_2 = update_ledger(&mut ledger, h_1, 60, leader_utxos[1]).unwrap();

        let (h_3, declare_1, _) = apply_and_add_utxo_and_declaration(
            &mut ledger,
            h_2,
            90,
            leader_utxos[2],
            new_utxo_1,
            (sdp_utxo_key_1, sdp_utxo_1),
        );
        assert_declaration_exists(&ledger, &h_3, &declare_1.id());

        // Epoch jump: epoch 0 -> 2
        // Jump to the slot that is not the 1st slot of epoch 2
        let h_4 = update_ledger(&mut ledger, h_3, 222, leader_utxos[3]).unwrap();
        // nonce for epoch 2 should be taken at the end of slot 160, but in our
        // case the last block is at slot 90 because of epoch jumps
        assert_eq!(
            ledger.states[&h_4].cryptarchia_ledger.epoch_state.nonce,
            ledger.states[&h_3].cryptarchia_ledger.nonce,
        );
        // stake distribution snapshot should be taken at the end of slot 90
        assert_eq!(
            ledger.states[&h_4].cryptarchia_ledger.epoch_state.note_sets,
            ledger.states[&h_3].cryptarchia_ledger.note_sets,
        );
        // SDP snapshot should be taken at the end of slot 90
        assert_sdp_snapshot(&ledger, &h_4, &h_3);
        assert!(declaration_in_snapshot(&ledger, &h_4, &declare_1.id()).is_some());
        // block density slot range should be [200, 259]
        assert_eq!(
            ledger.states[&h_4]
                .cryptarchia_ledger
                .block_density
                .period_range(),
            &(200.into()..=259.into())
        );

        // Epoch transition: 0 -> 1
        let (h_5, declare_2, _) = apply_and_add_utxo_and_declaration(
            &mut ledger,
            h_3,
            100,
            leader_utxos[3],
            new_utxo_2,
            (sdp_utxo_key_2, sdp_utxo_2),
        );
        assert_declaration_exists(&ledger, &h_5, &declare_2.id());
        // nonce for epoch 1 should be taken at the end of slot 10,
        // ignoring updates (`h_2` and `h_3`) after slot 59.
        assert_eq!(
            ledger.states[&h_5].cryptarchia_ledger.epoch_state.nonce,
            ledger.states[&h_1].cryptarchia_ledger.nonce,
        );
        // stake distribution snapshot should be the same as the one in genesis
        assert_eq!(
            ledger.states[&h_5].cryptarchia_ledger.epoch_state.note_sets,
            ledger.states[&genesis].cryptarchia_ledger.note_sets,
        );
        // SDP snapshot should be the same as the one in genesis
        assert_sdp_snapshot(&ledger, &h_5, &genesis);
        assert!(declaration_in_snapshot(&ledger, &h_5, &declare_1.id()).is_none());
        assert!(declaration_in_snapshot(&ledger, &h_5, &declare_2.id()).is_none());
        // block density slot range should be [100, 159]
        assert_eq!(
            ledger.states[&h_5]
                .cryptarchia_ledger
                .block_density
                .period_range(),
            &(100.into()..=159.into())
        );

        // Epoch transition: 1 -> 2
        let h_6 = update_ledger(&mut ledger, h_5, 200, leader_utxos[3]).unwrap();
        // nonce should be taken at the end of slot 100,
        // which was the only one update in the previous epoch.
        assert_eq!(
            ledger.states[&h_6].cryptarchia_ledger.epoch_state.nonce,
            ledger.states[&h_5].cryptarchia_ledger.nonce,
        );
        // stake distribution snapshot should be taken before the slot 100
        assert_eq!(
            ledger.states[&h_6].cryptarchia_ledger.epoch_state.note_sets,
            ledger.states[&h_3].cryptarchia_ledger.note_sets,
        );
        // SDP snapshot should be taken before the slot 100
        assert_sdp_snapshot(&ledger, &h_6, &h_3);
        assert!(declaration_in_snapshot(&ledger, &h_6, &declare_1.id()).is_some());
        assert!(declaration_in_snapshot(&ledger, &h_6, &declare_2.id()).is_none());
        // block density slot range should be [200, 259]
        assert_eq!(
            ledger.states[&h_6]
                .cryptarchia_ledger
                .block_density
                .period_range(),
            &(200.into()..=259.into())
        );
    }

    #[test]
    fn blend_difficulty_retargets_from_the_closed_epoch_average() {
        let config = config();
        let eras = single_era(config.clone());
        assert_eq!(config.epoch_length(), 100);
        // The Blend difficulty is snapshotted with the nonce: at slot 60 for
        // epoch 1, at slot 160 for epoch 2.
        let epoch_1 = NonZeroU32::new(1).unwrap();
        let epoch_2 = NonZeroU32::new(2).unwrap();
        assert_eq!(nonce_snapshot(&eras, epoch_1), 60.into());
        assert_eq!(nonce_snapshot(&eras, epoch_2), 160.into());

        let sdp = SdpLedger::new(0.into());
        let mut state = genesis_state(&[note()]);
        let mut pow = pow_state();
        let blend_config = &config.pow_config.blend;
        let genesis_difficulty = state.epoch_state.blend_pow_difficulty;
        assert_eq!(
            genesis_difficulty,
            PowTarget::from(blend_config.base_difficulty)
        );

        // Epoch 0: three blocks carrying 12 transactions in total.
        for (slot, txs) in [(10u64, 3u64), (20, 5), (70, 4)] {
            state = apply_block(state, &mut pow, slot, txs, &sdp, &eras);
        }

        // Epoch 0 -> 1. No epoch had closed while epoch 1's difficulty was open
        // for snapshotting, so the schedule has not started yet and epoch 1
        // sits at the baseline, as the spec requires for epochs 0 and 1.
        state = apply_block(state, &mut pow, 100, 2, &sdp, &eras);
        assert_eq!(state.epoch_state.epoch, 1);
        let epoch_1_difficulty = state.epoch_state.blend_pow_difficulty;
        assert_eq!(epoch_1_difficulty, genesis_difficulty);

        // Epoch 1, with blocks on both sides of epoch 2's snapshot slot.
        for (slot, txs) in [(110u64, 100u64), (170, 100)] {
            state = apply_block(state, &mut pow, slot, txs, &sdp, &eras);
        }

        // Epoch 1 -> 2: the schedule starts here. Epoch 2's difficulty comes
        // from the load of the epoch that closed before its snapshot opened —
        // epoch 0's 12 transactions over 3 blocks, four tenths of the
        // reference load, so the threshold eases towards BASE / sqrt(0.4) and
        // is held to the factor-2 clamp. Epoch 1's own, much busier, blocks do
        // not enter it: its totals only close when it does, a full epoch after
        // the snapshot was taken.
        state = apply_block(state, &mut pow, 200, 0, &sdp, &eras);
        assert_eq!(state.epoch_state.epoch, 2);
        assert_eq!(
            state.epoch_state.blend_pow_difficulty,
            compute_epoch_blend_difficulty(
                ClosedEpochLoad::new(12, 3),
                epoch_1_difficulty,
                blend_config
            )
        );
        // Below the reference load, so admission loosens — up to the clamp.
        assert!(state.epoch_state.blend_pow_difficulty > epoch_1_difficulty);
    }

    #[test]
    fn blend_difficulty_counts_only_the_branch_it_is_read_from() {
        // The block and transaction counters live in the per-block
        // `LedgerState`, which `Ledger::prepare_update` derives from a clone of
        // the parent's. Competing branches therefore accumulate independently,
        // and reading the difficulty at a tip counts exactly the blocks on that
        // tip's ancestry — no unwinding is needed when a re-org picks a
        // different tip.
        let config = config();
        let eras = single_era(config.clone());
        let blend_config = &config.pow_config.blend;
        let sdp = SdpLedger::new(0.into());

        // A branch is both halves of the state together, since a block clones
        // and advances them as a pair.
        let mut ancestor = (genesis_state(&[note()]), pow_state());

        // A common ancestor carrying 4 transactions, in epoch 0.
        ancestor.0 = apply_block(ancestor.0, &mut ancestor.1, 10, 4, &sdp, &eras);

        // Two competing blocks for the same slot, each built on its own clone
        // of the ancestor's state.
        let mut busy_branch = ancestor.clone();
        busy_branch.0 = apply_block(busy_branch.0, &mut busy_branch.1, 20, 96, &sdp, &eras);

        let mut quiet_branch = ancestor;
        quiet_branch.0 = apply_block(quiet_branch.0, &mut quiet_branch.1, 20, 6, &sdp, &eras);

        // Carry both branches past the epoch-0 close and the epoch-2 snapshot.
        let advance = |(mut state, mut pow): (LedgerState, PowState)| {
            for slot in [100u64, 110, 200] {
                state = apply_block(state, &mut pow, slot, 0, &sdp, &eras);
            }
            (state, pow)
        };
        let (busy_branch, _) = advance(busy_branch);
        let (quiet_branch, _) = advance(quiet_branch);

        // Both branches enter epoch 1 at the baseline: no epoch had closed
        // when epoch 1's value was snapshotted, so the schedule had not
        // started for either of them.
        let epoch_1_difficulty = PowTarget::from(blend_config.base_difficulty);

        // Each tip's epoch 2 then reads its own epoch 0: 100 transactions over
        // two blocks on one branch, 10 over two on the other. The shared
        // ancestor's 4 transactions are counted once on each — never twice, and
        // never leaked from the branch that lost.
        assert_eq!(
            busy_branch.epoch_state.blend_pow_difficulty,
            compute_epoch_blend_difficulty(
                ClosedEpochLoad::new(100, 2),
                epoch_1_difficulty,
                blend_config
            )
        );
        assert_eq!(
            quiet_branch.epoch_state.blend_pow_difficulty,
            compute_epoch_blend_difficulty(
                ClosedEpochLoad::new(10, 2),
                epoch_1_difficulty,
                blend_config
            )
        );
        // The busier branch admits fewer `PoW`-backed messages.
        assert!(
            busy_branch.epoch_state.blend_pow_difficulty
                < quiet_branch.epoch_state.blend_pow_difficulty
        );
    }

    #[test]
    fn blend_difficulty_reads_a_skipped_epoch_as_no_load() {
        let config = config();
        let eras = single_era(config.clone());
        let blend_config = &config.pow_config.blend;
        let sdp = SdpLedger::new(0.into());
        let mut state = genesis_state(&[note()]);
        let mut pow = pow_state();

        // A single busy block in epoch 0, then no block at all in epoch 1.
        state = apply_block(state, &mut pow, 10, 1_000, &sdp, &eras);

        // Epoch 0 -> 2. Epoch 2's snapshot slot (160) has already passed
        // unused, so its difficulty carries over unretargeted.
        state = apply_block(state, &mut pow, 222, 7, &sdp, &eras);
        assert_eq!(state.epoch_state.epoch, 2);
        let epoch_2_difficulty = state.epoch_state.blend_pow_difficulty;
        assert_eq!(
            epoch_2_difficulty,
            PowTarget::from(blend_config.base_difficulty)
        );

        // Epoch 2 -> 3: the epoch that closed last is the skipped epoch 1,
        // which produced no block at all, so epoch 3 sees no load and eases
        // by the full clamp step — epoch 0's 1000 transactions were closed
        // one epoch too early to be read.
        state = apply_block(state, &mut pow, 230, 7, &sdp, &eras);
        state = apply_block(state, &mut pow, 300, 0, &sdp, &eras);
        assert_eq!(state.epoch_state.epoch, 3);
        assert_eq!(
            state.epoch_state.blend_pow_difficulty,
            compute_epoch_blend_difficulty(
                ClosedEpochLoad::new(0, 0),
                epoch_2_difficulty,
                blend_config
            )
        );
    }

    /// A declaration that lapses past `inactivity_period` but has not yet
    /// been withdrawn must be filtered out of the `EpochState` snapshot
    /// built at a later epoch.
    #[test]
    fn epoch_state_snapshot_excludes_inactive_declaration() {
        let leader_utxo = note();
        let (sdp_utxo_key, sdp_utxo) = note_with_sk();
        let new_utxo = note();
        let config = config();
        let epoch_length = config.epoch_length();
        let (mut ledger0, genesis) = ledger(&[leader_utxo, sdp_utxo], config);

        // Declare at slot 1 (epoch 0). The declaration's `active` field is
        // initialized to `created + 2 = 2`.
        let (head0, declare, _) = apply_and_add_utxo_and_declaration(
            &mut ledger0,
            genesis,
            1,
            leader_utxo,
            new_utxo,
            (sdp_utxo_key, sdp_utxo),
        );

        // Advance to epoch 5 (one-by-one).
        // With inactivity_period=2, the declaration goes inactive at epoch 5.
        // It shouldn't be in the snapshot, but should still exist in the live
        // SDP ledger because the user has not yet withdrawn it.
        let mut ledger = ledger0.clone();
        let mut head = head0;
        for epoch in 1..=5u64 {
            head = update_ledger(&mut ledger, head, epoch * epoch_length, leader_utxo).unwrap();
        }
        assert_eq!(
            ledger.states[&head].cryptarchia_ledger.epoch_state.epoch,
            Epoch::new(5)
        );
        assert!(
            ledger.states[&head]
                .mantle_ledger
                .sdp
                .get_declaration(&declare.id())
                .is_some(),
            "declaration must still be in the live SDP ledger because it is not yet withdrawn"
        );
        assert!(
            declaration_in_snapshot(&ledger, &head, &declare.id()).is_none(),
            "inactive declaration must be filtered out of the EpochState snapshot"
        );
        assert!(
            declaration_in_registry_snapshot(&ledger, &head, &declare.id()).is_some(),
            "a registered but inactive declaration stays in the registry snapshot"
        );

        // Jump from epoch 0 to 5, and check the same conditions
        let mut ledger = ledger0;
        head = update_ledger(&mut ledger, head0, 5 * epoch_length, leader_utxo).unwrap();
        assert_eq!(
            ledger.states[&head].cryptarchia_ledger.epoch_state.epoch,
            Epoch::new(5)
        );
        assert!(
            ledger.states[&head]
                .mantle_ledger
                .sdp
                .get_declaration(&declare.id())
                .is_some(),
            "declaration must still be in the live SDP ledger before GC removes it"
        );
        assert!(
            declaration_in_snapshot(&ledger, &head, &declare.id()).is_none(),
            "inactive declaration must be filtered out of the EpochState snapshot"
        );
        assert!(
            declaration_in_registry_snapshot(&ledger, &head, &declare.id()).is_some(),
            "a registered but inactive declaration stays in the registry snapshot"
        );
    }

    /// The registry snapshot of epoch 3 is the registry at the last block of
    /// epoch 1, slots 100 to 199: it holds a declaration of slot 199, not one
    /// of slot 200, the first of epoch 2, which epoch 4's snapshot holds.
    #[test]
    fn the_registry_snapshot_is_taken_at_the_last_block_of_epoch_n_minus_2() {
        let leader_utxo = note();
        let (sdp_utxo_key, sdp_utxo) = note_with_sk();
        let new_utxo = note();
        let config = config();
        assert_eq!(config.epoch_length(), 100);
        let (ledger0, genesis) = ledger(&[leader_utxo, sdp_utxo], config);
        let epoch_of = |ledger: &Ledger<HeaderId>, head: &HeaderId| {
            ledger.states[head].cryptarchia_ledger.epoch_state.epoch
        };

        // In the last block of epoch 1.
        let mut ledger = ledger0.clone();
        let (declared, declare, _) = apply_and_add_utxo_and_declaration(
            &mut ledger,
            genesis,
            199,
            leader_utxo,
            new_utxo,
            (sdp_utxo_key, sdp_utxo),
        );
        let head = update_ledger(&mut ledger, declared, 300, leader_utxo).unwrap();
        assert_eq!(epoch_of(&ledger, &head), Epoch::new(3));
        assert!(declaration_in_registry_snapshot(&ledger, &head, &declare.id()).is_some());

        // In the first block of epoch 2.
        let mut ledger = ledger0;
        let (declared, declare, _) = apply_and_add_utxo_and_declaration(
            &mut ledger,
            genesis,
            200,
            leader_utxo,
            new_utxo,
            (sdp_utxo_key, sdp_utxo),
        );
        let in_epoch_3 = update_ledger(&mut ledger, declared, 300, leader_utxo).unwrap();
        assert_eq!(epoch_of(&ledger, &in_epoch_3), Epoch::new(3));
        assert!(
            declaration_in_registry_snapshot(&ledger, &in_epoch_3, &declare.id()).is_none(),
            "a declaration after the snapshot slot is not in the snapshot"
        );
        let in_epoch_4 = update_ledger(&mut ledger, in_epoch_3, 400, leader_utxo).unwrap();
        assert_eq!(epoch_of(&ledger, &in_epoch_4), Epoch::new(4));
        assert!(declaration_in_registry_snapshot(&ledger, &in_epoch_4, &declare.id()).is_some());
    }

    /// A declaration after the snapshot slot is in the live registry but not
    /// in the snapshot a state answers for the clock's slot.
    #[test]
    fn the_sdp_snapshot_for_a_slot_lacks_a_declaration_after_the_snapshot_slot() {
        let leader_utxo = note();
        let (sdp_utxo_key, sdp_utxo) = note_with_sk();
        let new_utxo = note();
        let config = config();
        assert_eq!(config.epoch_length(), 100);
        let (mut ledger, genesis) = ledger(&[leader_utxo, sdp_utxo], config);

        // Declared at slot 200, after epoch 3's snapshot slot.
        let (declared, declare, _) = apply_and_add_utxo_and_declaration(
            &mut ledger,
            genesis,
            200,
            leader_utxo,
            new_utxo,
            (sdp_utxo_key, sdp_utxo),
        );
        let head = update_ledger(&mut ledger, declared, 300, leader_utxo).unwrap();
        let state = &ledger.states[&head];
        assert!(
            state
                .mantle_ledger
                .sdp
                .get_declaration(&declare.id())
                .is_some()
        );
        assert!(
            state
                .sdp_snapshot_for_slot::<HeaderId>(350.into(), ledger.era_schedule())
                .unwrap()
                .get_declaration(&declare.id())
                .is_none(),
            "a declaration after the snapshot slot is not in the snapshot for the clock's slot"
        );
    }

    /// A declaration in the snapshot is answered for the clock's slot when the
    /// live registry no longer holds it.
    #[test]
    fn the_sdp_snapshot_for_a_slot_keeps_a_declaration_the_live_registry_lacks() {
        let leader_utxo = note();
        let (sdp_utxo_key, sdp_utxo) = note_with_sk();
        let new_utxo = note();
        let config = config();
        assert_eq!(config.epoch_length(), 100);
        let (mut ledger, genesis) = ledger(&[leader_utxo, sdp_utxo], config);

        // Declared at slot 150, in epoch 3's snapshot, then gone from the live
        // registry of the block at slot 300. A withdrawal would need a proof,
        // so the block's live registry is amended to that of genesis, which
        // lacks the declaration. The epoch state is computed before the
        // amendment, so it keeps the snapshot.
        let (declared, declare, _) = apply_and_add_utxo_and_declaration(
            &mut ledger,
            genesis,
            150,
            leader_utxo,
            new_utxo,
            (sdp_utxo_key, sdp_utxo),
        );
        let live_without = ledger.states[&genesis].mantle_ledger.sdp.clone();
        let head = update_ledger_amended(&mut ledger, declared, 300, leader_utxo, |mut state| {
            state.mantle_ledger.sdp = live_without;
            state
        })
        .unwrap();
        let state = &ledger.states[&head];
        assert!(
            state
                .mantle_ledger
                .sdp
                .get_declaration(&declare.id())
                .is_none()
        );
        assert!(
            state
                .sdp_snapshot_for_slot::<HeaderId>(350.into(), ledger.era_schedule())
                .unwrap()
                .get_declaration(&declare.id())
                .is_some(),
            "a declaration in the snapshot is answered when the live registry lacks it"
        );
    }

    /// Verifies that the TSI chain is computed correctly across epoch
    /// transitions.
    #[test]
    fn test_total_stake_inference_chain_across_epoch_transitions() {
        let utxo = note();
        let config = config();
        assert_eq!(config.epoch_length(), 100);
        let (mut ledger, genesis) = ledger(&[utxo], config.clone());
        let inference = StakeInference::after_epoch(&single_era(config), Epoch::genesis());

        let ts_genesis = ledger.states[&genesis]
            .cryptarchia_ledger
            .epoch_state
            .total_stake;
        assert_eq!(ts_genesis, 10_000);

        // Epoch 0 ----------------------------------
        // Produce 3 blocks in the slot window [0, 59]
        let h1 = update_ledger(&mut ledger, genesis, 1, utxo).unwrap();
        let h2 = update_ledger(&mut ledger, h1, 2, utxo).unwrap();
        let h3 = update_ledger(&mut ledger, h2, 3, utxo).unwrap();
        assert_eq!(
            ledger.states[&h3]
                .cryptarchia_ledger
                .block_density
                .current_block_density(),
            3
        );
        // A block outside the slot window is not counted
        let h4 = update_ledger(&mut ledger, h3, 60, utxo).unwrap();
        assert_eq!(
            ledger.states[&h3]
                .cryptarchia_ledger
                .block_density
                .current_block_density(),
            3
        );

        // Epoch 0 -> 1 transition --------------------
        // slot 100 triggers the transition and also counts in epoch 1's window
        // [100, 159]
        let h5 = update_ledger(&mut ledger, h4, 100, utxo).unwrap();
        let ts1 = inference.total_stake_inference(ts_genesis, 3);
        assert_eq!(ledger.states[&h5].cryptarchia_ledger.epoch_state.epoch, 1);
        assert_eq!(
            ledger.states[&h5]
                .cryptarchia_ledger
                .epoch_state
                .total_stake,
            ts1,
        );

        // Epoch 1 ----------------------------------
        // 1 more block in [100, 159] (slot 100 already counted → total 2)
        let h6 = update_ledger(&mut ledger, h5, 101, utxo).unwrap();
        assert_eq!(
            ledger.states[&h6]
                .cryptarchia_ledger
                .block_density
                .current_block_density(),
            2
        );

        // Epoch 1 -> 2 transition --------------------
        let h7 = update_ledger(&mut ledger, h6, 200, utxo).unwrap();
        let ts2 = inference.total_stake_inference(ts1, 2);
        assert_eq!(ledger.states[&h7].cryptarchia_ledger.epoch_state.epoch, 2);
        assert_eq!(
            ledger.states[&h7]
                .cryptarchia_ledger
                .epoch_state
                .total_stake,
            ts2,
        );
    }

    #[test]
    fn test_update_epoch_state_with_outdated_slot_error() {
        let utxo = note();
        let (ledger, genesis) = ledger(&[utxo], config());

        let ledger_state = ledger.state(&genesis).unwrap().clone();
        let ledger_config = ledger.era_schedule();

        let slot = Slot::genesis().strict_add(10.into());
        let ledger_state2 = ledger_state
            .cryptarchia_ledger
            .update_epoch_state::<HeaderId>(
                slot,
                &SdpLedger::new(0.into()),
                &pow_state(),
                ledger_config,
            )
            .expect("Ledger needs to move forward");

        let slot2 = Slot::genesis().strict_add(1.into());
        let update_epoch_err = ledger_state2
            .update_epoch_state::<HeaderId>(
                slot2,
                &SdpLedger::new(0.into()),
                &pow_state(),
                ledger_config,
            )
            .err();

        // Time cannot flow backwards
        match update_epoch_err {
            Some(LedgerError::InvalidSlot { parent, block })
                if parent == slot && block == slot2 => {}
            _ => panic!("error does not match the LedgerError::InvalidSlot pattern"),
        }
    }

    #[test]
    fn test_invalid_aged_root_rejected() {
        let utxo = note();
        let (ledger, genesis) = ledger(&[utxo], config());
        let ledger_state = ledger.state(&genesis).unwrap().clone().cryptarchia_ledger;
        let slot = Slot::genesis().strict_add(1.into());
        let proof = DummyProof {
            public: LeaderPublic {
                aged_root: Fr::from(0u8), // Invalid aged root
                latest_root: ledger_state.latest_note_sets().eligible_root(),
                epoch_nonce: ledger_state.epoch_state.nonce,
                slot: slot.into(),
                lottery_0: ledger_state.epoch_state.lottery_0,
                lottery_1: ledger_state.epoch_state.lottery_1,
            },
            reward_commitment: NoteCommitment(Fr::ZERO),
            reward_value: 0,
        };
        assert!(!proof.verify(&ledger_state.leader_public_at(slot, ledger.era_schedule())));
    }

    #[test]
    fn test_invalid_latest_root_rejected() {
        let utxo = note();
        let (ledger, genesis) = ledger(&[utxo], config());
        let ledger_state = ledger.state(&genesis).unwrap().clone().cryptarchia_ledger;
        let slot = Slot::genesis().strict_add(1.into());
        let proof = DummyProof {
            public: LeaderPublic {
                aged_root: ledger_state.epoch_state.eligible_root(),
                latest_root: BigUint::from(1u8).into(), // Invalid latest root
                epoch_nonce: ledger_state.epoch_state.nonce,
                slot: slot.into(),
                lottery_0: ledger_state.epoch_state.lottery_0,
                lottery_1: ledger_state.epoch_state.lottery_1,
            },
            reward_commitment: NoteCommitment(Fr::ZERO),
            reward_value: 0,
        };
        assert!(!proof.verify(&ledger_state.leader_public_at(slot, ledger.era_schedule())));
    }

    #[test]
    fn from_notes_puts_the_notes_in_the_ledger_set() {
        let public_key = ZkPublicKey::new(Fr::from(7u64));
        let notes = [
            notes::Note::new(100, Fr::from(1u64), public_key),
            notes::Note::new(200, Fr::from(2u64), public_key),
        ];
        let state = LedgerState::from_notes(notes, &config(), &genesis_parameters());
        let expected = CommitmentMmr::new()
            .push(notes[0].commitment())
            .unwrap()
            .push(notes[1].commitment())
            .unwrap()
            .frontier_root();
        assert_eq!(
            state.latest_note_sets().ledger().commitment_root(),
            expected
        );
        assert_eq!(state.epoch_state().total_stake(), 300);
        assert_eq!(state.aged_note_sets(), state.latest_note_sets());
        assert_eq!(
            &state.next_epoch_state().note_sets,
            state.latest_note_sets()
        );
    }

    #[test]
    fn distribute_then_append_leader_reward_updates_the_note_set_and_the_reward_state() {
        let genesis_note =
            notes::Note::new(10_000, Fr::from(1u64), ZkPublicKey::new(Fr::from(2u64)));
        let state = LedgerState::from_notes([genesis_note], &config(), &genesis_parameters());
        let reward_commitment = NoteCommitment(Fr::from(0x4444u64));

        let (state, blend_share, leader_reward) = state
            .distribute_block_reward::<()>(1_000, 7, &config().block_rewards)
            .unwrap();
        let state = state.append_leader_reward::<()>(reward_commitment).unwrap();

        // Stake 10_000 is far below target, so A_t = 1: no payout, the maximum
        // release 95_129_375_951, two fifths of it plus the tips to the
        // leader.
        assert_eq!(blend_share, 57_077_625_571);
        assert_eq!(leader_reward, 38_051_750_387);
        let expected = CommitmentMmr::new()
            .push(genesis_note.commitment())
            .unwrap()
            .push(reward_commitment)
            .unwrap()
            .frontier_root();
        assert_eq!(
            state.latest_note_sets().ledger().commitment_root(),
            expected
        );
        assert_eq!(state.block_rewards.rewards_pool(), 1_000);
        assert_eq!(
            state.block_rewards.rewards_reserve(),
            999_999_904_870_624_049
        );
        assert_eq!(state.block_rewards.pooled_fees_window().last(), 1_000);
    }

    #[test]
    fn service_reward_notes_enter_the_ledger_set_and_settle_the_blend_share() {
        let genesis_note =
            notes::Note::new(10_000, Fr::from(1u64), ZkPublicKey::new(Fr::from(2u64)));
        let state = LedgerState::from_notes([genesis_note], &config(), &genesis_parameters());
        let (state, blend_share, _) = state
            .distribute_block_reward::<()>(0, 0, &config().block_rewards)
            .unwrap();
        assert_eq!(blend_share, 57_077_625_571);
        let reward = notes::Note::new(
            57_000_000_000,
            Fr::from(3u64),
            ZkPublicKey::new(Fr::from(4u64)),
        );

        // The share of the epoch closes at the first block of the next one, and
        // pays the notes at the first block of the one after.
        let state = state.pay_service_rewards::<()>(&[]).unwrap();
        assert_eq!(state.block_rewards.blend_rewards_closed(), 57_077_625_571);
        let reserve = state.block_rewards.rewards_reserve();
        let state = state.pay_service_rewards::<()>(&[reward]).unwrap();

        let expected = CommitmentMmr::new()
            .push(genesis_note.commitment())
            .unwrap()
            .push(reward.commitment())
            .unwrap()
            .frontier_root();
        assert_eq!(
            state.latest_note_sets().ledger().commitment_root(),
            expected
        );
        assert_eq!(state.block_rewards.blend_rewards_pending(), 0);
        assert_eq!(state.block_rewards.blend_rewards_closed(), 0);
        assert_eq!(state.block_rewards.rewards_pool(), 0);
        assert_eq!(state.block_rewards.rewards_reserve(), reserve + 77_625_571);
    }

    #[test]
    fn leader_proof_is_checked_against_the_eligible_roots() {
        let (ledger, genesis) = ledger(&[note()], config());
        let ledger_state = ledger.state(&genesis).unwrap().clone().cryptarchia_ledger;
        let slot = Slot::genesis().strict_add(1.into());
        let proof = generate_proof(&ledger_state, &note(), slot);
        assert_eq!(
            proof.public.aged_root,
            ledger_state.aged_note_sets().eligible_root()
        );
        assert_eq!(
            proof.public.latest_root,
            ledger_state.latest_note_sets().eligible_root()
        );
        assert!(proof.verify(&ledger_state.leader_public_at(slot, ledger.era_schedule())));
    }

    #[test]
    fn epoch_eligible_root_is_the_eligible_root_at_the_start_of_the_previous_epoch() {
        let leader = note();
        let config = config();
        let epoch_length = config.epoch_length();
        let (mut ledger, genesis) = ledger(&[leader], config);
        let root_of = |ledger: &Ledger<HeaderId>, id: &HeaderId| {
            ledger.states[id]
                .cryptarchia_ledger
                .latest_note_sets()
                .eligible_root()
        };
        let genesis_root = root_of(&ledger, &genesis);

        // Epoch 0, slot 1: a note enters the ledger set.
        let h_0_1 = apply_and_add_utxo(&mut ledger, genesis, 1, leader, note());
        let epoch_0_root = root_of(&ledger, &h_0_1);
        assert_ne!(epoch_0_root, genesis_root);

        // First slot of epoch 1: another note enters.
        let h_1_0 = apply_and_add_utxo(&mut ledger, h_0_1, epoch_length, leader, note());
        assert_ne!(root_of(&ledger, &h_1_0), epoch_0_root);
        // Epoch 1 freezes the start of epoch 0, the genesis state.
        assert_eq!(
            ledger.states[&h_1_0]
                .cryptarchia_ledger
                .epoch_state()
                .eligible_root(),
            genesis_root
        );

        // Epoch 2 freezes the start of epoch 1: the slot 1 note, not the note
        // of the first slot of epoch 1.
        let h_2_0 = update_ledger(&mut ledger, h_1_0, 2 * epoch_length, leader).unwrap();
        assert_eq!(
            ledger.states[&h_2_0]
                .cryptarchia_ledger
                .epoch_state()
                .eligible_root(),
            epoch_0_root
        );
    }

    #[test]
    fn proof_of_leadership_is_checked_against_the_latest_eligible_root_of_the_parent() {
        let leader = note();
        let (mut ledger, genesis) = ledger(&[leader], config());
        let child = apply_and_add_utxo(&mut ledger, genesis, 1, leader, note());
        let genesis_state = ledger.states[&genesis].clone();
        let child_state = ledger.states[&child].clone();

        // An uncle whose parent is the genesis block, proven at slot 2.
        let slot = Slot::from(2u64);
        let uncle_proof = generate_proof(&genesis_state.cryptarchia_ledger, &leader, slot);
        assert!(
            uncle_proof.verify(
                &genesis_state
                    .leader_public::<HeaderId>(slot, ledger.era_schedule())
                    .unwrap()
            )
        );
        assert!(
            !uncle_proof.verify(
                &child_state
                    .leader_public::<HeaderId>(slot, ledger.era_schedule())
                    .unwrap()
            )
        );
    }

    fn zero_proof() -> ZkTransferProof {
        ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128]))
    }

    #[test]
    fn try_apply_transfer_spends_adds_and_returns_the_excess() {
        let genesis_note =
            notes::Note::new(10_000, Fr::from(1u64), ZkPublicKey::new(Fr::from(2u64)));
        let state = LedgerState::from_notes([genesis_note], &config(), &genesis_parameters());
        let root = state.latest_note_sets().ledger().commitment_root();
        let operation = TransferOp::new(
            [NoteNullifier(Fr::from(3u64))].into(),
            [NoteCommitment(Fr::from(4u64))].into(),
            root,
            6,
        );
        let signed_operation = SignedOperation::new(operation, zero_proof()).into_state_trusted();

        let mut tx_notes = TxNoteState::new();
        let (state, excess, events) = state
            .try_apply_transfer::<()>(signed_operation, &mut tx_notes)
            .unwrap();

        assert_eq!(excess, 6);
        assert_eq!(events, []);
        let ledger_set = state.latest_note_sets().ledger();
        let expected = CommitmentMmr::new()
            .push(genesis_note.commitment())
            .unwrap()
            .push(NoteCommitment(Fr::from(4u64)))
            .unwrap()
            .frontier_root();
        assert!(
            ledger_set
                .contains_nullifier(&NoteNullifier(Fr::from(3u64)))
                .unwrap()
        );
        assert_eq!(ledger_set.commitment_root(), expected);
        assert_eq!(tx_notes.commitment_root(ledger_set, &root, 1), Ok(expected));
    }

    #[test]
    fn genesis_notes_enter_the_ledger_set() {
        let notes = [note(), note()];
        let state =
            LedgerState::from_genesis_notes(&notes, 3_000, &config(), &genesis_parameters());
        let expected = CommitmentMmr::new()
            .push(notes[0].commitment())
            .unwrap()
            .push(notes[1].commitment())
            .unwrap()
            .frontier_root();
        let ledger_set = state.latest_note_sets().ledger();
        assert_eq!(ledger_set.commitment_root(), expected);
        assert_eq!(state.epoch_state().total_stake(), 3_000);
    }

    /// Era 0 runs the test config: k = 1 and f = 1/10, so epochs of 100
    /// slots whose block density is measured over the first 60, and a learning
    /// rate of 1. Era 1, from epoch 2: k = 4, f = 1/5 and a learning rate of
    /// 1/2, so epochs of 200 slots whose density is measured over the first
    /// 120. Returns the config of era 1 and the schedule.
    fn two_eras() -> (Config, EraScheduledConfig) {
        let era_0 = config();
        let era_1 = Config {
            consensus_config: lb_cryptarchia_engine::Config::new(
                NonZero::new(4).unwrap(),
                lb_cryptarchia_engine::SlotActivationCoeff::new(1, 5.try_into().unwrap()).unwrap(),
                NonZero::new(4).unwrap(),
                4,
                PositiveU32Ratio::new(1, 2.try_into().unwrap()).unwrap(),
                NonZero::new(12).unwrap(),
                4,
            )
            .unwrap(),
            ..era_0.clone()
        };
        let eras = schedule(era_0, [(2, era_1.clone())]);
        (era_1, eras)
    }

    /// The state in epoch 1, the last of era 0, at its first slot, with a
    /// total stake of 10000 and 3 blocks in the density window of epoch 1.
    fn state_in_last_epoch_of_era_0(eras: &EraScheduledConfig) -> LedgerState {
        let sdp = SdpLedger::new(0.into());
        // Epoch 0 meets the expected density of 6 blocks, so the total stake
        // carries over to epoch 1 unchanged.
        let mut state = genesis_state(&[note()]);
        for slot in 1..=6 {
            state = state.mark_occupied_slots(Slot::new(slot), &UncleSlots::default());
        }
        let mut state = state
            .update_epoch_state::<HeaderId>(Slot::new(100), &sdp, &pow_state(), eras)
            .unwrap();
        assert_eq!(state.epoch_state.epoch, 1);
        assert_eq!(state.epoch_state.total_stake, 10_000);
        for slot in [100, 110, 120] {
            state = state.mark_occupied_slots(Slot::new(slot), &UncleSlots::default());
        }
        state
    }

    #[test]
    fn an_era_boundary_settles_the_epoch_under_its_era_and_sets_up_the_next_under_its_own() {
        let (era_1, eras) = two_eras();
        let state = state_in_last_epoch_of_era_0(&eras);

        let state = state
            .update_epoch_state::<HeaderId>(
                Slot::new(200),
                &SdpLedger::new(0.into()),
                &pow_state(),
                &eras,
            )
            .unwrap();
        assert_eq!(state.epoch_state.epoch, 2);

        // The density of epoch 1 is measured under era 0, against the 6 blocks
        // its 60 slots are expected to hold at f = 1/10, and the stake of epoch
        // 2 corrected with the learning rate of 1/2 of era 1:
        // 10000 - 1/2 * 10000 * (6 - 3) / 6.
        assert_eq!(state.epoch_state.total_stake, 7_500);
        // The lottery values of epoch 2 follow f of era 1.
        assert_eq!(
            (state.epoch_state.lottery_0, state.epoch_state.lottery_1),
            era_1
                .lottery_constants()
                .compute_lottery_values(state.epoch_state.total_stake)
        );
        // The density of epoch 2 is measured over the first 120 of its 200
        // slots.
        assert_eq!(
            state.block_density.period_range(),
            &(Slot::new(200)..=Slot::new(319))
        );
        // Epoch 3 starts after the 200 slots of epoch 2.
        assert_eq!(eras.epoch_for_slot(Slot::new(399)), 2);
        assert_eq!(eras.epoch_for_slot(Slot::new(400)), 3);
    }

    #[test]
    fn a_jump_over_an_era_boundary_settles_each_skipped_epoch_under_its_era() {
        let (era_1, eras) = two_eras();
        let state = state_in_last_epoch_of_era_0(&eras);

        // From epoch 1 straight to epoch 3, skipping epoch 2 of era 1.
        let state = state
            .update_epoch_state::<HeaderId>(
                Slot::new(400),
                &SdpLedger::new(0.into()),
                &pow_state(),
                &eras,
            )
            .unwrap();
        assert_eq!(state.epoch_state.epoch, 3);

        // The stake of epoch 2 is inferred from epoch 1 as when no epoch is
        // skipped, 7500. Epoch 2, without a block, is measured under era 1, and
        // the stake of epoch 3 corrected with the learning rate of 1/2 of era
        // 1, which halves it instead of dropping it to the minimum.
        assert_eq!(state.epoch_state.total_stake, 3_750);
        assert_eq!(
            (state.epoch_state.lottery_0, state.epoch_state.lottery_1),
            era_1
                .lottery_constants()
                .compute_lottery_values(state.epoch_state.total_stake)
        );
        assert_eq!(
            state.block_density.period_range(),
            &(Slot::new(400)..=Slot::new(519))
        );
    }

    #[test]
    fn test_epoch_state_for_slot_with_empty_epochs() {
        let utxo = note();
        let config = config();
        let eras = single_era(config.clone());
        let epoch_length = config.epoch_length();
        let ledger_state = genesis_state(&[utxo]);

        // Genesis state is at epoch 0, with epoch_state for epoch 0 and
        // next_epoch_state for epoch 1
        assert_eq!(ledger_state.epoch_state.epoch, 0);
        assert_eq!(ledger_state.next_epoch_state.epoch, 1);
        let initial_total_stake = ledger_state.epoch_state.total_stake;

        // Query for epoch 0 (current epoch) - should return epoch_state
        let epoch_0_slot: Slot = (epoch_length - 1).into();
        let epoch_0_state = ledger_state
            .epoch_state_for_slot::<HeaderId>(
                epoch_0_slot,
                &SdpLedger::new(0.into()),
                &pow_state(),
                &eras,
            )
            .expect("Should return epoch state for current epoch");
        assert_eq!(epoch_0_state.epoch, 0);
        assert_eq!(epoch_0_state.total_stake, initial_total_stake);

        // Query for epoch 1
        // Since epoch 0 has no block, total stake should be reduced
        let epoch_1_slot: Slot = (epoch_length + 1).into();
        let epoch_1_state = ledger_state
            .epoch_state_for_slot::<HeaderId>(
                epoch_1_slot,
                &SdpLedger::new(0.into()),
                &pow_state(),
                &eras,
            )
            .expect("Should return epoch state for next epoch");
        assert_eq!(epoch_1_state.epoch, 1);
        // With 0 density and LEARNING_RATE=1, total stake drops to minimum (1)
        assert_eq!(
            epoch_1_state.total_stake, 1,
            "Total stake should drop to minimum for empty epochs"
        );

        // Query for epoch 3 (multiple skipped epochs) - stake stays at minimum
        let epoch_2_slot: Slot = (2 * epoch_length + 1).into();
        let epoch_2_state = ledger_state
            .epoch_state_for_slot::<HeaderId>(
                epoch_2_slot,
                &SdpLedger::new(0.into()),
                &pow_state(),
                &eras,
            )
            .expect("Should synthesize epoch state for skipped epoch");
        assert_eq!(epoch_2_state.epoch, 2);
        assert_eq!(
            epoch_2_state.total_stake, 1,
            "Total stake should remain at minimum"
        );

        // Verify nonce and note sets are preserved from current state
        assert_eq!(epoch_2_state.nonce, ledger_state.nonce);
        assert_eq!(epoch_2_state.note_sets, ledger_state.note_sets);
    }

    /// Test that a proof built from the jumped (synthesized) epoch state can be
    /// applied successfully
    #[test]
    fn test_try_apply_header_with_proof_from_jumped_epoch() {
        let utxo = note();
        let config = config();
        let eras = single_era(config.clone());
        let genesis_state = genesis_state(&[utxo]);

        // First, apply a header from epoch 0 to increase block density
        let slot = Slot::from(1);
        assert_eq!(eras.epoch_for_slot(slot), 0);
        let proof = generate_proof(&genesis_state, &utxo, slot);
        let ledger_state_1 = genesis_state
            .try_apply_header::<HeaderId>(
                slot,
                &proof.entropy(),
                &UncleSlots::default(),
                &SdpLedger::new(0.into()),
                &pow_state(),
                &eras,
            )
            .unwrap();

        // Now, apply a header from the 2nd slot of epoch 2
        let slot = Slot::from(config.epoch_length() * 2 + 1);
        assert_eq!(eras.epoch_for_slot(slot), 2);

        // First, synthesize epoch state for epoch 2
        let synthesized_ledger_state = ledger_state_1
            .clone()
            .update_epoch_state::<HeaderId>(slot, &SdpLedger::new(0.into()), &pow_state(), &eras)
            .unwrap();
        assert_eq!(synthesized_ledger_state.slot, slot);

        // Build a proof with the synthesized epoch state
        let proof = generate_proof(&synthesized_ledger_state, &utxo, slot);

        // The proof was built from the epoch 2's state synthesized above, so it
        // is verified successfully only if `leader_public` synthesizes
        // the same state when jumping from epoch 0 to epoch 2.
        assert!(
            proof.verify(
                &ledger_state_1
                    .leader_public::<HeaderId>(slot, &SdpLedger::new(0.into()), &pow_state(), &eras)
                    .unwrap()
            )
        );
        let ledger_state_2 = ledger_state_1
            .clone()
            .try_apply_header::<HeaderId>(
                slot,
                &proof.entropy(),
                &UncleSlots::default(),
                &SdpLedger::new(0.into()),
                &pow_state(),
                &eras,
            )
            .unwrap();
        assert_eq!(ledger_state_2.slot, slot);
        assert_ne!(ledger_state_2.nonce, ledger_state_1.nonce); // advanced
        assert_eq!(ledger_state_2.epoch_state.epoch, 2);
    }

    /// If the network is constantly full, execution gas must get more
    /// expensive.
    #[test]
    fn execution_price_rises_under_sustained_maximum_load() {
        let market = config().execution_market;
        let mut state = genesis_state(&[note()]);
        let genesis_price = state.execution_base_fee().into_inner();

        for _ in 0..10_000 {
            state = state.update_execution_market(market.max_gas_per_block.into(), &market);
        }

        assert!(
            state.execution_base_fee().into_inner() > genesis_price,
            "the execution base fee never rose above {genesis_price} under sustained \
             blocks at the gas limit; the market cannot price demand from its genesis \
             state"
        );
    }

    /// After a quiet stretch, returning demand must be able to push the
    /// execution price back up.
    #[test]
    fn execution_price_recovers_when_demand_returns_after_quiet_blocks() {
        let market = config().execution_market;
        let mut state = genesis_state(&[note()]);

        for _ in 0..100 {
            state = state.update_execution_market(0.into(), &market);
        }

        let quiet_price = state.execution_base_fee().into_inner();

        for _ in 0..10_000 {
            state = state.update_execution_market(market.max_gas_per_block.into(), &market);
        }

        assert!(
            state.execution_base_fee().into_inner() > quiet_price,
            "the execution base fee is stuck at {quiet_price} after quiet blocks and does \
             not respond to returning demand; the market is dead from this state on"
        );
    }

    /// If storage is constantly in heavy use, storage gas must get more
    /// expensive.
    #[test]
    fn storage_price_rises_under_sustained_heavy_usage() {
        let genesis_price = GENESIS_STORAGE_GAS_PRICE.get();
        let mut price = GasPrice::new(genesis_price);
        let mut ema: Gas = 0.into();
        let heavy_usage: Gas = 1_000_000.into();

        for _ in 0..1_000 {
            (price, ema) = update_storage_market(price, heavy_usage, ema, &config().storage_market);
        }

        assert!(
            price.into_inner() > genesis_price,
            "the storage gas price never rose above {genesis_price} under sustained \
             heavy usage; the market cannot price demand from its genesis state"
        );
    }

    /// After quiet epochs, returning usage must be able to push the storage
    /// price back up.
    #[test]
    fn storage_price_recovers_when_usage_returns_after_quiet_epochs() {
        let mut price = GasPrice::new(GENESIS_STORAGE_GAS_PRICE.get());
        let mut ema: Gas = 0.into();
        let heavy_usage: Gas = 1_000_000.into();

        for _ in 0..4 {
            (price, ema) = update_storage_market(price, heavy_usage, ema, &config().storage_market);
        }
        for _ in 0..4 {
            (price, ema) = update_storage_market(price, 0.into(), ema, &config().storage_market);
        }

        let quiet_price = price.into_inner();

        for _ in 0..1_000 {
            (price, ema) = update_storage_market(price, heavy_usage, ema, &config().storage_market);
        }

        assert!(
            price.into_inner() > quiet_price,
            "the storage gas price is stuck at {quiet_price} after quiet epochs and does \
             not respond to returning usage; the market is dead from this state on"
        );
    }

    #[test]
    fn test_storage_market_update() {
        // empty epoch
        assert_eq!(
            (438.into(), 340.into()),
            update_storage_market(500.into(), 0.into(), 681.into(), &config().storage_market)
        );

        // Some random values
        // 1) raw = 113 * 1.125 = 127.125 -> 128
        assert_eq!(
            (128.into(), 450.into()),
            update_storage_market(113.into(), 600.into(), 300.into(), &config().storage_market)
        );

        // 2) raw = 113 * 0.875 = 98.875 -> 99
        assert_eq!(
            (99.into(), 500.into()),
            update_storage_market(113.into(), 200.into(), 800.into(), &config().storage_market)
        );

        // 3) raw = 221 * 1.125 = 248.625 -> 249
        assert_eq!(
            (249.into(), 550.into()),
            update_storage_market(221.into(), 900.into(), 200.into(), &config().storage_market)
        );

        // 4) raw = 221 * 0.875 = 193.375 -> 194
        assert_eq!(
            (194.into(), 500.into()),
            update_storage_market(221.into(), 100.into(), 900.into(), &config().storage_market)
        );

        // 5) raw = 345 * 1.125 = 388.125 -> 389
        assert_eq!(
            (389.into(), 165.into()),
            update_storage_market(345.into(), 250.into(), 80.into(), &config().storage_market)
        );

        // 6) raw = 345 * 0.875 = 301.875 -> 302
        assert_eq!(
            (302.into(), 400.into()),
            update_storage_market(345.into(), 50.into(), 750.into(), &config().storage_market)
        );

        // 7) raw = 517 * 1.125 = 581.625 -> 582
        assert_eq!(
            (582.into(), 160.into()),
            update_storage_market(517.into(), 220.into(), 100.into(), &config().storage_market)
        );

        // 8) raw = 517 * 0.875 = 452.375 -> 453
        assert_eq!(
            (453.into(), 485.into()),
            update_storage_market(517.into(), 120.into(), 850.into(), &config().storage_market)
        );

        // 9) raw = 999 * 1.125 = 1123.875 -> 1124
        assert_eq!(
            (1124.into(), 650.into()),
            update_storage_market(
                999.into(),
                1000.into(),
                300.into(),
                &config().storage_market
            )
        );

        // 10) raw = 999 * 0.875 = 874.125 -> 875
        assert_eq!(
            (875.into(), 650.into()),
            update_storage_market(
                999.into(),
                300.into(),
                1000.into(),
                &config().storage_market
            )
        );
    }

    #[test]
    fn test_execution_market_update() {
        // Create a base ledger first
        let mut ledger = LedgerState::from_notes([], &config(), &genesis_parameters());

        // 1) G_avg = (1_700_000 + 9*1_568_899)/10 = 1_582_009
        // price = ceil(10_000 * (10_982_293 + 1_582_009) / 12_551_192) = 10_011
        ledger.execution_base_fee = 10_000.into();
        ledger.average_execution_gas = 1_568_899.into();
        ledger = ledger.update_execution_market(1_700_000.into(), &config().execution_market);
        assert_eq!(
            (ledger.execution_base_fee, ledger.average_execution_gas),
            (10_011.into(), 1_582_009.into())
        );

        // 2) G_avg = (1_400_000 + 9*1_568_899)/10 = 1_552_009
        // price = ceil(10_000 * (10_982_293 + 1_552_009) / 12_551_192) = 9_987
        ledger.execution_base_fee = 10_000.into();
        ledger.average_execution_gas = 1_568_899.into();
        ledger = ledger.update_execution_market(1_400_000.into(), &config().execution_market);
        assert_eq!(
            (ledger.execution_base_fee, ledger.average_execution_gas),
            (9_987.into(), 1_552_009.into())
        );

        // 3) G_avg = (2_500_000 + 9*1_000_000)/10 = 1_150_000
        // price = ceil(20_000 * (10_982_293 + 1_150_000) / 12_551_192) = 19_333
        ledger.execution_base_fee = 20_000.into();
        ledger.average_execution_gas = 1_000_000.into();
        ledger = ledger.update_execution_market(2_500_000.into(), &config().execution_market);
        assert_eq!(
            (ledger.execution_base_fee, ledger.average_execution_gas),
            (19_333.into(), 1_150_000.into())
        );

        // 4) G_avg = (500_000 + 9*2_000_000)/10 = 1_850_000
        // price = ceil(15_000 * (10_982_293 + 1_850_000) / 12_551_192) = 15_336
        ledger.execution_base_fee = 15_000.into();
        ledger.average_execution_gas = 2_000_000.into();
        ledger = ledger.update_execution_market(500_000.into(), &config().execution_market);
        assert_eq!(
            (ledger.execution_base_fee, ledger.average_execution_gas),
            (15_336.into(), 1_850_000.into())
        );

        // 5) G_avg = (1_000_000 + 9*1_800_000)/10 = 1_720_000
        // price = ceil(30_000 * (10_982_293 + 1_720_000) / 12_551_192) = 30_362
        ledger.execution_base_fee = 30_000.into();
        ledger.average_execution_gas = 1_800_000.into();
        ledger = ledger.update_execution_market(1_000_000.into(), &config().execution_market);
        assert_eq!(
            (ledger.execution_base_fee, ledger.average_execution_gas),
            (30_362.into(), 1_720_000.into())
        );
    }

    #[test]
    fn execution_market_targets_half_the_gas_limit() {
        // 3,200,000 minus 62,202, the fixed costs of a block measured in the
        // Gas Cost Determination, paid by the block rather than by the
        // Operations.
        let market = config().execution_market;
        assert_eq!(Gas::from(market.max_gas_per_block), Gas::new(3_137_798));
        assert_eq!(market.max_gas_per_block.target(), Gas::new(1_568_899));
    }

    #[test]
    fn test_accumulated_storage_gas_drives_next_epoch_price() {
        let config = config();
        let eras = single_era(config.clone());
        let mut ledger = genesis_state(&[note()]);

        // Seed a known storage-market state, then accumulate the storage gas
        // that applied transactions consume during the epoch.
        ledger.storage_gas_price = 113.into();
        ledger.storage_gas_ema = 300.into();
        let ledger = ledger.add_storage_gas_consumed(600.into()).unwrap();

        // Cross a single epoch boundary so the storage price is recomputed.
        let slot: Slot = (config.epoch_length() + 1).into();
        assert_eq!(eras.epoch_for_slot(slot), 1);
        let rotated = ledger
            .update_epoch_state::<HeaderId>(slot, &SdpLedger::new(0.into()), &pow_state(), &eras)
            .unwrap();

        // The accumulated 600 must reach the price update: with a starting
        // price of 113 and EMA 300 that yields (128, 450) after ceiling
        // division.
        assert_eq!(rotated.storage_gas_price, 128.into());
        assert_eq!(rotated.storage_gas_ema, 450.into());
        // The counter resets for the new epoch.
        assert_eq!(rotated.storage_gas_consumed_in_epoch, 0.into());
    }
}
