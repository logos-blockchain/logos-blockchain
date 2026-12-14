use lb_core::{
    header::HeaderId,
    mantle::{
        SignedOps, Value, batch,
        ledger::verification_mode::StandardMode,
        traits::{Hashable, StorageSize as _},
        transactions::{hash::TxHash, states::Preverified},
    },
};
use lb_ledger::{
    GasAndFees, LedgerState,
    config::{EraScheduledConfig, config_for_slot},
};

use crate::LOG_TARGET;

/// Progress made while selecting transactions for a block proposal.
enum AssemblyState {
    Progress,
    NoProgress,
    GasCapacityReached,
    StoreFailure,
}

/// Why a transaction could not be added to a proposal under construction.
enum AddTransactionError {
    Ledger(lb_ledger::LedgerError<HeaderId>),
    Proof(batch::Error),
}

/// Ledger state, gas, and fees for a proposal under construction.
#[derive(Clone)]
struct BlockBuilder {
    ledger_state: LedgerState,
    gas_and_fees: GasAndFees,
}

impl BlockBuilder {
    #[must_use]
    fn new(ledger_state: LedgerState) -> Self {
        Self {
            ledger_state,
            gas_and_fees: GasAndFees::default(),
        }
    }

    /// Applies `tx` and verifies its batched proofs before counting its
    /// execution gas against the block limit, so that only a transaction with
    /// valid proofs can be rejected for exhausting the block's gas capacity.
    fn try_add_transaction(
        self,
        tx: &SignedOps<Preverified, StandardMode>,
        era_schedule: &EraScheduledConfig,
    ) -> Result<Self, AddTransactionError> {
        let Self {
            ledger_state,
            gas_and_fees,
        } = self;
        let max_gas_per_block = config_for_slot(era_schedule, ledger_state.slot())
            .execution_market
            .max_gas_per_block;
        let (ledger_state, tx_gas_and_fees, _events, deferred_proofs) = ledger_state
            .try_apply_transaction::<_, HeaderId>(era_schedule, tx)
            .map_err(AddTransactionError::Ledger)?;
        deferred_proofs
            .verify()
            .map_err(AddTransactionError::Proof)?;
        let gas_and_fees = gas_and_fees
            .checked_add::<HeaderId>(tx_gas_and_fees, max_gas_per_block.into())
            .map_err(AddTransactionError::Ledger)?;

        Ok(Self {
            ledger_state,
            gas_and_fees,
        })
    }

    #[must_use]
    fn into_ledger_state(self) -> LedgerState {
        self.ledger_state
    }
}

/// Result of selecting mempool candidates for a block proposal.
pub struct TransactionSelection {
    pub(super) ledger_state: LedgerState,
    pub(super) selected_txs: Vec<SignedOps<Preverified, StandardMode>>,
    pub(super) invalid_tx_hashes: Vec<TxHash>,
}

/// The leader reward of the block of `txs`, run as Block Execution does on the
/// state with its header applied. The block may hold fewer transactions than
/// the selection, which the block limits truncate.
pub fn block_leader_reward(
    header_state: LedgerState,
    txs: &[SignedOps<Preverified, StandardMode>],
    era_schedule: &EraScheduledConfig,
) -> Result<Value, lb_ledger::LedgerError<HeaderId>> {
    let (state, gas_and_fees, _, _) = header_state
        .try_apply_block_transactions::<_, HeaderId>(era_schedule, txs.iter().cloned())?;
    state.leader_reward(&gas_and_fees, era_schedule)
}

#[expect(
    clippy::cognitive_complexity,
    reason = "Dependency retries and distinct invalid, proof, and block-capacity outcomes"
)]
pub fn select_transactions(
    ledger_state: LedgerState,
    mut pending: Vec<SignedOps<Preverified, StandardMode>>,
    era_schedule: &EraScheduledConfig,
) -> TransactionSelection {
    let max_transactions_size =
        config_for_slot(era_schedule, ledger_state.slot()).max_transactions_size as usize;
    let mut block_builder = BlockBuilder::new(ledger_state);
    let mut selected_txs = Vec::new();
    let mut invalid_tx_hashes = Vec::new();

    // A transaction may only become valid once another transaction it depends
    // on has already been applied. Repeatedly attempt to apply the pending
    // transactions, retrying the full set of failures each round, while a
    // round keeps adding new transactions to the block.
    let mut assembly_state = AssemblyState::Progress;
    while matches!(assembly_state, AssemblyState::Progress) {
        assembly_state = AssemblyState::NoProgress;
        let mut still_pending = Vec::with_capacity(pending.len());

        for tx in std::mem::take(&mut pending) {
            // A transaction admitted under an era that allowed more bytes may
            // be larger than any block of this one could carry.
            if tx.storage_size() > max_transactions_size {
                tracing::trace!(
                    target: LOG_TARGET,
                    tx = ?tx.hash(),
                    "transaction larger than the era allows a block's transactions",
                );
                invalid_tx_hashes.push(tx.hash());
                continue;
            }
            match block_builder.clone().try_add_transaction(&tx, era_schedule) {
                Ok(next_block_builder) => {
                    block_builder = next_block_builder;
                    selected_txs.push(tx);
                    assembly_state = AssemblyState::Progress;
                }
                Err(AddTransactionError::Proof(err)) => {
                    tracing::trace!(
                        target: LOG_TARGET,
                        tx = ?tx.hash(),
                        %err,
                        "deferred proof verification failed during block assembly",
                    );
                    still_pending.push(tx);
                }
                Err(AddTransactionError::Ledger(
                    err @ lb_ledger::LedgerError::TooMuchExecutionGas { .. },
                )) => {
                    tracing::trace!(
                        target: LOG_TARGET,
                        tx = ?tx.hash(),
                        %err,
                        "block execution gas limit reached during block assembly",
                    );
                    assembly_state = AssemblyState::GasCapacityReached;
                    break;
                }
                Err(AddTransactionError::Ledger(
                    err @ lb_ledger::LedgerError::TooMuchTransactionExecutionGas { .. },
                )) => {
                    tracing::trace!(
                        target: LOG_TARGET,
                        tx = ?tx.hash(),
                        %err,
                        "transaction execution gas exceeds the block limit",
                    );
                    invalid_tx_hashes.push(tx.hash());
                }
                // The node's own store failed, so no transaction can be judged.
                Err(AddTransactionError::Ledger(err)) if err.is_store_failure() => {
                    tracing::warn!(
                        target: LOG_TARGET,
                        tx = ?tx.hash(),
                        %err,
                        "store failure during block assembly",
                    );
                    assembly_state = AssemblyState::StoreFailure;
                    break;
                }
                Err(AddTransactionError::Ledger(err)) => {
                    tracing::trace!(
                        target: LOG_TARGET,
                        "tx {:?} not (yet) applicable during block assembly: {:?}",
                        tx.hash(),
                        err
                    );
                    still_pending.push(tx);
                }
            }
        }

        pending = still_pending;
    }

    // Transactions that never became applicable are genuinely invalid against
    // this block's ledger state and can be evicted from the mempool. If
    // assembly stopped at the gas limit or on a store failure, unprocessed
    // transactions are not invalid and must remain in the mempool.
    if !matches!(
        assembly_state,
        AssemblyState::GasCapacityReached | AssemblyState::StoreFailure
    ) {
        invalid_tx_hashes.extend(pending.iter().map(Hashable::hash));
    }

    TransactionSelection {
        ledger_state: block_builder.into_ledger_state(),
        selected_txs,
        invalid_tx_hashes,
    }
}

#[cfg(test)]
mod tests {
    use lb_core::{
        era::ForkDigest,
        mantle::{
            Note, Op, OpProof,
            gas::TxGasCalculator as _,
            note_set::CommitmentMmr,
            notes::{NoteCommitment, OutputCommitments, derive_note_nullifier},
            ops::{
                ZkTransferProof,
                transfer::{TransferOp, test_utils::prove_transfer},
            },
            traits::StorageSize,
            transactions::{OpProofs, Ops, TxList, states::Unverified},
        },
    };
    use lb_groth16::{AdditiveGroup as _, Fr};
    use lb_key_management_system_service::keys::ZkKey;
    use lb_ledger::{
        Config,
        config::{ExecutionMarketConfig, MaxGasPerBlock},
    };

    use super::*;
    use crate::{leadership, txs_for_block};

    fn funding_notes(funding_key: &ZkKey, count: usize) -> Vec<Note> {
        (0..count)
            .map(|note_index| {
                Note::new(
                    10_000_000_000_000_000,
                    Fr::from(note_index as u64),
                    funding_key.to_public_key(),
                )
            })
            .collect()
    }

    // One transaction per funding note, a Transfer spending it whole.
    fn transfer_transactions(
        funding_notes: &[Note],
        funding_key: &ZkKey,
        commitment_root: Fr,
    ) -> Vec<SignedOps<Preverified, StandardMode>> {
        transfer_transactions_proven_over(funding_notes, funding_key, commitment_root, |_, hash| {
            hash
        })
    }

    // As `transfer_transactions`, the proof of transaction `index` over
    // `proven_msg(index, tx_hash)`: its proof verifies only if it is the hash.
    fn transfer_transactions_proven_over(
        funding_notes: &[Note],
        funding_key: &ZkKey,
        commitment_root: Fr,
        proven_msg: impl Fn(usize, Fr) -> Fr,
    ) -> Vec<SignedOps<Preverified, StandardMode>> {
        let mut mmr = CommitmentMmr::new();
        let mut paths = Vec::new();
        for note in funding_notes {
            let (next, path) = mmr.push_with_paths(note.commitment(), &mut paths).unwrap();
            mmr = next;
            paths.push(path);
        }
        assert_eq!(mmr.frontier_root(), commitment_root);

        funding_notes
            .iter()
            .zip(paths)
            .enumerate()
            .map(|(index, (note, path))| {
                let ops = TxList::try_from_iter(std::iter::once(Op::Transfer(TransferOp::new(
                    [derive_note_nullifier(
                        &note.commitment(),
                        &funding_key.nullifier_key(),
                    )]
                    .into(),
                    OutputCommitments::default(),
                    commitment_root,
                    note.value,
                ))))
                .map(|ops| Ops::new(ForkDigest::new([0x11; 32]), ops))
                .unwrap();
                let transfer_proof = prove_transfer(
                    &[(*note, *funding_key.as_fr(), path)],
                    &[],
                    commitment_root,
                    proven_msg(index, ops.hash().to_fr()),
                );
                let proofs = OpProofs::try_from_iter(std::iter::once(OpProof::ZkTransfer(
                    ZkTransferProof::new(transfer_proof),
                )))
                .unwrap();
                SignedOps::<Unverified, StandardMode>::from_parts(ops, proofs)
                    .unwrap()
                    .preverify()
                    .unwrap()
            })
            .collect()
    }

    #[test]
    fn a_transaction_larger_than_a_block_of_the_era_carries_is_invalid() {
        let funding_key = ZkKey::from(Fr::from(7u64));
        let funding_notes = funding_notes(&funding_key, 1);
        let select = |max_transactions_size| {
            let config = Config {
                max_transactions_size,
                ..leadership::test_config()
            };
            let ledger_state = LedgerState::from_notes(
                funding_notes.iter().copied(),
                &config,
                &leadership::genesis_parameters(),
            );
            let commitment_root = ledger_state.latest_note_sets().ledger().commitment_root();
            let transaction =
                transfer_transactions(&funding_notes, &funding_key, commitment_root).remove(0);
            (
                select_transactions(
                    ledger_state,
                    vec![transaction.clone()],
                    &leadership::single_era(config),
                ),
                transaction,
            )
        };

        let (_, transaction) = select(u32::MAX);
        let size = transaction.storage_size() as u32;
        let (fitting, _) = select(size);
        assert_eq!(fitting.selected_txs.len(), 1);
        assert_eq!(fitting.invalid_tx_hashes, []);
        let (oversized, _) = select(size - 1);
        assert_eq!(oversized.selected_txs, []);
        assert_eq!(oversized.invalid_tx_hashes, [transaction.hash()]);
    }

    #[test]
    fn gas_limited_selection_returns_canonically_applicable_prefix() {
        const CANDIDATE_COUNT: usize = 7;

        let base = leadership::test_config();
        let funding_key = ZkKey::zero();
        let funding_notes = funding_notes(&funding_key, CANDIDATE_COUNT);
        let ledger_state = LedgerState::from_notes(
            funding_notes.iter().copied(),
            &base,
            &leadership::genesis_parameters(),
        );
        let commitment_root = ledger_state.latest_note_sets().ledger().commitment_root();
        let candidates = transfer_transactions(&funding_notes, &funding_key, commitment_root);
        let gas_context = ledger_state.tx_context(base.gas_profile).gas_context;
        let individual_gas = candidates[0]
            .op_refs()
            .execution_gas_consumption(&gas_context)
            .unwrap();
        // A block takes six of the candidates and not a seventh.
        let config = Config {
            execution_market: ExecutionMarketConfig {
                max_gas_per_block: MaxGasPerBlock::new(
                    individual_gas.into_inner() * (CANDIDATE_COUNT as u64 - 1)
                        + individual_gas.into_inner() / 2,
                )
                .unwrap(),
                ..base.execution_market
            },
            ..base
        };
        let eras = leadership::single_era(config.clone());
        let ledger_state = LedgerState::from_notes(
            funding_notes.iter().copied(),
            &config,
            &leadership::genesis_parameters(),
        );
        assert!(candidates.iter().all(|candidate| {
            candidate
                .op_refs()
                .execution_gas_consumption(&gas_context)
                .unwrap()
                == individual_gas
        }));
        assert!(
            candidates
                .iter()
                .map(StorageSize::storage_size)
                .sum::<usize>()
                <= config.max_transactions_size as usize
        );
        let all_candidates_result = ledger_state
            .clone()
            .try_apply_block_contents::<_, HeaderId>(
                &eras,
                NoteCommitment(Fr::ZERO),
                0,
                candidates.iter().cloned(),
            );
        let all_candidates_error = all_candidates_result.err();
        assert!(
            matches!(
                &all_candidates_error,
                Some(lb_ledger::LedgerError::TooMuchExecutionGas { .. })
            ),
            "individual gas: {individual_gas:?}, error: {all_candidates_error:?}"
        );

        let selection = select_transactions(ledger_state.clone(), candidates, &eras);
        assert_eq!(selection.selected_txs.len(), CANDIDATE_COUNT - 1);
        assert_eq!(selection.invalid_tx_hashes, []);

        let config = config_for_slot(&eras, ledger_state.slot());
        let block_txs = txs_for_block(
            selection.selected_txs,
            config.max_transactions,
            config.max_transactions_size,
        );
        assert_eq!(block_txs.len(), CANDIDATE_COUNT - 1);
        // A block holding a prefix of the selection, cut by hand here, pays the
        // reward of what it holds.
        let selected_reward =
            block_leader_reward(ledger_state.clone(), block_txs.as_slice(), &eras)
                .expect("the selection must run");
        let block_txs = &block_txs.as_slice()[..CANDIDATE_COUNT - 2];
        let reward_value = block_leader_reward(ledger_state.clone(), block_txs, &eras)
            .expect("the selected prefix must run");
        assert_ne!(reward_value, selected_reward);
        let _apply_result = ledger_state
            .try_apply_block_contents::<_, HeaderId>(
                &eras,
                NoteCommitment(Fr::ZERO),
                reward_value,
                block_txs.iter().cloned(),
            )
            .expect("the selected prefix must pass canonical application");
    }

    /// A transaction whose batched proof fails is inapplicable, rather than
    /// ending the selection at the gas limit before its proof is checked.
    #[test]
    fn invalid_proof_does_not_end_selection_at_gas_limit() {
        const VALID_COUNT: usize = 6;

        let base = leadership::test_config();
        let funding_key = ZkKey::zero();
        let funding_notes = funding_notes(&funding_key, VALID_COUNT + 1);
        let ledger_state = LedgerState::from_notes(
            funding_notes.iter().copied(),
            &base,
            &leadership::genesis_parameters(),
        );
        let commitment_root = ledger_state.latest_note_sets().ledger().commitment_root();
        // The last candidate's proof is over another message.
        let candidates = transfer_transactions_proven_over(
            &funding_notes,
            &funding_key,
            commitment_root,
            |index, hash| if index == VALID_COUNT { Fr::ZERO } else { hash },
        );
        let invalid_proof_hash = candidates[VALID_COUNT].hash();
        let gas_context = ledger_state.tx_context(base.gas_profile).gas_context;
        let individual_gas = candidates[0]
            .op_refs()
            .execution_gas_consumption(&gas_context)
            .unwrap()
            .into_inner();
        // The valid candidates fit, and the gas of the last one would exceed
        // the block limit after them.
        let config = Config {
            execution_market: ExecutionMarketConfig {
                max_gas_per_block: MaxGasPerBlock::new(
                    individual_gas * VALID_COUNT as u64 + individual_gas / 2,
                )
                .unwrap(),
                ..base.execution_market
            },
            ..base
        };
        let ledger_state = LedgerState::from_notes(
            funding_notes.iter().copied(),
            &config,
            &leadership::genesis_parameters(),
        );

        let selection =
            select_transactions(ledger_state, candidates, &leadership::single_era(config));
        assert_eq!(selection.selected_txs.len(), VALID_COUNT);
        assert_eq!(selection.invalid_tx_hashes, [invalid_proof_hash]);
    }
}
