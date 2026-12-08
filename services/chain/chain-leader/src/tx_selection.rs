use lb_core::{
    header::HeaderId,
    mantle::{
        SignedOps, batch,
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
    // assembly stopped at the gas limit, unprocessed transactions are not
    // invalid and must remain in the mempool.
    if !matches!(assembly_state, AssemblyState::GasCapacityReached) {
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
    use futures::stream;
    use lb_core::{
        era::ForkDigest,
        mantle::{
            Note, Op, OpProof, Utxo,
            gas::TxGasCalculator as _,
            ledger::{Inputs, Outputs},
            ops::transfer::TransferOp,
            traits::StorageSize,
            transactions::{OpProofs, Ops, TxList, states::Unverified},
        },
    };
    use lb_groth16::Fr;
    use lb_key_management_system_service::keys::ZkKey;
    use lb_ledger::ConsensusExcludedKeys;

    use super::*;
    use crate::{leadership, txs_for_block};

    fn transfer_heavy_transaction(
        transaction_index: usize,
        funding_key: &ZkKey,
        signing_key: &ZkKey,
        transfer_count: usize,
    ) -> (Vec<Utxo>, SignedOps<Preverified, StandardMode>) {
        let funding_utxos = (0..transfer_count)
            .map(|transfer_index| {
                let utxo_index = transaction_index * transfer_count + transfer_index;
                let mut op_id = [0; 32];
                op_id[..size_of::<usize>()].copy_from_slice(&utxo_index.to_le_bytes());
                Utxo::new(op_id, 0, Note::new(10_000_000, funding_key.to_public_key()))
            })
            .collect::<Vec<_>>();
        let ops = TxList::try_from_iter(funding_utxos.iter().map(|utxo| {
            Op::Transfer(TransferOp::new(
                Inputs::try_new(vec![utxo.id()]).unwrap(),
                Outputs::try_new(Vec::new()).unwrap(),
            ))
        }))
        .map(|ops| Ops::new(ForkDigest::new([0x11; 32]), ops))
        .unwrap();
        let tx_hash = ops.hash();
        let signature =
            ZkKey::multi_sign(std::slice::from_ref(signing_key), &tx_hash.to_fr()).unwrap();
        let proofs = OpProofs::try_from_iter(
            std::iter::repeat_with(|| OpProof::ZkSig(signature.clone())).take(transfer_count),
        )
        .unwrap();
        let transaction = SignedOps::<Unverified, StandardMode>::from_parts(ops, proofs)
            .unwrap()
            .preverify()
            .unwrap();

        (funding_utxos, transaction)
    }

    #[test]
    fn a_transaction_larger_than_a_block_of_the_era_carries_is_invalid() {
        let funding_key = ZkKey::zero();
        let (funding_utxos, transaction) =
            transfer_heavy_transaction(0, &funding_key, &funding_key, 1);
        let size = transaction.storage_size() as u32;
        let select = |max_transactions_size| {
            let config = lb_ledger::Config {
                max_transactions_size,
                ..leadership::test_config()
            };
            let ledger_state = LedgerState::from_utxos(
                funding_utxos.clone(),
                &config,
                0,
                &ConsensusExcludedKeys::empty(),
            );
            select_transactions(
                ledger_state,
                vec![transaction.clone()],
                &leadership::single_era(config),
            )
        };

        let fitting = select(size);
        assert_eq!(fitting.selected_txs.len(), 1);
        assert_eq!(fitting.invalid_tx_hashes, []);
        let oversized = select(size - 1);
        assert_eq!(oversized.selected_txs, []);
        assert_eq!(oversized.invalid_tx_hashes, [transaction.hash()]);
    }

    #[test]
    fn proposal_selection_rejects_inscriptions_above_the_block_era_limit() {
        use lb_core::mantle::ops::channel::{
            ChannelId, MsgId,
            inscribe::{Inscription, InscriptionOp},
        };
        use lb_key_management_system_service::keys::Ed25519Key;

        let signing_key = Ed25519Key::from_bytes(&[4; 32]);
        let operation = InscriptionOp {
            channel_id: ChannelId::from([5; 32]),
            inscription: Inscription::new_unchecked(vec![1; 5]),
            parent: MsgId::root(),
            signer: signing_key.public_key().into_unverified(),
        };
        let ops = Ops::new(
            ForkDigest::new([0x11; 32]),
            [Op::ChannelInscribe(operation)],
        );
        let signature = signing_key.sign_payload(ops.hash().as_signing_bytes());
        let tx = SignedOps::<Unverified, StandardMode>::from_parts(
            ops,
            OpProofs::from([OpProof::Ed25519Sig(signature)]),
        )
        .unwrap()
        .preverify()
        .unwrap();
        let config = lb_ledger::Config {
            max_op_data_size: 4,
            ..leadership::test_config()
        };
        let state = LedgerState::from_utxos([], &config, 0, &ConsensusExcludedKeys::empty());
        let eras = leadership::single_era(config);

        assert!(matches!(
            BlockBuilder::new(state.clone()).try_add_transaction(&tx, &eras),
            Err(AddTransactionError::Ledger(
                lb_ledger::LedgerError::OpDataTooLarge { size: 5, max: 4 }
            ))
        ));
        let selection = select_transactions(state, vec![tx.clone()], &eras);
        assert_eq!(selection.selected_txs, []);
        assert_eq!(selection.invalid_tx_hashes, [tx.hash()]);
    }

    #[tokio::test]
    async fn gas_limited_selection_returns_canonically_applicable_prefix() {
        const CANDIDATE_COUNT: usize = 22;
        const TRANSFERS_PER_TRANSACTION: usize = 255;

        let config = leadership::test_config();
        let eras = leadership::single_era(config.clone());
        let funding_key = ZkKey::zero();
        let (funding_utxos, candidates): (Vec<_>, Vec<_>) = (0..CANDIDATE_COUNT)
            .map(|transaction_index| {
                transfer_heavy_transaction(
                    transaction_index,
                    &funding_key,
                    &funding_key,
                    TRANSFERS_PER_TRANSACTION,
                )
            })
            .unzip();

        let ledger_state = LedgerState::from_utxos(
            funding_utxos.into_iter().flatten(),
            &config,
            0,
            &ConsensusExcludedKeys::empty(),
        );
        let gas_context = ledger_state.tx_context(config.gas_profile).gas_context;
        let individual_gas = candidates[0]
            .op_refs()
            .execution_gas_consumption(&gas_context)
            .unwrap();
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
            .try_apply_block_contents::<_, HeaderId>(&eras, candidates.iter().cloned());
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
            stream::iter(selection.selected_txs),
            config.max_transactions,
            config.max_transactions_size,
        )
        .await;
        assert_eq!(block_txs.len(), CANDIDATE_COUNT - 1);
        let _apply_result = ledger_state
            .try_apply_block_contents::<_, HeaderId>(&eras, block_txs.into_iter())
            .expect("the selected prefix must pass canonical application");
    }

    #[test]
    fn invalid_proof_does_not_end_selection_at_gas_limit() {
        const VALID_COUNT: usize = 21;
        const TRANSFERS_PER_TRANSACTION: usize = 255;

        let config = leadership::test_config();
        let eras = leadership::single_era(config.clone());
        let funding_key = ZkKey::zero();
        let wrong_key = ZkKey::new(Fr::from(1u64));
        let (mut funding_utxos, mut candidates): (Vec<_>, Vec<_>) = (0..VALID_COUNT)
            .map(|transaction_index| {
                transfer_heavy_transaction(
                    transaction_index,
                    &funding_key,
                    &funding_key,
                    TRANSFERS_PER_TRANSACTION,
                )
            })
            .unzip();
        // Its execution gas would exceed the block limit after the valid
        // candidates, but its proof is invalid.
        let (invalid_proof_utxos, invalid_proof_candidate) = transfer_heavy_transaction(
            VALID_COUNT,
            &funding_key,
            &wrong_key,
            TRANSFERS_PER_TRANSACTION,
        );
        funding_utxos.push(invalid_proof_utxos);
        let invalid_proof_hash = invalid_proof_candidate.hash();
        candidates.push(invalid_proof_candidate);

        let ledger_state = LedgerState::from_utxos(
            funding_utxos.into_iter().flatten(),
            &config,
            0,
            &ConsensusExcludedKeys::empty(),
        );
        let selection = select_transactions(ledger_state, candidates, &eras);
        assert_eq!(selection.selected_txs.len(), VALID_COUNT);
        assert_eq!(selection.invalid_tx_hashes, [invalid_proof_hash]);
    }
}
