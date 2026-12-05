use std::{cmp::Ordering, collections::HashMap};

use lb_key_management_system_keys::keys::{MAX_ZK_SIGNING_KEYS, ZkPublicKey};
use lb_utils::bounded::{BoundedError, UpperBoundedVec};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    era::ForkDigest,
    mantle::{
        Note, NoteId, Op, Utxo, Value,
        gas::{GasCost, GasOverflow, TxGasCalculator as _},
        ledger::{BoundedInputs, Inputs, Outputs},
        ops::{OpRef, channel::ChannelId, transfer::TransferOp},
        transactions::{
            MAX_OPS_PER_TX, Ops, TxList,
            tx_list::ops::{OpsContext, unbuilt_tx},
        },
    },
    proofs::channel_multi_sig_proof::ChannelMultiSigProof,
};

/// The most inputs one transfer can spend: its proof is a single signature,
/// over one key per input.
const MAX_INPUTS_PER_TRANSFER: usize = MAX_ZK_SIGNING_KEYS;

/// The funding inputs of a transaction, across all of its transfers.
type LedgerInputs = UpperBoundedVec<Utxo, { MAX_OPS_PER_TX * MAX_INPUTS_PER_TRANSFER }>;

#[derive(Debug, Error)]
pub enum TxBuilderError {
    #[error("Invalid operation bounds in transaction: {source}")]
    InvalidOpsBounds { source: BoundedError },
    #[error("Invalid ledger input bounds in transfer: {source}")]
    InvalidInputsBounds { source: BoundedError },
    #[error("Invalid ledger output bounds in transfer: {source}")]
    InvalidOutputsBounds { source: BoundedError },
    #[error("Gas computation overflow: {0}")]
    GasOverflow(#[from] GasOverflow),
    #[error("Missing transfer threshold for channel {channel_id:?}")]
    MissingTransferThreshold { channel_id: ChannelId },
    #[error("Funded transaction has negative net balance: {net_balance}")]
    NegativeNetBalance { net_balance: i128 },
}

#[derive(Debug, Clone, Copy)]
enum BoundedTag {
    Ops,
    Inputs,
    Outputs,
}

impl From<(BoundedError, BoundedTag)> for TxBuilderError {
    fn from((err, tag): (BoundedError, BoundedTag)) -> Self {
        match tag {
            BoundedTag::Ops => Self::InvalidOpsBounds { source: err },
            BoundedTag::Inputs => Self::InvalidInputsBounds { source: err },
            BoundedTag::Outputs => Self::InvalidOutputsBounds { source: err },
        }
    }
}

/// Builds an [`Ops`] incrementally. The transaction gets its fork digest when
/// it is built, from whoever signs it.
///
/// The builder is intentionally free of any [`OpsContext`]: gas prices are
/// tip-dependent, so the context is supplied as a parameter to the fee-aware
/// methods ([`Self::minimum_gas_cost`], [`Self::funding_delta`],
/// [`Self::return_change`]) at the moment they run. This keeps the builder
/// serializable, so a partially built tx can be handed to a wallet (e.g. over
/// HTTP) to be funded against a freshly fetched context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MantleTxBuilder {
    // The spec's transaction shape, without the fork digest it gets when built.
    #[serde(rename = "mantle_tx", with = "unbuilt_tx")]
    ops: TxList<Op>,
    ledger_inputs: LedgerInputs,
    // Holds every output, and the last of `ledger_inputs`. The inputs before
    // those don't fit in it and get transfers of their own when built.
    pending_transfer: TransferOp,
    // Maps a Proof to its Op by the Op Index
    channel_multi_sig_proofs: HashMap<usize, ChannelMultiSigProof>,
}

impl Default for MantleTxBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl MantleTxBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self {
            ops: TxList::empty(),
            ledger_inputs: LedgerInputs::default(),
            pending_transfer: TransferOp::new(Inputs::empty(), Outputs::empty()),
            channel_multi_sig_proofs: HashMap::new(),
        }
    }

    pub fn push_op(self, op: Op) -> Result<Self, TxBuilderError> {
        self.extend_ops([op])
    }

    // TODO: Change this to a `Result` if trying to push too many ops in the
    // genesis block.
    pub fn extend_ops(mut self, ops: impl IntoIterator<Item = Op>) -> Result<Self, TxBuilderError> {
        for op in ops {
            self.ops
                .try_push(op)
                .map_err(|err| TxBuilderError::from((err, BoundedTag::Ops)))?;
        }
        Ok(self)
    }

    pub fn add_ledger_input(self, utxo: Utxo) -> Result<Self, TxBuilderError> {
        self.extend_ledger_inputs([utxo])
    }

    /// Adds inputs to fund the transaction with. Those that don't fit in one
    /// transfer are spread over several, see
    /// [`Self::ledger_inputs_by_transfer`].
    pub fn extend_ledger_inputs(
        mut self,
        utxos: impl IntoIterator<Item = Utxo>,
    ) -> Result<Self, TxBuilderError> {
        for utxo in utxos {
            if self.pending_transfer.inputs.len() >= MAX_INPUTS_PER_TRANSFER {
                self.pending_transfer.inputs = Inputs::empty();
            }
            self.pending_transfer
                .inputs
                .as_mut()
                .try_push(utxo.id())
                .map_err(|err| TxBuilderError::from((err, BoundedTag::Inputs)))?;
            self.ledger_inputs
                .try_push(utxo)
                .map_err(|err| TxBuilderError::from((err, BoundedTag::Inputs)))?;
        }
        Ok(self)
    }

    pub fn add_ledger_output(self, note: Note) -> Result<Self, TxBuilderError> {
        self.extend_ledger_outputs([note])
    }

    pub fn extend_ledger_outputs(
        mut self,
        notes: impl IntoIterator<Item = Note>,
    ) -> Result<Self, TxBuilderError> {
        for note in notes {
            self.pending_transfer
                .outputs
                .try_push(note)
                .map_err(|err| TxBuilderError::from((err, BoundedTag::Outputs)))?;
        }
        Ok(self)
    }

    /// Return a positive change output while reserving the requested
    /// percentage of the final transaction's mandatory fee.
    pub fn return_change(
        self,
        context: &OpsContext,
        change_pk: ZkPublicKey,
        priority_fee_percent: u64,
    ) -> Result<Option<Self>, TxBuilderError> {
        // Calculate the mandatory fee with a dummy change note so the reserve
        // is based on the final transaction shape.
        let candidate = self.with_dummy_change_note()?;
        let available_change =
            candidate.funding_delta_with_priority_fee(context, priority_fee_percent)?;

        match available_change.cmp(&1) {
            Ordering::Less => {
                // The change output would be zero-valued or unaffordable, so
                // the caller must try a larger set of funding inputs.
                Ok(None)
            }
            Ordering::Equal | Ordering::Greater => {
                let change = u64::try_from(available_change).expect("change must fit in u64");
                let tx_with_change = self.add_ledger_output(Note {
                    value: change,
                    pk: change_pk,
                })?;

                Ok(Some(tx_with_change))
            }
        }
    }

    pub fn with_dummy_change_note(&self) -> Result<Self, TxBuilderError> {
        self.clone().add_ledger_output(Note {
            value: 0,
            pk: ZkPublicKey::zero(),
        })
    }

    #[must_use]
    pub fn net_balance(&self) -> i128 {
        let in_sum: i128 = self
            .ledger_inputs
            .iter()
            .map(|utxo| i128::from(utxo.note.value))
            .sum();

        let out_sum: i128 = self
            .pending_transfer
            .outputs
            .iter()
            .map(|n| i128::from(n.value))
            .sum();

        in_sum - out_sum
    }

    /// The fee this transaction actually pays: its net balance (inputs minus
    /// outputs). This can exceed the raw gas cost once priority tips are
    /// introduced. Only meaningful once the builder is funded/balanced.
    ///
    /// Only accounts for builder-managed value (ledger inputs and the pending
    /// transfer). `Transfer` ops pushed directly carry note ids whose values
    /// are unknown to the builder and are not priced.
    pub fn tx_fee(&self) -> Result<GasCost, TxBuilderError> {
        let net_balance = self.net_balance();
        u64::try_from(net_balance)
            .map(GasCost::new)
            .map_err(|_| TxBuilderError::NegativeNetBalance { net_balance })
    }

    /// Predicts the minimum gas cost of the transaction once signed.
    /// See [`TxGasCalculator::total_gas_cost`] to understand why this is
    /// only a minimum, not an exact cost.
    pub fn minimum_gas_cost(&self, context: &OpsContext) -> Result<GasCost, TxBuilderError> {
        for op_ref in self.ops.iter().map(Op::by_ref) {
            let channel_id = match op_ref {
                OpRef::ChannelWithdraw(operation) => Some(operation.channel_id),
                OpRef::ChannelTransfer(operation) => Some(operation.channel_id),
                _ => None,
            };
            if let Some(channel_id) = channel_id
                && context
                    .gas_context
                    .transfer_threshold(&channel_id)
                    .is_none()
            {
                return Err(TxBuilderError::MissingTransferThreshold { channel_id });
            }
        }

        // Every fork digest has the same size, so the one the transaction
        // will carry does not change its gas: any prices it.
        let build = self.clone().build(ForkDigest::new([0; 32]))?;
        Ok(build.by_ref().total_gas_cost(&context.gas_context)?)
    }

    pub fn funding_delta(&self, context: &OpsContext) -> Result<i128, TxBuilderError> {
        Ok(self.net_balance() - i128::from(self.minimum_gas_cost(context)?.into_inner()))
    }

    /// Returns the balance remaining after the mandatory fee and the
    /// percentage-based priority fee reserve.
    pub fn funding_delta_with_priority_fee(
        &self,
        context: &OpsContext,
        priority_fee_percent: u64,
    ) -> Result<i128, TxBuilderError> {
        let mandatory_fee = self.minimum_gas_cost(context)?.into_inner();
        let required_fee = Self::required_fee(mandatory_fee, priority_fee_percent)?;
        Ok(self.net_balance() - i128::from(required_fee))
    }

    fn required_fee(
        mandatory_fee: Value,
        priority_fee_percent: u64,
    ) -> Result<Value, TxBuilderError> {
        let priority_fee_amount = Self::priority_fee_amount(mandatory_fee, priority_fee_percent)?;
        mandatory_fee
            .checked_add(priority_fee_amount)
            .ok_or_else(|| GasOverflow.into())
    }

    /// Calculates the priority fee amount for a mandatory fee using integer
    /// arithmetic, rounding up to the next whole fee unit.
    fn priority_fee_amount(
        mandatory_fee: Value,
        priority_fee_percent: u64,
    ) -> Result<Value, TxBuilderError> {
        let numerator = u128::from(mandatory_fee)
            .checked_mul(u128::from(priority_fee_percent))
            .and_then(|value| value.checked_add(99))
            .ok_or(GasOverflow)?;
        Value::try_from(numerator / 100).map_err(|_| GasOverflow.into())
    }

    /// Returns all note IDs already consumed or used in a service by this
    /// transaction, plus the funding inputs that will be appended as a
    /// transfer during build.
    pub fn notes_consumed_or_used_in_service(&self) -> impl Iterator<Item = NoteId> {
        self.ops
            .iter()
            .flat_map(|op| {
                let inputs = match op {
                    Op::Transfer(transfer) => Some(&transfer.inputs),
                    Op::ChannelDeposit(deposit) => Some(&deposit.inputs),
                    _ => None,
                };
                let locked = match op {
                    Op::SDPDeclare(declare) => Some(declare.service_note_id),
                    _ => None,
                };
                inputs.into_iter().flatten().copied().chain(locked)
            })
            .chain(self.ledger_inputs().iter().map(Utxo::id))
    }

    #[must_use]
    pub fn ledger_inputs(&self) -> &[Utxo] {
        &self.ledger_inputs
    }

    /// The ledger inputs each funding transfer spends, in the order the
    /// transfers are appended to the transaction. Only the last transfer has
    /// outputs; the others consolidate their inputs into its balance, which the
    /// ledger checks over the whole transaction.
    pub fn ledger_inputs_by_transfer(&self) -> impl Iterator<Item = &[Utxo]> {
        let (full, pending) = self.split_ledger_inputs();
        full.chunks(MAX_INPUTS_PER_TRANSFER)
            .chain((!pending.is_empty()).then_some(pending))
    }

    /// The ledger inputs of the transfers that are full, and those of the
    /// pending transfer.
    fn split_ledger_inputs(&self) -> (&[Utxo], &[Utxo]) {
        let pending = self.pending_transfer.inputs.len();
        self.ledger_inputs
            .split_at(self.ledger_inputs.len().saturating_sub(pending))
    }

    #[must_use]
    pub const fn channel_multi_sig_proofs(&self) -> &HashMap<usize, ChannelMultiSigProof> {
        &self.channel_multi_sig_proofs
    }

    // TODO: Change this to a `Result` if genesis tx already contains max number
    // of ops.
    /// The transaction, to be signed under the fork digest `fork_digest`,
    /// with the funding transfers as its last operations.
    pub fn build(mut self, fork_digest: ForkDigest) -> Result<Ops, TxBuilderError> {
        let full_transfers = self
            .split_ledger_inputs()
            .0
            .chunks(MAX_INPUTS_PER_TRANSFER)
            .map(|utxos| {
                let inputs = BoundedInputs::try_from_iter(utxos.iter().map(Utxo::id))
                    .map_err(|err| TxBuilderError::from((err, BoundedTag::Inputs)))?;
                Ok(Op::Transfer(TransferOp::new(
                    inputs.into(),
                    Outputs::empty(),
                )))
            })
            .collect::<Result<Vec<_>, TxBuilderError>>()?;
        self = self.extend_ops(full_transfers)?;
        if !self.pending_transfer.is_empty() {
            self.ops
                .try_push(Op::Transfer(self.pending_transfer))
                .map_err(|err| TxBuilderError::from((err, BoundedTag::Ops)))?;
        }
        Ok(Ops::new(fork_digest, self.ops))
    }
}

#[cfg(test)]
mod tests {
    use lb_groth16::{AdditiveGroup as _, Fr};
    use lb_key_management_system_keys::keys::Ed25519Key;

    use super::*;
    use crate::{
        mantle::{
            fixtures::ops::op_values::FORK_DIGEST,
            gas::test_utils::GAS_PROFILE,
            ops::{
                channel::{
                    deposit::{DepositOp, Metadata},
                    inscribe::{Inscription, InscriptionOp},
                    withdraw::ChannelWithdrawOp,
                },
                leader_claim::LeaderClaimOp,
                sdp::{SDPDeclareOp, SDPWithdrawOp},
            },
            transactions::{GasPrices, tx_list::ops::OpsGasContext},
        },
        sdp::{DeclarationId, Locator, Nonce, ProviderId, ServiceType},
    };

    #[test]
    fn serde_round_trip() {
        // The builder crosses the HTTP boundary (e.g. the wallet fund
        // endpoint), so a serialized builder must deserialize back to the
        // same transaction.
        let builder = MantleTxBuilder::new()
            .push_op(Op::ChannelInscribe(InscriptionOp {
                channel_id: [0; 32].into(),
                inscription: Inscription::new_unchecked(b"hello".to_vec()),
                parent: [1; 32].into(),
                signer: Ed25519Key::from_bytes(&[0; 32])
                    .public_key()
                    .into_unverified(),
            }))
            .unwrap()
            .add_ledger_input(Utxo::new([0u8; 32], 0, Note::new(50, ZkPublicKey::zero())))
            .unwrap()
            .add_ledger_output(Note::new(40, ZkPublicKey::zero()))
            .unwrap();

        let json = serde_json::to_string(&builder).expect("builder should serialize");
        let restored: MantleTxBuilder =
            serde_json::from_str(&json).expect("builder should deserialize");

        assert_eq!(restored.net_balance(), builder.net_balance());
        assert_eq!(restored.ledger_inputs(), builder.ledger_inputs());
        assert_eq!(
            restored.build(FORK_DIGEST).unwrap(),
            builder.build(FORK_DIGEST).unwrap()
        );
    }

    #[test]
    fn ledger_inputs_are_split_into_transfers_one_signature_can_prove() {
        for (inputs, transfers) in [
            (1, vec![1]),
            (32, vec![32]),
            (33, vec![32, 1]),
            (64, vec![32, 32]),
            (65, vec![32, 32, 1]),
        ] {
            let utxos: Vec<_> = (0..inputs)
                .map(|i| Utxo::new([0u8; 32], i, Note::new(1, ZkPublicKey::zero())))
                .collect();
            let output = Note::new(1, ZkPublicKey::zero());
            let builder = MantleTxBuilder::new()
                .add_ledger_output(output)
                .unwrap()
                .extend_ledger_inputs(utxos.clone())
                .unwrap();
            // Including when it crossed the HTTP boundary.
            let json = serde_json::to_string(&builder).unwrap();
            let builder: MantleTxBuilder = serde_json::from_str(&json).unwrap();

            let by_transfer: Vec<_> = builder.ledger_inputs_by_transfer().collect();
            assert_eq!(by_transfer.concat(), utxos);
            assert_eq!(
                by_transfer.iter().map(|i| i.len()).collect::<Vec<_>>(),
                transfers
            );

            let last = transfers.len() - 1;
            let expected: Vec<_> = by_transfer
                .iter()
                .enumerate()
                .map(|(i, utxos)| {
                    Op::Transfer(TransferOp::new(
                        BoundedInputs::try_from_iter(utxos.iter().map(Utxo::id))
                            .unwrap()
                            .into(),
                        if i == last {
                            Outputs::new([output])
                        } else {
                            Outputs::empty()
                        },
                    ))
                })
                .collect();
            let tx = builder.clone().build(FORK_DIGEST).unwrap();
            assert_eq!(tx.iter().cloned().collect::<Vec<_>>(), expected);
        }
    }

    #[test]
    fn inscription_op() {
        // Build an operation
        let op = InscriptionOp {
            channel_id: [0; 32].into(),
            inscription: Inscription::new_unchecked(b"hello".to_vec()),
            parent: [1; 32].into(),
            signer: Ed25519Key::from_bytes(&[0; 32])
                .public_key()
                .into_unverified(),
        };

        // Init a tx builder
        let context = OpsContext {
            gas_context: OpsGasContext::new(
                HashMap::new(),
                HashMap::new(),
                GasPrices::new(0, 0),
                GAS_PROFILE,
            ),
            leader_reward_amount: 30,
        };
        let builder = MantleTxBuilder::new()
            .push_op(Op::ChannelInscribe(op))
            .unwrap();

        // Check that the tx is already balanced because of zero gas price
        assert_eq!(builder.net_balance(), 0);
        assert_eq!(builder.funding_delta(&context).unwrap(), 0);
    }

    #[test]
    fn deposit_op() {
        // Build an operation
        let op = DepositOp {
            channel_id: [0; 32].into(),
            inputs: BoundedInputs::from(NoteId(Fr::ZERO)).into(),
            metadata: Metadata::new_unchecked(b"Mint 1 to Alice in Zone".to_vec()),
        };

        // Init a tx builder
        let context = OpsContext {
            gas_context: OpsGasContext::new(
                HashMap::new(),
                HashMap::new(),
                GasPrices::new(0, 0),
                GAS_PROFILE,
            ),
            leader_reward_amount: 30,
        };
        let builder = MantleTxBuilder::new()
            .push_op(Op::ChannelDeposit(op))
            .unwrap();

        // Check that the tx is already balanced because of zero gas price
        assert_eq!(builder.net_balance(), 0);
        assert_eq!(builder.funding_delta(&context).unwrap(), 0);
    }

    #[test]
    fn withdraw_op() {
        // Build an operation
        let op = ChannelWithdrawOp {
            channel_id: [0; 32].into(),
            inputs: BoundedInputs::from(NoteId(Fr::ZERO)).into(),
        };

        // Init a tx builder
        let context = OpsContext {
            gas_context: OpsGasContext::new(
                [(op.channel_id, 1)].into(),
                HashMap::new(),
                GasPrices::new(0, 0),
                GAS_PROFILE,
            ),
            leader_reward_amount: 30,
        };
        let builder = MantleTxBuilder::new()
            .push_op(Op::ChannelWithdraw(op))
            .unwrap();

        // Check that the tx is already balanced because of zero gas price
        assert_eq!(builder.net_balance(), 0);
        assert_eq!(builder.funding_delta(&context).unwrap(), 0);
    }

    #[test]
    fn withdraw_gas_cost_without_threshold_returns_error() {
        let channel_id = ChannelId::from([9; 32]);

        let withdraw_op = ChannelWithdrawOp {
            channel_id,
            inputs: BoundedInputs::from(NoteId(Fr::ZERO)).into(),
        };

        let builder = MantleTxBuilder::new()
            .push_op(Op::ChannelWithdraw(withdraw_op))
            .unwrap();

        let context = OpsContext {
            gas_context: OpsGasContext::new(
                HashMap::new(),
                HashMap::new(),
                GasPrices::new(1, 0),
                GAS_PROFILE,
            ),
            leader_reward_amount: 0,
        };

        let result = builder.minimum_gas_cost(&context);

        assert!(matches!(
            result,
            Err(TxBuilderError::MissingTransferThreshold {
                channel_id: missing_channel_id
            }) if missing_channel_id == channel_id
        ));
    }

    #[test]
    fn leader_claim_op() {
        // Build an operation
        let op = LeaderClaimOp {
            rewards_root: Fr::ZERO.into(),
            voucher_nullifier: Fr::ZERO.into(),
            pk: ZkPublicKey::zero(),
        };

        // Init a tx builder
        let context = OpsContext {
            gas_context: OpsGasContext::new(
                HashMap::new(),
                HashMap::new(),
                GasPrices::new(0, 0),
                GAS_PROFILE,
            ),
            leader_reward_amount: 30,
        };
        let builder = MantleTxBuilder::new().push_op(Op::LeaderClaim(op)).unwrap();

        // Check that the tx is already balanced because of zero gas price
        assert_eq!(builder.net_balance(), 0);
        assert_eq!(builder.funding_delta(&context).unwrap(), 0);
    }

    #[test]
    fn transfer_op() {
        // Init a tx builder for sending 30 to the recipient
        let context = OpsContext {
            gas_context: OpsGasContext::new(
                HashMap::new(),
                HashMap::new(),
                GasPrices::new(0, 0),
                GAS_PROFILE,
            ),
            leader_reward_amount: 30,
        };
        let builder = MantleTxBuilder::new()
            .add_ledger_output(Note::new(40, ZkPublicKey::zero()))
            .unwrap()
            .add_ledger_input(Utxo::new([0u8; 32], 0, Note::new(50, ZkPublicKey::zero())));
        let builder = builder.unwrap();

        // Check that the balance is 10 (= 50 - 40)
        assert_eq!(builder.net_balance(), 10);
        assert_eq!(
            builder.funding_delta(&context).unwrap(),
            10 // zero gas price for now
        );

        // Add change note
        let builder = builder
            .return_change(&context, ZkPublicKey::zero(), 0)
            .unwrap()
            .unwrap();

        // Check the tx is balanced
        assert_eq!(builder.net_balance(), 0);
        assert_eq!(
            builder.funding_delta(&context).unwrap(),
            0 // zero gas price for now
        );
    }

    #[test]
    fn all_ops() {
        // Init a tx builder for sending 30 to the recipient
        let channel_id = ChannelId::from([0; 32]);
        let context = OpsContext {
            gas_context: OpsGasContext::new(
                [(channel_id, 1)].into(),
                HashMap::new(),
                GasPrices::new(0, 0),
                GAS_PROFILE,
            ),
            leader_reward_amount: 30,
        };
        let builder = MantleTxBuilder::new()
            .push_op(Op::ChannelInscribe(InscriptionOp {
                channel_id,
                inscription: Inscription::new_unchecked(b"hello".to_vec()),
                parent: [1; 32].into(),
                signer: Ed25519Key::from_bytes(&[0; 32])
                    .public_key()
                    .into_unverified(),
            }))
            .unwrap()
            .push_op(Op::ChannelDeposit(DepositOp {
                channel_id,
                inputs: BoundedInputs::from(NoteId(Fr::ZERO)).into(),
                metadata: Metadata::new_unchecked(b"Mint 10 to Alice in Zone".to_vec()),
            }))
            .unwrap()
            .push_op(Op::ChannelWithdraw(ChannelWithdrawOp {
                channel_id,
                inputs: BoundedInputs::from(NoteId(Fr::ZERO)).into(),
            }))
            .unwrap()
            .push_op(Op::LeaderClaim(LeaderClaimOp {
                rewards_root: Fr::ZERO.into(),
                voucher_nullifier: Fr::ZERO.into(),
                pk: ZkPublicKey::zero(),
            }))
            .unwrap()
            .add_ledger_output(Note::new(40, ZkPublicKey::zero()))
            .unwrap();

        // Check the balance before funding tx
        assert_eq!(builder.net_balance(), -40);
        assert_eq!(
            builder.funding_delta(&context).unwrap(),
            -40 // zero gas price for now
        );

        // Fund tx
        let builder = builder
            .add_ledger_input(Utxo::new([0u8; 32], 0, Note::new(40, ZkPublicKey::zero())))
            .unwrap();

        // Check the tx is balanced
        assert_eq!(builder.net_balance(), 0);
        assert_eq!(
            builder.funding_delta(&context).unwrap(),
            0 // zero gas price for now
        );
    }

    #[test]
    fn notes_consumed_or_used_in_service() {
        let deposit_input = NoteId(Fr::from(1u64));
        let declare_service_note = NoteId(Fr::from(2u64));
        let transfer_input = Utxo::new([0u8; 32], 0, Note::new(50, ZkPublicKey::zero()));

        let builder = MantleTxBuilder::new()
            .push_op(Op::ChannelDeposit(DepositOp {
                channel_id: [0; 32].into(),
                inputs: BoundedInputs::from(deposit_input).into(),
                metadata: Metadata::empty(),
            }))
            .unwrap()
            .push_op(Op::SDPDeclare(SDPDeclareOp {
                service_type: ServiceType::BlendNetwork,
                locators: "/ip4/1.1.1.1/udp/3000".parse::<Locator>().unwrap().into(),
                provider_id: ProviderId(Ed25519Key::from_bytes(&[0; 32]).public_key()),
                zk_id: ZkPublicKey::zero(),
                service_note_id: declare_service_note,
            }))
            .unwrap()
            .push_op(Op::SDPWithdraw(SDPWithdrawOp {
                declaration_id: DeclarationId([0; 32]),
                nonce: Nonce::new(0.into(), 1),
            }))
            .unwrap()
            .add_ledger_input(transfer_input)
            .unwrap();

        let consumed_or_used: Vec<_> = builder.notes_consumed_or_used_in_service().collect();
        assert!(
            consumed_or_used.contains(&deposit_input),
            "should contain deposit input"
        );
        assert!(
            consumed_or_used.contains(&declare_service_note),
            "should contain declare service note"
        );
        assert!(
            consumed_or_used.contains(&transfer_input.id()),
            "should contain transfer input"
        );
        // SDP Withdraw no longer carries the service-note ID; it is resolved
        // from the declaration by validation and wallet signing.
        assert_eq!(consumed_or_used.len(), 3);
    }

    #[test]
    fn priority_fee_percentage_rounds_up_without_a_cap() {
        assert_eq!(MantleTxBuilder::priority_fee_amount(0, 12).unwrap(), 0);
        assert_eq!(MantleTxBuilder::priority_fee_amount(1, 12).unwrap(), 1);
        assert_eq!(MantleTxBuilder::priority_fee_amount(8, 12).unwrap(), 1);
        assert_eq!(MantleTxBuilder::priority_fee_amount(9, 12).unwrap(), 2);
        assert_eq!(MantleTxBuilder::priority_fee_amount(100, 101).unwrap(), 101);
    }

    #[test]
    fn priority_fee_percentage_handles_u64_boundaries() {
        assert_eq!(
            MantleTxBuilder::priority_fee_amount(u64::MAX, 100).unwrap(),
            u64::MAX
        );
        assert!(matches!(
            MantleTxBuilder::priority_fee_amount(u64::MAX, 101),
            Err(TxBuilderError::GasOverflow(_))
        ));
        assert!(matches!(
            MantleTxBuilder::required_fee(u64::MAX, 100),
            Err(TxBuilderError::GasOverflow(_))
        ));
    }
}
