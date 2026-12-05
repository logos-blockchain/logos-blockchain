pub mod error;
mod voucher;

use std::{
    borrow::Borrow,
    cmp::Ordering,
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Debug,
};

pub use error::WalletError;
use lb_core::{
    block::{Block, BlockTransactions},
    crypto::{Hash, ZkHasher},
    events::{Event, Events, HeaderEvent, TxEvent, TxEventPayload},
    header::HeaderId,
    mantle::{
        NoteId, TxHash, Utxo, Value,
        ledger::verification_mode::StandardMode,
        ops::{
            OpId as _, OpRef,
            channel::{
                channel_transfer::ChannelTransferOp, deposit::DepositOp,
                withdraw::ChannelWithdrawOp,
            },
            leader_claim::{VoucherCm, VoucherNullifier},
            transfer::TransferOp,
        },
        traits::SignedMantleTx,
        transactions::{
            MAX_OPS_PER_TX, builder::MantleTxBuilder, states::Preverified, tx_list::ops::OpsContext,
        },
    },
    proofs::leader_proof::LeaderProof as _,
};
use lb_cryptarchia_engine::Epoch;
use lb_key_management_system_keys::keys::ZkPublicKey;
use lb_ledger::LedgerState;
use lb_log_targets::wallet;
use lb_mmr::{MerkleMountainRange, MerklePath};
use lb_utils::bounded::UpperBoundedVec;
use serde::{Deserialize, Serialize};
use tracing::info;

pub use crate::voucher::{Voucher, Vouchers};

const LOG_TARGET: &str = wallet::CORE;

/// A lightweight projection of a `Block<Tx>` carrying only what the wallet
/// needs to mirror the ledger's effect on UTXOs and the SDP service notes.
///
/// `header_ops` are applied first, then `txs`, matching the ledger's
/// header -> contents processing order.
pub struct WalletBlock {
    pub id: HeaderId,
    pub parent: HeaderId,
    pub epoch: Epoch,
    pub voucher_cm: VoucherCm,
    pub header_ops: Vec<HeaderOp>,
    pub txs: BlockTransactions<WalletTx>,
}

/// Wallet-relevant content of one transaction, in source order.
#[derive(Clone, Debug, Default)]
pub struct WalletTx {
    ops: UpperBoundedVec<WalletOp, MAX_OPS_PER_TX>,
}

/// A wallet-relevant effect produced by the block header processing.
#[derive(Clone, Debug)]
pub enum HeaderOp {
    /// A service note has been unlocked.
    Unlock(NoteId),
    /// An SDP reward UTXO was minted.
    SdpReward(Utxo),
}

/// Build a [`HeaderOp`] for a wallet-relevant header event.
impl From<&HeaderEvent> for HeaderOp {
    fn from(event: &HeaderEvent) -> Self {
        match event {
            HeaderEvent::SdpNoteUnlocked { note_id, .. } => Self::Unlock(*note_id),
            HeaderEvent::SdpRewardDistributed { utxo, .. } => Self::SdpReward(*utxo),
        }
    }
}

/// A wallet-relevant effect extracted from a tx.
///
/// Some variants correspond directly to a Mantle op; others are derived by
/// pairing an op with the corresponding event it emits. Either way, each
/// variant carries exactly what `apply_block` needs to mirror the ledger's
/// effect.
#[derive(Clone, Debug)]
pub enum WalletOp {
    /// Spend `inputs`, create `outputs`.
    Transfer(TransferOp),
    /// Mark this note as locked.
    Lock(NoteId),
    /// Create the reward note.
    LeaderClaim(Utxo),
    /// Create the reward note.
    ClaimPoW(Utxo),
    /// Drop the deposited notes from the wallet and insert the channel notes
    /// they are re-created as. The re-created notes keep the same key, so they
    /// remain eligible for `PoL`, but are gated out of wallet-driven spending.
    ChannelDeposit(DepositOp),
    /// Drop the input channel notes from the wallet and insert the output
    /// channel notes owned by known keys.
    ChannelTransfer(ChannelTransferOp),
    /// Unmark the input channel notes, so they become spendable.
    ChannelWithdraw(ChannelWithdrawOp),
}

impl WalletBlock {
    #[must_use]
    pub fn from_block<Tx>(block: &Block<Tx>, epoch: Epoch, events: &Events) -> Self
    where
        Tx: SignedMantleTx<Preverified, StandardMode, Hash = TxHash> + Clone,
    {
        // TODO: devise a better way to mirror ledger's execution always correctly: https://github.com/logos-blockchain/logos-blockchain/issues/2627
        let (header_events, tx_events) = group_events(events);
        Self {
            id: block.header().id(),
            parent: block.header().parent(),
            epoch,
            voucher_cm: *block.header().leader_proof().voucher_cm(),
            header_ops: header_events.iter().map(Into::into).collect(),
            txs: transform_txs(block.transactions(), tx_events),
        }
    }

    /// Note IDs this block spends or locks.
    #[must_use]
    pub fn spent_note_ids(&self) -> HashSet<NoteId> {
        self.txs
            .iter()
            .flat_map(|tx| tx.ops.iter())
            .flat_map(|op| match op {
                WalletOp::Transfer(transfer) => transfer.inputs.iter().copied().collect::<Vec<_>>(),
                WalletOp::ChannelDeposit(op) => op.inputs.iter().copied().collect::<Vec<_>>(),
                WalletOp::ChannelTransfer(op) => op.inputs.iter().copied().collect::<Vec<_>>(),
                WalletOp::Lock(note_id) => vec![*note_id],
                WalletOp::ChannelWithdraw(_) | WalletOp::LeaderClaim(_) | WalletOp::ClaimPoW(_) => {
                    Vec::new()
                }
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletState {
    pub utxos: rpds::HashTrieMapSync<NoteId, Utxo>,
    pub pk_index: rpds::HashTrieMapSync<ZkPublicKey, rpds::HashTrieSetSync<NoteId>>,
    pub service_notes: rpds::HashTrieSetSync<NoteId>,
    /// Notes known by the wallet but currently owned by a channel. They stay
    /// in `utxos` and are still eligible for `PoL`, but must be gated out of
    /// wallet-driven spending.
    #[serde(default)]
    pub channel_notes: rpds::HashTrieSetSync<NoteId>,
    /// What the wallet tracks of the vouchers as of this block.
    pub vouchers: VoucherState,
}

pub type VoucherPaths = rpds::HashTrieMapSync<VoucherCm, MerklePath>;

/// What a [`WalletState`] tracks of the vouchers.
///
/// Unlike its notes, a ledger state cannot give it back: the ledger keeps the
/// peaks of the voucher tree only, so a path is rebuilt by applying every
/// block since its voucher's.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoucherState {
    /// The epoch of the block the vouchers are tracked at.
    pub epoch: Epoch,
    /// MMR of all voucher commitments included in the chain
    pub tree: MerkleMountainRange<VoucherCm, ZkHasher>,
    /// All **tracked** voucher merkle paths up to the current block.
    ///
    /// The sibling covering the latest vouchers may be stale; see
    /// [`MerkleMountainRange::push_with_lazy_paths`].
    pub paths: VoucherPaths,
    /// A snapshot of **tracked** voucher merkle paths,
    /// updated at the first block of each epoch.
    pub paths_snapshot: VoucherPaths,
}

impl VoucherState {
    /// The vouchers as a ledger state gives them: the tree, and the path of
    /// none.
    #[must_use]
    pub fn from_ledger(ledger: &LedgerState) -> Self {
        Self {
            epoch: ledger.epoch_state().epoch,
            tree: ledger.mantle_ledger().vouchers().clone(),
            paths: rpds::HashTrieMapSync::new_sync(),
            paths_snapshot: rpds::HashTrieMapSync::new_sync(),
        }
    }

    /// The vouchers as tracked after a block of `epoch` that carries
    /// `voucher_cm`.
    ///
    /// The tree takes the block's voucher, and the tracked paths follow it.
    /// The voucher's own path is tracked from here on if it is one of
    /// `known_vouchers`, and the paths of vouchers no longer among them are
    /// dropped. The first block of an epoch takes the snapshot of the paths.
    pub fn apply_block<VoucherId>(
        &self,
        known_vouchers: &Vouchers<VoucherId>,
        epoch: Epoch,
        voucher_cm: VoucherCm,
    ) -> Result<Self, WalletError> {
        // Snapshot voucher paths if epoch is advancing
        let paths_snapshot = if epoch > self.epoch {
            self.paths
                .iter()
                .map(|(cm, path)| {
                    let mut path = path.clone();
                    self.tree.refresh_path(&mut path)?;
                    Ok((*cm, path))
                })
                .collect::<Result<_, WalletError>>()?
        } else {
            self.paths_snapshot.clone()
        };

        // Filter out vouchers that have been claimed/finalized.
        // `known_vouchers` always reflects the latest set of vouchers to be
        // tracked.
        let mut paths = self.paths.clone();
        for cm in self.paths.keys() {
            if known_vouchers.get(cm).is_none() {
                paths.remove_mut(cm);
            }
        }

        // Push the new voucher to the MMR and update the tracked paths it
        // settles
        let (tree, new_path) = self
            .tree
            .push_with_lazy_paths(voucher_cm, &mut paths)
            .map_err(|error| match error {
                lb_mmr::PushWithPathsError::MmrFull(_) => WalletError::VoucherMmrFull,
                lb_mmr::PushWithPathsError::InvalidTrackedPath(error) => error.into(),
            })?;

        // Track the new voucher's path if it is owned by us
        if known_vouchers.get(&voucher_cm).is_some() {
            paths.insert_mut(voucher_cm, new_path);
        }

        Ok(Self {
            epoch,
            tree,
            paths,
            paths_snapshot,
        })
    }
}

impl WalletState {
    /// The state of a block: the notes its ledger state holds for the known
    /// keys, and the tree of vouchers it holds, with the path of none.
    #[must_use]
    pub fn from_ledger<KeyId>(
        known_keys: &HashMap<ZkPublicKey, KeyId>,
        ledger: &LedgerState,
    ) -> Self {
        Self::from_ledger_and_vouchers(known_keys, ledger, VoucherState::from_ledger(ledger))
    }

    /// The state of a block: the notes its ledger state holds for the known
    /// keys, and the vouchers as `vouchers` tracks them at that block.
    #[must_use]
    pub fn from_ledger_and_vouchers<KeyId>(
        known_keys: &HashMap<ZkPublicKey, KeyId>,
        ledger: &LedgerState,
        vouchers: VoucherState,
    ) -> Self {
        let mut utxos = rpds::HashTrieMapSync::new_sync();
        let mut pk_index = rpds::HashTrieMapSync::new_sync();
        let mut service_notes = rpds::HashTrieSetSync::new_sync();
        let mut channel_notes = rpds::HashTrieSetSync::new_sync();

        let all_service_notes = ledger.mantle_ledger().sdp_ledger().service_notes();
        let channels = ledger.mantle_ledger().channels();
        for (_, (utxo, _)) in ledger.latest_utxos().utxos().iter() {
            if known_keys.contains_key(&utxo.note.pk) {
                let note_id = utxo.id();

                utxos = utxos.insert(note_id, *utxo);

                let note_set = pk_index
                    .get(&utxo.note.pk)
                    .cloned()
                    .unwrap_or_else(rpds::HashTrieSetSync::new_sync)
                    .insert(note_id);
                pk_index = pk_index.insert(utxo.note.pk, note_set);

                if all_service_notes.contains(&note_id) {
                    service_notes = service_notes.insert(note_id);
                }

                // A channel note keeps the depositor's key but is owned by the
                // channel: keep it in `utxos` so it stays
                // eligible for PoL, and mark it so
                // wallet-driven spending gates it out.
                if channels.is_channel_note(&note_id) {
                    channel_notes = channel_notes.insert(note_id);
                }
            }
        }

        Self {
            utxos,
            pk_index,
            service_notes,
            channel_notes,
            vouchers,
        }
    }

    pub fn utxos_owned_by_pks(
        &self,
        pks: impl IntoIterator<Item = impl Borrow<ZkPublicKey>>,
    ) -> Vec<Utxo> {
        pks.into_iter()
            .filter_map(|pk| self.pk_index.get(pk.borrow()))
            .flatten()
            .map(|id| self.utxos[id])
            .collect()
    }

    /// Funds the transaction so its excess balance is exactly the requested
    /// percentage of the final mandatory fee. Only the unused reserve becomes
    /// the transaction's effective priority tip. `0` funds to the exact
    /// minimum.
    ///
    /// Notes that don't fit in one transfer are consolidated by further
    /// transfers in the same transaction.
    pub fn fund_tx(
        &self,
        tx_builder: &MantleTxBuilder,
        change_pk: ZkPublicKey,
        pks: impl IntoIterator<Item = impl Borrow<ZkPublicKey>>,
        context: &OpsContext,
        excluded_notes: &HashSet<NoteId>,
        priority_fee_percent: u64,
    ) -> Result<MantleTxBuilder, WalletError> {
        // Get all UTXOs owned by the provided PKs, excluding the following
        // notes:
        // - Notes that are being consumed/locked by the tx
        // - Notes that are already service notes in Ledger
        // - Notes currently owned by a channel (deposited)
        // - Notes excluded by the caller (e.g. reserved for in-flight txs)
        let excluded_notes = tx_builder
            .notes_consumed_or_used_in_service()
            .chain(self.service_notes.iter().copied())
            .chain(self.channel_notes.iter().copied())
            .chain(excluded_notes.iter().copied())
            .collect::<HashSet<_>>();
        let mut utxos = self
            .utxos_owned_by_pks(pks)
            .into_iter()
            .filter(|utxo| !excluded_notes.contains(&utxo.id()))
            .collect::<Vec<_>>();

        // Consume large valued notes first to ensure we converge.
        utxos.sort_by_key(|utxo| -i128::from(utxo.note.value));

        // The transaction may already be funded before we add any of the
        // wallet's UTXOs, for example when it pays no fee or the caller already
        // supplied inputs. In that case we must not pull in an extra input (and
        // the change note it would require).
        let funding_delta =
            tx_builder.funding_delta_with_priority_fee(context, priority_fee_percent)?;
        match funding_delta.cmp(&0) {
            Ordering::Equal => return Ok(tx_builder.clone()),
            Ordering::Greater => {
                if let Some(tx_with_change) =
                    tx_builder
                        .clone()
                        .return_change(context, change_pk, priority_fee_percent)?
                {
                    return Ok(tx_with_change);
                }
                // The change note costs more than the surplus covers, so fall
                // through and pull in more UTXO's below.
            }
            Ordering::Less => {}
        }

        // Pricing the tx means building it, which is slow with thousands of
        // inputs. An input only ever adds to the fee, so the last fee computed
        // is a lower bound: there is no need to price the tx again before its
        // balance reaches it.
        let mut min_fee = tx_builder.net_balance() - funding_delta;
        let mut funded_tx_builder = tx_builder.clone();
        for utxo in &utxos {
            funded_tx_builder = funded_tx_builder.add_ledger_input(*utxo)?;

            let net_balance = funded_tx_builder.net_balance();
            if net_balance < min_fee {
                continue;
            }

            let funding_delta =
                funded_tx_builder.funding_delta_with_priority_fee(context, priority_fee_percent)?;
            min_fee = net_balance - funding_delta;

            match funding_delta.cmp(&0) {
                Ordering::Less => {
                    // Insufficient funds, need more UTXO's.
                }
                Ordering::Equal => {
                    // We can exactly pay the tx cost plus the tip, no change
                    // note needed.
                    return Ok(funded_tx_builder);
                }
                Ordering::Greater => {
                    // We have enough balance, but we need to introduce a change
                    // note. The change note will slightly
                    // increase the storage cost of the tx so there is
                    // a chance that we will not be able to fund the tx with the
                    // change note.
                    if let Some(tx_with_change) = funded_tx_builder.clone().return_change(
                        context,
                        change_pk,
                        priority_fee_percent,
                    )? {
                        // We were able to fund the tx with change note added.
                        return Ok(tx_with_change);
                    }
                    // Otherwise, need more UTXO's.
                }
            }
        }

        Err(WalletError::InsufficientFunds {
            available: utxos.iter().map(|u| u.note.value).sum::<u64>(),
        })
    }

    #[must_use]
    pub fn balance(&self, pk: ZkPublicKey) -> Option<WalletBalance> {
        let mut balance = WalletBalance {
            balance: 0,
            notes: HashMap::new(),
        };

        self.pk_index.get(&pk)?.iter().for_each(|id| {
            // Channel notes should be counted in the wallet's total balance
            if self.channel_notes.contains(id) {
                return;
            }
            let value = self.utxos[id].note.value;
            balance.balance += value;
            balance.notes.insert(*id, value);
        });

        Some(balance)
    }

    pub fn apply_block<KeyId, VoucherId>(
        &self,
        known_keys: &HashMap<ZkPublicKey, KeyId>,
        known_vouchers: &Vouchers<VoucherId>,
        block: &WalletBlock,
    ) -> Result<Self, WalletError> {
        let mut utxos = self.utxos.clone();
        let mut pk_index = self.pk_index.clone();
        let mut service_notes = self.service_notes.clone();
        let mut channel_notes = self.channel_notes.clone();

        // Header-level effects come first, matching the ledger's
        // header -> contents processing order.
        for op in &block.header_ops {
            match op {
                HeaderOp::Unlock(note_id) => {
                    // When unlocking notes, we don't check if the notes are
                    // owned by the wallet because they will
                    // be ignored automatically.
                    service_notes.remove_mut(note_id);
                }
                HeaderOp::SdpReward(utxo) => {
                    insert_utxo_if_owned(*utxo, known_keys, &mut utxos, &mut pk_index);
                }
            }
        }

        // Apply each tx & op in source order, as the same as how ledger
        // processes them.
        for tx in &block.txs {
            for op in &tx.ops {
                match op {
                    WalletOp::Transfer(transfer) => {
                        // When removing spent notes, we don't check if the
                        // notes are owned by the wallet
                        // because they will be ignored automatically.
                        for input_id in transfer.inputs.iter() {
                            remove_spent_utxo(input_id, &mut utxos, &mut pk_index);
                        }
                        for utxo in transfer.utxos() {
                            insert_utxo_if_owned(utxo, known_keys, &mut utxos, &mut pk_index);
                        }
                    }
                    WalletOp::ChannelDeposit(op) => {
                        // The deposit consumes its inputs and re-creates them
                        // as channel notes under a new
                        // NoteId, so drop the inputs and insert the re-created
                        // notes. They keep the same
                        // key, so they're still eligible for PoL.
                        for (output_index, input) in op.inputs.iter().enumerate() {
                            let note = utxos.get(input).map(|utxo| utxo.note);
                            remove_spent_utxo(input, &mut utxos, &mut pk_index);

                            let Some(note) = note else { continue };
                            let utxo = Utxo::new(op.op_id(), output_index, note);
                            if insert_utxo_if_owned(utxo, known_keys, &mut utxos, &mut pk_index) {
                                channel_notes.insert_mut(utxo.id());
                            }
                        }
                    }
                    WalletOp::ChannelTransfer(op) => {
                        for input_id in op.inputs.iter() {
                            remove_spent_utxo(input_id, &mut utxos, &mut pk_index);
                            channel_notes.remove_mut(input_id);
                        }
                        for utxo in op.utxos() {
                            if insert_utxo_if_owned(utxo, known_keys, &mut utxos, &mut pk_index) {
                                channel_notes.insert_mut(utxo.id());
                            }
                        }
                    }
                    WalletOp::ChannelWithdraw(op) => {
                        // Drop the channel-note marker so they're spendable
                        // again. They still stay in
                        // `utxos`.
                        for input_id in op.inputs.iter() {
                            channel_notes.remove_mut(input_id);
                        }
                    }
                    WalletOp::Lock(note_id) => {
                        if utxos.contains_key(note_id) {
                            service_notes.insert_mut(*note_id);
                        }
                    }
                    WalletOp::LeaderClaim(utxo) | WalletOp::ClaimPoW(utxo) => {
                        insert_utxo_if_owned(*utxo, known_keys, &mut utxos, &mut pk_index);
                    }
                }
            }
        }

        let vouchers = self
            .vouchers
            .apply_block(known_vouchers, block.epoch, block.voucher_cm)?;

        Ok(Self {
            utxos,
            pk_index,
            service_notes,
            channel_notes,
            vouchers,
        })
    }
}

/// Insert `utxo` into `utxos`/`pk_index` if the wallet owns its key.
/// Returns whether the insertion happened.
fn insert_utxo_if_owned<KeyId>(
    utxo: Utxo,
    known_keys: &HashMap<ZkPublicKey, KeyId>,
    utxos: &mut rpds::HashTrieMapSync<NoteId, Utxo>,
    pk_index: &mut rpds::HashTrieMapSync<ZkPublicKey, rpds::HashTrieSetSync<NoteId>>,
) -> bool {
    if !known_keys.contains_key(&utxo.note.pk) {
        return false;
    }

    let note_id = utxo.id();
    utxos.insert_mut(note_id, utxo);

    let note_set = pk_index
        .get(&utxo.note.pk)
        .cloned()
        .unwrap_or_else(rpds::HashTrieSetSync::new_sync)
        .insert(note_id);
    pk_index.insert_mut(utxo.note.pk, note_set);
    true
}

fn transform_txs<Tx>(
    txs: &BlockTransactions<Tx>,
    mut events_by_tx: HashMap<TxHash, HashMap<Hash, TxEventPayload>>,
) -> BlockTransactions<WalletTx>
where
    Tx: SignedMantleTx<Preverified, StandardMode, Hash = TxHash>,
{
    txs.map_ref(move |tx| {
        let mut events_by_op = events_by_tx.remove(&tx.hash()).unwrap_or_default();

        let ops = tx.op_refs().inner().filter_map_ref(|op_ref| {
            let event = op_id_ref(op_ref).and_then(|id| events_by_op.remove(&id));
            transform_op(op_ref, event)
        });

        WalletTx { ops }
    })
}

/// Group a block's events:
/// - `Event::Header`: effects produced by the block header
/// - `Event::Tx`: effects produced by txs, indexed by `(tx_hash, op_id)`
fn group_events(
    events: &Events,
) -> (
    Vec<HeaderEvent>,
    HashMap<TxHash, HashMap<Hash, TxEventPayload>>,
) {
    let mut header_events = Vec::new();
    let mut tx_events: HashMap<TxHash, HashMap<Hash, TxEventPayload>> = HashMap::new();
    for event in events.iter() {
        match event {
            Event::Tx(TxEvent {
                tx_hash,
                op_id,
                payload,
            }) => {
                tx_events
                    .entry(*tx_hash)
                    .or_default()
                    .insert(*op_id, payload.clone());
            }
            Event::Header(event) => header_events.push(event.clone()),
        }
    }
    (header_events, tx_events)
}

fn op_id_ref(op_ref: &OpRef<'_>) -> Option<Hash> {
    match op_ref {
        OpRef::LeaderClaim(o) => Some(o.op_id()),
        OpRef::ChannelWithdraw(o) => Some(o.op_id()),
        OpRef::ChannelDeposit(o) => Some(o.op_id()),
        OpRef::Transfer(o) => Some(o.op_id()),
        _ => None,
    }
}

/// Build a [`WalletOp`] for an op together with the event (if any) it
/// emitted in this block. Returns `None` for ops the wallet doesn't track.
fn transform_op(op: &OpRef<'_>, event: Option<TxEventPayload>) -> Option<WalletOp> {
    match *op {
        OpRef::Transfer(op) => Some(WalletOp::Transfer(op.clone())),
        OpRef::ChannelDeposit(op) => Some(WalletOp::ChannelDeposit(op.clone())),
        OpRef::ChannelTransfer(op) => Some(WalletOp::ChannelTransfer(op.clone())),
        OpRef::ChannelWithdraw(op) => Some(WalletOp::ChannelWithdraw(op.clone())),
        OpRef::SDPDeclare(op) => Some(WalletOp::Lock(op.service_note_id)),
        OpRef::LeaderClaim(_) => match event.expect("event for LeaderClaim op must exist") {
            TxEventPayload::LeaderRewardClaimed { utxo, .. } => Some(WalletOp::LeaderClaim(utxo)),
            TxEventPayload::Deposit { .. } => {
                panic!("event for LeaderClaim op must be LeaderRewardClaimed")
            }
            TxEventPayload::PoWRewardClaimed { utxo, .. } => Some(WalletOp::ClaimPoW(utxo)),
        },
        OpRef::ClaimPowReward(_) => {
            // TODO: something to track here?
            None
        }
        // `Op::SDPWithdraw` is ignored here — the note will be unlocked
        // after the delay and the corresponding event will be handled by
        // [`HeaderOp::from`].
        OpRef::ChannelInscribe(_)
        | OpRef::ChannelConfig(_)
        | OpRef::SDPWithdraw(_)
        | OpRef::SDPActive(_) => None,
    }
}

fn remove_spent_utxo(
    spent_id: &NoteId,
    utxos: &mut rpds::HashTrieMapSync<NoteId, Utxo>,
    pk_index: &mut rpds::HashTrieMapSync<ZkPublicKey, rpds::HashTrieSetSync<NoteId>>,
) {
    let Some(utxo) = utxos.get(spent_id) else {
        return;
    };

    let pk = utxo.note.pk;
    utxos.remove_mut(spent_id);

    let Some(note_set) = pk_index.get(&pk) else {
        return;
    };

    let updated_set = note_set.remove(spent_id);
    if updated_set.is_empty() {
        pk_index.remove_mut(&pk);
    } else {
        pk_index.insert_mut(pk, updated_set);
    }
}

#[derive(Clone)]
pub struct Wallet<KeyId, VoucherId> {
    known_keys: HashMap<ZkPublicKey, KeyId>,
    known_vouchers: Vouchers<VoucherId>,
    wallet_states: BTreeMap<HeaderId, WalletState>,
}

impl<KeyId, VoucherId> Wallet<KeyId, VoucherId>
where
    VoucherId: Debug,
{
    /// Initialize [`Wallet`] from a given [`LedgerState`] at LIB.
    ///
    /// It initializes empty Merkle paths for all known vouchers,
    /// which will be updated as new blocks are applied.
    pub fn from_lib_ledger_state(
        known_keys: impl IntoIterator<Item = (ZkPublicKey, KeyId)>,
        known_vouchers: Vouchers<VoucherId>,
        lib: HeaderId,
        ledger: &LedgerState,
    ) -> Self {
        let known_keys = known_keys.into_iter().collect();
        let wallet_state = WalletState::from_ledger(&known_keys, ledger);
        Self::at_lib(known_keys, known_vouchers, lib, wallet_state)
    }

    /// Initialize [`Wallet`] from a given [`LedgerState`] at LIB, for a
    /// wallet that already tracks vouchers.
    ///
    /// The notes are those the ledger state holds for the known keys. The
    /// vouchers are tracked from `voucher_state`: a ledger state does not
    /// hold their Merkle paths.
    pub fn from_lib_ledger_and_voucher_state(
        known_keys: impl IntoIterator<Item = (ZkPublicKey, KeyId)>,
        known_vouchers: Vouchers<VoucherId>,
        lib: HeaderId,
        ledger: &LedgerState,
        voucher_state: VoucherState,
    ) -> Self {
        let known_keys = known_keys.into_iter().collect();
        let wallet_state =
            WalletState::from_ledger_and_vouchers(&known_keys, ledger, voucher_state);
        Self::at_lib(known_keys, known_vouchers, lib, wallet_state)
    }

    fn at_lib(
        known_keys: HashMap<ZkPublicKey, KeyId>,
        known_vouchers: Vouchers<VoucherId>,
        lib: HeaderId,
        wallet_state: WalletState,
    ) -> Self {
        info!(
            target: LOG_TARGET,
            ?lib,
            n_known_keys = known_keys.len(),
            n_known_vouchers = known_vouchers.count(),
            n_all_vouchers = wallet_state.vouchers.tree.len(),
            n_voucher_paths = wallet_state.vouchers.paths.size(),
            "initializing wallet with LIB ledger state"
        );

        Self {
            known_keys,
            known_vouchers,
            wallet_states: [(lib, wallet_state)].into(),
        }
    }

    /// Initialize [`Wallet`] from a given [`WalletState`] at LIB
    /// (e.g., restored from persisted state).
    ///
    /// Tracking of Merkle paths  for known vouchers starts from the paths
    /// stored in the [`WalletState`]. Persisted Merkle paths are globally
    /// bounded during deserialization. Compatibility with the production
    /// MMR height is validated when active paths are updated, and `PoC`
    /// compatibility is validated during witness construction.
    pub fn from_lib_wallet_state(
        known_keys: impl IntoIterator<Item = (ZkPublicKey, KeyId)>,
        known_vouchers: Vouchers<VoucherId>,
        lib: HeaderId,
        wallet_state: WalletState,
    ) -> Self {
        let known_keys = known_keys.into_iter().collect::<HashMap<_, _>>();

        info!(
            target: LOG_TARGET,
            ?lib,
            n_known_keys = known_keys.len(),
            n_known_vouchers = known_vouchers.count(),
            n_all_vouchers = wallet_state.vouchers.tree.len(),
            n_voucher_paths = wallet_state.vouchers.paths.size(),
            n_snapshotted_voucher_paths = wallet_state.vouchers.paths_snapshot.size(),
            "initializing wallet with LIB wallet state"
        );

        Self {
            known_keys,
            known_vouchers,
            wallet_states: [(lib, wallet_state)].into(),
        }
    }

    #[must_use]
    pub const fn known_keys(&self) -> &HashMap<ZkPublicKey, KeyId> {
        &self.known_keys
    }

    pub fn add_known_voucher(&mut self, cm: VoucherCm, nf: VoucherNullifier, id: VoucherId) {
        self.known_vouchers.insert(cm, nf, id);
    }

    #[must_use]
    pub fn get_voucher_by_nullifier(&self, nf: &VoucherNullifier) -> Option<&VoucherId> {
        self.known_vouchers.get_by_nullifier(nf)
    }

    pub fn voucher_commitments_and_nullifiers(&self) -> impl Iterator<Item = Voucher> + '_ {
        self.known_vouchers.commitments_and_nullifiers()
    }

    #[must_use]
    pub const fn vouchers(&self) -> &Vouchers<VoucherId> {
        &self.known_vouchers
    }

    #[must_use]
    pub fn has_processed_block(&self, block_id: HeaderId) -> bool {
        self.wallet_states.contains_key(&block_id)
    }

    pub fn apply_block(&mut self, block: &WalletBlock) -> Result<(), WalletError> {
        if self.wallet_states.contains_key(&block.id) {
            // Already processed this block
            return Ok(());
        }

        let block_wallet_state = self.wallet_state_at(block.parent)?.apply_block(
            &self.known_keys,
            &self.known_vouchers,
            block,
        )?;
        self.wallet_states.insert(block.id, block_wallet_state);
        Ok(())
    }

    /// Get the snapshotted Merkle path for a voucher.
    pub fn voucher_path_snapshot(
        &self,
        tip: HeaderId,
        cm: &VoucherCm,
    ) -> Result<Option<MerklePath>, WalletError> {
        Ok(self
            .wallet_state_at(tip)?
            .vouchers
            .paths_snapshot
            .get(cm)
            .cloned())
    }

    /// Get the Merkle path for a voucher that is not yet snapshotted
    /// (only for testing)
    #[cfg(test)]
    fn voucher_path(
        &self,
        tip: HeaderId,
        cm: &VoucherCm,
    ) -> Result<Option<MerklePath>, WalletError> {
        let state = self.wallet_state_at(tip)?;
        let Some(mut path) = state.vouchers.paths.get(cm).cloned() else {
            return Ok(None);
        };
        state.vouchers.tree.refresh_path(&mut path)?;
        Ok(Some(path))
    }

    pub fn balance(
        &self,
        tip: HeaderId,
        pk: ZkPublicKey,
    ) -> Result<Option<WalletBalance>, WalletError> {
        Ok(self.wallet_state_at(tip)?.balance(pk))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "thin passthrough to `WalletState::fund_tx` plus the tip"
    )]
    pub fn fund_tx(
        &self,
        tip: HeaderId,
        tx_builder: &MantleTxBuilder,
        change_pk: ZkPublicKey,
        funding_pks: impl IntoIterator<Item = impl Borrow<ZkPublicKey>>,
        context: &OpsContext,
        excluded_notes: &HashSet<NoteId>,
        priority_fee_percent: u64,
    ) -> Result<MantleTxBuilder, WalletError> {
        self.wallet_state_at(tip)?.fund_tx(
            tx_builder,
            change_pk,
            funding_pks,
            context,
            excluded_notes,
            priority_fee_percent,
        )
    }

    pub fn wallet_state_at(&self, tip: HeaderId) -> Result<WalletState, WalletError> {
        self.wallet_states
            .get(&tip)
            .cloned()
            .ok_or(WalletError::UnknownBlock(tip))
    }

    /// Prune wallet states for blocks that have been pruned from the chain.
    ///
    /// This removes wallet states for blocks that are no longer part of the
    /// chain after LIB advancement. Both stale blocks (from abandoned
    /// forks) and immutable blocks (before the new LIB) are removed.
    pub fn prune_states(&mut self, pruned_blocks: impl IntoIterator<Item = HeaderId>) {
        let mut removed_count = 0;

        for block_id in pruned_blocks {
            if self.wallet_states.remove(&block_id).is_some() {
                removed_count += 1;
            }
        }

        if removed_count > 0 {
            tracing::trace!(
                target: LOG_TARGET,
                removed_states = removed_count,
                remaining_states = self.wallet_states.len(),
                "Pruned wallet states for pruned blocks"
            );
        }
    }

    pub fn prune_vouchers(
        &mut self,
        immutable_transactions: impl IntoIterator<Item = VoucherNullifier>,
    ) {
        for voucher_nullifier in immutable_transactions {
            if let Some(id) = self.known_vouchers.remove_by_nullifier(&voucher_nullifier) {
                tracing::trace!(target: LOG_TARGET, "Pruned voucher {:?} from wallet", id);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletBalance {
    pub balance: Value,
    pub notes: HashMap<NoteId, Value>,
}

#[cfg(test)]
mod tests {
    use std::{
        iter::empty,
        num::{NonZero, NonZeroU32, NonZeroU64},
        sync::Arc,
        time::Duration,
    };

    use lb_core::{
        crypto::ZkDigest as _,
        era::{AcceptedForkDigests, ForkDigest},
        mantle::{
            Note, Op, OpProof, SignedOps,
            channel::Channels,
            gas::{Gas, GasProfile},
            ledger::{BoundedInputs, Inputs, Outputs},
            ops::channel::{
                ChannelId, MsgId,
                deposit::Metadata,
                inscribe::{Inscription, InscriptionOp},
            },
            traits::Hashable as _,
            transactions::{GasPrices, OpProofs, Ops, TxList, tx_list::ops::OpsGasContext},
        },
        proofs::leader_proof::{Groth16LeaderProof, LeaderPrivate, LeaderPublic},
        sdp::{MinStake, ServiceParameters, ServiceType},
    };
    use lb_cryptarchia_engine::{EpochConfig, Slot};
    use lb_groth16::{CompressedGroth16Proof, Field as _, Fr};
    use lb_key_management_system_keys::keys::{
        Ed25519Key, Ed25519Signature, UnsecuredZkKey, ZkSignature,
    };
    use lb_ledger::{
        ConsensusExcludedKeys,
        config::{BlendPoWConfig, EraScheduledConfig, ModulusShift, PoWConfig, RewardPoWConfig},
        mantle::sdp::{ServiceRewardsParameters, rewards},
    };
    use lb_pol::LotteryConstants;
    use lb_time::era::{EraEntriesAfterGenesis, EraSchedule, EraTiming};
    use lb_utils::math::{NonNegativeRatio, PositiveRatio, ProperFraction};
    use lb_utxotree::UtxoTree;
    use num_bigint::BigUint;
    use rpds::HashTrieSetSync;
    use time::OffsetDateTime;

    use super::*;

    const FORK_DIGEST: ForkDigest = ForkDigest::new([0x11; 32]);
    /// The costs of the deployments' current gas profile.
    const GAS_PROFILE: GasProfile = GasProfile {
        transfer: Gas::new(590),
        channel_config: Gas::new(56),
        channel_inscribe: Gas::new(56),
        channel_deposit: Gas::new(590),
        channel_withdraw: Gas::new(56),
        channel_transfer: Gas::new(56),
        sdp_declare: Gas::new(646),
        sdp_withdraw: Gas::new(590),
        sdp_active: Gas::new(590),
        leader_claim: Gas::new(580),
        claim_pow_reward: Gas::new(1),
    };

    fn pk(v: u64) -> ZkPublicKey {
        ZkPublicKey::from(BigUint::from(v))
    }

    fn tx_hash(v: u8) -> Hash {
        [v; 32]
    }

    fn voucher(key_id: u64, idx: u64) -> (VoucherCm, VoucherNullifier) {
        let secret =
            ZkHasher::digest(&[BigUint::from(key_id).into(), BigUint::from(idx).into()]).into();
        (
            VoucherCm::from_secret(secret),
            VoucherNullifier::from_secret(secret),
        )
    }

    type TestVoucherId = (u64, u64);

    /// A wallet built from a ledger state and the vouchers another wallet
    /// tracks holds the notes of its own keys, and that wallet's voucher
    /// paths.
    #[test]
    fn a_wallet_built_from_a_ledger_and_a_voucher_state_keeps_the_voucher_paths() {
        let alice = pk(1);
        let bob = pk(2);
        let (voucher_cm, voucher_nf) = voucher(100, 0);
        let genesis = HeaderId::from([0; 32]);
        let ledger = LedgerState::from_utxos(
            [
                Utxo::new(tx_hash(0), 0, Note::new(100, alice)),
                Utxo::new(tx_hash(0), 1, Note::new(20, bob)),
            ],
            &ledger_config(),
            0,
            &ConsensusExcludedKeys::empty(),
        );

        // A wallet with Alice's key, at a block that carries one of its
        // vouchers and leaves the notes as they were.
        let mut tracking = Wallet::<_, TestVoucherId>::from_lib_ledger_state(
            [(alice, 1u64)],
            Vouchers::new([(voucher_cm, voucher_nf, (100, 0))]),
            genesis,
            &ledger,
        );
        let lib = HeaderId::from([1; 32]);
        tracking
            .apply_block(&WalletBlock {
                id: lib,
                parent: genesis,
                epoch: 0.into(),
                voucher_cm,
                header_ops: vec![],
                txs: BlockTransactions::empty(),
            })
            .unwrap();
        let tracked = tracking.wallet_state_at(lib).unwrap();
        assert!(tracked.vouchers.paths.contains_key(&voucher_cm));

        // Built with Bob's key in place of Alice's.
        let wallet = Wallet::<_, TestVoucherId>::from_lib_ledger_and_voucher_state(
            [(bob, 2u64)],
            Vouchers::new([(voucher_cm, voucher_nf, (100, 0))]),
            lib,
            &ledger,
            tracked.vouchers.clone(),
        );
        let built = wallet.wallet_state_at(lib).unwrap();
        assert_eq!(built.utxos_owned_by_pks([alice]).len(), 0);
        assert_eq!(built.utxos_owned_by_pks([bob]).len(), 1);
        assert_eq!(built.utxos.size(), 1);
        assert_eq!(built.vouchers.tree.len(), tracked.vouchers.tree.len());
        assert!(built.vouchers.paths.contains_key(&voucher_cm));
        // It holds the state of that block alone.
        assert!(!wallet.has_processed_block(genesis));
    }

    #[test]
    fn test_initialization() {
        let alice = pk(1);
        let bob = pk(2);
        let (voucher_master_key, voucher_index) = (100, 0);
        let (voucher_cm, voucher_nf) = voucher(voucher_master_key, voucher_index);

        let genesis = HeaderId::from([0; 32]);

        let ledger = LedgerState::from_utxos(
            [
                Utxo::new(tx_hash(0), 0, Note::new(100, alice)),
                Utxo::new(tx_hash(0), 1, Note::new(20, bob)),
                Utxo::new(tx_hash(0), 2, Note::new(4, alice)),
            ],
            &ledger_config(),
            0,
            &ConsensusExcludedKeys::empty(),
        );

        let wallet = Wallet::<_, TestVoucherId>::from_lib_ledger_state(
            empty::<(ZkPublicKey, u64)>(),
            Vouchers::default(),
            genesis,
            &ledger,
        );
        assert_eq!(wallet.balance(genesis, alice).unwrap(), None);
        assert_eq!(wallet.balance(genesis, bob).unwrap(), None);
        assert!(wallet.vouchers().get(&voucher_cm).is_none());

        let wallet = Wallet::from_lib_ledger_state(
            [(alice, 1)],
            Vouchers::new([(voucher_cm, voucher_nf, (voucher_master_key, voucher_index))]),
            genesis,
            &ledger,
        );
        assert_eq!(
            wallet.balance(genesis, alice).unwrap().unwrap().balance,
            104
        );
        assert_eq!(wallet.balance(genesis, bob).unwrap(), None);
        assert_eq!(
            wallet.vouchers().get(&voucher_cm),
            Some(&(voucher_master_key, voucher_index))
        );

        let wallet = Wallet::<_, TestVoucherId>::from_lib_ledger_state(
            [(bob, 2)],
            Vouchers::default(),
            genesis,
            &ledger,
        );
        assert_eq!(wallet.balance(genesis, alice).unwrap(), None);
        assert_eq!(wallet.balance(genesis, bob).unwrap().unwrap().balance, 20);

        let wallet = Wallet::<_, TestVoucherId>::from_lib_ledger_state(
            [(alice, 1), (bob, 2)],
            Vouchers::default(),
            genesis,
            &ledger,
        );
        assert_eq!(
            wallet.balance(genesis, alice).unwrap().unwrap().balance,
            104
        );
        assert_eq!(wallet.balance(genesis, bob).unwrap().unwrap().balance, 20);
    }

    #[test]
    fn test_recovered_malformed_voucher_path_fails_cleanly_on_append() {
        let genesis = HeaderId::from([0; 32]);
        let (voucher_cm, voucher_nf) = voucher(1, 0);
        let mut state = WalletState::from_ledger(
            &HashMap::<ZkPublicKey, u64>::new(),
            &LedgerState::from_utxos([], &ledger_config(), 0, &ConsensusExcludedKeys::empty()),
        );
        state.vouchers.tree = MerkleMountainRange::new().push(voucher_cm).unwrap();
        state.vouchers.paths = rpds::HashTrieMapSync::new_sync()
            .insert(voucher_cm, MerklePath::try_new(0, vec![]).unwrap());
        state.vouchers.paths_snapshot = state.vouchers.paths.clone();
        let state: WalletState =
            bincode::deserialize(&bincode::serialize(&state).unwrap()).unwrap();

        let mut wallet = Wallet::<u64, TestVoucherId>::from_lib_wallet_state(
            [],
            Vouchers::new([(voucher_cm, voucher_nf, (1, 0))]),
            genesis,
            state,
        );
        assert_eq!(
            wallet
                .voucher_path_snapshot(genesis, &voucher_cm)
                .unwrap()
                .unwrap()
                .siblings()
                .len(),
            0
        );
        let next_block = WalletBlock {
            id: HeaderId::from([1; 32]),
            parent: genesis,
            epoch: 0.into(),
            voucher_cm: voucher(2, 0).0,
            header_ops: vec![],
            txs: BlockTransactions::empty(),
        };

        assert!(matches!(
            wallet.apply_block(&next_block),
            Err(WalletError::InvalidVoucherPath(
                lb_mmr::MerklePathError::InvalidSiblingCount {
                    expected: 32,
                    actual: 0,
                }
            ))
        ));
        assert!(!wallet.has_processed_block(next_block.id));
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "Test function.")]
    fn test_sync() {
        let alice = pk(1);
        let bob = pk(2);

        let genesis = HeaderId::from([0; 32]);

        let genesis_ledger =
            LedgerState::from_utxos([], &ledger_config(), 0, &ConsensusExcludedKeys::empty());

        let (v1_cm, v1_nf) = voucher(1, 0);
        let (v2_cm, v2_nf) = voucher(1, 1);
        let (v3_cm, _v3_nf) = voucher(2, 0);

        let mut wallet = Wallet::<_, TestVoucherId>::from_lib_ledger_state(
            [(alice, 1), (bob, 2)],
            Vouchers::new([(v1_cm, v1_nf, (1, 0)), (v2_cm, v2_nf, (1, 1))]),
            genesis,
            &genesis_ledger,
        );

        // Block 1 (epoch 1)
        // - alice is minted 104 NMO in two notes (100 NMO and 4 NMO)
        // - voucher v1 is ours -> should be tracked
        let transfer1 = TransferOp {
            inputs: Inputs::empty(),
            outputs: Outputs::new([Note::new(100, alice), Note::new(4, alice)]),
        };
        // immediately lock the 2nd note from `transfer1`
        let service_note = transfer1.outputs.utxo_by_index(1, &transfer1).unwrap().id();

        let block_1 = WalletBlock {
            id: HeaderId::from([1; 32]),
            parent: genesis,
            epoch: 1.into(),
            voucher_cm: v1_cm,
            // Unknown unlocked note that will be ignored.
            header_ops: vec![HeaderOp::Unlock(NoteId::from(Fr::ONE))],
            txs: BlockTransactions::try_new(
                vec![WalletTx {
                    ops: [
                        WalletOp::Transfer(transfer1.clone()),
                        WalletOp::Lock(service_note),
                    ]
                    .into(),
                }],
                u16::MAX,
            )
            .unwrap(),
        };

        wallet.apply_block(&block_1).unwrap();
        assert_service_notes(&wallet, block_1.id, [service_note]);
        // v1 is tracked but not yet claimable (no epoch transition yet)
        assert_tracked_but_not_snapshotted_voucher(&wallet, block_1.id, &v1_cm);

        // Block 2 (epoch 2) -- epoch transition snapshots v1's path as
        // claimable
        //  - alice spends 100 NMO utxo, sending 20 NMO to bob and 80 to herself
        // - voucher v2 is ours -> should be tracked
        let alice_100_nmo_utxo = transfer1.outputs.utxo_by_index(0, &transfer1).unwrap();
        let transfer2 = TransferOp {
            inputs: BoundedInputs::from(alice_100_nmo_utxo.id()).into(),
            outputs: Outputs::new([Note::new(20, bob), Note::new(80, alice)]),
        };

        let block_2 = WalletBlock {
            id: HeaderId::from([2; 32]),
            parent: block_1.id,
            epoch: 2.into(),
            voucher_cm: v2_cm,
            // Unlock the previously locked note
            header_ops: vec![HeaderOp::Unlock(service_note)],
            txs: BlockTransactions::try_new(
                vec![WalletTx {
                    ops: [
                        WalletOp::Transfer(transfer2.clone()),
                        // Unknown service note that will be ignored
                        WalletOp::Lock(NoteId::from(Fr::ONE)),
                    ]
                    .into(),
                }],
                u16::MAX,
            )
            .unwrap(),
        };
        wallet.apply_block(&block_2).unwrap();
        assert_service_notes(&wallet, block_2.id, []);
        // v1 is now claimable after epoch transition
        assert_snapshotted_voucher(&wallet, block_2.id, &v1_cm);
        // v2 is ours, but not yet snapshotted
        assert_tracked_but_not_snapshotted_voucher(&wallet, block_2.id, &v2_cm);

        // Query the balance of for each pk at different points in the
        // blockchain
        assert_eq!(wallet.balance(genesis, alice).unwrap(), None);
        assert_eq!(wallet.balance(genesis, bob).unwrap(), None);

        assert_eq!(
            wallet.balance(block_1.id, alice).unwrap().unwrap().balance,
            104
        );
        assert_eq!(wallet.balance(block_1.id, bob).unwrap(), None);

        assert_eq!(
            wallet.balance(block_2.id, alice).unwrap().unwrap().balance,
            84
        );
        assert_eq!(
            wallet.balance(block_2.id, bob).unwrap().unwrap().balance,
            20
        );

        // Block 3 (still, epoch 2)
        // - alice deposits the 80 NMO note into a channel. The note stays in
        //   the wallet (still eligible for PoL) but is marked as a channel
        //   note.
        // - voucher v3 is not ours -> should not be tracked
        let alice_80_nmo_utxo = transfer2.outputs.utxo_by_index(1, &transfer2).unwrap();

        let deposit = DepositOp {
            channel_id: ChannelId::from([0u8; 32]),
            inputs: BoundedInputs::from(alice_80_nmo_utxo.id()).into(),
            metadata: Metadata::empty(),
        };
        let deposited = Utxo::new(deposit.op_id(), 0, alice_80_nmo_utxo.note);

        let block_3 = WalletBlock {
            id: HeaderId::from([3; 32]),
            parent: block_2.id,
            epoch: 2.into(),
            voucher_cm: v3_cm,
            header_ops: vec![],
            txs: BlockTransactions::try_new(
                vec![WalletTx {
                    ops: [
                        WalletOp::ChannelDeposit(deposit),
                        WalletOp::LeaderClaim(Utxo::new(tx_hash(9), 0, Note::new(38, alice))),
                    ]
                    .into(),
                }],
                u16::MAX,
            )
            .unwrap(),
        };
        wallet.apply_block(&block_3).unwrap();

        // The deposited note shouldn't be counted in the wallet's total balance
        assert_eq!(
            wallet.balance(block_3.id, alice).unwrap().unwrap().balance,
            42
        );
        assert_eq!(
            wallet.balance(block_3.id, bob).unwrap().unwrap().balance,
            20
        );
        // The deposit consumes the 80 NMO note and re-creates it as a channel
        // note under a new NoteId, still owned by Alice so it stays eligible
        // for PoL.
        let state = wallet.wallet_state_at(block_3.id).unwrap();
        assert!(!state.utxos.contains_key(&alice_80_nmo_utxo.id()));
        assert!(state.utxos.contains_key(&deposited.id()));
        assert!(state.channel_notes.contains(&deposited.id()));

        // v1 is still claimable
        assert_snapshotted_voucher(&wallet, block_3.id, &v1_cm);
        // v2 is still not snapshotted
        assert_tracked_but_not_snapshotted_voucher(&wallet, block_3.id, &v2_cm);
        // v3 is not ours, so not tracked at all
        assert_not_tracked_voucher(&wallet, block_3.id, &v3_cm);
    }

    /// Two transfers within a single transaction where the second consumes
    /// the first's change. After applying the block, the intermediate note
    /// must not appear in the wallet's UTXO set — only the final change
    /// note from the second transfer remains.
    #[test]
    fn test_apply_block_dependent_ops_within_tx() {
        let alice = pk(1);
        let bob = pk(2);
        let genesis = HeaderId::from([0; 32]);
        let genesis_ledger =
            LedgerState::from_utxos([], &ledger_config(), 0, &ConsensusExcludedKeys::empty());
        let (v_cm, _v_nf) = voucher(1, 0);

        let mut wallet = Wallet::<_, TestVoucherId>::from_lib_ledger_state(
            [(alice, 1), (bob, 2)],
            Vouchers::default(),
            genesis,
            &genesis_ledger,
        );

        // Op A: mint 100 NMO to alice.
        let transfer_a = TransferOp {
            inputs: Inputs::empty(),
            outputs: Outputs::new([Note::new(100, alice)]),
        };
        let intermediate = transfer_a
            .outputs
            .utxo_by_index(0, &transfer_a)
            .unwrap()
            .id();

        // Op B: spend the 100 NMO note created by op A; send 30 to bob,
        // 70 change back to alice.
        let transfer_b = TransferOp {
            inputs: BoundedInputs::from(intermediate).into(),
            outputs: Outputs::new([Note::new(30, bob), Note::new(70, alice)]),
        };

        let block = WalletBlock {
            id: HeaderId::from([1; 32]),
            parent: genesis,
            epoch: 1.into(),
            voucher_cm: v_cm,
            header_ops: vec![],
            txs: BlockTransactions::try_new(
                vec![WalletTx {
                    ops: [
                        WalletOp::Transfer(transfer_a),
                        WalletOp::Transfer(transfer_b),
                    ]
                    .into(),
                }],
                u16::MAX,
            )
            .unwrap(),
        };
        wallet.apply_block(&block).unwrap();

        let alice_balance = wallet.balance(block.id, alice).unwrap().unwrap();
        assert_eq!(alice_balance.balance, 70);
        assert!(!alice_balance.notes.contains_key(&intermediate));

        let bob_balance = wallet.balance(block.id, bob).unwrap().unwrap();
        assert_eq!(bob_balance.balance, 30);
    }

    /// Two transactions in the same block where the second consumes a
    /// note the first produced. The wallet must end up matching the ledger:
    /// only the final change is tracked.
    #[test]
    fn test_apply_block_dependent_ops_across_txs() {
        let alice = pk(1);
        let bob = pk(2);
        let genesis = HeaderId::from([0; 32]);
        let genesis_ledger =
            LedgerState::from_utxos([], &ledger_config(), 0, &ConsensusExcludedKeys::empty());
        let (v_cm, _v_nf) = voucher(1, 0);

        let mut wallet = Wallet::<_, TestVoucherId>::from_lib_ledger_state(
            [(alice, 1), (bob, 2)],
            Vouchers::default(),
            genesis,
            &genesis_ledger,
        );

        let transfer_a = TransferOp {
            inputs: Inputs::empty(),
            outputs: Outputs::new([Note::new(100, alice)]),
        };
        let intermediate = transfer_a
            .outputs
            .utxo_by_index(0, &transfer_a)
            .unwrap()
            .id();
        let transfer_b = TransferOp {
            inputs: BoundedInputs::from(intermediate).into(),
            outputs: Outputs::new([Note::new(30, bob), Note::new(70, alice)]),
        };

        let block = WalletBlock {
            id: HeaderId::from([1; 32]),
            parent: genesis,
            epoch: 1.into(),
            voucher_cm: v_cm,
            header_ops: vec![],
            txs: BlockTransactions::try_new(
                vec![
                    WalletTx {
                        ops: [WalletOp::Transfer(transfer_a)].into(),
                    },
                    WalletTx {
                        ops: [WalletOp::Transfer(transfer_b)].into(),
                    },
                ],
                u16::MAX,
            )
            .unwrap(),
        };
        wallet.apply_block(&block).unwrap();

        let alice_balance = wallet.balance(block.id, alice).unwrap().unwrap();
        assert_eq!(alice_balance.balance, 70);
        assert!(!alice_balance.notes.contains_key(&intermediate));

        let bob_balance = wallet.balance(block.id, bob).unwrap().unwrap();
        assert_eq!(bob_balance.balance, 30);
    }

    // TODO: support channel note tracking in wallet
    // #[test]
    // fn test_channel_withdraw_outputs_update_balance() {
    //     let alice = pk(1);
    //     let bob = pk(2);
    //     let genesis = HeaderId::from([0; 32]);
    //     let ledger = LedgerState::from_utxos([], &ledger_config());
    //     let (voucher_cm, _voucher_nf) = voucher(1, 0);
    //     let alice_withdraw_utxo = Utxo::new(tx_hash(1), 0, Note::new(42,
    // alice));     let bob_withdraw_utxo = Utxo::new(tx_hash(1), 1,
    // Note::new(7, bob));
    //
    //     let mut wallet = Wallet::<_, TestVoucherId>::from_lib_ledger_state(
    //         [(alice, 1)],
    //         Vouchers::default(),
    //         genesis,
    //         &ledger,
    //     );
    //
    //     let block = WalletBlock {
    //         id: HeaderId::from([1; 32]),
    //         parent: genesis,
    //         epoch: 1.into(),
    //         voucher_cm,
    //         header_ops: vec![],
    //         txs: vec![WalletTx {
    //             ops: vec![WalletOp::ChannelWithdraw(vec![
    //                 alice_withdraw_utxo,
    //                 bob_withdraw_utxo,
    //             ])],
    //         }],
    //     };
    //
    //     wallet.apply_block(&block).unwrap();
    //
    //     assert_eq!(
    //         wallet.balance(block.id, alice).unwrap().unwrap().balance,
    //         42
    //     );
    //     assert_eq!(wallet.balance(block.id, bob).unwrap(), None);
    // }

    #[test]
    fn test_sdp_reward_credits_owned_provider() {
        let alice = pk(1);
        let bob = pk(2);
        let genesis = HeaderId::from([0; 32]);
        let ledger =
            LedgerState::from_utxos([], &ledger_config(), 0, &ConsensusExcludedKeys::empty());
        let (voucher_cm, _voucher_nf) = voucher(1, 0);

        // A wallet that only knows alice's key.
        let mut wallet = Wallet::<_, TestVoucherId>::from_lib_ledger_state(
            [(alice, 1)],
            Vouchers::default(),
            genesis,
            &ledger,
        );

        // Two reward UTXOs — one to alice (owned), one to bob (unknown).
        let alice_reward = Utxo::new(tx_hash(1), 0, Note::new(100, alice));
        let bob_reward = Utxo::new(tx_hash(1), 1, Note::new(50, bob));

        let block = WalletBlock {
            id: HeaderId::from([1; 32]),
            parent: genesis,
            epoch: 1.into(),
            voucher_cm,
            header_ops: vec![
                HeaderOp::SdpReward(alice_reward),
                HeaderOp::SdpReward(bob_reward),
            ],
            txs: BlockTransactions::empty(),
        };

        wallet.apply_block(&block).unwrap();

        assert_eq!(
            wallet.balance(block.id, alice).unwrap().unwrap().balance,
            100,
            "alice's reward UTXO must be credited to her balance",
        );
        assert_eq!(
            wallet.balance(block.id, bob).unwrap(),
            None,
            "bob's key is unknown to this wallet; his reward must be ignored",
        );
    }

    #[test]
    fn test_fund_tx_with_change() {
        let alice = pk(1);
        let utxo1 = Utxo::new(tx_hash(0), 0, Note::new(5000, alice));
        let utxo2 = Utxo::new(tx_hash(0), 1, Note::new(5000, alice));
        let ledger_state = LedgerState::from_utxos(
            [utxo1, utxo2],
            &ledger_config(),
            0,
            &ConsensusExcludedKeys::empty(),
        );

        let mut wallet_state =
            WalletState::from_ledger(&HashMap::from_iter([(alice, 1)]), &ledger_state);
        // Lock `utxo1` deliberately to ensure that `fund_tx` excludes service
        // notes
        wallet_state.service_notes = wallet_state.service_notes.insert(utxo1.id());

        let context = OpsContext {
            gas_context: OpsGasContext::from_channels(
                &Channels::default(),
                GasPrices::new(1, 1),
                GAS_PROFILE,
            ),
            leader_reward_amount: 0,
        };
        let tx_builder = MantleTxBuilder::new();

        // Fund the transaction
        let funded_tx_builder = wallet_state
            .fund_tx(&tx_builder, alice, [alice], &context, &HashSet::new(), 0)
            .unwrap();

        assert_eq!(
            826,
            funded_tx_builder
                .minimum_gas_cost(&context)
                .unwrap()
                .into_inner()
        );
        assert_eq!(826, funded_tx_builder.net_balance());
        assert_eq!(
            0,
            funded_tx_builder
                .funding_delta_with_priority_fee(&context, 0)
                .unwrap()
        );

        let funded_tx = funded_tx_builder.build(FORK_DIGEST).unwrap();

        if let Some(Op::Transfer(transfer_op)) = funded_tx.last() {
            // ensure alices utxo was used to pay the fee
            assert_eq!(transfer_op.inputs, BoundedInputs::from(utxo2.id()).into());
            // ensure change was returned to alice
            assert_eq!(
                transfer_op.outputs,
                Outputs::new([Note {
                    value: 4174,
                    pk: alice,
                }])
            );
        } else {
            panic!("last op must be a transfer")
        }
    }

    #[test]
    fn test_fund_tx_with_priority_fee_percentage() {
        let alice = pk(1);
        let utxo = Utxo::new(tx_hash(0), 0, Note::new(5000, alice));
        let ledger_state =
            LedgerState::from_utxos([utxo], &ledger_config(), 0, &ConsensusExcludedKeys::empty());
        let wallet_state =
            WalletState::from_ledger(&HashMap::from_iter([(alice, 1)]), &ledger_state);

        let context = OpsContext {
            gas_context: OpsGasContext::from_channels(
                &Channels::default(),
                GasPrices::new(1, 1),
                GAS_PROFILE,
            ),
            leader_reward_amount: 0,
        };
        let tx_builder = MantleTxBuilder::new();
        let priority_fee_percent = 12;
        let mandatory_fee_without_change = tx_builder
            .clone()
            .add_ledger_input(Utxo::new(tx_hash(1), 0, Note::new(0, alice)))
            .unwrap()
            .minimum_gas_cost(&context)
            .unwrap()
            .into_inner();

        let funded_tx_builder = wallet_state
            .fund_tx(
                &tx_builder,
                alice,
                [alice],
                &context,
                &HashSet::new(),
                priority_fee_percent,
            )
            .unwrap();

        // The final mandatory fee includes the change output, and the tip is
        // the rounded-up percentage of that final fee.
        let mandatory_fee = funded_tx_builder
            .minimum_gas_cost(&context)
            .unwrap()
            .into_inner();
        assert_eq!(mandatory_fee_without_change, 786);
        assert_eq!(mandatory_fee, 826);
        let priority_fee_amount = (mandatory_fee * priority_fee_percent).div_ceil(100);
        assert_eq!(
            i128::from(mandatory_fee + priority_fee_amount),
            funded_tx_builder.net_balance()
        );
        assert_eq!(
            0,
            funded_tx_builder
                .funding_delta_with_priority_fee(&context, priority_fee_percent)
                .unwrap()
        );

        // The change output shrank by the mandatory fee and percentage tip.
        let funded_tx = funded_tx_builder.build(FORK_DIGEST).unwrap();
        if let Some(Op::Transfer(transfer_op)) = funded_tx.last() {
            assert_eq!(
                transfer_op.outputs,
                Outputs::new([Note {
                    value: 5000 - mandatory_fee - priority_fee_amount,
                    pk: alice,
                }])
            );
        } else {
            panic!("last op must be a transfer")
        }
    }

    #[test]
    fn test_fund_tx_no_fee_adds_no_input() {
        let alice = pk(1);
        // The wallet has a spendable note available...
        let utxo = Utxo::new(tx_hash(0), 0, Note::new(5000, alice));
        let ledger_state =
            LedgerState::from_utxos([utxo], &ledger_config(), 0, &ConsensusExcludedKeys::empty());
        let wallet_state =
            WalletState::from_ledger(&HashMap::from_iter([(alice, 1)]), &ledger_state);

        // ...but with zero gas prices a transfer-less transaction owes no fee,
        // so it needs no funding at all.
        let context = OpsContext {
            gas_context: OpsGasContext::from_channels(
                &Channels::default(),
                GasPrices::new(0, 0),
                GAS_PROFILE,
            ),
            leader_reward_amount: 0,
        };
        let mut tx_builder = MantleTxBuilder::new();

        let signing_key = Ed25519Key::from_bytes(&[1; 32]);
        tx_builder = tx_builder
            .push_op(Op::ChannelInscribe(InscriptionOp {
                channel_id: ChannelId::from([0xAA; 32]),
                inscription: Inscription::new_unchecked(vec![0xAB; 8]),
                parent: MsgId::from([0xBB; 32]),
                signer: signing_key.public_key().into_unverified(),
            }))
            .unwrap();

        assert_eq!(0, tx_builder.funding_delta(&context).unwrap());

        let funded_tx_builder = wallet_state
            .fund_tx(&tx_builder, alice, [alice], &context, &HashSet::new(), 0)
            .unwrap();

        // No input was pulled in (an added input would push the net balance to
        // 5000) and therefore no change note was added.
        assert_eq!(0, funded_tx_builder.net_balance());

        // The empty transfer is dropped, so the built tx carries no transfer
        // op.
        let funded_tx = funded_tx_builder.build(FORK_DIGEST).unwrap();
        assert!(
            !funded_tx.iter().any(|op| matches!(op, Op::Transfer(_))),
            "a fee-less transaction must not contain a transfer op"
        );
    }

    #[test]
    fn test_fund_tx_insufficient_funds() {
        let alice = pk(1);
        let ledger_state = LedgerState::from_utxos(
            [
                Utxo::new(tx_hash(0), 0, Note::new(100, alice)),
                Utxo::new(tx_hash(0), 1, Note::new(100, alice)),
                Utxo::new(tx_hash(0), 2, Note::new(100, alice)),
                Utxo::new(tx_hash(0), 3, Note::new(100, alice)),
            ],
            &ledger_config(),
            0,
            &ConsensusExcludedKeys::empty(),
        );

        let context = OpsContext {
            gas_context: OpsGasContext::from_channels(
                ledger_state.mantle_ledger().channels(),
                GasPrices::new(1, 1),
                GAS_PROFILE,
            ),
            leader_reward_amount: ledger_state.mantle_ledger().leader_reward_amount(),
        };

        let wallet_state =
            WalletState::from_ledger(&HashMap::from_iter([(alice, 1)]), &ledger_state);
        let mut tx_builder = MantleTxBuilder::new();

        // Add a costly inscription
        let signing_key = Ed25519Key::from_bytes(&[1; 32]);
        let inscription = Op::ChannelInscribe(InscriptionOp {
            channel_id: ChannelId::from([0xAA; 32]),
            inscription: Inscription::new_unchecked(vec![0xAB; 1000]),
            parent: MsgId::from([0xBB; 32]),
            signer: signing_key.public_key().into_unverified(),
        });

        tx_builder = tx_builder.push_op(inscription).unwrap();

        // Fund the transaction
        let fund_attempt =
            wallet_state.fund_tx(&tx_builder, alice, [alice], &context, &HashSet::new(), 0);

        assert_eq!(
            fund_attempt.unwrap_err(),
            WalletError::InsufficientFunds { available: 400 }
        );
    }

    /// A payment that takes more notes than fit in one transfer, as a wallet
    /// holding many small mining rewards needs, is funded by several transfers
    /// that the ledger accepts as one transaction.
    #[test]
    fn test_fund_tx_consolidates_notes_that_do_not_fit_in_one_transfer() {
        let alice_sk = UnsecuredZkKey::from(BigUint::from(1u8));
        let alice = alice_sk.to_public_key();
        let bob = pk(2);
        let utxos: Vec<_> = (0..300)
            .map(|i| Utxo::new(tx_hash(0), i, Note::new(1_000, alice)))
            .collect();
        let config = ledger_config();
        let ledger_state =
            LedgerState::from_utxos(utxos, &config, 0, &ConsensusExcludedKeys::empty());
        let context = ledger_state.tx_context(GAS_PROFILE);
        let wallet_state =
            WalletState::from_ledger(&HashMap::from_iter([(alice, 1)]), &ledger_state);

        let payment = Note::new(260_500, bob);
        let funded = wallet_state
            .fund_tx(
                &MantleTxBuilder::new().add_ledger_output(payment).unwrap(),
                alice,
                [alice],
                &context,
                &HashSet::new(),
                0,
            )
            .unwrap();
        assert!(funded.ledger_inputs().len() > 260);
        assert_eq!(funded.funding_delta(&context).unwrap(), 0);

        // Only the last transfer has outputs: the payment and the change.
        let tx = funded.clone().build(FORK_DIGEST).unwrap();
        let transfers: Vec<_> = tx
            .iter()
            .map(|op| match op {
                Op::Transfer(transfer) => transfer,
                op => panic!("unexpected op {op:?}"),
            })
            .collect();
        let (last, full) = transfers.split_last().unwrap();
        assert!(full.iter().all(|transfer| transfer.outputs.is_empty()));
        assert_eq!(last.outputs.iter().next(), Some(&payment));
        assert_eq!(last.outputs.len(), 2);

        let proofs = funded.ledger_inputs_by_transfer().map(|inputs| {
            let keys = vec![alice_sk.clone(); inputs.len()];
            OpProof::ZkSig(UnsecuredZkKey::multi_sign(&keys, &tx.hash().to_fr()).unwrap())
        });
        let proofs = OpProofs::try_from_iter(proofs).unwrap();
        let signed_tx = SignedOps::from_parts(tx, proofs)
            .unwrap()
            .preverify()
            .unwrap();
        let (_, _, _, deferred_proofs) = ledger_state
            .try_apply_transaction::<_, HeaderId>(&single_era(&config), &signed_tx)
            .unwrap();
        deferred_proofs.verify().unwrap();
    }

    #[test]
    fn test_fund_tx_zero_funds() {
        let alice = pk(1);
        let ledger_state =
            LedgerState::from_utxos([], &ledger_config(), 0, &ConsensusExcludedKeys::empty());

        let wallet_state =
            WalletState::from_ledger(&HashMap::from_iter([(alice, 1)]), &ledger_state);

        // Use non-zero gas prices so the transaction actually owes a fee and
        // therefore needs funding.
        let context = OpsContext {
            gas_context: OpsGasContext::from_channels(
                &Channels::default(),
                GasPrices::new(1, 1),
                GAS_PROFILE,
            ),
            leader_reward_amount: 0,
        };
        let tx_builder = MantleTxBuilder::new();

        // Fund the transaction
        let fund_attempt =
            wallet_state.fund_tx(&tx_builder, alice, [alice], &context, &HashSet::new(), 0);

        assert_eq!(
            fund_attempt.unwrap_err(),
            WalletError::InsufficientFunds { available: 0 }
        );
    }

    #[test]
    fn test_fund_tx_all_service_notes() {
        let alice = pk(1);
        let utxo = Utxo::new(tx_hash(0), 0, Note::new(5000, alice));
        let ledger_state =
            LedgerState::from_utxos([utxo], &ledger_config(), 0, &ConsensusExcludedKeys::empty());

        let mut wallet_state =
            WalletState::from_ledger(&HashMap::from_iter([(alice, 1)]), &ledger_state);
        // Lock `utxo` deliberately to ensure that `fund_tx` excludes service
        // notes
        wallet_state.service_notes = wallet_state.service_notes.insert(utxo.id());

        // Use non-zero gas prices so the transaction actually owes a fee and
        // therefore needs funding.
        let context = OpsContext {
            gas_context: OpsGasContext::from_channels(
                &Channels::default(),
                GasPrices::new(1, 1),
                GAS_PROFILE,
            ),
            leader_reward_amount: 0,
        };
        let tx_builder = MantleTxBuilder::new();

        // Fund the transaction
        let fund_attempt =
            wallet_state.fund_tx(&tx_builder, alice, [alice], &context, &HashSet::new(), 0);

        assert_eq!(
            fund_attempt.unwrap_err(),
            WalletError::InsufficientFunds { available: 0 }
        );
    }

    #[test]
    fn test_fund_tx_respects_pk_list() {
        let alice = pk(1);
        let bob = pk(2);
        let ledger_state = LedgerState::from_utxos(
            [Utxo::new(tx_hash(0), 0, Note::new(1_000_000, bob))],
            &ledger_config(),
            0,
            &ConsensusExcludedKeys::empty(),
        );

        let wallet_state =
            WalletState::from_ledger(&HashMap::from_iter([(alice, 1), (bob, 2)]), &ledger_state);

        // Use non-zero gas prices so the transaction actually owes a fee and
        // therefore needs funding.
        let context = OpsContext {
            gas_context: OpsGasContext::from_channels(
                &Channels::default(),
                GasPrices::new(1, 1),
                GAS_PROFILE,
            ),
            leader_reward_amount: 0,
        };
        let tx_builder = MantleTxBuilder::new();

        // Attempt to fund the transaction with Alice's notes.
        let fund_attempt =
            wallet_state.fund_tx(&tx_builder, alice, [alice], &context, &HashSet::new(), 0);

        assert_eq!(
            fund_attempt.unwrap_err(),
            WalletError::InsufficientFunds { available: 0 }
        );

        // Fund the transaction with Bob's notes.
        wallet_state
            .fund_tx(&tx_builder, bob, [bob], &context, &HashSet::new(), 0)
            .unwrap(); // succesfully funded;
    }

    #[test]
    fn test_fund_tx_unfundable_region() {
        let alice = pk(1);

        let context = OpsContext {
            gas_context: OpsGasContext::from_channels(
                &Channels::default(),
                GasPrices::new(1, 1),
                GAS_PROFILE,
            ),
            leader_reward_amount: 0,
        };
        let tx_builder = MantleTxBuilder::new();

        // Determine gas cost without change note
        assert_eq!(
            786,
            tx_builder
                .clone()
                .add_ledger_input(Utxo::new(tx_hash(0), 0, Note::new(0, pk(0))))
                .unwrap()
                .minimum_gas_cost(&context)
                .unwrap()
                .into_inner()
        );

        // We can fund the tx if the note value is exactly the gas cost without
        // change note
        let wallet_state = WalletState::from_ledger(
            &HashMap::from_iter([(alice, 1)]),
            &LedgerState::from_utxos(
                [Utxo::new(tx_hash(0), 0, Note::new(786, alice))],
                &ledger_config(),
                0,
                &ConsensusExcludedKeys::empty(),
            ),
        );

        let funded_tx_wo_change = wallet_state
            .fund_tx(&tx_builder, alice, [alice], &context, &HashSet::new(), 0)
            .unwrap()
            .build(FORK_DIGEST)
            .unwrap(); // successfully funded the tx

        // verify that no change output was used.
        if let Some(Op::Transfer(transfer_op)) = funded_tx_wo_change.last() {
            assert_eq!(transfer_op.outputs, Outputs::empty());
        } else {
            panic!("last op must be a transfer")
        }

        // Determine gas cost with change note
        assert_eq!(
            826,
            tx_builder
                .clone()
                .add_ledger_input(Utxo::new(tx_hash(0), 0, Note::new(0, pk(0))))
                .unwrap()
                .with_dummy_change_note()
                .unwrap()
                .minimum_gas_cost(&context)
                .unwrap()
                .into_inner()
        );

        for value in 787..=826 {
            // this region of note values will fail to fund the tx.
            // We can fund the tx if the note value is exactly the gas cost
            // without change note
            let wallet_state = WalletState::from_ledger(
                &HashMap::from_iter([(alice, 1)]),
                &LedgerState::from_utxos(
                    [Utxo::new(tx_hash(0), 0, Note::new(value, alice))],
                    &ledger_config(),
                    0,
                    &ConsensusExcludedKeys::empty(),
                ),
            );

            let fund_attempt =
                wallet_state.fund_tx(&tx_builder, alice, [alice], &context, &HashSet::new(), 0);

            assert_eq!(
                fund_attempt.unwrap_err(),
                WalletError::InsufficientFunds { available: value }
            );
        }

        // We can fund the tx if the note value exceeds gas cost with change
        // note
        let wallet_state = WalletState::from_ledger(
            &HashMap::from_iter([(alice, 1)]),
            &LedgerState::from_utxos(
                [Utxo::new(tx_hash(0), 0, Note::new(827, alice))],
                &ledger_config(),
                0,
                &ConsensusExcludedKeys::empty(),
            ),
        );

        let funded_tx_wo_change = wallet_state
            .fund_tx(&tx_builder, alice, [alice], &context, &HashSet::new(), 0)
            .unwrap()
            .build(FORK_DIGEST)
            .unwrap(); // successfully funded the tx

        // verify that indeed a change output was used.
        if let Some(Op::Transfer(transfer_op)) = funded_tx_wo_change.last() {
            assert_eq!(transfer_op.outputs, Outputs::new([Note::new(1, alice)]));
        } else {
            panic!("the last operation must be a transfer")
        }
    }

    /// A reward config with claiming disabled, standing in for a real
    /// deployment config in tests.
    fn disabled_reward_config() -> RewardPoWConfig {
        RewardPoWConfig {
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

    #[must_use]
    fn ledger_config() -> lb_ledger::Config {
        let epoch_config = EpochConfig {
            epoch_stake_distribution_stabilization: NonZero::new(1).unwrap(),
            epoch_period_nonce_buffer: NonZero::new(1).unwrap(),
            epoch_period_nonce_stabilization: NonZero::new(1).unwrap(),
        };
        let consensus_config = lb_cryptarchia_engine::Config::new(
            NonZero::new(1).unwrap(),
            ProperFraction::new(1, 10.try_into().unwrap()).unwrap(),
            1f64.try_into().expect("1 > 0"),
            12,
            4,
        );
        let epoch_length = epoch_config.epoch_length(consensus_config.base_period_length());

        lb_ledger::Config {
            epoch_config,
            consensus_config,
            sdp_config: lb_ledger::mantle::sdp::Config {
                service_params: Arc::new(
                    [(
                        ServiceType::BlendNetwork,
                        ServiceParameters {
                            inactivity_period: 20.try_into().unwrap(),
                        },
                    )]
                    .into(),
                ),
                service_rewards_params: ServiceRewardsParameters {
                    blend: rewards::blend::RewardsParameters {
                        rounds_per_epoch: epoch_length.try_into().unwrap(),
                        message_frequency_per_round: PositiveRatio::new(1, NonZeroU32::MIN)
                            .unwrap(),
                        cover_replication_factor: 0,
                        num_blend_layers: NonZeroU64::new(3).unwrap(),
                        minimum_network_size: NonZeroU64::new(1).unwrap(),
                        data_replication_factor: 0,
                        activity_threshold_sensitivity: 1,
                    },
                },
                min_stake: MinStake { threshold: 1 },
            },
            max_transactions: 1024,
            max_transactions_size: 2 * 1024 * 1024,
            max_op_data_size: 2 * 1024 * 1024 * 7 / 8,
            execution_market: lb_ledger::config::ExecutionMarketConfig {
                max_gas_per_block: lb_ledger::config::MaxGasPerBlock::new(3_193_460).unwrap(),
                fee_adjustment_rate: ProperFraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperFraction::new(9, 10.try_into().unwrap()).unwrap(),
            },
            storage_market: lb_ledger::config::StorageMarketConfig {
                max_adjustment_factor: ProperFraction::new(1, 8.try_into().unwrap()).unwrap(),
                ema_smoothing_factor: ProperFraction::new(1, 2.try_into().unwrap()).unwrap(),
            },
            block_rewards: lb_ledger::config::BlockRewardsConfig::new(
                3_000_000_000,
                120_000_000.try_into().unwrap(),
                10_512,
                NonNegativeRatio::new(62_500, 657.try_into().unwrap()),
                ProperFraction::new(6, 10.try_into().unwrap()).unwrap(),
            )
            .unwrap(),
            gas_profile: GAS_PROFILE,
            pow_config: PoWConfig {
                blend: BlendPoWConfig {
                    base_difficulty: ModulusShift::new::<19>(),
                    damping_den_offset: 0,
                    damping_num: 1.try_into().unwrap(),
                    max_step: 1.try_into().unwrap(),
                    target_transactions_per_block: 1.try_into().unwrap(),
                },
                reward: disabled_reward_config(),
            },
            accepted_fork_digests: AcceptedForkDigests::new(vec![ForkDigest::new([0x11; 32])]),
        }
    }

    fn single_era(config: &lb_ledger::Config) -> EraScheduledConfig {
        let timing = EraTiming {
            slot_duration: Duration::from_secs(1),
            epoch_length: config.epoch_length().try_into().unwrap(),
        };
        EraSchedule::new(
            OffsetDateTime::UNIX_EPOCH,
            timing,
            EraEntriesAfterGenesis::empty(),
        )
        .unwrap()
        .map(|_| config.clone())
    }

    fn assert_service_notes<KeyId>(
        wallet: &Wallet<KeyId, TestVoucherId>,
        tip: HeaderId,
        notes: impl IntoIterator<Item = NoteId>,
    ) {
        let wallet_state = wallet.wallet_state_at(tip).unwrap();
        assert_eq!(
            wallet_state.service_notes,
            HashTrieSetSync::from_iter(notes)
        );
    }

    fn assert_snapshotted_voucher<KeyId>(
        wallet: &Wallet<KeyId, TestVoucherId>,
        tip: HeaderId,
        cm: &VoucherCm,
    ) {
        assert!(wallet.voucher_path(tip, cm).unwrap().is_some());
        assert!(wallet.voucher_path_snapshot(tip, cm).unwrap().is_some());
    }

    fn assert_tracked_but_not_snapshotted_voucher<KeyId>(
        wallet: &Wallet<KeyId, TestVoucherId>,
        tip: HeaderId,
        cm: &VoucherCm,
    ) {
        assert!(wallet.voucher_path(tip, cm).unwrap().is_some());
        assert!(wallet.voucher_path_snapshot(tip, cm).unwrap().is_none());
    }

    fn assert_not_tracked_voucher<KeyId>(
        wallet: &Wallet<KeyId, TestVoucherId>,
        tip: HeaderId,
        cm: &VoucherCm,
    ) {
        assert!(wallet.voucher_path(tip, cm).unwrap().is_none());
        assert!(wallet.voucher_path_snapshot(tip, cm).unwrap().is_none());
    }

    /// A `ChannelDeposit` must keep the deposited note in the wallet so the
    /// depositor retains `PoL` eligibility on their bridged funds, while
    /// marking it as a channel note so `fund_tx` gates it
    /// out.
    #[test]
    fn test_channel_deposit_keeps_note() {
        let alice = pk(1);
        let genesis = HeaderId::from([0; 32]);

        // Seed the wallet with a 100 NMO note owned by alice.
        let alice_utxo = Utxo::new(tx_hash(0), 0, Note::new(100, alice));
        let genesis_ledger = LedgerState::from_utxos(
            [alice_utxo],
            &ledger_config(),
            0,
            &ConsensusExcludedKeys::empty(),
        );
        let (v_cm, _) = voucher(1, 0);
        let mut wallet = Wallet::<_, TestVoucherId>::from_lib_ledger_state(
            [(alice, 1)],
            Vouchers::default(),
            genesis,
            &genesis_ledger,
        );

        // The note starts spendable.
        let state = wallet.wallet_state_at(genesis).unwrap();
        assert!(state.utxos.contains_key(&alice_utxo.id()));
        assert!(!state.channel_notes.contains(&alice_utxo.id()));
        assert_eq!(state.balance(alice).unwrap().balance, 100);

        // Deposit the note into a channel.
        let deposit = DepositOp {
            channel_id: ChannelId::from([0u8; 32]),
            inputs: BoundedInputs::from(alice_utxo.id()).into(),
            metadata: Metadata::empty(),
        };
        let deposited = Utxo::new(deposit.op_id(), 0, alice_utxo.note);
        let block = WalletBlock {
            id: HeaderId::from([1; 32]),
            parent: genesis,
            epoch: 1.into(),
            voucher_cm: v_cm,
            header_ops: vec![],
            txs: BlockTransactions::try_new(
                vec![WalletTx {
                    ops: [WalletOp::ChannelDeposit(deposit)].into(),
                }],
                u16::MAX,
            )
            .unwrap(),
        };
        wallet.apply_block(&block).unwrap();

        // The re-created note is still in the wallet (still eligible for PoL)
        // but marked as a channel note, so it drops out of the balance.
        let state = wallet.wallet_state_at(block.id).unwrap();
        assert!(!state.utxos.contains_key(&alice_utxo.id()));
        assert!(state.utxos.contains_key(&deposited.id()));
        assert!(state.channel_notes.contains(&deposited.id()));
        assert_eq!(state.balance(alice).unwrap().balance, 0);

        // `fund_tx` must also exclude the channel note: with no other
        // UTXOs available, funding a fee-paying tx must fail.
        let context = OpsContext {
            gas_context: OpsGasContext::from_channels(
                &Channels::default(),
                GasPrices::new(1, 1),
                GAS_PROFILE,
            ),
            leader_reward_amount: 0,
        };
        let err = state
            .fund_tx(
                &MantleTxBuilder::new(),
                alice,
                [alice],
                &context,
                &HashSet::new(),
                0,
            )
            .unwrap_err();
        assert_eq!(err, WalletError::InsufficientFunds { available: 0 });
    }

    /// A `ChannelTransfer` must drop the consumed channel note from the
    /// previous delegate and hand the newly created channel note to the
    /// new delegate (if their key is known to the wallet), so `PoS`
    /// participation follows the delegation.
    #[test]
    fn test_channel_transfer_moves_notes() {
        let pk1 = pk(1);
        let pk2 = pk(2);
        let channel_id = ChannelId::from([1; 32]);
        let genesis = HeaderId::from([0; 32]);

        // Seed the wallet with 100 NMO note with `pk1` and mark it as a
        // channel note via a prior `ChannelDeposit`.
        let pk1_utxo = Utxo::new(tx_hash(0), 0, Note::new(100, pk1));
        let genesis_ledger = LedgerState::from_utxos(
            [pk1_utxo],
            &ledger_config(),
            0,
            &ConsensusExcludedKeys::empty(),
        );
        let (v_cm_1, _) = voucher(1, 0);
        let (v_cm_2, _) = voucher(1, 1);
        let mut wallet = Wallet::<_, TestVoucherId>::from_lib_ledger_state(
            [(pk1, 1), (pk2, 2)],
            Vouchers::default(),
            genesis,
            &genesis_ledger,
        );
        let deposit = DepositOp {
            channel_id,
            inputs: BoundedInputs::from(pk1_utxo.id()).into(),
            metadata: Metadata::empty(),
        };
        let pk1_channel_note = Utxo::new(deposit.op_id(), 0, pk1_utxo.note);
        let deposit_block = WalletBlock {
            id: HeaderId::from([1; 32]),
            parent: genesis,
            epoch: 1.into(),
            voucher_cm: v_cm_1,
            header_ops: vec![],
            txs: BlockTransactions::try_new(
                vec![WalletTx {
                    ops: [WalletOp::ChannelDeposit(deposit)].into(),
                }],
                u16::MAX,
            )
            .unwrap(),
        };
        wallet.apply_block(&deposit_block).unwrap();

        // Transfer the channel note to `pk2`.
        let transfer_op = ChannelTransferOp {
            channel_id,
            inputs: BoundedInputs::from(pk1_channel_note.id()).into(),
            outputs: Outputs::new([Note::new(100, pk2)]),
        };
        let pk2_output_id = transfer_op
            .outputs
            .utxo_by_index(0, &transfer_op)
            .unwrap()
            .id();
        let transfer_block = WalletBlock {
            id: HeaderId::from([2; 32]),
            parent: deposit_block.id,
            epoch: 1.into(),
            voucher_cm: v_cm_2,
            header_ops: vec![],
            txs: BlockTransactions::try_new(
                vec![WalletTx {
                    ops: [WalletOp::ChannelTransfer(transfer_op)].into(),
                }],
                u16::MAX,
            )
            .unwrap(),
        };
        wallet.apply_block(&transfer_block).unwrap();

        let state = wallet.wallet_state_at(transfer_block.id).unwrap();
        // The `pk1` channel note has been gone from the wallet.
        assert!(!state.utxos.contains_key(&pk1_channel_note.id()));
        assert!(!state.channel_notes.contains(&pk1_channel_note.id()));
        assert!(
            state
                .pk_index
                .get(&pk1)
                .is_none_or(|set| !set.contains(&pk1_channel_note.id()))
        );
        // The `pk2` note has been added to the wallet, as a channel note.
        assert!(state.utxos.contains_key(&pk2_output_id));
        assert!(state.channel_notes.contains(&pk2_output_id));
        assert!(
            state
                .pk_index
                .get(&pk2)
                .is_some_and(|set| set.contains(&pk2_output_id))
        );
        // Balances stay at zero for both: the note is still channel-owned.
        assert_eq!(state.balance(pk1).map_or(0, |b| b.balance), 0);
        assert_eq!(state.balance(pk2).unwrap().balance, 0);
    }

    /// A `ChannelTransfer` output whose new `ZkPublicKey` is unknown to
    /// the wallet must not be inserted — the wallet stops tracking the
    /// note entirely.
    #[test]
    fn test_channel_transfer_ignores_unknown_outputs() {
        let alice = pk(1);
        let stranger = pk(99);
        let channel_id = ChannelId::from([1; 32]);
        let genesis = HeaderId::from([0; 32]);

        let alice_utxo = Utxo::new(tx_hash(0), 0, Note::new(100, alice));
        let genesis_ledger = LedgerState::from_utxos(
            [alice_utxo],
            &ledger_config(),
            0,
            &ConsensusExcludedKeys::empty(),
        );
        let (v_cm_1, _) = voucher(1, 0);
        let (v_cm_2, _) = voucher(1, 1);
        let mut wallet = Wallet::<_, TestVoucherId>::from_lib_ledger_state(
            [(alice, 1)],
            Vouchers::default(),
            genesis,
            &genesis_ledger,
        );
        let deposit = DepositOp {
            channel_id,
            inputs: BoundedInputs::from(alice_utxo.id()).into(),
            metadata: Metadata::empty(),
        };
        let alice_channel_note = Utxo::new(deposit.op_id(), 0, alice_utxo.note);
        let deposit_block = WalletBlock {
            id: HeaderId::from([1; 32]),
            parent: genesis,
            epoch: 1.into(),
            voucher_cm: v_cm_1,
            header_ops: vec![],
            txs: BlockTransactions::try_new(
                vec![WalletTx {
                    ops: [WalletOp::ChannelDeposit(deposit)].into(),
                }],
                u16::MAX,
            )
            .unwrap(),
        };
        wallet.apply_block(&deposit_block).unwrap();

        // Transfer Alice -> an unknown-to-wallet pk.
        let transfer_op = ChannelTransferOp {
            channel_id,
            inputs: BoundedInputs::from(alice_channel_note.id()).into(),
            outputs: Outputs::new([Note::new(100, stranger)]),
        };
        let stranger_output_id = transfer_op
            .outputs
            .utxo_by_index(0, &transfer_op)
            .unwrap()
            .id();
        let transfer_block = WalletBlock {
            id: HeaderId::from([2; 32]),
            parent: deposit_block.id,
            epoch: 1.into(),
            voucher_cm: v_cm_2,
            header_ops: vec![],
            txs: BlockTransactions::try_new(
                vec![WalletTx {
                    ops: [WalletOp::ChannelTransfer(transfer_op)].into(),
                }],
                u16::MAX,
            )
            .unwrap(),
        };
        wallet.apply_block(&transfer_block).unwrap();

        let state = wallet.wallet_state_at(transfer_block.id).unwrap();
        // Alice's channel note is gone.
        assert!(!state.utxos.contains_key(&alice_channel_note.id()));
        assert!(!state.channel_notes.contains(&alice_channel_note.id()));
        // Stranger's new note is not tracked.
        assert!(!state.utxos.contains_key(&stranger_output_id));
        assert!(!state.channel_notes.contains(&stranger_output_id));
    }

    /// A `ChannelWithdraw` unmarks channel notes so the wallet can spend
    /// them again.
    #[test]
    fn test_channel_withdraw_releases_note() {
        let alice = pk(1);
        let channel_id = ChannelId::from([1; 32]);
        let genesis = HeaderId::from([0; 32]);

        // Seed Alice with a 100 NMO note and deposit it into a channel.
        let alice_utxo = Utxo::new(tx_hash(0), 0, Note::new(100, alice));
        let genesis_ledger = LedgerState::from_utxos(
            [alice_utxo],
            &ledger_config(),
            0,
            &ConsensusExcludedKeys::empty(),
        );
        let (v_cm_1, _) = voucher(1, 0);
        let (v_cm_2, _) = voucher(1, 1);
        let mut wallet = Wallet::<_, TestVoucherId>::from_lib_ledger_state(
            [(alice, 1)],
            Vouchers::default(),
            genesis,
            &genesis_ledger,
        );
        let deposit = DepositOp {
            channel_id,
            inputs: BoundedInputs::from(alice_utxo.id()).into(),
            metadata: Metadata::empty(),
        };
        let alice_channel_note = Utxo::new(deposit.op_id(), 0, alice_utxo.note);
        let deposit_block = WalletBlock {
            id: HeaderId::from([1; 32]),
            parent: genesis,
            epoch: 1.into(),
            voucher_cm: v_cm_1,
            header_ops: vec![],
            txs: BlockTransactions::try_new(
                vec![WalletTx {
                    ops: [WalletOp::ChannelDeposit(deposit)].into(),
                }],
                u16::MAX,
            )
            .unwrap(),
        };
        wallet.apply_block(&deposit_block).unwrap();

        // Sanity: after deposit the note is channel-marked, so balance is 0.
        let state = wallet.wallet_state_at(deposit_block.id).unwrap();
        assert!(state.channel_notes.contains(&alice_channel_note.id()));
        assert_eq!(state.balance(alice).unwrap().balance, 0);

        // Withdraw releases the channel note back to spendable. It keeps the
        // NoteId it got when the deposit re-created it.
        let withdraw_op = ChannelWithdrawOp {
            channel_id,
            inputs: BoundedInputs::from(alice_channel_note.id()).into(),
        };
        let withdraw_block = WalletBlock {
            id: HeaderId::from([2; 32]),
            parent: deposit_block.id,
            epoch: 1.into(),
            voucher_cm: v_cm_2,
            header_ops: vec![],
            txs: BlockTransactions::try_new(
                vec![WalletTx {
                    ops: [WalletOp::ChannelWithdraw(withdraw_op)].into(),
                }],
                u16::MAX,
            )
            .unwrap(),
        };
        wallet.apply_block(&withdraw_block).unwrap();

        let state = wallet.wallet_state_at(withdraw_block.id).unwrap();
        assert!(state.utxos.contains_key(&alice_channel_note.id()));
        assert!(!state.channel_notes.contains(&alice_channel_note.id()));
        assert!(
            state
                .pk_index
                .get(&alice)
                .is_some_and(|set| set.contains(&alice_channel_note.id()))
        );
        assert_eq!(state.balance(alice).unwrap().balance, 100);

        // `fund_tx` can now use the released note.
        let context = OpsContext {
            gas_context: OpsGasContext::from_channels(
                &Channels::default(),
                GasPrices::new(1, 1),
                GAS_PROFILE,
            ),
            leader_reward_amount: 0,
        };
        let err = state
            .fund_tx(
                &MantleTxBuilder::new(),
                alice,
                [alice],
                &context,
                &HashSet::new(),
                0,
            )
            .unwrap_err();
        // The error detail says that the withdrawn note is now spendable.
        assert_eq!(err, WalletError::InsufficientFunds { available: 100 });
    }

    #[test]
    fn wallet_block_transformation_preserves_bounds_and_source_order() {
        let first_input = NoteId::from(Fr::from(1));
        let second_input = NoteId::from(Fr::from(2));

        let transfer = Op::Transfer(TransferOp::new(Inputs::empty(), Outputs::new([])));

        let deposit = Op::ChannelDeposit(DepositOp {
            channel_id: ChannelId::from([0; 32]),
            inputs: BoundedInputs::try_from_iter([first_input, second_input])
                .unwrap()
                .into(),
            metadata: Metadata::default(),
        });

        let ignored_inscription = Op::ChannelInscribe(InscriptionOp {
            channel_id: ChannelId::from([0; 32]),
            inscription: Inscription::default(),
            parent: MsgId::root(),
            signer: Ed25519Key::from_bytes(&[0; 32])
                .public_key()
                .into_unverified(),
        });

        let source_transactions: BlockTransactions<SignedOps<Preverified, StandardMode>> =
            BlockTransactions::try_new(
                vec![
                    signed_test_tx(vec![transfer, deposit]),
                    signed_test_tx(vec![ignored_inscription]),
                ],
                u16::MAX,
            )
            .unwrap();

        let source_block = Block::create(
            HeaderId::from([0; 32]),
            Slot::from(1),
            lb_core::block::UncleHeaders::empty(),
            test_leader_proof(),
            source_transactions,
            u32::MAX,
            &Ed25519Key::from_bytes(&[0; 32]),
        )
        .expect("test block should be valid");

        let wallet_block =
            WalletBlock::from_block(&source_block, Epoch::new(0), &Events::default());

        assert_eq!(wallet_block.txs.len(), source_block.transactions().len());

        // Transaction order is preserved.
        assert_eq!(wallet_block.txs.len(), 2);

        // The first transaction keeps both wallet-relevant operations in order.
        let first_wallet_tx = &wallet_block.txs[0];
        assert_eq!(first_wallet_tx.ops.len(), 2);
        assert!(matches!(first_wallet_tx.ops[0], WalletOp::Transfer(_)));

        let WalletOp::ChannelDeposit(op) = &first_wallet_tx.ops[1] else {
            panic!("expected channel deposit as the second wallet operation");
        };

        assert_eq!(
            op.inputs.clone().into_inner().as_slice(),
            &[first_input, second_input]
        );

        // A transaction containing only ignored operations is retained, but its
        // wallet operation list is empty.
        let second_wallet_tx = &wallet_block.txs[1];
        assert!(second_wallet_tx.ops.is_empty());
    }

    fn signed_test_tx(ops: Vec<Op>) -> SignedOps<Preverified, StandardMode> {
        let ops = TxList::try_from(ops)
            .map(|ops| Ops::new(FORK_DIGEST, ops))
            .expect("test operations should fit");
        let proofs = ops
            .iter()
            .map(|op| match op {
                Op::ChannelInscribe(_) => OpProof::Ed25519Sig(Ed25519Signature::zero()),
                _ => OpProof::ZkSig(ZkSignature::new(CompressedGroth16Proof::from_bytes(
                    &[0; 128],
                ))),
            })
            .collect::<Vec<_>>();
        let op_proofs = OpProofs::new_unchecked(proofs);

        SignedOps::from_parts(ops, op_proofs)
            .unwrap()
            .into_preverified_trusted_standard()
    }

    fn test_leader_proof() -> Groth16LeaderProof {
        let leader_sk = UnsecuredZkKey::zero();
        let utxo = Utxo::new(tx_hash(0), 0, Note::new(1000, leader_sk.to_public_key()));
        let utxo_tree = UtxoTree::<_, _, ZkHasher>::new().insert(utxo.id(), utxo).0;
        let utxo_merkle_path = utxo_tree.path(&utxo.id()).unwrap();
        let (lottery_0, lottery_1) =
            LotteryConstants::new(ProperFraction::new(1, 10.try_into().unwrap()).unwrap())
                .compute_lottery_values(1000);
        let public_inputs = (0..1000)
            .map(|nonce| {
                LeaderPublic::new(
                    utxo_tree.root(),
                    utxo_tree.root(),
                    Fr::from(nonce),
                    0,
                    lottery_0,
                    lottery_1,
                )
            })
            .find(|inputs| {
                inputs.check_winning(utxo.note.value, *utxo.id().as_fr(), *leader_sk.as_fr())
            })
            .unwrap();
        let signing_key = Ed25519Key::from_bytes(&[0; 32]);
        Groth16LeaderProof::prove(
            LeaderPrivate::new(
                public_inputs,
                utxo,
                &utxo_merkle_path,
                &utxo_merkle_path,
                *leader_sk.as_fr(),
                &signing_key.public_key(),
            ),
            VoucherCm::default(),
        )
        .unwrap()
    }
}
