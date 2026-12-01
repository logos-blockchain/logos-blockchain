pub mod error;
pub mod transaction;

use std::{
    borrow::Borrow,
    cmp::Ordering,
    collections::{BTreeMap, HashMap, HashSet},
};

pub use error::WalletError;
use lb_core::{
    block::Block,
    events::{BlockEvent, Event, Events, HeaderEvent, TxEvent, TxEventPayload},
    header::HeaderId,
    mantle::{
        Note, TxHash, Value,
        channel::channel_note_set,
        gas::GasOverflow,
        ledger::verification_mode::StandardMode,
        note_set::{CommitmentMmr, NoteSetIndex, NoteSetUpdate},
        notes::{InputNullifiers, NoteCommitment, NoteNullifier, OutputCommitments},
        ops::{OpRef, channel::ChannelId, transfer::TransferOp},
        traits::{MantleTx, SignedMantleTx},
        transactions::{
            builder::{FundingNote, MantleTxBuilder, PriorityFee, ZkTransferOpening},
            states::Preverified,
            tx_list::ops::OpsContext,
        },
    },
};
use lb_cryptarchia_engine::Epoch;
use lb_groth16::Fr;
use lb_key_management_system_keys::keys::ZkPublicKey;
use lb_log_targets::wallet;
use lb_mmr::{MerklePath, PushWithPathsError};
use lb_zktransfer::MAX_INPUTS;
use rpds::{HashTrieMap, HashTrieMapSync, HashTrieSetSync, VectorSync};
use serde::{Deserialize, Serialize};
use tracing::info;

const LOG_TARGET: &str = wallet::CORE;

/// How many blocks below its tip a wallet names the root of a spend.
///
/// Every block changes the root of the ledger set, so a root at the tip exists
/// only on that fork and a spend naming it dies with the tip block. Consensus
/// accepts any recent root of the chain, and this depth stays well inside its
/// window while being out of reach of the usual forks.
///
/// The depth is the same for every spend, because a younger root would reveal
/// how old the spent note is. A note younger than this depth is not under the
/// root yet, so it stays pending until it is.
pub const SPEND_ROOT_DEPTH: usize = 4;

/// The priority fee percentage the node funds its own transactions with,
/// unless its wallet configuration sets another.
///
/// A step of either gas market raises its price by at most 12.5%: the storage
/// price once per epoch, the execution base fee once per block. A transaction
/// funded just before such a step is included after it, so 13% of the
/// mandatory fee keeps it valid for one step of each market at once. The
/// reserve it does not use is the priority tip of the transaction.
pub const DEFAULT_FEE_MARGIN_PERCENT: u64 = 13;

/// A spend of the notes of `holder_pks` in `note_set` that creates `outputs`
/// and leaves `excess`, the rest going back to `change_pk`.
///
/// `appended` are the commitments the transaction appends to the set before
/// the spend, in order. The spend is proven against the root of the set
/// extended with them, and may consume the ones the wallet knows the opening
/// of.
#[derive(Clone, Debug)]
pub struct NoteSetSpend {
    pub note_set: NoteSetIndex,
    pub appended: Vec<NoteCommitment>,
    pub outputs: Vec<Note>,
    pub excess: Value,
    pub change_pk: ZkPublicKey,
    pub change_nonce: Fr,
    pub holder_pks: Vec<ZkPublicKey>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedNote {
    pub note: Note,
    pub note_set: NoteSetIndex,
    pub nullifier: NoteNullifier,
    // Path to the current root of its set. In `WalletState::notes` its sibling
    // over the newest leaves may be stale, so that the states of successive
    // blocks share it: `WalletState::owned_note` brings it up to date.
    pub path: MerklePath,
}

// An opening the wallet adopts once its commitment is appended to its set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownNote {
    pub note: Note,
    pub note_set: NoteSetIndex,
    pub nullifier: NoteNullifier,
}

impl KnownNote {
    #[must_use]
    pub fn id(&self) -> NoteId {
        NoteId::new(self.note_set, self.note.commitment())
    }

    // Whether the note is adopted when its commitment is appended to
    // `note_set`: it is a note of the set, not spent in it yet.
    fn is_adoptable_in(&self, note_set: NoteSetIndex, spent: &SpentNullifiers) -> bool {
        self.note_set == note_set
            && !spent
                .get(&note_set)
                .is_some_and(|set| set.contains(&self.nullifier))
    }
}

/// A commitment's membership in one particular note set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NoteId {
    pub note_set: NoteSetIndex,
    pub commitment: NoteCommitment,
}

impl NoteId {
    #[must_use]
    pub const fn new(note_set: NoteSetIndex, commitment: NoteCommitment) -> Self {
        Self {
            note_set,
            commitment,
        }
    }
}

/// Known openings by note-set membership, shared across recovery snapshots.
pub type NotesBySet<T> = HashTrieMapSync<NoteSetIndex, HashTrieMapSync<NoteCommitment, T>>;
pub type KnownNotes = NotesBySet<KnownNote>;
pub type OwnedNotes = NotesBySet<OwnedNote>;
pub type NotePaths = NotesBySet<MerklePath>;
pub type SpentNullifiers = HashTrieMapSync<NoteSetIndex, HashTrieSetSync<NoteNullifier>>;
pub type PendingWithdrawals = HashTrieMapSync<NoteSetIndex, VectorSync<InputNullifiers>>;

pub fn insert_known_note(notes: &mut KnownNotes, note: KnownNote) {
    let mut set = notes.get(&note.note_set).cloned().unwrap_or_default();
    set.insert_mut(note.note.commitment(), note);
    notes.insert_mut(note.note_set, set);
}

#[must_use]
pub fn group_known_notes(notes: impl IntoIterator<Item = KnownNote>) -> KnownNotes {
    let mut grouped = KnownNotes::new_sync();
    for note in notes {
        insert_known_note(&mut grouped, note);
    }
    grouped
}

/// An opening publicly revealed by a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevealedNote {
    Ledger(Note),
    Sdp(Note),
}

impl RevealedNote {
    #[must_use]
    pub const fn note_set(&self) -> NoteSetIndex {
        match self {
            Self::Ledger(_) => NoteSetIndex::Ledger,
            Self::Sdp(_) => NoteSetIndex::Sdp,
        }
    }

    #[must_use]
    pub const fn note(&self) -> &Note {
        match self {
            Self::Ledger(note) | Self::Sdp(note) => note,
        }
    }
}

/// A channel withdrawal posted by a block, retaining its complete input group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingWithdrawal {
    pub channel_id: ChannelId,
    pub inputs: InputNullifiers,
}

/// A lightweight projection of a block for wallet tracking.
pub struct WalletBlock {
    pub id: HeaderId,
    pub parent: HeaderId,
    pub epoch: Epoch,
    pub updates: Vec<NoteSetUpdate>,
    // openings the block reveals, adopted only once registered as known notes
    pub revealed: Vec<RevealedNote>,
    // the inputs of each channel withdrawal the block posts
    pub withdrawals: Vec<PendingWithdrawal>,
}

impl WalletBlock {
    #[must_use]
    pub fn from_block<Tx>(block: &Block<Tx>, epoch: Epoch, events: &Events) -> Self
    where
        Tx: SignedMantleTx<Preverified, StandardMode, Hash = TxHash> + Clone,
    {
        Self {
            id: block.header().id(),
            parent: block.header().parent(),
            epoch,
            updates: events
                .iter()
                .filter_map(|event| match event {
                    Event::Block(BlockEvent::NoteSetUpdated(update)) => Some(update.clone()),
                    _ => None,
                })
                .collect(),
            revealed: revealed_notes(
                events,
                block.transactions_iter().flat_map(MantleTx::op_refs_iter),
            ),
            withdrawals: pending_withdrawals(
                block.transactions_iter().flat_map(MantleTx::op_refs_iter),
            ),
        }
    }
}

fn pending_withdrawals<'a>(ops: impl Iterator<Item = OpRef<'a>>) -> Vec<PendingWithdrawal> {
    ops.filter_map(|op| match op {
        OpRef::ChannelWithdraw(withdraw) => {
            channel_note_set(withdraw.channel_id).map(|_| PendingWithdrawal {
                channel_id: withdraw.channel_id,
                inputs: withdraw.inputs.clone(),
            })
        }
        _ => None,
    })
    .collect()
}

// The openings a block reveals: the PoW and Blend reward notes from the events,
// then the service note of each SDP_DECLARE. The leader reward note stays
// hidden: its leader knows the opening from proposing the block.
#[must_use]
pub fn revealed_notes<'a>(
    events: &Events,
    ops: impl Iterator<Item = OpRef<'a>>,
) -> Vec<RevealedNote> {
    let rewards = events.iter().filter_map(|event| match event {
        Event::Header(HeaderEvent::SdpRewardDistributed { note, .. })
        | Event::Tx(TxEvent {
            payload: TxEventPayload::PoWRewardClaimed { note, .. },
            ..
        }) => Some(RevealedNote::Ledger(*note)),
        _ => None,
    });
    let service_notes = ops.filter_map(|op| match op {
        OpRef::SDPDeclare(declaration) => Some(RevealedNote::Sdp(declaration.service_note())),
        _ => None,
    });
    rewards.chain(service_notes).collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletState {
    pub commitments: HashTrieMapSync<NoteSetIndex, CommitmentMmr>,
    pub notes: OwnedNotes,
    // C_LEAD snapshot of the current epoch
    pub aged_paths: NotePaths,
    // snapshot the next epoch will use
    pub next_aged_paths: NotePaths,
    pub epoch: Epoch,
    // The nullifiers of the owned notes spent in each set. A spent note is not
    // adopted again when its commitment is appended to the set once more: the
    // copy has the same nullifier, so it can't be spent.
    pub spent: SpentNullifiers,
    // The inputs of the channel withdrawals on chain that spend a note of the
    // wallet and wait for their due slot. A withdrawal leaves once one of its
    // inputs is spent: by its release, or by a step, which cancels it.
    pub withdrawals: PendingWithdrawals,
}

impl WalletState {
    pub fn from_genesis(
        known: &KnownNotes,
        genesis_notes: &[Note],
        genesis_service_notes: &[Note],
        epoch: Epoch,
    ) -> Result<Self, WalletError> {
        let mut commitments = HashTrieMapSync::new_sync();
        let mut notes = HashTrieMapSync::new_sync();
        let mut spent = SpentNullifiers::new_sync();
        for (note_set, set_notes) in [
            (NoteSetIndex::Ledger, genesis_notes),
            (NoteSetIndex::Sdp, genesis_service_notes),
        ] {
            commitments.insert_mut(note_set, CommitmentMmr::new());
            let update = NoteSetUpdate {
                note_set,
                nullifiers: vec![],
                commitments: set_notes.iter().map(Note::commitment).collect(),
            };
            apply_update(&mut commitments, &mut notes, &mut spent, known, &update)?;
        }
        // both genesis epoch states hold the genesis sets
        let paths = current_paths(&commitments, &notes)?;
        Ok(Self {
            commitments,
            notes,
            aged_paths: paths.clone(),
            next_aged_paths: paths,
            epoch,
            spent,
            withdrawals: PendingWithdrawals::new_sync(),
        })
    }

    /// The owned note of `commitment`, with its path to the current root of
    /// its set.
    pub fn owned_note(
        &self,
        note_set: NoteSetIndex,
        commitment: &NoteCommitment,
    ) -> Result<Option<OwnedNote>, WalletError> {
        self.notes
            .get(&note_set)
            .and_then(|notes| notes.get(commitment))
            .map(|owned| refreshed(&self.commitments, owned))
            .transpose()
    }

    pub fn notes_owned_by_pks(
        &self,
        pks: impl IntoIterator<Item = impl Borrow<ZkPublicKey>>,
    ) -> Result<Vec<OwnedNote>, WalletError> {
        self.notes_owned_in(NoteSetIndex::Ledger, pks)
            .iter()
            .map(|owned| refreshed(&self.commitments, owned))
            .collect()
    }

    // The paths of these notes may be stale.
    fn notes_owned_in(
        &self,
        note_set: NoteSetIndex,
        pks: impl IntoIterator<Item = impl Borrow<ZkPublicKey>>,
    ) -> Vec<OwnedNote> {
        let pks = pks
            .into_iter()
            .map(|pk| *pk.borrow())
            .collect::<HashSet<_>>();
        self.notes
            .get(&note_set)
            .into_iter()
            .flat_map(|notes| notes.values())
            .filter(|owned| pks.contains(&owned.note.public_key))
            .cloned()
            .collect()
    }

    #[must_use]
    pub fn balance(&self, pk: ZkPublicKey) -> Option<WalletBalance> {
        let notes = self
            .notes_owned_in(NoteSetIndex::Ledger, [pk])
            .into_iter()
            .map(|owned| (owned.note.commitment(), owned.note.value))
            .collect::<HashMap<_, _>>();
        if notes.is_empty() {
            return None;
        }
        Some(WalletBalance {
            balance: notes.values().sum(),
            notes,
            pending: HashSet::new(),
        })
    }

    // The owned notes of every set together with their path in the aged
    // snapshot.
    pub fn aged_notes(&self) -> Result<Vec<(OwnedNote, MerklePath)>, WalletError> {
        self.owned_notes_with(&self.aged_paths)
    }

    // The owned notes with their path in the aged snapshot of `epoch`, which
    // the first block of `epoch` on top of this state is proven against.
    pub fn aged_notes_at(&self, epoch: Epoch) -> Result<Vec<(OwnedNote, MerklePath)>, WalletError> {
        self.owned_notes_with(&self.epoch_paths(epoch)?.0)
    }

    fn owned_notes_with(
        &self,
        paths: &NotePaths,
    ) -> Result<Vec<(OwnedNote, MerklePath)>, WalletError> {
        self.notes
            .iter()
            .flat_map(|(set, notes)| {
                notes.iter().filter_map(move |(commitment, owned)| {
                    Some((owned, paths.get(set)?.get(commitment)?))
                })
            })
            .map(|(owned, path)| Ok((refreshed(&self.commitments, owned)?, path.clone())))
            .collect()
    }

    // The aged and next aged paths of a block of `epoch` on top of this state:
    // the ledger snapshots the sets of the parent, before any update of the
    // block.
    fn epoch_paths(&self, epoch: Epoch) -> Result<(NotePaths, NotePaths), WalletError> {
        Ok(
            match epoch.into_inner().checked_sub(self.epoch.into_inner()) {
                None | Some(0) => (self.aged_paths.clone(), self.next_aged_paths.clone()),
                Some(1) => (
                    self.next_aged_paths.clone(),
                    current_paths(&self.commitments, &self.notes)?,
                ),
                Some(_) => {
                    let paths = current_paths(&self.commitments, &self.notes)?;
                    (paths.clone(), paths)
                }
            },
        )
    }

    pub fn apply_block(
        &self,
        known: &KnownNotes,
        block: &WalletBlock,
    ) -> Result<Self, WalletError> {
        let (aged_paths, next_aged_paths) = self.epoch_paths(block.epoch)?;

        let mut commitments = self.commitments.clone();
        let mut notes = self.notes.clone();
        let mut spent = self.spent.clone();
        for update in &block.updates {
            apply_update(&mut commitments, &mut notes, &mut spent, known, update)?;
        }

        // The withdrawals of the wallet's notes the block posts join the
        // waiting ones, and the ones the block spends an input of leave.
        let mut withdrawals = self.withdrawals.clone();
        for withdrawal in &block.withdrawals {
            let Some(set) = channel_note_set(withdrawal.channel_id) else {
                continue;
            };
            let inputs = &withdrawal.inputs;
            if notes.get(&set).is_some_and(|notes| {
                notes
                    .values()
                    .any(|owned| inputs.contains(&owned.nullifier))
            }) {
                let mut groups = withdrawals.get(&set).cloned().unwrap_or_default();
                groups.push_back_mut(inputs.clone());
                withdrawals.insert_mut(set, groups);
            }
        }
        for update in &block.updates {
            if update.nullifiers.is_empty() {
                continue;
            }
            if let Some(groups) = withdrawals.get(&update.note_set) {
                let nullifiers: HashSet<_> = update.nullifiers.iter().copied().collect();
                if !groups
                    .iter()
                    .any(|inputs| inputs.iter().any(|nf| nullifiers.contains(nf)))
                {
                    continue;
                }
                let retained: VectorSync<_> = groups
                    .iter()
                    .filter(|inputs| !inputs.iter().any(|nf| nullifiers.contains(nf)))
                    .cloned()
                    .collect();
                if retained.is_empty() {
                    withdrawals.remove_mut(&update.note_set);
                } else {
                    withdrawals.insert_mut(update.note_set, retained);
                }
            }
        }

        Ok(Self {
            commitments,
            notes,
            aged_paths,
            next_aged_paths,
            epoch: block.epoch,
            spent,
            withdrawals,
        })
    }

    // Whether a channel withdrawal on chain waits to spend the note of
    // `nullifier`.
    #[must_use]
    pub fn is_withdrawing(&self, note_set: NoteSetIndex, nullifier: &NoteNullifier) -> bool {
        self.withdrawals
            .get(&note_set)
            .is_some_and(|groups| groups.iter().any(|inputs| inputs.contains(nullifier)))
    }

    /// Funds the transaction so its excess balance is exactly the requested
    /// priority fee above the final mandatory fee. Only the unused reserve
    /// becomes the transaction's effective priority tip. `0` funds to the exact
    /// minimum.
    #[expect(clippy::too_many_arguments, reason = "the funding inputs")]
    pub fn fund_tx(
        &self,
        tx_builder: &MantleTxBuilder,
        change_pk: ZkPublicKey,
        change_nonce: Fr,
        pks: impl IntoIterator<Item = impl Borrow<ZkPublicKey>>,
        context: &OpsContext,
        excluded: &HashSet<NoteNullifier>,
        priority_fee: impl Into<PriorityFee>,
    ) -> Result<MantleTxBuilder, WalletError> {
        self.fund_tx_from(
            tx_builder,
            &[],
            change_pk,
            change_nonce,
            pks,
            context,
            excluded,
            priority_fee,
        )
    }

    /// As [`Self::fund_tx`], also funding from `created`: ledger notes the
    /// Operations of `tx_builder` create, which its funding Transfer spends
    /// through the buffer of the transaction, such as the change of a split.
    #[expect(clippy::too_many_arguments, reason = "the funding inputs")]
    pub fn fund_tx_from(
        &self,
        tx_builder: &MantleTxBuilder,
        created: &[FundingNote],
        change_pk: ZkPublicKey,
        change_nonce: Fr,
        pks: impl IntoIterator<Item = impl Borrow<ZkPublicKey>>,
        context: &OpsContext,
        excluded: &HashSet<NoteNullifier>,
        priority_fee: impl Into<PriorityFee>,
    ) -> Result<MantleTxBuilder, WalletError> {
        let priority_fee = priority_fee.into();
        // Get the ledger notes owned by the provided PKs, excluding the ones
        // the tx already consumes and the ones excluded by the caller (e.g.
        // reserved for in flight txs). Service and channel notes are in
        // other sets. The funding names the root of this state.
        let excluded = tx_builder
            .nullifiers_consumed_in(NoteSetIndex::Ledger)
            .chain(excluded.iter().copied())
            .collect::<HashSet<_>>();
        let mut notes = self
            .spend_candidates(NoteSetIndex::Ledger, pks, &excluded)
            .into_iter()
            .map(|owned| FundingNote {
                note: owned.note,
                nullifier: owned.nullifier,
            })
            .chain(
                created
                    .iter()
                    .filter(|funding| !excluded.contains(&funding.nullifier))
                    .copied(),
            )
            .collect::<Vec<_>>();
        // Consume large valued notes first to ensure we converge.
        notes.sort_by_key(|funding| -i128::from(funding.note.value));
        // A ZkTransfer spends at most four notes.
        notes.truncate(MAX_INPUTS.saturating_sub(tx_builder.funding_inputs().len()));
        let funding_root = self.ledger_root();

        // The transaction may already be funded before we add any of the
        // wallet's notes, for example when it pays no fee or the caller already
        // supplied inputs. In that case we must not pull in an extra input (and
        // the change note it would require).
        match tx_builder
            .funding_delta_with_priority_fee(context, priority_fee)?
            .cmp(&0)
        {
            Ordering::Equal => return Ok(tx_builder.clone()),
            Ordering::Greater => {
                if let Some(tx_with_change) = tx_builder.clone().return_change(
                    context,
                    change_pk,
                    change_nonce,
                    priority_fee,
                )? {
                    return Ok(tx_with_change);
                }
                // The change note costs more than the surplus covers, so fall
                // through and pull in more notes below.
            }
            Ordering::Less => {}
        }

        for i in 0..notes.len() {
            let funded_tx_builder = tx_builder
                .clone()
                .extend_funding_inputs(funding_root, notes[..=i].iter().copied())?;

            let funding_delta =
                funded_tx_builder.funding_delta_with_priority_fee(context, priority_fee)?;

            match funding_delta.cmp(&0) {
                Ordering::Less => {
                    // Insufficient funds, need more notes.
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
                    if let Some(tx_with_change) = funded_tx_builder.return_change(
                        context,
                        change_pk,
                        change_nonce,
                        priority_fee,
                    )? {
                        // We were able to fund the tx with change note added.
                        return Ok(tx_with_change);
                    }
                    // Otherwise, need more notes.
                }
            }
        }

        Err(WalletError::InsufficientFunds {
            available: total_value(&notes)?,
        })
    }

    // A Transfer of excess 0 giving `owner` a note of exactly `value` (output
    // 0) and the rest back to `change_pk` (output 1).
    #[expect(clippy::too_many_arguments, reason = "the two notes it creates")]
    pub fn exact_note_split(
        &self,
        value: Value,
        owner: ZkPublicKey,
        nonce: Fr,
        change_pk: ZkPublicKey,
        change_nonce: Fr,
        pks: impl IntoIterator<Item = impl Borrow<ZkPublicKey>>,
        excluded: &HashSet<NoteNullifier>,
    ) -> Result<(TransferOp, ZkTransferOpening), WalletError> {
        // The smallest note covering `value` alone, else the smallest notes
        // that do, else the largest ones, so the larger notes stay free
        // to fund the fee whenever they can.
        let candidates = self.spend_candidates(NoteSetIndex::Ledger, pks, excluded);
        let (inputs, total) = if let Some(owned) = candidates
            .iter()
            .rev()
            .find(|owned| owned.note.value >= value)
        {
            (vec![owned.clone()], owned.note.value)
        } else {
            let (inputs, total) = covering_prefix(candidates.iter().rev(), value)?;
            if total >= value {
                (inputs, total)
            } else {
                covering_prefix(candidates.iter(), value)?
            }
        };
        let Some(rest) = total.checked_sub(value) else {
            return Err(WalletError::InsufficientFunds { available: total });
        };

        let mut outputs = vec![Note::new(value, nonce, owner)];
        if rest > 0 {
            outputs.push(Note::new(rest, change_nonce, change_pk));
        }
        let op = TransferOp::new(
            InputNullifiers::try_from_iter(inputs.iter().map(|owned| owned.nullifier))?,
            OutputCommitments::try_from_iter(outputs.iter().map(Note::commitment))?,
            self.ledger_root(),
            0,
        );
        let opening = ZkTransferOpening {
            inputs: inputs.iter().map(|owned| owned.note).collect(),
            outputs,
        };
        Ok((op, opening))
    }

    // The nullifiers and the opening of `spend`, and the root of the set they
    // are proven against.
    pub fn note_set_spend(
        &self,
        spend: NoteSetSpend,
        known: &KnownNotes,
        excluded: &HashSet<NoteNullifier>,
    ) -> Result<(InputNullifiers, ZkTransferOpening, Fr), WalletError> {
        let NoteSetSpend {
            note_set,
            appended,
            mut outputs,
            excess,
            change_pk,
            change_nonce,
            holder_pks,
        } = spend;
        let value = outputs
            .iter()
            .try_fold(excess, |total, note| total.checked_add(note.value))
            .ok_or(GasOverflow)?;
        // The notes of the set the wallet owns, then the ones the transaction
        // creates before the spend that the wallet knows the opening of.
        let mut candidates: Vec<(Note, NoteNullifier)> = self
            .spend_candidates(note_set, &holder_pks, excluded)
            .into_iter()
            .map(|owned| (owned.note, owned.nullifier))
            .collect();
        candidates.extend(
            appended
                .iter()
                .filter(|commitment| {
                    !self
                        .notes
                        .get(&note_set)
                        .is_some_and(|notes| notes.contains_key(commitment))
                })
                .filter_map(|commitment| known.get(&note_set)?.get(commitment))
                .filter(|known_note| {
                    known_note.is_adoptable_in(note_set, &self.spent)
                        && holder_pks.contains(&known_note.note.public_key)
                        && !excluded.contains(&known_note.nullifier)
                        && !self.is_withdrawing(note_set, &known_note.nullifier)
                })
                .map(|known_note| (known_note.note, known_note.nullifier)),
        );
        // Consume large valued notes first to ensure we converge.
        candidates.sort_by_key(|(note, _)| core::cmp::Reverse(note.value));
        let mut inputs = Vec::new();
        let mut total: Value = 0;
        for (note, nullifier) in candidates.into_iter().take(MAX_INPUTS) {
            if total >= value {
                break;
            }
            total = total.checked_add(note.value).ok_or(GasOverflow)?;
            inputs.push((note, nullifier));
        }
        let Some(rest) = total.checked_sub(value) else {
            return Err(WalletError::InsufficientFunds { available: total });
        };
        if rest > 0 {
            outputs.push(Note::new(rest, change_nonce, change_pk));
        }
        let nullifiers =
            InputNullifiers::try_from_iter(inputs.iter().map(|(_, nullifier)| *nullifier))?;
        let opening = ZkTransferOpening {
            inputs: inputs.into_iter().map(|(note, _)| note).collect(),
            outputs,
        };
        Ok((nullifiers, opening, self.root_of(note_set)))
    }

    // The spendable notes of `pks` in `note_set`, largest first. A note a
    // withdrawal waits to spend is left to it: spending it would cancel the
    // withdrawal.
    fn spend_candidates(
        &self,
        note_set: NoteSetIndex,
        pks: impl IntoIterator<Item = impl Borrow<ZkPublicKey>>,
        excluded: &HashSet<NoteNullifier>,
    ) -> Vec<OwnedNote> {
        let mut notes = self
            .notes_owned_in(note_set, pks)
            .into_iter()
            .filter(|owned| {
                !excluded.contains(&owned.nullifier)
                    && !self.is_withdrawing(note_set, &owned.nullifier)
            })
            .collect::<Vec<_>>();
        // Consume large valued notes first to ensure we converge.
        notes.sort_by_key(|owned| -i128::from(owned.note.value));
        notes
    }

    fn ledger_root(&self) -> Fr {
        self.root_of(NoteSetIndex::Ledger)
    }

    pub fn root_of(&self, note_set: NoteSetIndex) -> Fr {
        self.commitments.get(&note_set).map_or_else(
            || CommitmentMmr::new().frontier_root(),
            CommitmentMmr::frontier_root,
        )
    }
}

fn total_value(notes: &[FundingNote]) -> Result<Value, WalletError> {
    notes
        .iter()
        .try_fold(0, |total: Value, funding| {
            total.checked_add(funding.note.value)
        })
        .ok_or_else(|| GasOverflow.into())
}

// The first of `notes`, at most `MAX_INPUTS`, until they cover `value`, and
// their total.
fn covering_prefix<'a>(
    notes: impl Iterator<Item = &'a OwnedNote>,
    value: Value,
) -> Result<(Vec<OwnedNote>, Value), WalletError> {
    let mut inputs = Vec::new();
    let mut total: Value = 0;
    for owned in notes.take(MAX_INPUTS) {
        if total >= value {
            break;
        }
        total = total.checked_add(owned.note.value).ok_or(GasOverflow)?;
        inputs.push(owned.clone());
    }
    Ok((inputs, total))
}

// `owned` with its path brought up to the current root of its set.
fn refreshed(
    commitments: &HashTrieMapSync<NoteSetIndex, CommitmentMmr>,
    owned: &OwnedNote,
) -> Result<OwnedNote, WalletError> {
    let mut owned = owned.clone();
    if let Some(mmr) = commitments.get(&owned.note_set) {
        mmr.refresh_path(&mut owned.path)?;
    }
    Ok(owned)
}

fn current_paths(
    commitments: &HashTrieMapSync<NoteSetIndex, CommitmentMmr>,
    notes: &OwnedNotes,
) -> Result<NotePaths, WalletError> {
    notes
        .iter()
        .map(|(set, notes)| {
            let paths = notes
                .iter()
                .map(|(commitment, owned)| Ok((*commitment, refreshed(commitments, owned)?.path)))
                .collect::<Result<HashTrieMapSync<_, _>, WalletError>>()?;
            Ok((*set, paths))
        })
        .collect()
}

// Append the commitments of `update` to its set, adopting the known ones not
// spent in the set yet, then drop the owned notes whose nullifier it inserted
// and record them as spent.
//
// Only the paths a push settles are rewritten: every other owned note stays
// shared with the state of the parent block.
fn apply_update(
    commitments: &mut HashTrieMapSync<NoteSetIndex, CommitmentMmr>,
    notes: &mut OwnedNotes,
    spent: &mut SpentNullifiers,
    known: &KnownNotes,
    update: &NoteSetUpdate,
) -> Result<(), WalletError> {
    let note_set = update.note_set;
    let mut mmr = commitments.get(&note_set).cloned().unwrap_or_default();
    let mut set_notes = notes.get(&note_set).cloned().unwrap_or_default();

    let push_error = |error: PushWithPathsError| match error {
        PushWithPathsError::MmrFull(_) => WalletError::MmrFull(note_set),
        PushWithPathsError::InvalidTrackedPath(error) => error.into(),
    };
    for commitment in &update.commitments {
        let leaf = mmr.len();
        let (mut settled, mut paths): (Vec<OwnedNote>, Vec<MerklePath>) = set_notes
            .values()
            .filter(|owned| owned.path.is_settled_by(leaf))
            .map(|owned| (owned.clone(), owned.path.clone()))
            .unzip();
        // Only a note the wallet adopts needs a path of its own, which takes a
        // hash for every level of the set. The others take only the hashes of
        // a plain push: a settled path changes at the merge heights alone.
        let adopted = if let Some(known_note) = known
            .get(&note_set)
            .and_then(|known| known.get(commitment))
            .filter(|known| {
                !set_notes.contains_key(commitment) && known.is_adoptable_in(note_set, spent)
            }) {
            let (next, path) = mmr
                .push_with_settled_paths(*commitment, &mut paths)
                .map_err(push_error)?;
            mmr = next;
            Some(OwnedNote {
                note: known_note.note,
                note_set,
                nullifier: known_note.nullifier,
                path,
            })
        } else {
            mmr = mmr
                .push_updating_paths(*commitment, &mut paths)
                .map_err(push_error)?;
            None
        };
        for (owned, path) in settled.iter_mut().zip(paths) {
            owned.path = path;
        }
        for owned in settled.into_iter().chain(adopted) {
            set_notes.insert_mut(owned.note.commitment(), owned);
        }
    }
    commitments.insert_mut(note_set, mmr);

    if !update.nullifiers.is_empty() {
        let by_nullifier = set_notes
            .iter()
            .map(|(commitment, owned)| (owned.nullifier, *commitment))
            .collect::<HashMap<_, _>>();
        let mut set_spent = spent.get(&note_set).cloned().unwrap_or_default();
        for nullifier in &update.nullifiers {
            if let Some(commitment) = by_nullifier.get(nullifier) {
                set_notes.remove_mut(commitment);
                set_spent.insert_mut(*nullifier);
            }
        }
        if !set_spent.is_empty() {
            spent.insert_mut(note_set, set_spent);
        }
    }
    if set_notes.is_empty() {
        notes.remove_mut(&note_set);
    } else {
        notes.insert_mut(note_set, set_notes);
    }
    Ok(())
}

#[derive(Clone)]
pub struct Wallet<KeyId> {
    known_keys: HashMap<ZkPublicKey, KeyId>,
    known_notes: KnownNotes,
    wallet_states: BTreeMap<HeaderId, WalletState>,
    // the parent of each applied block
    parents: HashMap<HeaderId, HeaderId>,
}

impl<KeyId> Wallet<KeyId> {
    pub fn from_genesis(
        known_keys: impl IntoIterator<Item = (ZkPublicKey, KeyId)>,
        known_notes: KnownNotes,
        genesis: HeaderId,
        genesis_notes: &[Note],
        genesis_service_notes: &[Note],
    ) -> Result<Self, WalletError> {
        let known_keys = known_keys.into_iter().collect::<HashMap<_, _>>();
        let wallet_state = WalletState::from_genesis(
            &known_notes,
            genesis_notes,
            genesis_service_notes,
            Epoch::new(0),
        )?;

        info!(
            target: LOG_TARGET,
            ?genesis,
            n_known_keys = known_keys.len(),
            n_known_notes = known_notes.values().map(HashTrieMap::size).sum::<usize>(),
            n_owned_notes = wallet_state.notes.values().map(HashTrieMap::size).sum::<usize>(),
            "initializing wallet with genesis note sets"
        );

        Ok(Self {
            known_keys,
            known_notes,
            wallet_states: [(genesis, wallet_state)].into(),
            parents: HashMap::new(),
        })
    }

    /// Initialize [`Wallet`] from a given [`WalletState`] at LIB
    /// (e.g., restored from persisted state).
    ///
    /// Tracking of the paths of the owned notes starts from the paths
    /// stored in the [`WalletState`]. Persisted Merkle paths are globally
    /// bounded during deserialization. Compatibility with the production
    /// MMR height is validated when active paths are updated.
    pub fn from_lib_wallet_state(
        known_keys: impl IntoIterator<Item = (ZkPublicKey, KeyId)>,
        known_notes: KnownNotes,
        lib: HeaderId,
        wallet_state: WalletState,
    ) -> Self {
        let known_keys = known_keys.into_iter().collect::<HashMap<_, _>>();

        info!(
            target: LOG_TARGET,
            ?lib,
            n_known_keys = known_keys.len(),
            n_known_notes = known_notes.values().map(HashTrieMap::size).sum::<usize>(),
            n_owned_notes = wallet_state.notes.values().map(HashTrieMap::size).sum::<usize>(),
            n_aged_paths = wallet_state.aged_paths.values().map(HashTrieMap::size).sum::<usize>(),
            "initializing wallet with LIB wallet state"
        );

        Self {
            known_keys,
            known_notes,
            wallet_states: [(lib, wallet_state)].into(),
            parents: HashMap::new(),
        }
    }

    #[must_use]
    pub const fn known_keys(&self) -> &HashMap<ZkPublicKey, KeyId> {
        &self.known_keys
    }

    pub fn add_known_key(&mut self, pk: ZkPublicKey, key_id: KeyId) {
        self.known_keys.insert(pk, key_id);
    }

    pub fn add_known_notes(&mut self, notes: impl IntoIterator<Item = KnownNote>) {
        for known_note in notes {
            insert_known_note(&mut self.known_notes, known_note);
        }
    }

    #[must_use]
    pub const fn known_notes(&self) -> &KnownNotes {
        &self.known_notes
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

        let block_wallet_state = self
            .wallet_state_at(block.parent)?
            .apply_block(&self.known_notes, block)?;
        self.wallet_states.insert(block.id, block_wallet_state);
        self.parents.insert(block.id, block.parent);
        Ok(())
    }

    pub fn balance(
        &self,
        tip: HeaderId,
        pk: ZkPublicKey,
    ) -> Result<Option<WalletBalance>, WalletError> {
        let Some(mut balance) = self.wallet_state_at(tip)?.balance(pk) else {
            return Ok(None);
        };
        let spendable = self.spend_state(tip)?.notes;
        balance.pending = balance
            .notes
            .keys()
            .filter(|commitment| {
                !spendable
                    .get(&NoteSetIndex::Ledger)
                    .is_some_and(|notes| notes.contains_key(*commitment))
            })
            .copied()
            .collect();
        Ok(Some(balance))
    }

    /// Funds a transaction with the wallet's notes and returns change to a
    /// wallet-owned key from `funding_pks`.
    #[expect(
        clippy::too_many_arguments,
        reason = "thin passthrough to `WalletState::fund_tx` plus the tip"
    )]
    pub fn fund_tx(
        &self,
        tip: HeaderId,
        tx_builder: &MantleTxBuilder,
        change_pk: ZkPublicKey,
        change_nonce: Fr,
        funding_pks: impl IntoIterator<Item = impl Borrow<ZkPublicKey>>,
        context: &OpsContext,
        excluded: &HashSet<NoteNullifier>,
        priority_fee: impl Into<PriorityFee>,
    ) -> Result<MantleTxBuilder, WalletError> {
        let funding_pks = funding_pks
            .into_iter()
            .map(|pk| *pk.borrow())
            .collect::<Vec<_>>();
        if !funding_pks.contains(&change_pk) || !self.known_keys.contains_key(&change_pk) {
            return Err(WalletError::InvalidChangeKey(change_pk));
        }

        let created = self.created_ledger_notes(tx_builder, &funding_pks);
        self.spend_state(tip)?.fund_tx_from(
            tx_builder,
            &created,
            change_pk,
            change_nonce,
            &funding_pks,
            context,
            excluded,
            priority_fee,
        )
    }

    // The ledger notes under `pks` the Transfers of `tx_builder` create, whose
    // opening the wallet knows, such as the change of a split: the funding
    // Transfer, after them, can spend them. The notes of a withdrawal exist
    // only once it is released, so they fund nothing.
    fn created_ledger_notes(
        &self,
        tx_builder: &MantleTxBuilder,
        pks: &[ZkPublicKey],
    ) -> Vec<FundingNote> {
        tx_builder
            .transfer_outputs()
            .filter(|note| pks.contains(&note.public_key))
            .filter_map(|note| {
                self.known_notes
                    .get(&NoteSetIndex::Ledger)
                    .and_then(|notes| notes.get(&note.commitment()))
            })
            .filter(|known| known.note_set == NoteSetIndex::Ledger)
            .map(|known| FundingNote {
                note: known.note,
                nullifier: known.nullifier,
            })
            .collect()
    }

    pub fn wallet_state_at(&self, tip: HeaderId) -> Result<WalletState, WalletError> {
        self.wallet_states
            .get(&tip)
            .cloned()
            .ok_or(WalletError::UnknownBlock(tip))
    }

    /// The state every spend from `tip` is built and proven against: the block
    /// [`SPEND_ROOT_DEPTH`] below `tip`, or the deepest block the wallet holds
    /// a state of if that is shallower, as after a restart from the LIB. It
    /// holds the notes of that block still unspent at `tip`, and the
    /// withdrawals waiting at `tip`.
    pub fn spend_state(&self, tip: HeaderId) -> Result<WalletState, WalletError> {
        let mut state = self.wallet_state_at(tip)?;
        let unspent = state.notes.clone();
        let spent = state.spent.clone();
        let withdrawals = state.withdrawals.clone();
        let mut block = tip;
        for _ in 0..SPEND_ROOT_DEPTH {
            let Some((parent, parent_state)) = self
                .parents
                .get(&block)
                .and_then(|parent| Some((*parent, self.wallet_states.get(parent)?)))
            else {
                break;
            };
            state = parent_state.clone();
            block = parent;
        }
        state.notes = state
            .notes
            .iter()
            .filter_map(|(set, notes)| {
                let latest = unspent.get(set)?;
                let retained: HashTrieMapSync<_, _> = notes
                    .iter()
                    .filter(|(commitment, _)| latest.contains_key(commitment))
                    .map(|(commitment, owned)| (*commitment, owned.clone()))
                    .collect();
                (!retained.is_empty()).then_some((*set, retained))
            })
            .collect();
        state.spent = spent;
        state.withdrawals = withdrawals;
        Ok(state)
    }

    /// The ledger set root every spend from `tip` names.
    pub fn spend_root(&self, tip: HeaderId) -> Result<Fr, WalletError> {
        Ok(self.spend_state(tip)?.ledger_root())
    }

    /// Prune the wallet states the chain no longer needs once `lib` is its
    /// LIB.
    ///
    /// The wallet keeps the states of `lib`, of its descendants and of the
    /// [`SPEND_ROOT_DEPTH`] blocks right below it, and drops every other one:
    /// the blocks of abandoned forks and the older immutable blocks, whatever
    /// LIB updates were skipped. A spend from a tip near the LIB names the root
    /// of one of the blocks below it, so the LIB advancing while the spend is
    /// built and proven leaves its state in place.
    pub fn prune_states(&mut self, lib: HeaderId) {
        let mut kept: HashSet<HeaderId> =
            core::iter::successors(Some(lib), |block| self.parents.get(block).copied())
                .take(SPEND_ROOT_DEPTH + 1)
                .collect();
        let mut children: HashMap<HeaderId, Vec<HeaderId>> = HashMap::new();
        for (block, parent) in &self.parents {
            if block != parent {
                children.entry(*parent).or_default().push(*block);
            }
        }
        let mut descendants = vec![lib];
        while let Some(block) = descendants.pop() {
            for child in children.get(&block).into_iter().flatten() {
                if kept.insert(*child) {
                    descendants.push(*child);
                }
            }
        }
        let held = self.wallet_states.len();
        self.wallet_states.retain(|block, _| kept.contains(block));
        self.parents.retain(|block, _| kept.contains(block));
        let removed_count = held - self.wallet_states.len();

        if removed_count > 0 {
            tracing::trace!(
                target: LOG_TARGET,
                removed_states = removed_count,
                remaining_states = self.wallet_states.len(),
                "Pruned wallet states for pruned blocks"
            );
        }
    }

    /// Forgets the known notes the wallet state at `lib` holds or has spent:
    /// no block above the LIB appends them again.
    pub fn forget_final_known_notes(&mut self, lib: HeaderId) -> Result<(), WalletError> {
        let lib_state = self.wallet_state_at(lib)?;
        for (set, notes) in self.known_notes.clone().iter() {
            let mut remaining = notes.clone();
            for (commitment, known) in notes.iter() {
                if lib_state
                    .notes
                    .get(set)
                    .is_some_and(|owned| owned.contains_key(commitment))
                    || lib_state
                        .spent
                        .get(set)
                        .is_some_and(|spent| spent.contains(&known.nullifier))
                {
                    remaining.remove_mut(commitment);
                }
            }
            if remaining.is_empty() {
                self.known_notes.remove_mut(set);
            } else {
                self.known_notes.insert_mut(*set, remaining);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletBalance {
    pub balance: Value,
    pub notes: HashMap<NoteCommitment, Value>,
    // the ones of `notes` no spend from this tip can use yet
    pub pending: HashSet<NoteCommitment>,
}

#[cfg(test)]
pub(crate) mod test_utils {
    use lb_core::{
        era::ForkDigest,
        mantle::gas::{Gas, GasProfile},
    };

    use super::*;

    /// The fork digest the transactions of these tests carry.
    pub const FORK_DIGEST: ForkDigest = ForkDigest::new([0x11; 32]);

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

    pub fn pk(v: u64) -> ZkPublicKey {
        ZkPublicKey::new(Fr::from(v))
    }

    pub fn nullifier(v: u64) -> NoteNullifier {
        NoteNullifier(Fr::from(v))
    }

    pub fn known(entries: &[(Note, NoteSetIndex, NoteNullifier)]) -> KnownNotes {
        let mut known = KnownNotes::new_sync();
        for &(note, note_set, nullifier) in entries {
            insert_known_note(
                &mut known,
                KnownNote {
                    note,
                    note_set,
                    nullifier,
                },
            );
        }
        known
    }
}

#[cfg(test)]
mod tests {
    use lb_core::{
        crypto::ZkHasher,
        mantle::{
            Op,
            gas::GasCost,
            ops::{
                channel::inscribe::{Inscription, InscriptionOp},
                pow::PowNullifier,
                sdp::SDPDeclareOp,
            },
            transactions::{GasPrices, tx_list::ops::OpsGasContext},
        },
    };
    use lb_groth16::{AdditiveGroup as _, Field as _};

    use super::*;
    use crate::{
        test_utils::{FORK_DIGEST, GAS_PROFILE, known, nullifier, pk},
        transaction::{WitnessContext, op_witnesses},
    };

    fn commitment(v: u64) -> NoteCommitment {
        NoteCommitment(Fr::from(v))
    }

    fn block(id: u8, parent: u8, epoch: u32, updates: Vec<NoteSetUpdate>) -> WalletBlock {
        WalletBlock {
            id: HeaderId::from([id; 32]),
            parent: HeaderId::from([parent; 32]),
            epoch: Epoch::new(epoch),
            updates,
            revealed: vec![],
            withdrawals: vec![],
        }
    }

    fn channel_set() -> NoteSetIndex {
        NoteSetIndex::Channel(ChannelId::from([2u8; 32]))
    }

    fn withdrawal(set: NoteSetIndex, inputs: InputNullifiers) -> PendingWithdrawal {
        let NoteSetIndex::Channel(channel_id) = set else {
            panic!("withdrawals require a channel");
        };
        PendingWithdrawal { channel_id, inputs }
    }

    fn appended(note_set: NoteSetIndex, commitments: Vec<NoteCommitment>) -> NoteSetUpdate {
        NoteSetUpdate {
            note_set,
            nullifiers: vec![],
            commitments,
        }
    }

    #[test]
    fn apply_block_keeps_the_paths_of_owned_notes_valid() {
        let genesis = Note::new(5, Fr::ZERO, pk(9));
        let owned = Note::new(100, Fr::from(1u64), pk(1));
        let known = known(&[(owned, NoteSetIndex::Ledger, nullifier(1))]);
        let state = WalletState::from_genesis(&known, &[genesis], &[], Epoch::new(0)).unwrap();
        let state = state
            .apply_block(
                &known,
                &block(
                    1,
                    0,
                    0,
                    vec![appended(
                        NoteSetIndex::Ledger,
                        vec![owned.commitment(), commitment(7), commitment(8)],
                    )],
                ),
            )
            .unwrap();
        let root = CommitmentMmr::new()
            .push(genesis.commitment())
            .unwrap()
            .push(owned.commitment())
            .unwrap()
            .push(commitment(7))
            .unwrap()
            .push(commitment(8))
            .unwrap()
            .frontier_root();
        assert_eq!(
            state.commitments[&NoteSetIndex::Ledger].frontier_root(),
            root
        );
        assert!(
            state
                .owned_note(NoteSetIndex::Ledger, &owned.commitment())
                .unwrap()
                .unwrap()
                .path
                .verify::<ZkHasher>(owned.commitment().0, root)
        );
        assert_eq!(
            state.balance(pk(1)),
            Some(WalletBalance {
                balance: 100,
                notes: HashMap::from([(owned.commitment(), 100)]),
                pending: HashSet::new(),
            })
        );
    }

    #[test]
    fn apply_block_drops_a_note_whose_nullifier_is_inserted() {
        let owned = Note::new(100, Fr::from(1u64), pk(1));
        let known = known(&[(owned, NoteSetIndex::Ledger, nullifier(1))]);
        let state = WalletState::from_genesis(&known, &[owned], &[], Epoch::new(0)).unwrap();
        let spend = NoteSetUpdate {
            note_set: NoteSetIndex::Ledger,
            nullifiers: vec![nullifier(1)],
            commitments: vec![commitment(7)],
        };
        let state = state
            .apply_block(&known, &block(1, 0, 0, vec![spend]))
            .unwrap();
        assert!(state.notes.is_empty());
        assert_eq!(state.balance(pk(1)), None);
    }

    fn spend_of(nullifier: NoteNullifier, commitments: Vec<NoteCommitment>) -> NoteSetUpdate {
        NoteSetUpdate {
            note_set: NoteSetIndex::Ledger,
            nullifiers: vec![nullifier],
            commitments,
        }
    }

    // A copy of a spent note has its nullifier, so it is not a payment.
    #[test]
    fn a_repeated_commitment_does_not_restore_a_spent_note() {
        let owned = Note::new(100, Fr::from(1u64), pk(1));
        let known = known(&[(owned, NoteSetIndex::Ledger, nullifier(1))]);
        let state = WalletState::from_genesis(&known, &[owned], &[], Epoch::new(0)).unwrap();

        // Repeated before the spend, it is one note.
        let state = state
            .apply_block(
                &known,
                &block(
                    1,
                    0,
                    0,
                    vec![appended(NoteSetIndex::Ledger, vec![owned.commitment()])],
                ),
            )
            .unwrap();
        assert_eq!(state.balance(pk(1)).unwrap().balance, 100);
        assert_eq!(
            state
                .owned_note(NoteSetIndex::Ledger, &owned.commitment())
                .unwrap()
                .unwrap()
                .path
                .leaf_index(),
            0
        );

        let state = state
            .apply_block(
                &known,
                &block(2, 1, 0, vec![spend_of(nullifier(1), vec![])]),
            )
            .unwrap();
        let state = state
            .apply_block(
                &known,
                &block(
                    3,
                    2,
                    0,
                    vec![appended(NoteSetIndex::Ledger, vec![owned.commitment()])],
                ),
            )
            .unwrap();
        assert!(state.notes.is_empty());
        assert_eq!(state.balance(pk(1)), None);
    }

    #[test]
    fn a_note_received_and_spent_in_one_block_stays_spent() {
        let owned = Note::new(100, Fr::from(1u64), pk(1));
        let known = known(&[(owned, NoteSetIndex::Ledger, nullifier(1))]);
        let state = WalletState::from_genesis(&known, &[], &[], Epoch::new(0)).unwrap();

        let state = state
            .apply_block(
                &known,
                &block(
                    1,
                    0,
                    0,
                    vec![spend_of(
                        nullifier(1),
                        vec![owned.commitment(), owned.commitment()],
                    )],
                ),
            )
            .unwrap();
        assert!(state.notes.is_empty());

        let state = state
            .apply_block(
                &known,
                &block(
                    2,
                    1,
                    0,
                    vec![appended(NoteSetIndex::Ledger, vec![owned.commitment()])],
                ),
            )
            .unwrap();
        assert!(state.notes.is_empty());
    }

    // The spends of a fork stay on it: a sibling of the spend still holds the
    // note, a copy of it included.
    #[test]
    fn a_fork_without_the_spend_holds_the_note() {
        let owned = Note::new(100, Fr::from(1u64), pk(1));
        let known = known(&[(owned, NoteSetIndex::Ledger, nullifier(1))]);
        let mut wallet: Wallet<u8> =
            Wallet::from_genesis([], known, block_id(0), &[owned], &[]).unwrap();
        let repeat = || vec![appended(NoteSetIndex::Ledger, vec![owned.commitment()])];

        wallet
            .apply_block(&block(1, 0, 0, vec![spend_of(nullifier(1), vec![])]))
            .unwrap();
        wallet.apply_block(&block(2, 1, 0, repeat())).unwrap();
        // The sibling of the spend.
        wallet.apply_block(&block(3, 0, 0, repeat())).unwrap();

        let balance_at = |id| {
            wallet
                .wallet_state_at(block_id(id))
                .unwrap()
                .balance(pk(1))
                .map(|balance| balance.balance)
        };
        assert_eq!(balance_at(2), None);
        assert_eq!(balance_at(3), Some(100));
    }

    #[test]
    fn identical_commitments_are_tracked_per_set_across_spends_and_forks() {
        let note = Note::new(100, Fr::from(1u64), pk(1));
        let filler = Note::new(5, Fr::from(2u64), pk(2));
        let nf = nullifier(1);
        let known = known(&[
            (note, NoteSetIndex::Ledger, nf),
            (note, NoteSetIndex::Sdp, nf),
        ]);
        let mut wallet =
            Wallet::<u8>::from_genesis([], known, block_id(0), &[note], &[filler, note]).unwrap();
        let genesis = wallet.wallet_state_at(block_id(0)).unwrap();
        for set in [NoteSetIndex::Ledger, NoteSetIndex::Sdp] {
            let owned = genesis
                .owned_note(set, &note.commitment())
                .unwrap()
                .unwrap();
            assert_eq!(owned.nullifier, nf);
            assert!(
                owned
                    .path
                    .verify::<ZkHasher>(note.commitment().0, genesis.root_of(set))
            );
        }
        let spend = NoteSetUpdate {
            note_set: NoteSetIndex::Ledger,
            nullifiers: vec![nf],
            commitments: vec![],
        };
        wallet.apply_block(&block(1, 0, 0, vec![spend])).unwrap();
        wallet.apply_block(&block(2, 0, 0, vec![])).unwrap();
        let spent = wallet.wallet_state_at(block_id(1)).unwrap();
        let fork = wallet.wallet_state_at(block_id(2)).unwrap();
        let unchanged_parent = wallet.wallet_state_at(block_id(0)).unwrap();
        assert_eq!(genesis.notes, unchanged_parent.notes);
        assert_eq!(genesis.aged_paths, unchanged_parent.aged_paths);
        assert_eq!(genesis.spent, unchanged_parent.spent);
        assert_eq!(
            genesis.notes[&NoteSetIndex::Sdp],
            spent.notes[&NoteSetIndex::Sdp]
        );
        assert_eq!(
            genesis.root_of(NoteSetIndex::Sdp),
            spent.root_of(NoteSetIndex::Sdp)
        );
        assert!(
            spent
                .owned_note(NoteSetIndex::Ledger, &note.commitment())
                .unwrap()
                .is_none()
        );
        assert!(
            spent
                .owned_note(NoteSetIndex::Sdp, &note.commitment())
                .unwrap()
                .is_some()
        );
        assert_eq!(spent.aged_notes().unwrap().len(), 1);
        assert_eq!(fork.aged_notes().unwrap().len(), 2);
        assert!(fork.balance(pk(1)).is_some());
        assert!(spent.balance(pk(1)).is_none());
    }

    #[test]
    fn leadership_witness_uses_the_selected_memberships_path_and_nullifiers() {
        use lb_core::{
            mantle::{note_set::NoteSets, notes::derive_note_nullifier},
            proofs::leader_proof::{LeaderWitnessError, pol_wallet_inputs},
        };
        use lb_key_management_system_keys::keys::{ZkKey, secured_key::SecuredKey as _};
        let key = ZkKey::new(Fr::from(7u64));
        let note = Note::new(100, Fr::from(1u64), key.as_public_key());
        let filler = Note::new(5, Fr::from(2u64), pk(2));
        let nf = derive_note_nullifier(&note.commitment(), &key.nullifier_key());
        let known = known(&[
            (note, NoteSetIndex::Ledger, nf),
            (note, NoteSetIndex::Sdp, nf),
        ]);
        let wallet =
            Wallet::<u8>::from_genesis([], known, block_id(0), &[note], &[filler, note]).unwrap();
        let state = wallet.wallet_state_at(block_id(0)).unwrap();
        let sets = NoteSets::new();
        let ledger = sets
            .ledger()
            .clone()
            .execute_adding(&[note.commitment()])
            .unwrap();
        let sdp = sets
            .sdp()
            .clone()
            .execute_adding(&[filler.commitment(), note.commitment()])
            .unwrap();
        let aged = sets
            .update_ledger(ledger)
            .update_sdp(sdp)
            .end_block(1, 1024)
            .unwrap();
        let ledger_path = &state.aged_paths[&NoteSetIndex::Ledger][&note.commitment()];
        let sdp_path = &state.aged_paths[&NoteSetIndex::Sdp][&note.commitment()];
        for (set, path) in [
            (NoteSetIndex::Ledger, ledger_path),
            (NoteSetIndex::Sdp, sdp_path),
        ] {
            assert!(pol_wallet_inputs(&note, set, &nf, path, &aged, &aged).is_ok());
        }
        assert_eq!(
            pol_wallet_inputs(&note, NoteSetIndex::Sdp, &nf, ledger_path, &aged, &aged)
                .unwrap_err(),
            LeaderWitnessError::AgedPathMismatch(NoteSetIndex::Sdp)
        );
        let spent = aged.ledger().clone().execute_spending(&[nf]).unwrap();
        let latest = aged
            .clone()
            .update_ledger(spent)
            .end_block(2, 1024)
            .unwrap();
        assert_eq!(
            pol_wallet_inputs(
                &note,
                NoteSetIndex::Ledger,
                &nf,
                ledger_path,
                &aged,
                &latest
            )
            .unwrap_err(),
            LeaderWitnessError::Spent
        );
        assert!(pol_wallet_inputs(&note, NoteSetIndex::Sdp, &nf, sdp_path, &aged, &latest).is_ok());
    }

    #[test]
    fn channel_memberships_keep_independent_current_and_aged_paths() {
        use lb_core::mantle::ops::channel::ChannelId;
        let note = Note::new(100, Fr::from(1u64), pk(1));
        let nf = nullifier(1);
        let a = NoteSetIndex::Channel(ChannelId::from([1; 32]));
        let b = NoteSetIndex::Channel(ChannelId::from([2; 32]));
        let known = known(&[(note, a, nf), (note, b, nf)]);
        let mut wallet = Wallet::<u8>::from_genesis([], known, block_id(0), &[], &[]).unwrap();
        wallet
            .apply_block(&block(
                1,
                0,
                0,
                vec![
                    appended(a, vec![note.commitment()]),
                    appended(b, vec![commitment(8), note.commitment()]),
                ],
            ))
            .unwrap();
        wallet.apply_block(&block(2, 1, 1, vec![])).unwrap();
        wallet.apply_block(&block(3, 2, 2, vec![])).unwrap();
        let state = wallet.wallet_state_at(block_id(3)).unwrap();
        for (set, index) in [(a, 0), (b, 1)] {
            let owned = state.owned_note(set, &note.commitment()).unwrap().unwrap();
            assert_eq!(owned.path.leaf_index(), index);
            assert!(
                owned
                    .path
                    .verify::<ZkHasher>(note.commitment().0, state.root_of(set))
            );
            let aged = state
                .aged_paths
                .get(&set)
                .and_then(|paths| paths.get(&note.commitment()))
                .unwrap();
            assert_eq!(aged.leaf_index(), index);
            assert!(aged.verify::<ZkHasher>(note.commitment().0, state.root_of(set)));
        }
        wallet
            .apply_block(&block(
                4,
                3,
                2,
                vec![NoteSetUpdate {
                    note_set: a,
                    nullifiers: vec![nf],
                    commitments: vec![],
                }],
            ))
            .unwrap();
        wallet.apply_block(&block(5, 3, 2, vec![])).unwrap();
        let spent = wallet.wallet_state_at(block_id(4)).unwrap();
        assert!(spent.owned_note(a, &note.commitment()).unwrap().is_none());
        assert!(spent.owned_note(b, &note.commitment()).unwrap().is_some());
        assert_eq!(
            wallet
                .wallet_state_at(block_id(5))
                .unwrap()
                .aged_notes()
                .unwrap()
                .len(),
            2
        );
        wallet.prune_states(block_id(4));
        let surviving = wallet
            .wallet_state_at(block_id(4))
            .unwrap()
            .owned_note(b, &note.commitment())
            .unwrap()
            .unwrap();
        assert!(
            surviving
                .path
                .verify::<ZkHasher>(note.commitment().0, spent.root_of(b))
        );
    }

    #[test]
    fn spending_another_set_does_not_cancel_a_channel_withdrawal() {
        let note = Note::new(10, Fr::ONE, pk(1));
        let nf = nullifier(1);
        let known = known(&[(note, NoteSetIndex::Ledger, nf), (note, channel_set(), nf)]);
        let state = WalletState::from_genesis(&known, &[note], &[], 0.into()).unwrap();
        let state = state
            .apply_block(
                &known,
                &block(
                    1,
                    0,
                    0,
                    vec![appended(channel_set(), vec![note.commitment()])],
                ),
            )
            .unwrap();
        let state = state
            .apply_block(
                &known,
                &WalletBlock {
                    withdrawals: vec![withdrawal(channel_set(), [nf].into())],
                    ..block(2, 1, 0, vec![])
                },
            )
            .unwrap();
        assert!(state.is_withdrawing(channel_set(), &nf));
        assert!(!state.is_withdrawing(NoteSetIndex::Ledger, &nf));
        let state = state
            .apply_block(
                &known,
                &block(
                    3,
                    2,
                    0,
                    vec![NoteSetUpdate {
                        note_set: NoteSetIndex::Ledger,
                        nullifiers: vec![nf],
                        commitments: vec![],
                    }],
                ),
            )
            .unwrap();
        assert!(state.is_withdrawing(channel_set(), &nf));
        assert!(
            state
                .owned_note(channel_set(), &note.commitment())
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn null_channel_withdrawals_are_not_tracked() {
        use lb_core::mantle::ops::channel::{NULL_CHANNEL_ID, withdraw::ChannelWithdrawOp};

        let invalid = ChannelWithdrawOp {
            channel_id: NULL_CHANNEL_ID,
            inputs: [nullifier(1)].into(),
            ..ChannelWithdrawOp::sample()
        };
        let valid = ChannelWithdrawOp {
            channel_id: ChannelId::from([9; 32]),
            inputs: [nullifier(1), nullifier(2)].into(),
            ..ChannelWithdrawOp::sample()
        };
        assert_eq!(
            pending_withdrawals(
                [
                    OpRef::ChannelWithdraw(&valid),
                    OpRef::ChannelWithdraw(&invalid),
                    OpRef::ChannelWithdraw(&valid),
                ]
                .into_iter()
            ),
            vec![
                PendingWithdrawal {
                    channel_id: valid.channel_id,
                    inputs: valid.inputs.clone()
                };
                2
            ]
        );
        let note = Note::new(10, Fr::ONE, pk(1));
        let null_set = NoteSetIndex::Channel(NULL_CHANNEL_ID);
        let known = known(&[(note, null_set, nullifier(1))]);
        let parent = WalletState::from_genesis(&known, &[], &[], Epoch::new(0))
            .unwrap()
            .apply_block(
                &known,
                &block(1, 0, 0, vec![appended(null_set, vec![note.commitment()])]),
            )
            .unwrap();
        let child = parent
            .apply_block(
                &known,
                &WalletBlock {
                    withdrawals: vec![PendingWithdrawal {
                        channel_id: NULL_CHANNEL_ID,
                        inputs: invalid.inputs,
                    }],
                    ..block(2, 1, 0, vec![])
                },
            )
            .unwrap();
        assert!(child.withdrawals.is_empty());
    }

    #[test]
    fn epoch_change_rotates_the_aged_paths() {
        let owned = Note::new(100, Fr::from(1u64), pk(1));
        let known = known(&[(owned, NoteSetIndex::Ledger, nullifier(1))]);
        // root of the ledger set holding `owned` then
        // commitment(1)..=commitment(n)
        let root_at = |n: u64| {
            (1..=n)
                .fold(
                    CommitmentMmr::new().push(owned.commitment()).unwrap(),
                    |mmr, v| mmr.push(commitment(v)).unwrap(),
                )
                .frontier_root()
        };
        let aged_root_is = |state: &WalletState, n: u64| {
            state.aged_paths[&NoteSetIndex::Ledger][&owned.commitment()]
                .verify::<ZkHasher>(owned.commitment().0, root_at(n))
        };
        let append = |state: &WalletState, id: u8, epoch: u32, v: u64| {
            state
                .apply_block(
                    &known,
                    &block(
                        id,
                        id - 1,
                        epoch,
                        vec![appended(NoteSetIndex::Ledger, vec![commitment(v)])],
                    ),
                )
                .unwrap()
        };

        let state = WalletState::from_genesis(&known, &[owned], &[], Epoch::new(0)).unwrap();
        let state = append(&state, 1, 0, 1);
        assert!(aged_root_is(&state, 0));
        let state = append(&state, 2, 1, 2); // epoch 1 uses the genesis sets
        assert!(aged_root_is(&state, 0));
        let state = append(&state, 3, 2, 3); // epoch 2 uses the sets after the last block of epoch 0
        assert!(aged_root_is(&state, 1));
        let state = append(&state, 4, 4, 4); // epochs skipped: the sets of the parent
        assert!(aged_root_is(&state, 3));
        assert_eq!(state.aged_notes().unwrap().len(), 1);
    }

    #[test]
    fn aged_notes_of_a_later_epoch_are_those_its_first_block_will_use() {
        let owned = Note::new(100, Fr::from(1u64), pk(1));
        let known = known(&[(owned, NoteSetIndex::Ledger, nullifier(1))]);
        let state = WalletState::from_genesis(&known, &[owned], &[], Epoch::new(0)).unwrap();
        let state = state
            .apply_block(
                &known,
                &block(
                    1,
                    0,
                    1,
                    vec![appended(NoteSetIndex::Ledger, vec![commitment(1)])],
                ),
            )
            .unwrap();
        let state = state
            .apply_block(
                &known,
                &block(
                    2,
                    1,
                    1,
                    vec![appended(NoteSetIndex::Ledger, vec![commitment(2)])],
                ),
            )
            .unwrap();
        for epoch in 1..=3 {
            let first_block = state
                .apply_block(&known, &block(3, 2, epoch, vec![]))
                .unwrap();
            assert_eq!(
                state.aged_notes_at(Epoch::new(epoch)),
                first_block.aged_notes(),
                "epoch {epoch}"
            );
        }
    }

    #[test]
    fn notes_of_a_new_channel_set_start_from_an_empty_mmr() {
        let channel_note = Note::new(50, Fr::from(2u64), pk(1));
        let known = known(&[(channel_note, channel_set(), nullifier(2))]);
        let state = WalletState::from_genesis(&known, &[], &[], Epoch::new(0)).unwrap();
        let state = state
            .apply_block(
                &known,
                &block(
                    1,
                    0,
                    0,
                    vec![appended(
                        channel_set(),
                        vec![commitment(4), channel_note.commitment()],
                    )],
                ),
            )
            .unwrap();
        let root = CommitmentMmr::new()
            .push(commitment(4))
            .unwrap()
            .push(channel_note.commitment())
            .unwrap()
            .frontier_root();
        assert!(
            state
                .owned_note(channel_set(), &channel_note.commitment())
                .unwrap()
                .unwrap()
                .path
                .verify::<ZkHasher>(channel_note.commitment().0, root)
        );
        assert_eq!(state.balance(pk(1)), None);
    }

    #[test]
    fn spending_one_withdrawal_input_only_cancels_its_group_and_set() {
        use lb_core::mantle::ops::channel::ChannelId;

        let first = NoteSetIndex::Channel(ChannelId::from([1; 32]));
        let second = NoteSetIndex::Channel(ChannelId::from([2; 32]));
        let one = Note::new(3, Fr::from(1u64), pk(1));
        let two = Note::new(4, Fr::from(2u64), pk(1));
        let known = known(&[
            (one, first, nullifier(1)),
            (two, first, nullifier(4)),
            (one, second, nullifier(1)),
        ]);
        let parent = WalletState::from_genesis(&known, &[], &[], Epoch::new(0))
            .unwrap()
            .apply_block(
                &known,
                &block(
                    1,
                    0,
                    0,
                    vec![
                        appended(first, vec![one.commitment(), two.commitment()]),
                        appended(second, vec![one.commitment()]),
                    ],
                ),
            )
            .unwrap()
            .apply_block(
                &known,
                &WalletBlock {
                    withdrawals: vec![
                        withdrawal(first, [nullifier(1), nullifier(2)].into()),
                        withdrawal(first, [nullifier(4), nullifier(5)].into()),
                        withdrawal(first, [nullifier(1), nullifier(9)].into()),
                        withdrawal(second, [nullifier(1)].into()),
                    ],
                    ..block(2, 1, 0, vec![])
                },
            )
            .unwrap();
        let child = parent
            .apply_block(
                &known,
                &block(
                    3,
                    2,
                    0,
                    vec![NoteSetUpdate {
                        note_set: first,
                        nullifiers: vec![nullifier(1)],
                        commitments: vec![],
                    }],
                ),
            )
            .unwrap();
        assert_eq!(parent.withdrawals[&first].len(), 3);
        assert_eq!(child.withdrawals[&first].len(), 1);
        assert!(!child.is_withdrawing(first, &nullifier(1)));
        assert!(child.is_withdrawing(first, &nullifier(4)));
        assert!(child.is_withdrawing(second, &nullifier(1)));
        assert!(parent.is_withdrawing(first, &nullifier(1)));
        let unchanged = parent
            .apply_block(
                &known,
                &block(4, 2, 0, vec![appended(first, vec![commitment(77)])]),
            )
            .unwrap();
        assert_eq!(unchanged.withdrawals, parent.withdrawals);
        let both = parent
            .apply_block(
                &known,
                &block(
                    5,
                    2,
                    0,
                    vec![
                        NoteSetUpdate {
                            note_set: first,
                            nullifiers: vec![nullifier(1)],
                            commitments: vec![],
                        },
                        NoteSetUpdate {
                            note_set: second,
                            nullifiers: vec![nullifier(1)],
                            commitments: vec![],
                        },
                    ],
                ),
            )
            .unwrap();
        assert_eq!(both.withdrawals[&first].len(), 1);
        assert!(!both.withdrawals.contains_key(&second));
        assert!(both.is_withdrawing(first, &nullifier(4)));
    }

    // A note a withdrawal on chain waits to spend is not spent by anything
    // else until the withdrawal is released or cancelled.
    #[test]
    fn withdrawing_notes_are_kept_out_of_spends_until_release_or_cancellation() {
        let released = Note::new(3, Fr::from(1u64), pk(1));
        let free = Note::new(2, Fr::from(2u64), pk(1));
        let cancelled = Note::new(4, Fr::from(3u64), pk(1));
        let known = known(&[
            (released, channel_set(), nullifier(1)),
            (free, channel_set(), nullifier(2)),
            (cancelled, channel_set(), nullifier(3)),
        ]);
        let spend = |state: &WalletState, value| {
            state
                .note_set_spend(
                    NoteSetSpend {
                        note_set: channel_set(),
                        appended: vec![],
                        outputs: vec![Note::new(value, Fr::from(4u64), pk(2))],
                        excess: 0,
                        change_pk: pk(1),
                        change_nonce: Fr::from(5u64),
                        holder_pks: vec![pk(1)],
                    },
                    &known,
                    &HashSet::new(),
                )
                .map(|(_, opening, _)| opening.inputs)
        };
        let spent = |nullifiers| NoteSetUpdate {
            note_set: channel_set(),
            nullifiers,
            commitments: vec![],
        };

        // two withdrawals are posted, one sharing a note of somebody else
        let state = WalletState::from_genesis(&known, &[], &[], Epoch::new(0))
            .unwrap()
            .apply_block(
                &known,
                &block(
                    1,
                    0,
                    0,
                    vec![appended(
                        channel_set(),
                        vec![
                            released.commitment(),
                            free.commitment(),
                            cancelled.commitment(),
                        ],
                    )],
                ),
            )
            .unwrap()
            .apply_block(
                &known,
                &WalletBlock {
                    withdrawals: vec![
                        withdrawal(channel_set(), [nullifier(1)].into()),
                        withdrawal(channel_set(), [nullifier(3), nullifier(9)].into()),
                        // of nobody the wallet knows
                        withdrawal(channel_set(), [nullifier(8)].into()),
                    ],
                    ..block(2, 1, 0, vec![])
                },
            )
            .unwrap();
        assert_eq!(state.withdrawals[&channel_set()].len(), 2);
        assert!(state.is_withdrawing(channel_set(), &nullifier(1)));
        assert!(!state.is_withdrawing(channel_set(), &nullifier(2)));
        assert_eq!(spend(&state, 1), Ok(vec![free]));
        assert_eq!(
            spend(&state, 3),
            Err(WalletError::InsufficientFunds { available: 2 })
        );

        // the release of the first spends its note
        let state = state
            .apply_block(&known, &block(3, 2, 0, vec![spent(vec![nullifier(1)])]))
            .unwrap();
        assert!(!state.is_withdrawing(channel_set(), &nullifier(1)));
        assert!(state.is_withdrawing(channel_set(), &nullifier(3)));
        assert_eq!(
            spend(&state, 3),
            Err(WalletError::InsufficientFunds { available: 2 })
        );

        // a step spending the other note of the second cancels it
        let state = state
            .apply_block(&known, &block(4, 3, 0, vec![spent(vec![nullifier(9)])]))
            .unwrap();
        assert!(state.withdrawals.is_empty());
        assert_eq!(spend(&state, 3), Ok(vec![cancelled]));
    }

    #[test]
    fn exact_note_split_leaves_the_largest_note_to_fund_the_fee() {
        let small = Note::new(1, Fr::from(1u64), pk(1));
        let large = Note::new(1000, Fr::from(2u64), pk(1));
        let known = known(&[
            (small, NoteSetIndex::Ledger, nullifier(1)),
            (large, NoteSetIndex::Ledger, nullifier(2)),
        ]);
        let state = WalletState::from_genesis(&known, &[small, large], &[], Epoch::new(0)).unwrap();
        let (_, opening) = state
            .exact_note_split(
                1,
                pk(1),
                Fr::from(3u64),
                pk(1),
                Fr::from(4u64),
                [pk(1)],
                &HashSet::new(),
            )
            .unwrap();
        assert_eq!(opening.inputs, vec![small]);
    }

    #[test]
    fn exact_note_split_takes_one_larger_note_when_the_smaller_ones_fall_short() {
        let dust: Vec<Note> = (1..=4)
            .map(|nonce| Note::new(1, Fr::from(nonce), pk(1)))
            .collect();
        let large = Note::new(1000, Fr::from(5u64), pk(1));
        let known = known(
            &dust
                .iter()
                .chain([&large])
                .zip(1..)
                .map(|(note, seed)| (*note, NoteSetIndex::Ledger, nullifier(seed)))
                .collect::<Vec<_>>(),
        );
        let genesis: Vec<Note> = dust.iter().copied().chain([large]).collect();
        let state = WalletState::from_genesis(&known, &genesis, &[], Epoch::new(0)).unwrap();
        let (_, opening) = state
            .exact_note_split(
                500,
                pk(1),
                Fr::from(6u64),
                pk(1),
                Fr::from(7u64),
                [pk(1)],
                &HashSet::new(),
            )
            .unwrap();
        assert_eq!(opening.inputs, vec![large]);
    }

    #[test]
    fn revealed_notes_come_from_reward_events_and_declarations() {
        use lb_core::sdp::ServiceType;

        let pow = Note::new(20, Fr::from(3u64), pk(2));
        let blend = Note::new(21, Fr::from(4u64), pk(2));
        let events: Events = [
            Event::from(BlockEvent::LeaderRewardPaid {
                commitment: NoteCommitment(Fr::from(9u64)),
                value: 10,
            }),
            Event::from(HeaderEvent::SdpRewardDistributed {
                service_type: ServiceType::BlendNetwork,
                note: blend,
            }),
            Event::from(TxEvent::new(
                TxHash::from([1; 32]),
                [2; 32],
                TxEventPayload::PoWRewardClaimed {
                    pow_nullifier: PowNullifier::from(Fr::ONE),
                    note: pow,
                },
            )),
        ]
        .into_iter()
        .collect();
        let declaration = SDPDeclareOp::sample();
        assert_eq!(
            revealed_notes(&events, std::iter::once(OpRef::SDPDeclare(&declaration))),
            vec![
                RevealedNote::Ledger(blend),
                RevealedNote::Ledger(pow),
                RevealedNote::Sdp(declaration.service_note())
            ]
        );
    }

    /// Two transfers within a single transaction where the second consumes
    /// the first's change. After applying the block, the intermediate note
    /// must not appear in the wallet's notes, only the final notes of the
    /// second transfer remain.
    #[test]
    fn test_apply_block_dependent_ops_within_tx() {
        let alice = pk(1);
        let bob = pk(2);
        let genesis = HeaderId::from([0; 32]);
        // Op A: 100 to alice. Op B: spends it, 30 to bob and 70 back to alice.
        let intermediate = Note::new(100, Fr::from(1u64), alice);
        let to_bob = Note::new(30, Fr::from(2u64), bob);
        let change = Note::new(70, Fr::from(3u64), alice);
        let known = known(&[
            (intermediate, NoteSetIndex::Ledger, nullifier(1)),
            (to_bob, NoteSetIndex::Ledger, nullifier(2)),
            (change, NoteSetIndex::Ledger, nullifier(3)),
        ]);
        let mut wallet =
            Wallet::from_genesis([(alice, 1), (bob, 2)], known, genesis, &[], &[]).unwrap();

        // The ledger reports the block's appends and nullifiers in execution
        // order.
        let block = block(
            1,
            0,
            0,
            vec![NoteSetUpdate {
                note_set: NoteSetIndex::Ledger,
                nullifiers: vec![nullifier(1)],
                commitments: vec![
                    intermediate.commitment(),
                    to_bob.commitment(),
                    change.commitment(),
                ],
            }],
        );
        wallet.apply_block(&block).unwrap();

        let alice_balance = wallet.balance(block.id, alice).unwrap().unwrap();
        assert_eq!(alice_balance.balance, 70);
        assert!(!alice_balance.notes.contains_key(&intermediate.commitment()));

        let bob_balance = wallet.balance(block.id, bob).unwrap().unwrap();
        assert_eq!(bob_balance.balance, 30);
    }

    fn context(gas_prices: GasPrices) -> OpsContext {
        OpsContext {
            gas_context: OpsGasContext::new(HashMap::new(), gas_prices, GAS_PROFILE),
        }
    }

    // `tx_builder` funded by one note of value 0, to price its funding
    // Transfer.
    fn with_zero_input(tx_builder: &MantleTxBuilder) -> MantleTxBuilder {
        tx_builder
            .clone()
            .extend_funding_inputs(
                Fr::ZERO,
                [FundingNote {
                    note: Note::new(0, Fr::ZERO, pk(0)),
                    nullifier: nullifier(0),
                }],
            )
            .unwrap()
    }

    // The funding Transfer, which `build` appends last.
    fn funding_transfer(tx_builder: MantleTxBuilder) -> TransferOp {
        match tx_builder.build(FORK_DIGEST).unwrap().iter().last() {
            Some(Op::Transfer(transfer_op)) => transfer_op.clone(),
            _ => panic!("last op must be a transfer"),
        }
    }

    fn wallet_state_of(notes: &[(Note, NoteSetIndex, NoteNullifier)]) -> WalletState {
        let known = known(notes);
        let in_set = |note_set| {
            notes
                .iter()
                .filter(|(_, set, _)| *set == note_set)
                .map(|(note, _, _)| *note)
                .collect::<Vec<_>>()
        };
        WalletState::from_genesis(
            &known,
            &in_set(NoteSetIndex::Ledger),
            &in_set(NoteSetIndex::Sdp),
            Epoch::new(0),
        )
        .unwrap()
    }

    fn block_id(id: u8) -> HeaderId {
        HeaderId::from([id; 32])
    }

    fn ledger_root_at(wallet: &Wallet<u8>, id: u8) -> Fr {
        wallet.wallet_state_at(block_id(id)).unwrap().ledger_root()
    }

    // A wallet of `genesis` on a chain of `len` blocks, each appending one
    // commitment, or the commitment of a note of `younger` at its block.
    fn wallet_on_chain(
        known: KnownNotes,
        genesis: &[Note],
        younger: &[(u8, Note)],
        len: u8,
    ) -> Wallet<u8> {
        let mut wallet = Wallet::from_genesis([], known, block_id(0), genesis, &[]).unwrap();
        for id in 1..=len {
            let appended_note = younger
                .iter()
                .find(|(at, _)| *at == id)
                .map_or_else(|| commitment(id.into()), |(_, note)| note.commitment());
            wallet
                .apply_block(&block(
                    id,
                    id - 1,
                    0,
                    vec![appended(NoteSetIndex::Ledger, vec![appended_note])],
                ))
                .unwrap();
        }
        wallet
    }

    /// A wallet holding one note covering an exact amount and the fees: the
    /// split of the exact amount consumes the note, and the funding spends the
    /// change of the split through the buffer of the transaction.
    #[test]
    fn the_fees_of_a_split_are_funded_from_its_change() {
        let (alice, bob) = (pk(1), pk(2));
        let note = Note::new(100_000, Fr::from(1u64), alice);
        let mut known = known(&[(note, NoteSetIndex::Ledger, nullifier(1))]);
        let mut wallet =
            Wallet::from_genesis([(alice, 1)], known.clone(), block_id(0), &[note], &[]).unwrap();
        let state = wallet.spend_state(block_id(0)).unwrap();
        let (split, opening) = state
            .exact_note_split(
                100,
                alice,
                Fr::from(2u64),
                alice,
                Fr::from(3u64),
                [alice],
                &HashSet::new(),
            )
            .unwrap();
        let [exact, change] = opening.outputs[..] else {
            panic!("the split creates the exact note and its change");
        };
        let split_notes = [
            KnownNote {
                note: exact,
                note_set: NoteSetIndex::Ledger,
                nullifier: nullifier(2),
            },
            KnownNote {
                note: change,
                note_set: NoteSetIndex::Ledger,
                nullifier: nullifier(3),
            },
        ];
        wallet.add_known_notes(split_notes);
        for split_note in split_notes {
            insert_known_note(&mut known, split_note);
        }
        // The exact note is spent on, as a deposit or a declaration spends it.
        let paid = Note::new(100, Fr::from(4u64), bob);
        let builder = MantleTxBuilder::new()
            .push_op_with_opening(Op::Transfer(split), opening)
            .unwrap()
            .push_op_with_opening(
                Op::Transfer(TransferOp::new(
                    [nullifier(2)].into(),
                    [paid.commitment()].into(),
                    state.ledger_root(),
                    0,
                )),
                ZkTransferOpening {
                    inputs: vec![exact],
                    outputs: vec![paid],
                },
            )
            .unwrap();
        let context = context(GasPrices::new(1, 1));

        let funded = wallet
            .fund_tx(
                block_id(0),
                &builder,
                alice,
                Fr::from(5u64),
                [alice],
                &context,
                &HashSet::new(),
                0,
            )
            .unwrap();

        assert_eq!(
            funded.funding_inputs(),
            [FundingNote {
                note: change,
                nullifier: nullifier(3)
            }]
        );
        let fee = funded.minimum_gas_cost(&context).unwrap().into_inner();
        assert_eq!(funded.net_balance(), i128::from(fee));
        // What the note held is paid, burned as the fee, or returned as change.
        let returned = funding_transfer(funded.clone()).outputs;
        let fee_change = Note::new(change.value - fee, Fr::from(5u64), alice);
        assert_eq!(returned, [fee_change.commitment()].into());
        assert_eq!(paid.value + fee + fee_change.value, note.value);
        // The funding Transfer is proven over the change the split appended.
        let openings = funded.openings();
        let witnesses = op_witnesses(
            &state,
            &known,
            &funded.build(FORK_DIGEST).unwrap(),
            &openings,
            &WitnessContext::default(),
            Fr::from(77u64),
        )
        .unwrap();
        assert_eq!(witnesses.len(), 3);
        let input = &witnesses[2].witness.inputs()[0];
        assert_eq!((input.nonce, input.value), (change.nonce, change.value));
    }

    // The note a withdrawal pays out exists only once the withdrawal is
    // released, so its fee is paid from a note the ledger already holds.
    #[test]
    fn the_fees_of_a_withdrawal_are_not_funded_from_its_output() {
        use lb_core::mantle::ops::channel::{ChannelId, withdraw::ChannelWithdrawOp};

        let alice = pk(1);
        let held = Note::new(100_000, Fr::from(1u64), alice);
        let withdrawn = Note::new(500_000, Fr::from(2u64), alice);
        let output = Note::new(500_000, Fr::from(3u64), alice);
        let mut wallet = Wallet::from_genesis(
            [(alice, 1)],
            known(&[(held, NoteSetIndex::Ledger, nullifier(1))]),
            block_id(0),
            &[held],
            &[],
        )
        .unwrap();
        wallet.add_known_notes([KnownNote {
            note: output,
            note_set: NoteSetIndex::Ledger,
            nullifier: nullifier(3),
        }]);
        let builder = MantleTxBuilder::new()
            .push_op_with_opening(
                Op::ChannelWithdraw(ChannelWithdrawOp {
                    channel_id: ChannelId::from([2u8; 32]),
                    inputs: [nullifier(2)].into(),
                    outputs: [output.commitment()].into(),
                    commitment_merkle_root: Fr::ZERO,
                }),
                ZkTransferOpening {
                    inputs: vec![withdrawn],
                    outputs: vec![output],
                },
            )
            .unwrap();

        let funded = wallet
            .fund_tx(
                block_id(0),
                &builder,
                alice,
                Fr::from(4u64),
                [alice],
                &context(GasPrices::new(1, 1)),
                &HashSet::new(),
                0,
            )
            .unwrap();

        assert_eq!(
            funded.funding_inputs(),
            [FundingNote {
                note: held,
                nullifier: nullifier(1)
            }]
        );
    }

    #[test]
    fn sdp_spend_does_not_exclude_the_identical_ledger_note_from_funding() {
        use lb_core::mantle::{
            batch::test_utils::batch_verify,
            notes::derive_note_nullifier,
            ops::{ZkTransferProof, sdp::SDPWithdrawOp, zk_transfer::defer_zk_transfer},
        };
        use lb_key_management_system_keys::keys::{ZkKey, secured_key::SecuredKey as _};

        let key = ZkKey::new(Fr::from(7u64));
        let alice = key.as_public_key();
        let note = Note::new(100_000, Fr::from(1u64), alice);
        let returned = Note::new(note.value, Fr::from(2u64), alice);
        let nf = derive_note_nullifier(&note.commitment(), &key.nullifier_key());
        let openings = known(&[
            (note, NoteSetIndex::Ledger, nf),
            (note, NoteSetIndex::Sdp, nf),
        ]);
        let wallet = Wallet::from_genesis(
            [(alice, 1)],
            openings.clone(),
            block_id(0),
            &[note],
            &[note],
        )
        .unwrap();
        let builder = MantleTxBuilder::new()
            .push_op_with_opening(
                Op::SDPWithdraw(SDPWithdrawOp {
                    service_note_nullifier: nf,
                    outputs: [returned.commitment()].into(),
                    excess_value: 0,
                    ..SDPWithdrawOp::sample()
                }),
                ZkTransferOpening {
                    inputs: vec![note],
                    outputs: vec![returned],
                },
            )
            .unwrap();
        let funded = wallet
            .fund_tx(
                block_id(0),
                &builder,
                alice,
                Fr::from(4u64),
                [alice],
                &context(GasPrices::new(1, 1)),
                &HashSet::new(),
                0,
            )
            .unwrap();
        assert_eq!(funded.funding_inputs()[0].nullifier, nf);
        let state = wallet.wallet_state_at(block_id(0)).unwrap();
        let ops = funded.clone().build(FORK_DIGEST).unwrap();
        let witnesses = op_witnesses(
            &state,
            &openings,
            &ops,
            &funded.openings(),
            &WitnessContext::default(),
            Fr::from(77u64),
        )
        .unwrap();
        assert_eq!(witnesses.len(), 2);
        for witness in witnesses {
            let proof = ZkTransferProof::new(key.sign(&witness.witness).unwrap());
            let deferred = match &ops[witness.op_index] {
                Op::SDPWithdraw(withdraw) => defer_zk_transfer(
                    &proof,
                    [&withdraw.service_note_nullifier],
                    &withdraw.outputs,
                    withdraw.excess_value,
                    witness.witness.tx_commitment_root(),
                    Fr::from(77u64),
                ),
                Op::Transfer(transfer) => defer_zk_transfer(
                    &proof,
                    &transfer.inputs,
                    &transfer.outputs,
                    transfer.excess_value,
                    witness.witness.tx_commitment_root(),
                    Fr::from(77u64),
                ),
                _ => panic!("unexpected funded operation"),
            }
            .unwrap();
            batch_verify(deferred).unwrap();
        }
    }

    #[test]
    fn a_spend_survives_a_fork_of_its_tip_block() {
        let alice = pk(1);
        let note = Note::new(10000, Fr::from(1u64), alice);
        let known = known(&[(note, NoteSetIndex::Ledger, nullifier(1))]);
        let mut wallet = wallet_on_chain(known.clone(), &[note], &[], 40);
        wallet.add_known_key(alice, 1);
        let context = context(GasPrices::new(1, 1));
        let fund = |wallet: &Wallet<u8>, tip: u8| {
            wallet
                .fund_tx(
                    block_id(tip),
                    &MantleTxBuilder::new(),
                    alice,
                    Fr::from(3u64),
                    [alice],
                    &context,
                    &HashSet::new(),
                    0,
                )
                .unwrap()
        };

        let funded = fund(&wallet, 40);
        let root = funding_transfer(funded.clone()).commitment_merkle_root;
        assert_eq!(root, ledger_root_at(&wallet, 36));

        // Block 40 loses to a sibling, which the block of the root is an
        // ancestor of.
        wallet
            .apply_block(&block(
                41,
                39,
                0,
                vec![appended(NoteSetIndex::Ledger, vec![commitment(99)])],
            ))
            .unwrap();
        let openings = funded.openings();
        let ops = funded.build(FORK_DIGEST).unwrap();
        let witnesses = op_witnesses(
            &wallet.spend_state(block_id(40)).unwrap(),
            &known,
            &ops,
            &openings,
            &WitnessContext::default(),
            Fr::from(77u64),
        )
        .unwrap();
        assert_eq!(witnesses[0].witness.tx_commitment_root(), root);
        let path_at_root = wallet
            .wallet_state_at(block_id(36))
            .unwrap()
            .owned_note(NoteSetIndex::Ledger, &note.commitment())
            .unwrap()
            .unwrap()
            .path;
        assert!(path_at_root.verify::<ZkHasher>(note.commitment().0, root));
        assert_eq!(
            witnesses[0].witness.inputs()[0].path_and_selectors[0].0,
            path_at_root.siblings()[0]
        );

        // The LIB advancing to 38 keeps the states of the blocks right below
        // it, so a spend from 40 still names the root of 36, and drops
        // the deeper ones.
        wallet.prune_states(block_id(38));
        assert_eq!(
            funding_transfer(fund(&wallet, 40)).commitment_merkle_root,
            root
        );
        assert!(wallet.wallet_state_at(block_id(34)).is_ok());
        assert!(wallet.wallet_state_at(block_id(33)).is_err());
        // They leave once the LIB moves past them.
        wallet.prune_states(block_id(40));
        assert!(wallet.wallet_state_at(block_id(35)).is_err());
        assert_eq!(
            funding_transfer(fund(&wallet, 40)).commitment_merkle_root,
            root
        );
    }

    #[test]
    fn a_lib_jumping_past_the_kept_blocks_drops_them() {
        let mut wallet = wallet_on_chain(known(&[]), &[], &[], 40);
        wallet.prune_states(block_id(30));
        wallet.prune_states(block_id(38));
        for id in 0..34 {
            assert!(wallet.wallet_state_at(block_id(id)).is_err());
        }
        for id in 34..=40 {
            assert!(wallet.wallet_state_at(block_id(id)).is_ok());
        }
    }

    #[test]
    fn a_note_spent_above_the_root_is_not_spendable() {
        let alice = pk(1);
        let note = Note::new(50_000, Fr::from(1u64), alice);
        let known = known(&[(note, NoteSetIndex::Ledger, nullifier(1))]);
        let mut wallet = wallet_on_chain(known, &[note], &[], 40);
        wallet.add_known_key(alice, 1);
        let spend = NoteSetUpdate {
            note_set: NoteSetIndex::Ledger,
            nullifiers: vec![nullifier(1)],
            commitments: vec![],
        };
        wallet.apply_block(&block(41, 40, 0, vec![spend])).unwrap();

        assert_eq!(
            wallet
                .fund_tx(
                    block_id(41),
                    &MantleTxBuilder::new(),
                    alice,
                    Fr::from(3u64),
                    [alice],
                    &context(GasPrices::new(1, 1)),
                    &HashSet::new(),
                    0,
                )
                .unwrap_err(),
            WalletError::InsufficientFunds { available: 0 }
        );
    }

    #[test]
    fn appended_copy_respects_tip_spends_and_note_set_identity() {
        let alice = pk(1);
        let note = Note::new(50_000, Fr::from(1u64), alice);
        let nf = nullifier(1);
        let openings = known(&[
            (note, NoteSetIndex::Ledger, nf),
            (note, NoteSetIndex::Sdp, nf),
        ]);
        let mut wallet = Wallet::from_genesis(
            [(alice, 1)],
            openings.clone(),
            block_id(0),
            &[note],
            &[note],
        )
        .unwrap();
        wallet
            .apply_block(&block(
                1,
                0,
                0,
                vec![NoteSetUpdate {
                    note_set: NoteSetIndex::Ledger,
                    nullifiers: vec![nf],
                    commitments: vec![],
                }],
            ))
            .unwrap();
        let state = wallet.spend_state(block_id(1)).unwrap();
        let spend = |note_set| NoteSetSpend {
            note_set,
            appended: vec![note.commitment()],
            outputs: vec![Note::new(note.value, Fr::from(2u64), alice)],
            excess: 0,
            change_pk: alice,
            change_nonce: Fr::from(3u64),
            holder_pks: vec![alice],
        };
        assert_eq!(
            state
                .note_set_spend(spend(NoteSetIndex::Ledger), &openings, &HashSet::new())
                .unwrap_err(),
            WalletError::InsufficientFunds { available: 0 }
        );
        let (inputs, _, _) = state
            .note_set_spend(spend(NoteSetIndex::Sdp), &openings, &HashSet::new())
            .unwrap();
        assert_eq!(inputs.iter().copied().collect::<Vec<_>>(), [nf]);
    }

    #[test]
    fn a_note_is_spendable_once_it_is_four_blocks_below_the_tip() {
        let alice = pk(1);
        let note = Note::new(50_000, Fr::from(2u64), alice);
        let known_notes = known(&[(note, NoteSetIndex::Ledger, nullifier(2))]);
        let mut wallet = wallet_on_chain(known_notes, &[], &[(37, note)], 41);
        wallet.add_known_key(alice, 1);
        let context = context(GasPrices::new(1, 1));
        let fund = |tip: u8| {
            wallet.fund_tx(
                block_id(tip),
                &MantleTxBuilder::new(),
                alice,
                Fr::from(3u64),
                [alice],
                &context,
                &HashSet::new(),
                0,
            )
        };

        assert_eq!(
            fund(40).unwrap_err(),
            WalletError::InsufficientFunds { available: 0 }
        );

        assert_eq!(
            wallet
                .balance(block_id(40), alice)
                .unwrap()
                .unwrap()
                .pending,
            HashSet::from([note.commitment()])
        );

        assert_eq!(
            funding_transfer(fund(41).unwrap()).commitment_merkle_root,
            ledger_root_at(&wallet, 37)
        );
        assert_eq!(
            wallet
                .balance(block_id(41), alice)
                .unwrap()
                .unwrap()
                .pending,
            HashSet::new()
        );
    }

    #[test]
    fn funding_requires_a_wallet_owned_change_key_from_the_funding_keys() {
        let funding_key = pk(1);
        let other_wallet_key = pk(2);
        let recipient_key = pk(3);
        let input = Note::new(100, Fr::from(1u64), funding_key);
        let wallet = Wallet::from_genesis(
            [(funding_key, 1), (other_wallet_key, 2)],
            known(&[(input, NoteSetIndex::Ledger, nullifier(1))]),
            block_id(0),
            &[input],
            &[],
        )
        .unwrap();
        let payment = Note::new(40, Fr::from(2u64), recipient_key);
        let builder = MantleTxBuilder::new().add_ledger_output(payment).unwrap();
        let change_nonce = Fr::from(3u64);
        let context = context(GasPrices::new(0, 0));

        let fund = |change_key, funding_keys: &[ZkPublicKey]| {
            wallet.fund_tx(
                block_id(0),
                &builder,
                change_key,
                change_nonce,
                funding_keys,
                &context,
                &HashSet::new(),
                0,
            )
        };

        assert_eq!(
            fund(recipient_key, &[funding_key, recipient_key]).unwrap_err(),
            WalletError::InvalidChangeKey(recipient_key)
        );
        assert_eq!(
            fund(other_wallet_key, &[funding_key]).unwrap_err(),
            WalletError::InvalidChangeKey(other_wallet_key)
        );

        let funded = fund(funding_key, &[funding_key]).unwrap();
        let change = Note::new(60, change_nonce, funding_key);
        assert_eq!(
            funding_transfer(funded).outputs,
            [payment.commitment(), change.commitment()].into()
        );
    }

    #[test]
    fn test_fund_tx_with_change() {
        let alice = pk(1);
        let ledger_note = Note::new(10000, Fr::from(1u64), alice);
        // A service note of alice, which `fund_tx` must not spend
        let service_note = Note::new(5000, Fr::from(2u64), alice);
        let wallet_state = wallet_state_of(&[
            (ledger_note, NoteSetIndex::Ledger, nullifier(1)),
            (service_note, NoteSetIndex::Sdp, nullifier(2)),
        ]);
        let context = context(GasPrices::new(1, 1));
        let change_nonce = Fr::from(3u64);

        // Fund the transaction
        let funded_tx_builder = wallet_state
            .fund_tx(
                &MantleTxBuilder::new(),
                alice,
                change_nonce,
                [alice],
                &context,
                &HashSet::new(),
                0,
            )
            .unwrap();

        let fee = funded_tx_builder
            .minimum_gas_cost(&context)
            .unwrap()
            .into_inner();
        // The cost with a change note, 6279: 268 bytes at a storage price of 1,
        // and 10 + 4177 + 1758 + 58 + 268 * 30 // 1000 = 6011 Execution
        // Gas at a price of 1.
        assert_eq!(6279, fee);
        assert_eq!(i128::from(fee), funded_tx_builder.net_balance());
        assert_eq!(
            0,
            funded_tx_builder
                .funding_delta_with_priority_fee(&context, 0)
                .unwrap()
        );

        let transfer_op = funding_transfer(funded_tx_builder);
        // ensure alice's ledger note was used to pay the fee
        assert_eq!(transfer_op.inputs, [nullifier(1)].into());
        // ensure change was returned to alice
        assert_eq!(
            transfer_op.outputs,
            [Note::new(10000 - fee, change_nonce, alice).commitment()].into()
        );
    }

    #[test]
    fn test_fund_tx_with_priority_fee_percentage() {
        let alice = pk(1);
        let note = Note::new(10000, Fr::from(1u64), alice);
        let wallet_state = wallet_state_of(&[(note, NoteSetIndex::Ledger, nullifier(1))]);
        let context = context(GasPrices::new(1, 1));
        let change_nonce = Fr::from(3u64);
        let tx_builder = MantleTxBuilder::new();
        let priority_fee_percent = 12;
        let mandatory_fee_without_change = with_zero_input(&tx_builder)
            .minimum_gas_cost(&context)
            .unwrap()
            .into_inner();

        let funded_tx_builder = wallet_state
            .fund_tx(
                &tx_builder,
                alice,
                change_nonce,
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
        assert_eq!(mandatory_fee_without_change, 6188);
        assert_eq!(mandatory_fee, 6279);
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
        assert_eq!(
            funding_transfer(funded_tx_builder).outputs,
            [Note::new(
                10000 - mandatory_fee - priority_fee_amount,
                change_nonce,
                alice
            )
            .commitment()]
            .into()
        );
    }

    #[test]
    fn test_fund_tx_cuts_the_fee_margin_down_to_the_max_fee() {
        let alice = pk(1);
        let note = Note::new(10000, Fr::from(1u64), alice);
        let wallet_state = wallet_state_of(&[(note, NoteSetIndex::Ledger, nullifier(1))]);
        let context = context(GasPrices::new(1, 1));
        // The mandatory fee of the transaction funded with a change output.
        let mandatory_fee = wallet_state
            .fund_tx(
                &MantleTxBuilder::new(),
                alice,
                Fr::from(3u64),
                [alice],
                &context,
                &HashSet::new(),
                0,
            )
            .unwrap()
            .minimum_gas_cost(&context)
            .unwrap()
            .into_inner();

        for max_fee in [mandatory_fee, mandatory_fee + 1] {
            let funded_tx_builder = wallet_state
                .fund_tx(
                    &MantleTxBuilder::new(),
                    alice,
                    Fr::from(3u64),
                    [alice],
                    &context,
                    &HashSet::new(),
                    PriorityFee {
                        percent: DEFAULT_FEE_MARGIN_PERCENT,
                        max_fee: Some(GasCost::new(max_fee)),
                    },
                )
                .unwrap();

            assert_eq!(
                funded_tx_builder
                    .minimum_gas_cost(&context)
                    .unwrap()
                    .into_inner(),
                mandatory_fee
            );
            assert_eq!(funded_tx_builder.tx_fee().unwrap(), GasCost::new(max_fee));
        }
    }

    #[test]
    fn test_fund_tx_no_fee_adds_no_input() {
        let alice = pk(1);
        // The wallet has a spendable note available...
        let note = Note::new(5000, Fr::from(1u64), alice);
        let wallet_state = wallet_state_of(&[(note, NoteSetIndex::Ledger, nullifier(1))]);

        // ...but with zero gas prices a transfer-less transaction owes no fee,
        // so it needs no funding at all.
        let context = context(GasPrices::new(0, 0));
        let tx_builder = MantleTxBuilder::new()
            .push_op(Op::ChannelInscribe(InscriptionOp::sample()))
            .unwrap();

        assert_eq!(0, tx_builder.funding_delta(&context).unwrap());

        let funded_tx_builder = wallet_state
            .fund_tx(
                &tx_builder,
                alice,
                Fr::from(3u64),
                [alice],
                &context,
                &HashSet::new(),
                0,
            )
            .unwrap();

        // No input was pulled in (an added input would push the net balance to
        // 5000) and therefore no change note was added.
        assert_eq!(0, funded_tx_builder.net_balance());

        // No funding Transfer is appended, so the built tx carries no transfer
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
        let wallet_state = wallet_state_of(
            &(1..=4)
                .map(|i| {
                    (
                        Note::new(100, Fr::from(i), alice),
                        NoteSetIndex::Ledger,
                        nullifier(i),
                    )
                })
                .collect::<Vec<_>>(),
        );
        let context = context(GasPrices::new(1, 1));

        // Add a costly inscription
        let tx_builder = MantleTxBuilder::new()
            .push_op(Op::ChannelInscribe(InscriptionOp {
                inscription: Inscription::new_unchecked(vec![0xAB; 1000]),
                ..InscriptionOp::sample()
            }))
            .unwrap();

        // Fund the transaction
        let fund_attempt = wallet_state.fund_tx(
            &tx_builder,
            alice,
            Fr::from(5u64),
            [alice],
            &context,
            &HashSet::new(),
            0,
        );

        assert_eq!(
            fund_attempt.unwrap_err(),
            WalletError::InsufficientFunds { available: 400 }
        );
    }

    #[test]
    fn test_fund_tx_zero_funds() {
        let alice = pk(1);
        let wallet_state = wallet_state_of(&[]);

        // Use non-zero gas prices so the transaction actually owes a fee and
        // therefore needs funding.
        let context = context(GasPrices::new(1, 1));

        // Fund the transaction
        let fund_attempt = wallet_state.fund_tx(
            &MantleTxBuilder::new(),
            alice,
            Fr::from(1u64),
            [alice],
            &context,
            &HashSet::new(),
            0,
        );

        assert_eq!(
            fund_attempt.unwrap_err(),
            WalletError::InsufficientFunds { available: 0 }
        );
    }

    #[test]
    fn test_fund_tx_all_service_notes() {
        let alice = pk(1);
        let service_note = Note::new(5000, Fr::from(1u64), alice);
        let channel_note = Note::new(5000, Fr::from(2u64), alice);
        let known = known(&[
            (service_note, NoteSetIndex::Sdp, nullifier(1)),
            (channel_note, channel_set(), nullifier(2)),
        ]);
        // alice only owns a service note and a channel note, which are not in
        // the ledger set, so `fund_tx` must not spend them
        let wallet_state = WalletState::from_genesis(&known, &[], &[service_note], Epoch::new(0))
            .unwrap()
            .apply_block(
                &known,
                &block(
                    1,
                    0,
                    0,
                    vec![appended(channel_set(), vec![channel_note.commitment()])],
                ),
            )
            .unwrap();

        // Use non-zero gas prices so the transaction actually owes a fee and
        // therefore needs funding.
        let context = context(GasPrices::new(1, 1));

        // Fund the transaction
        let fund_attempt = wallet_state.fund_tx(
            &MantleTxBuilder::new(),
            alice,
            Fr::from(3u64),
            [alice],
            &context,
            &HashSet::new(),
            0,
        );

        assert_eq!(
            fund_attempt.unwrap_err(),
            WalletError::InsufficientFunds { available: 0 }
        );
    }

    #[test]
    fn test_fund_tx_respects_pk_list() {
        let alice = pk(1);
        let bob = pk(2);
        let wallet_state = wallet_state_of(&[(
            Note::new(1_000_000, Fr::from(1u64), bob),
            NoteSetIndex::Ledger,
            nullifier(1),
        )]);

        // Use non-zero gas prices so the transaction actually owes a fee and
        // therefore needs funding.
        let context = context(GasPrices::new(1, 1));
        let tx_builder = MantleTxBuilder::new();

        // Attempt to fund the transaction with Alice's notes.
        let fund_attempt = wallet_state.fund_tx(
            &tx_builder,
            alice,
            Fr::from(2u64),
            [alice],
            &context,
            &HashSet::new(),
            0,
        );

        assert_eq!(
            fund_attempt.unwrap_err(),
            WalletError::InsufficientFunds { available: 0 }
        );

        // Fund the transaction with Bob's notes.
        wallet_state
            .fund_tx(
                &tx_builder,
                bob,
                Fr::from(2u64),
                [bob],
                &context,
                &HashSet::new(),
                0,
            )
            .unwrap(); // succesfully funded;
    }

    #[test]
    fn test_fund_tx_unfundable_region() {
        let alice = pk(1);
        let change_nonce = Fr::from(2u64);
        let context = context(GasPrices::new(1, 1));
        let tx_builder = MantleTxBuilder::new();
        let fund = |value| {
            wallet_state_of(&[(
                Note::new(value, Fr::from(1u64), alice),
                NoteSetIndex::Ledger,
                nullifier(1),
            )])
            .fund_tx(
                &tx_builder,
                alice,
                change_nonce,
                [alice],
                &context,
                &HashSet::new(),
                0,
            )
        };

        // Determine gas cost without change note
        let cost_without_change = with_zero_input(&tx_builder)
            .minimum_gas_cost(&context)
            .unwrap()
            .into_inner();
        // 236 bytes at a storage price of 1, and 10 + 4177 + 1758 + 236 * 30 //
        // 1000 = 5952 Execution Gas at a price of 1.
        assert_eq!(6188, cost_without_change);

        // We can fund the tx if the note value is exactly the gas cost without
        // change note
        let funded_tx_wo_change = fund(cost_without_change).unwrap(); // successfully funded the tx

        // verify that no change output was used.
        assert_eq!(
            funding_transfer(funded_tx_wo_change).outputs,
            OutputCommitments::default()
        );

        // Determine gas cost with change note
        let cost_with_change = with_zero_input(&tx_builder)
            .with_dummy_change_note()
            .unwrap()
            .minimum_gas_cost(&context)
            .unwrap()
            .into_inner();
        assert_eq!(6279, cost_with_change);

        for value in cost_without_change + 1..=cost_with_change {
            // this region of note values will fail to fund the tx.
            assert_eq!(
                fund(value).unwrap_err(),
                WalletError::InsufficientFunds { available: value }
            );
        }

        // We can fund the tx if the note value exceeds gas cost with change
        // note
        let funded_tx_with_change = fund(cost_with_change + 1).unwrap(); // successfully funded the tx

        // verify that indeed a change output was used.
        assert_eq!(
            funding_transfer(funded_tx_with_change).outputs,
            [Note::new(1, change_nonce, alice).commitment()].into()
        );
    }
}
