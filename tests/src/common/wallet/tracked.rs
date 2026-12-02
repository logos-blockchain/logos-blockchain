use std::collections::{BTreeMap, HashMap, HashSet};

use lb_core::mantle::{TxHash, notes::NoteNullifier};
use lb_wallet::OwnedNote;
use serde::{Deserialize, Serialize};

use super::{
    TrackedWallet, TrackedWalletState, WalletId, WalletReservedInputs, WalletStateView,
    chain::{
        state::{TrackedWalletKeys, WalletUtxos},
        state_cache::WalletChainStateCache,
    },
};

/// Collection of wallets tracked from a chain view.
///
/// This is the wallet-facing entry point for code that needs observed wallet
/// state, submitted transactions, and chain cache state without
/// coordinating those maps directly.
#[derive(Debug, Default)]
pub struct TrackedWallets {
    wallets: HashMap<WalletId, TrackedWallet>,
    chain_state_cache: WalletChainStateCache,
    submitted_tx_hashes: HashMap<WalletId, Vec<TxHash>>,
}

impl TrackedWallets {
    pub fn record_wallet_reservation(
        &mut self,
        wallet_id: impl Into<WalletId>,
        tx_hash: TxHash,
        reserved_inputs: WalletReservedInputs,
        spent_fee: u64,
    ) -> RecordedWalletSubmission {
        let wallet_id = wallet_id.into();
        let (sender_inputs, scenario_fee_inputs) =
            reserved_inputs.into_sender_and_fee_sponsor_inputs();
        let sender_reserved_inputs = sender_inputs.clone();

        self.reserve_wallet_inputs(wallet_id.clone(), sender_inputs);
        self.record_submitted_tx_hash(wallet_id.clone(), tx_hash);
        self.record_spent_fee(wallet_id, spent_fee);

        RecordedWalletSubmission {
            sender_reserved_inputs,
            fee_sponsor_reserved_inputs: scenario_fee_inputs,
        }
    }

    pub(crate) fn record_wallet_reservations(
        &mut self,
        wallet_id: impl Into<WalletId>,
        submissions: impl IntoIterator<Item = (TxHash, WalletReservedInputs, u64)>,
    ) -> Vec<OwnedNote> {
        let wallet_id = wallet_id.into();
        let mut sender_inputs = Vec::new();
        let mut fee_sponsor_inputs = Vec::new();
        let mut tx_hashes = Vec::new();
        let mut spent_fees = Vec::new();

        for (tx_hash, reserved_inputs, spent_fee) in submissions {
            let (sender, fee_sponsor) = reserved_inputs.into_sender_and_fee_sponsor_inputs();
            sender_inputs.extend(sender);
            fee_sponsor_inputs.extend(fee_sponsor);
            tx_hashes.push(tx_hash);
            spent_fees.push(spent_fee);
        }

        if tx_hashes.is_empty() {
            return fee_sponsor_inputs;
        }

        let wallet = self.wallets.entry(wallet_id.clone()).or_default();
        wallet.reserve_utxos(sender_inputs);
        for spent_fee in spent_fees {
            wallet.record_fee_spent(spent_fee);
        }
        self.submitted_tx_hashes
            .entry(wallet_id)
            .or_default()
            .extend(tx_hashes);

        fee_sponsor_inputs
    }

    pub(crate) fn release_wallet_reserved_inputs_if_unspent(
        &mut self,
        wallet_name: &str,
        note_ids: &HashSet<NoteNullifier>,
    ) -> Vec<OwnedNote> {
        let Some(wallet) = self.wallet_mut(wallet_name) else {
            return Vec::new();
        };
        let on_chain_note_ids = wallet
            .on_chain_utxos()
            .into_iter()
            .map(|utxo| utxo.nullifier)
            .filter(|note_id| note_ids.contains(note_id))
            .collect::<HashSet<_>>();
        wallet.release_reserved_note_ids(&on_chain_note_ids)
    }

    pub fn clear_encumbrances(&mut self, wallet_name: &str) {
        self.clear_pending_state(wallet_name);
    }

    #[must_use]
    pub fn submitted_tx_hashes_for(&self, wallet_name: &str) -> &[TxHash] {
        self.submitted_tx_hashes
            .get(wallet_name)
            .map_or(&[], Vec::as_slice)
    }

    #[must_use]
    pub fn submitted_tx_hashes(&self) -> HashSet<TxHash> {
        self.submitted_tx_hashes
            .values()
            .flat_map(|hashes| hashes.iter().copied())
            .collect()
    }

    #[must_use]
    pub fn total_tracked_spent_fees(&self) -> u64 {
        self.wallets
            .values()
            .map(TrackedWallet::total_spent_fees)
            .sum()
    }

    #[must_use]
    pub fn tracked_spent_fees_for(&self, wallet_name: &str) -> Option<u64> {
        self.wallet(wallet_name)
            .map(TrackedWallet::total_spent_fees)
    }

    #[must_use]
    pub fn diagnostics(&self) -> WalletDiagnostics {
        let pending_states = self
            .wallets
            .iter()
            .filter(|(_, wallet)| wallet.has_pending_state())
            .map(|(wallet_id, wallet)| {
                let state = wallet.pending_summary();
                WalletPendingStateDiagnostics {
                    wallet_id: wallet_id.clone(),
                    reserved_utxos: state.reserved_utxos,
                    tracked_spent_fees: state.tracked_spent_fees,
                }
            })
            .collect();

        let utxo_snapshots = self
            .chain_state_cache
            .utxo_snapshots()
            .iter()
            .map(|(block_hash, snapshot)| WalletUtxoSnapshotDiagnostics {
                block_hash: block_hash.clone(),
                header_id: snapshot.header_id().to_owned(),
                non_empty_wallets: snapshot
                    .iter()
                    .filter(|(_, utxos)| !utxos.is_empty())
                    .map(|(wallet_id, utxos)| (wallet_id.clone(), utxos.len()))
                    .collect(),
            })
            .collect();

        let header_heights = self
            .chain_state_cache
            .header_heights()
            .iter()
            .map(|(node_name, heights)| {
                let mut heights = heights.values().copied().collect::<Vec<_>>();
                heights.sort_unstable();
                (node_name.clone(), heights)
            })
            .collect();

        WalletDiagnostics {
            utxo_snapshot_count: self.utxo_snapshot_count(),
            pending_wallet_count: self.pending_wallet_count(),
            header_height_node_count: self.header_height_node_count(),
            pending_states,
            utxo_snapshots,
            header_heights,
        }
    }

    /// Export tracked wallet state for persistence by higher-level test code.
    ///
    /// The exported state intentionally omits transient chain sync caches;
    /// those are rebuilt from subsequent block observations after restore.
    #[must_use]
    pub fn to_state(&self) -> TrackedWalletsState {
        TrackedWalletsState {
            wallets: self
                .wallets
                .iter()
                .map(|(wallet_id, wallet)| (wallet_id.clone(), wallet.to_state()))
                .collect(),
            submitted_tx_hashes: self.submitted_tx_hashes.clone(),
        }
    }

    /// Replace tracked wallet state from a previously exported state value.
    ///
    /// Chain sync caches are cleared because they are runtime-derived, while
    /// wallet UTXOs, reservations, fees, and submitted transaction hashes are
    /// restored from `state`.
    pub fn replace_from_state(&mut self, state: TrackedWalletsState) {
        self.wallets = state
            .wallets
            .into_iter()
            .map(|(wallet_id, wallet)| (wallet_id, TrackedWallet::from_state(wallet)))
            .collect();
        self.submitted_tx_hashes = state.submitted_tx_hashes;
        self.chain_state_cache = WalletChainStateCache::default();
    }

    pub(crate) fn record_observed_wallets_utxos(
        &mut self,
        header_id: String,
        wallet_utxos: impl IntoIterator<Item = (WalletId, Vec<OwnedNote>)>,
    ) {
        let wallet_utxos = wallet_utxos.into_iter().collect::<Vec<_>>();

        self.chain_state_cache
            .record_wallets_utxos(header_id, wallet_utxos.iter().cloned());

        for (wallet_id, utxos) in wallet_utxos {
            if !utxos.is_empty() {
                self.ensure_wallet(wallet_id.clone());
            }

            if let Some(wallet) = self.wallet_mut(wallet_id.as_str()) {
                wallet.replace_on_chain_utxos(utxos);
            }
        }
    }

    pub(crate) fn replace_current_wallets_utxos(
        &mut self,
        wallet_utxos: impl IntoIterator<Item = (WalletId, Vec<OwnedNote>)>,
    ) {
        for (wallet_id, utxos) in wallet_utxos {
            self.ensure_wallet(wallet_id.clone());
            if let Some(wallet) = self.wallet_mut(wallet_id.as_str()) {
                wallet.replace_on_chain_utxos(utxos);
            }
        }
    }

    pub(crate) fn replace_spendable_wallets_utxos(
        &mut self,
        wallet_utxos: impl IntoIterator<Item = (WalletId, Vec<OwnedNote>)>,
    ) {
        for (wallet_id, utxos) in wallet_utxos {
            if let Some(wallet) = self.wallet_mut(wallet_id.as_str()) {
                wallet.replace_spendable_utxos(utxos);
            }
        }
    }

    pub(crate) fn record_header_height(&mut self, node_name: &str, header_id: &str, height: u64) {
        self.chain_state_cache
            .record_header_height(node_name, header_id, height);
    }

    #[must_use]
    pub(crate) fn current_wallet_states(
        &self,
        tracked_wallets: impl IntoIterator<Item = TrackedWalletKeys>,
    ) -> BTreeMap<WalletId, WalletStateView> {
        let mut observations = BTreeMap::new();

        for tracked_wallet in tracked_wallets {
            let wallet_id = tracked_wallet.wallet_id();
            let observation = self.current_wallet_state(wallet_id);

            observations.insert(wallet_id.clone(), observation);
        }

        observations
    }

    fn ensure_wallet(&mut self, wallet_id: impl Into<WalletId>) {
        self.wallets.entry(wallet_id.into()).or_default();
    }

    fn wallet(&self, wallet_id: &str) -> Option<&TrackedWallet> {
        self.wallets.get(wallet_id)
    }

    fn wallet_mut(&mut self, wallet_id: &str) -> Option<&mut TrackedWallet> {
        self.wallets.get_mut(wallet_id)
    }

    fn current_wallet_state(&self, wallet_id: &WalletId) -> WalletStateView {
        self.wallet(wallet_id.as_str()).map_or_else(
            || WalletStateView::new(wallet_id.clone(), Vec::new(), Vec::new(), Vec::new()),
            |wallet| wallet.state_view(wallet_id.clone()),
        )
    }

    fn reserve_wallet_inputs(
        &mut self,
        wallet_id: impl Into<WalletId>,
        reserved_utxos: impl IntoIterator<Item = OwnedNote>,
    ) {
        let wallet_id = wallet_id.into();
        self.ensure_wallet(wallet_id.clone());
        if let Some(wallet) = self.wallet_mut(wallet_id.as_str()) {
            wallet.reserve_utxos(reserved_utxos.into_iter().collect());
        }
    }

    fn record_spent_fee(&mut self, wallet_id: impl Into<WalletId>, spent_fee: u64) {
        let wallet_id = wallet_id.into();
        if let Some(wallet) = self.wallet_mut(wallet_id.as_str()) {
            wallet.record_fee_spent(spent_fee);
        }
    }

    fn record_submitted_tx_hash(&mut self, wallet_id: WalletId, tx_hash: TxHash) {
        self.submitted_tx_hashes
            .entry(wallet_id)
            .or_default()
            .push(tx_hash);
    }

    fn clear_pending_state(&mut self, wallet_name: &str) {
        if let Some(wallet) = self.wallet_mut(wallet_name) {
            wallet.clear_pending_state();
        }
    }

    #[must_use]
    fn utxo_snapshot_count(&self) -> usize {
        self.chain_state_cache.utxo_snapshot_count()
    }

    #[must_use]
    fn pending_wallet_count(&self) -> usize {
        self.wallets
            .values()
            .filter(|wallet| wallet.has_pending_state())
            .count()
    }

    #[must_use]
    fn header_height_node_count(&self) -> usize {
        self.chain_state_cache.header_height_node_count()
    }
}

pub struct RecordedWalletSubmission {
    sender_reserved_inputs: Vec<OwnedNote>,
    fee_sponsor_reserved_inputs: Vec<OwnedNote>,
}

impl RecordedWalletSubmission {
    #[must_use]
    pub fn sender_reserved_inputs(&self) -> &[OwnedNote] {
        &self.sender_reserved_inputs
    }

    #[must_use]
    pub fn fee_sponsor_reserved_inputs(&self) -> &[OwnedNote] {
        &self.fee_sponsor_reserved_inputs
    }

    #[must_use]
    pub fn into_fee_sponsor_reserved_inputs(self) -> Vec<OwnedNote> {
        self.fee_sponsor_reserved_inputs
    }
}

pub struct WalletDiagnostics {
    pub utxo_snapshot_count: usize,
    pub pending_wallet_count: usize,
    pub header_height_node_count: usize,
    pub pending_states: Vec<WalletPendingStateDiagnostics>,
    pub utxo_snapshots: Vec<WalletUtxoSnapshotDiagnostics>,
    pub header_heights: Vec<(String, Vec<u64>)>,
}

/// Serializable state for all tracked wallets.
///
/// This is the wallet module's export/import shape. Snapshot-specific code may
/// store it, but the type itself is not tied to any snapshot store.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TrackedWalletsState {
    wallets: HashMap<WalletId, TrackedWalletState>,
    submitted_tx_hashes: HashMap<WalletId, Vec<TxHash>>,
}

impl TrackedWalletsState {
    #[must_use]
    pub fn from_wallet_utxos(wallet_utxos: WalletUtxos) -> Self {
        Self {
            wallets: wallet_utxos
                .into_iter()
                .map(|(wallet_id, utxos)| {
                    let mut wallet = TrackedWallet::new();
                    wallet.replace_on_chain_utxos(utxos);
                    (wallet_id, wallet.to_state())
                })
                .collect(),
            submitted_tx_hashes: HashMap::new(),
        }
    }

    #[must_use]
    pub fn to_wallet_utxos(&self) -> WalletUtxos {
        self.wallets
            .iter()
            .map(|(wallet_id, wallet)| {
                (
                    wallet_id.clone(),
                    TrackedWallet::from_state(wallet.clone()).on_chain_utxos(),
                )
            })
            .collect()
    }

    #[must_use]
    pub fn filtered_to_wallets(&self, wallet_ids: &HashSet<WalletId>) -> Self {
        Self {
            wallets: self
                .wallets
                .iter()
                .filter(|(wallet_id, _)| wallet_ids.contains(*wallet_id))
                .map(|(wallet_id, wallet)| (wallet_id.clone(), wallet.clone()))
                .collect(),
            submitted_tx_hashes: self
                .submitted_tx_hashes
                .iter()
                .filter(|(wallet_id, _)| wallet_ids.contains(*wallet_id))
                .map(|(wallet_id, tx_hashes)| (wallet_id.clone(), tx_hashes.clone()))
                .collect(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.wallets.is_empty() && self.submitted_tx_hashes.is_empty()
    }
}

pub struct WalletPendingStateDiagnostics {
    pub wallet_id: WalletId,
    pub reserved_utxos: usize,
    pub tracked_spent_fees: u64,
}

pub struct WalletUtxoSnapshotDiagnostics {
    pub block_hash: String,
    pub header_id: String,
    pub non_empty_wallets: Vec<(WalletId, usize)>,
}

#[cfg(test)]
mod tests {
    use lb_core::mantle::{Note, note_set::NoteSetIndex};
    use lb_groth16::Fr;
    use lb_key_management_system_service::keys::ZkPublicKey;
    use lb_mmr::MerklePath;

    use super::*;

    fn utxo(value: u64, output_index: u64) -> OwnedNote {
        OwnedNote {
            note: Note::new(value, Fr::from(output_index), ZkPublicKey::zero()),
            note_set: NoteSetIndex::Ledger,
            nullifier: NoteNullifier(Fr::from(output_index)),
            path: MerklePath::try_new(0, Vec::new()).expect("an empty path is bounded"),
        }
    }

    fn reserved_count(wallets: &TrackedWallets) -> usize {
        wallets
            .diagnostics()
            .pending_states
            .into_iter()
            .find(|state| state.wallet_id.as_str() == "sender")
            .expect("sender wallet should have pending state")
            .reserved_utxos
    }

    #[test]
    fn batched_wallet_bookkeeping_matches_per_submission_semantics() {
        let sender_a = utxo(10, 0);
        let sender_b = utxo(20, 1);
        let sender_c = utxo(30, 2);
        let sponsor_a = utxo(40, 3);
        let sponsor_b = utxo(50, 4);
        let submissions = vec![
            (
                TxHash([1; 32]),
                WalletReservedInputs::new(vec![sender_a, sender_b.clone()], vec![sponsor_a]),
                7,
            ),
            (
                TxHash([2; 32]),
                WalletReservedInputs::new(vec![sender_b, sender_c], vec![sponsor_b]),
                11,
            ),
        ];

        let mut per_submission = TrackedWallets::default();
        let mut expected_sponsors = Vec::new();
        for (tx_hash, reserved_inputs, spent_fee) in &submissions {
            expected_sponsors.extend(
                per_submission
                    .record_wallet_reservation(
                        "sender",
                        *tx_hash,
                        reserved_inputs.clone(),
                        *spent_fee,
                    )
                    .into_fee_sponsor_reserved_inputs(),
            );
        }

        let mut batched = TrackedWallets::default();
        let actual_sponsors = batched.record_wallet_reservations("sender", submissions);

        assert_eq!(
            per_submission.submitted_tx_hashes_for("sender"),
            batched.submitted_tx_hashes_for("sender")
        );
        assert_eq!(per_submission.total_tracked_spent_fees(), 18);
        assert_eq!(
            per_submission.total_tracked_spent_fees(),
            batched.total_tracked_spent_fees()
        );
        assert_eq!(reserved_count(&per_submission), 3);
        assert_eq!(reserved_count(&batched), 3);
        assert_eq!(
            expected_sponsors
                .iter()
                .map(|utxo| utxo.nullifier)
                .collect::<Vec<_>>(),
            actual_sponsors
                .iter()
                .map(|utxo| utxo.nullifier)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn releasing_owned_unspent_inputs_preserves_spent_and_other_reservations() {
        let spent_input = utxo(20, 0);
        let workload_input = utxo(30, 1);
        let other_input = utxo(40, 2);
        let mut wallets = TrackedWallets::default();
        wallets.replace_current_wallets_utxos([(
            "sender".into(),
            vec![
                spent_input.clone(),
                workload_input.clone(),
                other_input.clone(),
            ],
        )]);
        wallets.record_wallet_reservations(
            "sender",
            [
                (
                    TxHash([12; 32]),
                    WalletReservedInputs::new(vec![spent_input.clone()], Vec::new()),
                    0,
                ),
                (
                    TxHash([13; 32]),
                    WalletReservedInputs::new(vec![workload_input.clone()], Vec::new()),
                    0,
                ),
                (
                    TxHash([14; 32]),
                    WalletReservedInputs::new(vec![other_input.clone()], Vec::new()),
                    0,
                ),
            ],
        );
        wallets.replace_current_wallets_utxos([(
            "sender".into(),
            vec![workload_input.clone(), other_input],
        )]);

        let released = wallets.release_wallet_reserved_inputs_if_unspent(
            "sender",
            &HashSet::from([spent_input.nullifier, workload_input.nullifier]),
        );
        assert_eq!(
            released
                .iter()
                .map(|note| note.nullifier)
                .collect::<HashSet<_>>(),
            HashSet::from([workload_input.nullifier])
        );
        let state = wallets
            .wallets
            .get("sender")
            .expect("sender wallet exists")
            .state_view("sender");
        assert_eq!(
            state
                .balance(super::super::WalletOutputState::OnChain)
                .value,
            70
        );
        assert_eq!(
            state
                .balance(super::super::WalletOutputState::Reserved)
                .value,
            40
        );
        assert_eq!(
            state
                .balance(super::super::WalletOutputState::Available)
                .value,
            30
        );
    }
}
