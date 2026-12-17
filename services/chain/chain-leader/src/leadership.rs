use std::{
    collections::HashMap,
    fmt::{Debug, Display},
    sync::Arc,
    time::Instant,
};

use futures::{StreamExt as _, stream};
use lb_chain_service::{
    EpochStateQueryResult,
    api::{CryptarchiaServiceApi, CryptarchiaServiceData},
};
use lb_core::{
    header::HeaderId,
    mantle::{Utxo, ledger::NoteId},
    proofs::leader_proof::{
        Error as LeaderProofError, Groth16LeaderProof, LeaderPrivate, LeaderPublic,
    },
    sdp::blend::{PolEpochState, PolEpochStateSource},
};
use lb_cryptarchia_engine::{Epoch, Slot};
use lb_key_management_system_service::{
    api::KmsServiceApi, backend::preload::KeyId, keys::Ed25519Key,
    operators::zk::leader::BuildPrivateInputsWithLeaderKey,
};
use lb_ledger::{
    ConsensusExcludedKeys, EpochState, UtxoTree,
    config::{EraScheduledConfig, config_for_epoch},
};
use lb_log_targets::{chain, diagnostic::BLEND_REACHABILITY};
use lb_time_service::{EpochSlotTickStream, SlotTick, TimeServiceMessage};
use lb_utils::tokio::task::spawn_blocking;
use lb_wallet_service::{
    UtxoWithKeyId,
    api::{WalletApi, WalletApiError, WalletServiceData},
};
use overwatch::services::{AsServiceId, relay::OutboundRelay};
#[cfg(test)]
pub use pol_tests::{single_era, test_config};
use rand::rngs::OsRng;
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinError,
};

use crate::{
    WinningPolEpochSlots, WinningPolSlotStream, WinningSlotFuture,
    kms::{KmsAdapter, PreloadKmsService},
    metrics,
};

const LOG_TARGET: &str = chain::leader::LEADERSHIP;

/// The wallet's aged UTXOs grouped by the key they lead with, so that the KMS
/// runs the lottery of a slot on all the UTXOs of a key at once.
pub struct LotteryNotes {
    by_key: Vec<KeyNotes>,
}

struct KeyNotes {
    key_id: KeyId,
    utxos: Arc<[(Utxo, NoteId)]>,
    /// The index of each of `utxos` in the aged UTXOs.
    indices: Vec<usize>,
}

impl LotteryNotes {
    #[must_use]
    pub fn new(aged: &[UtxoWithKeyId]) -> Self {
        let mut groups: HashMap<&KeyId, usize> = HashMap::new();
        let mut by_key: Vec<(&KeyId, Vec<_>, Vec<_>)> = Vec::new();
        for (index, aged) in aged.iter().enumerate() {
            let group = *groups.entry(&aged.key_id).or_insert_with(|| {
                by_key.push((&aged.key_id, Vec::new(), Vec::new()));
                by_key.len() - 1
            });
            let (_, utxos, indices) = &mut by_key[group];
            utxos.push((aged.utxo, aged.note_id));
            indices.push(index);
        }
        Self {
            by_key: by_key
                .into_iter()
                .map(|(key_id, utxos, indices)| KeyNotes {
                    key_id: key_id.clone(),
                    utxos: utxos.into(),
                    indices,
                })
                .collect(),
        }
    }

    /// The indices of the aged UTXOs winning the slot of `public_inputs`, in
    /// ascending order. The UTXOs of a key the KMS fails to check are left
    /// out.
    pub async fn winners<RuntimeServiceId>(
        &self,
        public_inputs: LeaderPublic,
        kms: &(impl KmsAdapter<RuntimeServiceId, KeyId = KeyId> + Sync),
    ) -> Vec<usize> {
        let mut winners = Vec::new();
        for KeyNotes {
            key_id,
            utxos,
            indices,
        } in &self.by_key
        {
            match kms
                .find_lottery_winners(key_id.clone(), Arc::clone(utxos), public_inputs)
                .await
            {
                Ok(won) => winners.extend(won.into_iter().map(|index| indices[index])),
                Err(e) => {
                    metrics::consensus_proposals_create_failed("leadership_check");
                    tracing::error!(
                        target: LOG_TARGET,
                        "Failed to check the {} UTXOs of key {key_id} for slot {}: {e:?}",
                        utxos.len(),
                        public_inputs.slot,
                    );
                }
            }
        }
        winners.sort_unstable();
        winners
    }
}

/// Return a leadership proof and signing key if the current slot is a winning
/// one for any of the eligible UTXOs, for use in a block proposal.
///
/// If the slot is not a winning one, it returns `Ok(None)`.
#[expect(
    clippy::cognitive_complexity,
    reason = "TODO: address this in a dedicated refactor"
)]
pub async fn build_proof_for<Wallet, RuntimeServiceId>(
    utxos: &[UtxoWithKeyId],
    latest_tree: &UtxoTree,
    epoch_state: &EpochState,
    slot: Slot,
    wallet: &WalletApi<Wallet, RuntimeServiceId>,
    kms: &(impl KmsAdapter<RuntimeServiceId, KeyId = KeyId> + Sync),
) -> Result<Option<(Groth16LeaderProof, Ed25519Key)>, BuildProofError>
where
    Wallet: WalletServiceData,
    RuntimeServiceId: Debug + Display + Sync + AsServiceId<Wallet>,
{
    let start = Instant::now();
    let public_inputs = public_inputs_for_slot(epoch_state, slot, latest_tree);
    let winners = LotteryNotes::new(utxos).winners(public_inputs, kms).await;
    tracing::trace!(
        target: LOG_TARGET,
        "Leadership scan completed in {:.2?} - slot: {}, eligible: {}, winning: {}",
        start.elapsed(),
        slot.into_inner(),
        utxos.len(),
        winners.len(),
    );

    for index in winners {
        let UtxoWithKeyId {
            utxo,
            key_id,
            note_id,
        } = &utxos[index];
        tracing::debug!(
            target: LOG_TARGET,
            "leader for slot {:?}, {:?}/{:?}",
            slot,
            utxo.note.value,
            epoch_state.total_stake()
        );

        let (private_inputs, leader_signing_key) = match kms
            .build_private_inputs_for_winning_utxo_and_slot(
                key_id.clone(),
                utxo,
                epoch_state,
                public_inputs,
                latest_tree,
            )
            .await
        {
            Ok(result) => result,
            Err(e) => {
                metrics::consensus_proposals_create_failed("private_inputs");
                tracing::error!(
                    target: LOG_TARGET,
                    "Failed to build private inputs for winning utxo {:?} for {slot:?}: {e:?}",
                    note_id,
                );
                continue;
            }
        };

        let voucher_cm = match wallet.generate_new_voucher().await {
            Ok(voucher_cm) => voucher_cm,
            Err(e) => {
                metrics::consensus_proposals_create_failed("voucher_generation");
                tracing::error!(
                    target: LOG_TARGET,
                    "Failed to generate voucher for winning utxo {:?} for {slot:?}: {e:?}",
                    note_id,
                );
                continue;
            }
        };

        let res = spawn_blocking("logos/chain/leader-proof-blocking", move || {
            Groth16LeaderProof::prove(private_inputs, voucher_cm)
        })
        .await;
        match res {
            Ok(Ok(proof)) => return Ok(Some((proof, leader_signing_key))),
            Ok(Err(e)) => {
                metrics::consensus_proposals_create_failed("proof_generation");
                tracing::error!(
                    target: LOG_TARGET,
                    "Failed to build proof for winning utxo {:?} for {slot:?}: {e:?}",
                    note_id,
                );
            }
            Err(e) => {
                metrics::consensus_proposals_create_failed("proof_task");
                tracing::error!(
                    target: LOG_TARGET,
                    "Failed to wait for proof task for winning utxo {:?} for {slot:?}: {e:?}",
                    note_id,
                );
            }
        }
    }

    Ok(None)
}

pub fn operator_for_private_inputs_arguments_for_winning_utxo_and_slot(
    utxo: &Utxo,
    epoch_state: &EpochState,
    public_inputs: LeaderPublic,
    latest_tree: &UtxoTree,
) -> Result<
    (
        BuildPrivateInputsWithLeaderKey,
        oneshot::Receiver<LeaderPrivate>,
        Ed25519Key,
    ),
    PrivateInputsError,
> {
    let (sender, receiver) = oneshot::channel();
    let aged_path = epoch_state
        .utxo_merkle_path(utxo)
        .ok_or(PrivateInputsError::AgedNoteNotFound)?;
    let latest_path = latest_tree
        .path(&utxo.id())
        .ok_or(PrivateInputsError::LatestNoteNotFound)?;
    // Generate a random one-time Ed25519 key for P_LEAD (as per PoL spec)
    let leader_signing_key = Ed25519Key::generate(&mut OsRng);
    let leader_pk = leader_signing_key.public_key();

    Ok((
        BuildPrivateInputsWithLeaderKey::new(
            sender,
            *utxo,
            public_inputs,
            aged_path,
            latest_path,
            leader_pk,
        ),
        receiver,
        leader_signing_key,
    ))
}

fn public_inputs_for_slot(
    epoch_state: &EpochState,
    slot: Slot,
    latest_tree: &UtxoTree,
) -> LeaderPublic {
    LeaderPublic::new(
        epoch_state.utxo_merkle_root(),
        latest_tree.root(),
        epoch_state.nonce,
        slot.into(),
        epoch_state.lottery_0,
        epoch_state.lottery_1,
    )
}

#[derive(thiserror::Error, Debug)]
pub enum PrivateInputsError {
    #[error("Aged note not found from merkle tree")]
    AgedNoteNotFound,
    #[error("Latest note not found from merkle tree")]
    LatestNoteNotFound,
    #[error("KMS API error: {0}")]
    KmsApi(#[from] overwatch::DynError),
    #[error("KMS API did not respond")]
    KmsResponse,
}

#[derive(thiserror::Error, Debug)]
pub enum BuildProofError {
    #[error("Wallet API error: {0}")]
    Wallet(#[from] WalletApiError),
    #[error("Private input generation failed: {0}")]
    PrivateInputs(#[from] PrivateInputsError),
    #[error("Proof generation failed: {0}")]
    Proof(#[from] LeaderProofError),
    #[error("Proof generation task failed: {0}")]
    ProofTask(#[from] JoinError),
}

/// The per-epoch chain state needed to check winning slots, shared by the
/// per-slot block-proposal path and the per-epoch winning-slot scan.
///
/// These inputs are all fixed for the whole epoch: `epoch_state` (including the
/// aged UTXO tree) and the wallet's leader-eligible notes (aged at the end of
/// the previous epoch). The block-proposal path additionally needs the *latest*
/// ledger state (to prove a note is still unspent), which it fetches separately
/// per slot; the Blend winning-slot scan does not, since the leadership quota
/// proof only attests that a note was aged, not that it is unspent.
pub struct SlotContext {
    /// Tip explicitly passed to `get_leader_aged_notes` for the wallet query.
    pub wallet_tip: HeaderId,
    pub epoch_state: EpochState,
    pub eligible_aged: Vec<UtxoWithKeyId>,
    /// Tip/LIB provenance of the chain-derived epoch state.
    pub source: PolEpochStateSource,
}

/// Per-subscriber background task that hands one lazy winning-slot stream per
/// epoch.
///
/// On subscribe it starts at the *current* slot and, for each epoch, hands the
/// subscriber a lazy [`WinningPolSlotStream`] over that epoch's slot range
/// (from the current slot for the ongoing epoch — so a mid-epoch start wastes
/// no work — and in full for each later epoch). The stream is lazy: no slot is
/// scanned until the subscriber drives it, and the subscriber decides how far
/// ahead to pre-compute, so the whole epoch is never materialized here. This
/// task only produces the cheap per-epoch handoffs; it exits when the
/// subscriber drops its stream.
#[expect(
    clippy::cognitive_complexity,
    reason = "TODO: address this in a dedicated refactor"
)]
pub async fn search_for_winning_slots<CryptarchiaService, Wallet, RuntimeServiceId>(
    cryptarchia_api: CryptarchiaServiceApi<CryptarchiaService>,
    wallet_api: WalletApi<Wallet, RuntimeServiceId>,
    kms: KmsServiceApi<PreloadKmsService<RuntimeServiceId>, RuntimeServiceId>,
    time_relay: OutboundRelay<TimeServiceMessage>,
    era_schedule: Arc<EraScheduledConfig>,
    consensus_excluded_keys: ConsensusExcludedKeys,
    epoch_handoff_sender: mpsc::Sender<WinningPolEpochSlots>,
) where
    CryptarchiaService: CryptarchiaServiceData<Tx: Send>,
    Wallet: WalletServiceData,
    RuntimeServiceId: AsServiceId<Wallet>
        + AsServiceId<PreloadKmsService<RuntimeServiceId>>
        + Debug
        + Display
        + Send
        + Sync
        + 'static,
{
    // Subscribe to future slot ticks (used to detect epoch boundaries) and read
    // the current slot to start scanning from immediately.
    let Some(mut slot_timer) = async {
        let (sender, receiver) = oneshot::channel();
        time_relay
            .send(TimeServiceMessage::SubscribeToEpochSlots { sender })
            .await
            .ok()?;
        receiver.await.ok()
    }
    .await
    else {
        tracing::error!(target: LOG_TARGET, "Failed to subscribe to slot ticks; winning slots subscriber cannot run.");
        return;
    };

    // Process one epoch at a time, starting from whichever slot is current when
    // we subscribe. Each iteration handles a single epoch; the `tokio::select!`
    // at the end yields the first tick of the next epoch to process, or `None`
    // when the tick stream ends (which ends the loop).
    let mut current_slot_tick = slot_timer.next().await;
    while let Some(SlotTick { slot, epoch, .. }) = current_slot_tick {
        let Some(slot_context) = fetch_slot_context(
            &cryptarchia_api,
            &wallet_api,
            &consensus_excluded_keys,
            slot,
        )
        .await
        else {
            tracing::debug!(target: LOG_TARGET, "Could not fetch slot context for slot {slot:?}; retrying on the next tick.");
            current_slot_tick = slot_timer.next().await;
            continue;
        };

        let SlotContext {
            wallet_tip,
            epoch_state,
            eligible_aged,
            source,
        } = slot_context;
        tracing::debug!(
            target: LOG_TARGET,
            event = "leader_eligible_notes",
            path = "winning_slot_scan",
            slot = ?slot,
            epoch = ?epoch,
            note_count = eligible_aged.len(),
            total_value = eligible_aged.iter().map(|note| note.utxo.note.value).sum::<u64>(),
            "Eligible notes for the winning slot scan"
        );
        let state = PolEpochState {
            nonce: epoch_state.nonce,
            aged_utxo_root: epoch_state.utxo_merkle_root(),
            lottery_0: epoch_state.lottery_0,
            lottery_1: epoch_state.lottery_1,
            source,
        };
        tracing::debug!(
            target: LOG_TARGET,
            diagnostic = BLEND_REACHABILITY,
            event = "pol_epoch_state_frozen",
            epoch = u32::from(epoch),
            slot = u64::from(slot),
            wallet_tip_id = %wallet_tip,
            source_tip_id = %state.source.tip_id,
            source_tip_slot = u64::from(state.source.tip_slot),
            source_lib_id = %state.source.lib_id,
            source_lib_slot = u64::from(state.source.lib_slot),
            wallet_tip_matches_epoch_state_source = wallet_tip == state.source.tip_id,
            nonce = ?state.nonce,
            aged_utxo_root = ?state.aged_utxo_root,
            lottery_0 = ?state.lottery_0,
            lottery_1 = ?state.lottery_1,
            "Frozen ChainLeader epoch state for winning PoL slots"
        );

        // Hand the subscriber a *lazy* stream over this epoch's slot range. No
        // slot is scanned until the subscriber drives the stream, and it
        // decides how far ahead to pre-compute, so the whole epoch is
        // never materialized here. A scan made stale by an epoch
        // rollover is implicitly abandoned: the subscriber just stops
        // polling it once it moves to the next epoch.
        let winning_slots_stream = epoch_winning_slots_stream(
            &era_schedule,
            epoch_state,
            &eligible_aged,
            kms.clone(),
            slot,
        );
        if epoch_handoff_sender
            .send(WinningPolEpochSlots {
                epoch,
                state,
                slots: winning_slots_stream,
            })
            .await
            .is_err()
        {
            tracing::debug!(target: LOG_TARGET, "Winning slots subscriber dropped its handoff stream; exiting.");
            return;
        }

        // Wait for the first tick of the next epoch to produce a new winning
        // slot stream and pass it to consumers.
        current_slot_tick = next_epoch_tick(&mut slot_timer, epoch).await;
    }

    tracing::trace!(target: LOG_TARGET, "Slot tick stream ended; winning slots subscriber exiting.");
}

/// Awaits the first slot tick belonging to an epoch other than `epoch` (i.e.
/// the first tick of the next epoch), returning it, or `None` if the tick
/// stream ends.
async fn next_epoch_tick(
    slot_timer: &mut EpochSlotTickStream,
    current_epoch: Epoch,
) -> Option<SlotTick> {
    loop {
        match slot_timer.next().await {
            Some(tick) if tick.epoch > current_epoch => return Some(tick),
            Some(_) => {}
            None => return None,
        }
    }
}

/// Fetches the [`SlotContext`] for `slot` from the tip: the tip header, the
/// slot's epoch state, and the wallet's eligible leader UTXOs (with the
/// consensus-excluded UTXOs filtered out). Returns `None` if any lookup fails.
pub async fn fetch_slot_context<CryptarchiaService, Wallet, RuntimeServiceId>(
    cryptarchia_api: &CryptarchiaServiceApi<CryptarchiaService>,
    wallet_api: &WalletApi<Wallet, RuntimeServiceId>,
    consensus_excluded_keys: &ConsensusExcludedKeys,
    slot: Slot,
) -> Option<SlotContext>
where
    CryptarchiaService: CryptarchiaServiceData<Tx: Send>,
    Wallet: WalletServiceData,
    RuntimeServiceId: AsServiceId<Wallet> + Debug + Display + Sync,
{
    let wallet_tip = cryptarchia_api.info().await.ok()?.cryptarchia_info.tip;
    let EpochStateQueryResult {
        epoch_state,
        source_tip_id,
        source_tip_slot,
        source_lib_id,
        source_lib_slot,
        ..
    } = cryptarchia_api
        .get_epoch_state_with_source(slot)
        .await
        .ok()?
        .ok()?;
    // Filter the wallet's notes by the aged UTXO set of the slot's epoch, not
    // the one of the tip's epoch: on the first slots of an epoch, before any
    // block of it is on the chain, the two differ.
    let eligible_utxos = wallet_api
        .get_leader_aged_notes(wallet_tip, epoch_state.utxos.clone())
        .await
        .ok()?;
    let eligible = eligible_utxos
        .response
        .into_iter()
        .filter(|utxo| !consensus_excluded_keys.contains(&utxo.utxo.note.pk))
        .collect();
    Some(SlotContext {
        wallet_tip,
        epoch_state,
        eligible_aged: eligible,
        source: PolEpochStateSource {
            tip_id: source_tip_id,
            tip_slot: source_tip_slot,
            lib_id: source_lib_id,
            lib_slot: source_lib_slot,
        },
    })
}

/// Builds a *lazy* stream of one epoch's per-slot leadership-proof work: one
/// [`WinningSlotFuture`] per slot from `start_slot` to the epoch's last slot.
///
/// The stream does no work until polled. Each item is a future that, when
/// driven, performs the KMS lottery check for that slot and — on a win — builds
/// the leadership private inputs, resolving to `Some(LeaderPrivate)` for a
/// winning slot or `None` otherwise. The consumer drives the futures (and
/// decides how far ahead to pre-compute), so the whole epoch is never
/// materialized at once.
///
/// The winning check uses the aged UTXO tree (`epoch_state.utxos`), since the
/// leadership quota proof only attests that a note was aged at the end of the
/// previous epoch, not that it is unspent. Slots earlier than `start_slot` are
/// skipped so a mid-epoch subscriber wastes no work.
fn epoch_winning_slots_stream<RuntimeServiceId>(
    era_schedule: &EraScheduledConfig,
    epoch_state: EpochState,
    eligible_aged: &[UtxoWithKeyId],
    kms: impl KmsAdapter<RuntimeServiceId, KeyId = KeyId> + Send + Sync + 'static,
    start_slot: Slot,
) -> WinningPolSlotStream {
    let slots_per_epoch = config_for_epoch(era_schedule, epoch_state.epoch).epoch_length();
    let epoch_first_slot: u64 = era_schedule
        .starting_slot_for_epoch(epoch_state.epoch)
        .into();
    let epoch_last_slot = epoch_first_slot
        .checked_add(slots_per_epoch)
        .expect("Epoch slot calculation overflow.")
        - 1;
    // Skip slots earlier than the start slot: a mid-epoch subscriber does not
    // waste work on slots it has already passed.
    let scan_starting_slot = u64::from(start_slot).max(epoch_first_slot);

    // Share the read-only per-epoch inputs across all per-slot futures.
    let epoch_state = Arc::new(epoch_state);
    let lottery_notes = Arc::new(LotteryNotes::new(eligible_aged));
    let eligible_aged: Arc<[UtxoWithKeyId]> = eligible_aged.into();
    let kms = Arc::new(kms);

    let stream = stream::iter(scan_starting_slot..=epoch_last_slot).map(move |slot| {
        let epoch_state = Arc::clone(&epoch_state);
        let lottery_notes = Arc::clone(&lottery_notes);
        let eligible_aged = Arc::clone(&eligible_aged);
        let kms = Arc::clone(&kms);
        let is_slot_winning_task: WinningSlotFuture = Box::pin(async move {
            let public_inputs = public_inputs_for_slot(&epoch_state, slot.into(), &epoch_state.utxos);
            for index in lottery_notes.winners(public_inputs, kms.as_ref()).await {
                let UtxoWithKeyId { utxo, key_id, note_id } = &eligible_aged[index];
                tracing::trace!(target: LOG_TARGET, "Found winning utxo with ID {note_id:?} for slot {slot}");
                match kms
                    .build_private_inputs_for_winning_utxo_and_slot(
                        key_id.clone(),
                        utxo,
                        &epoch_state,
                        public_inputs,
                        &epoch_state.utxos,
                    )
                    .await
                {
                    Ok((leader_private, _)) => return Some(leader_private),
                    Err(e) => tracing::error!(
                        target: LOG_TARGET,
                        "Failed to build private inputs for winning utxo {:?} at slot {slot}: {e:?}",
                        note_id,
                    ),
                }
            }
            None
        });
        is_slot_winning_task
    });

    Box::pin(stream)
}

#[cfg(test)]
mod scaling;

#[cfg(test)]
mod pol_tests {
    use core::fmt;
    use std::{
        fmt::Formatter,
        num::{NonZero, NonZeroU32},
        slice,
    };

    use lb_core::{
        era::{AcceptedForkDigests, ForkDigest},
        mantle::{
            ledger::{Inputs, Note, Outputs},
            ops::{leader_claim::VoucherCm, transfer::TransferOp},
        },
        proofs::leader_proof::{LeaderProof as _, check_winning},
        sdp::{MinStake, ServiceParameters, ServiceType},
    };
    use lb_cryptarchia_engine::EpochConfig;
    use lb_groth16::{Fr, fr_from_bytes_unchecked};
    use lb_key_management_system_service::keys::{UnsecuredZkKey, ZkKey};
    use lb_ledger::{
        config::{BlendPoWConfig, ModulusShift, PoWConfig, RewardPoWConfig},
        mantle::sdp::{
            Config as SdpConfig, SdpEra, ServiceRewardsParameters,
            rewards::blend::RewardsParameters,
        },
    };
    use lb_time::era::{EpochLength, EraEntriesAfterGenesis, EraSchedule, EraTiming};
    use lb_utils::math::{NonNegativeRatio, PositiveRatio, ProperFraction};
    use lb_wallet_service::{WalletMsg, WalletServiceSettings};
    use overwatch::services::{
        ServiceData,
        state::{NoOperator, NoState},
    };

    use super::*;

    /// Test that [`Leader::build_proof_for`] generates `PoL` which can be
    /// verified successfully.
    #[tokio::test]
    async fn test_build_proof_for() {
        let config = test_config();

        // Create secret key and leader
        let kms = DummyKms;
        let key_id = KeyId::from("0");
        let sk = UnsecuredZkKey::new(Fr::from(0u64));
        let pk = sk.to_public_key();

        // Create a UTXO
        let transfer = TransferOp::new(Inputs::empty(), Outputs::new([Note::new(1000u64, pk)]));
        let utxo = transfer.outputs.utxo_by_index(0, &transfer).unwrap();

        // Create aged/latest UTXO trees
        let aged_tree = UtxoTree::new().insert(utxo.id(), utxo).0;
        let latest_tree = UtxoTree::new().insert(utxo.id(), utxo).0;

        // Create EpochState
        let total_stake = utxo.note.value;
        let (lottery_0, lottery_1) = config
            .lottery_constants()
            .compute_lottery_values(total_stake);
        let epoch_state = EpochState {
            epoch: 1.into(),
            nonce: Fr::from(999u64),
            blend_pow_difficulty: Fr::from(0u64),
            utxos: aged_tree.clone(),
            total_stake,
            lottery_0,
            lottery_1,
            active_declarations: Arc::new(lb_core::sdp::Declarations::default()),
        };

        // Create dummy wallet service
        let wallet = DummyWallet::spawn();

        // Find a winning slot by calling `build_proof_for` until it succeeds
        let (proof, winning_slot) = find_winning_slot_and_build_proof(
            (0..1000).map(Slot::from),
            UtxoWithKeyId {
                utxo,
                note_id: utxo.id(),
                key_id,
            },
            &epoch_state,
            &latest_tree,
            &wallet,
            &kms,
        )
        .await
        .expect("should find a winning slot and build a proof");
        assert_eq!(proof.voucher_cm(), &dummy_voucher_cm());

        // Verify proof
        let public_inputs = LeaderPublic::new(
            aged_tree.root(),
            latest_tree.root(),
            epoch_state.nonce,
            winning_slot.into(),
            epoch_state.lottery_0,
            epoch_state.lottery_1,
        );
        assert!(
            proof.verify(&public_inputs),
            "proof verification should succeed"
        );
    }

    /// Find a winning slot by calling `build_proof_for` until it succeeds
    async fn find_winning_slot_and_build_proof(
        slots: impl Iterator<Item = Slot>,
        utxo: UtxoWithKeyId,
        epoch_state: &EpochState,
        latest_tree: &UtxoTree,
        wallet: &WalletApi<DummyWallet, TestRuntimeServiceId>,
        kms: &(impl KmsAdapter<TestRuntimeServiceId, KeyId = KeyId> + Sync),
    ) -> Option<(Groth16LeaderProof, Slot)> {
        for slot in slots {
            if let Some((proof, _signing_key)) = build_proof_for(
                slice::from_ref(&utxo),
                latest_tree,
                epoch_state,
                slot,
                wallet,
                kms,
            )
            .await
            .expect("proof build should not fail")
            {
                return Some((proof, slot));
            }
        }
        None
    }

    /// `config` as the only era, from genesis.
    pub fn single_era(config: lb_ledger::Config) -> EraScheduledConfig {
        EraSchedule::new(
            time::OffsetDateTime::UNIX_EPOCH,
            EraTiming {
                slot_duration: core::time::Duration::from_secs(1),
                epoch_length: EpochLength::epoch_length(&config),
            },
            EraEntriesAfterGenesis::empty(),
        )
        .expect("a single era resolves")
        .map(move |_| config.clone())
    }

    /// Build an [`EpochState`] and a winning UTXO for `scan` tests.
    pub(super) fn scan_test_fixtures() -> (
        lb_ledger::Config,
        DummyKms,
        Vec<UtxoWithKeyId>,
        UtxoTree,
        EpochState,
    ) {
        let config = test_config();
        let kms = DummyKms;
        let key_id = KeyId::from("0");
        let sk = UnsecuredZkKey::new(Fr::from(0u64));
        let pk = sk.to_public_key();

        let transfer = TransferOp::new(Inputs::empty(), Outputs::new([Note::new(1000u64, pk)]));
        let utxo = transfer.outputs.utxo_by_index(0, &transfer).unwrap();

        let aged_tree = UtxoTree::new().insert(utxo.id(), utxo).0;
        let latest_tree = UtxoTree::new().insert(utxo.id(), utxo).0;

        let total_stake = utxo.note.value;
        let (lottery_0, lottery_1) = config
            .lottery_constants()
            .compute_lottery_values(total_stake);
        let epoch_state = EpochState {
            epoch: 1.into(),
            nonce: Fr::from(999u64),
            blend_pow_difficulty: Fr::from(0u64),
            utxos: aged_tree,
            total_stake,
            lottery_0,
            lottery_1,
            active_declarations: Arc::new(lb_core::sdp::Declarations::default()),
        };

        (
            config,
            kms,
            vec![UtxoWithKeyId {
                utxo,
                note_id: utxo.id(),
                key_id,
            }],
            latest_tree,
            epoch_state,
        )
    }

    /// The winners of the UTXOs of each key are the UTXOs' indices among all
    /// the aged UTXOs, in ascending order.
    #[tokio::test]
    async fn lottery_winners_are_indexed_in_the_aged_utxos() {
        let (_, kms, eligible, latest_tree, epoch_state) = scan_test_fixtures();
        let winner = &eligible[0];
        let sk = ZkKey::new(Fr::from(0u64));
        let slot = (0..1000u64)
            .map(Slot::from)
            .find(|slot| {
                let public_inputs = public_inputs_for_slot(&epoch_state, *slot, &latest_tree);
                check_winning(
                    winner.utxo,
                    public_inputs,
                    &sk.to_public_key(),
                    Fr::from(0u64),
                )
            })
            .expect("the UTXO wins a slot of the first 1000");
        let with_key = |key_id: &str, winning: bool| {
            let mut aged = winner.clone();
            aged.key_id = KeyId::from(key_id);
            if !winning {
                // Of another key: it never leads.
                aged.utxo.note.pk = ZkKey::new(Fr::from(1u64)).to_public_key();
                aged.note_id = aged.utxo.id();
            }
            aged
        };
        let aged = [
            with_key("a", false),
            with_key("b", true),
            with_key("a", true),
            with_key("b", false),
            with_key("a", true),
        ];

        let public_inputs = public_inputs_for_slot(&epoch_state, slot, &latest_tree);
        let winners = LotteryNotes::new(&aged).winners(public_inputs, &kms).await;
        assert_eq!(winners, vec![1, 2, 4]);
    }

    /// The scan only emits winning slots within `[start_slot, epoch_end)`: it
    /// skips past slots (so a mid-epoch start wastes no work) and never runs
    /// off the end of the epoch.
    #[tokio::test]
    async fn scan_emits_only_slots_in_range() {
        let (config, kms, eligible, _, epoch_state) = scan_test_fixtures();
        let eras = single_era(config.clone());

        let epoch_starting_slot: u64 = eras.starting_slot_for_epoch(epoch_state.epoch).into();
        let epoch_end = epoch_starting_slot + config.epoch_length();
        let start_slot = epoch_starting_slot + config.epoch_length() / 2;

        // Drive every per-slot future and keep the winning ones.
        let winners: Vec<_> =
            epoch_winning_slots_stream(&eras, epoch_state, &eligible, kms, start_slot.into())
                .filter_map(|winning_slot| winning_slot)
                .collect()
                .await;

        for leader_private in &winners {
            let slot = leader_private.input().chain.slot_number;
            assert!(
                slot >= start_slot && slot < epoch_end,
                "winning slot {slot} outside [{start_slot}, {epoch_end})",
            );
        }
        // With the easy test lottery (f = 1) and a mid-epoch start, there is at
        // least one winning slot to emit.
        assert!(
            !winners.is_empty(),
            "expected at least one winning slot in range"
        );
    }

    /// Starting the scan at the epoch's end emits nothing.
    #[tokio::test]
    async fn scan_past_epoch_end_emits_nothing() {
        let (config, kms, eligible, _, epoch_state) = scan_test_fixtures();
        let eras = single_era(config.clone());

        let epoch_starting_slot: u64 = eras.starting_slot_for_epoch(epoch_state.epoch).into();
        let epoch_end = epoch_starting_slot + config.epoch_length();

        let winners: Vec<_> =
            epoch_winning_slots_stream(&eras, epoch_state, &eligible, kms, epoch_end.into())
                .filter_map(|winning_slot| winning_slot)
                .collect()
                .await;

        assert!(
            winners.is_empty(),
            "no winning slots should be emitted when starting past the epoch end",
        );
    }

    /// A reward config with claiming disabled, standing in for a real
    /// deployment config in tests.
    fn disabled_reward_config() -> RewardPoWConfig {
        RewardPoWConfig {
            minimum_difficulty: ModulusShift::new::<26>(),
            ema_smoothing_factor: 9,
            ema_smoothing_precision: core::num::NonZeroU64::new(10).unwrap(),
            target_claims_per_block: core::num::NonZeroU64::new(100).unwrap(),
            rate_num: 0,
            rate_den: core::num::NonZeroU64::MIN,
            pow_share: 0,
            share_den: core::num::NonZeroU64::MIN,
            slot_window: core::num::NonZeroU64::new(100).unwrap(),
        }
    }

    pub fn test_config() -> lb_ledger::Config {
        lb_ledger::Config {
            epoch_config: EpochConfig {
                epoch_stake_distribution_stabilization: NonZero::new(3u8).unwrap(),
                epoch_period_nonce_buffer: NonZero::new(3).unwrap(),
                epoch_period_nonce_stabilization: NonZero::new(4).unwrap(),
            },
            consensus_config: lb_cryptarchia_engine::Config::new(
                NonZero::new(5).unwrap(),
                ProperFraction::new(1, 10.try_into().unwrap()).unwrap(),
                1f64.try_into().expect("1 > 0"),
                12,
                4,
            ),
            sdp_config: SdpConfig {
                era: SdpEra::Master,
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
                    blend: RewardsParameters {
                        rounds_per_epoch: NonZero::new(10u64).unwrap(),
                        message_frequency_per_round: PositiveRatio::new(1, NonZeroU32::MIN)
                            .unwrap(),
                        cover_replication_factor: 0,
                        num_blend_layers: NonZero::new(3u64).unwrap(),
                        minimum_network_size: NonZero::new(1u64).unwrap(),
                        data_replication_factor: 0,
                        activity_threshold_sensitivity: 1,
                    },
                },
                min_stake: MinStake { threshold: 1 },
            },
            max_transactions: 1024,
            max_transactions_size: 2 * 1024 * 1024,
            max_op_data_size: 2 * 1024 * 1024 * 7 / 8,
            tx_era: lb_core::mantle::transactions::TxEra::Master,
            pow_reward_pool_reset: None,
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
            gas_profile: lb_core::mantle::gas::GasProfile {
                transfer: 590.into(),
                channel_config: 56.into(),
                channel_inscribe: 56.into(),
                channel_deposit: 590.into(),
                channel_withdraw: 56.into(),
                channel_transfer: 56.into(),
                sdp_declare: 646.into(),
                sdp_withdraw: 590.into(),
                sdp_active: 590.into(),
                leader_claim: 580.into(),
                claim_pow_reward: 1.into(),
            },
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

    pub(super) struct DummyKms;

    #[async_trait::async_trait]
    impl KmsAdapter<TestRuntimeServiceId> for DummyKms {
        type KeyId = KeyId;

        async fn find_lottery_winners(
            &self,
            _: Self::KeyId,
            utxos: Arc<[(Utxo, NoteId)]>,
            leader_public: LeaderPublic,
        ) -> Result<Vec<usize>, overwatch::DynError> {
            let sk = ZkKey::new(Fr::from(0u64));
            Ok(utxos
                .iter()
                .enumerate()
                .filter(|(_, (utxo, _))| {
                    check_winning(*utxo, leader_public, &sk.to_public_key(), Fr::from(0u64))
                })
                .map(|(index, _)| index)
                .collect())
        }

        async fn build_private_inputs_for_winning_utxo_and_slot(
            &self,
            _: Self::KeyId,
            utxo: &Utxo,
            epoch_state: &EpochState,
            public_inputs: LeaderPublic,
            latest_tree: &UtxoTree,
        ) -> Result<(LeaderPrivate, Ed25519Key), PrivateInputsError> {
            let aged_path = epoch_state
                .utxo_merkle_path(utxo)
                .ok_or(PrivateInputsError::AgedNoteNotFound)?;
            let latest_path = latest_tree
                .path(&utxo.id())
                .ok_or(PrivateInputsError::LatestNoteNotFound)?;
            // Generate a random one-time Ed25519 key for P_LEAD (as per PoL
            // spec)
            let leader_signing_key = Ed25519Key::generate(&mut OsRng);
            let leader_pk = leader_signing_key.public_key();
            let leader_private = LeaderPrivate::new(
                public_inputs,
                *utxo,
                &aged_path,
                &latest_path,
                Fr::from(0u64),
                &leader_pk,
            );
            Ok((leader_private, leader_signing_key))
        }
    }

    pub(super) struct DummyWallet;

    impl ServiceData for DummyWallet {
        type Settings = WalletServiceSettings;
        type State = NoState<Self::Settings>;
        type StateOperator = NoOperator<Self::State>;
        type Message = WalletMsg;
    }

    impl WalletServiceData for DummyWallet {
        type Kms = ();
        type Cryptarchia = ();
        type Tx = ();
    }

    impl DummyWallet {
        pub(super) fn spawn() -> WalletApi<Self, TestRuntimeServiceId> {
            let (msg_sender, mut msg_receiver) = mpsc::channel(10);

            tokio::spawn(async move {
                while let Some(msg) = msg_receiver.recv().await {
                    if let WalletMsg::GenerateNewVoucherSecret { resp_tx } = msg {
                        drop(resp_tx.send(Ok(dummy_voucher_cm())));
                    }
                }
            });

            WalletApi::<Self, TestRuntimeServiceId>::new(OutboundRelay::new(msg_sender))
        }
    }

    const DUMMY_VOUCHER_CM_BYTES: [u8; 32] = [99u8; 32];

    fn dummy_voucher_cm() -> VoucherCm {
        fr_from_bytes_unchecked(&DUMMY_VOUCHER_CM_BYTES).into()
    }

    #[derive(Debug)]
    pub(super) struct TestRuntimeServiceId;

    impl AsServiceId<DummyWallet> for TestRuntimeServiceId {
        const SERVICE_ID: Self = Self;
    }

    impl Display for TestRuntimeServiceId {
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
            write!(f, "TestRuntimeServiceId")
        }
    }
}
