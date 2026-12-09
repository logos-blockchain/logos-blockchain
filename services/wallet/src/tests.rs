use core::num::NonZeroU32;
use std::{
    collections::HashSet,
    fmt::{self, Display, Formatter},
    time::Duration,
};

use futures::poll;
use lb_binary_codec::{
    bincode::{DeserializeOp as _, SerializeOp as _},
    canonical::BinaryEncode as _,
};
use lb_chain_service::{ConsensusMsg, CryptarchiaInfo, PhaseTag, Query, Slot, State};
use lb_core::{
    block::{BlockTransactions, UncleHeaders},
    era::AcceptedForkDigests,
    events::{BlockEvent, Event},
    mantle::{
        GenesisParameters, GenesisTime,
        gas::Gas,
        note_set::{CommitmentMmr, NoteSetUpdate},
        notes::derive_note_nullifier,
        ops::{
            channel::{
                MsgId,
                inscribe::{Inscription, InscriptionOp, MiniBlocks},
            },
            sdp::{SDPActiveOp, SDPDeclareOp},
            transfer::TransferOp,
        },
        transactions::{GasPrices, tx_list::ops::OpsGasContext},
    },
    proofs::leader_proof::Groth16LeaderProof,
    sdp::ServiceParameters,
};
use lb_cryptarchia_engine::EpochConfig;
use lb_groth16::{AdditiveGroup as _, CompressedGroth16Proof, Field as _};
use lb_key_management_system_service::{
    KMSService, keys::UnverifiedEd25519PublicKey, message::KMSMessage,
};
use lb_ledger::{
    config::{BlendPoWConfig, ModulusShift, PoWConfig, RewardPoWConfig},
    mantle::sdp::{ServiceRewardsParameters, rewards},
};
use lb_storage_service::api::requests::StorageMsg;
use lb_time::era::{Era, EraEntriesAfterGenesis, EraTiming};
use lb_utils::math::{NonNegativeRatio, PositiveRatio, ProperFraction};
use lb_wallet::{RevealedNote, group_known_notes};
use overwatch::services::{
    relay::{InboundRelay, OutboundRelay, Relay},
    state::{NoOperator, NoState},
};
use time::OffsetDateTime;
use tokio::{
    sync::{mpsc, oneshot::error::TryRecvError, watch},
    time::{sleep, timeout},
};

use super::{api::WalletApi, *};

#[test]
fn op_proof_pairs_each_operation_with_its_proof_type() {
    let zk = ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[1u8; 128]));
    let signature = Ed25519Signature::from_bytes(&[2u8; 64]);
    let transfer = TransferOp::sample();
    let declare = SDPDeclareOp::sample();
    let active = SDPActiveOp::sample();
    assert_eq!(
        op_proof(&OpRef::Transfer(&transfer), Some(zk), None).unwrap(),
        OpProof::ZkTransfer(zk)
    );
    assert_eq!(
        op_proof(&OpRef::SDPDeclare(&declare), Some(zk), Some(signature)).unwrap(),
        OpProof::ZkAndEd25519Sigs(ZkAndEd25519Proof::new(zk, signature))
    );
    assert_eq!(
        op_proof(&OpRef::SDPActive(&active), None, Some(signature)).unwrap(),
        OpProof::Ed25519Sig(signature)
    );
    assert!(op_proof(&OpRef::Transfer(&transfer), None, None).is_err());
}

#[tokio::test]
async fn unavailable_events_leave_a_notified_block_for_backfill() {
    let known_note = KnownNote {
        note: Note::new(25, Fr::from(1u64), ZkPublicKey::new(Fr::from(2u64))),
        note_set: NoteSetIndex::Ledger,
        nullifier: NoteNullifier(Fr::from(3u64)),
    };
    let settings = wallet_settings(known_note.note.public_key);
    let genesis = HeaderId::from([0; 32]);
    let (sender, _receiver) = watch::channel(None);
    let updater = StateUpdater::new(Arc::new(sender));
    let mut state = wallet_for_backfill(&settings, genesis, known_note, &updater);

    let block = create_block(genesis, 1);
    let block_id = block.header().id();
    let child = create_block(block_id, 2);
    let child_id = child.header().id();
    let commitment = known_note.note.commitment();
    let events = Events::from(Event::Block(BlockEvent::NoteSetUpdated(NoteSetUpdate {
        note_set: NoteSetIndex::Ledger,
        nullifiers: vec![],
        commitments: vec![commitment],
    })));
    let storage = storage_for_backfill([block, child], events, None);
    let cryptarchia = chain_for_backfill(genesis, block_id, child_id);
    let (kms_sender, _) = mpsc::channel(1);
    let kms = KmsServiceApi::new(OutboundRelay::new(kms_sender));

    TestWallet::handle_new_block(
        block_id,
        &mut state,
        &storage,
        &cryptarchia,
        &kms,
        &settings.era_schedule,
    )
    .await;
    assert!(!state.wallet().has_processed_block(block_id));

    // The next notification backfills the missing parent, including its
    // events.
    TestWallet::handle_new_block(
        child_id,
        &mut state,
        &storage,
        &cryptarchia,
        &kms,
        &settings.era_schedule,
    )
    .await;

    assert!(state.wallet().has_processed_block(block_id));
    assert!(state.wallet().has_processed_block(child_id));
    let wallet_state = state.wallet().wallet_state_at(child_id).unwrap();
    assert_single_note_state(&wallet_state, known_note);
}

#[tokio::test]
async fn undecodable_events_stop_backfill_until_they_can_be_loaded() {
    let known_note = KnownNote {
        note: Note::new(25, Fr::from(1u64), ZkPublicKey::new(Fr::from(2u64))),
        note_set: NoteSetIndex::Ledger,
        nullifier: NoteNullifier(Fr::from(3u64)),
    };
    let settings = wallet_settings(known_note.note.public_key);
    let genesis = HeaderId::from([0; 32]);
    let (sender, _receiver) = watch::channel(None);
    let updater = StateUpdater::new(Arc::new(sender));
    let mut state = wallet_for_backfill(&settings, genesis, known_note, &updater);

    let block = create_block(genesis, 1);
    let block_id = block.header().id();
    let child = create_block(block_id, 2);
    let child_id = child.header().id();
    let commitment = known_note.note.commitment();
    let events = Events::from(Event::Block(BlockEvent::NoteSetUpdated(NoteSetUpdate {
        note_set: NoteSetIndex::Ledger,
        nullifiers: vec![],
        commitments: vec![commitment],
    })));
    let storage = storage_for_backfill(
        [block, child],
        events,
        Some(Bytes::from_static(b"invalid events")),
    );
    let cryptarchia = chain_for_backfill(genesis, block_id, child_id);
    let (kms_sender, _) = mpsc::channel(1);
    let kms = KmsServiceApi::new(OutboundRelay::new(kms_sender));

    let result = TestWallet::backfill_missing_blocks(
        child_id,
        &mut state,
        &storage,
        &cryptarchia,
        &kms,
        &settings.era_schedule,
    )
    .await;
    assert!(matches!(
        result,
        Err(WalletServiceError::BlockEventsUnavailable(id)) if id == block_id
    ));
    assert!(!state.wallet().has_processed_block(block_id));
    assert!(!state.wallet().has_processed_block(child_id));

    TestWallet::backfill_missing_blocks(
        child_id,
        &mut state,
        &storage,
        &cryptarchia,
        &kms,
        &settings.era_schedule,
    )
    .await
    .unwrap();

    assert!(state.wallet().has_processed_block(block_id));
    assert!(state.wallet().has_processed_block(child_id));
    let wallet_state = state.wallet().wallet_state_at(child_id).unwrap();
    assert_single_note_state(&wallet_state, known_note);
}

#[tokio::test]
async fn change_waits_for_storage_and_is_spendable_after_restore() {
    // A 100-value input pays 40 to another key and returns 60 in change.
    let key = ZkKey::new(Fr::from(7u64));
    let input = known_note(&key, 100, 1);
    let settings = wallet_settings(input.note.public_key);

    let (checkpoint_sender, checkpoint_updates) = watch::channel(None);
    let updater = StateUpdater::new(Arc::new(checkpoint_sender));
    let mut state = wallet_state(&settings, &[input], &updater);

    let owner = input.note.public_key;
    let nonce = Fr::from(2u64);
    let tx = MantleTxBuilder::new()
        .add_ledger_output(Note::new(
            40,
            Fr::from(3u64),
            ZkPublicKey::new(Fr::from(4u64)),
        ))
        .unwrap();
    let funded = state
        .fund_tx(
            HeaderId::from([0; 32]),
            &tx,
            owner,
            nonce,
            [owner],
            &free_context(),
            0,
        )
        .unwrap();
    let (storage, mut writes) = storage_api();
    let kms = kms_api(key);

    // A failed atomic write must not register the change in memory.
    let expected_change = Note::new(60, nonce, owner);
    let (failed, failed_records) = complete_opening_write(
        TestWallet::add_change_note(&funded, owner, nonce, &mut state, &storage, &kms),
        &mut writes,
        Err("write failed".into()),
    )
    .await;
    assert!(matches!(failed, Err(WalletServiceError::PersistedState(_))));
    assert_eq!(failed_records.len(), 0);
    assert!(
        !state
            .wallet()
            .known_notes()
            .get(&NoteSetIndex::Ledger)
            .is_some_and(|notes| notes.contains_key(&expected_change.commitment()))
    );

    // Retry the save, then rebuild the wallet and spend the change.
    let (saved, records) = complete_opening_write(
        TestWallet::add_change_note(&funded, owner, nonce, &mut state, &storage, &kms),
        &mut writes,
        Ok(()),
    )
    .await;
    saved.unwrap();
    assert_eq!(
        state.wallet().known_notes()[&NoteSetIndex::Ledger][&expected_change.commitment()].note,
        expected_change
    );
    assert!(checkpoint_updates.borrow().is_none());
    assert_restored_notes_are_spendable(&settings, input, &records, &funded, &kms).await;
}

#[tokio::test]
async fn split_response_waits_for_an_atomic_save_and_a_failed_write_can_be_retried() {
    let key = ZkKey::new(Fr::from(7u64));
    let input = known_note(&key, 100, 1);
    let settings = wallet_settings(input.note.public_key);

    let (checkpoint_sender, _checkpoint_updates) = watch::channel(None);
    let updater = StateUpdater::new(Arc::new(checkpoint_sender));
    let mut state = wallet_state(&settings, &[input], &updater);

    let kms = kms_api(key);

    // The entire split save fails; neither output is registered.
    let (failed, failed_records) = split_with_storage_result(
        &mut state,
        &settings,
        input.note.public_key,
        &kms,
        Err("write failed".into()),
    )
    .await;
    assert!(matches!(failed, Err(WalletServiceError::PersistedState(_))));
    assert_eq!(failed_records.len(), 0);
    assert_eq!(state.wallet().known_notes().size(), 1);
    assert_eq!(
        state.wallet().known_notes()[&NoteSetIndex::Ledger].size(),
        1
    ); // Only the original input.
    assert_eq!(
        state.wallet().known_notes()[&NoteSetIndex::Ledger].get(&input.note.commitment()),
        Some(&input)
    );

    // Retry on the same wallet. Both outputs must be saved before it replies.
    let (succeeded, saved) =
        split_with_storage_result(&mut state, &settings, input.note.public_key, &kms, Ok(())).await;
    let (tx, exact) = succeeded.unwrap();
    assert_eq!(exact.note.value, 25);

    // Restore with the successful save and spend the split outputs.
    assert_restored_notes_are_spendable(&settings, input, &saved, &tx, &kms).await;
}

#[tokio::test]
async fn leader_reward_waits_for_storage_before_becoming_known() {
    let key = ZkKey::new(Fr::from(7u64));
    let input = known_note(&key, 100, 1);
    let settings = wallet_settings(input.note.public_key);

    let (checkpoint_sender, _checkpoint_updates) = watch::channel(None);
    let updater = StateUpdater::new(Arc::new(checkpoint_sender));
    let mut state = wallet_state(&settings, &[input], &updater);

    let (storage, mut writes) = storage_api();
    let kms = kms_api(key);

    let reward = Note::new(20, Fr::from(9u64), input.note.public_key);
    let (tracked, records) = complete_opening_write(
        TestWallet::track_leader_reward(reward, &mut state, &storage, &kms),
        &mut writes,
        Ok(()),
    )
    .await;
    tracked.unwrap();
    let stored = storage_with_records(records)
        .load_wallet_known_notes()
        .await
        .unwrap();
    assert_eq!(
        stored[&NoteSetIndex::Ledger][&reward.commitment()].note,
        reward
    );
    assert_eq!(
        state
            .wallet()
            .known_notes()
            .get(&NoteSetIndex::Ledger)
            .and_then(|notes| notes.get(&reward.commitment())),
        stored
            .get(&NoteSetIndex::Ledger)
            .and_then(|notes| notes.get(&reward.commitment()))
    );
}

#[tokio::test]
async fn imported_note_waits_for_storage_before_becoming_known() {
    let key = ZkKey::new(Fr::from(7u64));
    let input = known_note(&key, 100, 1);
    let settings = wallet_settings(input.note.public_key);

    let (checkpoint_sender, _checkpoint_updates) = watch::channel(None);
    let updater = StateUpdater::new(Arc::new(checkpoint_sender));
    let mut state = wallet_state(&settings, &[input], &updater);

    let (storage, mut writes) = storage_api();
    let kms = kms_api(key);

    let note = Note::new(20, Fr::from(8u64), input.note.public_key);

    let (imported, records) = complete_opening_write(
        TestWallet::import_note(note, NoteSetIndex::Ledger, &mut state, &storage, &kms),
        &mut writes,
        Ok(()),
    )
    .await;
    let imported = imported.unwrap();
    let stored = storage_with_records(records)
        .load_wallet_known_notes()
        .await
        .unwrap();
    assert_eq!(
        stored
            .get(&NoteSetIndex::Ledger)
            .and_then(|notes| notes.get(&note.commitment())),
        Some(&imported)
    );
    assert_eq!(
        state
            .wallet()
            .known_notes()
            .get(&NoteSetIndex::Ledger)
            .and_then(|notes| notes.get(&note.commitment())),
        Some(&imported)
    );
}

#[tokio::test]
async fn revealed_note_in_another_set_is_registered_and_adopted() {
    let key = ZkKey::new(Fr::from(7u64));
    let ledger = known_note(&key, 100, 1);
    let settings = wallet_settings(ledger.note.public_key);
    let updater = updater();
    let mut state = wallet_state(&settings, &[ledger], &updater);
    let (storage, mut writes) = storage_api();
    let kms = kms_api(key);
    let block = WalletBlock {
        id: HeaderId::from([1; 32]),
        parent: HeaderId::from([0; 32]),
        epoch: Epoch::new(0),
        revealed: vec![RevealedNote::Sdp(ledger.note)],
        withdrawals: vec![],
        updates: vec![NoteSetUpdate {
            note_set: NoteSetIndex::Sdp,
            nullifiers: vec![],
            commitments: vec![ledger.note.commitment()],
        }],
    };
    let (result, records) = complete_opening_write(
        TestWallet::add_revealed_notes(&block, &mut state, &storage, &kms),
        &mut writes,
        Ok(()),
    )
    .await;
    result.unwrap();
    let stored = storage_with_records(records)
        .load_wallet_known_notes()
        .await
        .unwrap();
    assert_eq!(stored.size(), 1);
    let service_notes = &stored[&NoteSetIndex::Sdp];
    assert_eq!(service_notes.size(), 1);
    assert_eq!(service_notes[&ledger.note.commitment()].note, ledger.note);
    assert_eq!(
        service_notes[&ledger.note.commitment()].note_set,
        NoteSetIndex::Sdp
    );
    assert_eq!(
        service_notes[&ledger.note.commitment()].nullifier,
        ledger.nullifier
    );
    state.apply_block(&block).unwrap();
    let at_tip = state.wallet().wallet_state_at(block.id).unwrap();
    assert_eq!(at_tip.notes.size(), 2);
    for set in [NoteSetIndex::Ledger, NoteSetIndex::Sdp] {
        assert_eq!(at_tip.notes[&set].size(), 1);
        let owned = at_tip
            .owned_note(set, &ledger.note.commitment())
            .unwrap()
            .unwrap();
        assert_eq!(owned.nullifier, ledger.nullifier);
    }
}

#[tokio::test]
async fn identical_openings_survive_storage_and_lib_checkpoint_restore() {
    use lb_core::crypto::ZkHasher;
    let key = ZkKey::new(Fr::from(7u64));
    let ledger = known_note(&key, 100, 1);
    let sdp = KnownNote {
        note_set: NoteSetIndex::Sdp,
        ..ledger
    };
    let settings = wallet_settings(ledger.note.public_key);
    let (sender, receiver) = watch::channel(None);
    let updater = StateUpdater::new(Arc::new(sender));
    let mut registering = wallet_state(&settings, &[], &updater);
    let (storage, mut writes) = storage_api();
    let (saved, records) = complete_opening_write(
        registering.store_known_notes(&storage, &[ledger, sdp]),
        &mut writes,
        Ok(()),
    )
    .await;
    saved.unwrap();
    let restored_openings = storage_with_records(records)
        .load_wallet_known_notes()
        .await
        .unwrap();
    assert_eq!(restored_openings.size(), 2);
    for (set, expected) in [(NoteSetIndex::Ledger, ledger), (NoteSetIndex::Sdp, sdp)] {
        let members = restored_openings.get(&set).unwrap();
        assert_eq!(members.size(), 1);
        assert_eq!(members.get(&expected.note.commitment()), Some(&expected));
    }
    let genesis = HeaderId::from([0; 32]);
    let mut state = ServiceState::from_genesis(
        restored_openings.clone(),
        0,
        &settings,
        genesis,
        &[ledger.note],
        &[sdp.note],
        &updater,
    )
    .unwrap();
    let block = WalletBlock {
        id: HeaderId::from([1; 32]),
        parent: genesis,
        epoch: Epoch::new(0),
        revealed: vec![],
        withdrawals: vec![],
        updates: vec![NoteSetUpdate {
            note_set: NoteSetIndex::Ledger,
            nullifiers: vec![ledger.nullifier],
            commitments: vec![],
        }],
    };
    state.apply_block(&block).unwrap();
    state.advance_lib(block.id, 1);
    let bytes = receiver.borrow().clone().unwrap().to_bytes().unwrap();
    let mut recovered = RecoveryState::from_bytes(&bytes).unwrap();
    let (lib, lib_state) = recovered.take_lib_wallet_state().unwrap();
    let restored = ServiceState::from_lib_wallet_state(
        restored_openings,
        0,
        lib,
        lib_state,
        &settings,
        &updater,
    );
    let at_lib = restored.wallet().wallet_state_at(lib).unwrap();
    assert_eq!(at_lib.notes.size(), 1);
    assert_eq!(at_lib.notes[&NoteSetIndex::Sdp].size(), 1);
    assert_eq!(at_lib.spent.size(), 1);
    assert_eq!(at_lib.spent[&NoteSetIndex::Ledger].size(), 1);
    assert!(at_lib.spent[&NoteSetIndex::Ledger].contains(&ledger.nullifier));
    assert_eq!(at_lib.aged_paths.size(), 2);
    assert_eq!(at_lib.aged_paths[&NoteSetIndex::Ledger].size(), 1);
    assert_eq!(at_lib.aged_paths[&NoteSetIndex::Sdp].size(), 1);
    assert_eq!(at_lib.next_aged_paths.size(), 2);
    assert_eq!(at_lib.next_aged_paths[&NoteSetIndex::Ledger].size(), 1);
    assert_eq!(at_lib.next_aged_paths[&NoteSetIndex::Sdp].size(), 1);
    assert!(
        at_lib
            .owned_note(NoteSetIndex::Ledger, &ledger.note.commitment())
            .unwrap()
            .is_none()
    );
    let surviving = at_lib
        .owned_note(NoteSetIndex::Sdp, &sdp.note.commitment())
        .unwrap()
        .unwrap();
    assert_eq!(surviving.nullifier, sdp.nullifier);
    assert!(
        surviving
            .path
            .verify::<ZkHasher>(sdp.note.commitment().0, at_lib.root_of(NoteSetIndex::Sdp))
    );
    assert_eq!(at_lib.aged_notes().unwrap().len(), 1);
}

#[tokio::test]
async fn reward_keys_wait_for_the_saved_count_and_are_registered_again_on_startup() {
    let key = ZkKey::new(Fr::from(7u64));
    let settings = wallet_settings(key.to_public_key());

    // Save the wallet before any reward key has been generated.
    let (checkpoint_sender, checkpoint_updates) = watch::channel(None);
    let updater = StateUpdater::new(Arc::new(checkpoint_sender));
    let mut state = wallet_state(&settings, &[], &updater);
    state.advance_lib(HeaderId::from([0; 32]), 0);
    let checkpoint_bytes = checkpoint_updates
        .borrow()
        .clone()
        .unwrap()
        .to_bytes()
        .unwrap();

    // Keep storage replies under the test's control.
    let (storage, mut writes) = storage_api();
    let cryptarchia = chain_api();
    let signer = TestSigner::new(kms_api(key.clone()));
    let signings = FuturesUnordered::new();

    let mut saved_count_record = None;

    // A failed write uses index 0 without returning a key. The next two keys
    // are returned only after their counts are saved, including the skipped
    // index.
    for (expected_count, write_result) in
        [(1, Err("write failed".into())), (2, Ok(())), (3, Ok(()))]
    {
        let write_succeeds = write_result.is_ok();
        let (resp_tx, mut response) = oneshot::channel();
        let era = settings.era_schedule.get(Era::genesis()).unwrap();
        let mut handle = Box::pin(TestWallet::handle_wallet_message(
            WalletMsg::GenerateRewardKey { resp_tx },
            &mut state,
            &settings.voucher_master_key_id,
            &storage,
            &cryptarchia,
            &signer,
            &signings,
            &settings.era_schedule,
            era.parameters,
        ));
        let message = tokio::select! {
            () = &mut handle => panic!("responded before the key count was written"),
            message = writes.recv() => message.unwrap(),
        };
        let StorageMsg::StoreConfirmed {
            key,
            value,
            reply_channel,
        } = message
        else {
            panic!("expected a confirmed reward-key count write");
        };
        assert_eq!(key, Bytes::from_static(b"wallet/reward_key_count"));
        assert_eq!(u64::from_bytes(&value).unwrap(), expected_count);
        assert!(poll!(handle.as_mut()).is_pending());
        assert!(matches!(response.try_recv(), Err(TryRecvError::Empty)));
        if write_succeeds {
            saved_count_record = Some((key, value));
        }
        reply_channel.send(write_result).unwrap();
        handle.await;
        let result = response.await.unwrap();
        if write_succeeds {
            assert!(state.wallet().known_keys().contains_key(&result.unwrap()));
        } else {
            assert!(matches!(result, Err(WalletServiceError::PersistedState(_))));
        }
    }

    let expected_keys = state.wallet().known_keys().clone();
    let storage = storage_with_records(HashMap::from([saved_count_record.unwrap()]));
    let fresh_kms = kms_api(key);
    let restored = TestWallet::start_state(
        RecoveryState::from_bytes(&checkpoint_bytes).unwrap(),
        &settings,
        &updater,
        &cryptarchia,
        &fresh_kms,
        &storage,
    )
    .await
    .unwrap();
    assert_eq!(restored.reward_key_count(), 3);
    assert_eq!(restored.wallet().known_keys(), &expected_keys);
}

// Storage acknowledgements and recovery assertions.

// The tests control only the batch acknowledgement. Keys and values belong to
// the storage API and are kept opaque until a restore reads them through it.
async fn complete_opening_write<Output>(
    operation: impl Future<Output = Result<Output, WalletServiceError>>,
    writes: &mut mpsc::Receiver<StorageMsg>,
    write_result: Result<(), String>,
) -> (Result<Output, WalletServiceError>, HashMap<Bytes, Bytes>) {
    let mut operation = Box::pin(operation);
    let message = tokio::select! {
        _ = &mut operation => panic!("returned before the opening save"),
        message = writes.recv() => message.unwrap(),
    };
    let StorageMsg::BulkStoreConfirmed {
        items,
        reply_channel,
    } = message
    else {
        panic!("expected an atomic opening save");
    };
    assert!(poll!(operation.as_mut()).is_pending());
    let saved = if write_result.is_ok() {
        items
    } else {
        HashMap::new()
    };
    reply_channel.send(write_result).unwrap();
    (operation.await, saved)
}

// Sends a real PrepareExactNote request. Its reply must wait for the one
// atomic save containing the openings and their ownership information.
async fn split_with_storage_result(
    state: &mut ServiceState<'_>,
    settings: &WalletServiceSettings,
    owner: ZkPublicKey,
    kms: &KmsServiceApi<TestKms, TestRuntimeServiceId>,
    write_result: Result<(), String>,
) -> (
    Result<(MantleTxBuilder, KnownNote), WalletServiceError>,
    HashMap<Bytes, Bytes>,
) {
    let (storage, mut writes) = storage_api();
    let cryptarchia = chain_api();
    let signer = TestSigner::new(kms.clone());
    let signings = FuturesUnordered::new();
    let era = settings.era_schedule.get(Era::genesis()).unwrap();
    let (resp_tx, mut response) = oneshot::channel();
    let mut handle = Box::pin(TestWallet::handle_wallet_message(
        WalletMsg::PrepareExactNote {
            handoff: ReservationHandoff::new(),
            tip: Some(HeaderId::from([0; 32])),
            tx_builder: MantleTxBuilder::new(),
            value: 25,
            owner,
            funding_pks: vec![owner],
            resp_tx,
        },
        state,
        &settings.voucher_master_key_id,
        &storage,
        &cryptarchia,
        &signer,
        &signings,
        &settings.era_schedule,
        era.parameters,
    ));
    let message = tokio::select! {
        () = &mut handle => panic!("responded before saving the split"),
        message = writes.recv() => message.unwrap(),
    };
    let StorageMsg::BulkStoreConfirmed {
        items,
        reply_channel,
    } = message
    else {
        panic!("expected an atomic split save");
    };
    assert!(poll!(handle.as_mut()).is_pending());
    assert!(matches!(response.try_recv(), Err(TryRecvError::Empty)));
    let saved = if write_result.is_ok() {
        items
    } else {
        HashMap::new()
    };
    reply_channel.send(write_result).unwrap();
    handle.await;
    (response.await.unwrap().map(|reply| reply.response), saved)
}

#[expect(
    clippy::too_many_lines,
    reason = "exercises the full restored wallet flow"
)]
async fn assert_restored_notes_are_spendable(
    settings: &WalletServiceSettings,
    input: KnownNote,
    saved: &HashMap<Bytes, Bytes>,
    tx: &MantleTxBuilder,
    kms: &KmsServiceApi<TestKms, TestRuntimeServiceId>,
) {
    let (checkpoint_sender, checkpoint_updates) = watch::channel(None);
    let updater = StateUpdater::new(Arc::new(checkpoint_sender));
    let mut before = wallet_state(settings, &[input], &updater);
    before.advance_lib(HeaderId::from([0; 32]), 0);
    let checkpoint_bytes = checkpoint_updates
        .borrow()
        .clone()
        .unwrap()
        .to_bytes()
        .unwrap();
    drop(before);

    let (storage, mut writes) = storage_api();
    let (saved_input, mut records) = complete_opening_write(
        async {
            storage
                .store_wallet_known_notes(&[input])
                .await
                .map_err(WalletServiceError::PersistedState)
        },
        &mut writes,
        Ok(()),
    )
    .await;
    saved_input.unwrap();
    records.extend(saved.clone());
    let storage = storage_with_records(records);

    let cryptarchia = chain_api();

    // Restore once through the service's checkpoint startup, and once from
    // genesis.
    let from_checkpoint = TestWallet::start_state(
        RecoveryState::from_bytes(&checkpoint_bytes).unwrap(),
        settings,
        &updater,
        &cryptarchia,
        kms,
        &storage,
    )
    .await
    .unwrap();
    let from_genesis = ServiceState::from_genesis(
        storage.load_wallet_known_notes().await.unwrap(),
        0,
        settings,
        HeaderId::from([0; 32]),
        &[input.note],
        &[],
        &updater,
    )
    .unwrap();
    for mut restored in [from_checkpoint, from_genesis] {
        let block_id = HeaderId::from([1; 32]);
        let outputs = tx
            .openings()
            .into_values()
            .flat_map(|opening| opening.outputs)
            .collect::<Vec<_>>();
        restored
            .apply_block(&WalletBlock {
                id: block_id,
                parent: HeaderId::from([0; 32]),
                epoch: Epoch::new(0),
                revealed: vec![],
                withdrawals: vec![],
                updates: vec![NoteSetUpdate {
                    note_set: NoteSetIndex::Ledger,
                    nullifiers: vec![input.nullifier],
                    commitments: outputs.iter().map(Note::commitment).collect(),
                }],
            })
            .unwrap();
        let state = restored.wallet().wallet_state_at(block_id).unwrap();
        let owned_outputs = outputs
            .iter()
            .filter(|note| note.public_key == input.note.public_key)
            .collect::<Vec<_>>();
        assert_eq!(
            state
                .notes
                .get(&NoteSetIndex::Ledger)
                .into_iter()
                .flat_map(|notes| notes.values())
                .count(),
            owned_outputs.len()
        );
        for note in owned_outputs {
            let owned = state
                .notes
                .get(&NoteSetIndex::Ledger)
                .and_then(|notes| notes.get(&note.commitment()))
                .unwrap();
            assert_eq!(owned.note, *note);
            assert_eq!(
                owned.nullifier,
                restored.wallet().known_notes()[&NoteSetIndex::Ledger][&note.commitment()]
                    .nullifier
            );
        }
        let funded = state
            .fund_tx(
                &MantleTxBuilder::new()
                    .add_ledger_output(Note::new(1, Fr::from(99u64), input.note.public_key))
                    .unwrap(),
                input.note.public_key,
                Fr::from(100u64),
                [input.note.public_key],
                &free_context(),
                &HashSet::new(),
                0,
            )
            .unwrap();
        assert_ne!(funded.funding_inputs(), []);
    }
}

// Service stubs: only the messages these tests use.

type TestTx = SignedOps<Preverified, StandardMode>;
type TestKms = KMSService<KmsBackend, TestRuntimeServiceId>;
type TestWallet = WalletService<TestKms, DummyCryptarchia, TestTx, (), TestRuntimeServiceId>;

struct DummyCryptarchia;

impl ServiceData for DummyCryptarchia {
    type Settings = ();
    type State = NoState<Self::Settings>;
    type StateOperator = NoOperator<Self::State>;
    type Message = ConsensusMsg<TestTx>;
}

#[derive(Clone, Copy, Debug)]
struct TestRuntimeServiceId;

impl AsServiceId<DummyCryptarchia> for TestRuntimeServiceId {
    const SERVICE_ID: Self = Self;
}

impl AsServiceId<TestKms> for TestRuntimeServiceId {
    const SERVICE_ID: Self = Self;
}

impl AsServiceId<TestWallet> for TestRuntimeServiceId {
    const SERVICE_ID: Self = Self;
}

impl Display for TestRuntimeServiceId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "TestRuntimeServiceId")
    }
}

pub fn storage_with_records(records: HashMap<Bytes, Bytes>) -> StorageApi<TestTx> {
    let (sender, mut requests) = mpsc::channel(1);
    tokio::spawn(async move {
        while let Some(request) = requests.recv().await {
            match request {
                StorageMsg::Load { key, reply_channel } => {
                    drop(reply_channel.send(records.get(&key).cloned()));
                }
                StorageMsg::LoadPrefix {
                    prefix,
                    reply_channel,
                    ..
                } => {
                    let values = records
                        .iter()
                        .filter(|(key, _)| key.starts_with(&prefix))
                        .map(|(_, value)| value.clone())
                        .collect();
                    drop(reply_channel.send(values));
                }
                _ => panic!("unexpected storage request"),
            }
        }
    });
    StorageApi::new(OutboundRelay::new(sender))
}

fn storage_api() -> (StorageApi<TestTx>, mpsc::Receiver<StorageMsg>) {
    let (sender, receiver) = mpsc::channel(1);
    (StorageApi::new(OutboundRelay::new(sender)), receiver)
}

fn chain_api() -> CryptarchiaServiceApi<DummyCryptarchia> {
    let (sender, mut receiver) = mpsc::channel(1);
    tokio::spawn(async move {
        while let Some(ConsensusMsg::Query(Query::Info { reply_channel })) = receiver.recv().await {
            let genesis = HeaderId::from([0; 32]);
            reply_channel
                .send(ChainServiceInfo {
                    cryptarchia_info: CryptarchiaInfo {
                        lib: genesis,
                        lib_slot: Slot::from(0),
                        tip: genesis,
                        slot: Slot::from(0),
                        height: 0,
                        state: State::Online,
                    },
                    phase: PhaseTag::Following,
                })
                .unwrap();
        }
    });
    CryptarchiaServiceApi::new(OutboundRelay::new(sender))
}

fn kms_api(key: ZkKey) -> KmsServiceApi<TestKms, TestRuntimeServiceId> {
    let (sender, mut receiver) = mpsc::channel::<KMSMessage<KmsBackend>>(1);
    tokio::spawn(async move {
        let mut keys = HashMap::from([
            ("owner".to_owned(), Key::Zk(key.clone())),
            ("voucher-master".to_owned(), Key::Zk(key)),
        ]);
        while let Some(message) = receiver.recv().await {
            match message {
                KMSMessage::Execute {
                    key_id,
                    operator,
                    reply_channel,
                } => {
                    reply_channel
                        .send(keys[&key_id].execute(operator).await.map_err(Into::into))
                        .unwrap();
                }
                KMSMessage::Register {
                    key_id,
                    key_type,
                    reply_channel,
                } => {
                    let public_key = key_type.as_public_key();
                    keys.insert(key_id.clone(), key_type);
                    reply_channel.send(Ok((key_id, public_key))).unwrap();
                }
                _ => panic!("unexpected KMS request"),
            }
        }
    });
    KmsServiceApi::new(OutboundRelay::new(sender))
}

// Shared note, wallet and era data.

pub fn known_note(key: &ZkKey, value: Value, nonce: u64) -> KnownNote {
    let note = Note::new(value, Fr::from(nonce), key.to_public_key());
    KnownNote {
        note,
        note_set: NoteSetIndex::Ledger,
        nullifier: derive_note_nullifier(&note.commitment(), &key.nullifier_key()),
    }
}

fn wallet_settings(owner: ZkPublicKey) -> WalletServiceSettings {
    WalletServiceSettings {
        known_keys: HashMap::from([("owner".into(), owner)]),
        voucher_master_key_id: "voucher-master".into(),
        recovery_data: RecoveryData::default(),
        pending_note_expiry_blocks: 10,
        fee_margin_percent: DEFAULT_FEE_MARGIN_PERCENT,
        era_schedule: era_schedule(),
    }
}

fn wallet_state<'u>(
    settings: &WalletServiceSettings,
    notes: &[KnownNote],
    updater: &'u StateUpdater<Option<RecoveryState>>,
) -> ServiceState<'u> {
    let known_notes = group_known_notes(notes.iter().copied());
    let genesis_notes = notes.iter().map(|note| note.note).collect::<Vec<_>>();
    ServiceState::from_genesis(
        known_notes,
        0,
        settings,
        HeaderId::from([0; 32]),
        &genesis_notes,
        &[],
        updater,
    )
    .unwrap()
}

fn free_context() -> OpsContext {
    OpsContext {
        gas_context: OpsGasContext::new(HashMap::new(), GasPrices::new(0, 0), GAS_PROFILE),
    }
}

/// A schedule of one era, with epochs of 100 slots and a `k` of 5.
pub fn era_schedule() -> ServiceEraSchedule {
    let timing = EraTiming {
        slot_duration: Duration::from_secs(1),
        epoch_length: NonZero::new(100).unwrap(),
    };
    EraSchedule::new(
        OffsetDateTime::UNIX_EPOCH,
        timing,
        EraEntriesAfterGenesis::empty(),
    )
    .unwrap()
    .map(|_| WalletEraSettings {
        epoch_length: timing.epoch_length,
        security_param: NonZero::new(5).unwrap(),
        fork_digest: ForkDigest::new([0x11; 32]),
        gas_profile: GAS_PROFILE,
    })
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

fn wallet_for_backfill<'u>(
    settings: &WalletServiceSettings,
    genesis: HeaderId,
    known_note: KnownNote,
    updater: &'u StateUpdater<Option<RecoveryState>>,
) -> ServiceState<'u> {
    ServiceState::from_genesis(
        group_known_notes([known_note]),
        0,
        settings,
        genesis,
        &[],
        &[],
        updater,
    )
    .unwrap()
}

fn assert_single_note_state(state: &WalletState, known_note: KnownNote) {
    let commitment = known_note.note.commitment();
    assert_eq!(state.notes.size(), 1);
    assert_eq!(state.notes[&known_note.note_set].size(), 1);
    let owned_note = state
        .notes
        .get(&known_note.note_set)
        .unwrap()
        .get(&commitment)
        .unwrap();
    assert_eq!(owned_note.note, known_note.note);
    assert_eq!(owned_note.nullifier, known_note.nullifier);
    assert_eq!(
        state.balance(known_note.note.public_key).unwrap().balance,
        known_note.note.value,
    );
    let expected = CommitmentMmr::new().push(commitment).unwrap();
    assert_eq!(
        state
            .commitments
            .get(&NoteSetIndex::Ledger)
            .unwrap()
            .frontier_root(),
        expected.frontier_root(),
    );
}

fn create_block(parent: HeaderId, slot: u64) -> Block<TestTx> {
    Block::create(
        parent,
        Slot::new(slot),
        UncleHeaders::empty(),
        Groth16LeaderProof::genesis(),
        BlockTransactions::empty(),
        u32::MAX,
    )
    .unwrap()
}

fn storage_for_backfill(
    blocks: [Block<TestTx>; 2],
    block_events: Events,
    first_event_response: Option<Bytes>,
) -> StorageApi<TestTx> {
    let [block, child] = blocks;
    let block_id = block.header().id();
    let child_id = child.header().id();
    let blocks = HashMap::from([
        (block_id, Bytes::from(block.encode_to_vec())),
        (child_id, Bytes::from(child.encode_to_vec())),
    ]);
    let events = HashMap::from([
        (block_id, Bytes::try_from(block_events).unwrap()),
        (child_id, Bytes::try_from(Events::new()).unwrap()),
    ]);
    let (msg_sender, mut msg_receiver) = mpsc::channel(1);
    tokio::spawn(async move {
        let mut fail_first_event_read = true;
        while let Some(msg) = msg_receiver.recv().await {
            match msg {
                StorageMsg::GetBlock {
                    header_id,
                    response_tx,
                } => response_tx.send(blocks.get(&header_id).cloned()).unwrap(),
                StorageMsg::GetBlockEvents {
                    header_id,
                    response_tx,
                } => {
                    let response = if header_id == block_id && fail_first_event_read {
                        fail_first_event_read = false;
                        first_event_response.clone()
                    } else {
                        events.get(&header_id).cloned()
                    };
                    response_tx.send(response).unwrap();
                }
                _ => panic!("Unexpected storage request"),
            }
        }
    });
    StorageApi::new(OutboundRelay::new(msg_sender))
}

fn chain_for_backfill(
    genesis: HeaderId,
    block: HeaderId,
    child: HeaderId,
) -> CryptarchiaServiceApi<DummyCryptarchia> {
    let (msg_sender, mut msg_receiver) = mpsc::channel(1);
    tokio::spawn(async move {
        while let Some(msg) = msg_receiver.recv().await {
            let ConsensusMsg::Query(Query::GetHeaders {
                from_descendant,
                to_ancestor,
                reply_channel,
            }) = msg
            else {
                panic!("Unexpected chain query");
            };
            assert_eq!(from_descendant, Some(child));
            assert_eq!(to_ancestor, Some(genesis));
            let headers = futures::stream::iter([Ok(child), Ok(block), Ok(genesis)]);
            assert!(reply_channel.send(Box::pin(headers)).is_ok());
        }
    });
    CryptarchiaServiceApi::new(OutboundRelay::new(msg_sender))
}

// Signings, which run off the service loop.

/// Long enough for a task that isn't held back to have got this far.
const SETTLE_TIME: Duration = Duration::from_millis(100);
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);

type TestSigner = TxSigner<TestKms, TestRuntimeServiceId>;

#[tokio::test]
async fn a_signing_in_flight_leaves_the_wallet_free() {
    let updater = updater();
    let mut state = wallet_state(&wallet_settings(ZkPublicKey::new(Fr::ONE)), &[], &updater);
    let chain = chain();
    let (signer, _unserved_kms) = signer();
    let signings = FuturesUnordered::new();

    let (msg, _signed) = sign_message();
    handle(msg, &mut state, &chain, &signer, &signings).await;

    let (resp_tx, known_addresses) = oneshot::channel();
    handle(
        WalletMsg::GetKnownAddresses { resp_tx },
        &mut state,
        &chain,
        &signer,
        &signings,
    )
    .await;
    assert!(known_addresses.await.unwrap().is_ok());
}

#[tokio::test]
async fn signings_past_the_limit_wait_for_a_permit() {
    let updater = updater();
    let mut state = wallet_state(&wallet_settings(ZkPublicKey::new(Fr::ONE)), &[], &updater);
    let chain = chain();
    let (signer, mut kms) = signer();
    let mut signings = FuturesUnordered::new();

    for _ in 0..=MAX_CONCURRENT_SIGNINGS {
        let (msg, _signed) = sign_message();
        handle(msg, &mut state, &chain, &signer, &signings).await;
    }
    // The service loop's part.
    let _polling = tokio::spawn(async move {
        while let Some(completion) = signings.next().await {
            completion.deliver();
        }
    });

    let mut requests = Vec::new();
    for _ in 0..MAX_CONCURRENT_SIGNINGS {
        requests.push(timeout(REPLY_TIMEOUT, kms.recv()).await.unwrap());
    }
    sleep(SETTLE_TIME).await;
    assert!(timeout(SETTLE_TIME, kms.recv()).await.is_err());

    // Failing one frees its permit for the signing that was waiting.
    drop(requests.pop());
    assert!(timeout(REPLY_TIMEOUT, kms.recv()).await.unwrap().is_some());
}

#[tokio::test]
async fn a_failed_signing_gives_its_reservations_back() {
    let (signer, _unserved_kms) = signer();
    let (resp_tx, response) = oneshot::channel();

    let unused = TestWallet::signing(
        unsignable_job(),
        tip(),
        funded_notes(),
        None,
        ReservationHandoff::new(),
        &signer,
        resp_tx,
    )
    .await
    .deliver();

    assert!(response.await.unwrap().is_err());
    assert!(
        matches!(unused, Some(PendingRelease::Transaction(job, false, _)) if job == funded_notes())
    );
}

#[tokio::test]
async fn proving_returns_claim_for_inputs_acquired_by_the_job() {
    let first = NoteNullifier(Fr::ONE);
    let second = NoteNullifier(Fr::from(2u64));
    let builder = MantleTxBuilder::new()
        .with_reservation_id([1; 32])
        .push_op(Op::Transfer(TransferOp::new(
            [first, second].into(),
            [Note::new(1, Fr::ONE, ZkPublicKey::new(Fr::ONE)).commitment()].into(),
            Fr::ONE,
            0,
        )))
        .unwrap();
    let updater = updater();
    let mut state = wallet_state(&wallet_settings(ZkPublicKey::new(Fr::ONE)), &[], &updater);
    state
        .reserve_pending_notes([NoteSetNullifier::Ledger(first)], [1; 32])
        .unwrap();
    let handoff = ReservationHandoff::new();
    let job = state
        .begin_transaction_job(&builder, handoff.owner)
        .unwrap();
    let (signer, _kms) = signer();
    let (resp_tx, response) = oneshot::channel();
    let completed = TestWallet::funding_proof(
        (builder.clone().build(fork_digest()).unwrap(), None),
        tip(),
        job,
        Some(handoff.owner),
        handoff.clone(),
        &signer,
        resp_tx,
    )
    .await
    .deliver();
    let result = response.await.unwrap().unwrap();
    assert_eq!(result.response.reservation_id, Some(handoff.owner));
    let Some(PendingRelease::Transaction(job, enqueued, handoff)) = completed else {
        panic!("missing completion")
    };
    handoff.complete();
    state.finish_transaction_handoff(job, enqueued, handoff);
    assert!(state.begin_transaction_job(&builder, [3; 32]).is_err());
    let completed_builder =
        builder.with_additional_reservation_id(result.response.reservation_id.unwrap());
    let handoff = ReservationHandoff::new();
    let subsequent = state
        .begin_transaction_job(&completed_builder, handoff.owner)
        .unwrap();
    state.finish_transaction_handoff(subsequent, false, handoff);
    state.release_transaction_notes(&completed_builder);
    assert!(!state.is_pending_note(NoteSetIndex::Ledger, &first));
    assert!(!state.is_pending_note(NoteSetIndex::Ledger, &second));
}

// An independently prepared step and a Ledger input can have the same
// nullifier. Only the Ledger input belongs to the transaction's reservations.
fn inscription_with_reserved_input() -> (MantleTxBuilder, NoteSetIndex, NoteNullifier) {
    let inscription = InscriptionOp::sample_with_step();
    let channel_set = NoteSetIndex::Channel(inscription.channel_id);
    let nullifier = inscription.steps().next().unwrap().inputs[0];
    let builder = MantleTxBuilder::new()
        .push_op(Op::ChannelInscribe(inscription))
        .unwrap()
        .push_op(Op::Transfer(TransferOp::new(
            [nullifier].into(),
            [Note::new(1, Fr::ONE, ZkPublicKey::new(Fr::ONE)).commitment()].into(),
            Fr::ONE,
            0,
        )))
        .unwrap();
    (builder, channel_set, nullifier)
}

#[tokio::test]
async fn release_request_requires_the_current_reservation_capability() {
    let updater = updater();
    let mut state = wallet_state(&wallet_settings(ZkPublicKey::new(Fr::ONE)), &[], &updater);
    let input = NoteSetNullifier::Ledger(NoteNullifier(Fr::ONE));
    state.reserve_pending_notes([input], [1; 32]).unwrap();
    let (signer, _kms) = signer();
    let chain = chain();
    for (owner, expected) in [([2; 32], false), ([1; 32], true), ([1; 32], false)] {
        let (resp_tx, response) = oneshot::channel();
        handle(
            WalletMsg::ReleaseReservation {
                reservation_ids: vec![ReservationId::from_bytes(owner)],
                resp_tx,
            },
            &mut state,
            &chain,
            &signer,
            &FuturesUnordered::new(),
        )
        .await;
        assert_eq!(response.await.unwrap(), vec![expected]);
        assert_eq!(
            state.is_pending_note(input.note_set(), &input.nullifier()),
            !expected && owner != [1; 32]
        );
    }
}

#[tokio::test]
async fn failed_funding_does_not_release_an_inscription_step_reservation() {
    let (builder, channel_set, nullifier) = inscription_with_reserved_input();
    let updater = updater();
    let owner = ZkPublicKey::new(Fr::ONE);
    let mut state = wallet_state(&wallet_settings(owner), &[], &updater);
    state
        .reserve_pending_notes([NoteSetNullifier::new(channel_set, nullifier)], [1; 32])
        .unwrap();
    state
        .reserve_pending_notes([NoteSetNullifier::Ledger(nullifier)], [2; 32])
        .unwrap();
    let (signer, _kms) = signer();
    let (resp_tx, response) = oneshot::channel();
    handle(
        WalletMsg::FundTx {
            handoff: ReservationHandoff::new(),
            tip: Some(tip()),
            tx_builder: builder,
            change_pk: owner,
            funding_pks: vec![owner],
            priority_fee_percent: None,
            max_tx_fee: None,
            resp_tx,
        },
        &mut state,
        &chain(),
        &signer,
        &FuturesUnordered::new(),
    )
    .await;
    assert!(response.await.unwrap().is_err());
    assert!(state.is_pending_note(channel_set, &nullifier));
    assert!(state.is_pending_note(NoteSetIndex::Ledger, &nullifier));
}

#[tokio::test]
async fn pre_transfer_funding_errors_preserve_prepared_claims() {
    let (builder, channel_set, nullifier) = inscription_with_reserved_input();
    let builder = builder.with_reservation_id([1; 32]);
    let updater = updater();
    let owner = ZkPublicKey::new(Fr::ONE);
    let mut state = wallet_state(&wallet_settings(owner), &[], &updater);
    state
        .reserve_pending_notes([NoteSetNullifier::new(channel_set, nullifier)], [1; 32])
        .unwrap();
    let unrelated = NoteNullifier(Fr::from(10u64));
    state
        .reserve_pending_notes([NoteSetNullifier::Sdp(unrelated)], [2; 32])
        .unwrap();
    state.advance_lib(tip(), 3);
    let (signer, _kms) = signer();

    // No tip response, no ledger state, and insufficient funds exercise
    // separate pre-transfer branches of the production dispatcher.
    for (requested_tip, chain) in [
        (None, CryptarchiaServiceApi::new(closed_relay())),
        (Some(tip()), chain_api()),
        (Some(tip()), chain()),
    ] {
        let (resp_tx, response) = oneshot::channel();
        handle(
            WalletMsg::FundTx {
                handoff: ReservationHandoff::new(),
                tip: requested_tip,
                tx_builder: builder.clone(),
                change_pk: owner,
                funding_pks: vec![owner],
                priority_fee_percent: None,
                max_tx_fee: None,
                resp_tx,
            },
            &mut state,
            &chain,
            &signer,
            &FuturesUnordered::new(),
        )
        .await;
        assert!(response.await.unwrap().is_err());
        assert!(state.validate_funding(&builder).is_ok());
        assert!(state.is_pending_note(channel_set, &nullifier));
        assert!(state.is_pending_note(NoteSetIndex::Sdp, &unrelated));
    }
    // Failed attempts have not refreshed the original age.
    state.advance_lib(tip(), 7);
    assert!(!state.is_pending_note(channel_set, &nullifier));
    assert!(state.validate_funding(&builder).is_err());
}

#[tokio::test]
async fn funding_handoff_releases_only_an_unreceived_funded_group() {
    let key = ZkKey::new(Fr::from(7u64));
    let owner = key.to_public_key();
    let fee_note = known_note(&key, 1_000_000_000_000_000_000, 1);
    let settings = wallet_settings(owner);
    let era = settings.era_schedule.get(Era::genesis()).unwrap();
    let chain = chain();
    let signer = TestSigner::new(kms_api(key));
    let updater = updater();
    let prepared = NoteNullifier(Fr::from(8u64));
    let builder = MantleTxBuilder::new()
        .with_reservation_id([1; 32])
        .push_op(Op::Transfer(TransferOp::new(
            [prepared].into(),
            [Note::new(1, Fr::ONE, owner).commitment()].into(),
            Fr::ONE,
            0,
        )))
        .unwrap();

    for receive in [false, true] {
        let mut state = wallet_state(&settings, &[fee_note], &updater);
        state
            .reserve_pending_notes([NoteSetNullifier::Ledger(prepared)], [1; 32])
            .unwrap();
        state
            .reserve_pending_notes([NoteSetNullifier::Sdp(prepared)], [2; 32])
            .unwrap();
        let (storage, mut writes) = storage_api();
        let (sender, mut messages) = mpsc::channel(1);
        let api = WalletApi::<TestWallet, TestRuntimeServiceId>::new(OutboundRelay::new(sender));
        let mut request =
            Box::pin(api.fund_tx(Some(tip()), builder.clone(), owner, vec![owner], None, None));
        assert!(poll!(request.as_mut()).is_pending());
        let msg = messages.try_recv().unwrap();
        let WalletMsg::FundTx { handoff, .. } = &msg else {
            panic!("expected funding request");
        };
        let handoff = handoff.clone();
        let signings = FuturesUnordered::new();
        let mut handler = Box::pin(TestWallet::handle_wallet_message(
            msg,
            &mut state,
            &settings.voucher_master_key_id,
            &storage,
            &chain,
            &signer,
            &signings,
            &settings.era_schedule,
            era.parameters,
        ));
        let message = tokio::select! {
            () = &mut handler => panic!("funding returned before change persistence"),
            message = writes.recv() => message.unwrap(),
        };
        let StorageMsg::BulkStoreConfirmed { reply_channel, .. } = message else {
            panic!("expected confirmed opening storage");
        };
        reply_channel.send(Ok(())).unwrap();
        handler.await;
        assert!(!handoff.completed());
        assert!(!state.release_reservation([1; 32]));
        assert!(state.is_pending_note(NoteSetIndex::Ledger, &prepared));
        assert!(state.is_pending_note(NoteSetIndex::Ledger, &fee_note.nullifier));

        if receive {
            let funded = request.await.unwrap().response;
            assert!(handoff.completed());
            assert_eq!(funded.reservation_id(), Some(handoff.owner));
            assert!(messages.try_recv().is_err());
        } else {
            drop(request);
            let cleanup = timeout(REPLY_TIMEOUT, messages.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(cleanup, WalletMsg::CleanupReservations { .. }));
            handle(cleanup, &mut state, &chain, &signer, &signings).await;
        }

        assert_eq!(
            state.is_pending_note(NoteSetIndex::Ledger, &prepared),
            receive
        );
        assert_eq!(
            state.is_pending_note(NoteSetIndex::Ledger, &fee_note.nullifier),
            receive
        );
        assert!(state.is_pending_note(NoteSetIndex::Sdp, &prepared));
    }
}

#[tokio::test]
async fn failed_funded_response_construction_releases_only_its_group() {
    let key = ZkKey::new(Fr::from(7u64));
    let owner = key.to_public_key();
    let fee_note = known_note(&key, 1_000_000_000_000_000_000, 1);
    let settings = wallet_settings(owner);
    let era = settings.era_schedule.get(Era::genesis()).unwrap();
    let chain = chain();
    let signer = TestSigner::new(kms_api(key));
    let updater = updater();
    let prepared = NoteNullifier(Fr::from(8u64));
    let builder = MantleTxBuilder::new()
        .with_reservation_id([1; 32])
        .push_op(Op::Transfer(TransferOp::new(
            [prepared].into(),
            [Note::new(1, Fr::ONE, owner).commitment()].into(),
            Fr::ONE,
            0,
        )))
        .unwrap();

    for response_succeeds in [false, true] {
        let mut state = wallet_state(&settings, &[fee_note], &updater);
        state
            .reserve_pending_notes([NoteSetNullifier::Ledger(prepared)], [1; 32])
            .unwrap();
        state
            .reserve_pending_notes([NoteSetNullifier::Sdp(prepared)], [2; 32])
            .unwrap();
        let (storage, mut writes) = storage_api();
        let (sender, mut messages) = mpsc::channel(1);
        let api = WalletApi::<TestWallet, TestRuntimeServiceId>::new(OutboundRelay::new(sender));
        let api_for_request = api.clone();
        let mut request = Box::pin(api.with_reservations(async |scope| {
            let funded = api_for_request
                .fund_tx(Some(tip()), builder.clone(), owner, vec![owner], None, None)
                .await
                .unwrap()
                .response;
            scope.track_builder(&funded);
            if response_succeeds { Ok(()) } else { Err(()) }
        }));
        assert!(poll!(request.as_mut()).is_pending());
        let msg = messages.try_recv().unwrap();
        let signings = FuturesUnordered::new();
        let mut handler = Box::pin(TestWallet::handle_wallet_message(
            msg,
            &mut state,
            &settings.voucher_master_key_id,
            &storage,
            &chain,
            &signer,
            &signings,
            &settings.era_schedule,
            era.parameters,
        ));
        let message = tokio::select! {
            () = &mut handler => panic!("funding returned before change persistence"),
            message = writes.recv() => message.unwrap(),
        };
        let StorageMsg::BulkStoreConfirmed { reply_channel, .. } = message else {
            panic!("expected confirmed opening storage");
        };
        reply_channel.send(Ok(())).unwrap();
        handler.await;
        assert_eq!(request.await.is_ok(), response_succeeds);
        if !response_succeeds {
            let cleanup = timeout(REPLY_TIMEOUT, messages.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(cleanup, WalletMsg::CleanupReservations { .. }));
            handle(cleanup, &mut state, &chain, &signer, &signings).await;
        }
        assert_eq!(
            state.is_pending_note(NoteSetIndex::Ledger, &prepared),
            response_succeeds
        );
        assert_eq!(
            state.is_pending_note(NoteSetIndex::Ledger, &fee_note.nullifier),
            response_succeeds
        );
        assert!(state.is_pending_note(NoteSetIndex::Sdp, &prepared));
    }
}

#[tokio::test]
async fn failed_change_persistence_keeps_prepared_claims_for_funding_retry() {
    let key = ZkKey::new(Fr::from(7u64));
    let fee_note = known_note(&key, 1_000_000_000_000_000_000, 1);
    let owner = key.to_public_key();
    let settings = wallet_settings(owner);
    let updater = updater();
    let mut state = wallet_state(&settings, &[fee_note], &updater);
    let prepared = NoteNullifier(Fr::from(8u64));
    let input = NoteSetNullifier::Ledger(prepared);
    state.reserve_pending_notes([input], [1; 32]).unwrap();
    let unrelated = NoteSetNullifier::Sdp(prepared);
    state.reserve_pending_notes([unrelated], [2; 32]).unwrap();
    let builder = MantleTxBuilder::new()
        .with_reservation_id([1; 32])
        .push_op(Op::Transfer(TransferOp::new(
            [prepared].into(),
            [Note::new(1, Fr::ONE, owner).commitment()].into(),
            Fr::ONE,
            0,
        )))
        .unwrap();
    let (storage, mut writes) = storage_api();
    let kms = kms_api(key);
    let signer = TestSigner::new(kms);
    let chain = chain();
    let signings = FuturesUnordered::new();
    let era = settings.era_schedule.get(Era::genesis()).unwrap();

    for outcome in 0..3 {
        let (resp_tx, mut response) = oneshot::channel();
        let handoff = ReservationHandoff::new();
        let mut handler = Box::pin(TestWallet::handle_wallet_message(
            WalletMsg::FundTx {
                handoff: handoff.clone(),
                tip: Some(tip()),
                tx_builder: builder.clone(),
                change_pk: owner,
                funding_pks: vec![owner],
                priority_fee_percent: None,
                max_tx_fee: None,
                resp_tx,
            },
            &mut state,
            &settings.voucher_master_key_id,
            &storage,
            &chain,
            &signer,
            &signings,
            &settings.era_schedule,
            era.parameters,
        ));
        let message = tokio::select! {
            () = &mut handler => panic!("funding returned before change persistence: {:?}", response.try_recv()),
            message = writes.recv() => message.unwrap(),
        };
        let StorageMsg::BulkStoreConfirmed { reply_channel, .. } = message else {
            panic!("expected confirmed opening storage");
        };
        if outcome == 1 {
            assert!(!handoff.cancel());
        }
        reply_channel
            .send(if outcome != 0 {
                Ok(())
            } else {
                Err("write failed".into())
            })
            .unwrap();
        handler.await;
        let result = response.await;
        if outcome == 2 {
            let result = result.unwrap();
            let funded = result.unwrap().response;
            assert!(state.validate_funding(&builder).is_err());
            assert_ne!(
                funded.reservation_ids().collect::<Vec<_>>(),
                vec![ReservationId::from_bytes([1; 32])]
            );
            assert!(state.is_pending_note(input.note_set(), &input.nullifier()));
            state.release_transaction_notes(&builder);
            assert!(state.is_pending_note(input.note_set(), &input.nullifier()));
        } else {
            if outcome == 0 {
                assert!(matches!(
                    result.unwrap(),
                    Err(WalletServiceError::PersistedState(_))
                ));
            } else {
                assert!(result.is_err());
            }
            assert!(state.validate_funding(&builder).is_ok());
        }
        assert!(state.is_pending_note(unrelated.note_set(), &unrelated.nullifier()));
    }
}

#[tokio::test]
async fn cancelled_funding_does_not_transfer_a_prepared_step() {
    let (builder, channel_set, nullifier) = inscription_with_reserved_input();
    let updater = updater();
    let owner = ZkPublicKey::new(Fr::ONE);
    let mut state = wallet_state(&wallet_settings(owner), &[], &updater);
    state
        .reserve_pending_notes([NoteSetNullifier::new(channel_set, nullifier)], [1; 32])
        .unwrap();
    let handoff = ReservationHandoff::new();
    assert!(!handoff.cancel());
    let (signer, _kms) = signer();
    let (resp_tx, response) = oneshot::channel();
    handle(
        WalletMsg::FundTx {
            handoff,
            tip: Some(tip()),
            tx_builder: builder.with_reservation_id([1; 32]),
            change_pk: owner,
            funding_pks: vec![owner],
            priority_fee_percent: None,
            max_tx_fee: None,
            resp_tx,
        },
        &mut state,
        &chain(),
        &signer,
        &FuturesUnordered::new(),
    )
    .await;
    assert!(response.await.is_err());
    assert!(state.is_pending_note(channel_set, &nullifier));
}

#[tokio::test]
async fn failed_signing_does_not_release_an_inscription_step_reservation() {
    let (builder, channel_set, nullifier) = inscription_with_reserved_input();
    let updater = updater();
    let mut state = wallet_state(&wallet_settings(ZkPublicKey::new(Fr::ONE)), &[], &updater);
    state
        .reserve_pending_notes([NoteSetNullifier::new(channel_set, nullifier)], [1; 32])
        .unwrap();
    state
        .reserve_pending_notes([NoteSetNullifier::Ledger(nullifier)], [2; 32])
        .unwrap();
    let (signer, _kms) = signer();
    let (resp_tx, response) = oneshot::channel();
    handle(
        WalletMsg::SignTx {
            handoff: ReservationHandoff::new(),
            tip: Some(tip()),
            tx_builder: builder,
            resp_tx,
        },
        &mut state,
        &chain(),
        &signer,
        &FuturesUnordered::new(),
    )
    .await;
    assert!(response.await.unwrap().is_err());
    assert!(state.is_pending_note(channel_set, &nullifier));
    assert!(state.is_pending_note(NoteSetIndex::Ledger, &nullifier));
}

#[tokio::test]
async fn failed_signing_or_proving_keeps_a_funded_builders_reservation() {
    use lb_core::mantle::transactions::builder::FundingNote;

    for proving in [false, true] {
        let (builder, channel_set, nullifier) = inscription_with_reserved_input();
        let funding_nullifier = NoteNullifier(Fr::from(9u64));
        let builder = builder
            .extend_funding_inputs(
                Fr::ONE,
                [FundingNote {
                    note: Note::new(100, Fr::ONE, ZkPublicKey::new(Fr::ONE)),
                    nullifier: funding_nullifier,
                }],
            )
            .unwrap();
        let updater = updater();
        let mut state = wallet_state(&wallet_settings(ZkPublicKey::new(Fr::ONE)), &[], &updater);
        state
            .reserve_pending_notes([NoteSetNullifier::new(channel_set, nullifier)], [1; 32])
            .unwrap();
        let prepared = builder.with_reservation_id([1; 32]);
        state
            .transfer_reservations(&prepared, [2; 32], true)
            .unwrap();
        let funded = prepared.with_transferred_reservations([2; 32]);
        let (signer, _kms) = signer();
        if proving {
            let (resp_tx, response) = oneshot::channel();
            handle(
                WalletMsg::ProveFunding {
                    handoff: ReservationHandoff::new(),
                    tip: Some(tip()),
                    tx_builder: funded,
                    resp_tx,
                },
                &mut state,
                &chain(),
                &signer,
                &FuturesUnordered::new(),
            )
            .await;
            assert!(response.await.unwrap().is_err());
        } else {
            let (resp_tx, response) = oneshot::channel();
            handle(
                WalletMsg::SignTx {
                    handoff: ReservationHandoff::new(),
                    tip: Some(tip()),
                    tx_builder: funded,
                    resp_tx,
                },
                &mut state,
                &chain(),
                &signer,
                &FuturesUnordered::new(),
            )
            .await;
            assert!(response.await.unwrap().is_err());
        }
        assert!(state.is_pending_note(channel_set, &nullifier));
        assert!(state.is_pending_note(NoteSetIndex::Ledger, &funding_nullifier));
    }
}

#[tokio::test]
async fn failed_funding_proof_does_not_release_an_inscription_step_reservation() {
    use lb_core::mantle::transactions::builder::FundingNote;

    let (builder, channel_set, nullifier) = inscription_with_reserved_input();
    let owner = ZkPublicKey::new(Fr::ONE);
    let builder = builder
        .extend_funding_inputs(
            Fr::ONE,
            [FundingNote {
                note: Note::new(100, Fr::ONE, owner),
                nullifier,
            }],
        )
        .unwrap();
    let updater = updater();
    let mut state = wallet_state(&wallet_settings(owner), &[], &updater);
    state
        .reserve_pending_notes([NoteSetNullifier::new(channel_set, nullifier)], [1; 32])
        .unwrap();
    state
        .reserve_pending_notes([NoteSetNullifier::Ledger(nullifier)], [2; 32])
        .unwrap();
    let (signer, _kms) = signer();
    let (resp_tx, response) = oneshot::channel();
    handle(
        WalletMsg::ProveFunding {
            handoff: ReservationHandoff::new(),
            tip: Some(tip()),
            tx_builder: builder,
            resp_tx,
        },
        &mut state,
        &chain(),
        &signer,
        &FuturesUnordered::new(),
    )
    .await;
    assert!(response.await.unwrap().is_err());
    assert!(state.is_pending_note(channel_set, &nullifier));
    assert!(state.is_pending_note(NoteSetIndex::Ledger, &nullifier));
}

#[tokio::test]
async fn failed_signing_preserves_borrowed_prepared_reservations() {
    failed_job_preserves_borrowed_prepared_reservations(false).await;
}

#[tokio::test]
async fn failed_proving_preserves_borrowed_prepared_reservations() {
    failed_job_preserves_borrowed_prepared_reservations(true).await;
}

async fn failed_job_preserves_borrowed_prepared_reservations(proving: bool) {
    use lb_wallet::transaction::step_witness;

    let (builder, channel_set, nullifier) = inscription_with_reserved_input();
    let key = ZkKey::new(Fr::from(7u64));
    let note = KnownNote {
        nullifier,
        ..known_note(&key, 100, 1)
    };
    let updater = updater();
    let mut state = wallet_state(&wallet_settings(key.to_public_key()), &[note], &updater);
    let (signer, kms) = signer();
    drop(kms);

    state
        .reserve_pending_notes([NoteSetNullifier::new(channel_set, nullifier)], [1; 32])
        .unwrap();
    state
        .reserve_pending_notes([NoteSetNullifier::Ledger(nullifier)], [2; 32])
        .unwrap();
    let extra = NoteNullifier(Fr::from(9u64));
    let ledger_builder = MantleTxBuilder::new()
        .with_reservation_id([2; 32])
        .push_op(Op::Transfer(TransferOp::new(
            [nullifier, extra].into(),
            [Note::new(1, Fr::ONE, key.to_public_key()).commitment()].into(),
            Fr::ONE,
            0,
        )))
        .unwrap();
    let handoff = ReservationHandoff::new();
    let job = state
        .begin_transaction_job(&ledger_builder, handoff.owner)
        .unwrap();
    assert!(handoff.acquired());
    assert!(state.is_pending_note(NoteSetIndex::Ledger, &extra));
    let unused = if proving {
        let witness = step_witness(
            &state.wallet().spend_state(tip()).unwrap(),
            state.wallet().known_notes(),
            NoteSetIndex::Ledger,
            &[],
            &[nullifier],
            &ZkTransferOpening {
                inputs: vec![note.note],
                outputs: vec![Note::new(100, Fr::from(2u64), key.to_public_key())],
            },
            Fr::ONE,
        )
        .unwrap();
        let (resp_tx, response) = oneshot::channel();
        let unused = TestWallet::funding_proof(
            (builder.build(fork_digest()).unwrap(), Some(witness)),
            tip(),
            job,
            Some(handoff.owner),
            handoff,
            &signer,
            resp_tx,
        )
        .await
        .deliver();
        assert!(response.await.unwrap().is_err());
        unused
    } else {
        let (resp_tx, response) = oneshot::channel();
        let unused = TestWallet::signing(
            signing_job(builder),
            tip(),
            job,
            Some(handoff.owner),
            handoff,
            &signer,
            resp_tx,
        )
        .await
        .deliver();
        assert!(response.await.unwrap().is_err());
        unused
    };
    let Some(PendingRelease::Transaction(job, delivered, handoff)) = unused else {
        panic!("missing cleanup")
    };
    assert!(!delivered);
    state.finish_transaction_handoff(job, delivered, handoff);
    assert!(state.is_pending_note(channel_set, &nullifier));
    assert!(!state.is_pending_note(NoteSetIndex::Ledger, &extra));
    assert!(state.is_pending_note(NoteSetIndex::Ledger, &nullifier));
    assert!(state.validate_funding(&ledger_builder).is_ok());
}

#[tokio::test]
async fn failed_channel_step_proof_releases_its_set_aware_reservation() {
    let key = ZkKey::new(Fr::from(7u64));
    let ledger_note = known_note(&key, 100, 1);
    let channel_id = ChannelId::from([1; 32]);
    let channel_set = NoteSetIndex::Channel(channel_id);
    let channel_note = KnownNote {
        note_set: channel_set,
        ..ledger_note
    };
    let owner = key.to_public_key();
    let settings = wallet_settings(owner);
    let updater = updater();
    let mut state = ServiceState::from_genesis(
        group_known_notes([ledger_note, channel_note]),
        0,
        &settings,
        tip(),
        &[ledger_note.note],
        &[],
        &updater,
    )
    .unwrap();
    let mut parent = tip();
    for n in 1..=5 {
        let id = HeaderId::from([n; 32]);
        let updates = if n == 1 {
            vec![NoteSetUpdate {
                note_set: channel_set,
                nullifiers: vec![],
                commitments: vec![channel_note.note.commitment()],
            }]
        } else {
            vec![]
        };
        state
            .apply_block(&WalletBlock {
                id,
                parent,
                epoch: Epoch::new(0),
                updates,
                revealed: vec![],
                withdrawals: vec![],
            })
            .unwrap();
        parent = id;
    }
    state
        .reserve_pending_notes([NoteSetNullifier::Ledger(channel_note.nullifier)], [1; 32])
        .unwrap();
    let (signer, kms) = signer();
    drop(kms);
    let (resp_tx, mut response) = oneshot::channel();
    let mut signings = FuturesUnordered::new();
    handle(
        WalletMsg::ProveChannelStep {
            handoff: ReservationHandoff::new(),
            tip: Some(parent),
            request: ChannelStepRequest {
                channel_id,
                appended: vec![],
                payments: vec![(ZkPublicKey::new(Fr::from(99u64)), channel_note.note.value)],
                inscription: Inscription::new_unchecked(Vec::new()),
                change_pk: owner,
                holder_pks: vec![owner],
            },
            resp_tx,
        },
        &mut state,
        &chain(),
        &signer,
        &signings,
    )
    .await;
    assert!(
        state.is_pending_note(channel_set, &channel_note.nullifier),
        "channel step did not reach proving: {:?}",
        response.try_recv()
    );
    let unused = signings.next().await.unwrap().deliver();
    assert!(response.await.unwrap().is_err());
    let Some(PendingRelease::Channel(inputs, owner)) = unused else {
        panic!("missing cleanup")
    };
    state.release_pending_notes(inputs, owner);
    assert!(!state.is_pending_note(channel_set, &channel_note.nullifier));
    assert!(state.is_pending_note(NoteSetIndex::Ledger, &channel_note.nullifier));
}

#[tokio::test]
async fn an_undelivered_transaction_gives_its_reservations_back() {
    let (signer, _unserved_kms) = signer();
    let (resp_tx, response) = oneshot::channel();
    drop(response);

    let unused = TestWallet::signing(
        signing_job(MantleTxBuilder::new()),
        tip(),
        funded_notes(),
        None,
        ReservationHandoff::new(),
        &signer,
        resp_tx,
    )
    .await
    .deliver();

    assert!(
        matches!(unused, Some(PendingRelease::Transaction(job, false, _)) if job == funded_notes())
    );
}

#[tokio::test]
async fn a_delivered_transaction_keeps_its_reservations() {
    let (signer, _unserved_kms) = signer();
    let (resp_tx, mut response) = oneshot::channel();

    let completion = TestWallet::signing(
        signing_job(MantleTxBuilder::new()),
        tip(),
        funded_notes(),
        None,
        ReservationHandoff::new(),
        &signer,
        resp_tx,
    )
    .await;
    assert!(matches!(response.try_recv(), Err(TryRecvError::Empty)));
    let unused = completion.deliver();

    assert!(response.await.unwrap().is_ok());
    assert!(
        matches!(unused, Some(PendingRelease::Transaction(job, true, _)) if job == funded_notes())
    );
}

#[tokio::test]
async fn cancelled_queued_signing_and_proving_preserve_prepared_claims() {
    use lb_core::mantle::transactions::{GasPrices, tx_list::ops::OpsGasContext};

    for proving in [false, true] {
        for extra_input in [false, true] {
            let first = NoteNullifier(Fr::ONE);
            let second = NoteNullifier(Fr::from(2u64));
            let mut inputs = vec![first];
            if extra_input {
                inputs.push(second);
            }
            let builder = MantleTxBuilder::new()
                .with_reservation_id([1; 32])
                .push_op(Op::Transfer(TransferOp::new(
                    inputs.try_into().unwrap(),
                    [Note::new(1, Fr::ONE, ZkPublicKey::new(Fr::ONE)).commitment()].into(),
                    Fr::ONE,
                    0,
                )))
                .unwrap();
            let updater = updater();
            let fee_key = ZkKey::new(Fr::from(7u64));
            let fee_note = known_note(&fee_key, 100_000, 1);
            let mut state = wallet_state(
                &wallet_settings(fee_key.to_public_key()),
                &[fee_note],
                &updater,
            );
            state
                .reserve_pending_notes([NoteSetNullifier::Ledger(first)], [1; 32])
                .unwrap();
            let handoff = ReservationHandoff::new();
            let job = state
                .begin_transaction_job(&builder, handoff.owner)
                .unwrap();
            if extra_input {
                assert!(handoff.acquired());
            }
            let (signer, _kms) = signer();
            let (completion, response): (_, Box<dyn std::any::Any>) = if proving {
                let (resp_tx, response) = oneshot::channel();
                let completion = TestWallet::funding_proof(
                    (MantleTxBuilder::new().build(fork_digest()).unwrap(), None),
                    tip(),
                    job,
                    extra_input.then_some(handoff.owner),
                    handoff.clone(),
                    &signer,
                    resp_tx,
                )
                .await;
                (completion, Box::new(response))
            } else {
                let (resp_tx, response) = oneshot::channel();
                let completion = TestWallet::signing(
                    signing_job(MantleTxBuilder::new()),
                    tip(),
                    job,
                    extra_input.then_some(handoff.owner),
                    handoff.clone(),
                    &signer,
                    resp_tx,
                )
                .await;
                (completion, Box::new(response))
            };
            let Some(PendingRelease::Transaction(job, true, returned_handoff)) =
                completion.deliver()
            else {
                panic!("successful response was not queued");
            };
            state.finish_transaction_handoff(job, true, returned_handoff);
            assert!(state.validate_funding(&builder).is_err());
            assert!(handoff.cancel_and_notify());
            drop(response);
            state.cancel_reservation_handoff(handoff.owner);
            if extra_input {
                assert!(!state.release_reservation(handoff.owner));
                assert!(!state.is_pending_note(NoteSetIndex::Ledger, &second));
            }
            // The original prepared claim can now be transferred by funding.
            assert!(state.validate_funding(&builder).is_ok());
            let context = OpsContext {
                gas_context: OpsGasContext::new(HashMap::new(), GasPrices::new(1, 1), GAS_PROFILE),
            };
            let funded = state
                .fund_tx(
                    tip(),
                    &builder,
                    fee_key.to_public_key(),
                    Fr::ONE,
                    [fee_key.to_public_key()],
                    &context,
                    0,
                )
                .unwrap();
            state.transfer_reservations(&funded, [9; 32], true).unwrap();
            assert!(state.is_pending_note(NoteSetIndex::Ledger, &first));
        }
    }
}

#[tokio::test]
async fn cancelled_queued_result_does_not_undo_an_overlapping_delivered_result() {
    let note_set = NoteSetIndex::Ledger;
    let nullifier = NoteNullifier(Fr::ONE);
    let builder = MantleTxBuilder::new()
        .with_reservation_id([1; 32])
        .push_op(Op::Transfer(TransferOp::new(
            [nullifier].into(),
            [Note::new(1, Fr::ONE, ZkPublicKey::new(Fr::ONE)).commitment()].into(),
            Fr::ONE,
            0,
        )))
        .unwrap();
    let updater = updater();
    let mut state = wallet_state(&wallet_settings(ZkPublicKey::new(Fr::ONE)), &[], &updater);
    state
        .reserve_pending_notes([NoteSetNullifier::new(note_set, nullifier)], [1; 32])
        .unwrap();
    let first = ReservationHandoff::new();
    let second = ReservationHandoff::new();
    let job1 = state.begin_transaction_job(&builder, first.owner).unwrap();
    let job2 = state.begin_transaction_job(&builder, second.owner).unwrap();
    state.finish_transaction_handoff(job1, true, first.clone());
    state.finish_transaction_handoff(job2, true, second.clone());
    first.complete();
    assert!(second.cancel_and_notify());
    state.cancel_reservation_handoff(second.owner);
    assert!(state.validate_funding(&builder).is_err());
    assert!(state.is_pending_note(note_set, &nullifier));
    assert!(!first.cancel());
    assert!(state.validate_funding(&builder).is_err());
}

#[tokio::test]
async fn cancelling_queued_result_for_existing_claim_unblocks_transfer() {
    let note_set = NoteSetIndex::Ledger;
    let nullifier = NoteNullifier(Fr::ONE);
    let builder = MantleTxBuilder::new()
        .with_reservation_id([1; 32])
        .push_op(Op::Transfer(TransferOp::new(
            [nullifier].into(),
            [Note::new(1, Fr::ONE, ZkPublicKey::new(Fr::ONE)).commitment()].into(),
            Fr::ONE,
            0,
        )))
        .unwrap();
    let updater = updater();
    let mut state = wallet_state(&wallet_settings(ZkPublicKey::new(Fr::ONE)), &[], &updater);
    let existing_owner = ReservationId::from_bytes([1; 32]);
    state
        .reserve_pending_notes([NoteSetNullifier::new(note_set, nullifier)], existing_owner)
        .unwrap();

    let handoff = ReservationHandoff::new();
    let job = state
        .begin_transaction_job(&builder, handoff.owner)
        .unwrap();
    state.finish_transaction_handoff(job, true, handoff.clone());
    assert!(state.validate_funding(&builder).is_err());

    assert!(handoff.cancel_and_notify());
    state.cancel_reservation_handoff(handoff.owner);
    assert!(state.validate_funding(&builder).is_ok());
    assert!(state.is_pending_note(note_set, &nullifier));
}

/// The genesis parameters of a test chain: the supply cap and the genesis gas
/// prices of the deployments.
fn genesis_parameters() -> GenesisParameters {
    GenesisParameters {
        chain_id: "test".to_owned().try_into().unwrap(),
        start_time: GenesisTime::new(0),
        epoch_nonce: Fr::ZERO,
        max_supply: 10_000_000_000_000_000_000,
        pow_reward_pool: 0,
        rewards_reserve: 1_000_000_000_000_000_000,
        storage_gas_price: NonZero::new(1_000_000_000).unwrap(),
        execution_gas_price: NonZero::new(1_000_000_000).unwrap(),
    }
}

fn ledger_config() -> lb_ledger::Config {
    let mut service_params = HashMap::new();
    service_params.insert(
        lb_core::sdp::ServiceType::BlendNetwork,
        ServiceParameters {
            inactivity_period: 2.try_into().unwrap(),
        },
    );
    let epoch_config = EpochConfig {
        epoch_stake_distribution_stabilization: 3.try_into().unwrap(),
        epoch_period_nonce_buffer: 3.try_into().unwrap(),
        epoch_period_nonce_stabilization: 4.try_into().unwrap(),
    };
    let consensus_config = lb_cryptarchia_engine::Config::new(
        5.try_into().unwrap(),
        ProperFraction::new(1, 10.try_into().unwrap()).unwrap(),
        1.0.try_into().unwrap(),
        12,
        4,
    );
    let epoch_length = epoch_config.epoch_length(consensus_config.base_period_length());

    lb_ledger::Config {
        epoch_config,
        consensus_config,
        sdp_config: lb_ledger::mantle::sdp::Config {
            service_params: Arc::new(service_params),
            service_rewards_params: ServiceRewardsParameters {
                blend: rewards::blend::RewardsParameters {
                    rounds_per_epoch: epoch_length.try_into().unwrap(),
                    message_frequency_per_round: PositiveRatio::new(1, NonZeroU32::MIN).unwrap(),
                    cover_replication_factor: 0,
                    num_blend_layers: 3.try_into().unwrap(),
                    minimum_network_size: 1.try_into().unwrap(),
                    data_replication_factor: 0,
                    activity_threshold_sensitivity: 1,
                },
            },
            min_stake: lb_core::sdp::MinStake { threshold: 1 },
        },
        max_transactions: 1024,
        max_transactions_size: 2 * 1024 * 1024,
        max_op_data_size: 2 * 1024 * 1024 * 7 / 8,
        root_window: 1024,
        channel_withdraw_delay: 86_400.into(),
        execution_market: lb_ledger::config::ExecutionMarketConfig {
            max_gas_per_block: lb_ledger::config::MaxGasPerBlock::new(3_137_798).unwrap(),
            fee_adjustment_rate: ProperFraction::new(1, 8.try_into().unwrap()).unwrap(),
            ema_smoothing_factor: ProperFraction::new(9, 10.try_into().unwrap()).unwrap(),
        },
        storage_market: lb_ledger::config::StorageMarketConfig {
            max_adjustment_factor: ProperFraction::new(1, 8.try_into().unwrap()).unwrap(),
            ema_smoothing_factor: ProperFraction::new(1, 2.try_into().unwrap()).unwrap(),
        },
        block_rewards: lb_ledger::config::BlockRewardsConfig::new(
            lb_ledger::config::BlockRewardsParameters {
                max_emission_rate: ProperFraction::new(1, 100.try_into().unwrap()).unwrap(),
                min_emission_rate: NonNegativeRatio::new(0, 1.try_into().unwrap()),
                stake_target: ProperFraction::new(3, 10.try_into().unwrap()).unwrap(),
                pooled_fees_target: NonNegativeRatio::new(1, 1.try_into().unwrap()),
                stake_deviation_weight: NonNegativeRatio::new(1, 4.try_into().unwrap()),
                pooled_fees_weight: NonNegativeRatio::new(1, 1.try_into().unwrap()),
                pooled_fees_window: 120.try_into().unwrap(),
                blend_share: ProperFraction::new(6, 10.try_into().unwrap()).unwrap(),
            },
            10_000_000_000_000_000_000,
            1.try_into().unwrap(),
            ProperFraction::new(1, 30.try_into().unwrap()).unwrap(),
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
            reward: RewardPoWConfig {
                minimum_difficulty: ModulusShift::new::<26>(),
                ema_smoothing_factor: 9,
                ema_smoothing_precision: 10.try_into().unwrap(),
                target_claims_per_block: 100.try_into().unwrap(),
                rate_num: 0,
                rate_den: NonZero::<u64>::MIN,
                pow_share: 0,
                share_den: NonZero::<u64>::MIN,
                slot_window: 100.try_into().unwrap(),
            },
        },
        accepted_fork_digests: AcceptedForkDigests::new(vec![fork_digest()]),
    }
}

/// The ledger of a chain with no notes.
fn ledger() -> LedgerState {
    LedgerState::from_notes([], &ledger_config(), &genesis_parameters())
}

fn fork_digest() -> ForkDigest {
    ForkDigest::new([0x11; 32])
}

fn tip() -> HeaderId {
    HeaderId::from([0; 32])
}

fn updater() -> StateUpdater<Option<RecoveryState>> {
    StateUpdater::new(Arc::new(watch::channel(None).0))
}

/// A signer, and the KMS relay that nothing serves unless the test does.
fn signer() -> (TestSigner, InboundRelay<KMSMessage<KmsBackend>>) {
    let Relay {
        inbound_relay,
        outbound_relay,
        ..
    } = Relay::new(16);
    (
        TestSigner::new(KmsServiceApi::new(outbound_relay)),
        inbound_relay,
    )
}

fn closed_relay<Message>() -> OutboundRelay<Message> {
    let Relay { outbound_relay, .. } = Relay::new(1);
    outbound_relay
}

/// A chain that answers what the ledger is at any block with [`ledger`], and
/// nothing else.
fn chain() -> CryptarchiaServiceApi<DummyCryptarchia> {
    let Relay {
        mut inbound_relay,
        outbound_relay,
        ..
    } = Relay::new(16);
    tokio::spawn(async move {
        while let Some(msg) = inbound_relay.recv().await {
            if let ConsensusMsg::Query(Query::GetLedgerState { reply_channel, .. }) = msg {
                assert!(reply_channel.send(Some(ledger())).is_ok());
            }
        }
    });
    CryptarchiaServiceApi::new(outbound_relay)
}

/// Handles `msg`, which leaves any signing it starts in `signings`.
async fn handle(
    msg: WalletMsg,
    state: &mut ServiceState<'_>,
    chain: &CryptarchiaServiceApi<DummyCryptarchia>,
    signer: &TestSigner,
    signings: &FuturesUnordered<PendingSigning>,
) {
    let voucher_master_key_id = "voucher-master".to_owned();
    let storage = StorageApi::new(closed_relay());
    let era_schedule = era_schedule();
    let era_settings = era_schedule.get(Era::genesis()).unwrap().parameters;
    let handled = Box::pin(TestWallet::handle_wallet_message(
        msg,
        state,
        &voucher_master_key_id,
        &storage,
        chain,
        signer,
        signings,
        &era_schedule,
        era_settings,
    ));
    timeout(REPLY_TIMEOUT, handled)
        .await
        .expect("The handler should not wait for a signature.");
}

/// An inscription, which its signer signs through the KMS.
fn inscription() -> Op {
    let signer = Ed25519Key::from_bytes(&[1; 32]).public_key();
    Op::ChannelInscribe(InscriptionOp {
        channel_id: ChannelId::from([1; 32]),
        inscription: Inscription::new_unchecked(Vec::new()),
        parent: MsgId::root(),
        signer: UnverifiedEd25519PublicKey::from_bytes(signer.as_bytes()).unwrap(),
        mini_blocks: MiniBlocks::default(),
    })
}

fn sign_message() -> (
    WalletMsg,
    oneshot::Receiver<Result<TipResponse<SignedTransaction>, WalletServiceError>>,
) {
    let (resp_tx, resp_rx) = oneshot::channel();
    let msg = WalletMsg::SignTx {
        handoff: ReservationHandoff::new(),
        tip: Some(tip()),
        tx_builder: MantleTxBuilder::new().push_op(inscription()).unwrap(),
        resp_tx,
    };
    (msg, resp_rx)
}

fn signing_job(tx_builder: MantleTxBuilder) -> TxSigningRequest {
    TxSigningRequest {
        ops: tx_builder.build(fork_digest()).unwrap(),
        channel_multi_sig_proofs: HashMap::new(),
        witnesses: Vec::new(),
        ledger: ledger(),
    }
}

/// A transfer with no witness to prove it with, which signing can only refuse.
fn unsignable_job() -> TxSigningRequest {
    signing_job(
        MantleTxBuilder::new()
            .push_op(Op::Transfer(TransferOp::sample()))
            .unwrap(),
    )
}

/// The note funding a signing's transaction.
fn funded_notes() -> Vec<(NoteSetNullifier, ReservationId)> {
    vec![(
        NoteSetNullifier::Ledger(NoteNullifier(Fr::ONE)),
        [1; 32].into(),
    )]
}
