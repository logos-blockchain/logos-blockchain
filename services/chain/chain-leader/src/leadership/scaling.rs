//! Timings of the leader's per-slot work over many aged notes: the wallet
//! query of the eligible notes and the lottery scan through the KMS.
//!
//! Ignored, as it takes a while. Run it in release mode:
//! ```text
//! cargo test --release -p logos-blockchain-chain-leader-service leader_scaling \
//!   -- --ignored --nocapture
//! ```

use std::time::Duration;

use lb_core::{
    mantle::{note_set::NoteSetIndex, notes::derive_note_nullifier},
    proofs::leader_proof::{SlotLottery, check_winning},
};
use lb_groth16::Fr;
use lb_key_management_system_service::{
    backend::{
        KMSBackend as _,
        preload::{PreloadKMSBackend, PreloadKMSBackendSettings},
    },
    keys::{Key, ZkKey},
    message::KMSMessage,
};
use lb_wallet::{KnownNote, KnownNotes, WalletState};

use super::{pol_tests::scan_test_fixtures, *};

const SIZES: [usize; 3] = [1_000, 16_000, 160_000];

#[derive(Debug, Clone, Copy)]
struct RuntimeId;

impl Display for RuntimeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RuntimeId")
    }
}

impl AsServiceId<PreloadKmsService<Self>> for RuntimeId {
    const SERVICE_ID: Self = Self;
}

/// The KMS service of the node, as far as the leader uses it: one loop that
/// executes the operators it receives, one after another.
fn spawn_kms(key_id: KeyId, key: ZkKey) -> KmsServiceApi<PreloadKmsService<RuntimeId>, RuntimeId> {
    let (sender, mut receiver) = mpsc::channel(16);
    let backend = PreloadKMSBackend::new(PreloadKMSBackendSettings {
        keys: [(key_id, Key::Zk(key))].into(),
    });
    tokio::spawn(async move {
        while let Some(message) = receiver.recv().await {
            if let KMSMessage::Execute {
                key_id,
                operator,
                reply_channel,
            } = message
            {
                let result = backend.execute(&key_id, operator).await;
                drop(reply_channel.send(result));
            }
        }
    });
    KmsServiceApi::new(OutboundRelay::new(sender))
}

fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let start = Instant::now();
    let out = f();
    (out, start.elapsed())
}

async fn timed_async<T>(f: impl Future<Output = T>) -> (T, Duration) {
    let start = Instant::now();
    let out = f.await;
    (out, start.elapsed())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "timings, run in release mode"]
async fn leader_scaling() {
    let (_, _, _, latest, mut epoch_state) = scan_test_fixtures();
    // A threshold of 0: no note wins, so the scan goes through every note.
    epoch_state.lottery_0 = Fr::from(0u64);
    epoch_state.lottery_1 = Fr::from(0u64);
    let slot = Slot::from(7u64);

    let key = ZkKey::new(Fr::from(42u64));
    let (pk, nullifier_key) = (key.to_public_key(), key.nullifier_key());
    let key_id = KeyId::from("leader");
    let kms = spawn_kms(key_id.clone(), key);

    println!(
        "{:>8} | {:>12} | {:>12} | {:>12} | {:>12} | {:>12}",
        "notes", "aged (epoch)", "aged (next)", "kms scan", "per note", "lottery 1T"
    );
    for size in SIZES {
        let notes: Vec<Note> = (0..size as u64)
            .map(|i| Note::new(1_000, Fr::from(i), pk))
            .collect();
        let known: KnownNotes = notes
            .iter()
            .map(|note| {
                (
                    note.commitment(),
                    KnownNote {
                        note: *note,
                        note_set: NoteSetIndex::Ledger,
                        nullifier: derive_note_nullifier(&note.commitment(), &nullifier_key),
                    },
                )
            })
            .collect();
        let wallet = WalletState::from_genesis(&known, &notes, &[], 0.into()).unwrap();

        // The wallet query the leader makes for every slot.
        let (aged, aged_time) = timed(|| wallet.aged_notes_at(0.into()).unwrap());
        let (_, next_time) = timed(|| wallet.aged_notes_at(1.into()).unwrap());
        assert_eq!(aged.len(), size);
        let aged: Vec<AgedNote> = aged
            .into_iter()
            .map(|note| AgedNote {
                note,
                key_id: key_id.clone(),
            })
            .collect();

        // The lottery scan of a slot, through the KMS.
        let (winning, kms_time) =
            timed_async(find_winning_note(&aged, &epoch_state, &latest, slot, &kms)).await;
        assert!(winning.is_none());

        // The checks one note at a time, as the leader made them before.
        let public = public_inputs_for_slot(&epoch_state, slot, &latest);
        let (wins, per_note_time) = timed(|| {
            aged.iter()
                .filter(|note| check_winning(&note.note.note, public, nullifier_key, nullifier_key))
                .count()
        });
        assert_eq!(wins, 0);

        // The lottery of the slot on one thread.
        let (wins, lottery_time) = timed(|| {
            let lottery = SlotLottery::new(public, nullifier_key, nullifier_key);
            aged.iter()
                .filter(|note| lottery.is_winning(&note.note.note, &note.note.commitment))
                .count()
        });
        assert_eq!(wins, 0);

        println!(
            "{size:>8} | {aged_time:>12.2?} | {next_time:>12.2?} | {kms_time:>12.2?} | \
             {per_note_time:>12.2?} | {lottery_time:>12.2?}"
        );
    }
}
