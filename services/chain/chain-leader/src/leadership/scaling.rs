//! Timings of the leader's lottery scan of a slot over many aged notes,
//! through the KMS.
//!
//! Ignored, as it takes a while. Run it in release mode:
//! ```text
//! cargo test --release -p logos-blockchain-chain-leader-service leader_scaling \
//!   -- --ignored --nocapture
//! ```

use std::time::Duration;

use lb_core::mantle::ledger::Note;
use lb_groth16::Fr;
use lb_key_management_system_service::{
    backend::{
        KMSBackend as _,
        preload::{PreloadKMSBackend, PreloadKMSBackendSettings},
    },
    keys::{Key, ZkKey},
    message::KMSMessage,
};

use super::{
    pol_tests::{DummyWallet, TestRuntimeServiceId, scan_test_fixtures},
    *,
};

const SIZES: [usize; 3] = [1_000, 16_000, 160_000];

impl AsServiceId<PreloadKmsService<Self>> for TestRuntimeServiceId {
    const SERVICE_ID: Self = Self;
}

/// The KMS service of the node, as far as the leader uses it: one loop that
/// executes the operators it receives, one after another.
fn spawn_kms(
    key_id: KeyId,
    key: ZkKey,
) -> KmsServiceApi<PreloadKmsService<TestRuntimeServiceId>, TestRuntimeServiceId> {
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

async fn timed_async<T>(f: impl Future<Output = T>) -> (T, Duration) {
    let start = Instant::now();
    let out = f.await;
    (out, start.elapsed())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "timings, run in release mode"]
async fn leader_scaling() {
    let (_, _, _, _, mut epoch_state) = scan_test_fixtures();
    // A threshold of 0: no note wins, so the scan goes through every note.
    epoch_state.lottery_0 = Fr::from(0u64);
    epoch_state.lottery_1 = Fr::from(0u64);
    let slot = Slot::from(7u64);

    let key = ZkKey::new(Fr::from(42u64));
    let pk = key.to_public_key();
    let key_id = KeyId::from("leader");
    let kms = spawn_kms(key_id.clone(), key);
    let wallet = DummyWallet::spawn();

    println!("{:>8} | {:>12}", "notes", "kms scan");
    for size in SIZES {
        let utxos: Vec<Utxo> = (0..size)
            .map(|index| Utxo {
                op_id: [0; 32],
                output_index: index,
                note: Note::new(1_000, pk),
            })
            .collect();
        let tree = utxos.iter().fold(UtxoTree::new(), |tree, utxo| {
            tree.insert(utxo.id(), *utxo).0
        });
        epoch_state.utxos = tree.clone();
        let eligible: Vec<UtxoWithKeyId> = utxos
            .iter()
            .map(|utxo| UtxoWithKeyId {
                utxo: *utxo,
                note_id: utxo.id(),
                key_id: key_id.clone(),
            })
            .collect();

        let (proof, kms_time) = timed_async(build_proof_for(
            &eligible,
            &tree,
            &epoch_state,
            slot,
            &wallet,
            &kms,
        ))
        .await;
        assert!(proof.unwrap().is_none());

        println!("{size:>8} | {kms_time:>12.2?}");
    }
}
