//! Benchmark mantle transaction components
//!
//! `black_box` strategy:
//! - Always wrap the **output** of each measured closure to prevent dead-code
//!   elimination.
//! - `bench_values` benches: `with_inputs` supplies a fresh runtime value each
//!   iteration — no input wrapping needed.
//! - `bench_local` benches: wrap the input only when it is a plain byte buffer
//!   that the compiler could constant-propagate (see `decode`). Rich struct
//!   types are not wrapped.

use blake2::Digest as _;
use divan::{Bencher, black_box};
use lb_binary_codec::canonical::{BinaryDecode as _, BinaryEncode as _};
use lb_groth16::{Fr, GROTH16_SAFE_BYTES_SIZE, fr_from_bytes_unchecked};
use lb_key_management_system_keys::keys::{Ed25519Key, Ed25519Signature};
use lb_poseidon2::Digest;
use logos_blockchain_core::{
    crypto::{Hasher, ZkHasher},
    era::ForkDigest,
    mantle::{
        ledger::verification_mode::StandardMode,
        ops::{
            ChannelInscribeProof, Op, OpProof,
            channel::{
                ChannelId, MsgId,
                inscribe::{Inscription, InscriptionOp, MiniBlocks},
            },
        },
        traits::Hashable as _,
        transactions::{OpProofs, Ops, SignedOps, hash::TxHash, states::Unverified},
    },
};

fn main() {
    divan::main();
}

/// Payload sizes in bytes: 1 KB → 4 MB.
const SIZES: &[usize] = &[
    64,
    256,
    1024,
    4 * 1024,
    64 * 1024,
    512 * 1024,
    1024 * 1024,
    2 * 1024 * 1024,
    4 * 1024 * 1024,
];

// Helper fn to create an inscription `MantleTx`, no ledger inputs ot outputs.
fn make_inscription_tx(payload_size: usize) -> Ops {
    let signing_key = Ed25519Key::from_bytes(&[1; 32]);
    Ops::new(
        ForkDigest::new([0x11; 32]),
        [Op::ChannelInscribe(InscriptionOp {
            channel_id: ChannelId::from([0xAA; 32]),
            inscription: Inscription::new_unchecked(vec![0xAB; payload_size]),
            parent: MsgId::from([0xBB; 32]),
            signer: signing_key.public_key().into_unverified(),
            mini_blocks: MiniBlocks::default(),
        })],
    )
}

// Helper fn to create a `SignedOps`.
fn make_signed_tx(payload_size: usize) -> SignedOps<Unverified, StandardMode> {
    let signing_key = Ed25519Key::from_bytes(&[1; 32]);
    let tx = make_inscription_tx(payload_size);
    let tx_hash = tx.hash();
    let op_sig = signing_key.sign_payload(tx_hash.as_signing_bytes());
    let op_proofs = OpProofs::from([OpProof::ChannelInscribe(
        ChannelInscribeProof::without_steps(op_sig),
    )]);
    SignedOps::from_parts(tx, op_proofs).unwrap()
}

// `Blake2b` wrapper function using the defined `Hasher`.
fn blake2b(inputs: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    for input in inputs {
        hasher.update(input);
    }
    hasher.finalize().into()
}

// Measure encoding the Mantle transaction - this overhead can be subtracted
// from the Poseidon2 and nested Blake2b-Poseidon2 hash benches to isolate
// hashing only performance.
#[divan::bench(args = SIZES)]
fn bench_encode_mantle_tx(bencher: Bencher<'_, '_>, size: usize) {
    let tx = make_inscription_tx(size);
    bencher.bench_local(|| black_box(tx.encode()));
}

// Poseidon2 hash directly over payload field-elements.
#[divan::bench(args = SIZES)]
fn bench_poseidon2_hash(bencher: Bencher<'_, '_>, size: usize) {
    let tx = make_inscription_tx(size);
    bencher.bench_local(|| black_box(tx.hash()));
}

// Blake2b over encoded bytes, then Poseidon2 over the compact 32-byte
// digest.
#[divan::bench(args = SIZES)]
fn bench_blake2b_poseidon2_hash(bencher: Bencher<'_, '_>, size: usize) {
    bencher
        .with_inputs(|| make_inscription_tx(size))
        .bench_values(|tx| {
            // Encoding is included here to compare fairly with the Poseidon2
            // hash function, which includes it.
            let encoded = tx.encode();
            let digest = blake2b(&[encoded.as_ref()]);
            let frs: Vec<Fr> = digest
                .chunks(GROTH16_SAFE_BYTES_SIZE)
                .map(fr_from_bytes_unchecked)
                .collect();
            black_box(<ZkHasher as Digest>::digest(&frs))
        });
}

// Ed25519 signature over the tx hash (payload size has no influence here)
#[divan::bench()]
fn bench_sign_a_ed25519_payload(bencher: Bencher<'_, '_>) {
    let signing_key = Ed25519Key::from_bytes(&[1; 32]);
    bencher
        .with_inputs(|| {
            let tx = make_inscription_tx(1);
            tx.hash()
        })
        .bench_values(|txhash: TxHash| {
            black_box(signing_key.sign_payload(txhash.as_signing_bytes()))
        });
}

// Verify ops proofs
#[divan::bench(args = SIZES)]
fn bench_sign_c_mantle_tx_new_verify_ops_proofs_single_proof(
    bencher: Bencher<'_, '_>,
    size: usize,
) {
    let signing_key = Ed25519Key::from_bytes(&[1; 32]);
    bencher
        .with_inputs(|| {
            let tx = make_inscription_tx(size);
            let tx_hash = tx.hash();
            let op_sig = signing_key.sign_payload(tx_hash.as_signing_bytes());
            (tx, op_sig)
        })
        .bench_values(|(tx, op_sig): (Ops, Ed25519Signature)| {
            let op_proofs = OpProofs::from([OpProof::ChannelInscribe(
                ChannelInscribeProof::without_steps(op_sig),
            )]);
            black_box(SignedOps::from_parts(tx, op_proofs).unwrap().preverify())
        });
}

// Sign:
// - Ed25519 signature over the tx hash
// - ZkKey multi-sign proof
// - Verify ops proofs (`tx.hash()` re-calculated here)
#[divan::bench(args = SIZES)]
fn bench_sign_d_fully_empty(bencher: Bencher<'_, '_>, size: usize) {
    let signing_key = Ed25519Key::from_bytes(&[1; 32]);
    bencher
        .with_inputs(|| {
            let tx = make_inscription_tx(size);
            let tx_hash = tx.hash();
            (tx, tx_hash)
        })
        .bench_values(|(tx, tx_hash): (Ops, TxHash)| {
            let op_sig = signing_key.sign_payload(tx_hash.as_signing_bytes());
            let op_proofs = OpProofs::from([OpProof::ChannelInscribe(
                ChannelInscribeProof::without_steps(op_sig),
            )]);
            black_box(SignedOps::from_parts(tx, op_proofs).unwrap().preverify())
        });
}

// Encode a `SignedOps` to bytes.
#[divan::bench(args = SIZES)]
fn bench_encode_mantle_transaction(bencher: Bencher<'_, '_>, size: usize) {
    let signed_tx = make_signed_tx(size);
    bencher.bench_local(|| black_box(signed_tx.encode()));
}

// Decode a `SignedOps` from bytes.
#[divan::bench(args = SIZES)]
fn bench_decode_mantle_transaction(bencher: Bencher<'_, '_>, size: usize) {
    let signed_tx = make_signed_tx(size);
    let encoded = signed_tx.encode();
    bencher.bench_local(|| {
        let protected_input_slice = black_box(&encoded);
        black_box(SignedOps::<Unverified, StandardMode>::decode(
            protected_input_slice,
            &u32::MAX,
        ))
    });
}

mod zk_fifo {
    use divan::{Bencher, bench as benchmark, black_box};
    use lb_cryptarchia_engine::Slot;
    use logos_blockchain_core::{crypto::Hash, mantle::zk_channel::PendingInscriptions};
    use rpds::QueueSync;

    const BACKLOGS: &[u64] = &[64, 1024, 16384, 65536];

    fn inscription(index: u64) -> (Hash, Slot) {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&index.to_be_bytes());
        (id, Slot::from(index))
    }

    #[benchmark(args = BACKLOGS)]
    fn before_queue_sync(bencher: Bencher<'_, '_>, backlog: u64) {
        let mut parent = QueueSync::new_sync();
        for index in 0..backlog {
            parent = parent.enqueue(inscription(index));
        }
        bencher.bench_local(|| {
            black_box(parent.peek());
            drop(black_box(parent.dequeue().unwrap()));
        });
    }

    #[benchmark(args = BACKLOGS)]
    fn after_pending_inscriptions(bencher: Bencher<'_, '_>, backlog: u64) {
        let mut parent = PendingInscriptions::default();
        for index in 0..backlog {
            parent = parent.enqueue(inscription(index));
        }
        bencher.bench_local(|| {
            black_box(parent.peek());
            drop(black_box(parent.dequeue().unwrap()));
        });
    }
}
