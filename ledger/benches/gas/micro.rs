//! Micro-benchmarks of the primitives the ledger runs: trees, hashes,
//! decoding, point decompression and the Groth16 verifiers.

use std::{array, sync::LazyLock};

use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode as _};
use lb_core::{
    block::BlockNumber,
    crypto::{Digest as _, Hasher, ZkDigest as _, ZkHasher},
    mantle::{
        Op, SignedOps,
        ledger::verification_mode::StandardMode,
        note_set::{NoteSet, NoteSets, TxBuffer, TxRoots, eligible_leaf},
        notes::NoteNullifier,
        ops::channel::{
            MsgId,
            inscribe::{Inscription, InscriptionOp, MiniBlocks},
        },
        traits::Hashable as _,
        transactions::{Ops, states::Unverified},
    },
};
use lb_groth16::{
    CompressedGroth16Proof, Field as _, Fr, Groth16Input, Groth16Proof, Groth16VerificationKey,
    fr_random, groth16_batch_verify,
    test_utils::{three_input_prove, three_input_setup},
};
use lb_pol::PolVerifierInput;
use lb_utils::num::LosslessFrom as _;
use lb_zktransfer::ZkTransferVerifierInput;
use rand::{RngExt as _, SeedableRng as _, rngs::StdRng};

use crate::{
    cycles::{Case, Counter, ROUNDS, in_turn},
    fixture::{FORK_DIGEST, ROOT_WINDOW, commitments, filled_state, nullifiers, signed},
};

const BATCH_SIZES: [u64; 9] = [1, 2, 4, 8, 16, 32, 64, 128, 256];
const BUFFERED: [u64; 11] = [0, 1, 2, 4, 8, 16, 32, 64, 128, 256, 512];
/// The last and largest of [`BUFFERED`].
const MOST_BUFFERED: u64 = BUFFERED[BUFFERED.len() - 1];
const HASHED_BYTES: [u64; 7] = [0, 64, 256, 1024, 4096, 16384, 65536];
const INSCRIBED_BYTES: [u64; 6] = [0, 256, 1024, 4096, 16384, 65536];
const MMR_MERGES: [u64; 6] = [0, 1, 2, 4, 8, 12];
// The runs of each side of a difference, of which the cheapest is kept.
const DIFFERENCE_RUNS: usize = 5;
// The block the ledger set is read and closed at, after the block the fixture
// closed.
const BLOCK: u64 = 1;
/// The recent roots of the ledger set when a block changing it closes: one, a
/// few hundred and the whole window a live chain holds.
pub const RECENT_ROOTS: [u64; 3] = [1, 256, ROOT_WINDOW];

static RECENT_ROOT_SETS: LazyLock<Vec<(NoteSets, Vec<Fr>)>> =
    LazyLock::new(|| RECENT_ROOTS.map(with_recent_roots).into());

// The note sets of the fixture after `recent_roots` blocks changing the ledger
// set, and the roots of the ledger set they superseded, oldest first. Each
// block adds one commitment, the first `ROOT_WINDOW - recent_roots`
// more, so that the ledger set ends at one length for every count and its root
// hashes as many peaks. The blocks are numbered from the one after the window,
// at which the roots superseded by the block the fixture closed have expired.
fn with_recent_roots(recent_roots: u64) -> (NoteSets, Vec<Fr>) {
    let mut sets = filled_state().state.latest_note_sets().clone();
    let mut roots = Vec::new();
    for block in 1..=recent_roots {
        let added = if block == 1 {
            (ROOT_WINDOW + 1).strict_sub(recent_roots)
        } else {
            1
        };
        let ledger = sets.ledger();
        roots.push(ledger.commitment_root());
        let ledger = ledger
            .clone()
            .execute_adding(&commitments(
                usize::lossless_from(added),
                0x4e00u64.strict_add(block),
            ))
            .expect("the commitment MMR has room");
        sets = sets
            .update_ledger(ledger)
            .end_block(ROOT_WINDOW.strict_add(block), ROOT_WINDOW)
            .expect("the note sets live in memory, which cannot fail");
    }
    (sets, roots)
}

/// The note sets after `recent_roots` blocks changing the ledger set, one of
/// [`RECENT_ROOTS`], the `recent_roots` roots of the ledger set they
/// superseded, oldest first, and the number of the last of them.
pub fn recent_roots_sets(recent_roots: u64) -> (NoteSets, Vec<Fr>, BlockNumber) {
    let position = RECENT_ROOTS
        .iter()
        .position(|count| *count == recent_roots)
        .expect("a measured count of recent roots");
    let (sets, roots) = RECENT_ROOT_SETS[position].clone();
    (sets, roots, ROOT_WINDOW.strict_add(recent_roots))
}

pub fn micro_cases() -> Vec<Case> {
    let mut rng = StdRng::seed_from_u64(0x6d1c);
    let mut cases = Vec::new();
    cases.extend(hash_cases(&mut rng));
    cases.extend(tree_cases());
    cases.extend(end_block_nullifier_cases());
    cases.extend(decode_cases());
    cases.extend(point_cases());
    cases.push(ed25519_case());
    cases.extend(batch_cases(&mut rng));
    cases.extend(key_cases());
    cases.push(pol_case(&mut rng));
    cases
}

fn case<S, R>(
    name: &'static str,
    dims: Vec<(&'static str, u64)>,
    mut setup: impl FnMut() -> S + 'static,
    mut run: impl FnMut(S) -> R + 'static,
) -> Case {
    Case {
        name,
        dims,
        run: Box::new(move |counter: &mut Counter| counter.measure(&mut setup, &mut run)),
    }
}

// Distinct proofs of valid points, so batches never repeat a point.
static PROOFS: LazyLock<Vec<Groth16Proof>> = LazyLock::new(|| {
    let (_, proving_key) = three_input_setup(1);
    (0..BATCH_SIZES[BATCH_SIZES.len() - 1])
        .map(|seed| three_input_prove(&proving_key, [Fr::from(seed), Fr::ONE, Fr::ONE], seed))
        .collect()
});

fn compressed(proof: &Groth16Proof) -> CompressedGroth16Proof {
    CompressedGroth16Proof::try_from(proof).expect("a valid proof compresses")
}

fn random_fr(rng: &mut StdRng) -> Fr {
    fr_random(rng)
}

fn random_input(rng: &mut StdRng) -> Groth16Input {
    random_fr(rng).into()
}

fn random_inputs<const N: usize>(rng: &mut StdRng) -> [Groth16Input; N] {
    array::from_fn(|_| random_input(rng))
}

fn ledger_set() -> &'static NoteSet {
    filled_state().state.latest_note_sets().ledger()
}

fn hash_cases(rng: &mut StdRng) -> Vec<Case> {
    let pair = [random_fr(rng), random_fr(rng)];
    let four: [Fr; 4] = array::from_fn(|_| random_fr(rng));
    let mut cases = vec![
        case(
            "micro/poseidon2_compress",
            vec![],
            || (),
            move |()| ZkHasher::compress(&pair),
        ),
        case(
            "micro/poseidon2_digest",
            vec![("elements", 4)],
            || (),
            move |()| ZkHasher::digest(&four),
        ),
    ];
    for bytes in HASHED_BYTES {
        let message: Vec<u8> = std::iter::repeat_with(|| rng.random())
            .take(usize::lossless_from(bytes))
            .collect();
        cases.push(case(
            "micro/blake2b",
            vec![("bytes", bytes)],
            || (),
            move |()| Hasher::digest(&message),
        ));
    }
    cases
}

fn tree_cases() -> Vec<Case> {
    let set = ledger_set();
    // Each round inserts or looks up its own absent nullifier, its low leaf
    // elsewhere in the tree, the insertion into a clone of the set, so that no
    // round finds the path of an earlier one in the caches.
    let mut inserted = in_turn(nullifiers(ROUNDS, 0x1a7));
    let absent = in_turn(nullifiers(ROUNDS, 0x1a7));
    let commitment = commitments(1, 0x33a);
    let mut cases = vec![
        case(
            "micro/imt_insert",
            vec![],
            move || (ledger_set().clone(), [inserted()]),
            |(set, nullifier): (NoteSet, [NoteNullifier; 1])| set.execute_spending(&nullifier),
        ),
        case(
            "micro/imt_contains",
            vec![],
            absent,
            |nullifier: NoteNullifier| {
                ledger_set()
                    .contains_nullifier(&nullifier)
                    .expect("the note sets live in memory, which cannot fail")
            },
        ),
        case(
            "micro/mmr_frontier_root",
            vec![],
            || (),
            |()| ledger_set().commitment_root(),
        ),
    ];

    // A push merges one peak per trailing one of the length of the MMR.
    for merges in MMR_MERGES {
        let len = set.commitments().len();
        let missing = (0..=2usize << merges)
            .find(|added| u64::from(len.strict_add(*added).trailing_ones()) == merges)
            .expect("a length has every count of trailing ones");
        let pushed = set
            .clone()
            .execute_adding(&commitments(missing, 0x3e6u64.strict_add(merges)))
            .expect("the commitment MMR has room");
        let commitment = commitment.clone();
        cases.push(case(
            "micro/mmr_push",
            vec![("merges", merges)],
            move || pushed.clone(),
            move |set: NoteSet| set.execute_adding(&commitment),
        ));
    }

    // The ledger calls the cached variant, here with the cache of a new
    // transaction, which holds nothing.
    let root = set.commitment_root();
    let most_buffered = usize::lossless_from(MOST_BUFFERED);
    let buffer = TxBuffer::new().with(&commitments(most_buffered, 0xbf));
    for buffered in BUFFERED {
        let set = set.clone();
        let buffer = buffer.clone();
        cases.push(case(
            "micro/step_root",
            vec![("buffered", buffered)],
            TxRoots::default,
            move |tx_roots: TxRoots| {
                let root = set.cached_step_commitment_root(
                    &tx_roots,
                    &buffer,
                    &root,
                    usize::lossless_from(buffered),
                    BLOCK,
                );
                (tx_roots, root)
            },
        ));
    }

    // The record of the commitment root, which scans the recent roots to expire
    // the old ones, and the update of the eligible leaf are private to
    // `end_block`, measured whole on one changed set.
    for recent_roots in RECENT_ROOTS {
        let (sets, _, last_block) = recent_roots_sets(recent_roots);
        let changed_set = sets
            .ledger()
            .clone()
            .execute_spending(&nullifiers(1, 0xeb))
            .expect("a fresh nullifier is absent")
            .execute_adding(&commitments(1, 0xeb))
            .expect("the commitment MMR has room");
        let changed = sets.update_ledger(changed_set);
        cases.push(case(
            "micro/end_block_one_set",
            vec![("recent_roots", recent_roots)],
            move || changed.clone(),
            move |note_sets: NoteSets| {
                note_sets
                    .end_block(last_block.strict_add(1), ROOT_WINDOW)
                    .expect("the note sets live in memory, which cannot fail")
            },
        ));
    }
    let (commitment_root, nullifier_root) = (
        set.commitment_root(),
        set.nullifier_root()
            .expect("the note sets live in memory, which cannot fail"),
    );
    cases.push(case(
        "micro/eligible_leaf",
        vec![],
        || (),
        move |()| eligible_leaf(&commitment_root, &nullifier_root),
    ));
    cases
}

fn inscription(payload: usize) -> Op {
    let fixture = filled_state();
    Op::ChannelInscribe(InscriptionOp {
        channel_id: fixture.channel,
        inscription: Inscription::new_unchecked(vec![0xa5; payload]),
        parent: MsgId::root(),
        signer: fixture.channel_key.public_key().into_unverified(),
        mini_blocks: MiniBlocks::default(),
    })
}

fn decode_cases() -> Vec<Case> {
    INSCRIBED_BYTES
        .into_iter()
        .map(|bytes| {
            let max_op_data_size =
                crate::fixture::parameters(&filled_state().config).max_op_data_size;
            let encoded = signed(
                vec![inscription(usize::lossless_from(bytes))],
                &filled_state().channel_key,
            )
            .encode_to_vec();
            case(
                "micro/decode_tx",
                vec![("bytes", bytes)],
                || (),
                move |()| {
                    <SignedOps<Unverified, StandardMode> as BinaryDecode>::decode(
                        &encoded,
                        &max_op_data_size,
                    )
                    .map(|(_, tx)| tx)
                },
            )
        })
        .collect()
}

fn decompress_cycles(counter: &mut Counter, proof: &CompressedGroth16Proof) -> u64 {
    std::iter::repeat_with(|| counter.measure(|| (), |()| Groth16Proof::try_from(proof)))
        .take(DIFFERENCE_RUNS)
        .min()
        .expect("runs")
}

// The cycles of decompressing `more` beyond those of `less`, where both are
// rejected at their first invalid point.
fn decompress_difference(
    name: &'static str,
    more: CompressedGroth16Proof,
    less: CompressedGroth16Proof,
) -> Case {
    Case {
        name,
        dims: vec![],
        run: Box::new(move |counter: &mut Counter| {
            decompress_cycles(counter, &more).saturating_sub(decompress_cycles(counter, &less))
        }),
    }
}

// A proof decompresses its points in order and stops at the first invalid one,
// rejected on its first coordinate being above the modulus, so one point is
// isolated as the difference of two rejected proofs.
fn point_cases() -> Vec<Case> {
    let valid = compressed(&PROOFS[1]).to_bytes();
    let invalid_from = |start: usize| {
        let mut bytes = valid;
        bytes[start..].fill(0xff);
        CompressedGroth16Proof::from_bytes(&bytes)
    };
    let (a_invalid, b_invalid, c_invalid) = (invalid_from(0), invalid_from(32), invalid_from(96));
    for proof in [&a_invalid, &b_invalid, &c_invalid] {
        assert!(
            Groth16Proof::try_from(proof).is_err(),
            "the point is invalid"
        );
    }
    let point = PROOFS[2].pi_b;
    vec![
        decompress_difference("micro/g1_decompress", b_invalid, a_invalid),
        decompress_difference("micro/g2_decompress", c_invalid, b_invalid),
        case(
            "micro/g2_subgroup",
            vec![],
            || (),
            move |()| point.is_in_correct_subgroup_assuming_on_curve(),
        ),
    ]
}

// The inscription preverification checks that the signer is not weak, then
// verifies its signature strictly.
fn ed25519_case() -> Case {
    let fixture = filled_state();
    let message = *Ops::new(FORK_DIGEST, [inscription(1)])
        .hash()
        .as_signing_bytes();
    let signature = fixture.channel_key.sign_payload(&message);
    let signer = fixture.channel_key.public_key().into_unverified();
    case(
        "micro/ed25519_verify",
        vec![],
        || (),
        move |()| (signer.is_weak(), signer.verify(&message, &signature)),
    )
}

fn zk_transfers(
    n: usize,
    rng: &mut StdRng,
) -> Vec<(CompressedGroth16Proof, ZkTransferVerifierInput)> {
    PROOFS
        .iter()
        .take(n)
        .map(|proof| {
            (
                compressed(proof),
                ZkTransferVerifierInput {
                    inputs: random_inputs(rng),
                    outputs: random_inputs(rng),
                    excess_value: random_input(rng),
                    inputs_active: random_inputs(rng),
                    outputs_active: random_inputs(rng),
                    tx_commitment_root: random_input(rng),
                    msg: random_input(rng),
                },
            )
        })
        .collect()
}

// Random proofs fail the batch, which costs what a passing batch does. The
// fixed keys are prepared once, on their first use, outside the measures.
fn batch_cases(rng: &mut StdRng) -> Vec<Case> {
    drop(lb_zktransfer::batch_verify(&zk_transfers(1, rng)));
    let key = three_input_setup(2).0;
    let mut cases = Vec::new();
    for n in BATCH_SIZES {
        let transfers = zk_transfers(usize::lossless_from(n), rng);
        cases.push(case(
            "micro/groth16_batch",
            vec![("N", 27), ("n", n)],
            || (),
            move |()| lb_zktransfer::batch_verify(&transfers),
        ));
        let prepared = key.clone().into_prepared();
        let proofs_and_inputs: Vec<(Groth16Proof, Vec<Fr>)> = PROOFS
            .iter()
            .take(usize::lossless_from(n))
            .copied()
            .zip(std::iter::repeat_with(|| {
                std::iter::repeat_with(|| random_fr(rng)).take(3).collect()
            }))
            .collect();
        cases.push(case(
            "micro/groth16_batch",
            vec![("N", 3), ("n", n)],
            || (),
            move |()| groth16_batch_verify(&prepared, &proofs_and_inputs),
        ));
    }
    cases
}

// Preparing a key computes `e(alpha, beta)` and the line coefficients of
// `-gamma` and `-delta`.
fn key_cases() -> Vec<Case> {
    let key = three_input_setup(1).0;
    let alpha_beta = key.alpha_beta();
    let (pairing_key, lines_key, prepared_key) = (key.clone(), key.clone(), key);
    vec![
        case(
            "micro/key_e_alpha_beta",
            vec![],
            || (),
            move |()| pairing_key.alpha_beta(),
        ),
        case(
            "micro/key_lines",
            vec![],
            || (),
            move |()| lines_key.prepare_with_alpha_beta(alpha_beta),
        ),
        case(
            "micro/key_prepare",
            vec![],
            move || prepared_key.clone(),
            Groth16VerificationKey::into_prepared,
        ),
    ]
}

fn pol_case(rng: &mut StdRng) -> Case {
    let proof = compressed(&PROOFS[3]);
    let inputs = PolVerifierInput {
        entropy_contribution: random_input(rng),
        reward_commitment: random_input(rng),
        slot_number: random_input(rng),
        epoch_nonce: random_input(rng),
        lottery_0: random_input(rng),
        lottery_1: random_input(rng),
        eligible_aged: random_input(rng),
        eligible_latest: random_input(rng),
        msg: random_input(rng),
        reward_value: random_input(rng),
    };
    drop(lb_pol::verify(&proof, &inputs));
    case(
        "micro/pol_verify",
        vec![],
        || (),
        move |()| lb_pol::verify(&proof, &inputs),
    )
}

/// The nullifiers a block spends are hashed into the IMT once, at its end,
/// each dirty node of the tree once: the cost per nullifier falls as the
/// nullifiers of a block share their paths. Every case adds one commitment, so
/// the set is changed without any nullifier and the cases differ only by the
/// nullifiers.
fn end_block_nullifier_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for spent in [0, 1, 2, 4, 16, 64, 256] {
        let (sets, _, last_block) = recent_roots_sets(ROOT_WINDOW);
        let changed_set = sets
            .ledger()
            .clone()
            .execute_spending(&nullifiers(spent, 0xf1))
            .expect("fresh nullifiers are absent")
            .execute_adding(&commitments(1, 0xf1))
            .expect("the commitment MMR has room");
        let changed = sets.update_ledger(changed_set);
        cases.push(case(
            "micro/end_block_nullifiers",
            vec![("nullifiers", spent as u64)],
            move || changed.clone(),
            move |note_sets: NoteSets| {
                note_sets
                    .end_block(last_block.strict_add(1), ROOT_WINDOW)
                    .expect("the note sets live in memory, which cannot fail")
            },
        ));
    }
    cases
}
