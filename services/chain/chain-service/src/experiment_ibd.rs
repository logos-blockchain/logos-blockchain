//! EXPERIMENT: pipelined block processing during the offline replay of stored
//! blocks. Not for merging.
//!
//! Switched by `LB_EXPERIMENT_IBD`:
//! - `baseline`: the normal replay (`process_block` per block, header taken as
//!   verified), then a summary and exit.
//! - `serial-full`: per block, full Block Header Verification (signature,
//!   `PoL`, uncles), then the normal apply with its per-block proof batch.
//! - `pipelined`: an ordered stage applies each block to a pending view without
//!   verifying any proof and hands the proofs to a verifier thread that batches
//!   them across blocks on the rayon pool. The live view advances to the
//!   pending snapshot of a block once its proofs verified; only then is the
//!   block written to storage and announced to subscribers.
//!
//! Other knobs: `LB_EXPERIMENT_MAX_IN_FLIGHT` (unverified blocks, default 64),
//! `LB_EXPERIMENT_MAX_BATCH` (blocks per verifier batch, default = in-flight
//! bound), `LB_EXPERIMENT_MAX_BLOCKS` (replay only a prefix),
//! `LB_EXPERIMENT_CORRUPT_POL_AT_HEIGHT` (pipelined: verify the `PoL` of the
//! block at that height against wrong public inputs),
//! `LB_EXPERIMENT_PUBLIC_IN_VERIFIER=1` (pipelined: the verifier, not the
//! ordered stage, computes each block's `PoL` public inputs from the parent's
//! pending ledger).

use core::fmt::Debug;
use std::{
    collections::VecDeque,
    hash::{DefaultHasher, Hash as _, Hasher as _},
    sync::mpsc as std_mpsc,
    time::{Duration, Instant},
};

use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_core::{
    block::{Block, SignedHeader, verify_header_alone, verify_header_signature},
    header::{Header, HeaderId},
    mantle::{
        batch::DeferredProofs,
        ledger::verification_mode::StandardMode,
        traits::{PreverifiedMantleTransaction, SignedMantleTx, StorageSize},
        transactions::states::Preverified,
    },
    proofs::leader_proof::{Groth16LeaderProof, LeaderProof as _, LeaderPublic},
};
use lb_cryptarchia_engine::{PrunedBlocks, Slot};
use lb_key_management_system_keys::keys::Ed25519Signature;
use lb_ledger::LedgerState;
use rayon::iter::{
    IntoParallelRefIterator as _, IntoParallelRefMutIterator as _, ParallelIterator as _,
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::{broadcast, mpsc};

use crate::{
    BlockWithVerifiedHeader, Cryptarchia, Error, LibUpdate, ProcessedBlockEvent,
    TryApplyBlockOutcome, VerifiedBlockHeader,
    relays::CryptarchiaConsensusRelays,
    service::{finish_processed_block, process_block},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Baseline,
    SerialFull,
    Pipelined,
}

impl Mode {
    pub fn from_env() -> Option<Self> {
        match std::env::var("LB_EXPERIMENT_IBD").ok()?.as_str() {
            "baseline" => Some(Self::Baseline),
            "serial-full" => Some(Self::SerialFull),
            "pipelined" => Some(Self::Pipelined),
            other => panic!("unknown LB_EXPERIMENT_IBD={other}"),
        }
    }
}

fn env_usize(name: &str) -> Option<usize> {
    std::env::var(name).ok().map(|v| v.parse().expect(name))
}

#[must_use]
pub fn max_blocks() -> Option<usize> {
    env_usize("LB_EXPERIMENT_MAX_BLOCKS")
}

fn cpu_and_rss() -> (Duration, Duration, u64) {
    // SAFETY: getrusage only writes the struct it is given.
    let usage = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &raw mut usage);
        usage
    };
    let tv = |t: libc::timeval| {
        Duration::from_secs(t.tv_sec as u64) + Duration::from_micros(t.tv_usec as u64)
    };
    // macOS reports ru_maxrss in bytes.
    (
        tv(usage.ru_utime),
        tv(usage.ru_stime),
        usage.ru_maxrss as u64,
    )
}

/// Wall time and CPU time of the replay.
pub struct Measurement {
    start: Instant,
    user: Duration,
    sys: Duration,
}

impl Measurement {
    #[must_use]
    pub fn start() -> Self {
        let (user, sys, _) = cpu_and_rss();
        Self {
            start: Instant::now(),
            user,
            sys,
        }
    }
}

/// Replays `blocks` in `mode`. `cryptarchia` is the live view.
#[expect(clippy::too_many_lines, reason = "experiment")]
pub async fn replay<Tx>(
    mode: Mode,
    cryptarchia: &mut Cryptarchia,
    blocks: Vec<BlockWithVerifiedHeader<Tx>>,
    relays: &CryptarchiaConsensusRelays<Tx>,
    new_block_subscription_sender: &broadcast::Sender<ProcessedBlockEvent>,
    lib_subscription_sender: &broadcast::Sender<LibUpdate>,
) -> Result<PrunedBlocks<HeaderId>, Error>
where
    Tx: PreverifiedMantleTransaction
        + SignedMantleTx<Preverified, StandardMode>
        + StorageSize
        + Debug
        + Clone
        + Eq
        + Serialize
        + DeserializeOwned
        + BinaryEncode
        + BinaryDecode<Context = lb_core::mantle::transactions::TxDecodeContext>
        + Send
        + Sync
        + Unpin
        + 'static,
{
    let n_blocks = blocks.len();
    let measurement = Measurement::start();
    let mut pruned_blocks = PrunedBlocks::new();
    let mut stats = String::new();
    let result = match mode {
        Mode::Baseline | Mode::SerialFull => {
            let mut t_header = Duration::ZERO;
            let mut t_process = Duration::ZERO;
            let mut uncles = 0usize;
            for block in blocks {
                if mode == Mode::SerialFull {
                    let t = Instant::now();
                    uncles += block.uncle_headers().len();
                    VerifiedBlockHeader::new(
                        block.header().clone(),
                        block.uncle_headers().clone(),
                        *block.experimental_signature(),
                        cryptarchia,
                        Slot::from(u64::MAX),
                    )?;
                    t_header += t.elapsed();
                }
                let t = Instant::now();
                let outcome = process_block(
                    cryptarchia,
                    block,
                    relays,
                    new_block_subscription_sender,
                    lib_subscription_sender,
                    None,
                )
                .await?;
                t_process += t.elapsed();
                pruned_blocks.extend(&outcome.pruned_blocks);
            }
            stats = format!(
                "t_header_verify_s={:.3} t_process_block_s={:.3} uncles={uncles}",
                t_header.as_secs_f64(),
                t_process.as_secs_f64()
            );
            Ok(())
        }
        Mode::Pipelined => {
            pipelined(
                cryptarchia,
                blocks,
                relays,
                new_block_subscription_sender,
                lib_subscription_sender,
                &mut pruned_blocks,
                &mut stats,
            )
            .await
        }
    };
    report(mode, n_blocks, &measurement, cryptarchia, &stats, &result);
    result.map(|()| pruned_blocks)
}

/// What the verifier stage checks for one block.
struct VerifyJob {
    seq: usize,
    header: Header,
    signature: Ed25519Signature,
    /// `None` until computed: by the ordered stage, or by the verifier from
    /// `parent_ledger` with `LB_EXPERIMENT_PUBLIC_IN_VERIFIER=1`.
    leader_public: Option<LeaderPublic>,
    /// The pending ledger before this block was applied (a cheap persistent
    /// clone), for the verifier to compute `leader_public` from.
    parent_ledger: Option<lb_ledger::Ledger<HeaderId>>,
    /// Negative test: verify the `PoL` against wrong public inputs.
    corrupt: bool,
    /// Each uncle with the public inputs of its `PoL`.
    uncles: Vec<(SignedHeader, LeaderPublic)>,
    proofs: DeferredProofs,
}

enum Verdict {
    /// Blocks up to `last_seq` (inclusive) verified.
    Verified { last_seq: usize },
    /// Block `seq` failed; all blocks before it verified.
    Failed { seq: usize, reason: String },
}

#[derive(Default)]
struct VerifierStats {
    batches: usize,
    blocks: usize,
    max_batch: usize,
    busy: Duration,
    zk_sigs: usize,
    leader_claims: usize,
}

fn verify_one(job: &VerifyJob) -> Result<(), String> {
    verify_header_signature(&job.header, &job.signature).map_err(|e| format!("signature: {e}"))?;
    let Some(leader_public) = &job.leader_public else {
        return Err("PoL public inputs unavailable".into());
    };
    if !job.header.leader_proof().verify(leader_public) {
        return Err("invalid proof of leadership".into());
    }
    for (uncle, public) in &job.uncles {
        uncle.verify().map_err(|e| format!("uncle header: {e}"))?;
        if !uncle.header().leader_proof().verify(public) {
            return Err("invalid uncle proof of leadership".into());
        }
    }
    job.proofs
        .clone()
        .verify()
        .map_err(|e| format!("deferred proofs: {e}"))
}

/// Verifies all of `batch` at once: signatures in parallel, `PoL`s as one
/// Groth16 batch, and the deferred transaction proofs merged into one batch
/// per proof type.
fn verify_batch(batch: &[VerifyJob]) -> bool {
    let (sigs_ok, (pol_ok, proofs_ok)) = rayon::join(
        || {
            batch.par_iter().all(|job| {
                verify_header_signature(&job.header, &job.signature).is_ok()
                    && job.uncles.iter().all(|(uncle, _)| uncle.verify().is_ok())
            })
        },
        || {
            rayon::join(
                || {
                    if batch.iter().any(|job| job.leader_public.is_none()) {
                        return false;
                    }
                    let pols: Vec<(&Groth16LeaderProof, LeaderPublic)> =
                        batch
                            .iter()
                            .flat_map(|job| {
                                std::iter::once((
                                    job.header.leader_proof(),
                                    job.leader_public.expect("checked above"),
                                ))
                                .chain(job.uncles.iter().map(
                                    |(uncle, public)| (uncle.header().leader_proof(), *public),
                                ))
                            })
                            .collect();
                    Groth16LeaderProof::experimental_batch_verify(&pols)
                },
                || {
                    let mut merged = DeferredProofs::new();
                    for job in batch {
                        merged.extend(job.proofs.clone());
                    }
                    merged.verify().is_ok()
                },
            )
        },
    );
    sigs_ok && pol_ok && proofs_ok
}

fn verifier_thread(
    jobs: &std_mpsc::Receiver<VerifyJob>,
    verdicts: &mpsc::UnboundedSender<Verdict>,
    max_batch: usize,
) -> VerifierStats {
    let mut stats = VerifierStats::default();
    while let Ok(first) = jobs.recv() {
        let mut batch = vec![first];
        while batch.len() < max_batch {
            match jobs.try_recv() {
                Ok(job) => batch.push(job),
                Err(_) => break,
            }
        }
        let t = Instant::now();
        // The PoL public inputs the ordered stage left to the verifier, from
        // the parent's pending ledger: mostly the lazily hashed UTXO tree
        // roots, shared with the pending view through the persistent nodes.
        batch.par_iter_mut().for_each(|job| {
            if let Some(ledger) = job.parent_ledger.take() {
                job.leader_public = ledger
                    .leader_public(job.header.parent(), job.header.slot())
                    .ok()
                    .map(|mut public| {
                        if job.corrupt {
                            public.epoch_nonce += lb_groth16::Fr::from(1u64);
                        }
                        public
                    });
            }
        });
        let verdict = if verify_batch(&batch) {
            Verdict::Verified {
                last_seq: batch.last().expect("non-empty").seq,
            }
        } else {
            // Find the first failing block of the batch.
            batch
                .iter()
                .find_map(|job| {
                    verify_one(job).err().map(|reason| Verdict::Failed {
                        seq: job.seq,
                        reason,
                    })
                })
                .unwrap_or_else(|| Verdict::Failed {
                    seq: batch[0].seq,
                    reason: "batch failed but no single block failed".into(),
                })
        };
        stats.busy += t.elapsed();
        stats.batches += 1;
        stats.blocks += batch.len();
        stats.max_batch = stats.max_batch.max(batch.len());
        for job in &batch {
            let (zk, lc) = job.proofs.experimental_counts();
            stats.zk_sigs += zk;
            stats.leader_claims += lc;
        }
        let failed = matches!(verdict, Verdict::Failed { .. });
        if verdicts.send(verdict).is_err() || failed {
            break;
        }
    }
    stats
}

/// A block applied to the pending view, waiting for its proofs.
struct PendingBlock<Tx> {
    seq: usize,
    height: u64,
    snapshot: Cryptarchia,
    applied: TryApplyBlockOutcome,
    block: Block<Tx>,
    prev_lib: HeaderId,
}

#[derive(Default)]
struct OrderedStats {
    checks: Duration,
    apply: Duration,
    snapshot: Duration,
    commit: Duration,
    wait: Duration,
    stalls: usize,
    max_in_flight: usize,
    uncles: usize,
    committed: usize,
}

#[expect(clippy::too_many_lines, reason = "experiment")]
async fn pipelined<Tx>(
    live: &mut Cryptarchia,
    blocks: Vec<BlockWithVerifiedHeader<Tx>>,
    relays: &CryptarchiaConsensusRelays<Tx>,
    new_block_subscription_sender: &broadcast::Sender<ProcessedBlockEvent>,
    lib_subscription_sender: &broadcast::Sender<LibUpdate>,
    pruned_blocks: &mut PrunedBlocks<HeaderId>,
    stats_out: &mut String,
) -> Result<(), Error>
where
    Tx: PreverifiedMantleTransaction
        + SignedMantleTx<Preverified, StandardMode>
        + StorageSize
        + Debug
        + Clone
        + Eq
        + Serialize
        + DeserializeOwned
        + BinaryEncode
        + BinaryDecode<Context = lb_core::mantle::transactions::TxDecodeContext>
        + Send
        + Sync
        + Unpin
        + 'static,
{
    let max_in_flight = env_usize("LB_EXPERIMENT_MAX_IN_FLIGHT").unwrap_or(64);
    let max_batch = env_usize("LB_EXPERIMENT_MAX_BATCH").unwrap_or(max_in_flight);
    let corrupt_at = env_usize("LB_EXPERIMENT_CORRUPT_POL_AT_HEIGHT").map(|h| h as u64);
    let public_in_verifier = env_usize("LB_EXPERIMENT_PUBLIC_IN_VERIFIER") == Some(1);

    let (job_tx, job_rx) = std_mpsc::channel::<VerifyJob>();
    let (verdict_tx, mut verdict_rx) = mpsc::unbounded_channel::<Verdict>();
    let verifier = std::thread::Builder::new()
        .name("ibd-verifier".into())
        .spawn(move || verifier_thread(&job_rx, &verdict_tx, max_batch))
        .expect("spawn verifier");

    let mut pending_view = live.clone();
    let mut queue: VecDeque<PendingBlock<Tx>> = VecDeque::new();
    let mut st = OrderedStats::default();
    let mut failure: Option<(usize, String)> = None;

    // Moves the verified prefix of `queue` to the live view, in order: the
    // live view becomes the pending snapshot of each block (no re-apply), and
    // only then is the block stored and announced.
    macro_rules! handle_verdict {
        ($verdict:expr) => {{
            let (last_ok, failed) = match $verdict {
                Verdict::Verified { last_seq } => (Some(last_seq), None),
                Verdict::Failed { seq, reason } => (seq.checked_sub(1), Some((seq, reason))),
            };
            let t = Instant::now();
            while let Some(last_ok) = last_ok {
                if queue.front().is_none_or(|p| p.seq > last_ok) {
                    break;
                }
                let p = queue.pop_front().expect("front exists");
                debug_assert!(p.height > 0);
                let outcome = finish_processed_block(
                    live,
                    p.snapshot,
                    p.applied,
                    p.block,
                    p.prev_lib,
                    relays,
                    new_block_subscription_sender,
                    lib_subscription_sender,
                    None,
                    false,
                )
                .await?;
                pruned_blocks.extend(&outcome.pruned_blocks);
                st.committed += 1;
            }
            st.commit += t.elapsed();
            if failed.is_some() {
                failure = failed;
            }
        }};
    }

    for (seq, block) in blocks.into_iter().enumerate() {
        while let Ok(verdict) = verdict_rx.try_recv() {
            handle_verdict!(verdict);
        }
        while failure.is_none() && queue.len() >= max_in_flight {
            st.stalls += 1;
            let t = Instant::now();
            let verdict = verdict_rx.recv().await.expect("verifier alive");
            st.wait += t.elapsed();
            handle_verdict!(verdict);
        }
        if failure.is_some() {
            break;
        }

        // Ordered stage: cheap header checks and the PoL public inputs from
        // the parent's pending state; uncles are verified here in full.
        let t = Instant::now();
        let header = block.header().clone();
        verify_header_alone(&header).map_err(Error::InvalidHeader)?;
        if pending_view
            .consensus
            .branches()
            .get(&header.parent())
            .is_none()
        {
            return Err(Error::ParentMissing {
                parent: header.parent(),
                info: Box::new(pending_view.info()),
            });
        }
        let (mut leader_public, parent_ledger) = if public_in_verifier {
            (None, Some(pending_view.ledger.clone()))
        } else {
            (
                Some(
                    pending_view
                        .ledger
                        .leader_public(header.parent(), header.slot())?,
                ),
                None,
            )
        };
        // Uncle rules that need the block tree run here; each uncle's
        // signature and PoL go to the verifier with the PoL's public inputs
        // from the pending state of the uncle's parent.
        st.uncles += block.uncle_headers().len();
        pending_view.experimental_verify_uncles_without_proofs(&header, block.uncle_headers())?;
        let uncles = block
            .uncle_headers()
            .iter()
            .map(|uncle| {
                pending_view
                    .ledger
                    .leader_public(uncle.header().parent(), uncle.header().slot())
                    .map(|public| (uncle.clone(), public))
            })
            .collect::<Result<Vec<_>, _>>()?;
        st.checks += t.elapsed();

        // Apply to the pending view without verifying any proof.
        let t = Instant::now();
        let prev_lib = pending_view.lib();
        let (applied, proofs) =
            pending_view.experimental_try_apply_block_deferring_proofs(&block)?;
        pending_view.prune_ledger_states(applied.pruned_blocks.all());
        let height = pending_view
            .consensus
            .branches()
            .get(&header.id())
            .expect("just applied")
            .length();
        st.apply += t.elapsed();

        let t = Instant::now();
        let snapshot = pending_view.clone();
        st.snapshot += t.elapsed();

        let corrupt = corrupt_at == Some(height);
        if corrupt {
            tracing::warn!(target: crate::LOG_TARGET, height, "EXPERIMENT: corrupting the PoL public inputs of this block");
            if let Some(public) = &mut leader_public {
                public.epoch_nonce += lb_groth16::Fr::from(1u64);
            }
        }
        let block = Block::from(block);
        // The verifier stops after its first failed verdict, which is then
        // waiting in `verdict_rx`.
        let verifier_stopped = job_tx
            .send(VerifyJob {
                seq,
                header,
                signature: *block.signature(),
                leader_public,
                parent_ledger,
                corrupt,
                uncles,
                proofs,
            })
            .is_err();
        queue.push_back(PendingBlock {
            seq,
            height,
            snapshot,
            applied,
            block,
            prev_lib,
        });
        st.max_in_flight = st.max_in_flight.max(queue.len());
        if verifier_stopped {
            break;
        }
    }
    drop(job_tx);

    let t_drain = Instant::now();
    while failure.is_none() && !queue.is_empty() {
        let verdict = verdict_rx.recv().await.expect("verifier alive");
        handle_verdict!(verdict);
    }
    let drain = t_drain.elapsed();
    let vstats = verifier.join().expect("verifier thread");

    *stats_out = format!(
        "max_in_flight_bound={max_in_flight} max_batch_bound={max_batch} public_in_verifier={public_in_verifier} \
         t_checks_s={:.3} t_apply_s={:.3} t_snapshot_s={:.3} t_commit_s={:.3} \
         t_backpressure_wait_s={:.3} stalls={} t_final_drain_s={:.3} max_in_flight={} uncles={} committed={} \
         verifier_batches={} verifier_blocks={} verifier_avg_batch={:.1} verifier_max_batch={} verifier_busy_s={:.3} zk_sigs={} leader_claims={}",
        st.checks.as_secs_f64(),
        st.apply.as_secs_f64(),
        st.snapshot.as_secs_f64(),
        st.commit.as_secs_f64(),
        st.wait.as_secs_f64(),
        st.stalls,
        drain.as_secs_f64(),
        st.max_in_flight,
        st.uncles,
        st.committed,
        vstats.batches,
        vstats.blocks,
        vstats.blocks as f64 / vstats.batches.max(1) as f64,
        vstats.max_batch,
        vstats.busy.as_secs_f64(),
        vstats.zk_sigs,
        vstats.leader_claims,
    );

    if let Some((seq, reason)) = failure {
        let discarded = queue.len();
        let (first, last) = (
            queue.front().map(|p| p.height),
            queue.back().map(|p| p.height),
        );
        // Dropping the queue drops the pending snapshots after the last
        // verified block: the live view never saw them.
        drop(queue);
        drop(pending_view);
        let live_height = live.tip_branch().length();
        tracing::error!(
            target: crate::LOG_TARGET,
            "EXPERIMENT_FAILURE block seq={seq} failed verification: {reason}; \
             live tip height={live_height}; discarded {discarded} pending blocks \
             (heights {first:?}..={last:?})"
        );
        println!(
            "EXPERIMENT_FAILURE failed_seq={seq} reason={reason:?} live_tip_height={live_height} \
             discarded_pending={discarded} discarded_heights={first:?}..={last:?}"
        );
        return Err(Error::InvalidBlock(format!(
            "pipelined verification failed at block seq {seq}: {reason}"
        )));
    }
    Ok(())
}

/// A digest of the ledger state, insensitive to the iteration order of its
/// hash-based collections: the state is serialised to a `serde_yaml::Value`
/// (which allows non-string map keys), and every sequence and map is hashed
/// as the sorted list of its elements' hashes. This also makes it insensitive
/// to the order of genuine lists, which is fine for an equality check.
fn state_digest(state: &LedgerState) -> String {
    fn h(value: &serde_yaml::Value) -> u64 {
        use serde_yaml::Value;
        let mut hasher = DefaultHasher::new();
        match value {
            Value::Null => 0u8.hash(&mut hasher),
            Value::Bool(b) => (1u8, b).hash(&mut hasher),
            Value::Number(n) => (2u8, n.to_string()).hash(&mut hasher),
            Value::String(s) => (3u8, s).hash(&mut hasher),
            Value::Sequence(items) => {
                let mut hs: Vec<u64> = items.iter().map(h).collect();
                hs.sort_unstable();
                (4u8, hs).hash(&mut hasher);
            }
            Value::Mapping(map) => {
                let mut hs: Vec<(u64, u64)> = map.iter().map(|(k, v)| (h(k), h(v))).collect();
                hs.sort_unstable();
                (5u8, hs).hash(&mut hasher);
            }
            Value::Tagged(tagged) => {
                (6u8, tagged.tag.to_string(), h(&tagged.value)).hash(&mut hasher)
            }
        }
        hasher.finish()
    }
    match serde_yaml::to_value(state) {
        Ok(value) => format!("{:016x}", h(&value)),
        Err(e) => format!("unavailable({e})"),
    }
}

fn report(
    mode: Mode,
    n_blocks: usize,
    measurement: &Measurement,
    cryptarchia: &Cryptarchia,
    stats: &str,
    result: &Result<(), Error>,
) {
    let wall = measurement.start.elapsed();
    let (user, sys, maxrss) = cpu_and_rss();
    let tip = cryptarchia.tip_branch();
    let lib = cryptarchia.lib_branch();
    let committed_blocks = tip.length();
    println!(
        "EXPERIMENT_RESULT mode={mode:?} ok={} blocks={n_blocks} replay_wall_s={:.3} ms_per_block={:.4} blocks_per_s={:.1} \
         replay_cpu_user_s={:.3} replay_cpu_sys_s={:.3} maxrss_mb={} {stats}",
        result.is_ok(),
        wall.as_secs_f64(),
        wall.as_secs_f64() * 1000.0 / n_blocks.max(1) as f64,
        n_blocks as f64 / wall.as_secs_f64(),
        (user - measurement.user).as_secs_f64(),
        (sys - measurement.sys).as_secs_f64(),
        maxrss / (1024 * 1024),
    );
    let state = cryptarchia.ledger.state(&tip.id()).expect("tip state");
    let t = Instant::now();
    let digest = state_digest(state);
    println!(
        "EXPERIMENT_STATE tip={} tip_height={committed_blocks} tip_slot={:?} lib={} lib_height={} \
         state_slot={:?} latest_utxos_root={:?} aged_utxos_root={:?} epoch={:?} epoch_nonce={} \
         next_epoch={:?} next_epoch_nonce={} state_digest={digest} digest_s={:.1}",
        tip.id(),
        tip.slot(),
        lib.id(),
        lib.length(),
        state.slot(),
        state.latest_utxos().root(),
        state.aged_utxos().root(),
        state.epoch_state().epoch,
        state.epoch_state().nonce,
        state.next_epoch_state().epoch,
        state.next_epoch_state().nonce,
        t.elapsed().as_secs_f64(),
    );
}
