//! Tests of the gas benchmark harness, which lives in `benches/gas`.
//!
//! Run with
//!
//! ```text
//! GAS_BENCH_FILL=1000 taskset -c 8 cargo test -p logos-blockchain-ledger --release --features test-utils --test gas_bench -- --ignored --test-threads=1
//! ```
//!
//! The cycle counters are read through `perf_event`, on Linux only.

#![cfg(target_os = "linux")]

#[expect(dead_code, reason = "the cases of the bench build the case type")]
#[path = "../benches/gas/cycles.rs"]
mod cycles;
#[expect(
    dead_code,
    reason = "the cases of the bench use the rest of the fixture"
)]
#[path = "../benches/gas/fixture.rs"]
mod fixture;

use std::hint::black_box;

use cycles::{Counter, CounterError, pinned_cpu};

fn spin(iterations: u64) -> u64 {
    let mut acc = 0u64;
    for i in 0..iterations {
        acc = black_box(acc.wrapping_mul(31).wrapping_add(i));
    }
    acc
}

#[test]
#[ignore = "requires a pinned CPU and accessible hardware performance counters"]
fn busy_loop_scales_linearly() {
    let mut counter = Counter::new().expect("counters must be available and the process pinned");
    let single = counter.measure(|| (), |()| spin(1_000_000));
    let double = counter.measure(|| (), |()| spin(2_000_000));
    let ratio = double as f64 / single as f64;
    assert!((1.9..=2.1).contains(&ratio), "ratio {ratio}");
}

#[test]
#[ignore = "requires a pinned CPU and accessible hardware performance counters"]
fn setup_is_not_counted() {
    let mut counter = Counter::new().expect("counters must be available and the process pinned");
    let cycles = counter.measure(|| spin(50_000_000), |_| ());
    assert!(cycles < 100_000, "cycles {cycles}");
}

#[test]
fn a_single_cpu_is_pinned() {
    assert_eq!(pinned_cpu("8"), Some(8));
    assert_eq!(pinned_cpu("8\n"), Some(8));
}

#[test]
fn several_cpus_are_not_pinned() {
    assert_eq!(pinned_cpu("8-9"), None);
    assert_eq!(pinned_cpu("0-31"), None);
    assert_eq!(pinned_cpu("2,8"), None);
}

#[test]
fn rejects_unpinned_process() {
    assert!(matches!(
        Counter::with_allowed_cpus("0-31"),
        Err(CounterError::NotPinned(_))
    ));
}

mod filled_ledger {
    use std::collections::HashSet;

    use lb_core::mantle::note_set::{NoteSetIndex, TxBuffer};

    use crate::fixture::{fill, filled_state, nullifiers};

    #[test]
    fn note_sets_are_filled() {
        let fixture = filled_state();
        for index in [NoteSetIndex::Ledger, fixture.channel_set] {
            let set = fixture.state.latest_note_sets().get(index).unwrap();
            assert_eq!(
                set.nullifiers().len(),
                u64::try_from(fill()).expect("fill fits in u64") + 1,
                "set {index}"
            );
            assert!(set.commitments().len() >= fill(), "set {index}");
        }
    }

    #[test]
    fn fresh_nullifiers_are_spendable_against_the_current_root() {
        let fixture = filled_state();
        let set = fixture.state.latest_note_sets().ledger();
        assert!(set.assert_spendable(&nullifiers(4, 0)).is_ok());
        assert!(
            set.tx_commitment_root(&TxBuffer::new(), &set.commitment_root(), 1)
                .is_ok()
        );
    }

    // The low leaf of a nullifier of a real note is anywhere in the tree: the
    // fresh nullifiers of a case fall among the filled leaves, not all past the
    // last one, which would give them a single low leaf. Drawn at random, two
    // of them may still share one among the few filled leaves of the tests.
    #[test]
    fn fresh_nullifiers_are_scattered_among_the_filled_ones() {
        const COUNT: usize = 16;
        let fixture = filled_state();
        let set = fixture.state.latest_note_sets().ledger();
        let low_leaves: HashSet<_> = nullifiers(COUNT, 0)
            .iter()
            .map(|nullifier| {
                set.nullifiers()
                    .low_leaf(&nullifier.0)
                    .unwrap()
                    .unwrap()
                    .index
            })
            .collect();
        assert!(
            low_leaves.len() > COUNT / 2,
            "{} distinct low leaves",
            low_leaves.len()
        );
    }

    #[test]
    fn the_channel_exists() {
        let fixture = filled_state();
        let mantle = fixture.state.mantle_ledger();
        assert!(mantle.channels().channel_data(fixture.channel).is_ok());
    }
}

#[test]
fn the_fill_defaults_to_a_million_notes() {
    assert_eq!(fixture::DEFAULT_FILL, 1_000_000);
    assert_eq!(fixture::fill_from(None), 1_000_000);
}

#[test]
fn the_fill_follows_the_environment() {
    assert_eq!(fixture::fill_from(Some("1000")), 1000);
}
