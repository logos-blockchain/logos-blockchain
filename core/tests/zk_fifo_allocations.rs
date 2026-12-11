use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    hint::black_box,
};

use lb_cryptarchia_engine::Slot;
use logos_blockchain_core::{crypto::Hash, mantle::zk_channel::PendingInscriptions};
use rpds::QueueSync;

struct CountingAllocator;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

#[expect(
    unsafe_code,
    reason = "The allocation test counts calls to the system allocator"
)]
// SAFETY: Allocations and deallocations are forwarded unchanged to System.
// The thread-local count is const-initialized and requires no allocations.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOCATIONS.try_with(|count| count.set(count.get() + 1));
        // SAFETY: layout is forwarded unchanged from the caller.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: ptr and layout are forwarded unchanged to the same allocator.
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn allocations<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = ALLOCATIONS.get();
    let result = black_box(f());
    (result, ALLOCATIONS.get() - before)
}

fn inscription(index: u64) -> (Hash, Slot) {
    let mut id = [0; 32];
    id[..8].copy_from_slice(&index.to_be_bytes());
    (id, Slot::from(index))
}

#[test]
fn speculative_live_fifo_removal_allocations_are_bounded() {
    for backlog in [64usize, 1024, 16384] {
        let mut previous = QueueSync::new_sync();
        let mut queue = PendingInscriptions::default();
        for index in 0..backlog as u64 {
            let record = inscription(index);
            previous = previous.enqueue(record);
            queue = queue.enqueue(record);
        }

        // Two nodes per level leaves room for the red-black tree's rotations.
        // The height is at most twice the base-two logarithm of the size.
        let allocation_bound = 4 * backlog.ilog2() as usize + 4;
        for _ in 0..4 {
            let (head, peek_allocations) = allocations(|| queue.peek());
            assert_eq!(head, Some(&inscription(0)));
            assert_eq!(peek_allocations, 0);

            let (old_fork, old_allocations) = allocations(|| previous.dequeue().unwrap());
            assert_eq!(old_allocations, backlog);
            assert_eq!(old_fork.peek(), Some(&inscription(1)));
            assert_eq!(previous.peek(), Some(&inscription(0)));

            let (fork, new_allocations) = allocations(|| queue.dequeue().unwrap());
            assert!(
                new_allocations <= allocation_bound,
                "{backlog}: {new_allocations}"
            );
            assert_eq!(fork.peek(), Some(&inscription(1)));
            assert_eq!(fork.len(), backlog - 1);
            drop(fork);
            assert_eq!(queue.peek(), Some(&inscription(0)));
            assert_eq!(queue.len(), backlog);
        }

        let (fork, enqueue_allocations) =
            allocations(|| queue.enqueue(inscription(backlog as u64)));
        assert!(
            enqueue_allocations <= allocation_bound,
            "{backlog}: {enqueue_allocations}"
        );
        assert_eq!(fork.len(), backlog + 1);
        assert_eq!(fork.iter().last(), Some(&inscription(backlog as u64)));
    }
}
