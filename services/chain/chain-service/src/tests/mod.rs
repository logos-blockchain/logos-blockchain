use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::{self, Display},
    io,
    num::{NonZero, NonZeroU32},
    sync::{Arc, Mutex},
};

use futures::StreamExt as _;
use lb_binary_codec::canonical::BinaryEncode as _;
use lb_blend_primitives::time::RoundCount;
use lb_core::{
    block::{
        Block, BlockTransactions, HeaderError, TxInBlock, UncleReference, Uncles, body_root,
        genesis::{GenesisBlock, GenesisBlockBuilder},
    },
    crypto::ZkHasher,
    era::{AcceptedForkDigests, ForkDigest, ForkFingerprint},
    events::Events,
    header::{ContentId, Header, block_id, pol_msg},
    mantle::{
        GenesisParameters, GenesisTime, Note, Op, OpProof, SignedOps, Value,
        channel::Channels,
        gas::{Gas, GasProfile, TxGasCalculator as _},
        ledger::verification_mode::StandardMode,
        note_set::{CommitmentMmr, NoteSetError, NoteSetIndex},
        notes::{OutputCommitments, derive_note_nullifier},
        ops::{
            ZkTransferProof,
            channel::{
                ChannelId, GENESIS_CHANNEL_ID, MsgId,
                config::ChannelConfigOp,
                inscribe::{Inscription, InscriptionOp, MiniBlocks},
            },
            transfer::{TransferOp, test_utils::prove_transfer},
        },
        traits::Hashable as _,
        transactions::{
            GasPrices, GenesisAllocation, OpProofs, Ops,
            states::{Preverified, Unverified},
            tx_list::ops::OpsGasContext,
        },
    },
    proofs::{
        channel_multi_sig_proof::{ChannelMultiSigProof, IndexedSignatures},
        leader_proof::{
            Groth16LeaderProof, LeaderPrivate, LeaderPublic, check_winning, pol_wallet_inputs,
        },
    },
    sdp::ServiceParameters,
};
use lb_cryptarchia_engine::{Epoch, EpochConfig, EraSchedule, Slot};
use lb_cryptarchia_sync::HeaderId;
use lb_groth16::{AdditiveGroup as _, CompressedGroth16Proof, Fr};
use lb_imt::store::ImtError;
use lb_key_management_system_keys::keys::{
    Ed25519Key, UnverifiedEd25519PublicKey, ZkKey, ZkPublicKey,
};
use lb_kv_store::{KvStore as _, MemKv};
use lb_ledger::{
    LedgerError, LedgerState,
    config::{
        BlendPoWConfig, EmaSmoothing, EraScheduledConfig, ModulusShift, PoWConfig, PowFeeShare,
        RewardPoWConfig, config_for_slot,
    },
    genesis_stake_supply,
    mantle::sdp::{ServiceRewardsParameters, rewards},
};
use lb_mmr::MerklePath;
use lb_storage_service::{
    StorageMsg, StorageService,
    api::StorageApi,
    backend::StorageBackend as _,
    rocksdb::{RocksBackend, RocksBackendSettings},
};
use lb_time::era::{EpochLength, EraEntriesAfterGenesis, EraTiming, EraTimingSchedule};
use lb_time_service::backends::SystemTimeBackend;
use lb_utils::math::{NonNegativeU32Ratio, PositiveU32Ratio, ProperU32Fraction};
use lb_wallet::{KnownNote, KnownNotes, WalletBlock, WalletState};
use overwatch::services::{AsServiceId, relay::OutboundRelay};
use rand::Rng as _;
use tempfile::TempDir;
use tokio::{
    runtime::Handle,
    sync::{broadcast, mpsc},
    task::JoinHandle,
};

use crate::{
    BlockWithVerifiedHeader, BootstrapConfig, Cryptarchia, CryptarchiaConsensus,
    CryptarchiaConsensusState, Error, LibInfo, OfflineGracePeriodConfig, TipEra,
    api::{ApiError, apply_block_api_error},
    relays::CryptarchiaConsensusRelays,
    service::{
        get_block_ids, go_online, process_block, restore_ledger_state, store_immutable_blocks_index,
    },
    states::LastEngineState,
    verified::{StatelessVerifiedBlockHeader, StoredBlock},
};

/// A bootstrapping chain `G -- B1 -- B2 -- B3` with `k = 1`, and the slots and
/// IDs of its blocks: going online finalizes `B2` and prunes `G` and `B1` as
/// immutable.
fn bootstrapping_chain_of_three_blocks() -> (Cryptarchia, Vec<(Slot, HeaderId)>) {
    let k = NonZero::<u32>::new(1).unwrap();
    let config = ledger_config(k);

    let (secret_key, note) = note_with_key(Fr::from(1u64));
    let genesis_id: HeaderId = [0; 32].into();
    let mut cryptarchia = Cryptarchia::from_genesis(
        genesis_id,
        LedgerState::from_notes([note], &config, &genesis_parameters()),
        single_era(config),
        lb_cryptarchia_engine::State::Bootstrapping,
    )
    .unwrap();

    let mut blocks = vec![(Slot::genesis(), genesis_id)];
    let mut slot = Slot::new(1);
    while blocks.len() < 4 {
        // TODO: Use a mock proof system instead of expensive real proof
        // generation, by refactoring `Cryptarchia`.
        let (block, _) = try_build_block(
            &cryptarchia,
            blocks.last().unwrap().1,
            &note,
            secret_key,
            slot,
            Uncles::empty(),
        )
        .expect("should find a winning slot");

        let block_header_id = block.header().id();
        let block_header_slot = block.header().slot();
        let (pruned_blocks, reorged_blocks, _) = cryptarchia
            .try_apply_block(block, block_header_slot)
            .unwrap();
        // No block should be pruned since LIB is not updated during
        // Bootstrapping
        assert!(pruned_blocks.is_empty());
        assert!(reorged_blocks.is_empty());

        blocks.push((block_header_slot, block_header_id));
        slot = block_header_slot.strict_add(1.into());
    }
    (cryptarchia, blocks)
}

#[test]
fn cryptarchia_switch_to_online() {
    let (cryptarchia, blocks) = bootstrapping_chain_of_three_blocks();
    let block_ids = blocks.iter().map(|(_, id)| *id).collect::<Vec<_>>();

    // Now, the chain is [G, B1, B2, B3].
    // We now switch to Online and check that LIB advances to B2.
    let (mut cryptarchia, pruned_blocks) = cryptarchia.online();
    cryptarchia.prune_ledger_states(&pruned_blocks);
    assert_eq!(cryptarchia.lib(), block_ids[2]);
    // G and B1 became immutable.
    assert_eq!(
        pruned_blocks
            .immutable_blocks()
            .values()
            .collect::<HashSet<_>>(),
        HashSet::from([&block_ids[0], &block_ids[1]])
    );

    // The uncle window of the LIB, 120 slots, still reaches the immutable
    // blocks: the base of the nullifier store stays at genesis, and their
    // states are kept.
    assert_eq!(cryptarchia.ledger.base(), block_ids[0]);
    assert!(cryptarchia.ledger.state(&block_ids[1]).is_some());
}

#[test]
fn block_extending_a_kept_ancestor_of_the_lib_is_applied() {
    let (secret_key, note) = note_with_key(Fr::from(1u64));
    let genesis_id: HeaderId = GENESIS_ID.into();
    let mut cryptarchia =
        genesis_cryptarchia_on(note, single_era(ledger_config(NonZero::new(1).unwrap())));

    // G - B1 - B2 - B3
    let mut block_ids = vec![genesis_id];
    let mut slot = Slot::new(1);
    while block_ids.len() < 4 {
        let (block, _) = try_build_block(
            &cryptarchia,
            *block_ids.last().unwrap(),
            &note,
            secret_key,
            slot,
            Uncles::empty(),
        )
        .expect("should find a winning slot");
        block_ids.push(block.header().id());
        slot = block.header().slot().strict_add(1.into());
        let block_slot = block.header().slot();
        cryptarchia.try_apply_block(block, block_slot).unwrap();
    }

    // With k=1 the LIB moves to B2, and B1 stays within its uncle window.
    let (mut cryptarchia, pruned_blocks) = cryptarchia.online();
    cryptarchia.prune_ledger_states(&pruned_blocks);
    assert_eq!(cryptarchia.lib(), block_ids[2]);

    // A block extending B1 is applied.
    let (fork, _) = try_build_block(
        &cryptarchia,
        block_ids[1],
        &note,
        secret_key,
        slot,
        Uncles::empty(),
    )
    .expect("should find a winning slot");
    let fork_id = fork.header().id();
    let fork_slot = fork.header().slot();
    cryptarchia.try_apply_block(fork, fork_slot).unwrap();
    assert!(cryptarchia.has_block(&fork_id));
    assert!(cryptarchia.ledger.state(&fork_id).is_some());
}

/// A block that forks from the chain of the LIB below the LIB, within its
/// uncle window, is admitted and can be an uncle, but is not announced to the
/// new-block subscribers: it can never be canonical. A block extending the tip
/// is announced.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_below_the_lib_is_admitted_but_not_announced() {
    type Tx = SignedOps<Preverified, StandardMode>;

    let (broadcast_tx, _broadcast_rx) = mpsc::channel(10);
    let (storage_tx, storage_rx) = mpsc::channel(10);
    let _storage_svc = spawn_storage_service(storage_rx);
    let (time_tx, _time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::<Tx>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, mut new_block_rx) = broadcast::channel(10);
    let (lib_tx, _lib_rx) = broadcast::channel(10);

    let (secret_key, note) = note_with_key(Fr::from(1u64));
    let genesis_id: HeaderId = GENESIS_ID.into();
    let mut cryptarchia =
        genesis_cryptarchia_on(note, single_era(ledger_config(NonZero::new(1).unwrap())));

    // G - B1 - B2 - B3
    let mut block_ids = vec![genesis_id];
    let mut slot = Slot::new(1);
    while block_ids.len() < 4 {
        let (block, _) = try_build_block(
            &cryptarchia,
            *block_ids.last().unwrap(),
            &note,
            secret_key,
            slot,
            Uncles::empty(),
        )
        .expect("should find a winning slot");
        block_ids.push(block.header().id());
        slot = block.header().slot().strict_add(1.into());
        let block_slot = block.header().slot();
        cryptarchia.try_apply_block(block, block_slot).unwrap();
    }

    // With k=1 the LIB moves to B2, and B1 stays within its uncle window.
    let (mut cryptarchia, pruned_blocks) = cryptarchia.online();
    cryptarchia.prune_ledger_states(&pruned_blocks);
    assert_eq!(cryptarchia.lib(), block_ids[2]);

    // F extends B1, below the LIB. C then extends the tip B3.
    let (fork, _) = try_build_block(
        &cryptarchia,
        block_ids[1],
        &note,
        secret_key,
        slot,
        Uncles::empty(),
    )
    .expect("should find a winning slot");
    let (fork_id, fork_slot) = (fork.header().id(), fork.header().slot());
    verify_and_process_block(
        &mut cryptarchia,
        fork,
        fork_slot,
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await
    .expect("a block within the uncle window of the LIB is admitted");
    assert!(cryptarchia.has_block(&fork_id));

    let (child, _) = try_build_block(
        &cryptarchia,
        block_ids[3],
        &note,
        secret_key,
        fork_slot.strict_add(1.into()),
        Uncles::empty(),
    )
    .expect("should find a winning slot");
    let (child_id, child_slot) = (child.header().id(), child.header().slot());
    verify_and_process_block(
        &mut cryptarchia,
        child,
        child_slot,
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await
    .expect("a block extending the tip is applied");

    let mut announced = Vec::new();
    while let Ok(event) = new_block_rx.try_recv() {
        announced.push(event.block_id);
    }
    assert_eq!(announced, [child_id], "F is not announced, and C is");

    // F, once broadcast, is an uncle the next block can reference.
    assert!(cryptarchia.consensus.mark_broadcast(fork_id));
    let child_branch = cryptarchia.consensus.branches().get(&child_id).unwrap();
    let uncles = cryptarchia
        .consensus
        .select_uncles(child_branch, child_slot.strict_add(1.into()), 0)
        .into_iter()
        .map(lb_cryptarchia_engine::Branch::id)
        .collect::<Vec<_>>();
    assert_eq!(uncles, [fork_id]);
}

#[test]
fn the_base_of_the_ledger_is_the_newest_ancestor_the_engine_removed() {
    // A fixed key, so that the blocks win the same slots on every run. The
    // blocks are built with the genesis aged path, which holds only for wins
    // before slot 200. Key 1's 12 wins all fall before then, the last at slot
    // 117.
    let (secret_key, note) = note_with_key(Fr::from(1u64));
    // `k = 1`, and `W = 1` at `f = 1/10`: a window of 10 slots.
    let (mut cryptarchia, _) = genesis_cryptarchia_on(
        note,
        single_era(ledger_config_with_uncles(NonZero::<u32>::MIN, 1, 4)),
    )
    .online();
    let mut tip: HeaderId = GENESIS_ID.into();
    let mut slot = Slot::new(1);
    for _ in 0..12 {
        let (block, _) =
            try_build_block(&cryptarchia, tip, &note, secret_key, slot, Uncles::empty())
                .expect("should find a winning slot");
        let block_slot = block.header().slot();
        (tip, slot) = (block.header().id(), block_slot.strict_add(1.into()));
        cryptarchia.try_apply_block(block, block_slot).unwrap();

        // The oldest block of the tree is genesis while genesis is inside the
        // uncle window of the LIB, and the base's child once it is not.
        let branches = cryptarchia.consensus.branches();
        let mut root = branches.get(&tip).unwrap();
        while let Some(parent) = branches.get(&root.parent())
            && parent.id() != root.id()
        {
            root = parent;
        }
        let base = cryptarchia.ledger.base();
        let lib_slot = cryptarchia.info().lib_slot;
        if cryptarchia.consensus.widest_uncle_window(lib_slot) > lib_slot.into_inner() {
            assert_eq!(root.id(), HeaderId::from(GENESIS_ID));
            assert_eq!(base, root.id());
        } else {
            assert_eq!(root.parent(), base);
            assert!(branches.get(&base).is_none());
        }
    }
    assert_ne!(cryptarchia.ledger.base(), HeaderId::from(GENESIS_ID));
}

/// An immutable index write as the storage received it.
struct IndexWrite {
    ids: BTreeMap<Slot, HeaderId>,
    // The LIB of the anchor of the nullifier store when the write arrived.
    anchor: Option<HeaderId>,
}

/// A storage that only takes immutable index writes, failing the first
/// `failures` of them.
struct IndexStorage {
    api: StorageApi<SignedOps<Preverified, StandardMode>>,
    writes: Arc<Mutex<Vec<IndexWrite>>>,
    stored: Arc<Mutex<BTreeMap<Slot, HeaderId>>>,
}

impl IndexStorage {
    fn spawn(cryptarchia: &Cryptarchia, mut failures: usize) -> Self {
        let store = Arc::clone(cryptarchia.ledger.store());
        let era_schedule = Arc::clone(cryptarchia.ledger.era_schedule());
        let (storage_tx, mut storage_rx) = mpsc::channel(10);
        let writes = Arc::new(Mutex::new(Vec::new()));
        let stored = Arc::new(Mutex::new(BTreeMap::new()));
        let (task_writes, task_stored) = (Arc::clone(&writes), Arc::clone(&stored));
        tokio::spawn(async move {
            while let Some(msg) = storage_rx.recv().await {
                let StorageMsg::StoreImmutableBlockIds { ids, response_tx } = msg else {
                    panic!("only immutable index writes are expected, got {msg:?}");
                };
                let anchor = lb_ledger::Ledger::<HeaderId>::restore::<LibInfo>(
                    &store,
                    Arc::clone(&era_schedule),
                )
                .unwrap()
                .map(|restored| restored.lib);
                let result = if failures > 0 {
                    failures -= 1;
                    Err("the index write failed".to_owned())
                } else {
                    task_stored.lock().unwrap().extend(ids.clone());
                    Ok(())
                };
                task_writes.lock().unwrap().push(IndexWrite { ids, anchor });
                drop(response_tx.send(result));
            }
        });
        Self {
            api: StorageApi::new(OutboundRelay::new(storage_tx)),
            writes,
            stored,
        }
    }

    fn stored(&self) -> BTreeMap<Slot, HeaderId> {
        self.stored.lock().unwrap().clone()
    }
}

fn anchored_lib(cryptarchia: &Cryptarchia) -> Option<HeaderId> {
    lb_ledger::Ledger::<HeaderId>::restore::<LibInfo>(
        cryptarchia.ledger.store(),
        Arc::clone(cryptarchia.ledger.era_schedule()),
    )
    .unwrap()
    .map(|restored| restored.lib)
}

// A restart replays the chain above the anchor, so a stop between the two
// writes switches to online again, and indexes the blocks again.
#[tokio::test]
async fn going_online_stores_the_immutable_index_before_the_anchor() {
    let (cryptarchia, blocks) = bootstrapping_chain_of_three_blocks();
    let storage = IndexStorage::spawn(&cryptarchia, 0);

    let (cryptarchia, _, failed) =
        go_online(cryptarchia, Slot::new(40), &BTreeMap::new(), &storage.api).await;

    assert_eq!(
        cryptarchia.switched_to_online_at,
        Some(Slot::new(40)),
        "the switch to the Online rule records the slot of the clock"
    );
    assert!(failed.is_empty());
    let writes = core::mem::take(&mut *storage.writes.lock().unwrap());
    let [write] = writes.as_slice() else {
        panic!("one index write is expected, got {}", writes.len());
    };
    // `G`, `B1` and the new LIB, `B2`.
    let finalized = blocks[..3].iter().copied().collect::<BTreeMap<_, _>>();
    assert_eq!(write.ids, finalized);
    // Still the old LIB: the new one is anchored once the index is stored.
    assert_eq!(write.anchor, Some(blocks[0].1));
    assert_eq!(anchored_lib(&cryptarchia), Some(blocks[2].1));
    assert_eq!(storage.stored(), finalized);
}

#[tokio::test]
async fn a_failed_immutable_index_write_is_retried_whole() {
    let (cryptarchia, blocks) = bootstrapping_chain_of_three_blocks();
    let storage = IndexStorage::spawn(&cryptarchia, 1);

    let (cryptarchia, _, failed) =
        go_online(cryptarchia, Slot::new(40), &BTreeMap::new(), &storage.api).await;

    let finalized = blocks[..3].iter().copied().collect::<BTreeMap<_, _>>();
    assert_eq!(failed, finalized);
    // The ledger is finalized all the same.
    assert_eq!(anchored_lib(&cryptarchia), Some(blocks[2].1));
    assert!(storage.stored().is_empty());

    // The next index write carries the failed entries with its own.
    let later = (Slot::new(1000), HeaderId::from([9; 32]));
    let failed = store_immutable_blocks_index(BTreeMap::from([later]), &failed, &storage.api).await;
    assert!(failed.is_empty());
    let mut expected = finalized;
    expected.insert(later.0, later.1);
    assert_eq!(storage.stored(), expected);
}

#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "better to have one comprehensive test"
)]
async fn get_block_ids_from_memory_and_storage() {
    // Init dummy relays for chain service
    let (broadcast_tx, _broadcast_rx) = mpsc::channel(10);
    let (storage_tx, storage_rx) = mpsc::channel(10);
    let _storage_svc = spawn_storage_service(storage_rx);
    let (time_tx, _time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::<_>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, _new_block_rx) = broadcast::channel(10);
    let (lib_tx, _lib_rx) = broadcast::channel(10);

    // Init `Cryptarchia`
    let k = 3.try_into().unwrap();
    let config = ledger_config(k);
    let genesis_id = [0; 32].into();
    let (secret_key, note) = note();
    let mut cryptarchia = Cryptarchia::from_genesis(
        genesis_id,
        LedgerState::from_notes([note], &config, &genesis_parameters()),
        single_era(config),
        lb_cryptarchia_engine::State::Online,
    )
    .unwrap();

    // Add 2 blocks (not finalized yet since k=3)
    let mut slot = Slot::genesis().strict_add(1.into());
    let mut block_ids = vec![genesis_id];
    for _ in 0..2 {
        let (block, _) = try_build_block(
            &cryptarchia,
            cryptarchia.tip(),
            &note,
            secret_key,
            slot,
            Uncles::empty(),
        )
        .unwrap();
        verify_and_process_block(
            &mut cryptarchia,
            block.clone(),
            block.header().slot(),
            &relays,
            &new_block_tx,
            &lib_tx,
        )
        .await
        .unwrap();
        block_ids.push(block.header().id());
        slot = block.header().slot().strict_add(1.into());
    }

    // get_block_ids when all blocks are in memory.
    let mut stream = get_block_ids(
        &cryptarchia,
        block_ids[2],
        block_ids[0],
        relays.storage().clone(),
    );
    assert_eq!(stream.next().await.unwrap().unwrap(), block_ids[2]);
    assert_eq!(stream.next().await.unwrap().unwrap(), block_ids[1]);
    assert_eq!(stream.next().await.unwrap().unwrap(), block_ids[0]);
    assert!(stream.next().await.is_none());

    // Hitting genesis before reaching `to_ancestor`
    let mut stream = get_block_ids(
        &cryptarchia,
        block_ids[2],
        [99; 32].into(), // unknown block ID
        relays.storage().clone(),
    );
    assert_eq!(stream.next().await.unwrap().unwrap(), block_ids[2]);
    assert_eq!(stream.next().await.unwrap().unwrap(), block_ids[1]);
    assert_eq!(stream.next().await.unwrap().unwrap(), block_ids[0]);
    assert!(matches!(
        stream.next().await.unwrap(),
        Err(Error::ParentIdNotFound(_))
    ));

    // Add 3 more blocks.
    // Now G, b1 are in storage, and b2~5 are in memory.
    for _ in 0..3 {
        let (block, _) = try_build_block(
            &cryptarchia,
            cryptarchia.tip(),
            &note,
            secret_key,
            slot,
            Uncles::empty(),
        )
        .unwrap();
        verify_and_process_block(
            &mut cryptarchia,
            block.clone(),
            block.header().slot(),
            &relays,
            &new_block_tx,
            &lib_tx,
        )
        .await
        .unwrap();
        block_ids.push(block.header().id());
        slot = block.header().slot().strict_add(1.into());
    }

    // All blocks are loaded from memory + storage.
    let mut stream = get_block_ids(
        &cryptarchia,
        block_ids[5],
        block_ids[0],
        relays.storage().clone(),
    );
    assert_eq!(stream.next().await.unwrap().unwrap(), block_ids[5]);
    assert_eq!(stream.next().await.unwrap().unwrap(), block_ids[4]);
    assert_eq!(stream.next().await.unwrap().unwrap(), block_ids[3]);
    assert_eq!(stream.next().await.unwrap().unwrap(), block_ids[2]);
    assert_eq!(stream.next().await.unwrap().unwrap(), block_ids[1]);
    assert_eq!(stream.next().await.unwrap().unwrap(), block_ids[0]);
    assert!(stream.next().await.is_none());

    // Hitting genesis in storage before reaching `to_ancestor`
    let mut stream = get_block_ids(
        &cryptarchia,
        block_ids[1],
        [99; 32].into(), // unknown block ID
        relays.storage().clone(),
    );
    assert_eq!(stream.next().await.unwrap().unwrap(), block_ids[1]);
    assert_eq!(stream.next().await.unwrap().unwrap(), block_ids[0]);
    assert!(matches!(
        stream.next().await.unwrap(),
        Err(Error::ParentIdNotFound(_))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_blocks_fall_back_to_lib_when_tip_missing_from_storage() {
    let (broadcast_tx, _broadcast_rx) = mpsc::channel(10);
    let (storage_tx, storage_rx) = mpsc::channel(10);
    let _storage_svc = spawn_storage_service(storage_rx);
    let (time_tx, _time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::<SignedOps<Preverified, StandardMode>>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );

    let (_, note) = note();
    let cryptarchia = genesis_cryptarchia(note);
    let missing_tip = [1; 32].into();

    let recovery_blocks =
        CryptarchiaConsensus::<_, SystemTimeBackend, MemKv, TestRuntimeServiceId>::load_tree_blocks(
            &cryptarchia,
            missing_tip,
            &[missing_tip],
            relays.storage(),
        )
        .await;

    // The chain of the missing tip is not restored: the node starts from the
    // LIB.
    assert!(recovery_blocks.tip_chain.is_empty());
    assert_eq!(recovery_blocks.block_ids, []);
}

/// A restart restores the chain of the tip when an entry of it names a fork
/// block whose parent is older than the LIB.
///
/// Build a chain:
/// G -- B1 -- B2(uncles=[U1])
///    \
///      U1
/// and recover the chain from the state persisted with `LIB = B1`, the base of
/// the nullifier store at `G`, and tips `B2` and `U1`, where `U1`'s parent `G`
/// is older than LIB. `B2` is adopted again once `U1` is restored.
#[tokio::test(flavor = "multi_thread")]
async fn recovery_chain_with_uncle_whose_parent_is_older_than_lib() {
    type Tx = SignedOps<Preverified, StandardMode>;

    let (broadcast_tx, _broadcast_rx) = mpsc::channel(10);
    let (storage_tx, storage_rx) = mpsc::channel(10);
    let _storage_svc = spawn_storage_service(storage_rx);
    let (time_tx, _time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::<Tx>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, _new_block_rx) = broadcast::channel(10);
    let (lib_tx, _lib_rx) = broadcast::channel(10);

    let (cryptarchia, b1, u1, _, secret_key, note) = chain_with_fork();
    let (b2, _) = try_build_block(
        &cryptarchia,
        cryptarchia.tip(),
        &note,
        secret_key,
        u1.header().slot().strict_add(1.into()),
        Uncles::try_new(vec![uncle_entry(&u1)], 4).unwrap(),
    )
    .unwrap();
    let (b1_id, b2_id, b2_slot) = (b1.header().id(), b2.header().id(), b2.header().slot());
    let u1_id = u1.header().id();

    // Before the restart: `B1`, `U1` and `B2` are verified and stored.
    let mut stored = genesis_cryptarchia(note);
    for block in [b1.clone(), u1, b2] {
        verify_and_process_block(&mut stored, block, b2_slot, &relays, &new_block_tx, &lib_tx)
            .await
            .expect("the block should be valid before the restart");
    }

    // The LIB moved to `B1` before the restart. `G` lies within its uncle
    // window, so the base of the nullifier store stays at `G`.
    stored
        .ledger
        .prune_with_lib_state(
            b1_id,
            &lb_cryptarchia_engine::PrunedBlocks::new(),
            &LibInfo {
                parent: GENESIS_ID.into(),
                slot: b1.header().slot(),
                length: 1,
                uncles: Vec::new(),
            },
        )
        .unwrap();
    assert_eq!(stored.ledger.base(), HeaderId::from(GENESIS_ID));
    let recovery_state = CryptarchiaConsensusState {
        tip: b2_id,
        tips: vec![b2_id, u1_id],
        broadcast: Vec::new(),
        tip_era: TipEra {
            slot: b2_slot,
            fork_digest: ForkDigest::from([0; 32]),
        },
        lib: b1_id,
        lib_block_length: 1,
        lib_block_slot: b1.header().slot(),
        lib_block_uncles: Vec::new(),
        genesis_id: GENESIS_ID.into(),
        storage_blocks_to_remove: HashSet::new(),
        immutable_blocks_to_index: BTreeMap::new(),
        last_engine_state: Some(bootstrapping_record()),
    };
    let bootstrap_config = BootstrapConfig {
        prolonged_bootstrap_period: std::time::Duration::ZERO,
        force_bootstrap: true,
        offline_grace_period: OfflineGracePeriodConfig::default(),
    };
    let initialized = CryptarchiaConsensus::<
        Tx,
        SystemTimeBackend,
        MemKv,
        TestRuntimeServiceId,
    >::initialize_cryptarchia(
        &recovery_state,
        stored.ledger.store(),
        &genesis_block_with(&[note]).into(),
        &bootstrap_config,
        (Slot::genesis(), &slot_timing(stored.ledger.era_schedule())),
        Arc::clone(stored.ledger.era_schedule()),
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await;
    assert_eq!(stored.tip(), b2_id);
    let initialized = initialized.expect("the chain should be recovered");
    assert_eq!(initialized.cryptarchia.lib(), b1_id);
    assert_eq!(initialized.cryptarchia.tip(), b2_id);
}

/// A restart restores every tip of a tree with a fork, applying each stored
/// block after its parent.
///
/// G - B1 - B2 - B3
///       \
///        X2 - X3
///
/// The fork blocks lie at slots after `B3`, and the ID of `X3` sorts before
/// that of its parent `X2`.
#[tokio::test(flavor = "multi_thread")]
async fn restart_restores_every_tip_parents_first() {
    type Tx = SignedOps<Preverified, StandardMode>;

    let (broadcast_tx, _broadcast_rx) = mpsc::channel(10);
    let (storage_tx, storage_rx) = mpsc::channel(10);
    let _storage_svc = spawn_storage_service(storage_rx);
    let (time_tx, _time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::<Tx>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, _new_block_rx) = broadcast::channel(10);
    let (lib_tx, _lib_rx) = broadcast::channel(10);

    let (secret_key, note) = note_with_key(Fr::from(1u64));
    let mut stored = genesis_cryptarchia(note);
    let mut blocks = Vec::new();
    let mut slot = Slot::new(1);
    for (i, parent) in [0, 1, 2, 1, 4].into_iter().enumerate() {
        let parent = if parent == 0 {
            GENESIS_ID.into()
        } else {
            blocks[parent - 1]
        };
        // X3 is drawn again, with a fresh reward note, until its ID sorts
        // before that of its parent X2: an order by ID would apply it first.
        let (block, _) = core::iter::repeat_with(|| {
            try_build_block(&stored, parent, &note, secret_key, slot, Uncles::empty()).unwrap()
        })
        .take(64)
        .find(|(block, _)| i < 4 || block.header().id() < parent)
        .expect("a draw of X3 sorts before X2");
        slot = block.header().slot().strict_add(1.into());
        blocks.push(block.header().id());
        verify_and_process_block(&mut stored, block, slot, &relays, &new_block_tx, &lib_tx)
            .await
            .expect("the block should be valid before the restart");
    }
    let [b1, b2, b3, x2, x3] = blocks.clone().try_into().unwrap();
    assert_eq!(stored.lib(), HeaderId::from(GENESIS_ID));
    assert_eq!(stored.tip(), b3);
    assert!(x3 < x2, "X3 sorts before its parent X2 by ID");

    let saved = CryptarchiaConsensusState::from_cryptarchia_and_unpruned_blocks(
        &stored,
        HashSet::new(),
        BTreeMap::new(),
        &stored
            .ledger
            .era_schedule()
            .map(|_| ForkDigest::from([0; 32])),
    )
    .unwrap();
    assert_eq!(
        saved.tips.iter().collect::<HashSet<_>>(),
        HashSet::from([&b3, &x3])
    );
    let restored = CryptarchiaConsensus::<
        Tx,
        SystemTimeBackend,
        MemKv,
        TestRuntimeServiceId,
    >::initialize_cryptarchia(
        &saved,
        stored.ledger.store(),
        &genesis_block_with(&[note]).into(),
        &BootstrapConfig {
            prolonged_bootstrap_period: std::time::Duration::ZERO,
            force_bootstrap: false,
            offline_grace_period: OfflineGracePeriodConfig::default(),
        },
        (Slot::genesis(), &slot_timing(stored.ledger.era_schedule())),
        Arc::clone(stored.ledger.era_schedule()),
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await
    .expect("the chain should be recovered")
    .cryptarchia;

    assert_eq!(restored.tip(), b3);
    for block in [b1, b2, b3, x2, x3] {
        assert!(restored.has_block(&block), "{block:?} is restored");
    }
}

/// A restart restores the base of the nullifier store, applies the canonical
/// blocks from the base to the LIB on the ledger alone, then the blocks above
/// the LIB, and comes back with the same states.
#[tokio::test(flavor = "multi_thread")]
async fn restart_replays_the_blocks_from_the_base_to_the_lib() {
    type Tx = SignedOps<Preverified, StandardMode>;

    // Room for every block this test broadcasts: nothing reads them.
    let (broadcast_tx, _broadcast_rx) = mpsc::channel(100);
    let (storage_tx, storage_rx) = mpsc::channel(10);
    let _storage_svc = spawn_storage_service(storage_rx);
    let (time_tx, _time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::<Tx>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, _new_block_rx) = broadcast::channel(10);
    let (lib_tx, _lib_rx) = broadcast::channel(10);

    // `k = 1`, and `W = 3` at `f = 1/10`: a window of 30 slots.
    let era_schedule = single_era(ledger_config_with_uncles(NonZero::<u32>::MIN, 3, 4));
    let (secret_key, note) = note_with_key(Fr::from(1u64));
    let (mut chain, _) = genesis_cryptarchia_on(note, Arc::clone(&era_schedule)).online();
    let mut blocks = Vec::new();
    let mut tip = HeaderId::from(GENESIS_ID);
    let mut next_slot = Slot::new(1);
    for _ in 0..12 {
        let (block, _) =
            try_build_block(&chain, tip, &note, secret_key, next_slot, Uncles::empty()).unwrap();
        let slot = block.header().slot();
        (tip, next_slot) = (block.header().id(), slot.strict_add(1.into()));
        blocks.push(block.clone());
        verify_and_process_block(&mut chain, block, slot, &relays, &new_block_tx, &lib_tx)
            .await
            .expect("the block should be valid");
    }
    let (lib, base) = (chain.lib(), chain.ledger.base());
    let lib_slot = chain.lib_branch().slot().into_inner();
    // The newest block at least 30 slots before the LIB.
    let expected_base = blocks
        .iter()
        .rev()
        .find(|block| block.header().slot().into_inner() + 30 <= lib_slot)
        .expect("the LIB is more than 30 slots above the first block");
    assert_eq!(base, expected_base.header().id());
    assert_ne!(base, lib);

    let recovery_state = CryptarchiaConsensusState {
        tip,
        tips: vec![tip],
        broadcast: Vec::new(),
        tip_era: TipEra {
            slot: chain.tip_branch().slot(),
            fork_digest: ForkDigest::from([0; 32]),
        },
        lib,
        lib_block_length: chain.lib_branch().length(),
        lib_block_slot: lib_slot.into(),
        lib_block_uncles: Vec::new(),
        genesis_id: GENESIS_ID.into(),
        storage_blocks_to_remove: HashSet::new(),
        immutable_blocks_to_index: BTreeMap::new(),
        last_engine_state: Some(bootstrapping_record()),
    };
    let restored = CryptarchiaConsensus::<
        Tx,
        SystemTimeBackend,
        MemKv,
        TestRuntimeServiceId,
    >::initialize_cryptarchia(
        &recovery_state,
        chain.ledger.store(),
        &genesis_block_with(&[note]).into(),
        &BootstrapConfig {
            prolonged_bootstrap_period: std::time::Duration::ZERO,
            force_bootstrap: false,
            offline_grace_period: OfflineGracePeriodConfig::default(),
        },
        (Slot::genesis(), &slot_timing(&era_schedule)),
        era_schedule,
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await
    .expect("the chain should be recovered")
    .cryptarchia;

    assert_eq!((restored.lib(), restored.tip()), (lib, tip));
    assert_eq!(restored.ledger.base(), base);
    for block in &blocks {
        let id = block.header().id();
        assert_eq!(
            restored.ledger.state(&id),
            chain.ledger.state(&id),
            "the state of the block of slot {}",
            block.header().slot().into_inner()
        );
    }
}

/// A restart under the Online rule holds Commit while it replays the blocks of
/// the tree: the LIB stays the stored one until IBD completes or is skipped.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_under_the_online_rule_replays_the_tree_without_commit() {
    type Tx = SignedOps<Preverified, StandardMode>;

    // Room for every block this test broadcasts: nothing reads them.
    let (broadcast_tx, _broadcast_rx) = mpsc::channel(100);
    let (storage_tx, storage_rx) = mpsc::channel(10);
    let _storage_svc = spawn_storage_service(storage_rx);
    let (time_tx, _time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::<Tx>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, _new_block_rx) = broadcast::channel(10);
    let (lib_tx, _lib_rx) = broadcast::channel(10);

    // `k = 1`. Under the Bootstrap rule, the blocks move no LIB: the record
    // below is one stored during IBD after a start under the Online rule.
    let era_schedule = single_era(ledger_config(NonZero::<u32>::MIN));
    let (secret_key, note) = note_with_key(Fr::from(1u64));
    let mut chain = genesis_cryptarchia_on(note, Arc::clone(&era_schedule));
    let mut tip = HeaderId::from(GENESIS_ID);
    let mut next_slot = Slot::new(1);
    for _ in 0..12 {
        let (block, _) =
            try_build_block(&chain, tip, &note, secret_key, next_slot, Uncles::empty()).unwrap();
        let slot = block.header().slot();
        (tip, next_slot) = (block.header().id(), slot.strict_add(1.into()));
        verify_and_process_block(&mut chain, block, slot, &relays, &new_block_tx, &lib_tx)
            .await
            .expect("the block should be valid");
    }
    let tip_slot = chain.tip_branch().slot();
    assert_eq!(chain.lib(), HeaderId::from(GENESIS_ID));

    let recovery_state = CryptarchiaConsensusState {
        tip,
        tips: vec![tip],
        broadcast: Vec::new(),
        tip_era: TipEra {
            slot: tip_slot,
            fork_digest: ForkDigest::from([0; 32]),
        },
        lib: GENESIS_ID.into(),
        lib_block_length: 0,
        lib_block_slot: Slot::genesis(),
        lib_block_uncles: Vec::new(),
        genesis_id: GENESIS_ID.into(),
        storage_blocks_to_remove: HashSet::new(),
        immutable_blocks_to_index: BTreeMap::new(),
        last_engine_state: Some(LastEngineState {
            state: lb_cryptarchia_engine::State::Online,
            switched_to_online_at: Some(Slot::genesis()),
        }),
    };
    let restored = CryptarchiaConsensus::<
        Tx,
        SystemTimeBackend,
        MemKv,
        TestRuntimeServiceId,
    >::initialize_cryptarchia(
        &recovery_state,
        chain.ledger.store(),
        &genesis_block_with(&[note]).into(),
        &BootstrapConfig {
            prolonged_bootstrap_period: std::time::Duration::ZERO,
            force_bootstrap: false,
            offline_grace_period: OfflineGracePeriodConfig::default(),
        },
        // The clock at the tip: within `T_offline`, so the start sets the
        // Online rule.
        (tip_slot, &slot_timing(&era_schedule)),
        era_schedule,
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await
    .expect("the chain should be recovered")
    .cryptarchia;

    assert_eq!(
        *restored.consensus.state(),
        lb_cryptarchia_engine::State::Online
    );
    assert!(restored.consensus.commit_held());
    assert_eq!(
        (restored.lib(), restored.tip()),
        (HeaderId::from(GENESIS_ID), tip)
    );
    assert_ne!(
        restored.consensus.release_commit().0.lib(),
        HeaderId::from(GENESIS_ID),
        "Commit on the local chain moves the LIB"
    );
}

/// A start whose stored record cannot be decoded is a start without a record.
/// With the ledger record readable, it starts from the base of the nullifier
/// store as a checkpoint, under the Bootstrap rule, and replays no stored block
/// above the base.
#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "a restart test builds its whole chain"
)]
async fn an_undecodable_record_starts_from_the_base_under_the_bootstrap_rule() {
    type Tx = SignedOps<Preverified, StandardMode>;

    #[derive(Clone, Debug)]
    struct StorageId;
    impl Display for StorageId {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "StorageId")
        }
    }
    impl AsServiceId<StorageService<Self>> for StorageId {
        const SERVICE_ID: Self = Self;
    }

    // Room for every block this test broadcasts: nothing reads them.
    let (broadcast_tx, _broadcast_rx) = mpsc::channel(100);
    let (storage_tx, storage_rx) = mpsc::channel(10);
    let _storage_svc = spawn_storage_service(storage_rx);
    let (time_tx, _time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::<Tx>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, _new_block_rx) = broadcast::channel(10);
    let (lib_tx, _lib_rx) = broadcast::channel(10);

    // `k = 1`, and `W = 3` at `f = 1/10`: a window of 30 slots.
    let era_schedule = single_era(ledger_config_with_uncles(NonZero::<u32>::MIN, 3, 4));
    let (secret_key, note) = note_with_key(Fr::from(1u64));
    let (mut chain, _) = genesis_cryptarchia_on(note, Arc::clone(&era_schedule)).online();
    let mut tip = HeaderId::from(GENESIS_ID);
    let mut next_slot = Slot::new(1);
    for _ in 0..12 {
        let (block, _) =
            try_build_block(&chain, tip, &note, secret_key, next_slot, Uncles::empty()).unwrap();
        let slot = block.header().slot();
        (tip, next_slot) = (block.header().id(), slot.strict_add(1.into()));
        verify_and_process_block(&mut chain, block, slot, &relays, &new_block_tx, &lib_tx)
            .await
            .expect("the block should be valid");
    }
    let (lib, base) = (chain.lib(), chain.ledger.base());
    assert_ne!(base, lib);
    assert_ne!(base, HeaderId::from(GENESIS_ID));
    let above_base = async || {
        let base_slot = chain.ledger.state(&base).unwrap().slot().into_inner();
        relays
            .storage()
            .scan_immutable_block_ids(
                Slot::new(base_slot + 1)..=Slot::new(u64::MAX),
                core::num::NonZeroUsize::MAX,
                false,
            )
            .await
            .unwrap()
    };
    assert!(
        !above_base().await.is_empty(),
        "the index holds the blocks up to the LIB"
    );

    let genesis_block = genesis_block_with(&[note]);
    let settings = crate::CryptarchiaSettings {
        era_schedule: Arc::new(
            era_schedule.map(|era| (era.parameters.clone(), ForkDigest::from([0; 32]))),
        ),
        starting_state: genesis_block.clone().into(),
        bootstrap: BootstrapConfig {
            prolonged_bootstrap_period: std::time::Duration::ZERO,
            force_bootstrap: false,
            offline_grace_period: OfflineGracePeriodConfig::default(),
        },
        sync: crate::SyncConfig {
            block_provider: crate::BlockProviderConfig {
                batch_size: core::num::NonZeroUsize::MIN,
            },
        },
        recovery_data: lb_services_utils::overwatch::RecoveryData::new(HashMap::from([(
            lb_storage_service::recovery::recovery_key(
                <crate::CryptarchiaSettings as lb_storage_service::recovery::StorageRecoverySettings>::RECOVERY_KEY_SUFFIX,
            )
            .to_vec(),
            bytes::Bytes::from_static(b"not a record"),
        )])),
        nullifier_store: lb_kv_store::KvStoreSettings {
            path: std::path::PathBuf::from("unused"),
            sync_writes: false,
        },
    };
    let loaded = <lb_storage_service::recovery::StorageRecoveryBackend<
        CryptarchiaConsensusState,
        crate::CryptarchiaSettings,
        StorageId,
    > as lb_services_utils::overwatch::recovery::RecoveryBackend<StorageId>>::load_state(
        &settings
    )
    .expect("an undecodable record is read as no record");
    assert!(loaded.is_none());
    let recovery_state =
        <CryptarchiaConsensusState as overwatch::services::state::ServiceState>::from_settings(
            &settings,
        )
        .unwrap();

    // At the Genesis slot, before `K`: only the checkpoint sets the Bootstrap
    // rule.
    let restored = CryptarchiaConsensus::<
        Tx,
        SystemTimeBackend,
        MemKv,
        TestRuntimeServiceId,
    >::initialize_cryptarchia(
        &recovery_state,
        chain.ledger.store(),
        &genesis_block.into(),
        &settings.bootstrap,
        (Slot::genesis(), &slot_timing(&era_schedule)),
        Arc::clone(&era_schedule),
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await
    .expect("the chain should start from the base")
    .cryptarchia;

    assert_eq!(
        *restored.state(),
        lb_cryptarchia_engine::State::Bootstrapping
    );
    assert_eq!((restored.lib(), restored.tip()), (base, base));
    assert_eq!(
        restored.consensus.branches().branches().count(),
        1,
        "no stored block above the base is replayed"
    );
    assert_eq!(restored.ledger.base(), base);
    let saved =
        lb_ledger::Ledger::<HeaderId>::restore::<LibInfo>(restored.ledger.store(), era_schedule)
            .unwrap()
            .expect("the store has a LIB state");
    assert_eq!(
        saved.lib, base,
        "the LIB state of the store is that of the base"
    );
    assert_eq!(
        above_base().await,
        Vec::new(),
        "no immutable index entry above the base"
    );
}

/// A ledger record that cannot be decoded stops the node.
#[tokio::test(flavor = "multi_thread")]
#[should_panic(
    expected = "The chain can't be recovered from storage. Remove the chain data, and sync from genesis"
)]
async fn an_undecodable_ledger_record_stops_the_node() {
    type Tx = SignedOps<Preverified, StandardMode>;

    let (broadcast_tx, _broadcast_rx) = mpsc::channel(1);
    let (storage_tx, _storage_rx) = mpsc::channel(1);
    let (time_tx, _time_rx) = mpsc::channel(1);
    let relays = CryptarchiaConsensusRelays::<Tx>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, _new_block_rx) = broadcast::channel(1);
    let (lib_tx, _lib_rx) = broadcast::channel(1);

    let era_schedule = single_era(ledger_config(NonZero::<u32>::MIN));
    let (_, note) = note();
    let chain = genesis_cryptarchia_on(note, Arc::clone(&era_schedule));
    let recovery_state = CryptarchiaConsensusState::from_cryptarchia_and_unpruned_blocks(
        &chain,
        HashSet::new(),
        BTreeMap::new(),
        &era_schedule.map(|_| ForkDigest::from([0; 32])),
    )
    .unwrap();
    let mut batch = lb_kv_store::WriteBatch::new();
    batch.put(
        bytes::Bytes::from_static(lb_ledger::nullifier_storage::LIB_STATE_KEY),
        bytes::Bytes::from_static(b"not a ledger record"),
    );
    chain.ledger.store().write_batch(batch).unwrap();

    crate::recovered_or_stop(
        CryptarchiaConsensus::<Tx, SystemTimeBackend, MemKv, TestRuntimeServiceId>::initialize_cryptarchia(
            &recovery_state,
            chain.ledger.store(),
            &genesis_block_with(&[note]).into(),
            &BootstrapConfig {
                prolonged_bootstrap_period: std::time::Duration::ZERO,
                force_bootstrap: false,
                offline_grace_period: OfflineGracePeriodConfig::default(),
            },
            (Slot::genesis(), &slot_timing(&era_schedule)),
            Arc::clone(&era_schedule),
            &relays,
            &new_block_tx,
            &lib_tx,
        )
        .await,
    );
}

/// Rule 7 refuses a block 120 slots (`W·f⁻¹`) or more before the LIB as
/// outside the uncle window, even once its parent is pruned, instead of
/// reporting its parent missing.
///
/// G -- B1 -- B2(LIB) -- B3
///        \
///         X
#[test]
fn block_too_far_before_the_lib_is_outside_the_uncle_window() {
    let (secret_key, note) = note();
    let (mut chain, _) =
        genesis_cryptarchia_on(note, single_era(ledger_config(NonZero::<u32>::MIN))).online();
    let build = |chain: &Cryptarchia, parent, slot: Slot| {
        try_build_block(chain, parent, &note, secret_key, slot, Uncles::empty())
            .unwrap()
            .0
    };
    let apply = |chain: &mut Cryptarchia, parent, slot: Slot| {
        let block = build(chain, parent, slot);
        let (id, slot) = (block.header().id(), block.header().slot());
        chain.try_apply_block(block, slot).unwrap();
        (id, slot)
    };

    let (b1, b1_slot) = apply(&mut chain, GENESIS_ID.into(), Slot::new(1));
    let x = build(&chain, b1, b1_slot.strict_add(1.into()));
    let x_id = x.header().id();
    let (b2, b2_slot) = apply(&mut chain, b1, x.header().slot().strict_add(120.into()));
    let (_, b3_slot) = apply(&mut chain, b2, b2_slot.strict_add(1.into()));
    assert_eq!(chain.lib(), b2);
    assert!(!chain.has_block(&b1));

    assert!(matches!(
        chain.verify_block(x, b3_slot),
        Err(Error::OutsideUncleWindow(id)) if id == x_id
    ));
}

/// A restart rebuilds the block tree: an ancestor of the LIB above the base of
/// the nullifier store, and a fork from it, come back with their ledger states
/// and whether `broadcast` holds for them.
/// A block applied after the restart on that fork reads the fork's own past, as
/// on a node that did not restart.
///
/// G - .. - P - Ba(spends a) - Bc(spends c)
///           \
///            F(spends a) - C(spends b)
#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "a restart test builds its whole chain"
)]
async fn restart_keeps_the_tree_within_the_window() {
    type Tx = SignedOps<Preverified, StandardMode>;

    // Room for every block this test broadcasts: nothing reads them.
    let (broadcast_tx, _broadcast_rx) = mpsc::channel(100);
    let (storage_tx, storage_rx) = mpsc::channel(10);
    let _storage_svc = spawn_storage_service(storage_rx);
    let (time_tx, _time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::<Tx>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, _new_block_rx) = broadcast::channel(10);
    let (lib_tx, _lib_rx) = broadcast::channel(10);

    // `W = 10` at `f = 1/10`: a window of 100 slots. `k = 3` makes epochs of
    // 300 slots, so the chain stays in the first epoch, where the aged path of
    // the leader at genesis is valid.
    let config = ledger_config_with_uncles(NonZero::new(3).unwrap(), 10, 4);
    let era_schedule = single_era(config.clone());
    let (secret_key, mut leader) = note_with_key(Fr::from(1u64));
    // Nearly all the stake, so that the leader wins about one slot in ten.
    leader.value *= 100;
    let (key_a, note_a) = note_with_key(Fr::from(2u64));
    let (key_b, note_b) = note_with_key(Fr::from(3u64));
    let (key_c, note_c) = note_with_key(Fr::from(4u64));
    let notes = [leader, note_a, note_b, note_c];
    let paths = commitment_paths(&notes);
    let nullifiers = [(note_a, key_a), (note_b, key_b), (note_c, key_c)].map(|(note, key)| {
        derive_note_nullifier(&note.commitment(), &ZkKey::new(key).nullifier_key())
    });
    let spent = |state: &LedgerState| {
        nullifiers.map(|nullifier| {
            state
                .latest_note_sets()
                .ledger()
                .contains_nullifier(&nullifier)
                .unwrap()
        })
    };
    let (mut chain, _) = Cryptarchia::from_genesis(
        GENESIS_ID.into(),
        LedgerState::from_notes(notes, &config, &genesis_parameters()),
        Arc::clone(&era_schedule),
        lb_cryptarchia_engine::State::Bootstrapping,
    )
    .unwrap()
    .online();

    let apply = async |chain: &mut Cryptarchia, parent: HeaderId, start_slot: Slot, txs| {
        let (block, _) = try_build_block_with_transactions(
            chain,
            parent,
            &leader,
            secret_key,
            &paths[0],
            start_slot,
            Uncles::empty(),
            BlockTransactions::try_new(txs, u16::MAX).unwrap(),
        )
        .expect("should find a winning slot");
        let slot = block.header().slot();
        verify_and_process_block(chain, block.clone(), slot, &relays, &new_block_tx, &lib_tx)
            .await
            .expect("the block should be valid");
        (block.header().id(), slot, block)
    };
    let next = |slot: Slot| slot.strict_add(1.into());

    // P lies more than the window after the first block, so the base of the
    // nullifier store leaves genesis once the LIB passes P.
    let (mut p, mut p_slot, _) = apply(&mut chain, GENESIS_ID.into(), Slot::new(1), vec![]).await;
    let first_slot = p_slot.into_inner();
    while p_slot.into_inner() < first_slot + 100 {
        (p, p_slot, _) = apply(&mut chain, p, next(p_slot), vec![]).await;
    }
    let (ba, ba_slot, _) = apply(
        &mut chain,
        p,
        next(p_slot),
        vec![burn_tx(&note_a, key_a, &paths[1])],
    )
    .await;
    let (mut tip, mut tip_slot, _) = apply(
        &mut chain,
        ba,
        next(ba_slot),
        vec![burn_tx(&note_c, key_c, &paths[3])],
    )
    .await;
    while chain.lib() != ba {
        (tip, tip_slot, _) = apply(&mut chain, tip, next(tip_slot), vec![]).await;
    }
    let base = chain.ledger.base();
    assert_ne!(base, HeaderId::from(GENESIS_ID));
    assert_ne!(base, p);
    assert!(chain.has_block(&p), "P lies within the window of the LIB");

    let (f, f_slot, _) = apply(
        &mut chain,
        p,
        next(tip_slot),
        vec![burn_tx(&note_a, key_a, &paths[1])],
    )
    .await;
    let f_state = chain.ledger.state(&f).unwrap().clone();
    assert_eq!(spent(&f_state), [true, false, false]);
    assert!(chain.consensus.mark_broadcast(f));
    let saved = CryptarchiaConsensusState::from_cryptarchia_and_unpruned_blocks(
        &chain,
        HashSet::new(),
        BTreeMap::new(),
        &era_schedule.map(|_| ForkDigest::from([0; 32])),
    )
    .unwrap();
    assert!(saved.tips.contains(&f));

    // The oracle: C applied on the node that does not restart.
    let (c, c_slot, c_block) = apply(
        &mut chain,
        f,
        next(f_slot),
        vec![burn_tx(&note_b, key_b, &paths[2])],
    )
    .await;
    assert!(
        c_slot.into_inner() < EpochLength::epoch_length(&config).get(),
        "every block lies in the first epoch"
    );
    let c_state = chain.ledger.state(&c).unwrap().clone();
    assert_eq!(spent(&c_state), [true, true, false]);
    let (lib, tip) = (chain.lib(), chain.tip());

    let mut restored = CryptarchiaConsensus::<
        Tx,
        SystemTimeBackend,
        MemKv,
        TestRuntimeServiceId,
    >::initialize_cryptarchia(
        &saved,
        chain.ledger.store(),
        &genesis_block_with(&notes).into(),
        &BootstrapConfig {
            prolonged_bootstrap_period: std::time::Duration::ZERO,
            force_bootstrap: false,
            offline_grace_period: OfflineGracePeriodConfig::default(),
        },
        (Slot::genesis(), &slot_timing(&era_schedule)),
        era_schedule,
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await
    .expect("the chain should be recovered")
    .cryptarchia;

    assert_eq!((restored.lib(), restored.tip()), (lib, tip));
    assert_eq!(restored.ledger.base(), base);
    assert!(restored.has_block(&p));
    assert!(!restored.has_block(&c));
    assert!(restored.consensus.is_broadcast(&f));
    assert!(!restored.consensus.is_broadcast(&p));
    let restored_f_state = restored.ledger.state(&f).expect("the fork is replayed");
    assert_eq!(restored_f_state, &f_state);
    assert_eq!(spent(restored_f_state), spent(&f_state));

    restored
        .try_apply_block(c_block, c_slot)
        .expect("C extends the fork");
    let restored_c_state = restored.ledger.state(&c).unwrap();
    assert_eq!(restored_c_state, &c_state);
    assert_eq!(spent(restored_c_state), [true, true, false]);
}

/// Relays and subscription senders for blocks processed as the service does,
/// with a storage service. The last item keeps the receivers alive.
fn processing_relays() -> (
    CryptarchiaConsensusRelays<SignedOps<Preverified, StandardMode>>,
    broadcast::Sender<crate::ProcessedBlockEvent>,
    broadcast::Sender<crate::LibUpdate>,
    impl Sized,
) {
    // Room for every block a test broadcasts: nothing reads them.
    let (broadcast_tx, broadcast_rx) = mpsc::channel(100);
    let (storage_tx, storage_rx) = mpsc::channel(10);
    let storage_svc = spawn_storage_service(storage_rx);
    let (time_tx, time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, _) = broadcast::channel(10);
    let (lib_tx, _) = broadcast::channel(10);
    (
        relays,
        new_block_tx,
        lib_tx,
        (broadcast_rx, storage_svc, time_rx),
    )
}

/// Builds a block of `leader` on `parent` from `start_slot`, and processes it
/// on `chain` as a block from the network. Returns its ID and slot.
async fn build_and_process(
    chain: &mut Cryptarchia,
    parent: HeaderId,
    start_slot: Slot,
    (note, secret_key): (&Note, Fr),
    relays: &CryptarchiaConsensusRelays<SignedOps<Preverified, StandardMode>>,
    new_block_tx: &broadcast::Sender<crate::ProcessedBlockEvent>,
    lib_tx: &broadcast::Sender<crate::LibUpdate>,
) -> (HeaderId, Slot) {
    let (block, _) = try_build_block(chain, parent, note, secret_key, start_slot, Uncles::empty())
        .expect("should find a winning slot");
    let (id, slot) = (block.header().id(), block.header().slot());
    verify_and_process_block(chain, block, slot, relays, new_block_tx, lib_tx)
        .await
        .expect("the block should be valid");
    (id, slot)
}

/// A chain restarted into Bootstrapping, with `F` forking from `P` below the
/// LIB, `P` above the base of the nullifier store:
///
/// G - .. - base - .. - P - LIB - tip
///                       \
///                        F
struct RestartedBelowTheLib {
    restored: Cryptarchia,
    base: HeaderId,
    p: HeaderId,
    lib: HeaderId,
    f: HeaderId,
    /// The state of `F` on the node before the restart.
    f_state: LedgerState,
    tip: HeaderId,
    /// The slot after every block.
    next_slot: Slot,
}

/// Builds [`RestartedBelowTheLib`] with `k = 1`, and `W = 3` at `f = 1/10`: a
/// window of 30 slots.
async fn restart_into_bootstrapping_below_the_lib(
    leader: (&Note, Fr),
    relays: &CryptarchiaConsensusRelays<SignedOps<Preverified, StandardMode>>,
    new_block_tx: &broadcast::Sender<crate::ProcessedBlockEvent>,
    lib_tx: &broadcast::Sender<crate::LibUpdate>,
) -> RestartedBelowTheLib {
    let era_schedule = single_era(ledger_config_with_uncles(NonZero::<u32>::MIN, 3, 4));
    let (mut chain, _) = genesis_cryptarchia_on(*leader.0, Arc::clone(&era_schedule)).online();
    let genesis = HeaderId::from(GENESIS_ID);
    let (mut tip, mut slot) = (genesis, Slot::genesis());
    let lib_parent = |chain: &Cryptarchia| chain.lib_branch().parent();
    while chain.ledger.base() == genesis || lib_parent(&chain) == chain.ledger.base() {
        (tip, slot) = build_and_process(
            &mut chain,
            tip,
            slot.strict_add(1.into()),
            leader,
            relays,
            new_block_tx,
            lib_tx,
        )
        .await;
    }
    let (base, p, lib) = (chain.ledger.base(), lib_parent(&chain), chain.lib());
    let (f, f_slot) = build_and_process(
        &mut chain,
        p,
        slot.strict_add(1.into()),
        leader,
        relays,
        new_block_tx,
        lib_tx,
    )
    .await;
    let f_state = chain.ledger.state(&f).unwrap().clone();
    let saved = CryptarchiaConsensusState::from_cryptarchia_and_unpruned_blocks(
        &chain,
        HashSet::new(),
        BTreeMap::new(),
        &era_schedule.map(|_| ForkDigest::from([0; 32])),
    )
    .unwrap();

    let restored = CryptarchiaConsensus::<
        SignedOps<Preverified, StandardMode>,
        SystemTimeBackend,
        MemKv,
        TestRuntimeServiceId,
    >::initialize_cryptarchia(
        &saved,
        chain.ledger.store(),
        &genesis_block_with(&[*leader.0]).into(),
        &BootstrapConfig {
            prolonged_bootstrap_period: std::time::Duration::ZERO,
            force_bootstrap: true,
            offline_grace_period: OfflineGracePeriodConfig::default(),
        },
        (Slot::genesis(), &slot_timing(&era_schedule)),
        era_schedule,
        relays,
        new_block_tx,
        lib_tx,
    )
    .await
    .expect("the chain should be recovered")
    .cryptarchia;
    assert!(restored.is_bootstrapping());
    assert_eq!((restored.lib(), restored.ledger.base()), (lib, base));
    assert_eq!(restored.ledger.state(&f), Some(&f_state));

    RestartedBelowTheLib {
        restored,
        base,
        p,
        lib,
        f,
        f_state,
        tip,
        next_slot: f_slot.strict_add(1.into()),
    }
}

/// After a restart into Bootstrapping, keeping the recent ledger states keeps
/// the state of the base and of every canonical block above it up to the LIB,
/// which each pruning reads.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_into_bootstrapping_keeps_the_states_from_the_base_to_the_lib() {
    let (relays, new_block_tx, lib_tx, _receivers) = processing_relays();
    let (secret_key, note) = note_with_key(Fr::from(1u64));
    let leader = (&note, secret_key);
    let RestartedBelowTheLib {
        mut restored,
        base,
        lib,
        mut tip,
        mut next_slot,
        ..
    } = restart_into_bootstrapping_below_the_lib(leader, &relays, &new_block_tx, &lib_tx).await;

    // Each block is followed by a pruning and by keeping the recent states.
    for _ in 0..3 {
        let slot;
        (tip, slot) = build_and_process(
            &mut restored,
            tip,
            next_slot,
            leader,
            &relays,
            &new_block_tx,
            &lib_tx,
        )
        .await;
        next_slot = slot.strict_add(1.into());
    }

    let branches = restored.consensus.branches();
    let mut block = branches.get(&lib).unwrap();
    while block.id() != base {
        assert!(restored.ledger.state(&block.id()).is_some());
        let Some(parent) = branches.get(&block.parent()) else {
            break;
        };
        block = parent;
    }
    assert!(restored.ledger.state(&base).is_some());
}

/// A block on a fork below the LIB is validated once the state of its parent,
/// dropped by keeping the recent ledger states, is rebuilt from the fork
/// point. The rebuilt state is the one the node had.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_below_the_lib_is_validated_on_the_rebuilt_state_of_its_parent() {
    let (relays, new_block_tx, lib_tx, _receivers) = processing_relays();
    let (secret_key, note) = note_with_key(Fr::from(1u64));
    let leader = (&note, secret_key);
    let RestartedBelowTheLib {
        mut restored,
        p,
        lib,
        f,
        f_state,
        mut next_slot,
        ..
    } = restart_into_bootstrapping_below_the_lib(leader, &relays, &new_block_tx, &lib_tx).await;

    // The fork grows until its tip's window leaves F behind.
    let mut fork_tip = f;
    while restored.ledger.state(&f).is_some() {
        let slot;
        (fork_tip, slot) = build_and_process(
            &mut restored,
            fork_tip,
            next_slot,
            leader,
            &relays,
            &new_block_tx,
            &lib_tx,
        )
        .await;
        next_slot = slot.strict_add(1.into());
    }
    assert_eq!(restored.lib(), lib);
    assert!(
        restored.ledger.state(&p).is_some(),
        "the fork point keeps its state"
    );

    // As the header verification does: the state of the parent is rebuilt,
    // then the block verified.
    let storage = relays.storage().clone();
    let mut restored = tokio::task::spawn_blocking(move || {
        let mut restored = restored;
        restore_ledger_state(&mut restored, f, &storage, &Handle::current()).unwrap();
        restored
    })
    .await
    .unwrap();
    assert_eq!(restored.ledger.state(&f), Some(&f_state));

    let (g, _) = build_and_process(
        &mut restored,
        f,
        next_slot,
        leader,
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await;
    assert!(restored.has_block(&g));
}

/// Going online after a bootstrap longer than the uncle window finds the
/// state of the new base of the nullifier store, which keeping the recent
/// ledger states kept while bootstrapping.
#[tokio::test(flavor = "multi_thread")]
async fn going_online_after_a_long_bootstrap_finds_the_state_of_the_new_base() {
    let (relays, new_block_tx, lib_tx, _receivers) = processing_relays();
    let (secret_key, note) = note_with_key(Fr::from(1u64));
    let leader = (&note, secret_key);
    // `k = 1`, and `W = 3` at `f = 1/10`: a window of 30 slots.
    let mut chain = genesis_cryptarchia_on(
        note,
        single_era(ledger_config_with_uncles(NonZero::<u32>::MIN, 3, 4)),
    );
    assert!(chain.is_bootstrapping());
    let genesis = HeaderId::from(GENESIS_ID);

    // The LIB candidate, the parent of the tip, lies more than 30 slots after
    // the first block.
    let mut slots = Vec::new();
    let mut tip = genesis;
    while slots.len() < 2 || slots[slots.len() - 2] < slots[0] + 30 {
        let slot;
        (tip, slot) = build_and_process(
            &mut chain,
            tip,
            Slot::new(slots.last().map_or(1, |slot| slot + 1)),
            leader,
            &relays,
            &new_block_tx,
            &lib_tx,
        )
        .await;
        slots.push(slot.into_inner());
    }

    let clock = Slot::new(*slots.last().expect("the chain has blocks"));
    let (mut chain, _, _) = go_online(chain, clock, &BTreeMap::new(), relays.storage()).await;
    assert!(!chain.is_bootstrapping());
    let base = chain.ledger.base();
    assert_ne!(base, genesis);
    assert!(chain.ledger.state(&base).is_some());

    build_and_process(
        &mut chain,
        tip,
        Slot::new(slots.last().unwrap() + 1),
        leader,
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await;
}

/// A block from the network must still be rejected if its slot is ahead of the
/// current slot, while the same block replayed from storage is accepted.
#[tokio::test(flavor = "multi_thread")]
async fn future_block_is_rejected_only_from_network() {
    let (cryptarchia, block) = test_chain_with_next_block();
    let block_slot = block.header().slot();
    let current_slot = block_slot.checked_sub(1.into()).unwrap();

    let result = cryptarchia.verify_block(block.clone(), current_slot);
    assert!(matches!(
        result,
        Err(Error::FutureBlock { block_slot: s, current_slot: c })
            if s == block_slot && c == current_slot
    ));

    let (storage_tx, storage_rx) = mpsc::channel(10);
    let _storage_svc = spawn_storage_service(storage_rx);
    let storage =
        StorageApi::<SignedOps<Preverified, StandardMode>>::new(OutboundRelay::new(storage_tx));
    storage
        .store_block_data(
            block.header().id(),
            block.header().parent(),
            block.encode_to_vec().into(),
            bytes::Bytes::new(),
            BTreeMap::new(),
        )
        .await
        .unwrap();
    let stored = StoredBlock::load(&storage, &block.header().id())
        .await
        .unwrap()
        .expect("the block should be stored");

    let mut cryptarchia = cryptarchia;
    cryptarchia
        .try_apply_block_with_state_retention(&stored)
        .expect("a stored block should be replayed regardless of the current slot");
    assert_eq!(cryptarchia.tip(), block.header().id());
}

/// No rule reads the schedule fingerprint: a block is valid whether it carries
/// the fingerprint of no known fork or the zero bytes of the genesis block.
#[test]
fn a_block_is_valid_whatever_schedule_fingerprint_it_carries() {
    for schedule_fingerprint in [ForkFingerprint::new([0xde, 0xad]), ForkFingerprint::GENESIS] {
        let (secret_key, note) = note();
        let mut cryptarchia = genesis_cryptarchia(note);
        let (_, aged_path) = CommitmentMmr::new()
            .push_with_paths(note.commitment(), &mut [])
            .unwrap();
        let (block, _) = build_block_paying(
            &cryptarchia,
            cryptarchia.tip(),
            &note,
            secret_key,
            &|_| aged_path.clone(),
            Slot::new(1),
            schedule_fingerprint,
            Uncles::empty(),
            BlockTransactions::empty(),
            0,
        )
        .expect("should find a winning slot");
        assert_eq!(block.header().schedule_fingerprint(), schedule_fingerprint);

        let slot = block.header().slot();
        cryptarchia
            .try_apply_block(block.clone(), slot)
            .expect("the block should be applied");
        assert_eq!(cryptarchia.tip(), block.header().id());
    }
}

/// A block whose parent this node does not have is reported as missing its
/// parent, so that it can be handled as an orphan.
#[test]
fn unknown_parent_is_reported_missing() {
    let (fork_chain, b1, _, _, secret_key, note) = chain_with_fork();
    let (b2, _) = try_build_block(
        &fork_chain,
        b1.header().id(),
        &note,
        secret_key,
        b1.header().slot().strict_add(1.into()),
        Uncles::empty(),
    )
    .unwrap();

    let result = genesis_cryptarchia(note).verify_block(b2.clone(), b2.header().slot());
    assert!(matches!(
        result,
        Err(Error::ParentMissing { parent, .. }) if parent == b1.header().id()
    ));
}

/// The header of a block that is already applied is reported as such, without
/// being verified again.
#[test]
fn header_of_applied_block_is_reported_already_applied() {
    let (mut cryptarchia, block) = test_chain_with_next_block();
    let slot = block.header().slot();
    cryptarchia
        .try_apply_block(block.clone(), slot)
        .expect("the block should be applied");

    let result = StatelessVerifiedBlockHeader::new(
        block.header().clone(),
        block.uncles().clone(),
        &cryptarchia,
        slot,
    );
    assert!(matches!(
        result,
        Err(Error::AlreadyApplied(id)) if id == block.header().id()
    ));
}

/// A header at the slot of its parent is rejected before any ledger state is
/// read.
#[test]
fn header_not_newer_than_its_parent_is_rejected() {
    let (cryptarchia, b1, u1, ..) = chain_with_fork();
    let block = Block::<SignedOps<Preverified, StandardMode>>::create(
        b1.header().id(),
        b1.header().slot(),
        u1.header().schedule_fingerprint(),
        Uncles::empty(),
        u1.header().leader_proof().clone(),
        BlockTransactions::empty(),
        usize::MAX,
    )
    .unwrap();

    let result = StatelessVerifiedBlockHeader::new(
        block.header().clone(),
        block.uncles().clone(),
        &cryptarchia,
        block.header().slot(),
    );
    assert!(matches!(
        result,
        Err(Error::InvalidHeader(HeaderError::SlotNotAfterParent))
    ));
}

/// The checks that need no ledger state pass without the ledger state of the
/// parent.
#[test]
fn stateless_checks_need_no_ledger_state() {
    let (secret_key, note) = note();
    let (mut cryptarchia, _) =
        genesis_cryptarchia_on(note, single_era(ledger_config(3.try_into().unwrap()))).online();
    // The parent lies above the LIB: the ledger keeps the state of the base.
    let (parent, _) = try_build_block(
        &cryptarchia,
        cryptarchia.tip(),
        &note,
        secret_key,
        Slot::new(1),
        Uncles::empty(),
    )
    .unwrap();
    let (parent_id, parent_slot) = (parent.header().id(), parent.header().slot());
    cryptarchia.try_apply_block(parent, parent_slot).unwrap();
    let (block, _) = try_build_block(
        &cryptarchia,
        parent_id,
        &note,
        secret_key,
        parent_slot.strict_add(1.into()),
        Uncles::empty(),
    )
    .unwrap();
    assert!(cryptarchia.ledger.remove_state(&parent_id));

    let header = StatelessVerifiedBlockHeader::new(
        block.header().clone(),
        block.uncles().clone(),
        &cryptarchia,
        block.header().slot(),
    )
    .expect("the checks should pass without the ledger state of the parent");

    assert!(matches!(
        header.verify(&cryptarchia),
        Err(Error::ParentMissing { .. })
    ));
}

/// A copy of a block carrying other transactions than its header commits to
/// is rejected, even though its header is valid.
#[test]
fn transactions_not_committed_to_are_rejected() {
    let (cryptarchia, block) = test_chain_with_next_block();
    let (secret_key, note) = note();
    let paths = commitment_paths(&[note]);
    let header = StatelessVerifiedBlockHeader::new(
        block.header().clone(),
        block.uncles().clone(),
        &cryptarchia,
        block.header().slot(),
    )
    .and_then(|header| header.verify(&cryptarchia))
    .expect("the header is valid");

    let result = BlockWithVerifiedHeader::new(
        header,
        BlockTransactions::<SignedOps<Preverified, StandardMode>>::try_new(
            vec![burn_tx(&note, secret_key, &paths[0])],
            u16::MAX,
        )
        .unwrap(),
    );
    assert!(matches!(
        result,
        Err(lb_core::block::Error::BodyRootMismatch)
    ));
}

/// Header traversal must continue from storage past a recovered LIB, instead of
/// treating the LIB as genesis.
///
/// Build a chain `G -- B1 -- B2`, recover it with `LIB = B1` and `tip = B2`,
/// and fetch the block IDs from `B2` to `G`.
#[tokio::test(flavor = "multi_thread")]
async fn get_block_ids_past_recovered_lib() {
    type Tx = SignedOps<Preverified, StandardMode>;

    let (broadcast_tx, _broadcast_rx) = mpsc::channel(10);
    let (storage_tx, storage_rx) = mpsc::channel(10);
    let _storage_svc = spawn_storage_service(storage_rx);
    let (time_tx, _time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::<Tx>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, _new_block_rx) = broadcast::channel(10);
    let (lib_tx, _lib_rx) = broadcast::channel(10);

    // Before the restart: `B1` and `B2` are verified and stored.
    let (secret_key, note) = note();
    let mut stored = genesis_cryptarchia(note);
    let mut blocks = Vec::new();
    let mut slot = Slot::genesis().strict_add(1.into());
    for _ in 0..2 {
        let (block, _) = try_build_block(
            &stored,
            stored.tip(),
            &note,
            secret_key,
            slot,
            Uncles::empty(),
        )
        .unwrap();
        slot = block.header().slot().strict_add(1.into());
        verify_and_process_block(
            &mut stored,
            block.clone(),
            block.header().slot(),
            &relays,
            &new_block_tx,
            &lib_tx,
        )
        .await
        .unwrap();
        blocks.push(block);
    }
    let (b1, b2) = (&blocks[0], &blocks[1]);
    let (b1_id, b2_id) = (b1.header().id(), b2.header().id());

    // The store was finalized at `B1` before the restart.
    write_lib_state_at(&stored, b1);
    let recovery_state = CryptarchiaConsensusState {
        tip: b2_id,
        tips: vec![b2_id],
        broadcast: Vec::new(),
        tip_era: TipEra {
            slot: b2.header().slot(),
            fork_digest: ForkDigest::from([0; 32]),
        },
        lib: b1_id,
        lib_block_length: 1,
        lib_block_slot: b1.header().slot(),
        lib_block_uncles: Vec::new(),
        genesis_id: GENESIS_ID.into(),
        storage_blocks_to_remove: HashSet::new(),
        immutable_blocks_to_index: BTreeMap::new(),
        last_engine_state: Some(bootstrapping_record()),
    };
    let bootstrap_config = BootstrapConfig {
        prolonged_bootstrap_period: std::time::Duration::ZERO,
        force_bootstrap: true,
        offline_grace_period: OfflineGracePeriodConfig::default(),
    };
    let initialized = CryptarchiaConsensus::<
        Tx,
        SystemTimeBackend,
        MemKv,
        TestRuntimeServiceId,
    >::initialize_cryptarchia(
        &recovery_state,
        stored.ledger.store(),
        &genesis_block_with(&[note]).into(),
        &bootstrap_config,
        (Slot::genesis(), &slot_timing(stored.ledger.era_schedule())),
        Arc::clone(stored.ledger.era_schedule()),
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await
    .expect("the chain should be recovered");
    let cryptarchia = initialized.cryptarchia;
    assert_eq!(cryptarchia.lib(), b1_id);
    assert_eq!(cryptarchia.lib_branch().parent(), GENESIS_ID.into());

    let block_ids = get_block_ids(
        &cryptarchia,
        b2_id,
        GENESIS_ID.into(),
        relays.storage().clone(),
    )
    .collect::<Vec<_>>()
    .await
    .into_iter()
    .collect::<Result<Vec<_>, _>>()
    .expect("the traversal should continue from storage past LIB");
    assert_eq!(block_ids, vec![b2_id, b1_id, GENESIS_ID.into()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn process_block_does_not_mutate_state_when_storage_send_fails() {
    let (broadcast_tx, _broadcast_rx) = mpsc::channel(10);
    let (storage_tx, storage_rx) = mpsc::channel(10);
    // Close the storage relay before processing so the initial combined store
    // request fails.
    drop(storage_rx);
    let (time_tx, _time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::<SignedOps<Preverified, StandardMode>>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, mut new_block_rx) = broadcast::channel(10);
    let (lib_tx, mut lib_rx) = broadcast::channel(10);

    let (mut cryptarchia, block) = test_chain_with_next_block();
    let initial_info = cryptarchia.info();
    let block_slot = block.header().slot();

    let result = verify_and_process_block(
        &mut cryptarchia,
        block,
        block_slot,
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await;

    match &result {
        Err(Error::Storage(_)) => {}
        Err(e) => panic!("expected storage error, got {e:?}"),
        Ok(_) => panic!("expected storage error, got Ok"),
    }
    assert_eq!(cryptarchia.info(), initial_info);
    assert!(new_block_rx.try_recv().is_err());
    assert!(lib_rx.try_recv().is_err());
}

/// A storage failure is no verdict on the block: it reaches the network as
/// [`ApiError::Storage`], and the same block is applied once the storage
/// recovers.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_failing_to_be_stored_is_applied_once_the_storage_recovers() {
    let (broadcast_tx, _broadcast_rx) = mpsc::channel(10);
    let (storage_tx, mut storage_rx) = mpsc::channel(10);
    let (backend_tx, backend_rx) = mpsc::channel(10);
    let _storage_svc = spawn_storage_service(backend_rx);
    // Fails the first block write, and forwards every other request.
    tokio::spawn(async move {
        let mut failed = false;
        while let Some(msg) = storage_rx.recv().await {
            match msg {
                StorageMsg::StoreBlockData { response_tx, .. } if !failed => {
                    failed = true;
                    drop(response_tx.send(Err("the disk is full".to_owned())));
                }
                msg => backend_tx.send(msg).await.unwrap(),
            }
        }
    });
    let (time_tx, _time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::<SignedOps<Preverified, StandardMode>>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, _new_block_rx) = broadcast::channel(10);
    let (lib_tx, _lib_rx) = broadcast::channel(10);

    let (mut cryptarchia, block) = test_chain_with_next_block();
    let initial_info = cryptarchia.info();
    let (id, slot) = (block.header().id(), block.header().slot());

    let err = verify_and_process_block(
        &mut cryptarchia,
        block.clone(),
        slot,
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await
    .err()
    .expect("the block write fails");
    assert!(matches!(
        apply_block_api_error(err, id),
        ApiError::Storage { id: failed, .. } if failed == id
    ));
    assert_eq!(cryptarchia.info(), initial_info);

    verify_and_process_block(
        &mut cryptarchia,
        block,
        slot,
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await
    .expect("the storage recovered");
    assert_eq!(cryptarchia.tip(), id);
}

/// A block write that `RocksDB` itself refuses (here a read-only database)
/// fails the apply, leaves the chain and its subscribers untouched, and the
/// same block applies once the database accepts writes again.
#[tokio::test(flavor = "multi_thread")]
async fn failed_block_write_can_be_retried() {
    let db_dir = TempDir::new().unwrap();
    let settings = RocksBackendSettings {
        db_path: db_dir.path().join("db"),
        read_only: false,
        column_family: None,
    };
    drop(RocksBackend::new(settings.clone()).unwrap());
    let read_only = RocksBackend::new(RocksBackendSettings {
        read_only: true,
        ..settings.clone()
    })
    .unwrap();

    let (storage_tx, mut storage_rx) = mpsc::channel(10);
    let storage_svc = tokio::spawn(async move {
        let first = storage_rx.recv().await.unwrap();
        assert!(matches!(first, StorageMsg::StoreBlockData { .. }));
        StorageService::<TestRuntimeServiceId>::handle_storage_message(first, &read_only);
        drop(read_only);

        let writable = RocksBackend::new(settings).unwrap();
        while let Some(msg) = storage_rx.recv().await {
            StorageService::<TestRuntimeServiceId>::handle_storage_message(msg, &writable);
        }
    });

    let (broadcast_tx, _broadcast_rx) = mpsc::channel(10);
    let (time_tx, _time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::<SignedOps<Preverified, StandardMode>>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, mut new_block_rx) = broadcast::channel(10);
    let (lib_tx, mut lib_rx) = broadcast::channel(10);

    let (mut cryptarchia, block) = test_chain_with_next_block();
    let initial_info = cryptarchia.info();
    let (id, slot) = (block.header().id(), block.header().slot());
    let storage = relays.storage();

    let failure = verify_and_process_block(
        &mut cryptarchia,
        block.clone(),
        slot,
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await
    .err()
    .expect("the write to read-only storage must fail");

    assert!(matches!(
        apply_block_api_error(failure, id),
        ApiError::Storage { id: failed, reason } if failed == id && reason.contains("RocksDB error")
    ));
    assert_eq!(cryptarchia.info(), initial_info);
    assert!(new_block_rx.try_recv().is_err());
    assert!(lib_rx.try_recv().is_err());
    assert!(storage.get_block_bytes(&id).await.unwrap().is_none());

    verify_and_process_block(
        &mut cryptarchia,
        block,
        slot,
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await
    .expect("the same block applies once storage accepts writes");

    assert_eq!(cryptarchia.tip(), id);
    assert_eq!(new_block_rx.try_recv().unwrap().block_id, id);
    assert!(storage.get_block_bytes(&id).await.unwrap().is_some());

    drop(relays);
    storage_svc.await.unwrap();
}

/// The nullifier tree reads its store while a block is applied: a failure there
/// is a storage failure, while a nullifier the tree refuses is the block's.
#[test]
fn a_nullifier_store_failure_is_a_storage_error() {
    let id = HeaderId::from([1; 32]);
    let imt_error = |error| Error::Ledger(LedgerError::NoteSet(NoteSetError::Imt(error)));

    let failure = ImtError::Storage(Arc::new(io::Error::other("the disk is gone")));
    assert!(matches!(
        apply_block_api_error(imt_error(failure), id),
        ApiError::Storage { id: failed, .. } if failed == id
    ));
    assert!(matches!(
        apply_block_api_error(imt_error(ImtError::Full), id),
        ApiError::Unexpected(_)
    ));
}

/// An Operation wraps a nullifier store failure in its own error: it is still a
/// storage failure, whichever Operation hit it.
#[test]
fn a_nullifier_store_failure_in_an_operation_is_a_storage_error() {
    use lb_core::mantle::{
        channel::Error as ChannelError,
        notes::NoteNullifier,
        ops::{pow::ClaimPowRewardError, sdp::SdpError, transfer::TransferError},
        transactions::errors::VerificationError,
    };
    use lb_ledger::mantle::{Error as MantleError, sdp::Error as SdpLedgerError};

    let id = HeaderId::from([1; 32]);
    let failure = || {
        NoteSetError::Imt(ImtError::Storage(Arc::new(io::Error::other(
            "the disk is gone",
        ))))
    };
    let nested: [LedgerError<HeaderId>; 6] = [
        MantleError::Transfer(TransferError::NoteSet(failure())).into(),
        MantleError::Sdp(SdpLedgerError::SdpOp(SdpError::NoteSet(failure()))).into(),
        MantleError::ClaimPow(ClaimPowRewardError::NoteSet(failure())).into(),
        MantleError::Channel(ChannelError::NoteSet(failure())).into(),
        VerificationError::TransferVerificationError(TransferError::NoteSet(failure())).into(),
        VerificationError::SDPVerificationError(SdpError::NoteSet(failure())).into(),
    ];
    for err in nested {
        assert!(matches!(
            apply_block_api_error(Error::Ledger(err), id),
            ApiError::Storage { id: failed, .. } if failed == id
        ));
    }

    // A spent input is the block's fault, wrapped or not.
    let spent = NoteSetError::AlreadySpent(NoteNullifier(Fr::from(1u64)));
    assert!(matches!(
        apply_block_api_error(
            Error::Ledger(MantleError::Transfer(TransferError::NoteSet(spent)).into()),
            id
        ),
        ApiError::Unexpected(_)
    ));
}

/// `tx`, carried by a block at `slot`.
const fn tx_in_block<Tx>(tx: Tx, slot: Slot) -> TxInBlock<Tx> {
    TxInBlock { tx, slot }
}

/// A fork switch reports the transactions of every block that entered the
/// canonical chain, and reorgs only the transactions of the displaced blocks
/// that the adopted branch does not carry.
#[tokio::test(flavor = "multi_thread")]
async fn fork_switch_reports_newly_canonical_and_reorged_transactions() {
    // G - b1(tx1, tx3)       (local chain)
    //   \
    //    f1(tx1) - f2(tx2)   (f2 becomes the new tip)
    let (broadcast_tx, _broadcast_rx) = mpsc::channel(10);
    let (storage_tx, storage_rx) = mpsc::channel(10);
    let _storage_svc = spawn_storage_service(storage_rx);
    let (time_tx, _time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::<_>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, _new_block_rx) = broadcast::channel(10);
    let (lib_tx, _lib_rx) = broadcast::channel(10);

    let config = ledger_config(3.try_into().unwrap());
    let genesis_id: HeaderId = [0; 32].into();
    let (secret_key, leader_note) = note();
    let (funding_key_a, funding_note_a) = note();
    let (funding_key_b, funding_note_b) = note();
    let (funding_key_c, funding_note_c) = note();
    let genesis_notes = [leader_note, funding_note_a, funding_note_b, funding_note_c];
    let paths = commitment_paths(&genesis_notes);
    let genesis = Cryptarchia::from_genesis(
        genesis_id,
        LedgerState::from_notes(genesis_notes, &config, &genesis_parameters()),
        single_era(config),
        lb_cryptarchia_engine::State::Online,
    )
    .unwrap();
    let tx1 = burn_tx(&funding_note_a, funding_key_a, &paths[1]);
    let tx2 = burn_tx(&funding_note_b, funding_key_b, &paths[2]);
    let tx3 = burn_tx(&funding_note_c, funding_key_c, &paths[3]);

    // Build the fork on its own view, where each fork block is the tip when
    // its child is built.
    let mut fork_view = genesis.clone();
    let (f1, _) = try_build_block_with_transactions(
        &fork_view,
        genesis_id,
        &leader_note,
        secret_key,
        &paths[0],
        Slot::new(1),
        Uncles::empty(),
        BlockTransactions::try_new(vec![tx1.clone()], u16::MAX).unwrap(),
    )
    .unwrap();
    fork_view
        .try_apply_block(f1.clone(), f1.header().slot())
        .unwrap();
    let (f2, _) = try_build_block_with_transactions(
        &fork_view,
        f1.header().id(),
        &leader_note,
        secret_key,
        &paths[0],
        f1.header().slot().strict_add(1.into()),
        Uncles::empty(),
        BlockTransactions::try_new(vec![tx2.clone()], u16::MAX).unwrap(),
    )
    .unwrap();

    let mut cryptarchia = genesis;
    let (b1, _) = try_build_block_with_transactions(
        &cryptarchia,
        genesis_id,
        &leader_note,
        secret_key,
        &paths[0],
        Slot::new(1),
        Uncles::empty(),
        BlockTransactions::try_new(vec![tx1.clone(), tx3.clone()], u16::MAX).unwrap(),
    )
    .unwrap();

    let mut apply = async |block: Block<SignedOps<Preverified, StandardMode>>| {
        let slot = block.header().slot();
        verify_and_process_block(
            &mut cryptarchia,
            block,
            slot,
            &relays,
            &new_block_tx,
            &lib_tx,
        )
        .await
        .unwrap()
    };

    let (b1_slot, f1_slot, f2_slot) = (b1.header().slot(), f1.header().slot(), f2.header().slot());

    let outcome = apply(b1).await;
    assert_eq!(
        outcome.newly_canonical_txs,
        HashMap::from([(tx1.hash(), b1_slot), (tx3.hash(), b1_slot)])
    );
    assert_eq!(outcome.reorged_txs, vec![]);

    // f1 only ties b1, so the local chain is kept and nothing enters it.
    let outcome = apply(f1).await;
    assert_eq!(outcome.newly_canonical_txs, HashMap::new());
    assert_eq!(outcome.reorged_txs, vec![]);

    // tx1 is carried by both branches, so only tx3 leaves the canonical chain.
    let outcome = apply(f2.clone()).await;
    assert_eq!(
        outcome.newly_canonical_txs,
        HashMap::from([(tx1.hash(), f1_slot), (tx2.hash(), f2_slot)])
    );
    assert_eq!(outcome.reorged_txs, vec![tx_in_block(tx3, b1_slot)]);
    assert_eq!(cryptarchia.tip(), f2.header().id());
}

#[test]
fn ledger_is_not_committed_if_block_contains_invalid_deferred_proof() {
    let config = ledger_config(NonZero::<u32>::new(1).unwrap());
    let (secret_key, note) = note();
    let genesis_id: HeaderId = [0; 32].into();
    let mut cryptarchia = Cryptarchia::from_genesis(
        genesis_id,
        LedgerState::from_notes([note], &config, &genesis_parameters()),
        single_era(config),
        lb_cryptarchia_engine::State::Bootstrapping,
    )
    .unwrap();

    let fake_key = ZkKey::from(Fr::from(42u64));
    assert_ne!(fake_key.to_public_key(), note.public_key);
    let (block, _) = try_build_block_with_transactions(
        &cryptarchia,
        genesis_id,
        &note,
        secret_key,
        &commitment_paths(&[note])[0],
        Slot::new(1),
        Uncles::empty(),
        BlockTransactions::try_new(vec![transfer_tx_with_fake_sig(&note, &fake_key)], u16::MAX)
            .unwrap(),
    )
    .expect("should find a winning slot");

    let block_header = block.header().clone();
    let result = cryptarchia.try_apply_block(block, block_header.slot());
    assert!(matches!(
        result,
        Err(Error::BatchDeferredProofVerification(_))
    ));
    assert!(
        cryptarchia.ledger.state(&block_header.id()).is_none(),
        "ledger state should not be committed"
    );
    assert_eq!(cryptarchia.tip(), genesis_id, "tip should not advance");
}

/// Block Header Validation: a copy of a block failing an Operation proof shares
/// the ID of the genuine block, which stays applicable.
#[test]
fn a_copy_failing_an_operation_proof_leaves_the_genuine_block_applicable() {
    let config = ledger_config(NonZero::<u32>::new(1).unwrap());
    let genesis_id: HeaderId = [0; 32].into();
    let (secret_key, leader_note) = note();
    let (funding_key, funding_note) = note();
    let genesis_notes = [leader_note, funding_note];
    let paths = commitment_paths(&genesis_notes);
    let mut cryptarchia = Cryptarchia::from_genesis(
        genesis_id,
        LedgerState::from_notes(genesis_notes, &config, &genesis_parameters()),
        single_era(config),
        lb_cryptarchia_engine::State::Bootstrapping,
    )
    .unwrap();

    let (block, _) = try_build_block_with_transactions(
        &cryptarchia,
        genesis_id,
        &leader_note,
        secret_key,
        &paths[0],
        Slot::new(1),
        Uncles::empty(),
        BlockTransactions::try_new(
            vec![burn_tx(&funding_note, funding_key, &paths[1])],
            u16::MAX,
        )
        .unwrap(),
    )
    .expect("should find a winning slot");
    let id = block.header().id();
    let slot = block.header().slot();

    let tampered_proof = OpProofs::from([OpProof::ZkTransfer(ZkTransferProof::new(
        CompressedGroth16Proof::from_bytes(&[0u8; 128]),
    ))]);
    let copy: Block<SignedOps<Preverified, StandardMode>> = Block::reconstruct(
        block.header().clone(),
        Uncles::empty(),
        BlockTransactions::try_new(
            vec![
                SignedOps::from_parts(
                    burn_ops(&funding_note, funding_key, &paths[1]),
                    tampered_proof,
                )
                .unwrap()
                .preverify()
                .unwrap(),
            ],
            u16::MAX,
        )
        .unwrap(),
    );
    assert_eq!(copy.header().id(), id);

    let Err(err) = cryptarchia.try_apply_block(copy, slot) else {
        panic!("expected the copy to be rejected");
    };
    assert!(matches!(
        apply_block_api_error(err, id),
        ApiError::InvalidOperationProof(block_id) if block_id == id
    ));
    assert_eq!(cryptarchia.tip(), genesis_id);

    cryptarchia
        .try_apply_block(block, slot)
        .expect("the genuine block must still apply");
    assert_eq!(cryptarchia.tip(), id);
}

/// The length of a channel configuration proof enters the storage fee, and so
/// the reward the block ID covers, so a relayer must not be able to lengthen
/// it. A copy with one genuine signature too many fails as a bad copy, before
/// the reward is compared, and the genuine block stays applicable.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "keep the forged-copy and genuine-block checks in one test"
)]
fn a_copy_with_one_signature_too_many_leaves_the_genuine_block_applicable() {
    let config = ledger_config(NonZero::<u32>::new(1).unwrap());
    let genesis_id: HeaderId = [0; 32].into();
    let (secret_key, leader_note) = note();
    let (create_key, create_note) = note();
    let create_note = Note::new(
        1_000_000_000_000_000,
        create_note.nonce,
        create_note.public_key,
    );
    let (update_key, update_note) = note();
    let update_note = Note::new(
        1_000_000_000_000_000,
        update_note.nonce,
        update_note.public_key,
    );
    let genesis_notes = [leader_note, create_note, update_note];
    let paths = commitment_paths(&genesis_notes);
    let mut cryptarchia = Cryptarchia::from_genesis(
        genesis_id,
        LedgerState::from_notes(genesis_notes, &config, &genesis_parameters()),
        single_era(config),
        lb_cryptarchia_engine::State::Bootstrapping,
    )
    .unwrap();

    // Two keys accredited and a threshold of one, so that a second signature
    // passes every check but the count.
    let channel_keys = [
        Ed25519Key::from_bytes(&[1; 32]),
        Ed25519Key::from_bytes(&[2; 32]),
    ];
    let config_op = |parent| {
        ChannelConfigOp::new(
            ChannelId::from([3; 32]),
            parent,
            [channel_keys[0].public_key(), channel_keys[1].public_key()].into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
        )
        .unwrap()
    };

    let create_op = config_op(MsgId::root());
    let (parent, _) = try_build_block_with_transactions(
        &cryptarchia,
        genesis_id,
        &leader_note,
        secret_key,
        &paths[0],
        Slot::new(1),
        Uncles::empty(),
        BlockTransactions::try_new(
            vec![channel_config_tx(
                &create_note,
                create_key,
                &paths[1],
                create_op.clone(),
                &[],
            )],
            u16::MAX,
        )
        .unwrap(),
    )
    .expect("should find a winning slot");
    let parent_id = parent.header().id();
    let parent_slot = parent.header().slot();
    cryptarchia.try_apply_block(parent, parent_slot).unwrap();

    let update_tx = |signers: &[&Ed25519Key]| {
        channel_config_tx(
            &update_note,
            update_key,
            &paths[2],
            config_op(create_op.id()),
            signers,
        )
    };
    let (block, _) = try_build_block_with_transactions(
        &cryptarchia,
        parent_id,
        &leader_note,
        secret_key,
        &paths[0],
        parent_slot.strict_add(1.into()),
        Uncles::empty(),
        BlockTransactions::try_new(vec![update_tx(&[&channel_keys[0]])], u16::MAX).unwrap(),
    )
    .expect("should find a winning slot");
    let id = block.header().id();
    let slot = block.header().slot();

    let copy: Block<SignedOps<Preverified, StandardMode>> = Block::reconstruct(
        block.header().clone(),
        Uncles::empty(),
        BlockTransactions::try_new(
            vec![update_tx(&[&channel_keys[0], &channel_keys[1]])],
            u16::MAX,
        )
        .unwrap(),
    );
    assert_eq!(copy.header().id(), id);

    let Err(err) = cryptarchia.try_apply_block(copy, slot) else {
        panic!("expected the copy to be rejected");
    };
    assert!(matches!(
        apply_block_api_error(err, id),
        ApiError::InvalidOperationProof(block_id) if block_id == id
    ));
    assert_eq!(cryptarchia.tip(), parent_id);

    cryptarchia
        .try_apply_block(block, slot)
        .expect("the genuine block must still apply");
    assert_eq!(cryptarchia.tip(), id);
}

/// Block Proposal Validation: an unauthenticated proposal is discarded from its
/// header alone, leaving the chain untouched.
#[test]
fn proposal_header_check_classifies_without_touching_the_chain() {
    let config = ledger_config(NonZero::<u32>::new(1).unwrap());
    let genesis_id: HeaderId = [0; 32].into();
    let (secret_key, note) = note();
    let cryptarchia = Cryptarchia::from_genesis(
        genesis_id,
        LedgerState::from_notes([note], &config, &genesis_parameters()),
        single_era(config),
        lb_cryptarchia_engine::State::Bootstrapping,
    )
    .unwrap();
    let (block, _) = try_build_block(
        &cryptarchia,
        genesis_id,
        &note,
        secret_key,
        Slot::new(1),
        Uncles::empty(),
    )
    .expect("should find a winning slot");
    let header = block.header();
    let slot = header.slot();
    let check = |header: &Header, current_slot: Slot| {
        StatelessVerifiedBlockHeader::new(
            header.clone(),
            Uncles::empty(),
            &cryptarchia,
            current_slot,
        )
        .and_then(|header| header.verify(&cryptarchia))
        .map(|_| ())
        .map_err(ApiError::from)
    };

    check(header, slot).expect("the genuine header must pass");
    assert_eq!(cryptarchia.tip(), genesis_id);

    // The `msg` of the proof covers the body root, so this header fails on the
    // proof alone: its parent and slot are those of the genuine one.
    let forged = Header::new(
        genesis_id,
        ContentId::from([1; 32]),
        slot,
        header.schedule_fingerprint(),
        header.leader_proof().clone(),
    );
    assert!(matches!(
        check(&forged, slot),
        Err(ApiError::InvalidLeaderProof)
    ));

    let unknown_parent: HeaderId = [1; 32].into();
    let orphan = Header::new(
        unknown_parent,
        *header.body_root(),
        slot,
        header.schedule_fingerprint(),
        header.leader_proof().clone(),
    );
    assert!(matches!(
        check(&orphan, slot),
        Err(ApiError::ParentMissing { parent, .. }) if parent == unknown_parent
    ));

    // The forged header reaches this error only if the wallclock check runs
    // before the proof.
    assert!(matches!(
        check(&forged, Slot::genesis()),
        Err(ApiError::FutureBlock { block_slot, current_slot })
            if block_slot == slot && current_slot == Slot::genesis()
    ));
}

/// Verifies `block` at `current_slot`, as a block from the network is, and
/// processes it.
/// While bootstrapping, a ledger state below the base candidate of every tip
/// is removed from memory, and it is rebuilt from stored blocks when a fork
/// needs it.
#[tokio::test(flavor = "multi_thread")]
async fn ledger_state_below_the_base_candidate_is_rebuilt_for_a_fork() {
    // k=1, and `W = 1` at `f = 1/10`: a window of 10 slots. Each block lies
    // more than 10 slots after its parent, so the base candidate of a tip is
    // the parent of its LIB candidate.
    // G(LIB) - b1 - b2 - b3 - b4 - b5 - b6
    //                \
    //                 f3
    let (broadcast_tx, _broadcast_rx) = mpsc::channel(10);
    let (storage_tx, storage_rx) = mpsc::channel(10);
    let _storage_svc = spawn_storage_service(storage_rx);
    let (time_tx, _time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::<_>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, _new_block_rx) = broadcast::channel(10);
    let (lib_tx, _lib_rx) = broadcast::channel(10);

    let config = ledger_config_with_uncles(NonZero::<u32>::MIN, 1, 4);
    let genesis_id: HeaderId = [0; 32].into();
    let (secret_key, note) = note();
    let mut cryptarchia = Cryptarchia::from_genesis(
        genesis_id,
        LedgerState::from_notes([note], &config, &genesis_parameters()),
        single_era(config),
        lb_cryptarchia_engine::State::Bootstrapping,
    )
    .unwrap();
    let past_the_window = |slot: Slot| slot.strict_add(11.into());

    let mut chain = vec![cryptarchia.clone()];
    for _ in 0..5 {
        let tip = cryptarchia.tip_branch();
        let (block, _) = try_build_block(
            &cryptarchia,
            tip.id(),
            &note,
            secret_key,
            past_the_window(tip.slot()),
            Uncles::empty(),
        )
        .unwrap();
        apply_block(&mut cryptarchia, block, &relays, &new_block_tx, &lib_tx).await;
        chain.push(cryptarchia.clone());
    }
    let [b1, b2, b3, b4, b5] = [1, 2, 3, 4, 5].map(|i| chain[i].tip());
    let has_state = |cryptarchia: &Cryptarchia, block| cryptarchia.ledger.state(block).is_some();

    assert!(has_state(&cryptarchia, &genesis_id), "the base");
    assert!(!has_state(&cryptarchia, &b1));
    assert!(!has_state(&cryptarchia, &b2));
    assert!(has_state(&cryptarchia, &b3));
    assert!(has_state(&cryptarchia, &b4));
    assert!(has_state(&cryptarchia, &b5));

    // Replaying b1 and b2 keeps both: b1 is the LIB candidate of b2, and
    // genesis its base candidate.
    let storage = relays.storage().clone();
    let cryptarchia = tokio::task::spawn_blocking(move || {
        let mut cryptarchia = cryptarchia;
        restore_ledger_state(&mut cryptarchia, b2, &storage, &Handle::current()).unwrap();
        cryptarchia
    })
    .await
    .unwrap();
    let mut cryptarchia = cryptarchia;
    assert_eq!(cryptarchia.ledger.state(&b2), chain[2].ledger.state(&b2));
    assert_eq!(cryptarchia.ledger.state(&b1), chain[1].ledger.state(&b1));

    let (f3, _) = try_build_block(
        &chain[2],
        b2,
        &note,
        secret_key,
        past_the_window(cryptarchia.tip_branch().slot()),
        Uncles::empty(),
    )
    .unwrap();
    let (f3_id, f3_slot) = (f3.header().id(), f3.header().slot());
    apply_block(&mut cryptarchia, f3, &relays, &new_block_tx, &lib_tx).await;
    assert!(has_state(&cryptarchia, &f3_id));
    assert!(has_state(&cryptarchia, &b2));
    assert!(has_state(&cryptarchia, &b1));

    // Extending the other branch keeps the states of the fork, and drops b3,
    // below the base candidate of b6.
    let (b6, _) = try_build_block(
        &cryptarchia,
        b5,
        &note,
        secret_key,
        past_the_window(f3_slot),
        Uncles::empty(),
    )
    .unwrap();
    apply_block(&mut cryptarchia, b6, &relays, &new_block_tx, &lib_tx).await;
    assert!(has_state(&cryptarchia, &b5));
    assert!(has_state(&cryptarchia, &b4));
    assert!(!has_state(&cryptarchia, &b3));
    assert!(has_state(&cryptarchia, &f3_id));
    assert!(has_state(&cryptarchia, &b2));
    assert!(has_state(&cryptarchia, &b1));
}

async fn verify_and_process_block(
    cryptarchia: &mut Cryptarchia,
    block: Block<SignedOps<Preverified, StandardMode>>,
    current_slot: Slot,
    relays: &CryptarchiaConsensusRelays<SignedOps<Preverified, StandardMode>>,
    new_block_tx: &broadcast::Sender<crate::ProcessedBlockEvent>,
    lib_tx: &broadcast::Sender<crate::LibUpdate>,
) -> Result<crate::service::ProcessBlockOutcome<SignedOps<Preverified, StandardMode>>, Error> {
    let block = cryptarchia.verify_block(block, current_slot)?;
    process_block(cryptarchia, block, relays, new_block_tx, lib_tx).await
}

/// Applies `block` at its own slot.
async fn apply_block(
    cryptarchia: &mut Cryptarchia,
    block: Block<SignedOps<Preverified, StandardMode>>,
    relays: &CryptarchiaConsensusRelays<SignedOps<Preverified, StandardMode>>,
    new_block_tx: &broadcast::Sender<crate::ProcessedBlockEvent>,
    lib_tx: &broadcast::Sender<crate::LibUpdate>,
) {
    let slot = block.header().slot();
    verify_and_process_block(cryptarchia, block, slot, relays, new_block_tx, lib_tx)
        .await
        .unwrap();
}

/// Creates a transfer tx with a fake sig.
fn transfer_tx_with_fake_sig(
    note: &Note,
    fake_key: &ZkKey,
) -> SignedOps<Preverified, StandardMode> {
    let mut output_note = Note::new(1, Fr::ZERO, fake_key.to_public_key());
    let gas_context = OpsGasContext::from_channels(
        &Channels::new(),
        GasPrices::new(1_000_000_000, 1_000_000_000),
        ledger_config(NonZero::new(1).unwrap()).gas_profile,
    );
    let fees = transfer_tx(note, output_note, fake_key, 0)
        .op_refs()
        .total_gas_cost(&gas_context)
        .unwrap();
    output_note.value = note.value - fees.into_inner();

    transfer_tx(note, output_note, fake_key, fees.into_inner())
        .preverify()
        .expect("a fake signature is only caught by the stateful checks")
}

/// The fork digest the transactions of these tests carry.
const FORK_DIGEST: ForkDigest = ForkDigest::new([0x11; 32]);

/// The schedule fingerprint the blocks of these tests carry: that of
/// [`FORK_DIGEST`].
pub const SCHEDULE_FINGERPRINT: ForkFingerprint = FORK_DIGEST.fingerprint();

/// The Operation spending `note` with no outputs.
fn burn_op(note: &Note, secret_key: Fr, path: &MerklePath) -> Op {
    Op::Transfer(TransferOp::new(
        [derive_note_nullifier(
            &note.commitment(),
            &ZkKey::new(secret_key).nullifier_key(),
        )]
        .into(),
        OutputCommitments::default(),
        path.root::<ZkHasher>(note.commitment().0),
        note.value,
    ))
}

/// The Operations of a tx spending `note` with no outputs.
fn burn_ops(note: &Note, secret_key: Fr, path: &MerklePath) -> Ops {
    Ops::new(FORK_DIGEST, [burn_op(note, secret_key, path)])
}

/// Creates a tx spending `note` to pay for `config_op`, signed by `signers`
/// with the channel key indexes of their positions.
fn channel_config_tx(
    note: &Note,
    secret_key: Fr,
    path: &MerklePath,
    config_op: ChannelConfigOp,
    signers: &[&Ed25519Key],
) -> SignedOps<Preverified, StandardMode> {
    let ops = Ops::new(
        FORK_DIGEST,
        [
            burn_op(note, secret_key, path),
            Op::ChannelConfig(config_op),
        ],
    );
    let tx_hash = ops.hash();
    let signatures = IndexedSignatures::try_from_iter(
        (0..)
            .zip(signers)
            .map(|(index, key)| (index, key.sign_payload(tx_hash.as_signing_bytes()))),
    )
    .unwrap();
    let op_proofs = OpProofs::from([
        OpProof::ZkTransfer(ZkTransferProof::new(prove_transfer(
            &[(*note, secret_key, path.clone())],
            &[],
            path.root::<ZkHasher>(note.commitment().0),
            tx_hash.to_fr(),
        ))),
        OpProof::ChannelMultiSigProof(ChannelMultiSigProof::new(signatures)),
    ]);
    SignedOps::from_parts(ops, op_proofs)
        .unwrap()
        .preverify()
        .unwrap()
}

/// Creates a tx spending `note` with no outputs, so its whole value pays the
/// fee.
fn burn_tx(note: &Note, secret_key: Fr, path: &MerklePath) -> SignedOps<Preverified, StandardMode> {
    let root = path.root::<ZkHasher>(note.commitment().0);
    let ops = burn_ops(note, secret_key, path);
    let op_proofs = OpProofs::from([OpProof::ZkTransfer(ZkTransferProof::new(prove_transfer(
        &[(*note, secret_key, path.clone())],
        &[],
        root,
        ops.hash().to_fr(),
    )))]);
    SignedOps::from_parts(ops, op_proofs)
        .unwrap()
        .preverify()
        .unwrap()
}

// Spends the note of a one note genesis by the nullifier `key` derives, with a
// zero proof: `key` cannot prove the spend, only the deferred proof check
// catches it.
fn transfer_tx(
    note: &Note,
    output_note: Note,
    key: &ZkKey,
    excess_value: Value,
) -> SignedOps<Unverified, StandardMode> {
    let transfer_op = TransferOp::new(
        [derive_note_nullifier(
            &note.commitment(),
            &key.nullifier_key(),
        )]
        .into(),
        [output_note.commitment()].into(),
        commitment_paths(std::slice::from_ref(note))[0].root::<ZkHasher>(note.commitment().0),
        excess_value,
    );
    let ops = Ops::new(FORK_DIGEST, [Op::Transfer(transfer_op)]);
    let op_proofs = OpProofs::from([OpProof::ZkTransfer(ZkTransferProof::new(
        CompressedGroth16Proof::from_bytes(&[0u8; 128]),
    ))]);
    SignedOps::from_parts(ops, op_proofs).expect("")
}

fn test_chain_with_next_block() -> (Cryptarchia, Block<SignedOps<Preverified, StandardMode>>) {
    let k = 3.try_into().unwrap();
    let config = ledger_config(k);
    let genesis_id = [0; 32].into();
    let (secret_key, note) = note();
    let cryptarchia = Cryptarchia::from_genesis(
        genesis_id,
        LedgerState::from_notes([note], &config, &genesis_parameters()),
        single_era(config),
        lb_cryptarchia_engine::State::Online,
    )
    .unwrap();
    let (block, _) = try_build_block(
        &cryptarchia,
        cryptarchia.tip(),
        &note,
        secret_key,
        Slot::new(1),
        Uncles::empty(),
    )
    .unwrap();

    (cryptarchia, block)
}

/// A reward config with claiming disabled, standing in for a real deployment
/// config in tests.
fn disabled_reward_config() -> RewardPoWConfig {
    RewardPoWConfig::new(
        ModulusShift::new::<26>(),
        EmaSmoothing::new(9, core::num::NonZeroU64::new(10).unwrap()).unwrap(),
        core::num::NonZeroU64::new(100).unwrap(),
        0,
        core::num::NonZeroU64::MIN,
        PowFeeShare::new(0, core::num::NonZeroU64::MIN).unwrap(),
        core::num::NonZeroU64::new(100).unwrap(),
    )
    .unwrap()
}

/// `genesis` from genesis, then each config of `after_genesis` from the epoch
/// it is paired with.
#[must_use]
pub fn schedule(
    genesis: lb_ledger::Config,
    after_genesis: impl IntoIterator<Item = (u32, lb_ledger::Config)>,
) -> Arc<EraScheduledConfig> {
    let timing = |config: &lb_ledger::Config| EraTiming {
        slot_duration: std::time::Duration::from_secs(1),
        epoch_length: EpochLength::epoch_length(config),
    };
    let after_genesis = after_genesis.into_iter().collect::<Vec<_>>();
    let timings_after_genesis =
        EraEntriesAfterGenesis::try_from_iter(after_genesis.iter().map(|(first_epoch, config)| {
            (
                NonZero::new(*first_epoch).expect("an era after genesis starts after epoch 0"),
                timing(config),
            )
        }))
        .expect("each epoch starts one era at most");
    let configs = std::iter::once(genesis)
        .chain(after_genesis.into_iter().map(|(_, config)| config))
        .collect::<Vec<_>>();
    Arc::new(
        EraSchedule::new(
            time::OffsetDateTime::UNIX_EPOCH,
            timing(&configs[0]),
            timings_after_genesis,
        )
        .expect("the eras resolve")
        .map(|era| configs[usize::from(era.era.into_inner())].clone()),
    )
}

/// `config` as the only era, from genesis.
#[must_use]
pub fn single_era(config: lb_ledger::Config) -> Arc<EraScheduledConfig> {
    schedule(config, [])
}

/// The slot timing of `eras`, in 1-second slots as [`schedule`] has them.
#[must_use]
pub fn slot_timing(eras: &EraScheduledConfig) -> EraTimingSchedule {
    eras.map(|era| EraTiming {
        slot_duration: std::time::Duration::from_secs(1),
        epoch_length: EpochLength::epoch_length(era.parameters),
    })
}

/// A stored record of a node under the Bootstrap rule.
#[must_use]
pub const fn bootstrapping_record() -> LastEngineState {
    LastEngineState {
        state: lb_cryptarchia_engine::State::Bootstrapping,
        switched_to_online_at: None,
    }
}

/// `config` as the consensus config of the only era, from genesis.
#[must_use]
pub fn single_consensus_era(
    config: lb_cryptarchia_engine::Config,
) -> Arc<EraSchedule<lb_cryptarchia_engine::Config>> {
    let timing = EraTiming {
        slot_duration: std::time::Duration::from_secs(1),
        epoch_length: NonZero::<u64>::MIN,
    };
    Arc::new(
        EraSchedule::new(
            time::OffsetDateTime::UNIX_EPOCH,
            timing,
            EraEntriesAfterGenesis::empty(),
        )
        .expect("a single era resolves")
        .map(move |_| config.clone()),
    )
}

#[must_use]
pub fn ledger_config(security_param: NonZero<u32>) -> lb_ledger::Config {
    ledger_config_with_uncles(security_param, 12, 4)
}

/// [`ledger_config`], with blocks carrying at most `max_uncles` uncles.
#[must_use]
pub fn ledger_config_with_max_uncles(
    security_param: NonZero<u32>,
    max_uncles: u8,
) -> lb_ledger::Config {
    ledger_config_with_uncles(security_param, 12, max_uncles)
}

/// The costs of the deployments' current gas profile.
/// The supply cap of a test chain, that of the deployments.
pub const MAX_SUPPLY: Value = 10_000_000_000_000_000_000;

/// The genesis parameters of a test chain: the supply cap and the genesis gas
/// prices of the deployments.
pub fn genesis_parameters() -> GenesisParameters {
    GenesisParameters {
        chain_id: "test".to_owned().try_into().unwrap(),
        start_time: GenesisTime::new(0),
        epoch_nonce: Fr::ZERO,
        max_supply: MAX_SUPPLY,
        pow_reward_pool: 0,
        rewards_reserve: 1_000_000_000_000_000_000,
        storage_gas_price: NonZero::new(1_000_000_000).unwrap(),
        execution_gas_price: NonZero::new(1_000_000_000).unwrap(),
    }
}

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

/// [`ledger_config`] with `W`, the uncle reference window in blocks, and
/// blocks carrying at most `max_uncles` uncles.
fn ledger_config_with_uncles(
    security_param: NonZero<u32>,
    uncle_reference_window_in_block: u32,
    max_uncles: u8,
) -> lb_ledger::Config {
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
        security_param,
        lb_cryptarchia_engine::SlotActivationCoeff::new(1, 10.try_into().unwrap()).unwrap(),
        NonZero::<u64>::from(security_param),
        security_param.get().into(),
        PositiveU32Ratio::ONE,
        NonZero::new(uncle_reference_window_in_block).expect("W is at least 1"),
        max_uncles,
    )
    .unwrap();
    let epoch_length = epoch_config.epoch_length(
        consensus_config.security_param(),
        consensus_config.slot_activation_coeff(),
    );

    lb_ledger::Config {
        epoch_config,
        consensus_config,
        sdp_config: lb_ledger::mantle::sdp::Config {
            service_params: Arc::new(service_params),
            service_rewards_params: ServiceRewardsParameters {
                blend: rewards::blend::RewardsParameters {
                    rounds_per_epoch: RoundCount::new(epoch_length),
                    message_frequency_per_round: PositiveU32Ratio::new(1, NonZeroU32::MIN).unwrap(),
                    cover_replication_factor: 0,
                    num_blend_layers: 3.try_into().unwrap(),
                    minimum_network_size: 1.try_into().unwrap(),
                    data_message_quotas: lb_core::blend::DataMessageQuotas::new(
                        3.try_into().unwrap(),
                        0,
                    )
                    .unwrap(),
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
            fee_adjustment_rate: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
            ema_smoothing_factor: ProperU32Fraction::new(9, 10.try_into().unwrap()).unwrap(),
        },
        storage_market: lb_ledger::config::StorageMarketConfig {
            max_adjustment_factor: ProperU32Fraction::new(1, 8.try_into().unwrap()).unwrap(),
            ema_smoothing_factor: ProperU32Fraction::new(1, 2.try_into().unwrap()).unwrap(),
        },
        block_rewards: lb_ledger::config::BlockRewardsConfig::new(
            lb_ledger::config::BlockRewardsParameters {
                max_emission_rate: ProperU32Fraction::new(1, 100.try_into().unwrap()).unwrap(),
                min_emission_rate: NonNegativeU32Ratio::new(0, 1.try_into().unwrap()),
                stake_target: ProperU32Fraction::new(3, 10.try_into().unwrap()).unwrap(),
                pooled_fees_target: NonNegativeU32Ratio::new(1, 1.try_into().unwrap()),
                stake_deviation_weight: NonNegativeU32Ratio::new(1, 4.try_into().unwrap()),
                pooled_fees_weight: NonNegativeU32Ratio::new(1, 1.try_into().unwrap()),
                pooled_fees_window: 120.try_into().unwrap(),
                blend_share: ProperU32Fraction::new(6, 10.try_into().unwrap()).unwrap(),
            },
            10_000_000_000_000_000_000,
            1.try_into().unwrap(),
            ProperU32Fraction::new(1, 30.try_into().unwrap()).unwrap(),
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
            reward: disabled_reward_config(),
        },
        accepted_fork_digests: AcceptedForkDigests::new(vec![ForkDigest::new([0x11; 32])]),
    }
}

/// A proof of leadership verifies from the header alone, so a block overstating
/// its reward passes it, and fails once its transactions have run. The error is
/// not one of a bad copy: the block ID covers the value and the transactions.
#[test]
fn a_block_overstating_its_reward_is_condemned_after_a_valid_proof() {
    let (secret_key, note) = note();
    let genesis_id = GENESIS_ID.into();
    let mut cryptarchia =
        genesis_cryptarchia_on(note, single_era(ledger_config(3.try_into().unwrap())));
    let (_, aged_path) = CommitmentMmr::new()
        .push_with_paths(note.commitment(), &mut [])
        .unwrap();
    let (block, _) = build_block_paying(
        &cryptarchia,
        genesis_id,
        &note,
        secret_key,
        &|_| aged_path.clone(),
        Slot::new(1),
        SCHEDULE_FINGERPRINT,
        Uncles::empty(),
        BlockTransactions::empty(),
        1,
    )
    .expect("should find a winning slot");
    let (id, slot) = (block.header().id(), block.header().slot());

    StatelessVerifiedBlockHeader::new(
        block.header().clone(),
        block.uncles().clone(),
        &cryptarchia,
        slot,
    )
    .and_then(|header| header.verify(&cryptarchia))
    .expect("the proof holds for the value the header carries");
    let err = cryptarchia.try_apply_block(block, slot).err().unwrap();
    assert!(matches!(
        err,
        Error::Ledger(LedgerError::WrongRewardValue { .. })
    ));
    assert!(matches!(
        apply_block_api_error(err, id),
        ApiError::Unexpected(_)
    ));
}

/// Builds a block with no trasaction by grinding through slots
pub fn try_build_block(
    cryptarchia: &Cryptarchia,
    parent: HeaderId,
    note: &Note,
    secret_key: Fr,
    start_slot: Slot,
    uncles: Uncles,
    // The reward key of the block is returned with it: its header does not show it.
) -> Option<(Block<SignedOps<Preverified, StandardMode>>, ZkPublicKey)> {
    // The aged path of the note of a one note genesis.
    let (_, aged_path) = CommitmentMmr::new()
        .push_with_paths(note.commitment(), &mut [])
        .unwrap();
    try_build_block_with_transactions(
        cryptarchia,
        parent,
        note,
        secret_key,
        &aged_path,
        start_slot,
        uncles,
        BlockTransactions::empty(),
    )
}

/// Builds a block carrying `transactions` by grinding through slots
#[expect(clippy::too_many_arguments, reason = "a test helper")]
pub fn try_build_block_with_transactions(
    cryptarchia: &Cryptarchia,
    parent: HeaderId,
    note: &Note,
    secret_key: Fr,
    aged_path: &MerklePath,
    start_slot: Slot,
    uncles: Uncles,
    transactions: BlockTransactions<SignedOps<Preverified, StandardMode>>,
    // The reward key of the block is returned with it: its header does not show it.
) -> Option<(Block<SignedOps<Preverified, StandardMode>>, ZkPublicKey)> {
    build_block_paying(
        cryptarchia,
        parent,
        note,
        secret_key,
        &|_| aged_path.clone(),
        start_slot,
        SCHEDULE_FINGERPRINT,
        uncles,
        transactions,
        0,
    )
}

// The reward of the block, or 0 for a block the test wants invalid before that.
fn computed_reward_value(
    cryptarchia: &Cryptarchia,
    parent: HeaderId,
    slot: Slot,
    uncles: &Uncles,
    transactions: &BlockTransactions<SignedOps<Preverified, StandardMode>>,
) -> Value {
    let eras = cryptarchia.ledger.era_schedule();
    cryptarchia
        .ledger
        .state(&parent)
        .expect("the parent of the block is applied")
        .clone()
        .try_apply_proposal_header::<HeaderId>(slot, &uncles.slots(), eras)
        .and_then(|(state, _)| {
            state.try_apply_block_transactions::<_, HeaderId>(eras, transactions.iter().cloned())
        })
        .and_then(|(state, gas_and_fees, _, _)| state.leader_reward(&gas_and_fees, eras))
        .unwrap_or(0)
}

/// Builds a block reporting `schedule_fingerprint` whose header overstates its
/// reward by `excess_reward`.
#[expect(clippy::too_many_arguments, reason = "a test helper")]
fn build_block_paying(
    cryptarchia: &Cryptarchia,
    parent: HeaderId,
    note: &Note,
    secret_key: Fr,
    aged_path: &dyn Fn(Epoch) -> MerklePath,
    start_slot: Slot,
    schedule_fingerprint: ForkFingerprint,
    uncles: Uncles,
    transactions: BlockTransactions<SignedOps<Preverified, StandardMode>>,
    excess_reward: Value,
) -> Option<(Block<SignedOps<Preverified, StandardMode>>, ZkPublicKey)> {
    let start_slot: u64 = start_slot.into();
    let nullifier_key = ZkKey::new(secret_key).nullifier_key();
    let nullifier = derive_note_nullifier(&note.commitment(), &nullifier_key);
    // The proof verifies against the state of `parent`, as the header does.
    let parent_state = cryptarchia
        .ledger
        .state(&parent)
        .expect("the parent of the block is applied");
    for slot in start_slot..=(start_slot + 1000) {
        let epoch_state = parent_state
            .epoch_state_for_slot::<HeaderId>(slot.into(), cryptarchia.ledger.era_schedule())
            .unwrap();
        let public_inputs = LeaderPublic::new(
            epoch_state.eligible_root(),
            parent_state.latest_note_sets().eligible_root(),
            epoch_state.nonce,
            slot,
            epoch_state.lottery_0,
            epoch_state.lottery_1,
        );

        if !check_winning(note, public_inputs, nullifier_key, nullifier_key) {
            continue;
        }

        // A fresh reward note, so that two forks won at one slot get distinct
        // reward commitments, and so distinct IDs.
        let reward_key = ZkPublicKey::new(Fr::from(rand::rng().next_u64()));
        let reward = Note::new(
            computed_reward_value(cryptarchia, parent, slot.into(), &uncles, &transactions)
                + excess_reward,
            Fr::from(rand::rng().next_u64()),
            reward_key,
        );
        let aged_path = aged_path(
            cryptarchia
                .ledger
                .era_schedule()
                .epoch_for_slot(slot.into()),
        );
        let mut wallet = pol_wallet_inputs(
            note,
            NoteSetIndex::Ledger,
            &nullifier,
            &aged_path,
            &epoch_state.note_sets,
            parent_state.latest_note_sets(),
        )
        .unwrap();
        wallet.nullifier_key = nullifier_key;
        wallet.staking_secret_key = nullifier_key;
        wallet.reward_public_key = *reward.public_key.as_fr();
        wallet.reward_nonce = reward.nonce;
        // The block ID covers the entropy contribution, set before proving.
        let unbound = LeaderPrivate::new(public_inputs, wallet, Fr::ZERO, reward.value);
        let id = block_id(
            &parent,
            slot.into(),
            schedule_fingerprint,
            &body_root(&uncles, transactions.as_slice()),
            &reward.commitment(),
            reward.value,
            &unbound.entropy_contribution(),
        );
        let proof = Groth16LeaderProof::prove(unbound.with_msg(pol_msg(&id))).unwrap();

        let block = Block::create(
            parent,
            slot.into(),
            schedule_fingerprint,
            uncles,
            proof,
            transactions,
            config_for_slot(cryptarchia.ledger.era_schedule(), slot.into()).max_transactions_size,
        )
        .unwrap();
        return Some((block, reward_key));
    }

    None
}

/// The wallet of the leader of a chain whose genesis holds its one note. It
/// follows the note sets of each block applied, so that a block is proven with
/// the path of the note in the aged ledger set of the block's epoch.
pub struct LeaderWallet {
    note: Note,
    secret_key: Fr,
    known: KnownNotes,
    states: HashMap<HeaderId, WalletState>,
}

impl LeaderWallet {
    #[must_use]
    pub fn new(note: Note, secret_key: Fr) -> Self {
        let nullifier =
            derive_note_nullifier(&note.commitment(), &ZkKey::new(secret_key).nullifier_key());
        let known = KnownNotes::new_sync().insert(
            note.commitment(),
            KnownNote {
                note,
                note_set: NoteSetIndex::Ledger,
                nullifier,
            },
        );
        let genesis = WalletState::from_genesis(&known, &[note], &[], Epoch::new(0)).unwrap();
        Self {
            note,
            secret_key,
            known,
            states: HashMap::from([(GENESIS_ID.into(), genesis)]),
        }
    }

    /// Follows `block`, which `cryptarchia` applied with `events`.
    pub fn apply(
        &mut self,
        cryptarchia: &Cryptarchia,
        block: &Block<SignedOps<Preverified, StandardMode>>,
        events: &Events,
    ) {
        let epoch = cryptarchia
            .ledger
            .era_schedule()
            .epoch_for_slot(block.header().slot());
        let state = self.states[&block.header().parent()]
            .apply_block(&self.known, &WalletBlock::from_block(block, epoch, events))
            .unwrap();
        self.states.insert(block.header().id(), state);
    }

    /// [`try_build_block`] on `parent`, a block the wallet follows.
    pub fn try_build_block(
        &self,
        cryptarchia: &Cryptarchia,
        parent: HeaderId,
        start_slot: Slot,
        uncles: Uncles,
    ) -> Option<(Block<SignedOps<Preverified, StandardMode>>, ZkPublicKey)> {
        let state = &self.states[&parent];
        build_block_paying(
            cryptarchia,
            parent,
            &self.note,
            self.secret_key,
            &|epoch| self.aged_path(state, epoch),
            start_slot,
            SCHEDULE_FINGERPRINT,
            uncles,
            BlockTransactions::empty(),
            0,
        )
    }

    // The path of the note in the aged ledger set of a block of `epoch` on
    // top of `state`.
    fn aged_path(&self, state: &WalletState, epoch: Epoch) -> MerklePath {
        state
            .aged_notes_at(epoch)
            .unwrap()
            .into_iter()
            .find_map(|(owned, path)| (owned.note == self.note).then_some(path))
            .expect("the note is unspent")
    }
}

/// A block of the third epoch, whose aged ledger set holds the reward notes of
/// earlier blocks, is proven with the path of its leader's note in that set.
#[test]
fn a_block_of_the_third_epoch_is_proven_against_its_aged_ledger_set() {
    let (secret_key, note) = note_with_key(Fr::from(1u64));
    let mut cryptarchia =
        genesis_cryptarchia_on(note, single_era(ledger_config(1.try_into().unwrap())));
    let mut wallet = LeaderWallet::new(note, secret_key);
    let third_epoch = Epoch::new(2);
    loop {
        let tip = cryptarchia.tip_branch();
        let (block, _) = wallet
            .try_build_block(
                &cryptarchia,
                tip.id(),
                tip.slot().strict_add(1.into()),
                Uncles::empty(),
            )
            .expect("should find a winning slot");
        let (_, _, events) = cryptarchia
            .try_apply_block(block.clone(), block.header().slot())
            .unwrap();
        wallet.apply(&cryptarchia, &block, &events);
        let epoch = cryptarchia
            .ledger
            .era_schedule()
            .epoch_for_slot(block.header().slot());
        if epoch >= third_epoch {
            break;
        }
    }
}

/// A chain `G --- B1` with a fork block `U1` also extending `G`, at the
/// same slot as `B1`.
#[expect(clippy::type_complexity, reason = "a test helper")]
pub fn chain_with_fork() -> (
    Cryptarchia,
    Block<SignedOps<Preverified, StandardMode>>,
    Block<SignedOps<Preverified, StandardMode>>,
    ZkPublicKey,
    Fr,
    Note,
) {
    chain_with_fork_on(single_era(ledger_config(3.try_into().unwrap())))
}

/// The chain of [`chain_with_fork`], over the eras of `era_schedule`.
#[expect(clippy::type_complexity, reason = "a test helper")]
pub fn chain_with_fork_on(
    era_schedule: Arc<EraScheduledConfig>,
) -> (
    Cryptarchia,
    Block<SignedOps<Preverified, StandardMode>>,
    Block<SignedOps<Preverified, StandardMode>>,
    ZkPublicKey,
    Fr,
    Note,
) {
    let genesis_id = GENESIS_ID.into();
    let (secret_key, note) = note_with_key(Fr::from(1u64));
    let mut cryptarchia = genesis_cryptarchia_on(note, era_schedule);

    // Both extend the genesis, and the same key wins the same slot, so the
    // two blocks differ only in their (randomly generated) reward commitments.
    let (u1, u1_key) = try_build_block(
        &cryptarchia,
        genesis_id,
        &note,
        secret_key,
        Slot::new(1),
        Uncles::empty(),
    )
    .unwrap();
    let (b1, _) = try_build_block(
        &cryptarchia,
        genesis_id,
        &note,
        secret_key,
        Slot::new(1),
        Uncles::empty(),
    )
    .unwrap();
    let b1_header_slot = b1.header().slot();
    cryptarchia
        .try_apply_block(b1.clone(), b1_header_slot)
        .unwrap();

    (cryptarchia, b1, u1, u1_key, secret_key, note)
}

pub const GENESIS_ID: [u8; 32] = [0; 32];

/// A chain with only the genesis block, holding `note`.
/// Finalizes the nullifier store of `stored` at `lib`, a child of genesis,
/// with its LIB state, as the pruning making it the LIB does.
fn write_lib_state_at(stored: &Cryptarchia, lib: &Block<SignedOps<Preverified, StandardMode>>) {
    let header = lib.header();
    lb_ledger::Ledger::new_with_lib_state(
        header.id(),
        stored.ledger.state(&header.id()).unwrap().clone(),
        Arc::clone(stored.ledger.era_schedule()),
        &LibInfo {
            parent: header.parent(),
            slot: header.slot(),
            length: 1,
            uncles: Vec::new(),
        },
    )
    .unwrap();
}

pub fn genesis_cryptarchia(note: Note) -> Cryptarchia {
    genesis_cryptarchia_on(note, single_era(ledger_config(3.try_into().unwrap())))
}

/// [`genesis_cryptarchia`], over the eras of `era_schedule`.
pub fn genesis_cryptarchia_on(note: Note, era_schedule: Arc<EraScheduledConfig>) -> Cryptarchia {
    let genesis_config = era_schedule.genesis().parameters.clone();
    Cryptarchia::from_genesis(
        GENESIS_ID.into(),
        LedgerState::from_notes([note], &genesis_config, &genesis_parameters()),
        era_schedule,
        lb_cryptarchia_engine::State::Bootstrapping,
    )
    .unwrap()
}

/// A genesis block distributing the value of each of `notes` to its key and
/// what the supply rule of Mantle Ledger Initialization leaves to another one.
pub fn genesis_block_with(notes: &[Note]) -> GenesisBlock {
    let distributed = notes.iter().map(|note| note.value).sum::<u64>();
    GenesisBlockBuilder::new()
        .try_add_notes(
            notes
                .iter()
                .map(|note| GenesisAllocation {
                    value: note.value,
                    public_key: note.public_key,
                })
                .chain([GenesisAllocation {
                    value: genesis_stake_supply(
                        MAX_SUPPLY,
                        genesis_parameters().pow_reward_pool,
                        genesis_parameters().rewards_reserve,
                    )
                    .unwrap()
                        - distributed,
                    public_key: ZkPublicKey::new(Fr::from(1u64)),
                }]),
        )
        .unwrap()
        .set_inscription(InscriptionOp {
            channel_id: GENESIS_CHANNEL_ID,
            inscription: Inscription::new_unchecked(
                GenesisParameters {
                    chain_id: "test-chain".to_owned().try_into().unwrap(),
                    ..genesis_parameters()
                }
                .encode_to_vec(),
            ),
            parent: MsgId::root(),
            signer: UnverifiedEd25519PublicKey::from_bytes(&[0; 32]).unwrap(),
            mini_blocks: MiniBlocks::default(),
        })
        .build()
        .unwrap()
}

/// The paths of `notes` in a commitment MMR holding them, in order.
pub fn commitment_paths(notes: &[Note]) -> Vec<MerklePath> {
    let mut mmr = CommitmentMmr::new();
    let mut paths = Vec::new();
    for note in notes {
        let (next, path) = mmr.push_with_paths(note.commitment(), &mut paths).unwrap();
        mmr = next;
        paths.push(path);
    }
    paths
}

pub fn uncle_entry(block: &Block<SignedOps<Preverified, StandardMode>>) -> UncleReference {
    UncleReference::new(block.header().id(), block.header().slot())
}

// A note under a random secret key, so that the notes of one test differ.
pub fn note() -> (Fr, Note) {
    note_with_key(Fr::from(rand::rng().next_u64()))
}

// A note under `secret_key`. A test whose result depends on the slots its
// leader wins takes a fixed key, so that it wins the same slots on every run.
pub fn note_with_key(secret_key: Fr) -> (Fr, Note) {
    // 10_000 LOGOS, enough to pay a transfer at the genesis gas prices.
    let note = Note::new(
        10_000_000_000_000,
        Fr::from(1u64),
        ZkKey::new(secret_key).to_public_key(),
    );
    (secret_key, note)
}

pub fn spawn_storage_service(mut rx: mpsc::Receiver<StorageMsg>) -> (JoinHandle<()>, TempDir) {
    let db_dir = TempDir::new().unwrap();
    let backend = RocksBackend::new(RocksBackendSettings {
        db_path: db_dir.path().join("db"),
        read_only: false,
        column_family: None,
    })
    .unwrap();

    let handle = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            StorageService::<TestRuntimeServiceId>::handle_storage_message(msg, &backend);
        }
    });

    (handle, db_dir)
}

pub struct TestRuntimeServiceId;

impl
    AsServiceId<
        CryptarchiaConsensus<SignedOps<Preverified, StandardMode>, SystemTimeBackend, MemKv, Self>,
    > for TestRuntimeServiceId
{
    const SERVICE_ID: Self = Self;
}

impl Display for TestRuntimeServiceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TestRuntimeServiceId")
    }
}

/// What happens to the spends of the canonical chain across a restart.
///
/// `G - b1 - ... - b{height}` with `k = 1`, applied in Bootstrapping with the
/// LIB at genesis, each `b{i}` spending funding note `i`. The store is then
/// finalized at `b1`, and the node restarts from it: in Bootstrapping (forced),
/// or in Online (a recorded engine state inside the grace period). On the
/// recovered tip, a block spending a new note must be applied, a block spending
/// the note of `b2` again must be refused, and the tip's nullifier tree must
/// hold the nullifier of that note.
#[expect(clippy::too_many_lines, reason = "a reproduction, step by step")]
async fn spends_across_a_restart(height: usize, online: bool) {
    type Tx = SignedOps<Preverified, StandardMode>;

    let (broadcast_tx, _broadcast_rx) = mpsc::channel(10);
    let (storage_tx, storage_rx) = mpsc::channel(10);
    let _storage_svc = spawn_storage_service(storage_rx);
    let (time_tx, _time_rx) = mpsc::channel(10);
    let relays = CryptarchiaConsensusRelays::<Tx>::new(
        OutboundRelay::new(broadcast_tx),
        StorageApi::new(OutboundRelay::new(storage_tx)),
        OutboundRelay::new(time_tx),
    );
    let (new_block_tx, _new_block_rx) = broadcast::channel(10);
    let (lib_tx, _lib_rx) = broadcast::channel(10);

    let config = ledger_config(1.try_into().unwrap());
    // Fixed keys, so that the nullifiers and the tree they fill are the same
    // at every run.
    let keyed = |seed: u64| {
        let secret_key = Fr::from(seed);
        let note = Note::new(
            10_000_000_000_000,
            Fr::from(1u64),
            ZkKey::new(secret_key).to_public_key(),
        );
        (secret_key, note)
    };
    // With these keys, the new spend's insertion reads nodes of b2 and b3.
    let base = 3_000;
    let (leader_key, leader_note) = keyed(base);
    // One note for each block, and one for the new spend after the restart.
    let funding: Vec<(Fr, Note)> = (0..=height as u64).map(|i| keyed(base + 1 + i)).collect();
    let notes: Vec<Note> = core::iter::once(leader_note)
        .chain(funding.iter().map(|(_, note)| *note))
        .collect();
    let paths = commitment_paths(&notes);
    let spend = |i: usize| burn_tx(&funding[i].1, funding[i].0, &paths[i + 1]);
    let nullifier = |i: usize| {
        derive_note_nullifier(
            &funding[i].1.commitment(),
            &ZkKey::new(funding[i].0).nullifier_key(),
        )
    };
    let mut stored = Cryptarchia::from_genesis(
        GENESIS_ID.into(),
        LedgerState::from_notes(notes.clone(), &config, &genesis_parameters()),
        single_era(config),
        lb_cryptarchia_engine::State::Bootstrapping,
    )
    .unwrap();

    // Before the restart: the blocks are verified and stored, each spending
    // its note. b1's state leaves memory as the chain grows, so it is kept
    // here to finalize the store at b1.
    let mut blocks = Vec::new();
    let mut b1_state = None;
    let mut slot = Slot::new(1);
    for i in 0..height {
        let (block, _) = try_build_block_with_transactions(
            &stored,
            stored.tip(),
            &leader_note,
            leader_key,
            &paths[0],
            slot,
            Uncles::empty(),
            BlockTransactions::try_new(vec![spend(i)], u16::MAX).unwrap(),
        )
        .unwrap();
        slot = block.header().slot().strict_add(1.into());
        apply_block(&mut stored, block.clone(), &relays, &new_block_tx, &lib_tx).await;
        if i == 0 {
            b1_state = stored.ledger.state(&block.header().id()).cloned();
        }
        blocks.push(block);
    }
    let (b1, tip) = (&blocks[0], blocks.last().unwrap());
    let (b1_id, tip_id) = (b1.header().id(), tip.header().id());

    // The blocks to apply after the restart are built now, on the tip of the
    // chain before the restart: (a) one spending a new note, and (b) one
    // spending the note of b2 again.
    let build_on_tip = |slot, tx| {
        try_build_block_with_transactions(
            &stored,
            tip_id,
            &leader_note,
            leader_key,
            &paths[0],
            slot,
            Uncles::empty(),
            BlockTransactions::try_new(vec![tx], u16::MAX).unwrap(),
        )
        .unwrap()
        .0
    };
    let valid = build_on_tip(slot, spend(height));
    let double = build_on_tip(valid.header().slot().strict_add(1.into()), spend(1));
    let leader_nullifier = derive_note_nullifier(
        &leader_note.commitment(),
        &ZkKey::new(leader_key).nullifier_key(),
    );

    // The store was finalized at `b1` before the restart.
    lb_ledger::Ledger::new_with_lib_state(
        b1_id,
        b1_state.unwrap(),
        Arc::clone(stored.ledger.era_schedule()),
        &LibInfo {
            parent: b1.header().parent(),
            slot: b1.header().slot(),
            length: 1,
            uncles: Vec::new(),
        },
    )
    .unwrap();
    let recovery_state = CryptarchiaConsensusState {
        tip: tip_id,
        tips: vec![tip_id],
        broadcast: Vec::new(),
        tip_era: TipEra {
            slot: tip.header().slot(),
            fork_digest: ForkDigest::from([0; 32]),
        },
        lib: b1_id,
        lib_block_length: 1,
        lib_block_slot: b1.header().slot(),
        lib_block_uncles: Vec::new(),
        genesis_id: GENESIS_ID.into(),
        storage_blocks_to_remove: HashSet::new(),
        immutable_blocks_to_index: BTreeMap::new(),
        last_engine_state: Some(LastEngineState {
            state: if online {
                lb_cryptarchia_engine::State::Online
            } else {
                lb_cryptarchia_engine::State::Bootstrapping
            },
            switched_to_online_at: None,
        }),
    };
    let bootstrap_config = BootstrapConfig {
        prolonged_bootstrap_period: std::time::Duration::ZERO,
        force_bootstrap: !online,
        offline_grace_period: OfflineGracePeriodConfig::default(),
    };
    let mut recovered = CryptarchiaConsensus::<
        Tx,
        SystemTimeBackend,
        MemKv,
        TestRuntimeServiceId,
    >::initialize_cryptarchia(
        &recovery_state,
        stored.ledger.store(),
        &genesis_block_with(&notes).into(),
        &bootstrap_config,
        (tip.header().slot(), &slot_timing(stored.ledger.era_schedule())),
        Arc::clone(stored.ledger.era_schedule()),
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await
    .expect("the chain should be recovered")
    .cryptarchia;
    assert_eq!(
        *recovered.state(),
        if online {
            lb_cryptarchia_engine::State::Online
        } else {
            lb_cryptarchia_engine::State::Bootstrapping
        }
    );
    eprintln!(
        "height {height}, online {online}: recovered {:?}, LIB height {}, tip height {}",
        recovered.state(),
        recovered.lib_branch().length(),
        recovered.tip_branch().length(),
    );
    assert_eq!(recovered.tip(), tip_id);
    let in_memory: Vec<usize> = (1..=height)
        .filter(|i| {
            recovered
                .ledger
                .state(&blocks[i - 1].header().id())
                .is_some()
        })
        .collect();
    eprintln!("blocks with a state in memory after the restart: {in_memory:?}");

    // The tip's nullifier tree holds the nullifier of the note b2 spent.
    let found = recovered
        .ledger
        .state(&tip_id)
        .expect("the state of the tip is kept")
        .latest_note_sets()
        .ledger()
        .contains_nullifier(&nullifier(1));
    eprintln!("the tip's nullifier tree holds b2's nullifier: {found:?}");

    // The tip's nullifier tree tells the leader note unspent, as a proposal
    // on the tip needs.
    let unspent = recovered
        .ledger
        .state(&tip_id)
        .expect("the state of the tip is kept")
        .latest_note_sets()
        .ledger()
        .contains_nullifier(&leader_nullifier);
    eprintln!("the tip's nullifier tree holds the leader note's nullifier: {unspent:?}");

    // (a) The block on the tip spending a new note.
    let valid_slot = valid.header().slot();
    let applied = verify_and_process_block(
        &mut recovered,
        valid,
        valid_slot,
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await
    .map(|_| ());
    eprintln!("a new spend on the tip: {applied:?}");

    // (b) The block on the tip spending the note of b2 again.
    let double_slot = double.header().slot();
    let double_spent = verify_and_process_block(
        &mut recovered,
        double,
        double_slot,
        &relays,
        &new_block_tx,
        &lib_tx,
    )
    .await
    .map(|_| ());
    eprintln!("b2's note spent again on the tip: {double_spent:?}");

    assert!(matches!(found, Ok(true)), "b2's nullifier: {found:?}");
    assert!(
        matches!(unspent, Ok(false)),
        "the leader note's nullifier: {unspent:?}"
    );
    assert!(applied.is_ok(), "the new spend: {applied:?}");
    assert!(
        format!("{double_spent:?}").contains("AlreadySpent"),
        "the double spend: {double_spent:?}"
    );
}

/// The tip is 4 blocks above the LIB b1, more than `k + 1 = 2`: the
/// Bootstrapping replay leaves b2's state out of memory.
#[tokio::test(flavor = "multi_thread")]
async fn spends_survive_a_bootstrapping_restart_deeper_than_k() {
    spends_across_a_restart(5, false).await;
}

/// Control: the tip is 2 blocks above the LIB b1, at most `k + 1`.
#[tokio::test(flavor = "multi_thread")]
async fn spends_survive_a_bootstrapping_restart_within_k() {
    spends_across_a_restart(3, false).await;
}

/// Control: the same chain as the deeper test, restarted in Online.
#[tokio::test(flavor = "multi_thread")]
async fn spends_survive_an_online_restart_deeper_than_k() {
    spends_across_a_restart(5, true).await;
}
