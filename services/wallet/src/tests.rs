use std::{collections::HashMap, fmt, sync::Arc};

use bytes::Bytes;
use lb_binary_codec::canonical::BinaryEncode as _;
use lb_chain_service::{ConsensusMsg, Query, api::CryptarchiaServiceApi};
use lb_core::{
    block::{Block, BlockTransactions, UncleHeaders, body_root},
    events::Events,
    header::{Header, HeaderId},
    mantle::{
        SignedOps, ledger::verification_mode::StandardMode, transactions::states::Preverified,
    },
    proofs::leader_proof::Groth16LeaderProof,
};
use lb_cryptarchia_engine::Slot;
use lb_key_management_system_service::{KMSService, api::KmsServiceApi, keys::Ed25519Signature};
use lb_ledger::{ConsensusExcludedKeys, LedgerState};
use lb_storage_service::{StorageMsg, api::StorageApi};
use overwatch::services::{
    AsServiceId, ServiceData,
    relay::OutboundRelay,
    state::{NoOperator, NoState, ServiceState as _, StateUpdater},
};
use tokio::sync::{mpsc, watch};

use crate::{
    KmsBackend, VoucherSource, WalletService, WalletServiceError, WalletServiceSettings,
    states::{
        RecoveryState, ServiceState,
        tests::{fill_voucher_lookahead, fresh_settings, ledger_config},
    },
};

type TestTx = SignedOps<Preverified, StandardMode>;
type TestKms = KMSService<KmsBackend, TestServiceId>;
type TestWallet = WalletService<TestKms, TestChain, TestTx, (), TestServiceId>;

#[tokio::test]
async fn backfill_retries_the_block_after_storage_returns_valid_events() {
    let settings = fresh_settings();
    let genesis = HeaderId::from([0; 32]);
    let (saved_state, _receiver) = watch::channel(None);
    let updater = StateUpdater::new(Arc::new(saved_state));
    let mut state = empty_wallet(genesis, &settings, &updater);

    let parent = empty_block(genesis, 1);
    let parent_id = parent.header().id();
    let child = empty_block(parent_id, 2);
    let tip = child.header().id();
    let (storage, parent_events) = backfill_storage(&parent, &child);
    let chain = chain_with_headers(tip, parent_id, genesis);

    let kms = KmsServiceApi::new(OutboundRelay::new(mpsc::channel(1).0));
    let voucher_source = VoucherSource {
        kms: &kms,
        master_key_id: &settings.voucher_master_key_id,
    };

    let replay = async |state: &mut ServiceState<'_>, events| {
        parent_events.send(events).unwrap();
        TestWallet::backfill_missing_blocks(
            tip,
            state,
            &storage,
            &chain,
            &settings.era_schedule,
            &voucher_source,
        )
        .await
    };

    assert!(matches!(
        replay(&mut state, Err("backend unavailable".to_owned())).await,
        Err(WalletServiceError::BlockEventsReadFailed { block_id, source })
            if block_id == parent_id && source.to_string() == "backend unavailable"
    ));

    assert!(matches!(
        replay(&mut state, Ok(None)).await,
        Err(WalletServiceError::BlockEventsNotFoundInStorage(block_id))
            if block_id == parent_id
    ));

    // Zero bytes cannot decode as an events record.
    assert!(matches!(
        replay(&mut state, Ok(Some(Bytes::new()))).await,
        Err(WalletServiceError::BlockEventsReadFailed { block_id, .. })
            if block_id == parent_id
    ));

    assert!(!state.wallet().has_processed_block(parent_id));
    assert!(!state.wallet().has_processed_block(tip));

    replay(&mut state, Ok(Some(encoded_empty_events())))
        .await
        .unwrap();
    assert!(state.wallet().has_processed_block(parent_id));
    assert!(state.wallet().has_processed_block(tip));
}

fn empty_wallet<'a>(
    genesis: HeaderId,
    settings: &WalletServiceSettings,
    updater: &'a StateUpdater<Option<RecoveryState>>,
) -> ServiceState<'a> {
    let ledger = LedgerState::from_utxos([], &ledger_config(), 0, &ConsensusExcludedKeys::empty());
    let saved = RecoveryState::from_settings(settings).unwrap();
    let mut wallet = ServiceState::new(saved, settings, genesis, &ledger, updater).unwrap();
    fill_voucher_lookahead(&mut wallet);
    wallet
}

fn empty_block(parent: HeaderId, slot: u64) -> Block<TestTx> {
    let uncles = UncleHeaders::empty();
    let header = Header::new(
        parent,
        body_root::<TestTx>(&uncles, &[]),
        Slot::from(slot),
        Groth16LeaderProof::genesis(),
    );
    Block::reconstruct(
        header,
        uncles,
        BlockTransactions::empty(),
        Ed25519Signature::zero(),
    )
}

fn encoded_empty_events() -> Bytes {
    Bytes::try_from(Events::new()).unwrap()
}

fn backfill_storage(
    parent: &Block<TestTx>,
    child: &Block<TestTx>,
) -> (
    StorageApi<TestTx>,
    watch::Sender<Result<Option<Bytes>, String>>,
) {
    let parent_id = parent.header().id();
    let child_id = child.header().id();
    let blocks = HashMap::from([
        (parent_id, Bytes::from(parent.encode_to_vec())),
        (child_id, Bytes::from(child.encode_to_vec())),
    ]);

    let (parent_events, event_reply) = watch::channel(Ok(None));
    let (sender, mut requests) = mpsc::channel(1);
    tokio::spawn(async move {
        let child_events = encoded_empty_events();
        while let Some(request) = requests.recv().await {
            match request {
                StorageMsg::GetBlock {
                    header_id,
                    response_tx,
                } => {
                    response_tx
                        .send(Ok(blocks.get(&header_id).cloned()))
                        .unwrap();
                }
                StorageMsg::GetBlockEvents {
                    header_id,
                    response_tx,
                } => {
                    let events = if header_id == parent_id {
                        event_reply.borrow().clone()
                    } else {
                        assert_eq!(header_id, child_id);
                        Ok(Some(child_events.clone()))
                    };
                    response_tx.send(events).unwrap();
                }
                _ => panic!("Unexpected storage request"),
            }
        }
    });

    (StorageApi::new(OutboundRelay::new(sender)), parent_events)
}

fn chain_with_headers(
    tip: HeaderId,
    parent: HeaderId,
    genesis: HeaderId,
) -> CryptarchiaServiceApi<TestChain> {
    let (sender, mut requests) = mpsc::channel(1);
    tokio::spawn(async move {
        while let Some(request) = requests.recv().await {
            let ConsensusMsg::Query(Query::GetHeaders {
                from_descendant,
                to_ancestor,
                reply_channel,
            }) = request
            else {
                panic!("Unexpected chain query");
            };
            assert_eq!(from_descendant, Some(tip));
            assert_eq!(to_ancestor, Some(genesis));

            let headers = futures::stream::iter([Ok(tip), Ok(parent), Ok(genesis)]);
            assert!(reply_channel.send(Box::pin(headers)).is_ok());
        }
    });

    CryptarchiaServiceApi::new(OutboundRelay::new(sender))
}

struct TestChain;

impl ServiceData for TestChain {
    type Settings = ();
    type State = NoState<Self::Settings>;
    type StateOperator = NoOperator<Self::State>;
    type Message = ConsensusMsg<TestTx>;
}

#[derive(Debug)]
struct TestServiceId;

impl AsServiceId<TestChain> for TestServiceId {
    const SERVICE_ID: Self = Self;
}

impl AsServiceId<TestKms> for TestServiceId {
    const SERVICE_ID: Self = Self;
}

impl fmt::Display for TestServiceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TestServiceId")
    }
}
