//! Waits on the transactions a test submits to a node.

use std::time::Duration;

use futures::StreamExt as _;
use lb_common_http_client::{CommonHttpClient, ProcessedBlockEvent};
use lb_core::{
    header::HeaderId,
    mantle::{notes::NoteCommitment, traits::Hashable as _, transactions::hash::TxHash},
};
use lb_key_management_system_service::keys::ZkPublicKey;
use lb_testing_framework::NodeHttpClient;
use tokio::time::{sleep, timeout};

use crate::common::manual_cluster::api_url;

/// Waits for the change `commitment` of a transaction, rather than any mature
/// note, and returns the tip it is spendable at.
///
/// Pin the next preparation to that tip so a competing tip cannot hide its fee
/// source.
pub async fn wait_for_spendable_note(
    node: &NodeHttpClient,
    public_key: ZkPublicKey,
    commitment: NoteCommitment,
) -> HeaderId {
    let http = CommonHttpClient::new(None);
    timeout(Duration::from_mins(2), async {
        loop {
            if let Ok(balance) = http
                .get_wallet_balance(api_url(node, ""), public_key, None)
                .await
                && balance.notes.contains_key(&commitment)
                && !balance.pending_notes.contains(&commitment)
            {
                return balance.tip;
            }
            sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("the transaction's change should become spendable")
}

/// Waits for the block including `tx_hash` and returns it.
pub async fn wait_for_tx_inclusion(
    block_stream: &mut (impl futures::Stream<Item = ProcessedBlockEvent> + Unpin),
    tx_hash: TxHash,
    label: &str,
) -> HeaderId {
    timeout(Duration::from_mins(5), async {
        while let Some(event) = block_stream.next().await {
            if event
                .block
                .transactions
                .iter()
                .any(|tx| tx.hash() == tx_hash)
            {
                return event.block.header.id;
            }
        }
        panic!("blocks stream ended before {label} tx was observed");
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for the {label} tx to be included in a block"))
}
