use lb_api_common::bodies::zk_channel::{
    ZkChannelDepositRequestBody, ZkChannelPrepareDepositResponseBody,
};
use lb_core::mantle::{
    Op, Value,
    notes::NonceRandomness,
    ops::{
        OpId as _,
        channel::{ChannelId, inscribe::Inscription},
        zk_channel::deposit::ZkChannelDepositOp,
    },
    traits::Hashable as _,
    transactions::builder::ZkTransferOpening,
};
use lb_groth16::Fr;

use super::{
    Error, Handle,
    channel::{DepositFunding, prepare_exact_spend},
};
use crate::ValidatedTx;

/// A deposit of `amount` into a ZK channel. It waits in the ZK channel until a
/// step of the ZK channel mints it.
pub struct ZkChannelDeposit {
    pub zk_channel_id: ChannelId,
    pub amount: Value,
    /// The hash of what the depositor expects from the ZK channel.
    pub intent: Fr,
    /// The ZK channel message of the deposit, which `intent` can commit to.
    pub inscription: Inscription,
    pub funding: DepositFunding,
}

impl From<ZkChannelDepositRequestBody> for ZkChannelDeposit {
    fn from(request: ZkChannelDepositRequestBody) -> Self {
        Self {
            zk_channel_id: request.zk_channel_id,
            amount: request.amount,
            intent: request.intent,
            inscription: request.inscription,
            funding: DepositFunding {
                tip: request.tip,
                change_public_key: request.change_public_key,
                funding_public_keys: request.funding_public_keys,
                max_tx_fee: Some(request.max_tx_fee),
            },
        }
    }
}

/// Builds and signs a deposit into a ZK channel without submitting it. The
/// caller saves the deposit id, which a step of the ZK channel lists to mint
/// it, before publishing the transaction.
pub async fn prepare_deposit(
    handle: &Handle,
    request: ZkChannelDeposit,
) -> Result<ZkChannelPrepareDepositResponseBody<ValidatedTx>, Error> {
    let ZkChannelDeposit {
        zk_channel_id,
        amount,
        intent,
        inscription,
        funding,
    } = request;
    let (deposit_id, transaction) = prepare_exact_spend(
        handle,
        funding,
        amount,
        async |_, commitment_merkle_root, exact| {
            let deposit = ZkChannelDepositOp {
                zk_channel: zk_channel_id,
                inputs: [exact.nullifier].into(),
                commitment_merkle_root,
                excess_value: 0,
                value: amount,
                intent,
                inscription,
            };
            // No output takes a nonce.
            let opening = ZkTransferOpening {
                inputs: vec![exact.note],
                outputs: Vec::new(),
                nonce_randomness: NonceRandomness::default(),
            };
            Ok((deposit.op_id(), Op::ZkChannelDeposit(deposit), opening))
        },
    )
    .await?;
    Ok(ZkChannelPrepareDepositResponseBody {
        hash: transaction.hash(),
        transaction,
        deposit_id,
    })
}
