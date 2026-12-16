use lb_core::{
    crypto::Hash,
    header::HeaderId,
    mantle::{
        SignedOps, Value,
        gas::GasCost,
        ledger::verification_mode::StandardMode,
        ops::channel::{
            ChannelId,
            inscribe::{Inscription, serde_inscription},
        },
        transactions::{hash::TxHash, states::Unverified},
    },
};
use lb_groth16::{Fr, serde::serde_fr};
use lb_key_management_system_keys::keys::ZkPublicKey;
use serde::{Deserialize, Serialize};

/// A deposit of `amount` from this node's wallet into a ZK channel. It waits in
/// the ZK channel until a step of the ZK channel mints it.
#[derive(Serialize, Deserialize)]
pub struct ZkChannelDepositRequestBody {
    pub tip: Option<HeaderId>,
    pub zk_channel_id: ChannelId,
    pub amount: Value,
    /// The hash of what the depositor expects from the ZK channel.
    #[serde(with = "serde_fr")]
    pub intent: Fr,
    /// The ZK channel message of the deposit, which `intent` can commit to.
    #[serde(with = "serde_inscription")]
    pub inscription: Inscription,
    /// A wallet-owned key included in `funding_public_keys`.
    pub change_public_key: ZkPublicKey,
    pub funding_public_keys: Vec<ZkPublicKey>,
    pub max_tx_fee: GasCost,
}

/// A signed ZK channel deposit that has not been submitted.
///
/// Persist this whole response before publishing `transaction` through
/// `/mempool/add/tx`. If submission needs retrying, submit the same saved
/// transaction again.
#[derive(Serialize, Deserialize)]
pub struct ZkChannelPrepareDepositResponseBody<Tx = SignedOps<Unverified, StandardMode>> {
    pub hash: TxHash,
    pub transaction: Tx,
    /// The `op_id` of the deposit, which a step of the ZK channel lists to mint
    /// it.
    pub deposit_id: Hash,
}
