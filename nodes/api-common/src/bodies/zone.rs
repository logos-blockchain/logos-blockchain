use lb_core::{
    crypto::Hash,
    header::HeaderId,
    mantle::{
        SignedOps, Value,
        gas::GasCost,
        ledger::verification_mode::StandardMode,
        ops::channel::{
            L2Id,
            inscribe::{Inscription, serde_inscription},
        },
        transactions::{hash::TxHash, states::Unverified},
    },
};
use lb_groth16::{Fr, serde::serde_fr};
use lb_key_management_system_keys::keys::ZkPublicKey;
use serde::{Deserialize, Serialize};

/// A deposit of `amount` from this node's wallet into a zone. It waits in the
/// zone until a step of the zone mints it.
#[derive(Serialize, Deserialize)]
pub struct ZoneDepositRequestBody {
    pub tip: Option<HeaderId>,
    pub zone_id: L2Id,
    pub amount: Value,
    /// The hash of what the depositor expects from the zone.
    #[serde(with = "serde_fr")]
    pub intent: Fr,
    /// The zone message of the deposit, which `intent` can commit to.
    #[serde(with = "serde_inscription")]
    pub inscription: Inscription,
    /// A wallet-owned key included in `funding_public_keys`.
    pub change_public_key: ZkPublicKey,
    pub funding_public_keys: Vec<ZkPublicKey>,
    pub max_tx_fee: GasCost,
}

/// A signed zone deposit that has not been submitted.
///
/// Persist this whole response before publishing `transaction` through
/// `/mempool/add/tx`. If submission needs retrying, submit the same saved
/// transaction again.
#[derive(Serialize, Deserialize)]
pub struct ZonePrepareDepositResponseBody<Tx = SignedOps<Unverified, StandardMode>> {
    pub hash: TxHash,
    pub transaction: Tx,
    /// The `op_id` of the deposit, which a step of the zone lists to mint it.
    pub deposit_id: Hash,
}
