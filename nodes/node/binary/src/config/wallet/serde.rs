use std::collections::HashMap;

use lb_key_management_system_service::{backend::preload::KeyId, keys::ZkPublicKey};
use lb_wallet_service::{default_fee_margin_percent, default_pending_note_expiry_blocks};
use serde::{Deserialize, Serialize};

use crate::config::kms::serde::{by_public_key, public_key};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Config {
    #[serde(default, deserialize_with = "by_public_key")]
    pub known_keys: HashMap<KeyId, ZkPublicKey>,
    /// The master key the fresh key of each mining run is derived from. The
    /// name is kept from the leader vouchers.
    #[serde(
        rename = "voucher_master_key",
        deserialize_with = "public_key::<ZkPublicKey, _>"
    )]
    pub voucher_master_key_id: KeyId,
    #[serde(default = "default_pending_note_expiry_blocks")]
    pub pending_note_expiry_blocks: u64,
    /// The priority fee percentage of the final mandatory fee the node funds
    /// its own transactions with.
    #[serde(default = "default_fee_margin_percent")]
    pub fee_margin_percent: u64,
}

pub struct RequiredValues {
    pub voucher_master_key_id: KeyId,
}

impl Config {
    #[must_use]
    pub fn with_required_values(
        RequiredValues {
            voucher_master_key_id,
        }: RequiredValues,
    ) -> Self {
        Self {
            known_keys: HashMap::new(),
            voucher_master_key_id,
            pending_note_expiry_blocks: default_pending_note_expiry_blocks(),
            fee_margin_percent: default_fee_margin_percent(),
        }
    }
}
