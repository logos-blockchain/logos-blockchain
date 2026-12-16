use lb_key_management_system_service::keys::ZkPublicKey;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaderWalletConfig {
    // The key the leader rewards are paid to, which the wallet tracks.
    // TODO: unused since RFC-588, the reward is paid to the key of the leading
    // note.
    pub funding_pk: ZkPublicKey,
}
