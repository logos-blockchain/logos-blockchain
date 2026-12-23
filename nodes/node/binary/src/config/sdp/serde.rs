use std::num::NonZeroU64;

use lb_core::{
    mantle::{Value, gas::GasCost},
    sdp::{Locators, ProviderId, ServiceType},
};
use lb_key_management_system_service::{backend::preload::KeyId, keys::ZkPublicKey};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Config {
    /// Ignored: the node finds its declaration in the ledger by its keys.
    #[serde(default)]
    pub declaration: Option<DeclarationConfig>,
    pub wallet: WalletConfig,
    #[serde(default)]
    pub active_message_tracker: ActiveMessageTrackerConfig,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DeclarationConfig {
    pub provider_id: ProviderId,
    pub zk_id: ZkPublicKey,
    pub locators: Locators,
    #[serde(default = "default_service_type")]
    pub service_type: ServiceType,
}

const fn default_service_type() -> ServiceType {
    ServiceType::BlendNetwork
}

impl From<lb_sdp_service::DeclarationConfig> for DeclarationConfig {
    fn from(config: lb_sdp_service::DeclarationConfig) -> Self {
        Self {
            provider_id: config.provider_id,
            zk_id: config.zk_id,
            locators: config.locators,
            service_type: config.service_type,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct WalletConfig {
    #[serde(default = "default_max_tx_fee")]
    pub max_tx_fee: GasCost,
    pub funding_key_id: KeyId,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(default)]
pub struct ActiveMessageTrackerConfig {
    /// Interval between status checks of a submitted activity, in tip changes.
    pub status_check_interval_in_tip_changes: NonZeroU64,
}

impl Default for ActiveMessageTrackerConfig {
    fn default() -> Self {
        Self {
            status_check_interval_in_tip_changes: NonZeroU64::new(3).unwrap(),
        }
    }
}

const fn default_max_tx_fee() -> GasCost {
    GasCost::new(Value::MAX)
}

pub struct RequiredValues {
    pub funding_key_id: KeyId,
}

impl Config {
    #[must_use]
    pub fn with_required_values(RequiredValues { funding_key_id }: RequiredValues) -> Self {
        Self {
            wallet: WalletConfig {
                funding_key_id,
                max_tx_fee: default_max_tx_fee(),
            },
            declaration: None,
            active_message_tracker: ActiveMessageTrackerConfig::default(),
        }
    }

    pub fn set_funding_key_id(&mut self, key_id: KeyId) {
        self.wallet.funding_key_id = key_id;
    }
}
