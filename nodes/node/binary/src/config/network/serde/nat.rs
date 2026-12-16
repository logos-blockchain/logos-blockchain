use core::{fmt, num::NonZeroU32, time::Duration};

use lb_utils::{
    bounded_duration::{MILLI, MinimalBoundedDuration, SECOND},
    math::PositiveF64,
};
use libp2p::Multiaddr;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{Error as _, IgnoredAny, MapAccess, Visitor},
};
use serde_with::serde_as;

/// `type` defaults to `traversal`, so its settings can be overridden alone.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Config {
    /// NAT traversal with autonat, mapping, and gateway monitoring
    Traversal(TraversalConfig),
    /// Static external address for nodes with fixed public IPs
    Static {
        /// The fixed external address to use (NAT traversal disabled)
        external_address: Multiaddr,
    },
}

/// Reads the mapping key by key instead of through an intermediate value, so
/// unknown keys are still seen by the unknown-key check.
impl<'de> Deserialize<'de> for Config {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(ConfigVisitor)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Type {
    Traversal,
    Static,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum Field {
    Type,
    ExternalAddress,
    Autonat,
    Mapping,
    GatewayMonitor,
    #[serde(other)]
    Unknown,
}

const TRAVERSAL_FIELDS: &[&str] = &["type", "autonat", "mapping", "gateway_monitor"];
const STATIC_FIELDS: &[&str] = &["type", "external_address"];

struct ConfigVisitor;

impl<'de> Visitor<'de> for ConfigVisitor {
    type Value = Config;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a NAT config mapping")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Config, A::Error> {
        let mut r#type = None;
        let mut external_address = None;
        let mut autonat = None;
        let mut mapping = None;
        let mut gateway_monitor = None;
        while let Some(field) = map.next_key()? {
            match field {
                Field::Type => r#type = Some(map.next_value()?),
                Field::ExternalAddress => external_address = Some(map.next_value()?),
                Field::Autonat => autonat = Some(map.next_value()?),
                Field::Mapping => mapping = Some(map.next_value()?),
                Field::GatewayMonitor => gateway_monitor = Some(map.next_value()?),
                Field::Unknown => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }

        match r#type.unwrap_or(Type::Traversal) {
            Type::Traversal => {
                if external_address.is_some() {
                    return Err(A::Error::unknown_field(
                        "external_address",
                        TRAVERSAL_FIELDS,
                    ));
                }
                Ok(Config::Traversal(TraversalConfig {
                    autonat: autonat.unwrap_or_default(),
                    mapping: mapping.unwrap_or_default(),
                    gateway_monitor: gateway_monitor.unwrap_or_default(),
                }))
            }
            Type::Static => {
                for (field, set) in [
                    ("autonat", autonat.is_some()),
                    ("mapping", mapping.is_some()),
                    ("gateway_monitor", gateway_monitor.is_some()),
                ] {
                    if set {
                        return Err(A::Error::unknown_field(field, STATIC_FIELDS));
                    }
                }
                Ok(Config::Static {
                    external_address: external_address
                        .ok_or_else(|| A::Error::missing_field("external_address"))?,
                })
            }
        }
    }
}

/// A NAT mapping lease the network service cannot request: NAT-PMP, PCP and
/// `UPnP` request a lease in whole seconds, from 1, as NAT-PMP and PCP read a
/// lease of 0 as deleting the mapping, to `u32::MAX`.
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error(
    "The NAT mapping lease duration, {lease_duration:?}, must be a whole number of seconds from \
     1 to {max}.",
    max = u32::MAX
)]
pub struct InvalidLeaseDuration {
    pub lease_duration: Duration,
}

/// `lease_duration` in the whole seconds the network service requests it in.
fn lease_duration_seconds(lease_duration: Duration) -> Result<NonZeroU32, InvalidLeaseDuration> {
    (lease_duration.subsec_nanos() == 0)
        .then(|| u32::try_from(lease_duration.as_secs()).ok())
        .flatten()
        .and_then(NonZeroU32::new)
        .ok_or(InvalidLeaseDuration { lease_duration })
}

/// Refuses, as the node starts, a mapping lease the network service cannot
/// request rather than failing once it maps a port.
impl TryFrom<Config> for lb_libp2p::NatSettings {
    type Error = InvalidLeaseDuration;

    fn try_from(config: Config) -> Result<Self, Self::Error> {
        Ok(match config {
            Config::Traversal(traversal_config) => Self::Traversal(lb_libp2p::TraversalSettings {
                autonat: lb_libp2p::AutonatClientSettings {
                    max_candidates: traversal_config.autonat.max_candidates,
                    probe_interval: traversal_config.autonat.probe_interval,
                    retest_successful_external_addresses_interval: traversal_config
                        .autonat
                        .retest_successful_external_addresses_interval,
                },
                mapping: lb_libp2p::NatMappingSettings {
                    timeout: traversal_config.mapping.timeout,
                    lease_duration_seconds: lease_duration_seconds(
                        traversal_config.mapping.lease_duration,
                    )?
                    .get(),
                    max_retries: traversal_config.mapping.max_retries,
                    renewal_delay_fraction: traversal_config.mapping.renewal_delay_fraction,
                    retry_interval: traversal_config.mapping.retry_interval,
                },
                gateway_monitor: lb_libp2p::GatewaySettings {
                    check_interval: traversal_config.gateway_monitor.check_interval,
                },
            }),
            Config::Static { external_address } => Self::Static { external_address },
        })
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::Traversal(TraversalConfig::default())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TraversalConfig {
    pub autonat: AutonatClientConfig,
    pub mapping: MappingConfig,
    pub gateway_monitor: GatewayConfig,
}

#[serde_as]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default)]
pub struct AutonatClientConfig {
    /// How many candidates we will test at most.
    pub max_candidates: Option<usize>,

    /// The interval at which we will attempt to confirm candidates as external
    /// addresses, only used for new candidates.
    #[serde_as(as = "Option<MinimalBoundedDuration<1, MILLI>>")]
    pub probe_interval: Option<Duration>,

    /// The interval at which we will retest successful external addresses.
    /// This is used to ensure that the external address is still valid and
    /// reachable.
    #[serde_as(as = "MinimalBoundedDuration<0, SECOND>")]
    pub retest_successful_external_addresses_interval: Duration,
}

impl Default for AutonatClientConfig {
    fn default() -> Self {
        Self {
            max_candidates: None,
            probe_interval: None,
            retest_successful_external_addresses_interval: Duration::from_mins(1),
        }
    }
}

#[serde_as]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default)]
pub struct MappingConfig {
    #[serde_as(as = "MinimalBoundedDuration<1, SECOND>")]
    pub timeout: Duration,
    /// The lease a mapping is requested for: a whole number of seconds, from
    /// 1 to `u32::MAX`, or the node refuses to start (see
    /// [`InvalidLeaseDuration`]).
    #[serde_as(as = "MinimalBoundedDuration<1, SECOND>")]
    pub lease_duration: Duration,
    pub max_retries: usize,
    pub renewal_delay_fraction: PositiveF64,
    #[serde_as(as = "MinimalBoundedDuration<0, SECOND>")]
    pub retry_interval: Duration,
}

impl Default for MappingConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(1),
            lease_duration: Duration::from_hours(2),
            max_retries: 3,
            renewal_delay_fraction: PositiveF64::try_from(0.8).expect("0.8 is positive"),
            retry_interval: Duration::from_secs(30),
        }
    }
}

#[serde_as]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewayConfig {
    /// How often to check for gateway address changes
    #[serde_as(as = "MinimalBoundedDuration<1, SECOND>")]
    pub check_interval: Duration,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            check_interval: Duration::from_mins(5),
        }
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use super::{Config, InvalidLeaseDuration, MappingConfig, TraversalConfig};

    /// The lease the network service requests, in seconds, for a configured
    /// `lease_duration`.
    fn requested_lease(lease_duration: Duration) -> Result<u32, InvalidLeaseDuration> {
        let config = Config::Traversal(TraversalConfig {
            mapping: MappingConfig {
                lease_duration,
                ..MappingConfig::default()
            },
            ..TraversalConfig::default()
        });
        match lb_libp2p::NatSettings::try_from(config)? {
            lb_libp2p::NatSettings::Traversal(settings) => {
                Ok(settings.mapping.lease_duration_seconds)
            }
            lb_libp2p::NatSettings::Static { .. } => {
                unreachable!("A traversal config gives traversal settings.")
            }
        }
    }

    #[test]
    fn a_lease_of_whole_seconds_is_requested_in_seconds() {
        for (lease_duration, seconds) in [
            (Duration::from_secs(1), 1),
            (Duration::from_hours(2), 7_200),
            (Duration::from_secs(u32::MAX.into()), u32::MAX),
        ] {
            assert_eq!(requested_lease(lease_duration).unwrap(), seconds);
        }
    }

    #[test]
    fn a_lease_the_network_service_cannot_request_is_refused() {
        for lease_duration in [
            Duration::ZERO,
            Duration::from_millis(1_500),
            Duration::from_secs(u64::from(u32::MAX) + 1),
        ] {
            let error = requested_lease(lease_duration).unwrap_err().to_string();
            assert!(
                error.contains("must be a whole number of seconds from 1 to 4294967295"),
                "{error}"
            );
        }
    }

    #[test]
    fn a_lease_is_configured_as_a_duration() {
        let config: MappingConfig = serde_yaml::from_str("lease_duration: 1h 30m").unwrap();
        assert_eq!(config.lease_duration, Duration::from_mins(90));
    }
}
