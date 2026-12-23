//! 0.3.2 → the next release.
//!
//! 0.3.2 wrote every duration as serde's `{secs, nanos}` or as a
//! `"<secs>.<9 digit nanos>"` string, a few as bare integers, some under
//! unit-suffixed keys; they are all duration strings (`5s`, `250ms`) now.
//! Kademlia's `caching` became `cache_size`, `enable_open_metrics` and the
//! leader wallet's `max_tx_fee` are gone and the built-in log filter 0.3.2
//! wrote into every config is no longer written.
//! libp2p renamed three gossipsub limits and dropped
//! `published_message_ids_cache_time`. The IHAVE limits are no longer
//! configurable: `max_ihave_length`, one of the three, is dropped, as are
//! 0.4.0's `max_control_messages_sent` and `max_control_message_size`.
//!
//! The public key of a note was `zkhash(KDF, sk)` up to 0.3.6 and is derived
//! from the nullifier key of `sk` now. Every public key a config names of a
//! secret key of the config or of the keystore is derived again, as are the
//! key ids made of one. A `zk_id` is still `zkhash(KDF, sk)` and is kept.
//!
//! 0.3.2 also wrote every default into the config. Those still the default are
//! dropped when the upgraded config is written sparse; those that aren't,
//! [`STALE_DEFAULTS`] and the generated log file prefix, are dropped here, so
//! the current default applies. A value someone set to a 0.3.2 default can't
//! be told apart from it.
//!
//! Every step also accepts the new form, so a config already in it comes out
//! unchanged; everything the steps don't name passes through untouched.

use core::{mem, time::Duration};
use std::collections::{BTreeMap, HashMap};

use anyhow::{Context as _, Result, anyhow};
use jiff::fmt::friendly::SpanPrinter;
use lb_key_management_system_service::{
    backend::preload::{KeyId, PreloadKeyId as _},
    keys::{Key, ZkPublicKey, kdf_public_key},
};
use lb_tracing::filter::envfilter::default_envfilter_config;
use lb_utils::yaml::merge;
use serde::Deserialize;
use serde_yaml::{
    Mapping, Value, to_value,
    value::{Tag, TaggedValue},
};
use tracing::Level;

use crate::config::{TracingConfig, keystore::Keystore, tracing::serde::filter::Layer};

const KADEMLIA: &[&str] = &["network", "backend", "swarm", "kademlia"];
const CHAIN_SYNC: &[&str] = &["network", "backend", "swarm", "chain_sync"];
const GOSSIPSUB: &[&str] = &["network", "backend", "swarm", "gossipsub"];

/// Keys libp2p renamed: their section, and their key then and now.
const RENAMED_KEYS: &[(&[&str], &str, &str)] = &[
    (
        GOSSIPSUB,
        "max_ihave_messages",
        "max_ihave_messages_heartbeat",
    ),
    (GOSSIPSUB, "max_messages_per_rpc", "max_publish_messages"),
];

/// Durations 0.3.2 wrote as bare integers: their section, their key then and
/// now, and their unit in milliseconds.
const INTEGER_DURATIONS: &[(&[&str], &str, &str, u64)] = &[
    (&["api", "backend"], "timeout", "timeout", 1000),
    (KADEMLIA, "query_timeout_secs", "query_timeout", 1000),
    (
        KADEMLIA,
        "periodic_bootstrap_interval_secs",
        "periodic_bootstrap_interval",
        1000,
    ),
    (
        &["network", "backend", "swarm", "identify"],
        "interval_secs",
        "interval",
        1000,
    ),
    (
        CHAIN_SYNC,
        "peer_response_timeout",
        "peer_response_timeout",
        1,
    ),
    // Not in 0.3.2, but written as milliseconds by early 0.3.3 builds.
    (
        CHAIN_SYNC,
        "inbound_download_stream_timeout",
        "inbound_download_stream_timeout",
        1,
    ),
    (
        &["network", "backend", "swarm", "nat", "autonat"],
        "probe_interval_millisecs",
        "probe_interval",
        1,
    ),
];

/// 0.3.2 defaults that are not the current ones, as 0.3.2 wrote them: a `null`
/// kademlia `caching` was libp2p's default, which `cache_size` now defaults
/// to. The upgrade test fails on any other 0.3.2 default left in the upgraded
/// config.
const STALE_DEFAULTS: &[(&[&str], &str, &str)] = &[(KADEMLIA, "caching", "null")];

/// 0.3.2 `caching: {type: Disabled} | {type: Enabled, config: {max_peers}}`,
/// now `cache_size: null | <max_peers>`.
#[derive(Deserialize)]
#[serde(tag = "type", content = "config")]
enum Caching {
    Disabled,
    Enabled { max_peers: u16 },
}

/// serde's encoding of [`Duration`], which 0.3.2 wrote for most durations.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StdDuration {
    secs: u64,
    nanos: u32,
}

pub fn migrate(config: &mut Value, keystore: Option<&Keystore>) -> Result<()> {
    let original = config.clone();
    for (section, key, default) in STALE_DEFAULTS {
        if let Some(section) = mapping_at(config, section)
            && section.get(*key) == Some(&serde_yaml::from_str(default)?)
        {
            section.remove(*key);
        }
    }
    if let Some(mempool) = mapping_at(config, &["mempool"]) {
        // Dropped rather than kept: the transaction TTL is an era parameter.
        mempool.remove("tx_ttl");
    }
    if let Some(metrics) = mapping_at(config, &["tracing", "metrics"]) {
        // Dropped rather than translated: 0.3.2 wrote its `false` default into
        // every config, and upgraded nodes get the new always-on default.
        metrics.remove("enable_open_metrics");
    }
    if let Some(wallet) = mapping_at(config, &["cryptarchia", "leader", "wallet"]) {
        // The fee cap of the leader's reward claims, which a leader no longer
        // makes: its reward is a note of the block it proposes.
        wallet.remove("max_tx_fee");
    }
    humanize_std_durations(config);
    for (section, old, new, unit_ms) in INTEGER_DURATIONS {
        let Some(section) = mapping_at(config, section) else {
            continue;
        };
        let Some(value) = section.remove(*old).or_else(|| section.remove(*new)) else {
            continue;
        };
        let value = match value {
            Value::Number(units) => {
                let units = units
                    .as_u64()
                    .ok_or_else(|| anyhow!("`{old}`: {units} is not a whole, positive duration"))?;
                duration_string(Duration::from_millis(units * unit_ms))
            }
            value => value,
        };
        section.insert((*new).into(), value);
    }
    if let Some(kademlia) = mapping_at(config, KADEMLIA)
        && let Some(caching) = kademlia.remove("caching")
    {
        let cache_size = match Caching::deserialize(caching).context("reading `caching`")? {
            Caching::Disabled => Value::Null,
            Caching::Enabled { max_peers } => max_peers.into(),
        };
        kademlia.insert("cache_size".into(), cache_size);
    }
    if let Some(gossipsub) = mapping_at(config, GOSSIPSUB) {
        for dropped in [
            "published_message_ids_cache_time",
            "max_ihave_length",
            "max_control_messages_sent",
            "max_control_message_size",
        ] {
            gossipsub.remove(dropped);
        }
        // `null` was no limit, which libp2p no longer allows: the default
        // limit applies.
        if gossipsub.get("max_messages_per_rpc") == Some(&Value::Null) {
            gossipsub.remove("max_messages_per_rpc");
        }
    }
    for (section, old, new) in RENAMED_KEYS {
        if let Some(section) = mapping_at(config, section)
            && let Some(value) = section.remove(*old)
            && !section.contains_key(*new)
        {
            section.insert((*new).into(), value);
        }
    }
    // Only alongside other changes: a current config may have them on purpose.
    if *config != original {
        drop_built_in_log_filter(config);
        drop_generated_log_prefix(config);
    }
    rederive_note_public_keys(config, keystore)?;
    translate_keys(config, keystore)
}

/// Replaces the public key every ZK secret key of the config and of `keystore`
/// had up to 0.3.6 by its current one, wherever the config names it: as a
/// public key or as the id of the key.
fn rederive_note_public_keys(config: &mut Value, keystore: Option<&Keystore>) -> Result<()> {
    let config_keys: HashMap<KeyId, Key> = config
        .get("kms")
        .and_then(|kms| kms.get("backend"))
        .and_then(|backend| backend.get("keys"))
        .cloned()
        .map(serde_yaml::from_value)
        .transpose()
        .context("reading `kms.backend.keys`")?
        .unwrap_or_default();
    let rederived = config_keys
        .values()
        .chain(keystore.into_iter().flat_map(Keystore::secret_keys))
        .filter_map(|key| match key {
            Key::Zk(key) => Some((kdf_public_key(key.as_fr()), key.to_public_key())),
            Key::Ed25519(_) => None,
        })
        .map(|(old, new)| Ok((to_value(old)?, to_value(new)?)))
        .collect::<Result<HashMap<_, _>>>()?;
    replace_public_keys(config, &rederived);
    Ok(())
}

fn replace_public_keys(value: &mut Value, rederived: &HashMap<Value, Value>) {
    match value {
        Value::Mapping(mapping) => {
            *mapping = mem::take(mapping)
                .into_iter()
                .map(|(key, mut value)| {
                    if key.as_str() != Some("zk_id") {
                        replace_public_keys(&mut value, rederived);
                    }
                    (rederived.get(&key).cloned().unwrap_or(key), value)
                })
                .collect();
        }
        Value::Sequence(values) => values
            .iter_mut()
            .for_each(|value| replace_public_keys(value, rederived)),
        Value::Tagged(tagged) => replace_public_keys(&mut tagged.value, rederived),
        public_key => {
            if let Some(rederived) = rederived.get(public_key) {
                *public_key = rederived.clone();
            }
        }
    }
}

fn translate_keys(config: &mut Value, keystore: Option<&Keystore>) -> Result<()> {
    let mut titles = BTreeMap::new();
    for (title, key) in keystore.into_iter().flat_map(Keystore::get_all) {
        let entry = titles.entry(key.key_id()).or_insert_with(|| title.clone());
        *entry = title.min(entry.clone());
    }
    let mut kms_ids = BTreeMap::new();
    if let Some(kms_keys) = mapping_at(config, &["kms", "backend", "keys"]) {
        for (id, value) in mem::take(kms_keys) {
            let key = Key::deserialize(value.clone()).context("reading `kms.backend.keys`")?;
            let id = KeyId::deserialize(id).context("reading `kms.backend.keys`")?;
            if id != key.key_id() || !titles.contains_key(&id) {
                kms_ids.entry(key.key_id()).or_insert_with(|| id.clone());
                kms_keys.insert(id.into(), value);
            }
        }
    }

    for (section, field) in [
        (&["blend"][..], "non_ephemeral_signing_key_id"),
        (&["blend", "core", "zk"], "secret_key_kms_id"),
        (&["wallet"], "voucher_master_key_id"),
    ] {
        if let Some(section) = mapping_at(config, section)
            && let Some(title) = section
                .get(field)
                .and_then(Value::as_str)
                .and_then(|id| titles.get(id))
        {
            section.insert(field.into(), title.clone().into());
        }
    }

    if let Some(secret) = mapping_at(config, &["network", "backend", "swarm"])
        .and_then(|swarm| swarm.remove("node_key"))
    {
        let key = Key::deserialize(Value::Tagged(Box::new(TaggedValue {
            tag: Tag::new("Ed25519"),
            value: secret,
        })))
        .context("reading `network.backend.swarm.node_key`")?;
        let key_id = key.key_id();
        let id = titles.get(&key_id).or_else(|| kms_ids.get(&key_id));
        if id.is_none() {
            insert_at(
                config,
                &["kms", "backend", "keys", &key_id],
                to_value(&key)?,
            );
        }
        let id = id.cloned().unwrap_or(key_id);
        insert_at(
            config,
            &["network", "backend", "swarm", "node_key_id"],
            id.into(),
        );
    }

    let id_of = |pk: Value| -> Result<Option<String>> {
        let pk = ZkPublicKey::deserialize(pk)?.key_id();
        Ok(titles.get(&pk).or_else(|| kms_ids.get(&pk)).cloned())
    };
    for section in [&["cryptarchia", "leader", "wallet"][..], &["sdp", "wallet"]] {
        if let Some(wallet) = mapping_at(config, section)
            && let Some(pk) = wallet.remove("funding_pk")
        {
            let field = format!("{}.funding_pk", section.join("."));
            let id = id_of(pk)
                .with_context(|| format!("reading `{field}`"))?
                .ok_or_else(|| {
                    anyhow!("`{field}` is not a key of the keystore or of `kms.backend.keys`")
                })?;
            wallet.insert("funding_key_id".into(), id.into());
        }
    }
    if let Some(wallet) = mapping_at(config, &["wallet"]) {
        wallet.remove("known_keys");
    }
    name_claim_targets(config, &titles)
}

fn name_claim_targets(config: &mut Value, titles: &BTreeMap<String, String>) -> Result<()> {
    if let Some(Value::Sequence(targets)) = mapping_at(config, &["pow", "auto_claim"])
        .and_then(|auto_claim| auto_claim.get_mut("targets"))
    {
        for target in targets.iter_mut().filter_map(Value::as_mapping_mut) {
            if let Some(pk) = target.get("public_key")
                && let Some(title) = titles.get(&ZkPublicKey::deserialize(pk.clone())?.key_id())
            {
                target.remove("public_key");
                target.insert("key_id".into(), title.clone().into());
            }
        }
    }
    Ok(())
}

fn insert_at(config: &mut Value, path: &[&str], value: Value) {
    let nested = path.iter().rev().fold(value, |value, key| {
        Value::Mapping(Mapping::from_iter([((*key).into(), value)]))
    });
    merge(config, nested);
}

fn mapping_at<'a>(config: &'a mut Value, path: &[&str]) -> Option<&'a mut Mapping> {
    path.iter()
        .try_fold(config, |value, key| value.get_mut(*key))?
        .as_mapping_mut()
}

/// Rewrites the two encodings 0.3.2 wrote for most durations, wherever they
/// are: `{secs, nanos}` and `"<secs>.<9 digit nanos>"`. Nothing else in a
/// config takes either shape.
fn humanize_std_durations(value: &mut Value) {
    let duration = match &*value {
        Value::Mapping(_) => StdDuration::deserialize(&*value)
            .ok()
            .map(|StdDuration { secs, nanos }| Duration::new(secs, nanos)),
        Value::String(string) => string.split_once('.').and_then(|(secs, nanos)| {
            let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
            (digits(secs) && nanos.len() == 9 && digits(nanos))
                .then(|| Some(Duration::new(secs.parse().ok()?, nanos.parse().ok()?)))
                .flatten()
        }),
        _ => None,
    };
    if let Some(duration) = duration {
        *value = duration_string(duration);
        return;
    }
    match value {
        Value::Mapping(mapping) => mapping.values_mut().for_each(humanize_std_durations),
        Value::Sequence(values) => values.iter_mut().for_each(humanize_std_durations),
        Value::Tagged(tagged) => humanize_std_durations(&mut tagged.value),
        _ => {}
    }
}

fn duration_string(duration: Duration) -> Value {
    Value::String(SpanPrinter::new().unsigned_duration_to_string(&duration))
}

/// 0.3.2 named the log files after the time `init-config` ran, in Unix
/// seconds; they aren't prefixed by default now.
fn drop_generated_log_prefix(config: &mut Value) {
    if let Some(file) = mapping_at(config, &["tracing", "logger", "file"])
        && file
            .get("prefix")
            .and_then(Value::as_str)
            .is_some_and(|prefix| !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit()))
    {
        file.remove("prefix");
    }
}

/// 0.3.2 wrote the built-in log filter of the configured level into every
/// config. Unchanged, it's dropped, so the node follows the built-in filter of
/// the release it runs, which applies when none is configured.
fn drop_built_in_log_filter(config: &mut Value) {
    let Some(tracing) = mapping_at(config, &["tracing"]) else {
        return;
    };
    let level = tracing.get("level").map_or_else(
        || Some(TracingConfig::default().level),
        |level| level.as_str()?.parse::<Level>().ok(),
    );
    let configured = tracing
        .get("filter")
        .and_then(|filter| serde_yaml::from_value::<Layer>(filter.clone()).ok());
    if let (Some(level), Some(Layer::Env(configured))) = (level, configured)
        && default_envfilter_config(level)
            .is_some_and(|built_in| built_in.filters == configured.filters)
    {
        tracing.remove("filter");
    }
}

#[cfg(test)]
mod tests {
    use lb_groth16::Fr;
    use lb_key_management_system_service::keys::{Ed25519Key, ZkKey};
    use num_bigint::BigUint;
    use serde::Serialize;

    use super::*;
    use crate::config::keystore::KeyTitle;

    fn yaml(yaml: &str) -> Value {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn rewrites_a_0_3_2_config_into_the_new_format() {
        let mut config = yaml("
api: {backend: {timeout: 45, max_body_size: 10}}
network:
  backend:
    swarm:
      gossipsub: {heartbeat_interval: {secs: 1, nanos: 0}, max_ihave_length: 4000, max_ihave_messages: 20, max_messages_per_rpc: null, published_message_ids_cache_time: {secs: 10, nanos: 0}}
      kademlia: {query_timeout_secs: 90, periodic_bootstrap_interval_secs: null, caching: {type: Enabled, config: {max_peers: 7}}}
      identify: {interval_secs: 300}
      chain_sync: {peer_response_timeout: 1500}
      nat: {autonat: {probe_interval_millisecs: 250}, mapping: {timeout: '1.500000000'}}
mempool: {tx_ttl: '32400.000000000', seen_items_subscription_channel_size: 64}
tracing:
  level: INFO
  logger: {file: {prefix: '1793708149'}}
  metrics: {enable_open_metrics: false}
");
        config["tracing"]["filter"] = Value::Tagged(Box::new(TaggedValue {
            tag: Tag::new("Env"),
            value: to_value(default_envfilter_config(Level::INFO).unwrap()).unwrap(),
        }));
        migrate(&mut config, None).unwrap();
        assert_eq!(
            config,
            yaml(
                "
api: {backend: {timeout: 45s, max_body_size: 10}}
network:
  backend:
    swarm:
      gossipsub: {heartbeat_interval: 1s, max_ihave_messages_heartbeat: 20}
      kademlia: {query_timeout: 1m 30s, periodic_bootstrap_interval: null, cache_size: 7}
      identify: {interval: 5m}
      chain_sync: {peer_response_timeout: 1s 500ms}
      nat: {autonat: {probe_interval: 250ms}, mapping: {timeout: 1s 500ms}}
mempool: {seen_items_subscription_channel_size: 64}
tracing:
  level: INFO
  logger: {file: {}}
  metrics: {}
"
            )
        );
        // Already upgraded, nothing changes.
        let upgraded = config.clone();
        migrate(&mut config, None).unwrap();
        assert_eq!(config, upgraded);

        // Disabled caching, a custom prefix and a customised filter are kept.
        let mut config = yaml(
            "
network: {backend: {swarm: {kademlia: {caching: {type: Disabled}}, gossipsub: {max_messages_per_rpc: 100}}}}
tracing: {logger: {file: {prefix: node-a}}, filter: !Env {filters: {'*': DEBUG}}}
",
        );
        migrate(&mut config, None).unwrap();
        assert_eq!(
            config,
            yaml(
                "
network: {backend: {swarm: {kademlia: {cache_size: null}, gossipsub: {max_publish_messages: 100}}}}
tracing: {logger: {file: {prefix: node-a}}, filter: !Env {filters: {'*': DEBUG}}}
"
            )
        );

        // 0.4.0's IHAVE limits are dropped too.
        let mut config = yaml(
            "network: {backend: {swarm: {gossipsub: {max_control_messages_sent: 5000, max_control_message_size: 16384}}}}",
        );
        migrate(&mut config, None).unwrap();
        assert_eq!(config, yaml("network: {backend: {swarm: {gossipsub: {}}}}"));
    }

    fn text(value: impl Serialize) -> String {
        match to_value(value).unwrap() {
            Value::Tagged(tagged) => tagged.value.as_str().unwrap().to_owned(),
            value => value.as_str().unwrap().to_owned(),
        }
    }

    #[test]
    fn a_kms_key_id_that_is_not_a_string_is_an_error() {
        let mut config = yaml(&format!(
            "kms: {{backend: {{keys: {{1: !Zk {key}}}}}}}",
            key = text(Key::Zk(ZkKey::from(BigUint::from(5u8)))),
        ));
        assert!(migrate(&mut config, None).is_err());
    }

    #[test]
    fn keys_become_keystore_titles_or_kms_key_ids() {
        let keystore = Keystore::default();
        let zk_pk = |title| keystore.get_zk(title).unwrap().1.to_public_key();
        let (_, network_key) = keystore.get_ed25519(KeyTitle::NETWORK_SWARM).unwrap();
        let extra_sk = ZkKey::from(BigUint::from(5u8));
        let extra_pk = extra_sk.to_public_key();
        let extra = Key::Zk(extra_sk);
        let extra_id = extra.key_id();
        let watched = ZkPublicKey::new(Fr::from(9u64));
        let (_, leader) = keystore.get(KeyTitle::LEADER_FUNDING).unwrap();
        let leader_id = leader.key_id();
        let mut config = yaml(&format!(
            "
network: {{backend: {{swarm: {{node_key: {node_key}}}}}}}
blend: {{core: {{zk: {{secret_key_kms_id: {leader_id}}}}}}}
kms: {{backend: {{keys: {{{extra_id}: !Zk {extra}, {leader_id}: !Zk {leader}, copy: !Zk {leader}}}}}}}
cryptarchia: {{leader: {{wallet: {{funding_pk: {extra_pk}}}}}}}
sdp: {{wallet: {{funding_pk: {sdp_pk}}}}}
wallet:
  voucher_master_key_id: copy
  known_keys: {{{extra_id}: {extra_pk}, copy: {leader_pk}, gone: {watched}}}
pow: {{auto_claim: {{targets: [{{public_key: {watched}, threshold: 1}}, {{public_key: {pow_pk}}}]}}}}
",
            node_key = text(Key::Ed25519(Ed25519Key::from_bytes(network_key.as_bytes()))),
            extra = text(&extra),
            leader = text(leader),
            extra_pk = text(extra_pk),
            sdp_pk = text(zk_pk(KeyTitle::SDP_FUNDING)),
            leader_pk = text(zk_pk(KeyTitle::LEADER_FUNDING)),
            watched = text(watched),
            pow_pk = text(zk_pk(KeyTitle::POW_CLAIM)),
        ));
        migrate(&mut config, Some(&keystore)).unwrap();
        assert_eq!(
            config,
            yaml(&format!(
                "
network: {{backend: {{swarm: {{node_key_id: NetworkSwarm}}}}}}
blend: {{core: {{zk: {{secret_key_kms_id: LeaderFunding}}}}}}
kms: {{backend: {{keys: {{{extra_id}: !Zk {extra}, copy: !Zk {leader}}}}}}}
cryptarchia: {{leader: {{wallet: {{funding_key_id: {extra_id}}}}}}}
sdp: {{wallet: {{funding_key_id: SdpFunding}}}}
wallet:
  voucher_master_key_id: copy
pow: {{auto_claim: {{targets: [{{public_key: {watched}, threshold: 1}}, {{key_id: PoWClaim}}]}}}}
",
                extra = text(&extra),
                leader = text(leader),
                watched = text(watched),
            ))
        );
        let upgraded = config.clone();
        migrate(&mut config, Some(&keystore)).unwrap();
        assert_eq!(config, upgraded);

        let mut config = yaml(&format!(
            "
network: {{backend: {{swarm: {{node_key: {node_key}}}}}}}
blend: {{non_ephemeral_signing_key_id: {extra_id}}}
kms: {{backend: {{keys: {{{extra_id}: !Zk {extra}}}}}}}
wallet: {{known_keys: {{{extra_id}: {extra_pk}}}}}
",
            node_key = text(Key::Ed25519(Ed25519Key::from_bytes(network_key.as_bytes()))),
            extra = text(&extra),
            extra_pk = text(extra_pk),
        ));
        migrate(&mut config, None).unwrap();
        let network_key = Key::Ed25519(Ed25519Key::from_bytes(network_key.as_bytes()));
        let network_id = network_key.key_id();
        assert_eq!(
            config["network"]["backend"]["swarm"]["node_key_id"],
            network_id.as_str()
        );
        assert_eq!(
            config["kms"]["backend"]["keys"][network_id.as_str()],
            to_value(&network_key).unwrap()
        );
        assert_eq!(
            config["blend"]["non_ephemeral_signing_key_id"],
            extra_id.as_str()
        );
        assert_eq!(config["wallet"], yaml("{}"));
    }

    #[test]
    fn a_funding_key_held_under_an_alias_is_named_by_it() {
        let key = ZkKey::from(BigUint::from(5u8));
        let funding_pk = text(key.to_public_key());
        let mut config = yaml(&format!(
            "
sdp: {{wallet: {{funding_pk: {funding_pk}}}}}
kms: {{backend: {{keys: {{my-funds: !Zk {key}}}}}}}
",
            key = text(Key::Zk(key)),
        ));
        migrate(&mut config, Some(&Keystore::default())).unwrap();
        assert_eq!(config["sdp"], yaml("wallet: {funding_key_id: my-funds}"));
    }

    #[test]
    fn a_funding_key_the_node_does_not_hold_is_an_error() {
        let keystore = Keystore::default();
        let unknown = text(ZkPublicKey::new(Fr::from(9u64)));
        for section in ["cryptarchia: {leader: {wallet: ", "sdp: {wallet: "] {
            let closing = "}".repeat(section.matches('{').count());
            let mut config = yaml(&format!("{section}{{funding_pk: {unknown}}}{closing}"));
            let error = migrate(&mut config, Some(&keystore)).unwrap_err();
            assert!(
                format!("{error:?}")
                    .contains("is not a key of the keystore or of `kms.backend.keys`"),
                "{error}"
            );
        }
    }

    #[test]
    fn a_node_key_the_keystore_does_not_hold_keeps_its_identity() {
        let keystore = Keystore::default();
        let key = Key::Ed25519(Ed25519Key::from_bytes(&[7; 32]));
        let key_id = key.key_id();
        let key = text(key);
        for (kms_keys, id) in [
            ("{}", key_id.as_str()),
            ("{my-net: !Ed25519 KEY}", "my-net"),
        ] {
            let kms_keys = kms_keys.replace("KEY", &key);
            let mut config = yaml(&format!(
                "
network: {{backend: {{swarm: {{node_key: {key}}}}}}}
kms: {{backend: {{keys: {kms_keys}}}}}
"
            ));
            migrate(&mut config, Some(&keystore)).unwrap();
            assert_eq!(
                config,
                yaml(&format!(
                    "
network: {{backend: {{swarm: {{node_key_id: {id}}}}}}}
kms: {{backend: {{keys: {{{id}: !Ed25519 {key}}}}}}}
"
                ))
            );
        }
    }

    #[test]
    fn user_aliases_of_keystore_keys_are_kept() {
        let keystore = Keystore::default();
        let (_, network_key) = keystore.get(KeyTitle::NETWORK_SWARM).unwrap();
        let config = yaml(&format!(
            "
network: {{backend: {{swarm: {{node_key_id: my-net}}}}}}
kms: {{backend: {{keys: {{my-net: !Ed25519 {network_key}}}}}}}
",
            network_key = text(network_key),
        ));
        let mut migrated = config.clone();
        migrate(&mut migrated, Some(&keystore)).unwrap();
        assert_eq!(migrated, config);
    }
}
