use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    path::Path,
};

use bytes::Bytes;
use lb_core::sdp::{ProviderId, ServiceType};
use lb_key_management_system_service::{
    backend::preload::{KeyId, PreloadKeyId as _},
    keys::{Ed25519Key, Key, ZkKey, ZkPublicKey, kdf_public_key},
};
use lb_sdp_service::ProviderIdentity;
use lb_services_utils::overwatch::RecoveryData;
use lb_tracing::logging::local::TextKind;
use lb_utils::yaml::{OnUnknownKeys, deserialize_from_value, deserialize_value_at_path};
use num_bigint::BigUint;
use tracing::Level;

use crate::{
    UserConfig,
    cli::{
        CliArgs, InitArgs, build_run_config, build_run_config_from_env, refuse_removed_env_vars,
    },
    config::{
        DeploymentSettings, RequiredValues as ConfigRequiredValues,
        blend::{
            ServiceConfig as BlendServiceConfig,
            serde::{Config as BlendConfig, RequiredValues as BlendRequiredValues},
        },
        check_leader_funding_key, check_pow_claim_targets,
        cryptarchia::serde::{
            Config as CryptarchiaConfig, RequiredValues as CryptarchiaRequiredValues,
        },
        keystore::{KeyTitle, Keystore},
        mempool::ServiceConfig as MempoolServiceConfig,
        migrations::ConfigVersion,
        network::serde::nat,
        parse_log_filter_layer,
        pow::serde::ClaimTarget,
        sdp::{
            ServiceConfig as SdpServiceConfig,
            serde::{Config as SdpConfig, RequiredValues as SdpRequiredValues},
        },
        storage::{
            ServiceConfig as StorageServiceConfig,
            serde::{Config as StorageConfig, RocksDbSettings, STATE_VERSION},
        },
        tracing::serde::{
            console::{Layer as ConsoleLayer, TokioConfig},
            filter::{EnvConfig, Layer},
            logger::{LogFormat, OtlpConfig as LoggerOtlpConfig},
            metrics::{Layer as MetricsLayer, OtlpConfig as MetricsOtlpConfig},
            tracing::{Layer as TracingLayer, OtlpConfig as TracingOtlpConfig},
        },
        wallet::{
            ServiceConfig as WalletServiceConfig,
            serde::{Config as WalletConfig, RequiredValues as WalletRequiredValues},
        },
    },
};

const BLEND_RECOVERY_MARKER: &[u8] = b"recovery/test/blend";
const MEMPOOL_RECOVERY_MARKER: &[u8] = b"recovery/test/mempool";
const SDP_RECOVERY_MARKER: &[u8] = b"recovery/test/sdp";
const WALLET_RECOVERY_MARKER: &[u8] = b"recovery/test/wallet";

fn recovery_data_fixture() -> RecoveryData {
    RecoveryData::new(HashMap::from([
        (BLEND_RECOVERY_MARKER.to_vec(), Bytes::from_static(b"blend")),
        (
            MEMPOOL_RECOVERY_MARKER.to_vec(),
            Bytes::from_static(b"mempool"),
        ),
        (SDP_RECOVERY_MARKER.to_vec(), Bytes::from_static(b"sdp")),
        (
            WALLET_RECOVERY_MARKER.to_vec(),
            Bytes::from_static(b"wallet"),
        ),
    ]))
}

#[test]
fn tokio_console_config_defaults_to_loopback_default_console_port() {
    let config = TokioConfig::default();

    assert_eq!(config.bind_address, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(config.port, 6_669);
    assert_eq!(config.recording_path, None);
}

#[test]
fn log_format_defaults_to_text_and_accepts_json() {
    assert_eq!(LogFormat::default(), LogFormat::Text(TextKind::Ansi));
    assert_eq!(
        serde_yaml::from_str::<LogFormat>("Json").unwrap(),
        LogFormat::Json
    );
}

#[test]
fn tokio_console_config_deserializes() {
    let layer: ConsoleLayer = serde_yaml::from_str(
        "
            !Console
            bind_address: 127.0.0.1
            port: 6669
        ",
    )
    .expect("tokio-console config should deserialize");

    let ConsoleLayer::Console(config) = layer else {
        panic!("expected console layer");
    };

    assert_eq!(config.bind_address, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(config.port, 6_669);
    assert_eq!(config.recording_path, None);
}

#[test]
fn tokio_console_config_deserializes_recording_path_and_converts() {
    let layer: ConsoleLayer = serde_yaml::from_str(
        "
            !Console
            bind_address: 127.0.0.1
            port: 6669
            recording_path: /tmp/node-tokio-console.jsonl
        ",
    )
    .expect("tokio-console config should deserialize");

    let ConsoleLayer::Console(config) = layer else {
        panic!("expected console layer");
    };
    let tracing_config: lb_tracing_service::ConsoleLayerSettings =
        ConsoleLayer::Console(config.clone()).into();
    let lb_tracing_service::ConsoleLayerSettings::Console(tracing_config) = tracing_config else {
        panic!("expected console layer");
    };

    assert_eq!(tracing_config.bind_address, "127.0.0.1");
    assert_eq!(tracing_config.port, 6_669);
    assert_eq!(tracing_config.recording_path, config.recording_path);
}

#[test]
fn parse_config_path() {
    use clap::Parser as _;
    let parsed_args = CliArgs::parse_from(["", "test_cfg.yaml"]);
    assert_eq!(
        parsed_args.user_config_path().to_str().unwrap(),
        "test_cfg.yaml"
    );
}

/// Builds a minimal, valid [`UserConfig`] for override tests.
fn minimal_user_config() -> UserConfig {
    UserConfig::with_required_values(ConfigRequiredValues {
        blend: BlendConfig::with_required_values(BlendRequiredValues {
            non_ephemeral_signing_key_id: "non_ephemeral_signing_key_id".into(),
            secret_key_kms_id: "secret_key_kms_id".into(),
        }),
        cryptarchia: CryptarchiaConfig::with_required_values(CryptarchiaRequiredValues {
            funding_key_id: "leader_funding_key_id".into(),
        }),
        sdp: SdpConfig::with_required_values(SdpRequiredValues {
            funding_key_id: "sdp_funding_key_id".into(),
        }),
        wallet: WalletConfig::with_required_values(WalletRequiredValues {
            voucher_master_key_id: "voucher_master_key_id".into(),
        }),
    })
}

#[test]
fn blend_provider_identity_uses_the_quota_public_key() {
    let mut config = minimal_user_config();
    let quota_key = ZkKey::new(7u64.into());
    let quota_id = kdf_public_key(quota_key.as_fr());
    assert_ne!(quota_id, quota_key.to_public_key());
    config.kms.backend.keys.insert(
        "non_ephemeral_signing_key_id".into(),
        Key::Ed25519(Ed25519Key::from_bytes(&[1; 32])),
    );
    config
        .kms
        .backend
        .keys
        .insert("secret_key_kms_id".into(), Key::Zk(quota_key));

    assert_eq!(config.blend_provider_identity().unwrap().zk_id, quota_id);
}

#[test]
fn a_leader_funding_key_the_kms_does_not_hold_is_refused() {
    let mut config = minimal_user_config_with_keys();
    assert!(check_leader_funding_key(&config).is_ok());

    config.kms.backend.keys.remove("leader_funding_key_id");
    let error = check_leader_funding_key(&config).unwrap_err().to_string();
    assert!(
        error.contains("'leader_funding_key_id' not found"),
        "{error}"
    );
}

#[test]
fn a_pow_claim_target_the_wallet_does_not_track_is_refused() {
    let mut config = minimal_user_config_with_keys();
    let target = |public_key| ClaimTarget {
        key_id: None,
        public_key: Some(public_key),
        threshold: 1,
    };
    config.pow.auto_claim.targets = vec![target(config.sdp_funding_pk().unwrap())];
    assert!(check_pow_claim_targets(&config).is_ok());

    config.pow.auto_claim.targets = vec![target(ZkPublicKey::zero())];
    let error = check_pow_claim_targets(&config).unwrap_err().to_string();
    assert!(error.contains("pow.auto_claim.targets"), "{error}");
    assert!(error.contains(&"0".repeat(64)), "{error}");
}

fn minimal_user_config_with_keys() -> UserConfig {
    let mut config = minimal_user_config();
    let ed25519 = |byte| Key::from(Ed25519Key::from_bytes(&[byte; 32]));
    let zk = |n: u8| Key::from(ZkKey::from(BigUint::from(n)));
    config.kms.backend.keys.extend([
        (KeyTitle::NETWORK_SWARM.into(), ed25519(1)),
        ("non_ephemeral_signing_key_id".into(), ed25519(2)),
        ("secret_key_kms_id".into(), zk(1)),
        ("leader_funding_key_id".into(), zk(2)),
        ("sdp_funding_key_id".into(), zk(3)),
        ("voucher_master_key_id".into(), zk(4)),
    ]);
    config
}

/// Environment variables applied on top of the YAML config must reach the
/// resulting `RunConfig`, matching the standalone binary's behaviour (which the
/// c-bindings reuse via `build_run_config_from_env`).
#[test]
#[serial_test::serial]
#[expect(
    unsafe_code,
    reason = "Setting environment variables is unsafe since Rust 2024."
)]
fn build_run_config_from_env_applies_environment_overrides() {
    let http_host = "127.0.0.1:8080";
    let state_path = "/tmp/env-override-test-state";

    // SAFETY: The test is serialized via `#[serial]`, and the variables are
    // removed again before any assertion runs, so no other thread observes
    // them.
    unsafe { std::env::set_var("HTTP_HOST", http_host) };
    // SAFETY: see above.
    unsafe { std::env::set_var("STATE_PATH", state_path) };
    // SAFETY: see above.
    unsafe { std::env::set_var("LOG_LEVEL", "debug") };

    let run_config = build_run_config_from_env(minimal_user_config_with_keys());

    // Clean up before asserting so a failing assertion can't leak env state.
    // SAFETY: see above.
    unsafe { std::env::remove_var("HTTP_HOST") };
    // SAFETY: see above.
    unsafe { std::env::remove_var("STATE_PATH") };
    // SAFETY: see above.
    unsafe { std::env::remove_var("LOG_LEVEL") };

    let run_config = run_config.expect("env overrides should build a valid RunConfig");

    assert_eq!(
        run_config.user.api.backend.listen_address,
        http_host.parse().unwrap()
    );
    assert_eq!(
        run_config.user.state.base_folder,
        std::path::PathBuf::from(state_path)
    );
    assert_eq!(run_config.user.tracing.level, Level::DEBUG);
}

#[test]
fn removed_environment_variables_are_refused() {
    assert!(refuse_removed_env_vars(|_| false).is_ok());
    for removed in ["NET_NODE_KEY", "CRYPTARCHIA_FUNDING_PK", "SDP_FUNDING_PK"] {
        let error = refuse_removed_env_vars(|name| name == removed).unwrap_err();
        assert!(error.to_string().contains(removed), "{error}");
    }
}

#[test]
fn service_settings_receive_recovery_data() {
    const STATE_PATH: &str = "./state";
    let recovery_data = recovery_data_fixture();

    let blend_config = BlendConfig::with_required_values(BlendRequiredValues {
        non_ephemeral_signing_key_id: "non_ephemeral_signing_key_id".into(),
        secret_key_kms_id: "secret_key_kms_id".into(),
    });
    let cryptarchia_config = CryptarchiaConfig::with_required_values(CryptarchiaRequiredValues {
        funding_key_id: "leader_funding_key_id".into(),
    });
    let sdp_config = SdpConfig::with_required_values(SdpRequiredValues {
        funding_key_id: "sdp_funding_key_id".into(),
    });
    let wallet_config = WalletConfig::with_required_values(WalletRequiredValues {
        voucher_master_key_id: "voucher_master_key_id".into(),
    });
    let storage_config = StorageConfig {
        backend: RocksDbSettings {
            folder_name: "db".into(),
            ..RocksDbSettings::default()
        },
    };
    let user_config = {
        let mut base_config = UserConfig::with_required_values(ConfigRequiredValues {
            blend: blend_config,
            cryptarchia: cryptarchia_config,
            sdp: sdp_config,
            wallet: wallet_config,
        });
        base_config.storage = storage_config;
        base_config
    };

    let deployment_settings = DeploymentSettings::default();
    let (_, blend_core_service_settings, _, _) = BlendServiceConfig {
        user: user_config.blend.clone(),
    }
    .into_blend_services_settings(recovery_data.clone(), deployment_settings.era_schedule());
    assert_eq!(
        blend_core_service_settings
            .recovery_data
            .take(BLEND_RECOVERY_MARKER)
            .unwrap(),
        Some(Bytes::from_static(b"blend"))
    );

    let wallet_service_settings = WalletServiceConfig {
        user: user_config.wallet.clone(),
    }
    .into_wallet_service_settings(
        HashMap::new(),
        recovery_data.clone(),
        deployment_settings.era_schedule(),
    );
    assert_eq!(
        wallet_service_settings
            .recovery_data
            .take(WALLET_RECOVERY_MARKER)
            .unwrap(),
        Some(Bytes::from_static(b"wallet"))
    );

    let mempool_service_settings = MempoolServiceConfig {
        user: user_config.mempool.clone(),
    }
    .into_mempool_service_settings(deployment_settings.era_schedule(), &recovery_data);
    assert_eq!(
        mempool_service_settings
            .recovery_data
            .take(MEMPOOL_RECOVERY_MARKER)
            .unwrap(),
        Some(Bytes::from_static(b"mempool"))
    );

    let sdp_service_settings = SdpServiceConfig {
        user: user_config.sdp.clone(),
    }
    .into_sdp_service_settings(
        ProviderIdentity {
            service_type: ServiceType::BlendNetwork,
            provider_id: ProviderId(Ed25519Key::from_bytes(&[0; 32]).public_key()),
            zk_id: ZkPublicKey::zero(),
        },
        ZkPublicKey::zero(),
        recovery_data,
    );
    assert_eq!(
        sdp_service_settings
            .recovery_data
            .take(SDP_RECOVERY_MARKER)
            .unwrap(),
        Some(Bytes::from_static(b"sdp"))
    );

    let storage_service_settings = StorageServiceConfig {
        user: user_config.storage.clone(),
    }
    .into_rocks_backend_settings(&user_config.state);
    assert_eq!(
        storage_service_settings.db_path,
        Path::new(STATE_PATH).join(format!("db-v{STATE_VERSION}"))
    );
}

#[test]
fn parse_log_filter_layer_parses_global_and_target_directives() {
    let layer = parse_log_filter_layer("warn,logos_blockchain=debug,libp2p=info")
        .expect("filter should parse");

    let Layer::Env(EnvConfig { filters }) = layer else {
        panic!("expected env filter layer");
    };

    assert_eq!(filters.get("*"), Some(&Level::WARN));
    assert_eq!(filters.get("logos_blockchain"), Some(&Level::DEBUG));
    assert_eq!(filters.get("libp2p"), Some(&Level::INFO));
}

#[test]
fn parse_log_filter_layer_rejects_invalid_level() {
    let error =
        parse_log_filter_layer("logos_blockchain=debgu").expect_err("invalid level should fail");

    assert!(
        error
            .to_string()
            .contains("Invalid log filter level provided: debgu")
    );
}

#[test]
fn parse_log_filter_layer_rejects_empty_directive() {
    let error =
        parse_log_filter_layer("logos_blockchain=").expect_err("empty directive should fail");

    assert!(
        error
            .to_string()
            .contains("Invalid log filter directive: logos_blockchain=")
    );
}

#[test]
fn parse_log_filter_layer_rejects_unknown_blend_target() {
    let error = parse_log_filter_layer("logos_blockchain::blend::service::missing=debug")
        .expect_err("unknown blend target should fail");

    assert!(
        error
            .to_string()
            .contains("unknown log filter target `logos_blockchain::blend::service::missing`")
    );
}

#[test]
fn env_config_serializes_and_deserializes_typed_levels() {
    let config = EnvConfig {
        filters: [
            ("*".to_owned(), Level::WARN),
            ("logos_blockchain".to_owned(), Level::DEBUG),
            ("libp2p".to_owned(), Level::INFO),
        ]
        .into_iter()
        .collect(),
    };

    let json = serde_json::to_string(&config).expect("serialize env config");
    let decoded: EnvConfig = serde_json::from_str(&json).expect("deserialize env config");

    assert_eq!(decoded.filters, config.filters);
}

#[test]
fn env_config_deserialization_rejects_invalid_level() {
    let error = serde_json::from_str::<EnvConfig>(r#"{"filters":{"logos_blockchain":"debgu"}}"#)
        .expect_err("invalid level should fail");

    assert!(
        error
            .to_string()
            .contains("Invalid log filter level provided: debgu")
    );
}

#[test]
fn env_config_deserialization_rejects_unknown_blend_target() {
    let error = serde_json::from_str::<EnvConfig>(
        r#"{"filters":{"logos_blockchain::blend::service::missing":"debug"}}"#,
    )
    .expect_err("unknown blend target should fail");

    assert!(
        error
            .to_string()
            .contains("unknown log filter target `logos_blockchain::blend::service::missing`")
    );
}

#[test]
#[serial_test::serial]
fn init_config_writes_only_overrides_and_load_fills_them_from_the_keystore() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("user_config.yaml");
    let mut args = InitArgs::default();
    args.output.clone_from(&config_path);
    args.network.port = Some(4000);
    args.log.directory = Some("/logs".into());
    crate::cli::config::init::run(args).unwrap();

    let written: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
    assert_eq!(
        written,
        serde_yaml::from_str::<serde_yaml::Value>(&format!(
            "{{version: {}, network: {{backend: {{swarm: {{port: 4000}}}}}}, tracing: \
             {{logger: {{file: {{directory: /logs}}}}}}}}",
            ConfigVersion::current()
        ))
        .unwrap()
    );

    let keystore = Keystore::load(&dir.path().join("keystore.yaml")).unwrap();
    let (_, node_key) = keystore.get_ed25519(KeyTitle::NETWORK_SWARM).unwrap();
    let config = UserConfig::load(&config_path).unwrap();
    assert_eq!(config.network_key().unwrap().as_ref(), node_key.as_bytes());
    assert_eq!(
        config.network.backend.swarm.node_key_id,
        KeyTitle::NETWORK_SWARM
    );
    assert_eq!(
        config.blend.non_ephemeral_signing_key_id,
        KeyTitle::BLEND_SIGNING
    );
    assert_eq!(config.blend.core.zk.secret_key_kms_id, KeyTitle::BLEND_ZK);
    assert_eq!(
        config.wallet.voucher_master_key_id,
        KeyTitle::VOUCHER_MASTER
    );
    assert_eq!(
        config.cryptarchia.leader.wallet.funding_key_id,
        KeyTitle::LEADER_FUNDING
    );
    assert_eq!(config.sdp.wallet.funding_key_id, KeyTitle::SDP_FUNDING);
    assert_eq!(
        config.pow.auto_claim.targets[0].key_id.as_deref(),
        Some(KeyTitle::POW_CLAIM)
    );
    assert!(config.resolve_keys().is_ok());
    assert_eq!(config.network.backend.swarm.port, 4000);
    assert_eq!(
        config.tracing.logger.file.unwrap().directory,
        Path::new("/logs")
    );
    assert_eq!(config.kms.backend.keys.len(), keystore.get_all().count());

    std::fs::write(&config_path, "").unwrap();
    assert!(UserConfig::load(&config_path).is_ok());
}

#[test]
fn redacted_config_hides_the_keys_and_the_otlp_authorization_headers() {
    let mut config = minimal_user_config();
    config.tracing.logger.otlp = Some(LoggerOtlpConfig {
        authorization_header: Some("Bearer logs".into()),
        ..Default::default()
    });
    config.tracing.metrics = MetricsLayer::new(
        Some(MetricsOtlpConfig {
            authorization_header: Some("Bearer metrics".into()),
            ..Default::default()
        }),
        None,
    );
    config.tracing.tracing = TracingLayer::Otlp(TracingOtlpConfig {
        authorization_header: Some("Bearer traces".into()),
        ..Default::default()
    });

    let redacted = serde_yaml::to_string(&config.redacted().unwrap()).unwrap();
    assert!(!redacted.contains("Bearer"));
    assert_eq!(redacted.matches("<secret>").count(), 4);
}

#[test]
fn resolve_keys_checks_every_key_id() {
    type Field = fn(&mut UserConfig) -> &mut KeyId;
    let fields: [(Field, &str, &str); 6] = [
        (
            |c| &mut c.network.backend.swarm.node_key_id,
            "Network node key",
            "Ed25519",
        ),
        (
            |c| &mut c.blend.non_ephemeral_signing_key_id,
            "Blend non-ephemeral signing key",
            "Ed25519",
        ),
        (
            |c| &mut c.blend.core.zk.secret_key_kms_id,
            "Blend ZK signing key",
            "Zk",
        ),
        (
            |c| &mut c.cryptarchia.leader.wallet.funding_key_id,
            "Leader funding key",
            "Zk",
        ),
        (
            |c| &mut c.sdp.wallet.funding_key_id,
            "SDP funding key",
            "Zk",
        ),
        (
            |c| &mut c.wallet.voucher_master_key_id,
            "Voucher master key",
            "Zk",
        ),
    ];
    let keys = minimal_user_config_with_keys().resolve_keys().unwrap();
    assert_eq!(
        keys.node_key.as_ref(),
        Ed25519Key::from_bytes(&[1; 32]).into_unsecured().as_bytes()
    );
    assert_eq!(
        keys.leader_funding_pk,
        ZkKey::from(BigUint::from(2u8)).to_public_key()
    );

    for (field, name, kind) in fields {
        let mut config = minimal_user_config_with_keys();
        let alias = field(&mut config).clone();
        *field(&mut config) = config.kms.backend.keys[&alias].key_id();
        config.resolve_keys().unwrap();

        let other_kind = if kind == "Zk" {
            "non_ephemeral_signing_key_id"
        } else {
            "secret_key_kms_id"
        };
        for (id, error) in [
            (other_kind, format!("{name} '{other_kind}' must be {kind}")),
            ("missing", format!("{name} 'missing' not found in KMS")),
        ] {
            *field(&mut config) = id.into();
            let resolved = config.resolve_keys().err().unwrap();
            assert!(resolved.contains(&error), "{resolved}");
        }
    }
}

#[test]
fn a_kms_key_id_cannot_be_the_public_key_of_another_key() {
    let mut config = minimal_user_config_with_keys();
    let a = Key::from(ZkKey::from(BigUint::from(11u8)));
    let b = Key::from(ZkKey::from(BigUint::from(12u8)));
    let keys = &mut config.kms.backend.keys;
    keys.insert(a.key_id(), a.clone());
    keys.insert("b".into(), b.clone());
    config.resolve_keys().unwrap();
    config.kms.backend.keys.insert(b.key_id(), a);
    let error = config.resolve_keys().err().unwrap();
    assert!(
        error.contains("is the public key of another key"),
        "{error}"
    );
}

#[test]
fn claim_targets_take_a_key_id_or_a_public_key() {
    let mut config = minimal_user_config_with_keys();
    let pk = config.cryptarchia_funding_pk().unwrap();
    let other = ZkPublicKey::zero();
    config.pow.auto_claim.targets = vec![
        ClaimTarget {
            key_id: Some("leader_funding_key_id".into()),
            public_key: None,
            threshold: 1,
        },
        ClaimTarget {
            key_id: None,
            public_key: Some(other),
            threshold: 2,
        },
    ];
    let targets = config.pow_claim_targets().unwrap();
    assert_eq!(
        targets.iter().map(|t| t.public_key).collect::<Vec<_>>(),
        [pk, other]
    );

    config.pow.auto_claim.targets[1].key_id = Some("leader_funding_key_id".into());
    assert!(
        config
            .pow_claim_targets()
            .unwrap_err()
            .contains("exactly one")
    );

    config.pow.auto_claim.targets[0].key_id = Some("missing".into());
    assert!(
        config
            .pow_claim_targets()
            .unwrap_err()
            .contains("not found")
    );
}

#[test]
fn nat_config_defaults_its_type_and_rejects_unknown_keys() {
    let nat = |yaml| {
        deserialize_from_value::<nat::Config>(
            serde_yaml::from_str(yaml).unwrap(),
            OnUnknownKeys::Fail,
        )
        .map_err(|error| error.to_string())
    };

    assert!(matches!(
        nat("{autonat: {max_candidates: 3}}").unwrap(),
        nat::Config::Traversal(config) if config.autonat.max_candidates == Some(3)
    ));
    assert!(matches!(
        nat("{type: static, external_address: /ip4/1.2.3.4/udp/1/quic-v1}").unwrap(),
        nat::Config::Static { .. }
    ));
    assert!(
        nat("{autonat: {probe_intreval: 5s}}")
            .unwrap_err()
            .contains("[\"autonat.probe_intreval\"]")
    );
    assert!(nat("{type: static, autonat: {}}").is_err());
}

fn repo_file(path_from_crate_root: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path_from_crate_root)
}

#[test]
fn standalone_node_config_deserializes() {
    let yaml_path = repo_file("../standalone-node-config.yaml");
    assert!(
        yaml_path.exists(),
        "standalone node config should exist at {yaml_path:?}"
    );
    let bytes = std::fs::read(&yaml_path).expect("standalone node config should exist");

    let parsed: Result<UserConfig, serde_yaml::Error> = serde_yaml::from_slice(&bytes);
    assert!(parsed.is_ok(), "standalone node config should deserialize");

    let parsed = deserialize_value_at_path::<UserConfig>(&yaml_path, OnUnknownKeys::Fail);
    assert!(
        parsed.is_ok(),
        "standalone node config should deserialize via loader, got: {:?}",
        parsed.err()
    );
}

#[test]
fn standalone_deployment_config_deserializes() {
    let yaml_path = repo_file("../standalone-deployment-config.yaml");
    assert!(
        yaml_path.exists(),
        "standalone deployment config should exist at {yaml_path:?}"
    );

    let parsed = deserialize_value_at_path::<DeploymentSettings>(&yaml_path, OnUnknownKeys::Fail);
    assert!(
        parsed.is_ok(),
        "standalone deployment config should deserialize via loader, got: {:?}",
        parsed.err()
    );
}

// Parsing the arguments also reads the override flags' environment variables,
// which `build_run_config_from_env_applies_environment_overrides` sets while
// it runs.
#[test]
#[serial_test::serial]
fn standalone_configs_pass_check_config() {
    use clap::Parser as _;

    let dir = tempfile::tempdir().unwrap();
    let user_config_path = dir.path().join("standalone-node-config.yaml");
    // Copy the config so that in case of a migration run on load, the original
    // is not modified.
    std::fs::copy(
        repo_file("../standalone-node-config.yaml"),
        &user_config_path,
    )
    .unwrap();
    let deployment_path = repo_file("../standalone-deployment-config.yaml");

    let args = CliArgs::try_parse_from([
        "logos-blockchain-node",
        user_config_path.to_str().unwrap(),
        "--check-config",
        "--deployment",
        deployment_path.to_str().unwrap(),
    ])
    .unwrap();
    let user_config = UserConfig::load(args.user_config_path()).unwrap();
    build_run_config(user_config, args).unwrap();
}

#[test]
fn partial_blend_backend_keeps_the_peering_degree_check_default() {
    let backend: crate::config::blend::serde::core::BackendConfig =
        serde_yaml::from_str("listening_address: /ip4/0.0.0.0/udp/3500/quic-v1").unwrap();
    assert_eq!(
        backend.peering_degree_check_interval,
        Some(std::time::Duration::from_mins(1))
    );
}

const V0_3_2: &str = include_str!("migrations/v0_3_2.yaml");

fn load_with_keystore(
    config: &str,
    keystore: &str,
    keystore_mode: rustix::fs::Mode,
) -> (String, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("user_config.yaml");
    std::fs::write(&path, config).unwrap();
    let keystore_path = dir.path().join("keystore.yaml");
    std::fs::write(&keystore_path, keystore).unwrap();
    rustix::fs::chmod(&keystore_path, keystore_mode).unwrap();

    UserConfig::load(&path).unwrap();

    let mode = rustix::fs::Mode::from_raw_mode(rustix::fs::stat(&keystore_path).unwrap().st_mode);
    assert_eq!(mode, keystore_mode);
    let loaded = std::fs::read_to_string(&keystore_path).unwrap();
    (keystore.to_owned(), loaded)
}

#[test]
fn load_brings_the_public_keys_of_a_0_3_2_keystore_up_to_date() {
    let (old_config, keystore) = V0_3_2.split_once("\n---\n").unwrap();
    let current_config = format!("version: {}\n", ConfigVersion::current());

    for config in [old_config, "version: 0.3.2\n", &current_config] {
        let mode = rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR;
        let (before, after) = load_with_keystore(config, keystore, mode);
        let keystore: Keystore = serde_yaml::from_str(&after).unwrap();
        let before = before.replace("VaucherMaster", KeyTitle::VOUCHER_MASTER);
        let before: serde_yaml::Value = serde_yaml::from_str(&before).unwrap();
        let after: serde_yaml::Value = serde_yaml::from_str(&after).unwrap();

        assert_eq!(after["secret_keys"], before["secret_keys"]);
        for title in KeyTitle::PREDEFINED_ZK {
            let public_key = &after["public_keys"][title];
            assert_eq!(
                public_key.as_str(),
                Some(&*keystore.get(title).unwrap().1.key_id())
            );
            assert_ne!(public_key, &before["public_keys"][title]);
        }
        for title in KeyTitle::PREDEFINED_ED25519 {
            assert_eq!(after["public_keys"][title], before["public_keys"][title]);
        }
    }
}

#[test]
fn load_leaves_an_up_to_date_keystore_unwritten() {
    let keystore = format!(
        "# Not kept by a rewrite.\n{}",
        serde_yaml::to_string(&Keystore::default()).unwrap()
    );
    let mode = rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR;
    let (before, after) = load_with_keystore("", &keystore, mode);
    assert_eq!(after, before);
}

#[test]
fn load_does_not_fail_on_a_keystore_that_cannot_be_written() {
    let (_, keystore) = V0_3_2.split_once("\n---\n").unwrap();
    let (before, after) = load_with_keystore("", keystore, rustix::fs::Mode::RUSR);
    assert_eq!(after, before);
}
