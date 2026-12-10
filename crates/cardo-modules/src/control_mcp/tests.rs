use super::*;
use crate::vault_ref::DefaultVaultRef;
use cardo_core::config::list_config_backups;
use cardo_core::config::{SecretRef, VaultConfig};
use cardo_core::crypto::{sha256_hex, verify_mode_0600};
use cardo_core::module::{AuthPrincipal, AuthScheme, SlotKind};
use cardo_core::module::{Capability, ControlMcpCall};

fn test_manifest(slot: SlotKind, caps: Vec<Capability>) -> ModuleManifest {
    ModuleManifest {
        id: format!("cardo.test.{}", slot.as_str()),
        version: "0.1.0".to_string(),
        slot,
        sha256: sha256_hex(slot.as_str().as_bytes()),
        ed25519_sig: String::new(),
        capabilities: caps,
        description: "test".to_string(),
        builtin: true,
    }
}

fn admin_principal() -> AuthPrincipal {
    AuthPrincipal {
        subject: "admin".to_string(),
        scheme: AuthScheme::AdminSession,
        scopes: vec!["cardo:admin".to_string()],
        audience: None,
        client_id: Some("admin".to_string()),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn three_tier_l1_read_l2_plan_invalid_and_valid_l3_apply_and_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
        test_manifest(
            SlotKind::VaultRef,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        ),
        VaultConfig::default(),
    ));

    let control = DefaultControlMcp::new(
        test_manifest(
            SlotKind::ControlMcp,
            vec![
                Capability::ReadConfig,
                Capability::ProposeConfig,
                Capability::ApplyConfig,
                Capability::ReadLogs,
            ],
        ),
        ControlMcpConfig {
            max_backups: 2,
            ..Default::default()
        },
        dir.path().to_path_buf(),
        vault,
    );

    let base_cfg =
        CardoConfig::load_from_yaml_str(include_str!("../../../../cardo.example.yaml")).unwrap();
    let mut ctx = RuntimeContext {
        config: base_cfg.clone(),
        active_streams: 0,
        dropped_events: 0,
        hub_snapshot: None,
        network_snapshot: None,
        ai_connect_snapshot: None,
        recent_logs: Vec::new(),
        recent_pulses: Vec::new(),
        modules: Vec::new(),
    };

    // 0. initialize & tools/list
    let init = control
        .handle_call(
            &ControlMcpCall {
                jsonrpc_id: Some(json!(1)),
                method: "initialize".to_string(),
                tool_name: None,
                arguments: json!({}),
                principal: admin_principal(),
            },
            &ctx,
        )
        .await
        .unwrap();
    assert!(init.ok);
    assert_eq!(
        init.payload["result"]["serverInfo"]["name"],
        "cardo-control-mcp"
    );

    let list = control
        .handle_call(
            &ControlMcpCall {
                jsonrpc_id: Some(json!(2)),
                method: "tools/list".to_string(),
                tool_name: None,
                arguments: json!({}),
                principal: admin_principal(),
            },
            &ctx,
        )
        .await
        .unwrap();
    assert!(list.ok);
    let listed_names: Vec<&str> = list.payload["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        listed_names,
        vec![
            "cardo_status",
            "cardo_routes_list",
            "cardo_logs_query",
            "cardo_diagnose_pulse",
            "cardo_generate_client_config",
            "cardo_modules_list",
            "cardo_plan_config",
            "cardo_apply_plan",
            "cardo_rollback",
        ]
    );

    // 1. L1 read-only tools
    for tool in [
        "cardo_status",
        "cardo_routes_list",
        "cardo_logs_query",
        "cardo_diagnose_pulse",
        "cardo_generate_client_config",
        "cardo_modules_list",
    ] {
        let res = control
            .handle_call(
                &ControlMcpCall {
                    jsonrpc_id: Some(json!(3)),
                    method: "tools/call".to_string(),
                    tool_name: Some(tool.to_string()),
                    arguments: json!({}),
                    principal: admin_principal(),
                },
                &ctx,
            )
            .await
            .unwrap();
        assert!(res.ok, "L1 tool {tool} must succeed");
        assert!(res.mutated_config.is_none());
    }

    // 2. L2 invalid configs rejected with ConfigInvalid and zero mutation
    let mut bad_bind = base_cfg.clone();
    bad_bind.server.bind_host = "0.0.0.0".to_string();
    let bad_bind_yaml = bad_bind.to_yaml_string().unwrap();
    let bad_plan = control
        .handle_call(
            &ControlMcpCall {
                jsonrpc_id: Some(json!(4)),
                method: "tools/call".to_string(),
                tool_name: Some("cardo_plan_config".to_string()),
                arguments: json!({ "proposed_yaml": bad_bind_yaml }),
                principal: admin_principal(),
            },
            &ctx,
        )
        .await
        .unwrap();
    assert!(!bad_plan.ok);
    assert_eq!(bad_plan.err_class, ErrorClass::ConfigInvalid);
    assert!(bad_plan.mutated_config.is_none());

    let mut bad_secret = base_cfg.clone();
    bad_secret.identity.admin_bearer_token = Some(SecretRef::new("raw_plaintext_forbidden"));
    let bad_secret_yaml = bad_secret.to_yaml_string().unwrap();
    let bad_secret_res = control
        .handle_call(
            &ControlMcpCall {
                jsonrpc_id: Some(json!(5)),
                method: "tools/call".to_string(),
                tool_name: Some("cardo_plan_config".to_string()),
                arguments: json!({ "proposed_yaml": bad_secret_yaml }),
                principal: admin_principal(),
            },
            &ctx,
        )
        .await
        .unwrap();
    assert!(!bad_secret_res.ok);
    assert_eq!(bad_secret_res.err_class, ErrorClass::ConfigInvalid);

    // 3. L2 valid config plan -> returns plan_id & diff with zero mutation
    let mut next_cfg = base_cfg.clone();
    next_cfg.server.port = 18090;
    let next_yaml = next_cfg.to_yaml_string().unwrap();
    let plan_call = control
        .handle_call(
            &ControlMcpCall {
                jsonrpc_id: Some(json!(6)),
                method: "tools/call".to_string(),
                tool_name: Some("cardo_plan_config".to_string()),
                arguments: json!({ "proposed_yaml": next_yaml }),
                principal: admin_principal(),
            },
            &ctx,
        )
        .await
        .unwrap();
    assert!(plan_call.ok);
    assert!(plan_call.mutated_config.is_none());
    let plan_id = plan_call.payload["result"]["structuredContent"]["plan_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!control.can_rollback());

    // 4. L3 apply plan validates & emits mutated_config without premature backup/status mutation
    let apply_call = control
        .handle_call(
            &ControlMcpCall {
                jsonrpc_id: Some(json!(7)),
                method: "tools/call".to_string(),
                tool_name: Some("cardo_apply_plan".to_string()),
                arguments: json!({ "plan_id": plan_id }),
                principal: admin_principal(),
            },
            &ctx,
        )
        .await
        .unwrap();
    assert!(apply_call.ok);
    let applied_cfg = apply_call
        .mutated_config
        .expect("apply must emit new config");
    assert_eq!(applied_cfg.server.port, 18090);
    // No premature backup before kernel commit!
    assert!(list_config_backups(dir.path()).is_empty());
    assert!(!control.can_rollback());

    // Simulate kernel atomic commit (single-owner backup + finalize_plan)
    let base_sha = base_cfg.canonical_sha256().unwrap();
    let backup_path =
        cardo_core::config::write_config_backup(dir.path(), &base_cfg, &base_sha, 2).unwrap();
    control.finalize_plan(&plan_id, true).unwrap();
    assert!(backup_path.exists());
    verify_mode_0600(&backup_path).unwrap();
    assert!(control.can_rollback());

    // Persisted plan history survives fresh DefaultControlMcp reconstruction (hot-reload!)
    let reloaded = DefaultControlMcp::new(
        control.manifest().clone(),
        ControlMcpConfig {
            max_backups: 2,
            ..Default::default()
        },
        dir.path().to_path_buf(),
        Arc::clone(&control.vault),
    );
    assert_eq!(reloaded.recent_plans().len(), 1);
    assert_eq!(reloaded.recent_plans()[0].plan_id, plan_id);
    assert_eq!(reloaded.recent_plans()[0].status, "applied");

    // Advance active runtime config
    ctx.config = applied_cfg;

    // Re-applying an already applied plan fails cleanly
    let reapply = control
        .handle_call(
            &ControlMcpCall {
                jsonrpc_id: Some(json!(8)),
                method: "tools/call".to_string(),
                tool_name: Some("cardo_apply_plan".to_string()),
                arguments: json!({ "plan_id": plan_id }),
                principal: admin_principal(),
            },
            &ctx,
        )
        .await
        .unwrap();
    assert!(!reapply.ok);

    // 5. L3 rollback -> reads latest backup; consuming backup clears can_rollback()
    let rb_call = control
        .handle_call(
            &ControlMcpCall {
                jsonrpc_id: Some(json!(9)),
                method: "tools/call".to_string(),
                tool_name: Some("cardo_rollback".to_string()),
                arguments: json!({}),
                principal: admin_principal(),
            },
            &ctx,
        )
        .await
        .unwrap();
    assert!(rb_call.ok);
    let restored_cfg = rb_call
        .mutated_config
        .expect("rollback must emit restored config");
    assert_eq!(restored_cfg.server.port, 18080);
    assert_eq!(
        restored_cfg.canonical_sha256().unwrap(),
        base_cfg.canonical_sha256().unwrap()
    );
    cardo_core::config::consume_config_backup(&backup_path).unwrap();
    assert!(!control.can_rollback());

    // 6. Drift detection: plan against base_cfg fails apply if current config changed
    let mut drift_target = base_cfg.clone();
    drift_target.server.port = 18091;
    let drift_plan = control
        .plan_config(&base_cfg, &drift_target.to_yaml_string().unwrap())
        .await
        .unwrap();
    let mut drifted_current = base_cfg.clone();
    drifted_current.server.port = 18099;
    let drift_err = control
        .apply_plan(&drift_plan.plan_id, &drifted_current)
        .await
        .unwrap_err();
    assert!(drift_err.to_string().contains("drifted"));

    // 7. Backup pruning enforces max_backups=2
    let mut cur = base_cfg.clone();
    for next_port in [18101u16, 18102, 18103] {
        let mut prop = cur.clone();
        prop.server.port = next_port;
        let p = control
            .plan_config(&cur, &prop.to_yaml_string().unwrap())
            .await
            .unwrap();
        let (_rec, applied) = control.apply_plan(&p.plan_id, &cur).await.unwrap();
        let cur_sha = cur.canonical_sha256().unwrap();
        cardo_core::config::write_config_backup(dir.path(), &cur, &cur_sha, 2).unwrap();
        control.finalize_plan(&p.plan_id, true).unwrap();
        cur = applied;
    }
    assert_eq!(list_config_backups(dir.path()).len(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn allow_apply_false_blocks_l3_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
        test_manifest(
            SlotKind::VaultRef,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        ),
        VaultConfig::default(),
    ));
    let control = DefaultControlMcp::new(
        test_manifest(
            SlotKind::ControlMcp,
            vec![
                Capability::ReadConfig,
                Capability::ProposeConfig,
                Capability::ApplyConfig,
            ],
        ),
        ControlMcpConfig {
            allow_apply: false,
            ..Default::default()
        },
        dir.path().to_path_buf(),
        vault,
    );
    let cfg = CardoConfig::default();
    let ctx = RuntimeContext {
        config: cfg,
        active_streams: 0,
        dropped_events: 0,
        hub_snapshot: None,
        network_snapshot: None,
        ai_connect_snapshot: None,
        recent_logs: Vec::new(),
        recent_pulses: Vec::new(),
        modules: Vec::new(),
    };
    let blocked_apply = control
        .handle_call(
            &ControlMcpCall {
                jsonrpc_id: Some(json!(1)),
                method: "tools/call".to_string(),
                tool_name: Some("cardo_apply_plan".to_string()),
                arguments: json!({ "plan_id": "plan_dummy" }),
                principal: admin_principal(),
            },
            &ctx,
        )
        .await
        .unwrap();
    assert!(!blocked_apply.ok);
    assert_eq!(blocked_apply.err_class, ErrorClass::PolicyBlocked);

    let blocked_rollback = control
        .handle_call(
            &ControlMcpCall {
                jsonrpc_id: Some(json!(2)),
                method: "tools/call".to_string(),
                tool_name: Some("cardo_rollback".to_string()),
                arguments: json!({}),
                principal: admin_principal(),
            },
            &ctx,
        )
        .await
        .unwrap();
    assert!(!blocked_rollback.ok);
    assert_eq!(blocked_rollback.err_class, ErrorClass::PolicyBlocked);
}

#[tokio::test(flavor = "current_thread")]
async fn plan_yaml_bounds_and_tampered_plan_hash_are_rejected_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
        test_manifest(
            SlotKind::VaultRef,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        ),
        VaultConfig::default(),
    ));
    let control = DefaultControlMcp::new(
        test_manifest(
            SlotKind::ControlMcp,
            vec![
                Capability::ReadConfig,
                Capability::ProposeConfig,
                Capability::ApplyConfig,
            ],
        ),
        ControlMcpConfig::default(),
        dir.path().to_path_buf(),
        vault,
    );

    let base_cfg =
        CardoConfig::load_from_yaml_str(include_str!("../../../../cardo.example.yaml")).unwrap();

    // 1. Blank proposed_yaml rejected before YAML parsing
    let blank_err = control
        .plan_config(&base_cfg, "   \n\t  ")
        .await
        .unwrap_err();
    assert!(blank_err.to_string().contains("empty"));

    // 2. Oversized proposed_yaml rejected before YAML parsing
    let oversized = "a".repeat(MAX_PROPOSED_YAML_BYTES + 1);
    let size_err = control
        .plan_config(&base_cfg, &oversized)
        .await
        .unwrap_err();
    assert!(size_err.to_string().contains("maximum allowed size"));

    // 3. Blank plan_id rejected fail-closed
    let blank_id_err = control.apply_plan("   ", &base_cfg).await.unwrap_err();
    assert!(blank_id_err.to_string().contains("empty"));

    // 4. Tampered proposed_sha256 on stored plan rejected fail-closed
    let mut next_cfg = base_cfg.clone();
    next_cfg.server.port = 18095;
    let receipt = control
        .plan_config(&base_cfg, &next_cfg.to_yaml_string().unwrap())
        .await
        .unwrap();
    {
        let mut plans = control.plans.write().unwrap();
        let stored = plans.get_mut(&receipt.plan_id).unwrap();
        stored.proposed_sha256 = "0".repeat(64);
    }
    let tamper_err = control
        .apply_plan(&receipt.plan_id, &base_cfg)
        .await
        .unwrap_err();
    assert!(tamper_err.to_string().contains("integrity"));
}

#[tokio::test]
async fn plan_config_rejects_malformed_yaml_and_apply_rejects_unknown_plan_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let base_cfg = CardoConfig::default();
    let control = DefaultControlMcp::new(
        test_manifest(
            SlotKind::ControlMcp,
            vec![
                Capability::ReadConfig,
                Capability::ProposeConfig,
                Capability::ApplyConfig,
                Capability::ReadLogs,
            ],
        ),
        ControlMcpConfig {
            allow_apply: true,
            ..ControlMcpConfig::default()
        },
        dir.path().to_path_buf(),
        Arc::new(DefaultVaultRef::new(
            test_manifest(
                SlotKind::VaultRef,
                vec![Capability::ReadConfig, Capability::ReadSecretsRef],
            ),
            VaultConfig::default(),
        )),
    );

    assert!(
        control
            .plan_config(&base_cfg, ":::not valid yaml[[[")
            .await
            .is_err(),
        "malformed YAML must be rejected fail-closed"
    );
    assert!(
        control
            .apply_plan("plan_nonexistent_id", &base_cfg)
            .await
            .is_err(),
        "unknown plan_id must be rejected fail-closed"
    );
}

#[tokio::test]
async fn apply_plan_rejects_replay_after_finalization() {
    let dir = tempfile::tempdir().unwrap();
    let base_cfg = CardoConfig::default();
    let control = DefaultControlMcp::new(
        test_manifest(
            SlotKind::ControlMcp,
            vec![
                Capability::ReadConfig,
                Capability::ProposeConfig,
                Capability::ApplyConfig,
                Capability::ReadLogs,
            ],
        ),
        ControlMcpConfig {
            allow_apply: true,
            ..ControlMcpConfig::default()
        },
        dir.path().to_path_buf(),
        Arc::new(DefaultVaultRef::new(
            test_manifest(
                SlotKind::VaultRef,
                vec![Capability::ReadConfig, Capability::ReadSecretsRef],
            ),
            VaultConfig::default(),
        )),
    );

    let mut next_cfg = base_cfg.clone();
    next_cfg.server.port = 18099;
    let receipt = control
        .plan_config(&base_cfg, &next_cfg.to_yaml_string().unwrap())
        .await
        .unwrap();

    control.finalize_plan(&receipt.plan_id, true).unwrap();
    let replay_err = control
        .apply_plan(&receipt.plan_id, &base_cfg)
        .await
        .unwrap_err();
    assert!(
        replay_err.to_string().contains("no longer pending")
            || replay_err.to_string().contains("applied")
            || replay_err.to_string().contains("status"),
        "replayed finalized plan must be rejected: {replay_err}"
    );
}

#[tokio::test]
async fn unknown_jsonrpc_method_and_unknown_tool_fail_closed_with_structured_error() {
    let dir = tempfile::tempdir().unwrap();
    let control = DefaultControlMcp::new(
        test_manifest(
            SlotKind::ControlMcp,
            vec![Capability::ReadConfig, Capability::ReadLogs],
        ),
        ControlMcpConfig::default(),
        dir.path().to_path_buf(),
        Arc::new(DefaultVaultRef::new(
            test_manifest(
                SlotKind::VaultRef,
                vec![Capability::ReadConfig, Capability::ReadSecretsRef],
            ),
            VaultConfig::default(),
        )),
    );
    let ctx = RuntimeContext {
        config: CardoConfig::default(),
        active_streams: 0,
        dropped_events: 0,
        hub_snapshot: None,
        network_snapshot: None,
        ai_connect_snapshot: None,
        recent_logs: Vec::new(),
        recent_pulses: Vec::new(),
        modules: Vec::new(),
    };

    let unknown_method = control
        .handle_call(
            &ControlMcpCall {
                jsonrpc_id: Some(json!(7)),
                method: "cardo/nonexistent".to_string(),
                tool_name: None,
                arguments: json!({}),
                principal: admin_principal(),
            },
            &ctx,
        )
        .await
        .unwrap();
    assert!(!unknown_method.ok);

    let unknown_tool = control
        .handle_call(
            &ControlMcpCall {
                jsonrpc_id: Some(json!(8)),
                method: "tools/call".to_string(),
                tool_name: Some("cardo_drop_everything".to_string()),
                arguments: json!({}),
                principal: admin_principal(),
            },
            &ctx,
        )
        .await
        .unwrap();
    assert!(!unknown_tool.ok);
}

#[tokio::test(flavor = "current_thread")]
async fn load_persisted_plans_rejects_oversized_files_sync_and_async() {
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
        test_manifest(
            SlotKind::VaultRef,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        ),
        VaultConfig::default(),
    ));
    let control = DefaultControlMcp::new(
        test_manifest(
            SlotKind::ControlMcp,
            vec![
                Capability::ReadConfig,
                Capability::ProposeConfig,
                Capability::ApplyConfig,
            ],
        ),
        ControlMcpConfig::default(),
        dir.path().to_path_buf(),
        vault,
    );

    let base_cfg =
        CardoConfig::load_from_yaml_str(include_str!("../../../../cardo.example.yaml")).unwrap();
    let mut next_cfg = base_cfg.clone();
    next_cfg.server.port = 18111;
    let receipt = control
        .plan_config(&base_cfg, &next_cfg.to_yaml_string().unwrap())
        .await
        .unwrap();

    let plans_path = dir.path().join(PLANS_STATE_FILENAME);
    assert!(load_persisted_plans(&plans_path).contains_key(&receipt.plan_id));
    assert!(
        load_persisted_plans_async(&plans_path)
            .await
            .contains_key(&receipt.plan_id)
    );

    let valid_json = std::fs::read_to_string(&plans_path).unwrap();
    let pad_len = (MAX_CONTROL_MCP_FILE_BYTES as usize)
        .saturating_sub(valid_json.len())
        .saturating_add(16);
    let oversized_json = format!("{}{}", " ".repeat(pad_len), valid_json);
    assert!(oversized_json.len() as u64 > MAX_CONTROL_MCP_FILE_BYTES);
    let oversized_path = dir.path().join("oversized-plans.json");
    std::fs::write(&oversized_path, oversized_json).unwrap();

    assert!(read_regular_text_bounded_sync(&oversized_path, MAX_CONTROL_MCP_FILE_BYTES).is_err());
    assert!(
        read_regular_text_bounded_async(&oversized_path, MAX_CONTROL_MCP_FILE_BYTES)
            .await
            .is_err()
    );
    assert!(load_persisted_plans(&oversized_path).is_empty());
    assert!(load_persisted_plans_async(&oversized_path).await.is_empty());
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn load_persisted_plans_rejects_symlinks_sync_and_async() {
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
        test_manifest(
            SlotKind::VaultRef,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        ),
        VaultConfig::default(),
    ));
    let control = DefaultControlMcp::new(
        test_manifest(
            SlotKind::ControlMcp,
            vec![
                Capability::ReadConfig,
                Capability::ProposeConfig,
                Capability::ApplyConfig,
            ],
        ),
        ControlMcpConfig::default(),
        dir.path().to_path_buf(),
        vault,
    );

    let base_cfg =
        CardoConfig::load_from_yaml_str(include_str!("../../../../cardo.example.yaml")).unwrap();
    let mut next_cfg = base_cfg.clone();
    next_cfg.server.port = 18112;
    control
        .plan_config(&base_cfg, &next_cfg.to_yaml_string().unwrap())
        .await
        .unwrap();

    let plans_path = dir.path().join(PLANS_STATE_FILENAME);
    let target_path = dir.path().join("real-plans.json");
    std::fs::rename(&plans_path, &target_path).unwrap();
    std::os::unix::fs::symlink(&target_path, &plans_path).unwrap();

    assert!(read_regular_text_bounded_sync(&plans_path, MAX_CONTROL_MCP_FILE_BYTES).is_err());
    assert!(
        read_regular_text_bounded_async(&plans_path, MAX_CONTROL_MCP_FILE_BYTES)
            .await
            .is_err()
    );
    assert!(load_persisted_plans(&plans_path).is_empty());
    assert!(load_persisted_plans_async(&plans_path).await.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn rollback_rejects_oversized_backup_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
        test_manifest(
            SlotKind::VaultRef,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        ),
        VaultConfig::default(),
    ));
    let control = DefaultControlMcp::new(
        test_manifest(
            SlotKind::ControlMcp,
            vec![
                Capability::ReadConfig,
                Capability::ProposeConfig,
                Capability::ApplyConfig,
            ],
        ),
        ControlMcpConfig {
            allow_apply: true,
            ..Default::default()
        },
        dir.path().to_path_buf(),
        vault,
    );

    let base_cfg =
        CardoConfig::load_from_yaml_str(include_str!("../../../../cardo.example.yaml")).unwrap();
    let base_sha = base_cfg.canonical_sha256().unwrap();
    let backup_path =
        cardo_core::config::write_config_backup(dir.path(), &base_cfg, &base_sha, 2).unwrap();

    let valid_yaml = std::fs::read_to_string(&backup_path).unwrap();
    let pad_len = (MAX_CONTROL_MCP_FILE_BYTES as usize)
        .saturating_sub(valid_yaml.len())
        .saturating_add(16);
    let oversized_yaml = format!("{valid_yaml}\n# {}", "x".repeat(pad_len));
    assert!(oversized_yaml.len() as u64 > MAX_CONTROL_MCP_FILE_BYTES);
    std::fs::write(&backup_path, oversized_yaml).unwrap();

    let err = control.rollback().await.unwrap_err();
    let chain = format!("{err:#}");
    assert!(
        chain.contains("maximum allowed size"),
        "expected size limit error, got: {chain}"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn rollback_rejects_symlink_backup_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
        test_manifest(
            SlotKind::VaultRef,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        ),
        VaultConfig::default(),
    ));
    let control = DefaultControlMcp::new(
        test_manifest(
            SlotKind::ControlMcp,
            vec![
                Capability::ReadConfig,
                Capability::ProposeConfig,
                Capability::ApplyConfig,
            ],
        ),
        ControlMcpConfig {
            allow_apply: true,
            ..Default::default()
        },
        dir.path().to_path_buf(),
        vault,
    );

    let base_cfg =
        CardoConfig::load_from_yaml_str(include_str!("../../../../cardo.example.yaml")).unwrap();
    let base_sha = base_cfg.canonical_sha256().unwrap();
    let backup_path =
        cardo_core::config::write_config_backup(dir.path(), &base_cfg, &base_sha, 2).unwrap();

    let external_target = dir.path().join("external-backup.yaml");
    std::fs::rename(&backup_path, &external_target).unwrap();
    std::os::unix::fs::symlink(&external_target, &backup_path).unwrap();

    let err = control.rollback().await.unwrap_err();
    let chain = format!("{err:#}");
    assert!(
        chain.contains("symlink")
            || chain.contains("non-regular")
            || chain.contains("no configuration backup snapshot available"),
        "expected fail-closed symlink rejection error, got: {chain}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn control_mcp_exposes_mcp_2025_03_26_annotations_and_deterministic_manifest_sha256() {
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
        test_manifest(
            SlotKind::VaultRef,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        ),
        VaultConfig::default(),
    ));
    let control = DefaultControlMcp::new(
        test_manifest(
            SlotKind::ControlMcp,
            vec![
                Capability::ReadConfig,
                Capability::ProposeConfig,
                Capability::ApplyConfig,
                Capability::ReadLogs,
            ],
        ),
        ControlMcpConfig::default(),
        dir.path().to_path_buf(),
        vault,
    );
    let ctx = RuntimeContext {
        config: CardoConfig::default(),
        active_streams: 0,
        dropped_events: 0,
        hub_snapshot: None,
        network_snapshot: None,
        ai_connect_snapshot: None,
        recent_logs: Vec::new(),
        recent_pulses: Vec::new(),
        modules: Vec::new(),
    };

    let init = control
        .handle_call(
            &ControlMcpCall {
                jsonrpc_id: Some(json!(1)),
                method: "initialize".to_string(),
                tool_name: None,
                arguments: json!({}),
                principal: admin_principal(),
            },
            &ctx,
        )
        .await
        .unwrap();
    let list = control
        .handle_call(
            &ControlMcpCall {
                jsonrpc_id: Some(json!(2)),
                method: "tools/list".to_string(),
                tool_name: None,
                arguments: json!({}),
                principal: admin_principal(),
            },
            &ctx,
        )
        .await
        .unwrap();
    let status = control
        .handle_call(
            &ControlMcpCall {
                jsonrpc_id: Some(json!(3)),
                method: "tools/call".to_string(),
                tool_name: Some("cardo_status".to_string()),
                arguments: json!({}),
                principal: admin_principal(),
            },
            &ctx,
        )
        .await
        .unwrap();

    let tools = list.payload["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), CONTROL_MCP_TOOL_COUNT);

    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        let ann = &tool["annotations"];
        assert_eq!(ann["openWorldHint"], json!(false), "tool={name}");
        match name {
            "cardo_apply_plan" | "cardo_rollback" => {
                assert_eq!(ann["readOnlyHint"], json!(false), "tool={name}");
                assert_eq!(ann["destructiveHint"], json!(true), "tool={name}");
                assert_eq!(ann["idempotentHint"], json!(false), "tool={name}");
            }
            "cardo_plan_config" => {
                assert_eq!(ann["readOnlyHint"], json!(true), "tool={name}");
                assert_eq!(ann["destructiveHint"], json!(false), "tool={name}");
                assert_eq!(ann["idempotentHint"], json!(false), "tool={name}");
            }
            _ => {
                assert_eq!(ann["readOnlyHint"], json!(true), "tool={name}");
                assert_eq!(ann["destructiveHint"], json!(false), "tool={name}");
                assert_eq!(ann["idempotentHint"], json!(true), "tool={name}");
            }
        }
    }

    let expected_hash = control_mcp_manifest_sha256();
    assert_eq!(expected_hash.len(), 64);
    assert_eq!(expected_hash, control_mcp_manifest_sha256());
    assert_eq!(
        init.payload["result"]["serverInfo"]["manifestSha256"],
        json!(expected_hash)
    );
    assert_eq!(
        status.payload["result"]["structuredContent"]["tools_manifest_sha256"],
        json!(expected_hash)
    );
    assert_eq!(
        status.payload["result"]["structuredContent"]["tools_count"],
        json!(CONTROL_MCP_TOOL_COUNT)
    );
}
