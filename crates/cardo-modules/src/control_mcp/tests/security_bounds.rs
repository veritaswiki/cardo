use super::super::*;
use super::{
    TestVaultRef, admin_principal, default_runtime_ctx, example_config, make_control_with_config,
    test_manifest, tool_call,
};
use cardo_core::module::{Capability, ControlMcpCall, SlotKind};
use chrono::Duration;

#[tokio::test(flavor = "current_thread")]
async fn allow_apply_false_blocks_l3_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn VaultRefSlot> = TestVaultRef::arc();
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
    let vault: Arc<dyn VaultRefSlot> = TestVaultRef::arc();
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
        CardoConfig::load_from_yaml_str(include_str!("../../../../../cardo.example.yaml")).unwrap();

    let blank_err = control
        .plan_config(&base_cfg, "   \n\t  ")
        .await
        .unwrap_err();
    assert!(blank_err.to_string().contains("empty"));

    let oversized = "a".repeat(MAX_PROPOSED_YAML_BYTES + 1);
    let size_err = control
        .plan_config(&base_cfg, &oversized)
        .await
        .unwrap_err();
    assert!(size_err.to_string().contains("maximum allowed size"));

    let blank_id_err = control.apply_plan("   ", &base_cfg).await.unwrap_err();
    assert!(blank_id_err.to_string().contains("empty"));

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
        TestVaultRef::arc(),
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

#[tokio::test(flavor = "current_thread")]
async fn load_persisted_plans_rejects_oversized_files_sync_and_async() {
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn VaultRefSlot> = TestVaultRef::arc();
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
        CardoConfig::load_from_yaml_str(include_str!("../../../../../cardo.example.yaml")).unwrap();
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
    let vault: Arc<dyn VaultRefSlot> = TestVaultRef::arc();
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
        CardoConfig::load_from_yaml_str(include_str!("../../../../../cardo.example.yaml")).unwrap();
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
    let vault: Arc<dyn VaultRefSlot> = TestVaultRef::arc();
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
        CardoConfig::load_from_yaml_str(include_str!("../../../../../cardo.example.yaml")).unwrap();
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
    let vault: Arc<dyn VaultRefSlot> = TestVaultRef::arc();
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
        CardoConfig::load_from_yaml_str(include_str!("../../../../../cardo.example.yaml")).unwrap();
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
async fn load_persisted_plans_returns_empty_on_corrupt_json_and_non_utf8_sync_and_async() {
    let dir = tempfile::tempdir().unwrap();

    let corrupt_json_path = dir.path().join("corrupt-plans.json");
    std::fs::write(&corrupt_json_path, "{not valid json [").unwrap();
    assert!(load_persisted_plans(&corrupt_json_path).is_empty());
    assert!(
        load_persisted_plans_async(&corrupt_json_path)
            .await
            .is_empty()
    );

    let non_utf8_path = dir.path().join("non-utf8-plans.json");
    std::fs::write(&non_utf8_path, [0xffu8, 0xfe, 0x00, 0x80]).unwrap();
    assert!(read_regular_text_bounded_sync(&non_utf8_path, MAX_CONTROL_MCP_FILE_BYTES).is_err());
    assert!(
        read_regular_text_bounded_async(&non_utf8_path, MAX_CONTROL_MCP_FILE_BYTES)
            .await
            .is_err()
    );
    assert!(load_persisted_plans(&non_utf8_path).is_empty());
    assert!(load_persisted_plans_async(&non_utf8_path).await.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn apply_plan_rejects_expired_pending_plan_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let control = make_control_with_config(
        dir.path(),
        vec![
            Capability::ReadConfig,
            Capability::ProposeConfig,
            Capability::ApplyConfig,
        ],
        ControlMcpConfig {
            allow_apply: true,
            ..Default::default()
        },
    );

    let base_cfg = example_config();
    let mut next_cfg = base_cfg.clone();
    next_cfg.server.port = 18125;
    let receipt = control
        .plan_config(&base_cfg, &next_cfg.to_yaml_string().unwrap())
        .await
        .unwrap();

    {
        let mut plans = control.plans.write().unwrap();
        let stored = plans.get_mut(&receipt.plan_id).unwrap();
        stored.expires_at = Utc::now() - Duration::seconds(5);
    }

    assert_eq!(control.recent_plans()[0].status, "expired");
    let err = control
        .apply_plan(&receipt.plan_id, &base_cfg)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("expired"));

    let ctx = default_runtime_ctx(base_cfg);
    let call_res = control
        .handle_call(
            &tool_call(
                11,
                "cardo_apply_plan",
                json!({ "plan_id": receipt.plan_id }),
            ),
            &ctx,
        )
        .await
        .unwrap();
    assert!(!call_res.ok);
    assert_eq!(call_res.err_class, ErrorClass::ConfigInvalid);
    assert!(call_res.mutated_config.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn missing_capabilities_reject_l2_and_l3_calls_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let base_cfg = example_config();
    let mut next_cfg = base_cfg.clone();
    next_cfg.server.port = 18126;
    let next_yaml = next_cfg.to_yaml_string().unwrap();

    let read_only = make_control_with_config(
        dir.path(),
        vec![Capability::ReadConfig, Capability::ReadLogs],
        ControlMcpConfig {
            allow_apply: true,
            ..Default::default()
        },
    );
    let ctx = default_runtime_ctx(base_cfg.clone());

    assert!(read_only.plan_config(&base_cfg, &next_yaml).await.is_err());
    let l2_res = read_only
        .handle_call(
            &tool_call(
                1,
                "cardo_plan_config",
                json!({ "proposed_yaml": next_yaml }),
            ),
            &ctx,
        )
        .await
        .unwrap();
    assert!(!l2_res.ok);
    assert!(l2_res.mutated_config.is_none());

    assert!(read_only.apply_plan("plan_dummy", &base_cfg).await.is_err());
    assert!(read_only.rollback().await.is_err());

    let propose_only = make_control_with_config(
        dir.path(),
        vec![Capability::ReadConfig, Capability::ProposeConfig],
        ControlMcpConfig {
            allow_apply: true,
            ..Default::default()
        },
    );
    let receipt = propose_only
        .plan_config(&base_cfg, &next_yaml)
        .await
        .unwrap();

    assert!(
        propose_only
            .apply_plan(&receipt.plan_id, &base_cfg)
            .await
            .is_err()
    );
    let apply_res = propose_only
        .handle_call(
            &tool_call(2, "cardo_apply_plan", json!({ "plan_id": receipt.plan_id })),
            &ctx,
        )
        .await
        .unwrap();
    assert!(!apply_res.ok);
    assert!(apply_res.mutated_config.is_none());

    let rollback_res = propose_only
        .handle_call(&tool_call(3, "cardo_rollback", json!({})), &ctx)
        .await
        .unwrap();
    assert!(!rollback_res.ok);
    assert!(rollback_res.mutated_config.is_none());
}
