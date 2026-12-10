use super::super::*;
use super::{
    TestVaultRef, admin_principal, default_runtime_ctx, example_config, make_control_with_config,
    test_manifest, tool_call,
};
use cardo_core::config::{SecretRef, list_config_backups};
use cardo_core::crypto::verify_mode_0600;
use cardo_core::model::LogEntry;
use cardo_core::module::{Capability, ControlMcpCall, SlotKind};

#[tokio::test(flavor = "current_thread")]
async fn three_tier_l1_read_l2_plan_invalid_and_valid_l3_apply_and_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn VaultRefSlot> = TestVaultRef::arc();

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
        CardoConfig::load_from_yaml_str(include_str!("../../../../../cardo.example.yaml")).unwrap();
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
    assert!(list_config_backups(dir.path()).is_empty());
    assert!(!control.can_rollback());

    let base_sha = base_cfg.canonical_sha256().unwrap();
    let backup_path =
        cardo_core::config::write_config_backup(dir.path(), &base_cfg, &base_sha, 2).unwrap();
    control.finalize_plan(&plan_id, true).unwrap();
    assert!(backup_path.exists());
    verify_mode_0600(&backup_path).unwrap();
    assert!(control.can_rollback());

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

    ctx.config = applied_cfg;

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
        TestVaultRef::arc(),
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
        TestVaultRef::arc(),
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
async fn finalize_plan_unknown_id_is_noop_without_mutating_state() {
    let dir = tempfile::tempdir().unwrap();
    let control = make_control_with_config(
        dir.path(),
        vec![
            Capability::ReadConfig,
            Capability::ProposeConfig,
            Capability::ApplyConfig,
        ],
        ControlMcpConfig::default(),
    );

    control.finalize_plan("plan_nonexistent_000", true).unwrap();
    assert!(control.recent_plans().is_empty());
    assert!(!dir.path().join(PLANS_STATE_FILENAME).exists());

    let base_cfg = example_config();
    let mut next_cfg = base_cfg.clone();
    next_cfg.server.port = 18120;
    let receipt = control
        .plan_config(&base_cfg, &next_cfg.to_yaml_string().unwrap())
        .await
        .unwrap();

    control
        .finalize_plan("plan_nonexistent_999", false)
        .unwrap();
    let recent = control.recent_plans();
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].plan_id, receipt.plan_id);
    assert_eq!(recent[0].status, "pending");
}

#[tokio::test(flavor = "current_thread")]
async fn rollback_with_no_backups_fails_closed() {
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
    let ctx = default_runtime_ctx(example_config());

    assert!(!control.can_rollback());
    let direct_err = control.rollback().await.unwrap_err();
    assert!(
        direct_err
            .to_string()
            .contains("no configuration backup snapshot available")
    );

    let call_res = control
        .handle_call(&tool_call(10, "cardo_rollback", json!({})), &ctx)
        .await
        .unwrap();
    assert!(!call_res.ok);
    assert_eq!(call_res.err_class, ErrorClass::Internal);
    assert!(call_res.mutated_config.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn cardo_logs_query_filters_and_clamps_limits_without_mutating_config() {
    let dir = tempfile::tempdir().unwrap();
    let control = make_control_with_config(
        dir.path(),
        vec![Capability::ReadConfig, Capability::ReadLogs],
        ControlMcpConfig::default(),
    );

    let now = Utc::now();
    let mut ctx = default_runtime_ctx(CardoConfig::default());
    ctx.recent_logs = vec![
        LogEntry {
            id: Some(1),
            ts: now,
            req_id: Some("req-ok-1".to_string()),
            source: "probe:edge-01".to_string(),
            node_id: Some("edge-01".to_string()),
            service: Some("sing-box".to_string()),
            kind: StreamKind::ProbeLog,
            severity: Severity::Ok,
            status: Some(200),
            err_class: ErrorClass::None,
            ttft_ms: None,
            total_ms: Some(12),
            bytes: Some(128),
            message: "healthy heartbeat".to_string(),
            workspace_id: None,
        },
        LogEntry {
            id: Some(2),
            ts: now,
            req_id: Some("req-err-1".to_string()),
            source: "probe:edge-01".to_string(),
            node_id: Some("edge-01".to_string()),
            service: Some("sing-box".to_string()),
            kind: StreamKind::ProbeLog,
            severity: Severity::Critical,
            status: Some(502),
            err_class: ErrorClass::UpstreamError,
            ttft_ms: None,
            total_ms: Some(450),
            bytes: Some(64),
            message: "upstream timeout on edge-01".to_string(),
            workspace_id: None,
        },
        LogEntry {
            id: Some(3),
            ts: now,
            req_id: Some("req-err-2".to_string()),
            source: "ai_pipe".to_string(),
            node_id: Some("core-01".to_string()),
            service: Some("cardo".to_string()),
            kind: StreamKind::GatewayPulse,
            severity: Severity::Warn,
            status: Some(429),
            err_class: ErrorClass::RateLimited,
            ttft_ms: None,
            total_ms: Some(25),
            bytes: Some(32),
            message: "rate limit reached".to_string(),
            workspace_id: None,
        },
    ];

    let clamped_zero = control
        .handle_call(
            &tool_call(1, "cardo_logs_query", json!({ "limit": 0 })),
            &ctx,
        )
        .await
        .unwrap();
    assert!(clamped_zero.ok);
    assert!(clamped_zero.mutated_config.is_none());
    assert_eq!(
        clamped_zero.payload["result"]["structuredContent"]["matched"],
        1
    );

    let filtered = control
        .handle_call(
            &tool_call(
                2,
                "cardo_logs_query",
                json!({
                    "source": "probe",
                    "only_errors": true,
                    "keyword": "timeout",
                    "limit": 9999
                }),
            ),
            &ctx,
        )
        .await
        .unwrap();
    assert!(filtered.ok);
    assert!(filtered.mutated_config.is_none());
    assert_eq!(
        filtered.payload["result"]["structuredContent"]["matched"],
        1
    );
    assert_eq!(
        filtered.payload["result"]["structuredContent"]["entries"][0]["req_id"],
        "req-err-1"
    );
}
