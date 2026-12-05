use cardo_core::config::{
    AiUpstreamConfig, CardoConfig, ModelAliasConfig, PortalGroupConfig, PortalServiceConfig,
    SecretFileExtractor, SecretRef, SecretRefKind, UpstreamAuthMode, diff_configs,
    normalize_route_path_str, path_matches_prefix,
};
use cardo_core::model::{
    ApiEnvelope, EndpointKind, ErrorClass, LogEntry, LogQuery, Severity, StreamKind,
    WorkspaceResourcesDoc, matches_log_query, validate_workspace_resources,
};
use cardo_core::update::{
    IdleGateConfig, IdleGateDecision, IdleGateInput, ReleaseInfo, backup_path_for,
    evaluate_idle_gate, is_within_idle_window, parse_hhmm, parse_stable_semver, rollback_from_bak,
    select_latest_stable_release, stage_and_swap_binary, validate_update_url,
};
use semver::Version;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn write_secret_file(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).expect("write secret temp file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .expect("set 0600 permissions on secret temp file");
    }
}

fn sample_upstream(id: &str) -> AiUpstreamConfig {
    AiUpstreamConfig {
        id: id.to_string(),
        kind: EndpointKind::ModelUpstream,
        url: "https://api.cardo.example/v1".to_string(),
        auth_mode: UpstreamAuthMode::BearerInject,
        auth_header: None,
        auth_secret_ref: Some(SecretRef::new("env:CARDO_TEST_UPSTREAM_KEY")),
        disable_keepalive: true,
        timeout_secs: 60,
    }
}

fn sample_model_alias(alias: &str, upstream_id: &str, budget: Option<f64>) -> ModelAliasConfig {
    ModelAliasConfig {
        alias: alias.to_string(),
        upstream_id: upstream_id.to_string(),
        upstream_model: "model-standard".to_string(),
        context_window: 128_000,
        max_output_tokens: Some(8_192),
        allowed_efforts: Vec::new(),
        denied_efforts: Vec::new(),
        rpm_limit: Some(60),
        daily_budget_usd: budget,
        enabled: true,
        phase_note: String::new(),
    }
}

fn sample_log_entry(id: Option<i64>, req_id: Option<&str>, message: &str) -> LogEntry {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "ts": "2026-01-15T08:30:00Z",
        "req_id": req_id,
        "source": "probe:edge-cn-01",
        "node_id": "edge-cn-01",
        "service": "cardo-gateway",
        "kind": "probe_log",
        "severity": "warn",
        "status": 502,
        "err_class": "upstream_error",
        "ttft_ms": 15,
        "total_ms": 42,
        "bytes": 256,
        "message": message,
        "workspace_id": "ws-alpha"
    }))
    .expect("deserialize deterministic LogEntry")
}

// ---------------------------------------------------------------------------
// Config Invariants
// ---------------------------------------------------------------------------

#[test]
fn config_default_validation_and_finite_numeric_bounds() {
    let default_cfg = CardoConfig::default();
    let default_report = default_cfg.validate_report();
    assert!(
        default_report.valid,
        "default config should be valid: {:?}",
        default_report.errors
    );
    assert!(default_report.errors.is_empty());

    // Valid steal_warn_pct boundary values
    for valid_pct in [0.0, 35.0, 100.0] {
        let mut cfg = CardoConfig::default();
        cfg.mesh.steal_warn_pct = valid_pct;
        assert!(
            cfg.validate_report().valid,
            "steal_warn_pct={valid_pct} should be valid"
        );
    }

    // Non-finite & out-of-range steal_warn_pct
    for bad_pct in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 100.01] {
        let mut cfg = CardoConfig::default();
        cfg.mesh.steal_warn_pct = bad_pct;
        let report = cfg.validate_report();
        assert!(
            !report.valid,
            "steal_warn_pct={bad_pct} must fail validation"
        );
        assert!(
            report.errors.iter().any(|e| e.contains("steal_warn_pct")),
            "expected steal_warn_pct error for {bad_pct}, got {:?}",
            report.errors
        );
    }

    // Valid daily_budget_usd values
    for valid_budget in [None, Some(0.0), Some(25.5)] {
        let mut cfg = CardoConfig::default();
        cfg.ai_pipe.upstreams.push(sample_upstream("up-main"));
        cfg.ai_pipe
            .model_aliases
            .push(sample_model_alias("default", "up-main", valid_budget));
        assert!(
            cfg.validate_report().valid,
            "daily_budget_usd={valid_budget:?} should be valid"
        );
    }

    // Non-finite & negative daily_budget_usd
    for bad_budget in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01] {
        let mut cfg = CardoConfig::default();
        cfg.ai_pipe.upstreams.push(sample_upstream("up-main"));
        cfg.ai_pipe
            .model_aliases
            .push(sample_model_alias("default", "up-main", Some(bad_budget)));
        let report = cfg.validate_report();
        assert!(
            !report.valid,
            "daily_budget_usd={bad_budget} must fail validation"
        );
        assert!(
            report.errors.iter().any(|e| e.contains("daily_budget_usd")),
            "expected daily_budget_usd error for {bad_budget}, got {:?}",
            report.errors
        );
    }
}

#[test]
fn config_secret_ref_parsing_and_utf8_quote_stripping() {
    assert_eq!(
        SecretRef::new("env:CARDO_TOKEN_1")
            .parse_kind()
            .expect("valid env ref"),
        SecretRefKind::Env("CARDO_TOKEN_1")
    );
    assert_eq!(
        SecretRef::new("file:/run/secrets/key.json#json:nested.token")
            .parse_kind()
            .expect("valid json file ref"),
        SecretRefKind::File {
            path: "/run/secrets/key.json",
            extractor: SecretFileExtractor::JsonKey("nested.token"),
        }
    );
    assert_eq!(
        SecretRef::new("file:/run/secrets/app.env#env:API_KEY")
            .parse_kind()
            .expect("valid env file ref"),
        SecretRefKind::File {
            path: "/run/secrets/app.env",
            extractor: SecretFileExtractor::EnvKey("API_KEY"),
        }
    );
    assert!(SecretRef::new("plaintext-secret").parse_kind().is_err());
    assert!(
        SecretRef::new("file:/tmp/a.env#yaml:key")
            .parse_kind()
            .is_err()
    );

    let dir = tempfile::tempdir().expect("create tempdir");
    let env_file = dir.path().join("secrets.env");
    let json_file = dir.path().join("secrets.json");

    write_secret_file(
        &env_file,
        concat!(
            "# comment line\n",
            "ASCII_DOUBLE=\"ascii-secret-01\"\n",
            "export ASCII_SINGLE='ascii-secret-02'\n",
            "CN_DOUBLE=\"秘钥-中文-双引号\"\n",
            "export CN_SINGLE='令牌-中文-单引号'\n",
            "CN_UNQUOTED=普通中文凭证\n",
            "SINGLE_QUOTE_CHAR=\"\n",
            "MISMATCHED_QUOTES=\"中文-不匹配'\n",
        )
        .as_bytes(),
    );
    write_secret_file(
        &json_file,
        r#"{"outer":{"cn_key":"JSON-中文秘钥-42"}}"#.as_bytes(),
    );

    let resolve_env = |key: &str| {
        SecretRef::new(format!("file:{}#env:{key}", env_file.display()))
            .resolve(true)
            .expect("resolve env secret")
    };

    assert_eq!(resolve_env("ASCII_DOUBLE"), "ascii-secret-01");
    assert_eq!(resolve_env("ASCII_SINGLE"), "ascii-secret-02");
    assert_eq!(resolve_env("CN_DOUBLE"), "秘钥-中文-双引号");
    assert_eq!(resolve_env("CN_SINGLE"), "令牌-中文-单引号");
    assert_eq!(resolve_env("CN_UNQUOTED"), "普通中文凭证");
    assert_eq!(resolve_env("SINGLE_QUOTE_CHAR"), "\"");
    assert_eq!(resolve_env("MISMATCHED_QUOTES"), "\"中文-不匹配'");

    let json_resolved = SecretRef::new(format!("file:{}#json:outer.cn_key", json_file.display()))
        .resolve(true)
        .expect("resolve json secret");
    assert_eq!(json_resolved, "JSON-中文秘钥-42");
}

#[test]
fn config_route_normalization_prefix_matching_and_utf8_diff_determinism() {
    assert_eq!(normalize_route_path_str("/"), "/");
    assert_eq!(normalize_route_path_str("///"), "/");
    assert_eq!(normalize_route_path_str("  /api/v1/  "), "/api/v1");
    assert_eq!(normalize_route_path_str("/mcp/中文/"), "/mcp/中文");
    assert_eq!(normalize_route_path_str(""), "");

    assert!(path_matches_prefix("/mcp/nmem/ro", "/mcp/nmem/ro"));
    assert!(path_matches_prefix("/mcp/nmem/ro/sse", "/mcp/nmem/ro"));
    assert!(!path_matches_prefix("/mcp/nmem/ro2", "/mcp/nmem/ro"));
    assert!(path_matches_prefix("/mcp/中文/工具", "/mcp/中文"));
    assert!(!path_matches_prefix("/mcp/中文扩展", "/mcp/中文"));
    assert!(path_matches_prefix("/anything", "/"));
    assert!(!path_matches_prefix("/anything", ""));

    let mut old_cfg = CardoConfig::default();
    old_cfg.portal.title = "星图控制台".to_string();
    old_cfg.portal.groups = vec![
        PortalGroupConfig {
            id: "grp-b".to_string(),
            title: "运维分组".to_string(),
            services: vec![PortalServiceConfig {
                id: "svc-ops".to_string(),
                name: "节点监控".to_string(),
                local_url: Some("http://127.0.0.1:18080".to_string()),
                tailnet_url: Some("http://100.64.0.1:18080".to_string()),
                public_url: Some("https://ops.cardo.example".to_string()),
                health_url: None,
                endpoint_id: None,
                labels: BTreeMap::from([("区域".to_string(), "华东".to_string())]),
            }],
        },
        PortalGroupConfig {
            id: "grp-a".to_string(),
            title: "核心服务".to_string(),
            services: Vec::new(),
        },
    ];

    let mut new_cfg = old_cfg.clone();
    new_cfg.portal.title = "星图控制台-新版".to_string();
    // Reorder keyed groups; diff must remain deterministic regardless of slice order.
    new_cfg.portal.groups.reverse();
    new_cfg.portal.groups[1].services[0]
        .labels
        .insert("环境".to_string(), "生产".to_string());

    let diff_first = diff_configs(&old_cfg, &new_cfg);
    let diff_second = diff_configs(&old_cfg, &new_cfg);
    assert_eq!(diff_first, diff_second);
    assert!(diff_first.valid);
    assert_ne!(diff_first.old_sha256, diff_first.new_sha256);
    assert!(
        diff_first
            .changed
            .iter()
            .any(|c| c.path == "portal.title" && c.after == serde_json::json!("星图控制台-新版"))
    );
    assert!(
        diff_first
            .added
            .iter()
            .any(|a| a.path.contains("grp-b") && a.value == serde_json::json!("生产"))
    );
}

// ---------------------------------------------------------------------------
// Update Invariants
// ---------------------------------------------------------------------------

#[test]
fn update_semver_release_selection_and_idle_gate_invariants() {
    assert_eq!(
        parse_stable_semver("v0.3.0").expect("parse v-prefixed semver"),
        Version::new(0, 3, 0)
    );
    assert_eq!(
        parse_stable_semver(" 1.4.2 ").expect("parse trimmed semver"),
        Version::new(1, 4, 2)
    );
    assert!(parse_stable_semver("1.0.0-rc.1").is_err());
    assert!(parse_stable_semver("v2.0.0-alpha.1").is_err());
    assert!(parse_stable_semver("not-semver").is_err());

    let releases = vec![
        ReleaseInfo {
            tag_name: "v0.5.0".to_string(),
            draft: true,
            prerelease: false,
            assets: Vec::new(),
        },
        ReleaseInfo {
            tag_name: "v0.4.0-rc.1".to_string(),
            draft: false,
            prerelease: true,
            assets: Vec::new(),
        },
        ReleaseInfo {
            tag_name: "v0.2.1".to_string(),
            draft: false,
            prerelease: false,
            assets: Vec::new(),
        },
        ReleaseInfo {
            tag_name: "v0.3.0".to_string(),
            draft: false,
            prerelease: false,
            assets: Vec::new(),
        },
    ];

    let (latest, latest_ver) =
        select_latest_stable_release(&releases, None).expect("select latest stable");
    assert_eq!(latest.tag_name, "v0.3.0");
    assert_eq!(latest_ver, Version::new(0, 3, 0));

    let (pinned, pinned_ver) =
        select_latest_stable_release(&releases, Some("0.2.1")).expect("select pinned stable");
    assert_eq!(pinned.tag_name, "v0.2.1");
    assert_eq!(pinned_ver, Version::new(0, 2, 1));
    assert!(select_latest_stable_release(&releases, Some("0.5.0")).is_err());

    assert_eq!(parse_hhmm("00:00").expect("midnight"), 0);
    assert_eq!(parse_hhmm("03:15").expect("03:15"), 195);
    assert_eq!(parse_hhmm("23:59").expect("23:59"), 1439);
    assert!(parse_hhmm("3:00").is_err());
    assert!(parse_hhmm("24:00").is_err());
    assert!(parse_hhmm("12:60").is_err());
    assert!(parse_hhmm("+3:00").is_err());
    assert!(parse_hhmm("12:+5").is_err());

    // Normal window [03:00, 05:00)
    assert!(is_within_idle_window(180, 180, 300));
    assert!(is_within_idle_window(299, 180, 300));
    assert!(!is_within_idle_window(300, 180, 300));
    // Midnight wrap window [23:00, 05:00)
    assert!(is_within_idle_window(23 * 60 + 30, 23 * 60, 5 * 60));
    assert!(is_within_idle_window(2 * 60, 23 * 60, 5 * 60));
    assert!(!is_within_idle_window(5 * 60, 23 * 60, 5 * 60));
    assert!(!is_within_idle_window(12 * 60, 23 * 60, 5 * 60));
    // Equal start/end means always within window
    assert!(is_within_idle_window(12 * 60, 3 * 60, 3 * 60));

    let wrap_gate = IdleGateConfig {
        window_start_hhmm: "23:00".to_string(),
        window_end_hhmm: "05:00".to_string(),
        min_idle_secs: 120,
    };
    let allowed = evaluate_idle_gate(
        &wrap_gate,
        &IdleGateInput {
            active_streams: 0,
            idle_for_secs: 180,
            config_tx_active: false,
            now_hhmm: "01:30".to_string(),
        },
    )
    .expect("evaluate allowed idle gate");
    assert_eq!(allowed, IdleGateDecision::Allowed);

    let deferred = evaluate_idle_gate(
        &wrap_gate,
        &IdleGateInput {
            active_streams: 2,
            idle_for_secs: 30,
            config_tx_active: true,
            now_hhmm: "14:00".to_string(),
        },
    )
    .expect("evaluate deferred idle gate");
    match deferred {
        IdleGateDecision::Deferred { reasons } => {
            assert_eq!(reasons.len(), 4);
        }
        IdleGateDecision::Allowed => panic!("expected idle gate to defer"),
    }
}

#[test]
fn update_url_validation_backup_path_and_atomic_swap_rollback() {
    assert!(validate_update_url("https://example.com/releases/v0.3.0").is_ok());
    assert!(validate_update_url("https://cardo.example/artifacts/cardo").is_ok());
    assert!(validate_update_url("http://127.0.0.1:18080/releases").is_ok());
    assert!(validate_update_url("http://[::1]:18080/releases").is_ok());
    assert!(validate_update_url("http://example.com/releases").is_err());
    assert!(validate_update_url("http://100.64.0.1:18080/releases").is_err());
    assert!(validate_update_url("ftp://example.com/cardo").is_err());

    let bak = backup_path_for(Path::new("/opt/cardo/bin/cardo")).expect("compute backup path");
    assert_eq!(bak, PathBuf::from("/opt/cardo/bin/cardo.bak"));
    assert!(backup_path_for(Path::new("/")).is_err());

    let dir = tempfile::tempdir().expect("create tempdir");
    let target = dir.path().join("cardo");
    let staged = dir.path().join("cardo.staged");
    std::fs::write(&target, b"cardo-binary-v1").expect("write v1 binary");
    std::fs::write(&staged, b"cardo-binary-v2").expect("write v2 staged binary");

    let bak_path = stage_and_swap_binary(&staged, &target).expect("swap binary");
    assert_eq!(bak_path, dir.path().join("cardo.bak"));
    assert_eq!(
        std::fs::read(&target).expect("read swapped binary"),
        b"cardo-binary-v2"
    );
    assert_eq!(
        std::fs::read(&bak_path).expect("read backup binary"),
        b"cardo-binary-v1"
    );

    let restored = rollback_from_bak(&target).expect("rollback from backup");
    assert_eq!(restored, target);
    assert_eq!(
        std::fs::read(&target).expect("read rolled-back binary"),
        b"cardo-binary-v1"
    );

    let missing_target = dir.path().join("nonexistent-bin");
    assert!(rollback_from_bak(&missing_target).is_err());
}

// ---------------------------------------------------------------------------
// Model Invariants
// ---------------------------------------------------------------------------

#[test]
fn model_severity_log_query_dedup_key_and_api_envelope() {
    assert_eq!(
        Severity::infer_from_log_line("error: 上游连接超时"),
        Severity::Critical
    );
    assert_eq!(
        Severity::infer_from_log_line("FATAL panic in worker"),
        Severity::Critical
    );
    assert_eq!(
        Severity::infer_from_log_line("CRIT disk full"),
        Severity::Critical
    );
    assert_eq!(
        Severity::infer_from_log_line("warn: 响应延迟升高"),
        Severity::Warn
    );
    assert_eq!(
        Severity::infer_from_log_line("服务启动成功，监听 127.0.0.1"),
        Severity::Ok
    );

    let entry_a = sample_log_entry(
        Some(10),
        Some("REQ-Alpha-01"),
        "Upstream timeout 节点同步异常",
    );
    let entry_b = sample_log_entry(
        Some(11),
        Some("REQ-Alpha-02"),
        "Upstream timeout 节点同步异常",
    );
    let entry_no_req_1 = sample_log_entry(Some(10), None, "节点日志");
    let entry_no_req_2 = sample_log_entry(Some(11), None, "节点日志");

    assert_ne!(entry_a.dedup_key(), entry_b.dedup_key());
    assert_eq!(entry_a.dedup_key(), entry_a.dedup_key());
    assert_ne!(entry_no_req_1.dedup_key(), entry_no_req_2.dedup_key());

    // ASCII case-insensitive matching
    assert!(matches_log_query(
        &entry_a,
        &LogQuery {
            keyword: Some("upstream TIMEOUT".to_string()),
            source: Some("PROBE".to_string()),
            kind: Some(StreamKind::ProbeLog),
            only_errors: true,
            workspace_id: Some("ws-alpha".to_string()),
            ..Default::default()
        }
    ));
    // Chinese UTF-8 keyword matching
    assert!(matches_log_query(
        &entry_a,
        &LogQuery {
            keyword: Some("节点同步异常".to_string()),
            ..Default::default()
        }
    ));
    assert!(!matches_log_query(
        &entry_a,
        &LogQuery {
            keyword: Some("不存在的关键字".to_string()),
            ..Default::default()
        }
    ));

    let ok_env = ApiEnvelope::ok(serde_json::json!({ "status": "就绪" }));
    assert!(ok_env.ok);
    assert!(ok_env.error.is_none());
    let ok_json = serde_json::to_value(&ok_env).expect("serialize ok envelope");
    assert_eq!(ok_json["ok"], true);
    assert_eq!(ok_json["data"]["status"], "就绪");

    let err_env = ApiEnvelope::<()>::err("bad_request", ErrorClass::ConfigInvalid, "配置无效");
    assert!(!err_env.ok);
    assert!(err_env.data.is_none());
    let err_json = serde_json::to_value(&err_env).expect("serialize err envelope");
    assert_eq!(err_json["ok"], false);
    assert_eq!(err_json["error"]["code"], "bad_request");
    assert_eq!(err_json["error"]["err_class"], "config_invalid");
    assert_eq!(err_json["error"]["message"], "配置无效");
}

#[test]
fn model_validate_workspace_resources_urls_ids_budgets_and_utf8() {
    let valid_doc = WorkspaceResourcesDoc {
        portal_groups: vec![PortalGroupConfig {
            id: "grp-cn".to_string(),
            title: "中文门户分组".to_string(),
            services: vec![PortalServiceConfig {
                id: "svc-cn".to_string(),
                name: "控制台服务".to_string(),
                local_url: Some("http://127.0.0.1:18080".to_string()),
                tailnet_url: Some("http://100.64.0.1:18080".to_string()),
                public_url: Some("https://portal.cardo.example".to_string()),
                health_url: Some("https://portal.cardo.example/healthz".to_string()),
                endpoint_id: None,
                labels: BTreeMap::new(),
            }],
        }],
        ai_upstreams: vec![sample_upstream("up-cn")],
        mcp_profiles: Vec::new(),
        model_contracts: vec![sample_model_alias("cn-chat", "up-cn", Some(12.5))],
        nodes: Vec::new(),
        ingress_routes: Vec::new(),
    };
    assert!(
        validate_workspace_resources(&valid_doc).is_empty(),
        "valid workspace resources doc should have zero errors"
    );

    let invalid_doc = WorkspaceResourcesDoc {
        portal_groups: vec![PortalGroupConfig {
            id: " ".to_string(),
            title: "异常分组".to_string(),
            services: vec![PortalServiceConfig {
                id: String::new(),
                name: String::new(),
                local_url: Some("ftp://example.com/bad".to_string()),
                tailnet_url: Some("https://user:pass@example.com/secret".to_string()),
                public_url: Some("not-a-url".to_string()),
                health_url: None,
                endpoint_id: None,
                labels: BTreeMap::new(),
            }],
        }],
        ai_upstreams: vec![sample_upstream("up-cn")],
        mcp_profiles: Vec::new(),
        model_contracts: vec![sample_model_alias("cn-chat", "up-cn", Some(f64::NAN))],
        nodes: Vec::new(),
        ingress_routes: Vec::new(),
    };
    let errs = validate_workspace_resources(&invalid_doc);
    assert!(errs.iter().any(|e| e.contains("portal_groups[0].id")));
    assert!(errs.iter().any(|e| e.contains("services[0].id")));
    assert!(errs.iter().any(|e| e.contains("services[0].name")));
    assert!(errs.iter().any(|e| e.contains("unsupported URL scheme")));
    assert!(errs.iter().any(|e| e.contains("plaintext credentials")));
    assert!(errs.iter().any(|e| e.contains("invalid URL")));
    assert!(errs.iter().any(|e| e.contains("daily_budget_usd")));
}
