//! Bidirectional Rust ↔ TypeScript golden wire contract fixtures.
//!
//! Serializes canonical, deterministic instances of every HTTP wire DTO and
//! compile-time exhaustive variant list for every wire enum shared with
//! `web/src/types/cardo.ts` into `contracts/wire-fixtures.json`.
//!
//! - Default run (`cargo test -p cardo-core --test wire_contract_fixtures`):
//!   asserts exact byte-for-byte equality with `contracts/wire-fixtures.json`
//!   and verifies JSON round-trip deserialization back into Rust types.
//! - Update run (`CARDO_UPDATE_CONTRACTS=1 cargo test -p cardo-core --test wire_contract_fixtures`):
//!   regenerates `contracts/wire-fixtures.json` deterministically.

use cardo_core::CARDO_VERSION;
use cardo_core::config::{
    AiUpstreamConfig, AuthSchemeRequirement, ConfigDiff, ConfigDiffChange, ConfigDiffEntry,
    ExternalOAuthKind, IngressRouteConfig, McpProfileConfig, MeshNodeConfig, ModelAliasConfig,
    PortalGroupConfig, PortalServiceConfig, RegistrationMode, SecretRef, UpstreamAuthMode,
};
use cardo_core::model::{
    AccountUserView, AiConnectSnapshot, AiPipeProfileView, AlertBannerItem, ApiEnvelope, ApiError,
    ApiTokenCreated, ApiTokenView, AuthSessionState, ClientSnippetBundle, ControlPlanSummary,
    DiagnosticBundle, DiskUsageView, EndpointKind, ErrorClass, ExposureKind, HealthStatus,
    HealthzResponse, HubSnapshot, IngressRouteView, LogEntry, LogsResponse, ModelContractView,
    ModuleStatusView, NetworkSnapshot, NodeSource, NodeStatus, PortalAccessBadge, PortalGroupView,
    PortalServiceView, ProbeHeartbeatAck, ProbeLogsAck, PublicOAuthProviderView, ServiceUnitStatus,
    Severity, StreamEvent, StreamKind, TailscaleExposure, UpdateStatusView, UserSessionView,
    WorkspaceInviteCreated, WorkspaceInviteView, WorkspaceMemberView, WorkspaceResourcesDoc,
    WorkspaceRole, WorkspaceView, validate_workspace_resources,
};
use cardo_core::module::{
    ApplyReceipt, Capability, PlanReceipt, RollbackReceipt, SlotHealth, SlotKind,
    SlotLifecycleState,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
struct WireContractFixtures {
    envelopes: EnvelopesFixture,
    enums: EnumsFixture,
    probe_acks: ProbeAcksFixture,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
struct EnvelopesFixture {
    healthz: ApiEnvelope<HealthzResponse>,
    hub: ApiEnvelope<HubSnapshot>,
    network: ApiEnvelope<NetworkSnapshot>,
    ai_connect: ApiEnvelope<AiConnectSnapshot>,
    logs: ApiEnvelope<LogsResponse>,
    diagnostics: ApiEnvelope<DiagnosticBundle>,
    modules: ApiEnvelope<Vec<ModuleStatusView>>,
    update_status: ApiEnvelope<UpdateStatusView>,
    control_plan: ApiEnvelope<PlanReceipt>,
    control_apply_ok: ApiEnvelope<ApplyReceipt>,
    control_apply_422_rollback: ApiEnvelope<ApplyReceipt>,
    control_rollback: ApiEnvelope<RollbackReceipt>,
    api_error: ApiEnvelope<()>,
    auth_session: ApiEnvelope<AuthSessionState>,
    workspace_members: ApiEnvelope<Vec<WorkspaceMemberView>>,
    workspace_invite_created: ApiEnvelope<WorkspaceInviteCreated>,
    api_token_created: ApiEnvelope<ApiTokenCreated>,
    user_sessions: ApiEnvelope<Vec<UserSessionView>>,
    workspace_resources: ApiEnvelope<WorkspaceResourcesDoc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
struct EnumsFixture {
    severity: Vec<Severity>,
    health_status: Vec<HealthStatus>,
    stream_kind: Vec<StreamKind>,
    error_class: Vec<ErrorClass>,
    exposure_kind: Vec<ExposureKind>,
    node_source: Vec<NodeSource>,
    portal_access_badge: Vec<PortalAccessBadge>,
    slot_kind: Vec<SlotKind>,
    capability: Vec<Capability>,
    slot_health: Vec<SlotHealth>,
    slot_lifecycle_state: Vec<SlotLifecycleState>,
    workspace_role: Vec<WorkspaceRole>,
    registration_mode: Vec<RegistrationMode>,
    external_oauth_kind: Vec<ExternalOAuthKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
struct ProbeAcksFixture {
    heartbeat_ack: ApiEnvelope<ProbeHeartbeatAck>,
    logs_ack: ApiEnvelope<ProbeLogsAck>,
}

fn fixed_ts(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .expect("fixed RFC 3339 fixture timestamp must parse")
        .with_timezone(&Utc)
}

fn ok_envelope<T>(ts: DateTime<Utc>, data: T, warnings: Vec<String>) -> ApiEnvelope<T> {
    ApiEnvelope {
        ok: true,
        ts,
        data: Some(data),
        error: None,
        warnings,
    }
}

fn all_severity() -> Vec<Severity> {
    let variants = [
        Severity::Ok,
        Severity::Unknown,
        Severity::Warn,
        Severity::Critical,
    ];
    let mut seen = [false; 4];
    for v in variants {
        let idx = match v {
            Severity::Ok => 0,
            Severity::Unknown => 1,
            Severity::Warn => 2,
            Severity::Critical => 3,
        };
        seen[idx] = true;
    }
    assert!(seen.into_iter().all(|b| b));
    variants.to_vec()
}

fn all_health_status() -> Vec<HealthStatus> {
    let variants = [
        HealthStatus::Healthy,
        HealthStatus::Degraded,
        HealthStatus::Unhealthy,
        HealthStatus::Unknown,
    ];
    let mut seen = [false; 4];
    for v in variants {
        let idx = match v {
            HealthStatus::Healthy => 0,
            HealthStatus::Degraded => 1,
            HealthStatus::Unhealthy => 2,
            HealthStatus::Unknown => 3,
        };
        seen[idx] = true;
    }
    assert!(seen.into_iter().all(|b| b));
    variants.to_vec()
}

fn all_stream_kind() -> Vec<StreamKind> {
    let variants = [
        StreamKind::SystemdLog,
        StreamKind::FileLog,
        StreamKind::ProbeLog,
        StreamKind::GatewayPulse,
        StreamKind::AuditEvent,
    ];
    let mut seen = [false; 5];
    for v in variants {
        let idx = match v {
            StreamKind::SystemdLog => 0,
            StreamKind::FileLog => 1,
            StreamKind::ProbeLog => 2,
            StreamKind::GatewayPulse => 3,
            StreamKind::AuditEvent => 4,
        };
        seen[idx] = true;
    }
    assert!(seen.into_iter().all(|b| b));
    variants.to_vec()
}

fn all_error_class() -> Vec<ErrorClass> {
    let variants = [
        ErrorClass::None,
        ErrorClass::AuthDenied,
        ErrorClass::PolicyBlocked,
        ErrorClass::BadHeader,
        ErrorClass::UpstreamTimeout,
        ErrorClass::UpstreamError,
        ErrorClass::RateLimited,
        ErrorClass::BudgetExceeded,
        ErrorClass::Truncated,
        ErrorClass::ConfigInvalid,
        ErrorClass::Internal,
    ];
    let mut seen = [false; 11];
    for v in variants {
        let idx = match v {
            ErrorClass::None => 0,
            ErrorClass::AuthDenied => 1,
            ErrorClass::PolicyBlocked => 2,
            ErrorClass::BadHeader => 3,
            ErrorClass::UpstreamTimeout => 4,
            ErrorClass::UpstreamError => 5,
            ErrorClass::RateLimited => 6,
            ErrorClass::BudgetExceeded => 7,
            ErrorClass::Truncated => 8,
            ErrorClass::ConfigInvalid => 9,
            ErrorClass::Internal => 10,
        };
        seen[idx] = true;
    }
    assert!(seen.into_iter().all(|b| b));
    variants.to_vec()
}

fn all_exposure_kind() -> Vec<ExposureKind> {
    let variants = [
        ExposureKind::CloudflarePublic,
        ExposureKind::TailscaleFunnel,
        ExposureKind::TailnetOnly,
        ExposureKind::Loopback,
        ExposureKind::Lan,
    ];
    let mut seen = [false; 5];
    for v in variants {
        let idx = match v {
            ExposureKind::CloudflarePublic => 0,
            ExposureKind::TailscaleFunnel => 1,
            ExposureKind::TailnetOnly => 2,
            ExposureKind::Loopback => 3,
            ExposureKind::Lan => 4,
        };
        seen[idx] = true;
    }
    assert!(seen.into_iter().all(|b| b));
    variants.to_vec()
}

fn all_node_source() -> Vec<NodeSource> {
    let variants = [
        NodeSource::Local,
        NodeSource::Probe,
        NodeSource::Tailscale,
        NodeSource::Inventory,
    ];
    let mut seen = [false; 4];
    for v in variants {
        let idx = match v {
            NodeSource::Local => 0,
            NodeSource::Probe => 1,
            NodeSource::Tailscale => 2,
            NodeSource::Inventory => 3,
        };
        seen[idx] = true;
    }
    assert!(seen.into_iter().all(|b| b));
    variants.to_vec()
}

fn all_portal_access_badge() -> Vec<PortalAccessBadge> {
    let variants = [
        PortalAccessBadge::LocalLoopback,
        PortalAccessBadge::TailnetDirect,
        PortalAccessBadge::CloudflarePublic,
        PortalAccessBadge::Offline,
    ];
    let mut seen = [false; 4];
    for v in variants {
        let idx = match v {
            PortalAccessBadge::LocalLoopback => 0,
            PortalAccessBadge::TailnetDirect => 1,
            PortalAccessBadge::CloudflarePublic => 2,
            PortalAccessBadge::Offline => 3,
        };
        seen[idx] = true;
    }
    assert!(seen.into_iter().all(|b| b));
    variants.to_vec()
}

fn all_slot_kind() -> Vec<SlotKind> {
    let variants = SlotKind::all();
    let mut seen = [false; 8];
    for v in variants {
        let idx = match v {
            SlotKind::Identity => 0,
            SlotKind::VaultRef => 1,
            SlotKind::Ingress => 2,
            SlotKind::Mesh => 3,
            SlotKind::AiPipe => 4,
            SlotKind::Portal => 5,
            SlotKind::Ledger => 6,
            SlotKind::ControlMcp => 7,
        };
        seen[idx] = true;
    }
    assert!(seen.into_iter().all(|b| b));
    variants.to_vec()
}

fn all_capability() -> Vec<Capability> {
    let variants = [
        Capability::ReadConfig,
        Capability::ProposeConfig,
        Capability::ApplyConfig,
        Capability::ReadSecretsRef,
        Capability::ReadTelemetry,
        Capability::ReadLogs,
        Capability::WriteLogs,
        Capability::InspectTraffic,
        Capability::ModifyHeaders,
        Capability::EnforceToolPolicy,
        Capability::RouteModels,
        Capability::NetworkProbe,
        Capability::ReadTailscale,
        Capability::ManageUpdate,
    ];
    let mut seen = [false; 14];
    for v in variants {
        let idx = match v {
            Capability::ReadConfig => 0,
            Capability::ProposeConfig => 1,
            Capability::ApplyConfig => 2,
            Capability::ReadSecretsRef => 3,
            Capability::ReadTelemetry => 4,
            Capability::ReadLogs => 5,
            Capability::WriteLogs => 6,
            Capability::InspectTraffic => 7,
            Capability::ModifyHeaders => 8,
            Capability::EnforceToolPolicy => 9,
            Capability::RouteModels => 10,
            Capability::NetworkProbe => 11,
            Capability::ReadTailscale => 12,
            Capability::ManageUpdate => 13,
        };
        seen[idx] = true;
    }
    assert!(seen.into_iter().all(|b| b));
    variants.to_vec()
}

fn all_slot_health() -> Vec<SlotHealth> {
    let variants = vec![
        SlotHealth::Healthy,
        SlotHealth::Degraded {
            reason: "upstream latency elevated".to_string(),
        },
        SlotHealth::Unhealthy {
            reason: "probe connection refused".to_string(),
        },
    ];
    let mut seen = [false; 3];
    for v in &variants {
        let idx = match v {
            SlotHealth::Healthy => 0,
            SlotHealth::Degraded { reason } => {
                assert!(!reason.is_empty());
                1
            }
            SlotHealth::Unhealthy { reason } => {
                assert!(!reason.is_empty());
                2
            }
        };
        seen[idx] = true;
    }
    assert!(seen.into_iter().all(|b| b));
    variants
}

fn all_slot_lifecycle_state() -> Vec<SlotLifecycleState> {
    let variants = [
        SlotLifecycleState::Active,
        SlotLifecycleState::Staging,
        SlotLifecycleState::Draining,
        SlotLifecycleState::RolledBack,
        SlotLifecycleState::Disabled,
    ];
    let mut seen = [false; 5];
    for v in variants {
        let idx = match v {
            SlotLifecycleState::Active => 0,
            SlotLifecycleState::Staging => 1,
            SlotLifecycleState::Draining => 2,
            SlotLifecycleState::RolledBack => 3,
            SlotLifecycleState::Disabled => 4,
        };
        seen[idx] = true;
    }
    assert!(seen.into_iter().all(|b| b));
    variants.to_vec()
}

fn all_workspace_role() -> Vec<WorkspaceRole> {
    let variants = [
        WorkspaceRole::Owner,
        WorkspaceRole::Admin,
        WorkspaceRole::Member,
        WorkspaceRole::Viewer,
    ];
    let mut seen = [false; 4];
    for v in variants {
        let idx = match v {
            WorkspaceRole::Owner => 0,
            WorkspaceRole::Admin => 1,
            WorkspaceRole::Member => 2,
            WorkspaceRole::Viewer => 3,
        };
        seen[idx] = true;
    }
    assert!(seen.into_iter().all(|b| b));
    variants.to_vec()
}

fn all_registration_mode() -> Vec<RegistrationMode> {
    let variants = [
        RegistrationMode::Open,
        RegistrationMode::InviteOnly,
        RegistrationMode::Disabled,
    ];
    let mut seen = [false; 3];
    for v in variants {
        let idx = match v {
            RegistrationMode::Open => 0,
            RegistrationMode::InviteOnly => 1,
            RegistrationMode::Disabled => 2,
        };
        seen[idx] = true;
    }
    assert!(seen.into_iter().all(|b| b));
    variants.to_vec()
}

fn all_external_oauth_kind() -> Vec<ExternalOAuthKind> {
    let variants = [
        ExternalOAuthKind::Google,
        ExternalOAuthKind::Github,
        ExternalOAuthKind::Oidc,
    ];
    let mut seen = [false; 3];
    for v in variants {
        let idx = match v {
            ExternalOAuthKind::Google => 0,
            ExternalOAuthKind::Github => 1,
            ExternalOAuthKind::Oidc => 2,
        };
        seen[idx] = true;
    }
    assert!(seen.into_iter().all(|b| b));
    variants.to_vec()
}

fn build_canonical_fixtures() -> WireContractFixtures {
    let ts = fixed_ts("2026-12-03T14:50:00Z");
    let expires_ts = fixed_ts("2026-12-03T15:05:00Z");
    let sha_old = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
    let sha_new = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();

    let modules = vec![
        ModuleStatusView {
            slot: SlotKind::Identity,
            module_id: "cardo.builtin.identity".to_string(),
            version: CARDO_VERSION.to_string(),
            builtin: true,
            state: SlotLifecycleState::Active,
            health: SlotHealth::Healthy,
            inflight: 0,
            capabilities: vec![
                Capability::ReadConfig,
                Capability::ReadSecretsRef,
                Capability::NetworkProbe,
            ],
            last_switched_at: None,
        },
        ModuleStatusView {
            slot: SlotKind::AiPipe,
            module_id: "cardo.builtin.ai_pipe".to_string(),
            version: CARDO_VERSION.to_string(),
            builtin: true,
            state: SlotLifecycleState::Active,
            health: SlotHealth::Degraded {
                reason: "upstream latency elevated".to_string(),
            },
            inflight: 2,
            capabilities: vec![
                Capability::ReadConfig,
                Capability::ReadSecretsRef,
                Capability::InspectTraffic,
                Capability::ModifyHeaders,
                Capability::EnforceToolPolicy,
                Capability::RouteModels,
            ],
            last_switched_at: Some(ts),
        },
        ModuleStatusView {
            slot: SlotKind::Mesh,
            module_id: "cardo.builtin.mesh".to_string(),
            version: CARDO_VERSION.to_string(),
            builtin: true,
            state: SlotLifecycleState::Draining,
            health: SlotHealth::Unhealthy {
                reason: "probe connection refused".to_string(),
            },
            inflight: 1,
            capabilities: vec![
                Capability::ReadConfig,
                Capability::ReadTelemetry,
                Capability::ReadTailscale,
            ],
            last_switched_at: Some(ts),
        },
    ];

    let update_status = UpdateStatusView {
        current_version: CARDO_VERSION.to_string(),
        latest_version: Some("0.3.0".to_string()),
        update_available: true,
        state: "deferred".to_string(),
        idle_gate_allowed: false,
        defer_reasons: vec!["outside_idle_window".to_string()],
        last_checked_at: Some(ts),
        backup_available: true,
    };

    let alerts = vec![AlertBannerItem {
        id: "probe-stale-edge-01".to_string(),
        severity: Severity::Warn,
        source: "mesh".to_string(),
        title: "Edge probe heartbeat stale".to_string(),
        detail: "Node edge-01 exceeded 90s heartbeat TTL".to_string(),
        ts,
    }];

    let hub = HubSnapshot {
        version: CARDO_VERSION.to_string(),
        generated_at: ts,
        overall: Severity::Warn,
        active_streams: 3,
        dropped_events: 0,
        alerts: alerts.clone(),
        groups: vec![PortalGroupView {
            id: "ai-infra".to_string(),
            title: "AI Infrastructure".to_string(),
            services: vec![PortalServiceView {
                id: "nmem-ui".to_string(),
                name: "Memory Store".to_string(),
                group: "ai-infra".to_string(),
                url: "http://127.0.0.1:14242".to_string(),
                fallback_url: Some("https://mem.cardo.example".to_string()),
                access_badge: PortalAccessBadge::LocalLoopback,
                health: HealthStatus::Healthy,
                latency_ms: Some(8),
                issue_badge: None,
                endpoint_id: Some("nmem-local".to_string()),
            }],
        }],
        modules: modules.clone(),
        update: update_status.clone(),
        workspace_id: None,
    };

    let nodes = vec![NodeStatus {
        id: "hub-main".to_string(),
        display_name: "Hub Main".to_string(),
        role: "hub".to_string(),
        source: NodeSource::Local,
        reachable: true,
        tailscale_ip: Some("100.64.0.10".to_string()),
        tailscale_relay: None,
        rtt_ms: Some(0.4),
        cpu_cores: Some(4),
        cpu_user_pct: Some(6.2),
        cpu_system_pct: Some(1.8),
        cpu_steal_pct: Some(0.3),
        load_1m: Some(0.42),
        mem_used_mib: Some(1420),
        mem_total_mib: Some(8192),
        uptime_secs: Some(93_600),
        disks: vec![DiskUsageView {
            mount: "/".to_string(),
            filesystem: "/dev/vda1".to_string(),
            total_gib: 80.0,
            used_gib: 24.5,
            avail_gib: 55.5,
            used_pct: 31,
            severity: Severity::Ok,
        }],
        services: vec![ServiceUnitStatus {
            name: "cardo".to_string(),
            scope: "user".to_string(),
            active: true,
            state: "active".to_string(),
            memory_mib: Some(22.4),
            latency_ms: Some(2),
        }],
        rss_kib: Some(22_938),
        last_seen: ts,
        error: None,
    }];

    let network = NetworkSnapshot {
        generated_at: ts,
        tailscale_online: true,
        tailscale_self_ip: Some("100.64.0.10".to_string()),
        nodes: nodes.clone(),
        ingress_routes: vec![IngressRouteView {
            id: "mem-primary".to_string(),
            public_host: "mem.cardo.example".to_string(),
            path_prefix: "/mcp".to_string(),
            exposure: ExposureKind::CloudflarePublic,
            auth_mode: "amp_jwt".to_string(),
            target: "http://127.0.0.1:18080".to_string(),
            health: HealthStatus::Healthy,
            latency_ms: Some(14),
            track: "primary".to_string(),
        }],
        tailscale_exposures: vec![TailscaleExposure {
            port: 18_080,
            exposure: ExposureKind::TailnetOnly,
            protocol: "https".to_string(),
            target: "http://127.0.0.1:18080".to_string(),
            dns_name: Some("hub-main.cardo.example".to_string()),
            note: "Cardo private hub".to_string(),
        }],
        workspace_id: None,
    };

    let ai_connect = AiConnectSnapshot {
        generated_at: ts,
        mcp_profiles: vec![AiPipeProfileView {
            id: "nmem-ro".to_string(),
            path: "/mcp/nmem/ro".to_string(),
            upstream_id: "nmem-local".to_string(),
            auth_scheme: "amp_jwt".to_string(),
            read_only: true,
            upstream_tool_count: Some(101),
            exposed_tool_count: 12,
            allow_tools: vec!["memory_search".to_string(), "memory_get".to_string()],
            deny_tools: vec!["memory_delete".to_string()],
            strip_headers: vec!["x-nmem-space-protocol".to_string()],
            inject_headers: BTreeMap::from([(
                "x-nowledge-tool-schema-profile".to_string(),
                "google_genai".to_string(),
            )]),
            max_response_bytes: Some(262_144),
            health: HealthStatus::Healthy,
        }],
        model_contracts: vec![ModelContractView {
            alias: "cardo/reasoner-high".to_string(),
            upstream_id: "model-gateway-local".to_string(),
            upstream_model: "example-reasoner-v4".to_string(),
            context_window: 200_000,
            max_output_tokens: Some(16_384),
            allowed_efforts: vec!["low".to_string(), "medium".to_string(), "high".to_string()],
            denied_efforts: vec!["xhigh".to_string()],
            rpm_limit: Some(30),
            daily_budget_usd: Some(15.0),
            enabled: true,
            phase_note: "Phase 2 north-bound logical model contract".to_string(),
        }],
        client_snippets: vec![ClientSnippetBundle {
            client: "generic-mcp".to_string(),
            label: "Generic MCP".to_string(),
            transport: "streamable_http".to_string(),
            endpoint_url: "https://mem.cardo.example/mcp/nmem/ro".to_string(),
            snippet: r#"{"url":"https://mem.cardo.example/mcp/nmem/ro"}"#.to_string(),
            notes: vec!["Injects safe schema profile header automatically.".to_string()],
        }],
        recent_plans: vec![ControlPlanSummary {
            plan_id: "plan-20261203-01".to_string(),
            created_at: ts,
            status: "applied".to_string(),
            summary: "Added nmem-ro profile".to_string(),
            added_count: 1,
            removed_count: 0,
            changed_count: 2,
            config_sha256: sha_new.clone(),
        }],
        control_mcp_path: "/cardo/mcp".to_string(),
        can_rollback: true,
        workspace_id: None,
    };

    let log_entries = vec![LogEntry {
        id: Some(101),
        ts,
        req_id: Some("req-abc123".to_string()),
        source: "ai_pipe".to_string(),
        node_id: Some("hub-main".to_string()),
        service: Some("cardo".to_string()),
        kind: StreamKind::GatewayPulse,
        severity: Severity::Warn,
        status: Some(403),
        err_class: ErrorClass::PolicyBlocked,
        ttft_ms: Some(4),
        total_ms: Some(5),
        bytes: Some(192),
        message: "POST /mcp/nmem/ro blocked write tool memory_delete".to_string(),
        workspace_id: None,
    }];

    let logs = LogsResponse {
        generated_at: ts,
        total_matched: 1,
        truncated: false,
        available_sources: vec![
            "ai_pipe".to_string(),
            "cardo".to_string(),
            "probe:edge-01".to_string(),
        ],
        entries: log_entries.clone(),
    };

    let diagnostics = DiagnosticBundle {
        generated_at: ts,
        cardo_version: CARDO_VERSION.to_string(),
        overall: Severity::Warn,
        active_streams: 1,
        dropped_events: 0,
        config_sha256: sha_new.clone(),
        alerts,
        nodes,
        modules: modules.clone(),
        recent_errors: log_entries,
        recent_pulses: vec![StreamEvent {
            ts,
            req_id: "req-abc123".to_string(),
            source: "ai_pipe".to_string(),
            endpoint_id: Some("nmem-local".to_string()),
            kind: StreamKind::GatewayPulse,
            severity: Severity::Ok,
            status: Some(200),
            err_class: ErrorClass::None,
            ttft_ms: Some(12),
            total_ms: Some(34),
            bytes: Some(512),
            redacted_summary: "POST /mcp/nmem/ro -> 200 (stripped x-nmem-space-protocol)"
                .to_string(),
        }],
    };

    let healthz = HealthzResponse {
        status: "ok".to_string(),
        version: CARDO_VERSION.to_string(),
        active_streams: 2,
        dropped_events: 0,
        rss_kib: Some(14_200),
        modules_healthy: true,
        idle_gate_ready: false,
    };

    let control_plan = PlanReceipt {
        plan_id: "plan-001".to_string(),
        created_at: ts,
        expires_at: expires_ts,
        diff: ConfigDiff {
            added: vec![ConfigDiffEntry {
                path: "portal.groups[id=extra]".to_string(),
                value: serde_json::json!({ "id": "extra" }),
            }],
            removed: vec![ConfigDiffEntry {
                path: "ai_pipe.mcp_profiles[id=legacy]".to_string(),
                value: serde_json::json!({ "id": "legacy" }),
            }],
            changed: vec![ConfigDiffChange {
                path: "server.port".to_string(),
                before: serde_json::json!(18_080),
                after: serde_json::json!(18_081),
            }],
            valid: true,
            errors: Vec::new(),
            warnings: vec!["listener port changed; restart required to rebind".to_string()],
            old_sha256: sha_old.clone(),
            new_sha256: sha_new.clone(),
        },
        proposed_sha256: sha_new.clone(),
    };

    let control_apply_ok = ApplyReceipt {
        plan_id: "plan-001".to_string(),
        applied_at: ts,
        backup_path: Some("./data/backups/cardo-20261203.yaml".to_string()),
        old_sha256: sha_old.clone(),
        new_sha256: sha_new.clone(),
        rolled_back_on_error: false,
    };

    let control_apply_422_rollback = ApiEnvelope {
        ok: false,
        ts,
        data: Some(ApplyReceipt {
            plan_id: "plan-002".to_string(),
            applied_at: ts,
            backup_path: Some("./data/backups/cardo-20261203-02.yaml".to_string()),
            old_sha256: sha_old.clone(),
            new_sha256: sha_new.clone(),
            rolled_back_on_error: true,
        }),
        error: Some(ApiError {
            code: "apply_self_check_failed_rolled_back".to_string(),
            err_class: ErrorClass::ConfigInvalid,
            message: "upstream listener self-check failed".to_string(),
        }),
        warnings: vec!["previous RuntimeState preserved (auto-rollback)".to_string()],
    };

    let control_rollback = RollbackReceipt {
        rolled_back_at: ts,
        restored_from: "./data/backups/cardo-20261203.yaml".to_string(),
        restored_sha256: sha_old,
    };

    let api_error = ApiEnvelope::<()> {
        ok: false,
        ts,
        data: None,
        error: Some(ApiError {
            code: "policy_blocked".to_string(),
            err_class: ErrorClass::PolicyBlocked,
            message: "write tool blocked on read-only profile".to_string(),
        }),
        warnings: Vec::new(),
    };

    let personal_workspace = WorkspaceView {
        id: "ws-personal-001".to_string(),
        slug: "owner-personal".to_string(),
        name: "Personal".to_string(),
        is_personal: true,
        role: WorkspaceRole::Owner,
        member_count: 1,
        created_at: ts,
    };
    let team_workspace = WorkspaceView {
        id: "ws-team-002".to_string(),
        slug: "infra-ops".to_string(),
        name: "Infra Ops".to_string(),
        is_personal: false,
        role: WorkspaceRole::Admin,
        member_count: 3,
        created_at: ts,
    };
    let auth_session = AuthSessionState {
        authenticated: true,
        auth_required: true,
        setup_required: false,
        registration_mode: RegistrationMode::Open,
        legacy_admin_mode: false,
        user: Some(AccountUserView {
            id: "usr-001".to_string(),
            username: "owner".to_string(),
            email: Some("owner@cardo.example".to_string()),
            display_name: "Workspace Owner".to_string(),
            avatar_url: None,
            is_superadmin: true,
            providers: vec!["password".to_string(), "google".to_string()],
            created_at: ts,
        }),
        active_workspace: Some(personal_workspace.clone()),
        workspaces: vec![personal_workspace, team_workspace],
        oauth_providers: vec![
            PublicOAuthProviderView {
                id: "google".to_string(),
                kind: ExternalOAuthKind::Google,
                display_name: "Google".to_string(),
                start_url: "/api/auth/oauth/google/start".to_string(),
            },
            PublicOAuthProviderView {
                id: "github".to_string(),
                kind: ExternalOAuthKind::Github,
                display_name: "GitHub".to_string(),
                start_url: "/api/auth/oauth/github/start".to_string(),
            },
        ],
    };

    let workspace_members = vec![WorkspaceMemberView {
        user_id: "usr-001".to_string(),
        username: "owner".to_string(),
        display_name: "Workspace Owner".to_string(),
        email: Some("owner@cardo.example".to_string()),
        role: WorkspaceRole::Owner,
        joined_at: ts,
    }];

    let workspace_invite_created = WorkspaceInviteCreated {
        invite: WorkspaceInviteView {
            id: "inv-001".to_string(),
            workspace_id: "ws-team-002".to_string(),
            role: WorkspaceRole::Member,
            code_preview: "cardo_inv_ex...".to_string(),
            expires_at: expires_ts,
            created_by: "usr-001".to_string(),
            max_uses: 5,
            uses: 0,
            created_at: ts,
        },
        code: "cardo_inv_example_code_001".to_string(),
    };

    let api_token_created = ApiTokenCreated {
        token: ApiTokenView {
            id: "tok-001".to_string(),
            workspace_id: "ws-personal-001".to_string(),
            name: "Desktop IDE MCP".to_string(),
            prefix: "cardo_pat_ex...".to_string(),
            scopes: vec!["mcp:tools".to_string(), "mcp:nmem".to_string()],
            allowed_routes: vec!["/mcp/nmem/ro".to_string()],
            last_used_at: None,
            expires_at: Some(expires_ts),
            created_at: ts,
        },
        secret: "cardo_pat_example_fixture_token_not_secret".to_string(),
    };

    let user_sessions = vec![UserSessionView {
        id: "sess-001".to_string(),
        active_workspace_id: "ws-personal-001".to_string(),
        user_agent: Some("CardoWeb/0.3.0".to_string()),
        current: true,
        created_at: ts,
        last_seen_at: ts,
        expires_at: expires_ts,
    }];

    let workspace_resources = WorkspaceResourcesDoc {
        portal_groups: vec![PortalGroupConfig {
            id: "team-services".to_string(),
            title: "Team Services".to_string(),
            services: vec![PortalServiceConfig {
                id: "team-nmem".to_string(),
                name: "Team Memory".to_string(),
                local_url: Some("http://127.0.0.1:14242".to_string()),
                tailnet_url: Some("http://100.64.0.10:14242".to_string()),
                public_url: Some("https://mem.cardo.example".to_string()),
                health_url: Some("http://127.0.0.1:14242/health".to_string()),
                endpoint_id: Some("ws-nmem-local".to_string()),
                labels: BTreeMap::new(),
            }],
        }],
        ai_upstreams: vec![
            AiUpstreamConfig {
                id: "ws-nmem-local".to_string(),
                kind: EndpointKind::McpUpstream,
                url: "http://127.0.0.1:14242/mcp".to_string(),
                auth_mode: UpstreamAuthMode::None,
                auth_header: None,
                auth_secret_ref: None,
                disable_keepalive: true,
                timeout_secs: 60,
            },
            AiUpstreamConfig {
                id: "ws-model-local".to_string(),
                kind: EndpointKind::ModelUpstream,
                url: "http://127.0.0.1:8317/v1".to_string(),
                auth_mode: UpstreamAuthMode::BearerInject,
                auth_header: None,
                auth_secret_ref: Some(SecretRef::new("env:CARDO_WS_MODEL_TOKEN")),
                disable_keepalive: true,
                timeout_secs: 120,
            },
        ],
        mcp_profiles: vec![McpProfileConfig {
            id: "ws-nmem-ro".to_string(),
            path: "/mcp/team/nmem/ro".to_string(),
            upstream_id: "ws-nmem-local".to_string(),
            auth_scheme: AuthSchemeRequirement::StaticBearer,
            read_only: true,
            allow_tools: vec!["memory_search".to_string()],
            deny_tools: vec!["memory_delete".to_string()],
            write_tool_prefixes: vec!["write_".to_string(), "delete_".to_string()],
            strip_headers: vec!["x-nmem-space-protocol".to_string()],
            inject_headers: BTreeMap::new(),
            max_response_bytes: Some(262_144),
            rate_limit_rpm: Some(60),
            resource_name: Some("Team Memory RO".to_string()),
            scopes: vec!["mcp:tools".to_string()],
        }],
        model_contracts: vec![ModelAliasConfig {
            alias: "cardo/team-fast".to_string(),
            upstream_id: "ws-model-local".to_string(),
            upstream_model: "example-fast-v4".to_string(),
            context_window: 128_000,
            max_output_tokens: Some(8_192),
            allowed_efforts: vec!["low".to_string(), "medium".to_string()],
            denied_efforts: vec!["high".to_string()],
            rpm_limit: Some(60),
            daily_budget_usd: Some(5.0),
            enabled: true,
            phase_note: "Workspace scoped fast model".to_string(),
        }],
        nodes: vec![MeshNodeConfig {
            id: "ws-edge-01".to_string(),
            display_name: "Workspace Edge 01".to_string(),
            role: "relay".to_string(),
            tailscale_ip: Some("100.64.0.41".to_string()),
            address: None,
            expected_services: vec!["sing-box".to_string()],
        }],
        ingress_routes: vec![IngressRouteConfig {
            id: "ws-hub".to_string(),
            host: "team.cardo.example".to_string(),
            path_prefix: "/".to_string(),
            exposure: ExposureKind::CloudflarePublic,
            auth_mode: AuthSchemeRequirement::AdminSession,
            target_url: "http://127.0.0.1:18080".to_string(),
            endpoint_id: None,
            track: "primary".to_string(),
        }],
    };
    assert!(
        validate_workspace_resources(&workspace_resources).is_empty(),
        "canonical WorkspaceResourcesDoc fixture must pass validation"
    );

    WireContractFixtures {
        envelopes: EnvelopesFixture {
            healthz: ok_envelope(ts, healthz, Vec::new()),
            hub: ok_envelope(
                ts,
                hub,
                vec!["update publisher pubkey not configured".to_string()],
            ),
            network: ok_envelope(ts, network, Vec::new()),
            ai_connect: ok_envelope(ts, ai_connect, Vec::new()),
            logs: ok_envelope(ts, logs, Vec::new()),
            diagnostics: ok_envelope(ts, diagnostics, Vec::new()),
            modules: ok_envelope(ts, modules, Vec::new()),
            update_status: ok_envelope(ts, update_status, Vec::new()),
            control_plan: ok_envelope(ts, control_plan, Vec::new()),
            control_apply_ok: ok_envelope(ts, control_apply_ok, Vec::new()),
            control_apply_422_rollback,
            control_rollback: ok_envelope(ts, control_rollback, Vec::new()),
            api_error,
            auth_session: ok_envelope(ts, auth_session, Vec::new()),
            workspace_members: ok_envelope(ts, workspace_members, Vec::new()),
            workspace_invite_created: ok_envelope(ts, workspace_invite_created, Vec::new()),
            api_token_created: ok_envelope(ts, api_token_created, Vec::new()),
            user_sessions: ok_envelope(ts, user_sessions, Vec::new()),
            workspace_resources: ok_envelope(ts, workspace_resources, Vec::new()),
        },
        enums: EnumsFixture {
            severity: all_severity(),
            health_status: all_health_status(),
            stream_kind: all_stream_kind(),
            error_class: all_error_class(),
            exposure_kind: all_exposure_kind(),
            node_source: all_node_source(),
            portal_access_badge: all_portal_access_badge(),
            slot_kind: all_slot_kind(),
            capability: all_capability(),
            slot_health: all_slot_health(),
            slot_lifecycle_state: all_slot_lifecycle_state(),
            workspace_role: all_workspace_role(),
            registration_mode: all_registration_mode(),
            external_oauth_kind: all_external_oauth_kind(),
        },
        probe_acks: ProbeAcksFixture {
            heartbeat_ack: ok_envelope(
                ts,
                ProbeHeartbeatAck {
                    accepted: true,
                    node_id: "edge-01".to_string(),
                },
                Vec::new(),
            ),
            logs_ack: ok_envelope(
                ts,
                ProbeLogsAck {
                    ingested: 12,
                    node_id: "edge-01".to_string(),
                },
                Vec::new(),
            ),
        },
    }
}

fn fixture_file_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("contracts/wire-fixtures.json")
}

#[test]
fn golden_wire_contract_fixtures_match_committed_file() {
    let fixtures = build_canonical_fixtures();
    let mut rendered =
        serde_json::to_string_pretty(&fixtures).expect("serialize wire contract fixtures");
    rendered.push('\n');

    // Verify full round-trip back into typed Rust DTOs.
    let roundtrip: WireContractFixtures =
        serde_json::from_str(&rendered).expect("deserialize wire contract fixtures");
    assert_eq!(roundtrip, fixtures);

    let path = fixture_file_path();
    if std::env::var("CARDO_UPDATE_CONTRACTS").as_deref() == Ok("1") {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create contracts/ directory");
        }
        std::fs::write(&path, rendered.as_bytes()).expect("write contracts/wire-fixtures.json");
        return;
    }

    let committed = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "failed to read {}: {e}. Run `CARDO_UPDATE_CONTRACTS=1 cargo test -p cardo-core --test wire_contract_fixtures` to generate it.",
            path.display()
        )
    });
    assert_eq!(
        committed, rendered,
        "contracts/wire-fixtures.json is out of sync with Rust wire DTOs. \
         Re-run with CARDO_UPDATE_CONTRACTS=1 and update web/src/types/cardo.ts + web/test/contracts.test.ts together."
    );
}
