import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  fetchAuthSession,
  fetchUserSessions,
  fetchWorkspaceMembers,
  fetchWorkspaceResources,
  parseWorkspaceResourcesJson,
  postCreateWorkspaceInvite,
  postCreateWorkspaceToken,
} from "../src/api/auth.ts";
import {
  CardoApiError,
  buildLogQueryParams,
  diagnosticSnapshotFilename,
  fetchAiConnect,
  fetchDiagnostics,
  fetchHealthz,
  fetchHub,
  fetchLogs,
  fetchModules,
  fetchNetwork,
  fetchUpdateStatus,
  formatDiagnosticSnapshot,
  postControlApply,
  postControlPlan,
  postControlRollback,
  setActiveWorkspaceHeader,
  unwrapEnvelope,
  type FetchLike,
} from "../src/api/client.ts";
import { pageToPath, resolvePageRoute } from "../src/App.tsx";
import {
  accessBadgeLabel,
  errorClassTone,
  formatBytes,
  formatContextWindow,
  formatLatencyMs,
  formatUptime,
} from "../src/lib/format.ts";
import type {
  AccountUserView,
  ApiTokenCreated,
  ApiTokenView,
  AuthSessionState,
  ExternalOAuthKind,
  PublicOAuthProviderView,
  RegistrationMode,
  UserSessionView,
  WorkspaceAiUpstreamConfig,
  WorkspaceIngressRouteConfig,
  WorkspaceInviteCreated,
  WorkspaceInviteView,
  WorkspaceMcpProfileConfig,
  WorkspaceMemberView,
  WorkspaceModelContractConfig,
  WorkspaceNodeConfig,
  WorkspacePortalGroupConfig,
  WorkspacePortalServiceConfig,
  WorkspaceResourcesDoc,
  WorkspaceRole,
  WorkspaceView,
} from "../src/types/auth.ts";
import type {
  AiConnectSnapshot,
  AiPipeProfileView,
  AlertBannerItem,
  ApiEnvelope,
  ApiError,
  ApplyReceipt,
  Capability,
  ClientSnippetBundle,
  ConfigDiff,
  ConfigDiffChange,
  ConfigDiffEntry,
  ControlPlanSummary,
  DiagnosticBundle,
  DiskUsageView,
  ErrorClass,
  ExposureKind,
  HealthStatus,
  HealthzResponse,
  HubSnapshot,
  IngressRouteView,
  LogEntry,
  LogsResponse,
  ModelContractView,
  ModuleStatusView,
  NetworkSnapshot,
  NodeSource,
  NodeStatus,
  PlanReceipt,
  PortalAccessBadge,
  PortalGroupView,
  PortalServiceView,
  RollbackReceipt,
  ServiceUnitStatus,
  Severity,
  SlotHealth,
  SlotKind,
  SlotLifecycleState,
  StreamEvent,
  StreamKind,
  TailscaleExposure,
  UpdateStatusView,
} from "../src/types/cardo.ts";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_PATH = path.resolve(THIS_DIR, "../../contracts/wire-fixtures.json");

interface WireFixturesFile {
  envelopes: {
    healthz: ApiEnvelope<HealthzResponse>;
    hub: ApiEnvelope<HubSnapshot>;
    network: ApiEnvelope<NetworkSnapshot>;
    ai_connect: ApiEnvelope<AiConnectSnapshot>;
    logs: ApiEnvelope<LogsResponse>;
    diagnostics: ApiEnvelope<DiagnosticBundle>;
    modules: ApiEnvelope<ModuleStatusView[]>;
    update_status: ApiEnvelope<UpdateStatusView>;
    control_plan: ApiEnvelope<PlanReceipt>;
    control_apply_ok: ApiEnvelope<ApplyReceipt>;
    control_apply_422_rollback: ApiEnvelope<ApplyReceipt>;
    control_rollback: ApiEnvelope<RollbackReceipt>;
    api_error: ApiEnvelope<null>;
    auth_session: ApiEnvelope<AuthSessionState>;
    workspace_members: ApiEnvelope<WorkspaceMemberView[]>;
    workspace_invite_created: ApiEnvelope<WorkspaceInviteCreated>;
    api_token_created: ApiEnvelope<ApiTokenCreated>;
    user_sessions: ApiEnvelope<UserSessionView[]>;
    workspace_resources: ApiEnvelope<WorkspaceResourcesDoc>;
  };
  enums: {
    severity: string[];
    health_status: string[];
    stream_kind: string[];
    error_class: string[];
    exposure_kind: string[];
    node_source: string[];
    portal_access_badge: string[];
    slot_kind: string[];
    capability: string[];
    slot_health: unknown[];
    slot_lifecycle_state: string[];
    workspace_role: string[];
    registration_mode: string[];
    external_oauth_kind: string[];
  };
  probe_acks: {
    heartbeat_ack: ApiEnvelope<{ accepted: boolean; node_id: string }>;
    logs_ack: ApiEnvelope<{ ingested: number; node_id: string }>;
  };
}

const FIXTURES = JSON.parse(
  fs.readFileSync(FIXTURES_PATH, "utf8"),
) as WireFixturesFile;

function makeMockFetch(
  status: number,
  body: unknown,
  onCall?: (url: string, init?: RequestInit) => void,
): FetchLike {
  return async (input, init) => {
    onCall?.(input, init);
    return new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  };
}

function assertExactKeys<T extends object>(
  value: unknown,
  keyMap: Record<keyof T, true | "optional">,
  label: string,
): asserts value is T {
  expect(
    typeof value === "object" && value !== null && !Array.isArray(value),
    `${label} must be a JSON object`,
  ).toBe(true);
  const actualKeys = Object.keys(value as Record<string, unknown>).sort();
  const allowed = new Set(Object.keys(keyMap));
  const required = Object.entries(keyMap)
    .filter(([, mode]) => mode === true)
    .map(([k]) => k)
    .sort();
  const unexpected = actualKeys.filter((k) => !allowed.has(k));
  const missing = required.filter((k) => !actualKeys.includes(k));
  expect(
    { missing, unexpected },
    `Rust↔TS field drift detected in ${label}`,
  ).toEqual({ missing: [], unexpected: [] });
}

function assertExactEnumVariants<T extends string>(
  actual: readonly string[],
  variantMap: Record<T, true>,
  label: string,
): void {
  const expected = Object.keys(variantMap).sort();
  const sortedActual = [...actual].sort();
  expect(sortedActual, `Rust↔TS enum drift detected in ${label}`).toEqual(
    expected,
  );
}

// ---------------------------------------------------------------------------
// Compile-time exhaustive key maps for EVERY wire DTO in web/src/types/cardo.ts
// ---------------------------------------------------------------------------

const API_ENVELOPE_KEYS: Record<keyof ApiEnvelope<unknown>, true> = {
  ok: true,
  ts: true,
  data: true,
  error: true,
  warnings: true,
};

const API_ERROR_KEYS: Record<keyof ApiError, true> = {
  code: true,
  err_class: true,
  message: true,
};

const HEALTHZ_KEYS: Record<keyof HealthzResponse, true> = {
  status: true,
  version: true,
  active_streams: true,
  dropped_events: true,
  rss_kib: true,
  modules_healthy: true,
  idle_gate_ready: true,
};

const STREAM_EVENT_KEYS: Record<keyof StreamEvent, true> = {
  ts: true,
  req_id: true,
  source: true,
  endpoint_id: true,
  kind: true,
  severity: true,
  status: true,
  err_class: true,
  ttft_ms: true,
  total_ms: true,
  bytes: true,
  redacted_summary: true,
};

const MODULE_STATUS_KEYS: Record<keyof ModuleStatusView, true> = {
  slot: true,
  module_id: true,
  version: true,
  builtin: true,
  state: true,
  health: true,
  inflight: true,
  capabilities: true,
  last_switched_at: true,
};

const UPDATE_STATUS_KEYS: Record<keyof UpdateStatusView, true> = {
  current_version: true,
  latest_version: true,
  update_available: true,
  state: true,
  idle_gate_allowed: true,
  defer_reasons: true,
  last_checked_at: true,
  backup_available: true,
};

const ALERT_BANNER_KEYS: Record<keyof AlertBannerItem, true> = {
  id: true,
  severity: true,
  source: true,
  title: true,
  detail: true,
  ts: true,
};

const PORTAL_SERVICE_KEYS: Record<keyof PortalServiceView, true> = {
  id: true,
  name: true,
  group: true,
  url: true,
  fallback_url: true,
  access_badge: true,
  health: true,
  latency_ms: true,
  issue_badge: true,
  endpoint_id: true,
};

const PORTAL_GROUP_KEYS: Record<keyof PortalGroupView, true> = {
  id: true,
  title: true,
  services: true,
};

const HUB_SNAPSHOT_KEYS: Record<keyof HubSnapshot, true | "optional"> = {
  version: true,
  generated_at: true,
  overall: true,
  active_streams: true,
  dropped_events: true,
  alerts: true,
  groups: true,
  modules: true,
  update: true,
  workspace_id: "optional",
};

const DISK_USAGE_KEYS: Record<keyof DiskUsageView, true> = {
  mount: true,
  filesystem: true,
  total_gib: true,
  used_gib: true,
  avail_gib: true,
  used_pct: true,
  severity: true,
};

const SERVICE_UNIT_KEYS: Record<keyof ServiceUnitStatus, true> = {
  name: true,
  scope: true,
  active: true,
  state: true,
  memory_mib: true,
  latency_ms: true,
};

const NODE_STATUS_KEYS: Record<keyof NodeStatus, true> = {
  id: true,
  display_name: true,
  role: true,
  source: true,
  reachable: true,
  tailscale_ip: true,
  tailscale_relay: true,
  rtt_ms: true,
  cpu_cores: true,
  cpu_user_pct: true,
  cpu_system_pct: true,
  cpu_steal_pct: true,
  load_1m: true,
  mem_used_mib: true,
  mem_total_mib: true,
  uptime_secs: true,
  disks: true,
  services: true,
  rss_kib: true,
  last_seen: true,
  error: true,
};

const INGRESS_ROUTE_KEYS: Record<keyof IngressRouteView, true> = {
  id: true,
  public_host: true,
  path_prefix: true,
  exposure: true,
  auth_mode: true,
  target: true,
  health: true,
  latency_ms: true,
  track: true,
};

const TAILSCALE_EXPOSURE_KEYS: Record<keyof TailscaleExposure, true> = {
  port: true,
  exposure: true,
  protocol: true,
  target: true,
  dns_name: true,
  note: true,
};

const NETWORK_SNAPSHOT_KEYS: Record<keyof NetworkSnapshot, true | "optional"> = {
  generated_at: true,
  tailscale_online: true,
  tailscale_self_ip: true,
  nodes: true,
  ingress_routes: true,
  tailscale_exposures: true,
  workspace_id: "optional",
};

const AI_PIPE_PROFILE_KEYS: Record<keyof AiPipeProfileView, true> = {
  id: true,
  path: true,
  upstream_id: true,
  auth_scheme: true,
  read_only: true,
  upstream_tool_count: true,
  exposed_tool_count: true,
  allow_tools: true,
  deny_tools: true,
  strip_headers: true,
  inject_headers: true,
  max_response_bytes: true,
  health: true,
};

const MODEL_CONTRACT_KEYS: Record<keyof ModelContractView, true> = {
  alias: true,
  upstream_id: true,
  upstream_model: true,
  context_window: true,
  max_output_tokens: true,
  allowed_efforts: true,
  denied_efforts: true,
  rpm_limit: true,
  daily_budget_usd: true,
  enabled: true,
  phase_note: true,
};

const CONTROL_PLAN_SUMMARY_KEYS: Record<keyof ControlPlanSummary, true> = {
  plan_id: true,
  created_at: true,
  status: true,
  summary: true,
  added_count: true,
  removed_count: true,
  changed_count: true,
  config_sha256: true,
};

const CLIENT_SNIPPET_KEYS: Record<keyof ClientSnippetBundle, true> = {
  client: true,
  label: true,
  transport: true,
  endpoint_url: true,
  snippet: true,
  notes: true,
};

const AI_CONNECT_SNAPSHOT_KEYS: Record<keyof AiConnectSnapshot, true | "optional"> = {
  generated_at: true,
  mcp_profiles: true,
  model_contracts: true,
  client_snippets: true,
  recent_plans: true,
  control_mcp_path: true,
  can_rollback: true,
  workspace_id: "optional",
};

const CONFIG_DIFF_ENTRY_KEYS: Record<keyof ConfigDiffEntry, true> = {
  path: true,
  value: true,
};

const CONFIG_DIFF_CHANGE_KEYS: Record<keyof ConfigDiffChange, true> = {
  path: true,
  before: true,
  after: true,
};

const CONFIG_DIFF_KEYS: Record<keyof ConfigDiff, true> = {
  added: true,
  removed: true,
  changed: true,
  valid: true,
  errors: true,
  warnings: true,
  old_sha256: true,
  new_sha256: true,
};

const PLAN_RECEIPT_KEYS: Record<keyof PlanReceipt, true> = {
  plan_id: true,
  created_at: true,
  expires_at: true,
  diff: true,
  proposed_sha256: true,
};

const APPLY_RECEIPT_KEYS: Record<keyof ApplyReceipt, true> = {
  plan_id: true,
  applied_at: true,
  backup_path: true,
  old_sha256: true,
  new_sha256: true,
  rolled_back_on_error: true,
};

const ROLLBACK_RECEIPT_KEYS: Record<keyof RollbackReceipt, true> = {
  rolled_back_at: true,
  restored_from: true,
  restored_sha256: true,
};

const LOG_ENTRY_KEYS: Record<keyof LogEntry, true | "optional"> = {
  id: true,
  ts: true,
  req_id: true,
  source: true,
  node_id: true,
  service: true,
  kind: true,
  severity: true,
  status: true,
  err_class: true,
  ttft_ms: true,
  total_ms: true,
  bytes: true,
  message: true,
  workspace_id: "optional",
};

const LOGS_RESPONSE_KEYS: Record<keyof LogsResponse, true> = {
  generated_at: true,
  total_matched: true,
  truncated: true,
  available_sources: true,
  entries: true,
};

const DIAGNOSTIC_BUNDLE_KEYS: Record<keyof DiagnosticBundle, true> = {
  generated_at: true,
  cardo_version: true,
  overall: true,
  active_streams: true,
  dropped_events: true,
  config_sha256: true,
  alerts: true,
  nodes: true,
  modules: true,
  recent_errors: true,
  recent_pulses: true,
};

interface ProbeHeartbeatAck {
  accepted: boolean;
  node_id: string;
}

interface ProbeLogsAck {
  ingested: number;
  node_id: string;
}

const PROBE_HEARTBEAT_ACK_KEYS: Record<keyof ProbeHeartbeatAck, true> = {
  accepted: true,
  node_id: true,
};

const PROBE_LOGS_ACK_KEYS: Record<keyof ProbeLogsAck, true> = {
  ingested: true,
  node_id: true,
};

// Multi-tenant v0.3.0 Account / Workspace / RBAC / Token / Resource DTO key maps
const ACCOUNT_USER_KEYS: Record<keyof AccountUserView, true> = {
  id: true,
  username: true,
  email: true,
  display_name: true,
  avatar_url: true,
  is_superadmin: true,
  providers: true,
  created_at: true,
};

const WORKSPACE_VIEW_KEYS: Record<keyof WorkspaceView, true> = {
  id: true,
  slug: true,
  name: true,
  is_personal: true,
  role: true,
  member_count: true,
  created_at: true,
};

const PUBLIC_OAUTH_PROVIDER_KEYS: Record<keyof PublicOAuthProviderView, true> = {
  id: true,
  kind: true,
  display_name: true,
  start_url: true,
};

const AUTH_SESSION_KEYS: Record<keyof AuthSessionState, true> = {
  authenticated: true,
  auth_required: true,
  setup_required: true,
  registration_mode: true,
  legacy_admin_mode: true,
  user: true,
  active_workspace: true,
  workspaces: true,
  oauth_providers: true,
};

const WORKSPACE_MEMBER_KEYS: Record<keyof WorkspaceMemberView, true> = {
  user_id: true,
  username: true,
  display_name: true,
  email: true,
  role: true,
  joined_at: true,
};

const WORKSPACE_INVITE_KEYS: Record<keyof WorkspaceInviteView, true> = {
  id: true,
  workspace_id: true,
  role: true,
  code_preview: true,
  expires_at: true,
  created_by: true,
  max_uses: true,
  uses: true,
  created_at: true,
};

const WORKSPACE_INVITE_CREATED_KEYS: Record<keyof WorkspaceInviteCreated, true> = {
  invite: true,
  code: true,
};

const API_TOKEN_KEYS: Record<keyof ApiTokenView, true> = {
  id: true,
  workspace_id: true,
  name: true,
  prefix: true,
  scopes: true,
  allowed_routes: true,
  last_used_at: true,
  expires_at: true,
  created_at: true,
};

const API_TOKEN_CREATED_KEYS: Record<keyof ApiTokenCreated, true> = {
  token: true,
  secret: true,
};

const USER_SESSION_KEYS: Record<keyof UserSessionView, true> = {
  id: true,
  active_workspace_id: true,
  user_agent: true,
  current: true,
  created_at: true,
  last_seen_at: true,
  expires_at: true,
};

const WORKSPACE_RESOURCES_KEYS: Record<keyof WorkspaceResourcesDoc, true> = {
  portal_groups: true,
  ai_upstreams: true,
  mcp_profiles: true,
  model_contracts: true,
  nodes: true,
  ingress_routes: true,
};

const WS_PORTAL_GROUP_KEYS: Record<keyof WorkspacePortalGroupConfig, true> = {
  id: true,
  title: true,
  services: true,
};

const WS_PORTAL_SERVICE_KEYS: Record<keyof Required<WorkspacePortalServiceConfig>, true> = {
  id: true,
  name: true,
  local_url: true,
  tailnet_url: true,
  public_url: true,
  health_url: true,
  endpoint_id: true,
  labels: true,
};

const WS_AI_UPSTREAM_KEYS: Record<keyof Required<WorkspaceAiUpstreamConfig>, true> = {
  id: true,
  kind: true,
  url: true,
  auth_mode: true,
  auth_header: true,
  auth_secret_ref: true,
  disable_keepalive: true,
  timeout_secs: true,
};

const WS_MCP_PROFILE_KEYS: Record<keyof Required<WorkspaceMcpProfileConfig>, true> = {
  id: true,
  path: true,
  upstream_id: true,
  auth_scheme: true,
  read_only: true,
  allow_tools: true,
  deny_tools: true,
  write_tool_prefixes: true,
  strip_headers: true,
  inject_headers: true,
  max_response_bytes: true,
  rate_limit_rpm: true,
  resource_name: true,
  scopes: true,
};

const WS_MODEL_CONTRACT_KEYS: Record<keyof Required<WorkspaceModelContractConfig>, true> = {
  alias: true,
  upstream_id: true,
  upstream_model: true,
  context_window: true,
  max_output_tokens: true,
  allowed_efforts: true,
  denied_efforts: true,
  rpm_limit: true,
  daily_budget_usd: true,
  enabled: true,
  phase_note: true,
};

const WS_NODE_KEYS: Record<keyof Required<WorkspaceNodeConfig>, true> = {
  id: true,
  display_name: true,
  role: true,
  tailscale_ip: true,
  address: true,
  expected_services: true,
};

const WS_INGRESS_ROUTE_KEYS: Record<keyof Required<WorkspaceIngressRouteConfig>, true> = {
  id: true,
  host: true,
  path_prefix: true,
  exposure: true,
  auth_mode: true,
  target_url: true,
  endpoint_id: true,
  track: true,
};

// ---------------------------------------------------------------------------
// Bidirectional Rust <-> TypeScript Golden Wire Contract Lock Tests
// ---------------------------------------------------------------------------

describe("Rust <-> TypeScript golden wire contract lock (contracts/wire-fixtures.json)", () => {
  it("locks EVERY shared enum variant bidirectionally against Rust golden fixtures", () => {
    const SEVERITY_VARIANTS: Record<Severity, true> = {
      ok: true,
      warn: true,
      critical: true,
      unknown: true,
    };
    const HEALTH_STATUS_VARIANTS: Record<HealthStatus, true> = {
      healthy: true,
      degraded: true,
      unhealthy: true,
      unknown: true,
    };
    const STREAM_KIND_VARIANTS: Record<StreamKind, true> = {
      systemd_log: true,
      file_log: true,
      probe_log: true,
      gateway_pulse: true,
      audit_event: true,
    };
    const ERROR_CLASS_VARIANTS: Record<ErrorClass, true> = {
      none: true,
      auth_denied: true,
      policy_blocked: true,
      bad_header: true,
      upstream_timeout: true,
      upstream_error: true,
      rate_limited: true,
      budget_exceeded: true,
      truncated: true,
      config_invalid: true,
      internal: true,
    };
    const EXPOSURE_KIND_VARIANTS: Record<ExposureKind, true> = {
      cloudflare_public: true,
      tailscale_funnel: true,
      tailnet_only: true,
      loopback: true,
      lan: true,
    };
    const NODE_SOURCE_VARIANTS: Record<NodeSource, true> = {
      local: true,
      probe: true,
      tailscale: true,
      inventory: true,
    };
    const PORTAL_ACCESS_BADGE_VARIANTS: Record<PortalAccessBadge, true> = {
      local_loopback: true,
      tailnet_direct: true,
      cloudflare_public: true,
      offline: true,
    };
    const SLOT_KIND_VARIANTS: Record<SlotKind, true> = {
      identity: true,
      vault_ref: true,
      ingress: true,
      mesh: true,
      ai_pipe: true,
      portal: true,
      ledger: true,
      control_mcp: true,
    };
    const CAPABILITY_VARIANTS: Record<Capability, true> = {
      read_config: true,
      propose_config: true,
      apply_config: true,
      read_secrets_ref: true,
      read_telemetry: true,
      read_logs: true,
      write_logs: true,
      inspect_traffic: true,
      modify_headers: true,
      enforce_tool_policy: true,
      route_models: true,
      network_probe: true,
      read_tailscale: true,
      manage_update: true,
    };
    const SLOT_LIFECYCLE_VARIANTS: Record<SlotLifecycleState, true> = {
      active: true,
      staging: true,
      draining: true,
      rolled_back: true,
      disabled: true,
    };
    const WORKSPACE_ROLE_VARIANTS: Record<WorkspaceRole, true> = {
      owner: true,
      admin: true,
      member: true,
      viewer: true,
    };
    const REGISTRATION_MODE_VARIANTS: Record<RegistrationMode, true> = {
      open: true,
      invite_only: true,
      disabled: true,
    };
    const EXTERNAL_OAUTH_KIND_VARIANTS: Record<ExternalOAuthKind, true> = {
      google: true,
      github: true,
      oidc: true,
    };

    assertExactEnumVariants(FIXTURES.enums.severity, SEVERITY_VARIANTS, "Severity");
    assertExactEnumVariants(
      FIXTURES.enums.health_status,
      HEALTH_STATUS_VARIANTS,
      "HealthStatus",
    );
    assertExactEnumVariants(FIXTURES.enums.stream_kind, STREAM_KIND_VARIANTS, "StreamKind");
    assertExactEnumVariants(FIXTURES.enums.error_class, ERROR_CLASS_VARIANTS, "ErrorClass");
    assertExactEnumVariants(
      FIXTURES.enums.exposure_kind,
      EXPOSURE_KIND_VARIANTS,
      "ExposureKind",
    );
    assertExactEnumVariants(FIXTURES.enums.node_source, NODE_SOURCE_VARIANTS, "NodeSource");
    assertExactEnumVariants(
      FIXTURES.enums.portal_access_badge,
      PORTAL_ACCESS_BADGE_VARIANTS,
      "PortalAccessBadge",
    );
    assertExactEnumVariants(FIXTURES.enums.slot_kind, SLOT_KIND_VARIANTS, "SlotKind");
    assertExactEnumVariants(FIXTURES.enums.capability, CAPABILITY_VARIANTS, "Capability");
    assertExactEnumVariants(
      FIXTURES.enums.slot_lifecycle_state,
      SLOT_LIFECYCLE_VARIANTS,
      "SlotLifecycleState",
    );
    assertExactEnumVariants(
      FIXTURES.enums.workspace_role,
      WORKSPACE_ROLE_VARIANTS,
      "WorkspaceRole",
    );
    assertExactEnumVariants(
      FIXTURES.enums.registration_mode,
      REGISTRATION_MODE_VARIANTS,
      "RegistrationMode",
    );
    assertExactEnumVariants(
      FIXTURES.enums.external_oauth_kind,
      EXTERNAL_OAUTH_KIND_VARIANTS,
      "ExternalOAuthKind",
    );

    // Exhaustive tagged SlotHealth check covering all 3 discriminated variants.
    const SLOT_HEALTH_STATUSES: Record<SlotHealth["status"], true> = {
      healthy: true,
      degraded: true,
      unhealthy: true,
    };
    const seenHealthStatuses: string[] = [];
    for (const rawHealth of FIXTURES.enums.slot_health) {
      expect(typeof rawHealth === "object" && rawHealth !== null).toBe(true);
      const h = rawHealth as SlotHealth;
      seenHealthStatuses.push(h.status);
      if (h.status === "healthy") {
        expect(Object.keys(h).sort()).toEqual(["status"]);
      } else {
        expect(Object.keys(h).sort()).toEqual(["reason", "status"]);
        expect(typeof h.reason).toBe("string");
      }
    }
    assertExactEnumVariants(seenHealthStatuses, SLOT_HEALTH_STATUSES, "SlotHealth.status");
  });

  it("locks EVERY wire DTO interface field-for-field against Rust golden fixtures", () => {
    const env = FIXTURES.envelopes;

    // Validate top-level ApiEnvelope shape on every fixture
    for (const [name, envelope] of Object.entries(env)) {
      assertExactKeys<ApiEnvelope<unknown>>(
        envelope,
        API_ENVELOPE_KEYS,
        `envelopes.${name}`,
      );
      if (envelope.error !== null) {
        assertExactKeys<ApiError>(envelope.error, API_ERROR_KEYS, `envelopes.${name}.error`);
      }
    }

    // HealthzResponse
    assertExactKeys<HealthzResponse>(env.healthz.data, HEALTHZ_KEYS, "HealthzResponse");

    // HubSnapshot + nested DTOs
    assertExactKeys<HubSnapshot>(env.hub.data, HUB_SNAPSHOT_KEYS, "HubSnapshot");
    assertExactKeys<AlertBannerItem>(env.hub.data.alerts[0], ALERT_BANNER_KEYS, "AlertBannerItem");
    assertExactKeys<PortalGroupView>(env.hub.data.groups[0], PORTAL_GROUP_KEYS, "PortalGroupView");
    assertExactKeys<PortalServiceView>(
      env.hub.data.groups[0]?.services[0],
      PORTAL_SERVICE_KEYS,
      "PortalServiceView",
    );
    assertExactKeys<ModuleStatusView>(env.hub.data.modules[0], MODULE_STATUS_KEYS, "ModuleStatusView");
    assertExactKeys<UpdateStatusView>(env.hub.data.update, UPDATE_STATUS_KEYS, "UpdateStatusView");

    // NetworkSnapshot + nested DTOs
    assertExactKeys<NetworkSnapshot>(env.network.data, NETWORK_SNAPSHOT_KEYS, "NetworkSnapshot");
    assertExactKeys<NodeStatus>(env.network.data.nodes[0], NODE_STATUS_KEYS, "NodeStatus");
    assertExactKeys<DiskUsageView>(
      env.network.data.nodes[0]?.disks[0],
      DISK_USAGE_KEYS,
      "DiskUsageView",
    );
    assertExactKeys<ServiceUnitStatus>(
      env.network.data.nodes[0]?.services[0],
      SERVICE_UNIT_KEYS,
      "ServiceUnitStatus",
    );
    assertExactKeys<IngressRouteView>(
      env.network.data.ingress_routes[0],
      INGRESS_ROUTE_KEYS,
      "IngressRouteView",
    );
    assertExactKeys<TailscaleExposure>(
      env.network.data.tailscale_exposures[0],
      TAILSCALE_EXPOSURE_KEYS,
      "TailscaleExposure",
    );

    // AiConnectSnapshot + nested DTOs
    assertExactKeys<AiConnectSnapshot>(
      env.ai_connect.data,
      AI_CONNECT_SNAPSHOT_KEYS,
      "AiConnectSnapshot",
    );
    assertExactKeys<AiPipeProfileView>(
      env.ai_connect.data.mcp_profiles[0],
      AI_PIPE_PROFILE_KEYS,
      "AiPipeProfileView",
    );
    assertExactKeys<ModelContractView>(
      env.ai_connect.data.model_contracts[0],
      MODEL_CONTRACT_KEYS,
      "ModelContractView",
    );
    assertExactKeys<ClientSnippetBundle>(
      env.ai_connect.data.client_snippets[0],
      CLIENT_SNIPPET_KEYS,
      "ClientSnippetBundle",
    );
    assertExactKeys<ControlPlanSummary>(
      env.ai_connect.data.recent_plans[0],
      CONTROL_PLAN_SUMMARY_KEYS,
      "ControlPlanSummary",
    );

    // LogsResponse + LogEntry
    assertExactKeys<LogsResponse>(env.logs.data, LOGS_RESPONSE_KEYS, "LogsResponse");
    assertExactKeys<LogEntry>(env.logs.data.entries[0], LOG_ENTRY_KEYS, "LogEntry");

    // DiagnosticBundle + StreamEvent
    assertExactKeys<DiagnosticBundle>(
      env.diagnostics.data,
      DIAGNOSTIC_BUNDLE_KEYS,
      "DiagnosticBundle",
    );
    assertExactKeys<StreamEvent>(
      env.diagnostics.data.recent_pulses[0],
      STREAM_EVENT_KEYS,
      "StreamEvent",
    );

    // Modules & Update Status endpoints
    assertExactKeys<ModuleStatusView>(
      env.modules.data?.[0],
      MODULE_STATUS_KEYS,
      "modules[0]",
    );
    assertExactKeys<UpdateStatusView>(
      env.update_status.data,
      UPDATE_STATUS_KEYS,
      "update_status",
    );

    // Control Plane receipts & ConfigDiff
    assertExactKeys<PlanReceipt>(env.control_plan.data, PLAN_RECEIPT_KEYS, "PlanReceipt");
    assertExactKeys<ConfigDiff>(env.control_plan.data.diff, CONFIG_DIFF_KEYS, "ConfigDiff");
    assertExactKeys<ConfigDiffEntry>(
      env.control_plan.data.diff.added[0],
      CONFIG_DIFF_ENTRY_KEYS,
      "ConfigDiffEntry(added)",
    );
    assertExactKeys<ConfigDiffEntry>(
      env.control_plan.data.diff.removed[0],
      CONFIG_DIFF_ENTRY_KEYS,
      "ConfigDiffEntry(removed)",
    );
    assertExactKeys<ConfigDiffChange>(
      env.control_plan.data.diff.changed[0],
      CONFIG_DIFF_CHANGE_KEYS,
      "ConfigDiffChange",
    );
    assertExactKeys<ApplyReceipt>(
      env.control_apply_ok.data,
      APPLY_RECEIPT_KEYS,
      "ApplyReceipt(ok)",
    );
    assertExactKeys<ApplyReceipt>(
      env.control_apply_422_rollback.data,
      APPLY_RECEIPT_KEYS,
      "ApplyReceipt(422 rollback)",
    );
    assertExactKeys<RollbackReceipt>(
      env.control_rollback.data,
      ROLLBACK_RECEIPT_KEYS,
      "RollbackReceipt",
    );

    // Probe ack envelopes & data payloads
    const { heartbeat_ack, logs_ack } = FIXTURES.probe_acks;
    assertExactKeys<ApiEnvelope<unknown>>(
      heartbeat_ack,
      API_ENVELOPE_KEYS,
      "probe_acks.heartbeat_ack",
    );
    assertExactKeys<ApiEnvelope<unknown>>(
      logs_ack,
      API_ENVELOPE_KEYS,
      "probe_acks.logs_ack",
    );
    const hbData = unwrapEnvelope<ProbeHeartbeatAck>(heartbeat_ack, 200).data;
    assertExactKeys<ProbeHeartbeatAck>(
      hbData,
      PROBE_HEARTBEAT_ACK_KEYS,
      "ProbeHeartbeatAck",
    );
    expect(hbData.accepted).toBe(true);
    expect(typeof hbData.node_id).toBe("string");

    const logsAckData = unwrapEnvelope<ProbeLogsAck>(logs_ack, 200).data;
    assertExactKeys<ProbeLogsAck>(
      logsAckData,
      PROBE_LOGS_ACK_KEYS,
      "ProbeLogsAck",
    );
    expect(logsAckData.ingested).toBe(12);
    expect(typeof logsAckData.node_id).toBe("string");

    // Multi-tenant v0.3.0 golden envelopes & nested DTOs
    assertExactKeys<AuthSessionState>(
      env.auth_session.data,
      AUTH_SESSION_KEYS,
      "AuthSessionState",
    );
    assertExactKeys<AccountUserView>(
      env.auth_session.data.user,
      ACCOUNT_USER_KEYS,
      "AccountUserView",
    );
    assertExactKeys<WorkspaceView>(
      env.auth_session.data.active_workspace,
      WORKSPACE_VIEW_KEYS,
      "WorkspaceView(active)",
    );
    assertExactKeys<WorkspaceView>(
      env.auth_session.data.workspaces[0],
      WORKSPACE_VIEW_KEYS,
      "WorkspaceView[0]",
    );
    assertExactKeys<PublicOAuthProviderView>(
      env.auth_session.data.oauth_providers[0],
      PUBLIC_OAUTH_PROVIDER_KEYS,
      "PublicOAuthProviderView[0]",
    );
    assertExactKeys<WorkspaceMemberView>(
      env.workspace_members.data?.[0],
      WORKSPACE_MEMBER_KEYS,
      "WorkspaceMemberView[0]",
    );
    assertExactKeys<WorkspaceInviteCreated>(
      env.workspace_invite_created.data,
      WORKSPACE_INVITE_CREATED_KEYS,
      "WorkspaceInviteCreated",
    );
    assertExactKeys<WorkspaceInviteView>(
      env.workspace_invite_created.data.invite,
      WORKSPACE_INVITE_KEYS,
      "WorkspaceInviteView",
    );
    assertExactKeys<ApiTokenCreated>(
      env.api_token_created.data,
      API_TOKEN_CREATED_KEYS,
      "ApiTokenCreated",
    );
    assertExactKeys<ApiTokenView>(
      env.api_token_created.data.token,
      API_TOKEN_KEYS,
      "ApiTokenView",
    );
    assertExactKeys<UserSessionView>(
      env.user_sessions.data?.[0],
      USER_SESSION_KEYS,
      "UserSessionView[0]",
    );
    assertExactKeys<WorkspaceResourcesDoc>(
      env.workspace_resources.data,
      WORKSPACE_RESOURCES_KEYS,
      "WorkspaceResourcesDoc",
    );
    assertExactKeys<WorkspacePortalGroupConfig>(
      env.workspace_resources.data.portal_groups[0],
      WS_PORTAL_GROUP_KEYS,
      "WorkspacePortalGroupConfig",
    );
    assertExactKeys<Required<WorkspacePortalServiceConfig>>(
      env.workspace_resources.data.portal_groups[0]?.services[0],
      WS_PORTAL_SERVICE_KEYS,
      "WorkspacePortalServiceConfig",
    );
    assertExactKeys<Required<WorkspaceAiUpstreamConfig>>(
      env.workspace_resources.data.ai_upstreams[0],
      WS_AI_UPSTREAM_KEYS,
      "WorkspaceAiUpstreamConfig",
    );
    assertExactKeys<Required<WorkspaceMcpProfileConfig>>(
      env.workspace_resources.data.mcp_profiles[0],
      WS_MCP_PROFILE_KEYS,
      "WorkspaceMcpProfileConfig",
    );
    assertExactKeys<Required<WorkspaceModelContractConfig>>(
      env.workspace_resources.data.model_contracts[0],
      WS_MODEL_CONTRACT_KEYS,
      "WorkspaceModelContractConfig",
    );
    assertExactKeys<Required<WorkspaceNodeConfig>>(
      env.workspace_resources.data.nodes[0],
      WS_NODE_KEYS,
      "WorkspaceNodeConfig",
    );
    assertExactKeys<Required<WorkspaceIngressRouteConfig>>(
      env.workspace_resources.data.ingress_routes[0],
      WS_INGRESS_ROUTE_KEYS,
      "WorkspaceIngressRouteConfig",
    );
  });
});

describe("ApiEnvelope & client.ts parsing against Rust golden envelopes", () => {
  it("unwraps valid Rust golden ApiEnvelope with warnings", () => {
    const unwrapped = unwrapEnvelope<HubSnapshot>(FIXTURES.envelopes.hub, 200);
    expect(unwrapped.data.version).toBe("0.3.0");
    expect(unwrapped.data.modules[1]?.health).toEqual({
      status: "degraded",
      reason: "upstream latency elevated",
    });
    expect(unwrapped.warnings).toEqual(["update publisher pubkey not configured"]);
  });

  it("throws structured CardoApiError on Rust golden api_error envelope", () => {
    expect(() => unwrapEnvelope(FIXTURES.envelopes.api_error, 403)).toThrowError(
      CardoApiError,
    );
    try {
      unwrapEnvelope(FIXTURES.envelopes.api_error, 403);
    } catch (err) {
      const apiErr = err as CardoApiError;
      expect(apiErr.code).toBe("policy_blocked");
      expect(apiErr.errClass).toBe("policy_blocked");
      expect(apiErr.httpStatus).toBe(403);
      expect(apiErr.data).toBeNull();
    }
  });

  it("preserves ApplyReceipt data on Rust golden HTTP 422 auto-rollback envelope", async () => {
    const golden422 = FIXTURES.envelopes.control_apply_422_rollback;
    let caught: unknown = null;
    try {
      await postControlApply(
        golden422.data?.plan_id ?? "plan-002",
        undefined,
        makeMockFetch(422, golden422),
      );
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(CardoApiError);
    const apiErr = caught as CardoApiError<ApplyReceipt>;
    expect(apiErr.httpStatus).toBe(422);
    expect(apiErr.code).toBe("apply_self_check_failed_rolled_back");
    expect(apiErr.errClass).toBe("config_invalid");
    expect(apiErr.warnings).toEqual([
      "previous RuntimeState preserved (auto-rollback)",
    ]);
    expect(apiErr.data).toEqual(golden422.data);
    expect(apiErr.data?.rolled_back_on_error).toBe(true);
  });

  it("rejects malformed or empty-data envelopes", () => {
    expect(() => unwrapEnvelope("not-an-object", 500)).toThrow(CardoApiError);
    expect(() =>
      unwrapEnvelope(
        { ok: true, ts: FIXTURES.envelopes.hub.ts, data: null, error: null, warnings: [] },
        200,
      ),
    ).toThrow(CardoApiError);
  });

  it("consumes all GET endpoints (incl. /healthz) against Rust golden envelopes", async () => {
    const seen: string[] = [];

    const hz = await fetchHealthz(
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.healthz, (u) => seen.push(u)),
    );
    expect(hz.data.status).toBe("ok");
    expect(hz.data.modules_healthy).toBe(true);

    const hub = await fetchHub(
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.hub, (u) => seen.push(u)),
    );
    expect(hub.data.groups[0]?.services[0]?.access_badge).toBe("local_loopback");

    const net = await fetchNetwork(
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.network, (u) => seen.push(u)),
    );
    expect(net.data.ingress_routes[0]?.public_host).toBe("mem.cardo.example");
    expect(net.data.tailscale_exposures[0]?.exposure).toBe("tailnet_only");

    const ai = await fetchAiConnect(
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.ai_connect, (u) => seen.push(u)),
    );
    expect(ai.data.mcp_profiles[0]?.upstream_tool_count).toBe(101);
    expect(ai.data.mcp_profiles[0]?.exposed_tool_count).toBe(12);
    expect(ai.data.mcp_profiles[0]?.strip_headers).toContain("x-nmem-space-protocol");

    const logs = await fetchLogs(
      { kind: "gateway_pulse", only_errors: true, keyword: "policy", limit: 50 },
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.logs, (u) => seen.push(u)),
    );
    expect(logs.data.entries[0]?.err_class).toBe("policy_blocked");

    const diag = await fetchDiagnostics(
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.diagnostics, (u) => seen.push(u)),
    );
    expect(diag.data.recent_pulses).toHaveLength(1);

    const mods = await fetchModules(
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.modules, (u) => seen.push(u)),
    );
    expect(mods.data).toHaveLength(3);

    const upd = await fetchUpdateStatus(
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.update_status, (u) => seen.push(u)),
    );
    expect(upd.data.backup_available).toBe(true);

    expect(seen).toEqual([
      "/healthz",
      "/api/hub",
      "/api/network",
      "/api/ai-connect",
      "/api/logs?kind=gateway_pulse&only_errors=true&keyword=policy&limit=50",
      "/api/diagnostics",
      "/api/modules",
      "/api/update/status",
    ]);
  });

  it("sends exact JSON request bodies for POST control plan/apply/rollback against Rust golden envelopes", async () => {
    const calls: Array<{ url: string; method?: string; body?: string }> = [];

    const planRes = await postControlPlan(
      "version: 1\n",
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.control_plan, (url, init) => {
        calls.push({ url, method: init?.method, body: String(init?.body ?? "") });
      }),
    );
    expect(planRes.data.diff.valid).toBe(true);

    const applyRes = await postControlApply(
      "plan-001",
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.control_apply_ok, (url, init) => {
        calls.push({ url, method: init?.method, body: String(init?.body ?? "") });
      }),
    );
    expect(applyRes.data.rolled_back_on_error).toBe(false);

    const rbRes = await postControlRollback(
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.control_rollback, (url, init) => {
        calls.push({ url, method: init?.method, body: String(init?.body ?? "") });
      }),
    );
    expect(rbRes.data.restored_sha256).toBe(planRes.data.diff.old_sha256);

    expect(calls).toEqual([
      { url: "/api/control/plan", method: "POST", body: '{"yaml":"version: 1\\n"}' },
      { url: "/api/control/apply", method: "POST", body: '{"plan_id":"plan-001"}' },
      { url: "/api/control/rollback", method: "POST", body: "{}" },
    ]);
  });

  it("consumes multi-tenant auth/workspace golden envelopes and injects X-Cardo-Workspace header", async () => {
    const seenHeaders: Array<Record<string, string>> = [];
    setActiveWorkspaceHeader("ws-team-002");
    try {
      await fetchHub(
        undefined,
        makeMockFetch(200, FIXTURES.envelopes.hub, (_u, init) => {
          seenHeaders.push((init?.headers as Record<string, string>) ?? {});
        }),
      );
      expect(seenHeaders[0]?.["X-Cardo-Workspace"]).toBe("ws-team-002");
    } finally {
      setActiveWorkspaceHeader(null);
    }

    const sess = await fetchAuthSession(
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.auth_session),
    );
    expect(sess.data.authenticated).toBe(true);
    expect(sess.data.oauth_providers.map((p) => p.kind)).toEqual(["google", "github"]);

    const members = await fetchWorkspaceMembers(
      "ws-team-002",
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.workspace_members),
    );
    expect(members.data[0]?.role).toBe("owner");

    const inv = await postCreateWorkspaceInvite(
      "ws-team-002",
      { role: "member", max_uses: 5 },
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.workspace_invite_created),
    );
    expect(inv.data.code).toBe("cardo_inv_example_code_001");

    const tok = await postCreateWorkspaceToken(
      "ws-personal-001",
      { name: "Desktop IDE MCP", scopes: ["mcp:tools"] },
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.api_token_created),
    );
    expect(tok.data.secret.startsWith("cardo_pat_")).toBe(true);

    const sessions = await fetchUserSessions(
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.user_sessions),
    );
    expect(sessions.data[0]?.current).toBe(true);

    const resources = await fetchWorkspaceResources(
      "ws-team-002",
      undefined,
      makeMockFetch(200, FIXTURES.envelopes.workspace_resources),
    );
    const parsed = parseWorkspaceResourcesJson(JSON.stringify(resources.data));
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.doc.portal_groups).toHaveLength(1);
      expect(parsed.doc.mcp_profiles[0]?.id).toBe("ws-nmem-ro");
    }
    expect(parseWorkspaceResourcesJson('{"unknown_key":[]}').ok).toBe(false);
  });
});

describe("buildLogQueryParams & formatDiagnosticSnapshot", () => {
  it("omits empty/false filters and cleanly encodes non-empty query params", () => {
    expect(buildLogQueryParams({})).toBe("");
    expect(
      buildLogQueryParams({
        source: "  ",
        keyword: "",
        only_errors: false,
        limit: 0,
      }),
    ).toBe("");

    expect(
      buildLogQueryParams({
        source: "ai_pipe",
        node_id: "hub-main",
        service: "cardo",
        kind: "gateway_pulse",
        only_errors: true,
        keyword: "x-nmem-space-protocol 403",
        limit: 125.9,
      }),
    ).toBe(
      "?source=ai_pipe&node_id=hub-main&service=cardo&kind=gateway_pulse&only_errors=true&keyword=x-nmem-space-protocol+403&limit=125",
    );
  });

  it("formats Rust golden diagnostic snapshot JSON and deterministic filename", () => {
    const diag = FIXTURES.envelopes.diagnostics.data;
    expect(diag).not.toBeNull();
    const bundle = diag as DiagnosticBundle;
    const formatted = formatDiagnosticSnapshot(bundle);
    expect(formatted.endsWith("\n")).toBe(true);
    const roundTrip = JSON.parse(formatted) as DiagnosticBundle;
    expect(roundTrip.cardo_version).toBe("0.3.0");
    expect(roundTrip.recent_errors[0]?.err_class).toBe("policy_blocked");

    expect(diagnosticSnapshotFilename(bundle)).toBe(
      "cardo-diagnostics-20261203T145000Z.json",
    );
  });

  it("formats human-readable instrumentation metrics deterministically", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(262144)).toBe("256 KiB");
    expect(formatLatencyMs(4.2)).toBe("4.2 ms");
    expect(formatLatencyMs(1250)).toBe("1.25 s");
    expect(formatContextWindow(200000)).toBe("200k");
    expect(formatContextWindow(1000000)).toBe("1M");
    expect(formatUptime(93600)).toBe("1d 2h");
    expect(accessBadgeLabel("local_loopback")).toBe("Local");
    expect(accessBadgeLabel("tailnet_direct")).toBe("Tailnet");
    expect(accessBadgeLabel("cloudflare_public")).toBe("Cloudflare");
    expect(errorClassTone("policy_blocked")).toBe("crit");
    expect(errorClassTone("bad_header")).toBe("warn");
    expect(errorClassTone("truncated")).toBe("accent");
  });
});

describe("SPA pathname and legacy hash route resolution", () => {
  it("resolves canonical pathname routes without extra normalization", () => {
    expect(resolvePageRoute("/", "")).toEqual({
      page: "hub",
      canonicalPath: "/",
      needsNormalization: false,
    });
    expect(resolvePageRoute("/network", "")).toEqual({
      page: "network",
      canonicalPath: "/network",
      needsNormalization: false,
    });
    expect(resolvePageRoute("/ai-connect", "")).toEqual({
      page: "ai-connect",
      canonicalPath: "/ai-connect",
      needsNormalization: false,
    });
    expect(resolvePageRoute("/logs", "")).toEqual({
      page: "logs",
      canonicalPath: "/logs",
      needsNormalization: false,
    });
  });

  it("normalizes trailing slashes, /hub alias, and legacy hash routes to canonical pathnames", () => {
    expect(resolvePageRoute("/hub", "")).toEqual({
      page: "hub",
      canonicalPath: "/",
      needsNormalization: true,
    });
    expect(resolvePageRoute("/network/", "")).toEqual({
      page: "network",
      canonicalPath: "/network",
      needsNormalization: true,
    });
    expect(resolvePageRoute("/", "#network")).toEqual({
      page: "network",
      canonicalPath: "/network",
      needsNormalization: true,
    });
    expect(resolvePageRoute("/", "#/ai-connect")).toEqual({
      page: "ai-connect",
      canonicalPath: "/ai-connect",
      needsNormalization: true,
    });
    expect(resolvePageRoute("/network", "#logs")).toEqual({
      page: "logs",
      canonicalPath: "/logs",
      needsNormalization: true,
    });
    expect(resolvePageRoute("/", "#hub")).toEqual({
      page: "hub",
      canonicalPath: "/",
      needsNormalization: true,
    });
  });

  it("falls back unknown paths to hub and maps PageId to canonical paths", () => {
    expect(resolvePageRoute("/unknown-route", "")).toEqual({
      page: "hub",
      canonicalPath: "/",
      needsNormalization: false,
    });
    expect(pageToPath("hub")).toBe("/");
    expect(pageToPath("network")).toBe("/network");
    expect(pageToPath("ai-connect")).toBe("/ai-connect");
    expect(pageToPath("logs")).toBe("/logs");
  });
});
