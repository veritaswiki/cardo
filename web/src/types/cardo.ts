/**
 * Cardo v0.1.0 locked TypeScript wire contract.
 * 100% aligned with `crates/cardo-core/src/{model,module,config}.rs` (`snake_case` JSON).
 */

// ---------------------------------------------------------------------------
// Core Classification Enums
// ---------------------------------------------------------------------------

export type Severity = "ok" | "warn" | "critical" | "unknown";

export type Plane = "yang" | "yin";

export type EndpointKind =
  | "cloudflare_ingress"
  | "tailscale_serve"
  | "local_service"
  | "remote_node"
  | "portal_site"
  | "mcp_upstream"
  | "model_upstream";

export type TransportKind =
  | "http"
  | "https"
  | "sse"
  | "streamable_http"
  | "tcp"
  | "unix_socket";

export type HealthStatus = "healthy" | "degraded" | "unhealthy" | "unknown";

export type StreamKind =
  | "systemd_log"
  | "file_log"
  | "probe_log"
  | "gateway_pulse"
  | "audit_event";

export type ErrorClass =
  | "none"
  | "auth_denied"
  | "policy_blocked"
  | "bad_header"
  | "upstream_timeout"
  | "upstream_error"
  | "rate_limited"
  | "budget_exceeded"
  | "truncated"
  | "config_invalid"
  | "internal";

export type ExposureKind =
  | "cloudflare_public"
  | "tailscale_funnel"
  | "tailnet_only"
  | "loopback"
  | "lan";

export type NodeSource = "local" | "probe" | "tailscale" | "inventory";

export type PortalAccessBadge =
  | "local_loopback"
  | "tailnet_direct"
  | "cloudflare_public"
  | "offline";

// ---------------------------------------------------------------------------
// Bagua 8-Slot Module Enums (crates/cardo-core/src/module.rs)
// ---------------------------------------------------------------------------

export type SlotKind =
  | "identity"
  | "vault_ref"
  | "ingress"
  | "mesh"
  | "ai_pipe"
  | "portal"
  | "ledger"
  | "control_mcp";

export type Capability =
  | "read_config"
  | "propose_config"
  | "apply_config"
  | "read_secrets_ref"
  | "read_telemetry"
  | "read_logs"
  | "write_logs"
  | "inspect_traffic"
  | "modify_headers"
  | "enforce_tool_policy"
  | "route_models"
  | "network_probe"
  | "read_tailscale"
  | "manage_update";

export type SlotHealth =
  | { status: "healthy" }
  | { status: "degraded"; reason: string }
  | { status: "unhealthy"; reason: string };

export type SlotLifecycleState =
  | "active"
  | "staging"
  | "draining"
  | "rolled_back"
  | "disabled";

// ---------------------------------------------------------------------------
// Three Core Primitives: Endpoint, Policy, StreamEvent
// ---------------------------------------------------------------------------

export interface Endpoint {
  id: string;
  kind: EndpointKind;
  plane: Plane;
  address: string;
  transport: TransportKind;
  tls: boolean;
  auth_ref: string | null;
  health: HealthStatus;
  labels: Record<string, string>;
}

export interface Policy {
  id: string;
  scope: string;
  allow_tools: string[];
  deny_tools: string[];
  strip_headers: string[];
  inject_headers: Record<string, string>;
  max_response_bytes: number | null;
  rate_limit_rpm: number | null;
  model_aliases: Record<string, string>;
  redact_rules: string[];
  read_only: boolean;
}

export interface StreamEvent {
  ts: string;
  req_id: string;
  source: string;
  endpoint_id: string | null;
  kind: StreamKind;
  severity: Severity;
  status: number | null;
  err_class: ErrorClass;
  ttft_ms: number | null;
  total_ms: number | null;
  bytes: number | null;
  redacted_summary: string;
}

// ---------------------------------------------------------------------------
// API Envelope
// ---------------------------------------------------------------------------

export interface ApiError {
  code: string;
  err_class: ErrorClass;
  message: string;
}

export interface ApiEnvelope<T> {
  ok: boolean;
  ts: string;
  data: T | null;
  error: ApiError | null;
  warnings: string[];
}

// ---------------------------------------------------------------------------
// Modules & Updater Wire DTOs
// ---------------------------------------------------------------------------

export interface ModuleStatusView {
  slot: SlotKind;
  module_id: string;
  version: string;
  builtin: boolean;
  state: SlotLifecycleState;
  health: SlotHealth;
  inflight: number;
  capabilities: Capability[];
  last_switched_at: string | null;
}

export interface UpdateStatusView {
  current_version: string;
  latest_version: string | null;
  update_available: boolean;
  state: string;
  idle_gate_allowed: boolean;
  defer_reasons: string[];
  last_checked_at: string | null;
  backup_available: boolean;
}

// ---------------------------------------------------------------------------
// Page 1: Hub Snapshot DTOs
// ---------------------------------------------------------------------------

export interface AlertBannerItem {
  id: string;
  severity: Severity;
  source: string;
  title: string;
  detail: string;
  ts: string;
}

export interface PortalServiceView {
  id: string;
  name: string;
  group: string;
  url: string;
  fallback_url: string | null;
  access_badge: PortalAccessBadge;
  health: HealthStatus;
  latency_ms: number | null;
  issue_badge: string | null;
  endpoint_id: string | null;
}

export interface PortalGroupView {
  id: string;
  title: string;
  services: PortalServiceView[];
}

export interface HubSnapshot {
  version: string;
  generated_at: string;
  overall: Severity;
  active_streams: number;
  dropped_events: number;
  alerts: AlertBannerItem[];
  groups: PortalGroupView[];
  modules: ModuleStatusView[];
  update: UpdateStatusView;
}

// ---------------------------------------------------------------------------
// Page 2: Network & Mesh Snapshot DTOs
// ---------------------------------------------------------------------------

export interface DiskUsageView {
  mount: string;
  filesystem: string;
  total_gib: number;
  used_gib: number;
  avail_gib: number;
  used_pct: number;
  severity: Severity;
}

export interface ServiceUnitStatus {
  name: string;
  scope: string;
  active: boolean;
  state: string;
  memory_mib: number | null;
  latency_ms: number | null;
}

export interface NodeStatus {
  id: string;
  display_name: string;
  role: string;
  source: NodeSource;
  reachable: boolean;
  tailscale_ip: string | null;
  tailscale_relay: string | null;
  rtt_ms: number | null;
  cpu_cores: number | null;
  cpu_user_pct: number | null;
  cpu_system_pct: number | null;
  cpu_steal_pct: number | null;
  load_1m: number | null;
  mem_used_mib: number | null;
  mem_total_mib: number | null;
  uptime_secs: number | null;
  disks: DiskUsageView[];
  services: ServiceUnitStatus[];
  rss_kib: number | null;
  last_seen: string;
  error: string | null;
}

export interface IngressRouteView {
  id: string;
  public_host: string;
  path_prefix: string;
  exposure: ExposureKind;
  auth_mode: string;
  target: string;
  health: HealthStatus;
  latency_ms: number | null;
  track: string;
}

export interface TailscaleExposure {
  port: number;
  exposure: ExposureKind;
  protocol: string;
  target: string;
  dns_name: string | null;
  note: string;
}

export interface NetworkSnapshot {
  generated_at: string;
  tailscale_online: boolean;
  tailscale_self_ip: string | null;
  nodes: NodeStatus[];
  ingress_routes: IngressRouteView[];
  tailscale_exposures: TailscaleExposure[];
}

// ---------------------------------------------------------------------------
// Page 3: AI Connect & Control Plane DTOs
// ---------------------------------------------------------------------------

export interface AiPipeProfileView {
  id: string;
  path: string;
  upstream_id: string;
  auth_scheme: string;
  read_only: boolean;
  upstream_tool_count: number | null;
  exposed_tool_count: number;
  allow_tools: string[];
  deny_tools: string[];
  strip_headers: string[];
  inject_headers: Record<string, string>;
  max_response_bytes: number | null;
  health: HealthStatus;
}

export interface ModelContractView {
  alias: string;
  upstream_id: string;
  upstream_model: string;
  context_window: number;
  max_output_tokens: number | null;
  allowed_efforts: string[];
  denied_efforts: string[];
  rpm_limit: number | null;
  daily_budget_usd: number | null;
  enabled: boolean;
  phase_note: string;
}

export interface ControlPlanSummary {
  plan_id: string;
  created_at: string;
  status: string;
  summary: string;
  added_count: number;
  removed_count: number;
  changed_count: number;
  config_sha256: string;
}

export interface ClientSnippetBundle {
  client: string;
  label: string;
  transport: string;
  endpoint_url: string;
  snippet: string;
  notes: string[];
}

export interface AiConnectSnapshot {
  generated_at: string;
  mcp_profiles: AiPipeProfileView[];
  model_contracts: ModelContractView[];
  client_snippets: ClientSnippetBundle[];
  recent_plans: ControlPlanSummary[];
  control_mcp_path: string;
  can_rollback: boolean;
}

export interface ConfigDiffEntry {
  path: string;
  value: unknown;
}

export interface ConfigDiffChange {
  path: string;
  before: unknown;
  after: unknown;
}

export interface ConfigDiff {
  added: ConfigDiffEntry[];
  removed: ConfigDiffEntry[];
  changed: ConfigDiffChange[];
  valid: boolean;
  errors: string[];
  warnings: string[];
  old_sha256: string;
  new_sha256: string;
}

export interface PlanReceipt {
  plan_id: string;
  created_at: string;
  expires_at: string;
  diff: ConfigDiff;
  proposed_sha256: string;
}

export interface ApplyReceipt {
  plan_id: string;
  applied_at: string;
  backup_path: string | null;
  old_sha256: string;
  new_sha256: string;
  rolled_back_on_error: boolean;
}

export interface RollbackReceipt {
  rolled_back_at: string;
  restored_from: string;
  restored_sha256: string;
}

// ---------------------------------------------------------------------------
// Page 4: Unified Logs & Diagnostics DTOs
// ---------------------------------------------------------------------------

export interface LogEntry {
  id: number | null;
  ts: string;
  req_id: string | null;
  source: string;
  node_id: string | null;
  service: string | null;
  kind: StreamKind;
  severity: Severity;
  status: number | null;
  err_class: ErrorClass;
  ttft_ms: number | null;
  total_ms: number | null;
  bytes: number | null;
  message: string;
}

export interface LogQueryParams {
  source?: string;
  node_id?: string;
  service?: string;
  kind?: StreamKind;
  only_errors?: boolean;
  keyword?: string;
  since?: string;
  limit?: number;
}

export interface LogsResponse {
  generated_at: string;
  total_matched: number;
  truncated: boolean;
  available_sources: string[];
  entries: LogEntry[];
}

export interface DiagnosticBundle {
  generated_at: string;
  cardo_version: string;
  overall: Severity;
  active_streams: number;
  dropped_events: number;
  config_sha256: string;
  alerts: AlertBannerItem[];
  nodes: NodeStatus[];
  modules: ModuleStatusView[];
  recent_errors: LogEntry[];
  recent_pulses: StreamEvent[];
}
