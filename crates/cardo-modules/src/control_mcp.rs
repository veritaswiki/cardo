//! 兑 (`ControlMcpSlot`) — Streamable HTTP JSON-RPC 2.0 server for `/cardo/mcp`
//! implementing strict 3-tier AI ops guardrails:
//! - L1 Read-Only: `cardo_status`, `cardo_routes_list`, `cardo_logs_query`,
//!   `cardo_diagnose_pulse`, `cardo_generate_client_config`, `cardo_modules_list`
//! - L2 Preview (Zero Mutation): `cardo_plan_config` (`{ proposed_yaml }`)
//! - L3 Controlled Apply & Rollback: `cardo_apply_plan` (`{ plan_id }`),
//!   `cardo_rollback` (with `0700` backup dir, `0600` timestamped YAML snapshots,
//!   and automatic backup retention pruning).

use crate::snippets::{AiPipeSnippetContext, generate_client_snippets};
use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use cardo_core::CARDO_VERSION;
use cardo_core::config::{
    CardoConfig, ConfigDiff, ControlMcpConfig, diff_configs, list_config_backups,
};
use cardo_core::crypto::{ensure_dir_0700, write_file_0600};
use cardo_core::model::{
    ControlPlanSummary, ErrorClass, LogQuery, Severity, StreamKind, matches_log_query,
};
use cardo_core::module::{
    ApplyReceipt, Capability, CapabilityGuard, ControlMcpCall, ControlMcpResult, ControlMcpSlot,
    ModuleManifest, PlanReceipt, RollbackReceipt, RuntimeContext, SandboxGuard, SlotHealth,
    VaultRefSlot,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use uuid::Uuid;

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_STORED_PLANS: usize = 64;
const MAX_PROPOSED_YAML_BYTES: usize = 512 * 1024;
const PLANS_STATE_FILENAME: &str = "control-plans.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
struct StoredPlan {
    plan_id: String,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    base_sha256: String,
    proposed_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proposed_config: Option<CardoConfig>,
    diff: ConfigDiff,
    status: String,
}

impl StoredPlan {
    fn to_summary(&self, now: DateTime<Utc>) -> ControlPlanSummary {
        let status = if self.status == "pending" && now > self.expires_at {
            "expired".to_string()
        } else {
            self.status.clone()
        };
        let summary = format!(
            "+{} -{} ~{} changes",
            self.diff.added.len(),
            self.diff.removed.len(),
            self.diff.changed.len()
        );
        ControlPlanSummary {
            plan_id: self.plan_id.clone(),
            created_at: self.created_at,
            status,
            summary,
            added_count: self.diff.added.len(),
            removed_count: self.diff.removed.len(),
            changed_count: self.diff.changed.len(),
            config_sha256: self.proposed_sha256.clone(),
        }
    }
}

/// Builtin 兑 (`ControlMcpSlot`) implementation.
pub struct DefaultControlMcp {
    manifest: ModuleManifest,
    guard: CapabilityGuard,
    config: ControlMcpConfig,
    data_dir: PathBuf,
    plans_path: PathBuf,
    vault: Arc<dyn VaultRefSlot>,
    plans: RwLock<BTreeMap<String, StoredPlan>>,
}

impl DefaultControlMcp {
    pub fn new(
        manifest: ModuleManifest,
        config: ControlMcpConfig,
        data_dir: PathBuf,
        vault: Arc<dyn VaultRefSlot>,
    ) -> Self {
        let guard = CapabilityGuard::from_manifest(&manifest);
        let plans_path = data_dir.join(PLANS_STATE_FILENAME);
        let initial_plans = load_persisted_plans(&plans_path);
        Self {
            manifest,
            guard,
            config,
            data_dir,
            plans_path,
            vault,
            plans: RwLock::new(initial_plans),
        }
    }

    fn persist_plans_locked(&self, map: &BTreeMap<String, StoredPlan>) -> Result<()> {
        ensure_dir_0700(&self.data_dir)?;
        let list: Vec<&StoredPlan> = map.values().collect();
        let bytes = serde_json::to_vec_pretty(&list).context("failed encoding control plans")?;
        write_file_0600(&self.plans_path, &bytes)
    }

    fn jsonrpc_ok(&self, id: Option<Value>, result: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "result": result,
        })
    }

    fn jsonrpc_tool_ok(&self, id: Option<Value>, mut structured: Value) -> Value {
        self.vault.redact_json(&mut structured);
        let text = serde_json::to_string_pretty(&structured).unwrap_or_else(|_| "{}".to_string());
        json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "result": {
                "content": [{ "type": "text", "text": text }],
                "structuredContent": structured,
                "isError": false,
            }
        })
    }

    fn jsonrpc_err(
        &self,
        id: Option<Value>,
        code: i64,
        err_class: ErrorClass,
        message: &str,
    ) -> Value {
        let clean_msg = self.vault.redact_text(message);
        json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "error": {
                "code": code,
                "message": clean_msg,
                "data": { "err_class": err_class }
            }
        })
    }

    fn tools_list_payload(&self) -> Value {
        json!({
            "tools": [
                {
                    "name": "cardo_status",
                    "description": "[L1 Read-Only] Return Cardo runtime status, active streams, config hash, and module health summary.",
                    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                },
                {
                    "name": "cardo_routes_list",
                    "description": "[L1 Read-Only] List declarative ingress routes, virtual MCP profiles, and logical model contracts.",
                    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                },
                {
                    "name": "cardo_logs_query",
                    "description": "[L1 Read-Only] Query redacted logs & gateway pulses from the current runtime snapshot.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "source": { "type": "string" },
                            "node_id": { "type": "string" },
                            "service": { "type": "string" },
                            "only_errors": { "type": "boolean" },
                            "keyword": { "type": "string" },
                            "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
                        }
                    }
                },
                {
                    "name": "cardo_diagnose_pulse",
                    "description": "[L1 Read-Only] Summarize recent gateway pulse error classes, latency outliers, and top fault causes.",
                    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                },
                {
                    "name": "cardo_generate_client_config",
                    "description": "[L1 Read-Only] Generate sanitized 30-second client setup snippets (Claude, Amp, Codex, Antigravity, Generic).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "client": { "type": "string" }
                        }
                    }
                },
                {
                    "name": "cardo_modules_list",
                    "description": "[L1 Read-Only] List all 8 Bagua capability slots, versions, lifecycle states, health, and granted capabilities.",
                    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                },
                {
                    "name": "cardo_plan_config",
                    "description": "[L2 Preview · Zero Mutation] Validate proposed YAML config, compute structural Diff, and issue a time-bounded plan_id.",
                    "inputSchema": {
                        "type": "object",
                        "required": ["proposed_yaml"],
                        "properties": {
                            "proposed_yaml": { "type": "string" }
                        }
                    }
                },
                {
                    "name": "cardo_apply_plan",
                    "description": "[L3 Controlled Apply] Verify plan_id & base config hash, create a 0600 backup snapshot, and atomically apply the planned config.",
                    "inputSchema": {
                        "type": "object",
                        "required": ["plan_id"],
                        "properties": {
                            "plan_id": { "type": "string" }
                        }
                    }
                },
                {
                    "name": "cardo_rollback",
                    "description": "[L3 Controlled Rollback] Restore the latest 0600 configuration backup snapshot.",
                    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                }
            ]
        })
    }

    fn handle_l1_status(&self, ctx: &RuntimeContext) -> Value {
        json!({
            "version": CARDO_VERSION,
            "config_sha256": ctx.config.canonical_sha256().unwrap_or_default(),
            "active_streams": ctx.active_streams,
            "dropped_events": ctx.dropped_events,
            "can_rollback": self.can_rollback(),
            "recent_plans": self.recent_plans(),
            "modules_count": ctx.modules.len(),
            "hub_overall": ctx.hub_snapshot.as_ref().map(|h| h.overall).unwrap_or(Severity::Ok),
            "nodes_count": ctx.network_snapshot.as_ref().map(|n| n.nodes.len()).unwrap_or(1),
        })
    }

    fn handle_l1_routes_list(&self, ctx: &RuntimeContext) -> Value {
        let ingress_routes = ctx
            .network_snapshot
            .as_ref()
            .map(|n| serde_json::to_value(&n.ingress_routes).unwrap_or(Value::Null))
            .unwrap_or_else(|| {
                serde_json::to_value(&ctx.config.ingress.routes).unwrap_or(Value::Null)
            });
        json!({
            "primary_domain": ctx.config.ingress.primary_domain,
            "dual_track_domains": ctx.config.ingress.dual_track_domains,
            "ingress_routes": ingress_routes,
            "mcp_profiles": ctx.config.ai_pipe.mcp_profiles,
            "model_aliases": ctx.config.ai_pipe.model_aliases,
        })
    }

    fn handle_l1_logs_query(&self, args: &Value, ctx: &RuntimeContext) -> Value {
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(100)
            .clamp(1, 500) as usize;
        let query = LogQuery {
            source: args
                .get("source")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            node_id: args
                .get("node_id")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            service: args
                .get("service")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            kind: args
                .get("kind")
                .and_then(Value::as_str)
                .and_then(|s| s.trim().parse::<StreamKind>().ok()),
            only_errors: args
                .get("only_errors")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            keyword: args
                .get("keyword")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            since: args
                .get("since")
                .and_then(Value::as_str)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc)),
            limit,
            workspace_id: None,
        };

        let mut filtered: Vec<Value> = ctx
            .recent_logs
            .iter()
            .filter(|e| matches_log_query(e, &query))
            .take(limit)
            .map(|e| serde_json::to_value(e).unwrap_or(Value::Null))
            .collect();

        for item in &mut filtered {
            self.vault.redact_json(item);
        }

        json!({
            "matched": filtered.len(),
            "entries": filtered,
        })
    }

    fn handle_l1_diagnose_pulse(&self, ctx: &RuntimeContext) -> Value {
        let mut by_err_class: BTreeMap<String, usize> = BTreeMap::new();
        let mut error_pulses = Vec::new();
        let mut max_total_ms = 0u64;

        for p in &ctx.recent_pulses {
            if let Some(ms) = p.total_ms {
                max_total_ms = max_total_ms.max(ms);
            }
            let key = p.err_class.as_str().to_string();
            *by_err_class.entry(key).or_insert(0) += 1;
            if p.err_class != ErrorClass::None || p.status.is_some_and(|s| s >= 400) {
                let mut ev = p.clone();
                ev.redacted_summary = self.vault.redact_text(&ev.redacted_summary);
                error_pulses.push(ev);
            }
        }

        json!({
            "total_pulses": ctx.recent_pulses.len(),
            "error_pulse_count": error_pulses.len(),
            "max_total_ms": max_total_ms,
            "by_err_class": by_err_class,
            "recent_error_pulses": error_pulses.into_iter().take(25).collect::<Vec<_>>(),
        })
    }

    fn handle_l1_generate_client_config(&self, args: &Value, ctx: &RuntimeContext) -> Value {
        let filter = args.get("client").and_then(Value::as_str);
        let snippets = if filter.is_none()
            && let Some(ref snap) = ctx.ai_connect_snapshot
            && !snap.client_snippets.is_empty()
        {
            snap.client_snippets.clone()
        } else {
            let snippet_ctx = AiPipeSnippetContext::from_config(&ctx.config);
            generate_client_snippets(&ctx.config.ai_pipe, &snippet_ctx, filter)
        };
        json!({
            "control_mcp_path": ctx.config.control_mcp.path,
            "snippets": snippets,
        })
    }
}

fn parse_persisted_plans(raw: &str) -> BTreeMap<String, StoredPlan> {
    let Ok(list) = serde_json::from_str::<Vec<StoredPlan>>(raw) else {
        return BTreeMap::new();
    };
    let mut map = BTreeMap::new();
    for plan in list {
        map.insert(plan.plan_id.clone(), plan);
    }
    map
}

fn load_persisted_plans(path: &Path) -> BTreeMap<String, StoredPlan> {
    let raw = std::fs::read_to_string(path); // ASYNC-SYNC-OK: sync constructor/finalize_plan
    let Ok(raw) = raw else {
        return BTreeMap::new();
    };
    parse_persisted_plans(&raw)
}

async fn load_persisted_plans_async(path: &Path) -> BTreeMap<String, StoredPlan> {
    let Ok(raw) = tokio::fs::read_to_string(path).await else {
        return BTreeMap::new();
    };
    parse_persisted_plans(&raw)
}

#[async_trait]
impl ControlMcpSlot for DefaultControlMcp {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn health(&self) -> SlotHealth {
        if self.guard.check_capability(Capability::ReadConfig).is_err() {
            return SlotHealth::Degraded {
                reason: "missing ReadConfig capability".to_string(),
            };
        }
        SlotHealth::Healthy
    }

    async fn handle_call(
        &self,
        call: &ControlMcpCall,
        ctx: &RuntimeContext,
    ) -> Result<ControlMcpResult> {
        let id = call.jsonrpc_id.clone();
        match call.method.as_str() {
            "initialize" => Ok(ControlMcpResult {
                ok: true,
                payload: self.jsonrpc_ok(
                    id,
                    json!({
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {
                            "tools": { "listChanged": false }
                        },
                        "serverInfo": {
                            "name": "cardo-control-mcp",
                            "version": CARDO_VERSION
                        }
                    }),
                ),
                err_class: ErrorClass::None,
                mutated_config: None,
            }),
            "notifications/initialized" | "ping" => Ok(ControlMcpResult {
                ok: true,
                payload: self.jsonrpc_ok(id, json!({})),
                err_class: ErrorClass::None,
                mutated_config: None,
            }),
            "tools/list" => Ok(ControlMcpResult {
                ok: true,
                payload: self.jsonrpc_ok(id, self.tools_list_payload()),
                err_class: ErrorClass::None,
                mutated_config: None,
            }),
            "tools/call" => {
                let tool = call
                    .tool_name
                    .as_deref()
                    .or_else(|| call.arguments.get("name").and_then(Value::as_str))
                    .unwrap_or("");
                let args = &call.arguments;

                match tool {
                    // --- L1 Read-Only ---
                    "cardo_status" => Ok(ControlMcpResult {
                        ok: true,
                        payload: self.jsonrpc_tool_ok(id, self.handle_l1_status(ctx)),
                        err_class: ErrorClass::None,
                        mutated_config: None,
                    }),
                    "cardo_routes_list" => Ok(ControlMcpResult {
                        ok: true,
                        payload: self.jsonrpc_tool_ok(id, self.handle_l1_routes_list(ctx)),
                        err_class: ErrorClass::None,
                        mutated_config: None,
                    }),
                    "cardo_logs_query" => Ok(ControlMcpResult {
                        ok: true,
                        payload: self.jsonrpc_tool_ok(id, self.handle_l1_logs_query(args, ctx)),
                        err_class: ErrorClass::None,
                        mutated_config: None,
                    }),
                    "cardo_diagnose_pulse" => Ok(ControlMcpResult {
                        ok: true,
                        payload: self.jsonrpc_tool_ok(id, self.handle_l1_diagnose_pulse(ctx)),
                        err_class: ErrorClass::None,
                        mutated_config: None,
                    }),
                    "cardo_generate_client_config" => Ok(ControlMcpResult {
                        ok: true,
                        payload: self
                            .jsonrpc_tool_ok(id, self.handle_l1_generate_client_config(args, ctx)),
                        err_class: ErrorClass::None,
                        mutated_config: None,
                    }),
                    "cardo_modules_list" => Ok(ControlMcpResult {
                        ok: true,
                        payload: self.jsonrpc_tool_ok(
                            id,
                            json!({
                                "modules": ctx.modules,
                                "count": ctx.modules.len(),
                            }),
                        ),
                        err_class: ErrorClass::None,
                        mutated_config: None,
                    }),

                    // --- L2 Preview (Zero Mutation) ---
                    "cardo_plan_config" => {
                        let Some(yaml) = args
                            .get("proposed_yaml")
                            .or_else(|| args.get("yaml"))
                            .and_then(Value::as_str)
                        else {
                            return Ok(ControlMcpResult {
                                ok: false,
                                payload: self.jsonrpc_err(
                                    id,
                                    -32602,
                                    ErrorClass::ConfigInvalid,
                                    "missing required string argument 'proposed_yaml'",
                                ),
                                err_class: ErrorClass::ConfigInvalid,
                                mutated_config: None,
                            });
                        };

                        match self.plan_config(&ctx.config, yaml).await {
                            Ok(receipt) => Ok(ControlMcpResult {
                                ok: true,
                                payload: self.jsonrpc_tool_ok(
                                    id,
                                    serde_json::to_value(&receipt).unwrap_or(Value::Null),
                                ),
                                err_class: ErrorClass::None,
                                mutated_config: None,
                            }),
                            Err(err) => Ok(ControlMcpResult {
                                ok: false,
                                payload: self.jsonrpc_err(
                                    id,
                                    -32002,
                                    ErrorClass::ConfigInvalid,
                                    &err.to_string(),
                                ),
                                err_class: ErrorClass::ConfigInvalid,
                                mutated_config: None,
                            }),
                        }
                    }

                    // --- L3 Controlled Apply ---
                    "cardo_apply_plan" => {
                        if !self.config.allow_apply {
                            return Ok(ControlMcpResult {
                                ok: false,
                                payload: self.jsonrpc_err(
                                    id,
                                    -32003,
                                    ErrorClass::PolicyBlocked,
                                    "cardo_apply_plan is disabled by control_mcp.allow_apply=false",
                                ),
                                err_class: ErrorClass::PolicyBlocked,
                                mutated_config: None,
                            });
                        }
                        let Some(plan_id) = args.get("plan_id").and_then(Value::as_str) else {
                            return Ok(ControlMcpResult {
                                ok: false,
                                payload: self.jsonrpc_err(
                                    id,
                                    -32602,
                                    ErrorClass::ConfigInvalid,
                                    "missing required string argument 'plan_id'",
                                ),
                                err_class: ErrorClass::ConfigInvalid,
                                mutated_config: None,
                            });
                        };

                        match self.apply_plan(plan_id, &ctx.config).await {
                            Ok((receipt, new_cfg)) => Ok(ControlMcpResult {
                                ok: true,
                                payload: self.jsonrpc_tool_ok(
                                    id,
                                    serde_json::to_value(&receipt).unwrap_or(Value::Null),
                                ),
                                err_class: ErrorClass::None,
                                mutated_config: Some(new_cfg),
                            }),
                            Err(err) => Ok(ControlMcpResult {
                                ok: false,
                                payload: self.jsonrpc_err(
                                    id,
                                    -32002,
                                    ErrorClass::ConfigInvalid,
                                    &err.to_string(),
                                ),
                                err_class: ErrorClass::ConfigInvalid,
                                mutated_config: None,
                            }),
                        }
                    }

                    // --- L3 Controlled Rollback ---
                    "cardo_rollback" => {
                        if !self.config.allow_apply {
                            return Ok(ControlMcpResult {
                                ok: false,
                                payload: self.jsonrpc_err(
                                    id,
                                    -32003,
                                    ErrorClass::PolicyBlocked,
                                    "cardo_rollback is disabled by control_mcp.allow_apply=false",
                                ),
                                err_class: ErrorClass::PolicyBlocked,
                                mutated_config: None,
                            });
                        }
                        match self.rollback().await {
                            Ok((receipt, prev_cfg)) => Ok(ControlMcpResult {
                                ok: true,
                                payload: self.jsonrpc_tool_ok(
                                    id,
                                    serde_json::to_value(&receipt).unwrap_or(Value::Null),
                                ),
                                err_class: ErrorClass::None,
                                mutated_config: Some(prev_cfg),
                            }),
                            Err(err) => Ok(ControlMcpResult {
                                ok: false,
                                payload: self.jsonrpc_err(
                                    id,
                                    -32002,
                                    ErrorClass::Internal,
                                    &err.to_string(),
                                ),
                                err_class: ErrorClass::Internal,
                                mutated_config: None,
                            }),
                        }
                    }

                    other => Ok(ControlMcpResult {
                        ok: false,
                        payload: self.jsonrpc_err(
                            id,
                            -32601,
                            ErrorClass::PolicyBlocked,
                            &format!("unknown Control MCP tool '{other}'"),
                        ),
                        err_class: ErrorClass::PolicyBlocked,
                        mutated_config: None,
                    }),
                }
            }
            other => Ok(ControlMcpResult {
                ok: false,
                payload: self.jsonrpc_err(
                    id,
                    -32601,
                    ErrorClass::PolicyBlocked,
                    &format!("unsupported JSON-RPC method '{other}'"),
                ),
                err_class: ErrorClass::PolicyBlocked,
                mutated_config: None,
            }),
        }
    }

    async fn plan_config(&self, current: &CardoConfig, proposed_yaml: &str) -> Result<PlanReceipt> {
        self.guard
            .check_capability(Capability::ProposeConfig)
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        if proposed_yaml.trim().is_empty() {
            bail!("proposed_yaml must not be empty");
        }
        if proposed_yaml.len() > MAX_PROPOSED_YAML_BYTES {
            bail!(
                "proposed_yaml exceeds maximum allowed size ({} > {} bytes)",
                proposed_yaml.len(),
                MAX_PROPOSED_YAML_BYTES
            );
        }

        let proposed = CardoConfig::load_from_yaml_str(proposed_yaml)
            .map_err(|e| anyhow::anyhow!("{}", self.vault.redact_text(&e.to_string())))?;

        let diff = diff_configs(current, &proposed);
        if !diff.valid {
            bail!(
                "proposed configuration failed validation: {}",
                diff.errors.join("; ")
            );
        }

        let base_sha256 = current.canonical_sha256()?;
        let proposed_sha256 = proposed.canonical_sha256()?;
        let now = Utc::now();
        let ttl = self.config.plan_ttl_secs.max(30) as i64;
        let expires_at = now + Duration::seconds(ttl);
        let raw_uuid = Uuid::new_v4().simple().to_string();
        let plan_id = format!("plan_{}", raw_uuid.get(..12).unwrap_or(&raw_uuid));

        let stored = StoredPlan {
            plan_id: plan_id.clone(),
            created_at: now,
            expires_at,
            base_sha256,
            proposed_sha256: proposed_sha256.clone(),
            proposed_config: Some(proposed),
            diff: diff.clone(),
            status: "pending".to_string(),
        };

        let disk_plans = load_persisted_plans_async(&self.plans_path).await;
        {
            let mut map = self
                .plans
                .write()
                .map_err(|_| anyhow::anyhow!("control_mcp plans lock poisoned"))?;
            for (k, v) in disk_plans {
                map.entry(k).or_insert(v);
            }
            while map.len() >= MAX_STORED_PLANS {
                let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, p)| p.created_at)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                map.remove(&oldest_key);
            }
            map.insert(plan_id.clone(), stored);
            self.persist_plans_locked(&map)?;
        }

        Ok(PlanReceipt {
            plan_id,
            created_at: now,
            expires_at,
            diff,
            proposed_sha256,
        })
    }

    async fn apply_plan(
        &self,
        plan_id: &str,
        current: &CardoConfig,
    ) -> Result<(ApplyReceipt, CardoConfig)> {
        self.guard
            .check_capability(Capability::ApplyConfig)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if !self.config.allow_apply {
            bail!("apply_plan is disabled by control_mcp.allow_apply=false");
        }
        let plan_id = plan_id.trim();
        if plan_id.is_empty() {
            bail!("plan_id must not be empty");
        }

        let current_sha = current.canonical_sha256()?;
        let now = Utc::now();

        let (proposed_config, proposed_sha) = {
            let map = self
                .plans
                .read()
                .map_err(|_| anyhow::anyhow!("control_mcp plans lock poisoned"))?;
            let plan = map
                .get(plan_id)
                .ok_or_else(|| anyhow::anyhow!("unknown plan_id '{plan_id}'"))?;
            if plan.status != "pending" {
                bail!("plan '{plan_id}' is not pending (status={})", plan.status);
            }
            if now > plan.expires_at {
                bail!("plan '{plan_id}' has expired");
            }
            if plan.base_sha256 != current_sha {
                bail!(
                    "configuration drifted since plan '{plan_id}' was created (expected base_sha256={}, current={})",
                    plan.base_sha256,
                    current_sha
                );
            }
            let proposed = plan
                .proposed_config
                .clone()
                .ok_or_else(|| anyhow::anyhow!("plan '{plan_id}' payload already finalized"))?;
            proposed.validate()?;
            let actual_sha = proposed.canonical_sha256()?;
            if actual_sha != plan.proposed_sha256 {
                bail!(
                    "plan '{plan_id}' integrity check failed (expected proposed_sha256={}, actual={actual_sha})",
                    plan.proposed_sha256
                );
            }
            (proposed, actual_sha)
        };

        // Single-owner commit invariant: backup writing, atomic swap, and plan
        // finalization happen ONLY inside `KernelState::apply_new_config` AFTER
        // the 8-slot self-check passes.
        let receipt = ApplyReceipt {
            plan_id: plan_id.to_string(),
            applied_at: now,
            backup_path: None,
            old_sha256: current_sha,
            new_sha256: proposed_sha,
            rolled_back_on_error: false,
        };
        Ok((receipt, proposed_config))
    }

    async fn rollback(&self) -> Result<(RollbackReceipt, CardoConfig)> {
        self.guard
            .check_capability(Capability::ApplyConfig)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if !self.config.allow_apply {
            bail!("rollback is disabled by control_mcp.allow_apply=false");
        }

        let backups = list_config_backups(&self.data_dir);
        let latest = backups
            .last()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no configuration backup snapshot available"))?;

        let raw = tokio::fs::read_to_string(&latest)
            .await
            .with_context(|| "failed reading configuration backup snapshot")?;
        let restored_cfg = CardoConfig::load_from_yaml_str(&raw)
            .with_context(|| "backup configuration snapshot failed validation")?;
        let restored_sha256 = restored_cfg.canonical_sha256()?;

        // Backup archival (`.yaml.restored`) happens inside `KernelState::rollback_config`
        // ONLY after 8-slot self-check passes so failed rollbacks never consume snapshots.
        let receipt = RollbackReceipt {
            rolled_back_at: Utc::now(),
            restored_from: latest
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("backup.yaml")
                .to_string(),
            restored_sha256,
        };
        Ok((receipt, restored_cfg))
    }

    fn finalize_plan(&self, plan_id: &str, applied: bool) -> Result<()> {
        let mut map = self
            .plans
            .write()
            .map_err(|_| anyhow::anyhow!("control_mcp plans lock poisoned"))?;
        // Merge any plans persisted concurrently by an outgoing RuntimeState before
        // updating `plan_id` so hot-reload finalization never clobbers concurrent plans.
        for (k, v) in load_persisted_plans(&self.plans_path) {
            map.entry(k).or_insert(v);
        }
        while map.len() > MAX_STORED_PLANS {
            let Some(oldest_key) = map
                .iter()
                .filter(|(k, _)| k.as_str() != plan_id)
                .min_by_key(|(_, p)| p.created_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            map.remove(&oldest_key);
        }
        if let Some(plan) = map.get_mut(plan_id) {
            plan.status = if applied {
                "applied".to_string()
            } else {
                "failed".to_string()
            };
            plan.proposed_config = None;
            self.persist_plans_locked(&map)?;
        }
        Ok(())
    }

    fn recent_plans(&self) -> Vec<ControlPlanSummary> {
        let now = Utc::now();
        let mut list: Vec<ControlPlanSummary> = self
            .plans
            .read()
            .map(|map| map.values().map(|p| p.to_summary(now)).collect())
            .unwrap_or_default();
        list.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        list
    }

    fn can_rollback(&self) -> bool {
        self.config.allow_apply && !list_config_backups(&self.data_dir).is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault_ref::DefaultVaultRef;
    use cardo_core::config::{SecretRef, VaultConfig};
    use cardo_core::crypto::{sha256_hex, verify_mode_0600};
    use cardo_core::module::{AuthPrincipal, AuthScheme, SlotKind};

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
            CardoConfig::load_from_yaml_str(include_str!("../../../cardo.example.yaml")).unwrap();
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
            CardoConfig::load_from_yaml_str(include_str!("../../../cardo.example.yaml")).unwrap();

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
}
