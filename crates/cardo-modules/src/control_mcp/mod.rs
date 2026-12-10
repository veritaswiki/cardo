use crate::snippets::{AiPipeSnippetContext, generate_client_snippets};
use anyhow::{Context, Result, bail};
use cardo_core::CARDO_VERSION;
use cardo_core::config::{CardoConfig, ConfigDiff, ControlMcpConfig};
use cardo_core::crypto::{ensure_dir_0700, sha256_hex, write_file_0600};
use cardo_core::model::{
    ControlPlanSummary, ErrorClass, LogQuery, Severity, StreamKind, matches_log_query,
};
use cardo_core::module::{
    CapabilityGuard, ControlMcpSlot, ModuleManifest, RuntimeContext, VaultRefSlot,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tokio::io::AsyncReadExt;

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
pub const CONTROL_MCP_TOOL_COUNT: usize = 9;
const MAX_STORED_PLANS: usize = 64;
const MAX_PROPOSED_YAML_BYTES: usize = 512 * 1024;
const MAX_CONTROL_MCP_FILE_BYTES: u64 = 2 * 1024 * 1024;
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
        control_mcp_tools_manifest()
    }

    fn handle_l1_status(&self, ctx: &RuntimeContext) -> Value {
        json!({
            "version": CARDO_VERSION,
            "config_sha256": ctx.config.canonical_sha256().unwrap_or_default(),
            "tools_manifest_sha256": control_mcp_manifest_sha256(),
            "tools_count": CONTROL_MCP_TOOL_COUNT,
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

fn read_regular_text_bounded_sync(path: &Path, max_bytes: u64) -> Result<String> {
    let link_meta = std::fs::symlink_metadata(path); // ASYNC-SYNC-OK: sync constructor/finalize_plan
    let link_meta = link_meta.with_context(|| format!("failed stating file {}", path.display()))?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        bail!("refusing non-regular or symlink file: {}", path.display());
    }
    let file = std::fs::File::open(path); // ASYNC-SYNC-OK: sync constructor/finalize_plan
    let file = file.with_context(|| format!("failed opening file {}", path.display()))?;
    let opened_meta = file
        .metadata()
        .with_context(|| format!("failed reading metadata for {}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        bail!("refusing non-regular opened file: {}", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if link_meta.dev() != opened_meta.dev() || link_meta.ino() != opened_meta.ino() {
            bail!(
                "file identity changed during open (TOCTOU detected): {}",
                path.display()
            );
        }
    }
    let mut buf = Vec::new();
    std::io::Read::take(file, max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("failed reading file {}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        bail!(
            "file exceeds maximum allowed size ({} bytes): {}",
            max_bytes,
            path.display()
        );
    }
    String::from_utf8(buf).with_context(|| format!("file is not valid UTF-8: {}", path.display()))
}

pub(super) async fn read_regular_text_bounded_async(path: &Path, max_bytes: u64) -> Result<String> {
    let link_meta = tokio::fs::symlink_metadata(path)
        .await
        .with_context(|| format!("failed stating file {}", path.display()))?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        bail!("refusing non-regular or symlink file: {}", path.display());
    }
    let file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("failed opening file {}", path.display()))?;
    let opened_meta = file
        .metadata()
        .await
        .with_context(|| format!("failed reading metadata for {}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        bail!("refusing non-regular opened file: {}", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if link_meta.dev() != opened_meta.dev() || link_meta.ino() != opened_meta.ino() {
            bail!(
                "file identity changed during open (TOCTOU detected): {}",
                path.display()
            );
        }
    }
    let mut buf = Vec::new();
    tokio::io::AsyncReadExt::take(file, max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .await
        .with_context(|| format!("failed reading file {}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        bail!(
            "file exceeds maximum allowed size ({} bytes): {}",
            max_bytes,
            path.display()
        );
    }
    String::from_utf8(buf).with_context(|| format!("file is not valid UTF-8: {}", path.display()))
}

fn load_persisted_plans(path: &Path) -> BTreeMap<String, StoredPlan> {
    let Ok(raw) = read_regular_text_bounded_sync(path, MAX_CONTROL_MCP_FILE_BYTES) else {
        return BTreeMap::new();
    };
    parse_persisted_plans(&raw)
}

async fn load_persisted_plans_async(path: &Path) -> BTreeMap<String, StoredPlan> {
    let Ok(raw) = read_regular_text_bounded_async(path, MAX_CONTROL_MCP_FILE_BYTES).await else {
        return BTreeMap::new();
    };
    parse_persisted_plans(&raw)
}

pub fn control_mcp_tools_manifest() -> Value {
    json!({
        "tools": [
            {
                "name": "cardo_status",
                "description": "[L1 Read-Only] Return Cardo runtime status, active streams, config hash, and module health summary.",
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "cardo_routes_list",
                "description": "[L1 Read-Only] List declarative ingress routes, virtual MCP profiles, and logical model contracts.",
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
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
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "cardo_diagnose_pulse",
                "description": "[L1 Read-Only] Summarize recent gateway pulse error classes, latency outliers, and top fault causes.",
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "cardo_generate_client_config",
                "description": "[L1 Read-Only] Generate sanitized 30-second client setup snippets (Claude, Amp, Codex, Antigravity, Generic).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "client": { "type": "string" }
                    }
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "cardo_modules_list",
                "description": "[L1 Read-Only] List all 8 Bagua capability slots, versions, lifecycle states, health, and granted capabilities.",
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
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
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": false,
                    "openWorldHint": false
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
                },
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": true,
                    "idempotentHint": false,
                    "openWorldHint": false
                }
            },
            {
                "name": "cardo_rollback",
                "description": "[L3 Controlled Rollback] Restore the latest 0600 configuration backup snapshot.",
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": true,
                    "idempotentHint": false,
                    "openWorldHint": false
                }
            }
        ]
    })
}

pub fn control_mcp_manifest_sha256() -> String {
    let bytes = serde_json::to_vec(&control_mcp_tools_manifest()).unwrap_or_default();
    sha256_hex(&bytes)
}

mod slot;
#[cfg(test)]
mod tests;
