//! `ControlMcpSlot` trait implementation: JSON-RPC 2.0 dispatch, L2 dry-run plan,
//! and L3 controlled apply/rollback lifecycle.

use super::{
    DefaultControlMcp, MAX_PROPOSED_YAML_BYTES, MAX_STORED_PLANS, MCP_PROTOCOL_VERSION, StoredPlan,
    load_persisted_plans, load_persisted_plans_async,
};
use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use cardo_core::CARDO_VERSION;
use cardo_core::config::{CardoConfig, diff_configs, list_config_backups};
use cardo_core::model::{ControlPlanSummary, ErrorClass};
use cardo_core::module::{
    ApplyReceipt, Capability, ControlMcpCall, ControlMcpResult, ControlMcpSlot, ModuleManifest,
    PlanReceipt, RollbackReceipt, RuntimeContext, SandboxGuard, SlotHealth,
};
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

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
