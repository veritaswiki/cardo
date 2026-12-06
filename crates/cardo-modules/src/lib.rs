//! `cardo-modules` — Dual-slot hot-swappable `ModuleRegistry`, default Deny-All
//! capability sandbox guard, and production Bagua 8-slot implementations for
//! Cardo v0.1.0.
//!
//! Preserves the frozen Wave 1 public facade (`SlotEntry`, `InflightGuard`,
//! `DualSlot`, `ModuleRegistry`, `CardoModules`, `build_default_modules`) so
//! `cardo-kernel` links seamlessly with zero API drift.

pub mod ai_pipe;
pub mod control_mcp;
pub mod identity;
pub mod ingress;
pub mod ledger;
pub mod mesh;
pub mod portal;
pub mod registry;
pub mod sandbox;
pub mod snippets;
pub mod spi;
pub mod vault_ref;

pub use crate::ai_pipe::DefaultAiPipe;
pub use crate::control_mcp::DefaultControlMcp;
pub use crate::identity::DefaultIdentity;
pub use crate::ingress::DefaultIngress;
pub use crate::ledger::DefaultLedger;
pub use crate::mesh::DefaultMesh;
pub use crate::portal::DefaultPortal;
pub use crate::registry::{
    CardoModules, DualSlot, InflightGuard, ModuleRegistry, SlotEntry, VaultRefHandle,
};
pub use crate::snippets::{AiPipeSnippetContext, generate_client_snippets};
pub use crate::vault_ref::DefaultVaultRef;

use anyhow::Result;
use cardo_core::CARDO_VERSION;
use cardo_core::config::CardoConfig;
use cardo_core::crypto::sha256_hex;
use cardo_core::module::{Capability, ModuleManifest, SlotKind, VaultRefSlot};
use std::path::PathBuf;
use std::sync::Arc;

/// Builds the production 8-slot Bagua module registry for `config` and `data_dir`.
///
/// Lazy disk invariant: this constructor performs zero writes to `data_dir`;
/// state files and `0600` backups are created only when mutating operations run.
pub fn build_default_modules(config: &CardoConfig, data_dir: PathBuf) -> Result<CardoModules> {
    let id_manifest = builtin_manifest(
        "cardo.builtin.identity",
        SlotKind::Identity,
        vec![
            Capability::ReadConfig,
            Capability::ReadSecretsRef,
            Capability::NetworkProbe,
        ],
        "Builtin Identity federation slot (OAuth 2.1, Amp RS256 JWT/JWKS, Static Bearer, Admin)",
    );
    let vault_manifest = builtin_manifest(
        "cardo.builtin.vault_ref",
        SlotKind::VaultRef,
        vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        "Builtin VaultRef 0600 secret-reference and redaction slot",
    );
    let ingress_manifest = builtin_manifest(
        "cardo.builtin.ingress",
        SlotKind::Ingress,
        vec![Capability::ReadConfig, Capability::NetworkProbe],
        "Builtin Ingress dual-track route & health reconciliation slot",
    );
    let mesh_manifest = builtin_manifest(
        "cardo.builtin.mesh",
        SlotKind::Mesh,
        vec![
            Capability::ReadConfig,
            Capability::ReadTelemetry,
            Capability::ReadTailscale,
        ],
        "Builtin Mesh Tailscale exposure & host/probe telemetry slot",
    );
    let ai_pipe_manifest = builtin_manifest(
        "cardo.builtin.ai_pipe",
        SlotKind::AiPipe,
        vec![
            Capability::ReadConfig,
            Capability::ReadSecretsRef,
            Capability::InspectTraffic,
            Capability::ModifyHeaders,
            Capability::EnforceToolPolicy,
            Capability::RouteModels,
        ],
        "Builtin AiPipe virtual MCP tool-pruning, header-cleaning, and model contract slot",
    );
    let portal_manifest = builtin_manifest(
        "cardo.builtin.portal",
        SlotKind::Portal,
        vec![Capability::ReadConfig, Capability::NetworkProbe],
        "Builtin Portal unified desktop directory & optimal-access slot",
    );
    let ledger_manifest = builtin_manifest(
        "cardo.builtin.ledger",
        SlotKind::Ledger,
        vec![
            Capability::ReadConfig,
            Capability::ReadLogs,
            Capability::WriteLogs,
        ],
        "Builtin Ledger unified redacted log, probe-stream & diagnostics slot",
    );
    let control_manifest = builtin_manifest(
        "cardo.builtin.control_mcp",
        SlotKind::ControlMcp,
        vec![
            Capability::ReadConfig,
            Capability::ProposeConfig,
            Capability::ApplyConfig,
            Capability::ReadLogs,
        ],
        "Builtin ControlMcp 3-tier AI ops slot (L1 read / L2 plan / L3 apply & rollback)",
    );

    let vault_impl: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
        vault_manifest.clone(),
        config.vault.clone(),
    ));
    let vault_slot = Arc::new(DualSlot::new(
        SlotKind::VaultRef,
        vault_impl,
        vault_manifest,
    ));
    let vault_live: Arc<dyn VaultRefSlot> = Arc::new(VaultRefHandle::new(Arc::clone(&vault_slot)));

    let identity_impl = Arc::new(DefaultIdentity::new(
        id_manifest.clone(),
        config.identity.clone(),
        config.ai_pipe.mcp_profiles.clone(),
        data_dir.clone(),
        Arc::clone(&vault_live),
    ));
    let ingress_impl = Arc::new(DefaultIngress::new(
        ingress_manifest.clone(),
        config.ingress.clone(),
    ));
    let mesh_impl = Arc::new(DefaultMesh::new(mesh_manifest.clone(), config.mesh.clone()));
    let ai_pipe_impl = Arc::new(DefaultAiPipe::new(
        ai_pipe_manifest.clone(),
        config.ai_pipe.clone(),
        AiPipeSnippetContext::from_config(config),
        Arc::clone(&vault_live),
    ));
    let portal_impl = Arc::new(DefaultPortal::new(
        portal_manifest.clone(),
        config.portal.clone(),
    ));
    let ledger_impl = Arc::new(DefaultLedger::new(
        ledger_manifest.clone(),
        config.ledger.clone(),
        data_dir.clone(),
        config.mesh.node_id.clone(),
        Arc::clone(&vault_live),
    ));
    let control_impl = Arc::new(DefaultControlMcp::new(
        control_manifest.clone(),
        config.control_mcp.clone(),
        data_dir,
        Arc::clone(&vault_live),
    ));

    let registry = ModuleRegistry {
        identity: DualSlot::new(SlotKind::Identity, identity_impl, id_manifest),
        vault_ref: vault_slot,
        ingress: DualSlot::new(SlotKind::Ingress, ingress_impl, ingress_manifest),
        mesh: DualSlot::new(SlotKind::Mesh, mesh_impl, mesh_manifest),
        ai_pipe: DualSlot::new(SlotKind::AiPipe, ai_pipe_impl, ai_pipe_manifest),
        portal: DualSlot::new(SlotKind::Portal, portal_impl, portal_manifest),
        ledger: DualSlot::new(SlotKind::Ledger, ledger_impl, ledger_manifest),
        control_mcp: DualSlot::new(SlotKind::ControlMcp, control_impl, control_manifest),
    };

    Ok(CardoModules::new(registry))
}

fn builtin_manifest(
    id: &str,
    slot: SlotKind,
    capabilities: Vec<Capability>,
    description: &str,
) -> ModuleManifest {
    ModuleManifest {
        id: id.to_string(),
        version: CARDO_VERSION.to_string(),
        slot,
        sha256: sha256_hex(format!("{id}:{CARDO_VERSION}").as_bytes()),
        ed25519_sig: String::new(),
        capabilities,
        description: description.to_string(),
        builtin: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardo_core::crypto::generate_ed25519_keypair;
    use cardo_core::model::{ErrorClass, LogQuery, Severity, StreamEvent, StreamKind};
    use cardo_core::module::{
        AuthPrincipal, AuthScheme, ControlMcpCall, McpInspectDecision, RuntimeContext,
        sign_manifest_hex,
    };
    use chrono::Utc;
    use std::collections::BTreeMap;

    #[test]
    fn default_modules_expose_all_eight_bagua_slots_and_verified_hot_swap() {
        let cfg =
            CardoConfig::load_from_yaml_str(include_str!("../../../cardo.example.yaml")).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mods = build_default_modules(&cfg, dir.path().to_path_buf()).unwrap();
        let views = mods.status_views();
        assert_eq!(views.len(), 8);
        assert!(views.iter().all(|v| v.health.is_healthy()));

        assert_eq!(mods.registry().identity.inflight_count(), 0);
        {
            let _guard = mods.identity();
            assert_eq!(mods.registry().identity.inflight_count(), 1);
        }
        assert_eq!(mods.registry().identity.inflight_count(), 0);

        // Verify signed stage_verified -> commit_staged -> rollback flow
        let (sk, pk_hex) = generate_ed25519_keypair();
        let mut next_manifest = mods.registry().portal.active_manifest();
        next_manifest.version = "0.2.0".to_string();
        next_manifest.builtin = false;
        next_manifest.ed25519_sig = sign_manifest_hex(&sk, &next_manifest);

        let next_impl = Arc::new(DefaultPortal::new(
            next_manifest.clone(),
            cfg.portal.clone(),
        ));
        mods.registry()
            .portal
            .stage_verified(&pk_hex, next_impl, next_manifest)
            .unwrap();
        let old = mods.registry().portal.commit_staged().unwrap();
        assert_eq!(old.manifest.version, CARDO_VERSION);
        assert_eq!(mods.registry().portal.active_manifest().version, "0.2.0");
        mods.registry().portal.rollback().unwrap();
        assert_eq!(
            mods.registry().portal.active_manifest().version,
            CARDO_VERSION
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn end_to_end_eight_slot_facade_integration() {
        let mut cfg =
            CardoConfig::load_from_yaml_str(include_str!("../../../cardo.example.yaml")).unwrap();
        cfg.mesh.tailscale_enabled = false;
        let dir = tempfile::tempdir().unwrap();
        let mods = build_default_modules(&cfg, dir.path().to_path_buf()).unwrap();

        // Ingress route lookup
        let route = mods
            .ingress()
            .resolve_route(Some("mem.cardo.example"), "/mcp/nmem/ro")
            .unwrap();
        assert_eq!(route.id, "mem-primary");

        // AiPipe request inspection + pulse into Ledger
        let hdrs = BTreeMap::from([("X-Nmem-Space-Protocol".to_string(), "exact-v1".to_string())]);
        let blocked = mods.ai_pipe().inspect_mcp_request(
            "nmem-ro",
            &hdrs,
            Some(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "memory_delete" }
            })),
        );
        assert!(matches!(
            blocked,
            McpInspectDecision::Block {
                err_class: ErrorClass::PolicyBlocked,
                ..
            }
        ));

        mods.ledger()
            .record_pulse(StreamEvent {
                ts: Utc::now(),
                req_id: "req-int-1".to_string(),
                source: "ai_pipe".to_string(),
                endpoint_id: Some("nmem-local".to_string()),
                kind: StreamKind::GatewayPulse,
                severity: Severity::Warn,
                status: Some(403),
                err_class: ErrorClass::PolicyBlocked,
                ttft_ms: Some(1),
                total_ms: Some(2),
                bytes: Some(96),
                redacted_summary: "policy_blocked memory_delete".to_string(),
            })
            .unwrap();

        let logs = mods
            .ledger()
            .query_logs(&LogQuery {
                only_errors: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(logs.total_matched, 1);

        // Portal HubSnapshot + Mesh NetworkSnapshot + ControlMcp status
        let hub = mods
            .portal()
            .build_hub_snapshot(
                0,
                0,
                Vec::new(),
                mods.status_views(),
                Default::default(),
                true,
            )
            .await
            .unwrap();
        assert_eq!(hub.overall, Severity::Ok);

        let net = mods
            .mesh()
            .network_snapshot(mods.ingress().list_routes())
            .await
            .unwrap();
        assert!(!net.nodes.is_empty());

        let ctx = RuntimeContext {
            config: cfg.clone(),
            active_streams: 0,
            dropped_events: 0,
            hub_snapshot: Some(hub),
            network_snapshot: Some(net),
            ai_connect_snapshot: Some(mods.ai_pipe().ai_connect_snapshot(Vec::new(), false)),
            recent_logs: logs.entries,
            recent_pulses: Vec::new(),
            modules: mods.status_views(),
        };
        let status_res = mods
            .control_mcp()
            .handle_call(
                &ControlMcpCall {
                    jsonrpc_id: Some(serde_json::json!(42)),
                    method: "tools/call".to_string(),
                    tool_name: Some("cardo_status".to_string()),
                    arguments: serde_json::json!({}),
                    principal: AuthPrincipal {
                        subject: "admin".to_string(),
                        scheme: AuthScheme::AdminSession,
                        scopes: vec!["cardo:admin".to_string()],
                        audience: None,
                        client_id: None,
                    },
                },
                &ctx,
            )
            .await
            .unwrap();
        assert!(status_res.ok);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn hot_swapping_vault_ref_immediately_takes_effect_in_sibling_slots() {
        let mut cfg = CardoConfig::default();
        cfg.mesh.tailscale_enabled = false;
        let dir = tempfile::tempdir().unwrap();
        let mods = build_default_modules(&cfg, dir.path().to_path_buf()).unwrap();

        // Before vault_ref hot-swap, custom marker is NOT redacted by LedgerSlot.
        mods.ledger()
            .record_pulse(StreamEvent {
                ts: Utc::now(),
                req_id: "req-before".to_string(),
                source: "ai_pipe".to_string(),
                endpoint_id: None,
                kind: StreamKind::GatewayPulse,
                severity: Severity::Ok,
                status: Some(200),
                err_class: ErrorClass::None,
                ttft_ms: None,
                total_ms: None,
                bytes: None,
                redacted_summary: "marker CUSTOM_VAULT_HOTSWAP_9911".to_string(),
            })
            .unwrap();
        let before = mods
            .ledger()
            .query_logs(&LogQuery {
                keyword: Some("req-before".to_string()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            before.entries[0]
                .message
                .contains("CUSTOM_VAULT_HOTSWAP_9911")
        );

        // Hot-swap ONLY `registry.vault_ref` with a new VaultConfig adding an extra redact pattern.
        let (sk, pk_hex) = generate_ed25519_keypair();
        let mut next_manifest = mods.registry().vault_ref.active_manifest();
        next_manifest.version = "0.2.0".to_string();
        next_manifest.builtin = false;
        next_manifest.ed25519_sig = sign_manifest_hex(&sk, &next_manifest);

        let next_vault_cfg = cardo_core::config::VaultConfig {
            enforce_mode_0600: true,
            extra_redact_patterns: vec!["CUSTOM_VAULT_HOTSWAP_[0-9]{4}".to_string()],
            named_secrets: BTreeMap::new(),
        };
        let next_vault: Arc<dyn VaultRefSlot> =
            Arc::new(DefaultVaultRef::new(next_manifest.clone(), next_vault_cfg));
        mods.registry()
            .vault_ref
            .stage_verified(&pk_hex, next_vault, next_manifest)
            .unwrap();
        let _ = mods.registry().vault_ref.commit_staged().unwrap();

        // Immediately after vault_ref hot-swap (WITHOUT rebuilding LedgerSlot!), LedgerSlot
        // automatically redacts via the newly swapped VaultRefSlot!
        mods.ledger()
            .record_pulse(StreamEvent {
                ts: Utc::now(),
                req_id: "req-after".to_string(),
                source: "ai_pipe".to_string(),
                endpoint_id: None,
                kind: StreamKind::GatewayPulse,
                severity: Severity::Ok,
                status: Some(200),
                err_class: ErrorClass::None,
                ttft_ms: None,
                total_ms: None,
                bytes: None,
                redacted_summary: "marker CUSTOM_VAULT_HOTSWAP_9911".to_string(),
            })
            .unwrap();
        let after = mods
            .ledger()
            .query_logs(&LogQuery {
                keyword: Some("req-after".to_string()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            !after.entries[0]
                .message
                .contains("CUSTOM_VAULT_HOTSWAP_9911")
        );
        assert!(after.entries[0].message.contains("[REDACTED_CUSTOM]"));
    }

    #[test]
    fn builtin_manifests_all_satisfy_slot_capability_ceilings() {
        let cfg = CardoConfig::default();
        let dir = tempfile::tempdir().unwrap();
        let mods = build_default_modules(&cfg, dir.path().to_path_buf()).unwrap();
        let reg = mods.registry();

        let manifests = [
            (SlotKind::Identity, reg.identity.active_manifest()),
            (SlotKind::VaultRef, reg.vault_ref.active_manifest()),
            (SlotKind::Ingress, reg.ingress.active_manifest()),
            (SlotKind::Mesh, reg.mesh.active_manifest()),
            (SlotKind::AiPipe, reg.ai_pipe.active_manifest()),
            (SlotKind::Portal, reg.portal.active_manifest()),
            (SlotKind::Ledger, reg.ledger.active_manifest()),
            (SlotKind::ControlMcp, reg.control_mcp.active_manifest()),
        ];
        assert_eq!(manifests.len(), SlotKind::all().len());

        for (expected_slot, manifest) in manifests {
            assert_eq!(manifest.slot, expected_slot);
            assert!(manifest.builtin);
            assert!(!manifest.capabilities.is_empty());
            crate::sandbox::validate_slot_capabilities(expected_slot, &manifest.capabilities)
                .unwrap_or_else(|e| {
                    panic!(
                        "builtin manifest '{}' violated capability ceiling for {:?}: {e}",
                        manifest.id, expected_slot
                    )
                });
        }
    }
}
