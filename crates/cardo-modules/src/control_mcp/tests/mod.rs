mod lifecycle;
mod security_bounds;

use super::*;
use cardo_core::config::SecretRef;
use cardo_core::crypto::sha256_hex;
use cardo_core::module::{
    AuthPrincipal, AuthScheme, Capability, ControlMcpCall, SlotHealth, SlotKind,
};
use cardo_core::redact::{redact_json_value, redact_text};

pub(super) struct TestVaultRef(ModuleManifest);

impl TestVaultRef {
    pub(super) fn arc() -> Arc<dyn VaultRefSlot> {
        Arc::new(Self(test_manifest(
            SlotKind::VaultRef,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        )))
    }
}

impl VaultRefSlot for TestVaultRef {
    fn manifest(&self) -> &ModuleManifest {
        &self.0
    }

    fn health(&self) -> SlotHealth {
        SlotHealth::Healthy
    }

    fn resolve_secret(&self, _secret_ref: &SecretRef) -> Result<String> {
        anyhow::bail!("secret resolution not configured in control_mcp unit test")
    }

    fn resolve_named(&self, _name: &str) -> Result<Option<String>> {
        Ok(None)
    }

    fn redact_text(&self, input: &str) -> String {
        redact_text(input)
    }

    fn redact_json(&self, value: &mut Value) {
        redact_json_value(value);
    }
}

pub(super) fn test_manifest(slot: SlotKind, caps: Vec<Capability>) -> ModuleManifest {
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

pub(super) fn admin_principal() -> AuthPrincipal {
    AuthPrincipal {
        subject: "admin".to_string(),
        scheme: AuthScheme::AdminSession,
        scopes: vec!["cardo:admin".to_string()],
        audience: None,
        client_id: Some("admin".to_string()),
    }
}

pub(super) fn make_control_with_config(
    data_dir: &Path,
    caps: Vec<Capability>,
    config: ControlMcpConfig,
) -> DefaultControlMcp {
    DefaultControlMcp::new(
        test_manifest(SlotKind::ControlMcp, caps),
        config,
        data_dir.to_path_buf(),
        TestVaultRef::arc(),
    )
}

pub(super) fn default_runtime_ctx(config: CardoConfig) -> RuntimeContext {
    RuntimeContext {
        config,
        active_streams: 0,
        dropped_events: 0,
        hub_snapshot: None,
        network_snapshot: None,
        ai_connect_snapshot: None,
        recent_logs: Vec::new(),
        recent_pulses: Vec::new(),
        modules: Vec::new(),
    }
}

pub(super) fn example_config() -> CardoConfig {
    CardoConfig::load_from_yaml_str(include_str!("../../../../../cardo.example.yaml")).unwrap()
}

pub(super) fn tool_call(id: i64, tool_name: &str, arguments: Value) -> ControlMcpCall {
    ControlMcpCall {
        jsonrpc_id: Some(json!(id)),
        method: "tools/call".to_string(),
        tool_name: Some(tool_name.to_string()),
        arguments,
        principal: admin_principal(),
    }
}
