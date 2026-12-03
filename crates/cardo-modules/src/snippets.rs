//! Shared 30-second sanitized client setup snippet generator.
//!
//! Extracted outside the 8 Bagua capability slots so both `AiPipeSlot` and
//! `ControlMcpSlot` consume a single source of truth with zero cross-slot imports.

use cardo_core::config::{AiPipeConfig, CardoConfig, normalize_route_path};
use cardo_core::model::ClientSnippetBundle;
use serde_json::json;

/// Narrowed public URL & control-plane metadata needed to render client snippets
/// (avoids passing the entire `CardoConfig` into `DefaultAiPipe`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiPipeSnippetContext {
    pub public_base_url: String,
    pub control_mcp_path: String,
}

impl AiPipeSnippetContext {
    pub fn from_config(config: &CardoConfig) -> Self {
        Self {
            public_base_url: public_mcp_base_url(config),
            control_mcp_path: config.control_mcp.path.clone(),
        }
    }
}

/// Computes the canonical public base URL for client snippets from OAuth / Ingress / Server settings.
pub fn public_mcp_base_url(config: &CardoConfig) -> String {
    if let Some(ref oauth) = config.identity.oauth21
        && !oauth.public_base_url.trim().is_empty()
    {
        return oauth
            .public_base_url
            .trim()
            .trim_end_matches('/')
            .to_string();
    }
    if !config.ingress.primary_domain.trim().is_empty() {
        return format!("https://mem.{}", config.ingress.primary_domain.trim());
    }
    format!("http://{}:{}", config.server.bind_host, config.server.port)
}

/// Generates sanitized 30-second setup snippets for major MCP/Agent clients.
pub fn generate_client_snippets(
    ai_pipe: &AiPipeConfig,
    ctx: &AiPipeSnippetContext,
    client_filter: Option<&str>,
) -> Vec<ClientSnippetBundle> {
    let base_url = ctx.public_base_url.trim().trim_end_matches('/');
    let default_profile_path = ai_pipe
        .mcp_profiles
        .first()
        .map(|p| normalize_route_path(&p.path))
        .unwrap_or_else(|| "/mcp/nmem/ro".to_string());
    let primary_mcp_url = format!("{base_url}{default_profile_path}");
    let control_url = format!("{base_url}{}", normalize_route_path(&ctx.control_mcp_path));
    let model_base_url = format!("{base_url}/v1");

    let all = vec![
        ClientSnippetBundle {
            client: "claude".to_string(),
            label: "Claude Code / Desktop".to_string(),
            transport: "streamable_http".to_string(),
            endpoint_url: primary_mcp_url.clone(),
            snippet: serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "cardo-memory": {
                        "type": "http",
                        "url": primary_mcp_url,
                        "headers": {
                            "Authorization": "Bearer ${CARDO_MCP_TOKEN}"
                        }
                    }
                }
            }))
            .unwrap_or_default(),
            notes: vec![
                "Set CARDO_MCP_TOKEN in your local shell environment; never commit raw tokens."
                    .to_string(),
                "All write/delete tools are enforced server-side by Cardo AiPipe.".to_string(),
            ],
        },
        ClientSnippetBundle {
            client: "amp".to_string(),
            label: "Amp (Workload Identity JWT)".to_string(),
            transport: "streamable_http".to_string(),
            endpoint_url: primary_mcp_url.clone(),
            snippet: serde_json::to_string_pretty(&json!({
                "amp.mcpServers": {
                    "cardo-memory": {
                        "url": primary_mcp_url
                    }
                }
            }))
            .unwrap_or_default(),
            notes: vec![
                "Uses Amp RS256 workload-identity JWT verified against configured JWKS."
                    .to_string(),
                format!("Cardo Control MCP endpoint: {control_url}"),
            ],
        },
        ClientSnippetBundle {
            client: "codex".to_string(),
            label: "Codex CLI".to_string(),
            transport: "streamable_http".to_string(),
            endpoint_url: primary_mcp_url.clone(),
            snippet: format!(
                "[mcp_servers.cardo_memory]\nurl = \"{primary_mcp_url}\"\nbearer_token_env_var = \"CARDO_MCP_TOKEN\"\n\n[model_providers.cardo]\nbase_url = \"{model_base_url}\"\nenv_key = \"CARDO_API_TOKEN\"\n"
            ),
            notes: vec![
                "Logical model aliases resolve through Cardo north-bound contracts.".to_string(),
            ],
        },
        ClientSnippetBundle {
            client: "antigravity".to_string(),
            label: "Antigravity (AGY / OAuth 2.1)".to_string(),
            transport: "streamable_http".to_string(),
            endpoint_url: primary_mcp_url.clone(),
            snippet: serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "cardo-hub": {
                        "serverUrl": primary_mcp_url,
                        "auth": {
                            "type": "oauth2.1",
                            "discovery": format!("{base_url}/.well-known/oauth-authorization-server")
                        }
                    }
                }
            }))
            .unwrap_or_default(),
            notes: vec![
                "Supports RFC 7591 DCR + PKCE S256 + RFC 8707 resource isolation.".to_string(),
            ],
        },
        ClientSnippetBundle {
            client: "generic".to_string(),
            label: "Generic MCP Client".to_string(),
            transport: "streamable_http".to_string(),
            endpoint_url: primary_mcp_url.clone(),
            snippet: format!(
                "curl -sS -X POST \"{primary_mcp_url}\" \\\n  -H \"Authorization: Bearer ${{CARDO_MCP_TOKEN}}\" \\\n  -H \"Content-Type: application/json\" \\\n  -d '{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{{}}}}'"
            ),
            notes: vec!["Zero secrets embedded; supply CARDO_MCP_TOKEN at runtime.".to_string()],
        },
    ];

    match client_filter
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
    {
        Some(filter) => {
            let f = filter.to_ascii_lowercase();
            all.into_iter()
                .filter(|b| b.client == f || b.label.to_ascii_lowercase().contains(&f))
                .collect()
        }
        None => all,
    }
}
