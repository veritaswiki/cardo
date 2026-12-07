use super::clavis_oidc::{read_json_bounded, validate_endpoint_url};
use super::{MAX_SECRET_TTL_SECS, SecretProvider, SecretResolutionOutcome, clamp_ttl_secs};
use anyhow::{Result, bail};
use async_trait::async_trait;
use cardo_core::ZeroizingString;
use cardo_core::config::{ClavisLeaseMode, SecretRef, SecretRefKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

#[derive(Clone)]
pub struct ClavisSecretConfig {
    pub base_url: String,
    pub agent_token: ZeroizingString,
    pub ttl_secs: u64,
    pub timeout_secs: u64,
}

#[derive(Clone)]
struct LeaseCacheEntry {
    value: ZeroizingString,
    expires_at: Instant,
}

#[derive(Serialize)]
struct LeaseRequest<'a> {
    service: &'a str,
    credential: &'a str,
    mode: &'a str,
    ttl_seconds: u64,
}

#[derive(Debug, Deserialize)]
struct LeaseResponse {
    secret: Option<String>,
    value: Option<String>,
    approval_id: Option<String>,
    status: Option<String>,
    ttl_seconds: Option<u64>,
}

pub struct ClavisSecretProvider {
    cfg: ClavisSecretConfig,
    client: reqwest::Client,
    cache: Mutex<BTreeMap<String, LeaseCacheEntry>>,
}

fn validate_approval_id(approval_id: &str) -> Result<()> {
    if approval_id.is_empty()
        || approval_id.len() > 128
        || !approval_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        bail!("invalid clavis approval_id");
    }
    Ok(())
}

impl ClavisSecretProvider {
    pub fn new(cfg: ClavisSecretConfig) -> Result<Self> {
        let _ = validate_endpoint_url(&cfg.base_url)?;
        let timeout = Duration::from_secs(cfg.timeout_secs.clamp(1, 30));
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            cfg,
            client,
            cache: Mutex::new(BTreeMap::new()),
        })
    }

    fn endpoint(&self, suffix: &str) -> String {
        format!("{}{suffix}", self.cfg.base_url.trim_end_matches('/'))
    }

    pub async fn check_approval_status(&self, approval_id: &str) -> Result<String> {
        validate_approval_id(approval_id)?;
        let url = self.endpoint(&format!("/api/v1/gateway/approvals/{approval_id}/status"));
        let resp = self
            .client
            .get(&url)
            .bearer_auth(self.cfg.agent_token.as_str())
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("clavis approval status request failed"))?;
        if !resp.status().is_success() {
            bail!(
                "clavis approval status returned HTTP {}",
                resp.status().as_u16()
            );
        }
        let body: serde_json::Value =
            read_json_bounded(resp, "invalid JSON from clavis approval status").await?;
        Ok(body
            .get("status")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown")
            .to_string())
    }
}

#[async_trait]
impl SecretProvider for ClavisSecretProvider {
    fn provider_id(&self) -> &str {
        "clavis-secret"
    }

    fn supports_kind(&self, kind: &SecretRefKind<'_>) -> bool {
        matches!(kind, SecretRefKind::Clavis { .. })
    }

    async fn health(&self) -> Result<()> {
        let url = self.endpoint("/api/v1/gateway/agent/status");
        let resp = self
            .client
            .get(&url)
            .bearer_auth(self.cfg.agent_token.as_str())
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("clavis agent/status unreachable"))?;
        if !resp.status().is_success() {
            bail!(
                "clavis agent/status returned HTTP {}",
                resp.status().as_u16()
            );
        }
        Ok(())
    }

    async fn resolve_secret(&self, uri: &SecretRef) -> Result<SecretResolutionOutcome> {
        let SecretRefKind::Clavis {
            service,
            cred,
            mode,
        } = uri.parse_kind()?
        else {
            bail!("ClavisSecretProvider only supports 'clavis://' URIs");
        };

        let cache_key = format!(
            "{service}/{cred}:{}",
            if mode == ClavisLeaseMode::Proxy {
                "proxy"
            } else {
                "lease"
            }
        );
        {
            let guard = self.cache.lock().await;
            if let Some(hit) = guard.get(&cache_key)
                && hit.expires_at > Instant::now()
            {
                return Ok(SecretResolutionOutcome::Resolved(hit.value.clone()));
            }
        }

        let route = match mode {
            ClavisLeaseMode::Proxy => "/api/v1/gateway/invoke",
            ClavisLeaseMode::Lease => "/api/v1/gateway/lease",
        };
        let url = self.endpoint(route);
        let ttl_secs = self.cfg.ttl_secs.clamp(1, MAX_SECRET_TTL_SECS);
        let payload = LeaseRequest {
            service,
            credential: cred,
            mode: if mode == ClavisLeaseMode::Proxy {
                "proxy"
            } else {
                "lease"
            },
            ttl_seconds: ttl_secs,
        };

        let resp = self
            .client
            .post(&url)
            .bearer_auth(self.cfg.agent_token.as_str())
            .json(&payload)
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    anyhow::anyhow!("clavis gateway request timed out")
                } else {
                    anyhow::anyhow!("clavis gateway network error")
                }
            })?;

        let status_code = resp.status();
        if status_code.as_u16() == 202 {
            let body: LeaseResponse =
                read_json_bounded(resp, "invalid 202 pending_approval body from clavis").await?;
            let approval_id = body
                .approval_id
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "pending".to_string());
            return Ok(SecretResolutionOutcome::PendingApproval {
                approval_id,
                message: body
                    .status
                    .unwrap_or_else(|| "pending_approval".to_string()),
            });
        }

        if status_code.as_u16() == 401 || status_code.as_u16() == 403 {
            bail!(
                "clavis gateway denied credential access (HTTP {})",
                status_code.as_u16()
            );
        }
        if !status_code.is_success() {
            bail!("clavis gateway returned HTTP {}", status_code.as_u16());
        }

        let body: LeaseResponse =
            read_json_bounded(resp, "invalid JSON response from clavis gateway").await?;
        let raw_secret = body
            .secret
            .or(body.value)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("clavis gateway returned empty secret payload"))?;

        let effective_ttl = clamp_ttl_secs(body.ttl_seconds.unwrap_or(ttl_secs));
        let wrapped = ZeroizingString::new(raw_secret);
        let mut guard = self.cache.lock().await;
        {
            guard.insert(
                cache_key,
                LeaseCacheEntry {
                    value: wrapped.clone(),
                    expires_at: Instant::now() + effective_ttl,
                },
            );
        }
        Ok(SecretResolutionOutcome::Resolved(wrapped))
    }
}

impl std::fmt::Debug for ClavisSecretConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClavisSecretConfig")
            .field("base_url", &self.base_url)
            .field("agent_token", &"[REDACTED]")
            .field("ttl_secs", &self.ttl_secs)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

impl std::fmt::Debug for LeaseCacheEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseCacheEntry")
            .field("value", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}
