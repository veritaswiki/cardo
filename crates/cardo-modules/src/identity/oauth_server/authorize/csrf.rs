use super::super::AuthorizeParams;
use crate::identity::{CSRF_TTL_MS, DefaultIdentity};
use anyhow::Result;
use cardo_core::crypto::{
    base64url_decode, base64url_encode, constant_time_str_eq, hmac_sha256_b64url, random_base64url,
};
use chrono::Utc;

impl DefaultIdentity {
    pub(in crate::identity) fn create_csrf_token(
        &self,
        binding: &AuthorizeParams,
    ) -> Result<String> {
        let oauth = self
            .oauth_cfg()
            .ok_or_else(|| anyhow::anyhow!("oauth21 not configured"))?;
        let secret = self.vault.resolve_secret(&oauth.csrf_secret_ref)?;
        let payload = serde_json::json!({
            "n": random_base64url(16),
            "exp": Utc::now().timestamp_millis() + CSRF_TTL_MS,
            "h": binding.binding_hash(),
        });
        let encoded = base64url_encode(&serde_json::to_vec(&payload)?);
        let sig = hmac_sha256_b64url(secret.as_bytes(), encoded.as_bytes());
        Ok(format!("{encoded}.{sig}"))
    }

    pub(in crate::identity) fn verify_csrf_token(
        &self,
        token: &str,
        binding: &AuthorizeParams,
    ) -> bool {
        let Some(oauth) = self.oauth_cfg() else {
            return false;
        };
        let Ok(secret) = self.vault.resolve_secret(&oauth.csrf_secret_ref) else {
            return false;
        };
        let Some((encoded, sig)) = token.trim().split_once('.') else {
            return false;
        };
        if encoded.is_empty() || sig.is_empty() || sig.contains('.') {
            return false;
        }
        let expected_sig = hmac_sha256_b64url(secret.as_bytes(), encoded.as_bytes());
        if !constant_time_str_eq(sig, &expected_sig) {
            return false;
        }
        let Ok(raw_bytes) = base64url_decode(encoded) else {
            return false;
        };
        let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&raw_bytes) else {
            return false;
        };
        let exp = payload
            .get("exp")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        if exp <= Utc::now().timestamp_millis() {
            return false;
        }
        let hash = payload
            .get("h")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        constant_time_str_eq(hash, &binding.binding_hash())
    }
}
