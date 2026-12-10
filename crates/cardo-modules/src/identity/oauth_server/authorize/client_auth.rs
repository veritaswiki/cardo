use crate::identity::DefaultIdentity;
use crate::identity::oauth_http::{header_value_ci, percent_decode_plus};
use crate::identity::oauth_store::{ClientKind, ResolvedClient};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use cardo_core::crypto::{constant_time_str_eq, sha256_hex};
use std::collections::BTreeMap;
use url::Url;

impl DefaultIdentity {
    pub(in crate::identity) fn resolve_oauth_client(
        &self,
        client_id: &str,
    ) -> Option<ResolvedClient> {
        let id = client_id.trim();
        if id.is_empty() {
            return None;
        }
        if let Some(oauth) = self.oauth_cfg()
            && let Some(ref static_id) = oauth.static_client_id
            && constant_time_str_eq(id, static_id)
        {
            let has_secret = oauth.static_client_secret_ref.is_some();
            return Some(ResolvedClient {
                kind: ClientKind::Static,
                client_id: static_id.clone(),
                client_name: "Pre-provisioned Client".to_string(),
                redirect_uris: Vec::new(),
                token_endpoint_auth_method: if has_secret {
                    "client_secret_basic".to_string()
                } else {
                    "none".to_string()
                },
                client_secret_hash: None,
            });
        }

        let mut store = self.oauth_store.write().ok()?;
        store.reload_if_changed();
        let dcr = store.state.clients.get(id)?.clone();
        Some(ResolvedClient {
            kind: ClientKind::Dcr,
            client_id: dcr.client_id,
            client_name: dcr.client_name,
            redirect_uris: dcr.redirect_uris,
            token_endpoint_auth_method: dcr.token_endpoint_auth_method,
            client_secret_hash: dcr.client_secret_hash,
        })
    }

    pub(in crate::identity) fn normalize_oauth_resource(
        &self,
        raw: &str,
    ) -> std::result::Result<String, ()> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(String::new());
        }
        let parsed = Url::parse(trimmed).map_err(|_| ())?;
        if parsed.fragment().is_some() || parsed.query().is_some() {
            return Err(());
        }
        let origin = parsed.origin().ascii_serialization();
        let clean_path = parsed.path().trim_end_matches('/');
        let canonical = if clean_path.is_empty() || clean_path == "/" {
            origin
        } else {
            format!("{origin}{clean_path}")
        };
        if !self.valid_resources.contains(&canonical) {
            return Err(());
        }
        Ok(canonical)
    }

    pub(in crate::identity) fn extract_token_client_auth(
        &self,
        headers: &BTreeMap<String, String>,
        params: &BTreeMap<String, String>,
    ) -> std::result::Result<ResolvedClient, ()> {
        let mut basic_id: Option<String> = None;
        let mut basic_secret: Option<String> = None;

        if let Some(auth_hdr) = header_value_ci(headers, "authorization") {
            let trimmed = auth_hdr.trim();
            if let Some((scheme, rest)) = trimmed.split_once(' ')
                && scheme.eq_ignore_ascii_case("basic")
            {
                let decoded_bytes = BASE64_STD.decode(rest.trim()).map_err(|_| ())?;
                let decoded = String::from_utf8(decoded_bytes).map_err(|_| ())?;
                let (id, sec) = decoded.split_once(':').ok_or(())?;
                if id.is_empty() {
                    return Err(());
                }
                basic_id = Some(percent_decode_plus(id));
                basic_secret = Some(percent_decode_plus(sec));
            }
        }

        let body_id = params
            .get("client_id")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(String::from);
        let body_secret = params.get("client_secret").cloned();

        if let (Some(b), Some(p)) = (&basic_id, &body_id)
            && b != p
        {
            return Err(());
        }
        if basic_secret.is_some() && body_secret.is_some() {
            return Err(());
        }

        let client_id = basic_id.clone().or(body_id).ok_or(())?;
        let client = self.resolve_oauth_client(&client_id).ok_or(())?;
        let presented_secret = basic_secret.or(body_secret);

        match client.kind {
            ClientKind::Static => {
                if let Some(oauth) = self.oauth_cfg()
                    && let Some(ref secret_ref) = oauth.static_client_secret_ref
                {
                    let expected = self.vault.resolve_secret(secret_ref).map_err(|_| ())?;
                    let presented = presented_secret.as_deref().ok_or(())?;
                    if !constant_time_str_eq(presented, &expected) {
                        return Err(());
                    }
                }
                Ok(client)
            }
            ClientKind::Dcr => {
                if client.token_endpoint_auth_method == "none" {
                    if presented_secret.is_some() {
                        return Err(());
                    }
                    return Ok(client);
                }
                let presented = presented_secret.as_deref().ok_or(())?;
                let expected_hash = client.client_secret_hash.as_deref().ok_or(())?;
                if !constant_time_str_eq(&sha256_hex(presented.as_bytes()), expected_hash) {
                    return Err(());
                }
                Ok(client)
            }
        }
    }
}
