//! Semantic, bind-host, zero-plaintext, URL, and route-conflict configuration validation.

use super::normalize_route_path;
use super::schema::{CardoConfig, ExternalOAuthKind};
use crate::crypto::verify_ed25519_pubkey_hex;
use crate::redact::compile_extra_patterns;
use crate::telemetry::is_valid_unit_name;
use crate::update::{is_loopback_host, parse_hhmm};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ValidationReport {
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

fn is_tailnet_or_private_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat_tailnet = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    ip.is_loopback() || ip.is_private() || ip.is_link_local() || is_cgnat_tailnet
}

fn is_tailnet_or_private_v6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    ip.is_loopback() || is_ula || is_link_local
}

/// Validates that `server.bind_host` is strictly loopback (`127.0.0.1` / `::1` /
/// `localhost`) or an explicit private/Tailnet address, and NEVER a wildcard
/// (`0.0.0.0` / `::`) or public routable interface.
pub fn validate_bind_host(host: &str) -> Result<()> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        bail!("server.bind_host must not be empty");
    }
    if trimmed == "*" || trimmed == "0.0.0.0" || trimmed == "::" || trimmed == "[::]" {
        bail!(
            "wildcard bind_host '{trimmed}' is forbidden; bind to 127.0.0.1, ::1, or an explicit Tailnet/private IP"
        );
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok(());
    }
    let clean = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let ip: IpAddr = clean.parse().with_context(|| {
        format!("server.bind_host '{trimmed}' must be 'localhost' or a valid IP address")
    })?;
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() {
                bail!("server.bind_host '{trimmed}' is not a valid unicast bind address");
            }
            if !is_tailnet_or_private_v4(v4) {
                bail!(
                    "server.bind_host '{trimmed}' must be loopback, private RFC1918, or Tailnet 100.64.0.0/10"
                );
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() {
                bail!("server.bind_host '{trimmed}' is not a valid unicast bind address");
            }
            if !is_tailnet_or_private_v6(v6) {
                bail!("server.bind_host '{trimmed}' must be loopback (::1) or ULA/Tailnet IPv6");
            }
        }
    }
    Ok(())
}

fn validate_url_field(raw: &str, field: &str, allowed_schemes: &[&str]) -> Result<()> {
    let parsed = Url::parse(raw.trim()).with_context(|| format!("invalid URL at '{field}'"))?;
    if !allowed_schemes.contains(&parsed.scheme()) {
        bail!(
            "unsupported URL scheme '{}' at '{field}' (allowed: {})",
            parsed.scheme(),
            allowed_schemes.join(", ")
        );
    }
    if parsed.host_str().is_none() {
        bail!("URL at '{field}' must specify a host");
    }
    Ok(())
}

fn is_valid_oauth_slug(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn validate_loopback_proxy_url(raw: &str, field: &str) -> Result<()> {
    let allowed = ["http", "https", "socks5", "socks5h"];
    let parsed = Url::parse(raw.trim()).with_context(|| format!("invalid URL at '{field}'"))?;
    if !allowed.contains(&parsed.scheme()) {
        bail!(
            "unsupported URL scheme '{}' at '{field}' (allowed: {})",
            parsed.scheme(),
            allowed.join(", ")
        );
    }
    let Some(host) = parsed.host_str() else {
        bail!("proxy URL at '{field}' must specify a loopback host");
    };
    if !is_loopback_host(host) {
        bail!(
            "proxy URL at '{field}' must bind to a loopback host (127.0.0.1, ::1, or localhost); refusing non-loopback host '{host}'"
        );
    }
    Ok(())
}

impl CardoConfig {
    pub fn validate(&self) -> Result<()> {
        let report = self.validate_report();
        if report.valid {
            Ok(())
        } else {
            bail!(
                "configuration validation failed ({} error(s)):\n- {}",
                report.errors.len(),
                report.errors.join("\n- ")
            )
        }
    }

    pub fn validate_report(&self) -> ValidationReport {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();

        if self.version != 1 {
            errors.push(format!(
                "unsupported config version {} (expected 1)",
                self.version
            ));
        }

        // 1. Server guards
        if let Err(e) = validate_bind_host(&self.server.bind_host) {
            errors.push(e.to_string());
        }
        if self.server.port == 0 {
            errors.push("server.port must be > 0".to_string());
        }
        if self.server.pulse_channel_capacity == 0 {
            errors.push("server.pulse_channel_capacity must be > 0".to_string());
        }
        if self.server.max_inflight_streams == 0 {
            errors.push("server.max_inflight_streams must be > 0".to_string());
        }

        // 1b. Outbound 3-lane proxy coexistence guards (strictly loopback-only proxy targets)
        if let Some(ref ext_proxy) = self.outbound.external_proxy_url
            && !ext_proxy.trim().is_empty()
            && let Err(e) = validate_loopback_proxy_url(ext_proxy, "outbound.external_proxy_url")
        {
            errors.push(e.to_string());
        }
        if let Some(ref ts_proxy) = self.outbound.tailnet_socks_url
            && !ts_proxy.trim().is_empty()
            && let Err(e) = validate_loopback_proxy_url(ts_proxy, "outbound.tailnet_socks_url")
        {
            errors.push(e.to_string());
        }
        for (idx, dom) in self.outbound.tailnet_domains.iter().enumerate() {
            let trimmed = dom.trim();
            if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
                errors.push(format!(
                    "outbound.tailnet_domains[{idx}] must be a non-empty domain suffix without whitespace"
                ));
            }
        }
        for (idx, dom) in self.outbound.bypass_domains.iter().enumerate() {
            let trimmed = dom.trim();
            if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
                errors.push(format!(
                    "outbound.bypass_domains[{idx}] must be a non-empty domain suffix without whitespace"
                ));
            }
        }

        // 2. Identity & SecretRef guards
        if let Some(ref s) = self.identity.admin_session_secret
            && let Err(e) = s.validate("identity.admin_session_secret")
        {
            errors.push(e.to_string());
        }
        if let Some(ref s) = self.identity.admin_bearer_token
            && let Err(e) = s.validate("identity.admin_bearer_token")
        {
            errors.push(e.to_string());
        }
        if let Some(ref s) = self.identity.probe_hmac_secret
            && let Err(e) = s.validate("identity.probe_hmac_secret")
        {
            errors.push(e.to_string());
        }
        if self.identity.probe_replay_window_secs == 0 {
            errors.push("identity.probe_replay_window_secs must be > 0".to_string());
        }
        if let Some(ref amp) = self.identity.amp_jwt
            && amp.enabled
        {
            if let Err(e) = validate_url_field(
                &amp.jwks_url,
                "identity.amp_jwt.jwks_url",
                &["https", "http"],
            ) {
                errors.push(e.to_string());
            }
            if amp.issuer.trim().is_empty() {
                errors.push("identity.amp_jwt.issuer must not be empty when enabled".to_string());
            }
            if amp.audience.trim().is_empty() {
                errors.push("identity.amp_jwt.audience must not be empty when enabled".to_string());
            }
            if let Some(ref p) = amp.proxy_url
                && let Err(e) = validate_url_field(
                    p,
                    "identity.amp_jwt.proxy_url",
                    &["http", "https", "socks5", "socks5h"],
                )
            {
                errors.push(e.to_string());
            }
        }
        if let Some(ref oauth) = self.identity.oauth21 {
            if let Err(e) = oauth
                .passphrase_ref
                .validate("identity.oauth21.passphrase_ref")
            {
                errors.push(e.to_string());
            }
            if let Err(e) = oauth
                .jwt_secret_ref
                .validate("identity.oauth21.jwt_secret_ref")
            {
                errors.push(e.to_string());
            }
            if let Err(e) = oauth
                .csrf_secret_ref
                .validate("identity.oauth21.csrf_secret_ref")
            {
                errors.push(e.to_string());
            }
            if let Some(ref s) = oauth.static_client_secret_ref
                && let Err(e) = s.validate("identity.oauth21.static_client_secret_ref")
            {
                errors.push(e.to_string());
            }
            if oauth.enabled
                && let Err(e) = validate_url_field(
                    &oauth.public_base_url,
                    "identity.oauth21.public_base_url",
                    &["https", "http"],
                )
            {
                errors.push(e.to_string());
            }
        }
        let mut bearer_ids = BTreeSet::new();
        for (idx, client) in self.identity.static_bearers.iter().enumerate() {
            let id = client.id.trim();
            if id.is_empty() {
                errors.push(format!(
                    "identity.static_bearers[{idx}].id must not be empty"
                ));
            } else if !bearer_ids.insert(id.to_string()) {
                errors.push(format!("duplicate static bearer client id '{id}'"));
            }
            if let Err(e) = client
                .token_ref
                .validate(&format!("identity.static_bearers[{idx}].token_ref"))
            {
                errors.push(e.to_string());
            }
        }

        // 2b. Multi-tenant accounts & external OAuth/OIDC provider guards
        let accounts = &self.identity.accounts;
        if accounts.session_ttl_hours == 0 {
            errors.push("identity.accounts.session_ttl_hours must be > 0".to_string());
        }
        if let Some(ref base) = accounts.public_base_url
            && !base.trim().is_empty()
            && let Err(e) = validate_url_field(
                base,
                "identity.accounts.public_base_url",
                &["https", "http"],
            )
        {
            errors.push(e.to_string());
        }
        let mut oauth_provider_ids = BTreeSet::new();
        for (idx, provider) in accounts.oauth_providers.iter().enumerate() {
            let id = provider.id.trim();
            if id.is_empty() {
                errors.push(format!(
                    "identity.accounts.oauth_providers[{idx}].id must not be empty"
                ));
            } else if !is_valid_oauth_slug(&provider.id) {
                errors.push(format!(
                    "identity.accounts.oauth_providers[{idx}].id '{}' must be a lowercase slug (a-z, 0-9, '-', '_', max 64 chars)",
                    provider.id
                ));
            } else if !oauth_provider_ids.insert(id.to_string()) {
                errors.push(format!(
                    "duplicate identity.accounts.oauth_providers id '{id}'"
                ));
            }
            if provider.client_id.trim().is_empty() {
                errors.push(format!(
                    "identity.accounts.oauth_providers[{idx}].client_id must not be empty"
                ));
            }
            if let Err(e) = provider.client_secret_ref.validate(&format!(
                "identity.accounts.oauth_providers[{idx}].client_secret_ref"
            )) {
                errors.push(e.to_string());
            }
            if let Some(ref proxy) = provider.proxy_url
                && !proxy.trim().is_empty()
                && let Err(e) = validate_loopback_proxy_url(
                    proxy,
                    &format!("identity.accounts.oauth_providers[{idx}].proxy_url"),
                )
            {
                errors.push(e.to_string());
            }
            let url_checks: [(&str, Option<&str>); 3] = [
                ("authorize_url", provider.authorize_url.as_deref()),
                ("token_url", provider.token_url.as_deref()),
                ("userinfo_url", provider.userinfo_url.as_deref()),
            ];
            for (field, raw_opt) in url_checks {
                let non_empty = raw_opt.map(str::trim).filter(|s| !s.is_empty());
                if let Some(raw_url) = non_empty {
                    if let Err(e) = validate_url_field(
                        raw_url,
                        &format!("identity.accounts.oauth_providers[{idx}].{field}"),
                        &["https", "http"],
                    ) {
                        errors.push(e.to_string());
                    }
                } else if provider.kind == ExternalOAuthKind::Oidc {
                    errors.push(format!(
                        "identity.accounts.oauth_providers[{idx}].{field} is required when kind is 'oidc'"
                    ));
                }
            }
            for (sidx, scope) in provider.scopes.iter().enumerate() {
                let trimmed = scope.trim();
                if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
                    errors.push(format!(
                        "identity.accounts.oauth_providers[{idx}].scopes[{sidx}] must be a non-empty scope without whitespace"
                    ));
                }
            }
        }

        // 3. Vault guards
        if let Err(e) = compile_extra_patterns(&self.vault.extra_redact_patterns) {
            errors.push(format!("invalid vault.extra_redact_patterns: {e}"));
        }
        for (name, sref) in &self.vault.named_secrets {
            if let Err(e) = sref.validate(&format!("vault.named_secrets.{name}")) {
                errors.push(e.to_string());
            }
        }

        // 4. Ingress guards & duplicate host+path detection
        if let Some(ref s) = self.ingress.cloudflare_account_id_ref
            && let Err(e) = s.validate("ingress.cloudflare_account_id_ref")
        {
            errors.push(e.to_string());
        }
        if let Some(ref s) = self.ingress.cloudflare_api_token_ref
            && let Err(e) = s.validate("ingress.cloudflare_api_token_ref")
        {
            errors.push(e.to_string());
        }
        let mut ingress_ids = BTreeSet::new();
        let mut ingress_host_paths = BTreeSet::new();
        for (idx, route) in self.ingress.routes.iter().enumerate() {
            let id = route.id.trim();
            if id.is_empty() {
                errors.push(format!("ingress.routes[{idx}].id must not be empty"));
            } else if !ingress_ids.insert(id.to_string()) {
                errors.push(format!("duplicate ingress route id '{id}'"));
            }
            if route.host.trim().is_empty() {
                errors.push(format!("ingress.routes[{idx}].host must not be empty"));
            }
            if !route.path_prefix.starts_with('/') {
                errors.push(format!(
                    "ingress.routes[{idx}].path_prefix '{}' must start with '/'",
                    route.path_prefix
                ));
            }
            let key = (
                route.host.trim().to_ascii_lowercase(),
                normalize_route_path(&route.path_prefix),
            );
            if !ingress_host_paths.insert(key.clone()) {
                errors.push(format!(
                    "duplicate ingress route for host '{}' and path '{}'",
                    key.0, key.1
                ));
            }
            if let Err(e) = validate_url_field(
                &route.target_url,
                &format!("ingress.routes[{idx}].target_url"),
                &["http", "https"],
            ) {
                errors.push(e.to_string());
            }
        }

        // 5. Mesh guards
        if self.mesh.disk_critical_pct > 100
            || self.mesh.disk_warn_pct > self.mesh.disk_critical_pct
        {
            errors.push(format!(
                "invalid mesh disk thresholds: disk_warn_pct ({}) must be <= disk_critical_pct ({}) <= 100",
                self.mesh.disk_warn_pct, self.mesh.disk_critical_pct
            ));
        }
        if !self.mesh.steal_warn_pct.is_finite()
            || !(0.0..=100.0).contains(&self.mesh.steal_warn_pct)
        {
            errors.push(format!(
                "invalid mesh.steal_warn_pct ({}): must be a finite number within 0.0..=100.0",
                self.mesh.steal_warn_pct
            ));
        }
        for unit in self
            .mesh
            .system_units
            .iter()
            .chain(self.mesh.user_units.iter())
            .chain(self.ledger.allowed_systemd_units.iter())
        {
            if !is_valid_unit_name(unit) {
                errors.push(format!("invalid systemd unit name in config: '{unit}'"));
            }
        }
        let mut node_ids = BTreeSet::new();
        for (idx, node) in self.mesh.nodes.iter().enumerate() {
            let id = node.id.trim();
            if id.is_empty() {
                errors.push(format!("mesh.nodes[{idx}].id must not be empty"));
            } else if !node_ids.insert(id.to_string()) {
                errors.push(format!("duplicate mesh node id '{id}'"));
            }
        }

        // 6. AiPipe guards & cross-reference checks
        let mut upstream_ids = BTreeSet::new();
        for (idx, up) in self.ai_pipe.upstreams.iter().enumerate() {
            let id = up.id.trim();
            if id.is_empty() {
                errors.push(format!("ai_pipe.upstreams[{idx}].id must not be empty"));
            } else if !upstream_ids.insert(id.to_string()) {
                errors.push(format!("duplicate ai_pipe upstream id '{id}'"));
            }
            if let Err(e) = validate_url_field(
                &up.url,
                &format!("ai_pipe.upstreams[{idx}].url"),
                &["http", "https"],
            ) {
                errors.push(e.to_string());
            }
            if let Some(ref s) = up.auth_secret_ref
                && let Err(e) = s.validate(&format!("ai_pipe.upstreams[{idx}].auth_secret_ref"))
            {
                errors.push(e.to_string());
            }
        }

        let control_path_norm = normalize_route_path(&self.control_mcp.path);
        if self.control_mcp.enabled && !self.control_mcp.path.starts_with('/') {
            errors.push(format!(
                "control_mcp.path '{}' must start with '/'",
                self.control_mcp.path
            ));
        }

        let mut profile_ids = BTreeSet::new();
        let mut profile_paths = BTreeSet::new();
        for (idx, prof) in self.ai_pipe.mcp_profiles.iter().enumerate() {
            let id = prof.id.trim();
            if id.is_empty() {
                errors.push(format!("ai_pipe.mcp_profiles[{idx}].id must not be empty"));
            } else if !profile_ids.insert(id.to_string()) {
                errors.push(format!("duplicate ai_pipe.mcp_profiles id '{id}'"));
            }
            if !prof.path.starts_with('/') {
                errors.push(format!(
                    "ai_pipe.mcp_profiles[{idx}].path '{}' must start with '/'",
                    prof.path
                ));
            }
            let norm = normalize_route_path(&prof.path);
            if !profile_paths.insert(norm.clone()) {
                errors.push(format!("duplicate ai_pipe.mcp_profiles path '{norm}'"));
            }
            if self.control_mcp.enabled && norm == control_path_norm {
                errors.push(format!(
                    "ai_pipe.mcp_profiles[{idx}].path '{norm}' collides with control_mcp.path"
                ));
            }
            if !upstream_ids.contains(prof.upstream_id.trim()) {
                errors.push(format!(
                    "ai_pipe.mcp_profiles[{idx}] ('{id}') references unknown upstream_id '{}'",
                    prof.upstream_id
                ));
            }
        }

        let mut model_aliases = BTreeSet::new();
        for (idx, alias) in self.ai_pipe.model_aliases.iter().enumerate() {
            let name = alias.alias.trim();
            if name.is_empty() {
                errors.push(format!(
                    "ai_pipe.model_aliases[{idx}].alias must not be empty"
                ));
            } else if !model_aliases.insert(name.to_string()) {
                errors.push(format!("duplicate ai_pipe.model_aliases alias '{name}'"));
            }
            if !upstream_ids.contains(alias.upstream_id.trim()) {
                errors.push(format!(
                    "ai_pipe.model_aliases[{idx}] ('{name}') references unknown upstream_id '{}'",
                    alias.upstream_id
                ));
            }
            if alias.context_window == 0 {
                errors.push(format!(
                    "ai_pipe.model_aliases[{idx}] ('{name}') context_window must be > 0"
                ));
            }
            if let Some(budget) = alias.daily_budget_usd
                && (!budget.is_finite() || budget < 0.0)
            {
                errors.push(format!(
                    "ai_pipe.model_aliases[{idx}] ('{name}') daily_budget_usd ({budget}) must be a finite number >= 0.0"
                ));
            }
        }

        // 7. Portal duplicate group & service IDs
        let mut group_ids = BTreeSet::new();
        let mut service_ids = BTreeSet::new();
        for (gidx, group) in self.portal.groups.iter().enumerate() {
            let gid = group.id.trim();
            if gid.is_empty() {
                errors.push(format!("portal.groups[{gidx}].id must not be empty"));
            } else if !group_ids.insert(gid.to_string()) {
                errors.push(format!("duplicate portal group id '{gid}'"));
            }
            for (sidx, svc) in group.services.iter().enumerate() {
                let sid = svc.id.trim();
                if sid.is_empty() {
                    errors.push(format!(
                        "portal.groups[{gidx}].services[{sidx}].id must not be empty"
                    ));
                } else if !service_ids.insert(sid.to_string()) {
                    errors.push(format!("duplicate portal service id '{sid}'"));
                }
                if svc.local_url.is_none() && svc.tailnet_url.is_none() && svc.public_url.is_none()
                {
                    warnings.push(format!(
                        "portal service '{sid}' has no local_url, tailnet_url, or public_url"
                    ));
                }
            }
        }

        // 8. Ledger duplicate tail file IDs
        let mut tail_ids = BTreeSet::new();
        for (idx, src) in self.ledger.tail_files.iter().enumerate() {
            let id = src.id.trim();
            if id.is_empty() {
                errors.push(format!("ledger.tail_files[{idx}].id must not be empty"));
            } else if !tail_ids.insert(id.to_string()) {
                errors.push(format!("duplicate ledger.tail_files id '{id}'"));
            }
        }

        // 9. Update guards (HH:MM idle window, pubkey, proxy URL, github token ref)
        if let Err(e) = parse_hhmm(&self.update.idle_window_start) {
            errors.push(format!("invalid update.idle_window_start: {e}"));
        }
        if let Err(e) = parse_hhmm(&self.update.idle_window_end) {
            errors.push(format!("invalid update.idle_window_end: {e}"));
        }
        if let Some(ref pk) = self.update.publisher_pubkey_hex
            && let Err(e) = verify_ed25519_pubkey_hex(pk)
        {
            errors.push(format!("invalid update.publisher_pubkey_hex: {e}"));
        }
        if let Some(ref proxy) = self.update.proxy_url
            && let Err(e) = validate_url_field(
                proxy,
                "update.proxy_url",
                &["http", "https", "socks5", "socks5h"],
            )
        {
            errors.push(e.to_string());
        }
        if let Some(ref tok) = self.update.github_token_ref
            && let Err(e) = tok.validate("update.github_token_ref")
        {
            errors.push(e.to_string());
        }

        // Non-fatal advisories
        if self.control_mcp.enabled
            && self.identity.admin_bearer_token.is_none()
            && self.identity.admin_session_secret.is_none()
        {
            warnings.push(
                "control_mcp is enabled without admin_bearer_token or admin_session_secret"
                    .to_string(),
            );
        }
        if self.update.enabled && self.update.publisher_pubkey_hex.is_none() {
            warnings.push(
                "update.enabled is true without update.publisher_pubkey_hex; signed updates cannot be applied until a publisher key is configured"
                    .to_string(),
            );
        }

        ValidationReport {
            valid: errors.is_empty(),
            errors,
            warnings,
        }
    }
}
