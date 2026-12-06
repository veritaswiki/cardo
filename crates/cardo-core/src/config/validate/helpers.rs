//! Bind-host, URL scheme, loopback proxy, and OAuth slug validation helpers.

use crate::update::is_loopback_host;
use anyhow::{Context, Result, bail};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::Url;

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

pub(super) fn validate_url_field(raw: &str, field: &str, allowed_schemes: &[&str]) -> Result<()> {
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

pub(super) fn is_valid_oauth_slug(raw: &str) -> bool {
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

pub(super) fn validate_loopback_proxy_url(raw: &str, field: &str) -> Result<()> {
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
