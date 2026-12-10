use crate::redact::redact_text;
use anyhow::{Context, Result, bail};
use std::net::IpAddr;
use std::time::Duration;
use url::Url;

pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    let clean = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    clean.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

pub fn build_http_client(
    user_agent: &str,
    proxy_url: Option<&str>,
    timeout: Duration,
    no_proxy_when_unset: bool,
    disable_keepalive: bool,
) -> Result<reqwest::Client> {
    let connect_timeout = timeout.min(Duration::from_secs(10));
    let mut builder = reqwest::Client::builder()
        .user_agent(user_agent)
        .connect_timeout(connect_timeout)
        .timeout(timeout);

    if disable_keepalive {
        builder = builder.pool_max_idle_per_host(0);
    }

    if let Some(raw_proxy) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = Url::parse(raw_proxy)
            .with_context(|| format!("invalid proxy URL '{}'", redact_text(raw_proxy)))?;
        if !matches!(parsed.scheme(), "http" | "https" | "socks5" | "socks5h") {
            bail!(
                "unsupported proxy scheme '{}' (expected http, https, socks5, or socks5h)",
                parsed.scheme()
            );
        }
        let proxy = reqwest::Proxy::all(raw_proxy).with_context(|| {
            format!(
                "failed configuring reqwest proxy '{}'",
                redact_text(raw_proxy)
            )
        })?;
        builder = builder.proxy(proxy);
    } else if no_proxy_when_unset {
        builder = builder.no_proxy();
    }

    builder.build().context("failed building HTTP client")
}

pub fn build_update_http_client(
    user_agent: &str,
    proxy_url: Option<&str>,
) -> Result<reqwest::Client> {
    build_http_client(
        user_agent,
        proxy_url,
        Duration::from_secs(120),
        false,
        false,
    )
}
