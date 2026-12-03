//! Safe external command runner: explicit binary allowlist, argv array (zero
//! shell invocation), null stdin, `kill_on_drop(true)`, hard wall-clock timeout,
//! and mandatory output/error redaction.

use crate::redact::redact_text;
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;
use tokio::time::timeout;

/// Canonical allowlist of read-only / system inspection programs permitted via `run_cmd`.
pub const DEFAULT_ALLOWED_PROGRAMS: &[&str] = &[
    "systemctl",
    "journalctl",
    "tailscale",
    "df",
    "uname",
    "hostname",
    "ss",
    "ip",
    "cloudflared",
];

const FORBIDDEN_SHELLS: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "ash",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

fn validate_program_against_allowlist(program: &str, allowlist: &[&str]) -> Result<()> {
    if program.is_empty() || program.contains('\0') || program.chars().any(char::is_whitespace) {
        bail!("invalid program name");
    }

    let base_name = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();
    if FORBIDDEN_SHELLS.contains(&base_name.as_str()) {
        bail!("shell invocation ('{base_name}') is strictly forbidden");
    }

    let allowed = allowlist.iter().any(|entry| {
        *entry == program
            || Path::new(program)
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|name| name == *entry && !program.contains(".."))
    });
    if !allowed {
        bail!(
            "program '{}' is not in the execution allowlist",
            redact_text(program)
        );
    }
    Ok(())
}

/// Canonical safe command runner checked against `DEFAULT_ALLOWED_PROGRAMS`.
pub async fn run_cmd(
    program: &str,
    args: &[&str],
    envs: Option<&HashMap<String, String>>,
    timeout_secs: u64,
) -> Result<CmdOutput> {
    run_cmd_with_allowlist(program, args, envs, timeout_secs, DEFAULT_ALLOWED_PROGRAMS).await
}

/// Safe command runner checked against an explicit caller-provided allowlist.
/// Shell interpreters (`sh`, `bash`, etc.) are rejected even if included in `allowlist`.
#[allow(clippy::disallowed_methods)]
pub async fn run_cmd_with_allowlist(
    program: &str,
    args: &[&str],
    envs: Option<&HashMap<String, String>>,
    timeout_secs: u64,
    allowlist: &[&str],
) -> Result<CmdOutput> {
    validate_program_against_allowlist(program, allowlist)?;

    for arg in args {
        if arg.contains('\0') {
            bail!("command argument must not contain NUL bytes");
        }
    }

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    if let Some(env_map) = envs {
        for (k, v) in env_map {
            cmd.env(k, v);
        }
    }

    let child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {}", redact_text(program)))?;

    let effective_timeout = Duration::from_secs(timeout_secs.max(1));
    let output = match timeout(effective_timeout, child.wait_with_output()).await {
        Ok(res) => res.with_context(|| format!("failed waiting for {}", redact_text(program)))?,
        Err(_) => bail!(
            "{} timed out after {}s",
            redact_text(program),
            effective_timeout.as_secs()
        ),
    };

    Ok(CmdOutput {
        status_code: output.status.code().unwrap_or(-1),
        stdout: redact_text(&String::from_utf8_lossy(&output.stdout)),
        stderr: redact_text(&String::from_utf8_lossy(&output.stderr)),
    })
}

/// Waits for `SIGINT` (Ctrl-C) or `SIGTERM` (systemd service stop).
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn blocks_shells_and_unlisted_programs() {
        let err_sh = run_cmd("sh", &["-c", "echo hi"], None, 2)
            .await
            .unwrap_err();
        assert!(err_sh.to_string().contains("forbidden"));

        let err_sh_custom = run_cmd_with_allowlist("bash", &["-c", "id"], None, 2, &["bash"])
            .await
            .unwrap_err();
        assert!(err_sh_custom.to_string().contains("forbidden"));

        let err_unlisted = run_cmd("echo", &["hi"], None, 2).await.unwrap_err();
        assert!(err_unlisted.to_string().contains("allowlist"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn allowlisted_command_redacts_output_and_enforces_timeout() {
        let tok = ["sk", "-", "secret1234567890abcdef"].concat();
        let out = run_cmd_with_allowlist("printf", &["%s", &tok], None, 2, &["printf"])
            .await
            .unwrap();
        assert_eq!(out.status_code, 0);
        assert_eq!(out.stdout, "[REDACTED_TOKEN]");

        let err = run_cmd_with_allowlist("sleep", &["5"], None, 1, &["sleep"])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"));
    }
}
