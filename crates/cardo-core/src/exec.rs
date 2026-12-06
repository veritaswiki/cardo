//! Safe external command runner: explicit binary allowlist, argv array (zero
//! shell invocation), null stdin, `kill_on_drop(true)`, hard wall-clock timeout,
//! and mandatory output/error redaction.

use crate::redact::redact_text;
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Component, Path};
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

/// Maximum permitted command wall-clock timeout in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 300;

const TRUSTED_SYSTEM_BIN_DIRS: &[&str] = &["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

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

const FORBIDDEN_ENV_KEYS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_DEBUG",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "BASH_ENV",
    "ENV",
    "IFS",
    "PROMPT_COMMAND",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

fn validate_program_against_allowlist(program: &str, allowlist: &[&str]) -> Result<()> {
    if allowlist.is_empty() {
        bail!("execution allowlist must not be empty");
    }

    if program.is_empty() || program.contains('\0') || program.chars().any(char::is_whitespace) {
        bail!("invalid program name");
    }

    let base_name = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program)
        .rsplit('\\')
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    let stripped_name = base_name.strip_suffix(".exe").unwrap_or(&base_name);
    if FORBIDDEN_SHELLS.contains(&base_name.as_str()) || FORBIDDEN_SHELLS.contains(&stripped_name) {
        bail!("shell invocation ('{base_name}') is strictly forbidden");
    }

    let path = Path::new(program);
    if program.contains("..")
        || program.ends_with('/')
        || program.ends_with('\\')
        || program
            .split(['/', '\\'])
            .any(|seg| seg == "." || seg == "..")
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        bail!("invalid program path '{}'", redact_text(program));
    }

    let allowed = allowlist.iter().any(|entry| {
        if entry.is_empty() {
            return false;
        }
        if entry.contains('/') || entry.contains('\\') {
            program == *entry
        } else {
            program == *entry
                || (!program.contains("//")
                    && path.is_absolute()
                    && path.parent().is_some_and(|parent| {
                        TRUSTED_SYSTEM_BIN_DIRS
                            .iter()
                            .any(|dir| parent == Path::new(dir))
                    })
                    && path.file_name() == Some(OsStr::new(*entry)))
        }
    });
    if !allowed {
        bail!(
            "program '{}' is not in the execution allowlist",
            redact_text(program)
        );
    }
    Ok(())
}

fn validate_envs(envs: &HashMap<String, String>) -> Result<()> {
    for (k, v) in envs {
        if k.is_empty() || k.contains('=') || k.contains('\0') {
            bail!("invalid environment variable key");
        }
        if v.contains('\0') {
            bail!(
                "invalid environment variable value for '{}'",
                redact_text(k)
            );
        }
        let upper = k.to_ascii_uppercase();
        if FORBIDDEN_ENV_KEYS.contains(&upper.as_str()) {
            bail!("forbidden environment variable '{}'", redact_text(k));
        }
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

    if timeout_secs == 0 || timeout_secs > MAX_TIMEOUT_SECS {
        bail!("command timeout must be between 1 and {MAX_TIMEOUT_SECS} seconds");
    }

    for arg in args {
        if arg.contains('\0') {
            bail!("command argument must not contain NUL bytes");
        }
    }

    if let Some(env_map) = envs {
        validate_envs(env_map)?;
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

    let effective_timeout = Duration::from_secs(timeout_secs);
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

    #[test]
    fn allowlist_blocks_path_spoofing_and_enforces_exact_path_entries() {
        for spoofed in [
            "/tmp/evil/uname",
            "./uname",
            "sub/uname",
            "/usr/bin/./uname",
            "/usr/bin/../bin/uname",
            "/usr/bin/uname/",
        ] {
            assert!(
                validate_program_against_allowlist(spoofed, DEFAULT_ALLOWED_PROGRAMS).is_err(),
                "spoofed program '{spoofed}' must be rejected"
            );
        }

        assert!(
            validate_program_against_allowlist("/usr/bin/uname", DEFAULT_ALLOWED_PROGRAMS).is_ok()
        );
        assert!(validate_program_against_allowlist("uname", DEFAULT_ALLOWED_PROGRAMS).is_ok());

        let path_allowlist = &["/opt/app/tool"];
        assert!(validate_program_against_allowlist("/opt/app/tool", path_allowlist).is_ok());
        assert!(validate_program_against_allowlist("tool", path_allowlist).is_err());
        assert!(validate_program_against_allowlist("/tmp/tool", path_allowlist).is_err());

        let empty_err = validate_program_against_allowlist("uname", &[]).unwrap_err();
        assert!(empty_err.to_string().contains("must not be empty"));
    }

    #[test]
    fn forbids_shell_variants_even_when_allowlisted() {
        for shell in ["/usr/bin/BASH", "pwsh.exe", "./zsh"] {
            let err = validate_program_against_allowlist(shell, &[shell]).unwrap_err();
            assert!(
                err.to_string().contains("forbidden"),
                "shell variant '{shell}' must be forbidden, got: {err}"
            );
        }
    }

    #[test]
    fn validate_envs_blocks_dangerous_and_malformed_entries_without_leaking_values() {
        let secret_val = "DO_NOT_ECHO_THIS_ENV_VALUE_98765";

        for bad_key in [
            "ld_preload",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "BASH_ENV",
            "",
            "BAD=KEY",
        ] {
            let mut envs = HashMap::new();
            envs.insert(bad_key.to_string(), secret_val.to_string());
            let err = validate_envs(&envs).unwrap_err().to_string();
            assert!(
                !err.contains(secret_val),
                "error for key '{bad_key}' must not leak env value: {err}"
            );
        }

        let nul_val = format!("{secret_val}\0tail");
        let mut nul_envs = HashMap::new();
        nul_envs.insert("LC_ALL".to_string(), nul_val);
        let err_nul = validate_envs(&nul_envs).unwrap_err().to_string();
        assert!(
            !err_nul.contains(secret_val),
            "error for NUL env value must not leak env value: {err_nul}"
        );

        let mut safe_envs = HashMap::new();
        safe_envs.insert("LC_ALL".to_string(), "C".to_string());
        safe_envs.insert("LANG".to_string(), "C.UTF-8".to_string());
        safe_envs.insert("TZ".to_string(), "UTC".to_string());
        assert!(validate_envs(&safe_envs).is_ok());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn enforces_explicit_timeout_bounds() {
        let err_zero = run_cmd("uname", &["-s"], None, 0).await.unwrap_err();
        assert!(err_zero.to_string().contains("timeout"));

        let err_over = run_cmd("uname", &["-s"], None, MAX_TIMEOUT_SECS + 1)
            .await
            .unwrap_err();
        assert!(err_over.to_string().contains("timeout"));

        let ok = run_cmd("uname", &["-s"], None, 1).await.unwrap();
        assert_eq!(ok.status_code, 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rejects_traversal_shell_and_non_allowlisted_programs() {
        let bad_programs = [
            "",
            "   ",
            "sh",
            "/bin/sh",
            "bash",
            "../uname",
            "/usr/bin/../bin/sh",
            "uname;id",
            "uname\0",
            "curl",
        ];
        for prog in bad_programs {
            assert!(
                run_cmd(prog, &[], None, 1).await.is_err(),
                "disallowed program '{prog}' must be rejected fail-closed"
            );
        }

        let blocked_env_keys = [
            "LD_PRELOAD",
            "ld_preload",
            "DYLD_INSERT_LIBRARIES",
            "BASH_ENV",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "PYTHONSTARTUP",
            "IFS",
            "PROMPT_COMMAND",
        ];
        for key in blocked_env_keys {
            let mut envs = HashMap::new();
            envs.insert(key.to_string(), "1".to_string());
            assert!(
                validate_envs(&envs).is_err(),
                "blocked env key '{key}' must be rejected"
            );
        }
    }
}
