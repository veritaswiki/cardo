# Cardo Engineering Contract (`AGENTS.md`)

High-signal invariants for every coding agent working in this repository.

## Required Verification Gates

Run before committing any change (all must exit 0):

```bash
bash scripts/check-rust-l1.sh crates                      # Rust L1 ratchet: 0 error(s)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd web && npm run typecheck && npm test && npm run build && cd ..
node scripts/check-governance.mjs                         # static zero-leak & boundary scan
```

## Rust L1 Zero-Error Ratchet

- **Memory & panic hygiene**: `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `dbg_macro = "deny"`, `todo = "deny"`. Zero production `.unwrap()`; return `Result` and propagate with `?` (`// INVARIANT:` only for provable invariants).
- **UTF-8 & slice safety**: avoid direct range slicing on untrusted/UTF-8 text; use `.get(..)` or char-boundary helpers (`// SLICE-SAFE:` only when proven).
- **Async executor hygiene**: never call `std::sync::{Mutex,RwLock}`, `std::thread::sleep`, or `std::fs::*` in async paths; use `tokio::fs`, `arc-swap` / `tokio::sync`, or `spawn_blocking` (`// ASYNC-SYNC-OK:` only for documented sync helpers/Drop).
- **Zeroize hygiene**: never hand-roll `ptr::write_bytes` or bypass `Drop` (`mem::forget`/`ManuallyDrop::new`/`Box::leak`) in secret-bearing modules.
- **Zero prose comments**: production code must contain zero human prose comments (`//`, `///`, `//!`, `/* */`, `#`); rely on self-explanatory naming, types, and structure, keeping ONLY machine-parsed compiler/L1 directives (`// SAFETY:`, `// INVARIANT:`, `// SLICE-SAFE:`, `// ASYNC-SYNC-OK:`, `@ts-*`, `SPDX`). Track `total_loc` and non-comment `code_sloc` separately during code-reduction accounting.

## Core Security & Architecture Invariants

- **Subprocess exec (`cardo_core::exec::run_cmd`)**: zero raw `std/tokio::process::Command::new` or `sh -c`; enforce argv allowlist, canonicalized binary resolution, env blocklist, and fail-closed hard timeouts.
- **MCP & AI Pipe policy**: enforce fail-closed router limits, write-operation acronym/token bypass protection, plan hash integrity, and 3-tier Cardo MCP guardrails (`read` -> `plan_config` -> `apply_plan`/`rollback` with `0600` backups & auto-rollback).
- **Storage, telemetry & redaction**: clamp SQLite `LIMIT` against integer overflow, keep probe log tailing bounded & UTF-8-safe, route all logs/errors through `cardo_core::redact` (`scrub_text`), keep data dirs `0700` and secrets `0600`, and never commit real emails, PII, private IPs, or keys (use `example.com`/`cardo.example` and `100.64.x.x`/`127.0.0.1`).
- **Acyclic crates & dual-plane isolation**: keep `cardo-core` -> `cardo-modules`/`cardo-probe` -> `cardo-kernel` strictly acyclic (`cardo-core` never depends on `axum`/`rusqlite`/UI); never block the Yang data plane with Yin storage/probe/update work (`arc-swap` atomic hot-reload).
- **Platform & updater boundaries**: Android stays Plan-2 zero-`VpnService` loopback (`127.0.0.1`, never `BIND_VPN_SERVICE`); self-updates require SHA-256 + Ed25519 verification + idle gate + `.bak` rollback; keep core kernel zero-coupled while allowing optional `AiPipe` / `Portal` configuration to connect loosely to external MCP/HTTP upstreams over standard profiles.
- **Web Pack 3 craft**: limit UI to 4 pages (`Hub`, `Network`, `AI Connect`, `Logs`) per [DESIGN.md](DESIGN.md) (no external CDN, no `transition: all`, no `!important`, bounded formatting, cancellable resource polling, zero JSX secret leaks), verified by `web/test/*`.

## Delivery & Three-Lane SSOT

- **Green-lane PRs**: Reversible `feature`/`fix`/`chore` PRs are authorized to `git push`, squash-merge, and immediately clean up their worktree once all local gates, GitHub CI, and (for UI/layout changes) `xhigh` 2× DPR dual-state blind review pass (narrow explicit exemption only for pure computed-value-equivalent CSS token swaps).
- **Red-lane (explicit human approval required)**: Publishing releases or modifying/restarting `cardo.service` or other host services.
- **Never touch Magpie `agy` plugins**: Do not modify, switch, or reinstall any Magpie `agy` plugin or config.
- **Keep repo portable**: Never commit host-specific absolute home paths or real private emails into code, tests, or docs.
