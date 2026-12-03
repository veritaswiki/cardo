# Cardo Architectural Governance Backlog (`docs/governance/BACKLOG.md`)

> Prioritized, batch-organized task pool derived from Phase 0 audits (`#17`, `#18`, `#19`) and governed by `ADR-001` through `ADR-008`.
> Status Legend: `DONE (<sha>)` · `IN_PROGRESS` · `NEEDS_DECISION`

---

## Batch B0 — Living Governance Baseline (`DONE`)

| ID | Batch | Priority | Area | Target Files | Deletion Target | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GOV-B0-01` | B0 | P0 | Governance Docs | `docs/governance/{ARCHITECTURE_MAP,ADR,BACKLOG,PROGRESS}.md` | None (establishes baseline & deletion ledger) | Zero-leak scan + 100% factual parity with `#17`/`#18`/`#19` | `DONE (e1c9508)` |

---

## Batch B1 — Canonical `cardo-core` Primitives, P0 Security Fixes, Self-Updater Unification & Pruning (`DONE`)

> Reference: `ADR-001` · Commit: `767aa58` · Independent review catches fixed (`#33/#34`).

| ID | Batch | Priority | Area | Target Files | Deletion Target | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GOV-B1-01` | B1 | P0 | Security / Redaction | `crates/cardo-core/src/redact.rs` | Broken Regex #7 `\b` mismatch | All 23 `SENSITIVE_JSON_KEYS` redacted in JSON + unquoted/hyphenated/quoted text | `DONE (767aa58)` |
| `GOV-B1-02` | B1 | P0 | Core Crypto & `0600` IO | `crates/cardo-core/src/{crypto,module,update}.rs`, `crates/cardo-modules/src/identity.rs`, `crates/cardo-kernel/src/store.rs` | Ed25519 in `module.rs`; `random_base64url`/`hmac_sha256_b64url` in `identity.rs`; `set_file_0600` in `store.rs`; duplicate atomic write | `ReplayGuard` cap (`16_384`) + dynamic `window_secs`; symlink-safe `set_file_0600` (`#33/#34`) | `DONE (767aa58)` |
| `GOV-B1-03` | B1 | P0 | Wire DTO SSOT & `Severity` | `crates/cardo-core/src/model.rs`, `crates/cardo-kernel/src/{api,store,state}.rs`, `crates/cardo-modules/src/{ledger,portal,control_mcp,ai_pipe}.rs`, `crates/cardo-probe/src/lib.rs` | 6 duplicated enum-str / severity-rank / log-severity helpers; `ApiEnvelope::ok_with_warnings`; DTOs in `api.rs:51-73` | `cargo test --workspace` + `Severity` rank & `infer_from_log_line` tests | `DONE (767aa58)` |
| `GOV-B1-04` | B1 | P0 | Typed Config, `SecretRef` & Path/Auth Helpers | `crates/cardo-core/src/config.rs`, `crates/cardo-modules/src/{vault_ref,identity,ingress,ai_pipe,ledger}.rs`, `crates/cardo-kernel/src/{main,state,proxy,api}.rs`, `crates/cardo-probe/src/lib.rs` | `state.rs::resolve_secret_direct`; `proxy.rs::match_profile_in_config`; CLI & probe insecure secret readers; `oauth_state.json` drift | Reject unknown `auth_scheme` typos; enforce `0600` + `#json:`/`#env:` in CLI/probe; unified `Bearer ` header test | `DONE (767aa58)` |
| `GOV-B1-05` | B1 | P1 | Self-Updater & HTTP Client Unification | `crates/cardo-core/src/update.rs`, `crates/cardo-kernel/src/updater.rs`, `crates/cardo-probe/src/lib.rs`, `crates/cardo-modules/src/{identity,ingress}.rs` | 304-LOC duplicated updater in `cardo-probe/src/lib.rs`; 3 duplicate HTTP client builders & loopback checks; silent `ENOEXEC` swallow | Real executable delta upgrade + corrupt `ENOEXEC` rejection + `e.without_url()` URL redaction (`#33/#34`) | `DONE (767aa58)` |
| `GOV-B1-06` | B1 | P0 | Sandbox Ceiling, Dead Code & Cargo Cleanup | `Cargo.toml`, `Cargo.lock`, `crates/*/Cargo.toml`, `crates/cardo-{core,modules,kernel}/src/**` | `unused_workspace_dependencies = "allow"`; 10+ unused deps/features (`rt-multi-thread` & `tempfile` off `cardo-probe`); 14 dead items | Escalated signed manifest rejected test; `cargo clippy --workspace --all-targets -- -D warnings` (63/63) | `DONE (767aa58)` |

---

## Batch B2 — Single-Owner State, Yang Safety, Graceful Drain, Probe/Deploy Reliability & Real-Module Integration (`DONE`)

> Reference: `ADR-002` + `ADR-008` · Commit: `56c6b87` · Independent review catches fixed (`#38/#39`).

| ID | Batch | Priority | Area | Target Files | Deletion Target | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GOV-B2-01` | B2 | P0 | Config Backup / Plan / Rollback Single Owner | `crates/cardo-core/src/config.rs`, `crates/cardo-kernel/src/{state,store,api}.rs`, `crates/cardo-modules/src/control_mcp.rs` | `KernelState::{previous_runtime, write_config_backup, rollback_runtime}`; premature backup/status in `control_mcp`; `api.rs:640` bypass | `allow_apply=false` blocks HTTP & MCP rollback; failed self-check leaves 0 backups; `control-plans.json` merge + `tokio::join!` TOCTOU concurrency tests (`#38/#39`) | `DONE (56c6b87)` |
| `GOV-B2-02` | B2 | P0 | Logs & Pulses Single Owner (`KernelStore`) | `crates/cardo-core/src/model.rs`, `crates/cardo-kernel/src/{store,state,api}.rs`, `crates/cardo-modules/src/{ledger,control_mcp}.rs` | `KernelState::recent_pulses`; `DefaultLedger::{pulses, entry_is_error, matches_query}`; un-deduped diagnostics append; per-row sync `DELETE` | 0 duplicates in `/api/diagnostics`; `source=probe` SQLite query; `spawn_blocking` + periodic `prune_expired`; real filtered `cardo_logs_query` | `DONE (56c6b87)` |
| `GOV-B2-03` | B2 | P0 | Heartbeats & Module Alerts Single Owner | `crates/cardo-core/src/module.rs`, `crates/cardo-modules/src/{mesh,portal}.rs`, `crates/cardo-kernel/src/{state,store,api}.rs` | `KernelState::heartbeats`; `merge_persisted_heartbeats`; duplicate module alert loop in `state.rs` | Stale SQLite heartbeat stays `reachable: false` via `ingest_probe_heartbeat_at`; 1 alert per degraded module; `hub_snapshot` invalidated | `DONE (56c6b87)` |
| `GOV-B2-04` | B2 | P0 | Yang Proxy Safety & Decoupled Drain | `crates/cardo-kernel/src/{proxy,lib,state,api}.rs` | Silent `unwrap_or_default()` 200 OK on model read failure; wall-clock `last_activity_epoch`; shared shutdown channel race | `502`/`504` body safety; SSE `tx.closed()` + `borrow_and_update()`; decoupled `pulse_shutdown_tx`; `keepalive_client.no_proxy()`; dynamic `max_request_body_bytes` (`#38/#39`) | `DONE (56c6b87)` |
| `GOV-B2-05` | B2 | P0 | Live Daemon `IdleGate`, Probe Tailer & Deploy | `crates/cardo-kernel/src/{main,updater}.rs`, `crates/cardo-probe/src/lib.rs`, `deploy/{cardo-update.service,cardo-probe.service,README.md}` | Hardcoded `active_streams: 0` in `cardo self-update --apply`; lossy `offset += n` before `.take(200)` in probe tailer | `probe_local_daemon_health` `/healthz` idle-gate deferral; newline/UTF-8 boundary tailer + keepalive drain; `systemd-journal` group added | `DONE (56c6b87)` |
| `GOV-B6-01` | B2 | P2 | Real-Module Kernel Integration Tests *(pulled forward into B2)* | `crates/cardo-kernel/tests/kernel_integration.rs` | 360-LOC Wave 2 mock structs (`TestIdentity`, `TestAiPipe`, `TestControlMcp`) | `cargo test --workspace` (66/66) running real `build_default_modules` + state/concurrency/security regressions | `DONE (56c6b87)` |

---

## Batch B3 — Deep Module Decomposition & Live `VaultRef` Indirection (`DONE`)

> Reference: `ADR-003` · Commit: `fa0a03d` · Approved cleanly (`#43`).

| ID | Batch | Priority | Area | Target Files | Deletion Target | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GOV-B3-01` | B3 | P1 | Core Config Split | `crates/cardo-core/src/config/{mod,secret_ref,schema,validate,diff}.rs` | Monolithic `cardo-core/src/config.rs` | `cargo fmt/clippy/test` (100% `pub use` preserved) | `DONE (fa0a03d)` |
| `GOV-B3-02` | B3 | P1 | Identity Submodule Split | `crates/cardo-modules/src/identity/{mod,admin_bearer,amp_jwt,oauth_store,oauth_server,oauth_http,tests}.rs` | Monolithic `cardo-modules/src/identity.rs` (3,383 LOC) | `cargo fmt/clippy/test` + full OAuth/JWT/Bearer suite | `DONE (fa0a03d)` |
| `GOV-B3-03` | B3 | P1 | AiPipe Split & Zero Cross-Slot Imports | `crates/cardo-modules/src/ai_pipe/{mod,mcp_policy,model_router}.rs`, `crates/cardo-modules/src/snippets.rs`, `crates/cardo-modules/src/control_mcp.rs` | Monolithic `ai_pipe.rs`; `use crate::ai_pipe::DefaultAiPipe` in `control_mcp.rs` | Zero cross-slot imports across all 8 Bagua slots | `DONE (fa0a03d)` |
| `GOV-B3-04` | B3 | P1 | Kernel `api/` & `proxy/` Split + 100% `vault_ref` Redaction | `crates/cardo-kernel/src/{http_util.rs,api/{mod,admin,control,probe,oauth}.rs,proxy/{mod,mcp,models}.rs}` | Monolithic `api.rs` & `proxy.rs`; 30 unredacted `ApiEnvelope::err` blocks | `vault.extra_redact_patterns` integration test across `api/control` & `proxy/models` | `DONE (fa0a03d)` |
| `GOV-B3-05` | B3 | P1 | Live `VaultRefSlot` Hot-Swap Indirection | `crates/cardo-modules/src/{lib,registry}.rs`, sibling slots | Boot-time raw `Arc<dyn VaultRefSlot>` capture | `hot_swapping_vault_ref_immediately_takes_effect_in_sibling_slots` (67/67) | `DONE (fa0a03d)` |

---

## Batch B4 — Web Deep Primitives, Wire/Runtime/Light-Mode Fixes, CSS Hygiene & AST Guardrails (`DONE`)

> Reference: `ADR-005` + client side of `ADR-004` · Commit: `39e5051` · Independent review catches fixed (`#28/#29`).

| ID | Batch | Priority | Area | Target Files | Deletion Target | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GOV-B4-01` | B4 | P0 | Wire Error `data`, `HealthzResponse` & Type Hygiene | `web/src/types/cardo.ts`, `web/src/api/client.ts`, `web/src/views/AiConnectView.tsx` | Unused non-wire TS mirrors (`Endpoint`, `Policy`, `Plane`, `EndpointKind`, `TransportKind`); phantom `"rolled_back"` branch; 12-char `plan_id` slicing | HTTP 422 `CardoApiError<ApplyReceipt>.data` & `fetchHealthz` unit tests | `DONE (39e5051)` |
| `GOV-B4-02` | B4 | P0 | 3 Deep Shared Web Primitives | `web/src/components/Drawer.tsx`, `web/src/lib/{useResource,useCopyFeedback}.ts`, `web/src/App.tsx`, `web/src/views/*.tsx` | 3× drawer shells & Escape effects; 4× fetch/abort/poll state machines; 2× copy handlers (incl. HTTP crash) | Focus trap `insidePanel`/IME/pointerdown, `Object.is` `deps`/visibility, `mountedRef`/`copySeqRef` (`#28/#29`) | `DONE (39e5051)` |
| `GOV-B4-03` | B4 | P0 | SPA Routing, Thresholds, Overflow & A11y | `web/src/App.tsx`, `web/src/views/{HubView,NetworkView,AiConnectView,LogsView}.tsx` | Hash-only `replaceState` routing; 15s refresh jitter; duplicate `HubView` capsule controls; 3-way steal% drift | `resolvePageRoute`/`pageToPath` unit tests + `npm run build` | `DONE (39e5051)` |
| `GOV-B4-04` | B4 | P1 | CSS Token Hygiene & Light-Mode Fix | `web/src/styles/{tokens,app}.css`, `web/src/components/Primitives.tsx`, `web/src/views/*.tsx` | Dead `.sr-only`; 4 hardcoded colors (Light Mode hover bug); `.inline-error`/`.inline-notice`/`.confirm-bar`; inline `maxHeight` | Zero hardcoded colors, zero unused/undefined tokens, explicit `color-scheme` | `DONE (39e5051)` |
| `GOV-B4-05` | B4 | P1 | Upgraded Web Guardrails & Tests | `web/test/{guardrails,contracts}.test.ts` | Bypassable single-line cross-view import regex; unscanned `web/test/` | TS AST (`ts.createSourceFile`) cross-view guard + tightened transition check (`#28/#29`; 20/20 Vitest) | `DONE (39e5051)` |

---

## Batch B5 — Bidirectional Wire Contract Lock, Enforceable Architecture Suite & Modular 10-Scenario E2E (`DONE`)

> Reference: `ADR-004` + `ADR-006` · Commit: `b9a3cab` · Independent review catches fixed (`#48/#49/#50`).

| ID | Batch | Priority | Area | Target Files | Deletion Target | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GOV-B5-01` | B5 | P0 | Golden Rust ↔ TS Wire Fixtures | `crates/cardo-core/tests/wire_contract_fixtures.rs`, `contracts/wire-fixtures.json`, `web/test/contracts.test.ts` | Hand-written TS mock-only contract assertions | 13 envelopes + 2 `probe_acks` + 30 wire DTOs + 11 enums bidirectionally locked (`#48/#49`; 21/21 Vitest) | `DONE (b9a3cab)` |
| `GOV-B5-02` | B5 | P1 | Enforceable Rust Architecture Gates | `crates/cardo-core/tests/architecture_contracts.rs`, `crates/cardo-modules/src/lib.rs`, `crates/cardo-core/src/config/mod.rs` | Substring-only Cargo check; unenforced Yang/Bagua/redaction/capability rules | Literal-aware whole-file Bagua/redaction scanners + 6 synthetic bypass self-tests (`#48/#50`; 74/74 Rust) | `DONE (b9a3cab)` |
| `GOV-B5-03` | B5 | P1 | Single-Command Governance CLI & Shared Scanner | `scripts/check-governance.mjs`, `scripts/e2e/static-scan.mjs` | Manual 7-command DoD loop; unscanned `docs/` & untracked files; silent stale `web/dist`; hardcoded host IP arrays | `node scripts/check-governance.mjs --all` (0.05s scan, 0 violations across 107 files + 3 dist assets; `#48/#49`) | `DONE (b9a3cab)` |
| `GOV-B6-02` | B5 | P2 | Modular 10-Scenario E2E Suite *(pulled forward into B5)* | `scripts/verify-e2e.mjs`, `scripts/e2e/{helpers,mocks,scenarios}.mjs` | 1,550-LOC monolithic `run()`; split-string host IP arrays; duplicated leak scanner | 10/10 scenarios (+ `v1-models`, `http-control`, `self-update`) + `--scenario` filter exit 0 (`#49/#51`) | `DONE (b9a3cab)` |

---

## Batch B6 — Final Convergence Audit & Governance Docs Closure (`DONE`)

| ID | Batch | Priority | Area | Target Files | Deletion Target | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GOV-B6-03` | B6 | P0 | Final Convergence Audit (`#54`) & Governance Docs Sync (`#55`) | `docs/governance/{ARCHITECTURE_MAP,ADR,BACKLOG,PROGRESS}.md` | Stale Phase 0 placeholders | `node scripts/check-governance.mjs --release-e2e` exit 0 (`74/74` Rust, `21/21` Web, `10/10` E2E in 4.72s, `14.11 MiB`/`6.46 MiB` RSS) + `main` (`8ae9a63`) clean + `arch-reviewer` `CONVERGED` verdict | `DONE` |

---

## Pending Product Decisions (`NEEDS_DECISION` — `ADR-007`)

| ID | Batch | Priority | Area | Target Files | Deletion Target | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `DEC-01` | — | P1 | `rate_limit_rpm` & `health_url` Wiring vs Deferral | `crates/cardo-modules/src/{ai_pipe,portal}.rs`, `crates/cardo-core/src/config/` | Dead `health_cache` already pruned in `767aa58`; prune or wire schema fields per decision | Unit + E2E rate-limit / portal health probe test if wired | `NEEDS_DECISION` |
| `DEC-02` | — | P1 | Desktop UI Admin Auth Session Flow vs Reverse-Proxy Auth | `crates/cardo-kernel/src/api/`, `web/src/api/client.ts`, `web/src/App.tsx` | None (keep zero user-account bloat) | Authenticated UI E2E flow if session exchange chosen | `NEEDS_DECISION` |
| `DEC-03` | — | P2 | UI Copy Language Unification (`LogsView` Chinese label) | `web/src/views/LogsView.tsx` | Mixed-language copy | `web/test/contracts.test.ts` + visual check | `NEEDS_DECISION` |
| `DEC-04` | — | P1 | `POST /api/control/plan` Invalid-YAML Contract (HTTP 400 vs `PlanReceipt`) | `crates/cardo-modules/src/control_mcp.rs`, `crates/cardo-kernel/src/api/control.rs`, `web/src/views/AiConnectView.tsx` | Delete unreachable `diff.valid === false` UI branch if keeping HTTP 400 | Golden fixture + `kernel_integration` + UI contract test | `NEEDS_DECISION` |
| `DEC-05` | — | P1 | `cardo self-update` Systemd Restart & 10s `/healthz` Auto-Rollback | `crates/cardo-kernel/src/{main,updater}.rs`, `deploy/cardo-update.service` | Ad-hoc shell restart glue if unified under `--restart-unit` | Local mock restart + `.bak` rollback test | `NEEDS_DECISION` |
| `DEC-06` | — | P2 | Phase 2 Config Schema Placeholders (`PortalConfig.title`, `IngressConfig.cloudflare_*`, `endpoint_id`, `expected_services`) & Client Parity | `crates/cardo-core/src/config/`, `web/src/api/client.ts` | Unread schema fields / unused `fetchModules` & `fetchUpdateStatus` if pruned | `cardo validate` + `wire_contract_fixtures` | `NEEDS_DECISION` |
