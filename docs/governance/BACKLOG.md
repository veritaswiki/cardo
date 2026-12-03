# Cardo Architectural Governance Backlog (`docs/governance/BACKLOG.md`)

> Prioritized, batch-organized task pool derived from Phase 0 audits (`#17`, `#18`, `#19`) and governed by `ADR-001` through `ADR-008`.
> Status Legend: `DONE` · `IN_PROGRESS` · `TODO` · `NEEDS_DECISION`

---

## Batch B0 — Living Governance Baseline (`DONE`)

| ID | Batch | Priority | Area | Target Files | Deletion Target | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GOV-B0-01` | B0 | P0 | Governance Docs | `docs/governance/{ARCHITECTURE_MAP,ADR,BACKLOG,PROGRESS}.md` | None (establishes baseline & deletion ledger) | Zero-leak scan + 100% factual parity with `#17`/`#18`/`#19` | `DONE` |

---

## Batch B1 — Canonical `cardo-core` Primitives, P0 Security Fixes, Self-Updater Unification & Pruning (`IN_PROGRESS`)

> Reference: `ADR-001` · Assigned worker: `rust-governor` (`#23`).

| ID | Batch | Priority | Area | Target Files | Deletion Target | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GOV-B1-01` | B1 | P0 | Security / Redaction | `crates/cardo-core/src/redact.rs` | Broken Regex #7 `\b` mismatch | Unit test verifying 100% of `SENSITIVE_JSON_KEYS` redacted in JSON + unquoted text | `IN_PROGRESS` |
| `GOV-B1-02` | B1 | P0 | Core Crypto & `0600` IO | `crates/cardo-core/src/{crypto,module,update}.rs`, `crates/cardo-modules/src/identity.rs`, `crates/cardo-kernel/src/store.rs` | Ed25519 in `module.rs`; `random_base64url`/`hmac_sha256_b64url` in `identity.rs`; `set_file_0600` in `store.rs`; duplicate atomic write in `update.rs` | `cargo fmt/clippy/test` + `ReplayGuard` cap (`16_384`) & dynamic `window_secs` tests | `IN_PROGRESS` |
| `GOV-B1-03` | B1 | P0 | Wire DTO SSOT & `Severity` | `crates/cardo-core/src/model.rs`, `crates/cardo-kernel/src/{api,store,state}.rs`, `crates/cardo-modules/src/{ledger,portal,control_mcp,ai_pipe}.rs`, `crates/cardo-probe/src/lib.rs` | 6 duplicated enum-str / severity-rank / log-severity helpers; `ApiEnvelope::ok_with_warnings`; DTOs in `api.rs:51-73` | `cargo test --workspace` + `Severity` ordering & `infer_from_log_line` tests | `IN_PROGRESS` |
| `GOV-B1-04` | B1 | P0 | Typed Config, `SecretRef` & Path/Auth Helpers | `crates/cardo-core/src/config.rs`, `crates/cardo-modules/src/{vault_ref,identity,ingress,ai_pipe,ledger}.rs`, `crates/cardo-kernel/src/{main,state,proxy,api}.rs`, `crates/cardo-probe/src/lib.rs` | `state.rs::resolve_secret_direct`; `proxy.rs::match_profile_in_config`; CLI & probe insecure secret readers; `oauth_state.json` filename drift | Reject unknown `auth_scheme` typos; enforce `0600` + `#json:`/`#env:` in CLI/probe; unified `Bearer ` header test | `IN_PROGRESS` |
| `GOV-B1-05` | B1 | P1 | Self-Updater & HTTP Client Unification | `crates/cardo-core/src/update.rs`, `crates/cardo-kernel/src/updater.rs`, `crates/cardo-probe/src/lib.rs`, `crates/cardo-modules/src/{identity,ingress}.rs` | 304-LOC duplicated updater in `cardo-probe/src/lib.rs:559-862`; 3 duplicate HTTP client builders & loopback checks; silent `ENOEXEC` swallow | `cargo test --workspace` + staged binary failure test | `IN_PROGRESS` |
| `GOV-B1-06` | B1 | P0 | Sandbox Ceiling, Dead Code & Cargo Cleanup | `Cargo.toml`, `crates/*/Cargo.toml`, `crates/cardo-core/src/{module,telemetry}.rs`, `crates/cardo-modules/src/{registry,sandbox,vault_ref,ingress,portal}.rs`, `crates/cardo-kernel/src/{updater,state,api}.rs` | `unused_workspace_dependencies = "allow"`; 10+ unused deps (`serde_yaml`, `hmac`, `sha2`, `rand`, `futures-util`, `http-body-util`, `semver`, `tower-http`, `tower`, `tempfile` in probe, `rt-multi-thread` in probe, `tracing-subscriber/json`); 14 verified 0-caller dead items | Escalated signed manifest rejected test; `cargo clippy --workspace --all-targets -- -D warnings` exit 0 | `IN_PROGRESS` |

---

## Batch B2 — Single-Owner State, Yang Safety, Graceful Drain & Probe/Deploy Reliability (`TODO`)

> Reference: `ADR-002` + `ADR-008`.

| ID | Batch | Priority | Area | Target Files | Deletion Target | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GOV-B2-01` | B2 | P0 | Config Backup / Plan / Rollback Single Owner | `crates/cardo-kernel/src/{state,store,api}.rs`, `crates/cardo-modules/src/control_mcp.rs` | Duplicate `state.rs::write_config_backup` (`cardo-config-*.yaml`); premature backup in `control_mcp`; `api.rs:640` `allow_apply=false` fallback bypass | Real-module tests: `allow_apply=false` blocks HTTP & MCP rollback; failed self-check leaves 0 backups; `recent_plans` survives reload | `TODO` |
| `GOV-B2-02` | B2 | P0 | Logs & Pulses Single Owner (`KernelStore`) | `crates/cardo-kernel/src/{store,state,api}.rs`, `crates/cardo-modules/src/{ledger,control_mcp}.rs` | `KernelState::recent_pulses`; `DefaultLedger::pulses` ring; un-deduped `export_diagnostics` append; per-row sync `DELETE` | Zero duplicates in `/api/diagnostics`; `source=probe` hits SQLite after reload; `cardo_logs_query` queries full merged history | `TODO` |
| `GOV-B2-03` | B2 | P0 | Heartbeats, Module Alerts & Ephemeral State | `crates/cardo-core/src/module.rs`, `crates/cardo-modules/src/{mesh,portal,identity,ai_pipe}.rs`, `crates/cardo-kernel/src/{state,store,api}.rs` | `KernelState::heartbeats`; `merge_persisted_heartbeats`; duplicate module alert loop in `state.rs:973-997` | Stale SQLite heartbeat stays `reachable: false` after reload; 1 alert per degraded module; heartbeat invalidates `hub_snapshot`; live OAuth/AiPipe state survives reload | `TODO` |
| `GOV-B2-04` | B2 | P0 | Yang Proxy Resource Safety & Graceful Drain | `crates/cardo-kernel/src/{proxy,lib,state,api}.rs` | Silent `unwrap_or_default()` 200 OK on model read failure; duplicated MCP/model SSE loops; wall-clock `last_activity_epoch` | SSE client disconnect releases `active_streams` promptly; model read failure returns `502`; `drain_timeout_secs` bounds SSE shutdown + flushes `pulse_rx` | `TODO` |
| `GOV-B2-05` | B2 | P0 | Daemon-Aware `IdleGate`, Probe Tailer & Deploy | `crates/cardo-kernel/src/main.rs`, `crates/cardo-probe/src/lib.rs`, `deploy/{cardo-update.service,cardo-probe.service,README.md}` | Hardcoded `active_streams: 0` in `cardo self-update --apply`; lossy `offset += n` before `.take(200)` in probe tailer | `self-update` queries `/healthz` & defers when `active_streams > 0`; probe tailer emits `>200` burst lines across ticks with 0 loss & drains HTTP body; `systemd-journal` group added | `TODO` |

---

## Batch B3 — Deep Module Decomposition & Live `VaultRef` Indirection (`TODO`)

> Reference: `ADR-003`.

| ID | Batch | Priority | Area | Target Files | Deletion Target | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GOV-B3-01` | B3 | P1 | Core Config Split | `crates/cardo-core/src/config/{mod,secret_ref,schema,validate,diff}.rs` | Monolithic `cardo-core/src/config.rs` (1,519 LOC) | `cargo fmt/clippy/test` (100% preserved `pub use` surface) | `TODO` |
| `GOV-B3-02` | B3 | P1 | Identity Submodule Split | `crates/cardo-modules/src/identity/{mod,admin_bearer,amp_jwt,oauth_store,oauth_server,oauth_http,tests}.rs` | Monolithic `cardo-modules/src/identity.rs` (3,383 LOC) | `cargo fmt/clippy/test` + OAuth/JWT/Bearer tests | `TODO` |
| `GOV-B3-03` | B3 | P1 | AiPipe Split & Zero Cross-Slot Imports | `crates/cardo-modules/src/ai_pipe/{mod,mcp_policy,model_router}.rs`, `crates/cardo-modules/src/snippets.rs`, `crates/cardo-modules/src/control_mcp.rs` | Monolithic `ai_pipe.rs` (1,312 LOC); `use crate::ai_pipe::DefaultAiPipe` in `control_mcp.rs:10`; eager SQLite query on `initialize`/`ping` | `cargo test --workspace` + zero cross-slot import check | `TODO` |
| `GOV-B3-04` | B3 | P1 | Kernel `api/` & `proxy/` Split + Mandatory `vault_ref` Redaction | `crates/cardo-kernel/src/{http_util.rs,api/{mod,admin,control,probe,oauth}.rs,proxy/{mod,mcp,models}.rs}` | Monolithic `api.rs` (1,315 LOC) & `proxy.rs` (1,211 LOC); 30 repeated `ApiEnvelope::err` blocks & 15 `StreamEvent` literals bypassing `vault_ref` extra redaction | Custom `vault.extra_redact_patterns` verified on HTTP & JSON-RPC error responses | `TODO` |
| `GOV-B3-05` | B3 | P1 | Live `VaultRefSlot` Hot-Swap Indirection | `crates/cardo-modules/src/{lib,registry,identity/*,ai_pipe/*,ledger,control_mcp}.rs` | Boot-time raw `Arc<dyn VaultRefSlot>` capture in `lib.rs:120-155` | Unit test verifying hot-swapping `registry.vault_ref` immediately updates resolution/redaction in sibling slots | `TODO` |

---

## Batch B4 — Web Deep Primitives, Wire/Runtime/Light-Mode Fixes, CSS Hygiene & Web Guardrails (`IN_PROGRESS`)

> Reference: `ADR-005` + client side of `ADR-004` · Assigned worker: `web-governor` (`#24`).

| ID | Batch | Priority | Area | Target Files | Deletion Target | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GOV-B4-01` | B4 | P0 | Wire Error `data`, `HealthzResponse` & Type Hygiene | `web/src/types/cardo.ts`, `web/src/api/client.ts`, `web/src/views/AiConnectView.tsx` | Unused non-wire TS mirrors (`Endpoint`, `Policy`, `Plane`, `EndpointKind`, `TransportKind`); phantom `"rolled_back"` status branch; 12-char `plan_id` slicing | `npm run typecheck && npm test` (422 `CardoApiError.data` & `fetchHealthz` unit tests) | `IN_PROGRESS` |
| `GOV-B4-02` | B4 | P0 | 3 Deep Shared Web Primitives | `web/src/components/Drawer.tsx`, `web/src/lib/{useResource,useCopyFeedback}.ts`, `web/src/App.tsx`, `web/src/views/*.tsx` | 3× duplicated drawer shells & Escape effects; 4× duplicated fetch/abort/poll state machines; 2× duplicated clipboard copy handlers (incl. HTTP crash) | `npm run typecheck && npm test && npm run build` | `IN_PROGRESS` |
| `GOV-B4-03` | B4 | P0 | SPA Routing, Thresholds, Overflow & A11y | `web/src/App.tsx`, `web/src/views/{HubView,NetworkView,AiConnectView,LogsView}.tsx` | Hash-only `replaceState` routing; 15s refresh-button jitter; duplicate `HubView` capsule controls; 3-way steal% drift | Pathname & legacy `#hash` route unit tests; `npm run build` | `IN_PROGRESS` |
| `GOV-B4-04` | B4 | P1 | CSS Token Hygiene & Light-Mode Fix | `web/src/styles/{tokens,app}.css`, `web/src/components/Primitives.tsx`, `web/src/views/*.tsx` | Dead `.sr-only` (`app.css:58-68`); 4 hardcoded color literals (Light Mode hover bug); 3× duplicated `.inline-error`/`.inline-notice`/`.confirm-bar`; inline `maxHeight` style | Automated CSS zero-hardcoded-color & zero-dead-token check passes | `IN_PROGRESS` |
| `GOV-B4-05` | B4 | P1 | Upgraded Web Guardrails & Tests | `web/test/{guardrails,contracts}.test.ts` | Single-line-only cross-view import regex; untested `web/test/` leak surface | `cd web && npm run typecheck && npm test && npm run build` exit 0 | `IN_PROGRESS` |

---

## Batch B5 — Bidirectional Rust ↔ TS Wire Contract Lock & Enforceable Architecture Suite (`TODO`)

> Reference: `ADR-004` + `ADR-006`.

| ID | Batch | Priority | Area | Target Files | Deletion Target | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GOV-B5-01` | B5 | P0 | Golden Rust ↔ TS Wire Fixtures | `crates/cardo-core/tests/wire_contract_fixtures.rs`, `contracts/wire-fixtures.json`, `web/test/contracts.test.ts` | Hand-written TS mock-only contract assertions | Deliberate field rename fails both `cargo test` & `npm test`; golden roundtrip exit 0 | `TODO` |
| `GOV-B5-02` | B5 | P1 | Rust Enforceable Architecture Contracts | `crates/cardo-core/tests/architecture_contracts.rs`, `crates/cardo-modules/tests/` | Substring-only `cardo-core` Cargo check; unenforced Yang/Bagua/capability conventions | 4-crate DAG, Yang `proxy` isolation, Bagua zero cross-slot imports, and builtin manifest ceilings all exit 0 | `TODO` |
| `GOV-B5-03` | B5 | P1 | Repo Static Governance Gate & CI | `scripts/check-governance.mjs`, `.github/workflows/ci.yml` (optional) | Ad-hoc 7-command manual DoD invocation; unscanned `docs/` & untracked files; silent stale `web/dist` | `node scripts/check-governance.mjs --all` exits 0 | `TODO` |

---

## Batch B6 — Real-Module Integration Tests, Modular E2E Suite & Final Gate-First Verification (`TODO`)

> Reference: `ADR-006`.

| ID | Batch | Priority | Area | Target Files | Deletion Target | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GOV-B6-01` | B6 | P2 | Real-Module Kernel Integration Tests | `crates/cardo-kernel/tests/kernel_integration.rs` | 360-LOC Wave 2 mock structs (`TestIdentity`, `TestAiPipe`, `TestControlMcp`) | `cargo test --workspace` with real `build_default_modules` + state/security regression coverage | `TODO` |
| `GOV-B6-02` | B6 | P2 | Modular E2E Harness & Missing Scenarios | `scripts/verify-e2e.mjs`, `scripts/e2e/{helpers,mocks,scenarios,static-scan}.mjs` | 1,550-LOC monolithic `run()`; split-string host IP arrays (`L33-37`); duplicated leak scanner | `node scripts/verify-e2e.mjs` (all 10 scenarios incl. `/v1/*`, `/api/control/*`, mock `self-update`) + `--scenario` filter exit 0 | `TODO` |
| `GOV-B6-03` | B6 | P0 | Final Gate-First Release & Scorecard | `docs/governance/PROGRESS.md` | N/A | Full `AGENTS.md` Gate 1–4 exit 0; `cardo < 35 MiB` & `cardo-probe < 8 MiB` RSS verified | `TODO` |

---

## Pending Product Decisions (`NEEDS_DECISION` — `ADR-007`)

| ID | Batch | Priority | Area | Target Files | Deletion Target | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `DEC-01` | — | P1 | `rate_limit_rpm` & `health_url` Wiring vs Deferral | `crates/cardo-modules/src/{ai_pipe,portal}.rs`, `crates/cardo-core/src/config/` | Dead `health_cache` already pruned in B1; prune or wire schema fields per decision | Unit + E2E rate-limit / portal health probe test if wired | `NEEDS_DECISION` |
| `DEC-02` | — | P1 | Desktop UI Admin Auth Session Flow vs Reverse-Proxy Auth | `crates/cardo-kernel/src/api/`, `web/src/api/client.ts`, `web/src/App.tsx` | None (keep zero user-account bloat) | Authenticated UI E2E flow if session exchange chosen | `NEEDS_DECISION` |
| `DEC-03` | — | P2 | UI Copy Language Unification (`LogsView` Chinese label) | `web/src/views/LogsView.tsx` | Mixed-language copy | `web/test/contracts.test.ts` + visual check | `NEEDS_DECISION` |
| `DEC-04` | — | P1 | `POST /api/control/plan` Invalid-YAML Contract (HTTP 400 vs `PlanReceipt`) | `crates/cardo-modules/src/control_mcp.rs`, `crates/cardo-kernel/src/api/`, `web/src/views/AiConnectView.tsx` | Delete unreachable `diff.valid === false` UI branch if keeping HTTP 400 | Golden fixture + `kernel_integration` + UI contract test | `NEEDS_DECISION` |
| `DEC-05` | — | P1 | `cardo self-update` Systemd Restart & 10s `/healthz` Auto-Rollback | `crates/cardo-kernel/src/{main,updater}.rs`, `deploy/cardo-update.service` | Ad-hoc shell restart glue if unified under `--restart-unit` | Local mock restart + `.bak` rollback test | `NEEDS_DECISION` |
| `DEC-06` | — | P2 | Phase 2 Config Schema Placeholders (`PortalConfig.title`, `IngressConfig.cloudflare_*`, `endpoint_id`, `expected_services`) & Client Parity | `crates/cardo-core/src/config/`, `web/src/api/client.ts` | Unread schema fields / unused `fetchModules` & `fetchUpdateStatus` if pruned | `cardo validate` + `wire_contract_fixtures` | `NEEDS_DECISION` |
