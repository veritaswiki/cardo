# Cardo Architecture Decision Records (`docs/governance/ADR.md`)

> Every decision applies First Principles, Occam's Razor, and the Deletion Test against Phase 0 audit evidence (`#17`, `#18`, `#19`).

---

## ADR-001: Canonical Primitives & Security Baseline in `cardo-core`

- **Status**: Accepted (`Batch B1`)
- **Context**: Phase 0 (`#17`, `#18`) found critical cross-crate duplication and security regressions: Ed25519 helpers live in `cardo-core::module` instead of `crypto`; `random_base64url`/`hmac_sha256_b64url` live in `identity.rs` (pulling `hmac`/`sha2`/`rand` into `cardo-modules`); `SecretRef` resolution is duplicated 4× with `cardo-kernel/src/main.rs` and `cardo-probe` bypassing `0600` checks and `#json:`/`#env:` extractors; `redact.rs:81` Regex #7 `\b` leaks unquoted `hmac_secret=`/`session_secret=`/`bearer_token=`/`private_key=`/`set_cookie=`; `Severity` `Ord` ranks `Unknown > Critical` while 5 files duplicate ranking/log inference (with `probe` mapping `ERROR → Warn` vs `ledger` `ERROR → Critical`); `auth_scheme` is an unvalidated `String` that silently falls back on typos; ~300 LOC of self-update orchestration is copy-pasted between `updater.rs` and `cardo-probe` (both swallowing `ENOEXEC`); and `HealthzResponse`/`Probe*Ack` live in `cardo-kernel/src/api.rs` outside `cardo-core::model`.
- **Options Considered**:
  1. Keep crate-local helpers and patch each security bug individually with regression tests. *(Leaves ~500+ LOC of drift-prone duplicates and unnecessary dependencies in `cardo-modules`/`cardo-probe`.)*
  2. Extract a 5th workspace crate `cardo-updater` / `cardo-http`. *(Violates Occam's Razor; adds workspace ceremony without solving core primitive ownership.)*
  3. **Consolidate all shared security, wire, config, HTTP, and self-update primitives into existing `cardo-core` modules**, migrate 100% of callers, and delete every replaced duplicate and unused Cargo dependency.
- **Deletion Test Verdict**: **CONSOLIDATE & DELETE**. Deleting the 304-LOC probe updater copy, Wave 1 `resolve_secret_direct`/`match_profile_in_config`, 6 enum/severity helpers, and 10+ unused Cargo dependencies removes complexity outright instead of spilling it to callers.
- **Chosen Lowest-Complexity Decision**: **Option 3**.
  - `cardo_core::crypto`: own Ed25519 helpers, `random_base64url`, `hmac_sha256_b64url`, `set_file_0600`, `atomic_write_file_mode`, and bounded `ReplayGuard` (`MAX_REPLAY_ENTRIES = 16_384` + dynamic `window_secs`).
  - `cardo_core::redact`: fix Regex #7 `\b` parity with `SENSITIVE_JSON_KEYS` and lock with exhaustive unit test.
  - `cardo_core::model`: home `HealthzResponse`, `ProbeHeartbeatAck`, `ProbeLogsAck`; add `Severity::{rank,max_severity,infer_from_log_line}` (`Ok < Unknown < Warn < Critical`) and canonical `as_str()`/`FromStr` on `StreamKind`, `Severity`, `ErrorClass`.
  - `cardo_core::config`: introduce typed `AuthSchemeRequirement` (with serde aliases preserving YAML compatibility, rejecting unknown typos) & `UpstreamAuthMode`, canonical `SecretRef::resolve(enforce_0600)` (zero path/value leaks), `path_matches_prefix`, `resolve_data_path` (standardizing `oauth-state.json`), and `build_upstream_auth_header`.
  - `cardo_core::update`: lift `build_http_client`, `is_loopback_host`, and `run_component_self_update` (sibling temp files, redacted download errors, explicit `verify_staged_binary` instead of swallowing `ENOEXEC`).
  - Route `ModuleRegistry::verify_manifest` and `cardo module verify` exclusively through `sandbox::verify_signed_manifest`.
- **Consequences**:
  - Eliminates ~500+ LOC duplication, closes 5 P0 security/correctness bugs at compile/parse time, and trims `cardo-modules`, `cardo-kernel`, and `cardo-probe` dependency graphs (protecting `< 8 MiB` probe RSS).
  - Requires updating all callers atomically within Batch B1; zero breaking changes to YAML or HTTP wire formats.

---

## ADR-002: Single-Owner State Architecture

- **Status**: Accepted (`Batch B2`)
- **Context**: Phase 0 (`#17`, `#18`) exposed three active state split-brains causing production bugs:
  1. **Config backups/plans/rollback (4 stores)**: double backups per apply (`snapshot-*.yaml` + unread `cardo-config-*.yaml`) colliding under lexicographical pruning, premature backup/status commit before 8-slot self-check, `recent_plans()` wiped on hot-reload, `A<->B` rollback ping-pong, and a security bypass at `api.rs:640` where `allow_apply = false` falls back into `state.rollback_runtime()`.
  2. **Logs & pulses (4 stores)**: guaranteed 2× duplicates in `/api/diagnostics`, 3 divergent query engines (`node_id = NULL` vs `Some`, exact `source = ?` vs prefix, unescaped `LIKE`, missing `req_id`), 100-row cap blinding `cardo_logs_query`, and synchronous per-row `DELETE` on Tokio threads.
  3. **Heartbeats & module alerts (3 + 2 stores)**: dead nodes revived as `reachable: true` on restart/reload because `ingest_probe_heartbeat` stamps `Utc::now()`, stale `hub_snapshot` after heartbeat, and duplicate module alerts (`module-degraded:{module_id}` vs `module-degraded:{slot}`).
  Additionally, rebuilding all 8 modules on hot-reload wipes in-flight OAuth `auth_codes` and `AiPipe` RPM/USD budget counters.
- **Options Considered**:
  1. Keep dual stores in `KernelState` and `cardo-modules` and add synchronization/dedup glue between them. *(Retains split-brain surface and guarantees future drift.)*
  2. **Assign exactly ONE canonical owner per state domain** and delete all secondary mirror stores and Wave 1 sync shims.
- **Deletion Test Verdict**: **DELETE** secondary mirrors (`KernelState::heartbeats`, `merge_persisted_heartbeats`, `KernelState::recent_pulses`, `KernelState::write_config_backup`, duplicate `state.rs` module alert loop, `DefaultLedger::pulses` ring). Complexity drops by ~350 LOC while fixing 9 active bugs.
- **Chosen Lowest-Complexity Decision**: **Option 2**.
  - **Config history & rollback**: `KernelState` + `KernelStore` solely own `0600` `snapshot-*.yaml` creation (written *only* after 8-slot self-check passes), retention pruning, unified `allow_apply`-guarded rollback (used by both `/api/control/rollback` and `/cardo/mcp` with full self-check, heartbeat re-hydration, `plan_id` audit, and audit pulse), and reload-surviving plan history.
  - **Logs & pulses**: SQLite `KernelStore` is the canonical persistent store (consistent `node_id`, case-insensitive prefix `source=`, `req_id` keyword match, escaped `LIKE`, periodic retention pruning via collector tick, `spawn_blocking`). `DefaultLedger` owns live local `tail_files` + `journalctl` + deduplicated `DiagnosticBundle` assembly; `cardo_logs_query` executes against the real merged query.
  - **Heartbeats & alerts**: SQLite persists `(ProbeHeartbeat, received_at)` via `updated_at`; `MeshSlot` is the sole live owner re-hydrated with persisted `received_at` on boot/reload/rollback. Heartbeat ingest invalidates both `network_snapshot` and `hub_snapshot`. `PortalSlot` is the sole owner of module health alerts.
  - **Ephemeral auth/budget state**: Preserve live `Identity` OAuth `auth_codes` and `AiPipe` RPM/USD counters across unrelated config hot-reloads (via shared state handle or selective `DualSlot` replacement).
- **Consequences**:
  - Permanently eliminates state amnesia, double backups, rollback guardrail bypass, duplicate diagnostics/alerts, and dead-node resurrection.
  - Verified by real-module `kernel_integration` regression tests (replacing Wave 2 mocks).

---

## ADR-003: Deep Module Decomposition Along Cohesion Boundaries

- **Status**: Accepted (`Batch B3`)
- **Context**: Five Rust files have grown into multi-subsystem monoliths (`identity.rs` 3,383 LOC, `config.rs` 1,519 LOC, `api.rs` 1,315 LOC, `ai_pipe.rs` 1,312 LOC, `proxy.rs` 1,211 LOC), lowering locality of change. Two structural invariants from `docs/ARCHITECTURE.md` are breached: `control_mcp.rs:10` directly imports sibling slot `crate::ai_pipe::DefaultAiPipe`, and `cardo-modules/src/lib.rs:120-155` captures raw `Arc<dyn VaultRefSlot>` in 4 sibling slots, breaking live single-slot `VaultRef` hot-swap. Meanwhile, `api.rs` and `proxy.rs` repeat 30 `ApiEnvelope::err` blocks that bypass `vault_ref` extra redaction patterns, and `ControlMcpSlot::handle_call` eagerly queries SQLite even for `initialize`/`ping`.
- **Options Considered**:
  1. Keep monoliths intact and only extract `snippets.rs` to silence the cross-slot import. *(Leaves 3.4k-LOC `identity.rs`, duplicated kernel HTTP error plumbing, and broken `VaultRef` hot-swap unresolved.)*
  2. Split into dozens of fine-grained micro-files per struct/handler. *(Shallow module sprawl; fails Deletion Test.)*
  3. **Decompose strictly along natural protocol/subsystem cohesion boundaries** while preserving public exports (`pub use`) and introducing live `DualSlot<dyn VaultRefSlot>` indirection.
- **Deletion Test Verdict**: **CONSOLIDATE** kernel error/pulse/JSON-RPC boilerplate into `http_util.rs` (~300 LOC reduction) and **SPLIT** only where 3–5 genuinely distinct subsystems coexist in one file. Keep single-purpose files (`mesh.rs`, `portal.rs`, `vault_ref.rs`, `ingress.rs`, `sandbox.rs`, `registry.rs`) intact.
- **Chosen Lowest-Complexity Decision**: **Option 3**.
  - `cardo-core/src/config/` → `{mod, secret_ref, schema, validate, diff}.rs`.
  - `cardo-modules/src/identity/` → `{mod, admin_bearer, amp_jwt, oauth_store, oauth_server, oauth_http, tests}.rs`.
  - `cardo-modules/src/ai_pipe/` → `{mod, mcp_policy, model_router}.rs` + `cardo-modules/src/snippets.rs` (zero cross-slot imports; narrow `DefaultAiPipe` config input; lazy `RuntimeContext` log loading in `ControlMcpSlot`).
  - `cardo-kernel/src/{api,proxy}/` + `http_util.rs` → `api/{mod,admin,control,probe,oauth}.rs`, `proxy/{mod,mcp,models}.rs`, with `api_err(rt, ...)` mandating `rt.modules.vault_ref().redact_text` on 100% of HTTP & JSON-RPC error responses.
  - Inject a live `DualSlot<dyn VaultRefSlot>` resolver handle into `Identity`, `AiPipe`, `Ledger`, and `ControlMcp` so single-slot hot-swap takes effect immediately.
- **Consequences**:
  - Zero public API breaks; satisfies `ARCHITECTURE.md §1.4 & §2.2`; dramatically improves change locality and makes automated Bagua slot-isolation checks enforceable.

---

## ADR-004: Bidirectional Rust ↔ TypeScript Wire Contract Lock & HTTP 422 Envelope Preservation

- **Status**: Accepted (`Batch B4` client fixes + `Batch B5` golden fixtures)
- **Context**: Phase 0 (`#19`) confirmed that `web/test/contracts.test.ts` validates TypeScript only against hand-written TS mocks — renaming any Rust DTO field or enum variant passes both `cargo test` and `npm test`. Meanwhile, a critical live wire bug exists: on HTTP 422 auto-rollback (`api.rs:577-591`), Rust sends `ApiEnvelope { ok: false, data: Some(ApplyReceipt { rolled_back_on_error: true }), error: Some(...) }`, but `client.ts:80-91` throws `CardoApiError` and discards `data`, rendering `AiConnectView`'s rollback banner dead code. `HealthzResponse` is missing from `cardo.ts`/`client.ts`, while non-wire `Endpoint`/`Policy`/`Plane`/`EndpointKind`/`TransportKind` linger unused in `cardo.ts`.
- **Options Considered**:
  1. Adopt codegen (`ts-rs`, `specta`, or OpenAPI generator). *(Adds proc-macro build weight, generated-file churn, and serde edge-case friction for `chrono`/`BTreeMap`/internally tagged `SlotHealth`.)*
  2. **Commit Rust-generated golden JSON fixtures (`contracts/wire-fixtures.json`) locked bidirectionally with TypeScript `Record<keyof T, true>` key-set assertions** (zero new Cargo or npm dependencies), and preserve `CardoApiError<T>.data`.
- **Deletion Test Verdict**: **DELETE** unused non-wire TS mirrors (`Endpoint`, `Policy`, `Plane`, `EndpointKind`, `TransportKind`) and phantom `"rolled_back"` status branch in `AiConnectView`. Reject codegen toolchain bloat.
- **Chosen Lowest-Complexity Decision**: **Option 2**.
  - Rust test `crates/cardo-core/tests/wire_contract_fixtures.rs` builds canonical instances covering every wire DTO, exhaustive `match` over every wire enum variant (including all 3 `SlotHealth` tags), `HealthzResponse`, and HTTP 422 `ApiEnvelope<ApplyReceipt>`, asserting byte-equality with `contracts/wire-fixtures.json` (`CARDO_UPDATE_CONTRACTS=1 cargo test` to refresh).
  - `web/test/contracts.test.ts` imports `../../contracts/wire-fixtures.json`, asserts exact key-set equality via `Record<keyof T, true>` maps (compile error if TS drifts; Vitest failure if Rust adds/renames/removes any field or variant), and runs `client.ts` parsers against real Rust-serialized envelopes.
  - `CardoApiError<T = unknown>` preserves `public readonly data: T | null`; `AiConnectView` surfaces 422 auto-rollback receipts and displays full 17-char `plan_id` with accurate `pending | applied | expired` status styling.
- **Consequences**:
  - Sub-10ms, zero-dependency, 100% bidirectional compile+test contract lock across Rust and TypeScript.
  - Any intentional wire schema change simply refreshes `contracts/wire-fixtures.json` alongside its TS type update in the same commit.

---

## ADR-005: Web 3 Deep Shared Primitives, Pathname SPA Routing & CSS Token Hygiene

- **Status**: Accepted (`Batch B4`)
- **Context**: Phase 0 (`#19`) praised `web/` restraint (4 views, React 19 only, zero CDN, zero `transition: all`) but found ~240 LOC of 2×–4× duplicated view plumbing causing real defects: 3 drawer shells missing focus management/`aria-labelledby`/scroll lock; 4 fetch/abort/poll loops with un-aborted polling/retry races and 15s Refresh-button jitter; 2 clipboard handlers where `LogsView.tsx:84` lacks `try/catch` (crashing on HTTP Tailnet); `App.tsx` hash-only routing ignoring `/network`/`/ai-connect`/`/logs` pathnames and breaking Back/Forward (`replaceState`); 3 inconsistent CPU steal% thresholds in `NetworkView.tsx` (`>=15`, `>=20`, `>=30` vs backend `35.0`); and CSS bugs including hardcoded `#2563eb` breaking Light Mode `.btn-primary:hover`, missing `color-scheme: dark/light`, dead `.sr-only`, 3× duplicated inline banners, and `.alert-row` badge clipping.
- **Options Considered**:
  1. Patch each bug in-place inside the 4 views and adopt CSS Modules / Tailwind. *(Leaves duplication to re-diverge or introduces heavy styling toolchain bloat violating minimalism.)*
  2. **Extract exactly 3 deep shared primitives** (`Drawer`, `useResource`, `useCopyFeedback`), fix pathname SPA routing + threshold/a11y bugs, and perform surgical `tokens.css`/`app.css` hygiene while keeping strictly 4 isolated views.
- **Deletion Test Verdict**: **CONSOLIDATE** 3× drawer, 4× fetch/poll, 2× copy, 3× banner classes, and 2× `HubView` capsule controls (~-200 LOC net). **DELETE** dead `.sr-only` and inline `maxHeight` style. **REJECT** synthetic `--space-*` token proliferation and splitting single-use view tables.
- **Chosen Lowest-Complexity Decision**: **Option 2**.
  - New deep primitives: `web/src/components/Drawer.tsx` (Escape, backdrop, `aria-labelledby`, focus move/restore, body scroll lock), `web/src/lib/useResource.ts` (abort-safe, sequence-guarded initial/manual/silent-poll hook), `web/src/lib/useCopyFeedback.ts` (`try/catch` HTTP-safe clipboard + cleanup).
  - `App.tsx`: pathname routing (`/`, `/network`, `/ai-connect`, `/logs`) via `history.pushState` + `popstate` with legacy `#hash` normalization; silent 15s background polling that never spins the manual Refresh button.
  - `NetworkView.tsx`: single canonical steal% threshold constant (`STEAL_WARN_PCT = 20`, `STEAL_CRIT_PCT = 35` aligned with backend `35.0%`). `AiConnectView.tsx`: wrap `recent_plans` table in `.table-surface`. Accessible `StatusDot` labels & ARIA `role="group"` fixes across views.
  - `tokens.css` & `app.css`: explicit `color-scheme: dark` / `light`; add `--accent-hover`, `--ink-on-accent`, `--sem-crit-hover`, `--dur-fast`; zero hardcoded `#hex`/`rgba(` in `app.css`; unified `.inline-banner` (`-crit/-ok/-warn`); overflow-safe `.alert-row` grid.
- **Consequences**:
  - Net negative LOC, zero added runtime dependencies, strict 4-view isolation preserved (`web/src/views/` remains exact 4 files), and Light/Dark + HTTP Tailnet + keyboard/a11y defects fixed centrally.

---

## ADR-006: Enforceable Architecture Suite & Modular Verification Tooling

- **Status**: Accepted (`Batch B4` web guards + `Batch B5` Rust/governance suite + `Batch B6` E2E/integration refactor)
- **Context**: Phase 0 (`#17`, `#18`, `#19`) identified that core `AGENTS.md`/`ARCHITECTURE.md` invariants rely on manual code review: `architecture_contracts.rs` only checks `axum`/`rusqlite` substrings in `cardo-core/Cargo.toml`; nothing enforces Yang proxy isolation from SQLite/`exec`, Bagua 8-slot zero cross-slot imports, or manifest capability ceilings; `guardrails.test.ts` misses multi-line/dynamic cross-view imports, hardcoded CSS colors, and `web/test/` leak scanning; `verify-e2e.mjs` (2,222 LOC monolith) skips `docs/` and untracked files, embeds split-string host IP arrays, lacks `--scenario` filtering, and omits `/v1/*`, `/api/control/*`, and `self-update` live tests; `kernel_integration.rs` mocks 3 core slots, hiding real split-brain bugs; and running DoD requires chaining 7+ manual commands.
- **Options Considered**:
  1. Adopt third-party linter frameworks (`cargo-deny`, `eslint`, `stylelint`). *(Heavy config & dependency overhead for a lean repository.)*
  2. **Strengthen existing zero-dependency Rust/Vitest architecture tests, add one zero-dependency Node 22 governance gate (`scripts/check-governance.mjs`), refactor `kernel_integration.rs` to real modules, and modularize `scripts/e2e/`.**
- **Deletion Test Verdict**: **DELETE** 360-LOC Wave 2 integration mocks (`TestIdentity`, `TestAiPipe`, `TestControlMcp`) and hardcoded split-string host IP arrays. **CONSOLIDATE** leak-scanning between fast inner-loop checks and E2E.
- **Chosen Lowest-Complexity Decision**: **Option 2**.
  - **Rust (`crates/cardo-core/tests/architecture_contracts.rs`)**: parse all 4 `crates/*/Cargo.toml` for strict DAG (`axum`/`rusqlite`/`rust-embed` strictly kernel-only); assert `crates/cardo-kernel/src/proxy*` has zero `rusqlite`/`crate::store`/`cardo_core::exec` references; assert zero cross-slot `use crate::<sibling_slot>` imports across the 8 Bagua slots; assert all `build_default_modules` manifests satisfy `sandbox::validate_slot_capabilities`.
  - **Web (`web/test/guardrails.test.ts`)**: catch multi-line & dynamic cross-view imports; enforce zero hardcoded `#hex`/`rgb`/`hsl` in `app.css`, zero undefined/unused CSS tokens, `web/package.json` runtime dependency allowlist (`react`, `react-dom`), and scan `web/test/` for banned domains/secrets/emails.
  - **Repo Governance (`scripts/check-governance.mjs`)**: fast (~2s) zero-dep static gate covering tracked + untracked files (including `docs/`) for raw secrets/PII/non-RFC2606 private IPs/forbidden placeholder domain, verifying `web/dist` freshness vs `web/src`, and providing `--all` (inner-loop gate) and `--release-e2e` (full DoD gate).
  - **Modular E2E & Real Integration**: split `scripts/verify-e2e.mjs` into thin `--scenario` CLI + `scripts/e2e/{helpers,mocks,scenarios,static-scan}.mjs` (using generic non-RFC6598/RFC1918/loopback IP regex + optional `CARDO_SCAN_EXTRA_BLOCKLIST` env var), add `/v1/*`, `/api/control/*`, and local mock `self-update` scenarios, and switch `kernel_integration.rs` to real `build_default_modules`.
- **Consequences**:
  - Converts every architectural invariant from documentation prose into sub-second machine-enforced CI/local gates with zero external tooling dependencies.

---

## ADR-007: Pending Product Decisions (`NEEDS_DECISION`)

- **Status**: **Pending Product Owner Confirmation** (Non-blocking for Batches B1–B6)
- **Context**: Phase 0 audits (`#17`, `#18`, `#19`) uncovered 6 genuine product/behavioral ambiguities where choosing silently would risk altering intended UX, security posture, or Phase 2 contracts. Governance batches B1–B6 preserve current documented behavior on these 6 points while eliminating unambiguous bugs and architectural debt.
- **Options Considered (Per Decision Item)**:

| ID | Topic & Evidence (`file:line`) | Option A (Wire / Add Behavior) | Option B (Defer / Simplify / Prune) | Deletion Test Verdict | Recommended Default |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **DEC-01** | **Unwired `McpProfileConfig.rate_limit_rpm` & `PortalServiceConfig.health_url`** (`config.rs:473,562`, `cardo.example.yaml:169`, `portal.rs:32-64`) | Wire `rate_limit_rpm` into `DefaultAiPipe`'s existing sliding-window RPM limiter and add bounded `health_url` probing using `Portal`'s `NetworkProbe` capability. | Keep schema fields as documented Phase 2 hooks (delete unused `DefaultPortal::health_cache` in B1) or prune fields until needed. | Delete dead `health_cache` now; wire only if product requires active enforcement in v0.2. | Wire `rate_limit_rpm` (low cost, config already sets it); confirm `health_url` priority. |
| **DEC-02** | **Desktop UI Admin Auth Flow** (`api.rs:203-253`, `cardo.example.yaml:17-18`, `client.ts:179-194`) | Add lightweight session exchange (`POST /api/auth/session` setting `HttpOnly; SameSite=Strict` cookie + minimal unlock modal when `/api/*` returns 401). | Rely exclusively on external reverse-proxy auth (Cloudflare Access / loopback bypass) and document that `admin_bearer_token` applies only to `/cardo/mcp` + API clients. | Avoid building full user/account UI (red line); minimal token-to-cookie unlock only if direct browser admin auth is required. | Confirm whether browser UI is ever exposed directly with `admin_session_secret` enabled. |
| **DEC-03** | **UI Copy Language Unification** (`LogsView.tsx:119,290` Chinese `导出脱敏诊断快照` / `导出中...` vs 100% English elsewhere) | Unify all 4 views to consistent English (e.g., `Export Redacted Diagnostics`) — or full Chinese across all 4 views. | Keep exact Chinese action button per `docs/ARCHITECTURE.md §5` and English elsewhere. | No architectural complexity either way; pure UX copy consistency. | Unify to consistent English (or full Chinese); Batch B4 keeps current copy untouched pending decision. |
| **DEC-04** | **`POST /api/control/plan` Invalid-YAML Response Shape** (`api.rs:475-504`, `control_mcp.rs:683-692`, `AiConnectView.tsx:200-220`) | Return a non-stored `PlanReceipt { diff.valid: false, diff.errors }` (HTTP 200 or 422) when YAML parses but fails validation so the UI renders structural diff + `"Blocked"` badge. | Keep HTTP 400 `ApiEnvelope::err` on invalid config and **DELETE** the unreachable `diff.valid === false` UI branch (`AiConnectView.tsx:200-220`). | Option B deletes dead UI code; Option A activates richer diff review for operators. | Confirm preferred API/UI contract (also align `{ yaml }` vs MCP `proposed_yaml`). |
| **DEC-05** | **`cardo self-update` Systemd Restart & 10s `/healthz` Rollback Orchestration** (`deploy/cardo-update.service:15`, `ARCHITECTURE.md:119`) | Implement in `deploy/cardo-update.service` (`ExecStartPost` restarting `cardo.service` + 10s `/healthz` `.bak` rollback helper). | Add an explicit `--restart-unit cardo.service` flag to `cardo self-update` (invoking allowlisted `systemctl restart` + built-in 10s `/healthz` probe + `.bak` rollback). | Option B keeps rollback logic single-sourced in Rust (`cardo-core::update`) instead of shell scripts in systemd units. | Option B (`--restart-unit` using `cardo_core::exec` allowlist) after B2 daemon-aware `IdleGate`. |
| **DEC-06** | **Phase 2 Config Schema Placeholders** (`PortalConfig.title`, `IngressConfig.cloudflare_*`, `IngressRouteConfig.endpoint_id`, `MeshNodeConfig.expected_services`; plus minor `oauth21_or_bearer` & unused client `fetchModules`/`fetchUpdateStatus`) | Keep validated fields in `CardoConfig` and document explicitly as Phase 2 forward-compatible schema fields (and keep `fetchModules`/`fetchUpdateStatus` for full `/api/*` client parity). | Prune unread fields from `CardoConfig` (and unused client methods) until Phase 2 lands to eliminate config surface confusion. | Keeping unused schema fields violates strict minimalism unless Phase 2 backward-compatibility is prioritized. | Confirm keep-as-Phase-2 vs prune before locking v0.2 schema. |

- **Chosen Lowest-Complexity Decision**: Freeze all 6 items explicitly under `NEEDS_DECISION` in `BACKLOG.md` without guessing; execute unambiguous P0/P1/P2 governance batches immediately.
- **Consequences**: Zero blocked engineering work, zero unintended UX/API surprises, and a single concise decision checklist for the product owner.

---

## ADR-008: Yang Proxy Resource Safety, Graceful Drain, Live Daemon-Aware `IdleGate` & Edge Probe Reliability

- **Status**: Accepted (`Batch B2`)
- **Context**: Phase 0 (`#18` §1.4 & §3) found severe resource-safety and availability defects across the Yang data plane, shutdown/update lifecycle, and edge probe:
  1. `proxy.rs:925-927` uses `.unwrap_or_default()` on `handle_v1_model_proxy` body read, silently returning `200 OK` + empty body when an upstream drops mid-response or exceeds 16 MiB; `proxy.rs:804-810` hardcodes `loopback_client` and `120s`, ignoring `upstream.timeout_secs` & `disable_keepalive`; non-streaming reads (`proxy.rs:533,925`) lack body read timeouts.
  2. SSE streaming tasks (`proxy.rs:456,887`) never `tokio::select!` on `tx.closed()` and treat `Err` chunks as clean `ErrorClass::None`, leaking `ActiveStreamGuard` indefinitely on silent client drops and blocking `IdleGate` and shutdown.
  3. `cardo-kernel/src/lib.rs:69,90-101` relies on `axum::serve(...).with_graceful_shutdown(...)` which hangs indefinitely on open SSE streams (making `drain_timeout_secs` unreachable) and drops buffered `pulse_rx` events on exit.
  4. `cardo self-update --apply` (`main.rs:336-338`) hardcodes `active_streams: 0, idle_for_secs: u64::MAX, config_tx_active: false` without querying the live daemon's `/healthz`, violating `ARCHITECTURE.md §3`.
  5. `cardo-probe/src/lib.rs:241-248` advances tailer offset before `.take(200)` (permanently dropping lines `>200` on burst) and drops `reqwest::Response` without draining the body (`L491-503`, breaking keepalive). `deploy/cardo-probe.service` omits `SupplementaryGroups=systemd-journal` (causing `journalctl` EACCES).
- **Options Considered**:
  1. Patch individual timeouts/error branches ad-hoc while leaving CLI `IdleGate` offline-only. *(Fails `AGENTS.md` / `ARCHITECTURE.md §3` active-stream gate and leaves SSE drain broken.)*
  2. **Implement unified Yang SSE/body helpers, `CancellationToken`-driven graceful drain, live `/healthz`-backed CLI `IdleGate`, and probe/systemd reliability fixes.**
- **Deletion Test Verdict**: **CONSOLIDATE** duplicated MCP and `/v1/*` SSE/body streaming loops into one shared Yang helper in `proxy/`; zero new crates or background daemons added.
- **Chosen Lowest-Complexity Decision**: **Option 2**.
  - **Yang proxy**: unified `stream_sse_response` using `tokio::select!` on `tx.closed()`, shutdown token, and `resp.chunk()` (emitting error pulses on mid-stream resets and releasing `ActiveStreamGuard` promptly); bounded non-streaming body reads wrapped in upstream timeout returning HTTP `502` on read failure; honor `upstream.timeout_secs` & `disable_keepalive`; monotonic clock for `last_activity` and dynamic request body limit enforcement.
  - **Graceful shutdown**: wire shutdown `CancellationToken` into SSE streams so `drain_timeout_secs` bounds teardown, then flush remaining `pulse_rx` events to SQLite before exit.
  - **Live daemon-aware `IdleGate`**: when `--config` is provided to `cardo self-update --apply`, query local `http://{bind_host}:{port}/healthz` to read live `active_streams` and `idle_gate_ready` (deferring safely if daemon is active and not idle; proceeding when idle, daemon stopped, or `--force-idle` explicitly passed).
  - **Probe & systemd**: fix `IncrementalLogTailer` to advance offset strictly to the last emitted `\n` byte boundary; drain `send_signed_json` HTTP response body to preserve keepalive; add `SupplementaryGroups=systemd-journal` to `deploy/cardo-probe.service` and align `deploy/cardo-update.service` with daemon-aware `IdleGate`.
- **Consequences**:
  - Guarantees non-blocking Yang forwarding, leak-free `ActiveStreamGuard`, genuine zero-active-stream idle updates, lossless edge log tailing, and clean systemd journal access without inflating RSS.
