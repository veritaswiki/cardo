# Cardo Architecture Decision Records (`docs/governance/ADR.md`)

> Every decision applies First Principles, Occam's Razor, and the Deletion Test against Phase 0 audit evidence (`#17`, `#18`, `#19`) and reflects the verified implementation shipped across `e1c9508..b9a3cab`.

---

## ADR-001: Canonical Primitives & Security Baseline in `cardo-core`

- **Status**: **Implemented** (`Batch B1`, commit `767aa58`)
- **Context**: Phase 0 (`#17`, `#18`) found cross-crate duplication and P0 security regressions: Ed25519 helpers misplaced in `cardo-core::module`; `random_base64url`/`hmac_sha256_b64url` in `identity.rs` (pulling `hmac`/`sha2`/`rand` into `cardo-modules`); 4× `SecretRef` resolvers where CLI and `cardo-probe` bypassed `0600` checks and `#json:`/`#env:` extractors; `redact.rs:81` Regex #7 `\b` leaking unquoted `hmac_secret=`/`session_secret=`/`bearer_token=`/`private_key=`/`set_cookie=`; `Severity` `Ord` footgun (`Unknown > Critical`) with 5 duplicated rank/inference helpers (`probe` mapped `ERROR → Warn`); unvalidated `String` `auth_scheme` silently downgrading on typos; ~304 LOC duplicated self-update orchestration swallowing `ENOEXEC`; `ModuleRegistry::verify_manifest` bypassing capability ceilings; and `HealthzResponse`/`Probe*Ack` living outside `cardo-core::model`.
- **Options Considered**:
  1. Keep crate-local helpers and patch each security bug individually. *(Leaves ~500+ LOC of drift-prone duplicates and bloated crate dependencies.)*
  2. Extract a 5th workspace crate `cardo-updater` / `cardo-http`. *(Violates Occam's Razor; unnecessary workspace entity.)*
  3. **Consolidate all shared security, wire, config, HTTP, and self-update primitives into existing `cardo-core` modules**, migrate 100% of callers, and delete every replaced duplicate and unused dependency.
- **Deletion Test Verdict**: **CONSOLIDATE & DELETE**. Eliminates the 304-LOC probe updater copy, Wave 1 `resolve_secret_direct`/`match_profile_in_config`, 6 enum/severity helpers, 14 dead items, and 10+ unused Cargo dependencies.
- **Chosen Lowest-Complexity Decision**: **Option 3 (Shipped in `767aa58`)**.
  - `cardo_core::redact`: derived Regex #6/#7 alternations from `pub const SENSITIVE_JSON_KEYS` (`[_-]?` + `auth`), tested across all 23 keys in JSON, unquoted, hyphenated, and quoted text.
  - `cardo_core::crypto`: owns Ed25519 helpers, `random_base64url`, `hmac_sha256_b64url`, symlink-safe `set_file_0600` (`symlink_metadata` check rejecting symlinks before `chmod`, `#33/#34`), symlink-safe `atomic_write_file_mode` (`create_new` + `fchmod` + `rename`), and `ReplayGuard` capped at `MAX_REPLAY_ENTRIES = 16_384` (HMAC checked pre-lock; expired-first then oldest eviction) + dynamic `AtomicU64` `window_secs` wired into all hot-reload/rollback paths.
  - `cardo_core::model`: homes `HealthzResponse`, `ProbeHeartbeatAck`, `ProbeLogsAck`; defines `Severity::{rank,max_severity,as_str,FromStr,Display,infer_from_log_line}` (`Ok(0) < Unknown(1) < Warn(2) < Critical(3)`) and `as_str`/`FromStr`/`Display` on `StreamKind` & `ErrorClass`.
  - `cardo_core::config`: adds typed `AuthSchemeRequirement` (backward-compatible serde aliases, rejecting unknown typos) & `UpstreamAuthMode`, canonical `SecretRef::resolve(enforce_0600)` (path/value-free errors, `#json:`/`#env:` `export `), `path_matches_prefix`, `resolve_data_path` (standardizing `oauth-state.json`), and unified `build_upstream_auth_header`.
  - `cardo_core::update`: provides `is_loopback_host`, `build_http_client`, and `run_component_self_update` with sibling temp files + RAII `StagedCleanupGuard`, `e.without_url()` URL redaction on all `reqwest` error paths (incl. chunk/JSON reads, `#33/#34`), and strict `verify_staged_binary` rejecting `ENOEXEC`.
  - `sandbox::verify_signed_manifest` enforced across both `ModuleRegistry::verify_manifest` and `cardo module verify`; `unused_workspace_dependencies = "allow"` removed and `tokio/rt-multi-thread` excluded from `cardo-probe`.
- **Consequences**:
  - 5 P0 security/correctness classes converted into compile/parse-time invariants; `cardo-probe` shrank -14.6% LOC and stays strictly single-threaded (`< 8 MiB` RSS).

---

## ADR-002: Single-Owner State Architecture

- **Status**: **Implemented** (`Batch B2`, commit `56c6b87`)
- **Context**: Phase 0 (`#17`, `#18`) exposed three active state split-brains: (1) 4-way config backup/plan/rollback split causing double backups (`snapshot-*.yaml` + unread `cardo-config-*.yaml`), pruning collisions, premature commit before 8-slot self-check, `recent_plans()` amnesia on reload, `A<->B` rollback ping-pong, and `api.rs:640` bypassing `allow_apply = false`; (2) 4-way log/pulse storage causing 2× duplicates in `/api/diagnostics`, 3 incompatible filter engines (`node_id = NULL`, exact `source = ?`, unescaped `LIKE`, missing `req_id`), 100-row cap blinding `cardo_logs_query`, and per-row sync `DELETE`; (3) 3-way heartbeat storage reviving dead nodes as `reachable: true` on reload (`received_at = Utc::now()`), stale `hub_snapshot`, and 2× duplicate module alerts.
- **Options Considered**:
  1. Keep dual stores in `KernelState` and `cardo-modules` and add synchronization/dedup glue. *(Retains split-brain surface and invites regression.)*
  2. **Assign exactly ONE canonical owner per state domain** and delete all mirror stores and Wave 1 sync shims.
- **Deletion Test Verdict**: **DELETE** `KernelState::{previous_runtime, write_config_backup, rollback_runtime, recent_pulses, heartbeats}`, `merge_persisted_heartbeats`, duplicate `state.rs` module alert loop, and `DefaultLedger::{pulses, entry_is_error, matches_query}`.
- **Chosen Lowest-Complexity Decision**: **Option 2 (Shipped in `56c6b87`, hardened in `#38/#39`)**.
  - **Config transactions & backups**: `cardo_core::config::{list,write,consume}_config_backup` writes ONLY `0600` `data_dir/backups/snapshot-*.yaml` inside `KernelState::apply_new_config` **after** 8-slot self-check passes (failed self-check writes 0 backups and marks plan `"failed"`). Exclusive `config_tx_lock` re-verifies `allow_apply`, `expected_base_sha256`, and pending `plan_id` to eliminate concurrent double-apply/drift TOCTOU (`#38/#39`). `DefaultControlMcp` persists `0600` `data_dir/control-plans.json` (read-only on init; merges disk plans inside `plan_config` & `finalize_plan` so concurrent plans survive reload). Unified `KernelState::rollback_config` enforces `allow_apply`, 8-slot self-check, heartbeat hydration, `.yaml.restored` consumption, SQLite `plan_id` audit, and audit pulse for both HTTP and `/cardo/mcp`.
  - **Logs & pulses**: SQLite `KernelStore` is the sole persistent store (consistent `node_id`, CI exact-or-`prefix:` `source`, `req_id` keyword search, escaped `LIKE`, periodic `prune_expired`, `KernelState::with_store` via `spawn_blocking`). `DefaultLedger` owns live `tail_files`/`journalctl` + deduplicated `DiagnosticBundle` using canonical `cardo_core::model::{LogDedupKey, matches_log_query, log_entry_is_error}`. `cardo_logs_query` runs full filtered `query_merged_logs` (skipping log queries on `initialize`/`ping`/`tools/list`).
  - **Heartbeats & alerts**: SQLite persists `(ProbeHeartbeat, updated_at)`; `MeshSlot::ingest_probe_heartbeat_at` hydrates true `received_at` on boot/reload/rollback; heartbeat ingest invalidates both `network_snapshot` and `hub_snapshot`; `PortalSlot` is sole module health alert owner (redacting reason text).
- **Consequences**:
  - Eliminated all 3 state split-brains, rollback guardrail bypass, concurrent double-apply TOCTOU, diagnostic/alert duplicates, and dead-node resurrection; verified with real `build_default_modules` concurrency & regression tests (replacing 360-LOC Wave 2 mocks). *(Note: selective per-slot reload preserving in-memory OAuth `auth_codes`/`AiPipe` counters across unrelated config edits is left cleanly for Phase 2.)*

---

## ADR-003: Deep Module Decomposition Along Cohesion Boundaries

- **Status**: **Implemented** (`Batch B3`, commit `fa0a03d`)
- **Context**: Five Rust files (`identity.rs` 3,383 LOC, `config.rs` 1,519 LOC, `api.rs` 1,315 LOC, `ai_pipe.rs` 1,312 LOC, `proxy.rs` 1,211 LOC) conflated 3–5 distinct protocols/subsystems. `control_mcp.rs:10` imported sibling slot `crate::ai_pipe::DefaultAiPipe` (breaching Bagua orthogonality), boot-time `Arc<dyn VaultRefSlot>` capture broke live single-slot `VaultRef` hot-swap, and 30 `ApiEnvelope::err` blocks bypassed `vault.extra_redact_patterns`.
- **Options Considered**:
  1. Keep monoliths intact and only extract `snippets.rs`. *(Leaves 3.4k-LOC `identity.rs`, duplicated kernel HTTP error plumbing, and broken `VaultRef` hot-swap.)*
  2. Micro-split every struct/handler into dozens of shallow files. *(Fails Deletion Test.)*
  3. **Decompose strictly along natural subsystem/protocol boundaries**, preserve all public `pub use` APIs, centralize kernel HTTP error/pulse helpers, and introduce `VaultRefHandle`.
- **Deletion Test Verdict**: **CONSOLIDATE** kernel error/pulse/JSON-RPC boilerplate into `http_util.rs` and **SPLIT** only multi-subsystem monoliths; leave cohesive single-concern modules (`mesh.rs`, `portal.rs`, `vault_ref.rs`, `ingress.rs`, `sandbox.rs`, `registry.rs`, `control_mcp.rs`) intact.
- **Chosen Lowest-Complexity Decision**: **Option 3 (Shipped in `fa0a03d`)**.
  - `cardo-core/src/config/` → `{mod, secret_ref, schema, validate, diff}.rs`.
  - `cardo-modules/src/identity/` → `{mod, admin_bearer, amp_jwt, oauth_store, oauth_server, oauth_http, tests}.rs`.
  - `cardo-modules/src/ai_pipe/` → `{mod, mcp_policy, model_router}.rs` + `cardo-modules/src/snippets.rs` (outside the 8 slots; `DefaultAiPipe::new` narrowed to `AiPipeConfig` + `AiPipeSnippetContext`; zero cross-slot imports).
  - `cardo-kernel/src/{http_util.rs, api/{mod,admin,control,probe,oauth}.rs, proxy/{mod,mcp,models}.rs}`: `http_util::{scrub_text, api_err, jsonrpc_err, auth_error_response, emit_gateway_pulse, read_body_bounded}` enforces `vault_ref` extra redaction on 100% of HTTP & JSON-RPC error responses.
  - `ModuleRegistry::vault_ref` wrapped in `Arc<DualSlot<dyn VaultRefSlot>>` with `VaultRefHandle` injected into `Identity`, `AiPipe`, `Ledger`, and `ControlMcp`, verified by `hot_swapping_vault_ref_immediately_takes_effect_in_sibling_slots`.
- **Consequences**:
  - Max production `.rs` file dropped -59.5% (`3,383 → 1,370 LOC`); zero breaking API changes; Bagua orthogonality and 100% `vault_ref` error redaction are now machine-enforced (`ADR-006`).

---

## ADR-004: Bidirectional Rust ↔ TypeScript Wire Contract Lock & HTTP 422 Envelope Preservation

- **Status**: **Implemented** (`Batch B4` client `39e5051` + `Batch B5` golden fixtures `b9a3cab`)
- **Context**: Phase 0 (`#19`) found zero automated Rust↔TS schema linkage (`web/test/contracts.test.ts` validated against hand-written TS mocks only), while `client.ts:80-91` discarded `data: ApplyReceipt` on HTTP 422 auto-rollback envelopes (`api.rs:577-591`), `HealthzResponse` was absent from `web/`, and unused non-wire TS mirrors lingered in `cardo.ts`.
- **Options Considered**:
  1. Adopt codegen (`ts-rs`, `specta`, or OpenAPI generator). *(Adds proc-macro build overhead, generated file churn, and custom serialization friction for `chrono`/`BTreeMap`/internally tagged `SlotHealth`.)*
  2. **Commit Rust-generated golden JSON fixtures (`contracts/wire-fixtures.json`) locked bidirectionally with TypeScript `Record<keyof T, true>` key-set assertions** (zero new dependencies) and preserve `CardoApiError<T>.data`.
- **Deletion Test Verdict**: **DELETE** unused non-wire TS mirrors (`Endpoint`, `Policy`, `Plane`, `EndpointKind`, `TransportKind`) and phantom `"rolled_back"` status check; reject heavy codegen toolchains.
- **Chosen Lowest-Complexity Decision**: **Option 2 (Shipped in `39e5051` + `b9a3cab`)**.
  - `crates/cardo-core/tests/wire_contract_fixtures.rs` generates (`CARDO_UPDATE_CONTRACTS=1`) and byte-verifies `contracts/wire-fixtures.json` (791 lines) covering **13 `ApiEnvelope` responses** (incl. HTTP 422 `control_apply_422_rollback` with `ok: false, data: Some(ApplyReceipt { rolled_back_on_error: true })`), **2 `probe_acks`** (`heartbeat_ack`, `logs_ack`), and **compile-time exhaustive `match` arrays for all 11 wire enums** (incl. all 3 tagged `SlotHealth` variants).
  - `web/test/contracts.test.ts` loads `../../contracts/wire-fixtures.json` directly, enforces compile-time + runtime `Record<keyof T, true>` exact key-set equality across all **30 wire DTO interfaces**, both `probe_acks`, and all **11 enums**, and executes every `client.ts` helper against live Rust-serialized envelopes (`#48/#49`).
  - `CardoApiError<T = unknown>` preserves `public readonly data: T | null`; `AiConnectView` surfaces 422 rollback receipts, full 17-char `plan_id`, and exact `"pending" | "applied" | "expired"` status badges.
- **Consequences**:
  - Sub-10ms, zero-dependency, 100% bidirectional compile+test contract lock; renaming/adding/removing any Rust or TS wire field or enum variant immediately breaks `cargo test` and/or `npm test`.

---

## ADR-005: Web 3 Deep Shared Primitives, Pathname SPA Routing & CSS Token Hygiene

- **Status**: **Implemented** (`Batch B4`, commit `39e5051`)
- **Context**: Phase 0 (`#19`) found ~240 LOC of duplicated view plumbing causing concrete defects: 3 drawer shells missing focus trap/restore/`aria-labelledby`/scroll lock; 4 fetch/abort/poll loops with un-aborted polling/retry races and 15s Refresh-button jitter; 2 clipboard handlers where `LogsView.tsx:84` crashed on HTTP Tailnet; `App.tsx` hash-only `replaceState` routing breaking `/network` & Back/Forward; 3 inconsistent CPU steal% thresholds in `NetworkView.tsx`; and CSS bugs including hardcoded `#2563eb` breaking Light Mode `.btn-primary:hover`, missing `color-scheme`, dead `.sr-only`, 3× duplicated banners, and `.alert-row` badge clipping.
- **Options Considered**:
  1. Patch bugs ad-hoc inside each view or adopt Tailwind/CSS Modules. *(Leaves duplication to diverge or violates zero-bloat UI rules.)*
  2. **Extract exactly 3 deep shared primitives** (`Drawer`, `useResource`, `useCopyFeedback`), fix pathname SPA routing + threshold/a11y bugs, and apply surgical `tokens.css`/`app.css` token hygiene while keeping strictly 4 isolated views.
- **Deletion Test Verdict**: **CONSOLIDATE** 3× drawer, 4× fetch/poll, 2× copy, 3× banner CSS classes, and 2× `HubView` capsule controls; **DELETE** `.sr-only` and inline `maxHeight`; **REJECT** synthetic `--space-*` proliferation and splitting single-use view tables.
- **Chosen Lowest-Complexity Decision**: **Option 2 (Shipped in `39e5051`, hardened in `#28/#29`)**.
  - `web/src/components/Drawer.tsx` (151 LOC): Escape (`!e.isComposing` IME-safe), `onPointerDown`-gated scrim dismissal, `aria-labelledby`, initial focus + Tab trap with `insidePanel` recovery when disabled buttons blur focus to `document.body`, focus restoration, body scroll lock.
  - `web/src/lib/useResource.ts` (153 LOC): abort-safe, request-sequence-guarded hook tracking `deps` via `Object.is` (removing unstable `fetcher` from effect deps), separating initial/manual `refreshing` from silent `pollIntervalMs`, resetting poll timer on `refreshSeq`/`deps`, and guarding `document.visibilityState === "visible"`.
  - `web/src/lib/useCopyFeedback.ts` (83 LOC): `try/catch` HTTP-safe clipboard write guarded by `mountedRef` + monotonic `copySeqRef` preventing post-unmount races and timer leaks.
  - `App.tsx` pathname routing (`/`, `/network`, `/ai-connect`, `/logs`) via `pushState`/`popstate` with legacy `#hash` normalization (`resolvePageRoute`/`pageToPath`); `NetworkView` unified `STEAL_WARN_PCT = 20` / `STEAL_CRIT_PCT = 35`; `AiConnectView` `.table-surface` scroll wrapper; unified `<InlineBanner tone="crit|ok|warn">`; explicit `color-scheme: dark/light` + `--accent-hover`/`--ink-on-accent`/`--sem-crit-hover`/`--dur-fast` with **0 hardcoded colors** in `app.css`.
- **Consequences**:
  - Strictly 4 isolated views (`-82 LOC` across views), zero added runtime dependencies (`react` + `react-dom`), and all a11y, race, Light Mode, routing, and HTTP Tailnet defects closed centrally.

---

## ADR-006: Enforceable Architecture Suite & Modular Verification Tooling

- **Status**: **Implemented** (`Batch B4` `39e5051` + `Batch B2` `56c6b87` + `Batch B5` `b9a3cab`)
- **Context**: Phase 0 (`#17`, `#18`, `#19`) showed key `AGENTS.md`/`ARCHITECTURE.md` invariants lacked automated enforcement: `architecture_contracts.rs` checked only `axum`/`rusqlite` substrings in `cardo-core/Cargo.toml`; Yang isolation, Bagua slot orthogonality, and kernel redaction were unenforced; `guardrails.test.ts` used a bypassable single-line import regex; `kernel_integration.rs` mocked 3 core slots; `verify-e2e.mjs` (2,222 LOC monolith) skipped `docs/` & untracked files, embedded split-string host IP arrays, lacked `--scenario`, and omitted `/v1/*`, `/api/control/*`, and `self-update` scenarios.
- **Options Considered**:
  1. Adopt third-party linter suites (`cargo-deny`, `eslint`, `stylelint`). *(Heavy dependency and configuration maintenance burden.)*
  2. **Upgrade existing zero-dependency Rust/Vitest architecture tests, add one zero-dependency Node 22 governance CLI (`scripts/check-governance.mjs`), refactor `kernel_integration.rs` to real modules, and decompose `scripts/e2e/`.**
- **Deletion Test Verdict**: **DELETE** 360-LOC Wave 2 integration mocks, 1,550-LOC monolithic `run()`, split-string host IP arrays, and duplicated leak scanners.
- **Chosen Lowest-Complexity Decision**: **Option 2 (Shipped in `39e5051`, `56c6b87`, `b9a3cab`, tightened in `#28/#29` & `#48/#49/#50`)**.
  - **Rust (`architecture_contracts.rs`, 15 tests + `cardo-modules` manifest ceiling test)**: full 4-crate DAG + no `unused_workspace_dependencies = "allow"`; Yang `proxy/` zero `rusqlite`/`crate::store`/`cardo_core::exec` check; literal-aware comment/`#[cfg(test)]` stripper + whole-file Bagua 8-slot orthogonality scanner (catching multi-line grouped `use`, relative `super::`, and `Default<Slot>` re-exports); multi-line `ApiEnvelope::<...>::err` & raw `redact_text` kernel redaction scanner; self-test proving 6 synthetic bypass patterns are caught without false positives.
  - **Web (`guardrails.test.ts`, 7 tests)**: TypeScript AST (`ts.createSourceFile`) cross-view import/export/dynamic-`import()` guard; tightened CSS transition regex; 0 hardcoded colors, 0 undefined/unused tokens, explicit `color-scheme`, 0 dead CSS classes; `package.json` runtime dep allowlist (`react`, `react-dom`); leak/PII scan extended to `web/test/`.
  - **Governance CLI & Modular E2E (`scripts/check-governance.mjs` + `scripts/e2e/{helpers,mocks,scenarios,static-scan}.mjs` + `scripts/verify-e2e.mjs` CLI)**: shared `static-scan.mjs` (0.05s across tracked + untracked files incl. `docs/` & `web/dist` freshness, generic non-RFC6598/RFC1918/loopback/RFC5737 IPv4 guard + `CARDO_SCAN_EXTRA_BLOCKLIST`, minified-CSS-safe transition regex); `--all` and `--release-e2e` single-command gates; 10 filterable E2E scenarios (`--list` / `--scenario`) covering `/v1/*`, `/api/control/*`, and live local mock `self-update`.
- **Consequences**:
  - Every architectural rule in `AGENTS.md` and `docs/ARCHITECTURE.md` is now a fast, zero-dependency, machine-enforced gate.

---

## ADR-007: Pending Product Decisions (`NEEDS_DECISION`)

- **Status**: **Pending Product Owner Confirmation** (Non-blocking; all Batches `B0`–`B5` shipped cleanly around these 6 boundaries)
- **Context**: Phase 0 audits (`#17`, `#18`, `#19`) surfaced 6 product/behavioral choices where silent assumptions would risk diverging from operator intent. Governance batches preserved current documented behavior while eliminating every unambiguous security, state, and runtime bug.
- **Options Considered (Per Decision Item)**:

| ID | Topic & Evidence | Option A (Wire / Add Behavior) | Option B (Defer / Simplify / Prune) | Deletion Test Verdict | Recommended Default |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **DEC-01** | **Unwired `McpProfileConfig.rate_limit_rpm` & `PortalServiceConfig.health_url`** (`cardo.example.yaml`, `config/schema.rs`) | Wire `rate_limit_rpm` into `DefaultAiPipe`'s existing sliding-window RPM limiter and add bounded `health_url` probing using `Portal`'s `NetworkProbe` capability. | Keep schema fields as documented Phase 2 hooks (dead `DefaultPortal::health_cache` already deleted in `767aa58`) or prune fields until needed. | Dead `health_cache` already deleted; wire only if active v0.2 enforcement is desired. | Wire `rate_limit_rpm` (low cost, config already sets it); confirm `health_url` priority. |
| **DEC-02** | **Desktop UI Admin Auth Flow** (`api/mod.rs`, `cardo.example.yaml`, `web/src/api/client.ts`) | Add lightweight session exchange (`POST /api/auth/session` setting `HttpOnly; SameSite=Strict` cookie + minimal unlock modal when `/api/*` returns 401). | Rely exclusively on external reverse-proxy auth (Cloudflare Access / loopback bypass) and document `admin_bearer_token` for `/cardo/mcp` + API clients. | Avoid building full user/account UI (red line); minimal token-to-cookie unlock only if direct browser admin auth is required. | Confirm whether browser UI is ever exposed directly with `admin_session_secret` enabled. |
| **DEC-03** | **UI Copy Language Unification** (`LogsView.tsx` Chinese `导出脱敏诊断快照` / `导出中...` vs English elsewhere) | Unify all 4 views to consistent English (e.g., `Export Redacted Diagnostics`) — or full Chinese across all 4 views. | Keep exact Chinese action button per `docs/ARCHITECTURE.md §5` and English elsewhere. | Zero architectural complexity either way; pure UX copy consistency. | Unify to consistent English (or full Chinese); `39e5051` preserved existing copy pending confirmation. |
| **DEC-04** | **`POST /api/control/plan` Invalid-YAML Response Shape** (`control_mcp.rs`, `api/control.rs`, `AiConnectView.tsx`) | Return a non-stored `PlanReceipt { diff.valid: false, diff.errors }` (HTTP 200 or 422) when YAML parses but fails validation so the UI renders structural diff + `"Blocked"` badge. | Keep HTTP 400 `ApiEnvelope::err` on invalid config and **DELETE** the unreachable `diff.valid === false` UI branch. | Option B deletes dead UI code; Option A activates richer diff review for operators. | Confirm preferred API/UI contract (also align `{ yaml }` vs MCP `proposed_yaml`). |
| **DEC-05** | **`cardo self-update` Systemd Restart & 10s `/healthz` Auto-Rollback Orchestration** (`deploy/cardo-update.service`, `ARCHITECTURE.md:119`) | Implement in `deploy/cardo-update.service` (`ExecStartPost` restarting `cardo.service` + 10s `/healthz` `.bak` rollback helper). | Add explicit `--restart-unit cardo.service` flag to `cardo self-update` (invoking allowlisted `systemctl restart` + built-in 10s `/healthz` probe + `.bak` rollback). | Option B keeps rollback logic single-sourced in Rust (`cardo-core::update`) instead of shell scripts in systemd units. | Option B (`--restart-unit` via `cardo_core::exec` allowlist), building on B2's live `/healthz` `IdleGate`. |
| **DEC-06** | **Phase 2 Config Schema Placeholders** (`PortalConfig.title`, `IngressConfig.cloudflare_*`, `IngressRouteConfig.endpoint_id`, `MeshNodeConfig.expected_services`; plus `oauth21_or_bearer` & unused `fetchModules`/`fetchUpdateStatus`) | Keep validated fields in `CardoConfig` documented as Phase 2 forward-compatible hooks (and keep `fetchModules`/`fetchUpdateStatus` for full `/api/*` client parity). | Prune unread fields from `CardoConfig` (and unused client methods) until Phase 2 lands to minimize schema surface. | Keeping unused schema fields violates strict minimalism unless Phase 2 forward-compatibility is prioritized. | Confirm keep-as-Phase-2 vs prune before locking v0.2 schema. |

- **Chosen Lowest-Complexity Decision**: Keep all 6 items cleanly surfaced under `NEEDS_DECISION` in `BACKLOG.md` for explicit product sign-off.
- **Consequences**: Zero blocked governance execution, zero unrequested UX/API surprises, and a crisp 6-item decision list.

---

## ADR-008: Yang Proxy Resource Safety, Graceful Drain, Live Daemon-Aware `IdleGate` & Edge Probe Reliability

- **Status**: **Implemented** (`Batch B2`, commit `56c6b87`, unified in `Batch B3` `fa0a03d`)
- **Context**: Phase 0 (`#18` §1.4 & §3) exposed critical Yang data-plane, drain, update, and edge-probe defects: `handle_v1_model_proxy` silently returned `200 OK` + empty body via `.unwrap_or_default()` on read failure and ignored `upstream.timeout_secs`/`disable_keepalive`; non-streaming reads lacked body read timeouts; SSE streams leaked `ActiveStreamGuard` on dropped clients; `axum::serve` hung on open SSE making `drain_timeout_secs` unreachable and dropping buffered pulses; `cardo self-update --apply` hardcoded `active_streams: 0` without checking daemon `/healthz`; `cardo-probe` dropped burst log lines `>200` and failed to drain keepalive responses; and `deploy/cardo-probe.service` lacked `SupplementaryGroups=systemd-journal`.
- **Options Considered**:
  1. Patch individual timeouts/error branches ad-hoc while leaving CLI `IdleGate` offline-only. *(Fails `AGENTS.md`/`ARCHITECTURE.md §3` active-stream gate and leaves SSE drain & final-pulse flushing broken.)*
  2. **Implement unified Yang SSE/body helpers, decoupled `pulse_shutdown_tx` graceful drain, live `/healthz`-backed CLI `IdleGate`, and probe/systemd reliability fixes.**
- **Deletion Test Verdict**: **CONSOLIDATE** duplicated MCP and `/v1/*` SSE/body loops into `proxy/mod.rs::stream_sse_response`; zero new crates or background daemons.
- **Chosen Lowest-Complexity Decision**: **Option 2 (Shipped in `56c6b87` + `fa0a03d`, hardened in `#38/#39`)**.
  - **Yang proxy**: unified `stream_sse_response` checks `if !*shutdown_rx.borrow_and_update()` before entering `tokio::select! { biased; _ = tx.closed() => ..., changed = shutdown_rx.changed() => ..., chunk_res = resp.chunk() => ... }` (releasing `ActiveStreamGuard` promptly and emitting mid-stream error pulses); bounded non-streaming body reads enforce `upstream.timeout_secs`, returning `502` (`UpstreamError`) on read/truncation failure and `504` (`UpstreamTimeout`) on timeout; `keepalive_client` sets `.no_proxy()` (`#38/#39`) matching `loopback_client`; monotonic `boot_instant` + `last_activity_offset_ms` replaces wall-clock activity tracking; `server.max_request_body_bytes` enforced dynamically after hot-reload.
  - **Decoupled graceful drain**: separate `pulse_shutdown_tx` (`trigger_pulse_shutdown()`) fires ONLY after `axum::serve` returns and `active_stream_count() == 0` (`#38/#39`), ensuring final pulses from draining SSE streams always flush to SQLite (and breaking `Arc<KernelState>` ref-cycle).
  - **Live daemon-aware `IdleGate`**: `probe_local_daemon_health` queries `http://{bind_host}:{port}/healthz` (2s no-proxy) during `cardo self-update` when `--config` is passed, deferring automatically while `active_streams > 0` or `!idle_gate_ready` (verified live in E2E Scenario 10 `self-update`).
  - **Edge probe & deploy**: `IncrementalLogTailer::read_new_lines` advances offset strictly to emitted `\n` boundaries (with UTF-8 floor guard for `>64 KiB` no-newline lines); `send_signed_json` drains response bodies for keepalive reuse; `deploy/cardo-probe.service` adds `SupplementaryGroups=systemd-journal` and `deploy/cardo-update.service` / `deploy/README.md` document live `/healthz` checks & rollback.
- **Consequences**:
  - Guarantees non-blocking Yang forwarding, leak-free `ActiveStreamGuard`, lossless shutdown pulse flushing, genuine zero-stream idle self-updates, lossless edge log tailing, and journald access within strict RSS budgets (`cardo ~14.3 MiB`, `cardo-probe ~6.5 MiB`).
