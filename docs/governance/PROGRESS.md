# Cardo Architectural Governance Progress Log (`docs/governance/PROGRESS.md`)

> Round-by-round execution log and before/after scorecard for the Cardo Architectural Governance campaign (`refactor/arch-governance`).
> Worktree: `/home/ctyun/Workspaces/cardo/.work/arch-governance` · Baseline `main`: `8ae9a63` · Latest Code Commit: `b9a3cab`

---

## Before / After Campaign Scorecard (`8ae9a63` vs `b9a3cab`)

| Metric | Phase 0 Baseline (`8ae9a63`) | Shipped (`b9a3cab`) | Delta | Hard Budget / Target |
| :--- | :--- | :--- | :--- | :--- |
| **Tracked Files (excl. locks)** | 71 files (32,312 LOC; 31,288 baseline code/cfg) | **105 files** (39,905 LOC; 80 code files = 37,415 LOC) | +34 files (+6,285 code LOC: `+5,077` tests/contracts/E2E, `+850` hardened prod Rust) | Modular & machine-verified |
| **Rust `.rs` Footprint** | 33 files · 23,208 LOC (`core` 5,262 · `modules` 9,449 · `kernel` 7,021 · `probe` 1,476) | **54 files · 27,085 LOC** (`core` 8,395 · `modules` 9,479 · `kernel` 7,950 · **`probe` 1,261**) | `probe` **-215 LOC (-14.6%)** · `updater.rs` **-268 LOC (-41.0%)** · dedicated test files **+3,027 LOC** | Lean runtime, deep test coverage |
| **Max Production `.rs` File** | `identity.rs` (**3,383 LOC**) | `identity/oauth_server.rs` (**1,370 LOC**) | **-2,013 LOC (-59.5%)** | 5 monoliths → 25 cohesive submodules |
| **Web Footprint (`web/`)** | 15 files · 5,672 LOC (`src` 4,993 · `test` 679 · 4 views 2,131) | **18 files · 6,847 LOC** (`src` 5,350 · `test` 1,497 · **4 views 2,049**) | 4 views **-82 LOC** · 3 shared primitives `+387 LOC` · tests **+818 LOC** | Strictly 4 isolated views |
| **E2E & Governance Scripts** | 1 file · `verify-e2e.mjs` (2,222 LOC) | **6 files · 3,455 LOC** (`verify-e2e.mjs` **297 LOC** + `check-governance.mjs` 120 + `e2e/` 4 modules) | Entrypoint **-86.6%** · +3 live E2E scenarios + fast 0.05s gate | Single-command DoD (`--all` / `--release-e2e`) |
| **Rust Automated Tests** | **56 passed** | **74 passed** (`core` 22 + 15 arch + 1 wire · `modules` 22 · `kernel` 8 · `probe` 6) | **+18 tests (+32%)** | 0 warnings (`clippy -D warnings`) |
| **Web Automated Tests** | **13 passed** | **21 passed** (`guardrails.test.ts` 7 · `contracts.test.ts` 14) | **+8 tests (+62%)** | AST guardrails + golden wire lock |
| **Offline E2E Scenarios** | **7/7 passed** | **10/10 passed** (+ `v1-models`, `http-control`, `self-update`) | **+3 scenarios (+43%)** | `--scenario` filter + real-process E2E |
| **Enforceable Architecture Gates** | Partial manual checks (0 Rust↔TS lock) | **100% automated** (4-crate DAG, Yang, Bagua, `vault_ref` redaction, capability ceilings, 13-env/2-ack/30-DTO/11-enum wire lock, AST cross-view, CSS/dep allowlist, 107-file zero-leak scan) | **0 violations** | `node scripts/check-governance.mjs --all` |
| **Embedded Web Bundle** | HTML 0.50 kB · CSS 21.58 kB · JS 275.87 kB | HTML 0.50 kB · CSS 21.76 kB (4.49 gz) · JS 278.53 kB (84.02 gz) | +0.18 kB CSS / +2.66 kB JS | Zero CDN; `react` + `react-dom` only |
| **`cardo` Release Binary** | **8.03 MiB** (8,422,712 B) | **8.28 MiB** (8,684,824 B) | +0.25 MiB | `opt-level="z"`, LTO, stripped |
| **`cardo-probe` Release Binary** | **4.39 MiB** (4,601,840 B) | **4.40 MiB** (4,617,104 B) | +0.01 MiB | `tempfile` & `rt-multi-thread` pruned |
| **`cardo` Live `VmRSS`** | **13.56 MiB** steady (10.77 startup) | **14.34–14.95 MiB** steady (11.09 startup; `#51` `14.34 MiB`) | +0.78 MiB | **`< 35 MiB`** (PASS) |
| **`cardo-probe` Live `VmRSS`** | **6.51 MiB** (1 thread) | **6.52–6.57 MiB** (1 thread; `#51` `6.57 MiB`) | +0.06 MiB | **`< 8 MiB`** (PASS) |
| **Split-Brains / P0 Security / Web Runtime Bugs** | 3 split-brains · 7 P0 security · 5 Yang/probe/drain · 4 Web runtime | **0 remaining** (12 independent-review catches fixed prior to commit) | **100% closed** | Zero regressions |

---

## Round 0 — Phase 0 Deep Read-Only Architecture Audit (`DONE`)

- **Baseline Commit**: `8ae9a63` (Cardo v0.1.0 Milestone 1, Gate 1–4 verified in `#11`/`#12`)
- **Auditors**: `auditor-core-modules` (`#17`), `auditor-runtime-probe` (`#18`), `auditor-web-contracts` (`#19`)
- **Summary**: Mapped every crate, state store, cross-crate duplicate, wire contract drift, CSS/runtime bug, and enforceable-architecture gap across 31,288 baseline LOC; isolated 6 non-blocking product choices (`DEC-01`..`DEC-06`) into `ADR-007` so safe P0–P2 governance work executed without blocking.

---

## Round 1–5 — Completed Governance Batches (`e1c9508..b9a3cab`)

### Batch B0 — Living Governance Baseline (`DONE` · `e1c9508`)
- **Owner**: `doc-steward` (`#25`)
- **Diff**: 4 files created (`+525 / -0` LOC): `docs/governance/{ARCHITECTURE_MAP,ADR,BACKLOG,PROGRESS}.md`.
- **Verification**: 100% factual synthesis of `#11`/`#12`/`#17`/`#18`/`#19`; zero-leak scan passed (0 matches).

### Batch B4 — Web Deep Primitives, 422/Routing/CSS Fixes & AST Guardrails (`DONE` · `39e5051`)
- **Owner**: `web-governor` (`#26`, `#29`) · **Reviewer**: `arch-reviewer` (`#28`, `#30`) · **ADRs**: `ADR-005`, `ADR-004` (client)
- **Diff**: 15 files changed (`+1,608 / -858` LOC; 4 views shrank `2,131 → 2,049 LOC`).
- **Key Deliverables**: Preserved `CardoApiError<T>.data` for HTTP 422 auto-rollback `ApplyReceipt`; added `HealthzResponse`/`fetchHealthz`; pruned 5 unused non-wire TS mirrors; extracted `Drawer.tsx`, `useResource.ts`, `useCopyFeedback.ts`, `<InlineBanner>`; fixed pathname SPA routing (`/network`, `/ai-connect`, `/logs` + legacy `#hash`), 15s Refresh jitter, CPU steal% thresholds (`20`/`35`), Light Mode `.btn-primary:hover`, `color-scheme: dark/light`, 0 hardcoded colors in `app.css`, and dead `.sr-only`.
- **Independent Review Catches Fixed (`#28` → `#29`)**:
  1. `useResource.ts`: added `Object.is`-tracked `deps`, removed unstable `fetcher` from effect dep arrays (eliminating infinite abort/re-fetch loops), added poll reset & `visibilityState` guard.
  2. `Drawer.tsx`: fixed `Tab`/`Shift+Tab` trap with `insidePanel` recovery when disabled buttons blur to `document.body`, added IME `e.isComposing` guard and `onPointerDown`-gated scrim dismissal.
  3. `useCopyFeedback.ts`: added `mountedRef` + monotonic `copySeqRef` preventing post-unmount races & timer leaks.
  4. `guardrails.test.ts`: replaced regex import scan with TypeScript AST (`ts.createSourceFile`) and tightened CSS transition check.
- **Verification Gate (Exit 0)**: `npm run typecheck`, `npm test` (**20/20**), `npm run build` (CSS 21.76 kB, JS 278.53 kB).

### Batch B1 — Canonical `cardo-core` Primitives, P0 Security Fixes & Dep Pruning (`DONE` · `767aa58`)
- **Owner**: `rust-governor` (`#31`, `#34`) · **Reviewer**: `arch-reviewer` (`#33`, `#35`) · **ADRs**: `ADR-001`
- **Diff**: 32 files changed (`+1,906 / -1,829` LOC; net production Rust LOC reduced, `cardo-probe` deleted 304-LOC updater copy).
- **Key Deliverables**: Closed `redact.rs` Regex #7 `\b` leak across all 23 `SENSITIVE_JSON_KEYS`; centralized Ed25519/random/HMAC/`0600` IO & bounded `ReplayGuard` (`16_384` + dynamic `window_secs`) in `crypto.rs`; moved `HealthzResponse`/`Probe*Ack` & canonical `Severity`/`StreamKind`/`ErrorClass` helpers to `model.rs`; added typed `AuthSchemeRequirement`/`UpstreamAuthMode`, canonical `SecretRef::resolve(enforce_0600)` (closing CLI & probe `0600`/extractor gaps), `path_matches_prefix`, `resolve_data_path` (`oauth-state.json`), `build_upstream_auth_header`; lifted `run_component_self_update` & `build_http_client` with strict `verify_staged_binary` (`ENOEXEC` fix); enforced `sandbox::verify_signed_manifest` capability ceilings; pruned 14 dead items, `unused_workspace_dependencies = "allow"`, 10+ unused deps, and `tokio/rt-multi-thread` off `cardo-probe`.
- **Independent Review Catches Fixed (`#33` → `#34`)**:
  1. `update.rs`: wrapped `resp.chunk().await` and `.json().await` with `e.without_url()` so signed download/API URLs cannot leak via anyhow error chains.
  2. `crypto.rs`: added `std::fs::symlink_metadata` check in `set_file_0600` refusing symlinks before `chmod` (with Unix regression test).
- **Verification Gate (Exit 0)**: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), `cargo test --workspace` (**63/63**).

### Batch B2 — Single-Owner State, Yang Safety, Decoupled Drain, Probe/Deploy & Real-Module Tests (`DONE` · `56c6b87`)
- **Owner**: `rust-governor` (`#37`, `#39`) · **Reviewer**: `arch-reviewer` (`#38`, `#40`) · **ADRs**: `ADR-002`, `ADR-008`
- **Diff**: 19 files changed (`+2,742 / -1,189` LOC; deleted 360-LOC Wave 2 integration mocks & all split-brain mirrors).
- **Key Deliverables**: Single-owner post-self-check `0600` `snapshot-*.yaml` backups, `0600` `control-plans.json`, unified `KernelState::rollback_config` closing `api.rs:640` `allow_apply=false` bypass; SQLite `KernelStore` canonical log/pulse store (`spawn_blocking`, CI prefix `source`, `req_id` search, escaped `LIKE`, periodic `prune_expired`, `LogDedupKey`, 0 `/api/diagnostics` duplicates, real filtered `cardo_logs_query`); `MeshSlot::ingest_probe_heartbeat_at` with persisted `received_at`, dual snapshot invalidation, `PortalSlot` sole module alerts; `/v1/*` `502`/`504` body safety, SSE `tx.closed()`, monotonic `last_activity_offset_ms`, dynamic `max_request_body_bytes`, live `/healthz` daemon `IdleGate`; probe newline/UTF-8 tailer + keepalive drain; `deploy/cardo-probe.service` `systemd-journal` group & `deploy/cardo-update.service` updates; real `build_default_modules` in `kernel_integration.rs`.
- **Independent Review Catches Fixed (`#38` → `#39`)**:
  1. Closed concurrent double-apply / `base_sha256` drift TOCTOU under exclusive `config_tx_lock` and merged disk `control-plans.json` in `plan_config`/`finalize_plan` (+ `tokio::join!` regression tests).
  2. Decoupled `pulse_shutdown_tx` (`trigger_pulse_shutdown()` fires only after `axum::serve` exits & `active_stream_count() == 0`) and added `borrow_and_update()` before `tokio::select!` in SSE loops & pulse consumer.
  3. Added `.no_proxy()` to `keepalive_client` matching `loopback_client`.
- **Verification Gate (Exit 0)**: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), `cargo test --workspace` (**66/66**).

### Batch B3 — Deep Module Decomposition & Live `VaultRefHandle` Hot-Swap (`DONE` · `fa0a03d`)
- **Owner**: `rust-governor` (`#42`) · **Reviewer**: `arch-reviewer` (`#43` — approved cleanly, 1 doc-comment nit fixed in B5) · **ADRs**: `ADR-003`
- **Diff**: 35 files changed (`+10,028 / -9,501` LOC; 5 monoliths deleted → 25 cohesive submodules + `snippets.rs` + `http_util.rs`).
- **Key Deliverables**: Split `cardo-core/src/config/`, `cardo-modules/src/identity/`, `cardo-modules/src/ai_pipe/` + `snippets.rs` (0 cross-slot imports), `cardo-kernel/src/{api/,proxy/,http_util.rs}`; unified `stream_sse_response`; 100% `vault_ref` error scrubbing on every HTTP & JSON-RPC error response; wrapped `ModuleRegistry::vault_ref` in `Arc<DualSlot<dyn VaultRefSlot>>` + `VaultRefHandle` for live single-slot hot-swap.
- **Verification Gate (Exit 0)**: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), `cargo test --workspace` (**67/67**).

### Batch B5 — Golden Wire Contract Lock, Enforceable Architecture Gates & 10-Scenario Modular E2E (`DONE` · `b9a3cab`)
- **Owners**: `rust-governor` (`B5-A` `#46`, `#50`) + `web-governor` (`B5-B` `#47`, `#49`) · **Reviewer**: `arch-reviewer` (`#48`, `#51`) · **ADRs**: `ADR-004`, `ADR-006`
- **Diff**: 12 files changed (`+6,565 / -2,431` LOC).
- **Key Deliverables**: Fixed `#43` doc-comment nit; generated & locked `contracts/wire-fixtures.json` (791 lines: 13 envelopes, 2 `probe_acks`, 30 DTOs, 11 enums) bidirectionally via `wire_contract_fixtures.rs` & `web/test/contracts.test.ts`; added 5 enforceable Rust architecture tests (4-crate DAG, Yang isolation, Bagua orthogonality, kernel `vault_ref` redaction, builtin capability ceilings); created zero-dep `scripts/check-governance.mjs` + shared `scripts/e2e/static-scan.mjs` (0.05s across 107 files + `web/dist` freshness); decomposed `scripts/verify-e2e.mjs` (2,222 → 297 LOC CLI) + `scripts/e2e/{helpers,mocks,scenarios}.mjs` adding 3 live scenarios (`v1-models`, `http-control`, `self-update`).
- **Independent Review Catches Fixed (`#48` → `#49` / `#50`)**:
  1. `architecture_contracts.rs`: added literal-aware comment/`#[cfg(test)]` stripper + whole-file multi-line/relative/`Default<Slot>` Bagua & multi-line `ApiEnvelope::<...>::err` redaction scanners + 6 synthetic bypass self-tests (`73 → 74` Rust tests).
  2. `scripts/e2e/static-scan.mjs`: tightened `FORBIDDEN_TRANSITION_RE` (`[^;{}]*(?<![-\w])all(?![-\w])`) preventing minified-CSS cross-rule bleed & hyphenated false positives.
  3. `scripts/e2e/scenarios.mjs`: renamed Scenario 9 seeded backup to canonical `snapshot-20261203T000000Z-1.yaml`.
  4. `web/test/contracts.test.ts`: added exact envelope & payload key-set assertions on `probe_acks.{heartbeat_ack,logs_ack}` (100% fixture coverage).
- **Verification Gate (Exit 0)**: `node scripts/check-governance.mjs --all` (74/74 Rust, 21/21 Web, 0 static violations across 107 files + 3 dist assets); `node scripts/verify-e2e.mjs` (**10/10** scenarios; `cardo` `14.34 MiB < 35 MiB`, `cardo-probe` `6.57 MiB < 8 MiB`).

---

## Round 6 — Batch B6 Final Convergence Audit & Governance Docs Closure (`DONE — CONVERGED`)

- **Convergence Audit (`#54` · `arch-reviewer`)**: **VERDICT = `CONVERGED`**. Audited full `main..HEAD` (`e1c9508..b9a3cab`, 89 files changed), confirmed 0 remaining safe high-value architectural entropy, 0 `TODO`/`FIXME`/`HACK`, 0 split-brain stores, 0 unmigrated duplicates, and 100% clean `main` (`8ae9a63`).
- **Final Single-Command DoD Gate (`node scripts/check-governance.mjs --release-e2e`)**: **PASS (exit 0)** — `cargo fmt --check`, `cargo clippy -D warnings` (0 warnings), `cargo test --workspace` (**74/74**), `tsc --noEmit`, `vitest run` (**21/21**), `vite build` (`web/dist` fresh), static scan (**0 leaks/violations across 107 files + 3 dist assets**), `cargo build --release --workspace` (`cardo` `8.28 MiB`, `cardo-probe` `4.40 MiB`), and `scripts/verify-e2e.mjs` (**10/10 scenarios in 4.72s**; live RSS `cardo` `14.11 MiB < 35 MiB`, `cardo-probe` `6.46 MiB < 8 MiB`, `threads=1`).
- **Docs Sync (`#55` · `doc-steward`)**: Updated all 4 living governance docs (`ARCHITECTURE_MAP.md`, `ADR.md`, `BACKLOG.md`, `PROGRESS.md`) with exact final metrics, commit SHAs, all 12 independent-review catches fixed, and `DEC-01`..`DEC-06` product decisions parked cleanly in `ADR-007`.
