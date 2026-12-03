# Cardo Architectural Governance Progress Log (`docs/governance/PROGRESS.md`)

> Round-by-round execution log and before/after scorecard for the Cardo Architectural Governance campaign (`refactor/arch-governance`).
> Worktree: `/home/ctyun/Workspaces/cardo/.work/arch-governance` · Baseline Commit: `8ae9a63`

---

## Before / After Campaign Scorecard

| Metric | Phase 0 Baseline (`8ae9a63`) | Hard Budget / Target | Current / Final (`TBD`) | Delta |
| :--- | :--- | :--- | :--- | :--- |
| **Total Tracked Codebase LOC** | **31,288 LOC** | Net negative LOC | _TBD (post-B6)_ | _TBD_ |
| **Rust `.rs` LOC (4 crates)** | 23,208 LOC (`core` 5,262 · `modules` 9,449 · `kernel` 7,021 · `probe` 1,476) | Lower total LOC, 0 monoliths `> 1,000 LOC` | _TBD_ | _TBD_ |
| **Web LOC (`web/src` + `web/test`)** | 5,672 LOC (`src` 4,993 · `test` 679) | Net negative `src` LOC, strictly 4 isolated views | _TBD_ | _TBD_ |
| **Rust Automated Tests** | **56 passed** | All pass + DAG/Yang/Bagua/Wire/State regression tests | _TBD_ | _TBD_ |
| **Web Automated Tests** | **13 passed** | All pass + golden fixtures + CSS/multi-line import guards | _TBD_ | _TBD_ |
| **Offline E2E Scenarios** | **7/7 passed** | **10/10 passed** (+ `/v1/*`, `/api/control/*`, mock `self-update`) | _TBD_ | _TBD_ |
| **`cardo` Release Binary** | **8.03 MiB** (8,422,712 B) | `<= 8.03 MiB` | _TBD_ | _TBD_ |
| **`cardo-probe` Release Binary** | **4.39 MiB** (4,601,840 B) | `< 4.39 MiB` (post dep & updater pruning) | _TBD_ | _TBD_ |
| **`cardo` Live `VmRSS`** | **13.56 MiB** steady (10.77 MiB startup) | `< 35 MiB` | _TBD_ | _TBD_ |
| **`cardo-probe` Live `VmRSS`** | **6.51 MiB** (1 thread) | `< 8 MiB` (1 thread) | _TBD_ | _TBD_ |
| **Known Split-Brains / P0 Security Bugs** | **3 split-brains · 6 P0 security/correctness · 4 Web runtime bugs** | **0** | _TBD_ | _TBD_ |

---

## Round 0 — Phase 0 Deep Read-Only Architecture Audit (`DONE`)

- **Date**: 2026-12-03 / 2026-12-04
- **Baseline Commit**: `8ae9a63` (Cardo v0.1.0 Milestone 1, Gate 1–4 verified in `#11` / `#12`)
- **Auditors**: `auditor-core-modules` (`#17`), `auditor-runtime-probe` (`#18`), `auditor-web-contracts` (`#19`)
- **Key Findings Synthesized**:
  1. **Security & Redaction Gaps**: `redact.rs:81` Regex #7 `\b` misses unquoted `hmac_secret=`/`session_secret=`/`bearer_token=`/`private_key=`/`set_cookie=`; `ModuleRegistry::verify_manifest` (`registry.rs:310`) and `cardo module verify` bypass capability ceilings; unvalidated `String` `auth_scheme` silently downgrades on typos; CLI & probe skip `0600` secret checks; `api.rs:640` bypasses `allow_apply=false` on rollback; `updater.rs:635` & `probe/lib.rs:847` swallow `ENOEXEC`; `api.rs`/`proxy.rs` skip `vault_ref` extra redaction patterns.
  2. **Three State Split-Brains**: Config plans/backups/rollback (4 stores, double backup, pruning collision, plan amnesia on reload, premature write before self-check); Logs & pulses (4 stores, guaranteed 2× duplicates in `/api/diagnostics`, 3 divergent filter engines, 100-row cap blinding `cardo_logs_query`); Heartbeats & alerts (dead nodes revived on restart/reload via `Utc::now()`, duplicate module alerts from mismatched IDs, stale `hub_snapshot`).
  3. **Yang Data-Plane, Drain & Update Safety**: `handle_v1_model_proxy` returns silent `200 OK` empty body on read failure; SSE tasks leak `ActiveStreamGuard` on dropped clients; `drain_timeout_secs` unreachable on live SSE; `cardo self-update --apply` hardcodes `active_streams: 0` bypassing live daemon `/healthz`; `cardo-probe` drops burst log lines `>200` and doesn't drain keepalive responses.
  4. **Cross-Crate Duplication & Monoliths**: ~304-LOC duplicated self-updater in `cardo-probe`, 4× secret resolution, 5× severity rank/inference, 4× enum string conversion, 4× path matching, 10+ unused Cargo deps; 7 oversized files (`identity.rs` 3,383, `verify-e2e.mjs` 2,222, `config.rs` 1,519, `api.rs` 1,315, `ai_pipe.rs` 1,312, `control_mcp.rs` 1,228, `proxy.rs` 1,211); cross-slot coupling (`control_mcp.rs:10`) and broken `VaultRefSlot` hot-swap indirection.
  5. **Wire Contract & Web Defects**: Zero automated Rust↔TS schema lock; HTTP 422 auto-rollback `ApplyReceipt` discarded by `CardoApiError`; `App.tsx` hash-only routing breaks `/network` & Back/Forward + 15s Refresh jitter; `LogsView.tsx:84` unhandled clipboard rejection on HTTP Tailnet; 3× drawer / 4× fetch / 2× copy duplication; Light Mode `.btn-primary:hover` bug & missing `color-scheme`.
  6. **6 Product Decisions Surfaced (`ADR-007`)**: Isolated cleanly as `NEEDS_DECISION` (`DEC-01`..`DEC-06`) so safe engineering batches proceed unblocked.

---

## Round 1 — Batch Execution Log (`B0`–`B6`)

### Batch B0 — Living Governance Documentation (`DONE` — awaiting coordinator commit)
- **Owner**: `doc-steward`
- **Commit SHA**: `_pending coordinator atomic commit_`
- **Deliverables**: Created `docs/governance/ARCHITECTURE_MAP.md`, `docs/governance/ADR.md` (`ADR-001`..`ADR-008`), `docs/governance/BACKLOG.md`, `docs/governance/PROGRESS.md`.
- **LOC Delta**: `+docs/governance/*` (governance docs only; 0 runtime LOC change).
- **Verification**: 100% factual synthesis of `#11`, `#12`, `#17`, `#18`, `#19`, `AGENTS.md`, `docs/ARCHITECTURE.md`; zero-leak compliance verified.

### Batch B1 — Canonical `cardo-core` Primitives, P0 Security Fixes & Dep Pruning (`IN_PROGRESS`)
- **Owner**: `rust-governor` (`#23`) · **ADRs**: `ADR-001`
- **Commit SHA**: `_TBD_`
- **Scope**: `redact.rs` Regex #7 fix; `cardo-core::crypto` Ed25519/random/HMAC/`0600` IO & bounded `ReplayGuard`; `cardo-core::model` wire DTO SSOT & `Severity` rank/inference; typed `AuthSchemeRequirement`/`UpstreamAuthMode` & canonical `SecretRef::resolve`; unified `run_component_self_update` & `build_http_client`; manifest capability ceiling enforcement; dead-code & Cargo dependency pruning.
- **LOC Delta**: `_TBD_`
- **Tests**: `_TBD_` (`cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`)

### Batch B4 — Web Deep Primitives, Wire/Runtime/Light-Mode Fixes & Web Guardrails (`IN_PROGRESS`)
- **Owner**: `web-governor` (`#24`) · **ADRs**: `ADR-005`, `ADR-004` (client)
- **Commit SHA**: `_TBD_`
- **Scope**: Preserve `CardoApiError.data` on HTTP 422 rollback; `HealthzResponse`/`fetchHealthz`; prune dead non-wire TS mirrors; extract `Drawer`, `useResource`, `useCopyFeedback`; fix pathname SPA routing, refresh jitter, steal% thresholds, table scroll & a11y; CSS token hygiene & Light Mode hover fix; upgrade `guardrails.test.ts` & `contracts.test.ts`.
- **LOC Delta / Bundle Sizes**: `_TBD_`
- **Tests**: `_TBD_` (`npm run typecheck`, `npm test`, `npm run build`)

### Batch B2 — Single-Owner State, Yang Safety, Graceful Drain & Probe/Deploy Reliability (`TODO`)
- **Owner**: `_TBD_` · **ADRs**: `ADR-002`, `ADR-008`
- **Commit SHA**: `_TBD_`
- **Scope**: Config backup/plan/rollback single owner + `allow_apply` guard; SQLite `KernelStore` canonical log/pulse store + `/api/diagnostics` dedup; `MeshSlot` persisted `received_at` & `PortalSlot` sole module alerts; Yang SSE `tx.closed()` + body read timeout + 502 propagation + `CancellationToken` drain; daemon-aware `/healthz` `IdleGate`; probe tailer & systemd unit fixes.
- **LOC Delta**: `_TBD_`
- **Tests**: `_TBD_`

### Batch B3 — Deep Module Decomposition & Live `VaultRef` Indirection (`TODO`)
- **Owner**: `_TBD_` · **ADRs**: `ADR-003`
- **Commit SHA**: `_TBD_`
- **Scope**: Split `config/`, `identity/`, `ai_pipe/` + `snippets.rs` (0 cross-slot imports), `api/` + `proxy/` + `http_util.rs` (100% `vault_ref` redaction); live `DualSlot<dyn VaultRefSlot>` handle across sibling slots.
- **LOC Delta**: `_TBD_`
- **Tests**: `_TBD_`

### Batch B5 — Bidirectional Wire Contract Lock & Enforceable Architecture Suite (`TODO`)
- **Owner**: `_TBD_` · **ADRs**: `ADR-004`, `ADR-006`
- **Commit SHA**: `_TBD_`
- **Scope**: `wire_contract_fixtures.rs` + `contracts/wire-fixtures.json` + TS `Record<keyof T, true>` assertions; expanded `architecture_contracts.rs` (4-crate DAG, Yang proxy isolation, Bagua slot orthogonality, manifest ceilings); zero-dependency `scripts/check-governance.mjs` + optional CI workflow.
- **LOC Delta**: `_TBD_`
- **Tests**: `_TBD_`

### Batch B6 — Real-Module Integration Tests, Modular E2E Suite & Final Verification (`TODO`)
- **Owner**: `_TBD_` · **ADRs**: `ADR-006`
- **Commit SHA**: `_TBD_`
- **Scope**: Replace Wave 2 mocks in `kernel_integration.rs` with real `build_default_modules`; split `scripts/verify-e2e.mjs` into `scripts/e2e/*` with `--scenario` CLI + `/v1/*`, `/api/control/*`, mock `self-update` scenarios; run full Gate 1–4 DoD verification & record final before/after metrics.
- **LOC Delta**: `_TBD_`
- **Binary Sizes / Live RSS**: `_TBD_`
- **Final Gate Status**: `_TBD_`
