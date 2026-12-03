# Cardo Architecture Map (`docs/governance/ARCHITECTURE_MAP.md`)

> Living architectural baseline for the Cardo Governance Campaign (`refactor/arch-governance`).
> Synthesized strictly from Phase 0 read-only audits (`#17`, `#18`, `#19`), Gate 1–4 verification (`#11`, `#12`), `AGENTS.md`, and `docs/ARCHITECTURE.md`.

---

## 1. Phase 0 Baseline Metrics (Commit `8ae9a63`)

| Dimension | Phase 0 Baseline | Hard Budget / Target | Status |
| :--- | :--- | :--- | :--- |
| **Total Codebase Footprint** | **31,288 LOC** (tracked source/test/script/config baseline) | Net negative LOC via deduplication & dead-code pruning | Baseline |
| **Rust Breakdown (`.rs`)** | **23,208 LOC** (`cardo-core` 5,262 · `cardo-modules` 9,449 · `cardo-kernel` 7,021 · `cardo-probe` 1,476) | Split 7 monoliths along cohesion boundaries | Baseline |
| **Web Breakdown (`web/`)** | **5,672 LOC** (`web/src` 4,993 across 13 files · `web/test` 679 across 2 files) | Strictly 4 top-level views, 0 cross-view imports | Baseline |
| **Scripts & Deploy** | `scripts/verify-e2e.mjs` 2,222 LOC · `deploy/` 190 LOC | Modular `scripts/e2e/` + fast `check-governance.mjs` | Baseline |
| **Rust Tests** | **56 passed** (`core` 16+10 · `modules` 19 · `kernel` 2+5 · `probe` 3+1) | Expand contract, state-ownership & security regression tests | PASS |
| **Web Tests** | **13 passed** (`guardrails.test.ts` 5 · `contracts.test.ts` 8) | Add golden Rust↔TS contract lock + upgraded CSS/import guards | PASS |
| **Offline E2E Suite** | **7/7 scenarios passed** (`scripts/verify-e2e.mjs`) | Add `/v1/*`, `/api/control/*`, and mock `self-update` scenarios | PASS |
| **Embedded Web Bundle** | `index.html` 0.50 kB (0.33 gz) · CSS 21.58 kB (4.42 gz) · JS 275.87 kB (82.66 gz) | Zero external CDN, `react` + `react-dom` only | PASS |
| **Release Binaries** | `cardo` **8.03 MiB** (8,422,712 B) · `cardo-probe` **4.39 MiB** (4,601,840 B) | Shrink via unused dep & `tokio/rt-multi-thread` pruning | PASS |
| **Live `VmRSS`** | `cardo` **13.56 MiB** steady (10.77 startup) · `cardo-probe` **6.51 MiB** (1 thread) | `cardo < 35 MiB` · `cardo-probe < 8 MiB` | PASS |

---

## 2. Crate Dependency DAG (Actual vs Ideal)

### Ideal Target DAG (Strictly Acyclic)

```text
crates/cardo-core       (3 Primitives · 8 Bagua Traits · Config · Crypto/Ed25519 · Redact · Exec · Unified Self-Updater)
  ├── crates/cardo-modules  (DualSlot Registry · Sandbox · 8 Orthogonal Bagua Slots · shared snippets.rs; NO crypto/yaml bloat)
  ├── crates/cardo-probe    (< 8 MiB single-threaded edge probe; NO tempfile, NO rt-multi-thread, NO duplicated updater)
  └── crates/cardo-kernel   (Thin Yang/Yin microkernel · ArcSwap · SQLite WAL · axum · rust-embed web/dist)
        ▲
        └── crates/cardo-modules + web/dist (React 19 + TS + Vite 4-page bundle)
```

### Phase 0 Actual Deviations vs Ideal

| Crate / Layer | Phase 0 Deviation (`file:line`) | Ideal Governance Target |
| :--- | :--- | :--- |
| **Workspace root** | `unused_workspace_dependencies = "allow"` (`Cargo.toml:27`); unused `tower-http`, `http-body-util`, `tower`, `tracing-subscriber/json`; workspace `tokio` enables `rt-multi-thread` globally. | Remove `allow`; prune unused deps & `"json"` feature; scope `rt-multi-thread` off `cardo-probe`. |
| **`cardo-core`** | Ed25519 helpers misplaced in `module.rs:251-287` (forcing `update.rs`, `updater.rs`, `cardo-probe` to import `module`); `HealthzResponse`/`Probe*Ack` live in `cardo-kernel/src/api.rs:51-73`; self-update stops below release orchestration. | Move Ed25519 + random/HMAC/`0600` IO into `crypto.rs`; lift wire DTOs to `model.rs`, `SecretRef::resolve` to `config`, and `run_component_self_update` to `update.rs`. |
| **`cardo-modules`** | Depends on unused `serde_yaml`, prod `hex` (test-only), plus `hmac`/`sha2`/`rand` (only for `identity.rs:2353-2364`). **Bagua breach**: `control_mcp.rs:10` directly imports `crate::ai_pipe::DefaultAiPipe`. `lib.rs:120-155` injects raw `Arc<dyn VaultRefSlot>` bypassing `DualSlot`. | Drop `serde_yaml`/`hmac`/`sha2`/`rand`, move `hex` to `[dev-dependencies]`; extract `snippets.rs` (zero cross-slot imports); pass live `DualSlot<dyn VaultRefSlot>` handle. |
| **`cardo-kernel`** | Unused deps `futures-util`, `http-body-util`, `semver`, `tower-http`, dev `tower`; monolithic `api.rs` (1,315 LOC) & `proxy.rs` (1,211 LOC) mix concerns and skip `vault_ref` extra redaction on error paths. | Prune unused deps; split `api/` + `proxy/` + `http_util.rs`; enforce `vault_ref().redact_text` on 100% of error & JSON-RPC responses. |
| **`cardo-probe`** | Runtime `tempfile` (only for duplicated 304-LOC updater), unused dev `ed25519-dalek`, pulls `tokio/rt-multi-thread`. | Reuse `cardo_core::update::run_component_self_update` with sibling temp files; drop `tempfile`, `ed25519-dalek`, and `rt-multi-thread`. |

### Monolith Cohesion Hotspots (Decomposition Targets)

| File | Phase 0 LOC | Conflated Responsibilities | Target Split |
| :--- | ---: | :--- | :--- |
| `cardo-modules/src/identity.rs` | 3,383 | Admin/Bearer auth, Amp RS256 JWT/JWKS, OAuth `0600` store, OAuth 2.1 server, CSRF/HTML/HTTP helpers | `identity/{mod,admin_bearer,amp_jwt,oauth_store,oauth_server,oauth_http,tests}.rs` |
| `scripts/verify-e2e.mjs` | 2,222 | 1,550-LOC `run()`, mock servers, 7 scenarios, static zero-leak scanner | Thin CLI (`--scenario`) + `scripts/e2e/{helpers,mocks,scenarios,static-scan}.mjs` |
| `cardo-core/src/config.rs` | 1,519 | `SecretRef`, 10 schema sections, validation, projection, redacted diff | `config/{mod,secret_ref,schema,validate,diff}.rs` |
| `cardo-kernel/src/api.rs` | 1,315 | Router, security headers, static UI, admin reads, control/MCP, probe ingest, OAuth | `api/{mod,admin,control,probe,oauth}.rs` + `http_util.rs` |
| `cardo-modules/src/ai_pipe.rs` | 1,312 | Virtual MCP policy/truncation, model router/budget, 30s client snippets | `ai_pipe/{mod,mcp_policy,model_router}.rs` + `snippets.rs` |
| `cardo-modules/src/control_mcp.rs` | 1,228 | JSON-RPC MCP server, L1 tools, L2 plan, L3 apply/rollback + duplicate backup store | Pure MCP protocol + single shared config history/rollback boundary |
| `cardo-kernel/src/proxy.rs` | 1,211 | Shared HTTP/SSE/header plumbing, MCP proxy, `/v1/*` model proxy | `proxy/{mod,mcp,models}.rs` + `http_util.rs` |

---

## 3. State Ownership Map (Phase 0 Split-Brains vs Target Single Owner)

| State Domain | Phase 0 Stores & Writers | Concrete Split-Brain / Amnesia / Security Bugs | Target Single Owner |
| :--- | :--- | :--- | :--- |
| **Config Plans, Backups & Rollback** | **4 stores**: `DefaultControlMcp::plans` (`control_mcp.rs:78`), `backups/snapshot-*.yaml` (`control_mcp.rs:94`), `backups/cardo-config-*.yaml` (`state.rs:739`, never read), `KernelState::previous_runtime` + SQLite `config_snapshots` (`state.rs:104`, `store.rs:225`). | (1) Hot-reload wipes `DefaultControlMcp::plans` (`recent_plans() == []`). (2) `apply_plan` writes `snapshot-*.yaml` & marks `"applied"` *before* 8-slot self-check. (3) Every apply writes 2 backups; `state.rs:752` prunes lexicographically (`"cardo-config-" < "snapshot-"`). (4) **Bypass**: `api.rs:640` catches `allow_apply=false` error and executes `rollback_runtime()` anyway. (5) SQLite `WHERE sha256 != current_sha` causes `A<->B` rollback ping-pong; `/cardo/mcp` loses `plan_id`. | **`KernelState` + `KernelStore`** own single `0600` backup (`snapshot-*.yaml`, written only after 8-slot self-check passes), retention, atomic rollback (with self-check, audit pulse, and single `allow_apply` guard shared by HTTP & MCP), and hot-reload-surviving plan history. |
| **Logs & Gateway Pulses** | **4 stores**: SQLite `stream_logs` (`store.rs:205`), `DefaultLedger::entries` 10k ring (`ledger.rs:42`), `DefaultLedger::pulses` 2k ring (`ledger.rs:43`), `KernelState::recent_pulses` 256 ring (`state.rs:115`). | (1) **Guaranteed 2× duplicates** in `/api/diagnostics` (`state.rs:495-528` → `ledger.rs:456-480`). (2) `store.rs:402` writes `node_id = NULL` vs `ledger.rs:341` `Some(node_id)`; `store.rs:456` uses exact `source = ?` vs prefix match (0 SQLite hits for `source=probe` after reload); unescaped `LIKE` & missing `req_id` search. (3) `cardo_logs_query` filters only a 100-row unfiltered slice. (4) Per-row sync `DELETE` on Tokio threads. | **SQLite `KernelStore`** is sole persistent store for pulses, audit events & probe logs (consistent `node_id`, prefix `source=`, `req_id` search, escaped `LIKE`, periodic pruning, `spawn_blocking`). **`DefaultLedger`** owns only live `tail_files`/`journalctl` + deduplicated diagnostic assembly. |
| **Node Heartbeats & Module/Hub Alerts** | **3 heartbeat stores**: SQLite `probe_heartbeats` (`store.rs:184`), `KernelState::heartbeats` (`state.rs:116`), `DefaultMesh::heartbeats` (`mesh.rs:50`). **2 alert generators**: `state.rs:973-997` & `portal.rs:215-245`. | (1) Re-hydrating SQLite heartbeats stamps `received_at = Utc::now()` (`mesh.rs:426`), falsely reviving dead nodes as `reachable: true` for 120s after restart/reload. (2) Duplicate module alerts: `module-degraded:{module_id}` vs `module-degraded:{slot}` bypasses dedup. (3) Heartbeat ingest (`api.rs:854`) invalidates `network_snapshot` but leaves `hub_snapshot` stale. | **`MeshSlot`** is sole live heartbeat owner, re-hydrated with persisted `received_at` (`updated_at`) from SQLite; delete `KernelState::heartbeats` & `merge_persisted_heartbeats`. **`PortalSlot`** is sole module alert owner. Heartbeat invalidates both snapshots. |
| **Runtime Counters, `ReplayGuard`, `IdleGate` & Limits** | `KernelState::{active_streams, last_activity_epoch, replay_guard}` (`state.rs:105-113`), `DefaultBodyLimit` (`api.rs:90-96`), CLI `cardo self-update` (`main.rs:336-338`). | (1) SSE tasks (`proxy.rs:456,887`) never `select!` on `tx.closed()`, leaking `active_streams >= 1` on silent client drops. (2) `last_activity_epoch` uses wall-clock `SystemTime` (NTP jump risk). (3) `ReplayGuard` freezes `window_secs`, grows unboundedly in-window, and fallback `nonce = node_id` collides same-second pushes. (4) `cardo self-update --apply` hardcodes `active_streams: 0` without querying daemon `/healthz`. (5) `DefaultBodyLimit` frozen at boot. | **`KernelState`** owns monotonic activity tracking, bounded `ReplayGuard` (`MAX_REPLAY_ENTRIES = 16_384` + dynamic `window_secs`), `CancellationToken` SSE drain, and dynamic body limit. CLI `self-update` queries live daemon `/healthz` before swap. |
| **OAuth State & Auth Ephemera** | `DefaultIdentity` file store (`identity.rs:327,2168-2187`) + `config.rs:270`. | (1) Hot-reload rebuilds `DefaultIdentity`, wiping in-flight OAuth `auth_codes`. (2) Path drift: `identity.rs:2177` silently maps `./data/oauth-state.json` → `oauth_state.json`, conflicting with `config.rs:270`, `cardo.example.yaml:45`, `verify-e2e.mjs:291`. | **`IdentitySlot`** persists canonical `0600` `oauth-state.json` via `cardo_core::config::resolve_data_path`; preserve in-flight auth codes across unrelated config reloads. |
| **AiPipe Runtime Counters & Budget** | `DefaultAiPipe::{rpm_windows, daily_spend, tool_counts}` (`ai_pipe.rs:40-44`). | Hot-reload rebuilds all 8 slots (`state.rs:601`), resetting active RPM windows, daily USD spend budgets, and tool counters. `McpProfileConfig.rate_limit_rpm` is unwired. | Preserve live `AiPipe` counters/budget ledger across unrelated config reloads (or selective `DualSlot` swap); `rate_limit_rpm` wiring tracked in `ADR-007`. |

---

## 4. Duplicate / Parallel Implementation Inventory

### 4.1 Rust Cross-Crate Duplication (`#17`, `#18`)

| Duplicated Mechanism | Phase 0 Copies (`file:line`) | Impact / Behavioral Drift | Canonical Target |
| :--- | :--- | :--- | :--- |
| **Self-Update Orchestrator (~250–304 LOC)** | `cardo-kernel/src/updater.rs:70-107,363-653` vs `cardo-probe/src/lib.rs:578-862` | Exact copy-paste; both swallow `ENOEXEC` on staged `--version` and leak raw download URLs in errors. | `cardo_core::update::run_component_self_update` |
| **SecretRef Resolution (4 copies)** | `vault_ref.rs:67-203`, `state.rs:767-840`, `main.rs:314-324`, `probe/lib.rs:87-113` | `main.rs` & `probe/lib.rs` bypass `0600` check and `#json:`/`#env:` extractors; `probe` leaks raw file path. | `cardo_core::config::SecretRef::resolve(enforce_0600)` |
| **Severity Rank & Log Inference (5 copies)** | `portal.rs:118-133`, `ledger.rs:220-233,305-312`, `state.rs:1002-1015`, `probe/lib.rs:302-315` | `Severity` `Ord` footgun (`Unknown > Critical`); `probe` maps `ERROR → Warn` while `ledger` maps `ERROR → Critical`. | `cardo_core::model::Severity::{rank,max_severity,infer_from_log_line}` |
| **Wire Enum ↔ `snake_case` String (4 copies)** | `store.rs:82-150`, `api.rs:346-355`, `ledger.rs:294`, `control_mcp.rs:371` | ~110 LOC repeated; manual matching risks silent drift on new variants. | `as_str()` + `FromStr` on `StreamKind`, `Severity`, `ErrorClass` in `model.rs` |
| **Path Prefix Matching (4 copies)** | `ingress.rs:99-108`, `identity.rs:2264-2272`, `ai_pipe.rs:477-500`, `proxy.rs:109-122` | Divergent trailing-`/` boundary semantics (`match_profile_in_config` Wave 1 leftover). | `cardo_core::config::path_matches_prefix` |
| **Upstream Auth Header Injection (2 copies)** | `ai_pipe.rs:745-799` vs `proxy.rs:1056-1099` | Drift: `bearer_inject` + custom `auth_header` prepends `"Bearer "` in `ai_pipe` but omits it in `proxy`; case-sensitivity mismatch. | `cardo_core::config::build_upstream_auth_header` |
| **HTTP Client Builder (4) & Loopback Check (3)** | `update.rs:245`, `probe/lib.rs:115`, `identity.rs:2189`, `ingress.rs:55`; loopback at `identity.rs:2290`, `updater.rs:368`, `probe/lib.rs:622` | `identity.rs` misses proxy scheme guard; inconsistent `no_proxy` / `pool_max_idle_per_host(0)`. | `cardo_core::update::{build_http_client,is_loopback_host}` |
| **Crypto & `0600` Atomic File IO** | Ed25519 in `module.rs:251-287`; `random_base64url`/`hmac_sha256_b64url` in `identity.rs:2353`; `set_file_0600` in `store.rs:66`; atomic writes in `crypto.rs:198` vs `update.rs:400` | Forces `hmac`/`sha2`/`rand` into `cardo-modules` and `module` imports into updaters. | `cardo_core::crypto` |
| **JSON-RPC 2.0 Builders (3 copies)** | `ai_pipe.rs:512-591`, `control_mcp.rs:141-180`, `api.rs:1066-1198` | Repeated error envelopes; `api.rs` skips `vault_ref` extra redaction. | Shared JSON-RPC helper + `cardo-kernel/src/http_util.rs` |
| **Relative `./data` Path & Resource URL (2–3 copies)** | `ledger.rs:84-95` vs `identity.rs:2168-2187`; URL builders in `identity.rs:2232`, `ai_pipe.rs:207`, `proxy.rs:73` | Filename drift (`oauth-state.json` vs `oauth_state.json`); CWD vs `data_dir` fallback drift. | `cardo_core::config::resolve_data_path` + shared URL helper |
| **Bounded Body Reader (3) & `ApiEnvelope::err` (30)** | `updater.rs:393`, `probe/lib.rs:635`, `proxy.rs:1140`; `api.rs` (19 err blocks) + `proxy.rs` (11 err blocks) + 15 `StreamEvent` literals | ~450 LOC boilerplate; kernel error blocks skip `vault_ref` extra redaction patterns. | `cardo_core::update::download_bounded` + `cardo-kernel/src/http_util.rs` |
| **Log Query Filtering (3) & Telemetry Collection (3)** | `store.rs:447`, `ledger.rs:241`, `control_mcp.rs:292`; `probe/lib.rs:302-476`, `mesh.rs:91-417`, `ledger.rs:97-233` | 3 incompatible log filter engines; duplicated `df`/`systemctl`/`journalctl` wrappers. | Canonical SQLite query + shared `Severity::infer_from_log_line` |

### 4.2 Web Duplication (`#19`)

| Duplicated Mechanism | Phase 0 Copies (`file:line`) | Impact / Bugs | Canonical Target |
| :--- | :--- | :--- | :--- |
| **Slide-Over Drawer Chrome & Escape Listener (3×, ~110 LOC)** | `NetworkView.tsx:56-116`, `AiConnectView.tsx:54-147`, `LogsView.tsx:64-132` | Missing initial focus, focus restoration, `aria-labelledby`, scroll lock in all 3. | `web/src/components/Drawer.tsx` |
| **Fetch / Abort / Sequence / Poll Loop (4×, ~120 LOC)** | `App.tsx:57-105`, `NetworkView.tsx:251`, `AiConnectView.tsx:274`, `LogsView.tsx:190` | Un-aborted polling & retry race bugs (`App.tsx:101`, `LogsView.tsx:246`); 15s refresh-button spin jitter. | `web/src/lib/useResource.ts` |
| **Clipboard Copy + 1800ms Feedback (2×)** | `AiConnectView.tsx:312-322`, `LogsView.tsx:71,83-87` | `LogsView.tsx:84` lacks `try/catch` → unhandled rejection crash on HTTP Tailnet; timer leaks on unmount. | `web/src/lib/useCopyFeedback.ts` |
| **Semantic Banner CSS (3×) & `HubView` Capsule Controls (2×)** | `app.css:461-485,1272-1283` (`.inline-error`/`.inline-notice`/`.confirm-bar`); `HubView.tsx:157-170` vs `208-223` | `.confirm-bar` misplaced under Logs CSS & misused for warnings; `HubView:169` missing `title` tooltip. | `.inline-banner` (`-crit/-ok/-warn`) + local helper in `HubView.tsx` |

---

## 5. Technology Stack Inventory

| Layer | Technology / Crate (Pinned in Baseline `8ae9a63`) | Role | Governance Notes |
| :--- | :--- | :--- | :--- |
| **Rust Toolchain** | `rustc 1.100.0` / `cargo 1.100.0` (Edition 2024; `opt-level="z"`, `lto=true`, `strip=true`) | Workspace build & release | Enforces `unsafe_code="forbid"`, `unwrap_used/dbg_macro/todo/disallowed_methods="deny"`. |
| **Async & HTTP** | `tokio 1`, `axum 0.8`, `reqwest 0.12` (`rustls-tls`, `json`, `stream`, `socks`), `http 1`, `bytes 1`, `tokio-stream 0.1`, `arc-swap 1` | Yang/Yin runtime, lock-free routing, proxy, probe push | Scope `tokio/rt-multi-thread` off `cardo-probe`. Prune unused `tower-http`, `tower`, `http-body-util`, `futures-util` (in kernel). |
| **Crypto & Auth** | `ed25519-dalek 2`, `jsonwebtoken 9`, `hmac 0.12`, `sha2 0.10`, `subtle 2`, `rand 0.8`, `base64 0.22`, `hex 0.4` | Module/release Ed25519 signing, Amp RS256 JWT, OAuth 2.1, Probe HMAC | Consolidate all primitives in `cardo-core::crypto`; remove `hmac`/`sha2`/`rand`/prod `hex` from `cardo-modules` & dev `ed25519-dalek` from `cardo-probe`. |
| **Storage, Config & Update** | `rusqlite 0.32` (`bundled`), `serde 1`, `serde_json 1`, `serde_yaml 0.9`, `qbsdiff 1.4`, `semver 1`, `regex 1`, `chrono 0.4`, `url 2`, `uuid 1`, `rust-embed 8`, `mime_guess 2` | SQLite WAL store, declarative YAML config, bsdiff40 delta updater, embedded UI | Remove unused `serde_yaml` from `cardo-modules`, `semver` from `cardo-kernel`, runtime `tempfile` from `cardo-probe`, and `"json"` from `tracing-subscriber`. |
| **CLI & Logging** | `clap 4`, `tracing 0.1`, `tracing-subscriber 0.3`, `anyhow 1`, `thiserror 2`, `async-trait 0.1` | Binary CLI & structured logging | Keep `tracing-subscriber` minimal (`env-filter` only). |
| **Web Frontend** | Node `v22.22.0`, `react ^19.1.0`, `react-dom ^19.1.0` (runtime); `typescript ^5.8.2`, `vite ^6.2.0`, `vitest ^3.0.8` (dev) | Strictly 4-page desktop UI embedded via `rust-embed` | Lock `dependencies` allowlist to `["react", "react-dom"]` via automated guardrail. |
| **Verification & Deploy** | Node 22 ESM (`scripts/verify-e2e.mjs`), Linux `systemd` (`deploy/*.service`, `*.timer`) | Offline E2E verification, static zero-leak scan, service templates | Add `scripts/check-governance.mjs` + modular `scripts/e2e/`; fix `cardo-probe.service` & `cardo-update.service`. |

---

## 6. Norm Deviation Inventory

| Severity | Norm (`AGENTS.md` / `ARCHITECTURE.md`) | Phase 0 Deviation (`file:line`) | Planned Batch |
| :--- | :--- | :--- | :--- |
| **P0** | Full-path redaction (`cardo_core::redact`) | `redact.rs:81` Regex #7 `\b` misses unquoted `hmac_secret=`/`session_secret=`/`bearer_token=`/`private_key=`/`set_cookie=`. | B1 |
| **P0** | Fail-closed auth & strict config validation | `identity.rs:2051` falls back on unknown `auth_scheme` strings (silent dual-401 downgrade). | B1 |
| **P0** | Signed capability sandbox enforcement | `registry.rs:310` & `updater.rs:347` bypass `sandbox::validate_slot_capabilities`, accepting escalated manifests. | B1 |
| **P0** | `0600` secret protection & zero path leaks | `main.rs:314-324` & `probe/lib.rs:87-113` skip `0600` & `#json:`/`#env:` extractors; `probe` & `updater` leak paths/URLs. | B1 |
| **P0** | Staged update binary integrity | `updater.rs:635` & `probe/lib.rs:847` swallow `Err` (`ENOEXEC`) on staged `--version` check. | B1 |
| **P0** | Cardo MCP 3-tier guardrails (`allow_apply`) | `api.rs:640` catches `allow_apply=false` error and falls back to `state.rollback_runtime()` (guardrail bypass). | B2 |
| **P0** | Zero Yang blocking & safe error propagation | `proxy.rs:925` returns silent `200 OK` empty body on model read failure; `proxy.rs:456,887` leaks `ActiveStreamGuard` on dropped SSE; no body read timeout; sync SQLite per-row `DELETE` on Tokio threads; `lib.rs:90-101` unreachable `drain_timeout_secs` on SSE. | B2 |
| **P0** | Genuine `IdleGate` (`active_streams == 0`) | `main.rs:336-338` hardcodes `active_streams: 0` in `cardo self-update --apply`; `deploy/cardo-update.service` ignores daemon state & lacks 10s `/healthz` rollback; `deploy/cardo-probe.service` lacks `systemd-journal` group. | B2 |
| **P0** | Wire contract parity (`cardo-core` ↔ `web/`) | Zero Rust↔TS contract link; `client.ts:80-91` discards `ApplyReceipt` on HTTP 422 auto-rollback; `POST /api/control/plan` HTTP 400 vs `PlanReceipt { diff.valid: false }`; `HealthzResponse` outside `cardo-core`; `ControlPlanSummary` status/`plan_id` drift. | B1, B4, B5 |
| **P0** | Web runtime reliability & SPA route contract | `App.tsx` ignores `/network`/`/ai-connect`/`/logs` pathnames & breaks Back/Forward; `LogsView.tsx:84` crashes clipboard on HTTP Tailnet; un-aborted polling races; 3-way steal% threshold drift in `NetworkView.tsx`. | B4 |
| **P1** | Bagua 8-slot orthogonality & single-slot hot-swap | `control_mcp.rs:10` directly imports `DefaultAiPipe`; `lib.rs:120-155` injects raw `Arc<dyn VaultRefSlot>` breaking single-slot swap; `api.rs`/`proxy.rs` skip `vault_ref` extra redaction patterns. | B3 |
| **P1** | CSS token hygiene & theme integrity | `app.css:382-383` hardcodes `#2563eb` (zero primary button hover in Light Mode); missing `color-scheme` in `tokens.css`; dead `.sr-only`; `.alert-row` badge clipping; `AiConnectView:744` missing `.table-surface`. | B4 |
| **P1** | Enforceable architecture & zero-leak gates | `Cargo.toml:27` allows unused workspace deps; incomplete DAG test; no Yang/Bagua contract tests; single-line import regex in `guardrails.test.ts`; `verify-e2e.mjs:2092` skips `docs/` & untracked files and embeds split-string host IP arrays. | B1, B4, B5, B6 |
| **P1** | Probe data fidelity & connection reuse | `probe/lib.rs:241-248` drops log lines `>200` on burst; `probe/lib.rs:491-503` drops response without draining body (defeating keepalive). | B2 |
| **P2** | Desktop UI ↔ Admin Auth flow | When `admin_bearer_token`/`admin_session_secret` is set, `/api/*` returns 401 with no UI login/session exchange (`ADR-007`). | `NEEDS_DECISION` |

---

## 7. Deletion Test Ledger

> Criterion: *"If deleted or merged, does complexity vanish or spill to callers?"*

| Verdict | Exact Item & Location | Rationale | Batch |
| :--- | :--- | :--- | :--- |
| **DELETE** | `Cargo.toml:27` `unused_workspace_dependencies = "allow"` + workspace `tower-http`, `http-body-util`, `tower`, `tracing-subscriber/json` | Leftover Wave 1 scaffold; zero runtime callers. | B1 |
| **DELETE** | `cardo-modules/Cargo.toml`: `serde_yaml`, `hmac`, `sha2`, `rand` (move `hex` to `[dev-dependencies]`) | Eliminated once crypto lives in `cardo-core::crypto`. | B1 |
| **DELETE** | `cardo-kernel/Cargo.toml`: `futures-util`, `http-body-util`, `semver`, `tower-http`, dev `tower` | Zero callers in `cardo-kernel`. | B1 |
| **DELETE** | `cardo-probe/Cargo.toml`: runtime `tempfile`, dev `ed25519-dalek`, `tokio/rt-multi-thread` | Sibling temp files + shared updater keep probe `< 8 MiB` RSS. | B1 |
| **DELETE** | `cardo-core`: `ModuleMetadata` (`module.rs:165`), `SlotKind::trigram_zh` (`module.rs:72`), `ApiEnvelope::ok_with_warnings` (`model.rs:229`), `format_uptime`/`parse_df_output`/`parse_running_services` (`telemetry.rs:114,311,401`) | Verified 0 live callers across workspace. | B1 |
| **DELETE** | `cardo-modules`: `enforce_capability`/`enforce_all_capabilities` (`sandbox.rs:104-121`), `DefaultVaultRef::clear_cache` (`vault_ref.rs:61`), `DualTrackSummary`/`dual_track_summary` (`ingress.rs:19,72`), dead `DefaultPortal::{health_cache,update_service_health}` (`portal.rs:20-64`) | Shallow 1-line pass-throughs or 0-caller dead code (if `health_url` probing is deferred per `ADR-007`). | B1 |
| **DELETE** | `cardo-kernel`: `resolve_secret_direct` (`state.rs:765-840`), `synthesize_ingress_routes` (`state.rs:842-858`), `match_profile_in_config` (`proxy.rs:109-122`), empty `RollbackRequest {}` (`api.rs:85`), trivial wrappers (`api.rs:1010-1023`) | Obsolete Wave 1 fallbacks & zero-value boilerplate. | B1 |
| **DELETE** | `cardo-probe/src/lib.rs:559-862` (304-LOC duplicated self-update types & runner) | Replaced by single canonical `cardo_core::update::run_component_self_update`. | B1 |
| **DELETE** | `cardo-kernel/src/state.rs`: `KernelState::heartbeats` + `merge_persisted_heartbeats` (`L116,860-914`), `KernelState::recent_pulses` (`L115`), duplicate `write_config_backup` (`L739-762`), duplicate module alert loop (`L973-997`); `ledger.rs:43` duplicate `pulses` ring | Eliminates all 3 state split-brains & duplicate alert/diagnostic bugs. | B2 |
| **DELETE** | `web/src/types/cardo.ts:12-29,114-138` (`Endpoint`, `Policy`, `Plane`, `EndpointKind`, `TransportKind`) | Never transmitted on HTTP wire and 0 imports in `web/`. | B4 |
| **DELETE** | `web/src/styles/app.css:58-68` (`.sr-only`) & `LogsView.tsx:174` inline `style={{ maxHeight }}` | Unused CSS selector & avoidable inline override. | B4 |
| **DELETE** | `cardo-kernel/tests/kernel_integration.rs:57-418` (360-LOC Wave 2 mock structs `TestIdentity`/`TestAiPipe`/`TestControlMcp`) | Mocks hid real split-brain bugs; replace with real `build_default_modules` + tiny 15-LOC fault injector. | B6 |
| **CONSOLIDATE** | `ModuleRegistry::verify_manifest` (`registry.rs:310`) → `sandbox::verify_signed_manifest` | Closes privilege-escalation bypass in `cardo module verify`. | B1 |
| **CONSOLIDATE** | 30 `ApiEnvelope::err` blocks & 15 `StreamEvent` literals (`api.rs`, `proxy.rs`) → `cardo-kernel/src/http_util.rs` | Cuts ~300–450 LOC & guarantees `vault_ref` extra redaction everywhere. | B3 |
| **CONSOLIDATE** | 3× Drawer chrome → `Drawer.tsx`; 4× fetch/abort/poll → `useResource.ts`; 2× copy → `useCopyFeedback.ts`; 3× banners → `.inline-banner`; 2× `HubView` capsule right controls | Net negative LOC (~-200 LOC), fixes a11y, race, crash & hover bugs in one place. | B4 |
| **KEEP** | `CardoModules` (`registry.rs:317`), `DualSlot` hot-swap/circuit-breaker (`registry.rs`), `Endpoint`/`Policy` in `cardo-core` (`ARCHITECTURE.md §1.3`), `ActiveStreamGuard` (`state.rs:54`), `ArcSwap<RuntimeState>`, `BackoffState` (`probe/lib.rs:46`), `cardo-kernel/build.rs`, `probe_e2e.rs`, `Icons.tsx`/`Primitives.tsx`/`format.ts`, concise `tokens.css` (no synthetic `--space-*` bloat) | Deep, clean primitives that pass the Deletion Test; removing them would spill complexity to callers. | N/A |
| **NEEDS_DECISION** | `McpProfileConfig.rate_limit_rpm` & `PortalServiceConfig.health_url`; Desktop UI admin auth flow; UI copy language (`LogsView` Chinese label); `POST /api/control/plan` invalid-YAML response shape; `cardo self-update` systemd restart orchestration; Phase 2 config schema placeholders (`PortalConfig.title`, `IngressConfig.cloudflare_*`, `IngressRouteConfig.endpoint_id`, `MeshNodeConfig.expected_services`); minor `oauth21_or_bearer` / `fetchModules` retention | Recorded cleanly in `ADR-007` so product decisions never block safe P0/P1 governance fixes. | `ADR-007` |
