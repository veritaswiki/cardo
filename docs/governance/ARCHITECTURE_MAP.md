# Cardo Architecture Map (`docs/governance/ARCHITECTURE_MAP.md`)

> Living architectural map for the Cardo Governance Campaign (`refactor/arch-governance`).
> Baseline: `8ae9a63` (Phase 0 audits `#17`, `#18`, `#19`) · Current Shipped State: `b9a3cab` (Batches `B0`, `B4`, `B1`, `B2`, `B3`, `B5`).

---

## 1. Before / After Architecture Metrics (`8ae9a63` → `b9a3cab`)

| Dimension | Phase 0 Baseline (`8ae9a63`) | Current Shipped (`b9a3cab`) | Hard Budget / Target | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Tracked Files (excl. locks)** | 71 files (32,312 LOC; 31,288 baseline code/cfg) | **105 files** (39,905 LOC; 80 code files = 37,415 LOC) | Decomposed modules + full contract/E2E gates | PASS |
| **Rust `.rs` Breakdown** | 33 files · 23,208 LOC (`core` 5,262 · `modules` 9,449 · `kernel` 7,021 · `probe` 1,476) | **54 files · 27,085 LOC** (`core` 8,395 · `modules` 9,479 · `kernel` 7,950 · **`probe` 1,261**) | `cardo-probe` shrank -14.6%; `+3,027 LOC` is dedicated Rust test/contract suites | PASS |
| **Max Production `.rs` File** | `identity.rs` (**3,383 LOC**) | `identity/oauth_server.rs` (**1,370 LOC**, **-59.5%**) | Monoliths split by protocol/subsystem cohesion | PASS |
| **Web Footprint (`web/`)** | 15 files · 5,672 LOC (`src` 4,993 · `test` 679 · 4 views 2,131) | **18 files · 6,847 LOC** (`src` 5,350 · `test` 1,497 · **4 views 2,049 [-82 LOC]**) | Strictly 4 isolated views + 3 deep shared primitives | PASS |
| **Scripts & Governance** | 1 file · `verify-e2e.mjs` (2,222 LOC monolith) | **6 files · 3,455 LOC** (`verify-e2e.mjs` **297 LOC** CLI + `check-governance.mjs` 120 + `e2e/` 4 modules) | Modular CLI (`--scenario`) + 0.05s static gate | PASS |
| **Wire Contract Fixtures** | None (hand-written TS mocks only) | **`contracts/wire-fixtures.json` (791 LOC)** | Bidirectional Rust ↔ TS lock (13 envelopes, 2 acks, 30 DTOs, 11 enums) | PASS |
| **Rust Automated Tests** | 56 passed | **74 passed (+18, +32%)** | `core` 22 + 15 arch + 1 wire · `modules` 22 · `kernel` 8 · `probe` 6 | PASS |
| **Web Automated Tests** | 13 passed | **21 passed (+8, +62%)** | `guardrails.test.ts` 7 (AST/CSS/deps) · `contracts.test.ts` 14 (golden lock) | PASS |
| **Offline E2E Suite** | 7/7 scenarios | **10/10 scenarios (+3)** | Added `v1-models`, `http-control`, `self-update` | PASS |
| **Embedded Web Bundle** | HTML 0.50 kB · CSS 21.58 kB · JS 275.87 kB | HTML 0.50 kB · CSS 21.76 kB (4.49 gz) · JS 278.53 kB (84.02 gz) | Zero external CDN; `react` + `react-dom` only | PASS |
| **Release Binaries** | `cardo` 8.03 MiB · `cardo-probe` 4.39 MiB | `cardo` **8.28 MiB** (8,684,824 B) · `cardo-probe` **4.40 MiB** (4,617,104 B) | Lean static binaries (`opt-level="z"`, LTO, stripped) | PASS |
| **Live `VmRSS`** | `cardo` 13.56 MiB · `cardo-probe` 6.51 MiB (1 thread) | `cardo` **14.34–14.95 MiB** (startup 11.09) · `cardo-probe` **6.52–6.57 MiB** (1 thread) | `cardo < 35 MiB` · `cardo-probe < 8 MiB` | PASS |

---

## 2. Crate Dependency DAG (Machine-Enforced in `b9a3cab`)

```text
crates/cardo-core       (3 Primitives · 8 Bagua Traits · config/{mod,secret_ref,schema,validate,diff} ·
                         crypto [Ed25519, HMAC, ReplayGuard, 0600 IO] · redact · exec · update [unified self-updater])
  ├── crates/cardo-modules  (DualSlot Registry + VaultRefHandle · Sandbox · snippets.rs ·
  │                          8 Orthogonal Bagua Slots: identity/, vault_ref, ingress, mesh, ai_pipe/, portal, ledger, control_mcp)
  ├── crates/cardo-probe    (< 8 MiB single-threaded edge probe; NO tempfile, NO rt-multi-thread, NO duplicated updater)
  └── crates/cardo-kernel   (Thin Yang/Yin microkernel · ArcSwap · SQLite WAL · http_util · api/ · proxy/ · rust-embed web/dist)
        ▲
        └── crates/cardo-modules + web/dist (React 19 + TS + Vite 4-page bundle locked to contracts/wire-fixtures.json)
```

### Enforced Layering & Dependency Cleanups (Completed in `B1`, `B3`, `B5`)

| Crate / Layer | Shipped Architecture (`767aa58`, `fa0a03d`, `b9a3cab`) | Automated Enforcement Gate |
| :--- | :--- | :--- |
| **Workspace Root** | Removed `unused_workspace_dependencies = "allow"`; pruned unused `tower-http`, `http-body-util`, `tower`, `tracing-subscriber/json`; scoped `tokio/rt-multi-thread` strictly to `cardo-kernel`. | `workspace_crate_dag_and_lint_guardrails_stay_acyclic` (`architecture_contracts.rs`) |
| **`cardo-core`** | Owns Ed25519/random/HMAC/symlink-safe `set_file_0600`/`atomic_write_file_mode` + bounded `ReplayGuard` (`16_384`, dynamic `window_secs`) in `crypto.rs`; wire DTOs (`HealthzResponse`, `Probe*Ack`) + `Severity` rank/inference + `LogDedupKey`/`matches_log_query` in `model.rs`; typed `AuthSchemeRequirement`/`UpstreamAuthMode`, `SecretRef::resolve(enforce_0600)`, `list/write/consume_config_backup` in `config/`; `build_http_client`/`run_component_self_update` in `update.rs`. | Zero `axum`/`rusqlite`/`rust-embed`/workspace crate deps; `wire_contract_fixtures.rs` byte-locks `contracts/wire-fixtures.json`. |
| **`cardo-modules`** | Pruned `serde_yaml`, `hmac`, `sha2`, `rand`, dev `ed25519-dalek` and moved `hex` to `[dev-dependencies]`; extracted `snippets.rs` out of the 8 Bagua slots; wrapped `ModuleRegistry::vault_ref` in `Arc<DualSlot<dyn VaultRefSlot>>` with `VaultRefHandle` for live single-slot hot-swap. | Literal-aware `bagua_eight_slots_have_zero_cross_slot_production_imports` + `builtin_manifests_all_satisfy_slot_capability_ceilings`. |
| **`cardo-kernel`** | Pruned `futures-util`, `http-body-util`, `semver`, `tower-http`, dev `tower`, runtime `tempfile`; centralized `http_util.rs` (`scrub_text`, `api_err`, `jsonrpc_err`, `auth_error_response`, `emit_gateway_pulse`); split `api/` (5 files) and `proxy/` (3 files). | `yang_proxy_plane_has_zero_yin_store_sqlite_or_exec_references` + `kernel_api_and_proxy_enforce_vault_ref_error_redaction`. |
| **`cardo-probe`** | Deleted 304-LOC duplicated self-updater; dropped runtime `tempfile`, dev `ed25519-dalek`, and `tokio/rt-multi-thread`; fixed `IncrementalLogTailer` newline/UTF-8 boundary cursor & HTTP keepalive body draining. | DAG gate asserts zero `axum`/`rusqlite`/`rust-embed`/`cardo-modules`/`cardo-kernel`/`rt-multi-thread`. |
| **`web/` & `scripts/`** | 3 deep shared primitives (`Drawer.tsx`, `useResource.ts`, `useCopyFeedback.ts`), unified `<InlineBanner>`, pathname SPA routing, token-clean CSS (`0` hardcoded colors), `scripts/check-governance.mjs`, modular `scripts/e2e/{helpers,mocks,scenarios,static-scan}.mjs`. | `web/test/guardrails.test.ts` (TS AST cross-view guard, CSS/token/dep allowlist) + `web/test/contracts.test.ts` + `check-governance.mjs`. |

---

## 3. Module Cohesion Map (Post-Decomposition `b9a3cab`)

| Area | Phase 0 Monolith (LOC) | Shipped Cohesive Structure (`b9a3cab`) | Verdict |
| :--- | :--- | :--- | :--- |
| **Core Config** | `config.rs` (1,519) | `config/{mod(382), secret_ref(188), schema(780), validate(490), diff(182)}.rs` | Clean split; `pub use` preserved |
| **Identity Slot** | `identity.rs` (3,383) | `identity/{mod(308), admin_bearer(197), amp_jwt(290), oauth_store(186), oauth_server(1370), oauth_http(215), tests(832)}.rs` | Clean protocol boundaries; `oauth_server.rs` cohesive on RFC OAuth 2.1 flow |
| **AiPipe & Snippets** | `ai_pipe.rs` (1,312) | `ai_pipe/{mod(559), mcp_policy(447), model_router(190)}.rs` + `snippets.rs` (160) | Zero cross-slot coupling; narrowed `AiPipeSnippetContext` |
| **Kernel API** | `api.rs` (1,315) | `http_util.rs` (250) + `api/{mod(226), admin(217), control(634), probe(280), oauth(63)}.rs` | 100% `vault_ref` error redaction enforced |
| **Kernel Proxy (Yang)** | `proxy.rs` (1,211) | `proxy/{mod(290), mcp(619), models(465)}.rs` | Unified `stream_sse_response`; zero Yin DB/exec refs |
| **Kernel Updater & Probe** | `updater.rs` (653) + `probe/lib.rs` (921) | `cardo-core/src/update.rs` (unified runner) + slim `updater.rs` (385) & `probe/lib.rs` (697) | 304 LOC probe duplicate deleted |
| **ControlMcp & State/Store** | `control_mcp.rs` (1,228), `state.rs` (1,015), `store.rs` (767) | `control_mcp.rs` (1,261 — single MCP protocol + `control-plans.json`), `state.rs` (1,041 — single kernel tx/runtime owner), `store.rs` (822 — SQLite WAL) | Single-responsibility owners; wave 1 shims deleted |
| **Web UI** | 4 views (2,131 LOC w/ duplicated drawers/fetch/copy) | `components/Drawer.tsx` (151) + `lib/{useResource(153), useCopyFeedback(83)}.ts` + 4 isolated views (2,049 LOC) | Strictly 4 views in `web/src/views/`; net -82 view LOC |
| **Governance & E2E** | `scripts/verify-e2e.mjs` (2,222) | `scripts/check-governance.mjs` (120) + `scripts/verify-e2e.mjs` (297 CLI) + `scripts/e2e/{helpers(514), mocks(293), scenarios(1898), static-scan(333)}.mjs` | Reusable zero-dep static scan + 10 filterable scenarios |

---

## 4. State Ownership Map (Phase 0 Split-Brains → Shipped Single Owners)

| State Domain | Phase 0 Split-Brain Defect | Shipped Canonical Single Owner (`56c6b87` / `767aa58` / `fa0a03d`) | Status |
| :--- | :--- | :--- | :--- |
| **Config Plans, Backups & Rollback** | 4 stores (`DefaultControlMcp::plans`, `snapshot-*.yaml`, unread `cardo-config-*.yaml`, `previous_runtime`/SQLite); double backup & pruning collision; premature write before self-check; plan amnesia on reload; `api.rs:640` `allow_apply=false` bypass; `A<->B` ping-pong. | **`KernelState` + `KernelStore`** exclusively own post-self-check `0600` `backups/snapshot-*.yaml` (`cardo_core::config::{list,write,consume}_config_backup`), `.yaml.restored` consumption, `config_tx_lock` TOCTOU guard (`allow_apply` + `expected_base_sha256` + pending `plan_id`), and unified `KernelState::rollback_config` (shared by HTTP & `/cardo/mcp`). **`DefaultControlMcp`** persists `0600` `control-plans.json` with disk merge in `plan_config`/`finalize_plan` so `recent_plans()` survives reload/restart. | **RESOLVED** |
| **Logs & Gateway Pulses** | 4 overlapping stores (`stream_logs`, `DefaultLedger::{entries,pulses}`, `KernelState::recent_pulses`); guaranteed 2× duplicates in `/api/diagnostics`; 3 divergent filter engines (`node_id = NULL`, exact `source = ?`, unescaped `LIKE`); 100-row cap blinding `cardo_logs_query`; per-row sync `DELETE`. | **SQLite `KernelStore`** is the sole persistent store for pulses, audit events & probe logs (consistent `node_id`, CI exact-or-`prefix:` `source`, `req_id` search, escaped `LIKE`, periodic `prune_expired`, `tokio::task::spawn_blocking`). **`DefaultLedger`** owns only live `tail_files`/`journalctl` + deduplicated `DiagnosticBundle` assembly via canonical `LogDedupKey`/`matches_log_query`. `cardo_logs_query` executes real filtered `query_merged_logs`. | **RESOLVED** |
| **Node Heartbeats & Module Alerts** | 3 heartbeat stores (`probe_heartbeats`, `KernelState::heartbeats`, `DefaultMesh::heartbeats`); dead nodes revived as online for 120s on reload via `Utc::now()`; stale `hub_snapshot`; duplicate module alerts (`module_id` vs `slot`). | **`MeshSlot`** is the sole live heartbeat owner, hydrated with persisted `received_at` (`updated_at`) via `ingest_probe_heartbeat_at` on boot, reload, and rollback (`KernelState::heartbeats` & `merge_persisted_heartbeats` deleted). Heartbeat ingest invalidates both `network_snapshot` and `hub_snapshot`. **`PortalSlot`** is the sole module health alert owner. | **RESOLVED** |
| **Runtime Counters, `ReplayGuard`, `IdleGate` & Limits** | SSE `ActiveStreamGuard` leak without `tx.closed()`; wall-clock `last_activity_epoch`; unbounded `ReplayGuard` with frozen `window_secs`; frozen `DefaultBodyLimit`; CLI `self-update` hardcoded `active_streams: 0`; shutdown pulse loss race. | **`KernelState`** owns monotonic `boot_instant` + `last_activity_offset_ms`, bounded `ReplayGuard` (`MAX_REPLAY_ENTRIES = 16_384`, dynamic `AtomicU64` `window_secs`), dynamic `server.max_request_body_bytes`, `borrow_and_update()` + `tokio::select!` SSE teardown, and decoupled `pulse_shutdown_tx` (flushed only after `active_stream_count() == 0`). CLI `self-update` queries live daemon `/healthz`. | **RESOLVED** |
| **VaultRef Resolution & Redaction** | 4 secret-resolution copies (`0600` & extractor bypass in CLI/probe); raw `Arc<dyn VaultRefSlot>` broke hot-swap; `api.rs`/`proxy.rs` bypassed `vault.extra_redact_patterns`. | **`cardo_core::config::SecretRef::resolve(enforce_0600)`** (path/value-free errors) backs `DefaultVaultRef`, CLI, and `cardo-probe`. **`VaultRefHandle`** wraps `Arc<DualSlot<dyn VaultRefSlot>>` for live single-slot hot-swap across `Identity`, `AiPipe`, `Ledger`, `ControlMcp`. `http_util` enforces `vault_ref` scrubbing on 100% of kernel errors. | **RESOLVED** |
| **OAuth State & AiPipe Ephemera** | `oauth-state.json` vs `oauth_state.json` path drift; hot-reload rebuilds all 8 slots resetting in-memory OAuth `auth_codes` and `AiPipe` RPM/daily-spend counters. | OAuth state path standardized to `0600` `oauth-state.json` via `resolve_data_path` (`767aa58`). Note: selective per-slot reload to preserve in-memory OAuth `auth_codes` & `AiPipe` sliding-window counters across unrelated config edits remains a clean Phase 2 enhancement (no split-brain). | **PATH FIXED** *(selective reload: Phase 2)* |

---

## 5. Technology Stack Inventory (`b9a3cab`)

| Layer | Technology / Crate (Current Workspace) | Role | Governance Status |
| :--- | :--- | :--- | :--- |
| **Rust Toolchain** | `rustc 1.100.0` / `cargo 1.100.0` (Edition 2024; `opt-level="z"`, `lto=true`, `strip=true`) | Build & safety | `unsafe_code="forbid"`, `unwrap_used/dbg_macro/todo/disallowed_methods="deny"`, zero `unused_workspace_dependencies` allow. |
| **Async & HTTP** | `tokio 1` (`rt-multi-thread` scoped to `cardo-kernel` only), `axum 0.8`, `reqwest 0.12` (`rustls-tls`, `json`, `stream`, `socks`), `http 1`, `bytes 1`, `tokio-stream 0.1`, `arc-swap 1` | Yang/Yin runtime, lock-free routing, proxy, probe | Pruned `tower-http`, `tower`, `http-body-util`, `futures-util` (from kernel). |
| **Crypto & Auth** | `ed25519-dalek 2`, `jsonwebtoken 9`, `hmac 0.12`, `sha2 0.10`, `subtle 2`, `rand 0.8`, `base64 0.22`, `hex 0.4` | Ed25519 signing, Amp JWT, OAuth 2.1, Probe HMAC | Centralized in `cardo-core::crypto`; removed `hmac`/`sha2`/`rand`/prod `hex` from `cardo-modules`, dev `ed25519-dalek` from `cardo-probe`. |
| **Storage, Config & Update** | `rusqlite 0.32` (`bundled`), `serde 1`, `serde_json 1`, `serde_yaml 0.9`, `qbsdiff 1.4`, `semver 1`, `regex 1`, `chrono 0.4`, `url 2`, `uuid 1`, `rust-embed 8`, `mime_guess 2` | SQLite WAL, YAML config, bsdiff40 updater, embedded UI | Pruned `serde_yaml` (modules), `semver` (kernel), runtime `tempfile` (kernel/probe), `"json"` (`tracing-subscriber`). |
| **Web Frontend** | Node `v22.22.0`, `react ^19.1.0`, `react-dom ^19.1.0` (runtime); `typescript ^5.8.2`, `vite ^6.2.0`, `vitest ^3.0.8` (dev) | 4-page desktop UI embedded via `rust-embed` | Automated guardrail locks runtime `dependencies` strictly to `["react", "react-dom"]`. |
| **Governance & Deploy** | Zero-dep Node 22 ESM (`scripts/check-governance.mjs`, `scripts/verify-e2e.mjs`, `scripts/e2e/*`), `contracts/wire-fixtures.json`, Linux `systemd` (`deploy/`) | CI/local DoD gates, 10-scenario E2E, service units | Zero external linter dependencies; `cardo-probe.service` includes `SupplementaryGroups=systemd-journal`. |

---

## 6. Deletion Test & Norm-Resolution Ledger (Completed vs Pending)

| Verdict | Items & Execution Proof | Commit |
| :--- | :--- | :--- |
| **DELETED** | `Cargo.toml:27` `unused_workspace_dependencies = "allow"` + 10+ unused deps/features (`tower-http`, `http-body-util`, `tower`, `tracing-subscriber/json`, `serde_yaml`, `hmac`, `sha2`, `rand`, `futures-util`, `semver`, `url`, runtime `tempfile` in kernel/probe, dev `ed25519-dalek` in modules/probe, `tokio/rt-multi-thread` in probe); 14 dead items (`ModuleMetadata`, `SlotKind::trigram_zh`, `ApiEnvelope::ok_with_warnings`, `format_uptime`, `parse_df_output`, `parse_running_services`, `enforce_capability`, `enforce_all_capabilities`, `DefaultVaultRef::clear_cache`, `DualTrackSummary`, `DefaultPortal::{health_cache,update_service_health}`, `synthesize_ingress_routes`, `RollbackRequest`, `api.rs` pass-throughs); Wave 1 `resolve_secret_direct` & `match_profile_in_config`; 304-LOC probe updater copy. | `767aa58` (B1) |
| **DELETED** | Split-brain mirrors & Wave 2 mocks: `KernelState::{previous_runtime, write_config_backup, rollback_runtime, recent_pulses, heartbeats}`, `merge_persisted_heartbeats`, duplicate `state.rs` module alert loop, `DefaultLedger::{pulses, entry_is_error, matches_query}`, premature backup in `control_mcp`, and 360-LOC `TestIdentity`/`TestAiPipe`/`TestControlMcp` integration mocks. | `56c6b87` (B2) |
| **DELETED** | 5 monolith files (`config.rs`, `identity.rs`, `ai_pipe.rs`, `api.rs`, `proxy.rs`), cross-slot `use crate::ai_pipe::DefaultAiPipe`, raw `Arc<dyn VaultRefSlot>` boot capture, and 30 unredacted `ApiEnvelope::err` blocks. | `fa0a03d` (B3) |
| **DELETED** | Unused non-wire TS mirrors (`Endpoint`, `Policy`, `Plane`, `EndpointKind`, `TransportKind`), phantom `"rolled_back"` status branch, dead `.sr-only`, `.inline-error`/`.inline-notice`/`.confirm-bar`, inline `maxHeight`, 3× drawer shells, 4× fetch loops, 2× copy handlers, regex cross-view import check. | `39e5051` (B4) |
| **DELETED** | Hand-written TS mock-only contract isolation, 1,550-LOC monolithic `run()` in `verify-e2e.mjs`, hardcoded split-string host IP arrays, and duplicated leak-scanning logic. | `b9a3cab` (B5) |
| **KEPT** | `CardoModules`, `DualSlot` circuit-breaker/hot-swap, `Endpoint`/`Policy` in `cardo-core`, `ActiveStreamGuard`, `ArcSwap<RuntimeState>`, `BackoffState`, `cardo-kernel/build.rs`, `probe_e2e.rs`, `Icons.tsx`/`Primitives.tsx`/`format.ts`, concise `tokens.css` (no synthetic `--space-*` bloat), cohesive `oauth_server.rs` & `control_mcp.rs`. | Passed Deletion Test |
| **NEEDS_DECISION** | 6 non-blocking product choices (`DEC-01`..`DEC-06`) recorded in `ADR-007` & `BACKLOG.md`. | `ADR-007` |
