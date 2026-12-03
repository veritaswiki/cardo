# Cardo Performance Benchmarks & Chaos Stability Baseline (`docs/governance/BENCHMARKS.md`)

> Reproducible, same-scenario BEFORE (`4b498e1`) vs AFTER (Wave P2) benchmark ledger and 5-vector concurrent chaos soak scorecard.
> Zero fabricated numbers: every value below was captured directly from real execution on this host against isolated ephemeral `127.0.0.1` loopback listeners.

---

## 1. Testbed & Reproducibility Commands

- **Baseline Commit**: `4b498e1` (branch `refactor/arch-governance`, captured prior to Wave P1-A Rust optimizations and using frozen `4b498e1` `web/dist` sizes)
- **Host**: Linux `6.14.0-37-generic` (`x86_64`), 32 logical CPU cores, 64 GiB RAM
- **Toolchain**: `rustc 1.100.0` (Rust edition 2024, `[profile.release]`: `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = true`), Node `v22.22.0`
- **Isolation**: Ephemeral `127.0.0.1:0` loopback ports, temp `data_dir` (`0700`) and secret files (`0600`), cleaned up on exit; zero host services touched.

```bash
# 1. Release-mode Rust hot-path microbenchmarks only
cargo test --release -p cardo-kernel --test perf_bench -- --ignored --nocapture

# 2. Full benchmark suite (Rust micro + live 32×2000 MCP proxy burst + UI delivery + artifact sizes)
node scripts/bench-cardo.mjs
node scripts/bench-cardo.mjs --json

# 3. 10-second 5-vector concurrent chaos & soak stability harness
node scripts/verify-stability.mjs
node scripts/verify-stability.mjs --json
```

---

## 2. Rust Release Microbenchmarks (`crates/cardo-kernel/tests/perf_bench.rs`)

Captured from `node scripts/bench-cardo.mjs` on untouched `4b498e1` (`2026-12-03T20:01:37Z`; repeat-run variance verified within ±10% on `redact`/`ai_pipe`/`query` and ±15% on WAL disk jitter).

| Benchmark | Workload | BEFORE (`4b498e1`) | AFTER (Wave P2) | Speedup / Delta |
| :--- | :--- | ---: | ---: | ---: |
| `redact_clean_line_ns` | `redact_text` on clean MCP/HTTP log lines (50,000 iters, 2k warmup) | `2,646.91 ns/op` (`377,799 ops/s`) | _TBD_ | _TBD_ |
| `redact_secret_line_ns` | `redact_text` on lines with Bearer + JWT + email + API key (10,000 iters, 500 warmup) | `8,047.40 ns/op` (`124,264 ops/s`) | _TBD_ | _TBD_ |
| `ai_pipe_inspect_rewrite_ns` | `match_profile` + `inspect_mcp_request` + `rewrite_mcp_response` (16→5 tools + header strip, 20,000 iters) | `14,436.74 ns/op` (`69,268 ops/s`) | _TBD_ | _TBD_ |
| `sqlite_pulse_ingest_ms` | 5,000 `StreamEvent` commits via `KernelStore` (`per_event` on `4b498e1` vs batched in P1-A) | `1,788.33 ms` (`2,796 events/s`) | _TBD_ | _TBD_ |
| `sqlite_log_query_50k_ms` | `LogQuery { source: "ai_pipe", only_errors: true, limit: 200 }` across 50,000 rows (10-run mean; 5,000 matched) | `37.51 ms/query` | _TBD_ | _TBD_ |
| `vault_ref_file_resolve_ns` | Cached `DefaultVaultRef::resolve_secret` on `0600` temp file (20,000 iters, 500 warmup) | `3,780.75 ns/op` (`264,497 ops/s`) | _TBD_ | _TBD_ |

---

## 3. Live HTTP MCP Proxy Burst (`scripts/bench-cardo.mjs`)

Scenario: `32` concurrent workers × `2,000` live `POST /mcp/nmem-readonly` requests (`tools/list` 16→5 pruning + `x-nmem-space-protocol: exact-v1` header stripping + `x-nowledge-tool-schema-profile: google_genai` injection + `disable_keepalive: true` loopback upstream) against real `target/release/cardo`.

| Metric | BEFORE (`4b498e1`) | AFTER (Wave P2) | Speedup / Delta |
| :--- | ---: | ---: | ---: |
| **Throughput (RPS)** | `1,656.54 req/s` (`1,207.34 ms` total) | _TBD_ | _TBD_ |
| **Latency p50** | `17.83 ms` | _TBD_ | _TBD_ |
| **Latency p95** | `27.85 ms` | _TBD_ | _TBD_ |
| **Latency p99** | `33.81 ms` | _TBD_ | _TBD_ |
| **Latency mean** | `19.16 ms` | _TBD_ | _TBD_ |
| **HTTP / Prune / Header Errors** | `0` (`0` bad-header leaks, `0` prune mismatches) | _TBD_ | _TBD_ |
| **`dropped_events` (delta)** | `0` (before `0` → after `0`) | _TBD_ | _TBD_ |
| **`active_streams` (post-burst)** | `0` | _TBD_ | _TBD_ |
| **Live `VmRSS` (before → after)** | `13.32 MiB` → `24.92 MiB` (`13,636` → `25,520 KiB`, HWM `24.92 MiB`) | _TBD_ | _TBD_ |
| **OS Thread Count** | `35` threads | _TBD_ | _TBD_ |

---

## 4. Live Embedded UI Asset Delivery & Artifact Sizes

Live HTTP asset delivery measured with `Accept-Encoding: gzip` against the pure `4b498e1` `target/release/cardo` binary (`2026-12-03T20:01:37Z`); artifact byte sizes use the exact frozen `4b498e1` `cargo build --release --workspace` & `web/dist` snapshot.

| Artifact / Endpoint | BEFORE (`4b498e1`) | AFTER (Wave P2) | Speedup / Delta |
| :--- | ---: | ---: | ---: |
| `GET /` (wire transfer / mean latency) | `500 B` (`gzip=false`, `ETag=false`, `304=false`, `0.22 ms`) | _TBD_ | _TBD_ |
| `GET /assets/index-*.js` (wire transfer / mean latency) | `278,529 B` (`gzip=false`, `ETag=false`, `304=false`, `1.56 ms`) | _TBD_ | _TBD_ |
| `GET /assets/index-*.css` (wire transfer / mean latency) | `21,756 B` (`gzip=false`, `ETag=false`, `304=false`, `0.90 ms`) | _TBD_ | _TBD_ |
| `target/release/cardo` | `8,684,824 B` (`8.28 MiB`) | _TBD_ | _TBD_ |
| `target/release/cardo-probe` | `4,617,104 B` (`4.40 MiB`) | _TBD_ | _TBD_ |
| `web/dist` total uncompressed | `300,785 B` (`index.html` `500 B` + CSS `21,756 B` + JS `278,529 B`) | _TBD_ | _TBD_ |
| `web/dist` total gzip-9 | `88,381 B` (`index.html` `339 B` + CSS `4,468 B` + JS `83,574 B`) | _TBD_ | _TBD_ |

---

## 5. Multi-Vector Concurrent Chaos & Soak Stability (`scripts/verify-stability.mjs`)

Scenario: **10.0s simultaneous 5-vector chaos storm** against real `target/release/cardo` on ephemeral `127.0.0.1` ports:
- **Vector A**: 24 concurrent MCP proxy workers (`tools/list`, allowed `tools/call`, blocked `tools/call`, bad-header strip)
- **Vector B**: 8 concurrent `/v1/chat/completions` workers (`200` ok, `403` denied effort, `502` mid-body upstream socket reset)
- **Vector C**: 8 concurrent SSE stream clients with ~75% random mid-stream socket aborts + live SSE `tools/list` frame rewriting
- **Vector D**: 8 concurrent workers (4 `/api/{hub,network,ai-connect,logs,diagnostics}` readers + 4 HMAC-SHA256 `/api/probe/{heartbeat,logs}` writers injecting synthetic secrets)
- **Vector E**: Continuous live `POST /api/control/{plan,apply,rollback}` `ArcSwap` hot-swaps firing while Vectors A–D run at full load

| Stability Dimension | BEFORE (`4b498e1`, `10.23s` soak) | AFTER (Wave P2) | Delta / Verdict |
| :--- | :--- | :--- | :--- |
| **Vector A (24 MCP workers)** | `13,499` reqs (`200`: `10,128`, `403`: `3,371`, `16→5` pruned: `3,379`) | _TBD_ | _TBD_ |
| **Vector B (8 `/v1` workers)** | `15,197` reqs (`200`: `5,065`, `403`: `5,065`, `502`: `5,067`) | _TBD_ | _TBD_ |
| **Vector C (8 SSE abort clients)** | `594` streams opened (`444` mid-stream aborts, `150` completed, `2,912` chunks) | _TBD_ | _TBD_ |
| **Vector D (8 API + Probe)** | `1,161` API reads, `453` heartbeats, `450` log batches (`900` records ingested) | _TBD_ | _TBD_ |
| **Vector E (Live hot-swaps)** | `17` full `plan → apply → rollback` cycles (`0` failures) | _TBD_ | _TBD_ |
| **Panics / Crashes** | `0` (`modules_healthy=true`) | _TBD_ | _TBD_ |
| **HTTP 500 / Unexpected / Transport Errors** | `0` / `0` / `0` | _TBD_ | _TBD_ |
| **Policy / Header / Secret Leaks** | `0` upstream leaks, `0` API/DB secret leaks, `0` dup diagnostics | _TBD_ | _TBD_ |
| **`active_streams` (post-soak settle)** | **`0`** (settled in `1 ms` despite `444` mid-stream SSE aborts) | _TBD_ | _TBD_ |
| **`dropped_events` (512-slot pulse channel)** | **`20,436` dropped** (~67.6% pulse loss under ~3k req/s burst) | _TBD_ | _TBD_ |
| **Live `VmRSS` (budget `< 35 MiB`)** | **`FAIL`**: startup `10.92 MiB` → peak/post **`59.46 MiB`** (`60,888 KiB`, `43` threads) | _TBD_ | _TBD_ |
| **SQLite `PRAGMA integrity_check`** | `["ok"]` (`stream_logs`: `9,788`, `config_snapshots`: `35`, `metrics_history`: `210`) | _TBD_ | _TBD_ |
| **Graceful `SIGTERM` Exit** | Exit code **`0`** in **`49 ms`** (within 5s drain timeout) | _TBD_ | _TBD_ |
| **Overall Harness Verdict** | **`FAIL` (12/13 PASS; failed ONLY `bounded_rss_under_35mib`)** | _TBD_ | _TBD_ |

---

## 6. Honest `4b498e1` Baseline Findings & Wave P1-A (`perf-rust`) Targets

The baseline chaos & microbenchmark runs exposed **two genuine high-severity runtime issues** and **five clear hot-path bottlenecks** on `4b498e1`:

1. **[P0 Stability / Memory Budget Breach] Chaos `VmRSS` reached `59.46 MiB` (`> 35 MiB` budget) with `43` OS threads**:
   - Even during the shorter 2,000-request burst, `VmRSS` jumped from `13.32 MiB` → `24.92 MiB` (`35` threads); under the 10s 5-vector chaos soak (~31k concurrent requests + 17 hot-swaps), it climbed to **`59.46 MiB` (`43` threads)** and remained pinned there after traffic stopped.
   - **Root Cause**: Unbounded `#[tokio::main]` spawns 1 async worker thread per logical CPU core (`32` worker threads on this 32-core host) plus ~11 Tokio `spawn_blocking` threads for SQLite calls. Under Linux glibc `ptmalloc2`, concurrent allocating threads create separate per-thread malloc arenas (`M_ARENA_MAX = 8 * cores`), retaining tens of MiB of fragmented RSS.
   - **Wave P1-A Target**: Bound Tokio runtime concurrency cleanly (e.g., `worker_threads` capped at `2..=4` + bounded `max_blocking_threads` or dedicated SQLite worker thread), bringing peak/post-chaos `VmRSS` well below **`< 35 MiB`** so `node scripts/verify-stability.mjs` passes **13/13 (exit 0)**.
2. **[P0 Pulse Backpressure Loss] `20,436` pulses dropped (~67.6% loss) under 10s chaos storm**:
   - **Root Cause**: `spawn_pulse_consumer` executes one `spawn_blocking` + one autocommit SQLite `INSERT` per pulse (`2,796 events/s` microbenchmark ceiling) while competing with concurrent `/api/logs` reads and `/api/probe/*` writes on the single SQLite mutex.
   - **Wave P1-A Target**: Batch queued pulses (e.g., drain up to 64–256 events into a single SQLite `BEGIN ... COMMIT` transaction via `insert_stream_events_batch`) and remove redundant double `redact_text` passes (`emit_pulse` + `persist_one` + `insert_stream_event` + `insert_log_entry` currently redact up to 4 times per pulse!).
3. **[P1 Hot-Path CPU] `redact_text` clean-line overhead (`2,646.91 ns/op`)**:
   - Runs 11 full `Regex::replace_all` passes + `String` allocations on every clean line. Fast pre-filtering (`RegexSet` / ASCII byte-trigger fast path + `Cow<str>`) should deliver an order-of-magnitude speedup on clean lines.
4. **[P1 Hot-Path CPU] `ai_pipe` match + inspect + rewrite (`14,436.74 ns/op`)**:
   - Re-normalizes route paths & clones `McpProfileConfig` on every lookup, runs `serde_json::to_vec` on every JSON response to measure byte length, and acquires `tool_counts.write()` even when `(orig, filtered)` is unchanged.
5. **[P1 Hot-Path CPU] `DefaultVaultRef::resolve_secret` (`3,780.75 ns/op`)**:
   - Performs 2× `stat(2)` syscalls (`std::fs::metadata` + `verify_mode_0600`) on every cached lookup instead of a single `symlink_metadata`/TTL check.
6. **[P1 Yin Query Latency] SQLite 50k-row `LogQuery` (`37.51 ms/query`)**:
   - `LOWER(source)` defeats `idx_stream_logs_source`, `only_errors` has no partial/composite index, and `SELECT DISTINCT source FROM stream_logs` rescans all 50,000 rows on every query.
7. **[P1 Wire Transfer] Embedded UI lacks gzip & ETag/304 (`278.5 kB` JS uncompressed on wire)**:
   - `serve_embedded_ui` returns raw bytes with `Content-Encoding: none` and no `ETag` / `If-None-Match` `304` handling. Adding pre-compressed gzip serving + strong `ETag`/`304` alongside the Wave P1-B Preact bundle will reduce wire transfer by >90%.
