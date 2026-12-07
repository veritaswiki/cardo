# Cardo Empirical Benchmarks & 9-Route Isolation Scorecard

Reproducible performance, memory-footprint, chaos-soak, and `P0-2b` 9-route MCP gateway isolation measurements for the Cardo single-operator microkernel. Machine-readable scorecard: [`benchmarks/scorecard-p0-2b.json`](benchmarks/scorecard-p0-2b.json). Historical wave ledger: [`docs/governance/BENCHMARKS.md`](docs/governance/BENCHMARKS.md).

## 1. Abstract & Headline Scorecard

Cardo consolidates personal network routing, multi-host probe telemetry, and a 9-route MCP/Model gateway into a single Rust binary (`7.22 MiB` release binary at `#4` `80a2274759f2`, `13.82 MiB` steady `VmRSS`) with zero blocking between the Yang data plane (`ArcSwap<RuntimeState>` + `ArcSwap<OperatorTokenTable>`) and the Yin operations plane (SQLite WAL + idle `bsdiff40`/Ed25519 self-updater).

| Anchor | Milestone | Exact SHA | `cardo` Binary | Steady `VmRSS` | Peak / Chaos `VmRSS` | Key Verified Outcome |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- |
| `#1` | Baseline Milestone 1 (`v0.1.0`) | `8ae9a63` | `8.03 MiB` | `13.56 MiB` | — | Initial Yang/Yin kernel; `cardo-probe` `6.51 MiB` |
| `#2` | Governance Convergence (`B0`–`B6`) | `b9a3cab` | `8.28 MiB` | `14.11 MiB` | — | 4-crate DAG lock; 10/10 real-process E2E |
| `#3` | Perf & Chaos Wave (`P1-A` + `P1-B`) | `35e1596` | `6.81 MiB` | `13.56 MiB` | `26.26 MiB` | `0` dropped pulses (vs `20,436`); Preact `30.0 KiB` gz |
| `#4` | Single-Operator SPI & 9-Route Cutover | `80a2274759f2` | `7.22 MiB` | `13.82 MiB` | `< 35.00 MiB` | `Clavis`/`op://`/`bw://` SPI; `P0-2b` 9/9 route isolation |

## 2. Experimental Setup & Reproducibility

- **Hardware & OS**: Linux `6.14.0-37-generic` (`x86_64`), 32 logical CPU cores, 64 GiB RAM.
- **Toolchain**: Rust edition 2024 (`[profile.release]`: `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = true`, `panic = "abort"`), Node `v22.22.0` (zero-dependency ESM governance & soak harnesses).
- **Isolation Invariant**: Every test and benchmark binds ephemeral `127.0.0.1:0` loopback ports, uses temporary `0700` data directories and `0600` runtime-generated secret files, generates ephemeral RSA-2048 keys at runtime via `cardo_core::exec::run_cmd_with_allowlist("openssl", ...)`, and never touches live host ports (`:18080`, `:18088`) or services.

```bash
# P0-2b: 9-route MCP gateway cutover & permission isolation suite
cargo test -p cardo-kernel --test p0_2b_gateway_9route_isolation -- --nocapture

# Rust L1 static ratchet + clippy + full workspace tests
bash scripts/check-rust-l1.sh crates
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Live HTTP MCP burst benchmark & 10-second 5-vector chaos soak
node scripts/bench-cardo.mjs --json
node scripts/verify-stability.mjs --json
```

## 3. P0-2b: 9-Route MCP Gateway Isolation & Protocol Matrix

Executed by [`crates/cardo-kernel/tests/p0_2b_gateway_9route_isolation.rs`](crates/cardo-kernel/tests/p0_2b_gateway_9route_isolation.rs) against live ephemeral `spawn_test_server` listeners with real `DefaultIdentity`, `DefaultAiPipe`, `DefaultVaultRef`, and an ephemeral local RS256 JWKS server.

| Route | Auth Scheme | Required Scope | `unwrap_sse_json` | `OPTIONS` CORS | Unauth Status | Verdict |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| `/mcp` | `AmpJwt` (RS256) | `mcp:tools` | `false` | `204` | `401` | PASS |
| `/mcp/nmem` | `AmpJwt` (RS256) | `mcp:nmem` | `false` | `204` | `401` | PASS |
| `/mcp/ov` | `AmpJwt` (RS256) | `mcp:ov` | `false` | `204` | `401` | PASS |
| `/mcp/memory` | `AmpJwt` (RS256) | `mcp:memory` | `false` | `204` | `401` | PASS |
| `/gemini/nmem/mcp` | `StaticBearer` | `mcp:nmem` | `true` | `204` | `401` | PASS |
| `/agy/nmem/mcp` | `StaticBearer` | `agy` | `true` | `204` | `401` | PASS |
| `/gemini/patch-verify/mcp` | `StaticBearer` | `patch:verify` | `true` | `204` | `401` | PASS |
| `/gemini/memory/mcp` | `StaticBearer` | `mcp:memory` | `true` | `204` | `401` | PASS |
| `/mcp/oauth` | `OAuth21` | `mcp:tools` | `false` | `204` | `401` | PASS |

Adversarial vectors verified in `P0-2b`:

1. **Cross-Scope Fail-Closed Isolation**: Static tokens carrying `mcp:nmem` or `agy` targeting `/gemini/patch-verify/mcp` (`patch:verify`) strictly return `403` with `"insufficient_scope"`; conversely, a `patch:verify` token targeting `/gemini/nmem/mcp` returns `403 insufficient_scope`.
2. **Single-Frame SSE → JSON Unwrapping**: `/gemini/nmem/mcp` and `/agy/nmem/mcp` convert upstream `text/event-stream` single `data:` frames into redacted `application/json` (`200 OK`).
3. **CORS Preflight Uniformity**: `OPTIONS` across all 9 routes returns `204 No Content` with `Access-Control-Allow-Origin` reflection, `Vary: Origin`, `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers` (`Authorization, Content-Type, Mcp-Session-Id`), and `Access-Control-Max-Age: 600`.
4. **Prompt-Cache Byte-Order Invariance**: `tools/list` pruning removes denied write tools without reordering surviving tool definitions (`["z_memory_search", "a_memory_read", "b_memory_list"]`), preserves `system_prefix` verbatim, emits byte-for-byte identical repeated responses, and forwards raw request bytes without JSON re-serialization drift.
5. **RS256 `AmpJwt` Enforcement**: Unscoped valid RS256 workload-identity JWTs return `200 OK` across all 4 `/mcp*` routes; 1-char tampered signatures and wrong `aud` claims return `401 Unauthorized`; explicit mismatched `scope` claims on `AmpJwt` return `403 insufficient_scope`.

## 4. Hot-Path Microbenchmarks

Release-mode microbenchmarks (`std::hint::black_box`, warmup excluded) comparing pre-optimization baseline `4b498e1` against Wave P1-A + P1-B (`35e1596`):

| Microbenchmark | Workload | Baseline (`4b498e1`) | Optimized (`35e1596`) | Speedup |
| :--- | :--- | ---: | ---: | ---: |
| `redact_clean_line_ns` | Clean MCP/HTTP log line (50k iters) | `2,646.91 ns/op` | `201.90 ns/op` | `13.11x` |
| `redact_secret_line_ns` | Dense 4-class secret line (10k iters) | `8,047.40 ns/op` | `9,331.93 ns/op` | `0.86x` |
| `ai_pipe_inspect_rewrite_ns` | Match + inspect + 16→5 prune (20k iters) | `14,436.74 ns/op` | `6,219.75 ns/op` | `2.32x` |
| `sqlite_pulse_ingest_ms` | 5,000 `StreamEvent` commits (256-row WAL batch) | `1,788.33 ms` | `101.45 ms` | `17.63x` |
| `sqlite_log_query_50k_ms` | Filtered error query over 50k rows | `37.51 ms` | `1.90 ms` | `19.74x` |
| `vault_ref_file_resolve_ns` | Cached `0600` secret file lookup (20k iters) | `3,780.75 ns/op` | `85.56 ns/op` | `44.19x` |

## 5. Live Data-Plane Throughput, Memory & Wire Footprint

Measured against `target/release/cardo` under `32` concurrent workers × `2,000` live `POST /mcp/nmem-readonly` requests with `tools/list` 16→5 pruning, bad-header stripping, and `disable_keepalive: true` loopback upstream:

| Metric | Baseline (`4b498e1`) | Post-Optimization (`35e1596` / `#4`) | Delta |
| :--- | ---: | ---: | ---: |
| Throughput (RPS) | `1,656.54 req/s` | `1,883.22 req/s` | `+13.7%` |
| Latency p50 / p95 / p99 | `17.83 / 27.85 / 33.81 ms` | `15.84 / 22.42 / 33.57 ms` | `-11.2%` p50, `-19.5%` p95 |
| Post-Burst `VmRSS` | `24.92 MiB` (`35` threads) | `15.86 MiB` (`6` threads) | `-36.4%` RSS, `-82.9%` threads |
| Embedded UI Cold Wire (`gzip-9`) | `300,785 B` (React 19) | `30,024 B` (Preact; `0 B` on `304`) | `-90.0%` (`10.02x` smaller) |
| Release Binary (`cardo` / `cardo-probe`) | `8.28 MiB` / `4.40 MiB` | `7.22 MiB` (`#4`) / `3.77 MiB` | Single static-linked hub |

## 6. Multi-Vector Concurrent Chaos & Soak Stability

10.0-second simultaneous 5-vector storm (`scripts/verify-stability.mjs`): 24 MCP proxy workers + 8 `/v1/chat/completions` workers (including `502` upstream resets) + 8 SSE clients with 75% mid-stream socket aborts + 8 API/HMAC-probe workers + continuous live `ArcSwap` `plan → apply → rollback` hot-swaps.

- **Traffic Handled**: `13,954` MCP requests, `16,233` `/v1` requests, `601` SSE streams (`449` mid-stream aborts), `1,237` API reads, `15` live `ArcSwap` hot-swap cycles.
- **Zero Failure Invariants**: `0` panics, `0` HTTP 500s, `0` secret or header leaks, `0` leaked `active_streams` (settled in `1 ms`), `0` dropped pulse events (`31,702` rows persisted with SQLite `PRAGMA integrity_check = ok`).
- **Memory & Drain Ceiling**: Peak `VmRSS` `26.26 MiB` (`7` OS threads, `8.74 MiB` headroom under the `< 35 MiB` budget); graceful `SIGTERM` exit in `6 ms`.

## 7. Threats to Validity, Honest Trade-Offs & Physical Lower Bounds

1. **Dense Multi-Secret Redaction Trade-Off (`0.86x`)**: Running a `RegexSet` prefilter adds `~1.3 µs` on synthetic lines containing all 4 secret classes simultaneously, in exchange for `13.11x` faster processing on >99% clean telemetry lines (`201.90 ns/op`), with bit-for-bit equivalence locked by unit tests.
2. **Loopback Proxy RPS Ceiling**: End-to-end `1,883 req/s` is physically bounded by `disable_keepalive: true` (deliberately retained to eliminate local upstream `ECONNRESET` 502 races), bounded Tokio worker threads (`2..=4` to prevent glibc per-thread arena RSS growth), and single-threaded Node.js loopback harness overhead.
3. **Steady RSS Floor (`10–14 MiB`)**: Dominated by Linux executable/shared-library mappings, `rustls` root certificates, SQLite WAL page cache, and embedded Preact asset pages; reducing further requires dropping bundled SQLite or TLS rather than runtime tuning.
4. **Test Harness Scope**: `P0-2b` exercises the full Axum/Identity/AiPipe/VaultRef stack over real loopback TCP sockets against deterministic local mock upstreams and an ephemeral JWKS endpoint; production WAN latency and external Clavis WebAuthn human approval delays are outside local loopback bench scope.
