//! Release-mode microbenchmark harness for Cardo hot paths (`#[ignore]` so normal
//! `cargo test --workspace` stays fast and production binaries have zero overhead).
//!
//! Run with:
//! ```bash
//! cargo test --release -p cardo-kernel --test perf_bench -- --ignored --nocapture
//! ```
//!
//! Emits a machine-parseable `CARDO_BENCH_JSON:{...}` line consumed by
//! `scripts/bench-cardo.mjs` for reproducible same-scenario BEFORE/AFTER comparisons.

use anyhow::{Context, Result};
use cardo_core::CARDO_VERSION;
use cardo_core::config::{
    AiPipeConfig, AiUpstreamConfig, AuthSchemeRequirement, CardoConfig, McpProfileConfig,
    SecretRef, UpstreamAuthMode, VaultConfig,
};
use cardo_core::crypto::{sha256_hex, write_file_0600};
use cardo_core::model::{ErrorClass, LogQuery, Severity, StreamEvent, StreamKind};
use cardo_core::module::{
    AiPipeSlot, Capability, McpInspectDecision, ModuleManifest, SlotKind, VaultRefSlot,
};
use cardo_core::redact::redact_text;
use cardo_kernel::KernelStore;
use cardo_modules::{AiPipeSnippetContext, DefaultAiPipe, DefaultVaultRef};
use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

const REDACT_CLEAN_ITERS: usize = 50_000;
const REDACT_SECRET_ITERS: usize = 10_000;
const AI_PIPE_ITERS: usize = 20_000;
const AI_PIPE_BATCH: usize = 1_000;
const SQLITE_PULSE_COUNT: usize = 5_000;
const SQLITE_SEED_ROWS: usize = 50_000;
const SQLITE_QUERY_RUNS: usize = 10;
const VAULT_RESOLVE_ITERS: usize = 20_000;

fn bench_manifest(id: &str, slot: SlotKind, capabilities: Vec<Capability>) -> ModuleManifest {
    ModuleManifest {
        id: id.to_string(),
        version: CARDO_VERSION.to_string(),
        slot,
        sha256: sha256_hex(id.as_bytes()),
        ed25519_sig: String::new(),
        capabilities,
        description: "Cardo microbenchmark manifest".to_string(),
        builtin: true,
    }
}

fn build_bench_ai_pipe() -> DefaultAiPipe {
    let mut cfg = CardoConfig::default();
    cfg.mesh.tailscale_enabled = false;
    cfg.ai_pipe = AiPipeConfig {
        upstreams: vec![AiUpstreamConfig {
            id: "mock-nmem".to_string(),
            kind: cardo_core::model::EndpointKind::McpUpstream,
            url: "http://127.0.0.1:14242/mcp".to_string(),
            auth_mode: UpstreamAuthMode::None,
            auth_header: None,
            auth_secret_ref: None,
            disable_keepalive: true,
            timeout_secs: 15,
        }],
        mcp_profiles: vec![
            McpProfileConfig {
                id: "oauth-res-a".to_string(),
                path: "/mcp/oauth-a".to_string(),
                upstream_id: "mock-nmem".to_string(),
                auth_scheme: AuthSchemeRequirement::OAuth21,
                read_only: true,
                allow_tools: vec!["memory_search".to_string(), "memory_get".to_string()],
                deny_tools: Vec::new(),
                write_tool_prefixes: Vec::new(),
                strip_headers: vec!["x-nmem-space-protocol".to_string()],
                inject_headers: BTreeMap::new(),
                max_response_bytes: Some(262_144),
                rate_limit_rpm: Some(120),
                resource_name: Some("OAuth Resource A".to_string()),
                scopes: vec!["mcp:tools".to_string()],
                unwrap_sse_json: false,
            },
            McpProfileConfig {
                id: "oauth-res-b".to_string(),
                path: "/mcp/oauth-b".to_string(),
                upstream_id: "mock-nmem".to_string(),
                auth_scheme: AuthSchemeRequirement::OAuth21,
                read_only: true,
                allow_tools: vec!["memory_search".to_string()],
                deny_tools: Vec::new(),
                write_tool_prefixes: Vec::new(),
                strip_headers: vec!["x-nmem-space-protocol".to_string()],
                inject_headers: BTreeMap::new(),
                max_response_bytes: Some(262_144),
                rate_limit_rpm: Some(120),
                resource_name: Some("OAuth Resource B".to_string()),
                scopes: vec!["mcp:tools".to_string()],
                unwrap_sse_json: false,
            },
            McpProfileConfig {
                id: "amp-mcp".to_string(),
                path: "/mcp/amp".to_string(),
                upstream_id: "mock-nmem".to_string(),
                auth_scheme: AuthSchemeRequirement::AmpJwt,
                read_only: true,
                allow_tools: vec!["memory_search".to_string(), "memory_get".to_string()],
                deny_tools: Vec::new(),
                write_tool_prefixes: Vec::new(),
                strip_headers: vec!["x-nmem-space-protocol".to_string()],
                inject_headers: BTreeMap::new(),
                max_response_bytes: Some(262_144),
                rate_limit_rpm: Some(120),
                resource_name: Some("Amp JWT MCP".to_string()),
                scopes: vec!["mcp:tools".to_string()],
                unwrap_sse_json: false,
            },
            McpProfileConfig {
                id: "nmem-readonly".to_string(),
                path: "/mcp/nmem-readonly".to_string(),
                upstream_id: "mock-nmem".to_string(),
                auth_scheme: AuthSchemeRequirement::StaticBearer,
                read_only: true,
                allow_tools: vec![
                    "memory_search".to_string(),
                    "memory_get".to_string(),
                    "memory_list_spaces".to_string(),
                    "working_memory_read".to_string(),
                    "memory_stats".to_string(),
                ],
                deny_tools: vec!["memory_delete".to_string(), "memory_purge".to_string()],
                write_tool_prefixes: Vec::new(),
                strip_headers: vec!["x-nmem-space-protocol".to_string()],
                inject_headers: BTreeMap::from([(
                    "x-nowledge-tool-schema-profile".to_string(),
                    "google_genai".to_string(),
                )]),
                max_response_bytes: Some(262_144),
                rate_limit_rpm: Some(120),
                resource_name: Some("Nowledge Mem MCP (Read-Only)".to_string()),
                scopes: vec!["mcp:tools".to_string(), "mcp:nmem".to_string()],
                unwrap_sse_json: false,
            },
        ],
        model_aliases: Vec::new(),
    };

    let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
        bench_manifest(
            "cardo.bench.vault_ref",
            SlotKind::VaultRef,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        ),
        VaultConfig::default(),
    ));
    let snippet_ctx = AiPipeSnippetContext::from_config(&cfg);
    DefaultAiPipe::new(
        bench_manifest(
            "cardo.bench.ai_pipe",
            SlotKind::AiPipe,
            vec![
                Capability::ReadConfig,
                Capability::ReadSecretsRef,
                Capability::InspectTraffic,
                Capability::ModifyHeaders,
                Capability::EnforceToolPolicy,
                Capability::RouteModels,
            ],
        ),
        cfg.ai_pipe,
        snippet_ctx,
        vault,
    )
}

fn sixteen_tool_list_payload() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 101,
        "result": {
            "tools": [
                { "name": "memory_search", "description": "Search memories" },
                { "name": "memory_get", "description": "Get a memory" },
                { "name": "memory_list_spaces", "description": "List spaces" },
                { "name": "working_memory_read", "description": "Read working memory" },
                { "name": "memory_stats", "description": "Read memory stats" },
                { "name": "memory_add", "description": "Add memory" },
                { "name": "memory_update", "description": "Update memory" },
                { "name": "memory_delete", "description": "Delete memory" },
                { "name": "memory_purge", "description": "Purge memory" },
                { "name": "memory_create_space", "description": "Create space" },
                { "name": "memory_edit", "description": "Edit memory" },
                { "name": "memory_remove", "description": "Remove memory" },
                { "name": "memory_write", "description": "Write memory" },
                { "name": "memory_reset", "description": "Reset memory" },
                { "name": "memory_sync", "description": "Sync memory" },
                { "name": "admin_debug_dump", "description": "Internal debug dump" }
            ]
        }
    })
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn run_all_benchmarks() -> Result<()> {
    // -------------------------------------------------------------------------
    // 1. redact_text on realistic CLEAN MCP/HTTP log lines (50,000 iters)
    // -------------------------------------------------------------------------
    let clean_lines: [&str; 4] = [
        "POST /mcp/nmem-readonly tool=memory_search -> 200 ttft_ms=3 total_ms=9 bytes=1420 req=a1b2c3d4e5f6",
        "POST /mcp/nmem-readonly tool=memory_get -> 200 ttft_ms=2 total_ms=6 bytes=812 req=0f9e8d7c6b5a",
        "POST /v1/chat/completions alias=cardo/fast-lite -> upstream-fast-v1 (200) ttft_ms=14 total_ms=48 bytes=3120",
        "GET /api/network node=hub-main reachable=true active_streams=0 dropped_events=0 status=200",
    ];
    for line in clean_lines {
        let out = redact_text(line);
        assert_eq!(out, line, "clean benchmark line must remain unmodified");
    }
    for i in 0..2_000 {
        black_box(redact_text(black_box(clean_lines[i & 3])));
    }
    let clean_start = Instant::now();
    for i in 0..REDACT_CLEAN_ITERS {
        black_box(redact_text(black_box(clean_lines[i & 3])));
    }
    let clean_elapsed = clean_start.elapsed();
    let redact_clean_line_ns = clean_elapsed.as_nanos() as f64 / REDACT_CLEAN_ITERS as f64;
    let redact_clean_ops_sec = REDACT_CLEAN_ITERS as f64 / clean_elapsed.as_secs_f64();

    // -------------------------------------------------------------------------
    // 2. redact_text on SECRET-containing lines (Bearer/JWT/email/API key) (10,000 iters)
    // -------------------------------------------------------------------------
    let synthetic_api_key = ["sk", "-", "benchsynthetic0123456789abcdef"].concat();
    let synthetic_jwt = [
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
        "eyJzdWIiOiJ1c2VyX2JlbmNoXzAwMSJ9",
        "c2lnbmF0dXJlX2JlbmNoX3N5bnRoZXRpYw",
    ]
    .join(".");
    let synthetic_email = ["ops-bench", "cardo.example"].join("@");
    let secret_line = format!(
        "WARN upstream auth failed Authorization: Bearer bench_tok_0123456789abcdef jwt={synthetic_jwt} contact={synthetic_email} key={synthetic_api_key}"
    );
    let scrubbed_once = redact_text(&secret_line);
    assert!(
        !scrubbed_once.contains("bench_tok_0123456789abcdef")
            && !scrubbed_once.contains(&synthetic_jwt)
            && !scrubbed_once.contains(&synthetic_email)
            && !scrubbed_once.contains(&synthetic_api_key),
        "secret benchmark line must redact all 4 secret classes: {scrubbed_once}"
    );
    for _ in 0..500 {
        black_box(redact_text(black_box(&secret_line)));
    }
    let secret_start = Instant::now();
    for _ in 0..REDACT_SECRET_ITERS {
        black_box(redact_text(black_box(&secret_line)));
    }
    let secret_elapsed = secret_start.elapsed();
    let redact_secret_line_ns = secret_elapsed.as_nanos() as f64 / REDACT_SECRET_ITERS as f64;
    let redact_secret_ops_sec = REDACT_SECRET_ITERS as f64 / secret_elapsed.as_secs_f64();

    // -------------------------------------------------------------------------
    // 3. AiPipe hot path: match_profile + inspect_mcp_request + rewrite_mcp_response (20,000 iters)
    // -------------------------------------------------------------------------
    let pipe = build_bench_ai_pipe();
    let req_headers = BTreeMap::from([
        ("x-nmem-space-protocol".to_string(), "exact-v1".to_string()),
        ("content-type".to_string(), "application/json".to_string()),
        ("accept".to_string(), "application/json".to_string()),
        (
            "authorization".to_string(),
            "Bearer synthetic-bench-bearer".to_string(),
        ),
    ]);
    let inspect_req = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": { "name": "memory_search", "arguments": { "query": "cardo-bench" } }
    });
    let tools_list_template = sixteen_tool_list_payload();

    // Sanity-verify exact semantics before timing
    let matched_check = pipe
        .match_profile("/mcp/nmem-readonly")
        .context("match_profile failed to match /mcp/nmem-readonly")?;
    assert_eq!(matched_check.id, "nmem-readonly");
    match pipe.inspect_mcp_request(&matched_check.id, &req_headers, Some(&inspect_req)) {
        McpInspectDecision::Allow {
            stripped_headers,
            injected_headers,
            tool_name,
            ..
        } => {
            assert_eq!(stripped_headers, vec!["x-nmem-space-protocol"]);
            assert_eq!(
                injected_headers
                    .get("x-nowledge-tool-schema-profile")
                    .map(String::as_str),
                Some("google_genai")
            );
            assert_eq!(tool_name.as_deref(), Some("memory_search"));
        }
        McpInspectDecision::Block { reason, .. } => {
            anyhow::bail!("unexpected Block in ai_pipe sanity check: {reason}");
        }
    }
    let rewrite_check = pipe.rewrite_mcp_response(&matched_check.id, tools_list_template.clone());
    assert_eq!(rewrite_check.original_tools_count, Some(16));
    assert_eq!(rewrite_check.filtered_tools_count, Some(5));

    // Warmup
    for _ in 0..1_000 {
        let m = black_box(pipe.match_profile(black_box("/mcp/nmem-readonly")));
        let pid = m.as_ref().map(|p| p.id.as_str()).unwrap_or("nmem-readonly");
        black_box(pipe.inspect_mcp_request(
            black_box(pid),
            black_box(&req_headers),
            Some(black_box(&inspect_req)),
        ));
        black_box(pipe.rewrite_mcp_response(black_box(pid), tools_list_template.clone()));
    }

    // Measure in pre-cloned batches of 1,000 so `Value::clone` setup is excluded from timing.
    let mut ai_pipe_elapsed = Duration::ZERO;
    let batches = AI_PIPE_ITERS / AI_PIPE_BATCH;
    for _ in 0..batches {
        let payloads: Vec<Value> = (0..AI_PIPE_BATCH)
            .map(|_| tools_list_template.clone())
            .collect();
        let batch_start = Instant::now();
        for payload in payloads {
            let matched = black_box(pipe.match_profile(black_box("/mcp/nmem-readonly")));
            let pid = matched
                .as_ref()
                .map(|p| p.id.as_str())
                .unwrap_or("nmem-readonly");
            let decision = black_box(pipe.inspect_mcp_request(
                black_box(pid),
                black_box(&req_headers),
                Some(black_box(&inspect_req)),
            ));
            black_box(decision);
            let rewritten = black_box(pipe.rewrite_mcp_response(black_box(pid), payload));
            black_box(rewritten);
        }
        ai_pipe_elapsed += batch_start.elapsed();
    }
    let ai_pipe_inspect_rewrite_ns = ai_pipe_elapsed.as_nanos() as f64 / AI_PIPE_ITERS as f64;
    let ai_pipe_ops_sec = AI_PIPE_ITERS as f64 / ai_pipe_elapsed.as_secs_f64();

    // -------------------------------------------------------------------------
    // 4. SQLite pulse ingest: 5,000 StreamEvents via KernelStore::insert_pulses_batch
    //    (chunks of 256 matching spawn_pulse_consumer) + single-row reference.
    // -------------------------------------------------------------------------
    let ingest_tmp = tempfile::tempdir().context("failed creating ingest bench tempdir")?;
    let ingest_store = KernelStore::open(&ingest_tmp.path().join("data"), None, 7)?;
    let base_ts = Utc::now();
    let pulses: Vec<(StreamEvent, Option<String>)> = (0..SQLITE_PULSE_COUNT)
        .map(|i| {
            let is_err = i % 10 == 0;
            (
                StreamEvent {
                    ts: base_ts + ChronoDuration::milliseconds(i as i64),
                    req_id: format!("req-bench-{i:06}"),
                    source: if i % 3 == 0 {
                        "ai_pipe:models".to_string()
                    } else {
                        "ai_pipe:nmem-readonly".to_string()
                    },
                    endpoint_id: Some("mock-nmem".to_string()),
                    kind: StreamKind::GatewayPulse,
                    severity: if is_err { Severity::Warn } else { Severity::Ok },
                    status: Some(if is_err { 403 } else { 200 }),
                    err_class: if is_err {
                        ErrorClass::PolicyBlocked
                    } else {
                        ErrorClass::None
                    },
                    ttft_ms: Some(2),
                    total_ms: Some(5),
                    bytes: Some(512),
                    redacted_summary: if is_err {
                        "POST /mcp/nmem-readonly blocked: tool memory_delete denied".to_string()
                    } else {
                        "POST /mcp/nmem-readonly tool=memory_search -> 200".to_string()
                    },
                },
                Some("hub-bench".to_string()),
            )
        })
        .collect();

    const PULSE_BATCH_SIZE: usize = 256;
    let ingest_start = Instant::now();
    let mut batched_inserted = 0usize;
    for chunk in pulses.chunks(PULSE_BATCH_SIZE) {
        batched_inserted += ingest_store.insert_pulses_batch(chunk)?;
    }
    black_box(batched_inserted);
    assert_eq!(batched_inserted, SQLITE_PULSE_COUNT);
    let ingest_elapsed = ingest_start.elapsed();
    let sqlite_pulse_ingest_ms = ingest_elapsed.as_secs_f64() * 1_000.0;
    let sqlite_pulse_ingest_events_sec = SQLITE_PULSE_COUNT as f64 / ingest_elapsed.as_secs_f64();

    // Single-row reference on a separate store (500 events extrapolated / exact rate)
    let single_tmp = tempfile::tempdir().context("failed creating single-row bench tempdir")?;
    let single_store = KernelStore::open(&single_tmp.path().join("data"), None, 7)?;
    const SINGLE_ROW_REF_COUNT: usize = 500;
    let single_start = Instant::now();
    for (ev, node_id) in pulses.iter().take(SINGLE_ROW_REF_COUNT) {
        let row_id = single_store.insert_stream_event(ev, node_id.as_deref())?;
        black_box(row_id);
    }
    let single_elapsed = single_start.elapsed();
    let sqlite_pulse_single_events_sec = SINGLE_ROW_REF_COUNT as f64 / single_elapsed.as_secs_f64();
    let sqlite_pulse_single_5k_est_ms =
        (SQLITE_PULSE_COUNT as f64 / sqlite_pulse_single_events_sec) * 1_000.0;

    // -------------------------------------------------------------------------
    // 5. SQLite LogQuery across 50,000 pre-seeded rows (`only_errors: true`, `source: "ai_pipe"`, `limit: 200`)
    // -------------------------------------------------------------------------
    let query_tmp = tempfile::tempdir().context("failed creating query bench tempdir")?;
    let query_store = KernelStore::open(&query_tmp.path().join("data"), None, 7)?;
    {
        let mut seed_conn = Connection::open(query_store.db_path())
            .context("failed opening seed sqlite connection")?;
        let tx = seed_conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO stream_logs
                 (ts, req_id, source, node_id, service, kind, severity, status,
                  err_class, ttft_ms, total_ms, bytes, message)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )?;
            let seed_start_ts = base_ts - ChronoDuration::hours(24);
            for i in 0..SQLITE_SEED_ROWS {
                let ts_str = (seed_start_ts + ChronoDuration::milliseconds((i as i64) * 1_500))
                    .to_rfc3339_opts(SecondsFormat::Millis, true);
                let (source, node_id, service, kind) = match i % 10 {
                    0..=3 => (
                        "ai_pipe:nmem-readonly",
                        "hub-bench",
                        "mock-nmem",
                        "gateway_pulse",
                    ),
                    4..=5 => (
                        "ai_pipe:models",
                        "hub-bench",
                        "mock-models",
                        "gateway_pulse",
                    ),
                    6..=8 => ("probe:edge-01", "edge-01", "sing-box", "probe_log"),
                    _ => ("control_mcp", "hub-bench", "cardo_status", "audit_event"),
                };
                let is_err = i % 10 == 0;
                let (severity, status, err_class, msg) = if is_err {
                    (
                        "warn",
                        Some(403_i64),
                        "policy_blocked",
                        "POST /mcp/nmem-readonly blocked: policy_blocked write tool denied",
                    )
                } else {
                    (
                        "ok",
                        Some(200_i64),
                        "none",
                        "POST /mcp/nmem-readonly tool=memory_search -> 200",
                    )
                };
                let req_id = format!("req-seed-{i:06}");
                stmt.execute(params![
                    ts_str, req_id, source, node_id, service, kind, severity, status, err_class,
                    3_i64, 9_i64, 1024_i64, msg
                ])?;
            }
        }
        tx.commit()?;
    }

    let bench_query = LogQuery {
        source: Some("ai_pipe".to_string()),
        only_errors: true,
        limit: 200,
        ..LogQuery::default()
    };
    // Warm up SQLite page cache
    for _ in 0..2 {
        let warm = query_store.query_logs(&bench_query, 500)?;
        assert_eq!(warm.entries.len(), 200);
        assert!(warm.total_matched > 200);
        black_box(warm);
    }
    let query_start = Instant::now();
    let mut last_matched = 0usize;
    let mut last_returned = 0usize;
    for _ in 0..SQLITE_QUERY_RUNS {
        let res = query_store.query_logs(&bench_query, 500)?;
        last_matched = res.total_matched;
        last_returned = res.entries.len();
        black_box(res);
    }
    let query_elapsed = query_start.elapsed();
    let sqlite_log_query_50k_ms =
        (query_elapsed.as_secs_f64() * 1_000.0) / (SQLITE_QUERY_RUNS as f64);
    assert_eq!(last_returned, 200);

    // -------------------------------------------------------------------------
    // 6. DefaultVaultRef::resolve_secret against 0600 file (20,000 iters)
    // -------------------------------------------------------------------------
    let vault_tmp = tempfile::tempdir().context("failed creating vault bench tempdir")?;
    let secret_path = vault_tmp.path().join("bench-secret.key");
    write_file_0600(&secret_path, b"bench-vault-resolved-value-001\n")?;
    let vault = DefaultVaultRef::new(
        bench_manifest(
            "cardo.bench.vault_ref",
            SlotKind::VaultRef,
            vec![Capability::ReadConfig, Capability::ReadSecretsRef],
        ),
        VaultConfig {
            enforce_mode_0600: true,
            extra_redact_patterns: Vec::new(),
            named_secrets: BTreeMap::new(),
        },
    );
    let secret_ref = SecretRef::new(format!("file:{}", secret_path.display()));
    assert_eq!(
        vault.resolve_secret(&secret_ref)?,
        "bench-vault-resolved-value-001"
    );
    // Warmup populates mtime cache so benchmark measures steady-state resolution (incl. stat(2))
    for _ in 0..500 {
        let val = vault.resolve_secret(black_box(&secret_ref))?;
        black_box(val);
    }
    let vault_start = Instant::now();
    for _ in 0..VAULT_RESOLVE_ITERS {
        let val = vault.resolve_secret(black_box(&secret_ref))?;
        black_box(val);
    }
    let vault_elapsed = vault_start.elapsed();
    let vault_ref_file_resolve_ns = vault_elapsed.as_nanos() as f64 / VAULT_RESOLVE_ITERS as f64;
    let vault_ref_ops_sec = VAULT_RESOLVE_ITERS as f64 / vault_elapsed.as_secs_f64();

    // -------------------------------------------------------------------------
    // Emit structured JSON + readable summary
    // -------------------------------------------------------------------------
    let payload = json!({
        "redact_clean_line_ns": round2(redact_clean_line_ns),
        "redact_clean_ops_sec": round2(redact_clean_ops_sec),
        "redact_secret_line_ns": round2(redact_secret_line_ns),
        "redact_secret_ops_sec": round2(redact_secret_ops_sec),
        "ai_pipe_inspect_rewrite_ns": round2(ai_pipe_inspect_rewrite_ns),
        "ai_pipe_ops_sec": round2(ai_pipe_ops_sec),
        "sqlite_pulse_ingest_events_sec": round2(sqlite_pulse_ingest_events_sec),
        "sqlite_pulse_ingest_ms": round2(sqlite_pulse_ingest_ms),
        "sqlite_pulse_ingest_mode": "batched_256",
        "sqlite_pulse_single_events_sec": round2(sqlite_pulse_single_events_sec),
        "sqlite_pulse_single_5k_est_ms": round2(sqlite_pulse_single_5k_est_ms),
        "sqlite_log_query_50k_ms": round2(sqlite_log_query_50k_ms),
        "sqlite_log_query_50k_matched": last_matched,
        "sqlite_log_query_50k_returned": last_returned,
        "vault_ref_file_resolve_ns": round2(vault_ref_file_resolve_ns),
        "vault_ref_ops_sec": round2(vault_ref_ops_sec),
        "iterations": {
            "redact_clean": REDACT_CLEAN_ITERS,
            "redact_secret": REDACT_SECRET_ITERS,
            "ai_pipe": AI_PIPE_ITERS,
            "sqlite_pulse_ingest": SQLITE_PULSE_COUNT,
            "sqlite_log_query_rows": SQLITE_SEED_ROWS,
            "sqlite_log_query_runs": SQLITE_QUERY_RUNS,
            "vault_ref_file_resolve": VAULT_RESOLVE_ITERS
        }
    });

    println!("CARDO_BENCH_JSON:{payload}");
    Ok(())
}

#[test]
#[ignore = "Release-mode microbenchmark harness; run with --release -- --ignored --nocapture"]
fn cardo_release_microbenchmarks() -> Result<()> {
    run_all_benchmarks()
}
