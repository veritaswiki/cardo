# Cardo Formal Invariants

1. **Yang/Yin Lock-Free Snapshot Invariant (`ArcSwap<RuntimeState>`)**:
   - Hot-path request routing reads an immutable `Arc<RuntimeState>` snapshot via `ArcSwap::load()` without acquiring SQLite or async write locks.
   - Config reloads (`SIGHUP` / admin reload) build and validate the complete new `RuntimeState` before atomically swapping; failed validation leaves the live snapshot untouched.
2. **Fail-Closed Auth & Scope Matrix (`principal_satisfies_profile_scopes`)**:
   - When `required_scopes` is non-empty, `OAuth21`, `StaticBearer`, and `MtLs` deny unless every required scope is present in `held_scopes` (or `"*"`).
   - `AmpJwt` permits empty `held_scopes` (workload-identity tokens without a `scope` claim) and strictly enforces scopes whenever `held_scopes` is non-empty.
3. **SSE Unwrap Header Contract (`unwrap_sse_json`)**:
   - Whenever `is_sse && profile.unwrap_sse_json` succeeds on a JSON `data:` frame, upstream `Content-Type: text/event-stream` is stripped and replaced with `application/json`, while `mcp-session-id` and other non-hop-by-hop headers are preserved.
4. **Zero-Leak Redaction Invariant (`cardo_core::redact`)**:
   - `redact_text` and `redact_json_value` deterministically scrub known bearer/JWT/provider tokens and sensitive JSON keys across arbitrary nested payloads, preserving only explicit `env:` / `file:` declarative references.
5. **Embedded Frontend Freshness Gate (`crates/cardo-kernel/build.rs`)**:
   - Builds fail closed when `web/src/**`, `web/index.html`, `web/package.json`, or `web/vite.config.ts` is newer than `web/dist/index.html` (unless `CARDO_ALLOW_STALE_WEB_DIST=1` is explicitly set).
