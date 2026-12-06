#!/usr/bin/env bash
# ==============================================================================
# Cardo 9+5 Route memory-mcp-gateway Cutover Verification Script
#
# Verifies health, OAuth2.1 metadata, CORS preflight (204), fail-closed auth
# (401), optional cross-scope rejection (403 insufficient_scope), and SSE->JSON
# unwrapping across the 9 core routes (+ optional 5 extended compat routes).
#
# Security: NEVER prints any bearer token or Authorization header.
# ==============================================================================
set -euo pipefail

BASE_URL="http://127.0.0.1:18088"
JSON_OUT=0
INCLUDE_EXTENDED=0
DRY_RUN=0
BEARER_ENV=""

usage() {
  cat <<USAGE
Usage: $(basename "$0") [OPTIONS]

Options:
  --base-url URL        Target Cardo base URL (default: http://127.0.0.1:18088)
  --include-extended    Also verify 5 extended compat routes (/gemini/animus/mcp, /search/mcp, /gemini-orchestrator/mcp, /nmem/mcp, /norma/mcp)
  --bearer-env VAR      Optional env var holding scoped bearer token for 403/SSE-unwrap checks (value never printed)
  --json                Emit machine-readable JSON summary
  --dry-run             Print planned route checks offline without network I/O and exit 0
  -h, --help            Show this help message
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --base-url)
      [[ $# -ge 2 ]] || { echo "[verify-cutover] ERROR: --base-url requires a value" >&2; exit 2; }
      BASE_URL="${2%/}"
      shift 2
      ;;
    --include-extended)
      INCLUDE_EXTENDED=1
      shift
      ;;
    --bearer-env)
      [[ $# -ge 2 ]] || { echo "[verify-cutover] ERROR: --bearer-env requires an env var name" >&2; exit 2; }
      BEARER_ENV="$2"
      shift 2
      ;;
    --json)
      JSON_OUT=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[verify-cutover] ERROR: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

CORE_MCP_ROUTES=(
  "/mcp"
  "/mcp/nmem"
  "/mcp/ov"
  "/mcp/norma"
  "/gemini/nmem/mcp"
  "/agy/nmem/mcp"
  "/gemini/patch-verify/mcp"
  "/gemini/norma/mcp"
)

EXTENDED_MCP_ROUTES=(
  "/gemini/animus/mcp"
  "/search/mcp"
  "/gemini-orchestrator/mcp"
  "/nmem/mcp"
  "/norma/mcp"
)

ROUTES=("${CORE_MCP_ROUTES[@]}")
if [[ "$INCLUDE_EXTENDED" -eq 1 ]]; then
  ROUTES+=("${EXTENDED_MCP_ROUTES[@]}")
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  python3 - "$BASE_URL" "$INCLUDE_EXTENDED" "$JSON_OUT" "${ROUTES[@]}" <<'PYEOF'
import json, sys
base_url = sys.argv[1]
inc_ext = sys.argv[2] == "1"
json_out = sys.argv[3] == "1"
routes = sys.argv[4:]
plan = {
    "ok": True,
    "dry_run": True,
    "base_url": base_url,
    "include_extended": inc_ext,
    "metadata_routes": ["/healthz", "/.well-known/oauth-authorization-server", "/.well-known/oauth-protected-resource/gemini/nmem/mcp"],
    "mcp_routes": routes,
    "total_routes": len(routes) + 1,
}
if json_out:
    print(json.dumps(plan, indent=2))
else:
    print(f"[verify-cutover] DRY-RUN base={base_url} core+prm=9 extended={5 if inc_ext else 0} total_mcp={len(routes)}")
    for r in plan["metadata_routes"] + routes:
        print(f"  - {r}")
PYEOF
  exit 0
fi

for bin in curl python3; do
  command -v "$bin" >/dev/null 2>&1 || { echo "[verify-cutover] ERROR: missing $bin" >&2; exit 2; }
done

BEARER_VAL=""
if [[ -n "$BEARER_ENV" ]]; then
  BEARER_VAL="${!BEARER_ENV:-}"
  if [[ -z "$BEARER_VAL" ]]; then
    echo "[verify-cutover] ERROR: env var $BEARER_ENV is empty or unset" >&2
    exit 2
  fi
fi

RESULTS_FILE="$(mktemp)"
trap 'rm -f "$RESULTS_FILE"' EXIT

record() {
  printf "%s\t%s\t%s\n" "$1" "$2" "$3" >> "$RESULTS_FILE"
}

check_status() {
  local name="$1" method="$2" path="$3" expected="$4"
  local code
  code="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 5 -X "$method" "${BASE_URL}${path}" || echo "000")"
  if [[ "$code" == "$expected" ]]; then
    record "$name" "pass" "http=$code"
  else
    record "$name" "fail" "expected=$expected got=$code"
  fi
}

# 1. Health & OAuth2.1 metadata + PRM /mcp/oauth
hz_body="$(curl -sS --max-time 5 "${BASE_URL}/healthz" || true)"
if python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d.get("ok") is True or d.get("data",{}).get("ok") is True' "$hz_body" 2>/dev/null; then
  record "GET /healthz" "pass" "ok=true"
else
  record "GET /healthz" "fail" "invalid healthz payload"
fi
check_status "GET /.well-known/oauth-authorization-server" "GET" "/.well-known/oauth-authorization-server" "200"
check_status "GET /.well-known/oauth-protected-resource/gemini/nmem/mcp" "GET" "/.well-known/oauth-protected-resource/gemini/nmem/mcp" "200"

# 2. MCP routes: OPTIONS CORS 204 & unauthenticated POST 401
for route in "${ROUTES[@]}"; do
  check_status "OPTIONS ${route}" "OPTIONS" "$route" "204"
  unauth_code="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 5 -X POST \
    -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
    "${BASE_URL}${route}" || echo "000")"
  if [[ "$unauth_code" == "401" ]]; then
    record "POST ${route} (unauth)" "pass" "http=401"
  else
    record "POST ${route} (unauth)" "fail" "expected=401 got=$unauth_code"
  fi
done

# 3. Optional scoped bearer checks (403 insufficient_scope + unwrap_sse_json)
if [[ -n "$BEARER_VAL" ]]; then
  hdr_tmp="$(mktemp)"
  pv_code="$(curl -sS -o "$hdr_tmp" -w "%{http_code}" --max-time 5 -X POST \
    -H "Authorization: Bearer ${BEARER_VAL}" -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
    "${BASE_URL}/gemini/patch-verify/mcp" || echo "000")"
  if [[ "$pv_code" == "403" ]] && grep -q "insufficient_scope" "$hdr_tmp"; then
    record "POST /gemini/patch-verify/mcp (cross-scope)" "pass" "http=403 insufficient_scope"
  else
    record "POST /gemini/patch-verify/mcp (cross-scope)" "fail" "expected=403 insufficient_scope got=$pv_code"
  fi
  rm -f "$hdr_tmp"

  for unwrap_route in "/gemini/nmem/mcp" "/agy/nmem/mcp"; do
    ct_hdr="$(mktemp)"
    u_code="$(curl -sS -D "$ct_hdr" -o /dev/null -w "%{http_code}" --max-time 5 -X POST \
      -H "Authorization: Bearer ${BEARER_VAL}" -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
      -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
      "${BASE_URL}${unwrap_route}" || echo "000")"
    if [[ "$u_code" == "200" ]] && grep -qi "^content-type:.*application/json" "$ct_hdr"; then
      record "POST ${unwrap_route} (unwrap_sse_json)" "pass" "http=200 application/json"
    else
      record "POST ${unwrap_route} (unwrap_sse_json)" "fail" "code=$u_code"
    fi
    rm -f "$ct_hdr"
  done
fi

python3 - "$RESULTS_FILE" "$BASE_URL" "$JSON_OUT" <<'PYEOF'
import json, sys
rows = []
passed = failed = 0
for line in open(sys.argv[1], encoding="utf-8"):
    name, status, detail = line.rstrip("\n").split("\t", 2)
    rows.append({"check": name, "status": status, "detail": detail})
    if status == "pass":
        passed += 1
    else:
        failed += 1
summary = {"ok": failed == 0, "base_url": sys.argv[2], "passed": passed, "failed": failed, "checks": rows}
if sys.argv[3] == "1":
    print(json.dumps(summary, indent=2))
else:
    for r in rows:
        mark = "PASS" if r["status"] == "pass" else "FAIL"
        print(f"[{mark}] {r[check]} ({r[detail]})")
    print(f"[verify-cutover] total={passed+failed} passed={passed} failed={failed}")
sys.exit(0 if failed == 0 else 1)
PYEOF
