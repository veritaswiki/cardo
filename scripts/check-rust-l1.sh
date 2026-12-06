#!/usr/bin/env bash
# ==============================================================================
# Cardo Self-Contained Rust L1 Security Ratchet (scripts/check-rust-l1.sh)
#
# Zero external dependencies (POSIX bash + awk + grep + find + sort).
# Enforces deterministic L1 Rust security invariants across production code
# (excluding #[cfg(test)] items, target/, tests/, benches/, examples/,
# *_test.rs, *_tests.rs, tests.rs, build.rs):
#   [1] Unsafe boundary: unsafe block / unsafe impl Send|Sync without // SAFETY: (FAIL)
#   [2] FFI boundary: extern "C"/"system" fn without catch_unwind or // SAFETY-FFI: (WARN)
#   [3] Panic hygiene: production .unwrap() (FAIL) & .expect() (WARN); escape // INVARIANT:
#   [4] Panic-DoS: direct range slicing without .get(..) (WARN); escape // SLICE-SAFE:
#   [5] Zeroize & DSE traps: ptr::write_bytes without compiler_fence (FAIL);
#       mem::forget/ManuallyDrop::new/Box::leak in secret-bearing files (FAIL);
#       Copy/Debug/Serialize derive in secret-bearing files (WARN)
#   [6] Async hazard: std::sync::{Mutex,RwLock}, std::thread::sleep, std::fs:: in
#       async files without spawn_blocking or // ASYNC-SYNC-OK: (FAIL)
#
# Usage: bash scripts/check-rust-l1.sh [target_dir]
# ==============================================================================
set -euo pipefail

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  echo "Usage: $0 [target_dir]"
  echo "Runs self-contained Rust L1 static security checks. Exits non-zero on any FAIL."
  exit 0
fi

TARGET_DIR="${1:-.}"
if [[ ! -d "$TARGET_DIR" ]]; then
  echo "[FAIL] target directory not found: $TARGET_DIR" >&2
  exit 2
fi

ERRORS=0
WARNINGS=0

fail() { echo "[FAIL] $1"; ERRORS=$((ERRORS + 1)); }
warn() { echo "[WARN] $1"; WARNINGS=$((WARNINGS + 1)); }

RS_FILES=()
while IFS= read -r f; do
  RS_FILES+=("$f")
done < <(find "$TARGET_DIR" -type f -name '*.rs' \
  -not -path '*/target/*' -not -path '*/.git/*' \
  -not -path '*/tests/*' -not -path '*/benches/*' -not -path '*/examples/*' \
  -not -name '*_test.rs' -not -name '*_tests.rs' -not -name 'tests.rs' \
  -not -name 'build.rs' | sort)

if [[ "${#RS_FILES[@]}" -eq 0 ]]; then
  echo "[OK] No production .rs files under $TARGET_DIR"
  echo "=== Rust L1 Security Gate Summary: 0 error(s), 0 warning(s) ==="
  exit 0
fi

prod_lines() {
  awk '/^[[:space:]]*#\[cfg\(test\)\]/ { exit } { printf "%d:%s\n", NR, $0 }' "$1"
}

for file in "${RS_FILES[@]}"; do
  PROD="$(prod_lines "$file")"
  [[ -z "$PROD" ]] && continue

  # 1. Unsafe boundary: unsafe block or unsafe impl Send/Sync without preceding // SAFETY:
  while IFS= read -r hit; do
    [[ -n "$hit" ]] && fail "$file:$hit — unsafe without preceding '// SAFETY:' comment"
  done < <(awk '
    /^[[:space:]]*#\[cfg\(test\)\]/ { exit }
    {
      lines[NR] = $0
      if ($0 ~ /(^|[^[:alnum:]_])unsafe[[:space:]]*(\{|impl[[:space:]]+(Send|Sync))/) {
        if ($0 !~ /\/\/[[:space:]]*SAFETY:/ &&
            lines[NR-1] !~ /\/\/[[:space:]]*SAFETY:/ &&
            lines[NR-2] !~ /\/\/[[:space:]]*SAFETY:/) {
          print NR ":" $0
        }
      }
    }
  ' "$file")

  # 2. FFI boundary: extern "C"/"system" fn without catch_unwind (or // SAFETY-FFI:)
  if grep -qE 'extern[[:space:]]+"(C|system)"[[:space:]]+fn[[:space:]]' <<<"$PROD"; then
    if ! grep -qE 'catch_unwind|SAFETY-FFI:' <<<"$PROD"; then
      warn "$file — extern \"C\" fn without catch_unwind (panic across FFI is UB; annotate // SAFETY-FFI: if infallible)"
    fi
  fi

  # 3. Production .unwrap() (FAIL) & .expect() (WARN); escape hatch: // INVARIANT:
  while IFS= read -r hit; do
    [[ -n "$hit" ]] && fail "$file:$hit — production .unwrap() forbidden (use ? or Result)"
  done < <(grep -E '\.unwrap\([[:space:]]*\)' <<<"$PROD" | grep -vE 'INVARIANT:|#[[:space:]]*expect\(' || true)

  while IFS= read -r hit; do
    [[ -n "$hit" ]] && warn "$file:$hit — production .expect() review (prefer ? or annotate // INVARIANT:)"
  done < <(grep -E '\.expect\(' <<<"$PROD" | grep -vE 'INVARIANT:|#[[:space:]]*expect\(' || true)

  # 4. Panic-DoS: direct range slicing (e.g. s[..n], buf[a..b]) without .get(..)
  while IFS= read -r hit; do
    [[ -n "$hit" ]] && warn "$file:$hit — direct range slicing (panic-DoS / UTF-8 boundary hazard; prefer .get(..))"
  done < <(grep -E '[[:alnum:]_\)]\[[^]]*\.\.[^]]*\]' <<<"$PROD" | grep -vE '^[0-9]+:[[:space:]]*//|&\[|SLICE-SAFE:' || true)

  # 5. Zeroize & compiler DSE traps
  while IFS= read -r hit; do
    [[ -n "$hit" ]] && fail "$file:$hit — ptr::write_bytes is non-volatile & DSE-eliminable (use zeroize crate)"
  done < <(grep -E 'ptr::write_bytes[[:space:]]*\(' <<<"$PROD" | grep -vE 'compiler_fence' || true)

  if grep -qiE '(secret|private_?key|signing_?key|master_?key|session_?key|password|passphrase|auth_?token|api_?key|seed|nonce|credential)' <<<"$PROD"; then
    while IFS= read -r hit; do
      [[ -n "$hit" ]] && fail "$file:$hit — mem::forget/ManuallyDrop/Box::leak in secret-bearing file bypasses ZeroizeOnDrop"
    done < <(grep -E '(^|[^[:alnum:]_])(mem::forget|ManuallyDrop::new|Box::leak)[[:space:]]*\(' <<<"$PROD" || true)

    while IFS= read -r hit; do
      [[ -n "$hit" ]] && warn "$file:$hit — Copy/Debug/Serialize derive in secret-bearing file (verify no secret type leaks or skips Drop)"
    done < <(grep -E '#\[derive\([^)]*(^|[^[:alnum:]_])(Copy|Debug|Serialize)([^[:alnum:]_]|$)' <<<"$PROD" || true)
  fi

  # 6. Async hazard: std::sync::{Mutex,RwLock} or blocking std I/O in async file
  if grep -qE '(^|[^[:alnum:]_])async[[:space:]]+(fn|move|\{)|\.await([^[:alnum:]_]|$)' <<<"$PROD"; then
    while IFS= read -r hit; do
      [[ -n "$hit" ]] && fail "$file:$hit — std::sync::Mutex/RwLock or blocking std call in async file (use tokio::sync / spawn_blocking or annotate // ASYNC-SYNC-OK:)"
    done < <(grep -E 'std::sync::(Mutex|RwLock)|std::thread::sleep|std::fs::' <<<"$PROD" | grep -vE 'spawn_blocking|ASYNC-SYNC-OK:' || true)
  fi
done

echo "=== Rust L1 Security Gate Summary: $ERRORS error(s), $WARNINGS warning(s) ==="
[[ "$ERRORS" -eq 0 ]]
