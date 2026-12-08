use crate::store::ActiveOperatorTokenRow;
use cardo_core::config::path_matches_prefix;
use cardo_core::crypto::hash_token_sha256_hex;
use chrono::{DateTime, Utc};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const CANONICAL_PAT_SCOPES: &[&str] = &[
    "admin:read",
    "logs:read",
    "control:read",
    "control:plan",
    "control:apply",
    "mcp:read",
    "mcp:invoke",
    "models:invoke",
    "*",
];

pub fn is_canonical_pat_scope(scope: &str) -> bool {
    CANONICAL_PAT_SCOPES
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(scope))
}

pub fn normalize_pat_scopes(scopes: Vec<String>) -> Result<Vec<String>, String> {
    let mut normalized = Vec::new();
    for raw in scopes {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(&canonical) = CANONICAL_PAT_SCOPES
            .iter()
            .find(|allowed| allowed.eq_ignore_ascii_case(trimmed))
        else {
            return Err(format!(
                "unsupported token scope '{trimmed}'; allowed scopes: {}",
                CANONICAL_PAT_SCOPES.join(", ")
            ));
        };
        if !normalized.iter().any(|existing| existing == canonical) {
            normalized.push(canonical.to_string());
        }
    }
    if normalized.is_empty() {
        return Err("at least one token scope is required".to_string());
    }
    Ok(normalized)
}

#[derive(Debug, Clone)]
pub struct OperatorTokenEntry {
    pub token_id: String,
    pub user_id: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub allowed_routes: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl OperatorTokenEntry {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|exp| exp <= now)
    }

    pub fn permits_route(&self, path: &str) -> bool {
        if self.allowed_routes.is_empty() {
            return true;
        }
        self.allowed_routes
            .iter()
            .any(|allowed| path_matches_prefix(path, allowed))
    }

    pub fn has_scope(&self, scope: &str) -> bool {
        if !is_canonical_pat_scope(scope) {
            return false;
        }
        self.scopes
            .iter()
            .any(|s| is_canonical_pat_scope(s) && (s == "*" || s.eq_ignore_ascii_case(scope)))
    }

    pub fn permits_mcp(&self) -> bool {
        self.scopes.iter().any(|s| {
            is_canonical_pat_scope(s)
                && (s == "*"
                    || s.eq_ignore_ascii_case("mcp:read")
                    || s.eq_ignore_ascii_case("mcp:invoke"))
        })
    }

    pub fn permits_models(&self) -> bool {
        self.scopes.iter().any(|s| {
            is_canonical_pat_scope(s) && (s == "*" || s.eq_ignore_ascii_case("models:invoke"))
        })
    }
}

#[derive(Default)]
pub struct OperatorTokenTable {
    pub tokens_by_hash: HashMap<String, OperatorTokenEntry>,
}

impl OperatorTokenTable {
    pub fn build(tokens: &[ActiveOperatorTokenRow]) -> Self {
        let mut tokens_by_hash = HashMap::with_capacity(tokens.len());
        for tok in tokens {
            tokens_by_hash.insert(
                tok.token_hash.clone(),
                OperatorTokenEntry {
                    token_id: tok.id.clone(),
                    user_id: tok.user_id.clone(),
                    name: tok.name.clone(),
                    scopes: tok.scopes.clone(),
                    allowed_routes: tok.allowed_routes.clone(),
                    expires_at: tok.expires_at,
                },
            );
        }
        Self { tokens_by_hash }
    }

    pub fn resolve_pat(&self, raw_token: &str) -> Option<&OperatorTokenEntry> {
        let trimmed = raw_token.trim();
        if !trimmed.starts_with("cardo_pat_") {
            return None;
        }
        let digest = hash_token_sha256_hex(trimmed);
        let entry = self.tokens_by_hash.get(&digest)?;
        if entry.is_expired(Utc::now()) {
            return None;
        }
        Some(entry)
    }
}

pub struct LoginRateLimiter {
    max_failures: usize,
    window: Duration,
    max_keys: usize,
    // ASYNC-SYNC-OK: short critical section over bounded in-memory sliding window (microseconds)
    buckets: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl Default for LoginRateLimiter {
    fn default() -> Self {
        Self::new(5, Duration::from_secs(60), 4_096)
    }
}

impl LoginRateLimiter {
    pub fn new(max_failures: usize, window: Duration, max_keys: usize) -> Self {
        Self {
            max_failures: max_failures.max(1),
            window,
            max_keys: max_keys.max(16),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_allowed(&self, key: &str) -> Result<(), u64> {
        let now = Instant::now();
        let mut map = match self.buckets.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(q) = map.get_mut(key) {
            while let Some(&front) = q.front() {
                if now.duration_since(front) >= self.window {
                    q.pop_front();
                } else {
                    break;
                }
            }
            if q.len() >= self.max_failures {
                let retry_after = q
                    .front()
                    .map(|&f| self.window.saturating_sub(now.duration_since(f)).as_secs())
                    .unwrap_or(1)
                    .max(1);
                return Err(retry_after);
            }
        }
        Ok(())
    }

    pub fn record_failure(&self, key: &str) {
        let now = Instant::now();
        let mut map = match self.buckets.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if map.len() >= self.max_keys && !map.contains_key(key) {
            map.retain(|_, q| {
                q.back()
                    .is_some_and(|&t| now.duration_since(t) < self.window)
            });
            if map.len() >= self.max_keys
                && let Some(evict_key) = map.keys().next().cloned()
            {
                map.remove(&evict_key);
            }
        }
        let q = map.entry(key.to_string()).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= self.window {
                q.pop_front();
            } else {
                break;
            }
        }
        q.push_back(now);
    }

    pub fn record_success(&self, key: &str) {
        let mut map = match self.buckets.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        map.remove(key);
    }
}
