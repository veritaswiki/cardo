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

pub const MAX_PAT_TOKEN_BYTES: usize = 512;
pub const MAX_RATE_LIMITER_KEY_BYTES: usize = 256;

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
        if trimmed.len() > MAX_PAT_TOKEN_BYTES || !trimmed.starts_with("cardo_pat_") {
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

    fn bound_key(key: &str) -> &str {
        crate::http_util::safe_utf8_prefix(key, MAX_RATE_LIMITER_KEY_BYTES)
    }

    fn prune_window(queue: &mut VecDeque<Instant>, now: Instant, window: Duration) {
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= window {
                queue.pop_front();
            } else {
                break;
            }
        }
    }

    pub fn check_allowed(&self, key: &str) -> Result<(), u64> {
        let key = Self::bound_key(key);
        let now = Instant::now();
        let mut map = match self.buckets.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(q) = map.get_mut(key) {
            Self::prune_window(q, now, self.window);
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
        let key = Self::bound_key(key);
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
                && let Some(evict_key) = map
                    .iter()
                    .min_by(|(ka, qa), (kb, qb)| qa.back().cmp(&qb.back()).then_with(|| ka.cmp(kb)))
                    .map(|(k, _)| k.clone())
            {
                map.remove(&evict_key);
            }
        }
        let q = map.entry(key.to_string()).or_default();
        Self::prune_window(q, now, self.window);
        q.push_back(now);
    }

    pub fn record_success(&self, key: &str) {
        let key = Self::bound_key(key);
        let mut map = match self.buckets.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        map.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_pat_rejects_oversized_tokens_before_hashing() {
        let oversized = format!("cardo_pat_{}", "a".repeat(MAX_PAT_TOKEN_BYTES));
        let digest = hash_token_sha256_hex(&oversized);
        let table = OperatorTokenTable::build(&[ActiveOperatorTokenRow {
            id: "tok_oversized".to_string(),
            user_id: "usr_1".to_string(),
            name: "oversized".to_string(),
            token_hash: digest,
            scopes: vec!["admin:read".to_string()],
            allowed_routes: Vec::new(),
            expires_at: None,
        }]);
        assert!(table.resolve_pat(&oversized).is_none());

        let valid = "cardo_pat_valid_token_1234567890";
        let valid_table = OperatorTokenTable::build(&[ActiveOperatorTokenRow {
            id: "tok_ok".to_string(),
            user_id: "usr_1".to_string(),
            name: "valid".to_string(),
            token_hash: hash_token_sha256_hex(valid),
            scopes: vec!["admin:read".to_string()],
            allowed_routes: Vec::new(),
            expires_at: None,
        }]);
        assert_eq!(
            valid_table.resolve_pat(valid).map(|e| e.token_id.as_str()),
            Some("tok_ok")
        );
    }

    #[test]
    fn login_rate_limiter_bounds_keys_and_evicts_oldest_activity_deterministically() {
        let limiter = LoginRateLimiter::new(2, Duration::from_secs(60), 16);
        let shared_prefix = "k".repeat(MAX_RATE_LIMITER_KEY_BYTES);
        let long_a = format!("{shared_prefix}-suffix-a");
        let long_b = format!("{shared_prefix}-suffix-b");
        limiter.record_failure(&long_a);
        limiter.record_failure(&long_b);
        assert!(limiter.check_allowed(&long_a).is_err());
        limiter.record_success(&long_b);
        assert!(limiter.check_allowed(&long_a).is_ok());

        for idx in 0..16usize {
            let k = format!("user-{idx:02}");
            limiter.record_failure(&k);
            std::thread::sleep(Duration::from_millis(1));
        }
        limiter.record_failure("user-00");
        std::thread::sleep(Duration::from_millis(1));
        limiter.record_failure("user-new");

        let map = limiter.buckets.lock().unwrap();
        assert_eq!(map.len(), 16);
        assert!(map.contains_key("user-00"));
        assert!(!map.contains_key("user-01"));
        assert!(map.contains_key("user-new"));
    }
}
